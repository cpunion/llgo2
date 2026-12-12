// Package exportcache provides a two-tier (in-memory + disk) cache for:
//  1. Directory package scan results (file lists + extracted imports) so warm
//     builds skip re-reading and re-parsing unchanged GOROOT packages.
//  2. Body-stripped Go API stubs so types2 type-checking of cached or
//     specialization-only dependencies runs in O(API surface) rather than
//     re-checking tens of thousands of lines of function bodies.
//
// Zero mutable package-level state is used so a single Store can be shared
// across requests in a future resident build server.
package exportcache

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/fsutil"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/specialize"
)

// FileDigest caches a file's (mtime, size) -> truncated SHA-256 hex digest
// so warm builds compute exact content-addressed ActionIDs via os.Stat without
// re-reading or re-hashing unchanged source files.
type FileDigest struct {
	Name  string
	Mtime int64
	Size  int64
	Sha8  string // 16-char hex of sha256[:8]
}

// ScanEntry caches build-tag-filtered filenames, file digests, and extracted
// metadata for a package directory.
type ScanEntry struct {
	DirMtime         int64
	GoFiles          []string
	AsmFiles         []string
	Imports          []string
	GoDigests        []FileDigest
	AsmDigests       []FileDigest
	HasImportC       bool
	HasNativeFiles   bool
	DarwinFrameworks []string
}

const (
	maxExportAPIMemBytes  int64 = 64 << 20 // 64 MiB in-memory cap when backed by disk
	maxExportBexpMemBytes int64 = 64 << 20 // 64 MiB in-memory cap when backed by disk
)

// Store is a concurrency-safe two-tier (memory + optional disk) cache.
type Store struct {
	dir       string
	mu        sync.RWMutex
	scanMem   map[string]*ScanEntry
	apiMem    map[string][]frontend.SourceFile
	apiOrder  []string
	apiBytes  int64
	bexpMem   map[string][]byte
	bexpOrder []string
	bexpBytes int64
}

func apiFilesBytes(files []frontend.SourceFile) int64 {
	var n int64
	for _, f := range files {
		n += int64(len(f.Name) + len(f.Src))
	}
	return n
}

func (s *Store) putAPIMemLocked(key string, files []frontend.SourceFile) {
	if s.dir != "" {
		sz := apiFilesBytes(files)
		if sz > maxExportAPIMemBytes {
			return
		}
		if prev, ok := s.apiMem[key]; ok {
			s.apiBytes -= apiFilesBytes(prev)
			s.apiMem[key] = files
			s.apiBytes += sz
			return
		}
		for s.apiBytes+sz > maxExportAPIMemBytes && len(s.apiOrder) > 0 {
			evict := s.apiOrder[0]
			s.apiOrder = s.apiOrder[1:]
			if old, ok := s.apiMem[evict]; ok {
				s.apiBytes -= apiFilesBytes(old)
				delete(s.apiMem, evict)
			}
		}
		s.apiMem[key] = files
		s.apiOrder = append(s.apiOrder, key)
		s.apiBytes += sz
		return
	}
	s.apiMem[key] = files
}

func (s *Store) putBexpMemLocked(key string, data []byte) {
	if s.dir != "" {
		sz := int64(len(data))
		if sz > maxExportBexpMemBytes {
			return
		}
		if prev, ok := s.bexpMem[key]; ok {
			s.bexpBytes -= int64(len(prev))
			s.bexpMem[key] = data
			s.bexpBytes += sz
			return
		}
		for s.bexpBytes+sz > maxExportBexpMemBytes && len(s.bexpOrder) > 0 {
			evict := s.bexpOrder[0]
			s.bexpOrder = s.bexpOrder[1:]
			if old, ok := s.bexpMem[evict]; ok {
				s.bexpBytes -= int64(len(old))
				delete(s.bexpMem, evict)
			}
		}
		s.bexpMem[key] = data
		s.bexpOrder = append(s.bexpOrder, key)
		s.bexpBytes += sz
		return
	}
	s.bexpMem[key] = data
}

// New opens or creates an exportcache Store rooted at dir (if dir == "",
// operates purely in memory).
func New(dir string) *Store {
	if dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	return &Store{
		dir:     dir,
		scanMem: make(map[string]*ScanEntry),
		apiMem:  make(map[string][]frontend.SourceFile),
		bexpMem: make(map[string][]byte),
	}
}

// GetScan returns a cached directory scan iff the directory mtime still matches.
func (s *Store) GetScan(dir, tagFP string, dirMtime int64) (*ScanEntry, bool) {
	if s == nil {
		return nil, false
	}
	key := hashKey("scan", dir, tagFP)
	s.mu.RLock()
	if e, ok := s.scanMem[key]; ok && e.DirMtime == dirMtime {
		s.mu.RUnlock()
		return e, true
	}
	s.mu.RUnlock()

	if s.dir == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(s.dir, "scan_"+key+".txt"))
	if err != nil {
		return nil, false
	}
	e, ok := decodeScan(string(data))
	if !ok || e.DirMtime != dirMtime {
		return nil, false
	}
	s.mu.Lock()
	s.scanMem[key] = e
	s.mu.Unlock()
	return e, true
}

// PutScan stores a directory scan in memory and (if configured) on disk.
func (s *Store) PutScan(dir, tagFP string, e *ScanEntry) {
	if s == nil || e == nil {
		return
	}
	key := hashKey("scan", dir, tagFP)
	s.mu.Lock()
	s.scanMem[key] = e
	s.mu.Unlock()
	if s.dir == "" {
		return
	}
	_ = writeAtomic(filepath.Join(s.dir, "scan_"+key+".txt"), []byte(encodeScan(e)))
}

// GetAPI returns cached body-stripped API sources for cacheKey.
func (s *Store) GetAPI(cacheKey string) ([]frontend.SourceFile, bool) {
	if s == nil || cacheKey == "" {
		return nil, false
	}
	s.mu.RLock()
	if files, ok := s.apiMem[cacheKey]; ok {
		s.mu.RUnlock()
		return files, true
	}
	s.mu.RUnlock()

	if s.dir == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(s.dir, "api_"+cacheKey+".txt"))
	if err != nil {
		return nil, false
	}
	files, ok := decodeAPIFiles(string(data))
	if !ok {
		return nil, false
	}
	s.mu.Lock()
	s.putAPIMemLocked(cacheKey, files)
	s.mu.Unlock()
	return files, true
}

// PutAPI strips non-generic function bodies from sources and caches the compact
// API bundle in memory and on disk.
func (s *Store) PutAPI(cacheKey string, sources []frontend.SourceFile) []frontend.SourceFile {
	stripped := StripPackageBodies(sources)
	if s == nil || cacheKey == "" {
		return stripped
	}
	s.mu.Lock()
	s.putAPIMemLocked(cacheKey, stripped)
	s.mu.Unlock()
	if s.dir == "" {
		return stripped
	}
	_ = writeAtomic(filepath.Join(s.dir, "api_"+cacheKey+".txt"), []byte(encodeAPIFiles(stripped)))
	return stripped
}

// StripPackageBodies removes bodies from all non-generic functions/methods in
// sources (preserving type/const/var/signature/generic declarations) and prunes
// imports that are no longer referenced outside stripped bodies.
func StripPackageBodies(sources []frontend.SourceFile) []frontend.SourceFile {
	out := make([]frontend.SourceFile, 0, len(sources))
	for _, sf := range sources {
		s := StripFileBodies(sf.Name, sf.Src)
		out = append(out, frontend.SourceFile{Name: sf.Name, Src: s})
	}
	return out
}

// StripFileBodies strips non-generic function bodies from a single Go source file.
func StripFileBodies(name, src string) string {
	f, bag := frontend.ParseOnlyReader(name, strings.NewReader(src))
	if (bag != nil && bag.HasErrors()) || f == nil {
		return src
	}
	li := spec.NewLineIndex(src)
	var edits []spec.Edit
	for _, d := range f.DeclList {
		fn, ok := d.(*syntax.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		// Keep generic function bodies intact so cross-package instantiation
		// always has full ASTs if needed.
		if len(fn.TParamList) > 0 {
			continue
		}
		// Also skip methods on generic receivers (receiver has index/bracket type params).
		if fn.Recv != nil && hasGenericRecv(fn.Recv.Type) {
			continue
		}
		start := li.Offset(fn.Body.Pos())
		end := li.Offset(fn.Body.Rbrace)
		if start >= 0 && end >= start && end < len(src) {
			// Go forbids bodyless `func init()` declarations; keep an empty `{}`
			// body so types2 accepts API stubs for packages with init functions.
			repl := ""
			if fn.Recv == nil && fn.Name != nil && fn.Name.Value == "init" {
				repl = "{}"
			}
			edits = append(edits, spec.Edit{
				File:        name,
				Start:       start,
				End:         end + 1,
				Replacement: repl,
			})
		}
	}
	if len(edits) == 0 {
		return src
	}
	stripped := spec.ApplyEdits(src, edits)

	// Re-parse stripped file and drop imports that are no longer referenced
	// in any remaining signature, type, const, or var declaration!
	f2, bag2 := frontend.ParseOnlyReader(name, strings.NewReader(stripped))
	if (bag2 != nil && bag2.HasErrors()) || f2 == nil {
		return stripped
	}
	usedIdents := collectUsedIdentifiers(f2)
	usedPaths := make(map[string]bool)
	for _, d := range f2.DeclList {
		imp, ok := d.(*syntax.ImportDecl)
		if !ok || imp.Path == nil {
			continue
		}
		p := strings.Trim(imp.Path.Value, `"`)
		localName := defaultImportName(p)
		if imp.LocalPkgName != nil {
			localName = imp.LocalPkgName.Value
		}
		if localName == "." || (localName == "_" && p == "embed") || usedIdents[localName] {
			usedPaths[p] = true
		}
	}
	li2 := spec.NewLineIndex(stripped)
	var impEdits []spec.Edit
	removedPaths := make(map[string]bool)
	for _, d := range f2.DeclList {
		imp, ok := d.(*syntax.ImportDecl)
		if !ok || imp.Path == nil {
			continue
		}
		p := strings.Trim(imp.Path.Value, `"`)
		if p == "unsafe" || p == "C" || usedPaths[p] || removedPaths[p] {
			continue
		}
		removedPaths[p] = true
		impEdits = append(impEdits, spec.RemoveImportEdits(name, f2, li2, p)...)
	}
	if len(impEdits) > 0 {
		stripped = spec.ApplyEdits(stripped, impEdits)
	}
	return stripped
}

func hasGenericRecv(t syntax.Expr) bool {
	if op, ok := t.(*syntax.Operation); ok && op.Op == syntax.Mul && op.Y == nil {
		t = op.X
	}
	_, isIdx := t.(*syntax.IndexExpr)
	return isIdx
}

func collectUsedIdentifiers(f *syntax.File) map[string]bool {
	used := make(map[string]bool)
	for _, d := range f.DeclList {
		if _, isImp := d.(*syntax.ImportDecl); isImp {
			continue
		}
		syntax.Inspect(d, func(n syntax.Node) bool {
			if sel, ok := n.(*syntax.SelectorExpr); ok {
				if id, ok := sel.X.(*syntax.Name); ok {
					used[id.Value] = true
				}
			}
			return true
		})
	}
	return used
}

func defaultImportName(pkgPath string) string {
	if i := strings.LastIndexByte(pkgPath, '/'); i >= 0 {
		return pkgPath[i+1:]
	}
	return pkgPath
}

func hashKey(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%s\x00", p)
	}
	return hex.EncodeToString(h.Sum(nil))[:20]
}

func encodeDigests(ds []FileDigest) string {
	if len(ds) == 0 {
		return ""
	}
	parts := make([]string, len(ds))
	for i, d := range ds {
		parts[i] = fmt.Sprintf("%s|%d|%d|%s", d.Name, d.Mtime, d.Size, d.Sha8)
	}
	return strings.Join(parts, "\t")
}

func decodeDigests(rest string) ([]FileDigest, bool) {
	if rest == "" {
		return nil, true
	}
	parts := strings.Split(rest, "\t")
	out := make([]FileDigest, 0, len(parts))
	for _, p := range parts {
		f := strings.Split(p, "|")
		if len(f) != 4 {
			return nil, false
		}
		mt, err1 := strconv.ParseInt(f[1], 10, 64)
		sz, err2 := strconv.ParseInt(f[2], 10, 64)
		if err1 != nil || err2 != nil {
			return nil, false
		}
		out = append(out, FileDigest{Name: f[0], Mtime: mt, Size: sz, Sha8: f[3]})
	}
	return out, true
}

func encodeScan(e *ScanEntry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "v2\n%d\n", e.DirMtime)
	sort.Strings(e.GoFiles)
	sort.Strings(e.AsmFiles)
	sort.Strings(e.Imports)
	b.WriteString("G:" + strings.Join(e.GoFiles, "\t") + "\n")
	b.WriteString("A:" + strings.Join(e.AsmFiles, "\t") + "\n")
	b.WriteString("I:" + strings.Join(e.Imports, "\t") + "\n")
	b.WriteString("GD:" + encodeDigests(e.GoDigests) + "\n")
	b.WriteString("AD:" + encodeDigests(e.AsmDigests) + "\n")
	flags := 0
	if e.HasImportC {
		flags |= 1
	}
	if e.HasNativeFiles {
		flags |= 2
	}
	fmt.Fprintf(&b, "F:%d\n", flags)
	b.WriteString("FW:" + strings.Join(e.DarwinFrameworks, "\t") + "\n")
	return b.String()
}

func decodeScan(s string) (*ScanEntry, bool) {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) < 9 || lines[0] != "v2" {
		return nil, false
	}
	mt, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil {
		return nil, false
	}
	splitTab := func(line, prefix string) ([]string, bool) {
		if !strings.HasPrefix(line, prefix) {
			return nil, false
		}
		rest := strings.TrimPrefix(line, prefix)
		if rest == "" {
			return nil, true
		}
		return strings.Split(rest, "\t"), true
	}
	gf, ok1 := splitTab(lines[2], "G:")
	af, ok2 := splitTab(lines[3], "A:")
	im, ok3 := splitTab(lines[4], "I:")
	if !ok1 || !ok2 || !ok3 {
		return nil, false
	}
	if !strings.HasPrefix(lines[5], "GD:") || !strings.HasPrefix(lines[6], "AD:") || !strings.HasPrefix(lines[7], "F:") {
		return nil, false
	}
	gd, ok4 := decodeDigests(strings.TrimPrefix(lines[5], "GD:"))
	ad, ok5 := decodeDigests(strings.TrimPrefix(lines[6], "AD:"))
	flags, errF := strconv.Atoi(strings.TrimPrefix(lines[7], "F:"))
	fw, ok6 := splitTab(lines[8], "FW:")
	if !ok4 || !ok5 || errF != nil || !ok6 {
		return nil, false
	}
	return &ScanEntry{
		DirMtime:         mt,
		GoFiles:          gf,
		AsmFiles:         af,
		Imports:          im,
		GoDigests:        gd,
		AsmDigests:       ad,
		HasImportC:       (flags & 1) != 0,
		HasNativeFiles:   (flags & 2) != 0,
		DarwinFrameworks: fw,
	}, true
}

func encodeAPIFiles(files []frontend.SourceFile) string {
	var b strings.Builder
	fmt.Fprintf(&b, "v3\n%d\n", len(files))
	for _, f := range files {
		fmt.Fprintf(&b, "%s\n%d\n%s\n", f.Name, len(f.Src), f.Src)
	}
	return b.String()
}

func decodeAPIFiles(s string) ([]frontend.SourceFile, bool) {
	pos := 0
	readLine := func() (string, bool) {
		if pos >= len(s) {
			return "", false
		}
		nl := strings.IndexByte(s[pos:], '\n')
		if nl < 0 {
			line := s[pos:]
			pos = len(s)
			return line, true
		}
		line := s[pos : pos+nl]
		pos += nl + 1
		return line, true
	}
	ver, ok := readLine()
	if !ok || ver != "v3" {
		return nil, false
	}
	nStr, ok := readLine()
	if !ok {
		return nil, false
	}
	n, err := strconv.Atoi(nStr)
	if err != nil || n < 0 {
		return nil, false
	}
	out := make([]frontend.SourceFile, 0, n)
	for i := 0; i < n; i++ {
		name, ok := readLine()
		if !ok {
			return nil, false
		}
		lenStr, ok := readLine()
		if !ok {
			return nil, false
		}
		sz, err := strconv.Atoi(lenStr)
		if err != nil || sz < 0 || pos+sz > len(s) {
			return nil, false
		}
		src := s[pos : pos+sz]
		pos += sz
		if pos < len(s) && s[pos] == '\n' {
			pos++
		}
		out = append(out, frontend.SourceFile{Name: name, Src: src})
	}
	return out, true
}

func writeAtomic(path string, data []byte) error {
	return fsutil.WriteAtomic(path, data)
}
