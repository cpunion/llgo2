package driver

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/build/constraint"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/xgo-dev/llgo2/backend/plan9asm"
	"github.com/xgo-dev/llgo2/driver/cgo"
	"github.com/xgo-dev/llgo2/driver/exportcache"
	"github.com/xgo-dev/llgo2/driver/native"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/target"
)

// ModuleInfo holds parsed metadata from a user go.mod file (and any active go.work workspace).
type ModuleInfo struct {
	RootDir     string
	Module      string
	GoVersion   string // Normalized "go1.xx", e.g. "go1.24"
	WorkRoot    string // Enclosing go.work directory if active
	ModFile     string // Optional explicit go.mod path (-modfile)
	ModMode     string // Optional -mod mode ("readonly", "vendor", "mod")
	WorkModules []*ModuleInfo
	Replaces    map[string]string    // module path -> local replacement dir
	Requires    map[string]string    // module path -> version (for GOMODCACHE lookup)
	ModReplaces map[string][2]string // old module path -> {newModPath, newVersion}
}

// PackageFiles holds the resolved, build-tag-filtered sources for one package.
type PackageFiles struct {
	ImportPath       string
	Dir              string
	IsStd            bool
	GoVersion        string
	Sources          []frontend.SourceFile
	AsmFiles         []frontend.SourceFile
	Imports          []string
	GoDigests        []exportcache.FileDigest
	AsmDigests       []exportcache.FileDigest
	HasImportC       bool
	HasNativeFiles   bool
	DarwinFrameworks []string

	lazySources bool
	loadMu      *sync.Mutex
	asmMu       *sync.Mutex
}

// HasAsmFiles reports whether the package contains any Plan 9 .s files without
// forcing lazy sources to be read from disk.
func (pf *PackageFiles) HasAsmFiles() bool {
	return len(pf.AsmFiles) > 0 || len(pf.AsmDigests) > 0
}

// EnsureSources lazily reads Go and assembly files from disk when the package
// was loaded via a zero-read warm scan cache hit.
func (pf *PackageFiles) EnsureSources() error {
	if !pf.lazySources || len(pf.Sources) > 0 {
		return nil
	}
	if pf.loadMu != nil {
		pf.loadMu.Lock()
		defer pf.loadMu.Unlock()
	}
	if len(pf.Sources) > 0 {
		return nil
	}
	srcs := make([]frontend.SourceFile, 0, len(pf.GoDigests))
	for _, d := range pf.GoDigests {
		full := filepath.Join(pf.Dir, d.Name)
		data, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		srcs = append(srcs, frontend.SourceFile{Name: full, Src: string(data)})
	}
	pf.Sources = srcs
	if err := pf.EnsureAsmFiles(); err != nil {
		return err
	}
	return nil
}

// ReleaseSources drops cached Go source strings once Phase 1 parsing and API
// export have completed so large multi-hundred-package builds do not retain raw
// source text across Phase 2/3. Sources are re-read lazily if EnsureSources is
// called again later.
func (pf *PackageFiles) ReleaseSources() {
	if !pf.lazySources || len(pf.GoDigests) == 0 {
		return
	}
	if pf.loadMu != nil {
		pf.loadMu.Lock()
		defer pf.loadMu.Unlock()
	}
	pf.Sources = nil
}

// EnsureAsmFiles lazily reads only Plan 9 .s assembly files when needed.
func (pf *PackageFiles) EnsureAsmFiles() error {
	if len(pf.AsmFiles) > 0 || len(pf.AsmDigests) == 0 {
		return nil
	}
	if pf.asmMu != nil {
		pf.asmMu.Lock()
		defer pf.asmMu.Unlock()
	}
	if len(pf.AsmFiles) > 0 {
		return nil
	}
	asms := make([]frontend.SourceFile, 0, len(pf.AsmDigests))
	for _, d := range pf.AsmDigests {
		full := filepath.Join(pf.Dir, d.Name)
		data, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		asms = append(asms, frontend.SourceFile{Name: full, Src: string(data)})
	}
	pf.AsmFiles = asms
	return nil
}

// ParseGoMod reads module path, Go language version, local replaces, and any
// enclosing go.work workspace modules starting from dir/go.mod (or go.work).
func ParseGoMod(dir string) (*ModuleInfo, error) {
	return ParseGoModWithOptions(dir, "", "")
}

// ParseGoModWithOptions reads module metadata using optional explicit -modfile
// and -mod mode ("readonly", "vendor", "mod"), and supports go.work workspace
// roots even when dir itself does not contain a go.mod file.
func ParseGoModWithOptions(dir, modFile, modMode string) (*ModuleInfo, error) {
	var info *ModuleInfo
	var err error
	if modFile != "" {
		absDir := dir
		if abs, aerr := filepath.Abs(dir); aerr == nil {
			absDir = abs
		}
		absMod := modFile
		if !filepath.IsAbs(absMod) {
			absMod = filepath.Clean(filepath.Join(absDir, absMod))
		}
		info, err = parseGoModPath(absDir, absMod)
		if info != nil {
			info.ModFile = absMod
		}
	} else {
		info, err = parseGoModFile(dir)
		if err != nil && os.IsNotExist(err) {
			if workPath := findGoWork(dir); workPath != "" {
				workDir := filepath.Dir(workPath)
				info = &ModuleInfo{
					RootDir:     workDir,
					Module:      "__workspace__",
					GoVersion:   "go1.26",
					WorkRoot:    workDir,
					Replaces:    make(map[string]string),
					Requires:    make(map[string]string),
					ModReplaces: make(map[string][2]string),
				}
				err = nil
			}
		}
	}
	if err != nil {
		return nil, err
	}
	info.ModMode = modMode
	loadGoWork(info)
	loadTransitiveRequires(info)
	return info, nil
}

// loadTransitiveRequires performs a pure-Go BFS over external modules in GOMODCACHE
// so transitive dependencies (e.g. testify -> spew) resolve without external go list calls.
func loadTransitiveRequires(info *ModuleInfo) {
	if info == nil || len(info.Requires) == 0 {
		return
	}
	modCache := resolveGoModCache()
	if modCache == "" {
		return
	}
	type modVer struct {
		mod string
		ver string
	}
	queue := make([]modVer, 0, len(info.Requires))
	for m, v := range info.Requires {
		if _, ok := info.Replaces[m]; ok {
			continue
		}
		if rep, ok := info.ModReplaces[m]; ok {
			queue = append(queue, modVer{mod: rep[0], ver: rep[1]})
		} else {
			queue = append(queue, modVer{mod: m, ver: v})
		}
	}
	visited := make(map[string]bool, len(queue)*2)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		key := cur.mod + "@" + cur.ver
		if visited[key] || cur.mod == "" || cur.ver == "" {
			continue
		}
		visited[key] = true
		modRoot := filepath.Join(modCache, filepath.FromSlash(escapeModCachePath(cur.mod))+"@"+escapeModCachePath(cur.ver))
		sub, err := parseGoModFile(modRoot)
		if err != nil {
			continue
		}
		for dep, depVer := range sub.Requires {
			if _, ok := info.Replaces[dep]; ok {
				continue
			}
			if _, ok := info.ModReplaces[dep]; ok {
				continue
			}
			depRoot := filepath.Join(modCache, filepath.FromSlash(escapeModCachePath(dep))+"@"+escapeModCachePath(depVer))
			if _, stErr := os.Stat(depRoot); stErr != nil {
				continue
			}
			curVer, exists := info.Requires[dep]
			if !exists || compareSemverLite(depVer, curVer) > 0 {
				info.Requires[dep] = depVer
				queue = append(queue, modVer{mod: dep, ver: depVer})
			}
		}
	}
}

func compareSemverLite(a, b string) int {
	a = strings.TrimPrefix(strings.SplitN(a, "+", 2)[0], "v")
	b = strings.TrimPrefix(strings.SplitN(b, "+", 2)[0], "v")
	ap := strings.Split(strings.SplitN(a, "-", 2)[0], ".")
	bp := strings.Split(strings.SplitN(b, "-", 2)[0], ".")
	for i := 0; i < 3; i++ {
		var av, bv int
		if i < len(ap) {
			av, _ = strconv.Atoi(ap[i])
		}
		if i < len(bp) {
			bv, _ = strconv.Atoi(bp[i])
		}
		if av != bv {
			if av > bv {
				return 1
			}
			return -1
		}
	}
	return 0
}

// findEnclosingGoMod walks upward from startDir looking for a directory
// containing go.mod (or go.work when allowGoWork is true).
func findEnclosingGoMod(startDir string, allowGoWork bool) (string, bool) {
	cur, err := filepath.Abs(startDir)
	if err != nil {
		cur = startDir
	}
	for {
		if _, err := os.Stat(filepath.Join(cur, "go.mod")); err == nil {
			return cur, true
		}
		if allowGoWork {
			if _, err := os.Stat(filepath.Join(cur, "go.work")); err == nil {
				return cur, true
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false
		}
		cur = parent
	}
}

func parseGoModFile(dir string) (*ModuleInfo, error) {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return parseGoModPath(dir, filepath.Join(dir, "go.mod"))
}

func parseGoModPath(dir, p string) (*ModuleInfo, error) {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info := &ModuleInfo{
		RootDir:     dir,
		GoVersion:   "go1.26",
		Replaces:    make(map[string]string),
		Requires:    make(map[string]string),
		ModReplaces: make(map[string][2]string),
	}
	sc := bufio.NewScanner(f)
	inReplace := false
	inRequire := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if inReplace {
			if line == ")" {
				inReplace = false
				continue
			}
			parseReplaceSpec(dir, line, info.Replaces, info.ModReplaces)
			continue
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			parseRequireSpec(line, info.Requires)
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			switch fields[0] {
			case "module":
				info.Module = strings.Trim(fields[1], `"`)
			case "go":
				info.GoVersion = normalizeGoVer(fields[1])
			case "require":
				if fields[1] == "(" {
					inRequire = true
				} else {
					parseRequireSpec(strings.TrimSpace(strings.TrimPrefix(line, "require")), info.Requires)
				}
			case "replace":
				if fields[1] == "(" {
					inReplace = true
				} else {
					parseReplaceSpec(dir, strings.TrimSpace(strings.TrimPrefix(line, "replace")), info.Replaces, info.ModReplaces)
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if info.Module == "" {
		return nil, fmt.Errorf("driver: go.mod in %s missing module directive", dir)
	}
	return info, nil
}

func parseRequireSpec(spec string, requires map[string]string) {
	fields := strings.Fields(spec)
	if len(fields) < 2 {
		return
	}
	modPath := strings.Trim(fields[0], `"`)
	ver := strings.Trim(fields[1], `"`)
	if modPath != "" && ver != "" {
		requires[modPath] = ver
	}
}

func parseReplaceSpec(baseDir, spec string, replaces map[string]string, modReplaces map[string][2]string) {
	arrow := strings.Index(spec, "=>")
	if arrow < 0 {
		return
	}
	left := strings.Fields(strings.TrimSpace(spec[:arrow]))
	right := strings.Fields(strings.TrimSpace(spec[arrow+2:]))
	if len(left) == 0 {
		return
	}
	oldMod := strings.Trim(left[0], `"`)
	if len(right) == 2 && modReplaces != nil {
		newMod := strings.Trim(right[0], `"`)
		newVer := strings.Trim(right[1], `"`)
		if newMod != "" && newVer != "" {
			modReplaces[oldMod] = [2]string{newMod, newVer}
		}
		return
	}
	if len(right) != 1 {
		return
	}
	newTarget := strings.Trim(right[0], `"`)
	if !strings.HasPrefix(newTarget, ".") && !filepath.IsAbs(newTarget) {
		return
	}
	if !filepath.IsAbs(newTarget) {
		newTarget = filepath.Clean(filepath.Join(baseDir, newTarget))
	}
	if st, err := os.Stat(newTarget); err == nil && st.IsDir() {
		replaces[oldMod] = newTarget
	}
}

func findGoWork(startDir string) string {
	gowork := os.Getenv("GOWORK")
	if gowork == "off" {
		return ""
	}
	if gowork != "" && gowork != "auto" {
		if st, err := os.Stat(gowork); err == nil && !st.IsDir() {
			return gowork
		}
		return ""
	}
	dir, err := filepath.Abs(startDir)
	if err != nil {
		dir = startDir
	}
	for {
		cand := filepath.Join(dir, "go.work")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func loadGoWork(info *ModuleInfo) {
	workPath := findGoWork(info.RootDir)
	if workPath == "" {
		return
	}
	f, err := os.Open(workPath)
	if err != nil {
		return
	}
	defer f.Close()

	workDir := filepath.Dir(workPath)
	info.WorkRoot = workDir
	var useDirs []string
	workReplaces := make(map[string]string)
	workModReplaces := make(map[string][2]string)
	inUse := false
	inReplace := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if inUse {
			if line == ")" {
				inUse = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 1 {
				useDirs = append(useDirs, strings.Trim(fields[0], `"`))
			}
			continue
		}
		if inReplace {
			if line == ")" {
				inReplace = false
				continue
			}
			parseReplaceSpec(workDir, line, workReplaces, workModReplaces)
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			switch fields[0] {
			case "go":
				gv := normalizeGoVer(fields[1])
				if info.Module == "__workspace__" || parseMinor(gv) > parseMinor(info.GoVersion) {
					info.GoVersion = gv
				}
			case "use":
				if fields[1] == "(" {
					inUse = true
				} else {
					useDirs = append(useDirs, strings.Trim(fields[1], `"`))
				}
			case "replace":
				if fields[1] == "(" {
					inReplace = true
				} else {
					parseReplaceSpec(workDir, strings.TrimSpace(strings.TrimPrefix(line, "replace")), workReplaces, workModReplaces)
				}
			}
		}
	}
	seen := map[string]bool{info.Module: true}
	for _, rel := range useDirs {
		modDir := rel
		if !filepath.IsAbs(modDir) {
			modDir = filepath.Clean(filepath.Join(workDir, rel))
		}
		wm, err := parseGoModFile(modDir)
		if err != nil || seen[wm.Module] {
			continue
		}
		seen[wm.Module] = true
		info.WorkModules = append(info.WorkModules, wm)
		for k, v := range wm.Replaces {
			if _, ok := info.Replaces[k]; !ok {
				info.Replaces[k] = v
			}
		}
		for k, v := range wm.ModReplaces {
			if _, ok := info.ModReplaces[k]; !ok {
				info.ModReplaces[k] = v
			}
		}
		for k, v := range wm.Requires {
			if cur, ok := info.Requires[k]; !ok || compareSemverLite(v, cur) > 0 {
				info.Requires[k] = v
			}
		}
	}
	// Apply go.work replaces last so workspace-level overrides always win.
	for k, v := range workReplaces {
		info.Replaces[k] = v
	}
	for k, v := range workModReplaces {
		info.ModReplaces[k] = v
	}
}

var (
	goModCacheOnce sync.Once
	goModCacheDir  string
)

func resolveGoModCache() string {
	if v := strings.TrimSpace(os.Getenv("GOMODCACHE")); v != "" {
		return v
	}
	goModCacheOnce.Do(func() {
		if gp := strings.TrimSpace(os.Getenv("GOPATH")); gp != "" {
			first := filepath.SplitList(gp)[0]
			if first != "" {
				cand := filepath.Join(first, "pkg", "mod")
				if st, err := os.Stat(cand); err == nil && st.IsDir() {
					goModCacheDir = cand
					return
				}
			}
		}
		if out, err := exec.Command("go", "env", "GOMODCACHE").Output(); err == nil {
			if v := strings.TrimSpace(string(out)); v != "" {
				goModCacheDir = v
				return
			}
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			goModCacheDir = filepath.Join(home, "go", "pkg", "mod")
		}
	})
	return goModCacheDir
}

// escapeModCachePath applies Go's module cache case-encoding ('A'..'Z' -> "!a".."!z").
func escapeModCachePath(p string) string {
	var b strings.Builder
	b.Grow(len(p) + 4)
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte('!')
			b.WriteByte(c + ('a' - 'A'))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func unescapeModCachePath(p string) string {
	if !strings.ContainsRune(p, '!') {
		return p
	}
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); i++ {
		if p[i] == '!' && i+1 < len(p) && p[i+1] >= 'a' && p[i+1] <= 'z' {
			b.WriteByte(p[i+1] - ('a' - 'A'))
			i++
		} else {
			b.WriteByte(p[i])
		}
	}
	return b.String()
}

func dirHasGoFiles(dir string) bool {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") {
			return true
		}
	}
	return false
}

func resolveFromGoModCacheFallback(impPath string) (dir, modPath, modVer, modRoot string, ok bool) {
	firstSeg := impPath
	if idx := strings.IndexByte(firstSeg, '/'); idx >= 0 {
		firstSeg = firstSeg[:idx]
	}
	if !strings.ContainsRune(firstSeg, '.') {
		return "", "", "", "", false
	}
	modCache := resolveGoModCache()
	if modCache == "" {
		return "", "", "", "", false
	}
	parts := strings.Split(impPath, "/")
	minSegs := 2
	if len(parts) < 2 {
		minSegs = 1
	}
	for k := len(parts); k >= minSegs; k-- {
		candMod := strings.Join(parts[:k], "/")
		escMod := escapeModCachePath(candMod)
		modDir := filepath.Join(modCache, filepath.FromSlash(escMod))
		parentDir := filepath.Dir(modDir)
		prefix := filepath.Base(modDir) + "@"
		ents, err := os.ReadDir(parentDir)
		if err != nil {
			continue
		}
		var bestDir, bestVer, bestRoot string
		for _, ent := range ents {
			if !ent.IsDir() || !strings.HasPrefix(ent.Name(), prefix) {
				continue
			}
			ver := unescapeModCachePath(strings.TrimPrefix(ent.Name(), prefix))
			root := filepath.Join(parentDir, ent.Name())
			cand := root
			if k < len(parts) {
				cand = filepath.Join(root, filepath.FromSlash(strings.Join(parts[k:], "/")))
			}
			if st, err := os.Stat(cand); err == nil && st.IsDir() && dirHasGoFiles(cand) {
				if bestVer == "" || compareSemverLite(ver, bestVer) > 0 {
					bestDir = cand
					bestVer = ver
					bestRoot = root
				}
			}
		}
		if bestVer != "" {
			return bestDir, candMod, bestVer, bestRoot, true
		}
	}
	return "", "", "", "", false
}

func normalizeGoVer(v string) string {
	v = strings.TrimPrefix(v, "go")
	parts := strings.Split(v, ".")
	if len(parts) >= 2 {
		return "go" + parts[0] + "." + parts[1]
	}
	return "go" + v
}

// goVersionForDir returns the `go X.Y` language version declared by the
// enclosing go.mod of dir when dir belongs to a separate dependency module
// (e.g. a Go 1.24 dependency imported by a Go 1.13 root module).
func (l *Loader) goVersionForDir(dir string) string {
	if dir == "" {
		return ""
	}
	cleanDir := filepath.Clean(dir)
	rootDir := ""
	if l.Mod != nil && l.Mod.RootDir != "" {
		rootDir = filepath.Clean(l.Mod.RootDir)
	}
	if rootDir != "" && (cleanDir == rootDir || strings.HasPrefix(cleanDir, rootDir+string(filepath.Separator))) {
		return ""
	}
	l.dirGoVerMu.Lock()
	if v, ok := l.dirGoVer[cleanDir]; ok {
		l.dirGoVerMu.Unlock()
		return v
	}
	l.dirGoVerMu.Unlock()

	cur := cleanDir
	foundVer := ""
	for {
		gm := filepath.Join(cur, "go.mod")
		if info, err := parseGoModFile(cur); err == nil && info != nil {
			// Check whether the file actually declares a `go` directive (parseGoModFile
			// defaults to go1.26 when omitted, so scan quickly for an explicit `go ` line).
			if raw, rerr := os.ReadFile(gm); rerr == nil {
				for _, line := range strings.Split(string(raw), "\n") {
					if idx := strings.Index(line, "//"); idx >= 0 {
						line = line[:idx]
					}
					fields := strings.Fields(line)
					if len(fields) >= 2 && fields[0] == "go" {
						foundVer = normalizeGoVer(fields[1])
						break
					}
				}
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	l.dirGoVerMu.Lock()
	if l.dirGoVer == nil {
		l.dirGoVer = make(map[string]string)
	}
	l.dirGoVer[cleanDir] = foundVer
	l.dirGoVerMu.Unlock()
	return foundVer
}

// Loader discovers local module packages and GOROOT standard library packages
// in topological dependency order using pure Go 1.20 stdlib (zero x/tools dep).
type Loader struct {
	Mod     *ModuleInfo
	GOROOT  string
	Target  *target.Spec
	Overlay   map[string]string        // Optional absolute-path -> source override
	ExtraPkgs map[string]*PackageFiles // Optional import-path -> prebuilt package override
	Tags         map[string]bool
	Exp          *exportcache.Store // Optional scan & API cache
	ForceRuntime bool               // Force loading "runtime" even for zero-stdlib packages
	tagFP        string
	dirGoVerMu   sync.Mutex
	dirGoVer     map[string]string
}

// NewLoader builds a pure-Go package graph loader for mod, goroot, and target.
func NewLoader(mod *ModuleInfo, goroot string, spec *target.Spec, overlay map[string]string) *Loader {
	tags := make(map[string]bool)
	tags[spec.GOOS] = true
	tags[spec.GOARCH] = true
	tags["gc"] = true
	tags["llgo2"] = true
	// ADR-04: Use real Plan 9 assembly (.s) on supported native architectures
	// (amd64/arm64/386/arm) instead of purego/math_big_pure_go scalar fallbacks.
	if spec.Embedded || !plan9asm.ArchSupported(spec.GOARCH) || spec.GOARCH == "wasm" {
		tags["purego"] = true
		tags["math_big_pure_go"] = true
	}
	if spec.GOOS == "darwin" || spec.GOOS == "linux" || spec.GOOS == "freebsd" {
		tags["unix"] = true
	}
	cgoEnabled := strings.TrimSpace(os.Getenv("CGO_ENABLED"))
	switch cgoEnabled {
	case "bindings":
		tags["cgobindings"] = true
	case "0":
		// Explicitly disabled: neither cgo nor cgobindings is active.
	default:
		if spec != nil && !spec.Embedded && !spec.IsWasm() {
			tags["cgo"] = true
		}
	}
	for _, bt := range spec.BuildTags {
		tags[bt] = true
	}
	gorootMinor := detectGOROOTMinor(goroot)
	// Match Go's per-version default buildcfg experiment tags so unmodified GOROOT
	// stdlib packages select the exact same source files as official `go`.
	switch spec.GOARCH {
	case "amd64", "arm64", "loong64", "ppc64", "ppc64le", "riscv64":
		tags["goexperiment.regabiwrappers"] = true
		tags["goexperiment.regabiargs"] = true
	}
	if gorootMinor > 0 && gorootMinor <= 24 {
		tags["goexperiment.coverageredesign"] = true
	}
	if gorootMinor == 22 {
		tags["goexperiment.allocheaders"] = true
		tags["goexperiment.exectracer2"] = true
	}
	if gorootMinor == 24 || gorootMinor == 25 {
		tags["goexperiment.aliastypeparams"] = true
		tags["goexperiment.swissmap"] = true
		tags["goexperiment.synchashtriemap"] = true
	}
	if gorootMinor >= 27 {
		// Go 1.27 enables GOEXPERIMENT=jsonv2 in its baseline buildcfg.
		tags["goexperiment.jsonv2"] = true
	}
	if goexp := os.Getenv("GOEXPERIMENT"); goexp != "" {
		for _, tok := range strings.Split(goexp, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if strings.HasPrefix(tok, "no") {
				delete(tags, "goexperiment."+strings.TrimPrefix(tok, "no"))
			} else {
				tags["goexperiment."+tok] = true
			}
		}
	}
	// Release tags go1.1..go1.N according to module GoVersion and GOROOT toolchain.
	maxMinor := parseMinor(mod.GoVersion)
	if gorootMinor > maxMinor {
		maxMinor = gorootMinor
	}
	for m := 1; m <= maxMinor; m++ {
		tags["go1."+strconv.Itoa(m)] = true
	}
	var tagList []string
	for k, v := range tags {
		if v {
			tagList = append(tagList, k)
		}
	}
	sort.Strings(tagList)
	return &Loader{
		Mod:     mod,
		GOROOT:  goroot,
		Target:  spec,
		Overlay: overlay,
		Tags:    tags,
		tagFP:   compilerBinarySalt() + "|" + strings.Join(tagList, ","),
	}
}

func detectAdHocPackageName(dir string, files []string) string {
	for _, f := range files {
		absFile := f
		if !filepath.IsAbs(absFile) {
			absFile = filepath.Join(dir, f)
		}
		if data, err := os.ReadFile(absFile); err == nil {
			if ast, _ := frontend.ParseOnlyReader(absFile, strings.NewReader(string(data))); ast != nil && ast.PkgName != nil {
				return ast.PkgName.Value
			}
		}
	}
	if len(files) == 0 && dir != "" {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, ent := range entries {
				name := ent.Name()
				if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
					continue
				}
				full := filepath.Join(dir, name)
				if data, err := os.ReadFile(full); err == nil {
					if ast, _ := frontend.ParseOnlyReader(full, strings.NewReader(string(data))); ast != nil && ast.PkgName != nil {
						return ast.PkgName.Value
					}
				}
			}
		}
	}
	return ""
}

func loadExplicitFilesPackage(impPath, goVer, dir string, files []string) (*PackageFiles, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		absDir = dir
	}
	pf := &PackageFiles{
		ImportPath: impPath,
		Dir:        absDir,
		GoVersion:  goVer,
	}
	impSet := make(map[string]bool)
	for _, f := range files {
		absFile, err := filepath.Abs(f)
		if err != nil {
			absFile = f
		}
		data, err := os.ReadFile(absFile)
		if err != nil {
			return nil, err
		}
		content := string(data)
		pf.Sources = append(pf.Sources, frontend.SourceFile{Name: absFile, Src: content})
		fileAST, _ := frontend.ParseOnlyReader(absFile, strings.NewReader(content))
		if fileAST != nil {
			for _, d := range fileAST.DeclList {
				if id, ok := d.(*syntax.ImportDecl); ok && id.Path != nil {
					p := strings.Trim(id.Path.Value, `"`)
					if p == "C" {
						pf.HasImportC = true
					} else if p != "" && !impSet[p] {
						impSet[p] = true
						pf.Imports = append(pf.Imports, p)
					}
				}
			}
		}
	}
	sort.Strings(pf.Imports)
	return pf, nil
}

func detectGOROOTMinor(goroot string) int {
	if goroot == "" {
		return 0
	}
	data, err := os.ReadFile(filepath.Join(goroot, "VERSION"))
	if err != nil {
		return 0
	}
	line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
	if !strings.HasPrefix(line, "go1.") {
		return 0
	}
	s := strings.TrimPrefix(line, "go1.")
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			s = s[:i]
			break
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

func parseMinor(goVer string) int {
	s := strings.TrimPrefix(goVer, "go1.")
	if idx := strings.IndexByte(s, '.'); idx >= 0 {
		s = s[:idx]
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 20 {
		return 26
	}
	return n
}

// LoadGraph resolves entryPkg (e.g. "." or "./cmd/app" or a full import path)
// and all transitive imports into topological compilation order (dependencies first).
func (l *Loader) LoadGraph(entryRel string) ([]*PackageFiles, error) {
	entryImport := l.Mod.Module
	if l.Mod.Module == "__workspace__" {
		// Workspace-only root (go.work without a local go.mod): match entryRel directory against WorkModules.
		targetDir := filepath.Clean(filepath.Join(l.Mod.RootDir, filepath.FromSlash(entryRel)))
		matched := false
		for _, wm := range l.Mod.WorkModules {
			if rel, rerr := filepath.Rel(wm.RootDir, targetDir); rerr == nil && !strings.HasPrefix(rel, "..") {
				if rel == "." || rel == "" {
					entryImport = wm.Module
				} else {
					entryImport = wm.Module + "/" + filepath.ToSlash(rel)
				}
				matched = true
				break
			}
		}
		if !matched && len(l.Mod.WorkModules) > 0 && (entryRel == "" || entryRel == ".") {
			entryImport = l.Mod.WorkModules[0].Module
			matched = true
		}
		if !matched && strings.Contains(entryRel, "/") && !strings.HasPrefix(entryRel, ".") {
			entryImport = entryRel
		}
	} else if entryRel != "" && entryRel != "." {
		clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(entryRel)), "./")
		if clean != "." && clean != "" {
			if l.Mod.Module == clean || strings.HasPrefix(clean, l.Mod.Module+"/") {
				entryImport = clean
			} else {
				isWorkModImport := false
				for _, wm := range l.Mod.WorkModules {
					if clean == wm.Module || strings.HasPrefix(clean, wm.Module+"/") {
						entryImport = clean
						isWorkModImport = true
						break
					}
				}
				if !isWorkModImport {
					entryImport = l.Mod.Module + "/" + clean
				}
			}
		}
	}

	visiting := make(map[string]bool)
	loaded := make(map[string]*PackageFiles)
	var order []*PackageFiles

	var visit func(impPath string) error
	visit = func(impPath string) error {
		if impPath == "unsafe" {
			return nil
		}
		if loaded[impPath] != nil {
			return nil
		}
		if visiting[impPath] {
			return fmt.Errorf("driver: import cycle involving %q", impPath)
		}
		visiting[impPath] = true

		pf, err := l.loadSinglePackage(impPath)
		if err != nil {
			return err
		}
		for _, dep := range pf.Imports {
			if err := visit(dep); err != nil {
				return err
			}
		}
		// Plan 9 assembly in stdlib may jump directly into sibling runtime packages
		// without a Go import statement (e.g. sync/atomic/asm.s -> internal/runtime/atomic
		// -> internal/cpu.ARM64). Ensure those packages are present in the build graph.
		if l.GOROOT != "" {
			gminor := detectGOROOTMinor(l.GOROOT)
			if impPath == "sync/atomic" || impPath == "sync" {
				atomPkg := "internal/runtime/atomic"
				if gminor > 0 && gminor <= 22 {
					atomPkg = "runtime/internal/atomic"
				}
				if err := visit(atomPkg); err != nil {
					return err
				}
			}
			if impPath == "internal/runtime/atomic" || impPath == "runtime/internal/atomic" {
				if err := visit("internal/cpu"); err != nil {
					return err
				}
			}
		}
		visiting[impPath] = false
		loaded[impPath] = pf
		order = append(order, pf)
		return nil
	}

	if err := visit(entryImport); err != nil {
		return nil, err
	}
	// If any GOROOT stdlib package is in the graph (e.g. math/bits which uses
	// //go:linkname to runtime.divideError without importing "runtime"), or any
	// user package uses Go maps (implemented by unmodified GOROOT
	// internal/runtime/maps via runtime.map* entrypoints), ensure "runtime" and
	// its transitive dependencies are present before the entry package.
	// On freestanding Wasm/Embedded targets without stdlib imports (e.g. tiny
	// println/map programs), llgo2_wasm_rt.c provides weak runtime.map* directly,
	// so only force GOROOT runtime when stdlib packages are present or non-freestanding.
	isFreestanding := l.Target != nil && (l.Target.IsWasm() || l.Target.Embedded)
	if l.GOROOT != "" && loaded["runtime"] == nil {
		needRuntime := l.ForceRuntime && !isFreestanding
		for _, pf := range order {
			if needRuntime {
				break
			}
			if pf.IsStd {
				needRuntime = true
				break
			}
			if !isFreestanding && pf.EnsureSources() == nil && sourcesUseMap(pf.Sources) {
				needRuntime = true
				break
			}
		}
		if needRuntime && len(order) > 0 {
			entry := order[len(order)-1]
			order = order[:len(order)-1]
			if err := visit("runtime"); err != nil {
				return nil, err
			}
			order = append(order, entry)
		}
	}
	return order, nil
}

func sourcesUseMap(sources []frontend.SourceFile) bool {
	for _, sf := range sources {
		if strings.Contains(sf.Src, "map[") || strings.Contains(sf.Src, "map ") || strings.Contains(sf.Src, "map\t") {
			return true
		}
	}
	return false
}

// sourcesNeedRuntimeForSinglePkg is a fast pre-check used by BuildExecutable so
// single-package builds using maps, UTF-8 string ranges, rune/int->string
// conversions, or complex division delegate cleanly to BuildModule + GOROOT runtime.
func sourcesNeedRuntimeForSinglePkg(sources []frontend.SourceFile) bool {
	if sourcesUseMap(sources) {
		return true
	}
	for _, sf := range sources {
		s := sf.Src
		if strings.Contains(s, "rune") || strings.Contains(s, "complex") ||
			strings.Contains(s, "range ") || strings.Contains(s, "range\t") ||
			strings.Contains(s, "string(") {
			return true
		}
	}
	return false
}

func (l *Loader) resolveDir(impPath string) (dir string, isStd bool, err error) {
	if impPath == l.Mod.Module {
		return l.Mod.RootDir, false, nil
	}
	if strings.HasPrefix(impPath, l.Mod.Module+"/") {
		rel := strings.TrimPrefix(impPath, l.Mod.Module+"/")
		return filepath.Join(l.Mod.RootDir, filepath.FromSlash(rel)), false, nil
	}
	// Check go.mod / go.work local replace directives (longest prefix wins).
	var bestRepl, bestDir string
	for oldMod, replDir := range l.Mod.Replaces {
		if impPath == oldMod || strings.HasPrefix(impPath, oldMod+"/") {
			if len(oldMod) > len(bestRepl) {
				bestRepl = oldMod
				bestDir = replDir
			}
		}
	}
	if bestRepl != "" {
		if impPath == bestRepl {
			return bestDir, false, nil
		}
		rel := strings.TrimPrefix(impPath, bestRepl+"/")
		return filepath.Join(bestDir, filepath.FromSlash(rel)), false, nil
	}
	// Check sibling modules registered in go.work.
	for _, wm := range l.Mod.WorkModules {
		if impPath == wm.Module {
			return wm.RootDir, false, nil
		}
		if strings.HasPrefix(impPath, wm.Module+"/") {
			rel := strings.TrimPrefix(impPath, wm.Module+"/")
			return filepath.Join(wm.RootDir, filepath.FromSlash(rel)), false, nil
		}
	}
	// Check -mod=vendor directory inside main module and workspace modules before GOMODCACHE.
	if l.Mod.ModMode == "vendor" || l.Mod.ModMode == "" {
		vendorRoots := []string{filepath.Join(l.Mod.RootDir, "vendor")}
		for _, wm := range l.Mod.WorkModules {
			vendorRoots = append(vendorRoots, filepath.Join(wm.RootDir, "vendor"))
		}
		for _, vr := range vendorRoots {
			if st, err := os.Stat(vr); err != nil || !st.IsDir() {
				continue
			}
			cand := filepath.Join(vr, filepath.FromSlash(impPath))
			if st, err := os.Stat(cand); err == nil && st.IsDir() && dirHasGoFiles(cand) {
				return cand, false, nil
			}
			if l.Mod.ModMode == "vendor" {
				// Explicit -mod=vendor also checks module root without vendor fallback to cache below.
				continue
			}
		}
		if l.Mod.ModMode == "vendor" {
			// Skip GOMODCACHE lookup under strict -mod=vendor; fall through only to GOROOT stdlib.
			if l.GOROOT != "" {
				cand := filepath.Join(l.GOROOT, "src", filepath.FromSlash(impPath))
				if st, err := os.Stat(cand); err == nil && st.IsDir() {
					return cand, true, nil
				}
				vcand := filepath.Join(l.GOROOT, "src", "vendor", filepath.FromSlash(impPath))
				if st, err := os.Stat(vcand); err == nil && st.IsDir() {
					return vcand, true, nil
				}
			}
			return "", false, fmt.Errorf("driver: cannot resolve vendored package %q (mod=%s)", impPath, l.Mod.Module)
		}
	}
	// Check go.mod external module requirements & module-to-module replaces in GOMODCACHE.
	if modCache := resolveGoModCache(); modCache != "" && (len(l.Mod.Requires) > 0 || len(l.Mod.ModReplaces) > 0) {
		var bestMod, targetMod, targetVer string
		for oldMod, rep := range l.Mod.ModReplaces {
			if impPath == oldMod || strings.HasPrefix(impPath, oldMod+"/") {
				if len(oldMod) > len(bestMod) {
					bestMod = oldMod
					targetMod = rep[0]
					targetVer = rep[1]
				}
			}
		}
		for reqMod, reqVer := range l.Mod.Requires {
			if impPath == reqMod || strings.HasPrefix(impPath, reqMod+"/") {
				if len(reqMod) > len(bestMod) {
					bestMod = reqMod
					targetMod = reqMod
					targetVer = reqVer
				}
			}
		}
		if bestMod != "" && targetMod != "" && targetVer != "" {
			modRoot := filepath.Join(modCache, filepath.FromSlash(escapeModCachePath(targetMod))+"@"+escapeModCachePath(targetVer))
			cand := modRoot
			if impPath != bestMod {
				rel := strings.TrimPrefix(impPath, bestMod+"/")
				cand = filepath.Join(modRoot, filepath.FromSlash(rel))
			}
			if st, err := os.Stat(cand); err == nil && st.IsDir() {
				return cand, false, nil
			}
		}
	}
	if l.GOROOT != "" {
		cand := filepath.Join(l.GOROOT, "src", filepath.FromSlash(impPath))
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return cand, true, nil
		}
		vcand := filepath.Join(l.GOROOT, "src", "vendor", filepath.FromSlash(impPath))
		if st, err := os.Stat(vcand); err == nil && st.IsDir() {
			return vcand, true, nil
		}
	}
	if candDir, modPath, modVer, modRoot, ok := resolveFromGoModCacheFallback(impPath); ok {
		if l.Mod.Requires == nil {
			l.Mod.Requires = make(map[string]string)
		}
		l.Mod.Requires[modPath] = modVer
		if _, err := os.Stat(filepath.Join(modRoot, "go.mod")); err == nil {
			loadTransitiveRequires(l.Mod)
		}
		return candDir, false, nil
	}
	return "", false, fmt.Errorf("driver: cannot resolve package %q (mod=%s, goroot=%s)", impPath, l.Mod.Module, l.GOROOT)
}

func (l *Loader) loadSinglePackage(impPath string) (*PackageFiles, error) {
	if pf, ok := l.ExtraPkgs[impPath]; ok {
		return pf, nil
	}
	if impPath == "runtime" {
		return llgo2RuntimePackage(l.Target, l.stdGoVersion(), l.GOROOT), nil
	}
	if impPath == "runtime/cgo" {
		return llgo2RuntimeCgoPackage(l.stdGoVersion()), nil
	}
	if impPath == "plugin" && (l.Target.GOOS == "darwin" || l.Target.GOOS == "linux" || l.Target.GOOS == "freebsd") {
		return llgo2PluginPackage(l.stdGoVersion()), nil
	}
	// ADR-07: Automatically enable goexperiment.simd when loading stdlib simd/* packages
	// so user code importing "simd" or "simd/archsimd" works cleanly on Go 1.27+.
	if (impPath == "simd" || strings.HasPrefix(impPath, "simd/")) && !l.Tags["goexperiment.simd"] {
		l.Tags["goexperiment.simd"] = true
	}
	dir, isStd, err := l.resolveDir(impPath)
	if err != nil {
		return nil, err
	}
	pkgGoVer := l.Mod.GoVersion
	if isStd {
		pkgGoVer = l.stdGoVersion()
	} else if depVer := l.goVersionForDir(dir); depVer != "" {
		pkgGoVer = depVer
	}
	// Fast path: when no overlays target dir and directory mtime matches cached
	// scan entry, skip os.ReadDir, build-tag checks, and AST import parsing!
	hasDirOverlay := impPath == "reflect" || (impPath == "syscall" && l.Target != nil && l.Target.GOOS == "windows")
	for k := range l.Overlay {
		if filepath.Dir(k) == dir {
			hasDirOverlay = true
			break
		}
	}
	var dirMtime int64
	if !hasDirOverlay && l.Exp != nil {
		if st, stErr := os.Stat(dir); stErr == nil {
			dirMtime = st.ModTime().UnixNano()
			if ce, ok := l.Exp.GetScan(dir, l.tagFP, dirMtime); ok && len(ce.GoDigests) > 0 {
				// Zero-read warm fast path: verify each file's (mtime, size) matches
				// its cached digest; skip os.ReadFile and sha256 completely unless
				// a cache miss later invokes pf.EnsureSources()!
				allMatch := true
				for _, d := range ce.GoDigests {
					fst, serr := os.Stat(filepath.Join(dir, d.Name))
					if serr != nil || fst.ModTime().UnixNano() != d.Mtime || fst.Size() != d.Size {
						allMatch = false
						break
					}
				}
				if allMatch {
					for _, d := range ce.AsmDigests {
						fst, serr := os.Stat(filepath.Join(dir, d.Name))
						if serr != nil || fst.ModTime().UnixNano() != d.Mtime || fst.Size() != d.Size {
							allMatch = false
							break
						}
					}
				}
				if allMatch {
					return &PackageFiles{
						ImportPath:       impPath,
						Dir:              dir,
						IsStd:            isStd,
						GoVersion:        pkgGoVer,
						Imports:          append([]string(nil), ce.Imports...),
						GoDigests:        append([]exportcache.FileDigest(nil), ce.GoDigests...),
						AsmDigests:       append([]exportcache.FileDigest(nil), ce.AsmDigests...),
						HasImportC:       ce.HasImportC,
						HasNativeFiles:   ce.HasNativeFiles,
						DarwinFrameworks: append([]string(nil), ce.DarwinFrameworks...),
						lazySources:      true,
						loadMu:           &sync.Mutex{},
						asmMu:            &sync.Mutex{},
					}, nil
				}
			}
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("driver: read package dir %s: %w", dir, err)
	}
	var goNames, asmNames []string
	hasNativeFiles := false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		ext := filepath.Ext(name)
		if native.IsNativeSourceExt(ext) || native.IsNativeHeaderExt(ext) {
			hasNativeFiles = true
		}
		if strings.HasSuffix(name, ".go") {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			if !l.matchFilenameOSArch(name) {
				continue
			}
			if l.Target != nil && l.Target.IsWasm() {
				if impPath == "internal/bytealg" && (name == "compare_native.go" || name == "indexbyte_native.go" || name == "equal_native.go") {
					continue
				}
				if impPath == "math" && name == "floor_asm.go" {
					continue
				}
			}
			goNames = append(goNames, name)
		} else if strings.HasSuffix(name, ".s") && plan9asm.ArchSupported(l.Target.GOARCH) && !(l.Target != nil && l.Target.IsWasm()) {
			if strings.HasSuffix(name, "_test.s") {
				continue
			}
			if !l.matchFilenameOSArch(name) {
				continue
			}
			asmNames = append(asmNames, name)
		}
	}
	sort.Strings(goNames)
	sort.Strings(asmNames)

	pf := &PackageFiles{
		ImportPath: impPath,
		Dir:        dir,
		IsStd:      isStd,
		GoVersion:  pkgGoVer,
	}
	impSet := make(map[string]bool)
	for _, name := range goNames {
		full := filepath.Join(dir, name)
		var content string
		if ov, ok := l.Overlay[full]; ok {
			content = ov
		} else {
			data, err := os.ReadFile(full)
			if err != nil {
				return nil, err
			}
			content = string(data)
		}
		if !l.matchBuildConstraint(content) {
			forceWasmGeneric := l.Target != nil && l.Target.IsWasm() &&
				((impPath == "internal/bytealg" && (name == "compare_generic.go" || name == "indexbyte_generic.go")) ||
					(impPath == "math" && name == "floor_noasm.go"))
			if !forceWasmGeneric {
				continue
			}
		}
		pf.Sources = append(pf.Sources, frontend.SourceFile{Name: full, Src: content})

		// Fast imports-only scan via syntax.Parse (ImportDecl only) to build package DAG.
		fileAST, _ := frontend.ParseOnlyReader(full, strings.NewReader(content))
		if fileAST != nil {
			for _, d := range fileAST.DeclList {
				if id, ok := d.(*syntax.ImportDecl); ok && id.Path != nil {
					p := strings.Trim(id.Path.Value, `"`)
					if p != "" && p != "C" && !impSet[p] {
						impSet[p] = true
						pf.Imports = append(pf.Imports, p)
					}
				}
			}
		}
	}
	if impPath == "syscall" && l.Target != nil && l.Target.GOOS == "windows" {
		// Wire __LoadLibraryExW and __GetProcAddress directly as var initializers in
		// dll_windows.go so go/types.InitOrder statically guarantees they initialize
		// before package-level vars (e.g. Stdin = getStdHandle(...)) in syscall.
		for i := range pf.Sources {
			if filepath.Base(pf.Sources[i].Name) == "dll_windows.go" {
				pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src,
					"__LoadLibraryExW unsafe.Pointer",
					"__LoadLibraryExW = llgo2WinLoadLibraryExWAddr()", 1)
				pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src,
					"__GetProcAddress unsafe.Pointer",
					"__GetProcAddress = llgo2WinGetProcAddressAddr()", 1)
			}
		}
		pf.Sources = append(pf.Sources, frontend.SourceFile{
			Name: filepath.Join(dir, "llgo2_syscall_win_init.go"),
			Src: `package syscall

import "unsafe"

//go:linkname llgo2WinLoadLibraryExWAddr C.__llgo2_win_loadlibraryexw_addr
func llgo2WinLoadLibraryExWAddr() unsafe.Pointer

//go:linkname llgo2WinGetProcAddressAddr C.__llgo2_win_getprocaddress_addr
func llgo2WinGetProcAddressAddr() unsafe.Pointer
`,
		})
	}
	// ADR-08: Align unmodified GOROOT reflect.funcLayout register counts with llgo2's
	// native LLVM ABI and register callReflect/callMethod hooks for MakeFunc/MethodValue.
	if impPath == "reflect" {
		intRegs, floatRegs := 8, 8
		isAMD64 := l.Target.GOARCH == "amd64"
		amd64Win64 := isAMD64 && l.Target.GOOS == "windows"
		naturalStackAlign := l.Target.GOOS == "darwin" && l.Target.GOARCH == "arm64"
		if isAMD64 {
			if amd64Win64 {
				intRegs, floatRegs = 4, 4
			} else {
				intRegs, floatRegs = 6, 8
			}
			for i := range pf.Sources {
				if filepath.Base(pf.Sources[i].Name) == "abi.go" {
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, "func newAbiDesc(", "func origNewAbiDesc(", 1)
				}
			}
		} else if l.Target.IsWasm() {
			intRegs, floatRegs = 0, 0
		}
		if intRegs > 0 {
			for i := range pf.Sources {
				switch filepath.Base(pf.Sources[i].Name) {
				case "abi.go":
					oldInLoop := "\tfor i, arg := range t.InSlice() {\n\t\tstkStep := in.addArg(arg)\n\t\tif stkStep != nil {\n\t\t\taddTypeBits(stackPtrs, stkStep.stkOff, arg)\n\t\t} else {\n\t\t\tspill = align(spill, uintptr(arg.Align()))\n\t\t\tspill += arg.Size()\n\t\t\tfor _, st := range in.stepsForValue(i) {\n\t\t\t\tif st.kind == abiStepPointer {\n\t\t\t\t\tinRegPtrs.Set(st.ireg)\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}"
					newInLoop := "\tfor _, arg := range t.InSlice() {\n\t\tin.addInputArgSplit(arg, stackPtrs, &inRegPtrs, &spill)\n\t}"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldInLoop, newInLoop, 1)
					// Both LLVM and Kova flatten small multi-element arrays (e.g. [2]int32)
					// into scalar registers rather than forcing len>=2 arrays onto stack/sret.
					oldArrCase := "\tcase Array:\n\t\ttt := (*arrayType)(unsafe.Pointer(t))\n\t\tswitch tt.Len {\n\t\tcase 0:\n\t\t\t// There's nothing to assign, so don't modify\n\t\t\t// a.steps but succeed so the caller doesn't\n\t\t\t// try to stack-assign this value.\n\t\t\treturn true\n\t\tcase 1:\n\t\t\treturn a.regAssign(tt.Elem, offset)\n\t\tdefault:\n\t\t\treturn false\n\t\t}"
					newArrCase := "\tcase Array:\n\t\ttt := (*arrayType)(unsafe.Pointer(t))\n\t\tfor i := uintptr(0); i < tt.Len; i++ {\n\t\t\tif !a.regAssign(tt.Elem, offset+i*tt.Elem.Size_) {\n\t\t\t\treturn false\n\t\t\t}\n\t\t}\n\t\treturn true"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldArrCase, newArrCase, 1)
				case "value.go":
					oldCallStack := "\t\t\tcase abiStepStack:\n\t\t\t\t// Copy values to the \"stack.\"\n\t\t\t\taddr := add(stackArgs, st.stkOff, \"precomputed stack arg offset\")\n\t\t\t\tif v.flag&flagIndir != 0 {\n\t\t\t\t\ttypedmemmove(&targ.t, addr, v.ptr)\n\t\t\t\t} else {\n\t\t\t\t\t*(*unsafe.Pointer)(addr) = v.ptr\n\t\t\t\t}\n\t\t\t\t// There's only one step for a stack-allocated value.\n\t\t\t\tbreak stepsLoop"
					newCallStack := "\t\t\tcase abiStepStack:\n\t\t\t\t// Copy values to the \"stack.\"\n\t\t\t\taddr := add(stackArgs, st.stkOff, \"precomputed stack arg offset\")\n\t\t\t\tif v.flag&flagIndir != 0 {\n\t\t\t\t\tif st.size != targ.t.Size() || st.offset != 0 {\n\t\t\t\t\t\tmemmove(addr, add(v.ptr, st.offset, \"precomputed value offset\"), st.size)\n\t\t\t\t\t\tcontinue\n\t\t\t\t\t}\n\t\t\t\t\ttypedmemmove(&targ.t, addr, v.ptr)\n\t\t\t\t} else {\n\t\t\t\t\t*(*unsafe.Pointer)(addr) = v.ptr\n\t\t\t\t}\n\t\t\t\t// There's only one step for a whole stack-allocated value.\n\t\t\t\tbreak stepsLoop"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldCallStack, newCallStack, 1)

					oldReflectWhole := "\t\t\t\tif typ.Size() > 0 {\n\t\t\t\t\ttypedmemmove(typ, v.ptr, add(ptr, st.stkOff, \"typ.size > 0\"))\n\t\t\t\t}"
					newReflectWhole := "\t\t\t\tif len(steps) > 1 || st.size != typ.Size() || st.offset != 0 {\n\t\t\t\t\tfor _, sst := range steps {\n\t\t\t\t\t\tmemmove(add(v.ptr, sst.offset, \"precomputed value offset\"), add(ptr, sst.stkOff, \"precomputed stack arg offset\"), sst.size)\n\t\t\t\t\t}\n\t\t\t\t} else if typ.Size() > 0 {\n\t\t\t\t\ttypedmemmove(typ, v.ptr, add(ptr, st.stkOff, \"typ.size > 0\"))\n\t\t\t\t}"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldReflectWhole, newReflectWhole, 1)

					oldReflectSplit := "\t\t\t\t\tcase abiStepStack:\n\t\t\t\t\t\tpanic(\"register-based return value has stack component\")"
					newReflectSplit := "\t\t\t\t\tcase abiStepStack:\n\t\t\t\t\t\tmemmove(add(v.ptr, st.offset, \"precomputed value offset\"), add(ptr, st.stkOff, \"precomputed stack arg offset\"), st.size)"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldReflectSplit, newReflectSplit, 1)

					oldReflectCall := "\t// Call.\n\tcall(frametype, fn, stackArgs, uint32(frametype.Size()), uint32(abid.retOffset), uint32(frameSize), &regArgs)"
					newReflectCall := "\t// Call.\n\tllgo2ReflectCall(t, abid, frametype, fn, stackArgs, uint32(frametype.Size()), uint32(abid.retOffset), uint32(frameSize), &regArgs)"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldReflectCall, newReflectCall, 1)
				}
			}
		}
		amd64Extra := ""
		callReflectBody := `	_ = sretBuf
	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	callReflect(ctxt, frame, retValid, regs)`
		callMethodBody := `	_ = sretBuf
	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	callMethod(ctxt, frame, retValid, regs)`
		if isAMD64 {
			// On x86-64 (SysV and Win64), LLVM returns at most 3 int regs
			// (%rax,%rdx,%rcx) and 2 float regs (%xmm0,%xmm1). Any larger return
			// uses a hidden sret pointer in slot 0 (%rdi on SysV, %rcx on Win64),
			// shifting remaining args and placing all results contiguously at
			// *(slot0) = stackArgs + retOffset.
			amd64Extra = `
func newAbiDesc(t *funcType, rcvr *abi.Type) abiDesc {
	abid := origNewAbiDesc(t, rcvr)
	if abid.ret.stackBytes == 0 && abid.ret.iregs <= 3 && abid.ret.fregs <= 2 {
		return abid
	}
	spill := uintptr(0)
	stackPtrs := new(bitVector)
	inRegPtrs := abi.IntArgRegBitmap{}
	var in abiSeq
	in.iregs = 1 // reserve slot 0 (%rdi on SysV, %rcx on Win64) for LLVM hidden sret pointer
	if llgo2Win64Positional {
		in.fregs = 1
	}
	if rcvr != nil {
		stkStep, isPtr := in.addRcvr(rcvr)
		if stkStep != nil {
			if isPtr {
				stackPtrs.append(1)
			} else {
				stackPtrs.append(0)
			}
		} else {
			spill += goarch.PtrSize
			if isPtr {
				inRegPtrs.Set(in.steps[0].ireg)
			}
		}
	}
	for _, arg := range t.InSlice() {
		in.addInputArgSplit(arg, stackPtrs, &inRegPtrs, &spill)
	}
	spill = align(spill, goarch.PtrSize)
	stackCallArgsSize := in.stackBytes
	retOffset := align(in.stackBytes, goarch.PtrSize)
	var out abiSeq
	out.stackBytes = retOffset
	for _, res := range t.OutSlice() {
		out.valueStart = append(out.valueStart, len(out.steps))
		if res.Size() == 0 {
			continue
		}
		out.stackAssign(res.Size(), uintptr(res.Align()))
		stkStep := &out.steps[len(out.steps)-1]
		addTypeBits(stackPtrs, stkStep.stkOff, res)
	}
	out.stackBytes -= retOffset
	return abiDesc{in, out, stackCallArgsSize, retOffset, spill, stackPtrs, inRegPtrs, abi.IntArgRegBitmap{}}
}

func llgo2DispatchAMD64SRet(abid abiDesc, frame unsafe.Pointer, retValid *bool, regs *abi.RegArgs, mfCtxt *makeFuncImpl, mvCtxt *methodValue) {
	if abid.ret.stackBytes == 0 {
		if mvCtxt != nil {
			callMethod(mvCtxt, frame, retValid, regs)
		} else {
			callReflect(mfCtxt, frame, retValid, regs)
		}
		return
	}
	sretBuf := unsafe.Pointer(regs.Ints[0])
	total := abid.retOffset + abid.ret.stackBytes
	words := make([]unsafe.Pointer, (total+goarch.PtrSize-1)/goarch.PtrSize)
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), total)
	if abid.stackCallArgsSize > 0 && frame != nil {
		copy(buf[:abid.stackCallArgsSize], unsafe.Slice((*byte)(frame), abid.stackCallArgsSize))
	}
	if mvCtxt != nil {
		callMethod(mvCtxt, unsafe.Pointer(&buf[0]), retValid, regs)
	} else {
		callReflect(mfCtxt, unsafe.Pointer(&buf[0]), retValid, regs)
	}
	if *retValid && sretBuf != nil {
		copy(unsafe.Slice((*byte)(sretBuf), abid.ret.stackBytes), buf[abid.retOffset:total])
	}
	regs.Ints[0] = uintptr(sretBuf)
}
`
			callReflectBody = `	_ = sretBuf
	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	_, _, abid := funcLayout(ctxt.ftyp, nil)
	llgo2DispatchAMD64SRet(abid, frame, retValid, regs, ctxt, nil)`
			callMethodBody = `	_ = sretBuf
	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	_, ftyp, _ := methodReceiver("call", ctxt.rcvr, ctxt.method)
	_, _, abid := funcLayout(ftyp, nil)
	llgo2DispatchAMD64SRet(abid, frame, retValid, regs, nil, ctxt)`
		} else if intRegs > 0 {
			amd64Extra = `
func llgo2DispatchSRet(abid abiDesc, frame, sretBuf unsafe.Pointer, retValid *bool, regs *abi.RegArgs, mfCtxt *makeFuncImpl, mvCtxt *methodValue) {
	if sretBuf == nil {
		if mvCtxt != nil {
			callMethod(mvCtxt, frame, retValid, regs)
		} else {
			callReflect(mfCtxt, frame, retValid, regs)
		}
		return
	}
	if abid.stackCallArgsSize == 0 && abid.retOffset == 0 {
		if mvCtxt != nil {
			callMethod(mvCtxt, sretBuf, retValid, regs)
		} else {
			callReflect(mfCtxt, sretBuf, retValid, regs)
		}
		return
	}
	total := abid.retOffset + abid.ret.stackBytes
	if total == 0 {
		if mvCtxt != nil {
			callMethod(mvCtxt, frame, retValid, regs)
		} else {
			callReflect(mfCtxt, frame, retValid, regs)
		}
		return
	}
	words := make([]unsafe.Pointer, (total+goarch.PtrSize-1)/goarch.PtrSize)
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), total)
	if abid.stackCallArgsSize > 0 && frame != nil {
		copy(buf[:abid.stackCallArgsSize], unsafe.Slice((*byte)(frame), abid.stackCallArgsSize))
	}
	if mvCtxt != nil {
		callMethod(mvCtxt, unsafe.Pointer(&buf[0]), retValid, regs)
	} else {
		callReflect(mfCtxt, unsafe.Pointer(&buf[0]), retValid, regs)
	}
	if *retValid && abid.ret.stackBytes > 0 {
		copy(unsafe.Slice((*byte)(sretBuf), abid.ret.stackBytes), buf[abid.retOffset:total])
	}
}
`
			callReflectBody = `	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	_, _, abid := funcLayout(ctxt.ftyp, nil)
	llgo2DispatchSRet(abid, frame, sretBuf, retValid, regs, ctxt, nil)`
			callMethodBody = `	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	_, ftyp, _ := methodReceiver("call", ctxt.rcvr, ctxt.method)
	_, _, abid := funcLayout(ftyp, nil)
	llgo2DispatchSRet(abid, frame, sretBuf, retValid, regs, nil, ctxt)`
		}
		splitExtra := ""
		if intRegs > 0 {
			splitExtra = fmt.Sprintf(`
const llgo2NaturalStackAlign = %v
const llgo2Win64Positional = %v

func (a *abiSeq) addInputArgSplit(t *abi.Type, stackPtrs *bitVector, inRegPtrs *abi.IntArgRegBitmap, spill *uintptr) {
	pStart := len(a.steps)
	a.valueStart = append(a.valueStart, pStart)
	if t.Size() == 0 {
		a.stackBytes = align(a.stackBytes, uintptr(t.Align()))
		return
	}
	aOld := *a
	if !llgo2Win64Positional && a.regAssign(t, 0) {
		*spill = align(*spill, uintptr(t.Align()))
		*spill += t.Size()
		for _, st := range a.steps[pStart:] {
			if st.kind == abiStepPointer {
				inRegPtrs.Set(st.ireg)
			}
		}
		return
	}
	*a = aOld
	a.regAssignSplit(t, 0, stackPtrs, inRegPtrs, spill)
}

func (a *abiSeq) regAssignSplit(t *abi.Type, offset uintptr, stackPtrs *bitVector, inRegPtrs *abi.IntArgRegBitmap, spill *uintptr) {
	switch Kind(t.Kind()) {
	case UnsafePointer, Pointer, Chan, Map, Func:
		a.assignIntNSplit(offset, t.Size(), 1, 0b1, stackPtrs, inRegPtrs, spill)
	case Bool, Int, Uint, Int8, Uint8, Int16, Uint16, Int32, Uint32, Uintptr:
		a.assignIntNSplit(offset, t.Size(), 1, 0b0, stackPtrs, inRegPtrs, spill)
	case Int64, Uint64:
		if goarch.PtrSize == 4 {
			a.assignIntNSplit(offset, 4, 2, 0b0, stackPtrs, inRegPtrs, spill)
		} else {
			a.assignIntNSplit(offset, 8, 1, 0b0, stackPtrs, inRegPtrs, spill)
		}
	case Float32, Float64:
		a.assignFloatNSplit(offset, t.Size(), 1, spill)
	case Complex64:
		a.assignFloatNSplit(offset, 4, 2, spill)
	case Complex128:
		a.assignFloatNSplit(offset, 8, 2, spill)
	case String:
		a.assignIntNSplit(offset, goarch.PtrSize, 2, 0b01, stackPtrs, inRegPtrs, spill)
	case Interface:
		a.assignIntNSplit(offset, goarch.PtrSize, 2, 0b10, stackPtrs, inRegPtrs, spill)
	case Slice:
		a.assignIntNSplit(offset, goarch.PtrSize, 3, 0b001, stackPtrs, inRegPtrs, spill)
	case Array:
		tt := (*arrayType)(unsafe.Pointer(t))
		for i := uintptr(0); i < tt.Len; i++ {
			a.regAssignSplit(tt.Elem, offset+i*tt.Elem.Size_, stackPtrs, inRegPtrs, spill)
		}
	case Struct:
		st := (*structType)(unsafe.Pointer(t))
		for i := range st.Fields {
			f := &st.Fields[i]
			a.regAssignSplit(f.Typ, offset+f.Offset, stackPtrs, inRegPtrs, spill)
		}
	default:
		panic("reflect: unknown type kind in addInputArgSplit")
	}
}

func (a *abiSeq) assignIntNSplit(offset, size uintptr, n int, ptrMap uint8, stackPtrs *bitVector, inRegPtrs *abi.IntArgRegBitmap, spill *uintptr) {
	for i := 0; i < n; i++ {
		if llgo2Win64Positional && a.fregs > a.iregs {
			a.iregs = a.fregs
		}
		off := offset + uintptr(i)*size
		isPtr := ptrMap&(uint8(1)<<i) != 0
		if a.iregs < intArgRegs {
			kind := abiStepIntReg
			if isPtr {
				kind = abiStepPointer
				inRegPtrs.Set(a.iregs)
			}
			a.steps = append(a.steps, abiStep{
				kind:   kind,
				offset: off,
				size:   size,
				ireg:   a.iregs,
			})
			a.iregs++
			if llgo2Win64Positional {
				a.fregs = a.iregs
			}
			*spill = align(*spill, size)
			*spill += size
			continue
		}
		stkAlign := size
		if !llgo2NaturalStackAlign && stkAlign < goarch.PtrSize {
			stkAlign = goarch.PtrSize
		}
		a.stackBytes = align(a.stackBytes, stkAlign)
		a.steps = append(a.steps, abiStep{
			kind:   abiStepStack,
			offset: off,
			size:   size,
			stkOff: a.stackBytes,
		})
		if isPtr {
			for stackPtrs.n < uint32(a.stackBytes/goarch.PtrSize) {
				stackPtrs.append(0)
			}
			stackPtrs.append(1)
		}
		a.stackBytes += size
	}
}

func (a *abiSeq) assignFloatNSplit(offset, size uintptr, n int, spill *uintptr) {
	for i := 0; i < n; i++ {
		if llgo2Win64Positional && a.iregs > a.fregs {
			a.fregs = a.iregs
		}
		off := offset + uintptr(i)*size
		if a.fregs < floatArgRegs && floatRegSize >= size {
			a.steps = append(a.steps, abiStep{
				kind:   abiStepFloatReg,
				offset: off,
				size:   size,
				freg:   a.fregs,
			})
			a.fregs++
			if llgo2Win64Positional {
				a.iregs = a.fregs
			}
			*spill = align(*spill, size)
			*spill += size
			continue
		}
		stkAlign := size
		if !llgo2NaturalStackAlign && stkAlign < goarch.PtrSize {
			stkAlign = goarch.PtrSize
		}
		a.stackBytes = align(a.stackBytes, stkAlign)
		a.steps = append(a.steps, abiStep{
			kind:   abiStepStack,
			offset: off,
			size:   size,
			stkOff: a.stackBytes,
		})
		a.stackBytes += size
	}
}

//go:linkname llgo2ReflectcallRaw C.__llgo2_reflectcall
func llgo2ReflectcallRaw(stackArgsType, fn, stackArgs unsafe.Pointer, stackArgsSize, stackRetOffset, frameSize uint32, regArgs unsafe.Pointer)

//go:linkname llgo2CoroTakeSusp C.__llgo2_coro_take_susp
func llgo2CoroTakeSusp() unsafe.Pointer

//go:linkname llgo2CoroAwaitChild C.__llgo2_coro_await_child
func llgo2CoroAwaitChild(child, retBuf unsafe.Pointer)

//go:linkname llgo2AllocGC C.__llgo2_alloc_gc
func llgo2AllocGC(size, ptrdata int64, bitmap uint64) unsafe.Pointer

// llgo2ReflectCall invokes fn directly without pinning an OS thread when the
// target is a stackless MaySuspend Go function. Fast path (synchronous or
// non-blocking): 1 TLS load + zero allocations. Slow path (target suspends):
// suspends the calling goroutine stacklessly via llgo2CoroAwaitChild and
// unpacks the flat return buffer back into (stackArgs, regArgs).
func llgo2ReflectCall(t *funcType, abid abiDesc, frametype *abi.Type, fn, stackArgs unsafe.Pointer, stackArgsSize, stackRetOffset, frameSize uint32, regArgs *abi.RegArgs) {
	outs := t.OutSlice()
	if len(outs) > 1 {
		var retSize uintptr
		var maxAlign uintptr = 1
		var hasPtrs bool
		for _, ot := range outs {
			al := uintptr(ot.Align())
			if al == 0 {
				al = 1
			}
			if al > maxAlign {
				maxAlign = al
			}
			retSize = align(retSize, al)
			retSize += ot.Size()
			if ot.Pointers() {
				hasPtrs = true
			}
		}
		if hasPtrs && align(retSize, maxAlign) > 64*goarch.PtrSize {
			call(frametype, fn, stackArgs, stackArgsSize, stackRetOffset, frameSize, regArgs)
			return
		}
	}

	llgo2ReflectcallRaw(unsafe.Pointer(frametype), fn, stackArgs, stackArgsSize, stackRetOffset, frameSize, unsafe.Pointer(regArgs))
	child := llgo2CoroTakeSusp()
	if child == nil {
		return
	}

	var retBuf unsafe.Pointer
	if len(outs) == 1 {
		if outs[0].Size() > 0 {
			retBuf = unsafe_New(outs[0])
		}
	} else if len(outs) > 1 {
		var retSize uintptr
		var maxAlign uintptr = 1
		var hasPtrs bool
		for _, ot := range outs {
			al := uintptr(ot.Align())
			if al == 0 {
				al = 1
			}
			if al > maxAlign {
				maxAlign = al
			}
			retSize = align(retSize, al)
			retSize += ot.Size()
			if ot.Pointers() {
				hasPtrs = true
			}
		}
		if retSize > 0 {
			retSize = align(retSize, maxAlign)
			if !hasPtrs {
				b := make([]byte, retSize)
				retBuf = unsafe.Pointer(&b[0])
			} else {
				var bv bitVector
				var off uintptr
				var ptrEnd uintptr
				for _, ot := range outs {
					al := uintptr(ot.Align())
					if al == 0 {
						al = 1
					}
					off = align(off, al)
					if ot.Pointers() {
						addTypeBits(&bv, off, ot)
						end := off + ot.PtrBytes
						if end > ptrEnd {
							ptrEnd = end
						}
					}
					off += ot.Size()
				}
				var bmp uint64
				nwords := uint32(ptrEnd / goarch.PtrSize)
				for w := uint32(0); w < nwords && w < 64; w++ {
					if w < bv.n && (bv.data[w/8]&(1<<(w%%8))) != 0 {
						bmp |= uint64(1) << w
					}
				}
				retBuf = llgo2AllocGC(int64(retSize), int64(ptrEnd), bmp)
			}
		}
	}

	llgo2CoroAwaitChild(child, retBuf)

	if len(outs) == 0 || retBuf == nil {
		return
	}
	var off uintptr
	for i, ot := range outs {
		al := uintptr(ot.Align())
		if al == 0 {
			al = 1
		}
		off = align(off, al)
		if ot.Size() > 0 {
			srcBase := add(retBuf, off, "reflect async ret")
			for _, st := range abid.ret.stepsForValue(i) {
				src := add(srcBase, st.offset, "reflect async ret field")
				switch st.kind {
				case abiStepStack:
					if ot.Pointers() && st.size == ot.Size() && st.offset == 0 {
						typedmemmove(ot, add(stackArgs, st.stkOff, "reflect async stack ret"), srcBase)
					} else {
						memmove(add(stackArgs, st.stkOff, "reflect async stack ret"), src, st.size)
					}
				case abiStepIntReg:
					regArgs.Ints[st.ireg] = 0
					intToReg(regArgs, st.ireg, st.size, src)
				case abiStepPointer:
					p := *(*unsafe.Pointer)(src)
					regArgs.Ints[st.ireg] = uintptr(p)
					regArgs.Ptrs[st.ireg] = p
				case abiStepFloatReg:
					floatToReg(regArgs, st.freg, st.size, src)
				}
			}
		}
		off += ot.Size()
	}
}
`, naturalStackAlign, amd64Win64)
		}
		extraImport := ""
		if isAMD64 || intRegs > 0 {
			extraImport = "\n\t\"internal/goarch\""
		}
		initSrc := fmt.Sprintf(`package reflect

import (
	"internal/abi"%s
	"unsafe"
)

//go:linkname llgo2RegisterReflectHooks C.__llgo2_register_reflect_hooks
func llgo2RegisterReflectHooks(callReflectFn, callMethodFn unsafe.Pointer)

//go:linkname llgo2CoroNoSuspendEnter C.__llgo2_coro_nosuspend_enter
func llgo2CoroNoSuspendEnter()

//go:linkname llgo2CoroNoSuspendExit C.__llgo2_coro_nosuspend_exit
func llgo2CoroNoSuspendExit()
%s%s
func llgo2CallReflectEntry(ctxt *makeFuncImpl, frame unsafe.Pointer, retValid *bool, regs *abi.RegArgs, sretBuf unsafe.Pointer) {
%s
}

func llgo2CallMethodEntry(ctxt *methodValue, frame unsafe.Pointer, retValid *bool, regs *abi.RegArgs, sretBuf unsafe.Pointer) {
%s
}

func init() {
	intArgRegs = %d
	floatArgRegs = %d
	llgo2RegisterReflectHooks(
		unsafe.Pointer(abi.FuncPCABI0(llgo2CallReflectEntry)),
		unsafe.Pointer(abi.FuncPCABI0(llgo2CallMethodEntry)),
	)
}
`, extraImport, splitExtra, amd64Extra, callReflectBody, callMethodBody, intRegs, floatRegs)
		pf.Sources = append(pf.Sources, frontend.SourceFile{
			Name: filepath.Join(dir, "llgo2_reflect_init.go"),
			Src:  initSrc,
		})
	}
	for _, name := range asmNames {
		full := filepath.Join(dir, name)
		var content string
		if ov, ok := l.Overlay[full]; ok {
			content = ov
		} else {
			data, err := os.ReadFile(full)
			if err != nil {
				return nil, err
			}
			content = string(data)
		}
		if !l.matchBuildConstraint(content) {
			forceWasmGeneric := l.Target != nil && l.Target.IsWasm() &&
				((impPath == "internal/bytealg" && (name == "compare_generic.go" || name == "indexbyte_generic.go")) ||
					(impPath == "math" && name == "floor_noasm.go"))
			if !forceWasmGeneric {
				continue
			}
		}
		pf.AsmFiles = append(pf.AsmFiles, frontend.SourceFile{Name: full, Src: content})
	}
	sort.Strings(pf.Imports)
	if len(pf.Sources) == 0 {
		return nil, fmt.Errorf("driver: no buildable Go source files in %s", dir)
	}
	pf.HasImportC = cgo.HasImportC(pf.Sources)
	pf.HasNativeFiles = hasNativeFiles
	if l.Target != nil && l.Target.GOOS == "darwin" {
		pf.DarwinFrameworks = extractDarwinFrameworks(pf.Sources)
	}
	if !hasDirOverlay && l.Exp != nil && dirMtime != 0 {
		var keptGo, keptAsm []string
		var goDigests, asmDigests []exportcache.FileDigest
		for _, sf := range pf.Sources {
			base := filepath.Base(sf.Name)
			keptGo = append(keptGo, base)
			if st, serr := os.Stat(sf.Name); serr == nil {
				sh := sha256.Sum256([]byte(sf.Src))
				goDigests = append(goDigests, exportcache.FileDigest{
					Name:  base,
					Mtime: st.ModTime().UnixNano(),
					Size:  st.Size(),
					Sha8:  hex.EncodeToString(sh[:8]),
				})
			}
		}
		for _, af := range pf.AsmFiles {
			base := filepath.Base(af.Name)
			keptAsm = append(keptAsm, base)
			if st, serr := os.Stat(af.Name); serr == nil {
				ah := sha256.Sum256([]byte(af.Src))
				asmDigests = append(asmDigests, exportcache.FileDigest{
					Name:  base,
					Mtime: st.ModTime().UnixNano(),
					Size:  st.Size(),
					Sha8:  hex.EncodeToString(ah[:8]),
				})
			}
		}
		pf.GoDigests = goDigests
		pf.AsmDigests = asmDigests
		l.Exp.PutScan(dir, l.tagFP, &exportcache.ScanEntry{
			DirMtime:         dirMtime,
			GoFiles:          keptGo,
			AsmFiles:         keptAsm,
			Imports:          pf.Imports,
			GoDigests:        goDigests,
			AsmDigests:       asmDigests,
			HasImportC:       pf.HasImportC,
			HasNativeFiles:   pf.HasNativeFiles,
			DarwinFrameworks: pf.DarwinFrameworks,
		})
	}
	return pf, nil
}

func (l *Loader) matchBuildConstraint(src string) bool {
	sc := bufio.NewScanner(strings.NewReader(src))
	var plusExprs []constraint.Expr
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "package ") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "TEXT ") || strings.HasPrefix(line, "DATA ") || strings.HasPrefix(line, "GLOBL ") {
			break
		}
		if constraint.IsGoBuild(line) {
			expr, err := constraint.Parse(line)
			if err != nil {
				return false
			}
			return expr.Eval(func(tag string) bool { return l.Tags[tag] })
		}
		if constraint.IsPlusBuild(line) {
			if expr, err := constraint.Parse(line); err == nil {
				plusExprs = append(plusExprs, expr)
			}
		}
	}
	for _, expr := range plusExprs {
		if !expr.Eval(func(tag string) bool { return l.Tags[tag] }) {
			return false
		}
	}
	return true
}

func (l *Loader) matchFilenameOSArch(name string) bool {
	base := strings.TrimSuffix(name, filepath.Ext(name))
	parts := strings.Split(base, "_")
	if len(parts) < 2 {
		return true
	}
	last := parts[len(parts)-1]
	prev := ""
	if len(parts) >= 3 {
		prev = parts[len(parts)-2]
	}
	if knownOS[prev] && knownArch[last] {
		return l.Tags[prev] && last == l.Target.GOARCH
	}
	if knownOS[last] {
		return l.Tags[last]
	}
	if knownArch[last] {
		return last == l.Target.GOARCH
	}
	return true
}

func (l *Loader) stdGoVersion() string {
	if l.GOROOT != "" {
		if data, err := os.ReadFile(filepath.Join(l.GOROOT, "VERSION")); err == nil {
			line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
			if strings.HasPrefix(line, "go") {
				return normalizeGoVer(line)
			}
		}
	}
	return "go1.27"
}

var knownOS = map[string]bool{
	"aix": true, "android": true, "darwin": true, "dragonfly": true,
	"freebsd": true, "hurd": true, "illumos": true, "ios": true,
	"js": true, "linux": true, "nacl": true, "netbsd": true,
	"openbsd": true, "plan9": true, "solaris": true, "wasip1": true,
	"windows": true, "zos": true,
}

var knownArch = map[string]bool{
	"386": true, "amd64": true, "arm": true, "arm64": true,
	"loong64": true, "mips": true, "mips64": true, "mips64le": true,
	"mipsle": true, "ppc64": true, "ppc64le": true, "riscv": true,
	"riscv64": true, "s390x": true, "sparc64": true, "wasm": true,
}
