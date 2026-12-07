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

	"github.com/xgo-dev/llgo2/driver/cgo"
	"github.com/xgo-dev/llgo2/driver/exportcache"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/target"
)

// ModuleInfo holds parsed metadata from a user go.mod file (and any active go.work workspace).
type ModuleInfo struct {
	RootDir     string
	Module      string
	GoVersion   string // Normalized "go1.xx", e.g. "go1.24"
	WorkModules []*ModuleInfo
	Replaces    map[string]string // module path -> local replacement dir
	Requires    map[string]string // module path -> version (for GOMODCACHE lookup)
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
// enclosing go.work workspace modules starting from dir/go.mod.
func ParseGoMod(dir string) (*ModuleInfo, error) {
	info, err := parseGoModFile(dir)
	if err != nil {
		return nil, err
	}
	loadGoWork(info)
	return info, nil
}

func parseGoModFile(dir string) (*ModuleInfo, error) {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	p := filepath.Join(dir, "go.mod")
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
	var useDirs []string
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
			parseReplaceSpec(workDir, line, info.Replaces, info.ModReplaces)
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			switch fields[0] {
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
					parseReplaceSpec(workDir, strings.TrimSpace(strings.TrimPrefix(line, "replace")), info.Replaces, info.ModReplaces)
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
		for k, v := range wm.Requires {
			if _, ok := info.Requires[k]; !ok {
				info.Requires[k] = v
			}
		}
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

func normalizeGoVer(v string) string {
	v = strings.TrimPrefix(v, "go")
	parts := strings.Split(v, ".")
	if len(parts) >= 2 {
		return "go" + parts[0] + "." + parts[1]
	}
	return "go" + v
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
	if spec.Embedded || !plan9AsmArchSupported(spec.GOARCH) || spec.GOARCH == "wasm" {
		tags["purego"] = true
		tags["math_big_pure_go"] = true
	}
	if spec.GOOS == "darwin" || spec.GOOS == "linux" || spec.GOOS == "freebsd" {
		tags["unix"] = true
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
	if entryRel != "" && entryRel != "." {
		clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(entryRel)), "./")
		if clean != "." && clean != "" {
			entryImport = l.Mod.Module + "/" + clean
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
	// On freestanding Wasm/Embedded targets, llgo2_wasm_rt.c provides weak
	// runtime.map* directly, so do not force GOROOT runtime unless explicitly imported.
	isFreestanding := l.Target != nil && (l.Target.IsWasm() || l.Target.Embedded)
	if l.GOROOT != "" && loaded["runtime"] == nil && !isFreestanding {
		needRuntime := l.ForceRuntime
		for _, pf := range order {
			if needRuntime {
				break
			}
			if pf.IsStd {
				needRuntime = true
				break
			}
			if pf.EnsureSources() == nil && sourcesUseMap(pf.Sources) {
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
		switch strings.ToLower(filepath.Ext(name)) {
		case ".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".h", ".hpp", ".S":
			hasNativeFiles = true
		}
		if strings.HasSuffix(name, ".go") {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			if !l.matchFilenameOSArch(name) {
				continue
			}
			goNames = append(goNames, name)
		} else if strings.HasSuffix(name, ".s") && plan9AsmArchSupported(l.Target.GOARCH) {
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
			continue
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
		amd64SysV := l.Target.GOARCH == "amd64" && l.Target.GOOS != "windows"
		if amd64SysV {
			intRegs, floatRegs = 6, 8
			for i := range pf.Sources {
				if filepath.Base(pf.Sources[i].Name) == "abi.go" {
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, "func newAbiDesc(", "func origNewAbiDesc(", 1)
				}
			}
		} else if l.Target.GOARCH == "amd64" {
			intRegs, floatRegs = 4, 4
		} else if l.Target.IsWasm() {
			intRegs, floatRegs = 0, 0
		}
		amd64Extra := ""
		callReflectBody := `	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	callReflect(ctxt, frame, retValid, regs)`
		callMethodBody := `	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	callMethod(ctxt, frame, retValid, regs)`
		if amd64SysV {
			// On x86-64 SysV ABI, LLVM RetCC_X86_64_C returns at most 3 int regs
			// (%rax,%rdx,%rcx) and 2 float regs (%xmm0,%xmm1). Any larger return
			// uses a hidden sret pointer in %rdi (slot 0), shifting integer args
			// into %rsi..%r9 (slots 1..5) and placing all results contiguously at
			// *(%rdi) = stackArgs + retOffset.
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
	in.iregs = 1 // reserve %rdi (ireg 0) for LLVM hidden sret pointer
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
		stkStep := in.addArg(arg)
		if stkStep != nil {
			addTypeBits(stackPtrs, stkStep.stkOff, arg)
		} else {
			spill = align(spill, uintptr(arg.Align()))
			spill += arg.Size()
			for _, st := range in.stepsForValue(len(in.valueStart) - 1) {
				if st.kind == abiStepPointer {
					inRegPtrs.Set(st.ireg)
				}
			}
		}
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

func llgo2DispatchAMD64SRet(abid abiDesc, frame unsafe.Pointer, retValid *bool, regs *abi.RegArgs, invoke func(unsafe.Pointer)) {
	if abid.ret.stackBytes == 0 {
		invoke(frame)
		return
	}
	sretBuf := unsafe.Pointer(regs.Ints[0])
	total := abid.retOffset + abid.ret.stackBytes
	buf := make([]byte, total)
	if abid.stackCallArgsSize > 0 && frame != nil {
		copy(buf[:abid.stackCallArgsSize], unsafe.Slice((*byte)(frame), abid.stackCallArgsSize))
	}
	invoke(unsafe.Pointer(&buf[0]))
	if *retValid && sretBuf != nil {
		copy(unsafe.Slice((*byte)(sretBuf), abid.ret.stackBytes), buf[abid.retOffset:total])
	}
	regs.Ints[0] = uintptr(sretBuf)
}
`
			callReflectBody = `	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	_, _, abid := funcLayout(ctxt.ftyp, nil)
	llgo2DispatchAMD64SRet(abid, frame, retValid, regs, func(f unsafe.Pointer) {
		callReflect(ctxt, f, retValid, regs)
	})`
			callMethodBody = `	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	_, ftyp, _ := methodReceiver("call", ctxt.rcvr, ctxt.method)
	_, _, abid := funcLayout(ftyp, nil)
	llgo2DispatchAMD64SRet(abid, frame, retValid, regs, func(f unsafe.Pointer) {
		callMethod(ctxt, f, retValid, regs)
	})`
		}
		extraImport := ""
		if amd64SysV {
			extraImport = "\n\t\"internal/goarch\""
		}
		initSrc := fmt.Sprintf(`package reflect

import (
	"internal/abi"%s
	"unsafe"
)

//go:linkname llgo2RegisterReflectHooks C.__llgo2_register_reflect_hooks
func llgo2RegisterReflectHooks(callReflectFn, callMethodFn unsafe.Pointer)
%s
func llgo2CallReflectEntry(ctxt *makeFuncImpl, frame unsafe.Pointer, retValid *bool, regs *abi.RegArgs) {
%s
}

func llgo2CallMethodEntry(ctxt *methodValue, frame unsafe.Pointer, retValid *bool, regs *abi.RegArgs) {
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
`, extraImport, amd64Extra, callReflectBody, callMethodBody, intRegs, floatRegs)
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
			continue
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
