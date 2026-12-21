// Package cgo implements classic cgo (`go tool cgo`) and Go 1.28 experimental
// `cgo -binding` (`_cgo_gotypes.go` + `_cgo_trampolines.s`) preprocessing for
// llgo2, parsing #cgo directives, fingerprinting headers via driver/native, and
// returning ready-to-compile Go sources, Plan 9 .s files, C object files, and
// linker flags.
package cgo

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/driver/native"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// Mode selects how `import "C"` packages are lowered.
type Mode uint8

const (
	// ModeClassic invokes `go tool cgo` (classic _cgo_gotypes.go + *.cgo2.c).
	ModeClassic Mode = iota
	// ModeBindings invokes Go 1.28 `go tool cgo -binding` (_cgo_gotypes.go + _cgo_trampolines.s).
	ModeBindings
)

// Directives holds parsed #cgo flags from a package's import "C" preambles.
type Directives struct {
	CFLAGS     []string
	CPPFLAGS   []string
	CXXFLAGS   []string
	LDFLAGS    []string
	PkgConfig  []string
	NoEscape   map[string]bool
	NoCallback map[string]bool
}

// Request describes one package requiring cgo preprocessing.
type Request struct {
	PkgPath     string
	PkgDir      string
	GOROOT      string
	Target      *target.Spec
	Sources     []frontend.SourceFile
	CacheDir    string
	TempDir     string
	Mode        Mode
	EnableLTO   bool
	EnableFence bool // Whole-program HasCCallback: emit per-site unwind fences in *.cgo2.c
}

// Result contains the cgo-lowered artifacts ready for llgo2's normal Go + Plan 9 .s + linker pipeline.
type Result struct {
	GoSources  []frontend.SourceFile // Rewritten .go files (non-cgo + _cgo_gotypes.go + *.cgo1.go)
	AsmFiles   []frontend.SourceFile // Generated Plan 9 .s files (e.g. _cgo_trampolines.s in Go 1.28 bindings mode)
	ObjFiles   []string              // Compiled C wrapper .o files (classic mode)
	ExtraFlags []string              // Linker flags from #cgo LDFLAGS / pkg-config
}

// cgoExportHasCallbacks reports whether cmd/cgo's generated _cgo_export.c
// actually defines at least one //export Go callback trampoline (as opposed to
// the boilerplate `extern void crosscall2(...)` prototype emitted for every
// cgo package even when zero //export functions exist).
func cgoExportHasCallbacks(src string) bool {
	return strings.Contains(src, "crosscall2(_cgoexp_") || strings.Contains(src, "_cgoexp_")
}

// HasImportC reports whether any source file in sources imports pseudo-package "C".
func HasImportC(sources []frontend.SourceFile) bool {
	for _, sf := range sources {
		if fileImportsC(sf.Src) {
			return true
		}
	}
	return false
}

func fileImportsC(src string) bool {
	if !strings.Contains(src, `"C"`) {
		return false
	}
	fset := token.NewFileSet()
	if f, err := parser.ParseFile(fset, "", src, parser.ImportsOnly); err == nil && f != nil {
		for _, imp := range f.Imports {
			if imp.Path != nil && imp.Path.Value == `"C"` {
				return true
			}
		}
		return false
	}
	for _, line := range strings.Split(src, "\n") {
		t := strings.TrimSpace(line)
		if t == `import "C"` || strings.HasPrefix(t, `import "C" `) || strings.HasPrefix(t, `import "C"//`) || t == `"C"` {
			return true
		}
	}
	return false
}

// ParseDirectives extracts #cgo CFLAGS/CPPFLAGS/LDFLAGS/pkg-config directives
// matching target spec (GOOS/GOARCH) from Go source files importing "C".
func ParseDirectives(sources []frontend.SourceFile, spec *target.Spec) Directives {
	var d Directives
	goos, goarch := "", ""
	if spec != nil {
		goos, goarch = spec.GOOS, spec.GOARCH
	}
	for _, sf := range sources {
		if !fileImportsC(sf.Src) {
			continue
		}
		inBlockComment := false
		for _, line := range strings.Split(sf.Src, "\n") {
			t := strings.TrimSpace(line)
			if inBlockComment {
				if endIdx := strings.Index(t, "*/"); endIdx >= 0 {
					inBlockComment = false
					t = t[:endIdx]
				}
				t = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(t), "*"))
			} else if strings.HasPrefix(t, "//") {
				t = strings.TrimSpace(strings.TrimPrefix(t, "//"))
			} else if idx := strings.Index(t, "/*"); idx >= 0 {
				rest := t[idx+2:]
				if endIdx := strings.Index(rest, "*/"); endIdx >= 0 {
					t = rest[:endIdx]
				} else {
					inBlockComment = true
					t = rest
				}
				t = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(t), "*"))
			} else {
				continue
			}
			if !strings.HasPrefix(t, "#cgo ") {
				continue
			}
			rest := strings.TrimSpace(strings.TrimPrefix(t, "#cgo "))
			// Handle colon-less Go 1.21+ `#cgo noescape <fn>` and `#cgo nocallback <fn>`.
			if fields := strings.Fields(rest); len(fields) >= 2 && (fields[0] == "noescape" || fields[0] == "nocallback") {
				if fields[0] == "noescape" {
					if d.NoEscape == nil {
						d.NoEscape = make(map[string]bool)
					}
					d.NoEscape[fields[1]] = true
				} else {
					if d.NoCallback == nil {
						d.NoCallback = make(map[string]bool)
					}
					d.NoCallback[fields[1]] = true
				}
				continue
			}
			colon := strings.IndexByte(rest, ':')
			if colon <= 0 {
				continue
			}
			lhs := strings.Fields(rest[:colon])
			val := strings.TrimSpace(rest[colon+1:])
			if len(lhs) == 0 || val == "" {
				continue
			}
			key := lhs[len(lhs)-1]
			if len(lhs) > 1 && !matchCgoCond(lhs[:len(lhs)-1], goos, goarch) {
				continue
			}
			switch key {
			case "CFLAGS":
				d.CFLAGS = append(d.CFLAGS, strings.Fields(val)...)
			case "CPPFLAGS":
				d.CPPFLAGS = append(d.CPPFLAGS, strings.Fields(val)...)
			case "CXXFLAGS":
				d.CXXFLAGS = append(d.CXXFLAGS, strings.Fields(val)...)
			case "LDFLAGS":
				d.LDFLAGS = append(d.LDFLAGS, strings.Fields(val)...)
			case "pkg-config":
				d.PkgConfig = append(d.PkgConfig, strings.Fields(val)...)
			}
		}
	}
	return d
}

func matchCgoCond(conds []string, goos, goarch string) bool {
	// Simplified cgo build-constraint check matching GOOS/GOARCH/unix/!tag.
	for _, tok := range conds {
		for _, part := range strings.Split(tok, ",") {
			neg := strings.HasPrefix(part, "!")
			tag := strings.TrimPrefix(part, "!")
			matched := tag == goos || tag == goarch ||
				(tag == "unix" && (goos == "darwin" || goos == "linux" || goos == "freebsd"))
			if neg {
				matched = !matched
			}
			if !matched {
				return false
			}
		}
	}
	return true
}

// Process runs `go tool cgo` (classic or Go 1.28 `-binding`) for a package
// importing "C", compiles generated C wrappers via driver/native, and returns
// the resulting Go sources, Plan 9 .s files, .o objects, and linker flags.
func Process(req Request) (*Result, error) {
	if req.PkgDir != "" {
		if abs, err := filepath.Abs(req.PkgDir); err == nil {
			req.PkgDir = abs
		}
	}
	dirs := ParseDirectives(req.Sources, req.Target)

	var cgoFiles []string
	var plainGo []frontend.SourceFile
	for _, sf := range req.Sources {
		if fileImportsC(sf.Src) {
			cgoFiles = append(cgoFiles, sf.Name)
		} else {
			plainGo = append(plainGo, sf)
		}
	}
	if len(cgoFiles) == 0 {
		return &Result{GoSources: req.Sources}, nil
	}

	// Expand ${SRCDIR}, pkg-config, and CGO_CFLAGS/CGO_CPPFLAGS/CGO_LDFLAGS env vars.
	expandSrc := func(flags []string) []string {
		out := make([]string, 0, len(flags))
		for _, fl := range flags {
			if req.PkgDir != "" && strings.Contains(fl, "${SRCDIR}") {
				fl = strings.ReplaceAll(fl, "${SRCDIR}", req.PkgDir)
			}
			out = append(out, fl)
		}
		return out
	}
	cflags := append(expandSrc(dirs.CPPFLAGS), expandSrc(dirs.CFLAGS)...)
	if envCpp := strings.Fields(os.Getenv("CGO_CPPFLAGS")); len(envCpp) > 0 {
		cflags = append(cflags, envCpp...)
	}
	if envC := strings.Fields(os.Getenv("CGO_CFLAGS")); len(envC) > 0 {
		cflags = append(cflags, envC...)
	}
	cxxflags := append(expandSrc(dirs.CPPFLAGS), expandSrc(dirs.CXXFLAGS)...)
	if envCpp := strings.Fields(os.Getenv("CGO_CPPFLAGS")); len(envCpp) > 0 {
		cxxflags = append(cxxflags, envCpp...)
	}
	if envCxx := strings.Fields(os.Getenv("CGO_CXXFLAGS")); len(envCxx) > 0 {
		cxxflags = append(cxxflags, envCxx...)
	}
	ldflags := expandSrc(dirs.LDFLAGS)
	if len(dirs.PkgConfig) > 0 {
		pcArgs := append([]string{"--cflags"}, dirs.PkgConfig...)
		if out, err := exec.Command("pkg-config", pcArgs...).Output(); err == nil {
			pcC := strings.Fields(string(out))
			cflags = append(cflags, pcC...)
			cxxflags = append(cxxflags, pcC...)
		}
		plArgs := append([]string{"--libs"}, dirs.PkgConfig...)
		if out, err := exec.Command("pkg-config", plArgs...).Output(); err == nil {
			pcL := strings.Fields(string(out))
			ldflags = append(ldflags, pcL...)
			if req.Target != nil && (req.Target.GOOS == "darwin" || req.Target.GOOS == "linux") {
				for _, fl := range pcL {
					if strings.HasPrefix(fl, "-L") && len(fl) > 2 {
						ldflags = append(ldflags, "-Wl,-rpath,"+fl[2:])
					}
				}
			}
		}
	}

	targetOS := ""
	targetFP := "host"
	if req.Target != nil {
		targetOS = req.Target.GOOS
		targetFP = req.Target.Fingerprint()
	}

	goBin := "go"
	if req.GOROOT != "" {
		cand := filepath.Join(req.GOROOT, "bin", "go")
		if _, err := os.Stat(cand); err == nil {
			goBin = cand
		}
	}

	runCgo := func(dstDir string) (fallback *Result, err error) {
		args := []string{"tool", "cgo", "-objdir", dstDir}
		if req.Mode == ModeBindings {
			args = append(args, "-binding")
		}
		args = append(args, "--")
		args = append(args, cflags...)
		for _, f := range cgoFiles {
			rel, relErr := filepath.Rel(req.PkgDir, f)
			if relErr != nil {
				rel = f
			}
			args = append(args, rel)
		}
		cmd := exec.Command(goBin, args...)
		cmd.Dir = req.PkgDir
		if out, runErr := cmd.CombinedOutput(); runErr != nil {
			if req.Mode == ModeBindings && isUnsupportedBindingFlag(string(out)) {
				fb, fbErr := preprocessBindingsFallback(req, cgoFiles, plainGo, ldflags)
				return fb, fbErr
			}
			return nil, fmt.Errorf("cgo: %s failed: %v\n%s", strings.Join(args, " "), runErr, string(out))
		}
		// ADR-09: Augment generated *.cgo2.c files with direct C-ABI entry points
		// BEFORE publishing dstDir so cached cgo directories are immutable and
		// never mutated concurrently by sibling build processes.
		ents, rdErr := os.ReadDir(dstDir)
		if rdErr != nil {
			return nil, rdErr
		}
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			if strings.HasSuffix(e.Name(), ".cgo2.c") {
				cp := filepath.Join(dstDir, e.Name())
				raw, rErr := os.ReadFile(cp)
				if rErr != nil {
					return nil, rErr
				}
				aug, _ := RewriteCgo2CWithOptions(string(raw), req.EnableFence, dirs.NoCallback)
				if aug != string(raw) {
					if wErr := os.WriteFile(cp, []byte(aug), 0o644); wErr != nil {
						return nil, wErr
					}
				}
			} else if e.Name() == "_cgo_export.c" {
				cp := filepath.Join(dstDir, e.Name())
				raw, rErr := os.ReadFile(cp)
				if rErr != nil {
					return nil, rErr
				}
				s := string(raw)
				const marker = "\n/* llgo2-c-fence-ctor-v2 */\n"
				if cgoExportHasCallbacks(s) && !strings.Contains(s, marker) {
					s += marker +
						"extern void __llgo2_c_fence_enable(void);\n" +
						"__attribute__((constructor)) static void _llgo2_cgo_enable_fence_ctor(void) { __llgo2_c_fence_enable(); }\n"
					if wErr := os.WriteFile(cp, []byte(s), 0o644); wErr != nil {
						return nil, wErr
					}
				}
			}
		}
		return nil, nil
	}

	objDir := req.TempDir
	if req.CacheDir != "" {
		if err := os.MkdirAll(req.CacheDir, 0o755); err != nil {
			return nil, err
		}
		h := sha256.New()
		fmt.Fprintf(h, "cgo-v9\n%s\nmode=%d\nfence=%v\ntarget=%s\ngoroot=%s\n%s\n", req.PkgPath, req.Mode, req.EnableFence, targetFP, req.GOROOT, strings.Join(cflags, " "))
		if req.EnableFence && len(dirs.NoCallback) > 0 {
			ncNames := make([]string, 0, len(dirs.NoCallback))
			for name := range dirs.NoCallback {
				ncNames = append(ncNames, name)
			}
			sort.Strings(ncNames)
			fmt.Fprintf(h, "nocb=%s\n", strings.Join(ncNames, ","))
		}
		for _, sf := range req.Sources {
			sh := sha256.Sum256([]byte(sf.Src))
			fmt.Fprintf(h, "%s:%x\n", filepath.Base(sf.Name), sh[:8])
		}
		// Include sibling package header files so editing a local .h invalidates cache.
		if req.PkgDir != "" {
			if pkgEnts, rerr := os.ReadDir(req.PkgDir); rerr == nil {
				var hdrs []string
				for _, e := range pkgEnts {
					if !e.IsDir() && strings.HasSuffix(e.Name(), ".h") {
						hdrs = append(hdrs, e.Name())
					}
				}
				sort.Strings(hdrs)
				for _, name := range hdrs {
					if data, rerr := os.ReadFile(filepath.Join(req.PkgDir, name)); rerr == nil {
						sh := sha256.Sum256(data)
						fmt.Fprintf(h, "hdr:%s:%x\n", name, sh[:8])
					}
				}
			}
		}
		objDir = filepath.Join(req.CacheDir, "cgo_"+hex.EncodeToString(h.Sum(nil))[:20])
		doneMarker := filepath.Join(objDir, ".cgo_done")
		if _, err := os.Stat(doneMarker); err != nil {
			workDir, mErr := os.MkdirTemp(req.CacheDir, "cgo_tmp_*")
			if mErr != nil {
				return nil, mErr
			}
			fb, runErr := runCgo(workDir)
			if runErr != nil || fb != nil {
				_ = os.RemoveAll(workDir)
				return fb, runErr
			}
			if wErr := os.WriteFile(filepath.Join(workDir, ".cgo_done"), []byte("ok\n"), 0o644); wErr != nil {
				_ = os.RemoveAll(workDir)
				return nil, wErr
			}
			if renErr := os.Rename(workDir, objDir); renErr != nil {
				if _, statErr := os.Stat(doneMarker); statErr == nil {
					// Another concurrent process atomically published objDir first.
					_ = os.RemoveAll(workDir)
				} else {
					// Fallback: use our private workDir for this invocation.
					objDir = workDir
					defer os.RemoveAll(workDir)
				}
			}
		}
	} else {
		if objDir == "" {
			var err error
			objDir, err = os.MkdirTemp("", "llgo2-cgo-*")
			if err != nil {
				return nil, err
			}
		}
		if err := os.MkdirAll(objDir, 0o755); err != nil {
			return nil, err
		}
		if fb, err := runCgo(objDir); err != nil || fb != nil {
			return fb, err
		}
	}

	entries, err := os.ReadDir(objDir)
	if err != nil {
		return nil, err
	}
	var goGen, asmGen, cGen []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		full := filepath.Join(objDir, name)
		switch {
		case name == "_cgo_gotypes.go" || strings.HasSuffix(name, ".cgo1.go"):
			goGen = append(goGen, full)
		case strings.HasSuffix(name, ".s"):
			// Includes Go 1.28 _cgo_trampolines.s (which go list -compiled omits)!
			asmGen = append(asmGen, full)
		case name == "_cgo_export.c" || strings.HasSuffix(name, ".cgo2.c") || name == "gcc_util.c":
			cGen = append(cGen, full)
		}
	}
	sort.Strings(goGen)
	sort.Strings(asmGen)
	sort.Strings(cGen)

	// Reconstruct directMap from the (already rewritten) *.cgo2.c files read-only,
	// and detect whether _cgo_export.c defines any //export callbacks (crosscall2).
	directMap := make(map[string]DirectCgoFunc)
	hasCgoExport := false
	for _, cp := range cGen {
		if filepath.Base(cp) == "_cgo_export.c" {
			if raw, err := os.ReadFile(cp); err == nil && cgoExportHasCallbacks(string(raw)) {
				hasCgoExport = true
			}
			continue
		}
		if !strings.HasSuffix(cp, ".cgo2.c") {
			continue
		}
		raw, err := os.ReadFile(cp)
		if err != nil {
			return nil, err
		}
		_, funcs := RewriteCgo2CWithOptions(string(raw), req.EnableFence, dirs.NoCallback)
		for sym, info := range funcs {
			directMap[sym] = info
		}
	}

	res := &Result{
		GoSources:  append([]frontend.SourceFile(nil), plainGo...),
		ExtraFlags: ldflags,
	}
	for _, p := range goGen {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		src := string(data)
		if filepath.Base(p) == "_cgo_gotypes.go" {
			src = RewriteGotypesDirect(src, directMap, dirs)
			if hasCgoExport {
				src += "\n//go:linkname _llgo2_register_cgo_cb_tramp runtime.__llgo2_register_cgo_cb_tramp\n" +
					"func _llgo2_register_cgo_cb_tramp()\n" +
					"func init() { _llgo2_register_cgo_cb_tramp() }\n"
			}
		} else if strings.HasSuffix(p, ".cgo1.go") {
			// _cgo_export.c defines the exported C trampoline symbol; keep the
			// Go implementation under its normal Go symbol so they do not collide,
			// and prevent inlining into _cgoexp_* so stack traces preserve the
			// exported Go function's exact symbol and file:line.
			src = strings.ReplaceAll(src, "\n//export ", "\n//go:noinline\n// cgo-exported ")
			if strings.HasPrefix(src, "//export ") {
				src = "//go:noinline\n// cgo-exported " + strings.TrimPrefix(src, "//export ")
			}
			src = RewriteCgo1Go(src)
		}
		res.GoSources = append(res.GoSources, frontend.SourceFile{Name: p, Src: src})
	}
	for _, p := range asmGen {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		res.AsmFiles = append(res.AsmFiles, frontend.SourceFile{Name: p, Src: string(data)})
	}

	cFlags := append([]string{"-O2", "-I" + objDir, "-I" + req.PkgDir}, cflags...)
	if req.Target == nil || (!req.Target.IsWasm() && !req.Target.Embedded) {
		if req.Target != nil && req.Target.GOOS == "windows" {
			cFlags = append(cFlags, "-fno-omit-frame-pointer", "-mno-omit-leaf-frame-pointer")
		} else {
			cFlags = append(cFlags, "-funwind-tables", "-fexceptions", "-fno-omit-frame-pointer", "-mno-omit-leaf-frame-pointer")
		}
	}
	if req.EnableLTO {
		cFlags = append([]string{"-flto=thin"}, cFlags...)
	}
	for _, cp := range cGen {
		obj, _, err := native.CompileUnit(native.CompileRequest{
			WorkDir:    req.PkgDir,
			SourcePath: cp,
			Flags:      cFlags,
			TargetOS:   targetOS,
			TargetFP:   targetFP,
			CacheDir:   req.CacheDir,
			TempDir:    objDir,
		})
		if err != nil {
			return nil, err
		}
		res.ObjFiles = append(res.ObjFiles, obj)
	}

	// Auto-compile standalone sibling native files (.c/.cc/.cpp/.cxx/.m/.mm/.S/.asm)
	// in the same package directory (matching GOOS/GOARCH suffixes + //go:build tags).
	siblingNative := native.DiscoverSiblingFiles(req.PkgDir, req.Target)
	hasCXX := false
	for _, cp := range siblingNative {
		flagsForFile := cFlags
		if native.IsCXXSourcePath(cp) {
			hasCXX = true
			flagsForFile = append([]string{"-O2", "-I" + objDir, "-I" + req.PkgDir}, cxxflags...)
			if req.Target == nil || (!req.Target.IsWasm() && !req.Target.Embedded) {
				if req.Target != nil && req.Target.GOOS == "windows" {
					flagsForFile = append(flagsForFile, "-fno-omit-frame-pointer", "-mno-omit-leaf-frame-pointer")
				} else {
					flagsForFile = append(flagsForFile, "-funwind-tables", "-fexceptions", "-fno-omit-frame-pointer", "-mno-omit-leaf-frame-pointer")
				}
			}
			if req.EnableLTO {
				flagsForFile = append([]string{"-flto=thin"}, flagsForFile...)
			}
		}
		obj, _, err := native.CompileUnit(native.CompileRequest{
			WorkDir:    req.PkgDir,
			SourcePath: cp,
			Flags:      flagsForFile,
			TargetOS:   targetOS,
			TargetFP:   targetFP,
			CacheDir:   req.CacheDir,
			TempDir:    objDir,
		})
		if err != nil {
			return nil, err
		}
		res.ObjFiles = append(res.ObjFiles, obj)
	}
	if hasCXX && req.Target != nil && !req.Target.IsWasm() && !req.Target.Embedded {
		res.ExtraFlags = append(res.ExtraFlags, "-lc++")
	}
	return res, nil
}
