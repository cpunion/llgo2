package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/target"
)

// splitQuotedFlags parses GOFLAGS into individual flag tokens, matching Go's
// quoted.Split rules (single quotes, double quotes, and backslash escapes).
func splitQuotedFlags(s string) ([]string, error) {
	var args []string
	var buf strings.Builder
	hasToken := false
	inSingle := false
	inDouble := false
	escaped := false

	for _, r := range s {
		if escaped {
			buf.WriteRune(r)
			hasToken = true
			escaped = false
			continue
		}
		if inSingle {
			if r == '\'' {
				inSingle = false
			} else {
				buf.WriteRune(r)
			}
			hasToken = true
			continue
		}
		if inDouble {
			switch r {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			default:
				buf.WriteRune(r)
			}
			hasToken = true
			continue
		}
		switch {
		case r == '\\':
			escaped = true
			hasToken = true
		case r == '\'':
			inSingle = true
			hasToken = true
		case r == '"':
			inDouble = true
			hasToken = true
		case unicode.IsSpace(r):
			if hasToken {
				args = append(args, buf.String())
				buf.Reset()
				hasToken = false
			}
		default:
			buf.WriteRune(r)
			hasToken = true
		}
	}
	if escaped || inSingle || inDouble {
		return nil, fmt.Errorf("invalid quoted string in GOFLAGS: %q", s)
	}
	if hasToken {
		args = append(args, buf.String())
	}
	return args, nil
}

// extractPreDirFlag handles Go's pre-flag `-C dir` / `-C=dir`, returning the
// target directory (or "") and remaining args.
func extractPreDirFlag(args []string) (dir string, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "-C" {
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("-C requires a directory argument")
			}
			dir = args[i+1]
			rest = append(append([]string(nil), args[:i]...), args[i+2:]...)
			return dir, rest, nil
		}
		if strings.HasPrefix(a, "-C=") {
			dir = strings.TrimPrefix(a, "-C=")
			rest = append(append([]string(nil), args[:i]...), args[i+1:]...)
			return dir, rest, nil
		}
		if !strings.HasPrefix(a, "-") {
			break
		}
	}
	return "", args, nil
}

// prependGOFLAGS prepends flags parsed from GOFLAGS before explicit CLI args
// so explicit command-line flags override GOFLAGS cleanly.
func prependGOFLAGS(cliArgs []string) ([]string, error) {
	raw := strings.TrimSpace(os.Getenv("GOFLAGS"))
	if raw == "" {
		return cliArgs, nil
	}
	gf, err := splitQuotedFlags(raw)
	if err != nil {
		return nil, err
	}
	if len(gf) == 0 {
		return cliArgs, nil
	}
	out := make([]string, 0, len(gf)+len(cliArgs))
	out = append(out, gf...)
	out = append(out, cliArgs...)
	return out, nil
}

// loadOverlayFile parses a Go `-overlay` JSON file (`{"Replace":{"orig":"repl"}}`)
// into an absolute-path -> source-content map for driver.Loader.
func loadOverlayFile(path string) (map[string]string, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	var spec struct {
		Replace map[string]string `json:"Replace"`
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read -overlay %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("parse -overlay %s: %w", path, err)
	}
	if len(spec.Replace) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(spec.Replace))
	for orig, repl := range spec.Replace {
		absOrig := orig
		if a, err := filepath.Abs(orig); err == nil {
			absOrig = a
		}
		var content string
		if repl != "" {
			data, rerr := os.ReadFile(repl)
			if rerr != nil {
				return nil, fmt.Errorf("read overlay replacement %s -> %s: %w", orig, repl, rerr)
			}
			content = string(data)
		}
		out[absOrig] = content
		if realDir, serr := filepath.EvalSymlinks(filepath.Dir(absOrig)); serr == nil {
			realOrig := filepath.Join(realDir, filepath.Base(absOrig))
			if realOrig != absOrig {
				out[realOrig] = content
			}
		}
	}
	return out, nil
}

// expandPackagePattern expands Go `./...` / `pkg/...` patterns into package directories
// relative to workDir (or returns `[pattern]` unchanged when not ending in `...`).
func expandPackagePattern(workDir, pattern string, includeTestsOnly bool) ([]string, error) {
	if pattern != "..." && pattern != "./..." && !strings.HasSuffix(pattern, "/...") {
		return []string{pattern}, nil
	}
	baseRel := strings.TrimSuffix(pattern, "...")
	baseRel = strings.TrimSuffix(baseRel, "/")
	if baseRel == "" || baseRel == "." {
		baseRel = "."
	}
	baseAbs := filepath.Clean(filepath.Join(workDir, filepath.FromSlash(baseRel)))
	st, err := os.Stat(baseAbs)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("cannot match %q: %w", pattern, err)
	}
	var pkgDirs []string
	err = filepath.WalkDir(baseAbs, func(path string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if !d.IsDir() {
			return nil
		}
		name := d.Name()
		if path != baseAbs {
			if name == "vendor" || name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir
			}
			// Do not cross nested module boundaries (matching `go` pattern rules).
			if _, serr := os.Stat(filepath.Join(path, "go.mod")); serr == nil {
				return filepath.SkipDir
			}
		}
		ents, rerr := os.ReadDir(path)
		if rerr != nil {
			return nil
		}
		hasProdGo := false
		hasTestGo := false
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
				continue
			}
			if strings.HasSuffix(e.Name(), "_test.go") {
				hasTestGo = true
			} else {
				hasProdGo = true
			}
		}
		if hasProdGo || (includeTestsOnly && hasTestGo) {
			pkgDirs = append(pkgDirs, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(pkgDirs)
	if len(pkgDirs) == 0 {
		return nil, fmt.Errorf("pattern %q matched no packages", pattern)
	}
	return pkgDirs, nil
}

func collectLLGO2EnvMap() map[string]string {
	m := map[string]string{}
	if goBin, err := findRealGoTool(); err == nil {
		cmd := exec.Command(goBin, "env", "-json")
		cmd.Env = passthroughEnv()
		if out, err := cmd.Output(); err == nil {
			_ = json.Unmarshal(out, &m)
		}
	}
	root := resolveLLGO2RootDir()
	cache := resolveCacheDir()
	m["LLGO2_ROOT"] = root
	m["LLGO2_CACHE"] = cache
	m["LLGO_ROOT"] = root
	m["LLGO_BUILD_CACHE"] = cache
	m["LLGO_LLVM_VERSION"] = detectLLVMVersion()
	if root != "" {
		m["LLGO2_TARGETS_DIR"] = filepath.Join(root, "targets")
		m["LLGO_TARGETS_DIR"] = filepath.Join(root, "targets")
	}
	if m["GOVERSION"] == "" {
		m["GOVERSION"] = "go1.27"
	}
	return m
}

func lookupEnvVar(m map[string]string, k string) string {
	if v, ok := m[k]; ok {
		return v
	}
	if v := os.Getenv(k); v != "" {
		return v
	}
	return ""
}

func hasLLGo2RuntimeLayout(dir string) bool {
	if dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, "runtime", "c", "llgo2_rt.c"))
	return err == nil
}

func resolveLLGO2RootDir() string {
	if r := os.Getenv("LLGO2_ROOT"); r != "" {
		return r
	}
	if wd, err := os.Getwd(); err == nil && hasLLGo2RuntimeLayout(wd) {
		return wd
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		exePaths := []string{exe}
		if realExe, rerr := filepath.EvalSymlinks(exe); rerr == nil && realExe != "" && realExe != exe {
			exePaths = append(exePaths, realExe)
		}
		for _, ep := range exePaths {
			dir := filepath.Dir(ep)
			if hasLLGo2RuntimeLayout(dir) {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent != dir && hasLLGo2RuntimeLayout(parent) {
				return parent
			}
		}
	}
	return ""
}

func resolveGOBIN() string {
	if b := strings.TrimSpace(os.Getenv("GOBIN")); b != "" {
		return b
	}
	if gp := strings.TrimSpace(os.Getenv("GOPATH")); gp != "" {
		first := filepath.SplitList(gp)[0]
		if first != "" {
			return filepath.Join(first, "bin")
		}
	}
	if out, err := exec.Command("go", "env", "GOPATH").Output(); err == nil {
		if gp := strings.TrimSpace(string(out)); gp != "" {
			return filepath.Join(filepath.SplitList(gp)[0], "bin")
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "go", "bin")
	}
	return ""
}

func copyExecutableFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o755)
}

func targetExeSuffix(spec *target.Spec) string {
	if spec != nil && spec.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func resolveDryRunDesc(sub, srcArg, outPath string, spec *target.Spec, opt backend.OptLevel) {
	triple := "host"
	if spec != nil && spec.Triple != "" {
		triple = spec.Triple
	}
	fmt.Printf("llgo2 %s -O%d -target=%s -o %s %s\n", sub, opt, triple, outPath, srcArg)
}
