package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/xgo-dev/llgo2/target"
)

const (
	internalGoToolEnv     = "LLGO2_INTERNAL_GO_TOOL"
	compatInternalGoEnv   = "LLGO_INTERNAL_GO_TOOL"
)

// findRealGoOnPath walks PATH to locate a real `go` binary without recursing
// back into the currently running `llgo2` executable.
func findRealGoOnPath() (string, error) {
	if os.Getenv(internalGoToolEnv) == "1" || os.Getenv(compatInternalGoEnv) == "1" {
		return "", fmt.Errorf("Go toolchain not found (recursion guard active)")
	}
	var selfInfo os.FileInfo
	if exe, err := os.Executable(); err == nil && exe != "" {
		selfInfo, _ = os.Stat(exe)
	}
	isSelf := func(cand string) bool {
		if selfInfo == nil {
			return false
		}
		if st, err := os.Stat(cand); err == nil {
			return os.SameFile(selfInfo, st)
		}
		return false
	}

	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, "go"+exeSuffix)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && !isSelf(cand) {
			if runtime.GOOS == "windows" || st.Mode()&0o111 != 0 {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("Go toolchain not found in GOROOT or PATH")
}

// findRealGoTool locates a real `go` binary without recursing back into the
// currently running `llgo2` executable (even when `llgo2` is symlinked or
// hardlinked as `go` first on PATH).
func findRealGoTool() (string, error) {
	if os.Getenv(internalGoToolEnv) == "1" || os.Getenv(compatInternalGoEnv) == "1" {
		return "", fmt.Errorf("Go toolchain not found (recursion guard active)")
	}
	var selfInfo os.FileInfo
	if exe, err := os.Executable(); err == nil && exe != "" {
		selfInfo, _ = os.Stat(exe)
	}
	isSelf := func(cand string) bool {
		if selfInfo == nil {
			return false
		}
		if st, err := os.Stat(cand); err == nil {
			return os.SameFile(selfInfo, st)
		}
		return false
	}

	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	// 1. Prefer explicit GOROOT/bin/go.
	if gr := resolveGOROOT(); gr != "" {
		cand := filepath.Join(gr, "bin", "go"+exeSuffix)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && !isSelf(cand) {
			return cand, nil
		}
	}
	// 2. Walk PATH entries, skipping any file identical to this binary.
	return findRealGoOnPath()
}

func passthroughEnv(extra ...string) []string {
	env := append([]string(nil), os.Environ()...)
	env = append(env, internalGoToolEnv+"=1", compatInternalGoEnv+"=1")
	env = append(env, extra...)
	return env
}

func runGoPassthrough(sub string, args []string) {
	goBin, err := findRealGoTool()
	if err != nil {
		fatal(err)
	}
	cmdArgs := append([]string{sub}, args...)
	cmd := exec.Command(goBin, cmdArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = passthroughEnv()
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fatal(err)
	}
}

// runGoBuildPassthrough delegates build-aware Go commands (`list`, `vet`, `fix`,
// `generate`, `get`) to the real Go toolchain while supporting `-target <name>`
// (setting GOOS/GOARCH and merging target build tags) and preserving leading `-C`.
func runGoBuildPassthrough(sub string, args []string) {
	goBin, err := findRealGoTool()
	if err != nil {
		fatal(err)
	}
	var targetName string
	var filtered []string
	isListMod := false
	hasHelp := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			filtered = append(filtered, args[i:]...)
			break
		}
		if a == "-h" || a == "-help" || a == "--help" {
			hasHelp = true
		}
		if sub == "list" && (a == "-m" || a == "-m=true") {
			isListMod = true
		}
		if a == "-target" && i+1 < len(args) {
			i++
			targetName = args[i]
			continue
		}
		if strings.HasPrefix(a, "-target=") {
			targetName = strings.TrimPrefix(a, "-target=")
			continue
		}
		filtered = append(filtered, a)
	}

	var extraEnv []string
	if targetName != "" && !hasHelp {
		goos := os.Getenv("GOOS")
		if goos == "" {
			goos = runtime.GOOS
		}
		goarch := os.Getenv("GOARCH")
		if goarch == "" {
			goarch = runtime.GOARCH
		}
		spec, terr := resolveTargetSpec(goos, goarch, targetName)
		if terr != nil {
			fatal(terr)
		}
		if spec.GOOS != "" {
			extraEnv = append(extraEnv, "GOOS="+spec.GOOS)
		}
		if spec.GOARCH != "" {
			extraEnv = append(extraEnv, "GOARCH="+spec.GOARCH)
		}
		if len(spec.BuildTags) > 0 && !isListMod {
			filtered = injectTagsFlag(filtered, spec.BuildTags)
		}
	}

	cmdArgs := append([]string{sub}, filtered...)
	cmd := exec.Command(goBin, cmdArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = passthroughEnv(extraEnv...)
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fatal(err)
	}
}

func injectTagsFlag(args []string, extraTags []string) []string {
	if len(extraTags) == 0 {
		return args
	}
	joined := strings.Join(extraTags, ",")
	// Preserve leading -C <dir> before inserting -tags.
	insertAt := 0
	if len(args) >= 2 && args[0] == "-C" {
		insertAt = 2
	} else if len(args) >= 1 && strings.HasPrefix(args[0], "-C=") {
		insertAt = 1
	}
	for i := insertAt; i < len(args); i++ {
		a := args[i]
		if a == "--" || !strings.HasPrefix(a, "-") {
			break
		}
		if a == "-tags" && i+1 < len(args) {
			out := append([]string(nil), args...)
			out[i+1] = out[i+1] + "," + joined
			return out
		}
		if strings.HasPrefix(a, "-tags=") {
			out := append([]string(nil), args...)
			out[i] = a + "," + joined
			return out
		}
	}
	out := make([]string, 0, len(args)+1)
	out = append(out, args[:insertAt]...)
	out = append(out, "-tags="+joined)
	out = append(out, args[insertAt:]...)
	return out
}

// resolveTargetSpec resolves a target spec searching LLGO2_TARGETS_DIR,
// LLGO_TARGETS_DIR, <LLGO2_ROOT>/targets, and built-in profiles.
func resolveTargetSpec(goos, goarch, named string) (*target.Spec, error) {
	var dirs []string
	if d := strings.TrimSpace(os.Getenv("LLGO2_TARGETS_DIR")); d != "" {
		dirs = append(dirs, d)
	}
	if d := strings.TrimSpace(os.Getenv("LLGO_TARGETS_DIR")); d != "" {
		dirs = append(dirs, d)
	}
	if root := resolveLLGO2RootDir(); root != "" {
		dirs = append(dirs, filepath.Join(root, "targets"))
	}
	return target.ResolveWithDirs(goos, goarch, named, dirs...)
}
