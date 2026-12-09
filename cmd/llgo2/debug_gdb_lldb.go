package main

import (
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

const (
	minimumGDBVersion          = 12
	minimumUpstreamLLDBVersion = 18
	lldbConfigureTargetCmd     = `script llgo2_debug_plugin.configure_target(lldb.debugger)`
)

var (
	//go:embed llgo2_debug_plugin.py
	debugPluginSource []byte

	gdbVersionPattern          = regexp.MustCompile(`(?im)^GNU gdb[^\n]*?([0-9]+)(?:\.[0-9]+)`)
	upstreamLLDBVersionPattern = regexp.MustCompile(`(?i)\blldb\s+version\s+([0-9]+)`)
	appleLLDBVersionPattern    = regexp.MustCompile(`(?i)\blldb-([0-9]+)`)
)

type lldbVersionInfo struct {
	major int
	apple bool
}

// runGDBCmd implements `llgo2 gdb [-gdb path] [--] executable [gdb arguments...]`.
func runGDBCmd(args []string) {
	fs := flag.NewFlagSet("gdb", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	gdbPath := fs.String("gdb", "", "path to GNU GDB 12+ with Python support (default $LLGO_GDB or auto-detect)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: llgo2 gdb [-gdb path] [--] executable [gdb arguments...]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "llgo2 gdb: no executable specified")
		os.Exit(2)
	}
	if err := runGDBSession(*gdbPath, nil, fs.Args(), os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// runLLDBCmd implements `llgo2 lldb [-lldb path] [--] executable [lldb arguments...]`.
func runLLDBCmd(args []string) {
	fs := flag.NewFlagSet("lldb", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	lldbPath := fs.String("lldb", "", "path to upstream LLDB 18+ or Apple LLDB (default $LLGO_LLDB or auto-detect)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: llgo2 lldb [-lldb path] [--] executable [lldb arguments...]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "llgo2 lldb: no executable specified")
		os.Exit(2)
	}
	if err := runLLDBSession(*lldbPath, fs.Args(), os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runGDBSession(configuredPath string, candidates, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	path, err := findGDB(configuredPath, candidates)
	if err != nil {
		return err
	}
	pluginDir, err := os.MkdirTemp("", "llgo2-gdb-")
	if err != nil {
		return fmt.Errorf("llgo2 gdb: create plugin directory: %w", err)
	}
	defer os.RemoveAll(pluginDir)

	pluginPath := filepath.Join(pluginDir, "llgo2_debug_plugin.py")
	if err := os.WriteFile(pluginPath, debugPluginSource, 0o600); err != nil {
		return fmt.Errorf("llgo2 gdb: write plugin: %w", err)
	}

	gdbArgs := make([]string, 0, len(args)+2)
	gdbArgs = append(gdbArgs, "-ex", gdbSourceCommand(pluginPath))
	gdbArgs = append(gdbArgs, args...)
	cmd := exec.Command(path, gdbArgs...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("llgo2 gdb: %w", err)
	}
	return nil
}

func runLLDBSession(configuredPath string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("llgo2 lldb: no executable specified")
	}
	path, err := findLLDB(configuredPath)
	if err != nil {
		return err
	}
	pluginDir, err := os.MkdirTemp("", "llgo2-lldb-")
	if err != nil {
		return fmt.Errorf("llgo2 lldb: create plugin directory: %w", err)
	}
	defer os.RemoveAll(pluginDir)

	pluginPath := filepath.Join(pluginDir, "llgo2_debug_plugin.py")
	if err := os.WriteFile(pluginPath, debugPluginSource, 0o600); err != nil {
		return fmt.Errorf("llgo2 lldb: write plugin: %w", err)
	}

	lldbArgs := make([]string, 0, len(args)+4)
	lldbArgs = append(lldbArgs, "-O", lldbImportCommand(pluginPath))
	lldbArgs = append(lldbArgs, "-o", lldbConfigureTargetCmd)
	lldbArgs = append(lldbArgs, args...)

	cmd := exec.Command(path, lldbArgs...)
	cmd.Env = lldbEnvironment(os.Environ(), runtime.GOOS)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("llgo2 lldb: %w", err)
	}
	return nil
}

func findGDB(configuredPath string, candidates []string) (string, error) {
	envPath := os.Getenv("LLGO_GDB")
	if envPath == "" {
		envPath = os.Getenv("LLGO2_GDB")
	}
	return findGDBFrom(configuredPath, envPath, candidates, []string{"gdb-multiarch", "gdb"})
}

func findGDBFrom(configuredPath, environmentPath string, candidates, fallbacks []string) (string, error) {
	if configuredPath != "" {
		return validateGDB(configuredPath)
	}
	if environmentPath != "" {
		return validateGDB(environmentPath)
	}
	seen := make(map[string]bool)
	all := make([]string, 0, len(candidates)+len(fallbacks))
	all = append(all, candidates...)
	all = append(all, fallbacks...)
	for _, cand := range all {
		if cand == "" {
			continue
		}
		p, err := exec.LookPath(cand)
		if err != nil || seen[p] {
			continue
		}
		seen[p] = true
		if vp, verr := validateResolvedGDB(p); verr == nil {
			return vp, nil
		}
	}
	return "", fmt.Errorf("llgo2 gdb: GNU GDB %d or newer with Python support not found; install GDB or set LLGO_GDB", minimumGDBVersion)
}

func validateGDB(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("llgo2 gdb: find GDB %q: %w", name, err)
	}
	return validateResolvedGDB(p)
}

func parseGDBVersion(output string) (int, bool) {
	match := gdbVersionPattern.FindStringSubmatch(output)
	if len(match) != 2 {
		return 0, false
	}
	major, err := strconv.Atoi(match[1])
	return major, err == nil
}

func validateResolvedGDB(path string) (string, error) {
	out, err := exec.Command(path, "--version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("llgo2 gdb: query GDB %q version: %w", path, err)
	}
	major, ok := parseGDBVersion(string(out))
	if !ok {
		return "", fmt.Errorf("llgo2 gdb: cannot parse GDB version from %q", strings.TrimSpace(string(out)))
	}
	if major < minimumGDBVersion {
		return "", fmt.Errorf("llgo2 gdb: %q is GNU GDB %d; version %d or newer is required", path, major, minimumGDBVersion)
	}
	if pyOut, err := exec.Command(path, "--batch", "--nx", "-ex", "python import json, re").CombinedOutput(); err != nil {
		return "", fmt.Errorf("llgo2 gdb: GDB %q requires Python support: %s", path, strings.TrimSpace(string(pyOut)))
	}
	return path, nil
}

func findLLDB(configuredPath string) (string, error) {
	envPath := os.Getenv("LLGO_LLDB")
	if envPath == "" {
		envPath = os.Getenv("LLGO2_LLDB")
	}
	return findLLDBFrom(configuredPath, envPath, []string{
		"/opt/homebrew/opt/llvm@22/bin/lldb",
		"/opt/homebrew/bin/lldb",
		"/usr/local/bin/lldb",
		"/usr/lib/llvm-22/bin/lldb",
		"/usr/bin/lldb",
		"lldb",
	})
}

func findLLDBFrom(configuredPath, environmentPath string, candidates []string) (string, error) {
	if configuredPath != "" {
		return validateLLDB(configuredPath)
	}
	if environmentPath != "" {
		return validateLLDB(environmentPath)
	}
	seen := make(map[string]bool)
	for _, cand := range candidates {
		p, err := exec.LookPath(cand)
		if err != nil || seen[p] {
			continue
		}
		seen[p] = true
		if vp, verr := validateLLDB(p); verr == nil {
			return vp, nil
		}
	}
	return "", fmt.Errorf("llgo2 lldb: upstream LLDB %d or newer, or Apple LLDB not found; install LLDB or set LLGO_LLDB", minimumUpstreamLLDBVersion)
}

func parseLLDBVersion(output string) (lldbVersionInfo, bool) {
	if m := upstreamLLDBVersionPattern.FindStringSubmatch(output); len(m) == 2 {
		major, err := strconv.Atoi(m[1])
		return lldbVersionInfo{major: major, apple: false}, err == nil
	}
	if m := appleLLDBVersionPattern.FindStringSubmatch(output); len(m) == 2 {
		major, err := strconv.Atoi(m[1])
		return lldbVersionInfo{major: major, apple: true}, err == nil
	}
	return lldbVersionInfo{}, false
}

func validateLLDB(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("llgo2 lldb: find %q: %w", name, err)
	}
	cmd := exec.Command(p, "--version")
	cmd.Env = lldbEnvironment(os.Environ(), runtime.GOOS)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("llgo2 lldb: query %q version: %w", p, err)
	}
	v, ok := parseLLDBVersion(string(out))
	if !ok {
		return "", fmt.Errorf("llgo2 lldb: cannot parse LLDB version from %q", strings.TrimSpace(string(out)))
	}
	if !v.apple && v.major < minimumUpstreamLLDBVersion {
		return "", fmt.Errorf("llgo2 lldb: %q is upstream LLDB %d; version %d or newer is required", p, v.major, minimumUpstreamLLDBVersion)
	}
	return p, nil
}

func gdbSourceCommand(path string) string {
	path = filepath.ToSlash(path)
	path = strings.NewReplacer(`\`, `\\`, ` `, `\ `, `"`, `\"`).Replace(path)
	return "source " + path
}

func lldbImportCommand(path string) string {
	path = strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(path)
	return `command script import "` + path + `"`
}

func quoteLLDBArg(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(filepath.ToSlash(value)) + `"`
}

func lldbEnvironment(environ []string, goos string) []string {
	if goos != "windows" {
		return environ
	}
	value := func(name string) string {
		for i := len(environ) - 1; i >= 0; i-- {
			k, v, ok := strings.Cut(environ[i], "=")
			if ok && strings.EqualFold(k, name) {
				return v
			}
		}
		return ""
	}
	home := value("LLGO_WINDOWS_LLDB_PYTHON_HOME")
	if home == "" {
		return environ
	}
	res := make([]string, 0, len(environ)+5)
	for _, item := range environ {
		k, _, _ := strings.Cut(item, "=")
		switch strings.ToUpper(k) {
		case "PATH", "PYTHONHOME", "PYTHONPATH", "PYTHONUTF8", "PYTHONIOENCODING":
			continue
		}
		res = append(res, item)
	}
	res = append(res, "PYTHONHOME="+home, "PATH="+home+";"+value("PATH"), "PYTHONUTF8=1", "PYTHONIOENCODING=utf-8")
	if pyPath := value("LLGO_WINDOWS_LLDB_PYTHONPATH"); pyPath != "" {
		res = append(res, "PYTHONPATH="+pyPath)
	}
	return res
}
