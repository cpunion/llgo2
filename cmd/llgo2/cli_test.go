package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

var (
	sharedCLIBinOnce   sync.Once
	sharedCLIBinPath   string
	sharedCLIRootDir   string
	sharedCLITmpDir    string
	sharedCLIBinErr    error
	sharedCLICacheOnce sync.Once
	sharedCLICachePath string
	sharedCLICacheTmp  string
)

func TestMain(m *testing.M) {
	code := m.Run()
	if sharedCLITmpDir != "" {
		_ = os.RemoveAll(sharedCLITmpDir)
	}
	if sharedCLICacheTmp != "" {
		_ = os.RemoveAll(sharedCLICacheTmp)
	}
	os.Exit(code)
}

func buildTestLLGo2Binary(t *testing.T) (binPath, rootDir string) {
	t.Helper()
	sharedCLIBinOnce.Do(func() {
		wd, err := os.Getwd()
		if err != nil {
			sharedCLIBinErr = err
			return
		}
		sharedCLIRootDir = filepath.Clean(filepath.Join(wd, "..", ".."))
		if envBin := strings.TrimSpace(os.Getenv("LLGO2_BIN")); envBin != "" {
			if st, serr := os.Stat(envBin); serr == nil && !st.IsDir() {
				sharedCLIBinPath = envBin
				return
			}
		}
		tmp, err := os.MkdirTemp("", "llgo2-cli-bin-*")
		if err != nil {
			sharedCLIBinErr = err
			return
		}
		sharedCLITmpDir = tmp
		bp := filepath.Join(tmp, "llgo2-cli-test")
		if runtime.GOOS == "windows" {
			bp += ".exe"
		}
		cmd := exec.Command("go", "build", "-o", bp, "./cmd/llgo2")
		cmd.Dir = sharedCLIRootDir
		if out, err := cmd.CombinedOutput(); err != nil {
			sharedCLIBinErr = &exec.Error{Name: "go build ./cmd/llgo2: " + string(out), Err: err}
			return
		}
		sharedCLIBinPath = bp
	})
	if sharedCLIBinErr != nil {
		t.Fatalf("build llgo2 failed: %v", sharedCLIBinErr)
	}
	return sharedCLIBinPath, sharedCLIRootDir
}

func sharedCLICacheDir(t *testing.T) string {
	t.Helper()
	sharedCLICacheOnce.Do(func() {
		if envCache := strings.TrimSpace(os.Getenv("LLGO2_CACHE")); envCache != "" {
			_ = os.MkdirAll(envCache, 0o755)
			sharedCLICachePath = envCache
			return
		}
		tmp, err := os.MkdirTemp("", "llgo2-cli-cache-*")
		if err == nil {
			sharedCLICacheTmp = tmp
			sharedCLICachePath = tmp
		}
	})
	if sharedCLICachePath == "" {
		return filepath.Join(t.TempDir(), "cli-cache")
	}
	return sharedCLICachePath
}

func runCLI(t *testing.T, bin, rootDir, dir string, extraEnv []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	env := append(os.Environ(), "LLGO2_ROOT="+rootDir, "GOWORK=off", "LLGO2_SHARED_STD_CACHE=1")
	env = append(env, extraEnv...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestGoCLIVersionEnvClean(t *testing.T) {
	bin, rootDir := buildTestLLGo2Binary(t)
	cacheDir := filepath.Join(t.TempDir(), "cli-cache")

	out, err := runCLI(t, bin, rootDir, rootDir, nil, "version")
	if err != nil {
		t.Fatalf("version failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "llgo2 version go1.27") || !strings.Contains(out, runtime.GOOS+"/"+runtime.GOARCH) {
		t.Fatalf("unexpected version output: %q", out)
	}

	out, err = runCLI(t, bin, rootDir, rootDir, []string{"LLGO2_CACHE=" + cacheDir}, "env", "-json", "LLGO2_CACHE", "GOOS")
	if err != nil {
		t.Fatalf("env -json failed: %v\n%s", err, out)
	}
	var envObj map[string]string
	if err := json.Unmarshal([]byte(out), &envObj); err != nil {
		t.Fatalf("invalid env -json output: %v\n%s", err, out)
	}
	if envObj["LLGO2_CACHE"] != cacheDir || envObj["GOOS"] != runtime.GOOS {
		t.Fatalf("unexpected env -json: %+v", envObj)
	}

	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "dummy"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err = runCLI(t, bin, rootDir, rootDir, []string{"LLGO2_CACHE=" + cacheDir}, "clean", "-cache")
	if err != nil {
		t.Fatalf("clean -cache failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(cacheDir); !os.IsNotExist(err) {
		t.Fatalf("expected clean -cache to remove %s", cacheDir)
	}
}

func TestGoCLICDirGOFLAGSOverlayInstallVendorBuildmode(t *testing.T) {
	bin, rootDir := buildTestLLGo2Binary(t)
	cacheDir := sharedCLICacheDir(t)

	// 1. Test -C <dir>, -overlay, GOFLAGS, and install.
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/clidemo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mainSrc := `package main
func val() int { return 1 }
func main() { println("cli-res:", val()) }
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	replSrc := `package main
func val() int { return 77 }
func main() { println("cli-res:", val()) }
`
	replPath := filepath.Join(modDir, "repl_main.go.txt")
	if err := os.WriteFile(replPath, []byte(replSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	overlayJSON, _ := json.Marshal(map[string]any{
		"Replace": map[string]string{
			filepath.Join(modDir, "main.go"): replPath,
		},
	})
	overlayPath := filepath.Join(modDir, "overlay.json")
	if err := os.WriteFile(overlayPath, overlayJSON, 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := runCLI(t, bin, rootDir, rootDir, []string{"LLGO2_CACHE=" + cacheDir, "GOFLAGS=-O=2"}, "run", "-C", modDir, "-overlay="+overlayPath, ".")
	if err != nil {
		t.Fatalf("run -C -overlay failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "cli-res: 77") {
		t.Fatalf("expected overlay replacement output cli-res: 77, got: %q", out)
	}

	// Install to custom GOBIN.
	gobin := filepath.Join(t.TempDir(), "bin")
	out, err = runCLI(t, bin, rootDir, modDir, []string{"LLGO2_CACHE=" + cacheDir, "GOBIN=" + gobin}, "install", ".")
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	installedExe := filepath.Join(gobin, filepath.Base(modDir))
	if runtime.GOOS == "windows" {
		installedExe += ".exe"
	}
	runOut, err := exec.Command(installedExe).CombinedOutput()
	if err != nil || !strings.Contains(string(runOut), "cli-res: 1") {
		t.Fatalf("installed binary run failed: err=%v out=%q", err, string(runOut))
	}

	// 2. Test -mod=vendor + -buildmode=c-archive.
	vDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vDir, "go.mod"), []byte("module example.com/vdemo\n\ngo 1.24\nrequire example.com/dep v1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	depVendor := filepath.Join(vDir, "vendor", "example.com", "dep")
	if err := os.MkdirAll(depVendor, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(depVendor, "dep.go"), []byte("package dep\nfunc Num() int { return 42 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vDir, "main.go"), []byte("package main\nimport \"example.com/dep\"\nfunc main() { println(dep.Num()) }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	arcOut := filepath.Join(vDir, "libdemo.a")
	out, err = runCLI(t, bin, rootDir, vDir, []string{"LLGO2_CACHE=" + cacheDir}, "build", "-mod=vendor", "-buildmode=c-archive", "-o", arcOut, ".")
	if err != nil {
		t.Fatalf("build -mod=vendor -buildmode=c-archive failed: %v\n%s", err, out)
	}
	if st, err := os.Stat(arcOut); err != nil || st.Size() == 0 {
		t.Fatalf("expected non-empty archive %s, err=%v", arcOut, err)
	}

	// 3. Test delegated `fmt` and `list`.
	out, err = runCLI(t, bin, rootDir, modDir, nil, "list", "-f", "{{.ImportPath}}", ".")
	if err != nil || strings.TrimSpace(out) != "example.com/clidemo" {
		t.Fatalf("delegated list failed: err=%v out=%q", err, out)
	}
	out, err = runCLI(t, bin, rootDir, modDir, nil, "fmt", ".")
	if err != nil {
		t.Fatalf("delegated fmt failed: err=%v out=%q", err, out)
	}

	// 4. Test -race builds cleanly on darwin/linux (and gives a clear diagnostic on windows)
	//    while unsupported -msan gives a clear diagnostic on all platforms.
	raceOut := filepath.Join(modDir, "r.out")
	if runtime.GOOS == "windows" {
		raceOut = filepath.Join(modDir, "r.exe")
	}
	out, err = runCLI(t, bin, rootDir, modDir, nil, "build", "-race", "-o", raceOut, ".")
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		if err != nil {
			t.Fatalf("expected -race build to succeed on %s, got err=%v out=%q", runtime.GOOS, err, out)
		}
		if runOut, rerr := exec.Command(raceOut).CombinedOutput(); rerr != nil {
			t.Fatalf("expected -race binary to run cleanly, err=%v out=%q", rerr, string(runOut))
		}
	} else if err == nil || !strings.Contains(out, "-race is only supported") {
		t.Fatalf("expected -race platform diagnostic on %s, got err=%v out=%q", runtime.GOOS, err, out)
	}
	out, err = runCLI(t, bin, rootDir, modDir, nil, "build", "-msan", "-o", raceOut, ".")
	if err == nil || !strings.Contains(out, "-msan is not supported") {
		t.Fatalf("expected -msan unsupported error, got err=%v out=%q", err, out)
	}
}

func TestReleaseVersionAndPortableRootLayout(t *testing.T) {
	origVer, origCommit := llgo2Version, llgo2Commit
	defer func() {
		llgo2Version, llgo2Commit = origVer, origCommit
	}()
	llgo2Version = "v0.1.0"
	llgo2Commit = "1c61582"
	got := formatLLGo2Version()
	if !strings.Contains(got, "llgo2 version go1.27 ") || !strings.Contains(got, "(v0.1.0, llvm-22, 1c61582)") {
		t.Fatalf("unexpected release version format: %q", got)
	}

	// Verify portable `<prefix>/bin/llgo2` layout resolves LLGO2_ROOT automatically
	// without LLGO2_ROOT in env (and when invoked via a symlink on Unix).
	bin, _ := buildTestLLGo2Binary(t)
	prefix := t.TempDir()
	binDir := filepath.Join(prefix, "bin")
	rtDir := filepath.Join(prefix, "runtime", "c")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rtDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rtDir, "llgo2_rt.c"), []byte("/* stub */\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	exeName := "llgo2"
	if runtime.GOOS == "windows" {
		exeName = "llgo2.exe"
	}
	portableBin := filepath.Join(binDir, exeName)
	if err := os.WriteFile(portableBin, data, 0o755); err != nil {
		t.Fatal(err)
	}

	invokeBin := portableBin
	if runtime.GOOS != "windows" {
		linkDir := t.TempDir()
		invokeBin = filepath.Join(linkDir, "llgo2")
		if err := os.Symlink(portableBin, invokeBin); err != nil {
			t.Fatal(err)
		}
	}
	workDir := t.TempDir()
	cmd := exec.Command(invokeBin, "env", "LLGO2_ROOT")
	cmd.Dir = workDir
	var cleanEnv []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "LLGO2_ROOT=") || strings.HasPrefix(kv, "LLGO_ROOT=") {
			continue
		}
		cleanEnv = append(cleanEnv, kv)
	}
	cmd.Env = cleanEnv
	outBytes, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("portable env LLGO2_ROOT failed: %v\n%s", err, string(outBytes))
	}
	gotRoot := strings.TrimSpace(string(outBytes))
	wantRoot, _ := filepath.EvalSymlinks(prefix)
	gotReal, _ := filepath.EvalSymlinks(gotRoot)
	if gotReal != wantRoot {
		t.Fatalf("portable LLGO2_ROOT = %q (real %q), want %q", gotRoot, gotReal, wantRoot)
	}
}
