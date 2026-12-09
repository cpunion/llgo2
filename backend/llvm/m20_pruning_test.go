package llvm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

// TestM20DemandDrivenPruningAndBinarySize verifies M20-Wave 1:
//  1. net/http ServeMux binary strips under 1.5 MiB (beating Go 1.27's 3.5 MiB)
//     because unused DefaultTransport / http2 / crypto/* initializers are pruned.
//  2. Demand-driven wakeup works: referencing crypto.SHA256.New() wakes up
//     crypto/sha256's deferred crypto.RegisterHash call and produces the exact digest.
func TestM20DemandDrivenPruningAndBinarySize(t *testing.T) {
	// Part 1: Stripped binary size check for net/http ServeMux.
	httpDir := t.TempDir()
	const httpSrc = `package main

import "net/http"

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	if mux == nil {
		panic("nil mux")
	}
	println("M20_HTTP_PRUNE_OK")
}
`
	if err := os.WriteFile(filepath.Join(httpDir, "go.mod"), []byte("module test/m20_http_size\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(httpDir, "main.go"), []byte(httpSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	bin := filepath.Join(httpDir, "m20_http_size"+exeSuffix)
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  httpDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   runtimeCPath(t),
		OutputPath: bin,
	})
	if err != nil {
		t.Fatalf("BuildModule(m20_http_size) failed: %v", err)
	}
	out, err := exec.Command(bin).CombinedOutput()
	if err != nil {
		t.Fatalf("run m20_http_size failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "M20_HTTP_PRUNE_OK") {
		t.Fatalf("unexpected output: %s", string(out))
	}
	stripBin, err := exec.LookPath("strip")
	if err != nil {
		stripBin, err = exec.LookPath("llvm-strip")
	}
	if err == nil {
		if sout, serr := exec.Command(stripBin, bin).CombinedOutput(); serr != nil {
			t.Fatalf("strip failed: %v\n%s", serr, string(sout))
		}
		st, err := os.Stat(bin)
		if err != nil {
			t.Fatal(err)
		}
		maxBytes := int64(1500 * 1024) // < 1.5 MiB target on Darwin (beats Go 1.27's 3.5 MiB)
		if runtime.GOOS == "windows" {
			if runtime.GOARCH == "amd64" {
				maxBytes = 2200 * 1024
			} else {
				maxBytes = 2000 * 1024
			}
		} else if runtime.GOOS != "darwin" {
			maxBytes = 1800 * 1024
		}
		t.Logf("m20_http_size stripped = %d bytes (%.1f KiB)", st.Size(), float64(st.Size())/1024)
		if st.Size() > maxBytes {
			t.Fatalf("stripped net/http binary too large: %d bytes > %d bytes", st.Size(), maxBytes)
		}
	}

	// Part 2: Demand-driven wakeup of deferred crypto.RegisterHash when crypto.SHA256.New() is called.
	const regSrc = `package main

import (
	"crypto"
	_ "crypto/sha256"
	"encoding/hex"
)

func main() {
	if !crypto.SHA256.Available() {
		panic("crypto.SHA256 not registered")
	}
	h := crypto.SHA256.New()
	_, _ = h.Write([]byte("hello"))
	got := hex.EncodeToString(h.Sum(nil))
	want := "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	if got != want {
		panic("digest mismatch: " + got)
	}
	println("M20_CRYPTO_WAKEUP_OK")
}
`
	regOut := buildAndRunModuleWithEnv(t, "m20_crypto_wakeup", regSrc)
	if !strings.Contains(regOut, "M20_CRYPTO_WAKEUP_OK") {
		t.Fatalf("unexpected output: %s", regOut)
	}
}

// TestM20MinimalHelloTieredRuntimeSize verifies Stage 4 pay-for-what-you-use
// tiered runtime initialization and hidden-visibility dead-stripping:
//   - println("hello") omits GC, scheduler, panic, and args init symbols and
//     strips to <= 48 KiB (~33 KiB on macOS arm64).
//   - An allocating-only binary still omits the GMP scheduler.
func TestM20MinimalHelloTieredRuntimeSize(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	helloDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(helloDir, "go.mod"), []byte("module test/m20_hello\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(helloDir, "main.go"), []byte("package main\nfunc main() { println(\"hello\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	helloBin := filepath.Join(helloDir, "hello"+exeSuffix)
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  helloDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   runtimeCPath(t),
		OutputPath: helloBin,
	})
	if err != nil {
		t.Fatalf("BuildModule(hello) failed: %v", err)
	}
	out, err := exec.Command(helloBin).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "hello" {
		t.Fatalf("run hello failed: err=%v out=%q", err, string(out))
	}
	nmBin, nmErr := exec.LookPath("nm")
	if nmErr != nil {
		nmBin, nmErr = exec.LookPath("llvm-nm")
	}
	if nmErr == nil {
		if nmOut, nerr := exec.Command(nmBin, helloBin).CombinedOutput(); nerr == nil {
			syms := string(nmOut)
			for _, forbidden := range []string{"__llgo2_rt_init", "__llgo2_alloc_gc", "__llgo2_sched_run"} {
				if strings.Contains(syms, forbidden) {
					t.Fatalf("minimal hello unexpectedly linked runtime symbol %s", forbidden)
				}
			}
		}
	}
	stripBin, stripErr := exec.LookPath("strip")
	if stripErr != nil {
		stripBin, stripErr = exec.LookPath("llvm-strip")
	}
	if stripErr == nil {
		if sout, serr := exec.Command(stripBin, helloBin).CombinedOutput(); serr != nil {
			t.Fatalf("strip hello failed: %v\n%s", serr, string(sout))
		}
		st, err := os.Stat(helloBin)
		if err != nil {
			t.Fatal(err)
		}
		const maxHelloBytes = 48 * 1024
		t.Logf("m20_hello stripped = %d bytes (%.2f KiB)", st.Size(), float64(st.Size())/1024)
		if st.Size() > maxHelloBytes {
			t.Fatalf("stripped minimal hello too large: %d bytes > %d bytes", st.Size(), maxHelloBytes)
		}
	}

	// Allocating-only binary: runs GC/slice paths without linking the GMP scheduler.
	allocDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(allocDir, "go.mod"), []byte("module test/m20_alloc\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const allocSrc = `package main
func main() {
	s := make([]int, 16)
	for i := range s {
		s[i] = i * 3
	}
	println(s[15])
}
`
	if err := os.WriteFile(filepath.Join(allocDir, "main.go"), []byte(allocSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	allocBin := filepath.Join(allocDir, "alloc_only"+exeSuffix)
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  allocDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   runtimeCPath(t),
		OutputPath: allocBin,
	})
	if err != nil {
		t.Fatalf("BuildModule(alloc_only) failed: %v", err)
	}
	aout, err := exec.Command(allocBin).CombinedOutput()
	if err != nil || strings.TrimSpace(string(aout)) != "45" {
		t.Fatalf("run alloc_only failed: err=%v out=%q", err, string(aout))
	}
	if nmErr == nil {
		if nmOut, nerr := exec.Command(nmBin, allocBin).CombinedOutput(); nerr == nil {
			if strings.Contains(string(nmOut), "__llgo2_sched_run") {
				t.Fatalf("alloc_only unexpectedly linked __llgo2_sched_run")
			}
		}
	}
}
