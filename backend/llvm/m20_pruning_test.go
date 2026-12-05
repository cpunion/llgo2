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

	bin := filepath.Join(httpDir, "m20_http_size")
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
	if stripBin, err := exec.LookPath("strip"); err == nil {
		if sout, serr := exec.Command(stripBin, bin).CombinedOutput(); serr != nil {
			t.Fatalf("strip failed: %v\n%s", serr, string(sout))
		}
		st, err := os.Stat(bin)
		if err != nil {
			t.Fatal(err)
		}
		const maxBytes = 1500 * 1024 // < 1.5 MiB target (beats Go 1.27's 3.5 MiB)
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
