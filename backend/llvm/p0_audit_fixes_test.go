//go:build llgo2_llvm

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
	"github.com/xgo-dev/llgo2/backend/tier0"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

func TestP0AuditFixes_SyncPoolCleanupNetpollDeadlineCopyWBAndCacheKey(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verify sync.Pool drains across 2 GC cycles (no STW self-deadlock at -O0 & -O2),
	//    net TCP SetDeadline resets/clears cleanly, and pointer-slice copy() survives concurrent GC.
	for _, opt := range []backend.OptLevel{backend.OptO0, backend.OptO2} {
		optName := "O0"
		if opt == backend.OptO2 {
			optName = "O2"
		}
		t.Run("runtime_"+optName, func(t *testing.T) {
			modDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/p0fixes\n\ngo 1.25\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			const src = `package main

import (
	"fmt"
	"net"
	"runtime"
	"sync"
	"time"
)

type bigObj struct {
	id   int
	data [1024]byte
}

func testSyncPoolDrain() {
	var p sync.Pool
	p.Put(&bigObj{id: 1})
	p.Put(&bigObj{id: 2})
	// Cycle 1: local -> victim
	runtime.GC()
	// Cycle 2: victim -> cleared
	runtime.GC()
	if got := p.Get(); got != nil {
		panic(fmt.Sprintf("sync.Pool was not drained after 2 GCs: got %#v", got))
	}
}

func testCopyPointerSliceUnderGC() {
	type node struct {
		v int
	}
	src := make([]*node, 64)
	dst := make([]*node, 64)
	for round := 0; round < 20; round++ {
		for i := range src {
			src[i] = &node{v: round*100 + i}
		}
		n := copy(dst, src)
		if n != 64 {
			panic("copy count mismatch")
		}
		for i := range src {
			src[i] = nil
		}
		runtime.GC()
		for i, nd := range dst {
			if nd == nil || nd.v != round*100+i {
				panic(fmt.Sprintf("corrupted node at round=%d i=%d", round, i))
			}
		}
	}
}

func testNetpollDeadlineReuseAndTimeout() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var buf [16]byte
		_, _ = c.Read(buf[:])
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	// Repeatedly reset and clear deadlines (reuses timer in-place without leaking).
	for i := 0; i < 60; i++ {
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			panic(err)
		}
		if i%3 == 0 {
			if err := conn.SetReadDeadline(time.Time{}); err != nil {
				panic(err)
			}
		}
	}
	// Now verify an actual short read deadline fires cleanly.
	if err := conn.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		panic(err)
	}
	var b [8]byte
	_, err = conn.Read(b[:])
	if err == nil {
		panic("expected timeout error on Read")
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		panic(fmt.Sprintf("expected net timeout error, got %v", err))
	}
	conn.Close()
	<-done
}

func main() {
	testSyncPoolDrain()
	testCopyPointerSliceUnderGC()
	testNetpollDeadlineReuseAndTimeout()
	fmt.Println("P0_AUDIT_FIXES_OK")
}
`
			if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
				t.Fatal(err)
			}
			be, err := llvm.New(spec, opt, false)
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			bin := filepath.Join(t.TempDir(), "p0fixes_"+optName)
			if runtime.GOOS == "windows" {
				bin += ".exe"
			}
			if _, err := driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				GOROOT:     runtime.GOROOT(),
				Target:     spec,
				Backend:    be,
				Opts:       backend.Options{OptLevel: opt, EmitObject: true},
				CacheDir:   sharedTestCacheDir(t),
				RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
				OutputPath: bin,
			}); err != nil {
				t.Fatalf("BuildModule(%s): %v", optName, err)
			}
			out, err := exec.Command(bin).CombinedOutput()
			if err != nil || !strings.Contains(string(out), "P0_AUDIT_FIXES_OK") {
				t.Fatalf("p0fixes_%s failed: err=%v\n%s", optName, err, string(out))
			}
		})
	}

	// 2. Verify CacheKeyer isolates LLVM vs Tier-0 object caches.
	llvmBe, err := llvm.New(spec, backend.OptO0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer llvmBe.Close()
	t0Be := tier0.New(spec)
	defer t0Be.Close()
	if llvmBe.BackendCacheKey(spec) == t0Be.BackendCacheKey(spec) {
		t.Fatalf("expected distinct BackendCacheKey for llvm (%q) vs tier0 (%q)",
			llvmBe.BackendCacheKey(spec), t0Be.BackendCacheKey(spec))
	}
}
