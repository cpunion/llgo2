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

func TestM29Stage1EscapeTimerAndMemLimitEndToEnd(t *testing.T) {
	helperSrc := `package helper

import "errors"

var ErrBad = errors.New("bad")
var GlobalSink *Node

type Node struct {
	V int
}

type Wrapper struct {
	P *Node
	K int
}

type View struct {
	Data []byte
	Tag  int
}

//go:noinline
func ParseView(b []byte, fail bool) (View, error) {
	if fail {
		return View{}, ErrBad
	}
	return View{Data: b[1:], Tag: len(b)}, nil
}

//go:noinline
func TouchWithDefer(b []byte) int {
	acc := int(b[0])
	defer func() {
		acc += int(b[len(b)-1])
	}()
	return acc + len(b)
}

//go:noinline
func ChecksumRO(b []byte) uint64 {
	var h uint64 = 1469598103934665603
	for i := 0; i < len(b); i++ {
		h ^= uint64(b[i])
		h *= 1099511628211
	}
	return h
}

//go:noinline
func LeakInnerPtr(w *Wrapper) int {
	GlobalSink = w.P
	return w.K
}

type ByteReader interface {
	FillSum(dst []byte) int
}

type ConstReader struct{ Base byte }

//go:noinline
func (c *ConstReader) FillSum(dst []byte) int {
	sum := 0
	for i := range dst {
		dst[i] = c.Base + byte(i)
		sum += int(dst[i])
	}
	return sum
}
`

	mainSrc := `package main

import (
	"context"
	"fmt"
	"m29test/helper"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:noinline
func useMultiRetSlot(seed byte, fail bool) (int, error) {
	buf := make([]byte, 24)
	buf[0] = seed
	buf[1] = seed + 3
	v, err := helper.ParseView(buf, fail)
	if err != nil {
		return 0, err
	}
	return int(v.Data[0]) + v.Tag, nil
}

//go:noinline
func useDeferNoEscape(seed byte) int {
	buf := make([]byte, 16)
	buf[0] = seed
	buf[15] = seed + 7
	return helper.TouchWithDefer(buf)
}

//go:noinline
func useReadOnlyBytes(s string) uint64 {
	return helper.ChecksumRO([]byte(s))
}

//go:noinline
func useStackAppendLoop(n int, seed byte) int {
	var b []byte
	for i := 0; i < n; i++ {
		b = append(b, seed+byte(i))
	}
	return int(b[0]) + int(b[len(b)-1]) + len(b)
}

//go:noinline
func useIfaceClosedWorldNoEscape(r helper.ByteReader, seed byte) int {
	buf := make([]byte, 32)
	buf[0] = seed
	return r.FillSum(buf)
}

//go:noinline
func usePtrNoEscape(n *helper.Node, k int) int {
	w := &helper.Wrapper{P: n, K: k}
	return helper.LeakInnerPtr(w)
}

func assertZeroAllocs(name string, n int, fn func(i int) int) int {
	_ = fn(0)
	var m1, m2 runtime.MemStats
	runtime.ReadMemStats(&m1)
	acc := 0
	for i := 0; i < n; i++ {
		acc += fn(i)
	}
	runtime.ReadMemStats(&m2)
	if m2.Mallocs-m1.Mallocs > 8 {
		panic(fmt.Sprintf("%s allocated %d times for %d calls", name, m2.Mallocs-m1.Mallocs, n))
	}
	return acc
}

func testTimersAndContexts() int {
	// 1. High-concurrency sharded create + lock-free stop + context.WithTimeout.
	var wg sync.WaitGroup
	var stopped atomic.Int64
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 400; i++ {
				t := time.NewTimer(time.Hour)
				if t.Stop() {
					stopped.Add(1)
				}
				if i%16 == 0 {
					ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
					cancel()
					_ = ctx.Err()
				}
			}
		}(g)
	}
	wg.Wait()
	if stopped.Load() != 16*400 {
		panic(fmt.Sprintf("timer stop mismatch: got %d want %d", stopped.Load(), 16*400))
	}
	// 2. Accurate firing + Reset + AfterFunc + Ticker.
	tm := time.NewTimer(time.Hour)
	if !tm.Reset(8 * time.Millisecond) {
		panic("expected Reset on active timer to return true")
	}
	<-tm.C
	done := make(chan struct{})
	time.AfterFunc(5*time.Millisecond, func() { close(done) })
	<-done
	tk := time.NewTicker(4 * time.Millisecond)
	ticks := 0
	for ticks < 3 {
		<-tk.C
		ticks++
	}
	tk.Stop()
	return int(stopped.Load()) + ticks
}

func testMemLimitAndGCStats() int {
	old := debug.SetMemoryLimit(256 << 20)
	prev := debug.SetMemoryLimit(old)
	if prev != 256<<20 {
		panic(fmt.Sprintf("SetMemoryLimit roundtrip failed: got %d", prev))
	}
	for i := 0; i < 4; i++ {
		_ = make([]byte, 256*1024)
	}
	debug.FreeOSMemory()
	runtime.GC()
	var gs debug.GCStats
	gs.Pause = make([]time.Duration, 16)
	debug.ReadGCStats(&gs)
	if gs.NumGC < 2 || len(gs.Pause) == 0 {
		panic(fmt.Sprintf("ReadGCStats unexpected: numGC=%d pauses=%d", gs.NumGC, len(gs.Pause)))
	}
	return int(gs.NumGC)
}

func main() {
	longStr := strings.Repeat("abcdef0123456789", 256) // 4 KiB dynamic string
	r := helper.ByteReader(&helper.ConstReader{Base: 5})
	node := &helper.Node{V: 99}

	a1 := assertZeroAllocs("multiRetSlot", 500, func(i int) int {
		v, err := useMultiRetSlot(byte(i), i%5 == 0)
		if err != nil {
			return 1
		}
		return v
	})
	a2 := assertZeroAllocs("deferNoEscape", 500, func(i int) int {
		return useDeferNoEscape(byte(i))
	})
	a3 := assertZeroAllocs("readOnlyBytes4K", 500, func(i int) int {
		return int(useReadOnlyBytes(longStr) & 0xff)
	})
	a4 := assertZeroAllocs("stackAppendLoop", 500, func(i int) int {
		return useStackAppendLoop(20, byte(i))
	})
	a5 := assertZeroAllocs("ifaceClosedWorld", 500, func(i int) int {
		return useIfaceClosedWorldNoEscape(r, byte(i))
	})
	a6 := assertZeroAllocs("ptrNoEscape", 500, func(i int) int {
		return usePtrNoEscape(node, i)
	})
	if helper.GlobalSink != node {
		panic("GlobalSink did not receive node")
	}
	t1 := testTimersAndContexts()
	g1 := testMemLimitAndGCStats()
	fmt.Printf("m29-s1-ok a=%d,%d,%d,%d,%d,%d t=%d gc>=%v\n", a1, a2, a3, a4, a5, a6, t1, g1 >= 2)
}
`

	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m29test\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(modDir, "helper"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "helper", "helper.go"), []byte(helperSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := sharedTestCacheDir(t)
	for _, mode := range []struct {
		name string
		opt  backend.OptLevel
		lto  bool
	}{
		{"O2", backend.OptO2, false},
		{"O3-lto", backend.OptO3, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			be, err := llvm.New(spec, mode.opt, true)
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			bin := filepath.Join(t.TempDir(), "m29_s1")
			_, err = driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				GOROOT:     runtime.GOROOT(),
				Target:     spec,
				Backend:    be,
				Opts:       backend.Options{OptLevel: mode.opt, EmitObject: true, EnableLTO: mode.lto},
				CacheDir:   cacheDir,
				RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
				OutputPath: bin,
			})
			if err != nil {
				t.Fatalf("BuildModule(%s) failed: %v", mode.name, err)
			}
			out, err := exec.Command(bin).CombinedOutput()
			if err != nil {
				t.Fatalf("run(%s) failed: %v\n%s", mode.name, err, string(out))
			}
			got := strings.TrimSpace(string(out))
			if !strings.HasPrefix(got, "m29-s1-ok ") || !strings.Contains(got, "t=6403 gc>=true") {
				t.Fatalf("unexpected output (%s): %q", mode.name, got)
			}
			t.Logf("M29 Stage1(%s) PASSED: %s", mode.name, got)
		})
	}
}
