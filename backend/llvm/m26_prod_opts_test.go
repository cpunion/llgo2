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

func TestM26MapHasherGrowDeleteAndSelectShard(t *testing.T) {
	src := `package main

import (
	"bytes"
	"fmt"
	"hash/crc32"
	"io"
	"reflect"
	"sync"
	"sync/atomic"
)

type Node struct{ ID int }

// 20-byte regular-memory prefix + 4-byte trailing alignment padding (24 bytes total).
type KeyStruct struct {
	A uint32
	B uint32
	C uint64
	D uint16
	E uint16
}

//go:noinline
func checkAnyBox(v any) int {
	if x, ok := v.(int); ok {
		return x + 1
	}
	return 0
}

//go:noinline
func crcStr(s string) uint32 {
	return crc32.ChecksumIEEE([]byte(s))
}

func main() {
	// 1. Verify grow-past-8 + delete consistency across fast32, fast64, fast64ptr,
	// faststr, trailing-padding struct, and empty-interface map key types.
	const N = 64
	nodes := make([]*Node, N)
	pm := make(map[*Node]bool)
	m32 := make(map[uint32]int)
	m64 := make(map[uint64]int)
	ms := make(map[string]int)
	mk := make(map[KeyStruct]int)
	ma := make(map[any]int)

	for i := 0; i < N; i++ {
		nodes[i] = &Node{ID: i}
		pm[nodes[i]] = true
		m32[uint32(i)] = i * 3
		m64[uint64(i)*1000003+1] = i * 5
		ms[fmt.Sprintf("k-%d", i)] = i * 7
		k := KeyStruct{A: uint32(i), B: uint32(i * 3), C: uint64(i * 11), D: uint16(i), E: uint16(i ^ 0x55)}
		mk[k] = i * 13
		ma[k] = i * 17
		ma[nodes[i]] = i * 19
	}

	for i := 0; i < N; i += 2 {
		delete(pm, nodes[i])
		delete(m32, uint32(i))
		delete(m64, uint64(i)*1000003+1)
		delete(ms, fmt.Sprintf("k-%d", i))
		k := KeyStruct{A: uint32(i), B: uint32(i * 3), C: uint64(i * 11), D: uint16(i), E: uint16(i ^ 0x55)}
		delete(mk, k)
		delete(ma, k)
		delete(ma, nodes[i])
	}

	if len(pm) != N/2 || len(m32) != N/2 || len(m64) != N/2 || len(ms) != N/2 || len(mk) != N/2 || len(ma) != N {
		panic("unexpected map len after delete")
	}
	rpm := reflect.ValueOf(pm)
	rmk := reflect.ValueOf(mk)
	for i := 0; i < N; i++ {
		want := (i % 2) == 1
		if pm[nodes[i]] != want || rpm.MapIndex(reflect.ValueOf(nodes[i])).IsValid() != want {
			panic("pointer map mismatch")
		}
		if _, ok := m32[uint32(i)]; ok != want {
			panic("uint32 map mismatch")
		}
		if _, ok := m64[uint64(i)*1000003+1]; ok != want {
			panic("uint64 map mismatch")
		}
		if _, ok := ms[fmt.Sprintf("k-%d", i)]; ok != want {
			panic("string map mismatch")
		}
		k := KeyStruct{A: uint32(i), B: uint32(i * 3), C: uint64(i * 11), D: uint16(i), E: uint16(i ^ 0x55)}
		if v, ok := mk[k]; ok != want || (want && v != i*13) || rmk.MapIndex(reflect.ValueOf(k)).IsValid() != want {
			panic("KeyStruct map mismatch")
		}
		if v, ok := ma[k]; ok != want || (want && v != i*17) {
			panic("any(KeyStruct) map mismatch")
		}
		if v, ok := ma[nodes[i]]; ok != want || (want && v != i*19) {
			panic("any(*Node) map mismatch")
		}
	}

	// 2. Non-escaping boxing + dynamic string->[]byte stack slice.
	boxSum := 0
	for i := 0; i < 1000; i++ {
		boxSum += checkAnyBox(i)
	}
	if boxSum != 500500 {
		panic("boxSum mismatch")
	}
	if crcStr("0123456789abcdef") != 1757737011 {
		panic("crcStr mismatch")
	}

	// 3. FlagZeroAppend + raw growslice + large-span cache via 64 KiB io.ReadAll.
	payload := bytes.Repeat([]byte("0123456789abcdef"), 65536/16)
	for i := 0; i < 16; i++ {
		got, err := io.ReadAll(bytes.NewReader(payload))
		if err != nil || len(got) != 65536 || crc32.ChecksumIEEE(got) != 2629362236 {
			panic("io.ReadAll 64k mismatch")
		}
	}

	// 4. Multi-worker shared stop-channel select (lazy 16-shard sel_shards + lock-free try_recv_nb).
	stop := make(chan struct{})
	const workers = 16
	chs := make([]chan int, workers)
	var sum atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		chs[w] = make(chan int, 4)
		wg.Add(1)
		ch := chs[w]
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				case v := <-ch:
					sum.Add(int64(v))
				}
			}
		}()
	}
	for i := 1; i <= 200; i++ {
		chs[i%workers] <- i
	}
	for sum.Load() < 20100 {
	}
	close(stop)
	wg.Wait()
	fmt.Printf("m26-ok sum=%d\n", sum.Load())
}
`
	tmpDir := t.TempDir()
	modDir := filepath.Join(tmpDir, "mod")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m26test\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	bin := filepath.Join(tmpDir, "m26test")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   filepath.Join(tmpDir, "cache"),
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: bin,
	}); err != nil {
		t.Fatalf("BuildModule failed: %v", err)
	}
	out, err := exec.Command(bin).CombinedOutput()
	if err != nil {
		t.Fatalf("run m26test failed: %v\n%s", err, string(out))
	}
	if got := strings.TrimSpace(string(out)); got != "m26-ok sum=20100" {
		t.Fatalf("unexpected output: %q", got)
	}
}
