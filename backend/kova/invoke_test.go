package kova_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/kova"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func buildSmallTestUnit(t *testing.T, spec *target.Spec, pkg string, addend int64) *backend.Unit {
	t.Helper()
	i64Tid := hir.TypeID(1)
	fn := mir.NewFunc(pkg+".compute", spec)
	b0 := mir.BlockID(0)
	p0 := fn.Emit(b0, mir.OpParam, i64Tid, 0, "", 0, 1)
	c := fn.Emit(b0, mir.OpConstInt, i64Tid, addend, "", 0, 1)
	sum := fn.Emit(b0, mir.OpAdd, i64Tid, 0, "", 0, 1, p0, c)
	fn.SetReturn(b0, sum, 0)
	return &backend.Unit{
		PkgPath: pkg,
		Target:  spec,
		Types: []hir.TypeDesc{
			{},
			{Kind: hir.TypeInt64, Size: 8, Align: 8},
		},
		Decls: []backend.FuncDecl{
			{
				Sym:         pkg + ".compute",
				ParamTypes:  []hir.TypeID{i64Tid},
				ResultTypes: []hir.TypeID{i64Tid},
			},
		},
		Funcs: []*mir.Func{fn},
	}
}

func libExportsReentrant(libPath string) bool {
	if libPath == "" {
		return false
	}
	out, err := exec.Command("nm", "-gU", libPath).Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "kova_compile_kbc_mem_reentrant")
}

// TestFPD014_ReentrantLibKovaParallelNoLock verifies that when libkova exports
// kova_compile_kbc_mem_reentrant, llgo2 detects and invokes it lock-free across
// concurrent goroutines with bit-exact deterministic outputs and isolated per-call
// error buffers (zero data races under -race).
func TestFPD014_ReentrantLibKovaParallelNoLock(t *testing.T) {
	if !kovaToolchainAvailable() {
		t.Skip("kova toolchain not installed")
	}
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		t.Skipf("unsupported kova host arch %s", runtime.GOARCH)
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	libPath := os.Getenv("LLGO2_KOVA_LIB")
	if libExportsReentrant(libPath) && !kova.HasReentrantLibKova(libPath) {
		t.Fatalf("FPD-014 defect: %s exports kova_compile_kbc_mem_reentrant, but backend/kova did not enable the lock-free reentrant path", libPath)
	}

	bk := kova.NewWithOptions(kova.Options{Target: spec, LibPath: libPath})
	defer bk.Close()

	const numWorkers = 8
	const itersPerWorker = 4

	// Compute sequential golden reference objects for each distinct worker unit.
	units := make([]*backend.Unit, numWorkers)
	golden := make([][]byte, numWorkers)
	for w := 0; w < numWorkers; w++ {
		units[w] = buildSmallTestUnit(t, spec, fmt.Sprintf("fpd014_pkg_%d", w), int64(100+w*7))
		res, cerr := bk.CompileUnit(units[w], backend.Options{OptLevel: backend.OptO2, EmitObject: true})
		if cerr != nil {
			t.Fatalf("sequential CompileUnit worker %d failed: %v", w, cerr)
		}
		if len(res.Object) < 32 {
			t.Fatalf("sequential object too small: %d bytes", len(res.Object))
		}
		if runtime.GOOS == "darwin" {
			if magic := binary.LittleEndian.Uint32(res.Object[0:4]); magic != 0xfeedfacf {
				t.Fatalf("expected Mach-O 64 magic, got 0x%x", magic)
			}
		}
		golden[w] = res.Object
	}

	// Fan out concurrent compilations (valid units + invalid KBC error-path checks).
	var wg sync.WaitGroup
	errCh := make(chan error, numWorkers*(itersPerWorker+1))
	start := make(chan struct{})
	for w := 0; w < numWorkers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for it := 0; it < itersPerWorker; it++ {
				res, cerr := bk.CompileUnit(units[w], backend.Options{OptLevel: backend.OptO2, EmitObject: true})
				if cerr != nil {
					errCh <- fmt.Errorf("worker %d iter %d: %w", w, it, cerr)
					return
				}
				if !bytes.Equal(res.Object, golden[w]) {
					errCh <- fmt.Errorf("worker %d iter %d: object mismatch vs golden (%d vs %d bytes)", w, it, len(res.Object), len(golden[w]))
					return
				}
			}
			// Exercise concurrent error-buffer allocation + kova_free_buf cleanup (in-process libkova only).
			if kova.HasReentrantLibKova(libPath) {
				if err := kova.CompileRawKBCForTest([]byte("BAD_KBC_HEADER_12345"), spec, libPath); err == nil {
					errCh <- fmt.Errorf("worker %d: expected error on malformed KBC input, got nil", w)
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)

	for e := range errCh {
		t.Fatal(e)
	}
}
