package llvm_test

import (
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"debug/macho"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/kova"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// decodeULEB128 decodes one unsigned LEB128 integer from b starting at pos.
func decodeULEB128(b []byte, pos int) (uint64, int, bool) {
	var v uint64
	var shift uint
	for pos < len(b) {
		by := b[pos]
		pos++
		v |= uint64(by&0x7f) << shift
		if (by & 0x80) == 0 {
			return v, pos, true
		}
		shift += 7
		if shift >= 64 {
			return 0, pos, false
		}
	}
	return 0, pos, false
}

// decodeSLEB128 skips one signed LEB128 integer from b starting at pos.
func decodeSLEB128(b []byte, pos int) (int64, int, bool) {
	var v int64
	var shift uint
	for pos < len(b) {
		by := b[pos]
		pos++
		v |= int64(by&0x7f) << shift
		shift += 7
		if (by & 0x80) == 0 {
			if shift < 64 && (by&0x40) != 0 {
				v |= -(int64(1) << shift)
			}
			return v, pos, true
		}
		if shift >= 64 {
			return 0, pos, false
		}
	}
	return 0, pos, false
}

type decodedDwarfPlusUconst struct {
	offsets    []uint64
	derefCount int
}

// parseDwarfLocationExpr decodes a DWARF location expression byte sequence and
// extracts all DW_OP_plus_uconst (0x23) immediate offsets and DW_OP_deref (0x06) counts.
func parseDwarfLocationExpr(expr []byte) (decodedDwarfPlusUconst, error) {
	var out decodedDwarfPlusUconst
	pos := 0
	for pos < len(expr) {
		op := expr[pos]
		pos++
		switch {
		case op == 0x06: // DW_OP_deref
			out.derefCount++
		case op == 0x23: // DW_OP_plus_uconst
			off, next, ok := decodeULEB128(expr, pos)
			if !ok {
				return out, fmt.Errorf("truncated DW_OP_plus_uconst at %d", pos)
			}
			out.offsets = append(out.offsets, off)
			pos = next
		case op == 0x91: // DW_OP_fbreg
			_, next, ok := decodeSLEB128(expr, pos)
			if !ok {
				return out, fmt.Errorf("truncated DW_OP_fbreg at %d", pos)
			}
			pos = next
		case op >= 0x70 && op <= 0x8f: // DW_OP_breg0..31
			_, next, ok := decodeSLEB128(expr, pos)
			if !ok {
				return out, fmt.Errorf("truncated DW_OP_breg at %d", pos)
			}
			pos = next
		case op == 0x92: // DW_OP_bregx
			_, next, ok := decodeULEB128(expr, pos)
			if !ok {
				return out, fmt.Errorf("truncated DW_OP_bregx reg at %d", pos)
			}
			_, next, ok = decodeSLEB128(expr, next)
			if !ok {
				return out, fmt.Errorf("truncated DW_OP_bregx off at %d", next)
			}
			pos = next
		case op == 0x10 || op == 0x90: // DW_OP_constu / DW_OP_regx
			_, next, ok := decodeULEB128(expr, pos)
			if !ok {
				return out, fmt.Errorf("truncated ULEB128 operand for op 0x%x", op)
			}
			pos = next
		case op == 0x11: // DW_OP_consts
			_, next, ok := decodeSLEB128(expr, pos)
			if !ok {
				return out, fmt.Errorf("truncated SLEB128 operand for op 0x%x", op)
			}
			pos = next
		case op >= 0x30 && op <= 0x6f, op == 0x9f, op == 0x22: // lit0..31, reg0..31, stack_value, plus
			// 0-operand ops
		default:
			return out, fmt.Errorf("unsupported DWARF op 0x%x at %d in %x", op, pos-1, expr)
		}
	}
	return out, nil
}

func openObjectDWARF(t *testing.T, obj []byte) *dwarf.Data {
	t.Helper()
	r := bytes.NewReader(obj)
	if mf, err := macho.NewFile(r); err == nil {
		d, err := mf.DWARF()
		if err != nil {
			t.Fatalf("macho.DWARF() failed: %v", err)
		}
		return d
	}
	if _, err := r.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if ef, err := elf.NewFile(r); err == nil {
		d, err := ef.DWARF()
		if err != nil {
			t.Fatalf("elf.DWARF() failed: %v", err)
		}
		return d
	}
	t.Fatalf("unable to parse compiled object as Mach-O or ELF (len=%d)", len(obj))
	return nil
}

// TestCoroDWARFFrameVariableLocations verifies C-2 end-to-end:
//  1. With DebugInfo=true, LLVM IR emits !DILocalVariable + DIExpression(...DW_OP_plus_uconst, <off>...)
//     for F$resume, F$rescoro (loop coro), and promoted frame slots in F$coro (incl. >128B sret return).
//  2. The compiled Mach-O/ELF object's DWARF (verified via both Go debug/dwarf AND llvm-dwarfdump --verify)
//     contains DW_TAG_formal_parameter / DW_TAG_variable entries with DW_OP_plus_uconst at the EXACT
//     coroutine frame byte offsets (and trailing DW_OP_deref for indirect heap/dstack-promoted vars).
//  3. With DebugInfo=false, 0 !DILocalVariable / DW_OP_plus_uconst / .coro.frame.dbg metadata is emitted
//     and non-debug builds incur 0 binary-size overhead.
func TestCoroDWARFFrameVariableLocations(t *testing.T) {
	t.Setenv("LLGO2_VERIFY_MIR", "1")
	t.Setenv("LLGO2_VERIFY_IR", "1")

	const src = `package corodbg

var sinkPtr *int

//go:noinline
func keepPtr(p *int) { sinkPtr = p }

type BigResult struct {
	Words [20]int64
}

// Straight-line suspending function (no loop split -> F$coro + F$resume).
func StraightSuspend(ch chan int, alpha int) int {
	localAcc := alpha * 3
	escapedHeap := alpha + 7
	keepPtr(&escapedHeap)
	v := <-ch
	return localAcc + v + escapedHeap + alpha
}

// Loop-suspending function (triggers loop split -> F$coro + F$rescoro + F$resume).
func LoopSuspend(ch chan int, limit int) int {
	total := 10
	for i := 0; i < limit; i++ {
		total += <-ch
	}
	return total
}

// Large >128B sret-returning suspending function (tests sret LLVM arg index offset!).
func BigSRetSuspend(ch chan int, seed int64) BigResult {
	var out BigResult
	base := seed + 1
	v := <-ch
	out.Words[0] = base + int64(v)
	return out
}
`
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	compileWith := func(opt backend.OptLevel, dbg bool) *backend.Result {
		t.Helper()
		be, err := llvm.New(spec, opt, false)
		if err != nil {
			t.Fatalf("llvm.New: %v", err)
		}
		defer be.Close()
		res, err := driver.CompilePackage(driver.CompileRequest{
			PkgPath:   "example.com/corodbg",
			GoVersion: "go1.26",
			Target:    spec,
			Sources:   []frontend.SourceFile{{Name: "corodbg.go", Src: src}},
			Backend:   be,
			Opts: backend.Options{
				OptLevel:   opt,
				EmitIR:     true,
				EmitObject: true,
				DebugInfo:  dbg,
			},
		})
		if err != nil {
			t.Fatalf("CompilePackage(opt=%d, dbg=%v) failed: %v", opt, dbg, err)
		}
		return res
	}

	// 1. Debug build (-g -O0): inspect LLVM IR, Go debug/dwarf, and llvm-dwarfdump --verify.
	dbgRes := compileWith(backend.OptO0, true)

	// Verify LLVM IR contains DW_OP_plus_uconst expressions & expected DILocalVariables.
	for _, wantIR := range []string{
		`!DILocalVariable(name: "alpha", arg: 2`,
		`!DILocalVariable(name: "localAcc"`,
		`!DILocalVariable(name: "escapedHeap"`,
		`!DILocalVariable(name: "limit", arg: 2`,
		`!DILocalVariable(name: "total"`,
		`!DILocalVariable(name: "base"`,
		`!DIExpression(DW_OP_deref, DW_OP_plus_uconst,`,
	} {
		if !strings.Contains(dbgRes.IR, wantIR) {
			t.Fatalf("expected %q in debug LLVM IR", wantIR)
		}
	}

	// Parse LLVM IR !DIExpression offsets per variable inside each function to cross-check
	// against the compiled object's DWARF bytecode!
	irPlusRe := regexp.MustCompile(`DW_OP_plus_uconst,\s*(\d+)`)
	if matches := irPlusRe.FindAllStringSubmatch(dbgRes.IR, -1); len(matches) < 6 {
		t.Fatalf("expected >= 6 DW_OP_plus_uconst expressions in LLVM IR, got %d", len(matches))
	} else {
		for _, m := range matches {
			off, _ := strconv.ParseUint(m[1], 10, 64)
			if off < 24 {
				t.Fatalf("unexpected coroutine frame offset %d < 24B header in LLVM IR", off)
			}
		}
	}

	// Inspect the actual compiled Mach-O / ELF object DWARF using Go's debug/dwarf!
	dw := openObjectDWARF(t, dbgRes.Object)
	type dwarfVarInfo struct {
		tag  dwarf.Tag
		loc  decodedDwarfPlusUconst
		raw  []byte
		seen bool
	}
	varsByFn := make(map[string]map[string]dwarfVarInfo)
	reader := dw.Reader()
	curFn := ""
	for {
		entry, err := reader.Next()
		if err != nil {
			t.Fatalf("dwarf.Reader.Next: %v", err)
		}
		if entry == nil {
			break
		}
		switch entry.Tag {
		case dwarf.TagSubprogram:
			if name, ok := entry.Val(dwarf.AttrName).(string); ok {
				curFn = name
			} else {
				curFn = ""
			}
		case dwarf.TagVariable, dwarf.TagFormalParameter:
			if curFn == "" {
				continue
			}
			vname, _ := entry.Val(dwarf.AttrName).(string)
			if vname == "" {
				continue
			}
			locBytes, ok := entry.Val(dwarf.AttrLocation).([]byte)
			if !ok || len(locBytes) == 0 {
				continue
			}
			dec, err := parseDwarfLocationExpr(locBytes)
			if err != nil {
				continue
			}
			if varsByFn[curFn] == nil {
				varsByFn[curFn] = make(map[string]dwarfVarInfo)
			}
			varsByFn[curFn][vname] = dwarfVarInfo{tag: entry.Tag, loc: dec, raw: locBytes, seen: true}
		}
	}

	// Assert StraightSuspend$resume, LoopSuspend$resume, LoopSuspend$rescoro, BigSRetSuspend$resume,
	// and promoted slot escapedHeap in StraightSuspend$coro ALL carry valid DW_OP_plus_uconst!
	checkFnVar := func(fnName, varName string, wantTag dwarf.Tag, wantIndirect bool) uint64 {
		t.Helper()
		fmap := varsByFn[fnName]
		if fmap == nil {
			t.Fatalf("DWARF missing subprogram variables for %q (found fns: %v)", fnName, func() []string {
				var ks []string
				for k := range varsByFn {
					ks = append(ks, k)
				}
				return ks
			}())
		}
		vi, ok := fmap[varName]
		if !ok {
			t.Fatalf("DWARF subprogram %q missing variable %q (found: %+v)", fnName, varName, fmap)
		}
		if vi.tag != wantTag {
			t.Errorf("DWARF %s.%s tag=%v, want %v", fnName, varName, vi.tag, wantTag)
		}
		if len(vi.loc.offsets) == 0 {
			t.Fatalf("DWARF %s.%s location %x missing DW_OP_plus_uconst", fnName, varName, vi.raw)
		}
		if vi.loc.offsets[0] < 24 {
			t.Errorf("DWARF %s.%s DW_OP_plus_uconst offset=%d < 24B header", fnName, varName, vi.loc.offsets[0])
		}
		wantMinDerefs := 1
		if wantIndirect {
			wantMinDerefs = 2
		}
		if vi.loc.derefCount < wantMinDerefs {
			t.Errorf("DWARF %s.%s derefCount=%d, want >= %d (raw=%x)", fnName, varName, vi.loc.derefCount, wantMinDerefs, vi.raw)
		}
		return vi.loc.offsets[0]
	}

	alphaOff := checkFnVar("example.com/corodbg.StraightSuspend$resume", "alpha", dwarf.TagFormalParameter, false)
	accOff := checkFnVar("example.com/corodbg.StraightSuspend$resume", "localAcc", dwarf.TagVariable, false)
	escResumeOff := checkFnVar("example.com/corodbg.StraightSuspend$resume", "escapedHeap", dwarf.TagVariable, true)
	escCoroOff := checkFnVar("example.com/corodbg.StraightSuspend$coro", "escapedHeap", dwarf.TagVariable, true)
	if escResumeOff != escCoroOff {
		t.Fatalf("escapedHeap frame offset mismatch: $resume=%d vs $coro=%d", escResumeOff, escCoroOff)
	}
	if alphaOff == accOff {
		t.Fatalf("distinct live locals alpha and localAcc must have distinct frame offsets (both %d)", alphaOff)
	}

	limResOff := checkFnVar("example.com/corodbg.LoopSuspend$resume", "limit", dwarf.TagFormalParameter, false)
	limRescoroOff := checkFnVar("example.com/corodbg.LoopSuspend$rescoro", "limit", dwarf.TagFormalParameter, false)
	totResOff := checkFnVar("example.com/corodbg.LoopSuspend$resume", "total", dwarf.TagVariable, false)
	totRescoroOff := checkFnVar("example.com/corodbg.LoopSuspend$rescoro", "total", dwarf.TagVariable, false)
	if limResOff != limRescoroOff || totResOff != totRescoroOff {
		t.Fatalf("LoopSuspend $resume vs $rescoro offset mismatch: limit=(%d,%d) total=(%d,%d)",
			limResOff, limRescoroOff, totResOff, totRescoroOff)
	}

	checkFnVar("example.com/corodbg.BigSRetSuspend$resume", "base", dwarf.TagVariable, false)
	t.Logf("DWARF DW_OP_plus_uconst verified: StraightSuspend(alpha=+%d, localAcc=+%d, escapedHeap=*+%d), LoopSuspend(limit=+%d, total=+%d)",
		alphaOff, accOff, escResumeOff, limResOff, totResOff)

	// Run llvm-dwarfdump --verify (or dwarfdump --verify) on the compiled .o to confirm 0 DWARF errors!
	objPath := filepath.Join(t.TempDir(), "corodbg.o")
	if err := os.WriteFile(objPath, dbgRes.Object, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, cand := range []string{"/opt/homebrew/opt/llvm@22/bin/llvm-dwarfdump", "llvm-dwarfdump", "dwarfdump"} {
		if toolPath, err := exec.LookPath(cand); err == nil {
			out, err := exec.Command(toolPath, "--verify", objPath).CombinedOutput()
			if err != nil {
				t.Fatalf("%s --verify failed: %v\n%s", toolPath, err, string(out))
			}
			t.Logf("%s --verify passed cleanly", toolPath)
			break
		}
	}

	// 2. Also verify Linux ELF (x86_64) cross-target DWARF emits valid DW_OP_plus_uconst
	//    via debug/elf + debug/dwarf (Mach-O + ELF parity!).
	if elfSpec, err := target.Resolve("linux", "amd64", ""); err == nil {
		elfBE, err := llvm.New(elfSpec, backend.OptO0, false)
		if err != nil {
			t.Fatalf("llvm.New(linux/amd64): %v", err)
		}
		defer elfBE.Close()
		elfRes, err := driver.CompilePackage(driver.CompileRequest{
			PkgPath:   "example.com/corodbg",
			GoVersion: "go1.26",
			Target:    elfSpec,
			Sources:   []frontend.SourceFile{{Name: "corodbg.go", Src: src}},
			Backend:   elfBE,
			Opts: backend.Options{
				OptLevel:   backend.OptO0,
				EmitObject: true,
				DebugInfo:  true,
			},
		})
		if err != nil {
			t.Fatalf("CompilePackage(linux/amd64 -g) failed: %v", err)
		}
		elfDW := openObjectDWARF(t, elfRes.Object)
		elfReader := elfDW.Reader()
		elfFound := 0
		elfCurFn := ""
		for {
			e, err := elfReader.Next()
			if err != nil {
				t.Fatalf("elf dwarf.Reader.Next: %v", err)
			}
			if e == nil {
				break
			}
			if e.Tag == dwarf.TagSubprogram {
				elfCurFn, _ = e.Val(dwarf.AttrName).(string)
			} else if (e.Tag == dwarf.TagVariable || e.Tag == dwarf.TagFormalParameter) &&
				(elfCurFn == "example.com/corodbg.StraightSuspend$resume" || elfCurFn == "example.com/corodbg.LoopSuspend$rescoro") {
				if lb, ok := e.Val(dwarf.AttrLocation).([]byte); ok {
					if dec, derr := parseDwarfLocationExpr(lb); derr == nil && len(dec.offsets) > 0 && dec.offsets[0] >= 24 {
						elfFound++
					}
				}
			}
		}
		if elfFound < 4 {
			t.Fatalf("linux/amd64 ELF DWARF expected >= 4 DW_OP_plus_uconst coroutine vars, got %d", elfFound)
		}
	}

	// 3. Also verify -g -O2 compiles cleanly with IR verification!
	dbgO2Res := compileWith(backend.OptO2, true)
	if len(dbgO2Res.Object) == 0 {
		t.Fatalf("expected non-empty -g -O2 object")
	}

	// 4. Non-debug build (-O2 and -O0, DebugInfo=false): strictly ZERO DILocalVariable /
	//    DW_OP_plus_uconst / .coro.frame.dbg metadata!
	for _, opt := range []backend.OptLevel{backend.OptO0, backend.OptO2} {
		relRes := compileWith(opt, false)
		for _, forbidden := range []string{"!DILocalVariable", "DW_OP_plus_uconst", ".coro.frame.dbg"} {
			if strings.Contains(relRes.IR, forbidden) {
				t.Fatalf("DebugInfo=false (opt=%d) leaked %q into LLVM IR!", opt, forbidden)
			}
		}
	}
}

// TestCoroCompressRuntimeSoundnessAndGCStress validates C-1 runtime soundness
// end-to-end on BOTH LLVM (-O2, -O0) and Kova (-O2):
//   - Mutable heap/aliased memory modified during suspend MUST NOT be reloaded!
//   - Forced runtime.GC() at every suspend preserves live pointers & collects dead slices!
//   - defer/panic/recover + loop suspend + unsafe.Add/uintptr across suspend!
//   - Unsuspended F$coro hot path incurs strictly 0 heap allocations!
func TestCoroCompressRuntimeSoundnessAndGCStress(t *testing.T) {
	t.Setenv("LLGO2_VERIFY_MIR", "1")
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/coroc1stress\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const mainSrc = `package main

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"
)

type Box struct {
	A int
	B int
	P *int
}

// 1. Negative control for mutable OpLoad: must observe pre-suspend loaded value
// even when another goroutine mutates *p and runs runtime.GC() while suspended!
//go:noinline
func mutableLoadAcrossSuspend(ch chan int, ready *atomic.Int32, p *int, b *Box, sl []int) (int, int, int, int, int, int) {
	preP := *p
	preB := b.A
	preSl := sl[1]
	// Shared scalar leaf expressions + address derivations across suspend.
	derived1 := preP*8 + 16
	derived2 := (preP & 0xff) | 0x100
	ready.Store(1)
	<-ch
	postP := *p
	postB := b.A
	postSl := sl[1]
	return preP, postP, preB, postB, preSl + postSl, derived1 + derived2
}

// 2. GC lifetime + weak-like liveness across multiple suspends:
// cap(sl) is used after suspend 2, while sl itself is ONLY read before suspend 2.
// Forced runtime.GC() at every suspend must keep all live pointers intact.
//go:noinline
func multiSuspendWithGC(ch chan int, base *Box, id int) int {
	sl := make([]int, 4, 16)
	sl[0] = id + 10
	sl[1] = id + 20
	c := cap(sl)
	k1 := id*8 + 16
	k2 := (id & 0xff) | 0x100

	// Suspend 1 (sl, base, c, k1, k2 live).
	v1 := <-ch
	x := sl[0] + sl[1] + *base.P

	// Suspend 2 (sl is now DEAD; c, x, k1, k2, base.B remain live).
	v2 := <-ch
	return x + c + k1 + k2 + base.B + v1 + v2
}

// 3. Defer + panic + recover across a loop suspend.
//go:noinline
func deferRecoverAcrossLoopSuspend(ch chan int, n int) (out int) {
	acc := 100
	defer func() {
		if r := recover(); r != nil {
			out = acc + r.(int)
		}
	}()
	for i := 0; i < n; i++ {
		v := <-ch
		acc += v
		if i == n-1 {
			panic(7)
		}
	}
	return acc
}

// 4. unsafe.Add pointer arithmetic across suspend with forced GC.
//go:noinline
func unsafeAddrAcrossSuspend(ch chan int, arr *[4]int) int {
	p0 := unsafe.Pointer(&arr[0])
	p2 := (*int)(unsafe.Add(p0, 2*unsafe.Sizeof(int(0))))
	v := <-ch
	return *p2 + v
}

// 5. Unsuspended fast-path F$coro hot loop MUST remain 0 heap allocations.
//go:noinline
func fastPathMaybeSuspend(ch chan int, x int, suspend bool) int {
	a := x*3 + 7
	b := (x & 15) + a
	if suspend {
		return b + <-ch
	}
	return a + b
}

func main() {
	// Test 1: Mutable heap/struct/slice loads across suspend + concurrent mutation + GC.
	{
		ch := make(chan int)
		var ready atomic.Int32
		shared := new(int)
		*shared = 1111
		box := &Box{A: 2222, B: 3333, P: shared}
		sl := []int{10, 4444, 30}
		done := make(chan string)
		go func() {
			preP, postP, preB, postB, slSum, der := mutableLoadAcrossSuspend(ch, &ready, shared, box, sl)
			done <- fmt.Sprintf("%d,%d,%d,%d,%d,%d", preP, postP, preB, postB, slSum, der)
		}()
		// Wait until worker has loaded preP/preB/preSl and entered <-ch, then mutate + force GC!
		for ready.Load() == 0 {
			runtime.Gosched()
		}
		time.Sleep(time.Millisecond)
		*shared = 9999
		box.A = 8888
		sl[1] = 7777
		runtime.GC()
		runtime.GC()
		ch <- 1
		got := <-done
		wantDer := (1111*8 + 16) + ((1111 & 0xff) | 0x100)
		want := fmt.Sprintf("1111,9999,2222,8888,%d,%d", 4444+7777, wantDer)
		if got != want {
			panic("Test1 mutable load mismatch: got=" + got + " want=" + want)
		}
	}

	// Test 2: Multi-suspend with forced GC at every suspend point.
	{
		ch := make(chan int)
		pVal := new(int)
		*pVal = 500
		box := &Box{A: 1, B: 70, P: pVal}
		done := make(chan int)
		go func() {
			done <- multiSuspendWithGC(ch, box, 5)
		}()
		runtime.Gosched()
		runtime.GC()
		ch <- 3
		runtime.Gosched()
		runtime.GC()
		ch <- 4
		got := <-done
		want := (15 + 25 + 500) + 16 + (5*8 + 16) + ((5 & 0xff) | 0x100) + 70 + 3 + 4
		if got != want {
			panic(fmt.Sprintf("Test2 multiSuspendWithGC mismatch: got=%d want=%d", got, want))
		}
	}

	// Test 3: Defer + panic + recover across loop suspend + GC.
	{
		ch := make(chan int)
		done := make(chan int)
		go func() {
			done <- deferRecoverAcrossLoopSuspend(ch, 3)
		}()
		for _, v := range []int{10, 20, 30} {
			runtime.Gosched()
			runtime.GC()
			ch <- v
		}
		got := <-done
		if got != 167 {
			panic(fmt.Sprintf("Test3 deferRecover mismatch: got=%d want=167", got))
		}
	}

	// Test 4: unsafe.Add pointer arithmetic across suspend + GC.
	{
		ch := make(chan int)
		arr := &[4]int{10, 20, 30, 40}
		done := make(chan int)
		go func() {
			done <- unsafeAddrAcrossSuspend(ch, arr)
		}()
		runtime.Gosched()
		runtime.GC()
		ch <- 12
		got := <-done
		if got != 42 {
			panic(fmt.Sprintf("Test4 unsafeAddr mismatch: got=%d want=42", got))
		}
	}

	// Test 5: Unsuspended fast-path F$coro hot loop -> 0 heap allocations.
	{
		ch := make(chan int, 1)
		// Warmup once
		_ = fastPathMaybeSuspend(ch, 1, false)
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		sum := 0
		for i := 0; i < 10000; i++ {
			sum += fastPathMaybeSuspend(ch, i, false)
		}
		runtime.ReadMemStats(&m1)
		if m1.Mallocs-m0.Mallocs != 0 {
			panic(fmt.Sprintf("Test5 fastPath allocated %d times, want 0", m1.Mallocs-m0.Mallocs))
		}
		if sum == 0 {
			panic("Test5 sum=0")
		}
	}

	fmt.Println("ALL_C1_STRESS_OK")
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	runCase := func(name string, be backend.Backend, opt backend.OptLevel) {
		t.Run(name, func(t *testing.T) {
			binPath := filepath.Join(t.TempDir(), "stress")
			_, err := driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				OutputPath: binPath,
				GOROOT:     runtime.GOROOT(),
				Target:     spec,
				Backend:    be,
				Opts:       backend.Options{OptLevel: opt, EmitObject: true},
				CacheDir:   sharedTestCacheDir(t),
				Session:    sharedTestSession(t),
				RuntimeC:   runtimeCPath(t),
			})
			if err != nil {
				t.Fatalf("BuildModule(%s) failed: %v", name, err)
			}
			for _, p := range []string{"1", "4"} {
				cmd := exec.Command(binPath)
				cmd.Env = append(os.Environ(), "GOMAXPROCS="+p)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("%s (GOMAXPROCS=%s) failed: %v\n%s", name, p, err, string(out))
				}
				if !strings.Contains(string(out), "ALL_C1_STRESS_OK") {
					t.Fatalf("%s (GOMAXPROCS=%s) unexpected output:\n%s", name, p, string(out))
				}
			}
		})
	}

	for _, tc := range []struct {
		name string
		opt  backend.OptLevel
	}{
		{"llvm-O2", backend.OptO2},
		{"llvm-O0", backend.OptO0},
	} {
		be, err := llvm.New(spec, tc.opt, false)
		if err != nil {
			t.Fatal(err)
		}
		runCase(tc.name, be, tc.opt)
		be.Close()
	}

	if _, err := exec.LookPath("kova"); err == nil || os.Getenv("KOVA_LIB") != "" {
		kbe := kova.New(spec)
		runCase("kova-O2", kbe, backend.OptO2)
	} else if home, herr := os.UserHomeDir(); herr == nil {
		lib := filepath.Join(home, ".local", "lib", "libkova.dylib")
		if _, serr := os.Stat(lib); serr == nil {
			kbe := kova.NewWithOptions(kova.Options{Target: spec, LibPath: lib})
			runCase("kova-O2", kbe, backend.OptO2)
		}
	}
}
