package llvm_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/driver/native"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// irCaptureBackend wraps a real backend.Backend to capture the exact emitted
// LLVM IR for target packages during BuildModule tests.
type irCaptureBackend struct {
	*llvm.Backend
	targetPkg string
	mu        sync.Mutex
	captured  map[string]string
}

func (b *irCaptureBackend) CompileUnit(unit *backend.Unit, opts backend.Options) (*backend.Result, error) {
	if b.targetPkg == "" || unit.PkgPath == b.targetPkg {
		opts.EmitIR = true
	}
	res, err := b.Backend.CompileUnit(unit, opts)
	if err == nil && res != nil && res.IR != "" && (b.targetPkg == "" || unit.PkgPath == b.targetPkg) {
		b.mu.Lock()
		if b.captured == nil {
			b.captured = make(map[string]string)
		}
		b.captured[unit.PkgPath] = res.IR
		b.mu.Unlock()
	}
	return res, err
}

// extractLLVMFuncIR extracts the complete LLVM IR function body (every
// instruction line, excluding labels/comments/braces) for a `define ... @<sym>`
// matching symSubstr.
func extractLLVMFuncIR(t *testing.T, irText, symSubstr string) (header string, fullBlock string, insts []string) {
	t.Helper()
	lines := strings.Split(irText, "\n")
	inFn := false
	var rawLines []string
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if !inFn {
			if strings.HasPrefix(trim, "define ") && (strings.Contains(trim, "@"+symSubstr+"(") || strings.Contains(trim, `@"`+symSubstr+`"`)) {
				inFn = true
				header = trim
				rawLines = append(rawLines, line)
			}
			continue
		}
		rawLines = append(rawLines, line)
		if trim == "}" {
			break
		}
		// Strip trailing inline IR comments (`; ...`) before checking for labels.
		if idx := strings.Index(trim, ";"); idx >= 0 {
			trim = strings.TrimSpace(trim[:idx])
		}
		if trim == "" || strings.HasSuffix(trim, ":") {
			continue
		}
		insts = append(insts, trim)
	}
	if header == "" {
		t.Fatalf("LLVM IR function matching %q not found", symSubstr)
	}
	return header, strings.Join(rawLines, "\n"), insts
}

func countIRCalls(insts []string) []string {
	var calls []string
	for _, ins := range insts {
		if (strings.Contains(ins, "call ") || strings.Contains(ins, "invoke ")) &&
			!strings.Contains(ins, "@llvm.lifetime.") {
			calls = append(calls, ins)
		}
	}
	return calls
}

func assertNoLLVMIRForbidden(t *testing.T, label, fullBlock string, insts []string, forbidden ...string) {
	t.Helper()
	for _, ins := range insts {
		for _, bad := range forbidden {
			if strings.Contains(ins, bad) {
				t.Fatalf("LLVM IR violation in %s: unexpected %q in instruction %q\nFull IR:\n%s",
					label, bad, ins, fullBlock)
			}
		}
	}
}

// disassembleFunc extracts the exact machine instructions of a single symbol
// from a compiled native executable using `otool -tv` (macOS) or `objdump -d` (Linux).
func disassembleFunc(t *testing.T, binPath, symSubstr string) (string, []string) {
	t.Helper()
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.Command("otool", "-tv", binPath)
	} else {
		cmd = exec.Command("objdump", "-d", binPath)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("disassemble %s failed: %v\n%s", binPath, err, string(out))
	}
	lines := strings.Split(string(out), "\n")
	var foundHeader string
	var insns []string
	inFunc := false
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		isHeader := false
		if runtime.GOOS == "darwin" {
			if strings.HasSuffix(trim, ":") && !strings.HasPrefix(trim, "0") && !strings.Contains(trim, "\t") {
				isHeader = true
			}
		} else {
			if strings.HasSuffix(trim, ">:") {
				isHeader = true
			}
		}
		if isHeader {
			if inFunc {
				break
			}
			if strings.Contains(trim, symSubstr) {
				inFunc = true
				foundHeader = trim
			}
			continue
		}
		if inFunc && trim != "" {
			if runtime.GOOS != "darwin" {
				// objdump -d emits hex-only continuation lines for multi-byte x86-64
				// padding (no mnemonic column) and trailing alignment padding (nop/int3).
				parts := strings.Split(line, "\t")
				if len(parts) < 3 {
					continue
				}
				mnem := strings.Fields(strings.TrimSpace(parts[2]))
				if len(mnem) == 0 {
					continue
				}
				op := mnem[0]
				if op == "int3" || op == "nop" || op == "nopl" || op == "nopw" {
					continue
				}
			}
			insns = append(insns, trim)
		}
	}
	if foundHeader == "" {
		t.Fatalf("symbol matching %q not found in disassembly of %s", symSubstr, binPath)
	}
	return foundHeader, insns
}

func assertNoAtomicRMW(t *testing.T, label string, insns []string) {
	t.Helper()
	atomicOps := []string{"ldadd", "ldclr", "ldset", "swp", "cas", "ldxr", "stxr", "lock "}
	for _, ins := range insns {
		low := strings.ToLower(ins)
		parts := strings.SplitN(low, "\t", 2)
		body := low
		if len(parts) == 2 {
			body = parts[1]
		}
		for _, bad := range atomicOps {
			if strings.HasPrefix(strings.TrimSpace(body), bad) {
				t.Fatalf("ADR-09 violation in %s: unexpected atomic RMW %q in:\n%s",
					label, ins, strings.Join(insns, "\n"))
			}
		}
	}
}

func countInsnContaining(insns []string, sub string) int {
	n := 0
	for _, ins := range insns {
		if strings.Contains(ins, sub) {
			n++
		}
	}
	return n
}

func TestADR09Tier0AndTier1AndCoalescingIRAndAsm(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("instruction-level IR + disassembly test targets macOS/Linux")
	}
	tmp := t.TempDir()

	cHelper := filepath.Join(tmp, "helper.c")
	if err := os.WriteFile(cHelper, []byte(`
#include <stdint.h>
int32_t user_fast(int32_t x) { return x * 3 + 1; }
int32_t c_work(int32_t x) { return x + 7; }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	helperObj, _, err := native.CompileUnit(native.CompileRequest{
		WorkDir:    tmp,
		SourcePath: cHelper,
		Flags:      []string{"-O2"},
		TargetFP:   spec.Fingerprint(),
		TempDir:    tmp,
	})
	if err != nil {
		t.Fatalf("compile helper.c failed: %v", err)
	}

	goSrc := `package main

//go:linkname cAbs C.abs
func cAbs(x int32) int32

//llgo:nonblocking
//go:linkname cUserFast C.user_fast
func cUserFast(x int32) int32

//go:linkname cWork C.c_work
func cWork(x int32) int32

//go:noinline
func callTier0Allowlist(x int32) int32 {
	return cAbs(x)
}

//go:noinline
func callTier0Explicit(x int32) int32 {
	return cUserFast(x)
}

//go:noinline
func callTier1Single(x int32) int32 {
	return cWork(x)
}

//go:noinline
func callTier1Coalesced3(x int32) int32 {
	a := cWork(x)
	b := cWork(a + 1)
	c := cWork(b + 2)
	return c
}

func main() {
	println(
		int(callTier0Allowlist(-42)),
		int(callTier0Explicit(10)),
		int(callTier1Single(5)),
		int(callTier1Coalesced3(1)),
	)
}
`
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	binPath := filepath.Join(tmp, "adr09_asm_bin")
	res, err := driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: goSrc}},
		Backend:    be,
		RuntimeC:   runtimeCPath(t),
		ExtraLibs:  []string{helperObj},
		OutputPath: binPath,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitIR: true, EmitObject: true},
	})
	if err != nil {
		t.Fatalf("BuildExecutable failed: %v", err)
	}

	// Verify runtime correctness first.
	out, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("running binary failed: %v\n%s", err, string(out))
	}
	if strings.TrimSpace(string(out)) != "42 31 12 25" {
		t.Fatalf("unexpected output: got %q, want %q", strings.TrimSpace(string(out)), "42 31 12 25")
	}

	// ==================== FULL-FUNCTION LLVM IR INSTRUCTION CHECKS ====================

	// 1. Tier-0 allowlisted C.abs: exact 2 IR instructions (call @llvm.abs/@abs + ret), ZERO overhead!
	_, irAbs, absInsts := extractLLVMFuncIR(t, res.IR, "main.callTier0Allowlist")
	t.Logf("LLVM IR main.callTier0Allowlist (%d insts):\n%s", len(absInsts), irAbs)
	assertNoLLVMIRForbidden(t, "main.callTier0Allowlist", irAbs, absInsts,
		"alloca", "load ", "store ", "atomicrmw", "cmpxchg", "br ",
		"__llgo2_tls_m_state", "__llgo2_enter_c", "__llgo2_exit_c", "__llgo2_exitsyscall_slow", "__llgo2_cgocall")
	if len(absInsts) > 2 {
		t.Fatalf("Tier-0 C.abs IR must have <=2 instructions (call + ret), got %d:\n%s", len(absInsts), irAbs)
	}
	if calls := countIRCalls(absInsts); len(calls) != 1 || (!strings.Contains(calls[0], "@abs(") && !strings.Contains(calls[0], "@llvm.abs.")) {
		t.Fatalf("Tier-0 C.abs IR expected exactly 1 direct abs call, got %v:\n%s", calls, irAbs)
	}

	// 2. Tier-0 explicit //llgo:nonblocking C.user_fast: EXACTLY 2 IR instructions (tail call @user_fast + ret)!
	_, irFast, fastInsts := extractLLVMFuncIR(t, res.IR, "main.callTier0Explicit")
	t.Logf("LLVM IR main.callTier0Explicit (%d insts):\n%s", len(fastInsts), irFast)
	assertNoLLVMIRForbidden(t, "main.callTier0Explicit", irFast, fastInsts,
		"alloca", "load ", "store ", "atomicrmw", "cmpxchg", "br ",
		"__llgo2_tls_m_state", "__llgo2_enter_c", "__llgo2_exit_c", "__llgo2_exitsyscall_slow", "__llgo2_cgocall")
	if len(fastInsts) != 2 {
		t.Fatalf("Tier-0 //llgo:nonblocking IR must have EXACTLY 2 instructions (tail call + ret), got %d:\n%s", len(fastInsts), irFast)
	}
	if calls := countIRCalls(fastInsts); len(calls) != 1 || !strings.Contains(calls[0], "@user_fast(") {
		t.Fatalf("Tier-0 //llgo:nonblocking IR expected exactly 1 @user_fast call, got %v:\n%s", calls, irFast)
	}

	// 3. Tier-1 single C call: exact inline TLS enter/exit IR, ZERO alloca/atomics/enter_c/exit_c!
	_, irT1, t1Insts := extractLLVMFuncIR(t, res.IR, "main.callTier1Single")
	t.Logf("LLVM IR main.callTier1Single (%d insts):\n%s", len(t1Insts), irT1)
	assertNoLLVMIRForbidden(t, "main.callTier1Single", irT1, t1Insts,
		"alloca", "atomicrmw", "cmpxchg", "__llgo2_enter_c", "__llgo2_exit_c", "__llgo2_cgocall", "__llgo2_alloc")
	if calls := countIRCalls(t1Insts); len(calls) != 2 {
		t.Fatalf("Tier-1 single IR expected exactly 2 calls (@c_work + cold @__llgo2_exitsyscall_slow), got %d (%v):\n%s", len(calls), calls, irT1)
	}
	if countInsnContaining(t1Insts, "store i64 1, ptr") != 1 || countInsnContaining(t1Insts, "store i64 0, ptr") != 1 {
		t.Fatalf("Tier-1 single IR expected exactly 1 enter store and 1 exit store:\n%s", irT1)
	}
	if len(t1Insts) > 11 {
		t.Fatalf("Tier-1 single IR bloated (%d insts > 11):\n%s", len(t1Insts), irT1)
	}

	// 4. Tier-1 coalesced 3-call block: 3 @c_work calls + ONLY 1 TLS enter/exit pair in IR!
	_, irCoal, coalInsts := extractLLVMFuncIR(t, res.IR, "main.callTier1Coalesced3")
	t.Logf("LLVM IR main.callTier1Coalesced3 (%d insts):\n%s", len(coalInsts), irCoal)
	assertNoLLVMIRForbidden(t, "main.callTier1Coalesced3", irCoal, coalInsts,
		"alloca", "atomicrmw", "cmpxchg", "__llgo2_enter_c", "__llgo2_exit_c", "__llgo2_cgocall", "__llgo2_alloc")
	if calls := countIRCalls(coalInsts); len(calls) != 4 {
		t.Fatalf("Tier-1 coalesced-3 IR expected exactly 4 calls (3x @c_work + 1x cold @__llgo2_exitsyscall_slow), got %d (%v):\n%s", len(calls), calls, irCoal)
	}
	if countInsnContaining(coalInsts, "@__llgo2_tls_m_state") != 1 {
		t.Fatalf("Tier-1 coalesced-3 IR expected exactly 1 TLS lookup:\n%s", irCoal)
	}
	if countInsnContaining(coalInsts, "store i64 1, ptr") != 1 || countInsnContaining(coalInsts, "store i64 0, ptr") != 1 {
		t.Fatalf("Tier-1 coalesced-3 IR expected exactly 1 enter store and 1 exit store across 3 calls:\n%s", irCoal)
	}
	if len(coalInsts) > 15 {
		t.Fatalf("Tier-1 coalesced-3 IR bloated (%d insts > 15):\n%s", len(coalInsts), irCoal)
	}

	// ==================== NATIVE MACHINE-CODE DISASSEMBLY CHECKS ====================

	hdr, insns := disassembleFunc(t, binPath, "main.callTier0Allowlist")
	t.Logf("%s (%d insns):\n%s", hdr, len(insns), strings.Join(insns, "\n"))
	assertNoAtomicRMW(t, hdr, insns)
	for _, forbidden := range []string{"__llgo2_enter_c", "__llgo2_exit_c", "__llgo2_exitsyscall_slow", "__llgo2_tls_m_state", "tlv_get_addr", "__llgo2_cgocall"} {
		if countInsnContaining(insns, forbidden) != 0 {
			t.Fatalf("ADR-09 Tier-0 asm violation in %s: found %q:\n%s", hdr, forbidden, strings.Join(insns, "\n"))
		}
	}
	if len(insns) > 4 {
		t.Fatalf("ADR-09 Tier-0 asm violation in %s: expected <=4 instructions, got %d:\n%s", hdr, len(insns), strings.Join(insns, "\n"))
	}

	hdr, insns = disassembleFunc(t, binPath, "main.callTier0Explicit")
	t.Logf("%s (%d insns):\n%s", hdr, len(insns), strings.Join(insns, "\n"))
	assertNoAtomicRMW(t, hdr, insns)
	if len(insns) > 4 {
		t.Fatalf("ADR-09 Tier-0 asm violation in %s: expected <=4 instructions, got %d:\n%s", hdr, len(insns), strings.Join(insns, "\n"))
	}

	hdr, insns = disassembleFunc(t, binPath, "main.callTier1Single")
	assertNoAtomicRMW(t, hdr, insns)
	if countInsnContaining(insns, "__llgo2_exitsyscall_slow") != 1 {
		t.Fatalf("ADR-09 Tier-1 asm expected 1 exitsyscall_slow in %s:\n%s", hdr, strings.Join(insns, "\n"))
	}

	hdr, insns = disassembleFunc(t, binPath, "main.callTier1Coalesced3")
	assertNoAtomicRMW(t, hdr, insns)
	if countInsnContaining(insns, "c_work") != 3 || countInsnContaining(insns, "__llgo2_exitsyscall_slow") != 1 {
		t.Fatalf("ADR-09 Coalesce asm expected 3 c_work + 1 exitsyscall_slow in %s:\n%s", hdr, strings.Join(insns, "\n"))
	}
}

func TestADR09DirectCgoZeroCgocallAndNoEscapeIRAndAsm(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("instruction-level IR + disassembly test targets macOS/Linux")
	}
	callsSrc := `package main

import (
	"fmt"
	"syscall"
)

//go:noinline
func CallCgoAbs(x int32) int32 {
	return wrapCgoAbs(x)
}

//go:noinline
func CallCgoAdd(a, b int32) int32 {
	return wrapCgoAdd(a, b)
}

//go:noinline
func CallCgoNoEscape(v int32) int32 {
	return wrapCgoNoEscape(v)
}

//go:noinline
func CallCgoErrno(x int32) (int32, bool) {
	r, err := wrapCgoErrno(x)
	return r, err == syscall.ERANGE
}

func main() {
	rOk, eOk := CallCgoErrno(5)
	rBad, eBad := CallCgoErrno(-3)
	fmt.Printf("abs=%d add=%d noesc=%d ok=%d,%t bad=%d,%t\n",
		int(CallCgoAbs(-77)), int(CallCgoAdd(19, 23)), int(CallCgoNoEscape(99)),
		int(rOk), eOk, int(rBad), eBad)
}
`
	src := `package main

/*
#include <errno.h>
#include <stdlib.h>

static int c_add(int a, int b) { return a + b; }
static void fill_noescape(int *p, int v) { *p = v; }
static int c_err(int x) {
	if (x < 0) {
		errno = ERANGE;
		return -1;
	}
	return x + 10;
}
*/
// #cgo noescape fill_noescape
// #cgo nocallback fill_noescape
import "C"

func wrapCgoAbs(x int32) int32    { return int32(C.abs(C.int(x))) }
func wrapCgoAdd(a, b int32) int32 { return int32(C.c_add(C.int(a), C.int(b))) }
func wrapCgoErrno(x int32) (int32, error) {
	r, err := C.c_err(C.int(x))
	return int32(r), err
}
func wrapCgoNoEscape(v int32) int32 {
	var local C.int
	C.fill_noescape(&local, C.int(v))
	return int32(local)
}
`
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module adr09cgo\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(src), 0o644)
	_ = os.WriteFile(filepath.Join(pkgDir, "calls.go"), []byte(callsSrc), 0o644)

	binPath := filepath.Join(tmp, "adr09_cgo_bin")
	spec, _ := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	rawBe, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatal(err)
	}
	capBe := &irCaptureBackend{Backend: rawBe, targetPkg: "adr09cgo"}
	defer capBe.Close()

	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  pkgDir,
		EntryPkg:   ".",
		OutputPath: binPath,
		CacheDir:   sharedTestCacheDir(t),
		Target:     spec,
		Backend:    capBe,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitIR: true},
	})
	if err != nil {
		t.Fatalf("BuildModule failed: %v", err)
	}

	got, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("running binary failed: %v\n%s", err, string(got))
	}
	want := "abs=77 add=42 noesc=99 ok=15,false bad=-1,true\n"
	if string(got) != want {
		t.Fatalf("output mismatch: got %q, want %q", string(got), want)
	}

	pkgIR := capBe.captured["adr09cgo"]
	if pkgIR == "" {
		t.Fatalf("failed to capture LLVM IR for adr09cgo")
	}

	// ==================== FULL-FUNCTION LLVM IR CHECKS FOR import "C" ====================

	// 1. CallCgoAbs (C.abs): EXACTLY 2 IR instructions (tail call @_llgo2__cgo_*_Cfunc_abs + ret)!
	_, irAbs, absInsts := extractLLVMFuncIR(t, pkgIR, "adr09cgo.CallCgoAbs")
	t.Logf("LLVM IR adr09cgo.CallCgoAbs (%d insts):\n%s", len(absInsts), irAbs)
	assertNoLLVMIRForbidden(t, "adr09cgo.CallCgoAbs", irAbs, absInsts,
		"alloca", "load ", "store ", "atomicrmw", "cmpxchg", "br ",
		"__llgo2_tls_m_state", "__llgo2_enter_c", "__llgo2_exit_c", "__llgo2_exitsyscall_slow", "__llgo2_cgocall", "runtime.cgocall")
	if len(absInsts) != 2 {
		t.Fatalf("C.abs IR must have EXACTLY 2 instructions (direct call + ret), got %d:\n%s", len(absInsts), irAbs)
	}
	if calls := countIRCalls(absInsts); len(calls) != 1 || !strings.Contains(calls[0], "_Cfunc_abs(") {
		t.Fatalf("C.abs IR expected 1 direct _Cfunc_abs call, got %v:\n%s", calls, irAbs)
	}

	// 2. CallCgoAdd (C.c_add): direct C-ABI call + inline TLS enter/exit, ZERO _cgo_frame / alloca / cgocall!
	_, irAdd, addInsts := extractLLVMFuncIR(t, pkgIR, "adr09cgo.CallCgoAdd")
	t.Logf("LLVM IR adr09cgo.CallCgoAdd (%d insts):\n%s", len(addInsts), irAdd)
	assertNoLLVMIRForbidden(t, "adr09cgo.CallCgoAdd", irAdd, addInsts,
		"alloca", "atomicrmw", "cmpxchg", "__llgo2_enter_c", "__llgo2_exit_c", "__llgo2_cgocall", "runtime.cgocall", "__llgo2_alloc")
	if calls := countIRCalls(addInsts); len(calls) != 2 {
		t.Fatalf("C.c_add IR expected 2 calls (_Cfunc_c_add + cold exitsyscall_slow), got %d (%v):\n%s", len(calls), calls, irAdd)
	}
	if len(addInsts) > 11 {
		t.Fatalf("C.c_add IR bloated (%d insts > 11):\n%s", len(addInsts), irAdd)
	}

	// 3. CallCgoNoEscape (#cgo noescape + #cgo nocallback fill_noescape):
	//    MUST stack-allocate `local` (ZERO __llgo2_alloc_gc!) AND keep Tier-1 inline TLS enter/exit!
	_, irNoEsc, noEscInsts := extractLLVMFuncIR(t, pkgIR, "adr09cgo.CallCgoNoEscape")
	t.Logf("LLVM IR adr09cgo.CallCgoNoEscape (%d insts):\n%s", len(noEscInsts), irNoEsc)
	assertNoLLVMIRForbidden(t, "adr09cgo.CallCgoNoEscape", irNoEsc, noEscInsts,
		"__llgo2_alloc", "atomicrmw", "cmpxchg", "__llgo2_enter_c", "__llgo2_exit_c", "__llgo2_cgocall", "runtime.cgocall")
	if countInsnContaining(noEscInsts, "alloca ") < 1 {
		t.Fatalf("C.fill_noescape IR expected stack alloca for &local:\n%s", irNoEsc)
	}
	if calls := countIRCalls(noEscInsts); len(calls) != 2 {
		t.Fatalf("C.fill_noescape IR expected exactly 2 calls (_Cfunc_fill_noescape + cold exitsyscall_slow), got %d (%v):\n%s", len(calls), calls, irNoEsc)
	}

	// 4. _C2func_c_err (2-return errno CGo call): ZERO __llgo2_cgocall, ZERO heap alloc for &_errno!
	_, irErr, errInsts := extractLLVMFuncIR(t, pkgIR, "adr09cgo._C2func_c_err")
	t.Logf("LLVM IR adr09cgo._C2func_c_err (%d insts):\n%s", len(errInsts), irErr)
	assertNoLLVMIRForbidden(t, "adr09cgo._C2func_c_err", irErr, errInsts,
		"__llgo2_cgocall", "runtime.cgocall", "__llgo2_enter_c", "__llgo2_exit_c", "atomicrmw", "cmpxchg")
	if countInsnContaining(errInsts, "_C2func_c_err(") != 1 {
		t.Fatalf("_C2func_c_err IR expected 1 direct @_llgo2__cgo_*_C2func_c_err call:\n%s", irErr)
	}
	// Verify _errno itself stayed on stack (only error boxing on the error branch may allocate, NOT before C call!).
	if countInsnContaining(errInsts, "alloca ") < 1 {
		t.Fatalf("_C2func_c_err IR expected stack alloca for _errno:\n%s", irErr)
	}

	// ==================== NATIVE MACHINE-CODE DISASSEMBLY CHECKS ====================
	for _, fn := range []string{".CallCgoAbs", ".CallCgoAdd", ".CallCgoNoEscape", ".CallCgoErrno"} {
		hdr, insns := disassembleFunc(t, binPath, fn)
		t.Logf("%s (%d insns):\n%s", hdr, len(insns), strings.Join(insns, "\n"))
		assertNoAtomicRMW(t, hdr, insns)
		for _, forbidden := range []string{"__llgo2_cgocall", "runtime.cgocall", "__llgo2_enter_c", "__llgo2_exit_c"} {
			if countInsnContaining(insns, forbidden) != 0 {
				t.Fatalf("ADR-09 CGo asm violation in %s: found %q:\n%s", hdr, forbidden, strings.Join(insns, "\n"))
			}
		}
	}

	hdr, insns := disassembleFunc(t, binPath, ".CallCgoAbs")
	if len(insns) > 4 || countInsnContaining(insns, "__llgo2_exitsyscall_slow") != 0 {
		t.Fatalf("ADR-09 C.abs asm must be <=4 insns with zero TLS in %s:\n%s", hdr, strings.Join(insns, "\n"))
	}

	hdr, insns = disassembleFunc(t, binPath, ".CallCgoNoEscape")
	if countInsnContaining(insns, "__llgo2_alloc_gc") != 0 {
		t.Fatalf("ADR-09 #cgo noescape asm violation in %s: &local escaped to heap:\n%s", hdr, strings.Join(insns, "\n"))
	}
	if countInsnContaining(insns, "__llgo2_exitsyscall_slow") != 1 {
		t.Fatalf("ADR-09 orthogonality asm violation in %s: #cgo noescape/#cgo nocallback MUST keep Tier-1 TLS:\n%s", hdr, strings.Join(insns, "\n"))
	}
}

func TestADR09SysmonLazyDetachMBlockingC(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("sysmon Detach-M test targets macOS/Linux")
	}
	src := `package main

/*
#include <unistd.h>
static int block_in_c_ms(int ms) {
	usleep((useconds_t)ms * 1000u);
	return 123;
}
*/
import "C"

import (
	"fmt"
	"runtime"
	"time"
)

func main() {
	runtime.GOMAXPROCS(1)
	start := time.Now()
	fastDone := make(chan time.Duration, 1)
	slowDone := make(chan int, 1)

	go func() {
		r := int(C.block_in_c_ms(120))
		slowDone <- r
	}()
	go func() {
		fastDone <- time.Since(start)
	}()

	fastElapsed := <-fastDone
	res := <-slowDone
	totalElapsed := time.Since(start)
	fmt.Printf("res=%d fast_ms=%d total_ms=%d\n", res, fastElapsed.Milliseconds(), totalElapsed.Milliseconds())
}
`
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module adr09detach\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(src), 0o644)

	binPath := filepath.Join(tmp, "adr09_detach_bin")
	spec, _ := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	be, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  pkgDir,
		EntryPkg:   ".",
		OutputPath: binPath,
		CacheDir:   sharedTestCacheDir(t),
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2},
	})
	if err != nil {
		t.Fatalf("BuildModule failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath)
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running detach test failed: %v\n%s", err, string(out))
	}
	t.Logf("sysmon Detach-M output: %s", strings.TrimSpace(string(out)))

	var res int
	var fastMs, totalMs int64
	if _, err := parseDetachLine(strings.TrimSpace(string(out)), &res, &fastMs, &totalMs); err != nil {
		t.Fatalf("unexpected output format %q: %v", string(out), err)
	}
	if res != 123 {
		t.Fatalf("expected res=123, got %d", res)
	}
	if fastMs >= 90 {
		t.Fatalf("sysmon failed to detach blocking C M on GOMAXPROCS=1: fast goroutine stalled %dms (total=%dms)", fastMs, totalMs)
	}
}

func parseDetachLine(s string, res *int, fastMs, totalMs *int64) (int, error) {
	n := 0
	for _, field := range strings.Fields(s) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		var val int64
		for i := 0; i < len(v); i++ {
			if v[i] < '0' || v[i] > '9' {
				return n, os.ErrInvalid
			}
			val = val*10 + int64(v[i]-'0')
		}
		switch k {
		case "res":
			*res = int(val)
			n++
		case "fast_ms":
			*fastMs = val
			n++
		case "total_ms":
			*totalMs = val
			n++
		}
	}
	if n != 3 {
		return n, os.ErrInvalid
	}
	return n, nil
}
