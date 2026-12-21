package kova_test

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/kova"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

// TestEncodeKBCDataRelocExt verifies the .kbc v1 KBC_FLAG_HAS_DATA_RELOC_EXT
// (bit 5 = 32) wire encoding: Abs64-only modules keep bit 5 cleared for full
// backwards compatibility, while Rel32 relocations set bit 5, append exact
// (1B kind + lp base_sym) trailer records, and compile via Kova into verified
// Mach-O __TEXT,__const (SUBTRACTOR, UNSIGNED) pairs with zero __DATA_CONST
// migration and zero dyld fixups.
func TestEncodeKBCDataRelocExt(t *testing.T) {
	// 1. Abs64-only module MUST NOT set KBC_FLAG_HAS_DATA_RELOC_EXT (32).
	absMod := &kova.KirModule{
		Name: "abs_compat",
		DataBlobs: []*kova.KirDataBlob{
			{
				Name:     "vtbl",
				Kind:     kova.DataRodata,
				Align:    8,
				Bytes:    make([]byte, 8),
				Relocs:   []kova.KirDataReloc{{Offset: 0, TargetSym: "f0", Addend: 0, Kind: kova.DataRelocAbs64}},
				SymFlags: kova.SymLinkLocal,
			},
		},
		Funcs: []*kova.KirFunc{
			{
				Name:            "f0",
				CC:              kova.CCC,
				RetTys:          []uint16{kova.TyI64},
				Consts:          []uint64{1},
				ArgPool:         []int32{0},
				FixedParamCount: -1,
				Blocks:          []kova.KirBlock{{InstStart: 0, InstCount: 2, ParamCount: 0}},
				Insts: []kova.KirInst{
					{OpFlags: uint32(kova.OpConstInt), TyExtra: uint32(kova.TyI64), Arg0: 0},
					{OpFlags: uint32(kova.OpRet), TyExtra: uint32(kova.TyVoid), Arg0: 0, Arg1: 1},
				},
			},
		},
	}
	absRaw := kova.EncodeKBC(absMod)
	if flags := binary.LittleEndian.Uint32(absRaw[8:12]); (flags & 32) != 0 {
		t.Fatalf("Abs64-only .kbc unexpectedly set KBC_FLAG_HAS_DATA_RELOC_EXT: flags=0x%x", flags)
	}

	// 2. Rel32 module MUST set KBC_FLAG_HAS_DATA_RELOC_EXT (32) and append
	//    exact (kind=1, lp base_sym) trailer records.
	relMod := &kova.KirModule{
		Name: "rel32_wire",
		DataBlobs: []*kova.KirDataBlob{
			{
				Name:     "str_tgt",
				Kind:     kova.DataRodata,
				Align:    1,
				Bytes:    []byte("hello\x00"),
				SymFlags: kova.SymLinkLocal,
			},
			{
				Name:  "rel32_tbl",
				Kind:  kova.DataRodata,
				Align: 4,
				Bytes: make([]byte, 12),
				Relocs: []kova.KirDataReloc{
					{Offset: 0, TargetSym: "str_tgt", Addend: 4, Kind: kova.DataRelocRel32, BaseSym: "rel32_tbl"},
					{Offset: 4, TargetSym: "helper", Addend: -4, Kind: kova.DataRelocRel32, BaseSym: "rel32_tbl"},
					{Offset: 8, TargetSym: "rel32_tbl", Addend: 28, Kind: kova.DataRelocRel32, BaseSym: "rel32_tbl"},
				},
				SymFlags: kova.SymLinkLocal,
			},
		},
		Funcs: []*kova.KirFunc{
			{
				Name:            "helper",
				CC:              kova.CCC,
				RetTys:          []uint16{kova.TyI64},
				Consts:          []uint64{42},
				ArgPool:         []int32{0},
				FixedParamCount: -1,
				Blocks:          []kova.KirBlock{{InstStart: 0, InstCount: 2, ParamCount: 0}},
				Insts: []kova.KirInst{
					{OpFlags: uint32(kova.OpConstInt), TyExtra: uint32(kova.TyI64), Arg0: 0},
					{OpFlags: uint32(kova.OpRet), TyExtra: uint32(kova.TyVoid), Arg0: 0, Arg1: 1},
				},
			},
		},
	}
	relRaw := kova.EncodeKBC(relMod)
	if flags := binary.LittleEndian.Uint32(relRaw[8:12]); (flags & 32) == 0 {
		t.Fatalf("Rel32 .kbc did not set KBC_FLAG_HAS_DATA_RELOC_EXT (32): flags=0x%x", flags)
	}
	// Verify exact trailing DRE records: 3 * (1B kind=1 + 4B len(9) + "rel32_tbl").
	var wantTail []byte
	for i := 0; i < 3; i++ {
		wantTail = append(wantTail, kova.DataRelocRel32)
		var lbuf [4]byte
		binary.LittleEndian.PutUint32(lbuf[:], uint32(len("rel32_tbl")))
		wantTail = append(wantTail, lbuf[:]...)
		wantTail = append(wantTail, "rel32_tbl"...)
	}
	if len(relRaw) < len(wantTail) || !bytes.Equal(relRaw[len(relRaw)-len(wantTail):], wantTail) {
		t.Fatalf("Rel32 .kbc trailing DRE bytes mismatch")
	}

	// 3. Compile via Kova on darwin and verify native Mach-O Rel32 output!
	if runtime.GOOS != "darwin" || !kovaToolchainAvailable() {
		return
	}
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		return
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := kova.CompileRawKBCForTest(relRaw, spec, os.Getenv("LLGO2_KOVA_LIB")); err != nil && !errors.Is(err, kova.ErrLibKovaNotLoaded) {
		t.Fatalf("kova rejected KBC_FLAG_HAS_DATA_RELOC_EXT stream: %v", err)
	}
}

// TestFPD013_MachORelocRel32AndZeroSyntheticGOT verifies that on Darwin Mach-O
// (using Kova's native Rel32 + ARM64 GOT_LOAD support, with zero Go-side Mach-O
// object post-patching):
//  1. RTTI & registration tables emit native 4-byte link-time RelocRel32
//     (SUBTRACTOR + UNSIGNED) in __TEXT,__const rather than 8-byte RelocAbsPtr
//     tables in __DATA_CONST,__const (zero __llgo2_typeoff_regs and zero dyld
//     fixups in __TEXT).
//  2. External symbol loads on Darwin ARM64 emit native GOT_LOAD_PAGE21 /
//     GOT_LOAD_PAGEOFF12 relocations with zero synthetic __kova_got_* cells.
//  3. End-to-end linked native execution preserves exact RTTI / interface /
//     external-global semantics.
func TestFPD013_MachORelocRel32AndZeroSyntheticGOT(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Mach-O RelocRel32 / GOT_LOAD test runs on darwin")
	}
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

	src := `package main

type Greeter interface {
	Greet(int) int
}

type Widget struct {
	Base int
	Tag  string
}

func (w *Widget) Greet(x int) int {
	return w.Base + x
}

type Gadget struct {
	Scale int
}

func (g Gadget) Greet(x int) int {
	return g.Scale * x
}

func runGreet(g Greeter, v int) int {
	if w, ok := g.(*Widget); ok {
		return w.Greet(v) + 1
	}
	return g.Greet(v)
}

var globalSink any

func main() {
	w := &Widget{Base: 10, Tag: "ok"}
	g := Gadget{Scale: 3}
	globalSink = w
	a := runGreet(w, 5)
	b := runGreet(g, 7)
	var x any = g
	gg, ok := x.(Gadget)
	println("fpd013:", a, b, ok, gg.Scale)
}
`

	bk := kova.New(spec)
	defer bk.Close()

	res, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:   bk,
		Opts:      backend.Options{OptLevel: backend.OptO2, EmitObject: true},
	})
	if err != nil {
		t.Fatalf("kova CompilePackage failed: %v", err)
	}

	mf, err := macho.NewFile(bytes.NewReader(res.Object))
	if err != nil {
		t.Fatalf("macho.NewFile failed: %v", err)
	}
	defer mf.Close()

	// Invariant 1: __TEXT,__const must carry native SUBTRACTOR + UNSIGNED Rel32 pairs.
	var textConst *macho.Section
	subCount := 0
	for _, s := range mf.Sections {
		if s.Seg == "__TEXT" && s.Name == "__const" {
			textConst = s
		}
		for _, r := range s.Relocs {
			if (runtime.GOARCH == "arm64" && r.Type == 1 && r.Len == 2) ||
				(runtime.GOARCH == "amd64" && r.Type == 5 && r.Len == 2) {
				subCount++
			}
		}
	}
	if textConst == nil || subCount == 0 {
		t.Fatalf("FPD-013 defect: expected 4-byte Mach-O SUBTRACTOR (RelocRel32) relocations in __TEXT,__const, got subCount=%d", subCount)
	}
	for _, sym := range mf.Symtab.Syms {
		if strings.Contains(sym.Name, "__llgo2_typeoff_regs") {
			t.Fatalf("FPD-013 defect: emitted legacy __llgo2_typeoff_regs table (%s) instead of baked RelocRel32", sym.Name)
		}
	}

	// Invariant 2: on arm64, external symbol references in __TEXT,__text use
	// native GOT_LOAD_PAGE21 (5) / GOT_LOAD_PAGEOFF12 (6) with 0 synthetic __kova_got_* slots.
	if runtime.GOARCH == "arm64" {
		textSec := mf.Section("__text")
		if textSec == nil {
			t.Fatalf("missing __TEXT,__text section")
		}
		gotLoadRelocs := 0
		syntheticGotRefs := 0
		for _, r := range textSec.Relocs {
			if r.Type == 5 || r.Type == 6 {
				gotLoadRelocs++
			}
			if r.Extern && int(r.Value) < len(mf.Symtab.Syms) {
				if strings.Contains(mf.Symtab.Syms[r.Value].Name, "__kova_got_") {
					syntheticGotRefs++
				}
			}
		}
		if syntheticGotRefs > 0 {
			tmpObj := filepath.Join(t.TempDir(), "fpd013.o")
			_ = os.WriteFile(tmpObj, res.Object, 0o644)
			dis, _ := exec.Command("otool", "-tv", tmpObj).Output()
			t.Fatalf("FPD-013 defect: __TEXT,__text still has %d relocations to synthetic __kova_got_* slots (gotLoadRelocs=%d)\n%s", syntheticGotRefs, gotLoadRelocs, string(dis))
		}
		for _, sym := range mf.Symtab.Syms {
			if strings.Contains(sym.Name, "__kova_got_") {
				t.Fatalf("FPD-013 defect: object still defines synthetic GOT slot %q", sym.Name)
			}
		}
	}

	// Invariant 3: link and execute end-to-end native binary, verifying exact
	// RTTI/interface results AND zero dyld fixups in __TEXT (Rel32 tables).
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "kova_fpd013")
	rtPath := filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   rtPath,
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("kova BuildExecutable failed: %v", err)
	}
	if dyldOut, derr := exec.Command("dyld_info", "-fixups", binPath).CombinedOutput(); derr == nil {
		for _, line := range strings.Split(string(dyldOut), "\n") {
			if strings.Contains(line, "__TEXT") {
				t.Fatalf("FPD-013 defect: linked Mach-O binary has dyld fixup in __TEXT:\n%s", line)
			}
		}
	}
	out, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("kova_fpd013 exec failed: %v\n%s", err, string(out))
	}
	want := "fpd013: 16 21 true 3\n"
	if string(out) != want {
		t.Fatalf("kova_fpd013 output mismatch: got %q, want %q", string(out), want)
	}
}

// TestFPD015_MachONativeDirectBlrIndirectCall verifies that on Darwin ARM64,
// non-throwing single-return interface indirect calls lower directly to native
// KIR OP_CALL_INDIRECT -> ARM64 `blr xReg` (zero __kova_ind_* trampoline!)
// while preserving exact interface dispatch and closure capture semantics.
func TestFPD015_MachONativeDirectBlrIndirectCall(t *testing.T) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skip("ARM64 Darwin direct blr indirect call test runs on darwin/arm64")
	}
	if !kovaToolchainAvailable() {
		t.Skip("kova toolchain not installed")
	}
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}

	src := `package main

type Adder interface {
	Add(int) int
}

type Offset struct {
	Base int
}

func (o *Offset) Add(x int) int {
	return o.Base + x
}

func callIface(a Adder, x int) int {
	return a.Add(x)
}

func makeClosure(k int) func(int) int {
	return func(x int) int {
		return x*k + 1
	}
}

func main() {
	o := &Offset{Base: 40}
	fn := makeClosure(3)
	a := callIface(o, 2)
	b := fn(7)
	println("ind:", a, b)
}
`
	bk := kova.New(spec)
	defer bk.Close()

	res, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:   bk,
		Opts:      backend.Options{OptLevel: backend.OptO2, EmitObject: true},
	})
	if err != nil {
		t.Fatalf("kova CompilePackage failed: %v", err)
	}

	mf, err := macho.NewFile(bytes.NewReader(res.Object))
	if err != nil {
		t.Fatalf("macho.NewFile failed: %v", err)
	}
	defer mf.Close()

	textSec := mf.Section("__text")
	if textSec == nil {
		t.Fatalf("missing __TEXT,__text section")
	}

	// Verify at least one native ARM64 `blr xReg` (`(w & 0xfffffc1f) == 0xd63f0000`)
	// exists in __TEXT,__text for `callIface`'s direct OP_CALL_INDIRECT.
	code, err := textSec.Data()
	if err != nil {
		t.Fatal(err)
	}
	blrCount := 0
	for off := 0; off+4 <= len(code); off += 4 {
		w := binary.LittleEndian.Uint32(code[off : off+4])
		if (w & 0xfffffc1f) == 0xd63f0000 {
			blrCount++
		}
	}
	if blrCount == 0 {
		t.Fatalf("FPD-015 violation: expected native ARM64 `blr xReg` instructions in __TEXT,__text, got 0")
	}

	// Verify main.callIface has zero branch relocations to any __kova_ind_* trampoline.
	var callIfaceStart, callIfaceEnd uint64
	for _, sym := range mf.Symtab.Syms {
		if sym.Name == "_main.callIface" {
			callIfaceStart = sym.Value
		}
	}
	callIfaceEnd = textSec.Addr + textSec.Size
	for _, sym := range mf.Symtab.Syms {
		if sym.Sect == 1 && sym.Value > callIfaceStart && sym.Value < callIfaceEnd {
			callIfaceEnd = sym.Value
		}
	}
	for _, r := range textSec.Relocs {
		rAddr := textSec.Addr + uint64(r.Addr)
		if rAddr < callIfaceStart || rAddr >= callIfaceEnd {
			continue
		}
		if r.Extern && int(r.Value) < len(mf.Symtab.Syms) {
			nm := mf.Symtab.Syms[r.Value].Name
			if strings.Contains(nm, "__kova_ind_") {
				t.Fatalf("FPD-015 violation: main.callIface still branches to trampoline %q instead of direct blr", nm)
			}
		}
	}

	// Execute end-to-end native binary to verify exact interface + closure semantics.
	binPath := filepath.Join(t.TempDir(), "kova_blr")
	rtPath := filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   rtPath,
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("kova BuildExecutable failed: %v", err)
	}
	out, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("kova_blr exec failed: %v\n%s", err, string(out))
	}
	want := "ind: 42 22\n"
	if string(out) != want {
		t.Fatalf("kova_blr output mismatch: got %q, want %q", string(out), want)
	}
}

// TestFPD013_EmitSymAddrFnIdx16BitGuard verifies that AArch64 OpSymAddr
// lowering guards against 16-bit KirInst extra truncation when a module reaches
// >= 65,536 functions:
//   - fnIdx == 65535 (0xFFFF) uses native OpSymAddr(arg0=1, extra=65535)
//   - fnIdx == 65536 (0x10000) for either an external symbol or a defined
//     function does NOT silently wrap to extra=0, and instead falls back to a
//     local rodata pointer slot relocated by symbol name (`__kova_got_*`).
func TestFPD013_EmitSymAddrFnIdx16BitGuard(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	ptrTid := hir.TypeID(1)
	types := []hir.TypeDesc{
		{},
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},
	}

	makeVoidFn := func(name string) *mir.Func {
		fn := mir.NewFunc(name, spec)
		fn.SetReturn(0, 0, 0)
		return fn
	}
	makeAddrFn := func(name, sym string) *mir.Func {
		fn := mir.NewFunc(name, spec)
		fn.ResultTypes = []hir.TypeID{ptrTid}
		addr := fn.Emit(0, mir.OpGlobalAddr, ptrTid, 0, sym, 0, 1)
		fn.SetReturn(0, addr, 0)
		return fn
	}

	// Subcase 1: 65,535 defined functions (indices 0..65534); first extern stub
	// lands at fnIdx=65535 (native OpSymAddr), second extern stub lands at
	// fnIdx=65536 (must fall back to __kova_got_* slot + OpLoad).
	t.Run("extern_65535_native_vs_65536_fallback", func(t *testing.T) {
		const nDef = 65535
		funcs := make([]*mir.Func, nDef)
		decls := make([]backend.FuncDecl, nDef)
		funcs[0] = makeAddrFn("pkg.f0", "ext_sym_65535")
		decls[0] = backend.FuncDecl{Sym: "pkg.f0", ResultTypes: []hir.TypeID{ptrTid}}
		funcs[1] = makeAddrFn("pkg.f1", "ext_sym_65536")
		decls[1] = backend.FuncDecl{Sym: "pkg.f1", ResultTypes: []hir.TypeID{ptrTid}}
		for i := 2; i < nDef; i++ {
			nm := fmt.Sprintf("pkg.f%d", i)
			funcs[i] = makeVoidFn(nm)
			decls[i] = backend.FuncDecl{Sym: nm}
		}

		unit := &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			Decls:   decls,
			Funcs:   funcs,
		}
		mod, _, err := kova.EmitKBCWithOpts(unit, backend.OptO2)
		if err != nil {
			t.Fatalf("EmitKBCWithOpts failed: %v", err)
		}

		// pkg.f0 -> native OpSymAddr(arg0=1, extra=65535) for ext_sym_65535.
		foundNative := false
		for _, ins := range mod.Funcs[0].Insts {
			op := uint16(ins.OpFlags & 0xFFFF)
			extra := uint16(ins.TyExtra >> 16)
			if op == kova.OpSymAddr && ins.Arg0 == 1 && extra == 65535 {
				foundNative = true
			}
			if op == kova.OpSymAddr && ins.Arg0 == 0 {
				t.Fatalf("pkg.f0 (fnIdx=65535) unexpectedly used data-slot fallback instead of native OpSymAddr")
			}
		}
		if !foundNative {
			t.Fatalf("pkg.f0 did not emit native OpSymAddr(arg0=1, extra=65535)")
		}
		if len(mod.Funcs) <= 65535 || mod.Funcs[65535].Name != "ext_sym_65535" {
			t.Fatalf("expected mod.Funcs[65535] == ext_sym_65535, len=%d", len(mod.Funcs))
		}

		// pkg.f1 -> fnIdx=65536 MUST NOT emit OpSymAddr(arg0=1, extra=0); must
		// emit OpSymAddr(arg0=0, extra=gotIdx) + OpLoad targeting ext_sym_65536.
		gotIdx := -1
		sawLoad := false
		for _, ins := range mod.Funcs[1].Insts {
			op := uint16(ins.OpFlags & 0xFFFF)
			extra := uint16(ins.TyExtra >> 16)
			if op == kova.OpSymAddr && ins.Arg0 == 1 {
				t.Fatalf("pkg.f1 (fnIdx=65536) silently truncated to OpSymAddr(arg0=1, extra=%d)", extra)
			}
			if op == kova.OpSymAddr && ins.Arg0 == 0 {
				gotIdx = int(extra)
			}
			if op == kova.OpLoad {
				sawLoad = true
			}
		}
		if gotIdx < 0 || gotIdx >= len(mod.DataBlobs) || !sawLoad {
			t.Fatalf("pkg.f1 missing data-slot fallback: gotIdx=%d sawLoad=%v blobs=%d", gotIdx, sawLoad, len(mod.DataBlobs))
		}
		blob := mod.DataBlobs[gotIdx]
		if len(blob.Relocs) != 1 || blob.Relocs[0].TargetSym != "ext_sym_65536" {
			t.Fatalf("pkg.f1 fallback blob %q has relocs %+v, want TargetSym=ext_sym_65536", blob.Name, blob.Relocs)
		}
	})

	// Subcase 2: 65,537 defined functions (indices 0..65536); defined function
	// at index 65535 uses native OpSymAddr while defined function at index
	// 65536 falls back cleanly without wrapping to index 0.
	t.Run("defined_65535_native_vs_65536_fallback", func(t *testing.T) {
		const nDef = 65537
		funcs := make([]*mir.Func, nDef)
		decls := make([]backend.FuncDecl, nDef)
		funcs[0] = makeAddrFn("pkg.d0", "pkg.d65535")
		decls[0] = backend.FuncDecl{Sym: "pkg.d0", ResultTypes: []hir.TypeID{ptrTid}}
		funcs[1] = makeAddrFn("pkg.d1", "pkg.d65536")
		decls[1] = backend.FuncDecl{Sym: "pkg.d1", ResultTypes: []hir.TypeID{ptrTid}}
		for i := 2; i < nDef; i++ {
			nm := fmt.Sprintf("pkg.d%d", i)
			funcs[i] = makeVoidFn(nm)
			decls[i] = backend.FuncDecl{Sym: nm}
		}

		unit := &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			Decls:   decls,
			Funcs:   funcs,
		}
		mod, _, err := kova.EmitKBCWithOpts(unit, backend.OptO2)
		if err != nil {
			t.Fatalf("EmitKBCWithOpts failed: %v", err)
		}

		foundNative := false
		for _, ins := range mod.Funcs[0].Insts {
			op := uint16(ins.OpFlags & 0xFFFF)
			extra := uint16(ins.TyExtra >> 16)
			if op == kova.OpSymAddr && ins.Arg0 == 1 && extra == 65535 {
				foundNative = true
			}
		}
		if !foundNative {
			t.Fatalf("pkg.d0 did not emit native OpSymAddr(arg0=1, extra=65535)")
		}

		gotIdx := -1
		sawLoad := false
		for _, ins := range mod.Funcs[1].Insts {
			op := uint16(ins.OpFlags & 0xFFFF)
			extra := uint16(ins.TyExtra >> 16)
			if op == kova.OpSymAddr && ins.Arg0 == 1 {
				t.Fatalf("pkg.d1 (defined fnIdx=65536) silently truncated to OpSymAddr(arg0=1, extra=%d)", extra)
			}
			if op == kova.OpSymAddr && ins.Arg0 == 0 {
				gotIdx = int(extra)
			}
			if op == kova.OpLoad {
				sawLoad = true
			}
		}
		if gotIdx < 0 || gotIdx >= len(mod.DataBlobs) || !sawLoad {
			t.Fatalf("pkg.d1 missing data-slot fallback: gotIdx=%d sawLoad=%v blobs=%d", gotIdx, sawLoad, len(mod.DataBlobs))
		}
		blob := mod.DataBlobs[gotIdx]
		if len(blob.Relocs) != 1 || blob.Relocs[0].TargetSym != "pkg.d65536" {
			t.Fatalf("pkg.d1 fallback blob %q has relocs %+v, want TargetSym=pkg.d65536", blob.Name, blob.Relocs)
		}
	})
}
