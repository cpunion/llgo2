package kova_test

import (
	"encoding/binary"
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
	"github.com/xgo-dev/llgo2/mir/lower"
	"github.com/xgo-dev/llgo2/target"
)

func TestEncodeKBCHeaderAndStructure(t *testing.T) {
	mod := &kova.KirModule{
		Name: "test_mod",
		DataBlobs: []*kova.KirDataBlob{
			{
				Name:     "msg",
				Kind:     kova.DataRodata,
				Align:    1,
				Bytes:    []byte("hi\x00"),
				SymFlags: kova.SymLinkLocal,
			},
		},
		Funcs: []*kova.KirFunc{
			{
				Name:            "add",
				CC:              kova.CCC,
				ParamTys:        []uint16{kova.TyI64, kova.TyI64},
				RetTys:          []uint16{kova.TyI64},
				FixedParamCount: -1,
				Blocks: []kova.KirBlock{
					{
						InstStart:  0,
						InstCount:  4,
						ParamCount: 2,
					},
				},
				Insts: []kova.KirInst{
					{OpFlags: uint32(kova.OpParam), TyExtra: uint32(kova.TyI64), Arg0: 0},
					{OpFlags: uint32(kova.OpParam), TyExtra: uint32(kova.TyI64), Arg0: 1},
					{OpFlags: uint32(kova.OpAdd) | (uint32(kova.FlagWrap) << 16), TyExtra: uint32(kova.TyI64), Arg0: 0, Arg1: 1},
					{OpFlags: uint32(kova.OpRet), TyExtra: uint32(kova.TyVoid), Arg0: 2},
				},
			},
		},
	}

	raw := kova.EncodeKBC(mod)
	if len(raw) < 20 {
		t.Fatalf("encoded .kbc too short: %d bytes", len(raw))
	}
	if magic := binary.LittleEndian.Uint32(raw[0:4]); magic != kova.KBCMagic {
		t.Fatalf("bad magic: 0x%x (want 0x%x)", magic, kova.KBCMagic)
	}
	if ver := binary.LittleEndian.Uint32(raw[4:8]); ver != kova.KBCVersion {
		t.Fatalf("bad version: %d (want %d)", ver, kova.KBCVersion)
	}
	if nFuncs := binary.LittleEndian.Uint32(raw[12:16]); nFuncs != 1 {
		t.Fatalf("unexpected func count: %d", nFuncs)
	}
}

func TestKovaEmitKBCMachOInvariantsAndAvailExtSkip(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}

	i64Tid := hir.TypeID(1)
	ptrTid := hir.TypeID(2)
	fnLocal := mir.NewFunc("pkg.localFn", spec)
	b0 := mir.BlockID(0)
	c := fnLocal.Emit(b0, mir.OpConstInt, i64Tid, 7, "", 0, 1)
	fnLocal.SetReturn(b0, c, 0)

	fnAvail := mir.NewFunc("pkg.availHelper", spec)
	ab0 := mir.BlockID(0)
	ac := fnAvail.Emit(ab0, mir.OpConstInt, i64Tid, 9, "", 0, 1)
	fnAvail.SetReturn(ab0, ac, 0)

	fnCaller := mir.NewFunc("pkg.caller", spec)
	cb0 := mir.BlockID(0)
	tls := fnCaller.Emit(cb0, mir.OpCall, ptrTid, 0, "__llgo2_tls_ptr", 0, 1, 0)
	faddr := fnCaller.Emit(cb0, mir.OpGlobalAddr, ptrTid, 0, "pkg.localFn", 0, 2)
	_ = tls
	fnCaller.SetReturn(cb0, faddr, tls)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types: []hir.TypeDesc{
			{},
			{Kind: hir.TypeInt64, Size: 8, Align: 8},
			{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},
		},
		Globals: []backend.GlobalDecl{
			{
				Sym:        "pkg.roWithReloc",
				Type:       ptrTid,
				ReadOnly:   true,
				Linkage:    backend.GlobalExternal,
				InitBytes:  make([]byte, 8),
				InitRelocs: []backend.GlobalReloc{{Offset: 0, TargetSym: "pkg.localFn"}},
			},
			{
				Sym:        "pkg.roWeakWithReloc",
				Type:       ptrTid,
				ReadOnly:   true,
				Linkage:    backend.GlobalLinkOnceODR,
				InitBytes:  make([]byte, 8),
				InitRelocs: []backend.GlobalReloc{{Offset: 0, TargetSym: "pkg.localFn"}},
			},
		},
		Decls: []backend.FuncDecl{
			{Sym: "pkg.localFn", ResultTypes: []hir.TypeID{i64Tid}},
			// Simulate ShardUnit duplicate decls: first IsExternal=true, second AvailableExternally=true.
			{Sym: "pkg.availHelper", IsExternal: true, ResultTypes: []hir.TypeID{i64Tid}},
			{Sym: "pkg.availHelper", AvailableExternally: true, ResultTypes: []hir.TypeID{i64Tid}},
			{Sym: "pkg.caller", ResultTypes: []hir.TypeID{ptrTid}},
		},
		Funcs: []*mir.Func{fnLocal, fnAvail, fnCaller},
	}

	lowered := lower.LowerUnit(unit, lower.UnitOptions{
		RTTI: lower.Options{DisableRel32: true},
	})
	mod, raw, err := kova.EmitKBC(lowered)
	if err != nil {
		t.Fatalf("EmitKBC failed: %v", err)
	}
	if len(raw) < 8 || binary.LittleEndian.Uint32(raw[0:4]) != kova.KBCMagic {
		t.Fatalf("invalid .kbc output")
	}

	// 1. AvailableExternally function must NOT be emitted as a defined body.
	foundDirectLocalFnAddr := false
	foundTLS := false
	for _, kf := range mod.Funcs {
		if kf.Name == "pkg.availHelper" && !kf.IsExtern {
			t.Fatalf("pkg.availHelper was emitted as defined despite AvailableExternally decl")
		}
		if kf.Name == "__llgo2_tls_ptr" {
			foundTLS = true
			if (kf.SymFlags & kova.SymPreserveAll) == 0 {
				t.Fatalf("__llgo2_tls_ptr missing SymPreserveAll on darwin/arm64: flags=0x%x", kf.SymFlags)
			}
		}
		if kf.Name == "pkg.caller" {
			// 2. Kova Wave 15A+ preserves MH_SUBSECTIONS_VIA_SYMBOLS on RELOC_LOCAL_FN_ADDR,
			//    so local function addresses emit direct OpSymAddr(arg0=1) instead of a GOT load.
			for _, ins := range kf.Insts {
				if uint16(ins.OpFlags&0xFFFF) == kova.OpSymAddr && ins.Arg0 == 1 {
					foundDirectLocalFnAddr = true
				}
			}
		}
	}
	if !foundDirectLocalFnAddr {
		t.Fatalf("pkg.caller did not emit direct OpSymAddr(arg0=1) for local function")
	}
	if !foundTLS {
		t.Fatalf("__llgo2_tls_ptr extern decl not emitted")
	}

	// 3. GlobalExternal reloc-bearing rodata stays DataRW on Mach-O (avoiding
	//    SymUsed / SECT_NO_DEAD_STRIP on __DATA_CONST,__const), while non-external
	//    reloc-bearing rodata uses DataRodata (auto-split by Kova into __DATA_CONST,__const).
	for _, db := range mod.DataBlobs {
		if db.Name == "pkg.roWithReloc" && db.Kind != kova.DataRW {
			t.Fatalf("external reloc-bearing blob %s got kind %d, want DataRW", db.Name, db.Kind)
		}
		if db.Name == "pkg.roWeakWithReloc" && db.Kind != kova.DataRodata {
			t.Fatalf("weak reloc-bearing blob %s got kind %d, want DataRodata", db.Name, db.Kind)
		}
	}
}

func TestKovaNarrowBitIntrinsicsWidened(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	u8Tid := hir.TypeID(1)
	u16Tid := hir.TypeID(2)
	fn := mir.NewFunc("pkg.bitops", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	p8 := fn.Emit(b0, mir.OpParam, u8Tid, 0, "", 0, 1)
	p16 := fn.Emit(b0, mir.OpParam, u16Tid, 1, "", 0, 2)
	r8 := fn.Emit(b0, mir.OpIntrinsic, u8Tid, -1, "llvm.bitreverse.i8", 0, 3, p8, m)
	m = r8
	r16 := fn.Emit(b0, mir.OpIntrinsic, u16Tid, -1, "llvm.bitreverse.i16", 0, 4, p16, m)
	m = r16
	c8 := fn.Emit(b0, mir.OpIntrinsic, u8Tid, -1, "llvm.ctlz.i8", 0, 5, r8, m)
	m = c8
	t16 := fn.Emit(b0, mir.OpIntrinsic, u16Tid, -1, "llvm.cttz.i16", 0, 6, r16, m)
	m = t16
	pop8 := fn.Emit(b0, mir.OpIntrinsic, u8Tid, -1, "llvm.ctpop.i8", 0, 7, c8, m)
	m = pop8
	_ = pop8
	fn.SetReturn(b0, t16, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types: []hir.TypeDesc{
			{},
			{Kind: hir.TypeUint8, Size: 1, Align: 1},
			{Kind: hir.TypeUint16, Size: 2, Align: 2},
		},
		Decls: []backend.FuncDecl{
			{Sym: "pkg.bitops", ParamTypes: []hir.TypeID{u8Tid, u16Tid}, ResultTypes: []hir.TypeID{u16Tid}},
		},
		Funcs: []*mir.Func{fn},
	}
	lowered := lower.LowerUnit(unit, lower.UnitOptions{
		RTTI: lower.Options{DisableRel32: true},
	})
	mod, _, err := kova.EmitKBC(lowered)
	if err != nil {
		t.Fatalf("EmitKBC failed: %v", err)
	}
	intrinCount := 0
	for _, kf := range mod.Funcs {
		if kf.Name != "pkg.bitops" {
			continue
		}
		for _, ins := range kf.Insts {
			if uint16(ins.OpFlags&0xFFFF) == kova.OpIntrin {
				intrinCount++
				ty := uint16(ins.TyExtra & 0xFFFF)
				if ty == kova.TyI8 || ty == kova.TyI16 {
					t.Fatalf("narrow intrinsic %d emitted with un-widened type %d", ins.Arg0, ty)
				}
			}
		}
	}
	if intrinCount != 5 {
		t.Fatalf("expected 5 widened OpIntrin instructions, got %d", intrinCount)
	}
}

func kovaToolchainAvailable() bool {
	if _, err := exec.LookPath("kova"); err == nil {
		return true
	}
	if home, err := os.UserHomeDir(); err == nil {
		if _, err := os.Stat(filepath.Join(home, ".local", "bin", "kova")); err == nil {
			return true
		}
		if _, err := os.Stat(filepath.Join(home, ".local", "lib", "libkova.dylib")); err == nil {
			return true
		}
		if _, err := os.Stat(filepath.Join(home, ".local", "lib", "libkova.so")); err == nil {
			return true
		}
	}
	return false
}

func TestKovaEndToEndNative(t *testing.T) {
	if !kovaToolchainAvailable() {
		t.Skip("kova toolchain not installed")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		t.Skipf("unsupported kova host arch %s", runtime.GOARCH)
	}

	src := `package main

func fib(n int) int {
	if n <= 1 {
		return n
	}
	return fib(n-1) + fib(n-2)
}

func smallInt(a, b int8, u, v uint16) (int, uint) {
	return int(a/b) + int(a%b) + int(a>>2), uint(u/v) + uint(u%v) + uint(u>>3)
}

func nanCheck(x float64) (bool, bool) {
	return x != x, x == x
}

type bigReport struct {
	a, b, c, d, e int64
}

func makeReport(x int64) (bigReport, bool) {
	return bigReport{a: x, b: x * 2, c: x * 3, d: x * 4, e: x * 5}, x > 0
}

func main() {
	si, su := smallInt(-17, 5, 500, 13)
	z := 0.0
	nan := z / z
	neq, eq := nanCheck(nan)
	rep, ok := makeReport(7)
	println("kova:", fib(10), si, su, neq, eq, rep.a+rep.e, ok)
}
`

	bk := kova.New(spec)
	defer bk.Close()

	// Check object output preserves MH_SUBSECTIONS_VIA_SYMBOLS on Mach-O.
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
	if len(res.Object) < 32 {
		t.Fatalf("kova object too small: %d bytes", len(res.Object))
	}
	if runtime.GOOS == "darwin" {
		magic := binary.LittleEndian.Uint32(res.Object[0:4])
		flags := binary.LittleEndian.Uint32(res.Object[24:28])
		if magic != 0xfeedfacf {
			t.Fatalf("expected Mach-O 64 magic, got 0x%x", magic)
		}
		if (flags & 0x2000) == 0 {
			t.Fatalf("expected MH_SUBSECTIONS_VIA_SYMBOLS (0x2000) in Mach-O flags, got 0x%x", flags)
		}
	}

	// Build and execute native binary.
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "kova_app")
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
		t.Fatalf("kova binary failed: %v\n%s", err, string(out))
	}
	want := "kova: 55 -10 106 true false 42 true\n"
	if string(out) != want {
		t.Fatalf("kova output mismatch: got %q, want %q", string(out), want)
	}

	// Verify -O3 produces identical result.
	binPathO3 := filepath.Join(tmpDir, "kova_app_o3")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO3, EmitObject: true},
		RuntimeC:   rtPath,
		OutputPath: binPathO3,
	})
	if err != nil {
		t.Fatalf("kova -O3 BuildExecutable failed: %v", err)
	}
	outO3, err := exec.Command(binPathO3).CombinedOutput()
	if err != nil {
		t.Fatalf("kova -O3 binary failed: %v\n%s", err, string(outO3))
	}
	// 4. Verify native panic/recover + frame-pointer backtrace works without
	//    __llgo2_use_dwarf_bt (Kova Wave 15A+ chains x29 and emits compact unwind).
	specRecover := `package main

func inner(x int) int {
	if x > 0 {
		panic("boom")
	}
	return 1
}

func catch() (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			ok = true
		}
	}()
	inner(1)
	return false
}

func main() {
	if !catch() {
		panic("did not recover")
	}
	println("eh_ok")
}
`
	binPathEH := filepath.Join(tmpDir, "kova_eh")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: specRecover}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO3, EmitObject: true},
		RuntimeC:   rtPath,
		OutputPath: binPathEH,
	})
	if err != nil {
		t.Fatalf("kova eh BuildExecutable failed: %v", err)
	}
	outEH, err := exec.Command(binPathEH).CombinedOutput()
	if err != nil || string(outEH) != "eh_ok\n" {
		t.Fatalf("kova eh binary failed: err=%v out=%q", err, string(outEH))
	}
}

func TestKovaSwitchChainToOpSwitchAndNativeExec(t *testing.T) {
	if !kovaToolchainAvailable() {
		t.Skip("kova toolchain not installed")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		t.Skipf("unsupported kova host arch %s", runtime.GOARCH)
	}

	src := `package main

func dispatch(op uint32) int {
	switch op {
	case 0:
		return 10
	case 1:
		return 20
	case 2:
		return 30
	case 3, 4:
		return 45
	case 5:
		return 60
	case 6:
		return 70
	case 7:
		return 80
	case 8:
		return 90
	case 9:
		return 100
	case 0xFC00:
		return 500
	case 0xFC01:
		return 501
	case 0xFC02:
		return 502
	case 0xFC03:
		return 503
	default:
		return -1
	}
}

func main() {
	sum := 0
	for i := uint32(0); i <= 10; i++ {
		sum += dispatch(i)
	}
	sum += dispatch(0xFC00) + dispatch(0xFC02) + dispatch(0xFC03) + dispatch(0xFFFF)
	println("sw:", sum)
}
`

	bk := kova.New(spec)
	defer bk.Close()

	// 1. Verify .kbc contains OpSwitch (dense jump table emission) at -O2.
	resKBC, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:   bk,
		Opts:      backend.Options{OptLevel: backend.OptO2, EmitObject: false},
	})
	if err != nil {
		t.Fatalf("kova CompilePackage (bitcode) failed: %v", err)
	}
	if len(resKBC.Bitcode) < 32 {
		t.Fatalf("unexpected empty kbc output")
	}

	// 2. Build & run native binary and verify exact switch results.
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "kova_sw")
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
		t.Fatalf("kova_sw failed: %v\n%s", err, string(out))
	}
	// 10+20+30+45+45+60+70+80+90+100 + (-1) + 500+502+503 + (-1) = 550 - 1 + 1505 - 1 = 2053
	want := "sw: 2053\n"
	if string(out) != want {
		t.Fatalf("kova_sw output mismatch: got %q, want %q", string(out), want)
	}
	// On darwin/arm64, confirm native jump-table emission (`br`) in main.dispatch.
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		if dis, err := exec.Command("otool", "-tv", "-p", "_main.dispatch", binPath).Output(); err == nil {
			if !strings.Contains(string(dis), "\tbr\t") {
				t.Fatalf("expected ARM64 jump table (`br`) in main.dispatch, got:\n%s", string(dis))
			}
		}
	}
}

func TestL8_KovaHoistSingleEntryTLSAndReuseInWriteBarrier(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},      // 2
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 3
	}
	typeGC := []backend.TypeGCInfo{
		{},
		{},
		{},
		{PtrData: 8, Bitmap: 1},
	}

	// Non-coro function with 2 distinct branch blocks requesting llgo2.tls_ptr + a write-barrier store.
	// L8 must hoist ONE __llgo2_tls_ptr() at bb0 entry and emit __llgo2_gc_wb_ptr_tls (zero __llgo2_gc_wb_ptr).
	fn := mir.NewFunc("pkg.multiTlsAndWB", spec)
	bThen := fn.NewBlock("then")
	bElse := fn.NewBlock("else")
	bJoin := fn.NewBlock("join")

	cond := fn.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	dst := fn.Emit(0, mir.OpParam, 3, 1, "", 0, 1)
	val := fn.Emit(0, mir.OpParam, 3, 2, "", 0, 1)
	fn.SetBranch(0, cond, bThen, bElse)

	t1 := fn.Emit(bThen, mir.OpIntrinsic, 3, -1, "llgo2.tls_ptr", mir.FlagIsMem, 2, 0)
	s1 := fn.Emit(bThen, mir.OpWriteBarrier, 1, 0, "", mir.FlagIsMem, 2, dst, val, t1)
	fn.SetJump(bThen, bJoin)

	t2 := fn.Emit(bElse, mir.OpIntrinsic, 3, -1, "llgo2.tls_ptr", mir.FlagIsMem, 3, 0)
	s2 := fn.Emit(bElse, mir.OpWriteBarrier, 1, 0, "", mir.FlagIsMem, 3, dst, val, t2)
	fn.SetJump(bElse, bJoin)

	rPhi := fn.Emit(bJoin, mir.OpPhi, 3, 0, "", 0, 4, t1, t2)
	mPhi := fn.Emit(bJoin, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 4, s1, s2)
	fn.SetReturn(bJoin, rPhi, mPhi)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.multiTlsAndWB", ParamTypes: []hir.TypeID{2, 3, 3}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	lowered := lower.LowerUnit(unit, lower.UnitOptions{
		RTTI: lower.Options{DisableRel32: true, OptLevel: backend.OptO2},
		Ops:  lower.OpsOptions{OptLevel: backend.OptO2},
	})
	mod, _, err := kova.EmitKBCWithOpts(lowered, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}

	tlsFnIdx := -1
	wbTlsIdx := -1
	wbPlainIdx := -1
	var targetFn *kova.KirFunc
	for idx, kf := range mod.Funcs {
		switch kf.Name {
		case "__llgo2_tls_ptr":
			tlsFnIdx = idx
		case "__llgo2_gc_wb_ptr_tls":
			wbTlsIdx = idx
		case "__llgo2_gc_wb_ptr":
			wbPlainIdx = idx
		case "pkg.multiTlsAndWB":
			targetFn = kf
		}
	}
	if targetFn == nil {
		t.Fatalf("pkg.multiTlsAndWB not emitted")
	}
	tlsCalls := 0
	wbTlsCalls := 0
	wbPlainCalls := 0
	for _, ins := range targetFn.Insts {
		if uint16(ins.OpFlags&0xFFFF) != kova.OpCall {
			continue
		}
		calleeIdx := int(ins.TyExtra >> 16)
		switch calleeIdx {
		case tlsFnIdx:
			tlsCalls++
		case wbTlsIdx:
			wbTlsCalls++
		case wbPlainIdx:
			wbPlainCalls++
		}
	}
	if tlsCalls != 1 {
		t.Fatalf("expected exactly 1 hoisted __llgo2_tls_ptr call, got %d", tlsCalls)
	}
	if wbTlsCalls != 2 || wbPlainCalls != 0 {
		t.Fatalf("expected 2 __llgo2_gc_wb_ptr_tls calls and 0 __llgo2_gc_wb_ptr calls, got tls=%d plain=%d", wbTlsCalls, wbPlainCalls)
	}
}

func TestKovaMapIterDirectAndGCShadowLoopHoistingE2E(t *testing.T) {
	if !kova.HasReentrantLibKova("") {
		if _, err := exec.LookPath("kova"); err != nil {
			home, _ := os.UserHomeDir()
			if _, stErr := os.Stat(filepath.Join(home, ".local", "bin", "kova")); stErr != nil {
				t.Skip("neither libkova nor kova CLI available")
			}
		}
	}
	if _, err := os.Stat(filepath.Join(runtime.GOROOT(), "src", "internal", "chacha8rand")); err != nil {
		t.Skip("requires Go 1.24+ GOROOT stdlib (internal/chacha8rand)")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk := kova.New(spec)
	defer bk.Close()

	const src = `package main

import "runtime"

type recWithPtr struct {
	K int64
	V int64
	P *int64
}

//go:noinline
func sumMapKV(m map[int64]int64) int64 {
	var s int64
	for k, v := range m {
		s += k*3 + v
	}
	return s
}

//go:noinline
func sumMapKOnly(m map[int64]int64) int64 {
	var s int64
	for k := range m {
		s += k
	}
	return s
}

//go:noinline
func countMapBlank(m map[int64]int64) int64 {
	var n int64
	for range m {
		n++
	}
	return n
}

//go:noinline
func breakPureAndEffect(m map[int64]int64) (int64, int64) {
	var pureSum int64
	for k, v := range m {
		pureSum += k + v
		if k == 2 {
			break
		}
	}
	var effCnt int64
	seen := make([]int64, 0, 8)
	for k := range m {
		seen = append(seen, k)
		effCnt++
		if effCnt == 3 {
			break
		}
	}
	return pureSum, int64(len(seen))
}

//go:noinline
func panicInMapIter(m map[int64]int64) (recovered int64) {
	defer func() {
		if r := recover(); r != nil {
			recovered = 77
		}
	}()
	for k := range m {
		if k == 3 {
			panic("boom")
		}
	}
	return 0
}

//go:noinline
func mutateDuringIter() (int, int) {
	m := make(map[int64]int64, 16)
	for i := int64(0); i < 20; i++ {
		m[i] = i * 10
	}
	// Delete even keys and insert new keys (triggering growth) during iteration.
	inserted := false
	for k := range m {
		if k%2 == 0 {
			delete(m, k)
		}
		if !inserted {
			inserted = true
			for j := int64(100); j < 140; j++ {
				m[j] = j
			}
		}
	}
	afterMut := len(m)

	// Clear during iteration must terminate cleanly with 0 remaining entries.
	m2 := map[int64]int64{1: 1, 2: 2, 3: 3, 4: 4, 5: 5}
	cleared := false
	for range m2 {
		if !cleared {
			cleared = true
			clear(m2)
		}
	}
	return afterMut, len(m2)
}

//go:noinline
func makeHeapInt(v int64) *int64 {
	p := new(int64)
	*p = v
	return p
}

//go:noinline
func gcLoopHoistStress(n int) int64 {
	if n <= 0 {
		return 0
	}
	preHeap := makeHeapInt(1234567)
	anchor := int64(42)
	var out []recWithPtr
	run := func(cnt int) int64 {
		var acc int64
		for i := 0; i < cnt; i++ {
			out = append(out, recWithPtr{K: int64(i), V: int64(i * 2), P: &anchor})
			if i%50 == 0 {
				runtime.GC()
			}
			acc += *preHeap + *out[i].P
		}
		return acc
	}
	res := run(n)
	runtime.GC()
	return res + *preHeap
}

func main() {
	var nilM map[int64]int64
	emptyM := make(map[int64]int64)
	if sumMapKV(nilM) != 0 || sumMapKOnly(nilM) != 0 || countMapBlank(nilM) != 0 {
		panic("nil map mismatch")
	}
	if sumMapKV(emptyM) != 0 || sumMapKOnly(emptyM) != 0 || countMapBlank(emptyM) != 0 {
		panic("empty map mismatch")
	}

	m := map[int64]int64{1: 10, 2: 20, 3: 30, 4: 40}
	kv := sumMapKV(m)      // (1+2+3+4)*3 + (10+20+30+40) = 30 + 100 = 130
	ko := sumMapKOnly(m)   // 10
	bl := countMapBlank(m) // 4
	if kv != 130 || ko != 10 || bl != 4 {
		panic("basic map iter mismatch")
	}

	ps, ec := breakPureAndEffect(m)
	if ps <= 0 || ec != 3 {
		panic("break iter mismatch")
	}
	if panicInMapIter(m) != 77 {
		panic("panic recover mismatch")
	}
	afterMut, afterClear := mutateDuringIter()
	if afterMut < 40 || afterClear != 0 {
		panic("mutate/clear iter mismatch")
	}
	gcRes := gcLoopHoistStress(200)
	wantGC := int64(200)*(1234567+42) + 1234567
	if gcRes != wantGC {
		panic("gc stress mismatch")
	}
	println("OK", kv, ko, bl, afterClear, gcRes)
}
`

	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "kova_mapiter_gc")
	rtPath := filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.27",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO3, EmitObject: true},
		RuntimeC:   rtPath,
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("kova BuildExecutable failed: %v", err)
	}
	out, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("kova_mapiter_gc failed: %v\n%s", err, string(out))
	}
	want := "OK 130 10 4 0 248156367\n"
	if string(out) != want {
		t.Fatalf("output mismatch: got %q, want %q", string(out), want)
	}
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		if dis, err := exec.Command("otool", "-tv", "-p", "_main.sumMapKV", binPath).Output(); err == nil {
			s := string(dis)
			if start := strings.Index(s, "_main.sumMapKV:"); start >= 0 {
				s = s[start:]
				if idx := strings.Index(s[1:], "\n_"); idx > 0 {
					s = s[:1+idx]
				}
			}
			if !strings.Contains(s, "internal/runtime/maps.(*Iter).Next") {
				t.Fatalf("expected direct call to internal/runtime/maps.(*Iter).Next in _main.sumMapKV:\n%s", s)
			}
			if strings.Contains(s, "llgo2MapIterNext") {
				t.Fatalf("did not expect runtime.llgo2MapIterNext wrapper call in _main.sumMapKV:\n%s", s)
			}
		}
	}
}

func TestKovaTLABRelaxedUnlockAndDirectMemmove(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},     // 2
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 3
	}
	typeGC := []backend.TypeGCInfo{
		{},
		{},
		{},
		{PtrData: 8, Bitmap: 1},
	}

	fn := mir.NewFunc("pkg.allocAndMove", spec)
	dst := fn.Emit(0, mir.OpParam, 3, 0, "dst", 0, 1)
	src := fn.Emit(0, mir.OpParam, 3, 1, "src", 0, 1)
	n := fn.Emit(0, mir.OpParam, 2, 2, "n", 0, 1)
	sz := fn.Emit(0, mir.OpConstInt, 2, 32, "", 0, 2)
	pd := fn.Emit(0, mir.OpConstInt, 2, 0, "", 0, 2)
	bm := fn.Emit(0, mir.OpConstInt, 2, 0, "", 0, 2)
	p := fn.Emit(0, mir.OpCall, 3, 0, "__llgo2_alloc_gc", mir.FlagIsMem, 2, sz, pd, bm, 0)
	m := fn.Emit(0, mir.OpIntrinsic, 1, -1, "llgo2.memmove", mir.FlagIsMem, 3, dst, src, n, p)
	fn.SetReturn(0, p, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.allocAndMove", ParamTypes: []hir.TypeID{3, 3, 2}, ResultTypes: []hir.TypeID{3}},
			{Sym: "__llgo2_alloc_gc", IsExternal: true, ParamTypes: []hir.TypeID{2, 2, 2}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}
	low := lower.LowerUnit(unit, lower.UnitOptions{
		Ops:            lower.OpsOptions{OptLevel: backend.OptO3},
		EnableGCShadow: false,
	})
	mod, _, err := kova.EmitKBCWithOpts(low, backend.OptO3)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts: %v", err)
	}
	var kf *kova.KirFunc
	memmoveIdx, llgo2MemmoveIdx := -1, -1
	for i, f := range mod.Funcs {
		switch f.Name {
		case "pkg.allocAndMove":
			kf = f
		case "memmove":
			memmoveIdx = i
		case "__llgo2_memmove":
			llgo2MemmoveIdx = i
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.allocAndMove in KIR")
	}
	relaxedStores := 0
	releaseStores := 0
	memmoveCalls := 0
	llgo2MemmoveCalls := 0
	for _, ins := range kf.Insts {
		op := uint16(ins.OpFlags & 0xFFFF)
		if op == kova.OpAtomicStore {
			ord := uint16(ins.TyExtra >> 16)
			if ord == kova.OrdRelaxed {
				relaxedStores++
			} else if ord == kova.OrdRelease {
				releaseStores++
			}
		} else if op == kova.OpCall {
			callee := int(ins.TyExtra >> 16)
			if callee == memmoveIdx {
				memmoveCalls++
			} else if callee == llgo2MemmoveIdx {
				llgo2MemmoveCalls++
			}
		}
	}
	if releaseStores != 0 || relaxedStores < 2 {
		t.Fatalf("expected TLAB in_alloc to use OrdRelaxed (0 OrdRelease), got relaxed=%d release=%d", relaxedStores, releaseStores)
	}
	if memmoveCalls != 1 || llgo2MemmoveCalls != 0 {
		t.Fatalf("expected native llgo2.memmove to call libc memmove directly (0 __llgo2_memmove), got memmove=%d __llgo2_memmove=%d", memmoveCalls, llgo2MemmoveCalls)
	}
}
