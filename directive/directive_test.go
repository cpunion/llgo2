package directive

import "testing"

func TestParseLineAndPragma(t *testing.T) {
	lines := []string{
		"// ordinary comment",
		"//go:noinline",
		"//go:uintptrkeepalive",
		"//llgo:cdecl",
		"// llgo:link Foo C.foo",
		"//llgo:nonblocking",
		"//llgointernal:tls",
		"//export Bar",
		"//go:wasmimport env log",
		"//llgo:export run",
		"//llgo:skip a b",
		"//llgo:skipall",
	}
	var p Pragma
	for i, line := range lines {
		d, ok, err := ParseLine(line, uint32(i+1), 1)
		if !ok {
			continue
		}
		p.Apply(d, err)
	}
	if len(p.Errors) != 0 {
		t.Fatalf("unexpected pragma errors: %v", p.Errors)
	}
	if !p.NoInline || !p.UintptrEscape || p.CallConv != CallConvC || !p.NonBlocking || p.Locality != LocalityThread ||
		p.Export != "Bar" || p.WasmExport != "run" || !p.SkipAll || len(p.SkipNames) != 2 ||
		p.WasmImport == nil || p.WasmImport.Module != "env" || p.WasmImport.Name != "log" {
		t.Fatalf("unexpected pragma state: %+v", p)
	}
	if len(p.Links) != 1 || p.Links[0].Local != "Foo" || p.Links[0].Namespace != LinkC || p.Links[0].Symbol != "foo" {
		t.Fatalf("unexpected links: %+v", p.Links)
	}
}

func TestDeprecatedAndErrorCases(t *testing.T) {
	var p Pragma
	d, ok, err := ParseLine("//llgo:type C", 1, 1)
	if !ok || err != nil {
		t.Fatalf("ParseLine legacy type C = (%v, %v)", ok, err)
	}
	p.Apply(d, err)
	if p.CallConv != CallConvC || len(p.Warnings) != 1 {
		t.Fatalf("expected deprecation warning, got %+v", p)
	}
	// Conflict with //llgo:stdcall.
	d2, ok, err := ParseLine("//llgo:stdcall", 2, 1)
	p.Apply(d2, err)
	if len(p.Errors) == 0 {
		t.Fatal("expected conflict error")
	}

	// Legacy locality rejected.
	if _, _, err := ParseLine("//llgo:threadlocal", 3, 1); err == nil {
		t.Fatal("expected error for //llgo:threadlocal")
	}
	if _, _, err := ParseLine("//llgo:goroutinelocal", 4, 1); err == nil {
		t.Fatal("expected error for //llgo:goroutinelocal")
	}
	// Arguments rejected on zero-arg directives.
	if _, _, err := ParseLine("//llgo:nonblocking fast", 5, 1); err == nil {
		t.Fatal("expected error for //llgo:nonblocking with args")
	}
	if _, _, err := ParseLine("//go:uintptrkeepalive extra", 6, 1); err == nil {
		t.Fatal("expected error for //go:uintptrkeepalive with args")
	}
}

func TestLLGoPackageAndFiles(t *testing.T) {
	if k, arg := ParsePackageKind("py.numpy"); k != PkgPyModule || arg != "numpy" {
		t.Fatalf("ParsePackageKind(py.numpy) = (%v, %q)", k, arg)
	}
	if k, arg := ParsePackageKind("link: -lm"); k != PkgLinkExtern || arg != "-lm" {
		t.Fatalf("ParsePackageKind(link:) = (%v, %q)", k, arg)
	}
	if k, _ := ParsePackageKind("noinit"); k != PkgNoInit {
		t.Fatalf("ParsePackageKind(noinit) = %v", k)
	}

	fs, err := ParseLLGoFiles("$(pkg-config --cflags libffi): _wrap/a.cpp; _wrap/b.c")
	if err != nil {
		t.Fatalf("ParseLLGoFiles valid failed: %v", err)
	}
	if fs.CFlags != "$(pkg-config --cflags libffi)" || len(fs.Files) != 2 || fs.Files[0] != "_wrap/a.cpp" {
		t.Fatalf("unexpected FilesSpec: %+v", fs)
	}
	if _, err := ParseLLGoFiles("$(rm -rf /): a.c"); err == nil {
		t.Fatal("expected error for non-whitelisted command substitution")
	}
	if _, err := ParseLLGoFiles("`whoami`: a.c"); err == nil {
		t.Fatal("expected error for backtick command substitution")
	}
}

func TestIntrinsicsLookup(t *testing.T) {
	if op, ok := LookupLLGoBuiltin("cstr"); !ok || op != BuiltinCStr {
		t.Fatalf("LookupLLGoBuiltin(cstr) = (%v, %v)", op, ok)
	}
	if op, ok := LookupLLGoBuiltin("allocaCStr"); !ok || op != BuiltinAllocaCStr {
		t.Fatalf("LookupLLGoBuiltin(allocaCStr) = (%v, %v)", op, ok)
	}
	if op, ok := LookupLLGoBuiltin("noescape"); !ok || op != BuiltinNoEscape {
		t.Fatalf("LookupLLGoBuiltin(noescape) = (%v, %v)", op, ok)
	}
	for name, want := range map[string]BuiltinOp{
		"pystr":      BuiltinPyStr,
		"pyList":     BuiltinPyList,
		"pyTuple":    BuiltinPyTuple,
		"advance":    BuiltinAdvance,
		"index":      BuiltinIndex,
		"allocCStr":     BuiltinAllocCStr,
		"string":        BuiltinString,
		"stringData":    BuiltinStringData,
		"allocaNew":     BuiltinAllocaNew,
		"stackSave":     BuiltinStackSave,
		"deferData":     BuiltinDeferData,
		"sigjmpbuf":     BuiltinSigjmpbuf,
		"sigsetjmp":     BuiltinSigsetjmp,
		"siglongjmp":    BuiltinSiglongjmp,
		"setjmp":        BuiltinSetjmp,
		"longjmp":       BuiltinLongjmp,
		"atomicLoad":    BuiltinAtomicLoad,
		"atomicStore":   BuiltinAtomicStore,
		"atomicAdd":     BuiltinAtomicAdd,
		"atomicCmpXchg": BuiltinAtomicCmpXchg,
	} {
		if op, ok := LookupLLGoBuiltin(name); !ok || op != want {
			t.Fatalf("LookupLLGoBuiltin(%q) = (%v, %v), want (%v, true)", name, op, ok, want)
		}
	}
	// Legacy bloated llgo.* builtins must not be accepted under ADR-05.
	if _, ok := LookupLLGoBuiltin("atomicCmpXchgOK"); ok {
		t.Fatal("legacy llgo.atomicCmpXchgOK must be removed under ADR-05")
	}
	if spec, ok := LookupLLVMIntrinsic("llvm.fshl.i8"); !ok || spec.BaseName != "llvm.fshl" {
		t.Fatalf("LookupLLVMIntrinsic(llvm.fshl.i8) = (%+v, %v)", spec, ok)
	}
	if spec, ok := LookupLLVMIntrinsic("llvm.ctlz"); !ok || len(spec.ImmArgIdx) != 1 || spec.ImmArgIdx[0] != 1 {
		t.Fatalf("LookupLLVMIntrinsic(llvm.ctlz) = (%+v, %v)", spec, ok)
	}
	// ADR-05: Architecture-specific LLVM intrinsics are dynamically accepted!
	if spec, ok := LookupLLVMIntrinsic("llvm.x86.avx2.vpaddd"); !ok || spec.BaseName != "llvm.x86.avx2.vpaddd" {
		t.Fatalf("expected arch-specific LLVM intrinsic llvm.x86.avx2.vpaddd to be accepted, got (%+v, %v)", spec, ok)
	}
	if spec, ok := LookupLLVMIntrinsic("llvm.aarch64.crc32cb"); !ok || spec.BaseName != "llvm.aarch64.crc32cb" {
		t.Fatalf("expected arch-specific LLVM intrinsic llvm.aarch64.crc32cb to be accepted, got (%+v, %v)", spec, ok)
	}
	if _, ok := LookupLLVMIntrinsic("llvm."); ok {
		t.Fatal("malformed llvm. intrinsic name must be rejected")
	}
	if _, ok := LookupLLVMIntrinsic("llvm.bad..name"); ok {
		t.Fatal("malformed llvm.bad..name intrinsic name must be rejected")
	}
}
