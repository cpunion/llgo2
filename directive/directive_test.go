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
		"//go:wasmexport run",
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
		p.Export != "Bar" || p.WasmExport != "run" ||
		p.WasmImport == nil || p.WasmImport.Module != "env" || p.WasmImport.Name != "log" {
		t.Fatalf("unexpected pragma state: %+v", p)
	}
	if len(p.Links) != 1 || p.Links[0].Local != "Foo" || p.Links[0].Namespace != LinkC || p.Links[0].Symbol != "foo" {
		t.Fatalf("unexpected links: %+v", p.Links)
	}
}

func TestRemovedDirectivesAndErrorCases(t *testing.T) {
	var p Pragma
	d, ok, err := ParseLine("//llgo:type C", 1, 1)
	if !ok || err != nil {
		t.Fatalf("ParseLine //llgo:type C = (%v, %v)", ok, err)
	}
	p.Apply(d, err)
	if p.CallConv != CallConvC || len(p.Errors) != 0 {
		t.Fatalf("expected clean CallConvC for //llgo:type C, got %+v", p)
	}
	// Conflict with //llgo:stdcall.
	d2, ok, err := ParseLine("//llgo:stdcall", 2, 1)
	p.Apply(d2, err)
	if len(p.Errors) == 0 {
		t.Fatal("expected conflict error")
	}

	// Removed directives rejected with explicit errors.
	for _, raw := range []string{
		"//llgo:export run",
		"//llgo:skip a b",
		"//llgo:skipall",
		"//llgo:env",
		"//llgo:type unknown",
		"//llgo:threadlocal",
		"//llgo:goroutinelocal",
		"//llgo:nonblocking fast",
		"//go:uintptrkeepalive extra",
	} {
		if _, _, err := ParseLine(raw, 3, 1); err == nil {
			t.Fatalf("expected error for %q", raw)
		}
	}
}

func TestValidateCommandSubst(t *testing.T) {
	if err := ValidateCommandSubst("$(pkg-config --cflags libffi)"); err != nil {
		t.Fatalf("ValidateCommandSubst valid failed: %v", err)
	}
	if err := ValidateCommandSubst("$(rm -rf /)"); err == nil {
		t.Fatal("expected error for non-whitelisted command substitution")
	}
	if err := ValidateCommandSubst("`whoami`"); err == nil {
		t.Fatal("expected error for backtick command substitution")
	}
}

func TestIntrinsicsLookup(t *testing.T) {
	// Retained user-facing llgo.* builtins: asm & syscall only.
	if op, ok := LookupLLGoBuiltin("asm"); !ok || op != BuiltinAsm {
		t.Fatalf("LookupLLGoBuiltin(asm) = (%v, %v)", op, ok)
	}
	if op, ok := LookupLLGoBuiltin("syscall"); !ok || op != BuiltinSyscall {
		t.Fatalf("LookupLLGoBuiltin(syscall) = (%v, %v)", op, ok)
	}
	// Retained compiler/runtime internal llgointernal.* builtins: funcAddr & funcPCABI0.
	if op, ok := LookupLLGoInternalBuiltin("funcAddr"); !ok || op != BuiltinFuncAddr {
		t.Fatalf("LookupLLGoInternalBuiltin(funcAddr) = (%v, %v)", op, ok)
	}
	if op, ok := LookupLLGoInternalBuiltin("funcPCABI0"); !ok || op != BuiltinFuncPCABI0 {
		t.Fatalf("LookupLLGoInternalBuiltin(funcPCABI0) = (%v, %v)", op, ok)
	}
	if ns, sym := ParseLinkTarget("llgointernal.funcAddr"); ns != LinkLLGoInternal || sym != "funcAddr" {
		t.Fatalf("ParseLinkTarget(llgointernal.funcAddr) = (%v, %q)", ns, sym)
	}
	// Removed legacy llgo.* builtins must not be accepted.
	for _, removed := range []string{
		"cstr", "allocCStr", "alloca", "allocaNew", "allocaCStr", "allocaCStrs",
		"stackSave", "keepAlive", "noescape", "unreachable", "skip",
		"pystr", "pyList", "pyTuple",
		"advance", "index", "string", "stringData",
		"deferData", "sigjmpbuf", "sigsetjmp", "siglongjmp", "setjmp", "longjmp",
		"atomicLoad", "atomicStore", "atomicAdd", "atomicSub", "atomicCmpXchg", "atomicCmpXchgOK",
		"funcAddr", "funcPCABI0",
	} {
		if _, ok := LookupLLGoBuiltin(removed); ok {
			t.Fatalf("removed llgo.%s must not be accepted by LookupLLGoBuiltin", removed)
		}
	}
	if spec, ok := LookupLLVMIntrinsic("llvm.fshl.i8"); !ok || spec.BaseName != "llvm.fshl" {
		t.Fatalf("LookupLLVMIntrinsic(llvm.fshl.i8) = (%+v, %v)", spec, ok)
	}
	if spec, ok := LookupLLVMIntrinsic("llvm.ctlz"); !ok || len(spec.ImmArgIdx) != 1 || spec.ImmArgIdx[0] != 1 {
		t.Fatalf("LookupLLVMIntrinsic(llvm.ctlz) = (%+v, %v)", spec, ok)
	}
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
