package plan9asm

import (
	"bytes"
	"fmt"
	"go/constant"
	"regexp"
	"strconv"
	"strings"

	"github.com/cpunion/p9ir"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/layout"
	"github.com/xgo-dev/llgo2/target"
)

// ArchSupported reports whether p9ir supports translating Plan 9
// assembly (.s) files for the given GOARCH.
func ArchSupported(goarch string) bool {
	switch goarch {
	case "amd64", "386", "arm", "arm64", "wasm":
		return true
	default:
		return false
	}
}

// TranslatePackageAsm binds a Go package's types2 declarations and layout to a
// Plan 9 assembly (.s) file and translates it directly into portable LLVM IR
// text (.ll) via pure-Go github.com/cpunion/p9ir (zero CGo, zero LLVM C++).
//
// If the file contains no TEXT, DATA, or GLOBL directives (e.g. a pure comment
// or guard stub), TranslatePackageAsm returns ("", nil).
func TranslatePackageAsm(
	pkgPath string,
	cp *frontend.CheckedPackage,
	depPkgs map[string]*types2.Package,
	goSources []frontend.SourceFile,
	sfile string,
	src []byte,
) (string, error) {
	if cp == nil || cp.Pkg == nil || cp.Pkg.Scope() == nil {
		return "", fmt.Errorf("p9ir: %s: missing checked package", pkgPath)
	}
	if pkgPath == "" {
		pkgPath = cp.Pkg.Path()
	}
	spec := cp.Target
	if spec == nil {
		return "", fmt.Errorf("p9ir: %s: missing target spec", pkgPath)
	}
	arch, err := llgo2ArchFor(spec.GOARCH)
	if err != nil {
		return "", fmt.Errorf("p9ir: %s: %w", pkgPath, err)
	}

	if spec.GOARCH == "amd64" {
		src = append([]byte("#define GOAMD64_v1\n"), src...)
	}

	if bytes.Contains(src, []byte("const_")) {
		src = expandTypes2Consts(src, cp.Pkg, depPkgs)
	}
	if bytes.Contains(src, []byte("go_asm.h")) {
		src = expandTypes2AsmHeader(src, cp.Pkg, cp.Layout)
	}

	file, err := p9ir.Parse(arch, string(src))
	if err != nil {
		// Go stdlib includes empty/comment-only .s marker files (e.g. internal/cpu/cpu.s)
		// solely to allow //go:linkname without -complete. Skip those cleanly.
		if strings.Contains(err.Error(), "no TEXT directive found") {
			return "", nil
		}
		return "", fmt.Errorf("p9ir: %s: parse %s: %w", pkgPath, sfile, err)
	}
	if len(file.Funcs) == 0 && len(file.Data) == 0 && len(file.Globl) == 0 {
		return "", nil
	}

	cgoImports := collectCgoImportDynamic(goSources)
	resolve := llgo2ResolveSym(pkgPath, cgoImports)
	if (spec.GOARCH == "arm64" || spec.GOARCH == "amd64") {
		if stubIndices, ok := matchReflectxIcallRegabiFile(file, resolve, pkgPath); ok {
			return emitReflectxIcallIR(spec, pkgPath, stubIndices), nil
		}
	}
	// Extract single-instruction Darwin/Unix libc JMP trampolines (e.g. zsyscall_darwin_arm64.s)
	// into naked tail-jump wrappers so all argument registers & vararg stack slots stay intact.
	var trampIR strings.Builder
	extractedTramps := make(map[string]bool)
	keep := make([]p9ir.Func, 0, len(file.Funcs))
	for _, fn := range file.Funcs {
		resolved := resolve(llgo2TextSymForResolution(fn.Sym))
		if !shouldKeepLLGo2Func(pkgPath, spec.GOOS, spec.GOARCH, resolved) {
			continue
		}
		if remote, ok := isLibcJmpTrampoline(fn, cgoImports); ok {
			emitNakedTrampoline(&trampIR, spec, resolved, remote)
			extractedTramps[resolved] = true
			continue
		}
		keep = append(keep, fn)
	}
	file.Funcs = keep
	if len(file.Funcs) == 0 && len(file.Data) == 0 && len(file.Globl) == 0 {
		if trampIR.Len() == 0 {
			return "", nil
		}
		return fmt.Sprintf("target triple = %q\n\n%s", spec.Triple, trampIR.String()), nil
	}

	linknames := collectLinknames(cp, goSources)
	manual := extraLLGo2AsmSigs(pkgPath, spec.GOARCH)
	manualSig := func(resolved string) (p9ir.FuncSig, bool) {
		fs, ok := manual[resolved]
		if ok && fs.Name == "" {
			fs.Name = resolved
		}
		return fs, ok
	}

	inlineLocalAsmHelpers(file, arch, pkgPath, cp.Pkg.Scope(), resolve, linknames, manualSig)

	sigs, err := buildTypes2SigsForAsmFile(pkgPath, cp, file, resolve, spec, linknames, manualSig)
	if err != nil {
		return "", fmt.Errorf("p9ir: %s: sigs %s: %w", pkgPath, sfile, err)
	}

	ir, err := p9ir.Translate(file, p9ir.Options{
		TargetTriple: spec.Triple,
		ResolveSym:   resolve,
		Sigs:         sigs,
		Goarch:       spec.GOARCH,
	})
	if err != nil {
		return "", fmt.Errorf("p9ir: %s: translate %s: %w", pkgPath, sfile, err)
	}
	if spec.GOARCH == "amd64" {
		ir = fixP9IRVperm2i128(ir)
	}
	if spec.GOARCH == "arm64" {
		ir = fixP9IRArm64FMaxMin(file, ir)
		ir = optimizeP9IRArm64NEON(ir)
	}
	if len(extractedTramps) > 0 {
		ir = stripExtractedTrampolineDecls(ir, extractedTramps)
	}
	if trampIR.Len() > 0 {
		ir += "\n" + trampIR.String()
	}
	return ir, nil
}

// fixP9IRArm64FMaxMin works around p9ir v0.1.1 lowering ARM64 scalar FMAXD/FMIND
// (which correspond to AArch64 FMAX/FMIN: NaN-propagating IEEE 754-2019 maximum/minimum)
// to @llvm.maxnum.f64/@llvm.minnum.f64 (which lower to FMAXNM/FMINNM and suppress NaN,
// breaking Go's math.Max(0, NaN) == NaN and math.Min(0, NaN) == NaN).
func fixP9IRArm64FMaxMin(file *p9ir.File, ir string) string {
	hasFMaxD, hasFMaxNMD := false, false
	hasFMinD, hasFMinNMD := false, false
	for _, fn := range file.Funcs {
		for _, ins := range fn.Instrs {
			switch ins.Op {
			case "FMAXD":
				hasFMaxD = true
			case "FMAXNMD":
				hasFMaxNMD = true
			case "FMIND":
				hasFMinD = true
			case "FMINNMD":
				hasFMinNMD = true
			}
		}
	}
	if hasFMaxD && !hasFMaxNMD && strings.Contains(ir, "@llvm.maxnum.f64") {
		ir = strings.ReplaceAll(ir, "@llvm.maxnum.f64", "@llvm.maximum.f64")
	}
	if hasFMinD && !hasFMinNMD && strings.Contains(ir, "@llvm.minnum.f64") {
		ir = strings.ReplaceAll(ir, "@llvm.minnum.f64", "@llvm.minimum.f64")
	}
	return ir
}

// stripExtractedTrampolineDecls removes external global/declare lines that
// p9ir.Translate emits when DATA relocations reference a libc_*_trampoline
// function whose naked definition is emitted separately in trampIR.
func stripExtractedTrampolineDecls(ir string, tramps map[string]bool) string {
	lines := strings.Split(ir, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		drop := false
		if strings.HasPrefix(trimmed, "@") && strings.Contains(trimmed, "external") && strings.Contains(trimmed, "global") {
			if sym := extractLLVMSymName(trimmed); tramps[sym] {
				drop = true
			}
		} else if strings.HasPrefix(trimmed, "declare ") {
			if idx := strings.IndexByte(trimmed, '@'); idx >= 0 {
				if sym := extractLLVMSymName(trimmed[idx:]); tramps[sym] {
					drop = true
				}
			}
		}
		if !drop {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

func extractLLVMSymName(s string) string {
	if !strings.HasPrefix(s, "@") {
		return ""
	}
	s = s[1:]
	if strings.HasPrefix(s, `"`) {
		end := strings.IndexByte(s[1:], '"')
		if end >= 0 {
			return s[1 : 1+end]
		}
		return ""
	}
	end := strings.IndexAny(s, " =(,\t")
	if end < 0 {
		return s
	}
	return s[:end]
}

var (
	llgo2ABISuffixRe   = regexp.MustCompile(`<ABI[^>]*>$`)
	llgo2ConstRefRe    = regexp.MustCompile(`\bconst_[A-Za-z0-9_]+\b`)
	llgo2ConstPlusRe   = regexp.MustCompile(`([\pL\pN_∕·./]+)\+const_([A-Za-z0-9_]+)`)
	llgo2AsmHeaderIdRe = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\b`)
)

func llgo2StripABISuffix(sym string) string {
	sym = llgo2ABISuffixRe.ReplaceAllString(sym, "")
	return strings.TrimSuffix(sym, "<>")
}

func llgo2TextSymForResolution(sym string) string {
	return llgo2ABISuffixRe.ReplaceAllString(sym, "")
}

func llgo2ArchFor(goarch string) (p9ir.Arch, error) {
	switch goarch {
	case "amd64", "386":
		return p9ir.ArchAMD64, nil
	case "arm":
		return p9ir.ArchARM, nil
	case "arm64":
		return p9ir.ArchARM64, nil
	case "wasm":
		return p9ir.ArchWASM, nil
	default:
		return "", fmt.Errorf("unsupported arch %q", goarch)
	}
}

func collectCgoImportDynamic(goSources []frontend.SourceFile) map[string]string {
	m := make(map[string]string)
	for _, sf := range goSources {
		for _, line := range strings.Split(sf.Src, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "//go:cgo_import_dynamic ") {
				continue
			}
			fields := strings.Fields(line[len("//go:cgo_import_dynamic "):])
			if len(fields) >= 2 {
				local := strings.Trim(fields[0], `"`)
				remote := strings.Trim(fields[1], `"`)
				if local != "" && remote != "" {
					m[local] = remote
				}
			}
		}
	}
	return m
}

func isLibcJmpTrampoline(fn p9ir.Func, cgoImports map[string]string) (string, bool) {
	// Parser includes the leading OpTEXT directive in fn.Instrs.
	var body []p9ir.Instr
	for _, ins := range fn.Instrs {
		if ins.Op == p9ir.OpTEXT || ins.Op == p9ir.OpLABEL {
			continue
		}
		body = append(body, ins)
	}
	if len(body) != 1 {
		return "", false
	}
	ins := body[0]
	if ins.Op != "JMP" && ins.Op != "B" {
		return "", false
	}
	if len(ins.Args) != 1 || ins.Args[0].Kind != p9ir.OpSym {
		return "", false
	}
	sym := strings.TrimSuffix(llgo2StripABISuffix(ins.Args[0].Sym), "(SB)")
	sym = strings.TrimPrefix(sym, "·")
	if remote, ok := cgoImports[sym]; ok {
		return remote, true
	}
	return "", false
}

func emitNakedTrampoline(b *strings.Builder, spec *target.Spec, sym, remote string) {
	asmTarget := remote
	if spec.GOOS == "darwin" {
		asmTarget = "_" + remote
	}
	jmpOp := "b"
	if spec.GOARCH == "amd64" || spec.GOARCH == "386" {
		jmpOp = "jmp"
	}
	fmt.Fprintf(b, "define void @%q() naked {\n  call void asm sideeffect \"%s %s\", \"\"()\n  unreachable\n}\n", sym, jmpOp, asmTarget)
}

// matchReflectxIcallRegabiFile detects goplus/reflectx's generated regabi
// icall stub files (icall512/icall8192/icall10240), whose macro-expanded
// f0..fN stubs reference gc-private runtime.spillArgs/unspillArgs and
// `$argframe+0(FP)`. Returns the sorted stub indices when matched.
func matchReflectxIcallRegabiFile(file *p9ir.File, resolve func(string) string, pkgPath string) ([]int, bool) {
	if file == nil || len(file.Funcs) < 3 {
		return nil, false
	}
	spillSym := pkgPath + ".spillArgs"
	unspillSym := pkgPath + ".unspillArgs"
	ixSym := pkgPath + ".i_x"
	stubPrefix := pkgPath + ".f"
	var hasSpill, hasUnspill, hasIX, hasArgFrame bool
	var indices []int
	for _, fn := range file.Funcs {
		resolved := resolve(strings.TrimSuffix(llgo2TextSymForResolution(fn.Sym), "(SB)"))
		switch {
		case resolved == spillSym:
			hasSpill = true
		case resolved == unspillSym:
			hasUnspill = true
		case strings.HasPrefix(resolved, stubPrefix):
			idxStr := strings.TrimPrefix(resolved, stubPrefix)
			idx, err := strconv.Atoi(idxStr)
			if err != nil || idx < 0 {
				return nil, false
			}
			indices = append(indices, idx)
			for _, ins := range fn.Instrs {
				if (ins.Op == "CALL" || ins.Op == "BL") && len(ins.Args) == 1 && ins.Args[0].Kind == p9ir.OpSym {
					cal := resolve(strings.TrimSuffix(llgo2TextSymForResolution(ins.Args[0].Sym), "(SB)"))
					if cal == ixSym {
						hasIX = true
					}
				}
				for _, a := range ins.Args {
					if strings.Contains(a.FPName, "argframe") || strings.Contains(a.Sym, "argframe") || strings.Contains(a.Ident, "argframe") {
						hasArgFrame = true
					}
				}
			}
		}
	}
	if !hasSpill || !hasUnspill || !hasIX || !hasArgFrame || len(indices) == 0 {
		return nil, false
	}
	return indices, true
}

func emitReflectxIcallIR(spec *target.Spec, pkgPath string, indices []int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "target triple = %q\n\n", spec.Triple)
	spillSym := pkgPath + ".spillArgs"
	unspillSym := pkgPath + ".unspillArgs"
	ixSym := pkgPath + ".i_x"
	fmt.Fprintf(&b, "define void @%q() {\n  ret void\n}\n\n", spillSym)
	fmt.Fprintf(&b, "define void @%q() {\n  ret void\n}\n\n", unspillSym)
	fmt.Fprintf(&b, "declare void @%q(ptr, ptr, ptr, ptr, i64)\n\n", ixSym)

	asmSym := func(sym string) string {
		if spec.GOOS == "darwin" {
			return "_" + sym
		}
		return sym
	}
	asmLit := func(sym string) string {
		return `\22` + asmSym(sym) + `\22`
	}
	emitAsm := func(line string) {
		fmt.Fprintf(&b, "module asm %q\n", line)
	}
	// module asm strings use \22 for literal double-quotes inside inline asm.
	emitRawAsm := func(line string) {
		b.WriteString(`module asm "`)
		b.WriteString(line)
		b.WriteString("\"\n")
	}

	cfi := func(dir string) {
		if spec.GOOS != "windows" {
			emitRawAsm("  " + dir)
		}
	}
	trampLabel := "L__llgo2_icall_tramp"

	emitAsm(".text")
	if spec.GOARCH == "arm64" {
		emitAsm(".p2align 2")
		emitRawAsm(trampLabel + ":")
		cfi(".cfi_startproc")
		emitAsm("  stp x29, x30, [sp, #-48]!")
		cfi(".cfi_def_cfa_offset 48")
		cfi(".cfi_offset x29, -48")
		cfi(".cfi_offset x30, -40")
		emitAsm("  stp x19, x20, [sp, #16]")
		cfi(".cfi_offset x19, -32")
		cfi(".cfi_offset x20, -24")
		emitAsm("  stp x21, x22, [sp, #32]")
		cfi(".cfi_offset x21, -16")
		cfi(".cfi_offset x22, -8")
		emitAsm("  mov x29, sp")
		cfi(".cfi_def_cfa x29, 48")
		emitAsm("  add x22, sp, #48")
		emitAsm("  sub sp, sp, #416")
		// Spill x0..x7 (Ints[0..7]), zero Ints[8..15], spill d0..d7 (Floats[0..7]), zero rest + retValid.
		emitAsm("  stp x0, x1, [sp, #0]")
		emitAsm("  stp x2, x3, [sp, #16]")
		emitAsm("  stp x4, x5, [sp, #32]")
		emitAsm("  stp x6, x7, [sp, #48]")
		emitAsm("  stp xzr, xzr, [sp, #64]")
		emitAsm("  stp xzr, xzr, [sp, #80]")
		emitAsm("  stp xzr, xzr, [sp, #96]")
		emitAsm("  stp xzr, xzr, [sp, #112]")
		emitAsm("  stp d0, d1, [sp, #128]")
		emitAsm("  stp d2, d3, [sp, #144]")
		emitAsm("  stp d4, d5, [sp, #160]")
		emitAsm("  stp d6, d7, [sp, #176]")
		for off := 192; off <= 400; off += 16 {
			emitAsm(fmt.Sprintf("  stp xzr, xzr, [sp, #%d]", off))
		}
		emitAsm("  mov x0, x20")
		emitAsm("  mov x1, x22")
		emitAsm("  add x2, sp, #400")
		emitAsm("  mov x3, sp")
		emitAsm("  mov x4, x17")
		emitRawAsm("  bl " + asmLit(ixSym))
		emitAsm("  ldp x0, x1, [sp, #0]")
		emitAsm("  ldp x2, x3, [sp, #16]")
		emitAsm("  ldp x4, x5, [sp, #32]")
		emitAsm("  ldp x6, x7, [sp, #48]")
		emitAsm("  ldp d0, d1, [sp, #128]")
		emitAsm("  ldp d2, d3, [sp, #144]")
		emitAsm("  ldp d4, d5, [sp, #160]")
		emitAsm("  ldp d6, d7, [sp, #176]")
		emitAsm("  mov sp, x29")
		emitAsm("  ldp x21, x22, [sp, #32]")
		emitAsm("  ldp x19, x20, [sp, #16]")
		emitAsm("  ldp x29, x30, [sp], #48")
		cfi(".cfi_def_cfa sp, 0")
		emitAsm("  ret")
		cfi(".cfi_endproc")
		for _, idx := range indices {
			fsym := fmt.Sprintf("%s.f%d", pkgPath, idx)
			lit := asmLit(fsym)
			emitAsm(".p2align 2")
			emitRawAsm(".globl " + lit)
			emitRawAsm(lit + ":")
			lo := idx & 0xffff
			hi := (idx >> 16) & 0xffff
			emitAsm(fmt.Sprintf("  movz x17, #%d", lo))
			if hi != 0 {
				emitAsm(fmt.Sprintf("  movk x17, #%d, lsl #16", hi))
			}
			emitRawAsm("  b " + trampLabel)
		}
	} else {
		// AMD64 System V ABI
		emitAsm(".p2align 4")
		emitRawAsm(trampLabel + ":")
		cfi(".cfi_startproc")
		emitAsm("  pushq %rbp")
		cfi(".cfi_def_cfa_offset 16")
		cfi(".cfi_offset %rbp, -16")
		emitAsm("  movq %rsp, %rbp")
		cfi(".cfi_def_cfa_register %rbp")
		emitAsm("  subq $288, %rsp")
		emitAsm("  movq %rdi, 0(%rsp)")
		emitAsm("  movq %rsi, 8(%rsp)")
		emitAsm("  movq %rdx, 16(%rsp)")
		emitAsm("  movq %rcx, 24(%rsp)")
		emitAsm("  movq %r8, 32(%rsp)")
		emitAsm("  movq %r9, 40(%rsp)")
		emitAsm("  movq $0, 48(%rsp)")
		emitAsm("  movq $0, 56(%rsp)")
		emitAsm("  movq $0, 64(%rsp)")
		emitAsm("  movsd %xmm0, 72(%rsp)")
		emitAsm("  movsd %xmm1, 80(%rsp)")
		emitAsm("  movsd %xmm2, 88(%rsp)")
		emitAsm("  movsd %xmm3, 96(%rsp)")
		emitAsm("  movsd %xmm4, 104(%rsp)")
		emitAsm("  movsd %xmm5, 112(%rsp)")
		emitAsm("  movsd %xmm6, 120(%rsp)")
		emitAsm("  movsd %xmm7, 128(%rsp)")
		for off := 136; off <= 280; off += 8 {
			emitAsm(fmt.Sprintf("  movq $0, %d(%%rsp)", off))
		}
		emitAsm("  movq %r13, %rdi")
		emitAsm("  leaq 16(%rbp), %rsi")
		emitAsm("  leaq 280(%rsp), %rdx")
		emitAsm("  movq %rsp, %rcx")
		emitAsm("  movq %r11, %r8")
		emitRawAsm("  callq " + asmLit(ixSym))
		emitAsm("  movq 0(%rsp), %rax")
		emitAsm("  movq 8(%rsp), %rdx")
		emitAsm("  movq 16(%rsp), %rcx")
		emitAsm("  movsd 72(%rsp), %xmm0")
		emitAsm("  movsd 80(%rsp), %xmm1")
		emitAsm("  movq %rbp, %rsp")
		emitAsm("  popq %rbp")
		cfi(".cfi_def_cfa %rsp, 8")
		emitAsm("  retq")
		cfi(".cfi_endproc")
		for _, idx := range indices {
			fsym := fmt.Sprintf("%s.f%d", pkgPath, idx)
			lit := asmLit(fsym)
			emitAsm(".p2align 4")
			emitRawAsm(".globl " + lit)
			emitRawAsm(lit + ":")
			emitAsm(fmt.Sprintf("  movl $%d, %%r11d", idx))
			emitRawAsm("  jmp " + trampLabel)
		}
	}
	return b.String()
}

func llgo2ResolveSym(pkgPath string, cgoImports map[string]string) func(string) string {
	return func(sym string) string {
		sym = llgo2StripABISuffix(sym)
		if remote, ok := cgoImports[sym]; ok {
			return remote
		}
		if strings.HasPrefix(sym, "·") {
			local := strings.TrimPrefix(sym, "·")
			if remote, ok := cgoImports[local]; ok {
				return remote
			}
			return pkgPath + "." + local
		}
		if !strings.Contains(sym, "·") && !strings.Contains(sym, ".") && !strings.Contains(sym, "/") {
			return pkgPath + "." + sym
		}
		sym = strings.ReplaceAll(sym, "∕", "/")
		return strings.ReplaceAll(sym, "·", ".")
	}
}

func shouldKeepLLGo2Func(pkgPath, goos, goarch, resolved string) bool {
	if pkgPath == "syscall" && goos == "linux" && (goarch == "arm64" || goarch == "amd64") && strings.HasSuffix(resolved, "rawVforkSyscall") {
		return false
	}
	// runtime.memequal_varlen reads the compiler's hidden closure context register
	// (R26 on arm64 / DX on amd64), which is only used by gc's generated eq algs.
	if pkgPath == "internal/bytealg" && resolved == "runtime.memequal_varlen" {
		return false
	}
	// reflect.makeFuncStub / methodValueCall call gc-private runtime.spillArgs/unspillArgs.
	if pkgPath == "reflect" && (resolved == "reflect.makeFuncStub" || resolved == "reflect.methodValueCall") {
		return false
	}
	return true
}

func extraLLGo2AsmSigs(pkgPath, goarch string) map[string]p9ir.FuncSig {
	manual := map[string]p9ir.FuncSig{
		"runtime.memmove": {
			Name: "__llgo2_memmove",
			Args: []p9ir.LLVMType{p9ir.Ptr, p9ir.Ptr, p9ir.I64},
			Ret:  p9ir.Void,
		},
	}
	if pkgPath == "internal/bytealg" {
		switch goarch {
		case "386":
			manual["internal/bytealg.cmpbody"] = p9ir.FuncSig{
				Args:    []p9ir.LLVMType{p9ir.Ptr, p9ir.I32, p9ir.Ptr, p9ir.I32, p9ir.Ptr},
				Ret:     p9ir.Void,
				ArgRegs: []p9ir.Reg{p9ir.SI, p9ir.BX, p9ir.DI, p9ir.DX, p9ir.AX},
			}
			manual["internal/bytealg.memeqbody"] = p9ir.FuncSig{
				Args:    []p9ir.LLVMType{p9ir.Ptr, p9ir.Ptr, p9ir.I32, p9ir.Ptr},
				Ret:     p9ir.Void,
				ArgRegs: []p9ir.Reg{p9ir.SI, p9ir.DI, p9ir.BX, p9ir.AX},
			}
		case "arm":
			manual["internal/bytealg.cmpbody"] = p9ir.FuncSig{
				Args:    []p9ir.LLVMType{p9ir.Ptr, p9ir.I32, p9ir.Ptr, p9ir.I32, p9ir.Ptr},
				Ret:     p9ir.Void,
				ArgRegs: []p9ir.Reg{"R2", "R0", "R3", "R1", "R7"},
			}
			manual["internal/bytealg.memeqbody"] = p9ir.FuncSig{
				Args:    []p9ir.LLVMType{p9ir.Ptr, p9ir.Ptr, p9ir.I32, p9ir.Ptr},
				Ret:     p9ir.Void,
				ArgRegs: []p9ir.Reg{"R0", "R2", "R1", "R7"},
			}
			manual["internal/bytealg.countbytebody"] = p9ir.FuncSig{
				Args:    []p9ir.LLVMType{p9ir.Ptr, p9ir.I32, p9ir.LLVMType("i8"), p9ir.Ptr},
				Ret:     p9ir.Void,
				ArgRegs: []p9ir.Reg{"R0", "R1", "R2", "R7"},
			}
			manual["internal/bytealg.indexbytebody"] = p9ir.FuncSig{
				Args:    []p9ir.LLVMType{p9ir.Ptr, p9ir.I32, p9ir.LLVMType("i8"), p9ir.Ptr},
				Ret:     p9ir.Void,
				ArgRegs: []p9ir.Reg{"R0", "R1", "R2", "R5"},
			}
		case "arm64":
			manual["internal/bytealg.cmpbody"] = p9ir.FuncSig{Args: []p9ir.LLVMType{p9ir.Ptr, p9ir.I64, p9ir.Ptr, p9ir.I64}, Ret: p9ir.I64}
			manual["internal/bytealg.memeqbody"] = p9ir.FuncSig{Args: []p9ir.LLVMType{p9ir.Ptr, p9ir.Ptr, p9ir.I64}, Ret: p9ir.I1}
			manual["internal/bytealg.countbytebody"] = p9ir.FuncSig{Args: []p9ir.LLVMType{p9ir.Ptr, p9ir.I64, p9ir.LLVMType("i8"), p9ir.Ptr}, Ret: p9ir.Void, ArgRegs: []p9ir.Reg{"R0", "R2", "R1", "R8"}}
			manual["internal/bytealg.indexbody"] = p9ir.FuncSig{Args: []p9ir.LLVMType{p9ir.Ptr, p9ir.I64, p9ir.Ptr, p9ir.I64, p9ir.Ptr}, Ret: p9ir.Void, ArgRegs: []p9ir.Reg{"R0", "R1", "R2", "R3", "R9"}}
			manual["internal/bytealg.indexbytebody"] = p9ir.FuncSig{Args: []p9ir.LLVMType{p9ir.Ptr, p9ir.LLVMType("i8"), p9ir.I64, p9ir.Ptr}, Ret: p9ir.Void, ArgRegs: []p9ir.Reg{"R0", "R1", "R2", "R8"}}
		case "amd64":
			manual["internal/bytealg.cmpbody"] = p9ir.FuncSig{Args: []p9ir.LLVMType{p9ir.Ptr, p9ir.Ptr, p9ir.I64, p9ir.I64}, Ret: p9ir.I64, ArgRegs: []p9ir.Reg{p9ir.SI, p9ir.DI, p9ir.BX, p9ir.DX}}
			manual["internal/bytealg.countbody"] = p9ir.FuncSig{Args: []p9ir.LLVMType{p9ir.Ptr, p9ir.I64, p9ir.LLVMType("i8"), p9ir.Ptr}, Ret: p9ir.Void, ArgRegs: []p9ir.Reg{p9ir.SI, p9ir.BX, p9ir.AX, p9ir.Reg("R8")}}
			manual["internal/bytealg.indexbody"] = p9ir.FuncSig{Args: []p9ir.LLVMType{p9ir.Ptr, p9ir.I64, p9ir.Ptr, p9ir.I64, p9ir.Ptr, p9ir.Ptr}, Ret: p9ir.Void, ArgRegs: []p9ir.Reg{p9ir.DI, p9ir.DX, p9ir.Reg("R8"), p9ir.AX, p9ir.Reg("R10"), p9ir.Reg("R11")}}
			manual["internal/bytealg.indexbytebody"] = p9ir.FuncSig{Args: []p9ir.LLVMType{p9ir.Ptr, p9ir.I64, p9ir.LLVMType("i8"), p9ir.Ptr}, Ret: p9ir.Void, ArgRegs: []p9ir.Reg{p9ir.SI, p9ir.BX, p9ir.AX, p9ir.Reg("R8")}}
			manual["internal/bytealg.memeqbody"] = p9ir.FuncSig{Args: []p9ir.LLVMType{p9ir.Ptr, p9ir.Ptr, p9ir.I64}, Ret: p9ir.I1, ArgRegs: []p9ir.Reg{p9ir.SI, p9ir.DI, p9ir.BX}}
		}
	}
	return manual
}

func collectLinknames(cp *frontend.CheckedPackage, goSources []frontend.SourceFile) map[string]string {
	m := make(map[string]string)
	if cp != nil && cp.Meta != nil {
		for fn, fm := range cp.Meta.FuncByObj {
			if fm != nil && fm.Link != nil && fm.Link.Target != "" {
				remote := strings.ReplaceAll(fm.Link.Target, "∕", "/")
				remote = strings.ReplaceAll(remote, "·", ".")
				m[remote] = fn.Name()
			}
		}
	}
	for _, sf := range goSources {
		for _, line := range strings.Split(sf.Src, "\n") {
			t := strings.TrimSpace(line)
			if !strings.HasPrefix(t, "//go:linkname") {
				continue
			}
			fields := strings.Fields(strings.TrimPrefix(t, "//"))
			if len(fields) >= 3 && fields[0] == "go:linkname" {
				local := fields[1]
				remote := strings.ReplaceAll(fields[2], "∕", "/")
				remote = strings.ReplaceAll(remote, "·", ".")
				m[remote] = local
			}
		}
	}
	return m
}

func expandTypes2Consts(src []byte, pkgTypes *types2.Package, depPkgs map[string]*types2.Package) []byte {
	if pkgTypes == nil || pkgTypes.Scope() == nil {
		return src
	}
	typeByPath := map[string]*types2.Package{pkgTypes.Path(): pkgTypes}
	for path, tp := range depPkgs {
		if tp != nil && tp.Scope() != nil && typeByPath[path] == nil {
			typeByPath[path] = tp
		}
	}
	lookupConst := func(tp *types2.Package, name string) (string, bool) {
		if tp == nil || tp.Scope() == nil || name == "" {
			return "", false
		}
		obj := tp.Scope().Lookup(name)
		c, ok := obj.(*types2.Const)
		if !ok || c == nil || c.Val() == nil {
			return "", false
		}
		switch c.Val().Kind() {
		case constant.Int:
			if i64, ok := constant.Int64Val(c.Val()); ok {
				return strconv.FormatInt(i64, 10), true
			}
			if u64, ok := constant.Uint64Val(c.Val()); ok {
				return strconv.FormatUint(u64, 10), true
			}
		case constant.String:
			return strconv.Quote(constant.StringVal(c.Val())), true
		}
		return "", false
	}

	src = llgo2ConstPlusRe.ReplaceAllFunc(src, func(m []byte) []byte {
		sub := llgo2ConstPlusRe.FindSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		prefix := string(sub[1])
		name := string(sub[2])
		if i := strings.LastIndex(prefix, "/"); i >= 0 {
			path := prefix[:i]
			sym := prefix[i+1:]
			if tp := typeByPath[path]; tp != nil {
				if val, ok := lookupConst(tp, name); ok {
					return []byte(path + "/" + sym + "+" + val)
				}
			}
		}
		if j := strings.LastIndex(prefix, "."); j >= 0 {
			path := prefix[:j]
			sym := prefix[j+1:]
			if tp := typeByPath[path]; tp != nil {
				if val, ok := lookupConst(tp, name); ok {
					return []byte(path + "." + sym + "+" + val)
				}
			}
		}
		if val, ok := lookupConst(pkgTypes, name); ok {
			return []byte(prefix + "+" + val)
		}
		return m
	})

	return llgo2ConstRefRe.ReplaceAllFunc(src, func(m []byte) []byte {
		name := strings.TrimPrefix(string(m), "const_")
		if val, ok := lookupConst(pkgTypes, name); ok {
			return []byte(val)
		}
		return m
	})
}

func expandTypes2AsmHeader(src []byte, pkgTypes *types2.Package, lay *layout.Context) []byte {
	if pkgTypes == nil || pkgTypes.Scope() == nil || lay == nil {
		return src
	}
	macros := make(map[string]string)
	for _, name := range pkgTypes.Scope().Names() {
		obj, ok := pkgTypes.Scope().Lookup(name).(*types2.TypeName)
		if !ok {
			continue
		}
		st, ok := obj.Type().Underlying().(*types2.Struct)
		if !ok {
			continue
		}
		tl := lay.Layout(obj.Type())
		if tl == nil || tl.Size < 0 {
			continue
		}
		macros[name+"__size"] = strconv.FormatInt(tl.Size, 10)
		for i := 0; i < st.NumFields() && i < len(tl.Offsets); i++ {
			field := st.Field(i)
			if field.Name() == "_" || tl.Offsets[i] < 0 {
				continue
			}
			macros[name+"_"+field.Name()] = strconv.FormatInt(tl.Offsets[i], 10)
		}
	}
	if len(macros) == 0 {
		return src
	}
	return llgo2AsmHeaderIdRe.ReplaceAllFunc(src, func(ident []byte) []byte {
		if value, ok := macros[string(ident)]; ok {
			return []byte(value)
		}
		return ident
	})
}

// inlineLocalAsmHelpers inlines file-local undeclared assembly helpers (such as
// bigmod's addMulVVWx tail-jump helper or nistec's p256{Sub,Sqr,Mul}Internal<>
// custom-register leaf subroutines) directly into their callers in the same .s
// file. This preserves arbitrary custom register conventions and caller FP slots
// with zero ABI mismatch and zero call overhead.
func inlineLocalAsmHelpers(
	file *p9ir.File,
	arch p9ir.Arch,
	pkgPath string,
	scope *types2.Scope,
	resolve func(string) string,
	linknames map[string]string,
	manualSig func(string) (p9ir.FuncSig, bool),
) {
	if file == nil || len(file.Funcs) == 0 || scope == nil {
		return
	}
	hasDecl := func(fn p9ir.Func) bool {
		resolved := resolve(llgo2TextSymForResolution(fn.Sym))
		if manualSig != nil {
			if _, ok := manualSig(resolved); ok {
				return true
			}
		}
		sym := llgo2StripABISuffix(fn.Sym)
		var declName string
		if strings.HasPrefix(resolved, pkgPath+".") {
			declName = strings.TrimPrefix(resolved, pkgPath+".")
		} else {
			key := strings.ReplaceAll(strings.ReplaceAll(sym, "∕", "/"), "·", ".")
			if local, ok := linknames[key]; ok {
				declName = local
			} else if !strings.ContainsRune(strings.TrimPrefix(sym, "·"), '·') {
				declName = strings.TrimPrefix(sym, "·")
			}
		}
		if declName != "" && scope.Lookup(declName) != nil {
			return true
		}
		return false
	}

	jmpOp := p9ir.Op("B")
	if arch == p9ir.ArchAMD64 {
		jmpOp = p9ir.Op("JMP")
	}

	// Iterate up to 3 rounds so nested local helpers inline bottom-up.
	inlineSite := 0
	for round := 0; round < 3; round++ {
		helpers := make(map[string]p9ir.Func)
		for _, fn := range file.Funcs {
			if !hasDecl(fn) {
				resolved := resolve(llgo2TextSymForResolution(fn.Sym))
				helpers[resolved] = fn
			}
		}
		if len(helpers) == 0 {
			break
		}

		// A helper is eligible if it has no recursive/unresolved local helper calls
		// and is actually referenced by at least one function in this file.
		refCount := make(map[string]int)
		hasNestedHelperCall := make(map[string]bool)
		for _, fn := range file.Funcs {
			callerRes := resolve(llgo2TextSymForResolution(fn.Sym))
			_, callerIsHelper := helpers[callerRes]
			for _, ins := range fn.Instrs {
				base, _, ok := llgo2ReferencedFunc(ins)
				if !ok {
					continue
				}
				tgt := resolve(llgo2StripABISuffix(base))
				if _, isH := helpers[tgt]; !isH {
					continue
				}
				if callerIsHelper {
					hasNestedHelperCall[callerRes] = true
				}
				if tgt == callerRes {
					hasNestedHelperCall[tgt] = true
				}
				refCount[tgt]++
			}
		}

		inlinable := make(map[string]p9ir.Func)
		for name, hfn := range helpers {
			if refCount[name] > 0 && !hasNestedHelperCall[name] {
				inlinable[name] = hfn
			}
		}
		if len(inlinable) == 0 {
			break
		}

		anyChanged := false
		out := make([]p9ir.Func, 0, len(file.Funcs))
		for _, fn := range file.Funcs {
			res := resolve(llgo2TextSymForResolution(fn.Sym))
			if _, drop := inlinable[res]; drop {
				continue
			}
			var newInstrs []p9ir.Instr
			changed := false
			for _, ins := range fn.Instrs {
				base, isTail, ok := llgo2ReferencedFunc(ins)
				if ok {
					tgt := resolve(llgo2StripABISuffix(base))
					if hfn, okH := inlinable[tgt]; okH {
						changed = true
						anyChanged = true
						inlineSite++
						prefix := fmt.Sprintf("__inl%d_", inlineSite)
						retLabel := prefix + "ret"
						labelSet := make(map[string]bool)
						for _, hi := range hfn.Instrs {
							if hi.Op == p9ir.OpLABEL && len(hi.Args) > 0 {
								if hi.Args[0].Sym != "" {
									labelSet[hi.Args[0].Sym] = true
								}
								if hi.Args[0].Ident != "" {
									labelSet[hi.Args[0].Ident] = true
								}
							}
						}
						needRetLabel := false
						for _, hi := range hfn.Instrs {
							if hi.Op == p9ir.OpTEXT {
								continue
							}
							if !isTail && hi.Op == p9ir.OpRET {
								needRetLabel = true
								newInstrs = append(newInstrs, p9ir.Instr{
									Op:   jmpOp,
									Args: []p9ir.Operand{{Kind: p9ir.OpIdent, Ident: retLabel}},
								})
								continue
							}
							cloned := hi
							if len(hi.Args) > 0 {
								cloned.Args = make([]p9ir.Operand, len(hi.Args))
								for ai, a := range hi.Args {
									if (a.Kind == p9ir.OpLabel || a.Kind == p9ir.OpSym) && labelSet[a.Sym] {
										a.Sym = prefix + a.Sym
									}
									if a.Kind == p9ir.OpIdent && labelSet[a.Ident] {
										a.Ident = prefix + a.Ident
									}
									cloned.Args[ai] = a
								}
							}
							newInstrs = append(newInstrs, cloned)
						}
						if needRetLabel {
							newInstrs = append(newInstrs, p9ir.Instr{
								Op:   p9ir.OpLABEL,
								Args: []p9ir.Operand{{Kind: p9ir.OpLabel, Sym: retLabel}},
							})
						}
						continue
					}
				}
				newInstrs = append(newInstrs, ins)
			}
			if changed {
				fn.Instrs = newInstrs
			}
			out = append(out, fn)
		}
		file.Funcs = out
		if !anyChanged {
			break
		}
	}
}

type types2SigBuilder struct {
	sigs      map[string]p9ir.FuncSig
	localSigs map[string]bool
	scope     *types2.Scope
	lay       *layout.Context
	linknames map[string]string
	pkgPath   string
	resolve   func(sym string) string
	spec      *target.Spec
	manualSig func(string) (p9ir.FuncSig, bool)
}

func buildTypes2SigsForAsmFile(
	pkgPath string,
	cp *frontend.CheckedPackage,
	file *p9ir.File,
	resolve func(string) string,
	spec *target.Spec,
	linknames map[string]string,
	manualSig func(string) (p9ir.FuncSig, bool),
) (map[string]p9ir.FuncSig, error) {
	b := &types2SigBuilder{
		sigs:      make(map[string]p9ir.FuncSig, len(file.Funcs)),
		localSigs: make(map[string]bool),
		scope:     cp.Pkg.Scope(),
		lay:       cp.Layout,
		linknames: linknames,
		pkgPath:   pkgPath,
		resolve:   resolve,
		spec:      spec,
		manualSig: manualSig,
	}
	if err := b.addDeclaredFuncSigs(file); err != nil {
		return nil, err
	}
	if err := b.addReferencedFuncSigs(file); err != nil {
		return nil, err
	}
	for resolved := range b.localSigs {
		if _, ok := b.sigs[resolved]; !ok {
			return nil, fmt.Errorf("missing signature for file-local assembly %q", resolved)
		}
	}
	return b.sigs, nil
}

func (b *types2SigBuilder) addDeclaredFuncSigs(file *p9ir.File) error {
	for i := range file.Funcs {
		textSym := file.Funcs[i].Sym
		sym := llgo2StripABISuffix(textSym)
		resolved := b.resolve(llgo2TextSymForResolution(textSym))
		if b.manualSig != nil {
			if ms, ok := b.manualSig(resolved); ok {
				if ms.Name == "" {
					ms.Name = resolved
				}
				b.sigs[resolved] = ms
				continue
			}
		}

		declName := ""
		if strings.HasPrefix(resolved, b.pkgPath+".") {
			declName = strings.TrimPrefix(resolved, b.pkgPath+".")
		} else {
			key := strings.ReplaceAll(sym, "∕", "/")
			key = strings.ReplaceAll(key, "·", ".")
			if local, ok := b.linknames[key]; ok {
				declName = local
			} else if !strings.ContainsRune(strings.TrimPrefix(sym, "·"), '·') {
				declName = strings.TrimPrefix(sym, "·")
			} else {
				return fmt.Errorf("unsupported asm symbol %q (no go:linkname mapping)", sym)
			}
		}

		obj := b.scope.Lookup(declName)
		if obj == nil {
			if strings.HasSuffix(textSym, "<>") {
				b.localSigs[resolved] = true
				continue
			}
			return fmt.Errorf("missing Go declaration for asm symbol %q (decl %q)", sym, declName)
		}
		fn, ok := obj.(*types2.Func)
		if !ok {
			return fmt.Errorf("asm symbol %q maps to non-func %T", sym, obj)
		}
		fs, err := types2FuncSigForDeclaredFunc(resolved, fn, b.spec, b.lay, true)
		if err != nil {
			return err
		}
		b.sigs[resolved] = fs
	}
	return nil
}

func (b *types2SigBuilder) addReferencedFuncSigs(file *p9ir.File) error {
	for _, fn := range file.Funcs {
		callerResolved := b.resolve(llgo2TextSymForResolution(fn.Sym))
		callerSig, hasCallerSig := b.sigs[callerResolved]
		for _, ins := range fn.Instrs {
			base, tailJump, ok := llgo2ReferencedFunc(ins)
			if !ok {
				continue
			}
			if err := b.addGoDeclSig(base); err != nil {
				return err
			}
			targetResolved := b.resolve(base)
			if _, ok := b.sigs[targetResolved]; ok {
				continue
			}
			if tailJump && hasCallerSig {
				fs := callerSig
				fs.Name = targetResolved
				b.sigs[targetResolved] = fs
			}
		}
	}
	return nil
}

func (b *types2SigBuilder) addGoDeclSig(sym string) error {
	sym = llgo2StripABISuffix(sym)
	resolved := b.resolve(sym)
	if resolved == "" {
		return nil
	}
	if _, ok := b.sigs[resolved]; ok {
		return nil
	}
	if b.manualSig != nil {
		if ms, ok := b.manualSig(resolved); ok {
			if ms.Name == "" {
				ms.Name = resolved
			}
			b.sigs[resolved] = ms
			return nil
		}
	}
	declName := ""
	remoteKey := strings.ReplaceAll(strings.ReplaceAll(sym, "∕", "/"), "·", ".")
	if local, ok := b.linknames[remoteKey]; ok {
		declName = local
	} else if strings.HasPrefix(resolved, b.pkgPath+".") {
		declName = strings.TrimPrefix(resolved, b.pkgPath+".")
	} else if strings.HasPrefix(sym, "·") {
		declName = strings.TrimPrefix(sym, "·")
	}
	if declName == "" {
		return nil
	}
	obj := b.scope.Lookup(declName)
	fn, ok := obj.(*types2.Func)
	if !ok {
		return nil
	}
	fs, err := types2FuncSigForDeclaredFunc(resolved, fn, b.spec, b.lay, false)
	if err != nil {
		return err
	}
	b.sigs[resolved] = fs
	return nil
}

func llgo2ReferencedFunc(ins p9ir.Instr) (base string, tailJump bool, ok bool) {
	switch string(ins.Op) {
	case "JMP", "B":
		tailJump = true
	case "CALL", "CALLNORESUME", "WASMCALL", "BL":
	default:
		return "", false, false
	}
	if len(ins.Args) != 1 || ins.Args[0].Kind != p9ir.OpSym {
		return "", false, false
	}
	s := strings.TrimSpace(ins.Args[0].Sym)
	if !strings.HasSuffix(s, "(SB)") {
		return "", false, false
	}
	s = strings.TrimSuffix(s, "(SB)")
	if sep := strings.LastIndexAny(s, "+-"); sep > 0 && sep < len(s)-1 {
		if n, err := strconv.ParseInt(strings.TrimSpace(s[sep:]), 0, 64); err == nil {
			if n != 0 {
				return "", false, false
			}
			s = strings.TrimSpace(s[:sep])
		}
	}
	if s == "" {
		return "", false, false
	}
	return s, tailJump, true
}

func types2FuncSigForDeclaredFunc(name string, fn *types2.Func, spec *target.Spec, lay *layout.Context, withFrame bool) (p9ir.FuncSig, error) {
	sig, ok := fn.Type().(*types2.Signature)
	if !ok {
		return p9ir.FuncSig{}, fmt.Errorf("non-signature func %s", fn.FullName())
	}
	if sig.Recv() != nil {
		return p9ir.FuncSig{}, fmt.Errorf("methods in asm not supported: %s", fn.FullName())
	}
	if sig.Variadic() {
		return p9ir.FuncSig{}, fmt.Errorf("variadic asm not supported: %s", fn.FullName())
	}
	word := int64(spec.GoWordSize)
	if withFrame {
		args, frameParams, nextOff, err := types2LLVMArgsAndSlots(sig.Params(), spec, lay, 0, false)
		if err != nil {
			return p9ir.FuncSig{}, fmt.Errorf("%s: %w", fn.FullName(), err)
		}
		nextOff = alignOff(nextOff, word)
		retTys, frameResults, _, err := types2LLVMArgsAndSlots(sig.Results(), spec, lay, nextOff, true)
		if err != nil {
			return p9ir.FuncSig{}, fmt.Errorf("%s: %w", fn.FullName(), err)
		}
		return p9ir.FuncSig{Name: name, Args: args, Ret: tupleRetType(retTys), Frame: p9ir.FrameLayout{Params: frameParams, Results: frameResults}}, nil
	}
	args, _, _, err := types2LLVMArgsAndSlots(sig.Params(), spec, lay, 0, false)
	if err != nil {
		return p9ir.FuncSig{}, fmt.Errorf("%s: %w", fn.FullName(), err)
	}
	retTys, _, _, err := types2LLVMArgsAndSlots(sig.Results(), spec, lay, 0, false)
	if err != nil {
		return p9ir.FuncSig{}, fmt.Errorf("%s: %w", fn.FullName(), err)
	}
	return p9ir.FuncSig{Name: name, Args: args, Ret: tupleRetType(retTys)}, nil
}

func tupleRetType(ts []p9ir.LLVMType) p9ir.LLVMType {
	switch len(ts) {
	case 0:
		return p9ir.Void
	case 1:
		return ts[0]
	default:
		parts := make([]string, len(ts))
		for i, t := range ts {
			parts[i] = string(t)
		}
		return p9ir.LLVMType("{ " + strings.Join(parts, ", ") + " }")
	}
}

type framePart struct {
	Offset int64
	Type   p9ir.LLVMType
	Field  int
}

func types2FrameParts(t types2.Type, spec *target.Spec) ([]framePart, bool) {
	word := int64(spec.GoWordSize)
	wordTy := p9ir.I64
	if word == 4 {
		wordTy = p9ir.I32
	}
	switch u := types2.Unalias(t).Underlying().(type) {
	case *types2.Basic:
		if u.Kind() == types2.String {
			return []framePart{{Offset: 0, Type: p9ir.Ptr, Field: 0}, {Offset: word, Type: wordTy, Field: 1}}, true
		}
	case *types2.Slice:
		return []framePart{{Offset: 0, Type: p9ir.Ptr, Field: 0}, {Offset: word, Type: wordTy, Field: 1}, {Offset: 2 * word, Type: wordTy, Field: 2}}, true
	case *types2.Interface:
		return []framePart{{Offset: 0, Type: p9ir.Ptr, Field: 0}, {Offset: word, Type: p9ir.Ptr, Field: 1}}, true
	}
	return nil, false
}

func types2LLVMType(t types2.Type, spec *target.Spec) (p9ir.LLVMType, error) {
	word := spec.GoWordSize
	t = types2.Unalias(t)
	switch tt := t.(type) {
	case *types2.Basic:
		switch tt.Kind() {
		case types2.Bool:
			return p9ir.I1, nil
		case types2.UnsafePointer:
			return p9ir.Ptr, nil
		case types2.Int8, types2.Uint8:
			return p9ir.LLVMType("i8"), nil
		case types2.Int16, types2.Uint16:
			return p9ir.LLVMType("i16"), nil
		case types2.Int32, types2.Uint32:
			return p9ir.I32, nil
		case types2.Int64, types2.Uint64:
			return p9ir.I64, nil
		case types2.Int, types2.Uint, types2.Uintptr:
			if word == 8 {
				return p9ir.I64, nil
			}
			return p9ir.I32, nil
		case types2.Float32:
			return p9ir.LLVMType("float"), nil
		case types2.Float64:
			return p9ir.LLVMType("double"), nil
		case types2.String:
			if word == 8 {
				return p9ir.LLVMType("{ ptr, i64 }"), nil
			}
			return p9ir.LLVMType("{ ptr, i32 }"), nil
		default:
			return "", fmt.Errorf("unsupported basic type %s", tt.String())
		}
	case *types2.Pointer, *types2.Signature, *types2.Map, *types2.Chan:
		return p9ir.Ptr, nil
	case *types2.Slice:
		if word == 8 {
			return p9ir.LLVMType("{ ptr, i64, i64 }"), nil
		}
		return p9ir.LLVMType("{ ptr, i32, i32 }"), nil
	case *types2.Interface:
		return p9ir.LLVMType("{ ptr, ptr }"), nil
	case *types2.Struct:
		if tt.NumFields() == 0 {
			return p9ir.LLVMType("[0 x i8]"), nil
		}
		return "", fmt.Errorf("unsupported struct type %s", tt.String())
	case *types2.Named:
		return types2LLVMType(tt.Underlying(), spec)
	default:
		return "", fmt.Errorf("unsupported type %s", t.String())
	}
}

func types2LLVMArgsAndSlots(tup *types2.Tuple, spec *target.Spec, lay *layout.Context, startOff int64, flattenAgg bool) (args []p9ir.LLVMType, slots []p9ir.FrameSlot, nextOff int64, err error) {
	if tup == nil || tup.Len() == 0 {
		return nil, nil, startOff, nil
	}
	off := startOff
	argIdx := 0
	for i := 0; i < tup.Len(); i++ {
		t := tup.At(i).Type()
		tl := lay.Layout(t)
		off = alignOff(off, tl.Align)
		if parts, ok := types2FrameParts(t, spec); ok {
			if flattenAgg {
				for _, p := range parts {
					args = append(args, p.Type)
					slots = append(slots, p9ir.FrameSlot{Offset: off + p.Offset, Type: p.Type, Index: argIdx, Field: -1})
					argIdx++
				}
			} else {
				ty, e := types2LLVMType(t, spec)
				if e != nil {
					return nil, nil, 0, e
				}
				args = append(args, ty)
				for _, p := range parts {
					slots = append(slots, p9ir.FrameSlot{Offset: off + p.Offset, Type: p.Type, Index: argIdx, Field: p.Field})
				}
				argIdx++
			}
			off += tl.Size
			continue
		}
		ty, e := types2LLVMType(t, spec)
		if e != nil {
			return nil, nil, 0, e
		}
		args = append(args, ty)
		slots = append(slots, p9ir.FrameSlot{Offset: off, Type: ty, Index: argIdx, Field: -1})
		argIdx++
		off += tl.Size
	}
	return args, slots, off, nil
}

func alignOff(off, a int64) int64 {
	if a <= 1 {
		return off
	}
	m := off % a
	if m == 0 {
		return off
	}
	return off + (a - m)
}

var vperm2i128ShufRe = regexp.MustCompile(`^(\s*%[A-Za-z0-9_.$]+\s*=\s*shufflevector\s+<4\s+x\s+i64>\s+%[A-Za-z0-9_.$]+,\s*<4\s+x\s+i64>\s+%[A-Za-z0-9_.$]+,\s*<4\s+x\s+i32>\s+)<i32\s+(\d+),\s*i32\s+(\d+),\s*i32\s+(\d+),\s*i32\s+(\d+)>(.*)$`)

// fixP9IRVperm2i128 works around a VPERM2I128/VPERM2F128 mask bug in p9ir v0.1.1
// where 128-bit lane indices (0..3) are emitted on <4 x i64> as <A, A+4, C, C+4>
// instead of contiguous 64-bit element pairs <2*A, 2*A+1, 2*C, 2*C+1>.
func fixP9IRVperm2i128(ir string) string {
	if !strings.Contains(ir, "shufflevector <4 x i64>") {
		return ir
	}
	lines := strings.Split(ir, "\n")
	changed := false
	for i := 2; i < len(lines); i++ {
		l0 := lines[i-2]
		l1 := lines[i-1]
		if !strings.Contains(l0, "= bitcast <32 x i8> ") || !strings.HasSuffix(l0, " to <4 x i64>") ||
			!strings.Contains(l1, "= bitcast <32 x i8> ") || !strings.HasSuffix(l1, " to <4 x i64>") {
			continue
		}
		m := vperm2i128ShufRe.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		a, e0 := strconv.Atoi(m[2])
		b, e1 := strconv.Atoi(m[3])
		c, e2 := strconv.Atoi(m[4])
		d, e3 := strconv.Atoi(m[5])
		if e0 != nil || e1 != nil || e2 != nil || e3 != nil {
			continue
		}
		if a < 0 || a > 3 || b != a+4 || c < 0 || c > 3 || d != c+4 {
			continue
		}
		lines[i] = fmt.Sprintf("%s<i32 %d, i32 %d, i32 %d, i32 %d>%s",
			m[1], a*2, a*2+1, c*2, c*2+1, m[6])
		changed = true
	}
	if !changed {
		return ir
	}
	return strings.Join(lines, "\n")
}

var (
	p9ExtractElemRe = regexp.MustCompile(`^\s*(%[A-Za-z0-9_.$]+)\s*=\s*extractelement\s+<(\d+)\s+x\s+i(\d+)>\s+(%[A-Za-z0-9_.$]+),\s*i32\s+(\d+)\s*$`)
	p9AddElemRe     = regexp.MustCompile(`^\s*(%[A-Za-z0-9_.$]+)\s*=\s*add\s+i(\d+)\s+([%A-Za-z0-9_.$]+),\s*([%A-Za-z0-9_.$]+)\s*$`)
	p9InsertElemRe  = regexp.MustCompile(`^\s*(%[A-Za-z0-9_.$]+)\s*=\s*insertelement\s+<(\d+)\s+x\s+i(\d+)>\s+(undef|%[A-Za-z0-9_.$]+),\s*i(\d+)\s+(%[A-Za-z0-9_.$]+),\s*i32\s+(\d+)\s*$`)
	p9ZextVecI64Re  = regexp.MustCompile(`^\s*(%[A-Za-z0-9_.$]+)\s*=\s*zext\s+<(\d+)\s+x\s+i(\d+)>\s+(%[A-Za-z0-9_.$]+)\s+to\s+<(\d+)\s+x\s+i64>\s*$`)
)

// optimizeP9IRArm64NEON recognizes scalarized ARM64 NEON VADDP and VUADDLV
// sequences emitted by p9ir v0.1.1 (e.g. in internal/bytealg/indexbyte_arm64.s
// and count_arm64.s) and lowers them to single-instruction AArch64 NEON
// intrinsics (@llvm.aarch64.neon.addp.* and @llvm.aarch64.neon.uaddlv.*).
func optimizeP9IRArm64NEON(ir string) string {
	if !strings.Contains(ir, "extractelement <") {
		return ir
	}
	lines := strings.Split(ir, "\n")
	out := make([]string, 0, len(lines))
	decls := make(map[string]string) // intrinsic sym -> full declare line
	changed := false

	for i := 0; i < len(lines); {
		// Pattern 1: VUADDLV (zext <L x iW> %v to <L x i64>, followed by L extract+add pairs).
		if zm := p9ZextVecI64Re.FindStringSubmatch(lines[i]); zm != nil {
			zDst := zm[1]
			lanes, e0 := strconv.Atoi(zm[2])
			bits, e1 := strconv.Atoi(zm[3])
			srcVec := zm[4]
			dstLanes, e2 := strconv.Atoi(zm[5])
			validUaddlv := e0 == nil && e1 == nil && e2 == nil && lanes == dstLanes &&
				((lanes == 16 && bits == 8) || (lanes == 8 && bits == 8) ||
					(lanes == 8 && bits == 16) || (lanes == 4 && bits == 16) ||
					(lanes == 4 && bits == 32))
			if validUaddlv && i+1+2*lanes <= len(lines) {
				matched := true
				sumVar := "0"
				for k := 0; k < lanes; k++ {
					em := p9ExtractElemRe.FindStringSubmatch(lines[i+1+2*k])
					am := p9AddElemRe.FindStringSubmatch(lines[i+2+2*k])
					if em == nil || am == nil {
						matched = false
						break
					}
					eLanes, _ := strconv.Atoi(em[2])
					eBits, _ := strconv.Atoi(em[3])
					eIdx, _ := strconv.Atoi(em[5])
					aBits, _ := strconv.Atoi(am[2])
					if eLanes != lanes || eBits != 64 || em[4] != zDst || eIdx != k ||
						aBits != 64 || am[3] != sumVar || am[4] != em[1] {
						matched = false
						break
					}
					sumVar = am[1]
				}
				if matched {
					vecTy := fmt.Sprintf("<%d x i%d>", lanes, bits)
					if bits == 32 {
						intr := fmt.Sprintf("@llvm.aarch64.neon.uaddlv.i64.v%di%d", lanes, bits)
						decls[intr] = fmt.Sprintf("declare i64 %s(%s)", intr, vecTy)
						out = append(out, fmt.Sprintf("  %s = call i64 %s(%s %s)", sumVar, intr, vecTy, srcVec))
					} else {
						intr := fmt.Sprintf("@llvm.aarch64.neon.uaddlv.i32.v%di%d", lanes, bits)
						decls[intr] = fmt.Sprintf("declare i32 %s(%s)", intr, vecTy)
						u32Tmp := sumVar + ".u32"
						out = append(out, fmt.Sprintf("  %s = call i32 %s(%s %s)", u32Tmp, intr, vecTy, srcVec))
						out = append(out, fmt.Sprintf("  %s = zext i32 %s to i64", sumVar, u32Tmp))
					}
					i += 1 + 2*lanes
					changed = true
					continue
				}
			}
		}

		// Pattern 2: VADDP .D2 (<2 x i64>) — 4 extracts, 2 adds, 2 inserts (8 lines).
		if i+8 <= len(lines) {
			if e0 := p9ExtractElemRe.FindStringSubmatch(lines[i]); e0 != nil && e0[2] == "2" && e0[3] == "64" && e0[5] == "0" {
				e1 := p9ExtractElemRe.FindStringSubmatch(lines[i+1])
				e2 := p9ExtractElemRe.FindStringSubmatch(lines[i+2])
				e3 := p9ExtractElemRe.FindStringSubmatch(lines[i+3])
				a0 := p9AddElemRe.FindStringSubmatch(lines[i+4])
				a1 := p9AddElemRe.FindStringSubmatch(lines[i+5])
				ins0 := p9InsertElemRe.FindStringSubmatch(lines[i+6])
				ins1 := p9InsertElemRe.FindStringSubmatch(lines[i+7])
				if e1 != nil && e2 != nil && e3 != nil && a0 != nil && a1 != nil && ins0 != nil && ins1 != nil &&
					e1[2] == "2" && e1[3] == "64" && e1[4] == e0[4] && e1[5] == "1" &&
					e2[2] == "2" && e2[3] == "64" && e2[5] == "0" &&
					e3[2] == "2" && e3[3] == "64" && e3[4] == e2[4] && e3[5] == "1" &&
					a0[2] == "64" && a0[3] == e0[1] && a0[4] == e1[1] &&
					a1[2] == "64" && a1[3] == e2[1] && a1[4] == e3[1] &&
					ins0[2] == "2" && ins0[3] == "64" && ins0[4] == "undef" && ins0[5] == "64" && ins0[6] == a0[1] && ins0[7] == "0" &&
					ins1[2] == "2" && ins1[3] == "64" && ins1[4] == ins0[1] && ins1[5] == "64" && ins1[6] == a1[1] && ins1[7] == "1" {
					intr := "@llvm.aarch64.neon.addp.v2i64"
					decls[intr] = "declare <2 x i64> @llvm.aarch64.neon.addp.v2i64(<2 x i64>, <2 x i64>)"
					out = append(out, fmt.Sprintf("  %s = call <2 x i64> %s(<2 x i64> %s, <2 x i64> %s)", ins1[1], intr, e0[4], e2[4]))
					i += 8
					changed = true
					continue
				}
			}
		}

		// Pattern 3: VADDP .B8/.B16/.H4/.H8/.S2/.S4 — 4*lanes lines of extract+extract+add+insert.
		if e0 := p9ExtractElemRe.FindStringSubmatch(lines[i]); e0 != nil && e0[5] == "0" {
			lanes, errL := strconv.Atoi(e0[2])
			bits, errB := strconv.Atoi(e0[3])
			validAddp := errL == nil && errB == nil &&
				((lanes == 16 && bits == 8) || (lanes == 8 && bits == 8) ||
					(lanes == 8 && bits == 16) || (lanes == 4 && bits == 16) ||
					(lanes == 4 && bits == 32) || (lanes == 2 && bits == 32))
			if validAddp && i+4*lanes <= len(lines) {
				half := lanes / 2
				srcLow := e0[4]
				srcHigh := ""
				curVec := "undef"
				matched := true
				for k := 0; k < lanes; k++ {
					em0 := p9ExtractElemRe.FindStringSubmatch(lines[i+4*k])
					em1 := p9ExtractElemRe.FindStringSubmatch(lines[i+4*k+1])
					am := p9AddElemRe.FindStringSubmatch(lines[i+4*k+2])
					im := p9InsertElemRe.FindStringSubmatch(lines[i+4*k+3])
					if em0 == nil || em1 == nil || am == nil || im == nil {
						matched = false
						break
					}
					wantOff := k * 2
					wantSrc := srcLow
					if k >= half {
						wantOff = (k - half) * 2
						if k == half {
							srcHigh = em0[4]
						}
						wantSrc = srcHigh
					}
					l0, _ := strconv.Atoi(em0[2])
					b0, _ := strconv.Atoi(em0[3])
					idx0, _ := strconv.Atoi(em0[5])
					l1, _ := strconv.Atoi(em1[2])
					b1, _ := strconv.Atoi(em1[3])
					idx1, _ := strconv.Atoi(em1[5])
					ab, _ := strconv.Atoi(am[2])
					il, _ := strconv.Atoi(im[2])
					ib, _ := strconv.Atoi(im[3])
					ivb, _ := strconv.Atoi(im[5])
					iidx, _ := strconv.Atoi(im[7])
					if l0 != lanes || b0 != bits || em0[4] != wantSrc || idx0 != wantOff ||
						l1 != lanes || b1 != bits || em1[4] != wantSrc || idx1 != wantOff+1 ||
						ab != bits || am[3] != em0[1] || am[4] != em1[1] ||
						il != lanes || ib != bits || im[4] != curVec || ivb != bits || im[6] != am[1] || iidx != k {
						matched = false
						break
					}
					curVec = im[1]
				}
				if matched && srcHigh != "" {
					vecTy := fmt.Sprintf("<%d x i%d>", lanes, bits)
					intr := fmt.Sprintf("@llvm.aarch64.neon.addp.v%di%d", lanes, bits)
					decls[intr] = fmt.Sprintf("declare %s %s(%s, %s)", vecTy, intr, vecTy, vecTy)
					out = append(out, fmt.Sprintf("  %s = call %s %s(%s %s, %s %s)", curVec, vecTy, intr, vecTy, srcLow, vecTy, srcHigh))
					i += 4 * lanes
					changed = true
					continue
				}
			}
		}

		out = append(out, lines[i])
		i++
	}

	if !changed {
		return ir
	}
	if len(decls) > 0 {
		// Emit deterministic sorted declarations for any intrinsics not already declared.
		syms := make([]string, 0, len(decls))
		for s := range decls {
			syms = append(syms, s)
		}
		for a := 0; a < len(syms); a++ {
			for b := a + 1; b < len(syms); b++ {
				if syms[b] < syms[a] {
					syms[a], syms[b] = syms[b], syms[a]
				}
			}
		}
		out = append(out, "")
		for _, s := range syms {
			if !strings.Contains(ir, decls[s]) {
				out = append(out, decls[s])
			}
		}
	}
	return strings.Join(out, "\n")
}
