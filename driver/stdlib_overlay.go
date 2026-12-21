package driver

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/xgo-dev/llgo2/frontend"
)

// applyStdlibSourceOverlays patches unmodified GOROOT stdlib packages that
// need minimal target-ABI glue (Windows syscall DLL loader init, ADR-08
// reflect ABI register counts and MakeFunc/MethodValue hooks).
func (l *Loader) applyStdlibSourceOverlays(impPath, dir string, pf *PackageFiles) {
	if impPath == "syscall" && l.Target != nil && l.Target.GOOS == "windows" {
		// Wire __LoadLibraryExW and __GetProcAddress directly as var initializers in
		// dll_windows.go so go/types.InitOrder statically guarantees they initialize
		// before package-level vars (e.g. Stdin = getStdHandle(...)) in syscall.
		for i := range pf.Sources {
			if filepath.Base(pf.Sources[i].Name) == "dll_windows.go" {
				pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src,
					"__LoadLibraryExW unsafe.Pointer",
					"__LoadLibraryExW = llgo2WinLoadLibraryExWAddr()", 1)
				pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src,
					"__GetProcAddress unsafe.Pointer",
					"__GetProcAddress = llgo2WinGetProcAddressAddr()", 1)
			}
		}
		pf.Sources = append(pf.Sources, frontend.SourceFile{
			Name: filepath.Join(dir, "llgo2_syscall_win_init.go"),
			Src: `package syscall

import "unsafe"

//go:linkname llgo2WinLoadLibraryExWAddr C.__llgo2_win_loadlibraryexw_addr
func llgo2WinLoadLibraryExWAddr() unsafe.Pointer

//go:linkname llgo2WinGetProcAddressAddr C.__llgo2_win_getprocaddress_addr
func llgo2WinGetProcAddressAddr() unsafe.Pointer
`,
		})
	}
	// ADR-08: Align unmodified GOROOT reflect.funcLayout register counts with llgo2's
	// native LLVM ABI and register callReflect/callMethod hooks for MakeFunc/MethodValue.
	if impPath == "reflect" {
		intRegs, floatRegs := 8, 8
		isAMD64 := l.Target.GOARCH == "amd64"
		amd64Win64 := isAMD64 && l.Target.GOOS == "windows"
		naturalStackAlign := l.Target.GOOS == "darwin" && l.Target.GOARCH == "arm64"
		if isAMD64 {
			if amd64Win64 {
				intRegs, floatRegs = 4, 4
			} else {
				intRegs, floatRegs = 6, 8
			}
			for i := range pf.Sources {
				if filepath.Base(pf.Sources[i].Name) == "abi.go" {
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, "func newAbiDesc(", "func origNewAbiDesc(", 1)
				}
			}
		} else if l.Target.IsWasm() {
			intRegs, floatRegs = 0, 0
		}
		if intRegs > 0 {
			for i := range pf.Sources {
				switch filepath.Base(pf.Sources[i].Name) {
				case "abi.go":
					oldInLoop := "\tfor i, arg := range t.InSlice() {\n\t\tstkStep := in.addArg(arg)\n\t\tif stkStep != nil {\n\t\t\taddTypeBits(stackPtrs, stkStep.stkOff, arg)\n\t\t} else {\n\t\t\tspill = align(spill, uintptr(arg.Align()))\n\t\t\tspill += arg.Size()\n\t\t\tfor _, st := range in.stepsForValue(i) {\n\t\t\t\tif st.kind == abiStepPointer {\n\t\t\t\t\tinRegPtrs.Set(st.ireg)\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}"
					newInLoop := "\tfor _, arg := range t.InSlice() {\n\t\tin.addInputArgSplit(arg, stackPtrs, &inRegPtrs, &spill)\n\t}"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldInLoop, newInLoop, 1)
					// Both LLVM and Kova flatten small multi-element arrays (e.g. [2]int32)
					// into scalar registers rather than forcing len>=2 arrays onto stack/sret.
					oldArrCase := "\tcase Array:\n\t\ttt := (*arrayType)(unsafe.Pointer(t))\n\t\tswitch tt.Len {\n\t\tcase 0:\n\t\t\t// There's nothing to assign, so don't modify\n\t\t\t// a.steps but succeed so the caller doesn't\n\t\t\t// try to stack-assign this value.\n\t\t\treturn true\n\t\tcase 1:\n\t\t\treturn a.regAssign(tt.Elem, offset)\n\t\tdefault:\n\t\t\treturn false\n\t\t}"
					newArrCase := "\tcase Array:\n\t\ttt := (*arrayType)(unsafe.Pointer(t))\n\t\tfor i := uintptr(0); i < tt.Len; i++ {\n\t\t\tif !a.regAssign(tt.Elem, offset+i*tt.Elem.Size_) {\n\t\t\t\treturn false\n\t\t\t}\n\t\t}\n\t\treturn true"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldArrCase, newArrCase, 1)
				case "value.go":
					oldCallStack := "\t\t\tcase abiStepStack:\n\t\t\t\t// Copy values to the \"stack.\"\n\t\t\t\taddr := add(stackArgs, st.stkOff, \"precomputed stack arg offset\")\n\t\t\t\tif v.flag&flagIndir != 0 {\n\t\t\t\t\ttypedmemmove(&targ.t, addr, v.ptr)\n\t\t\t\t} else {\n\t\t\t\t\t*(*unsafe.Pointer)(addr) = v.ptr\n\t\t\t\t}\n\t\t\t\t// There's only one step for a stack-allocated value.\n\t\t\t\tbreak stepsLoop"
					newCallStack := "\t\t\tcase abiStepStack:\n\t\t\t\t// Copy values to the \"stack.\"\n\t\t\t\taddr := add(stackArgs, st.stkOff, \"precomputed stack arg offset\")\n\t\t\t\tif v.flag&flagIndir != 0 {\n\t\t\t\t\tif st.size != targ.t.Size() || st.offset != 0 {\n\t\t\t\t\t\tmemmove(addr, add(v.ptr, st.offset, \"precomputed value offset\"), st.size)\n\t\t\t\t\t\tcontinue\n\t\t\t\t\t}\n\t\t\t\t\ttypedmemmove(&targ.t, addr, v.ptr)\n\t\t\t\t} else {\n\t\t\t\t\t*(*unsafe.Pointer)(addr) = v.ptr\n\t\t\t\t}\n\t\t\t\t// There's only one step for a whole stack-allocated value.\n\t\t\t\tbreak stepsLoop"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldCallStack, newCallStack, 1)

					oldReflectWhole := "\t\t\t\tif typ.Size() > 0 {\n\t\t\t\t\ttypedmemmove(typ, v.ptr, add(ptr, st.stkOff, \"typ.size > 0\"))\n\t\t\t\t}"
					newReflectWhole := "\t\t\t\tif len(steps) > 1 || st.size != typ.Size() || st.offset != 0 {\n\t\t\t\t\tfor _, sst := range steps {\n\t\t\t\t\t\tmemmove(add(v.ptr, sst.offset, \"precomputed value offset\"), add(ptr, sst.stkOff, \"precomputed stack arg offset\"), sst.size)\n\t\t\t\t\t}\n\t\t\t\t} else if typ.Size() > 0 {\n\t\t\t\t\ttypedmemmove(typ, v.ptr, add(ptr, st.stkOff, \"typ.size > 0\"))\n\t\t\t\t}"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldReflectWhole, newReflectWhole, 1)

					oldReflectSplit := "\t\t\t\t\tcase abiStepStack:\n\t\t\t\t\t\tpanic(\"register-based return value has stack component\")"
					newReflectSplit := "\t\t\t\t\tcase abiStepStack:\n\t\t\t\t\t\tmemmove(add(v.ptr, st.offset, \"precomputed value offset\"), add(ptr, st.stkOff, \"precomputed stack arg offset\"), st.size)"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldReflectSplit, newReflectSplit, 1)

					oldReflectCall := "\t// Call.\n\tcall(frametype, fn, stackArgs, uint32(frametype.Size()), uint32(abid.retOffset), uint32(frameSize), &regArgs)"
					newReflectCall := "\t// Call.\n\tllgo2ReflectCall(t, abid, frametype, fn, stackArgs, uint32(frametype.Size()), uint32(abid.retOffset), uint32(frameSize), &regArgs)"
					pf.Sources[i].Src = strings.Replace(pf.Sources[i].Src, oldReflectCall, newReflectCall, 1)
				}
			}
		}
		amd64Extra := ""
		callReflectBody := `	_ = sretBuf
	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	callReflect(ctxt, frame, retValid, regs)`
		callMethodBody := `	_ = sretBuf
	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	callMethod(ctxt, frame, retValid, regs)`
		if isAMD64 {
			// On x86-64 (SysV and Win64), LLVM returns at most 3 int regs
			// (%rax,%rdx,%rcx) and 2 float regs (%xmm0,%xmm1). Any larger return
			// uses a hidden sret pointer in slot 0 (%rdi on SysV, %rcx on Win64),
			// shifting remaining args and placing all results contiguously at
			// *(slot0) = stackArgs + retOffset.
			amd64Extra = `
func newAbiDesc(t *funcType, rcvr *abi.Type) abiDesc {
	abid := origNewAbiDesc(t, rcvr)
	if abid.ret.stackBytes == 0 && abid.ret.iregs <= 3 && abid.ret.fregs <= 2 {
		return abid
	}
	spill := uintptr(0)
	stackPtrs := new(bitVector)
	inRegPtrs := abi.IntArgRegBitmap{}
	var in abiSeq
	in.iregs = 1 // reserve slot 0 (%rdi on SysV, %rcx on Win64) for LLVM hidden sret pointer
	if llgo2Win64Positional {
		in.fregs = 1
	}
	if rcvr != nil {
		stkStep, isPtr := in.addRcvr(rcvr)
		if stkStep != nil {
			if isPtr {
				stackPtrs.append(1)
			} else {
				stackPtrs.append(0)
			}
		} else {
			spill += goarch.PtrSize
			if isPtr {
				inRegPtrs.Set(in.steps[0].ireg)
			}
		}
	}
	for _, arg := range t.InSlice() {
		in.addInputArgSplit(arg, stackPtrs, &inRegPtrs, &spill)
	}
	spill = align(spill, goarch.PtrSize)
	stackCallArgsSize := in.stackBytes
	retOffset := align(in.stackBytes, goarch.PtrSize)
	var out abiSeq
	out.stackBytes = retOffset
	for _, res := range t.OutSlice() {
		out.valueStart = append(out.valueStart, len(out.steps))
		if res.Size() == 0 {
			continue
		}
		out.stackAssign(res.Size(), uintptr(res.Align()))
		stkStep := &out.steps[len(out.steps)-1]
		addTypeBits(stackPtrs, stkStep.stkOff, res)
	}
	out.stackBytes -= retOffset
	return abiDesc{in, out, stackCallArgsSize, retOffset, spill, stackPtrs, inRegPtrs, abi.IntArgRegBitmap{}}
}

func llgo2DispatchAMD64SRet(abid abiDesc, frame unsafe.Pointer, retValid *bool, regs *abi.RegArgs, mfCtxt *makeFuncImpl, mvCtxt *methodValue) {
	if abid.ret.stackBytes == 0 {
		if mvCtxt != nil {
			callMethod(mvCtxt, frame, retValid, regs)
		} else {
			callReflect(mfCtxt, frame, retValid, regs)
		}
		return
	}
	sretBuf := unsafe.Pointer(regs.Ints[0])
	total := abid.retOffset + abid.ret.stackBytes
	words := make([]unsafe.Pointer, (total+goarch.PtrSize-1)/goarch.PtrSize)
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), total)
	if abid.stackCallArgsSize > 0 && frame != nil {
		copy(buf[:abid.stackCallArgsSize], unsafe.Slice((*byte)(frame), abid.stackCallArgsSize))
	}
	if mvCtxt != nil {
		callMethod(mvCtxt, unsafe.Pointer(&buf[0]), retValid, regs)
	} else {
		callReflect(mfCtxt, unsafe.Pointer(&buf[0]), retValid, regs)
	}
	if *retValid && sretBuf != nil {
		copy(unsafe.Slice((*byte)(sretBuf), abid.ret.stackBytes), buf[abid.retOffset:total])
	}
	regs.Ints[0] = uintptr(sretBuf)
}
`
			callReflectBody = `	_ = sretBuf
	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	_, _, abid := funcLayout(ctxt.ftyp, nil)
	llgo2DispatchAMD64SRet(abid, frame, retValid, regs, ctxt, nil)`
			callMethodBody = `	_ = sretBuf
	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	_, ftyp, _ := methodReceiver("call", ctxt.rcvr, ctxt.method)
	_, _, abid := funcLayout(ftyp, nil)
	llgo2DispatchAMD64SRet(abid, frame, retValid, regs, nil, ctxt)`
		} else if intRegs > 0 {
			amd64Extra = `
func llgo2DispatchSRet(abid abiDesc, frame, sretBuf unsafe.Pointer, retValid *bool, regs *abi.RegArgs, mfCtxt *makeFuncImpl, mvCtxt *methodValue) {
	if sretBuf == nil {
		if mvCtxt != nil {
			callMethod(mvCtxt, frame, retValid, regs)
		} else {
			callReflect(mfCtxt, frame, retValid, regs)
		}
		return
	}
	if abid.stackCallArgsSize == 0 && abid.retOffset == 0 {
		if mvCtxt != nil {
			callMethod(mvCtxt, sretBuf, retValid, regs)
		} else {
			callReflect(mfCtxt, sretBuf, retValid, regs)
		}
		return
	}
	total := abid.retOffset + abid.ret.stackBytes
	if total == 0 {
		if mvCtxt != nil {
			callMethod(mvCtxt, frame, retValid, regs)
		} else {
			callReflect(mfCtxt, frame, retValid, regs)
		}
		return
	}
	words := make([]unsafe.Pointer, (total+goarch.PtrSize-1)/goarch.PtrSize)
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), total)
	if abid.stackCallArgsSize > 0 && frame != nil {
		copy(buf[:abid.stackCallArgsSize], unsafe.Slice((*byte)(frame), abid.stackCallArgsSize))
	}
	if mvCtxt != nil {
		callMethod(mvCtxt, unsafe.Pointer(&buf[0]), retValid, regs)
	} else {
		callReflect(mfCtxt, unsafe.Pointer(&buf[0]), retValid, regs)
	}
	if *retValid && abid.ret.stackBytes > 0 {
		copy(unsafe.Slice((*byte)(sretBuf), abid.ret.stackBytes), buf[abid.retOffset:total])
	}
}
`
			callReflectBody = `	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	_, _, abid := funcLayout(ctxt.ftyp, nil)
	llgo2DispatchSRet(abid, frame, sretBuf, retValid, regs, ctxt, nil)`
			callMethodBody = `	llgo2CoroNoSuspendEnter()
	defer llgo2CoroNoSuspendExit()
	moveMakeFuncArgPtrs(&ctxt.makeFuncCtxt, regs)
	_, ftyp, _ := methodReceiver("call", ctxt.rcvr, ctxt.method)
	_, _, abid := funcLayout(ftyp, nil)
	llgo2DispatchSRet(abid, frame, sretBuf, retValid, regs, nil, ctxt)`
		}
		splitExtra := ""
		if intRegs > 0 {
			splitExtra = fmt.Sprintf(`
const llgo2NaturalStackAlign = %v
const llgo2Win64Positional = %v

func (a *abiSeq) addInputArgSplit(t *abi.Type, stackPtrs *bitVector, inRegPtrs *abi.IntArgRegBitmap, spill *uintptr) {
	pStart := len(a.steps)
	a.valueStart = append(a.valueStart, pStart)
	if t.Size() == 0 {
		a.stackBytes = align(a.stackBytes, uintptr(t.Align()))
		return
	}
	aOld := *a
	if !llgo2Win64Positional && a.regAssign(t, 0) {
		*spill = align(*spill, uintptr(t.Align()))
		*spill += t.Size()
		for _, st := range a.steps[pStart:] {
			if st.kind == abiStepPointer {
				inRegPtrs.Set(st.ireg)
			}
		}
		return
	}
	*a = aOld
	a.regAssignSplit(t, 0, stackPtrs, inRegPtrs, spill)
}

func (a *abiSeq) regAssignSplit(t *abi.Type, offset uintptr, stackPtrs *bitVector, inRegPtrs *abi.IntArgRegBitmap, spill *uintptr) {
	switch Kind(t.Kind()) {
	case UnsafePointer, Pointer, Chan, Map, Func:
		a.assignIntNSplit(offset, t.Size(), 1, 0b1, stackPtrs, inRegPtrs, spill)
	case Bool, Int, Uint, Int8, Uint8, Int16, Uint16, Int32, Uint32, Uintptr:
		a.assignIntNSplit(offset, t.Size(), 1, 0b0, stackPtrs, inRegPtrs, spill)
	case Int64, Uint64:
		if goarch.PtrSize == 4 {
			a.assignIntNSplit(offset, 4, 2, 0b0, stackPtrs, inRegPtrs, spill)
		} else {
			a.assignIntNSplit(offset, 8, 1, 0b0, stackPtrs, inRegPtrs, spill)
		}
	case Float32, Float64:
		a.assignFloatNSplit(offset, t.Size(), 1, spill)
	case Complex64:
		a.assignFloatNSplit(offset, 4, 2, spill)
	case Complex128:
		a.assignFloatNSplit(offset, 8, 2, spill)
	case String:
		a.assignIntNSplit(offset, goarch.PtrSize, 2, 0b01, stackPtrs, inRegPtrs, spill)
	case Interface:
		a.assignIntNSplit(offset, goarch.PtrSize, 2, 0b10, stackPtrs, inRegPtrs, spill)
	case Slice:
		a.assignIntNSplit(offset, goarch.PtrSize, 3, 0b001, stackPtrs, inRegPtrs, spill)
	case Array:
		tt := (*arrayType)(unsafe.Pointer(t))
		for i := uintptr(0); i < tt.Len; i++ {
			a.regAssignSplit(tt.Elem, offset+i*tt.Elem.Size_, stackPtrs, inRegPtrs, spill)
		}
	case Struct:
		st := (*structType)(unsafe.Pointer(t))
		for i := range st.Fields {
			f := &st.Fields[i]
			a.regAssignSplit(f.Typ, offset+f.Offset, stackPtrs, inRegPtrs, spill)
		}
	default:
		panic("reflect: unknown type kind in addInputArgSplit")
	}
}

func (a *abiSeq) assignIntNSplit(offset, size uintptr, n int, ptrMap uint8, stackPtrs *bitVector, inRegPtrs *abi.IntArgRegBitmap, spill *uintptr) {
	for i := 0; i < n; i++ {
		if llgo2Win64Positional && a.fregs > a.iregs {
			a.iregs = a.fregs
		}
		off := offset + uintptr(i)*size
		isPtr := ptrMap&(uint8(1)<<i) != 0
		if a.iregs < intArgRegs {
			kind := abiStepIntReg
			if isPtr {
				kind = abiStepPointer
				inRegPtrs.Set(a.iregs)
			}
			a.steps = append(a.steps, abiStep{
				kind:   kind,
				offset: off,
				size:   size,
				ireg:   a.iregs,
			})
			a.iregs++
			if llgo2Win64Positional {
				a.fregs = a.iregs
			}
			*spill = align(*spill, size)
			*spill += size
			continue
		}
		stkAlign := size
		if !llgo2NaturalStackAlign && stkAlign < goarch.PtrSize {
			stkAlign = goarch.PtrSize
		}
		a.stackBytes = align(a.stackBytes, stkAlign)
		a.steps = append(a.steps, abiStep{
			kind:   abiStepStack,
			offset: off,
			size:   size,
			stkOff: a.stackBytes,
		})
		if isPtr {
			for stackPtrs.n < uint32(a.stackBytes/goarch.PtrSize) {
				stackPtrs.append(0)
			}
			stackPtrs.append(1)
		}
		a.stackBytes += size
	}
}

func (a *abiSeq) assignFloatNSplit(offset, size uintptr, n int, spill *uintptr) {
	for i := 0; i < n; i++ {
		if llgo2Win64Positional && a.iregs > a.fregs {
			a.fregs = a.iregs
		}
		off := offset + uintptr(i)*size
		if a.fregs < floatArgRegs && floatRegSize >= size {
			a.steps = append(a.steps, abiStep{
				kind:   abiStepFloatReg,
				offset: off,
				size:   size,
				freg:   a.fregs,
			})
			a.fregs++
			if llgo2Win64Positional {
				a.iregs = a.fregs
			}
			*spill = align(*spill, size)
			*spill += size
			continue
		}
		stkAlign := size
		if !llgo2NaturalStackAlign && stkAlign < goarch.PtrSize {
			stkAlign = goarch.PtrSize
		}
		a.stackBytes = align(a.stackBytes, stkAlign)
		a.steps = append(a.steps, abiStep{
			kind:   abiStepStack,
			offset: off,
			size:   size,
			stkOff: a.stackBytes,
		})
		a.stackBytes += size
	}
}

//go:linkname llgo2ReflectcallRaw C.__llgo2_reflectcall
func llgo2ReflectcallRaw(stackArgsType, fn, stackArgs unsafe.Pointer, stackArgsSize, stackRetOffset, frameSize uint32, regArgs unsafe.Pointer)

//go:linkname llgo2CoroTakeSusp C.__llgo2_coro_take_susp
func llgo2CoroTakeSusp() unsafe.Pointer

//go:linkname llgo2CoroAwaitChild C.__llgo2_coro_await_child
func llgo2CoroAwaitChild(child, retBuf unsafe.Pointer)

//go:linkname llgo2AllocGC C.__llgo2_alloc_gc
func llgo2AllocGC(size, ptrdata int64, bitmap uint64) unsafe.Pointer

// llgo2ReflectCall invokes fn directly without pinning an OS thread when the
// target is a stackless MaySuspend Go function. Fast path (synchronous or
// non-blocking): 1 TLS load + zero allocations. Slow path (target suspends):
// suspends the calling goroutine stacklessly via llgo2CoroAwaitChild and
// unpacks the flat return buffer back into (stackArgs, regArgs).
func llgo2ReflectCall(t *funcType, abid abiDesc, frametype *abi.Type, fn, stackArgs unsafe.Pointer, stackArgsSize, stackRetOffset, frameSize uint32, regArgs *abi.RegArgs) {
	outs := t.OutSlice()
	if len(outs) > 1 {
		var retSize uintptr
		var maxAlign uintptr = 1
		var hasPtrs bool
		for _, ot := range outs {
			al := uintptr(ot.Align())
			if al == 0 {
				al = 1
			}
			if al > maxAlign {
				maxAlign = al
			}
			retSize = align(retSize, al)
			retSize += ot.Size()
			if ot.Pointers() {
				hasPtrs = true
			}
		}
		if hasPtrs && align(retSize, maxAlign) > 64*goarch.PtrSize {
			call(frametype, fn, stackArgs, stackArgsSize, stackRetOffset, frameSize, regArgs)
			return
		}
	}

	llgo2ReflectcallRaw(unsafe.Pointer(frametype), fn, stackArgs, stackArgsSize, stackRetOffset, frameSize, unsafe.Pointer(regArgs))
	child := llgo2CoroTakeSusp()
	if child == nil {
		return
	}

	var retBuf unsafe.Pointer
	if len(outs) == 1 {
		if outs[0].Size() > 0 {
			retBuf = unsafe_New(outs[0])
		}
	} else if len(outs) > 1 {
		var retSize uintptr
		var maxAlign uintptr = 1
		var hasPtrs bool
		for _, ot := range outs {
			al := uintptr(ot.Align())
			if al == 0 {
				al = 1
			}
			if al > maxAlign {
				maxAlign = al
			}
			retSize = align(retSize, al)
			retSize += ot.Size()
			if ot.Pointers() {
				hasPtrs = true
			}
		}
		if retSize > 0 {
			retSize = align(retSize, maxAlign)
			if !hasPtrs {
				b := make([]byte, retSize)
				retBuf = unsafe.Pointer(&b[0])
			} else {
				var bv bitVector
				var off uintptr
				var ptrEnd uintptr
				for _, ot := range outs {
					al := uintptr(ot.Align())
					if al == 0 {
						al = 1
					}
					off = align(off, al)
					if ot.Pointers() {
						addTypeBits(&bv, off, ot)
						end := off + ot.PtrBytes
						if end > ptrEnd {
							ptrEnd = end
						}
					}
					off += ot.Size()
				}
				var bmp uint64
				nwords := uint32(ptrEnd / goarch.PtrSize)
				for w := uint32(0); w < nwords && w < 64; w++ {
					if w < bv.n && (bv.data[w/8]&(1<<(w%%8))) != 0 {
						bmp |= uint64(1) << w
					}
				}
				retBuf = llgo2AllocGC(int64(retSize), int64(ptrEnd), bmp)
			}
		}
	}

	llgo2CoroAwaitChild(child, retBuf)

	if len(outs) == 0 || retBuf == nil {
		return
	}
	var off uintptr
	for i, ot := range outs {
		al := uintptr(ot.Align())
		if al == 0 {
			al = 1
		}
		off = align(off, al)
		if ot.Size() > 0 {
			srcBase := add(retBuf, off, "reflect async ret")
			for _, st := range abid.ret.stepsForValue(i) {
				src := add(srcBase, st.offset, "reflect async ret field")
				switch st.kind {
				case abiStepStack:
					if ot.Pointers() && st.size == ot.Size() && st.offset == 0 {
						typedmemmove(ot, add(stackArgs, st.stkOff, "reflect async stack ret"), srcBase)
					} else {
						memmove(add(stackArgs, st.stkOff, "reflect async stack ret"), src, st.size)
					}
				case abiStepIntReg:
					regArgs.Ints[st.ireg] = 0
					intToReg(regArgs, st.ireg, st.size, src)
				case abiStepPointer:
					p := *(*unsafe.Pointer)(src)
					regArgs.Ints[st.ireg] = uintptr(p)
					regArgs.Ptrs[st.ireg] = p
				case abiStepFloatReg:
					floatToReg(regArgs, st.freg, st.size, src)
				}
			}
		}
		off += ot.Size()
	}
}
`, naturalStackAlign, amd64Win64)
		}
		extraImport := ""
		if isAMD64 || intRegs > 0 {
			extraImport = "\n\t\"internal/goarch\""
		}
		initSrc := fmt.Sprintf(`package reflect

import (
	"internal/abi"%s
	"unsafe"
)

//go:linkname llgo2RegisterReflectHooks C.__llgo2_register_reflect_hooks
func llgo2RegisterReflectHooks(callReflectFn, callMethodFn unsafe.Pointer)

//go:linkname llgo2CoroNoSuspendEnter C.__llgo2_coro_nosuspend_enter
func llgo2CoroNoSuspendEnter()

//go:linkname llgo2CoroNoSuspendExit C.__llgo2_coro_nosuspend_exit
func llgo2CoroNoSuspendExit()
%s%s
func llgo2CallReflectEntry(ctxt *makeFuncImpl, frame unsafe.Pointer, retValid *bool, regs *abi.RegArgs, sretBuf unsafe.Pointer) {
%s
}

func llgo2CallMethodEntry(ctxt *methodValue, frame unsafe.Pointer, retValid *bool, regs *abi.RegArgs, sretBuf unsafe.Pointer) {
%s
}

func init() {
	intArgRegs = %d
	floatArgRegs = %d
	llgo2RegisterReflectHooks(
		unsafe.Pointer(abi.FuncPCABI0(llgo2CallReflectEntry)),
		unsafe.Pointer(abi.FuncPCABI0(llgo2CallMethodEntry)),
	)
}
`, extraImport, splitExtra, amd64Extra, callReflectBody, callMethodBody, intRegs, floatRegs)
		pf.Sources = append(pf.Sources, frontend.SourceFile{
			Name: filepath.Join(dir, "llgo2_reflect_init.go"),
			Src:  initSrc,
		})
	}
}
