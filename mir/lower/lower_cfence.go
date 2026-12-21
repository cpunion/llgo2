package lower

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// lowerCFenceInPlace wires zero-overhead C-boundary unwind fences and C->Go
// callback boundary wrappers for non-CGo C interop (`//go:linkname foo C.xxx`,
// `//llgo:link foo C.xxx`, `//go:linkname cb C.cb` with Go body, and Go func
// callbacks passed to OpForeignCall) on DWARF-EH targets.
//
// Performance contract:
//   - Zero-callback fast path (!unit.HasCCallback && no local callbacks): emits
//     LITERAL ZERO extra instructions, globals, branches, or cold trampolines.
//   - On normal C libraries with unwind tables (macOS libSystem/dylibs, Linux
//     glibc/.so) when callbacks ARE registered, safe call sites execute zero
//     setjmp via per-site epoch-validated token checks.
//   - On no-.eh_frame libraries (Alpine musl bsearch/qsort, -fno-unwind-tables
//     .so/.dylib, no-.cfi_* asm) or C++ noexcept frames, __llgo2_c_fence_enable's
//     auto-probe routes unsafe blocking C calls through out-of-line cold
//     __llgo2_c_fence_call trampolines identically across LLVM, Kova, and Tier-0.
func lowerCFenceInPlace(l *opsLowerer) {
	if l == nil || l.unit == nil || !l.ti.useDwarfEH {
		return
	}
	if l.unit.PkgPath == "runtime" {
		return
	}
	out := l.unit

	ensureCExtern := func(sym string, params, results []hir.TypeID, noUnwind bool) {
		if _, ok := l.declIdxBySym[sym]; ok {
			return
		}
		fd := backend.FuncDecl{
			Sym:           sym,
			CallConv:      cabi.CallConvC,
			LinkNamespace: directive.LinkC,
			IsExternal:    true,
			NoUnwind:      noUnwind,
			ParamTypes:    params,
			ResultTypes:   results,
		}
		backend.ClassifyFuncDecl(out.Target, out.Types, &fd)
		l.declIdxBySym[sym] = len(out.Decls)
		out.Decls = append(out.Decls, fd)
	}

	addLocalDecl := func(fd backend.FuncDecl) {
		backend.ClassifyFuncDecl(out.Target, out.Types, &fd)
		l.declIdxBySym[fd.Sym] = len(out.Decls)
		if fd.GoName != "" {
			if _, exists := l.declIdxByGoName[fd.GoName]; !exists {
				l.declIdxByGoName[fd.GoName] = len(out.Decls)
			}
		}
		out.Decls = append(out.Decls, fd)
	}

	var cbStateTid hir.TypeID
	getCBStateTid := func() hir.TypeID {
		if cbStateTid == 0 {
			cbStateTid = l.internArray(l.tidI64, 4) // 32B llgo2_c_cb_state
		}
		return cbStateTid
	}

	buildCCallbackWrapper := func(wrapSym, targetGoSym string, params, results []hir.TypeID, csret hir.TypeID, cbyval []hir.TypeID, internal bool) *mir.Func {
		ensureCExtern("__llgo2_c_cb_enter", []hir.TypeID{l.tidUnsafePtr}, nil, true)
		ensureCExtern("__llgo2_c_cb_exit", []hir.TypeID{l.tidUnsafePtr}, nil, true)
		ensureCExtern("__llgo2_c_cb_unwind", []hir.TypeID{l.tidUnsafePtr}, nil, false)

		fn := mir.NewFunc(wrapSym, out.Target)
		fn.ParamTypes = append([]hir.TypeID(nil), params...)
		fn.NoInline = true
		mem := mir.ValueID(0)

		pvals := make([]mir.ValueID, len(params))
		for k, pt := range params {
			pvals[k] = fn.Emit(0, mir.OpParam, pt, int64(k), "", 0, 0)
		}
		var retTid hir.TypeID
		if len(results) == 1 {
			retTid = results[0]
		}
		retIsVoid := retTid == 0 || (l.typeDesc(retTid) != nil && l.typeDesc(retTid).Kind == hir.TypeVoid)

		stSlot := fn.Emit(0, mir.OpAlloc, getCBStateTid(), 0, ".ccb.state", mir.FlagNoGCRoot|mir.FlagNoZeroInit, 0, mem)
		mem = stSlot
		var zSlot mir.ValueID = mir.NoValue
		if !retIsVoid {
			zSlot = fn.Emit(0, mir.OpAlloc, retTid, 0, ".ccb.zero", mir.FlagNoGCRoot, 0, mem)
			mem = zSlot
		}
		mem = fn.Emit(0, mir.OpForeignCall, 0, 0, "__llgo2_c_cb_enter", mir.FlagNonBlocking, 0, stSlot, mem)
		dp := fn.Emit(0, mir.OpDeferPush, l.tidInt, 0, "", 0, 0, mem)
		mem = dp
		zero := fn.Emit(0, mir.OpConstInt, l.tidInt, 0, "", 0, 0)
		isNormal := fn.Emit(0, mir.OpCmpEq, l.tidBool, 0, "", 0, 0, dp, zero)

		bodyBlk := fn.NewBlock("defer.body")
		unwindBlk := fn.NewBlock("defer.unwind")
		fn.SetBranch(0, isNormal, bodyBlk, unwindBlk)

		// Normal execution body (converted to DWARF invoke by backends).
		callArgs := make([]mir.ValueID, 0, len(pvals)+1)
		callArgs = append(callArgs, pvals...)
		callArgs = append(callArgs, mem)
		callRes := fn.Emit(bodyBlk, mir.OpCall, retTid, 0, targetGoSym, 0, 0, callArgs...)
		bodyMem := callRes
		bodyMem = fn.Emit(bodyBlk, mir.OpForeignCall, 0, 0, "__llgo2_c_cb_exit", mir.FlagNonBlocking, 0, stSlot, bodyMem)
		if !retIsVoid {
			fn.SetReturn(bodyBlk, callRes, bodyMem)
		} else {
			fn.SetReturn(bodyBlk, mir.NoValue, bodyMem)
		}

		// Unwind path: intercept into C fence if armed, else restore C state and rethrow.
		uMem := fn.Emit(unwindBlk, mir.OpForeignCall, 0, 0, "__llgo2_c_cb_unwind", mir.FlagNonBlocking, 0, stSlot, mem)
		uMem = fn.Emit(unwindBlk, mir.OpDeferRun, 0, 1, "", 0, 0, uMem)
		if !retIsVoid {
			zv := fn.Emit(unwindBlk, mir.OpLoad, retTid, 0, "", 0, 0, zSlot, uMem)
			fn.SetReturn(unwindBlk, zv, uMem)
		} else {
			fn.SetReturn(unwindBlk, mir.NoValue, uMem)
		}

		fd := backend.FuncDecl{
			Sym:             wrapSym,
			GoName:          wrapSym,
			ParamTypes:      append([]hir.TypeID(nil), params...),
			ResultTypes:     append([]hir.TypeID(nil), results...),
			CallConv:        cabi.CallConvC,
			LinkNamespace:   directive.LinkC,
			CSRetType:       csret,
			CByValTypes:     append([]hir.TypeID(nil), cbyval...),
			Internal:        internal,
			NoInline:        true,
			FramePointerAll: true,
		}
		addLocalDecl(fd)
		return fn
	}

	hasCCallback := false
	var addedFuncs []*mir.Func

	// 1. Wrap Go-defined CallConvC exported functions (`//go:linkname myCb C.my_cb` with body).
	origFuncCount := len(out.Funcs)
	for i := 0; i < origFuncCount; i++ {
		fn := out.Funcs[i]
		if fn == nil || len(fn.Blocks) == 0 {
			continue
		}
		dIdx, ok := l.declIdxBySym[fn.Name]
		if !ok || dIdx >= len(out.Decls) {
			continue
		}
		d := &out.Decls[dIdx]
		if d.IsExternal || d.CallConv != cabi.CallConvC || d.Synthetic || d.Internal || d.VariadicC || len(d.ResultTypes) > 1 {
			continue
		}
		if d.Sym == "main" || d.Sym == "init" ||
			strings.HasPrefix(d.Sym, "__llgo2_") || strings.HasPrefix(d.Sym, "_llgo2_") ||
			strings.HasPrefix(d.Sym, "_cgoexp_") || strings.HasPrefix(d.Sym, "_cgo_") ||
			strings.HasSuffix(d.Sym, "$ccb") || strings.HasSuffix(d.Sym, "$cfence_tramp") {
			continue
		}

		hasCCallback = true
		origSym := d.Sym
		origParams := append([]hir.TypeID(nil), d.ParamTypes...)
		origResults := append([]hir.TypeID(nil), d.ResultTypes...)
		origCSRet := d.CSRetType
		origCByVal := append([]hir.TypeID(nil), d.CByValTypes...)
		goBase := d.GoName
		if goBase == "" {
			goBase = origSym
		}
		bodySym := goBase + "$cbody"
		if out.PkgPath != "" && !strings.Contains(bodySym, ".") {
			bodySym = out.PkgPath + "." + bodySym
		}

		// Move the original Go body to bodySym (Go ABI, noinline so stack traces preserve exact file:line).
		fn.Name = bodySym
		fn.NoInline = true
		d.Sym = bodySym
		d.CallConv = cabi.CallConvGo
		d.LinkNamespace = 0
		d.CSRetType = 0
		d.CByValTypes = nil
		d.Internal = true
		d.NoInline = true
		backend.ClassifyFuncDecl(out.Target, out.Types, d)
		delete(l.declIdxBySym, origSym)
		l.declIdxBySym[bodySym] = dIdx

		wrapFn := buildCCallbackWrapper(origSym, bodySym, origParams, origResults, origCSRet, origCByVal, false)
		addedFuncs = append(addedFuncs, wrapFn)
	}

	// 2. Scan all functions for:
	//    (a) Go function values (TypeSignature) passed to non-runtime OpForeignCall -> wrap in `$ccb`.
	//    (b) Non-CGo blocking OpForeignCall (`FlagCWrapSafe`, non-variadic) -> fast/cold fence split.
	// All maps/slices stay nil (0 heap allocations) on pure-Go packages with no user C calls.
	type argSubKey struct {
		fnIdx  int
		vid    mir.ValueID
		argPos int
	}
	var argSubs map[argSubKey]string
	var ccbFvByOrig map[string]string

	isUserForeignSym := func(sym string) bool {
		return sym != "" &&
			!strings.HasPrefix(sym, "__llgo2_") &&
			!strings.HasPrefix(sym, "_llgo2_") &&
			!strings.HasPrefix(sym, "_cgo_")
	}
	isFenceWrapForeign := func(v *mir.Value) bool {
		if v.Op != mir.OpForeignCall || (v.Flags&mir.FlagCWrapSafe) == 0 || (v.Flags&mir.FlagVariadicC) != 0 {
			return false
		}
		sym := v.AuxSym
		if !isUserForeignSym(sym) || strings.HasPrefix(sym, "_llgo2__cgo_") || directive.IsNoCFenceC(sym) {
			return false
		}
		if d := l.findDecl(sym); d != nil && d.VariadicC {
			return false
		}
		return true
	}

	var needRewriteFunc []bool
	var hasBlockingForeign []bool
	markNeedRewrite := func(fi int) {
		if needRewriteFunc == nil {
			needRewriteFunc = make([]bool, origFuncCount)
		}
		needRewriteFunc[fi] = true
	}
	for fi := 0; fi < origFuncCount; fi++ {
		fn := out.Funcs[fi]
		if fn == nil || len(fn.Blocks) == 0 {
			continue
		}
		for vi := range fn.Values {
			v := &fn.Values[vi]
			if v.Op != mir.OpForeignCall || !isUserForeignSym(v.AuxSym) {
				continue
			}
			if isFenceWrapForeign(v) {
				if hasBlockingForeign == nil {
					hasBlockingForeign = make([]bool, origFuncCount)
				}
				hasBlockingForeign[fi] = true
			}
			origArgs := fn.ValueArgs(mir.ValueID(vi))
			nData := len(origArgs)
			if nData > 0 {
				nData-- // trailing Mem token
			}
			for k := 0; k < nData; k++ {
				aid := origArgs[k]
				if int(aid) >= len(fn.Values) {
					continue
				}
				av := &fn.Values[aid]
				td := l.typeDesc(av.Type)
				if td == nil || td.Kind != hir.TypeSignature {
					continue
				}
				hasCCallback = true
				if av.Op != mir.OpGlobalAddr || !strings.HasPrefix(av.AuxSym, "__llgo2_fv.") {
					continue
				}
				rawSym := strings.TrimPrefix(av.AuxSym, "__llgo2_fv.")
				origSym := strings.TrimSuffix(rawSym, "$thunk")
				if strings.HasSuffix(origSym, "$ccb") {
					continue
				}
				if argSubs == nil {
					argSubs = make(map[argSubKey]string)
					ccbFvByOrig = make(map[string]string)
				}
				if fvSym, ok := ccbFvByOrig[origSym]; ok {
					argSubs[argSubKey{fi, mir.ValueID(vi), k}] = fvSym
					markNeedRewrite(fi)
					continue
				}
				od := l.findDecl(origSym)
				if od == nil || od.HasClosureEnv || od.CallConv != cabi.CallConvGo || len(od.ResultTypes) > 1 {
					continue
				}
				// Prevent inlining so stack traces keep the Go callback's symbol and file:line.
				od.NoInline = true
				for _, ufn := range out.Funcs[:origFuncCount] {
					if ufn != nil && ufn.Name == origSym {
						ufn.NoInline = true
						break
					}
				}
				ccbSym := origSym + "$ccb"
				if out.PkgPath != "" && !strings.Contains(ccbSym, ".") {
					ccbSym = out.PkgPath + "." + ccbSym
				}
				ccbFn := buildCCallbackWrapper(ccbSym, origSym, od.ParamTypes, od.ResultTypes, 0, nil, true)
				addedFuncs = append(addedFuncs, ccbFn)
				fvSym := l.ensureFuncValGlobal(ccbSym)
				ccbFvByOrig[origSym] = fvSym
				argSubs[argSubKey{fi, mir.ValueID(vi), k}] = fvSym
				markNeedRewrite(fi)
			}
		}
	}

	// Whole-program zero-overhead gate: when neither the whole build graph nor
	// this unit registers any C->Go callback, C cannot call back into Go to
	// panic() or runtime.Goexit(), so blocking C calls need ZERO fence code.
	needFence := out.HasCCallback || hasCCallback
	if !needFence {
		return
	}
	if hasBlockingForeign != nil {
		for fi := 0; fi < origFuncCount; fi++ {
			if hasBlockingForeign[fi] {
				markNeedRewrite(fi)
			}
		}
	}
	if needRewriteFunc == nil && len(addedFuncs) == 0 && !hasCCallback {
		return
	}

	// 3. Synthesize deduplicated cold `<sym>$cfence` + `<sym>$cfence_tramp` pairs
	//    with per-call-site epoch-validated safe tokens (`<sym>$cfence_site`)
	//    and rewrite functions with blocking non-CGo OpForeignCall or callback substitutions.
	type cfenceWrapInfo struct {
		wrapSym string
		siteSym string
	}
	wrapInfoByKey := make(map[string]cfenceWrapInfo)
	wrapSeq := 0

	getOrBuildCFenceWrap := func(origSym string, argTids []hir.TypeID, retTid hir.TypeID) cfenceWrapInfo {
		var kb strings.Builder
		kb.WriteString(origSym)
		kb.WriteByte('(')
		for i, t := range argTids {
			if i > 0 {
				kb.WriteByte(',')
			}
			fmt.Fprintf(&kb, "%d", t)
		}
		fmt.Fprintf(&kb, ")->%d", retTid)
		key := kb.String()
		if wi, ok := wrapInfoByKey[key]; ok {
			return wi
		}
		ensureCExtern("__llgo2_c_fence_call", []hir.TypeID{l.tidUnsafePtr, l.tidUnsafePtr}, nil, false)
		ensureCExtern("__llgo2_c_fence_check_site", []hir.TypeID{l.tidUnsafePtr, l.tidUnsafePtr}, []hir.TypeID{l.tidI32}, true)

		wrapSeq++
		pfx := out.PkgPath
		if pfx == "" {
			pfx = "pkg"
		}
		wrapSym := fmt.Sprintf("%s.%s.%d$cfence", pfx, origSym, wrapSeq)
		trampSym := fmt.Sprintf("%s.%s.%d$cfence_tramp", pfx, origSym, wrapSeq)
		siteSym := fmt.Sprintf("%s.%s.%d$cfence_site", pfx, origSym, wrapSeq)
		l.addGlobal(backend.GlobalDecl{
			Sym:     siteSym,
			Type:    l.tidU32,
			Linkage: backend.GlobalInternal,
			Align:   4,
		})

		retIsVoid := retTid == 0 || (l.typeDesc(retTid) != nil && l.typeDesc(retTid).Kind == hir.TypeVoid)
		fieldTids := make([]hir.TypeID, 0, len(argTids)+1)
		fieldTids = append(fieldTids, argTids...)
		if !retIsVoid {
			fieldTids = append(fieldTids, retTid)
		}
		var frameTid hir.TypeID
		if len(fieldTids) > 0 {
			frameTid = l.internStruct(fieldTids)
		}

		// Cold C-ABI trampoline called inside __llgo2_c_fence_call's setjmp region.
		tfn := mir.NewFunc(trampSym, out.Target)
		tfn.ParamTypes = []hir.TypeID{l.tidUnsafePtr}
		tfn.NoInline = true
		tMem := mir.ValueID(0)
		pFrame := tfn.Emit(0, mir.OpParam, l.tidUnsafePtr, 0, "", 0, 0)
		cArgs := make([]mir.ValueID, 0, len(argTids)+1)
		for k, at := range argTids {
			fp := tfn.Emit(0, mir.OpFieldAddr, frameTid, int64(k), "", 0, 0, pFrame)
			av := tfn.Emit(0, mir.OpLoad, at, 0, "", 0, 0, fp, tMem)
			cArgs = append(cArgs, av)
		}
		cArgs = append(cArgs, tMem)
		cRes := tfn.Emit(0, mir.OpForeignCall, retTid, 0, origSym, mir.FlagNonBlocking, 0, cArgs...)
		tMem = cRes
		if !retIsVoid {
			rp := tfn.Emit(0, mir.OpFieldAddr, frameTid, int64(len(argTids)), "", 0, 0, pFrame)
			tMem = tfn.Emit(0, mir.OpStore, 0, 0, "", 0, 0, rp, cRes, tMem)
		}
		tfn.SetReturn(0, mir.NoValue, tMem)
		addLocalDecl(backend.FuncDecl{
			Sym:           trampSym,
			GoName:        trampSym,
			ParamTypes:    []hir.TypeID{l.tidUnsafePtr},
			CallConv:      cabi.CallConvC,
			LinkNamespace: directive.LinkC,
			Internal:      true,
			NoInline:      true,
			OptForSize:    true,
		})
		addedFuncs = append(addedFuncs, tfn)

		// Cold Go wrapper called on first invocation, epoch bump (dlopen), or known-unsafe targets.
		// Probes target once via __llgo2_c_fence_check_site(&site, &origSym); safe targets
		// cache safe_token and run directly without setjmp on this and all subsequent calls.
		wfn := mir.NewFunc(wrapSym, out.Target)
		wfn.ParamTypes = append([]hir.TypeID(nil), argTids...)
		wfn.NoInline = true
		wMem := mir.ValueID(0)
		wParams := make([]mir.ValueID, len(argTids))
		for k, at := range argTids {
			wParams[k] = wfn.Emit(0, mir.OpParam, at, int64(k), "", 0, 0)
		}
		var framePtr mir.ValueID
		if frameTid != 0 {
			framePtr = wfn.Emit(0, mir.OpAlloc, frameTid, 0, ".cfence.args", mir.FlagNoZeroInit, 0, wMem)
			wMem = framePtr
		} else {
			framePtr = wfn.Emit(0, mir.OpConstNil, l.tidUnsafePtr, 0, "", 0, 0)
		}
		sitePtr := wfn.Emit(0, mir.OpGlobalAddr, l.tidUnsafePtr, 0, siteSym, 0, 0)
		targetPtr := wfn.Emit(0, mir.OpGlobalAddr, l.tidUnsafePtr, 0, origSym, 0, 0)
		need := wfn.Emit(0, mir.OpForeignCall, l.tidI32, 0, "__llgo2_c_fence_check_site", mir.FlagNonBlocking, 0, sitePtr, targetPtr, wMem)
		wMem = need
		zeroI32 := wfn.Emit(0, mir.OpConstInt, l.tidI32, 0, "", 0, 0)
		needFence := wfn.Emit(0, mir.OpCmpNeq, l.tidBool, 0, "", 0, 0, need, zeroI32)

		fenceBB := wfn.NewBlock("cfence.armed")
		directBB := wfn.NewBlock("cfence.direct")
		wfn.SetBranch(0, needFence, fenceBB, directBB)

		// Direct branch: target verified unwind-safe -> call directly with zero setjmp.
		dArgs := make([]mir.ValueID, 0, len(wParams)+1)
		dArgs = append(dArgs, wParams...)
		dArgs = append(dArgs, wMem)
		dRes := wfn.Emit(directBB, mir.OpForeignCall, retTid, 0, origSym, mir.FlagCWrapSafe, 0, dArgs...)
		if !retIsVoid {
			wfn.SetReturn(directBB, dRes, dRes)
		} else {
			wfn.SetReturn(directBB, mir.NoValue, dRes)
		}

		// Fenced branch: target lacks unwind info or transitively calls unsafe code -> setjmp fence.
		fMem := wMem
		if frameTid != 0 {
			for k := range argTids {
				fp := wfn.Emit(fenceBB, mir.OpFieldAddr, frameTid, int64(k), "", 0, 0, framePtr)
				fMem = wfn.Emit(fenceBB, mir.OpStore, 0, 0, "", 0, 0, fp, wParams[k], fMem)
			}
		}
		trampPtr := wfn.Emit(fenceBB, mir.OpGlobalAddr, l.tidUnsafePtr, 0, trampSym, 0, 0)
		fMem = wfn.Emit(fenceBB, mir.OpForeignCall, 0, 0, "__llgo2_c_fence_call", mir.FlagNonBlocking, 0, trampPtr, framePtr, fMem)
		var resTypes []hir.TypeID
		if !retIsVoid {
			resTypes = []hir.TypeID{retTid}
			rp := wfn.Emit(fenceBB, mir.OpFieldAddr, frameTid, int64(len(argTids)), "", 0, 0, framePtr)
			rv := wfn.Emit(fenceBB, mir.OpLoad, retTid, 0, "", 0, 0, rp, fMem)
			wfn.SetReturn(fenceBB, rv, fMem)
		} else {
			wfn.SetReturn(fenceBB, mir.NoValue, fMem)
		}
		addLocalDecl(backend.FuncDecl{
			Sym:         wrapSym,
			GoName:      wrapSym,
			ParamTypes:  append([]hir.TypeID(nil), argTids...),
			ResultTypes: resTypes,
			CallConv:    cabi.CallConvGo,
			Internal:    true,
			NoInline:    true,
			OptForSize:  true,
		})
		addedFuncs = append(addedFuncs, wfn)
		wi := cfenceWrapInfo{wrapSym: wrapSym, siteSym: siteSym}
		wrapInfoByKey[key] = wi
		return wi
	}

	anyFenceSplit := false
	for fi := 0; needRewriteFunc != nil && fi < origFuncCount; fi++ {
		if !needRewriteFunc[fi] {
			continue
		}
		orig := out.Funcs[fi]
		decl := l.findDecl(orig.Name)
		rw := newFuncRewriter(l, orig, decl, false)
		order := rw.rpoOrder()
		for _, bi := range order {
			ob := &orig.Blocks[bi]
			rw.origBlk = bi
			rw.curBlk = rw.blockEntry[bi]
			rw.curMem = rw.newV0

			for _, vid := range ob.Values {
				v := &orig.Values[vid]
				rw.curLine = v.Line
				origArgs := orig.ValueArgs(vid)
				if v.Op.RequiresMem() && len(origArgs) > 0 {
					rw.curMem = rw.memArg(origArgs[len(origArgs)-1])
				}

				switch v.Op {
				case mir.OpInitMem:
					id := rw.emit(mir.OpInitMem, v.Type, 0, "", mir.FlagIsMem)
					rw.newV0 = id
					rw.valMap[vid] = id
					rw.memMap[vid] = id

				case mir.OpPhi:
					isMem := (v.Flags & mir.FlagIsMem) != 0
					var flags mir.ValueFlags
					if isMem {
						flags = mir.FlagIsMem
					}
					id := rw.emit(mir.OpPhi, v.Type, v.AuxInt, v.AuxSym, flags)
					rw.valMap[vid] = id
					if isMem {
						rw.memMap[vid] = id
					}
					rw.pendingPhis = append(rw.pendingPhis, pendingPhi{
						oldVid: vid,
						newVid: id,
						oldBlk: bi,
						isMem:  isMem,
					})

				case mir.OpForeignCall:
					if !isUserForeignSym(v.AuxSym) {
						rw.copyOp(vid, v, origArgs)
						continue
					}
					nData := len(origArgs)
					if nData > 0 {
						nData--
					}
					dataVals := make([]mir.ValueID, nData)
					argTids := make([]hir.TypeID, nData)
					hasSub := false
					for k := 0; k < nData; k++ {
						origTid := hir.TypeID(0)
						if int(origArgs[k]) < len(orig.Values) {
							origTid = orig.Values[origArgs[k]].Type
						}
						// Preserve TypeSignature on funcval globals so backends unwrap *funcval -> raw code ptr.
						if td := l.typeDesc(origTid); td != nil && td.Kind == hir.TypeSignature {
							argTids[k] = origTid
						} else {
							argTids[k] = rw.valTypeOf(origArgs[k])
						}
						if fvSym, ok := argSubs[argSubKey{fi, vid, k}]; ok {
							dataVals[k] = rw.emitGlobalAddr(fvSym, argTids[k], 0)
							hasSub = true
						} else {
							dataVals[k] = rw.dataArg(origArgs[k])
						}
					}
					if !isFenceWrapForeign(v) {
						if !hasSub {
							rw.copyOp(vid, v, origArgs)
							continue
						}
						callArgs := append(dataVals, rw.curMem)
						res := rw.emit(mir.OpForeignCall, v.Type, v.AuxInt, v.AuxSym, v.Flags, callArgs...)
						rw.curMem = res
						rw.valMap[vid] = res
						rw.memMap[vid] = res
						continue
					}

					// Blocking non-CGo C call: per-call-site 1-branch fast path (zero setjmp / zero stack)
					// guarded by `site == __llgo2_c_fence_safe_token`; cold path probes once & routes
					// unsafe targets via __llgo2_c_fence_call while keeping safe .so/.a at 0 setjmp.
					anyFenceSplit = true
					l.ensureExternGlobal("__llgo2_c_fence_safe_token", l.tidU32)
					wi := getOrBuildCFenceWrap(v.AuxSym, argTids, v.Type)

					siteAddr := rw.emitGlobalAddr(wi.siteSym, l.tidUnsafePtr, 0)
					siteVal := rw.emitLoad(siteAddr, l.tidU32)
					tokAddr := rw.emitGlobalAddr("__llgo2_c_fence_safe_token", l.tidUnsafePtr, 0)
					tokVal := rw.emitLoad(tokAddr, l.tidU32)
					needCheck := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, siteVal, tokVal)

					entryBB := rw.curBlk
					entryMem := rw.curMem
					coldBB := rw.newSubBlock("cfence.cold")
					fastBB := rw.newSubBlock("cfence.fast")
					joinBB := rw.newSubBlock("cfence.join")
					rw.setBranch(entryBB, needCheck, coldBB, fastBB)

					// Fast path: original direct OpForeignCall with original flags.
					rw.curBlk = fastBB
					rw.curMem = entryMem
					fastArgs := make([]mir.ValueID, 0, len(dataVals)+1)
					fastArgs = append(fastArgs, dataVals...)
					fastArgs = append(fastArgs, entryMem)
					fastRes := rw.emit(mir.OpForeignCall, v.Type, v.AuxInt, v.AuxSym, v.Flags, fastArgs...)
					fastMem := fastRes
					rw.setJump(fastBB, joinBB)

					// Cold path: call noinline cold per-site probe/fence wrapper.
					rw.curBlk = coldBB
					rw.curMem = entryMem
					coldArgs := make([]mir.ValueID, 0, len(dataVals)+1)
					coldArgs = append(coldArgs, dataVals...)
					coldArgs = append(coldArgs, entryMem)
					coldRes := rw.emit(mir.OpCall, v.Type, 0, wi.wrapSym, 0, coldArgs...)
					coldMem := coldRes
					rw.setJump(coldBB, joinBB)

					// Join: merge memory and (if non-void) return value.
					rw.setCurBlock(joinBB)
					retIsVoid := v.Type == 0 || (l.typeDesc(v.Type) != nil && l.typeDesc(v.Type).Kind == hir.TypeVoid)
					joinMem := rw.emitPhiAt(joinBB, 0, true,
						phiIncoming{blk: fastBB, val: fastMem},
						phiIncoming{blk: coldBB, val: coldMem},
					)
					rw.curMem = joinMem
					if !retIsVoid {
						joinVal := rw.emitPhiAt(joinBB, v.Type, false,
							phiIncoming{blk: fastBB, val: fastRes},
							phiIncoming{blk: coldBB, val: coldRes},
						)
						rw.valMap[vid] = joinVal
					} else {
						rw.valMap[vid] = joinMem
					}
					rw.memMap[vid] = joinMem

				default:
					rw.copyOp(vid, v, origArgs)
				}
			}
		}
		out.Funcs[fi] = rw.finalize()
	}
	_ = anyFenceSplit

	out.Funcs = append(out.Funcs, addedFuncs...)

	// 4. If this package registers any non-CGo C->Go callback, run the one-time
	//    auto-probe constructor at startup (keeps pure-Go / callback-free binaries
	//    completely free of setjmp/longjmp symbols).
	if hasCCallback {
		ensureCExtern("__llgo2_c_fence_enable", nil, nil, true)
		ctorSym := "__llgo2_cfence_ctor"
		cfn := mir.NewFunc(ctorSym, out.Target)
		mem := mir.ValueID(0)
		mem = cfn.Emit(0, mir.OpForeignCall, 0, 0, "__llgo2_c_fence_enable", mir.FlagNonBlocking, 0, mem)
		cfn.SetReturn(0, mir.NoValue, mem)
		addLocalDecl(backend.FuncDecl{
			Sym:            ctorSym,
			GoName:         ctorSym,
			Synthetic:      true,
			Internal:       true,
			StartupSection: true,
			CtorPriority:   65534,
		})
		out.Funcs = append(out.Funcs, cfn)
	}
}
