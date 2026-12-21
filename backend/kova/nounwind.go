package kova

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// inferModuleNoUnwind computes a sound greatest fixed point of same-unit
// defined functions that cannot unwind (panic, trap, indirect/unknown call,
// non-FlagInBounds slice op, non-FlagNonNil nil check, or trapping div/rem)
// and propagates fp.NoUnwind onto e.protos before function emission.
//
// This eliminates DWARF OP_INVOKE / landingpad overhead whenever a defer-bearing
// function calls only proven-NoUnwind callees (e.g. open-coded defer cleanup).
func (e *moduleEmitter) inferModuleNoUnwind() {
	type cand struct {
		fn      *mir.Func
		decl    *backend.FuncDecl
		reach   []int
		sym     string
		initial bool
	}

	cands := make([]cand, 0, len(e.unit.Funcs))
	noUnwind := make(map[string]bool, len(e.unit.Funcs))
	seen := make(map[string]bool, len(e.unit.Funcs))

	for _, fn := range e.unit.Funcs {
		if fn == nil || seen[fn.Name] {
			continue
		}
		decl := e.declBySym[fn.Name]
		if e.availExtSyms[fn.Name] || (decl != nil && decl.AvailableExternally) {
			continue
		}
		seen[fn.Name] = true
		fp := e.protos[fn.Name]
		if fp == nil || len(fn.Blocks) == 0 {
			continue
		}
		// Never assume NoUnwind for variadic, returns_twice, or interposable non-ODR weak defs.
		if fp.Variadic || fp.ReturnsTwice {
			continue
		}
		if decl != nil && decl.Weak && !decl.LinkOnceODR {
			continue
		}

		// Collect blocks reachable from entry block 0 via normal CFG Succs ONLY
		// (never seeding decl.EHUnwindBlock). If EHUnwindBlock is directly
		// reachable via normal CFG edges, conservatively reject.
		reach, reachesUnwind := collectNormalReachableBlocks(fn, decl)
		if len(reach) == 0 || reachesUnwind {
			continue
		}
		cands = append(cands, cand{
			fn:      fn,
			decl:    decl,
			reach:   reach,
			sym:     fn.Name,
			initial: true,
		})
		noUnwind[fn.Name] = true
	}

	if len(cands) == 0 {
		return
	}

	// Greatest fixed point: iteratively drop any function whose reachable body
	// may unwind directly or call a non-NoUnwind function.
	for round := 0; round <= len(cands)+1; round++ {
		changed := false
		for i := range cands {
			c := &cands[i]
			if !noUnwind[c.sym] {
				continue
			}
			if !e.isFuncLocallyNoUnwind(c.fn, c.reach, noUnwind) {
				noUnwind[c.sym] = false
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	for sym, ok := range noUnwind {
		if ok {
			if fp := e.protos[sym]; fp != nil {
				fp.NoUnwind = true
			}
		}
	}
}

func evalStaticMIRBranchCond(fn *mir.Func, cond mir.ValueID) (bool, bool) {
	if cond == mir.NoValue || int(cond) >= len(fn.Values) {
		return false, false
	}
	v := &fn.Values[cond]
	switch v.Op {
	case mir.OpConstBool, mir.OpConstInt:
		return v.AuxInt != 0, true
	case mir.OpNot:
		args := fn.ValueArgs(cond)
		if len(args) >= 1 {
			if b, ok := evalStaticMIRBranchCond(fn, args[0]); ok {
				return !b, true
			}
		}
	case mir.OpCmpEq, mir.OpCmpNeq:
		args := fn.ValueArgs(cond)
		if len(args) >= 2 && int(args[0]) < len(fn.Values) && int(args[1]) < len(fn.Values) {
			a0, a1 := &fn.Values[args[0]], &fn.Values[args[1]]
			if a0.Op == mir.OpConstInt && a1.Op == mir.OpConstInt {
				if v.Op == mir.OpCmpEq {
					return a0.AuxInt == a1.AuxInt, true
				}
				return a0.AuxInt != a1.AuxInt, true
			}
			if a0.Op == mir.OpConstBool && a1.Op == mir.OpConstBool {
				if v.Op == mir.OpCmpEq {
					return (a0.AuxInt != 0) == (a1.AuxInt != 0), true
				}
				return (a0.AuxInt != 0) != (a1.AuxInt != 0), true
			}
		}
	}
	return false, false
}

func mirBlockActiveSuccs(fn *mir.Func, bi int) []mir.BlockID {
	b := &fn.Blocks[bi]
	if b.Term == mir.TermBranch && len(b.Succs) >= 2 {
		if taken, ok := evalStaticMIRBranchCond(fn, b.Cond); ok {
			if taken {
				return b.Succs[0:1]
			}
			return b.Succs[1:2]
		}
	}
	return b.Succs
}

func collectNormalReachableBlocks(fn *mir.Func, decl *backend.FuncDecl) ([]int, bool) {
	n := len(fn.Blocks)
	if n == 0 {
		return nil, false
	}
	unwBlk := -1
	if decl != nil && decl.EHUnwindBlock != 0 && int(decl.EHUnwindBlock) < n {
		unwBlk = int(decl.EHUnwindBlock)
	}
	vis := make([]bool, n)
	vis[0] = true
	wl := []int{0}
	order := make([]int, 0, n)
	reachesUnwind := false
	for len(wl) > 0 {
		cur := wl[len(wl)-1]
		wl = wl[:len(wl)-1]
		order = append(order, cur)
		if cur == unwBlk {
			reachesUnwind = true
		}
		for _, s := range mirBlockActiveSuccs(fn, cur) {
			si := int(s)
			if si >= 0 && si < n && !vis[si] {
				vis[si] = true
				wl = append(wl, si)
			}
		}
	}
	return order, reachesUnwind
}

func (e *moduleEmitter) isFuncLocallyNoUnwind(fn *mir.Func, reach []int, noUnwind map[string]bool) bool {
	for _, bi := range reach {
		b := &fn.Blocks[bi]
		switch b.Term {
		case mir.TermJump, mir.TermBranch, mir.TermReturn, mir.TermSwitch:
		default:
			return false
		}
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			switch v.Op {
			case mir.OpInvalid, mir.OpInitMem, mir.OpParam, mir.OpPhi,
				mir.OpConstInt, mir.OpConstFloat, mir.OpConstBool,
				mir.OpConstString, mir.OpConstNil, mir.OpConstComplex,
				mir.OpAdd, mir.OpSub, mir.OpMul,
				mir.OpBitAnd, mir.OpBitOr, mir.OpBitXor, mir.OpShl, mir.OpShr,
				mir.OpNeg, mir.OpNot, mir.OpConvert,
				mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq,
				mir.OpGlobalAddr, mir.OpFieldAddr, mir.OpFieldExtract, mir.OpPtrIndex,
				mir.OpPackTuple, mir.OpExtractTuple, mir.OpSelect,
				mir.OpLoad, mir.OpStore, mir.OpWriteBarrier,
				mir.OpStringLen, mir.OpSliceCap, mir.OpUnsafeAdd, mir.OpUnsafeData,
				mir.OpComplexMake, mir.OpComplexReal, mir.OpComplexImag,
				mir.OpMakeClosure, mir.OpPreemptCheck:
				continue

			case mir.OpAlloc:
				if v.AuxSym == ".panic.frame" {
					return false
				}
				continue

			case mir.OpDiv, mir.OpRem:
				if !e.isDivRemSafeNoUnwind(fn, vid, v) {
					return false
				}
				continue

			case mir.OpNilCheck:
				if (v.Flags & mir.FlagNonNil) == 0 {
					return false
				}
				continue

			case mir.OpSliceIndex, mir.OpSliceElemAddr:
				if (v.Flags & mir.FlagInBounds) == 0 {
					return false
				}
				continue

			case mir.OpIntrinsic:
				if !isIntrinsicNoUnwind(v) {
					return false
				}
				continue

			case mir.OpCall, mir.OpForeignCall:
				if !e.isCallNoUnwind(v, noUnwind) {
					return false
				}
				continue

			default:
				// OpPanic, OpRecover, OpCallIndirect, OpCallClosure, OpIfaceInvoke,
				// OpGoSpawn, OpDeferPush, OpDeferRun, OpTypeAssert, OpMakeInterface,
				// container/chan ops, etc. are conservatively treated as potentially unwinding.
				return false
			}
		}
	}
	return true
}

func (e *moduleEmitter) isDivRemSafeNoUnwind(fn *mir.Func, vid mir.ValueID, v *mir.Value) bool {
	if int(v.Type) > 0 && int(v.Type) < len(e.unit.Types) {
		k := e.unit.Types[v.Type].Kind
		if k == hir.TypeFloat32 || k == hir.TypeFloat64 {
			return true
		}
		args := fn.ValueArgs(vid)
		if len(args) < 2 || int(args[1]) >= len(fn.Values) {
			return false
		}
		rhs := &fn.Values[args[1]]
		if rhs.Op != mir.OpConstInt || rhs.AuxInt == 0 {
			return false
		}
		switch k {
		case hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64:
			if rhs.AuxInt == -1 {
				return false
			}
		}
		return true
	}
	return false
}

func isIntrinsicNoUnwind(v *mir.Value) bool {
	if v.AuxInt == -1 {
		sym := v.AuxSym
		switch sym {
		case "llgo2.memcpy", "llgo2.memmove", "llgo2.memzero",
			"llgo2.wb_ptr", "llgo2.wb_memmove", "llgo2.wb_memzero",
			"llgo2.assume", "llgo2.store_zero64", "llgo2.store_zero128",
			"llgo2.atomic_load_ptr_acq", "llgo2.memcmp", "llgo2.wymix",
			"llgo2.frameaddress", "llgo2.tls_ptr", "llgo2.bitcast":
			return true
		}
		if strings.HasPrefix(sym, "llgo2.atomic.") {
			return true
		}
		if strings.HasPrefix(sym, "llvm.") {
			base := sym
			if idx := strings.LastIndexByte(sym, '.'); idx > 4 {
				sfx := sym[idx+1:]
				if sfx == "f32" || sfx == "f64" || sfx == "i8" || sfx == "i16" || sfx == "i32" || sfx == "i64" {
					base = sym[:idx]
				}
			}
			switch base {
			case "llvm.sqrt", "llvm.fabs", "llvm.floor", "llvm.ceil", "llvm.trunc", "llvm.rint",
				"llvm.copysign", "llvm.minnum", "llvm.minimum", "llvm.maxnum", "llvm.maximum", "llvm.fma",
				"llvm.ctlz", "llvm.cttz", "llvm.ctpop", "llvm.bswap", "llvm.bitreverse":
				return true
			}
			if sym == "llvm.memset" || strings.HasPrefix(sym, "llvm.memset.") ||
				sym == "llvm.memmove" || strings.HasPrefix(sym, "llvm.memmove.") ||
				sym == "llvm.memcpy" || strings.HasPrefix(sym, "llvm.memcpy.") {
				return true
			}
		}
		return false
	}
	switch directive.BuiltinOp(v.AuxInt) {
	case directive.BuiltinFuncAddr, directive.BuiltinFuncPCABI0, directive.BuiltinInternalKeepAlive:
		return true
	}
	return false
}

func (e *moduleEmitter) isCallNoUnwind(v *mir.Value, noUnwind map[string]bool) bool {
	sym := v.AuxSym
	if sym == "" {
		return false
	}
	// Never treat EH rethrow or returns_twice calls as noUnwind.
	switch sym {
	case "__llgo2_eh_end_catch", "__llgo2_eh_enter_lpad", "__llgo2_eh_coro_handle_exit",
		"setjmp", "_setjmp", "__llgo2_setjmp":
		return false
	}
	// Inlined no-throw direct intercepts in emitDirectCall.
	switch sym {
	case "__llgo2_tsan_acquire", "__llgo2_tsan_release", "__llgo2_memclr", "__llgo2_tls_ptr",
		"__llgo2_coro_nosuspend_enter", "__llgo2_coro_nosuspend_exit",
		"math.Float32bits", "math.Float32frombits", "math.Float64bits", "math.Float64frombits":
		return true
	}
	if v.Op == mir.OpForeignCall {
		switch sym {
		case "__llgo2_coro_get_susp", "__llgo2_coro_set_susp",
			"__llgo2_dstack_push", "__llgo2_dstack_pop",
			"__llgo2_dstack_get_top", "__llgo2_dstack_eh_anchor":
			return true
		case "__llgo2_coro_select_resume":
			return false
		}
		if (v.Flags&mir.FlagCWrapSafe) != 0 && (e.tp.isWasm || e.tp.isEmbedded || e.tp.ptrSize != 8) {
			return false
		}
	}
	if spec, ok := runtimeSigTable[sym]; ok {
		return spec.noUnwind && !spec.returnsTwice
	}
	if e.definedSyms[sym] {
		return noUnwind[sym]
	}
	if d := e.declByGoName[sym]; d != nil && e.definedSyms[d.Sym] {
		return noUnwind[d.Sym]
	}
	if d := e.declBySym[sym]; d != nil && d.NoUnwind && !d.VariadicC {
		return true
	}
	if d := e.declByGoName[sym]; d != nil && d.NoUnwind && !d.VariadicC {
		return true
	}
	return false
}

// hasAnyThrowingSiteInNormalCFG reports whether any block reachable from block 0
// via normal CFG edges can emit an OP_INVOKE / OP_INVOKE_INDIRECT (or jumps
// directly into ehUnwindBlk). When false, the function's DWARF EH landingpad
// and ehUnwindBlk are completely unreachable and can be dropped cleanly.
func (fe *funcEmitter) hasAnyThrowingSiteInNormalCFG() bool {
	reach, reachesUnwind := collectNormalReachableBlocks(fe.fn, fe.decl)
	if reachesUnwind {
		return true
	}
	for _, bi := range reach {
		if fe.prologueBlocks[bi] {
			continue
		}
		b := &fe.fn.Blocks[bi]
		for _, vid := range b.Values {
			v := &fe.fn.Values[vid]
			switch v.Op {
			case mir.OpCall, mir.OpForeignCall:
				sym := v.AuxSym
				if sym == "" {
					return true
				}
				switch sym {
				case "__llgo2_tsan_acquire", "__llgo2_tsan_release", "__llgo2_memclr", "__llgo2_tls_ptr",
					"__llgo2_coro_nosuspend_enter", "__llgo2_coro_nosuspend_exit",
					"math.Float32bits", "math.Float32frombits", "math.Float64bits", "math.Float64frombits":
					continue
				}
				if v.Op == mir.OpForeignCall {
					switch sym {
					case "__llgo2_coro_get_susp", "__llgo2_coro_set_susp",
						"__llgo2_dstack_push", "__llgo2_dstack_pop",
						"__llgo2_dstack_get_top", "__llgo2_dstack_eh_anchor":
						continue
					case "__llgo2_coro_select_resume":
						return true
					}
				}
				if backend.IsNoThrowRuntimeSym(sym) {
					continue
				}
				fp := fe.e.getOrDeclareProto(sym)
				if fp == nil || (!fp.NoUnwind && !fp.Variadic && !fp.ReturnsTwice && !backend.IsNoThrowRuntimeSym(fp.Sym)) {
					return true
				}
			case mir.OpCallClosure, mir.OpCallIndirect, mir.OpGoSpawn,
				mir.OpPanic, mir.OpIfaceInvoke, mir.OpTypeAssert:
				return true
			case mir.OpNilCheck:
				if (v.Flags & mir.FlagNonNil) == 0 {
					return true
				}
			case mir.OpSliceIndex, mir.OpSliceElemAddr:
				if (v.Flags & mir.FlagInBounds) == 0 {
					return true
				}
			}
		}
	}
	return false
}

// markDeadEHPrologueOps marks write-only DWARF EH metadata allocas
// (.eh.catch, .gc.top.eh, .gc.tls.eh), their stores, and any TLS reads /
// llgo2.tls_ptr lookups whose ONLY uses in reachable blocks fed those dead
// EH prologue stores. Only called when fe.wasDwarfEH && !fe.hasDwarfEH.
func (fe *funcEmitter) markDeadEHPrologueOps() {
	fn := fe.fn
	nVals := len(fn.Values)
	if nVals == 0 {
		return
	}

	// 1. Track all values derived by pure pointer arithmetic from EH metadata allocas.
	rootEHAlloc := make([]mir.ValueID, nVals)
	for i := range rootEHAlloc {
		rootEHAlloc[i] = mir.NoValue
	}
	ehAllocSyms := make([]mir.ValueID, 0, 3)
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpAlloc && (v.AuxSym == ".eh.catch" || v.AuxSym == ".gc.top.eh" || v.AuxSym == ".gc.tls.eh") {
			rootEHAlloc[i] = mir.ValueID(i)
			ehAllocSyms = append(ehAllocSyms, mir.ValueID(i))
		}
	}
	if len(ehAllocSyms) == 0 {
		return
	}
	for changed := true; changed; {
		changed = false
		for _, bi := range fe.rpoOrder {
			for _, vid := range fn.Blocks[bi].Values {
				if rootEHAlloc[vid] != mir.NoValue {
					continue
				}
				v := &fn.Values[vid]
				if v.Op == mir.OpFieldAddr || v.Op == mir.OpPtrIndex || v.Op == mir.OpConvert {
					args := fn.ValueArgs(vid)
					if len(args) >= 1 && int(args[0]) < nVals && rootEHAlloc[args[0]] != mir.NoValue {
						rootEHAlloc[vid] = rootEHAlloc[args[0]]
						changed = true
					}
				}
			}
		}
	}

	// 2. Check if any EH metadata alloca is read or escapes in reachable blocks.
	ehEscaped := make(map[mir.ValueID]bool, len(ehAllocSyms))
	for _, bi := range fe.rpoOrder {
		b := &fn.Blocks[bi]
		if b.Cond != mir.NoValue && int(b.Cond) < nVals && rootEHAlloc[b.Cond] != mir.NoValue {
			ehEscaped[rootEHAlloc[b.Cond]] = true
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals && rootEHAlloc[b.RetVal] != mir.NoValue {
			ehEscaped[rootEHAlloc[b.RetVal]] = true
		}
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			args := fn.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				a := args[k]
				if int(a) >= nVals {
					continue
				}
				ra := rootEHAlloc[a]
				if ra == mir.NoValue {
					continue
				}
				// Allowed non-escaping uses: pure pointer derivation or destination (arg 0) of OpStore.
				if k == 0 && (v.Op == mir.OpFieldAddr || v.Op == mir.OpPtrIndex || v.Op == mir.OpConvert || v.Op == mir.OpStore) {
					continue
				}
				ehEscaped[ra] = true
			}
		}
	}

	dead := make([]bool, nVals)
	anyDead := false
	for _, aVid := range ehAllocSyms {
		if !ehEscaped[aVid] {
			dead[aVid] = true
			anyDead = true
		}
	}
	if !anyDead {
		return
	}

	// Mark derived pointer ops and stores into dead EH allocas as dead.
	for _, bi := range fe.rpoOrder {
		for _, vid := range fn.Blocks[bi].Values {
			v := &fn.Values[vid]
			if ra := rootEHAlloc[vid]; ra != mir.NoValue && dead[ra] {
				dead[vid] = true
				continue
			}
			if v.Op == mir.OpStore {
				args := fn.ValueArgs(vid)
				if len(args) >= 1 && int(args[0]) < nVals {
					if ra := rootEHAlloc[args[0]]; ra != mir.NoValue && dead[ra] {
						dead[vid] = true
					}
				}
			}
		}
	}

	// 3. Identify pointers provably derived from llgo2.tls_ptr / __llgo2_tls_ptr
	//    (guaranteed non-null, so dead non-volatile loads from them cannot trap).
	tlsDerived := make([]bool, nVals)
	for _, bi := range fe.rpoOrder {
		for _, vid := range fn.Blocks[bi].Values {
			v := &fn.Values[vid]
			if (v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.tls_ptr") ||
				((v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && v.AuxSym == "__llgo2_tls_ptr") {
				tlsDerived[vid] = true
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, bi := range fe.rpoOrder {
			for _, vid := range fn.Blocks[bi].Values {
				if tlsDerived[vid] {
					continue
				}
				v := &fn.Values[vid]
				if v.Op == mir.OpFieldAddr || v.Op == mir.OpPtrIndex || v.Op == mir.OpConvert {
					args := fn.ValueArgs(vid)
					if len(args) >= 1 && int(args[0]) < nVals && tlsDerived[args[0]] {
						tlsDerived[vid] = true
						changed = true
					}
				}
			}
		}
	}

	// 4. Iteratively mark dead any TLS load, TLS pointer arithmetic, or tls_ptr lookup
	//    with zero remaining non-dead data uses in reachable blocks.
	for changed := true; changed; {
		changed = false
		used := make([]bool, nVals)
		for _, bi := range fe.rpoOrder {
			b := &fn.Blocks[bi]
			if b.Cond != mir.NoValue && int(b.Cond) < nVals {
				used[b.Cond] = true
			}
			if b.RetVal != mir.NoValue && int(b.RetVal) < nVals {
				used[b.RetVal] = true
			}
			for _, vid := range b.Values {
				if dead[vid] {
					continue
				}
				v := &fn.Values[vid]
				if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
					continue
				}
				args := fn.ValueArgs(vid)
				nData := len(args)
				if v.Op.RequiresMem() && nData > 0 {
					nData--
				}
				for k := 0; k < nData; k++ {
					if a := args[k]; int(a) < nVals {
						used[a] = true
					}
				}
			}
		}
		for _, bi := range fe.rpoOrder {
			for _, vid := range fn.Blocks[bi].Values {
				if dead[vid] || used[vid] {
					continue
				}
				v := &fn.Values[vid]
				switch v.Op {
				case mir.OpLoad:
					if (v.Flags & mir.FlagVolatile) == 0 {
						args := fn.ValueArgs(vid)
						if len(args) >= 1 && int(args[0]) < nVals && tlsDerived[args[0]] {
							dead[vid] = true
							changed = true
						}
					}
				case mir.OpFieldAddr, mir.OpPtrIndex, mir.OpConvert:
					if tlsDerived[vid] {
						dead[vid] = true
						changed = true
					}
				case mir.OpIntrinsic:
					if v.AuxSym == "llgo2.tls_ptr" {
						dead[vid] = true
						changed = true
					}
				case mir.OpCall, mir.OpForeignCall:
					if v.AuxSym == "__llgo2_tls_ptr" {
						dead[vid] = true
						changed = true
					}
				}
			}
		}
	}

	fe.deadVal = dead
}
