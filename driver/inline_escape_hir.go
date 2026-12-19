package driver

import (
	"strings"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
)

type hirEscResult struct {
	noEsc     uint64
	nonHeap   uint64
	retSlots  [4]uint64
	ptrNoEsc  uint64
	noSelfPtr uint64
	readOnly  uint64
	envField  uint64
	envVal    uint64
}

// computeHIRNoEscapeMask computes rich Go/LLGo-style per-parameter escape & read-only
// summaries over one HIR function body.
func computeHIRNoEscapeMask(
	pkg *hir.Package,
	fs *hir.FuncSummary,
	body *hir.FuncBody,
	knownMasks map[string]uint64,
	knownNonHeapMasks map[string]uint64,
	knownRetSlots map[string][4]uint64,
	knownPtrNoEsc map[string]uint64,
	knownNoSelfPtr map[string]uint64,
	knownReadOnly map[string]uint64,
	knownEnvFields map[string]uint64,
	knownEnvValFields map[string]uint64,
) hirEscResult {
	nParams := len(fs.ParamTypes)
	if nParams == 0 || nParams > 64 {
		return hirEscResult{}
	}
	nLocals := len(body.Locals)
	localParamMask := make([]uint64, nLocals)
	localRetSlotMask := make([][4]uint64, nLocals) // per-slot masks for tuple locals
	localIndirectMask := make([]uint64, nLocals)   // params held 1+ pointer indirection deep (&local / &composite)
	localDerefMask := make([]uint64, nLocals)      // params whose dereferenced content (*p / p.f / s[i]) is held by local
	localAddrEscaped := make([]bool, nLocals)
	localIsEnvPtr := make([]bool, nLocals)
	var localEnvFieldMask []uint64
	var localEnvValMask []uint64

	isEnvFunc := len(fs.ParamNames) > 0 && pkg.Str(fs.ParamNames[0]) == ".env"
	if isEnvFunc {
		localEnvFieldMask = make([]uint64, nLocals)
		localEnvValMask = make([]uint64, nLocals)
	}
	paramIdx := 0
	for li, lv := range body.Locals {
		if lv.IsParam && paramIdx < nParams {
			localParamMask[li] = uint64(1) << uint(paramIdx)
			if isEnvFunc && paramIdx == 0 {
				localIsEnvPtr[li] = true
			}
			paramIdx++
		}
	}
	if paramIdx != nParams {
		return hirEscResult{}
	}

	isPtrType := func(tid hir.TypeID) bool {
		return int(tid) < len(pkg.Types) && pkg.Types[tid].Kind == hir.TypePointer
	}
	exprHasPointers := func(tid hir.TypeID) bool {
		return tid == 0 || int(tid) >= len(pkg.Types) || pkg.Types[tid].HasPointers || pkg.Types[tid].Kind == hir.TypeUintptr
	}
	isBasicScalarType := func(tid hir.TypeID) bool {
		if tid == 0 || int(tid) >= len(pkg.Types) {
			return false
		}
		switch pkg.Types[tid].Kind {
		case hir.TypeBool, hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
			hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64,
			hir.TypeFloat32, hir.TypeFloat64, hir.TypeComplex64, hir.TypeComplex128:
			return true
		}
		return false
	}
	sliceElemHasPointers := func(tid hir.TypeID) bool {
		if int(tid) >= len(pkg.Types) || tid == 0 {
			return true
		}
		td := pkg.Types[tid]
		if td.Kind == hir.TypeSlice && int(td.Elem) < len(pkg.Types) && td.Elem != 0 {
			return pkg.Types[td.Elem].HasPointers
		}
		return true
	}
	lookupCalleeInfo := func(e *hir.Expr) (noEsc, nonHeap, ptrNoEsc, noSelfPtr, readOnly uint64, retSlots [4]uint64) {
		var csym string
		switch e.Kind {
		case hir.ExprCall, hir.ExprForeignCall:
			if e.Kind == hir.ExprForeignCall && e.ExtSym != 0 {
				extSym := pkg.Str(e.ExtSym)
				// Direct cgo C calls (`_llgo2__cgo_<hash>_Cfunc_*` / `_C2func_*`): per Go's
				// cgo pointer-passing rules, C code may not retain Go pointers past return.
				// When the return type carries no pointers, all arguments are non-escaping.
				if strings.HasPrefix(extSym, "_llgo2__cgo_") &&
					(strings.Contains(extSym, "_Cfunc_") || strings.Contains(extSym, "_C2func_")) {
					retHasPtr := e.Type != 0 && int(e.Type) < len(pkg.Types) &&
						pkg.Types[e.Type].Kind != hir.TypeVoid && exprHasPointers(e.Type)
					if !retHasPtr {
						return ^uint64(0), ^uint64(0), ^uint64(0), 0, 0, [4]uint64{}
					}
				}
				csym = extSym
				break
			}
			if int(e.FuncRef) < len(pkg.Funcs) {
				cfs := &pkg.Funcs[e.FuncRef]
				if (cfs.Flags & hir.FlagNoEscape) != 0 {
					return ^uint64(0), ^uint64(0), ^uint64(0), 0, 0, [4]uint64{}
				}
				csym = pkg.Str(cfs.Sym)
				// Per Go's cgo pointer-passing rules, C code may not retain Go pointers
				// after a C function call returns. When a direct cgo `_Cfunc_*` call returns
				// no pointer (void or scalar), its pointer arguments cannot escape past the call.
				if cfs.LinkNamespace == directive.LinkC && (cfs.Flags&hir.FlagHasBody) == 0 &&
					(strings.Contains(csym, "._Cfunc_") || (strings.HasPrefix(csym, "_llgo2__cgo_") && strings.Contains(csym, "_Cfunc_"))) {
					retHasPtr := false
					for _, rt := range cfs.ResultTypes {
						if rt != 0 && int(rt) < len(pkg.Types) && pkg.Types[rt].Kind != hir.TypeVoid && exprHasPointers(rt) {
							retHasPtr = true
							break
						}
					}
					if !retHasPtr {
						return ^uint64(0), ^uint64(0), ^uint64(0), 0, 0, [4]uint64{}
					}
				}
			}
		case hir.ExprExtCall:
			csym = pkg.Str(e.ExtSym)
		}
		if csym == "" {
			return 0, 0, 0, 0, 0, [4]uint64{}
		}
		if knownMasks != nil {
			noEsc = knownMasks[csym]
		}
		if knownNonHeapMasks != nil {
			nonHeap = knownNonHeapMasks[csym]
		}
		nonHeap |= noEsc
		if knownPtrNoEsc != nil {
			ptrNoEsc = knownPtrNoEsc[csym]
		}
		ptrNoEsc |= noEsc
		if knownNoSelfPtr != nil {
			noSelfPtr = knownNoSelfPtr[csym]
		}
		if knownReadOnly != nil {
			readOnly = knownReadOnly[csym]
		}
		if knownRetSlots != nil {
			retSlots = knownRetSlots[csym]
		}
		return noEsc, nonHeap, ptrNoEsc, noSelfPtr, readOnly, retSlots
	}

	escaped := uint64(0)        // params escaping to heap/global/channel/defer/unknown call
	escapedPtr := uint64(0)     // params whose OWN pointer escapes to heap (derefs == 0; not cleared by *param escaping)
	selfPtrEscaped := uint64(0) // params flowing into abi.NoEscape or callees that may install self-pointers
	escapedRet := uint64(0)     // params flowing directly into StmtReturn
	var retSlots [4]uint64      // params flowing directly into StmtReturn tuple slot r (0..3)
	written := uint64(0)        // params mutated through *p / p[i] / &p[i] / non-RO callee
	envSelfEscaped := false
	envFieldsEscaped := uint64(0)    // env.field_k itself escaped (address of captured var)
	envFieldsValEscaped := uint64(0) // env.field_k OR *env.field_k escaped (value of captured var)
	var exprMasks func(e *hir.Expr) (uint64, uint64, bool, uint64, uint64)
	var exprDerefMask func(e *hir.Expr) uint64
	var exprSlotMasks func(e *hir.Expr) ([4]uint64, bool)
	var exprAddrMasks func(e *hir.Expr) (uint64, uint64, bool, uint64, uint64)
	var markExprEscaped func(e *hir.Expr)
	var markAddrEscaped func(e *hir.Expr)
	var markWrittenTarget func(e *hir.Expr)
	var scanExpr func(e *hir.Expr)

	markWrittenTarget = func(e *hir.Expr) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		switch e.Kind {
		case hir.ExprDeref:
			if len(e.Args) > 0 {
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				written |= pm | ind
			}
			return
		case hir.ExprIndex:
			if len(e.Args) > 0 {
				if int(e.Args[0].Type) < len(pkg.Types) && pkg.Types[e.Args[0].Type].Kind == hir.TypeSlice {
					pm, ind, _, _, _ := exprMasks(&e.Args[0])
					written |= pm | ind
					return
				}
				markWrittenTarget(&e.Args[0])
			}
			return
		case hir.ExprField:
			if len(e.Args) > 0 {
				if isPtrType(e.Args[0].Type) {
					pm, ind, _, _, _ := exprMasks(&e.Args[0])
					written |= pm | ind
					return
				}
				markWrittenTarget(&e.Args[0])
			}
			return
		}
	}

	// exprAddrMasks computes (directPM, indirectPM, isEnv, efm, evm) aliased by taking &e.
	// Interior pointers (&p.f, &s[i], &*p) remain direct aliases into the param;
	// taking the address of a local/composite holding a param puts it in indirectPM so
	// returning it conservatively marks escapedHeap rather than retAlias!
	exprAddrMasks = func(e *hir.Expr) (uint64, uint64, bool, uint64, uint64) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return 0, 0, false, 0, 0
		}
		switch e.Kind {
		case hir.ExprLocal:
			li := int(e.LocalIdx)
			if li >= 0 && li < nLocals {
				var efm, evm uint64
				if isEnvFunc {
					efm = localEnvFieldMask[li]
					evm = localEnvValMask[li]
				}
				return 0, localParamMask[li] | localIndirectMask[li], localIsEnvPtr[li], efm, evm
			}
			return 0, 0, false, 0, 0
		case hir.ExprDeref:
			if len(e.Args) > 0 {
				return exprMasks(&e.Args[0])
			}
			return 0, 0, false, 0, 0
		case hir.ExprField:
			if len(e.Args) > 0 && isPtrType(e.Args[0].Type) {
				return exprMasks(&e.Args[0])
			}
		case hir.ExprIndex:
			if len(e.Args) > 0 && int(e.Args[0].Type) < len(pkg.Types) &&
				pkg.Types[e.Args[0].Type].Kind == hir.TypeSlice {
				return exprMasks(&e.Args[0])
			}
		case hir.ExprComposite:
			// Taking &T{e0, e1, ...} evaluates each element by value (not by address),
			// placing aliased params in indirectPM since they are stored behind `&T{...}`.
			var ind, efm, evm uint64
			var ie bool
			for i := range e.Args {
				p, qi, env, ef, ev := exprMasks(&e.Args[i])
				ind |= p | qi
				ie = ie || env
				efm |= ef
				evm |= ev
			}
			return 0, ind, ie, efm, evm
		}
		var ind, efm, evm uint64
		var ie bool
		for i := range e.Args {
			p, qi, env, ef, ev := exprAddrMasks(&e.Args[i])
			ind |= p | qi
			ie = ie || env
			efm |= ef
			evm |= ev
		}
		return 0, ind, ie, efm, evm
	}

	// exprMasks computes (directPM, indirectPM, isEnv, efm, evm) held by evaluating e.
	exprMasks = func(e *hir.Expr) (uint64, uint64, bool, uint64, uint64) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return 0, 0, false, 0, 0
		}
		switch e.Kind {
		case hir.ExprLocal:
			li := int(e.LocalIdx)
			if li >= 0 && li < nLocals {
				var efm, evm uint64
				if isEnvFunc {
					efm = localEnvFieldMask[li]
					evm = localEnvValMask[li]
				}
				return localParamMask[li], localIndirectMask[li], localIsEnvPtr[li], efm, evm
			}
			return 0, 0, false, 0, 0
		case hir.ExprAddr:
			if len(e.Args) > 0 {
				return exprAddrMasks(&e.Args[0])
			}
			return 0, 0, false, 0, 0
		case hir.ExprField:
			if len(e.Args) > 0 && isPtrType(e.Args[0].Type) {
				if isEnvFunc {
					_, _, ie, _, _ := exprMasks(&e.Args[0])
					if ie {
						if e.FieldIdx >= 1 && e.FieldIdx < 64 {
							bit := uint64(1) << uint(e.FieldIdx)
							return 1, 0, false, bit, bit
						}
						return 1, 0, false, ^uint64(0), ^uint64(0)
					}
				}
				return 0, 0, false, 0, 0
			}
			if len(e.Args) > 0 {
				return exprMasks(&e.Args[0])
			}
			return 0, 0, false, 0, 0
		case hir.ExprSlice:
			if len(e.Args) > 0 {
				if int(e.Args[0].Type) < len(pkg.Types) {
					ak := pkg.Types[e.Args[0].Type].Kind
					if ak == hir.TypeArray || ak == hir.TypePointer {
						return exprAddrMasks(&e.Args[0])
					}
				}
				return exprMasks(&e.Args[0])
			}
			return 0, 0, false, 0, 0
		case hir.ExprAppendSpread, hir.ExprAppend:
			// append(dst, src...) / append(dst, elems...): dst may be returned directly;
			// copied scalar elements (e.g. []byte) never retain src's backing array or pointers.
			if len(e.Args) > 0 {
				pm, ind, ie, efm, evm := exprMasks(&e.Args[0])
				if sliceElemHasPointers(e.Type) {
					for i := 1; i < len(e.Args); i++ {
						p, qi, env, ef, ev := exprMasks(&e.Args[i])
						pm |= p
						ind |= qi
						ie = ie || env
						efm |= ef
						evm |= ev
					}
				}
				return pm, ind, ie, efm, evm
			}
			return 0, 0, false, 0, 0
		case hir.ExprConvert:
			if len(e.Args) == 1 && int(e.Type) < len(pkg.Types) && int(e.Args[0].Type) < len(pkg.Types) {
				dstK := pkg.Types[e.Type].Kind
				srcK := pkg.Types[e.Args[0].Type].Kind
				if (dstK == hir.TypeString && srcK == hir.TypeSlice) || (dstK == hir.TypeSlice && srcK == hir.TypeString) {
					return 0, 0, false, 0, 0
				}
				return exprMasks(&e.Args[0])
			}
			return 0, 0, false, 0, 0
		case hir.ExprDeref:
			if isEnvFunc && len(e.Args) == 1 && e.Args[0].Kind == hir.ExprField && len(e.Args[0].Args) > 0 && isPtrType(e.Args[0].Args[0].Type) {
				_, _, ie, _, _ := exprMasks(&e.Args[0].Args[0])
				if ie {
					if e.Args[0].FieldIdx >= 1 && e.Args[0].FieldIdx < 64 {
						return 0, 0, false, 0, uint64(1) << uint(e.Args[0].FieldIdx)
					}
					return 0, 0, false, 0, ^uint64(0)
				}
			}
			return 0, 0, false, 0, 0
		case hir.ExprCall, hir.ExprForeignCall, hir.ExprExtCall:
			noEsc, nonHeap, _, _, _, _ := lookupCalleeInfo(e)
			retOnly := (nonHeap &^ noEsc) &^ (uint64(1) << 63)
			if retOnly == 0 {
				return 0, 0, false, 0, 0
			}
			var pm, ind, efm, evm uint64
			var ie bool
			for i := range e.Args {
				if i < 64 && (retOnly&(uint64(1)<<uint(i))) != 0 {
					p, qi, env, ef, ev := exprMasks(&e.Args[i])
					pm |= p
					ind |= qi
					ie = ie || env
					efm |= ef
					evm |= ev
				}
			}
			return pm, ind, ie, efm, evm
		case hir.ExprExtract:
			if len(e.Args) == 1 && e.FieldIdx >= 0 && e.FieldIdx < 4 {
				if slots, ok := exprSlotMasks(&e.Args[0]); ok {
					return slots[e.FieldIdx], 0, false, 0, 0
				}
				return exprMasks(&e.Args[0])
			}
			return 0, 0, false, 0, 0
		case hir.ExprIndex, hir.ExprLen, hir.ExprCap,
			hir.ExprBinary, hir.ExprUnary, hir.ExprCallClosure,
			hir.ExprConstInt, hir.ExprConstFloat, hir.ExprConstBool, hir.ExprConstString, hir.ExprConstNil:
			return 0, 0, false, 0, 0
		default:
			var pm, ind, efm, evm uint64
			var ie bool
			for i := range e.Args {
				p, qi, env, ef, ev := exprMasks(&e.Args[i])
				pm |= p
				ind |= qi
				ie = ie || env
				efm |= ef
				evm |= ev
			}
			return pm, ind, ie, efm, evm
		}
	}

	// exprDerefMask tracks params whose dereferenced pointer-bearing contents
	// (`*p`, `p.f` through pointer, `s[i]`) flow into expression e (e.g.
	// `strings.(*Builder).String()` returning `unsafe.String(unsafe.SliceData(b.buf), len(b.buf))`).
	// Escaping these sets `escaped` (clearing NoEscapeMask) while preserving `PtrNoEscapeMask`.
	exprDerefMask = func(e *hir.Expr) uint64 {
		if e == nil || e.Kind == hir.ExprInvalid {
			return 0
		}
		switch e.Kind {
		case hir.ExprLocal:
			li := int(e.LocalIdx)
			if li >= 0 && li < nLocals {
				return localDerefMask[li]
			}
			return 0
		case hir.ExprField:
			if len(e.Args) == 0 {
				return 0
			}
			if isPtrType(e.Args[0].Type) {
				if !exprHasPointers(e.Type) {
					return 0
				}
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				return pm | ind | exprDerefMask(&e.Args[0])
			}
			return exprDerefMask(&e.Args[0])
		case hir.ExprDeref:
			if len(e.Args) == 0 || !exprHasPointers(e.Type) {
				return 0
			}
			pm, ind, _, _, _ := exprMasks(&e.Args[0])
			return pm | ind | exprDerefMask(&e.Args[0])
		case hir.ExprIndex:
			if len(e.Args) == 0 || !exprHasPointers(e.Type) {
				return 0
			}
			pm, ind, _, _, _ := exprMasks(&e.Args[0])
			return pm | ind | exprDerefMask(&e.Args[0])
		case hir.ExprConvert:
			if len(e.Args) == 1 && int(e.Type) < len(pkg.Types) && int(e.Args[0].Type) < len(pkg.Types) {
				dstK := pkg.Types[e.Type].Kind
				srcK := pkg.Types[e.Args[0].Type].Kind
				if (dstK == hir.TypeString && srcK == hir.TypeSlice) || (dstK == hir.TypeSlice && srcK == hir.TypeString) {
					return 0
				}
				return exprDerefMask(&e.Args[0])
			}
			return 0
		case hir.ExprCall, hir.ExprForeignCall, hir.ExprExtCall:
			noEsc, nonHeap, _, _, _, _ := lookupCalleeInfo(e)
			retOnly := (nonHeap &^ noEsc) &^ (uint64(1) << 63)
			if retOnly == 0 {
				return 0
			}
			var dm uint64
			for i := range e.Args {
				if i < 64 && (retOnly&(uint64(1)<<uint(i))) != 0 {
					dm |= exprDerefMask(&e.Args[i])
				}
			}
			return dm
		case hir.ExprLen, hir.ExprCap, hir.ExprBinary, hir.ExprUnary, hir.ExprCallClosure,
			hir.ExprConstInt, hir.ExprConstFloat, hir.ExprConstBool, hir.ExprConstString, hir.ExprConstNil:
			return 0
		default:
			var dm uint64
			for i := range e.Args {
				dm |= exprDerefMask(&e.Args[i])
			}
			return dm
		}
	}

	exprSlotMasks = func(e *hir.Expr) ([4]uint64, bool) {
		var slots [4]uint64
		if e == nil || e.Kind == hir.ExprInvalid {
			return slots, false
		}
		switch e.Kind {
		case hir.ExprLocal:
			li := int(e.LocalIdx)
			if li >= 0 && li < nLocals {
				s := localRetSlotMask[li]
				if (s[0] | s[1] | s[2] | s[3]) != 0 {
					return s, true
				}
			}
			return slots, false
		case hir.ExprTuple:
			for r := 0; r < len(e.Args) && r < 4; r++ {
				pm, ind, _, _, _ := exprMasks(&e.Args[r])
				slots[r] = pm | ind
			}
			return slots, true
		case hir.ExprCall, hir.ExprForeignCall, hir.ExprExtCall:
			noEsc, nonHeap, _, _, _, cslots := lookupCalleeInfo(e)
			retOnly := (nonHeap &^ noEsc) &^ (uint64(1) << 63)
			if retOnly == 0 {
				return slots, true
			}
			anySlot := cslots[0] | cslots[1] | cslots[2] | cslots[3]
			if anySlot == 0 {
				return slots, false
			}
			for r := 0; r < 4; r++ {
				rm := cslots[r] & retOnly
				if rm == 0 {
					continue
				}
				for i := range e.Args {
					if i < 64 && (rm&(uint64(1)<<uint(i))) != 0 {
						p, qi, _, _, _ := exprMasks(&e.Args[i])
						slots[r] |= p | qi
					}
				}
			}
			return slots, true
		}
		return slots, false
	}

	// markAddrEscaped marks the base object whose address is taken (`&p.f`, `&s[i]`).
	markAddrEscaped = func(e *hir.Expr) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		switch e.Kind {
		case hir.ExprLocal:
			li := int(e.LocalIdx)
			if li >= 0 && li < nLocals {
				localAddrEscaped[li] = true
				escaped |= localParamMask[li] | localIndirectMask[li] | localDerefMask[li]
				escapedPtr |= localParamMask[li] | localIndirectMask[li]
				written |= localParamMask[li] | localIndirectMask[li]
				if localIsEnvPtr[li] {
					envSelfEscaped = true
				}
				if isEnvFunc {
					envFieldsEscaped |= localEnvFieldMask[li]
					envFieldsValEscaped |= localEnvValMask[li]
				}
			}
			return
		case hir.ExprDeref:
			if len(e.Args) > 0 {
				markExprEscaped(&e.Args[0])
			}
			return
		case hir.ExprField:
			if len(e.Args) > 0 && isPtrType(e.Args[0].Type) {
				markExprEscaped(&e.Args[0])
				return
			}
		case hir.ExprIndex:
			if len(e.Args) > 0 && int(e.Args[0].Type) < len(pkg.Types) &&
				pkg.Types[e.Args[0].Type].Kind == hir.TypeSlice {
				markExprEscaped(&e.Args[0])
				return
			}
		case hir.ExprComposite:
			// Escaping &T{e0, e1, ...} escapes each field initializer value (via markExprEscaped,
			// so non-escaping calls like stringslite.Clone(s) do not falsely escape s).
			for i := range e.Args {
				markExprEscaped(&e.Args[i])
			}
			return
		}
		for i := range e.Args {
			markAddrEscaped(&e.Args[i])
		}
	}

	// markExprEscaped marks any parameter (or .env capture field) whose own value/address escapes to heap via e.
	markExprEscaped = func(e *hir.Expr) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		switch e.Kind {
		case hir.ExprLocal:
			li := int(e.LocalIdx)
			if li >= 0 && li < nLocals {
				localAddrEscaped[li] = true
				escaped |= localParamMask[li] | localIndirectMask[li] | localDerefMask[li]
				escapedPtr |= localParamMask[li] | localIndirectMask[li]
				written |= localParamMask[li] | localIndirectMask[li]
				if localIsEnvPtr[li] {
					envSelfEscaped = true
				}
				if isEnvFunc {
					envFieldsEscaped |= localEnvFieldMask[li]
					envFieldsValEscaped |= localEnvValMask[li]
				}
			}
			return
		case hir.ExprField:
			if len(e.Args) > 0 && isPtrType(e.Args[0].Type) {
				if isEnvFunc {
					_, _, ie, _, _ := exprMasks(&e.Args[0])
					if ie {
						escaped |= 1
						escapedPtr |= 1
						if e.FieldIdx >= 1 && e.FieldIdx < 64 {
							bit := uint64(1) << uint(e.FieldIdx)
							envFieldsEscaped |= bit
							envFieldsValEscaped |= bit
						} else {
							envFieldsEscaped = ^uint64(0)
							envFieldsValEscaped = ^uint64(0)
						}
						return
					}
				}
				// Dereferencing a pointer field (`p.f`): scalar reads never leak pointers;
				// pointer-valued reads leak `*p`'s content (`escaped`), NOT `p` itself (derefs >= 1).
				if exprHasPointers(e.Type) {
					pm, ind, _, _, _ := exprMasks(&e.Args[0])
					escaped |= pm | ind | exprDerefMask(&e.Args[0])
				}
				scanExpr(&e.Args[0])
				return
			}
		case hir.ExprDeref:
			if isEnvFunc && len(e.Args) == 1 && e.Args[0].Kind == hir.ExprField && len(e.Args[0].Args) > 0 && isPtrType(e.Args[0].Args[0].Type) {
				_, _, ie, _, _ := exprMasks(&e.Args[0].Args[0])
				if ie {
					if e.Args[0].FieldIdx >= 1 && e.Args[0].FieldIdx < 64 {
						envFieldsValEscaped |= uint64(1) << uint(e.Args[0].FieldIdx)
					} else {
						envFieldsValEscaped = ^uint64(0)
					}
					return
				}
			}
			// Dereferencing `*p` into an escaping sink: scalar derefs never leak pointers;
			// pointer-valued derefs leak `*p`'s content (`escaped`), NOT `p` itself (derefs >= 1).
			if len(e.Args) > 0 && exprHasPointers(e.Type) {
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				escaped |= pm | ind | exprDerefMask(&e.Args[0])
			}
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprIndex:
			if len(e.Args) > 0 && int(e.Args[0].Type) < len(pkg.Types) &&
				pkg.Types[e.Args[0].Type].Kind == hir.TypeSlice && exprHasPointers(e.Type) {
				// Reading pointer element `s[i]` into an escaping sink leaks the element, not `s` itself.
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				escaped |= pm | ind | exprDerefMask(&e.Args[0])
			}
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprLen, hir.ExprCap:
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprAddr:
			for i := range e.Args {
				markAddrEscaped(&e.Args[i])
			}
			return
		case hir.ExprBinary, hir.ExprUnary:
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprCall, hir.ExprForeignCall, hir.ExprExtCall:
			// Return value of this call escapes to heap: any param that aliases
			// into the return (not strictly noEsc) also escapes to heap!
			if e.Kind == hir.ExprExtCall && pkg.Str(e.ExtSym) == "internal/abi.NoEscape" {
				for i := range e.Args {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					selfPtrEscaped |= pm | ind
				}
				scanExpr(e)
				return
			}
			noEsc, _, ptrNoEsc, noSelfPtr, readOnly, _ := lookupCalleeInfo(e)
			for i := range e.Args {
				if i >= 64 || (readOnly&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					written |= pm | ind
				}
				if i >= 64 || (noSelfPtr&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					selfPtrEscaped |= pm | ind
				}
				if i < 64 && (noEsc&(uint64(1)<<uint(i))) != 0 {
					scanExpr(&e.Args[i])
				} else if i < 64 && (ptrNoEsc&(uint64(1)<<uint(i))) != 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					escaped |= pm | ind | exprDerefMask(&e.Args[i])
					scanExpr(&e.Args[i])
				} else {
					escaped |= exprDerefMask(&e.Args[i])
					markExprEscaped(&e.Args[i])
				}
			}
			return
		case hir.ExprSlice:
			if len(e.Args) > 0 && int(e.Args[0].Type) < len(pkg.Types) {
				ak := pkg.Types[e.Args[0].Type].Kind
				if ak == hir.TypeArray || ak == hir.TypePointer {
					markAddrEscaped(&e.Args[0])
					for i := 1; i < len(e.Args); i++ {
						scanExpr(&e.Args[i])
					}
					return
				}
			}
		case hir.ExprCopy, hir.ExprClear:
			// copy(dst, src) returns a scalar int and never retains pointers to dst or src;
			// clear(x) returns void. Scan arguments (marking dst written) without escaping.
			scanExpr(e)
			return
		case hir.ExprCallClosure:
			scanExpr(e)
			return
		case hir.ExprConvert:
			if len(e.Args) == 1 && int(e.Type) < len(pkg.Types) && int(e.Args[0].Type) < len(pkg.Types) {
				dstK := pkg.Types[e.Type].Kind
				srcK := pkg.Types[e.Args[0].Type].Kind
				if (dstK == hir.TypeString && srcK == hir.TypeSlice) || (dstK == hir.TypeSlice && srcK == hir.TypeString) {
					scanExpr(&e.Args[0])
					return
				}
			}
		}
		for i := range e.Args {
			markExprEscaped(&e.Args[i])
		}
	}

	scanExpr = func(e *hir.Expr) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		switch e.Kind {
		case hir.ExprCall, hir.ExprForeignCall:
			_, calleeNonHeap, ptrNoEsc, noSelfPtr, readOnly, _ := lookupCalleeInfo(e)
			for i := range e.Args {
				if i >= 64 || (readOnly&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					written |= pm | ind
				}
				if i >= 64 || (noSelfPtr&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					selfPtrEscaped |= pm | ind
				}
				if i < 64 && (calleeNonHeap&(uint64(1)<<uint(i))) != 0 {
					scanExpr(&e.Args[i])
				} else if i < 64 && (ptrNoEsc&(uint64(1)<<uint(i))) != 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					escaped |= pm | ind | exprDerefMask(&e.Args[i])
					scanExpr(&e.Args[i])
				} else {
					escaped |= exprDerefMask(&e.Args[i])
					markExprEscaped(&e.Args[i])
				}
			}
			return
		case hir.ExprExtCall:
			extSym := pkg.Str(e.ExtSym)
			if extSym == "internal/abi.NoEscape" {
				for i := range e.Args {
					arg := &e.Args[i]
					pm, ind, _, _, _ := exprMasks(arg)
					selfPtrEscaped |= pm | ind
					if arg.Kind == hir.ExprConvert && len(arg.Args) == 1 &&
						int(arg.Type) < len(pkg.Types) && pkg.Types[arg.Type].Kind == hir.TypeUnsafePtr {
						scanExpr(&arg.Args[0])
					} else {
						scanExpr(arg)
					}
				}
				return
			}
			_, calleeNonHeap, ptrNoEsc, noSelfPtr, readOnly, _ := lookupCalleeInfo(e)
			for i := range e.Args {
				if i >= 64 || (readOnly&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					written |= pm | ind
				}
				if i >= 64 || (noSelfPtr&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					selfPtrEscaped |= pm | ind
				}
				if i < 64 && (calleeNonHeap&(uint64(1)<<uint(i))) != 0 {
					scanExpr(&e.Args[i])
				} else if i < 64 && (ptrNoEsc&(uint64(1)<<uint(i))) != 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					escaped |= pm | ind | exprDerefMask(&e.Args[i])
					scanExpr(&e.Args[i])
				} else {
					escaped |= exprDerefMask(&e.Args[i])
					markExprEscaped(&e.Args[i])
				}
			}
			return
		case hir.ExprConvert:
			if len(e.Args) == 1 && int(e.Type) < len(pkg.Types) && int(e.Args[0].Type) < len(pkg.Types) {
				dstK := pkg.Types[e.Type].Kind
				srcK := pkg.Types[e.Args[0].Type].Kind
				if dstK == hir.TypeUnsafePtr || srcK == hir.TypeUnsafePtr ||
					(dstK == hir.TypeUintptr && (srcK == hir.TypePointer || srcK == hir.TypeUnsafePtr)) {
					markExprEscaped(&e.Args[0])
					return
				}
			}
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprAddr:
			// Taking `&p[i]` or `&*p` or `&p.f` (through pointer) may allow mutation through the derived pointer.
			if len(e.Args) > 0 {
				markWrittenTarget(&e.Args[0])
			}
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprCallClosure:
			if len(e.Args) > 0 {
				scanExpr(&e.Args[0])
				for i := 1; i < len(e.Args); i++ {
					markExprEscaped(&e.Args[i])
				}
			}
			return
		case hir.ExprAppendSpread:
			if len(e.Args) > 0 {
				markExprEscaped(&e.Args[0])
				for i := 1; i < len(e.Args); i++ {
					scanExpr(&e.Args[i])
				}
			}
			return
		case hir.ExprAppend:
			if len(e.Args) > 0 {
				markExprEscaped(&e.Args[0])
				elemHasPtrs := sliceElemHasPointers(e.Type)
				for i := 1; i < len(e.Args); i++ {
					if elemHasPtrs {
						markExprEscaped(&e.Args[i])
					} else {
						scanExpr(&e.Args[i])
					}
				}
			}
			return
		case hir.ExprClosure:
			var efMask, evMask uint64
			if knownMasks != nil && knownEnvFields != nil && int(e.FuncRef) < len(pkg.Funcs) {
				cfSym := pkg.Str(pkg.Funcs[e.FuncRef].Sym)
				if (knownMasks[cfSym] & (uint64(1) << 63)) != 0 {
					efMask = knownEnvFields[cfSym]
					if knownEnvValFields != nil {
						evMask = knownEnvValFields[cfSym]
					}
				}
			}
			for i := range e.Args {
				// Conservatively mark closure-captured args as potentially written.
				pm, ind, _, _, _ := exprMasks(&e.Args[i])
				written |= pm | ind
				bit := uint64(1) << uint(i+1)
				ok := false
				if i+1 < 64 {
					if e.Args[i].Kind == hir.ExprAddr {
						ok = (evMask & bit) != 0
					} else {
						ok = (efMask & bit) != 0
					}
				}
				if ok {
					scanExpr(&e.Args[i])
				} else {
					markExprEscaped(&e.Args[i])
				}
			}
			return
		case hir.ExprComposite:
			// Value-typed struct literals propagate field aliases via exprMasks;
			// heap/slice/map composite literals conservatively escape elements.
			if int(e.Type) < len(pkg.Types) && pkg.Types[e.Type].Kind == hir.TypeStruct {
				for i := range e.Args {
					scanExpr(&e.Args[i])
				}
				return
			}
			for i := range e.Args {
				markExprEscaped(&e.Args[i])
			}
			return
		case hir.ExprIfaceCall, hir.ExprPanic:
			for i := range e.Args {
				markExprEscaped(&e.Args[i])
			}
			return
		case hir.ExprMakeIface:
			// Interface boxing propagates its wrapped value's param mask via exprMasks
			// and escapes if the resulting interface value reaches an escaping sink
			// (markExprEscaped); passing an interface box only to a NoEscape callee
			// (e.g. runtime.cgoCheckPointer) does not escape the boxed pointer.
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprCopy:
			// copy(dst, src): dst is written, src is read-only.
			if len(e.Args) > 0 {
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				written |= pm | ind
			}
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprClear:
			if len(e.Args) > 0 {
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				written |= pm | ind
			}
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprSlice:
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprLen, hir.ExprCap, hir.ExprDelete,
			hir.ExprBinary, hir.ExprUnary,
			hir.ExprIndex, hir.ExprField, hir.ExprDeref, hir.ExprMapIndexOk:
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		}
		for i := range e.Args {
			scanExpr(&e.Args[i])
		}
	}

	aliasChanged := false
	var scanStmts func(stmts []hir.Stmt, loopDepth int)
	scanStmts = func(stmts []hir.Stmt, loopDepth int) {
		for i := range stmts {
			st := &stmts[i]
			switch st.Kind {
			case hir.StmtReturn:
				// Track direct param->return flow per result slot (0..3) so callers
				// returning only slot 1 (e.g. error) never falsely escape slot 0's argument.
				scanExpr(&st.Expr)
				escaped |= exprDerefMask(&st.Expr)
				if st.Expr.Kind == hir.ExprTuple {
					for r := range st.Expr.Args {
						pm, ind, ie, efm, evm := exprMasks(&st.Expr.Args[r])
						if r < 4 {
							retSlots[r] |= pm
							escapedRet |= pm
						} else {
							escaped |= pm
							escapedPtr |= pm
						}
						escaped |= ind
						escapedPtr |= ind
						if ie {
							envSelfEscaped = true
						}
						if isEnvFunc {
							envFieldsEscaped |= efm
							envFieldsValEscaped |= evm
						}
					}
				} else {
					pm, ind, ie, efm, evm := exprMasks(&st.Expr)
					if slots, ok := exprSlotMasks(&st.Expr); ok {
						for r := 0; r < 4; r++ {
							retSlots[r] |= slots[r]
						}
					} else {
						retSlots[0] |= pm
					}
					escapedRet |= pm
					escaped |= ind
					escapedPtr |= ind
					if ie {
						envSelfEscaped = true
					}
					if isEnvFunc {
						envFieldsEscaped |= efm
						envFieldsValEscaped |= evm
					}
				}
			case hir.StmtAssign, hir.StmtReallocLocal:
				scanExpr(&st.Expr)
				li := int(st.LocalIdx)
				if li >= 0 && li < nLocals {
					pm, ind, ie, efm, evm := exprMasks(&st.Expr)
					if (localParamMask[li] | pm) != localParamMask[li] {
						localParamMask[li] |= pm
						aliasChanged = true
					}
					if slots, ok := exprSlotMasks(&st.Expr); ok {
						for r := 0; r < 4; r++ {
							if (localRetSlotMask[li][r] | slots[r]) != localRetSlotMask[li][r] {
								localRetSlotMask[li][r] |= slots[r]
								aliasChanged = true
							}
						}
					}
					if (localIndirectMask[li] | ind) != localIndirectMask[li] {
						localIndirectMask[li] |= ind
						aliasChanged = true
					}
					if dm := exprDerefMask(&st.Expr); (localDerefMask[li] | dm) != localDerefMask[li] {
						localDerefMask[li] |= dm
						aliasChanged = true
					}
					if ie && !localIsEnvPtr[li] {
						localIsEnvPtr[li] = true
						aliasChanged = true
					}
					if isEnvFunc {
						if (localEnvFieldMask[li] | efm) != localEnvFieldMask[li] {
							localEnvFieldMask[li] |= efm
							aliasChanged = true
						}
						if (localEnvValMask[li] | evm) != localEnvValMask[li] {
							localEnvValMask[li] |= evm
							aliasChanged = true
						}
					}
				}
			case hir.StmtAssignAddr:
				// Writing into a local value struct field (`v.Field = rhs`, never through
				// a pointer or escaped address) aliases rhs into local `v` instead of heap.
				tgt := &st.Target
				for tgt != nil && tgt.Kind == hir.ExprField && len(tgt.Args) > 0 && !isPtrType(tgt.Args[0].Type) {
					tgt = &tgt.Args[0]
				}
				if tgt != nil && tgt.Kind == hir.ExprLocal && int(tgt.LocalIdx) >= 0 && int(tgt.LocalIdx) < nLocals && !localAddrEscaped[tgt.LocalIdx] {
					li := int(tgt.LocalIdx)
					scanExpr(&st.Expr)
					pm, ind, ie, efm, evm := exprMasks(&st.Expr)
					if (localParamMask[li] | pm) != localParamMask[li] {
						localParamMask[li] |= pm
						aliasChanged = true
					}
					if (localIndirectMask[li] | ind) != localIndirectMask[li] {
						localIndirectMask[li] |= ind
						aliasChanged = true
					}
					if dm := exprDerefMask(&st.Expr); (localDerefMask[li] | dm) != localDerefMask[li] {
						localDerefMask[li] |= dm
						aliasChanged = true
					}
					if ie && !localIsEnvPtr[li] {
						localIsEnvPtr[li] = true
						aliasChanged = true
					}
					if isEnvFunc {
						if (localEnvFieldMask[li] | efm) != localEnvFieldMask[li] {
							localEnvFieldMask[li] |= efm
							aliasChanged = true
						}
						if (localEnvValMask[li] | evm) != localEnvValMask[li] {
							localEnvValMask[li] |= evm
							aliasChanged = true
						}
					}
				} else {
					markWrittenTarget(&st.Target)
					scanExpr(&st.Target)
					// Storing a pure non-uintptr scalar (e.g. `d.nx = copy(d.x[:], p)`, `s.n = len(p)`)
					// cannot store a pointer into the destination; only scan subexpressions.
					if isBasicScalarType(st.Expr.Type) {
						scanExpr(&st.Expr)
					} else {
						markExprEscaped(&st.Expr)
					}
				}
			case hir.StmtDefer:
				// Non-loop function-local defer executes BEFORE this function returns!
				// Only mark captured params escaped if the deferred closure body itself escapes them.
				// Inside loops (dynamic defer stack), the deferred closure/callee and all arguments
				// outlive the iteration and must escape.
				if loopDepth == 0 && st.Cond.Kind == hir.ExprInvalid {
					scanExpr(&st.Expr)
				} else {
					markExprEscaped(&st.Target)
					switch st.Expr.Kind {
					case hir.ExprCall, hir.ExprExtCall, hir.ExprForeignCall, hir.ExprCallClosure, hir.ExprIfaceCall:
						for i := range st.Expr.Args {
							markExprEscaped(&st.Expr.Args[i])
						}
					default:
						markExprEscaped(&st.Expr)
					}
				}
			case hir.StmtGo:
				// Spawned goroutine outlives the current function frame: the callee/closure
				// and EVERY argument escape unconditionally!
				markExprEscaped(&st.Target)
				switch st.Expr.Kind {
				case hir.ExprCall, hir.ExprExtCall, hir.ExprForeignCall, hir.ExprCallClosure, hir.ExprIfaceCall:
					for i := range st.Expr.Args {
						markExprEscaped(&st.Expr.Args[i])
					}
				default:
					markExprEscaped(&st.Expr)
				}
			case hir.StmtChanSend:
				markExprEscaped(&st.Target)
				markExprEscaped(&st.Expr)
			default:
				scanExpr(&st.Target)
				scanExpr(&st.Expr)
				scanExpr(&st.Cond)
			}
			childLoop := loopDepth
			if st.Kind == hir.StmtFor {
				childLoop++
			}
			scanStmts(st.Body, childLoop)
			scanStmts(st.ElseBody, loopDepth)
			scanStmts(st.Post, childLoop)
		}
	}
	for iter := 0; iter < 8; iter++ {
		aliasChanged = false
		scanStmts(body.Stmts, 0)
		if !aliasChanged {
			break
		}
	}

	allMask := (uint64(1) << uint(nParams)) - 1
	if nParams == 64 {
		allMask = ^uint64(0)
	}
	var ptrOrSliceMask uint64
	for pi, ptid := range fs.ParamTypes {
		if pi < 64 && int(ptid) < len(pkg.Types) {
			k := pkg.Types[ptid].Kind
			if k == hir.TypePointer || k == hir.TypeSlice {
				ptrOrSliceMask |= uint64(1) << uint(pi)
			}
		}
	}
	resNoEsc := allMask &^ (escaped | escapedRet)
	resNonHeap := allMask &^ escaped
	resPtrNoEsc := (ptrOrSliceMask &^ (escapedPtr | escapedRet)) | resNoEsc
	resNoSelfPtr := (ptrOrSliceMask &^ (escapedPtr | escapedRet | selfPtrEscaped)) | (resNoEsc &^ selfPtrEscaped)
	resReadOnly := resNoEsc &^ written
	var envFieldMask, envValMask uint64
	if isEnvFunc && !envSelfEscaped {
		if nParams < 64 {
			resNoEsc |= uint64(1) << 63
			resNonHeap |= uint64(1) << 63
		}
		envFieldMask = (^uint64(1)) &^ envFieldsEscaped  // bits 1..63 whose address did NOT escape
		envValMask = (^uint64(1)) &^ envFieldsValEscaped // bits 1..63 whose address & value did NOT escape
	}
	return hirEscResult{
		noEsc:     resNoEsc,
		nonHeap:   resNonHeap,
		retSlots:  retSlots,
		ptrNoEsc:  resPtrNoEsc,
		noSelfPtr: resNoSelfPtr,
		readOnly:  resReadOnly,
		envField:  envFieldMask,
		envVal:    envValMask,
	}
}
