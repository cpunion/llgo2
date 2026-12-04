package mir

import (
	"fmt"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/target"
)

// BuildFunc lowers one Unified HIR function (summary + lazily decoded body)
// directly into a Flat Arena Go-MIR Func with explicit Mem token threading,
// default-safe C call wrapping flags, and cooperative loop preemption checks.
func BuildFunc(pkg *hir.Package, fsum *hir.FuncSummary, body *hir.FuncBody, spec *target.Spec) (*Func, error) {
	if pkg == nil || fsum == nil || body == nil {
		return nil, fmt.Errorf("mir/builder: nil package, summary, or body")
	}
	fn := NewFunc(pkg.Str(fsum.Name), spec)
	mb := &mirBuilder{
		pkg:       pkg,
		fsum:      fsum,
		body:      body,
		spec:      spec,
		fn:        fn,
		curBlock:  0,
		curMem:    0, // v0 = OpInitMem
		localSlot: make([]ValueID, len(body.Locals)),
	}

	// Emit OpParam for parameters and stack OpAlloc slots for mutable locals
	// (subsequent Mem2Reg pass promotes non-escaping slots to SSA values).
	paramIdx := 0
	for i, lv := range body.Locals {
		if lv.IsParam {
			pv := fn.Emit(0, OpParam, lv.Type, int64(paramIdx), pkg.Str(lv.Name), 0, 0)
			slot := fn.Emit(0, OpAlloc, lv.Type, 0, pkg.Str(lv.Name), 0, 0, mb.curMem)
			mb.curMem = slot
			st := fn.Emit(0, OpStore, 0, 0, "", 0, 0, slot, pv, mb.curMem)
			mb.curMem = st
			mb.localSlot[i] = slot
			paramIdx++
		} else {
			slot := fn.Emit(0, OpAlloc, lv.Type, 0, pkg.Str(lv.Name), 0, 0, mb.curMem)
			mb.curMem = slot
			mb.localSlot[i] = slot
		}
	}

	mb.lowerStmts(body.Stmts)

	// Ensure final block has a valid terminator for void functions.
	if fn.Blocks[mb.curBlock].Term == TermInvalid {
		fn.SetReturn(mb.curBlock, NoValue, mb.curMem)
	}
	return fn, nil
}

type mirBuilder struct {
	pkg       *hir.Package
	fsum      *hir.FuncSummary
	body      *hir.FuncBody
	spec      *target.Spec
	fn        *Func
	curBlock  BlockID
	curMem    ValueID
	localSlot []ValueID
}

func (mb *mirBuilder) lowerStmts(stmts []hir.Stmt) {
	for i := range stmts {
		if mb.fn.Blocks[mb.curBlock].Term != TermInvalid {
			return // Dead code after terminator
		}
		s := &stmts[i]
		switch s.Kind {
		case hir.StmtReturn:
			retVal := NoValue
			if s.Expr.Kind != hir.ExprInvalid {
				retVal = mb.lowerExpr(&s.Expr)
			}
			mb.fn.SetReturn(mb.curBlock, retVal, mb.curMem)

		case hir.StmtAssign:
			if int(s.LocalIdx) >= 0 && int(s.LocalIdx) < len(mb.localSlot) {
				var val ValueID
				if s.Expr.Kind == hir.ExprInvalid {
					val = mb.fn.Emit(mb.curBlock, OpConstInt, mb.body.Locals[s.LocalIdx].Type, 0, "", 0, s.Line)
				} else {
					val = mb.lowerExpr(&s.Expr)
				}
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, mb.localSlot[s.LocalIdx], val, mb.curMem)
			}

		case hir.StmtExpr:
			mb.lowerExpr(&s.Expr)

		case hir.StmtIf:
			cond := mb.lowerExpr(&s.Cond)
			thenBlk := mb.fn.NewBlock("if.then")
			elseBlk := mb.fn.NewBlock("if.else")
			mergeBlk := mb.fn.NewBlock("if.merge")
			entryMem := mb.curMem
			mb.fn.SetBranch(mb.curBlock, cond, thenBlk, elseBlk)

			// Then branch.
			mb.curBlock = thenBlk
			mb.curMem = entryMem
			mb.lowerStmts(s.Body)
			thenEnd := mb.curBlock
			thenMem := mb.curMem
			thenFalls := mb.fn.Blocks[thenEnd].Term == TermInvalid
			if thenFalls {
				mb.fn.SetJump(thenEnd, mergeBlk)
			}

			// Else branch.
			mb.curBlock = elseBlk
			mb.curMem = entryMem
			mb.lowerStmts(s.ElseBody)
			elseEnd := mb.curBlock
			elseMem := mb.curMem
			elseFalls := mb.fn.Blocks[elseEnd].Term == TermInvalid
			if elseFalls {
				mb.fn.SetJump(elseEnd, mergeBlk)
			}

			mb.curBlock = mergeBlk
			switch {
			case thenFalls && elseFalls:
				mb.curMem = mb.fn.Emit(mergeBlk, OpPhi, 0, 0, "mem", FlagIsMem, s.Line, thenMem, elseMem)
			case thenFalls:
				mb.curMem = thenMem
			case elseFalls:
				mb.curMem = elseMem
			default:
				mb.fn.Blocks[mergeBlk].Term = TermUnreachable
			}

		case hir.StmtFor:
			hdrBlk := mb.fn.NewBlock("for.hdr")
			bodyBlk := mb.fn.NewBlock("for.body")
			exitBlk := mb.fn.NewBlock("for.exit")
			entryMem := mb.curMem
			mb.fn.SetJump(mb.curBlock, hdrBlk)

			// Header block starts with a placeholder memory phi patched once backedge is emitted.
			mb.curBlock = hdrBlk
			memPhi := mb.fn.Emit(hdrBlk, OpPhi, 0, 0, "mem", FlagIsMem, s.Line, entryMem, entryMem)
			mb.curMem = memPhi

			// Insert cooperative preemption check on loop header unless function is //go:nosplit
			// (ADR-06: anti-starvation guarantee; later StripMining pass lifts countable inner loops).
			if (mb.fsum.Flags & hir.FlagNoSplit) == 0 {
				mb.curMem = mb.fn.Emit(hdrBlk, OpPreemptCheck, 0, 0, "", FlagInLoop, s.Line, mb.curMem)
			}

			if s.Cond.Kind != hir.ExprInvalid {
				cond := mb.lowerExpr(&s.Cond)
				mb.fn.SetBranch(hdrBlk, cond, bodyBlk, exitBlk)
			} else {
				mb.fn.SetJump(hdrBlk, bodyBlk)
			}
			hdrExitMem := mb.curMem

			// Loop body + post.
			mb.curBlock = bodyBlk
			mb.curMem = hdrExitMem
			mb.lowerStmts(s.Body)
			if mb.fn.Blocks[mb.curBlock].Term == TermInvalid {
				mb.lowerStmts(s.Post)
			}
			if mb.fn.Blocks[mb.curBlock].Term == TermInvalid {
				backMem := mb.curMem
				mb.fn.SetJump(mb.curBlock, hdrBlk)
				// Patch header memory phi's backedge argument.
				phiVal := &mb.fn.Values[memPhi]
				mb.fn.Args[phiVal.ArgOff+1] = backMem
			} else {
				// No backedge reached hdrBlk: shrink phi to 1 predecessor arg.
				phiVal := &mb.fn.Values[memPhi]
				phiVal.ArgLen = 1
			}

			mb.curBlock = exitBlk
			mb.curMem = hdrExitMem

		case hir.StmtDefer:
			val := mb.lowerExpr(&s.Expr)
			mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferPush, 0, 0, "", 0, s.Line, val, mb.curMem)

		case hir.StmtGo:
			val := mb.lowerExpr(&s.Expr)
			mb.curMem = mb.fn.Emit(mb.curBlock, OpGoSpawn, 0, 0, "", 0, s.Line, val, mb.curMem)
		}
	}
}

func (mb *mirBuilder) lowerExpr(e *hir.Expr) ValueID {
	switch e.Kind {
	case hir.ExprConstInt:
		return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, e.IntVal, "", 0, e.Line)
	case hir.ExprConstFloat:
		return mb.fn.Emit(mb.curBlock, OpConstFloat, e.Type, 0, fmt.Sprintf("%g", e.FloatVal), 0, e.Line)
	case hir.ExprConstBool:
		var b int64
		if e.BoolVal {
			b = 1
		}
		return mb.fn.Emit(mb.curBlock, OpConstBool, e.Type, b, "", 0, e.Line)
	case hir.ExprConstString:
		return mb.fn.Emit(mb.curBlock, OpConstString, e.Type, 0, mb.pkg.Str(e.StrVal), 0, e.Line)
	case hir.ExprConstNil:
		return mb.fn.Emit(mb.curBlock, OpConstNil, e.Type, 0, "", 0, e.Line)
	case hir.ExprLocal:
		slot := mb.localSlot[e.LocalIdx]
		return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, slot, mb.curMem)
	case hir.ExprBinary:
		lhs := mb.lowerExpr(&e.Args[0])
		rhs := mb.lowerExpr(&e.Args[1])
		return mb.fn.Emit(mb.curBlock, mapMirBinOp(e.Op), e.Type, 0, "", 0, e.Line, lhs, rhs)
	case hir.ExprUnary:
		x := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpNeg, e.Type, 0, "", 0, e.Line, x)
	case hir.ExprCall, hir.ExprForeignCall, hir.ExprBuiltin:
		args := make([]ValueID, 0, len(e.Args)+1)
		for i := range e.Args {
			args = append(args, mb.lowerExpr(&e.Args[i]))
		}
		args = append(args, mb.curMem)

		var sym string
		var flags ValueFlags
		if int(e.FuncRef) < len(mb.pkg.Funcs) {
			callee := &mb.pkg.Funcs[e.FuncRef]
			if callee.LinkSymbol != 0 {
				sym = mb.pkg.Str(callee.LinkSymbol)
			} else {
				sym = mb.pkg.Str(callee.Name)
			}
			if e.Kind == hir.ExprForeignCall {
				// ADR-05: Default-safe enterC/exitC wrapping unless explicitly non-blocking / allowlisted.
				if (callee.Flags&hir.FlagNonBlocking) != 0 || (mb.spec != nil && mb.spec.DefaultCWrap == target.CWrapUnwrapped) {
					flags |= FlagNonBlocking
				} else {
					flags |= FlagCWrapSafe
				}
				if (callee.Flags & hir.FlagVariadicC) != 0 {
					flags |= FlagVariadicC
				}
			}
		}
		op := OpCall
		auxInt := int64(0)
		if e.Kind == hir.ExprForeignCall {
			op = OpForeignCall
		} else if e.Kind == hir.ExprBuiltin {
			op = OpIntrinsic
			auxInt = int64(e.Builtin)
		}
		res := mb.fn.Emit(mb.curBlock, op, e.Type, auxInt, sym, flags, e.Line, args...)
		mb.curMem = res
		return res
	case hir.ExprIndex:
		base := mb.lowerExpr(&e.Args[0])
		idx := mb.lowerExpr(&e.Args[1])
		return mb.fn.Emit(mb.curBlock, OpSliceIndex, e.Type, 0, "", 0, e.Line, base, idx)
	case hir.ExprConvert:
		x := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpConvert, e.Type, 0, "", 0, e.Line, x)
	case hir.ExprPrintln:
		for i := range e.Args {
			if i > 0 && e.BoolVal {
				mb.curMem = mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, "__llgo2_println_space", FlagNonBlocking, e.Line, mb.curMem)
			}
			av := mb.lowerExpr(&e.Args[i])
			sym := printlnRuntimeSym(mb.pkg, e.Args[i].Type)
			mb.curMem = mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, sym, FlagNonBlocking, e.Line, av, mb.curMem)
		}
		if e.BoolVal {
			mb.curMem = mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, "__llgo2_println_nl", FlagNonBlocking, e.Line, mb.curMem)
		}
		return mb.curMem
	default:
		return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, 0, "", 0, e.Line)
	}
}

func printlnRuntimeSym(pkg *hir.Package, tid hir.TypeID) string {
	if int(tid) < len(pkg.Types) {
		switch pkg.Types[tid].Kind {
		case hir.TypeBool:
			return "__llgo2_println_bool"
		case hir.TypeString:
			return "__llgo2_println_str"
		case hir.TypeFloat32, hir.TypeFloat64:
			return "__llgo2_println_float"
		case hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr:
			return "__llgo2_println_uint"
		}
	}
	return "__llgo2_println_int"
}

func mapMirBinOp(op hir.BinaryOp) Op {
	switch op {
	case hir.BinAdd:
		return OpAdd
	case hir.BinSub:
		return OpSub
	case hir.BinMul:
		return OpMul
	case hir.BinDiv:
		return OpDiv
	case hir.BinRem:
		return OpRem
	case hir.BinEq:
		return OpCmpEq
	case hir.BinNeq:
		return OpCmpNeq
	case hir.BinLt:
		return OpCmpLt
	case hir.BinLeq:
		return OpCmpLeq
	case hir.BinGt:
		return OpCmpGt
	case hir.BinGeq:
		return OpCmpGeq
	case hir.BinAnd:
		return OpBitAnd
	case hir.BinOr:
		return OpBitOr
	case hir.BinXor:
		return OpBitXor
	case hir.BinShl:
		return OpShl
	case hir.BinShr:
		return OpShr
	default:
		return OpAdd
	}
}
