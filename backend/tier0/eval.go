package tier0

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// Eval directly executes a scalar/control-flow Flat Arena Go-MIR function in
// pure Go without compiling or linking — ideal for sub-millisecond REPL,
// hot-reload dev checks, and zero-LLVM unit testing.
func Eval(unit *backend.Unit, fnSym string, args ...int64) (int64, string, error) {
	byName := make(map[string]*mir.Func, len(unit.Funcs))
	for _, fn := range unit.Funcs {
		byName[fn.Name] = fn
	}
	var out strings.Builder
	res, err := evalFunc(byName, unit.Types, fnSym, args, &out, 0)
	return res, out.String(), err
}

func evalFunc(funcs map[string]*mir.Func, types []hir.TypeDesc, sym string, args []int64, out *strings.Builder, depth int) (int64, error) {
	if depth > 256 {
		return 0, fmt.Errorf("tier0/eval: recursion depth exceeded in %s", sym)
	}
	fn := funcs[sym]
	if fn == nil {
		return 0, fmt.Errorf("tier0/eval: function %q not found", sym)
	}
	vals := make([]int64, len(fn.Values))
	strs := make([]string, len(fn.Values))
	slots := make(map[int64]int64)
	var nextSlot int64 = 1

	curBlk := mir.BlockID(0)
	prevBlk := mir.NoBlock
	steps := 0

	for {
		steps++
		if steps > 1000000 {
			return 0, fmt.Errorf("tier0/eval: step limit exceeded in %s", sym)
		}
		b := &fn.Blocks[curBlk]
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			vargs := fn.ValueArgs(vid)
			switch v.Op {
			case mir.OpInitMem, mir.OpPreemptCheck:
			case mir.OpParam:
				if int(v.AuxInt) < len(args) {
					vals[vid] = args[v.AuxInt]
				}
			case mir.OpPhi:
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				for pi, pred := range b.Preds {
					if pred == prevBlk && pi < len(vargs) {
						vals[vid] = vals[vargs[pi]]
						strs[vid] = strs[vargs[pi]]
						break
					}
				}
			case mir.OpConstInt, mir.OpConstBool:
				vals[vid] = v.AuxInt
			case mir.OpConstString:
				strs[vid] = v.AuxSym
			case mir.OpAlloc, mir.OpHeapAlloc:
				addr := nextSlot
				nextSlot++
				slots[addr] = 0
				vals[vid] = addr
			case mir.OpLoad:
				vals[vid] = slots[vals[vargs[0]]]
			case mir.OpStore, mir.OpWriteBarrier:
				slots[vals[vargs[0]]] = vals[vargs[1]]
			case mir.OpAdd:
				vals[vid] = vals[vargs[0]] + vals[vargs[1]]
			case mir.OpSub:
				vals[vid] = vals[vargs[0]] - vals[vargs[1]]
			case mir.OpMul:
				vals[vid] = vals[vargs[0]] * vals[vargs[1]]
			case mir.OpDiv:
				vals[vid] = vals[vargs[0]] / vals[vargs[1]]
			case mir.OpRem:
				vals[vid] = vals[vargs[0]] % vals[vargs[1]]
			case mir.OpBitAnd:
				vals[vid] = vals[vargs[0]] & vals[vargs[1]]
			case mir.OpBitOr:
				vals[vid] = vals[vargs[0]] | vals[vargs[1]]
			case mir.OpBitXor:
				vals[vid] = vals[vargs[0]] ^ vals[vargs[1]]
			case mir.OpShl:
				vals[vid] = vals[vargs[0]] << uint(vals[vargs[1]])
			case mir.OpShr:
				vals[vid] = vals[vargs[0]] >> uint(vals[vargs[1]])
			case mir.OpNeg:
				vals[vid] = -vals[vargs[0]]
			case mir.OpNot:
				if vals[vargs[0]] == 0 {
					vals[vid] = 1
				} else {
					vals[vid] = 0
				}
			case mir.OpCmpEq:
				vals[vid] = boolToI64(vals[vargs[0]] == vals[vargs[1]])
			case mir.OpCmpNeq:
				vals[vid] = boolToI64(vals[vargs[0]] != vals[vargs[1]])
			case mir.OpCmpLt:
				vals[vid] = boolToI64(vals[vargs[0]] < vals[vargs[1]])
			case mir.OpCmpLeq:
				vals[vid] = boolToI64(vals[vargs[0]] <= vals[vargs[1]])
			case mir.OpCmpGt:
				vals[vid] = boolToI64(vals[vargs[0]] > vals[vargs[1]])
			case mir.OpCmpGeq:
				vals[vid] = boolToI64(vals[vargs[0]] >= vals[vargs[1]])
			case mir.OpConvert:
				vals[vid] = vals[vargs[0]]
			case mir.OpStringLen:
				vals[vid] = int64(len(strs[vargs[0]]))
			case mir.OpCall, mir.OpForeignCall:
				switch v.AuxSym {
				case "__llgo2_println_int":
					out.WriteString(strconv.FormatInt(vals[vargs[0]], 10))
				case "__llgo2_println_uint":
					out.WriteString(strconv.FormatUint(uint64(vals[vargs[0]]), 10))
				case "__llgo2_println_bool":
					if vals[vargs[0]] != 0 {
						out.WriteString("true")
					} else {
						out.WriteString("false")
					}
				case "__llgo2_println_str":
					out.WriteString(strs[vargs[0]])
				case "__llgo2_println_space":
					out.WriteByte(' ')
				case "__llgo2_println_nl":
					out.WriteByte('\n')
				default:
					nArgs := len(vargs) - 1
					cargs := make([]int64, nArgs)
					for k := 0; k < nArgs; k++ {
						cargs[k] = vals[vargs[k]]
					}
					rv, err := evalFunc(funcs, types, v.AuxSym, cargs, out, depth+1)
					if err != nil {
						return 0, err
					}
					vals[vid] = rv
				}
			}
		}

		switch b.Term {
		case mir.TermJump:
			prevBlk = curBlk
			curBlk = b.Succs[0]
		case mir.TermBranch:
			prevBlk = curBlk
			if vals[b.Cond] != 0 {
				curBlk = b.Succs[0]
			} else {
				curBlk = b.Succs[1]
			}
		case mir.TermSwitch:
			prevBlk = curBlk
			sv := maskEvalSwitchKey(vals[b.Cond], fn.Values[b.Cond].Type, types)
			nextBlk := b.Succs[0]
			for k := 0; k < len(b.SwitchKeys) && k < len(b.SwitchTargets); k++ {
				if sv == maskEvalSwitchKey(b.SwitchKeys[k], fn.Values[b.Cond].Type, types) {
					nextBlk = b.SwitchTargets[k]
					break
				}
			}
			curBlk = nextBlk
		case mir.TermReturn:
			if b.RetVal != mir.NoValue {
				return vals[b.RetVal], nil
			}
			return 0, nil
		default:
			return 0, fmt.Errorf("tier0/eval: unreachable terminator in %s b%d", sym, curBlk)
		}
	}
}

func maskEvalSwitchKey(k int64, tid hir.TypeID, types []hir.TypeDesc) uint64 {
	if tid != 0 && int(tid) < len(types) {
		switch types[tid].Kind {
		case hir.TypeBool:
			return uint64(k) & 1
		case hir.TypeInt8, hir.TypeUint8:
			return uint64(k) & 0xff
		case hir.TypeInt16, hir.TypeUint16:
			return uint64(k) & 0xffff
		case hir.TypeInt32, hir.TypeUint32:
			return uint64(k) & 0xffffffff
		case hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
			if types[tid].Size == 4 {
				return uint64(k) & 0xffffffff
			}
		}
	}
	return uint64(k)
}

func boolToI64(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
