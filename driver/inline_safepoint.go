package driver

import (
	"strings"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
)

// solveWholeProgramNoNormalSafepoint computes the conservative whole-program set of
// Go functions proven NEVER to execute a GC safepoint on normal return (allocations,
// loop preemption yields, blocking ops, indirect calls, or safepointing callees).
// Throw-only runtime panics (nil/bounds/divide/slice/unsafe checks) are allowed because
// callers using LLVM CallInst unwind straight past without resuming, while InvokeInst
// callers still conservatively treat these functions as unwind-path safepoints.
func solveWholeProgramNoNormalSafepoint(cands []escCandidate, out map[string]bool) {
	if len(cands) == 0 {
		return
	}
	type spNode struct {
		sym         string
		maySP       bool
		directCalls []string
	}
	nodes := make([]spNode, len(cands))
	bySym := make(map[string]int, len(cands))
	for i, c := range cands {
		bySym[c.sym] = i
	}

	isKnownLeafSym := func(sym string) bool {
		if strings.HasPrefix(sym, "internal/runtime/atomic.") ||
			strings.HasPrefix(sym, "internal/bytealg.") ||
			strings.HasPrefix(sym, "math/bits.") ||
			strings.HasPrefix(sym, "__llgo2_println_") {
			return true
		}
		if strings.HasPrefix(sym, "sync/atomic.") {
			rest := sym[len("sync/atomic."):]
			if strings.HasPrefix(rest, "Load") || strings.HasPrefix(rest, "Store") ||
				strings.HasPrefix(rest, "Add") || strings.HasPrefix(rest, "Swap") ||
				strings.HasPrefix(rest, "CompareAndSwap") || strings.HasPrefix(rest, "And") ||
				strings.HasPrefix(rest, "Or") {
				return true
			}
		}
		switch sym {
		case "math.Float32bits", "math.Float32frombits",
			"math.Float64bits", "math.Float64frombits",
			"math.IsNaN", "math.IsInf", "math.Signbit", "math.Copysign",
			"math.Abs", "math.Sqrt", "math.Floor", "math.Ceil",
			"math.Trunc", "math.Round", "math.RoundToEven",
			"math.Min", "math.Max", "math.NaN", "math.Inf",
			"math.Ldexp", "math.Frexp", "math.Modf", "math.Logb", "math.Ilogb",
			"math.Dim", "math.FMA", "math.Nextafter", "math.Nextafter32",
			"runtime.memequal", "runtime.memequal0", "runtime.memequal8",
			"runtime.memequal16", "runtime.memequal32", "runtime.memequal64",
			"runtime.memequal128", "runtime.strequal", "runtime.memhash",
			"runtime.memhash32", "runtime.memhash64", "runtime.strhash",
			"runtime.fastrand", "runtime.fastrandn", "runtime.fastrand64",
			"runtime.nanotime", "runtime.walltime", "runtime.KeepAlive",
			"runtime.cgoCheckPointer", "runtime.cgoCheckResult",
			"__llgo2_str_eq", "__llgo2_str_cmp", "__llgo2_rtype_eq",
			"__llgo2_memclr", "__llgo2_memmove", "__llgo2_memequal",
			"__llgo2_copy", "__llgo2_slice_clear", "__llgo2_utf8_next",
			"__llgo2_chan_len", "__llgo2_chan_cap", "__llgo2_time_ns",
			"__llgo2_nanotime", "__llgo2_realtime_now", "__llgo2_cur_pid",
			"__llgo2_proc_pin", "__llgo2_proc_unpin", "__llgo2_procyield",
			"__llgo2_can_spin", "__llgo2_weak_load", "__llgo2_tls_rand_state",
			"__llgo2_panic_throw", "__llgo2_panic_nil", "__llgo2_panic_bounds",
			"__llgo2_panic_bounds_u", "__llgo2_panic_slice_bounds",
			"__llgo2_panic_divide", "__llgo2_panic_wrap", "__llgo2_panic_shift",
			"__llgo2_panic_type_assert", "__llgo2_unsafe_string_check",
			"__llgo2_unsafe_slice_check":
			return true
		}
		return false
	}

	typeKind := func(pkg *hir.Package, tid hir.TypeID) hir.TypeKind {
		if int(tid) < len(pkg.Types) {
			return pkg.Types[tid].Kind
		}
		return hir.TypeInvalid
	}

	for i, c := range cands {
		nd := &nodes[i]
		nd.sym = c.sym
		if (c.fs.Flags & (hir.FlagMaySuspend | hir.FlagLoopPreempt)) != 0 {
			nd.maySP = true
			continue
		}
		body := c.decodeBody()
		if body == nil {
			nd.maySP = true
			continue
		}
		for _, loc := range body.Locals {
			if loc.Escapes {
				nd.maySP = true
				break
			}
		}
		if nd.maySP {
			continue
		}
		var checkExpr func(e *hir.Expr)
		var checkStmts func(stmts []hir.Stmt)
		checkExpr = func(e *hir.Expr) {
			if nd.maySP || e == nil || e.Kind == hir.ExprInvalid {
				return
			}
			switch e.Kind {
			case hir.ExprConstInt, hir.ExprConstFloat, hir.ExprConstBool,
				hir.ExprConstString, hir.ExprConstNil, hir.ExprConstComplex,
				hir.ExprLocal, hir.ExprGlobal, hir.ExprUnary, hir.ExprField,
				hir.ExprDeref, hir.ExprLen, hir.ExprCap, hir.ExprSlice,
				hir.ExprTuple, hir.ExprExtract, hir.ExprStrNextRune,
				hir.ExprCopy, hir.ExprUnsafeAdd, hir.ExprUnsafeSlice,
				hir.ExprUnsafeSliceData, hir.ExprUnsafeString,
				hir.ExprUnsafeStringData, hir.ExprRecover,
				hir.ExprMin, hir.ExprMax, hir.ExprComplex, hir.ExprReal,
				hir.ExprImag, hir.ExprPrintln:
				// Safe; recurse into sub-expressions.
			case hir.ExprPanic:
				// Panic diverges (never returns normally); unwrap interface boxing of the
				// panic payload while still checking any sub-expressions evaluated before panic.
				for j := range e.Args {
					arg := &e.Args[j]
					if arg.Kind == hir.ExprMakeIface && len(arg.Args) == 1 {
						checkExpr(&arg.Args[0])
					} else {
						checkExpr(arg)
					}
					if nd.maySP {
						return
					}
				}
				return
			case hir.ExprBinary:
				if e.Op == hir.BinAdd && typeKind(c.pkg, e.Type) == hir.TypeString {
					nd.maySP = true
					return
				}
				if (e.Op == hir.BinEq || e.Op == hir.BinNeq) && len(e.Args) >= 2 {
					k0 := typeKind(c.pkg, e.Args[0].Type)
					k1 := typeKind(c.pkg, e.Args[1].Type)
					if k0 == hir.TypeInterface || k1 == hir.TypeInterface ||
						k0 == hir.TypeStruct || k1 == hir.TypeStruct ||
						k0 == hir.TypeArray || k1 == hir.TypeArray {
						nd.maySP = true
						return
					}
				}
			case hir.ExprIndex:
				if len(e.Args) > 0 && typeKind(c.pkg, e.Args[0].Type) == hir.TypeMap {
					nd.maySP = true
					return
				}
			case hir.ExprConvert:
				dstK := typeKind(c.pkg, e.Type)
				var srcK hir.TypeKind
				if len(e.Args) > 0 {
					srcK = typeKind(c.pkg, e.Args[0].Type)
				}
				if dstK == hir.TypeInterface || srcK == hir.TypeInterface ||
					(dstK == hir.TypeString && srcK != hir.TypeString) ||
					(srcK == hir.TypeString && dstK != hir.TypeString) {
					nd.maySP = true
					return
				}
			case hir.ExprAddr:
				// Taking &T{...} heap-allocates; taking &local of a non-escaping local
				// (all locals were verified !Escapes above) is a pure stack OpAlloc.
				if len(e.Args) > 0 && e.Args[0].Kind == hir.ExprComposite {
					nd.maySP = true
					return
				}
			case hir.ExprClear:
				if len(e.Args) > 0 && typeKind(c.pkg, e.Args[0].Type) != hir.TypeSlice {
					nd.maySP = true
					return
				}
			case hir.ExprComposite:
				// Stack/register struct and array value composites do not allocate on the heap
				// (&T{...} is already rejected by ExprAddr above).
				ck := typeKind(c.pkg, e.Type)
				if ck != hir.TypeStruct && ck != hir.TypeArray {
					nd.maySP = true
					return
				}
			case hir.ExprCall:
				if int(e.FuncRef) < len(c.pkg.Funcs) {
					csym := c.pkg.Str(c.pkg.Funcs[e.FuncRef].Sym)
					if csym == "" {
						nd.maySP = true
						return
					}
					if !isKnownLeafSym(csym) {
						nd.directCalls = append(nd.directCalls, csym)
					}
				} else {
					nd.maySP = true
					return
				}
			case hir.ExprExtCall:
				csym := c.pkg.Str(e.ExtSym)
				if csym == "" {
					nd.maySP = true
					return
				}
				if !isKnownLeafSym(csym) {
					nd.directCalls = append(nd.directCalls, csym)
				}
			default:
				// ExprForeignCall, ExprBuiltin, ExprComposite, ExprNew, ExprMake,
				// ExprAppend, ExprAppendSpread, ExprClosure, ExprCallClosure,
				// ExprMakeIface, ExprIfaceCall, ExprDelete, ExprMapIndexOk,
				// ExprChanRecv*, ExprClose, ExprChanTry*, ExprTypeAssert, ExprMapIter*
				nd.maySP = true
				return
			}
			for j := range e.Args {
				checkExpr(&e.Args[j])
				if nd.maySP {
					return
				}
			}
		}
		var seenLabels map[hir.StrID]bool
		checkStmts = func(stmts []hir.Stmt) {
			for j := range stmts {
				if nd.maySP {
					return
				}
				st := &stmts[j]
				switch st.Kind {
				case hir.StmtNop, hir.StmtBreak, hir.StmtContinue:
				case hir.StmtAssign, hir.StmtReturn, hir.StmtExpr:
					checkExpr(&st.Expr)
				case hir.StmtAssignAddr:
					if st.Target.Kind == hir.ExprIndex && len(st.Target.Args) > 0 &&
						typeKind(c.pkg, st.Target.Args[0].Type) == hir.TypeMap {
						nd.maySP = true
						return
					}
					checkExpr(&st.Target)
					checkExpr(&st.Expr)
				case hir.StmtIf:
					checkExpr(&st.Cond)
					checkStmts(st.Body)
					checkStmts(st.ElseBody)
				case hir.StmtLabel:
					if seenLabels == nil {
						seenLabels = make(map[hir.StrID]bool, 4)
					}
					seenLabels[st.Label] = true
					checkStmts(st.Body)
				case hir.StmtGoto:
					// Forward-only gotos (e.g. switch lowering to sw.end/sw.case) form a DAG;
					// any jump to an already-seen label may form a goto-loop and needs a safepoint.
					if seenLabels[st.Label] {
						nd.maySP = true
						return
					}
				case hir.StmtSwitch:
					checkExpr(&st.Expr)
					if nd.maySP {
						return
					}
					if seenLabels[st.Label] {
						nd.maySP = true
						return
					}
					for _, sc := range st.SwitchCases {
						if seenLabels[sc.Label] {
							nd.maySP = true
							return
						}
					}
				default:
					// StmtFor, StmtDefer, StmtGo, StmtChanSend, StmtYield, StmtReallocLocal
					nd.maySP = true
					return
				}
			}
		}
		checkStmts(body.Stmts)
	}

	changed := true
	for changed {
		changed = false
		for i := range nodes {
			nd := &nodes[i]
			if nd.maySP {
				continue
			}
			for _, callee := range nd.directCalls {
				ci, ok := bySym[callee]
				if !ok || nodes[ci].maySP {
					nd.maySP = true
					changed = true
					break
				}
			}
		}
	}
	// Reject recursive cycles (direct or mutual) so every NoNormalSafepoint function
	// is guaranteed to execute a finite, loop-free, allocation-free DAG of operations.
	// color: 0 = unvisited, 1 = visiting (on stack), 2 = acyclic clean, 3 = reaches cycle.
	color := make([]uint8, len(nodes))
	var checkAcyclic func(i int) bool
	checkAcyclic = func(i int) bool {
		if nodes[i].maySP {
			color[i] = 3
			return false
		}
		switch color[i] {
		case 2:
			return true
		case 1, 3:
			return false
		}
		color[i] = 1
		for _, callee := range nodes[i].directCalls {
			ci, ok := bySym[callee]
			if !ok || !checkAcyclic(ci) {
				color[i] = 3
				nodes[i].maySP = true
				return false
			}
		}
		color[i] = 2
		return true
	}
	for i := range nodes {
		if !nodes[i].maySP && checkAcyclic(i) {
			out[nodes[i].sym] = true
		}
	}
}

func computePackageNoNormalSafepoint(reader *hir.Reader, keepFuncs map[hir.FuncID]bool) map[string]bool {
	if reader == nil || reader.Pkg == nil {
		return nil
	}
	var cands []escCandidate
	for i := range reader.Pkg.Funcs {
		fs := &reader.Pkg.Funcs[i]
		if keepFuncs != nil && !keepFuncs[fs.ID] {
			continue
		}
		if (fs.Flags&hir.FlagHasBody) == 0 || fs.BuiltinOp != directive.BuiltinNone {
			continue
		}
		sym := reader.Pkg.Str(fs.Sym)
		if sym == "" {
			continue
		}
		cands = append(cands, escCandidate{sym: sym, pkg: reader.Pkg, reader: reader, fs: fs})
	}
	if len(cands) == 0 {
		return nil
	}
	out := make(map[string]bool, len(cands))
	solveWholeProgramNoNormalSafepoint(cands, out)
	return out
}
