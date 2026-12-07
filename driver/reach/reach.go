// Package reach implements closed-world initializer purity analysis,
// demand-driven global initializer pruning, and package/symbol reachability
// over Unified HIR packages (analogous to llgo PR #3227 closed-link-pruning &
// initializer_reachability, extended with per-statement demand-driven init pruning).
//
// Pure-Go 1.20, zero external dependencies, zero mutable package-level state.
package reach

import (
	"strings"

	"github.com/xgo-dev/llgo2/hir"
)

// Report summarizes closed-world reachability across all packages in a build.
type Report struct {
	InitPure               map[string]bool                 // pkgPath -> true iff pkg.init has no un-deferred external side effects
	ReachablePkgs          map[string]bool                 // pkgPath -> true iff >=1 symbol or impure init is reachable
	ReachableInits         map[string]bool                 // pkgPath -> true iff pkg.init MUST be called from entry.o
	ReachableFuncs         map[string]map[hir.FuncID]bool  // pkgPath -> reachable FuncIDs (nil means keep all funcs)
	ReachableVTables       map[string]map[int]bool         // pkgPath -> reachable VTable indices
	PrunedInitStmts        map[string]map[int]bool         // pkgPath -> top-level pkg.init stmt indices pruned as dead
	UsesReflect            bool                            // true if reflect/reflectlite is reachable
	UsesDynamicIfaceAssert bool                            // true if a non-empty interface type assertion is reachable
	UsesAlloc              bool                            // true if heap allocation / GC may occur
	UsesConcurrency        bool                            // true if goroutines, channels, sync, timers, or netpoll may be used
	UsesArgs               bool                            // true if os.Args / executablePath / SIGPIPE init may be used
	UsesPanic              bool                            // true if panic / recover / defer / bounds / nil-deref / runtime fault may occur
}

// NeedsAllMethodTables reports whether concrete-to-interface vtables must emit
// full reflection method tables (AllMethodNames/AllMethodSyms).
func (r *Report) NeedsAllMethodTables() bool {
	return r.UsesReflect || r.UsesDynamicIfaceAssert
}

// RuntimeInitFlags encodes Stage 4 tiered runtime init flags matching backend.Runtime*.
func (r *Report) RuntimeInitFlags() uint8 {
	flags := uint8(1 << 0) // backend.RuntimeInitPruned
	if r.UsesAlloc || r.UsesConcurrency || r.UsesPanic || r.UsesReflect || len(r.ReachableInits) > 0 {
		flags |= 1 << 1 // backend.RuntimeUsesAlloc
	}
	if r.UsesConcurrency {
		flags |= 1 << 2 // backend.RuntimeUsesConcurrency
	}
	if r.UsesArgs {
		flags |= 1 << 3 // backend.RuntimeUsesArgs
	}
	if r.UsesPanic || r.UsesConcurrency || r.UsesReflect {
		flags |= 1 << 4 // backend.RuntimeUsesPanic
	}
	return flags
}

type funcKey struct {
	pkg string
	fid hir.FuncID
}

type deferredInitStmt struct {
	pkg     string
	stmtIdx int
}

type initStmtClass uint8

const (
	initStmtImpure initStmtClass = iota
	initStmtPkgLocal
	initStmtDeferred
)

// IsInitPure reports whether r's package initializer (pkg.init) only touches
// package-local globals/allocations and invokes no external side-effecting calls.
func IsInitPure(r *hir.Reader) bool {
	if r == nil || r.Pkg == nil || !r.Pkg.HasInit {
		return true
	}
	initSym := r.Pkg.Path + ".init"
	initID := hir.FuncID(0)
	found := false
	for i := range r.Pkg.Funcs {
		fs := &r.Pkg.Funcs[i]
		if r.Pkg.Str(fs.Sym) == initSym || r.Pkg.Str(fs.Name) == "init" {
			initID = fs.ID
			found = true
			break
		}
	}
	if !found {
		return true
	}
	visited := make(map[hir.FuncID]bool)
	return isLocalFuncPure(r, initID, visited)
}

func isLocalFuncPure(r *hir.Reader, fid hir.FuncID, visited map[hir.FuncID]bool) bool {
	if visited[fid] {
		return true
	}
	visited[fid] = true
	if int(fid) >= len(r.Pkg.Funcs) {
		return false
	}
	fs := &r.Pkg.Funcs[fid]
	if (fs.Flags & hir.FlagHasBody) == 0 {
		return false
	}
	body, err := r.DecodeBody(fid)
	if err != nil || body == nil {
		return false
	}
	return areStmtsPure(r, body.Stmts, visited)
}

func areStmtsPure(r *hir.Reader, stmts []hir.Stmt, visited map[hir.FuncID]bool) bool {
	for i := range stmts {
		st := &stmts[i]
		switch st.Kind {
		case hir.StmtGo, hir.StmtDefer, hir.StmtChanSend, hir.StmtYield:
			return false
		case hir.StmtAssignAddr:
			if writesExternalGlobal(r, &st.Target) {
				return false
			}
			if !isExprPure(r, &st.Target, visited) || !isExprPure(r, &st.Expr, visited) {
				return false
			}
		default:
			if !isExprPure(r, &st.Target, visited) ||
				!isExprPure(r, &st.Expr, visited) ||
				!isExprPure(r, &st.Cond, visited) {
				return false
			}
		}
		if !areStmtsPure(r, st.Body, visited) ||
			!areStmtsPure(r, st.ElseBody, visited) ||
			!areStmtsPure(r, st.Post, visited) {
			return false
		}
	}
	return true
}

func writesExternalGlobal(r *hir.Reader, e *hir.Expr) bool {
	switch e.Kind {
	case hir.ExprGlobal:
		if e.ExtSym != 0 {
			sym := r.Pkg.Str(e.ExtSym)
			return !strings.HasPrefix(sym, r.Pkg.Path+".")
		}
		idx := int(e.FieldIdx)
		if idx >= 0 && idx < len(r.Pkg.Globals) {
			return r.Pkg.Globals[idx].Extern
		}
		return true
	case hir.ExprField, hir.ExprIndex, hir.ExprDeref:
		if len(e.Args) > 0 {
			return writesExternalGlobal(r, &e.Args[0])
		}
	}
	return false
}

func isExprPure(r *hir.Reader, e *hir.Expr, visited map[hir.FuncID]bool) bool {
	if e == nil || e.Kind == hir.ExprInvalid {
		return true
	}
	switch e.Kind {
	case hir.ExprForeignCall, hir.ExprCallClosure, hir.ExprIfaceCall,
		hir.ExprPrintln, hir.ExprChanRecv, hir.ExprChanRecvOk,
		hir.ExprClose, hir.ExprChanTrySend, hir.ExprChanTryRecv,
		hir.ExprPanic, hir.ExprRecover:
		return false
	case hir.ExprExtCall:
		sym := r.Pkg.Str(e.ExtSym)
		if !isKnownAllocPureFunc(sym) && !isKnownPkgLocalPureFunc(sym) {
			return false
		}
	case hir.ExprCall:
		if !isLocalFuncPure(r, e.FuncRef, visited) {
			return false
		}
	}
	for i := range e.Args {
		if !isExprPure(r, &e.Args[i], visited) {
			return false
		}
	}
	return true
}

func isKnownAllocPureFunc(sym string) bool {
	if strings.HasPrefix(sym, "__llgo2_alloc") ||
		strings.HasPrefix(sym, "__llgo2_slice_") ||
		strings.HasPrefix(sym, "runtime.makemap") ||
		strings.HasPrefix(sym, "runtime.mapaccess") ||
		strings.HasPrefix(sym, "runtime.mapassign") ||
		strings.HasPrefix(sym, "runtime.mapdelete") ||
		strings.HasPrefix(sym, "runtime.mapclear") ||
		strings.HasPrefix(sym, "__llgo2_str_") ||
		strings.HasPrefix(sym, "__llgo2_make_") {
		return true
	}
	switch sym {
	case "errors.New",
		"internal/godebug.New",
		"crypto/internal/fips140deps/godebug.New",
		"crypto/internal/fips140deps/godebug.Value",
		"internal/godebug.(*Setting).Value",
		"sync.OnceFunc",
		"sync.OnceValue",
		"sync.OnceValues",
		"crypto/internal/fips140.RecordApproved":
		return true
	}
	if strings.HasPrefix(sym, "sync.OnceValue[") ||
		strings.HasPrefix(sym, "sync.OnceValues[") ||
		strings.HasPrefix(sym, "reflect.TypeFor[") ||
		sym == "reflect.TypeOf" {
		return true
	}
	return false
}

func isKnownPkgLocalPureFunc(sym string) bool {
	switch sym {
	case "crypto/internal/fips140.CAST",
		"crypto/internal/fips140.PCT",
		"crypto/internal/fips140.RecordApproved":
		return true
	}
	return false
}

// knownRegistrarTarget maps well-known stdlib registration functions to the
// single global registry variable they populate. If no reachable code reads
// that registry variable, the registration call in pkg.init is a dead store.
func knownRegistrarTarget(sym string) (string, bool) {
	switch sym {
	case "crypto.RegisterHash":
		return "crypto.hashes", true
	case "crypto/internal/impl.Register":
		return "crypto/internal/impl.allImplementations", true
	case "image.RegisterFormat":
		return "image.atomicFormats", true
	}
	return "", false
}

// stmtRegistrarTarget checks whether st only performs package-local pure operations
// and one or more calls to a single known stdlib registrar (e.g. crypto.RegisterHash
// or `if cpu.ARM64 { crypto/internal/impl.Register(...) }`). Returns that registrar's
// backing registry global symbol if so.
func stmtRegistrarTarget(pkgPath string, r *hir.Reader, st *hir.Stmt, pa *pureAnalyzer) (string, bool) {
	if st == nil {
		return "", false
	}
	var regGlobal string
	var walk func(s *hir.Stmt) bool
	walk = func(s *hir.Stmt) bool {
		if s == nil {
			return true
		}
		switch s.Kind {
		case hir.StmtNop:
			return true
		case hir.StmtExpr:
			if s.Expr.Kind == hir.ExprExtCall || s.Expr.Kind == hir.ExprCall {
				var calleeSym string
				if s.Expr.Kind == hir.ExprExtCall {
					calleeSym = r.Pkg.Str(s.Expr.ExtSym)
				} else if int(s.Expr.FuncRef) < len(r.Pkg.Funcs) {
					calleeSym = r.Pkg.Str(r.Pkg.Funcs[s.Expr.FuncRef].Sym)
				}
				if target, ok := knownRegistrarTarget(calleeSym); ok {
					for ai := range s.Expr.Args {
						if !pa.isExprAllocPure(pkgPath, r, nil, &s.Expr.Args[ai], make(map[funcKey]bool)) {
							return false
						}
					}
					if regGlobal == "" {
						regGlobal = target
					} else if regGlobal != target {
						return false
					}
					return true
				}
			}
			return pa.isStmtPkgLocalPure(pkgPath, r, s, make(map[funcKey]bool))
		case hir.StmtIf:
			if !pa.isExprPkgLocalPure(pkgPath, r, &s.Cond, make(map[funcKey]bool)) {
				return false
			}
			for i := range s.Body {
				if !walk(&s.Body[i]) {
					return false
				}
			}
			for i := range s.ElseBody {
				if !walk(&s.ElseBody[i]) {
					return false
				}
			}
			return true
		default:
			return pa.isStmtPkgLocalPure(pkgPath, r, s, make(map[funcKey]bool))
		}
	}
	if !walk(st) || regGlobal == "" {
		return "", false
	}
	return regGlobal, true
}

// pureAnalyzer performs cross-package allocation-purity and package-local
// purity analysis over Unified HIR bodies.
type pureAnalyzer struct {
	readers    map[string]*hir.Reader
	funcBySym  map[string]funcKey
	allocMemo  map[funcKey]bool
	argMutMemo map[funcKey]bool
	localMemo  map[funcKey]bool
}

func newPureAnalyzer(readers map[string]*hir.Reader, funcBySym map[string]funcKey) *pureAnalyzer {
	return &pureAnalyzer{
		readers:    readers,
		funcBySym:  funcBySym,
		allocMemo:  make(map[funcKey]bool),
		argMutMemo: make(map[funcKey]bool),
		localMemo:  make(map[funcKey]bool),
	}
}

// isFuncArgMutPure reports whether fk never touches any package global variable
// and never performs external side effects (I/O, panics, goroutines, channels,
// indirect calls), only reading/mutating its own locals, freshly allocated heap
// values, and pointers passed in via its parameters (e.g. new(big.Int).SetInt64(1),
// new(field.Element).One()). Safe in allocation-pure global initializers whenever
// every non-scalar argument at the call site is freshly allocated.
func (pa *pureAnalyzer) isFuncArgMutPure(fk funcKey, visiting map[funcKey]bool) bool {
	if res, ok := pa.argMutMemo[fk]; ok {
		return res
	}
	if visiting[fk] {
		return true
	}
	r := pa.readers[fk.pkg]
	if r == nil || r.Pkg == nil || int(fk.fid) >= len(r.Pkg.Funcs) {
		return false
	}
	fs := &r.Pkg.Funcs[fk.fid]
	sym := r.Pkg.Str(fs.Sym)
	if isKnownAllocPureFunc(sym) {
		pa.argMutMemo[fk] = true
		return true
	}
	if (fs.Flags & hir.FlagHasBody) == 0 {
		if realFK, ok := pa.funcBySym[sym]; ok && realFK != fk {
			return pa.isFuncArgMutPure(realFK, visiting)
		}
		pa.argMutMemo[fk] = false
		return false
	}
	body, err := r.DecodeBody(fk.fid)
	if err != nil || body == nil {
		pa.argMutMemo[fk] = false
		return false
	}
	visiting[fk] = true
	pure := pa.areStmtsArgMutPure(fk.pkg, r, body.Stmts, visiting)
	delete(visiting, fk)
	if len(visiting) == 0 || !pure {
		pa.argMutMemo[fk] = pure
	}
	return pure
}

func (pa *pureAnalyzer) areStmtsArgMutPure(pkgPath string, r *hir.Reader, stmts []hir.Stmt, visiting map[funcKey]bool) bool {
	for i := range stmts {
		st := &stmts[i]
		switch st.Kind {
		case hir.StmtGo, hir.StmtDefer, hir.StmtChanSend, hir.StmtYield:
			return false
		case hir.StmtAssignAddr:
			if exprReferencesGlobal(&st.Target) ||
				!pa.isExprArgMutPure(pkgPath, r, &st.Target, visiting) ||
				!pa.isExprArgMutPure(pkgPath, r, &st.Expr, visiting) {
				return false
			}
		default:
			if !pa.isExprArgMutPure(pkgPath, r, &st.Target, visiting) ||
				!pa.isExprArgMutPure(pkgPath, r, &st.Expr, visiting) ||
				!pa.isExprArgMutPure(pkgPath, r, &st.Cond, visiting) {
				return false
			}
		}
		if !pa.areStmtsArgMutPure(pkgPath, r, st.Body, visiting) ||
			!pa.areStmtsArgMutPure(pkgPath, r, st.ElseBody, visiting) ||
			!pa.areStmtsArgMutPure(pkgPath, r, st.Post, visiting) {
			return false
		}
	}
	return true
}

func exprReferencesGlobal(e *hir.Expr) bool {
	if e == nil || e.Kind == hir.ExprInvalid {
		return false
	}
	if e.Kind == hir.ExprGlobal {
		return true
	}
	for i := range e.Args {
		if exprReferencesGlobal(&e.Args[i]) {
			return true
		}
	}
	return false
}

func (pa *pureAnalyzer) isExprArgMutPure(pkgPath string, r *hir.Reader, e *hir.Expr, visiting map[funcKey]bool) bool {
	if e == nil || e.Kind == hir.ExprInvalid {
		return true
	}
	switch e.Kind {
	case hir.ExprGlobal:
		// Allow reading pointer-free global constants/tables (e.g. lookup arrays,
		// scalar flags); writing to or taking the address of a global is rejected
		// in StmtAssignAddr and ExprAddr.
		if int(e.Type) < len(r.Pkg.Types) && !r.Pkg.Types[e.Type].HasPointers {
			return true
		}
		return false
	case hir.ExprDeref:
		// Allow reading a pointer-free value through a global pointer (e.g. *feZero,
		// *feOne in crypto/internal/fips140/edwards25519/field): returns plain bits only.
		if len(e.Args) == 1 && e.Args[0].Kind == hir.ExprGlobal &&
			int(e.Type) < len(r.Pkg.Types) && !r.Pkg.Types[e.Type].HasPointers {
			return true
		}
	case hir.ExprAddr:
		if exprReferencesGlobal(e) {
			return false
		}
	case hir.ExprForeignCall, hir.ExprCallClosure, hir.ExprIfaceCall,
		hir.ExprPrintln, hir.ExprChanRecv, hir.ExprChanRecvOk,
		hir.ExprClose, hir.ExprChanTrySend, hir.ExprChanTryRecv,
		hir.ExprPanic, hir.ExprRecover,
		hir.ExprDelete:
		return false
	case hir.ExprExtCall:
		sym := r.Pkg.Str(e.ExtSym)
		if !isKnownAllocPureFunc(sym) {
			fk, ok := pa.funcBySym[sym]
			if !ok || !pa.isFuncArgMutPure(fk, visiting) {
				return false
			}
		}
	case hir.ExprCall:
		if !pa.isFuncArgMutPure(funcKey{pkg: pkgPath, fid: e.FuncRef}, visiting) {
			return false
		}
	}
	for i := range e.Args {
		if !pa.isExprArgMutPure(pkgPath, r, &e.Args[i], visiting) {
			return false
		}
	}
	return true
}

func isScalarTypeKind(k hir.TypeKind) bool {
	switch k {
	case hir.TypeBool, hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr,
		hir.TypeFloat32, hir.TypeFloat64, hir.TypeComplex64, hir.TypeComplex128, hir.TypeString:
		return true
	}
	return false
}

// isFreshOrScalarArg reports whether e cannot alias any pre-existing mutable global memory
// (it is either a value of scalar/string type, or a freshly allocated object/literal/local array slice).
func (pa *pureAnalyzer) isFreshOrScalarArg(pkgPath string, r *hir.Reader, body *hir.FuncBody, e *hir.Expr, visiting map[funcKey]bool) bool {
	if e == nil || e.Kind == hir.ExprInvalid {
		return true
	}
	if int(e.Type) < len(r.Pkg.Types) && isScalarTypeKind(r.Pkg.Types[e.Type].Kind) {
		return pa.isExprAllocPure(pkgPath, r, body, e, visiting)
	}
	isNonParamLocal := func(le *hir.Expr, requireArray bool) bool {
		if body == nil || le == nil || le.Kind != hir.ExprLocal {
			return false
		}
		idx := int(le.LocalIdx)
		if idx < 0 || idx >= len(body.Locals) || body.Locals[idx].IsParam {
			return false
		}
		if requireArray {
			lt := body.Locals[idx].Type
			if int(lt) >= len(r.Pkg.Types) || r.Pkg.Types[lt].Kind != hir.TypeArray {
				return false
			}
		}
		return true
	}
	switch e.Kind {
	case hir.ExprConstInt, hir.ExprConstFloat, hir.ExprConstBool,
		hir.ExprConstString, hir.ExprConstNil, hir.ExprConstComplex,
		hir.ExprNew, hir.ExprMake, hir.ExprComposite:
		return pa.isExprAllocPure(pkgPath, r, body, e, visiting)
	case hir.ExprAddr:
		if len(e.Args) == 1 && (e.Args[0].Kind == hir.ExprComposite || isNonParamLocal(&e.Args[0], false)) {
			return pa.isExprAllocPure(pkgPath, r, body, e, visiting)
		}
		return false
	case hir.ExprSlice:
		if len(e.Args) >= 1 {
			base := &e.Args[0]
			if base.Kind == hir.ExprAddr && len(base.Args) == 1 {
				base = &base.Args[0]
			}
			if isNonParamLocal(base, true) {
				return pa.isExprAllocPure(pkgPath, r, body, e, visiting)
			}
		}
		return false
	case hir.ExprCall, hir.ExprExtCall:
		return pa.isExprAllocPure(pkgPath, r, body, e, visiting)
	}
	return false
}

func (pa *pureAnalyzer) isFuncAllocPure(fk funcKey, visiting map[funcKey]bool) bool {
	if res, ok := pa.allocMemo[fk]; ok {
		return res
	}
	if visiting[fk] {
		return true
	}
	r := pa.readers[fk.pkg]
	if r == nil || r.Pkg == nil || int(fk.fid) >= len(r.Pkg.Funcs) {
		return false
	}
	fs := &r.Pkg.Funcs[fk.fid]
	sym := r.Pkg.Str(fs.Sym)
	if isKnownAllocPureFunc(sym) {
		pa.allocMemo[fk] = true
		return true
	}
	if (fs.Flags & hir.FlagHasBody) == 0 {
		if realFK, ok := pa.funcBySym[sym]; ok && realFK != fk {
			return pa.isFuncAllocPure(realFK, visiting)
		}
		pa.allocMemo[fk] = false
		return false
	}
	body, err := r.DecodeBody(fk.fid)
	if err != nil || body == nil {
		pa.allocMemo[fk] = false
		return false
	}
	visiting[fk] = true
	pure := pa.areStmtsAllocPure(fk.pkg, r, fs, body, body.Stmts, visiting)
	delete(visiting, fk)
	if len(visiting) == 0 || !pure {
		pa.allocMemo[fk] = pure
	}
	return pure
}

func (pa *pureAnalyzer) areStmtsAllocPure(pkgPath string, r *hir.Reader, fs *hir.FuncSummary, body *hir.FuncBody, stmts []hir.Stmt, visiting map[funcKey]bool) bool {
	for i := range stmts {
		st := &stmts[i]
		switch st.Kind {
		case hir.StmtGo, hir.StmtDefer, hir.StmtChanSend, hir.StmtYield:
			return false
		case hir.StmtAssignAddr:
			// An allocation-pure helper must never write to globals or mutate
			// caller memory through pointers/dereferences.
			if !writesOnlyLocalValue(r, fs, &st.Target) {
				return false
			}
			if !pa.isExprAllocPure(pkgPath, r, body, &st.Target, visiting) ||
				!pa.isExprAllocPure(pkgPath, r, body, &st.Expr, visiting) {
				return false
			}
		default:
			if !pa.isExprAllocPure(pkgPath, r, body, &st.Target, visiting) ||
				!pa.isExprAllocPure(pkgPath, r, body, &st.Expr, visiting) ||
				!pa.isExprAllocPure(pkgPath, r, body, &st.Cond, visiting) {
				return false
			}
		}
		if !pa.areStmtsAllocPure(pkgPath, r, fs, body, st.Body, visiting) ||
			!pa.areStmtsAllocPure(pkgPath, r, fs, body, st.ElseBody, visiting) ||
			!pa.areStmtsAllocPure(pkgPath, r, fs, body, st.Post, visiting) {
			return false
		}
	}
	return true
}

func writesOnlyLocalValue(r *hir.Reader, fs *hir.FuncSummary, target *hir.Expr) bool {
	if target == nil {
		return false
	}
	switch target.Kind {
	case hir.ExprLocal:
		// Value-typed local slot inside this function (not mutating through a pointer).
		return true
	case hir.ExprField:
		if len(target.Args) == 0 {
			return false
		}
		base := &target.Args[0]
		// Reject pointer auto-deref (e.g. p.field = x where p is a pointer param/local).
		if int(base.Type) < len(r.Pkg.Types) && r.Pkg.Types[base.Type].Kind == hir.TypePointer {
			return false
		}
		return writesOnlyLocalValue(r, fs, base)
	case hir.ExprIndex:
		if len(target.Args) == 0 {
			return false
		}
		base := &target.Args[0]
		if int(base.Type) < len(r.Pkg.Types) && r.Pkg.Types[base.Type].Kind == hir.TypeArray {
			return writesOnlyLocalValue(r, fs, base)
		}
		return false
	default:
		return false
	}
}

func (pa *pureAnalyzer) isExprAllocPure(pkgPath string, r *hir.Reader, body *hir.FuncBody, e *hir.Expr, visiting map[funcKey]bool) bool {
	if e == nil || e.Kind == hir.ExprInvalid {
		return true
	}
	switch e.Kind {
	case hir.ExprForeignCall, hir.ExprCallClosure, hir.ExprIfaceCall,
		hir.ExprPrintln, hir.ExprChanRecv, hir.ExprChanRecvOk,
		hir.ExprClose, hir.ExprChanTrySend, hir.ExprChanTryRecv,
		hir.ExprPanic, hir.ExprRecover,
		hir.ExprDelete, hir.ExprClear, hir.ExprCopy:
		return false
	case hir.ExprExtCall:
		sym := r.Pkg.Str(e.ExtSym)
		if !isKnownAllocPureFunc(sym) {
			fk, ok := pa.funcBySym[sym]
			if !ok {
				return false
			}
			if !pa.isFuncAllocPure(fk, visiting) {
				if !pa.isFuncArgMutPure(fk, make(map[funcKey]bool)) {
					return false
				}
				for i := range e.Args {
					if !pa.isFreshOrScalarArg(pkgPath, r, body, &e.Args[i], visiting) {
						return false
					}
				}
				return true
			}
		}
	case hir.ExprCall:
		fk := funcKey{pkg: pkgPath, fid: e.FuncRef}
		if !pa.isFuncAllocPure(fk, visiting) {
			if !pa.isFuncArgMutPure(fk, make(map[funcKey]bool)) {
				return false
			}
			for i := range e.Args {
				if !pa.isFreshOrScalarArg(pkgPath, r, body, &e.Args[i], visiting) {
					return false
				}
			}
			return true
		}
	}
	for i := range e.Args {
		if !pa.isExprAllocPure(pkgPath, r, body, &e.Args[i], visiting) {
			return false
		}
	}
	return true
}

func (pa *pureAnalyzer) isFuncPkgLocalPure(fk funcKey, visiting map[funcKey]bool) bool {
	if res, ok := pa.localMemo[fk]; ok {
		return res
	}
	if pa.isFuncAllocPure(fk, make(map[funcKey]bool)) {
		pa.localMemo[fk] = true
		return true
	}
	if visiting[fk] {
		return true
	}
	r := pa.readers[fk.pkg]
	if r == nil || r.Pkg == nil || int(fk.fid) >= len(r.Pkg.Funcs) {
		return false
	}
	fs := &r.Pkg.Funcs[fk.fid]
	sym := r.Pkg.Str(fs.Sym)
	if isKnownPkgLocalPureFunc(sym) {
		pa.localMemo[fk] = true
		return true
	}
	if (fs.Flags & hir.FlagHasBody) == 0 {
		pa.localMemo[fk] = false
		return false
	}
	body, err := r.DecodeBody(fk.fid)
	if err != nil || body == nil {
		pa.localMemo[fk] = false
		return false
	}
	visiting[fk] = true
	pure := true
	for i := range body.Stmts {
		if !pa.isStmtPkgLocalPure(fk.pkg, r, &body.Stmts[i], visiting) {
			pure = false
			break
		}
	}
	delete(visiting, fk)
	if len(visiting) == 0 || !pure {
		pa.localMemo[fk] = pure
	}
	return pure
}

func (pa *pureAnalyzer) isStmtPkgLocalPure(pkgPath string, r *hir.Reader, st *hir.Stmt, visiting map[funcKey]bool) bool {
	if st == nil {
		return true
	}
	switch st.Kind {
	case hir.StmtGo, hir.StmtDefer, hir.StmtChanSend, hir.StmtYield:
		return false
	case hir.StmtAssignAddr:
		if writesExternalGlobal(r, &st.Target) {
			return false
		}
		if !pa.isExprPkgLocalPure(pkgPath, r, &st.Target, visiting) ||
			!pa.isExprPkgLocalPure(pkgPath, r, &st.Expr, visiting) {
			return false
		}
	default:
		if !pa.isExprPkgLocalPure(pkgPath, r, &st.Target, visiting) ||
			!pa.isExprPkgLocalPure(pkgPath, r, &st.Expr, visiting) ||
			!pa.isExprPkgLocalPure(pkgPath, r, &st.Cond, visiting) {
			return false
		}
	}
	for i := range st.Body {
		if !pa.isStmtPkgLocalPure(pkgPath, r, &st.Body[i], visiting) {
			return false
		}
	}
	for i := range st.ElseBody {
		if !pa.isStmtPkgLocalPure(pkgPath, r, &st.ElseBody[i], visiting) {
			return false
		}
	}
	for i := range st.Post {
		if !pa.isStmtPkgLocalPure(pkgPath, r, &st.Post[i], visiting) {
			return false
		}
	}
	return true
}

func (pa *pureAnalyzer) isExprPkgLocalPure(pkgPath string, r *hir.Reader, e *hir.Expr, visiting map[funcKey]bool) bool {
	if e == nil || e.Kind == hir.ExprInvalid {
		return true
	}
	switch e.Kind {
	case hir.ExprForeignCall, hir.ExprCallClosure, hir.ExprIfaceCall,
		hir.ExprPrintln, hir.ExprChanRecv, hir.ExprChanRecvOk,
		hir.ExprClose, hir.ExprChanTrySend, hir.ExprChanTryRecv,
		hir.ExprPanic, hir.ExprRecover:
		return false
	case hir.ExprExtCall:
		sym := r.Pkg.Str(e.ExtSym)
		if !isKnownAllocPureFunc(sym) && !isKnownPkgLocalPureFunc(sym) {
			fk, ok := pa.funcBySym[sym]
			if !ok {
				return false
			}
			if fk.pkg == pkgPath {
				if !pa.isFuncPkgLocalPure(fk, visiting) {
					return false
				}
			} else if !pa.isFuncAllocPure(fk, make(map[funcKey]bool)) {
				if !pa.isFuncArgMutPure(fk, make(map[funcKey]bool)) {
					return false
				}
				for ai := range e.Args {
					a := &e.Args[ai]
					if pa.isFreshOrScalarArg(pkgPath, r, nil, a, make(map[funcKey]bool)) {
						continue
					}
					if a.Kind == hir.ExprGlobal && a.ExtSym == 0 {
						// Package-local global passed to an arg-mutating external helper
						// can only mutate this package's own state.
						continue
					}
					return false
				}
				return true
			}
		}
	case hir.ExprCall:
		if !pa.isFuncPkgLocalPure(funcKey{pkg: pkgPath, fid: e.FuncRef}, visiting) {
			return false
		}
	}
	for i := range e.Args {
		if !pa.isExprPkgLocalPure(pkgPath, r, &e.Args[i], visiting) {
			return false
		}
	}
	return true
}

func globalExprSym(r *hir.Reader, e *hir.Expr) string {
	if e == nil || e.Kind != hir.ExprGlobal {
		return ""
	}
	if e.ExtSym != 0 {
		return r.Pkg.Str(e.ExtSym)
	}
	idx := int(e.FieldIdx)
	if idx >= 0 && idx < len(r.Pkg.Globals) {
		return r.Pkg.Str(r.Pkg.Globals[idx].Sym)
	}
	return ""
}

// directGlobalTarget returns the canonical global symbol if target directly
// writes to a single global variable (or a non-pointer field of a global),
// without dereferencing any pointer.
func directGlobalTarget(r *hir.Reader, target *hir.Expr) (string, bool) {
	if target == nil {
		return "", false
	}
	switch target.Kind {
	case hir.ExprGlobal:
		sym := globalExprSym(r, target)
		return sym, sym != ""
	case hir.ExprField:
		if len(target.Args) == 0 {
			return "", false
		}
		base := &target.Args[0]
		if int(base.Type) < len(r.Pkg.Types) && r.Pkg.Types[base.Type].Kind == hir.TypePointer {
			return "", false
		}
		return directGlobalTarget(r, base)
	default:
		return "", false
	}
}

func stmtUsesLocal(st *hir.Stmt) bool {
	if st == nil {
		return false
	}
	if st.Kind == hir.StmtAssign {
		return true
	}
	if exprUsesLocal(&st.Target) || exprUsesLocal(&st.Expr) || exprUsesLocal(&st.Cond) {
		return true
	}
	for i := range st.Body {
		if stmtUsesLocal(&st.Body[i]) {
			return true
		}
	}
	for i := range st.ElseBody {
		if stmtUsesLocal(&st.ElseBody[i]) {
			return true
		}
	}
	for i := range st.Post {
		if stmtUsesLocal(&st.Post[i]) {
			return true
		}
	}
	return false
}

func exprUsesLocal(e *hir.Expr) bool {
	if e == nil || e.Kind == hir.ExprInvalid {
		return false
	}
	if e.Kind == hir.ExprLocal {
		return true
	}
	for i := range e.Args {
		if exprUsesLocal(&e.Args[i]) {
			return true
		}
	}
	return false
}

// Analyze performs closed-world reachability starting from entryPkg.main and
// all impure package initializers across readers, with demand-driven pruning of
// unused pure global variable initializers and pure single-target registrars.
// asmRefs maps any package containing Plan 9 .s files to the packages referenced
// by its assembly code.
func Analyze(entryPkg string, readers map[string]*hir.Reader, asmRefs map[string][]string) *Report {
	rep := &Report{
		InitPure:         make(map[string]bool, len(readers)),
		ReachablePkgs:    make(map[string]bool, len(readers)),
		ReachableInits:   make(map[string]bool, len(readers)),
		ReachableFuncs:   make(map[string]map[hir.FuncID]bool, len(readers)),
		ReachableVTables: make(map[string]map[int]bool, len(readers)),
		PrunedInitStmts:  make(map[string]map[int]bool),
	}

	funcBySym := make(map[string]funcKey)
	stubOwner := make(map[string]string)
	localFuncBySym := make(map[string]map[string]hir.FuncID, len(readers))
	globalOwner := make(map[string]string)
	initFuncByPkg := make(map[string]hir.FuncID)
	initBodyByPkg := make(map[string]*hir.FuncBody)

	for pkgPath, r := range readers {
		if r == nil || r.Pkg == nil {
			continue
		}
		lmap := make(map[string]hir.FuncID, len(r.Pkg.Funcs))
		for i := range r.Pkg.Funcs {
			fs := &r.Pkg.Funcs[i]
			sym := r.Pkg.Str(fs.Sym)
			if sym != "" {
				if (fs.Flags&hir.FlagHasBody) != 0 || (pkgPath == "simd/archsimd" && fs.LinkSymbol == 0) {
					lmap[sym] = fs.ID
					if _, exists := funcBySym[sym]; !exists || strings.HasPrefix(sym, r.Pkg.Path+".") {
						funcBySym[sym] = funcKey{pkg: pkgPath, fid: fs.ID}
					}
				} else if _, exists := stubOwner[sym]; !exists {
					stubOwner[sym] = pkgPath
				}
			}
			if r.Pkg.HasInit && (sym == r.Pkg.Path+".init" || sym == pkgPath+".init" || r.Pkg.Str(fs.Name) == "init") {
				initFuncByPkg[pkgPath] = fs.ID
				if (fs.Flags & hir.FlagHasBody) != 0 {
					if body, err := r.DecodeBody(fs.ID); err == nil && body != nil {
						initBodyByPkg[pkgPath] = body
					}
				}
			}
		}
		localFuncBySym[pkgPath] = lmap
		for i := range r.Pkg.Globals {
			g := &r.Pkg.Globals[i]
			if !g.Extern {
				sym := r.Pkg.Str(g.Sym)
				if sym != "" {
					globalOwner[sym] = pkgPath
				}
			}
		}
	}

	// Packages with Plan 9 .s files (or directly referenced by .s files) keep all
	// Go functions and all pkg.init statements intact so assembly CALL/JMP/DATA
	// references never lose a target.
	asmKeepAll := make(map[string]bool)
	for pkgPath, deps := range asmRefs {
		asmKeepAll[pkgPath] = true
		for _, d := range deps {
			asmKeepAll[d] = true
		}
	}

	// Cross-package purity & per-statement pkg.init classification.
	pa := newPureAnalyzer(readers, funcBySym)
	initClasses := make(map[string][]initStmtClass, len(initBodyByPkg))
	initStmtLive := make(map[string][]bool, len(initBodyByPkg))
	deferredByGlobal := make(map[string][]deferredInitStmt)

	for pkgPath, r := range readers {
		if r == nil || r.Pkg == nil || !r.Pkg.HasInit {
			rep.InitPure[pkgPath] = true
			continue
		}
		body := initBodyByPkg[pkgPath]
		if body == nil {
			rep.InitPure[pkgPath] = true
			continue
		}
		allowDefer := pkgPath != "runtime" && pkgPath != "internal/cpu" && !asmKeepAll[pkgPath]
		allowRegDefer := pkgPath != "runtime" && pkgPath != "internal/cpu"
		classes := make([]initStmtClass, len(body.Stmts))
		initStmtLive[pkgPath] = make([]bool, len(body.Stmts))
		hasImpure := false

		for i := range body.Stmts {
			st := &body.Stmts[i]
			if allowDefer && !stmtUsesLocal(st) {
				// Case 1a: pure global variable initializer (local or external global).
				if st.Kind == hir.StmtAssignAddr {
					if gSym, ok := directGlobalTarget(r, &st.Target); ok &&
						pa.isExprAllocPure(pkgPath, r, nil, &st.Expr, make(map[funcKey]bool)) {
						classes[i] = initStmtDeferred
						deferredByGlobal[gSym] = append(deferredByGlobal[gSym], deferredInitStmt{pkg: pkgPath, stmtIdx: i})
						continue
					}
				}
			}
			if allowRegDefer && !stmtUsesLocal(st) {
				// Case 1b: pure single-target stdlib registrar (e.g. crypto.RegisterHash,
				// crypto/internal/impl.Register), including guarded `if cpu.ARM64 { impl.Register(...) }`.
				// Safe even on asmKeepAll packages: if the package is ever reached, eagerAll
				// runs all init stmts; if the registry is ever read, deferredByGlobal wakes up the package.
				if regGlobal, ok := stmtRegistrarTarget(pkgPath, r, st, pa); ok {
					classes[i] = initStmtDeferred
					deferredByGlobal[regGlobal] = append(deferredByGlobal[regGlobal], deferredInitStmt{pkg: pkgPath, stmtIdx: i})
					continue
				}
			}
			// Case 2: package-local pure (e.g. fips140.CAST, pure local table setup).
			if pa.isStmtPkgLocalPure(pkgPath, r, st, make(map[funcKey]bool)) {
				classes[i] = initStmtPkgLocal
				continue
			}
			// Case 3: eager impure side effect.
			classes[i] = initStmtImpure
			hasImpure = true
		}
		initClasses[pkgPath] = classes
		rep.InitPure[pkgPath] = !hasImpure
	}

	visitedFns := make(map[funcKey]bool)
	var queue []funcKey
	var initStmtQueue []deferredInitStmt
	reachableGlobals := make(map[string]bool)

	enqueueFunc := func(fk funcKey) {
		if visitedFns[fk] {
			return
		}
		// Never enqueue pkg.init directly into the whole-body queue when it has
		// statement-level tracking; its live statements are scanned via initStmtQueue.
		if initFID, ok := initFuncByPkg[fk.pkg]; ok && fk.fid == initFID && initBodyByPkg[fk.pkg] != nil {
			visitedFns[fk] = true
			return
		}
		visitedFns[fk] = true
		queue = append(queue, fk)
	}

	// Track reachable vtables so if dynamic iface assert / reflect turns true mid-BFS,
	// we also enqueue AllMethodSyms of already-seen vtables.
	type vtRef struct {
		pkg string
		idx int
	}
	var seenVTs []vtRef
	vtSeenMap := make(map[vtRef]bool)
	enqueuedAllMethods := make(map[vtRef]bool)
	enqueuedReflectFields := make(map[vtRef]bool)
	var enqueueAllVTMethods func(vr vtRef)
	var markPkgReachable func(pkgPath string)

	activateInitStmt := func(pkgPath string, stmtIdx int) {
		live := initStmtLive[pkgPath]
		if stmtIdx < 0 || stmtIdx >= len(live) || live[stmtIdx] {
			return
		}
		live[stmtIdx] = true
		markPkgReachable(pkgPath)
		rep.ReachableInits[pkgPath] = true
		if fid, ok := initFuncByPkg[pkgPath]; ok {
			visitedFns[funcKey{pkg: pkgPath, fid: fid}] = true
		}
		initStmtQueue = append(initStmtQueue, deferredInitStmt{pkg: pkgPath, stmtIdx: stmtIdx})
	}

	markGlobalReachable := func(sym string) {
		if sym == "" || reachableGlobals[sym] {
			return
		}
		reachableGlobals[sym] = true
		if owner, ok := globalOwner[sym]; ok {
			markPkgReachable(owner)
		} else if owner := inferPkgOwner(sym, readers); owner != "" {
			markPkgReachable(owner)
		}
		for _, dis := range deferredByGlobal[sym] {
			activateInitStmt(dis.pkg, dis.stmtIdx)
		}
	}

	markPkgReachable = func(pkgPath string) {
		if pkgPath == "" || rep.ReachablePkgs[pkgPath] {
			return
		}
		rep.ReachablePkgs[pkgPath] = true
		switch pkgPath {
		case "runtime", "sync", "time", "net", "os/signal", "os/exec", "testing", "testing/synctest", "runtime/cgo", "runtime/pprof":
			rep.UsesConcurrency = true
			rep.UsesAlloc = true
			rep.UsesPanic = true
		}
		switch pkgPath {
		case "os", "flag", "syscall", "net", "runtime", "testing", "os/exec", "os/signal":
			rep.UsesArgs = true
			rep.UsesAlloc = true
			rep.UsesPanic = true
		}
		if pkgPath == "reflect" || pkgPath == "internal/reflectlite" || pkgPath == "internal/runtime/maps" {
			rep.UsesAlloc = true
			rep.UsesPanic = true
		}
		if pkgPath == "reflect" || pkgPath == "internal/reflectlite" {
			if !rep.UsesReflect {
				rep.UsesReflect = true
				for _, vr := range seenVTs {
					enqueueAllVTMethods(vr)
				}
			}
		}
		if pkgPath == "internal/cpu" {
			if fk, ok := funcBySym["internal/cpu.Initialize"]; ok {
				enqueueFunc(fk)
			}
		}
		if r := readers[pkgPath]; r != nil && r.Pkg != nil && r.Pkg.HasInit {
			if classes, ok := initClasses[pkgPath]; ok {
				// On asmKeepAll packages, local global inits are already classified
				// as initStmtPkgLocal (allowDefer=false) and run eagerly here. Keep
				// Case 1b external registrar calls (impl.Register / crypto.RegisterHash)
				// deferred so reaching one crypto package does not touch
				// impl.allImplementations and cascade-wake every unrelated crypto pkg.
				eagerAll := pkgPath == "runtime" || pkgPath == "internal/cpu"
				for i, cls := range classes {
					if eagerAll || cls != initStmtDeferred {
						activateInitStmt(pkgPath, i)
					}
				}
			} else {
				rep.ReachableInits[pkgPath] = true
				if fid, ok := initFuncByPkg[pkgPath]; ok {
					visitedFns[funcKey{pkg: pkgPath, fid: fid}] = true
				}
			}
		}
		// Any package with Plan 9 .s assembly may directly branch/call into
		// cross-package symbols (e.g. sync/atomic -> internal/runtime/atomic).
		for _, dep := range asmRefs[pkgPath] {
			markPkgReachable(dep)
		}
	}

	// Seed 1: entry package main() and any //go:wasmexport / //export functions.
	markPkgReachable(entryPkg)
	mainSym := entryPkg + ".main"
	if er := readers[entryPkg]; er != nil && er.Pkg != nil {
		if er.Pkg.Path != "" {
			mainSym = er.Pkg.Path + ".main"
		}
		for i := range er.Pkg.Funcs {
			fs := &er.Pkg.Funcs[i]
			if (fs.Flags & (hir.FlagWasmExport | hir.FlagExport)) != 0 {
				enqueueFunc(funcKey{pkg: entryPkg, fid: fs.ID})
			}
		}
	}
	if fk, ok := funcBySym[mainSym]; ok {
		enqueueFunc(fk)
	}
	// Seed 2: compiling-runtime packages with linkname/runtime bridges keep all
	// funcs alive through reachability (linker -dead_strip prunes unused code).
	for pkgPath, r := range readers {
		if r == nil || r.Pkg == nil || !hir.SeedAllFuncsInReach(pkgPath) {
			continue
		}
		markPkgReachable(pkgPath)
		for i := range r.Pkg.Funcs {
			enqueueFunc(funcKey{pkg: pkgPath, fid: r.Pkg.Funcs[i].ID})
		}
	}
	enqueueAllInPkg := func(pkgPath string) {
		r := readers[pkgPath]
		if r == nil || r.Pkg == nil {
			return
		}
		for i := range r.Pkg.Funcs {
			enqueueFunc(funcKey{pkg: pkgPath, fid: r.Pkg.Funcs[i].ID})
		}
		// Assembly may also reference any global in this package.
		for i := range r.Pkg.Globals {
			g := &r.Pkg.Globals[i]
			if !g.Extern {
				markGlobalReachable(r.Pkg.Str(g.Sym))
			}
		}
	}
	// Seed 3: every package with an eager impure init() must run,
	// and every cgo //export bridge (_cgoexp_*) is called externally from C!
	for pkgPath, r := range readers {
		if r == nil || r.Pkg == nil {
			continue
		}
		if r.Pkg.HasInit && !rep.InitPure[pkgPath] {
			markPkgReachable(pkgPath)
		}
		for i := range r.Pkg.Funcs {
			fs := &r.Pkg.Funcs[i]
			sym := r.Pkg.Str(fs.Sym)
			if strings.HasPrefix(sym, "_cgoexp_") ||
				(sym != "" && !strings.Contains(sym, ".") && (fs.Flags&hir.FlagHasBody) != 0) {
				markPkgReachable(pkgPath)
				enqueueFunc(funcKey{pkg: pkgPath, fid: fs.ID})
			}
		}
	}

	enqueueMappedSym := func(sym string) {
		if mapped := hir.MidwayArchStringSym(sym); mapped != "" {
			if fk, ok := funcBySym[mapped]; ok {
				markPkgReachable(fk.pkg)
				enqueueFunc(fk)
			}
		}
	}

	enqueueSymForPkg := func(curPkg, sym string) {
		if sym == "" {
			return
		}
		enqueueMappedSym(sym)
		if fid, ok := localFuncBySym[curPkg][sym]; ok {
			markPkgReachable(curPkg)
			enqueueFunc(funcKey{pkg: curPkg, fid: fid})
			return
		}
		if fk, ok := funcBySym[sym]; ok {
			markPkgReachable(fk.pkg)
			enqueueFunc(fk)
		}
	}

	// Per-package lazy index: elemTypeID -> []ptrTypeID and concreteTypeID -> []reflectOnlyVTIdx
	type pkgReflectIdx struct {
		ptrOf     map[hir.TypeID][]hir.TypeID
		reflVTsOf map[hir.TypeID][]int
	}
	pkgReflIndex := make(map[string]*pkgReflectIdx)
	getPkgReflIdx := func(pkgPath string, r *hir.Reader) *pkgReflectIdx {
		if idx, ok := pkgReflIndex[pkgPath]; ok {
			return idx
		}
		idx := &pkgReflectIdx{
			ptrOf:     make(map[hir.TypeID][]hir.TypeID),
			reflVTsOf: make(map[hir.TypeID][]int),
		}
		for tid, td := range r.Pkg.Types {
			if td.Kind == hir.TypePointer && td.Elem != 0 {
				idx.ptrOf[td.Elem] = append(idx.ptrOf[td.Elem], hir.TypeID(tid))
			}
		}
		for vi := range r.Pkg.VTables {
			vt := &r.Pkg.VTables[vi]
			if len(vt.Methods) == 0 && len(vt.AllMethodSyms) > 0 && vt.ConcreteType != 0 {
				idx.reflVTsOf[vt.ConcreteType] = append(idx.reflVTsOf[vt.ConcreteType], vi)
			}
		}
		pkgReflIndex[pkgPath] = idx
		return idx
	}

	enqueueAllVTMethods = func(vr vtRef) {
		r := readers[vr.pkg]
		if r == nil || r.Pkg == nil || vr.idx < 0 || vr.idx >= len(r.Pkg.VTables) {
			return
		}
		vt := &r.Pkg.VTables[vr.idx]
		if !enqueuedAllMethods[vr] {
			enqueuedAllMethods[vr] = true
			for _, ms := range vt.AllMethodSyms {
				enqueueSymForPkg(vr.pkg, r.Pkg.Str(ms))
			}
			for _, ds := range vt.AllMethodDirectSyms {
				if ds != 0 {
					enqueueSymForPkg(vr.pkg, r.Pkg.Str(ds))
				}
			}
		}
		// Only walk nested struct/element/pointer field reflect-only vtables when
		// package `reflect` is actually reachable (not merely dynamic iface asserts),
		// preserving tight dead-code pruning for non-reflect binaries (e.g. net/http ServeMux).
		if !rep.UsesReflect || enqueuedReflectFields[vr] {
			return
		}
		enqueuedReflectFields[vr] = true
		if vt.ConcreteType != 0 && int(vt.ConcreteType) < len(r.Pkg.Types) {
			pidx := getPkgReflIdx(vr.pkg, r)
			if len(pidx.reflVTsOf) > 0 {
				tvis := map[hir.TypeID]bool{vt.ConcreteType: true}
				tq := []hir.TypeID{vt.ConcreteType}
				for len(tq) > 0 {
					cur := tq[0]
					tq = tq[1:]
					for _, rvi := range pidx.reflVTsOf[cur] {
						rvr := vtRef{pkg: vr.pkg, idx: rvi}
						if !vtSeenMap[rvr] {
							vtSeenMap[rvr] = true
							seenVTs = append(seenVTs, rvr)
						}
						if !enqueuedAllMethods[rvr] || !enqueuedReflectFields[rvr] {
							enqueueAllVTMethods(rvr)
						}
					}
					if int(cur) >= len(r.Pkg.Types) {
						continue
					}
					td := &r.Pkg.Types[cur]
					pushT := func(nt hir.TypeID) {
						if nt != 0 && int(nt) < len(r.Pkg.Types) && !tvis[nt] {
							tvis[nt] = true
							tq = append(tq, nt)
						}
					}
					if td.Key != 0 {
						pushT(td.Key)
					}
					if td.Elem != 0 {
						pushT(td.Elem)
					}
					if td.Kind == hir.TypeStruct || td.Kind == hir.TypeVector {
						for _, f := range td.Fields {
							fn := r.Pkg.Str(f.Name)
							if !f.Embedded && (len(fn) == 0 || fn[0] < 'A' || fn[0] > 'Z') {
								continue
							}
							pushT(f.Type)
						}
					}
					for _, pt := range pidx.ptrOf[cur] {
						pushT(pt)
					}
				}
			}
		}
	}

	var scanExpr func(pkgPath string, r *hir.Reader, e *hir.Expr)
	var scanStmts func(pkgPath string, r *hir.Reader, stmts []hir.Stmt)

	scanExpr = func(pkgPath string, r *hir.Reader, e *hir.Expr) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		switch e.Kind {
		case hir.ExprCall:
			enqueueFunc(funcKey{pkg: pkgPath, fid: e.FuncRef})
			if int(e.FuncRef) < len(r.Pkg.Funcs) {
				enqueueMappedSym(r.Pkg.Str(r.Pkg.Funcs[e.FuncRef].Sym))
			}
		case hir.ExprForeignCall:
			enqueueFunc(funcKey{pkg: pkgPath, fid: e.FuncRef})
			sym := r.Pkg.Str(e.ExtSym)
			if sym == "" && int(e.FuncRef) < len(r.Pkg.Funcs) {
				fs := &r.Pkg.Funcs[e.FuncRef]
				if fs.LinkSymbol != 0 {
					sym = r.Pkg.Str(fs.LinkSymbol)
				} else {
					sym = r.Pkg.Str(fs.Sym)
				}
			}
			if sym != "write" && sym != "puts" && sym != "putchar" && !strings.HasPrefix(sym, "__llgo2_println_") {
				rep.UsesAlloc = true
				rep.UsesPanic = true
				if strings.HasPrefix(sym, "__llgo2_g_") || strings.HasPrefix(sym, "__llgo2_coro_") ||
					strings.HasPrefix(sym, "__llgo2_chan_") || strings.HasPrefix(sym, "__llgo2_sched_") ||
					strings.HasPrefix(sym, "__llgo2_sema") || strings.HasPrefix(sym, "__llgo2_timer_") ||
					strings.HasPrefix(sym, "__llgo2_netpoll") || strings.HasPrefix(sym, "__llgo2_gosched") ||
					strings.HasPrefix(sym, "__llgo2_enter") || strings.HasPrefix(sym, "__llgo2_synctest_") ||
					strings.HasPrefix(sym, "__llgo2_cgocall") || !strings.HasPrefix(sym, "__llgo2_") {
					rep.UsesConcurrency = true
				}
				if strings.HasPrefix(sym, "__llgo2_arg_") || strings.HasPrefix(sym, "__llgo2_env_") ||
					strings.HasPrefix(sym, "__llgo2_executable_path") || strings.HasPrefix(sym, "__llgo2_sigpipe") {
					rep.UsesArgs = true
				}
			}
		case hir.ExprClosure:
			rep.UsesAlloc = true
			if e.ExtSym != 0 {
				sym := r.Pkg.Str(e.ExtSym)
				enqueueMappedSym(sym)
				if fk, ok := funcBySym[sym]; ok {
					markPkgReachable(fk.pkg)
					enqueueFunc(fk)
				} else if owner := inferPkgOwner(sym, readers); owner != "" {
					markPkgReachable(owner)
				}
			} else {
				enqueueFunc(funcKey{pkg: pkgPath, fid: e.FuncRef})
			}
		case hir.ExprExtCall:
			sym := r.Pkg.Str(e.ExtSym)
			rep.UsesAlloc = true
			rep.UsesPanic = true
			enqueueMappedSym(sym)
			if fk, ok := funcBySym[sym]; ok {
				markPkgReachable(fk.pkg)
				enqueueFunc(fk)
			} else if owner, ok := stubOwner[sym]; ok {
				markPkgReachable(owner)
			} else if owner := inferPkgOwner(sym, readers); owner != "" {
				markPkgReachable(owner)
			}
		case hir.ExprChanRecv, hir.ExprChanRecvOk, hir.ExprClose, hir.ExprChanTrySend, hir.ExprChanTryRecv:
			rep.UsesConcurrency = true
			rep.UsesAlloc = true
			rep.UsesPanic = true
		case hir.ExprMake:
			rep.UsesAlloc = true
			rep.UsesPanic = true
			if int(e.Type) < len(r.Pkg.Types) && r.Pkg.Types[e.Type].Kind == hir.TypeChan {
				rep.UsesConcurrency = true
			}
		case hir.ExprNew, hir.ExprAppend, hir.ExprAppendSpread, hir.ExprMapIndexOk, hir.ExprMapIterInit, hir.ExprDelete, hir.ExprAddr:
			rep.UsesAlloc = true
			rep.UsesPanic = true
		case hir.ExprComposite:
			if int(e.Type) < len(r.Pkg.Types) {
				k := r.Pkg.Types[e.Type].Kind
				if k == hir.TypeSlice || k == hir.TypeMap {
					rep.UsesAlloc = true
					rep.UsesPanic = true
				}
			}
		case hir.ExprConvert:
			if int(e.Type) < len(r.Pkg.Types) {
				k := r.Pkg.Types[e.Type].Kind
				if k == hir.TypeString || k == hir.TypeSlice || k == hir.TypeInterface {
					rep.UsesAlloc = true
				}
			}
		case hir.ExprBinary:
			if e.Op == hir.BinDiv || e.Op == hir.BinRem {
				rep.UsesPanic = true
			} else if e.Op == hir.BinAdd && int(e.Type) < len(r.Pkg.Types) && r.Pkg.Types[e.Type].Kind == hir.TypeString {
				rep.UsesAlloc = true
			}
		case hir.ExprPanic, hir.ExprRecover, hir.ExprIndex, hir.ExprSlice, hir.ExprDeref,
			hir.ExprIfaceCall, hir.ExprCallClosure, hir.ExprUnsafeSlice, hir.ExprUnsafeString:
			rep.UsesPanic = true
		case hir.ExprGlobal:
			sym := globalExprSym(r, e)
			if sym != "" {
				if fk, ok := funcBySym[sym]; ok {
					markPkgReachable(fk.pkg)
					enqueueFunc(fk)
				} else {
					markGlobalReachable(sym)
				}
			}
		case hir.ExprMakeIface:
			rep.UsesAlloc = true
			rep.UsesPanic = true
			idx := int(e.IntVal)
			if idx == -3 {
				// Non-empty interface narrowing (e.g. net.Conn -> io.Reader) looks up
				// methods in concrete runtime method tables at runtime.
				if !rep.UsesDynamicIfaceAssert {
					rep.UsesDynamicIfaceAssert = true
					for _, vr := range seenVTs {
						enqueueAllVTMethods(vr)
					}
				}
			} else if idx >= 0 && idx < len(r.Pkg.VTables) {
				vr := vtRef{pkg: pkgPath, idx: idx}
				if !vtSeenMap[vr] {
					vtSeenMap[vr] = true
					seenVTs = append(seenVTs, vr)
				}
				vt := &r.Pkg.VTables[idx]
				for _, ms := range vt.Methods {
					enqueueSymForPkg(pkgPath, r.Pkg.Str(ms))
				}
				if rep.NeedsAllMethodTables() {
					enqueueAllVTMethods(vr)
				}
			}
		case hir.ExprTypeAssert:
			rep.UsesPanic = true
			// Non-empty interface type assertion (IntVal == -1) inspects runtime method tables.
			if e.IntVal == -1 {
				if !rep.UsesDynamicIfaceAssert {
					rep.UsesDynamicIfaceAssert = true
					for _, vr := range seenVTs {
						enqueueAllVTMethods(vr)
					}
				}
			}
		}
		for i := range e.Args {
			scanExpr(pkgPath, r, &e.Args[i])
		}
	}

	scanStmts = func(pkgPath string, r *hir.Reader, stmts []hir.Stmt) {
		for i := range stmts {
			st := &stmts[i]
			switch st.Kind {
			case hir.StmtGo, hir.StmtChanSend, hir.StmtYield:
				rep.UsesConcurrency = true
				rep.UsesAlloc = true
				rep.UsesPanic = true
			case hir.StmtDefer:
				rep.UsesPanic = true
				rep.UsesAlloc = true
			case hir.StmtReallocLocal:
				rep.UsesAlloc = true
			}
			scanExpr(pkgPath, r, &st.Target)
			scanExpr(pkgPath, r, &st.Expr)
			scanExpr(pkgPath, r, &st.Cond)
			scanStmts(pkgPath, r, st.Body)
			scanStmts(pkgPath, r, st.ElseBody)
			scanStmts(pkgPath, r, st.Post)
		}
	}

	asmEnqueued := make(map[string]bool)
	drainWork := func() {
		for len(queue) > 0 || len(initStmtQueue) > 0 {
			for len(initStmtQueue) > 0 {
				dis := initStmtQueue[0]
				initStmtQueue = initStmtQueue[1:]
				r := readers[dis.pkg]
				body := initBodyByPkg[dis.pkg]
				if r == nil || body == nil || dis.stmtIdx >= len(body.Stmts) {
					continue
				}
				st := &body.Stmts[dis.stmtIdx]
				scanExpr(dis.pkg, r, &st.Target)
				scanExpr(dis.pkg, r, &st.Expr)
				scanExpr(dis.pkg, r, &st.Cond)
				scanStmts(dis.pkg, r, st.Body)
				scanStmts(dis.pkg, r, st.ElseBody)
				scanStmts(dis.pkg, r, st.Post)
			}
			if len(queue) == 0 {
				break
			}
			fk := queue[0]
			queue = queue[1:]
			if asmKeepAll[fk.pkg] && !asmEnqueued[fk.pkg] {
				asmEnqueued[fk.pkg] = true
				enqueueAllInPkg(fk.pkg)
			}
			r := readers[fk.pkg]
			if r == nil || r.Pkg == nil || int(fk.fid) >= len(r.Pkg.Funcs) {
				continue
			}
			fs := &r.Pkg.Funcs[fk.fid]
			if (fs.Flags & hir.FlagHasBody) == 0 {
				// Bodyless //go:linkname stub (e.g. net.newUnixFile defined in os,
				// crypto/internal/fips140hash.sha3Unwrap defined in sha3): follow
				// through to the real body in funcBySym so it is never pruned!
				if sym := r.Pkg.Str(fs.Sym); sym != "" {
					if realFK, ok := funcBySym[sym]; ok && realFK != fk {
						markPkgReachable(realFK.pkg)
						enqueueFunc(realFK)
					} else if dot := strings.LastIndexByte(sym, '.'); dot > 0 {
						// Bodyless cross-package linkname targeting an assembly symbol
						// (e.g. sync -> runtime/internal/atomic.LoadAcquintptr in Go 1.22).
						if targetPkg := sym[:dot]; readers[targetPkg] != nil {
							markPkgReachable(targetPkg)
						}
					}
				}
				continue
			}
			body, err := r.DecodeBody(fk.fid)
			if err != nil || body == nil {
				continue
			}
			scanStmts(fk.pkg, r, body.Stmts)
		}
	}

	drainWork()
	// Ensure any reachable package with Plan 9 .s assembly has all its Go functions scanned
	// to a fixed point (in case scanning an asm package marks another asm package reachable).
	for {
		added := false
		for pkgPath := range rep.ReachablePkgs {
			if asmKeepAll[pkgPath] && !asmEnqueued[pkgPath] {
				asmEnqueued[pkgPath] = true
				enqueueAllInPkg(pkgPath)
				added = true
			}
		}
		if !added {
			break
		}
		drainWork()
	}

	// Record pruned top-level init statements for each reachable package whose
	// pkg.init is still alive (partial pruning).
	for pkgPath, live := range initStmtLive {
		if !rep.ReachableInits[pkgPath] {
			continue
		}
		var pruned map[int]bool
		for i, isLive := range live {
			if !isLive {
				if pruned == nil {
					pruned = make(map[int]bool)
				}
				pruned[i] = true
			}
		}
		if len(pruned) > 0 {
			rep.PrunedInitStmts[pkgPath] = pruned
		}
	}

	for fk := range visitedFns {
		m := rep.ReachableFuncs[fk.pkg]
		if m == nil {
			m = make(map[hir.FuncID]bool)
			rep.ReachableFuncs[fk.pkg] = m
		}
		m[fk.fid] = true
	}
	for _, vr := range seenVTs {
		m := rep.ReachableVTables[vr.pkg]
		if m == nil {
			m = make(map[int]bool)
			rep.ReachableVTables[vr.pkg] = m
		}
		m[vr.idx] = true
	}

	return rep
}

// ExtractAsmPkgRefs scans Plan 9 .s assembly sources for cross-package symbol
// references (`pkg·Sym` / `pkg∕sub·Sym`) and returns matching known package paths.
func ExtractAsmPkgRefs(asmSrcs []string, knownPkgs map[string]bool) []string {
	seen := make(map[string]bool)
	var out []string
	const middot = "·"
	for _, src := range asmSrcs {
		rest := src
		for {
			idx := strings.Index(rest, middot)
			if idx < 0 {
				break
			}
			// Walk backward from middot to extract the package path token.
			start := idx
			for start > 0 {
				c := rest[start-1]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
					c == '/' || c == '_' || c == '-' || c == '.' || c == '\xe2' || c == '\x88' || c == '\x95' {
					start--
				} else {
					break
				}
			}
			rawPkg := strings.ReplaceAll(rest[start:idx], "∕", "/")
			if rawPkg != "" && knownPkgs[rawPkg] && !seen[rawPkg] {
				seen[rawPkg] = true
				out = append(out, rawPkg)
			}
			rest = rest[idx+len(middot):]
		}
	}
	return out
}

func inferPkgOwner(sym string, readers map[string]*hir.Reader) string {
	// Symbols look like "unicode.ToUpper" or "bytes.(*Buffer).Write" or "internal/bytealg.IndexByte".
	dot := strings.IndexByte(sym, '.')
	if dot <= 0 {
		return ""
	}
	cand := sym[:dot]
	if _, ok := readers[cand]; ok {
		return cand
	}
	return ""
}
