package driver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/driver/reach"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/pass"
	"github.com/xgo-dev/llgo2/target"
)

const (
	maxCrossPkgInlineCost  = 120
	maxCrossPkgInlinesUnit = 544
	maxCrossPkgInlineDepth = 3
)

type inlineCandidate struct {
	pkgPath  string
	actionID string
	sym      string
	pkg      *hir.Package
	fs       *hir.FuncSummary
	body     *hir.FuncBody
}

// crossPkgInlineIndex is an immutable, concurrency-safe read-only index built
// once after Phase 2 reachability and shared across all parallel Phase 3 workers.
type escCandidate struct {
	sym  string
	pkg  *hir.Package
	fs   *hir.FuncSummary
	body *hir.FuncBody
}

type crossPkgInlineIndex struct {
	noEscapeMask         map[string]uint64
	retAliasMask         map[string]uint64
	envFieldNoEscapeMask map[string]uint64
	inlineables          map[string]*inlineCandidate
	fingerprint          string
}

func buildCrossPkgInlineIndex(
	readers map[string]*hir.Reader,
	actionIDs map[string]string,
	reachRep *reach.Report,
	scopePkgs map[string]bool,
) *crossPkgInlineIndex {
	idx := &crossPkgInlineIndex{
		noEscapeMask:         make(map[string]uint64),
		retAliasMask:         make(map[string]uint64),
		envFieldNoEscapeMask: make(map[string]uint64),
		inlineables:          make(map[string]*inlineCandidate),
	}
	pkgPaths := make([]string, 0, len(readers))
	for p := range readers {
		if reachRep != nil && !reachRep.ReachablePkgs[p] {
			continue
		}
		if scopePkgs != nil && !scopePkgs[p] {
			continue
		}
		pkgPaths = append(pkgPaths, p)
	}
	sort.Strings(pkgPaths)

	var escCands []escCandidate
	h := sha256.New()
	for _, pkgPath := range pkgPaths {
		r := readers[pkgPath]
		if r == nil || r.Pkg == nil {
			continue
		}
		keepFuncs := map[hir.FuncID]bool(nil)
		if reachRep != nil {
			keepFuncs = reachRep.ReachableFuncs[pkgPath]
		}
		for i := range r.Pkg.Funcs {
			fs := &r.Pkg.Funcs[i]
			if keepFuncs != nil && !keepFuncs[fs.ID] {
				continue
			}
			sym := r.Pkg.Str(fs.Sym)
			if sym == "" {
				continue
			}
			if (fs.Flags & hir.FlagNoEscape) != 0 {
				idx.noEscapeMask[sym] = ^uint64(0)
				if linkSym := r.Pkg.Str(fs.LinkSymbol); linkSym != "" {
					idx.noEscapeMask[linkSym] = ^uint64(0)
				}
			}
			if hir.SkipCrossPkgInline(pkgPath) {
				continue
			}
			if (fs.Flags & hir.FlagHasBody) == 0 {
				continue
			}
			if (fs.Flags & (hir.FlagIsInit | hir.FlagGeneric | hir.FlagVariadicC)) != 0 {
				continue
			}
			if fs.LinkNamespace != directive.LinkGo || fs.BuiltinOp != directive.BuiltinNone {
				continue
			}
			body, err := r.DecodeBody(fs.ID)
			if err != nil || body == nil {
				continue
			}
			escCands = append(escCands, escCandidate{sym: sym, pkg: r.Pkg, fs: fs, body: body})
			isEnvClosure := len(fs.ParamNames) > 0 && r.Pkg.Str(fs.ParamNames[0]) == ".env"
			// Register small safe non-suspending functions as cross-package inline candidates.
			// Regular functions use available_externally; generic instantiations ("[") use
			// linkonce_odr so LLVM can inline them freely and deduplicate if kept out-of-line.
			// Skip closures and synthetic wrappers ("$").
			if !isEnvClosure && fs.InlineCost > 0 && fs.InlineCost <= maxCrossPkgInlineCost &&
				!strings.Contains(sym, "$") &&
				(fs.Flags&(hir.FlagNoInline|hir.FlagMaySuspend)) == 0 &&
				isSafeCrossPkgInlineBody(r.Pkg, body) {
				if _, exists := idx.inlineables[sym]; !exists {
					idx.inlineables[sym] = &inlineCandidate{
						pkgPath:  pkgPath,
						actionID: actionIDs[pkgPath],
						sym:      sym,
						pkg:      r.Pkg,
						fs:       fs,
						body:     body,
					}
					fmt.Fprintf(h, "%s=%s;", sym, actionIDs[pkgPath])
				}
			}
		}
	}
	solveEscCandsNoEscape(escCands, idx.noEscapeMask, idx.retAliasMask, idx.envFieldNoEscapeMask)
	idx.fingerprint = hex.EncodeToString(h.Sum(nil))[:10]
	return idx
}

func collectHIRDirectCallees(pkg *hir.Package, body *hir.FuncBody) []string {
	if pkg == nil || body == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	var walkExpr func(e *hir.Expr)
	walkExpr = func(e *hir.Expr) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		switch e.Kind {
		case hir.ExprCall:
			if int(e.FuncRef) < len(pkg.Funcs) {
				if sym := pkg.Str(pkg.Funcs[e.FuncRef].Sym); sym != "" && !seen[sym] {
					seen[sym] = true
					out = append(out, sym)
				}
			}
		case hir.ExprExtCall:
			if e.ExtSym != 0 {
				if sym := pkg.Str(e.ExtSym); sym != "" && !seen[sym] {
					seen[sym] = true
					out = append(out, sym)
				}
			}
		case hir.ExprClosure:
			if int(e.FuncRef) < len(pkg.Funcs) {
				if sym := pkg.Str(pkg.Funcs[e.FuncRef].Sym); sym != "" && !seen[sym] {
					seen[sym] = true
					out = append(out, sym)
				}
			}
		}
		for i := range e.Args {
			walkExpr(&e.Args[i])
		}
	}
	var walkStmts func(stmts []hir.Stmt)
	walkStmts = func(stmts []hir.Stmt) {
		for i := range stmts {
			st := &stmts[i]
			walkExpr(&st.Target)
			walkExpr(&st.Expr)
			walkExpr(&st.Cond)
			walkStmts(st.Body)
			walkStmts(st.ElseBody)
			walkStmts(st.Post)
		}
	}
	walkStmts(body.Stmts)
	return out
}

func seedStdlibNoEscapeMasks(m map[string]uint64) {
	// Well-known stdlib/runtime synchronization & atomic calls that never retain
	// pointers to their receiver/arguments past return (needed because `runtime`
	// is excluded from cross-package inline scanning).
	allParams := []string{
		"sync.(*Mutex).Lock", "sync.(*Mutex).Unlock", "sync.(*Mutex).TryLock",
		"sync.(*RWMutex).RLock", "sync.(*RWMutex).RUnlock",
		"sync.(*RWMutex).Lock", "sync.(*RWMutex).Unlock",
		"sync.(*RWMutex).TryLock", "sync.(*RWMutex).TryRLock",
		"sync.(*WaitGroup).Add", "sync.(*WaitGroup).Done", "sync.(*WaitGroup).Wait",
		"sync.(*Once).Do", "sync.(*Once).doSlow",
		"internal/sync.(*Mutex).Lock", "internal/sync.(*Mutex).Unlock",
		"internal/sync.(*Mutex).TryLock", "internal/sync.(*Mutex).lockSlow", "internal/sync.(*Mutex).unlockSlow",
		"context.(*cancelCtx).Err",
		"runtime.sync_runtime_Semacquire", "runtime.sync_runtime_SemacquireMutex",
		"runtime.sync_runtime_SemacquireRWMutex", "runtime.sync_runtime_SemacquireRWMutexR",
		"runtime.sync_runtime_Semrelease",
		"sync/atomic.LoadInt32", "sync/atomic.LoadInt64", "sync/atomic.LoadUint32", "sync/atomic.LoadUint64", "sync/atomic.LoadUintptr", "sync/atomic.LoadPointer",
		"sync/atomic.StoreInt32", "sync/atomic.StoreInt64", "sync/atomic.StoreUint32", "sync/atomic.StoreUint64", "sync/atomic.StoreUintptr",
		"sync/atomic.AddInt32", "sync/atomic.AddInt64", "sync/atomic.AddUint32", "sync/atomic.AddUint64", "sync/atomic.AddUintptr",
		"sync/atomic.SwapInt32", "sync/atomic.SwapInt64", "sync/atomic.SwapUint32", "sync/atomic.SwapUint64", "sync/atomic.SwapUintptr",
		"sync/atomic.CompareAndSwapInt32", "sync/atomic.CompareAndSwapInt64", "sync/atomic.CompareAndSwapUint32", "sync/atomic.CompareAndSwapUint64", "sync/atomic.CompareAndSwapUintptr",
		"sync/atomic.(*Bool).Load", "sync/atomic.(*Bool).Store", "sync/atomic.(*Bool).Swap", "sync/atomic.(*Bool).CompareAndSwap",
		"sync/atomic.(*Int32).Load", "sync/atomic.(*Int32).Store", "sync/atomic.(*Int32).Add", "sync/atomic.(*Int32).Swap", "sync/atomic.(*Int32).CompareAndSwap",
		"sync/atomic.(*Int64).Load", "sync/atomic.(*Int64).Store", "sync/atomic.(*Int64).Add", "sync/atomic.(*Int64).Swap", "sync/atomic.(*Int64).CompareAndSwap",
		"sync/atomic.(*Uint32).Load", "sync/atomic.(*Uint32).Store", "sync/atomic.(*Uint32).Add", "sync/atomic.(*Uint32).Swap", "sync/atomic.(*Uint32).CompareAndSwap",
		"sync/atomic.(*Uint64).Load", "sync/atomic.(*Uint64).Store", "sync/atomic.(*Uint64).Add", "sync/atomic.(*Uint64).Swap", "sync/atomic.(*Uint64).CompareAndSwap",
		"sync/atomic.(*Uintptr).Load", "sync/atomic.(*Uintptr).Store", "sync/atomic.(*Uintptr).Add", "sync/atomic.(*Uintptr).Swap", "sync/atomic.(*Uintptr).CompareAndSwap",
		"reflect.Value.Int", "reflect.Value.Uint", "reflect.Value.Float", "reflect.Value.Bool",
		"reflect.Value.Kind", "reflect.Value.Len", "reflect.Value.Cap",
		"reflect.Value.IsNil", "reflect.Value.IsZero", "reflect.Value.IsValid",
		"reflect.Value.CanAddr", "reflect.Value.CanSet", "reflect.Value.CanInterface",
	}
	for _, sym := range allParams {
		if _, exists := m[sym]; !exists {
			m[sym] = ^uint64(0)
		}
	}
	// Pointer-storing atomics do not retain the address param (param 0), only the stored value (param 1).
	recvOnly := []string{
		"sync/atomic.StorePointer", "sync/atomic.SwapPointer", "sync/atomic.CompareAndSwapPointer",
	}
	for _, sym := range recvOnly {
		if _, exists := m[sym]; !exists {
			m[sym] = 1 << 0
		}
	}
}

func solveEscCandsNoEscape(escCands []escCandidate, out map[string]uint64, outRetAlias map[string]uint64, outEnvFields map[string]uint64) {
	if len(escCands) == 0 {
		return
	}
	// Monotonic 2-level escape lattice per parameter:
	//   optMasks[sym]        (bit k = 1): param k escapes to NEITHER heap NOR return.
	//   optNonHeapMasks[sym] (bit k = 1): param k does NOT escape to heap (may alias return).
	//   retAlias[sym] = optNonHeapMasks[sym] &^ optMasks[sym].
	// Both masks only clear bits (1->0), guaranteeing exact finite fixed-point convergence.
	optMasks := make(map[string]uint64, len(out)+len(escCands)+64)
	optNonHeapMasks := make(map[string]uint64, len(out)+len(escCands)+64)
	optEnvFields := make(map[string]uint64, len(escCands)/4+16)
	optEnvValFields := make(map[string]uint64, len(escCands)/4+16)
	seedStdlibNoEscapeMasks(optMasks)
	for sym, m := range optMasks {
		optNonHeapMasks[sym] = m
	}
	for sym, m := range out {
		optMasks[sym] = m
		optNonHeapMasks[sym] |= m
	}
	callers := make(map[string][]int, len(escCands))
	worklist := make([]int, 0, len(escCands))
	inWork := make([]bool, len(escCands))
	for i, ec := range escCands {
		if _, pinned := out[ec.sym]; pinned {
			continue
		}
		nParams := len(ec.fs.ParamTypes)
		if nParams == 0 || nParams > 64 {
			continue
		}
		allMask := (uint64(1) << uint(nParams)) - 1
		if nParams == 64 {
			allMask = ^uint64(0)
		} else if len(ec.fs.ParamNames) > 0 && ec.pkg.Str(ec.fs.ParamNames[0]) == ".env" {
			allMask |= uint64(1) << 63
			optEnvFields[ec.sym] = ^uint64(1)
			optEnvValFields[ec.sym] = ^uint64(1)
		}
		optMasks[ec.sym] = allMask
		optNonHeapMasks[ec.sym] = allMask
		for _, callee := range collectHIRDirectCallees(ec.pkg, ec.body) {
			callers[callee] = append(callers[callee], i)
		}
		worklist = append(worklist, i)
		inWork[i] = true
	}
	for head := 0; head < len(worklist); head++ {
		ci := worklist[head]
		inWork[ci] = false
		ec := escCands[ci]
		cur := optMasks[ec.sym]
		curNH := optNonHeapMasks[ec.sym]
		curEF, hasEF := optEnvFields[ec.sym]
		curEV := optEnvValFields[ec.sym]
		if cur == 0 && curNH == 0 && (!hasEF || (curEF == 0 && curEV == 0)) {
			continue
		}
		pm, nhm, efm, evm := computeHIRNoEscapeMask(ec.pkg, ec.fs, ec.body, optMasks, optNonHeapMasks, optEnvFields, optEnvValFields)
		next := cur & pm
		nextNH := curNH & nhm
		changed := next != cur || nextNH != curNH
		if changed {
			optMasks[ec.sym] = next
			optNonHeapMasks[ec.sym] = nextNH
		}
		if hasEF {
			nextEF := curEF & efm
			nextEV := curEV & evm
			if nextEF != curEF {
				optEnvFields[ec.sym] = nextEF
				changed = true
			}
			if nextEV != curEV {
				optEnvValFields[ec.sym] = nextEV
				changed = true
			}
		}
		if changed {
			for _, callerIdx := range callers[ec.sym] {
				if !inWork[callerIdx] {
					csym := escCands[callerIdx].sym
					if optMasks[csym] != 0 || optNonHeapMasks[csym] != 0 || optEnvFields[csym] != 0 || optEnvValFields[csym] != 0 {
						inWork[callerIdx] = true
						worklist = append(worklist, callerIdx)
					}
				}
			}
		}
	}
	for _, ec := range escCands {
		if m := optMasks[ec.sym]; m != 0 {
			out[ec.sym] |= m
		}
		if outRetAlias != nil {
			if rm := optNonHeapMasks[ec.sym] &^ optMasks[ec.sym]; rm != 0 {
				// Exclude bit 63 (.env marker) from param->return aliases.
				rm &^= (uint64(1) << 63)
				if rm != 0 {
					outRetAlias[ec.sym] |= rm
				}
			}
		}
		if outEnvFields != nil && len(ec.fs.ParamNames) > 0 && ec.pkg.Str(ec.fs.ParamNames[0]) == ".env" {
			if efm := optEnvFields[ec.sym]; efm != 0 {
				outEnvFields[ec.sym] |= efm
			}
		}
	}
}

// computePackageNoEscapeMasks computes intra-package parameter no-escape and
// param->return-only bitmasks (including local closures, per-field .env capture
// masks, and mutually recursive functions) at -O0 / -g.
func computePackageNoEscapeMasks(reader *hir.Reader, keepFuncs map[hir.FuncID]bool) (map[string]uint64, map[string]uint64, map[string]uint64) {
	if reader == nil || reader.Pkg == nil || hir.SkipCrossPkgInline(reader.Pkg.Path) {
		return nil, nil, nil
	}
	out := make(map[string]uint64)
	outRet := make(map[string]uint64)
	outEnv := make(map[string]uint64)
	var escCands []escCandidate
	for i := range reader.Pkg.Funcs {
		fs := &reader.Pkg.Funcs[i]
		if keepFuncs != nil && !keepFuncs[fs.ID] {
			continue
		}
		sym := reader.Pkg.Str(fs.Sym)
		if sym == "" {
			continue
		}
		if (fs.Flags & hir.FlagNoEscape) != 0 {
			out[sym] = ^uint64(0)
			if linkSym := reader.Pkg.Str(fs.LinkSymbol); linkSym != "" {
				out[linkSym] = ^uint64(0)
			}
		}
		if (fs.Flags & hir.FlagHasBody) == 0 {
			continue
		}
		if (fs.Flags & (hir.FlagIsInit | hir.FlagGeneric | hir.FlagVariadicC)) != 0 {
			continue
		}
		if fs.LinkNamespace != directive.LinkGo || fs.BuiltinOp != directive.BuiltinNone {
			continue
		}
		body, err := reader.DecodeBody(fs.ID)
		if err != nil || body == nil {
			continue
		}
		escCands = append(escCands, escCandidate{sym: sym, pkg: reader.Pkg, fs: fs, body: body})
	}
	solveEscCandsNoEscape(escCands, out, outRet, outEnv)
	return out, outRet, outEnv
}

func (idx *crossPkgInlineIndex) NoEscapeMask(sym string) uint64 {
	if idx == nil {
		return 0
	}
	return idx.noEscapeMask[sym]
}

func (idx *crossPkgInlineIndex) RetAliasMask(sym string) uint64 {
	if idx == nil {
		return 0
	}
	return idx.retAliasMask[sym]
}

func (idx *crossPkgInlineIndex) EnvFieldNoEscapeMask(sym string) uint64 {
	if idx == nil {
		return 0
	}
	return idx.envFieldNoEscapeMask[sym]
}

// computeHIRNoEscapeMask returns:
//   - paramMask: bit k is 1 iff parameter k escapes to NEITHER heap NOR return
//     (and bit 63 is 1 for .env closures when the .env struct pointer itself does not escape).
//   - nonHeapMask: bit k is 1 iff parameter k does NOT escape to heap (may alias into return).
//   - envFieldMask / envValMask: per-field .env capture escape masks for closures.
func computeHIRNoEscapeMask(pkg *hir.Package, fs *hir.FuncSummary, body *hir.FuncBody, knownMasks map[string]uint64, knownNonHeapMasks map[string]uint64, knownEnvFields map[string]uint64, knownEnvValFields map[string]uint64) (uint64, uint64, uint64, uint64) {
	nParams := len(fs.ParamTypes)
	if nParams == 0 || nParams > 64 {
		return 0, 0, 0, 0
	}
	nLocals := len(body.Locals)
	localParamMask := make([]uint64, nLocals)
	localIndirectMask := make([]uint64, nLocals) // params held 1+ pointer indirection deep (&local / &composite)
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
		return 0, 0, 0, 0
	}

	isPtrType := func(tid hir.TypeID) bool {
		return int(tid) < len(pkg.Types) && pkg.Types[tid].Kind == hir.TypePointer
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
	lookupCalleeMasks := func(e *hir.Expr) (noEsc uint64, nonHeap uint64) {
		switch e.Kind {
		case hir.ExprCall, hir.ExprForeignCall:
			if int(e.FuncRef) < len(pkg.Funcs) {
				cfs := &pkg.Funcs[e.FuncRef]
				if (cfs.Flags & hir.FlagNoEscape) != 0 {
					return ^uint64(0), ^uint64(0)
				}
				csym := pkg.Str(cfs.Sym)
				if knownMasks != nil {
					noEsc = knownMasks[csym]
				}
				if knownNonHeapMasks != nil {
					nonHeap = knownNonHeapMasks[csym]
				}
				nonHeap |= noEsc
			}
		case hir.ExprExtCall:
			extSym := pkg.Str(e.ExtSym)
			if knownMasks != nil {
				noEsc = knownMasks[extSym]
			}
			if knownNonHeapMasks != nil {
				nonHeap = knownNonHeapMasks[extSym]
			}
			nonHeap |= noEsc
		}
		return noEsc, nonHeap
	}

	escaped := uint64(0)    // params escaping to heap/global/channel/defer/unknown call
	escapedRet := uint64(0) // params flowing directly into StmtReturn
	envSelfEscaped := false
	envFieldsEscaped := uint64(0)    // env.field_k itself escaped (address of captured var)
	envFieldsValEscaped := uint64(0) // env.field_k OR *env.field_k escaped (value of captured var)
	var exprMasks func(e *hir.Expr) (uint64, uint64, bool, uint64, uint64)
	var exprAddrMasks func(e *hir.Expr) (uint64, uint64, bool, uint64, uint64)
	var markExprEscaped func(e *hir.Expr)
	var markAddrEscaped func(e *hir.Expr)
	var scanExpr func(e *hir.Expr)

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
			noEsc, nonHeap := lookupCalleeMasks(e)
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
				escaped |= localParamMask[li] | localIndirectMask[li]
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
				escaped |= localParamMask[li] | localIndirectMask[li]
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
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprIndex, hir.ExprLen, hir.ExprCap:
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
				scanExpr(e)
				return
			}
			noEsc, _ := lookupCalleeMasks(e)
			for i := range e.Args {
				if i < 64 && (noEsc&(uint64(1)<<uint(i))) != 0 {
					scanExpr(&e.Args[i])
				} else {
					markExprEscaped(&e.Args[i])
				}
			}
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
			_, calleeNonHeap := lookupCalleeMasks(e)
			for i := range e.Args {
				if i < 64 && (calleeNonHeap&(uint64(1)<<uint(i))) != 0 {
					scanExpr(&e.Args[i])
				} else {
					markExprEscaped(&e.Args[i])
				}
			}
			return
		case hir.ExprExtCall:
			extSym := pkg.Str(e.ExtSym)
			if extSym == "internal/abi.NoEscape" {
				for i := range e.Args {
					arg := &e.Args[i]
					if arg.Kind == hir.ExprConvert && len(arg.Args) == 1 &&
						int(arg.Type) < len(pkg.Types) && pkg.Types[arg.Type].Kind == hir.TypeUnsafePtr {
						scanExpr(&arg.Args[0])
					} else {
						scanExpr(arg)
					}
				}
				return
			}
			_, calleeNonHeap := lookupCalleeMasks(e)
			for i := range e.Args {
				if i < 64 && (calleeNonHeap&(uint64(1)<<uint(i))) != 0 {
					scanExpr(&e.Args[i])
				} else {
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
		case hir.ExprMakeIface, hir.ExprIfaceCall, hir.ExprPanic:
			for i := range e.Args {
				markExprEscaped(&e.Args[i])
			}
			return
		case hir.ExprCopy, hir.ExprSlice:
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprLen, hir.ExprCap, hir.ExprClear, hir.ExprDelete,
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
	var scanStmts func(stmts []hir.Stmt)
	scanStmts = func(stmts []hir.Stmt) {
		for i := range stmts {
			st := &stmts[i]
			switch st.Kind {
			case hir.StmtReturn:
				// Track direct param->return flow in escapedRet (for caller-conditional
				// stack promotion), while indirected/env returns conservatively escape to heap.
				scanExpr(&st.Expr)
				pm, ind, ie, efm, evm := exprMasks(&st.Expr)
				escapedRet |= pm
				escaped |= ind
				if ie {
					envSelfEscaped = true
				}
				if isEnvFunc {
					envFieldsEscaped |= efm
					envFieldsValEscaped |= evm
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
					if (localIndirectMask[li] | ind) != localIndirectMask[li] {
						localIndirectMask[li] |= ind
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
					scanExpr(&st.Target)
					markExprEscaped(&st.Expr)
				}
			case hir.StmtGo, hir.StmtDefer, hir.StmtChanSend:
				markExprEscaped(&st.Target)
				markExprEscaped(&st.Expr)
			default:
				scanExpr(&st.Target)
				scanExpr(&st.Expr)
				scanExpr(&st.Cond)
			}
			scanStmts(st.Body)
			scanStmts(st.ElseBody)
			scanStmts(st.Post)
		}
	}
	for iter := 0; iter < 8; iter++ {
		aliasChanged = false
		scanStmts(body.Stmts)
		if !aliasChanged {
			break
		}
	}

	allMask := (uint64(1) << uint(nParams)) - 1
	if nParams == 64 {
		allMask = ^uint64(0)
	}
	resNoEsc := allMask &^ (escaped | escapedRet)
	resNonHeap := allMask &^ escaped
	var envFieldMask, envValMask uint64
	if isEnvFunc && !envSelfEscaped {
		if nParams < 64 {
			resNoEsc |= uint64(1) << 63
			resNonHeap |= uint64(1) << 63
		}
		envFieldMask = (^uint64(1)) &^ envFieldsEscaped  // bits 1..63 whose address did NOT escape
		envValMask = (^uint64(1)) &^ envFieldsValEscaped // bits 1..63 whose address & value did NOT escape
	}
	return resNoEsc, resNonHeap, envFieldMask, envValMask
}

func isSafeCrossPkgInlineBody(pkg *hir.Package, body *hir.FuncBody) bool {
	if body == nil || len(body.Stmts) == 0 {
		return false
	}
	var okExpr func(e *hir.Expr) bool
	okExpr = func(e *hir.Expr) bool {
		if e == nil || e.Kind == hir.ExprInvalid {
			return true
		}
		switch e.Kind {
		case hir.ExprMakeIface, hir.ExprTypeAssert, hir.ExprClosure,
			hir.ExprPanic, hir.ExprRecover,
			hir.ExprChanRecv, hir.ExprChanRecvOk, hir.ExprClose,
			hir.ExprChanTrySend, hir.ExprChanTryRecv,
			hir.ExprForeignCall, hir.ExprCallClosure, hir.ExprIfaceCall,
			hir.ExprPrintln, hir.ExprMapIterInit, hir.ExprMapIterNext:
			return false
		case hir.ExprMake:
			if int(e.Type) < len(pkg.Types) {
				k := pkg.Types[e.Type].Kind
				if k != hir.TypeSlice {
					return false
				}
			}
		case hir.ExprGlobal:
			if e.ExtSym == 0 {
				idx := int(e.FieldIdx)
				if idx < 0 || idx >= len(pkg.Globals) || pkg.Globals[idx].Sym == 0 {
					return false
				}
			}
		case hir.ExprCall:
			if int(e.FuncRef) >= len(pkg.Funcs) {
				return false
			}
			callee := &pkg.Funcs[e.FuncRef]
			if callee.BuiltinOp == directive.BuiltinNone && callee.LinkNamespace != directive.LinkLLVM {
				if callee.LinkNamespace != directive.LinkGo || callee.Sym == 0 {
					return false
				}
				if strings.ContainsAny(pkg.Str(callee.Sym), "[$") {
					return false
				}
				if len(callee.ParamNames) > 0 && pkg.Str(callee.ParamNames[0]) == ".env" {
					return false
				}
			}
		case hir.ExprExtCall:
			if e.ExtSym != 0 && strings.ContainsAny(pkg.Str(e.ExtSym), "[$") {
				return false
			}
		}
		for i := range e.Args {
			if !okExpr(&e.Args[i]) {
				return false
			}
		}
		return true
	}

	var okStmts func(stmts []hir.Stmt) bool
	okStmts = func(stmts []hir.Stmt) bool {
		for i := range stmts {
			st := &stmts[i]
			switch st.Kind {
			case hir.StmtGo, hir.StmtDefer, hir.StmtChanSend, hir.StmtYield, hir.StmtReallocLocal:
				return false
			}
			if !okExpr(&st.Target) || !okExpr(&st.Expr) || !okExpr(&st.Cond) {
				return false
			}
			if !okStmts(st.Body) || !okStmts(st.ElseBody) || !okStmts(st.Post) {
				return false
			}
		}
		return true
	}
	return okStmts(body.Stmts)
}

// importCrossPkgInlines imports small hot cross-package callees into unit with
// AvailableExternallyLinkage so LLVM 22's inliner can inline across package
// boundaries (e.g. strconv.Itoa, bytes.(*Buffer).WriteByte, strings.*, math/bits.*).
func importCrossPkgInlines(
	unit *backend.Unit,
	dstPkgPath string,
	idx *crossPkgInlineIndex,
	spec *target.Spec,
	optLevel int,
) {
	if idx == nil || len(idx.inlineables) == 0 || optLevel < 2 {
		return
	}

	// Track already-defined functions, existing decl indices, and existing globals.
	defined := make(map[string]bool, len(unit.Funcs))
	for _, fn := range unit.Funcs {
		defined[fn.Name] = true
	}
	declIdx := make(map[string]int, len(unit.Decls))
	for i := range unit.Decls {
		if _, exists := declIdx[unit.Decls[i].Sym]; !exists {
			declIdx[unit.Decls[i].Sym] = i
		}
	}
	globalDeclared := make(map[string]bool, len(unit.Globals))
	for _, g := range unit.Globals {
		globalDeclared[g.Sym] = true
	}

	// Clone unit.Types & unit.Strings before appending so we never mutate reader.Pkg!
	typesCloned := false
	ensureCloned := func() {
		if typesCloned {
			return
		}
		tCopy := make([]hir.TypeDesc, len(unit.Types))
		copy(tCopy, unit.Types)
		unit.Types = tCopy
		sCopy := make([]string, len(unit.Strings))
		copy(sCopy, unit.Strings)
		unit.Strings = sCopy
		typesCloned = true
	}

	// Cache per-source-package (typeBase, strBase, fileBase) offsets in unit.
	type pkgOffsets struct {
		typeBase hir.TypeID
		strBase  hir.StrID
		fileBase uint32
	}
	importedPkgs := make(map[string]pkgOffsets)
	ensureSrcPkgTypes := func(cand *inlineCandidate) pkgOffsets {
		if off, ok := importedPkgs[cand.pkgPath]; ok {
			return off
		}
		ensureCloned()
		off := pkgOffsets{
			typeBase: hir.TypeID(len(unit.Types)),
			strBase:  hir.StrID(len(unit.Strings)),
			fileBase: uint32(len(unit.Files)),
		}
		for _, fsid := range cand.pkg.Files {
			unit.Files = append(unit.Files, cand.pkg.Str(fsid))
		}
		unit.Strings = append(unit.Strings, cand.pkg.Strings...)
		for _, td := range cand.pkg.Types {
			ntd := td
			if ntd.Name != 0 {
				ntd.Name += off.strBase
			}
			if ntd.Key != 0 {
				ntd.Key += off.typeBase
			}
			if ntd.Elem != 0 {
				ntd.Elem += off.typeBase
			}
			if len(td.Fields) > 0 {
				nf := make([]hir.FieldDesc, len(td.Fields))
				for fi, f := range td.Fields {
					nf[fi] = f
					if nf[fi].Name != 0 {
						nf[fi].Name += off.strBase
					}
					if nf[fi].Tag != 0 {
						nf[fi].Tag += off.strBase
					}
					if nf[fi].Type != 0 {
						nf[fi].Type += off.typeBase
					}
				}
				ntd.Fields = nf
			}
			if len(td.Methods) > 0 {
				nm := make([]hir.StrID, len(td.Methods))
				for mi, m := range td.Methods {
					if m != 0 {
						nm[mi] = m + off.strBase
					}
				}
				ntd.Methods = nm
			}
			if len(td.MethodTypes) > 0 {
				nmt := make([]hir.TypeID, len(td.MethodTypes))
				for mi, mt := range td.MethodTypes {
					if mt != 0 {
						nmt[mi] = mt + off.typeBase
					}
				}
				ntd.MethodTypes = nmt
			}
			unit.Types = append(unit.Types, ntd)
		}
		importedPkgs[cand.pkgPath] = off
		return off
	}

	shiftType := func(t hir.TypeID, base hir.TypeID) hir.TypeID {
		if t == 0 {
			return 0
		}
		return t + base
	}

	// Collect direct cross-pkg call targets from unit.Funcs, prioritized by
	// call-site frequency (desc) and inline cost (asc) so hot loop generic helpers
	// (e.g. interpreter arithmetic ops) are always inlined first.
	type workItem struct {
		sym   string
		depth int
		calls int
		cost  uint16
	}
	callCounts := make(map[string]int)
	for _, fn := range unit.Funcs {
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpCall && v.AuxSym != "" {
				callCounts[v.AuxSym]++
			}
		}
	}
	var queue []workItem
	queued := make(map[string]bool)
	enqueueFromFunc := func(fn *mir.Func, depth int) {
		if depth > maxCrossPkgInlineDepth {
			return
		}
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op != mir.OpCall || v.AuxSym == "" {
				continue
			}
			sym := v.AuxSym
			if defined[sym] || queued[sym] {
				continue
			}
			cand, ok := idx.inlineables[sym]
			if !ok || cand.pkgPath == dstPkgPath {
				continue
			}
			queued[sym] = true
			queue = append(queue, workItem{
				sym:   sym,
				depth: depth,
				calls: callCounts[sym],
				cost:  cand.fs.InlineCost,
			})
		}
	}
	for _, fn := range unit.Funcs {
		enqueueFromFunc(fn, 1)
	}
	sort.Slice(queue, func(i, j int) bool {
		if queue[i].calls != queue[j].calls {
			return queue[i].calls > queue[j].calls
		}
		if queue[i].cost != queue[j].cost {
			return queue[i].cost < queue[j].cost
		}
		return queue[i].sym < queue[j].sym
	})

	importedCount := 0
	for len(queue) > 0 && importedCount < maxCrossPkgInlinesUnit {
		item := queue[0]
		queue = queue[1:]
		cand := idx.inlineables[item.sym]
		if cand == nil || defined[cand.sym] {
			continue
		}
		// Check arity compatibility if caller already has a declaration for cand.sym.
		if di, ok := declIdx[cand.sym]; ok {
			existing := &unit.Decls[di]
			if len(existing.ParamTypes) != len(cand.fs.ParamTypes) ||
				len(existing.ResultTypes) != len(cand.fs.ResultTypes) ||
				existing.HasClosureEnv {
				continue
			}
		}

		mfn, err := mir.BuildFunc(cand.pkg, cand.fs, cand.body, spec)
		if err != nil {
			continue
		}
		mfn.Name = cand.sym
		if err := mir.Verify(mfn); err != nil {
			continue
		}
		pOpts := pass.DefaultOptions(optLevel)
		pOpts.Pkg = cand.pkg
		pOpts.NoEscapeParamMask = idx.NoEscapeMask
		pOpts.RetAliasParamMask = idx.RetAliasMask
		pOpts.EnvFieldNoEscapeMask = idx.EnvFieldNoEscapeMask
		if err := pass.RunFunc(mfn, cand.pkg.Types, pOpts, nil); err != nil {
			continue
		}

		// Double-check MIR contains no coroutine/vtable/unsupported ops.
		safeMIR := true
		for i := range mfn.Values {
			switch mfn.Values[i].Op {
			case mir.OpCoroSuspend, mir.OpGoSpawn, mir.OpDeferPush, mir.OpDeferRun,
				mir.OpMakeInterface, mir.OpTypeAssert, mir.OpMakeClosure, mir.OpCallClosure,
				mir.OpIfaceInvoke, mir.OpPanic, mir.OpRecover, mir.OpMapMake, mir.OpChanMake:
				safeMIR = false
			}
			if !safeMIR {
				break
			}
		}
		if !safeMIR {
			continue
		}

		off := ensureSrcPkgTypes(cand)
		shiftLine := func(packed uint32) uint32 {
			fi := packed >> 20
			if fi == 0 {
				return packed
			}
			nfi := fi + off.fileBase
			if nfi > 0xFFF {
				nfi = 0xFFF
			}
			return (nfi << 20) | (packed & 0xFFFFF)
		}
		mfn.Line = shiftLine(mfn.Line)
		for i := range mfn.Values {
			mfn.Values[i].Type = shiftType(mfn.Values[i].Type, off.typeBase)
			mfn.Values[i].Line = shiftLine(mfn.Values[i].Line)
		}

		shiftedParams := make([]hir.TypeID, len(cand.fs.ParamTypes))
		for i, pt := range cand.fs.ParamTypes {
			shiftedParams[i] = shiftType(pt, off.typeBase)
		}
		shiftedResults := make([]hir.TypeID, len(cand.fs.ResultTypes))
		for i, rt := range cand.fs.ResultTypes {
			shiftedResults[i] = shiftType(rt, off.typeBase)
		}

		// Generic instantiations ("[") emit with LinkOnceODRLinkage (AvailableExternally=false)
		// so they remain self-contained if not fully inlined and deduplicate at link time.
		useAvailExt := !strings.Contains(cand.sym, "[")
		if di, ok := declIdx[cand.sym]; ok {
			unit.Decls[di].IsExternal = false
			unit.Decls[di].AvailableExternally = useAvailExt
			unit.Decls[di].ParamTypes = shiftedParams
			unit.Decls[di].ResultTypes = shiftedResults
		} else {
			fd := backend.FuncDecl{
				Sym:                 cand.sym,
				GoName:              cand.pkg.Str(cand.fs.Name),
				ParamTypes:          shiftedParams,
				ResultTypes:         shiftedResults,
				LinkNamespace:       cand.fs.LinkNamespace,
				IsExternal:          false,
				AvailableExternally: useAvailExt,
			}
			classifyFuncDecl(spec, unit.Types, &fd)
			declIdx[cand.sym] = len(unit.Decls)
			unit.Decls = append(unit.Decls, fd)
		}

		// Declare any callees and globals referenced inside mfn that unit doesn't know yet.
		for i := range mfn.Values {
			v := &mfn.Values[i]
			if v.Op == mir.OpCall && v.AuxSym != "" {
				if _, exists := declIdx[v.AuxSym]; !exists && !strings.HasPrefix(v.AuxSym, "__llgo2_") {
					declareExternalFromSrcPkg(unit, cand.pkg, v.AuxSym, off.typeBase, spec, declIdx)
				}
			} else if v.Op == mir.OpGlobalAddr && v.AuxSym != "" {
				if !globalDeclared[v.AuxSym] {
					declareExternalGlobalFromSrcPkg(unit, cand.pkg, v.AuxSym, off.typeBase, globalDeclared)
				}
			}
		}

		defined[cand.sym] = true
		unit.Funcs = append(unit.Funcs, mfn)
		importedCount++

		if item.depth < maxCrossPkgInlineDepth {
			enqueueFromFunc(mfn, item.depth+1)
		}
	}
}

func declareExternalFromSrcPkg(
	unit *backend.Unit,
	srcPkg *hir.Package,
	sym string,
	typeBase hir.TypeID,
	spec *target.Spec,
	declIdx map[string]int,
) {
	shift := func(ts []hir.TypeID) []hir.TypeID {
		out := make([]hir.TypeID, len(ts))
		for i, t := range ts {
			if t != 0 {
				out[i] = t + typeBase
			}
		}
		return out
	}
	for i := range srcPkg.Funcs {
		fs := &srcPkg.Funcs[i]
		if srcPkg.Str(fs.Sym) == sym {
			fd := backend.FuncDecl{
				Sym:           sym,
				GoName:        srcPkg.Str(fs.Name),
				ParamTypes:    shift(fs.ParamTypes),
				ResultTypes:   shift(fs.ResultTypes),
				LinkNamespace: fs.LinkNamespace,
				VariadicC:     (fs.Flags & hir.FlagVariadicC) != 0,
				IsExternal:    true,
				HasClosureEnv: len(fs.ParamNames) > 0 && srcPkg.Str(fs.ParamNames[0]) == ".env",
			}
			classifyFuncDecl(spec, unit.Types, &fd)
			declIdx[sym] = len(unit.Decls)
			unit.Decls = append(unit.Decls, fd)
			return
		}
	}
	for _, ex := range srcPkg.Externals {
		if !ex.IsGlobal && srcPkg.Str(ex.Sym) == sym {
			fd := backend.FuncDecl{
				Sym:         sym,
				ParamTypes:  shift(ex.ParamTypes),
				ResultTypes: shift(ex.ResultTypes),
				IsExternal:  true,
			}
			classifyFuncDecl(spec, unit.Types, &fd)
			declIdx[sym] = len(unit.Decls)
			unit.Decls = append(unit.Decls, fd)
			return
		}
	}
}

func declareExternalGlobalFromSrcPkg(
	unit *backend.Unit,
	srcPkg *hir.Package,
	sym string,
	typeBase hir.TypeID,
	globalDeclared map[string]bool,
) {
	for _, g := range srcPkg.Globals {
		if srcPkg.Str(g.Sym) == sym {
			gt := g.Type
			if gt != 0 {
				gt += typeBase
			}
			unit.Globals = append(unit.Globals, backend.GlobalDecl{
				Sym:        sym,
				Type:       gt,
				IsExternal: true,
			})
			globalDeclared[sym] = true
			return
		}
	}
	for _, ex := range srcPkg.Externals {
		if ex.IsGlobal && srcPkg.Str(ex.Sym) == sym {
			gt := ex.GlobalType
			if gt != 0 {
				gt += typeBase
			}
			unit.Globals = append(unit.Globals, backend.GlobalDecl{
				Sym:        sym,
				Type:       gt,
				IsExternal: true,
			})
			globalDeclared[sym] = true
			return
		}
	}
}
