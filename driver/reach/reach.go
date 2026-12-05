// Package reach implements closed-world initializer purity analysis and
// package/symbol reachability over Unified HIR packages (analogous to llgo
// PR #3227 closed-link-pruning & initializer_reachability).
//
// Pure-Go 1.20, zero external dependencies, zero mutable package-level state.
package reach

import (
	"strings"

	"github.com/xgo-dev/llgo2/hir"
)

// Report summarizes closed-world reachability across all packages in a build.
type Report struct {
	InitPure               map[string]bool                 // pkgPath -> true iff pkg.init has no external side effects
	ReachablePkgs          map[string]bool                 // pkgPath -> true iff >=1 symbol or impure init is reachable
	ReachableInits         map[string]bool                 // pkgPath -> true iff pkg.init MUST be called from entry.o
	ReachableFuncs         map[string]map[hir.FuncID]bool  // pkgPath -> reachable FuncIDs (nil means keep all funcs)
	ReachableVTables       map[string]map[int]bool         // pkgPath -> reachable VTable indices
	UsesReflect            bool                            // true if reflect/reflectlite is reachable
	UsesDynamicIfaceAssert bool                            // true if a non-empty interface type assertion is reachable
}

// NeedsAllMethodTables reports whether concrete-to-interface vtables must emit
// full reflection method tables (AllMethodNames/AllMethodSyms).
func (r *Report) NeedsAllMethodTables() bool {
	return r.UsesReflect || r.UsesDynamicIfaceAssert
}

type funcKey struct {
	pkg string
	fid hir.FuncID
}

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
		// Only pure allocation/map/slice/string runtime intrinsics are side-effect-free.
		if !isPureRuntimeHelper(sym) {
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

func isPureRuntimeHelper(sym string) bool {
	return strings.HasPrefix(sym, "__llgo2_alloc") ||
		strings.HasPrefix(sym, "__llgo2_slice_") ||
		strings.HasPrefix(sym, "__llgo2_map_") ||
		strings.HasPrefix(sym, "__llgo2_str_") ||
		strings.HasPrefix(sym, "__llgo2_make_") ||
		strings.HasPrefix(sym, "errors.New")
}

// Analyze performs closed-world reachability starting from entryPkg.main and
// all impure package initializers across readers. asmRefs maps any package
// containing Plan 9 .s files to the packages referenced by its assembly code.
func Analyze(entryPkg string, readers map[string]*hir.Reader, asmRefs map[string][]string) *Report {
	rep := &Report{
		InitPure:         make(map[string]bool, len(readers)),
		ReachablePkgs:    make(map[string]bool, len(readers)),
		ReachableInits:   make(map[string]bool, len(readers)),
		ReachableFuncs:   make(map[string]map[hir.FuncID]bool, len(readers)),
		ReachableVTables: make(map[string]map[int]bool, len(readers)),
	}

	funcBySym := make(map[string]funcKey)
	stubOwner := make(map[string]string)
	localFuncBySym := make(map[string]map[string]hir.FuncID, len(readers))
	globalOwner := make(map[string]string)
	initFuncByPkg := make(map[string]hir.FuncID)

	for pkgPath, r := range readers {
		if r == nil || r.Pkg == nil {
			continue
		}
		rep.InitPure[pkgPath] = IsInitPure(r)
		lmap := make(map[string]hir.FuncID, len(r.Pkg.Funcs))
		for i := range r.Pkg.Funcs {
			fs := &r.Pkg.Funcs[i]
			sym := r.Pkg.Str(fs.Sym)
			if sym != "" {
				if (fs.Flags & hir.FlagHasBody) != 0 {
					lmap[sym] = fs.ID
					if _, exists := funcBySym[sym]; !exists || strings.HasPrefix(sym, pkgPath+".") {
						funcBySym[sym] = funcKey{pkg: pkgPath, fid: fs.ID}
					}
				} else if _, exists := stubOwner[sym]; !exists {
					stubOwner[sym] = pkgPath
				}
			}
			if r.Pkg.HasInit && (sym == pkgPath+".init" || r.Pkg.Str(fs.Name) == "init") {
				initFuncByPkg[pkgPath] = fs.ID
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

	visitedFns := make(map[funcKey]bool)
	var queue []funcKey

	enqueueFunc := func(fk funcKey) {
		if visitedFns[fk] {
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
	var enqueueAllVTMethods func(vr vtRef)

	var markPkgReachable func(pkgPath string)
	markPkgReachable = func(pkgPath string) {
		if pkgPath == "" || rep.ReachablePkgs[pkgPath] {
			return
		}
		rep.ReachablePkgs[pkgPath] = true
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
			rep.ReachableInits[pkgPath] = true
			if fid, ok := initFuncByPkg[pkgPath]; ok {
				enqueueFunc(funcKey{pkg: pkgPath, fid: fid})
			}
		}
		// Any package with Plan 9 .s assembly may directly branch/call into
		// cross-package symbols (e.g. sync/atomic -> internal/runtime/atomic).
		for _, dep := range asmRefs[pkgPath] {
			markPkgReachable(dep)
		}
	}

	// Seed 1: entry package main().
	markPkgReachable(entryPkg)
	if fk, ok := funcBySym[entryPkg+".main"]; ok {
		enqueueFunc(fk)
	}
	// Seed 2: runtime is always linked & initialized; keep all runtime funcs
	// so linkname / runtime bridge targets are always available.
	if r, ok := readers["runtime"]; ok && r != nil && r.Pkg != nil {
		markPkgReachable("runtime")
		for i := range r.Pkg.Funcs {
			enqueueFunc(funcKey{pkg: "runtime", fid: r.Pkg.Funcs[i].ID})
		}
	}
	// Helper: for packages with Plan 9 .s files (or directly referenced by .s files),
	// keep all Go functions in those packages so assembly CALL/JMP targets stay live.
	asmKeepAll := make(map[string]bool)
	for pkgPath, deps := range asmRefs {
		asmKeepAll[pkgPath] = true
		for _, d := range deps {
			asmKeepAll[d] = true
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
	}
	// Seed 3: every package with an impure (side-effecting) init() must run,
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

	enqueueSymForPkg := func(curPkg, sym string) {
		if sym == "" {
			return
		}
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

	enqueueAllVTMethods = func(vr vtRef) {
		if enqueuedAllMethods[vr] {
			return
		}
		enqueuedAllMethods[vr] = true
		r := readers[vr.pkg]
		if r == nil || r.Pkg == nil || vr.idx < 0 || vr.idx >= len(r.Pkg.VTables) {
			return
		}
		vt := &r.Pkg.VTables[vr.idx]
		for _, ms := range vt.AllMethodSyms {
			enqueueSymForPkg(vr.pkg, r.Pkg.Str(ms))
		}
	}

	var scanExpr func(pkgPath string, r *hir.Reader, e *hir.Expr)
	var scanStmts func(pkgPath string, r *hir.Reader, stmts []hir.Stmt)

	scanExpr = func(pkgPath string, r *hir.Reader, e *hir.Expr) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		switch e.Kind {
		case hir.ExprCall, hir.ExprForeignCall:
			enqueueFunc(funcKey{pkg: pkgPath, fid: e.FuncRef})
		case hir.ExprClosure:
			if e.ExtSym != 0 {
				sym := r.Pkg.Str(e.ExtSym)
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
			if fk, ok := funcBySym[sym]; ok {
				markPkgReachable(fk.pkg)
				enqueueFunc(fk)
			} else if owner, ok := stubOwner[sym]; ok {
				markPkgReachable(owner)
			} else if owner := inferPkgOwner(sym, readers); owner != "" {
				markPkgReachable(owner)
			}
		case hir.ExprGlobal:
			if e.ExtSym != 0 {
				sym := r.Pkg.Str(e.ExtSym)
				if fk, ok := funcBySym[sym]; ok {
					markPkgReachable(fk.pkg)
					enqueueFunc(fk)
				} else if owner, ok := globalOwner[sym]; ok {
					markPkgReachable(owner)
				} else if owner := inferPkgOwner(sym, readers); owner != "" {
					markPkgReachable(owner)
				}
			}
		case hir.ExprMakeIface:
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
			scanExpr(pkgPath, r, &st.Target)
			scanExpr(pkgPath, r, &st.Expr)
			scanExpr(pkgPath, r, &st.Cond)
			scanStmts(pkgPath, r, st.Body)
			scanStmts(pkgPath, r, st.ElseBody)
			scanStmts(pkgPath, r, st.Post)
		}
	}

	asmEnqueued := make(map[string]bool)
	for len(queue) > 0 {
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
	// Ensure any reachable package with Plan 9 .s assembly has all its Go functions scanned.
	for pkgPath := range rep.ReachablePkgs {
		if asmKeepAll[pkgPath] && !asmEnqueued[pkgPath] {
			asmEnqueued[pkgPath] = true
			enqueueAllInPkg(pkgPath)
		}
	}
	for len(queue) > 0 {
		fk := queue[0]
		queue = queue[1:]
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
