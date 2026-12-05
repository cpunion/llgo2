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
	maxCrossPkgInlineCost  = 65
	maxCrossPkgInlinesUnit = 64
	maxCrossPkgInlineDepth = 2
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
type crossPkgInlineIndex struct {
	noEscapeMask map[string]uint64
	inlineables  map[string]*inlineCandidate
	fingerprint  string
}

func buildCrossPkgInlineIndex(
	readers map[string]*hir.Reader,
	actionIDs map[string]string,
	reachRep *reach.Report,
	scopePkgs map[string]bool,
) *crossPkgInlineIndex {
	idx := &crossPkgInlineIndex{
		noEscapeMask: make(map[string]uint64),
		inlineables:  make(map[string]*inlineCandidate),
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

	type escCandidate struct {
		sym  string
		pkg  *hir.Package
		fs   *hir.FuncSummary
		body *hir.FuncBody
	}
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
			if pkgPath == "runtime" {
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
			if len(fs.ParamNames) > 0 && r.Pkg.Str(fs.ParamNames[0]) == ".env" {
				continue
			}
			if fs.InlineCost == 0 || fs.InlineCost > 2000 {
				continue
			}
			body, err := r.DecodeBody(fs.ID)
			if err != nil || body == nil {
				continue
			}
			escCands = append(escCands, escCandidate{sym: sym, pkg: r.Pkg, fs: fs, body: body})
			// Compute pass-1 conservative parameter no-escape bitmask.
			if mask := computeHIRNoEscapeMask(r.Pkg, fs, body, idx.noEscapeMask); mask != 0 {
				idx.noEscapeMask[sym] |= mask
			}
			// Register small safe non-suspending functions as available_externally candidates.
			// Skip LinkOnceODR generic instantiations ("[") and synthetic wrappers ("$")
			// since LLVM may drop unreferenced LinkOnceODR definitions in their home .o.
			if fs.InlineCost <= maxCrossPkgInlineCost &&
				!strings.ContainsAny(sym, "[$") &&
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
	// Pass 2: propagate interprocedural no-escape masks across helper calls
	// (e.g. (*strings.Builder).WriteString -> grow, (*path.lazybuf).append -> prepend).
	for pass := 0; pass < 2; pass++ {
		changed := false
		for _, ec := range escCands {
			mask := computeHIRNoEscapeMask(ec.pkg, ec.fs, ec.body, idx.noEscapeMask)
			if (mask &^ idx.noEscapeMask[ec.sym]) != 0 {
				idx.noEscapeMask[ec.sym] |= mask
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	idx.fingerprint = hex.EncodeToString(h.Sum(nil))[:10]
	return idx
}

func (idx *crossPkgInlineIndex) NoEscapeMask(sym string) uint64 {
	if idx == nil {
		return 0
	}
	return idx.noEscapeMask[sym]
}

// computeHIRNoEscapeMask returns a 64-bit mask where bit k is 1 iff parameter k
// is proven never to escape the function (only read/indexed/field-accessed or
// mutated in place without storing its address into globals, return values, or
// unknown callees).
func computeHIRNoEscapeMask(pkg *hir.Package, fs *hir.FuncSummary, body *hir.FuncBody, knownMasks map[string]uint64) uint64 {
	nParams := len(fs.ParamTypes)
	if nParams == 0 || nParams > 64 {
		return 0
	}
	// Map LocalIdx -> param index (0..nParams-1).
	localToParam := make(map[int32]int, nParams)
	paramIdx := 0
	for li, lv := range body.Locals {
		if lv.IsParam && paramIdx < nParams {
			localToParam[int32(li)] = paramIdx
			paramIdx++
		}
	}
	if paramIdx != nParams {
		return 0
	}

	isPtrType := func(tid hir.TypeID) bool {
		return int(tid) < len(pkg.Types) && pkg.Types[tid].Kind == hir.TypePointer
	}

	escaped := uint64(0)
	var markExprEscaped func(e *hir.Expr)
	var markAddrEscaped func(e *hir.Expr)
	var scanExpr func(e *hir.Expr)

	// markAddrEscaped marks the base object whose address is taken (`&p.f`, `&s[i]`).
	markAddrEscaped = func(e *hir.Expr) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		if e.Kind == hir.ExprLocal {
			if p, ok := localToParam[e.LocalIdx]; ok {
				escaped |= uint64(1) << uint(p)
			}
			return
		}
		for i := range e.Args {
			markAddrEscaped(&e.Args[i])
		}
	}

	// markExprEscaped marks any parameter whose own value/address escapes via e.
	// Reading a field through a pointer (`p.field`), dereferencing (`*p`),
	// indexing an element (`s[i]`), or taking len/cap does NOT escape `p`/`s` itself!
	markExprEscaped = func(e *hir.Expr) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		switch e.Kind {
		case hir.ExprLocal:
			if p, ok := localToParam[e.LocalIdx]; ok {
				escaped |= uint64(1) << uint(p)
			}
			return
		case hir.ExprField:
			if len(e.Args) > 0 && isPtrType(e.Args[0].Type) {
				scanExpr(&e.Args[0])
				return
			}
		case hir.ExprDeref, hir.ExprIndex, hir.ExprLen, hir.ExprCap:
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
		case hir.ExprConvert:
			// Converting []byte -> string or string -> []byte copies data; does not escape input.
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
			var calleeMask uint64
			if int(e.FuncRef) < len(pkg.Funcs) {
				cfs := &pkg.Funcs[e.FuncRef]
				if (cfs.Flags & hir.FlagNoEscape) != 0 {
					calleeMask = ^uint64(0)
				} else if knownMasks != nil {
					calleeMask = knownMasks[pkg.Str(cfs.Sym)]
				}
			}
			for i := range e.Args {
				if i < 64 && (calleeMask&(uint64(1)<<uint(i))) != 0 {
					scanExpr(&e.Args[i])
				} else {
					markExprEscaped(&e.Args[i])
				}
			}
			return
		case hir.ExprExtCall:
			var calleeMask uint64
			if knownMasks != nil {
				calleeMask = knownMasks[pkg.Str(e.ExtSym)]
			}
			for i := range e.Args {
				if i < 64 && (calleeMask&(uint64(1)<<uint(i))) != 0 {
					scanExpr(&e.Args[i])
				} else {
					markExprEscaped(&e.Args[i])
				}
			}
			return
		case hir.ExprAddr:
			for i := range e.Args {
				markAddrEscaped(&e.Args[i])
			}
			return
		case hir.ExprClosure, hir.ExprMakeIface, hir.ExprComposite,
			hir.ExprAppend, hir.ExprAppendSpread, hir.ExprSlice,
			hir.ExprCallClosure, hir.ExprIfaceCall, hir.ExprPanic:
			for i := range e.Args {
				markExprEscaped(&e.Args[i])
			}
			return
		case hir.ExprCopy:
			// copy(dst, src) copies elements without retaining either slice header.
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprLen, hir.ExprCap, hir.ExprClear, hir.ExprDelete,
			hir.ExprBinary, hir.ExprUnary, hir.ExprConvert,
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

	var scanStmts func(stmts []hir.Stmt)
	scanStmts = func(stmts []hir.Stmt) {
		for i := range stmts {
			st := &stmts[i]
			switch st.Kind {
			case hir.StmtReturn:
				markExprEscaped(&st.Expr)
			case hir.StmtAssign:
				// Assigning a param into another local could let it escape later;
				// conservatively mark any param referenced in RHS as escaping unless
				// RHS is a pure read/primitive op (e.g. len(p), p[i], p.field).
				if st.Expr.Kind == hir.ExprLocal {
					markExprEscaped(&st.Expr)
				} else {
					scanExpr(&st.Expr)
				}
			case hir.StmtAssignAddr:
				// Writing THROUGH param (`p[i] = v` or `p.f = v`) does not escape p,
				// but storing p as the RHS (`x = p`) escapes p!
				scanExpr(&st.Target)
				markExprEscaped(&st.Expr)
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
	scanStmts(body.Stmts)

	allMask := (uint64(1) << uint(nParams)) - 1
	if nParams == 64 {
		allMask = ^uint64(0)
	}
	return allMask &^ escaped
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

	// Cache per-source-package (typeBase, strBase) offsets in unit.Types/unit.Strings.
	type pkgOffsets struct {
		typeBase hir.TypeID
		strBase  hir.StrID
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
		}
		unit.Strings = append(unit.Strings, cand.pkg.Strings...)
		for _, td := range cand.pkg.Types {
			ntd := td
			if ntd.Name != 0 {
				ntd.Name += off.strBase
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

	// Collect direct cross-pkg call targets from unit.Funcs (BFS up to depth 2).
	type workItem struct {
		sym   string
		depth int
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
			queue = append(queue, workItem{sym: sym, depth: depth})
		}
	}
	for _, fn := range unit.Funcs {
		enqueueFromFunc(fn, 1)
	}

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
		for i := range mfn.Values {
			mfn.Values[i].Type = shiftType(mfn.Values[i].Type, off.typeBase)
		}

		shiftedParams := make([]hir.TypeID, len(cand.fs.ParamTypes))
		for i, pt := range cand.fs.ParamTypes {
			shiftedParams[i] = shiftType(pt, off.typeBase)
		}
		shiftedResults := make([]hir.TypeID, len(cand.fs.ResultTypes))
		for i, rt := range cand.fs.ResultTypes {
			shiftedResults[i] = shiftType(rt, off.typeBase)
		}

		if di, ok := declIdx[cand.sym]; ok {
			unit.Decls[di].IsExternal = false
			unit.Decls[di].AvailableExternally = true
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
				AvailableExternally: true,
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
