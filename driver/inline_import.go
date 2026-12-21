package driver

import (
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/coro"
	"github.com/xgo-dev/llgo2/mir/pass"
	"github.com/xgo-dev/llgo2/target"
)

// effectiveCrossPkgInlineCost discounts HIR statements/expressions strictly
// inside cold terminating panic branches (`if <cond> { ...; panic(...) }`),
// matching mir/lower/inline_small.go's alwaysPanics cold-block discount so
// hot leaf helpers guarded by descriptive panic allocations remain eligible
// for cross-package inlining at both -O2 and -O3 without raising budgets.
func effectiveCrossPkgInlineCost(fs *hir.FuncSummary, body *hir.FuncBody) uint16 {
	if fs == nil || body == nil || fs.InlineCost == 0 {
		return 0
	}
	var countExpr func(e *hir.Expr) int
	countExpr = func(e *hir.Expr) int {
		if e == nil || e.Kind == hir.ExprInvalid {
			return 0
		}
		n := 1
		for i := range e.Args {
			n += countExpr(&e.Args[i])
		}
		return n
	}
	var countStmts func(stmts []hir.Stmt) int
	countStmts = func(stmts []hir.Stmt) int {
		n := 0
		for i := range stmts {
			st := &stmts[i]
			n += 1 + len(st.SwitchCases) + countExpr(&st.Target) + countExpr(&st.Expr) + countExpr(&st.Cond)
			n += countStmts(st.Body) + countStmts(st.ElseBody) + countStmts(st.Post)
		}
		return n
	}
	var endsInPanic func(stmts []hir.Stmt) bool
	endsInPanic = func(stmts []hir.Stmt) bool {
		if len(stmts) == 0 {
			return false
		}
		last := &stmts[len(stmts)-1]
		return last.Kind == hir.StmtExpr && last.Expr.Kind == hir.ExprPanic
	}
	cold := 0
	var walk func(stmts []hir.Stmt)
	walk = func(stmts []hir.Stmt) {
		for i := range stmts {
			st := &stmts[i]
			if st.Kind == hir.StmtIf {
				if endsInPanic(st.Body) {
					cold += countStmts(st.Body)
				} else {
					walk(st.Body)
				}
				if endsInPanic(st.ElseBody) {
					cold += countStmts(st.ElseBody)
				} else {
					walk(st.ElseBody)
				}
			} else {
				walk(st.Body)
				walk(st.ElseBody)
			}
		}
	}
	walk(body.Stmts)
	if cold <= 0 {
		return fs.InlineCost
	}
	if cold >= int(fs.InlineCost) {
		return 1
	}
	return fs.InlineCost - uint16(cold)
}

func isSafeCrossPkgInlineBody(pkg *hir.Package, body *hir.FuncBody, allowIfaceCall bool) bool {
	if body == nil || len(body.Stmts) == 0 {
		return false
	}
	var okExpr func(e *hir.Expr) bool
	okExpr = func(e *hir.Expr) bool {
		if e == nil || e.Kind == hir.ExprInvalid {
			return true
		}
		switch e.Kind {
		case hir.ExprIfaceCall:
			if !allowIfaceCall {
				return false
			}
		case hir.ExprMakeIface:
			// Allow empty-interface boxing (`any`, e.g. `panic("msg")` or `panic(&ValueError{...})`),
			// which needs no source-package vtable index (only RTTI remapped by LowerRTTI).
			if e.Type == 0 || int(e.Type) >= len(pkg.Types) ||
				pkg.Types[e.Type].Kind != hir.TypeInterface || len(pkg.Types[e.Type].Fields) != 0 {
				return false
			}
		case hir.ExprPanic:
			// Allowed: cold panic guards (`strings.Builder.copyCheck`, `reflect.Value.Int/Float/Field`)
			// lower cleanly via OpPanic after cross-package type remapping.
		case hir.ExprTypeAssert, hir.ExprClosure,
			hir.ExprRecover,
			hir.ExprChanRecv, hir.ExprChanRecvOk, hir.ExprClose,
			hir.ExprChanTrySend, hir.ExprChanTryRecv,
			hir.ExprForeignCall,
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

func isZeroCallZeroGlobalBody(body *hir.FuncBody) bool {
	if body == nil || len(body.Stmts) == 0 {
		return false
	}
	var okExpr func(e *hir.Expr) bool
	okExpr = func(e *hir.Expr) bool {
		if e == nil || e.Kind == hir.ExprInvalid {
			return true
		}
		switch e.Kind {
		case hir.ExprCall, hir.ExprExtCall, hir.ExprIfaceCall, hir.ExprForeignCall,
			hir.ExprGlobal, hir.ExprMake, hir.ExprMakeIface, hir.ExprTypeAssert,
			hir.ExprClosure, hir.ExprPanic, hir.ExprRecover:
			return false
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

// foreignTypeImporter lazily imports ONLY the transitive closure of foreign
// TypeIDs and StrIDs actually referenced by devirtualized declarations or
// cross-package inlined functions into unit, avoiding full foreign package
// type/string table duplication. One instance is shared across all
// ensureDevirtExternalDecls and importCrossPkgInlines calls for a unit.
type foreignTypeImporter struct {
	unit           *backend.Unit
	dstPkgPath     string
	cloned         bool
	filesCloned    bool
	vtablesCloned  bool
	byPkg          map[string]*foreignPkgRemap
	unitPrimByKind [32]hir.TypeID
	primScanned    bool
}

func isUnnamedCanonicalPrimitiveKind(k hir.TypeKind) bool {
	switch k {
	case hir.TypeVoid, hir.TypeBool,
		hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64,
		hir.TypeInt, hir.TypeUint, hir.TypeUintptr,
		hir.TypeFloat32, hir.TypeFloat64,
		hir.TypeComplex64, hir.TypeComplex128,
		hir.TypeString, hir.TypeUnsafePtr:
		return true
	}
	return false
}

func (im *foreignTypeImporter) ensurePrimTable() {
	if im.primScanned {
		return
	}
	im.primScanned = true
	for i := 1; i < len(im.unit.Types); i++ {
		td := &im.unit.Types[i]
		if td.Name == 0 && isUnnamedCanonicalPrimitiveKind(td.Kind) && int(td.Kind) < len(im.unitPrimByKind) {
			if im.unitPrimByKind[td.Kind] == 0 {
				im.unitPrimByKind[td.Kind] = hir.TypeID(i)
			}
		}
	}
}

type foreignPkgRemap struct {
	typeMap    map[hir.TypeID]hir.TypeID
	strMap     map[hir.StrID]hir.StrID
	vtableMap  map[int]int64
	fileBase   uint32
	filesAdded bool
}

func newForeignTypeImporter(unit *backend.Unit, dstPkgPath string) *foreignTypeImporter {
	return &foreignTypeImporter{
		unit:       unit,
		dstPkgPath: dstPkgPath,
	}
}

func (im *foreignTypeImporter) ensureCloned() {
	if im.cloned {
		return
	}
	tCopy := make([]hir.TypeDesc, len(im.unit.Types))
	copy(tCopy, im.unit.Types)
	im.unit.Types = tCopy
	sCopy := make([]string, len(im.unit.Strings))
	copy(sCopy, im.unit.Strings)
	im.unit.Strings = sCopy
	im.cloned = true
}

func (im *foreignTypeImporter) pkgRemap(pkgPath string) *foreignPkgRemap {
	if im.byPkg == nil {
		im.byPkg = make(map[string]*foreignPkgRemap, 8)
	}
	if pm, ok := im.byPkg[pkgPath]; ok {
		return pm
	}
	pm := &foreignPkgRemap{
		typeMap: make(map[hir.TypeID]hir.TypeID, 16),
		strMap:  make(map[hir.StrID]hir.StrID, 16),
	}
	im.byPkg[pkgPath] = pm
	return pm
}

func (im *foreignTypeImporter) ensurePkgFiles(srcPkg *hir.Package, pkgPath string) uint32 {
	if srcPkg == nil || pkgPath == im.dstPkgPath {
		return 0
	}
	pm := im.pkgRemap(pkgPath)
	if pm.filesAdded {
		return pm.fileBase
	}
	if !im.filesCloned {
		fCopy := make([]string, len(im.unit.Files))
		copy(fCopy, im.unit.Files)
		im.unit.Files = fCopy
		im.filesCloned = true
	}
	pm.fileBase = uint32(len(im.unit.Files))
	for _, fsid := range srcPkg.Files {
		im.unit.Files = append(im.unit.Files, srcPkg.Str(fsid))
	}
	pm.filesAdded = true
	return pm.fileBase
}

func (im *foreignTypeImporter) remapEmptyVTable(srcPkg *hir.Package, pkgPath string, srcIdx int) int64 {
	if srcPkg == nil || srcIdx < 0 || srcIdx >= len(srcPkg.VTables) {
		return int64(srcIdx)
	}
	pm := im.pkgRemap(pkgPath)
	if pm.vtableMap != nil {
		if dstIdx, ok := pm.vtableMap[srcIdx]; ok {
			return dstIdx
		}
	} else {
		pm.vtableMap = make(map[int]int64, 4)
	}
	if !im.vtablesCloned {
		vtCopy := make([]backend.VTableDecl, len(im.unit.VTables))
		copy(vtCopy, im.unit.VTables)
		im.unit.VTables = vtCopy
		im.vtablesCloned = true
	}
	svt := &srcPkg.VTables[srcIdx]
	dst := backend.VTableDecl{
		ConcreteSym:  srcPkg.Str(svt.ConcreteSym),
		ConcreteType: im.remapType(srcPkg, pkgPath, svt.ConcreteType),
		TypeHash:     svt.TypeHash,
	}
	if len(svt.AllMethodNames) > 0 {
		dst.AllMethodNames = make([]string, len(svt.AllMethodNames))
		for i, id := range svt.AllMethodNames {
			dst.AllMethodNames[i] = srcPkg.Str(id)
		}
	}
	if len(svt.AllMethodSyms) > 0 {
		dst.AllMethodSyms = make([]string, len(svt.AllMethodSyms))
		for i, id := range svt.AllMethodSyms {
			dst.AllMethodSyms[i] = srcPkg.Str(id)
		}
	}
	if len(svt.AllMethodDirectSyms) > 0 {
		dst.AllMethodDirectSyms = make([]string, len(svt.AllMethodDirectSyms))
		for i, id := range svt.AllMethodDirectSyms {
			dst.AllMethodDirectSyms[i] = srcPkg.Str(id)
		}
	}
	dstIdx := int64(len(im.unit.VTables))
	im.unit.VTables = append(im.unit.VTables, dst)
	pm.vtableMap[srcIdx] = dstIdx
	return dstIdx
}

func (im *foreignTypeImporter) remapStr(srcPkg *hir.Package, pm *foreignPkgRemap, sid hir.StrID) hir.StrID {
	if sid == 0 || srcPkg == nil || int(sid) >= len(srcPkg.Strings) {
		return 0
	}
	if dst, ok := pm.strMap[sid]; ok {
		return dst
	}
	im.ensureCloned()
	dst := hir.StrID(len(im.unit.Strings))
	im.unit.Strings = append(im.unit.Strings, srcPkg.Strings[sid])
	pm.strMap[sid] = dst
	return dst
}

func (im *foreignTypeImporter) remapType(srcPkg *hir.Package, pkgPath string, srcID hir.TypeID) hir.TypeID {
	if srcID == 0 || srcPkg == nil || int(srcID) >= len(srcPkg.Types) {
		return 0
	}
	if pkgPath == im.dstPkgPath {
		return srcID
	}
	pm := im.pkgRemap(pkgPath)
	if dstID, ok := pm.typeMap[srcID]; ok {
		return dstID
	}
	td := srcPkg.Types[srcID]
	// Reuse existing unnamed builtin primitive TypeIDs in unit.Types so cross-package
	// inlined functions returning bool/int/string/unsafe.Pointer share the caller's
	// canonical TypeID (and its LowerRTTI RTypeRefs/GCDataRefs slots) instead of
	// creating duplicate primitive TypeDesc entries.
	if td.Name == 0 && isUnnamedCanonicalPrimitiveKind(td.Kind) && int(td.Kind) < len(im.unitPrimByKind) {
		im.ensurePrimTable()
		if existing := im.unitPrimByKind[td.Kind]; existing != 0 {
			pm.typeMap[srcID] = existing
			return existing
		}
	}
	im.ensureCloned()
	// Reserve slot first so cyclic Go types (e.g. struct Node { Next *Node }) terminate cleanly.
	dstID := hir.TypeID(len(im.unit.Types))
	pm.typeMap[srcID] = dstID
	im.unit.Types = append(im.unit.Types, hir.TypeDesc{})
	ntd := td
	if ntd.Name != 0 {
		ntd.Name = im.remapStr(srcPkg, pm, ntd.Name)
	}
	if ntd.Key != 0 {
		ntd.Key = im.remapType(srcPkg, pkgPath, ntd.Key)
	}
	if ntd.Elem != 0 {
		ntd.Elem = im.remapType(srcPkg, pkgPath, ntd.Elem)
	}
	if len(td.Fields) > 0 {
		nf := make([]hir.FieldDesc, len(td.Fields))
		for fi, f := range td.Fields {
			nf[fi] = f
			if nf[fi].Name != 0 {
				nf[fi].Name = im.remapStr(srcPkg, pm, nf[fi].Name)
			}
			if nf[fi].Tag != 0 {
				nf[fi].Tag = im.remapStr(srcPkg, pm, nf[fi].Tag)
			}
			if nf[fi].Type != 0 {
				nf[fi].Type = im.remapType(srcPkg, pkgPath, nf[fi].Type)
			}
		}
		ntd.Fields = nf
	}
	if len(td.Methods) > 0 {
		nm := make([]hir.StrID, len(td.Methods))
		for mi, m := range td.Methods {
			if m != 0 {
				nm[mi] = im.remapStr(srcPkg, pm, m)
			}
		}
		ntd.Methods = nm
	}
	if len(td.MethodTypes) > 0 {
		nmt := make([]hir.TypeID, len(td.MethodTypes))
		for mi, mt := range td.MethodTypes {
			if mt != 0 {
				nmt[mi] = im.remapType(srcPkg, pkgPath, mt)
			}
		}
		ntd.MethodTypes = nmt
	}
	im.unit.Types[dstID] = ntd
	return dstID
}

// ensureDevirtExternalDecls appends external FuncDecls (with lazily remapped
// source package types) for any cross-package concrete method introduced into
// unit by closed-world RTA devirtualization that is not already declared.
func ensureDevirtExternalDecls(
	unit *backend.Unit,
	dstPkgPath string,
	idx *crossPkgInlineIndex,
	spec *target.Spec,
	fti *foreignTypeImporter,
) {
	if idx == nil || len(idx.uniqueIfaceDecls) == 0 || unit == nil {
		return
	}
	declExists := make(map[string]bool, len(unit.Decls))
	for i := range unit.Decls {
		declExists[unit.Decls[i].Sym] = true
	}
	var needed []string
	seenNeed := make(map[string]bool)
	for _, fn := range unit.Funcs {
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op != mir.OpCall || v.AuxSym == "" {
				continue
			}
			baseSym := strings.TrimSuffix(v.AuxSym, "$coro")
			if declExists[baseSym] || seenNeed[baseSym] {
				continue
			}
			if _, ok := idx.uniqueIfaceDecls[baseSym]; ok {
				seenNeed[baseSym] = true
				needed = append(needed, baseSym)
			}
		}
	}
	if len(needed) == 0 {
		return
	}
	sort.Strings(needed)

	if fti == nil {
		fti = newForeignTypeImporter(unit, dstPkgPath)
	}
	for _, sym := range needed {
		t := idx.uniqueIfaceDecls[sym]
		pTypes := make([]hir.TypeID, len(t.fs.ParamTypes))
		for i, pt := range t.fs.ParamTypes {
			pTypes[i] = fti.remapType(t.pkg, t.pkgPath, pt)
		}
		rTypes := make([]hir.TypeID, len(t.fs.ResultTypes))
		for i, rt := range t.fs.ResultTypes {
			rTypes[i] = fti.remapType(t.pkg, t.pkgPath, rt)
		}
		fd := backend.FuncDecl{
			Sym:         sym,
			GoName:      t.pkg.Str(t.fs.Name),
			ParamTypes:  pTypes,
			ResultTypes: rTypes,
			NoInline:    (t.fs.Flags & hir.FlagNoInline) != 0,
			IsExternal:  true,
		}
		backend.ClassifyFuncDecl(spec, unit.Types, &fd)
		unit.Decls = append(unit.Decls, fd)
	}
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
	maySuspendExt *coro.ExternalMaySuspend,
	fti *foreignTypeImporter,
) {
	if idx == nil || len(idx.inlineables) == 0 || optLevel < 1 {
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

	if fti == nil {
		fti = newForeignTypeImporter(unit, dstPkgPath)
	}

	// Ensure unit.Types has an unsafe.Pointer TypeID available for synthesized $coro signatures.
	unitRawPtrTid := hir.TypeID(0)
	for i := 1; i < len(unit.Types); i++ {
		if unit.Types[i].Kind == hir.TypeUnsafePtr && unit.Types[i].Name == 0 {
			unitRawPtrTid = hir.TypeID(i)
			break
		}
	}
	if unitRawPtrTid == 0 {
		fti.ensureCloned()
		ptrSz := int64(8)
		if spec != nil && spec.PointerSize > 0 {
			ptrSz = int64(spec.PointerSize)
		}
		unitRawPtrTid = hir.TypeID(len(unit.Types))
		unit.Types = append(unit.Types, hir.TypeDesc{
			Kind:        hir.TypeUnsafePtr,
			Size:        ptrSz,
			Align:       ptrSz,
			HasPointers: true,
			PtrBytes:    ptrSz,
		})
	}

	// Collect direct cross-pkg call targets from unit.Funcs, prioritized by
	// call-site frequency (desc) and inline cost (asc) so hot loop generic helpers
	// (e.g. interpreter arithmetic ops) are always inlined first.
	type workItem struct {
		sym        string
		candKey    string
		coroBridge bool
		depth      int
		calls      int
		cost       uint16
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
	maxCost := uint16(maxCrossPkgInlineCostO2)
	maxUnit := maxCrossPkgInlinesUnit
	maxDepth := maxCrossPkgInlineDepth
	if optLevel >= 3 {
		maxCost = maxCrossPkgInlineCost
		maxUnit = maxCrossPkgInlinesUnitO3
		maxDepth = maxCrossPkgInlineDepthO3
	}
	var queue []workItem
	queued := make(map[string]bool)
	enqueueFromFunc := func(fn *mir.Func, depth int) {
		if depth > maxDepth {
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
			if coro.IsLeafSuspendSym(sym) || coro.IsNoSuspendLeafWrapper(sym) {
				continue
			}
			if maySuspendExt != nil && maySuspendExt.NoSuspendWrappers[sym] {
				continue
			}
			candKey := sym
			coroBridge := false
			if strings.HasSuffix(sym, "$coro") {
				if maySuspendExt == nil || !maySuspendExt.WholeProgram {
					continue
				}
				candKey = strings.TrimSuffix(sym, "$coro")
				coroBridge = true
			}
			cand, ok := idx.inlineables[candKey]
			if !ok || cand.pkgPath == dstPkgPath {
				continue
			}
			// Package runtime is never exported into other packages, and only imports
			// pure leaf helpers from internal/abi (e.g. (*Type).Kind in runtime.typehash)
			// plus zero-call/zero-global field accessors from internal/runtime/maps
			// (e.g. (*Iter).Key, (*Iter).Elem in runtime.llgo2MapIterNext) to avoid
			// linkname cycles with internal/runtime/*.
			if dstPkgPath == "runtime" {
				if cand.pkgPath == "internal/abi" {
					// allowed
				} else if cand.pkgPath == "internal/runtime/maps" && cand.fs.InlineCost <= 20 && cand.zeroCallZeroGlobal {
					// pure leaf accessor (no calls or globals => zero linkname risk)
				} else {
					continue
				}
			}
			// Allow both `$coro` bridges and plain sync-ABI fast-path wrappers (e.g.
			// `sync.(*Mutex).Lock` -> `internal/sync.(*Mutex).Lock` inside Guard-1
			// nosuspend callers) when small, non-generic, and whole-program verified.
			effCost := cand.effectiveCost
			if effCost == 0 {
				effCost = cand.fs.InlineCost
			}
			isSyncFastPathCand := !coroBridge && ((maySuspendExt != nil && maySuspendExt.Funcs[sym]) || cand.hirDirectSuspend)
			if coroBridge || isSyncFastPathCand {
				if maySuspendExt == nil || !maySuspendExt.WholeProgram ||
					effCost > 80 || strings.Contains(cand.sym, "[") {
					continue
				}
			} else if effCost > maxCost {
				continue
			}
			queued[sym] = true
			queue = append(queue, workItem{
				sym:        sym,
				candKey:    candKey,
				coroBridge: coroBridge,
				depth:      depth,
				calls:      callCounts[sym],
				cost:       effCost,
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
	for len(queue) > 0 && importedCount < maxUnit {
		item := queue[0]
		queue = queue[1:]
		cand := idx.inlineables[item.candKey]
		if cand == nil || defined[item.sym] {
			continue
		}
		if !item.coroBridge {
			// Check arity compatibility if caller already has a declaration for cand.sym.
			if di, ok := declIdx[cand.sym]; ok {
				existing := &unit.Decls[di]
				if len(existing.ParamTypes) != len(cand.fs.ParamTypes) ||
					len(existing.ResultTypes) != len(cand.fs.ResultTypes) ||
					existing.HasClosureEnv {
					continue
				}
			}
		}

		body := cand.decodeBody()
		if body == nil {
			continue
		}
		mfn, err := mir.BuildFunc(cand.pkg, cand.fs, body, spec)
		if err != nil {
			continue
		}
		mfn.Name = cand.sym
		if mir.VerifyEnabled() {
			if err := mir.Verify(mfn); err != nil {
				continue
			}
		}
		pOpts := pass.DefaultOptions(optLevel)
		pOpts.Pkg = cand.pkg
		pOpts.NoEscapeParamMask = idx.NoEscapeMask
		pOpts.RetAliasParamMask = idx.RetAliasMask
		pOpts.EnvFieldNoEscapeMask = idx.EnvFieldNoEscapeMask
		pOpts.EscapeSummary = idx.EscapeSummary
		pOpts.IfaceEscapeSummary = idx.IfaceEscapeSummary
		pOpts.UniqueIfaceImpl = idx.UniqueIfaceImpl
		pOpts.FactoryIfaceMethod = idx.FactoryIfaceMethod
		if err := pass.RunFunc(mfn, cand.pkg.Types, pOpts, nil); err != nil {
			continue
		}

		// Double-check MIR contains no coroutine/vtable/unsupported ops.
		safeMIR := true
		for i := range mfn.Values {
			v := &mfn.Values[i]
			switch v.Op {
			case mir.OpMakeInterface:
				// Allow empty-interface boxing (`any`, len(Methods) == 0, e.g. cold panic guards
				// `panic("...")` / `panic(&ValueError{...})`) and i2e (-2); remap source vtable index below.
				if item.coroBridge {
					safeMIR = false
				} else if v.AuxInt >= 0 {
					if int(v.AuxInt) >= len(cand.pkg.VTables) || len(cand.pkg.VTables[v.AuxInt].Methods) != 0 {
						safeMIR = false
					}
				} else if v.AuxInt != -1 && v.AuxInt != -2 {
					safeMIR = false
				}
			case mir.OpPanic:
				// Allowed on non-coro inline candidates (coroBridge stays panic-free).
				if item.coroBridge {
					safeMIR = false
				}
			case mir.OpCoroSuspend, mir.OpGoSpawn, mir.OpDeferPush, mir.OpDeferRun,
				mir.OpTypeAssert, mir.OpMakeClosure,
				mir.OpIfaceInvoke, mir.OpRecover, mir.OpMapMake, mir.OpChanMake,
				mir.OpChanSend, mir.OpChanRecv, mir.OpChanSelect:
				safeMIR = false
			case mir.OpCallClosure:
				if item.coroBridge {
					safeMIR = false
				}
			case mir.OpCall, mir.OpForeignCall:
				if coro.IsLeafSuspendSym(v.AuxSym) {
					safeMIR = false
				}
			}
			if !safeMIR {
				break
			}
		}
		if !safeMIR {
			continue
		}

		fileBase := fti.ensurePkgFiles(cand.pkg, cand.pkgPath)
		shiftLine := func(packed uint32) uint32 {
			fi := packed >> 20
			if fi == 0 {
				return packed
			}
			nfi := fi + fileBase
			if nfi > 0xFFF {
				nfi = 0xFFF
			}
			return (nfi << 20) | (packed & 0xFFFFF)
		}

		shiftedParams := make([]hir.TypeID, len(cand.fs.ParamTypes))
		for i, pt := range cand.fs.ParamTypes {
			shiftedParams[i] = fti.remapType(cand.pkg, cand.pkgPath, pt)
		}
		shiftedResults := make([]hir.TypeID, len(cand.fs.ResultTypes))
		for i, rt := range cand.fs.ResultTypes {
			shiftedResults[i] = fti.remapType(cand.pkg, cand.pkgPath, rt)
		}

		if item.coroBridge {
			var resTid hir.TypeID
			if len(cand.fs.ResultTypes) == 1 {
				resTid = cand.fs.ResultTypes[0]
			}
			bridgeFn, ok := coro.LowerCrossPkgCoroBridge(
				mfn, cand.pkg, cand.fs.ParamTypes, resTid, unitRawPtrTid, maySuspendExt,
			)
			if !ok {
				continue
			}
			mfn = bridgeFn
			mfn.Line = shiftLine(mfn.Line)
			for i := range mfn.Values {
				// Preserve unitRawPtrTid emitted by LowerCrossPkgCoroBridge; remap source package types.
				v := &mfn.Values[i]
				if v.Op == mir.OpParam && (v.AuxInt == 0 || v.AuxInt == 1) {
					v.Type = unitRawPtrTid
				} else if v.Op == mir.OpConstNil && v.Type == unitRawPtrTid {
					// Already in unit.Types space.
				} else {
					v.Type = fti.remapType(cand.pkg, cand.pkgPath, v.Type)
				}
				v.Line = shiftLine(v.Line)
			}
			bridgeParams := make([]hir.TypeID, 0, 2+len(shiftedParams))
			bridgeParams = append(bridgeParams, unitRawPtrTid, unitRawPtrTid)
			bridgeParams = append(bridgeParams, shiftedParams...)
			if di, ok := declIdx[item.sym]; ok {
				unit.Decls[di].IsExternal = false
				unit.Decls[di].AvailableExternally = true
				unit.Decls[di].IsCoro = true
				unit.Decls[di].ParamTypes = bridgeParams
				unit.Decls[di].ResultTypes = shiftedResults
			} else {
				fd := backend.FuncDecl{
					Sym:                 item.sym,
					GoName:              cand.pkg.Str(cand.fs.Name),
					ParamTypes:          bridgeParams,
					ResultTypes:         shiftedResults,
					LinkNamespace:       cand.fs.LinkNamespace,
					IsExternal:          false,
					AvailableExternally: true,
					IsCoro:              true,
				}
				backend.ClassifyFuncDecl(spec, unit.Types, &fd)
				declIdx[item.sym] = len(unit.Decls)
				unit.Decls = append(unit.Decls, fd)
			}
		} else {
			mfn.Line = shiftLine(mfn.Line)
			for i := range mfn.Values {
				v := &mfn.Values[i]
				v.Type = fti.remapType(cand.pkg, cand.pkgPath, v.Type)
				if v.Op == mir.OpCallClosure && v.AuxInt > 0 {
					v.AuxInt = int64(fti.remapType(cand.pkg, cand.pkgPath, hir.TypeID(v.AuxInt)))
				} else if v.Op == mir.OpMakeInterface && v.AuxInt >= 0 {
					v.AuxInt = fti.remapEmptyVTable(cand.pkg, cand.pkgPath, int(v.AuxInt))
				}
				v.Line = shiftLine(v.Line)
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
				backend.ClassifyFuncDecl(spec, unit.Types, &fd)
				declIdx[cand.sym] = len(unit.Decls)
				unit.Decls = append(unit.Decls, fd)
			}
		}

		// Declare any callees and globals referenced inside mfn that unit doesn't know yet.
		for i := range mfn.Values {
			v := &mfn.Values[i]
			if v.Op == mir.OpCall && v.AuxSym != "" {
				if _, exists := declIdx[v.AuxSym]; !exists && !strings.HasPrefix(v.AuxSym, "__llgo2_") {
					declareExternalFromSrcPkg(unit, cand.pkg, cand.pkgPath, v.AuxSym, fti, unitRawPtrTid, spec, declIdx)
				}
			} else if v.Op == mir.OpGlobalAddr && v.AuxSym != "" {
				if !globalDeclared[v.AuxSym] {
					declareExternalGlobalFromSrcPkg(unit, cand.pkg, cand.pkgPath, v.AuxSym, fti, globalDeclared)
				}
			}
		}

		defined[item.sym] = true
		unit.Funcs = append(unit.Funcs, mfn)
		importedCount++

		if item.depth < maxDepth {
			enqueueFromFunc(mfn, item.depth+1)
		}
	}
}

func declareExternalFromSrcPkg(
	unit *backend.Unit,
	srcPkg *hir.Package,
	srcPkgPath string,
	sym string,
	fti *foreignTypeImporter,
	unitRawPtrTid hir.TypeID,
	spec *target.Spec,
	declIdx map[string]int,
) {
	remapSlice := func(ts []hir.TypeID) []hir.TypeID {
		out := make([]hir.TypeID, len(ts))
		for i, t := range ts {
			out[i] = fti.remapType(srcPkg, srcPkgPath, t)
		}
		return out
	}
	isCoroSym := strings.HasSuffix(sym, "$coro")
	lookupSym := sym
	if isCoroSym {
		lookupSym = strings.TrimSuffix(sym, "$coro")
	}
	prependCoroParams := func(ps []hir.TypeID) []hir.TypeID {
		if !isCoroSym {
			return ps
		}
		out := make([]hir.TypeID, 0, 2+len(ps))
		out = append(out, unitRawPtrTid, unitRawPtrTid)
		out = append(out, ps...)
		return out
	}
	for i := range srcPkg.Funcs {
		fs := &srcPkg.Funcs[i]
		if srcPkg.Str(fs.Sym) == lookupSym {
			fd := backend.FuncDecl{
				Sym:           sym,
				GoName:        srcPkg.Str(fs.Name),
				ParamTypes:    prependCoroParams(remapSlice(fs.ParamTypes)),
				ResultTypes:   remapSlice(fs.ResultTypes),
				LinkNamespace: fs.LinkNamespace,
				VariadicC:     (fs.Flags & hir.FlagVariadicC) != 0,
				IsExternal:    true,
				IsCoro:        isCoroSym,
				HasClosureEnv: len(fs.ParamNames) > 0 && srcPkg.Str(fs.ParamNames[0]) == ".env",
			}
			if fd.VariadicC && len(fd.ParamTypes) > 0 {
				fd.ParamTypes = fd.ParamTypes[:len(fd.ParamTypes)-1]
			}
			backend.ClassifyFuncDecl(spec, unit.Types, &fd)
			declIdx[sym] = len(unit.Decls)
			unit.Decls = append(unit.Decls, fd)
			return
		}
	}
	for _, ex := range srcPkg.Externals {
		if !ex.IsGlobal && srcPkg.Str(ex.Sym) == lookupSym {
			fd := backend.FuncDecl{
				Sym:           sym,
				ParamTypes:    prependCoroParams(remapSlice(ex.ParamTypes)),
				ResultTypes:   remapSlice(ex.ResultTypes),
				LinkNamespace: ex.LinkNamespace,
				VariadicC:     (ex.Flags & hir.FlagVariadicC) != 0,
				IsExternal:    true,
				IsCoro:        isCoroSym,
			}
			if fd.VariadicC && len(fd.ParamTypes) > 0 {
				fd.ParamTypes = fd.ParamTypes[:len(fd.ParamTypes)-1]
			}
			backend.ClassifyFuncDecl(spec, unit.Types, &fd)
			declIdx[sym] = len(unit.Decls)
			unit.Decls = append(unit.Decls, fd)
			return
		}
	}
	if lookupSym == "sync.(*Once).doSlow" {
		aliasSym := "sync.(*Once).Do"
		if isCoroSym {
			aliasSym += "$coro"
		}
		declareExternalFromSrcPkg(unit, srcPkg, srcPkgPath, aliasSym, fti, unitRawPtrTid, spec, declIdx)
		if ai, ok := declIdx[aliasSym]; ok {
			fd := unit.Decls[ai]
			fd.Sym = sym
			fd.GoName = "doSlow"
			fd.IsExternal = true
			fd.AvailableExternally = false
			fd.IsCoro = isCoroSym
			backend.ClassifyFuncDecl(spec, unit.Types, &fd)
			declIdx[sym] = len(unit.Decls)
			unit.Decls = append(unit.Decls, fd)
			return
		}
	}
}

func declareExternalGlobalFromSrcPkg(
	unit *backend.Unit,
	srcPkg *hir.Package,
	srcPkgPath string,
	sym string,
	fti *foreignTypeImporter,
	globalDeclared map[string]bool,
) {
	for _, g := range srcPkg.Globals {
		if srcPkg.Str(g.Sym) == sym {
			gt := fti.remapType(srcPkg, srcPkgPath, g.Type)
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
			gt := fti.remapType(srcPkg, srcPkgPath, ex.GlobalType)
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
