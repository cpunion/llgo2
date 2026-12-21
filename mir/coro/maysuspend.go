package coro

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/hir/reach"
)

// MaySuspendIndex holds closed-world whole-program suspension facts computed
// once over all reachable HIR packages (at every opt level -O0..-O3/-g).
type MaySuspendIndex struct {
	Ext         *ExternalMaySuspend
	Fingerprint string
	pkgFP       map[string]string
}

func (idx *MaySuspendIndex) PkgFingerprint(impPath string) string {
	if idx == nil {
		return ""
	}
	if fp, ok := idx.pkgFP[impPath]; ok && fp != "" {
		return fp
	}
	return idx.Fingerprint
}

// BuildMaySuspendIndex computes the exact closed-world fixpoint of functions,
// interface method signatures, and closure signatures that may suspend a
// stackless coroutine (channel ops, select, netpoll, sync mutex/sema/cond,
// timers/sleep, Gosched, synctest, and non-trivial preemptible loops).
func BuildMaySuspendIndex(
	readers map[string]*hir.Reader,
	reachRep *reach.Report,
	salt string,
	debugOut io.Writer,
) *MaySuspendIndex {
	ext := &ExternalMaySuspend{
		WholeProgram:      true,
		Funcs:             make(map[string]bool),
		NoSuspendWrappers: make(map[string]bool),
		IfaceMethods:      make(map[string]bool),
		ClosureSigs:       make(map[string]bool),
		DirectCoroSyms:    make(map[string]bool),
		FactoryIfaces:     make(map[string]FactoryIfaceInfo),
	}

	type msNode struct {
		pkgPath      string
		sym          string
		maySusp          bool
		hasAnyLoop       bool
		hasKnownOnceDo   bool
		hasUnknownOnceDo bool
		mutexLocks       uint8 // bit 0=Mutex.Lock, 1=RWMutex.Lock, 2=RWMutex.RLock
		mutexUnlocks     uint8 // bit 0=Mutex.Unlock, 1=RWMutex.Unlock, 2=RWMutex.RUnlock
		reason       string
		directCalls  []string
		deferTargets []string
		ifaceKeys    []string // CanonicalMethodSigKey
		closureKeys  []string // CanonicalFuncSigKey
		isClosureKey string   // non-empty if address-taken via ExprClosure
	}
	debugMS := debugOut != nil
	markReason := func(nd *msNode, r string) {
		nd.maySusp = true
		if debugMS && nd.reason == "" {
			nd.reason = r
		}
	}

	// Collect reachable packages in deterministic order.
	pkgPaths := make([]string, 0, len(readers))
	for p, r := range readers {
		if r == nil || r.Pkg == nil {
			continue
		}
		if reachRep != nil && !reachRep.ReachablePkgs[p] {
			continue
		}
		pkgPaths = append(pkgPaths, p)
	}
	sort.Strings(pkgPaths)

	// Map every known function symbol to its canonical method, closure signature keys,
	// and parameter types (for tracking flows into named function types like context.CancelFunc).
	type pkgParamTypes struct {
		pkg    *hir.Package
		params []hir.TypeID
	}
	methodSigBySym := make(map[string]string, 4096)
	closureSigBySym := make(map[string]string, 4096)
	funcParamsBySym := make(map[string]pkgParamTypes, 4096)
	for _, p := range pkgPaths {
		pkg := readers[p].Pkg
		for i := range pkg.Funcs {
			fs := &pkg.Funcs[i]
			sym := pkg.Str(fs.Sym)
			if sym == "" {
				continue
			}
			if len(fs.ParamTypes) >= 1 {
				methodSigBySym[sym] = CanonicalFuncSigKey(pkg, fs.ParamTypes[1:], fs.ResultTypes)
			}
			cParams := fs.ParamTypes
			if len(fs.ParamNames) > 0 && pkg.Str(fs.ParamNames[0]) == ".env" && len(cParams) > 0 {
				cParams = cParams[1:]
			}
			closureSigBySym[sym] = CanonicalFuncSigKey(pkg, cParams, fs.ResultTypes)
			if len(fs.ParamTypes) > 0 {
				funcParamsBySym[sym] = pkgParamTypes{pkg: pkg, params: fs.ParamTypes}
			}
		}
	}

	// Collect all closed-world interface method targets keyed by exact interface
	// type + method (`<CanonicalTypeKey(ifaceTid)>::<bareMethodName>`), isolating
	// distinct interfaces that happen to share a method signature (e.g. io.Writer
	// vs hash.Hash).
	ifaceTargets := make(map[string][]string)
	ifaceSeen := make(map[string]map[string]struct{})
	addIfaceTarget := func(key, msym string) {
		if key == "" || msym == "" {
			return
		}
		s := ifaceSeen[key]
		if s == nil {
			s = make(map[string]struct{}, 4)
			ifaceSeen[key] = s
		}
		if _, dup := s[msym]; dup {
			return
		}
		s[msym] = struct{}{}
		ifaceTargets[key] = append(ifaceTargets[key], msym)
	}

	// Track every concrete type's method table (from reachable VTables) so we
	// can accurately match dynamic type assertions / interface conversions x.(I)
	// ONLY against concrete types that implement ALL methods of interface I!
	type concreteMethodEntry struct {
		sig  string
		syms []string
	}
	type concreteTypeMethods struct {
		byName map[string][]concreteMethodEntry // normalized method name ("Name" or "pkg.name") -> entries with sig
	}
	var allConcreteTypes []concreteTypeMethods
	seenConcrete := make(map[string]bool)

	type ifaceMethodReq struct {
		matchName string // "Name" (exported) or "pkg.name" (unexported), matching vt.AllMethodNames before '('
		bare      string // bare method name without pkg prefix, matching CanonicalIfaceMethodKey
		sig       string
	}
	type ifaceSpec struct {
		key     string
		methods []ifaceMethodReq
	}
	type ifaceSubEdge struct {
		srcKey  string
		dstSpec ifaceSpec
	}
	// dynAssertedIfaces holds ONLY non-empty interfaces that can dynamically receive
	// concrete types from `any` (via ExprTypeAssert, `any -> I` ExprConvert, or
	// reflection mutation). Purely static interfaces with direct concrete->I VTables
	// stay isolated from unrelated concrete types in allConcreteTypes!
	dynAssertedIfaces := make(map[string]ifaceSpec)
	var ifaceSubEdges []ifaceSubEdge
	seenSubEdge := make(map[string]bool)
	buildIfaceSpec := func(pkg *hir.Package, tid hir.TypeID) (ifaceSpec, bool) {
		if pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
			return ifaceSpec{}, false
		}
		itd := &pkg.Types[tid]
		if itd.Kind != hir.TypeInterface || len(itd.Fields) == 0 {
			return ifaceSpec{}, false
		}
		ikey := CanonicalTypeKey(pkg, tid)
		reqs := make([]ifaceMethodReq, len(itd.Fields))
		for fi, f := range itd.Fields {
			raw := pkg.Str(f.Name)
			matchName := strings.ReplaceAll(raw, "\x1f", ".")
			bare := raw
			if idx := strings.LastIndexByte(bare, '\x1f'); idx >= 0 {
				bare = bare[idx+1:]
			}
			reqs[fi] = ifaceMethodReq{
				matchName: matchName,
				bare:      bare,
				sig:       CanonicalSigTypeKey(pkg, f.Type, nil, 0),
			}
		}
		return ifaceSpec{key: ikey, methods: reqs}, true
	}
	type closureSubEdge struct {
		srcKey string
		dstKey string
		why    string
	}
	var closureSubEdges []closureSubEdge
	seenClosureEdge := make(map[string]bool)
	addClosureSubEdge := func(srcKey, dstKey, why string) {
		if srcKey == "" || dstKey == "" || srcKey == dstKey {
			return
		}
		ek := srcKey + "->" + dstKey
		if !seenClosureEdge[ek] {
			seenClosureEdge[ek] = true
			closureSubEdges = append(closureSubEdges, closureSubEdge{srcKey: srcKey, dstKey: dstKey, why: why})
		}
	}
	namedSigKey := func(pkg *hir.Package, tid hir.TypeID) (namedKey, baseKey string, ok bool) {
		if pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
			return "", "", false
		}
		td := &pkg.Types[tid]
		if td.Kind != hir.TypeSignature || td.Name == 0 {
			return "", "", false
		}
		nm := pkg.Str(td.Name)
		if nm == "" {
			return "", "", false
		}
		base := CanonicalSigTypeKey(pkg, tid, nil, 0)
		return "NF:" + nm + ":" + base, base, true
	}

	var recordDynIfaceType func(pkg *hir.Package, tid hir.TypeID)
	recordDynIfaceType = func(pkg *hir.Package, tid hir.TypeID) {
		if pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
			return
		}
		itd := &pkg.Types[tid]
		if itd.Kind == hir.TypeTuple {
			for _, f := range itd.Fields {
				recordDynIfaceType(pkg, f.Type)
			}
			return
		}
		if nk, bk, ok := namedSigKey(pkg, tid); ok {
			addClosureSubEdge(bk, nk, "dynIface:"+pkg.Path)
			return
		}
		spec, ok := buildIfaceSpec(pkg, tid)
		if !ok {
			return
		}
		if _, exists := dynAssertedIfaces[spec.key]; !exists {
			dynAssertedIfaces[spec.key] = spec
		}
	}
	var recordReflectBoxedIfaces func(pkg *hir.Package, tid hir.TypeID, depth int, seen map[hir.TypeID]bool)
	recordReflectBoxedIfaces = func(pkg *hir.Package, tid hir.TypeID, depth int, seen map[hir.TypeID]bool) {
		if pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) || depth > 16 || seen[tid] {
			return
		}
		seen[tid] = true
		td := &pkg.Types[tid]
		switch td.Kind {
		case hir.TypeInterface:
			if len(td.Fields) > 0 {
				recordDynIfaceType(pkg, tid)
			}
		case hir.TypeSignature:
			if nk, bk, ok := namedSigKey(pkg, tid); ok {
				addClosureSubEdge(bk, nk, "reflectBox:"+pkg.Path)
			}
		case hir.TypePointer, hir.TypeSlice, hir.TypeArray:
			recordReflectBoxedIfaces(pkg, td.Elem, depth+1, seen)
		case hir.TypeMap:
			recordReflectBoxedIfaces(pkg, td.Key, depth+1, seen)
			recordReflectBoxedIfaces(pkg, td.Elem, depth+1, seen)
		case hir.TypeStruct:
			for _, f := range td.Fields {
				fn := pkg.Str(f.Name)
				isExp := false
				if fn != "" && !strings.ContainsRune(fn, '\x1f') {
					r, _ := utf8.DecodeRuneInString(fn)
					isExp = unicode.IsUpper(r)
				}
				if !isExp {
					if !f.Embedded {
						continue
					}
					// An unexported embedded field itself has flagEmbedRO (not settable
					// via reflect.Value.Set), EXCEPT promoted exported fields of an
					// embedded struct (or pointer to struct).
					ft := f.Type
					if ft != 0 && int(ft) < len(pkg.Types) && pkg.Types[ft].Kind == hir.TypePointer {
						ft = pkg.Types[ft].Elem
					}
					if ft == 0 || int(ft) >= len(pkg.Types) || pkg.Types[ft].Kind != hir.TypeStruct {
						continue
					}
					recordReflectBoxedIfaces(pkg, ft, depth+1, seen)
					continue
				}
				recordReflectBoxedIfaces(pkg, f.Type, depth+1, seen)
			}
		}
	}
	reflectMutReachable := reachRep == nil
	if reachRep != nil {
		if rpkg := readers["reflect"]; rpkg != nil && rpkg.Pkg != nil {
			if kf := reachRep.ReachableFuncs["reflect"]; len(kf) > 0 {
				for i := range rpkg.Pkg.Funcs {
					fs := &rpkg.Pkg.Funcs[i]
					if !kf[fs.ID] {
						continue
					}
					switch rpkg.Pkg.Str(fs.Sym) {
					case "reflect.Value.Set", "reflect.Value.SetIterValue", "reflect.Copy", "reflect.Append", "reflect.AppendSlice", "reflect.Value.SetMapIndex":
						reflectMutReachable = true
					}
				}
			}
		}
	}

	for _, p := range pkgPaths {
		pkg := readers[p].Pkg
		var keepVTs map[int]bool
		if reachRep != nil {
			keepVTs = reachRep.ReachableVTables[p]
		}
		for vi := range pkg.VTables {
			if keepVTs != nil && !keepVTs[vi] {
				continue
			}
			vt := &pkg.VTables[vi]
			if vt.IfaceType != 0 && int(vt.IfaceType) < len(pkg.Types) {
				itd := pkg.Types[vt.IfaceType]
				if itd.Kind == hir.TypeInterface && len(itd.Fields) > 0 {
					for si, msymID := range vt.Methods {
						if si >= len(itd.Fields) {
							break
						}
						mname := pkg.Str(itd.Fields[si].Name)
						msym := pkg.Str(msymID)
						if mname == "" || msym == "" {
							continue
						}
						key := CanonicalIfaceMethodKey(pkg, vt.IfaceType, mname, si, nil, 0)
						addIfaceTarget(key, msym)
					}
				} else if reflectMutReachable && vt.ConcreteType != 0 {
					recordReflectBoxedIfaces(pkg, vt.ConcreteType, 0, make(map[hir.TypeID]bool))
				}
			}
			if len(vt.AllMethodNames) > 0 {
				ctKey := p + "#" + pkg.Str(vt.ConcreteSym)
				if !seenConcrete[ctKey] {
					seenConcrete[ctKey] = true
					cm := concreteTypeMethods{byName: make(map[string][]concreteMethodEntry, len(vt.AllMethodNames))}
					addCM := func(mname, sym string) {
						sig, ok := methodSigBySym[sym]
						if !ok || mname == "" || sym == "" {
							return
						}
						// vt.AllMethodNames uses canonicalMethodKey format:
						// "Name(params)(results)" or "pkg/path.name(params)(results)".
						matchName := mname
						if idx := strings.IndexByte(matchName, '('); idx >= 0 {
							matchName = matchName[:idx]
						}
						matchName = strings.ReplaceAll(matchName, "\x1f", ".")
						entries := cm.byName[matchName]
						for ei := range entries {
							if entries[ei].sig == sig {
								entries[ei].syms = append(entries[ei].syms, sym)
								cm.byName[matchName] = entries
								return
							}
						}
						cm.byName[matchName] = append(entries, concreteMethodEntry{sig: sig, syms: []string{sym}})
					}
					for ai := 0; ai < len(vt.AllMethodNames) && ai < len(vt.AllMethodSyms); ai++ {
						mname := pkg.Str(vt.AllMethodNames[ai])
						addCM(mname, pkg.Str(vt.AllMethodSyms[ai]))
						if ai < len(vt.AllMethodDirectSyms) {
							addCM(mname, pkg.Str(vt.AllMethodDirectSyms[ai]))
						}
					}
					if len(cm.byName) > 0 {
						allConcreteTypes = append(allConcreteTypes, cm)
					}
				}
			}
		}
	}

	// Track all truly escaping address-taken functions/closures grouped by canonical signature.
	closureTargets := make(map[string][]string)
	closureTargetSeen := make(map[string]map[string]struct{})
	addClosureTargetKey := func(sig, sym string) {
		if sig == "" || sym == "" {
			return
		}
		s := closureTargetSeen[sig]
		if s == nil {
			s = make(map[string]struct{}, 4)
			closureTargetSeen[sig] = s
		}
		if _, dup := s[sym]; dup {
			return
		}
		s[sym] = struct{}{}
		closureTargets[sig] = append(closureTargets[sig], sym)
	}
	addClosureTarget := func(sym string) {
		sig, ok := closureSigBySym[sym]
		if !ok || sym == "" {
			return
		}
		addClosureTargetKey(sig, sym)
	}

	var nodes []msNode
	bySym := make(map[string]int, 4096)

	// Precompute single-concrete-interface factory functions (e.g. crypto/sha256.New
	// always returning *crypto/internal/fips140/sha256.Digest as hash.Hash) so
	// callers like crypto/sha256.Sum256 resolve h.Write/h.Sum directly to their
	// concrete non-suspending methods instead of inheriting MaySuspend from
	// unrelated hash.Hash implementations (e.g. hash/crc32 sync.Once.Do).
	type factoryIfaceInfo struct {
		ifaceKey string
		mnames   []string
		msyms    []string
	}
	makeFactoryInfo := func(pkg *hir.Package, vtIdx int) (factoryIfaceInfo, bool) {
		if pkg == nil || vtIdx < 0 || vtIdx >= len(pkg.VTables) {
			return factoryIfaceInfo{}, false
		}
		vt := &pkg.VTables[vtIdx]
		if vt.IfaceType == 0 || int(vt.IfaceType) >= len(pkg.Types) {
			return factoryIfaceInfo{}, false
		}
		itd := &pkg.Types[vt.IfaceType]
		if itd.Kind != hir.TypeInterface || len(itd.Fields) == 0 || len(vt.Methods) != len(itd.Fields) {
			return factoryIfaceInfo{}, false
		}
		mnames := make([]string, len(itd.Fields))
		msyms := make([]string, len(vt.Methods))
		for k := range itd.Fields {
			mnames[k] = pkg.Str(itd.Fields[k].Name)
			msyms[k] = pkg.Str(vt.Methods[k])
			if mnames[k] == "" || msyms[k] == "" {
				return factoryIfaceInfo{}, false
			}
		}
		return factoryIfaceInfo{
			ifaceKey: CanonicalTypeKey(pkg, vt.IfaceType),
			mnames:   mnames,
			msyms:    msyms,
		}, true
	}
	sameFactoryInfo := func(a, b factoryIfaceInfo) bool {
		if a.ifaceKey != b.ifaceKey || len(a.msyms) != len(b.msyms) {
			return false
		}
		for k := range a.msyms {
			if a.msyms[k] != b.msyms[k] || a.mnames[k] != b.mnames[k] {
				return false
			}
		}
		return true
	}
	factoryIface := make(map[string]factoryIfaceInfo, 128)
	for _, p := range pkgPaths {
		r := readers[p]
		pkg := r.Pkg
		var keepFuncs map[hir.FuncID]bool
		if reachRep != nil {
			keepFuncs = reachRep.ReachableFuncs[p]
		}
		for i := range pkg.Funcs {
			fs := &pkg.Funcs[i]
			if keepFuncs != nil && !keepFuncs[fs.ID] {
				continue
			}
			if (fs.Flags&hir.FlagHasBody) == 0 || (fs.Flags&(hir.FlagGeneric|hir.FlagVariadicC|hir.FlagIsInit)) != 0 ||
				fs.LinkNamespace != directive.LinkGo || fs.BuiltinOp != directive.BuiltinNone {
				continue
			}
			if len(fs.ResultTypes) != 1 {
				continue
			}
			rtid := fs.ResultTypes[0]
			if rtid == 0 || int(rtid) >= len(pkg.Types) ||
				pkg.Types[rtid].Kind != hir.TypeInterface || len(pkg.Types[rtid].Fields) == 0 {
				continue
			}
			body, err := r.DecodeBodyTransient(fs.ID)
			if err != nil || body == nil || len(body.Stmts) == 0 {
				continue
			}
			vtIdx := -1
			ok := true
			var walkRet func(stmts []hir.Stmt)
			walkRet = func(stmts []hir.Stmt) {
				for j := range stmts {
					if !ok {
						return
					}
					st := &stmts[j]
					switch st.Kind {
					case hir.StmtReturn:
						if st.Expr.Kind == hir.ExprConstNil {
							// Nil interface return cannot dispatch to any concrete method.
						} else if st.Expr.Kind == hir.ExprMakeIface && st.Expr.IntVal >= 0 && int(st.Expr.IntVal) < len(pkg.VTables) {
							if vtIdx < 0 {
								vtIdx = int(st.Expr.IntVal)
							} else if vtIdx != int(st.Expr.IntVal) {
								ok = false
								return
							}
						} else {
							ok = false
							return
						}
					case hir.StmtIf:
						walkRet(st.Body)
						walkRet(st.ElseBody)
					case hir.StmtFor:
						walkRet(st.Body)
						walkRet(st.Post)
					case hir.StmtLabel:
						walkRet(st.Body)
					}
				}
			}
			walkRet(body.Stmts)
			if ok && vtIdx >= 0 {
				if fi, valid := makeFactoryInfo(pkg, vtIdx); valid {
					if sym := pkg.Str(fs.Sym); sym != "" {
						factoryIface[sym] = fi
						ext.FactoryIfaces[sym] = FactoryIfaceInfo{
							IfaceKey: fi.ifaceKey,
							MNames:   fi.mnames,
							MSyms:    fi.msyms,
						}
					}
				}
			}
		}
	}

	exprTypes := func(exprs []hir.Expr) []hir.TypeID {
		if len(exprs) == 0 {
			return nil
		}
		out := make([]hir.TypeID, len(exprs))
		for i := range exprs {
			out[i] = exprs[i].Type
		}
		return out
	}

	// Scan all reachable function bodies (INCLUDING FlagIsInit!).
	for _, p := range pkgPaths {
		r := readers[p]
		pkg := r.Pkg
		suppressLoopPreempt := hir.SuppressLoopPreempt(pkg.Path)
		var keepFuncs map[hir.FuncID]bool
		if reachRep != nil {
			keepFuncs = reachRep.ReachableFuncs[p]
		}
		for i := range pkg.Funcs {
			fs := &pkg.Funcs[i]
			if keepFuncs != nil && !keepFuncs[fs.ID] && (fs.Flags&hir.FlagIsInit) == 0 {
				continue
			}
			sym := pkg.Str(fs.Sym)
			if sym == "" {
				continue
			}
			if (fs.Flags & hir.FlagHasBody) == 0 {
				continue
			}
			if (fs.Flags & (hir.FlagGeneric | hir.FlagVariadicC)) != 0 {
				continue
			}
			if fs.LinkNamespace != directive.LinkGo || fs.BuiltinOp != directive.BuiltinNone {
				continue
			}
			body, err := r.DecodeBodyTransient(fs.ID)
			if err != nil || body == nil {
				continue
			}
			if _, dup := bySym[sym]; dup {
				continue
			}
			idx := len(nodes)
			bySym[sym] = idx
			nodes = append(nodes, msNode{pkgPath: p, sym: sym})
			nd := &nodes[idx]
			if IsNoSuspendLeafWrapper(sym) {
				continue
			}
			if IsLeafSuspendSym(sym) || (fs.Flags&hir.FlagMaySuspend) != 0 {
				markReason(nd, "self-leaf")
			}
			fnSuppressPreempt := suppressLoopPreempt || (fs.Flags&hir.FlagNoSplit) != 0

			// Pre-scan for constant-local closure bindings (`q := strconv.Quote; q(x)`)
			// so calling a single-assigned local function variable resolves directly
			// to its target symbol instead of polluting closure signatures (like `func(string) string`
			// contaminating `net/netip.parseAddrError.Error` -> `error.Error()`!).
			constLocalSym := make(map[int32]string)
			dirtyLocal := make(map[int32]bool)
			localValEscapes := make(map[int32]bool)
			constLocalIface := make(map[int32]factoryIfaceInfo)
			dirtyIfaceLocal := make(map[int32]bool)
			for li, lv := range body.Locals {
				if lv.IsParam {
					dirtyLocal[int32(li)] = true
					dirtyIfaceLocal[int32(li)] = true
				}
			}
			exprFactoryInfo := func(e *hir.Expr) (factoryIfaceInfo, bool) {
				if e == nil {
					return factoryIfaceInfo{}, false
				}
				switch e.Kind {
				case hir.ExprMakeIface:
					if e.IntVal >= 0 {
						return makeFactoryInfo(pkg, int(e.IntVal))
					}
				case hir.ExprCall:
					if int(e.FuncRef) < len(pkg.Funcs) {
						if fi, ok := factoryIface[pkg.Str(pkg.Funcs[e.FuncRef].Sym)]; ok {
							return fi, true
						}
					}
				case hir.ExprExtCall:
					if e.ExtSym != 0 {
						if fi, ok := factoryIface[pkg.Str(e.ExtSym)]; ok {
							return fi, true
						}
					}
				}
				return factoryIfaceInfo{}, false
			}
			var prescanExpr func(e *hir.Expr, inCalleePos bool)
			var prescanStmts func(stmts []hir.Stmt)
			prescanExpr = func(e *hir.Expr, inCalleePos bool) {
				if e == nil || e.Kind == hir.ExprInvalid {
					return
				}
				switch e.Kind {
				case hir.ExprLocal:
					if !inCalleePos {
						localValEscapes[e.LocalIdx] = true
					}
					return
				case hir.ExprAddr:
					if len(e.Args) >= 1 && e.Args[0].Kind == hir.ExprLocal {
						dirtyLocal[e.Args[0].LocalIdx] = true
						dirtyIfaceLocal[e.Args[0].LocalIdx] = true
						localValEscapes[e.Args[0].LocalIdx] = true
					}
				case hir.ExprCallClosure:
					if len(e.Args) >= 1 {
						prescanExpr(&e.Args[0], true)
						for j := 1; j < len(e.Args); j++ {
							prescanExpr(&e.Args[j], false)
						}
						return
					}
				}
				for j := range e.Args {
					prescanExpr(&e.Args[j], false)
				}
			}
			prescanStmts = func(stmts []hir.Stmt) {
				for j := range stmts {
					st := &stmts[j]
					switch st.Kind {
					case hir.StmtAssign:
						if st.Expr.Kind == hir.ExprClosure && int(st.Expr.FuncRef) < len(pkg.Funcs) {
							csym := pkg.Str(pkg.Funcs[st.Expr.FuncRef].Sym)
							if csym == "" {
								dirtyLocal[st.LocalIdx] = true
							} else if prev, ok := constLocalSym[st.LocalIdx]; ok && prev != csym {
								dirtyLocal[st.LocalIdx] = true
							} else {
								constLocalSym[st.LocalIdx] = csym
							}
						} else {
							dirtyLocal[st.LocalIdx] = true
						}
						if fi, ok := exprFactoryInfo(&st.Expr); ok {
							if prev, exists := constLocalIface[st.LocalIdx]; exists && !sameFactoryInfo(prev, fi) {
								dirtyIfaceLocal[st.LocalIdx] = true
							} else {
								constLocalIface[st.LocalIdx] = fi
							}
						} else if st.Expr.Kind != hir.ExprConstNil {
							dirtyIfaceLocal[st.LocalIdx] = true
						}
						prescanExpr(&st.Expr, false)
					case hir.StmtReallocLocal:
						dirtyLocal[st.LocalIdx] = true
						dirtyIfaceLocal[st.LocalIdx] = true
						prescanExpr(&st.Expr, false)
					case hir.StmtDefer:
						prescanExpr(&st.Cond, false)
						prescanExpr(&st.Expr, true)
					case hir.StmtAssignAddr, hir.StmtChanSend, hir.StmtYield:
						prescanExpr(&st.Target, false)
						prescanExpr(&st.Expr, false)
					case hir.StmtReturn, hir.StmtExpr, hir.StmtGo, hir.StmtSwitch:
						prescanExpr(&st.Expr, false)
					case hir.StmtIf:
						prescanExpr(&st.Cond, false)
						prescanStmts(st.Body)
						prescanStmts(st.ElseBody)
					case hir.StmtFor:
						prescanExpr(&st.Cond, false)
						prescanStmts(st.Body)
						prescanStmts(st.Post)
					case hir.StmtLabel:
						prescanStmts(st.Body)
					}
				}
			}
			prescanStmts(body.Stmts)
			for li := range dirtyLocal {
				delete(constLocalSym, li)
			}
			for li := range dirtyIfaceLocal {
				delete(constLocalIface, li)
			}

			var visitExpr func(e *hir.Expr)
			var visitStmts func(stmts []hir.Stmt)
			loopDepth := 0
			recordFlowIntoType := func(dstPkg *hir.Package, dstTid hir.TypeID, src *hir.Expr) {
				if src == nil || src.Kind == hir.ExprInvalid || src.Kind == hir.ExprConstNil {
					return
				}
				dstNK, _, isNamed := namedSigKey(dstPkg, dstTid)
				if !isNamed {
					return
				}
				if src.Kind == hir.ExprClosure && int(src.FuncRef) < len(pkg.Funcs) {
					if csym := pkg.Str(pkg.Funcs[src.FuncRef].Sym); csym != "" {
						addClosureTargetKey(dstNK, csym)
						return
					}
				}
				if src.Kind == hir.ExprLocal {
					if csym, ok := constLocalSym[src.LocalIdx]; ok && csym != "" {
						addClosureTargetKey(dstNK, csym)
						return
					}
				}
				if src.Type == 0 || int(src.Type) >= len(pkg.Types) || pkg.Types[src.Type].Kind != hir.TypeSignature {
					return
				}
				srcKey := CanonicalNamedSigTypeKey(pkg, src.Type, nil, 0)
				if srcKey != dstNK {
					addClosureSubEdge(srcKey, dstNK, "flow:"+sym)
				}
			}
			recordOnceDo := func(args []hir.Expr) {
				if loopDepth == 0 && len(args) >= 2 {
					onceFnSym := ""
					if args[1].Kind == hir.ExprClosure && int(args[1].FuncRef) < len(pkg.Funcs) {
						onceFnSym = pkg.Str(pkg.Funcs[args[1].FuncRef].Sym)
					} else if args[1].Kind == hir.ExprLocal {
						onceFnSym = constLocalSym[args[1].LocalIdx]
					}
					if onceFnSym != "" {
						nd.hasKnownOnceDo = true
						if IsLeafSuspendSym(onceFnSym) {
							markReason(nd, "once-leaf:"+onceFnSym)
						} else if !IsNeverSuspendSym(onceFnSym) && !IsNoSuspendLeafWrapper(onceFnSym) {
							nd.directCalls = append(nd.directCalls, onceFnSym)
						}
						return
					}
				}
				nd.hasUnknownOnceDo = true
			}
			visitExpr = func(e *hir.Expr) {
				if e == nil || e.Kind == hir.ExprInvalid {
					return
				}
				switch e.Kind {
				case hir.ExprChanRecv, hir.ExprChanRecvOk:
					markReason(nd, "chan-recv")
				case hir.ExprCall:
					if int(e.FuncRef) < len(pkg.Funcs) {
						cfs := &pkg.Funcs[e.FuncRef]
						csym := pkg.Str(cfs.Sym)
						if mapped := hir.MidwayArchStringSym(csym); mapped != "" {
							csym = mapped
						}
						lsym := pkg.Str(cfs.LinkSymbol)
						if IsLeafSuspendSym(csym) || IsLeafSuspendSym(lsym) {
							markReason(nd, "leaf:"+csym)
						} else if csym != "" && !IsNeverSuspendSym(csym) && !IsNoSuspendLeafWrapper(csym) && !isInMemoryFmtPrintHIRCall(pkg, csym, e.Args) {
							if lb := shortMutexLockBit(csym); lb != 0 {
								nd.mutexLocks |= lb
							}
							if ub := shortMutexUnlockBit(csym); ub != 0 {
								nd.mutexUnlocks |= ub
							}
							if csym == "sync.(*Once).Do" {
								recordOnceDo(e.Args)
							}
							nd.directCalls = append(nd.directCalls, csym)
						}
						for ai := 0; ai < len(e.Args) && ai < len(cfs.ParamTypes); ai++ {
							recordFlowIntoType(pkg, cfs.ParamTypes[ai], &e.Args[ai])
						}
					}
				case hir.ExprExtCall:
					csym := pkg.Str(e.ExtSym)
					if mapped := hir.MidwayArchStringSym(csym); mapped != "" {
						csym = mapped
					}
					if csym != "" {
						if IsLeafSuspendSym(csym) {
							markReason(nd, "leaf:"+csym)
						} else if !IsNeverSuspendSym(csym) && !IsNoSuspendLeafWrapper(csym) && !isInMemoryFmtPrintHIRCall(pkg, csym, e.Args) {
							if lb := shortMutexLockBit(csym); lb != 0 {
								nd.mutexLocks |= lb
							}
							if ub := shortMutexUnlockBit(csym); ub != 0 {
								nd.mutexUnlocks |= ub
							}
							if csym == "sync.(*Once).Do" {
								recordOnceDo(e.Args)
							}
							nd.directCalls = append(nd.directCalls, csym)
						}
						if pp, ok := funcParamsBySym[csym]; ok {
							for ai := 0; ai < len(e.Args) && ai < len(pp.params); ai++ {
								recordFlowIntoType(pp.pkg, pp.params[ai], &e.Args[ai])
							}
						}
					}
				case hir.ExprForeignCall:
					if e.ExtSym != 0 {
						csym := pkg.Str(e.ExtSym)
						if IsLeafSuspendSym(csym) {
							markReason(nd, "leaf:"+csym)
						}
					} else if int(e.FuncRef) < len(pkg.Funcs) {
						cfs := &pkg.Funcs[e.FuncRef]
						csym := pkg.Str(cfs.Sym)
						if mapped := hir.MidwayArchStringSym(csym); mapped != "" {
							csym = mapped
						}
						lsym := pkg.Str(cfs.LinkSymbol)
						if IsLeafSuspendSym(csym) || IsLeafSuspendSym(lsym) {
							markReason(nd, "leaf:"+lsym)
						}
					}
				case hir.ExprClosure:
					if int(e.FuncRef) < len(pkg.Funcs) {
						csym := pkg.Str(pkg.Funcs[e.FuncRef].Sym)
						if csym != "" {
							addClosureTarget(csym)
							if nk, _, ok := namedSigKey(pkg, e.Type); ok {
								addClosureTargetKey(nk, csym)
							}
						}
					}
				case hir.ExprComposite:
					if e.Type != 0 && int(e.Type) < len(pkg.Types) {
						td := &pkg.Types[e.Type]
						switch td.Kind {
						case hir.TypeStruct:
							for ai := range e.Args {
								fi := ai
								if ai < len(e.FieldInits) && e.FieldInits[ai] >= 0 {
									fi = int(e.FieldInits[ai])
								}
								if fi >= 0 && fi < len(td.Fields) {
									recordFlowIntoType(pkg, td.Fields[fi].Type, &e.Args[ai])
								}
							}
						case hir.TypeArray, hir.TypeSlice:
							for ai := range e.Args {
								recordFlowIntoType(pkg, td.Elem, &e.Args[ai])
							}
						case hir.TypeMap:
							for ai := 0; ai+1 < len(e.Args); ai += 2 {
								recordFlowIntoType(pkg, td.Key, &e.Args[ai])
								recordFlowIntoType(pkg, td.Elem, &e.Args[ai+1])
							}
						}
					}
				case hir.ExprIfaceCall:
					mname := pkg.Str(e.StrVal)
					if mname != "" && len(e.Args) >= 1 {
						resolvedDirect := false
						var fi factoryIfaceInfo
						var hasFI bool
						if e.Args[0].Kind == hir.ExprLocal {
							fi, hasFI = constLocalIface[e.Args[0].LocalIdx]
						} else {
							fi, hasFI = exprFactoryInfo(&e.Args[0])
						}
						if hasFI {
							slot := int(e.FieldIdx)
							if slot >= 0 && slot < len(fi.msyms) && fi.mnames[slot] == mname &&
								CanonicalTypeKey(pkg, e.Args[0].Type) == fi.ifaceKey {
								msym := fi.msyms[slot]
								if msym != "" {
									resolvedDirect = true
									if IsLeafSuspendSym(msym) {
										markReason(nd, "factory-leaf:"+msym)
									} else if !IsNeverSuspendSym(msym) && !IsNoSuspendLeafWrapper(msym) {
										nd.directCalls = append(nd.directCalls, msym)
									}
								}
							}
						}
						if !resolvedDirect {
							key := CanonicalIfaceMethodKey(pkg, e.Args[0].Type, mname, int(e.FieldIdx), exprTypes(e.Args[1:]), e.Type)
							nd.ifaceKeys = append(nd.ifaceKeys, key)
						}
						if int(e.Args[0].Type) < len(pkg.Types) {
							itd := &pkg.Types[e.Args[0].Type]
							if itd.Kind == hir.TypeInterface && int(e.FieldIdx) >= 0 && int(e.FieldIdx) < len(itd.Fields) {
								sigTid := itd.Fields[e.FieldIdx].Type
								if int(sigTid) < len(pkg.Types) && pkg.Types[sigTid].Kind == hir.TypeSignature {
									pi := 0
									for _, pf := range pkg.Types[sigTid].Fields {
										if pf.Offset != 0 {
											break
										}
										if 1+pi < len(e.Args) {
											recordFlowIntoType(pkg, pf.Type, &e.Args[1+pi])
										}
										pi++
									}
								}
							}
						}
					}
				case hir.ExprTypeAssert:
					recordDynIfaceType(pkg, e.Type)
				case hir.ExprMakeIface:
					if e.IntVal == -3 && len(e.Args) >= 1 && int(e.Args[0].Type) < len(pkg.Types) && int(e.Type) < len(pkg.Types) {
						srcTd := &pkg.Types[e.Args[0].Type]
						dstTd := &pkg.Types[e.Type]
						if srcTd.Kind == hir.TypeInterface && dstTd.Kind == hir.TypeInterface && len(dstTd.Fields) > 0 {
							if len(srcTd.Fields) == 0 {
								recordDynIfaceType(pkg, e.Type)
							} else if dstSpec, ok := buildIfaceSpec(pkg, e.Type); ok {
								srcKey := CanonicalTypeKey(pkg, e.Args[0].Type)
								ek := srcKey + "->" + dstSpec.key
								if srcKey != dstSpec.key && !seenSubEdge[ek] {
									seenSubEdge[ek] = true
									ifaceSubEdges = append(ifaceSubEdges, ifaceSubEdge{srcKey: srcKey, dstSpec: dstSpec})
								}
							}
						}
					}
				case hir.ExprConvert:
					if len(e.Args) >= 1 && int(e.Args[0].Type) < len(pkg.Types) && int(e.Type) < len(pkg.Types) {
						recordFlowIntoType(pkg, e.Type, &e.Args[0])
						srcTd := &pkg.Types[e.Args[0].Type]
						dstTd := &pkg.Types[e.Type]
						if srcTd.Kind == hir.TypeInterface && dstTd.Kind == hir.TypeInterface && len(dstTd.Fields) > 0 {
							if len(srcTd.Fields) == 0 {
								recordDynIfaceType(pkg, e.Type)
							} else if dstSpec, ok := buildIfaceSpec(pkg, e.Type); ok {
								srcKey := CanonicalTypeKey(pkg, e.Args[0].Type)
								ek := srcKey + "->" + dstSpec.key
								if srcKey != dstSpec.key && !seenSubEdge[ek] {
									seenSubEdge[ek] = true
									ifaceSubEdges = append(ifaceSubEdges, ifaceSubEdge{srcKey: srcKey, dstSpec: dstSpec})
								}
							}
						}
					}
				case hir.ExprCallClosure:
					if len(e.Args) >= 1 {
						// Direct closure literal call: resolve target precisely without
						// escaping the closure into closureTargets!
						if e.Args[0].Kind == hir.ExprClosure && int(e.Args[0].FuncRef) < len(pkg.Funcs) {
							cfs := &pkg.Funcs[e.Args[0].FuncRef]
							csym := pkg.Str(cfs.Sym)
							lsym := pkg.Str(cfs.LinkSymbol)
							if IsLeafSuspendSym(csym) || IsLeafSuspendSym(lsym) {
								markReason(nd, "leaf:"+csym)
							} else if csym != "" && !IsNeverSuspendSym(csym) && !IsNoSuspendLeafWrapper(csym) {
								if lb := shortMutexLockBit(csym); lb != 0 {
									nd.mutexLocks |= lb
								}
								if ub := shortMutexUnlockBit(csym); ub != 0 {
									nd.mutexUnlocks |= ub
								}
								nd.directCalls = append(nd.directCalls, csym)
							}
							for j := range e.Args[0].Args {
								visitExpr(&e.Args[0].Args[j])
							}
							for j := 1; j < len(e.Args); j++ {
								visitExpr(&e.Args[j])
							}
							return
						}
						if e.Args[0].Kind == hir.ExprLocal {
							if csym, ok := constLocalSym[e.Args[0].LocalIdx]; ok {
								if IsLeafSuspendSym(csym) {
									markReason(nd, "leaf:"+csym)
								} else if !IsNeverSuspendSym(csym) && !IsNoSuspendLeafWrapper(csym) {
									if lb := shortMutexLockBit(csym); lb != 0 {
										nd.mutexLocks |= lb
									}
									if ub := shortMutexUnlockBit(csym); ub != 0 {
										nd.mutexUnlocks |= ub
									}
									nd.directCalls = append(nd.directCalls, csym)
								}
								for j := 1; j < len(e.Args); j++ {
									visitExpr(&e.Args[j])
								}
								return
							}
						}
						if len(e.Args) > 1 && int(e.Args[0].Type) < len(pkg.Types) && pkg.Types[e.Args[0].Type].Kind == hir.TypeSignature {
							pi := 0
							for _, pf := range pkg.Types[e.Args[0].Type].Fields {
								if pf.Offset != 0 {
									break
								}
								if 1+pi < len(e.Args) {
									recordFlowIntoType(pkg, pf.Type, &e.Args[1+pi])
								}
								pi++
							}
						}
						key := CanonicalNamedSigTypeKey(pkg, e.Args[0].Type, exprTypes(e.Args[1:]), e.Type)
						nd.closureKeys = append(nd.closureKeys, key)
					}
				}
				for j := range e.Args {
					visitExpr(&e.Args[j])
				}
			}
			visitStmts = func(stmts []hir.Stmt) {
				for j := range stmts {
					st := &stmts[j]
					switch st.Kind {
					case hir.StmtChanSend, hir.StmtYield:
						markReason(nd, "chan-send/yield")
						if st.Kind == hir.StmtChanSend && int(st.Target.Type) < len(pkg.Types) && pkg.Types[st.Target.Type].Kind == hir.TypeChan {
							recordFlowIntoType(pkg, pkg.Types[st.Target.Type].Elem, &st.Expr)
						}
						visitExpr(&st.Target)
						visitExpr(&st.Expr)
					case hir.StmtFor:
						nd.hasAnyLoop = true
						// Only syntactically infinite loops or atomic spin-wait loops force
						// a function to become MaySuspend on their own (matching mir/builder.go).
						if !fnSuppressPreempt && hir.NeedsLoopPreempt(pkg, st) {
							markReason(nd, "loop-preempt")
						}
						loopDepth++
						visitExpr(&st.Cond)
						visitStmts(st.Body)
						visitStmts(st.Post)
						loopDepth--
					case hir.StmtGo:
						// Spawning a goroutine does NOT suspend the caller and does NOT escape
						// the spawned closure into closureTargets; visit only arg/capture exprs,
						// while still recording named-signature argument flows into the spawned callee.
						switch st.Expr.Kind {
						case hir.ExprCall:
							if int(st.Expr.FuncRef) < len(pkg.Funcs) {
								cfs := &pkg.Funcs[st.Expr.FuncRef]
								for ai := 0; ai < len(st.Expr.Args) && ai < len(cfs.ParamTypes); ai++ {
									recordFlowIntoType(pkg, cfs.ParamTypes[ai], &st.Expr.Args[ai])
								}
							}
						case hir.ExprExtCall:
							csym := pkg.Str(st.Expr.ExtSym)
							if mapped := hir.MidwayArchStringSym(csym); mapped != "" {
								csym = mapped
							}
							if pp, ok := funcParamsBySym[csym]; ok {
								for ai := 0; ai < len(st.Expr.Args) && ai < len(pp.params); ai++ {
									recordFlowIntoType(pp.pkg, pp.params[ai], &st.Expr.Args[ai])
								}
							}
						case hir.ExprCallClosure:
							if len(st.Expr.Args) > 1 && int(st.Expr.Args[0].Type) < len(pkg.Types) && pkg.Types[st.Expr.Args[0].Type].Kind == hir.TypeSignature {
								pi := 0
								for _, pf := range pkg.Types[st.Expr.Args[0].Type].Fields {
									if pf.Offset != 0 {
										break
									}
									if 1+pi < len(st.Expr.Args) {
										recordFlowIntoType(pkg, pf.Type, &st.Expr.Args[1+pi])
									}
									pi++
								}
							}
						case hir.ExprIfaceCall:
							if len(st.Expr.Args) > 1 && int(st.Expr.Args[0].Type) < len(pkg.Types) {
								itd := &pkg.Types[st.Expr.Args[0].Type]
								if itd.Kind == hir.TypeInterface && int(st.Expr.FieldIdx) >= 0 && int(st.Expr.FieldIdx) < len(itd.Fields) {
									sigTid := itd.Fields[st.Expr.FieldIdx].Type
									if int(sigTid) < len(pkg.Types) && pkg.Types[sigTid].Kind == hir.TypeSignature {
										pi := 0
										for _, pf := range pkg.Types[sigTid].Fields {
											if pf.Offset != 0 {
												break
											}
											if 1+pi < len(st.Expr.Args) {
												recordFlowIntoType(pkg, pf.Type, &st.Expr.Args[1+pi])
											}
											pi++
										}
									}
								}
							}
						}
						if st.Expr.Kind == hir.ExprCallClosure && len(st.Expr.Args) > 0 && st.Expr.Args[0].Kind == hir.ExprClosure {
							for k := range st.Expr.Args[0].Args {
								visitExpr(&st.Expr.Args[0].Args[k])
							}
							for k := 1; k < len(st.Expr.Args); k++ {
								visitExpr(&st.Expr.Args[k])
							}
						} else {
							for k := range st.Expr.Args {
								visitExpr(&st.Expr.Args[k])
							}
						}
					case hir.StmtDefer:
						visitExpr(&st.Cond)
						if st.Expr.Kind == hir.ExprClosure && int(st.Expr.FuncRef) < len(pkg.Funcs) {
							// Resolve deferred thunk directly so suspending defers mark the
							// enclosing function MaySuspend without polluting 0/0 closureTargets!
							cfs := &pkg.Funcs[st.Expr.FuncRef]
							csym := pkg.Str(cfs.Sym)
							lsym := pkg.Str(cfs.LinkSymbol)
							if IsLeafSuspendSym(csym) || IsLeafSuspendSym(lsym) {
								markReason(nd, "defer-leaf:"+csym)
							} else if csym != "" && !IsNeverSuspendSym(csym) && !IsNoSuspendLeafWrapper(csym) {
								if ub := shortMutexUnlockBit(csym); ub != 0 {
									nd.mutexUnlocks |= ub
								}
								nd.deferTargets = append(nd.deferTargets, csym)
								nd.directCalls = append(nd.directCalls, csym)
							}
							for k := range st.Expr.Args {
								visitExpr(&st.Expr.Args[k])
							}
						} else if st.Expr.Kind == hir.ExprLocal {
							if csym, ok := constLocalSym[st.Expr.LocalIdx]; ok {
								if IsLeafSuspendSym(csym) {
									markReason(nd, "defer-leaf:"+csym)
								} else if !IsNeverSuspendSym(csym) && !IsNoSuspendLeafWrapper(csym) {
									if ub := shortMutexUnlockBit(csym); ub != 0 {
										nd.mutexUnlocks |= ub
									}
									nd.deferTargets = append(nd.deferTargets, csym)
									nd.directCalls = append(nd.directCalls, csym)
								}
							} else {
								visitExpr(&st.Expr)
								nd.closureKeys = append(nd.closureKeys, CanonicalNamedSigTypeKey(pkg, st.Expr.Type, nil, 0))
							}
						} else {
							visitExpr(&st.Expr)
							nd.closureKeys = append(nd.closureKeys, CanonicalNamedSigTypeKey(pkg, st.Expr.Type, nil, 0))
						}
					case hir.StmtAssign:
						if int(st.LocalIdx) >= 0 && int(st.LocalIdx) < len(body.Locals) {
							recordFlowIntoType(pkg, body.Locals[st.LocalIdx].Type, &st.Expr)
						}
						if _, ok := constLocalSym[st.LocalIdx]; ok && !localValEscapes[st.LocalIdx] && st.Expr.Kind == hir.ExprClosure {
							for k := range st.Expr.Args {
								visitExpr(&st.Expr.Args[k])
							}
						} else {
							visitExpr(&st.Expr)
						}
					case hir.StmtReturn:
						if len(fs.ResultTypes) == 1 {
							recordFlowIntoType(pkg, fs.ResultTypes[0], &st.Expr)
						} else if st.Expr.Kind == hir.ExprTuple {
							for ri := 0; ri < len(fs.ResultTypes) && ri < len(st.Expr.Args); ri++ {
								recordFlowIntoType(pkg, fs.ResultTypes[ri], &st.Expr.Args[ri])
							}
						} else if len(fs.ResultTypes) > 1 && int(st.Expr.Type) < len(pkg.Types) && pkg.Types[st.Expr.Type].Kind == hir.TypeTuple {
							tfs := pkg.Types[st.Expr.Type].Fields
							for ri := 0; ri < len(fs.ResultTypes) && ri < len(tfs); ri++ {
								if dstNK, _, isNamed := namedSigKey(pkg, fs.ResultTypes[ri]); isNamed {
									srcKey := CanonicalNamedSigTypeKey(pkg, tfs[ri].Type, nil, 0)
									if srcKey != dstNK {
										addClosureSubEdge(srcKey, dstNK, "retTuple:"+sym)
									}
								}
							}
						}
						visitExpr(&st.Expr)
					case hir.StmtExpr, hir.StmtReallocLocal, hir.StmtSwitch:
						if st.Kind == hir.StmtReallocLocal && int(st.LocalIdx) >= 0 && int(st.LocalIdx) < len(body.Locals) {
							recordFlowIntoType(pkg, body.Locals[st.LocalIdx].Type, &st.Expr)
						}
						visitExpr(&st.Expr)
					case hir.StmtAssignAddr:
						recordFlowIntoType(pkg, st.Target.Type, &st.Expr)
						visitExpr(&st.Target)
						visitExpr(&st.Expr)
					case hir.StmtIf:
						visitExpr(&st.Cond)
						visitStmts(st.Body)
						visitStmts(st.ElseBody)
					case hir.StmtLabel:
						visitStmts(st.Body)
					}
				}
			}
			visitStmts(body.Stmts)
		}
	}

	// Match reachable boxed concrete types ONLY against interfaces that actually
	// appear as dynamic type-assertion / any-conversion / reflect-mutation targets.
	for _, ispec := range dynAssertedIfaces {
		for _, cm := range allConcreteTypes {
			satisfies := true
			for _, req := range ispec.methods {
				entries := cm.byName[req.matchName]
				found := false
				for _, en := range entries {
					if en.sig == req.sig {
						found = true
						break
					}
				}
				if !found {
					satisfies = false
					break
				}
			}
			if !satisfies {
				continue
			}
			for _, req := range ispec.methods {
				key := ispec.key + "::" + req.bare
				for _, en := range cm.byName[req.matchName] {
					if en.sig == req.sig {
						for _, msym := range en.syms {
							addIfaceTarget(key, msym)
						}
					}
				}
			}
		}
	}
	// Propagate concrete targets along non-empty interface-to-interface widening
	// conversions (`srcIface -> dstIface`, e.g. `io.ReadWriteCloser -> io.Closer`)
	// without leaking unrelated concrete types from `any`.
	for edgeChanged := true; edgeChanged && len(ifaceSubEdges) > 0; {
		edgeChanged = false
		for _, edge := range ifaceSubEdges {
			for _, req := range edge.dstSpec.methods {
				srcKey := edge.srcKey + "::" + req.bare
				dstKey := edge.dstSpec.key + "::" + req.bare
				before := len(ifaceTargets[dstKey])
				for _, msym := range ifaceTargets[srcKey] {
					addIfaceTarget(dstKey, msym)
				}
				if len(ifaceTargets[dstKey]) > before {
					edgeChanged = true
				}
			}
		}
	}

	// Stage 1: Auto-detect pure-leaf short-mutex wrappers (loop-free functions
	// outside low-level sync/runtime/poll/testing packages whose ONLY blocking
	// operation is a paired sync.Mutex Lock+Unlock critical section with zero
	// transitive channels, select, netpoll, RWMutex, Cond, WaitGroup, Sleep,
	// Gosched, synctest, reflect, loop-preempt, or unpaired mutex locks).
	// sync.RWMutex is intentionally excluded so heavily contended reader/writer
	// semaphore workloads (e.g. GOROOT fixedbugs/issue79186.go on Linux arm64)
	// stay on user-space goroutine parking instead of M-park futexes.
	// Executing their lock under Guard-1 nosuspend (which is deadlock-free even at
	// GOMAXPROCS=1 via entersyscall / lazy-detach+sysmon) prevents short in-memory
	// locks from virally infecting entire hot paths into stackless $coro state machines.
	deferTargetSet := make(map[string]bool)
	for i := range nodes {
		nd := &nodes[i]
		for _, dt := range nd.deferTargets {
			deferTargetSet[dt] = true
			if di, ok := bySym[dt]; ok {
				nd.mutexUnlocks |= nodes[di].mutexUnlocks
			}
		}
	}
	isMutexLeafCand := make([]bool, len(nodes))
	realFuncs := make(map[string]bool, len(nodes)/4)
	realIfaces := make(map[string]bool)
	realClosures := make(map[string]bool)
	for i := range nodes {
		nd := &nodes[i]
		// Exclude closures used as StmtDefer targets so mir/builder.go's
		// tryInlineOpenDefer can continue inlining them (0 .env heap alloc)
		// without leaking unwrapped mutex locks into non-wrapper callers.
		mutexOK := !nd.hasAnyLoop && nd.mutexLocks != 0 && (nd.mutexLocks&^nd.mutexUnlocks) == 0
		onceOK := nd.hasKnownOnceDo && !nd.hasUnknownOnceDo && (nd.mutexLocks == 0 || mutexOK)
		cand := !nd.maySusp && (mutexOK || onceOK) &&
			!isAutoNoSuspendExcludedPkg(nd.pkgPath) &&
			!deferTargetSet[nd.sym]
		isMutexLeafCand[i] = cand
		if nd.maySusp || ((nd.mutexLocks != 0 || nd.hasKnownOnceDo || nd.hasUnknownOnceDo) && !cand) {
			realFuncs[nd.sym] = true
		}
	}
	for rChanged := true; rChanged; {
		rChanged = false
		for key, syms := range ifaceTargets {
			if realIfaces[key] {
				continue
			}
			for _, msym := range syms {
				if realFuncs[msym] || IsLeafSuspendSym(msym) {
					realIfaces[key] = true
					rChanged = true
					break
				}
			}
		}
		for sig, syms := range closureTargets {
			if realClosures[sig] {
				continue
			}
			for _, csym := range syms {
				if realFuncs[csym] || IsLeafSuspendSym(csym) {
					realClosures[sig] = true
					rChanged = true
					break
				}
			}
		}
		for _, ce := range closureSubEdges {
			if realClosures[ce.srcKey] && !realClosures[ce.dstKey] {
				realClosures[ce.dstKey] = true
				rChanged = true
			}
		}
		if realClosures["F(*S:iter.coro)->()"] && !realClosures["F(*S:runtime.coro)->()"] {
			realClosures["F(*S:runtime.coro)->()"] = true
			rChanged = true
		}
		for i := range nodes {
			nd := &nodes[i]
			if realFuncs[nd.sym] {
				continue
			}
			hit := false
			for _, csym := range nd.directCalls {
				if isMutexLeafCand[i] && (shortMutexLockBit(csym) != 0 || (nd.hasKnownOnceDo && csym == "sync.(*Once).Do")) {
					continue
				}
				if realFuncs[csym] || IsLeafSuspendSym(csym) {
					hit = true
					break
				}
			}
			if !hit {
				for _, ik := range nd.ifaceKeys {
					if realIfaces[ik] {
						hit = true
						break
					}
				}
			}
			if !hit {
				for _, ck := range nd.closureKeys {
					if realClosures[ck] {
						hit = true
						break
					}
				}
			}
			if hit {
				realFuncs[nd.sym] = true
				rChanged = true
			}
		}
	}
	for i := range nodes {
		if isMutexLeafCand[i] && !realFuncs[nodes[i].sym] {
			ext.NoSuspendWrappers[nodes[i].sym] = true
		}
	}

	// Seed ext.Funcs with known leaf symbols & directly suspending nodes.
	for i := range nodes {
		if nodes[i].maySusp && !ext.NoSuspendWrappers[nodes[i].sym] {
			ext.Funcs[nodes[i].sym] = true
		}
	}

	// Bottom-up fixpoint across direct calls, closed-world interface methods, and closures!
	ifaceReason := make(map[string]string)
	closureReason := make(map[string]string)
	for changed := true; changed; {
		changed = false
		// 1. Propagate from concrete methods -> interface method signatures.
		for key, syms := range ifaceTargets {
			if ext.IfaceMethods[key] {
				continue
			}
			for _, msym := range syms {
				if ext.NoSuspendWrappers[msym] {
					continue
				}
				if ext.Funcs[msym] || IsLeafSuspendSym(msym) {
					ext.IfaceMethods[key] = true
					if debugMS {
						ifaceReason[key] = msym
					}
					changed = true
					break
				}
			}
		}
		// 2. Propagate from address-taken closures -> closure signatures.
		for sig, syms := range closureTargets {
			if ext.ClosureSigs[sig] {
				continue
			}
			for _, csym := range syms {
				if ext.NoSuspendWrappers[csym] {
					continue
				}
				if ext.Funcs[csym] || IsLeafSuspendSym(csym) {
					ext.ClosureSigs[sig] = true
					if debugMS {
						closureReason[sig] = csym
					}
					changed = true
					break
				}
			}
		}
		for _, ce := range closureSubEdges {
			if ext.ClosureSigs[ce.srcKey] && !ext.ClosureSigs[ce.dstKey] {
				ext.ClosureSigs[ce.dstKey] = true
				if debugMS {
					closureReason[ce.dstKey] = "flow(" + ce.why + "):" + ce.srcKey + "<-" + closureReason[ce.srcKey]
				}
				changed = true
			}
		}
		// Bridge //go:linkname opaque pointer callback signatures
		// (iter.newcoro(func(*iter.coro)) -> runtime.newcoro(func(*runtime.coro))).
		if ext.ClosureSigs["F(*S:iter.coro)->()"] && !ext.ClosureSigs["F(*S:runtime.coro)->()"] {
			ext.ClosureSigs["F(*S:runtime.coro)->()"] = true
			if debugMS {
				closureReason["F(*S:runtime.coro)->()"] = "linkname:iter.coro"
			}
			changed = true
		}
		// 3. Propagate into callers.
		for i := range nodes {
			nd := &nodes[i]
			if nd.maySusp || ext.NoSuspendWrappers[nd.sym] {
				continue
			}
			hit := false
			why := ""
			for _, csym := range nd.directCalls {
				if ext.NoSuspendWrappers[csym] {
					continue
				}
				if ext.Funcs[csym] || IsLeafSuspendSym(csym) {
					hit = true
					why = "call:" + csym
					break
				}
			}
			if !hit {
				for _, ik := range nd.ifaceKeys {
					if ext.IfaceMethods[ik] {
						hit = true
						why = "iface:" + ik + "<-" + ifaceReason[ik]
						break
					}
				}
			}
			if !hit {
				for _, ck := range nd.closureKeys {
					if ext.ClosureSigs[ck] {
						hit = true
						why = "closure:" + ck + "<-" + closureReason[ck]
						break
					}
				}
			}
			if hit {
				markReason(nd, why)
				ext.Funcs[nd.sym] = true
				changed = true
			}
		}
	}
	// Populate exact closed-world set of regular Go functions guaranteed to define
	// `sym + "$coro"` so cross-package MaySuspend -> MaySuspend direct calls bypass
	// wrapper F and avoid TLS `get_susp` checks on the synchronous fast path.
	for _, p := range pkgPaths {
		pkg := readers[p].Pkg
		var keepFuncs map[hir.FuncID]bool
		if reachRep != nil {
			keepFuncs = reachRep.ReachableFuncs[p]
		}
		for i := range pkg.Funcs {
			fs := &pkg.Funcs[i]
			if keepFuncs != nil && !keepFuncs[fs.ID] {
				continue
			}
			if (fs.Flags&hir.FlagHasBody) == 0 ||
				(fs.Flags&(hir.FlagIsInit|hir.FlagGeneric|hir.FlagVariadicC)) != 0 ||
				fs.LinkNamespace != directive.LinkGo ||
				fs.BuiltinOp != directive.BuiltinNone ||
				fs.LinkSymbol != 0 {
				continue
			}
			sym := pkg.Str(fs.Sym)
			if sym == "" || !ext.Funcs[sym] || strings.Contains(sym, "$") ||
				IsLeafSuspendSym(sym) || IsNeverSuspendSym(sym) ||
				strings.HasPrefix(sym, "runtime.") || strings.HasPrefix(sym, "internal/runtime/") ||
				strings.HasPrefix(sym, "__llgo2_") {
				continue
			}
			if len(fs.ParamNames) > 0 && pkg.Str(fs.ParamNames[0]) == ".env" {
				continue
			}
			ext.DirectCoroSyms[sym] = true
		}
	}

	if debugMS {
		fmt.Fprintf(debugOut, "[MAYSUSPEND] funcs=%d ifaces=%d closures=%d\n", len(ext.Funcs), len(ext.IfaceMethods), len(ext.ClosureSigs))
		for k, src := range ifaceReason {
			fmt.Fprintf(debugOut, "  IFACE %s <- %s\n", k, src)
		}
		for k, src := range closureReason {
			fmt.Fprintf(debugOut, "  CLOSURE %s <- %s\n", k, src)
		}
		for i := range nodes {
			if nodes[i].maySusp && (nodes[i].reason == "self-leaf" || nodes[i].reason == "loop-preempt" ||
				nodes[i].reason == "chan-recv" || nodes[i].reason == "chan-send/yield" ||
				len(nodes[i].reason) > 5 && nodes[i].reason[:5] == "leaf:") {
				fmt.Fprintf(debugOut, "  ROOT %s [%s]\n", nodes[i].sym, nodes[i].reason)
			}
		}
	}

	// Compute deterministic per-package fingerprints so stdlib object caches
	// remain valid across distinct main/test packages whose own functions change,
	// while still invalidating immediately whenever any MaySuspend fact observed
	// by package P (own funcs, callees, externals, iface/closure sigs) changes.
	pkgNodes := make(map[string][]*msNode, len(pkgPaths))
	for i := range nodes {
		nd := &nodes[i]
		pkgNodes[nd.pkgPath] = append(pkgNodes[nd.pkgPath], nd)
	}
	hashSortedKeys := func(h interface{ Write([]byte) (int, error) }, tag string, m map[string]struct{}) {
		if len(m) == 0 {
			fmt.Fprintf(h, "%s=0:", tag)
			return
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(h, "%s=%d:", tag, len(keys))
		for _, k := range keys {
			fmt.Fprintf(h, "%s,", k)
		}
	}
	pkgFP := make(map[string]string, len(pkgPaths))
	for _, p := range pkgPaths {
		fSet := make(map[string]struct{})
		wSet := make(map[string]struct{})
		dSet := make(map[string]struct{})
		iSet := make(map[string]struct{})
		cSet := make(map[string]struct{})
		addSym := func(s string) {
			if s == "" {
				return
			}
			if ext.Funcs[s] {
				fSet[s] = struct{}{}
			}
			if ext.NoSuspendWrappers[s] {
				wSet[s] = struct{}{}
			}
			if ext.DirectCoroSyms[s] {
				dSet[s] = struct{}{}
			}
		}
		pkg := readers[p].Pkg
		for i := range pkg.Funcs {
			fs := &pkg.Funcs[i]
			addSym(pkg.Str(fs.Sym))
			if fs.LinkSymbol != 0 {
				addSym(pkg.Str(fs.LinkSymbol))
			}
		}
		for i := range pkg.Externals {
			addSym(pkg.Str(pkg.Externals[i].Sym))
		}
		for _, nd := range pkgNodes[p] {
			addSym(nd.sym)
			for _, cs := range nd.directCalls {
				addSym(cs)
			}
			for _, ik := range nd.ifaceKeys {
				if ext.IfaceMethods[ik] {
					iSet[ik] = struct{}{}
				}
			}
			for _, ck := range nd.closureKeys {
				if ext.ClosureSigs[ck] {
					cSet[ck] = struct{}{}
				}
			}
		}
		ph := sha256.New()
		fmt.Fprintf(ph, "ms_pkg:%s:", salt)
		hashSortedKeys(ph, "f", fSet)
		hashSortedKeys(ph, "w", wSet)
		hashSortedKeys(ph, "d", dSet)
		hashSortedKeys(ph, "i", iSet)
		hashSortedKeys(ph, "c", cSet)
		pkgFP[p] = hex.EncodeToString(ph.Sum(nil))[:10]
	}

	h := sha256.New()
	fmt.Fprintf(h, "ms_coro:%s:", salt)
	writeSorted := func(tag string, m map[string]bool) {
		keys := make([]string, 0, len(m))
		for k, v := range m {
			if v {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		fmt.Fprintf(h, "%s=%d:", tag, len(keys))
		for _, k := range keys {
			fmt.Fprintf(h, "%s,", k)
		}
	}
	writeSorted("f", ext.Funcs)
	writeSorted("w", ext.NoSuspendWrappers)
	writeSorted("i", ext.IfaceMethods)
	writeSorted("c", ext.ClosureSigs)

	return &MaySuspendIndex{
		Ext:         ext,
		Fingerprint: hex.EncodeToString(h.Sum(nil))[:10],
		pkgFP:       pkgFP,
	}
}

func shortMutexLockBit(sym string) uint8 {
	switch sym {
	case "sync.(*Mutex).Lock", "internal/sync.(*Mutex).Lock", "internal/sync.(*Mutex).lockSlow":
		return 1
	}
	return 0
}

func shortMutexUnlockBit(sym string) uint8 {
	switch sym {
	case "sync.(*Mutex).Unlock", "internal/sync.(*Mutex).Unlock", "internal/sync.(*Mutex).unlockSlow":
		return 1
	}
	return 0
}

func isAutoNoSuspendExcludedPkg(pkgPath string) bool {
	switch pkgPath {
	case "sync", "internal/sync", "runtime", "internal/poll", "testing", "testing/synctest":
		return true
	}
	return strings.HasPrefix(pkgPath, "internal/runtime/") || strings.HasPrefix(pkgPath, "runtime/")
}
