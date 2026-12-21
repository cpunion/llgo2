package driver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/hir/reach"
	"github.com/xgo-dev/llgo2/mir/pass"
)

const (
	maxCrossPkgInlineCost    = 240
	maxCrossPkgInlineCostO2  = 120
	maxCrossPkgInlinesUnit   = 544
	maxCrossPkgInlinesUnitO3 = 1280
	maxCrossPkgInlineDepth   = 3
	maxCrossPkgInlineDepthO3 = 4
)

type uniqueIfaceTarget struct {
	sym        string
	pkgPath    string
	actionID   string
	pkg        *hir.Package
	fs         *hir.FuncSummary
	unexported bool
}

type inlineCandidate struct {
	pkgPath            string
	actionID           string
	sym                string
	pkg                *hir.Package
	reader             *hir.Reader
	fs                 *hir.FuncSummary
	effectiveCost      uint16
	hirDirectSuspend   bool
	zeroCallZeroGlobal bool
}

func (c *inlineCandidate) decodeBody() *hir.FuncBody {
	if c == nil || c.reader == nil || c.fs == nil {
		return nil
	}
	body, err := c.reader.DecodeBodyTransient(c.fs.ID)
	if err != nil {
		return nil
	}
	return body
}

// crossPkgInlineIndex is an immutable, concurrency-safe read-only index built
// once after Phase 2 reachability and shared across all parallel Phase 3 workers.
type escCandidate struct {
	sym    string
	pkg    *hir.Package
	reader *hir.Reader
	fs     *hir.FuncSummary
}

func (c escCandidate) decodeBody() *hir.FuncBody {
	if c.reader == nil || c.fs == nil {
		return nil
	}
	body, err := c.reader.DecodeBodyTransient(c.fs.ID)
	if err != nil {
		return nil
	}
	return body
}

type crossPkgInlineIndex struct {
	noEscapeMask         map[string]uint64
	retAliasMask         map[string]uint64
	envFieldNoEscapeMask map[string]uint64
	noNormalSafepoint    map[string]bool
	summaries            map[string]pass.FuncEscapeSummary
	ifaceSummaries       map[string]pass.FuncEscapeSummary // key: "<MethodName>/<numParams>" (receiver + args)
	uniqueIfaceImpls     map[string]*uniqueIfaceTarget     // key: pass.CanonicalIfaceSlotKey -> sole reachable concrete method
	uniqueIfaceDecls     map[string]*uniqueIfaceTarget     // key: concrete method sym -> declaring package/summary
	factoryIfaceMethods  map[string]map[string]string      // key: factory func sym -> pass.CanonicalIfaceSlotKey -> concrete method sym
	inlineables          map[string]*inlineCandidate
	callerSensitive      map[string]bool
	fingerprint          string
}

func buildCrossPkgInlineIndex(
	readers map[string]*hir.Reader,
	actionIDs map[string]string,
	reachRep *reach.Report,
	scopePkgs map[string]bool,
	optLevel int,
) *crossPkgInlineIndex {
	idx := &crossPkgInlineIndex{
		noEscapeMask:         make(map[string]uint64),
		retAliasMask:         make(map[string]uint64),
		envFieldNoEscapeMask: make(map[string]uint64),
		noNormalSafepoint:    make(map[string]bool),
		summaries:            make(map[string]pass.FuncEscapeSummary),
		ifaceSummaries:       make(map[string]pass.FuncEscapeSummary),
		uniqueIfaceImpls:     make(map[string]*uniqueIfaceTarget),
		uniqueIfaceDecls:     make(map[string]*uniqueIfaceTarget),
		factoryIfaceMethods:  make(map[string]map[string]string),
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
	var spCands []escCandidate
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
		skipInline := hir.SkipCrossPkgInline(pkgPath)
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
			if (fs.Flags & hir.FlagHasBody) == 0 {
				continue
			}
			if (fs.Flags & (hir.FlagIsInit | hir.FlagGeneric | hir.FlagVariadicC)) != 0 {
				continue
			}
			if fs.LinkNamespace != directive.LinkGo || fs.BuiltinOp != directive.BuiltinNone {
				continue
			}
			cand := escCandidate{sym: sym, pkg: r.Pkg, reader: r, fs: fs}
			spCands = append(spCands, cand)
			if skipInline {
				continue
			}
			escCands = append(escCands, cand)
			isEnvClosure := len(fs.ParamNames) > 0 && r.Pkg.Str(fs.ParamNames[0]) == ".env"
			// Register small safe non-suspending functions (plus tiny tail-passthrough
			// FlagMaySuspend wrappers like sync.(*Mutex).Lock whose $coro bridges can be
			// materialized as available_externally) as cross-package inline candidates.
			// Regular functions use available_externally; generic instantiations ("[") use
			// linkonce_odr so LLVM can inline them freely and deduplicate if kept out-of-line.
			// Skip closures and synthetic wrappers ("$").
			hirDirectSuspend := (fs.Flags & hir.FlagMaySuspend) != 0
			noInlineFlags := hir.FlagNoInline | hir.FlagUintptrEscapes
			maxCost := uint16(maxCrossPkgInlineCost)
			if optLevel < 2 {
				maxCost = 24
			}
			// Coarse upper bound allows functions with small hot paths paired with
			// cold panic blocks (`if bad { panic(&Err{...}) }`) to be evaluated with
			// discounted cold-panic cost once decoded.
			coarseMax := maxCost + 120
			if optLevel < 2 {
				coarseMax = maxCost
			}
			isPlainInline := (fs.Flags&noInlineFlags) == 0 && !hirDirectSuspend && fs.InlineCost <= coarseMax
			isCoroBridgeCand := optLevel >= 2 && (fs.Flags&noInlineFlags) == 0 && hirDirectSuspend &&
				fs.InlineCost <= 48 && !strings.Contains(sym, "[")
			if !isEnvClosure && fs.InlineCost > 0 &&
				(isPlainInline || isCoroBridgeCand) &&
				!strings.Contains(sym, "$") {
				if body, err := r.DecodeBodyTransient(fs.ID); err == nil && body != nil {
					effCost := effectiveCrossPkgInlineCost(fs, body)
					if (isCoroBridgeCand || effCost <= maxCost) &&
						isSafeCrossPkgInlineBody(r.Pkg, body, effCost <= 80) {
						if _, exists := idx.inlineables[sym]; !exists {
							idx.inlineables[sym] = &inlineCandidate{
								pkgPath:            pkgPath,
								actionID:           actionIDs[pkgPath],
								sym:                sym,
								pkg:                r.Pkg,
								reader:             r,
								fs:                 fs,
								effectiveCost:      effCost,
								hirDirectSuspend:   hirDirectSuspend,
								zeroCallZeroGlobal: isZeroCallZeroGlobalBody(body),
							}
						}
					}
				}
			}
		}
	}
	// Functions transitively calling runtime.Caller/Callers depend on physical
	// stack-frame depth; exclude them from cross-package inlining and mark them
	// HasCallerIntrospect so backend inliners preserve exact skip counts.
	callerSensitive := computeCallerSensitiveSyms(spCands)
	idx.callerSensitive = callerSensitive
	for sym := range callerSensitive {
		delete(idx.inlineables, sym)
	}
	inlineSyms := make([]string, 0, len(idx.inlineables))
	for sym := range idx.inlineables {
		inlineSyms = append(inlineSyms, sym)
	}
	sort.Strings(inlineSyms)
	for _, sym := range inlineSyms {
		c := idx.inlineables[sym]
		fmt.Fprintf(h, "%s=%s;", sym, c.actionID)
	}
	if optLevel >= 2 {
		solveEscCandsNoEscape(escCands, idx.noEscapeMask, idx.retAliasMask, idx.envFieldNoEscapeMask, idx.summaries)
		solveWholeProgramNoNormalSafepoint(spCands, idx.noNormalSafepoint)
		if len(idx.noNormalSafepoint) > 0 {
			spSyms := make([]string, 0, len(idx.noNormalSafepoint))
			for s := range idx.noNormalSafepoint {
				spSyms = append(spSyms, s)
			}
			sort.Strings(spSyms)
			fmt.Fprintf(h, "|nsp=%d:", len(spSyms))
			for _, s := range spSyms {
				fmt.Fprintf(h, "%s,", s)
			}
		}
		buildFactoryIfaceMethods(readers, actionIDs, reachRep, scopePkgs, idx.factoryIfaceMethods, idx.uniqueIfaceDecls)
		if reachRep != nil && !reachRep.ReachablePkgs["plugin"] {
			buildClosedWorldIfaceSummaries(readers, reachRep, idx.summaries, idx.ifaceSummaries)
			buildClosedWorldUniqueIfaceImpls(readers, actionIDs, reachRep, idx.uniqueIfaceImpls, idx.uniqueIfaceDecls)
		}
	}
	idx.fingerprint = hex.EncodeToString(h.Sum(nil))[:10]
	return idx
}

func computeCallerSensitiveSyms(spCands []escCandidate) map[string]bool {
	callerSensitive := map[string]bool{
		"runtime.Caller":  true,
		"runtime.Callers": true,
	}
	revCallers := make(map[string][]string, len(spCands))
	for _, c := range spCands {
		body := c.decodeBody()
		if body == nil {
			continue
		}
		for _, callee := range collectHIRDirectCallees(c.pkg, body) {
			revCallers[callee] = append(revCallers[callee], c.sym)
		}
	}
	work := []string{"runtime.Caller", "runtime.Callers"}
	for head := 0; head < len(work); head++ {
		callee := work[head]
		for _, caller := range revCallers[callee] {
			if !callerSensitive[caller] {
				callerSensitive[caller] = true
				work = append(work, caller)
			}
		}
	}
	return callerSensitive
}

// buildClosedWorldIfaceSummaries computes sound closed-world escape summaries
// for interface method calls by intersecting every reachable concrete method
// implementation (across BOTH direct vtables and reflect AllMethodSyms) keyed
// by "<MethodName>/<numParams>". Disabled whenever package "plugin" is reachable.
func buildClosedWorldIfaceSummaries(
	readers map[string]*hir.Reader,
	reachRep *reach.Report,
	summaries map[string]pass.FuncEscapeSummary,
	out map[string]pass.FuncEscapeSummary,
) {
	// Map every known function symbol to its parameter count (receiver + explicit args).
	paramCount := make(map[string]int, len(summaries)+256)
	for impPath, r := range readers {
		if r == nil || r.Pkg == nil || !reachRep.ReachablePkgs[impPath] {
			continue
		}
		for i := range r.Pkg.Funcs {
			fs := &r.Pkg.Funcs[i]
			if sym := r.Pkg.Str(fs.Sym); sym != "" {
				paramCount[sym] = len(fs.ParamTypes)
			}
		}
	}
	// Group all reachable concrete method symbols by "<MethodName>/<numParams>".
	targets := make(map[string]map[string]struct{})
	addMethod := func(mname, msym string, nparams int) {
		if mname == "" || msym == "" || nparams <= 0 || nparams > 64 {
			return
		}
		key := fmt.Sprintf("%s/%d", mname, nparams)
		s := targets[key]
		if s == nil {
			s = make(map[string]struct{}, 4)
			targets[key] = s
		}
		s[msym] = struct{}{}
	}
	for impPath, r := range readers {
		if r == nil || r.Pkg == nil || !reachRep.ReachablePkgs[impPath] {
			continue
		}
		pkg := r.Pkg
		keepVTs := reachRep.ReachableVTables[impPath]
		for vi := range pkg.VTables {
			if keepVTs != nil && !keepVTs[vi] {
				continue
			}
			vt := &pkg.VTables[vi]
			if vt.IfaceType != 0 && int(vt.IfaceType) < len(pkg.Types) {
				itd := pkg.Types[vt.IfaceType]
				for si, msymID := range vt.Methods {
					if si >= len(itd.Fields) {
						break
					}
					mname := pkg.Str(itd.Fields[si].Name)
					msym := pkg.Str(msymID)
					if np, ok := paramCount[msym]; ok {
						addMethod(mname, msym, np)
					} else {
						// Unknown/external arity: conservatively poison via signature arity.
						ftid := itd.Fields[si].Type
						if ftid != 0 && int(ftid) < len(pkg.Types) {
							inCnt := 1 // receiver
							for _, pf := range pkg.Types[ftid].Fields {
								if pf.Offset == 0 {
									inCnt++
								}
							}
							addMethod(mname, msym, inCnt)
						}
					}
				}
			}
			for ai := 0; ai < len(vt.AllMethodNames) && ai < len(vt.AllMethodSyms); ai++ {
				mname := pkg.Str(vt.AllMethodNames[ai])
				if idx := strings.IndexByte(mname, '('); idx >= 0 {
					mname = mname[:idx]
				}
				if dot := strings.LastIndexByte(mname, '.'); dot >= 0 {
					mname = mname[:dot] + "\x1f" + mname[dot+1:]
				}
				msym := pkg.Str(vt.AllMethodSyms[ai])
				if np, ok := paramCount[msym]; ok {
					addMethod(mname, msym, np)
				}
			}
		}
	}
	for key, syms := range targets {
		if len(syms) == 0 {
			continue
		}
		first := true
		var acc pass.FuncEscapeSummary
		for msym := range syms {
			cs, ok := summaries[msym]
			if !ok {
				// Any unanalyzed/external/runtime concrete implementation poisons the intersection.
				acc = pass.FuncEscapeSummary{}
				first = false
				break
			}
			// Strip bit 63 (.env marker) from interface method summaries.
			ne := cs.NoEscapeMask &^ (uint64(1) << 63)
			pne := cs.PtrNoEscapeMask &^ (uint64(1) << 63)
			nsp := cs.NoSelfPtrMask &^ (uint64(1) << 63)
			ro := cs.ReadOnlyMask &^ (uint64(1) << 63)
			if first {
				acc = pass.FuncEscapeSummary{
					NoEscapeMask:    ne,
					PtrNoEscapeMask: pne,
					NoSelfPtrMask:   nsp,
					ReadOnlyMask:    ro,
				}
				first = false
			} else {
				acc.NoEscapeMask &= ne
				acc.PtrNoEscapeMask &= pne
				acc.NoSelfPtrMask &= nsp
				acc.ReadOnlyMask &= ro
			}
			if acc.NoEscapeMask == 0 && acc.PtrNoEscapeMask == 0 && acc.NoSelfPtrMask == 0 && acc.ReadOnlyMask == 0 {
				break
			}
		}
		if acc.NoEscapeMask != 0 || acc.PtrNoEscapeMask != 0 || acc.NoSelfPtrMask != 0 || acc.ReadOnlyMask != 0 {
			out[key] = acc
		}
	}
}

// buildClosedWorldUniqueIfaceImpls computes 100%-sound closed-world monomorphic
// interface method targets across all reachable vtables (direct static vtables,
// narrower interface conversions via superset vtables, AND dynamic any->Iface
// assertions via AllMethodNames/AllMethodSyms). Disabled if package "plugin" or
// reflect.StructOf is reachable.
func buildClosedWorldUniqueIfaceImpls(
	readers map[string]*hir.Reader,
	actionIDs map[string]string,
	reachRep *reach.Report,
	outImpls map[string]*uniqueIfaceTarget,
	outDecls map[string]*uniqueIfaceTarget,
) {
	if reachRep == nil || reachRep.ReachablePkgs["plugin"] || len(readers) == 0 {
		return
	}
	// If reflect.StructOf is reachable, dynamic struct composition can synthesize
	// new promoted method trampolines at runtime; disable unconditional devirt.
	if reflR := readers["reflect"]; reflR != nil && reflR.Pkg != nil {
		keepRefl := reachRep.ReachableFuncs["reflect"]
		for i := range reflR.Pkg.Funcs {
			fs := &reflR.Pkg.Funcs[i]
			if keepRefl != nil && !keepRefl[fs.ID] {
				continue
			}
			if reflR.Pkg.Str(fs.Sym) == "reflect.StructOf" {
				return
			}
		}
	}

	type symInfo struct {
		pkgPath  string
		actionID string
		pkg      *hir.Package
		fs       *hir.FuncSummary
	}
	fsBySym := make(map[string]symInfo, 4096)
	for impPath, r := range readers {
		if r == nil || r.Pkg == nil || !reachRep.ReachablePkgs[impPath] {
			continue
		}
		aid := actionIDs[impPath]
		pkg := r.Pkg
		for i := range pkg.Funcs {
			fs := &pkg.Funcs[i]
			if (fs.Flags & hir.FlagHasBody) == 0 {
				continue
			}
			if (fs.Flags&(hir.FlagVariadicC|hir.FlagGeneric|hir.FlagIsInit)) != 0 ||
				fs.LinkNamespace != directive.LinkGo || fs.BuiltinOp != directive.BuiltinNone {
				continue
			}
			if len(fs.ParamTypes) == 0 {
				continue
			}
			if len(fs.ParamNames) > 0 && pkg.Str(fs.ParamNames[0]) == ".env" {
				continue
			}
			// Receiver must match iface.data (pointer / 1-word direct-iface ptrTy).
			recvTid := fs.ParamTypes[0]
			if recvTid == 0 || int(recvTid) >= len(pkg.Types) {
				continue
			}
			switch pkg.Types[recvTid].Kind {
			case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
			default:
				continue
			}
			if sym := pkg.Str(fs.Sym); sym != "" {
				fsBySym[sym] = symInfo{pkgPath: impPath, actionID: aid, pkg: pkg, fs: fs}
			}
		}
	}

	type ifaceDef struct {
		methodNames  []string
		slotInParams []int
		slotKeys     []string
		unexported   []bool
	}
	ifacesByKey := make(map[string]*ifaceDef, 256)
	type vtRecord struct {
		methodsByName map[string][]string // normalized method name -> concrete method syms
	}
	var allVTs []vtRecord
	slotTargets := make(map[string]map[string]struct{}, 512)
	addSlotTarget := func(slotKey, msym string) {
		if slotKey == "" || msym == "" {
			return
		}
		s := slotTargets[slotKey]
		if s == nil {
			s = make(map[string]struct{}, 2)
			slotTargets[slotKey] = s
		}
		s[msym] = struct{}{}
	}

	normalizeAllMethodName := func(raw string) string {
		if idx := strings.IndexByte(raw, '('); idx >= 0 {
			raw = raw[:idx]
		}
		if dot := strings.LastIndexByte(raw, '.'); dot >= 0 {
			raw = raw[:dot] + "\x1f" + raw[dot+1:]
		}
		return raw
	}

	// Pass 1: Collect all reachable non-empty interface definitions (from both
	// VTables and package Types) and all reachable concrete vtable method sets.
	for impPath, r := range readers {
		if r == nil || r.Pkg == nil || !reachRep.ReachablePkgs[impPath] {
			continue
		}
		pkg := r.Pkg
		for tid := 1; tid < len(pkg.Types); tid++ {
			td := &pkg.Types[tid]
			if td.Kind != hir.TypeInterface || len(td.Fields) == 0 {
				continue
			}
			key0 := pass.CanonicalIfaceSlotKey(pkg, hir.TypeID(tid), 0)
			if key0 == "" {
				continue
			}
			baseKey := strings.TrimSuffix(key0, "#0")
			if _, exists := ifacesByKey[baseKey]; exists {
				continue
			}
			def := &ifaceDef{
				methodNames:  make([]string, len(td.Fields)),
				slotInParams: make([]int, len(td.Fields)),
				slotKeys:     make([]string, len(td.Fields)),
				unexported:   make([]bool, len(td.Fields)),
			}
			for si, f := range td.Fields {
				mn := pkg.Str(f.Name)
				def.methodNames[si] = mn
				def.unexported[si] = strings.Contains(mn, "\x1f")
				def.slotKeys[si] = fmt.Sprintf("%s#%d", baseKey, si)
				inCnt := 0
				if f.Type > 0 && int(f.Type) < len(pkg.Types) {
					for _, pf := range pkg.Types[f.Type].Fields {
						if pf.Offset == 0 {
							inCnt++
						}
					}
				}
				def.slotInParams[si] = inCnt
			}
			ifacesByKey[baseKey] = def
		}

		keepVTs := reachRep.ReachableVTables[impPath]
		for vi := range pkg.VTables {
			if keepVTs != nil && !keepVTs[vi] {
				continue
			}
			vt := &pkg.VTables[vi]
			rec := vtRecord{methodsByName: make(map[string][]string, len(vt.Methods)+len(vt.AllMethodNames))}
			addRec := func(mn, sym string) {
				if mn == "" || sym == "" {
					return
				}
				for _, prev := range rec.methodsByName[mn] {
					if prev == sym {
						return
					}
				}
				rec.methodsByName[mn] = append(rec.methodsByName[mn], sym)
			}
			if vt.IfaceType != 0 && int(vt.IfaceType) < len(pkg.Types) {
				itd := &pkg.Types[vt.IfaceType]
				for si, msymID := range vt.Methods {
					if si >= len(itd.Fields) {
						break
					}
					mn := pkg.Str(itd.Fields[si].Name)
					msym := pkg.Str(msymID)
					addRec(mn, msym)
					if sk := pass.CanonicalIfaceSlotKey(pkg, vt.IfaceType, si); sk != "" {
						addSlotTarget(sk, msym)
					}
				}
			}
			for ai := 0; ai < len(vt.AllMethodNames) && ai < len(vt.AllMethodSyms); ai++ {
				mn := normalizeAllMethodName(pkg.Str(vt.AllMethodNames[ai]))
				addRec(mn, pkg.Str(vt.AllMethodSyms[ai]))
				if ai < len(vt.AllMethodDirectSyms) && vt.AllMethodDirectSyms[ai] != 0 {
					addRec(mn, pkg.Str(vt.AllMethodDirectSyms[ai]))
				}
			}
			if len(rec.methodsByName) > 0 {
				allVTs = append(allVTs, rec)
			}
		}
	}

	// Pass 2: For every concrete type boxed into any interface (including `any`
	// or a wider interface), if its reachable method names cover all methods of
	// an interface `def`, add its concrete method symbols to `def`'s slots!
	for _, def := range ifacesByKey {
		if len(def.methodNames) == 0 {
			continue
		}
		for i := range allVTs {
			m := allVTs[i].methodsByName
			if len(m) < len(def.methodNames) {
				continue
			}
			covers := true
			for _, reqM := range def.methodNames {
				if len(m[reqM]) == 0 {
					covers = false
					break
				}
			}
			if !covers {
				continue
			}
			for si, reqM := range def.methodNames {
				for _, sym := range m[reqM] {
					addSlotTarget(def.slotKeys[si], sym)
				}
			}
		}
	}

	// Pass 3: Record strictly monomorphic (len == 1) ABI-compatible targets.
	for _, def := range ifacesByKey {
		for si, sk := range def.slotKeys {
			syms := slotTargets[sk]
			if len(syms) != 1 {
				continue
			}
			var sym0 string
			for s := range syms {
				sym0 = s
			}
			info, ok := fsBySym[sym0]
			if !ok {
				continue
			}
			if len(info.fs.ParamTypes) != 1+def.slotInParams[si] {
				continue
			}
			t := &uniqueIfaceTarget{
				sym:        sym0,
				pkgPath:    info.pkgPath,
				actionID:   info.actionID,
				pkg:        info.pkg,
				fs:         info.fs,
				unexported: def.unexported[si],
			}
			outImpls[sk] = t
			if _, exists := outDecls[sym0]; !exists {
				outDecls[sym0] = t
			}
		}
	}
}

// computeExportedIfaceFP computes a per-package cache fingerprint for closed-world
// exported interface method escape summaries. For each reachable package P, it
// hashes the sorted reachable concrete implementers (method symbol + owning
// package ActionID) of every exported interface method invoked inside P. If any
// downstream package adds or modifies an implementer of that method, P's cache
// key changes immediately so stale stack-promotion assumptions are never reused.
func computeExportedIfaceFP(
	pkgs []*PackageFiles,
	readers map[string]*hir.Reader,
	reachRep *reach.Report,
	actionIDs map[string]string,
) map[string]string {
	if reachRep == nil || reachRep.ReachablePkgs["plugin"] {
		return nil
	}
	symOwner := make(map[string]string, 2048)
	for _, pf := range pkgs {
		if !reachRep.ReachablePkgs[pf.ImportPath] {
			continue
		}
		r := readers[pf.ImportPath]
		if r == nil || r.Pkg == nil {
			continue
		}
		aid := actionIDs[pf.ImportPath]
		for i := range r.Pkg.Funcs {
			if sym := r.Pkg.Str(r.Pkg.Funcs[i].Sym); sym != "" {
				symOwner[sym] = aid
			}
		}
	}
	implsByMethod := make(map[string]map[string]struct{})
	addImpl := func(mname, msym string) {
		if mname == "" || msym == "" {
			return
		}
		s := implsByMethod[mname]
		if s == nil {
			s = make(map[string]struct{}, 4)
			implsByMethod[mname] = s
		}
		s[msym+"="+symOwner[msym]] = struct{}{}
	}
	for _, pf := range pkgs {
		if !reachRep.ReachablePkgs[pf.ImportPath] {
			continue
		}
		r := readers[pf.ImportPath]
		if r == nil || r.Pkg == nil {
			continue
		}
		pkg := r.Pkg
		keepVTs := reachRep.ReachableVTables[pf.ImportPath]
		for vi := range pkg.VTables {
			if keepVTs != nil && !keepVTs[vi] {
				continue
			}
			vt := &pkg.VTables[vi]
			if vt.IfaceType != 0 && int(vt.IfaceType) < len(pkg.Types) {
				itd := pkg.Types[vt.IfaceType]
				for si, msymID := range vt.Methods {
					if si >= len(itd.Fields) {
						break
					}
					addImpl(pkg.Str(itd.Fields[si].Name), pkg.Str(msymID))
				}
			}
			for ai := 0; ai < len(vt.AllMethodNames) && ai < len(vt.AllMethodSyms); ai++ {
				mname := pkg.Str(vt.AllMethodNames[ai])
				if idx := strings.IndexByte(mname, '('); idx >= 0 {
					mname = mname[:idx]
				}
				if dot := strings.LastIndexByte(mname, '.'); dot >= 0 {
					mname = mname[:dot] + "\x1f" + mname[dot+1:]
				}
				addImpl(mname, pkg.Str(vt.AllMethodSyms[ai]))
			}
		}
	}
	if len(implsByMethod) == 0 {
		return nil
	}
	methodDigest := make(map[string]string, len(implsByMethod))
	for mname, set := range implsByMethod {
		items := make([]string, 0, len(set))
		for it := range set {
			items = append(items, it)
		}
		sort.Strings(items)
		mh := sha256.New()
		mh.Write([]byte(mname))
		mh.Write([]byte{0})
		for _, it := range items {
			mh.Write([]byte(it))
			mh.Write([]byte{0})
		}
		methodDigest[mname] = hex.EncodeToString(mh.Sum(nil))[:8]
	}

	out := make(map[string]string, len(pkgs))
	for _, pf := range pkgs {
		if !reachRep.ReachablePkgs[pf.ImportPath] {
			continue
		}
		r := readers[pf.ImportPath]
		if r == nil || r.Pkg == nil {
			continue
		}
		pkg := r.Pkg
		keepFuncs := reachRep.ReachableFuncs[pf.ImportPath]
		called := make(map[string]struct{})
		var walkExpr func(e *hir.Expr)
		walkExpr = func(e *hir.Expr) {
			if e == nil || e.Kind == hir.ExprInvalid {
				return
			}
			if e.Kind == hir.ExprIfaceCall {
				if mname := pkg.Str(e.StrVal); mname != "" {
					if _, hasImpl := methodDigest[mname]; hasImpl {
						called[mname] = struct{}{}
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
				s := &stmts[i]
				walkExpr(&s.Target)
				walkExpr(&s.Expr)
				walkExpr(&s.Cond)
				if len(s.Body) > 0 {
					walkStmts(s.Body)
				}
				if len(s.ElseBody) > 0 {
					walkStmts(s.ElseBody)
				}
				if len(s.Post) > 0 {
					walkStmts(s.Post)
				}
			}
		}
		for i := range pkg.Funcs {
			fs := &pkg.Funcs[i]
			if keepFuncs != nil && !keepFuncs[fs.ID] {
				continue
			}
			if (fs.Flags & hir.FlagHasBody) == 0 {
				continue
			}
			if body, err := r.DecodeBodyTransient(fs.ID); err == nil && body != nil {
				walkStmts(body.Stmts)
			}
		}
		if len(called) == 0 {
			continue
		}
		mnames := make([]string, 0, len(called))
		for m := range called {
			mnames = append(mnames, m)
		}
		sort.Strings(mnames)
		ph := sha256.New()
		for _, m := range mnames {
			ph.Write([]byte(m))
			ph.Write([]byte{'='})
			ph.Write([]byte(methodDigest[m]))
			ph.Write([]byte{';'})
		}
		out[pf.ImportPath] = hex.EncodeToString(ph.Sum(nil))[:8]
	}
	return out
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

func (idx *crossPkgInlineIndex) IsNoNormalSafepoint(sym string) bool {
	if idx == nil {
		return false
	}
	return idx.noNormalSafepoint[sym]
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

func (idx *crossPkgInlineIndex) EscapeSummary(sym string) pass.FuncEscapeSummary {
	if idx == nil {
		return pass.FuncEscapeSummary{}
	}
	return idx.summaries[sym]
}

func (idx *crossPkgInlineIndex) IfaceEscapeSummary(methodName string, numParams int) pass.FuncEscapeSummary {
	if idx == nil || len(idx.ifaceSummaries) == 0 || methodName == "" || numParams <= 0 {
		return pass.FuncEscapeSummary{}
	}
	return idx.ifaceSummaries[fmt.Sprintf("%s/%d", methodName, numParams)]
}

// IfaceEscapeSummaryUnexportedOnly returns closed-world interface escape
// summaries only for package-private (unexported) methods, whose concrete
// implementers are closed within the package's own ActionID.
func (idx *crossPkgInlineIndex) IfaceEscapeSummaryUnexportedOnly(methodName string, numParams int) pass.FuncEscapeSummary {
	if !strings.Contains(methodName, "\x1f") {
		return pass.FuncEscapeSummary{}
	}
	return idx.IfaceEscapeSummary(methodName, numParams)
}

func (idx *crossPkgInlineIndex) UniqueIfaceImpl(slotKey string) string {
	if idx == nil || len(idx.uniqueIfaceImpls) == 0 || slotKey == "" {
		return ""
	}
	if t := idx.uniqueIfaceImpls[slotKey]; t != nil {
		return t.sym
	}
	return ""
}

// UniqueIfaceImplSamePkgUnexported restricts closed-world RTA devirtualization
// for shared stdlib packages to package-private methods implemented inside the
// same package, keeping shared stdlib .o caches 100% independent of user code.
func (idx *crossPkgInlineIndex) UniqueIfaceImplSamePkgUnexported(pkgPath string) func(string) string {
	if idx == nil || len(idx.uniqueIfaceImpls) == 0 {
		return nil
	}
	return func(slotKey string) string {
		t := idx.uniqueIfaceImpls[slotKey]
		if t == nil || !t.unexported || t.pkgPath != pkgPath {
			return ""
		}
		return t.sym
	}
}

// FactoryIfaceMethod returns the proven concrete method symbol for an interface
// invocation on a value returned by factory function callSym. Because a factory's
// return vtable depends solely on the factory function's own body (never on closed-
// world user types), this is unconditionally safe even for shared stdlib caches.
func (idx *crossPkgInlineIndex) FactoryIfaceMethod(callSym, slotKey string) string {
	if idx == nil || len(idx.factoryIfaceMethods) == 0 || callSym == "" || slotKey == "" {
		return ""
	}
	if m := idx.factoryIfaceMethods[callSym]; m != nil {
		return m[slotKey]
	}
	return ""
}

// buildFactoryIfaceMethods discovers functions whose HIR body returns a single
// concrete pointer/direct-iface VTable wrapped as an interface (e.g. crypto/sha256.New
// always returning *crypto/internal/fips140/sha256.Digest as hash.Hash).
func buildFactoryIfaceMethods(
	readers map[string]*hir.Reader,
	actionIDs map[string]string,
	reachRep *reach.Report,
	scopePkgs map[string]bool,
	out map[string]map[string]string,
	outDecls map[string]*uniqueIfaceTarget,
) {
	if len(readers) == 0 {
		return
	}
	type symInfo struct {
		pkgPath  string
		actionID string
		pkg      *hir.Package
		fs       *hir.FuncSummary
	}
	fsBySym := make(map[string]symInfo, 2048)
	for impPath, r := range readers {
		if r == nil || r.Pkg == nil {
			continue
		}
		if reachRep != nil && !reachRep.ReachablePkgs[impPath] {
			continue
		}
		if scopePkgs != nil && !scopePkgs[impPath] {
			continue
		}
		aid := actionIDs[impPath]
		pkg := r.Pkg
		for i := range pkg.Funcs {
			fs := &pkg.Funcs[i]
			if (fs.Flags & hir.FlagHasBody) == 0 {
				continue
			}
			if (fs.Flags&(hir.FlagVariadicC|hir.FlagGeneric|hir.FlagIsInit)) != 0 ||
				fs.LinkNamespace != directive.LinkGo || fs.BuiltinOp != directive.BuiltinNone {
				continue
			}
			if len(fs.ParamTypes) == 0 {
				continue
			}
			if len(fs.ParamNames) > 0 && pkg.Str(fs.ParamNames[0]) == ".env" {
				continue
			}
			recvTid := fs.ParamTypes[0]
			if recvTid == 0 || int(recvTid) >= len(pkg.Types) {
				continue
			}
			switch pkg.Types[recvTid].Kind {
			case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
			default:
				continue
			}
			if sym := pkg.Str(fs.Sym); sym != "" {
				fsBySym[sym] = symInfo{pkgPath: impPath, actionID: aid, pkg: pkg, fs: fs}
			}
		}
	}
	for impPath, r := range readers {
		if r == nil || r.Pkg == nil {
			continue
		}
		if reachRep != nil && !reachRep.ReachablePkgs[impPath] {
			continue
		}
		if scopePkgs != nil && !scopePkgs[impPath] {
			continue
		}
		pkg := r.Pkg
		var keepFuncs map[hir.FuncID]bool
		if reachRep != nil {
			keepFuncs = reachRep.ReachableFuncs[impPath]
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
							// Nil return handled safely by OpNilCheck at devirted call site.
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
			if !ok || vtIdx < 0 {
				continue
			}
			vt := &pkg.VTables[vtIdx]
			if vt.IfaceType == 0 || int(vt.IfaceType) >= len(pkg.Types) ||
				vt.ConcreteType == 0 || int(vt.ConcreteType) >= len(pkg.Types) {
				continue
			}
			// Require pointer/direct-iface concrete type so iface.data IS the method receiver.
			switch pkg.Types[vt.ConcreteType].Kind {
			case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
			default:
				continue
			}
			itd := &pkg.Types[vt.IfaceType]
			if itd.Kind != hir.TypeInterface || len(itd.Fields) == 0 || len(vt.Methods) != len(itd.Fields) {
				continue
			}
			var slots map[string]string
			for si, msymID := range vt.Methods {
				msym := pkg.Str(msymID)
				siInfo, known := fsBySym[msym]
				if !known {
					continue
				}
				sk := pass.CanonicalIfaceSlotKey(pkg, vt.IfaceType, si)
				if sk == "" {
					continue
				}
				if slots == nil {
					slots = make(map[string]string, len(vt.Methods))
				}
				slots[sk] = msym
				if outDecls != nil {
					if _, exists := outDecls[msym]; !exists {
						outDecls[msym] = &uniqueIfaceTarget{
							sym:      msym,
							pkgPath:  siInfo.pkgPath,
							actionID: siInfo.actionID,
							pkg:      siInfo.pkg,
							fs:       siInfo.fs,
						}
					}
				}
			}
			if len(slots) > 0 {
				if sym := pkg.Str(fs.Sym); sym != "" {
					out[sym] = slots
				}
			}
		}
	}
}
