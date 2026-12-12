package driver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/hir/reach"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/coro"
	"github.com/xgo-dev/llgo2/mir/pass"
	"github.com/xgo-dev/llgo2/target"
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
	pkgPath          string
	actionID         string
	sym              string
	pkg              *hir.Package
	fs               *hir.FuncSummary
	body             *hir.FuncBody
	hirDirectSuspend bool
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
	noNormalSafepoint    map[string]bool
	summaries            map[string]pass.FuncEscapeSummary
	ifaceSummaries       map[string]pass.FuncEscapeSummary // key: "<MethodName>/<numParams>" (receiver + args)
	uniqueIfaceImpls     map[string]*uniqueIfaceTarget     // key: pass.CanonicalIfaceSlotKey -> sole reachable concrete method
	uniqueIfaceDecls     map[string]*uniqueIfaceTarget     // key: concrete method sym -> declaring package/summary
	inlineables          map[string]*inlineCandidate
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
			body, err := r.DecodeBody(fs.ID)
			if err != nil || body == nil {
				continue
			}
			cand := escCandidate{sym: sym, pkg: r.Pkg, fs: fs, body: body}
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
			isPlainInline := (fs.Flags&noInlineFlags) == 0 && !hirDirectSuspend && fs.InlineCost <= maxCost
			isCoroBridgeCand := optLevel >= 2 && (fs.Flags&noInlineFlags) == 0 && hirDirectSuspend &&
				fs.InlineCost <= 48 && !strings.Contains(sym, "[")
			if !isEnvClosure && fs.InlineCost > 0 &&
				(isPlainInline || isCoroBridgeCand) &&
				!strings.Contains(sym, "$") &&
				isSafeCrossPkgInlineBody(r.Pkg, body, fs.InlineCost <= 80) {
				if _, exists := idx.inlineables[sym]; !exists {
					idx.inlineables[sym] = &inlineCandidate{
						pkgPath:          pkgPath,
						actionID:         actionIDs[pkgPath],
						sym:              sym,
						pkg:              r.Pkg,
						fs:               fs,
						body:             body,
						hirDirectSuspend: hirDirectSuspend,
					}
				}
			}
		}
	}
	// Functions transitively calling runtime.Caller/Callers depend on physical
	// stack-frame depth; exclude them from cross-package inlining so skip counts
	// stay exact without needing virtual inline frame expansion.
	callerSensitive := computeCallerSensitiveSyms(spCands)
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
		for _, callee := range collectHIRDirectCallees(c.pkg, c.body) {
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
			if body, err := r.DecodeBody(fs.ID); err == nil && body != nil {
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

func seedStdlibNoEscapeMasks(m map[string]uint64) {
	pass.SeedBuiltinNoEscapeMasks(m)
}

func seedStdlibReadOnlyMasks(m map[string]uint64) {
	allRO := []string{
		"bytes.Equal", "bytes.Compare", "bytes.Index", "bytes.IndexByte",
		"bytes.LastIndex", "bytes.LastIndexByte", "bytes.Contains", "bytes.Count",
		"bytes.HasPrefix", "bytes.HasSuffix", "bytes.IndexAny", "bytes.IndexRune",
		"unicode/utf8.Valid", "unicode/utf8.DecodeRune", "unicode/utf8.DecodeLastRune",
		"unicode/utf8.RuneCount", "unicode/utf8.FullRune",
		"hash/crc32.ChecksumIEEE", "hash/crc32.Checksum", "hash/crc32.Update",
		"crypto/sha256.Sum256", "crypto/sha256.Sum224",
		"internal/bytealg.Equal", "internal/bytealg.Compare", "internal/bytealg.IndexByte",
		"internal/bytealg.Index", "internal/bytealg.Count",
		"syscall.Write", "syscall.write",
	}
	for _, sym := range allRO {
		if _, exists := m[sym]; !exists {
			m[sym] = ^uint64(0)
		}
	}
	// dst=param0 (written), src=param1 (read-only)
	arg1RO := []string{
		"encoding/hex.Encode", "encoding/base64.(*Encoding).Encode",
		"bytes.(*Buffer).Write", "bufio.(*Writer).Write", "strings.(*Builder).Write",
	}
	for _, sym := range arg1RO {
		if _, exists := m[sym]; !exists {
			m[sym] = 1 << 1
		}
	}
}

func seedStdlibPtrNoEscapeMasks(m map[string]uint64) {
	// reflect.call / runtime.reflectcall never retain &frametype, &stackArgs, or &regArgs
	// past return (only pointers stored inside *stackArgs / *regArgs may escape).
	const callMask = (1 << 0) | (1 << 2) | (1 << 6)
	for _, sym := range []string{"reflect.call", "runtime.reflectcall"} {
		if _, exists := m[sym]; !exists {
			m[sym] = callMask
		}
	}
	// reflect.{int,float}{To,From}Reg read/write regArgs (param 0) and caller addr (param 3)
	// via IntRegArgAddr uintptr arithmetic without ever retaining either pointer past return.
	const regMask = (1 << 0) | (1 << 3)
	for _, sym := range []string{"reflect.intToReg", "reflect.intFromReg", "reflect.floatToReg", "reflect.floatFromReg"} {
		if _, exists := m[sym]; !exists {
			m[sym] = regMask
		}
	}
	// reflect.storeRcvr(v, p): p (param 1) is only dereferenced to write receiver word.
	if _, exists := m["reflect.storeRcvr"]; !exists {
		m["reflect.storeRcvr"] = 1 << 1
	}
	// reflect.typedmemmove(t, dst, src) and reflect.memmove(dst, src, n): pointers never escape.
	if _, exists := m["reflect.typedmemmove"]; !exists {
		m["reflect.typedmemmove"] = (1 << 0) | (1 << 1) | (1 << 2)
	}
	if _, exists := m["reflect.memmove"]; !exists {
		m["reflect.memmove"] = (1 << 0) | (1 << 1)
	}
}

func solveEscCandsNoEscape(escCands []escCandidate, out map[string]uint64, outRetAlias map[string]uint64, outEnvFields map[string]uint64, outSummaries map[string]pass.FuncEscapeSummary) {
	if len(escCands) == 0 {
		return
	}
	// Monotonic multi-level Go/LLGo-style escape lattice per parameter:
	//   optMasks[sym]        (bit k = 1): param k escapes to NEITHER heap NOR return.
	//   optNonHeapMasks[sym] (bit k = 1): param k does NOT escape to heap (may alias return).
	//   optRetSlots[sym][r]  (bit k = 1): param k may flow to return tuple slot r (0..3) [grows 0->1].
	//   optPtrNoEsc[sym]     (bit k = 1): param k pointer itself never escapes (only *param may; derefs >= 1).
	//   optReadOnly[sym]     (bit k = 1): param k is never mutated and never escapes (enables roconv).
	optMasks := make(map[string]uint64, len(out)+len(escCands)+64)
	optNonHeapMasks := make(map[string]uint64, len(out)+len(escCands)+64)
	optRetSlots := make(map[string][4]uint64, len(escCands)/4+16)
	optPtrNoEsc := make(map[string]uint64, len(out)+len(escCands)+64)
	optNoSelfPtr := make(map[string]uint64, len(out)+len(escCands)+64)
	optReadOnly := make(map[string]uint64, len(escCands)+64)
	optEnvFields := make(map[string]uint64, len(escCands)/4+16)
	optEnvValFields := make(map[string]uint64, len(escCands)/4+16)
	seedStdlibNoEscapeMasks(optMasks)
	seedStdlibReadOnlyMasks(optReadOnly)
	for sym, m := range optMasks {
		optNonHeapMasks[sym] = m
		optPtrNoEsc[sym] = m
		if sym != "internal/abi.NoEscape" && sym != "runtime.noescape" {
			optNoSelfPtr[sym] = m
		}
	}
	seededPtrNoEsc := make(map[string]uint64, 8)
	seedStdlibPtrNoEscapeMasks(seededPtrNoEsc)
	for sym, m := range seededPtrNoEsc {
		optPtrNoEsc[sym] |= m
		optNoSelfPtr[sym] |= m
	}
	for sym, m := range out {
		optMasks[sym] = m
		optNonHeapMasks[sym] |= m
		optPtrNoEsc[sym] |= m
		if sym != "internal/abi.NoEscape" && sym != "runtime.noescape" {
			optNoSelfPtr[sym] |= m
		}
	}
	callers := make(map[string][]int, len(escCands))
	worklist := make([]int, 0, len(escCands))
	inWork := make([]bool, len(escCands))
	funcParamMasks := make([]uint64, len(escCands))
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
		var fpMask uint64
		for pi, ptid := range ec.fs.ParamTypes {
			if pi < 64 && int(ptid) < len(ec.pkg.Types) && ec.pkg.Types[ptid].Kind == hir.TypeSignature {
				fpMask |= uint64(1) << uint(pi)
			}
		}
		funcParamMasks[i] = fpMask
		optMasks[ec.sym] = allMask
		optNonHeapMasks[ec.sym] = allMask
		optPtrNoEsc[ec.sym] = allMask &^ (uint64(1) << 63)
		optNoSelfPtr[ec.sym] = allMask &^ (uint64(1) << 63)
		optReadOnly[ec.sym] = allMask &^ (uint64(1) << 63)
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
		curRS := optRetSlots[ec.sym]
		curPtr := optPtrNoEsc[ec.sym]
		curNSP := optNoSelfPtr[ec.sym]
		curRO := optReadOnly[ec.sym]
		curEF, hasEF := optEnvFields[ec.sym]
		curEV := optEnvValFields[ec.sym]
		if cur == 0 && curNH == 0 && curPtr == 0 && curNSP == 0 && curRO == 0 && (!hasEF || (curEF == 0 && curEV == 0)) {
			continue
		}
		res := computeHIRNoEscapeMask(ec.pkg, ec.fs, ec.body, optMasks, optNonHeapMasks, optRetSlots, optPtrNoEsc, optNoSelfPtr, optReadOnly, optEnvFields, optEnvValFields)
		next := cur & res.noEsc
		nextNH := curNH & res.nonHeap
		var nextRS [4]uint64
		rsChanged := false
		for r := 0; r < 4; r++ {
			nextRS[r] = curRS[r] | res.retSlots[r]
			if nextRS[r] != curRS[r] {
				rsChanged = true
			}
		}
		nextPtr := (curPtr & res.ptrNoEsc) | seededPtrNoEsc[ec.sym]
		nextNSP := (curNSP & res.noSelfPtr) | seededPtrNoEsc[ec.sym]
		nextRO := curRO & res.readOnly
		changed := next != cur || nextNH != curNH || rsChanged || nextPtr != curPtr || nextNSP != curNSP || nextRO != curRO
		if changed {
			optMasks[ec.sym] = next
			optNonHeapMasks[ec.sym] = nextNH
			if rsChanged {
				optRetSlots[ec.sym] = nextRS
			}
			optPtrNoEsc[ec.sym] = nextPtr
			optNoSelfPtr[ec.sym] = nextNSP
			optReadOnly[ec.sym] = nextRO
		}
		if hasEF {
			nextEF := curEF & res.envField
			nextEV := curEV & res.envVal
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
					inWork[callerIdx] = true
					worklist = append(worklist, callerIdx)
				}
			}
		}
	}
	for i, ec := range escCands {
		m := optMasks[ec.sym]
		if m != 0 {
			out[ec.sym] |= m
		}
		rm := (optNonHeapMasks[ec.sym] &^ m) &^ (uint64(1) << 63)
		if outRetAlias != nil && rm != 0 {
			outRetAlias[ec.sym] |= rm
		}
		var efm uint64
		if len(ec.fs.ParamNames) > 0 && ec.pkg.Str(ec.fs.ParamNames[0]) == ".env" {
			efm = optEnvFields[ec.sym]
			if outEnvFields != nil && efm != 0 {
				outEnvFields[ec.sym] |= efm
			}
		}
		if outSummaries != nil {
			var slots [4]uint64
			if rm != 0 {
				rs := optRetSlots[ec.sym]
				anySlot := rs[0] | rs[1] | rs[2] | rs[3]
				if anySlot == 0 {
					slots[0] = rm
				} else {
					for r := 0; r < 4; r++ {
						slots[r] = rs[r] & rm
					}
					// Any ret-aliasing param not explicitly assigned to a slot conservatively aliases slot 0.
					if unmapped := rm &^ (slots[0] | slots[1] | slots[2] | slots[3]); unmapped != 0 {
						slots[0] |= unmapped
					}
				}
			}
			sum := pass.FuncEscapeSummary{
				NoEscapeMask:    m,
				RetAliasMask:    rm,
				RetSlotMask:     slots,
				PtrNoEscapeMask: optPtrNoEsc[ec.sym] | seededPtrNoEsc[ec.sym] | (m &^ (uint64(1) << 63)),
				NoSelfPtrMask:   optNoSelfPtr[ec.sym] | seededPtrNoEsc[ec.sym],
				CalleeOnlyMask:  m & funcParamMasks[i],
				ReadOnlyMask:    optReadOnly[ec.sym] & m,
				EnvFieldMask:    efm,
			}
			if sum.NoEscapeMask != 0 || sum.RetAliasMask != 0 || sum.PtrNoEscapeMask != 0 ||
				sum.NoSelfPtrMask != 0 || sum.CalleeOnlyMask != 0 || sum.ReadOnlyMask != 0 || sum.EnvFieldMask != 0 {
				outSummaries[ec.sym] = sum
			}
		}
	}
	if outSummaries != nil {
		for sym, ro := range optReadOnly {
			if _, exists := outSummaries[sym]; !exists && ro != 0 {
				ne := optMasks[sym]
				outSummaries[sym] = pass.FuncEscapeSummary{
					NoEscapeMask:    ne,
					PtrNoEscapeMask: optPtrNoEsc[sym] | ne,
					NoSelfPtrMask:   optNoSelfPtr[sym],
					ReadOnlyMask:    ro,
				}
			}
		}
		for sym, pne := range optPtrNoEsc {
			if _, exists := outSummaries[sym]; !exists && pne != 0 {
				ne := optMasks[sym]
				outSummaries[sym] = pass.FuncEscapeSummary{
					NoEscapeMask:    ne,
					PtrNoEscapeMask: pne | ne,
					NoSelfPtrMask:   optNoSelfPtr[sym],
					ReadOnlyMask:    optReadOnly[sym] & ne,
				}
			}
		}
	}
}

// computePackageNoEscapeMasks computes intra-package parameter escape summaries
// (including local closures, per-field .env capture masks, return slots,
// ptr-only no-escape, read-only slice params, and mutually recursive functions).
func computePackageNoEscapeMasks(reader *hir.Reader, keepFuncs map[hir.FuncID]bool) (map[string]uint64, map[string]uint64, map[string]uint64, map[string]pass.FuncEscapeSummary) {
	if reader == nil || reader.Pkg == nil || hir.SkipCrossPkgInline(reader.Pkg.Path) {
		return nil, nil, nil, nil
	}
	out := make(map[string]uint64)
	outRet := make(map[string]uint64)
	outEnv := make(map[string]uint64)
	outSum := make(map[string]pass.FuncEscapeSummary)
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
	solveEscCandsNoEscape(escCands, out, outRet, outEnv, outSum)
	return out, outRet, outEnv, outSum
}

func (idx *crossPkgInlineIndex) IsNoNormalSafepoint(sym string) bool {
	if idx == nil {
		return false
	}
	return idx.noNormalSafepoint[sym]
}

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
		for _, loc := range c.body.Locals {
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
				default:
					// StmtFor, StmtDefer, StmtGo, StmtChanSend, StmtYield, StmtReallocLocal
					nd.maySP = true
					return
				}
			}
		}
		checkStmts(c.body.Stmts)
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
		body, err := reader.DecodeBody(fs.ID)
		if err != nil || body == nil {
			continue
		}
		cands = append(cands, escCandidate{sym: sym, pkg: reader.Pkg, fs: fs, body: body})
	}
	if len(cands) == 0 {
		return nil
	}
	out := make(map[string]bool, len(cands))
	solveWholeProgramNoNormalSafepoint(cands, out)
	return out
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

type hirEscResult struct {
	noEsc     uint64
	nonHeap   uint64
	retSlots  [4]uint64
	ptrNoEsc  uint64
	noSelfPtr uint64
	readOnly  uint64
	envField  uint64
	envVal    uint64
}

// computeHIRNoEscapeMask computes rich Go/LLGo-style per-parameter escape & read-only
// summaries over one HIR function body.
func computeHIRNoEscapeMask(
	pkg *hir.Package,
	fs *hir.FuncSummary,
	body *hir.FuncBody,
	knownMasks map[string]uint64,
	knownNonHeapMasks map[string]uint64,
	knownRetSlots map[string][4]uint64,
	knownPtrNoEsc map[string]uint64,
	knownNoSelfPtr map[string]uint64,
	knownReadOnly map[string]uint64,
	knownEnvFields map[string]uint64,
	knownEnvValFields map[string]uint64,
) hirEscResult {
	nParams := len(fs.ParamTypes)
	if nParams == 0 || nParams > 64 {
		return hirEscResult{}
	}
	nLocals := len(body.Locals)
	localParamMask := make([]uint64, nLocals)
	localRetSlotMask := make([][4]uint64, nLocals) // per-slot masks for tuple locals
	localIndirectMask := make([]uint64, nLocals)   // params held 1+ pointer indirection deep (&local / &composite)
	localDerefMask := make([]uint64, nLocals)      // params whose dereferenced content (*p / p.f / s[i]) is held by local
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
		return hirEscResult{}
	}

	isPtrType := func(tid hir.TypeID) bool {
		return int(tid) < len(pkg.Types) && pkg.Types[tid].Kind == hir.TypePointer
	}
	exprHasPointers := func(tid hir.TypeID) bool {
		return tid == 0 || int(tid) >= len(pkg.Types) || pkg.Types[tid].HasPointers || pkg.Types[tid].Kind == hir.TypeUintptr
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
	lookupCalleeInfo := func(e *hir.Expr) (noEsc, nonHeap, ptrNoEsc, noSelfPtr, readOnly uint64, retSlots [4]uint64) {
		var csym string
		switch e.Kind {
		case hir.ExprCall, hir.ExprForeignCall:
			if e.Kind == hir.ExprForeignCall && e.ExtSym != 0 {
				extSym := pkg.Str(e.ExtSym)
				// Direct cgo C calls (`_llgo2__cgo_<hash>_Cfunc_*` / `_C2func_*`): per Go's
				// cgo pointer-passing rules, C code may not retain Go pointers past return.
				// When the return type carries no pointers, all arguments are non-escaping.
				if strings.HasPrefix(extSym, "_llgo2__cgo_") &&
					(strings.Contains(extSym, "_Cfunc_") || strings.Contains(extSym, "_C2func_")) {
					retHasPtr := e.Type != 0 && int(e.Type) < len(pkg.Types) &&
						pkg.Types[e.Type].Kind != hir.TypeVoid && exprHasPointers(e.Type)
					if !retHasPtr {
						return ^uint64(0), ^uint64(0), ^uint64(0), 0, 0, [4]uint64{}
					}
				}
				csym = extSym
				break
			}
			if int(e.FuncRef) < len(pkg.Funcs) {
				cfs := &pkg.Funcs[e.FuncRef]
				if (cfs.Flags & hir.FlagNoEscape) != 0 {
					return ^uint64(0), ^uint64(0), ^uint64(0), 0, 0, [4]uint64{}
				}
				csym = pkg.Str(cfs.Sym)
				// Per Go's cgo pointer-passing rules, C code may not retain Go pointers
				// after a C function call returns. When a direct cgo `_Cfunc_*` call returns
				// no pointer (void or scalar), its pointer arguments cannot escape past the call.
				if cfs.LinkNamespace == directive.LinkC && (cfs.Flags&hir.FlagHasBody) == 0 &&
					(strings.Contains(csym, "._Cfunc_") || (strings.HasPrefix(csym, "_llgo2__cgo_") && strings.Contains(csym, "_Cfunc_"))) {
					retHasPtr := false
					for _, rt := range cfs.ResultTypes {
						if rt != 0 && int(rt) < len(pkg.Types) && pkg.Types[rt].Kind != hir.TypeVoid && exprHasPointers(rt) {
							retHasPtr = true
							break
						}
					}
					if !retHasPtr {
						return ^uint64(0), ^uint64(0), ^uint64(0), 0, 0, [4]uint64{}
					}
				}
			}
		case hir.ExprExtCall:
			csym = pkg.Str(e.ExtSym)
		}
		if csym == "" {
			return 0, 0, 0, 0, 0, [4]uint64{}
		}
		if knownMasks != nil {
			noEsc = knownMasks[csym]
		}
		if knownNonHeapMasks != nil {
			nonHeap = knownNonHeapMasks[csym]
		}
		nonHeap |= noEsc
		if knownPtrNoEsc != nil {
			ptrNoEsc = knownPtrNoEsc[csym]
		}
		ptrNoEsc |= noEsc
		if knownNoSelfPtr != nil {
			noSelfPtr = knownNoSelfPtr[csym]
		}
		if knownReadOnly != nil {
			readOnly = knownReadOnly[csym]
		}
		if knownRetSlots != nil {
			retSlots = knownRetSlots[csym]
		}
		return noEsc, nonHeap, ptrNoEsc, noSelfPtr, readOnly, retSlots
	}

	escaped := uint64(0)        // params escaping to heap/global/channel/defer/unknown call
	escapedPtr := uint64(0)     // params whose OWN pointer escapes to heap (derefs == 0; not cleared by *param escaping)
	selfPtrEscaped := uint64(0) // params flowing into abi.NoEscape or callees that may install self-pointers
	escapedRet := uint64(0)     // params flowing directly into StmtReturn
	var retSlots [4]uint64  // params flowing directly into StmtReturn tuple slot r (0..3)
	written := uint64(0)    // params mutated through *p / p[i] / &p[i] / non-RO callee
	envSelfEscaped := false
	envFieldsEscaped := uint64(0)    // env.field_k itself escaped (address of captured var)
	envFieldsValEscaped := uint64(0) // env.field_k OR *env.field_k escaped (value of captured var)
	var exprMasks func(e *hir.Expr) (uint64, uint64, bool, uint64, uint64)
	var exprDerefMask func(e *hir.Expr) uint64
	var exprSlotMasks func(e *hir.Expr) ([4]uint64, bool)
	var exprAddrMasks func(e *hir.Expr) (uint64, uint64, bool, uint64, uint64)
	var markExprEscaped func(e *hir.Expr)
	var markAddrEscaped func(e *hir.Expr)
	var markWrittenTarget func(e *hir.Expr)
	var scanExpr func(e *hir.Expr)

	markWrittenTarget = func(e *hir.Expr) {
		if e == nil || e.Kind == hir.ExprInvalid {
			return
		}
		switch e.Kind {
		case hir.ExprDeref:
			if len(e.Args) > 0 {
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				written |= pm | ind
			}
			return
		case hir.ExprIndex:
			if len(e.Args) > 0 {
				if int(e.Args[0].Type) < len(pkg.Types) && pkg.Types[e.Args[0].Type].Kind == hir.TypeSlice {
					pm, ind, _, _, _ := exprMasks(&e.Args[0])
					written |= pm | ind
					return
				}
				markWrittenTarget(&e.Args[0])
			}
			return
		case hir.ExprField:
			if len(e.Args) > 0 {
				if isPtrType(e.Args[0].Type) {
					pm, ind, _, _, _ := exprMasks(&e.Args[0])
					written |= pm | ind
					return
				}
				markWrittenTarget(&e.Args[0])
			}
			return
		}
	}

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
				if int(e.Args[0].Type) < len(pkg.Types) {
					ak := pkg.Types[e.Args[0].Type].Kind
					if ak == hir.TypeArray || ak == hir.TypePointer {
						return exprAddrMasks(&e.Args[0])
					}
				}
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
			noEsc, nonHeap, _, _, _, _ := lookupCalleeInfo(e)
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
		case hir.ExprExtract:
			if len(e.Args) == 1 && e.FieldIdx >= 0 && e.FieldIdx < 4 {
				if slots, ok := exprSlotMasks(&e.Args[0]); ok {
					return slots[e.FieldIdx], 0, false, 0, 0
				}
				return exprMasks(&e.Args[0])
			}
			return 0, 0, false, 0, 0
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

	// exprDerefMask tracks params whose dereferenced pointer-bearing contents
	// (`*p`, `p.f` through pointer, `s[i]`) flow into expression e (e.g.
	// `strings.(*Builder).String()` returning `unsafe.String(unsafe.SliceData(b.buf), len(b.buf))`).
	// Escaping these sets `escaped` (clearing NoEscapeMask) while preserving `PtrNoEscapeMask`.
	exprDerefMask = func(e *hir.Expr) uint64 {
		if e == nil || e.Kind == hir.ExprInvalid {
			return 0
		}
		switch e.Kind {
		case hir.ExprLocal:
			li := int(e.LocalIdx)
			if li >= 0 && li < nLocals {
				return localDerefMask[li]
			}
			return 0
		case hir.ExprField:
			if len(e.Args) == 0 {
				return 0
			}
			if isPtrType(e.Args[0].Type) {
				if !exprHasPointers(e.Type) {
					return 0
				}
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				return pm | ind | exprDerefMask(&e.Args[0])
			}
			return exprDerefMask(&e.Args[0])
		case hir.ExprDeref:
			if len(e.Args) == 0 || !exprHasPointers(e.Type) {
				return 0
			}
			pm, ind, _, _, _ := exprMasks(&e.Args[0])
			return pm | ind | exprDerefMask(&e.Args[0])
		case hir.ExprIndex:
			if len(e.Args) == 0 || !exprHasPointers(e.Type) {
				return 0
			}
			pm, ind, _, _, _ := exprMasks(&e.Args[0])
			return pm | ind | exprDerefMask(&e.Args[0])
		case hir.ExprConvert:
			if len(e.Args) == 1 && int(e.Type) < len(pkg.Types) && int(e.Args[0].Type) < len(pkg.Types) {
				dstK := pkg.Types[e.Type].Kind
				srcK := pkg.Types[e.Args[0].Type].Kind
				if (dstK == hir.TypeString && srcK == hir.TypeSlice) || (dstK == hir.TypeSlice && srcK == hir.TypeString) {
					return 0
				}
				return exprDerefMask(&e.Args[0])
			}
			return 0
		case hir.ExprCall, hir.ExprForeignCall, hir.ExprExtCall:
			noEsc, nonHeap, _, _, _, _ := lookupCalleeInfo(e)
			retOnly := (nonHeap &^ noEsc) &^ (uint64(1) << 63)
			if retOnly == 0 {
				return 0
			}
			var dm uint64
			for i := range e.Args {
				if i < 64 && (retOnly&(uint64(1)<<uint(i))) != 0 {
					dm |= exprDerefMask(&e.Args[i])
				}
			}
			return dm
		case hir.ExprLen, hir.ExprCap, hir.ExprBinary, hir.ExprUnary, hir.ExprCallClosure,
			hir.ExprConstInt, hir.ExprConstFloat, hir.ExprConstBool, hir.ExprConstString, hir.ExprConstNil:
			return 0
		default:
			var dm uint64
			for i := range e.Args {
				dm |= exprDerefMask(&e.Args[i])
			}
			return dm
		}
	}

	exprSlotMasks = func(e *hir.Expr) ([4]uint64, bool) {
		var slots [4]uint64
		if e == nil || e.Kind == hir.ExprInvalid {
			return slots, false
		}
		switch e.Kind {
		case hir.ExprLocal:
			li := int(e.LocalIdx)
			if li >= 0 && li < nLocals {
				s := localRetSlotMask[li]
				if (s[0] | s[1] | s[2] | s[3]) != 0 {
					return s, true
				}
			}
			return slots, false
		case hir.ExprTuple:
			for r := 0; r < len(e.Args) && r < 4; r++ {
				pm, ind, _, _, _ := exprMasks(&e.Args[r])
				slots[r] = pm | ind
			}
			return slots, true
		case hir.ExprCall, hir.ExprForeignCall, hir.ExprExtCall:
			noEsc, nonHeap, _, _, _, cslots := lookupCalleeInfo(e)
			retOnly := (nonHeap &^ noEsc) &^ (uint64(1) << 63)
			if retOnly == 0 {
				return slots, true
			}
			anySlot := cslots[0] | cslots[1] | cslots[2] | cslots[3]
			if anySlot == 0 {
				return slots, false
			}
			for r := 0; r < 4; r++ {
				rm := cslots[r] & retOnly
				if rm == 0 {
					continue
				}
				for i := range e.Args {
					if i < 64 && (rm&(uint64(1)<<uint(i))) != 0 {
						p, qi, _, _, _ := exprMasks(&e.Args[i])
						slots[r] |= p | qi
					}
				}
			}
			return slots, true
		}
		return slots, false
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
				escaped |= localParamMask[li] | localIndirectMask[li] | localDerefMask[li]
				escapedPtr |= localParamMask[li] | localIndirectMask[li]
				written |= localParamMask[li] | localIndirectMask[li]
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
				escaped |= localParamMask[li] | localIndirectMask[li] | localDerefMask[li]
				escapedPtr |= localParamMask[li] | localIndirectMask[li]
				written |= localParamMask[li] | localIndirectMask[li]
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
						escapedPtr |= 1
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
				// Dereferencing a pointer field (`p.f`): scalar reads never leak pointers;
				// pointer-valued reads leak `*p`'s content (`escaped`), NOT `p` itself (derefs >= 1).
				if exprHasPointers(e.Type) {
					pm, ind, _, _, _ := exprMasks(&e.Args[0])
					escaped |= pm | ind | exprDerefMask(&e.Args[0])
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
			// Dereferencing `*p` into an escaping sink: scalar derefs never leak pointers;
			// pointer-valued derefs leak `*p`'s content (`escaped`), NOT `p` itself (derefs >= 1).
			if len(e.Args) > 0 && exprHasPointers(e.Type) {
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				escaped |= pm | ind | exprDerefMask(&e.Args[0])
			}
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprIndex:
			if len(e.Args) > 0 && int(e.Args[0].Type) < len(pkg.Types) &&
				pkg.Types[e.Args[0].Type].Kind == hir.TypeSlice && exprHasPointers(e.Type) {
				// Reading pointer element `s[i]` into an escaping sink leaks the element, not `s` itself.
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				escaped |= pm | ind | exprDerefMask(&e.Args[0])
			}
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprLen, hir.ExprCap:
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
				for i := range e.Args {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					selfPtrEscaped |= pm | ind
				}
				scanExpr(e)
				return
			}
			noEsc, _, ptrNoEsc, noSelfPtr, readOnly, _ := lookupCalleeInfo(e)
			for i := range e.Args {
				if i >= 64 || (readOnly&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					written |= pm | ind
				}
				if i >= 64 || (noSelfPtr&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					selfPtrEscaped |= pm | ind
				}
				if i < 64 && (noEsc&(uint64(1)<<uint(i))) != 0 {
					scanExpr(&e.Args[i])
				} else if i < 64 && (ptrNoEsc&(uint64(1)<<uint(i))) != 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					escaped |= pm | ind | exprDerefMask(&e.Args[i])
					scanExpr(&e.Args[i])
				} else {
					escaped |= exprDerefMask(&e.Args[i])
					markExprEscaped(&e.Args[i])
				}
			}
			return
		case hir.ExprSlice:
			if len(e.Args) > 0 && int(e.Args[0].Type) < len(pkg.Types) {
				ak := pkg.Types[e.Args[0].Type].Kind
				if ak == hir.TypeArray || ak == hir.TypePointer {
					markAddrEscaped(&e.Args[0])
					for i := 1; i < len(e.Args); i++ {
						scanExpr(&e.Args[i])
					}
					return
				}
			}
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
			_, calleeNonHeap, ptrNoEsc, noSelfPtr, readOnly, _ := lookupCalleeInfo(e)
			for i := range e.Args {
				if i >= 64 || (readOnly&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					written |= pm | ind
				}
				if i >= 64 || (noSelfPtr&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					selfPtrEscaped |= pm | ind
				}
				if i < 64 && (calleeNonHeap&(uint64(1)<<uint(i))) != 0 {
					scanExpr(&e.Args[i])
				} else if i < 64 && (ptrNoEsc&(uint64(1)<<uint(i))) != 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					escaped |= pm | ind | exprDerefMask(&e.Args[i])
					scanExpr(&e.Args[i])
				} else {
					escaped |= exprDerefMask(&e.Args[i])
					markExprEscaped(&e.Args[i])
				}
			}
			return
		case hir.ExprExtCall:
			extSym := pkg.Str(e.ExtSym)
			if extSym == "internal/abi.NoEscape" {
				for i := range e.Args {
					arg := &e.Args[i]
					pm, ind, _, _, _ := exprMasks(arg)
					selfPtrEscaped |= pm | ind
					if arg.Kind == hir.ExprConvert && len(arg.Args) == 1 &&
						int(arg.Type) < len(pkg.Types) && pkg.Types[arg.Type].Kind == hir.TypeUnsafePtr {
						scanExpr(&arg.Args[0])
					} else {
						scanExpr(arg)
					}
				}
				return
			}
			_, calleeNonHeap, ptrNoEsc, noSelfPtr, readOnly, _ := lookupCalleeInfo(e)
			for i := range e.Args {
				if i >= 64 || (readOnly&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					written |= pm | ind
				}
				if i >= 64 || (noSelfPtr&(uint64(1)<<uint(i))) == 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					selfPtrEscaped |= pm | ind
				}
				if i < 64 && (calleeNonHeap&(uint64(1)<<uint(i))) != 0 {
					scanExpr(&e.Args[i])
				} else if i < 64 && (ptrNoEsc&(uint64(1)<<uint(i))) != 0 {
					pm, ind, _, _, _ := exprMasks(&e.Args[i])
					escaped |= pm | ind | exprDerefMask(&e.Args[i])
					scanExpr(&e.Args[i])
				} else {
					escaped |= exprDerefMask(&e.Args[i])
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
			// Taking `&p[i]` or `&*p` or `&p.f` (through pointer) may allow mutation through the derived pointer.
			if len(e.Args) > 0 {
				markWrittenTarget(&e.Args[0])
			}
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
				// Conservatively mark closure-captured args as potentially written.
				pm, ind, _, _, _ := exprMasks(&e.Args[i])
				written |= pm | ind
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
		case hir.ExprIfaceCall, hir.ExprPanic:
			for i := range e.Args {
				markExprEscaped(&e.Args[i])
			}
			return
		case hir.ExprMakeIface:
			// Interface boxing propagates its wrapped value's param mask via exprMasks
			// and escapes if the resulting interface value reaches an escaping sink
			// (markExprEscaped); passing an interface box only to a NoEscape callee
			// (e.g. runtime.cgoCheckPointer) does not escape the boxed pointer.
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprCopy:
			// copy(dst, src): dst is written, src is read-only.
			if len(e.Args) > 0 {
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				written |= pm | ind
			}
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprClear:
			if len(e.Args) > 0 {
				pm, ind, _, _, _ := exprMasks(&e.Args[0])
				written |= pm | ind
			}
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprSlice:
			for i := range e.Args {
				scanExpr(&e.Args[i])
			}
			return
		case hir.ExprLen, hir.ExprCap, hir.ExprDelete,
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
	var scanStmts func(stmts []hir.Stmt, loopDepth int)
	scanStmts = func(stmts []hir.Stmt, loopDepth int) {
		for i := range stmts {
			st := &stmts[i]
			switch st.Kind {
			case hir.StmtReturn:
				// Track direct param->return flow per result slot (0..3) so callers
				// returning only slot 1 (e.g. error) never falsely escape slot 0's argument.
				scanExpr(&st.Expr)
				escaped |= exprDerefMask(&st.Expr)
				if st.Expr.Kind == hir.ExprTuple {
					for r := range st.Expr.Args {
						pm, ind, ie, efm, evm := exprMasks(&st.Expr.Args[r])
						if r < 4 {
							retSlots[r] |= pm
							escapedRet |= pm
						} else {
							escaped |= pm
							escapedPtr |= pm
						}
						escaped |= ind
						escapedPtr |= ind
						if ie {
							envSelfEscaped = true
						}
						if isEnvFunc {
							envFieldsEscaped |= efm
							envFieldsValEscaped |= evm
						}
					}
				} else {
					pm, ind, ie, efm, evm := exprMasks(&st.Expr)
					if slots, ok := exprSlotMasks(&st.Expr); ok {
						for r := 0; r < 4; r++ {
							retSlots[r] |= slots[r]
						}
					} else {
						retSlots[0] |= pm
					}
					escapedRet |= pm
					escaped |= ind
					escapedPtr |= ind
					if ie {
						envSelfEscaped = true
					}
					if isEnvFunc {
						envFieldsEscaped |= efm
						envFieldsValEscaped |= evm
					}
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
					if slots, ok := exprSlotMasks(&st.Expr); ok {
						for r := 0; r < 4; r++ {
							if (localRetSlotMask[li][r] | slots[r]) != localRetSlotMask[li][r] {
								localRetSlotMask[li][r] |= slots[r]
								aliasChanged = true
							}
						}
					}
					if (localIndirectMask[li] | ind) != localIndirectMask[li] {
						localIndirectMask[li] |= ind
						aliasChanged = true
					}
					if dm := exprDerefMask(&st.Expr); (localDerefMask[li] | dm) != localDerefMask[li] {
						localDerefMask[li] |= dm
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
					if dm := exprDerefMask(&st.Expr); (localDerefMask[li] | dm) != localDerefMask[li] {
						localDerefMask[li] |= dm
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
					markWrittenTarget(&st.Target)
					scanExpr(&st.Target)
					markExprEscaped(&st.Expr)
				}
			case hir.StmtDefer:
				// Non-loop function-local defer executes BEFORE this function returns!
				// Only mark captured params escaped if the deferred closure body itself escapes them.
				// Inside loops (dynamic defer stack), the deferred closure/callee and all arguments
				// outlive the iteration and must escape.
				if loopDepth == 0 && st.Cond.Kind == hir.ExprInvalid {
					scanExpr(&st.Expr)
				} else {
					markExprEscaped(&st.Target)
					switch st.Expr.Kind {
					case hir.ExprCall, hir.ExprExtCall, hir.ExprForeignCall, hir.ExprCallClosure, hir.ExprIfaceCall:
						for i := range st.Expr.Args {
							markExprEscaped(&st.Expr.Args[i])
						}
					default:
						markExprEscaped(&st.Expr)
					}
				}
			case hir.StmtGo:
				// Spawned goroutine outlives the current function frame: the callee/closure
				// and EVERY argument escape unconditionally!
				markExprEscaped(&st.Target)
				switch st.Expr.Kind {
				case hir.ExprCall, hir.ExprExtCall, hir.ExprForeignCall, hir.ExprCallClosure, hir.ExprIfaceCall:
					for i := range st.Expr.Args {
						markExprEscaped(&st.Expr.Args[i])
					}
				default:
					markExprEscaped(&st.Expr)
				}
			case hir.StmtChanSend:
				markExprEscaped(&st.Target)
				markExprEscaped(&st.Expr)
			default:
				scanExpr(&st.Target)
				scanExpr(&st.Expr)
				scanExpr(&st.Cond)
			}
			childLoop := loopDepth
			if st.Kind == hir.StmtFor {
				childLoop++
			}
			scanStmts(st.Body, childLoop)
			scanStmts(st.ElseBody, loopDepth)
			scanStmts(st.Post, childLoop)
		}
	}
	for iter := 0; iter < 8; iter++ {
		aliasChanged = false
		scanStmts(body.Stmts, 0)
		if !aliasChanged {
			break
		}
	}

	allMask := (uint64(1) << uint(nParams)) - 1
	if nParams == 64 {
		allMask = ^uint64(0)
	}
	var ptrOrSliceMask uint64
	for pi, ptid := range fs.ParamTypes {
		if pi < 64 && int(ptid) < len(pkg.Types) {
			k := pkg.Types[ptid].Kind
			if k == hir.TypePointer || k == hir.TypeSlice {
				ptrOrSliceMask |= uint64(1) << uint(pi)
			}
		}
	}
	resNoEsc := allMask &^ (escaped | escapedRet)
	resNonHeap := allMask &^ escaped
	resPtrNoEsc := (ptrOrSliceMask &^ (escapedPtr | escapedRet)) | resNoEsc
	resNoSelfPtr := (ptrOrSliceMask &^ (escapedPtr | escapedRet | selfPtrEscaped)) | (resNoEsc &^ selfPtrEscaped)
	resReadOnly := resNoEsc &^ written
	var envFieldMask, envValMask uint64
	if isEnvFunc && !envSelfEscaped {
		if nParams < 64 {
			resNoEsc |= uint64(1) << 63
			resNonHeap |= uint64(1) << 63
		}
		envFieldMask = (^uint64(1)) &^ envFieldsEscaped  // bits 1..63 whose address did NOT escape
		envValMask = (^uint64(1)) &^ envFieldsValEscaped // bits 1..63 whose address & value did NOT escape
	}
	return hirEscResult{
		noEsc:     resNoEsc,
		nonHeap:   resNonHeap,
		retSlots:  retSlots,
		ptrNoEsc:  resPtrNoEsc,
		noSelfPtr: resNoSelfPtr,
		readOnly:  resReadOnly,
		envField:  envFieldMask,
		envVal:    envValMask,
	}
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
		case hir.ExprMakeIface, hir.ExprTypeAssert, hir.ExprClosure,
			hir.ExprPanic, hir.ExprRecover,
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

// foreignTypeImporter lazily imports ONLY the transitive closure of foreign
// TypeIDs and StrIDs actually referenced by devirtualized declarations or
// cross-package inlined functions into unit, avoiding full foreign package
// type/string table duplication. One instance is shared across all
// ensureDevirtExternalDecls and importCrossPkgInlines calls for a unit.
type foreignTypeImporter struct {
	unit        *backend.Unit
	dstPkgPath  string
	cloned      bool
	filesCloned bool
	byPkg       map[string]*foreignPkgRemap
}

type foreignPkgRemap struct {
	typeMap    map[hir.TypeID]hir.TypeID
	strMap     map[hir.StrID]hir.StrID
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
	im.ensureCloned()
	// Reserve slot first so cyclic Go types (e.g. struct Node { Next *Node }) terminate cleanly.
	dstID := hir.TypeID(len(im.unit.Types))
	pm.typeMap[srcID] = dstID
	im.unit.Types = append(im.unit.Types, hir.TypeDesc{})

	td := srcPkg.Types[srcID]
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
		sym       string
		candKey   string
		coroBridge bool
		depth     int
		calls     int
		cost      uint16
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
			// to avoid linkname cycles with internal/runtime/*.
			if dstPkgPath == "runtime" && cand.pkgPath != "internal/abi" {
				continue
			}
			// Allow both `$coro` bridges and plain sync-ABI fast-path wrappers (e.g.
			// `sync.(*Mutex).Lock` -> `internal/sync.(*Mutex).Lock` inside Guard-1
			// nosuspend callers) when small, non-generic, and whole-program verified.
			isSyncFastPathCand := !coroBridge && ((maySuspendExt != nil && maySuspendExt.Funcs[sym]) || cand.hirDirectSuspend)
			if coroBridge || isSyncFastPathCand {
				if maySuspendExt == nil || !maySuspendExt.WholeProgram ||
					cand.fs.InlineCost > 80 || strings.Contains(cand.sym, "[") {
					continue
				}
			} else if cand.fs.InlineCost > maxCost {
				continue
			}
			queued[sym] = true
			queue = append(queue, workItem{
				sym:        sym,
				candKey:    candKey,
				coroBridge: coroBridge,
				depth:      depth,
				calls:      callCounts[sym],
				cost:       cand.fs.InlineCost,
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

		mfn, err := mir.BuildFunc(cand.pkg, cand.fs, cand.body, spec)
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
		if err := pass.RunFunc(mfn, cand.pkg.Types, pOpts, nil); err != nil {
			continue
		}

		// Double-check MIR contains no coroutine/vtable/unsupported ops.
		safeMIR := true
		for i := range mfn.Values {
			v := &mfn.Values[i]
			switch v.Op {
			case mir.OpCoroSuspend, mir.OpGoSpawn, mir.OpDeferPush, mir.OpDeferRun,
				mir.OpMakeInterface, mir.OpTypeAssert, mir.OpMakeClosure,
				mir.OpIfaceInvoke, mir.OpPanic, mir.OpRecover, mir.OpMapMake, mir.OpChanMake,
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
