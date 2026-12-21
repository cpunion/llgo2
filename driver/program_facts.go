package driver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/driver/builddag"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/hir/reach"
	"github.com/xgo-dev/llgo2/mir/coro"
)

// ProgramFacts is the immutable whole-program facts snapshot computed once
// after Phase 2 reachability (or decoded from a cached reach plan) and shared
// read-only across cache-key derivation, parallel Phase 3 unit builds,
// ThinLTO, and native linking.
type ProgramFacts struct {
	// Whole-program semantic & ABI facts.
	PruneReflect     bool
	HasCCallback     bool // pre-cgo syntactic || HIR reachable C->Go callbacks
	HIRHasCCallback  bool // exact HIR-only portion persisted in reach plan
	RuntimeInitFlags uint8
	AllInitSyms      []string
	MainInitHash     string

	// Whole-program analysis & cross-package metadata (read-only during Phase 3).
	Reach           *reach.Report
	CachedPlan      *cachedReachPlan
	MaySuspendIdx   *coro.MaySuspendIndex
	MaySuspendFP    string
	IfaceEscFP      map[string]string
	InlineIdx       *crossPkgInlineIndex // owns callerSensitive, NoEscape, NoNormalSafepoint, etc.
	WPDTargets      map[string][]string  // closed-world devirt targets (non-LTO emitted-only or LTO)
	PkgStrOverrides map[string][]pkgStringOverride
	CArchiveExports []string // collected once when BuildMode == "c-archive"

	// Build-wide policy & cache-salt invariants (single source of truth).
	SharedStd        bool
	UseLTO           bool
	IsFreestanding   bool
	IsLibraryBuild   bool
	EmbedNativePCLN  bool
	FloatToUint32Sat bool
	GOROOTMinor      int
	BackendKeySuffix string
	ModeKeySuffix    string // PGO + sanitizer + line-table cache discriminator
	EntryPath        string
	ExtraPkgs        map[string]*PackageFiles
}

// IsSharedStdPkg reports whether pf is compiled under shared-stdlib cache policy
// (omitting program-specific WPD / exported-interface escape specialization so
// stdlib .o artifacts are reusable across builds in a BuildSession).
func (f *ProgramFacts) IsSharedStdPkg(pf *PackageFiles) bool {
	return f != nil && f.SharedStd && pf != nil && pf.IsStd &&
		f.ExtraPkgs[pf.ImportPath] == nil &&
		pf.ImportPath != "runtime" && !strings.HasPrefix(pf.ImportPath, "internal/runtime/")
}

// KeepAllSafeStd builds the reach.Options.KeepAllSafeStd map from pkgs using
// the exact same IsSharedStdPkg policy.
func (f *ProgramFacts) KeepAllSafeStd(pkgs []*PackageFiles) map[string]bool {
	if f == nil || !f.SharedStd {
		return nil
	}
	keepStd := make(map[string]bool, len(pkgs))
	for _, pf := range pkgs {
		if f.IsSharedStdPkg(pf) {
			keepStd[pf.ImportPath] = true
		}
	}
	return keepStd
}

// IsCallerSensitive reports whether sym transitively calls runtime.Caller/Callers.
func (f *ProgramFacts) IsCallerSensitive(sym string) bool {
	return f != nil && f.InlineIdx != nil && f.InlineIdx.callerSensitive[sym]
}

// MaySuspendExt returns the read-only interprocedural MaySuspend summary if built.
func (f *ProgramFacts) MaySuspendExt() *coro.ExternalMaySuspend {
	if f != nil && f.MaySuspendIdx != nil {
		return f.MaySuspendIdx.Ext
	}
	return nil
}

// inlineIdx returns the cross-package inline index if present (nil-safe).
func (f *ProgramFacts) inlineIdx() *crossPkgInlineIndex {
	if f == nil {
		return nil
	}
	return f.InlineIdx
}

// packageObjKey derives the canonical content-addressed object cache key for a
// package, serving as the single source of truth shared across cached reach-plan
// validation, warm cached-plan key lookup, and full-reach codegen key derivation.
func (f *ProgramFacts) packageObjKey(base string, isMain bool, extraMSFP string, ovs []pkgStringOverride, hasCCallback bool) string {
	var sb strings.Builder
	sb.WriteString(base)
	if isMain && f.MainInitHash != "" {
		sb.WriteString("_em_")
		sb.WriteString(f.MainInitHash)
	}
	if extraMSFP != "" {
		sb.WriteString("_ms_")
		sb.WriteString(extraMSFP)
	}
	if f.FloatToUint32Sat {
		sb.WriteString("_f2u")
	}
	if f.GOROOTMinor > 0 && f.GOROOTMinor != 27 {
		fmt.Fprintf(&sb, "_g%d", f.GOROOTMinor)
	}
	if len(ovs) > 0 {
		sb.WriteString("_x_")
		sb.WriteString(hashStringOverrides(ovs))
	}
	if hasCCallback {
		sb.WriteString("_cf1")
	}
	if f.UseLTO {
		sb.WriteString("_lto")
	}
	if f.ModeKeySuffix != "" {
		sb.WriteString(f.ModeKeySuffix)
	}
	if f.BackendKeySuffix != "" {
		sb.WriteString(f.BackendKeySuffix)
	}
	return sb.String()
}

// ReleaseAnalysisState releases heavy Phase 1-3 HIR/reachability/inline tables
// before ThinLTO and native linking while retaining link-time facts (HasCCallback,
// WPDTargets, CArchiveExports, RuntimeInitFlags, AllInitSyms).
func (f *ProgramFacts) ReleaseAnalysisState() {
	if f == nil {
		return
	}
	f.Reach = nil
	f.CachedPlan = nil
	f.MaySuspendIdx = nil
	f.IfaceEscFP = nil
	f.InlineIdx = nil
}

// phase2Plan bundles the immutable ProgramFacts with the per-package Phase 3
// codegen schedule and precomputed cache lookup results.
type phase2Plan struct {
	facts        *ProgramFacts
	objKeys      map[string]string
	cachedObjs   map[string][]string
	pruned       map[string]bool
	codegenNodes []builddag.Node
}

func computeProgramFacts(
	req BuildModuleRequest,
	cache *Cache,
	pkgs []*PackageFiles,
	pkgByPath map[string]*PackageFiles,
	actionIDs map[string]string,
	hirReaders map[string]*hir.Reader,
	usedDepsByPath map[string][]string,
	ensureHIR func(string) (*hir.Reader, bool),
	ensureAllHIR func(),
	targetFP string,
	entryPath string,
	preCgoHasCCallback bool,
	isFreestandingTarget bool,
	useLTO bool,
	embedNativePCLN bool,
) *phase2Plan {
	facts := &ProgramFacts{
		UseLTO:           useLTO,
		IsFreestanding:   isFreestandingTarget,
		IsLibraryBuild:   req.BuildMode == "c-archive" || req.BuildMode == "c-shared",
		EmbedNativePCLN:  embedNativePCLN,
		FloatToUint32Sat: req.Opts.FloatToUint32Sat,
		GOROOTMinor:      req.Opts.GOROOTMinor,
		EntryPath:        entryPath,
		ExtraPkgs:        req.ExtraPkgs,
		PkgStrOverrides:  make(map[string][]pkgStringOverride),
	}

	if ck, ok := req.Backend.(backend.CacheKeyer); ok {
		if bkKey := ck.BackendCacheKey(req.Target); bkKey != "" && bkKey != "llvm" {
			facts.BackendKeySuffix = "_bk_" + bkKey
		}
	}
	facts.ModeKeySuffix = computeModeKeySuffix(req.Opts)

	isWasiSharedOK := req.Target != nil && req.Target.IsWasm() && req.Target.WasmProvider == "wasi"
	facts.SharedStd = ((req.Session != nil && req.Session.SharedStdlibCache) || os.Getenv("LLGO2_SHARED_STD_CACHE") == "1") &&
		(!isFreestandingTarget || isWasiSharedOK) && !useLTO && !req.Opts.DebugInfo && req.Opts.Sanitizer == "" &&
		!req.Opts.DisableLineTables && !req.Opts.ForceLineTables &&
		req.Target != nil && (req.Target.GOOS == "darwin" || req.Target.GOOS == "linux" || req.Target.GOOS == "windows" || isWasiSharedOK)

	wantOptReach := req.Opts.OptLevel > backend.OptO0 && !req.Opts.DebugInfo && len(pkgs) > 0
	needFieldTrack := req.FieldTrackSym != "" && HasGoExperiment("fieldtrack") && len(pkgs) > 0
	var ftReachRep *reach.Report
	var reachCacheKey string
	var asmRefs map[string][]string

	if (wantOptReach || needFieldTrack) && len(pkgs) > 0 {
		asmRefs = collectAsmRefs(pkgs)

		// Warm-build fast path: look up cached whole-program reachability plan
		// keyed by dependency ActionIDs + entry package's interprocedural ref graph.
		if wantOptReach && !needFieldTrack && len(req.StringOverrides) == 0 && facts.ModeKeySuffix == "" && cache != nil {
			if entryR, ok := ensureHIR(entryPath); ok {
				reachCacheKey = computeReachCacheKey(targetFP, uint8(req.Opts.OptLevel), facts.SharedStd, pkgs, actionIDs, entryPath, entryR, asmRefs)
				raw, hit := req.Session.LookupReach(reachCacheKey)
				if !hit {
					raw, hit = cache.LookupReach(reachCacheKey)
					if hit {
						req.Session.StoreReach(reachCacheKey, raw)
					}
				}
				if hit {
					if plan, decOK := decodeReachPlan(raw); decOK && len(plan.pkgs) == len(pkgs) {
						allNonEntryCached := true
						planCB := preCgoHasCCallback || plan.hasCCallback
						planMS := ""
						if !isFreestandingTarget {
							planMS = plan.maySuspendFP
						}
						for _, pf := range pkgs {
							if pf.ImportPath == entryPath {
								continue
							}
							m, has := plan.pkgs[pf.ImportPath]
							if !has {
								allNonEntryCached = false
								break
							}
							if !m.reachable {
								continue
							}
							okKey := facts.packageObjKey(actionIDs[pf.ImportPath]+m.objKeySuffix, false, planMS, nil, planCB)
							if _, ohit := cache.LookupObjs(okKey); !ohit {
								allNonEntryCached = false
								break
							}
						}
						if allNonEntryCached {
							facts.CachedPlan = plan
							facts.PruneReflect = plan.pruneReflect
						}
					}
				}
			}
		}

		if facts.CachedPlan == nil {
			ensureAllHIR()
			rep := reach.AnalyzeWithOptions(entryPath, hirReaders, asmRefs, reach.Options{
				KeepAllSafeStd: facts.KeepAllSafeStd(pkgs),
			})
			if wantOptReach {
				facts.Reach = rep
				facts.PruneReflect = !rep.NeedsAllMethodTables()
			}
			if needFieldTrack {
				ftReachRep = rep
			}
		}
	} else {
		ensureAllHIR()
	}

	if !isFreestandingTarget {
		if facts.CachedPlan != nil {
			facts.MaySuspendFP = facts.CachedPlan.maySuspendFP
		} else {
			facts.MaySuspendIdx = coro.BuildMaySuspendIndex(hirReaders, facts.Reach, compilerBinarySalt(), coroDebugWriter("LLGO2_DEBUG_MAYSUSPEND"))
			facts.MaySuspendFP = facts.MaySuspendIdx.Fingerprint
		}
	}
	if req.Opts.OptLevel >= backend.OptO2 && !req.Opts.DebugInfo && facts.CachedPlan == nil && facts.Reach != nil {
		ifaceEscFP := computeExportedIfaceFP(pkgs, hirReaders, facts.Reach, actionIDs)
		if facts.SharedStd && len(ifaceEscFP) > 0 {
			for _, pf := range pkgs {
				if facts.IsSharedStdPkg(pf) {
					delete(ifaceEscFP, pf.ImportPath)
				}
			}
		}
		facts.IfaceEscFP = ifaceEscFP
	}

	// Whole-program devirt (WPD) targets: computed once for either ThinLTO or
	// non-LTO (emitted-only) builds.
	if facts.Reach != nil && !req.Opts.DebugInfo {
		if useLTO {
			facts.WPDTargets = collectWholeProgramDevirtTargets(hirReaders, facts.Reach, false)
		} else if !isFreestandingTarget && req.Opts.OptLevel >= backend.OptO2 && req.Opts.OptLevel <= backend.OptO3 &&
			req.Opts.Sanitizer == "" && !facts.Reach.ReachablePkgs["plugin"] {
			facts.WPDTargets = collectWholeProgramDevirtTargets(hirReaders, facts.Reach, true)
		}
	}

	// Resolve optional -ldflags (-X / -k fieldtrack).
	if len(req.StringOverrides) > 0 || needFieldTrack {
		ensureAllHIR()
		strOverrides := make(map[string]string, len(req.StringOverrides)+1)
		for k, v := range req.StringOverrides {
			strOverrides[k] = v
		}
		if needFieldTrack {
			strOverrides[req.FieldTrackSym] = collectFieldTrack(hirReaders, ftReachRep)
		}
		for impPath, r := range hirReaders {
			if r == nil || r.Pkg == nil {
				continue
			}
			if ovs := resolvePkgStringOverrides(r.Pkg, strOverrides); len(ovs) > 0 {
				facts.PkgStrOverrides[impPath] = ovs
			}
		}
	}

	// Exact whole-program HasCCallback fact (literal 0 C-fence overhead when false).
	if facts.CachedPlan != nil {
		facts.HIRHasCCallback = facts.CachedPlan.hasCCallback
	} else {
		facts.HIRHasCCallback = graphHasHIRCCallback(pkgs, hirReaders, facts.Reach)
	}
	facts.HasCCallback = preCgoHasCCallback || facts.HIRHasCCallback

	// Collect c-archive //export symbols once while HIR readers are already open.
	if req.BuildMode == "c-archive" {
		for _, pf := range pkgs {
			if r, ok := ensureHIR(pf.ImportPath); ok && r != nil && r.Pkg != nil {
				for fi := range r.Pkg.Funcs {
					fs := &r.Pkg.Funcs[fi]
					if (fs.Flags & hir.FlagExport) != 0 {
						facts.CArchiveExports = append(facts.CArchiveExports, r.Pkg.Str(fs.Sym))
					}
				}
			}
		}
	}

	// Reachable package init order in Go 1.21+ lexical ready order.
	if facts.CachedPlan != nil {
		facts.AllInitSyms = facts.CachedPlan.allInitSyms
		facts.RuntimeInitFlags = facts.CachedPlan.runtimeInitFlags
	} else {
		initOrderPkgs := lexicalReadyPackageOrder(pkgs)
		allInitSyms := make([]string, 0, len(initOrderPkgs)+1)
		if hirReaders["internal/cpu"] != nil && (facts.Reach == nil || facts.Reach.ReachablePkgs["internal/cpu"]) {
			allInitSyms = append(allInitSyms, "internal/cpu.__llgo2_init")
		}
		for _, pf := range initOrderPkgs {
			if facts.Reach != nil && !facts.Reach.ReachablePkgs[pf.ImportPath] {
				continue
			}
			r := hirReaders[pf.ImportPath]
			hasOv := len(facts.PkgStrOverrides[pf.ImportPath]) > 0
			if r != nil && r.Pkg != nil && ((r.Pkg.HasInit && (facts.Reach == nil || facts.Reach.ReachableInits[pf.ImportPath])) || hasOv) {
				allInitSyms = append(allInitSyms, r.Pkg.Path+".init")
			}
		}
		facts.AllInitSyms = allInitSyms
		if facts.Reach != nil {
			facts.RuntimeInitFlags = facts.Reach.RuntimeInitFlags()
		}
		if reachCacheKey != "" && facts.Reach != nil && cache != nil {
			plan := buildReachPlanFromReport(pkgs, hirReaders, facts.Reach, facts.PruneReflect, facts.HIRHasCCallback, facts.MaySuspendIdx, facts.IfaceEscFP, facts.AllInitSyms, entryPath)
			enc := encodeReachPlan(plan)
			req.Session.StoreReach(reachCacheKey, enc)
			_ = cache.StoreReach(reachCacheKey, enc)
		}
	}

	ih := sha256.New()
	ih.Write([]byte{facts.RuntimeInitFlags})
	if facts.IsLibraryBuild {
		ih.Write([]byte("lib\x00"))
	}
	for _, sym := range facts.AllInitSyms {
		ih.Write([]byte(sym))
		ih.Write([]byte{0})
	}
	facts.MainInitHash = hex.EncodeToString(ih.Sum(nil)[:6])

	// Precompute deterministic objKeys + fast cache lookup BEFORE building the
	// cross-package inline index, so warm builds with 99% cache hits only scan
	// packages imported by actual cache-miss packages.
	p2 := &phase2Plan{
		facts:      facts,
		objKeys:    make(map[string]string, len(pkgs)),
		cachedObjs: make(map[string][]string, len(pkgs)),
		pruned:     make(map[string]bool, len(pkgs)),
	}
	var missPaths []string
	pkgWeight := make(map[string]int, len(pkgs))
	for _, pf := range pkgs {
		impPath := pf.ImportPath
		var objKey string
		if facts.CachedPlan != nil {
			m := facts.CachedPlan.pkgs[impPath]
			if !m.reachable {
				p2.pruned[impPath] = true
				continue
			}
			objKey = facts.packageObjKey(actionIDs[impPath]+m.objKeySuffix, m.pkgName == "main", facts.MaySuspendFP, nil, facts.HasCCallback)
			pkgWeight[impPath] = m.pkgWeight
		} else {
			if facts.Reach != nil && !facts.Reach.ReachablePkgs[impPath] {
				p2.pruned[impPath] = true
				continue
			}
			base := actionIDs[impPath]
			var keepFuncs map[hir.FuncID]bool
			if facts.Reach != nil {
				keepFuncs = facts.Reach.ReachableFuncs[impPath]
				base += "_f" + hashReachKey(keepFuncs, facts.Reach.ReachableVTables[impPath], facts.Reach.PrunedInitStmts[impPath], facts.PruneReflect)
			} else if facts.PruneReflect {
				base += "_nr"
			}
			if msFP := facts.MaySuspendIdx.PkgFingerprint(impPath); msFP != "" {
				base += "_ms_" + msFP
			}
			if ieFP := facts.IfaceEscFP[impPath]; ieFP != "" {
				base += "_ie_" + ieFP
			}
			r := hirReaders[impPath]
			isMain := r != nil && r.Pkg != nil && r.Pkg.Name == "main"
			objKey = facts.packageObjKey(base, isMain, "", facts.PkgStrOverrides[impPath], facts.HasCCallback)
			if keepFuncs != nil {
				pkgWeight[impPath] = len(keepFuncs)
			} else if r != nil && r.Pkg != nil {
				pkgWeight[impPath] = len(r.Pkg.Funcs)
			}
		}
		p2.objKeys[impPath] = objKey
		if !(req.Opts.EmitIR && !pf.IsStd) {
			if cached, hit := cache.LookupObjs(objKey); hit {
				p2.cachedObjs[impPath] = cached
			} else {
				missPaths = append(missPaths, impPath)
			}
		} else {
			missPaths = append(missPaths, impPath)
		}
		p2.codegenNodes = append(p2.codegenNodes, builddag.Node{ID: impPath})
	}

	// LPT descending schedule: launch heaviest packages on t=0.
	sort.SliceStable(p2.codegenNodes, func(i, j int) bool {
		wi := pkgWeight[p2.codegenNodes[i].ID]
		wj := pkgWeight[p2.codegenNodes[j].ID]
		if wi != wj {
			return wi > wj
		}
		return p2.codegenNodes[i].ID < p2.codegenNodes[j].ID
	})

	if req.Opts.OptLevel >= backend.OptO1 && !req.Opts.DebugInfo && len(missPaths) > 0 {
		var scopePkgs map[string]bool
		if len(missPaths) < len(p2.codegenNodes) {
			scopePkgs = make(map[string]bool, len(missPaths)*4)
			for _, p := range missPaths {
				scopePkgs[p] = true
				if pf := pkgByPath[p]; pf != nil {
					for _, dep := range pf.Imports {
						scopePkgs[dep] = true
					}
				}
				for _, dep := range usedDepsByPath[p] {
					scopePkgs[dep] = true
				}
			}
			if req.Opts.OptLevel >= backend.OptO2 {
				hop1 := make([]string, 0, len(scopePkgs))
				for p := range scopePkgs {
					hop1 = append(hop1, p)
				}
				for _, p := range hop1 {
					if pf := pkgByPath[p]; pf != nil {
						for _, dep := range pf.Imports {
							scopePkgs[dep] = true
						}
					}
				}
			}
			var iwg sync.WaitGroup
			for p := range scopePkgs {
				if pkgByPath[p] == nil {
					continue
				}
				iwg.Add(1)
				go func(sp string) {
					defer iwg.Done()
					ensureHIR(sp)
				}(p)
			}
			iwg.Wait()
		}
		facts.InlineIdx = buildCrossPkgInlineIndex(hirReaders, actionIDs, facts.Reach, scopePkgs, int(req.Opts.OptLevel))
	}

	if !isFreestandingTarget && len(missPaths) > 0 && facts.MaySuspendIdx == nil {
		ensureAllHIR()
		msReach := facts.Reach
		if msReach == nil && facts.CachedPlan != nil {
			msReach = reach.AnalyzeWithOptions(entryPath, hirReaders, asmRefs, reach.Options{
				KeepAllSafeStd: facts.KeepAllSafeStd(pkgs),
			})
		}
		facts.MaySuspendIdx = coro.BuildMaySuspendIndex(hirReaders, msReach, compilerBinarySalt(), coroDebugWriter("LLGO2_DEBUG_MAYSUSPEND"))
	}

	return p2
}

func computeModeKeySuffix(opts backend.Options) string {
	suffix := ""
	if opts.PGOGenDir != "" {
		ph := sha256.Sum256([]byte("gen:" + opts.PGOGenDir))
		suffix = "_pgogen_" + hex.EncodeToString(ph[:4])
	} else if opts.PGOProfile != "" {
		ph := sha256.New()
		ph.Write([]byte("use:" + opts.PGOProfile))
		if data, rerr := os.ReadFile(opts.PGOProfile); rerr == nil {
			ph.Write(data)
		}
		suffix = "_pgouse_" + hex.EncodeToString(ph.Sum(nil)[:6])
	}
	if opts.Sanitizer != "" {
		suffix += "_san_" + opts.Sanitizer
	}
	if opts.ForceLineTables {
		suffix += "_lt1"
	} else if opts.DisableLineTables {
		suffix += "_lt0"
	}
	return suffix
}

func collectAsmRefs(pkgs []*PackageFiles) map[string][]string {
	knownPkgs := make(map[string]bool, len(pkgs))
	for _, pf := range pkgs {
		knownPkgs[pf.ImportPath] = true
	}
	asmRefs := make(map[string][]string)
	for _, pf := range pkgs {
		// reflect's Plan 9 .s files (makeFuncStub/methodValueCall) are skipped
		// by plan9asm_bridge.go and replaced by rt_reflectcall.c; excluding
		// reflect from asmKeepAll lets reachability prune unused StructOf/FuncOf/etc.
		if !pf.HasAsmFiles() || pf.ImportPath == "reflect" {
			continue
		}
		_ = pf.EnsureAsmFiles()
		if len(pf.AsmFiles) == 0 {
			continue
		}
		srcs := make([]string, 0, len(pf.AsmFiles))
		hasRealAsm := false
		for _, af := range pf.AsmFiles {
			srcs = append(srcs, af.Src)
			if !hasRealAsm && asmSrcHasDirectives(af.Src) {
				hasRealAsm = true
			}
		}
		if !hasRealAsm {
			continue
		}
		asmRefs[pf.ImportPath] = reach.ExtractAsmPkgRefs(srcs, knownPkgs)
	}
	return asmRefs
}

func collectWholeProgramDevirtTargets(readers map[string]*hir.Reader, reachRep *reach.Report, emittedOnly bool) map[string][]string {
	if reachRep == nil || len(readers) == 0 {
		return nil
	}
	slotSet := make(map[string]map[string]struct{})
	var emittedSyms map[string]bool
	if emittedOnly {
		emittedSyms = make(map[string]bool, 4096)
	}
	ifaceKeyFor := func(pkg *hir.Package, ifaceTid hir.TypeID) string {
		if pkg == nil || ifaceTid == 0 || int(ifaceTid) >= len(pkg.Types) {
			return ""
		}
		td := pkg.Types[ifaceTid]
		if td.Kind != hir.TypeInterface || len(td.Fields) == 0 {
			return ""
		}
		var b strings.Builder
		for mi, f := range td.Fields {
			if mi > 0 {
				b.WriteByte(';')
			}
			b.WriteString(pkg.Str(f.Name))
			b.WriteByte('(')
			if f.Type > 0 && int(f.Type) < len(pkg.Types) {
				firstOut := true
				for _, pfd := range pkg.Types[f.Type].Fields {
					var pk uint8
					if pfd.Type > 0 && int(pfd.Type) < len(pkg.Types) {
						pk = uint8(pkg.Types[pfd.Type].Kind)
					}
					if pfd.Offset == 0 {
						fmt.Fprintf(&b, "%d,", pk)
					} else {
						if firstOut {
							b.WriteString("->")
							firstOut = false
						}
						fmt.Fprintf(&b, "%d,", pk)
					}
				}
			}
			b.WriteByte(')')
		}
		return b.String()
	}
	for impPath, r := range readers {
		if r == nil || r.Pkg == nil || !reachRep.ReachablePkgs[impPath] {
			continue
		}
		pkg := r.Pkg
		if emittedOnly {
			kf := reachRep.ReachableFuncs[impPath]
			for i := range pkg.Funcs {
				fs := &pkg.Funcs[i]
				if (fs.Flags&hir.FlagHasBody) == 0 || (kf != nil && !kf[fs.ID]) {
					continue
				}
				if sym := pkg.Str(fs.Sym); sym != "" {
					emittedSyms[sym] = true
				}
			}
		}
		keepVTs := reachRep.ReachableVTables[impPath]
		for vi := range pkg.VTables {
			if keepVTs != nil && !keepVTs[vi] {
				continue
			}
			vt := &pkg.VTables[vi]
			if len(vt.Methods) == 0 || vt.IfaceType == 0 {
				continue
			}
			ikey := ifaceKeyFor(pkg, vt.IfaceType)
			if ikey == "" {
				continue
			}
			for si, msymID := range vt.Methods {
				msym := pkg.Str(msymID)
				if msym == "" {
					continue
				}
				k := fmt.Sprintf("%s#%d", ikey, si)
				s := slotSet[k]
				if s == nil {
					s = make(map[string]struct{}, 2)
					slotSet[k] = s
				}
				s[msym] = struct{}{}
			}
		}
	}
	if len(slotSet) == 0 {
		return nil
	}
	out := make(map[string][]string, len(slotSet))
	for k, s := range slotSet {
		if len(s) == 0 || len(s) > 2 {
			continue
		}
		tgts := make([]string, 0, len(s))
		allOK := true
		for sym := range s {
			if emittedOnly && !emittedSyms[sym] {
				allOK = false
				break
			}
			tgts = append(tgts, sym)
		}
		if !allOK {
			continue
		}
		sort.Strings(tgts)
		out[k] = tgts
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func hashReachKey(keepFuncs map[hir.FuncID]bool, keepVTs map[int]bool, prunedInitStmts map[int]bool, pruneReflect bool) string {
	ids := make([]int, 0, len(keepFuncs))
	for fid := range keepFuncs {
		ids = append(ids, int(fid))
	}
	sort.Ints(ids)
	h := sha256.New()
	if pruneReflect {
		h.Write([]byte("nr:"))
	} else {
		h.Write([]byte("rf:"))
	}
	for _, id := range ids {
		fmt.Fprintf(h, "%d,", id)
	}
	if len(keepVTs) > 0 {
		vids := make([]int, 0, len(keepVTs))
		for vi := range keepVTs {
			vids = append(vids, vi)
		}
		sort.Ints(vids)
		h.Write([]byte(";vt:"))
		for _, vi := range vids {
			fmt.Fprintf(h, "%d,", vi)
		}
	}
	if len(prunedInitStmts) > 0 {
		pids := make([]int, 0, len(prunedInitStmts))
		for si := range prunedInitStmts {
			pids = append(pids, si)
		}
		sort.Ints(pids)
		h.Write([]byte(";pi:"))
		for _, si := range pids {
			fmt.Fprintf(h, "%d,", si)
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}
