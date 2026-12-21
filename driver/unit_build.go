package driver

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/coro"
	"github.com/xgo-dev/llgo2/mir/gcpass"
	"github.com/xgo-dev/llgo2/mir/pass"
	"github.com/xgo-dev/llgo2/target"
)

func coroDebugWriter(envKey string) io.Writer {
	if os.Getenv(envKey) == "1" {
		return os.Stderr
	}
	return nil
}

// unitBuildConfig carries per-package build inputs plus the read-only
// whole-program ProgramFacts snapshot into buildBackendUnit.
type unitBuildConfig struct {
	synthMain                  bool
	optLevel                   int
	debugInfo                  bool
	pruneReflect               bool
	keepFuncs                  map[hir.FuncID]bool
	keepVTs                    map[int]bool
	prunedInitStmts            map[int]bool
	stringOverrides            []pkgStringOverride
	maySuspendExt              *coro.ExternalMaySuspend // overrides facts.MaySuspendExt() when non-nil
	disableExportedIfaceEscape bool
	facts                      *ProgramFacts
}

func buildBackendUnit(reader *hir.Reader, spec *target.Spec, cfg unitBuildConfig) (*backend.Unit, error) {
	synthMain := cfg.synthMain
	optLevel := cfg.optLevel
	pruneReflect := cfg.pruneReflect
	keepFuncs := cfg.keepFuncs
	keepVTs := cfg.keepVTs
	prunedInitStmts := cfg.prunedInitStmts
	inlineIdx := cfg.facts.inlineIdx()
	if reader != nil && reader.Pkg != nil {
		localReader := *reader
		localReader.Pkg = reader.Pkg.CloneForBuild()
		reader = &localReader
	}
	unit := &backend.Unit{
		PkgPath:      reader.Pkg.Path,
		Target:       spec,
		Types:        reader.Pkg.Types,
		Strings:      reader.Pkg.Strings,
		HasCCallback: cfg.facts != nil && cfg.facts.HasCCallback,
	}
	if len(reader.Pkg.Files) > 0 {
		unit.Files = make([]string, len(reader.Pkg.Files))
		for i, fsid := range reader.Pkg.Files {
			unit.Files[i] = reader.Pkg.Str(fsid)
		}
	}

	for vi, vt := range reader.Pkg.VTables {
		if keepVTs != nil && !keepVTs[vi] {
			// Pruned vtable: keep index placeholder only (ConcreteType=0) so
			// cshim_rtti.cpp emits ZERO RTTI/ctor entries for dead types.
			unit.VTables = append(unit.VTables, backend.VTableDecl{})
			continue
		}
		ms := make([]string, len(vt.Methods))
		for i, m := range vt.Methods {
			ms[i] = reader.Pkg.Str(m)
		}
		var amNames, amSyms, amDirectSyms []string
		if !pruneReflect {
			amNames = make([]string, len(vt.AllMethodNames))
			amSyms = make([]string, len(vt.AllMethodSyms))
			amDirectSyms = make([]string, len(vt.AllMethodNames))
			for i := range vt.AllMethodNames {
				amNames[i] = reader.Pkg.Str(vt.AllMethodNames[i])
				amSyms[i] = reader.Pkg.Str(vt.AllMethodSyms[i])
				if i < len(vt.AllMethodDirectSyms) && vt.AllMethodDirectSyms[i] != 0 {
					amDirectSyms[i] = reader.Pkg.Str(vt.AllMethodDirectSyms[i])
				}
			}
		}
		unit.VTables = append(unit.VTables, backend.VTableDecl{
			Sym:                 reader.Pkg.Str(vt.Sym),
			ConcreteSym:         reader.Pkg.Str(vt.ConcreteSym),
			ConcreteType:        vt.ConcreteType,
			TypeHash:            vt.TypeHash,
			Methods:             ms,
			AllMethodNames:      amNames,
			AllMethodSyms:       amSyms,
			AllMethodDirectSyms: amDirectSyms,
		})
	}

	for _, g := range reader.Pkg.Globals {
		var relocs []backend.GlobalReloc
		if len(g.InitRelocs) > 0 {
			relocs = make([]backend.GlobalReloc, len(g.InitRelocs))
			for i, r := range g.InitRelocs {
				var targetSym, targetStr string
				if r.TargetSym != 0 {
					targetSym = reader.Pkg.Str(r.TargetSym)
				}
				if r.TargetStr != 0 {
					targetStr = reader.Pkg.Str(r.TargetStr)
				}
				relocs[i] = backend.GlobalReloc{
					Offset:    r.Offset,
					TargetSym: targetSym,
					TargetStr: targetStr,
				}
			}
		}
		unit.Globals = append(unit.Globals, backend.GlobalDecl{
			Sym:          reader.Pkg.Str(g.Sym),
			Type:         g.Type,
			IsExternal:   g.Extern,
			CoalesceLink: g.CoalesceLink,
			InitBytes:    g.InitBytes,
			InitRelocs:   relocs,
		})
	}
	for _, ex := range reader.Pkg.Externals {
		if ex.IsGlobal {
			unit.Globals = append(unit.Globals, backend.GlobalDecl{
				Sym:        reader.Pkg.Str(ex.Sym),
				Type:       ex.GlobalType,
				IsExternal: true,
			})
		} else if ex.BuiltinOp == directive.BuiltinNone {
			sym := reader.Pkg.Str(ex.Sym)
			fd := backend.FuncDecl{
				Sym:                 sym,
				ParamTypes:          ex.ParamTypes,
				ResultTypes:         ex.ResultTypes,
				LinkNamespace:       ex.LinkNamespace,
				VariadicC:           (ex.Flags & hir.FlagVariadicC) != 0,
				IsExternal:          true,
				HasCallerIntrospect: cfg.facts.IsCallerSensitive(sym),
			}
			if fd.VariadicC && len(fd.ParamTypes) > 0 {
				fd.ParamTypes = fd.ParamTypes[:len(fd.ParamTypes)-1]
			}
			backend.ClassifyFuncDecl(spec, unit.Types, &fd)
			unit.Decls = append(unit.Decls, fd)
		}
	}

	paramTypesBySym := make(map[string][]hir.TypeID)
	resultTypeBySym := make(map[string]hir.TypeID)
	hasClosureEnvBySym := make(map[string]bool)

	var ovStmts []hir.Stmt
	var ovBySymID map[hir.StrID]bool
	if len(cfg.stringOverrides) > 0 {
		ovBySymID = make(map[hir.StrID]bool, len(cfg.stringOverrides))
		ovStmts = make([]hir.Stmt, 0, len(cfg.stringOverrides))
		for _, ov := range cfg.stringOverrides {
			ovBySymID[ov.SymID] = true
			ovStmts = append(ovStmts, hir.Stmt{
				Kind:   hir.StmtAssignAddr,
				Target: hir.Expr{Kind: hir.ExprGlobal, Type: ov.Type, ExtSym: ov.SymID},
				Expr:   hir.Expr{Kind: hir.ExprConstString, Type: ov.Type, StrVal: reader.Pkg.Intern(ov.Value)},
			})
		}
	}
	appliedOverrides := false

	var localNoEscape map[string]uint64
	var localRetAlias map[string]uint64
	var localEnvNoEscape map[string]uint64
	var localSummaries map[string]pass.FuncEscapeSummary
	var localNoNormalSafepoint map[string]bool
	if inlineIdx == nil {
		localNoEscape, localRetAlias, localEnvNoEscape, localSummaries = computePackageNoEscapeMasks(reader, keepFuncs)
		localNoNormalSafepoint = computePackageNoNormalSafepoint(reader, keepFuncs)
	}
	for i := range reader.Pkg.Funcs {
		fs := &reader.Pkg.Funcs[i]
		goName := reader.Pkg.Str(fs.Name)
		if fs.BuiltinOp != directive.BuiltinNone || fs.LinkNamespace == directive.LinkLLVM {
			continue
		}
		isExternal := (fs.Flags & hir.FlagHasBody) == 0
		synthSIMDIntrinsic := false
		if isExternal && reader.Pkg.Path == "simd/archsimd" && fs.LinkSymbol == 0 &&
			(keepFuncs == nil || keepFuncs[fs.ID]) {
			isExternal = false
			synthSIMDIntrinsic = true
		}
		if !isExternal && !synthSIMDIntrinsic && keepFuncs != nil && !keepFuncs[fs.ID] {
			isExternal = true
		}
		sym := reader.Pkg.Str(fs.Sym)
		if sym == "" {
			sym = goName
		}

		paramTypesBySym[sym] = fs.ParamTypes
		if len(fs.ResultTypes) == 1 {
			resultTypeBySym[sym] = fs.ResultTypes[0]
		} else if len(fs.ResultTypes) > 1 {
			// Register tuple result type if needed for async multi-return.
			fields := make([]hir.FieldDesc, len(fs.ResultTypes))
			var off int64
			var maxAlign int64 = 1
			var ptrEnd int64
			hasPtr := false
			for ri, rt := range fs.ResultTypes {
				var fsz, fal int64 = 0, 1
				var fptr bool
				var fptrBytes int64
				if int(rt) < len(reader.Pkg.Types) {
					ftd := reader.Pkg.Types[rt]
					fsz = ftd.Size
					fal = ftd.Align
					fptr = ftd.HasPointers
					fptrBytes = ftd.PtrBytes
				}
				if fal <= 0 {
					fal = 1
				}
				if fal > maxAlign {
					maxAlign = fal
				}
				off = (off + fal - 1) &^ (fal - 1)
				fields[ri] = hir.FieldDesc{Type: rt, Offset: off}
				if fptr {
					hasPtr = true
					end := off + fptrBytes
					if fptrBytes <= 0 {
						end = off + fsz
					}
					if end > ptrEnd {
						ptrEnd = end
					}
				}
				off += fsz
			}
			tupID := hir.TypeID(len(reader.Pkg.Types))
			reader.Pkg.Types = append(reader.Pkg.Types, hir.TypeDesc{
				Kind:        hir.TypeTuple,
				Size:        (off + maxAlign - 1) &^ (maxAlign - 1),
				Align:       maxAlign,
				PtrBytes:    ptrEnd,
				HasPointers: hasPtr,
				Fields:      fields,
			})
			resultTypeBySym[sym] = tupID
		}

		hasEnv := len(fs.ParamNames) > 0 && reader.Pkg.Str(fs.ParamNames[0]) == ".env"
		if hasEnv {
			hasClosureEnvBySym[sym] = true
		}
		fd := backend.FuncDecl{
			Sym:                 sym,
			GoName:              goName,
			ParamTypes:          fs.ParamTypes,
			ResultTypes:         fs.ResultTypes,
			LinkNamespace:       fs.LinkNamespace,
			VariadicC:           (fs.Flags & hir.FlagVariadicC) != 0,
			IsExternal:          isExternal,
			HasClosureEnv:       hasEnv,
			NoInline:            (fs.Flags & hir.FlagNoInline) != 0,
			HasCallerIntrospect: cfg.facts.IsCallerSensitive(sym),
		}
		if fd.VariadicC && len(fd.ParamTypes) > 0 {
			fd.ParamTypes = fd.ParamTypes[:len(fd.ParamTypes)-1]
		}
		if fs.SigType > 0 && int(fs.SigType) < len(unit.Types) && unit.Types[fs.SigType].CallConv == directive.CallConvStdcall {
			fd.CallConv = cabi.CallConvStdcall
		}
		if fs.LinkNamespace == directive.LinkWasmImport && fs.LinkSymbol != 0 {
			if modName, impName, ok := strings.Cut(reader.Pkg.Str(fs.LinkSymbol), "\x1f"); ok {
				fd.WasmImportModule = modName
				fd.WasmImportName = impName
			}
		}
		if (fs.Flags & hir.FlagWasmExport) != 0 {
			fd.WasmExportName = sym
		}
		backend.ClassifyFuncDecl(spec, unit.Types, &fd)
		unit.Decls = append(unit.Decls, fd)

		if synthSIMDIntrinsic {
			mfn := mir.NewFunc(sym, spec)
			mfn.Line = fs.Line
			retTid := resultTypeBySym[sym]
			if sop, imm, ok := mir.MatchSIMDCall(sym, reader.Pkg, retTid); ok {
				args := make([]mir.ValueID, 0, len(fs.ParamTypes)+1)
				for pi, pt := range fs.ParamTypes {
					args = append(args, mfn.Emit(0, mir.OpParam, pt, int64(pi), "", 0, 0))
				}
				args = append(args, 0) // v0 = OpInitMem
				res := mfn.Emit(0, mir.OpSIMD, retTid, int64(sop)|(imm<<16), sym, 0, fs.Line, args...)
				if len(fs.ResultTypes) > 0 {
					mfn.SetReturn(0, res, res)
				} else {
					mfn.SetReturn(0, mir.NoValue, res)
				}
			} else {
				mfn.Blocks[0].Term = mir.TermUnreachable
			}
			unit.Funcs = append(unit.Funcs, mfn)
		} else if !isExternal {
			body, err := reader.DecodeBodyTransient(fs.ID)
			if err != nil {
				return nil, err
			}
			if (fs.Flags&hir.FlagIsInit) != 0 && len(prunedInitStmts) > 0 {
				filtered := make([]hir.Stmt, 0, len(body.Stmts)-len(prunedInitStmts))
				for si := range body.Stmts {
					if !prunedInitStmts[si] {
						filtered = append(filtered, body.Stmts[si])
					}
				}
				bodyCopy := *body
				bodyCopy.Stmts = filtered
				body = &bodyCopy
			}
			if (fs.Flags&hir.FlagIsInit) != 0 && len(ovStmts) > 0 {
				merged := make([]hir.Stmt, 0, len(ovStmts)+len(body.Stmts))
				merged = append(merged, ovStmts...)
				for si := range body.Stmts {
					st := &body.Stmts[si]
					if st.Kind == hir.StmtAssignAddr && st.Target.Kind == hir.ExprGlobal && ovBySymID[st.Target.ExtSym] && st.Expr.Kind == hir.ExprConstString {
						continue
					}
					merged = append(merged, *st)
				}
				bodyCopy := *body
				bodyCopy.Stmts = merged
				body = &bodyCopy
				appliedOverrides = true
			}
			mfn, err := mir.BuildFuncWithResolver(reader.Pkg, fs, body, spec, reader.DecodeBodyTransient)
			if err != nil {
				return nil, err
			}
			// LLGo2 compiles Go 1.27 Midway portable `simd.*s` types at the 128-bit
			// baseline (layout.SIMDVectorSpec). Clamp amd64 archMaxVectorSize's
			// reported hardware width to 128 so simd.VectorBitSize() agrees with
			// (simd.*s{}).Len() and ToArch() while still honoring AVX/GODEBUG checks.
			if sym == "simd.archMaxVectorSize" && spec != nil && spec.GOARCH == "amd64" {
				for vi := range mfn.Values {
					if mfn.Values[vi].Op == mir.OpConstInt && (mfn.Values[vi].AuxInt == 256 || mfn.Values[vi].AuxInt == 512) {
						mfn.Values[vi].AuxInt = 128
					}
				}
			}
			mfn.Name = sym
			mfn.NoInline = (fs.Flags&hir.FlagNoInline) != 0 || cfg.facts.IsCallerSensitive(sym)
			if mir.VerifyEnabled() {
				if err := mir.Verify(mfn); err != nil {
					return nil, fmt.Errorf("MIR verification failed for %s: %w", sym, err)
				}
			}
			pOpts := pass.DefaultOptions(optLevel)
			pOpts.Pkg = reader.Pkg
			if inlineIdx != nil {
				pOpts.NoEscapeParamMask = inlineIdx.NoEscapeMask
				pOpts.RetAliasParamMask = inlineIdx.RetAliasMask
				pOpts.EnvFieldNoEscapeMask = inlineIdx.EnvFieldNoEscapeMask
				pOpts.EscapeSummary = inlineIdx.EscapeSummary
				pOpts.NoNormalSafepoint = inlineIdx.IsNoNormalSafepoint
				if optLevel >= 2 {
					pOpts.FactoryIfaceMethod = inlineIdx.FactoryIfaceMethod
				}
				if cfg.disableExportedIfaceEscape {
					pOpts.IfaceEscapeSummary = inlineIdx.IfaceEscapeSummaryUnexportedOnly
					if optLevel >= 2 {
						pOpts.UniqueIfaceImpl = inlineIdx.UniqueIfaceImplSamePkgUnexported(reader.Pkg.Path)
					}
				} else {
					pOpts.IfaceEscapeSummary = inlineIdx.IfaceEscapeSummary
					if optLevel >= 2 {
						pOpts.UniqueIfaceImpl = inlineIdx.UniqueIfaceImpl
					}
				}
			} else if len(localNoEscape) > 0 || len(localRetAlias) > 0 || len(localSummaries) > 0 || len(localNoNormalSafepoint) > 0 {
				if len(localNoEscape) > 0 {
					pOpts.NoEscapeParamMask = func(sym string) uint64 { return localNoEscape[sym] }
				}
				if len(localRetAlias) > 0 {
					pOpts.RetAliasParamMask = func(sym string) uint64 { return localRetAlias[sym] }
				}
				if len(localEnvNoEscape) > 0 {
					pOpts.EnvFieldNoEscapeMask = func(sym string) uint64 { return localEnvNoEscape[sym] }
				}
				if len(localSummaries) > 0 {
					pOpts.EscapeSummary = func(sym string) pass.FuncEscapeSummary { return localSummaries[sym] }
				}
				if len(localNoNormalSafepoint) > 0 {
					pOpts.NoNormalSafepoint = func(sym string) bool { return localNoNormalSafepoint[sym] }
				}
			}
			if err := pass.RunFunc(mfn, reader.Pkg.Types, pOpts, nil); err != nil {
				return nil, fmt.Errorf("MIR pass failed for %s: %w", sym, err)
			}
			unit.Funcs = append(unit.Funcs, mfn)
			if synthMain && reader.Pkg.Name == "main" && goName == "main" {
				unit.EntryMain = sym
			}
			if synthMain && (fs.Flags&hir.FlagIsInit) != 0 {
				unit.InitSyms = append(unit.InitSyms, sym)
			}
		}
	}

	if len(ovStmts) > 0 && !appliedOverrides {
		initSym := reader.Pkg.Path + ".init"
		initSig := &hir.FuncSummary{
			Name:  reader.Pkg.Intern("init"),
			Sym:   reader.Pkg.Intern(initSym),
			Flags: hir.FlagHasBody | hir.FlagIsInit,
		}
		initBody := &hir.FuncBody{Stmts: ovStmts}
		mfn, err := mir.BuildFunc(reader.Pkg, initSig, initBody, spec)
		if err != nil {
			return nil, err
		}
		mfn.Name = initSym
		if mir.VerifyEnabled() {
			if err := mir.Verify(mfn); err != nil {
				return nil, fmt.Errorf("MIR verification failed for %s: %w", initSym, err)
			}
		}
		pOpts := pass.DefaultOptions(optLevel)
		pOpts.Pkg = reader.Pkg
		if err := pass.RunFunc(mfn, reader.Pkg.Types, pOpts, nil); err != nil {
			return nil, fmt.Errorf("MIR pass failed for %s: %w", initSym, err)
		}
		fd := backend.FuncDecl{
			Sym:    initSym,
			GoName: "init",
		}
		backend.ClassifyFuncDecl(spec, unit.Types, &fd)
		unit.Decls = append(unit.Decls, fd)
		unit.Funcs = append(unit.Funcs, mfn)
		if synthMain {
			unit.InitSyms = append(unit.InitSyms, initSym)
		}
	}

	if optLevel >= 2 {
		pass.DevirtCapturedClosures(unit.Funcs, nil)
	}
	unit.Strings = reader.Pkg.Strings

	// Stage M22 (ADR-07): MIR-level Function Multi-Versioning (FMV).
	// Outlines CPU-feature-guarded SIMD subgraphs into sibling functions with explicit
	// LLVM "target-features" attributes + NoInline (zero LLVM IR reverse-engineering).
	if fmvClones := pass.RunUnitFMV(unit.Funcs, reader.Pkg, spec, nil); len(fmvClones) > 0 {
		for _, cf := range fmvClones {
			unit.Funcs = append(unit.Funcs, cf)
			fd := backend.FuncDecl{
				Sym:            cf.Name,
				GoName:         cf.Name,
				ParamTypes:     cf.ParamTypes,
				ResultTypes:    cf.ResultTypes,
				NoInline:       cf.NoInline,
				TargetFeatures: cf.TargetFeatures,
			}
			backend.ClassifyFuncDecl(spec, reader.Pkg.Types, &fd)
			unit.Decls = append(unit.Decls, fd)
		}
	}

	// Preserve Go call frames for intra-package callers of runtime.Caller/Callers/Stack
	// (up to 2 hops, e.g. callerOuter -> callerMiddle -> callerInner -> runtime.Caller,
	// or log.Printf -> log.Output -> runtime.Caller) so LLVM inlining does not erase frames.
	if len(unit.Funcs) > 0 {
		callerNoInline := make(map[string]bool)
		for _, fn := range unit.Funcs {
			for i := range fn.Values {
				v := &fn.Values[i]
				if v.Op == mir.OpCall && (v.AuxSym == "runtime.Caller" || v.AuxSym == "runtime.Callers" ||
					v.AuxSym == "runtime.Stack" || v.AuxSym == "runtime/debug.Stack") {
					callerNoInline[fn.Name] = true
					break
				}
			}
		}
		for hop := 0; hop < 2 && len(callerNoInline) > 0; hop++ {
			var next []string
			for _, fn := range unit.Funcs {
				if callerNoInline[fn.Name] {
					continue
				}
				for i := range fn.Values {
					v := &fn.Values[i]
					if v.Op == mir.OpCall && callerNoInline[v.AuxSym] {
						next = append(next, fn.Name)
						break
					}
				}
			}
			if len(next) == 0 {
				break
			}
			for _, sym := range next {
				callerNoInline[sym] = true
			}
		}
		if len(callerNoInline) > 0 {
			for _, fn := range unit.Funcs {
				if callerNoInline[fn.Name] {
					fn.NoInline = true
				}
			}
			for i := range unit.Decls {
				if callerNoInline[unit.Decls[i].Sym] {
					unit.Decls[i].NoInline = true
				}
			}
		}
	}

	// Ensure synthetic MIR-inlined runtime/sync helpers lowered from high-level
	// calls (such as sync.(*Once).doSlow from sync.(*Once).Do) have external
	// declarations before stackless coroutine lowering and backend emission.
	ensureMirInjectedDecls(unit, spec)

	// Stage 3B (1A): Pure M:N Stackless Coroutines on all native targets!
	//   - Native OS targets: Single-Body Lazy-Materialization (`try_sync` + `resume`),
	//     zero mmap goroutine stacks, zero context-switch asm, zero heap alloc on
	//     non-blocking calls.
	//   - Wasm32 & Embedded MCU: legacy compact stackless Go-MIR state machines.
	useNativeStackless := spec != nil && !spec.IsWasm() && !spec.Embedded

	int32Tid := findOrAddInt32(reader.Pkg)
	rawPtrTid := findOrAddUnsafePtr(reader.Pkg, int64(spec.PointerSize))
	var loweredMap map[string]*coro.LoweredFunc
	var nativeCoros []*coro.NativeCoroFunc
	var stackfulTramps []*coro.StackfulTrampoline
	var fti *foreignTypeImporter
	if useNativeStackless {
		mainSym := ""
		if reader.Pkg.Name == "main" {
			mainSym = reader.Pkg.Path + ".main"
		}
		msExt := cfg.maySuspendExt
		if msExt == nil {
			msExt = cfg.facts.MaySuspendExt()
		}
		if msExt == nil && synthMain {
			msIdx := coro.BuildMaySuspendIndex(map[string]*hir.Reader{reader.Pkg.Path: reader}, nil, compilerBinarySalt(), coroDebugWriter("LLGO2_DEBUG_MAYSUSPEND"))
			msExt = msIdx.Ext
		}
		dbgPromote := coroDebugWriter("LLGO2_DEBUG_PROMOTE")
		var noSelfPtrFn func(string) uint64
		var ifaceNoSelfPtrFn func(string, int) uint64
		if inlineIdx != nil {
			noSelfPtrFn = func(sym string) uint64 {
				if sym == "internal/abi.NoEscape" || sym == "runtime.noescape" {
					return 0
				}
				return inlineIdx.EscapeSummary(sym).NoSelfPtrMask | pass.BuiltinNoEscapeParamMask(sym)
			}
			ifaceNoSelfPtrFn = func(methodName string, numParams int) uint64 {
				if cfg.disableExportedIfaceEscape {
					return inlineIdx.IfaceEscapeSummaryUnexportedOnly(methodName, numParams).NoSelfPtrMask
				}
				return inlineIdx.IfaceEscapeSummary(methodName, numParams).NoSelfPtrMask
			}
		} else if len(localSummaries) > 0 {
			noSelfPtrFn = func(sym string) uint64 {
				if sym == "internal/abi.NoEscape" || sym == "runtime.noescape" {
					return 0
				}
				return localSummaries[sym].NoSelfPtrMask | pass.BuiltinNoEscapeParamMask(sym)
			}
		}
		if optLevel == 4 || optLevel == 5 || cfg.debugInfo || dbgPromote != nil || noSelfPtrFn != nil {
			if msExt != nil {
				extCopy := *msExt
				if optLevel == 4 || optLevel == 5 {
					extCopy.OptSize = true
				}
				if cfg.debugInfo {
					extCopy.DebugInfo = true
				}
				if dbgPromote != nil {
					extCopy.DebugPromote = dbgPromote
				}
				extCopy.NoSelfPtrMask = noSelfPtrFn
				extCopy.IfaceNoSelfPtrMask = ifaceNoSelfPtrFn
				msExt = &extCopy
			} else {
				msExt = &coro.ExternalMaySuspend{
					OptSize:            optLevel == 4 || optLevel == 5,
					DebugInfo:          cfg.debugInfo,
					DebugPromote:       dbgPromote,
					NoSelfPtrMask:      noSelfPtrFn,
					IfaceNoSelfPtrMask: ifaceNoSelfPtrFn,
				}
			}
		}
		nres, err := coro.LowerNativeStacklessUnit(
			unit.Funcs, reader.Pkg, paramTypesBySym, resultTypeBySym,
			hasClosureEnvBySym, msExt, int64(spec.PointerSize), mainSym,
		)
		if err != nil {
			return nil, err
		}
		nativeCoros = nres.Coros
		stackfulTramps = nres.Spawns
		unit.Funcs = nres.Funcs
		unit.Types = reader.Pkg.Types
		unit.Strings = reader.Pkg.Strings
		if optLevel >= 2 && inlineIdx != nil {
			if fti == nil {
				fti = newForeignTypeImporter(unit, reader.Pkg.Path)
			}
			ensureDevirtExternalDecls(unit, reader.Pkg.Path, inlineIdx, spec, fti)
		}
		localCoroDefs := make(map[string]bool, len(nres.Coros))
		flattenResultTypes := func(rtid hir.TypeID) []hir.TypeID {
			if rtid == 0 || int(rtid) >= len(unit.Types) {
				return nil
			}
			td := &unit.Types[rtid]
			switch td.Kind {
			case hir.TypeInvalid, hir.TypeVoid:
				return nil
			case hir.TypeTuple:
				out := make([]hir.TypeID, len(td.Fields))
				for i, f := range td.Fields {
					out[i] = f.Type
				}
				return out
			default:
				return []hir.TypeID{rtid}
			}
		}
		for _, nc := range nres.Coros {
			localCoroDefs[nc.BodyName] = true
			bodyParams := make([]hir.TypeID, 0, 2+len(nc.ParamTypes))
			bodyParams = append(bodyParams, rawPtrTid, nc.FramePtrTid)
			bodyParams = append(bodyParams, nc.ParamTypes...)
			bodyDecl := backend.FuncDecl{
				Sym:         nc.BodyName,
				ParamTypes:  bodyParams,
				ResultTypes: flattenResultTypes(nc.ResultType),
				IsCoro:      true,
			}
			if nc.BodyFunc != nil {
				bodyDecl.NoInline = nc.BodyFunc.NoInline
				bodyDecl.TargetFeatures = nc.BodyFunc.TargetFeatures
			}
			backend.ClassifyFuncDecl(spec, unit.Types, &bodyDecl)
			unit.Decls = append(unit.Decls, bodyDecl)
			if nc.ResumeBodyFunc != nil {
				localCoroDefs[nc.ResumeBodyName] = true
				resBodyDecl := backend.FuncDecl{
					Sym:            nc.ResumeBodyName,
					ParamTypes:     bodyParams,
					ResultTypes:    flattenResultTypes(nc.ResultType),
					NoInline:       nc.ResumeBodyFunc.NoInline,
					TargetFeatures: nc.ResumeBodyFunc.TargetFeatures,
					IsCoro:         true,
					IsCoroCold:     true,
				}
				backend.ClassifyFuncDecl(spec, unit.Types, &resBodyDecl)
				unit.Decls = append(unit.Decls, resBodyDecl)
			}
			if nc.ResumeFunc != nil {
				resumeDecl := backend.FuncDecl{
					Sym:          nc.ResumeName,
					ParamTypes:   []hir.TypeID{nc.FramePtrTid, rawPtrTid},
					ResultTypes:  []hir.TypeID{int32Tid},
					IsCoroResume: true,
				}
				backend.ClassifyFuncDecl(spec, unit.Types, &resumeDecl)
				unit.Decls = append(unit.Decls, resumeDecl)
			}
		}
		if len(nres.CalledExtCoros) > 0 {
			declBySym := make(map[string]backend.FuncDecl, len(unit.Decls))
			for _, d := range unit.Decls {
				declBySym[d.Sym] = d
			}
			extSyms := make([]string, 0, len(nres.CalledExtCoros))
			for sym := range nres.CalledExtCoros {
				extSyms = append(extSyms, sym)
			}
			sort.Strings(extSyms)
			for _, sym := range extSyms {
				coroSym := sym + "$coro"
				if localCoroDefs[coroSym] {
					continue
				}
				if origDecl, ok := declBySym[sym]; ok {
					bodyParams := make([]hir.TypeID, 0, 2+len(origDecl.ParamTypes))
					bodyParams = append(bodyParams, rawPtrTid, rawPtrTid)
					bodyParams = append(bodyParams, origDecl.ParamTypes...)
					extDecl := backend.FuncDecl{
						Sym:         coroSym,
						ParamTypes:  bodyParams,
						ResultTypes: origDecl.ResultTypes,
						NoInline:    origDecl.NoInline,
						IsExternal:  true,
						IsCoro:      true,
					}
					backend.ClassifyFuncDecl(spec, unit.Types, &extDecl)
					unit.Decls = append(unit.Decls, extDecl)
				}
			}
		}
		for _, tr := range nres.Spawns {
			spawnDecl := backend.FuncDecl{
				Sym:        tr.SpawnName,
				ParamTypes: tr.ParamTypes,
			}
			backend.ClassifyFuncDecl(spec, unit.Types, &spawnDecl)
			entryDecl := backend.FuncDecl{
				Sym:         tr.EntryName,
				ParamTypes:  []hir.TypeID{tr.ArgPtrType},
				ResultTypes: []hir.TypeID{int32Tid},
			}
			backend.ClassifyFuncDecl(spec, unit.Types, &entryDecl)
			unit.Decls = append(unit.Decls, spawnDecl, entryDecl)
		}
		if nres.MainEntryFn != "" && mainSym != "" {
			unit.EntryMain = mainSym + "$gspawn"
			unit.EntryMainIsCoro = true
		}
	} else {
		var coroAnalysis *coro.Analysis
		var loweredFuncs []*mir.Func
		var err error
		loweredFuncs, loweredMap, coroAnalysis, err = coro.LowerUnit(unit.Funcs, reader.Pkg, paramTypesBySym, resultTypeBySym, int64(spec.PointerSize))
		if err != nil {
			return nil, err
		}
		unit.Funcs = loweredFuncs
		unit.Types = reader.Pkg.Types
		unit.Strings = reader.Pkg.Strings

		// Register prototypes for synthesized $alloc / $resume / $spawn functions.
		for _, lf := range loweredMap {
			unit.Decls = append(unit.Decls,
				backend.FuncDecl{
					Sym:         lf.AllocName,
					ParamTypes:  lf.ParamTypes,
					ResultTypes: []hir.TypeID{lf.Layout.PtrTypeID},
				},
				backend.FuncDecl{
					Sym:          lf.ResumeName,
					ParamTypes:   []hir.TypeID{lf.Layout.PtrTypeID},
					ResultTypes:  []hir.TypeID{int32Tid},
					IsCoroResume: true,
				},
				backend.FuncDecl{
					Sym:        lf.SpawnName,
					ParamTypes: lf.ParamTypes,
				},
			)
		}
		if unit.EntryMain != "" && coroAnalysis.IsAsync(unit.EntryMain) {
			if lf, ok := loweredMap[unit.EntryMain]; ok {
				unit.EntryMain = lf.SpawnName
				unit.EntryMainIsCoro = true
			}
		} else if !synthMain && reader.Pkg.Name == "main" {
			pkgMain := reader.Pkg.Path + ".main"
			if coroAnalysis.IsAsync(pkgMain) {
				if _, ok := loweredMap[pkgMain]; ok {
					unit.EntryMainIsCoro = true
				}
			}
		}
	}

	if optLevel >= 2 {
		for _, fn := range unit.Funcs {
			if fn != nil && !fn.IsCoro && !fn.IsCoroResume && !strings.HasSuffix(fn.Name, "$rescoro") {
				pass.HoistImmutableEnvLoads(fn)
			}
		}
	}

	if optLevel > 0 && synthMain && unit.EntryMain != "" {
		roots := make([]string, 0, 1+len(unit.InitSyms))
		roots = append(roots, unit.EntryMain)
		roots = append(roots, unit.InitSyms...)
		for _, vt := range unit.VTables {
			roots = append(roots, vt.Methods...)
			roots = append(roots, vt.AllMethodSyms...)
			for _, ds := range vt.AllMethodDirectSyms {
				if ds != "" {
					roots = append(roots, ds)
				}
			}
		}
		for _, lf := range loweredMap {
			roots = append(roots, lf.AllocName, lf.ResumeName, lf.SpawnName)
		}
		for _, nc := range nativeCoros {
			roots = append(roots, nc.BodyName)
			if nc.ResumeName != "" {
				roots = append(roots, nc.ResumeName)
			}
		}
		for _, tr := range stackfulTramps {
			roots = append(roots, tr.SpawnName, tr.EntryName)
		}
		// Preserve C/Wasm exported functions (symbol has no package dot prefix).
		for _, fn := range unit.Funcs {
			if !strings.Contains(fn.Name, ".") {
				roots = append(roots, fn.Name)
			}
		}
		unit.Funcs = pass.PruneDeadFuncs(unit.Funcs, roots, nil)
	}

	if optLevel >= 2 && inlineIdx != nil {
		if fti == nil {
			fti = newForeignTypeImporter(unit, reader.Pkg.Path)
		}
		ensureDevirtExternalDecls(unit, reader.Pkg.Path, inlineIdx, spec, fti)
	}
	if optLevel >= 1 && optLevel <= 3 && inlineIdx != nil {
		if fti == nil {
			fti = newForeignTypeImporter(unit, reader.Pkg.Path)
		}
		msExt := cfg.maySuspendExt
		if msExt == nil {
			msExt = cfg.facts.MaySuspendExt()
		}
		importCrossPkgInlines(unit, reader.Pkg.Path, inlineIdx, spec, optLevel, msExt, fti)
	}
	if optLevel >= 2 && inlineIdx != nil {
		if fti == nil {
			fti = newForeignTypeImporter(unit, reader.Pkg.Path)
		}
		ensureDevirtExternalDecls(unit, reader.Pkg.Path, inlineIdx, spec, fti)
	}

	// Stage 3A (2B Precise GC): Propagate whole-program NoNormalSafepoint facts
	// across packages and shards so cross-module calls to pure leaf Go helpers never
	// force shadow-stack frames on callers.
	if inlineIdx != nil && len(inlineIdx.noNormalSafepoint) > 0 {
		for i := range unit.Decls {
			d := &unit.Decls[i]
			if !d.VariadicC && d.LinkNamespace == directive.LinkGo && inlineIdx.IsNoNormalSafepoint(d.Sym) {
				d.NoNormalSafepoint = true
			}
		}
	}

	// M27: Propagate proven inter-procedural non-escaping parameter bitmasks to LLVM IR
	// `captures(address)` attributes (skipping sync/runtime/atomic primitives) so LLVM's
	// post-inline Heap-to-Stack pass can stack-promote factory allocations (e.g. NewEncoder).
	if optLevel >= 2 {
		var lookupNoEscape func(string) uint64
		if inlineIdx != nil {
			lookupNoEscape = inlineIdx.NoEscapeMask
		} else if len(localNoEscape) > 0 {
			lookupNoEscape = func(s string) uint64 { return localNoEscape[s] }
		}
		if lookupNoEscape != nil {
			for i := range unit.Decls {
				d := &unit.Decls[i]
				if d.NoEscapeParamMask != 0 || d.VariadicC || d.LinkNamespace != directive.LinkGo {
					continue
				}
				sym := d.Sym
				if strings.HasPrefix(sym, "runtime.") ||
					strings.HasPrefix(sym, "sync.") ||
					strings.HasPrefix(sym, "internal/sync.") ||
					strings.HasPrefix(sym, "sync/atomic.") ||
					strings.HasPrefix(sym, "context.") {
					continue
				}
				d.NoEscapeParamMask = lookupNoEscape(sym)
			}
		}
	}

	// M24: Rewrite heap/global pointer-containing OpStore -> OpWriteBarrier on
	// native GoGC targets (100% of stack and NoScan scalar stores remain unbarriered).
	if spec != nil && !spec.Embedded && !spec.IsWasm() && spec.DefaultGC == target.GCGoGC {
		for _, fn := range unit.Funcs {
			gcpass.PruneWriteBarriers(fn, unit.Types, true)
		}
	}

	// Compute exact GC pointer descriptors (PtrData + 64-word Bitmap) for every type.
	unit.TypeGC = make([]backend.TypeGCInfo, len(unit.Types))
	for i := range unit.Types {
		ptrData, bm := gcpass.ComputeTypeGCInfo64(unit.Types, hir.TypeID(i), int64(spec.PointerSize))
		unit.TypeGC[i] = backend.TypeGCInfo{
			PtrData: ptrData,
			Bitmap:  bm,
		}
	}
	for _, lf := range loweredMap {
		if lf.Layout != nil && lf.Layout.UintptrEscapes && int(lf.Layout.StructTypeID) < len(unit.TypeGC) {
			var bm uint64
			if len(lf.Layout.PtrBitmap) > 0 {
				bm = lf.Layout.PtrBitmap[0]
			}
			unit.TypeGC[lf.Layout.StructTypeID] = backend.TypeGCInfo{
				PtrData: lf.Layout.PtrData,
				Bitmap:  bm,
			}
		}
	}

	return unit, nil
}

func ensureMirInjectedDecls(unit *backend.Unit, spec *target.Spec) {
	if unit == nil {
		return
	}
	needDoSlow := false
	for _, fn := range unit.Funcs {
		for i := range fn.Values {
			if fn.Values[i].Op == mir.OpCall && fn.Values[i].AuxSym == "sync.(*Once).doSlow" {
				needDoSlow = true
				break
			}
		}
		if needDoSlow {
			break
		}
	}
	if !needDoSlow {
		return
	}
	var onceDoDecl *backend.FuncDecl
	for i := range unit.Decls {
		if unit.Decls[i].Sym == "sync.(*Once).doSlow" {
			return
		}
		if unit.Decls[i].Sym == "sync.(*Once).Do" {
			onceDoDecl = &unit.Decls[i]
		}
	}
	if onceDoDecl == nil {
		return
	}
	fd := *onceDoDecl
	fd.Sym = "sync.(*Once).doSlow"
	fd.GoName = "doSlow"
	fd.IsExternal = true
	fd.AvailableExternally = false
	fd.IsCoro = false
	backend.ClassifyFuncDecl(spec, unit.Types, &fd)
	unit.Decls = append(unit.Decls, fd)
}

func findOrAddInt32(pkg *hir.Package) hir.TypeID {
	for i := 1; i < len(pkg.Types); i++ {
		if pkg.Types[i].Kind == hir.TypeInt32 && pkg.Types[i].Name == 0 {
			return hir.TypeID(i)
		}
	}
	id := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInt32, Size: 4, Align: 4})
	return id
}

func findOrAddUnsafePtr(pkg *hir.Package, ptrSize int64) hir.TypeID {
	if ptrSize <= 0 {
		ptrSize = 8
	}
	for i := 1; i < len(pkg.Types); i++ {
		if pkg.Types[i].Kind == hir.TypeUnsafePtr && pkg.Types[i].Name == 0 {
			return hir.TypeID(i)
		}
	}
	id := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind:        hir.TypeUnsafePtr,
		Size:        ptrSize,
		Align:       ptrSize,
		HasPointers: true,
		PtrBytes:    ptrSize,
	})
	return id
}
