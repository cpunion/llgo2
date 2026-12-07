package driver

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/coro"
	"github.com/xgo-dev/llgo2/mir/gcpass"
	"github.com/xgo-dev/llgo2/mir/pass"
	"github.com/xgo-dev/llgo2/target"
)

func buildBackendUnit(reader *hir.Reader, spec *target.Spec, synthMain bool, optLevel int, pruneReflect bool, keepFuncs map[hir.FuncID]bool, keepVTs map[int]bool, prunedInitStmts map[int]bool, inlineIdx *crossPkgInlineIndex, extra unitBuildExtra) (*backend.Unit, error) {
	unit := &backend.Unit{
		PkgPath: reader.Pkg.Path,
		Target:  spec,
		Types:   reader.Pkg.Types,
		Strings: reader.Pkg.Strings,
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
		unit.Globals = append(unit.Globals, backend.GlobalDecl{
			Sym:        reader.Pkg.Str(g.Sym),
			Type:       g.Type,
			IsExternal: g.Extern,
			InitBytes:  g.InitBytes,
		})
	}
	for _, ex := range reader.Pkg.Externals {
		if ex.IsGlobal {
			unit.Globals = append(unit.Globals, backend.GlobalDecl{
				Sym:        reader.Pkg.Str(ex.Sym),
				Type:       ex.GlobalType,
				IsExternal: true,
			})
		} else {
			fd := backend.FuncDecl{
				Sym:         reader.Pkg.Str(ex.Sym),
				ParamTypes:  ex.ParamTypes,
				ResultTypes: ex.ResultTypes,
				IsExternal:  true,
			}
			classifyFuncDecl(spec, unit.Types, &fd)
			unit.Decls = append(unit.Decls, fd)
		}
	}

	paramTypesBySym := make(map[string][]hir.TypeID)
	resultTypeBySym := make(map[string]hir.TypeID)

	var ovStmts []hir.Stmt
	var ovBySymID map[hir.StrID]bool
	if len(extra.stringOverrides) > 0 {
		ovBySymID = make(map[hir.StrID]bool, len(extra.stringOverrides))
		ovStmts = make([]hir.Stmt, 0, len(extra.stringOverrides))
		for _, ov := range extra.stringOverrides {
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
	if inlineIdx == nil {
		localNoEscape, localRetAlias, localEnvNoEscape, localSummaries = computePackageNoEscapeMasks(reader, keepFuncs)
	}
	for i := range reader.Pkg.Funcs {
		fs := &reader.Pkg.Funcs[i]
		goName := reader.Pkg.Str(fs.Name)
		if fs.BuiltinOp != directive.BuiltinNone || fs.LinkNamespace == directive.LinkLLVM {
			continue
		}
		isExternal := (fs.Flags & hir.FlagHasBody) == 0
		if !isExternal && keepFuncs != nil && !keepFuncs[fs.ID] {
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

		fd := backend.FuncDecl{
			Sym:           sym,
			GoName:        goName,
			ParamTypes:    fs.ParamTypes,
			ResultTypes:   fs.ResultTypes,
			LinkNamespace: fs.LinkNamespace,
			VariadicC:     (fs.Flags & hir.FlagVariadicC) != 0,
			IsExternal:    isExternal,
			HasClosureEnv: len(fs.ParamNames) > 0 && reader.Pkg.Str(fs.ParamNames[0]) == ".env",
			NoInline:      (fs.Flags & hir.FlagNoInline) != 0,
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
		classifyFuncDecl(spec, unit.Types, &fd)
		unit.Decls = append(unit.Decls, fd)

		if !isExternal {
			body, err := reader.DecodeBody(fs.ID)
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
			mfn, err := mir.BuildFunc(reader.Pkg, fs, body, spec)
			if err != nil {
				return nil, err
			}
			mfn.Name = sym
			if err := mir.Verify(mfn); err != nil {
				return nil, fmt.Errorf("MIR verification failed for %s: %w", sym, err)
			}
			pOpts := pass.DefaultOptions(optLevel)
			pOpts.Pkg = reader.Pkg
			if inlineIdx != nil {
				pOpts.NoEscapeParamMask = inlineIdx.NoEscapeMask
				pOpts.RetAliasParamMask = inlineIdx.RetAliasMask
				pOpts.EnvFieldNoEscapeMask = inlineIdx.EnvFieldNoEscapeMask
				pOpts.EscapeSummary = inlineIdx.EscapeSummary
				pOpts.IfaceEscapeSummary = inlineIdx.IfaceEscapeSummary
			} else if len(localNoEscape) > 0 || len(localRetAlias) > 0 || len(localSummaries) > 0 {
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
		if err := mir.Verify(mfn); err != nil {
			return nil, fmt.Errorf("MIR verification failed for %s: %w", initSym, err)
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
		classifyFuncDecl(spec, unit.Types, &fd)
		unit.Decls = append(unit.Decls, fd)
		unit.Funcs = append(unit.Funcs, mfn)
		if synthMain {
			unit.InitSyms = append(unit.InitSyms, initSym)
		}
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
			classifyFuncDecl(spec, reader.Pkg.Types, &fd)
			unit.Decls = append(unit.Decls, fd)
		}
	}

	// Stage M4 / M25: Target-stratified coroutine lowering:
	//   - Native 64-bit Unix (darwin/linux/freebsd arm64/amd64): M:N stackful goroutines
	//     (zero $alloc/$resume state machines for MaySuspend functions, zero __llgo2_coro_run_sync).
	//   - Wasm32 & Embedded MCU (and Windows/32-bit): pure-Go stackless Go-MIR state machines
	//     (zero Binaryen Asyncify, ultra-tiny Wasm/MCU footprint).
	useStackful := spec != nil && !spec.IsWasm() && !spec.Embedded &&
		(spec.GOARCH == "arm64" || spec.GOARCH == "amd64") &&
		(spec.GOOS == "darwin" || spec.GOOS == "linux" || spec.GOOS == "freebsd")

	int32Tid := findOrAddInt32(reader.Pkg)
	var loweredMap map[string]*coro.LoweredFunc
	var stackfulTramps []*coro.StackfulTrampoline
	if useStackful {
		stackfulFuncs, tramps, err := coro.LowerStackfulUnit(unit.Funcs, reader.Pkg, paramTypesBySym, resultTypeBySym, int64(spec.PointerSize))
		if err != nil {
			return nil, err
		}
		stackfulTramps = tramps
		unit.Funcs = stackfulFuncs
		unit.Types = reader.Pkg.Types
		for _, tr := range tramps {
			unit.Decls = append(unit.Decls,
				backend.FuncDecl{
					Sym:        tr.SpawnName,
					ParamTypes: tr.ParamTypes,
				},
				backend.FuncDecl{
					Sym:         tr.EntryName,
					ParamTypes:  []hir.TypeID{tr.ArgPtrType},
					ResultTypes: []hir.TypeID{int32Tid},
				},
			)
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

		// Register prototypes for synthesized $alloc / $resume / $spawn functions.
		for _, lf := range loweredMap {
			unit.Decls = append(unit.Decls,
				backend.FuncDecl{
					Sym:         lf.AllocName,
					ParamTypes:  lf.ParamTypes,
					ResultTypes: []hir.TypeID{lf.Layout.PtrTypeID},
				},
				backend.FuncDecl{
					Sym:         lf.ResumeName,
					ParamTypes:  []hir.TypeID{lf.Layout.PtrTypeID},
					ResultTypes: []hir.TypeID{int32Tid},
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

	if optLevel >= 2 && inlineIdx != nil && !hir.SkipCrossPkgInline(reader.Pkg.Path) {
		importCrossPkgInlines(unit, reader.Pkg.Path, inlineIdx, spec, optLevel)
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
		desc := gcpass.ComputeTypeGCDesc(unit.Types, hir.TypeID(i), int64(spec.PointerSize))
		var bm uint64
		if len(desc.Bitmap) > 0 {
			bm = desc.Bitmap[0]
		}
		unit.TypeGC[i] = backend.TypeGCInfo{
			PtrData: desc.PtrData,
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

