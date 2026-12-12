package lower

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func (b *rttiBuilder) emitPkgCtor() {
	if len(b.gcGlobalRoots) == 0 && len(b.ptrRTypeRegs) == 0 && len(b.typelinkRegs) == 0 &&
		len(b.typeoffRegs) == 0 && len(b.methodRTypeRegs) == 0 {
		return
	}
	useRelTables := b.ti.useRelMachO
	ptrTid := b.internBasicType(hir.TypeUnsafePtr)
	i64Tid := b.internBasicType(hir.TypeInt64)

	ctorSym := "__llgo2_pkg_ctor"
	b.addDecl(backend.FuncDecl{
		Sym:            ctorSym,
		Synthetic:      true,
		Internal:       true,
		OptForSize:     true,
		StartupSection: true,
		CtorPriority:   65534,
	})
	fn := mir.NewFunc(ctorSym, b.unit.Target)
	entry := mir.BlockID(0)
	mem := mir.ValueID(0)

	makePtrOrRelTable := func(targets []backend.GlobalSymRef, gvName string) string {
		var buf *byteBuf
		var al uint32
		if useRelTables {
			buf = newByteBuf(b.ti, len(targets)*4)
			al = 4
			for _, t := range targets {
				buf.rel32(t.Sym, t.Addend, false, gvName, 0)
			}
		} else {
			buf = newByteBuf(b.ti, len(targets)*int(b.ti.ptrSize))
			al = uint32(b.ti.ptrSize)
			for _, t := range targets {
				buf.ptrRef(t)
			}
		}
		b.addGlobal(backend.GlobalDecl{
			Sym:        gvName,
			Linkage:    backend.GlobalInternal,
			ReadOnly:   true,
			Align:      al,
			InitBytes:  buf.data,
			InitRelocs: buf.relocs,
		})
		return gvName
	}

	emitPtrBatchCall := func(items []backend.GlobalSymRef, count int64, gvName, relSym, absSym string) {
		tblSym := makePtrOrRelTable(items, gvName)
		calSym := absSym
		if useRelTables {
			calSym = relSym
		}
		tblPtr := fn.Emit(entry, mir.OpGlobalAddr, ptrTid, 0, tblSym, 0, 0)
		cntV := fn.Emit(entry, mir.OpConstInt, i64Tid, count, "", 0, 0)
		mem = fn.Emit(entry, mir.OpCall, 0, 0, calSym, 0, 0, tblPtr, cntV, mem)
	}

	// 1. Global GC roots.
	if len(b.gcGlobalRoots) > 0 {
		var ptrGlobals []backend.GlobalSymRef
		var fullGlobals []gcGlobalRoot
		for _, gr := range b.gcGlobalRoots {
			if gr.ptrData == b.ti.ptrSize && gr.bitmap == 1 {
				ptrGlobals = append(ptrGlobals, backend.GlobalSymRef{Sym: gr.sym})
			} else {
				fullGlobals = append(fullGlobals, gr)
			}
		}
		if len(ptrGlobals) == 1 {
			gp := fn.Emit(entry, mir.OpGlobalAddr, ptrTid, 0, ptrGlobals[0].Sym, 0, 0)
			pd := fn.Emit(entry, mir.OpConstInt, i64Tid, b.ti.ptrSize, "", 0, 0)
			bm := fn.Emit(entry, mir.OpConstInt, i64Tid, 1, "", 0, 0)
			mem = fn.Emit(entry, mir.OpCall, 0, 0, "__llgo2_gc_register_global", 0, 0, gp, pd, bm, mem)
		} else if len(ptrGlobals) > 1 {
			emitPtrBatchCall(ptrGlobals, int64(len(ptrGlobals)), "__llgo2_gc_ptr_roots",
				"__llgo2_gc_register_globals_ptr_batch_rel", "__llgo2_gc_register_globals_ptr_batch")
		}
		if len(fullGlobals) == 1 {
			gr := fullGlobals[0]
			gp := fn.Emit(entry, mir.OpGlobalAddr, ptrTid, 0, gr.sym, 0, 0)
			pd := fn.Emit(entry, mir.OpConstInt, i64Tid, gr.ptrData, "", 0, 0)
			bm := fn.Emit(entry, mir.OpConstInt, i64Tid, int64(gr.bitmap), "", 0, 0)
			mem = fn.Emit(entry, mir.OpCall, 0, 0, "__llgo2_gc_register_global", 0, 0, gp, pd, bm, mem)
		} else if len(fullGlobals) > 1 {
			tblSym := "__llgo2_gc_roots"
			entAl := maxInt64(b.ti.i64Align, b.ti.ptrSize)
			buf := newByteBuf(b.ti, len(fullGlobals)*24)
			for _, gr := range fullGlobals {
				buf.align(entAl)
				if useRelTables {
					buf.rel32(gr.sym, 0, false, tblSym, 0)
					buf.i32(0)
				} else {
					buf.ptrSym(gr.sym, 0, false)
				}
				buf.i64(gr.ptrData)
				buf.i64(int64(gr.bitmap))
				buf.align(entAl)
			}
			b.addGlobal(backend.GlobalDecl{
				Sym:        tblSym,
				Linkage:    backend.GlobalInternal,
				ReadOnly:   true,
				Align:      uint32(entAl),
				InitBytes:  buf.data,
				InitRelocs: buf.relocs,
			})
			calSym := "__llgo2_gc_register_globals_batch"
			if useRelTables {
				calSym = "__llgo2_gc_register_globals_batch_rel"
			}
			tblPtr := fn.Emit(entry, mir.OpGlobalAddr, ptrTid, 0, tblSym, 0, 0)
			cntV := fn.Emit(entry, mir.OpConstInt, i64Tid, int64(len(fullGlobals)), "", 0, 0)
			mem = fn.Emit(entry, mir.OpCall, 0, 0, calSym, 0, 0, tblPtr, cntV, mem)
		}
	}

	// 2. PtrToThis and TypeOff pair batches.
	emitPairBatch := func(regs []symRefPair, gvName, relSym, absSym string) {
		if b.ti.isWasm || len(regs) == 0 {
			return
		}
		flat := make([]backend.GlobalSymRef, 0, len(regs)*2)
		seen := make(map[backend.GlobalSymRef]bool, len(regs))
		for _, pr := range regs {
			if seen[pr.a] {
				continue
			}
			seen[pr.a] = true
			flat = append(flat, pr.a, pr.b)
		}
		if len(flat) > 0 {
			emitPtrBatchCall(flat, int64(len(flat)/2), gvName, relSym, absSym)
		}
	}
	emitPairBatch(b.ptrRTypeRegs, "__llgo2_ptr_regs",
		"__llgo2_rtype_set_ptr_batch_rel", "__llgo2_rtype_set_ptr_batch")

	// 3. Typelinks batch.
	if !b.ti.isWasm && len(b.typelinkRegs) > 0 {
		uniqTL := make([]backend.GlobalSymRef, 0, len(b.typelinkRegs))
		seenTL := make(map[backend.GlobalSymRef]bool, len(b.typelinkRegs))
		for _, ref := range b.typelinkRegs {
			if seenTL[ref] {
				continue
			}
			seenTL[ref] = true
			uniqTL = append(uniqTL, ref)
		}
		emitPtrBatchCall(uniqTL, int64(len(uniqTL)), "__llgo2_typelink_regs",
			"__llgo2_typelinks_add_batch_rel", "__llgo2_typelinks_add_batch")
	}

	emitPairBatch(b.typeoffRegs, "__llgo2_typeoff_regs",
		"__llgo2_rtype_set_type_off_batch_rel", "__llgo2_rtype_set_type_off_batch")

	// 4. Method table registrations.
	if len(b.methodRTypeRegs) > 0 {
		bestIdx := make(map[backend.GlobalSymRef]int, len(b.methodRTypeRegs))
		uniqMR := make([]rtypeMethodsReg, 0, len(b.methodRTypeRegs))
		for _, mr := range b.methodRTypeRegs {
			if idx, ok := bestIdx[mr.rtypeRef]; !ok {
				bestIdx[mr.rtypeRef] = len(uniqMR)
				uniqMR = append(uniqMR, mr)
			} else if mr.numMethods > uniqMR[idx].numMethods {
				uniqMR[idx] = mr
			}
		}
		if len(uniqMR) == 1 {
			mr := uniqMR[0]
			rtBase := fn.Emit(entry, mir.OpGlobalAddr, ptrTid, 0, mr.rtypeRef.Sym, 0, 0)
			rtPtr := rtBase
			if mr.rtypeRef.Addend != 0 {
				offV := fn.Emit(entry, mir.OpConstInt, i64Tid, mr.rtypeRef.Addend, "", 0, 0)
				rtPtr = fn.Emit(entry, mir.OpUnsafeAdd, ptrTid, 0, "", 0, 0, rtBase, offV)
			}
			mPtr := fn.Emit(entry, mir.OpGlobalAddr, ptrTid, 0, mr.methodsSym, 0, 0)
			nm := mr.numMethods
			if useRelTables {
				nm = -nm
			}
			nmV := fn.Emit(entry, mir.OpConstInt, i64Tid, nm, "", 0, 0)
			mem = fn.Emit(entry, mir.OpCall, 0, 0, "__llgo2_rtype_set_methods", 0, 0, rtPtr, mPtr, nmV, mem)
		} else if len(uniqMR) > 1 {
			pairs := make([]backend.GlobalSymRef, 0, len(uniqMR)*2)
			cBuf := newByteBuf(b.ti, len(uniqMR)*2)
			for _, mr := range uniqMR {
				pairs = append(pairs, mr.rtypeRef, backend.GlobalSymRef{Sym: mr.methodsSym})
				cBuf.u16(uint16(mr.numMethods))
			}
			cSym := "__llgo2_method_cnts"
			b.addGlobal(backend.GlobalDecl{
				Sym:       cSym,
				Linkage:   backend.GlobalInternal,
				ReadOnly:  true,
				Align:     2,
				InitBytes: cBuf.data,
			})
			pSym := makePtrOrRelTable(pairs, "__llgo2_method_regs")
			calSym := "__llgo2_rtype_set_methods_batch"
			if useRelTables {
				calSym = "__llgo2_rtype_set_methods_batch_rel"
			}
			pPtr := fn.Emit(entry, mir.OpGlobalAddr, ptrTid, 0, pSym, 0, 0)
			cPtr := fn.Emit(entry, mir.OpGlobalAddr, ptrTid, 0, cSym, 0, 0)
			cntV := fn.Emit(entry, mir.OpConstInt, i64Tid, int64(len(uniqMR)), "", 0, 0)
			mem = fn.Emit(entry, mir.OpCall, 0, 0, calSym, 0, 0, pPtr, cPtr, cntV, mem)
		}
	}

	fn.SetReturn(entry, mir.NoValue, mem)
	b.definedFuncs[ctorSym] = true
	b.unit.Funcs = append(b.unit.Funcs, fn)
}

func (b *rttiBuilder) emitEntry() {
	entryMain := b.unit.EntryMain
	if entryMain == "" {
		return
	}
	flags := b.unit.RuntimeInitFlags
	rtPruned := (flags & backend.RuntimeInitPruned) != 0
	usesAlloc := !rtPruned || (flags&backend.RuntimeUsesAlloc) != 0
	usesConc := !rtPruned || (flags&backend.RuntimeUsesConcurrency) != 0 || b.unit.EntryMainIsCoro
	usesArgs := !rtPruned || (flags&backend.RuntimeUsesArgs) != 0
	usesPanic := !rtPruned || (flags&backend.RuntimeUsesPanic) != 0
	needRTInit := usesAlloc || usesConc || usesPanic || len(b.unit.InitSyms) > 0

	if needRTInit || usesArgs {
		var mainPfx string
		switch {
		case len(entryMain) > 12 && strings.HasSuffix(entryMain, ".main$gspawn"):
			mainPfx = entryMain[:len(entryMain)-11]
		case len(entryMain) > 11 && strings.HasSuffix(entryMain, ".main$spawn"):
			mainPfx = entryMain[:len(entryMain)-10]
		case len(entryMain) > 5 && strings.HasSuffix(entryMain, ".main"):
			mainPfx = entryMain[:len(entryMain)-4]
		}
		if mainPfx != "" && mainPfx != "main." {
			strSym := b.makeCStrPrivateGV(".main.pkg.pfx", mainPfx, false)
			buf := newByteBuf(b.ti, int(b.ti.ptrSize))
			buf.ptrSym(strSym, 0, false)
			b.addGlobal(backend.GlobalDecl{
				Sym:        "__llgo2_main_pkg_prefix",
				Linkage:    backend.GlobalExternal,
				ReadOnly:   true,
				Align:      uint32(b.ti.ptrSize),
				InitBytes:  buf.data,
				InitRelocs: buf.relocs,
			})
		}
	}

	for _, isym := range b.unit.InitSyms {
		b.ensureStubDecl(isym)
	}

	if entryMain == "__llgo2_lib_init" {
		libSym := "__llgo2_lib_ctor"
		b.addDecl(backend.FuncDecl{
			Sym:          libSym,
			Synthetic:    true,
			Internal:     true,
			CtorPriority: 65535,
		})
		fn := mir.NewFunc(libSym, b.unit.Target)
		entry := mir.BlockID(0)
		mem := mir.ValueID(0)
		if needRTInit {
			mem = fn.Emit(entry, mir.OpCall, 0, 0, "__llgo2_rt_init", 0, 0, mem)
		}
		for _, isym := range b.unit.InitSyms {
			mem = fn.Emit(entry, mir.OpCall, 0, 0, isym, 0, 0, mem)
			if b.ti.isNativeGoGC && usesConc {
				mem = fn.Emit(entry, mir.OpCall, 0, 0, "__llgo2_run_init_susp", 0, 0, mem)
			}
		}
		fn.SetReturn(entry, mir.NoValue, mem)
		b.definedFuncs[libSym] = true
		b.unit.Funcs = append(b.unit.Funcs, fn)
		return
	}

	b.ensureStubDecl(entryMain)
	i32Tid := b.internBasicType(hir.TypeInt32)
	ptrTid := b.internBasicType(hir.TypeUnsafePtr)

	b.addDecl(backend.FuncDecl{
		Sym:         "main",
		ParamTypes:  []hir.TypeID{i32Tid, ptrTid},
		ResultTypes: []hir.TypeID{i32Tid},
		Synthetic:   true,
	})
	mainFn := mir.NewFunc("main", b.unit.Target)
	entry := mir.BlockID(0)
	mem := mir.ValueID(0)
	argc := mainFn.Emit(entry, mir.OpParam, i32Tid, 0, "", 0, 0)
	argv := mainFn.Emit(entry, mir.OpParam, ptrTid, 1, "", 0, 0)

	if needRTInit {
		mem = mainFn.Emit(entry, mir.OpCall, 0, 0, "__llgo2_rt_init", 0, 0, mem)
	}
	if usesArgs {
		mem = mainFn.Emit(entry, mir.OpCall, 0, 0, "__llgo2_rt_init_args", 0, 0, argc, argv, mem)
	}
	if !needRTInit && !usesArgs && !b.unit.EntryMainIsCoro && len(b.unit.InitSyms) == 0 {
		mem = mainFn.Emit(entry, mir.OpCall, 0, 0, entryMain, 0, 0, mem)
		zero := mainFn.Emit(entry, mir.OpConstInt, i32Tid, 0, "", 0, 0)
		mainFn.SetReturn(entry, zero, mem)
		b.definedFuncs["main"] = true
		b.unit.Funcs = append(b.unit.Funcs, mainFn)
		return
	}

	b.addDecl(backend.FuncDecl{
		Sym:             "runtime.main",
		Synthetic:       true,
		NoInline:        true,
		FramePointerAll: true,
	})
	rtMain := mir.NewFunc("runtime.main", b.unit.Target)
	rmEntry := mir.BlockID(0)
	rmMem := mir.ValueID(0)
	for _, isym := range b.unit.InitSyms {
		rmMem = rtMain.Emit(rmEntry, mir.OpCall, 0, 0, isym, 0, 0, rmMem)
		if b.ti.isNativeGoGC && usesConc {
			rmMem = rtMain.Emit(rmEntry, mir.OpCall, 0, 0, "__llgo2_run_init_susp", 0, 0, rmMem)
		}
	}
	if b.unit.EntryMainIsCoro {
		rmMem = rtMain.Emit(rmEntry, mir.OpCall, 0, 0, "__llgo2_sched_begin_main", 0, 0, rmMem)
	}
	rmMem = rtMain.Emit(rmEntry, mir.OpCall, 0, 0, entryMain, 0, 0, rmMem)
	if b.unit.EntryMainIsCoro {
		rmMem = rtMain.Emit(rmEntry, mir.OpCall, 0, 0, "__llgo2_sched_run", 0, 0, rmMem)
	}
	rtMain.SetReturn(rmEntry, mir.NoValue, rmMem)
	b.definedFuncs["runtime.main"] = true
	b.unit.Funcs = append(b.unit.Funcs, rtMain)

	b.addDecl(backend.FuncDecl{
		Sym:             "runtime.goexit",
		Synthetic:       true,
		NoInline:        true,
		FramePointerAll: true,
	})
	rtGoexit := mir.NewFunc("runtime.goexit", b.unit.Target)
	geEntry := mir.BlockID(0)
	geMem := mir.ValueID(0)
	geMem = rtGoexit.Emit(geEntry, mir.OpCall, 0, 0, "runtime.main", 0, 0, geMem)
	rtGoexit.SetReturn(geEntry, mir.NoValue, geMem)
	b.definedFuncs["runtime.goexit"] = true
	b.unit.Funcs = append(b.unit.Funcs, rtGoexit)

	mem = mainFn.Emit(entry, mir.OpCall, 0, 0, "runtime.goexit", 0, 0, mem)
	if !b.unit.EntryMainIsCoro && b.ti.isNativeGoGC && usesConc {
		mem = mainFn.Emit(entry, mir.OpCall, 0, 0, "__llgo2_rt_exit_main", 0, 0, mem)
	}
	if b.ti.isNativeGoGC && !b.opts.HasPGOGen {
		zeroExit := mainFn.Emit(entry, mir.OpConstInt, i32Tid, 0, "", 0, 0)
		mem = mainFn.Emit(entry, mir.OpCall, 0, 0, "__llgo2_exit_fast", 0, 0, zeroExit, mem)
	}
	zero := mainFn.Emit(entry, mir.OpConstInt, i32Tid, 0, "", 0, 0)
	mainFn.SetReturn(entry, zero, mem)
	b.definedFuncs["main"] = true
	b.unit.Funcs = append(b.unit.Funcs, mainFn)
}
