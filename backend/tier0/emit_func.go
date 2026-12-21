package tier0

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

type phiRecord struct {
	dst      string
	lty      string
	preds    []mir.BlockID
	origArgs []mir.ValueID
}

type funcEmitter struct {
	e    *llEmitter
	fn   *mir.Func
	decl *backend.FuncDecl
	fp   *funcProto

	valRef  []string
	valTy   []string
	tmpSeq  int
	lblSeq  int
	curBi   int
	curLbl  string
	bodyBuf *strings.Builder

	entryAllocas []string
	entryInits   []string
	phisByBlock  [][]phiRecord
	bodyByBlock  []string
	exitLabel    []string

	hasDwarfEH     bool
	ehBodyBlk      uint32
	ehUnwindBlk    uint32
	ehCatchRef     string
	panicFrameRef  string
	prologueBlocks map[int]bool
}

func (e *llEmitter) emitFunction(out *strings.Builder, fn *mir.Func, decl *backend.FuncDecl) {
	fp := e.protos[fn.Name]
	if fp == nil && decl != nil {
		fp = e.buildDeclProto(decl)
		e.protos[fn.Name] = fp
	}
	if fp == nil {
		// Fallback for standalone MIR tests without a FuncDecl.
		fp = &funcProto{
			sym:       fn.Name,
			retTy:     e.declRetType(fn.ResultTypes),
			origRetTy: e.declRetType(fn.ResultTypes),
		}
		for _, pt := range fn.ParamTypes {
			fp.paramTys = append(fp.paramTys, e.llType(pt))
			fp.paramAttrs = append(fp.paramAttrs, "")
			fp.goIndirectMask = append(fp.goIndirectMask, false)
		}
		e.protos[fn.Name] = fp
	}

	fe := &funcEmitter{
		e:           e,
		fn:          fn,
		decl:        decl,
		fp:          fp,
		valRef:      make([]string, len(fn.Values)),
		valTy:       make([]string, len(fn.Values)),
		phisByBlock: make([][]phiRecord, len(fn.Blocks)),
		bodyByBlock: make([]string, len(fn.Blocks)),
		exitLabel:   make([]string, len(fn.Blocks)),
	}

	if decl != nil && decl.EHUnwindBlock != 0 && int(decl.EHUnwindBlock) < len(fn.Blocks) {
		fe.ehBodyBlk = decl.EHBodyBlock
		fe.ehUnwindBlk = decl.EHUnwindBlock
		if e.tp.useDwarfEH {
			fe.hasDwarfEH = true
			fe.prologueBlocks = fe.computePrologueBlocks()
		}
	}

	// Pre-assign SSA names and physical LLVM types for every MIR value.
	sretOff := 0
	if fp.goSRet {
		sretOff = 1
	}
	for i := range fn.Values {
		v := &fn.Values[i]
		lty := e.llType(v.Type)
		fe.valTy[i] = lty
		switch v.Op {
		case mir.OpParam:
			pIdx := int(v.AuxInt) + sretOff
			if pIdx >= 0 && pIdx < len(fp.goIndirectMask) && fp.goIndirectMask[pIdx] {
				fe.valRef[i] = fmt.Sprintf("%%v%d", i)
				fe.valTy[i] = lty
			} else {
				fe.valRef[i] = fmt.Sprintf("%%p%d", pIdx)
				if pIdx >= 0 && pIdx < len(fp.paramTys) {
					fe.valTy[i] = fp.paramTys[pIdx]
				}
			}
		case mir.OpConstInt:
			if !isLLVMIntTy(lty) {
				lty = e.tp.wordTy
				fe.valTy[i] = lty
			}
			fe.valRef[i] = strconv.FormatInt(v.AuxInt, 10)
		case mir.OpConstBool:
			fe.valTy[i] = "i1"
			if v.AuxInt != 0 {
				fe.valRef[i] = "true"
			} else {
				fe.valRef[i] = "false"
			}
		case mir.OpConstFloat:
			if lty != "float" && lty != "double" {
				lty = "double"
				fe.valTy[i] = lty
			}
			fv, _ := strconv.ParseFloat(v.AuxSym, 64)
			fe.valRef[i] = formatFloatHex(lty, fv)
		case mir.OpConstNil:
			if lty == "void" {
				lty = "ptr"
				fe.valTy[i] = lty
			}
			fe.valRef[i] = llvmZeroLit(lty)
		case mir.OpAlloc:
			fe.valRef[i] = fmt.Sprintf("%%v%d", i)
			fe.valTy[i] = "ptr"
			if v.AuxSym == ".eh.catch" {
				fe.ehCatchRef = fe.valRef[i]
			} else if v.AuxSym == ".panic.frame" {
				fe.panicFrameRef = fe.valRef[i]
			}
		case mir.OpGlobalAddr:
			fe.valTy[i] = "ptr"
			if v.AuxInt == 0 {
				e.ensureSymDeclaredForAddr(v.AuxSym, lty)
				fe.valRef[i] = "@" + quoteSym(v.AuxSym)
			} else {
				fe.valRef[i] = fmt.Sprintf("%%v%d", i)
			}
		case mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq, mir.OpNot:
			fe.valRef[i] = fmt.Sprintf("%%v%d", i)
			fe.valTy[i] = "i1"
		case mir.OpLoad:
			fe.valRef[i] = fmt.Sprintf("%%v%d", i)
			if v.Type == 0 || lty == "void" {
				fe.valTy[i] = e.tp.wordTy
			}
		case mir.OpFieldAddr, mir.OpPtrIndex, mir.OpHeapAlloc:
			fe.valRef[i] = fmt.Sprintf("%%v%d", i)
			fe.valTy[i] = "ptr"
		case mir.OpPackTuple:
			if v.ArgLen == 0 {
				fe.valRef[i] = llvmZeroLit(lty)
			} else {
				fe.valRef[i] = fmt.Sprintf("%%v%d", i)
			}
		default:
			fe.valRef[i] = fmt.Sprintf("%%v%d", i)
		}
	}

	if fe.hasDwarfEH && fe.ehCatchRef == "" {
		fe.hasDwarfEH = false
	}

	// Emit blocks in RPO order so dominating definitions precede uses, while
	// storing output indexed by MIR block ID.
	order := mirRPOOrder(fn)
	for _, bi := range order {
		fe.emitBlock(bi)
	}

	// Build function header.
	var hdr strings.Builder
	hdr.WriteString("define ")
	if decl != nil {
		switch {
		case decl.AvailableExternally:
			hdr.WriteString("available_externally ")
		case decl.Internal:
			hdr.WriteString("internal ")
		case decl.Weak:
			hdr.WriteString("weak ")
		case decl.LinkOnceODR || isLinkOnceSym(fn.Name):
			hdr.WriteString("linkonce_odr ")
		}
		if decl.Hidden {
			hdr.WriteString("hidden ")
		}
	} else if isLinkOnceSym(fn.Name) {
		hdr.WriteString("linkonce_odr ")
	}
	if fp.cc != "" {
		hdr.WriteString(fp.cc + " ")
	}
	var params []string
	for i, pt := range fp.paramTys {
		if i < len(fp.paramAttrs) && fp.paramAttrs[i] != "" {
			params = append(params, fmt.Sprintf("%s %s %%p%d", pt, fp.paramAttrs[i], i))
		} else {
			params = append(params, fmt.Sprintf("%s %%p%d", pt, i))
		}
	}
	fmt.Fprintf(&hdr, "%s @%s(%s)", fp.retTy, quoteSym(fn.Name), strings.Join(params, ", "))
	if decl != nil {
		if decl.NoInline {
			hdr.WriteString(" noinline")
		}
		if decl.NoUnwind {
			hdr.WriteString(" nounwind")
		}
		if decl.OptForSize {
			hdr.WriteString(" optsize")
		}
		if decl.FramePointerAll {
			hdr.WriteString(` "frame-pointer"="all"`)
		}
	}
	if fe.hasDwarfEH {
		e.getOrDeclareRuntime("__llgo2_eh_personality")
		hdr.WriteString(" personality ptr @__llgo2_eh_personality")
	}
	hdr.WriteString(" {\n")
	out.WriteString(hdr.String())

	// Stitch all blocks in RPO order, splicing entry allocas into b0 and resolving
	// all OpPhi incoming predecessor labels against finalized exitLabel[pred].
	for idx, bi := range order {
		b := &fn.Blocks[bi]
		fmt.Fprintf(out, "b%d:\n", b.ID)
		if idx == 0 {
			for _, al := range fe.entryAllocas {
				out.WriteString(al)
			}
			for _, il := range fe.entryInits {
				out.WriteString(il)
			}
		}
		for _, pr := range fe.phisByBlock[bi] {
			var pairs []string
			for pi, pred := range pr.preds {
				if pi < len(pr.origArgs) {
					predLbl := fe.exitLabel[pred]
					if predLbl == "" {
						predLbl = fmt.Sprintf("b%d", pred)
					}
					aval := fe.valRef[pr.origArgs[pi]]
					aty := fe.valTy[pr.origArgs[pi]]
					if aval == "" || aty != pr.lty {
						aval = llvmZeroLit(pr.lty)
					}
					edgeCount := 1
					if int(pred) < len(fn.Blocks) && fn.Blocks[pred].Term == mir.TermSwitch {
						pb := &fn.Blocks[pred]
						cnt := 0
						if len(pb.Succs) > 0 && int(pb.Succs[0]) == bi {
							cnt++
						}
						for _, st := range pb.SwitchTargets {
							if int(st) == bi {
								cnt++
							}
						}
						if cnt > 0 {
							edgeCount = cnt
						}
					}
					for ec := 0; ec < edgeCount; ec++ {
						pairs = append(pairs, fmt.Sprintf("[ %s, %%%s ]", aval, predLbl))
					}
				}
			}
			if len(pairs) > 0 {
				fmt.Fprintf(out, "  %s = phi %s %s\n", pr.dst, pr.lty, strings.Join(pairs, ", "))
			}
		}
		out.WriteString(fe.bodyByBlock[bi])
	}

	if fe.hasDwarfEH {
		e.getOrDeclareRuntime("__llgo2_eh_enter_lpad")
		e.ensureIntrinsicDecl("llvm.frameaddress.p0", "declare ptr @llvm.frameaddress.p0(i32 immarg)")
		fmt.Fprintf(out, "eh.lpad:\n")
		fmt.Fprintf(out, "  %%eh.lp = landingpad { ptr, i32 }\n          catch ptr null\n")
		fmt.Fprintf(out, "  %%eh.ex = extractvalue { ptr, i32 } %%eh.lp, 0\n")
		fmt.Fprintf(out, "  %%eh.sel = extractvalue { ptr, i32 } %%eh.lp, 1\n")
		fmt.Fprintf(out, "  %%eh.fp = call ptr @llvm.frameaddress.p0(i32 0)\n")
		fmt.Fprintf(out, "  call void @__llgo2_eh_enter_lpad(ptr %s, ptr %%eh.ex, ptr %%eh.fp, i32 %%eh.sel)\n", fe.ehCatchRef)
		fmt.Fprintf(out, "  br label %%b%d\n", fe.ehUnwindBlk)
	}

	out.WriteString("}\n\n")
}

func (e *llEmitter) ensureSymDeclaredForAddr(sym, lty string) {
	if sym == "" || e.globalSyms[sym] || e.definedSyms[sym] || e.declaredSyms[sym] {
		return
	}
	if _, ok := e.declBySym[sym]; ok {
		e.getOrDeclareRuntime(sym)
		return
	}
	if _, ok := runtimeSigTable[sym]; ok {
		e.getOrDeclareRuntime(sym)
		return
	}
	gty := lty
	if gty == "" || gty == "void" {
		gty = "i8"
	}
	e.ensureExternGlobal(sym, gty)
}

func (fe *funcEmitter) computePrologueBlocks() map[int]bool {
	prolog := make(map[int]bool)
	if len(fe.fn.Blocks) == 0 {
		return prolog
	}
	body := int(fe.ehBodyBlk)
	unwind := int(fe.ehUnwindBlk)
	if 0 == body || 0 == unwind {
		return prolog
	}
	prolog[0] = true
	work := []int{0}
	for len(work) > 0 {
		cur := work[len(work)-1]
		work = work[:len(work)-1]
		for _, s := range fe.fn.Blocks[cur].Succs {
			si := int(s)
			if si == body || si == unwind || strings.HasPrefix(fe.fn.Blocks[si].Label, "coro.resume.") {
				continue
			}
			if !prolog[si] {
				prolog[si] = true
				work = append(work, si)
			}
		}
	}
	return prolog
}

func (fe *funcEmitter) nextTmp() string {
	fe.tmpSeq++
	return fmt.Sprintf("%%t%d", fe.tmpSeq)
}

func (fe *funcEmitter) nextLbl(prefix string) string {
	fe.lblSeq++
	return fmt.Sprintf("%s.%d", prefix, fe.lblSeq)
}

func (fe *funcEmitter) entryAlloca(ty string, align int64) string {
	t := fe.nextTmp()
	if align > 0 {
		fe.entryAllocas = append(fe.entryAllocas, fmt.Sprintf("  %s = alloca %s, align %d\n", t, ty, align))
	} else {
		fe.entryAllocas = append(fe.entryAllocas, fmt.Sprintf("  %s = alloca %s\n", t, ty))
	}
	return t
}

func (fe *funcEmitter) isUnsigned(tid hir.TypeID) bool {
	if tid == 0 || int(tid) >= len(fe.e.unit.Types) {
		return false
	}
	switch fe.e.unit.Types[tid].Kind {
	case hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr, hir.TypeBool:
		return true
	}
	return false
}

func (fe *funcEmitter) coerce(val, srcTy, dstTy string, srcUns, dstUns bool) string {
	if dstTy == "" || dstTy == "void" {
		return val
	}
	if val == "" {
		return llvmZeroLit(dstTy)
	}
	if srcTy == dstTy {
		return val
	}
	if val == "null" || val == "zeroinitializer" {
		return llvmZeroLit(dstTy)
	}
	t := fe.nextTmp()
	emitLLVMConvert(fe.bodyBuf, t, srcTy, dstTy, val, srcUns, dstUns)
	return t
}

func (fe *funcEmitter) emitBlock(bi int) {
	b := &fe.fn.Blocks[bi]
	var buf strings.Builder
	fe.curBi = bi
	fe.curLbl = fmt.Sprintf("b%d", b.ID)
	fe.bodyBuf = &buf

	sretOff := 0
	if fe.fp.goSRet {
		sretOff = 1
	}

	for _, vid := range b.Values {
		v := &fe.fn.Values[vid]
		args := fe.fn.ValueArgs(vid)
		lty := fe.e.llType(v.Type)
		dst := fe.valRef[vid]

		switch v.Op {
		case mir.OpInitMem, mir.OpConstInt, mir.OpConstBool, mir.OpConstFloat, mir.OpConstNil:
			continue

		case mir.OpParam:
			pIdx := int(v.AuxInt) + sretOff
			if pIdx >= 0 && pIdx < len(fe.fp.goIndirectMask) && fe.fp.goIndirectMask[pIdx] {
				fmt.Fprintf(&buf, "  %s = load %s, ptr %%p%d\n", dst, lty, pIdx)
			}

		case mir.OpPhi:
			if (v.Flags&mir.FlagIsMem) != 0 || lty == "void" || len(args) == 0 {
				continue
			}
			fe.phisByBlock[bi] = append(fe.phisByBlock[bi], phiRecord{
				dst:      dst,
				lty:      lty,
				preds:    b.Preds,
				origArgs: args,
			})

		case mir.OpConstString:
			if v.AuxSym == "" {
				fe.valRef[vid] = "zeroinitializer"
				fe.valTy[vid] = "%llgo2.string"
			} else {
				gsym := fe.e.internStr(v.AuxSym)
				t1 := fe.nextTmp()
				fmt.Fprintf(&buf, "  %s = insertvalue %%llgo2.string undef, ptr %s, 0\n", t1, gsym)
				fmt.Fprintf(&buf, "  %s = insertvalue %%llgo2.string %s, %s %d, 1\n", dst, t1, fe.e.tp.wordTy, len(v.AuxSym))
			}

		case mir.OpConstComplex:
			cty := "%llgo2.complex128"
			ety := "double"
			if lty == "%llgo2.complex64" {
				cty = "%llgo2.complex64"
				ety = "float"
			}
			re, im := 0.0, 0.0
			if comma := strings.IndexByte(v.AuxSym, ','); comma >= 0 {
				re, _ = strconv.ParseFloat(v.AuxSym[:comma], 64)
				im, _ = strconv.ParseFloat(v.AuxSym[comma+1:], 64)
			}
			t1 := fe.nextTmp()
			fmt.Fprintf(&buf, "  %s = insertvalue %s undef, %s %s, 0\n", t1, cty, ety, formatFloatHex(ety, re))
			fmt.Fprintf(&buf, "  %s = insertvalue %s %s, %s %s, 1\n", dst, cty, t1, ety, formatFloatHex(ety, im))

		case mir.OpAlloc:
			aty := lty
			if aty == "void" {
				aty = fe.e.tp.wordTy
			}
			var align int64
			if v.AuxInt < 0 {
				al := -v.AuxInt
				if al > 0 && (al&(al-1)) == 0 {
					align = al
				}
			}
			if align > 0 {
				fe.entryAllocas = append(fe.entryAllocas, fmt.Sprintf("  %s = alloca %s, align %d\n", dst, aty, align))
			} else {
				fe.entryAllocas = append(fe.entryAllocas, fmt.Sprintf("  %s = alloca %s\n", dst, aty))
			}
			if (v.Flags & mir.FlagNoZeroInit) == 0 {
				sz := fe.e.layoutOf(v.Type).size
				if sz > 64 {
					fe.e.ensureIntrinsicDecl("llvm.memset.p0.i64", "declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)")
					fe.entryInits = append(fe.entryInits, fmt.Sprintf("  call void @llvm.memset.p0.i64(ptr %s, i8 0, i64 %d, i1 false)\n", dst, sz))
				} else {
					fe.entryInits = append(fe.entryInits, fmt.Sprintf("  store %s %s, ptr %s\n", aty, llvmZeroLit(aty), dst))
				}
			}

		case mir.OpGlobalAddr:
			if v.AuxInt != 0 {
				fe.e.ensureSymDeclaredForAddr(v.AuxSym, lty)
				fmt.Fprintf(&buf, "  %s = getelementptr inbounds i8, ptr @%s, i64 %d\n", dst, quoteSym(v.AuxSym), v.AuxInt)
			}

		case mir.OpFieldAddr:
			if len(args) >= 1 {
				base := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				if strings.HasPrefix(lty, "{") || strings.HasPrefix(lty, "%llgo2.") {
					fmt.Fprintf(&buf, "  %s = getelementptr inbounds %s, ptr %s, i32 0, i32 %d\n", dst, lty, base, v.AuxInt)
				} else if strings.HasPrefix(lty, "[") {
					fmt.Fprintf(&buf, "  %s = getelementptr inbounds %s, ptr %s, i32 0, %s %d\n", dst, lty, base, fe.e.tp.wordTy, v.AuxInt)
				} else {
					fmt.Fprintf(&buf, "  %s = getelementptr i8, ptr %s, i32 0\n", dst, base)
				}
			}

		case mir.OpPtrIndex:
			if len(args) >= 2 {
				base := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				idx := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], fe.e.tp.wordTy, fe.isUnsigned(fe.fn.Values[args[1]].Type), false)
				switch v.AuxInt {
				case 1:
					fmt.Fprintf(&buf, "  %s = getelementptr i8, ptr %s, %s %s\n", dst, base, fe.e.tp.wordTy, idx)
				case 2:
					fmt.Fprintf(&buf, "  %s = getelementptr inbounds i8, ptr %s, %s %s\n", dst, base, fe.e.tp.wordTy, idx)
				default:
					gepTy := lty
					if gepTy == "void" || gepTy == "" {
						gepTy = "i8"
					}
					fmt.Fprintf(&buf, "  %s = getelementptr inbounds %s, ptr %s, %s %s\n", dst, gepTy, base, fe.e.tp.wordTy, idx)
				}
			}

		case mir.OpFieldExtract, mir.OpExtractTuple:
			if len(args) >= 1 && lty != "void" {
				srcTy := fe.valTy[args[0]]
				fmt.Fprintf(&buf, "  %s = extractvalue %s %s, %d\n", dst, srcTy, fe.valRef[args[0]], v.AuxInt)
			}

		case mir.OpPackTuple:
			if len(args) > 0 {
				aggTy := lty
				td := fe.typeDesc(v.Type)
				var elemTys []string
				if td != nil && (strings.HasPrefix(aggTy, "{") || strings.HasPrefix(aggTy, "[") || strings.HasPrefix(aggTy, "%llgo2.")) {
					elemTys = make([]string, len(args))
					for k, a := range args {
						var elemTy string
						switch td.Kind {
						case hir.TypeString, hir.TypeSlice:
							if k == 0 {
								elemTy = "ptr"
							} else {
								elemTy = fe.e.tp.wordTy
							}
						case hir.TypeInterface:
							elemTy = "ptr"
						case hir.TypeComplex64:
							elemTy = "float"
						case hir.TypeComplex128:
							elemTy = "double"
						case hir.TypeArray:
							elemTy = fe.e.llType(td.Elem)
						case hir.TypeStruct, hir.TypeTuple:
							if k < len(td.Fields) {
								elemTy = fe.e.llType(td.Fields[k].Type)
							}
						}
						if elemTy == "" || elemTy == "void" {
							elemTy = fe.valTy[a]
						}
						elemTys[k] = elemTy
					}
				} else {
					elemTys = make([]string, len(args))
					for k, a := range args {
						et := fe.valTy[a]
						if et == "" || et == "void" {
							et = fe.e.tp.wordTy
						}
						elemTys[k] = et
					}
					aggTy = "{ " + strings.Join(elemTys, ", ") + " }"
				}
				fe.valTy[vid] = aggTy
				cur := "undef"
				for k, a := range args {
					elemTy := elemTys[k]
					av := fe.coerce(fe.valRef[a], fe.valTy[a], elemTy, fe.isUnsigned(fe.fn.Values[a].Type), false)
					outRef := dst
					if k+1 < len(args) {
						outRef = fe.nextTmp()
					}
					fmt.Fprintf(&buf, "  %s = insertvalue %s %s, %s %s, %d\n", outRef, aggTy, cur, elemTy, av, k)
					cur = outRef
				}
			}

		case mir.OpSelect:
			if len(args) >= 3 && lty != "void" {
				c := fe.coerceCond(args[0])
				tv := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], lty, fe.isUnsigned(fe.fn.Values[args[1]].Type), fe.isUnsigned(v.Type))
				fv := fe.coerce(fe.valRef[args[2]], fe.valTy[args[2]], lty, fe.isUnsigned(fe.fn.Values[args[2]].Type), fe.isUnsigned(v.Type))
				fmt.Fprintf(&buf, "  %s = select i1 %s, %s %s, %s %s\n", dst, c, lty, tv, lty, fv)
			}

		case mir.OpLoad:
			loadTy := lty
			if v.Type == 0 || loadTy == "void" {
				loadTy = fe.e.tp.wordTy
			}
			if loadTy != "void" && len(args) >= 1 {
				ptr := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				vol := ""
				if (v.Flags & mir.FlagVolatile) != 0 {
					isIntDefer := fe.fn.Values[args[0]].Op == mir.OpAlloc && strings.HasPrefix(fe.fn.Values[args[0]].AuxSym, ".defer_")
					if !fe.hasDwarfEH || !isIntDefer {
						vol = "volatile "
					}
				}
				fmt.Fprintf(&buf, "  %s = load %s%s, ptr %s\n", dst, vol, loadTy, ptr)
			}

		case mir.OpStore, mir.OpWriteBarrier:
			if len(args) >= 2 {
				ptr := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				valTid := fe.fn.Values[args[1]].Type
				vty := fe.valTy[args[1]]
				if vty == "" || vty == "void" {
					continue
				}
				val := fe.valRef[args[1]]
				if fe.fn.Values[args[0]].Op == mir.OpAlloc {
					allocTy := fe.e.llType(fe.fn.Values[args[0]].Type)
					if allocTy != "" && allocTy != "void" && allocTy != vty && canScalarCoerce(vty, allocTy) {
						val = fe.coerce(val, vty, allocTy, fe.isUnsigned(valTid), fe.isUnsigned(fe.fn.Values[args[0]].Type))
						vty = allocTy
					}
				}
				isWB := v.Op == mir.OpWriteBarrier && fe.e.tp.isNativeGoGC && !fe.isLocalAddr(args[0])
				if isWB {
					fe.emitWBBeforeStore(ptr, val, vty, valTid)
				}
				vol := ""
				if (v.Flags & mir.FlagVolatile) != 0 {
					isIntDefer := fe.fn.Values[args[0]].Op == mir.OpAlloc && strings.HasPrefix(fe.fn.Values[args[0]].AuxSym, ".defer_")
					if !fe.hasDwarfEH || !isIntDefer {
						vol = "volatile "
					}
				}
				fmt.Fprintf(&buf, "  store %s%s %s, ptr %s\n", vol, vty, val, ptr)
			}

		case mir.OpConvert:
			if len(args) >= 1 && lty != "void" {
				srcTid := fe.fn.Values[args[0]].Type
				srcTy := fe.valTy[args[0]]
				srcVal := fe.valRef[args[0]]
				if srcTy == lty {
					fe.valRef[vid] = srcVal
				} else {
					emitLLVMConvert(&buf, dst, srcTy, lty, srcVal, fe.isUnsigned(srcTid), fe.isUnsigned(v.Type))
				}
			}

		case mir.OpAdd, mir.OpSub, mir.OpMul, mir.OpDiv, mir.OpRem,
			mir.OpBitAnd, mir.OpBitOr, mir.OpBitXor, mir.OpShl, mir.OpShr:
			fe.emitBinOp(vid, v, args, lty, dst)

		case mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq:
			if len(args) >= 2 {
				opTy := fe.valTy[args[0]]
				if opTy == "" || opTy == "void" {
					opTy = fe.e.tp.wordTy
				}
				lhs := fe.valRef[args[0]]
				rhs := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], opTy, fe.isUnsigned(fe.fn.Values[args[1]].Type), fe.isUnsigned(fe.fn.Values[args[0]].Type))
				isFP := opTy == "float" || opTy == "double"
				pred := mapLLVMCmpPred(v.Op, isFP, fe.isUnsigned(fe.fn.Values[args[0]].Type))
				if isFP {
					fmt.Fprintf(&buf, "  %s = fcmp %s %s %s, %s\n", dst, pred, opTy, lhs, rhs)
				} else {
					fmt.Fprintf(&buf, "  %s = icmp %s %s %s, %s\n", dst, pred, opTy, lhs, rhs)
				}
			}

		case mir.OpNeg:
			if len(args) >= 1 {
				x := fe.valRef[args[0]]
				if lty == "float" || lty == "double" {
					fmt.Fprintf(&buf, "  %s = fneg %s %s\n", dst, lty, x)
				} else {
					fmt.Fprintf(&buf, "  %s = sub %s 0, %s\n", dst, lty, x)
				}
			}

		case mir.OpNot:
			if len(args) >= 1 {
				c := fe.coerceCond(args[0])
				fmt.Fprintf(&buf, "  %s = xor i1 %s, true\n", dst, c)
			}

		case mir.OpPreemptCheck:
			fe.emitPreemptCheck(v)

		case mir.OpGoSpawn:
			if len(args) >= 3 {
				fv := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				env := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "ptr", true, true)
				fnPtr := fe.nextTmp()
				fmt.Fprintf(&buf, "  %s = load ptr, ptr %s\n", fnPtr, fv)
				fe.emitCallOrInvoke(fe.e.getOrDeclareRuntime("__llgo2_g_spawn"), []string{"ptr " + fnPtr, "ptr " + env}, "")
			}

		case mir.OpIntrinsic:
			fe.emitIntrinsic(vid, v, args, lty, dst)

		case mir.OpCall, mir.OpForeignCall:
			fe.emitDirectCall(vid, v, args, lty, dst)

		case mir.OpCallClosure:
			fe.emitIndirectCall(vid, v, args, lty, dst, true)

		case mir.OpCallIndirect:
			fe.emitIndirectCall(vid, v, args, lty, dst, false)
		}
	}

	// Emit block terminator.
	switch b.Term {
	case mir.TermJump:
		fmt.Fprintf(&buf, "  br label %%b%d\n", b.Succs[0])
	case mir.TermBranch:
		c := fe.coerceCond(b.Cond)
		fmt.Fprintf(&buf, "  br i1 %s, label %%b%d, label %%b%d\n", c, b.Succs[0], b.Succs[1])
	case mir.TermReturn:
		if fe.fp.goSRet {
			if b.RetVal != mir.NoValue {
				rv := fe.coerce(fe.valRef[b.RetVal], fe.valTy[b.RetVal], fe.fp.origRetTy, fe.isUnsigned(fe.fn.Values[b.RetVal].Type), false)
				fmt.Fprintf(&buf, "  store %s %s, ptr %%p0\n", fe.fp.origRetTy, rv)
			} else {
				fmt.Fprintf(&buf, "  store %s %s, ptr %%p0\n", fe.fp.origRetTy, llvmZeroLit(fe.fp.origRetTy))
			}
			buf.WriteString("  ret void\n")
		} else if fe.fp.retTy == "void" {
			buf.WriteString("  ret void\n")
		} else if b.RetVal != mir.NoValue {
			rv := fe.coerce(fe.valRef[b.RetVal], fe.valTy[b.RetVal], fe.fp.retTy, fe.isUnsigned(fe.fn.Values[b.RetVal].Type), false)
			fmt.Fprintf(&buf, "  ret %s %s\n", fe.fp.retTy, rv)
		} else {
			fmt.Fprintf(&buf, "  ret %s %s\n", fe.fp.retTy, llvmZeroLit(fe.fp.retTy))
		}
	case mir.TermSwitch:
		sref := "0"
		sty := fe.e.tp.wordTy
		if b.Cond != mir.NoValue && int(b.Cond) < len(fe.valRef) {
			sref = fe.valRef[b.Cond]
			if isLLVMIntTy(fe.valTy[b.Cond]) {
				sty = fe.valTy[b.Cond]
			} else {
				sref = fe.coerce(sref, fe.valTy[b.Cond], sty, fe.isUnsigned(fe.fn.Values[b.Cond].Type), false)
			}
		}
		fmt.Fprintf(&buf, "  switch %s %s, label %%b%d [\n", sty, sref, b.Succs[0])
		seen := make(map[int64]bool, len(b.SwitchKeys))
		for k := 0; k < len(b.SwitchKeys) && k < len(b.SwitchTargets); k++ {
			kv := maskSwitchKeyToLLVMTy(b.SwitchKeys[k], sty)
			if seen[kv] {
				continue
			}
			seen[kv] = true
			fmt.Fprintf(&buf, "    %s %d, label %%b%d\n", sty, kv, b.SwitchTargets[k])
		}
		buf.WriteString("  ]\n")
	case mir.TermUnreachable:
		buf.WriteString("  unreachable\n")
	}

	fe.bodyByBlock[bi] = buf.String()
	fe.exitLabel[bi] = fe.curLbl
}

func (fe *funcEmitter) typeDesc(tid hir.TypeID) *hir.TypeDesc {
	if tid == 0 || int(tid) >= len(fe.e.unit.Types) {
		return nil
	}
	return &fe.e.unit.Types[tid]
}

func (fe *funcEmitter) isLocalAddr(vid mir.ValueID) bool {
	cur := vid
	for depth := 0; depth < 6 && int(cur) < len(fe.fn.Values); depth++ {
		v := &fe.fn.Values[cur]
		if v.Op == mir.OpAlloc {
			return true
		}
		if (v.Op == mir.OpFieldAddr || v.Op == mir.OpPtrIndex) && v.ArgLen >= 1 {
			cur = fe.fn.ValueArgs(cur)[0]
			continue
		}
		break
	}
	return false
}

func maskSwitchKeyToLLVMTy(k int64, sty string) int64 {
	switch sty {
	case "i1":
		return k & 1
	case "i8":
		return int64(int8(k))
	case "i16":
		return int64(int16(k))
	case "i32":
		return int64(int32(k))
	default:
		return k
	}
}

func (fe *funcEmitter) coerceCond(vid mir.ValueID) string {
	if vid == mir.NoValue || int(vid) >= len(fe.fn.Values) {
		return "false"
	}
	v := fe.valRef[vid]
	ty := fe.valTy[vid]
	if ty == "i1" {
		return v
	}
	if isLLVMIntTy(ty) {
		t := fe.nextTmp()
		fmt.Fprintf(fe.bodyBuf, "  %s = icmp ne %s %s, 0\n", t, ty, v)
		return t
	}
	return "false"
}

func (fe *funcEmitter) emitWBBeforeStore(dstPtr, newVal, vty string, valTid hir.TypeID) {
	if vty == "ptr" {
		fe.e.ensureExternGlobal("__llgo2_wb_enabled", "i32")
		wbFn := fe.e.getOrDeclareRuntime("__llgo2_gc_wb_ptr")
		fl := fe.nextTmp()
		on := fe.nextTmp()
		slowL := fe.nextLbl("wb.slow")
		contL := fe.nextLbl("wb.cont")
		fmt.Fprintf(fe.bodyBuf, "  %s = load i32, ptr @__llgo2_wb_enabled\n", fl)
		fmt.Fprintf(fe.bodyBuf, "  %s = icmp ne i32 %s, 0\n", on, fl)
		fmt.Fprintf(fe.bodyBuf, "  br i1 %s, label %%%s, label %%%s\n", on, slowL, contL)
		fmt.Fprintf(fe.bodyBuf, "%s:\n", slowL)
		fe.emitRawCall(wbFn, []string{"ptr " + dstPtr, "ptr " + newVal}, "")
		fmt.Fprintf(fe.bodyBuf, "  br label %%%s\n", contL)
		fmt.Fprintf(fe.bodyBuf, "%s:\n", contL)
		fe.curLbl = contL
		return
	}
	if valTid != 0 && int(valTid) < len(fe.e.unit.TypeGC) && fe.e.unit.TypeGC[valTid].PtrData > 0 {
		fe.emitWBRange(dstPtr, strconv.FormatInt(fe.e.layoutOf(valTid).size, 10))
	}
}

func (fe *funcEmitter) emitWBRange(dstPtr, byteLenI64 string) {
	if !fe.e.tp.isNativeGoGC {
		return
	}
	fe.e.ensureExternGlobal("__llgo2_wb_enabled", "i32")
	wbFn := fe.e.getOrDeclareRuntime("__llgo2_gc_wb_range")
	fl := fe.nextTmp()
	on := fe.nextTmp()
	slowL := fe.nextLbl("wbr.slow")
	contL := fe.nextLbl("wbr.cont")
	fmt.Fprintf(fe.bodyBuf, "  %s = load i32, ptr @__llgo2_wb_enabled\n", fl)
	fmt.Fprintf(fe.bodyBuf, "  %s = icmp ne i32 %s, 0\n", on, fl)
	fmt.Fprintf(fe.bodyBuf, "  br i1 %s, label %%%s, label %%%s\n", on, slowL, contL)
	fmt.Fprintf(fe.bodyBuf, "%s:\n", slowL)
	fe.emitRawCall(wbFn, []string{"ptr " + dstPtr, "i64 " + byteLenI64}, "")
	fmt.Fprintf(fe.bodyBuf, "  br label %%%s\n", contL)
	fmt.Fprintf(fe.bodyBuf, "%s:\n", contL)
	fe.curLbl = contL
}

func (fe *funcEmitter) emitPreemptCheck(v *mir.Value) {
	if fe.e.tp.isNativeGoGC {
		fe.e.ensureExternGlobal("__llgo2_gc_stw_active", "i32")
		spFn := fe.e.getOrDeclareRuntime("__llgo2_gc_safepoint")
		fl := fe.nextTmp()
		cmp := fe.nextTmp()
		yL := fe.nextLbl("preempt.yield")
		cL := fe.nextLbl("preempt.cont")
		fmt.Fprintf(fe.bodyBuf, "  %s = load atomic i32, ptr @__llgo2_gc_stw_active monotonic, align 4\n", fl)
		fmt.Fprintf(fe.bodyBuf, "  %s = icmp ne i32 %s, 0\n", cmp, fl)
		fmt.Fprintf(fe.bodyBuf, "  br i1 %s, label %%%s, label %%%s\n", cmp, yL, cL)
		fmt.Fprintf(fe.bodyBuf, "%s:\n", yL)
		fe.emitRawCall(spFn, nil, "")
		fmt.Fprintf(fe.bodyBuf, "  br label %%%s\n", cL)
		fmt.Fprintf(fe.bodyBuf, "%s:\n", cL)
		fe.curLbl = cL
	} else {
		fe.e.ensureExternGlobal("__llgo2_preempt_flag", "i32")
		yFn := fe.e.getOrDeclareRuntime("__llgo2_yield")
		fl := fe.nextTmp()
		cmp := fe.nextTmp()
		yL := fe.nextLbl("preempt.yield")
		cL := fe.nextLbl("preempt.cont")
		fmt.Fprintf(fe.bodyBuf, "  %s = load volatile i32, ptr @__llgo2_preempt_flag\n", fl)
		fmt.Fprintf(fe.bodyBuf, "  %s = icmp ne i32 %s, 0\n", cmp, fl)
		fmt.Fprintf(fe.bodyBuf, "  br i1 %s, label %%%s, label %%%s\n", cmp, yL, cL)
		fmt.Fprintf(fe.bodyBuf, "%s:\n", yL)
		fe.emitRawCall(yFn, nil, "")
		fmt.Fprintf(fe.bodyBuf, "  br label %%%s\n", cL)
		fmt.Fprintf(fe.bodyBuf, "%s:\n", cL)
		fe.curLbl = cL
	}
}

func (fe *funcEmitter) emitBinOp(vid mir.ValueID, v *mir.Value, args []mir.ValueID, lty, dst string) {
	if len(args) < 2 {
		return
	}
	if lty == "" || lty == "void" {
		lty = fe.e.tp.wordTy
	}
	lhs := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], lty, fe.isUnsigned(fe.fn.Values[args[0]].Type), fe.isUnsigned(v.Type))
	rhs := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], lty, fe.isUnsigned(fe.fn.Values[args[1]].Type), fe.isUnsigned(v.Type))
	isFP := lty == "float" || lty == "double"
	isUns := fe.isUnsigned(v.Type)
	opStr := mapLLVMBinOp(v.Op, isFP, isUns)
	fmt.Fprintf(fe.bodyBuf, "  %s = %s %s %s, %s\n", dst, opStr, lty, lhs, rhs)
}

func (fe *funcEmitter) emitIntrinsic(vid mir.ValueID, v *mir.Value, args []mir.ValueID, lty, dst string) {
	nArgs := len(args)
	if nArgs > 0 {
		nArgs--
	}
	if v.AuxInt == -1 {
		switch v.AuxSym {
		case "llgo2.memcpy":
			if nArgs >= 3 {
				fe.e.ensureIntrinsicDecl("llvm.memcpy.p0.p0.i64", "declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg)")
				d := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				s := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "ptr", true, true)
				n := fe.coerce(fe.valRef[args[2]], fe.valTy[args[2]], "i64", false, false)
				fmt.Fprintf(fe.bodyBuf, "  call void @llvm.memcpy.p0.p0.i64(ptr %s, ptr %s, i64 %s, i1 false)\n", d, s, n)
			}
		case "llgo2.memmove":
			if nArgs >= 3 {
				fe.e.ensureIntrinsicDecl("llvm.memmove.p0.p0.i64", "declare void @llvm.memmove.p0.p0.i64(ptr nocapture writeonly, ptr nocapture readonly, i64, i1 immarg)")
				d := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				s := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "ptr", true, true)
				n := fe.coerce(fe.valRef[args[2]], fe.valTy[args[2]], "i64", false, false)
				fmt.Fprintf(fe.bodyBuf, "  call void @llvm.memmove.p0.p0.i64(ptr %s, ptr %s, i64 %s, i1 false)\n", d, s, n)
			}
		case "llgo2.memzero":
			if nArgs >= 2 {
				fe.e.ensureIntrinsicDecl("llvm.memset.p0.i64", "declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)")
				d := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				n := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "i64", false, false)
				fmt.Fprintf(fe.bodyBuf, "  call void @llvm.memset.p0.i64(ptr %s, i8 0, i64 %s, i1 false)\n", d, n)
			}
		case "llgo2.wb_ptr":
			if nArgs >= 2 && fe.e.tp.isNativeGoGC {
				addr := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				nv := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "ptr", true, true)
				fe.emitWBBeforeStore(addr, nv, "ptr", 0)
			}
		case "llgo2.wb_memmove":
			if nArgs >= 3 {
				fe.e.ensureIntrinsicDecl("llvm.memmove.p0.p0.i64", "declare void @llvm.memmove.p0.p0.i64(ptr nocapture writeonly, ptr nocapture readonly, i64, i1 immarg)")
				d := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				s := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "ptr", true, true)
				n := fe.coerce(fe.valRef[args[2]], fe.valTy[args[2]], "i64", false, false)
				fe.emitWBRange(d, n)
				fmt.Fprintf(fe.bodyBuf, "  call void @llvm.memmove.p0.p0.i64(ptr %s, ptr %s, i64 %s, i1 false)\n", d, s, n)
			}
		case "llgo2.wb_memzero":
			if nArgs >= 2 {
				fe.e.ensureIntrinsicDecl("llvm.memset.p0.i64", "declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)")
				d := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				n := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "i64", false, false)
				fe.emitWBRange(d, n)
				fmt.Fprintf(fe.bodyBuf, "  call void @llvm.memset.p0.i64(ptr %s, i8 0, i64 %s, i1 false)\n", d, n)
			}
		case "llgo2.assume":
			if nArgs >= 1 {
				fe.e.ensureIntrinsicDecl("llvm.assume", "declare void @llvm.assume(i1)")
				c := fe.coerceCond(args[0])
				fmt.Fprintf(fe.bodyBuf, "  call void @llvm.assume(i1 %s)\n", c)
			}
		case "llgo2.store_zero64", "llgo2.store_zero128":
			if nArgs >= 1 {
				d := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				zTy := "i64"
				if v.AuxSym == "llgo2.store_zero128" {
					zTy = "i128"
				}
				fmt.Fprintf(fe.bodyBuf, "  store %s 0, ptr %s, align 1\n", zTy, d)
			}
		case "llgo2.atomic_load_ptr_acq":
			if nArgs >= 1 {
				addr := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				if fe.e.tp.isWasm || fe.e.tp.isEmbedded {
					fmt.Fprintf(fe.bodyBuf, "  %s = load ptr, ptr %s, align %d\n", dst, addr, fe.e.tp.ptrSize)
				} else {
					fmt.Fprintf(fe.bodyBuf, "  %s = load atomic ptr, ptr %s acquire, align %d\n", dst, addr, fe.e.tp.ptrSize)
				}
			}
		case "llgo2.memcmp":
			if nArgs >= 3 {
				a := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				b := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "ptr", true, true)
				n := fe.coerce(fe.valRef[args[2]], fe.valTy[args[2]], fe.e.tp.wordTy, false, false)
				fp := fe.e.getOrDeclareRuntime("memcmp")
				fe.emitRawCall(fp, []string{"ptr " + a, "ptr " + b, fe.e.tp.wordTy + " " + n}, dst)
			}
		case "llgo2.wymix":
			if nArgs >= 2 {
				x := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "i64", true, true)
				y := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "i64", true, true)
				x128, y128, prod, lo, hiShift, hi := fe.nextTmp(), fe.nextTmp(), fe.nextTmp(), fe.nextTmp(), fe.nextTmp(), fe.nextTmp()
				fmt.Fprintf(fe.bodyBuf, "  %s = zext i64 %s to i128\n", x128, x)
				fmt.Fprintf(fe.bodyBuf, "  %s = zext i64 %s to i128\n", y128, y)
				fmt.Fprintf(fe.bodyBuf, "  %s = mul i128 %s, %s\n", prod, x128, y128)
				fmt.Fprintf(fe.bodyBuf, "  %s = trunc i128 %s to i64\n", lo, prod)
				fmt.Fprintf(fe.bodyBuf, "  %s = lshr i128 %s, 64\n", hiShift, prod)
				fmt.Fprintf(fe.bodyBuf, "  %s = trunc i128 %s to i64\n", hi, hiShift)
				fmt.Fprintf(fe.bodyBuf, "  %s = xor i64 %s, %s\n", dst, lo, hi)
			}
		case "llgo2.frameaddress":
			fe.e.ensureIntrinsicDecl("llvm.frameaddress.p0", "declare ptr @llvm.frameaddress.p0(i32 immarg)")
			fmt.Fprintf(fe.bodyBuf, "  %s = call ptr @llvm.frameaddress.p0(i32 0)\n", dst)
		case "llgo2.tls_ptr":
			fe.emitRawCall(fe.e.getOrDeclareRuntime("__llgo2_tls_ptr"), nil, dst)
		default:
			if strings.HasPrefix(v.AuxSym, "llgo2.atomic.") {
				fe.emitCoreAtomicIntrinsic(vid, v.AuxSym, args[:nArgs], lty, dst)
			} else if strings.HasPrefix(v.AuxSym, "llvm.") {
				fe.emitPortableLLVMIntrinsic(vid, v.AuxSym, args[:nArgs], lty, dst)
			}
		}
		return
	}

	switch directive.BuiltinOp(v.AuxInt) {
	case directive.BuiltinFuncAddr, directive.BuiltinFuncPCABI0:
		if nArgs >= 1 {
			a0 := args[0]
			fv := fe.valRef[a0]
			td := fe.typeDesc(fe.fn.Values[a0].Type)
			isFuncVal := td != nil && td.Kind == hir.TypeSignature
			if !isFuncVal && td != nil && td.Kind == hir.TypeInterface {
				t := fe.nextTmp()
				fmt.Fprintf(fe.bodyBuf, "  %s = extractvalue %%llgo2.iface %s, 1\n", t, fv)
				fv = t
				isFuncVal = true
			}
			resPtr := fv
			if isFuncVal {
				nonNull := fe.nextTmp()
				ldL := fe.nextLbl("faddr.ld")
				joinL := fe.nextLbl("faddr.join")
				preL := fe.curLbl
				loaded := fe.nextTmp()
				phiR := fe.nextTmp()
				fmt.Fprintf(fe.bodyBuf, "  %s = icmp ne ptr %s, null\n", nonNull, fv)
				fmt.Fprintf(fe.bodyBuf, "  br i1 %s, label %%%s, label %%%s\n", nonNull, ldL, joinL)
				fmt.Fprintf(fe.bodyBuf, "%s:\n", ldL)
				fmt.Fprintf(fe.bodyBuf, "  %s = load ptr, ptr %s\n", loaded, fv)
				fmt.Fprintf(fe.bodyBuf, "  br label %%%s\n", joinL)
				fmt.Fprintf(fe.bodyBuf, "%s:\n", joinL)
				fmt.Fprintf(fe.bodyBuf, "  %s = phi ptr [ null, %%%s ], [ %s, %%%s ]\n", phiR, preL, loaded, ldL)
				fe.curLbl = joinL
				resPtr = phiR
			}
			fe.valRef[vid] = fe.coerce(resPtr, "ptr", lty, true, true)
		}
	case directive.BuiltinInternalKeepAlive:
		if nArgs >= 1 {
			ty := fe.valTy[args[0]]
			if ty == "ptr" || isLLVMIntTy(ty) {
				fmt.Fprintf(fe.bodyBuf, "  call void asm sideeffect \"\", \"r,~{memory}\"(%s %s)\n", ty, fe.valRef[args[0]])
			}
		}
	}
}

func isIntLLType(ty string) bool {
	return len(ty) >= 2 && ty[0] == 'i' && ty[1] >= '1' && ty[1] <= '9'
}

func llvmIntrTypeSuffix(ty string) string {
	switch ty {
	case "float":
		return "f32"
	case "double":
		return "f64"
	case "ptr":
		return "p0"
	default:
		return ty
	}
}

func (fe *funcEmitter) emitPortableLLVMIntrinsic(vid mir.ValueID, sym string, args []mir.ValueID, lty, dst string) {
	isMem := func(pfx string) bool {
		return sym == pfx || (len(sym) > len(pfx) && strings.HasPrefix(sym, pfx) && sym[len(pfx)] == '.')
	}
	if len(args) >= 3 && (isMem("llvm.memset") || isMem("llvm.memmove") || isMem("llvm.memcpy")) {
		d := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
		n := fe.coerce(fe.valRef[args[2]], fe.valTy[args[2]], "i64", false, false)
		vol := "false"
		if len(args) >= 4 && fe.fn.Values[args[3]].Op == mir.OpConstBool && fe.fn.Values[args[3]].AuxInt != 0 {
			vol = "true"
		}
		switch {
		case isMem("llvm.memset"):
			fe.e.ensureIntrinsicDecl("llvm.memset.p0.i64", "declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)")
			val := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "i8", true, true)
			fmt.Fprintf(fe.bodyBuf, "  call void @llvm.memset.p0.i64(ptr %s, i8 %s, i64 %s, i1 %s)\n", d, val, n, vol)
		case isMem("llvm.memmove"):
			fe.e.ensureIntrinsicDecl("llvm.memmove.p0.p0.i64", "declare void @llvm.memmove.p0.p0.i64(ptr nocapture writeonly, ptr nocapture readonly, i64, i1 immarg)")
			s := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "ptr", true, true)
			fmt.Fprintf(fe.bodyBuf, "  call void @llvm.memmove.p0.p0.i64(ptr %s, ptr %s, i64 %s, i1 %s)\n", d, s, n, vol)
		default:
			fe.e.ensureIntrinsicDecl("llvm.memcpy.p0.p0.i64", "declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg)")
			s := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "ptr", true, true)
			fmt.Fprintf(fe.bodyBuf, "  call void @llvm.memcpy.p0.p0.i64(ptr %s, ptr %s, i64 %s, i1 %s)\n", d, s, n, vol)
		}
		return
	}

	intrName := sym
	var paramTys []string
	var callArgs []string
	callRetTy := lty
	switch sym {
	case "llvm.sqrt", "llvm.fabs", "llvm.floor", "llvm.ceil", "llvm.trunc",
		"llvm.rint", "llvm.bswap", "llvm.bitreverse":
		intrName = sym + "." + llvmIntrTypeSuffix(lty)
		if len(args) >= 1 {
			av := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], lty, fe.isUnsigned(fe.fn.Values[args[0]].Type), false)
			paramTys = []string{lty}
			callArgs = []string{lty + " " + av}
		}
	case "llvm.ctpop":
		opTy := lty
		if len(args) >= 1 && isIntLLType(fe.valTy[args[0]]) {
			opTy = fe.valTy[args[0]]
		}
		intrName = sym + "." + llvmIntrTypeSuffix(opTy)
		callRetTy = opTy
		if len(args) >= 1 {
			av := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], opTy, true, true)
			paramTys = []string{opTy}
			callArgs = []string{opTy + " " + av}
		}
	case "llvm.minimum", "llvm.maximum", "llvm.minnum", "llvm.maxnum", "llvm.copysign":
		intrName = sym + "." + llvmIntrTypeSuffix(lty)
		if len(args) >= 2 {
			a0 := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], lty, false, false)
			a1 := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], lty, false, false)
			paramTys = []string{lty, lty}
			callArgs = []string{lty + " " + a0, lty + " " + a1}
		}
	case "llvm.fma":
		intrName = sym + "." + llvmIntrTypeSuffix(lty)
		if len(args) >= 3 {
			a0 := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], lty, false, false)
			a1 := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], lty, false, false)
			a2 := fe.coerce(fe.valRef[args[2]], fe.valTy[args[2]], lty, false, false)
			paramTys = []string{lty, lty, lty}
			callArgs = []string{lty + " " + a0, lty + " " + a1, lty + " " + a2}
		}
	case "llvm.ctlz", "llvm.cttz":
		opTy := lty
		if len(args) >= 1 && isIntLLType(fe.valTy[args[0]]) {
			opTy = fe.valTy[args[0]]
		}
		intrName = sym + "." + llvmIntrTypeSuffix(opTy)
		callRetTy = opTy
		if len(args) >= 1 {
			a0 := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], opTy, true, true)
			paramTys = []string{opTy, "i1"}
			callArgs = []string{opTy + " " + a0, "i1 false"}
		}
	default:
		for _, aid := range args {
			aty := fe.valTy[aid]
			if aty == "" || aty == "void" {
				aty = fe.e.tp.wordTy
			}
			paramTys = append(paramTys, aty)
			callArgs = append(callArgs, aty+" "+fe.valRef[aid])
		}
	}
	retTy := callRetTy
	if retTy == "" {
		retTy = "void"
	}
	fe.e.ensureIntrinsicDecl(intrName, fmt.Sprintf("declare %s @%s(%s)", retTy, intrName, strings.Join(paramTys, ", ")))
	if retTy != "void" {
		if lty != "" && lty != "void" && retTy != lty {
			tmp := fe.nextTmp()
			fmt.Fprintf(fe.bodyBuf, "  %s = call %s @%s(%s)\n", tmp, retTy, intrName, strings.Join(callArgs, ", "))
			coerced := fe.coerce(tmp, retTy, lty, true, true)
			fe.valRef[vid] = coerced
			return
		}
		fmt.Fprintf(fe.bodyBuf, "  %s = call %s @%s(%s)\n", dst, retTy, intrName, strings.Join(callArgs, ", "))
	} else {
		fmt.Fprintf(fe.bodyBuf, "  call void @%s(%s)\n", intrName, strings.Join(callArgs, ", "))
	}
}

func (fe *funcEmitter) emitDirectCall(vid mir.ValueID, v *mir.Value, args []mir.ValueID, lty, dst string) {
	nCallArgs := len(args)
	if nCallArgs > 0 {
		nCallArgs-- // drop trailing Mem token
	}
	sym := v.AuxSym
	if sym == "" {
		fe.emitCallOrInvoke(fe.e.getOrDeclareRuntime("__llgo2_panic_nil"), nil, "")
		return
	}

	if sym == "__llgo2_tsan_acquire" || sym == "__llgo2_tsan_release" {
		return
	}
	if v.Op == mir.OpForeignCall {
		switch sym {
		case "__llgo2_coro_get_susp":
			tls := fe.nextTmp()
			fe.emitRawCall(fe.e.getOrDeclareRuntime("__llgo2_tls_ptr"), nil, tls)
			slot := fe.nextTmp()
			fmt.Fprintf(fe.bodyBuf, "  %s = getelementptr inbounds i8, ptr %s, i64 8\n", slot, tls)
			fmt.Fprintf(fe.bodyBuf, "  %s = load ptr, ptr %s\n", dst, slot)
			return
		case "__llgo2_coro_set_susp":
			if nCallArgs >= 1 {
				tls := fe.nextTmp()
				fe.emitRawCall(fe.e.getOrDeclareRuntime("__llgo2_tls_ptr"), nil, tls)
				slot := fe.nextTmp()
				fmt.Fprintf(fe.bodyBuf, "  %s = getelementptr inbounds i8, ptr %s, i64 8\n", slot, tls)
				p := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				fmt.Fprintf(fe.bodyBuf, "  store ptr %s, ptr %s\n", p, slot)
			}
			return
		case "__llgo2_dstack_push":
			if nCallArgs >= 2 {
				tls := fe.nextTmp()
				fe.emitRawCall(fe.e.getOrDeclareRuntime("__llgo2_tls_ptr"), nil, tls)
				pay := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "i64", true, true)
				bm := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "i64", true, true)
				fe.emitRawCall(fe.e.getOrDeclareRuntime("__llgo2_dstack_push_slow"), []string{"ptr " + tls, "i64 " + pay, "i64 " + bm}, dst)
			}
			return
		case "__llgo2_dstack_pop":
			if nCallArgs >= 1 {
				tls := fe.nextTmp()
				fe.emitRawCall(fe.e.getOrDeclareRuntime("__llgo2_tls_ptr"), nil, tls)
				frameP := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				fe.emitRawCall(fe.e.getOrDeclareRuntime("__llgo2_dstack_pop_slow"), []string{"ptr " + tls, "ptr " + frameP}, "")
			}
			return
		case "__llgo2_dstack_get_top":
			tls := fe.nextTmp()
			fe.emitRawCall(fe.e.getOrDeclareRuntime("__llgo2_tls_ptr"), nil, tls)
			slot := fe.nextTmp()
			fmt.Fprintf(fe.bodyBuf, "  %s = getelementptr inbounds i8, ptr %s, i64 72\n", slot, tls)
			fmt.Fprintf(fe.bodyBuf, "  %s = load ptr, ptr %s\n", dst, slot)
			return
		case "__llgo2_dstack_eh_anchor":
			if nCallArgs >= 1 {
				anchor := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
				if fe.ehCatchRef != "" {
					slot := fe.nextTmp()
					fmt.Fprintf(fe.bodyBuf, "  %s = getelementptr inbounds i8, ptr %s, i64 40\n", slot, fe.ehCatchRef)
					fmt.Fprintf(fe.bodyBuf, "  store ptr %s, ptr %s\n", anchor, slot)
				} else if fe.panicFrameRef != "" {
					slot := fe.nextTmp()
					fmt.Fprintf(fe.bodyBuf, "  %s = getelementptr inbounds i8, ptr %s, i64 16\n", slot, fe.panicFrameRef)
					fmt.Fprintf(fe.bodyBuf, "  store ptr %s, ptr %s\n", anchor, slot)
				}
			}
			return
		}
	}

	fp := fe.e.getOrDeclareRuntime(sym)
	if fp == nil {
		// Undeclared external symbol: synthesize prototype from call site.
		fp = &funcProto{sym: sym, retTy: lty, origRetTy: lty}
		for k := 0; k < nCallArgs; k++ {
			fp.paramTys = append(fp.paramTys, fe.valTy[args[k]])
			fp.paramAttrs = append(fp.paramAttrs, "")
			fp.goIndirectMask = append(fp.goIndirectMask, false)
		}
		fe.e.protos[sym] = fp
		if !fe.e.definedSyms[sym] && !fe.e.declaredSyms[sym] {
			fe.e.declaredSyms[sym] = true
			fe.e.extDecls = append(fe.e.extDecls, formatDeclareLine(fp))
		}
	}

	var callArgs []string
	var goSRetSlot string
	{
		paramOff := 0
		if fp.goSRet {
			paramOff = 1
			goSRetSlot = fe.entryAlloca(fp.origRetTy, 0)
			callArgs = append(callArgs, fmt.Sprintf("ptr %s %s", fp.paramAttrs[0], goSRetSlot))
		}
		for k := 0; k < nCallArgs && (fp.variadic || k+paramOff < len(fp.paramTys)); k++ {
			aid := args[k]
			pi := k + paramOff
			if pi < len(fp.paramTys) {
				av := fe.valRef[aid]
				aty := fe.valTy[aid]
				if v.Op == mir.OpForeignCall && fe.typeDesc(fe.fn.Values[aid].Type) != nil && fe.typeDesc(fe.fn.Values[aid].Type).Kind == hir.TypeSignature {
					raw := fe.nextTmp()
					fmt.Fprintf(fe.bodyBuf, "  %s = load ptr, ptr %s\n", raw, av)
					av = raw
					aty = "ptr"
				}
				if pi < len(fp.goIndirectMask) && fp.goIndirectMask[pi] {
					tmp := fe.entryAlloca(aty, 0)
					fmt.Fprintf(fe.bodyBuf, "  store %s %s, ptr %s\n", aty, av, tmp)
					callArgs = append(callArgs, "ptr "+tmp)
				} else {
					cv := fe.coerce(av, aty, fp.paramTys[pi], fe.isUnsigned(fe.fn.Values[aid].Type), false)
					attr := ""
					if pi < len(fp.paramAttrs) && fp.paramAttrs[pi] != "" {
						attr = fp.paramAttrs[pi] + " "
					}
					callArgs = append(callArgs, fmt.Sprintf("%s %s%s", fp.paramTys[pi], attr, cv))
				}
			} else {
				// C variadic argument promotion.
				av := fe.valRef[aid]
				aty := fe.valTy[aid]
				if aty == "float" {
					av = fe.coerce(av, "float", "double", false, false)
					aty = "double"
				} else if aty == "i1" || aty == "i8" || aty == "i16" {
					av = fe.coerce(av, aty, "i32", fe.isUnsigned(fe.fn.Values[aid].Type), false)
					aty = "i32"
				}
				callArgs = append(callArgs, fmt.Sprintf("%s %s", aty, av))
			}
		}
		for len(callArgs) < len(fp.paramTys) {
			pi := len(callArgs)
			callArgs = append(callArgs, fmt.Sprintf("%s %s", fp.paramTys[pi], llvmZeroLit(fp.paramTys[pi])))
		}
	}

	wrapC := v.Op == mir.OpForeignCall && (v.Flags&mir.FlagCWrapSafe) != 0
	if wrapC {
		fe.emitRawCall(fe.e.getOrDeclareRuntime("__llgo2_enter_c"), nil, "")
	}

	callDst := ""
	if goSRetSlot == "" && fp.retTy != "void" {
		if lty != "void" && lty != "" && lty != fp.retTy {
			callDst = fe.nextTmp()
		} else {
			callDst = dst
		}
	}
	fe.emitCallOrInvoke(fp, callArgs, callDst)

	if wrapC {
		fe.emitRawCall(fe.e.getOrDeclareRuntime("__llgo2_exit_c"), nil, "")
	}

	if goSRetSlot != "" {
		if lty != "void" && lty != "" {
			fmt.Fprintf(fe.bodyBuf, "  %s = load %s, ptr %s\n", dst, fp.origRetTy, goSRetSlot)
			fe.valTy[vid] = fp.origRetTy
		}
	} else if callDst == "" && lty != "void" && lty != "" {
		fe.valRef[vid] = llvmZeroLit(lty)
	} else if callDst != "" && callDst != dst && lty != "void" && lty != "" {
		fe.valRef[vid] = fe.coerce(callDst, fp.retTy, lty, false, fe.isUnsigned(v.Type))
	}
}

func (fe *funcEmitter) emitIndirectCall(vid mir.ValueID, v *mir.Value, args []mir.ValueID, lty, dst string, isClosure bool) {
	var fnPtr, leadPtr string
	userStart := 1
	if isClosure {
		if len(args) < 1 {
			return
		}
		fv := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
		fnPtr = fe.nextTmp()
		fmt.Fprintf(fe.bodyBuf, "  %s = load ptr, ptr %s\n", fnPtr, fv)
		leadPtr = fv
		userStart = 1
	} else {
		if len(args) < 2 {
			return
		}
		fnPtr = fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
		leadPtr = fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], "ptr", true, true)
		userStart = 2
	}

	// Build Go signature prototype from TypeSignature in v.AuxInt.
	sigTid := hir.TypeID(v.AuxInt)
	var paramTids, resTids []hir.TypeID
	if td := fe.typeDesc(sigTid); td != nil && td.Kind == hir.TypeSignature {
		for _, f := range td.Fields {
			if f.Offset == 0 {
				paramTids = append(paramTids, f.Type)
			} else {
				resTids = append(resTids, f.Type)
			}
		}
	}
	origRet := fe.e.declRetType(resTids)
	useSRet := fe.e.goResultsUseSRet(resTids)

	var ftParams []string
	var callArgs []string
	var sretSlot string
	if useSRet {
		sretSlot = fe.entryAlloca(origRet, 0)
		ftParams = append(ftParams, "ptr")
		callArgs = append(callArgs, fmt.Sprintf("ptr sret(%s) %s", origRet, sretSlot))
	}
	ftParams = append(ftParams, "ptr")
	if isClosure && fe.e.tp.useSwiftSelf {
		callArgs = append(callArgs, "ptr swiftself "+leadPtr)
	} else {
		callArgs = append(callArgs, "ptr "+leadPtr)
	}

	nUser := 0
	if len(args) > userStart+1 {
		nUser = len(args) - userStart - 1
	}
	for k := 0; k < len(paramTids); k++ {
		pt := paramTids[k]
		if fe.e.goTypeUsesIndirectParam(pt) {
			ftParams = append(ftParams, "ptr")
			pty := fe.e.llType(pt)
			tmp := fe.entryAlloca(pty, 0)
			if k < nUser {
				aid := args[userStart+k]
				av := fe.coerce(fe.valRef[aid], fe.valTy[aid], pty, fe.isUnsigned(fe.fn.Values[aid].Type), false)
				fmt.Fprintf(fe.bodyBuf, "  store %s %s, ptr %s\n", pty, av, tmp)
			} else {
				fmt.Fprintf(fe.bodyBuf, "  store %s %s, ptr %s\n", pty, llvmZeroLit(pty), tmp)
			}
			callArgs = append(callArgs, "ptr "+tmp)
		} else {
			pty := fe.e.llType(pt)
			ftParams = append(ftParams, pty)
			if k < nUser {
				aid := args[userStart+k]
				av := fe.coerce(fe.valRef[aid], fe.valTy[aid], pty, fe.isUnsigned(fe.fn.Values[aid].Type), false)
				callArgs = append(callArgs, fmt.Sprintf("%s %s", pty, av))
			} else {
				callArgs = append(callArgs, fmt.Sprintf("%s %s", pty, llvmZeroLit(pty)))
			}
		}
	}

	retTy := origRet
	if useSRet {
		retTy = "void"
	}
	callDst := ""
	if !useSRet && retTy != "void" {
		callDst = dst
	}
	fnSig := fmt.Sprintf("%s (%s)", retTy, strings.Join(ftParams, ", "))
	if fe.hasDwarfEH && !fe.prologueBlocks[fe.curBi] {
		contL := fe.nextLbl("eh.cont")
		if callDst != "" {
			fmt.Fprintf(fe.bodyBuf, "  %s = invoke %s %s(%s)\n          to label %%%s unwind label %%eh.lpad\n",
				callDst, fnSig, fnPtr, strings.Join(callArgs, ", "), contL)
		} else {
			fmt.Fprintf(fe.bodyBuf, "  invoke %s %s(%s)\n          to label %%%s unwind label %%eh.lpad\n",
				fnSig, fnPtr, strings.Join(callArgs, ", "), contL)
		}
		fmt.Fprintf(fe.bodyBuf, "%s:\n", contL)
		fe.curLbl = contL
	} else {
		if callDst != "" {
			fmt.Fprintf(fe.bodyBuf, "  %s = call %s %s(%s)\n", callDst, fnSig, fnPtr, strings.Join(callArgs, ", "))
		} else {
			fmt.Fprintf(fe.bodyBuf, "  call %s %s(%s)\n", fnSig, fnPtr, strings.Join(callArgs, ", "))
		}
	}

	if useSRet && lty != "void" && lty != "" {
		fmt.Fprintf(fe.bodyBuf, "  %s = load %s, ptr %s\n", dst, origRet, sretSlot)
		fe.valTy[vid] = origRet
	} else if !useSRet && callDst == "" && lty != "void" && lty != "" {
		fe.valRef[vid] = llvmZeroLit(lty)
	}
}

func (fe *funcEmitter) emitRawCall(fp *funcProto, args []string, dst string) {
	if fp == nil {
		return
	}
	cc := ""
	if fp.cc != "" {
		cc = fp.cc + " "
	}
	calleeSig := fp.retTy
	if fp.variadic {
		var pts []string
		pts = append(pts, fp.paramTys...)
		pts = append(pts, "...")
		calleeSig = fmt.Sprintf("%s (%s)", fp.retTy, strings.Join(pts, ", "))
	}
	if dst != "" && fp.retTy != "void" {
		fmt.Fprintf(fe.bodyBuf, "  %s = call %s%s @%s(%s)\n", dst, cc, calleeSig, quoteSym(fp.sym), strings.Join(args, ", "))
	} else {
		fmt.Fprintf(fe.bodyBuf, "  call %s%s @%s(%s)\n", cc, calleeSig, quoteSym(fp.sym), strings.Join(args, ", "))
	}
}

func (fe *funcEmitter) emitCallOrInvoke(fp *funcProto, args []string, dst string) {
	if fp == nil {
		return
	}
	if !fe.hasDwarfEH || fe.prologueBlocks[fe.curBi] || fp.noUnwind || isNoThrowRuntimeSym(fp.sym) {
		fe.emitRawCall(fp, args, dst)
		return
	}
	cc := ""
	if fp.cc != "" {
		cc = fp.cc + " "
	}
	calleeSig := fp.retTy
	if fp.variadic {
		var pts []string
		pts = append(pts, fp.paramTys...)
		pts = append(pts, "...")
		calleeSig = fmt.Sprintf("%s (%s)", fp.retTy, strings.Join(pts, ", "))
	}
	contL := fe.nextLbl("eh.cont")
	if dst != "" && fp.retTy != "void" {
		fmt.Fprintf(fe.bodyBuf, "  %s = invoke %s%s @%s(%s)\n          to label %%%s unwind label %%eh.lpad\n",
			dst, cc, calleeSig, quoteSym(fp.sym), strings.Join(args, ", "), contL)
	} else {
		fmt.Fprintf(fe.bodyBuf, "  invoke %s%s @%s(%s)\n          to label %%%s unwind label %%eh.lpad\n",
			cc, calleeSig, quoteSym(fp.sym), strings.Join(args, ", "), contL)
	}
	fmt.Fprintf(fe.bodyBuf, "%s:\n", contL)
	fe.curLbl = contL
}

func isNoThrowRuntimeSym(sym string) bool {
	return backend.IsNoThrowRuntimeSym(sym)
}

func mirRPOOrder(fn *mir.Func) []int {
	n := len(fn.Blocks)
	if n == 0 {
		return nil
	}
	vis := make([]bool, n)
	order := make([]int, 0, n)
	type frame struct {
		b   int
		idx int
	}
	stk := make([]frame, 0, n)
	vis[0] = true
	stk = append(stk, frame{b: 0, idx: 0})
	for len(stk) > 0 {
		top := &stk[len(stk)-1]
		succs := fn.Blocks[top.b].Succs
		if top.idx < len(succs) {
			si := int(succs[top.idx])
			top.idx++
			if si >= 0 && si < n && !vis[si] {
				vis[si] = true
				stk = append(stk, frame{b: si, idx: 0})
			}
		} else {
			order = append(order, top.b)
			stk = stk[:len(stk)-1]
		}
	}
	for i, j := 0, len(order)-1; i < j; i, j = i+1, j-1 {
		order[i], order[j] = order[j], order[i]
	}
	for bi := 0; bi < n; bi++ {
		if !vis[bi] {
			order = append(order, bi)
		}
	}
	return order
}

func isLinkOnceSym(name string) bool {
	return backend.IsLinkOnceSym(name)
}

func isLLVMIntTy(ty string) bool {
	_, ok := llvmIntBits(ty)
	return ok
}

func llvmZeroLit(ty string) string {
	switch ty {
	case "ptr":
		return "null"
	case "i1":
		return "false"
	case "float", "double":
		return "0.0"
	default:
		if isLLVMIntTy(ty) {
			return "0"
		}
		return "zeroinitializer"
	}
}

func canScalarCoerce(srcTy, dstTy string) bool {
	if srcTy == dstTy {
		return true
	}
	isScalar := func(t string) bool {
		return t == "ptr" || t == "float" || t == "double" || isLLVMIntTy(t)
	}
	return isScalar(srcTy) && isScalar(dstTy)
}

func emitLLVMConvert(sb *strings.Builder, dst, srcTy, dstTy, srcVal string, srcUns, dstUns bool) {
	if srcTy == dstTy {
		fmt.Fprintf(sb, "  %s = bitcast %s %s to %s\n", dst, srcTy, srcVal, dstTy)
		return
	}
	srcBits, srcInt := llvmIntBits(srcTy)
	dstBits, dstInt := llvmIntBits(dstTy)
	srcFP := srcTy == "float" || srcTy == "double"
	dstFP := dstTy == "float" || dstTy == "double"

	switch {
	case srcInt && dstInt:
		if srcBits < dstBits {
			if srcUns {
				fmt.Fprintf(sb, "  %s = zext %s %s to %s\n", dst, srcTy, srcVal, dstTy)
			} else {
				fmt.Fprintf(sb, "  %s = sext %s %s to %s\n", dst, srcTy, srcVal, dstTy)
			}
		} else {
			fmt.Fprintf(sb, "  %s = trunc %s %s to %s\n", dst, srcTy, srcVal, dstTy)
		}
	case srcFP && dstFP:
		if srcTy == "float" && dstTy == "double" {
			fmt.Fprintf(sb, "  %s = fpext float %s to double\n", dst, srcVal)
		} else {
			fmt.Fprintf(sb, "  %s = fptrunc double %s to float\n", dst, srcVal)
		}
	case srcInt && dstFP:
		if srcUns {
			fmt.Fprintf(sb, "  %s = uitofp %s %s to %s\n", dst, srcTy, srcVal, dstTy)
		} else {
			fmt.Fprintf(sb, "  %s = sitofp %s %s to %s\n", dst, srcTy, srcVal, dstTy)
		}
	case srcFP && dstInt:
		if dstUns {
			fmt.Fprintf(sb, "  %s = fptoui %s %s to %s\n", dst, srcTy, srcVal, dstTy)
		} else {
			fmt.Fprintf(sb, "  %s = fptosi %s %s to %s\n", dst, srcTy, srcVal, dstTy)
		}
	case srcTy == "ptr" && dstInt:
		fmt.Fprintf(sb, "  %s = ptrtoint ptr %s to %s\n", dst, srcVal, dstTy)
	case srcInt && dstTy == "ptr":
		fmt.Fprintf(sb, "  %s = inttoptr %s %s to ptr\n", dst, srcTy, srcVal)
	default:
		fmt.Fprintf(sb, "  %s = bitcast %s %s to %s\n", dst, srcTy, srcVal, dstTy)
	}
}

func llvmIntBits(ty string) (int, bool) {
	if len(ty) < 2 || ty[0] != 'i' {
		return 0, false
	}
	n, err := strconv.Atoi(ty[1:])
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func mapLLVMBinOp(op mir.Op, isFP, isUns bool) string {
	switch op {
	case mir.OpAdd:
		if isFP {
			return "fadd"
		}
		return "add"
	case mir.OpSub:
		if isFP {
			return "fsub"
		}
		return "sub"
	case mir.OpMul:
		if isFP {
			return "fmul"
		}
		return "mul"
	case mir.OpDiv:
		if isFP {
			return "fdiv"
		}
		if isUns {
			return "udiv"
		}
		return "sdiv"
	case mir.OpRem:
		if isFP {
			return "frem"
		}
		if isUns {
			return "urem"
		}
		return "srem"
	case mir.OpBitAnd:
		return "and"
	case mir.OpBitOr:
		return "or"
	case mir.OpBitXor:
		return "xor"
	case mir.OpShl:
		return "shl"
	case mir.OpShr:
		if isUns {
			return "lshr"
		}
		return "ashr"
	default:
		return "add"
	}
}

func mapLLVMCmpPred(op mir.Op, isFP, isUns bool) string {
	if isFP {
		switch op {
		case mir.OpCmpEq:
			return "oeq"
		case mir.OpCmpNeq:
			return "une"
		case mir.OpCmpLt:
			return "olt"
		case mir.OpCmpLeq:
			return "ole"
		case mir.OpCmpGt:
			return "ogt"
		case mir.OpCmpGeq:
			return "oge"
		}
	}
	switch op {
	case mir.OpCmpEq:
		return "eq"
	case mir.OpCmpNeq:
		return "ne"
	case mir.OpCmpLt:
		if isUns {
			return "ult"
		}
		return "slt"
	case mir.OpCmpLeq:
		if isUns {
			return "ule"
		}
		return "sle"
	case mir.OpCmpGt:
		if isUns {
			return "ugt"
		}
		return "sgt"
	case mir.OpCmpGeq:
		if isUns {
			return "uge"
		}
		return "sge"
	}
	return "eq"
}

// emitCoreAtomicIntrinsic emits LLVM IR for uniform Core-IR atomic intrinsics
// ("llgo2.atomic.<op>.<width>.<ord>") produced by mir/lower/lower_atomic.go.
func (fe *funcEmitter) emitCoreAtomicIntrinsic(vid mir.ValueID, sym string, args []mir.ValueID, lty, dst string) {
	parts := strings.Split(sym[len("llgo2.atomic."):], ".")
	if len(parts) != 3 || len(args) < 1 {
		return
	}
	kind, width, ord := parts[0], parts[1], parts[2]
	var valTy string
	var align int64
	switch width {
	case "8":
		valTy, align = "i8", 1
	case "32":
		valTy, align = "i32", 4
	case "64":
		valTy, align = "i64", 8
	case "word":
		valTy, align = fe.e.tp.wordTy, fe.e.tp.ptrSize
	case "ptr":
		valTy, align = "ptr", fe.e.tp.ptrSize
	default:
		return
	}
	var ordStr string
	switch ord {
	case "seqcst":
		ordStr = "seq_cst"
	case "acq":
		ordStr = "acquire"
	case "rel":
		ordStr = "release"
	case "mono":
		ordStr = "monotonic"
	default:
		ordStr = "seq_cst"
	}
	singleThreaded := fe.e.tp.isWasm || fe.e.tp.isEmbedded || fe.e.tp.wordSize < 8
	if singleThreaded && align > fe.e.tp.ptrSize {
		align = fe.e.tp.ptrSize
	}
	addr := fe.coerce(fe.valRef[args[0]], fe.valTy[args[0]], "ptr", true, true)
	dstUns := fe.isUnsigned(fe.fn.Values[vid].Type)

	assignRes := func(raw string) {
		if lty == "" || lty == "void" {
			return
		}
		if lty == "{}" {
			fe.valRef[vid] = "zeroinitializer"
			return
		}
		if rawTy := valTy; rawTy == lty {
			fe.valRef[vid] = raw
		} else {
			fe.valRef[vid] = fe.coerce(raw, rawTy, lty, dstUns, dstUns)
		}
	}

	switch kind {
	case "load":
		t := fe.nextTmp()
		if singleThreaded {
			fmt.Fprintf(fe.bodyBuf, "  %s = load %s, ptr %s, align %d\n", t, valTy, addr, align)
		} else {
			fmt.Fprintf(fe.bodyBuf, "  %s = load atomic %s, ptr %s %s, align %d\n", t, valTy, addr, ordStr, align)
		}
		assignRes(t)
	case "store":
		if len(args) < 2 {
			return
		}
		v := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], valTy, false, false)
		if singleThreaded {
			fmt.Fprintf(fe.bodyBuf, "  store %s %s, ptr %s, align %d\n", valTy, v, addr, align)
		} else {
			fmt.Fprintf(fe.bodyBuf, "  store atomic %s %s, ptr %s %s, align %d\n", valTy, v, addr, ordStr, align)
		}
	case "add":
		if len(args) < 2 {
			return
		}
		d := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], valTy, false, false)
		oldT, nv := fe.nextTmp(), fe.nextTmp()
		if singleThreaded {
			fmt.Fprintf(fe.bodyBuf, "  %s = load %s, ptr %s, align %d\n", oldT, valTy, addr, align)
			fmt.Fprintf(fe.bodyBuf, "  %s = add %s %s, %s\n", nv, valTy, oldT, d)
			fmt.Fprintf(fe.bodyBuf, "  store %s %s, ptr %s, align %d\n", valTy, nv, addr, align)
		} else {
			fmt.Fprintf(fe.bodyBuf, "  %s = atomicrmw add ptr %s, %s %s %s, align %d\n", oldT, addr, valTy, d, ordStr, align)
			fmt.Fprintf(fe.bodyBuf, "  %s = add %s %s, %s\n", nv, valTy, oldT, d)
		}
		assignRes(nv)
	case "xchg", "and", "or":
		if len(args) < 2 {
			return
		}
		v := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], valTy, false, false)
		oldT := fe.nextTmp()
		if singleThreaded {
			fmt.Fprintf(fe.bodyBuf, "  %s = load %s, ptr %s, align %d\n", oldT, valTy, addr, align)
			nv := v
			if kind == "and" || kind == "or" {
				nv = fe.nextTmp()
				fmt.Fprintf(fe.bodyBuf, "  %s = %s %s %s, %s\n", nv, kind, valTy, oldT, v)
			}
			fmt.Fprintf(fe.bodyBuf, "  store %s %s, ptr %s, align %d\n", valTy, nv, addr, align)
		} else {
			fmt.Fprintf(fe.bodyBuf, "  %s = atomicrmw %s ptr %s, %s %s %s, align %d\n", oldT, kind, addr, valTy, v, ordStr, align)
		}
		assignRes(oldT)
	case "cas":
		if len(args) < 3 {
			return
		}
		oldV := fe.coerce(fe.valRef[args[1]], fe.valTy[args[1]], valTy, false, false)
		newV := fe.coerce(fe.valRef[args[2]], fe.valTy[args[2]], valTy, false, false)
		if singleThreaded {
			curT, eqT, selT := fe.nextTmp(), fe.nextTmp(), fe.nextTmp()
			fmt.Fprintf(fe.bodyBuf, "  %s = load %s, ptr %s, align %d\n", curT, valTy, addr, align)
			fmt.Fprintf(fe.bodyBuf, "  %s = icmp eq %s %s, %s\n", eqT, valTy, curT, oldV)
			fmt.Fprintf(fe.bodyBuf, "  %s = select i1 %s, %s %s, %s %s\n", selT, eqT, valTy, newV, valTy, curT)
			fmt.Fprintf(fe.bodyBuf, "  store %s %s, ptr %s, align %d\n", valTy, selT, addr, align)
			if lty == "{}" {
				fe.valRef[vid] = "zeroinitializer"
			} else if lty != "" && lty != "void" {
				fe.valRef[vid] = fe.coerce(eqT, "i1", lty, true, true)
			}
		} else {
			cxT, eqT := fe.nextTmp(), fe.nextTmp()
			fmt.Fprintf(fe.bodyBuf, "  %s = cmpxchg ptr %s, %s %s, %s %s %s %s, align %d\n", cxT, addr, valTy, oldV, valTy, newV, ordStr, ordStr, align)
			fmt.Fprintf(fe.bodyBuf, "  %s = extractvalue { %s, i1 } %s, 1\n", eqT, valTy, cxT)
			if lty == "{}" {
				fe.valRef[vid] = "zeroinitializer"
			} else if lty != "" && lty != "void" {
				fe.valRef[vid] = fe.coerce(eqT, "i1", lty, true, true)
			}
		}
	}
}
