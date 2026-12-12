package lower

import (
	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

type specFieldKind uint8

const (
	skInt specFieldKind = iota
	skF32
	skF64
	skString
	skIface
)

type specField struct {
	kind         specFieldKind
	offset       int64
	size         int64
	isEmptyIface bool
}

func (b *rttiBuilder) classifyStructFields(stid hir.TypeID, forHash bool) (fields []specField, hasFloat, hasIface, ok bool) {
	if !b.ti.isNativeGoGC || b.ti.wordSize != 8 {
		return nil, false, false, false
	}
	if stid == 0 || int(stid) >= b.origTypesLen {
		return nil, false, false, false
	}
	td := &b.unit.Types[stid]
	if td.Kind != hir.TypeStruct || len(td.Fields) == 0 || len(td.Fields) > 12 {
		return nil, false, false, false
	}
	fields = make([]specField, 0, len(td.Fields))
	for _, f := range td.Fields {
		if isBlankFieldName(b.strOf(f.Name)) {
			continue
		}
		if f.Type == 0 || int(f.Type) >= b.origTypesLen {
			return nil, false, false, false
		}
		ftd := &b.unit.Types[f.Type]
		switch ftd.Kind {
		case hir.TypeString:
			fields = append(fields, specField{kind: skString, offset: f.Offset, size: 16})
		case hir.TypeFloat32:
			if forHash {
				return nil, false, false, false
			}
			hasFloat = true
			fields = append(fields, specField{kind: skF32, offset: f.Offset, size: 4})
		case hir.TypeFloat64:
			if forHash {
				return nil, false, false, false
			}
			hasFloat = true
			fields = append(fields, specField{kind: skF64, offset: f.Offset, size: 8})
		case hir.TypeInterface:
			isEmp := len(ftd.Fields) == 0
			if forHash && !isEmp {
				return nil, false, false, false
			}
			hasIface = true
			fields = append(fields, specField{kind: skIface, offset: f.Offset, size: 16, isEmptyIface: isEmp})
		default:
			pref := b.regularMemoryPrefixBytes(f.Type, 0)
			if pref == 0 {
				continue
			}
			if pref == 1 || pref == 2 || pref == 4 || pref == 8 || pref == 16 {
				fields = append(fields, specField{kind: skInt, offset: f.Offset, size: pref})
			} else {
				return nil, false, false, false
			}
		}
	}
	return fields, hasFloat, hasIface, true
}

func (b *rttiBuilder) intTypeForSize(sz int64) hir.TypeID {
	switch sz {
	case 1:
		return b.internBasicType(hir.TypeUint8)
	case 2:
		return b.internBasicType(hir.TypeUint16)
	case 4:
		return b.internBasicType(hir.TypeUint32)
	default:
		return b.internBasicType(hir.TypeUint64)
	}
}

func (b *rttiBuilder) emitSpecializedStructEqFV(stid hir.TypeID, stCanonSym string) backend.GlobalSymRef {
	if stCanonSym == "" {
		return backend.GlobalSymRef{}
	}
	sfields, hasFloat, hasIface, ok := b.classifyStructFields(stid, false)
	if !ok {
		return backend.GlobalSymRef{}
	}
	if len(sfields) == 0 {
		return b.getOrMakeEqSizedFV(0)
	}
	fvName := stCanonSym + ".eqfv"
	if b.definedGlobals[fvName] {
		return backend.GlobalSymRef{Sym: fvName}
	}
	fnName := stCanonSym + ".eq"
	if !b.definedFuncs[fnName] {
		ptrTid := b.internBasicType(hir.TypeUnsafePtr)
		boolTid := b.internBasicType(hir.TypeBool)
		i64Tid := b.internBasicType(hir.TypeInt64)
		u64Tid := b.internBasicType(hir.TypeUint64)
		f32Tid := b.internBasicType(hir.TypeFloat32)
		f64Tid := b.internBasicType(hir.TypeFloat64)

		b.addDecl(backend.FuncDecl{
			Sym:           fnName,
			ParamTypes:    []hir.TypeID{ptrTid, ptrTid, ptrTid},
			ResultTypes:   []hir.TypeID{boolTid},
			HasClosureEnv: true,
			Synthetic:     true,
			LinkOnceODR:   true,
			Hidden:        true,
			NoUnwind:      !hasIface,
		})

		fn := mir.NewFunc(fnName, b.unit.Target)
		entry := mir.BlockID(0)
		mem := mir.ValueID(0) // OpInitMem
		_ = fn.Emit(entry, mir.OpParam, ptrTid, 0, "", 0, 0)
		aPtr := fn.Emit(entry, mir.OpParam, ptrTid, 1, "", 0, 0)
		bPtr := fn.Emit(entry, mir.OpParam, ptrTid, 2, "", 0, 0)

		falseBB := fn.NewBlock("ret.false")
		falseVal := fn.Emit(falseBB, mir.OpConstBool, boolTid, 0, "", 0, 0)
		fn.SetReturn(falseBB, falseVal, mem)

		cur := entry
		if !hasFloat && !hasIface {
			sameBB := fn.NewBlock("ret.true")
			trueVal := fn.Emit(sameBB, mir.OpConstBool, boolTid, 1, "", 0, 0)
			fn.SetReturn(sameBB, trueVal, mem)
			cmpBB := fn.NewBlock("cmp")
			same := fn.Emit(cur, mir.OpCmpEq, boolTid, 0, "", 0, 0, aPtr, bPtr)
			fn.SetBranch(cur, same, sameBB, cmpBB)
			cur = cmpBB
		}

		ptrAt := func(blk mir.BlockID, base mir.ValueID, off int64) mir.ValueID {
			if off == 0 {
				return base
			}
			offV := fn.Emit(blk, mir.OpConstInt, i64Tid, off, "", 0, 0)
			return fn.Emit(blk, mir.OpUnsafeAdd, ptrTid, 0, "", 0, 0, base, offV)
		}

		emitFieldCmp := func(sf specField, strLenOnly bool) {
			pa := ptrAt(cur, aPtr, sf.offset)
			pb := ptrAt(cur, bPtr, sf.offset)
			var okV mir.ValueID
			switch sf.kind {
			case skInt:
				if sf.size == 16 {
					a0 := fn.Emit(cur, mir.OpLoad, u64Tid, 0, "", 0, 0, pa, mem)
					b0 := fn.Emit(cur, mir.OpLoad, u64Tid, 0, "", 0, 0, pb, mem)
					pa1 := ptrAt(cur, pa, 8)
					pb1 := ptrAt(cur, pb, 8)
					a1 := fn.Emit(cur, mir.OpLoad, u64Tid, 0, "", 0, 0, pa1, mem)
					b1 := fn.Emit(cur, mir.OpLoad, u64Tid, 0, "", 0, 0, pb1, mem)
					eq0 := fn.Emit(cur, mir.OpCmpEq, boolTid, 0, "", 0, 0, a0, b0)
					eq1 := fn.Emit(cur, mir.OpCmpEq, boolTid, 0, "", 0, 0, a1, b1)
					okV = fn.Emit(cur, mir.OpBitAnd, boolTid, 0, "", 0, 0, eq0, eq1)
				} else {
					it := b.intTypeForSize(sf.size)
					va := fn.Emit(cur, mir.OpLoad, it, 0, "", 0, 0, pa, mem)
					vb := fn.Emit(cur, mir.OpLoad, it, 0, "", 0, 0, pb, mem)
					okV = fn.Emit(cur, mir.OpCmpEq, boolTid, 0, "", 0, 0, va, vb)
				}
			case skF32:
				va := fn.Emit(cur, mir.OpLoad, f32Tid, 0, "", 0, 0, pa, mem)
				vb := fn.Emit(cur, mir.OpLoad, f32Tid, 0, "", 0, 0, pb, mem)
				okV = fn.Emit(cur, mir.OpCmpEq, boolTid, 0, "", 0, 0, va, vb)
			case skF64:
				va := fn.Emit(cur, mir.OpLoad, f64Tid, 0, "", 0, 0, pa, mem)
				vb := fn.Emit(cur, mir.OpLoad, f64Tid, 0, "", 0, 0, pb, mem)
				okV = fn.Emit(cur, mir.OpCmpEq, boolTid, 0, "", 0, 0, va, vb)
			case skString:
				la := fn.Emit(cur, mir.OpLoad, i64Tid, 0, "", 0, 0, ptrAt(cur, pa, 8), mem)
				lb := fn.Emit(cur, mir.OpLoad, i64Tid, 0, "", 0, 0, ptrAt(cur, pb, 8), mem)
				if strLenOnly {
					okV = fn.Emit(cur, mir.OpCmpEq, boolTid, 0, "", 0, 0, la, lb)
				} else {
					da := fn.Emit(cur, mir.OpLoad, ptrTid, 0, "", 0, 0, pa, mem)
					db := fn.Emit(cur, mir.OpLoad, ptrTid, 0, "", 0, 0, pb, mem)
					okV = fn.Emit(cur, mir.OpCall, boolTid, 0, "__llgo2_str_eq", 0, 0, da, la, db, lb, mem)
					mem = okV
				}
			case skIface:
				va := fn.Emit(cur, mir.OpLoad, ptrTid, 0, "", 0, 0, pa, mem)
				da := fn.Emit(cur, mir.OpLoad, ptrTid, 0, "", 0, 0, ptrAt(cur, pa, 8), mem)
				vb := fn.Emit(cur, mir.OpLoad, ptrTid, 0, "", 0, 0, pb, mem)
				db := fn.Emit(cur, mir.OpLoad, ptrTid, 0, "", 0, 0, ptrAt(cur, pb, 8), mem)
				empVal := int64(0)
				if sf.isEmptyIface {
					empVal = 1
				}
				emp := fn.Emit(cur, mir.OpConstInt, i64Tid, empVal, "", 0, 0)
				okV = fn.Emit(cur, mir.OpCall, boolTid, 0, "__llgo2_iface_eq", 0, 0, va, da, vb, db, emp, emp, mem)
				mem = okV
			}
			nextBB := fn.NewBlock("next")
			fn.SetBranch(cur, okV, nextBB, falseBB)
			cur = nextBB
		}

		if hasIface {
			for _, sf := range sfields {
				emitFieldCmp(sf, false)
			}
		} else {
			for _, sf := range sfields {
				emitFieldCmp(sf, sf.kind == skString)
			}
			for _, sf := range sfields {
				if sf.kind == skString {
					emitFieldCmp(sf, false)
				}
			}
		}
		okRet := fn.Emit(cur, mir.OpConstBool, boolTid, 1, "", 0, 0)
		fn.SetReturn(cur, okRet, mem)
		b.definedFuncs[fnName] = true
		b.unit.Funcs = append(b.unit.Funcs, fn)
	}
	return b.makeFuncvalGV(fvName, backend.GlobalLinkOnceODR, fnName, false, 0, nil, true)
}

func (b *rttiBuilder) emitSpecializedStructHashFV(stid hir.TypeID, stCanonSym string) backend.GlobalSymRef {
	if stCanonSym == "" {
		return backend.GlobalSymRef{}
	}
	sfields, _, hasIface, ok := b.classifyStructFields(stid, true)
	if !ok {
		return backend.GlobalSymRef{}
	}
	if len(sfields) == 0 {
		return b.getOrMakeHashMemFV(0)
	}
	fvName := stCanonSym + ".hashfv"
	if b.definedGlobals[fvName] {
		return backend.GlobalSymRef{Sym: fvName}
	}
	fnName := stCanonSym + ".hash"
	if !b.definedFuncs[fnName] {
		ptrTid := b.internBasicType(hir.TypeUnsafePtr)
		u64Tid := b.internBasicType(hir.TypeUint64)
		i64Tid := b.internBasicType(hir.TypeInt64)

		b.addDecl(backend.FuncDecl{
			Sym:           fnName,
			ParamTypes:    []hir.TypeID{ptrTid, ptrTid, u64Tid},
			ResultTypes:   []hir.TypeID{u64Tid},
			HasClosureEnv: true,
			Synthetic:     true,
			LinkOnceODR:   true,
			Hidden:        true,
			NoUnwind:      !hasIface,
		})

		fn := mir.NewFunc(fnName, b.unit.Target)
		entry := mir.BlockID(0)
		mem := mir.ValueID(0) // OpInitMem
		_ = fn.Emit(entry, mir.OpParam, ptrTid, 0, "", 0, 0)
		keyPtr := fn.Emit(entry, mir.OpParam, ptrTid, 1, "", 0, 0)
		seed := fn.Emit(entry, mir.OpParam, u64Tid, 2, "", 0, 0)

		wyK0 := uint64(0xa0761d6478bd642f)
		wyK1 := uint64(0xe7037ed1a0b428db)
		wyK2 := uint64(0x8ebc6af09c88c6e3)
		k0 := fn.Emit(entry, mir.OpConstInt, u64Tid, int64(wyK0), "", 0, 0)
		k1 := fn.Emit(entry, mir.OpConstInt, u64Tid, int64(wyK1), "", 0, 0)
		k2 := fn.Emit(entry, mir.OpConstInt, u64Tid, int64(wyK2), "", 0, 0)

		emitWymix := func(x, y mir.ValueID) mir.ValueID {
			res := fn.Emit(entry, mir.OpIntrinsic, u64Tid, -1, "llgo2.wymix", 0, 0, x, y, mem)
			mem = res
			return res
		}
		ptrAt := func(base mir.ValueID, off int64) mir.ValueID {
			if off == 0 {
				return base
			}
			offV := fn.Emit(entry, mir.OpConstInt, i64Tid, off, "", 0, 0)
			return fn.Emit(entry, mir.OpUnsafeAdd, ptrTid, 0, "", 0, 0, base, offV)
		}

		h := fn.Emit(entry, mir.OpBitXor, u64Tid, 0, "", 0, 0, seed, k0)
		for _, sf := range sfields {
			fp := ptrAt(keyPtr, sf.offset)
			switch sf.kind {
			case skInt:
				if sf.size == 16 {
					v0 := fn.Emit(entry, mir.OpLoad, u64Tid, 0, "", 0, 0, fp, mem)
					v1 := fn.Emit(entry, mir.OpLoad, u64Tid, 0, "", 0, 0, ptrAt(fp, 8), mem)
					x0 := fn.Emit(entry, mir.OpBitXor, u64Tid, 0, "", 0, 0, v0, k1)
					x1 := fn.Emit(entry, mir.OpBitXor, u64Tid, 0, "", 0, 0, v1, h)
					h = emitWymix(x0, x1)
				} else {
					it := b.intTypeForSize(sf.size)
					v := fn.Emit(entry, mir.OpLoad, it, 0, "", 0, 0, fp, mem)
					if sf.size < 8 {
						v = fn.Emit(entry, mir.OpConvert, u64Tid, 0, "", 0, 0, v)
					}
					x0 := fn.Emit(entry, mir.OpBitXor, u64Tid, 0, "", 0, 0, v, k1)
					x1 := fn.Emit(entry, mir.OpBitXor, u64Tid, 0, "", 0, 0, h, k2)
					h = emitWymix(x0, x1)
				}
			case skString:
				b.addDecl(backend.FuncDecl{
					Sym:         "__llgo2_memhash",
					ParamTypes:  []hir.TypeID{ptrTid, u64Tid, u64Tid},
					ResultTypes: []hir.TypeID{u64Tid},
					IsExternal:  true,
					Synthetic:   true,
					NoUnwind:    true,
				})
				sp := fn.Emit(entry, mir.OpLoad, ptrTid, 0, "", 0, 0, fp, mem)
				sl := fn.Emit(entry, mir.OpLoad, u64Tid, 0, "", 0, 0, ptrAt(fp, 8), mem)
				x0 := fn.Emit(entry, mir.OpBitXor, u64Tid, 0, "", 0, 0, sl, k1)
				x1 := fn.Emit(entry, mir.OpBitXor, u64Tid, 0, "", 0, 0, h, k2)
				h = emitWymix(x0, x1)
				h = fn.Emit(entry, mir.OpCall, u64Tid, 0, "__llgo2_memhash", 0, 0, sp, sl, h, mem)
				mem = h
			case skIface:
				b.ensureSwiftHashDecl("__llgo2_map_hasher_eface_fv")
				nilEnv := fn.Emit(entry, mir.OpConstNil, ptrTid, 0, "", 0, 0)
				h = fn.Emit(entry, mir.OpCall, u64Tid, 0, "__llgo2_map_hasher_eface_fv", 0, 0, nilEnv, fp, h, mem)
				mem = h
			}
		}
		fn.SetReturn(entry, h, mem)
		b.definedFuncs[fnName] = true
		b.unit.Funcs = append(b.unit.Funcs, fn)
	}
	return b.makeFuncvalGV(fvName, backend.GlobalLinkOnceODR, fnName, false, 0, nil, true)
}
