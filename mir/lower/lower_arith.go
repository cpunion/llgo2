package lower

import (
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

// simdPortableToArchName maps a portable Go `simd.T` type name to its canonical
// 128-bit `simd/archsimd.TxN` name (used by RTTI synthesis and SIMDToArch lowering).
func simdPortableToArchName(sn string) string {
	switch sn {
	case "simd.Int8s":
		return "simd/archsimd.Int8x16"
	case "simd.Int16s":
		return "simd/archsimd.Int16x8"
	case "simd.Int32s":
		return "simd/archsimd.Int32x4"
	case "simd.Int64s":
		return "simd/archsimd.Int64x2"
	case "simd.Uint8s":
		return "simd/archsimd.Uint8x16"
	case "simd.Uint16s":
		return "simd/archsimd.Uint16x8"
	case "simd.Uint32s":
		return "simd/archsimd.Uint32x4"
	case "simd.Uint64s":
		return "simd/archsimd.Uint64x2"
	case "simd.Float32s":
		return "simd/archsimd.Float32x4"
	case "simd.Float64s":
		return "simd/archsimd.Float64x2"
	case "simd.Mask8s":
		return "simd/archsimd.Mask8x16"
	case "simd.Mask16s":
		return "simd/archsimd.Mask16x8"
	case "simd.Mask32s":
		return "simd/archsimd.Mask32x4"
	case "simd.Mask64s":
		return "simd/archsimd.Mask64x2"
	default:
		return ""
	}
}

// complexElemTid returns the scalar float TypeID for complex64/complex128.
func (l *opsLowerer) complexElemTid(tid hir.TypeID) (hir.TypeID, bool) {
	td := l.typeDesc(tid)
	if td == nil {
		return 0, false
	}
	switch td.Kind {
	case hir.TypeComplex64:
		return l.tidF32, true
	case hir.TypeComplex128:
		return l.tidF64, true
	default:
		return 0, false
	}
}

func (l *opsLowerer) isArithIntKind(tid hir.TypeID) bool {
	td := l.typeDesc(tid)
	if td == nil || td.Kind == hir.TypeBool {
		return false
	}
	return l.isIntKind(tid)
}

func isRuntimeUnpackCall(sym string, nCallArgs int) bool {
	switch sym {
	case "__llgo2_println_str", "__llgo2_println_complex",
		"__llgo2_println_slice", "__llgo2_println_iface":
		return nCallArgs == 1
	case "__llgo2_str_cmp", "__llgo2_utf8_next",
		"__llgo2_coro_spawn", "__llgo2_coro_run_sync", "__llgo2_g_spawn",
		"__llgo2_coro_init_hdr":
		return nCallArgs == 2
	case "__llgo2_coro_alloc_frame":
		return nCallArgs >= 4
	}
	return false
}

func (rw *funcRewriter) lowerComplexMake(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	fTid, ok := rw.l.complexElemTid(v.Type)
	if !ok {
		fTid = rw.l.tidF64
	}
	if len(origArgs) < 2 {
		return rw.emitConstNil(v.Type)
	}
	re := rw.emitCoerce(rw.dataArg(origArgs[0]), fTid)
	im := rw.emitCoerce(rw.dataArg(origArgs[1]), fTid)
	return rw.emitPack(v.Type, re, im)
}

func (rw *funcRewriter) lowerComplexPart(v *mir.Value, origArgs []mir.ValueID, idx int64) mir.ValueID {
	if len(origArgs) < 1 {
		return rw.emitConstNil(v.Type)
	}
	c := rw.dataArg(origArgs[0])
	fTid, ok := rw.l.complexElemTid(rw.valTypeOf(origArgs[0]))
	if !ok {
		fTid = rw.l.tidF64
	}
	part := rw.emitFieldExtract(c, idx, fTid)
	return rw.emitCoerce(part, v.Type)
}

func (rw *funcRewriter) lowerComplexNeg(v *mir.Value, origArgs []mir.ValueID) (mir.ValueID, bool) {
	cTid := v.Type
	fTid, ok := rw.l.complexElemTid(cTid)
	if !ok && len(origArgs) >= 1 {
		cTid = rw.valTypeOf(origArgs[0])
		fTid, ok = rw.l.complexElemTid(cTid)
	}
	if !ok || len(origArgs) < 1 {
		return mir.NoValue, false
	}
	x := rw.dataArg(origArgs[0])
	r := rw.emit(mir.OpNeg, fTid, 0, "", 0, rw.emitFieldExtract(x, 0, fTid))
	im := rw.emit(mir.OpNeg, fTid, 0, "", 0, rw.emitFieldExtract(x, 1, fTid))
	return rw.emitPack(cTid, r, im), true
}

func (rw *funcRewriter) lowerComplexBinOp(v *mir.Value, origArgs []mir.ValueID) (mir.ValueID, bool) {
	fTid, ok := rw.l.complexElemTid(v.Type)
	if !ok || len(origArgs) < 2 {
		return mir.NoValue, false
	}
	l := rw.l
	a := rw.dataArg(origArgs[0])
	b := rw.dataArg(origArgs[1])
	ar := rw.emitFieldExtract(a, 0, fTid)
	ai := rw.emitFieldExtract(a, 1, fTid)
	br := rw.emitFieldExtract(b, 0, fTid)
	bi := rw.emitFieldExtract(b, 1, fTid)
	var rr, ri mir.ValueID
	switch v.Op {
	case mir.OpAdd:
		rr = rw.emit(mir.OpAdd, fTid, 0, "", 0, ar, br)
		ri = rw.emit(mir.OpAdd, fTid, 0, "", 0, ai, bi)
	case mir.OpSub:
		rr = rw.emit(mir.OpSub, fTid, 0, "", 0, ar, br)
		ri = rw.emit(mir.OpSub, fTid, 0, "", 0, ai, bi)
	case mir.OpMul:
		t1 := rw.emit(mir.OpMul, fTid, 0, "", 0, ar, br)
		t2 := rw.emit(mir.OpMul, fTid, 0, "", 0, ai, bi)
		rr = rw.emit(mir.OpSub, fTid, 0, "", 0, t1, t2)
		t3 := rw.emit(mir.OpMul, fTid, 0, "", 0, ar, bi)
		t4 := rw.emit(mir.OpMul, fTid, 0, "", 0, ai, br)
		ri = rw.emit(mir.OpAdd, fTid, 0, "", 0, t3, t4)
	case mir.OpDiv:
		ar64 := rw.emitCoerce(ar, l.tidF64)
		ai64 := rw.emitCoerce(ai, l.tidF64)
		br64 := rw.emitCoerce(br, l.tidF64)
		bi64 := rw.emitCoerce(bi, l.tidF64)
		outR := rw.emitEntryAllocaFlags(l.tidF64, 8, ".cdiv.r", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		outI := rw.emitEntryAllocaFlags(l.tidF64, 8, ".cdiv.i", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		rw.emitCall("__llgo2_complex128_div", l.tidVoid, ar64, ai64, br64, bi64, outR, outI)
		rr = rw.emitCoerce(rw.emitLoad(outR, l.tidF64), fTid)
		ri = rw.emitCoerce(rw.emitLoad(outI, l.tidF64), fTid)
	default:
		return mir.NoValue, false
	}
	return rw.emitPack(v.Type, rr, ri), true
}

// lowerIntDivRem lowers Go integer `/` and `%` semantics (div-by-zero panic and
// signed MIN_INT / -1 overflow guard) into Core-IR, tagging the resulting raw
// OpDiv/OpRem with FlagInBounds so backends emit a single hardware division.
func (rw *funcRewriter) lowerIntDivRem(v *mir.Value, origArgs []mir.ValueID) (mir.ValueID, bool) {
	if (v.Flags&mir.FlagInBounds) != 0 || len(origArgs) < 2 || !rw.l.isArithIntKind(v.Type) {
		return mir.NoValue, false
	}
	l := rw.l
	lhs := rw.emitCoerce(rw.dataArg(origArgs[0]), v.Type)
	rhs := rw.emitCoerce(rw.dataArg(origArgs[1]), v.Type)
	isUns := l.isUnsigned(v.Type)

	// Compile-time constant divisor fast path: omit unreachable div0 and -1 guards.
	origRhs := &rw.orig.Values[origArgs[1]]
	if origRhs.Op == mir.OpConstInt {
		bw := uint64(l.physOf(v.Type).size * 8)
		masked := uint64(origRhs.AuxInt)
		if bw > 0 && bw < 64 {
			masked &= (uint64(1) << bw) - 1
		}
		if masked != 0 {
			if isUns {
				return rw.emit(v.Op, v.Type, 0, "", mir.FlagInBounds, lhs, rhs), true
			}
			// Sign-extend low bw bits to check for -1.
			neg1Mask := ^uint64(0)
			if bw > 0 && bw < 64 {
				neg1Mask = (uint64(1) << bw) - 1
			}
			if masked == neg1Mask {
				if v.Op == mir.OpDiv {
					return rw.emit(mir.OpNeg, v.Type, 0, "", 0, lhs), true
				}
				return rw.emitConstInt(v.Type, 0), true
			}
			return rw.emit(v.Op, v.Type, 0, "", mir.FlagInBounds, lhs, rhs), true
		}
	}

	zero := rw.emitConstInt(v.Type, 0)
	isZero := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, rhs, zero)
	rw.emitTrapIf(isZero, "__llgo2_panic_div0", nil, "div")

	if isUns {
		return rw.emit(v.Op, v.Type, 0, "", mir.FlagInBounds, lhs, rhs), true
	}
	// Go spec: MIN_INT / -1 == MIN_INT (two's-complement -lhs), MIN_INT % -1 == 0.
	neg1 := rw.emitConstInt(v.Type, -1)
	one := rw.emitConstInt(v.Type, 1)
	isNeg1 := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, rhs, neg1)
	safeRhs := rw.emitSelect(isNeg1, one, rhs, v.Type)
	if v.Op == mir.OpDiv {
		q := rw.emit(mir.OpDiv, v.Type, 0, "", mir.FlagInBounds, lhs, safeRhs)
		negLhs := rw.emit(mir.OpNeg, v.Type, 0, "", 0, lhs)
		return rw.emitSelect(isNeg1, negLhs, q, v.Type), true
	}
	r := rw.emit(mir.OpRem, v.Type, 0, "", mir.FlagInBounds, lhs, safeRhs)
	return rw.emitSelect(isNeg1, zero, r, v.Type), true
}

// peelSafeIntConvert peels integer OpConvert chains whose target types are at
// least 8 bits wide so that values already proven in [0, 63] preserve their
// exact non-negative numeric value across widening/narrowing/sign conversions.
func peelSafeIntConvert(orig *mir.Func, l *opsLowerer, vid mir.ValueID) mir.ValueID {
	for step := 0; step < 8 && int(vid) < len(orig.Values); step++ {
		v := &orig.Values[vid]
		if v.Op != mir.OpConvert || !l.isArithIntKind(v.Type) || l.physOf(v.Type).size < 1 {
			break
		}
		args := orig.ValueArgs(vid)
		if len(args) != 1 || int(args[0]) >= len(orig.Values) {
			break
		}
		src := &orig.Values[args[0]]
		if !l.isArithIntKind(src.Type) || l.physOf(src.Type).size < 1 {
			break
		}
		vid = args[0]
	}
	return vid
}

// isShiftCountMaskedBelow reports whether vid (after peeling safe integer
// conversions) is statically bounded in [0, bw-1] via an OpBitAnd with a
// non-negative constant mask < bw (e.g. `uint(k) & 31` for 32-bit shifts).
func isShiftCountMaskedBelow(orig *mir.Func, l *opsLowerer, vid mir.ValueID, bw int64) bool {
	if bw <= 0 || bw > 64 {
		return false
	}
	cur := peelSafeIntConvert(orig, l, vid)
	if int(cur) >= len(orig.Values) {
		return false
	}
	v := &orig.Values[cur]
	if v.Op != mir.OpBitAnd {
		return false
	}
	args := orig.ValueArgs(cur)
	if len(args) < 2 {
		return false
	}
	for _, a := range args[:2] {
		if int(a) >= len(orig.Values) {
			continue
		}
		av := &orig.Values[a]
		if av.Op == mir.OpConstInt && av.AuxInt >= 0 && av.AuxInt < bw {
			return true
		}
	}
	return false
}

// analyzeRotateShifts detects Go's universal unsigned rotate idiom:
//
//	OpBitOr(x << s, x >> (W - s))   or   OpBitOr(x >> s, x << (W - s))
//
// where x is an unsigned W-bit integer (W in {8, 16, 32, 64}), s is proven in
// [0, W-1] via OpBitAnd(_, mask), and the complementary shift `sh2` has sole
// use in the OpBitOr. Replacing `W - s` with `(-s) & (W - 1)` is bitwise exact
// for every s in [0, W-1] (including s == 0, where x|0 == x == x|x) and keeps
// the shift count strictly < W, eliminating Go's shift-bounds guard selects.
func (rw *funcRewriter) analyzeRotateShifts() {
	orig := rw.orig
	nv := len(orig.Values)
	hasOr := false
	for vid := 0; vid < nv; vid++ {
		if orig.Values[vid].Op == mir.OpBitOr {
			hasOr = true
			break
		}
	}
	if !hasOr {
		return
	}
	useCount := rw.valUseCount
	if len(useCount) < nv {
		useCount = make([]uint32, nv)
		for vid := 0; vid < nv; vid++ {
			for _, a := range orig.ValueArgs(mir.ValueID(vid)) {
				if int(a) < nv {
					useCount[a]++
				}
			}
		}
		for bi := range orig.Blocks {
			b := &orig.Blocks[bi]
			if b.Cond != mir.NoValue && int(b.Cond) < nv {
				useCount[b.Cond]++
			}
			if b.RetVal != mir.NoValue && int(b.RetVal) < nv {
				useCount[b.RetVal]++
			}
		}
	}

	l := rw.l
	tryPair := func(sh1Vid, sh2Vid mir.ValueID, orType hir.TypeID, bw int64) bool {
		if int(sh1Vid) >= nv || int(sh2Vid) >= nv || useCount[sh2Vid] != 1 {
			return false
		}
		sh1 := &orig.Values[sh1Vid]
		sh2 := &orig.Values[sh2Vid]
		if !((sh1.Op == mir.OpShl && sh2.Op == mir.OpShr) || (sh1.Op == mir.OpShr && sh2.Op == mir.OpShl)) {
			return false
		}
		if sh1.Type != orType || sh2.Type != orType || (sh2.Flags&mir.FlagInBounds) != 0 {
			return false
		}
		a1 := orig.ValueArgs(sh1Vid)
		a2 := orig.ValueArgs(sh2Vid)
		if len(a1) < 2 || len(a2) < 2 || a1[0] != a2[0] {
			return false
		}
		s1 := a1[1]
		if !isShiftCountMaskedBelow(orig, l, s1, bw) {
			return false
		}
		// Check whether a2[1] (peeling safe integer converts) is OpSub(ConstInt(bw), s1').
		s2Cur := peelSafeIntConvert(orig, l, a2[1])
		if int(s2Cur) >= nv {
			return false
		}
		subV := &orig.Values[s2Cur]
		if subV.Op != mir.OpSub {
			return false
		}
		subArgs := orig.ValueArgs(s2Cur)
		if len(subArgs) < 2 || int(subArgs[0]) >= nv || int(subArgs[1]) >= nv {
			return false
		}
		lhsC := &orig.Values[subArgs[0]]
		if lhsC.Op != mir.OpConstInt || lhsC.AuxInt != bw {
			return false
		}
		s1Prime := subArgs[1]
		if peelSafeIntConvert(orig, l, s1Prime) != peelSafeIntConvert(orig, l, s1) {
			return false
		}
		if rw.rotateCompShift == nil {
			rw.rotateCompShift = make(map[mir.ValueID]mir.ValueID, 4)
		}
		// Record s1Prime (an input to sh2, hence guaranteed to dominate and precede sh2).
		rw.rotateCompShift[sh2Vid] = s1Prime
		return true
	}

	for vid := 0; vid < nv; vid++ {
		v := &orig.Values[vid]
		if v.Op != mir.OpBitOr || !l.isArithIntKind(v.Type) || !l.isUnsigned(v.Type) {
			continue
		}
		bw := l.physOf(v.Type).size * 8
		if bw != 8 && bw != 16 && bw != 32 && bw != 64 {
			continue
		}
		args := orig.ValueArgs(mir.ValueID(vid))
		if len(args) < 2 {
			continue
		}
		if !tryPair(args[0], args[1], v.Type, bw) {
			tryPair(args[1], args[0], v.Type, bw)
		}
	}
}

// lowerIntShift lowers Go integer `<<` and `>>` semantics (signed negative-shift
// panic and shift-count >= bitwidth saturation/zeroing) into Core-IR, tagging
// the resulting raw OpShl/OpShr with FlagInBounds.
func (rw *funcRewriter) lowerIntShift(oldVid mir.ValueID, v *mir.Value, origArgs []mir.ValueID) (mir.ValueID, bool) {
	if (v.Flags&mir.FlagInBounds) != 0 || len(origArgs) < 2 || !rw.l.isArithIntKind(v.Type) {
		return mir.NoValue, false
	}
	l := rw.l
	bw := l.physOf(v.Type).size * 8
	if bw <= 0 {
		return mir.NoValue, false
	}
	lhs := rw.emitCoerce(rw.dataArg(origArgs[0]), v.Type)
	lhsUns := l.isUnsigned(v.Type)
	rhsOrig := origArgs[1]
	rhsTid := rw.valTypeOf(rhsOrig)
	rhsUns := l.isUnsigned(rhsTid)

	// Compile-time constant shift count fast path.
	origRhs := &rw.orig.Values[rhsOrig]
	if origRhs.Op == mir.OpConstInt && (rhsUns || origRhs.AuxInt >= 0) {
		shiftAmt := uint64(origRhs.AuxInt)
		if rhsUns {
			rhsBits := uint64(l.physOf(rhsTid).size * 8)
			if rhsBits > 0 && rhsBits < 64 {
				shiftAmt &= (uint64(1) << rhsBits) - 1
			}
		}
		if shiftAmt < uint64(bw) {
			return rw.emit(v.Op, v.Type, 0, "", mir.FlagInBounds, lhs, rw.emitConstInt(v.Type, int64(shiftAmt))), true
		}
		if v.Op == mir.OpShl || lhsUns {
			return rw.emitConstInt(v.Type, 0), true
		}
		return rw.emit(mir.OpShr, v.Type, 0, "", mir.FlagInBounds, lhs, rw.emitConstInt(v.Type, bw-1)), true
	}

	// Complementary unsigned rotate shift fast path: `x >> (W - s)` paired with
	// `x << s` inside `OpBitOr` lowers to `x >> ((-s) & (W - 1))` with FlagInBounds.
	if s1Prime, ok := rw.rotateCompShift[oldVid]; ok && lhsUns {
		sCast := rw.emitCoerce(rw.dataArg(s1Prime), v.Type)
		negS := rw.emit(mir.OpNeg, v.Type, 0, "", 0, sCast)
		maskS := rw.emit(mir.OpBitAnd, v.Type, 0, "", 0, negS, rw.emitConstInt(v.Type, bw-1))
		return rw.emit(v.Op, v.Type, 0, "", mir.FlagInBounds, lhs, maskS), true
	}

	// Masked shift count fast path: `s = k & mask` with 0 <= mask < bw is
	// guaranteed non-negative and strictly < bw.
	if isShiftCountMaskedBelow(rw.orig, l, rhsOrig, bw) {
		rhsCast := rw.emitCoerce(rw.dataArg(rhsOrig), v.Type)
		return rw.emit(v.Op, v.Type, 0, "", mir.FlagInBounds, lhs, rhsCast), true
	}

	var rawRhsU64 mir.ValueID
	if !rhsUns {
		rawRhs64 := rw.emitCoerce(rw.dataArg(rhsOrig), l.tidI64)
		isNeg := rw.emit(mir.OpCmpLt, l.tidBool, 0, "", 0, rawRhs64, rw.emitConstInt(l.tidI64, 0))
		pfx := "shr"
		if v.Op == mir.OpShl {
			pfx = "shl"
		}
		rw.emitTrapIf(isNeg, "__llgo2_panic_shift", nil, pfx)
		rawRhsU64 = rw.emitCoerce(rawRhs64, l.tidU64)
	} else {
		rawRhsU64 = rw.emitCoerce(rw.dataArg(rhsOrig), l.tidU64)
	}

	oob := rw.emit(mir.OpCmpGeq, l.tidBool, 0, "", 0, rawRhsU64, rw.emitConstInt(l.tidU64, bw))
	rhsCast := rw.emitCoerce(rw.dataArg(rhsOrig), v.Type)
	if v.Op == mir.OpShl || lhsUns {
		zeroV := rw.emitConstInt(v.Type, 0)
		safeRhs := rw.emitSelect(oob, zeroV, rhsCast, v.Type)
		shifted := rw.emit(v.Op, v.Type, 0, "", mir.FlagInBounds, lhs, safeRhs)
		return rw.emitSelect(oob, zeroV, shifted, v.Type), true
	}
	maxS := rw.emitConstInt(v.Type, bw-1)
	safeRhs := rw.emitSelect(oob, maxS, rhsCast, v.Type)
	return rw.emit(mir.OpShr, v.Type, 0, "", mir.FlagInBounds, lhs, safeRhs), true
}

// lowerRuntimeUnpackCall expands Go-aggregate runtime ABI wrappers (println_*,
// str_cmp, utf8_next, coro/g_spawn) into flat Core-IR calls so no backend needs
// symbol-name argument unpacking logic.
func (rw *funcRewriter) lowerRuntimeUnpackCall(v *mir.Value, origArgs []mir.ValueID) (mir.ValueID, bool) {
	nCallArgs := len(origArgs)
	if v.Op.RequiresMem() && nCallArgs > 0 {
		nCallArgs--
	}
	if !isRuntimeUnpackCall(v.AuxSym, nCallArgs) {
		return mir.NoValue, false
	}
	l := rw.l
	switch v.AuxSym {
	case "__llgo2_println_str":
		sv := rw.dataArg(origArgs[0])
		p := rw.emitFieldExtract(sv, 0, l.tidUnsafePtr)
		ln := rw.emitToI64(rw.emitFieldExtract(sv, 1, l.tidInt))
		return rw.emit(v.Op, v.Type, 0, v.AuxSym, v.Flags, p, ln, rw.curMem), true

	case "__llgo2_println_complex":
		cv := rw.dataArg(origArgs[0])
		fTid, ok := l.complexElemTid(rw.valTypeOf(origArgs[0]))
		if !ok {
			fTid = l.tidF64
		}
		re := rw.emitCoerce(rw.emitFieldExtract(cv, 0, fTid), l.tidF64)
		im := rw.emitCoerce(rw.emitFieldExtract(cv, 1, fTid), l.tidF64)
		return rw.emit(v.Op, v.Type, 0, v.AuxSym, v.Flags, re, im, rw.curMem), true

	case "__llgo2_println_slice":
		sl := rw.dataArg(origArgs[0])
		p := rw.emitFieldExtract(sl, 0, l.tidUnsafePtr)
		ln := rw.emitToI64(rw.emitFieldExtract(sl, 1, l.tidInt))
		cp := rw.emitToI64(rw.emitFieldExtract(sl, 2, l.tidInt))
		return rw.emit(v.Op, v.Type, 0, v.AuxSym, v.Flags, p, ln, cp, rw.curMem), true

	case "__llgo2_println_iface":
		iv := rw.dataArg(origArgs[0])
		t := rw.emitFieldExtract(iv, 0, l.tidUnsafePtr)
		d := rw.emitFieldExtract(iv, 1, l.tidUnsafePtr)
		return rw.emit(v.Op, v.Type, 0, v.AuxSym, v.Flags, t, d, rw.curMem), true

	case "__llgo2_str_cmp":
		a := rw.dataArg(origArgs[0])
		b := rw.dataArg(origArgs[1])
		ap := rw.emitFieldExtract(a, 0, l.tidUnsafePtr)
		al := rw.emitToI64(rw.emitFieldExtract(a, 1, l.tidInt))
		bp := rw.emitFieldExtract(b, 0, l.tidUnsafePtr)
		bl := rw.emitToI64(rw.emitFieldExtract(b, 1, l.tidInt))
		retTid := v.Type
		if retTid == 0 {
			retTid = l.tidI64
		}
		return rw.emit(v.Op, retTid, 0, v.AuxSym, v.Flags, ap, al, bp, bl, rw.curMem), true

	case "__llgo2_utf8_next":
		sv := rw.dataArg(origArgs[0])
		sp := rw.emitFieldExtract(sv, 0, l.tidUnsafePtr)
		sl := rw.emitToI64(rw.emitFieldExtract(sv, 1, l.tidInt))
		pos := rw.emitToI64(rw.dataArg(origArgs[1]))
		runeTmp := rw.emitEntryAllocaFlags(l.tidI32, 4, ".utf8.rune", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		nextPos := rw.emit(v.Op, l.tidI64, 0, v.AuxSym, v.Flags, sp, sl, pos, runeTmp, rw.curMem)
		rVal := rw.emitLoad(runeTmp, l.tidI32)
		nextW := rw.emitToWord(nextPos)
		return rw.emitPack(v.Type, rVal, nextW), true

	case "__llgo2_coro_spawn", "__llgo2_coro_run_sync", "__llgo2_g_spawn":
		fnPtr := rw.unwrapFuncValToRawPtr(origArgs[0])
		arg1 := rw.dataArg(origArgs[1])
		return rw.emit(v.Op, v.Type, 0, v.AuxSym, v.Flags, fnPtr, arg1, rw.curMem), true

	case "__llgo2_coro_alloc_frame":
		szV := rw.emitToI64(rw.dataArg(origArgs[0]))
		pdV := rw.emitToI64(rw.dataArg(origArgs[1]))
		bmV := rw.emitToU64(rw.dataArg(origArgs[2]))
		fnPtr := rw.unwrapFuncValToRawPtr(origArgs[3])
		return rw.emit(v.Op, v.Type, 0, v.AuxSym, v.Flags, szV, pdV, bmV, fnPtr, rw.curMem), true

	case "__llgo2_coro_init_hdr":
		frameP := rw.dataArg(origArgs[0])
		fnPtr := rw.unwrapFuncValToRawPtr(origArgs[1])
		rw.emitStore(frameP, rw.emitConstNil(l.tidUnsafePtr))
		rw.emitStore(rw.emitByteGEP(frameP, rw.emitConstInt(l.tidI64, l.ti.ptrSize), true), fnPtr)
		rw.emitStore(rw.emitByteGEP(frameP, rw.emitConstInt(l.tidI64, 2*l.ti.ptrSize), true), rw.emitConstInt(l.tidI64, 0))
		return mir.NoValue, true
	}
	return mir.NoValue, false
}

// unwrapFuncValToRawPtr resolves a nil-env OpMakeClosure(fnSym) directly to
// @fnSym (avoiding a __llgo2_fv.<fnSym> load) or loads the code pointer from a
// general *funcval pointer.
func (rw *funcRewriter) unwrapFuncValToRawPtr(fnOrig mir.ValueID) mir.ValueID {
	l := rw.l
	if int(fnOrig) < len(rw.orig.Values) && rw.orig.Values[fnOrig].Op == mir.OpMakeClosure {
		cv := &rw.orig.Values[fnOrig]
		cArgs := rw.orig.ValueArgs(fnOrig)
		if len(cArgs) > 0 && int(cArgs[0]) < len(rw.orig.Values) &&
			rw.orig.Values[cArgs[0]].Op == mir.OpConstNil && l.hasDecl(cv.AuxSym) {
			return rw.emitGlobalAddr(cv.AuxSym, l.tidUnsafePtr, 0)
		}
	}
	fv := rw.dataArg(fnOrig)
	if rw.isPtrOrig(fnOrig) {
		return rw.emitLoad(fv, l.tidUnsafePtr)
	}
	return fv
}

// lowerSIMDToArch lowers `OpSIMD(SIMDToArch)` into pure Core-IR (heap boxing +
// canonical archsimd/portable rtype selection via `simd.emulated`), removing
// the final backend consumer of unit.RTypeRefs / emit_or_get_rtype.
func (rw *funcRewriter) lowerSIMDToArch(v *mir.Value, origArgs []mir.ValueID) (mir.ValueID, bool) {
	if (v.AuxInt & 0xFFFF) != int64(mir.SIMDToArch) {
		return mir.NoValue, false
	}
	l := rw.l
	ifaceTid := v.Type
	if ifaceTid == 0 {
		ifaceTid = l.tidIface
	}
	if len(origArgs) < 1 {
		return rw.emitConstNil(ifaceTid), true
	}
	xOrig := origArgs[0]
	x := rw.dataArg(xOrig)
	stid := rw.valTypeOf(xOrig)
	sz := l.physOf(stid).size
	if sz <= 0 {
		sz = 16
	}
	heapPtr := rw.emitCall("__llgo2_alloc", l.tidUnsafePtr, rw.emitConstInt(l.tidI64, sz))
	rw.emitStore(heapPtr, x)

	rtypePtr := rw.emitConstNil(l.tidUnsafePtr)
	var archKey string
	if td := l.typeDesc(stid); td != nil {
		archKey = simdPortableToArchName(l.strOf(td.Name))
	}
	if archKey != "" {
		gvName := "__llgo2_rt." + archKey
		if l.findGlobal(gvName) != nil {
			rtypePtr = rw.emitGlobalAddr(gvName, l.tidUnsafePtr, l.ti.metaLayoutSize())
		} else {
			for ti := 1; ti < l.origTypesLen; ti++ {
				if l.strOf(l.unit.Types[ti].Name) == archKey {
					if ref, ok := l.rtypeRef(hir.TypeID(ti)); ok {
						rtypePtr = rw.emitGlobalSymRef(ref)
					}
					break
				}
			}
		}
	}

	finalRtype := rtypePtr
	if (l.ti.info.Caps & (target.CapX86_64 | target.CapX86_32 | target.CapAArch64 | target.CapWasm)) != 0 {
		if pRef, ok := l.rtypeRef(stid); ok {
			portableRtype := rw.emitGlobalSymRef(pRef)
			l.ensureExternGlobal("simd.emulated", l.tidU8)
			emulAddr := rw.emitGlobalAddr("simd.emulated", l.tidUnsafePtr, 0)
			emulVal := rw.emitLoad(emulAddr, l.tidU8)
			isEmul := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, emulVal, rw.emitConstInt(l.tidU8, 0))
			finalRtype = rw.emitSelect(isEmul, portableRtype, rtypePtr, l.tidUnsafePtr)
		}
	}
	return rw.emitPack(ifaceTid, finalRtype, heapPtr), true
}

// lowerCallClosure inserts a Go nil-function-value panic trap when FlagNonNil
// is absent, then emits OpCallClosure with FlagNonNil set so backends emit the
// indirect swiftself call without duplicating nil-check CFG logic.
func (rw *funcRewriter) lowerCallClosure(v *mir.Value, origArgs []mir.ValueID) (mir.ValueID, bool) {
	if (v.Flags&mir.FlagNonNil) != 0 || len(origArgs) < 1 {
		return mir.NoValue, false
	}
	l := rw.l
	fv := rw.dataArg(origArgs[0])
	isNull := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, fv, rw.emitConstNil(l.tidUnsafePtr))
	rw.emitTrapIf(isNull, "__llgo2_panic_nil", nil, "cl.nil")

	newArgs := make([]mir.ValueID, len(origArgs))
	reqMem := v.Op.RequiresMem()
	for i, a := range origArgs {
		if reqMem && i == len(origArgs)-1 {
			newArgs[i] = rw.curMem
		} else {
			newArgs[i] = rw.dataArg(a)
		}
	}
	return rw.emit(mir.OpCallClosure, v.Type, v.AuxInt, v.AuxSym, v.Flags|mir.FlagNonNil, newArgs...), true
}
