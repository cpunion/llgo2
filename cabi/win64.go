package cabi

// Win64 implements Windows x64 and Windows ARM64 C ABI classification.
type Win64 struct {
	Arm64 bool
}

func (w Win64) ClassifyParam(t Type) ParamABI {
	if t.Kind == KindVoid || t.Size == 0 {
		return ParamABI{Kind: PassIgnore}
	}
	if t.Kind == KindInt || t.Kind == KindFloat || t.Kind == KindPtr {
		return ParamABI{Kind: PassDirect, Size: t.Size, Align: t.Align}
	}
	if w.Arm64 {
		// Windows ARM64 uses AAPCS64 rules for HFA and <=16B aggregates.
		return AAPCS64{}.ClassifyParam(t)
	}
	// Windows x64: aggregates of exact power-of-2 sizes 1, 2, 4, 8 pass in an integer register.
	switch t.Size {
	case 1:
		return ParamABI{Kind: PassCoerce, CoerceRegs: []RegKind{RegI8}, Size: t.Size, Align: t.Align}
	case 2:
		return ParamABI{Kind: PassCoerce, CoerceRegs: []RegKind{RegI16}, Size: t.Size, Align: t.Align}
	case 4:
		return ParamABI{Kind: PassCoerce, CoerceRegs: []RegKind{RegI32}, Size: t.Size, Align: t.Align}
	case 8:
		return ParamABI{Kind: PassCoerce, CoerceRegs: []RegKind{RegI64}, Size: t.Size, Align: t.Align}
	default:
		return ParamABI{Kind: PassIndirect, Size: t.Size, Align: t.Align}
	}
}

func (w Win64) ClassifyReturn(t Type) ReturnABI {
	if t.Kind == KindVoid || t.Size == 0 {
		return ReturnABI{Kind: RetVoid}
	}
	if t.Kind == KindInt || t.Kind == KindFloat || t.Kind == KindPtr {
		return ReturnABI{Kind: RetDirect, Size: t.Size, Align: t.Align}
	}
	if w.Arm64 {
		return AAPCS64{}.ClassifyReturn(t)
	}
	switch t.Size {
	case 1:
		return ReturnABI{Kind: RetCoerce, CoerceRegs: []RegKind{RegI8}, Size: t.Size, Align: t.Align}
	case 2:
		return ReturnABI{Kind: RetCoerce, CoerceRegs: []RegKind{RegI16}, Size: t.Size, Align: t.Align}
	case 4:
		return ReturnABI{Kind: RetCoerce, CoerceRegs: []RegKind{RegI32}, Size: t.Size, Align: t.Align}
	case 8:
		return ReturnABI{Kind: RetCoerce, CoerceRegs: []RegKind{RegI64}, Size: t.Size, Align: t.Align}
	default:
		return ReturnABI{Kind: RetSRet, Size: t.Size, Align: t.Align}
	}
}

// Wasm32 implements the WebAssembly 32-bit C ABI (single-scalar unwrap;
// multi-field aggregates passed indirectly / returned via sret).
type Wasm32 struct{}

func (Wasm32) ClassifyParam(t Type) ParamABI {
	if t.Kind == KindVoid || t.Size == 0 {
		return ParamABI{Kind: PassIgnore}
	}
	if t.Kind == KindInt || t.Kind == KindFloat || t.Kind == KindPtr {
		return ParamABI{Kind: PassDirect, Size: t.Size, Align: t.Align}
	}
	if rk, ok := singleScalar(t); ok {
		return ParamABI{Kind: PassCoerce, CoerceRegs: []RegKind{rk}, Size: t.Size, Align: t.Align}
	}
	return ParamABI{Kind: PassIndirect, Size: t.Size, Align: t.Align}
}

func (Wasm32) ClassifyReturn(t Type) ReturnABI {
	if t.Kind == KindVoid || t.Size == 0 {
		return ReturnABI{Kind: RetVoid}
	}
	if t.Kind == KindInt || t.Kind == KindFloat || t.Kind == KindPtr {
		return ReturnABI{Kind: RetDirect, Size: t.Size, Align: t.Align}
	}
	if rk, ok := singleScalar(t); ok {
		return ReturnABI{Kind: RetCoerce, CoerceRegs: []RegKind{rk}, Size: t.Size, Align: t.Align}
	}
	return ReturnABI{Kind: RetSRet, Size: t.Size, Align: t.Align}
}

func singleScalar(t Type) (RegKind, bool) {
	switch t.Kind {
	case KindInt:
		return intChunkReg(t.Size), true
	case KindPtr:
		return RegI32, true
	case KindFloat:
		if t.Size == 4 {
			return RegF32, true
		}
		return RegF64, true
	case KindStruct:
		if len(t.Fields) == 1 && t.Fields[0].Offset == 0 {
			return singleScalar(t.Fields[0].Type)
		}
		return 0, false
	case KindArray:
		if t.Len == 1 && t.Elem != nil {
			return singleScalar(*t.Elem)
		}
		return 0, false
	default:
		return 0, false
	}
}
