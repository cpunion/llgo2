package cabi

// AAPCS64 implements ARM64 (AArch64) C ABI classification (Linux AAPCS64 and Darwin arm64).
type AAPCS64 struct {
	Darwin bool
}

func (a AAPCS64) ClassifyParam(t Type) ParamABI {
	if t.Kind == KindVoid || t.Size == 0 {
		return ParamABI{Kind: PassIgnore}
	}
	if t.Kind == KindInt || t.Kind == KindFloat || t.Kind == KindPtr {
		return ParamABI{Kind: PassDirect, Size: t.Size, Align: t.Align}
	}
	// Homogeneous Floating-Point Aggregate (HFA): up to 4 identical f32 or f64 elements -> v0..v3!
	if rk, cnt, ok := hfaElement(t, 4); ok {
		regs := make([]RegKind, cnt)
		for i := range regs {
			regs[i] = rk
		}
		return ParamABI{Kind: PassCoerce, CoerceRegs: regs, Size: t.Size, Align: t.Align}
	}
	// Composite <= 16 bytes -> 1 or 2 GPR chunks (i8/i16/i32/i64 or [2 x i64]).
	if t.Size <= 16 {
		return ParamABI{Kind: PassCoerce, CoerceRegs: aapcsIntChunks(t.Size), Size: t.Size, Align: t.Align}
	}
	// Composite > 16 bytes -> caller-allocated copy passed indirectly by pointer.
	return ParamABI{Kind: PassIndirect, Size: t.Size, Align: t.Align}
}

func (a AAPCS64) ClassifyReturn(t Type) ReturnABI {
	if t.Kind == KindVoid || t.Size == 0 {
		return ReturnABI{Kind: RetVoid}
	}
	if t.Kind == KindInt || t.Kind == KindFloat || t.Kind == KindPtr {
		return ReturnABI{Kind: RetDirect, Size: t.Size, Align: t.Align}
	}
	if rk, cnt, ok := hfaElement(t, 4); ok {
		regs := make([]RegKind, cnt)
		for i := range regs {
			regs[i] = rk
		}
		return ReturnABI{Kind: RetCoerce, CoerceRegs: regs, Size: t.Size, Align: t.Align}
	}
	if t.Size <= 16 {
		return ReturnABI{Kind: RetCoerce, CoerceRegs: aapcsIntChunks(t.Size), Size: t.Size, Align: t.Align}
	}
	// Composite > 16 bytes -> hidden x8 sret pointer.
	return ReturnABI{Kind: RetSRet, Size: t.Size, Align: t.Align}
}

func aapcsIntChunks(size int64) []RegKind {
	if size <= 8 {
		return []RegKind{intChunkReg(size)}
	}
	return []RegKind{RegI64, intChunkReg(size - 8)}
}
