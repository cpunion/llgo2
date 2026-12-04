package cabi

// SysVAMD64 implements the System V AMD64 ABI (Linux / macOS / BSD x86_64)
// eightbyte classification algorithm.
type SysVAMD64 struct{}

type sysvClass uint8

const (
	clsNoClass sysvClass = iota
	clsSSE
	clsInteger
	clsMemory
)

func mergeSysV(a, b sysvClass) sysvClass {
	if a == b {
		return a
	}
	if a == clsNoClass {
		return b
	}
	if b == clsNoClass {
		return a
	}
	if a == clsMemory || b == clsMemory {
		return clsMemory
	}
	if a == clsInteger || b == clsInteger {
		return clsInteger
	}
	return clsSSE
}

func (s SysVAMD64) ClassifyParam(t Type) ParamABI {
	if t.Kind == KindVoid || t.Size == 0 {
		return ParamABI{Kind: PassIgnore}
	}
	if t.Kind == KindInt || t.Kind == KindFloat || t.Kind == KindPtr {
		return ParamABI{Kind: PassDirect, Size: t.Size, Align: t.Align}
	}
	regs, ok := classifySysVAggregate(t)
	if !ok {
		return ParamABI{Kind: PassByVal, Size: t.Size, Align: t.Align}
	}
	return ParamABI{Kind: PassCoerce, CoerceRegs: regs, Size: t.Size, Align: t.Align}
}

func (s SysVAMD64) ClassifyReturn(t Type) ReturnABI {
	if t.Kind == KindVoid || t.Size == 0 {
		return ReturnABI{Kind: RetVoid}
	}
	if t.Kind == KindInt || t.Kind == KindFloat || t.Kind == KindPtr {
		return ReturnABI{Kind: RetDirect, Size: t.Size, Align: t.Align}
	}
	regs, ok := classifySysVAggregate(t)
	if !ok {
		return ReturnABI{Kind: RetSRet, Size: t.Size, Align: t.Align}
	}
	return ReturnABI{Kind: RetCoerce, CoerceRegs: regs, Size: t.Size, Align: t.Align}
}

func classifySysVAggregate(t Type) ([]RegKind, bool) {
	if t.Size > 16 || t.Size <= 0 {
		return nil, false
	}
	var classes [2]sysvClass
	var onlyF32 [2]bool
	onlyF32[0], onlyF32[1] = true, true
	var f32Count [2]int

	var walk func(cur Type, baseOff int64) bool
	walk = func(cur Type, baseOff int64) bool {
		switch cur.Kind {
		case KindInt, KindPtr:
			idx := int(baseOff / 8)
			if idx > 1 {
				return false
			}
			classes[idx] = mergeSysV(classes[idx], clsInteger)
			onlyF32[idx] = false
			if (baseOff+cur.Size-1)/8 > int64(idx) {
				if idx+1 > 1 {
					return false
				}
				classes[idx+1] = mergeSysV(classes[idx+1], clsInteger)
				onlyF32[idx+1] = false
			}
			return true
		case KindFloat:
			idx := int(baseOff / 8)
			if idx > 1 {
				return false
			}
			classes[idx] = mergeSysV(classes[idx], clsSSE)
			if cur.Size == 4 {
				f32Count[idx]++
			} else {
				onlyF32[idx] = false
			}
			return true
		case KindArray:
			if cur.Elem == nil {
				return false
			}
			for i := int64(0); i < cur.Len; i++ {
				if !walk(*cur.Elem, baseOff+i*cur.Elem.Size) {
					return false
				}
			}
			return true
		case KindStruct:
			for _, f := range cur.Fields {
				if !walk(f.Type, baseOff+f.Offset) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}

	if !walk(t, 0) {
		return nil, false
	}
	nChunks := 1
	if t.Size > 8 {
		nChunks = 2
	}
	regs := make([]RegKind, 0, nChunks)
	for i := 0; i < nChunks; i++ {
		if classes[i] == clsMemory {
			return nil, false
		}
		chunkSize := t.Size - int64(i*8)
		if chunkSize > 8 {
			chunkSize = 8
		}
		if classes[i] == clsSSE {
			if onlyF32[i] && f32Count[i] == 1 && chunkSize <= 4 {
				regs = append(regs, RegF32)
			} else {
				regs = append(regs, RegF64)
			}
		} else {
			regs = append(regs, intChunkReg(chunkSize))
		}
	}
	return regs, true
}
