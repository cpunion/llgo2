// Package kova implements llgo2's pure-Go 1.20 Kova backend (-backend=kova).
//
// It runs llgo2's unified pure-Go Core-IR lowering pipeline (mir/lower.LowerUnit
// with EnableGCShadow), translates the resulting Core-IR into Kova's compact
// KIR v0.1 binary format (.kbc), and compiles to native object files via
// in-process libkova (dlopen when available) or the kova CLI.
package kova

import "encoding/binary"

// KBC binary wire format constants (matching kova/ir/binary.taut).
const (
	KBCMagic   uint32 = 0x0043424B // "KBC\0" LE
	KBCVersion uint32 = 1

	kbcFlagHasExtMeta       uint32 = 1 << 0
	kbcFlagHasDataSymFlags  uint32 = 1 << 1
	kbcFlagHasEHPersonality uint32 = 1 << 2
	kbcFlagHasWave7Meta     uint32 = 1 << 3
	kbcFlagHasEHClauses     uint32 = 1 << 4
	kbcFlagHasDataRelocExt  uint32 = 1 << 5
)

// DataRelocKind values (matching kova/ir/types.taut DataRelocKind).
const (
	DataRelocAbs64 uint8 = 0
	DataRelocRel32 uint8 = 1
)

// KIR v0.1 primitive / pointer / SIMD type IDs (matching kova/ir/types.taut).
const (
	TyVoid      uint16 = 0
	TyI1        uint16 = 1
	TyI8        uint16 = 2
	TyI16       uint16 = 3
	TyI32       uint16 = 4
	TyI64       uint16 = 5
	TyF16       uint16 = 6
	TyBF16      uint16 = 7
	TyF32       uint16 = 8
	TyF64       uint16 = 9
	TyPtrAs0    uint16 = 10
	TyPtrIRam   uint16 = 11
	TyPtrFlash  uint16 = 12
	TyPtrMMIO   uint16 = 13
	TyPtrShared uint16 = 14
	TyPtrLocal  uint16 = 15
	TyV128      uint16 = 16
)

// Calling conventions (matching kova/ir/types.taut).
const (
	CCFast      uint32 = 0
	CCC         uint32 = 1
	CCTailCC    uint32 = 2
	CCInterrupt uint32 = 3
	CCStdcall   uint32 = 4
	CCWin64     uint32 = 5
	CCSysV      uint32 = 6
)

// DataKind values (matching kova/ir/types.taut).
const (
	DataRodata uint8 = 0
	DataRW     uint8 = 1
	DataBss    uint8 = 2
	DataTls    uint8 = 3
)

// Instruction flags stored in upper 16 bits of InstData.OpFlags.
const (
	FlagNone          uint16 = 0
	FlagWrap          uint16 = 1
	FlagSwConstKeys   uint16 = 1 // on OpSwitch: arg_pool case keys are const-pool indices into KirFunc.Consts (kova/ir/switch.taut)
	FlagNSW       uint16 = 2
	FlagNUW       uint16 = 4
	FlagOvf       uint16 = 8
	FlagHot       uint16 = 16
	FlagCold      uint16 = 32
	FlagNoEscape  uint16 = 64
	FlagVolatile  uint16 = 128
	FlagNoAlias       uint16 = 256
	FlagReadOnly      uint16 = 512
	FlagInvariant     uint16 = 1024
	FlagFastFP        uint16 = 2048
	FlagContract      uint16 = 4096
	FlagCallSwiftSelf uint16 = 4096 // on OpCall / OpInvoke / OpCallIndirect / OpInvokeIndirect: arg 0 passed in ctx(0) (AArch64 x20, x86_64 r13)
	FlagCallSRet      uint16 = 8192 // on OpCallIndirect: arg 0 is indirect-result sret ptr (AArch64 x8)
)

// Orthogonal symbol flags (KirFunc.SymFlags and KirDataBlob.SymFlags).
const (
	SymNone         uint32 = 0
	SymLinkLocal    uint32 = 1 << 0
	SymLinkWeak     uint32 = 1 << 1
	SymVisHidden    uint32 = 1 << 2
	SymInitCtor     uint32 = 1 << 3
	SymAlwaysInline uint32 = 1 << 4
	SymNoInline     uint32 = 1 << 5
	SymPreserveMost uint32 = 1 << 6
	SymPreserveAll  uint32 = 1 << 7
	SymLinkCommon   uint32 = 1 << 8
	SymReturnsTwice uint32 = 1 << 9
	SymNaked        uint32 = 1 << 10
	SymUsed         uint32 = 1 << 11
)

// Parameter / return attributes (KirFunc.ParamAttrs / RetAttrs).
const (
	PAttrNone       uint32 = 0
	PAttrNoAlias    uint32 = 1 << 0
	PAttrHasCtx     uint32 = 1 << 1
	PAttrCtxShift   uint32 = 2
	PAttrByVal      uint32 = 1 << 4
	PAttrByValShift uint32 = 5
	PAttrSRet       uint32 = 1 << 21 // hidden indirect-result pointer (AArch64 x8, first GPR elsewhere)
)

func makeCtxAttr(slot uint32) uint32 {
	return PAttrHasCtx | ((slot & 3) << PAttrCtxShift)
}

func makeByValAttr(sizeBytes uint32) uint32 {
	if sizeBytes == 0 {
		sizeBytes = 1
	}
	if sizeBytes > 65535 {
		sizeBytes = 65535
	}
	return PAttrByVal | ((sizeBytes & 65535) << PAttrByValShift)
}

// KIR v0.1 Opcodes (stored in lower 16 bits of InstData.OpFlags).
const (
	OpParam      uint16 = 1
	OpConstInt   uint16 = 2
	OpConstFloat uint16 = 3
	OpPoison     uint16 = 4
	OpFreeze     uint16 = 5

	OpAdd  uint16 = 10
	OpSub  uint16 = 11
	OpMul  uint16 = 12
	OpSDiv uint16 = 13
	OpUDiv uint16 = 14
	OpSRem uint16 = 15
	OpURem uint16 = 16
	OpNeg  uint16 = 17

	OpAnd  uint16 = 20
	OpOr   uint16 = 21
	OpXor  uint16 = 22
	OpShl  uint16 = 23
	OpLShr uint16 = 24
	OpAShr uint16 = 25

	OpICmp   uint16 = 30
	OpSelect uint16 = 31

	OpZExt  uint16 = 35
	OpSExt  uint16 = 36
	OpTrunc uint16 = 37

	OpStackSlot uint16 = 40
	OpPtrAdd    uint16 = 41
	OpLoad      uint16 = 42
	OpStore     uint16 = 43
	OpBarrier   uint16 = 44
	OpSymAddr   uint16 = 45

	OpCall         uint16 = 50
	OpRetVal       uint16 = 51
	OpCallIndirect uint16 = 52

	OpJmp              uint16 = 60
	OpBr               uint16 = 61
	OpSwitch           uint16 = 62
	OpTailCall         uint16 = 63
	OpRet              uint16 = 64
	OpTrap             uint16 = 65
	OpUnreachable      uint16 = 66
	OpInvoke           uint16 = 67
	OpTailCallIndirect uint16 = 68
	OpInvokeIndirect   uint16 = 69

	OpFAdd   uint16 = 70
	OpFSub   uint16 = 71
	OpFMul   uint16 = 72
	OpFDiv   uint16 = 73
	OpFNeg   uint16 = 74
	OpFCmp   uint16 = 75
	OpSIToFP uint16 = 76
	OpFPToSI uint16 = 77
	OpFExt   uint16 = 78
	OpFTrunc uint16 = 79

	OpV128SplatI32   uint16 = 80
	OpV128AddI32     uint16 = 81
	OpV128MulI32     uint16 = 82
	OpV128AddF32     uint16 = 83
	OpV128ExtractI32 uint16 = 84

	OpUIToFP  uint16 = 85
	OpFPToUI  uint16 = 86
	OpBitcast uint16 = 87

	OpAtomicLoad  uint16 = 90
	OpAtomicStore uint16 = 91
	OpAtomicAdd   uint16 = 92
	OpAtomicCAS   uint16 = 93
	OpAtomicXchg  uint16 = 94
	OpAtomicAnd   uint16 = 95

	OpIntrin     uint16 = 96
	OpTargetOp   uint16 = 97
	OpAssume     uint16 = 98
	OpAssert     uint16 = 99
	OpAtomicOr   uint16 = 100
	OpLandingPad uint16 = 101
	OpResume     uint16 = 102
)

// Landingpad flags.
const (
	LPadCatchAll uint16 = 0
	LPadCleanup  uint16 = 1
)

// ICmp predicates.
const (
	ICmpEq  uint16 = 0
	ICmpNe  uint16 = 1
	ICmpSLt uint16 = 2
	ICmpSLe uint16 = 3
	ICmpSGt uint16 = 4
	ICmpSGe uint16 = 5
	ICmpULt uint16 = 6
	ICmpULe uint16 = 7
	ICmpUGt uint16 = 8
	ICmpUGe uint16 = 9
)

// FCmp predicates (all ordered; Go float != uses !(FCmpOEq)).
const (
	FCmpOEq uint16 = 0
	FCmpONe uint16 = 1
	FCmpOLt uint16 = 2
	FCmpOLe uint16 = 3
	FCmpOGt uint16 = 4
	FCmpOGe uint16 = 5
)

// Atomic memory ordering constants.
const (
	OrdRelaxed uint16 = 0
	OrdAcquire uint16 = 1
	OrdRelease uint16 = 2
	OrdAcqRel  uint16 = 3
	OrdSeqCst  uint16 = 4
)

// Barrier scopes.
const (
	ScopeThread uint16 = 0
	ScopeSystem uint16 = 4
)

// Portable Kova intrinsic IDs (matching kova/ir/intrin.taut).
const (
	IntrinMemcpy     uint16 = 1
	IntrinMemmove    uint16 = 2
	IntrinMemset     uint16 = 3
	IntrinMemcmp     uint16 = 4
	IntrinPrefetch   uint16 = 5
	IntrinClz        uint16 = 10
	IntrinCtz        uint16 = 11
	IntrinPopcnt     uint16 = 12
	IntrinBitrev     uint16 = 13
	IntrinBswap      uint16 = 14
	IntrinRotl       uint16 = 15
	IntrinRotr       uint16 = 16
	IntrinUMulH      uint16 = 17
	IntrinSMulH      uint16 = 18
	IntrinFma        uint16 = 30
	IntrinFSqrt      uint16 = 31
	IntrinFAbs       uint16 = 32
	IntrinFCopysign  uint16 = 33
	IntrinFFloor     uint16 = 34
	IntrinFCeil      uint16 = 35
	IntrinFTrunc     uint16 = 36
	IntrinFRint      uint16 = 37
	IntrinFMin       uint16 = 38
	IntrinFMax       uint16 = 39
	IntrinPause      uint16 = 48
	IntrinAsmBarrier uint16 = 94
	IntrinAsmNop     uint16 = 95
	IntrinAsmWord    uint16 = 96
	IntrinFMinimum   uint16 = 101 // IEEE 754-2019 minimum (NaN-propagating, -0.0 < +0.0)
	IntrinFMaximum   uint16 = 102 // IEEE 754-2019 maximum (NaN-propagating, -0.0 < +0.0)
)

// KirInst is a flat 16-byte KIR instruction matching kova/ir/types.taut InstData.
type KirInst struct {
	OpFlags uint32
	TyExtra uint32
	Arg0    int32
	Arg1    int32
}

func makeInst(op, flags, ty, extra uint16, arg0, arg1 int32) KirInst {
	return KirInst{
		OpFlags: uint32(op) | (uint32(flags) << 16),
		TyExtra: uint32(ty) | (uint32(extra) << 16),
		Arg0:    arg0,
		Arg1:    arg1,
	}
}

// KirBlock is a 16-byte KIR block descriptor matching kova/ir/types.taut BlockData.
type KirBlock struct {
	InstStart  uint32
	InstCount  uint32
	ParamCount uint32
	Flags      uint32
}

// KirDataReloc is a symbolic relocation inside a DataBlob (Abs64 or Rel32).
type KirDataReloc struct {
	Offset    uint32
	TargetSym string
	Addend    int64
	Kind      uint8  // DataRelocAbs64 (0) or DataRelocRel32 (1)
	BaseSym   string // empty for Abs64; subtracted base symbol for Rel32
}

// KirDataBlob describes a static data global (.rodata, .data, .bss, .tdata).
type KirDataBlob struct {
	Name        string
	Kind        uint8
	Align       uint16
	Bytes       []byte
	BssSize     uint32
	Relocs      []KirDataReloc
	SymFlags    uint32
	SectionName string
}

// KirDbgVar describes a DWARF variable binding (Wave 7 metadata).
type KirDbgVar struct {
	Name    string
	Ty      int32
	ValID   int32
	IsParam bool
	Line    int32
}

// KirFunc describes an extern declaration or defined KIR function.
type KirFunc struct {
	Name            string
	CC              uint32
	IsExtern        bool
	ParamTys        []uint16
	RetTys          []uint16
	Consts          []uint64
	ArgPool         []int32
	Blocks          []KirBlock
	Insts           []KirInst
	SymFlags        uint32
	ParamAttrs      []uint32
	RetAttrs        []uint32
	FixedParamCount int32 // -1 = non-variadic; >=0 = C variadic fixed param count
	PersonalitySym  string
	EHTypeSyms      []string
	EHClausePool    []int32
	SectionName     string
	DbgVars         []KirDbgVar
}

// KirModule is a complete KIR v0.1 compilation unit ready for .kbc encoding.
type KirModule struct {
	Name           string
	PinnedRegCount uint32
	Funcs          []*KirFunc
	DataBlobs      []*KirDataBlob
	TargetOpNames  []string
}

// EncodeKBC serializes m into Kova's compact .kbc v1 binary wire format.
func EncodeKBC(m *KirModule) []byte {
	hasExt := m.PinnedRegCount > 0 || len(m.TargetOpNames) > 0
	hasDSF := false
	hasEHP := false
	hasW7 := false
	hasEHC := false
	hasDRE := false

	for _, f := range m.Funcs {
		if f.SymFlags != 0 || len(f.ParamAttrs) > 0 || len(f.RetAttrs) > 0 || f.FixedParamCount >= 0 {
			hasExt = true
		}
		if f.PersonalitySym != "" {
			hasEHP = true
		}
		if f.SectionName != "" || len(f.DbgVars) > 0 {
			hasW7 = true
		}
		if len(f.EHTypeSyms) > 0 || len(f.EHClausePool) > 0 {
			hasEHC = true
		}
	}
	for _, db := range m.DataBlobs {
		if len(db.Relocs) > 0 {
			hasExt = true
			for _, dr := range db.Relocs {
				if dr.Kind != DataRelocAbs64 || dr.BaseSym != "" {
					hasDRE = true
					break
				}
			}
		}
		if db.SymFlags != 0 {
			hasDSF = true
		}
		if db.SectionName != "" {
			hasW7 = true
		}
	}

	var flags uint32
	if hasExt {
		flags |= kbcFlagHasExtMeta
	}
	if hasDSF {
		flags |= kbcFlagHasDataSymFlags
	}
	if hasEHP {
		flags |= kbcFlagHasEHPersonality
	}
	if hasW7 {
		flags |= kbcFlagHasWave7Meta
	}
	if hasEHC {
		flags |= kbcFlagHasEHClauses
	}
	if hasDRE {
		flags |= kbcFlagHasDataRelocExt
	}

	// Pre-size output buffer generously to minimize reallocations.
	est := 64 + len(m.Funcs)*128 + len(m.DataBlobs)*64
	for _, f := range m.Funcs {
		est += len(f.Insts)*16 + len(f.Blocks)*16 + len(f.Consts)*8 + len(f.ArgPool)*4
	}
	for _, db := range m.DataBlobs {
		est += len(db.Bytes) + len(db.Relocs)*24
	}
	buf := make([]byte, 0, est)

	pushU16 := func(v uint16) {
		var tmp [2]byte
		binary.LittleEndian.PutUint16(tmp[:], v)
		buf = append(buf, tmp[:]...)
	}
	pushU32 := func(v uint32) {
		var tmp [4]byte
		binary.LittleEndian.PutUint32(tmp[:], v)
		buf = append(buf, tmp[:]...)
	}
	pushU64 := func(v uint64) {
		var tmp [8]byte
		binary.LittleEndian.PutUint64(tmp[:], v)
		buf = append(buf, tmp[:]...)
	}
	pushText := func(s string) {
		pushU32(uint32(len(s)))
		buf = append(buf, s...)
	}

	pushU32(KBCMagic)
	pushU32(KBCVersion)
	pushU32(flags)
	pushU32(uint32(len(m.Funcs)))
	pushText(m.Name)

	for _, f := range m.Funcs {
		pushText(f.Name)
		ccWord := f.CC & 0xFFFF
		if f.IsExtern {
			ccWord |= 0x10000
		}
		pushU32(ccWord)

		pushU32(uint32(len(f.ParamTys)))
		for _, pt := range f.ParamTys {
			pushU16(pt)
		}
		pushU32(uint32(len(f.RetTys)))
		for _, rt := range f.RetTys {
			pushU16(rt)
		}
		pushU32(uint32(len(f.Consts)))
		for _, c := range f.Consts {
			pushU64(c)
		}
		pushU32(uint32(len(f.ArgPool)))
		for _, a := range f.ArgPool {
			pushU32(uint32(a))
		}
		pushU32(uint32(len(f.Blocks)))
		for _, blk := range f.Blocks {
			pushU32(blk.InstStart)
			pushU32(blk.InstCount)
			pushU32(blk.ParamCount)
			pushU32(blk.Flags)
		}
		pushU32(uint32(len(f.Insts)))
		for _, inst := range f.Insts {
			pushU32(inst.OpFlags)
			pushU32(inst.TyExtra)
			pushU32(uint32(inst.Arg0))
			pushU32(uint32(inst.Arg1))
		}
	}

	if len(m.DataBlobs) > 0 || hasExt || hasDSF || hasEHP || hasW7 || hasEHC || hasDRE {
		pushU32(uint32(len(m.DataBlobs)))
		for _, db := range m.DataBlobs {
			pushText(db.Name)
			kindAlign := (uint32(db.Kind) << 16) | uint32(db.Align)
			pushU32(kindAlign)
			if db.Kind == DataBss {
				pushU32(db.BssSize)
			} else {
				pushU32(uint32(len(db.Bytes)))
				buf = append(buf, db.Bytes...)
			}
		}
	}

	if hasExt {
		pushU32(m.PinnedRegCount)
		for _, f := range m.Funcs {
			pushU32(f.SymFlags)
			pushU32(uint32(f.FixedParamCount))
			pushU32(uint32(len(f.ParamAttrs)))
			for _, pa := range f.ParamAttrs {
				pushU32(pa)
			}
			pushU32(uint32(len(f.RetAttrs)))
			for _, ra := range f.RetAttrs {
				pushU32(ra)
			}
		}
		for _, db := range m.DataBlobs {
			pushU32(uint32(len(db.Relocs)))
			for _, dr := range db.Relocs {
				pushU32(dr.Offset)
				pushText(dr.TargetSym)
				pushU64(uint64(dr.Addend))
			}
		}
		pushU32(uint32(len(m.TargetOpNames)))
		for _, tn := range m.TargetOpNames {
			pushText(tn)
		}
	}

	if hasDSF {
		for _, db := range m.DataBlobs {
			pushU32(db.SymFlags)
		}
	}

	if hasEHP {
		for _, f := range m.Funcs {
			pushText(f.PersonalitySym)
		}
	}

	if hasW7 {
		for _, f := range m.Funcs {
			pushText(f.SectionName)
			pushU32(uint32(len(f.DbgVars)))
			for _, dv := range f.DbgVars {
				pushText(dv.Name)
				pushU32(uint32(dv.Ty))
				pushU32(uint32(dv.ValID))
				if dv.IsParam {
					buf = append(buf, 1)
				} else {
					buf = append(buf, 0)
				}
				pushU32(uint32(dv.Line))
			}
		}
		for _, db := range m.DataBlobs {
			pushText(db.SectionName)
		}
	}

	if hasEHC {
		for _, f := range m.Funcs {
			pushU32(uint32(len(f.EHTypeSyms)))
			for _, ts := range f.EHTypeSyms {
				pushText(ts)
			}
			pushU32(uint32(len(f.EHClausePool)))
			for _, cp := range f.EHClausePool {
				pushU32(uint32(cp))
			}
		}
	}

	if hasDRE {
		for _, db := range m.DataBlobs {
			for _, dr := range db.Relocs {
				buf = append(buf, dr.Kind)
				pushText(dr.BaseSym)
			}
		}
	}

	return buf
}

func tyByteSize(ty uint16, ptrSize int64) int64 {
	switch ty {
	case TyI1, TyI8:
		return 1
	case TyI16, TyF16, TyBF16:
		return 2
	case TyI32, TyF32:
		return 4
	case TyI64, TyF64:
		return 8
	case TyPtrAs0, TyPtrIRam, TyPtrFlash, TyPtrMMIO, TyPtrShared, TyPtrLocal:
		return ptrSize
	case TyV128:
		return 16
	default:
		return 0
	}
}

func isIntTy(ty uint16) bool {
	return ty >= TyI1 && ty <= TyI64
}

func isFloatTy(ty uint16) bool {
	return ty == TyF32 || ty == TyF64
}

func isPtrTy(ty uint16) bool {
	return ty >= TyPtrAs0 && ty <= TyPtrLocal
}

func intBitWidth(ty uint16) int {
	switch ty {
	case TyI1:
		return 1
	case TyI8:
		return 8
	case TyI16:
		return 16
	case TyI32:
		return 32
	case TyI64:
		return 64
	default:
		return 0
	}
}
