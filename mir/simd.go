package mir

import (
	"strings"

	"github.com/xgo-dev/llgo2/hir"
)

// SIMDOp identifies the declarative vector operation encoded in the low 16 bits
// of OpSIMD.AuxInt (synchronized with backend/llvm/cshim_internal.h, ADR-07).
type SIMDOp uint16

const (
	SIMDInvalid SIMDOp = 0

	// Memory & Construction (1..10)
	SIMDLoadArray  SIMDOp = 1  // (ptr) -> <N x T>
	SIMDStoreArray SIMDOp = 2  // (vec, ptr) -> void
	SIMDLoadSlice  SIMDOp = 3  // (slice) -> <N x T> (bounds-checked len >= N)
	SIMDStoreSlice SIMDOp = 4  // (vec, slice) -> void (bounds-checked len >= N)
	SIMDLoadPart   SIMDOp = 5  // (slice) -> <N x T> (zero-padded partial load)
	SIMDStorePart  SIMDOp = 6  // (vec, slice) -> void (partial store min(len, N))
	SIMDBroadcast  SIMDOp = 7  // (scalar) -> <N x T>
	SIMDGetElem    SIMDOp = 8  // (vec, idx) -> T
	SIMDSetElem    SIMDOp = 9  // (vec, idx, val) -> <N x T>
	SIMDLen        SIMDOp = 10 // (vec) -> int (compile-time lane count N)

	// Arithmetic (11..28)
	SIMDAdd         SIMDOp = 11 // (x, y) -> x + y
	SIMDSub         SIMDOp = 12 // (x, y) -> x - y
	SIMDMul         SIMDOp = 13 // (x, y) -> x * y
	SIMDDiv         SIMDOp = 14 // (x, y) -> x / y
	SIMDNeg         SIMDOp = 15 // (x) -> -x
	SIMDAbs         SIMDOp = 16 // (x) -> |x|
	SIMDSqrt        SIMDOp = 17 // (x) -> sqrt(x)
	SIMDMin         SIMDOp = 18 // (x, y) -> min(x, y)
	SIMDMax         SIMDOp = 19 // (x, y) -> max(x, y)
	SIMDCeil        SIMDOp = 20 // (x) -> ceil(x)
	SIMDFloor       SIMDOp = 21 // (x) -> floor(x)
	SIMDRound       SIMDOp = 22 // (x) -> roundeven(x)
	SIMDTrunc       SIMDOp = 23 // (x) -> trunc(x)
	SIMDAddSat      SIMDOp = 24 // (x, y) -> saturating x + y
	SIMDSubSat      SIMDOp = 25 // (x, y) -> saturating x - y
	SIMDAverage     SIMDOp = 26 // (x, y) -> rounding (x + y + 1) >> 1
	SIMDMulAdd      SIMDOp = 27 // (x, y, z) -> x*y + z (FMA for float)
	SIMDAddPairs    SIMDOp = 28 // (x, y) -> pairwise horizontal add

	// Bitwise & Shifts (29..40)
	SIMDAnd            SIMDOp = 29
	SIMDOr             SIMDOp = 30
	SIMDXor            SIMDOp = 31
	SIMDNot            SIMDOp = 32
	SIMDAndNot         SIMDOp = 33 // x &^ y
	SIMDOrNot          SIMDOp = 34 // x | ^y
	SIMDShiftAllLeft   SIMDOp = 35 // (x, shift) -> x << shift
	SIMDShiftAllRight  SIMDOp = 36 // (x, shift) -> x >> shift (signed/unsigned)
	SIMDShift          SIMDOp = 37 // (x, shiftVec) -> per-lane variable shift
	SIMDRotateAllLeft  SIMDOp = 38 // (x, count) -> rotl(x, count)
	SIMDRotateAllRight SIMDOp = 39 // (x, count) -> rotr(x, count)
	SIMDOnesCount      SIMDOp = 40 // (x) -> ctpop(x)
	SIMDLeadingZeros   SIMDOp = 41 // (x) -> ctlz(x)

	// Comparisons & Masks (42..52)
	SIMDEqual        SIMDOp = 42
	SIMDNotEqual     SIMDOp = 43
	SIMDLess         SIMDOp = 44
	SIMDLessEqual    SIMDOp = 45
	SIMDGreater      SIMDOp = 46
	SIMDGreaterEqual SIMDOp = 47
	SIMDIfElse       SIMDOp = 48 // (mask, x, y) -> select(mask, x, y)
	SIMDMasked       SIMDOp = 49 // (x, mask) -> select(mask, x, 0)
	SIMDToBits       SIMDOp = 50 // (mask) -> uint64 bitmask of lane MSBs
	SIMDToMask       SIMDOp = 51 // (intVec) -> maskVec
	SIMDMaskToInt    SIMDOp = 52 // (maskVec) -> intVec

	// Reductions (53..55)
	SIMDReduceSum SIMDOp = 53
	SIMDReduceMin SIMDOp = 54
	SIMDReduceMax SIMDOp = 55

	// Conversions, Reshapes & Permutes (56..69)
	SIMDBitcast               SIMDOp = 56 // bitcast between same-bit-width vectors
	SIMDConvert               SIMDOp = 57 // lane-wise numeric conversion (int<->float, widen)
	SIMDTruncTo               SIMDOp = 58 // narrowing truncate
	SIMDSaturateTo            SIMDOp = 59 // narrowing saturate
	SIMDInterleaveLo          SIMDOp = 60 // zip1 / unpacklo
	SIMDInterleaveHi          SIMDOp = 61 // zip2 / unpackhi
	SIMDInterleaveEven        SIMDOp = 62 // trn1
	SIMDInterleaveOdd         SIMDOp = 63 // trn2
	SIMDConcatEven            SIMDOp = 64 // uzp1
	SIMDConcatOdd             SIMDOp = 65 // uzp2
	SIMDHiToLo                SIMDOp = 66 // upper half moved to lower half
	SIMDConcatShiftBytesRight SIMDOp = 67 // ext / alignr (byte shift across concat(x, y))
	SIMDLookupOrZero          SIMDOp = 68 // byte table lookup (tbl1 / pshufb)
	SIMDCarrylessMul          SIMDOp = 69 // carryless multiply (imm: 0=even, 1=odd, 2=evenodd, 3=oddeven)
	SIMDMulWidenLo            SIMDOp = 70 // widening multiply of low half
	SIMDToArch                SIMDOp = 71 // box Midway vector as empty interface (any)
	SIMDLeadingSignBits       SIMDOp = 72 // VCLS: count leading redundant sign bits
	SIMDShiftSaturated        SIMDOp = 73 // VSQSHL/VUQSHL: saturating variable shift
	SIMDMulWidenHi            SIMDOp = 74 // widening multiply of high half
	SIMDAESEnc                SIMDOp = 75 // AES single encrypt round (AESENC)
)

// MidwayArchStringSym maps Go 1.27 simd Midway bodyless String() methods onto
// the concrete 128-bit simd/archsimd String() implementation (identical ABI).
func MidwayArchStringSym(sym string) string {
	if !strings.HasPrefix(sym, "simd.") || !strings.HasSuffix(sym, ".String") {
		return ""
	}
	recv := sym[len("simd.") : len(sym)-len(".String")]
	switch recv {
	case "Int8s":
		return "simd/archsimd.Int8x16.String"
	case "Int16s":
		return "simd/archsimd.Int16x8.String"
	case "Int32s":
		return "simd/archsimd.Int32x4.String"
	case "Int64s":
		return "simd/archsimd.Int64x2.String"
	case "Uint8s":
		return "simd/archsimd.Uint8x16.String"
	case "Uint16s":
		return "simd/archsimd.Uint16x8.String"
	case "Uint32s":
		return "simd/archsimd.Uint32x4.String"
	case "Uint64s":
		return "simd/archsimd.Uint64x2.String"
	case "Float32s":
		return "simd/archsimd.Float32x4.String"
	case "Float64s":
		return "simd/archsimd.Float64x2.String"
	case "Mask8s":
		return "simd/archsimd.Mask8x16.String"
	case "Mask16s":
		return "simd/archsimd.Mask16x8.String"
	case "Mask32s":
		return "simd/archsimd.Mask32x4.String"
	case "Mask64s":
		return "simd/archsimd.Mask64x2.String"
	}
	return ""
}

// MatchSIMDCall maps Go 1.27 `simd/archsimd` and `simd` (Midway) function and
// method symbols directly onto the declarative OpSIMD opcode table (ADR-07).
func MatchSIMDCall(sym string, pkg *hir.Package, retTid hir.TypeID) (SIMDOp, int64, bool) {
	isArch := strings.HasPrefix(sym, "simd/archsimd.")
	isMidway := strings.HasPrefix(sym, "simd.")
	if !isArch && !isMidway {
		return SIMDInvalid, 0, false
	}

	var rest string
	if isArch {
		rest = sym[len("simd/archsimd."):]
	} else {
		rest = sym[len("simd."):]
	}

	// Ignore CPU feature query methods (handled by normal Go code & MIR FMV pass).
	if strings.HasPrefix(rest, "X86Features.") || strings.HasPrefix(rest, "(*X86Features).") ||
		strings.HasPrefix(rest, "ARM64Features.") || strings.HasPrefix(rest, "(*ARM64Features).") ||
		rest == "archMaxVectorSize" || rest == "MaxVectorSize" || rest == "String" {
		return SIMDInvalid, 0, false
	}

	// Handle generic package-level `simd.<Type>FromArch[simd/archsimd.<ArchType>]`
	// BEFORE splitting on '.' (because the type argument contains a '.').
	if isMidway && (strings.HasSuffix(rest, "FromArch") || strings.Contains(rest, "FromArch[")) {
		return SIMDBitcast, 0, true
	}

	// Split method receiver if present: "Float32x4.Add" -> recv="Float32x4", name="Add".
	recv := ""
	name := rest
	if dot := strings.IndexByte(rest, '.'); dot >= 0 {
		recv = rest[:dot]
		name = rest[dot+1:]
		if name == "String" {
			return SIMDInvalid, 0, false
		}
		if name == "ToArch" {
			if isMidway && isSIMDRecvName(recv) {
				return SIMDToArch, 0, true
			}
			return SIMDInvalid, 0, false
		}
	}

	// Package-level Load* / Broadcast* / *FromArch constructors.
	if recv == "" {
		if strings.HasPrefix(name, "Load") {
			if strings.HasSuffix(name, "Array") {
				return SIMDLoadArray, 0, true
			}
			if strings.HasSuffix(name, "Part") || strings.HasSuffix(name, "SlicePart") {
				return SIMDLoadPart, 0, true
			}
			return SIMDLoadSlice, 0, true
		}
		if strings.HasPrefix(name, "Broadcast") {
			return SIMDBroadcast, 0, true
		}
		if strings.HasPrefix(name, "Mask") && strings.HasSuffix(name, "FromBits") {
			return SIMDToMask, 1, true
		}
		if isMidway && (strings.HasSuffix(name, "FromArch") || strings.Contains(name, "FromArch[")) {
			return SIMDBitcast, 0, true
		}
		return SIMDInvalid, 0, false
	}

	// Verify receiver is a SIMD vector/mask type name (e.g. Float32x4, Int8x16, Mask32x4, Int8s, Float32s).
	if !isSIMDRecvName(recv) {
		return SIMDInvalid, 0, false
	}

	switch name {
	case "Len":
		return SIMDLen, 0, true
	case "StoreArray":
		return SIMDStoreArray, 0, true
	case "Store", "StoreSlice":
		return SIMDStoreSlice, 0, true
	case "StorePart", "StoreSlicePart":
		return SIMDStorePart, 0, true
	case "GetElem":
		return SIMDGetElem, 0, true
	case "SetElem":
		return SIMDSetElem, 0, true

	// Arithmetic
	case "Add":
		return SIMDAdd, 0, true
	case "Sub":
		return SIMDSub, 0, true
	case "Mul":
		return SIMDMul, 0, true
	case "Div":
		return SIMDDiv, 0, true
	case "Neg":
		return SIMDNeg, 0, true
	case "Abs":
		return SIMDAbs, 0, true
	case "Sqrt":
		return SIMDSqrt, 0, true
	case "Min":
		return SIMDMin, 0, true
	case "Max":
		return SIMDMax, 0, true
	case "Ceil":
		return SIMDCeil, 0, true
	case "Floor":
		return SIMDFloor, 0, true
	case "Round", "RoundToEven":
		return SIMDRound, 0, true
	case "Trunc":
		return SIMDTrunc, 0, true
	case "AddSaturated", "SaturatedAdd":
		return SIMDAddSat, 0, true
	case "SubSaturated", "SaturatedSub":
		return SIMDSubSat, 0, true
	case "Average":
		return SIMDAverage, 0, true
	case "MulAdd", "FMA":
		return SIMDMulAdd, 0, true
	case "ConcatAddPairs", "AddPairs":
		return SIMDAddPairs, 0, true
	case "MulWidenLo":
		return SIMDMulWidenLo, 0, true
	case "MulWidenHi":
		return SIMDMulWidenHi, 0, true

	// Bitwise & Shifts
	case "And":
		return SIMDAnd, 0, true
	case "Or":
		return SIMDOr, 0, true
	case "Xor":
		return SIMDXor, 0, true
	case "Not":
		return SIMDNot, 0, true
	case "AndNot":
		return SIMDAndNot, 0, true
	case "OrNot":
		return SIMDOrNot, 0, true
	case "ShiftAllLeft":
		return SIMDShiftAllLeft, 0, true
	case "ShiftAllRight":
		return SIMDShiftAllRight, 0, true
	case "Shift":
		return SIMDShift, 0, true
	case "ShiftSaturated":
		return SIMDShiftSaturated, 0, true
	case "RotateAllLeft":
		return SIMDRotateAllLeft, 0, true
	case "RotateAllRight":
		return SIMDRotateAllRight, 0, true
	case "OnesCount":
		return SIMDOnesCount, 0, true
	case "LeadingZeros":
		return SIMDLeadingZeros, 0, true
	case "LeadingSignBits":
		return SIMDLeadingSignBits, 0, true

	// Comparisons & Masks
	case "Equal":
		return SIMDEqual, 0, true
	case "NotEqual":
		return SIMDNotEqual, 0, true
	case "Less":
		return SIMDLess, 0, true
	case "LessEqual":
		return SIMDLessEqual, 0, true
	case "Greater":
		return SIMDGreater, 0, true
	case "GreaterEqual":
		return SIMDGreaterEqual, 0, true
	case "bitSelect", "BitSelect":
		// Go 1.27 archsimd ARM64 bitSelect / WASM BitSelect(x, y, mask): (x & mask) | (y &^ mask)
		return SIMDIfElse, 2, true
	case "bitSelectNot", "blend":
		// Go 1.27 archsimd ARM64 bitSelectNot / AMD64 blend(y, x, mask): (x & mask) | (y &^ mask)
		return SIMDIfElse, 3, true
	case "asMask":
		return SIMDBitcast, 0, true
	case "broadcast1To2", "broadcast1To4", "broadcast1To8", "broadcast1To16", "broadcast1To32", "broadcast1To64":
		return SIMDBroadcast, 1, true
	case "IfElse":
		return SIMDIfElse, 0, true
	case "Merge":
		return SIMDIfElse, 1, true
	case "Masked":
		return SIMDMasked, 0, true
	case "ToBits":
		return SIMDToBits, 0, true
	case "ToMask":
		return SIMDToMask, 0, true

	// Reductions
	case "ReduceSum", "Sum":
		return SIMDReduceSum, 0, true
	case "reduceSum":
		return SIMDReduceSum, 1, true
	case "ReduceMin":
		return SIMDReduceMin, 0, true
	case "reduceMin":
		return SIMDReduceMin, 1, true
	case "ReduceMax":
		return SIMDReduceMax, 0, true
	case "reduceMax":
		return SIMDReduceMax, 1, true

	// Permutes & Table/Crypto
	case "InterleaveLo":
		return SIMDInterleaveLo, 0, true
	case "InterleaveHi":
		return SIMDInterleaveHi, 0, true
	case "InterleaveEven":
		return SIMDInterleaveEven, 0, true
	case "InterleaveOdd":
		return SIMDInterleaveOdd, 0, true
	case "ConcatEven":
		return SIMDConcatEven, 0, true
	case "ConcatOdd":
		return SIMDConcatOdd, 0, true
	case "HiToLo":
		return SIMDHiToLo, 0, true
	case "ConcatShiftBytesRight":
		return SIMDConcatShiftBytesRight, 0, true
	case "LookupOrZero":
		return SIMDLookupOrZero, 0, true
	case "CarrylessMultiplyEven", "carrylessMultiplyWidenLo":
		return SIMDCarrylessMul, 0, true
	case "CarrylessMultiplyOdd":
		return SIMDCarrylessMul, 1, true
	case "CarrylessMultiplyEvenOdd":
		return SIMDCarrylessMul, 2, true
	case "CarrylessMultiplyOddEven":
		return SIMDCarrylessMul, 3, true
	case "AESEncryptOneRound":
		return SIMDAESEnc, 0, true
	}

	// Prefix-family operations (BitsTo*, ReshapeTo*, As*, ConvertTo*, ExtendLo*, TruncTo*, SaturateTo*, ToInt*).
	switch {
	case strings.HasPrefix(name, "BitsTo"), strings.HasPrefix(name, "ReshapeTo"), strings.HasPrefix(name, "As"):
		return SIMDBitcast, 0, true
	case strings.HasPrefix(name, "ToInt"), strings.HasPrefix(name, "ToUint"):
		if strings.HasPrefix(recv, "Mask") {
			return SIMDMaskToInt, 0, true
		}
		return SIMDBitcast, 0, true
	case strings.HasPrefix(name, "ConvertTo"), strings.HasPrefix(name, "ConvertLo"), strings.HasPrefix(name, "ExtendLo"):
		return SIMDConvert, 0, true
	case strings.HasPrefix(name, "ExtendHi"):
		return SIMDConvert, 1, true
	case strings.HasPrefix(name, "TruncTo"):
		return SIMDTruncTo, 0, true
	case strings.HasPrefix(name, "SaturateTo"):
		return SIMDSaturateTo, 0, true
	}

	_ = pkg
	_ = retTid
	return SIMDInvalid, 0, false
}

func isSIMDRecvName(recv string) bool {
	if strings.HasPrefix(recv, "(*") && strings.HasSuffix(recv, ")") {
		recv = recv[2 : len(recv)-1]
	}
	for _, pfx := range []string{"Int8", "Int16", "Int32", "Int64", "Uint8", "Uint16", "Uint32", "Uint64", "Float32", "Float64", "Mask8", "Mask16", "Mask32", "Mask64"} {
		if strings.HasPrefix(recv, pfx) && len(recv) > len(pfx) {
			tail := recv[len(pfx):]
			if tail == "s" || tail[0] == 'x' {
				return true
			}
		}
	}
	return false
}
