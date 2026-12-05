package layout

import (
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

// SIMDVectorSpec identifies Go 1.27 simd/archsimd and simd (Midway) vector and
// mask types and resolves them to their scalar element type, lane count, and
// mask flag for the target architecture (ADR-07).
func SIMDVectorSpec(T types2.Type, goarch string) (elem types2.Type, lanes int64, isMask bool, ok bool) {
	if T == nil {
		return nil, 0, false, false
	}
	if named, isNamed := types2.Unalias(T).(*types2.Named); isNamed && named.Obj() != nil && named.Obj().Pkg() != nil {
		pkgPath := named.Obj().Pkg().Path()
		name := named.Obj().Name()
		switch pkgPath {
		case "simd/archsimd", "simd/internal/bridge":
			return parseArchSIMDTypeName(name)
		case "simd":
			return parseMidwaySIMDTypeName(name, goarch)
		}
	}
	// Fallback for defined types over archsimd vector structs (e.g. `type MyVec archsimd.Float32x4`):
	// Go 1.27 archsimd vector/mask structs have the exact shape `struct { <tag> v128/v256/v512; vals [N]Elem }`.
	if st, isStruct := T.Underlying().(*types2.Struct); isStruct && st.NumFields() == 2 {
		f0 := st.Field(0)
		f1 := st.Field(1)
		if f0 != nil && f1 != nil {
			if tagNamed, ok := types2.Unalias(f0.Type()).(*types2.Named); ok &&
				tagNamed.Obj() != nil && tagNamed.Obj().Pkg() != nil &&
				tagNamed.Obj().Pkg().Path() == "simd/archsimd" {
				tn := tagNamed.Obj().Name()
				if tn == "v128" || tn == "v256" || tn == "v512" {
					if arr, ok := f1.Type().Underlying().(*types2.Array); ok && arr.Len() > 0 {
						if elemBasic, ok := arr.Elem().Underlying().(*types2.Basic); ok {
							isMask := false
							if named, ok := types2.Unalias(T).(*types2.Named); ok && named.Obj() != nil {
								isMask = strings.HasPrefix(named.Obj().Name(), "Mask")
							}
							return elemBasic, arr.Len(), isMask, true
						}
					}
				}
			}
		}
	}
	return nil, 0, false, false
}

// SIMDVectorAlign returns the target-ABI alignment for a SIMD vector of byte
// width vecSize (ADR-07):
//   - arm64: capped at 16 bytes (NEON Q-register alignment)
//   - amd64: natural width (16 / 32 / 64 bytes for SSE / AVX / AVX-512)
//   - wasm / other: 16 bytes (v128)
func SIMDVectorAlign(vecSize int64, goarch string) int64 {
	if vecSize <= 0 {
		return 1
	}
	switch goarch {
	case "amd64":
		return vecSize
	case "arm64":
		if vecSize > 16 {
			return 16
		}
		return vecSize
	default:
		if vecSize > 16 {
			return 16
		}
		return vecSize
	}
}

func parseArchSIMDTypeName(name string) (types2.Type, int64, bool, bool) {
	xIdx := strings.LastIndexByte(name, 'x')
	if xIdx <= 0 || xIdx+1 >= len(name) {
		return nil, 0, false, false
	}
	lanes, err := strconv.ParseInt(name[xIdx+1:], 10, 64)
	if err != nil || lanes <= 0 || (lanes&(lanes-1)) != 0 {
		return nil, 0, false, false
	}
	prefix := name[:xIdx]
	switch prefix {
	case "Int8":
		return types2.Typ[types2.Int8], lanes, false, true
	case "Int16":
		return types2.Typ[types2.Int16], lanes, false, true
	case "Int32":
		return types2.Typ[types2.Int32], lanes, false, true
	case "Int64":
		return types2.Typ[types2.Int64], lanes, false, true
	case "Uint8":
		return types2.Typ[types2.Uint8], lanes, false, true
	case "Uint16":
		return types2.Typ[types2.Uint16], lanes, false, true
	case "Uint32":
		return types2.Typ[types2.Uint32], lanes, false, true
	case "Uint64":
		return types2.Typ[types2.Uint64], lanes, false, true
	case "Float32":
		return types2.Typ[types2.Float32], lanes, false, true
	case "Float64":
		return types2.Typ[types2.Float64], lanes, false, true
	case "Mask8":
		return types2.Typ[types2.Int8], lanes, true, true
	case "Mask16":
		return types2.Typ[types2.Int16], lanes, true, true
	case "Mask32":
		return types2.Typ[types2.Int32], lanes, true, true
	case "Mask64":
		return types2.Typ[types2.Int64], lanes, true, true
	default:
		return nil, 0, false, false
	}
}

func parseMidwaySIMDTypeName(name string, goarch string) (types2.Type, int64, bool, bool) {
	// Baseline vector register width: 128-bit (16 bytes) universally supported across
	// arm64 NEON, wasm128, and baseline amd64 SSE2/SSE4.1.
	const vecBytes = int64(16)
	_ = goarch
	switch name {
	case "Int8s":
		return types2.Typ[types2.Int8], vecBytes / 1, false, true
	case "Int16s":
		return types2.Typ[types2.Int16], vecBytes / 2, false, true
	case "Int32s":
		return types2.Typ[types2.Int32], vecBytes / 4, false, true
	case "Int64s":
		return types2.Typ[types2.Int64], vecBytes / 8, false, true
	case "Uint8s":
		return types2.Typ[types2.Uint8], vecBytes / 1, false, true
	case "Uint16s":
		return types2.Typ[types2.Uint16], vecBytes / 2, false, true
	case "Uint32s":
		return types2.Typ[types2.Uint32], vecBytes / 4, false, true
	case "Uint64s":
		return types2.Typ[types2.Uint64], vecBytes / 8, false, true
	case "Float32s":
		return types2.Typ[types2.Float32], vecBytes / 4, false, true
	case "Float64s":
		return types2.Typ[types2.Float64], vecBytes / 8, false, true
	case "Mask8s":
		return types2.Typ[types2.Int8], vecBytes / 1, true, true
	case "Mask16s":
		return types2.Typ[types2.Int16], vecBytes / 2, true, true
	case "Mask32s":
		return types2.Typ[types2.Int32], vecBytes / 4, true, true
	case "Mask64s":
		return types2.Typ[types2.Int64], vecBytes / 8, true, true
	default:
		return nil, 0, false, false
	}
}
