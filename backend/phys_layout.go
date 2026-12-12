package backend

import (
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/target"
)

// PhysTypeInfo holds the canonical physical LLVM/Core-IR layout and 64-word GC
// pointer metadata for a hir.TypeDesc on a given target.Info.
type PhysTypeInfo struct {
	Size    int64
	Align   int64
	PtrData int64
	Bitmap  uint64
}

func alignUpPhys(v, a int64) int64 {
	if a <= 1 {
		return v
	}
	return (v + a - 1) &^ (a - 1)
}

func maxPhys64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// ComputePhysLayouts computes canonical physical (Size, Align, PtrData, Bitmap)
// for every TypeDesc in types, reconciling wasm32-wide-go (PtrSize != WordSize)
// pointer bitmaps to physical pointer offsets. Shared across mir/lower and
// backend/tier0 so all backends agree 100% on ABI & GC layouts.
func ComputePhysLayouts(types []hir.TypeDesc, typeGC []TypeGCInfo, ti target.Info) []PhysTypeInfo {
	n := len(types)
	out := make([]PhysTypeInfo, n)
	computed := make([]bool, n)
	wa := ti.WordAlign()

	var calcSizeAlign func(tid hir.TypeID, depth int) (int64, int64)
	calcSizeAlign = func(tid hir.TypeID, depth int) (int64, int64) {
		if tid == 0 || int(tid) >= n {
			return 0, 1
		}
		if computed[tid] {
			return out[tid].Size, out[tid].Align
		}
		if depth > 64 {
			return ti.WordSize, wa
		}
		td := &types[tid]
		var sz, al int64
		switch td.Kind {
		case hir.TypeInvalid, hir.TypeVoid:
			sz, al = 0, 1
		case hir.TypeBool, hir.TypeInt8, hir.TypeUint8:
			sz, al = 1, 1
		case hir.TypeInt16, hir.TypeUint16:
			sz, al = 2, 2
		case hir.TypeInt32, hir.TypeUint32, hir.TypeFloat32:
			sz, al = 4, 4
		case hir.TypeInt64, hir.TypeUint64, hir.TypeFloat64:
			sz, al = 8, ti.I64Align
		case hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
			sz, al = ti.WordSize, wa
		case hir.TypeComplex64:
			sz, al = 8, 4
		case hir.TypeComplex128:
			sz, al = 16, ti.I64Align
		case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
			sz, al = ti.PtrSize, ti.PtrSize
		case hir.TypeString:
			al = maxPhys64(ti.PtrSize, wa)
			off := alignUpPhys(ti.PtrSize, wa) + ti.WordSize
			sz = alignUpPhys(off, al)
		case hir.TypeSlice:
			al = maxPhys64(ti.PtrSize, wa)
			off := alignUpPhys(ti.PtrSize, wa) + ti.WordSize
			off = alignUpPhys(off, wa) + ti.WordSize
			sz = alignUpPhys(off, al)
		case hir.TypeInterface:
			sz, al = 2*ti.PtrSize, ti.PtrSize
		case hir.TypeArray:
			if td.Size == 0 && td.Len > 65536 {
				sz, al = 0, 1
			} else {
				esz, eal := calcSizeAlign(td.Elem, depth+1)
				if td.Len <= 0 {
					sz, al = 0, eal
				} else {
					sz, al = td.Len*esz, eal
				}
			}
		case hir.TypeVector:
			esz, _ := calcSizeAlign(td.Elem, depth+1)
			lanes := td.Len
			if lanes <= 0 {
				lanes = 1
			}
			sz = lanes * esz
			al = sz
			if al <= 0 {
				al = 1
			}
		case hir.TypeStruct, hir.TypeTuple:
			var off int64
			al = 1
			for _, f := range td.Fields {
				fsz, fal := calcSizeAlign(f.Type, depth+1)
				if fal > al {
					al = fal
				}
				off = alignUpPhys(off, fal) + fsz
			}
			sz = alignUpPhys(off, al)
		default:
			sz, al = ti.WordSize, wa
		}
		if al <= 0 {
			al = 1
		}
		out[tid].Size = sz
		out[tid].Align = al
		computed[tid] = true
		return sz, al
	}

	for i := 1; i < n; i++ {
		calcSizeAlign(hir.TypeID(i), 0)
		if i < len(typeGC) {
			out[i].PtrData = typeGC[i].PtrData
			out[i].Bitmap = typeGC[i].Bitmap
		} else {
			out[i].PtrData = types[i].PtrBytes
		}
	}

	// Reconcile wasm32-wide-go (PtrSize != WordSize): recompute exact physical
	// (PtrData, Bitmap) using physical 4-byte pointer offsets.
	if ti.PtrSize > 0 && ti.WordSize > 0 && ti.PtrSize != ti.WordSize {
		psz := ti.PtrSize
		var scanTy func(tid hir.TypeID, baseOff int64, maxEnd *int64, bm *uint64, depth int)
		scanTy = func(tid hir.TypeID, baseOff int64, maxEnd *int64, bm *uint64, depth int) {
			if tid == 0 || int(tid) >= n || depth > 64 {
				return
			}
			td := &types[tid]
			markPtr := func(off int64) {
				w := off / psz
				if w < 64 {
					*bm |= uint64(1) << uint(w)
				}
				if off+psz > *maxEnd {
					*maxEnd = off + psz
				}
			}
			switch td.Kind {
			case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature,
				hir.TypeString, hir.TypeSlice:
				markPtr(baseOff)
			case hir.TypeInterface:
				markPtr(baseOff)
				markPtr(baseOff + psz)
			case hir.TypeStruct, hir.TypeTuple:
				var off int64
				for _, f := range td.Fields {
					fsz, fal := out[f.Type].Size, out[f.Type].Align
					if fal <= 0 {
						fal = 1
					}
					off = alignUpPhys(off, fal)
					scanTy(f.Type, baseOff+off, maxEnd, bm, depth+1)
					off += fsz
				}
			case hir.TypeArray:
				if td.Len <= 0 || td.Elem == 0 || int(td.Elem) >= n {
					return
				}
				var elemEnd int64
				var elemBM uint64
				scanTy(td.Elem, 0, &elemEnd, &elemBM, depth+1)
				if elemEnd == 0 {
					return
				}
				esz := out[td.Elem].Size
				lastEnd := baseOff + (td.Len-1)*esz + elemEnd
				if lastEnd > *maxEnd {
					*maxEnd = lastEnd
				}
				for ei := int64(0); ei < td.Len; ei++ {
					off := baseOff + ei*esz
					if off >= 64*psz {
						break
					}
					var dummy int64
					scanTy(td.Elem, off, &dummy, bm, depth+1)
				}
			}
		}
		for i := 1; i < n; i++ {
			k := types[i].Kind
			if k == hir.TypeVoid || k == hir.TypeInvalid || k == hir.TypeSignature {
				continue
			}
			var maxEnd int64
			var bm uint64
			scanTy(hir.TypeID(i), 0, &maxEnd, &bm, 0)
			out[i].PtrData = maxEnd
			out[i].Bitmap = bm
		}
	}

	return out
}

// ComputeOnePhysLayout computes the physical layout and 64-word GC metadata
// for a newly interned hir.TypeDesc using physOf to resolve child TypeIDs.
func ComputeOnePhysLayout(td hir.TypeDesc, ti target.Info, physOf func(hir.TypeID) PhysTypeInfo) PhysTypeInfo {
	wa := ti.WordAlign()
	switch td.Kind {
	case hir.TypeInvalid, hir.TypeVoid:
		return PhysTypeInfo{Size: 0, Align: 1}
	case hir.TypeBool, hir.TypeInt8, hir.TypeUint8:
		return PhysTypeInfo{Size: 1, Align: 1}
	case hir.TypeInt16, hir.TypeUint16:
		return PhysTypeInfo{Size: 2, Align: 2}
	case hir.TypeInt32, hir.TypeUint32, hir.TypeFloat32:
		return PhysTypeInfo{Size: 4, Align: 4}
	case hir.TypeInt64, hir.TypeUint64, hir.TypeFloat64:
		return PhysTypeInfo{Size: 8, Align: ti.I64Align}
	case hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
		return PhysTypeInfo{Size: ti.WordSize, Align: wa}
	case hir.TypeComplex64:
		return PhysTypeInfo{Size: 8, Align: 4}
	case hir.TypeComplex128:
		return PhysTypeInfo{Size: 16, Align: ti.I64Align}
	case hir.TypeUnsafePtr, hir.TypePointer, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
		return PhysTypeInfo{Size: ti.PtrSize, Align: ti.PtrSize, PtrData: ti.PtrSize, Bitmap: 1}
	case hir.TypeString:
		a := maxPhys64(ti.PtrSize, wa)
		off1 := alignUpPhys(ti.PtrSize, wa)
		sz := alignUpPhys(off1+ti.WordSize, a)
		return PhysTypeInfo{Size: sz, Align: a, PtrData: ti.PtrSize, Bitmap: 1}
	case hir.TypeSlice:
		a := maxPhys64(ti.PtrSize, wa)
		off1 := alignUpPhys(ti.PtrSize, wa)
		off2 := alignUpPhys(off1+ti.WordSize, wa)
		sz := alignUpPhys(off2+ti.WordSize, a)
		return PhysTypeInfo{Size: sz, Align: a, PtrData: ti.PtrSize, Bitmap: 1}
	case hir.TypeInterface:
		return PhysTypeInfo{Size: 2 * ti.PtrSize, Align: ti.PtrSize, PtrData: 2 * ti.PtrSize, Bitmap: 3}
	case hir.TypeVector:
		ep := physOf(td.Elem)
		lanes := td.Len
		if lanes <= 0 {
			lanes = 1
		}
		sz := lanes * ep.Size
		al := sz
		if al <= 0 {
			al = 1
		}
		return PhysTypeInfo{Size: sz, Align: al}
	case hir.TypeArray:
		ep := physOf(td.Elem)
		n := td.Len
		if n < 0 {
			n = 0
		}
		if n == 0 || ep.Size == 0 {
			al := ep.Align
			if al <= 0 {
				al = 1
			}
			return PhysTypeInfo{Size: 0, Align: al}
		}
		var pd int64
		var bm uint64
		if ep.PtrData > 0 {
			pd = (n-1)*ep.Size + ep.PtrData
			for i := int64(0); i < n; i++ {
				baseWord := (i * ep.Size) / ti.PtrSize
				if baseWord >= 64 {
					break
				}
				bm |= ep.Bitmap << uint(baseWord)
			}
		}
		return PhysTypeInfo{Size: n * ep.Size, Align: ep.Align, PtrData: pd, Bitmap: bm}
	case hir.TypeStruct, hir.TypeTuple:
		var off int64
		maxA := int64(1)
		var pd int64
		var bm uint64
		for _, f := range td.Fields {
			fp := physOf(f.Type)
			fa := fp.Align
			if fa <= 0 {
				fa = 1
			}
			if fa > maxA {
				maxA = fa
			}
			off = alignUpPhys(off, fa)
			if fp.PtrData > 0 {
				if end := off + fp.PtrData; end > pd {
					pd = end
				}
				baseWord := off / ti.PtrSize
				if baseWord < 64 {
					bm |= fp.Bitmap << uint(baseWord)
				}
			}
			off += fp.Size
		}
		sz := alignUpPhys(off, maxA)
		return PhysTypeInfo{Size: sz, Align: maxA, PtrData: pd, Bitmap: bm}
	default:
		return PhysTypeInfo{Size: ti.WordSize, Align: wa}
	}
}
