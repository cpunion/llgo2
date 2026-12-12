// Package lower implements llgo2's pure-Go 1.20 semantic lowering passes from
// High/Low Go-MIR to Core-IR (RTTI descriptors, vtables, GC metadata,
// specialized struct eq/hash helpers, package registration ctors, and entry
// wrappers), shared across LLVM, Pure-Go Tier-0, and future backends.
package lower

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/target"
)

const (
	rtypeMagic      uint64 = 0x4C4C474F32525459
	stubFuncTypeOff int32  = 0x7FFFFFFF
)

// targetInfo caches target ABI, binary format, and layout properties derived
// once from target.Spec (aligned with backend/wire.computeTargetCaps).
type targetInfo struct {
	ptrSize      int64
	wordSize     int64
	i64Align     int64
	isWasm       bool
	isEmbedded   bool
	isWindows    bool
	isDarwin     bool
	isLinux      bool
	isMachO      bool
	isELF        bool
	isNativeGoGC bool
	useRelMachO  bool
	useSwiftSelf bool
	useDwarfEH   bool
}

func computeTargetInfo(spec *target.Spec) targetInfo {
	ti := targetInfo{
		ptrSize:  8,
		wordSize: 8,
		i64Align: 8,
	}
	if spec == nil {
		ti.isNativeGoGC = true
		ti.useSwiftSelf = true
		return ti
	}
	if spec.PointerSize > 0 {
		ti.ptrSize = spec.PointerSize
	}
	if spec.GoWordSize > 0 {
		ti.wordSize = spec.GoWordSize
	}
	triple := spec.Triple
	if strings.Contains(triple, "wasm") {
		ti.isWasm = true
	}
	if strings.Contains(triple, "none") ||
		strings.Contains(triple, "eabi") ||
		strings.Contains(triple, "xtensa") ||
		strings.Contains(triple, "riscv32") ||
		strings.Contains(triple, "thumb") {
		ti.isEmbedded = true
	}
	if strings.Contains(triple, "windows") {
		ti.isWindows = true
	}
	if strings.Contains(triple, "apple") ||
		strings.Contains(triple, "darwin") ||
		strings.Contains(triple, "macos") {
		ti.isDarwin = true
		ti.isMachO = true
	}
	if strings.Contains(triple, "linux") {
		ti.isLinux = true
	}
	if !ti.isWasm && !ti.isWindows && !ti.isMachO {
		ti.isELF = true
	}
	if !ti.isWasm && !ti.isEmbedded {
		ti.isNativeGoGC = true
	}
	ti.useRelMachO = !ti.isWasm && ti.isMachO
	ti.useSwiftSelf = !ti.isWasm
	isArm64 := strings.Contains(triple, "aarch64") || strings.Contains(triple, "arm64")
	isX8664 := strings.Contains(triple, "x86_64") || strings.Contains(triple, "amd64")
	ti.useDwarfEH = !ti.isWasm && (ti.isDarwin || ti.isLinux) && (isArm64 || isX8664)
	// Linux/ELF i386 SysV ABI aligns i64 to 4 bytes; all other supported targets
	// (64-bit, Windows MSVC i386, Wasm32, ARM32 EABI, RISC-V 32, Xtensa) align i64 to 8.
	if ti.isLinux && ti.ptrSize == 4 &&
		(strings.HasPrefix(triple, "i386") || strings.HasPrefix(triple, "i486") ||
			strings.HasPrefix(triple, "i586") || strings.HasPrefix(triple, "i686")) {
		ti.i64Align = 4
	}
	return ti
}

func alignUp64(v, a int64) int64 {
	if a <= 1 {
		return v
	}
	return (v + a - 1) &^ (a - 1)
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// metaLayoutSize returns sizeof(llgo2_rtype_meta) for ti.
// Struct layout: { i64 magic, i64 hash, ptr name, i64 name_len, ptr methods, i64 num_methods }.
// On Mach-O rel32, field 2 is { i32 name_off, i32 pad } (8 bytes = ptrSize on 64-bit).
func (ti targetInfo) metaLayoutSize() int64 {
	var off int64
	off = alignUp64(off, ti.i64Align) + 8 // magic
	off = alignUp64(off, ti.i64Align) + 8 // hash
	if ti.useRelMachO {
		off = alignUp64(off, 4) + 8 // i32 off + i32 pad
	} else {
		off = alignUp64(off, ti.ptrSize) + ti.ptrSize // name ptr
	}
	off = alignUp64(off, ti.i64Align) + 8             // name_len
	off = alignUp64(off, ti.ptrSize) + ti.ptrSize     // methods ptr
	off = alignUp64(off, ti.i64Align) + 8             // num_methods
	return alignUp64(off, maxInt64(ti.i64Align, ti.ptrSize))
}

// rtypeBaseSize returns sizeof(abi.Type) and alignof(abi.Type) for ti.
// { word Size_, word PtrBytes, i32 Hash, i8 TFlag, i8 Align_, i8 FieldAlign_, i8 Kind_,
//   ptr Equal, ptr GCData, i32 Str, i32 PtrToThis }.
func (ti targetInfo) rtypeBaseLayout() (size, align int64) {
	wa := ti.wordAlign()
	var off int64
	maxA := int64(1)
	add := func(sz, al int64) {
		if al > maxA {
			maxA = al
		}
		off = alignUp64(off, al) + sz
	}
	add(ti.wordSize, wa)        // Size_
	add(ti.wordSize, wa)        // PtrBytes
	add(4, 4)                   // Hash
	add(1, 1)                   // TFlag
	add(1, 1)                   // Align_
	add(1, 1)                   // FieldAlign_
	add(1, 1)                   // Kind_
	add(ti.ptrSize, ti.ptrSize) // Equal
	add(ti.ptrSize, ti.ptrSize) // GCData
	add(4, 4)                   // Str
	add(4, 4)                   // PtrToThis
	return alignUp64(off, maxA), maxA
}

func (ti targetInfo) wordAlign() int64 {
	if ti.wordSize == 8 {
		return ti.i64Align
	}
	return ti.wordSize
}

func (ti targetInfo) sliceLayout() (size, align int64) {
	wa := ti.wordAlign()
	maxA := maxInt64(ti.ptrSize, wa)
	var off int64
	off += ti.ptrSize
	off = alignUp64(off, wa) + ti.wordSize
	off = alignUp64(off, wa) + ti.wordSize
	return alignUp64(off, maxA), maxA
}

// byteBuf constructs little-endian binary data with static GlobalRelocs,
// enforcing exact C/LLVM struct field alignment.
type byteBuf struct {
	data   []byte
	relocs []backend.GlobalReloc
	ti     targetInfo
}

func newByteBuf(ti targetInfo, capHint int) *byteBuf {
	return &byteBuf{
		data: make([]byte, 0, capHint),
		ti:   ti,
	}
}

func (b *byteBuf) pos() int64 { return int64(len(b.data)) }

func (b *byteBuf) align(a int64) {
	if a <= 1 {
		return
	}
	p := int64(len(b.data))
	np := alignUp64(p, a)
	for p < np {
		b.data = append(b.data, 0)
		p++
	}
}

func (b *byteBuf) u8(v uint8) {
	b.data = append(b.data, v)
}

func (b *byteBuf) u16(v uint16) {
	b.align(2)
	var tmp [2]byte
	binary.LittleEndian.PutUint16(tmp[:], v)
	b.data = append(b.data, tmp[:]...)
}

func (b *byteBuf) u32(v uint32) {
	b.align(4)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], v)
	b.data = append(b.data, tmp[:]...)
}

func (b *byteBuf) i32(v int32) {
	b.u32(uint32(v))
}

func (b *byteBuf) u64(v uint64) {
	b.align(b.ti.i64Align)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], v)
	b.data = append(b.data, tmp[:]...)
}

func (b *byteBuf) i64(v int64) {
	b.u64(uint64(v))
}

func (b *byteBuf) word(v uint64) {
	if b.ti.wordSize == 8 {
		b.u64(v)
	} else {
		b.u32(uint32(v))
	}
}

func (b *byteBuf) ptrNull() {
	b.align(b.ti.ptrSize)
	for i := int64(0); i < b.ti.ptrSize; i++ {
		b.data = append(b.data, 0)
	}
}

func (b *byteBuf) ptrIntRaw(v uint64) {
	b.align(b.ti.ptrSize)
	if b.ti.ptrSize == 8 {
		var tmp [8]byte
		binary.LittleEndian.PutUint64(tmp[:], v)
		b.data = append(b.data, tmp[:]...)
	} else {
		var tmp [4]byte
		binary.LittleEndian.PutUint32(tmp[:], uint32(v))
		b.data = append(b.data, tmp[:]...)
	}
}

func (b *byteBuf) ptrSym(sym string, addend int64, isFunc bool) {
	b.align(b.ti.ptrSize)
	off := uint32(len(b.data))
	for i := int64(0); i < b.ti.ptrSize; i++ {
		b.data = append(b.data, 0)
	}
	if sym != "" {
		b.relocs = append(b.relocs, backend.GlobalReloc{
			Offset:       off,
			Kind:         backend.RelocAbsPtr,
			TargetSym:    sym,
			Addend:       addend,
			TargetIsFunc: isFunc,
		})
	}
}

func (b *byteBuf) ptrRef(ref backend.GlobalSymRef) {
	b.ptrSym(ref.Sym, ref.Addend, false)
}

func (b *byteBuf) rel32(targetSym string, targetAddend int64, targetIsFunc bool, baseSym string, baseAddend int64) {
	b.align(4)
	off := uint32(len(b.data))
	b.data = append(b.data, 0, 0, 0, 0)
	if targetSym != "" {
		b.relocs = append(b.relocs, backend.GlobalReloc{
			Offset:        off,
			Kind:          backend.RelocRel32,
			TargetSym:     targetSym,
			Addend:        targetAddend,
			RelBaseSym:    baseSym,
			RelBaseAddend: baseAddend,
			TargetIsFunc:  targetIsFunc,
		})
	}
}

func (b *byteBuf) rawBytes(p []byte) {
	b.data = append(b.data, p...)
}

// physTypeInfo stores physical LLVM-aligned layout and GC pointer metadata
// matching UnitLowering::toLLVMType + cshim_emit.cpp's wasm32-wide-go scan.
type physTypeInfo struct {
	size    int64
	align   int64
	ptrData int64
	bitmap  uint64
}

func computePhysTypeLayouts(types []hir.TypeDesc, typeGC []backend.TypeGCInfo, ti targetInfo) []physTypeInfo {
	n := len(types)
	out := make([]physTypeInfo, n)
	computed := make([]bool, n)

	var calcSizeAlign func(tid hir.TypeID, depth int) (int64, int64)
	calcSizeAlign = func(tid hir.TypeID, depth int) (int64, int64) {
		if tid == 0 || int(tid) >= n || depth > 64 {
			return 0, 1
		}
		if computed[tid] {
			return out[tid].size, out[tid].align
		}
		td := &types[tid]
		var sz, al int64
		wa := ti.wordAlign()
		switch td.Kind {
		case hir.TypeVoid, hir.TypeInvalid:
			sz, al = 0, 1
		case hir.TypeBool, hir.TypeInt8, hir.TypeUint8:
			sz, al = 1, 1
		case hir.TypeInt16, hir.TypeUint16:
			sz, al = 2, 2
		case hir.TypeInt32, hir.TypeUint32, hir.TypeFloat32:
			sz, al = 4, 4
		case hir.TypeInt64, hir.TypeUint64, hir.TypeFloat64:
			sz, al = 8, ti.i64Align
		case hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
			sz, al = ti.wordSize, wa
		case hir.TypeComplex64:
			sz, al = 8, 4
		case hir.TypeComplex128:
			sz, al = 16, ti.i64Align
		case hir.TypeString:
			al = maxInt64(ti.ptrSize, wa)
			sz = alignUp64(alignUp64(ti.ptrSize, wa)+ti.wordSize, al)
		case hir.TypeSlice:
			sz, al = ti.sliceLayout()
		case hir.TypeInterface:
			sz, al = 2*ti.ptrSize, ti.ptrSize
		case hir.TypeSignature, hir.TypeUnsafePtr, hir.TypePointer, hir.TypeMap, hir.TypeChan:
			sz, al = ti.ptrSize, ti.ptrSize
		case hir.TypeArray:
			if td.Size == 0 && td.Len > 65536 {
				sz, al = 0, 1
			} else if td.Len <= 0 {
				_, eal := calcSizeAlign(td.Elem, depth+1)
				sz, al = 0, eal
			} else {
				esz, eal := calcSizeAlign(td.Elem, depth+1)
				sz, al = td.Len*esz, eal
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
				off = alignUp64(off, fal) + fsz
			}
			sz = alignUp64(off, al)
		default:
			sz, al = ti.wordSize, wa
		}
		if al <= 0 {
			al = 1
		}
		out[tid].size = sz
		out[tid].align = al
		computed[tid] = true
		return sz, al
	}

	for i := 1; i < n; i++ {
		calcSizeAlign(hir.TypeID(i), 0)
		if i < len(typeGC) {
			out[i].ptrData = typeGC[i].PtrData
			out[i].bitmap = typeGC[i].Bitmap
		} else {
			out[i].ptrData = types[i].PtrBytes
		}
	}

	// Mirror cshim_emit.cpp:305-352 for wasm32-wide-go (PointerSize != GoWordSize):
	// recompute exact physical (ptrData, bitmap) using physical 4-byte ptr offsets.
	if ti.ptrSize > 0 && ti.wordSize > 0 && ti.ptrSize != ti.wordSize {
		psz := ti.ptrSize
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
					fsz, fal := out[f.Type].size, out[f.Type].align
					if fal <= 0 {
						fal = 1
					}
					off = alignUp64(off, fal)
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
				esz := out[td.Elem].size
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
			out[i].ptrData = maxEnd
			out[i].bitmap = bm
		}
	}

	return out
}

// --- RTTI naming, hashing, and classification helpers (1:1 port of cshim_types.cpp / cshim_rtti.cpp) ---

func fnv1a64(s string) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

func isExportedIdent(s string) bool {
	return len(s) > 0 && s[0] >= 'A' && s[0] <= 'Z'
}

func splitQualName(raw string) (bare, pkg string) {
	if sep := strings.IndexByte(raw, '\x1f'); sep >= 0 {
		return raw[sep+1:], raw[:sep]
	}
	return raw, ""
}

func bareFieldName(raw string) string {
	if sep := strings.IndexByte(raw, '\x1f'); sep >= 0 {
		return raw[sep+1:]
	}
	return raw
}

func isBlankFieldName(raw string) bool {
	if raw == "_" {
		return true
	}
	sep := strings.IndexByte(raw, '\x1f')
	return sep >= 0 && len(raw) == sep+2 && raw[sep+1] == '_'
}

func stripLocalTags(s string) string {
	if !strings.Contains(s, "#$") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if i+1 < len(s) && s[i] == '#' && s[i+1] == '$' {
			i += 2
			for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '_') {
				i++
			}
		} else {
			out.WriteByte(s[i])
			i++
		}
	}
	return out.String()
}

func canonicalStripPkgSep(s string) string {
	if strings.IndexByte(s, '\x1f') < 0 {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\x1f' {
			i++
			for i < len(s) && s[i] != '.' {
				i++
			}
		} else {
			out.WriteByte(s[i])
			i++
		}
	}
	return out.String()
}

func shortPkgDisplayName(full string) string {
	prefixEnd := 0
	for prefixEnd < len(full) && (full[prefixEnd] == '*' || full[prefixEnd] == '[' || full[prefixEnd] == ']') {
		prefixEnd++
	}
	headEnd := strings.IndexByte(full[prefixEnd:], '[')
	if headEnd < 0 {
		headEnd = len(full)
	} else {
		headEnd += prefixEnd
	}
	if sep := strings.IndexByte(full[prefixEnd:headEnd], '\x1f'); sep >= 0 {
		return full[:prefixEnd] + full[prefixEnd+sep+1:]
	}
	if headEnd == 0 {
		return full
	}
	dot := strings.LastIndexByte(full[:headEnd], '.')
	if dot < 0 || dot < prefixEnd {
		return full
	}
	slash := strings.LastIndexByte(full[:dot], '/')
	if slash < 0 || slash < prefixEnd {
		return full
	}
	return full[:prefixEnd] + full[slash+1:]
}

func extractTypePkgPath(rawClean string) string {
	base := rawClean
	if len(base) > 0 && base[0] == '*' {
		base = base[1:]
	}
	headEnd := strings.IndexByte(base, '[')
	if headEnd < 0 {
		headEnd = len(base)
	}
	if sep := strings.IndexByte(base[:headEnd], '\x1f'); sep >= 0 {
		return base[:sep]
	}
	if headEnd == 0 {
		return ""
	}
	dot := strings.LastIndexByte(base[:headEnd], '.')
	if dot >= 0 && dot < headEnd {
		return base[:dot]
	}
	return ""
}

func encodeAbiNameBytes(name, tag string, exported, embedded bool) []byte {
	var flags byte
	if exported {
		flags |= 1 << 0
	}
	if tag != "" {
		flags |= 1 << 1
	}
	if embedded {
		flags |= 1 << 3
	}
	out := make([]byte, 0, 2+len(name)+len(tag)+2)
	out = append(out, flags)
	putVarint := func(n int) {
		for {
			b := byte(n & 0x7f)
			n >>= 7
			if n != 0 {
				b |= 0x80
			}
			out = append(out, b)
			if n == 0 {
				break
			}
		}
	}
	putVarint(len(name))
	out = append(out, name...)
	if tag != "" {
		putVarint(len(tag))
		out = append(out, tag...)
	}
	return out
}

func makeCanonRTypeSym(key string) string {
	if len(key) <= 96 && strings.IndexByte(key, '`') < 0 &&
		strings.IndexByte(key, '\n') < 0 && strings.IndexByte(key, '\x1f') < 0 {
		return "__llgo2_rt." + key
	}
	h1 := fnv1a64(key)
	h2 := fnv1a64(key + "#llgo2")
	return fmt.Sprintf("__llgo2_rt.k.%016x%016x", h1, h2)
}

func toGoABIKind(k hir.TypeKind) uint8 {
	switch k {
	case hir.TypeBool:
		return 1
	case hir.TypeInt:
		return 2
	case hir.TypeInt8:
		return 3
	case hir.TypeInt16:
		return 4
	case hir.TypeInt32:
		return 5
	case hir.TypeInt64:
		return 6
	case hir.TypeUint:
		return 7
	case hir.TypeUint8:
		return 8
	case hir.TypeUint16:
		return 9
	case hir.TypeUint32:
		return 10
	case hir.TypeUint64:
		return 11
	case hir.TypeUintptr:
		return 12
	case hir.TypeFloat32:
		return 13
	case hir.TypeFloat64:
		return 14
	case hir.TypeComplex64:
		return 15
	case hir.TypeComplex128:
		return 16
	case hir.TypeArray:
		return 17
	case hir.TypeChan:
		return 18
	case hir.TypeSignature:
		return 19
	case hir.TypeInterface:
		return 20
	case hir.TypeMap:
		return 21
	case hir.TypePointer:
		return 22
	case hir.TypeSlice:
		return 23
	case hir.TypeString:
		return 24
	case hir.TypeStruct, hir.TypeVector:
		return 25
	case hir.TypeUnsafePtr:
		return 26
	default:
		return 0
	}
}

func primitiveTypeName(k hir.TypeKind) string {
	switch k {
	case hir.TypeBool:
		return "bool"
	case hir.TypeInt:
		return "int"
	case hir.TypeInt8:
		return "int8"
	case hir.TypeInt16:
		return "int16"
	case hir.TypeInt32:
		return "int32"
	case hir.TypeInt64:
		return "int64"
	case hir.TypeUint:
		return "uint"
	case hir.TypeUint8:
		return "uint8"
	case hir.TypeUint16:
		return "uint16"
	case hir.TypeUint32:
		return "uint32"
	case hir.TypeUint64:
		return "uint64"
	case hir.TypeUintptr:
		return "uintptr"
	case hir.TypeFloat32:
		return "float32"
	case hir.TypeFloat64:
		return "float64"
	case hir.TypeComplex64:
		return "complex64"
	case hir.TypeComplex128:
		return "complex128"
	case hir.TypeString:
		return "string"
	case hir.TypeUnsafePtr:
		return "unsafe.Pointer"
	default:
		return ""
	}
}

func isNamedType(types []hir.TypeDesc, tid hir.TypeID, strOf func(hir.StrID) string) bool {
	if tid == 0 || int(tid) >= len(types) {
		return false
	}
	t := &types[tid]
	return (t.Kind >= hir.TypeBool && t.Kind <= hir.TypeUnsafePtr) ||
		t.Kind == hir.TypeComplex64 || t.Kind == hir.TypeComplex128 ||
		strOf(t.Name) != ""
}

func isDirectIfaceType(types []hir.TypeDesc, tid hir.TypeID, depth int) bool {
	if tid == 0 || int(tid) >= len(types) || depth > 16 {
		return false
	}
	td := &types[tid]
	switch td.Kind {
	case hir.TypePointer, hir.TypeMap, hir.TypeChan, hir.TypeUnsafePtr, hir.TypeSignature:
		return true
	case hir.TypeArray:
		return td.Len == 1 && isDirectIfaceType(types, td.Elem, depth+1)
	case hir.TypeStruct:
		return len(td.Fields) == 1 && isDirectIfaceType(types, td.Fields[0].Type, depth+1)
	default:
		return false
	}
}

func isEmptyFuncSig(types []hir.TypeDesc, mtid hir.TypeID) bool {
	if mtid == 0 || int(mtid) >= len(types) {
		return true
	}
	mtd := &types[mtid]
	return mtd.Kind == hir.TypeSignature && len(mtd.Fields) == 0 && mtd.Len == 0
}
