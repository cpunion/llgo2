// Package layout implements the single canonical physical layout engine
// (*layout.Context) shared across types2 (as types2.Sizes), Unified HIR,
// Go-MIR, ABI lowering, GC pointer bitmaps, and DWARF emission.
//
// It implements all LLGo2 layout rules defined in doc/design/language-spec.md
// section 5.1 with zero type-graph cloning.
package layout

import (
	"math"
	"sync"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
	"github.com/xgo-dev/llgo2/meta"
	"github.com/xgo-dev/llgo2/target"
)

// TypeLayout holds the complete physical layout and GC pointer map of a Go type.
type TypeLayout struct {
	Size        int64
	Align       int64
	Offsets     []int64 // Struct field byte offsets (nil for non-structs)
	PtrBytes    int64   // Length of pointer-bearing prefix in bytes (for GoGC ptrdata)
	PtrBitmap   []byte  // 1 bit per GoWordSize slot in [0, PtrBytes)
	HasPointers bool
	HostLayout  bool // True when struct contains structs.HostLayout
	LegacyC     bool // True when struct has legacy //llgo:cdecl / //llgo:type C
}

// Context is the single canonical layout calculator for a target.Spec.
// It directly implements types2.Sizes so compile-time unsafe.Sizeof,
// unsafe.Alignof, and unsafe.Offsetof match backend lowering 100%.
type Context struct {
	Spec *target.Spec
	Meta *meta.FrontMeta

	mu    sync.RWMutex
	cache map[types2.Type]*TypeLayout
}

// NewContext creates a canonical layout Context for spec and side-table m.
func NewContext(spec *target.Spec, m *meta.FrontMeta) *Context {
	return &Context{
		Spec:  spec,
		Meta:  m,
		cache: make(map[types2.Type]*TypeLayout),
	}
}

// Alignof implements types2.Sizes.
func (c *Context) Alignof(T types2.Type) int64 {
	return c.Layout(T).Align
}

// Sizeof implements types2.Sizes.
func (c *Context) Sizeof(T types2.Type) int64 {
	return c.Layout(T).Size
}

// Offsetsof implements types2.Sizes.
func (c *Context) Offsetsof(fields []*types2.Var) []int64 {
	offsets, _, _, _ := c.layoutFields(fields, false, false)
	return offsets
}

// Layout returns the cached canonical TypeLayout for T.
func (c *Context) Layout(T types2.Type) *TypeLayout {
	if T == nil {
		return &TypeLayout{Align: 1}
	}
	c.mu.RLock()
	if l, ok := c.cache[T]; ok {
		c.mu.RUnlock()
		return l
	}
	c.mu.RUnlock()

	l := c.compute(T)

	c.mu.Lock()
	c.cache[T] = l
	c.mu.Unlock()
	return l
}

func (c *Context) compute(T types2.Type) *TypeLayout {
	word := c.Spec.GoWordSize
	ptr := c.Spec.PointerSize
	maxAlign := c.Spec.MaxAlign

	// Check named-type LLGo attributes before stripping to Underlying().
	cc := c.Meta.TypeCallConv(T)
	legacyC := c.Meta.IsLegacyCStruct(T)

	// Check sync/atomic.align64 marker (8-byte alignment on 32-bit targets).
	if isAtomicAlign64(T) {
		return &TypeLayout{Size: 0, Align: 8}
	}

	// ADR-07: Native first-class SIMD vector & mask layout with target alignments
	// (arm64: 16B cap; amd64: 16/32/64B; wasm: 16B; non-pointer data).
	if elemT, lanes, _, isVec := SIMDVectorSpec(T, c.Spec.GOARCH); isVec {
		elemLay := c.Layout(elemT)
		sz := elemLay.Size * lanes
		al := SIMDVectorAlign(sz, c.Spec.GOARCH)
		return &TypeLayout{
			Size:        sz,
			Align:       al,
			PtrBytes:    0,
			HasPointers: false,
		}
	}

	u := T.Underlying()
	switch t := u.(type) {
	case *types2.Basic:
		return c.layoutBasic(t)

	case *types2.Pointer, *types2.Map, *types2.Chan:
		return c.pointerLayout(word)

	case *types2.Signature:
		// Native //llgo:cdecl / //llgo:stdcall function pointer is 1 physical pointer word;
		// ordinary Go function value is a uniform 1-word *funcval (ADR-08 Option 2).
		if cc == directive.CallConvC || cc == directive.CallConvStdcall {
			return &TypeLayout{
				Size:        ptr,
				Align:       clampAlign(ptr, maxAlign),
				PtrBytes:    0, // Native code pointer is not a GC heap pointer
				HasPointers: false,
			}
		}
		// Uniform 1-word *funcval pointing to {fnPtr, captures...}.
		return c.pointerLayout(word)

	case *types2.Interface:
		// {typeDesc/itab (slot 0), dataPtr (slot 1)}
		bm := make([]byte, 1)
		bm[0] = (1 << 0) | (1 << 1)
		return &TypeLayout{
			Size:        2 * word,
			Align:       clampAlign(word, maxAlign),
			PtrBytes:    2 * word,
			PtrBitmap:   bm,
			HasPointers: true,
		}

	case *types2.Slice:
		// {dataPtr (slot 0), len (slot 1), cap (slot 2)}
		bm := make([]byte, 1)
		bm[0] = 1 << 0
		return &TypeLayout{
			Size:        3 * word,
			Align:       clampAlign(word, maxAlign),
			PtrBytes:    word,
			PtrBitmap:   bm,
			HasPointers: true,
		}

	case *types2.Array:
		n := t.Len()
		elem := c.Layout(t.Elem())
		if n == 0 || elem.Size == 0 {
			return &TypeLayout{Size: 0, Align: elem.Align}
		}
		if n < 0 || elem.Size < 0 || elem.Size > math.MaxInt64/n {
			return &TypeLayout{Size: -1, Align: elem.Align}
		}
		total := n * elem.Size
		if !elem.HasPointers {
			return &TypeLayout{Size: total, Align: elem.Align}
		}
		ptrBytes := (n-1)*elem.Size + elem.PtrBytes
		var bm []byte
		if ptrBytes <= (1 << 24) {
			bm = c.buildArrayBitmap(n, elem, ptrBytes)
		}
		return &TypeLayout{
			Size:        total,
			Align:       elem.Align,
			PtrBytes:    ptrBytes,
			PtrBitmap:   bm,
			HasPointers: true,
		}

	case *types2.Struct:
		hostLayout := hasHostLayoutField(t)
		fields := make([]*types2.Var, t.NumFields())
		for i := 0; i < t.NumFields(); i++ {
			fields[i] = t.Field(i)
		}
		offsets, size, align, hasPtrs := c.layoutFields(fields, hostLayout, legacyC)
		var ptrBytes int64
		var bm []byte
		if hasPtrs {
			ptrBytes, bm = c.buildStructBitmap(fields, offsets, legacyC)
		}
		return &TypeLayout{
			Size:        size,
			Align:       align,
			Offsets:     offsets,
			PtrBytes:    ptrBytes,
			PtrBitmap:   bm,
			HasPointers: hasPtrs,
			HostLayout:  hostLayout,
			LegacyC:     legacyC,
		}

	default:
		return &TypeLayout{Size: word, Align: clampAlign(word, maxAlign)}
	}
}

func (c *Context) layoutBasic(t *types2.Basic) *TypeLayout {
	word := c.Spec.GoWordSize
	maxAlign := c.Spec.MaxAlign
	switch t.Kind() {
	case types2.Bool, types2.Int8, types2.Uint8:
		return &TypeLayout{Size: 1, Align: 1}
	case types2.Int16, types2.Uint16:
		return &TypeLayout{Size: 2, Align: clampAlign(2, maxAlign)}
	case types2.Int32, types2.Uint32, types2.Float32:
		return &TypeLayout{Size: 4, Align: clampAlign(4, maxAlign)}
	case types2.Int64, types2.Uint64, types2.Float64, types2.Complex64:
		if t.Kind() == types2.Complex64 {
			return &TypeLayout{Size: 8, Align: clampAlign(4, maxAlign)}
		}
		return &TypeLayout{Size: 8, Align: clampAlign(8, maxAlign)}
	case types2.Complex128:
		return &TypeLayout{Size: 16, Align: clampAlign(8, maxAlign)}
	case types2.Int, types2.Uint, types2.Uintptr:
		return &TypeLayout{Size: word, Align: clampAlign(word, maxAlign)}
	case types2.UnsafePointer:
		return c.pointerLayout(word)
	case types2.String:
		// {dataPtr (slot 0), len (slot 1)}
		bm := make([]byte, 1)
		bm[0] = 1 << 0
		return &TypeLayout{
			Size:        2 * word,
			Align:       clampAlign(word, maxAlign),
			PtrBytes:    word,
			PtrBitmap:   bm,
			HasPointers: true,
		}
	default:
		return &TypeLayout{Size: word, Align: clampAlign(word, maxAlign)}
	}
}

func (c *Context) pointerLayout(width int64) *TypeLayout {
	bm := make([]byte, 1)
	bm[0] = 1 << 0
	return &TypeLayout{
		Size:        width,
		Align:       clampAlign(width, c.Spec.MaxAlign),
		PtrBytes:    width,
		PtrBitmap:   bm,
		HasPointers: true,
	}
}

func (c *Context) layoutFields(fields []*types2.Var, hostLayout, legacyC bool) (offsets []int64, size, align int64, hasPtrs bool) {
	n := len(fields)
	if n == 0 {
		return nil, 0, 1, false
	}
	offsets = make([]int64, n)
	align = 1
	var off int64
	overflow := false
	for i, f := range fields {
		ft := f.Type()
		fSize, fAlign, fHasPtr := c.fieldMetrics(ft, legacyC)
		if fAlign > align {
			align = fAlign
		}
		if overflow || fSize < 0 {
			overflow = true
			offsets[i] = -1
			continue
		}
		if fAlign > 1 && off > math.MaxInt64-(fAlign-1) {
			overflow = true
			offsets[i] = -1
			continue
		}
		off = alignUp(off, fAlign)
		offsets[i] = off
		if fSize > math.MaxInt64-off {
			overflow = true
			continue
		}
		off += fSize
		if fHasPtr {
			hasPtrs = true
		}
	}
	if overflow {
		return offsets, -1, align, hasPtrs
	}
	// Go spec & LLGo contract: a non-empty struct ending in a zero-sized field
	// gets 1 byte of protective trailing padding before final struct alignment
	// so taking the address of the trailing field does not point past the object.
	if off > 0 {
		lastSize, _, _ := c.fieldMetrics(fields[n-1].Type(), legacyC)
		if lastSize == 0 {
			if off == math.MaxInt64 {
				return offsets, -1, align, hasPtrs
			}
			off++
		}
	}
	if align > 1 && off > math.MaxInt64-(align-1) {
		return offsets, -1, align, hasPtrs
	}
	size = alignUp(off, align)
	return offsets, size, align, hasPtrs
}

func (c *Context) fieldMetrics(ft types2.Type, legacyC bool) (size, align int64, hasPtr bool) {
	// Legacy struct-level //llgo:cdecl on Wasm32 narrows pointer and uintptr fields to 4 bytes.
	if legacyC && c.Spec.IsWasm32WideGo() {
		switch u := ft.Underlying().(type) {
		case *types2.Pointer:
			return 4, 4, true
		case *types2.Basic:
			if u.Kind() == types2.Uintptr {
				return 4, 4, false
			}
			if u.Kind() == types2.UnsafePointer {
				return 4, 4, true
			}
		}
	}
	fl := c.Layout(ft)
	return fl.Size, fl.Align, fl.HasPointers
}

func (c *Context) buildArrayBitmap(n int64, elem *TypeLayout, ptrBytes int64) []byte {
	word := c.Spec.GoWordSize
	if word <= 0 || ptrBytes <= 0 {
		return nil
	}
	totalSlots := (ptrBytes + word - 1) / word
	bm := make([]byte, (totalSlots+7)/8)
	for i := int64(0); i < n; i++ {
		base := i * elem.Size
		copyBitmap(bm, base, elem.PtrBitmap, elem.PtrBytes, word)
	}
	return bm
}

func (c *Context) buildStructBitmap(fields []*types2.Var, offsets []int64, legacyC bool) (int64, []byte) {
	word := c.Spec.GoWordSize
	var maxPtrEnd int64
	for i, f := range fields {
		fl := c.Layout(f.Type())
		if !fl.HasPointers {
			continue
		}
		pb := fl.PtrBytes
		if legacyC && c.Spec.IsWasm32WideGo() {
			if _, ok := f.Type().Underlying().(*types2.Pointer); ok {
				pb = 4
			}
		}
		if end := offsets[i] + pb; end > maxPtrEnd {
			maxPtrEnd = end
		}
	}
	if maxPtrEnd == 0 {
		return 0, nil
	}
	totalSlots := (maxPtrEnd + word - 1) / word
	bm := make([]byte, (totalSlots+7)/8)
	for i, f := range fields {
		fl := c.Layout(f.Type())
		if !fl.HasPointers {
			continue
		}
		copyBitmap(bm, offsets[i], fl.PtrBitmap, fl.PtrBytes, word)
	}
	return maxPtrEnd, bm
}

func copyBitmap(dst []byte, byteOff int64, src []byte, srcPtrBytes, word int64) {
	if word <= 0 || len(src) == 0 || srcPtrBytes <= 0 {
		return
	}
	slots := (srcPtrBytes + word - 1) / word
	baseSlot := byteOff / word
	for s := int64(0); s < slots; s++ {
		if (src[s/8] & (1 << uint(s%8))) != 0 {
			ds := baseSlot + s
			if int(ds/8) < len(dst) {
				dst[ds/8] |= 1 << uint(ds%8)
			}
		}
	}
}

func hasHostLayoutField(st *types2.Struct) bool {
	for i := 0; i < st.NumFields(); i++ {
		if isHostLayoutType(st.Field(i).Type()) {
			return true
		}
	}
	return false
}

func isHostLayoutType(t types2.Type) bool {
	t = types2.Unalias(t)
	named, ok := t.(*types2.Named)
	if !ok || named.Obj() == nil {
		return false
	}
	pkg := named.Obj().Pkg()
	if pkg == nil {
		return false
	}
	if pkg.Path() == "structs" && named.Obj().Name() == "HostLayout" {
		return true
	}
	// Also recognize internal compatibility marker aliases for Go 1.20-1.22.
	if named.Obj().Name() == "HostLayout" && (pkg.Path() == "internal/structs" || pkg.Name() == "structs") {
		return true
	}
	return false
}

func isAtomicAlign64(t types2.Type) bool {
	named, ok := types2.Unalias(t).(*types2.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return false
	}
	return named.Obj().Pkg().Path() == "sync/atomic" && named.Obj().Name() == "align64"
}

func alignUp(v, align int64) int64 {
	if align <= 1 {
		return v
	}
	return (v + align - 1) &^ (align - 1)
}

func clampAlign(a, maxAlign int64) int64 {
	if a < 1 {
		return 1
	}
	if maxAlign > 0 && a > maxAlign {
		return maxAlign
	}
	return a
}
