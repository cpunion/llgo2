//go:build llgo2

package runtime

import (
	"internal/abi"
	"unsafe"
)

// Thin type aliases & bridges allowing unmodified GOROOT src/runtime/{alg,complex,float,utf8}.go
// to compile directly into llgo2's runtime package without patches.

type (
	_type         = abi.Type
	itab          = abi.ITab
	interfacetype = abi.InterfaceType
	arraytype     = abi.ArrayType
	structtype    = abi.StructType
)

type iface struct {
	tab  *itab
	data unsafe.Pointer
}

type eface struct {
	_type *_type
	data  unsafe.Pointer
}

type slice struct {
	array unsafe.Pointer
	len   int
	cap   int
}

type rtype struct {
	*abi.Type
}

func toRType(t *abi.Type) rtype { return rtype{t} }
func (t rtype) string() string  { return rtAbiTypeString(unsafe.Pointer(t.Type)) }

func add(p unsafe.Pointer, x uintptr) unsafe.Pointer { return unsafe.Add(p, x) }
func noescape(p unsafe.Pointer) unsafe.Pointer       { return abi.NoEscape(p) }

//go:linkname sysGetClosurePtr internal/runtime/sys.GetClosurePtr
func sysGetClosurePtr() uintptr { return 0 }

// --- Compiler builtin bridges backed by unmodified GOROOT complex.go & utf8.go ---

//go:linkname rtComplex128Div __llgo2_complex128_div
func rtComplex128Div(a, b, c, d float64, outR, outI *float64) {
	q := complex128div(complex(a, b), complex(c, d))
	if outR != nil {
		*outR = real(q)
	}
	if outI != nil {
		*outI = imag(q)
	}
}

//go:linkname rtUTF8Next __llgo2_utf8_next
func rtUTF8Next(ptr *byte, length, pos int64, outRune *int32) int64 {
	if ptr == nil || pos < 0 || pos >= length {
		if outRune != nil {
			*outRune = runeError
		}
		return length
	}
	s := unsafe.String(ptr, int(length))
	if b := s[pos]; b < runeSelf {
		if outRune != nil {
			*outRune = int32(b)
		}
		return pos + 1
	}
	r, next := decoderune(s, uint(pos))
	if outRune != nil {
		*outRune = r
	}
	return int64(next)
}

//go:linkname rtRuneToStr __llgo2_rune_to_str
func rtRuneToStr(out *string, r int64) {
	var tmp [4]byte
	rr := rune(r)
	if r < 0 || r > maxRune {
		rr = runeError
	}
	n := encoderune(tmp[:], rr)
	buf := make([]byte, n)
	copy(buf, tmp[:n])
	*out = unsafe.String(&buf[0], n)
}

//go:linkname rtRunesToStr __llgo2_runes_to_str
func rtRunesToStr(out *string, ptr *int32, length int64) {
	if ptr == nil || length <= 0 {
		*out = ""
		return
	}
	rs := unsafe.Slice(ptr, int(length))
	var tmp [4]byte
	total := 0
	for _, r := range rs {
		total += encoderune(tmp[:], r)
	}
	if total == 0 {
		*out = ""
		return
	}
	buf := make([]byte, total)
	pos := 0
	for _, r := range rs {
		pos += encoderune(buf[pos:], r)
	}
	*out = unsafe.String(&buf[0], total)
}

//go:linkname rtStrToRunes __llgo2_str_to_runes
func rtStrToRunes(out *rtSliceHdr, ptr *byte, length int64) {
	if ptr == nil || length <= 0 {
		*out = rtSliceHdr{Data: unsafe.Pointer(&zeroVal[0]), Len: 0, Cap: 0}
		return
	}
	s := unsafe.String(ptr, int(length))
	n := 0
	for i := uint(0); i < uint(len(s)); {
		if s[i] < runeSelf {
			i++
		} else {
			_, i = decoderune(s, i)
		}
		n++
	}
	res := make([]rune, n)
	idx := 0
	for i := uint(0); i < uint(len(s)); {
		var r rune
		if s[i] < runeSelf {
			r = rune(s[i])
			i++
		} else {
			r, i = decoderune(s, i)
		}
		res[idx] = r
		idx++
	}
	*out = *(*rtSliceHdr)(unsafe.Pointer(&res))
}
