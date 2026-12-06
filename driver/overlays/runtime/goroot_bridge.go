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
