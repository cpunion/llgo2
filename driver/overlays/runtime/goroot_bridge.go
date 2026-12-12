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

var staticASCII = [128]byte{
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
	0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
	0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
	0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
	0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
	0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
}

//go:linkname rtRuneToStr __llgo2_rune_to_str
func rtRuneToStr(out *string, r int64) {
	if uint64(r) < 128 {
		*out = unsafe.String(&staticASCII[r], 1)
		return
	}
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
