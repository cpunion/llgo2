//go:build llgo2

package runtime

import "unsafe"

// Bridge symbols allowing unmodified GOROOT Go 1.24-1.26 src/runtime/alg.go
// + hash{32,64}.go to compile with zero source patches.

type stringStruct struct {
	str unsafe.Pointer
	len int
}

type maptype = abiMapType

func isDirectIface(t *_type) bool { return t.IsDirectIface() }

//go:linkname llgo2MemhashBridge runtime.memhash
func llgo2MemhashBridge(p unsafe.Pointer, h, s uintptr) uintptr {
	return memhashFallback(p, h, s)
}

//go:linkname llgo2Memhash32Bridge runtime.memhash32
func llgo2Memhash32Bridge(p unsafe.Pointer, h uintptr) uintptr {
	return memhash32Fallback(p, h)
}

//go:linkname llgo2Memhash64Bridge runtime.memhash64
func llgo2Memhash64Bridge(p unsafe.Pointer, h uintptr) uintptr {
	return memhash64Fallback(p, h)
}

//go:linkname llgo2StrhashBridge runtime.strhash
func llgo2StrhashBridge(a unsafe.Pointer, h uintptr) uintptr {
	x := (*stringStruct)(a)
	return memhashFallback(x.str, h, uintptr(x.len))
}

// Satisfied by unmodified GOROOT internal/bytealg assembly (compiled via p9ir).
func memequal(a, b unsafe.Pointer, size uintptr) bool
func memequal_varlen(a, b unsafe.Pointer) bool

func bootstrapRand() uint64 { return rand() }
