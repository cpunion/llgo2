//go:build llgo2

package runtime

import "unsafe"

// Pure-Go runtime hooks for Go 1.24+ weak.Pointer and runtime.AddCleanup.
// Stores the pointed-to address directly in a single-word indirect cell so
// unique.Handle[T] and net/netip work with zero extra C code.

//go:linkname weakRegister weak.runtime_registerWeakPointer
func weakRegister(p unsafe.Pointer) unsafe.Pointer {
	cell := new(unsafe.Pointer)
	*cell = p
	return unsafe.Pointer(cell)
}

//go:linkname weakMakeStrong weak.runtime_makeStrongFromWeak
func weakMakeStrong(u unsafe.Pointer) unsafe.Pointer {
	if u == nil {
		return nil
	}
	return *(*unsafe.Pointer)(u)
}
