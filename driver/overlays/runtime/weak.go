//go:build llgo2

package runtime

import "unsafe"

// Pure-Go runtime hooks for Go 1.24+ weak.Pointer backed by C GC weak registry
// (__llgo2_weak_register / __llgo2_weak_load) so weak handles deduplicate per
// target object and are automatically cleared to nil when the object is swept.

//go:linkname weakRegister weak.runtime_registerWeakPointer
func weakRegister(p unsafe.Pointer) unsafe.Pointer {
	if p == nil {
		return nil
	}
	return rtWeakRegister(p)
}

//go:linkname weakMakeStrong weak.runtime_makeStrongFromWeak
func weakMakeStrong(u unsafe.Pointer) unsafe.Pointer {
	if u == nil {
		return nil
	}
	return rtWeakLoad(u)
}
