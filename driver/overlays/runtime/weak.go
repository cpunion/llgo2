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

// Go 1.23 internal/weak aliases (promoted to stdlib "weak" in Go 1.24).
//go:linkname internalWeakRegister internal/weak.runtime_registerWeakPointer
func internalWeakRegister(p unsafe.Pointer) unsafe.Pointer {
	return weakRegister(p)
}

//go:linkname internalWeakMakeStrong internal/weak.runtime_makeStrongFromWeak
func internalWeakMakeStrong(u unsafe.Pointer) unsafe.Pointer {
	return weakMakeStrong(u)
}

// Go 1.23-1.24 unique.runtime_registerUniqueMapCleanup hook (replaced by AddCleanup in Go 1.25).
//go:linkname uniqueRegisterCleanup unique.runtime_registerUniqueMapCleanup
func uniqueRegisterCleanup(cleanup func()) {}
