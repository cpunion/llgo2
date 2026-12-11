package watchdog

import (
	"sync/atomic"
	"unsafe"
)

func StoreUint32(addr *uint32, val uint32) {
	atomic.StoreUint32(addr, val)
}

func Disable() {
	StoreUint32((*uint32)(unsafe.Pointer(uintptr(0x3ff480A4))), 0x50D83AA1)

	StoreUint32((*uint32)(unsafe.Pointer(uintptr(0x3ff4808C))), 0)
	StoreUint32((*uint32)(unsafe.Pointer(uintptr(0x3ff5f048))), 0)
}
