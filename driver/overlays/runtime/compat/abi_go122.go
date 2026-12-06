//go:build llgo2

package runtime

import (
	"internal/abi"
	"unsafe"
)

// Go 1.22 predates internal/abi.ITab and internal/abi.NoEscape (added in Go 1.23).
type itab struct {
	Inter *abi.InterfaceType
	Type  *abi.Type
	Hash  uint32
	_     [4]byte
	Fun   [1]uintptr
}

func noescape(p unsafe.Pointer) unsafe.Pointer {
	x := uintptr(p)
	return unsafe.Pointer(x ^ 0)
}
