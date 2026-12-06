//go:build llgo2

package runtime

import (
	"internal/abi"
	"unsafe"
)

type itab = abi.ITab

func noescape(p unsafe.Pointer) unsafe.Pointer { return abi.NoEscape(p) }
