//go:build llgo2

package runtime

import (
	"internal/abi"
	"unsafe"
)

// Go 1.24 internal/runtime/maps.mapKeyError hook (moved into internal/runtime/maps in Go 1.25).
//go:linkname mapsKeyError internal/runtime/maps.mapKeyError
func mapsKeyError(t *abi.SwissMapType, p unsafe.Pointer) error {
	if t != nil && t.Key != nil && t.Key.Equal == nil {
		return plainError("hash of unhashable type " + rtAbiTypeString(unsafe.Pointer(t.Key)))
	}
	return nil
}
