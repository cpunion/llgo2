//go:build llgo2

package runtime

import "unsafe"

// Pure-Go runtime hooks required by GOROOT internal/godebug and runtime.write.

//go:linkname c_write_raw C.write
func c_write_raw(fd int32, buf unsafe.Pointer, count uintptr) int64

func write(fd uintptr, p unsafe.Pointer, n int32) int32 {
	if n <= 0 {
		return 0
	}
	return int32(c_write_raw(int32(fd), p, uintptr(n)))
}

//go:linkname godebugSetUpdate internal/godebug.setUpdate
func godebugSetUpdate(update func(string, string)) {}

//go:linkname godebugSetNewIncNonDefault internal/godebug.setNewIncNonDefault
func godebugSetNewIncNonDefault(newIncNonDefault func(string) func()) {}

//go:linkname godebugRegisterMetric internal/godebug.registerMetric
func godebugRegisterMetric(name string, read func() uint64) {}
