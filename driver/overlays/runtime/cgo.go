//go:build llgo2

package runtime

import "unsafe"

var cgoAlwaysFalse bool

//go:noinline
func cgoUse(any) {}

//go:noinline
func cgoKeepAlive(any) {}

func cgoNoCallback(bool) {}

func cgoCheckPointer(any, any) {}

func cgoCheckResult(any) {}

func throw(s string) {
	panic(s)
}

//go:linkname __llgo2_cgocall C.__llgo2_cgocall
func __llgo2_cgocall(fn unsafe.Pointer, arg uintptr) int32

func cgocall(fn unsafe.Pointer, arg uintptr) int32 {
	return __llgo2_cgocall(fn, arg)
}

func gostring(p *int8) string {
	if p == nil {
		return ""
	}
	n := 0
	base := unsafe.Pointer(p)
	for *(*byte)(unsafe.Add(base, n)) != 0 {
		n++
	}
	return gostringn(p, n)
}

func gostringn(p *int8, l int) string {
	if p == nil || l <= 0 {
		return ""
	}
	src := unsafe.Slice((*byte)(unsafe.Pointer(p)), l)
	buf := make([]byte, l)
	copy(buf, src)
	return unsafe.String(&buf[0], l)
}

func gobytes(p unsafe.Pointer, n int) []byte {
	if p == nil || n <= 0 {
		return nil
	}
	src := unsafe.Slice((*byte)(p), n)
	buf := make([]byte, n)
	copy(buf, src)
	return buf
}

var (
	cgoTraceback  unsafe.Pointer
	cgoContext    unsafe.Pointer
	cgoSymbolizer unsafe.Pointer
)

func SetCgoTraceback(version int, traceback, context, symbolizer unsafe.Pointer) {
	if version != 0 {
		panic("runtime: SetCgoTraceback: unsupported version")
	}
	cgoTraceback = traceback
	cgoContext = context
	cgoSymbolizer = symbolizer
	rtSetCgoTraceback(int32(version), traceback, context, symbolizer)
}
