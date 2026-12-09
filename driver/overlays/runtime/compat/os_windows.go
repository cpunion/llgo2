//go:build llgo2

package runtime

import "unsafe"

// Native Windows stdlib hooks for unmodified GOROOT syscall, internal/syscall/windows,
// and internal/cpu.

//go:linkname winSyscalln syscall.syscalln
//go:nosplit
//go:uintptrkeepalive
func winSyscalln(fn, n uintptr, args ...uintptr) (r1, r2, err uintptr) {
	var p *uintptr
	if len(args) > 0 {
		p = &args[0]
	}
	argc := int64(n)
	if argc > int64(len(args)) {
		argc = int64(len(args))
	}
	err = rtWinSyscallN(fn, p, argc, &r1, &r2)
	return r1, r2, err
}

//go:linkname winCompileCallback syscall.compileCallback
func winCompileCallback(fn any, cleanstack bool) uintptr {
	_ = fn
	_ = cleanstack
	return 0
}

//go:linkname winGetSystemDirectory internal/syscall/windows.GetSystemDirectory
func winGetSystemDirectory() string {
	var buf [512]byte
	n := rtWinGetSystemDir(&buf[0], int64(len(buf)))
	if n <= 0 {
		return `C:\Windows\System32`
	}
	return string(buf[:n])
}

//go:linkname winQueryPerformanceCounter internal/syscall/windows.QueryPerformanceCounter
func winQueryPerformanceCounter() int64 {
	return rtWinQPC()
}

//go:linkname winQueryPerformanceFrequency internal/syscall/windows.QueryPerformanceFrequency
func winQueryPerformanceFrequency() int64 {
	return rtWinQPF()
}

//go:linkname winCPUIsProcessorFeaturePresent internal/cpu.isProcessorFeaturePresent
func winCPUIsProcessorFeaturePresent(feature uint32) bool {
	return rtWinIsProcFeature(feature) != 0
}

var _ = unsafe.Pointer(nil)
