//go:build llgo2

package runtime

// Go 1.22-1.25 Darwin libc syscall entrypoints (Go 1.26+ replaced these with syscall.syscalln).

//go:linkname syscallRawSyscall syscall.rawSyscall
func syscallRawSyscall(fn, a1, a2, a3 uintptr) (r1, r2, err uintptr) {
	args := [3]uintptr{a1, a2, a3}
	err = rtDarwinSyscallN(fn, &args[0], 3, &r1, &r2)
	return r1, r2, err
}

//go:linkname syscallRawSyscall6 syscall.rawSyscall6
func syscallRawSyscall6(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2, err uintptr) {
	args := [6]uintptr{a1, a2, a3, a4, a5, a6}
	err = rtDarwinSyscallN(fn, &args[0], 6, &r1, &r2)
	return r1, r2, err
}

//go:linkname syscallSyscall syscall.syscall
func syscallSyscall(fn, a1, a2, a3 uintptr) (r1, r2, err uintptr) {
	return syscallRawSyscall(fn, a1, a2, a3)
}

//go:linkname syscallSyscallX syscall.syscallX
func syscallSyscallX(fn, a1, a2, a3 uintptr) (r1, r2, err uintptr) {
	return syscallRawSyscall(fn, a1, a2, a3)
}

//go:linkname syscallSyscallPtr syscall.syscallPtr
func syscallSyscallPtr(fn, a1, a2, a3 uintptr) (r1, r2, err uintptr) {
	return syscallRawSyscall(fn, a1, a2, a3)
}

//go:linkname syscallSyscall6 syscall.syscall6
func syscallSyscall6(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2, err uintptr) {
	return syscallRawSyscall6(fn, a1, a2, a3, a4, a5, a6)
}

//go:linkname syscallSyscall6X syscall.syscall6X
func syscallSyscall6X(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2, err uintptr) {
	return syscallRawSyscall6(fn, a1, a2, a3, a4, a5, a6)
}

//go:linkname syscallSyscall9 syscall.syscall9
func syscallSyscall9(fn, a1, a2, a3, a4, a5, a6, a7, a8, a9 uintptr) (r1, r2, err uintptr) {
	args := [9]uintptr{a1, a2, a3, a4, a5, a6, a7, a8, a9}
	err = rtDarwinSyscallN(fn, &args[0], 9, &r1, &r2)
	return r1, r2, err
}
