//go:build llgo2

package runtime

// Go <= 1.22 Linux syscall.RawSyscall6 push-linkname.
// In Go 1.22, runtime/internal/syscall pushed this symbol to syscall; Go 1.23+
// moved the body into syscall/syscall_linux.go calling internal/runtime/syscall.Syscall6.

//go:linkname syscallLinuxRawSyscall6Go122 syscall.RawSyscall6
//go:nosplit
//go:uintptrkeepalive
func syscallLinuxRawSyscall6Go122(trap, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2, err uintptr) {
	r1 = rtLinuxRawSyscall6(trap, a1, a2, a3, a4, a5, a6, &err)
	return r1, 0, err
}
