//go:build llgo2

package runtime

//go:linkname syscallSyscalln syscall.syscalln
//go:nosplit
//go:uintptrkeepalive
func syscallSyscalln(fn uintptr, args ...uintptr) (r1, r2, err uintptr) {
	var p *uintptr
	if len(args) > 0 {
		p = &args[0]
	}
	err = rtDarwinSyscallN(fn, p, int64(len(args)), &r1, &r2)
	return r1, r2, err
}

//go:linkname syscallRawsyscalln syscall.rawsyscalln
//go:nosplit
//go:uintptrkeepalive
func syscallRawsyscalln(fn uintptr, args ...uintptr) (r1, r2, err uintptr) {
	var p *uintptr
	if len(args) > 0 {
		p = &args[0]
	}
	err = rtDarwinRawSyscallN(fn, p, int64(len(args)), &r1, &r2)
	return r1, r2, err
}
