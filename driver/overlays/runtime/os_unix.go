//go:build llgo2

package runtime

import "unsafe"

// Real GOROOT syscall, time, os, internal/poll, and internal/syscall/unix hooks.

//go:linkname syscallSyscalln syscall.syscalln
func syscallSyscalln(fn uintptr, args ...uintptr) (r1, r2, err uintptr) {
	var p *uintptr
	if len(args) > 0 {
		p = &args[0]
	}
	err = rtDarwinSyscallN(fn, p, int64(len(args)), &r1, &r2)
	return r1, r2, err
}

//go:linkname syscallRawsyscalln syscall.rawsyscalln
func syscallRawsyscalln(fn uintptr, args ...uintptr) (r1, r2, err uintptr) {
	return syscallSyscalln(fn, args...)
}

//go:linkname syscallRuntimeEnvs syscall.runtime_envs
func syscallRuntimeEnvs() []string {
	n := rtEnvCount()
	out := make([]string, n)
	for i := int64(0); i < n; i++ {
		var l int64
		p := rtEnvPtr(i, &l)
		out[i] = unsafe.String(p, int(l))
	}
	return out
}

//go:linkname syscallRuntimeSetenv syscall.runtimeSetenv
func syscallRuntimeSetenv(k, v string) {
	rtSetenv(unsafe.StringData(k), int64(len(k)), unsafe.StringData(v), int64(len(v)))
}

//go:linkname syscallRuntimeUnsetenv syscall.runtimeUnsetenv
func syscallRuntimeUnsetenv(k string) {
	rtUnsetenv(unsafe.StringData(k), int64(len(k)))
}

//go:linkname syscallRuntimeClearenv syscall.runtimeClearenv
func syscallRuntimeClearenv(env map[string]int) {
	for k := range env {
		rtUnsetenv(unsafe.StringData(k), int64(len(k)))
	}
}

//go:linkname syscallBeforeFork syscall.runtime_BeforeFork
func syscallBeforeFork() {}

//go:linkname syscallAfterFork syscall.runtime_AfterFork
func syscallAfterFork() {}

//go:linkname syscallAfterForkInChild syscall.runtime_AfterForkInChild
func syscallAfterForkInChild() {}

//go:linkname syscallBeforeExec syscall.runtime_BeforeExec
func syscallBeforeExec() {}

//go:linkname syscallAfterExec syscall.runtime_AfterExec
func syscallAfterExec() {}

//go:linkname syscallExitImpl syscall.Exit
func syscallExitImpl(code int) { rtExit(int32(code)) }

//go:linkname syscallGetpagesizeImpl syscall.Getpagesize
func syscallGetpagesizeImpl() int { return int(rtGetpagesize()) }

//go:linkname timeRuntimeNow time.runtimeNow
func timeRuntimeNow() (sec int64, nsec int32, mono int64) {
	rtRealtimeNow(&sec, &nsec, &mono)
	return sec, nsec, mono
}

//go:linkname timeRuntimeNano time.runtimeNano
func timeRuntimeNano() int64 {
	return rtNanotime()
}

//go:linkname timeRuntimeIsBubbled time.runtimeIsBubbled
func timeRuntimeIsBubbled() bool { return false }

//go:linkname timeSleep time.Sleep
func timeSleep(ns int64) {
	rtSleepNs(ns)
}

//go:linkname timeNewTimer time.newTimer
func timeNewTimer(when, period int64, f func(any, uintptr, int64), arg any, cp unsafe.Pointer) unsafe.Pointer {
	return rtAlloc(64, 0, 0)
}

//go:linkname timeStopTimer time.stopTimer
func timeStopTimer(t unsafe.Pointer) bool { return false }

//go:linkname timeResetTimer time.resetTimer
func timeResetTimer(t unsafe.Pointer, when, period int64) bool { return false }

//go:linkname osRuntimeArgs os.runtime_args
func osRuntimeArgs() []string {
	n := rtArgCount()
	out := make([]string, n)
	for i := int64(0); i < n; i++ {
		var l int64
		p := rtArgPtr(i, &l)
		out[i] = unsafe.String(p, int(l))
	}
	return out
}

//go:linkname osBeforeExit os.runtime_beforeExit
func osBeforeExit(exitCode int) {}

//go:linkname osSigpipe os.sigpipe
func osSigpipe() {}

//go:linkname runtimeFcntlImpl runtime.fcntl
func runtimeFcntlImpl(fd, cmd, arg int32) (int32, int32) {
	var e int32
	r := rtFcntl(fd, cmd, arg, &e)
	return r, e
}

//go:linkname unixGostring internal/syscall/unix.gostring
func unixGostring(p *byte) string {
	if p == nil {
		return ""
	}
	return unsafe.String(p, int(rtCStrLen(p)))
}

//go:linkname pollSemacquire internal/poll.runtime_Semacquire
func pollSemacquire(sema *uint32) { rtSemaAcquire(sema) }

//go:linkname pollSemrelease internal/poll.runtime_Semrelease
func pollSemrelease(sema *uint32) { rtSemaRelease(sema) }

//go:linkname pollServerInit internal/poll.runtime_pollServerInit
func pollServerInit() {}

//go:linkname pollOpen internal/poll.runtime_pollOpen
func pollOpen(fd uintptr) (uintptr, int) { return 0, 1 }

//go:linkname pollClose internal/poll.runtime_pollClose
func pollClose(ctx uintptr) {}

//go:linkname pollWait internal/poll.runtime_pollWait
func pollWait(ctx uintptr, mode int) int { return 0 }

//go:linkname pollWaitCanceled internal/poll.runtime_pollWaitCanceled
func pollWaitCanceled(ctx uintptr, mode int) {}

//go:linkname pollReset internal/poll.runtime_pollReset
func pollReset(ctx uintptr, mode int) int { return 0 }

//go:linkname pollSetDeadline internal/poll.runtime_pollSetDeadline
func pollSetDeadline(ctx uintptr, d int64, mode int) {}

//go:linkname pollUnblock internal/poll.runtime_pollUnblock
func pollUnblock(ctx uintptr) {}

//go:linkname pollIsServerDescriptor internal/poll.runtime_isPollServerDescriptor
func pollIsServerDescriptor(fd uintptr) bool { return false }
