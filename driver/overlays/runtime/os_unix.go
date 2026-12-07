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
	godebugNotifyEnv(k, v)
}

//go:linkname syscallRuntimeUnsetenv syscall.runtimeUnsetenv
func syscallRuntimeUnsetenv(k string) {
	rtUnsetenv(unsafe.StringData(k), int64(len(k)))
	godebugNotifyEnv(k, "")
}

//go:linkname syscallRuntimeClearenv syscall.runtimeClearenv
func syscallRuntimeClearenv(env map[string]int) {
	for k := range env {
		rtUnsetenv(unsafe.StringData(k), int64(len(k)))
	}
	godebugNotifyEnv("GODEBUG", "")
}

//go:linkname syscallBeforeFork syscall.runtime_BeforeFork
func syscallBeforeFork() { rtGCBeforeFork() }

//go:linkname syscallAfterFork syscall.runtime_AfterFork
func syscallAfterFork() { rtGCAfterFork() }

//go:linkname syscallAfterForkInChild syscall.runtime_AfterForkInChild
func syscallAfterForkInChild() { rtGCAfterForkChild() }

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
	if b := rtSynctestCurBubble(); b != nil {
		ns := rtSynctestNow(b)
		return ns / 1_000_000_000, int32(ns % 1_000_000_000), 0
	}
	rtRealtimeNow(&sec, &nsec, &mono)
	return sec, nsec, mono
}

// Go 1.22-1.23 time.now (renamed to time.runtimeNow in Go 1.24).
//go:linkname timeNowLegacy time.now
func timeNowLegacy() (sec int64, nsec int32, mono int64) {
	return timeRuntimeNow()
}

//go:linkname timeRuntimeNano time.runtimeNano
func timeRuntimeNano() int64 {
	if b := rtSynctestCurBubble(); b != nil {
		return rtSynctestNow(b)
	}
	return rtNanotime()
}

//go:linkname timeRuntimeIsBubbled time.runtimeIsBubbled
func timeRuntimeIsBubbled() bool {
	return rtSynctestCurBubble() != nil
}

//go:linkname timeSleep time.Sleep
func timeSleep(ns int64) {
	if b := rtSynctestCurBubble(); b != nil {
		if ns <= 0 {
			Gosched()
			return
		}
		rtSynctestSleep(b, ns)
		return
	}
	if ns <= 0 {
		Gosched()
		return
	}
	if coro := rtSleepParkBegin(); coro != nil {
		armSleepTimer(ns, coro)
		rtSleepParkCommit(coro)
		return
	}
	rtSleepNs(ns)
}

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
func osSigpipe() { rtRaiseSigpipe() }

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

//go:linkname runtimeEntersyscall runtime.entersyscall
func runtimeEntersyscall() { rtEnterSyscall() }

//go:linkname runtimeExitsyscall runtime.exitsyscall
func runtimeExitsyscall() { rtExitSyscall() }

// Referenced by syscall/asm_linux_amd64.s (when 0, falls back to SYS_gettimeofday).
var vdsoGettimeofdaySym uintptr

//go:linkname runtimeVgetrandom runtime.vgetrandom
func runtimeVgetrandom(p []byte, flags uint32) (ret int, supported bool) {
	return 0, false
}

//go:linkname syscallRawVforkSyscall syscall.rawVforkSyscall
func syscallRawVforkSyscall(trap, a1, a2, a3 uintptr) (r1 uintptr, err uintptr) {
	r1 = rtLinuxRawVforkSyscall(trap, a1, a2, a3, &err)
	return r1, err
}

//go:linkname syscallDoAllThreadsSyscall syscall.runtime_doAllThreadsSyscall
func syscallDoAllThreadsSyscall(trap, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2, err uintptr) {
	r1 = rtLinuxSyscall6(trap, a1, a2, a3, a4, a5, a6, &err)
	return r1, 0, err
}

//go:linkname syscallCgocaller syscall.cgocaller
func syscallCgocaller(fn unsafe.Pointer, args ...uintptr) uintptr {
	var p *uintptr
	if len(args) > 0 {
		p = &args[0]
	}
	var r1, r2 uintptr
	rtDarwinSyscallN(uintptr(fn), p, int64(len(args)), &r1, &r2)
	return r1
}

//go:linkname pollSemacquire internal/poll.runtime_Semacquire
func pollSemacquire(sema *uint32) { rtSemaAcquire(sema) }

//go:linkname pollSemrelease internal/poll.runtime_Semrelease
func pollSemrelease(sema *uint32) { rtSemaRelease(sema) }
