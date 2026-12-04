//go:build llgo2

package runtime

import "unsafe"

// Pure-Go POSIX poll(2) netpoller backing unmodified GOROOT internal/poll,
// os, net, and net/http with zero extra C code.

const (
	pollNoError    = 0
	pollErrClosing = 1
	pollErrTimeout = 2

	sysPOLLIN   int16 = 0x0001
	sysPOLLOUT  int16 = 0x0004
	sysPOLLERR  int16 = 0x0008
	sysPOLLHUP  int16 = 0x0010
	sysPOLLNVAL int16 = 0x0020

	sysF_GETFL int32 = 3
	sysF_SETFL int32 = 4
)

func sysONonblock() int32 {
	if GOOS == "linux" {
		return 0x0800
	}
	return 0x0004
}

type pollFD struct {
	fd      int32
	events  int16
	revents int16
}

type pollDesc struct {
	fd      int32
	closing int32
	rd      int64 // read deadline (nanotime), 0 = none, <0 = expired
	wd      int64 // write deadline (nanotime), 0 = none, <0 = expired
}

//go:linkname c_poll C.poll
func c_poll(fds unsafe.Pointer, nfds uint32, timeout int32) int32

//go:linkname pollServerInit internal/poll.runtime_pollServerInit
func pollServerInit() {}

//go:linkname pollOpen internal/poll.runtime_pollOpen
func pollOpen(fd uintptr) (uintptr, int) {
	rtSchedEnsureBG()
	var e int32
	flags := rtFcntl(int32(fd), sysF_GETFL, 0, &e)
	nb := sysONonblock()
	if e == 0 && flags >= 0 && flags&nb == 0 {
		rtFcntl(int32(fd), sysF_SETFL, flags|nb, &e)
	}
	pd := &pollDesc{fd: int32(fd)}
	return uintptr(unsafe.Pointer(pd)), 0
}

//go:linkname pollClose internal/poll.runtime_pollClose
func pollClose(ctx uintptr) {
	if ctx == 0 {
		return
	}
	pd := (*pollDesc)(unsafe.Pointer(ctx))
	pd.closing = 1
}

//go:linkname pollReset internal/poll.runtime_pollReset
func pollReset(ctx uintptr, mode int) int {
	if ctx == 0 {
		return pollErrClosing
	}
	pd := (*pollDesc)(unsafe.Pointer(ctx))
	if pd.closing != 0 {
		return pollErrClosing
	}
	if mode == 'r' && pd.rd < 0 {
		return pollErrTimeout
	}
	if mode == 'w' && pd.wd < 0 {
		return pollErrTimeout
	}
	return pollNoError
}

//go:linkname pollSetDeadline internal/poll.runtime_pollSetDeadline
func pollSetDeadline(ctx uintptr, d int64, mode int) {
	if ctx == 0 {
		return
	}
	pd := (*pollDesc)(unsafe.Pointer(ctx))
	var deadline int64
	if d > 0 {
		deadline = rtNanotime() + d
		if deadline <= 0 {
			deadline = 1<<63 - 1
		}
	} else if d < 0 {
		deadline = -1
	}
	if mode == 'r' || mode == 'r'+'w' {
		pd.rd = deadline
	}
	if mode == 'w' || mode == 'r'+'w' {
		pd.wd = deadline
	}
}

//go:linkname pollUnblock internal/poll.runtime_pollUnblock
func pollUnblock(ctx uintptr) {
	if ctx == 0 {
		return
	}
	pd := (*pollDesc)(unsafe.Pointer(ctx))
	pd.closing = 1
}

//go:linkname pollWait internal/poll.runtime_pollWait
func pollWait(ctx uintptr, mode int) int {
	if ctx == 0 {
		return pollErrClosing
	}
	pd := (*pollDesc)(unsafe.Pointer(ctx))
	ev := sysPOLLIN
	if mode == 'w' {
		ev = sysPOLLOUT
	}
	spins := 0
	for {
		if pd.closing != 0 || rtSchedDone() != 0 {
			return pollErrClosing
		}
		var dl int64
		if mode == 'r' {
			dl = pd.rd
		} else {
			dl = pd.wd
		}
		if dl < 0 {
			return pollErrTimeout
		}
		timeoutMs := int32(0)
		if spins >= 8 {
			timeoutMs = 1
		}
		if dl > 0 {
			rem := dl - rtNanotime()
			if rem <= 0 {
				return pollErrTimeout
			}
			ms := rem / 1_000_000
			if ms < 1 {
				ms = 1
			}
			if timeoutMs > 0 && ms < int64(timeoutMs) {
				timeoutMs = int32(ms)
			}
		}
		pfd := pollFD{fd: pd.fd, events: ev}
		n := c_poll(unsafe.Pointer(&pfd), 1, timeoutMs)
		if n > 0 {
			if pfd.revents&sysPOLLNVAL != 0 {
				return pollErrClosing
			}
			if pfd.revents&(ev|sysPOLLERR|sysPOLLHUP) != 0 {
				return pollNoError
			}
		}
		spins++
		Gosched()
	}
}

//go:linkname pollWaitCanceled internal/poll.runtime_pollWaitCanceled
func pollWaitCanceled(ctx uintptr, mode int) {}

//go:linkname pollIsServerDescriptor internal/poll.runtime_isPollServerDescriptor
func pollIsServerDescriptor(fd uintptr) bool { return false }
