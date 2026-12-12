//go:build llgo2

package runtime

import "unsafe"

// Dual-mode kqueue/epoll + Detach-M netpoller bridge backing unmodified GOROOT
// internal/poll, os, net, and net/http (see runtime/c/rt_netpoll.c).

//go:linkname pollServerInit internal/poll.runtime_pollServerInit
func pollServerInit() {}

//go:linkname pollOpen internal/poll.runtime_pollOpen
func pollOpen(fd uintptr) (uintptr, int) {
	var errno int32
	ctx := rtNetpollOpenEx(fd, &errno)
	return uintptr(ctx), int(errno)
}

//go:linkname pollClose internal/poll.runtime_pollClose
func pollClose(ctx uintptr) {
	if ctx != 0 {
		p := unsafe.Pointer(ctx)
		cancelNetpollDeadlineTimers(p)
		rtNetpollClose(p)
	}
}

//go:linkname pollReset internal/poll.runtime_pollReset
func pollReset(ctx uintptr, mode int) int {
	return int(rtNetpollReset(unsafe.Pointer(ctx), int32(mode)))
}

//go:linkname pollSetDeadline internal/poll.runtime_pollSetDeadline
func pollSetDeadline(ctx uintptr, d int64, mode int) {
	if ctx != 0 {
		p := unsafe.Pointer(ctx)
		rtNetpollSetDeadline(p, d, int32(mode))
		updateNetpollDeadlineTimer(p, d, int32(mode))
	}
}

//go:linkname pollUnblock internal/poll.runtime_pollUnblock
func pollUnblock(ctx uintptr) {
	if ctx != 0 {
		rtNetpollUnblock(unsafe.Pointer(ctx))
	}
}

//go:linkname pollWait internal/poll.runtime_pollWait
func pollWait(ctx uintptr, mode int) int {
	return rtNetpollWait(unsafe.Pointer(ctx), int32(mode))
}

//go:linkname pollWaitCanceled internal/poll.runtime_pollWaitCanceled
func pollWaitCanceled(ctx uintptr, mode int) {
	if ctx != 0 {
		rtNetpollWaitCanceled(unsafe.Pointer(ctx), int32(mode))
	}
}

//go:linkname pollIsServerDescriptor internal/poll.runtime_isPollServerDescriptor
func pollIsServerDescriptor(fd uintptr) bool { return false }
