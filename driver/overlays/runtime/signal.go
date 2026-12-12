//go:build llgo2

package runtime

import "unsafe"

// Pure-Go runtime hooks for Go stdlib os/signal (event-driven self-pipe / netpoll backend).

//go:linkname osSignalEnable os/signal.signal_enable
func osSignalEnable(s uint32) {
	rtSchedEnsureBG()
	rtSigEnable(s)
}

//go:linkname osSignalDisable os/signal.signal_disable
func osSignalDisable(s uint32) {
	rtSigDisable(s)
}

//go:linkname osSignalIgnore os/signal.signal_ignore
func osSignalIgnore(s uint32) {
	rtSigIgnore(s)
}

//go:linkname osSignalIgnored os/signal.signal_ignored
func osSignalIgnored(s uint32) bool {
	return rtSigIgnored(s) != 0
}

//go:linkname osSignalWaitUntilIdle os/signal.signalWaitUntilIdle
func osSignalWaitUntilIdle() {
	gen := rtSigIdlePush()
	if gen <= 0 {
		return
	}
	if rtSigIdleReached(gen) != 0 {
		return
	}
	Gosched()
	if rtSigIdleReached(gen) != 0 {
		return
	}
	rtSigIdleWait(gen)
}

//go:linkname osSignalRecv os/signal.signal_recv
func osSignalRecv() uint32 {
	var pd unsafe.Pointer
	for {
		if sig := rtSigTryRecv(); sig != 0 {
			return sig
		}
		if rtSchedDone() != 0 {
			rtExit(0)
		}
		if pd == nil {
			pd = rtSigPollDesc()
			if pd != nil {
				// Drain any signal written before netpoll registration completed.
				if sig := rtSigTryRecv(); sig != 0 {
					return sig
				}
			}
		}
		if pd != nil {
			if rtNetpollWait(pd, 'r') != 0 {
				if rtSchedDone() != 0 {
					rtExit(0)
				}
				rtSigWait()
			}
			continue
		}
		// Windows / non-netpoll fallback: event-driven blocking wait (0 Hz).
		rtSigWait()
	}
}
