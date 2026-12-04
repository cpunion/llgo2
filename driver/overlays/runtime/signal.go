//go:build llgo2

package runtime

// Pure-Go runtime hooks for Go stdlib os/signal (unix self-pipe backend).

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
	for i := 0; i < 2000; i++ {
		if rtSigIdleReached(gen) != 0 {
			return
		}
		Gosched()
		rtSleepNs(100_000) // 100us
	}
}

//go:linkname osSignalRecv os/signal.signal_recv
func osSignalRecv() uint32 {
	for {
		if sig := rtSigTryRecv(); sig != 0 {
			return sig
		}
		if rtSchedDone() != 0 {
			rtExit(0)
		}
		Gosched()
		rtSleepNs(100_000) // 100us cooperative poll; never blocks OS worker permanently
	}
}
