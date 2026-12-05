//go:build llgo2

package runtime

import "unsafe"

// Pure-Go single-manager timer wheel backing unmodified GOROOT time.Timer,
// time.Ticker, time.After, time.AfterFunc, and context.WithTimeout/Deadline.
// Layout prefix matches GOROOT time.Timer{C <-chan Time; initTimer bool}.
//
// Using a single shared timer manager goroutine (instead of one goroutine per
// timer) prevents worker-thread starvation when programs create thousands of
// unstopped time.After(...) timers in tight loops.

type runtimeTimer struct {
	c         unsafe.Pointer
	initTimer bool
	active    bool
	when      int64
	period    int64
	f         func(any, uintptr, int64)
	arg       any
	bubble    unsafe.Pointer
}

var (
	timerLock    unsafe.Pointer
	timerList    []*runtimeTimer
	timerStarted unsafe.Pointer
	timerOne     byte
)

func lockTimers() {
	locked := unsafe.Pointer(&timerOne)
	for !rtAtomicCASPtr(&timerLock, nil, locked) {
		Gosched()
	}
}

func unlockTimers() {
	rtAtomicStorePtr(&timerLock, nil)
}

func runTimerManager() {
	type fireItem struct {
		f     func(any, uintptr, int64)
		arg   any
		delta int64
	}
	var toFire []fireItem
	for {
		if rtSchedDone() != 0 {
			return
		}
		now := rtNanotime()
		toFire = toFire[:0]
		var nextWhen int64

		lockTimers()
		n := 0
		for i := 0; i < len(timerList); i++ {
			rt := timerList[i]
			if !rt.active {
				continue
			}
			if rt.when <= now {
				f := rt.f
				arg := rt.arg
				delta := now - rt.when
				if rt.period > 0 {
					rt.when = now + rt.period
					timerList[n] = rt
					n++
					if nextWhen == 0 || rt.when < nextWhen {
						nextWhen = rt.when
					}
				} else {
					rt.active = false
				}
				if f != nil {
					toFire = append(toFire, fireItem{f: f, arg: arg, delta: delta})
				}
				continue
			}
			timerList[n] = rt
			n++
			if nextWhen == 0 || rt.when < nextWhen {
				nextWhen = rt.when
			}
		}
		for i := n; i < len(timerList); i++ {
			timerList[i] = nil
		}
		timerList = timerList[:n]
		unlockTimers()

		for i := range toFire {
			toFire[i].f(toFire[i].arg, 0, toFire[i].delta)
		}

		sleepNs := int64(1_000_000) // 1 ms max tick so new timers wake promptly
		if nextWhen > 0 {
			rem := nextWhen - rtNanotime()
			if rem <= 0 {
				Gosched()
				continue
			}
			if rem < sleepNs {
				sleepNs = rem
			}
		}
		rtSleepNs(sleepNs)
	}
}

func ensureTimerManager() {
	rtSchedEnsureBG()
	if rtAtomicCASPtr(&timerStarted, nil, unsafe.Pointer(&timerOne)) {
		prev := rtSynctestSetBubble(nil)
		go runTimerManager()
		rtSynctestSetBubble(prev)
	}
}

//go:linkname timeNewTimer time.newTimer
func timeNewTimer(when, period int64, f func(any, uintptr, int64), arg any, cp unsafe.Pointer) unsafe.Pointer {
	b := rtSynctestCurBubble()
	rt := &runtimeTimer{
		c:         cp,
		initTimer: true,
		when:      when,
		period:    period,
		f:         f,
		arg:       arg,
		bubble:    b,
	}
	if b != nil {
		if when > 0 {
			synctestAddTimer(rt)
		}
		return unsafe.Pointer(rt)
	}
	if when > 0 {
		ensureTimerManager()
		lockTimers()
		rt.active = true
		timerList = append(timerList, rt)
		unlockTimers()
	}
	return unsafe.Pointer(rt)
}

//go:linkname timeStopTimer time.stopTimer
func timeStopTimer(p unsafe.Pointer) bool {
	if p == nil {
		return false
	}
	rt := (*runtimeTimer)(p)
	if rt.bubble != nil {
		return synctestStopTimer(rt)
	}
	lockTimers()
	wasActive := rt.active
	rt.active = false
	unlockTimers()
	return wasActive
}

//go:linkname timeResetTimer time.resetTimer
func timeResetTimer(p unsafe.Pointer, when, period int64) bool {
	if p == nil {
		return false
	}
	rt := (*runtimeTimer)(p)
	if rt.bubble != nil {
		return synctestResetTimer(rt, when, period)
	}
	if when > 0 {
		ensureTimerManager()
	}
	lockTimers()
	wasActive := rt.active
	rt.when = when
	rt.period = period
	if when > 0 {
		if !wasActive {
			rt.active = true
			timerList = append(timerList, rt)
		}
	} else {
		rt.active = false
	}
	unlockTimers()
	return wasActive
}
