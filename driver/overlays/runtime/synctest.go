//go:build llgo2

package runtime

import "unsafe"

// testing/synctest & internal/synctest bubble runtime support.

type synctestAssocSlot struct {
	p unsafe.Pointer
	b unsafe.Pointer
}

var (
	synctestMu     unsafe.Pointer
	synctestOne    byte
	synctestTimers []*runtimeTimer
	synctestAssocs []synctestAssocSlot
)

func lockSynctest() {
	locked := unsafe.Pointer(&synctestOne)
	for !rtAtomicCASPtr(&synctestMu, nil, locked) {
		Gosched()
	}
}

func unlockSynctest() {
	rtAtomicStorePtr(&synctestMu, nil)
}

func synctestAddTimer(rt *runtimeTimer) {
	lockSynctest()
	rt.active = true
	synctestTimers = append(synctestTimers, rt)
	unlockSynctest()
}

func synctestStopTimer(rt *runtimeTimer) bool {
	if rtSynctestCurBubble() != rt.bubble {
		panic("synctest: timer stopped from outside bubble")
	}
	lockSynctest()
	wasActive := rt.active
	rt.active = false
	for i := 0; i < len(synctestTimers); i++ {
		if synctestTimers[i] == rt {
			last := len(synctestTimers) - 1
			synctestTimers[i] = synctestTimers[last]
			synctestTimers[last] = nil
			synctestTimers = synctestTimers[:last]
			break
		}
	}
	unlockSynctest()
	return wasActive
}

func synctestResetTimer(rt *runtimeTimer, when, period int64) bool {
	if rtSynctestCurBubble() != rt.bubble {
		panic("synctest: timer reset from outside bubble")
	}
	lockSynctest()
	wasActive := rt.active
	rt.when = when
	rt.period = period
	if when > 0 {
		rt.active = true
		found := false
		for i := 0; i < len(synctestTimers); i++ {
			if synctestTimers[i] == rt {
				found = true
				break
			}
		}
		if !found {
			synctestTimers = append(synctestTimers, rt)
		}
	} else {
		rt.active = false
	}
	unlockSynctest()
	return wasActive
}

func synctestNextTimerWhen(b unsafe.Pointer) (int64, bool) {
	best := rtSynctestNextSleep(b)
	lockSynctest()
	for i := 0; i < len(synctestTimers); i++ {
		rt := synctestTimers[i]
		if !rt.active || rt.bubble != b {
			continue
		}
		if best == 0 || rt.when < best {
			best = rt.when
		}
	}
	unlockSynctest()
	return best, best > 0
}

func synctestFireTimersDue(b unsafe.Pointer, now int64) bool {
	type fireItem struct {
		f     func(any, uintptr, int64)
		arg   any
		delta int64
	}
	var toFire []fireItem
	lockSynctest()
	n := 0
	for i := 0; i < len(synctestTimers); i++ {
		rt := synctestTimers[i]
		if !rt.active {
			continue
		}
		if rt.bubble == b && rt.when <= now {
			f := rt.f
			arg := rt.arg
			delta := now - rt.when
			if rt.period > 0 {
				rt.when = now + rt.period
				synctestTimers[n] = rt
				n++
			} else {
				rt.active = false
			}
			if f != nil {
				toFire = append(toFire, fireItem{f: f, arg: arg, delta: delta})
			}
			continue
		}
		synctestTimers[n] = rt
		n++
	}
	for i := n; i < len(synctestTimers); i++ {
		synctestTimers[i] = nil
	}
	synctestTimers = synctestTimers[:n]
	unlockSynctest()

	firedSleeps := rtSynctestFireSleeps(b, now)
	if len(toFire) > 0 {
		rtSynctestAcquire(b)
		prev := rtSynctestSetBubble(b)
		for i := range toFire {
			toFire[i].f(toFire[i].arg, 0, toFire[i].delta)
		}
		rtSynctestSetBubble(prev)
		rtSynctestRelease(b)
		return true
	}
	return firedSleeps > 0
}

func synctestCleanupBubble(b unsafe.Pointer) {
	lockSynctest()
	n := 0
	for i := 0; i < len(synctestTimers); i++ {
		rt := synctestTimers[i]
		if rt.bubble == b {
			rt.active = false
			continue
		}
		synctestTimers[n] = rt
		n++
	}
	for i := n; i < len(synctestTimers); i++ {
		synctestTimers[i] = nil
	}
	synctestTimers = synctestTimers[:n]

	na := 0
	for i := 0; i < len(synctestAssocs); i++ {
		if synctestAssocs[i].b == b {
			continue
		}
		synctestAssocs[na] = synctestAssocs[i]
		na++
	}
	synctestAssocs = synctestAssocs[:na]
	unlockSynctest()
	rtSynctestBubbleFree(b)
}

//go:linkname synctestIsInBubble internal/synctest.IsInBubble
func synctestIsInBubble() bool {
	return rtSynctestCurBubble() != nil
}

//go:linkname synctestAcquire internal/synctest.acquire
func synctestAcquire() any {
	b := rtSynctestCurBubble()
	if b == nil {
		return nil
	}
	rtSynctestAcquire(b)
	return b
}

//go:linkname synctestRelease internal/synctest.release
func synctestRelease(v any) {
	if b, ok := v.(unsafe.Pointer); ok && b != nil {
		rtSynctestRelease(b)
	}
}

//go:linkname synctestInBubble internal/synctest.inBubble
func synctestInBubble(v any, f func()) {
	b, _ := v.(unsafe.Pointer)
	prev := rtSynctestSetBubble(b)
	defer rtSynctestSetBubble(prev)
	if f != nil {
		f()
	}
}

//go:linkname synctestAssociate internal/synctest.associate
func synctestAssociate(p unsafe.Pointer) int {
	b := rtSynctestCurBubble()
	if b == nil || p == nil {
		return 0 // Unbubbled
	}
	lockSynctest()
	for i := 0; i < len(synctestAssocs); i++ {
		if synctestAssocs[i].p == p {
			same := synctestAssocs[i].b == b
			unlockSynctest()
			if same {
				return 1 // CurrentBubble
			}
			return 2 // OtherBubble
		}
	}
	unlockSynctest()
	if !rtGCIsHeapPtr(p) {
		return 0 // Unbubbled (e.g. package-level global variable)
	}
	lockSynctest()
	for i := 0; i < len(synctestAssocs); i++ {
		if synctestAssocs[i].p == p {
			same := synctestAssocs[i].b == b
			unlockSynctest()
			if same {
				return 1
			}
			return 2
		}
	}
	synctestAssocs = append(synctestAssocs, synctestAssocSlot{p: p, b: b})
	unlockSynctest()
	return 1
}

//go:linkname synctestDisassociate internal/synctest.disassociate
func synctestDisassociate(p unsafe.Pointer) {
	if p == nil {
		return
	}
	lockSynctest()
	for i := 0; i < len(synctestAssocs); i++ {
		if synctestAssocs[i].p == p {
			last := len(synctestAssocs) - 1
			synctestAssocs[i] = synctestAssocs[last]
			synctestAssocs = synctestAssocs[:last]
			break
		}
	}
	unlockSynctest()
}

//go:linkname synctestIsAssociated internal/synctest.isAssociated
func synctestIsAssociated(p unsafe.Pointer) bool {
	b := rtSynctestCurBubble()
	if b == nil || p == nil {
		return false
	}
	lockSynctest()
	found := false
	for i := 0; i < len(synctestAssocs); i++ {
		if synctestAssocs[i].p == p {
			found = synctestAssocs[i].b == b
			break
		}
	}
	unlockSynctest()
	return found
}

//go:linkname synctestRun internal/synctest.Run
func synctestRun(f func()) {
	if rtSynctestCurBubble() != nil {
		panic("synctest.Run called from within a synctest bubble")
	}
	if f == nil {
		return
	}
	rtSchedEnsureBG()
	b := rtSynctestBubbleNew()
	if b == nil {
		f()
		return
	}
	var rootPanic any
	var hasPanic bool
	prev := rtSynctestSetBubble(b)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				rootPanic = r
				hasPanic = true
			}
			rtSynctestMarkRootDone(b)
		}()
		f()
	}()
	rtSynctestSetBubble(prev)

	for {
		ev := rtSynctestWaitIdle(b)
		if ev == 0 {
			break
		}
		now := rtSynctestNow(b)
		if synctestFireTimersDue(b, now) {
			continue
		}
		if rtSynctestTryWakeWaiter(b) != 0 {
			continue
		}
		if rtSynctestRootDone(b) == 0 {
			if nextWhen, ok := synctestNextTimerWhen(b); ok {
				if nextWhen > now {
					rtSynctestAdvanceNow(b, nextWhen)
					now = nextWhen
				}
				synctestFireTimersDue(b, now)
				continue
			}
		}
		if rtSynctestTotal(b) == 0 {
			break
		}
		if rtSynctestRunning(b) > 0 {
			continue
		}
		synctestCleanupBubble(b)
		panic("deadlock: all goroutines in bubble are blocked")
	}
	synctestCleanupBubble(b)
	if hasPanic {
		panic(rootPanic)
	}
}

//go:linkname synctestWait internal/synctest.Wait
func synctestWait() {
	b := rtSynctestCurBubble()
	if b == nil {
		panic("synctest.Wait called from outside bubble")
	}
	rc := rtSynctestWait(b)
	if rc == -2 {
		panic("synctest.Wait called concurrently from multiple goroutines")
	}
}
