//go:build llgo2

package runtime

import "unsafe"

// testing/synctest & internal/synctest bubble runtime support.

type synctestAssocSlot struct {
	p unsafe.Pointer
	b unsafe.Pointer
}

type synctestSleep struct {
	when     int64
	wakeWord uint32
	next     *synctestSleep
}

// synctestBubble starts with the exact 24-byte C header (llgo2_synctest_bubble in
// runtime/c/rt_core.h) so C scheduler/channel/netpoll code updates total/running/wakeSeq
// under mu while all bubble orchestration lives in pure Go.
type synctestBubble struct {
	mu          uint32 // offset 0:  llgo2_fast_mutex
	wakeSeq     uint32 // offset 4:  _Atomic uint32_t wake_seq
	total       int64  // offset 8:  int64_t total
	running     int64  // offset 16: int64_t running
	nowNs       int64
	activeRefs  int64
	waiterCount int64
	waiterWake  uint32
	rootDone    uint8
	sleepHead   *synctestSleep
}

var (
	synctestMu          unsafe.Pointer
	synctestOne         byte
	synctestTimers      []*runtimeTimer
	synctestAssocs      []synctestAssocSlot
	synctestLiveBubbles []*synctestBubble
)

func synctestSignalIdleLocked(b *synctestBubble) {
	if b.running == 0 {
		rtAtomicAdd32(&b.wakeSeq, 1)
		rtFutexWakeN(&b.wakeSeq, 2)
	}
}

func rtSynctestBubbleNew() unsafe.Pointer {
	// Initial fake clock: 2000-01-01 00:00:00 UTC (Unix 946684800s).
	b := &synctestBubble{
		nowNs: 946684800 * 1000000000,
	}
	lockSynctest()
	synctestLiveBubbles = append(synctestLiveBubbles, b)
	unlockSynctest()
	rtSynctestActiveAdd(1)
	return unsafe.Pointer(b)
}

func rtSynctestBubbleFree(bp unsafe.Pointer) {
	b := (*synctestBubble)(bp)
	if b == nil {
		return
	}
	rtSynctestActiveAdd(-1)
	lockSynctest()
	for i := 0; i < len(synctestLiveBubbles); i++ {
		if synctestLiveBubbles[i] == b {
			last := len(synctestLiveBubbles) - 1
			synctestLiveBubbles[i] = synctestLiveBubbles[last]
			synctestLiveBubbles[last] = nil
			synctestLiveBubbles = synctestLiveBubbles[:last]
			break
		}
	}
	unlockSynctest()
}

func rtSynctestNow(bp unsafe.Pointer) int64 {
	b := (*synctestBubble)(bp)
	if b == nil {
		return 0
	}
	rtFastLockU32(&b.mu)
	ns := b.nowNs
	rtFastUnlockU32(&b.mu)
	return ns
}

func rtSynctestAdvanceNow(bp unsafe.Pointer, nextNs int64) {
	b := (*synctestBubble)(bp)
	if b == nil {
		return
	}
	rtFastLockU32(&b.mu)
	if nextNs > b.nowNs {
		b.nowNs = nextNs
	}
	rtFastUnlockU32(&b.mu)
}

func rtSynctestMarkRootDone(bp unsafe.Pointer) {
	b := (*synctestBubble)(bp)
	if b == nil {
		return
	}
	rtFastLockU32(&b.mu)
	b.rootDone = 1
	rtFastUnlockU32(&b.mu)
}

func rtSynctestRootDone(bp unsafe.Pointer) int32 {
	b := (*synctestBubble)(bp)
	if b == nil {
		return 1
	}
	rtFastLockU32(&b.mu)
	var d int32
	if b.rootDone != 0 {
		d = 1
	}
	rtFastUnlockU32(&b.mu)
	return d
}

func rtSynctestTotal(bp unsafe.Pointer) int64 {
	b := (*synctestBubble)(bp)
	if b == nil {
		return 0
	}
	rtFastLockU32(&b.mu)
	n := b.total
	rtFastUnlockU32(&b.mu)
	return n
}

func rtSynctestRunning(bp unsafe.Pointer) int64 {
	b := (*synctestBubble)(bp)
	if b == nil {
		return 0
	}
	rtFastLockU32(&b.mu)
	n := b.running
	rtFastUnlockU32(&b.mu)
	return n
}

func rtSynctestAcquire(bp unsafe.Pointer) {
	b := (*synctestBubble)(bp)
	if b == nil {
		return
	}
	rtFastLockU32(&b.mu)
	b.activeRefs++
	b.running++
	rtFastUnlockU32(&b.mu)
}

func rtSynctestRelease(bp unsafe.Pointer) {
	b := (*synctestBubble)(bp)
	if b == nil {
		return
	}
	rtFastLockU32(&b.mu)
	if b.activeRefs > 0 {
		b.activeRefs--
		b.running--
		synctestSignalIdleLocked(b)
	}
	rtFastUnlockU32(&b.mu)
}

func rtSynctestWaitIdle(bp unsafe.Pointer) int32 {
	b := (*synctestBubble)(bp)
	if b == nil {
		return 0
	}
	for {
		rtFastLockU32(&b.mu)
		if b.running == 0 {
			var res int32 = 1
			if b.total == 0 {
				res = 0
			}
			rtFastUnlockU32(&b.mu)
			return res
		}
		seq := rtAtomicLoadAcq32(&b.wakeSeq)
		rtFastUnlockU32(&b.mu)
		rtFutexWaitSys(&b.wakeSeq, seq)
	}
}

func rtSynctestWait(bp unsafe.Pointer) int32 {
	b := (*synctestBubble)(bp)
	if b == nil {
		return -1
	}
	rtFastLockU32(&b.mu)
	if b.waiterCount != 0 {
		rtFastUnlockU32(&b.mu)
		return -2
	}
	b.waiterCount = 1
	rtAtomicStoreRel32(&b.waiterWake, 2)
	b.running--
	synctestSignalIdleLocked(b)
	rtFastUnlockU32(&b.mu)

	for rtAtomicLoadAcq32(&b.waiterWake) == 2 {
		rtFutexWaitSys(&b.waiterWake, 2)
	}
	return 0
}

func rtSynctestTryWakeWaiter(bp unsafe.Pointer) int32 {
	b := (*synctestBubble)(bp)
	if b == nil {
		return 0
	}
	rtFastLockU32(&b.mu)
	if b.waiterCount > 0 {
		b.waiterCount = 0
		b.running++
		rtAtomicStoreRel32(&b.waiterWake, 1)
		rtFutexWakeN(&b.waiterWake, 1)
		rtFastUnlockU32(&b.mu)
		return 1
	}
	rtFastUnlockU32(&b.mu)
	return 0
}

func rtSynctestSleep(bp unsafe.Pointer, ns int64) {
	b := (*synctestBubble)(bp)
	if b == nil || ns <= 0 {
		return
	}
	// Allocate before acquiring b.mu so no GC/STW can happen while holding a lock
	// that C scheduler/channel paths also acquire outside safepoints.
	s := &synctestSleep{wakeWord: 2}
	rtFastLockU32(&b.mu)
	when := b.nowNs + ns
	if when < b.nowNs {
		when = 1<<63 - 1
	}
	s.when = when
	s.next = b.sleepHead
	b.sleepHead = s
	b.running--
	synctestSignalIdleLocked(b)
	rtFastUnlockU32(&b.mu)

	for rtAtomicLoadAcq32(&s.wakeWord) == 2 {
		rtFutexWaitSys(&s.wakeWord, 2)
	}
}

func rtSynctestNextSleep(bp unsafe.Pointer) int64 {
	b := (*synctestBubble)(bp)
	if b == nil {
		return 0
	}
	rtFastLockU32(&b.mu)
	var best int64
	for s := b.sleepHead; s != nil; s = s.next {
		if best == 0 || s.when < best {
			best = s.when
		}
	}
	rtFastUnlockU32(&b.mu)
	return best
}

func rtSynctestFireSleeps(bp unsafe.Pointer, now int64) int32 {
	b := (*synctestBubble)(bp)
	if b == nil {
		return 0
	}
	var readyHead *synctestSleep
	var count int32
	rtFastLockU32(&b.mu)
	var keepHead *synctestSleep
	for s := b.sleepHead; s != nil; {
		nxt := s.next
		if s.when <= now {
			s.next = readyHead
			readyHead = s
			b.running++
			count++
		} else {
			s.next = keepHead
			keepHead = s
		}
		s = nxt
	}
	b.sleepHead = keepHead
	rtFastUnlockU32(&b.mu)
	for s := readyHead; s != nil; {
		nxt := s.next
		s.next = nil
		rtAtomicStoreRel32(&s.wakeWord, 1)
		rtFutexWakeN(&s.wakeWord, 1)
		s = nxt
	}
	return count
}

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
			rtTSanAcquire(unsafe.Pointer(rt))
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
