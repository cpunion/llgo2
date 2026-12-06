//go:build llgo2

package runtime

import "unsafe"

// Go 1.22 legacy time.startTimer / time.stopTimer / time.modTimer contract
// (Go 1.23 replaced these with time.newTimer / time.stopTimer / time.resetTimer).

type go122RuntimeTimer struct {
	pp       uintptr
	when     int64
	period   int64
	f        func(any, uintptr)
	arg      any
	seq      uintptr
	nextwhen int64
	status   uint32
}

//go:linkname timeStartTimerGo122 time.startTimer
func timeStartTimerGo122(t *go122RuntimeTimer) {
	if t == nil || t.when <= 0 {
		return
	}
	f := t.f
	arg := t.arg
	seq := t.seq
	rt := timeNewTimer(t.when, t.period, func(a any, _ uintptr, _ int64) {
		if f != nil {
			f(a, seq)
		}
	}, arg, nil)
	t.pp = uintptr(rt)
}

//go:linkname timeModTimerGo122 time.modTimer
func timeModTimerGo122(t *go122RuntimeTimer, when, period int64, f func(any, uintptr), arg any, seq uintptr) {
	if t == nil {
		return
	}
	if t.pp != 0 {
		timeStopTimer(unsafe.Pointer(t.pp))
		t.pp = 0
	}
	t.when = when
	t.period = period
	t.f = f
	t.arg = arg
	t.seq = seq
	timeStartTimerGo122(t)
}
