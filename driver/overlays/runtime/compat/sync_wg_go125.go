//go:build llgo2

package runtime

// Go 1.25+ sync.runtime_SemacquireWaitGroup carries a second synctestDurable argument.

//go:linkname syncSemacquireWaitGroup sync.runtime_SemacquireWaitGroup
func syncSemacquireWaitGroup(s *uint32, synctestDurable bool) {
	if synctestDurable && rtSynctestCurBubble() != nil {
		rtSemaAcquireDurable(s)
		return
	}
	rtSemaAcquire(s)
}
