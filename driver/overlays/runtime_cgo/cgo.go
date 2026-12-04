// Package cgo provides llgo2's minimal runtime/cgo overlay (Incomplete marker
// and Handle registry) without pulling in cmd/compile's gc-specific assembly.
package cgo

import "sync"

// Incomplete is used by cmd/cgo to mark incomplete C struct types.
type Incomplete struct {
	_ [0]byte
}

// Handle provides a way to pass Go values safely across C boundaries.
type Handle uintptr

var (
	handleMu   sync.Mutex
	handleSeq  uintptr = 1
	handleVals         = map[uintptr]any{}
)

func NewHandle(v any) Handle {
	handleMu.Lock()
	h := handleSeq
	handleSeq++
	handleVals[h] = v
	handleMu.Unlock()
	return Handle(h)
}

func (h Handle) Value() any {
	handleMu.Lock()
	v, ok := handleVals[uintptr(h)]
	handleMu.Unlock()
	if !ok {
		panic("runtime/cgo: misuse of an invalid Handle")
	}
	return v
}

func (h Handle) Delete() {
	handleMu.Lock()
	_, ok := handleVals[uintptr(h)]
	if !ok {
		handleMu.Unlock()
		panic("runtime/cgo: misuse of an invalid Handle")
	}
	delete(handleVals, uintptr(h))
	handleMu.Unlock()
}
