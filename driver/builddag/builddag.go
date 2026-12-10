// Package builddag schedules dependency-ordered compilation tasks in parallel
// across a bounded worker pool with context cancellation and fail-fast errors.
// It has zero external dependencies and no package-level mutable state, making
// it safe for both one-shot CLI builds and long-lived resident build servers.
package builddag

import (
	"context"
	"fmt"
	"runtime"
	"sync"
)

// Node describes a single unit of work in a DAG.
type Node struct {
	ID       string
	Deps     []string
	Priority int // Higher priority ready nodes are dispatched first (FIFO on ties).
}

// Run executes fn on every node once all of its dependencies (that exist in
// nodes) have completed. Up to workers goroutines execute concurrently.
// If workers <= 0, runtime.NumCPU() is used.
func Run(ctx context.Context, nodes []Node, workers int, fn func(ctx context.Context, id string) error) error {
	if len(nodes) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 1 {
			workers = 1
		}
	}
	if workers > len(nodes) {
		workers = len(nodes)
	}

	present := make(map[string]bool, len(nodes))
	prio := make(map[string]int, len(nodes))
	for _, n := range nodes {
		present[n.ID] = true
		prio[n.ID] = n.Priority
	}

	inDeg := make(map[string]int, len(nodes))
	dependents := make(map[string][]string, len(nodes))
	for _, n := range nodes {
		seen := make(map[string]bool, len(n.Deps))
		for _, dep := range n.Deps {
			if !present[dep] || dep == n.ID || seen[dep] {
				continue
			}
			seen[dep] = true
			inDeg[n.ID]++
			dependents[dep] = append(dependents[dep], n.ID)
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu       sync.Mutex
		cond     = sync.NewCond(&mu)
		ready    []string
		doneCnt  int
		firstErr error
	)
	for _, n := range nodes {
		if inDeg[n.ID] == 0 {
			ready = append(ready, n.ID)
		}
	}
	if len(ready) == 0 {
		return fmt.Errorf("builddag: cycle detected among %d nodes", len(nodes))
	}

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				for len(ready) == 0 && doneCnt < len(nodes) && firstErr == nil && runCtx.Err() == nil {
					cond.Wait()
				}
				if firstErr != nil || runCtx.Err() != nil || doneCnt >= len(nodes) {
					mu.Unlock()
					return
				}
				bestIdx := 0
				bestPrio := prio[ready[0]]
				for ri := 1; ri < len(ready); ri++ {
					if p := prio[ready[ri]]; p > bestPrio {
						bestPrio = p
						bestIdx = ri
					}
				}
				id := ready[bestIdx]
				copy(ready[bestIdx:], ready[bestIdx+1:])
				ready = ready[:len(ready)-1]
				mu.Unlock()

				err := fn(runCtx, id)

				mu.Lock()
				if err != nil {
					if firstErr == nil {
						firstErr = err
						cancel()
					}
					cond.Broadcast()
					mu.Unlock()
					return
				}
				doneCnt++
				for _, next := range dependents[id] {
					inDeg[next]--
					if inDeg[next] == 0 {
						ready = append(ready, next)
					}
				}
				cond.Broadcast()
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if doneCnt != len(nodes) {
		return fmt.Errorf("builddag: cycle detected (%d/%d completed)", doneCnt, len(nodes))
	}
	return nil
}
