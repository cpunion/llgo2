package builddag

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunRespectsDependenciesAndParallelism(t *testing.T) {
	nodes := []Node{
		{ID: "a"},
		{ID: "b"},
		{ID: "c"},
		{ID: "d", Deps: []string{"a", "b"}},
		{ID: "e", Deps: []string{"b", "c"}},
		{ID: "f", Deps: []string{"d", "e"}},
	}

	var (
		mu       sync.Mutex
		finished = make(map[string]bool)
		active   int32
		maxAct   int32
	)
	err := Run(context.Background(), nodes, 4, func(ctx context.Context, id string) error {
		cur := atomic.AddInt32(&active, 1)
		for {
			prev := atomic.LoadInt32(&maxAct)
			if cur <= prev || atomic.CompareAndSwapInt32(&maxAct, prev, cur) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		mu.Lock()
		for _, n := range nodes {
			if n.ID == id {
				for _, dep := range n.Deps {
					if !finished[dep] {
						mu.Unlock()
						t.Errorf("node %s ran before dep %s finished", id, dep)
						return nil
					}
				}
			}
		}
		finished[id] = true
		mu.Unlock()
		atomic.AddInt32(&active, -1)
		return nil
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if len(finished) != len(nodes) {
		t.Fatalf("completed %d/%d nodes", len(finished), len(nodes))
	}
	if maxAct < 2 {
		t.Fatalf("expected parallel execution (maxActive >= 2), got %d", maxAct)
	}
}

func TestRunFailFastAndCycle(t *testing.T) {
	want := errors.New("boom")
	err := Run(context.Background(), []Node{
		{ID: "a"},
		{ID: "b", Deps: []string{"a"}},
	}, 2, func(ctx context.Context, id string) error {
		if id == "a" {
			return want
		}
		t.Errorf("dependent node %s should not run after failure", id)
		return nil
	})
	if !errors.Is(err, want) {
		t.Fatalf("expected %v, got %v", want, err)
	}

	if err := Run(context.Background(), []Node{
		{ID: "x", Deps: []string{"y"}},
		{ID: "y", Deps: []string{"x"}},
	}, 2, func(ctx context.Context, id string) error { return nil }); err == nil {
		t.Fatalf("expected cycle error")
	}
}
