package backend

import (
	"fmt"
	"testing"

	"github.com/xgo-dev/llgo2/mir"
)

func TestShardUnitKeepsCoroFamiliesTogether(t *testing.T) {
	unit := &Unit{PkgPath: "demo"}
	// Create 260 local functions so ShardUnit splits into >=2 shards, including
	// coroutine families whose F, F$coro, F$rescoro, F$resume have very different
	// MIR value counts.
	for i := 0; i < 65; i++ {
		base := fmt.Sprintf("demo.fn%d", i)
		for idx, suf := range []string{"", "$coro", "$rescoro", "$resume"} {
			name := base + suf
			fn := &mir.Func{Name: name}
			// Vary value counts dramatically so naive per-func LPT would split them.
			nVals := (idx+1)*37 + i%11
			fn.Values = make([]mir.Value, nVals)
			unit.Funcs = append(unit.Funcs, fn)
			unit.Decls = append(unit.Decls, FuncDecl{Sym: name})
		}
	}

	shards := ShardUnit(unit)
	if len(shards) < 2 {
		t.Fatalf("expected >= 2 shards, got %d", len(shards))
	}

	owner := make(map[string]int)
	for si, sh := range shards {
		for _, fn := range sh.Funcs {
			if prev, dup := owner[fn.Name]; dup {
				t.Fatalf("func %s duplicated in shards %d and %d", fn.Name, prev, si)
			}
			owner[fn.Name] = si
		}
	}
	for i := 0; i < 65; i++ {
		base := fmt.Sprintf("demo.fn%d", i)
		s0 := owner[base]
		for _, suf := range []string{"$coro", "$rescoro", "$resume"} {
			if got := owner[base+suf]; got != s0 {
				t.Fatalf("coro family %s split across shards: base in %d, %s in %d", base, s0, base+suf, got)
			}
		}
	}
}
