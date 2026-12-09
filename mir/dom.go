package mir

// DomTree holds the Cooper-Harvey-Kennedy immediate dominator tree for a Func
// rooted at entry block 0, computed via iterative DFS (no recursion limit).
type DomTree struct {
	IDom   []BlockID // immediate dominator per block (0 for entry, NoBlock for unreachable)
	RPONum []int     // RPO index per block (-1 for unreachable)
	RPO    []BlockID // reachable blocks in reverse postorder
	depth  []int     // lazily computed dominator depth for NCA queries
}

// ComputeDomTree computes immediate dominators over fn.Blocks (entry = block 0).
func ComputeDomTree(fn *Func) *DomTree {
	nb := len(fn.Blocks)
	idom := make([]BlockID, nb)
	rpoNum := make([]int, nb)
	for i := range idom {
		idom[i] = NoBlock
		rpoNum[i] = -1
	}
	dt := &DomTree{IDom: idom, RPONum: rpoNum}
	if nb == 0 {
		return dt
	}

	// Iterative DFS to build reverse postorder without deep recursion.
	type frame struct {
		b    int
		next int
	}
	visited := make([]bool, nb)
	post := make([]BlockID, 0, nb)
	stack := []frame{{b: 0, next: 0}}
	visited[0] = true
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		succs := fn.Blocks[top.b].Succs
		if top.next < len(succs) {
			s := int(succs[top.next])
			top.next++
			if s >= 0 && s < nb && !visited[s] {
				visited[s] = true
				stack = append(stack, frame{b: s, next: 0})
			}
		} else {
			post = append(post, BlockID(top.b))
			stack = stack[:len(stack)-1]
		}
	}

	rpo := make([]BlockID, len(post))
	for i := range post {
		b := post[len(post)-1-i]
		rpo[i] = b
		rpoNum[b] = i
	}
	dt.RPO = rpo

	idom[0] = 0
	intersect := func(b1, b2 BlockID) BlockID {
		for b1 != b2 {
			for rpoNum[b1] > rpoNum[b2] {
				b1 = idom[b1]
			}
			for rpoNum[b2] > rpoNum[b1] {
				b2 = idom[b2]
			}
		}
		return b1
	}

	for changed := true; changed; {
		changed = false
		for _, b := range rpo[1:] {
			newIDom := NoBlock
			for _, p := range fn.Blocks[b].Preds {
				if int(p) >= nb || idom[p] == NoBlock {
					continue
				}
				if newIDom == NoBlock {
					newIDom = p
				} else {
					newIDom = intersect(p, newIDom)
				}
			}
			if newIDom != NoBlock && idom[b] != newIDom {
				idom[b] = newIDom
				changed = true
			}
		}
	}
	return dt
}

// Reachable reports whether block b is reachable from entry block 0.
func (dt *DomTree) Reachable(b BlockID) bool {
	return int(b) < len(dt.IDom) && dt.IDom[b] != NoBlock
}

// Dominates reports whether block a dominates block b (true when a == b and reachable).
func (dt *DomTree) Dominates(a, b BlockID) bool {
	if int(a) >= len(dt.IDom) || int(b) >= len(dt.IDom) || dt.IDom[b] == NoBlock {
		return false
	}
	if a == b {
		return true
	}
	cur := b
	for cur != a {
		if cur == 0 || dt.IDom[cur] == NoBlock || dt.IDom[cur] == cur {
			return false
		}
		cur = dt.IDom[cur]
	}
	return true
}

// NCA returns the nearest common dominator of blocks a and b (ignoring NoBlock).
func (dt *DomTree) NCA(a, b BlockID) BlockID {
	if a == NoBlock {
		return b
	}
	if b == NoBlock {
		return a
	}
	nBlks := len(dt.IDom)
	if dt.depth == nil {
		depth := make([]int, nBlks)
		for bi := 1; bi < nBlks; bi++ {
			if dt.IDom[bi] == NoBlock {
				continue
			}
			d := 0
			cur := BlockID(bi)
			for cur != 0 && cur != NoBlock && d <= nBlks {
				cur = dt.IDom[cur]
				d++
			}
			depth[bi] = d
		}
		dt.depth = depth
	}
	for a != b {
		if dt.depth[a] > dt.depth[b] {
			a = dt.IDom[a]
		} else if dt.depth[b] > dt.depth[a] {
			b = dt.IDom[b]
		} else {
			a = dt.IDom[a]
			b = dt.IDom[b]
		}
		if a == NoBlock || b == NoBlock {
			return 0
		}
	}
	return a
}
