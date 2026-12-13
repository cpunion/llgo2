//go:build llgo2

package runtime

import "unsafe"

const (
	pprofEvtBlock  int32 = 1
	pprofEvtMutex  int32 = 2
	pprofEvtThread int32 = 3

	pprofMaxBuckets    = 256
	pprofMaxThreadRecs = 128
	pprofDrainBatch    = 64
)

type pprofStackKey struct {
	depth int32
	pcs   [rtProfFrames]uintptr
}

type pprofAggBucket struct {
	key    pprofStackKey
	count  int64
	cycles int64
}

type pprofAggTable struct {
	buckets []pprofAggBucket
	index   map[pprofStackKey]int
}

var (
	pprofProfMu     unsafe.Pointer
	pprofProfOne    int
	pprofBlockTbl   pprofAggTable
	pprofMutexTbl   pprofAggTable
	pprofThreadRecs []pprofStackKey
)

func pprofProfLock() {
	for !rtAtomicCASPtr(&pprofProfMu, nil, unsafe.Pointer(&pprofProfOne)) {
		Gosched()
	}
}

func pprofProfUnlock() {
	rtAtomicStorePtr(&pprofProfMu, nil)
}

func (t *pprofAggTable) reset() {
	t.buckets = nil
	t.index = nil
}

func (t *pprofAggTable) add(key pprofStackKey, count, cycles int64) {
	if count <= 0 || cycles <= 0 {
		return
	}
	if t.index == nil {
		t.index = make(map[pprofStackKey]int)
	}
	if idx, ok := t.index[key]; ok {
		t.buckets[idx].count += count
		t.buckets[idx].cycles += cycles
		return
	}
	if len(t.buckets) < pprofMaxBuckets {
		t.index[key] = len(t.buckets)
		t.buckets = append(t.buckets, pprofAggBucket{
			key:    key,
			count:  count,
			cycles: cycles,
		})
		return
	}
	// Table full: replace a deterministic slot matching prior bounded-table behavior.
	var h uint64 = 0x9e3779b97f4a7c15
	for i := int32(0); i < key.depth; i++ {
		h ^= uint64(key.pcs[i]) + 0x9e3779b97f4a7c15 + (h << 6) + (h >> 2)
	}
	slot := int(h & (pprofMaxBuckets - 1))
	delete(t.index, t.buckets[slot].key)
	t.buckets[slot] = pprofAggBucket{
		key:    key,
		count:  count,
		cycles: cycles,
	}
	t.index[key] = slot
}

func pprofDrainLocked(kind int32) {
	var counts [pprofDrainBatch]int64
	var cycles [pprofDrainBatch]int64
	var depths [pprofDrainBatch]int64
	var pcs [pprofDrainBatch * rtProfFrames]uintptr
	for {
		n := int(rtPprofDrainEvents(kind, &counts[0], &cycles[0], &pcs[0], &depths[0], pprofDrainBatch, rtProfFrames))
		if n <= 0 {
			return
		}
		for i := 0; i < n; i++ {
			d := int32(depths[i])
			if d < 0 {
				d = 0
			}
			if d > rtProfFrames {
				d = rtProfFrames
			}
			var key pprofStackKey
			key.depth = d
			off := i * rtProfFrames
			for j := int32(0); j < d; j++ {
				key.pcs[j] = pcs[off+int(j)]
			}
			switch kind {
			case pprofEvtBlock:
				pprofBlockTbl.add(key, counts[i], cycles[i])
			case pprofEvtMutex:
				pprofMutexTbl.add(key, counts[i], cycles[i])
			case pprofEvtThread:
				if len(pprofThreadRecs) < pprofMaxThreadRecs {
					pprofThreadRecs = append(pprofThreadRecs, key)
				}
			}
		}
		if n < pprofDrainBatch {
			return
		}
	}
}

func SetBlockProfileRate(rate int) {
	rtPprofSetBlockRate(int64(rate))
	if rate <= 0 {
		pprofProfLock()
		pprofBlockTbl.reset()
		pprofProfUnlock()
	}
}

func SetMutexProfileFraction(rate int) int {
	prev := int(rtPprofSetMutexFraction(int32(rate)))
	if rate == 0 {
		pprofProfLock()
		pprofMutexTbl.reset()
		pprofProfUnlock()
	}
	return prev
}

func readBlockOrMutexData(isMutex bool, capN int) (int, []int64, []int64, []uintptr, []int64) {
	kind := pprofEvtBlock
	tbl := &pprofBlockTbl
	if isMutex {
		kind = pprofEvtMutex
		tbl = &pprofMutexTbl
	}
	pprofProfLock()
	pprofDrainLocked(kind)
	total := len(tbl.buckets)
	if total <= 0 || capN < total {
		pprofProfUnlock()
		return total, nil, nil, nil, nil
	}
	counts := make([]int64, total)
	cycles := make([]int64, total)
	pcs := make([]uintptr, total*rtProfFrames)
	depths := make([]int64, total)
	for i := 0; i < total; i++ {
		b := &tbl.buckets[i]
		counts[i] = b.count
		cycles[i] = b.cycles
		depths[i] = int64(b.key.depth)
		off := i * rtProfFrames
		for j := int32(0); j < b.key.depth; j++ {
			pcs[off+int(j)] = b.key.pcs[j]
		}
	}
	pprofProfUnlock()
	return total, counts, cycles, pcs, depths
}

func readThreadCreateProfileData(capN int) (int, []uintptr, []int64) {
	pprofProfLock()
	pprofDrainLocked(pprofEvtThread)
	if len(pprofThreadRecs) == 0 {
		// Ensure initial M0 OS thread is represented.
		var key pprofStackKey
		n := Callers(1, key.pcs[:])
		if n <= 0 {
			n = Callers(0, key.pcs[:])
		}
		if n <= 0 {
			key.pcs[0] = 1
			n = 1
		}
		key.depth = int32(n)
		pprofThreadRecs = append(pprofThreadRecs, key)
	}
	spawned := int(rtPprofThreadCreatesCount())
	need := spawned + 1
	if need > pprofMaxThreadRecs {
		need = pprofMaxThreadRecs
	}
	for len(pprofThreadRecs) < need {
		pprofThreadRecs = append(pprofThreadRecs, pprofThreadRecs[0])
	}
	total := len(pprofThreadRecs)
	if total <= 0 || capN < total {
		pprofProfUnlock()
		return total, nil, nil
	}
	pcs := make([]uintptr, total*rtProfFrames)
	depths := make([]int64, total)
	for i := 0; i < total; i++ {
		r := &pprofThreadRecs[i]
		depths[i] = int64(r.depth)
		off := i * rtProfFrames
		for j := int32(0); j < r.depth; j++ {
			pcs[off+int(j)] = r.pcs[j]
		}
	}
	pprofProfUnlock()
	return total, pcs, depths
}
