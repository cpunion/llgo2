//go:build llgo2

package runtime

import "unsafe"

// runtime/metrics support: mirrors runtime/metrics.Sample, Value, and Float64Histogram layout.

const (
	metricKindBad              = 0
	metricKindUint64           = 1
	metricKindFloat64          = 2
	metricKindFloat64Histogram = 3
)

type rtMetricValue struct {
	kind    int
	scalar  uint64
	pointer unsafe.Pointer
}

type rtMetricSample struct {
	name  string
	value rtMetricValue
}

type rtFloat64Histogram struct {
	counts  []uint64
	buckets []float64
}

var defaultMetricHist = rtFloat64Histogram{
	counts:  []uint64{0},
	buckets: []float64{0, 1e308},
}

func metricHasPrefix(s, pfx string) bool {
	return len(s) >= len(pfx) && s[:len(pfx)] == pfx
}

func metricHasSuffix(s, sfx string) bool {
	return len(s) >= len(sfx) && s[len(s)-len(sfx):] == sfx
}

//go:linkname runtimeReadMetrics runtime/metrics.runtime_readMetrics
func runtimeReadMetrics(samplesp unsafe.Pointer, lenSamples int, capSamples int) {
	if samplesp == nil || lenSamples <= 0 {
		return
	}
	samples := unsafe.Slice((*rtMetricSample)(samplesp), lenSamples)
	var ms MemStats
	ReadMemStats(&ms)
	for i := range samples {
		name := samples[i].name
		v := &samples[i].value
		v.kind = metricKindBad
		v.scalar = 0
		v.pointer = nil
		switch name {
		// Uint64 metrics with live runtime values:
		case "/sched/gomaxprocs:threads":
			v.kind = metricKindUint64
			v.scalar = uint64(GOMAXPROCS(0))
		case "/sched/goroutines:goroutines",
			"/sched/goroutines/running:goroutines",
			"/sched/goroutines-created:goroutines":
			v.kind = metricKindUint64
			v.scalar = uint64(NumGoroutine())
		case "/sched/goroutines/runnable:goroutines",
			"/sched/goroutines/waiting:goroutines",
			"/sched/goroutines/not-in-go:goroutines":
			v.kind = metricKindUint64
			v.scalar = 0
		case "/sched/threads/total:threads":
			v.kind = metricKindUint64
			v.scalar = uint64(GOMAXPROCS(0))
		case "/gc/gogc:percent":
			v.kind = metricKindUint64
			if dbgGCPercent > 0 {
				v.scalar = uint64(dbgGCPercent)
			}
		case "/gc/gomemlimit:bytes":
			v.kind = metricKindUint64
			if dbgMemLimit > 0 {
				v.scalar = uint64(dbgMemLimit)
			}
		case "/gc/heap/allocs:bytes":
			v.kind = metricKindUint64
			v.scalar = ms.TotalAlloc
		case "/gc/heap/allocs:objects":
			v.kind = metricKindUint64
			v.scalar = ms.Mallocs
		case "/gc/heap/frees:bytes":
			v.kind = metricKindUint64
			v.scalar = 0
		case "/gc/heap/frees:objects":
			v.kind = metricKindUint64
			v.scalar = ms.Frees
		case "/gc/heap/live:bytes",
			"/memory/classes/heap/objects:bytes",
			"/memory/classes/total:bytes":
			v.kind = metricKindUint64
			v.scalar = ms.Alloc
		case "/gc/heap/objects:objects":
			v.kind = metricKindUint64
			if ms.Mallocs > ms.Frees {
				v.scalar = ms.Mallocs - ms.Frees
			}
		case "/cgo/go-to-c-calls:calls",
			"/gc/cleanups/executed:cleanups",
			"/gc/cleanups/queued:cleanups",
			"/gc/cycles/automatic:gc-cycles",
			"/gc/cycles/forced:gc-cycles",
			"/gc/cycles/total:gc-cycles",
			"/gc/finalizers/executed:finalizers",
			"/gc/finalizers/queued:finalizers",
			"/gc/heap/goal:bytes",
			"/gc/heap/tiny/allocs:objects",
			"/gc/limiter/last-enabled:gc-cycle",
			"/gc/scan/globals:bytes",
			"/gc/scan/heap:bytes",
			"/gc/scan/stack:bytes",
			"/gc/scan/total:bytes",
			"/gc/stack/starting-size:bytes",
			"/memory/classes/heap/free:bytes",
			"/memory/classes/heap/released:bytes",
			"/memory/classes/heap/stacks:bytes",
			"/memory/classes/heap/unused:bytes",
			"/memory/classes/metadata/mcache/free:bytes",
			"/memory/classes/metadata/mcache/inuse:bytes",
			"/memory/classes/metadata/mspan/free:bytes",
			"/memory/classes/metadata/mspan/inuse:bytes",
			"/memory/classes/metadata/other:bytes",
			"/memory/classes/os-stacks:bytes",
			"/memory/classes/other:bytes",
			"/memory/classes/profiling/buckets:bytes":
			v.kind = metricKindUint64
			v.scalar = 0
		// Float64 metrics:
		case "/cpu/classes/gc/mark/assist:cpu-seconds",
			"/cpu/classes/gc/mark/dedicated:cpu-seconds",
			"/cpu/classes/gc/mark/idle:cpu-seconds",
			"/cpu/classes/gc/pause:cpu-seconds",
			"/cpu/classes/gc/total:cpu-seconds",
			"/cpu/classes/idle:cpu-seconds",
			"/cpu/classes/scavenge/assist:cpu-seconds",
			"/cpu/classes/scavenge/background:cpu-seconds",
			"/cpu/classes/scavenge/total:cpu-seconds",
			"/cpu/classes/total:cpu-seconds",
			"/cpu/classes/user:cpu-seconds",
			"/sync/mutex/wait/total:seconds":
			v.kind = metricKindFloat64
			v.scalar = 0
		// Float64Histogram metrics:
		case "/gc/heap/allocs-by-size:bytes",
			"/gc/heap/frees-by-size:bytes",
			"/gc/pauses:seconds",
			"/sched/latencies:seconds",
			"/sched/pauses/stopping/gc:seconds",
			"/sched/pauses/stopping/other:seconds",
			"/sched/pauses/total/gc:seconds",
			"/sched/pauses/total/other:seconds":
			v.kind = metricKindFloat64Histogram
			v.pointer = unsafe.Pointer(&defaultMetricHist)
		default:
			if metricHasPrefix(name, "/godebug/non-default-behavior/") && metricHasSuffix(name, ":events") {
				v.kind = metricKindUint64
				v.scalar = 0
			}
		}
	}
}
