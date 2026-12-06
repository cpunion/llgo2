package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// prodResult holds the structured JSON telemetry emitted by every production
// benchmark workload (modeled on wasmvm's internal/bench/service rigor).
type prodResult struct {
	Checksum    uint64  `json:"checksum"`
	Ops         int64   `json:"ops"`
	WallNs      int64   `json:"wall_ns"`
	OpsPerSec   float64 `json:"ops_per_sec"`
	P50Us       float64 `json:"p50_us"`
	P99Us       float64 `json:"p99_us"`
	AllocsPerOp float64 `json:"allocs_per_op"`
	BytesPerOp  float64 `json:"bytes_per_op"`
	GCCycles    uint32  `json:"gc_cycles"`
	// Host-side process rusage (populated by runner):
	RSSMB  float64 `json:"rss_mb"`
	SysPct float64 `json:"sys_pct"`
}

type prodWorkload struct {
	Name  string
	Desc  string
	Files map[string]string // relative path -> file contents
}

func rusageUserSysMs(ps *os.ProcessState) (userMs, sysMs float64) {
	if ps == nil {
		return 0, 0
	}
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok || ru == nil {
		return 0, 0
	}
	userMs = float64(ru.Utime.Sec)*1000.0 + float64(ru.Utime.Usec)/1000.0
	sysMs = float64(ru.Stime.Sec)*1000.0 + float64(ru.Stime.Usec)/1000.0
	return userMs, sysMs
}

func runProdOnce(ctx context.Context, bin string, env []string) (prodResult, error) {
	cmd := exec.CommandContext(ctx, bin)
	if len(env) > 0 {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return prodResult{}, fmt.Errorf("run failed: %v: %s", err, trimErr(out))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) == 0 {
		return prodResult{}, fmt.Errorf("empty output")
	}
	var res prodResult
	if jerr := json.Unmarshal([]byte(lines[len(lines)-1]), &res); jerr != nil {
		return prodResult{}, fmt.Errorf("invalid json %q: %v", lines[len(lines)-1], jerr)
	}
	res.RSSMB = rusageMaxRSSMB(cmd.ProcessState)
	u, s := rusageUserSysMs(cmd.ProcessState)
	if u+s > 0 {
		res.SysPct = 100.0 * s / (u + s)
	}
	return res, nil
}

func medianProdResults(xs []prodResult) prodResult {
	if len(xs) == 0 {
		return prodResult{}
	}
	sorted := append([]prodResult(nil), xs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].OpsPerSec < sorted[j].OpsPerSec })
	med := sorted[len(sorted)/2]
	// Compute independent medians for secondary metrics to suppress outliers.
	p50s := make([]float64, len(xs))
	p99s := make([]float64, len(xs))
	allocs := make([]float64, len(xs))
	bytesOp := make([]float64, len(xs))
	rss := make([]float64, len(xs))
	sysp := make([]float64, len(xs))
	for i, r := range xs {
		p50s[i] = r.P50Us
		p99s[i] = r.P99Us
		allocs[i] = r.AllocsPerOp
		bytesOp[i] = r.BytesPerOp
		rss[i] = r.RSSMB
		sysp[i] = r.SysPct
	}
	sort.Float64s(p50s)
	sort.Float64s(p99s)
	sort.Float64s(allocs)
	sort.Float64s(bytesOp)
	sort.Float64s(rss)
	sort.Float64s(sysp)
	mid := len(xs) / 2
	med.P50Us = p50s[mid]
	med.P99Us = p99s[mid]
	med.AllocsPerOp = allocs[mid]
	med.BytesPerOp = bytesOp[mid]
	med.RSSMB = rss[mid]
	med.SysPct = sysp[mid]
	return med
}

// runProdSuite benchmarks 6 production-representative Go workloads modeled directly
// on real-world server/VM bottlenecks (wasmvm interpreter, defer+closure+interface RPC,
// 32-worker async service, 64KiB streaming io.ReadAll, dynamic typehash/itab, multi-pkg
// generic HTTP/JSON pipeline) with interleaved sampling, deterministic checksums,
// and full throughput/latency/alloc/GC/sys%/RSS telemetry.
func runProdSuite(compilers []compiler, tmpRoot string, runs int) []suiteRow {
	if runs < 3 {
		runs = 3
	}
	workloads := prodWorkloads()
	fmt.Println("## Suite: Production Application Benchmarks (`prod` — interleaved, checksum-verified)")
	fmt.Println()
	fmt.Println("Measures real-world Go production patterns that synthetic microbenchmarks miss:")
	fmt.Println("bytecode VM interpreter, `defer`+closure+interface RPC dispatch, 32-worker async/streaming pipelines,")
	fmt.Println("dynamic `rtype`/map-key hashing, and multi-package generic codec+JSON service.")
	fmt.Println()

	var rows []suiteRow
	// Track geometric mean speed ratios vs Go (when Go is in compilers).
	ratiosVsGo := make(map[string][]float64)

	for _, w := range workloads {
		wDir := filepath.Join(tmpRoot, "prod-"+w.Name)
		for rel, content := range w.Files {
			full := filepath.Join(wDir, rel)
			_ = os.MkdirAll(filepath.Dir(full), 0o755)
			_ = os.WriteFile(full, []byte(content), 0o644)
		}

		// Build all compilers first (recording build status + binary path).
		type builtBin struct {
			comp   compiler
			bin    string
			errMsg string
		}
		var built []builtBin
		for _, c := range compilers {
			outBin := filepath.Join(tmpRoot, "prod-bin-"+w.Name+"-"+c.Name)
			cacheDir := filepath.Join(tmpRoot, "prod-cache-"+c.Name)
			homeDir := filepath.Join(tmpRoot, "prod-home-"+c.Name)
			_ = os.MkdirAll(cacheDir, 0o755)
			_ = os.MkdirAll(homeDir, 0o755)
			ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
			err := c.Build(ctx, wDir, outBin, cacheDir, homeDir)
			cancel()
			if err != nil {
				built = append(built, builtBin{comp: c, errMsg: err.Error()})
			} else {
				built = append(built, builtBin{comp: c, bin: outBin})
			}
		}

		// Warmup + checksum verification across all built binaries.
		var refChecksum uint64
		hasRef := false
		samplesByComp := make(map[string][]prodResult)
		errByComp := make(map[string]string)
		for i := range built {
			if built[i].errMsg != "" {
				errByComp[built[i].comp.Name] = built[i].errMsg
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			res, err := runProdOnce(ctx, built[i].bin, nil)
			cancel()
			if err != nil {
				errByComp[built[i].comp.Name] = err.Error()
				continue
			}
			if !hasRef {
				refChecksum = res.Checksum
				hasRef = true
			} else if res.Checksum != refChecksum {
				errByComp[built[i].comp.Name] = fmt.Sprintf("checksum mismatch: got %d want %d", res.Checksum, refChecksum)
			}
		}

		// Interleaved rounds (reversing order on odd rounds to eliminate drift).
		for r := 0; r < runs; r++ {
			order := make([]int, len(built))
			for i := range built {
				order[i] = i
			}
			if r%2 == 1 {
				for i, j := 0, len(order)-1; i < j; i, j = i+1, j-1 {
					order[i], order[j] = order[j], order[i]
				}
			}
			for _, idx := range order {
				b := built[idx]
				if errByComp[b.comp.Name] != "" {
					continue
				}
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				res, err := runProdOnce(ctx, b.bin, nil)
				cancel()
				if err != nil {
					errByComp[b.comp.Name] = err.Error()
					continue
				}
				if res.Checksum != refChecksum {
					errByComp[b.comp.Name] = fmt.Sprintf("checksum mismatch: got %d want %d", res.Checksum, refChecksum)
					continue
				}
				samplesByComp[b.comp.Name] = append(samplesByComp[b.comp.Name], res)
			}
		}

		// Print per-workload table.
		fmt.Printf("### `%s` — %s\n", w.Name, w.Desc)
		fmt.Println("| Compiler | Throughput (ops/s) | vs Go | p50 (µs) | p99 (µs) | allocs/op | B/op | GC | sys% | RSS (MB) |")
		fmt.Println("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")

		medByComp := make(map[string]prodResult)
		for _, c := range compilers {
			if errByComp[c.Name] == "" && len(samplesByComp[c.Name]) > 0 {
				medByComp[c.Name] = medianProdResults(samplesByComp[c.Name])
			}
		}
		goOps := medByComp["go"].OpsPerSec

		for _, c := range compilers {
			if msg := errByComp[c.Name]; msg != "" {
				fmt.Printf("| `%s` | ERR | — | — | — | — | — | — | — | — |\n", c.Name)
				fmt.Fprintf(os.Stderr, "[prod %s/%s] ERR: %s\n", w.Name, c.Name, msg)
				rows = append(rows, suiteRow{Suite: "prod", Name: w.Name, Label: c.Name, Err: msg})
				continue
			}
			m := medByComp[c.Name]
			ratioStr := "—"
			if goOps > 0 && m.OpsPerSec > 0 {
				r := m.OpsPerSec / goOps
				ratioStr = fmt.Sprintf("%.2f×", r)
				ratiosVsGo[c.Name] = append(ratiosVsGo[c.Name], r)
			}
			fmt.Printf("| `%s` | %.0f | %s | %.2f | %.2f | %.1f | %.0f | %d | %.1f%% | %.1f |\n",
				c.Name, m.OpsPerSec, ratioStr, m.P50Us, m.P99Us, m.AllocsPerOp, m.BytesPerOp, m.GCCycles, m.SysPct, m.RSSMB)
			rows = append(rows, suiteRow{
				Suite: "prod",
				Name:  w.Name,
				Label: c.Name,
				MedMs: float64(m.WallNs) / 1e6,
				Extra: fmt.Sprintf("ops/s=%.0f vs_go=%s p50=%.2fus p99=%.2fus allocs=%.1f B=%.0f gc=%d sys=%.1f%% rss=%.1fMB",
					m.OpsPerSec, ratioStr, m.P50Us, m.P99Us, m.AllocsPerOp, m.BytesPerOp, m.GCCycles, m.SysPct, m.RSSMB),
			})
		}
		fmt.Println()
	}

	// Print summary geometric mean vs Go across all 6 production workloads.
	if len(ratiosVsGo["go"]) > 0 {
		fmt.Println("### Production Suite Geomean Speedup vs Go")
		fmt.Println("| Compiler | Workloads | Geomean vs Go |")
		fmt.Println("|---|---:|---:|")
		for _, c := range compilers {
			rs := ratiosVsGo[c.Name]
			if len(rs) == 0 {
				continue
			}
			sumLog := 0.0
			for _, r := range rs {
				sumLog += math.Log(r)
			}
			gm := math.Exp(sumLog / float64(len(rs)))
			fmt.Printf("| `%s` | %d | **%.2f×** |\n", c.Name, len(rs), gm)
		}
		fmt.Println()
	}
	return rows
}

func prodWorkloads() []prodWorkload {
	return []prodWorkload{
		{
			Name: "prod-vm-interp",
			Desc: "Large multi-block register/slot bytecode VM interpreter + generic table dispatch + linear memory",
			Files: map[string]string{
				"go.mod": "module benchprod/vminterp\n\ngo 1.24\n",
				"vmops/ops.go": `package vmops

type RegTable[K comparable, V any] struct {
	Items map[K]V
}

func NewRegTable[K comparable, V any](n int) *RegTable[K, V] {
	return &RegTable[K, V]{Items: make(map[K]V, n)}
}

func (t *RegTable[K, V]) Put(k K, v V) { t.Items[k] = v }

func (t *RegTable[K, V]) Get(k K) (V, bool) {
	v, ok := t.Items[k]
	return v, ok
}

func ClampU32[T ~int | ~int64 | ~uint32 | ~uint64](v, hi T) T {
	if v < 0 {
		return 0
	}
	if v >= hi {
		return hi - 1
	}
	return v
}
`,
				"main.go": `package main

import (
	"benchprod/vminterp/vmops"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/bits"
	"runtime"
	"sort"
	"time"
)

type Instr struct {
	Op   uint8
	Dst  uint8
	SrcA uint8
	SrcB uint8
	Imm  int32
}

type VM struct {
	slots  [64]uint64
	mem    []byte
	table  [8]func(*VM, uint64, uint64) uint64
	lookup *vmops.RegTable[uint32, uint64]
}

// Large multi-block switch interpreter (>3,500 IR values) that exposes any -O0
// giant-function fallback, generic cross-pkg inlining, TBAA, BCE, and WB issues.
//go:noinline
func (vm *VM) runSlotsLoop(code []Instr, steps int) uint64 {
	pc := 0
	n := len(code)
	slots := &vm.slots
	mem := vm.mem
	memMask := uint32(len(mem) - 8)
	var acc uint64
	for iter := 0; iter < steps; iter++ {
		if pc < 0 || pc >= n {
			pc = 0
		}
		ins := code[pc]
		pc++
		switch ins.Op {
		case 0: // NOP
		case 1: // ADD64
			slots[ins.Dst] = slots[ins.SrcA] + slots[ins.SrcB]
		case 2: // SUB64
			slots[ins.Dst] = slots[ins.SrcA] - slots[ins.SrcB]
		case 3: // MUL64
			slots[ins.Dst] = slots[ins.SrcA] * (slots[ins.SrcB] | 1)
		case 4: // XOR64
			slots[ins.Dst] = slots[ins.SrcA] ^ slots[ins.SrcB]
		case 5: // AND64
			slots[ins.Dst] = slots[ins.SrcA] & slots[ins.SrcB]
		case 6: // OR64
			slots[ins.Dst] = slots[ins.SrcA] | slots[ins.SrcB]
		case 7: // SHL64
			slots[ins.Dst] = slots[ins.SrcA] << (slots[ins.SrcB] & 63)
		case 8: // SHR64
			slots[ins.Dst] = slots[ins.SrcA] >> (slots[ins.SrcB] & 63)
		case 9: // ROTL64
			slots[ins.Dst] = bits.RotateLeft64(slots[ins.SrcA], int(ins.Imm&63))
		case 10: // ROTR64
			slots[ins.Dst] = bits.RotateLeft64(slots[ins.SrcA], -int(ins.Imm&63))
		case 11: // POPCNT
			slots[ins.Dst] = uint64(bits.OnesCount64(slots[ins.SrcA]))
		case 12: // CLZ
			slots[ins.Dst] = uint64(bits.LeadingZeros64(slots[ins.SrcA]))
		case 13: // CTZ
			slots[ins.Dst] = uint64(bits.TrailingZeros64(slots[ins.SrcA]))
		case 14: // BSWAP
			slots[ins.Dst] = bits.ReverseBytes64(slots[ins.SrcA])
		case 15: // ADDI
			slots[ins.Dst] = slots[ins.SrcA] + uint64(int64(ins.Imm))
		case 16: // XORI
			slots[ins.Dst] = slots[ins.SrcA] ^ uint64(uint32(ins.Imm))
		case 17: // LOAD64
			addr := (uint32(slots[ins.SrcA]) + uint32(ins.Imm)) & memMask
			slots[ins.Dst] = binary.LittleEndian.Uint64(mem[addr : addr+8])
		case 18: // STORE64
			addr := (uint32(slots[ins.SrcA]) + uint32(ins.Imm)) & memMask
			binary.LittleEndian.PutUint64(mem[addr:addr+8], slots[ins.SrcB])
		case 19: // LOAD32
			addr := (uint32(slots[ins.SrcA]) + uint32(ins.Imm)) & memMask
			slots[ins.Dst] = uint64(binary.LittleEndian.Uint32(mem[addr : addr+4]))
		case 20: // STORE32
			addr := (uint32(slots[ins.SrcA]) + uint32(ins.Imm)) & memMask
			binary.LittleEndian.PutUint32(mem[addr:addr+4], uint32(slots[ins.SrcB]))
		case 21: // LOAD16
			addr := (uint32(slots[ins.SrcA]) + uint32(ins.Imm)) & memMask
			slots[ins.Dst] = uint64(binary.LittleEndian.Uint16(mem[addr : addr+2]))
		case 22: // STORE16
			addr := (uint32(slots[ins.SrcA]) + uint32(ins.Imm)) & memMask
			binary.LittleEndian.PutUint16(mem[addr:addr+2], uint16(slots[ins.SrcB]))
		case 23: // LOAD8
			addr := (uint32(slots[ins.SrcA]) + uint32(ins.Imm)) & memMask
			slots[ins.Dst] = uint64(mem[addr])
		case 24: // STORE8
			addr := (uint32(slots[ins.SrcA]) + uint32(ins.Imm)) & memMask
			mem[addr] = byte(slots[ins.SrcB])
		case 25: // SELECT
			if slots[ins.SrcB] != 0 {
				slots[ins.Dst] = slots[ins.SrcA]
			} else {
				slots[ins.Dst] = uint64(int64(ins.Imm))
			}
		case 26: // CMPLT
			if slots[ins.SrcA] < slots[ins.SrcB] {
				slots[ins.Dst] = 1
			} else {
				slots[ins.Dst] = 0
			}
		case 27: // CMPEQ
			if slots[ins.SrcA] == slots[ins.SrcB] {
				slots[ins.Dst] = 1
			} else {
				slots[ins.Dst] = 0
			}
		case 28: // BR_IF
			if slots[ins.SrcA] != 0 {
				pc = int(vmops.ClampU32(int(ins.Imm), n))
			}
		case 29: // BR_IFZ
			if slots[ins.SrcA] == 0 {
				pc = int(vmops.ClampU32(int(ins.Imm), n))
			}
		case 30: // CALL_INDIRECT
			fn := vm.table[ins.Imm&7]
			slots[ins.Dst] = fn(vm, slots[ins.SrcA], slots[ins.SrcB])
		case 31: // MIX3
			x := slots[ins.SrcA] ^ (slots[ins.SrcB] >> 13)
			x *= 0xff51afd7ed558ccd
			x ^= x >> 33
			slots[ins.Dst] = x
		case 32: // MEM_SUM4
			base := (uint32(slots[ins.SrcA]) + uint32(ins.Imm)) & (memMask &^ 31)
			s0 := binary.LittleEndian.Uint64(mem[base : base+8])
			s1 := binary.LittleEndian.Uint64(mem[base+8 : base+16])
			s2 := binary.LittleEndian.Uint64(mem[base+16 : base+24])
			s3 := binary.LittleEndian.Uint64(mem[base+24 : base+32])
			slots[ins.Dst] = s0 + s1 + s2 + s3
		case 33: // MEM_XOR4
			base := (uint32(slots[ins.SrcA]) + uint32(ins.Imm)) & (memMask &^ 31)
			s0 := binary.LittleEndian.Uint64(mem[base : base+8])
			s1 := binary.LittleEndian.Uint64(mem[base+8 : base+16])
			s2 := binary.LittleEndian.Uint64(mem[base+16 : base+24])
			s3 := binary.LittleEndian.Uint64(mem[base+24 : base+32])
			slots[ins.Dst] = s0 ^ s1 ^ s2 ^ s3
		case 34: // TABLE_LOOKUP (generic cross-pkg map lookup)
			if v, ok := vm.lookup.Get(uint32(slots[ins.SrcA]) & 63); ok {
				slots[ins.Dst] = slots[ins.SrcB] ^ v
			}
		case 35: // FMA_INT
			slots[ins.Dst] = slots[ins.SrcA]*slots[ins.SrcB] + uint64(uint32(ins.Imm))
		case 36: // ACCUM
			acc = bits.RotateLeft64(acc^slots[ins.SrcA], 7) + slots[ins.SrcB]
		default:
			slots[ins.Dst] = slots[ins.SrcA] + 1
		}
	}
	return acc ^ slots[0] ^ slots[1] ^ slots[2] ^ slots[3]
}

func main() {
	vm := &VM{
		mem:    make([]byte, 65536),
		lookup: vmops.NewRegTable[uint32, uint64](64),
	}
	for i := 0; i < 64; i++ {
		vm.slots[i] = uint64(i)*0x9e3779b97f4a7c15 + 1
		vm.lookup.Put(uint32(i), uint64(i)*0xbf58476d1ce4e5b9+7)
	}
	for i := 0; i < len(vm.mem); i += 8 {
		binary.LittleEndian.PutUint64(vm.mem[i:i+8], uint64(i)*0x94d049bb133111eb+3)
	}
	for i := 0; i < 8; i++ {
		k := uint64(i + 3)
		vm.table[i] = func(_ *VM, a, b uint64) uint64 { return (a^b)*k + (a >> 5) }
	}
	code := []Instr{
		{Op: 1, Dst: 1, SrcA: 1, SrcB: 2},
		{Op: 17, Dst: 4, SrcA: 1, Imm: 16},
		{Op: 31, Dst: 5, SrcA: 4, SrcB: 3},
		{Op: 18, SrcA: 2, SrcB: 5, Imm: 32},
		{Op: 9, Dst: 2, SrcA: 5, Imm: 13},
		{Op: 32, Dst: 6, SrcA: 2, Imm: 64},
		{Op: 33, Dst: 7, SrcA: 6, Imm: 128},
		{Op: 3, Dst: 3, SrcA: 6, SrcB: 7},
		{Op: 35, Dst: 8, SrcA: 3, SrcB: 2, Imm: 99},
		{Op: 11, Dst: 9, SrcA: 8},
		{Op: 14, Dst: 10, SrcA: 8},
		{Op: 19, Dst: 11, SrcA: 10, Imm: 256},
		{Op: 20, SrcA: 11, SrcB: 9, Imm: 512},
		{Op: 30, Dst: 12, SrcA: 10, SrcB: 11, Imm: 3},
		{Op: 34, Dst: 13, SrcA: 12, SrcB: 8},
		{Op: 36, SrcA: 13, SrcB: 12},
		{Op: 15, Dst: 0, SrcA: 0, Imm: 1},
	}

	// Warmup
	_ = vm.runSlotsLoop(code, 200000)

	const batches = 25
	const stepsPerBatch = 1000000
	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	lat := make([]float64, batches)
	var checksum uint64
	t0 := time.Now()
	for b := 0; b < batches; b++ {
		bt := time.Now()
		checksum ^= vm.runSlotsLoop(code, stepsPerBatch)
		lat[b] = float64(time.Since(bt).Nanoseconds()) / 1e3
	}
	wall := time.Since(t0).Nanoseconds()
	runtime.ReadMemStats(&msAfter)
	sort.Float64s(lat)
	totalOps := int64(batches * stepsPerBatch)
	out, _ := json.Marshal(map[string]any{
		"checksum":      checksum,
		"ops":           totalOps,
		"wall_ns":       wall,
		"ops_per_sec":   float64(totalOps) / (float64(wall) / 1e9),
		"p50_us":        lat[batches/2],
		"p99_us":        lat[batches-1],
		"allocs_per_op": float64(msAfter.Mallocs-msBefore.Mallocs) / float64(batches),
		"bytes_per_op":  float64(msAfter.TotalAlloc-msBefore.TotalAlloc) / float64(batches),
		"gc_cycles":     msAfter.NumGC - msBefore.NumGC,
	})
	fmt.Println(string(out))
}
`,
			},
		},
		{
			Name: "prod-defer-iface-rpc",
			Desc: "Hostcall/RPC dispatch: open-coded defer + mutable/ro closures + cold branches + pos/neg iface asserts + boxing + map iter",
			Files: map[string]string{
				"go.mod": "module benchprod/deferrpc\n\ngo 1.24\n",
				"main.go": `package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sort"
	"sync"
	"time"
)

type Handler interface {
	Handle(a, b uint64) (uint64, error)
}

type FastScalar interface {
	FastCall(a, b uint64) uint64
}

type Releaser interface {
	Release()
}

type ScalarHandler struct{ Mul uint64 }

func (h *ScalarHandler) Handle(a, b uint64) (uint64, error) { return a*h.Mul + b, nil }
func (h *ScalarHandler) FastCall(a, b uint64) uint64        { return (a^b)*h.Mul + 1 }

type FallbackHandler struct{ Add uint64 }

func (h *FallbackHandler) Handle(a, b uint64) (uint64, error) { return a + b + h.Add, nil }

type Resource struct {
	mu      sync.Mutex
	active  bool
	touched int64
}

func (r *Resource) Release() { r.touched++ }

type Frame struct {
	id     uint64
	buf    [4]uint64
	memory any
	realloc func(uint64) uint64
}

type Engine struct {
	mu       sync.Mutex
	depth    int
	res      Resource
	parked   *Frame
	registry map[int]uint64
	handlers [2]Handler
}

var errCold = errors.New("cold")

//go:noinline
func (e *Engine) configureFrame(frame *Frame, seed uint64, scale uint64) uint64 {
	// Cold closure capturing read-only params (must NOT allocate on frame != nil fast path!)
	if frame == nil {
		var tmp Frame
		tmp.realloc = func(x uint64) uint64 { return x*scale + seed }
		e.parked = &tmp
		return tmp.realloc(seed)
	}
	frame.id = seed
	frame.memory = &e.res
	return seed ^ scale
}

//go:noinline
func (e *Engine) dispatchHost(h Handler, frame *Frame, a, b uint64, slow bool) (out uint64, err error) {
	e.mu.Lock()
	e.depth++
	panicked := true
	complete := false
	// Open-coded defer capturing both read-only (e) and mutable (panicked, complete) vars,
	// plus mutex unlock and interface Release() (mirrors wasmvm (*operation).host & (*componentTask).resume).
	defer func() {
		if panicked {
			e.depth = 0
		} else {
			e.depth--
		}
		if !complete && e.res.active {
			e.res.Release()
		}
		e.mu.Unlock()
	}()

	// Positive + negative dynamic interface type assertions (mirrors wasmvm host dispatch).
	if _, isWT := h.(io.WriterTo); isWT {
		return 0, errCold
	}
	if fast, ok := h.(FastScalar); ok {
		out = fast.FastCall(a, b)
	} else {
		out, err = h.Handle(a, b)
		if err != nil {
			return 0, err
		}
	}

	// Cold-branch escaping local (must NOT allocate on hot !slow path!).
	if slow {
		parked := *frame
		parked.id = out
		e.parked = &parked
		return out, nil
	}

	// Small-value interface boxing consumed locally (mirrors canonical.Value / any).
	var boxed any = int(out & 255)
	if v, ok := boxed.(int); ok {
		out += uint64(v)
	}

	out ^= e.configureFrame(frame, out, b|1)

	// Map iteration every 16th call exercises runtime.rand without allocating
	// (sum all elements so checksum is deterministic regardless of iteration order).
	if (a & 15) == 0 {
		for _, v := range e.registry {
			out += v
		}
	}

	complete = true
	panicked = false
	return out, nil
}

func main() {
	e := &Engine{
		registry: map[int]uint64{1: 11, 2: 29, 3: 47, 4: 71},
		handlers: [2]Handler{
			&ScalarHandler{Mul: 31},
			&FallbackHandler{Add: 17},
		},
	}
	var frame Frame
	// Warmup
	for i := 0; i < 5000; i++ {
		_, _ = e.dispatchHost(e.handlers[i&1], &frame, uint64(i), uint64(i*3+1), false)
	}

	const nReq = 200000
	const sampleEvery = 64
	lat := make([]float64, 0, nReq/sampleEvery+1)
	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	var checksum uint64
	t0 := time.Now()
	for i := 0; i < nReq; i++ {
		var st time.Time
		if (i & (sampleEvery - 1)) == 0 {
			st = time.Now()
		}
		v, err := e.dispatchHost(e.handlers[i&1], &frame, uint64(i), uint64(i*7+5), false)
		if err != nil {
			panic(err)
		}
		checksum = checksum*1315423911 ^ v
		if (i & (sampleEvery - 1)) == 0 {
			lat = append(lat, float64(time.Since(st).Nanoseconds())/1e3)
		}
	}
	wall := time.Since(t0).Nanoseconds()
	runtime.ReadMemStats(&msAfter)
	sort.Float64s(lat)
	p50 := lat[len(lat)/2]
	p99 := lat[(len(lat)*99)/100]
	out, _ := json.Marshal(map[string]any{
		"checksum":      checksum,
		"ops":           int64(nReq),
		"wall_ns":       wall,
		"ops_per_sec":   float64(nReq) / (float64(wall) / 1e9),
		"p50_us":        p50,
		"p99_us":        p99,
		"allocs_per_op": float64(msAfter.Mallocs-msBefore.Mallocs) / float64(nReq),
		"bytes_per_op":  float64(msAfter.TotalAlloc-msBefore.TotalAlloc) / float64(nReq),
		"gc_cycles":     msAfter.NumGC - msBefore.NumGC,
	})
	fmt.Println(string(out))
}
`,
			},
		},
		{
			Name: "prod-async-svc-32w",
			Desc: "32-worker x 64-client concurrent P3-style async RPC (context.WithCancel + mutex + chan/select + short-lived goroutines)",
			Files: map[string]string{
				"go.mod": "module benchprod/asyncsvc\n\ngo 1.24\n",
				"main.go": `package main

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type reqMsg struct {
	ctx     context.Context
	payload string
	reply   chan respMsg
}

type respMsg struct {
	crc uint32
	err error
}

type workerStore struct {
	mu    sync.Mutex
	inCh  chan reqMsg
	state uint32
}

func (w *workerStore) serve(stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case req := <-w.inCh:
			if err := req.ctx.Err(); err != nil {
				req.reply <- respMsg{err: err}
				continue
			}
			w.mu.Lock()
			c := crc32.ChecksumIEEE([]byte(req.payload))
			w.state ^= c
			w.mu.Unlock()
			select {
			case req.reply <- respMsg{crc: c}:
			case <-req.ctx.Done():
			}
		}
	}
}

func main() {
	const workers = 32
	const clients = 64
	const reqsPerClient = 1500
	const payload = "0123456789abcdef"
	wantCRC := crc32.ChecksumIEEE([]byte(payload))

	stop := make(chan struct{})
	ws := make([]*workerStore, workers)
	for i := 0; i < workers; i++ {
		ws[i] = &workerStore{inCh: make(chan reqMsg, 8)}
		go ws[i].serve(stop)
	}

	runBatch := func(nPerClient int) (int64, []float64, uint64) {
		var wg sync.WaitGroup
		var sumCRC atomic.Uint64
		allLat := make([][]float64, clients)
		t0 := time.Now()
		for c := 0; c < clients; c++ {
			wg.Add(1)
			cid := c
			go func() {
				defer wg.Done()
				reply := make(chan respMsg, 1)
				w := ws[cid%workers]
				l := make([]float64, 0, nPerClient/8+1)
				for i := 0; i < nPerClient; i++ {
					ctx, cancel := context.WithCancel(context.Background())
					var st time.Time
					if (i & 7) == 0 {
						st = time.Now()
					}
					w.inCh <- reqMsg{ctx: ctx, payload: payload, reply: reply}
					resp := <-reply
					cancel()
					if resp.err != nil || resp.crc != wantCRC {
						panic("bad response")
					}
					sumCRC.Add(uint64(resp.crc))
					if (i & 7) == 0 {
						l = append(l, float64(time.Since(st).Nanoseconds())/1e3)
					}
				}
				allLat[cid] = l
			}()
		}
		wg.Wait()
		wall := time.Since(t0).Nanoseconds()
		var flat []float64
		for _, l := range allLat {
			flat = append(flat, l...)
		}
		sort.Float64s(flat)
		return wall, flat, sumCRC.Load()
	}

	// Warmup
	_, _, _ = runBatch(200)

	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	wall, lat, checksum := runBatch(reqsPerClient)
	runtime.ReadMemStats(&msAfter)
	close(stop)

	totalOps := int64(clients * reqsPerClient)
	out, _ := json.Marshal(map[string]any{
		"checksum":      checksum,
		"ops":           totalOps,
		"wall_ns":       wall,
		"ops_per_sec":   float64(totalOps) / (float64(wall) / 1e9),
		"p50_us":        lat[len(lat)/2],
		"p99_us":        lat[(len(lat)*99)/100],
		"allocs_per_op": float64(msAfter.Mallocs-msBefore.Mallocs) / float64(totalOps),
		"bytes_per_op":  float64(msAfter.TotalAlloc-msBefore.TotalAlloc) / float64(totalOps),
		"gc_cycles":     msAfter.NumGC - msBefore.NumGC,
	})
	fmt.Println(string(out))
}
`,
			},
		},
		{
			Name: "prod-stream-64k-32w",
			Desc: "32-worker x 64-client 64 KiB chunked io.ReadAll streaming pipeline (large-span cache + growslice + CRC32)",
			Files: map[string]string{
				"go.mod": "module benchprod/stream64k\n\ngo 1.24\n",
				"main.go": `package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type chunkedReader struct {
	data  []byte
	off   int
	chunk int
}

func (r *chunkedReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := r.chunk
	if n > len(p) {
		n = len(p)
	}
	rem := len(r.data) - r.off
	if n > rem {
		n = rem
	}
	copy(p[:n], r.data[r.off:r.off+n])
	r.off += n
	return n, nil
}

func main() {
	const workers = 32
	const clients = 64
	const reqsPerClient = 64
	payload := bytes.Repeat([]byte("0123456789abcdef"), 65536/16)
	wantCRC := crc32.ChecksumIEEE(payload)

	type job struct {
		src   []byte
		reply chan uint32
	}
	queues := make([]chan job, workers)
	stop := make(chan struct{})
	for i := 0; i < workers; i++ {
		q := make(chan job, 4)
		queues[i] = q
		go func() {
			for {
				select {
				case <-stop:
					return
				case j := <-q:
					cr := chunkedReader{data: j.src, chunk: 4096}
					body, err := io.ReadAll(&cr)
					if err != nil {
						panic(err)
					}
					j.reply <- crc32.ChecksumIEEE(body)
				}
			}
		}()
	}

	runBatch := func(nPerClient int) (int64, []float64, uint64) {
		var wg sync.WaitGroup
		var sumCRC atomic.Uint64
		allLat := make([][]float64, clients)
		t0 := time.Now()
		for c := 0; c < clients; c++ {
			wg.Add(1)
			cid := c
			go func() {
				defer wg.Done()
				reply := make(chan uint32, 1)
				q := queues[cid%workers]
				l := make([]float64, nPerClient)
				for i := 0; i < nPerClient; i++ {
					st := time.Now()
					q <- job{src: payload, reply: reply}
					got := <-reply
					if got != wantCRC {
						panic("crc mismatch")
					}
					sumCRC.Add(uint64(got))
					l[i] = float64(time.Since(st).Nanoseconds()) / 1e3
				}
				allLat[cid] = l
			}()
		}
		wg.Wait()
		wall := time.Since(t0).Nanoseconds()
		var flat []float64
		for _, l := range allLat {
			flat = append(flat, l...)
		}
		sort.Float64s(flat)
		return wall, flat, sumCRC.Load()
	}

	_, _, _ = runBatch(8)

	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	wall, lat, checksum := runBatch(reqsPerClient)
	runtime.ReadMemStats(&msAfter)
	close(stop)

	totalOps := int64(clients * reqsPerClient)
	out, _ := json.Marshal(map[string]any{
		"checksum":      checksum,
		"ops":           totalOps,
		"wall_ns":       wall,
		"ops_per_sec":   float64(totalOps) / (float64(wall) / 1e9),
		"p50_us":        lat[len(lat)/2],
		"p99_us":        lat[(len(lat)*99)/100],
		"allocs_per_op": float64(msAfter.Mallocs-msBefore.Mallocs) / float64(totalOps),
		"bytes_per_op":  float64(msAfter.TotalAlloc-msBefore.TotalAlloc) / float64(totalOps),
		"gc_cycles":     msAfter.NumGC - msBefore.NumGC,
	})
	fmt.Println(string(out))
}
`,
			},
		},
		{
			Name: "prod-typehash-map-iface",
			Desc: "Concurrent struct/interface map keys + dynamic rtype equality/hash + positive/negative itab assertions",
			Files: map[string]string{
				"go.mod": "module benchprod/typehash\n\ngo 1.24\n",
				"main.go": `package main

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type KeyStruct struct {
	A uint32
	B uint32
	C uint64
	D uint16
	E uint16
}

type Eval interface{ Eval(uint64) uint64 }
type Extra interface{ Tag() int }

type T0 struct{ k uint64 }
type T1 struct{ k uint64 }
type T2 struct{ k uint64 }
type T3 struct{ k uint64 }
type T4 struct{ k uint64 }
type T5 struct{ k uint64 }
type T6 struct{ k uint64 }
type T7 struct{ k uint64 }

func (t T0) Eval(x uint64) uint64 { return x + t.k }
func (t T1) Eval(x uint64) uint64 { return x ^ t.k }
func (t T2) Eval(x uint64) uint64 { return x + t.k*3 }
func (t T3) Eval(x uint64) uint64 { return x ^ (t.k << 1) }
func (t T4) Eval(x uint64) uint64 { return x + t.k*5 }
func (t T5) Eval(x uint64) uint64 { return x ^ (t.k << 2) }
func (t T6) Eval(x uint64) uint64 { return x + t.k*7 }
func (t T7) Eval(x uint64) uint64 { return x ^ (t.k << 3) }

func (t T0) Tag() int { return 0 }
func (t T2) Tag() int { return 2 }
func (t T4) Tag() int { return 4 }
func (t T6) Tag() int { return 6 }

func main() {
	const workers = 8
	const opsPerWorker = 100000
	sMap := make(map[KeyStruct]uint64, 256)
	iMap := make(map[any]uint64, 256)
	keys := make([]KeyStruct, 256)
	anys := make([]any, 256)
	for i := 0; i < 256; i++ {
		k := KeyStruct{A: uint32(i), B: uint32(i * 3), C: uint64(i*7 + 1), D: uint16(i), E: uint16(i ^ 0x55)}
		keys[i] = k
		sMap[k] = uint64(i)*0x9e3779b97f4a7c15 + 1
		anys[i] = k
		iMap[k] = uint64(i)*0xbf58476d1ce4e5b9 + 3
	}
	evals := []any{T0{1}, T1{2}, T2{3}, T3{4}, T4{5}, T5{6}, T6{7}, T7{8}}

	runBatch := func(n int) (int64, []float64, uint64) {
		var wg sync.WaitGroup
		var totalSum atomic.Uint64
		allLat := make([][]float64, workers)
		t0 := time.Now()
		for w := 0; w < workers; w++ {
			wg.Add(1)
			wid := w
			go func() {
				defer wg.Done()
				var acc uint64
				l := make([]float64, 0, n/128+1)
				for i := 0; i < n; i++ {
					var st time.Time
					if (i & 127) == 0 {
						st = time.Now()
					}
					idx := (i + wid*31) & 255
					v1 := sMap[keys[idx]]
					v2 := iMap[anys[idx]]
					ev := evals[idx&7]
					if e, ok := ev.(Eval); ok {
						acc += e.Eval(v1 ^ v2)
					}
					if ex, ok := ev.(Extra); ok {
						acc += uint64(ex.Tag())
					}
					if _, ok := ev.(io.Closer); ok {
						acc++
					}
					if anys[idx] == anys[(idx+1)&255] {
						acc++
					}
					if (i & 127) == 0 {
						l = append(l, float64(time.Since(st).Nanoseconds())/1e3)
					}
				}
				totalSum.Add(acc)
				allLat[wid] = l
			}()
		}
		wg.Wait()
		wall := time.Since(t0).Nanoseconds()
		var flat []float64
		for _, l := range allLat {
			flat = append(flat, l...)
		}
		sort.Float64s(flat)
		return wall, flat, totalSum.Load()
	}

	_, _, _ = runBatch(5000)

	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	wall, lat, checksum := runBatch(opsPerWorker)
	runtime.ReadMemStats(&msAfter)

	totalOps := int64(workers * opsPerWorker)
	out, _ := json.Marshal(map[string]any{
		"checksum":      checksum,
		"ops":           totalOps,
		"wall_ns":       wall,
		"ops_per_sec":   float64(totalOps) / (float64(wall) / 1e9),
		"p50_us":        lat[len(lat)/2],
		"p99_us":        lat[(len(lat)*99)/100],
		"allocs_per_op": float64(msAfter.Mallocs-msBefore.Mallocs) / float64(totalOps),
		"bytes_per_op":  float64(msAfter.TotalAlloc-msBefore.TotalAlloc) / float64(totalOps),
		"gc_cycles":     msAfter.NumGC - msBefore.NumGC,
	})
	fmt.Println(string(out))
}
`,
			},
		},
		{
			Name: "prod-http-codec-multipkg",
			Desc: "Multi-package generic codec + io.Pipe + bufio + encoding/json + sync.Pool in-process service",
			Files: map[string]string{
				"go.mod": "module benchprod/httpcodec\n\ngo 1.24\n",
				"codec/codec.go": `package codec

import (
	"bytes"
	"encoding/json"
	"sync"
)

type Envelope[T any] struct {
	ID      int    ` + "`json:\"id\"`" + `
	Service string ` + "`json:\"service\"`" + `
	Payload T      ` + "`json:\"payload\"`" + `
}

var bufPool = sync.Pool{
	New: func() any { return bytes.NewBuffer(make([]byte, 0, 256)) },
}

func EncodeLine[T any](env Envelope[T]) ([]byte, error) {
	b := bufPool.Get().(*bytes.Buffer)
	b.Reset()
	err := json.NewEncoder(b).Encode(env)
	if err != nil {
		bufPool.Put(b)
		return nil, err
	}
	out := append([]byte(nil), b.Bytes()...)
	bufPool.Put(b)
	return out, nil
}

func DecodeLine[T any](line []byte) (Envelope[T], error) {
	var env Envelope[T]
	err := json.Unmarshal(line, &env)
	return env, err
}
`,
				"main.go": `package main

import (
	"benchprod/httpcodec/codec"
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type Item struct {
	User  string ` + "`json:\"user\"`" + `
	Score int    ` + "`json:\"score\"`" + `
	OK    bool   ` + "`json:\"ok\"`" + `
}

func main() {
	const workers = 8
	const reqsPerWorker = 2500

	runBatch := func(n int) (int64, []float64, uint64) {
		var wg sync.WaitGroup
		var checksum atomic.Uint64
		allLat := make([][]float64, workers)
		t0 := time.Now()
		for w := 0; w < workers; w++ {
			wg.Add(1)
			wid := w
			go func() {
				defer wg.Done()
				pr, pw := io.Pipe()
				done := make(chan struct{})
				go func() {
					defer close(done)
					sc := bufio.NewScanner(pr)
					for sc.Scan() {
						env, err := codec.DecodeLine[Item](sc.Bytes())
						if err != nil {
							panic(err)
						}
						c := crc32.ChecksumIEEE([]byte(env.Payload.User)) + uint32(env.ID+env.Payload.Score)
						checksum.Add(uint64(c))
					}
					if err := sc.Err(); err != nil {
						panic(err)
					}
				}()
				l := make([]float64, 0, n/16+1)
				ctx := context.Background()
				for i := 0; i < n; i++ {
					if ctx.Err() != nil {
						panic("cancelled")
					}
					var st time.Time
					if (i & 15) == 0 {
						st = time.Now()
					}
					raw, err := codec.EncodeLine(codec.Envelope[Item]{
						ID:      wid*10000 + i,
						Service: "edge-rpc",
						Payload: Item{User: "alice", Score: i & 1023, OK: true},
					})
					if err != nil {
						panic(err)
					}
					if _, err := pw.Write(raw); err != nil {
						panic(err)
					}
					if (i & 15) == 0 {
						l = append(l, float64(time.Since(st).Nanoseconds())/1e3)
					}
				}
				_ = pw.Close()
				<-done
				_ = pr.Close()
				allLat[wid] = l
			}()
		}
		wg.Wait()
		wall := time.Since(t0).Nanoseconds()
		var flat []float64
		for _, l := range allLat {
			flat = append(flat, l...)
		}
		sort.Float64s(flat)
		return wall, flat, checksum.Load()
	}

	_, _, _ = runBatch(200)

	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	wall, lat, checksum := runBatch(reqsPerWorker)
	runtime.ReadMemStats(&msAfter)

	totalOps := int64(workers * reqsPerWorker)
	out, _ := json.Marshal(map[string]any{
		"checksum":      checksum,
		"ops":           totalOps,
		"wall_ns":       wall,
		"ops_per_sec":   float64(totalOps) / (float64(wall) / 1e9),
		"p50_us":        lat[len(lat)/2],
		"p99_us":        lat[(len(lat)*99)/100],
		"allocs_per_op": float64(msAfter.Mallocs-msBefore.Mallocs) / float64(totalOps),
		"bytes_per_op":  float64(msAfter.TotalAlloc-msBefore.TotalAlloc) / float64(totalOps),
		"gc_cycles":     msAfter.NumGC - msBefore.NumGC,
	})
	fmt.Println(string(out))
}
`,
			},
		},
	}
}
