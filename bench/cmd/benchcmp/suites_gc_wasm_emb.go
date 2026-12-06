package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func rusageMaxRSSMB(ps *os.ProcessState) float64 {
	if ps == nil {
		return 0
	}
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok || ru == nil {
		return 0
	}
	if runtime.GOOS == "darwin" {
		return float64(ru.Maxrss) / (1024.0 * 1024.0)
	}
	// Linux reports ru_maxrss in KiB.
	return float64(ru.Maxrss) / 1024.0
}

func runTimedCmdWithRSS(ctx context.Context, name string, args []string, env []string, runs int, refOut *string) (medMs float64, medRSSMB float64, err error) {
	// Warmup run (eliminates macOS AMFI first-exec verification jitter and validates stdout).
	{
		wcmd := exec.CommandContext(ctx, name, args...)
		if len(env) > 0 {
			wcmd.Env = env
		}
		out, werr := wcmd.CombinedOutput()
		if werr != nil {
			return 0, 0, fmt.Errorf("run failed: %v: %s", werr, trimErr(out))
		}
		got := strings.TrimSpace(string(out))
		if *refOut == "" {
			*refOut = got
		} else if got != *refOut {
			return 0, 0, fmt.Errorf("output mismatch: got %q want %q", got, *refOut)
		}
	}
	var times []float64
	var rss []float64
	for i := 0; i < runs; i++ {
		cmd := exec.CommandContext(ctx, name, args...)
		if len(env) > 0 {
			cmd.Env = env
		}
		t0 := time.Now()
		out, rerr := cmd.CombinedOutput()
		dt := float64(time.Since(t0).Microseconds()) / 1000.0
		if rerr != nil {
			return 0, 0, fmt.Errorf("run failed: %v: %s", rerr, trimErr(out))
		}
		got := strings.TrimSpace(string(out))
		if got != *refOut {
			return 0, 0, fmt.Errorf("output mismatch: got %q want %q", got, *refOut)
		}
		times = append(times, dt)
		rss = append(rss, rusageMaxRSSMB(cmd.ProcessState))
	}
	sort.Float64s(times)
	sort.Float64s(rss)
	return times[len(times)/2], rss[len(rss)/2], nil
}

func findWasmOpt() string {
	if p := os.Getenv("WASMOPT"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("wasm-opt"); err == nil {
		return p
	}
	matches, _ := filepath.Glob("/opt/homebrew/Cellar/binaryen/*/bin/wasm-opt")
	if len(matches) > 0 {
		sort.Strings(matches)
		return matches[len(matches)-1]
	}
	return ""
}

func tinygoEnv(base []string) []string {
	env := append([]string(nil), base...)
	if _, err := os.Stat("/opt/homebrew/opt/go@1.25/bin/go"); err == nil {
		env = prependPath(env, "/opt/homebrew/opt/go@1.25/bin")
		env = setEnv(env, "GOROOT", "/opt/homebrew/opt/go@1.25/libexec")
	}
	if wo := findWasmOpt(); wo != "" {
		env = setEnv(env, "WASMOPT", wo)
	}
	return env
}

// runGCSuite benchmarks native GC throughput, large live-set mark/sweep pause,
// fragmentation survival (peak RSS), and 4-core concurrent allocation across
// all detected native compilers (go, llgo, tinygo, llgo2-O2).
func runGCSuite(compilers []compiler, tmpRoot string, runs int) []suiteRow {
	gcWorkloads := []workload{
		{
			Name: "gc-alloc-2m",
			Src: `package main

type SmallObj struct {
	A, B, C, D int64
	Next       *SmallObj
}

//go:noinline
func makeObj(i int64) *SmallObj {
	return &SmallObj{A: i, B: i * 3, C: i ^ 0x55aa, D: i + 7}
}

func main() {
	var sum int64
	for i := int64(0); i < 2000000; i++ {
		o := makeObj(i)
		sum += o.A ^ o.B ^ o.C ^ o.D
	}
	println(sum)
}
`,
		},
		{
			Name: "gc-live-500k",
			Src: `package main

import "runtime"

type TreeNode struct {
	ID    int64
	Tag   uint64
	Left  *TreeNode
	Right *TreeNode
	Pad   int64
}

func main() {
	const N = 500000
	nodes := make([]*TreeNode, N)
	for i := 0; i < N; i++ {
		n := &TreeNode{ID: int64(i), Tag: uint64(i*31 + 7), Pad: int64(i * 3)}
		nodes[i] = n
		if i > 0 {
			p := nodes[(i-1)/2]
			if i%2 == 1 {
				p.Left = n
			} else {
				p.Right = n
			}
		}
	}
	root := nodes[0]
	nodes = nil
	for c := 0; c < 5; c++ {
		runtime.GC()
	}
	q := make([]*TreeNode, 0, N)
	q = append(q, root)
	var sum uint64
	for head := 0; head < len(q); head++ {
		cur := q[head]
		sum += cur.Tag
		if cur.Left != nil {
			q = append(q, cur.Left)
		}
		if cur.Right != nil {
			q = append(q, cur.Right)
		}
	}
	println(len(q), sum)
	runtime.KeepAlive(root)
}
`,
		},
		{
			Name: "gc-frag-100m",
			Src: `package main

import "runtime"

type FragObj struct {
	Payload [7]uint64
	Key     uint64
}

func main() {
	var pinned []*FragObj
	var sum uint64
	// ~100 MiB total churn (64B struct + 128B slice per iter * 512k + large slices)
	// while pinning 1 out of every 512 small structs.
	for i := 0; i < 524288; i++ {
		o := &FragObj{Key: uint64(i*17 + 3)}
		if i&511 == 0 {
			pinned = append(pinned, o)
		}
		b := make([]byte, 128)
		b[0] = byte(i)
		sum += uint64(b[0]) + (o.Key & 15)
		if i&1023 == 0 {
			lg := make([]byte, 16384)
			lg[0] = byte(i)
			sum += uint64(lg[0])
		}
	}
	runtime.GC()
	var psum uint64
	for _, p := range pinned {
		psum += p.Key
	}
	println(len(pinned), psum, sum)
	runtime.KeepAlive(pinned)
}
`,
		},
		{
			Name: "gc-multicore-4p",
			Src: `package main

import (
	"runtime"
	"sync"
	"sync/atomic"
)

type WorkItem struct {
	ID   int64
	Data [6]int64
}

//go:noinline
func allocItem(v int64) *WorkItem {
	return &WorkItem{ID: v, Data: [6]int64{v, v + 1, v + 2, v + 3, v + 4, v + 5}}
}

func main() {
	runtime.GOMAXPROCS(4)
	var wg sync.WaitGroup
	var total atomic.Int64
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			var local int64
			for i := int64(0); i < 500000; i++ {
				w := allocItem(id*1000000 + i)
				local += w.ID ^ w.Data[3]
			}
			total.Add(local)
		}(int64(g))
	}
	wg.Wait()
	println(total.Load())
}
`,
		},
	}

	var perfCS []compiler
	for _, c := range compilers {
		if c.Name == "llgo2-Oz" {
			continue
		}
		perfCS = append(perfCS, c)
	}

	type gcRes struct {
		medMs float64
		rssMB float64
		err   string
	}
	byKey := make(map[string]gcRes)
	var rows []suiteRow

	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()

	for _, w := range gcWorkloads {
		var refOut string
		for _, c := range perfCS {
			workDir := filepath.Join(tmpRoot, "gc_"+c.Name+"_"+w.Name)
			pkgDir := filepath.Join(workDir, "app")
			cacheDir := filepath.Join(tmpRoot, "shared_perf_cache_"+c.Name)
			homeDir := filepath.Join(tmpRoot, "shared_perf_home_"+c.Name)
			_ = os.MkdirAll(pkgDir, 0o755)
			_ = os.MkdirAll(cacheDir, 0o755)
			_ = os.MkdirAll(filepath.Join(homeDir, "Library", "Caches"), 0o755)
			_ = os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module benchgc\n\ngo 1.24\n"), 0o644)
			_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(w.Src), 0o644)

			outBin := filepath.Join(workDir, "prog")
			k := c.Name + ":" + w.Name
			if err := c.Build(ctx, pkgDir, outBin, cacheDir, homeDir); err != nil {
				byKey[k] = gcRes{err: err.Error()}
				rows = append(rows, suiteRow{Suite: "gc", Name: k, Label: c.Name + "/" + w.Name, Err: err.Error()})
				continue
			}
			ms, rss, err := runTimedCmdWithRSS(ctx, outBin, nil, nil, runs, &refOut)
			if err != nil {
				byKey[k] = gcRes{err: err.Error()}
				rows = append(rows, suiteRow{Suite: "gc", Name: k, Label: c.Name + "/" + w.Name, Err: err.Error()})
				continue
			}
			byKey[k] = gcRes{medMs: ms, rssMB: rss}
			rows = append(rows, suiteRow{
				Suite: "gc",
				Name:  k,
				Label: c.Name + "/" + w.Name,
				MedMs: ms,
				Extra: fmt.Sprintf("rss=%.1fMB", rss),
			})
		}
	}

	fmt.Printf("## Suite: Native GC Throughput, Live-Set Mark/Sweep & Peak RSS (%s/%s)\n\n", runtime.GOOS, runtime.GOARCH)
	fmt.Print("| Workload |")
	for _, c := range perfCS {
		fmt.Printf(" %s (time / RSS) |", c.Name)
	}
	fmt.Println()
	fmt.Print("|---|")
	for range perfCS {
		fmt.Print("---:|")
	}
	fmt.Println()
	for _, w := range gcWorkloads {
		fmt.Printf("| `%s` |", w.Name)
		for _, c := range perfCS {
			r := byKey[c.Name+":"+w.Name]
			if r.err != "" {
				fmt.Print(" N/A |")
			} else {
				fmt.Printf(" %.1f ms / %.1f MB |", r.medMs, r.rssMB)
			}
		}
		fmt.Println()
	}
	fmt.Println()
	return rows
}

// runWasmSuite benchmarks Wasm32 / WASI (.wasm binary size, build time, and
// real `wasmtime` execution latency) across official `go (wasip1/wasm)`,
// `tinygo -target=wasi`, `llgo2 -target wasi -O2`, and `llgo2 -target wasi -Oz`.
func runWasmSuite(llgo2Root, llgo2Bin, tmpRoot string, runs int) []suiteRow {
	if _, err := exec.LookPath("wasmtime"); err != nil {
		fmt.Print("## Suite: Wasm32 / WASI (skipped: wasmtime not installed)\n\n")
		return nil
	}

	wasmWorkloads := []workload{
		{
			Name: "wasm-println",
			Src: `package main

const buildRev = 1

func main() {
	println("hello-wasm", 42+buildRev)
}
`,
		},
		{
			Name: "wasm-compute",
			Src: `package main

const buildRev = 1

func main() {
	var acc uint64 = 1 + buildRev
	for i := uint64(1); i <= 10000000; i++ {
		acc = (acc*1664525 + 1013904223) ^ (i * 2654435761)
	}
	println(acc)
}
`,
		},
		{
			Name: "wasm-coro-pingpong",
			Src: `package main

const buildRev = 1

func ping(in, out chan int, n int) {
	for i := 0; i < n; i++ {
		v := <-in
		out <- v + 1
	}
}

func main() {
	a := make(chan int)
	b := make(chan int)
	const N = 20000
	go ping(a, b, N)
	v := buildRev
	for i := 0; i < N; i++ {
		a <- v
		v = <-b
	}
	println(v)
}
`,
		},
		{
			Name: "wasm-maps-slices",
			Src: `package main

const buildRev = 1

func main() {
	m := make(map[int]int, 1024)
	for i := 0; i < 10000; i++ {
		m[i] = (i * 3) + buildRev
	}
	var sum int
	for i := 0; i < 10000; i += 2 {
		delete(m, i)
	}
	for k, v := range m {
		sum += k + v
	}
	s := make([]int, 0, 16)
	for i := 0; i < 4096; i++ {
		s = append(s, i*buildRev)
	}
	for _, x := range s {
		sum += x
	}
	println(len(m), sum)
}
`,
		},
		{
			Name: "wasm-gc-reclaim-16m",
			Src: `package main

import "runtime"

const buildRev = 1

type WNode struct {
	Val  int
	Next *WNode
}

var globalWRoot *WNode

func main() {
	globalWRoot = &WNode{Val: 700 + buildRev, Next: &WNode{Val: 88}}
	localKeep := &WNode{Val: 42, Next: &WNode{Val: 99}}
	var acc int
	// Allocate ~16 MiB of short-lived byte slices + structs in Wasm linear memory.
	for i := 0; i < 16384; i++ {
		buf := make([]byte, 1024)
		buf[0] = byte(i)
		buf[1023] = byte(i >> 3)
		tmp := &WNode{Val: i}
		acc += int(buf[0]) + int(buf[1023]) + (tmp.Val & 7)
	}
	runtime.GC()
	println(acc, globalWRoot.Val, globalWRoot.Next.Val, localKeep.Val, localKeep.Next.Val)
	runtime.KeepAlive(localKeep)
}
`,
		},
	}

	type wasmComp struct {
		name  string
		build func(ctx context.Context, pkgDir, outWasm, cacheDir, homeDir string) error
	}
	var comps []wasmComp
	if goBin, err := exec.LookPath("go"); err == nil {
		comps = append(comps, wasmComp{
			name: "go-wasi",
			build: func(ctx context.Context, pkgDir, outWasm, cacheDir, homeDir string) error {
				cmd := exec.CommandContext(ctx, goBin, "build", "-ldflags=-s -w", "-o", outWasm, ".")
				cmd.Dir = pkgDir
				env := suiteBaseEnv(llgo2Root, cacheDir, homeDir)
				env = setEnv(env, "GOOS", "wasip1")
				env = setEnv(env, "GOARCH", "wasm")
				cmd.Env = env
				if out, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("%v: %s", err, trimErr(out))
				}
				return nil
			},
		})
	}
	if tgBin, err := exec.LookPath("tinygo"); err == nil && findWasmOpt() != "" {
		comps = append(comps, wasmComp{
			name: "tinygo-wasi",
			build: func(ctx context.Context, pkgDir, outWasm, cacheDir, homeDir string) error {
				cmd := exec.CommandContext(ctx, tgBin, "build", "-target=wasi", "-no-debug", "-o", outWasm, ".")
				cmd.Dir = pkgDir
				env := tinygoEnv(suiteBaseEnv(llgo2Root, cacheDir, homeDir))
				env = setEnv(env, "TINYGO_CACHE", cacheDir)
				cmd.Env = env
				if out, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("%v: %s", err, trimErr(out))
				}
				return nil
			},
		})
	}
	if llgo2Bin != "" {
		for _, opt := range []struct {
			name string
			flag string
		}{
			{"llgo2-wasi-O2", "2"},
			{"llgo2-wasi-Oz", "z"},
		} {
			optFlag := opt.flag
			comps = append(comps, wasmComp{
				name: opt.name,
				build: func(ctx context.Context, pkgDir, outWasm, cacheDir, homeDir string) error {
					cmd := exec.CommandContext(ctx, llgo2Bin, "build", "-target", "wasi", "-O", optFlag, "-o", outWasm, ".")
					cmd.Dir = pkgDir
					cmd.Env = suiteBaseEnv(llgo2Root, cacheDir, homeDir)
					if out, err := cmd.CombinedOutput(); err != nil {
						return fmt.Errorf("%v: %s", err, trimErr(out))
					}
					return nil
				},
			})
		}
	}

	type wRes struct {
		sizeBytes int64
		coldMs    float64
		medMs     float64
		err       string
	}
	byKey := make(map[string]wRes)
	var rows []suiteRow

	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()

	for _, w := range wasmWorkloads {
		var refOut string
		for _, c := range comps {
			workDir := filepath.Join(tmpRoot, "wasm_"+c.name+"_"+w.Name)
			pkgDir := filepath.Join(workDir, "app")
			cacheDir := filepath.Join(workDir, "cache")
			homeDir := filepath.Join(workDir, "home")
			_ = os.MkdirAll(pkgDir, 0o755)
			_ = os.MkdirAll(cacheDir, 0o755)
			_ = os.MkdirAll(filepath.Join(homeDir, "Library", "Caches"), 0o755)
			_ = os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module benchwasm\n\ngo 1.24\n"), 0o644)
			_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(w.Src), 0o644)

			outWasm := filepath.Join(workDir, "prog.wasm")
			k := c.name + ":" + w.Name
			t0 := time.Now()
			if err := c.build(ctx, pkgDir, outWasm, cacheDir, homeDir); err != nil {
				byKey[k] = wRes{err: err.Error()}
				rows = append(rows, suiteRow{Suite: "wasm", Name: k, Label: c.name + "/" + w.Name, Err: err.Error()})
				continue
			}
			coldMs := float64(time.Since(t0).Microseconds()) / 1000.0
			var sz int64
			if st, err := os.Stat(outWasm); err == nil {
				sz = st.Size()
			}
			ms, _, err := runTimedCmdWithRSS(ctx, "wasmtime", []string{"run", outWasm}, nil, runs, &refOut)
			if err != nil {
				byKey[k] = wRes{sizeBytes: sz, coldMs: coldMs, err: err.Error()}
				rows = append(rows, suiteRow{Suite: "wasm", Name: k, Label: c.name + "/" + w.Name, Err: err.Error()})
				continue
			}
			byKey[k] = wRes{sizeBytes: sz, coldMs: coldMs, medMs: ms}
			rows = append(rows, suiteRow{
				Suite: "wasm",
				Name:  k,
				Label: c.name + "/" + w.Name,
				MedMs: ms,
				Extra: fmt.Sprintf("size=%dB cold=%.0fms", sz, coldMs),
			})
		}
	}

	fmt.Println("## Suite: Wasm32 / WASI (`.wasm` Size, Cold Build & `wasmtime` Runtime)")
	fmt.Println()
	fmt.Println("### Wasm Binary Size (KB)")
	fmt.Print("| Workload |")
	for _, c := range comps {
		fmt.Printf(" %s |", c.name)
	}
	fmt.Println()
	fmt.Print("|---|")
	for range comps {
		fmt.Print("---:|")
	}
	fmt.Println()
	for _, w := range wasmWorkloads {
		fmt.Printf("| `%s` |", w.Name)
		for _, c := range comps {
			r := byKey[c.name+":"+w.Name]
			if r.err != "" {
				fmt.Print(" N/A |")
			} else {
				fmt.Printf(" %.1f KB |", float64(r.sizeBytes)/1024.0)
			}
		}
		fmt.Println()
	}
	fmt.Println()

	fmt.Println("### Wasm `wasmtime` Execution Time (ms, median of runs)")
	fmt.Print("| Workload |")
	for _, c := range comps {
		fmt.Printf(" %s |", c.name)
	}
	fmt.Println()
	fmt.Print("|---|")
	for range comps {
		fmt.Print("---:|")
	}
	fmt.Println()
	for _, w := range wasmWorkloads {
		fmt.Printf("| `%s` |", w.Name)
		for _, c := range comps {
			r := byKey[c.name+":"+w.Name]
			if r.err != "" {
				fmt.Print(" N/A |")
			} else {
				fmt.Printf(" %.1f ms |", r.medMs)
			}
		}
		fmt.Println()
	}
	fmt.Println()
	return rows
}

func parseLLVMSize(elfPath string) (flashBytes, ramBytes int64, err error) {
	tool := "llvm-size"
	if _, lerr := exec.LookPath(tool); lerr != nil {
		tool = "size"
	}
	out, err := exec.Command(tool, elfPath).CombinedOutput()
	if err != nil {
		return 0, 0, fmt.Errorf("%s failed: %v: %s", tool, err, trimErr(out))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return 0, 0, fmt.Errorf("unexpected %s output: %q", tool, string(out))
	}
	fields := strings.Fields(lines[1])
	if len(fields) < 3 {
		return 0, 0, fmt.Errorf("unexpected %s row: %q", tool, lines[1])
	}
	textSz, e1 := strconv.ParseInt(fields[0], 10, 64)
	dataSz, e2 := strconv.ParseInt(fields[1], 10, 64)
	bssSz, e3 := strconv.ParseInt(fields[2], 10, 64)
	if e1 != nil || e2 != nil || e3 != nil {
		return 0, 0, fmt.Errorf("parse %s numbers failed: %q", tool, lines[1])
	}
	return textSz + dataSz, dataSz + bssSz, nil
}

// runEmbeddedSuite benchmarks bare-metal MCU Flash (.text+.data) & Static RAM
// (.data+.bss) via llvm-size plus real QEMU execution (Cortex-M4 mps2-an386 &
// RISC-V RV32IMC virt) comparing llgo2 (GCTiny & GCNoGC) against TinyGo.
func runEmbeddedSuite(llgo2Root, llgo2Bin, tmpRoot string, runs int) []suiteRow {
	embWorkloads := []struct {
		name      string
		allowNoGC bool
		src       string
	}{
		{
			name:      "emb-println",
			allowNoGC: true,
			src: `package main

func main() {
	println("hello-mcu", 42)
}
`,
		},
		{
			name:      "emb-compute",
			allowNoGC: true,
			src: `package main

func main() {
	var acc uint32 = 1
	for i := uint32(1); i <= 1000000; i++ {
		acc = (acc*1664525 + 1013904223) ^ (i * 2654435761)
	}
	println(acc)
}
`,
		},
		{
			name:      "emb-coro-chan",
			allowNoGC: true,
			src: `package main

func worker(in, out chan int, n int) {
	for i := 0; i < n; i++ {
		v := <-in
		out <- v + 1
	}
}

func main() {
	a := make(chan int)
	b := make(chan int)
	const N = 1000
	go worker(a, b, N)
	v := 0
	for i := 0; i < N; i++ {
		a <- v
		v = <-b
	}
	println(v)
}
`,
		},
		{
			name:      "emb-gc-reclaim-256k",
			allowNoGC: false,
			src: `package main

import "runtime"

type MNode struct {
	Val  int
	Next *MNode
}

var globalMRoot *MNode

func main() {
	globalMRoot = &MNode{Val: 555, Next: &MNode{Val: 666}}
	localKeep := &MNode{Val: 12, Next: &MNode{Val: 34}}
	var sum int
	// Allocate 256 KiB (4x 64 KiB SRAM heap!) in short-lived slices.
	for i := 0; i < 4096; i++ {
		b := make([]byte, 64)
		b[0] = byte(i)
		b[63] = byte(i >> 2)
		sum += int(b[0]) + int(b[63])
	}
	runtime.GC()
	println(sum, globalMRoot.Val, globalMRoot.Next.Val, localKeep.Val, localKeep.Next.Val)
	runtime.KeepAlive(localKeep)
}
`,
		},
	}

	type embComp struct {
		name     string
		noGC     bool
		build    func(ctx context.Context, pkgDir, outElf, cacheDir, homeDir string) error
		qemuBin  string
		qemuArgs func(elf string) []string
	}
	var comps []embComp
	if llgo2Bin != "" {
		comps = append(comps,
			embComp{
				name: "llgo2-cm4-Oz",
				build: func(ctx context.Context, pkgDir, outElf, cacheDir, homeDir string) error {
					cmd := exec.CommandContext(ctx, llgo2Bin, "build", "-target", "cortex-m4", "-O", "z", "-o", outElf, ".")
					cmd.Dir = pkgDir
					cmd.Env = suiteBaseEnv(llgo2Root, cacheDir, homeDir)
					if out, err := cmd.CombinedOutput(); err != nil {
						return fmt.Errorf("%v: %s", err, trimErr(out))
					}
					return nil
				},
				qemuBin: "qemu-system-arm",
				qemuArgs: func(elf string) []string {
					return []string{
						"-M", "mps2-an386", "-cpu", "cortex-m4",
						"-semihosting-config", "enable=on,target=native",
						"-nographic", "-monitor", "none", "-serial", "none",
						"-kernel", elf,
					}
				},
			},
			embComp{
				name: "llgo2-cm4-nogc",
				noGC: true,
				build: func(ctx context.Context, pkgDir, outElf, cacheDir, homeDir string) error {
					cmd := exec.CommandContext(ctx, llgo2Bin, "build", "-target", "cortex-m4", "-tags", "nogc", "-O", "z", "-o", outElf, ".")
					cmd.Dir = pkgDir
					cmd.Env = suiteBaseEnv(llgo2Root, cacheDir, homeDir)
					if out, err := cmd.CombinedOutput(); err != nil {
						return fmt.Errorf("%v: %s", err, trimErr(out))
					}
					return nil
				},
				qemuBin: "qemu-system-arm",
				qemuArgs: func(elf string) []string {
					return []string{
						"-M", "mps2-an386", "-cpu", "cortex-m4",
						"-semihosting-config", "enable=on,target=native",
						"-nographic", "-monitor", "none", "-serial", "none",
						"-kernel", elf,
					}
				},
			},
			embComp{
				name: "llgo2-rv32-Oz",
				build: func(ctx context.Context, pkgDir, outElf, cacheDir, homeDir string) error {
					cmd := exec.CommandContext(ctx, llgo2Bin, "build", "-target", "esp32c3", "-O", "z", "-o", outElf, ".")
					cmd.Dir = pkgDir
					cmd.Env = suiteBaseEnv(llgo2Root, cacheDir, homeDir)
					if out, err := cmd.CombinedOutput(); err != nil {
						return fmt.Errorf("%v: %s", err, trimErr(out))
					}
					return nil
				},
				qemuBin: "qemu-system-riscv32",
				qemuArgs: func(elf string) []string {
					return []string{
						"-M", "virt", "-bios", "none",
						"-nographic", "-monitor", "none",
						"-kernel", elf,
					}
				},
			},
		)
	}
	if tgBin, err := exec.LookPath("tinygo"); err == nil {
		comps = append(comps,
			embComp{
				name: "tinygo-cm4",
				build: func(ctx context.Context, pkgDir, outElf, cacheDir, homeDir string) error {
					cmd := exec.CommandContext(ctx, tgBin, "build", "-target=feather-stm32f405", "-no-debug", "-o", outElf, ".")
					cmd.Dir = pkgDir
					env := tinygoEnv(suiteBaseEnv(llgo2Root, cacheDir, homeDir))
					env = setEnv(env, "TINYGO_CACHE", cacheDir)
					cmd.Env = env
					if out, err := cmd.CombinedOutput(); err != nil {
						return fmt.Errorf("%v: %s", err, trimErr(out))
					}
					return nil
				},
			},
			embComp{
				name: "tinygo-esp32c3",
				build: func(ctx context.Context, pkgDir, outElf, cacheDir, homeDir string) error {
					cmd := exec.CommandContext(ctx, tgBin, "build", "-target=esp32c3-12f", "-no-debug", "-o", outElf, ".")
					cmd.Dir = pkgDir
					env := tinygoEnv(suiteBaseEnv(llgo2Root, cacheDir, homeDir))
					env = setEnv(env, "TINYGO_CACHE", cacheDir)
					cmd.Env = env
					if out, err := cmd.CombinedOutput(); err != nil {
						return fmt.Errorf("%v: %s", err, trimErr(out))
					}
					return nil
				},
			},
		)
	}

	type eRes struct {
		flashB int64
		ramB   int64
		qemuMs float64
		hasRun bool
		err    string
	}
	byKey := make(map[string]eRes)
	var rows []suiteRow

	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()

	qRuns := runs
	if qRuns > 3 {
		qRuns = 3
	}

	for _, w := range embWorkloads {
		var refOut string
		for _, c := range comps {
			k := c.name + ":" + w.name
			if c.noGC && !w.allowNoGC {
				byKey[k] = eRes{err: "skip"}
				continue
			}
			workDir := filepath.Join(tmpRoot, "emb_"+c.name+"_"+w.name)
			pkgDir := filepath.Join(workDir, "app")
			cacheDir := filepath.Join(tmpRoot, "shared_emb_cache_"+c.name)
			homeDir := filepath.Join(tmpRoot, "shared_emb_home_"+c.name)
			_ = os.MkdirAll(pkgDir, 0o755)
			_ = os.MkdirAll(cacheDir, 0o755)
			_ = os.MkdirAll(filepath.Join(homeDir, "Library", "Caches"), 0o755)
			_ = os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module benchemb\n\ngo 1.24\n"), 0o644)
			_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(w.src), 0o644)

			outElf := filepath.Join(workDir, "fw.elf")
			if err := c.build(ctx, pkgDir, outElf, cacheDir, homeDir); err != nil {
				byKey[k] = eRes{err: err.Error()}
				rows = append(rows, suiteRow{Suite: "embedded", Name: k, Label: c.name + "/" + w.name, Err: err.Error()})
				continue
			}
			flashB, ramB, err := parseLLVMSize(outElf)
			if err != nil {
				byKey[k] = eRes{err: err.Error()}
				rows = append(rows, suiteRow{Suite: "embedded", Name: k, Label: c.name + "/" + w.name, Err: err.Error()})
				continue
			}
			r := eRes{flashB: flashB, ramB: ramB}
			if c.qemuBin != "" {
				if _, lerr := exec.LookPath(c.qemuBin); lerr == nil {
					qms, _, qerr := runTimedCmdWithRSS(ctx, c.qemuBin, c.qemuArgs(outElf), nil, qRuns, &refOut)
					if qerr != nil {
						r.err = qerr.Error()
						byKey[k] = r
						rows = append(rows, suiteRow{Suite: "embedded", Name: k, Label: c.name + "/" + w.name, Err: qerr.Error()})
						continue
					}
					r.qemuMs = qms
					r.hasRun = true
				}
			}
			byKey[k] = r
			extra := fmt.Sprintf("flash=%dB ram=%dB", flashB, ramB)
			if r.hasRun {
				extra += fmt.Sprintf(" qemu=%.1fms", r.qemuMs)
			}
			rows = append(rows, suiteRow{
				Suite: "embedded",
				Name:  k,
				Label: c.name + "/" + w.name,
				MedMs: r.qemuMs,
				Extra: extra,
			})
		}
	}

	fmt.Println("## Suite: Embedded Bare-Metal MCU (Flash / Static RAM & Real QEMU Execution)")
	fmt.Println()
	fmt.Println("### Flash (`.text + .data`, bytes) / Static RAM (`.data + .bss`, bytes)")
	fmt.Print("| Workload |")
	for _, c := range comps {
		fmt.Printf(" %s |", c.name)
	}
	fmt.Println()
	fmt.Print("|---|")
	for range comps {
		fmt.Print("---:|")
	}
	fmt.Println()
	for _, w := range embWorkloads {
		fmt.Printf("| `%s` |", w.name)
		for _, c := range comps {
			r := byKey[c.name+":"+w.name]
			if r.err != "" {
				fmt.Print(" N/A |")
			} else {
				fmt.Printf(" %s / %s |", fmtBytesShort(r.flashB), fmtBytesShort(r.ramB))
			}
		}
		fmt.Println()
	}
	fmt.Println()

	fmt.Println("### Bare-Metal QEMU Verified Execution (ms, median)")
	fmt.Println("| Workload | `llgo2` Cortex-M4 (`mps2-an386`) | `llgo2` RV32IMC (`virt`) |")
	fmt.Println("|---|---:|---:|")
	for _, w := range embWorkloads {
		rCM4 := byKey["llgo2-cm4-Oz:"+w.name]
		rRV := byKey["llgo2-rv32-Oz:"+w.name]
		cStr := "N/A"
		if rCM4.err == "" && rCM4.hasRun {
			cStr = fmt.Sprintf("%.1f ms", rCM4.qemuMs)
		}
		rvStr := "N/A"
		if rRV.err == "" && rRV.hasRun {
			rvStr = fmt.Sprintf("%.1f ms", rRV.qemuMs)
		}
		fmt.Printf("| `%s` | %s | %s |\n", w.name, cStr, rvStr)
	}
	fmt.Println()
	return rows
}

func fmtBytesShort(b int64) string {
	if b >= 1024 {
		return fmt.Sprintf("%.1f KB", float64(b)/1024.0)
	}
	return fmt.Sprintf("%d B", b)
}
