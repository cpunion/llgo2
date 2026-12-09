package llvm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

func runOfficialGoModule(t *testing.T, modDir string) string {
	t.Helper()
	cmd := exec.Command("go", "run", ".")
	cmd.Dir = modDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("official go run failed: %v\n%s", err, string(out))
	}
	return string(out)
}

func buildAndRunModuleCached(t *testing.T, files map[string]string, opt backend.OptLevel, cacheDir string) (stdout string, modDir string) {
	t.Helper()
	modDir = t.TempDir()
	for rel, content := range files {
		p := filepath.Join(modDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	outBin := filepath.Join(t.TempDir(), "app")
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, opt, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   cacheDir,
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: opt},
	})
	if err != nil {
		t.Fatalf("llgo2 BuildModule failed: %v", err)
	}
	cmd := exec.Command(outBin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("llgo2 binary run failed: %v\n%s", err, string(out))
	}
	return string(out), modDir
}

func buildAndRunModule(t *testing.T, files map[string]string, opt backend.OptLevel) (stdout string, modDir string) {
	t.Helper()
	return buildAndRunModuleCached(t, files, opt, sharedTestCacheDir(t))
}

// TestM7LanguageLongTailAndRTTIVsGo verifies Pillar 1 (Go language long-tail)
// and Pillar 2 (unified Go abi.Type-compatible %llgo2.rtype RTTI) byte-for-byte
// against official `go run`.
func TestM7LanguageLongTailAndRTTIVsGo(t *testing.T) {
	src := `package main

import "unsafe"

type Base struct {
	ID int
}

func (b Base) Tag() int {
	return b.ID * 10
}

type Mid struct {
	Base
	Level int
}

type Top struct {
	Mid
	Extra int
}

func safeDiv(a, b int) (res int) {
	defer func() {
		if r := recover(); r != nil {
			res = -999
		}
	}()
	if b == 0 {
		panic("div by zero")
	}
	return a / b
}

func main() {
	// 1. copy + clear + append(a, b...)
	a := []int{1, 2, 3}
	b := []int{4, 5, 6}
	c := append(a, b...)
	dst := make([]int, 4)
	n := copy(dst, c[1:])
	println("copy:", n, dst[0], dst[1], dst[2], dst[3])
	clear(dst)
	println("clear:", dst[0], dst[1], dst[2], dst[3])

	// 2. min / max builtins (Go 1.21+)
	println("minmax:", min(9, 2, 7, -3, 5), max(9, 2, 7, -3, 5))

	// 3. unsafe.Add / Slice / SliceData / String / StringData
	buf := []byte{'L', 'L', 'G', 'O', '2'}
	p0 := unsafe.SliceData(buf)
	p2 := unsafe.Add(unsafe.Pointer(p0), 2)
	sub := unsafe.Slice((*byte)(p2), 3)
	s := unsafe.String(unsafe.SliceData(sub), len(sub))
	sd := unsafe.StringData(s)
	println("unsafe:", s, int(*sd))

	// 4. Multi-level embedded struct field & promoted method
	top := Top{Mid: Mid{Base: Base{ID: 7}, Level: 2}, Extra: 3}
	println("embed:", top.ID, top.Level, top.Extra, top.Tag())

	// 5. for k, v := range map (sum is order-independent)
	m := map[int]int{10: 100, 20: 200, 30: 300}
	kSum, vSum := 0, 0
	for k, v := range m {
		kSum += k
		vSum += v
	}
	clear(m)
	println("maprange:", kSum, vSum, len(m))

	// 6. for v := range chan
	ch := make(chan int, 3)
	ch <- 11
	ch <- 22
	ch <- 33
	close(ch)
	chSum := 0
	for v := range ch {
		chSum += v
	}
	println("chanrange:", chSum)

	// 7. Labeled break / continue + goto
	total := 0
Outer:
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			if j == 2 {
				continue Outer
			}
			if i == 3 && j == 1 {
				break Outer
			}
			total += i*10 + j
		}
	}
	goto Done
	total = -1
Done:
	println("labels:", total)

	// 8. panic + recover + defer unwinding (mutating named return value)
	println("panic:", safeDiv(42, 6), safeDiv(42, 0))

	// 9. Interface type assertion backed by unified %llgo2.rtype
	var x any = top
	if got, ok := x.(Top); ok {
		println("rtti:", got.ID, got.Tag())
	}
}
`
	files := map[string]string{
		"go.mod":  "module example.com/m7lang\n\ngo 1.24\n",
		"main.go": src,
	}
	llgoOut, modDir := buildAndRunModule(t, files, backend.OptO2)
	goOut := runOfficialGoModule(t, modDir)
	if llgoOut != goOut {
		t.Fatalf("M7 language long-tail mismatch!\n--- llgo2 ---\n%s--- go run ---\n%s", llgoOut, goOut)
	}
	t.Logf("M7 Language Long-Tail + RTTI matched official go run byte-for-byte:\n%s", llgoOut)
}

// TestM7RealGOROOTPlan9AssemblyBytealg compiles the REAL GOROOT internal/bytealg
// and internal/cpu packages INCLUDING their real architecture Plan 9 assembly (.s)
// files via pure-Go github.com/cpunion/p9ir + in-memory LLVM 22 llgo2_compile_ll (zero
// stdlib fallback, zero xgo-dev/llvm!) and verifies runtime output byte-for-byte.
func TestM7RealGOROOTPlan9AssemblyBytealg(t *testing.T) {
	src := `package main

import "internal/bytealg"

func main() {
	s := "hello-llgo2-plan9asm-neon-simd-world-0123456789abcdef-target!"
	b := []byte(s)

	println("idxbyte_s:", bytealg.IndexByteString(s, 't'), bytealg.IndexByteString(s, '!'), bytealg.IndexByteString(s, 'Z'))
	println("idxbyte_b:", bytealg.IndexByte(b, 'p'), bytealg.IndexByte(b, 'Z'))
	println("count_s:", bytealg.CountString(s, '-'), bytealg.CountString(s, 'l'))
	println("count_b:", bytealg.Count(b, '0'), bytealg.Count(b, 'Z'))
	println("cmp:", bytealg.Compare([]byte("abc"), []byte("abd")), bytealg.Compare([]byte("abc"), []byte("abc")), bytealg.Compare([]byte("abe"), []byte("abd")))
	println("cmpstr:", bytealg.CompareString("alpha", "beta"), bytealg.CompareString("same", "same"), bytealg.CompareString("zeta", "beta"))
	println("idxstr:", bytealg.IndexString(s, "plan9asm"), bytealg.IndexString(s, "target!"), bytealg.IndexString(s, "missing"))
	println("rk:", bytealg.IndexRabinKarp(s, "neon-simd-world-0123456789abcdef"))
	println("lastidx:", bytealg.LastIndexByteString(s, '-'))
}
`
	files := map[string]string{
		"go.mod":  "module example.com/m7asm\n\ngo 1.24\n",
		"main.go": src,
	}
	llgoOut, _ := buildAndRunModule(t, files, backend.OptO2)

	s := "hello-llgo2-plan9asm-neon-simd-world-0123456789abcdef-target!"
	wantLines := []string{
		"idxbyte_s: 54 60 -1",
		"idxbyte_b: 12 -1",
		"count_s: 7 6",
		"count_b: 1 0",
		"cmp: -1 0 1",
		"cmpstr: -1 0 1",
		"idxstr: 12 54 -1",
		"rk: 21",
		"lastidx: 53",
	}
	if strings.Count(s, "-") != 7 || strings.Count(s, "l") != 6 {
		t.Fatal("sanity check failed")
	}
	want := strings.Join(wantLines, "\n") + "\n"
	if llgoOut != want {
		t.Fatalf("M7 real GOROOT Plan 9 assembly internal/bytealg mismatch!\n--- got ---\n%s--- want ---\n%s", llgoOut, want)
	}
	t.Logf("M7 REAL GOROOT internal/bytealg + Plan 9 .s assembly passed 100%%:\n%s", llgoOut)
}

// TestM7RealGOROOTStdlibPackagesVsGo compiles and executes REAL unmodified GOROOT
// stdlib packages directly from runtime.GOROOT() (including Plan 9 .s assembly,
// zero stdlib fallback rewrites!) and compares output byte-for-byte vs `go run`.
func TestM7RealGOROOTStdlibPackagesVsGo(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "slices_and_cmp",
			src: `package main

import (
	"cmp"
	"slices"
)

func main() {
	xs := []int{42, 7, 19, 3, 99, 12, 7, 1}
	slices.Sort(xs)
	idx, found := slices.BinarySearch(xs, 19)
	println("sorted:", xs[0], xs[1], xs[4], xs[7], "bsearch:", idx, found)
	println("contains:", slices.Contains(xs, 42), slices.Contains(xs, 55))
	slices.Reverse(xs)
	println("rev:", xs[0], xs[7])
	ys := slices.Clone(xs)
	println("eq:", slices.Equal(xs, ys), "cmp:", cmp.Compare(xs[0], ys[7]))
	words := []string{"delta", "alpha", "charlie", "bravo"}
	slices.Sort(words)
	println("words:", words[0], words[1], words[2], words[3])
}
`,
		},
		{
			name: "errors",
			src: `package main

import "errors"

type wrapErr struct {
	msg string
	err error
}

func (w *wrapErr) Error() string { return w.msg }
func (w *wrapErr) Unwrap() error { return w.err }

func main() {
	base := errors.New("root cause")
	wrapped := &wrapErr{msg: "outer", err: base}
	println("err:", base.Error(), wrapped.Error())
	u := errors.Unwrap(wrapped)
	println("unwrap:", u != nil, u.Error())
}
`,
		},
		{
			name: "sort",
			src: `package main

import "sort"

func main() {
	xs := []int{50, 10, 40, 20, 30}
	sort.Ints(xs)
	println("ints:", xs[0], xs[1], xs[2], xs[3], xs[4], sort.IntsAreSorted(xs), sort.SearchInts(xs, 30))
	ss := []string{"pear", "apple", "orange", "banana"}
	sort.Strings(ss)
	println("strs:", ss[0], ss[1], ss[2], ss[3], sort.StringsAreSorted(ss))
}
`,
		},
		{
			name: "strconv",
			src: `package main

import "strconv"

func main() {
	println("itoa:", strconv.Itoa(0), strconv.Itoa(-12345), strconv.Itoa(987654321))
	n, err := strconv.Atoi("2026")
	println("atoi:", n, err == nil)
	println("fmt:", strconv.FormatInt(255, 16), strconv.FormatBool(true), strconv.FormatBool(false))
}
`,
		},
		{
			name: "bytes",
			src: `package main

import "bytes"

func main() {
	b := []byte("  llgo2-bytes-plan9asm-test  ")
	t := bytes.TrimSpace(b)
	println("trim:", string(t))
	println("ops:", bytes.Contains(t, []byte("plan9asm")), bytes.HasPrefix(t, []byte("llgo2")), bytes.Equal(t[:5], []byte("llgo2")))
	println("idx:", bytes.Index(t, []byte("bytes")), bytes.Count(t, []byte("-")))
	parts := bytes.Split(t, []byte("-"))
	println("join:", len(parts), string(bytes.Join(parts, []byte(":"))))
}
`,
		},
		{
			name: "strings",
			src: `package main

import "strings"

func main() {
	s := "  hello, llgo2, plan9asm, world!  "
	t := strings.TrimSpace(s)
	println("trim:", t)
	println("ops:", strings.Contains(t, "plan9asm"), strings.HasPrefix(t, "hello"), strings.HasSuffix(t, "world!"))
	println("idx:", strings.Index(t, "llgo2"), strings.Count(t, ","), strings.LastIndex(t, ","))
	parts := strings.Split(t, ", ")
	println("split:", len(parts), parts[0], parts[1], parts[2], parts[3])
	println("join:", strings.Join(parts, "|"))
	println("rep:", strings.ReplaceAll("foo-bar-foo", "foo", "baz"))
	println("case:", strings.ToUpper("llgo2"), strings.ToLower("LLVM22"))
}
`,
		},
	}

	sharedCache := sharedTestCacheDir(t)
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				"go.mod":  "module example.com/m7std_" + tc.name + "\n\ngo 1.24\n",
				"main.go": tc.src,
			}
			llgoOut, modDir := buildAndRunModuleCached(t, files, backend.OptO2, sharedCache)
			goOut := runOfficialGoModule(t, modDir)
			if llgoOut != goOut {
				t.Fatalf("M7 stdlib %s mismatch!\n--- llgo2 ---\n%s--- go run ---\n%s", tc.name, llgoOut, goOut)
			}
			t.Logf("M7 REAL GOROOT %s matched official go run byte-for-byte:\n%s", tc.name, llgoOut)
		})
	}
}
