package llvm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	llvmbk "github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// TestM5GenericsSwitchSelectTypeAssertVsGo compiles and executes a Go program
// exercising Go 1.18+ generics monomorphization (generic functions + generic
// struct methods), value/tagless/type switch, non-blocking & blocking select,
// and runtime type assertions (x.(T) / v,ok:=x.(T)), verifying byte-for-byte
// parity against official `go run`.
func TestM5GenericsSwitchSelectTypeAssertVsGo(t *testing.T) {
	src := `package main

type Ordered interface {
	~int | ~float64
}

func Min[T Ordered](a, b T) T {
	if a < b {
		return a
	}
	return b
}

func Swap[T any](a, b T) (T, T) {
	return b, a
}

func MapSlice[T, U any](xs []T, f func(T) U) []U {
	out := make([]U, len(xs))
	for i := 0; i < len(xs); i++ {
		out[i] = f(xs[i])
	}
	return out
}

type Stack[T any] struct {
	items []T
}

func (s *Stack[T]) Push(v T) {
	s.items = append(s.items, v)
}

func (s *Stack[T]) Pop() T {
	n := len(s.items) - 1
	v := s.items[n]
	s.items = s.items[0:n]
	return v
}

func classify(x int) string {
	switch x {
	case 1, 2:
		return "small"
	case 10:
		return "ten"
	default:
		return "other"
	}
}

func signName(x int) string {
	switch {
	case x < 0:
		return "neg"
	case x == 0:
		return "zero"
	default:
		return "pos"
	}
}

type Tag struct {
	id int
}

func describeAny(a any) int {
	switch v := a.(type) {
	case int:
		return v + 1000
	case string:
		return len(v) + 2000
	case *Tag:
		return v.id + 3000
	default:
		return -1
	}
}

func sendLater(ch chan int, v int) {
	ch <- v
}

func main() {
	// 1. Generics: inferred & explicit functions + generic struct Stack[int] & Stack[string].
	println("gen-min:", Min(42, 17), Min[float64](3.5, 2.25))
	sa, sb := Swap("first", "second")
	println("gen-swap:", sa, sb)

	nums := []int{1, 2, 3, 4}
	sq := MapSlice(nums, func(x int) int { return x * x })
	println("gen-map:", len(sq), sq[0], sq[1], sq[2], sq[3])

	var si Stack[int]
	si.Push(10)
	si.Push(20)
	si.Push(30)
	println("gen-stack-int:", si.Pop(), si.Pop(), si.Pop())

	var ss Stack[string]
	ss.Push("alpha")
	ss.Push("beta")
	println("gen-stack-str:", ss.Pop(), ss.Pop())

	// 2. Value switch & tagless switch.
	println("switch:", classify(2), classify(10), classify(99), signName(-5), signName(0), signName(8))

	// 3. any boxing, comma-ok type assertions, and type switch.
	var a1 any = 77
	var a2 any = "hello"
	var a3 any = &Tag{id: 55}
	v1, ok1 := a1.(int)
	_, okBad := a1.(string)
	s2 := a2.(string)
	println("assert:", v1, ok1, okBad, s2)
	println("typeswitch:", describeAny(a1), describeAny(a2), describeAny(a3))

	// 4. Non-blocking select with default + blocking multi-channel select with goroutines.
	emptyCh := make(chan int, 1)
	nbRes := 0
	select {
	case v := <-emptyCh:
		nbRes = v
	default:
		nbRes = -42
	}
	println("select-nb:", nbRes)

	c1 := make(chan int)
	c2 := make(chan int)
	go sendLater(c1, 111)
	go sendLater(c2, 222)
	selSum := 0
	for i := 0; i < 2; i++ {
		select {
		case v := <-c1:
			selSum = selSum + v
		case v := <-c2:
			selSum = selSum + v
		}
	}
	println("select-blk:", selSum)
}
`

	tmpDir := t.TempDir()
	goSrcPath := filepath.Join(tmpDir, "main.go")
	if err := os.WriteFile(goSrcPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	goOut, err := exec.Command("go", "run", goSrcPath).CombinedOutput()
	if err != nil {
		t.Fatalf("official go run failed: %v\n%s", err, string(goOut))
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvmbk.New failed: %v", err)
	}
	defer bk.Close()

	binPath := filepath.Join(tmpDir, "m5_app")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   runtimeCPath(t),
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("llgo2 BuildExecutable failed: %v", err)
	}

	llgoOut, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("compiled binary failed: %v\n%s", err, string(llgoOut))
	}

	if string(llgoOut) != string(goOut) {
		t.Fatalf("differential mismatch vs go run:\n--- go run ---\n%s\n--- llgo2 ---\n%s", string(goOut), string(llgoOut))
	}
	t.Logf("M5 generics + switch + select + type-assert matched go run byte-for-byte:\n%s", string(llgoOut))
}
