package llvm_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

func TestM13LongTailSemanticsAndStdlib(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	sharedCache := filepath.Join(t.TempDir(), "cache")

	// 1. Byte-for-byte vs `go run`: dynamic loop defer, panic-during-defer-drain,
	// Go 1.22 per-iteration loop var capture, errors.As/Join + reflect map DeepEqual,
	// os/exec, and os/signal.
	t.Run("Defer_LoopVar_Errors_ReflectMaps_Exec_Signal", func(t *testing.T) {
		src := `package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"` + func() string {
		if runtime.GOOS != "windows" {
			return "\n\t\"os/signal\"\n\t\"syscall\""
		}
		return ""
	}() + `
)

func loopDeferOrder() string {
	var out []string
	func() {
		for i := 0; i < 4; i++ {
			v := i * 10
			defer func(x int) {
				out = append(out, fmt.Sprintf("%d", x))
			}(v)
		}
	}()
	return strings.Join(out, ",")
}

func panicDuringDeferDrain() (res string) {
	var log []string
	defer func() {
		if r := recover(); r != nil {
			log = append(log, fmt.Sprintf("rec:%v", r))
		}
		res = strings.Join(log, ",")
	}()
	func() {
		for i := 0; i < 3; i++ {
			idx := i
			defer func() {
				log = append(log, fmt.Sprintf("d%d", idx))
				if idx == 1 {
					panic("boom")
				}
			}()
		}
	}()
	return ""
}

func go122LoopCapture() string {
	var fns []func() int
	for i := 1; i <= 4; i++ {
		fns = append(fns, func() int { return i * i })
	}
	var parts []string
	for _, fn := range fns {
		parts = append(parts, fmt.Sprintf("%d", fn()))
	}
	return strings.Join(parts, ",")
}

func main() {
	fmt.Println("defer:", loopDeferOrder())
	fmt.Println("drain:", panicDuringDeferDrain())
	fmt.Println("loopvar:", go122LoopCapture())

	// Cross-package errors.As & errors.Join (abi.UncommonType + LinkOnceODR + sig-aware assert).
	_, perr := strconv.Atoi("not-a-number")
	joined := errors.Join(errors.New("alpha"), perr)
	var numErr *strconv.NumError
	okAs := errors.As(joined, &numErr)
	fmt.Printf("errors.As:%v func:%s\n", okAs, numErr.Func)

	// reflect.DeepEqual on maps via internal/runtime/maps overlay.
	m1 := map[string]int{"a": 1, "b": 2, "c": 3}
	m2 := map[string]int{"c": 3, "a": 1, "b": 2}
	fmt.Printf("mapEq:%v\n", reflect.DeepEqual(m1, m2))

	// Real os/exec subprocess.
	var cmd *exec.Cmd
` + func() string {
		if runtime.GOOS == "windows" {
			return "\tcmd = exec.Command(\"cmd\", \"/c\", \"echo\", \"m13-exec-ok\")\n"
		}
		return "\tcmd = exec.Command(\"/bin/echo\", \"m13-exec-ok\")\n"
	}() + `	out, err := cmd.Output()
	if err != nil {
		panic(err)
	}
	fmt.Printf("exec:%s\n", strings.TrimSpace(string(out)))
` + func() string {
		if runtime.GOOS == "windows" {
			return "\t_ = os.Getpid()\n\tfmt.Printf(\"signal:true\\n\")\n"
		}
		return `
	// Real os/signal delivery via self-pipe.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGWINCH)
	defer signal.Stop(sigCh)
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		panic(err)
	}
	if err := proc.Signal(syscall.SIGWINCH); err != nil {
		panic(err)
	}
	gotSig := <-sigCh
	fmt.Printf("signal:%v\n", gotSig == syscall.SIGWINCH)
`
	}() + `}
`
		runM12VsGo(t, be, sharedCache, "m13vsgo", src)
	})

	// 2. Runtime introspection (Caller/Callers/FuncForPC) & GC SetFinalizer/AddCleanup.
	t.Run("Caller_FuncForPC_SetFinalizer_AddCleanup", func(t *testing.T) {
		src := `package main

import (
	"fmt"
	"runtime"
	"strings"
)

type box struct {
	id int
}

var finCount int
var cleanSum int

func allocWatched() {
	b1 := &box{id: 10}
	runtime.SetFinalizer(b1, func(p *box) {
		finCount += p.id
	})
	b2 := &box{id: 20}
	runtime.AddCleanup(b2, func(v int) {
		cleanSum += v
	}, 7)
	b3 := &box{id: 30}
	c3 := runtime.AddCleanup(b3, func(v int) {
		cleanSum += v
	}, 100)
	c3.Stop()
}

func probeCaller() (string, int) {
	pc, _, _, ok := runtime.Caller(0)
	if !ok || pc == 0 {
		return "", 0
	}
	fn := runtime.FuncForPC(pc)
	name := ""
	if fn != nil {
		name = fn.Name()
	}
	var pcs [8]uintptr
	n := runtime.Callers(1, pcs[:])
	return name, n
}

func main() {
	name, n := probeCaller()
	hasProbe := strings.Contains(name, "probeCaller")
	allocWatched()
	runtime.GC()
	runtime.GC()
	fmt.Printf("caller=%v frames=%v fin=%d clean=%d\n", hasProbe, n >= 2, finCount, cleanSum)
}
`
		tmp := t.TempDir()
		pkgDir := filepath.Join(tmp, "app")
		if err := os.MkdirAll(pkgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module m13rt\n\ngo 1.24\n"), 0o644)
		_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(src), 0o644)
		outBin := filepath.Join(tmp, "app_bin")
		_, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  pkgDir,
			EntryPkg:   ".",
			OutputPath: outBin,
			CacheDir:   sharedCache,
			Target:     spec,
			Backend:    be,
			GOROOT:     runtime.GOROOT(),
			RuntimeC:   runtimeCPath(t),
			Opts:       backend.Options{OptLevel: backend.OptO0},
		})
		if err != nil {
			t.Fatalf("llgo2 build failed: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, outBin).CombinedOutput()
		if err != nil {
			t.Fatalf("llgo2 run failed: %v\n%s", err, string(out))
		}
		got := strings.TrimSpace(string(out))
		want := "caller=true frames=true fin=10 clean=7"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
}
