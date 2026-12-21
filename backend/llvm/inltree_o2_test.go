package llvm_test

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/driver"
)

// TestDWARFInlTreeO2CallerAndCallersFrames verifies that under LLVM -O2
// inlining (both intra-package multi-level inlining and cross-package leaf
// inlining), runtime.Caller(skip) and runtime.Callers(skip, pcs)+CallersFrames
// reconstruct every logical inlined frame with exact Go 1.27 skip counts,
// function names, and file:line coordinates (e.g. client-go/rest TestRequestLogging).
func TestDWARFInlTreeO2CallerAndCallersFrames(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module inltreetest\ngo 1.27\n")
	writeFile(t, filepath.Join(dir, "helper", "helper.go"), `package helper

func CrossMid(cb func()) {
	cb()
}
`)
	writeFile(t, filepath.Join(dir, "main.go"), `package main

import (
	"fmt"
	"inltreetest/helper"
	"path/filepath"
	"runtime"
)

//go:noinline
func loggerLog() {
	for skip := 0; skip <= 4; skip++ {
		_, file, line, ok := runtime.Caller(skip)
		fmt.Printf("Caller(%d)=%v:%s:%d\n", skip, ok, filepath.Base(file), line)
	}
	var pcs [16]uintptr
	n := runtime.Callers(1, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	var names []string
	for {
		fr, more := frames.Next()
		names = append(names, fmt.Sprintf("%s@%s:%d(inl=%v)", fr.Function, filepath.Base(fr.File), fr.Line, fr.Func == nil))
		if fr.Function == "main.main" || !more {
			break
		}
	}
	fmt.Printf("Callers(1)=%v\n", names)

	// Skip directly into the middle of the inlined frame chain (skipping loggerLog + inner).
	n2 := runtime.Callers(3, pcs[:])
	frames2 := runtime.CallersFrames(pcs[:n2])
	fr2, _ := frames2.Next()
	fmt.Printf("Callers(3).First=%s@%s:%d(inl=%v)\n", fr2.Function, filepath.Base(fr2.File), fr2.Line, fr2.Func == nil)
}

func inner(cb func()) {
	cb()
}

func mid(cb func()) {
	inner(cb)
}

//go:noinline
func outer(cb func()) {
	mid(cb)
}

//go:noinline
func crossOuter() {
	helper.CrossMid(loggerLog)
}

func main() {
	outer(loggerLog)
	fmt.Println("---CROSS---")
	crossOuter()
}
`)

	spec, be := sharedTestBackendO2(t)
	outBin := filepath.Join(dir, "inltree_bin")
	if runtime.GOOS == "windows" {
		outBin += ".exe"
	}
	_, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   t.TempDir(),
		RuntimeC:   runtimeCPath(t),
		OutputPath: outBin,
	})
	if err != nil {
		t.Fatalf("BuildModule(-O2) failed: %v", err)
	}
	outBytes, err := exec.Command(outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("running compiled binary failed: %v\n%s", err, string(outBytes))
	}
	got := string(outBytes)
	t.Logf("output:\n%s", got)

	parts := strings.Split(got, "---CROSS---")
	if len(parts) != 2 {
		t.Fatalf("unexpected output format:\n%s", got)
	}
	intra := parts[0]
	for _, want := range []string{
		"Caller(0)=true:main.go:13",
		"Caller(1)=true:main.go:37",
		"Caller(2)=true:main.go:41",
		"Caller(3)=true:main.go:46",
		"Caller(4)=true:main.go:55",
		"main.inner@main.go:37(inl=true)",
		"main.mid@main.go:41(inl=true)",
		"main.outer@main.go:46(inl=false)",
		"Callers(3).First=main.mid@main.go:41(inl=true)",
	} {
		if !strings.Contains(intra, want) {
			t.Errorf("intra-pkg -O2 InlTree missing %q in:\n%s", want, intra)
		}
	}

	cross := parts[1]
	for _, want := range []string{
		"Caller(1)=true:helper.go:4",
		"Caller(2)=true:main.go:51",
		"inltreetest/helper.CrossMid@helper.go:4",
		"main.crossOuter@main.go:51(inl=false)",
	} {
		if !strings.Contains(cross, want) {
			t.Errorf("cross-pkg -O2 InlTree missing %q in:\n%s", want, cross)
		}
	}
}

func TestDWARFInlTreeO2CrossPkgInlinedFrame(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module inlcross\ngo 1.27\n")
	writeFile(t, filepath.Join(dir, "helper", "helper.go"), `package helper

func CrossMid(cb func()) {
	cb()
}
`)
	writeFile(t, filepath.Join(dir, "main.go"), `package main

import (
	"fmt"
	"inlcross/helper"
	"path/filepath"
	"runtime"
)

//go:noinline
func loggerLog() {
	_, f1, l1, ok1 := runtime.Caller(1)
	_, f2, l2, ok2 := runtime.Caller(2)
	fmt.Printf("Caller(1)=%v:%s:%d Caller(2)=%v:%s:%d\n", ok1, filepath.Base(f1), l1, ok2, filepath.Base(f2), l2)
	var pcs [8]uintptr
	n := runtime.Callers(1, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	var names []string
	for {
		fr, more := frames.Next()
		names = append(names, fmt.Sprintf("%s@%s:%d(inl=%v)", fr.Function, filepath.Base(fr.File), fr.Line, fr.Func == nil))
		if fr.Function == "main.main" || !more {
			break
		}
	}
	fmt.Printf("Frames=%v\n", names)
}

//go:noinline
func crossOuter() {
	helper.CrossMid(loggerLog)
}

func main() {
	crossOuter()
}
`)
	spec, be := sharedTestBackendO2(t)
	outBin := filepath.Join(dir, "inlcross_bin")
	if runtime.GOOS == "windows" {
		outBin += ".exe"
	}
	_, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   t.TempDir(),
		RuntimeC:   runtimeCPath(t),
		OutputPath: outBin,
	})
	if err != nil {
		t.Fatalf("BuildModule(-O2) failed: %v", err)
	}
	outBytes, err := exec.Command(outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("running compiled binary failed: %v\n%s", err, string(outBytes))
	}
	got := string(outBytes)
	t.Logf("output:\n%s", got)
	for _, want := range []string{
		"Caller(1)=true:helper.go:4 Caller(2)=true:main.go:31",
		"inlcross/helper.CrossMid@helper.go:4(inl=true)",
		"main.crossOuter@main.go:31(inl=false)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("cross-pkg -O2 InlTree missing %q in:\n%s", want, got)
		}
	}
}
