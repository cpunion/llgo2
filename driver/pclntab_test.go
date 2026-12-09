package driver

import (
	"debug/pe"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractAndEmitWindowsPEObjPCLN(t *testing.T) {
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("clang not available")
	}
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "sample.c")
	objPath := filepath.Join(tmp, "sample.o")
	src := strings.Join([]string{
		`int demo_foo(void) __asm__("demo.Foo");`,
		`int demo_bar(int v) __asm__("demo.Bar");`,
		`static int demo_spec(int v) __asm__("demo.Bar.specialized.1");`,
		`#line 42 "C:\\work\\pkg\\demo\\foo.go"`,
		`int demo_foo(void) {`,
		`    int x = 1;`,
		`    return x + 2;`,
		`}`,
		`#line 108 "C:\\work\\pkg\\demo\\bar.go"`,
		`static __attribute__((noinline)) int demo_spec(int v) {`,
		`    return v + 7;`,
		`}`,
		`int demo_bar(int v) {`,
		`    return demo_spec(v) * 3;`,
		`}`,
	}, "\n") + "\n"
	if err := os.WriteFile(srcPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	triple := "aarch64-w64-windows-gnu"
	if out, cerr := exec.Command(clang, "--target="+triple, "-gdwarf-4", "-ffunction-sections", "-c", srcPath, "-o", objPath).CombinedOutput(); cerr != nil {
		t.Skipf("clang does not support %s COFF target cleanly: %v\n%s", triple, cerr, string(out))
	}

	parsed, err := extractPEObjPCLN(objPath)
	if err != nil {
		t.Fatalf("extractPEObjPCLN failed: %v", err)
	}
	if parsed == nil || len(parsed.funcs) < 2 {
		t.Fatalf("expected >= 2 Go functions extracted from COFF object, got %+v", parsed)
	}
	seen := make(map[string]bool)
	for _, fn := range parsed.funcs {
		seen[fn.sym] = true
		if len(fn.rows) == 0 {
			t.Fatalf("function %s has zero pcln rows", fn.sym)
		}
	}
	if !seen["demo.Foo"] || !seen["demo.Bar"] {
		t.Fatalf("expected demo.Foo and demo.Bar in extracted pcln funcs, got %+v", seen)
	}
	if seen["demo.Bar.specialized.1"] {
		t.Fatalf("static COFF symbol demo.Bar.specialized.1 must not be emitted into sidecar pcln object: %+v", seen)
	}

	pclnObj, replaces, err := ensureObjPCLNObj(objPath, "windows", "arm64", triple, tmp)
	if err != nil {
		t.Fatalf("ensureObjPCLNObj(windows) failed: %v", err)
	}
	if replaces {
		t.Fatalf("expected sidecar COFF object (replaces=false), got replaces=true")
	}
	if pclnObj == "" {
		t.Fatalf("expected non-empty COFF pcln object path")
	}
	pf, err := pe.Open(pclnObj)
	if err != nil {
		t.Fatalf("pe.Open(%s) failed: %v", pclnObj, err)
	}
	defer pf.Close()
	if pf.Section(".llgo2pn") == nil {
		t.Fatalf("missing .llgo2pn section in %s", pclnObj)
	}
	if pf.Section(".drectve") == nil {
		t.Fatalf("missing .drectve section in %s", pclnObj)
	}
}
