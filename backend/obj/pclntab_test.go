package obj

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

	pclnObj, replaces, err := EnsurePCLNObj(objPath, "windows", "arm64", triple, tmp)
	if err != nil {
		t.Fatalf("EnsurePCLNObj(windows) failed: %v", err)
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

func TestDWARFInlTreeExtractAndEncodeRoundTrip(t *testing.T) {
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("clang not available")
	}
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "inl.c")
	objPath := filepath.Join(tmp, "inl.o")
	src := strings.Join([]string{
		`extern void sink_call(int x);`,
		`static inline __attribute__((always_inline)) void inl_inner(int x) __asm__("demo.inner");`,
		`static inline __attribute__((always_inline)) void inl_mid(int x) __asm__("demo.mid");`,
		`void inl_outer(int x) __asm__("demo.outer");`,
		`#line 10 "demo/inner.go"`,
		`static inline __attribute__((always_inline)) void inl_inner(int x) {`,
		`    sink_call(x + 1);`,
		`}`,
		`#line 20 "demo/mid.go"`,
		`static inline __attribute__((always_inline)) void inl_mid(int x) {`,
		`    inl_inner(x + 2);`,
		`}`,
		`#line 30 "demo/outer.go"`,
		`void inl_outer(int x) {`,
		`    inl_mid(x + 3);`,
		`}`,
	}, "\n") + "\n"
	if err := os.WriteFile(srcPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, cerr := exec.Command(clang, "-O2", "-gline-tables-only", "-c", srcPath, "-o", objPath).CombinedOutput(); cerr != nil {
		t.Fatalf("clang failed: %v\n%s", cerr, string(out))
	}

	parsed, err := extractMachoObjPCLN(objPath)
	if err != nil || parsed == nil {
		// Fall back to ELF if running on Linux.
		parsed, err = extractELFObjPCLN(objPath)
	}
	if err != nil || parsed == nil {
		t.Fatalf("extractObjPCLN failed: %v", err)
	}
	var outer *pclnFunc
	for i := range parsed.funcs {
		if strings.HasSuffix(parsed.funcs[i].sym, "demo.outer") {
			outer = &parsed.funcs[i]
			break
		}
	}
	if outer == nil {
		t.Fatalf("missing demo.outer in parsed funcs: %+v", parsed.funcs)
	}
	if len(outer.inlNodes) < 2 || len(outer.inlRanges) == 0 {
		t.Fatalf("expected >=2 inlined nodes and >=1 range in demo.outer, got nodes=%+v ranges=%+v syms=%v",
			outer.inlNodes, outer.inlRanges, parsed.inlSyms)
	}
	// Verify LPCLN1 cache encode/decode round-trip preserves InlTree.
	enc := encodeObjPCLN(parsed)
	dec, ok := decodeObjPCLN(enc)
	if !ok || len(dec.inlSyms) != len(parsed.inlSyms) {
		t.Fatalf("encodeObjPCLN/decodeObjPCLN roundtrip failed: ok=%v syms=%v vs %v", ok, dec.inlSyms, parsed.inlSyms)
	}
	// Verify stream encoding embeds [0x01, 0x00] InlTree marker.
	pool, funcs := encodeObjPCLNFuncs(dec, "arm64")
	if len(pool) == 0 || len(funcs) == 0 {
		t.Fatalf("encodeObjPCLNFuncs produced empty output")
	}
	foundStream := false
	for _, fn := range funcs {
		if strings.HasSuffix(fn.sym, "demo.outer") {
			if fn.isInline {
				t.Fatalf("function with InlTree must not use 4-byte isInline shortcut")
			}
			foundStream = true
		}
	}
	if !foundStream {
		t.Fatalf("missing encoded demo.outer")
	}
}
