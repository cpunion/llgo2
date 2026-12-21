package obj

import (
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/internal/llvmtool"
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

func TestELFPCLNPICSharedRelocations(t *testing.T) {
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("clang not available")
	}
	lldPath, _ := llvmtool.FindTool("ld.lld")

	cases := []struct {
		name      string
		goarch    string
		triple    string
		funcSects bool
	}{
		{"amd64_func_sections", "amd64", "x86_64-unknown-linux-gnu", true},
		{"amd64_single_text", "amd64", "x86_64-unknown-linux-gnu", false},
		{"arm64_func_sections", "arm64", "aarch64-unknown-linux-gnu", true},
		{"arm64_single_text", "arm64", "aarch64-unknown-linux-gnu", false},
	}

	const cSrc = `
int go_add_exp(int a, int b) __asm__("_cgoexp_d02e2363cc11_GoAdd");
int go_hidden(int x) __asm__("demo.HiddenFn") __attribute__((visibility("hidden")));
int go_defvis(int x) __asm__("os.executablePath");

#line 10 "lib.go"
int go_hidden(int x) {
	return x * 2 + 1;
}

#line 20 "lib.go"
int go_add_exp(int a, int b) {
	return go_hidden(a) + b;
}

#line 30 "lib.go"
int go_defvis(int x) {
	return x + 7;
}
`

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			srcPath := filepath.Join(tmp, "lib.c")
			objPath := filepath.Join(tmp, "lib.o")
			if err := os.WriteFile(srcPath, []byte(cSrc), 0o644); err != nil {
				t.Fatal(err)
			}
			ccArgs := []string{"--target=" + tc.triple, "-fPIC", "-O2", "-gdwarf-4", "-c", srcPath, "-o", objPath}
			if tc.funcSects {
				ccArgs = append(ccArgs, "-ffunction-sections")
			}
			if out, cerr := exec.Command(clang, ccArgs...).CombinedOutput(); cerr != nil {
				t.Skipf("clang does not support %s: %v\n%s", tc.triple, cerr, string(out))
			}

			pclnObj, replaces, err := EnsurePCLNObj(objPath, "linux", tc.goarch, tc.triple, tmp)
			if err != nil {
				t.Fatalf("EnsurePCLNObj failed: %v", err)
			}
			if !replaces || pclnObj == "" {
				t.Fatalf("expected embedded ELF replacement object, got replaces=%v path=%q", replaces, pclnObj)
			}

			ef, err := elf.Open(pclnObj)
			if err != nil {
				t.Fatalf("elf.Open(%s): %v", pclnObj, err)
			}
			defer ef.Close()

			esyms, err := ef.Symbols()
			if err != nil {
				t.Fatalf("ef.Symbols(): %v", err)
			}
			wantAddr := make(map[string]struct {
				sect elf.SectionIndex
				val  uint64
			})
			for _, s := range esyms {
				if s.Name == "_cgoexp_d02e2363cc11_GoAdd" || s.Name == "demo.HiddenFn" || s.Name == "os.executablePath" {
					wantAddr[s.Name] = struct {
						sect elf.SectionIndex
						val  uint64
					}{sect: s.Section, val: s.Value}
				}
			}
			if len(wantAddr) != 3 {
				t.Fatalf("expected all 3 test symbols in ELF symtab, got %+v", wantAddr)
			}

			pclnRelaCount := 0
			matchedTargets := make(map[string]bool)
			for _, rsec := range ef.Sections {
				if rsec.Type != elf.SHT_RELA || rsec.Name != ".rela.llgo2_pcln" {
					continue
				}
				pclnRelaCount++
				rdata, err := rsec.Data()
				if err != nil {
					t.Fatal(err)
				}
				for off := 0; off+24 <= len(rdata); off += 24 {
					rOff := binary.LittleEndian.Uint64(rdata[off : off+8])
					rInfo := binary.LittleEndian.Uint64(rdata[off+8 : off+16])
					rAdd := int64(binary.LittleEndian.Uint64(rdata[off+16 : off+24]))
					symIdx := int(elf.R_SYM64(rInfo))
					if symIdx <= 0 || symIdx-1 >= len(esyms) {
						t.Fatalf("invalid symIdx %d in %s", symIdx, rsec.Name)
					}
					sym := esyms[symIdx-1]
					bind := elf.ST_BIND(sym.Info)
					vis := elf.ST_VISIBILITY(sym.Other)
					if bind != elf.STB_LOCAL && vis != elf.STV_HIDDEN && vis != elf.STV_INTERNAL {
						t.Fatalf("PIC violation in %s: PC-relative reloc at off=%d targets interposable global symbol %q (bind=%v vis=%v)",
							rsec.Name, rOff, sym.Name, bind, vis)
					}
					if rOff == 0 {
						resolvedVal := uint64(int64(sym.Value) + rAdd)
						for name, wa := range wantAddr {
							if sym.Section == wa.sect && resolvedVal == wa.val {
								matchedTargets[name] = true
							}
						}
					}
				}
			}
			if pclnRelaCount < 3 {
				t.Fatalf("expected >= 3 .rela.llgo2_pcln sections, got %d", pclnRelaCount)
			}
			for name := range wantAddr {
				if !matchedTargets[name] {
					t.Fatalf("llgo2_pcln missing resolved entry for %q (matched=%+v)", name, matchedTargets)
				}
			}

			// Verify actual ELF -shared linking succeeds with ld.lld (rejects non-PIC relocs identically to GNU ld).
			if lldPath != "" {
				soPath := filepath.Join(tmp, "out.so")
				if out, lerr := exec.Command(lldPath, "-shared", "-o", soPath, pclnObj).CombinedOutput(); lerr != nil {
					t.Fatalf("ld.lld -shared failed on %s (%s): %v\n%s", tc.name, pclnObj, lerr, string(out))
				}
			}
		})
	}
}
