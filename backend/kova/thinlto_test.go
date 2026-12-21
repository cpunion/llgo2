package kova_test

import (
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/kova"
	"github.com/xgo-dev/llgo2/backend/router"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func objHasTextRelocToSym(t *testing.T, objPath, wantSubstr string) bool {
	t.Helper()
	switch runtime.GOOS {
	case "darwin":
		mf, err := macho.Open(objPath)
		if err != nil {
			t.Fatalf("macho.Open(%s): %v", objPath, err)
		}
		defer mf.Close()
		if mf.Symtab == nil {
			return false
		}
		sec := mf.Section("__text")
		if sec == nil {
			return false
		}
		for _, r := range sec.Relocs {
			if r.Extern && int(r.Value) < len(mf.Symtab.Syms) {
				if strings.Contains(mf.Symtab.Syms[r.Value].Name, wantSubstr) {
					return true
				}
			}
		}
		return false
	case "linux":
		ef, err := elf.Open(objPath)
		if err != nil {
			t.Fatalf("elf.Open(%s): %v", objPath, err)
		}
		defer ef.Close()
		syms, err := ef.Symbols()
		if err != nil {
			return false
		}
		rela := ef.Section(".rela.text")
		if rela == nil {
			return false
		}
		data, err := rela.Data()
		if err != nil {
			t.Fatalf("read .rela.text: %v", err)
		}
		// ELF64 Rela entry is 24 bytes: offset(8), info(8), addend(8); symIdx = info >> 32 (1-based into syms).
		for off := 0; off+24 <= len(data); off += 24 {
			info := binary.LittleEndian.Uint64(data[off+8 : off+16])
			symIdx := int(info >> 32)
			if symIdx > 0 && symIdx-1 < len(syms) {
				if strings.Contains(syms[symIdx-1].Name, wantSubstr) {
					return true
				}
			}
		}
		return false
	default:
		return false
	}
}

func TestKovaThinLTOSummaryAndCrossModuleInline(t *testing.T) {
	if !kovaToolchainAvailable() {
		t.Skip("kova toolchain not installed")
	}
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		t.Skipf("unsupported kova host arch %s", runtime.GOARCH)
	}
	libPath := os.Getenv("LLGO2_KOVA_LIB")
	if os.Getenv("LLGO2_KOVA_CLI") != "1" && !kova.HasThinLTOLibKova(libPath) {
		t.Skip("libkova does not export ABI 710 Thin-LTO symbols")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk := kova.NewWithOptions(kova.Options{Target: spec, LibPath: libPath})
	defer bk.Close()

	i64Tid := hir.TypeID(1)
	types := []hir.TypeDesc{
		{},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
	}

	// Peer module defines small exported leaf `peer.mix(a, b) = (a * 3) + b`.
	fnMix := mir.NewFunc("peer.mix", spec)
	pA := fnMix.Emit(0, mir.OpParam, i64Tid, 0, "", 0, 1)
	pB := fnMix.Emit(0, mir.OpParam, i64Tid, 1, "", 0, 1)
	c3 := fnMix.Emit(0, mir.OpConstInt, i64Tid, 3, "", 0, 1)
	mul := fnMix.Emit(0, mir.OpMul, i64Tid, 0, "", 0, 1, pA, c3)
	add := fnMix.Emit(0, mir.OpAdd, i64Tid, 0, "", 0, 1, mul, pB)
	fnMix.SetReturn(0, add, 0)
	peerUnit := &backend.Unit{
		PkgPath: "peer",
		Target:  spec,
		Types:   types,
		Decls: []backend.FuncDecl{
			{Sym: "peer.mix", ParamTypes: []hir.TypeID{i64Tid, i64Tid}, ResultTypes: []hir.TypeID{i64Tid}},
		},
		Funcs: []*mir.Func{fnMix},
	}

	// Caller module calls extern `peer.mix` without having its body locally.
	fnCaller := mir.NewFunc("caller.run", spec)
	cx := fnCaller.Emit(0, mir.OpParam, i64Tid, 0, "", 0, 1)
	cy := fnCaller.Emit(0, mir.OpParam, i64Tid, 1, "", 0, 1)
	r1 := fnCaller.Emit(0, mir.OpCall, i64Tid, 0, "peer.mix", 0, 2, cx, cy, 0)
	r2 := fnCaller.Emit(0, mir.OpCall, i64Tid, 0, "peer.mix", 0, 3, r1, cx, r1)
	fnCaller.SetReturn(0, r2, r2)
	callerUnit := &backend.Unit{
		PkgPath: "caller",
		Target:  spec,
		Types:   types,
		Decls: []backend.FuncDecl{
			{Sym: "peer.mix", IsExternal: true, ParamTypes: []hir.TypeID{i64Tid, i64Tid}, ResultTypes: []hir.TypeID{i64Tid}},
			{Sym: "caller.run", ParamTypes: []hir.TypeID{i64Tid, i64Tid}, ResultTypes: []hir.TypeID{i64Tid}},
		},
		Funcs: []*mir.Func{fnCaller},
	}

	peerRes, err := bk.CompileUnit(peerUnit, backend.Options{OptLevel: backend.OptO3, EmitBitcode: true})
	if err != nil {
		t.Fatalf("CompileUnit(peer): %v", err)
	}
	callerRes, err := bk.CompileUnit(callerUnit, backend.Options{OptLevel: backend.OptO3, EmitBitcode: true})
	if err != nil {
		t.Fatalf("CompileUnit(caller): %v", err)
	}

	// 1. Verify KSUM v1 extraction + decoding.
	ksumRaw, err := bk.ExtractThinLTOSummary(peerRes.Bitcode, "")
	if err != nil {
		t.Fatalf("ExtractThinLTOSummary: %v", err)
	}
	sm, err := kova.DecodeKSUM(ksumRaw)
	if err != nil {
		t.Fatalf("DecodeKSUM: %v", err)
	}
	foundMix := false
	for _, fn := range sm.Funcs {
		if fn.Name == "peer.mix" {
			foundMix = true
			if (fn.Flags & kova.ThinLTOFnSmallElig) == 0 {
				t.Fatalf("peer.mix expected ThinLTOFnSmallElig, flags=0x%x", fn.Flags)
			}
			if (fn.Flags & kova.ThinLTOFnLeaf) == 0 {
				t.Fatalf("peer.mix expected ThinLTOFnLeaf, flags=0x%x", fn.Flags)
			}
			if fn.DigestSHA256 == "" {
				t.Fatalf("peer.mix expected non-empty DigestSHA256")
			}
		}
	}
	if !foundMix {
		t.Fatalf("peer.mix missing from decoded KSUM summary: %+v", sm.Funcs)
	}

	// 2. LinkThinLTO across caller.kbc + peer.kbc and confirm peer.mix was inlined!
	tmpDir := t.TempDir()
	callerKBC := filepath.Join(tmpDir, "caller.kbc")
	peerKBC := filepath.Join(tmpDir, "peer.kbc")
	if err := os.WriteFile(callerKBC, callerRes.Bitcode, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(peerKBC, peerRes.Bitcode, 0o644); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(tmpDir, "tlto_cache")
	outDir := filepath.Join(tmpDir, "out")
	objs, err := bk.LinkThinLTO([]string{callerKBC, peerKBC}, outDir, cacheDir, backend.OptO3, nil)
	if err != nil {
		t.Fatalf("LinkThinLTO: %v", err)
	}
	if len(objs) != 2 {
		t.Fatalf("expected 2 objects, got %d", len(objs))
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		if objHasTextRelocToSym(t, objs[0], "peer.mix") {
			t.Fatalf("expected K-2 Thin-LTO to inline peer.mix into caller.run, but %s still has a text relocation calling peer.mix", objs[0])
		}
	}

	// 3. Verify -O0 fast path emits zero KSUM cache entries and preserves external call.
	cacheO0 := filepath.Join(tmpDir, "tlto_o0")
	objsO0, err := bk.LinkThinLTO([]string{callerKBC, peerKBC}, filepath.Join(tmpDir, "out_o0"), cacheO0, backend.OptO0, nil)
	if err != nil {
		t.Fatalf("LinkThinLTO(-O0): %v", err)
	}
	if len(objsO0) != 2 {
		t.Fatalf("expected 2 objects at -O0, got %d", len(objsO0))
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		if !objHasTextRelocToSym(t, objsO0[0], "peer.mix") {
			t.Fatalf("expected -O0 fast path to preserve external call relocation to peer.mix in %s", objsO0[0])
		}
	}
	entriesO0, _ := os.ReadDir(cacheO0)
	for _, de := range entriesO0 {
		if strings.HasSuffix(de.Name(), ".ksum") {
			t.Fatalf("expected zero KSUM files at -O0 fast path, found %s", de.Name())
		}
	}
}

func TestKovaThinLTOMultiPkgCacheSoundnessAndPCLN(t *testing.T) {
	if !kovaToolchainAvailable() {
		t.Skip("kova toolchain not installed")
	}
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		t.Skipf("unsupported kova host arch %s", runtime.GOARCH)
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	llgo2Root := findRepoRootForKovaTest(t)
	rtC := filepath.Join(llgo2Root, "runtime", "c", "llgo2_rt.c")
	if _, err := os.Stat(rtC); err != nil {
		t.Skipf("runtime C not found at %s", rtC)
	}

	modDir := t.TempDir()
	cacheDir := filepath.Join(t.TempDir(), "cache")
	helperDir := filepath.Join(modDir, "helper")
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/kovatlto\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeHelper := func(addVal int, unrelatedVal int) {
		src := "package helper\n\n" +
			"func Mix(a, b int64) int64 {\n" +
			"\treturn a*3 + b + " + itoaSmall(addVal) + "\n" +
			"}\n\n" +
			"//go:noinline\n" +
			"func Unrelated(x int64) int64 {\n" +
			"\treturn x + " + itoaSmall(unrelatedVal) + "\n" +
			"}\n"
		if err := os.WriteFile(filepath.Join(helperDir, "helper.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mainSrc := `package main

import (
	"example.com/kovatlto/helper"
	"runtime"
)

//go:noinline
func runLoop(n int64) int64 {
	var acc int64
	for i := int64(0); i < n; i++ {
		acc = helper.Mix(acc, i)
	}
	return acc
}

//go:noinline
func callerLine() int {
	_, _, line, ok := runtime.Caller(0)
	if !ok {
		return -1
	}
	return line
}

func main() {
	println("mix=", runLoop(4), "unrel=", helper.Unrelated(10), "line=", callerLine())
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	bk := kova.New(spec)
	rt := router.New(router.Mode("kova"), nil, "")
	rt.RegisterNamed("kova", bk)
	defer rt.Close()

	if !rt.SupportsThinLTO(spec) || !rt.UsesKBCThinLTO() {
		t.Fatalf("router in kova mode must report SupportsThinLTO=true and UsesKBCThinLTO=true")
	}

	buildAndRun := func(outName string) (*driver.BuildStats, string) {
		outBin := filepath.Join(modDir, outName)
		st, berr := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    rt,
			Opts:       backend.Options{OptLevel: backend.OptO3, EmitObject: true, EnableLTO: true},
			CacheDir:   cacheDir,
			RuntimeC:   rtC,
			OutputPath: outBin,
		})
		if berr != nil {
			t.Fatalf("BuildModule(%s): %v", outName, berr)
		}
		out, rerr := exec.Command(outBin).CombinedOutput()
		if rerr != nil {
			t.Fatalf("run %s failed: %v\n%s", outName, rerr, string(out))
		}
		return st, strings.TrimSpace(string(out))
	}

	// 1. Cold build (Mix addVal=1, Unrelated=5)
	// i=0:1, i=1:5, i=2:18, i=3:58
	writeHelper(1, 5)
	_, out1 := buildAndRun("bin1")
	if !strings.Contains(out1, "mix= 58") || !strings.Contains(out1, "unrel= 15") {
		t.Fatalf("unexpected cold output: %q", out1)
	}
	if (runtime.GOOS == "darwin" || runtime.GOOS == "linux") && !strings.Contains(out1, "line= 19") {
		t.Fatalf("expected exact PCLN runtime.Caller line=19 under Kova Thin-LTO, got: %q", out1)
	}

	// 2. Warm rebuild (no edits): full cache hit
	st2, out2 := buildAndRun("bin2")
	if st2.CacheHits == 0 || out2 != out1 {
		t.Fatalf("warm build mismatch: stats=%+v out=%q", st2, out2)
	}

	// 3. Edit Mix body (addVal=1 -> addVal=2): MUST invalidate caller Thin-LTO cache!
	// i=0:2, i=1:9, i=2:31, i=3:98
	writeHelper(2, 5)
	_, out3 := buildAndRun("bin3")
	if !strings.Contains(out3, "mix= 98") || !strings.Contains(out3, "unrel= 15") {
		t.Fatalf("stale Thin-LTO cache after peer Mix body edit! got %q (want mix= 98)", out3)
	}

	// 4. Edit Unrelated body only (5 -> 10): Mix result stays 98 and Unrelated updates to 20.
	writeHelper(2, 10)
	_, out4 := buildAndRun("bin4")
	if !strings.Contains(out4, "mix= 98") || !strings.Contains(out4, "unrel= 20") {
		t.Fatalf("unexpected output after Unrelated body edit: got %q (want mix= 98 unrel= 20)", out4)
	}
}

func itoaSmall(v int) string {
	if v == 0 {
		return "0"
	}
	var digits [16]byte
	i := len(digits)
	for v > 0 {
		i--
		digits[i] = byte('0' + v%10)
		v /= 10
	}
	return string(digits[i:])
}

func findRepoRootForKovaTest(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "runtime", "c", "llgo2_rt.c")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find llgo2 repo root")
		}
		dir = parent
	}
}
