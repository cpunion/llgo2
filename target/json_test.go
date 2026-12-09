package target

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJSONTargetMultiInheritanceAndCycleDetection(t *testing.T) {
	dir := t.TempDir()
	baseJSON := `{
  "goos": "linux",
  "goarch": "arm",
  "build-tags": ["cortexm", "baremetal"],
  "gc": "conservative",
  "cflags": ["-ffunction-sections"],
  "ldflags": ["--gc-sections"]
}`
	midJSON := `{
  "inherits": ["base-m"],
  "llvm-target": "thumbv7em-none-eabi",
  "cpu": "cortex-m4",
  "features": "+armv7e-m,+dsp",
  "build-tags": ["cortexm4"]
}`
	boardLD := filepath.Join(dir, "board.ld")
	if err := os.WriteFile(boardLD, []byte("ENTRY(Reset_Handler)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	boardJSON := `{
  "inherits": ["mid-m4"],
  "features": "+hwdiv",
  "build-tags": ["myboard", "cortexm4"],
  "linkerscript": "board.ld",
  "default-stack-size": 8192,
  "emulator": "qemu-system-arm -M mps2-an386 -kernel {}"
}`
	if err := os.WriteFile(filepath.Join(dir, "base-m.json"), []byte(baseJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mid-m4.json"), []byte(midJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	boardPath := filepath.Join(dir, "myboard.json")
	if err := os.WriteFile(boardPath, []byte(boardJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	// Test direct .json path resolution.
	spec, err := Resolve("", "", boardPath)
	if err != nil {
		t.Fatalf("Resolve(board.json) failed: %v", err)
	}
	if !spec.Embedded || spec.Triple != "thumbv7em-none-eabi" || spec.CPU != "cortex-m4" {
		t.Fatalf("unexpected spec: %+v", spec)
	}
	if spec.Features != "+armv7e-m,+dsp,+hwdiv" {
		t.Fatalf("features merge mismatch: got %q", spec.Features)
	}
	if spec.LinkerScript != boardLD {
		t.Fatalf("linkerscript mismatch: got %q want %q", spec.LinkerScript, boardLD)
	}
	if spec.StackSize != 8192 || !strings.Contains(spec.Emulator, "mps2-an386") {
		t.Fatalf("stack/emulator mismatch: stack=%d emu=%q", spec.StackSize, spec.Emulator)
	}
	if spec.DefaultGC != GCTiny {
		t.Fatalf("expected GCTiny default, got %v", spec.DefaultGC)
	}

	// Test resolution via LLGO2_TARGETS_DIR by bare target name.
	t.Setenv("LLGO2_TARGETS_DIR", dir)
	spec2, err := Resolve("", "", "myboard")
	if err != nil {
		t.Fatalf("Resolve(myboard via LLGO2_TARGETS_DIR) failed: %v", err)
	}
	if spec2.Fingerprint() != spec.Fingerprint() {
		t.Fatalf("fingerprint mismatch between direct path and LLGO2_TARGETS_DIR")
	}

	// Test Wasm J32 / J64 JSON profile inference.
	wasm64Path := filepath.Join(dir, "custom-wasm64.json")
	if err := os.WriteFile(wasm64Path, []byte(`{
  "llvm-target": "wasm64-unknown-emscripten",
  "wasm-profile": "j64",
  "wasm-provider": "emscripten",
  "build-tags": ["llgo.wasm.emscripten.memory64"]
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	w64, err := LoadJSONFile(wasm64Path)
	if err != nil {
		t.Fatalf("LoadJSONFile(wasm64) failed: %v", err)
	}
	if !w64.IsWasm() || w64.WasmProfile != WasmJ64 || w64.WasmProvider != "emscripten" || w64.PointerSize != 8 || w64.GoWordSize != 8 || w64.CABI != CABIWasmLP64 {
		t.Fatalf("unexpected wasm64 spec: %+v", w64)
	}

	// Test circular inheritance rejection.
	_ = os.WriteFile(filepath.Join(dir, "cyc_a.json"), []byte(`{"inherits":["cyc_b"]}`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "cyc_b.json"), []byte(`{"inherits":["cyc_a"]}`), 0o644)
	if _, err := LoadJSONFile(filepath.Join(dir, "cyc_a.json")); err == nil || !strings.Contains(err.Error(), "circular") {
		t.Fatalf("expected circular inherits error, got %v", err)
	}
}

func TestRealLLGoTargetsDirectoryCompatibility(t *testing.T) {
	llgoTargetsDir := filepath.Join("..", "targets")
	if st, err := os.Stat(llgoTargetsDir); err != nil || !st.IsDir() {
		t.Fatalf("bundled ../targets directory missing: %v", err)
	}

	cases := []struct {
		name         string
		wantEmbedded bool
		wantWasm     bool
		wantProfile  WasmProfile
		wantPtr      int64
		wantWord     int64
		wantTriplePx string
	}{
		{"wasi", false, true, WasmW32, 4, 8, "wasm32-unknown-wasip1"},
		{"emscripten", false, true, WasmJ32, 4, 8, "wasm32-unknown-emscripten"},
		{"emscripten-memory64", false, true, WasmJ64, 8, 8, "wasm64-unknown-emscripten"},
		{"cortex-m4", true, false, WasmNone, 4, 4, "thumbv7em"},
		{"cortex-m-qemu", true, false, WasmNone, 4, 4, "thumbv7m"},
		{"feather-stm32f405", true, false, WasmNone, 4, 4, "thumbv7em"},
		{"pico", true, false, WasmNone, 4, 4, "thumbv6m"},
		{"esp32c3", true, false, WasmNone, 4, 4, "riscv32"},
		{"esp32", true, false, WasmNone, 4, 4, "xtensa"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := ResolveWithDirs("", "", tc.name, llgoTargetsDir)
			if err != nil {
				t.Fatalf("ResolveWithDirs(%s) failed: %v", tc.name, err)
			}
			if spec.Embedded != tc.wantEmbedded || spec.IsWasm() != tc.wantWasm || spec.WasmProfile != tc.wantProfile {
				t.Fatalf("%s: embedded=%v wasm=%v prof=%v", tc.name, spec.Embedded, spec.IsWasm(), spec.WasmProfile)
			}
			if spec.PointerSize != tc.wantPtr || spec.GoWordSize != tc.wantWord {
				t.Fatalf("%s: ptr=%d word=%d, want %d/%d", tc.name, spec.PointerSize, spec.GoWordSize, tc.wantPtr, tc.wantWord)
			}
			if !strings.HasPrefix(spec.Triple, tc.wantTriplePx) {
				t.Fatalf("%s: triple=%q, want prefix %q", tc.name, spec.Triple, tc.wantTriplePx)
			}
			t.Logf("%s -> triple=%s cpu=%s tags=%d flash=%s ld=%s", tc.name, spec.Triple, spec.CPU, len(spec.BuildTags), spec.FlashMethod, filepath.Base(spec.LinkerScript))
		})
	}

	// Verify all bundled JSON target files parse cleanly (skipping abstract mixin
	// templates that intentionally omit llvm-target).
	entries, err := os.ReadDir(llgoTargetsDir)
	if err != nil {
		t.Fatal(err)
	}
	loaded := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		_, err := LoadJSONFile(filepath.Join(llgoTargetsDir, ent.Name()), llgoTargetsDir)
		if err != nil && !strings.Contains(err.Error(), `missing required field "llvm-target"`) {
			t.Fatalf("LoadJSONFile(%s) failed: %v", ent.Name(), err)
		}
		if err == nil {
			loaded++
		}
	}
	if loaded < 150 {
		t.Fatalf("expected >= 150 concrete board targets in targets/, got %d", loaded)
	}
	t.Logf("verified %d concrete bundled targets/*.json", loaded)
}

func TestApplyArchEnv(t *testing.T) {
	t.Setenv("GOAMD64", "v3")
	s, err := Resolve("linux", "amd64", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyArchEnv(s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.Features, "+avx2") {
		t.Fatalf("expected +avx2 in Features, got %q", s.Features)
	}
	t.Setenv("GOAMD64", "v99")
	if err := ApplyArchEnv(s); err == nil {
		t.Fatal("expected error for invalid GOAMD64=v99")
	}
}
