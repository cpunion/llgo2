package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/driver/wasmpack"
	"github.com/xgo-dev/llgo2/target"
)

func TestDebugPluginPythonValidAndHelpers(t *testing.T) {
	if len(debugPluginSource) == 0 {
		t.Fatal("embedded debugPluginSource is empty")
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	dir := t.TempDir()
	pluginPath := filepath.Join(dir, "llgo2_debug_plugin.py")
	if err := os.WriteFile(pluginPath, debugPluginSource, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(py, "-m", "py_compile", pluginPath).CombinedOutput(); err != nil {
		t.Fatalf("python3 py_compile failed: %v\n%s", err, string(out))
	}
	checkScript := `
import sys
sys.path.insert(0, sys.argv[1])
import llgo2_debug_plugin as p
assert p.format_go_string_bytes(b"hello\nworld", 11) == '"hello\\nworld"'
assert p.format_go_string_bytes(b"abc", 10) == '"abc"... (len=10)'
assert p.classify_struct_fields(["data", "len"]) == "string"
assert p.classify_struct_fields(["data", "len", "cap"]) == "slice"
assert p.classify_struct_fields(["vtable", "data"]) == "iface"
assert p.classify_struct_fields(["used", "seed", "dirPtr", "dirLen"]) == "swissmap"
assert p.classify_struct_fields(["used", "cap", "keys", "vals", "states"]) == "wasm_map"
assert p.classify_struct_fields(["x", "y"]) == ""
assert p.format_wait_reason(1) == "chan receive"
assert p.format_wait_reason(7) == "IO wait"
assert p.swissmap_occupied_slots(0x8080800580028011) == [0, 2, 4]
print("plugin-ok")
`
	out, err := exec.Command(py, "-c", checkScript, dir).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "plugin-ok" {
		t.Fatalf("plugin helper check failed: err=%v out=%q", err, string(out))
	}
}

func TestDebugVersionParsers(t *testing.T) {
	if major, ok := parseGDBVersion("GNU gdb (Ubuntu 14.2-0ubuntu1) 14.2"); !ok || major != 14 {
		t.Fatalf("unexpected GDB version parse: major=%d ok=%v", major, ok)
	}
	if _, ok := parseGDBVersion("not gdb"); ok {
		t.Fatal("expected parseGDBVersion to reject invalid string")
	}
	if v, ok := parseLLDBVersion("lldb version 22.1.8"); !ok || v.apple || v.major != 22 {
		t.Fatalf("unexpected upstream LLDB parse: %+v ok=%v", v, ok)
	}
	if v, ok := parseLLDBVersion("lldb-1703.0.236.2\nApple Swift version 6.1"); !ok || !v.apple || v.major != 1703 {
		t.Fatalf("unexpected Apple LLDB parse: %+v ok=%v", v, ok)
	}
}

func TestDebugBackendSelectionAndServerPlans(t *testing.T) {
	nativeSpec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := classifyDebugTarget(nativeSpec); got != debugTargetNative {
		t.Fatalf("expected native target kind, got %v", got)
	}
	if b, err := selectDebugBackend(debugBackendAuto, debugTargetNative); err != nil || b != debugBackendLLDB {
		t.Fatalf("native auto backend: b=%q err=%v", b, err)
	}
	if b, err := selectDebugBackend(debugBackendAuto, debugTargetEmbedded); err != nil || b != debugBackendGDB {
		t.Fatalf("embedded auto backend: b=%q err=%v", b, err)
	}
	if b, err := selectDebugBackend(debugBackendAuto, debugTargetWASI); err != nil || b != debugBackendWasmtime {
		t.Fatalf("wasi auto backend: b=%q err=%v", b, err)
	}
	if b, err := selectDebugBackend(debugBackendAuto, debugTargetBrowser); err != nil || b != debugBackendBrowser {
		t.Fatalf("browser auto backend: b=%q err=%v", b, err)
	}
	if _, err := selectDebugBackend(debugBackendGDB, debugTargetWASI); err == nil {
		t.Fatal("expected WASI with gdb backend to fail")
	}
	if _, err := selectDebugBackend(debugBackendLLDB, debugTargetBrowser); err == nil {
		t.Fatal("expected browser with lldb backend to fail")
	}

	// OpenOCD plan from embedded spec.
	embSpec := &target.Spec{
		Triple:           "riscv32-esp-elf",
		Embedded:         true,
		OpenOCDInterface: "esp_usb_jtag",
		OpenOCDTarget:    "esp32c3",
		OpenOCDCommands:  []string{"gdb_memory_map disable"},
	}
	plan, err := makeDebugServerPlan(embSpec, "/tmp/app.elf", debugSessionOptions{})
	if err != nil {
		t.Fatalf("OpenOCD plan failed: %v", err)
	}
	if !plan.openOCD || !plan.stdio || !plan.load {
		t.Fatalf("unexpected OpenOCD plan flags: %+v", plan)
	}
	joined := strings.Join(plan.command, " ")
	for _, want := range []string{"openocd", "gdb_port pipe", "interface/esp_usb_jtag.cfg", "target/esp32c3.cfg", "gdb_memory_map disable"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("OpenOCD command missing %q: %s", want, joined)
		}
	}

	// Custom stdio server template.
	plan, err = makeDebugServerPlan(embSpec, "/tmp/app.elf", debugSessionOptions{
		server: "qemu-system-riscv32 -kernel {} -gdb {debug-stdio}",
		load:   false,
	})
	if err != nil || !plan.stdio || len(plan.command) < 5 {
		t.Fatalf("custom stdio server plan failed: plan=%+v err=%v", plan, err)
	}

	// Mutual exclusion and validation errors.
	if _, err := makeDebugServerPlan(embSpec, "/tmp/app.elf", debugSessionOptions{remote: ":3333", server: "openocd"}); err == nil {
		t.Fatal("expected -remote + -server error")
	}
	if _, err := makeDebugServerPlan(nativeSpec, "/tmp/app", debugSessionOptions{server: "openocd"}); err == nil {
		t.Fatal("expected -server without -target error")
	}
	if _, err := makeDebugServerPlan(nativeSpec, "/tmp/app", debugSessionOptions{load: true}); err == nil {
		t.Fatal("expected -load without remote error")
	}

	// Debugger arguments generation.
	gdbArgs, err := buildDebuggerArguments(debugBackendGDB, "/tmp/app.elf", []string{"-ex", "b main"}, &debugServerPlan{
		address: "127.0.0.1:3333",
		load:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	gdbStr := strings.Join(gdbArgs, " ")
	for _, want := range []string{"target extended-remote 127.0.0.1:3333", "monitor reset halt", "load", "b main"} {
		if !strings.Contains(gdbStr, want) {
			t.Fatalf("gdb args missing %q: %s", want, gdbStr)
		}
	}

	lldbArgs, err := buildDebuggerArguments(debugBackendLLDB, "/tmp/app.elf", nil, &debugServerPlan{
		address: "127.0.0.1:3333",
		load:    false,
	})
	if err != nil {
		t.Fatal(err)
	}
	lldbStr := strings.Join(lldbArgs, " ")
	if !strings.Contains(lldbStr, "gdb-remote 127.0.0.1:3333") || !strings.Contains(lldbStr, "target modules load") {
		t.Fatalf("unexpected lldb remote args: %s", lldbStr)
	}
}

func TestDebugRelayLoopback(t *testing.T) {
	relay, err := newDebugRelay()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.close()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	relay.input = inW
	relay.output = outR

	// Echo server on the pipe side.
	go func() {
		defer outW.Close()
		_, _ = io.Copy(outW, inR)
	}()
	go relay.serve()

	conn, err := net.Dial("tcp", relay.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	msg := "$qSupported#37"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("relay echo mismatch: got %q want %q", string(buf), msg)
	}
	_ = conn.Close()
	<-relay.done
}

func TestDebugCLISubcommandsHelpAndValidation(t *testing.T) {
	bin, rootDir := buildTestLLGo2Binary(t)

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"gdb", "-h"}, "usage: llgo2 gdb"},
		{[]string{"lldb", "-h"}, "usage: llgo2 lldb"},
		{[]string{"debug", "-h"}, "usage: llgo2 debug"},
	} {
		out, err := runCLI(t, bin, rootDir, rootDir, nil, tc.args...)
		if err != nil || !strings.Contains(out, tc.want) {
			t.Fatalf("%v failed: err=%v out=%q", tc.args, err, out)
		}
	}

	for _, bad := range [][]string{
		{"gdb"},
		{"lldb"},
		{"debug", "-backend=invalid", "."},
		{"debug", "-ldflags=-w", "."},
		{"debug", "-debug-artifact=none", "."},
		{"debug", "-source-map=invalid", "."},
		{"debug", "-backend=wasmtime", "-remote=:3333", "-target=wasi", "."},
	} {
		if out, err := runCLI(t, bin, rootDir, rootDir, nil, bad...); err == nil {
			t.Fatalf("expected error for %v, got success:\n%s", bad, out)
		}
	}
}

func TestWasmExternalDWARFSourceMapV3AndPclntabEndToEnd(t *testing.T) {
	bin, rootDir := buildTestLLGo2Binary(t)
	cacheDir := filepath.Join(t.TempDir(), "wasm-dbg-cache")
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/wasmdbg\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mainSrc := `package main

func add(a, b int) int {
	return a + b
}

func main() {
	println("wasm-dbg-ok", add(20, 22))
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Build with -target wasi -O0 -debug-artifact=external -pclntab=external -pclntab-load=background
	outWasm := filepath.Join(t.TempDir(), "app.wasm")
	out, err := runCLI(t, bin, rootDir, modDir, []string{"LLGO2_CACHE=" + cacheDir},
		"build", "-target", "wasi", "-O0", "-debug-artifact=external", "-pclntab=external", "-pclntab-load=background", "-o", outWasm, ".")
	if err != nil {
		t.Fatalf("wasm external debug/pclntab build failed: %v\n%s", err, out)
	}

	deployedBytes, err := os.ReadFile(outWasm)
	if err != nil {
		t.Fatal(err)
	}
	debugPath := strings.TrimSuffix(outWasm, ".wasm") + ".debug.wasm"
	debugBytes, err := os.ReadFile(debugPath)
	if err != nil {
		t.Fatalf("expected external .debug.wasm at %s: %v", debugPath, err)
	}
	if hasD, _ := wasmpack.HasDWARF(deployedBytes); hasD {
		t.Fatal("deployed .wasm still contains DWARF sections")
	}
	if hasS, _ := wasmpack.HasDWARF(debugBytes); !hasS {
		t.Fatal(".debug.wasm missing DWARF sections")
	}
	if extURL, ok, err := wasmpack.ExternalDebugURL(deployedBytes); err != nil || !ok || extURL != "app.debug.wasm" {
		t.Fatalf("unexpected external_debug_info: url=%q ok=%v err=%v", extURL, ok, err)
	}
	if err := wasmpack.VerifyExternalDebug(deployedBytes, debugBytes); err != nil {
		t.Fatalf("VerifyExternalDebug failed: %v", err)
	}
	if resolved, err := resolveWASIDebugModule(outWasm); err != nil || resolved != debugPath {
		t.Fatalf("resolveWASIDebugModule got %q (err=%v), want %q", resolved, err, debugPath)
	}

	// 2. Verify external .pclntab binary sidecar + background JS loader.
	pclnBytes, err := os.ReadFile(outWasm + ".pclntab")
	if err != nil {
		t.Fatalf("expected external .pclntab sidecar: %v", err)
	}
	sc, err := wasmpack.DecodePclntabSidecar(pclnBytes)
	if err != nil {
		t.Fatalf("DecodePclntabSidecar failed: %v", err)
	}
	if sc.Load != "background" || len(sc.Entries) == 0 {
		t.Fatalf("unexpected pclntab sidecar: load=%q entries=%d", sc.Load, len(sc.Entries))
	}
	jsLoader, err := os.ReadFile(outWasm + ".pclntab.js")
	if err != nil || !strings.Contains(string(jsLoader), `LLGO2_PCLNTAB_LOAD = "background"`) {
		t.Fatalf("unexpected .pclntab.js loader: err=%v content=%q", err, string(jsLoader))
	}

	// 3. Verify Browser Debug HTTP server serves Source Map v3 + external DWARF + allow-listed Go sources!
	bundle, err := prepareBrowserDebugBundle(outWasm, debugSessionOptions{})
	if err != nil {
		t.Fatalf("prepareBrowserDebugBundle failed: %v", err)
	}
	ts := httptest.NewServer(buildBrowserDebugMux(bundle))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/program.wasm")
	if err != nil {
		t.Fatal(err)
	}
	servedWasm, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if smURL, ok, _ := wasmpack.SourceMapURL(servedWasm); !ok || smURL != "/program.wasm.map" {
		t.Fatalf("served /program.wasm missing sourceMappingURL: ok=%v url=%q", ok, smURL)
	}
	if extURL, ok, _ := wasmpack.ExternalDebugURL(servedWasm); !ok || extURL != "/program.debug.wasm" {
		t.Fatalf("served /program.wasm missing external_debug_info: ok=%v url=%q", ok, extURL)
	}

	resp, err = http.Get(ts.URL + "/program.wasm.map")
	if err != nil {
		t.Fatal(err)
	}
	mapBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /program.wasm.map status=%d", resp.StatusCode)
	}
	var sm struct {
		Version  int      `json:"version"`
		Sources  []string `json:"sources"`
		Mappings string   `json:"mappings"`
	}
	if err := json.Unmarshal(mapBody, &sm); err != nil {
		t.Fatalf("invalid Source Map v3 JSON: %v", err)
	}
	if sm.Version != 3 || len(sm.Sources) == 0 || sm.Mappings == "" {
		t.Fatalf("incomplete Source Map v3: version=%d sources=%d mappings_len=%d", sm.Version, len(sm.Sources), len(sm.Mappings))
	}

	// Fetch a mapped Go source file (must succeed) and verify traversal is blocked (404).
	var mainURL string
	for _, s := range sm.Sources {
		if strings.HasSuffix(s, "/main.go") {
			mainURL = s
			break
		}
	}
	if mainURL == "" {
		t.Fatalf("Source Map v3 missing main.go in sources: %v", sm.Sources)
	}
	resp, err = http.Get(ts.URL + mainURL)
	if err != nil {
		t.Fatal(err)
	}
	srcBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(srcBody), "wasm-dbg-ok") {
		t.Fatalf("GET %s failed: status=%d body=%q", mainURL, resp.StatusCode, string(srcBody))
	}
	resp, err = http.Get(ts.URL + "/src/999/../../etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unmapped /src path, got %d", resp.StatusCode)
	}

	// 4. Verify -debug-artifact=none strips all DWARF cleanly.
	strippedWasm := filepath.Join(t.TempDir(), "stripped.wasm")
	out, err = runCLI(t, bin, rootDir, modDir, []string{"LLGO2_CACHE=" + cacheDir},
		"build", "-target", "wasi", "-O0", "-debug-artifact=none", "-o", strippedWasm, ".")
	if err != nil {
		t.Fatalf("wasm -debug-artifact=none failed: %v\n%s", err, out)
	}
	stBytes, err := os.ReadFile(strippedWasm)
	if err != nil {
		t.Fatal(err)
	}
	if hasD, _ := wasmpack.HasDWARF(stBytes); hasD {
		t.Fatal("-debug-artifact=none left DWARF sections in output")
	}
}

func TestGDBRealBatchPluginAndGoroutines(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real GDB batch plugin integration test targets Linux ELF")
	}
	if _, err := findGDB("", nil); err != nil {
		t.Skipf("GNU GDB 12+ with Python not available: %v", err)
	}
	bin, rootDir := buildTestLLGo2Binary(t)
	cacheDir := filepath.Join(t.TempDir(), "gdb-e2e-cache")
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/gdbe2e\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

//go:noinline
func inspectTarget(s string, sl []int) int {
	return len(s) + len(sl)
}

func main() {
	done := make(chan struct{})
	go func() {
		<-done
	}()
	n := inspectTarget("hello-gdb", []int{10, 20, 30})
	println("gdb-e2e", n)
	close(done)
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	progPath := filepath.Join(t.TempDir(), "gdbe2e")
	out, err := runCLI(t, bin, rootDir, modDir, []string{"LLGO2_CACHE=" + cacheDir},
		"build", "-O0", "-o", progPath, ".")
	if err != nil {
		t.Fatalf("build gdbe2e failed: %v\n%s", err, out)
	}

	out, err = runCLI(t, bin, rootDir, modDir, nil,
		"gdb", "--", "--batch", "--nx",
		"-ex", "set pagination off",
		"-ex", "llgo2-info",
		"-ex", "b main",
		"-ex", "run",
		"-ex", "llgo2-goroutines",
		"-ex", "continue",
		"-ex", "quit",
		progPath,
	)
	if err != nil {
		t.Fatalf("llgo2 gdb batch session failed: %v\n%s", err, out)
	}
	for _, want := range []string{"LLGo2 GDB plugin active", "total active goroutines:", "gdb-e2e 12"} {
		if !strings.Contains(out, want) {
			t.Fatalf("llgo2 gdb batch output missing %q:\n%s", want, out)
		}
	}
}
