package main

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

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
assert p.classify_struct_fields(["x", "y"]) == ""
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
		{"debug", "-source-map=invalid", "."},
		{"debug", "-backend=wasmtime", "-remote=:3333", "-target=wasi", "."},
	} {
		if out, err := runCLI(t, bin, rootDir, rootDir, nil, bad...); err == nil {
			t.Fatalf("expected error for %v, got success:\n%s", bad, out)
		}
	}
}
