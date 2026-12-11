# LLGo2 Examples

Build the `llgo2` CLI once from the repository root:

```bash
go build -o /tmp/llgo2 ./cmd/llgo2
export LLGO2_ROOT="$PWD"
```

| Example | Highlights | Command |
|---|---|---|
| [`cgo-zero-overhead`](./cgo-zero-overhead/) | ADR-09 Tier-1 `import "C"` (~1.8 ns/call) + `#cgo noescape` + Tier-0 `//llgo:nonblocking` (~1.5 ns/call) | `/tmp/llgo2 run -O 2 ./examples/cgo-zero-overhead` |
| [`simd-neon-dot`](./simd-neon-dot/) | Go 1.27 `simd/archsimd` `Float32x4` FMA dot product over safe Go slices (zero bounds checks) | `/tmp/llgo2 run -O 2 -tags goexperiment.simd ./examples/simd-neon-dot` |
| [`http-json-server`](./http-json-server/) | Unmodified GOROOT `net/http` + `encoding/json` loopback self-test (~1.4 MB stripped) | `/tmp/llgo2 run -O 2 ./examples/http-json-server` |
| [`wasm-coro-maps`](./wasm-coro-maps/) | Stackless goroutines + channels + Go maps on Wasm32 (`wasmtime`, zero Asyncify) | See commands below |
| [`embedded-mcu-coro`](./embedded-mcu-coro/) | Cortex-M4 (`thumbv7em-none-eabi`) & ESP32-C3 (`riscv32-unknown-elf`) stackless coroutines (`-Oz`) | See commands below |
| [`python-embed`](./python-embed/) | Direct `//go:linkname` + pure-Go `unsafe.StringData(s + "\x00")` calls into host Python 3 C-API | See commands below |

## Cross-Target & Embedded / Python Commands

### WebAssembly (`wasmtime`, zero Asyncify)

```bash
/tmp/llgo2 obj -target wasi -O 2 -o /tmp/demo.o ./examples/wasm-coro-maps/main.go
clang --target=wasm32-unknown-unknown -O2 -ffreestanding -DLLGO2_WASM_WIDE_GO=1 \
  -c ./runtime/c/llgo2_wasm_rt.c -o /tmp/rt.o
wasm-ld --no-entry --export=run_demo /tmp/demo.o /tmp/rt.o -o /tmp/demo.wasm
wasmtime run --invoke run_demo /tmp/demo.wasm
# -> 382
```

### Embedded MCU (Cortex-M4 & ESP32-C3)

```bash
/tmp/llgo2 obj -target cortex-m4 -O z -o /tmp/cortex-m4.o ./examples/embedded-mcu-coro/main.go
/tmp/llgo2 obj -target esp32c3   -O z -o /tmp/esp32c3.o   ./examples/embedded-mcu-coro/main.go
file /tmp/cortex-m4.o /tmp/esp32c3.o
```

### Embedded Python 3 C-API

```bash
PY_LDFLAGS="$(python3-config --ldflags --embed)"
PY_LIBDIR="$(python3-config --ldflags --embed | tr ' ' '\n' | grep '^-L' | head -n1 | sed 's/^-L//')"
CGO_LDFLAGS="$PY_LDFLAGS -Wl,-rpath,$PY_LIBDIR" /tmp/llgo2 run -O 2 ./examples/python-embed
```
