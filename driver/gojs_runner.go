package driver

// GoJSRunnerScript is the minimal zero-dependency Node.js / JS host runner for
// `-target gojs` modules linked directly by `wasm-ld` (zero emcc, zero Binaryen,
// zero Asyncify). Because views into `exports.memory.buffer` are refreshed per
// call, `memory.grow` works automatically with no Emscripten HEAPU8 glue.
const GoJSRunnerScript = `#!/usr/bin/env node
const fs = require("node:fs");
const crypto = require("node:crypto");

const wasmPath = process.argv[2];
if (!wasmPath) {
  console.error("usage: gojs_runner.cjs <module.wasm> [args...]");
  process.exit(2);
}

const bytes = fs.readFileSync(wasmPath);
let instance = null;
const decoder = new TextDecoder("utf-8");

const imports = {
  gojs: {
    write(ptr, len) {
      const mem = new Uint8Array(instance.exports.memory.buffer, ptr >>> 0, len >>> 0);
      process.stdout.write(decoder.decode(mem));
    },
    now_ns() {
      return process.hrtime.bigint();
    },
    exit(code) {
      process.exit(code | 0);
    },
    random(ptr, len) {
      const mem = new Uint8Array(instance.exports.memory.buffer, ptr >>> 0, len >>> 0);
      crypto.getRandomValues(mem);
    },
  },
};

WebAssembly.instantiate(bytes, imports).then((res) => {
  instance = res.instance;
  if (typeof instance.exports._start === "function") {
    instance.exports._start();
  }
}).catch((err) => {
  console.error(err);
  process.exit(1);
});
`
