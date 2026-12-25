// Phase 0 WASM module size/compile/instantiate benchmark.
// Usage: bun bench/wasm_module.ts
// Measures the raw release wasm module (same bytes embedded by the SDK) with
// 2 warmup + 5 measured compile+instantiate iterations and emits JSON lines.
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const wasmPath = fileURLToPath(
  new URL("../target/wasm32-unknown-unknown/release/dinoe_wasm.wasm", import.meta.url),
);
const bytes = new Uint8Array(await readFile(wasmPath));

for (let iteration = 0; iteration < 7; iteration++) {
  const compileStart = process.hrtime.bigint();
  const module = await WebAssembly.compile(bytes as BufferSource);
  const compileEnd = process.hrtime.bigint();
  const instance = await WebAssembly.instantiate(module, {});
  const instantiateEnd = process.hrtime.bigint();
  console.log(
    JSON.stringify({
      iteration,
      warmup: iteration < 2,
      size: bytes.byteLength,
      imports: WebAssembly.Module.imports(module).length,
      exports: Object.keys(instance.exports).length,
      compile_ns: Number(compileEnd - compileStart),
      instantiate_ns: Number(instantiateEnd - compileEnd),
    }),
  );
}
