// Phase 0 comparator probe: unkernel (real Linux kernel in WebAssembly) running
// the same static AArch64 benchmark ELFs through its Node SDK (@unkernel npm).
//
// Intended to run under Node in a Linux arm64 container; mounts the pinned
// npm package as /work/node_modules/unkernel and fixtures as /fixtures.
import { readFileSync } from "node:fs";
import { createKernel } from "unkernel";

const fixtures = "/fixtures";
const names = ["bench_noop", "bench_cpu", "bench_mem", "bench_sys", "bench_fork", "bench_fs"];
const expected = {
  bench_noop: "",
  bench_cpu: "cpu=92415110974384921",
  bench_mem: "mem=2061808586278699117",
  bench_sys: "sys=60000",
  bench_fork: "fork=200",
  bench_fs: "fs=10883012126414655488",
};
const large = [
  ["bench_cpu", ["50000000"], "cpu=189596222737628525"],
  ["bench_mem", ["100"], "mem=5073457634440642758"],
  ["bench_sys", ["500000"], "sys=1500000"],
  ["bench_fork", ["2000"], "fork=2000"],
];

function statsMs(rows) {
  const ms = rows.map((r) => r.ms).sort((a, b) => a - b);
  const n = ms.length;
  const p95 = ms[Math.min(n - 1, Math.max(0, Math.ceil(0.95 * n) - 1))];
  const sum = ms.reduce((a, b) => a + b, 0);
  const median = n % 2 === 1 ? ms[(n - 1) / 2] : (ms[n / 2 - 1] + ms[n / 2]) / 2;
  return {
    raw_ms: rows.map((r) => Number(r.ms.toFixed(4))),
    median_ms: Number(median.toFixed(4)),
    mean_ms: Number((sum / n).toFixed(4)),
    p95_ms: Number(p95.toFixed(4)),
    min_ms: Number(ms[0].toFixed(4)),
    max_ms: Number(ms[n - 1].toFixed(4)),
    n,
    stdout: rows[rows.length - 1].stdout,
  };
}

async function timedExec(vm, path, args, warmup, iters, expectedStdout) {
  const rows = [];
  for (let i = 0; i < warmup + iters; i++) {
    const start = performance.now();
    const result = await vm.exec(path, args, { timeout: 180_000 });
    const ms = performance.now() - start;
    const stdout = result.stdout.trim();
    if (result.exitCode !== 0) {
      throw new Error(`${path} ${args.join(" ")} exited ${result.exitCode}: ${result.stderr}`);
    }
    if (stdout !== expectedStdout) {
      throw new Error(`${path} missed expected stdout: ${JSON.stringify(stdout)} != ${JSON.stringify(expectedStdout)}`);
    }
    if (i >= warmup) rows.push({ ms, stdout });
  }
  return statsMs(rows);
}

const mounts = { "/bench": {} };
for (const name of names) {
  mounts["/bench"][`${name}.elf`] = readFileSync(`${fixtures}/${name}.elf`);
}

const bootStart = performance.now();
const vm = await createKernel({ mounts });
const bootMs = performance.now() - bootStart;
const prep = await vm.exec(
  "sh",
  ["-c", "mkdir -p /tmp/bench && cp /bench/*.elf /tmp/bench/ && chmod 755 /tmp/bench/*.elf"],
  { timeout: 60_000 },
);
if (prep.exitCode !== 0) {
  throw new Error(`prep failed: ${prep.stderr}`);
}
const readyMs = performance.now() - bootStart;

const out = {
  engine: "unkernel",
  metadata: {
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    note: "base busybox image (no distro); guest ELFs copied by prep sh; limits are Node/Docker defaults",
  },
  boot_to_create_ms: Number(bootMs.toFixed(3)),
  boot_to_first_exec_ms: Number(readyMs.toFixed(3)),
  canonical: {},
  large: {},
  stats: null,
};
for (const name of names) {
  const iters = name === "bench_noop" ? 10 : 5;
  out.canonical[name] = await timedExec(vm, `/tmp/bench/${name}.elf`, [], 2, iters, expected[name]);
}
for (const [name, args, exp] of large) {
  out.large[name] = await timedExec(vm, `/tmp/bench/${name}.elf`, args, 1, 3, exp);
  out.large[name].args = args;
}
out.stats = vm.stats?.() ?? null;
console.log(JSON.stringify(out, null, 2));
vm.stop?.();
