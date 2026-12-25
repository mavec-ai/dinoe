// Representative agent-workload runner for unkernel (real Linux kernel in WASM)
// on Node 24. Mounts the staged Alpine work files at /work, boots one VM, then
// times the committed shell workloads with warmups. Emits one JSON object.
import { readFileSync, readdirSync } from "node:fs";
import { createKernel } from "unkernel";

const WORKDIR = "/agent-work";
const EXPECTED = {
  rootfs_true: "",
  shell_math: "shell_math=22783857",
  archive_manifest:
    "archive_files=32\n" +
    "archive_manifest=3aa45240079ad7f0ec6f4256f38eb1aa66ba3c64094615c25f96684967834680",
  log_analyze:
    "log_errors=143\n" +
    "log_summary=143:71200\n" +
    "log_top=7 tok22\n" +
    "log_digest=d333780a7b7e3d9cabcbc6d3603487b5c2b197f8b2450c7f1690d2a127a6a557",
};
const COMMANDS = {
  rootfs_true: ["true", []],
  shell_math: ["sh", ["/work/shell_math.sh"]],
  archive_manifest: ["sh", ["/work/archive_manifest.sh"]],
  log_analyze: ["sh", ["/work/log_analyze.sh"]],
};

function parseArgs(argv) {
  const options = { warmup: 2, iters: 5 };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const value = argv[++i];
    if (value === undefined) throw new Error(`${arg} requires a value`);
    if (arg === "--warmup") options.warmup = Number.parseInt(value, 10);
    else if (arg === "--iters") options.iters = Number.parseInt(value, 10);
    else throw new Error(`unknown argument ${arg}`);
  }
  if (!Number.isInteger(options.warmup) || options.warmup < 0) throw new Error("invalid --warmup");
  if (!Number.isInteger(options.iters) || options.iters < 1) throw new Error("invalid --iters");
  return options;
}

async function timeCase(vm, command, expected, warmup, iters) {
  const [program, args] = command;
  const samplesNs = [];
  let stdout = "";
  for (let i = 0; i < warmup + iters; i += 1) {
    const start = process.hrtime.bigint();
    const result = await vm.exec(program, args, { timeout: 180_000 });
    const elapsed = Number(process.hrtime.bigint() - start);
    if (result.exitCode !== 0) {
      throw new Error(
        `${program} ${args.join(" ")} exited ${result.exitCode}: ${result.stderr}`,
      );
    }
    stdout = result.stdout.trim();
    if (stdout !== expected) {
      throw new Error(
        `stdout mismatch for ${program} ${args.join(" ")}: ${JSON.stringify(stdout)} != ${JSON.stringify(expected)}`,
      );
    }
    if (i >= warmup) samplesNs.push(elapsed);
  }
  return { samples_ns: samplesNs, stdout };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const mounts = { "/work": {} };
  for (const name of readdirSync(WORKDIR).sort()) {
    mounts["/work"][name] = readFileSync(`${WORKDIR}/${name}`);
  }
  const bootStart = process.hrtime.bigint();
  const vm = await createKernel({ mounts });
  const bootMs = Number(process.hrtime.bigint() - bootStart) / 1_000_000;
  let guestRelease = "";
  let guestBusybox = "";
  try {
    const release = await vm.exec(
      "sh",
      ["-c", "cat /etc/alpine-release 2>/dev/null || cat /etc/os-release 2>/dev/null | head -n 2 || true"],
      { timeout: 30_000 },
    );
    guestRelease = release.stdout.trim();
  } catch {}
  try {
    const busybox = await vm.exec("sh", ["-c", "busybox 2>&1 | head -n 1"], {
      timeout: 30_000,
    });
    guestBusybox = busybox.stdout.trim();
  } catch {}
  const cases = {};
  try {
    for (const workload of Object.keys(EXPECTED)) {
      const result = await timeCase(
        vm,
        COMMANDS[workload],
        EXPECTED[workload],
        options.warmup,
        options.iters,
      );
      result.command = COMMANDS[workload];
      cases[workload] = result;
    }
  } finally {
    vm.stop?.();
  }
  console.log(
    JSON.stringify({
      engine: "unkernel",
      metadata: {
        node: process.version,
        platform: process.platform,
        arch: process.arch,
        boot_to_create_ms: Number(bootMs.toFixed(3)),
        guest_rootfs: "unkernel base busybox image (no distro)",
        guest_alpine_release: guestRelease || null,
        guest_busybox: guestBusybox || null,
      },
      cases,
    }),
  );
}

main().catch((error) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exit(1);
});
