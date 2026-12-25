// In-container gap-probe runner for unkernel (real Linux kernel in WASM) on
// Node 24. Mounts /agent-work at /work, boots one VM, runs the in-repo shell
// probes with a 20s timeout each, and emits one JSON object.
import { readFileSync, readdirSync } from "node:fs";
import { createKernel } from "unkernel";

const WORKDIR = "/agent-work";
const TIMEOUT_MS = 20_000;
const MAX_STREAM_CHARS = 4096;
const SCRIPTS = {
  shell_basic: "shell_basic.sh",
  files_edit: "files_edit.sh",
  process_pipeline: "process_pipeline.sh",
  tool_inventory: "tool_inventory.sh",
  package_offline: "package_offline.sh",
};

function trimStream(value) {
  return String(value ?? "")
    .replace(/\s+$/, "")
    .slice(0, MAX_STREAM_CHARS);
}

function resultRow({ status, exitCode, stdout, stderr, durationMs, command }) {
  return {
    status,
    exit_code: exitCode,
    stdout: trimStream(stdout),
    stderr: trimStream(stderr),
    duration_ms: Number(durationMs.toFixed(4)),
    command,
  };
}

async function runProbe(vm, probe) {
  const script = SCRIPTS[probe];
  const command = `sh /work/${script}`;
  const started = process.hrtime.bigint();
  try {
    const res = await vm.exec("sh", [`/work/${script}`], { timeout: TIMEOUT_MS });
    const durationMs = Number(process.hrtime.bigint() - started) / 1e6;
    return resultRow({
      status: res.exitCode === 0 ? "ok" : "nonzero",
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
      durationMs,
      command,
    });
  } catch (error) {
    const durationMs = Number(process.hrtime.bigint() - started) / 1e6;
    const message = error instanceof Error ? error.message : String(error);
    const code =
      error && typeof error === "object" && "code" in error ? String(error.code) : "";
    const timeout = code === "ETIMEDOUT" || /ETIMEDOUT|timeout|timed out/i.test(message);
    return resultRow({
      status: timeout ? "timeout" : "error",
      exitCode: null,
      stdout: "",
      stderr: message,
      durationMs,
      command,
    });
  }
}

async function main() {
  const mounts = { "/work": {} };
  for (const name of readdirSync(WORKDIR).sort()) {
    mounts["/work"][name] = readFileSync(`${WORKDIR}/${name}`);
  }
  const bootStart = process.hrtime.bigint();
  const vm = await createKernel({ mounts });
  const bootMs = Number(process.hrtime.bigint() - bootStart) / 1e6;
  let packageVersion = null;
  try {
    const packageJson = JSON.parse(
      readFileSync("/work/node_modules/unkernel/package.json", "utf8"),
    );
    packageVersion = packageJson.version ?? null;
  } catch {}
  const metadata = {
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    boot_to_create_ms: Number(bootMs.toFixed(3)),
    package_version: packageVersion,
    guest_rootfs: "unkernel base busybox image (no distro)",
    guest_busybox: null,
  };
  try {
    const version = await vm.exec("sh", ["-c", "busybox 2>&1 | head -n 1"], {
      timeout: 30_000,
    });
    metadata.guest_busybox = version.stdout.trim() || null;
  } catch {}
  const cases = {};
  try {
    for (const probe of Object.keys(SCRIPTS)) {
      cases[probe] = await runProbe(vm, probe);
    }
  } finally {
    vm.stop?.();
  }
  console.log(JSON.stringify({ engine: "unkernel", metadata, cases }));
}

main().catch((error) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exit(1);
});
