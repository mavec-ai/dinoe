// Bun probe for M4b1 cached-template access through the TypeScript control API.
// Run from the repository root:
//   bun bench/m4b1_ts_probe.ts --store STORE --image py:3.11
// Emits one JSON object on stdout with measured cache/store/exec results.
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { DEFAULT_MAX_STEPS, DinoeError } from "../sdk/typescript/src/index";
import {
  LocalImageCache,
  LocalSandboxStore,
  TEMPLATE_DEFAULT_MAX_STEPS,
  type CachedImageInfo,
  type SandboxInfo,
} from "../sdk/typescript/src/control";

const TIMING_RUNS = 3;
const PYTHON_SOURCE = 'import sys; print("py-ok", sys.version_info[:2])';
const OVERLAY_CONTENT = "overlay-m4b1\n";
const MISSING_IMAGE = "m4b1-missing";
const INVALID_IMAGE = "https://example.test/a";

interface Options {
  store: string;
  image: string;
}

function parseArgs(argv: string[]): Options {
  const values = new Map<string, string>();
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i]!;
    if (flag !== "--store" && flag !== "--image") {
      throw new Error(`unknown argument ${flag}`);
    }
    const value = argv[++i];
    if (value === undefined || value === "") {
      throw new Error(`${flag} requires a value`);
    }
    values.set(flag, value);
  }
  const store = values.get("--store");
  const image = values.get("--image");
  if (store === undefined) throw new Error("--store is required");
  if (image === undefined) throw new Error("--image is required");
  return { store, image };
}

function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

function elapsedMs(startNs: bigint): number {
  return round4(Number(process.hrtime.bigint() - startNs) / 1_000_000);
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

async function filesystemFingerprint(
  storeDir: string,
  sandboxName: string,
): Promise<{ fsSha256: string; fsBytes: number }> {
  const bytes = new Uint8Array(
    await readFile(join(storeDir, "sandboxes", sandboxName, "fs.dinoefs")),
  );
  return { fsSha256: sha256Hex(bytes), fsBytes: bytes.length };
}


async function rejectionMessage(
  operation: () => Promise<unknown>,
): Promise<string> {
  try {
    await operation();
  } catch (error) {
    if (error instanceof DinoeError) return error.message;
    throw error;
  }
  throw new Error("expected operation to be rejected");
}

async function run(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));
  const cache = new LocalImageCache(options.store);

  const listDurationsMs: number[] = [];
  let listed: CachedImageInfo[] = [];
  for (let i = 0; i < TIMING_RUNS; i += 1) {
    const start = process.hrtime.bigint();
    listed = await cache.list();
    listDurationsMs.push(elapsedMs(start));
  }

  const infoDurationsMs: number[] = [];
  let info: CachedImageInfo | undefined;
  for (let i = 0; i < TIMING_RUNS; i += 1) {
    const start = process.hrtime.bigint();
    info = await cache.info(options.image);
    infoDurationsMs.push(elapsedMs(start));
  }
  if (info === undefined) throw new Error("LocalImageCache.info returned no metadata");

  const getDurationsMs: number[] = [];
  let getInfo: CachedImageInfo | undefined;
  let getBytes = 0;
  let getSha256 = "";
  for (let i = 0; i < TIMING_RUNS; i += 1) {
    const start = process.hrtime.bigint();
    const cached = await cache.get(options.image);
    try {
      const bytes = cached.image.toBytes();
      getInfo = cached.info;
      getBytes = bytes.length;
      getSha256 = sha256Hex(bytes);
    } finally {
      cached.image.close();
    }
    getDurationsMs.push(elapsedMs(start));
  }
  if (getInfo === undefined) throw new Error("LocalImageCache.get returned no metadata");

  const store = new LocalSandboxStore(options.store);
  const rejections = {
    missingImage: {
      operation: `LocalSandboxStore.create("ts-missing", { image: "${MISSING_IMAGE}" })`,
      message: await rejectionMessage(() =>
        store.create("ts-missing", { image: MISSING_IMAGE }),
      ),
    },
    invalidImage: {
      operation: `LocalSandboxStore.create("ts-invalid", { image: "${INVALID_IMAGE}" })`,
      message: await rejectionMessage(() =>
        store.create("ts-invalid", { image: INVALID_IMAGE }),
      ),
    },
  };

  const baseStart = process.hrtime.bigint();
  const baseInfo: SandboxInfo = await store.create("ts-py", {
    image: options.image,
  });
  const baseMs = elapsedMs(baseStart);
  const baseFs = await filesystemFingerprint(options.store, "ts-py");

  const overlayStart = process.hrtime.bigint();
  const overlayInfo: SandboxInfo = await store.create("ts-overlay", {
    image: options.image,
    dirs: ["/opt/m4b1-dir"],
    files: { "/etc/m4b1": OVERLAY_CONTENT },
    symlinks: { "/opt/m4b1-link": "/etc/m4b1" },
  });
  const overlayMs = elapsedMs(overlayStart);
  const overlayFs = await filesystemFingerprint(options.store, "ts-overlay");

  // Run once on the pristine sandbox: `exec` persists Python bytecode writes.
  const execStart = process.hrtime.bigint();
  const execResult = await store.exec("ts-py", "/usr/local/bin/python3", {
    args: ["-S", "-c", PYTHON_SOURCE],
  });
  const execMs = elapsedMs(execStart);
  if (execResult.status !== "exited" || execResult.exitCode !== 0) {
    throw new Error(
      `LocalSandboxStore.exec Python failed: status=${execResult.status} exit=${execResult.exitCode}`,
    );
  }

  const results = {
    cache: {
      list: { durationsMs: listDurationsMs, images: listed },
      info: { durationsMs: infoDurationsMs, info },
      get: {
        durationsMs: getDurationsMs,
        info: getInfo,
        bytes: getBytes,
        sha256: getSha256,
      },
    },
    store: {
      createBase: { durationsMs: [baseMs], sandbox: baseInfo, ...baseFs },
      createOverlay: {
        durationsMs: [overlayMs],
        sandbox: overlayInfo,
        ...overlayFs,
      },
      exec: {
        durationsMs: [execMs],
        status: execResult.status,
        exitCode: execResult.exitCode,
        stdoutBase64: toBase64(execResult.stdout),
        stderrBase64: toBase64(execResult.stderr),
        steps: execResult.steps,
        unsupportedSyscalls: execResult.unsupportedSyscalls,
      },
      budgets: {
        templateDefaultMaxSteps: TEMPLATE_DEFAULT_MAX_STEPS,
        coreDefaultMaxSteps: DEFAULT_MAX_STEPS,
      },
      rejections,
    },
  };
  console.log(JSON.stringify(results));
}

try {
  await run();
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
}
