// Bun probe for M4a3 cross-host `.dinoesnap` artifact parity over TS/WASM.
// Run from the repository root:
//   bun bench/m4a3_ts_probe.ts --artifact CLI.dinoesnap --echo guest/fixtures/echo.elf \
//     --out results.json --out-artifact ts-final.dinoesnap \
//     --out-nontty-artifact ts-nontty.dinoesnap
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";

import { DinoeError, Sandbox } from "../sdk/typescript/src/index";

const TIMING_RUNS = 3;
const decoder = new TextDecoder();
const encoder = new TextEncoder();

interface Options {
  artifact: string;
  echo: string;
  out: string;
  outArtifact: string;
  outNonttyArtifact: string;
}

interface TtyResult {
  status: string;
  exitCode: number | null;
  output: string;
}

interface TtyRun {
  status: string;
  exitCode: number | null;
  output: Uint8Array;
}

function parseArgs(argv: string[]): Options {
  const values = new Map<string, string>();
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i]!;
    if (
      flag !== "--artifact" &&
      flag !== "--echo" &&
      flag !== "--out" &&
      flag !== "--out-artifact" &&
      flag !== "--out-nontty-artifact"
    ) {
      throw new Error(`unknown argument ${flag}`);
    }
    const value = argv[++i];
    if (value === undefined) throw new Error(`${flag} requires a value`);
    values.set(flag, value);
  }
  const required = (flag: string): string => {
    const value = values.get(flag);
    if (value === undefined || value === "") throw new Error(`${flag} is required`);
    return value;
  };
  return {
    artifact: required("--artifact"),
    echo: required("--echo"),
    out: required("--out"),
    outArtifact: required("--out-artifact"),
    outNonttyArtifact: required("--out-nontty-artifact"),
  };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

// `.dinoesnap` `sha256` metadata (CLI inspect/export) is the trailer digest over
// every byte before the final 32-byte trailer, not SHA-256 of the whole file.
function artifactSha256(bytes: Uint8Array): string {
  if (bytes.length < 32) return "";
  return createHash("sha256")
    .update(bytes.subarray(0, bytes.length - 32))
    .digest("hex");
}

function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

function elapsedMs(startNs: bigint): number {
  return round4(Number(process.hrtime.bigint() - startNs) / 1_000_000);
}

function runTtyUntilBlocked(sandbox: Sandbox): TtyRun {
  const chunks: Uint8Array[] = [];
  for (let guard = 0; guard < 10_000; guard += 1) {
    const result = sandbox.runSteps(100_000);
    const chunk = sandbox.ttyRead();
    if (chunk.length > 0) chunks.push(chunk);
    if (result.status !== "step_limit") {
      let total = 0;
      for (const part of chunks) total += part.length;
      const output = new Uint8Array(total);
      let offset = 0;
      for (const part of chunks) {
        output.set(part, offset);
        offset += part.length;
      }
      return {
        status: result.status,
        exitCode: result.status === "exited" ? result.exitCode : null,
        output,
      };
    }
  }
  throw new Error("tty sandbox did not reach a stable status");
}

function driveTty(sandbox: Sandbox, input: string): TtyResult {
  const inputBytes = encoder.encode(input);
  const accepted = sandbox.ttyWrite(inputBytes);
  if (accepted !== inputBytes.length) {
    throw new Error(`ttyWrite accepted ${accepted} of ${inputBytes.length} bytes`);
  }
  const result = runTtyUntilBlocked(sandbox);
  return {
    status: result.status,
    exitCode: result.exitCode,
    output: decoder.decode(result.output),
  };
}

async function restoreErrorMessage(bytes: Uint8Array): Promise<string> {
  try {
    const sandbox = await Sandbox.restore(bytes);
    sandbox.close();
    return "";
  } catch (error) {
    if (error instanceof DinoeError) return error.message;
    throw error;
  }
}

async function run(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));
  const cliBytes = new Uint8Array(await readFile(options.artifact));
  if (decoder.decode(cliBytes.subarray(0, 8)) !== "DINOSNAP") {
    throw new Error("CLI artifact magic must be DINOSNAP");
  }
  const cliSha256 = artifactSha256(cliBytes);
  const echoBytes = new Uint8Array(await readFile(options.echo));

  const corrupt = new Uint8Array(cliBytes);
  corrupt[corrupt.length - 1] = (corrupt[corrupt.length - 1] ?? 0) ^ 0xff;
  const foreign = encoder.encode("not a dinoe snapshot artifact" + "x".repeat(64));
  const invalidRestore = {
    corruptMessage: await restoreErrorMessage(corrupt),
    foreignMessage: await restoreErrorMessage(foreign),
  };

  const restoreDurationsMs: number[] = [];
  const snapshotDurationsMs: number[] = [];
  let restoredSnapshotByteEqual = true;
  let restoredSnapshotBytes = 0;
  let restoredSnapshotSha256 = "";
  for (let i = 0; i < TIMING_RUNS; i += 1) {
    const restoreStart = process.hrtime.bigint();
    const restored = await Sandbox.restore(cliBytes);
    restoreDurationsMs.push(elapsedMs(restoreStart));
    try {
      const snapshotStart = process.hrtime.bigint();
      const snapshot = restored.snapshot();
      snapshotDurationsMs.push(elapsedMs(snapshotStart));
      restoredSnapshotBytes = snapshot.length;
      restoredSnapshotSha256 = artifactSha256(snapshot);
      if (!sameBytes(snapshot, cliBytes)) restoredSnapshotByteEqual = false;
    } finally {
      restored.close();
    }
  }

  const nonTtyOriginal = await Sandbox.builder()
    .program(echoBytes)
    .programName("/bin/echo")
    .stdin("hello\n")
    .create();
  let nonTtySnapshot: Uint8Array;
  try {
    nonTtySnapshot = nonTtyOriginal.snapshot();
    await writeFile(options.outNonttyArtifact, nonTtySnapshot);
  } finally {
    nonTtyOriginal.close();
  }
  let nonTtyRestoreByteEqual = false;
  let nonTtyResnapshotByteEqual = false;
  let nonTtyStatus = "";
  let nonTtyExitCode: number | null = null;
  let nonTtyStdout = "";
  let nonTtyStderr = "";
  const nonTtyRestored = await Sandbox.restore(nonTtySnapshot);
  try {
    const resnapshot = nonTtyRestored.snapshot();
    nonTtyRestoreByteEqual = sameBytes(resnapshot, nonTtySnapshot);
    const second = await Sandbox.restore(resnapshot);
    try {
      nonTtyResnapshotByteEqual = sameBytes(second.snapshot(), resnapshot);
    } finally {
      second.close();
    }
    const result = await nonTtyRestored.run();
    nonTtyStatus = result.status;
    nonTtyExitCode = result.status === "exited" ? result.exitCode : null;
    nonTtyStdout = decoder.decode(result.stdout);
    nonTtyStderr = decoder.decode(result.stderr);
  } finally {
    nonTtyRestored.close();
  }

  const main = await Sandbox.restore(cliBytes);
  let forkDurationsMs: number[] = [];
  let forkBaselineByteEqual = false;
  let forkIndependent = false;
  let branchA: TtyResult = { status: "", exitCode: null, output: "" };
  let branchB: TtyResult = { status: "", exitCode: null, output: "" };
  let branchAExit: TtyResult = { status: "", exitCode: null, output: "" };
  let branchBExit: TtyResult = { status: "", exitCode: null, output: "" };
  let ttyResult: TtyResult = { status: "", exitCode: null, output: "" };
  let finalBytes: Uint8Array;
  try {
    let forkA: Sandbox | undefined;
    let forkB: Sandbox | undefined;
    try {
      const forkStartA = process.hrtime.bigint();
      forkA = main.fork();
      forkDurationsMs.push(elapsedMs(forkStartA));
      const forkStartB = process.hrtime.bigint();
      forkB = main.fork();
      forkDurationsMs.push(elapsedMs(forkStartB));
      const baselineA = forkA.snapshot();
      const baselineB = forkB.snapshot();
      forkBaselineByteEqual =
        sameBytes(baselineA, cliBytes) && sameBytes(baselineB, cliBytes);
      branchA = driveTty(forkA, "fork-a\n");
      branchB = driveTty(forkB, "fork-b\n");
      branchAExit = driveTty(forkA, "exit\n");
      branchBExit = driveTty(forkB, "exit\n");
      forkIndependent =
        branchA.status === "pty_wait" &&
        branchB.status === "pty_wait" &&
        branchA.output.includes("line:fork-a") &&
        !branchA.output.includes("line:fork-b") &&
        branchB.output.includes("line:fork-b") &&
        !branchB.output.includes("line:fork-a") &&
        branchAExit.status === "exited" &&
        branchAExit.exitCode === 0 &&
        branchBExit.status === "exited" &&
        branchBExit.exitCode === 0;
    } finally {
      forkA?.close();
      forkB?.close();
    }
    ttyResult = driveTty(main, "ts-ok\n");
    finalBytes = main.snapshot();
    await writeFile(options.outArtifact, finalBytes);
  } finally {
    main.close();
  }

  const results = {
    cliArtifact: { bytes: cliBytes.length, sha256: cliSha256 },
    restoreDurationsMs,
    snapshotDurationsMs,
    restoredSnapshotByteEqual,
    restoredSnapshotBytes,
    restoredSnapshotSha256,
    forkDurationsMs,
    forkBaselineByteEqual,
    forkIndependent,
    tty: {
      input: "ts-ok\n",
      status: ttyResult.status,
      exitCode: ttyResult.exitCode,
      output: ttyResult.output,
    },
    forks: {
      baselineByteEqual: forkBaselineByteEqual,
      independent: forkIndependent,
      a: {
        input: "fork-a\n",
        status: branchA.status,
        exitCode: branchA.exitCode,
        output: branchA.output,
        exit: {
          input: "exit\n",
          status: branchAExit.status,
          exitCode: branchAExit.exitCode,
          output: branchAExit.output,
        },
      },
      b: {
        input: "fork-b\n",
        status: branchB.status,
        exitCode: branchB.exitCode,
        output: branchB.output,
        exit: {
          input: "exit\n",
          status: branchBExit.status,
          exitCode: branchBExit.exitCode,
          output: branchBExit.output,
        },
      },
    },
    nonTty: {
      stdin: "hello\n",
      artifact: {
        bytes: nonTtySnapshot.length,
        sha256: artifactSha256(nonTtySnapshot),
      },
      restoreByteEqual: nonTtyRestoreByteEqual,
      resnapshotByteEqual: nonTtyResnapshotByteEqual,
      status: nonTtyStatus,
      exitCode: nonTtyExitCode,
      stdout: nonTtyStdout,
      stderr: nonTtyStderr,
    },
    finalArtifact: {
      bytes: finalBytes.length,
      sha256: artifactSha256(finalBytes),
    },
    invalidRestore,
  };
  await writeFile(options.out, JSON.stringify(results, null, 2) + "\n", "utf8");
}

try {
  await run();
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
}
