import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  DinoeError,
  SNAPSHOT_ARTIFACT_FORMAT,
  SNAPSHOT_VERSION,
  Sandbox,
} from "../src/index";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const fixtures = resolve(repoRoot, "guest/fixtures");
const decoder = new TextDecoder();
const encoder = new TextEncoder();

async function guest(name: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(resolve(fixtures, `${name}.elf`)));
}

function findCli(): string | undefined {
  const candidates = [
    process.env.DINOE_BIN,
    resolve(repoRoot, "target/release/dinoe"),
    resolve(repoRoot, "target/debug/dinoe"),
  ];
  return candidates.find((candidate): candidate is string =>
    candidate !== undefined && existsSync(candidate),
  );
}

async function tempDir(tag: string): Promise<string> {
  return mkdtemp(join(tmpdir(), `dinoe-sdk-snapshot-${tag}-`));
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
}

function runTtyUntilBlocked(sandbox: Sandbox): { status: string; output: Uint8Array } {
  const chunks: Uint8Array[] = [];
  for (;;) {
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
      return { status: result.status, output };
    }
  }
}

describe("Dinoe snapshot artifacts over TypeScript/WASM", () => {
  test("snapshot and restore roundtrip non-tty state byte-deterministically", async () => {
    expect(SNAPSHOT_ARTIFACT_FORMAT).toBe(1);
    expect(SNAPSHOT_VERSION).toBe(17);
    const echo = await guest("echo");
    const original = await Sandbox.builder().program(echo).stdin("hello\n").create();
    try {
      const bytes = original.snapshot();
      expect(decoder.decode(bytes.subarray(0, 8))).toBe("DINOSNAP");
      const restored = await Sandbox.restore(bytes);
      try {
        expect(sameBytes(restored.snapshot(), bytes)).toBe(true);
        const forked = restored.fork();
        try {
          expect(sameBytes(forked.snapshot(), bytes)).toBe(true);
          forked.replaceStdin("fork\n");
          const originalResult = await original.run();
          const restoredResult = await restored.run();
          const forkResult = await forked.run();
          for (const [result, expected] of [
            [originalResult, "echo:hello\n"],
            [restoredResult, "echo:hello\n"],
            [forkResult, "echo:fork\n"],
          ] as const) {
            expect(result.status).toBe("exited");
            expect(result.exitCode).toBe(0);
            expect(decoder.decode(result.stdout)).toBe(expected);
          }
        } finally {
          forked.close();
        }
        // Restored non-tty sandbox rejects terminal operations.
        expect(() => restored.ttyWrite("x")).toThrow(/terminal/);
        expect(() => restored.ttyRead()).toThrow(/terminal/);
        expect(() => restored.ttyCloseInput()).toThrow(/terminal/);
        expect(() => restored.ttyResize(24, 80)).toThrow(/terminal/);
      } finally {
        restored.close();
      }
    } finally {
      original.close();
    }
  });

  test("restored tty sandbox resumes termios bindings and independent forks", async () => {
    const tool = await guest("ptytool");
    const original = await Sandbox.builder()
      .program(tool)
      .programName("/bin/ptytool")
      .arg("host")
      .attachTty(24, 80)
      .create();
    try {
      let step = runTtyUntilBlocked(original);
      expect(step.status).toBe("pty_wait");
      expect(decoder.decode(step.output)).toBe("ready tty=1 rows=24 cols=80\r\n> ");
      expect(original.ttyWrite("hello\n")).toBe(6);
      step = runTtyUntilBlocked(original);
      expect(step.status).toBe("pty_wait");
      expect(decoder.decode(step.output)).toBe("hello\r\nline:hello\r\n> ");

      const bytes = original.snapshot();
      const restored = await Sandbox.restore(bytes);
      try {
        expect(sameBytes(restored.snapshot(), bytes)).toBe(true);

        // Both original and restored continue from the same terminal state.
        expect(original.ttyWrite("same\n")).toBe(5);
        expect(restored.ttyWrite("same\n")).toBe(5);
        const originalNext = runTtyUntilBlocked(original);
        const restoredNext = runTtyUntilBlocked(restored);
        expect(originalNext.status).toBe("pty_wait");
        expect(restoredNext.status).toBe("pty_wait");
        expect(decoder.decode(restoredNext.output)).toBe(
          decoder.decode(originalNext.output),
        );
        expect(decoder.decode(restoredNext.output)).toBe("same\r\nline:same\r\n> ");

        // Forks of the restored sandbox receive independent inputs and output.
        const forkA = restored.fork();
        const forkB = restored.fork();
        try {
          const baseline = restored.snapshot();
          expect(sameBytes(forkA.snapshot(), baseline)).toBe(true);
          expect(sameBytes(forkB.snapshot(), baseline)).toBe(true);
          expect(forkA.ttyWrite("alpha\n")).toBe(6);
          expect(forkB.ttyWrite("beta\n")).toBe(5);
          const outA = runTtyUntilBlocked(forkA);
          const outB = runTtyUntilBlocked(forkB);
          expect(outA.status).toBe("pty_wait");
          expect(outB.status).toBe("pty_wait");
          const textA = decoder.decode(outA.output);
          const textB = decoder.decode(outB.output);
          expect(textA).toContain("line:alpha");
          expect(textA).not.toContain("line:beta");
          expect(textB).toContain("line:beta");
          expect(textB).not.toContain("line:alpha");
          // The parent restored state remains unaffected by fork activity.
          expect(restored.ttyWrite("parent\n")).toBe(7);
          expect(decoder.decode(runTtyUntilBlocked(restored).output)).toContain("line:parent");
        } finally {
          forkA.close();
          forkB.close();
        }

        // The original can still exit normally after the snapshot was taken.
        expect(original.ttyWrite("exit\n")).toBe(5);
        const originalExit = runTtyUntilBlocked(original);
        expect(originalExit.status).toBe("exited");
        expect(decoder.decode(originalExit.output)).toContain("exit\r\n");
      } finally {
        restored.close();
      }
    } finally {
      original.close();
    }
  });

  test("snapshot rejects live network state and restore rejects malformed artifacts", async () => {
    const netwait = await guest("netwait");
    const net = await Sandbox.builder()
      .program(netwait)
      .allowTcp("127.0.0.1", 8080)
      .create();
    try {
      const result = await net.run();
      expect(result.status).toBe("network_wait");
      expect(() => net.snapshot()).toThrow(/live network|snapshot/);
    } finally {
      net.close();
    }

    const echo = await guest("echo");
    const seed = await Sandbox.builder().program(echo).stdin("ok\n").create();
    let valid: Uint8Array;
    try {
      valid = seed.snapshot();
    } finally {
      seed.close();
    }
    expect(decoder.decode(valid.subarray(0, 8))).toBe("DINOSNAP");

    const corrupt = valid.slice();
    const last = corrupt.length - 1;
    corrupt[last] = (corrupt[last] ?? 0) ^ 0xff;
    const truncated = valid.slice(0, valid.length - 1);
    const foreign = encoder.encode("not a dinoe snapshot artifact");
    for (const bad of [corrupt, truncated, foreign, new Uint8Array(0)]) {
      await expect(Sandbox.restore(bad)).rejects.toBeInstanceOf(DinoeError);
    }
    await expect(Sandbox.restore(truncated)).rejects.toThrow(/truncated/);

    // Failed restores leave the engine usable for a later valid restore,
    // including ArrayBuffer inputs.
    const arrayBuffer = valid.buffer.slice(
      valid.byteOffset,
      valid.byteOffset + valid.byteLength,
    ) as ArrayBuffer;
    const restored = await Sandbox.restore(arrayBuffer);
    try {
      expect(sameBytes(restored.snapshot(), valid)).toBe(true);
      const result = await restored.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(result.stdout)).toBe("echo:ok\n");
    } finally {
      restored.close();
    }
  });

  test("cross-language CLI artifact restores and re-encodes byte-identically", async () => {
    const cli = findCli();
    if (cli === undefined) {
      console.warn("skipping cross-language CLI snapshot test: dinoe binary not found");
      return;
    }
    const temp = await tempDir("cli");
    try {
      const root = join(temp, "rootfs");
      await mkdir(join(root, "bin"), { recursive: true });
      await copyFile(resolve(fixtures, "ptytool.elf"), join(root, "bin/sh"));
      await chmod(join(root, "bin/sh"), 0o755);
      const store = join(temp, "store");
      const run = (args: string[], input = "") => {
        const result = spawnSync(cli, ["--store", store, ...args], {
          encoding: "utf8",
          input,
        });
        if (result.error) throw result.error;
        return result;
      };

      let res = run(["create", "box", "--rootfs", root, "--json"]);
      expect(res.status, res.stderr).toBe(0);
      res = run(["shell", "box"], "cli\n\x1d");
      expect(res.status, res.stderr).toBe(0);
      expect(res.stdout).toContain("line:cli");

      const cliArtifactPath = join(temp, "cli.dinoesnap");
      res = run(["snapshot", "export", "box", cliArtifactPath, "--json"]);
      expect(res.status, res.stderr).toBe(0);
      const artifactBytes = new Uint8Array(await readFile(cliArtifactPath));
      expect(decoder.decode(artifactBytes.subarray(0, 8))).toBe("DINOSNAP");

      const restored = await Sandbox.restore(artifactBytes);
      let finalBytes: Uint8Array;
      try {
        expect(sameBytes(restored.snapshot(), artifactBytes)).toBe(true);
        expect(restored.ttyWrite("ts\nexit\n")).toBe(8);
        const result = await restored.run();
        expect(result.status).toBe("exited");
        expect(result.exitCode).toBe(0);
        let output = decoder.decode(result.stdout);
        for (;;) {
          const chunk = restored.ttyRead();
          if (chunk.length === 0) break;
          output += decoder.decode(chunk);
        }
        expect(output).toContain("line:ts");
        finalBytes = restored.snapshot();
      } finally {
        restored.close();
      }

      const finalPath = join(temp, "final.dinoesnap");
      await writeFile(finalPath, finalBytes);

      // The final TS artifact is accepted by the CLI import and restore paths.
      res = run(["snapshot", "import", finalPath, "imported", "--json"]);
      expect(res.status, res.stderr).toBe(0);
      expect(JSON.parse(res.stdout).name).toBe("imported");
      res = run(["snapshot", "restore", finalPath]);
      expect(res.status, res.stderr).toBe(0);
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });
});
