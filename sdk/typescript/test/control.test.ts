import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import {
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { DEFAULT_SEED, DinoeError } from "../src/index";
import { LocalSandboxStore } from "../src/control";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const fixtures = resolve(repoRoot, "guest/fixtures");
const decoder = new TextDecoder();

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

async function guest(name: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(resolve(fixtures, `${name}.elf`)));
}

async function tempDir(tag: string): Promise<string> {
  return mkdtemp(join(tmpdir(), `dinoe-sdk-control-${tag}-`));
}

async function makeRootfs(temp: string): Promise<string> {
  const root = join(temp, "rootfs");
  await mkdir(join(root, "bin"), { recursive: true });
  await mkdir(join(root, "etc"), { recursive: true });
  await mkdir(join(root, "var/empty"), { recursive: true });
  await copyFile(resolve(fixtures, "echo.elf"), join(root, "bin/echo"));
  await copyFile(resolve(fixtures, "persist.elf"), join(root, "bin/persist"));
  await copyFile(resolve(fixtures, "abi.elf"), join(root, "bin/abi"));
  await copyFile(resolve(fixtures, "exit_code.elf"), join(root, "bin/fail"));
  await copyFile(resolve(fixtures, "meta.elf"), join(root, "bin/meta"));
  await writeFile(join(root, "etc/motd"), "sdk-motd\n");
  await symlink("echo", join(root, "bin/echo-link"));
  return root;
}

function outText(result: { stdout: Uint8Array }): string {
  return decoder.decode(result.stdout);
}

describe("LocalSandboxStore control plane", () => {
  test("create/exec/snap/fork/ls/rm lifecycle matches CLI store format", async () => {
    const temp = await tempDir("lifecycle");
    try {
      const store = new LocalSandboxStore(join(temp, "store"));
      const root = await makeRootfs(temp);
      expect(await store.ls()).toEqual([]);

      const info = await store.create("dev", {
        rootfs: root,
        files: { "/etc/extra": "extra" },
        dirs: ["/var/second"],
        symlinks: { "/etc/link": "motd" },
        seed: "7",
      });
      expect(info).toEqual({ name: "dev", seed: "7", snapshots: [] });
      const dir = join(temp, "store", "sandboxes", "dev");
      expect(decoder.decode(await readFile(join(dir, "meta.json")))).toBe(
        '{"format":1,"name":"dev","seed":"7"}',
      );
      expect((await stat(join(dir, "fs.dinoefs"))).isFile()).toBe(true);
      expect((await stat(join(dir, "snapshots"))).isDirectory()).toBe(true);
      expect((await readdir(join(temp, "store", "sandboxes"))).sort()).toEqual(["dev"]);

      await expect(store.create("dev", { rootfs: root })).rejects.toThrow("already exists");
      for (const bad of ["Bad", "bad.name", "../bad", "a/b", "", "a".repeat(65)]) {
        await expect(store.create(bad)).rejects.toBeInstanceOf(DinoeError);
        await expect(store.create(bad)).rejects.toThrow("invalid sandbox name");
      }
      await expect(
        store.create("empty", { files: { "/big": new Uint8Array(8 * 1024 * 1024 + 1) } }),
      ).rejects.toThrow("limit exceeded");
      expect(await store.ls()).toHaveLength(1);

      const echo = await store.exec("dev", "/bin/echo", { stdin: "hi\n" });
      expect(echo.status).toBe("exited");
      expect(echo.exitCode).toBe(0);
      expect(outText(echo)).toBe("echo:hi\n");
      expect(echo.stderr.length).toBe(0);
      expect(echo.unsupportedSyscalls).toEqual([]);

      const echoLink = await store.exec("dev", "/bin/echo-link", { stdin: "link\n" });
      expect(outText(echoLink)).toBe("echo:link\n");

      const first = await store.exec("dev", "/bin/persist");
      expect(first.status).toBe("exited");
      expect(outText(first)).toBe("count=0\n");
      const second = await store.exec("dev", "/bin/persist");
      expect(outText(second)).toBe("count=1\n");

      const abi = await store.exec("dev", "/bin/abi", {
        args: ["--arg"],
        env: { DINOE_TEST: "sdk-env" },
        stdin: "abcde",
        seed: "9",
      });
      expect(abi.status).toBe("exited");
      const abiOut = outText(abi);
      expect(abiOut).toContain("argv0=/bin/abi\n");
      expect(abiOut).toContain("argv1=--arg\n");
      expect(abiOut).toContain("env=DINOE_TEST=sdk-env\n");
      expect(abiOut).toContain("motd=sdk-motd\n");
      expect(abi.unsupportedSyscalls).toEqual([999]);

      await expect(store.exec("dev", "/no/such/program")).rejects.toThrow("guest program");
      const third = await store.exec("dev", "/bin/persist");
      expect(outText(third)).toBe("count=2\n");

      const failed = await store.exec("dev", "/bin/fail", { args: ["300"] });
      expect(failed.status).toBe("exited");
      expect(failed.exitCode).toBe(44);
      expect(outText(failed)).toBe("bye\n");
      expect(decoder.decode(failed.stderr)).toBe("err\n");

      // Snapshot after count=2 (counter file is 3), then fork/current branches.
      const snap = await store.snap("dev", "clean");
      expect(snap.snapshots).toEqual(["clean"]);
      await expect(store.snap("dev", "clean")).rejects.toThrow("already exists");
      await expect(store.snap("dev", "Bad.Snap")).rejects.toThrow("invalid snapshot name");
      expect(await store.snapshots("dev")).toEqual(["clean"]);

      const devNext = await store.exec("dev", "/bin/persist");
      expect(outText(devNext)).toBe("count=3\n");

      const copy = await store.fork("dev", "copy", { snapshot: "clean" });
      expect(copy).toEqual({ name: "copy", seed: "7", snapshots: [] });
      expect(outText(await store.exec("copy", "/bin/persist"))).toBe("count=3\n");
      expect(outText(await store.exec("copy", "/bin/persist"))).toBe("count=4\n");
      expect(outText(await store.exec("dev", "/bin/persist"))).toBe("count=4\n");

      const copy2 = await store.fork("dev", "copy2");
      expect(copy2.snapshots).toEqual([]);
      expect(outText(await store.exec("copy2", "/bin/persist"))).toBe("count=5\n");
      await expect(store.fork("dev", "copy")).rejects.toThrow("already exists");
      await expect(store.fork("dev", "nope", { snapshot: "missing" })).rejects.toThrow(
        "not found",
      );
      await expect(store.fork("missing", "nope")).rejects.toThrow("not found");
      await expect(store.fork("dev", "Bad Name")).rejects.toThrow("invalid sandbox name");

      const listed = await store.ls();
      expect(listed.map((item) => item.name)).toEqual(["copy", "copy2", "dev"]);
      expect(listed.find((item) => item.name === "dev")?.snapshots).toEqual(["clean"]);

      await store.rm("copy2");
      await expect(store.rm("copy2")).rejects.toThrow("not found");
      await store.rm("dev");
      expect(await store.ls()).toMatchObject([{ name: "copy", seed: "7", snapshots: [] }]);
      await expect(store.snapshots("dev")).rejects.toThrow("not found");
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

  test("default seed, inline files/dirs/symlinks, small step limit and snapshots list", async () => {
    const temp = await tempDir("inline");
    try {
      const store = new LocalSandboxStore(join(temp, "store"));
      const echo = await guest("echo");
      const info = await store.create("inline", {
        files: { "/bin/echo": echo, "/etc/msg": "hello" },
        dirs: ["/var/empty"],
        symlinks: { "/bin/e": "echo" },
      });
      expect(info).toEqual({
        name: "inline",
        seed: DEFAULT_SEED.toString(),
        snapshots: [],
      });
      const result = await store.exec("inline", "/bin/e", { stdin: "via-inline\n" });
      expect(result.status).toBe("exited");
      expect(outText(result)).toBe("echo:via-inline\n");
      expect(await store.snapshots("inline")).toEqual([]);

      const persist = await guest("persist");
      const limitedStore = new LocalSandboxStore(join(temp, "store2"));
      await limitedStore.create("limited", {
        files: { "/bin/persist": persist },
        seed: 42n,
      });
      const limited = await limitedStore.exec("limited", "/bin/persist", {
        maxSteps: 20,
      });
      expect(limited.status).toBe("step_limit");
      const next = await limitedStore.exec("limited", "/bin/persist");
      expect(next.status).toBe("exited");
      expect(Number(outText(next).match(/count=(\d+)/)?.[1])).toBeLessThanOrEqual(1);
      await limitedStore.snap("limited", "s1");
      expect((await limitedStore.ls())[0]?.seed).toBe("42");
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

  test("rootfs limits and non-regular/unsupported paths are rejected", async () => {
    const temp = await tempDir("rootfs");
    try {
      const store = new LocalSandboxStore(join(temp, "store"));
      const root = join(temp, "root");
      await mkdir(join(root, "bin"), { recursive: true });
      await writeFile(join(root, "bin/echo"), await guest("echo"));
      await writeFile(join(root, "big"), new Uint8Array(8 * 1024 * 1024 + 1));
      await expect(store.create("big", { rootfs: root })).rejects.toThrow("limit exceeded");
      await rm(join(root, "big"));
      const info = await store.create("ok", { rootfs: root });
      expect(info.name).toBe("ok");
      await expect(store.create("missing", { rootfs: join(temp, "nope") })).rejects.toBeInstanceOf(
        DinoeError,
      );
      const file = join(temp, "file");
      await writeFile(file, "x");
      await expect(store.create("file-root", { rootfs: file })).rejects.toThrow(
        "not a directory",
      );
      await expect(
        store.exec("ok", "/bin/echo", { env: { "BAD=KEY": "x" } }),
      ).rejects.toBeInstanceOf(DinoeError);
      await expect(
        store.exec("ok", "/bin/echo", { maxSteps: -1 }),
      ).rejects.toBeInstanceOf(DinoeError);
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

  test("corrupt manifests, images, snapshots and store entries are rejected", async () => {
    const temp = await tempDir("corrupt");
    try {
      const store = new LocalSandboxStore(join(temp, "store"));
      const root = await makeRootfs(temp);
      await store.create("dev", { rootfs: root, seed: "42" });
      const dir = join(temp, "store", "sandboxes", "dev");
      const metaPath = join(dir, "meta.json");
      const imagePath = join(dir, "fs.dinoefs");
      const originalMeta = await readFile(metaPath);
      const originalImage = await readFile(imagePath);

      for (const bad of [
        "not json",
        '{"format":2,"name":"dev","seed":"42"}',
        '{"format":1,"name":"other","seed":"42"}',
        '{"format":1,"name":"dev","seed":"042"}',
        '{"format":1,"name":"dev","seed":"-1"}',
        '{"format":1,"name":"dev","seed":"18446744073709551616"}',
        '{"format":1,"name":"dev","seed":"abc"}',
        '{"format":1,"name":"dev","seed":"42","extra":1}',
        '{"format":1,"name":"dev"}',
        "",
      ]) {
        await writeFile(metaPath, bad);
        await expect(store.ls()).rejects.toThrow("invalid sandbox manifest");
        await expect(store.exec("dev", "/bin/echo")).rejects.toThrow(
          "invalid sandbox manifest",
        );
      }
      await writeFile(metaPath, originalMeta);

      const badImage = new Uint8Array(originalImage);
      const badImageLast = badImage.length - 1;
      badImage[badImageLast] = (badImage[badImageLast] ?? 0) ^ 0xff;
      await writeFile(imagePath, badImage);
      await expect(store.exec("dev", "/bin/echo")).rejects.toThrow("invalid filesystem image");
      await expect(store.snap("dev", "s")).rejects.toThrow("invalid filesystem image");
      await writeFile(imagePath, originalImage);

      await store.snap("dev", "good");
      await expect(store.snap("dev", "good")).rejects.toThrow("already exists");
      const snapPath = join(dir, "snapshots", "good.dinoefs");
      const snap = new Uint8Array(await readFile(snapPath));
      const snapLast = snap.length - 1;
      snap[snapLast] = (snap[snapLast] ?? 0) ^ 0xff;
      await writeFile(snapPath, snap);
      await expect(store.fork("dev", "copy", { snapshot: "good" })).rejects.toThrow(
        "invalid filesystem image",
      );

      // Temp directories are ignored, unexpected entries are reported.
      await mkdir(join(temp, "store", "sandboxes", ".tmp-123"));
      expect(await store.ls()).toHaveLength(1);
      await mkdir(join(temp, "store", "sandboxes", "Bad Name"));
      await expect(store.ls()).rejects.toThrow("corrupt store");
      await rm(join(temp, "store", "sandboxes", "Bad Name"), { recursive: true });
      await writeFile(join(dir, "snapshots", "unexpected.txt"), "x");
      await expect(store.snapshots("dev")).rejects.toThrow("corrupt store");
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

  test("CLI and SDK share the same on-disk store in both directions", async () => {
    const cli = findCli();
    expect(cli).toBeDefined();
    const run = (storeDir: string, args: string[]) => {
      const result = spawnSync(cli as string, ["--store", storeDir, ...args], {
        encoding: "utf8",
      });
      if (result.error) throw result.error;
      return result;
    };
    const temp = await tempDir("interop");
    try {
      const storeDir = join(temp, "store");
      const root = await makeRootfs(temp);
      const sdk = new LocalSandboxStore(storeDir);

      // CLI create -> SDK exec/snap/fork -> CLI exec/fork/exec.
      let res = run(storeDir, ["create", "cli-dev", "--rootfs", root, "--seed", "42", "--json"]);
      expect(res.status).toBe(0);
      expect(JSON.parse(res.stdout)).toEqual({
        name: "cli-dev",
        seed: "42",
        snapshots: [],
      });
      let runResult = await sdk.exec("cli-dev", "/bin/persist");
      expect(outText(runResult)).toBe("count=0\n");
      await sdk.snap("cli-dev", "s1");
      await sdk.fork("cli-dev", "sdk-copy", { snapshot: "s1" });

      res = run(storeDir, ["exec", "cli-dev", "/bin/persist"]);
      expect(res.status).toBe(0);
      expect(res.stdout).toBe("count=1\n");
      res = run(storeDir, ["fork", "cli-dev", "cli-copy", "--snapshot", "s1", "--json"]);
      expect(res.status).toBe(0);
      expect(JSON.parse(res.stdout).name).toBe("cli-copy");
      res = run(storeDir, ["exec", "cli-copy", "/bin/persist"]);
      expect(res.status).toBe(0);
      expect(res.stdout).toBe("count=1\n");
      runResult = await sdk.exec("sdk-copy", "/bin/persist");
      expect(outText(runResult)).toBe("count=1\n");
      res = run(storeDir, ["exec", "cli-copy", "/bin/persist"]);
      expect(res.status).toBe(0);
      expect(res.stdout).toBe("count=2\n");

      // SDK create -> CLI exec/fork -> SDK exec, with exact shared manifest bytes.
      await sdk.create("sdk-dev", { rootfs: root, seed: "1234605616436508552" });
      const meta = await readFile(join(storeDir, "sandboxes", "sdk-dev", "meta.json"), "utf8");
      expect(meta).toBe('{"format":1,"name":"sdk-dev","seed":"1234605616436508552"}');
      res = run(storeDir, ["exec", "sdk-dev", "/bin/persist"]);
      expect(res.status).toBe(0);
      expect(res.stdout).toBe("count=0\n");
      runResult = await sdk.exec("sdk-dev", "/bin/persist");
      expect(outText(runResult)).toBe("count=1\n");
      await sdk.snap("sdk-dev", "after-cli");
      res = run(storeDir, ["snap", "sdk-dev", "--list", "--json"]);
      expect(res.status).toBe(0);
      expect(res.stdout).toContain("after-cli");
      res = run(storeDir, ["fork", "sdk-dev", "cli-of-sdk", "--snapshot", "after-cli", "--json"]);
      expect(res.status).toBe(0);
      runResult = await sdk.exec("cli-of-sdk", "/bin/persist");
      expect(outText(runResult)).toBe("count=2\n");

      // Metadata and hardlink syscalls persist through the shared v2 image
      // format in both CLI and SDK directions.
      await sdk.create("meta-sdk", { rootfs: root, seed: "5" });
      let metaOut = await sdk.exec("meta-sdk", "/bin/meta");
      expect(outText(metaOut)).toContain("symlink-link-ok=1 lstat-mode=120777");
      metaOut = await sdk.exec("meta-sdk", "/bin/meta", { args: ["verify"] });
      expect(outText(metaOut)).toBe("verify-ok=1\n");
      res = run(storeDir, ["exec", "meta-sdk", "/bin/meta", "verify"]);
      expect(res.status).toBe(0);
      expect(res.stdout).toBe("verify-ok=1\n");
      res = run(storeDir, ["create", "meta-cli", "--rootfs", root, "--seed", "5", "--json"]);
      expect(res.status).toBe(0);
      res = run(storeDir, ["exec", "meta-cli", "/bin/meta"]);
      expect(res.status).toBe(0);
      expect(res.stdout).toContain("symlink-link-ok=1 lstat-mode=120777");
      metaOut = await sdk.exec("meta-cli", "/bin/meta", { args: ["verify"] });
      expect(outText(metaOut)).toBe("verify-ok=1\n");

      res = run(storeDir, ["ls", "--json"]);
      expect(res.status).toBe(0);
      expect(JSON.parse(res.stdout).map((entry: { name: string }) => entry.name).sort()).toEqual([
        "cli-copy",
        "cli-dev",
        "cli-of-sdk",
        "meta-cli",
        "meta-sdk",
        "sdk-copy",
        "sdk-dev",
      ]);
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

  test("symlinked sandboxes and snapshots directories are never followed", async () => {
    const temp = await tempDir("symlink-dirs");
    try {
      const store = new LocalSandboxStore(join(temp, "store"));
      const root = await makeRootfs(temp);
      await store.create("dev", { rootfs: root, seed: "1" });

      const outsideSnaps = join(temp, "outside-snaps");
      await mkdir(outsideSnaps);
      const snapshots = join(temp, "store", "sandboxes", "dev", "snapshots");
      await rm(snapshots, { recursive: true, force: true });
      await symlink(outsideSnaps, snapshots);
      await expect(store.snapshots("dev")).rejects.toThrow("not a real directory");
      await expect(store.ls()).rejects.toThrow("not a real directory");
      await expect(store.snap("dev", "s")).rejects.toThrow("not a real directory");
      await expect(store.fork("dev", "copy", { snapshot: "s" })).rejects.toThrow(
        "not a real directory",
      );
      expect(await readdir(outsideSnaps)).toEqual([]);
      await rm(snapshots);
      await mkdir(snapshots);

      // Symlinked sandboxes/ directory is rejected, not populated.
      const temp2 = await tempDir("symlink-sandboxes");
      try {
        await mkdir(join(temp2, "store"));
        const outsideSandboxes = join(temp2, "outside-sandboxes");
        await mkdir(outsideSandboxes);
        await symlink(outsideSandboxes, join(temp2, "store", "sandboxes"));
        const store2 = new LocalSandboxStore(join(temp2, "store"));
        await expect(store2.ls()).rejects.toThrow("not a real directory");
        await expect(store2.create("x", { files: { "/a": "x" } })).rejects.toThrow(
          "not a real directory",
        );
        await expect(store2.rm("x")).rejects.toThrow("not a real directory");
        await expect(store2.exec("x", "/bin/echo")).rejects.toThrow("not a real directory");
        expect(await readdir(outsideSandboxes)).toEqual([]);
      } finally {
        await rm(temp2, { recursive: true, force: true });
      }
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });
});
