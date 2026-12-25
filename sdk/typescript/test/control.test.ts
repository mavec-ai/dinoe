import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  chmod,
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
import { gzipSync } from "node:zlib";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { DEFAULT_LIMITS, DEFAULT_SEED, DinoeError, FilesystemImage } from "../src/index";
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
  for (const tool of ["echo", "persist", "abi", "fail", "meta"]) {
    await chmod(join(root, "bin", tool), 0o755);
  }
  await chmod(join(root, "etc/motd"), 0o644);
  await chmod(join(root, "etc"), 0o755);
  await chmod(join(root, "var/empty"), 0o755);
  return root;
}

function outText(result: { stdout: Uint8Array }): string {
  return decoder.decode(result.stdout);
}

const tarEncoder = new TextEncoder();

interface TarEntrySpec {
  path: string;
  data?: string | Uint8Array;
  type?: string;
  mode?: number;
  uid?: number;
  gid?: number;
  mtime?: number;
  linkname?: string;
}

function makeTar(entries: TarEntrySpec[]): Uint8Array {
  const chunks: Uint8Array[] = [];
  const put = (header: Uint8Array, offset: number, text: string) => {
    header.set(tarEncoder.encode(text), offset);
  };
  for (const entry of entries) {
    const data =
      typeof entry.data === "string"
        ? tarEncoder.encode(entry.data)
        : (entry.data ?? new Uint8Array(0));
    const header = new Uint8Array(512);
    put(header, 0, entry.path);
    put(header, 100, `${(entry.mode ?? 0o644).toString(8).padStart(7, "0")}\0`);
    put(header, 108, `${(entry.uid ?? 0).toString(8).padStart(7, "0")}\0`);
    put(header, 116, `${(entry.gid ?? 0).toString(8).padStart(7, "0")}\0`);
    put(header, 124, `${data.length.toString(8).padStart(11, "0")}\0`);
    put(header, 136, `${(entry.mtime ?? 1).toString(8).padStart(11, "0")}\0`);
    header.fill(32, 148, 156);
    header[156] = (entry.type ?? "0").charCodeAt(0);
    if (entry.linkname !== undefined) put(header, 157, entry.linkname);
    put(header, 257, "ustar\0");
    put(header, 263, "00");
    let sum = 0;
    for (const byte of header) sum += byte;
    put(header, 148, `${sum.toString(8).padStart(6, "0")}\0 `);
    chunks.push(header);
    if (data.length > 0) {
      chunks.push(data);
      const pad = (512 - (data.length % 512)) % 512;
      if (pad > 0) chunks.push(new Uint8Array(pad));
    }
  }
  chunks.push(new Uint8Array(1024));
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

interface LayoutOptionsForTest {
  architecture?: string;
  layerMediaType?: string;
}

async function putOciBlob(
  layout: string,
  bytes: Uint8Array,
): Promise<{ digest: string; size: number }> {
  const hex = sha256Hex(bytes);
  await mkdir(join(layout, "blobs/sha256"), { recursive: true });
  await writeFile(join(layout, "blobs/sha256", hex), bytes);
  return { digest: `sha256:${hex}`, size: bytes.length };
}

function ociDesc(mediaType: string, digest: string, size: number): Record<string, unknown> {
  return { mediaType, digest, size };
}

async function makeOciLayout(
  layout: string,
  echoBytes: Uint8Array,
  options: LayoutOptionsForTest = {},
): Promise<{ nestedDigest: string }> {
  await mkdir(join(layout, "blobs/sha256"), { recursive: true });
  await writeFile(join(layout, "oci-layout"), '{"imageLayoutVersion":"1.0.0"}');
  const baseTar = makeTar([
    { path: "./", type: "5", mode: 0o755, mtime: 10 },
    { path: "bin/", type: "5", mode: 0o755, mtime: 11 },
    { path: "bin/echo", data: echoBytes, mode: 0o755, mtime: 12 },
    { path: "etc/", type: "5", mode: 0o755, mtime: 13 },
    { path: "etc/base", data: "base\n", mode: 0o640, uid: 10, gid: 20, mtime: 123 },
    { path: "etc/old", data: "old\n", mode: 0o600, mtime: 124 },
    { path: "hard1", data: "hard\n", mode: 0o644, mtime: 125 },
  ]);
  const topTar = makeTar([
    { path: "etc/.wh.old", data: "" },
    { path: "etc/", type: "5", mode: 0o750, uid: 3, gid: 4, mtime: 789 },
    { path: "etc/top", data: "top\n", mode: 0o600, uid: 7, gid: 8, mtime: 456 },
    { path: "hard2", type: "1", linkname: "hard1", mode: 0o600, mtime: 457 },
  ]);
  const baseBlob = gzipSync(baseTar);
  const layerMedia = options.layerMediaType ?? "application/vnd.oci.image.layer.v1.tar";
  const config = {
    architecture: options.architecture ?? "arm64",
    os: "linux",
    rootfs: {
      type: "layers",
      diff_ids: [`sha256:${sha256Hex(baseTar)}`, `sha256:${sha256Hex(topTar)}`],
    },
    config: { Cmd: ["/bin/echo"], Env: ["PATH=/bin"] },
    unknownField: true,
  };
  const configBlob = await putOciBlob(layout, tarEncoder.encode(JSON.stringify(config)));
  const baseOci = await putOciBlob(layout, baseBlob);
  const topOci = await putOciBlob(layout, topTar);
  const manifest = {
    schemaVersion: 2,
    mediaType: "application/vnd.oci.image.manifest.v1+json",
    config: ociDesc("application/vnd.oci.image.config.v1+json", configBlob.digest, configBlob.size),
    layers: [
      ociDesc("application/vnd.oci.image.layer.v1.tar+gzip", baseOci.digest, baseOci.size),
      ociDesc(layerMedia, topOci.digest, topOci.size),
    ],
  };
  const manifestBlob = await putOciBlob(layout, tarEncoder.encode(JSON.stringify(manifest)));
  const arm64 = {
    ...ociDesc("application/vnd.oci.image.manifest.v1+json", manifestBlob.digest, manifestBlob.size),
    platform: { os: "linux", architecture: "arm64", variant: "v8" },
  };
  const wrong = {
    ...ociDesc("application/vnd.oci.image.manifest.v1+json", manifestBlob.digest, manifestBlob.size),
    platform: { os: "linux", architecture: "amd64" },
  };
  const nestedBlob = await putOciBlob(
    layout,
    tarEncoder.encode(JSON.stringify({ schemaVersion: 2, manifests: [wrong, arm64] })),
  );
  const nestedDesc = {
    ...ociDesc("application/vnd.oci.image.index.v1+json", nestedBlob.digest, nestedBlob.size),
    annotations: { "org.opencontainers.image.ref.name": "demo" },
  };
  await writeFile(
    join(layout, "index.json"),
    JSON.stringify({ schemaVersion: 2, manifests: [nestedDesc] }),
  );
  return { nestedDigest: nestedBlob.digest };
}

describe("LocalSandboxStore control plane", () => {
  test("rootfs with standard /dev symlinks and preloaded /dev/null imports", async () => {
    const temp = await tempDir("rootfs-dev-links");
    try {
      const root = await makeRootfs(temp);
      await mkdir(join(root, "dev"), { recursive: true });
      await writeFile(join(root, "dev/null"), "host-null\n");
      await symlink("/proc/self/fd", join(root, "dev/fd"));
      await symlink("/proc/self/fd/0", join(root, "dev/stdin"));
      await symlink("/proc/self/fd/1", join(root, "dev/stdout"));
      await symlink("/proc/self/fd/2", join(root, "dev/stderr"));
      const store = new LocalSandboxStore(join(temp, "store"));
      const info = await store.create("devlinks", { rootfs: root });
      expect(info.name).toBe("devlinks");
      const echo = await store.exec("devlinks", "/bin/echo", { stdin: "ok\n" });
      expect(echo.status).toBe("exited");
      expect(outText(echo)).toBe("echo:ok\n");
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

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
        '{"format":2,"name":"dev","seed":"7","uid":1000,"gid":1000,"groups":[]}',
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
        store.create("empty", { files: { "/big": new Uint8Array(DEFAULT_LIMITS.maxFileBytes + 1) } }),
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
      await writeFile(join(root, "big"), new Uint8Array(DEFAULT_LIMITS.maxFileBytes + 1));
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
      await expect(store.create("empty-root", { rootfs: "" })).rejects.toThrow(
        "cannot inspect rootfs",
      );
      const rootLink = join(temp, "root-link");
      await symlink(root, rootLink);
      for (const linkedRoot of [`${rootLink}/`, join(rootLink, "."), `${rootLink}/./`]) {
        await expect(store.create("linked-root", { rootfs: linkedRoot })).rejects.toThrow(
          "not a directory",
        );
      }
      // Invalid identity overrides must fail without leaking the decoded image handle.
      for (let i = 0; i < 64; i += 1) {
        await expect(store.exec("ok", "/bin/echo", { uid: -1 })).rejects.toBeInstanceOf(DinoeError);
      }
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

      const tooManyGroups = Array.from({ length: 65 }, () => 1).join(",");
      for (const bad of [
        "not json",
        '{"format":3,"name":"dev","seed":"42"}',
        '{"format":2,"name":"dev","seed":"42"}',
        '{"format":2,"name":"dev","seed":"42","uid":1000,"gid":1000,"groups":[],"extra":1}',
        '{"format":2,"name":"dev","seed":"42","uid":-1,"gid":1000,"groups":[]}',
        '{"format":2,"name":"dev","seed":"42","uid":4294967296,"gid":1000,"groups":[]}',
        '{"format":2,"name":"dev","seed":"42","uid":1000.0,"gid":1000,"groups":[]}',
        '{"format":2,"name":"dev","seed":"42","uid":1000,"gid":1000,"groups":[1e2]}',
        '{"format":1.0,"name":"dev","seed":"42"}',
        '{"format":2,"name":"dev","seed":"42","uid":"1","gid":1000,"groups":[]}',
        '{"format":2,"name":"dev","seed":"42","uid":1000,"gid":1000,"groups":"1"}',
        '{"format":2,"name":"dev","seed":"42","uid":1000,"gid":1000,"groups":[-1]}',
        '{"format":2,"name":"dev","seed":"42","uid":1000,"gid":1000,"groups":[4294967295]}',
        '{"format":2,"name":"dev","seed":"42","uid":1000,"gid":1000,"groups":[1,1.5]}',
        `{"format":2,"name":"dev","seed":"42","uid":1000,"gid":1000,"groups":[${tooManyGroups}]}`,
        '{"format":2,"name":"dev","seed":"42","uid":1000,"gid":1000,"groups":[1,2],"uid":1000}',
        '{"format":1,"name":"other","seed":"42"}',
        '{"format":1,"name":"dev","seed":"042"}',
        '{"format":1,"name":"dev","seed":"-1"}',
        '{"format":1,"name":"dev","seed":"18446744073709551616"}',
        '{"format":1,"name":"dev","seed":"abc"}',
        '{"format":1,"name":"dev","seed":"42","extra":1}',
        '{"format":1,"name":"dev"}',
        '"str"',
        "{",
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

  test("OCI local layout import matches CLI byte-for-byte and validates errors", async () => {
    const cli = findCli();
    expect(cli).toBeDefined();
    const run = (storeDir: string, args: string[]) => {
      const result = spawnSync(cli as string, ["--store", storeDir, ...args], {
        encoding: "utf8",
      });
      if (result.error) throw result.error;
      return result;
    };
    const temp = await tempDir("oci");
    try {
      const layout = join(temp, "layout");
      const echo = await guest("echo");
      const { nestedDigest } = await makeOciLayout(layout, echo);
      const extraFile = join(temp, "extra.txt");
      await writeFile(extraFile, "extra");

      const sdkStoreDir = join(temp, "sdk-store");
      const cliStoreDir = join(temp, "cli-store");
      const sdk = new LocalSandboxStore(sdkStoreDir);

      const info = await sdk.create("oci", {
        ociLayout: layout,
        ociRef: "demo",
        files: { "/etc/extra": "extra", "/etc/base": "override" },
        dirs: ["/var/empty"],
        symlinks: { "/etc/extra-link": "base" },
        seed: "7",
      });
      expect(info).toEqual({ name: "oci", seed: "7", snapshots: [] });

      const res = run(cliStoreDir, [
        "create",
        "oci",
        "--oci",
        layout,
        "--oci-ref",
        "demo",
        "--file",
        `/etc/extra=${extraFile}`,
        "--file",
        `/etc/base=${join(temp, "override.txt")}`,
        "--dir",
        "/var/empty",
        "--symlink",
        "/etc/extra-link=base",
        "--seed",
        "7",
        "--json",
      ]);
      // override.txt does not exist yet: first run must fail cleanly with the
      // typed JSON error object (stdout only, no stderr) before touching state.
      expect(res.status).toBe(1);
      expect(res.stderr).toBe("");
      const failure = JSON.parse(res.stdout);
      expect(failure.status).toBe("error");
      expect(failure.error.kind).toBe("not_found");
      expect(failure.error.message).toContain("cannot read --file");
      await writeFile(join(temp, "override.txt"), "override");
      const res2 = run(cliStoreDir, [
        "create",
        "oci",
        "--oci",
        layout,
        "--oci-ref",
        "demo",
        "--file",
        `/etc/extra=${extraFile}`,
        "--file",
        `/etc/base=${join(temp, "override.txt")}`,
        "--dir",
        "/var/empty",
        "--symlink",
        "/etc/extra-link=base",
        "--seed",
        "7",
        "--json",
      ]);
      expect(res2.status).toBe(0);
      expect(JSON.parse(res2.stdout)).toEqual({ name: "oci", seed: "7", snapshots: [] });

      const sdkImage = await readFile(join(sdkStoreDir, "sandboxes/oci/fs.dinoefs"));
      const cliImage = await readFile(join(cliStoreDir, "sandboxes/oci/fs.dinoefs"));
      expect(Buffer.compare(sdkImage, cliImage)).toBe(0);
      const sdkMeta = await readFile(join(sdkStoreDir, "sandboxes/oci/meta.json"));
      const cliMeta = await readFile(join(cliStoreDir, "sandboxes/oci/meta.json"));
      expect(Buffer.compare(sdkMeta, cliMeta)).toBe(0);

      const echoResult = await sdk.exec("oci", "/bin/echo", { stdin: "hi\n" });
      expect(echoResult.status).toBe("exited");
      expect(outText(echoResult)).toBe("echo:hi\n");

      // Digest selection and optional ref absence both work through the SDK.
      await sdk.create("bydigest", { ociLayout: layout, ociRef: nestedDigest });
      const byDigest = await sdk.exec("bydigest", "/bin/echo", { stdin: "d\n" });
      expect(outText(byDigest)).toBe("echo:d\n");
      await sdk.create("noref", { ociLayout: layout });
      const noRef = await sdk.exec("noref", "/bin/echo", { stdin: "n\n" });
      expect(outText(noRef)).toBe("echo:n\n");

      // Option conflicts and ref requirement.
      await expect(
        sdk.create("conflict", { rootfs: temp, ociLayout: layout }),
      ).rejects.toThrow("mutually exclusive");
      await expect(sdk.create("orphan", { ociRef: "demo" })).rejects.toThrow("ociRef requires");
      await expect(
        sdk.create("missingref", { ociLayout: layout, ociRef: "nope" }),
      ).rejects.toThrow("not found");
      await expect(sdk.create("badpath", { ociLayout: join(temp, "missing") })).rejects.toThrow(
        "invalid OCI layout",
      );
      await expect(sdk.create("emptylayout", { ociLayout: "" })).rejects.toThrow(
        "invalid OCI layout",
      );
      const linkedLayout = join(temp, "layout-link");
      await symlink(layout, linkedLayout);
      for (const linked of [`${linkedLayout}/`, join(linkedLayout, "."), `${linkedLayout}/./`]) {
        await expect(
          sdk.create("linkedlayout", { ociLayout: linked }),
        ).rejects.toThrow("not a directory");
      }

      // Config architecture mismatch is rejected.
      const wrongArchLayout = join(temp, "wrong-arch");
      await makeOciLayout(wrongArchLayout, echo, { architecture: "amd64" });
      await expect(
        sdk.create("wrongarch", { ociLayout: wrongArchLayout }),
      ).rejects.toThrow("architecture");
      expect((await sdk.ls()).map((entry) => entry.name).sort()).toEqual([
        "bydigest",
        "noref",
        "oci",
      ]);

      // Unknown layer media type is rejected.
      const badLayerLayout = join(temp, "bad-layer");
      await makeOciLayout(badLayerLayout, echo, {
        layerMediaType: "application/vnd.example.layer",
      });
      await expect(
        sdk.create("badlayer", { ociLayout: badLayerLayout }),
      ).rejects.toThrow("unsupported OCI media type");

      // Corrupted blob digest is rejected and leaves no sandbox behind.
      const corruptLayout = join(temp, "corrupt-layout");
      await makeOciLayout(corruptLayout, echo);
      const blobDir = join(corruptLayout, "blobs/sha256");
      for (const name of await readdir(blobDir)) {
        const bytes = new Uint8Array(await readFile(join(blobDir, name)));
        if (bytes.length > 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
          bytes[0] = 0x1e;
          await writeFile(join(blobDir, name), bytes);
          break;
        }
      }
      await expect(
        sdk.create("corrupt", { ociLayout: corruptLayout }),
      ).rejects.toThrow("digest mismatch");
      expect((await sdk.ls()).some((entry) => entry.name === "corrupt")).toBe(false);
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
      expect(meta).toBe(
        '{"format":2,"name":"sdk-dev","seed":"1234605616436508552","uid":1000,"gid":1000,"groups":[]}',
      );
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
      // format in both CLI and SDK directions (root identity for chown).
      await sdk.create("meta-sdk", { rootfs: root, seed: "5", uid: 0, gid: 0 });
      let metaOut = await sdk.exec("meta-sdk", "/bin/meta");
      expect(outText(metaOut)).toContain("chmod mode=100600 nlink=2 uid=1234 gid=42 size=6");
      expect(outText(metaOut)).toContain("mkdir mode=040755 nlink=2 uid=0 gid=0 size=0");
      metaOut = await sdk.exec("meta-sdk", "/bin/meta", { args: ["verify"] });
      expect(outText(metaOut)).toBe("verify-ok=1\n");
      res = run(storeDir, ["exec", "meta-sdk", "/bin/meta", "verify"]);
      expect(res.status).toBe(0);
      expect(res.stdout).toBe("verify-ok=1\n");
      res = run(storeDir, [
        "create",
        "meta-cli",
        "--rootfs",
        root,
        "--seed",
        "5",
        "--uid",
        "0",
        "--gid",
        "0",
        "--json",
      ]);
      expect(res.status).toBe(0);
      res = run(storeDir, ["exec", "meta-cli", "/bin/meta"]);
      expect(res.status).toBe(0);
      expect(res.stdout).toContain("chmod mode=100600 nlink=2 uid=1234 gid=42 size=6");
      expect(res.stdout).toContain("mkdir mode=040755 nlink=2 uid=0 gid=0 size=0");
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

  test("CLI and SDK create byte-identical rootfs images and identity manifests", async () => {
    const cli = findCli();
    expect(cli).toBeDefined();
    const temp = await tempDir("identity-parity");
    try {
      const root = await makeRootfs(temp);
      await chmod(join(root, "etc"), 0o701);
      const cliStoreDir = join(temp, "cli-store");
      const sdkStoreDir = join(temp, "sdk-store");
      const res = spawnSync(
        cli as string,
        [
          "--store",
          cliStoreDir,
          "create",
          "parity",
          "--rootfs",
          root,
          "--seed",
          "9",
          "--uid",
          "1234",
          "--gid",
          "2345",
          "--group",
          "7",
          "--group",
          "8",
          "--dir",
          "/etc",
          "--dir",
          "/var/extra",
          "--json",
        ],
        { encoding: "utf8" },
      );
      if (res.error) throw res.error;
      expect(res.status, res.stderr).toBe(0);
      const sdk = new LocalSandboxStore(sdkStoreDir);
      await sdk.create("parity", {
        rootfs: root,
        seed: "9",
        uid: 1234,
        gid: 2345,
        groups: [7, 8],
        dirs: ["/etc", "/var/extra"],
      });
      const cliFs = await readFile(join(cliStoreDir, "sandboxes/parity/fs.dinoefs"));
      const sdkFs = await readFile(join(sdkStoreDir, "sandboxes/parity/fs.dinoefs"));
      expect(Buffer.compare(sdkFs, cliFs)).toBe(0);
      const expectedMeta =
        '{"format":2,"name":"parity","seed":"9","uid":1234,"gid":2345,"groups":[7,8]}';
      expect(
        decoder.decode(
          await readFile(join(cliStoreDir, "sandboxes/parity/meta.json")),
        ),
      ).toBe(expectedMeta);
      expect(
        decoder.decode(
          await readFile(join(sdkStoreDir, "sandboxes/parity/meta.json")),
        ),
      ).toBe(expectedMeta);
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

  test("identities persist in manifest v2, override per exec, and host modes are preserved", async () => {
    const temp = await tempDir("identity");
    try {
      const storeDir = join(temp, "store");
      const store = new LocalSandboxStore(storeDir);
      const cred = await guest("cred");
      const info = await store.create("ident", {
        files: { "/bin/cred": cred },
        uid: 1234,
        gid: 2345,
        groups: [7, 8],
        seed: "5",
      });
      expect(info).toEqual({ name: "ident", seed: "5", snapshots: [] });
      const metaPath = join(storeDir, "sandboxes", "ident", "meta.json");
      const manifest =
        '{"format":2,"name":"ident","seed":"5","uid":1234,"gid":2345,"groups":[7,8]}';
      expect(decoder.decode(await readFile(metaPath))).toBe(manifest);

      const first = await store.exec("ident", "/bin/cred");
      expect(outText(first)).toBe(
        "uid=1234 euid=1234 gid=2345 egid=2345\n" +
          "resuid=1234.1234.1234 resgid=2345.2345.2345\n" +
          "groups=2 list=7,8\n" +
          "auxv=1234.1234.2345.2345.0\n",
      );
      const all = await store.exec("ident", "/bin/cred", {
        uid: 0,
        gid: 0,
        groups: [9],
      });
      expect(outText(all)).toBe(
        "uid=0 euid=0 gid=0 egid=0\n" +
          "resuid=0.0.0 resgid=0.0.0\n" +
          "groups=1 list=9\n" +
          "auxv=0.0.0.0.0\n",
      );
      const partial = await store.exec("ident", "/bin/cred", { gid: 99, groups: [] });
      expect(outText(partial)).toBe(
        "uid=1234 euid=1234 gid=99 egid=99\n" +
          "resuid=1234.1234.1234 resgid=99.99.99\n" +
          "groups=0 list=\n" +
          "auxv=1234.1234.99.99.0\n",
      );
      expect(decoder.decode(await readFile(metaPath))).toBe(manifest);

      // Fork copies identity.
      await store.fork("ident", "copy");
      expect(
        decoder.decode(
          await readFile(join(storeDir, "sandboxes", "copy", "meta.json")),
        ),
      ).toBe(
        '{"format":2,"name":"copy","seed":"5","uid":1234,"gid":2345,"groups":[7,8]}',
      );
      expect(outText(await store.exec("copy", "/bin/cred"))).toBe(
        outText(first),
      );

      // Invalid identity values and group bounds reject without creating state.
      const tooMany = Array.from({ length: 65 }, (_, i) => i);
      await expect(
        store.create("bad", { uid: -1 }),
      ).rejects.toThrow("invalid identity");
      await expect(
        store.create("bad", { groups: tooMany }),
      ).rejects.toThrow("supplementary group");
      await expect(store.create("bad", { uid: 4294967296 })).rejects.toThrow(
        "invalid identity",
      );
      await expect(
        store.create("bad", { groups: [0xffff_ffff] }),
      ).rejects.toThrow("supplementary group IDs");
      expect(existsSync(join(storeDir, "sandboxes", "bad"))).toBe(false);
      const before = await readFile(join(storeDir, "sandboxes", "ident", "fs.dinoefs"));
      await expect(
        store.exec("ident", "/bin/cred", { groups: tooMany }),
      ).rejects.toThrow("supplementary group");
      await expect(
        store.exec("ident", "/bin/cred", { groups: [0xffff_ffff] }),
      ).rejects.toThrow("supplementary group IDs");
      expect(
        Buffer.compare(
          await readFile(join(storeDir, "sandboxes", "ident", "fs.dinoefs")),
          before,
        ),
      ).toBe(0);

      // Legacy format-1 manifest reads with default identity and forks as v2.
      await store.create("legacyid", { files: { "/bin/cred": cred }, seed: "7" });
      const legacyMeta = join(storeDir, "sandboxes", "legacyid", "meta.json");
      await writeFile(
        legacyMeta,
        '{"format":1,"name":"legacyid","seed":"7"}',
      );
      expect((await store.ls()).find((entry) => entry.name === "legacyid")?.seed).toBe("7");
      expect(outText(await store.exec("legacyid", "/bin/cred"))).toBe(
        "uid=1000 euid=1000 gid=1000 egid=1000\n" +
          "resuid=1000.1000.1000 resgid=1000.1000.1000\n" +
          "groups=0 list=\n" +
          "auxv=1000.1000.1000.1000.0\n",
      );
      await store.fork("legacyid", "legacycopy");
      expect(
        decoder.decode(
          await readFile(join(storeDir, "sandboxes", "legacycopy", "meta.json")),
        ),
      ).toBe(
        '{"format":2,"name":"legacycopy","seed":"7","uid":1000,"gid":1000,"groups":[]}',
      );

      // Host rootfs modes are preserved from collection to the image.
      const root = join(temp, "modes-root");
      await mkdir(join(root, "bin"), { recursive: true });
      await mkdir(join(root, "private"), { recursive: true });
      await writeFile(join(root, "bin/tool"), "x");
      await chmod(root, 0o751);
      await chmod(join(root, "bin"), 0o750);
      await chmod(join(root, "bin/tool"), 0o751);
      await chmod(join(root, "private"), 0o700);
      const modeStore = new LocalSandboxStore(join(temp, "modes-store"));
      await modeStore.create("modes", { rootfs: root });
      const imageBytes = await readFile(
        join(temp, "modes-store", "sandboxes", "modes", "fs.dinoefs"),
      );
      const expected = await FilesystemImage.create();
      try {
        expected.addDir("/", 0o751);
        expected.addDir("/bin", 0o750);
        expected.addFile("/bin/tool", "x", 0o751);
        expected.addDir("/private", 0o700);
        expect(Buffer.compare(Buffer.from(imageBytes), Buffer.from(expected.toBytes()))).toBe(0);
      } finally {
        expected.close();
      }
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

  test("character devices persist in LocalSandboxStore and match CLI bytes", async () => {
    const cli = findCli();
    expect(cli).toBeDefined();
    const run = (storeDir: string, args: string[]) =>
      spawnSync(cli as string, ["--store", storeDir, ...args], { encoding: "utf8" });
    const temp = await tempDir("devices");
    try {
      const sdkStoreDir = join(temp, "sdk-store");
      const cliStoreDir = join(temp, "cli-store");
      const sdk = new LocalSandboxStore(sdkStoreDir);
      await sdk.create("devs", {
        devices: [{ path: "/extra/null", major: 1, minor: 3, mode: 0o600 }],
      });
      let res = run(cliStoreDir, [
        "create",
        "devs",
        "--device",
        "/extra/null=1:3:0600",
      ]);
      expect(res.status).toBe(0);
      const sdkImage = await readFile(join(sdkStoreDir, "sandboxes/devs/fs.dinoefs"));
      const cliImage = await readFile(join(cliStoreDir, "sandboxes/devs/fs.dinoefs"));
      expect(Buffer.compare(sdkImage, cliImage)).toBe(0);

      const procdev = await guest("procdev");
      await sdk.create("devrun", {
        files: { "/bin/procdev": procdev },
        devices: [{ path: "/extra/null", major: 1, minor: 3 }],
      });
      const result = await sdk.exec("devrun", "/bin/procdev", {
        args: ["check-extra", "/extra/null"],
      });
      expect(result.status).toBe("exited");
      expect(outText(result)).toBe("extra_device=1\n");

      await expect(
        sdk.create("baddev", {
          devices: [{ path: "/bad", major: 4096, minor: 0 }],
        }),
      ).rejects.toThrow("major");
      res = run(cliStoreDir, ["create", "baddev", "--device", "/bad=1:1048576"]);
      expect(res.status).toBe(1);
      expect(existsSync(join(cliStoreDir, "sandboxes/baddev"))).toBe(false);
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });


  test("template limits persist a 20 MiB inline file beyond old default caps", async () => {
    const temp = await tempDir("template-limits");
    try {
      const store = new LocalSandboxStore(join(temp, "store"));
      const info = await store.create("bigfile", {
        files: { "/big": new Uint8Array(20 * 1024 * 1024) },
      });
      expect(info).toEqual({ name: "bigfile", seed: DEFAULT_SEED.toString(), snapshots: [] });
      const bytes = await readFile(join(temp, "store", "sandboxes", "bigfile", "fs.dinoefs"));
      expect(bytes.length).toBeGreaterThan(20 * 1024 * 1024);
      await expect(
        store.create("too-big", {
          files: { "/huge": new Uint8Array(DEFAULT_LIMITS.maxFileBytes + 1) },
        }),
      ).rejects.toThrow("limit exceeded");
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

  test("detached session marker blocks exec/snap/current fork but allows snapshot fork", async () => {
    const temp = await tempDir("session-guard");
    try {
      const storeDir = join(temp, "store");
      const store = new LocalSandboxStore(storeDir);
      const echo = await guest("echo");
      await store.create("dev", { files: { "/bin/echo": echo } });
      await store.snap("dev", "clean");
      const sessionFile = join(storeDir, "sandboxes", "dev", "session.dinoesnap");
      await writeFile(sessionFile, "fake-live-session");
      await expect(store.exec("dev", "/bin/echo")).rejects.toThrow("detached shell session");
      await expect(store.snap("dev", "s2")).rejects.toThrow("detached shell session");
      await expect(store.fork("dev", "copy")).rejects.toThrow("detached shell session");
      const fromSnap = await store.fork("dev", "copy", { snapshot: "clean" });
      expect(fromSnap.name).toBe("copy");
      await store.rm("dev");
      expect(existsSync(sessionFile)).toBe(false);
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });
});
