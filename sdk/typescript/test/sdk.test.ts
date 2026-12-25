import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

import { DEFAULT_LIMITS, DinoeError, FilesystemImage, Sandbox } from "../src/index";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const fixtures = resolve(repoRoot, "guest/fixtures");
const decoder = new TextDecoder();
const encoder = new TextEncoder();

interface TarTestEntry {
  path: string;
  data?: string | Uint8Array;
  type?: string;
  mode?: number;
  uid?: number;
  gid?: number;
  mtime?: number;
  linkname?: string;
  devMajor?: number;
  devMinor?: number;
}

function makeTar(entries: TarTestEntry[]): Uint8Array {
  const chunks: Uint8Array[] = [];
  const put = (header: Uint8Array, offset: number, text: string) => {
    header.set(encoder.encode(text), offset);
  };
  for (const entry of entries) {
    const data =
      typeof entry.data === "string"
        ? encoder.encode(entry.data)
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
    if (entry.devMajor !== undefined) put(header, 329, `${entry.devMajor.toString(8).padStart(7, "0")}\0`);
    if (entry.devMinor !== undefined) put(header, 337, `${entry.devMinor.toString(8).padStart(7, "0")}\0`);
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

function sha256Digest(bytes: Uint8Array): string {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

async function guest(name: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(resolve(fixtures, `${name}.elf`)));
}

describe("Dinoe TypeScript SDK over WebAssembly", () => {
  test("runs a real AArch64 Linux ELF in the WASM engine", async () => {
    const hello = await guest("hello");
    const sandbox = await Sandbox.builder().program(hello).create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(result.stdout)).toBe("hello from dinoe\n");
      expect(result.stderr.length).toBe(0);
      expect(result.steps).toBeGreaterThan(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      expect(result.fault).toBeUndefined();
      // Running an exited sandbox again is a no-op with the same status.
      const again = await sandbox.run();
      expect(again.status).toBe("exited");
      expect(again.steps).toBe(0);
    } finally {
      sandbox.close();
    }
  });

  test("one-shot Sandbox.run convenience API", async () => {
    const echo = await guest("echo");
    const result = await Sandbox.run({ program: echo, stdin: "one-shot\n" });
    expect(result.status).toBe("exited");
    expect(decoder.decode(result.stdout)).toBe("echo:one-shot\n");
  });

  test("M1 fixture: SIMD, FP, LSE atomics, symlinks and directories over WASM", async () => {
    const m1 = await guest("m1");
    const sandbox = await Sandbox.builder()
      .program(m1)
      .file("/etc/motd", "hello\n")
      .dir("/var/empty")
      .symlink("/etc/link", "motd")
      .create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(result.stdout)).toBe(
        "aux=1\ndents=1\nreadlink=1\nstat=1 lstat=1\nvfs=1\nmmap=1\nsimd=1\nfp=1\natom=1\n",
      );
      expect(result.stderr.length).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
    } finally {
      sandbox.close();
    }
  });

  test("M2a fixture: fork, pipes, signals, execve, and deadlock over WASM", async () => {
    const m2a = await guest("m2a");
    const exitCode = await guest("exit_code");
    const sandbox = await Sandbox.builder()
      .program(m2a)
      .file("/bin/exec_child", exitCode, 0o755)
      .create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(result.stdout)).toBe(
        "fork=1\nechild=1\nwnohang=1\nreparent=1\npipe=1\ndup=1\nppoll=1\nbye\nexec=1\nexec_fail=1\nsignal=1\nsigmask=1\neintr=1\nsigchld=1\nsigsuspend=1\nsigpipe=1\nsigterm=1\nchild_fault=1\nfault_handler=1\n",
      );
      expect(decoder.decode(result.stderr)).toBe("err\n");
      expect(result.unsupportedSyscalls).toEqual([]);
      expect(result.fault).toBeUndefined();
    } finally {
      sandbox.close();
    }

    const deadlock = await guest("deadlock");
    const stuck = await Sandbox.run({ program: deadlock });
    expect(stuck.status).toBe("deadlock");
    expect(stuck.exitCode).toBeNull();
    expect(stuck.steps).toBeGreaterThan(0);
    expect(stuck.unsupportedSyscalls).toEqual([]);
    expect(stuck.fault).toBeUndefined();
  });

  test("M2b1 fixture: threads, futex, signals, eventfd, and epoll over WASM", async () => {
    const m2b1 = await guest("m2b1");
    const sandbox = await Sandbox.builder().program(m2b1).create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(result.stdout)).toBe(
        "clone=1\ntls=1\nshared=1\nclear_tid=1\nfutex=1\nsignal=1\neventfd=1\nepoll=1\n",
      );
      expect(result.stderr.length).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      expect(result.fault).toBeUndefined();
    } finally {
      sandbox.close();
    }

    const exitCode = await guest("exit_code");
    const threadExec = await guest("thread_exec");
    const execSandbox = await Sandbox.builder()
      .program(threadExec)
      .file("/bin/exec_child", exitCode, 0o755)
      .create();
    try {
      const result = await execSandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(66);
      expect(decoder.decode(result.stdout)).toBe("bye\n");
      expect(decoder.decode(result.stderr)).toBe("err\n");
      expect(result.unsupportedSyscalls).toEqual([]);
    } finally {
      execSandbox.close();
    }

    const futexDeadlock = await guest("futex_deadlock");
    const stuck = await Sandbox.run({ program: futexDeadlock });
    expect(stuck.status).toBe("deadlock");
    expect(stuck.exitCode).toBeNull();
    expect(stuck.unsupportedSyscalls).toEqual([]);
  });

  test("M3d timer fixture: timerfd, POSIX timers, itimer, sleeps and exec over WASM", async () => {
    const timer = await guest("timer");
    const sandbox = await Sandbox.builder().program(timer).create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(result.stdout)).toBe(
        "timerfd_periodic=1\ntimerfd_readv=1\ntimerfd_blocking=1\ntimerfd_poll=1\n" +
          "posix_signal=1\nposix_none=1\nitimer_eintr=1\nitimer_periodic=1\nfork_timers=1\n",
      );
      expect(result.stderr.length).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      expect(result.fault).toBeUndefined();
    } finally {
      sandbox.close();
    }

    const execSandbox = await Sandbox.builder()
      .program(timer)
      .arg("exec")
      .file("/bin/timer", timer, 0o755)
      .create();
    try {
      const result = await execSandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(result.stdout)).toBe("exec_check=1\nexec_parent=1\n");
      expect(result.stderr.length).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
    } finally {
      execSandbox.close();
    }
  });

  test("args, env, stdin, files, clock, mmap, and unsupported syscalls cross the ABI", async () => {
    const abi = await guest("abi");
    const sandbox = await Sandbox.builder()
      .program(abi)
      .arg("one")
      .arg("two")
      .stdin("abcde")
      .file("/etc/motd", "wasm-motd\n")
      .maxSteps(5_000_000)
      .create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      const out = decoder.decode(result.stdout);
      for (const needle of [
        "argc=3\n",
        "argv0=guest\n",
        "argv1=one\n",
        "argv2=two\n",
        "pid=1\n",
        "uname=0 Linux dinoe aarch64\n",
        "motd=wasm-motd\n",
        "file=9:file-data\n",
        "appended=13:file-data-app\n",
        "readv=5 a=ab b=cde\n",
        "mmap=ok:M12E\n",
        "mprotect-wx=-13\n",
        "mmap-wx=-13\n",
        "t1=1.250000000\n",
        "res-nsec=1\n",
        "getrandom=16\n",
        "enosys=-38\n",
      ]) {
        expect(out).toContain(needle);
      }
      expect(result.unsupportedSyscalls).toEqual([999]);
    } finally {
      sandbox.close();
    }
  });

  test("FilesystemImage, builder image/env/programName/seed/limits and export cross ABI v3", async () => {
    const image = await FilesystemImage.create();
    image.addFile("/etc/motd", "image-motd\n");
    image.addFile("/etc/override", "old");
    image.addDir("/var/empty");
    image.addSymlink("/etc/link", "motd");
    expect(decoder.decode(image.readFile("/etc/motd")!)).toBe("image-motd\n");
    expect(decoder.decode(image.readFile("/etc/link")!)).toBe("image-motd\n");
    expect(image.readFile("/missing")).toBeUndefined();
    expect(image.readFile("/etc")).toBeUndefined();
    expect(() => image.addFile("", "x")).toThrow(DinoeError);
    expect(() => image.addSymlink("/bad", "")).toThrow(DinoeError);
    const encoded = image.toBytes();
    const loaded = await FilesystemImage.fromBytes(encoded);
    expect(loaded.toBytes()).toEqual(encoded);
    expect(decoder.decode(loaded.readFile("/etc/link")!)).toBe("image-motd\n");

    const abi = await guest("abi");
    const sandbox = await Sandbox.builder()
      .program(abi)
      .programName("/bin/abi")
      .filesystemImage(encoded)
      .file("/etc/override", "new")
      .env("DINOE_TEST", "wasm-env")
      .stdin("abcde")
      .seed("7")
      .maxOutputBytes(1_000_000)
      .create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      const out = decoder.decode(result.stdout);
      expect(out).toContain("argv0=/bin/abi\n");
      expect(out).toContain("env=DINOE_TEST=wasm-env\n");
      expect(out).toContain("motd=image-motd\n");
      // Seed 7 crosses the ABI (lo/hi words) into guest getrandom.
      expect(out).toContain("rnd=d70d3259e4e1cb631c663cf4d73c4c04\n");
      expect(result.unsupportedSyscalls).toEqual([999]);
      const exported = await FilesystemImage.fromBytes(sandbox.filesystemImage());
      expect(decoder.decode(exported.readFile("/etc/override")!)).toBe("new");
      expect(decoder.decode(exported.readFile("/etc/link")!)).toBe("image-motd\n");
      expect(decoder.decode(exported.readFile("/tmp/out.txt")!)).toBe("file-data-app");
      exported.close();
    } finally {
      sandbox.close();
    }

    const hello = await guest("hello");
    const limited = await Sandbox.builder()
      .program(hello)
      .maxOutputBytes(4)
      .create();
    try {
      const result = await limited.run();
      expect(result.status).toBe("exited");
      expect(decoder.decode(result.stdout)).toBe("hell");
    } finally {
      limited.close();
    }

    loaded.close();
    image.close();
    image.close();
    expect(() => image.toBytes()).toThrow("filesystem image is closed");
    expect(() => loaded.readFile("/etc/motd")).toThrow("filesystem image is closed");
    await expect(FilesystemImage.fromBytes(new Uint8Array([0, 1, 2]))).rejects.toThrow(
      DinoeError,
    );
    expect(() => Sandbox.builder().seed(-1)).toThrow("seed");
    expect(() => Sandbox.builder().maxOutputBytes(-1)).toThrow("maxOutputBytes");
    expect(() => Sandbox.builder().programName("")).toThrow("programName");
    expect(() => Sandbox.builder().env("", "x")).toThrow("environment");
    expect(() => Sandbox.builder().env("A=B", "x")).toThrow("environment");
  });

  test("FilesystemImage.applyOciLayer applies tar/gzip/zstd layers atomically", async () => {
    const tarMedia = "application/vnd.oci.image.layer.v1.tar";
    const gzipMedia = "application/vnd.oci.image.layer.v1.tar+gzip";
    const zstdMedia = "application/vnd.oci.image.layer.v1.tar+zstd";
    const baseTar = makeTar([
      { path: "etc/", type: "5", mode: 0o755 },
      { path: "etc/a.txt", data: "imported\n", mode: 0o640, uid: 12, gid: 34, mtime: 123 },
      { path: "etc/remove", data: "old\n" },
      {
        path: "etc/link",
        type: "2",
        mode: 0o777,
        linkname: "a.txt",
        mtime: 124,
      },
    ]);
    const image = await FilesystemImage.create();
    try {
      image.applyOciLayer(gzipMedia, gzipSync(baseTar), sha256Digest(baseTar));
      expect(decoder.decode(image.readFile("/etc/a.txt")!)).toBe("imported\n");
      expect(decoder.decode(image.readFile("/etc/link")!)).toBe("imported\n");
      expect(decoder.decode(image.readFile("/etc/remove")!)).toBe("old\n");

      const topTar = makeTar([
        { path: "etc/.wh.remove", data: "" },
        { path: "etc/", type: "5", mode: 0o700 },
        { path: "etc/top.txt", data: "top\n" },
      ]);
      image.applyOciLayer(tarMedia, topTar, sha256Digest(topTar));
      expect(image.readFile("/etc/remove")).toBeUndefined();
      expect(decoder.decode(image.readFile("/etc/top.txt")!)).toBe("top\n");
      expect(decoder.decode(image.readFile("/etc/a.txt")!)).toBe("imported\n");

      const before = image.toBytes();
      expect(() =>
        image.applyOciLayer(tarMedia, topTar, `sha256:${"0".repeat(64)}`),
      ).toThrow("diff_id");
      expect(() => image.applyOciLayer("application/octet-stream", topTar, sha256Digest(topTar))).toThrow(
        "media type",
      );
      const fifoTar = makeTar([{ path: "fifo", type: "6", mode: 0o600 }]);
      expect(() => image.applyOciLayer(tarMedia, fifoTar, sha256Digest(fifoTar))).toThrow(
        "unsupported tar entry type",
      );
      expect(image.toBytes()).toEqual(before);

      const fixtureDir = resolve(repoRoot, "crates/dinoe-oci/tests/fixtures");
      const zstdTar = new Uint8Array(await readFile(resolve(fixtureDir, "zstd_layer.tar")));
      const single = new Uint8Array(
        await readFile(resolve(fixtureDir, "zstd_layer.tar.zstd")),
      );
      const multi = new Uint8Array(
        await readFile(resolve(fixtureDir, "zstd_multi.tar.zstd")),
      );
      const zstdImage = await FilesystemImage.create();
      try {
        zstdImage.applyOciLayer(zstdMedia, single, sha256Digest(zstdTar));
        expect(decoder.decode(zstdImage.readFile("/zstd.txt")!)).toBe("zstd-layer\n");
        const zstdImage2 = await FilesystemImage.create();
        try {
          zstdImage2.applyOciLayer(zstdMedia, multi, sha256Digest(zstdTar));
          expect(decoder.decode(zstdImage2.readFile("/zstd.txt")!)).toBe("zstd-layer\n");
        } finally {
          zstdImage2.close();
        }
      } finally {
        zstdImage.close();
      }
    } finally {
      image.close();
    }
  });

  test("fork() branches run independently with their own stdin", async () => {
    const echo = await guest("echo");
    const base = await Sandbox.builder().program(echo).stdin("base\n").create();
    try {
      const left = base.fork();
      const right = base.fork();
      left.replaceStdin("left\n");
      right.replaceStdin("right\n");
      const [a, b, original] = await Promise.all([left.run(), right.run(), base.run()]);
      expect(decoder.decode(a.stdout)).toBe("echo:left\n");
      expect(decoder.decode(b.stdout)).toBe("echo:right\n");
      expect(decoder.decode(original.stdout)).toBe("echo:base\n");
      left.close();
      right.close();
    } finally {
      base.close();
    }
  });

  test("exit status is truncated to eight bits like Linux", async () => {
    const exitCode = await guest("exit_code");
    const sandbox = await Sandbox.builder().program(exitCode).arg("300").create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(44);
      expect(decoder.decode(result.stdout)).toBe("bye\n");
      expect(decoder.decode(result.stderr)).toBe("err\n");
    } finally {
      sandbox.close();
    }
  });

  test("faults report kind, signal, pc, and address", async () => {
    const fault = await guest("fault");
    const ill = await Sandbox.run({ program: fault, args: ["ill"] });
    expect(ill.status).toBe("fault");
    expect(ill.exitCode).toBeNull();
    expect(ill.fault?.kind).toBe("illegal_instruction");
    expect(ill.fault?.signal).toBe(4);
    expect(ill.fault?.pc).toBeGreaterThanOrEqual(0x100_0000);
    expect(ill.fault?.address).toBeUndefined();

    const segv = await Sandbox.run({ program: fault, args: ["segv"] });
    expect(segv.status).toBe("fault");
    expect(segv.fault?.kind).toBe("memory_access");
    expect(segv.fault?.signal).toBe(11);
    expect(segv.fault?.address).toBe(0xdead0000);

    const denied = await Sandbox.run({ program: fault, args: ["denied"] });
    expect(denied.status).toBe("fault");
    expect(denied.fault?.kind).toBe("memory_access");
    expect(denied.fault?.address).toBe(0x40);

    const bp = await Sandbox.run({ program: fault, args: ["bp"] });
    expect(bp.status).toBe("fault");
    expect(bp.fault?.kind).toBe("breakpoint");
    expect(bp.fault?.signal).toBe(5);
  });

  test("step limit is reported and does not corrupt the sandbox", async () => {
    const fault = await guest("fault");
    const sandbox = await Sandbox.builder()
      .program(fault)
      .arg("spin")
      .maxSteps(100)
      .create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("step_limit");
      expect(result.steps).toBe(100);
      expect(result.exitCode).toBeNull();
      expect(result.fault).toBeUndefined();
      const again = await sandbox.run();
      expect(again.status).toBe("step_limit");
      expect(again.steps).toBe(100);
    } finally {
      sandbox.close();
    }
  });

  test("builder errors reject with typed messages, not WASM traps", async () => {
    await expect(Sandbox.builder().create()).rejects.toThrow(DinoeError);
    await expect(Sandbox.builder().create()).rejects.toThrow("no guest program was supplied");
    await expect(
      Sandbox.builder().program(new TextEncoder().encode("not an elf")).create(),
    ).rejects.toThrow("sandbox build failed: ELF error");
    const hello = await guest("hello");
    expect(() => Sandbox.builder().program(hello).maxSteps(-1)).toThrow("maxSteps");
    expect(() => Sandbox.builder().program(hello).maxSteps(1.5)).toThrow("maxSteps");
    expect(() => Sandbox.builder().program(hello).arg("bad\0arg")).toThrow("NUL");
    await expect(
      (async () => Sandbox.builder().program(hello).maxSteps(-1).create())(),
    ).rejects.toThrow("maxSteps");
    await expect(
      (async () => Sandbox.builder().program(hello).arg("bad\0arg").create())(),
    ).rejects.toThrow("NUL");
  });

  test("64-bit seed reaches guest getrandom across the ABI lo/hi words", async () => {
    const abi = await guest("abi");
    const seed = (0x1122334455667788n).toString();
    expect(seed).toBe("1234605616436508552");
    const sandbox = await Sandbox.builder()
      .program(abi)
      .file("/etc/motd", "m\n")
      .stdin("abcde")
      .seed(seed)
      .create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      const out = decoder.decode(result.stdout);
      expect(out).toContain("getrandom=16\n");
      expect(out).toContain("rnd=a91b22fe5de87a75159a0abf667dc922\n");
    } finally {
      sandbox.close();
    }
  });

  test("main SDK entry has no Node imports and stays browser-safe", async () => {
    const source = await readFile(resolve(here, "../src/index.ts"), "utf8");
    expect(source).not.toMatch(/(?:from|import)\s*\(?\s*["']node:/);
    expect(source).not.toMatch(/from\s+["'](?:fs|path|os|url|buffer|crypto|child_process)["']/);
  });

  test("metadata and hardlink guest syscalls persist through v3 image export", async () => {
    const meta = await guest("meta");
    const sandbox = await Sandbox.builder().program(meta).uid(0).gid(0).create();
    let exported: Uint8Array;
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      const out = decoder.decode(result.stdout);
      expect(out).toContain("chmod mode=100600 nlink=2 uid=1234 gid=42 size=6");
      expect(out).toContain("times=100.111:200.222:1700000005.0");
      expect(out).toContain("symlink-link-ok=1 lstat-mode=120777");
      expect(out).toContain("mkdir mode=040755 nlink=2 uid=0 gid=0 size=0");
      exported = sandbox.filesystemImage();
      expect(exported[8]).toBe(3);
    } finally {
      sandbox.close();
    }
    const loaded = await FilesystemImage.fromBytes(exported);
    try {
      expect(loaded.toBytes()).toEqual(exported);
    } finally {
      loaded.close();
    }
    const verify = await Sandbox.builder()
      .program(meta)
      .arg("verify")
      .filesystemImage(exported)
      .uid(0)
      .gid(0)
      .create();
    try {
      const result = await verify.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(result.stdout)).toBe("verify-ok=1\n");
    } finally {
      verify.close();
    }
  });

  test("credentials, auxv identity, and preload modes cross the WASM ABI", async () => {
    const cred = await guest("cred");
    const sandbox = await Sandbox.builder()
      .program(cred)
      .uid(1234)
      .gid(2345)
      .groups(8, 7)
      .create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(result.stdout)).toBe(
        "uid=1234 euid=1234 gid=2345 egid=2345\n" +
          "resuid=1234.1234.1234 resgid=2345.2345.2345\n" +
          "groups=2 list=7,8\n" +
          "auxv=1234.1234.2345.2345.0\n",
      );
      expect(result.stderr.length).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
    } finally {
      sandbox.close();
    }

    const oneShot = await Sandbox.run({
      program: cred,
      uid: 0,
      gid: 0,
      groups: [9],
    });
    expect(decoder.decode(oneShot.stdout)).toBe(
      "uid=0 euid=0 gid=0 egid=0\n" +
        "resuid=0.0.0 resgid=0.0.0\n" +
        "groups=1 list=9\n" +
        "auxv=0.0.0.0.0\n",
    );

    // Guest exec requires an execute bit from the builder preload mode.
    const nonexec = await Sandbox.builder()
      .program(cred)
      .programName("/bin/cred")
      .file("/bin/cred", cred)
      .arg("exec")
      .arg("/bin/cred")
      .create();
    try {
      expect(decoder.decode((await nonexec.run()).stdout)).toBe("exec-err=-13\n");
    } finally {
      nonexec.close();
    }
    const executable = await Sandbox.builder()
      .program(cred)
      .programName("/bin/cred")
      .file("/bin/cred", cred, 0o755)
      .arg("exec")
      .arg("/bin/cred")
      .create();
    try {
      const result = await executable.run();
      expect(decoder.decode(result.stdout)).toBe(
        "uid=1000 euid=1000 gid=1000 egid=1000\n" +
          "resuid=1000.1000.1000 resgid=1000.1000.1000\n" +
          "groups=0 list=\n" +
          "auxv=1000.1000.1000.1000.0\n",
      );
    } finally {
      executable.close();
    }

    // Setuid/setgid exec uses stored image metadata; shebang interpreter bits apply.
    const image = await FilesystemImage.create();
    image.addFile("/interp", cred, 0o6755);
    image.addDir("/scripts", 0o700);
    image.addFile("/scripts/run", "#!/interp --flag\n", 0o755);
    const imageBytes = image.toBytes();
    image.close();
    const viaImage = await Sandbox.builder()
      .program(cred)
      .programName("/bin/cred")
      .filesystemImage(imageBytes)
      .arg("exec")
      .arg("/scripts/run")
      .create();
    try {
      const result = await viaImage.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(result.stdout)).toBe(
        "uid=1000 euid=1000 gid=1000 egid=1000\n" +
          "resuid=1000.1000.1000 resgid=1000.1000.1000\n" +
          "groups=0 list=\n" +
          "auxv=1000.1000.1000.1000.0\n",
      );
    } finally {
      viaImage.close();
    }

    // Builder dir_with_mode reaches the stored filesystem image.
    const dirSandbox = await Sandbox.builder()
      .program(cred)
      .dir("/private", 0o500)
      .create();
    try {
      const exportedDirs = dirSandbox.filesystemImage();
      const expectedDirs = await FilesystemImage.create();
      try {
        expectedDirs.addDir("/private", 0o500);
        expect(
          Buffer.compare(Buffer.from(exportedDirs), Buffer.from(expectedDirs.toBytes())),
        ).toBe(0);
      } finally {
        expectedDirs.close();
      }
    } finally {
      dirSandbox.close();
    }

    // Builder and image validation errors stay typed.
    expect(() => Sandbox.builder().uid(-1)).toThrow("uid");
    expect(() => Sandbox.builder().gid(1.5)).toThrow("gid");
    expect(() => Sandbox.builder().groups(Array.from({ length: 65 }, () => 1))).toThrow(
      "supplementary group",
    );
    expect(() => Sandbox.builder().groups(0xffff_ffff)).toThrow("group IDs");
    expect(() => Sandbox.builder().file("/x", "x", 0o10000)).toThrow("file mode");
    expect(() => Sandbox.builder().dir("/d", 0o10000)).toThrow("directory mode");
    const badImage = await FilesystemImage.create();
    try {
      expect(() => badImage.addFile("/x", "x", 0o10000)).toThrow("file mode");
      expect(() => badImage.addDir("/d", 0o10000)).toThrow("directory mode");
    } finally {
      badImage.close();
    }
  });

  test("character devices cross builder, FilesystemImage, and OCI ABI v5 boundaries", async () => {
    const procdev = await guest("procdev");
    expect(() => Sandbox.builder().charDevice("/x", 4096, 0)).toThrow("major");
    expect(() => Sandbox.builder().charDevice("/x", 1, 0x100000)).toThrow("minor");
    expect(() => Sandbox.builder().charDevice("/x", 1, 3, 0o10000)).toThrow("mode");

    const sandbox = await Sandbox.builder()
      .program(procdev)
      .programName("/bin/procdev")
      .charDevice("/extra/null", 1, 3, 0o600)
      .arg("check-extra", "/extra/null")
      .create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(result.stdout)).toBe("extra_device=1\n");
    } finally {
      sandbox.close();
    }

    const image = await FilesystemImage.create();
    try {
      image.addCharDevice("/extra/null", 1, 3, 0o600);
      image.addCharDevice("/tmp/unknown", 66, 77);
      expect(() => image.addCharDevice("/bad", 4096, 0)).toThrow("major");
      expect(() => image.addCharDevice("/bad", 1, 0x100000)).toThrow("minor");
      expect(() => image.addCharDevice("/bad", 1, 3, 0o10000)).toThrow("mode");
      const encoded = image.toBytes();
      const loaded = await FilesystemImage.fromBytes(encoded);
      try {
        expect(loaded.toBytes()).toEqual(encoded);
        const sb = await Sandbox.builder()
          .program(procdev)
          .programName("/bin/procdev")
          .filesystemImage(encoded)
          .arg("check-extra", "/extra/null")
          .create();
        try {
          const result = await sb.run();
          expect(result.status).toBe("exited");
          expect(decoder.decode(result.stdout)).toBe("extra_device=1\n");
        } finally {
          sb.close();
        }
      } finally {
        loaded.close();
      }
    } finally {
      image.close();
    }

    const oci = await FilesystemImage.create();
    try {
      const tarMedia = "application/vnd.oci.image.layer.v1.tar";
      const tar = makeTar([
        { path: "extra/", type: "5", mode: 0o755 },
        { path: "extra/oci", type: "3", mode: 0o666, devMajor: 1, devMinor: 3 },
      ]);
      oci.applyOciLayer(tarMedia, tar, sha256Digest(tar));
      const sb = await Sandbox.builder()
        .program(procdev)
        .programName("/bin/procdev")
        .filesystemImage(oci.toBytes())
        .arg("check-extra", "/extra/oci")
        .create();
      try {
        const result = await sb.run();
        expect(result.status).toBe("exited");
        expect(decoder.decode(result.stdout)).toBe("extra_device=1\n");
      } finally {
        sb.close();
      }
      const bad = makeTar([{ path: "bad", type: "3", devMajor: 0x1000, devMinor: 0 }]);
      expect(() => oci.applyOciLayer(tarMedia, bad, sha256Digest(bad))).toThrow();
    } finally {
      oci.close();
    }
  });

  test("M3f shared and write-back mappings stay coherent across forks", async () => {
    const shared = await guest("shared");
    const sandbox = await Sandbox.builder()
      .program(shared)
      .programName("/bin/shared")
      .create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(result.stderr.length).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      const out = decoder.decode(result.stdout);
      for (const expected of [
        "setup=1\n",
        "mmap_permissions=1\n",
        "file_map_init=1\n",
        "map_write_visible=1\n",
        "msync_rules=1\n",
        "map_alias=1\n",
        "file_write_visible=1\n",
        "ro_map_file_visible=1\n",
        "fork_shared_file=1\n",
        "fork_private_isolated=1\n",
        "fork_shared_anon=1\n",
        "fork_shared_zero=1\n",
        "proc_maps_shared=1\n",
        "truncate_refresh=1\n",
        "eof_writeback=1\n",
        "unlink_mapping=1\n",
        "rename_mapping=1\n",
        "open_trunc_refresh=1\n",
        "munmap_persist=1\n",
        "done=1\n",
      ]) {
        expect(out).toContain(expected);
      }
      expect(out).not.toContain("=0\n");
    } finally {
      sandbox.close();
    }
  });

  test("default limits mirror the M3h1 socket bound", () => {
    expect(DEFAULT_LIMITS.maxSockets).toBe(64);
    expect(DEFAULT_LIMITS.maxTimerfds).toBe(64);
    expect(DEFAULT_LIMITS.maxPosixTimers).toBe(64);
    expect(DEFAULT_LIMITS.maxPtys).toBe(16);
    expect(DEFAULT_LIMITS.maxFsBytes).toBe(128 * 1024 * 1024);
  });

  test("closed sandboxes reject further use", async () => {
    const hello = await guest("hello");
    const sandbox = await Sandbox.builder().program(hello).create();
    sandbox.close();
    sandbox.close(); // idempotent
    await expect(sandbox.run()).rejects.toThrow("sandbox is closed");
    expect(() => sandbox.fork()).toThrow("sandbox is closed");
    expect(() => sandbox.replaceStdin("x")).toThrow("sandbox is closed");
  });

  test("M3h1 socket fixture: deterministic AF_UNIX IPC over WASM", async () => {
    const socket = await guest("socket");
    const sandbox = await Sandbox.builder()
      .program(socket)
      .programName("/bin/socket")
      .create();
    try {
      const result = await sandbox.run();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(result.stderr.length).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      const out = decoder.decode(result.stdout);
      for (const expected of [
        "stream_pair=1\n",
        "stream_shutdown=1\n",
        "pathname_stream=1\n",
        "abstract_autobind=1\n",
        "dgram=1\n",
        "seqpacket=1\n",
        "epoll_options_fd=1\n",
        "done=1\n",
      ]) {
        expect(out).toContain(expected);
      }
      expect(out).not.toContain("=0\n");
    } finally {
      sandbox.close();
    }
  });

  test("PTY host-attached session over WASM: pty_wait, input, resize and signal", async () => {
    const tool = await guest("ptytool");
    const sandbox = await Sandbox.builder()
      .program(tool)
      .programName("/bin/ptytool")
      .arg("host")
      .attachTty(24, 80)
      .create();
    const runUntilWait = (out: number[]) => {
      for (;;) {
        const result = sandbox.runSteps(100_000);
        out.push(...sandbox.ttyRead());
        if (result.status !== "step_limit") return result;
      }
    };
    try {
      let out: number[] = [];
      let result = runUntilWait(out);
      expect(result.status).toBe("pty_wait");
      expect(decoder.decode(new Uint8Array(out))).toBe(
        "ready tty=1 rows=24 cols=80\r\n> ",
      );

      expect(sandbox.ttyWrite("hello\n")).toBe(6);
      out = [];
      result = runUntilWait(out);
      expect(result.status).toBe("pty_wait");
      expect(decoder.decode(new Uint8Array(out))).toBe(
        "hello\r\nline:hello\r\n> ",
      );

      sandbox.ttyResize(40, 100);
      out = [];
      result = runUntilWait(out);
      expect(result.status).toBe("pty_wait");
      const resized = decoder.decode(new Uint8Array(out));
      expect(resized).toContain("winch rows=40 cols=100\r\n");
      expect(resized.endsWith("> ")).toBe(true);

      expect(sandbox.ttyWrite("\x03")).toBe(1);
      out = [];
      result = runUntilWait(out);
      expect(result.status).toBe("pty_wait");
      const interrupted = decoder.decode(new Uint8Array(out));
      expect(interrupted).toContain("^C\r\n");
      expect(interrupted).toContain("sigint\r\n");
      expect(interrupted).not.toContain("line:\x03");

      expect(sandbox.ttyWrite("exit\n")).toBe(5);
      out = [];
      result = runUntilWait(out);
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(decoder.decode(new Uint8Array(out))).toBe("exit\r\n");
      expect(sandbox.ttyRead().length).toBe(0);
      expect(sandbox.ttyRead(0).length).toBe(0);
    } finally {
      sandbox.close();
    }
  });

  test("ttyRead clamps absurd maxBytes and async run returns pty_wait", async () => {
    const tool = await guest("ptytool");
    const transport = {
      connect: async () => {
        throw new Error("unexpected TCP connect");
      },
      send: async () => {
        throw new Error("unexpected TCP send");
      },
      recv: async () => {
        throw new Error("unexpected TCP recv");
      },
      shutdownWrite: async () => {
        throw new Error("unexpected TCP shutdown");
      },
      close: async () => {},
    };
    const sandbox = await Sandbox.builder()
      .program(tool)
      .programName("/bin/ptytool")
      .arg("host")
      .attachTty(24, 80)
      .create();
    try {
      // Async pumped run with a transport must return pty_wait instead of
      // spinning on the terminal wait.
      const prompt = await sandbox.run({ networkTransport: transport });
      expect(prompt.status).toBe("pty_wait");
      expect(prompt.steps).toBeGreaterThan(0);
      // A huge logical maxBytes only allocates/returns at most 64 KiB.
      const huge = sandbox.ttyRead(0xffff_ffff);
      expect(new TextDecoder().decode(huge)).toContain("ready tty=1 rows=24 cols=80");
      expect(sandbox.ttyWrite("exit\n")).toBe(5);
      const done = await sandbox.run({ networkTransport: transport });
      expect(done.status).toBe("exited");
      expect(done.exitCode).toBe(0);
    } finally {
      sandbox.close();
    }
  });

  test("tty methods reject sandboxes without a terminal", async () => {
    const hello = await guest("hello");
    const sandbox = await Sandbox.builder().program(hello).create();
    try {
      expect(() => sandbox.ttyWrite("x")).toThrow(/terminal/);
      expect(() => sandbox.ttyCloseInput()).toThrow(/terminal/);
      expect(() => sandbox.ttyResize(10, 10)).toThrow(/terminal/);
      expect(() => sandbox.ttyRead()).toThrow(/terminal/);
      expect(() => sandbox.ttyRead(0)).toThrow(/terminal/);
    } finally {
      sandbox.close();
    }
  });

  test("fresh state: two sandboxes do not share files or stdin", async () => {
    const echo = await guest("echo");
    const a = await Sandbox.builder().program(echo).stdin("aaa\n").create();
    const b = await Sandbox.builder().program(echo).stdin("bbb\n").create();
    try {
      const ra = await a.run();
      const rb = await b.run();
      expect(decoder.decode(ra.stdout)).toBe("echo:aaa\n");
      expect(decoder.decode(rb.stdout)).toBe("echo:bbb\n");
    } finally {
      a.close();
      b.close();
    }
  });
});
