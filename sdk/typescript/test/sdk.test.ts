import { describe, expect, test } from "bun:test";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

import { DinoeError, Sandbox } from "../src/index";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = resolve(here, "../../../guest/fixtures");
const decoder = new TextDecoder();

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
      .file("/bin/exec_child", exitCode)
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
      .file("/bin/exec_child", exitCode)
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

  test("closed sandboxes reject further use", async () => {
    const hello = await guest("hello");
    const sandbox = await Sandbox.builder().program(hello).create();
    sandbox.close();
    sandbox.close(); // idempotent
    await expect(sandbox.run()).rejects.toThrow("sandbox is closed");
    expect(() => sandbox.fork()).toThrow("sandbox is closed");
    expect(() => sandbox.replaceStdin("x")).toThrow("sandbox is closed");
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
