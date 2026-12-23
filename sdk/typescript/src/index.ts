// Dinoe TypeScript SDK — a thin, typed wrapper over the Dinoe WASM C ABI.
//
// The engine is compiled to wasm32-unknown-unknown and has no imports: it runs
// in Bun, Node, and browsers once the generated engine module is available.
// Guest programs are AArch64 Linux ELF64 executables; they are interpreted
// inside the WASM engine and never touch host files, sockets, or environment.

import { WASM_BASE64 } from "./wasm.generated";

/** ABI version expected from the embedded engine module. */
const EXPECTED_ABI = 1;

/** Status returned by `Sandbox.run()`. */
export type RunStatus = "exited" | "step_limit" | "fault" | "deadlock";

/** Fault categories reported by the interpreter/kernel. */
export type FaultKind =
  | "illegal_instruction"
  | "unaligned_pc"
  | "instruction_fetch"
  | "memory_access"
  | "breakpoint";

/** Details of a terminal guest fault, mirroring the Linux fatal signal. */
export interface GuestFault {
  kind: FaultKind;
  pc: number;
  signal: number;
  address?: number;
}

/** Result of running a sandbox. */
export interface RunResult {
  status: RunStatus;
  exitCode: number | null;
  steps: number;
  stdout: Uint8Array;
  stderr: Uint8Array;
  unsupportedSyscalls: number[];
  fault?: GuestFault;
}

/** Options for the one-shot {@link Sandbox.run} convenience API. */
export interface SandboxRunOptions {
  program: Uint8Array | ArrayBuffer;
  args?: readonly string[];
  stdin?: Uint8Array | ArrayBuffer | string;
  files?: Record<string, Uint8Array | ArrayBuffer | string>;
  dirs?: readonly string[];
  symlinks?: Record<string, string>;
  maxSteps?: number;
}

/** Error thrown for invalid usage, build failures, or closed handles. */
export class DinoeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DinoeError";
  }
}

interface DinoeExports {
  memory: WebAssembly.Memory;
  dinoe_abi_version(): number;
  dinoe_alloc(len: number): number;
  dinoe_free(ptr: number, len: number): void;
  dinoe_sandbox_new(): number;
  dinoe_sandbox_close(handle: number): number;
  dinoe_sandbox_set_program(handle: number, ptr: number, len: number): number;
  dinoe_sandbox_add_arg(handle: number, ptr: number, len: number): number;
  dinoe_sandbox_set_stdin(handle: number, ptr: number, len: number): number;
  dinoe_sandbox_add_file(
    handle: number,
    pathPtr: number,
    pathLen: number,
    dataPtr: number,
    dataLen: number,
  ): number;
  dinoe_sandbox_add_dir(handle: number, pathPtr: number, pathLen: number): number;
  dinoe_sandbox_add_symlink(
    handle: number,
    pathPtr: number,
    pathLen: number,
    targetPtr: number,
    targetLen: number,
  ): number;
  dinoe_sandbox_set_max_steps(handle: number, steps: number): number;
  dinoe_sandbox_build(handle: number): number;
  dinoe_sandbox_run(handle: number): number;
  dinoe_sandbox_fork(handle: number): number;
  dinoe_sandbox_steps(handle: number): number;
  dinoe_sandbox_exit_code(handle: number): number;
  dinoe_sandbox_fault_kind(handle: number): number;
  dinoe_sandbox_fault_pc(handle: number): number;
  dinoe_sandbox_fault_signal(handle: number): number;
  dinoe_sandbox_fault_address(handle: number): number;
  dinoe_sandbox_stdout_len(handle: number): number;
  dinoe_sandbox_stdout_copy(handle: number, dst: number, cap: number): number;
  dinoe_sandbox_stderr_len(handle: number): number;
  dinoe_sandbox_stderr_copy(handle: number, dst: number, cap: number): number;
  dinoe_sandbox_error_len(handle: number): number;
  dinoe_sandbox_error_copy(handle: number, dst: number, cap: number): number;
  dinoe_sandbox_unsupported_count(handle: number): number;
  dinoe_sandbox_unsupported_at(handle: number, index: number): number;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBytes(value: Uint8Array | ArrayBuffer | string): Uint8Array {
  if (typeof value === "string") return encoder.encode(value);
  if (value instanceof Uint8Array) return value;
  return new Uint8Array(value);
}

function decodeBase64(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function faultKindFromCode(code: number): FaultKind {
  switch (code) {
    case 1:
      return "illegal_instruction";
    case 2:
      return "unaligned_pc";
    case 3:
      return "instruction_fetch";
    case 4:
      return "memory_access";
    case 5:
      return "breakpoint";
    default:
      throw new DinoeError(`engine returned unknown fault kind code ${code}`);
  }
}

class Engine {
  readonly #exports: DinoeExports;

  private constructor(exports: DinoeExports) {
    this.#exports = exports;
  }

  static async instantiate(bytes: Uint8Array): Promise<Engine> {
    let instance: WebAssembly.Instance;
    try {
      const module = await WebAssembly.compile(bytes as BufferSource);
      instance = await WebAssembly.instantiate(module, {});
    } catch (error) {
      throw new DinoeError(`failed to instantiate Dinoe engine: ${String(error)}`);
    }
    const exports = instance.exports as unknown as DinoeExports;
    const version = exports.dinoe_abi_version();
    if (version !== EXPECTED_ABI) {
      throw new DinoeError(
        `unsupported Dinoe engine ABI ${version}; SDK expects ${EXPECTED_ABI}`,
      );
    }
    return new Engine(exports);
  }

  /** Copy bytes into linear memory. Caller must call {@link freeBytes}. */
  allocBytes(bytes: Uint8Array): { ptr: number; len: number } {
    const len = bytes.length;
    const ptr = this.#exports.dinoe_alloc(len);
    if (ptr === 0 && len !== 0) throw new DinoeError("engine allocation failed");
    if (len > 0) {
      // Re-create the view after the allocation call: it may have grown memory.
      new Uint8Array(this.#exports.memory.buffer, ptr, len).set(bytes);
    }
    return { ptr, len };
  }

  freeBytes(ptr: number, len: number): void {
    this.#exports.dinoe_free(ptr, len);
  }

  /** Run `fn` with a temporary copy of `bytes` in linear memory. */
  withBytes<T>(bytes: Uint8Array, fn: (ptr: number, len: number) => T): T {
    const { ptr, len } = this.allocBytes(bytes);
    try {
      return fn(ptr, len);
    } finally {
      this.freeBytes(ptr, len);
    }
  }

  /** Read a variable-length byte buffer (stdout/stderr/error) out of the engine. */
  readBuffer(handle: number, lenFn: (h: number) => number, copyFn: (h: number, ptr: number, cap: number) => number): Uint8Array {
    const len = lenFn(handle);
    if (len < 0) throw new DinoeError(`engine buffer query failed (code ${len})`);
    if (len === 0) return new Uint8Array(0);
    const { ptr, len: cap } = this.allocBytes(new Uint8Array(len));
    try {
      const copied = copyFn(handle, ptr, cap);
      if (copied < 0) throw new DinoeError(`engine buffer copy failed (code ${copied})`);
      return new Uint8Array(this.#exports.memory.buffer, ptr, copied).slice();
    } finally {
      this.freeBytes(ptr, cap);
    }
  }

  get exports(): DinoeExports {
    return this.#exports;
  }
}

let enginePromise: Promise<Engine> | undefined;

function getEngine(): Promise<Engine> {
  if (!enginePromise) {
    enginePromise = Engine.instantiate(decodeBase64(WASM_BASE64)).catch((error: unknown) => {
      enginePromise = undefined;
      throw error;
    });
  }
  return enginePromise;
}

function readError(engine: Engine, handle: number): string {
  try {
    const bytes = engine.readBuffer(
      handle,
      (h) => engine.exports.dinoe_sandbox_error_len(h),
      (h, ptr, cap) => engine.exports.dinoe_sandbox_error_copy(h, ptr, cap),
    );
    return bytes.length === 0 ? "" : decoder.decode(bytes);
  } catch {
    return "";
  }
}

/** Fluent builder for a sandbox. Obtain one with {@link Sandbox.builder}. */
export class SandboxBuilder {
  #program: Uint8Array | undefined;
  readonly #args: string[] = [];
  #stdin: Uint8Array | undefined;
  readonly #files: Array<{ path: string; data: Uint8Array }> = [];
  readonly #dirs: string[] = [];
  readonly #symlinks: Array<{ path: string; target: string }> = [];
  #maxSteps: number | undefined;

  /** Supply the AArch64 Linux ELF64 guest executable. Required. */
  program(bytes: Uint8Array | ArrayBuffer): this {
    this.#program = toBytes(bytes).slice();
    return this;
  }

  /** Append one guest argument after argv[0]. */
  arg(...args: string[]): this {
    for (const arg of args) {
      if (arg.includes("\0")) throw new DinoeError("guest argument contains a NUL byte");
      this.#args.push(arg);
    }
    return this;
  }

  /** Set the guest's standard input. */
  stdin(input: Uint8Array | ArrayBuffer | string): this {
    this.#stdin = toBytes(input).slice();
    return this;
  }

  /** Preload a file at an absolute guest path. */
  file(path: string, data: Uint8Array | ArrayBuffer | string): this {
    this.#files.push({ path, data: toBytes(data).slice() });
    return this;
  }

  /** Preload an empty directory at an absolute guest path. */
  dir(path: string): this {
    this.#dirs.push(path);
    return this;
  }

  /** Preload a symbolic link inside the guest root filesystem. */
  symlink(path: string, target: string): this {
    this.#symlinks.push({ path, target });
    return this;
  }

  /** Override the instruction budget (default 10,000,000). */
  maxSteps(steps: number): this {
    if (!Number.isInteger(steps) || steps < 0 || steps > 0xffff_ffff) {
      throw new DinoeError("maxSteps must be an integer between 0 and 2^32-1");
    }
    this.#maxSteps = steps;
    return this;
  }

  /** Build the sandbox. No guest instruction has executed yet. */
  async create(): Promise<Sandbox> {
    const program = this.#program;
    if (!program) throw new DinoeError("no guest program was supplied");
    const engine = await getEngine();
    const ex = engine.exports;
    const handle = ex.dinoe_sandbox_new();
    if (handle === 0) throw new DinoeError("could not allocate a sandbox handle");

    let ok = true;
    try {
      engine.withBytes(program, (ptr, len) => {
        ok = ex.dinoe_sandbox_set_program(handle, ptr, len) === 0 && ok;
      });
      for (const arg of this.#args) {
        const encoded = encoder.encode(arg);
        engine.withBytes(encoded, (ptr, len) => {
          ok = ex.dinoe_sandbox_add_arg(handle, ptr, len) === 0 && ok;
        });
      }
      if (this.#stdin) {
        engine.withBytes(this.#stdin, (ptr, len) => {
          ok = ex.dinoe_sandbox_set_stdin(handle, ptr, len) === 0 && ok;
        });
      }
      for (const { path, data } of this.#files) {
        const pathBytes = encoder.encode(path);
        engine.withBytes(pathBytes, (pathPtr, pathLen) => {
          engine.withBytes(data, (dataPtr, dataLen) => {
            ok =
              ex.dinoe_sandbox_add_file(handle, pathPtr, pathLen, dataPtr, dataLen) === 0 && ok;
          });
        });
      }
      for (const dir of this.#dirs) {
        const pathBytes = encoder.encode(dir);
        engine.withBytes(pathBytes, (pathPtr, pathLen) => {
          ok = ex.dinoe_sandbox_add_dir(handle, pathPtr, pathLen) === 0 && ok;
        });
      }
      for (const { path, target } of this.#symlinks) {
        const pathBytes = encoder.encode(path);
        const targetBytes = encoder.encode(target);
        engine.withBytes(pathBytes, (pathPtr, pathLen) => {
          engine.withBytes(targetBytes, (targetPtr, targetLen) => {
            ok =
              ex.dinoe_sandbox_add_symlink(
                handle,
                pathPtr,
                pathLen,
                targetPtr,
                targetLen,
              ) === 0 && ok;
          });
        });
      }
      if (this.#maxSteps !== undefined) {
        ok = ex.dinoe_sandbox_set_max_steps(handle, this.#maxSteps) === 0 && ok;
      }
      if (!ok) throw new DinoeError("engine rejected the sandbox configuration");
      if (ex.dinoe_sandbox_build(handle) !== 0) {
        const message = readError(engine, handle);
        throw new DinoeError(message === "" ? "sandbox build failed" : `sandbox build failed: ${message}`);
      }
    } catch (error) {
      ex.dinoe_sandbox_close(handle);
      throw error;
    }
    return new Sandbox(engine, handle);
  }
}

/** A built Dinoe sandbox: run it, fork it, replace stdin, then close it. */
export class Sandbox {
  readonly #engine: Engine;
  #handle: number;

  /** @internal Sandboxes are created by {@link SandboxBuilder.create}. */
  constructor(engine: Engine, handle: number) {
    this.#engine = engine;
    this.#handle = handle;
  }

  /** Start building a sandbox. */
  static builder(): SandboxBuilder {
    return new SandboxBuilder();
  }

  /** Create, run, and close a sandbox in one call. */
  static async run(options: SandboxRunOptions): Promise<RunResult> {
    let builder = Sandbox.builder().program(options.program);
    if (options.args) builder = builder.arg(...options.args);
    if (options.stdin !== undefined) builder = builder.stdin(options.stdin);
    if (options.files) {
      for (const [path, data] of Object.entries(options.files)) builder = builder.file(path, data);
    }
    if (options.dirs) {
      for (const dir of options.dirs) builder = builder.dir(dir);
    }
    if (options.symlinks) {
      for (const [path, target] of Object.entries(options.symlinks)) {
        builder = builder.symlink(path, target);
      }
    }
    if (options.maxSteps !== undefined) builder = builder.maxSteps(options.maxSteps);
    const sandbox = await builder.create();
    try {
      return await sandbox.run();
    } finally {
      sandbox.close();
    }
  }

  #requireOpen(): number {
    if (this.#handle === 0) throw new DinoeError("sandbox is closed");
    return this.#handle;
  }

  /** Replace unconsumed stdin and rewind it. Useful after {@link fork}. */
  replaceStdin(input: Uint8Array | ArrayBuffer | string): void {
    const handle = this.#requireOpen();
    const bytes = toBytes(input);
    const code = this.#engine.withBytes(bytes, (ptr, len) =>
      this.#engine.exports.dinoe_sandbox_set_stdin(handle, ptr, len),
    );
    if (code !== 0) throw new DinoeError(`replaceStdin failed (code ${code})`);
  }

  /** Clone the complete sandbox. Both copies continue independently. */
  fork(): Sandbox {
    const handle = this.#requireOpen();
    const child = this.#engine.exports.dinoe_sandbox_fork(handle);
    if (child === 0) throw new DinoeError("fork failed");
    return new Sandbox(this.#engine, child);
  }

  /** Run until the guest exits, faults, or exhausts its step budget. */
  async run(): Promise<RunResult> {
    const handle = this.#requireOpen();
    const ex = this.#engine.exports;
    const statusCode = ex.dinoe_sandbox_run(handle);
    if (statusCode < 0) {
      const message = readError(this.#engine, handle);
      throw new DinoeError(
        message === "" ? `sandbox run failed (code ${statusCode})` : `sandbox run failed: ${message}`,
      );
    }
    if (statusCode !== 0 && statusCode !== 1 && statusCode !== 2 && statusCode !== 3) {
      throw new DinoeError(`engine returned unknown run status code ${statusCode}`);
    }
    const status: RunStatus =
      statusCode === 0 ? "exited" : statusCode === 1 ? "step_limit" : statusCode === 2 ? "fault" : "deadlock";
    const stdout = this.#engine.readBuffer(
      handle,
      (h) => ex.dinoe_sandbox_stdout_len(h),
      (h, ptr, cap) => ex.dinoe_sandbox_stdout_copy(h, ptr, cap),
    );
    const stderr = this.#engine.readBuffer(
      handle,
      (h) => ex.dinoe_sandbox_stderr_len(h),
      (h, ptr, cap) => ex.dinoe_sandbox_stderr_copy(h, ptr, cap),
    );
    const count = ex.dinoe_sandbox_unsupported_count(handle);
    const unsupportedSyscalls: number[] = [];
    for (let i = 0; i < count; i++) unsupportedSyscalls.push(ex.dinoe_sandbox_unsupported_at(handle, i));

    let exitCode: number | null = null;
    let fault: GuestFault | undefined;
    if (status === "exited") {
      exitCode = ex.dinoe_sandbox_exit_code(handle);
    } else if (status === "fault") {
      const address = ex.dinoe_sandbox_fault_address(handle);
      fault = {
        kind: faultKindFromCode(ex.dinoe_sandbox_fault_kind(handle)),
        pc: ex.dinoe_sandbox_fault_pc(handle),
        signal: ex.dinoe_sandbox_fault_signal(handle),
        ...(address >= 0 ? { address } : {}),
      };
    }
    const base: RunResult = {
      status,
      exitCode,
      steps: ex.dinoe_sandbox_steps(handle),
      stdout,
      stderr,
      unsupportedSyscalls,
      ...(fault ? { fault } : {}),
    };
    return base;
  }

  /** Release the engine handle. Using the sandbox afterwards throws. */
  close(): void {
    if (this.#handle !== 0) {
      this.#engine.exports.dinoe_sandbox_close(this.#handle);
      this.#handle = 0;
    }
  }
}
