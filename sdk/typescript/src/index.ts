// Dinoe TypeScript SDK — a thin, typed wrapper over the Dinoe WASM C ABI.
//
// The engine is compiled to wasm32-unknown-unknown and has no imports: it runs
// in Bun, Node, and browsers once the generated engine module is available.
// Guest programs are AArch64 Linux ELF64 executables; they are interpreted
// inside the WASM engine and never touch host files, sockets, or environment.

import { WASM_BASE64 } from "./wasm.generated";
import {
  encodeNetworkCompletion,
  parseNetworkRequests,
  type DatagramTransport,
  type NetErrorCode,
  type NetworkAcceptRequest,
  type NetworkAllowEntry,
  type NetworkCompletion,
  type NetworkConnectRequest,
  type NetworkConnectResult,
  type NetworkListenRequest,
  type NetworkRecvRequest,
  type NetworkRecvResult,
  type NetworkRequest,
  type NetworkSendRequest,
  type NetworkShutdownWriteRequest,
  type NetworkCloseRequest,
  type NetworkTransport,
  type NetworkUdpBindRequest,
} from "./network-types";

export {
  NetworkCodecError,
  encodeNetworkCompletion,
  formatIpAddress,
  localEndpointViolation,
  parseIpLiteral,
  parseNetworkRequests,
  remoteEndpointViolation,
  udpLocalEndpointViolation,
} from "./network-types";
export type {
  DatagramTransport,
  NetErrorCode,
  NetworkAcceptRequest,
  NetworkAcceptResult,
  NetworkAllowEntry,
  NetworkCompletion,
  NetworkConnectRequest,
  NetworkConnectResult,
  NetworkListenRequest,
  NetworkRecvRequest,
  NetworkRecvResult,
  NetworkRequest,
  NetworkSendRequest,
  NetworkShutdownWriteRequest,
  NetworkCloseRequest,
  NetworkTransport,
  NetworkUdpBindRequest,
  NetworkUdpCloseRequest,
  NetworkUdpOpenRequest,
  NetworkUdpOpenResult,
  NetworkUdpRecvRequest,
  NetworkUdpRecvResult,
  NetworkUdpSendRequest,
} from "./network-types";

/** ABI version expected from the embedded engine module. */
const EXPECTED_ABI = 11;
const MAX_OCI_BLOB_BYTES = 64 * 1024 * 1024;
const MAX_SUPPLEMENTARY_GROUPS = 64;
const MAX_MODE = 0o7777;
const MAX_DEVICE_MAJOR = 0xfff;
const MAX_DEVICE_MINOR = 0xfffff;
const MAX_ARTIFACT_BYTES = 384 * 1024 * 1024 + 24 + 64 * 1024 + 32;

/** `.dinoesnap` artifact envelope format version. */
export const SNAPSHOT_ARTIFACT_FORMAT = 1;
/** Raw core snapshot wire version embedded in `.dinoesnap` artifacts. */
export const SNAPSHOT_VERSION = 17;

/** Default engine RNG seed mirrored from `dinoe_core::DEFAULT_SEED`. */
export const DEFAULT_SEED = 15_105_088_951_066_558_465n;

/** Default engine limits mirrored from `dinoe_core::Limits::default()`. */
export const DEFAULT_LIMITS = Object.freeze({
  maxGuestPages: 32_768,
  maxOutputBytes: 4 * 1024 * 1024,
  maxFsBytes: 128 * 1024 * 1024,
  maxFileBytes: 32 * 1024 * 1024,
  maxFiles: 16_384,
  maxProcesses: 64,
  maxPipes: 64,
  maxThreads: 256,
  maxEventfds: 64,
  maxEpolls: 64,
  maxTimerfds: 64,
  maxPosixTimers: 64,
  maxSockets: 64,
  maxPtys: 16,
});

/** Status returned by `Sandbox.run()`. */
export type RunStatus =
  | "exited"
  | "step_limit"
  | "fault"
  | "deadlock"
  | "network_wait"
  | "pty_wait";

/** Default instruction budget for one sandbox run (mirrors core). */
export const DEFAULT_MAX_STEPS = 10_000_000;
const MAX_NETWORK_SLICE_STEPS = 100_000;
const NETWORK_SLICE_STEPS = 50_000;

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

/** Character-device preload specification. */
export interface DeviceSpec {
  path: string;
  major: number;
  minor: number;
  mode?: number;
}

/** Options for the one-shot {@link Sandbox.run} convenience API. */
export interface SandboxRunOptions {
  program: Uint8Array | ArrayBuffer;
  programName?: string;
  args?: readonly string[];
  env?: Record<string, string>;
  stdin?: Uint8Array | ArrayBuffer | string;
  files?: Record<string, Uint8Array | ArrayBuffer | string>;
  dirs?: readonly string[];
  devices?: readonly DeviceSpec[];
  symlinks?: Record<string, string>;
  filesystemImage?: Uint8Array | ArrayBuffer;
  /** Initial guest user ID (real/effective/saved/filesystem, default 1000). */
  uid?: number;
  /** Initial guest group ID (real/effective/saved/filesystem, default 1000). */
  gid?: number;
  /** Initial supplementary group IDs (at most 64). */
  groups?: readonly number[];
  seed?: bigint | number | string;
  maxSteps?: number;
  maxOutputBytes?: number;
  /** Explicit exact literal TCP destinations to allow (default deny). */
  networkAllows?: readonly NetworkAllowEntry[];
  /** Explicit exact literal UDP destinations to allow (default deny). */
  networkUdpAllows?: readonly NetworkAllowEntry[];
  /** Explicit exact literal TCP inbound listener endpoints to allow (default deny). */
  networkTcpInboundAllows?: readonly NetworkAllowEntry[];
  /** Explicit exact literal UDP inbound server endpoints to allow (default deny). */
  networkUdpInboundAllows?: readonly NetworkAllowEntry[];
  /** Host TCP transport used to pump pending stream requests. */
  networkTransport?: NetworkTransport;
  /** Host UDP transport used to pump pending datagram requests. */
  datagramTransport?: DatagramTransport;
  /** Guest instruction slice between cooperative transport pumps (1..=100000). */
  networkSliceSteps?: number;
}

/** Options for running an existing {@link Sandbox} instance. */
export interface SandboxRunRuntimeOptions {
  /** Host TCP transport used to pump pending stream requests. */
  networkTransport?: NetworkTransport;
  /** Host UDP transport used to pump pending datagram requests. */
  datagramTransport?: DatagramTransport;
  /** Guest instruction slice between cooperative transport pumps. */
  networkSliceSteps?: number;
}

/** Persistent host-side bookkeeping for resumable network runs. */
interface PendingNetworkRun {
  networkTransport: NetworkTransport | undefined;
  datagramTransport: DatagramTransport | undefined;
  started: Set<number>;
  active: Map<number, Promise<void>>;
  completionQueue: NetworkCompletion[];
  failure: unknown;
  failed: boolean;
  waitDeadline: { key: number; remainingMs: number } | null;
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
  dinoe_sandbox_set_program_name(handle: number, ptr: number, len: number): number;
  dinoe_sandbox_set_uid(handle: number, uid: number): number;
  dinoe_sandbox_set_gid(handle: number, gid: number): number;
  dinoe_sandbox_add_group(handle: number, gid: number): number;
  dinoe_sandbox_add_arg(handle: number, ptr: number, len: number): number;
  dinoe_sandbox_add_env(
    handle: number,
    keyPtr: number,
    keyLen: number,
    valuePtr: number,
    valueLen: number,
  ): number;
  dinoe_sandbox_set_stdin(handle: number, ptr: number, len: number): number;
  dinoe_sandbox_add_file(
    handle: number,
    pathPtr: number,
    pathLen: number,
    dataPtr: number,
    dataLen: number,
  ): number;
  dinoe_sandbox_add_file_with_mode(
    handle: number,
    pathPtr: number,
    pathLen: number,
    dataPtr: number,
    dataLen: number,
    mode: number,
  ): number;
  dinoe_sandbox_add_dir(handle: number, pathPtr: number, pathLen: number): number;
  dinoe_sandbox_add_dir_with_mode(
    handle: number,
    pathPtr: number,
    pathLen: number,
    mode: number,
  ): number;
  dinoe_sandbox_add_char_device(
    handle: number,
    pathPtr: number,
    pathLen: number,
    major: number,
    minor: number,
  ): number;
  dinoe_sandbox_add_char_device_with_mode(
    handle: number,
    pathPtr: number,
    pathLen: number,
    major: number,
    minor: number,
    mode: number,
  ): number;
  dinoe_sandbox_add_symlink(
    handle: number,
    pathPtr: number,
    pathLen: number,
    targetPtr: number,
    targetLen: number,
  ): number;
  dinoe_sandbox_set_filesystem(handle: number, ptr: number, len: number): number;
  dinoe_sandbox_attach_tty(handle: number, rows: number, cols: number): number;
  dinoe_sandbox_tty_write(handle: number, ptr: number, len: number): number;
  dinoe_sandbox_tty_read(handle: number, dst: number, cap: number): number;
  dinoe_sandbox_tty_close_input(handle: number): number;
  dinoe_sandbox_tty_resize(handle: number, rows: number, cols: number): number;
  dinoe_sandbox_set_seed(handle: number, lo: number, hi: number): number;
  dinoe_sandbox_set_max_steps(handle: number, steps: number): number;
  dinoe_sandbox_set_max_output_bytes(handle: number, limit: number): number;
  dinoe_sandbox_add_net_allow(
    handle: number,
    hostPtr: number,
    hostLen: number,
    port: number,
  ): number;
  dinoe_sandbox_add_net_allow_udp(
    handle: number,
    hostPtr: number,
    hostLen: number,
    port: number,
  ): number;
  dinoe_sandbox_add_net_allow_tcp_inbound(
    handle: number,
    hostPtr: number,
    hostLen: number,
    port: number,
  ): number;
  dinoe_sandbox_add_net_allow_udp_inbound(
    handle: number,
    hostPtr: number,
    hostLen: number,
    port: number,
  ): number;
  dinoe_sandbox_build(handle: number): number;
  dinoe_sandbox_run(handle: number): number;
  dinoe_sandbox_run_steps(handle: number, maxSteps: number): number;
  dinoe_sandbox_network_pending_len(handle: number): number;
  dinoe_sandbox_network_pending_copy(handle: number, dst: number, cap: number): number;
  dinoe_sandbox_network_complete(handle: number, ptr: number, len: number): number;
  dinoe_sandbox_next_wait_timeout_ns(handle: number): number;
  dinoe_sandbox_expire_next_deadline(handle: number): number;
  dinoe_sandbox_fork(handle: number): number;
  dinoe_sandbox_snapshot_len(handle: number): number;
  dinoe_sandbox_snapshot_copy(handle: number, dst: number, cap: number): number;
  dinoe_sandbox_load_snapshot(handle: number, ptr: number, len: number): number;
  dinoe_sandbox_step_limit(handle: number): number;
  dinoe_sandbox_filesystem_len(handle: number): number;
  dinoe_sandbox_filesystem_copy(handle: number, dst: number, cap: number): number;
  dinoe_fsimage_new(): number;
  dinoe_fsimage_new_empty(): number;
  dinoe_fsimage_add_default_devices(handle: number): number;
  dinoe_fsimage_load(ptr: number, len: number): number;
  dinoe_fsimage_add_file(
    handle: number,
    pathPtr: number,
    pathLen: number,
    dataPtr: number,
    dataLen: number,
  ): number;
  dinoe_fsimage_add_file_with_mode(
    handle: number,
    pathPtr: number,
    pathLen: number,
    dataPtr: number,
    dataLen: number,
    mode: number,
  ): number;
  dinoe_fsimage_add_dir(handle: number, pathPtr: number, pathLen: number): number;
  dinoe_fsimage_add_dir_with_mode(
    handle: number,
    pathPtr: number,
    pathLen: number,
    mode: number,
  ): number;
  dinoe_fsimage_add_char_device(
    handle: number,
    pathPtr: number,
    pathLen: number,
    major: number,
    minor: number,
  ): number;
  dinoe_fsimage_add_char_device_with_mode(
    handle: number,
    pathPtr: number,
    pathLen: number,
    major: number,
    minor: number,
    mode: number,
  ): number;
  dinoe_fsimage_add_symlink(
    handle: number,
    pathPtr: number,
    pathLen: number,
    targetPtr: number,
    targetLen: number,
  ): number;
  dinoe_fsimage_apply_oci_layer(
    handle: number,
    mediaTypePtr: number,
    mediaTypeLen: number,
    blobPtr: number,
    blobLen: number,
    diffIdPtr: number,
    diffIdLen: number,
  ): number;
  dinoe_fsimage_file_len(handle: number, pathPtr: number, pathLen: number): number;
  dinoe_fsimage_file_copy(
    handle: number,
    pathPtr: number,
    pathLen: number,
    dst: number,
    cap: number,
  ): number;
  dinoe_fsimage_validate(handle: number): number;
  dinoe_fsimage_encoded_len(handle: number): number;
  dinoe_fsimage_encoded_copy(handle: number, dst: number, cap: number): number;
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
const MAX_U64 = (1n << 64n) - 1n;
const MAX_U32 = 0xffff_ffff;

function toBytes(value: Uint8Array | ArrayBuffer | string): Uint8Array {
  if (typeof value === "string") return encoder.encode(value);
  if (value instanceof Uint8Array) return value;
  return new Uint8Array(value);
}

function parseU64(value: bigint | number | string, label: string): bigint {
  let parsed: bigint;
  if (typeof value === "bigint") {
    parsed = value;
  } else if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new DinoeError(`${label} must be an integer within the safe range`);
    }
    parsed = BigInt(value);
  } else {
    const text = value.trim();
    if (/^0[xX][0-9a-fA-F]+$/.test(text)) parsed = BigInt(text);
    else if (/^[0-9]+$/.test(text)) parsed = BigInt(text);
    else throw new DinoeError(`${label} must be a decimal or 0x-hex integer`);
  }
  if (parsed < 0n || parsed > MAX_U64) {
    throw new DinoeError(`${label} must be between 0 and 2^64-1`);
  }
  return parsed;
}

function validateU32(value: number, label: string): number {
  if (!Number.isInteger(value) || value < 0 || value > MAX_U32) {
    throw new DinoeError(`${label} must be an integer between 0 and 2^32-1`);
  }
  return value;
}

function validateMode(value: number, label: string): number {
  if (!Number.isInteger(value) || value < 0 || value > MAX_MODE) {
    throw new DinoeError(`${label} must be an integer between 0 and 07777`);
  }
  return value;
}

function validateDeviceIds(major: number, minor: number): void {
  if (!Number.isInteger(major) || major < 0 || major > MAX_DEVICE_MAJOR) {
    throw new DinoeError(`device major must be an integer between 0 and ${MAX_DEVICE_MAJOR}`);
  }
  if (!Number.isInteger(minor) || minor < 0 || minor > MAX_DEVICE_MINOR) {
    throw new DinoeError(`device minor must be an integer between 0 and ${MAX_DEVICE_MINOR}`);
  }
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

function netErrorCodeFromError(error: unknown): NetErrorCode {
  const code =
    typeof error === "object" && error !== null && "code" in error
      ? String((error as { code?: unknown }).code)
      : "";
  switch (code) {
    case "EACCES":
    case "EPERM":
      return 1;
    case "ECONNREFUSED":
      return 2;
    case "ETIMEDOUT":
      return 3;
    case "ENETUNREACH":
    case "ENETDOWN":
      return 4;
    case "EHOSTUNREACH":
    case "EHOSTDOWN":
      return 5;
    case "ECONNRESET":
      return 6;
    case "ECONNABORTED":
      return 7;
    case "EADDRNOTAVAIL":
      return 8;
    case "ENOBUFS":
    case "ENOMEM":
      return 9;
    case "EPIPE":
    case "ENOTCONN":
      return 11;
    case "EMSGSIZE":
      return 12;
    case "EADDRINUSE":
      return 13;
    default:
      return 10;
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

const MAX_TIMER_DELAY_MS = 0x7fff_ffff;

function monotonicMs(): number {
  const perf = (globalThis as { performance?: { now?: () => number } }).performance;
  return perf !== undefined && typeof perf.now === "function" ? perf.now() : Date.now();
}

interface CancellableTimeout {
  promise: Promise<"timeout">;
  cancel: () => void;
}

/**
 * Create a cancellable timer that tolerates delays larger than the host's
 * 32-bit setTimeout limit by waiting in bounded chunks and tracking real
 * elapsed time. Cancelling clears the pending host timer so settled races do
 * not keep the event loop alive.
 */
function createTimeout(totalMs: number): CancellableTimeout {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let cancelled = false;
  let resolvePromise: (value: "timeout") => void = () => {};
  const promise = new Promise<"timeout">((resolve) => {
    resolvePromise = resolve;
  });
  const startedAt = monotonicMs();
  const tick = (): void => {
    if (cancelled) return;
    const remaining = totalMs - (monotonicMs() - startedAt);
    if (remaining <= 0) {
      resolvePromise("timeout");
      return;
    }
    timer = setTimeout(tick, Math.max(1, Math.min(remaining, MAX_TIMER_DELAY_MS)));
  };
  if (totalMs <= 0) {
    resolvePromise("timeout");
  } else {
    tick();
  }
  return {
    promise,
    cancel: () => {
      cancelled = true;
      if (timer !== undefined) clearTimeout(timer);
    },
  };
}

function yieldToHost(): Promise<void> {
  return delay(0);
}

function statusFromCode(code: number): RunStatus {
  switch (code) {
    case 0:
      return "exited";
    case 1:
      return "step_limit";
    case 2:
      return "fault";
    case 3:
      return "deadlock";
    case 4:
      return "network_wait";
    case 5:
      return "pty_wait";
    default:
      throw new DinoeError(`engine returned unknown run status code ${code}`);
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
  #programName: string | undefined;
  readonly #args: string[] = [];
  readonly #env: Array<[string, string]> = [];
  #stdin: Uint8Array | undefined;
  readonly #files: Array<{ path: string; data: Uint8Array; mode: number | undefined }> = [];
  readonly #dirs: Array<{ path: string; mode: number | undefined }> = [];
  readonly #devices: Array<{ path: string; major: number; minor: number; mode: number | undefined }> = [];
  readonly #symlinks: Array<{ path: string; target: string }> = [];
  #filesystem: Uint8Array | undefined;
  #uid: number | undefined;
  #gid: number | undefined;
  #groups: number[] = [];
  #seed: bigint | undefined;
  #maxSteps: number | undefined;
  #maxOutputBytes: number | undefined;
  #tty: { rows: number; cols: number } | undefined;
  readonly #netAllows: NetworkAllowEntry[] = [];
  readonly #netUdpAllows: NetworkAllowEntry[] = [];
  readonly #netTcpInboundAllows: NetworkAllowEntry[] = [];
  readonly #netUdpInboundAllows: NetworkAllowEntry[] = [];

  /** Supply the AArch64 Linux ELF64 guest executable. Required. */
  program(bytes: Uint8Array | ArrayBuffer): this {
    this.#program = toBytes(bytes).slice();
    return this;
  }

  /** Set argv[0] (defaults to "guest"). */
  programName(name: string): this {
    if (name.length === 0 || name.includes("\0")) {
      throw new DinoeError("programName must be non-empty and contain no NUL");
    }
    this.#programName = name;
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

  /** Append one `KEY=VALUE` environment entry. */
  env(key: string, value: string): this {
    if (
      key.length === 0 ||
      key.includes("\0") ||
      key.includes("=") ||
      value.includes("\0")
    ) {
      throw new DinoeError(`invalid environment entry ${JSON.stringify(key)}`);
    }
    this.#env.push([key, value]);
    return this;
  }

  /** Append environment entries from a plain object (iteration order preserved). */
  envs(values: Record<string, string>): this {
    for (const [key, value] of Object.entries(values)) this.env(key, value);
    return this;
  }

  /** Set the guest's standard input. */
  stdin(input: Uint8Array | ArrayBuffer | string): this {
    this.#stdin = toBytes(input).slice();
    return this;
  }

  /**
   * Attach a host-controlled pseudo-terminal instead of captured stdio.
   * The initial process gets the PTY slave on fds 0/1/2 plus a controlling
   * terminal; drive it with {@link Sandbox.ttyWrite},
   * {@link Sandbox.ttyRead}, {@link Sandbox.ttyResize} and
   * {@link Sandbox.ttyCloseInput}. Defaults to 24x80.
   */
  attachTty(rows = 24, cols = 80): this {
    for (const [label, value] of [
      ["rows", rows],
      ["cols", cols],
    ] as const) {
      if (!Number.isInteger(value) || value < 0 || value > 65_535) {
        throw new DinoeError(`terminal ${label} must be an integer between 0 and 65535`);
      }
    }
    this.#tty = { rows, cols };
    return this;
  }

  /** Preload a file at an absolute guest path (default mode 0644). */
  file(path: string, data: Uint8Array | ArrayBuffer | string, mode?: number): this {
    if (mode !== undefined) validateMode(mode, "file mode");
    this.#files.push({ path, data: toBytes(data).slice(), mode });
    return this;
  }

  /** Preload an empty directory at an absolute guest path (default mode 0755). */
  dir(path: string, mode?: number): this {
    if (mode !== undefined) validateMode(mode, "directory mode");
    this.#dirs.push({ path, mode });
    return this;
  }

  /** Set the initial guest user ID (real/effective/saved/filesystem). */
  uid(uid: number): this {
    this.#uid = validateU32(uid, "uid");
    return this;
  }

  /** Set the initial guest group ID (real/effective/saved/filesystem). */
  gid(gid: number): this {
    this.#gid = validateU32(gid, "gid");
    return this;
  }

  private validateGroup(gid: number): number {
    const value = validateU32(gid, "group");
    if (value === MAX_U32) {
      throw new DinoeError("group IDs must be between 0 and 4294967294");
    }
    return value;
  }

  /** Set the initial supplementary groups, replacing any previous list. */
  groups(...groups: Array<number | readonly number[]>): this {
    const flattened: number[] = [];
    for (const group of groups) {
      if (Array.isArray(group)) {
        for (const gid of group) flattened.push(this.validateGroup(gid as number));
      } else {
        flattened.push(this.validateGroup(group as number));
      }
    }
    if (flattened.length > MAX_SUPPLEMENTARY_GROUPS) {
      throw new DinoeError(
        `supplementary group count exceeds maximum of ${MAX_SUPPLEMENTARY_GROUPS}`,
      );
    }
    flattened.sort((a, b) => a - b);
    this.#groups = flattened;
    return this;
  }

  /** Preload a character device at an absolute guest path (default mode 0666). */
  charDevice(path: string, major: number, minor: number, mode?: number): this {
    validateDeviceIds(major, minor);
    if (mode !== undefined) validateMode(mode, "character device mode");
    this.#devices.push({ path, major, minor, mode });
    return this;
  }

  /** Preload a symbolic link inside the guest root filesystem. */
  symlink(path: string, target: string): this {
    this.#symlinks.push({ path, target });
    return this;
  }

  /** Preload an encoded filesystem image (see {@link FilesystemImage.toBytes}). */
  filesystemImage(bytes: Uint8Array | ArrayBuffer): this {
    this.#filesystem = toBytes(bytes).slice();
    return this;
  }

  /** Override the deterministic guest RNG seed. */
  seed(value: bigint | number | string): this {
    this.#seed = parseU64(value, "seed");
    return this;
  }

  /** Override the instruction budget (default 10,000,000). */
  maxSteps(steps: number): this {
    if (!Number.isInteger(steps) || steps < 0 || steps > MAX_U32) {
      throw new DinoeError("maxSteps must be an integer between 0 and 2^32-1");
    }
    this.#maxSteps = steps;
    return this;
  }

  /** Override the combined stdout+stderr capture budget in bytes. */
  maxOutputBytes(bytes: number): this {
    if (!Number.isInteger(bytes) || bytes < 0 || bytes > MAX_U32) {
      throw new DinoeError("maxOutputBytes must be an integer between 0 and 2^32-1");
    }
    this.#maxOutputBytes = bytes;
    return this;
  }

  /**
   * Allow outbound TCP to one exact literal `host:port` destination. The
   * default policy denies all network egress; hostnames/wildcards are rejected.
   */
  allowTcp(host: string, port: number): this {
    if (typeof host !== "string" || host.length === 0 || host.includes("\0")) {
      throw new DinoeError("network allow host must be a non-empty literal IP");
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new DinoeError("network allow port must be an integer between 1 and 65535");
    }
    this.#netAllows.push({ host, port });
    return this;
  }

  /**
   * Allow outbound UDP to one exact literal `host:port` destination. Shares
   * the combined TCP+UDP 64-rule policy limit; hostnames/wildcards are
   * rejected. The default policy denies all network egress.
   */
  allowUdp(host: string, port: number): this {
    if (typeof host !== "string" || host.length === 0 || host.includes("\0")) {
      throw new DinoeError("network UDP allow host must be a non-empty literal IP");
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new DinoeError("network UDP allow port must be an integer between 1 and 65535");
    }
    this.#netUdpAllows.push({ host, port });
    return this;
  }

  /**
   * Allow TCP inbound listeners on one exact concrete literal `host:port`
   * local endpoint. Shares the combined 64-rule policy limit; wildcards,
   * hostnames and port 0 are rejected. The default policy denies all inbound.
   */
  allowTcpInbound(host: string, port: number): this {
    if (typeof host !== "string" || host.length === 0 || host.includes("\0")) {
      throw new DinoeError("network TCP inbound allow host must be a non-empty literal IP");
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new DinoeError("network TCP inbound allow port must be an integer between 1 and 65535");
    }
    this.#netTcpInboundAllows.push({ host, port });
    return this;
  }

  /**
   * Allow one explicit UDP server bind on an exact concrete literal
   * `host:port` local endpoint. Shares the combined 64-rule policy limit
   * with outbound TCP/UDP and inbound TCP; wildcards, hostnames, mapped or
   * special addresses and port 0 are rejected. Default deny.
   */
  allowUdpInbound(host: string, port: number): this {
    if (typeof host !== "string" || host.length === 0 || host.includes("\0")) {
      throw new DinoeError("network UDP inbound allow host must be a non-empty literal IP");
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new DinoeError("network UDP inbound allow port must be an integer between 1 and 65535");
    }
    this.#netUdpInboundAllows.push({ host, port });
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
      if (this.#programName !== undefined) {
        const encoded = encoder.encode(this.#programName);
        engine.withBytes(encoded, (ptr, len) => {
          ok = ex.dinoe_sandbox_set_program_name(handle, ptr, len) === 0 && ok;
        });
      }
      for (const arg of this.#args) {
        const encoded = encoder.encode(arg);
        engine.withBytes(encoded, (ptr, len) => {
          ok = ex.dinoe_sandbox_add_arg(handle, ptr, len) === 0 && ok;
        });
      }
      for (const [key, value] of this.#env) {
        const keyBytes = encoder.encode(key);
        const valueBytes = encoder.encode(value);
        engine.withBytes(keyBytes, (keyPtr, keyLen) => {
          engine.withBytes(valueBytes, (valuePtr, valueLen) => {
            ok =
              ex.dinoe_sandbox_add_env(
                handle,
                keyPtr,
                keyLen,
                valuePtr,
                valueLen,
              ) === 0 && ok;
          });
        });
      }
      if (this.#stdin) {
        engine.withBytes(this.#stdin, (ptr, len) => {
          ok = ex.dinoe_sandbox_set_stdin(handle, ptr, len) === 0 && ok;
        });
      }
      if (this.#filesystem !== undefined) {
        const bytes = this.#filesystem;
        const code = engine.withBytes(bytes, (ptr, len) =>
          ex.dinoe_sandbox_set_filesystem(handle, ptr, len),
        );
        if (code !== 0) {
          const message = readError(engine, handle);
          throw new DinoeError(message === "" ? "invalid filesystem image" : message);
        }
      }
      if (this.#uid !== undefined) {
        ok = ex.dinoe_sandbox_set_uid(handle, this.#uid) === 0 && ok;
      }
      if (this.#gid !== undefined) {
        ok = ex.dinoe_sandbox_set_gid(handle, this.#gid) === 0 && ok;
      }
      for (const group of this.#groups) {
        ok = ex.dinoe_sandbox_add_group(handle, group) === 0 && ok;
      }
      if (this.#seed !== undefined) {
        const lo = Number(this.#seed & 0xffff_ffffn);
        const hi = Number((this.#seed >> 32n) & 0xffff_ffffn);
        ok = ex.dinoe_sandbox_set_seed(handle, lo, hi) === 0 && ok;
      }
      if (this.#maxOutputBytes !== undefined) {
        ok =
          ex.dinoe_sandbox_set_max_output_bytes(handle, this.#maxOutputBytes) === 0 && ok;
      }
      for (const { path, data, mode } of this.#files) {
        const pathBytes = encoder.encode(path);
        engine.withBytes(pathBytes, (pathPtr, pathLen) => {
          engine.withBytes(data, (dataPtr, dataLen) => {
            ok =
              (mode === undefined
                ? ex.dinoe_sandbox_add_file(handle, pathPtr, pathLen, dataPtr, dataLen)
                : ex.dinoe_sandbox_add_file_with_mode(
                    handle,
                    pathPtr,
                    pathLen,
                    dataPtr,
                    dataLen,
                    mode,
                  )) === 0 && ok;
          });
        });
      }
      for (const { path, mode } of this.#dirs) {
        const pathBytes = encoder.encode(path);
        engine.withBytes(pathBytes, (pathPtr, pathLen) => {
          ok =
            (mode === undefined
              ? ex.dinoe_sandbox_add_dir(handle, pathPtr, pathLen)
              : ex.dinoe_sandbox_add_dir_with_mode(handle, pathPtr, pathLen, mode)) === 0 && ok;
        });
      }
      for (const { path, major, minor, mode } of this.#devices) {
        const pathBytes = encoder.encode(path);
        engine.withBytes(pathBytes, (pathPtr, pathLen) => {
          ok =
            (mode === undefined
              ? ex.dinoe_sandbox_add_char_device(handle, pathPtr, pathLen, major, minor)
              : ex.dinoe_sandbox_add_char_device_with_mode(
                  handle,
                  pathPtr,
                  pathLen,
                  major,
                  minor,
                  mode,
                )) === 0 && ok;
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
      for (const { host, port } of this.#netAllows) {
        const hostBytes = encoder.encode(host);
        const code = engine.withBytes(hostBytes, (ptr, len) =>
          ex.dinoe_sandbox_add_net_allow(handle, ptr, len, port),
        );
        if (code !== 0) {
          const message = readError(engine, handle);
          throw new DinoeError(
            message === "" ? "invalid network allow entry" : message,
          );
        }
      }
      for (const { host, port } of this.#netUdpAllows) {
        const hostBytes = encoder.encode(host);
        const code = engine.withBytes(hostBytes, (ptr, len) =>
          ex.dinoe_sandbox_add_net_allow_udp(handle, ptr, len, port),
        );
        if (code !== 0) {
          const message = readError(engine, handle);
          throw new DinoeError(
            message === "" ? "invalid network UDP allow entry" : message,
          );
        }
      }
      for (const { host, port } of this.#netTcpInboundAllows) {
        const hostBytes = encoder.encode(host);
        const code = engine.withBytes(hostBytes, (ptr, len) =>
          ex.dinoe_sandbox_add_net_allow_tcp_inbound(handle, ptr, len, port),
        );
        if (code !== 0) {
          const message = readError(engine, handle);
          throw new DinoeError(
            message === "" ? "invalid network TCP inbound allow entry" : message,
          );
        }
      }
      for (const { host, port } of this.#netUdpInboundAllows) {
        const hostBytes = encoder.encode(host);
        const code = engine.withBytes(hostBytes, (ptr, len) =>
          ex.dinoe_sandbox_add_net_allow_udp_inbound(handle, ptr, len, port),
        );
        if (code !== 0) {
          const message = readError(engine, handle);
          throw new DinoeError(
            message === "" ? "invalid network UDP inbound allow entry" : message,
          );
        }
      }
      if (!ok) {
        const message = readError(engine, handle);
        throw new DinoeError(
          message === ""
            ? "engine rejected the sandbox configuration"
            : `engine rejected the sandbox configuration: ${message}`,
        );
      }
      if (this.#tty !== undefined) {
        const code = ex.dinoe_sandbox_attach_tty(handle, this.#tty.rows, this.#tty.cols);
        if (code !== 0) {
          const message = readError(engine, handle);
          throw new DinoeError(
            message === "" ? "failed to attach terminal" : message,
          );
        }
      }
      if (ex.dinoe_sandbox_build(handle) !== 0) {
        const message = readError(engine, handle);
        throw new DinoeError(message === "" ? "sandbox build failed" : `sandbox build failed: ${message}`);
      }
    } catch (error) {
      ex.dinoe_sandbox_close(handle);
      throw error;
    }
    return new Sandbox(engine, handle, this.#maxSteps ?? DEFAULT_MAX_STEPS);
  }
}

/** A built Dinoe sandbox: run it, fork it, replace stdin, then close it. */
export class Sandbox {
  readonly #engine: Engine;
  #handle: number;
  readonly #maxSteps: number;
  #networkRun: PendingNetworkRun | null = null;

  /** @internal Sandboxes are created by {@link SandboxBuilder.create}. */
  constructor(engine: Engine, handle: number, maxSteps = DEFAULT_MAX_STEPS) {
    this.#engine = engine;
    this.#handle = handle;
    this.#maxSteps = maxSteps;
  }

  /** Start building a sandbox. */
  static builder(): SandboxBuilder {
    return new SandboxBuilder();
  }

  /** Create, run, and close a sandbox in one call. */
  static async run(options: SandboxRunOptions): Promise<RunResult> {
    let builder = Sandbox.builder().program(options.program);
    if (options.programName !== undefined) builder = builder.programName(options.programName);
    if (options.args) builder = builder.arg(...options.args);
    if (options.env) builder = builder.envs(options.env);
    if (options.stdin !== undefined) builder = builder.stdin(options.stdin);
    if (options.files) {
      for (const [path, data] of Object.entries(options.files)) builder = builder.file(path, data);
    }
    if (options.dirs) {
      for (const dir of options.dirs) builder = builder.dir(dir);
    }
    if (options.devices) {
      for (const device of options.devices) {
        builder = builder.charDevice(
          device.path,
          device.major,
          device.minor,
          device.mode,
        );
      }
    }
    if (options.symlinks) {
      for (const [path, target] of Object.entries(options.symlinks)) {
        builder = builder.symlink(path, target);
      }
    }
    if (options.filesystemImage !== undefined) {
      builder = builder.filesystemImage(options.filesystemImage);
    }
    if (options.uid !== undefined) builder = builder.uid(options.uid);
    if (options.gid !== undefined) builder = builder.gid(options.gid);
    if (options.groups !== undefined) builder = builder.groups(options.groups);
    if (options.seed !== undefined) builder = builder.seed(options.seed);
    if (options.maxSteps !== undefined) builder = builder.maxSteps(options.maxSteps);
    if (options.maxOutputBytes !== undefined) {
      builder = builder.maxOutputBytes(options.maxOutputBytes);
    }
    if (options.networkAllows) {
      for (const entry of options.networkAllows) {
        builder = builder.allowTcp(entry.host, entry.port);
      }
    }
    if (options.networkUdpAllows) {
      for (const entry of options.networkUdpAllows) {
        builder = builder.allowUdp(entry.host, entry.port);
      }
    }
    if (options.networkTcpInboundAllows) {
      for (const entry of options.networkTcpInboundAllows) {
        builder = builder.allowTcpInbound(entry.host, entry.port);
      }
    }
    if (options.networkUdpInboundAllows) {
      for (const entry of options.networkUdpInboundAllows) {
        builder = builder.allowUdpInbound(entry.host, entry.port);
      }
    }
    const sandbox = await builder.create();
    try {
      const runtimeOptions: SandboxRunRuntimeOptions = {};
      if (options.networkTransport !== undefined) {
        runtimeOptions.networkTransport = options.networkTransport;
      }
      if (options.datagramTransport !== undefined) {
        runtimeOptions.datagramTransport = options.datagramTransport;
      }
      if (options.networkSliceSteps !== undefined) {
        runtimeOptions.networkSliceSteps = options.networkSliceSteps;
      }
      return await sandbox.run(
        runtimeOptions.networkTransport !== undefined ||
          runtimeOptions.datagramTransport !== undefined ||
          runtimeOptions.networkSliceSteps !== undefined
          ? runtimeOptions
          : undefined,
      );
    } finally {
      sandbox.close();
    }
  }

  /**
   * Validate a `.dinoesnap` artifact and return an independent sandbox with
   * its restored live state, terminal and embedded step limit.
   */
  static async restore(snapshot: Uint8Array | ArrayBuffer): Promise<Sandbox> {
    const bytes = toBytes(snapshot);
    if (bytes.length > MAX_ARTIFACT_BYTES) {
      throw new DinoeError("snapshot artifact exceeds maximum size");
    }
    const engine = await getEngine();
    const ex = engine.exports;
    const handle = ex.dinoe_sandbox_new();
    if (handle === 0) throw new DinoeError("could not allocate a sandbox handle");
    try {
      const code = engine.withBytes(bytes, (ptr, len) =>
        ex.dinoe_sandbox_load_snapshot(handle, ptr, len),
      );
      if (code !== 0) {
        const message = readError(engine, handle);
        throw new DinoeError(
          message === "" ? `snapshot restore failed (code ${code})` : message,
        );
      }
      const stepLimit = ex.dinoe_sandbox_step_limit(handle);
      if (!Number.isFinite(stepLimit) || stepLimit < 0) {
        throw new DinoeError("restored sandbox reported an invalid step limit");
      }
      return new Sandbox(engine, handle, stepLimit);
    } catch (error) {
      ex.dinoe_sandbox_close(handle);
      throw error;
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

  /**
   * Feed bytes to the host-attached terminal input. Returns the number of
   * bytes accepted; a bounded prefix can be accepted when the kernel input
   * buffer is full, and `0` means no byte fit (run guest steps to drain it).
   */
  ttyWrite(input: Uint8Array | ArrayBuffer | string): number {
    const handle = this.#requireOpen();
    const bytes = toBytes(input);
    const code = this.#engine.withBytes(bytes, (ptr, len) =>
      this.#engine.exports.dinoe_sandbox_tty_write(handle, ptr, len),
    );
    if (code < 0) {
      throw this.#resultError(handle, code, "terminal write failed");
    }
    return code;
  }

  /**
   * Read and drain up to `maxBytes` of pending terminal output (default 64 KiB,
   * and at most 64 KiB per call; the engine caps each drain).
   */
  ttyRead(maxBytes = 65_536): Uint8Array {
    const handle = this.#requireOpen();
    if (!Number.isInteger(maxBytes) || maxBytes < 0 || maxBytes > 0xffff_ffff) {
      throw new DinoeError("maxBytes must be an integer between 0 and 2^32-1");
    }
    const readCap = Math.min(maxBytes, 65_536);
    const { ptr, len: cap } =
      readCap === 0
        ? { ptr: 0, len: 0 }
        : this.#engine.allocBytes(new Uint8Array(readCap));
    try {
      const read = this.#engine.exports.dinoe_sandbox_tty_read(handle, ptr, cap);
      if (read < 0) {
        throw this.#resultError(handle, read, "terminal read failed");
      }
      if (read === 0) return new Uint8Array(0);
      return new Uint8Array(this.#engine.exports.memory.buffer, ptr, read).slice();
    } finally {
      if (cap > 0) this.#engine.freeBytes(ptr, cap);
    }
  }

  /** Close host terminal input (stdin EOF). Idempotent at the guest level. */
  ttyCloseInput(): void {
    const handle = this.#requireOpen();
    const code = this.#engine.exports.dinoe_sandbox_tty_close_input(handle);
    if (code !== 0) {
      throw this.#resultError(handle, code, "terminal close-input failed");
    }
  }

  /** Resize the host-attached terminal; raises SIGWINCH when dimensions change. */
  ttyResize(rows: number, cols: number): void {
    const handle = this.#requireOpen();
    for (const [label, value] of [
      ["rows", rows],
      ["cols", cols],
    ] as const) {
      if (!Number.isInteger(value) || value < 0 || value > 65_535) {
        throw new DinoeError(`terminal ${label} must be an integer between 0 and 65535`);
      }
    }
    const code = this.#engine.exports.dinoe_sandbox_tty_resize(handle, rows, cols);
    if (code !== 0) {
      throw this.#resultError(handle, code, "terminal resize failed");
    }
  }

  /**
   * Clone the complete sandbox. Both copies continue independently.
   * Throws when live host-mediated network state cannot be cloned faithfully.
   */
  fork(): Sandbox {
    const handle = this.#requireOpen();
    const child = this.#engine.exports.dinoe_sandbox_fork(handle);
    if (child === 0) {
      const message = readError(this.#engine, handle);
      throw new DinoeError(message === "" ? "fork failed" : `fork failed: ${message}`);
    }
    return new Sandbox(this.#engine, child, this.#maxSteps);
  }

  /**
   * Export a canonical `.dinoesnap` live artifact snapshot of this sandbox.
   * Throws `DinoeError` when the state cannot be snapshotted (for example,
   * live host-mediated network state).
   */
  snapshot(): Uint8Array {
    const handle = this.#requireOpen();
    const ex = this.#engine.exports;
    const len = ex.dinoe_sandbox_snapshot_len(handle);
    if (len < 0) throw this.#resultError(handle, len, "snapshot failed");
    if (len === 0) return new Uint8Array(0);
    const { ptr, len: cap } = this.#engine.allocBytes(new Uint8Array(len));
    try {
      const copied = ex.dinoe_sandbox_snapshot_copy(handle, ptr, cap);
      if (copied < 0) throw this.#resultError(handle, copied, "snapshot copy failed");
      if (copied !== len) {
        throw new DinoeError(`snapshot artifact copy truncated (${copied}/${len})`);
      }
      return new Uint8Array(ex.memory.buffer, ptr, len).slice();
    } finally {
      this.#engine.freeBytes(ptr, cap);
    }
  }

  /** Export the guest filesystem as encoded image bytes. */
  filesystemImage(): Uint8Array {
    const handle = this.#requireOpen();
    const ex = this.#engine.exports;
    return this.#engine.readBuffer(
      handle,
      (h) => ex.dinoe_sandbox_filesystem_len(h),
      (h, ptr, cap) => ex.dinoe_sandbox_filesystem_copy(h, ptr, cap),
    );
  }

  #resultError(handle: number, statusCode: number, prefix: string): DinoeError {
    const message = readError(this.#engine, handle);
    return new DinoeError(
      message === "" ? `${prefix} (code ${statusCode})` : `${prefix}: ${message}`,
    );
  }

  #readRunResult(handle: number, status: RunStatus, steps: number): RunResult {
    const ex = this.#engine.exports;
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
    return {
      status,
      exitCode,
      steps,
      stdout,
      stderr,
      unsupportedSyscalls,
      ...(fault ? { fault } : {}),
    };
  }

  /** Run for at most `maxSteps` instructions and return the current result. */
  runSteps(maxSteps: number): RunResult {
    if (!Number.isInteger(maxSteps) || maxSteps < 0 || maxSteps > MAX_U32) {
      throw new DinoeError("maxSteps must be an integer between 0 and 2^32-1");
    }
    const handle = this.#requireOpen();
    const ex = this.#engine.exports;
    const statusCode = ex.dinoe_sandbox_run_steps(handle, maxSteps);
    if (statusCode < 0) {
      throw this.#resultError(handle, statusCode, "sandbox run failed");
    }
    const status = statusFromCode(statusCode);
    return this.#readRunResult(handle, status, ex.dinoe_sandbox_steps(handle));
  }

  /** Decode pending kernel network requests for host mediation. */
  pendingNetworkRequests(): NetworkRequest[] {
    const handle = this.#requireOpen();
    const ex = this.#engine.exports;
    const length = ex.dinoe_sandbox_network_pending_len(handle);
    if (length < 0) {
      throw this.#resultError(handle, length, "pending network requests failed");
    }
    if (length === 0) return [];
    const { ptr, len } = this.#engine.allocBytes(new Uint8Array(length));
    try {
      const copied = ex.dinoe_sandbox_network_pending_copy(handle, ptr, len);
      if (copied < 0) {
        throw this.#resultError(handle, copied, "pending network request copy failed");
      }
      if (copied !== length) {
        throw new DinoeError(`pending network request copy truncated (${copied}/${length})`);
      }
      const bytes = new Uint8Array(ex.memory.buffer, ptr, length).slice();
      try {
        return parseNetworkRequests(bytes);
      } catch (error) {
        throw new DinoeError(
          `invalid pending network request encoding: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    } finally {
      this.#engine.freeBytes(ptr, len);
    }
  }

  /** Deliver one host transport completion to the kernel. */
  completeNetworkRequest(completion: NetworkCompletion): void {
    const handle = this.#requireOpen();
    let bytes: Uint8Array;
    try {
      bytes = encodeNetworkCompletion(completion);
    } catch (error) {
      throw new DinoeError(
        `invalid network completion: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    const code = this.#engine.withBytes(bytes, (ptr, len) =>
      this.#engine.exports.dinoe_sandbox_network_complete(handle, ptr, len),
    );
    if (code !== 0) {
      throw this.#resultError(handle, code, "network completion failed");
    }
  }

  /**
   * Run until the guest exits, faults, exhausts its step budget, deadlocks,
   * reaches a network wait, or returns a resumable host-terminal `"pty_wait"`.
   *
   * Without a `networkTransport`, the engine's built-in run entry is used and
   * a guest blocked on network I/O returns status `"network_wait"` while
   * remaining resumable. With a transport, requests are pumped cooperatively
   * until completion or the instruction budget is exhausted; a guest waiting
   * for terminal progress returns `"pty_wait"` with cumulative steps.
   */
  async run(options?: SandboxRunRuntimeOptions): Promise<RunResult> {
    const handle = this.#requireOpen();
    if (
      options?.networkTransport === undefined &&
      options?.datagramTransport === undefined
    ) {
      if (this.#networkRun !== null) {
        const pending = this.pendingNetworkRequests().length;
        if (
          pending > 0 ||
          this.#networkRun.started.size > 0 ||
          this.#networkRun.active.size > 0
        ) {
          throw new DinoeError(
            "sandbox has pending network I/O from an incomplete network run; resume it with the same transports or close the sandbox",
          );
        }
        this.#networkRun = null;
      }
      const ex = this.#engine.exports;
      const statusCode = ex.dinoe_sandbox_run(handle);
      if (statusCode < 0) {
        throw this.#resultError(handle, statusCode, "sandbox run failed");
      }
      const status = statusFromCode(statusCode);
      return this.#readRunResult(handle, status, ex.dinoe_sandbox_steps(handle));
    }
    return await this.#runWithNetwork(
      handle,
      options.networkTransport,
      options.datagramTransport,
      options.networkSliceSteps ?? NETWORK_SLICE_STEPS,
    );
  }

  async #runWithNetwork(
    handle: number,
    transport: NetworkTransport | undefined,
    datagramTransport: DatagramTransport | undefined,
    sliceSteps: number,
  ): Promise<RunResult> {
    if (!Number.isInteger(sliceSteps) || sliceSteps < 1 || sliceSteps > MAX_NETWORK_SLICE_STEPS) {
      throw new DinoeError(
        `networkSliceSteps must be an integer between 1 and ${MAX_NETWORK_SLICE_STEPS}`,
      );
    }
    const ex = this.#engine.exports;
    const maxSteps = this.#maxSteps;
    let totalSteps = 0;
    let existing = this.#networkRun;
    if (existing !== null) {
      const pendingCount = this.pendingNetworkRequests().length;
      const idle =
        existing.started.size === 0 &&
        existing.active.size === 0 &&
        existing.completionQueue.length === 0 &&
        pendingCount === 0;
      if (
        !idle &&
        (existing.networkTransport !== transport ||
          existing.datagramTransport !== datagramTransport)
      ) {
        throw new DinoeError(
          "sandbox has an incomplete network run; resume with the same networkTransport/datagramTransport or close the sandbox",
        );
      }
      if (idle) existing = null;
    }
    if (existing === null) {
      existing = {
        networkTransport: transport,
        datagramTransport,
        started: new Set<number>(),
        active: new Map<number, Promise<void>>(),
        completionQueue: [],
        failure: undefined,
        failed: false,
        waitDeadline: null,
      };
    }
    const networkState = existing;
    this.#networkRun = networkState;
    const started = networkState.started;
    const active = networkState.active;
    const completionQueue = networkState.completionQueue;
    const recordFailure = (error: unknown): void => {
      if (!networkState.failed) {
        networkState.failed = true;
        networkState.failure = error;
      }
    };
    const throwIfFailed = (): void => {
      if (!networkState.failed) return;
      const failure = networkState.failure;
      throw failure instanceof DinoeError
        ? failure
        : new DinoeError(failure instanceof Error ? failure.message : String(failure));
    };
    type TcpNetworkRequest = Extract<
      NetworkRequest,
      { kind: "connect" | "send" | "recv" | "shutdown_write" | "close" | "listen" | "accept" }
    >;
    type UdpNetworkRequest = Exclude<NetworkRequest, TcpNetworkRequest>;
    const tcpDispatch = async (
      request: TcpNetworkRequest,
      tcp: NetworkTransport,
    ): Promise<NetworkCompletion> => {
      try {
        switch (request.kind) {
          case "connect": {
            const result = await tcp.connect(request);
            return {
              type: "connect_ok",
              requestId: request.requestId,
              localAddress: result.localAddress,
              localPort: result.localPort,
            };
          }
          case "send": {
            const bytes = await tcp.send(request);
            return { type: "send_ok", requestId: request.requestId, bytes };
          }
          case "recv": {
            const result = await tcp.recv(request);
            if ("eof" in result) {
              return { type: "recv_eof", requestId: request.requestId };
            }
            return { type: "recv_data", requestId: request.requestId, data: result.data };
          }
          case "shutdown_write":
            await tcp.shutdownWrite(request);
            return { type: "shutdown_ok", requestId: request.requestId };
          case "listen":
            await tcp.listen!(request);
            return { type: "listen_ok", requestId: request.requestId };
          case "accept": {
            const result = await tcp.accept!(request);
            return {
              type: "accept_ok",
              requestId: request.requestId,
              localAddress: result.localAddress,
              localPort: result.localPort,
              peerAddress: result.peerAddress,
              peerPort: result.peerPort,
            };
          }
          case "close":
            try {
              await tcp.close(request);
            } catch {
              // Guest close never reports host cleanup errors; acknowledge close.
            }
            return { type: "close_ok", requestId: request.requestId };
        }
      } catch (error) {
        const code = netErrorCodeFromError(error);
        switch (request.kind) {
          case "connect":
            return { type: "connect_error", requestId: request.requestId, error: code };
          case "send":
            return { type: "send_error", requestId: request.requestId, error: code };
          case "recv":
            return { type: "recv_error", requestId: request.requestId, error: code };
          case "shutdown_write":
            return { type: "shutdown_error", requestId: request.requestId, error: code };
          case "listen":
            return { type: "listen_error", requestId: request.requestId, error: code };
          case "accept":
            return { type: "accept_error", requestId: request.requestId, error: code };
          case "close":
            return { type: "close_ok", requestId: request.requestId };
        }
      }
    };
    const udpDispatch = async (
      request: UdpNetworkRequest,
      udp: DatagramTransport,
    ): Promise<NetworkCompletion> => {
      try {
        switch (request.kind) {
          case "udp_open": {
            const result = await udp.open(request);
            return {
              type: "udp_open_ok",
              requestId: request.requestId,
              localAddress: result.localAddress,
              localPort: result.localPort,
            };
          }
          case "udp_send":
            await udp.send(request);
            return { type: "udp_send_ok", requestId: request.requestId };
          case "udp_recv": {
            const result = await udp.recv(request);
            return {
              type: "udp_recv_data",
              requestId: request.requestId,
              sourceAddress: result.sourceAddress,
              sourcePort: result.sourcePort,
              data: result.data,
            };
          }
          case "udp_bind":
            await udp.bind!(request);
            return { type: "udp_bind_ok", requestId: request.requestId };
          case "udp_close":
            try {
              await udp.close(request);
            } catch {
              // Guest close never reports host cleanup errors; acknowledge close.
            }
            return { type: "close_ok", requestId: request.requestId };
        }
      } catch (error) {
        const code = netErrorCodeFromError(error);
        switch (request.kind) {
          case "udp_open":
            return { type: "udp_open_error", requestId: request.requestId, error: code };
          case "udp_send":
            return { type: "udp_send_error", requestId: request.requestId, error: code };
          case "udp_recv":
            return { type: "udp_recv_error", requestId: request.requestId, error: code };
          case "udp_bind":
            return { type: "udp_bind_error", requestId: request.requestId, error: code };
          case "udp_close":
            return { type: "close_ok", requestId: request.requestId };
        }
      }
    };
    const dispatch = (request: NetworkRequest): Promise<NetworkCompletion> => {
      if (
        request.kind === "udp_open" ||
        request.kind === "udp_send" ||
        request.kind === "udp_recv" ||
        request.kind === "udp_bind" ||
        request.kind === "udp_close"
      ) {
        if (datagramTransport === undefined) {
          return Promise.reject(
            new DinoeError(`UDP network request ${request.kind} requires a datagramTransport`),
          );
        }
        if (request.kind === "udp_bind" && typeof datagramTransport.bind !== "function") {
          return Promise.reject(
            new DinoeError("UDP network request udp_bind requires datagramTransport.bind"),
          );
        }
        return udpDispatch(request, datagramTransport);
      }
      if (transport === undefined) {
        return Promise.reject(
          new DinoeError(`TCP network request ${request.kind} requires a networkTransport`),
        );
      }
      if (request.kind === "listen" && typeof transport.listen !== "function") {
        return Promise.reject(
          new DinoeError("TCP network request listen requires networkTransport.listen"),
        );
      }
      if (request.kind === "accept" && typeof transport.accept !== "function") {
        return Promise.reject(
          new DinoeError("TCP network request accept requires networkTransport.accept"),
        );
      }
      return tcpDispatch(request, transport);
    };
    const applyCompletions = (): void => {
      while (completionQueue.length > 0) {
        const completion = completionQueue.shift()!;
        started.delete(completion.requestId);
        active.delete(completion.requestId);
        try {
          this.completeNetworkRequest(completion);
        } catch (error) {
          recordFailure(error);
        }
      }
    };
    const startPending = (): void => {
      let requests: NetworkRequest[];
      try {
        requests = this.pendingNetworkRequests();
      } catch (error) {
        recordFailure(error);
        return;
      }
      const ids = new Set(requests.map((request) => request.requestId));
      for (const id of Array.from(started)) {
        if (!ids.has(id)) started.delete(id);
      }
      for (const id of Array.from(active.keys())) {
        if (!ids.has(id)) active.delete(id);
      }
      for (const request of requests) {
        const id = request.requestId;
        if (started.has(id)) continue;
        started.add(id);
        const promise = Promise.resolve()
          .then(() => dispatch(request))
          .then(
            (completion) => {
              completionQueue.push(completion);
            },
            (error: unknown) => {
              recordFailure(error);
            },
          );
        active.set(id, promise);
        void promise.then(() => {
          if (active.get(id) === promise) active.delete(id);
        });
      }
    };
    const waitForAny = async (timeoutMs: number | null): Promise<"settled" | "timeout"> => {
      if (active.size === 0) return "timeout";
      const settlement = Promise.race(
        Array.from(active.values()).map((promise) =>
          promise.then(() => "settled" as const),
        ),
      );
      if (timeoutMs === null) {
        await settlement;
        return "settled";
      }
      const timer = createTimeout(timeoutMs);
      try {
        return await Promise.race([settlement, timer.promise]);
      } finally {
        timer.cancel();
      }
    };
    const drainCloseRequests = async (): Promise<void> => {
      for (;;) {
        applyCompletions();
        startPending();
        applyCompletions();
        throwIfFailed();
        const closes = this.pendingNetworkRequests().filter(
          (request) => request.kind === "close" || request.kind === "udp_close",
        );
        if (closes.length === 0) return;
        const waits = closes
          .map((request) => active.get(request.requestId))
          .filter((promise): promise is Promise<void> => promise !== undefined);
        if (waits.length > 0) {
          await Promise.race(waits);
        } else {
          await yieldToHost();
        }
      }
    };

    while (true) {
      applyCompletions();
      throwIfFailed();
      startPending();
      applyCompletions();
      throwIfFailed();
      const remaining = maxSteps - totalSteps;
      const budget = Math.min(sliceSteps, remaining);
      const result = this.runSteps(budget);
      totalSteps += result.steps;
      // Requests created by the just-executed slice (for example a Send after
      // connect completion or a Close after guest exit) must be dispatched
      // before waiting for transport progress.
      applyCompletions();
      startPending();
      applyCompletions();
      throwIfFailed();
      if (
        result.status === "exited" ||
        result.status === "fault" ||
        result.status === "deadlock"
      ) {
        // Drain Close requests queued by process teardown/terminal stops.
        try {
          await drainCloseRequests();
        } finally {
          this.#networkRun = null;
        }
        return { ...result, steps: totalSteps };
      }
      if (result.status === "step_limit") {
        if (totalSteps >= maxSteps) {
          return { ...result, steps: totalSteps };
        }
        await yieldToHost();
        throwIfFailed();
        continue;
      }
      if (result.status === "pty_wait") {
        return { ...result, steps: totalSteps };
      }
      // network_wait
      throwIfFailed();
      if (this.pendingNetworkRequests().length === 0) {
        await yieldToHost();
        continue;
      }
      if (active.size === 0) {
        await yieldToHost();
        throwIfFailed();
        continue;
      }
      const timeoutNs = ex.dinoe_sandbox_next_wait_timeout_ns(handle);
      if (timeoutNs < 0) {
        networkState.waitDeadline = null;
        await waitForAny(null);
      } else {
        let remainingMs: number =
          networkState.waitDeadline !== null && networkState.waitDeadline.key === timeoutNs
            ? networkState.waitDeadline.remainingMs
            : timeoutNs <= 0
              ? 0
              : Math.max(1, Math.ceil(timeoutNs / 1_000_000));
        networkState.waitDeadline = { key: timeoutNs, remainingMs };
        let expiredDeadline = false;
        if (remainingMs <= 0) {
          expiredDeadline = true;
        } else {
          const waitStartedAt = monotonicMs();
          const outcome = await waitForAny(remainingMs);
          const elapsed = Math.max(0, monotonicMs() - waitStartedAt);
          remainingMs = Math.max(0, remainingMs - elapsed);
          if (networkState.waitDeadline !== null && networkState.waitDeadline.key === timeoutNs) {
            networkState.waitDeadline.remainingMs = remainingMs;
          }
          if (outcome === "timeout" && remainingMs <= 0) {
            expiredDeadline = true;
          }
        }
        if (expiredDeadline) {
          const expired = ex.dinoe_sandbox_expire_next_deadline(handle);
          networkState.waitDeadline = null;
          if (expired < 0) {
            throw this.#resultError(handle, expired, "network deadline expiry failed");
          }
        }
      }
      applyCompletions();
      throwIfFailed();
    }
  }

  /** Release the engine handle. Using the sandbox afterwards throws. */
  close(): void {
    if (this.#handle !== 0) {
      this.#networkRun = null;
      this.#engine.exports.dinoe_sandbox_close(this.#handle);
      this.#handle = 0;
    }
  }
}

/** Mutable or loaded guest filesystem image (files, directories, symlinks). */
export class FilesystemImage {
  readonly #engine: Engine;
  #handle: number;

  private constructor(engine: Engine, handle: number) {
    this.#engine = engine;
    this.#handle = handle;
  }

  /** Create an empty image (root, `/tmp` and the standard `/dev` defaults). */
  static async create(): Promise<FilesystemImage> {
    const engine = await getEngine();
    const handle = engine.exports.dinoe_fsimage_new();
    if (handle === 0) throw new DinoeError("could not allocate a filesystem image handle");
    return new FilesystemImage(engine, handle);
  }

  /**
   * Create an image containing only the root and `/tmp` (no default `/dev`
   * entries). Call {@link addDefaultDevices} after adding explicit preloads.
   */
  static async createEmpty(): Promise<FilesystemImage> {
    const engine = await getEngine();
    const handle = engine.exports.dinoe_fsimage_new_empty();
    if (handle === 0) throw new DinoeError("could not allocate a filesystem image handle");
    return new FilesystemImage(engine, handle);
  }

  /** Decode a filesystem image from bytes produced by {@link toBytes}. */
  static async fromBytes(bytes: Uint8Array | ArrayBuffer): Promise<FilesystemImage> {
    const engine = await getEngine();
    const data = toBytes(bytes);
    const handle = engine.withBytes(data, (ptr, len) =>
      engine.exports.dinoe_fsimage_load(ptr, len),
    );
    if (handle === 0) throw new DinoeError("invalid filesystem image");
    return new FilesystemImage(engine, handle);
  }

  #requireOpen(): number {
    if (this.#handle === 0) throw new DinoeError("filesystem image is closed");
    return this.#handle;
  }

  #errorMessage(fallback: string): string {
    if (this.#handle === 0) return fallback;
    try {
      return readError(this.#engine, this.#handle) || fallback;
    } catch {
      return fallback;
    }
  }

  /** Add or replace a regular file at `path` (default mode 0644). */
  addFile(path: string, data: Uint8Array | ArrayBuffer | string, mode?: number): void {
    if (mode !== undefined) validateMode(mode, "file mode");
    const handle = this.#requireOpen();
    const pathBytes = encoder.encode(path);
    const dataBytes = toBytes(data);
    const code = this.#engine.withBytes(pathBytes, (pathPtr, pathLen) =>
      this.#engine.withBytes(dataBytes, (dataPtr, dataLen) =>
        mode === undefined
          ? this.#engine.exports.dinoe_fsimage_add_file(
              handle,
              pathPtr,
              pathLen,
              dataPtr,
              dataLen,
            )
          : this.#engine.exports.dinoe_fsimage_add_file_with_mode(
              handle,
              pathPtr,
              pathLen,
              dataPtr,
              dataLen,
              mode,
            ),
      ),
    );
    if (code !== 0) {
      throw new DinoeError(this.#errorMessage(`filesystem addFile failed (code ${code})`));
    }
  }

  /** Create a directory at `path` (default mode 0755). */
  addDir(path: string, mode?: number): void {
    if (mode !== undefined) validateMode(mode, "directory mode");
    const handle = this.#requireOpen();
    const pathBytes = encoder.encode(path);
    const code = this.#engine.withBytes(pathBytes, (ptr, len) =>
      mode === undefined
        ? this.#engine.exports.dinoe_fsimage_add_dir(handle, ptr, len)
        : this.#engine.exports.dinoe_fsimage_add_dir_with_mode(handle, ptr, len, mode),
    );
    if (code !== 0) {
      throw new DinoeError(this.#errorMessage(`filesystem addDir failed (code ${code})`));
    }
  }

  /** Add missing standard `/dev` defaults, preserving existing entries. */
  addDefaultDevices(): void {
    const handle = this.#requireOpen();
    const code = this.#engine.exports.dinoe_fsimage_add_default_devices(handle);
    if (code !== 0) {
      throw new DinoeError(
        this.#errorMessage(`filesystem addDefaultDevices failed (code ${code})`),
      );
    }
  }

  /** Add or replace a character device at `path` (default mode 0666). */
  addCharDevice(path: string, major: number, minor: number, mode?: number): void {
    validateDeviceIds(major, minor);
    if (mode !== undefined) validateMode(mode, "character device mode");
    const handle = this.#requireOpen();
    const pathBytes = encoder.encode(path);
    const code = this.#engine.withBytes(pathBytes, (ptr, len) =>
      mode === undefined
        ? this.#engine.exports.dinoe_fsimage_add_char_device(
            handle,
            ptr,
            len,
            major,
            minor,
          )
        : this.#engine.exports.dinoe_fsimage_add_char_device_with_mode(
            handle,
            ptr,
            len,
            major,
            minor,
            mode,
          ),
    );
    if (code !== 0) {
      throw new DinoeError(this.#errorMessage(`filesystem addCharDevice failed (code ${code})`));
    }
  }

  /** Add a symbolic link at `path` pointing to `target` inside the guest root. */
  addSymlink(path: string, target: string): void {
    const handle = this.#requireOpen();
    const pathBytes = encoder.encode(path);
    const targetBytes = encoder.encode(target);
    const code = this.#engine.withBytes(pathBytes, (pathPtr, pathLen) =>
      this.#engine.withBytes(targetBytes, (targetPtr, targetLen) =>
        this.#engine.exports.dinoe_fsimage_add_symlink(
          handle,
          pathPtr,
          pathLen,
          targetPtr,
          targetLen,
        ),
      ),
    );
    if (code !== 0) {
      throw new DinoeError(this.#errorMessage(`filesystem addSymlink failed (code ${code})`));
    }
  }

  /**
   * Apply one OCI layer blob (tar, tar+gzip or tar+zstd) to this image.
   * `diffId` is the uncompressed tar SHA-256 digest (`sha256:<64 hex>`).
   * The layer is validated and applied atomically against default limits.
   */
  applyOciLayer(mediaType: string, blob: Uint8Array | ArrayBuffer, diffId: string): void {
    const handle = this.#requireOpen();
    const blobBytes = toBytes(blob);
    if (blobBytes.length > MAX_OCI_BLOB_BYTES) {
      throw new DinoeError(`layer blob exceeds ${MAX_OCI_BLOB_BYTES} bytes`);
    }
    const mediaTypeBytes = encoder.encode(mediaType);
    const diffIdBytes = encoder.encode(diffId);
    const code = this.#engine.withBytes(mediaTypeBytes, (mtPtr, mtLen) =>
      this.#engine.withBytes(blobBytes, (blobPtr, blobLen) =>
        this.#engine.withBytes(diffIdBytes, (diffPtr, diffLen) =>
          this.#engine.exports.dinoe_fsimage_apply_oci_layer(
            handle,
            mtPtr,
            mtLen,
            blobPtr,
            blobLen,
            diffPtr,
            diffLen,
          ),
        ),
      ),
    );
    if (code !== 0) {
      throw new DinoeError(this.#errorMessage(`filesystem applyOciLayer failed (code ${code})`));
    }
  }

  /** Read a regular file, expanding symlinks. Returns `undefined` when missing. */
  readFile(path: string): Uint8Array | undefined {
    const handle = this.#requireOpen();
    const pathBytes = encoder.encode(path);
    const ex = this.#engine.exports;
    const len = this.#engine.withBytes(pathBytes, (ptr, pathLen) =>
      ex.dinoe_fsimage_file_len(handle, ptr, pathLen),
    );
    if (len === -1) return undefined;
    if (len < 0) throw new DinoeError(`filesystem readFile failed (code ${len})`);
    if (len === 0) return new Uint8Array(0);
    const { ptr, len: cap } = this.#engine.allocBytes(new Uint8Array(len));
    try {
      const copied = this.#engine.withBytes(pathBytes, (pathPtr, pathLen) =>
        ex.dinoe_fsimage_file_copy(handle, pathPtr, pathLen, ptr, cap),
      );
      if (copied < 0) throw new DinoeError(`filesystem readFile failed (code ${copied})`);
      return new Uint8Array(ex.memory.buffer, ptr, copied).slice();
    } finally {
      this.#engine.freeBytes(ptr, cap);
    }
  }

  /** Validate the image against default sandbox limits. */
  validate(): void {
    const handle = this.#requireOpen();
    const code = this.#engine.exports.dinoe_fsimage_validate(handle);
    if (code !== 0) {
      throw new DinoeError(this.#errorMessage(`filesystem validation failed (code ${code})`));
    }
  }

  /** Encode the image into canonical bytes for storage or builder preloading. */
  toBytes(): Uint8Array {
    const handle = this.#requireOpen();
    const ex = this.#engine.exports;
    return this.#engine.readBuffer(
      handle,
      (h) => ex.dinoe_fsimage_encoded_len(h),
      (h, ptr, cap) => ex.dinoe_fsimage_encoded_copy(h, ptr, cap),
    );
  }

  /** Release the engine handle. Using the image afterwards throws. */
  close(): void {
    if (this.#handle !== 0) {
      this.#engine.exports.dinoe_sandbox_close(this.#handle);
      this.#handle = 0;
    }
  }
}
