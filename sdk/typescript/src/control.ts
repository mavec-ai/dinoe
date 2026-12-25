// Host-side control plane for named sandboxes (Bun/Node).
//
// Shares the exact directory layout and manifest format with the Rust
// `dinoe-control` crate. Guest execution still happens exclusively inside the
// embedded no-import WASM engine; this module only provides host persistence
// and bounded rootfs reading.

import { createHash } from "node:crypto";
import {
  type FileHandle,
  link,
  lstat,
  mkdir,
  open,
  readdir,
  readlink,
  rename,
  rm,
  unlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join, resolve, sep } from "node:path";

import {
  DEFAULT_LIMITS,
  DEFAULT_SEED,
  DinoeError,
  type DeviceSpec,
  FilesystemImage,
  Sandbox,
  type RunResult,
} from "./index";
import {
  MAX_OCI_BLOB_BYTES,
  MAX_OCI_DESCRIPTORS,
  MAX_OCI_INDEX_DEPTH,
  MAX_OCI_INDEX_TOTAL_BYTES,
  MAX_OCI_JSON_BYTES,
  MAX_OCI_LAYERS,
  MAX_OCI_TOTAL_LAYER_BYTES,
  openRegistryImage,
  type RegistryPolicy,
} from "./oci-registry";

export type { RegistryPolicy } from "./oci-registry";

const MANIFEST_FORMAT = 2;
const MAX_SUPPLEMENTARY_GROUPS = 64;
const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_ENCODED_FILESYSTEM_BYTES = 384 * 1024 * 1024;
const MAX_NAME_LEN = 64;
const MAX_ROOTFS_DEPTH = 256;
const MAX_GUEST_PATH = 4096;
const SANDBOXES_DIR = "sandboxes";
const MANIFEST_FILE = "meta.json";
const IMAGE_FILE = "fs.dinoefs";
const SNAPSHOTS_DIR = "snapshots";
const SESSION_FILE = "session.dinoesnap";
const MAX_U64 = (1n << 64n) - 1n;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
let tempCounter = 0;

/** Summary returned by control-plane operations (seed is a decimal string). */
export interface SandboxInfo {
  name: string;
  seed: string;
  snapshots: string[];
}

/** Persisted initial guest identity (manifest format 2). */
export interface SandboxIdentity {
  uid: number;
  gid: number;
  groups: number[];
}

/** Options for {@link LocalSandboxStore.create}. */
export interface CreateOptions {
  /** Host directory tree to preload as the initial guest filesystem. */
  rootfs?: string;
  /**
   * Local OCI image layout directory to import (linux/arm64, filesystem only).
   * Mutually exclusive with {@link rootfs}.
   */
  ociLayout?: string;
  /** OCI top-level reference annotation or manifest digest (requires ociLayout). */
  ociRef?: string;
  /**
   * OCI image reference to pull from an explicitly allowlisted registry
   * (linux/arm64, filesystem only). Mutually exclusive with rootfs/ociLayout/ociRef.
   */
  ociImage?: string;
  /** Required explicit network policy for {@link ociImage}. */
  registryPolicy?: RegistryPolicy;
  /** Inline guest files (`string` is UTF-8 encoded). */
  files?: Record<string, Uint8Array | ArrayBuffer | string>;
  /** Empty guest directories to create. */
  dirs?: readonly string[];
  /** Guest character devices to create. */
  devices?: readonly DeviceSpec[];
  /** Guest symlinks as `{ path: target }` (targets resolve inside the guest). */
  symlinks?: Record<string, string>;
  /** Initial guest user ID persisted in the manifest (default 1000). */
  uid?: number;
  /** Initial guest group ID persisted in the manifest (default 1000). */
  gid?: number;
  /** Initial supplementary group IDs persisted in the manifest (at most 64). */
  groups?: readonly number[];
  /** Deterministic RNG seed stored in the manifest (default 15105088951066558465). */
  seed?: bigint | number | string;
}

/** Options for {@link LocalSandboxStore.exec}. */
export interface ExecOptions {
  args?: readonly string[];
  env?: Record<string, string>;
  stdin?: Uint8Array | ArrayBuffer | string;
  /** Per-call RNG seed override (not persisted). */
  seed?: bigint | number | string;
  /** Per-call guest user ID override (not persisted). */
  uid?: number;
  /** Per-call guest group ID override (not persisted). */
  gid?: number;
  /** Per-call replacement supplementary group IDs (not persisted). */
  groups?: readonly number[];
  /** Instruction budget for this run. */
  maxSteps?: number;
  /** Combined stdout+stderr capture budget in bytes for this run. */
  maxOutputBytes?: number;
}

/** Options for {@link LocalSandboxStore.fork}. */
export interface ForkOptions {
  /** Fork from this immutable snapshot instead of the current state. */
  snapshot?: string;
}

class DinoeControlError extends DinoeError {}

function asDinoeError(error: unknown): DinoeError {
  if (error instanceof DinoeError) return error;
  if (error instanceof Error) return new DinoeControlError(error.message);
  return new DinoeControlError(String(error));
}

function errno(error: unknown): string | undefined {
  return typeof error === "object" && error !== null && "code" in error
    ? String((error as { code?: unknown }).code)
    : undefined;
}

async function realDirState(path: string, label: string): Promise<boolean> {
  let st;
  try {
    st = await lstat(path);
  } catch (error) {
    if (errno(error) === "ENOENT") return false;
    throw error;
  }
  if (!st.isDirectory()) {
    throw new DinoeControlError(`corrupt store: ${label} ${path} is not a real directory`);
  }
  return true;
}

function decodeStrictUtf8(bytes: Uint8Array, message: string): string {
  try {
    return decoder.decode(bytes);
  } catch {
    throw new DinoeControlError(message);
  }
}

function validateName(kind: "sandbox" | "snapshot", name: string): void {
  if (
    typeof name !== "string" ||
    !new RegExp(`^[a-z0-9][a-z0-9_-]{0,${MAX_NAME_LEN - 1}}$`).test(name)
  ) {
    throw new DinoeControlError(
      `invalid ${kind} name ${JSON.stringify(name)}: expected 1-64 lowercase ASCII letters, digits, '-' or '_', starting with a letter or digit`,
    );
  }
}

function parseU64(value: bigint | number | string, label: string): bigint {
  let parsed: bigint;
  if (typeof value === "bigint") {
    parsed = value;
  } else if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new DinoeControlError(`${label} must be an integer within the safe range`);
    }
    parsed = BigInt(value);
  } else if (typeof value === "string") {
    const text = value.trim();
    if (/^0[xX][0-9a-fA-F]+$/.test(text)) parsed = BigInt(text);
    else if (/^[0-9]+$/.test(text)) parsed = BigInt(text);
    else throw new DinoeControlError(`${label} must be a decimal or 0x-hex integer`);
  } else {
    throw new DinoeControlError(`${label} must be an integer`);
  }
  if (parsed < 0n || parsed > MAX_U64) {
    throw new DinoeControlError(`${label} must be between 0 and 2^64-1`);
  }
  return parsed;
}

function toBytes(value: Uint8Array | ArrayBuffer | string): Uint8Array {
  if (typeof value === "string") return encoder.encode(value);
  if (value instanceof Uint8Array) return value;
  return new Uint8Array(value);
}

function isU32(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= 0xffff_ffff &&
    !Object.is(value, -0)
  );
}

function validateIdentity(uid: unknown, gid: unknown, groups: unknown): SandboxIdentity {
  if (!isU32(uid)) {
    throw new DinoeControlError("invalid identity: uid must be an unsigned 32-bit integer");
  }
  if (!isU32(gid)) {
    throw new DinoeControlError("invalid identity: gid must be an unsigned 32-bit integer");
  }
  if (!Array.isArray(groups) || !groups.every(isU32)) {
    throw new DinoeControlError(
      "invalid identity: groups must be an array of unsigned 32-bit integers",
    );
  }
  if (groups.includes(0xffff_ffff)) {
    throw new DinoeControlError(
      "invalid identity: supplementary group IDs must be between 0 and 4294967294",
    );
  }
  if (groups.length > MAX_SUPPLEMENTARY_GROUPS) {
    throw new DinoeControlError(
      `invalid identity: supplementary group count exceeds maximum of ${MAX_SUPPLEMENTARY_GROUPS}`,
    );
  }
  return { uid, gid, groups: [...groups] };
}

function manifestBytes(name: string, manifest: ParsedManifest): Uint8Array {
  const { seed, identity } = manifest;
  return encoder.encode(
    `{"format":${MANIFEST_FORMAT},"name":"${name}","seed":"${seed.toString()}","uid":${identity.uid},"gid":${identity.gid},"groups":[${identity.groups.join(",")}]}`,
  );
}

function invalidManifest(name: string, message: string): DinoeControlError {
  return new DinoeControlError(`invalid sandbox manifest for ${JSON.stringify(name)}: ${message}`);
}

interface ParsedManifest {
  seed: bigint;
  identity: SandboxIdentity;
}

function hasDuplicateTopLevelKey(text: string): boolean {
  let depth = 0;
  let i = 0;
  const keys = new Set<string>();
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      let escaped = false;
      while (j < text.length) {
        const c = text[j];
        if (escaped) {
          escaped = false;
          j += 1;
          continue;
        }
        if (c === "\\") {
          escaped = true;
          j += 1;
          continue;
        }
        if (c === '"') break;
        j += 1;
      }
      if (j >= text.length) return false;
      let k = j + 1;
      while (k < text.length && /\s/.test(text[k] ?? "")) k += 1;
      if (depth === 1 && text[k] === ":") {
        let decoded: string;
        try {
          decoded = JSON.parse(text.slice(i, j + 1)) as string;
        } catch {
          return false;
        }
        if (keys.has(decoded)) return true;
        keys.add(decoded);
      }
      i = j + 1;
      continue;
    }
    if (ch === "{" || ch === "[") depth += 1;
    else if (ch === "}" || ch === "]") depth -= 1;
    i += 1;
  }
  return false;
}

function hasNonIntegerJsonNumber(text: string): boolean {
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      let escaped = false;
      while (j < text.length) {
        const c = text[j];
        if (escaped) {
          escaped = false;
          j += 1;
          continue;
        }
        if (c === "\\") {
          escaped = true;
          j += 1;
          continue;
        }
        if (c === '"') {
          j += 1;
          break;
        }
        j += 1;
      }
      i = j;
      continue;
    }
    if (ch === "-" || (ch !== undefined && ch >= "0" && ch <= "9")) {
      let j = i + 1;
      while (j < text.length && /[0-9eE+.\-]/.test(text[j] ?? "")) j += 1;
      const token = text.slice(i, j);
      if (!/^-?(0|[1-9][0-9]*)$/.test(token)) return true;
      i = j;
      continue;
    }
    i += 1;
  }
  return false;
}

function parseManifest(bytes: Uint8Array, name: string): ParsedManifest {
  const text = decodeStrictUtf8(bytes, `invalid sandbox manifest for ${JSON.stringify(name)}: manifest is not valid UTF-8`);
  if (hasDuplicateTopLevelKey(text)) {
    throw invalidManifest(name, "duplicate manifest field");
  }
  if (hasNonIntegerJsonNumber(text)) {
    throw invalidManifest(name, "manifest numbers must be integers");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw invalidManifest(name, `malformed JSON: ${String(error)}`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw invalidManifest(name, "manifest is not an object");
  }
  const obj = parsed as Record<string, unknown>;
  if (typeof obj.format !== "number" || !Number.isInteger(obj.format)) {
    throw invalidManifest(name, "format is not an integer");
  }
  if (obj.format !== 1 && obj.format !== MANIFEST_FORMAT) {
    throw invalidManifest(
      name,
      `unsupported format ${obj.format}, expected ${MANIFEST_FORMAT} (or legacy 1)`,
    );
  }
  const expectedKeys =
    obj.format === MANIFEST_FORMAT
      ? ["format", "gid", "groups", "name", "seed", "uid"]
      : ["format", "name", "seed"];
  const keys = Object.keys(obj).sort();
  if (keys.length !== expectedKeys.length || keys.some((key, i) => key !== expectedKeys[i])) {
    throw invalidManifest(name, `manifest fields do not match format ${obj.format}`);
  }
  if (typeof obj.name !== "string") {
    throw invalidManifest(name, "name is not a string");
  }
  if (obj.name !== name) {
    throw invalidManifest(name, `manifest name mismatch (${JSON.stringify(obj.name)})`);
  }
  try {
    validateName("sandbox", obj.name);
  } catch (error) {
    throw invalidManifest(name, error instanceof Error ? error.message : String(error));
  }
  if (typeof obj.seed !== "string" || !/^(0|[1-9][0-9]*)$/.test(obj.seed)) {
    throw invalidManifest(name, `invalid seed ${JSON.stringify(obj.seed)}`);
  }
  let seed: bigint;
  try {
    seed = BigInt(obj.seed);
  } catch {
    throw invalidManifest(name, `invalid seed ${JSON.stringify(obj.seed)}`);
  }
  if (seed > MAX_U64) {
    throw invalidManifest(name, `invalid seed ${JSON.stringify(obj.seed)}`);
  }
  let identity: SandboxIdentity = { uid: 1000, gid: 1000, groups: [] };
  if (obj.format === MANIFEST_FORMAT) {
    if (!isU32(obj.uid)) {
      throw invalidManifest(name, "uid is not an unsigned 32-bit integer");
    }
    if (!isU32(obj.gid)) {
      throw invalidManifest(name, "gid is not an unsigned 32-bit integer");
    }
    if (!Array.isArray(obj.groups) || !obj.groups.every(isU32)) {
      throw invalidManifest(name, "groups must be an array of unsigned 32-bit integers");
    }
    if (obj.groups.includes(0xffff_ffff)) {
      throw invalidManifest(
        name,
        "invalid identity: supplementary group IDs must be between 0 and 4294967294",
      );
    }
    if (obj.groups.length > MAX_SUPPLEMENTARY_GROUPS) {
      throw invalidManifest(
        name,
        `invalid identity: supplementary group count exceeds maximum of ${MAX_SUPPLEMENTARY_GROUPS}`,
      );
    }
    identity = { uid: obj.uid, gid: obj.gid, groups: [...obj.groups] };
  }
  return { seed, identity };
}

function nextTempPath(dir: string): string {
  const pid = (globalThis as { process?: { pid?: number } }).process?.pid ?? 0;
  tempCounter += 1;
  return join(dir, `.tmp-${pid}-${tempCounter}`);
}

async function openTempFile(dir: string): Promise<{ path: string; handle: FileHandle }> {
  for (let i = 0; i < 1024; i += 1) {
    const candidate = nextTempPath(dir);
    try {
      const handle = await open(candidate, "wx");
      return { path: candidate, handle };
    } catch (error) {
      if (errno(error) === "EEXIST") continue;
      throw error;
    }
  }
  throw new DinoeControlError("could not allocate a temporary file");
}

async function writeNewFileSync(path: string, bytes: Uint8Array): Promise<void> {
  const handle = await open(path, "wx");
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function atomicWriteReplace(path: string, bytes: Uint8Array): Promise<void> {
  const parent = dirname(path);
  const { path: temp, handle } = await openTempFile(parent);
  let handleOpen = true;
  try {
    await handle.writeFile(bytes);
    await handle.sync();
    await handle.close();
    handleOpen = false;
    await rename(temp, path);
  } catch (error) {
    if (handleOpen) {
      try {
        await handle.close();
      } catch {
        // ignore close failure while cleaning up
      }
    }
    try {
      await unlink(temp);
    } catch {
      // ignore cleanup failure
    }
    throw error;
  }
}

async function exclusiveWrite(path: string, bytes: Uint8Array): Promise<boolean> {
  const parent = dirname(path);
  const { path: temp, handle } = await openTempFile(parent);
  let handleOpen = true;
  let created = false;
  try {
    await handle.writeFile(bytes);
    await handle.sync();
    await handle.close();
    handleOpen = false;
    try {
      await link(temp, path);
      created = true;
    } catch (error) {
      if (errno(error) === "EEXIST") return false;
      throw error;
    }
    return created;
  } catch (error) {
    if (handleOpen) {
      try {
        await handle.close();
      } catch {
        // ignore close failure while cleaning up
      }
    }
    throw error;
  } finally {
    try {
      await unlink(temp);
    } catch {
      // ignore cleanup failure
    }
  }
}

type BoundedRead =
  | { kind: "ok"; data: Uint8Array }
  | { kind: "missing" }
  | { kind: "not-regular" }
  | { kind: "too-large" };

async function readHandleBounded(
  handle: FileHandle,
  max: number,
): Promise<Uint8Array | undefined> {
  // Returns undefined when the file grows beyond `max` while being read.
  const chunks: Uint8Array[] = [];
  let total = 0;
  const chunkSize = Math.min(64 * 1024, max + 1);
  const buffer = new Uint8Array(chunkSize);
  for (;;) {
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
    if (bytesRead === 0) break;
    total += bytesRead;
    if (total > max) return undefined;
    chunks.push(buffer.slice(0, bytesRead));
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

async function readBounded(path: string, max: number): Promise<BoundedRead> {
  let st;
  try {
    st = await lstat(path);
  } catch (error) {
    if (errno(error) === "ENOENT") return { kind: "missing" };
    throw error;
  }
  if (!st.isFile()) return { kind: "not-regular" };
  if (st.size > max) return { kind: "too-large" };
  let handle;
  try {
    handle = await open(path, "r");
  } catch (error) {
    if (errno(error) === "ENOENT") return { kind: "missing" };
    throw error;
  }
  try {
    const fst = await handle.stat();
    if (!fst.isFile()) return { kind: "not-regular" };
    if (fst.size > max) return { kind: "too-large" };
    const data = await readHandleBounded(handle, max);
    if (data === undefined) return { kind: "too-large" };
    return { kind: "ok", data };
  } finally {
    await handle.close();
  }
}

interface HostTree {
  dirs: string[];
  files: Array<{ path: string; data: Uint8Array }>;
  devices: Array<{ path: string; major: number; minor: number }>;
  symlinks: Array<{ path: string; target: string }>;
  dirModes: Map<string, number>;
  fileModes: Map<string, number>;
  deviceModes: Map<string, number>;
  rootMode: number;
}

async function collectRootfs(rootInput: string): Promise<HostTree> {
  if (rootInput.length === 0) {
    throw new DinoeControlError("cannot inspect rootfs : path is empty");
  }
  // Lexically normalize before lstat: trailing separators and "/." would make
  // lstat follow a final symlink-to-directory and bypass the real-directory check.
  const root = resolve(rootInput);
  let meta;
  try {
    meta = await lstat(root);
  } catch (error) {
    throw new DinoeControlError(`cannot inspect rootfs ${root}: ${String(error)}`);
  }
  if (!meta.isDirectory()) {
    throw new DinoeControlError(`host path ${root}: rootfs is not a directory`);
  }
  const tree: HostTree = {
    dirs: [],
    files: [],
    devices: [],
    symlinks: [],
    dirModes: new Map(),
    fileModes: new Map(),
    deviceModes: new Map(),
    rootMode: meta.mode & 0o7777,
  };
  let totalBytes = 0;
  const limits = DEFAULT_LIMITS;

  async function walk(hostDir: string, guestDir: string, depth: number): Promise<void> {
    if (depth > MAX_ROOTFS_DEPTH) {
      throw new DinoeControlError(
        `host path ${hostDir}: rootfs nesting exceeds ${MAX_ROOTFS_DEPTH} levels`,
      );
    }
    let rawEntries;
    try {
      rawEntries = await readdir(hostDir, { encoding: "buffer" });
    } catch (error) {
      throw new DinoeControlError(`cannot read rootfs dir ${hostDir}: ${String(error)}`);
    }
    const entries = rawEntries.map((name) =>
      decodeStrictUtf8(name, `host path ${hostDir}: rootfs entry name is not valid UTF-8`),
    );
    entries.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const name of entries) {
      if (name.length === 0 || name.includes("/") || name === "." || name === "..") {
        throw new DinoeControlError(
          `host path ${hostDir}: rootfs entry ${JSON.stringify(name)} is not a valid path component`,
        );
      }
      const guestPath = guestDir === "" ? `/${name}` : `${guestDir}/${name}`;
      if (encoder.encode(guestPath).length > MAX_GUEST_PATH || guestPath.includes("\0")) {
        throw new DinoeControlError(
          `host path ${join(hostDir, name)}: guest path exceeds ${MAX_GUEST_PATH} bytes`,
        );
      }
      const count = tree.dirs.length + tree.files.length + tree.devices.length + tree.symlinks.length;
      if (count >= limits.maxFiles) {
        throw new DinoeControlError(`limit exceeded: rootfs exceeds max_files ${limits.maxFiles}`);
      }
      const hostPath = join(hostDir, name);
      let est;
      try {
        est = await lstat(hostPath);
      } catch (error) {
        throw new DinoeControlError(`cannot inspect rootfs entry ${hostPath}: ${String(error)}`);
      }
      if (est.isSymbolicLink()) {
        let targetBytes;
        try {
          targetBytes = await readlink(hostPath, { encoding: "buffer" });
        } catch (error) {
          throw new DinoeControlError(`cannot read symlink ${hostPath}: ${String(error)}`);
        }
        const target = decodeStrictUtf8(
          targetBytes,
          `host path ${hostPath}: symlink target is not valid UTF-8`,
        );
        if (
          target.length === 0 ||
          encoder.encode(target).length > MAX_GUEST_PATH ||
          target.includes("\0")
        ) {
          throw new DinoeControlError(
            `host path ${hostPath}: symlink target exceeds ${MAX_GUEST_PATH} bytes or is invalid`,
          );
        }
        tree.symlinks.push({ path: guestPath, target });
      } else if (est.isDirectory()) {
        tree.dirs.push(guestPath);
        tree.dirModes.set(guestPath, est.mode & 0o7777);
        await walk(hostPath, guestPath, depth + 1);
      } else if (est.isFile()) {
        let handle;
        try {
          handle = await open(hostPath, "r");
        } catch (error) {
          throw new DinoeControlError(`cannot open rootfs file ${hostPath}: ${String(error)}`);
        }
        try {
          const fst = await handle.stat();
          if (!fst.isFile()) {
            throw new DinoeControlError(
              `host path ${hostPath}: not a regular file, directory, or symlink`,
            );
          }
          if (fst.size > limits.maxFileBytes) {
            throw new DinoeControlError(
              `limit exceeded: rootfs file ${hostPath} exceeds max_file_bytes ${limits.maxFileBytes}`,
            );
          }
          if (totalBytes + fst.size > limits.maxFsBytes) {
            throw new DinoeControlError("limit exceeded: rootfs exceeds max_fs_bytes");
          }
          const data = await readHandleBounded(handle, limits.maxFileBytes);
          if (data === undefined) {
            throw new DinoeControlError(
              `limit exceeded: rootfs file ${hostPath} exceeds max_file_bytes ${limits.maxFileBytes}`,
            );
          }
          if (totalBytes + data.length > limits.maxFsBytes) {
            throw new DinoeControlError("limit exceeded: rootfs exceeds max_fs_bytes");
          }
          totalBytes += data.length;
          tree.fileModes.set(guestPath, est.mode & 0o7777);
          tree.files.push({ path: guestPath, data });
        } finally {
          await handle.close();
        }
      } else if (est.isCharacterDevice()) {
        let big;
        try {
          big = await lstat(hostPath, { bigint: true });
        } catch (error) {
          throw new DinoeControlError(`cannot inspect rootfs entry ${hostPath}: ${String(error)}`);
        }
        const rdev = big.rdev;
        const platform = (globalThis as { process?: { platform?: string } }).process?.platform;
        let major: number;
        let minor: number;
        if (platform === "linux") {
          if (rdev >> 32n !== 0n) {
            throw new DinoeControlError(
              `host path ${hostPath}: character device major/minor is out of supported range`,
            );
          }
          const low = Number(rdev & 0xffff_ffffn);
          major = (low >>> 8) & 0xfff;
          minor = (low & 0xff) | ((low >>> 12) & 0xfff00);
        } else if (platform === "darwin") {
          const raw = Number(rdev & 0xffff_ffffn);
          major = (raw >>> 24) & 0xff;
          minor = raw & 0x00ff_ffff;
        } else {
          throw new DinoeControlError(
            `host path ${hostPath}: character devices are unsupported on this platform`,
          );
        }
        if (major > 0xfff || minor > 0xfffff) {
          throw new DinoeControlError(
            `host path ${hostPath}: character device major/minor is out of supported range`,
          );
        }
        tree.deviceModes.set(guestPath, est.mode & 0o7777);
        tree.devices.push({ path: guestPath, major, minor });
      } else {
        throw new DinoeControlError(
          `host path ${hostPath}: not a regular file, directory, symlink, or character device`,
        );
      }
    }
  }

  await walk(root, "", 0);
  return tree;
}

const MEDIA_TYPE_INDEX = "application/vnd.oci.image.index.v1+json";
const MEDIA_TYPE_MANIFEST = "application/vnd.oci.image.manifest.v1+json";
const MEDIA_TYPE_CONFIG = "application/vnd.oci.image.config.v1+json";
const REF_NAME_ANNOTATION = "org.opencontainers.image.ref.name";
const TARGET_ARCHITECTURE = "arm64";
const TARGET_OS = "linux";
const LAYER_MEDIA_TYPES = new Set([
  "application/vnd.oci.image.layer.v1.tar",
  "application/vnd.oci.image.layer.v1.tar+gzip",
  "application/vnd.oci.image.layer.v1.tar+zstd",
  "application/vnd.oci.image.layer.nondistributable.v1.tar",
  "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
  "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd",
]);

function ociLayoutError(message: string): DinoeControlError {
  return new DinoeControlError(`invalid OCI layout: ${message}`);
}
function ociManifestError(message: string): DinoeControlError {
  return new DinoeControlError(`invalid OCI manifest: ${message}`);
}
function ociConfigError(message: string): DinoeControlError {
  return new DinoeControlError(`invalid OCI config: ${message}`);
}
function ociLimitError(message: string): DinoeControlError {
  return new DinoeControlError(`OCI limit exceeded: ${message}`);
}
function ociUnsupportedMediaType(mediaType: string): DinoeControlError {
  return new DinoeControlError(`unsupported OCI media type: ${mediaType}`);
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

type OciFail = (message: string) => DinoeControlError;

interface OciPlatform {
  architecture: string;
  os: string;
  variant: string | undefined;
}

interface OciDescriptor {
  mediaType: string;
  digest: string;
  size: number;
  annotations: Map<string, string> | undefined;
  platform: OciPlatform | undefined;
}

interface OciIndex {
  schemaVersion: number;
  mediaType: string | undefined;
  manifests: OciDescriptor[];
}

interface OciManifest {
  schemaVersion: number;
  mediaType: string | undefined;
  config: OciDescriptor;
  layers: OciDescriptor[];
}

interface OciConfig {
  architecture: string;
  os: string;
  rootfs: { type: string; diff_ids: string[] };
}

function parseSha256Digest(digest: string, fail: OciFail): string {
  if (!digest.startsWith("sha256:")) {
    throw fail(
      `unsupported digest algorithm in ${JSON.stringify(digest)} (only sha256 is supported)`,
    );
  }
  const hex = digest.slice("sha256:".length);
  if (!/^[0-9a-f]{64}$/.test(hex)) {
    throw fail(`invalid sha256 digest ${JSON.stringify(digest)}: expected 64 lowercase hex digits`);
  }
  return hex;
}

function expectJsonObject(value: unknown, what: string, fail: OciFail): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw fail(`${what} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function expectJsonString(
  obj: Record<string, unknown>,
  key: string,
  what: string,
  fail: OciFail,
): string {
  const value = obj[key];
  if (typeof value !== "string") throw fail(`${what}.${key} must be a string`);
  return value;
}

function optionalJsonString(
  obj: Record<string, unknown>,
  key: string,
  what: string,
  fail: OciFail,
): string | undefined {
  const value = obj[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") throw fail(`${what}.${key} must be a string`);
  return value;
}

function parseJsonBytes(
  bytes: Uint8Array,
  what: string,
  fail: OciFail,
): unknown {
  let text: string;
  try {
    text = decodeStrictUtf8(bytes, `${what} is not valid UTF-8`);
  } catch {
    throw fail(`malformed JSON in ${what}: invalid UTF-8`);
  }
  try {
    return JSON.parse(text) as unknown;
  } catch (error) {
    throw fail(`malformed JSON in ${what}: ${errorText(error)}`);
  }
}

function parseOciDescriptor(value: unknown, what: string, fail: OciFail): OciDescriptor {
  const obj = expectJsonObject(value, what, fail);
  const mediaType = expectJsonString(obj, "mediaType", what, fail);
  const digest = expectJsonString(obj, "digest", what, fail);
  parseSha256Digest(digest, fail);
  const rawSize = obj.size;
  if (
    typeof rawSize !== "number" ||
    !Number.isSafeInteger(rawSize) ||
    rawSize < 0
  ) {
    throw fail(`${what}.size must be a non-negative integer`);
  }
  let annotations: Map<string, string> | undefined;
  const rawAnnotations = obj.annotations;
  if (rawAnnotations !== undefined && rawAnnotations !== null) {
    const annObj = expectJsonObject(rawAnnotations, `${what}.annotations`, fail);
    const map = new Map<string, string>();
    for (const [key, rawValue] of Object.entries(annObj)) {
      if (typeof rawValue !== "string") {
        throw fail(`${what}.annotations[${JSON.stringify(key)}] must be a string`);
      }
      map.set(key, rawValue);
    }
    annotations = map;
  }
  let platform: OciPlatform | undefined;
  const rawPlatform = obj.platform;
  if (rawPlatform !== undefined && rawPlatform !== null) {
    const platformObj = expectJsonObject(rawPlatform, `${what}.platform`, fail);
    const architecture = expectJsonString(
      platformObj,
      "architecture",
      `${what}.platform`,
      fail,
    );
    const os = expectJsonString(platformObj, "os", `${what}.platform`, fail);
    const variant = optionalJsonString(platformObj, "variant", `${what}.platform`, fail);
    platform = { architecture, os, variant };
  }
  return { mediaType, digest, size: rawSize, annotations, platform };
}

function parseOptionalAnnotations(
  obj: Record<string, unknown>,
  what: string,
  fail: OciFail,
): void {
  const raw = obj.annotations;
  if (raw === undefined || raw === null) return;
  const annObj = expectJsonObject(raw, `${what}.annotations`, fail);
  for (const [key, value] of Object.entries(annObj)) {
    if (typeof value !== "string") {
      throw fail(`${what}.annotations[${JSON.stringify(key)}] must be a string`);
    }
  }
}

function parseOciIndex(bytes: Uint8Array, what: string, fail: OciFail): OciIndex {
  const obj = expectJsonObject(parseJsonBytes(bytes, what, fail), what, fail);
  parseOptionalAnnotations(obj, what, fail);
  const schemaVersion = obj.schemaVersion;
  if (typeof schemaVersion !== "number" || schemaVersion !== 2) {
    throw fail(
      `${what} has unsupported schemaVersion ${JSON.stringify(schemaVersion)}, expected 2`,
    );
  }
  const mediaType = optionalJsonString(obj, "mediaType", what, fail);
  if (mediaType !== undefined && mediaType !== MEDIA_TYPE_INDEX) {
    throw fail(
      `${what} has unexpected mediaType ${JSON.stringify(mediaType)}, expected ${JSON.stringify(MEDIA_TYPE_INDEX)}`,
    );
  }
  const rawManifests = obj.manifests;
  if (!Array.isArray(rawManifests)) throw fail(`${what}.manifests must be an array`);
  const manifests = rawManifests.map((item, i) =>
    parseOciDescriptor(item, `${what}.manifests[${i}]`, fail),
  );
  return { schemaVersion: 2, mediaType, manifests };
}

function parseOciManifest(bytes: Uint8Array): OciManifest {
  const fail = ociManifestError;
  const obj = expectJsonObject(parseJsonBytes(bytes, "image manifest", fail), "image manifest", fail);
  parseOptionalAnnotations(obj, "image manifest", fail);
  const schemaVersion = obj.schemaVersion;
  if (typeof schemaVersion !== "number" || schemaVersion !== 2) {
    throw ociManifestError(
      `unsupported schemaVersion ${JSON.stringify(schemaVersion)}, expected 2`,
    );
  }
  const mediaType = optionalJsonString(obj, "mediaType", "image manifest", fail);
  if (mediaType !== undefined && mediaType !== MEDIA_TYPE_MANIFEST) {
    throw ociManifestError(
      `unexpected mediaType ${JSON.stringify(mediaType)}, expected ${JSON.stringify(MEDIA_TYPE_MANIFEST)}`,
    );
  }
  if (obj.config === undefined) throw ociManifestError("image manifest.config is required");
  const config = parseOciDescriptor(obj.config, "image manifest.config", fail);
  if (config.mediaType !== MEDIA_TYPE_CONFIG) {
    throw ociManifestError(
      `config mediaType ${JSON.stringify(config.mediaType)} is not ${JSON.stringify(MEDIA_TYPE_CONFIG)}`,
    );
  }
  const rawLayers = obj.layers;
  if (!Array.isArray(rawLayers)) throw ociManifestError("image manifest.layers must be an array");
  const layers = rawLayers.map((item, i) =>
    parseOciDescriptor(item, `image manifest.layers[${i}]`, fail),
  );
  return { schemaVersion: 2, mediaType, config, layers };
}

function parseOciConfig(bytes: Uint8Array): OciConfig {
  const fail = ociConfigError;
  const obj = expectJsonObject(parseJsonBytes(bytes, "image config", fail), "image config", fail);
  const architecture = expectJsonString(obj, "architecture", "image config", fail);
  const os = expectJsonString(obj, "os", "image config", fail);
  if (obj.rootfs === undefined) throw ociConfigError("image config.rootfs is required");
  const rootfsObj = expectJsonObject(obj.rootfs, "image config.rootfs", fail);
  const type = expectJsonString(rootfsObj, "type", "image config.rootfs", fail);
  const rawDiffIds = rootfsObj.diff_ids;
  if (!Array.isArray(rawDiffIds)) {
    throw ociConfigError("image config.rootfs.diff_ids must be an array");
  }
  const diffIds: string[] = [];
  for (let i = 0; i < rawDiffIds.length; i += 1) {
    const value = rawDiffIds[i];
    if (typeof value !== "string") {
      throw ociConfigError(`image config.rootfs.diff_ids[${i}] must be a string`);
    }
    diffIds.push(value);
  }
  return { architecture, os, rootfs: { type, diff_ids: diffIds } };
}

function ociPlatformMatches(descriptor: OciDescriptor): boolean {
  const platform = descriptor.platform;
  if (platform === undefined) return true;
  return (
    platform.os === TARGET_OS &&
    platform.architecture === TARGET_ARCHITECTURE &&
    (platform.variant === undefined || platform.variant === "v8")
  );
}

class OciLayoutReader {
  readonly #root: string;
  descriptors = 0;
  metadataBytes = 0;

  constructor(root: string) {
    this.#root = root;
  }

  bumpDescriptor(): void {
    this.descriptors += 1;
    if (this.descriptors > MAX_OCI_DESCRIPTORS) {
      throw ociLayoutError(
        `too many index descriptors examined (limit ${MAX_OCI_DESCRIPTORS})`,
      );
    }
  }

  chargeMetadata(bytes: number): void {
    this.metadataBytes += bytes;
    if (this.metadataBytes > MAX_OCI_INDEX_TOTAL_BYTES) {
      throw ociLimitError(`layout metadata reads exceed ${MAX_OCI_INDEX_TOTAL_BYTES} bytes`);
    }
  }

  async requireRealDir(path: string, label: string): Promise<void> {
    let st;
    try {
      st = await lstat(path);
    } catch (error) {
      if (errno(error) === "ENOENT") throw ociLayoutError(`missing ${label} ${path}`);
      throw ociLayoutError(`cannot inspect ${label} ${path}: ${errorText(error)}`);
    }
    if (!st.isDirectory()) throw ociLayoutError(`${label} ${path} is not a real directory`);
  }

  async readRegular(path: string, max: number, what: string): Promise<Uint8Array> {
    const read = await readBounded(path, max);
    if (read.kind === "missing") throw ociLayoutError(`missing ${what} at ${path}`);
    if (read.kind === "not-regular") {
      throw ociLayoutError(`${what} ${path} is not a regular file`);
    }
    if (read.kind === "too-large") throw ociLimitError(`${what} exceeds ${max} bytes`);
    return read.data;
  }

  async readBlob(descriptor: OciDescriptor, max: number, what: string): Promise<Uint8Array> {
    const hex = parseSha256Digest(descriptor.digest, ociLayoutError);
    if (descriptor.size > max) {
      throw ociLimitError(
        `${what} blob ${descriptor.digest} size ${descriptor.size} exceeds limit ${max} bytes`,
      );
    }
    const blobs = join(this.#root, "blobs");
    await this.requireRealDir(blobs, "blobs directory");
    const algorithmDir = join(blobs, "sha256");
    await this.requireRealDir(algorithmDir, "blobs/sha256 directory");
    const path = join(algorithmDir, hex);
    const bytes = await this.readRegular(path, max, `${what} blob ${descriptor.digest}`);
    if (bytes.length !== descriptor.size) {
      throw ociLayoutError(
        `${what} blob ${descriptor.digest} size mismatch: descriptor ${descriptor.size}, actual ${bytes.length}`,
      );
    }
    const actual = createHash("sha256").update(bytes).digest("hex");
    if (actual !== hex) {
      throw ociLayoutError(
        `${what} blob ${descriptor.digest} digest mismatch: actual sha256:${actual}`,
      );
    }
    return bytes;
  }

  async readMetadataBlob(descriptor: OciDescriptor, what: string): Promise<Uint8Array> {
    const bytes = await this.readBlob(descriptor, MAX_OCI_JSON_BYTES, what);
    this.chargeMetadata(bytes.length);
    return bytes;
  }
}

async function searchNestedOciIndex(
  reader: OciLayoutReader,
  descriptor: OciDescriptor,
  depth: number,
): Promise<OciDescriptor | undefined> {
  if (depth > MAX_OCI_INDEX_DEPTH) {
    throw ociLayoutError(`nested image index depth exceeds ${MAX_OCI_INDEX_DEPTH}`);
  }
  const bytes = await reader.readMetadataBlob(descriptor, "nested image index");
  const index = parseOciIndex(bytes, "nested image index", ociLayoutError);
  for (const child of index.manifests) {
    reader.bumpDescriptor();
    if (child.mediaType === MEDIA_TYPE_INDEX) {
      const found = await searchNestedOciIndex(reader, child, depth + 1);
      if (found !== undefined) return found;
    } else if (child.mediaType === MEDIA_TYPE_MANIFEST) {
      if (ociPlatformMatches(child)) return child;
    }
  }
  return undefined;
}

async function selectOciManifest(
  reader: OciLayoutReader,
  index: OciIndex,
  reference: string | undefined,
): Promise<OciDescriptor> {
  if (reference !== undefined) {
    for (const descriptor of index.manifests) {
      reader.bumpDescriptor();
      const matches =
        descriptor.annotations?.get(REF_NAME_ANNOTATION) === reference ||
        descriptor.digest === reference;
      if (!matches) continue;
      if (descriptor.mediaType === MEDIA_TYPE_INDEX) {
        const found = await searchNestedOciIndex(reader, descriptor, 1);
        if (found === undefined) {
          throw ociLayoutError(`referenced index ${JSON.stringify(reference)} has no linux/arm64 manifest`);
        }
        return found;
      }
      if (descriptor.mediaType === MEDIA_TYPE_MANIFEST) {
        if (ociPlatformMatches(descriptor)) return descriptor;
        throw ociLayoutError(
          `referenced manifest ${JSON.stringify(reference)} is not compatible with linux/arm64`,
        );
      }
      throw ociUnsupportedMediaType(descriptor.mediaType);
    }
    throw ociLayoutError(`reference ${JSON.stringify(reference)} not found in index.json`);
  }
  for (const descriptor of index.manifests) {
    reader.bumpDescriptor();
    if (descriptor.mediaType === MEDIA_TYPE_INDEX) {
      const found = await searchNestedOciIndex(reader, descriptor, 1);
      if (found !== undefined) return found;
    } else if (descriptor.mediaType === MEDIA_TYPE_MANIFEST) {
      if (ociPlatformMatches(descriptor)) return descriptor;
    }
  }
  throw ociLayoutError("no manifest compatible with linux/arm64 found");
}

async function applyOciLayout(
  layoutRoot: string,
  reference: string | undefined,
  image: FilesystemImage,
): Promise<void> {
  if (layoutRoot.length === 0) {
    throw ociLayoutError("layout path is empty");
  }
  // Lexically normalize before lstat: trailing separators and "/." would make
  // lstat follow a symlink-to-directory and bypass the real-directory check.
  const normalizedRoot = resolve(layoutRoot);
  let rootStat;
  try {
    rootStat = await lstat(normalizedRoot);
  } catch (error) {
    throw ociLayoutError(`cannot inspect layout directory ${normalizedRoot}: ${errorText(error)}`);
  }
  if (!rootStat.isDirectory()) {
    throw ociLayoutError(`layout path ${normalizedRoot} is not a directory`);
  }
  const reader = new OciLayoutReader(normalizedRoot);
  const layoutBytes = await reader.readRegular(join(normalizedRoot, "oci-layout"), MAX_OCI_JSON_BYTES, "oci-layout");
  const layoutObj = expectJsonObject(
    parseJsonBytes(layoutBytes, "oci-layout", ociLayoutError),
    "oci-layout",
    ociLayoutError,
  );
  const layoutVersion = expectJsonString(layoutObj, "imageLayoutVersion", "oci-layout", ociLayoutError);
  if (layoutVersion !== "1.0.0") {
    throw ociLayoutError(
      `unsupported imageLayoutVersion ${JSON.stringify(layoutVersion)}, expected "1.0.0"`,
    );
  }
  const indexBytes = await reader.readRegular(join(normalizedRoot, "index.json"), MAX_OCI_JSON_BYTES, "index.json");
  const index = parseOciIndex(indexBytes, "index.json", ociLayoutError);
  reader.chargeMetadata(layoutBytes.length + indexBytes.length);
  const selected = await selectOciManifest(reader, index, reference);

  const manifestBytes = await reader.readMetadataBlob(selected, "image manifest");
  await applyOciManifestBytes(
    manifestBytes,
    (descriptor, what) => reader.readMetadataBlob(descriptor, what),
    (descriptor, max, what) => reader.readBlob(descriptor, max, what),
    image,
  );
}

async function applyOciManifestBytes(
  manifestBytes: Uint8Array,
  readMetadata: (descriptor: OciDescriptor, what: string) => Promise<Uint8Array>,
  readBlob: (descriptor: OciDescriptor, max: number, what: string) => Promise<Uint8Array>,
  image: FilesystemImage,
): Promise<void> {
  const manifest = parseOciManifest(manifestBytes);
  if (manifest.layers.length > MAX_OCI_LAYERS) {
    throw ociLimitError(
      `image manifest has ${manifest.layers.length} layers, limit is ${MAX_OCI_LAYERS}`,
    );
  }
  let totalLayerBytes = 0;
  for (let i = 0; i < manifest.layers.length; i += 1) {
    const layer = manifest.layers[i];
    if (layer === undefined) throw ociManifestError(`missing layer descriptor ${i}`);
    parseSha256Digest(layer.digest, (message) => ociManifestError(`invalid layer descriptor ${i}: ${message}`));
    if (!LAYER_MEDIA_TYPES.has(layer.mediaType)) {
      throw ociUnsupportedMediaType(layer.mediaType);
    }
    totalLayerBytes += layer.size;
    if (!Number.isSafeInteger(totalLayerBytes) || totalLayerBytes > MAX_OCI_TOTAL_LAYER_BYTES) {
      throw ociLimitError(
        `total layer blob size ${totalLayerBytes} exceeds limit ${MAX_OCI_TOTAL_LAYER_BYTES} bytes`,
      );
    }
  }
  const configBytes = await readMetadata(manifest.config, "image config");
  const config = parseOciConfig(configBytes);
  if (config.architecture !== TARGET_ARCHITECTURE) {
    throw ociConfigError(
      `unsupported architecture ${JSON.stringify(config.architecture)}, expected ${JSON.stringify(TARGET_ARCHITECTURE)}`,
    );
  }
  if (config.os !== TARGET_OS) {
    throw ociConfigError(
      `unsupported os ${JSON.stringify(config.os)}, expected ${JSON.stringify(TARGET_OS)}`,
    );
  }
  if (config.rootfs.type !== "layers") {
    throw ociConfigError(
      `unsupported rootfs.type ${JSON.stringify(config.rootfs.type)}, expected "layers"`,
    );
  }
  if (config.rootfs.diff_ids.length !== manifest.layers.length) {
    throw ociConfigError(
      `rootfs.diff_ids has ${config.rootfs.diff_ids.length} entries but manifest has ${manifest.layers.length} layers`,
    );
  }
  for (let i = 0; i < config.rootfs.diff_ids.length; i += 1) {
    const diffId = config.rootfs.diff_ids[i];
    if (diffId === undefined) throw ociConfigError(`missing rootfs.diff_ids[${i}]`);
    parseSha256Digest(diffId, (message) => ociConfigError(`invalid rootfs.diff_ids[${i}]: ${message}`));
  }
  for (let i = 0; i < manifest.layers.length; i += 1) {
    const layer = manifest.layers[i];
    const diffId = config.rootfs.diff_ids[i];
    if (layer === undefined || diffId === undefined) {
      throw ociConfigError(`missing layer ${i} descriptor or diff_id`);
    }
    const blob = await readBlob(layer, MAX_OCI_BLOB_BYTES, `layer ${i}`);
    try {
      image.applyOciLayer(layer.mediaType, blob, diffId);
    } catch (error) {
      const message = errorText(error);
      const prefix = "invalid OCI layer: ";
      if (message.startsWith(prefix)) {
        throw new DinoeControlError(`${prefix}layer ${i}: ${message.slice(prefix.length)}`);
      }
      throw error;
    }
  }
}

async function applyOciRegistry(
  reference: string,
  policy: RegistryPolicy,
  image: FilesystemImage,
): Promise<void> {
  const source = await openRegistryImage(reference, policy);
  let descriptors = 0;
  let metadataBytes = 0;
  const bumpDescriptor = (): void => {
    descriptors += 1;
    if (descriptors > MAX_OCI_DESCRIPTORS) {
      throw ociLimitError(
        `too many index descriptors examined (limit ${MAX_OCI_DESCRIPTORS})`,
      );
    }
  };
  const chargeMetadata = (bytes: number): void => {
    metadataBytes += bytes;
    if (metadataBytes > MAX_OCI_INDEX_TOTAL_BYTES) {
      throw ociLimitError(
        `registry metadata reads exceed ${MAX_OCI_INDEX_TOTAL_BYTES} bytes`,
      );
    }
  };
  const readManifestMetadata = async (
    descriptor: OciDescriptor,
    what: string,
  ): Promise<Uint8Array> => {
    const bytes = await source.fetchManifest(descriptor, what);
    chargeMetadata(bytes.length);
    return bytes;
  };
  const readBlobMetadata = async (
    descriptor: OciDescriptor,
    what: string,
  ): Promise<Uint8Array> => {
    const bytes = await source.readBlob(descriptor, MAX_OCI_JSON_BYTES, what);
    chargeMetadata(bytes.length);
    return bytes;
  };
  const indexFail = (message: string): Error =>
    new Error(`OCI registry pull failed: invalid image index: ${message}`);
  const searchNested = async (
    descriptor: OciDescriptor,
    depth: number,
  ): Promise<OciDescriptor | undefined> => {
    if (depth > MAX_OCI_INDEX_DEPTH) {
      throw ociLimitError(`nested image index depth exceeds ${MAX_OCI_INDEX_DEPTH}`);
    }
    const bytes = await readManifestMetadata(descriptor, "nested image index");
    const index = parseOciIndex(bytes, "nested image index", indexFail);
    for (const child of index.manifests) {
      bumpDescriptor();
      if (child.mediaType === MEDIA_TYPE_INDEX) {
        const found = await searchNested(child, depth + 1);
        if (found !== undefined) return found;
      } else if (child.mediaType === MEDIA_TYPE_MANIFEST && ociPlatformMatches(child)) {
        return child;
      }
    }
    return undefined;
  };
  const selectFromIndex = async (index: OciIndex): Promise<OciDescriptor> => {
    for (const descriptor of index.manifests) {
      bumpDescriptor();
      if (descriptor.mediaType === MEDIA_TYPE_INDEX) {
        const found = await searchNested(descriptor, 1);
        if (found !== undefined) return found;
      } else if (
        descriptor.mediaType === MEDIA_TYPE_MANIFEST &&
        ociPlatformMatches(descriptor)
      ) {
        return descriptor;
      }
    }
    throw new Error("OCI registry pull failed: no manifest compatible with linux/arm64 found");
  };

  chargeMetadata(source.root.bytes.length);
  let manifestBytes: Uint8Array;
  if (source.root.mediaType === MEDIA_TYPE_INDEX) {
    const index = parseOciIndex(source.root.bytes, "image index", indexFail);
    const selected = await selectFromIndex(index);
    manifestBytes = await readManifestMetadata(selected, "image manifest");
  } else {
    manifestBytes = source.root.bytes;
  }
  await applyOciManifestBytes(
    manifestBytes,
    readBlobMetadata,
    (descriptor, max, what) => source.readBlob(descriptor, max, what),
    image,
  );
}

async function buildImage(options: CreateOptions): Promise<FilesystemImage> {
  if (options.rootfs !== undefined && options.ociLayout !== undefined) {
    throw new DinoeControlError("options rootfs and ociLayout are mutually exclusive");
  }
  if (options.ociImage !== undefined) {
    if (
      options.rootfs !== undefined ||
      options.ociLayout !== undefined ||
      options.ociRef !== undefined
    ) {
      throw new DinoeControlError(
        "options ociImage and rootfs/ociLayout/ociRef are mutually exclusive",
      );
    }
    if (typeof options.ociImage !== "string" || options.ociImage.length === 0) {
      throw new DinoeControlError("ociImage must be a non-empty string");
    }
    if (options.registryPolicy === undefined) {
      throw new DinoeControlError("ociImage requires registryPolicy");
    }
  } else if (options.registryPolicy !== undefined) {
    throw new DinoeControlError("registryPolicy requires ociImage");
  }
  if (options.ociRef !== undefined && options.ociLayout === undefined) {
    throw new DinoeControlError("ociRef requires ociLayout");
  }
  if (options.ociLayout !== undefined && typeof options.ociLayout !== "string") {
    throw new DinoeControlError("ociLayout must be a string");
  }
  if (options.ociRef !== undefined && typeof options.ociRef !== "string") {
    throw new DinoeControlError("ociRef must be a string");
  }
  const tree = options.rootfs !== undefined ? await collectRootfs(options.rootfs) : undefined;
  const image = await FilesystemImage.createEmpty();
  try {
    if (tree) {
      image.addDir("/", tree.rootMode);
      for (const dir of tree.dirs) {
        image.addDir(dir, tree.dirModes.get(dir) ?? 0o755);
      }
      for (const file of tree.files) {
        image.addFile(file.path, file.data, tree.fileModes.get(file.path) ?? 0o644);
      }
      for (const device of tree.devices) {
        image.addCharDevice(
          device.path,
          device.major,
          device.minor,
          tree.deviceModes.get(device.path) ?? 0o666,
        );
      }
      for (const link of tree.symlinks) image.addSymlink(link.path, link.target);
    }
    if (options.ociLayout !== undefined) {
      await applyOciLayout(options.ociLayout, options.ociRef, image);
    }
    if (options.ociImage !== undefined && options.registryPolicy !== undefined) {
      await applyOciRegistry(options.ociImage, options.registryPolicy, image);
    }
    for (const dir of options.dirs ?? []) image.addDir(dir);
    for (const [path, data] of Object.entries(options.files ?? {})) {
      const bytes = toBytes(data);
      if (bytes.length > DEFAULT_LIMITS.maxFileBytes) {
        throw new DinoeControlError("limit exceeded: preloaded files exceed max_file_bytes");
      }
      image.addFile(path, bytes);
    }
    for (const device of options.devices ?? []) {
      image.addCharDevice(device.path, device.major, device.minor, device.mode);
    }
    for (const [path, target] of Object.entries(options.symlinks ?? {})) {
      image.addSymlink(path, target);
    }
    image.addDefaultDevices();
    image.validate();
    return image;
  } catch (error) {
    image.close();
    throw error;
  }
}

/** Directory-backed named sandbox store with CLI/Rust-compatible layout. */
export class LocalSandboxStore {
  readonly #root: string;

  constructor(storeDir: string) {
    if (typeof storeDir !== "string" || storeDir.length === 0) {
      throw new DinoeError("store directory must not be empty");
    }
    this.#root = resolve(storeDir);
  }

  /** Absolute path of the store root. */
  get root(): string {
    return this.#root;
  }

  #sandboxesDir(): string {
    return join(this.#root, SANDBOXES_DIR);
  }

  #sandboxDir(name: string): string {
    validateName("sandbox", name);
    return join(this.#sandboxesDir(), name);
  }

  async #readManifest(name: string): Promise<ParsedManifest> {
    if (!(await realDirState(this.#sandboxesDir(), "sandboxes directory"))) {
      throw new DinoeControlError(`sandbox ${JSON.stringify(name)} not found`);
    }
    const dir = this.#sandboxDir(name);
    let st;
    try {
      st = await lstat(dir);
    } catch (error) {
      if (errno(error) === "ENOENT") {
        throw new DinoeControlError(`sandbox ${JSON.stringify(name)} not found`);
      }
      throw error;
    }
    if (!st.isDirectory()) {
      throw invalidManifest(name, "sandbox path is not a directory");
    }
    const read = await readBounded(join(dir, MANIFEST_FILE), MAX_MANIFEST_BYTES);
    if (read.kind === "missing") throw invalidManifest(name, "missing meta.json");
    if (read.kind === "not-regular") throw invalidManifest(name, "meta.json is not a regular file");
    if (read.kind === "too-large") {
      throw invalidManifest(name, `meta.json exceeds ${MAX_MANIFEST_BYTES} bytes`);
    }
    return parseManifest(read.data, name);
  }

  async #readSnapshotNames(name: string): Promise<string[]> {
    const dir = join(this.#sandboxDir(name), SNAPSHOTS_DIR);
    if (!(await realDirState(dir, `snapshots directory for sandbox ${JSON.stringify(name)}`))) {
      return [];
    }
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch (error) {
      if (errno(error) === "ENOENT") return [];
      throw error;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const names: string[] = [];
    for (const entry of entries) {
      const fileName = entry.name;
      if (fileName.startsWith(".")) continue;
      if (!fileName.endsWith(".dinoefs")) {
        throw new DinoeControlError(
          `corrupt store: unexpected snapshot entry ${JSON.stringify(fileName)} in ${dir}`,
        );
      }
      const snapshot = fileName.slice(0, -".dinoefs".length);
      try {
        validateName("snapshot", snapshot);
      } catch {
        throw new DinoeControlError(
          `corrupt store: invalid snapshot entry ${JSON.stringify(fileName)} in ${dir}`,
        );
      }
      if (!entry.isFile()) {
        throw new DinoeControlError(
          `invalid filesystem image in sandbox ${JSON.stringify(name)}: snapshot ${JSON.stringify(snapshot)} is not a regular file`,
        );
      }
      names.push(snapshot);
    }
    names.sort();
    return names;
  }

  async #decodeImage(name: string, bytes: Uint8Array, label = "fs.dinoefs"): Promise<FilesystemImage> {
    const prefix = label === "fs.dinoefs" ? "" : `${label}: `;
    const message = (error: unknown) => error instanceof Error ? error.message : String(error);
    let image: FilesystemImage;
    try {
      image = await FilesystemImage.fromBytes(bytes);
    } catch (error) {
      throw new DinoeControlError(
        `invalid filesystem image in sandbox ${JSON.stringify(name)}: ${prefix}${message(error)}`,
      );
    }
    try {
      image.validate();
    } catch (error) {
      image.close();
      throw new DinoeControlError(
        `invalid filesystem image in sandbox ${JSON.stringify(name)}: ${prefix}${message(error)}`,
      );
    }
    return image;
  }

  async #ensureNoSession(name: string): Promise<void> {
    const path = join(this.#sandboxDir(name), SESSION_FILE);
    let st;
    try {
      st = await lstat(path);
    } catch (error) {
      if (errno(error) === "ENOENT") return;
      throw error;
    }
    if (!st.isFile()) {
      throw new DinoeControlError(
        `corrupt store: session snapshot for sandbox ${JSON.stringify(name)} is not a regular file`,
      );
    }
    throw new DinoeControlError(
      `sandbox ${JSON.stringify(name)} has a detached shell session; resume it with \`dinoe shell ${name}\` or remove it with \`dinoe rm ${name}\``,
    );
  }

  async #loadImage(
    name: string,
  ): Promise<{ manifest: ParsedManifest; image: FilesystemImage; bytes: Uint8Array }> {
    await this.#ensureNoSession(name);
    const manifest = await this.#readManifest(name);
    const path = join(this.#sandboxDir(name), IMAGE_FILE);
    const read = await readBounded(path, MAX_ENCODED_FILESYSTEM_BYTES);
    if (read.kind === "missing") {
      throw new DinoeControlError(
        `invalid filesystem image in sandbox ${JSON.stringify(name)}: missing fs.dinoefs`,
      );
    }
    if (read.kind === "not-regular") {
      throw new DinoeControlError(
        `invalid filesystem image in sandbox ${JSON.stringify(name)}: fs.dinoefs is not a regular file`,
      );
    }
    if (read.kind === "too-large") {
      throw new DinoeControlError(
        `invalid filesystem image in sandbox ${JSON.stringify(name)}: fs.dinoefs exceeds size limit`,
      );
    }
    const image = await this.#decodeImage(name, read.data);
    try {
      const bytes = image.toBytes();
      return { manifest, image, bytes };
    } catch (error) {
      image.close();
      throw error;
    }
  }

  async #loadSnapshot(
    name: string,
    snapshot: string,
  ): Promise<{ manifest: ParsedManifest; image: FilesystemImage; bytes: Uint8Array }> {
    validateName("snapshot", snapshot);
    const manifest = await this.#readManifest(name);
    const snapshotsDir = join(this.#sandboxDir(name), SNAPSHOTS_DIR);
    if (
      !(await realDirState(
        snapshotsDir,
        `snapshots directory for sandbox ${JSON.stringify(name)}`,
      ))
    ) {
      throw new DinoeControlError(
        `snapshot ${JSON.stringify(snapshot)} not found in sandbox ${JSON.stringify(name)}`,
      );
    }
    const path = join(snapshotsDir, `${snapshot}.dinoefs`);
    const read = await readBounded(path, MAX_ENCODED_FILESYSTEM_BYTES);
    if (read.kind === "missing") {
      throw new DinoeControlError(
        `snapshot ${JSON.stringify(snapshot)} not found in sandbox ${JSON.stringify(name)}`,
      );
    }
    if (read.kind === "not-regular") {
      throw new DinoeControlError(
        `invalid filesystem image in sandbox ${JSON.stringify(name)}: snapshot ${JSON.stringify(snapshot)} is not a regular file`,
      );
    }
    if (read.kind === "too-large") {
      throw new DinoeControlError(
        `invalid filesystem image in sandbox ${JSON.stringify(name)}: snapshot ${JSON.stringify(snapshot)} exceeds size limit`,
      );
    }
    const image = await this.#decodeImage(name, read.data, `snapshot ${snapshot}`);
    try {
      const bytes = image.toBytes();
      return { manifest, image, bytes };
    } catch (error) {
      image.close();
      throw error;
    }
  }

  async #createWithImage(
    name: string,
    imageBytes: Uint8Array,
    manifest: ParsedManifest,
  ): Promise<SandboxInfo> {
    const seed = manifest.seed;
    validateName("sandbox", name);
    const sandboxes = this.#sandboxesDir();
    if (!(await realDirState(sandboxes, "sandboxes directory"))) {
      await mkdir(sandboxes, { recursive: true });
      if (!(await realDirState(sandboxes, "sandboxes directory"))) {
        throw new DinoeControlError(
          `corrupt store: sandboxes directory ${sandboxes} is not a real directory`,
        );
      }
    }
    const dest = join(sandboxes, name);
    let destExists = false;
    try {
      await lstat(dest);
      destExists = true;
    } catch (error) {
      if (errno(error) !== "ENOENT") throw error;
    }
    if (destExists) throw new DinoeControlError(`sandbox ${JSON.stringify(name)} already exists`);
    let temp: string | undefined;
    let tempCreated = false;
    try {
      for (let i = 0; i < 1024 && !tempCreated; i += 1) {
        const candidate = nextTempPath(sandboxes);
        try {
          await mkdir(candidate);
          temp = candidate;
          tempCreated = true;
        } catch (error) {
          if (errno(error) !== "EEXIST") throw error;
        }
      }
      if (!temp || !tempCreated) {
        throw new DinoeControlError("could not allocate a temporary sandbox directory");
      }
      await writeNewFileSync(join(temp, MANIFEST_FILE), manifestBytes(name, manifest));
      await writeNewFileSync(join(temp, IMAGE_FILE), imageBytes);
      await mkdir(join(temp, SNAPSHOTS_DIR));
      try {
        await rename(temp, dest);
      } catch (error) {
        try {
          await lstat(dest);
          throw new DinoeControlError(`sandbox ${JSON.stringify(name)} already exists`);
        } catch (check) {
          if (check instanceof DinoeError) throw check;
          throw error;
        }
      }
      temp = undefined;
    } finally {
      if (temp !== undefined && tempCreated) {
        try {
          await rm(temp, { recursive: true, force: true });
        } catch {
          // ignore cleanup failure
        }
      }
    }
    return { name, seed: seed.toString(), snapshots: [] };
  }

  /** Create a named sandbox from a host rootfs and/or inline files. */
  async create(name: string, options: CreateOptions = {}): Promise<SandboxInfo> {
    try {
      validateName("sandbox", name);
      const seed = options.seed === undefined ? DEFAULT_SEED : parseU64(options.seed, "seed");
      const identity = validateIdentity(
        options.uid === undefined ? 1000 : options.uid,
        options.gid === undefined ? 1000 : options.gid,
        options.groups === undefined ? [] : options.groups,
      );
      const image = await buildImage(options);
      try {
        return await this.#createWithImage(name, image.toBytes(), { seed, identity });
      } finally {
        image.close();
      }
    } catch (error) {
      throw asDinoeError(error);
    }
  }

  /** Run a guest program in a named sandbox, persisting resulting filesystem state. */
  async exec(name: string, program: string, options: ExecOptions = {}): Promise<RunResult> {
    try {
      if (typeof program !== "string" || program.length === 0 || program.includes("\0")) {
        throw new DinoeControlError(
          `guest program ${JSON.stringify(program)} not found or not a regular file in sandbox ${JSON.stringify(name)}`,
        );
      }
      const loaded = await this.#loadImage(name);
      let identity: { uid: number; gid: number; groups: number[] };
      let programBytes: Uint8Array | undefined;
      try {
        identity = validateIdentity(
          options.uid === undefined ? loaded.manifest.identity.uid : options.uid,
          options.gid === undefined ? loaded.manifest.identity.gid : options.gid,
          options.groups === undefined ? loaded.manifest.identity.groups : options.groups,
        );
        programBytes = loaded.image.readFile(program);
      } finally {
        loaded.image.close();
      }
      if (programBytes === undefined) {
        throw new DinoeControlError(
          `guest program ${JSON.stringify(program)} not found or not a regular file in sandbox ${JSON.stringify(name)}`,
        );
      }
      const seed =
        options.seed === undefined ? loaded.manifest.seed : parseU64(options.seed, "seed");
      let builder = Sandbox.builder()
        .program(programBytes)
        .programName(program)
        .filesystemImage(loaded.bytes)
        .uid(identity.uid)
        .gid(identity.gid)
        .groups(identity.groups)
        .seed(seed);
      if (options.args) builder = builder.arg(...options.args);
      if (options.env) {
        for (const [key, value] of Object.entries(options.env)) builder = builder.env(key, value);
      }
      if (options.stdin !== undefined) builder = builder.stdin(options.stdin);
      if (options.maxSteps !== undefined) builder = builder.maxSteps(options.maxSteps);
      if (options.maxOutputBytes !== undefined) {
        builder = builder.maxOutputBytes(options.maxOutputBytes);
      }
      const sandbox = await builder.create();
      let result: RunResult;
      let updatedBytes: Uint8Array;
      try {
        result = await sandbox.run();
        updatedBytes = sandbox.filesystemImage();
      } finally {
        sandbox.close();
      }
      const updated = await this.#decodeImage(name, updatedBytes);
      try {
        updated.validate();
      } finally {
        updated.close();
      }
      await atomicWriteReplace(join(this.#sandboxDir(name), IMAGE_FILE), updatedBytes);
      return result;
    } catch (error) {
      throw asDinoeError(error);
    }
  }

  /** Create an immutable filesystem snapshot of a sandbox. */
  async snap(name: string, snapshot: string): Promise<SandboxInfo> {
    try {
      validateName("sandbox", name);
      validateName("snapshot", snapshot);
      const loaded = await this.#loadImage(name);
      loaded.image.close();
      const dir = join(this.#sandboxDir(name), SNAPSHOTS_DIR);
      if (
        !(await realDirState(
          dir,
          `snapshots directory for sandbox ${JSON.stringify(name)}`,
        ))
      ) {
        await mkdir(dir);
        if (
          !(await realDirState(
            dir,
            `snapshots directory for sandbox ${JSON.stringify(name)}`,
          ))
        ) {
          throw new DinoeControlError(
            `corrupt store: snapshots directory ${dir} is not a real directory`,
          );
        }
      }
      const path = join(dir, `${snapshot}.dinoefs`);
      if (!(await exclusiveWrite(path, loaded.bytes))) {
        throw new DinoeControlError(
          `snapshot ${JSON.stringify(snapshot)} already exists in sandbox ${JSON.stringify(name)}`,
        );
      }
      return {
        name,
        seed: loaded.manifest.seed.toString(),
        snapshots: await this.#readSnapshotNames(name),
      };
    } catch (error) {
      throw asDinoeError(error);
    }
  }

  /** Create a new sandbox from another sandbox's current state or snapshot. */
  async fork(source: string, into: string, options: ForkOptions = {}): Promise<SandboxInfo> {
    try {
      validateName("sandbox", source);
      validateName("sandbox", into);
      let loaded: { manifest: ParsedManifest; image: FilesystemImage; bytes: Uint8Array };
      if (options.snapshot !== undefined) {
        loaded = await this.#loadSnapshot(source, options.snapshot);
      } else {
        loaded = await this.#loadImage(source);
      }
      loaded.image.close();
      return await this.#createWithImage(into, loaded.bytes, loaded.manifest);
    } catch (error) {
      throw asDinoeError(error);
    }
  }

  /** List snapshots of a sandbox in sorted order. */
  async snapshots(name: string): Promise<string[]> {
    try {
      await this.#readManifest(name);
      return await this.#readSnapshotNames(name);
    } catch (error) {
      throw asDinoeError(error);
    }
  }

  /** List sandboxes in sorted order with seeds and snapshot names. */
  async ls(): Promise<SandboxInfo[]> {
    try {
      const dir = this.#sandboxesDir();
      if (!(await realDirState(dir, "sandboxes directory"))) return [];
      let entries;
      try {
        entries = await readdir(dir, { withFileTypes: true });
      } catch (error) {
        if (errno(error) === "ENOENT") return [];
        throw error;
      }
      entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      const infos: SandboxInfo[] = [];
      for (const entry of entries) {
        const name = entry.name;
        if (name.startsWith(".")) continue;
        try {
          validateName("sandbox", name);
        } catch {
          throw new DinoeControlError(
            `corrupt store: invalid sandbox entry ${JSON.stringify(name)} in ${dir}`,
          );
        }
        const manifest = await this.#readManifest(name);
        const snapshots = await this.#readSnapshotNames(name);
        infos.push({ name, seed: manifest.seed.toString(), snapshots });
      }
      infos.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      return infos;
    } catch (error) {
      throw asDinoeError(error);
    }
  }

  /** Remove a sandbox and all its snapshots. */
  async rm(name: string): Promise<void> {
    try {
      validateName("sandbox", name);
      if (!(await realDirState(this.#sandboxesDir(), "sandboxes directory"))) {
        throw new DinoeControlError(`sandbox ${JSON.stringify(name)} not found`);
      }
      const dir = this.#sandboxDir(name);
      let st;
      try {
        st = await lstat(dir);
      } catch (error) {
        if (errno(error) === "ENOENT") {
          throw new DinoeControlError(`sandbox ${JSON.stringify(name)} not found`);
        }
        throw error;
      }
      if (!st.isDirectory()) {
        throw new DinoeControlError(
          `corrupt store: sandbox ${JSON.stringify(name)} entry is not a directory`,
        );
      }
      try {
        await rm(dir, { recursive: true });
      } catch (error) {
        if (errno(error) === "ENOENT") {
          throw new DinoeControlError(`sandbox ${JSON.stringify(name)} not found`);
        }
        throw error;
      }
    } catch (error) {
      throw asDinoeError(error);
    }
  }
}
