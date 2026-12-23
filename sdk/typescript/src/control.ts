// Host-side control plane for named sandboxes (Bun/Node).
//
// Shares the exact directory layout and manifest format with the Rust
// `dinoe-control` crate. Guest execution still happens exclusively inside the
// embedded no-import WASM engine; this module only provides host persistence
// and bounded rootfs reading.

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
import { dirname, join, resolve } from "node:path";

import {
  DEFAULT_LIMITS,
  DEFAULT_SEED,
  DinoeError,
  FilesystemImage,
  Sandbox,
  type RunResult,
} from "./index";

const MANIFEST_FORMAT = 1;
const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_ENCODED_FILESYSTEM_BYTES = 64 * 1024 * 1024;
const MAX_NAME_LEN = 64;
const MAX_ROOTFS_DEPTH = 256;
const MAX_GUEST_PATH = 4096;
const SANDBOXES_DIR = "sandboxes";
const MANIFEST_FILE = "meta.json";
const IMAGE_FILE = "fs.dinoefs";
const SNAPSHOTS_DIR = "snapshots";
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

/** Options for {@link LocalSandboxStore.create}. */
export interface CreateOptions {
  /** Host directory tree to preload as the initial guest filesystem. */
  rootfs?: string;
  /** Inline guest files (`string` is UTF-8 encoded). */
  files?: Record<string, Uint8Array | ArrayBuffer | string>;
  /** Empty guest directories to create. */
  dirs?: readonly string[];
  /** Guest symlinks as `{ path: target }` (targets resolve inside the guest). */
  symlinks?: Record<string, string>;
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

function manifestBytes(name: string, seed: bigint): Uint8Array {
  return encoder.encode(
    `{"format":${MANIFEST_FORMAT},"name":"${name}","seed":"${seed.toString()}"}`,
  );
}

function invalidManifest(name: string, message: string): DinoeControlError {
  return new DinoeControlError(`invalid sandbox manifest for ${JSON.stringify(name)}: ${message}`);
}

function parseManifest(bytes: Uint8Array, name: string): bigint {
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoder.decode(bytes));
  } catch (error) {
    throw invalidManifest(name, `malformed JSON: ${String(error)}`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw invalidManifest(name, "manifest is not an object");
  }
  const obj = parsed as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  if (
    keys.length !== 3 ||
    keys[0] !== "format" ||
    keys[1] !== "name" ||
    keys[2] !== "seed"
  ) {
    throw invalidManifest(name, "manifest fields do not match format 1");
  }
  if (typeof obj.format !== "number" || !Number.isInteger(obj.format)) {
    throw invalidManifest(name, "format is not an integer");
  }
  if (obj.format !== MANIFEST_FORMAT) {
    throw invalidManifest(name, `unsupported format ${obj.format}, expected ${MANIFEST_FORMAT}`);
  }
  if (obj.name !== name) {
    throw invalidManifest(name, `manifest name mismatch (${JSON.stringify(obj.name)})`);
  }
  if (typeof obj.name !== "string") {
    throw invalidManifest(name, "name is not a string");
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
  return seed;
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
  symlinks: Array<{ path: string; target: string }>;
}

async function collectRootfs(root: string): Promise<HostTree> {
  let meta;
  try {
    meta = await lstat(root);
  } catch (error) {
    throw new DinoeControlError(`cannot inspect rootfs ${root}: ${String(error)}`);
  }
  if (!meta.isDirectory()) {
    throw new DinoeControlError(`host path ${root}: rootfs is not a directory`);
  }
  const tree: HostTree = { dirs: [], files: [], symlinks: [] };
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
      const count = tree.dirs.length + tree.files.length + tree.symlinks.length;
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
          tree.files.push({ path: guestPath, data });
        } finally {
          await handle.close();
        }
      } else {
        throw new DinoeControlError(
          `host path ${hostPath}: not a regular file, directory, or symlink`,
        );
      }
    }
  }

  await walk(root, "", 0);
  return tree;
}

async function buildImage(options: CreateOptions): Promise<FilesystemImage> {
  const tree = options.rootfs !== undefined ? await collectRootfs(options.rootfs) : undefined;
  const image = await FilesystemImage.create();
  try {
    if (tree) {
      for (const dir of tree.dirs) image.addDir(dir);
      for (const file of tree.files) image.addFile(file.path, file.data);
      for (const link of tree.symlinks) image.addSymlink(link.path, link.target);
    }
    for (const dir of options.dirs ?? []) image.addDir(dir);
    for (const [path, data] of Object.entries(options.files ?? {})) {
      const bytes = toBytes(data);
      if (bytes.length > DEFAULT_LIMITS.maxFileBytes) {
        throw new DinoeControlError("limit exceeded: preloaded files exceed max_file_bytes");
      }
      image.addFile(path, bytes);
    }
    for (const [path, target] of Object.entries(options.symlinks ?? {})) {
      image.addSymlink(path, target);
    }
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

  async #readManifest(name: string): Promise<bigint> {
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

  async #loadImage(
    name: string,
  ): Promise<{ seed: bigint; image: FilesystemImage; bytes: Uint8Array }> {
    const seed = await this.#readManifest(name);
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
    const bytes = image.toBytes();
    return { seed, image, bytes };
  }

  async #loadSnapshot(
    name: string,
    snapshot: string,
  ): Promise<{ seed: bigint; image: FilesystemImage; bytes: Uint8Array }> {
    validateName("snapshot", snapshot);
    const seed = await this.#readManifest(name);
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
    const bytes = image.toBytes();
    return { seed, image, bytes };
  }

  async #createWithImage(name: string, imageBytes: Uint8Array, seed: bigint): Promise<SandboxInfo> {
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
      await writeNewFileSync(join(temp, MANIFEST_FILE), manifestBytes(name, seed));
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
      const image = await buildImage(options);
      try {
        return await this.#createWithImage(name, image.toBytes(), seed);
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
      let programBytes: Uint8Array | undefined;
      try {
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
        options.seed === undefined ? loaded.seed : parseU64(options.seed, "seed");
      let builder = Sandbox.builder()
        .program(programBytes)
        .programName(program)
        .filesystemImage(loaded.bytes)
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
        seed: loaded.seed.toString(),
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
      let loaded: { seed: bigint; image: FilesystemImage; bytes: Uint8Array };
      if (options.snapshot !== undefined) {
        loaded = await this.#loadSnapshot(source, options.snapshot);
      } else {
        loaded = await this.#loadImage(source);
      }
      loaded.image.close();
      return await this.#createWithImage(into, loaded.bytes, loaded.seed);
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
        const seed = await this.#readManifest(name);
        const snapshots = await this.#readSnapshotNames(name);
        infos.push({ name, seed: seed.toString(), snapshots });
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
