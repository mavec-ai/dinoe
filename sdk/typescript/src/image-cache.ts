// Read-only host-side reader for the content-addressed image cache shared with
// the Rust `dinoe-control::ImageStore`.
//
// Every operation validates the cache layout, bounds, digests, strict JSON
// metadata and canonical DINOEFS v3 encoding without following symlinks,
// writing cache files, or accessing the network.

import { createHash } from "node:crypto";
import { lstat } from "node:fs/promises";
import { join, resolve } from "node:path";

import { DinoeError, FilesystemImage } from "./index";
import {
  asDinoeError,
  DinoeControlError,
  decodeStrictUtf8,
  errno,
  hasDuplicateJsonKeys,
  hasNonIntegerJsonNumber,
  readBounded,
  realDirState,
} from "./host-io";
import { parseImageReference } from "./oci-registry";

/** Maximum number of references in the image cache index. */
export const MAX_IMAGE_REFS = 1024;
/** Maximum size of `images/refs.json`. */
export const MAX_IMAGE_REFS_BYTES = 512 * 1024;
/** Maximum size of one content-addressed image manifest. */
export const MAX_IMAGE_MANIFEST_BYTES = 16 * 1024;
/** Maximum size of an operator-supplied license annotation. */
export const MAX_IMAGE_LICENSE_BYTES = 256;
/** Maximum size of a logical OCI-layout provenance reference. */
export const MAX_IMAGE_PROVENANCE_REFERENCE_BYTES = 1024;
/** Maximum size of one encoded filesystem image blob. */
export const MAX_ENCODED_FILESYSTEM_BYTES = 384 * 1024 * 1024;
/** Current image manifest/index format version. */
export const IMAGE_FORMAT = 1;
/** Architecture recorded in image manifests. */
export const IMAGE_ARCHITECTURE = "linux/arm64";

const CORRUPT_PREFIX = "corrupt image store: ";
const encoder = new TextEncoder();

/** Where a cached image came from. */
export type ImageSource = "oci-registry" | "oci-layout" | "rootfs";

/** Bounded, host-path-free provenance metadata stored in image manifests. */
export interface ImageProvenance {
  source: ImageSource;
  reference?: string;
  license?: string;
}

/** Validated metadata for one cached image reference. */
export interface CachedImageInfo {
  reference: string;
  manifestDigest: string;
  rootfsDigest: string;
  architecture: "linux/arm64";
  provenance: ImageProvenance;
}

/** A cached image with its live decoded filesystem handle. */
export interface CachedImage {
  info: CachedImageInfo;
  image: FilesystemImage;
}

interface RawManifest {
  format: number;
  architecture: string;
  rootfs: string;
  provenance: ImageProvenance;
}

interface RawRefRecord {
  reference: string;
  digest: string;
}

const IMAGE_SOURCES: ReadonlySet<string> = new Set([
  "oci-registry",
  "oci-layout",
  "rootfs",
]);

function corrupt(message: string): DinoeControlError {
  return new DinoeControlError(`${CORRUPT_PREFIX}${message}`);
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function imageNotFound(canonical: string): DinoeControlError {
  return new DinoeControlError(`image ${JSON.stringify(canonical)} not found in cache`);
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function isSha256Hex(hex: string): boolean {
  return /^[0-9a-f]{64}$/.test(hex);
}

function digestHex(digest: string): string | undefined {
  if (!digest.startsWith("sha256:")) return undefined;
  const hex = digest.slice("sha256:".length);
  return isSha256Hex(hex) ? hex : undefined;
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  for (let i = 0; i < left.length; i += 1) {
    if (left[i] !== right[i]) return false;
  }
  return true;
}

function canonicalizeReference(raw: string): { canonical: string; pinned: boolean } {
  if (typeof raw !== "string") {
    throw new DinoeControlError("invalid OCI image reference: reference must be a string");
  }
  try {
    const parsed = parseImageReference(raw);
    return { canonical: parsed.canonical, pinned: parsed.digest !== undefined };
  } catch (error) {
    throw asDinoeError(error);
  }
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function checkExactKeys(
  obj: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[],
  what: string,
): void {
  for (const key of Object.keys(obj)) {
    if (!required.includes(key) && !optional.includes(key)) {
      throw corrupt(`${what}: unknown field ${JSON.stringify(key)}`);
    }
  }
  for (const key of required) {
    if (!Object.hasOwn(obj, key)) {
      throw corrupt(`${what}: missing field ${JSON.stringify(key)}`);
    }
  }
}

function parseStrictJsonBytes(bytes: Uint8Array, what: string): unknown {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw corrupt(`${what}: malformed JSON: unexpected UTF-8 BOM`);
  }
  let text: string;
  try {
    text = decodeStrictUtf8(bytes, `${what}: invalid UTF-8`);
  } catch {
    throw corrupt(`${what}: invalid UTF-8`);
  }
  if (hasDuplicateJsonKeys(text)) {
    throw corrupt(`${what}: duplicate field`);
  }
  if (hasNonIntegerJsonNumber(text)) {
    throw corrupt(`${what}: numbers must be integers`);
  }
  try {
    return JSON.parse(text) as unknown;
  } catch (error) {
    throw corrupt(`${what}: ${errorText(error)}`);
  }
}

function parseRefs(bytes: Uint8Array): Map<string, string> {
  const what = "malformed refs.json";
  const parsed = parseStrictJsonBytes(bytes, what);
  if (!isJsonObject(parsed)) throw corrupt(`${what}: expected a JSON object`);
  checkExactKeys(parsed, ["format", "refs"], [], what);
  const format = parsed.format;
  if (
    typeof format !== "number" ||
    !Number.isInteger(format) ||
    format < 0 ||
    format > 0xffff_ffff
  ) {
    throw corrupt(`${what}: format is not an unsigned 32-bit integer`);
  }
  const rawRefs = parsed.refs;
  if (!Array.isArray(rawRefs)) throw corrupt(`${what}: refs is not an array`);
  const records: RawRefRecord[] = [];
  for (let index = 0; index < rawRefs.length; index += 1) {
    const item = rawRefs[index];
    const itemWhat = `${what}: refs[${index}]`;
    if (!isJsonObject(item)) throw corrupt(`${itemWhat} is not an object`);
    checkExactKeys(item, ["reference", "digest"], [], itemWhat);
    if (typeof item.reference !== "string") {
      throw corrupt(`${itemWhat}.reference is not a string`);
    }
    if (typeof item.digest !== "string") {
      throw corrupt(`${itemWhat}.digest is not a string`);
    }
    records.push({ reference: item.reference, digest: item.digest });
  }
  if (format !== IMAGE_FORMAT) {
    throw corrupt(`unsupported refs format ${format}, expected ${IMAGE_FORMAT}`);
  }
  if (records.length > MAX_IMAGE_REFS) {
    throw corrupt(
      `refs.json has ${records.length} references, limit is ${MAX_IMAGE_REFS}`,
    );
  }
  const map = new Map<string, string>();
  let previous: string | undefined;
  for (const record of records) {
    let canonical: string;
    try {
      canonical = canonicalizeReference(record.reference).canonical;
    } catch (error) {
      throw corrupt(
        `invalid cached reference ${JSON.stringify(record.reference)}: ${errorText(error)}`,
      );
    }
    if (canonical !== record.reference) {
      throw corrupt(
        `cached reference ${JSON.stringify(record.reference)} is not canonical (expected ${JSON.stringify(canonical)})`,
      );
    }
    if (previous !== undefined && previous >= record.reference) {
      throw corrupt("refs.json references are duplicate or not strictly sorted");
    }
    if (digestHex(record.digest) === undefined) {
      throw corrupt(
        `invalid manifest digest ${JSON.stringify(record.digest)} for reference ${JSON.stringify(record.reference)}`,
      );
    }
    previous = record.reference;
    map.set(record.reference, record.digest);
  }
  return map;
}

function parseManifest(rawBytes: Uint8Array, manifestDigest: string): RawManifest {
  const what = `malformed image manifest ${manifestDigest}`;
  const parsed = parseStrictJsonBytes(rawBytes, what);
  if (!isJsonObject(parsed)) throw corrupt(`${what}: expected a JSON object`);
  checkExactKeys(
    parsed,
    ["format", "architecture", "rootfs", "provenance"],
    [],
    what,
  );
  const format = parsed.format;
  if (
    typeof format !== "number" ||
    !Number.isInteger(format) ||
    format < 0 ||
    format > 0xffff_ffff
  ) {
    throw corrupt(`${what}: format is not an unsigned 32-bit integer`);
  }
  if (typeof parsed.architecture !== "string") {
    throw corrupt(`${what}: architecture is not a string`);
  }
  if (typeof parsed.rootfs !== "string") {
    throw corrupt(`${what}: rootfs is not a string`);
  }
  const rawProvenance = parsed.provenance;
  if (!isJsonObject(rawProvenance)) {
    throw corrupt(`${what}: provenance is not an object`);
  }
  checkExactKeys(
    rawProvenance,
    ["source"],
    ["reference", "license"],
    `${what}: provenance`,
  );
  if (typeof rawProvenance.source !== "string") {
    throw corrupt(`${what}: provenance.source is not a string`);
  }
  if (!IMAGE_SOURCES.has(rawProvenance.source)) {
    throw corrupt(
      `${what}: unknown provenance source ${JSON.stringify(rawProvenance.source)}`,
    );
  }
  let reference: string | undefined;
  if (Object.hasOwn(rawProvenance, "reference") && rawProvenance.reference !== null) {
    if (typeof rawProvenance.reference !== "string") {
      throw corrupt(`${what}: provenance.reference is not a string`);
    }
    reference = rawProvenance.reference;
  }
  let license: string | undefined;
  if (Object.hasOwn(rawProvenance, "license") && rawProvenance.license !== null) {
    if (typeof rawProvenance.license !== "string") {
      throw corrupt(`${what}: provenance.license is not a string`);
    }
    license = rawProvenance.license;
  }
  const provenance: ImageProvenance = {
    source: rawProvenance.source as ImageSource,
  };
  if (reference !== undefined) provenance.reference = reference;
  if (license !== undefined) provenance.license = license;
  return {
    format,
    architecture: parsed.architecture,
    rootfs: parsed.rootfs,
    provenance,
  };
}

function validateTextField(
  value: string,
  what: string,
  maxBytes: number,
): string | undefined {
  if (value.length === 0) return `${what} must not be empty`;
  if (encoder.encode(value).length > maxBytes) {
    return `${what} exceeds ${maxBytes} bytes`;
  }
  if (/[\u0000-\u001f\u007f-\u009f]/.test(value)) {
    return `${what} must not contain control characters`;
  }
  return undefined;
}

function isAsciiAlpha(byte: number | undefined): boolean {
  return (
    byte !== undefined &&
    ((byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a))
  );
}

function validateLogicalReference(reference: string): string | undefined {
  const textError = validateTextField(
    reference,
    "provenance reference",
    MAX_IMAGE_PROVENANCE_REFERENCE_BYTES,
  );
  if (textError !== undefined) return textError;
  const bytes = encoder.encode(reference);
  const windowsDrive =
    bytes.length >= 2 && isAsciiAlpha(bytes[0]) && bytes[1] === 0x3a;
  if (
    reference.startsWith(".") ||
    reference.includes("/") ||
    reference.includes("\\") ||
    reference.includes("://") ||
    windowsDrive
  ) {
    return "provenance reference must be a logical OCI-style name or digest, not a path";
  }
  for (const byte of bytes) {
    const alphanumeric =
      (byte >= 0x30 && byte <= 0x39) ||
      (byte >= 0x41 && byte <= 0x5a) ||
      (byte >= 0x61 && byte <= 0x7a);
    const punctuation =
      byte === 0x2e || // .
      byte === 0x5f || // _
      byte === 0x2d || // -
      byte === 0x3a || // :
      byte === 0x40 || // @
      byte === 0x2b; // +
    if (!alphanumeric && !punctuation) {
      return "provenance reference contains unsupported characters";
    }
  }
  return undefined;
}

function validateProvenance(
  provenance: ImageProvenance,
  canonical: string,
  pinned: boolean,
): string | undefined {
  const metadata = (message: string): string => `invalid image metadata: ${message}`;
  if (pinned && provenance.source !== "oci-registry") {
    return `invalid image reference ${JSON.stringify(canonical)}: digest-pinned cache references require the oci-registry source`;
  }
  switch (provenance.source) {
    case "oci-registry":
      if (provenance.reference === undefined) {
        return metadata(
          "oci-registry provenance requires the canonical image reference",
        );
      }
      if (provenance.reference !== canonical) {
        return metadata(
          "oci-registry provenance reference must equal the canonical image reference",
        );
      }
      break;
    case "oci-layout":
      if (provenance.reference !== undefined) {
        const error = validateLogicalReference(provenance.reference);
        if (error !== undefined) return metadata(error);
      }
      break;
    case "rootfs":
      if (provenance.reference !== undefined) {
        return metadata("rootfs provenance must not include a reference");
      }
      break;
  }
  if (provenance.license !== undefined) {
    const error = validateTextField(
      provenance.license,
      "license",
      MAX_IMAGE_LICENSE_BYTES,
    );
    if (error !== undefined) return metadata(error);
  }
  return undefined;
}

async function readImageFile(
  path: string,
  max: number,
  what: string,
): Promise<Uint8Array> {
  const read = await readBounded(path, max);
  if (read.kind === "ok") return read.data;
  if (read.kind === "missing") throw corrupt(`${what} ${path} is missing`);
  if (read.kind === "not-regular") {
    throw corrupt(`${what} ${path} is not a regular file`);
  }
  throw corrupt(`${what} ${path} exceeds ${max} bytes`);
}

/** Read-only view of the shared content-addressed image cache. */
export class LocalImageCache {
  readonly #root: string;

  constructor(storeDir: string) {
    if (typeof storeDir !== "string" || storeDir.length === 0) {
      throw new DinoeError("store directory must not be empty");
    }
    this.#root = resolve(storeDir);
  }

  /** Absolute path of the store root containing `images/`. */
  get root(): string {
    return this.#root;
  }

  #imagesDir(): string {
    return join(this.#root, "images");
  }

  async #imageChainState(parts: readonly string[]): Promise<boolean> {
    let path = this.#imagesDir();
    if (!(await realDirState(path, "images directory", CORRUPT_PREFIX))) {
      return false;
    }
    for (const part of parts) {
      path = join(path, part);
      if (!(await realDirState(path, "image directory", CORRUPT_PREFIX))) {
        return false;
      }
    }
    return true;
  }

  async #readRefsOpt(): Promise<Map<string, string> | undefined> {
    const images = this.#imagesDir();
    if (!(await realDirState(images, "images directory", CORRUPT_PREFIX))) {
      return undefined;
    }
    const path = join(images, "refs.json");
    const read = await readBounded(path, MAX_IMAGE_REFS_BYTES);
    if (read.kind === "ok") return parseRefs(read.data);
    if (read.kind === "missing") return undefined;
    if (read.kind === "not-regular") {
      throw corrupt("images/refs.json is not a regular file");
    }
    throw corrupt(`images/refs.json exceeds ${MAX_IMAGE_REFS_BYTES} bytes`);
  }

  async #refsOrNotFound(canonical: string): Promise<Map<string, string>> {
    const refs = await this.#readRefsOpt();
    if (refs === undefined) throw imageNotFound(canonical);
    return refs;
  }

  async #loadManifest(
    reference: string,
    manifestDigest: string,
  ): Promise<CachedImageInfo> {
    const hex = digestHex(manifestDigest);
    if (hex === undefined) {
      throw corrupt(`invalid manifest digest ${JSON.stringify(manifestDigest)}`);
    }
    if (!(await this.#imageChainState(["manifests", "sha256"]))) {
      throw corrupt("image manifest directory is missing");
    }
    const path = join(
      this.#imagesDir(),
      "manifests",
      "sha256",
      `${hex}.json`,
    );
    const bytes = await readImageFile(path, MAX_IMAGE_MANIFEST_BYTES, "image manifest");
    const actual = sha256Hex(bytes);
    if (actual !== hex) {
      throw corrupt(
        `manifest digest mismatch for ${manifestDigest}: actual sha256:${actual}`,
      );
    }
    const manifest = parseManifest(bytes, manifestDigest);
    if (manifest.format !== IMAGE_FORMAT) {
      throw corrupt(
        `unsupported image manifest format ${manifest.format}, expected ${IMAGE_FORMAT}`,
      );
    }
    if (manifest.architecture !== IMAGE_ARCHITECTURE) {
      throw corrupt(
        `unsupported image architecture ${JSON.stringify(manifest.architecture)}, expected ${JSON.stringify(IMAGE_ARCHITECTURE)}`,
      );
    }
    if (digestHex(manifest.rootfs) === undefined) {
      throw corrupt(`invalid rootfs digest ${JSON.stringify(manifest.rootfs)}`);
    }
    let pinned = false;
    try {
      pinned = parseImageReference(reference).digest !== undefined;
    } catch {
      pinned = false;
    }
    const provenanceError = validateProvenance(
      manifest.provenance,
      reference,
      pinned,
    );
    if (provenanceError !== undefined) {
      throw corrupt(`invalid manifest provenance: ${provenanceError}`);
    }
    return {
      reference,
      manifestDigest,
      rootfsDigest: manifest.rootfs,
      architecture: IMAGE_ARCHITECTURE,
      provenance: manifest.provenance,
    };
  }

  async #checkBlobMetadata(rootfsDigest: string): Promise<string> {
    const hex = digestHex(rootfsDigest);
    if (hex === undefined) {
      throw corrupt(`invalid rootfs digest ${JSON.stringify(rootfsDigest)}`);
    }
    if (!(await this.#imageChainState(["blobs", "sha256"]))) {
      throw corrupt("image blob directory is missing");
    }
    const path = join(this.#imagesDir(), "blobs", "sha256", hex);
    let st;
    try {
      st = await lstat(path);
    } catch (error) {
      if (errno(error) === "ENOENT") {
        throw corrupt(`image blob ${rootfsDigest} is missing`);
      }
      throw error;
    }
    if (!st.isFile()) {
      throw corrupt(`image blob ${rootfsDigest} is not a regular file`);
    }
    if (st.size > MAX_ENCODED_FILESYSTEM_BYTES) {
      throw corrupt(
        `image blob ${rootfsDigest} exceeds ${MAX_ENCODED_FILESYSTEM_BYTES} bytes`,
      );
    }
    return path;
  }

  /** List all cached image references in strictly sorted order. */
  async list(): Promise<CachedImageInfo[]> {
    try {
      const refs = await this.#readRefsOpt();
      if (refs === undefined) return [];
      const infos: CachedImageInfo[] = [];
      for (const [reference, digest] of refs) {
        const info = await this.#loadManifest(reference, digest);
        await this.#checkBlobMetadata(info.rootfsDigest);
        infos.push(info);
      }
      return infos;
    } catch (error) {
      throw asDinoeError(error);
    }
  }

  /** Validate and return metadata for one cached image without decoding its blob. */
  async info(reference: string): Promise<CachedImageInfo> {
    try {
      const canonical = canonicalizeReference(reference).canonical;
      const refs = await this.#refsOrNotFound(canonical);
      const digest = refs.get(canonical);
      if (digest === undefined) throw imageNotFound(canonical);
      const info = await this.#loadManifest(canonical, digest);
      await this.#checkBlobMetadata(info.rootfsDigest);
      return info;
    } catch (error) {
      throw asDinoeError(error);
    }
  }

  /**
   * Load and fully verify a cached image. The returned `image` handle is owned
   * by the caller and must be closed with `image.close()`.
   */
  async get(reference: string): Promise<CachedImage> {
    try {
      const canonical = canonicalizeReference(reference).canonical;
      const refs = await this.#refsOrNotFound(canonical);
      const digest = refs.get(canonical);
      if (digest === undefined) throw imageNotFound(canonical);
      const info = await this.#loadManifest(canonical, digest);
      const blobPath = await this.#checkBlobMetadata(info.rootfsDigest);
      const expected = digestHex(info.rootfsDigest);
      if (expected === undefined) {
        throw corrupt(`invalid rootfs digest ${JSON.stringify(info.rootfsDigest)}`);
      }
      const bytes = await readImageFile(
        blobPath,
        MAX_ENCODED_FILESYSTEM_BYTES,
        "image blob",
      );
      const actual = sha256Hex(bytes);
      if (actual !== expected) {
        throw corrupt(
          `blob digest mismatch for ${info.rootfsDigest}: actual sha256:${actual}`,
        );
      }
      let image: FilesystemImage;
      try {
        image = await FilesystemImage.fromBytes(bytes);
      } catch (error) {
        throw corrupt(
          `invalid filesystem image ${info.rootfsDigest}: ${errorText(error)}`,
        );
      }
      try {
        try {
          image.validate();
        } catch (error) {
          throw corrupt(
            `invalid filesystem image ${info.rootfsDigest}: ${errorText(error)}`,
          );
        }
        let canonicalBytes: Uint8Array;
        try {
          canonicalBytes = image.toBytes();
        } catch (error) {
          throw corrupt(
            `invalid filesystem image ${info.rootfsDigest}: ${errorText(error)}`,
          );
        }
        if (!bytesEqual(canonicalBytes, bytes)) {
          throw corrupt(
            `image blob ${info.rootfsDigest} is not in canonical DINOEFS v3 form`,
          );
        }
        return { info, image };
      } catch (error) {
        image.close();
        throw error;
      }
    } catch (error) {
      throw asDinoeError(error);
    }
  }
}
