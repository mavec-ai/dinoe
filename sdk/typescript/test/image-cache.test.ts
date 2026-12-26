import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  chmod,
  cp,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  readlink,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_MAX_STEPS,
  DinoeError,
  FilesystemImage,
} from "../src/index";
import {
  LocalImageCache,
  LocalSandboxStore,
  TEMPLATE_DEFAULT_MAX_STEPS,
  type CreateOptions,
} from "../src/control";
import {
  IMAGE_ARCHITECTURE,
  IMAGE_FORMAT,
  MAX_ENCODED_FILESYSTEM_BYTES,
  MAX_IMAGE_LICENSE_BYTES,
  MAX_IMAGE_MANIFEST_BYTES,
  MAX_IMAGE_PROVENANCE_REFERENCE_BYTES,
  MAX_IMAGE_REFS,
  MAX_IMAGE_REFS_BYTES,
} from "../src/image-cache";
import { hasDuplicateJsonKeys } from "../src/host-io";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const fixtures = resolve(repoRoot, "guest/fixtures");
const encoder = new TextEncoder();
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

const cli = findCli();

async function guest(name: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(resolve(fixtures, `${name}.elf`)));
}

async function tempDir(tag: string): Promise<string> {
  return mkdtemp(join(tmpdir(), `dinoe-sdk-images-${tag}-`));
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function sha256Digest(bytes: Uint8Array): string {
  return `sha256:${sha256Hex(bytes)}`;
}

function outText(result: { stdout: Uint8Array }): string {
  return decoder.decode(result.stdout);
}

function runCli(storeDir: string, args: string[]) {
  if (cli === undefined) throw new Error("CLI not available");
  const result = spawnSync(cli, ["--store", storeDir, ...args], { encoding: "utf8" });
  if (result.error) throw result.error;
  return result;
}

async function makeRootfs(temp: string): Promise<string> {
  const root = join(temp, "rootfs");
  await mkdir(join(root, "bin"), { recursive: true });
  await mkdir(join(root, "etc"), { recursive: true });
  await cp(resolve(fixtures, "echo.elf"), join(root, "bin/echo"));
  await cp(resolve(fixtures, "abi.elf"), join(root, "bin/abi"));
  await writeFile(join(root, "etc/motd"), "sdk-motd\n");
  await chmod(join(root, "bin/echo"), 0o755);
  await chmod(join(root, "bin/abi"), 0o755);
  await chmod(join(root, "etc/motd"), 0o644);
  return root;
}

async function syntheticRootfsBlob(): Promise<Uint8Array> {
  const image = await FilesystemImage.create();
  try {
    image.addDir("/bin");
    image.addFile("/bin/echo", await guest("echo"), 0o755);
    image.addFile("/bin/abi", await guest("abi"), 0o755);
    image.addFile("/etc/motd", "sdk-motd\n", 0o644);
    image.addSymlink("/bin/echo-link", "echo");
    image.validate();
    return image.toBytes();
  } finally {
    image.close();
  }
}

function rootfsManifest(blobDigest: string): Uint8Array {
  return encoder.encode(
    JSON.stringify({
      format: IMAGE_FORMAT,
      architecture: IMAGE_ARCHITECTURE,
      rootfs: blobDigest,
      provenance: { source: "rootfs" },
    }),
  );
}

interface RawCache {
  store: string;
  reference: string;
  manifestBytes: Uint8Array;
  manifestDigest: string;
  manifestHex: string;
  manifestPath: string;
  blobBytes: Uint8Array;
  blobDigest: string;
  blobHex: string;
  blobPath: string;
  refsPath: string;
}

async function writeRawCache(
  store: string,
  reference: string,
  manifestBytes: Uint8Array,
  blobBytes: Uint8Array,
): Promise<RawCache> {
  const manifestHex = sha256Hex(manifestBytes);
  const blobHex = sha256Hex(blobBytes);
  const manifestPath = join(store, "images/manifests/sha256", `${manifestHex}.json`);
  const blobPath = join(store, "images/blobs/sha256", blobHex);
  const refsPath = join(store, "images/refs.json");
  await mkdir(dirname(manifestPath), { recursive: true });
  await mkdir(dirname(blobPath), { recursive: true });
  await writeFile(blobPath, blobBytes);
  await writeFile(manifestPath, manifestBytes);
  await writeFile(
    refsPath,
    JSON.stringify({
      format: 1,
      refs: [{ reference, digest: `sha256:${manifestHex}` }],
    }),
  );
  return {
    store,
    reference,
    manifestBytes,
    manifestDigest: `sha256:${manifestHex}`,
    manifestHex,
    manifestPath,
    blobBytes,
    blobDigest: `sha256:${blobHex}`,
    blobHex,
    blobPath,
    refsPath,
  };
}

async function snapshotCacheFiles(store: string): Promise<Record<string, Uint8Array>> {
  const files: Record<string, Uint8Array> = {};
  const refs = await readFile(join(store, "images/refs.json"));
  files["images/refs.json"] = new Uint8Array(refs);
  const parsed = JSON.parse(decoder.decode(refs)) as {
    refs: Array<{ reference: string; digest: string }>;
  };
  for (const record of parsed.refs) {
    const hex = record.digest.slice("sha256:".length);
    const manifestPath = join(store, "images/manifests/sha256", `${hex}.json`);
    files[`manifest:${record.reference}`] = new Uint8Array(await readFile(manifestPath));
    const manifest = JSON.parse(decoder.decode(files[`manifest:${record.reference}`] as Uint8Array)) as {
      rootfs: string;
    };
    const blobHex = manifest.rootfs.slice("sha256:".length);
    files[`blob:${record.reference}`] = new Uint8Array(
      await readFile(join(store, "images/blobs/sha256", blobHex)),
    );
  }
  return files;
}

interface TreeEntry {
  path: string;
  type: string;
  size?: number;
  mtimeMs?: number;
  link?: string;
  sha256?: string;
}

async function snapshotTree(root: string): Promise<TreeEntry[]> {
  const out: TreeEntry[] = [];
  async function walk(dir: string, rel: string): Promise<void> {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const abs = join(dir, entry.name);
      const relPath = rel === "" ? entry.name : `${rel}/${entry.name}`;
      const st = await lstat(abs);
      if (st.isSymbolicLink()) {
        out.push({ path: relPath, type: "symlink", link: await readlink(abs) });
      } else if (st.isDirectory()) {
        out.push({ path: relPath, type: "dir", mtimeMs: st.mtimeMs });
        await walk(abs, relPath);
      } else if (st.isFile()) {
        const item: TreeEntry = {
          path: relPath,
          type: "file",
          size: st.size,
          mtimeMs: st.mtimeMs,
        };
        if (st.size <= 1024 * 1024) {
          item.sha256 = sha256Hex(new Uint8Array(await readFile(abs)));
        }
        out.push(item);
      } else {
        out.push({ path: relPath, type: "other" });
      }
    }
  }
  await walk(root, "");
  return out;
}

async function expectRejection(
  label: string,
  operation: () => Promise<unknown>,
  pattern: RegExp,
): Promise<string> {
  let error: unknown;
  try {
    await operation();
  } catch (caught) {
    error = caught;
  }
  expect(error, `${label}: expected rejection`).toBeInstanceOf(DinoeError);
  const message = (error as Error).message;
  expect(pattern.test(message), `${label}: unexpected message: ${message}`).toBe(true);
  return message;
}

test("hasDuplicateJsonKeys detects duplicate keys at any object depth", () => {
  expect(hasDuplicateJsonKeys('{"a":1,"b":2}')).toBe(false);
  expect(hasDuplicateJsonKeys('{"a":1,"a":2}')).toBe(true);
  expect(hasDuplicateJsonKeys('{"a":1,"b":{"x":1,"x":2}}')).toBe(true);
  expect(hasDuplicateJsonKeys('{"a":{"b":{"c":1,"c":2}}}}')).toBe(true);
  expect(hasDuplicateJsonKeys('{"arr":[{"k":1},{"k":2}]}')).toBe(false);
  expect(hasDuplicateJsonKeys('{"arr":[{"k":1,"k":2}]}')).toBe(true);
  expect(hasDuplicateJsonKeys('{"s":"\\"}\\\\",","a":1}')).toBe(false);
  expect(hasDuplicateJsonKeys('{"a":1,"\\u0061":2}')).toBe(true);
  expect(hasDuplicateJsonKeys('not json')).toBe(false);
});

describe("LocalImageCache", () => {
  test.skipIf(cli === undefined)(
    "LocalImageCache lists/inspects/loads shared CLI cache without mutation",
    async () => {
      const temp = await tempDir("cache-happy");
      try {
        const rootfs = await makeRootfs(temp);
        const storeDir = join(temp, "store");
        const pull = runCli(storeDir, ["pull", "demo", "--rootfs", rootfs, "--json"]);
        expect(pull.status, pull.stderr).toBe(0);
        const pulled = JSON.parse(pull.stdout) as {
          reference: string;
          manifestDigest: string;
          rootfsDigest: string;
          architecture: string;
          provenance: Record<string, unknown>;
        };

        const before = await snapshotCacheFiles(storeDir);
        const cache = new LocalImageCache(storeDir);
        expect(cache.root).toBe(resolve(storeDir));

        const listed = await cache.list();
        expect(listed).toEqual([
          {
            reference: "docker.io/library/demo:latest",
            manifestDigest: pulled.manifestDigest,
            rootfsDigest: pulled.rootfsDigest,
            architecture: "linux/arm64",
            provenance: { source: "rootfs" },
          },
        ]);
        const listedFirst = listed[0];
        if (listedFirst === undefined) throw new Error("expected one cached image");
        expect(Object.keys(listedFirst.provenance)).toEqual(["source"]);
        expect(listedFirst.reference).toBe("docker.io/library/demo:latest");
        expect(listedFirst.manifestDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
        expect(listedFirst.rootfsDigest).toMatch(/^sha256:[0-9a-f]{64}$/);

        const infoByName = await cache.info("demo");
        const infoByFull = await cache.info("docker.io/library/demo:latest");
        expect(infoByName).toEqual(listedFirst);
        expect(infoByFull).toEqual(infoByName);

        const blobPath = join(
          storeDir,
          "images/blobs/sha256",
          (pulled.rootfsDigest as string).slice("sha256:".length),
        );
        const blobBefore = new Uint8Array(await readFile(blobPath));
        const cached = await cache.get("demo");
        try {
          expect(cached.info).toEqual(infoByName);
          expect(cached.image.readFile("/bin/echo")).toEqual(await guest("echo"));
          expect(cached.image.readFile("/bin/abi")).toEqual(await guest("abi"));
          expect(decoder.decode(cached.image.readFile("/etc/motd"))).toBe("sdk-motd\n");
          expect(Buffer.compare(Buffer.from(cached.image.toBytes()), Buffer.from(blobBefore))).toBe(
            0,
          );
        } finally {
          cached.image.close();
        }
        const again = await cache.get("demo");
        again.image.close();
        await expect(cache.get("missing")).rejects.toThrow(
          'image "docker.io/library/missing:latest" not found in cache',
        );
        await expect(cache.info("https://example.test/demo")).rejects.toThrow(
          "invalid OCI image reference",
        );

        // Listing/inspecting/loading never modifies cache bytes.
        expect(await snapshotCacheFiles(storeDir)).toEqual(before);
        expect(Buffer.compare(await readFile(blobPath), Buffer.from(blobBefore))).toBe(0);

        // Missing cache/store and images directory without refs.json stay read-only.
        const missingStore = join(temp, "missing-store");
        const missingCache = new LocalImageCache(missingStore);
        expect(await missingCache.list()).toEqual([]);
        await expect(missingCache.get("demo")).rejects.toThrow(
          'image "docker.io/library/demo:latest" not found in cache',
        );
        await expect(missingCache.info("demo")).rejects.toThrow(
          'image "docker.io/library/demo:latest" not found in cache',
        );
        expect(existsSync(join(missingStore, "images"))).toBe(false);

        const emptyStore = join(temp, "empty-store");
        await mkdir(join(emptyStore, "images"), { recursive: true });
        const emptyCache = new LocalImageCache(emptyStore);
        expect(await emptyCache.list()).toEqual([]);
        await expect(emptyCache.get("demo")).rejects.toThrow("not found in cache");
        expect(existsSync(join(emptyStore, "images/refs.json"))).toBe(false);

        const invalidStore = join(temp, "invalid-store");
        await expect(new LocalImageCache(invalidStore).get("Bad")).rejects.toThrow(
          "invalid OCI image reference",
        );
        await expect(new LocalImageCache(invalidStore).info("")).rejects.toThrow(
          "invalid OCI image reference: reference must not be empty",
        );
        expect(existsSync(join(invalidStore, "images"))).toBe(false);
      } finally {
        await rm(temp, { recursive: true, force: true });
      }
    },
  );

  test("LocalImageCache rejects malformed cache layouts deterministically", async () => {
    const temp = await tempDir("malformed");
    const reference = "docker.io/library/demo:latest";
    const blob = await syntheticRootfsBlob();
    const manifest = rootfsManifest(sha256Digest(blob));
    const baseStore = join(temp, "base");
    const base = await writeRawCache(baseStore, reference, manifest, blob);
    let caseCounter = 0;

    const nextCaseDir = async (name: string): Promise<string> => {
      caseCounter += 1;
      const dir = join(
        temp,
        `case-${String(caseCounter).padStart(3, "0")}-${name.replace(/[^a-zA-Z0-9]+/g, "-")}`,
      );
      await mkdir(dir, { recursive: true });
      return dir;
    };

    const copyBase = async (name: string): Promise<string> => {
      const dir = await nextCaseDir(name);
      await cp(baseStore, dir, { recursive: true });
      return dir;
    };

    const assertCorruptCase = async (
      name: string,
      store: string,
      ref: string,
      pattern: RegExp,
      ops: Array<"list" | "info" | "get">,
    ): Promise<void> => {
      const before = await snapshotTree(store);
      for (const op of ops) {
        const messages: string[] = [];
        for (let attempt = 0; attempt < 2; attempt += 1) {
          const cache = new LocalImageCache(store);
          const message = await expectRejection(
            `${name}/${op}#${attempt + 1}`,
            () => {
              if (op === "list") return cache.list();
              if (op === "info") return cache.info(ref);
              return cache.get(ref);
            },
            /^corrupt image store: /,
          );
          expect(pattern.test(message), `${name}/${op}: ${message}`).toBe(true);
          messages.push(message);
        }
        expect(messages[1], `${name}/${op}: nondeterministic message`).toBe(messages[0]);
      }
      expect(await snapshotTree(store), `${name}: cache mutated`).toEqual(before);
    };

    const rawCase = async (
      name: string,
      manifestBytes: Uint8Array,
      pattern: RegExp,
      options: { reference?: string; blobBytes?: Uint8Array } = {},
    ): Promise<void> => {
      const store = await nextCaseDir(name);
      const ref = options.reference ?? reference;
      await writeRawCache(store, ref, manifestBytes, options.blobBytes ?? blob);
      await assertCorruptCase(name, store, ref, pattern, ["list", "info", "get"]);
    };

    try {
      // Sanity: the unmodified synthetic cache is valid.
      const validCache = new LocalImageCache(baseStore);
      expect(await validCache.list()).toHaveLength(1);
      const valid = await validCache.get("demo");
      try {
        expect(Buffer.compare(Buffer.from(valid.image.toBytes()), Buffer.from(blob))).toBe(0);
      } finally {
        valid.image.close();
      }
      const baseBefore = await snapshotCacheFiles(baseStore);

      // --- refs.json corruption matrix -------------------------------------
      const refsBad: Array<{ name: string; data: Uint8Array | string; pattern: RegExp }> = [
        { name: "refs-not-json", data: "not json", pattern: /malformed refs\.json/ },
        {
          name: "refs-invalid-utf8",
          data: new Uint8Array([0xff, 0xfe]),
          pattern: /malformed refs\.json/,
        },
        {
          name: "refs-utf8-bom",
          data: new Uint8Array([0xef, 0xbb, 0xbf, ...encoder.encode("{}")]),
          pattern: /malformed refs\.json/,
        },
        {
          name: "refs-duplicate-top-key",
          data: `{"format":1,"format":1,"refs":[{"reference":"${reference}","digest":"${base.manifestDigest}"}]}`,
          pattern: /duplicate/,
        },
        {
          name: "refs-duplicate-record-key",
          data: `{"format":1,"refs":[{"reference":"${reference}","digest":"${base.manifestDigest}","digest":"${base.manifestDigest}"}]}`,
          pattern: /duplicate/,
        },
        { name: "refs-missing-refs", data: '{"format":1}', pattern: /malformed refs\.json/ },
        {
          name: "refs-extra-top-field",
          data: `{"format":1,"refs":[],"extra":1}`,
          pattern: /malformed refs\.json/,
        },
        {
          name: "refs-extra-record-field",
          data: `{"format":1,"refs":[{"reference":"${reference}","digest":"${base.manifestDigest}","extra":1}]}`,
          pattern: /malformed refs\.json/,
        },
        {
          name: "refs-record-missing-digest",
          data: `{"format":1,"refs":[{"reference":"${reference}"}]}`,
          pattern: /malformed refs\.json/,
        },
        {
          name: "refs-record-wrong-type",
          data: `{"format":1,"refs":[{"reference":1,"digest":"${base.manifestDigest}"}]}`,
          pattern: /malformed refs\.json/,
        },
        {
          name: "refs-wrong-format",
          data: '{"format":2,"refs":[]}',
          pattern: /unsupported refs format 2, expected 1/,
        },
        {
          name: "refs-format-noninteger",
          data: '{"format":1.0,"refs":[]}',
          pattern: /malformed refs\.json/,
        },
        {
          name: "refs-format-string",
          data: '{"format":"1","refs":[]}',
          pattern: /malformed refs\.json/,
        },
        {
          name: "refs-not-array",
          data: '{"format":1,"refs":{}}',
          pattern: /malformed refs\.json/,
        },
        {
          name: "refs-unsorted",
          data: `{"format":1,"refs":[{"reference":"docker.io/library/b:latest","digest":"${base.manifestDigest}"},{"reference":"docker.io/library/a:latest","digest":"${base.manifestDigest}"}]}`,
          pattern: /duplicate or not strictly sorted/,
        },
        {
          name: "refs-duplicate-ref",
          data: `{"format":1,"refs":[{"reference":"${reference}","digest":"${base.manifestDigest}"},{"reference":"${reference}","digest":"${base.manifestDigest}"}]}`,
          pattern: /duplicate or not strictly sorted/,
        },
        {
          name: "refs-noncanonical",
          data: `{"format":1,"refs":[{"reference":"alpine","digest":"${base.manifestDigest}"}]}`,
          pattern: /is not canonical/,
        },
        {
          name: "refs-invalid-reference",
          data: `{"format":1,"refs":[{"reference":"Bad","digest":"${base.manifestDigest}"}]}`,
          pattern: /invalid cached reference/,
        },
        {
          name: "refs-invalid-path-reference",
          data: `{"format":1,"refs":[{"reference":"../x","digest":"${base.manifestDigest}"}]}`,
          pattern: /invalid cached reference/,
        },
        {
          name: "refs-bad-digest",
          data: `{"format":1,"refs":[{"reference":"${reference}","digest":"sha256:XYZ"}]}`,
          pattern: /invalid manifest digest/,
        },
        {
          name: "refs-uppercase-digest",
          data: `{"format":1,"refs":[{"reference":"${reference}","digest":"sha256:${"A".repeat(64)}"}]}`,
          pattern: /invalid manifest digest/,
        },
        {
          name: "refs-too-many",
          data: JSON.stringify({
            format: 1,
            refs: Array.from({ length: MAX_IMAGE_REFS + 1 }, (_, index) => ({
              reference: `docker.io/library/i${index}:latest`,
              digest: base.manifestDigest,
            })),
          }),
          pattern: new RegExp(
            `refs\\.json has ${MAX_IMAGE_REFS + 1} references, limit is ${MAX_IMAGE_REFS}`,
          ),
        },
        {
          name: "refs-too-large",
          data: " ".repeat(MAX_IMAGE_REFS_BYTES + 1),
          pattern: new RegExp(`images/refs\\.json exceeds ${MAX_IMAGE_REFS_BYTES} bytes`),
        },
      ];
      for (const bad of refsBad) {
        const store = await copyBase(bad.name);
        await writeFile(join(store, "images/refs.json"), bad.data);
        await assertCorruptCase(bad.name, store, reference, bad.pattern, ["list", "info", "get"]);
      }

      {
        const store = await copyBase("refs-symlink");
        const refsPath = join(store, "images/refs.json");
        const outside = join(store, "outside-refs.json");
        await rename(refsPath, outside);
        await symlink(outside, refsPath);
        await assertCorruptCase(
          "refs-symlink",
          store,
          reference,
          /images\/refs\.json is not a regular file/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("refs-directory");
        const refsPath = join(store, "images/refs.json");
        await rm(refsPath);
        await mkdir(refsPath);
        await assertCorruptCase(
          "refs-directory",
          store,
          reference,
          /images\/refs\.json is not a regular file/,
          ["list", "info", "get"],
        );
      }

      // --- directory chain corruption --------------------------------------
      {
        const store = await copyBase("images-symlink");
        const images = join(store, "images");
        await rename(images, join(store, "real-images"));
        await symlink("real-images", images);
        await assertCorruptCase(
          "images-symlink",
          store,
          reference,
          /images directory .* is not a real directory/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("images-file");
        const images = join(store, "images");
        await rm(images, { recursive: true });
        await writeFile(images, "not a directory");
        await assertCorruptCase(
          "images-file",
          store,
          reference,
          /images directory .* is not a real directory/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("manifests-symlink");
        const manifests = join(store, "images/manifests");
        await rename(manifests, join(store, "images/real-manifests"));
        await symlink("real-manifests", manifests);
        await assertCorruptCase(
          "manifests-symlink",
          store,
          reference,
          /is not a real directory/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("blobs-symlink");
        const blobs = join(store, "images/blobs");
        await rename(blobs, join(store, "images/real-blobs"));
        await symlink("real-blobs", blobs);
        await assertCorruptCase(
          "blobs-symlink",
          store,
          reference,
          /is not a real directory/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("manifests-missing");
        await rm(join(store, "images/manifests"), { recursive: true });
        await assertCorruptCase(
          "manifests-missing",
          store,
          reference,
          /image manifest directory is missing/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("blobs-missing");
        await rm(join(store, "images/blobs"), { recursive: true });
        await assertCorruptCase(
          "blobs-missing",
          store,
          reference,
          /image blob directory is missing/,
          ["list", "info", "get"],
        );
      }

      // --- manifest corruption matrix -------------------------------------
      const rootfs = base.blobDigest;
      const withProvenance = (provenance: unknown) =>
        JSON.stringify({
          format: 1,
          architecture: "linux/arm64",
          rootfs,
          provenance,
        });
      const manifestCases: Array<{
        name: string;
        bytes: Uint8Array;
        pattern: RegExp;
        reference?: string;
      }> = [
        {
          name: "manifest-not-json",
          bytes: encoder.encode("not json"),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-invalid-utf8",
          bytes: new Uint8Array([0xff, 0xfe]),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-utf8-bom",
          bytes: new Uint8Array([0xef, 0xbb, 0xbf, ...manifest]),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-duplicate-top-key",
          bytes: encoder.encode(
            `{"format":1,"format":1,"architecture":"linux/arm64","rootfs":"${rootfs}","provenance":{"source":"rootfs"}}`,
          ),
          pattern: /duplicate/,
        },
        {
          name: "manifest-duplicate-nested-key",
          bytes: encoder.encode(
            `{"format":1,"architecture":"linux/arm64","rootfs":"${rootfs}","provenance":{"source":"rootfs","source":"rootfs"}}`,
          ),
          pattern: /duplicate/,
        },
        {
          name: "manifest-extra-top-field",
          bytes: encoder.encode(
            JSON.stringify({
              format: 1,
              architecture: "linux/arm64",
              rootfs,
              provenance: { source: "rootfs" },
              extra: 1,
            }),
          ),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-extra-provenance-field",
          bytes: encoder.encode(withProvenance({ source: "rootfs", extra: "x" })),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-missing-provenance",
          bytes: encoder.encode(
            JSON.stringify({ format: 1, architecture: "linux/arm64", rootfs }),
          ),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-missing-architecture",
          bytes: encoder.encode(
            JSON.stringify({ format: 1, rootfs, provenance: { source: "rootfs" } }),
          ),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-missing-rootfs",
          bytes: encoder.encode(
            JSON.stringify({
              format: 1,
              architecture: "linux/arm64",
              provenance: { source: "rootfs" },
            }),
          ),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-missing-format",
          bytes: encoder.encode(
            JSON.stringify({
              architecture: "linux/arm64",
              rootfs,
              provenance: { source: "rootfs" },
            }),
          ),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-noninteger-number",
          bytes: encoder.encode(
            `{"format":1.0,"architecture":"linux/arm64","rootfs":"${rootfs}","provenance":{"source":"rootfs"}}`,
          ),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-wrong-format",
          bytes: encoder.encode(
            JSON.stringify({
              format: 2,
              architecture: "linux/arm64",
              rootfs,
              provenance: { source: "rootfs" },
            }),
          ),
          pattern: /unsupported image manifest format 2, expected 1/,
        },
        {
          name: "manifest-format-string",
          bytes: encoder.encode(
            JSON.stringify({
              format: "1",
              architecture: "linux/arm64",
              rootfs,
              provenance: { source: "rootfs" },
            }),
          ),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-wrong-architecture",
          bytes: encoder.encode(
            JSON.stringify({
              format: 1,
              architecture: "linux/amd64",
              rootfs,
              provenance: { source: "rootfs" },
            }),
          ),
          pattern: /unsupported image architecture "linux\/amd64", expected "linux\/arm64"/,
        },
        {
          name: "manifest-invalid-rootfs-digest",
          bytes: encoder.encode(
            JSON.stringify({
              format: 1,
              architecture: "linux/arm64",
              rootfs: "sha256:XYZ",
              provenance: { source: "rootfs" },
            }),
          ),
          pattern: /invalid rootfs digest "sha256:XYZ"/,
        },
        {
          name: "manifest-unknown-source",
          bytes: encoder.encode(withProvenance({ source: "elsewhere" })),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-provenance-null",
          bytes: encoder.encode(withProvenance(null)),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-provenance-array",
          bytes: encoder.encode(withProvenance([])),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-license-wrong-type",
          bytes: encoder.encode(withProvenance({ source: "rootfs", license: 7 })),
          pattern: /malformed image manifest/,
        },
        {
          name: "manifest-reference-wrong-type",
          bytes: encoder.encode(withProvenance({ source: "oci-layout", reference: 7 })),
          pattern: /malformed image manifest/,
        },
        {
          name: "provenance-rootfs-with-reference",
          bytes: encoder.encode(withProvenance({ source: "rootfs", reference: "not-allowed" })),
          pattern: /invalid manifest provenance: invalid image metadata: rootfs provenance must not include a reference/,
        },
        {
          name: "provenance-registry-missing-reference",
          bytes: encoder.encode(withProvenance({ source: "oci-registry" })),
          pattern: /invalid manifest provenance: invalid image metadata: oci-registry provenance requires the canonical image reference/,
        },
        {
          name: "provenance-registry-wrong-reference",
          bytes: encoder.encode(
            withProvenance({ source: "oci-registry", reference: "docker.io/library/other:latest" }),
          ),
          pattern: /oci-registry provenance reference must equal the canonical image reference/,
        },
        {
          name: "provenance-layout-empty-reference",
          bytes: encoder.encode(withProvenance({ source: "oci-layout", reference: "" })),
          pattern: /provenance reference must not be empty/,
        },
        {
          name: "provenance-layout-control-reference",
          bytes: encoder.encode(withProvenance({ source: "oci-layout", reference: "bad\nref" })),
          pattern: /provenance reference must not contain control characters/,
        },
        {
          name: "provenance-layout-long-reference",
          bytes: encoder.encode(
            withProvenance({
              source: "oci-layout",
              reference: "r".repeat(MAX_IMAGE_PROVENANCE_REFERENCE_BYTES + 1),
            }),
          ),
          pattern: new RegExp(
            `provenance reference exceeds ${MAX_IMAGE_PROVENANCE_REFERENCE_BYTES} bytes`,
          ),
        },
        {
          name: "provenance-layout-dot-reference",
          bytes: encoder.encode(withProvenance({ source: "oci-layout", reference: "../escape" })),
          pattern: /must be a logical OCI-style name or digest, not a path/,
        },
        {
          name: "provenance-layout-absolute-reference",
          bytes: encoder.encode(
            withProvenance({ source: "oci-layout", reference: "/Users/private" }),
          ),
          pattern: /must be a logical OCI-style name or digest, not a path/,
        },
        {
          name: "provenance-layout-windows-reference",
          bytes: encoder.encode(
            withProvenance({ source: "oci-layout", reference: "C:\\private" }),
          ),
          pattern: /must be a logical OCI-style name or digest, not a path/,
        },
        {
          name: "provenance-layout-nested-reference",
          bytes: encoder.encode(
            withProvenance({ source: "oci-layout", reference: "nested/path" }),
          ),
          pattern: /must be a logical OCI-style name or digest, not a path/,
        },
        {
          name: "provenance-layout-url-reference",
          bytes: encoder.encode(
            withProvenance({ source: "oci-layout", reference: "https://example.test/x" }),
          ),
          pattern: /must be a logical OCI-style name or digest, not a path/,
        },
        {
          name: "provenance-layout-space-reference",
          bytes: encoder.encode(withProvenance({ source: "oci-layout", reference: "bad ref" })),
          pattern: /provenance reference contains unsupported characters/,
        },
        {
          name: "provenance-layout-symbol-reference",
          bytes: encoder.encode(withProvenance({ source: "oci-layout", reference: "ref$" })),
          pattern: /provenance reference contains unsupported characters/,
        },
        {
          name: "provenance-empty-license",
          bytes: encoder.encode(withProvenance({ source: "oci-layout", license: "" })),
          pattern: /license must not be empty/,
        },
        {
          name: "provenance-control-license",
          bytes: encoder.encode(
            withProvenance({ source: "oci-layout", license: "bad\tlicense" }),
          ),
          pattern: /license must not contain control characters/,
        },
        {
          name: "provenance-long-license",
          bytes: encoder.encode(
            withProvenance({
              source: "oci-layout",
              license: "l".repeat(MAX_IMAGE_LICENSE_BYTES + 1),
            }),
          ),
          pattern: new RegExp(`license exceeds ${MAX_IMAGE_LICENSE_BYTES} bytes`),
        },
        {
          name: "provenance-pinned-rootfs-source",
          bytes: rootfsManifest(rootfs),
          pattern: /digest-pinned cache references require the oci-registry source/,
          reference: `docker.io/library/demo@sha256:${"a".repeat(64)}`,
        },
        {
          name: "provenance-pinned-layout-source",
          bytes: encoder.encode(withProvenance({ source: "oci-layout" })),
          pattern: /digest-pinned cache references require the oci-registry source/,
          reference: `docker.io/library/demo@sha256:${"a".repeat(64)}`,
        },
      ];
      for (const bad of manifestCases) {
        await rawCase(bad.name, bad.bytes, bad.pattern, {
          ...(bad.reference === undefined ? {} : { reference: bad.reference }),
        });
      }

      {
        const store = await copyBase("manifest-missing");
        await rm(join(store, "images/manifests/sha256", `${base.manifestHex}.json`));
        await assertCorruptCase(
          "manifest-missing",
          store,
          reference,
          /image manifest .* is missing/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("manifest-symlink");
        const manifestPath = join(store, "images/manifests/sha256", `${base.manifestHex}.json`);
        const outside = join(store, "outside-manifest.json");
        await writeFile(outside, manifest);
        await rm(manifestPath);
        await symlink(outside, manifestPath);
        await assertCorruptCase(
          "manifest-symlink",
          store,
          reference,
          /image manifest .* is not a regular file/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("manifest-directory");
        const manifestPath = join(store, "images/manifests/sha256", `${base.manifestHex}.json`);
        await rm(manifestPath);
        await mkdir(manifestPath);
        await assertCorruptCase(
          "manifest-directory",
          store,
          reference,
          /image manifest .* is not a regular file/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("manifest-too-large");
        const manifestPath = join(store, "images/manifests/sha256", `${base.manifestHex}.json`);
        await writeFile(manifestPath, new Uint8Array(MAX_IMAGE_MANIFEST_BYTES + 1).fill(0x20));
        await assertCorruptCase(
          "manifest-too-large",
          store,
          reference,
          new RegExp(`image manifest .* exceeds ${MAX_IMAGE_MANIFEST_BYTES} bytes`),
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("manifest-digest-mismatch");
        const manifestPath = join(store, "images/manifests/sha256", `${base.manifestHex}.json`);
        await writeFile(manifestPath, encoder.encode(`${decoder.decode(manifest)} `));
        await assertCorruptCase(
          "manifest-digest-mismatch",
          store,
          reference,
          /manifest digest mismatch for sha256:/,
          ["list", "info", "get"],
        );
      }

      // --- blob metadata/content corruption -------------------------------
      {
        const store = await copyBase("blob-missing");
        await rm(join(store, "images/blobs/sha256", base.blobHex));
        await assertCorruptCase(
          "blob-missing",
          store,
          reference,
          /image blob sha256:[0-9a-f]{64} is missing/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("blob-symlink");
        const blobPath = join(store, "images/blobs/sha256", base.blobHex);
        const outside = join(store, "outside-blob");
        await writeFile(outside, blob);
        await rm(blobPath);
        await symlink(outside, blobPath);
        await assertCorruptCase(
          "blob-symlink",
          store,
          reference,
          /image blob .* is not a regular file/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("blob-directory");
        const blobPath = join(store, "images/blobs/sha256", base.blobHex);
        await rm(blobPath);
        await mkdir(blobPath);
        await assertCorruptCase(
          "blob-directory",
          store,
          reference,
          /image blob .* is not a regular file/,
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("blob-too-large");
        const blobPath = join(store, "images/blobs/sha256", base.blobHex);
        const handle = await open(blobPath, "r+");
        try {
          await handle.truncate(MAX_ENCODED_FILESYSTEM_BYTES + 1);
        } finally {
          await handle.close();
        }
        await assertCorruptCase(
          "blob-too-large",
          store,
          reference,
          new RegExp(`image blob .* exceeds ${MAX_ENCODED_FILESYSTEM_BYTES} bytes`),
          ["list", "info", "get"],
        );
      }
      {
        const store = await copyBase("blob-tampered");
        const blobPath = join(store, "images/blobs/sha256", base.blobHex);
        const tampered = new Uint8Array(await readFile(blobPath));
        tampered[0] = (tampered[0] ?? 0) ^ 0xff;
        await writeFile(blobPath, tampered);
        // Metadata-only APIs still succeed; get verifies the blob digest.
        expect(await new LocalImageCache(store).list()).toHaveLength(1);
        await expect(new LocalImageCache(store).info("demo")).resolves.toBeDefined();
        await assertCorruptCase(
          "blob-tampered",
          store,
          reference,
          /blob digest mismatch for sha256:[0-9a-f]{64}: actual sha256:[0-9a-f]{64}/,
          ["get"],
        );
      }
      {
        const store = await copyBase("blob-truncated");
        const blobPath = join(store, "images/blobs/sha256", base.blobHex);
        await writeFile(blobPath, blob.subarray(0, Math.floor(blob.length / 2)));
        expect(await new LocalImageCache(store).list()).toHaveLength(1);
        await assertCorruptCase(
          "blob-truncated",
          store,
          reference,
          /blob digest mismatch for sha256:/,
          ["get"],
        );
      }
      {
        const store = await nextCaseDir("blob-invalid-image");
        const badBlob = encoder.encode("not a dinoefs image");
        const manifestBytes = rootfsManifest(sha256Digest(badBlob));
        await writeRawCache(store, reference, manifestBytes, badBlob);
        expect(await new LocalImageCache(store).list()).toHaveLength(1);
        await assertCorruptCase(
          "blob-invalid-image",
          store,
          reference,
          /invalid filesystem image sha256:[0-9a-f]{64}: /,
          ["get"],
        );
      }
      {
        const store = await nextCaseDir("blob-noncanonical");
        const legacy = await v1Blob(await guest("echo"));
        const manifestBytes = rootfsManifest(sha256Digest(legacy));
        await writeRawCache(store, reference, manifestBytes, legacy);
        expect(await new LocalImageCache(store).list()).toHaveLength(1);
        await assertCorruptCase(
          "blob-noncanonical",
          store,
          reference,
          /is not in canonical DINOEFS v3 form/,
          ["get"],
        );
      }

      // Valid layout provenance is preserved exactly (optional fields omitted).
      {
        const store = await nextCaseDir("provenance-valid-layout");
        const layoutManifest = encoder.encode(
          JSON.stringify({
            format: 1,
            architecture: "linux/arm64",
            rootfs: base.blobDigest,
            provenance: { source: "oci-layout", reference: "demo", license: "MIT" },
          }),
        );
        const validLayout = await writeRawCache(store, reference, layoutManifest, blob);
        const info = await new LocalImageCache(store).info("demo");
        expect(info.provenance).toEqual({
          source: "oci-layout",
          reference: "demo",
          license: "MIT",
        });
        expect(info.manifestDigest).toBe(validLayout.manifestDigest);
      }

      // Ensure the original valid cache was never touched by any case.
      expect(await snapshotCacheFiles(baseStore)).toEqual(baseBefore);
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });
});

function fnv1a64(bytes: Uint8Array): bigint {
  let hash = 0xcbf29ce484222325n;
  for (const byte of bytes) {
    hash ^= BigInt(byte);
    hash = BigInt.asUintN(64, hash * 0x100000001b3n);
  }
  return hash;
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function u32le(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
}

function u16le(value: number): Uint8Array {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, value, true);
  return out;
}

function u64le(value: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value, true);
  return out;
}

/** Legacy DINOEFS v1 blob: decodable, valid, but not canonical v3 bytes. */
async function v1Blob(echo: Uint8Array): Promise<Uint8Array> {
  const bin = encoder.encode("/bin");
  const path = encoder.encode("/bin/echo");
  const payload = concatBytes([
    u32le(1),
    u32le(bin.length),
    bin,
    u32le(1),
    u32le(path.length),
    path,
    u32le(echo.length),
    echo,
    u32le(0),
  ]);
  return concatBytes([
    encoder.encode("DINOEFS\0"),
    u16le(1),
    u64le(fnv1a64(payload)),
    payload,
  ]);
}

describe("LocalSandboxStore cached images and template budget", () => {
  test.skipIf(cli === undefined)(
    "LocalSandboxStore create({image}) preserves cache bytes and matches CLI overlays",
    async () => {
      const temp = await tempDir("create-image");
      try {
        const rootfs = await makeRootfs(temp);
        const storeDir = join(temp, "store");
        const pull = runCli(storeDir, ["pull", "demo", "--rootfs", rootfs, "--json"]);
        expect(pull.status, pull.stderr).toBe(0);
        const pulled = JSON.parse(pull.stdout) as { rootfsDigest: string };
        const blobPath = join(
          storeDir,
          "images/blobs/sha256",
          pulled.rootfsDigest.slice("sha256:".length),
        );
        const blobBytes = new Uint8Array(await readFile(blobPath));
        const cacheBefore = await snapshotCacheFiles(storeDir);

        const store = new LocalSandboxStore(storeDir);
        expect(await store.create("base", { image: "demo" })).toEqual({
          name: "base",
          seed: "15105088951066558465",
          snapshots: [],
        });
        const baseImage = new Uint8Array(
          await readFile(join(storeDir, "sandboxes/base/fs.dinoefs")),
        );
        expect(Buffer.compare(Buffer.from(baseImage), Buffer.from(blobBytes))).toBe(0);
        expect(sha256Digest(baseImage)).toBe(pulled.rootfsDigest);

        const echo = await store.exec("base", "/bin/echo", { stdin: "hi\n" });
        expect(echo.status).toBe("exited");
        expect(echo.exitCode).toBe(0);
        expect(outText(echo)).toBe("echo:hi\n");

        const overlayBytes = encoder.encode("extra\n");
        const overlayFile = join(temp, "extra-file");
        await writeFile(overlayFile, overlayBytes);
        await chmod(overlayFile, 0o644);
        await store.create("tsov", {
          image: "demo",
          dirs: ["/opt/x"],
          files: { "/etc/extra": overlayBytes },
          symlinks: { "/opt/link": "/etc/extra" },
        });
        const cliCreate = runCli(storeDir, [
          "create",
          "cliov",
          "--image",
          "demo",
          "--dir",
          "/opt/x",
          "--file",
          `/etc/extra=${overlayFile}`,
          "--symlink",
          "/opt/link=/etc/extra",
        ]);
        expect(cliCreate.status, cliCreate.stderr).toBe(0);
        const tsOverlay = new Uint8Array(
          await readFile(join(storeDir, "sandboxes/tsov/fs.dinoefs")),
        );
        const cliOverlay = new Uint8Array(
          await readFile(join(storeDir, "sandboxes/cliov/fs.dinoefs")),
        );
        expect(Buffer.compare(Buffer.from(tsOverlay), Buffer.from(cliOverlay))).toBe(0);
        expect(Buffer.compare(Buffer.from(tsOverlay), Buffer.from(blobBytes))).not.toBe(0);

        // Cache contents are unchanged after creates and execs.
        expect(await snapshotCacheFiles(storeDir)).toEqual(cacheBefore);

        // Store exec defaults to the template budget while the core/SDK default stays 10M.
        expect(TEMPLATE_DEFAULT_MAX_STEPS).toBe(500_000_000);
        expect(DEFAULT_MAX_STEPS).toBe(10_000_000);
        await expect(store.exec("base", "/bin/echo", { maxSteps: -1 })).rejects.toThrow(
          "maxSteps must be an integer",
        );
        await expect(store.exec("base", "/bin/echo", { maxSteps: 1.5 })).rejects.toThrow(
          "maxSteps must be an integer",
        );
      } finally {
        await rm(temp, { recursive: true, force: true });
      }
    },
  );

  test("LocalSandboxStore image option conflicts and errors are fail-closed", async () => {
    const temp = await tempDir("create-image-errors");
    try {
      const blob = await syntheticRootfsBlob();
      const manifest = rootfsManifest(sha256Digest(blob));
      const validStoreDir = join(temp, "valid-store");
      await writeRawCache(validStoreDir, "docker.io/library/demo:latest", manifest, blob);
      const validBefore = await snapshotTree(validStoreDir);

      const cleanStoreDir = join(temp, "clean-store");
      const policy = { allowedHosts: ["registry-1.docker.io"] };
      const conflicts: Array<[string, CreateOptions]> = [
        ["rootfs", { image: "demo", rootfs: join(temp, "does-not-exist") }],
        ["ociLayout", { image: "demo", ociLayout: join(temp, "does-not-exist") }],
        ["ociRef", { image: "demo", ociRef: "demo" }],
        ["ociImage", { image: "demo", ociImage: "docker.io/library/alpine:latest" }],
        [
          "ociImage+policy",
          {
            image: "demo",
            ociImage: "docker.io/library/alpine:latest",
            registryPolicy: policy,
          },
        ],
        ["registryPolicy", { image: "demo", registryPolicy: policy }],
      ];
      for (const [label, options] of conflicts) {
        const store = new LocalSandboxStore(cleanStoreDir);
        const message = await expectRejection(
          `conflict ${label}`,
          () => store.create("conflict", options),
          /mutually exclusive/,
        );
        expect(message.toLowerCase(), label).toContain("image");
        expect(existsSync(join(cleanStoreDir, "images")), `${label}: cache touched`).toBe(false);
        expect(existsSync(join(cleanStoreDir, "sandboxes")), `${label}: sandbox written`).toBe(
          false,
        );
      }

      const typeStore = new LocalSandboxStore(cleanStoreDir);
      await expect(
        typeStore.create("badtype", { image: 42 as unknown as string }),
      ).rejects.toThrow("image must be a string");

      // Empty and invalid references fail the existing bounded reference grammar.
      await expect(
        new LocalSandboxStore(cleanStoreDir).create("empty", { image: "" }),
      ).rejects.toThrow("invalid OCI image reference: reference must not be empty");
      await expect(
        new LocalSandboxStore(cleanStoreDir).create("bad", { image: "https://example.test/a" }),
      ).rejects.toThrow("invalid OCI image reference");
      await expect(
        new LocalSandboxStore(cleanStoreDir).create("bad2", { image: "Bad" }),
      ).rejects.toThrow("invalid OCI image reference");

      // Missing cache/reference errors do not leak store paths or create sandboxes.
      let missingMessage = "";
      try {
        await new LocalSandboxStore(cleanStoreDir).create("missing", { image: "demo" });
      } catch (error) {
        expect(error).toBeInstanceOf(DinoeError);
        missingMessage = (error as Error).message;
      }
      expect(missingMessage).toBe(
        'image "docker.io/library/demo:latest" not found in cache',
      );
      expect(missingMessage).not.toContain(cleanStoreDir);
      expect(existsSync(join(cleanStoreDir, "images"))).toBe(false);
      expect(existsSync(join(cleanStoreDir, "sandboxes"))).toBe(false);

      // Missing tag in a populated cache is fail-closed without cache mutation.
      await expect(
        new LocalSandboxStore(validStoreDir).create("nope", { image: "nope" }),
      ).rejects.toThrow('image "docker.io/library/nope:latest" not found in cache');
      expect(existsSync(join(validStoreDir, "sandboxes"))).toBe(false);
      expect(await snapshotTree(validStoreDir)).toEqual(validBefore);

      // Invalid/corrupt cache errors use the corrupt image store prefix and create nothing.
      const corruptStoreDir = join(temp, "corrupt-store");
      await mkdir(join(corruptStoreDir, "images"), { recursive: true });
      await writeFile(join(corruptStoreDir, "images/refs.json"), "not json");
      const corruptBefore = await snapshotTree(corruptStoreDir);
      const corruptMessage = await expectRejection(
        "corrupt cache create",
        () => new LocalSandboxStore(corruptStoreDir).create("badcache", { image: "demo" }),
        /^corrupt image store: /,
      );
      expect(corruptMessage).toContain("malformed refs.json");
      expect(existsSync(join(corruptStoreDir, "sandboxes"))).toBe(false);
      expect(await snapshotTree(corruptStoreDir)).toEqual(corruptBefore);
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });
});
