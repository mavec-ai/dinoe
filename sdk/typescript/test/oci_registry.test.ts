import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { gzipSync } from "node:zlib";

import { LocalSandboxStore } from "../src/control";
import {
  collectResponseHeaders,
  openRegistryImage,
  parseImageReference,
} from "../src/oci-registry";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const fixtures = resolve(repoRoot, "guest/fixtures");
const decoder = new TextDecoder();
const encoder = new TextEncoder();

const MEDIA_INDEX = "application/vnd.oci.image.index.v1+json";
const MEDIA_MANIFEST = "application/vnd.oci.image.manifest.v1+json";
const MEDIA_CONFIG = "application/vnd.oci.image.config.v1+json";
const MEDIA_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip";

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function shaDigest(bytes: Uint8Array): string {
  return `sha256:${sha256Hex(bytes)}`;
}

interface TarEntry {
  path: string;
  data?: Uint8Array;
  type?: string;
  mode?: number;
  uid?: number;
  gid?: number;
  mtime?: number;
}

function makeTar(entries: TarEntry[]): Uint8Array {
  const chunks: Uint8Array[] = [];
  const put = (header: Uint8Array, offset: number, text: string): void => {
    header.set(encoder.encode(text), offset);
  };
  for (const entry of entries) {
    const data = entry.data ?? new Uint8Array(0);
    const header = new Uint8Array(512);
    put(header, 0, entry.path);
    put(header, 100, `${(entry.mode ?? 0o644).toString(8).padStart(7, "0")}\0`);
    put(header, 108, `${(entry.uid ?? 0).toString(8).padStart(7, "0")}\0`);
    put(header, 116, `${(entry.gid ?? 0).toString(8).padStart(7, "0")}\0`);
    put(header, 124, `${data.length.toString(8).padStart(11, "0")}\0`);
    put(header, 136, `${(entry.mtime ?? 1).toString(8).padStart(11, "0")}\0`);
    header.fill(32, 148, 156);
    header[156] = (entry.type ?? "0").charCodeAt(0);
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
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

interface TsFixture {
  layer: Uint8Array;
  config: Uint8Array;
  manifest: Uint8Array;
  nestedIndex: Uint8Array;
  rootIndex: Uint8Array;
  layerDigest: string;
  configDigest: string;
  manifestDigest: string;
  nestedDigest: string;
  rootDigest: string;
}

async function makeFixture(): Promise<TsFixture> {
  const echo = new Uint8Array(await readFile(resolve(fixtures, "echo.elf")));
  const tar = makeTar([
    { path: "./", type: "5", mode: 0o755, mtime: 10 },
    { path: "bin/", type: "5", mode: 0o755, mtime: 11 },
    { path: "bin/echo", data: echo, mode: 0o755, mtime: 12 },
  ]);
  const layer = gzipSync(tar);
  const config = encoder.encode(
    JSON.stringify({
      architecture: "arm64",
      os: "linux",
      rootfs: { type: "layers", diff_ids: [shaDigest(tar)] },
    }),
  );
  const manifest = encoder.encode(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: MEDIA_MANIFEST,
      config: {
        mediaType: MEDIA_CONFIG,
        digest: shaDigest(config),
        size: config.length,
      },
      layers: [
        {
          mediaType: MEDIA_LAYER,
          digest: shaDigest(layer),
          size: layer.length,
        },
      ],
    }),
  );
  const nestedIndex = encoder.encode(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: MEDIA_INDEX,
      manifests: [
        {
          mediaType: "application/vnd.example.unknown+json",
          digest: `sha256:${"1".repeat(64)}`,
          size: 1,
        },
        {
          mediaType: MEDIA_MANIFEST,
          digest: shaDigest(manifest),
          size: manifest.length,
          platform: { architecture: "amd64", os: "linux" },
        },
        {
          mediaType: MEDIA_MANIFEST,
          digest: shaDigest(manifest),
          size: manifest.length,
          platform: { architecture: "arm64", os: "linux", variant: "v8" },
        },
      ],
    }),
  );
  const rootIndex = encoder.encode(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: MEDIA_INDEX,
      manifests: [
        {
          mediaType: MEDIA_INDEX,
          digest: shaDigest(nestedIndex),
          size: nestedIndex.length,
        },
      ],
    }),
  );
  return {
    layer,
    config,
    manifest,
    nestedIndex,
    rootIndex,
    layerDigest: shaDigest(layer),
    configDigest: shaDigest(config),
    manifestDigest: shaDigest(manifest),
    nestedDigest: shaDigest(nestedIndex),
    rootDigest: shaDigest(rootIndex),
  };
}

async function writeLayout(root: string, fixture: TsFixture): Promise<void> {
  await mkdir(join(root, "blobs/sha256"), { recursive: true });
  await writeFile(join(root, "oci-layout"), '{"imageLayoutVersion":"1.0.0"}');
  for (const [digest, bytes] of [
    [fixture.rootDigest, fixture.rootIndex],
    [fixture.nestedDigest, fixture.nestedIndex],
    [fixture.manifestDigest, fixture.manifest],
    [fixture.configDigest, fixture.config],
    [fixture.layerDigest, fixture.layer],
  ] as const) {
    await writeFile(join(root, "blobs/sha256", digest.slice(7)), bytes);
  }
  await writeFile(
    join(root, "index.json"),
    JSON.stringify({
      schemaVersion: 2,
      manifests: [
        {
          mediaType: MEDIA_INDEX,
          digest: fixture.rootDigest,
          size: fixture.rootIndex.length,
        },
      ],
    }),
  );
}


async function withRawRegistry(
  response: string,
  run: (hostPort: string, requests: string[]) => Promise<void>,
): Promise<void> {
  const requests: string[] = [];
  const server = createServer((socket) => {
    let data = "";
    let responded = false;
    socket.on("data", (chunk) => {
      data += chunk.toString("latin1");
      if (!responded && data.includes("\r\n\r\n")) {
        responded = true;
        requests.push(data);
        socket.end(response, "latin1");
      }
    });
    socket.on("error", () => {});
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const hostPort = `127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    await run(hostPort, requests);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

interface RecordedRequest {  method: string;
  path: string;
  query: string;
  auth: string | null;
  accept: string | null;
}

interface TestServer {
  base: string;
  hostPort: string;
  requests: RecordedRequest[];
  stop: () => void;
}

function startServer(
  handler: (req: Request, url: URL) => Response | Promise<Response>,
): TestServer {
  const requests: RecordedRequest[] = [];
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const url = new URL(req.url);
      requests.push({
        method: req.method,
        path: url.pathname,
        query: url.search,
        auth: req.headers.get("authorization"),
        accept: req.headers.get("accept"),
      });
      return handler(req, url);
    },
  });
  const hostPort = `127.0.0.1:${server.port}`;
  return {
    base: `http://${hostPort}`,
    hostPort,
    requests,
    stop: () => server.stop(true),
  };
}

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

function bufferOf(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer as ArrayBuffer;
}

function imageResponse(
  mediaType: string,
  digest: string,
  body: Uint8Array,
  status = 200,
): Response {
  return new Response(bufferOf(body), {
    status,
    headers: {
      "Content-Type": mediaType,
      "Docker-Content-Digest": digest,
    },
  });
}

async function tempDir(tag: string): Promise<string> {
  return mkdtemp(join(tmpdir(), `dinoe-sdk-registry-${tag}-`));
}

describe("host-side registry OCI pull", () => {
  test("parses and normalizes image references with parity", () => {
    const cases: Array<{
      input: string;
      canonical: string;
      registry: string;
      host: string;
      port: number | undefined;
      repository: string;
      tag: string | undefined;
      digest: string | undefined;
      target: string;
      loopback: boolean;
    }> = [
      {
        input: "alpine",
        canonical: "docker.io/library/alpine:latest",
        registry: "docker.io",
        host: "registry-1.docker.io",
        port: undefined,
        repository: "library/alpine",
        tag: "latest",
        digest: undefined,
        target: "latest",
        loopback: false,
      },
      {
        input: "library/alpine:3.22",
        canonical: "docker.io/library/alpine:3.22",
        registry: "docker.io",
        host: "registry-1.docker.io",
        port: undefined,
        repository: "library/alpine",
        tag: "3.22",
        digest: undefined,
        target: "3.22",
        loopback: false,
      },
      {
        input: "docker.io/alpine",
        canonical: "docker.io/library/alpine:latest",
        registry: "docker.io",
        host: "registry-1.docker.io",
        port: undefined,
        repository: "library/alpine",
        tag: "latest",
        digest: undefined,
        target: "latest",
        loopback: false,
      },
      {
        input: "index.docker.io/ns/app:tag",
        canonical: "docker.io/ns/app:tag",
        registry: "docker.io",
        host: "registry-1.docker.io",
        port: undefined,
        repository: "ns/app",
        tag: "tag",
        digest: undefined,
        target: "tag",
        loopback: false,
      },
      {
        input: "GHCR.io/owner/repo",
        canonical: "ghcr.io/owner/repo:latest",
        registry: "ghcr.io",
        host: "ghcr.io",
        port: undefined,
        repository: "owner/repo",
        tag: "latest",
        digest: undefined,
        target: "latest",
        loopback: false,
      },
      {
        input: "localhost:5001/repo",
        canonical: "localhost:5001/repo:latest",
        registry: "localhost:5001",
        host: "localhost",
        port: 5001,
        repository: "repo",
        tag: "latest",
        digest: undefined,
        target: "latest",
        loopback: true,
      },
      {
        input: "[::1]:5001/repo:tag",
        canonical: "[::1]:5001/repo:tag",
        registry: "[::1]:5001",
        host: "::1",
        port: 5001,
        repository: "repo",
        tag: "tag",
        digest: undefined,
        target: "tag",
        loopback: true,
      },
    ];
    for (const c of cases) {
      const parsed = parseImageReference(c.input);
      expect(parsed).toEqual({
        canonical: c.canonical,
        registry: c.registry,
        endpointHost: c.host,
        endpointPort: c.port,
        repository: c.repository,
        tag: c.tag,
        digest: c.digest,
        manifestTarget: c.target,
        loopback: c.loopback,
      });
    }
    const hex = "a".repeat(64);
    const pinned = parseImageReference(`registry.example:5000/ns/app:Tag-1.0@sha256:${hex}`);
    expect(pinned.canonical).toBe(`registry.example:5000/ns/app:Tag-1.0@sha256:${hex}`);
    expect(pinned.manifestTarget).toBe(`sha256:${hex}`);
    const digestOnly = parseImageReference(`alpine@sha256:${hex}`);
    expect(digestOnly.canonical).toBe(`docker.io/library/alpine@sha256:${hex}`);
    expect(digestOnly.tag).toBeUndefined();
    expect(digestOnly.repository).toBe("library/alpine");

    for (const bad of [
      "",
      "a".repeat(1025),
      "repo:tag:extra",
      "repo:",
      ":tag",
      "repo:-bad",
      "Repo:tag",
      "ns/Repo:tag",
      "ns//repo:t",
      "/repo:t",
      "repo:",
      `${"a".repeat(256)}:t`,
      `repo:${"a".repeat(129)}`,
      "repo@",
      "repo@sha512:abc",
      `repo@sha256:${"A".repeat(64)}`,
      `repo@@sha256:${hex}`,
      "repo name",
      "repo\tname",
      "repo\\name",
      "repo?x=1",
      "repo#frag",
      "http://registry/repo",
      "user@host/repo",
      "host:0/repo",
      "host:65536/repo",
      "127.0.000.1/repo",
      "[::1/repo",
      "[not-ipv6]:5000/repo",
      "é/repo",
    ]) {
      expect(() => parseImageReference(bad)).toThrow("invalid OCI image reference");
    }
  });

  test("registry GETs ignore ambient HTTP(S)_PROXY environment variables", async () => {
    const temp = await tempDir("proxy-env");
    let registry!: TestServer;
    registry = startServer(() => jsonResponse({ errors: [{ code: "NAME_UNKNOWN" }] }, 404));
    let proxyHits = 0;
    const proxy = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch() {
        proxyHits += 1;
        return new Response("proxy", { status: 502 });
      },
    });
    const proxyUrl = `http://127.0.0.1:${proxy.port}`;
    const keys = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] as const;
    const saved = new Map<string, string | undefined>();
    for (const key of keys) {
      saved.set(key, process.env[key]);
      process.env[key] = proxyUrl;
    }
    try {
      await expect(
        openRegistryImage(`${registry.hostPort}/testimg:t`, {
          allowedHosts: [registry.hostPort],
          allowInsecureLoopbackHttp: true,
          loopbackHttpEndpoint: true,
        }),
      ).rejects.toThrow("HTTP 404");
      expect(registry.requests).toHaveLength(1);
      expect(proxyHits).toBe(0);
    } finally {
      for (const key of keys) {
        const previous = saved.get(key);
        if (previous === undefined) delete process.env[key];
        else process.env[key] = previous;
      }
      proxy.stop(true);
      registry.stop();
      await rm(temp, { recursive: true, force: true });
    }
  });

  test("pulls an authenticated index, applies bytes equal to local layout, and executes", async () => {
    const fixture = await makeFixture();
    const temp = await tempDir("success");
    let registry!: TestServer;
    registry = startServer((req, url) => {
      const path = url.pathname;
      if (path === "/token") {
        expect(url.searchParams.get("service")).toBe("reg");
        expect(url.searchParams.get("scope")).toBe("repository:testimg:pull");
        return jsonResponse({ token: "tok1", expires_in: 300 });
      }
      if (path === "/v2/testimg/manifests/1") {
        if (req.headers.get("authorization") !== "Bearer tok1") {
          const headers = new Headers();
          headers.append("WWW-Authenticate", 'Basic realm="registry"');
          headers.append(
            "WWW-Authenticate",
            `Bearer realm="${registry.base}/token",service="reg",scope="repository:testimg:pull"`,
          );
          return new Response(JSON.stringify({ errors: [{ code: "UNAUTHORIZED" }] }), {
            status: 401,
            headers,
          });
        }
        return imageResponse(MEDIA_INDEX, fixture.rootDigest, fixture.rootIndex);
      }
      if (path === `/v2/testimg/manifests/${fixture.nestedDigest}`) {
        return imageResponse(MEDIA_INDEX, fixture.nestedDigest, fixture.nestedIndex);
      }
      if (path === `/v2/testimg/manifests/${fixture.manifestDigest}`) {
        return imageResponse(MEDIA_MANIFEST, fixture.manifestDigest, fixture.manifest);
      }
      if (path === `/v2/testimg/blobs/${fixture.configDigest}`) {
        return imageResponse("application/octet-stream", fixture.configDigest, fixture.config);
      }
      if (path === `/v2/testimg/blobs/${fixture.layerDigest}`) {
        return imageResponse("application/octet-stream", fixture.layerDigest, fixture.layer);
      }
      return jsonResponse({ errors: [{ code: "NAME_UNKNOWN", message: "missing" }] }, 404);
    });
    try {
      const storeDir = join(temp, "store");
      const sdk = new LocalSandboxStore(storeDir);
      const hostFile = join(temp, "host-extra");
      await writeFile(hostFile, "host-extra\n");
      const info = await sdk.create("pulled", {
        ociImage: `${registry.hostPort}/testimg:1`,
        registryPolicy: {
          allowedHosts: [registry.hostPort],
          allowInsecureLoopbackHttp: true,
          loopbackHttpEndpoint: true,
        },
        files: { "/self-extra": "self-extra\n" },
        dirs: ["/extra-dir"],
        symlinks: { "/extra-link": "self-extra" },
        seed: "7",
      });
      expect(info).toEqual({ name: "pulled", seed: "7", snapshots: [] });

      const layout = join(temp, "layout");
      await writeLayout(layout, fixture);
      const local = new LocalSandboxStore(join(temp, "store-local"));
      await local.create("local", {
        ociLayout: layout,
        files: { "/self-extra": "self-extra\n" },
        dirs: ["/extra-dir"],
        symlinks: { "/extra-link": "self-extra" },
        seed: "7",
      });
      expect(
        Buffer.compare(
          await readFile(join(temp, "store-local", "sandboxes/local/fs.dinoefs")),
          await readFile(join(storeDir, "sandboxes/pulled/fs.dinoefs")),
        ),
      ).toBe(0);
      const pulledMeta = JSON.parse(
        await readFile(join(storeDir, "sandboxes/pulled/meta.json"), "utf8"),
      ) as Record<string, unknown>;
      const localMeta = JSON.parse(
        await readFile(join(temp, "store-local", "sandboxes/local/meta.json"), "utf8"),
      ) as Record<string, unknown>;
      expect(pulledMeta.format).toBe(localMeta.format);
      expect(pulledMeta.seed).toBe(localMeta.seed);
      expect(pulledMeta.uid).toBe(localMeta.uid);
      expect(pulledMeta.gid).toBe(localMeta.gid);
      expect(pulledMeta.groups).toEqual(localMeta.groups);

      const run = await sdk.exec("pulled", "/bin/echo", { stdin: "hi\n" });
      expect(run.status).toBe("exited");
      expect(decoder.decode(run.stdout)).toBe("echo:hi\n");

      expect(registry.requests[0]?.path).toBe("/v2/testimg/manifests/1");
      expect(registry.requests[0]?.auth).toBeNull();
      expect(registry.requests[0]?.accept).toContain(MEDIA_INDEX);
      const tokenRequest = registry.requests.find((request) => request.path === "/token");
      expect(tokenRequest).toBeDefined();
      expect(tokenRequest?.auth).toBeNull();
      const manifestRequests = registry.requests.filter(
        (request) => request.path === "/v2/testimg/manifests/1",
      );
      expect(manifestRequests).toHaveLength(2);
      expect(manifestRequests[1]?.auth).toBe("Bearer tok1");
      const blobRequests = registry.requests.filter((request) =>
        request.path.startsWith("/v2/testimg/blobs/"),
      );
      expect(blobRequests.length).toBe(2);
      for (const request of blobRequests) expect(request.auth).toBe("Bearer tok1");
    } finally {
      registry.stop();
      await rm(temp, { recursive: true, force: true });
    }
  });

  test("strips auth on cross-origin redirects and enforces redirect/token policy", async () => {
    const fixture = await makeFixture();
    const temp = await tempDir("redirect");
    let cdn!: TestServer;
    cdn = startServer((_req, url) => {
      if (url.pathname === "/manifest") {
        return imageResponse(MEDIA_INDEX, fixture.rootDigest, fixture.rootIndex);
      }
      return new Response("no", { status: 404 });
    });
    let registry!: TestServer;
    registry = startServer((req, url) => {
      const path = url.pathname;
      if (path === "/token") return jsonResponse({ token: "tok-redirect" });
      if (path === "/v2/testimg/manifests/1") {
        if (req.headers.get("authorization") !== "Bearer tok-redirect") {
          return jsonResponse({}, 401, {
            "WWW-Authenticate": `Bearer realm="${registry.base}/token",service="reg",scope="repository:testimg:pull"`,
          });
        }
        return new Response(null, {
          status: 307,
          headers: { Location: `${cdn.base}/manifest` },
        });
      }
      if (path === `/v2/testimg/manifests/${fixture.nestedDigest}`) {
        return imageResponse(MEDIA_INDEX, fixture.nestedDigest, fixture.nestedIndex);
      }
      if (path === `/v2/testimg/manifests/${fixture.manifestDigest}`) {
        return imageResponse(MEDIA_MANIFEST, fixture.manifestDigest, fixture.manifest);
      }
      if (path === `/v2/testimg/blobs/${fixture.configDigest}`) {
        return imageResponse("application/octet-stream", fixture.configDigest, fixture.config);
      }
      if (path === `/v2/testimg/blobs/${fixture.layerDigest}`) {
        return imageResponse("application/octet-stream", fixture.layerDigest, fixture.layer);
      }
      return jsonResponse({ errors: [{ code: "NAME_UNKNOWN" }] }, 404);
    });
    try {
      const sdk = new LocalSandboxStore(join(temp, "store"));
      await sdk.create("redirected", {
        ociImage: `${registry.hostPort}/testimg:1`,
        registryPolicy: {
          allowedHosts: [registry.hostPort, cdn.hostPort],
          allowInsecureLoopbackHttp: true,
          loopbackHttpEndpoint: true,
        },
      });
      const cdnRequests = cdn.requests.filter((request) => request.path === "/manifest");
      expect(cdnRequests).toHaveLength(1);
      expect(cdnRequests[0]?.auth).toBeNull();
      const registryManifest = registry.requests.filter(
        (request) => request.path === "/v2/testimg/manifests/1",
      );
      expect(registryManifest.at(-1)?.auth).toBe("Bearer tok-redirect");
      const configRequest = registry.requests.find((request) =>
        request.path.startsWith("/v2/testimg/blobs/"),
      );
      expect(configRequest?.auth).toBe("Bearer tok-redirect");
    } finally {
      registry.stop();
      cdn.stop();
      await rm(temp, { recursive: true, force: true });
    }

    // Unlisted redirect target is denied before any request to that host.
    const deniedTemp = await tempDir("redirect-denied");
    const denied = startServer((_req, url) => {
      if (url.pathname === "/v2/testimg/manifests/1") {
        return new Response(null, {
          status: 307,
          headers: { Location: "https://evil.example/manifest" },
        });
      }
      return new Response("no", { status: 404 });
    });
    try {
      const sdk = new LocalSandboxStore(join(deniedTemp, "store"));
      await expect(
        sdk.create("denied", {
          ociImage: `${denied.hostPort}/testimg:1`,
          registryPolicy: {
            allowedHosts: [denied.hostPort],
            allowInsecureLoopbackHttp: true,
            loopbackHttpEndpoint: true,
          },
        }),
      ).rejects.toThrow("not allowed");
      expect(denied.requests).toHaveLength(1);
      expect((await sdk.ls()).length).toBe(0);
    } finally {
      denied.stop();
      await rm(deniedTemp, { recursive: true, force: true });
    }

    // Redirect loop over 5 hops.
    const loopTemp = await tempDir("loop");
    const loop = startServer((_req, url) => {
      const path = url.pathname;
      if (path === "/v2/testimg/manifests/1") {
        return new Response(null, { status: 307, headers: { Location: "/loop/1" } });
      }
      if (path.startsWith("/loop/")) {
        const index = Number(path.slice("/loop/".length));
        return new Response(null, {
          status: 307,
          headers: { Location: `/loop/${index + 1}` },
        });
      }
      return new Response("no", { status: 404 });
    });
    try {
      const sdk = new LocalSandboxStore(join(loopTemp, "store"));
      await expect(
        sdk.create("loop", {
          ociImage: `${loop.hostPort}/testimg:1`,
          registryPolicy: {
            allowedHosts: [loop.hostPort],
            allowInsecureLoopbackHttp: true,
            loopbackHttpEndpoint: true,
          },
        }),
      ).rejects.toThrow("too many redirects");
      expect(loop.requests).toHaveLength(6);
    } finally {
      loop.stop();
      await rm(loopTemp, { recursive: true, force: true });
    }
  });

  test("enforces policy, conflicts, digest pinning and leaves no partial state", async () => {
    const temp = await tempDir("policy");
    const fixture = await makeFixture();
    const server = startServer((_req, url) => {
      if (url.pathname === "/v2/testimg/manifests/1") {
        return imageResponse(MEDIA_INDEX, fixture.rootDigest, fixture.rootIndex);
      }
      if (url.pathname === `/v2/testimg/manifests/${fixture.nestedDigest}`) {
        return imageResponse(MEDIA_INDEX, fixture.nestedDigest, fixture.nestedIndex);
      }
      if (url.pathname === `/v2/testimg/manifests/${fixture.manifestDigest}`) {
        return imageResponse(MEDIA_MANIFEST, fixture.manifestDigest, fixture.manifest);
      }
      if (url.pathname === `/v2/testimg/blobs/${fixture.configDigest}`) {
        return imageResponse("application/octet-stream", fixture.configDigest, fixture.config);
      }
      if (url.pathname === `/v2/testimg/blobs/${fixture.layerDigest}`) {
        return imageResponse("application/octet-stream", fixture.layerDigest, fixture.layer);
      }
      if (
        url.pathname ===
        `/v2/testimg/manifests/${fixture.rootDigest}`
      ) {
        return imageResponse(MEDIA_INDEX, fixture.rootDigest, fixture.rootIndex);
      }
      return new Response("no", { status: 404 });
    });
    try {
      const sdk = new LocalSandboxStore(join(temp, "store"));
      await expect(
        sdk.create("missing", { ociImage: `${server.hostPort}/testimg:1` }),
      ).rejects.toThrow("ociImage requires registryPolicy");
      await expect(
        sdk.create("orphan", {
          registryPolicy: { allowedHosts: [server.hostPort] },
        }),
      ).rejects.toThrow("registryPolicy requires ociImage");
      await expect(
        sdk.create("conflict", {
          ociImage: `${server.hostPort}/testimg:1`,
          ociLayout: temp,
          registryPolicy: { allowedHosts: [server.hostPort] },
        }),
      ).rejects.toThrow("mutually exclusive");
      await expect(
        sdk.create("badimage", {
          ociImage: "",
          registryPolicy: { allowedHosts: [server.hostPort] },
        }),
      ).rejects.toThrow("ociImage must be a non-empty string");
      await expect(
        sdk.create("denied", {
          ociImage: `${server.hostPort}/testimg:1`,
          registryPolicy: { allowedHosts: [] },
        }),
      ).rejects.toThrow("not allowed");
      expect(server.requests).toHaveLength(0);
      await expect(
        sdk.create("insecure", {
          ociImage: `${server.hostPort}/testimg:1`,
          registryPolicy: { allowedHosts: [server.hostPort] },
        }),
      ).rejects.toThrow("OCI registry pull failed:");
      expect(server.requests).toHaveLength(0);
      await expect(
        sdk.create("tagged", {
          ociImage: `${server.hostPort}/testimg:1`,
          registryPolicy: {
            allowedHosts: [server.hostPort],
            allowInsecureLoopbackHttp: true,
            loopbackHttpEndpoint: true,
            requireDigest: true,
          },
        }),
      ).rejects.toThrow("require_digest");
      expect(server.requests).toHaveLength(0);
      await expect(
        sdk.create("badref", {
          ociImage: "bad ref",
          registryPolicy: { allowedHosts: [server.hostPort] },
        }),
      ).rejects.toThrow("invalid OCI image reference");
      const tooManyHosts = Array.from({ length: 65 }, (_, index) => `h${index}.example`);
      await expect(
        sdk.create("many-hosts", {
          ociImage: `${server.hostPort}/testimg:1`,
          registryPolicy: { allowedHosts: tooManyHosts },
        }),
      ).rejects.toThrow("exceeds 64");
      expect(server.requests).toHaveLength(0);
      expect(await sdk.ls()).toEqual([]);
      expect((await sdk.create("pinned", {
        ociImage: `127.0.0.1:${new URL(server.base).port}/testimg@${fixture.rootDigest}`,
        registryPolicy: {
          allowedHosts: [server.hostPort],
          allowInsecureLoopbackHttp: true,
          loopbackHttpEndpoint: true,
          requireDigest: true,
        },
      })).name).toBe("pinned");
    } finally {
      server.stop();
      await rm(temp, { recursive: true, force: true });
    }
  });

  test("verifies content type, digest, size, status and streaming limits", async () => {
    const fixture = await makeFixture();
    const temp = await tempDir("verify");
    const run = async (
      handler: (req: Request, url: URL) => Response,
      reference: string,
      allowed?: string[],
    ): Promise<string> => {
      const server = startServer(handler);
      try {
        const sdk = new LocalSandboxStore(join(temp, `store-${Date.now()}-${Math.random()}`));
        await sdk.create("bad", {
          ociImage: reference.replace("HOST", server.hostPort),
          registryPolicy: {
            allowedHosts: allowed === undefined ? [server.hostPort] : allowed,
            allowInsecureLoopbackHttp: true,
            loopbackHttpEndpoint: true,
          },
        });
        return "";
      } catch (error) {
        return error instanceof Error ? error.message : String(error);
      } finally {
        server.stop();
      }
    };
    try {
      const rootIndexPath = "/v2/testimg/manifests/1";

      let message = await run(
        (_req, url) =>
          url.pathname === rootIndexPath
            ? new Response(bufferOf(fixture.rootIndex), {
                status: 200,
                headers: { "Content-Type": "text/plain" },
              })
            : new Response("no", { status: 404 }),
        "HOST/testimg:1",
      );
      expect(message).toContain("unsupported OCI media type: text/plain");

      message = await run(
        (_req) => new Response(null, { status: 200 }),
        "HOST/testimg:1",
      );
      expect(message).toContain("missing Content-Type");

      message = await run(
        (_req) =>
          new Response(bufferOf(fixture.rootIndex), {
            status: 200,
            headers: {
              "Content-Type": MEDIA_INDEX,
              "Docker-Content-Digest": `sha256:${"0".repeat(64)}`,
            },
          }),
        "HOST/testimg:1",
      );
      expect(message).toContain("Docker-Content-Digest mismatch");

      const differentDigest = `sha256:${"0".repeat(64)}`;
      message = await run(
        (_req, url) =>
          url.pathname.endsWith(differentDigest)
            ? imageResponse(MEDIA_INDEX, fixture.rootDigest, fixture.rootIndex)
            : new Response("no", { status: 404 }),
        `HOST/testimg@${differentDigest}`,
      );
      expect(message).toContain("manifest digest mismatch");

      // Descriptor size mismatch on a nested manifest.
      const badIndex = encoder.encode(
        JSON.stringify({
          schemaVersion: 2,
          mediaType: MEDIA_INDEX,
          manifests: [
            {
              mediaType: MEDIA_MANIFEST,
              digest: fixture.manifestDigest,
              size: fixture.manifest.length + 1,
              platform: { architecture: "arm64", os: "linux" },
            },
          ],
        }),
      );
      message = await run(
        (_req, url) => {
          if (url.pathname === rootIndexPath) {
            return imageResponse(MEDIA_INDEX, shaDigest(badIndex), badIndex);
          }
          if (url.pathname === `/v2/testimg/manifests/${fixture.manifestDigest}`) {
            return imageResponse(MEDIA_MANIFEST, fixture.manifestDigest, fixture.manifest);
          }
          return new Response("no", { status: 404 });
        },
        "HOST/testimg:1",
      );
      expect(message).toContain("size mismatch");

      // Layer count and cumulative declared layer blob size caps.
      const manyLayersManifest = encoder.encode(
        JSON.stringify({
          schemaVersion: 2,
          mediaType: MEDIA_MANIFEST,
          config: {
            mediaType: MEDIA_CONFIG,
            digest: fixture.configDigest,
            size: fixture.config.length,
          },
          layers: Array.from({ length: 257 }, () => ({
            mediaType: MEDIA_LAYER,
            digest: fixture.layerDigest,
            size: fixture.layer.length,
          })),
        }),
      );
      const manyLayersDigest = shaDigest(manyLayersManifest);
      message = await run(
        (_req, url) =>
          url.pathname === rootIndexPath
            ? imageResponse(MEDIA_MANIFEST, manyLayersDigest, manyLayersManifest)
            : new Response("no", { status: 404 }),
        "HOST/testimg:1",
      );
      expect(message).toContain("layers");
      expect(message).toContain("limit is 256");

      const hugeTotalManifest = encoder.encode(
        JSON.stringify({
          schemaVersion: 2,
          mediaType: MEDIA_MANIFEST,
          config: {
            mediaType: MEDIA_CONFIG,
            digest: fixture.configDigest,
            size: fixture.config.length,
          },
          layers: Array.from({ length: 5 }, () => ({
            mediaType: MEDIA_LAYER,
            digest: fixture.layerDigest,
            size: 60 * 1024 * 1024,
          })),
        }),
      );
      const hugeTotalDigest = shaDigest(hugeTotalManifest);
      message = await run(
        (_req, url) =>
          url.pathname === rootIndexPath
            ? imageResponse(MEDIA_MANIFEST, hugeTotalDigest, hugeTotalManifest)
            : new Response("no", { status: 404 }),
        "HOST/testimg:1",
      );
      expect(message).toContain("total layer blob size");
      expect(message).toContain("exceeds limit 268435456 bytes");

      // Streaming decoder body cap (no Content-Length header).
      const huge = new Uint8Array(4 * 1024 * 1024 + 1);
      message = await run(
        (_req, url) => {
          if (url.pathname === rootIndexPath) {
            return imageResponse(MEDIA_INDEX, fixture.rootDigest, fixture.rootIndex);
          }
          if (url.pathname === `/v2/testimg/manifests/${fixture.nestedDigest}`) {
            return imageResponse(MEDIA_INDEX, fixture.nestedDigest, fixture.nestedIndex);
          }
          if (url.pathname === `/v2/testimg/manifests/${fixture.manifestDigest}`) {
            const manifest = encoder.encode(
              JSON.stringify({
                schemaVersion: 2,
                mediaType: MEDIA_MANIFEST,
                config: {
                  mediaType: MEDIA_CONFIG,
                  digest: fixture.configDigest,
                  size: fixture.config.length,
                },
                layers: [
                  {
                    mediaType: MEDIA_LAYER,
                    digest: fixture.layerDigest,
                    size: fixture.layer.length,
                  },
                ],
              }),
            );
            return imageResponse(MEDIA_MANIFEST, shaDigest(manifest), manifest);
          }
          if (url.pathname === `/v2/testimg/blobs/${fixture.configDigest}`) {
            const stream = new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(huge.subarray(0, 2 * 1024 * 1024));
                controller.enqueue(huge.subarray(2 * 1024 * 1024));
                controller.close();
              },
            });
            return new Response(stream, {
              status: 200,
              headers: { "Content-Type": "application/octet-stream" },
            });
          }
          return new Response("no", { status: 404 });
        },
        "HOST/testimg:1",
      );
      expect(message).toContain("OCI limit exceeded: registry response body exceeds 4194304 bytes");

      // Token size limit and sanitized OCI error responses.
      message = await run(
        (req, url) => {
          if (url.pathname === rootIndexPath) {
            const host = req.headers.get("host");
            return jsonResponse({}, 401, {
              "WWW-Authenticate": `Bearer realm="http://${host}/token",service="reg"`,
            });
          }
          if (url.pathname === "/token") {
            return jsonResponse({ token: "a".repeat(16 * 1024 + 1) });
          }
          return new Response("no", { status: 404 });
        },
        "HOST/testimg:1",
      );
      expect(message).toContain("bearer token exceeds");
    } finally {
      await rm(temp, { recursive: true, force: true });
    }

    const errorServer = startServer((_req, url) => {
      if (url.pathname === "/v2/testimg/manifests/1") {
        return jsonResponse(
          { errors: [{ code: "MANIFEST_UNKNOWN", message: "bad\nthing\u009b31m" }] },
          404,
        );
      }
      return new Response("no", { status: 404 });
    });
    try {
      const sdk = new LocalSandboxStore(join(temp, "error-store"));
      let message = "";
      try {
        await sdk.create("status", {
          ociImage: `${errorServer.hostPort}/testimg:1`,
          registryPolicy: {
            allowedHosts: [errorServer.hostPort],
            allowInsecureLoopbackHttp: true,
            loopbackHttpEndpoint: true,
          },
        });
      } catch (error) {
        message = error instanceof Error ? error.message : String(error);
      }
      expect(message).toContain("HTTP 404");
      expect(message).toContain("MANIFEST_UNKNOWN");
      expect(message).toContain("bad thing");
      expect(message).not.toContain("\n");
      expect(message).not.toContain("\u009b");
    } finally {
      errorServer.stop();
      await rm(temp, { recursive: true, force: true });
    }
  });
  test("rejects token realm policy escapes, auth challenges, descriptor and metadata bounds", async () => {
    const temp = await tempDir("caps");
    try {
      // Token realm host outside the allowlist is denied before contacting it.
      const realmDenied = startServer((_req, url) => {
        if (url.pathname === "/v2/testimg/manifests/1") {
          return jsonResponse({}, 401, {
            "WWW-Authenticate": `Bearer realm="http://127.0.0.1:9/token",service="reg"`,
          });
        }
        return new Response("no", { status: 404 });
      });
      try {
        const sdk = new LocalSandboxStore(join(temp, "realm-denied"));
        await expect(
          sdk.create("realm", {
            ociImage: `${realmDenied.hostPort}/testimg:1`,
            registryPolicy: {
              allowedHosts: [realmDenied.hostPort],
              allowInsecureLoopbackHttp: true,
              loopbackHttpEndpoint: true,
            },
          }),
        ).rejects.toThrow("not allowed");
        expect(realmDenied.requests).toHaveLength(1);
      } finally {
        realmDenied.stop();
      }

      // Non-loopback HTTP token realm is denied even when the host is allowed.
      const insecureRealm = startServer((req, url) => {
        if (url.pathname === "/v2/testimg/manifests/1") {
          const host = req.headers.get("host");
          return jsonResponse({}, 401, {
            "WWW-Authenticate": `Bearer realm="http://evil.example/token"`,
          });
        }
        return new Response("no", { status: 404 });
      });
      try {
        const sdk = new LocalSandboxStore(join(temp, "insecure-realm"));
        await expect(
          sdk.create("realm", {
            ociImage: `${insecureRealm.hostPort}/testimg:1`,
            registryPolicy: {
              allowedHosts: [insecureRealm.hostPort, "evil.example"],
              allowInsecureLoopbackHttp: true,
              loopbackHttpEndpoint: true,
            },
          }),
        ).rejects.toThrow("insecure HTTP is not allowed");
        expect(insecureRealm.requests).toHaveLength(1);
      } finally {
        insecureRealm.stop();
      }

      // Basic-only challenge is rejected without a token request.
      const basic = startServer((_req, url) => {
        if (url.pathname === "/v2/testimg/manifests/1") {
          return jsonResponse({}, 401, {
            "WWW-Authenticate": 'Basic realm="registry"',
          });
        }
        return new Response("no", { status: 404 });
      });
      try {
        const sdk = new LocalSandboxStore(join(temp, "basic"));
        await expect(
          sdk.create("basic", {
            ociImage: `${basic.hostPort}/testimg:1`,
            registryPolicy: {
              allowedHosts: [basic.hostPort],
              allowInsecureLoopbackHttp: true,
              loopbackHttpEndpoint: true,
            },
          }),
        ).rejects.toThrow("authentication challenge");
        expect(basic.requests).toHaveLength(1);
      } finally {
        basic.stop();
      }

      // Descriptor scan cap (4096 examined).
      const manifests = Array.from({ length: 4097 }, () => ({
        mediaType: "application/vnd.example.unknown",
        digest: `sha256:${"a".repeat(64)}`,
        size: 1,
      }));
      const many = encoder.encode(
        JSON.stringify({ schemaVersion: 2, mediaType: MEDIA_INDEX, manifests }),
      );
      const manyServer = startServer((_req, url) => {
        if (url.pathname === "/v2/testimg/manifests/1") {
          return imageResponse(MEDIA_INDEX, shaDigest(many), many);
        }
        return new Response("no", { status: 404 });
      });
      try {
        const sdk = new LocalSandboxStore(join(temp, "many"));
        await expect(
          sdk.create("many", {
            ociImage: `${manyServer.hostPort}/testimg:1`,
            registryPolicy: {
              allowedHosts: [manyServer.hostPort],
              allowInsecureLoopbackHttp: true,
              loopbackHttpEndpoint: true,
            },
          }),
        ).rejects.toThrow("too many index descriptors");
        expect(manyServer.requests).toHaveLength(1);
      } finally {
        manyServer.stop();
      }

      // Cumulative metadata cap across repeated nested index fetches.
      const base = '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[],"padding":""}';
      const paddingLength = 4 * 1024 * 1024 - base.length;
      const nested = encoder.encode(
        base.replace('"padding":""', `"padding":"${"p".repeat(paddingLength)}"`),
      );
      expect(nested.length).toBe(4 * 1024 * 1024);
      const nestedDigest = shaDigest(nested);
      const root = encoder.encode(
        JSON.stringify({
          schemaVersion: 2,
          mediaType: MEDIA_INDEX,
          manifests: Array.from({ length: 20 }, () => ({
            mediaType: MEDIA_INDEX,
            digest: nestedDigest,
            size: nested.length,
          })),
        }),
      );
      const metadataServer = startServer((_req, url) => {
        if (url.pathname === "/v2/testimg/manifests/1") {
          return imageResponse(MEDIA_INDEX, shaDigest(root), root);
        }
        if (url.pathname === `/v2/testimg/manifests/${nestedDigest}`) {
          return imageResponse(MEDIA_INDEX, nestedDigest, nested);
        }
        return new Response("no", { status: 404 });
      });
      try {
        const sdk = new LocalSandboxStore(join(temp, "metadata"));
        await expect(
          sdk.create("metadata", {
            ociImage: `${metadataServer.hostPort}/testimg:1`,
            registryPolicy: {
              allowedHosts: [metadataServer.hostPort],
              allowInsecureLoopbackHttp: true,
              loopbackHttpEndpoint: true,
            },
          }),
        ).rejects.toThrow("registry metadata reads exceed");
        expect(metadataServer.requests.length).toBe(17);
      } finally {
        metadataServer.stop();
      }

      // Oversized token response body is capped while streaming.
      const hugeTokenServer = startServer((req, url) => {
        if (url.pathname === "/v2/testimg/manifests/1") {
          const host = req.headers.get("host");
          return jsonResponse({}, 401, {
            "WWW-Authenticate": `Bearer realm="http://${host}/token"`,
          });
        }
        if (url.pathname === "/token") {
          const chunk = new Uint8Array(32 * 1024);
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(chunk);
              controller.enqueue(chunk);
              controller.enqueue(new Uint8Array(1));
              controller.close();
            },
          });
          return new Response(stream, {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response("no", { status: 404 });
      });
      try {
        const sdk = new LocalSandboxStore(join(temp, "token-cap"));
        await expect(
          sdk.create("token-cap", {
            ociImage: `${hugeTokenServer.hostPort}/testimg:1`,
            registryPolicy: {
              allowedHosts: [hugeTokenServer.hostPort],
              allowInsecureLoopbackHttp: true,
              loopbackHttpEndpoint: true,
            },
          }),
        ).rejects.toThrow("registry response body exceeds 65536 bytes");
      } finally {
        hugeTokenServer.stop();
      }
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

  test("same-origin redirects keep auth, access_token fallback, loopback HTTP policy, cap and header bound", async () => {
    const fixture = await makeFixture();
    const temp = await tempDir("same-origin");
    let registry!: TestServer;
    registry = startServer((req, url) => {
      const path = url.pathname;
      if (path === "/token") return jsonResponse({ access_token: "tok-same" });
      if (path === "/v2/testimg/manifests/1") {
        if (req.headers.get("authorization") !== "Bearer tok-same") {
          return jsonResponse({}, 401, {
            "WWW-Authenticate": `Bearer realm="${registry.base}/token",service="reg",scope="repository:testimg:pull"`,
          });
        }
        return new Response(null, {
          status: 307,
          headers: { Location: "/v2/testimg/manifests/2" },
        });
      }
      if (path === "/v2/testimg/manifests/2") {
        if (req.headers.get("authorization") !== "Bearer tok-same") {
          return jsonResponse({ errors: [{ code: "UNAUTHORIZED" }] }, 401);
        }
        return imageResponse(MEDIA_INDEX, fixture.rootDigest, fixture.rootIndex);
      }
      if (path === `/v2/testimg/manifests/${fixture.nestedDigest}`) {
        return imageResponse(MEDIA_INDEX, fixture.nestedDigest, fixture.nestedIndex);
      }
      if (path === `/v2/testimg/manifests/${fixture.manifestDigest}`) {
        return imageResponse(MEDIA_MANIFEST, fixture.manifestDigest, fixture.manifest);
      }
      if (path === `/v2/testimg/blobs/${fixture.configDigest}`) {
        return imageResponse("application/octet-stream", fixture.configDigest, fixture.config);
      }
      if (path === `/v2/testimg/blobs/${fixture.layerDigest}`) {
        return imageResponse("application/octet-stream", fixture.layerDigest, fixture.layer);
      }
      return new Response("no", { status: 404 });
    });
    try {
      const sdk = new LocalSandboxStore(join(temp, "same-store"));
      await sdk.create("same", {
        ociImage: `${registry.hostPort}/testimg:1`,
        registryPolicy: {
          allowedHosts: [registry.hostPort],
          allowInsecureLoopbackHttp: true,
          loopbackHttpEndpoint: true,
        },
      });
      const redirected = registry.requests.find(
        (request) => request.path === "/v2/testimg/manifests/2",
      );
      expect(redirected?.auth).toBe("Bearer tok-same");

      // A non-loopback HTTP token realm is rejected by policy after the
      // initial challenge, before any token request is attempted.
      let challengeServer!: TestServer;
      challengeServer = startServer(() =>
        jsonResponse({}, 401, {
          "WWW-Authenticate":
            'Bearer realm="http://token.example.test/token",service="reg",scope="repository:testimg:pull"',
        }),
      );
      try {
        await expect(
          openRegistryImage(`${challengeServer.hostPort}/repo:t`, {
            allowedHosts: [challengeServer.hostPort, "token.example.test"],
            allowInsecureLoopbackHttp: true,
            loopbackHttpEndpoint: true,
          }),
        ).rejects.toThrow("insecure HTTP is not allowed");
        expect(challengeServer.requests).toHaveLength(1);
      } finally {
        challengeServer.stop();
      }

      // Endpoint HTTP selection requires permission.
      await expect(
        openRegistryImage("127.0.0.1:5001/repo:t", {
          allowedHosts: ["127.0.0.1:5001"],
          loopbackHttpEndpoint: true,
        }),
      ).rejects.toThrow("loopbackHttpEndpoint requires allowInsecureLoopbackHttp");

      // Permission for HTTP loopback URLs does not force the initial endpoint
      // to HTTP: HTTPS is tried first and no plain-HTTP request is sent unless
      // loopbackHttpEndpoint is explicitly enabled.
      let httpsFirst!: TestServer;
      httpsFirst = startServer(() => jsonResponse({ errors: [{ code: "NAME_UNKNOWN" }] }, 404));
      try {
        await expect(
          openRegistryImage(`${httpsFirst.hostPort}/repo:t`, {
            allowedHosts: [httpsFirst.hostPort],
            allowInsecureLoopbackHttp: true,
          }),
        ).rejects.toThrow("transport error");
        expect(httpsFirst.requests).toHaveLength(0);
        await expect(
          openRegistryImage(`${httpsFirst.hostPort}/repo:t`, {
            allowedHosts: [httpsFirst.hostPort],
            allowInsecureLoopbackHttp: true,
            loopbackHttpEndpoint: true,
          }),
        ).rejects.toThrow("HTTP 404");
        expect(httpsFirst.requests).toHaveLength(1);
      } finally {
        httpsFirst.stop();
      }

      // Header cap helper is enforced with UTF-8 byte lengths and cancels the
      // body; the live raw-socket parser enforces the same byte cap (covered
      // by the raw HTTP/1.1 transport regression test below).
      const largeHeaders = new Headers();
      largeHeaders.set("X-Large", "a".repeat(64 * 1024));
      const hugeResponse = new Response("body", { status: 200, headers: largeHeaders });
      await expect(collectResponseHeaders(hugeResponse)).rejects.toThrow(
        "response headers exceed 65536 bytes",
      );
    } finally {
      registry.stop();
      await rm(temp, { recursive: true, force: true });
    }

    // Two Bearer acquisitions are attempted, then the 401 becomes an error.
    const capTemp = await tempDir("cap");
    let capServer!: TestServer;
    capServer = startServer((req, url) => {
      if (url.pathname === "/token") {
        return jsonResponse({ token: `tok-${req.headers.get("authorization") ?? "none"}` });
      }
      if (url.pathname === "/v2/testimg/manifests/1") {
        return jsonResponse({}, 401, {
          "WWW-Authenticate": `Bearer realm="${capServer.base}/token"`,
        });
      }
      return new Response("no", { status: 404 });
    });
    try {
      const sdk = new LocalSandboxStore(join(capTemp, "store"));
      await expect(
        sdk.create("cap", {
          ociImage: `${capServer.hostPort}/testimg:1`,
          registryPolicy: {
            allowedHosts: [capServer.hostPort],
            allowInsecureLoopbackHttp: true,
            loopbackHttpEndpoint: true,
          },
        }),
      ).rejects.toThrow("authentication failed after 2 Bearer attempts");
      expect(
        capServer.requests.filter((request) => request.path === "/v2/testimg/manifests/1"),
      ).toHaveLength(3);
      expect(
        capServer.requests.filter((request) => request.path === "/token"),
      ).toHaveLength(2);
    } finally {
      capServer.stop();
      await rm(capTemp, { recursive: true, force: true });
    }
  });

  test("raw HTTP/1.1 transport enforces framing, header and body bounds", async () => {
    const policy = (hostPort: string) => ({
      allowedHosts: [hostPort],
      allowInsecureLoopbackHttp: true,
      loopbackHttpEndpoint: true,
    });
    const request = (hostPort: string) =>
      openRegistryImage(`${hostPort}/testimg:1`, policy(hostPort));

    await withRawRegistry(
      `HTTP/1.1 200 OK\r\nX-Large: ${"a".repeat(70 * 1024)}\r\n\r\n`,
      async (hostPort, requests) => {
        await expect(request(hostPort)).rejects.toThrow(
          "response headers exceed 65536 bytes",
        );
        expect(requests).toHaveLength(1);
        expect(requests[0]).toContain("Connection: close\r\n");
        expect(requests[0]).not.toContain("Proxy");
      },
    );

    await withRawRegistry(
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
      async (hostPort) => {
        await expect(request(hostPort)).rejects.toThrow(
          "conflicting Transfer-Encoding and Content-Length",
        );
      },
    );

    await withRawRegistry(
      "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
      async (hostPort) => {
        await expect(request(hostPort)).rejects.toThrow(
          "connection closed before response body completed",
        );
      },
    );

    await withRawRegistry(
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
      async (hostPort) => {
        await expect(request(hostPort)).rejects.toThrow("malformed chunk size");
      },
    );

    const chunkedBody = JSON.stringify({
      errors: [{ code: "MANIFEST_UNKNOWN", message: "chunked-ok" }],
    });
    await withRawRegistry(
      `HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n${Buffer.byteLength(chunkedBody).toString(16)}\r\n${chunkedBody}\r\n0\r\nX-Trailer: yes\r\n\r\n`,
      async (hostPort) => {
        await expect(request(hostPort)).rejects.toThrow(
          "HTTP 404: MANIFEST_UNKNOWN: chunked-ok",
        );
      },
    );

    await withRawRegistry(
      `HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n${chunkedBody}`,
      async (hostPort) => {
        await expect(request(hostPort)).rejects.toThrow(
          "HTTP 404: MANIFEST_UNKNOWN: chunked-ok",
        );
      },
    );
  });

});
