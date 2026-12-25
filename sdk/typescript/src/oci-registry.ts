// Host-only OCI registry pull client (reference parsing, explicit policy,
// bounded HTTP/redirect/auth handling and digest/size verification).
//
// Guest execution and image application stay in the WASM engine; this module
// only performs explicitly allowlisted direct HTTP/1.1 GETs over node:net /
// node:tls sockets (ignoring ambient proxy environment and fetch) and returns
// verified bytes for `control.ts` to apply through the shared OCI manifest
// pipeline.

import { createHash } from "node:crypto";
import * as net from "node:net";
import * as tls from "node:tls";
import { isIP } from "node:net";

/** Maximum size of an OCI JSON metadata document. */
export const MAX_OCI_JSON_BYTES = 4 * 1024 * 1024;
/** Maximum size of a compressed OCI layer blob. */
export const MAX_OCI_BLOB_BYTES = 64 * 1024 * 1024;
/** Maximum nested image-index depth. */
export const MAX_OCI_INDEX_DEPTH = 8;
/** Maximum index descriptors examined during one import. */
export const MAX_OCI_DESCRIPTORS = 4_096;
/** Maximum cumulative metadata bytes during one import. */
export const MAX_OCI_INDEX_TOTAL_BYTES = 64 * 1024 * 1024;
/** Maximum number of layers accepted in one image manifest. */
export const MAX_OCI_LAYERS = 256;
/** Maximum cumulative compressed layer blob bytes declared by one manifest. */
export const MAX_OCI_TOTAL_LAYER_BYTES = 256 * 1024 * 1024;

const MAX_OCI_REFERENCE_BYTES = 1024;
const MAX_OCI_REPOSITORY_BYTES = 255;
const MAX_OCI_TAG_BYTES = 128;
const MAX_HOST_BYTES = 253;
const MAX_LABEL_BYTES = 63;
const MAX_REGISTRY_ALLOWED_HOSTS = 64;
const MAX_REGISTRY_URL_BYTES = 2048;
const MAX_REGISTRY_REDIRECTS = 5;
const MAX_REGISTRY_AUTH_ATTEMPTS = 2;
const MAX_REGISTRY_TOKEN_RESPONSE_BYTES = 64 * 1024;
const MAX_REGISTRY_TOKEN_BYTES = 16 * 1024;
const MAX_REGISTRY_CHALLENGE_BYTES = 8 * 1024;
const MAX_REGISTRY_RESPONSE_HEADER_BYTES = 64 * 1024;
const MAX_REGISTRY_ERROR_BODY_BYTES = 64 * 1024;
const REGISTRY_TIMEOUT_MS = 60_000;

const MEDIA_TYPE_INDEX = "application/vnd.oci.image.index.v1+json";
const MEDIA_TYPE_MANIFEST = "application/vnd.oci.image.manifest.v1+json";
const MANIFEST_ACCEPT = `${MEDIA_TYPE_INDEX}, ${MEDIA_TYPE_MANIFEST}`;
const USER_AGENT = "dinoe-oci";

/** Explicit network egress policy for host-side registry pulls. */
export interface RegistryPolicy {
  /** Exact allowed `host[:port]` entries (registry, token realm, redirects). */
  allowedHosts: readonly string[];
  /** Permit plain HTTP only for literal loopback URLs. */
  allowInsecureLoopbackHttp?: boolean;
  /** Use plain HTTP for the initial loopback registry endpoint (requires permission). */
  loopbackHttpEndpoint?: boolean;
  /** Reject tag-only references before any network access. */
  requireDigest?: boolean;
}

/** Parsed/normalized OCI/Docker image reference. */
export interface RegistryReference {
  canonical: string;
  registry: string;
  endpointHost: string;
  endpointPort: number | undefined;
  repository: string;
  tag: string | undefined;
  digest: string | undefined;
  manifestTarget: string;
  loopback: boolean;
}

/** Subset of an OCI descriptor required by registry pulls. */
export interface RegistryDescriptorLike {
  mediaType: string;
  digest: string;
  size: number;
}

/** Verified registry source consumed by `control.ts`'s shared importer. */
export interface RegistryImageSource {
  root: {
    bytes: Uint8Array;
    mediaType: string;
    digest: string;
  };
  fetchManifest(descriptor: RegistryDescriptorLike, what?: string): Promise<Uint8Array>;
  readBlob(descriptor: RegistryDescriptorLike, max: number, what: string): Promise<Uint8Array>;
}

interface HostPort {
  host: string;
  port: number | undefined;
  loopback: boolean;
}

interface NormalizedPolicy {
  allowed: HostPort[];
  allowInsecureLoopbackHttp: boolean;
  loopbackHttpEndpoint: boolean;
  requireDigest: boolean;
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function referenceError(message: string): Error {
  return new Error(`invalid OCI image reference: ${message}`);
}

function policyError(message: string): Error {
  return new Error(`OCI registry policy: ${message}`);
}

function registryError(message: string): Error {
  return new Error(`OCI registry pull failed: ${message}`);
}

function limitError(message: string): Error {
  return new Error(`OCI limit exceeded: ${message}`);
}

function unsupportedMediaType(mediaType: string): Error {
  return new Error(`unsupported OCI media type: ${mediaType}`);
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function sha256Digest(bytes: Uint8Array): string {
  return `sha256:${sha256Hex(bytes)}`;
}

function parseSha256Digest(digest: string, fail: (message: string) => Error): string {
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

function parsePort(raw: string): number {
  if (raw.length === 0) throw new Error("port must not be empty");
  if (raw.length > 5 || !/^[0-9]+$/.test(raw)) {
    throw new Error(`invalid port ${JSON.stringify(raw)}: expected digits 1..=65535`);
  }
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error(`invalid port ${JSON.stringify(raw)}: expected 1..=65535`);
  }
  return port;
}

function canonicalIpv6(inside: string): string | undefined {
  if (isIP(inside) !== 6) return undefined;
  try {
    const hostname = new URL(`http://[${inside}]/`).hostname;
    return hostname.startsWith("[") && hostname.endsWith("]")
      ? hostname.slice(1, -1).toLowerCase()
      : hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

function validateHostname(raw: string): string {
  if (raw.length === 0) throw new Error("invalid host: empty host");
  if (raw.length > MAX_HOST_BYTES) {
    throw new Error(`invalid host: hostname exceeds ${MAX_HOST_BYTES} bytes`);
  }
  for (const label of raw.split(".")) {
    if (label.length === 0) throw new Error(`invalid host ${JSON.stringify(raw)}: empty label`);
    if (label.length > MAX_LABEL_BYTES) {
      throw new Error(
        `invalid host ${JSON.stringify(raw)}: label exceeds ${MAX_LABEL_BYTES} bytes`,
      );
    }
    if (label.startsWith("-") || label.endsWith("-")) {
      throw new Error(
        `invalid host ${JSON.stringify(raw)}: label must not start or end with '-'`,
      );
    }
    if (!/^[A-Za-z0-9-]+$/.test(label)) {
      throw new Error(`invalid host ${JSON.stringify(raw)}: invalid hostname character`);
    }
  }
  return raw.toLowerCase();
}

function parseHostPort(raw: string): HostPort {
  if (raw.length === 0) throw new Error("invalid host: empty host");
  if (raw.length > MAX_HOST_BYTES + 6) {
    throw new Error("invalid host: host and port are too long");
  }
  if (/[\u0000-\u0020\u007f/@]/.test(raw)) {
    throw new Error(`invalid host ${JSON.stringify(raw)}`);
  }
  if (raw.startsWith("[")) {
    const end = raw.indexOf("]");
    if (end < 0) throw new Error(`invalid host ${JSON.stringify(raw)}: missing ']'`);
    const inside = raw.slice(1, end);
    const after = raw.slice(end + 1);
    let port: number | undefined;
    if (after.length > 0) {
      if (!after.startsWith(":")) {
        throw new Error(`invalid host ${JSON.stringify(raw)}: expected ':' after ']'`);
      }
      port = parsePort(after.slice(1));
    }
    const host = canonicalIpv6(inside);
    if (host === undefined) {
      throw new Error(`invalid host IPv6 address ${JSON.stringify(inside)}`);
    }
    return { host, port, loopback: host === "::1" };
  }
  if (raw.includes("[") || raw.includes("]")) {
    throw new Error(`invalid host ${JSON.stringify(raw)}: unexpected bracket`);
  }
  const colonCount = [...raw].filter((ch) => ch === ":").length;
  if (colonCount > 1) {
    throw new Error(`invalid host ${JSON.stringify(raw)}: IPv6 literals must be bracketed`);
  }
  let hostRaw = raw;
  let port: number | undefined;
  const colon = raw.indexOf(":");
  if (colon >= 0) {
    hostRaw = raw.slice(0, colon);
    port = parsePort(raw.slice(colon + 1));
  }
  if (hostRaw.length === 0) {
    throw new Error(`invalid host ${JSON.stringify(raw)}: empty host`);
  }
  if (/^[0-9.]+$/.test(hostRaw) && hostRaw.includes(".")) {
    const octets = hostRaw.split(".");
    if (octets.length !== 4) {
      throw new Error(`invalid host IPv4 address ${JSON.stringify(hostRaw)}`);
    }
    const values: number[] = [];
    for (const octet of octets) {
      if (!/^[0-9]+$/.test(octet) || (octet.length > 1 && octet.startsWith("0"))) {
        throw new Error(`invalid host IPv4 address ${JSON.stringify(hostRaw)}`);
      }
      const value = Number(octet);
      if (!Number.isInteger(value) || value < 0 || value > 255) {
        throw new Error(`invalid host IPv4 address ${JSON.stringify(hostRaw)}`);
      }
      values.push(value);
    }
    const host = values.join(".");
    const loopback = values[0] === 127;
    return { host, port, loopback };
  }
  const host = validateHostname(hostRaw);
  return { host, port, loopback: host === "localhost" };
}

function hostPortDisplay(host: string, port: number | undefined): string {
  const renderedHost = host.includes(":") ? `[${host}]` : host;
  return port === undefined ? renderedHost : `${renderedHost}:${port}`;
}

function validateRepositoryComponent(component: string): boolean {
  let i = 0;
  while (i < component.length) {
    const start = i;
    while (i < component.length && /[a-z0-9]/.test(component[i] ?? "")) i += 1;
    if (i === start) return false;
    if (i === component.length) break;
    const sep = component[i];
    if (sep === ".") {
      i += 1;
    } else if (sep === "_") {
      i += 1;
      if (component[i] === "_") i += 1;
    } else if (sep === "-") {
      while (component[i] === "-") i += 1;
    } else {
      return false;
    }
    if (i === component.length) return false;
  }
  return true;
}

function validateRepository(raw: string): string {
  if (raw.length === 0) throw referenceError("invalid repository: name must not be empty");
  if (raw.length > MAX_OCI_REPOSITORY_BYTES) {
    throw referenceError(`invalid repository: name exceeds ${MAX_OCI_REPOSITORY_BYTES} bytes`);
  }
  if (raw.startsWith("/") || raw.endsWith("/") || raw.includes("//")) {
    throw referenceError("invalid repository: empty path component");
  }
  for (const component of raw.split("/")) {
    if (!validateRepositoryComponent(component)) {
      throw referenceError(
        `invalid repository ${JSON.stringify(raw)}: components must match OCI lowercase repository grammar`,
      );
    }
  }
  return raw;
}

function validateTag(tag: string): void {
  if (tag.length === 0 || tag.length > MAX_OCI_TAG_BYTES) {
    throw referenceError(`invalid tag ${JSON.stringify(tag)}: expected 1..=${MAX_OCI_TAG_BYTES} characters`);
  }
  if (!/^[A-Za-z0-9_][A-Za-z0-9._-]*$/.test(tag)) {
    throw referenceError(
      `invalid tag ${JSON.stringify(tag)}: expected [A-Za-z0-9_][A-Za-z0-9._-]{0,127}`,
    );
  }
}

/** Parse and normalize a bounded image reference. */
export function parseImageReference(input: string): RegistryReference {
  if (input.length === 0) throw referenceError("reference must not be empty");
  if (input.length > MAX_OCI_REFERENCE_BYTES) {
    throw referenceError(`reference exceeds ${MAX_OCI_REFERENCE_BYTES} bytes`);
  }
  if (!/^[\x21-\x7e]*$/.test(input)) {
    throw referenceError("reference must contain only printable ASCII characters");
  }
  if (input.includes(" ")) throw referenceError("reference must not contain whitespace");
  if (input.includes("\\")) throw referenceError("reference must not contain a backslash");
  if (input.includes("?")) throw referenceError("reference must not contain a query");
  if (input.includes("#")) throw referenceError("reference must not contain a fragment");
  if (input.includes("://")) {
    throw referenceError(
      "reference must not include a URL scheme; pass host/repository[:tag][@digest]",
    );
  }
  let nameTag = input;
  let digest: string | undefined;
  const at = input.indexOf("@");
  if (at >= 0) {
    const digestRaw = input.slice(at + 1);
    if (digestRaw.includes("@")) {
      throw referenceError("reference must contain at most one '@'");
    }
    if (digestRaw.length === 0) {
      throw referenceError("invalid reference digest: digest must not be empty");
    }
    const hex = parseSha256Digest(digestRaw, (message) =>
      referenceError(`invalid reference digest: ${message}`),
    );
    digest = `sha256:${hex}`;
    nameTag = input.slice(0, at);
  }
  const lastSlash = nameTag.lastIndexOf("/");
  const lastSegment = nameTag.slice(lastSlash + 1);
  let namePart = nameTag;
  let tag: string | undefined;
  const lastColon = lastSegment.indexOf(":");
  if (lastColon >= 0) {
    const colonIndex = lastSlash + 1 + lastColon;
    const tagRaw = nameTag.slice(colonIndex + 1);
    validateTag(tagRaw);
    tag = tagRaw;
    namePart = nameTag.slice(0, colonIndex);
  }
  if (namePart.length === 0) {
    throw referenceError("invalid reference: missing repository name");
  }
  if (namePart.startsWith("/") || namePart.endsWith("/") || namePart.includes("//")) {
    throw referenceError("invalid repository: empty path component");
  }
  let domainRaw: string | undefined;
  let remoteRaw = namePart;
  const firstSlash = namePart.indexOf("/");
  if (firstSlash >= 0) {
    const first = namePart.slice(0, firstSlash);
    const rest = namePart.slice(firstSlash + 1);
    const lowerFirst = first.toLowerCase();
    if (
      lowerFirst === "localhost" ||
      first.includes(".") ||
      first.includes(":") ||
      first.startsWith("[")
    ) {
      domainRaw = first;
      remoteRaw = rest;
    }
  }
  if (remoteRaw.length === 0) {
    throw referenceError("invalid repository: missing repository path after registry host");
  }
  let canonicalRegistry: string;
  let endpoint: HostPort;
  try {
    if (domainRaw === undefined) {
      canonicalRegistry = "docker.io";
      endpoint = parseHostPort("registry-1.docker.io");
    } else {
      const lower = domainRaw.toLowerCase();
      if (lower === "docker.io" || lower === "index.docker.io") {
        canonicalRegistry = "docker.io";
        endpoint = parseHostPort("registry-1.docker.io");
      } else {
        endpoint = parseHostPort(domainRaw);
        canonicalRegistry = hostPortDisplay(endpoint.host, endpoint.port);
      }
    }
  } catch (error) {
    throw referenceError(`invalid reference registry host: ${errorText(error)}`);
  }
  let repository = remoteRaw;
  if (canonicalRegistry === "docker.io" && !repository.includes("/")) {
    repository = `library/${repository}`;
  }
  validateRepository(repository);
  if (tag === undefined && digest === undefined) tag = "latest";
  let canonical = `${canonicalRegistry}/${repository}`;
  if (tag !== undefined) canonical += `:${tag}`;
  if (digest !== undefined) canonical += `@${digest}`;
  return {
    canonical,
    registry: canonicalRegistry,
    endpointHost: endpoint.host,
    endpointPort: endpoint.port,
    repository,
    tag,
    digest,
    manifestTarget: digest ?? tag ?? "latest",
    loopback: endpoint.loopback,
  };
}

function normalizePolicy(policy: RegistryPolicy | undefined): NormalizedPolicy {
  if (policy === undefined || policy === null || typeof policy !== "object" || Array.isArray(policy)) {
    throw policyError("registryPolicy must be an object");
  }
  if (!Array.isArray(policy.allowedHosts)) {
    throw policyError("registryPolicy.allowedHosts must be an array");
  }
  if (
    policy.allowInsecureLoopbackHttp !== undefined &&
    typeof policy.allowInsecureLoopbackHttp !== "boolean"
  ) {
    throw policyError("registryPolicy.allowInsecureLoopbackHttp must be a boolean");
  }
  if (
    policy.loopbackHttpEndpoint !== undefined &&
    typeof policy.loopbackHttpEndpoint !== "boolean"
  ) {
    throw policyError("registryPolicy.loopbackHttpEndpoint must be a boolean");
  }
  if (policy.requireDigest !== undefined && typeof policy.requireDigest !== "boolean") {
    throw policyError("registryPolicy.requireDigest must be a boolean");
  }
  const allowed: HostPort[] = [];
  const seen = new Set<string>();
  for (const raw of policy.allowedHosts) {
    if (typeof raw !== "string") {
      throw policyError("registryPolicy.allowedHosts entries must be strings");
    }
    let parsed: HostPort;
    try {
      parsed = parseHostPort(raw);
    } catch (error) {
      throw policyError(`invalid allowed host ${JSON.stringify(raw)}: ${errorText(error)}`);
    }
    const key = `${parsed.host}:${parsed.port ?? ""}`;
    if (seen.has(key)) continue;
    if (allowed.length >= MAX_REGISTRY_ALLOWED_HOSTS) {
      throw policyError(
        `allowed host list exceeds ${MAX_REGISTRY_ALLOWED_HOSTS} entries`,
      );
    }
    seen.add(key);
    allowed.push(parsed);
  }
  const allowInsecureLoopbackHttp = policy.allowInsecureLoopbackHttp === true;
  const loopbackHttpEndpoint = policy.loopbackHttpEndpoint === true;
  if (loopbackHttpEndpoint && !allowInsecureLoopbackHttp) {
    throw policyError(
      "loopbackHttpEndpoint requires allowInsecureLoopbackHttp",
    );
  }
  return {
    allowed,
    allowInsecureLoopbackHttp,
    loopbackHttpEndpoint,
    requireDigest: policy.requireDigest === true,
  };
}

type Scheme = "https" | "http";

interface RegistryUrl {
  scheme: Scheme;
  host: string;
  port: number | undefined;
  loopback: boolean;
  pathQuery: string;
}

function schemeDefaultPort(scheme: Scheme): number {
  return scheme === "https" ? 443 : 80;
}

function parseRegistryUrl(raw: string): RegistryUrl {
  if (raw.length === 0) throw new Error("URL must not be empty");
  if (raw.length > MAX_REGISTRY_URL_BYTES) {
    throw new Error(`URL exceeds ${MAX_REGISTRY_URL_BYTES} bytes`);
  }
  if (!/^[\x21-\x7e]*$/.test(raw) || raw.includes("\\") || raw.includes("#")) {
    throw new Error("URL contains disallowed whitespace, control, backslash or fragment");
  }
  const schemeSep = raw.indexOf("://");
  if (schemeSep < 0) throw new Error("URL must be absolute with http:// or https://");
  const schemeRaw = raw.slice(0, schemeSep);
  const schemeLower = schemeRaw.toLowerCase();
  if (schemeLower !== "https" && schemeLower !== "http") {
    throw new Error(`unsupported URL scheme ${JSON.stringify(schemeRaw)}`);
  }
  const scheme: Scheme = schemeLower === "https" ? "https" : "http";
  const rest = raw.slice(schemeSep + 3);
  let authorityEnd = rest.length;
  for (let i = 0; i < rest.length; i += 1) {
    const ch = rest[i];
    if (ch === "/" || ch === "?") {
      authorityEnd = i;
      break;
    }
  }
  const authority = rest.slice(0, authorityEnd);
  if (authority.length === 0) throw new Error("URL is missing a host");
  if (authority.includes("@")) throw new Error("URL userinfo is not allowed");
  let hostPort: HostPort;
  try {
    hostPort = parseHostPort(authority);
  } catch (error) {
    throw new Error(`invalid URL authority: ${errorText(error)}`);
  }
  const defaultPort = schemeDefaultPort(scheme);
  const port = hostPort.port === defaultPort ? undefined : hostPort.port;
  const tail = rest.slice(authorityEnd);
  let pathQuery: string;
  if (tail.length === 0) pathQuery = "/";
  else if (tail.startsWith("?")) pathQuery = `/${tail}`;
  else if (tail.startsWith("/")) pathQuery = tail;
  else throw new Error("invalid URL path");
  return {
    scheme,
    host: hostPort.host,
    port,
    loopback: hostPort.loopback,
    pathQuery,
  };
}

function effectivePort(url: RegistryUrl): number {
  return url.port ?? schemeDefaultPort(url.scheme);
}

function urlOrigin(url: RegistryUrl): string {
  return `${url.scheme}://${url.host}:${effectivePort(url)}`;
}

function urlOriginDisplay(url: RegistryUrl): string {
  return `${url.scheme}://${hostPortDisplay(url.host, url.port)}`;
}

function formatUrl(url: RegistryUrl): string {
  return `${url.scheme}://${hostPortDisplay(url.host, url.port)}${url.pathQuery}`;
}

function withQueryParams(url: RegistryUrl, extra: readonly (readonly [string, string])[]): RegistryUrl {
  let pathQuery = url.pathQuery;
  for (const [key, value] of extra) {
    pathQuery += pathQuery.includes("?") ? "&" : "?";
    pathQuery += `${key}=${percentEncode(value)}`;
  }
  const raw = `${url.scheme}://${hostPortDisplay(url.host, url.port)}${pathQuery}`;
  return parseRegistryUrl(raw);
}

function resolveLocation(base: RegistryUrl, rawLocation: string): RegistryUrl {
  const location = rawLocation.trim();
  if (location.length === 0) throw new Error("empty Location header");
  if (location.length > MAX_REGISTRY_URL_BYTES) {
    throw new Error(`redirect URL exceeds ${MAX_REGISTRY_URL_BYTES} bytes`);
  }
  if (
    !/^[\x21-\x7e]*$/.test(location) ||
    location.includes("\\") ||
    location.includes("#") ||
    location.includes(" ")
  ) {
    throw new Error("redirect Location contains disallowed characters");
  }
  if (/^https:\/\//i.test(location) || /^http:\/\//i.test(location)) {
    return parseRegistryUrl(location);
  }
  if (location.startsWith("//")) {
    return parseRegistryUrl(`${base.scheme}://${location.slice(2)}`);
  }
  if (location.startsWith("/")) {
    return parseRegistryUrl(
      `${base.scheme}://${hostPortDisplay(base.host, base.port)}${location}`,
    );
  }
  throw new Error("redirect Location must be absolute or origin-root-relative");
}

function percentEncode(value: string): string {
  let out = "";
  for (const byte of new TextEncoder().encode(value)) {
    const ch = String.fromCharCode(byte);
    if (/[A-Za-z0-9._~-]/.test(ch)) out += ch;
    else out += `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
  }
  return out;
}

function validatePolicyUrl(policy: NormalizedPolicy, url: RegistryUrl): void {
  if (
    url.scheme === "http" &&
    !(policy.allowInsecureLoopbackHttp && url.loopback)
  ) {
    throw policyError(`insecure HTTP is not allowed for ${urlOriginDisplay(url)}`);
  }
  const defaultPort = schemeDefaultPort(url.scheme);
  const port = effectivePort(url);
  const match = policy.allowed.some((allowed) => {
    if (allowed.host !== url.host) return false;
    return allowed.port === undefined ? port === defaultPort : allowed.port === port;
  });
  if (!match) {
    throw policyError(
      `host ${urlOriginDisplay(url)} is not allowed; configure an explicit host allowlist`,
    );
  }
}

interface HttpResult {
  status: number;
  headers: [string, string][];
  body: Uint8Array;
}

function headerFirst(headers: readonly [string, string][], name: string): string | undefined {
  const lower = name.toLowerCase();
  return headers.find(([key]) => key.toLowerCase() === lower)?.[1];
}

function concatChunks(chunks: readonly Uint8Array[], total: number): Uint8Array {
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function headerValues(headers: readonly [string, string][], name: string): string[] {
  const lower = name.toLowerCase();
  const out: string[] = [];
  for (const [key, value] of headers) {
    if (key.toLowerCase() === lower) out.push(value);
  }
  return out;
}

function isValidHeaderName(name: string): boolean {
  return /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name);
}

function isValidHeaderValue(value: string): boolean {
  return !/[\u0000-\u0008\u000a-\u001f\u007f]/.test(value);
}

function trimOws(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && (value[start] === " " || value[start] === "\t")) start += 1;
  while (end > start && (value[end - 1] === " " || value[end - 1] === "\t")) end -= 1;
  return value.slice(start, end);
}

export async function collectResponseHeaders(
  response: Response,
): Promise<[string, string][]> {
  const headers: [string, string][] = [];
  let bytes = 0;
  response.headers.forEach((value, name) => {
    bytes += Buffer.byteLength(name, "utf8") + Buffer.byteLength(value, "utf8") + 4;
    headers.push([name, value]);
  });
  if (bytes > MAX_REGISTRY_RESPONSE_HEADER_BYTES) {
    try {
      await response.body?.cancel();
    } catch {
      // body may already be consumed/unavailable
    }
    throw registryError(
      `response headers exceed ${MAX_REGISTRY_RESPONSE_HEADER_BYTES} bytes`,
    );
  }
  return headers;
}

interface RawResponseHead {
  status: number;
  headers: [string, string][];
}

function parseResponseHead(raw: Buffer): RawResponseHead {
  const text = raw.toString("latin1");
  const lines = text.split("\r\n");
  const statusLine = lines[0] ?? "";
  if (/[\u0000-\u001f\u007f]/.test(statusLine)) {
    throw registryError("transport error: malformed HTTP status line");
  }
  const match = /^HTTP\/1\.[01] ([0-9]{3})(?: .*)?$/.exec(statusLine);
  if (match === null) {
    throw registryError("transport error: malformed HTTP status line");
  }
  const status = Number(match[1]);
  if (!Number.isInteger(status) || status < 100 || status > 599) {
    throw registryError("transport error: invalid HTTP status code");
  }
  const headers: [string, string][] = [];
  let headerBytes = 0;
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    if (/[\u0000-\u0008\u000a-\u001f\u007f]/.test(line)) {
      throw registryError("transport error: malformed HTTP header");
    }
    const colon = line.indexOf(":");
    if (colon <= 0) throw registryError("transport error: malformed HTTP header");
    const name = line.slice(0, colon);
    const value = trimOws(line.slice(colon + 1));
    if (!isValidHeaderName(name)) {
      throw registryError("transport error: malformed HTTP header");
    }
    headerBytes += Buffer.byteLength(name, "utf8") + Buffer.byteLength(value, "utf8") + 4;
    if (headerBytes > MAX_REGISTRY_RESPONSE_HEADER_BYTES) {
      throw registryError(
        `response headers exceed ${MAX_REGISTRY_RESPONSE_HEADER_BYTES} bytes`,
      );
    }
    headers.push([name, value]);
  }
  return { status, headers };
}

async function fetchOnce(
  url: RegistryUrl,
  accept: string | undefined,
  auth: string | undefined,
  maxBody: number,
): Promise<HttpResult> {
  const requestHeaders: [string, string][] = [
    ["Host", hostPortDisplay(url.host, url.port)],
    ["User-Agent", USER_AGENT],
    ["Accept-Encoding", "identity"],
    ["Connection", "close"],
  ];
  if (accept !== undefined) requestHeaders.push(["Accept", accept]);
  if (auth !== undefined) requestHeaders.push(["Authorization", auth]);
  for (const [name, value] of requestHeaders) {
    if (
      !isValidHeaderName(name) ||
      !isValidHeaderValue(value) ||
      !/^[\t\x20-\x7e]*$/.test(value)
    ) {
      throw registryError("transport error: invalid request header");
    }
  }
  let requestText = `GET ${url.pathQuery} HTTP/1.1\r\n`;
  for (const [name, value] of requestHeaders) requestText += `${name}: ${value}\r\n`;
  requestText += "\r\n";
  const requestBytes = Buffer.from(requestText, "latin1");
  const port = effectivePort(url);

  // Raw HTTP/1.1 over node:net/node:tls is used instead of node:http or fetch:
  // Bun 1.3.14 routes node:http through ambient HTTP_PROXY/HTTPS_PROXY on
  // Linux (even with `agent: false`, and it caches proxy configuration), which
  // would violate the registry's documented no-proxy policy. Plain TCP/TLS
  // sockets never consult proxy environment variables on Bun or Node.
  return await new Promise<HttpResult>((resolveResult, rejectResult) => {
    let settled = false;
    let socket: net.Socket | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    type Phase = "head" | "fixed" | "chunk-size" | "chunk-data" | "chunk-data-crlf" | "trailer" | "close";
    let phase: Phase = "head";
    let headBuf: Buffer = Buffer.alloc(0);
    let pending: Buffer = Buffer.alloc(0);
    let informational = 0;
    let status = 0;
    let headers: [string, string][] = [];
    const bodyChunks: Buffer[] = [];
    let total = 0;
    let remaining = 0;
    let bodyLimit = 0;
    let bodyTolerant = false;
    let trailerBytes = 0;

    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      socket?.destroy();
      rejectResult(error);
    };
    const succeed = (result: HttpResult): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      socket?.destroy();
      resolveResult(result);
    };
    const succeedBody = (): void => {
      succeed({ status, headers, body: concatChunks(bodyChunks, total) });
    };
    const failLimit = (): void => {
      fail(limitError(`registry response body exceeds ${bodyLimit} bytes`));
    };

    const processBody = (): void => {
      while (!settled) {
        switch (phase) {
          case "head":
            return;
          case "fixed": {
            if (pending.length === 0) return;
            const take = Math.min(pending.length, remaining);
            bodyChunks.push(pending.subarray(0, take));
            total += take;
            remaining -= take;
            pending = pending.subarray(take);
            if (remaining === 0) {
              succeedBody();
              return;
            }
            if (pending.length === 0) return;
            break;
          }
          case "close": {
            if (pending.length === 0) return;
            if (total + pending.length > bodyLimit) {
              const room = bodyLimit - total;
              if (room > 0) {
                bodyChunks.push(pending.subarray(0, room));
                total += room;
              }
              if (bodyTolerant) succeedBody();
              else failLimit();
              return;
            }
            bodyChunks.push(pending);
            total += pending.length;
            pending = Buffer.alloc(0);
            return;
          }
          case "chunk-size": {
            const lineEnd = pending.indexOf("\r\n");
            if (lineEnd < 0) {
              if (pending.length > 1024) {
                fail(registryError("transport error: malformed chunk size"));
              }
              return;
            }
            const line = pending.subarray(0, lineEnd).toString("latin1");
            pending = pending.subarray(lineEnd + 2);
            const semi = line.indexOf(";");
            const hex = semi >= 0 ? line.slice(0, semi) : line;
            if (!/^[0-9A-Fa-f]+$/.test(hex) || hex.length > 13) {
              fail(registryError("transport error: malformed chunk size"));
              return;
            }
            const size = parseInt(hex, 16);
            if (!Number.isSafeInteger(size)) {
              fail(registryError("transport error: malformed chunk size"));
              return;
            }
            if (size === 0) {
              phase = "trailer";
              trailerBytes = 0;
              continue;
            }
            remaining = size;
            phase = "chunk-data";
            if (!bodyTolerant && size > bodyLimit - total) {
              failLimit();
              return;
            }
            continue;
          }
          case "chunk-data": {
            if (pending.length === 0) return;
            const take = Math.min(pending.length, remaining);
            if (total + take > bodyLimit) {
              const room = bodyLimit - total;
              if (room > 0) {
                bodyChunks.push(pending.subarray(0, room));
                total += room;
              }
              if (bodyTolerant) succeedBody();
              else failLimit();
              return;
            }
            bodyChunks.push(pending.subarray(0, take));
            total += take;
            remaining -= take;
            pending = pending.subarray(take);
            if (remaining === 0) {
              phase = "chunk-data-crlf";
              continue;
            }
            return;
          }
          case "chunk-data-crlf": {
            if (pending.length < 2) return;
            if (pending[0] !== 0x0d || pending[1] !== 0x0a) {
              fail(registryError("transport error: malformed chunk terminator"));
              return;
            }
            pending = pending.subarray(2);
            phase = "chunk-size";
            continue;
          }
          case "trailer": {
            if (pending.length >= 2 && pending[0] === 0x0d && pending[1] === 0x0a) {
              pending = pending.subarray(2);
              succeedBody();
              return;
            }
            const lineEnd = pending.indexOf("\r\n");
            if (lineEnd < 0) {
              if (trailerBytes + pending.length > MAX_REGISTRY_RESPONSE_HEADER_BYTES) {
                fail(
                  registryError(
                    `response headers exceed ${MAX_REGISTRY_RESPONSE_HEADER_BYTES} bytes`,
                  ),
                );
              }
              return;
            }
            if (trailerBytes + lineEnd + 2 > MAX_REGISTRY_RESPONSE_HEADER_BYTES) {
              fail(
                registryError(
                  `response headers exceed ${MAX_REGISTRY_RESPONSE_HEADER_BYTES} bytes`,
                ),
              );
              return;
            }
            const line = pending.subarray(0, lineEnd).toString("latin1");
            pending = pending.subarray(lineEnd + 2);
            trailerBytes += lineEnd + 2;
            if (/[\u0000-\u0008\u000a-\u001f\u007f]/.test(line)) {
              fail(registryError("transport error: malformed HTTP trailer"));
              return;
            }
            const colon = line.indexOf(":");
            if (colon <= 0 || !isValidHeaderName(line.slice(0, colon))) {
              fail(registryError("transport error: malformed HTTP trailer"));
              return;
            }
            continue;
          }
        }
      }
    };

    const processHead = (): void => {
      if (settled) return;
      const end = headBuf.indexOf("\r\n\r\n");
      if (end < 0) {
        if (headBuf.length > MAX_REGISTRY_RESPONSE_HEADER_BYTES + 4) {
          fail(
            registryError(
              `response headers exceed ${MAX_REGISTRY_RESPONSE_HEADER_BYTES} bytes`,
            ),
          );
        }
        return;
      }
      if (end > MAX_REGISTRY_RESPONSE_HEADER_BYTES) {
        fail(
          registryError(
            `response headers exceed ${MAX_REGISTRY_RESPONSE_HEADER_BYTES} bytes`,
          ),
        );
        return;
      }
      let parsed: RawResponseHead;
      try {
        parsed = parseResponseHead(headBuf.subarray(0, end));
      } catch (error) {
        fail(
          error instanceof Error
            ? error
            : registryError("transport error: malformed HTTP response"),
        );
        return;
      }
      pending = headBuf.subarray(end + 4);
      headBuf = Buffer.alloc(0);
      if (parsed.status >= 100 && parsed.status < 200) {
        if (parsed.status === 101) {
          fail(registryError("transport error: unsupported protocol switch"));
          return;
        }
        informational += 1;
        if (informational > 5) {
          fail(registryError("transport error: too many informational responses"));
          return;
        }
        headBuf = pending;
        pending = Buffer.alloc(0);
        if (headBuf.length > 0) processHead();
        return;
      }
      status = parsed.status;
      headers = parsed.headers;
      if (status >= 300 && status < 400) {
        succeed({ status, headers, body: new Uint8Array() });
        return;
      }
      if (status === 204 || status === 205) {
        succeed({ status, headers, body: new Uint8Array() });
        return;
      }
      bodyLimit = status === 200 ? maxBody : Math.min(maxBody, MAX_REGISTRY_ERROR_BODY_BYTES);
      bodyTolerant = status !== 200;
      const teTokens = headerValues(headers, "transfer-encoding")
        .flatMap((value) => value.split(","))
        .map((token) => token.trim().toLowerCase())
        .filter((token) => token.length > 0);
      const clValues = headerValues(headers, "content-length");
      if (teTokens.length > 0) {
        if (clValues.length > 0) {
          fail(
            registryError(
              "transport error: conflicting Transfer-Encoding and Content-Length",
            ),
          );
          return;
        }
        if (teTokens.length !== 1 || teTokens[0] !== "chunked") {
          fail(registryError("transport error: unsupported Transfer-Encoding"));
          return;
        }
        phase = "chunk-size";
        processBody();
        return;
      }
      if (clValues.length > 0) {
        let declared: number | undefined;
        for (const rawValue of clValues) {
          const value = trimOws(rawValue);
          if (!/^[0-9]+$/.test(value)) {
            fail(registryError("transport error: invalid Content-Length"));
            return;
          }
          const parsedLength = Number(value);
          if (!Number.isSafeInteger(parsedLength)) {
            fail(registryError("transport error: invalid Content-Length"));
            return;
          }
          if (declared !== undefined && declared !== parsedLength) {
            fail(registryError("transport error: conflicting Content-Length headers"));
            return;
          }
          declared = parsedLength;
        }
        const length = declared ?? 0;
        if (length > bodyLimit) {
          if (bodyTolerant) {
            succeed({ status, headers, body: new Uint8Array() });
          } else {
            failLimit();
          }
          return;
        }
        if (length === 0) {
          succeed({ status, headers, body: new Uint8Array() });
          return;
        }
        remaining = length;
        phase = "fixed";
        processBody();
        return;
      }
      phase = "close";
      processBody();
    };

    const onData = (chunk: Buffer): void => {
      if (settled || chunk.length === 0) return;
      if (phase === "head") {
        headBuf = headBuf.length === 0 ? chunk : Buffer.concat([headBuf, chunk]);
        processHead();
        return;
      }
      pending = pending.length === 0 ? chunk : Buffer.concat([pending, chunk]);
      processBody();
    };
    const onEnd = (): void => {
      if (settled) return;
      if (phase === "close") {
        succeedBody();
        return;
      }
      if (phase === "head") {
        fail(registryError("transport error: connection closed before response headers"));
      } else {
        fail(registryError("transport error: connection closed before response body completed"));
      }
    };
    const onClose = (): void => {
      if (!settled) {
        fail(registryError("transport error: connection closed before response completed"));
      }
    };
    const onError = (error: Error): void => {
      fail(registryError(`transport error: ${errorText(error)}`));
    };

    timer = setTimeout(() => {
      fail(registryError("transport error: request timed out"));
    }, REGISTRY_TIMEOUT_MS);

    try {
      const onConnect = (): void => {
        try {
          socket?.write(requestBytes);
        } catch (error) {
          fail(registryError(`transport error: ${errorText(error)}`));
        }
      };
      if (url.scheme === "https") {
        const options: tls.ConnectionOptions = {
          host: url.host,
          port,
          rejectUnauthorized: true,
        };
        if (isIP(url.host) === 0) options.servername = url.host;
        socket = tls.connect(options, onConnect);
      } else {
        socket = net.connect({ host: url.host, port }, onConnect);
      }
      socket.on("data", onData);
      socket.on("end", onEnd);
      socket.on("close", onClose);
      socket.on("error", onError);
    } catch (error) {
      fail(registryError(`transport error: ${errorText(error)}`));
    }
  });
}

function sanitizeMessage(raw: string, maxBytes: number): string {
  let out = "";
  for (const ch of raw) {
    const replacement = /[\u0000-\u001f\u007f-\u009f]/.test(ch) ? " " : ch;
    if (Buffer.byteLength(out + replacement, "utf8") > maxBytes) break;
    out += replacement;
  }
  return out.trim();
}

function statusDetail(status: number, body: Uint8Array): string {
  let detail = `HTTP ${status}`;
  if (body.length === 0 || body.length > MAX_REGISTRY_ERROR_BODY_BYTES) return detail;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    return detail;
  }
  let value: unknown;
  try {
    value = JSON.parse(text) as unknown;
  } catch {
    return detail;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return detail;
  const obj = value as Record<string, unknown>;
  const errors = obj.errors;
  if (Array.isArray(errors) && errors.length > 0) {
    const first = errors[0];
    if (typeof first === "object" && first !== null && !Array.isArray(first)) {
      const entry = first as Record<string, unknown>;
      const code =
        typeof entry.code === "string" && sanitizeMessage(entry.code, 64).length > 0
          ? sanitizeMessage(entry.code, 64)
          : undefined;
      const message =
        typeof entry.message === "string" && sanitizeMessage(entry.message, 256).length > 0
          ? sanitizeMessage(entry.message, 256)
          : undefined;
      if (code !== undefined && message !== undefined) return `${detail}: ${code}: ${message}`;
      if (code !== undefined) return `${detail}: ${code}`;
      if (message !== undefined) return `${detail}: ${message}`;
      return detail;
    }
  }
  const error =
    typeof obj.error === "string" && sanitizeMessage(obj.error, 64).length > 0
      ? sanitizeMessage(obj.error, 64)
      : undefined;
  const description =
    typeof obj.error_description === "string" &&
    sanitizeMessage(obj.error_description, 256).length > 0
      ? sanitizeMessage(obj.error_description, 256)
      : undefined;
  if (error !== undefined && description !== undefined) {
    return `${detail}: ${error}: ${description}`;
  }
  if (error !== undefined) return `${detail}: ${error}`;
  if (description !== undefined) return `${detail}: ${description}`;
  return detail;
}

function registryStatusError(status: number, body: Uint8Array): Error {
  return registryError(statusDetail(status, body));
}

function isRedirect(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

async function performGet(
  policy: NormalizedPolicy,
  url: RegistryUrl,
  accept: string | undefined,
  initialAuth: string | undefined,
  maxBody: number,
): Promise<HttpResult> {
  validatePolicyUrl(policy, url);
  const initialOrigin = urlOrigin(url);
  let current = url;
  let auth = initialAuth;
  let redirects = 0;
  for (;;) {
    const response = await fetchOnce(current, accept, auth, maxBody);
    if (!isRedirect(response.status)) return response;
    if (redirects >= MAX_REGISTRY_REDIRECTS) {
      throw registryError(`too many redirects (limit ${MAX_REGISTRY_REDIRECTS})`);
    }
    const rawLocation = headerFirst(response.headers, "location")?.trim();
    if (rawLocation === undefined || rawLocation.length === 0) {
      throw registryError(
        `redirect response HTTP ${response.status} is missing Location header`,
      );
    }
    let next: RegistryUrl;
    try {
      next = resolveLocation(current, rawLocation);
    } catch (error) {
      throw registryError(`invalid redirect Location: ${errorText(error)}`);
    }
    validatePolicyUrl(policy, next);
    if (urlOrigin(next) !== initialOrigin) auth = undefined;
    redirects += 1;
    current = next;
  }
}

interface BearerChallenge {
  realm: string;
  service: string | undefined;
  scope: string | undefined;
}

function parseAuthParams(input: string): Map<string, string> {
  const params = new Map<string, string>();
  let index = 0;
  while (index < input.length) {
    while (index < input.length && (input[index] === "," || /\s/.test(input[index] ?? ""))) {
      index += 1;
    }
    if (index === input.length) break;
    const keyStart = index;
    while (
      index < input.length &&
      /[A-Za-z0-9_-]/.test(input[index] ?? "")
    ) {
      index += 1;
    }
    if (index === keyStart) throw new Error("malformed auth parameter name");
    const key = input.slice(keyStart, index).toLowerCase();
    while (index < input.length && /\s/.test(input[index] ?? "")) index += 1;
    if (input[index] !== "=") throw new Error(`malformed auth parameter ${JSON.stringify(key)}`);
    index += 1;
    while (index < input.length && /\s/.test(input[index] ?? "")) index += 1;
    let value = "";
    if (input[index] === '"') {
      index += 1;
      let closed = false;
      while (index < input.length) {
        const ch = input[index] ?? "";
        if (ch === "\\") {
          index += 1;
          if (index >= input.length) throw new Error("unterminated escape in auth parameter");
          const escaped = input[index] ?? "";
          if (/[\u0000-\u001f\u007f]/.test(escaped)) {
            throw new Error("control character in auth parameter");
          }
          value += escaped;
          index += 1;
        } else if (ch === '"') {
          index += 1;
          closed = true;
          break;
        } else {
          if (!/^[\x20-\x7e]$/.test(ch)) {
            throw new Error("invalid character in auth parameter");
          }
          value += ch;
          index += 1;
        }
      }
      if (!closed) throw new Error("unterminated quoted auth parameter");
    } else {
      const start = index;
      while (index < input.length && input[index] !== ",") {
        const ch = input[index] ?? "";
        if (!/^[\x20-\x7e]$/.test(ch)) throw new Error("invalid character in auth parameter");
        index += 1;
      }
      value = input.slice(start, index).trim();
      if (value.length === 0) throw new Error(`empty auth parameter ${JSON.stringify(key)}`);
    }
    params.set(key, value);
    while (index < input.length && /\s/.test(input[index] ?? "")) index += 1;
    if (index < input.length) {
      if (input[index] !== ",") throw new Error("expected comma between auth parameters");
      index += 1;
    }
  }
  return params;
}

function splitAuthChallenges(value: string): string[] {
  const out: string[] = [];
  let start = 0;
  let quote = false;
  let escape = false;
  for (let index = 0; index < value.length; index += 1) {
    const ch = value[index] ?? "";
    if (escape) {
      escape = false;
    } else if (quote && ch === "\\") {
      escape = true;
    } else if (ch === '"') {
      quote = !quote;
    } else if (!quote && ch === ",") {
      let look = index + 1;
      while (look < value.length && /\s/.test(value[look] ?? "")) look += 1;
      const tokenStart = look;
      while (look < value.length && /[A-Za-z0-9!#$%&'*+.^_`|~-]/.test(value[look] ?? "")) {
        look += 1;
      }
      const token = value.slice(tokenStart, look);
      while (look < value.length && /\s/.test(value[look] ?? "")) look += 1;
      if (token.length > 0 && value[look] !== "=") {
        out.push(value.slice(start, index).trim());
        start = tokenStart;
        index = tokenStart - 1;
      }
    }
  }
  out.push(value.slice(start).trim());
  return out.filter((part) => part.length > 0);
}

function parseBearerChallenge(headers: readonly [string, string][]): BearerChallenge {
  for (const [name, raw] of headers) {
    if (name.toLowerCase() !== "www-authenticate") continue;
    for (const challenge of splitAuthChallenges(raw)) {
      if (challenge.length > MAX_REGISTRY_CHALLENGE_BYTES) {
        throw registryError(
          `WWW-Authenticate challenge exceeds ${MAX_REGISTRY_CHALLENGE_BYTES} bytes`,
        );
      }
      const trimmed = challenge.trim();
      const split = trimmed.search(/\s/);
      const scheme = split < 0 ? trimmed : trimmed.slice(0, split);
      const rest = split < 0 ? "" : trimmed.slice(split).trim();
      if (scheme.toLowerCase() !== "bearer") continue;
      let params: Map<string, string>;
      try {
        params = parseAuthParams(rest);
      } catch (error) {
        throw registryError(`invalid Bearer challenge: ${errorText(error)}`);
      }
      const realm = params.get("realm");
      if (realm === undefined || realm.length === 0) {
        throw registryError("invalid Bearer challenge: missing realm");
      }
      if (realm.length > MAX_REGISTRY_URL_BYTES) {
        throw registryError("invalid Bearer challenge: realm is too long");
      }
      const service = params.get("service");
      const scope = params.get("scope");
      return {
        realm,
        service: service === undefined || service.length === 0 ? undefined : service,
        scope: scope === undefined || scope.length === 0 ? undefined : scope,
      };
    }
  }
  throw registryError(
    "unsupported authentication challenge (only anonymous Bearer token exchange is supported)",
  );
}

function buildTokenUrl(challenge: BearerChallenge): RegistryUrl {
  let realm: RegistryUrl;
  try {
    realm = parseRegistryUrl(challenge.realm);
  } catch (error) {
    throw registryError(`invalid token realm URL: ${errorText(error)}`);
  }
  const params: [string, string][] = [];
  if (challenge.service !== undefined) params.push(["service", challenge.service]);
  if (challenge.scope !== undefined) params.push(["scope", challenge.scope]);
  try {
    return withQueryParams(realm, params);
  } catch (error) {
    throw registryError(`invalid token URL: ${errorText(error)}`);
  }
}

function validBearerToken(token: string): boolean {
  if (token.length === 0 || token.length > MAX_REGISTRY_TOKEN_BYTES) return false;
  const stripped = token.replace(/=+$/, "");
  if (stripped.length === 0) return false;
  return /^[A-Za-z0-9\-._~+/]+$/.test(stripped);
}

function parseTokenResponse(response: HttpResult): string {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(response.body);
  } catch {
    throw registryError("token endpoint returned malformed JSON");
  }
  let value: unknown;
  try {
    value = JSON.parse(text) as unknown;
  } catch {
    throw registryError("token endpoint returned malformed JSON");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw registryError("token endpoint response must be a JSON object");
  }
  const obj = value as Record<string, unknown>;
  let token: unknown;
  if (Object.hasOwn(obj, "token")) {
    token = obj.token;
    if (typeof token !== "string") {
      throw registryError("token endpoint field token must be a string");
    }
  } else if (Object.hasOwn(obj, "access_token")) {
    token = obj.access_token;
    if (typeof token !== "string") {
      throw registryError("token endpoint field access_token must be a string");
    }
  } else {
    throw registryError("token endpoint response is missing token");
  }
  if (token.length > MAX_REGISTRY_TOKEN_BYTES) {
    throw limitError(`bearer token exceeds ${MAX_REGISTRY_TOKEN_BYTES} bytes`);
  }
  if (!validBearerToken(token)) {
    throw registryError("token endpoint returned an invalid bearer token");
  }
  return token;
}

function manifestMediaType(headers: readonly [string, string][]): string {
  const raw = headerFirst(headers, "content-type");
  if (raw === undefined) throw registryError("manifest response is missing Content-Type");
  const media = (raw.split(";")[0] ?? "").trim();
  const lower = media.toLowerCase();
  if (lower === MEDIA_TYPE_INDEX) return MEDIA_TYPE_INDEX;
  if (lower === MEDIA_TYPE_MANIFEST) return MEDIA_TYPE_MANIFEST;
  if (media.length === 0) throw registryError("manifest response has an empty Content-Type");
  throw unsupportedMediaType(media);
}

function verifyDigestHeader(headers: readonly [string, string][], actualHex: string): void {
  const raw = headerFirst(headers, "docker-content-digest");
  if (raw === undefined) return;
  const trimmed = raw.trim();
  let hex: string;
  try {
    hex = parseSha256Digest(trimmed, (message) => registryError(message));
  } catch (error) {
    throw registryError(
      `invalid Docker-Content-Digest ${JSON.stringify(trimmed)}: ${errorText(error).replace(/^OCI registry pull failed: /, "")}`,
    );
  }
  if (hex !== actualHex) {
    throw registryError(
      `Docker-Content-Digest mismatch: header ${trimmed}, actual sha256:${actualHex}`,
    );
  }
}

function registryEndpointUrl(
  reference: RegistryReference,
  policy: NormalizedPolicy,
  path: string,
): RegistryUrl {
  const scheme: Scheme =
    reference.loopback &&
    policy.allowInsecureLoopbackHttp &&
    policy.loopbackHttpEndpoint
      ? "http"
      : "https";
  const host = reference.endpointHost.includes(":")
    ? `[${reference.endpointHost}]`
    : reference.endpointHost;
  const port =
    reference.endpointPort === undefined ? "" : `:${reference.endpointPort}`;
  let url: RegistryUrl;
  try {
    url = parseRegistryUrl(`${scheme}://${host}${port}/${path}`);
  } catch (error) {
    throw registryError(`invalid registry URL: ${errorText(error)}`);
  }
  validatePolicyUrl(policy, url);
  return url;
}

class RegistrySession {
  readonly #reference: RegistryReference;
  readonly #policy: NormalizedPolicy;
  #token: string | undefined;

  constructor(reference: RegistryReference, policy: NormalizedPolicy) {
    this.#reference = reference;
    this.#policy = policy;
    this.#token = undefined;
  }

  async authorizedGet(
    url: RegistryUrl,
    accept: string | undefined,
    maxBody: number,
  ): Promise<HttpResult> {
    validatePolicyUrl(this.#policy, url);
    let acquisitions = 0;
    for (;;) {
      const auth = this.#token === undefined ? undefined : `Bearer ${this.#token}`;
      const response = await performGet(this.#policy, url, accept, auth, maxBody);
      if (response.status !== 401) return response;
      if (acquisitions >= MAX_REGISTRY_AUTH_ATTEMPTS) {
        throw registryError(
          `authentication failed after ${MAX_REGISTRY_AUTH_ATTEMPTS} Bearer attempts: ${statusDetail(response.status, response.body)}`,
        );
      }
      const challenge = parseBearerChallenge(response.headers);
      const tokenUrl = buildTokenUrl(challenge);
      validatePolicyUrl(this.#policy, tokenUrl);
      const tokenResponse = await performGet(
        this.#policy,
        tokenUrl,
        "application/json",
        undefined,
        MAX_REGISTRY_TOKEN_RESPONSE_BYTES,
      );
      if (tokenResponse.status !== 200) {
        throw registryError(
          `token endpoint returned ${statusDetail(tokenResponse.status, tokenResponse.body)}`,
        );
      }
      if (tokenResponse.body.length > MAX_REGISTRY_TOKEN_RESPONSE_BYTES) {
        throw limitError(
          `token response body exceeds ${MAX_REGISTRY_TOKEN_RESPONSE_BYTES} bytes`,
        );
      }
      this.#token = parseTokenResponse(tokenResponse);
      acquisitions += 1;
    }
  }

  async fetchManifest(
    descriptor: RegistryDescriptorLike,
    what: string,
  ): Promise<Uint8Array> {
    if (descriptor.mediaType !== MEDIA_TYPE_INDEX && descriptor.mediaType !== MEDIA_TYPE_MANIFEST) {
      throw registryError(
        `invalid ${what} descriptor mediaType ${JSON.stringify(descriptor.mediaType)}`,
      );
    }
    const expectedHex = parseSha256Digest(descriptor.digest, (message) =>
      registryError(`invalid ${what} descriptor digest: ${message}`),
    );
    if (descriptor.size > MAX_OCI_JSON_BYTES) {
      throw limitError(
        `${what} blob ${descriptor.digest} size ${descriptor.size} exceeds limit ${MAX_OCI_JSON_BYTES} bytes`,
      );
    }
    const url = registryEndpointUrl(
      this.#reference,
      this.#policy,
      `v2/${this.#reference.repository}/manifests/${descriptor.digest}`,
    );
    const response = await this.authorizedGet(url, MANIFEST_ACCEPT, MAX_OCI_JSON_BYTES);
    if (response.status !== 200) {
      throw registryStatusError(response.status, response.body);
    }
    if (response.body.length > MAX_OCI_JSON_BYTES) {
      throw limitError(`registry response body exceeds ${MAX_OCI_JSON_BYTES} bytes`);
    }
    const responseMedia = manifestMediaType(response.headers);
    if (responseMedia !== descriptor.mediaType) {
      throw registryError(
        `${what} media type mismatch: descriptor ${JSON.stringify(descriptor.mediaType)}, response ${JSON.stringify(responseMedia)}`,
      );
    }
    const actualHex = sha256Hex(response.body);
    verifyDigestHeader(response.headers, actualHex);
    if (actualHex !== expectedHex) {
      throw registryError(
        `${what} digest mismatch: descriptor ${descriptor.digest}, actual sha256:${actualHex}`,
      );
    }
    if (response.body.length !== descriptor.size) {
      throw registryError(
        `${what} size mismatch: descriptor ${descriptor.size} bytes, actual ${response.body.length}`,
      );
    }
    return response.body;
  }

  async readBlob(
    descriptor: RegistryDescriptorLike,
    max: number,
    what: string,
  ): Promise<Uint8Array> {
    const expectedHex = parseSha256Digest(descriptor.digest, (message) =>
      registryError(`invalid ${what} descriptor digest: ${message}`),
    );
    if (descriptor.size > max) {
      throw limitError(
        `${what} blob ${descriptor.digest} size ${descriptor.size} exceeds limit ${max} bytes`,
      );
    }
    const url = registryEndpointUrl(
      this.#reference,
      this.#policy,
      `v2/${this.#reference.repository}/blobs/${descriptor.digest}`,
    );
    const response = await this.authorizedGet(url, undefined, max);
    if (response.status !== 200) {
      throw registryStatusError(response.status, response.body);
    }
    if (response.body.length > max) {
      throw limitError(`registry response body exceeds ${max} bytes`);
    }
    const actualHex = sha256Hex(response.body);
    verifyDigestHeader(response.headers, actualHex);
    if (actualHex !== expectedHex) {
      throw registryError(
        `${what} blob ${descriptor.digest} digest mismatch: actual sha256:${actualHex}`,
      );
    }
    if (response.body.length !== descriptor.size) {
      throw registryError(
        `${what} blob ${descriptor.digest} size mismatch: descriptor ${descriptor.size} bytes, actual ${response.body.length}`,
      );
    }
    return response.body;
  }
}

/** Open a registry image, verify its root manifest descriptor and return a verified source. */
export async function openRegistryImage(
  referenceInput: string,
  policyInput: RegistryPolicy | undefined,
): Promise<RegistryImageSource> {
  const reference = parseImageReference(referenceInput);
  const policy = normalizePolicy(policyInput);
  if (policy.requireDigest && reference.digest === undefined) {
    throw policyError(`require_digest policy rejects unpinned reference ${reference.canonical}`);
  }
  const session = new RegistrySession(reference, policy);
  const url = registryEndpointUrl(
    reference,
    policy,
    `v2/${reference.repository}/manifests/${reference.manifestTarget}`,
  );
  const response = await session.authorizedGet(url, MANIFEST_ACCEPT, MAX_OCI_JSON_BYTES);
  if (response.status !== 200) {
    throw registryStatusError(response.status, response.body);
  }
  if (response.body.length > MAX_OCI_JSON_BYTES) {
    throw limitError(`registry response body exceeds ${MAX_OCI_JSON_BYTES} bytes`);
  }
  const mediaType = manifestMediaType(response.headers);
  const actualHex = sha256Hex(response.body);
  verifyDigestHeader(response.headers, actualHex);
  if (reference.digest !== undefined) {
    const expectedHex = parseSha256Digest(reference.digest, (message) =>
      registryError(`invalid requested manifest digest: ${message}`),
    );
    if (expectedHex !== actualHex) {
      throw registryError(
        `manifest digest mismatch: requested ${reference.digest}, actual sha256:${actualHex}`,
      );
    }
  }
  return {
    root: {
      bytes: response.body,
      mediaType,
      digest: `sha256:${actualHex}`,
    },
    fetchManifest: async (descriptor, what = "image manifest") =>
      session.fetchManifest(descriptor, what),
    readBlob: async (descriptor, max, what) => session.readBlob(descriptor, max, what),
  };
}
