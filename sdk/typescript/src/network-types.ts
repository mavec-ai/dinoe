// Host/engine network protocol types and deterministic codec for the Dinoe
// TypeScript SDK. This module is browser-safe (no Node imports).

/** Stable transport error codes shared with the kernel codec. */
export type NetErrorCode = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13;

/** One explicit literal destination allowed by the sandbox network policy. */
export interface NetworkAllowEntry {
  host: string;
  port: number;
}

/** Connect request for one kernel network socket. */
export interface NetworkConnectRequest {
  kind: "connect";
  requestId: number;
  socketId: number;
  family: 4 | 6;
  address: string;
  port: number;
  nodelay: boolean;
  keepalive: boolean;
}

/** Send request carrying bounded bytes (1..=65536). */
export interface NetworkSendRequest {
  kind: "send";
  requestId: number;
  socketId: number;
  data: Uint8Array;
}

/** Receive request asking for up to `maxLen` bytes (1..=65536). */
export interface NetworkRecvRequest {
  kind: "recv";
  requestId: number;
  socketId: number;
  maxLen: number;
}

/** Write-side shutdown request. */
export interface NetworkShutdownWriteRequest {
  kind: "shutdown_write";
  requestId: number;
  socketId: number;
}

/** Close request cancelling pending operations and releasing host state. */
export interface NetworkCloseRequest {
  kind: "close";
  requestId: number;
  socketId: number;
}

/** UDP datagram socket open request (`IPV6_V6ONLY` applies to family 6). */
export interface NetworkUdpOpenRequest {
  kind: "udp_open";
  requestId: number;
  socketId: number;
  family: 4 | 6;
  v6only: boolean;
}

/** UDP datagram send request (zero-length payloads are real datagrams). */
export interface NetworkUdpSendRequest {
  kind: "udp_send";
  requestId: number;
  socketId: number;
  family: 4 | 6;
  address: string;
  port: number;
  data: Uint8Array;
}

/** UDP datagram receive request asking for up to `maxLen` bytes (1..=65536). */
export interface NetworkUdpRecvRequest {
  kind: "udp_recv";
  requestId: number;
  socketId: number;
  maxLen: number;
}

/** UDP server bind request for one exact concrete literal local endpoint. */
export interface NetworkUdpBindRequest {
  kind: "udp_bind";
  requestId: number;
  socketId: number;
  family: 4 | 6;
  address: string;
  port: number;
}

/** TCP listener create/bind/listen request (exact concrete endpoint). */
export interface NetworkListenRequest {
  kind: "listen";
  requestId: number;
  socketId: number;
  family: 4 | 6;
  address: string;
  port: number;
  backlog: number;
  nodelay: boolean;
  keepalive: boolean;
  reuseaddr: boolean;
}

/** TCP accept request with a pre-allocated kernel child socket id. */
export interface NetworkAcceptRequest {
  kind: "accept";
  requestId: number;
  socketId: number;
  acceptedSocketId: number;
}

/** UDP datagram socket close request cancelling pending operations. */
export interface NetworkUdpCloseRequest {
  kind: "udp_close";
  requestId: number;
  socketId: number;
}

/** Any kernel request decoded for a host transport. */
export type NetworkRequest =
  | NetworkConnectRequest
  | NetworkSendRequest
  | NetworkRecvRequest
  | NetworkShutdownWriteRequest
  | NetworkCloseRequest
  | NetworkUdpOpenRequest
  | NetworkUdpSendRequest
  | NetworkUdpRecvRequest
  | NetworkUdpBindRequest
  | NetworkUdpCloseRequest
  | NetworkListenRequest
  | NetworkAcceptRequest;

/** Result of a host connect. */
export interface NetworkConnectResult {
  localAddress: string;
  localPort: number;
}

/** Result of a host receive. */
export type NetworkRecvResult = { data: Uint8Array } | { eof: true };

/** Result of a host UDP socket open. */
export interface NetworkUdpOpenResult {
  localAddress: string;
  localPort: number;
}

/** Result of a host UDP receive. */
export interface NetworkUdpRecvResult {
  sourceAddress: string;
  sourcePort: number;
  data: Uint8Array;
}

/** Result of a host TCP accept: exact local and peer endpoints. */
export interface NetworkAcceptResult {
  localAddress: string;
  localPort: number;
  peerAddress: string;
  peerPort: number;
}

/**
 * Promise-based host transport interface. The SDK dispatches one promise per
 * kernel request; each method must resolve with the operation result or reject
 * with an error carrying a Node-style `code` (e.g. `ECONNREFUSED`).
 */
export interface NetworkTransport {
  connect(request: NetworkConnectRequest): Promise<NetworkConnectResult>;
  send(request: NetworkSendRequest): Promise<number>;
  recv(request: NetworkRecvRequest): Promise<NetworkRecvResult>;
  shutdownWrite(request: NetworkShutdownWriteRequest): Promise<void>;
  close(request: NetworkCloseRequest): Promise<void>;
  /**
   * Optional listener methods used when a guest has an explicit inbound
   * policy. Custom client-only transports may omit them; the SDK reports a
   * clear configuration error if a listener request reaches such a transport.
   */
  listen?(request: NetworkListenRequest): Promise<void>;
  accept?(request: NetworkAcceptRequest): Promise<NetworkAcceptResult>;
  /**
   * Optional cleanup hook for abandoned/resumable runs (for example after a
   * `step_limit` stop). Built-in transports release all host resources.
   */
  dispose?(): void | Promise<void>;
}

/** Promise-based host transport for outbound UDP datagram sockets. */
export interface DatagramTransport {
  open(request: NetworkUdpOpenRequest): Promise<NetworkUdpOpenResult>;
  send(request: NetworkUdpSendRequest): Promise<void>;
  recv(request: NetworkUdpRecvRequest): Promise<NetworkUdpRecvResult>;
  /**
   * Optional explicit UDP server bind. Custom client-only datagram transports
   * may omit it; the SDK reports a clear configuration error if a bind request
   * reaches such a transport.
   */
  bind?(request: NetworkUdpBindRequest): Promise<void>;
  close(request: NetworkUdpCloseRequest): Promise<void>;
  /** Optional cleanup hook for abandoned/resumable runs. */
  dispose?(): void | Promise<void>;
}

/** Completion passed to {@link Sandbox.completeNetworkRequest}. */
export type NetworkCompletion =
  | {
      type: "connect_ok";
      requestId: number;
      localAddress: string;
      localPort: number;
    }
  | { type: "connect_error"; requestId: number; error: NetErrorCode }
  | { type: "send_ok"; requestId: number; bytes: number }
  | { type: "send_error"; requestId: number; error: NetErrorCode }
  | { type: "recv_data"; requestId: number; data: Uint8Array }
  | { type: "recv_eof"; requestId: number }
  | { type: "recv_error"; requestId: number; error: NetErrorCode }
  | { type: "shutdown_ok"; requestId: number }
  | { type: "shutdown_error"; requestId: number; error: NetErrorCode }
  | { type: "close_ok"; requestId: number }
  | {
      type: "udp_open_ok";
      requestId: number;
      localAddress: string;
      localPort: number;
    }
  | { type: "udp_open_error"; requestId: number; error: NetErrorCode }
  | { type: "udp_send_ok"; requestId: number }
  | { type: "udp_send_error"; requestId: number; error: NetErrorCode }
  | {
      type: "udp_recv_data";
      requestId: number;
      sourceAddress: string;
      sourcePort: number;
      data: Uint8Array;
    }
  | { type: "udp_recv_error"; requestId: number; error: NetErrorCode }
  | { type: "udp_bind_ok"; requestId: number }
  | { type: "udp_bind_error"; requestId: number; error: NetErrorCode }
  | { type: "listen_ok"; requestId: number }
  | { type: "listen_error"; requestId: number; error: NetErrorCode }
  | {
      type: "accept_ok";
      requestId: number;
      localAddress: string;
      localPort: number;
      peerAddress: string;
      peerPort: number;
    }
  | { type: "accept_error"; requestId: number; error: NetErrorCode };

/** Error thrown for malformed network protocol data. */
export class NetworkCodecError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NetworkCodecError";
  }
}

const MAX_MESSAGE_BYTES = 64 * 1024;
const MAX_REQUESTS = 4096;
const MAX_LISTEN_BACKLOG = 127;
// Mirrors Rust net_codec::MAX_ENCODED_REQUESTS_BYTES: worst case is a
// 65527-byte IPv6 UdpSend (op + ids + endpoint + u32 length + payload).
const MAX_ENCODED_REQUESTS_BYTES =
  4 + MAX_REQUESTS * (1 + 8 + 8 + 19 + 4 + 65_527);
const MAX_SAFE = Number.MAX_SAFE_INTEGER;
const UDP_MAX_PAYLOAD_V4 = 65_507;
const UDP_MAX_PAYLOAD_V6 = 65_527;

function udpMaxPayload(family: 4 | 6): number {
  return family === 4 ? UDP_MAX_PAYLOAD_V4 : UDP_MAX_PAYLOAD_V6;
}

const encoder = new TextEncoder();

function fail(message: string): never {
  throw new NetworkCodecError(message);
}

function parseIpv4(text: string): Uint8Array | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const part = parts[i]!;
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    out[i] = value;
  }
  return out;
}

function parseIpv6(text: string): Uint8Array | null {
  if (text.length === 0 || text.includes("%")) return null;
  let input = text;
  // Rewrite an embedded IPv4 tail into two hexadecimal groups.
  const lastColon = input.lastIndexOf(":");
  if (lastColon < 0) return null;
  if (input.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4(input.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4[0]! << 8) | v4[1]!).toString(16);
    const lo = ((v4[2]! << 8) | v4[3]!).toString(16);
    input = `${input.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const double = input.indexOf("::");
  if (double !== -1 && input.indexOf("::", double + 2) !== -1) return null;
  const split = (part: string): number[] | null => {
    if (part === "") return [];
    const values: number[] = [];
    for (const group of part.split(":")) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
      values.push(Number.parseInt(group, 16));
    }
    return values;
  };
  let groups: number[];
  if (double === -1) {
    const parsed = split(input);
    if (parsed === null || parsed.length !== 8) return null;
    groups = parsed;
  } else {
    const left = split(input.slice(0, double));
    const right = split(input.slice(double + 2));
    if (left === null || right === null) return null;
    if (left.length + right.length >= 8) return null;
    groups = [...left, ...new Array<number>(8 - left.length - right.length).fill(0), ...right];
  }
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const value = groups[i]!;
    bytes[i * 2] = (value >> 8) & 0xff;
    bytes[i * 2 + 1] = value & 0xff;
  }
  return bytes;
}

/**
 * Parse a literal IPv4/IPv6 address into canonical bytes. IPv4-mapped IPv6
 * literals (`::ffff:a.b.c.d`) normalize to a 4-byte IPv4 result to match the
 * kernel policy canonicalization.
 */
export function parseIpLiteral(
  text: string,
): { family: 4 | 6; bytes: Uint8Array } | null {
  if (text.length === 0) return null;
  const v4 = parseIpv4(text);
  if (v4 !== null) return { family: 4, bytes: v4 };
  const v6 = parseIpv6(text);
  if (v6 === null) return null;
  let mapped = true;
  for (let i = 0; i < 10; i++) {
    if (v6[i] !== 0) {
      mapped = false;
      break;
    }
  }
  if (mapped && v6[10] === 0xff && v6[11] === 0xff) {
    return { family: 4, bytes: v6.slice(12, 16) };
  }
  return { family: 6, bytes: v6 };
}

/** Format address bytes into a canonical textual literal. */
export function formatIpAddress(family: 4 | 6, bytes: Uint8Array): string {
  if (family === 4) {
    if (bytes.length !== 4) fail("IPv4 address must be 4 bytes");
    return `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
  }
  if (bytes.length !== 16) fail("IPv6 address must be 16 bytes");
  const groups: number[] = [];
  for (let i = 0; i < 8; i++) {
    groups.push((bytes[i * 2]! << 8) | bytes[i * 2 + 1]!);
  }
  // Longest run of >= 2 zero groups is compressed to "::".
  let bestStart = -1;
  let bestLen = 0;
  let start = -1;
  let len = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (start === -1) start = i;
      len++;
      if (len > bestLen) {
        bestStart = start;
        bestLen = len;
      }
    } else {
      start = -1;
      len = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(":");
  }
  const left = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(":");
  const right = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(":");
  return `${left}::${right}`;
}

function isMappedV6(bytes: Uint8Array): boolean {
  if (bytes.length !== 16) return false;
  for (let i = 0; i < 10; i++) {
    if (bytes[i] !== 0) return false;
  }
  return bytes[10] === 0xff && bytes[11] === 0xff;
}

function allZero(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

/**
 * Validate a remote destination endpoint with the same rules as the kernel's
 * `validate_remote` (canonicalizing IPv4-mapped IPv6 first). Returns null when
 * valid, otherwise a human-readable reason.
 */
export function remoteEndpointViolation(
  family: 4 | 6,
  bytes: Uint8Array,
  port: number,
): string | null {
  return endpointViolation(family, bytes, port, true);
}

/**
 * Validate a connection local endpoint with the same rules as the kernel's
 * `validate_local` (canonicalizing IPv4-mapped IPv6 first). Returns null when
 * valid, otherwise a human-readable reason.
 */
export function localEndpointViolation(
  family: 4 | 6,
  bytes: Uint8Array,
  port: number,
): string | null {
  return endpointViolation(family, bytes, port, false);
}

/**
 * Validate a host-reported UDP local endpoint with the same rules as the
 * kernel's `validate_udp_local`: wildcard unspecified addresses
 * (`0.0.0.0`/`::`) are allowed with a nonzero port; multicast, broadcast,
 * IPv6 link-local and port 0 are rejected.
 */
export function udpLocalEndpointViolation(
  family: 4 | 6,
  bytes: Uint8Array,
  port: number,
): string | null {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return "port must be in 1..65535";
  }
  let canonicalFamily: 4 | 6 = family;
  let canonicalBytes = bytes;
  if (family === 6 && isMappedV6(bytes)) {
    canonicalFamily = 4;
    canonicalBytes = bytes.slice(12, 16);
  }
  if (canonicalFamily === 4) {
    if (canonicalBytes.length !== 4) return "invalid IPv4 address length";
    if ((canonicalBytes[0]! & 0xf0) === 0xe0) return "multicast destination address is not allowed";
    if (
      canonicalBytes[0] === 255 &&
      canonicalBytes[1] === 255 &&
      canonicalBytes[2] === 255 &&
      canonicalBytes[3] === 255
    ) {
      return "broadcast destination address is not allowed";
    }
    return null;
  }
  if (canonicalBytes.length !== 16) return "invalid IPv6 address length";
  if (canonicalBytes[0] === 0xff) return "multicast destination address is not allowed";
  if (canonicalBytes[0] === 0xfe && (canonicalBytes[1]! & 0xc0) === 0x80) {
    return "IPv6 link-local destination is not supported";
  }
  return null;
}

function endpointViolation(
  family: 4 | 6,
  bytes: Uint8Array,
  port: number,
  remote: boolean,
): string | null {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return "port must be in 1..65535";
  }
  let canonicalFamily: 4 | 6 = family;
  let canonicalBytes = bytes;
  if (family === 6 && isMappedV6(bytes)) {
    canonicalFamily = 4;
    canonicalBytes = bytes.slice(12, 16);
  }
  if (canonicalFamily === 4) {
    if (canonicalBytes.length !== 4) return "invalid IPv4 address length";
    if (allZero(canonicalBytes)) return "unspecified destination address is not allowed";
    if ((canonicalBytes[0]! & 0xf0) === 0xe0) return "multicast destination address is not allowed";
    if (
      canonicalBytes[0] === 255 &&
      canonicalBytes[1] === 255 &&
      canonicalBytes[2] === 255 &&
      canonicalBytes[3] === 255
    ) {
      return "broadcast destination address is not allowed";
    }
    return null;
  }
  if (canonicalBytes.length !== 16) return "invalid IPv6 address length";
  if (allZero(canonicalBytes)) return "unspecified destination address is not allowed";
  if (canonicalBytes[0] === 0xff) return "multicast destination address is not allowed";
  if (remote && canonicalBytes[0] === 0xfe && (canonicalBytes[1]! & 0xc0) === 0x80) {
    return "IPv6 link-local destination is not supported";
  }
  return null;
}

class Reader {
  readonly #view: DataView;
  #offset = 0;

  constructor(bytes: Uint8Array) {
    this.#view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  get offset(): number {
    return this.#offset;
  }

  get remaining(): number {
    return this.#view.byteLength - this.#offset;
  }

  take(length: number): Uint8Array {
    if (length < 0 || this.#offset + length > this.#view.byteLength) {
      fail(`truncated network protocol data at offset ${this.#offset}`);
    }
    const out = new Uint8Array(this.#view.buffer, this.#view.byteOffset + this.#offset, length);
    this.#offset += length;
    return out;
  }

  u8(): number {
    if (this.remaining < 1) fail(`truncated network protocol data at offset ${this.#offset}`);
    const value = this.#view.getUint8(this.#offset);
    this.#offset += 1;
    return value;
  }

  u16(): number {
    if (this.remaining < 2) fail(`truncated network protocol data at offset ${this.#offset}`);
    const value = this.#view.getUint16(this.#offset, true);
    this.#offset += 2;
    return value;
  }

  u32(): number {
    if (this.remaining < 4) fail(`truncated network protocol data at offset ${this.#offset}`);
    const value = this.#view.getUint32(this.#offset, true);
    this.#offset += 4;
    return value;
  }

  u64(): number {
    if (this.remaining < 8) fail(`truncated network protocol data at offset ${this.#offset}`);
    const big = this.#view.getBigUint64(this.#offset, true);
    this.#offset += 8;
    if (big > BigInt(MAX_SAFE)) fail("network protocol id exceeds safe integer range");
    return Number(big);
  }

  endpoint(): { family: 4 | 6; bytes: Uint8Array; port: number } {
    const family = this.u8();
    if (family !== 4 && family !== 6) fail("invalid endpoint family");
    const bytes = this.take(family === 4 ? 4 : 16).slice();
    const port = this.u16();
    return { family, bytes, port };
  }

  finish(): void {
    if (this.remaining !== 0) fail(`trailing network protocol bytes at offset ${this.#offset}`);
  }
}

/** Decode the kernel's pending request batch (WASM ABI 9 protocol). */
export function parseNetworkRequests(bytes: Uint8Array): NetworkRequest[] {
  if (bytes.length > MAX_ENCODED_REQUESTS_BYTES) {
    fail("network request batch exceeds limit");
  }
  const reader = new Reader(bytes);
  const count = reader.u32();
  if (count > MAX_REQUESTS) fail("network request count exceeds limit");
  const out: NetworkRequest[] = [];
  for (let i = 0; i < count; i++) {
    const op = reader.u8();
    const requestId = reader.u64();
    const socketId = reader.u64();
    if (requestId === 0 || socketId === 0) fail("zero network request/socket id");
    switch (op) {
      case 1: {
        const endpoint = reader.endpoint();
        if (endpoint.family === 6 && isMappedV6(endpoint.bytes)) {
          fail("invalid connect endpoint: endpoint is not canonical");
        }
        const violation = remoteEndpointViolation(
          endpoint.family,
          endpoint.bytes,
          endpoint.port,
        );
        if (violation !== null) fail(`invalid connect endpoint: ${violation}`);
        const flags = reader.u8();
        if ((flags & ~3) !== 0) fail("invalid connect flags");
        out.push({
          kind: "connect",
          requestId,
          socketId,
          family: endpoint.family,
          address: formatIpAddress(endpoint.family, endpoint.bytes),
          port: endpoint.port,
          nodelay: (flags & 1) !== 0,
          keepalive: (flags & 2) !== 0,
        });
        break;
      }
      case 2: {
        const length = reader.u32();
        if (length === 0 || length > MAX_MESSAGE_BYTES) fail("invalid send payload length");
        out.push({
          kind: "send",
          requestId,
          socketId,
          data: reader.take(length).slice(),
        });
        break;
      }
      case 3: {
        const maxLen = reader.u32();
        if (maxLen === 0 || maxLen > MAX_MESSAGE_BYTES) fail("invalid recv max length");
        out.push({ kind: "recv", requestId, socketId, maxLen });
        break;
      }
      case 4:
        out.push({ kind: "shutdown_write", requestId, socketId });
        break;
      case 5:
        out.push({ kind: "close", requestId, socketId });
        break;
      case 6: {
        const family = reader.u8();
        if (family !== 4 && family !== 6) fail("invalid udp open family");
        const v6only = reader.u8();
        if (v6only > 1 || (v6only === 1 && family === 4)) fail("invalid udp v6only");
        out.push({
          kind: "udp_open",
          requestId,
          socketId,
          family,
          v6only: v6only === 1,
        });
        break;
      }
      case 7: {
        const endpoint = reader.endpoint();
        if (endpoint.family === 6 && isMappedV6(endpoint.bytes)) {
          fail("invalid udp send endpoint: endpoint is not canonical");
        }
        const violation = remoteEndpointViolation(
          endpoint.family,
          endpoint.bytes,
          endpoint.port,
        );
        if (violation !== null) fail(`invalid udp send endpoint: ${violation}`);
        const length = reader.u32();
        if (length > MAX_MESSAGE_BYTES || length > udpMaxPayload(endpoint.family)) {
          fail("invalid udp send payload length");
        }
        out.push({
          kind: "udp_send",
          requestId,
          socketId,
          family: endpoint.family,
          address: formatIpAddress(endpoint.family, endpoint.bytes),
          port: endpoint.port,
          data: reader.take(length).slice(),
        });
        break;
      }
      case 8: {
        const maxLen = reader.u32();
        if (maxLen === 0 || maxLen > MAX_MESSAGE_BYTES) fail("invalid udp recv max length");
        out.push({ kind: "udp_recv", requestId, socketId, maxLen });
        break;
      }
      case 9:
        out.push({ kind: "udp_close", requestId, socketId });
        break;
      case 10: {
        const endpoint = reader.endpoint();
        if (endpoint.family === 6 && isMappedV6(endpoint.bytes)) {
          fail("invalid tcp listen endpoint: endpoint is not canonical");
        }
        const violation = remoteEndpointViolation(
          endpoint.family,
          endpoint.bytes,
          endpoint.port,
        );
        if (violation !== null) fail(`invalid tcp listen endpoint: ${violation}`);
        const backlog = reader.u16();
        if (backlog > MAX_LISTEN_BACKLOG) fail("invalid tcp listen backlog");
        const flags = reader.u8();
        if ((flags & ~7) !== 0) fail("invalid tcp listen flags");
        out.push({
          kind: "listen",
          requestId,
          socketId,
          family: endpoint.family,
          address: formatIpAddress(endpoint.family, endpoint.bytes),
          port: endpoint.port,
          backlog,
          nodelay: (flags & 1) !== 0,
          keepalive: (flags & 2) !== 0,
          reuseaddr: (flags & 4) !== 0,
        });
        break;
      }
      case 11: {
        const acceptedSocketId = reader.u64();
        if (acceptedSocketId === 0 || acceptedSocketId === socketId) {
          fail("invalid tcp accepted socket id");
        }
        out.push({ kind: "accept", requestId, socketId, acceptedSocketId });
        break;
      }
      case 12: {
        const endpoint = reader.endpoint();
        if (endpoint.family === 6 && isMappedV6(endpoint.bytes)) {
          fail("invalid udp bind endpoint: endpoint is not canonical");
        }
        const violation = remoteEndpointViolation(
          endpoint.family,
          endpoint.bytes,
          endpoint.port,
        );
        if (violation !== null) fail(`invalid udp bind endpoint: ${violation}`);
        out.push({
          kind: "udp_bind",
          requestId,
          socketId,
          family: endpoint.family,
          address: formatIpAddress(endpoint.family, endpoint.bytes),
          port: endpoint.port,
        });
        break;
      }
      default:
        fail("invalid network request op");
    }
  }
  reader.finish();
  return out;
}

function assertId(value: number): void {
  if (!Number.isSafeInteger(value) || value <= 0) {
    fail("network request id must be a positive safe integer");
  }
}

function assertErrorCode(value: number): asserts value is NetErrorCode {
  if (!Number.isInteger(value) || value < 1 || value > 13) {
    fail("invalid network error code");
  }
}

function pushU16(out: number[], value: number): void {
  out.push(value & 0xff, (value >>> 8) & 0xff);
}

function pushU32(out: number[], value: number): void {
  out.push(value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, (value >>> 24) & 0xff);
}

function pushU64(out: number[], value: number): void {
  let big = BigInt(value);
  for (let i = 0; i < 8; i++) {
    out.push(Number(big & 0xffn));
    big >>= 8n;
  }
}

function parseAcceptEndpoint(
  address: string,
  port: number,
  label: string,
): { family: 4 | 6; bytes: Uint8Array; port: number } {
  const parsed = parseIpLiteral(address);
  if (parsed === null) fail(`invalid tcp accept ${label} address`);
  if (
    (parsed.family === 4 && address.includes(":")) ||
    (parsed.family === 6 && isMappedV6(parsed.bytes))
  ) {
    fail(`invalid tcp accept ${label} endpoint: endpoint is not canonical`);
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    fail(`invalid tcp accept ${label} port`);
  }
  const violation = remoteEndpointViolation(parsed.family, parsed.bytes, port);
  if (violation !== null) fail(`invalid tcp accept ${label} endpoint: ${violation}`);
  return { family: parsed.family, bytes: parsed.bytes, port };
}

/** Encode one completion blob for the WASM completion import export. */
export function encodeNetworkCompletion(completion: NetworkCompletion): Uint8Array {
  assertId(completion.requestId);
  const out: number[] = [];
  const pushErrorBody = (error: NetErrorCode): void => {
    assertErrorCode(error);
    out.push(error, 0);
  };
  switch (completion.type) {
    case "connect_ok": {
      const parsed = parseIpLiteral(completion.localAddress);
      if (parsed === null) fail("invalid connect local address");
      if (parsed.family !== 4 && parsed.family !== 6) fail("invalid connect local family");
      if (!Number.isInteger(completion.localPort) || completion.localPort < 1 || completion.localPort > 65535) {
        fail("invalid connect local port");
      }
      const violation = localEndpointViolation(
        parsed.family,
        parsed.bytes,
        completion.localPort,
      );
      if (violation !== null) fail(`invalid connect local endpoint: ${violation}`);
      out.push(1);
      pushU64(out, completion.requestId);
      out.push(parsed.family);
      out.push(...parsed.bytes);
      pushU16(out, completion.localPort);
      break;
    }
    case "connect_error":
      out.push(2);
      pushU64(out, completion.requestId);
      pushErrorBody(completion.error);
      break;
    case "send_ok":
      if (!Number.isInteger(completion.bytes) || completion.bytes < 1 || completion.bytes > MAX_MESSAGE_BYTES) {
        fail("invalid send completion length");
      }
      out.push(3);
      pushU64(out, completion.requestId);
      pushU32(out, completion.bytes);
      break;
    case "send_error":
      out.push(4);
      pushU64(out, completion.requestId);
      pushErrorBody(completion.error);
      break;
    case "recv_data": {
      const length = completion.data.length;
      if (length < 1 || length > MAX_MESSAGE_BYTES) fail("invalid recv data length");
      out.push(5);
      pushU64(out, completion.requestId);
      pushU32(out, length);
      for (let i = 0; i < length; i++) out.push(completion.data[i]!);
      break;
    }
    case "recv_eof":
      out.push(6);
      pushU64(out, completion.requestId);
      out.push(0);
      break;
    case "recv_error":
      out.push(7);
      pushU64(out, completion.requestId);
      pushErrorBody(completion.error);
      break;
    case "shutdown_ok":
      out.push(8);
      pushU64(out, completion.requestId);
      out.push(0);
      break;
    case "shutdown_error":
      out.push(9);
      pushU64(out, completion.requestId);
      pushErrorBody(completion.error);
      break;
    case "close_ok":
      out.push(10);
      pushU64(out, completion.requestId);
      out.push(0);
      break;
    case "udp_open_ok": {
      const parsed = parseIpLiteral(completion.localAddress);
      if (parsed === null) fail("invalid udp open local address");
      if (!Number.isInteger(completion.localPort) || completion.localPort < 1 || completion.localPort > 65535) {
        fail("invalid udp open local port");
      }
      const violation = udpLocalEndpointViolation(
        parsed.family,
        parsed.bytes,
        completion.localPort,
      );
      if (violation !== null) fail(`invalid udp open local endpoint: ${violation}`);
      out.push(11);
      pushU64(out, completion.requestId);
      out.push(parsed.family);
      out.push(...parsed.bytes);
      pushU16(out, completion.localPort);
      break;
    }
    case "udp_open_error":
      out.push(12);
      pushU64(out, completion.requestId);
      pushErrorBody(completion.error);
      break;
    case "udp_send_ok":
      out.push(13);
      pushU64(out, completion.requestId);
      out.push(0);
      break;
    case "udp_send_error":
      out.push(14);
      pushU64(out, completion.requestId);
      pushErrorBody(completion.error);
      break;
    case "udp_recv_data": {
      const parsed = parseIpLiteral(completion.sourceAddress);
      if (parsed === null) fail("invalid udp recv source address");
      if (!Number.isInteger(completion.sourcePort) || completion.sourcePort < 1 || completion.sourcePort > 65535) {
        fail("invalid udp recv source port");
      }
      const violation = remoteEndpointViolation(parsed.family, parsed.bytes, completion.sourcePort);
      if (violation !== null) fail(`invalid udp recv source endpoint: ${violation}`);
      const length = completion.data.length;
      if (length > MAX_MESSAGE_BYTES || length > udpMaxPayload(parsed.family)) {
        fail("invalid udp recv data length");
      }
      out.push(15);
      pushU64(out, completion.requestId);
      out.push(parsed.family);
      out.push(...parsed.bytes);
      pushU16(out, completion.sourcePort);
      pushU32(out, length);
      for (let i = 0; i < length; i++) out.push(completion.data[i]!);
      break;
    }
    case "udp_recv_error":
      out.push(16);
      pushU64(out, completion.requestId);
      pushErrorBody(completion.error);
      break;
    case "listen_ok":
      out.push(17);
      pushU64(out, completion.requestId);
      out.push(0);
      break;
    case "listen_error":
      out.push(18);
      pushU64(out, completion.requestId);
      pushErrorBody(completion.error);
      break;
    case "accept_ok": {
      const local = parseAcceptEndpoint(
        completion.localAddress,
        completion.localPort,
        "local",
      );
      const peer = parseAcceptEndpoint(completion.peerAddress, completion.peerPort, "peer");
      if (local.family !== peer.family) {
        fail("invalid tcp accept endpoint family mismatch");
      }
      out.push(19);
      pushU64(out, completion.requestId);
      out.push(local.family);
      out.push(...local.bytes);
      pushU16(out, local.port);
      out.push(peer.family);
      out.push(...peer.bytes);
      pushU16(out, peer.port);
      break;
    }
    case "accept_error":
      out.push(20);
      pushU64(out, completion.requestId);
      pushErrorBody(completion.error);
      break;
    case "udp_bind_ok":
      out.push(21);
      pushU64(out, completion.requestId);
      out.push(0);
      break;
    case "udp_bind_error":
      out.push(22);
      pushU64(out, completion.requestId);
      pushErrorBody(completion.error);
      break;
    default: {
      const exhaustive: never = completion;
      fail(`unexpected completion ${String(exhaustive)}`);
    }
  }
  return new Uint8Array(out);
}

/** UTF-8 helper used by network tests/custom transports. */
export function encodeUtf8(text: string): Uint8Array {
  return encoder.encode(text);
}
