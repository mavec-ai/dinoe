// Built-in Node/Bun TCP transport for the Dinoe TypeScript SDK.
//
// This subpath (`@mavec/dinoe/network`) is the only SDK module that imports
// Node networking APIs. Browser hosts can implement NetworkTransport with any
// transport they choose (or keep the default-deny policy).

import { Socket } from "node:net";
import { createSocket, type RemoteInfo, type Socket as DgramSocket } from "node:dgram";

import {
  encodeUtf8,
  formatIpAddress,
  parseIpLiteral,
  remoteEndpointViolation,
  udpLocalEndpointViolation,
  type DatagramTransport,
  type NetErrorCode,
  type NetworkAllowEntry,
  type NetworkConnectRequest,
  type NetworkConnectResult,
  type NetworkRecvRequest,
  type NetworkRecvResult,
  type NetworkSendRequest,
  type NetworkShutdownWriteRequest,
  type NetworkCloseRequest,
  type NetworkTransport,
  type NetworkUdpCloseRequest,
  type NetworkUdpOpenRequest,
  type NetworkUdpOpenResult,
  type NetworkUdpRecvRequest,
  type NetworkUdpRecvResult,
  type NetworkUdpSendRequest,
} from "./network-types";

/** Options for the built-in Node/Bun UDP transport. */
export interface UdpTransportOptions {
  /**
   * Exact literal UDP endpoints allowed by the host transport (defense in
   * depth alongside the kernel policy, which is authoritative). Used for both
   * outbound destinations and accepted datagram sources; default deny.
   */
  allowed?: readonly (NetworkAllowEntry | string)[];
}

/** Options for the built-in Node/Bun TCP transport. */
export interface TcpTransportOptions {
  /**
   * Exact literal destinations allowed by the host transport (defense in
   * depth alongside the kernel policy, which is authoritative). Entries are
   * `{host, port}` objects or `"IP:PORT"` / `"[IPv6]:PORT"` strings.
   */
  allowed?: readonly (NetworkAllowEntry | string)[];
  /** Nonblocking connect timeout in milliseconds (1..=300000, default 10000). */
  connectTimeoutMs?: number;
}

type TransportError = Error & { code?: string };

function transportError(code: string, message: string): TransportError {
  const err = new Error(message) as TransportError;
  err.code = code;
  return err;
}

function endpointKey(address: string, port: number): string {
  const parsed = parseIpLiteral(address);
  if (parsed === null) {
    throw transportError("EINVAL", `transport address must be a literal IP: ${address}`);
  }
  if (parsed.family === 4) {
    return `4:${Array.from(parsed.bytes, (b) => b.toString(16).padStart(2, "0")).join("")}:${port}`;
  }
  return `6:${formatIpAddress(6, parsed.bytes)}:${port}`;
}

function parseAllowEntry(entry: NetworkAllowEntry | string): NetworkAllowEntry {
  const raw: unknown = entry;
  if (typeof raw !== "string") {
    if (raw === null || typeof raw !== "object") {
      throw new Error("invalid allowed endpoint: expected object or IP:PORT string");
    }
    const { host, port } = raw as { host?: unknown; port?: unknown };
    if (typeof host !== "string" || host.length === 0) {
      throw new Error("allowed endpoint host must be a non-empty string");
    }
    if (typeof port !== "number" || !Number.isInteger(port)) {
      throw new Error("allowed endpoint port must be an integer");
    }
    return { host, port };
  }
  const spec = raw;
  let host: string;
  let portText: string;
  if (spec.startsWith("[")) {
    const close = spec.indexOf("]");
    if (close < 0 || spec[close + 1] !== ":") {
      throw new Error(`invalid allowed endpoint ${JSON.stringify(spec)}: expected [IPv6]:PORT`);
    }
    host = spec.slice(1, close);
    portText = spec.slice(close + 2);
  } else {
    const colon = spec.lastIndexOf(":");
    if (colon <= 0) {
      throw new Error(`invalid allowed endpoint ${JSON.stringify(spec)}: expected IP:PORT`);
    }
    host = spec.slice(0, colon);
    if (host.includes(":")) {
      throw new Error(
        `invalid allowed endpoint ${JSON.stringify(spec)}: IPv6 addresses must use [IPv6]:PORT`,
      );
    }
    portText = spec.slice(colon + 1);
  }
  if (!/^[0-9]+$/.test(portText)) {
    throw new Error(`invalid allowed endpoint ${JSON.stringify(spec)}: invalid port`);
  }
  return { host, port: Number(portText) };
}

function validatePort(port: number, label: string): void {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw transportError("EINVAL", `${label} must be an integer between 1 and 65535`);
  }
}

function buildAllowedSet(entries: readonly (NetworkAllowEntry | string)[]): Set<string> {
  const allowed = new Set<string>();
  for (const raw of entries) {
    const entry = parseAllowEntry(raw);
    if (typeof entry.host !== "string" || entry.host.length === 0) {
      throw new Error("allowed endpoint host must be non-empty");
    }
    validatePort(entry.port, "allowed endpoint port");
    const parsed = parseIpLiteral(entry.host);
    if (parsed === null) {
      throw new Error(`allowed endpoint host must be a literal IP: ${entry.host}`);
    }
    const violation = remoteEndpointViolation(parsed.family, parsed.bytes, entry.port);
    if (violation !== null) {
      throw new Error(`invalid allowed endpoint ${entry.host}:${entry.port}: ${violation}`);
    }
    allowed.add(endpointKey(entry.host, entry.port));
  }
  return allowed;
}

/**
 * Promise-based TCP client transport backed by `node:net`.
 *
 * One socket is kept per kernel socket id. All destinations are literal IP
 * addresses (never hostnames/DNS). The transport is intentionally default
 * deny when `allowed` is omitted or empty.
 */
export class TcpTransport implements NetworkTransport {
  readonly #allowed: Set<string>;
  readonly #connectTimeoutMs: number;
  readonly #sockets = new Map<number, Socket>();

  constructor(options: TcpTransportOptions = {}) {
    const timeout = options.connectTimeoutMs ?? 10_000;
    if (!Number.isInteger(timeout) || timeout < 1 || timeout > 300_000) {
      throw new Error("connectTimeoutMs must be an integer between 1 and 300000");
    }
    this.#connectTimeoutMs = timeout;
    this.#allowed = buildAllowedSet(options.allowed ?? []);
  }

  /** Number of currently tracked guest sockets (diagnostics/tests). */
  get openSockets(): number {
    return this.#sockets.size;
  }

  #requireSocket(socketId: number): Socket {
    const socket = this.#sockets.get(socketId);
    if (socket === undefined) {
      throw transportError("ENOTCONN", `unknown socket ${socketId}`);
    }
    return socket;
  }

  #dropSocket(socketId: number, socket: Socket): void {
    if (this.#sockets.get(socketId) === socket) {
      this.#sockets.delete(socketId);
    }
  }

  connect(request: NetworkConnectRequest): Promise<NetworkConnectResult> {
    let key: string;
    let host: string;
    try {
      key = endpointKey(request.address, request.port);
      const parsed = parseIpLiteral(request.address);
      if (parsed === null || parsed.family !== request.family) {
        throw transportError("EINVAL", "connect request address/family mismatch");
      }
      validatePort(request.port, "connect port");
      const violation = remoteEndpointViolation(parsed.family, parsed.bytes, request.port);
      if (violation !== null) {
        throw transportError("EACCES", `invalid connect destination: ${violation}`);
      }
      host = formatIpAddress(parsed.family, parsed.bytes);
    } catch (error) {
      return Promise.reject(error);
    }
    if (!this.#allowed.has(key)) {
      return Promise.reject(transportError("EACCES", "destination is not in transport allowlist"));
    }
    // Duplicate socket ids are not generated by the kernel; replace defensively.
    const old = this.#sockets.get(request.socketId);
    if (old !== undefined) {
      this.#sockets.delete(request.socketId);
      old.destroy();
    }
    const socket = new Socket();
    // Keep a permanent listener so an idle peer reset cannot surface as an
    // uncaught EventEmitter "error" between operations; per-request listeners
    // still observe and reject operation errors.
    socket.on("error", () => {});
    this.#sockets.set(request.socketId, socket);
    socket.setNoDelay(request.nodelay);
    return new Promise<NetworkConnectResult>((resolve, reject) => {
      let done = false;
      const cleanup = (): void => {
        clearTimeout(timer);
        socket.off("connect", onConnect);
        socket.off("error", onError);
        socket.off("close", onClose);
      };
      const finish = (action: () => void): void => {
        if (done) return;
        done = true;
        cleanup();
        action();
      };
      const fail = (error: unknown): void => {
        finish(() => {
          this.#dropSocket(request.socketId, socket);
          socket.destroy();
          reject(error);
        });
      };
      const onConnect = (): void => {
        finish(() => {
          const localAddress = socket.localAddress;
          const localPort = socket.localPort;
          if (
            localAddress === undefined ||
            localAddress === "" ||
            localPort === undefined ||
            parseIpLiteral(localAddress) === null
          ) {
            this.#dropSocket(request.socketId, socket);
            socket.destroy();
            reject(transportError("EIO", "missing local address after connect"));
            return;
          }
          resolve({ localAddress, localPort });
        });
      };
      const onError = (error: Error): void => fail(error);
      const onClose = (): void => fail(transportError("ECONNRESET", "socket closed before connect"));
      const timer = setTimeout(() => {
        fail(transportError("ETIMEDOUT", "connect timed out"));
      }, this.#connectTimeoutMs);
      socket.once("connect", onConnect);
      socket.once("error", onError);
      socket.once("close", onClose);
      try {
        // host is a validated literal IP; Node does not perform DNS lookup.
        socket.connect({ host, port: request.port, family: request.family });
      } catch (error) {
        fail(error);
      }
    });
  }

  send(request: NetworkSendRequest): Promise<number> {
    let socket: Socket;
    try {
      socket = this.#requireSocket(request.socketId);
    } catch (error) {
      return Promise.reject(error);
    }
    return new Promise<number>((resolve, reject) => {
      let done = false;
      const cleanup = (): void => {
        socket.off("error", onError);
        socket.off("close", onClose);
      };
      const finish = (action: () => void): void => {
        if (done) return;
        done = true;
        cleanup();
        action();
      };
      const onError = (error: Error): void => finish(() => reject(error));
      const onClose = (): void => finish(() => reject(transportError("ECONNRESET", "socket closed during send")));
      socket.once("error", onError);
      socket.once("close", onClose);
      try {
        socket.write(request.data, (error?: Error | null) => {
          if (error !== undefined && error !== null) {
            finish(() => reject(error));
          } else {
            finish(() => resolve(request.data.length));
          }
        });
      } catch (error) {
        finish(() => reject(error));
      }
    });
  }

  recv(request: NetworkRecvRequest): Promise<NetworkRecvResult> {
    let socket: Socket;
    try {
      socket = this.#requireSocket(request.socketId);
    } catch (error) {
      return Promise.reject(error);
    }
    return new Promise<NetworkRecvResult>((resolve, reject) => {
      let done = false;
      const cleanup = (): void => {
        socket.off("readable", tryRead);
        socket.off("end", onEnd);
        socket.off("error", onError);
        socket.off("close", onClose);
      };
      const finish = (action: () => void): void => {
        if (done) return;
        done = true;
        cleanup();
        action();
      };
      const deliver = (chunk: Buffer): void => {
        const copy = new Uint8Array(chunk.byteLength);
        copy.set(chunk);
        finish(() => resolve({ data: copy }));
      };
      const tryRead = (): void => {
        if (done) return;
        const available = socket.readableLength;
        if (available === 0) {
          if (socket.readableEnded) {
            finish(() => resolve({ eof: true }));
          } else if (socket.destroyed) {
            finish(() => reject(transportError("ECONNRESET", "socket closed during recv")));
          }
          return;
        }
        let chunk: Buffer | null;
        try {
          chunk = socket.read(Math.min(request.maxLen, available));
        } catch (error) {
          finish(() => reject(error));
          return;
        }
        if (chunk === null) {
          if (socket.readableEnded) {
            finish(() => resolve({ eof: true }));
          }
          return;
        }
        if (chunk.length > 0) {
          deliver(chunk);
        }
      };
      const onEnd = (): void => {
        if (done) return;
        const available = socket.readableLength;
        if (available === 0) {
          finish(() => resolve({ eof: true }));
          return;
        }
        try {
          const chunk = socket.read(Math.min(request.maxLen, available));
          if (chunk !== null && chunk.length > 0) {
            deliver(chunk);
          } else {
            finish(() => resolve({ eof: true }));
          }
        } catch (error) {
          finish(() => reject(error));
        }
      };
      const onError = (error: Error): void => finish(() => reject(error));
      const onClose = (): void => {
        if (done) return;
        if (socket.readableEnded) {
          finish(() => resolve({ eof: true }));
        } else {
          finish(() => reject(transportError("ECONNRESET", "socket closed during recv")));
        }
      };
      socket.on("readable", tryRead);
      socket.once("end", onEnd);
      socket.once("error", onError);
      socket.once("close", onClose);
      tryRead();
    });
  }

  shutdownWrite(request: NetworkShutdownWriteRequest): Promise<void> {
    let socket: Socket;
    try {
      socket = this.#requireSocket(request.socketId);
    } catch (error) {
      return Promise.reject(error);
    }
    return new Promise<void>((resolve, reject) => {
      let done = false;
      const cleanup = (): void => {
        socket.off("error", onError);
        socket.off("close", onClose);
      };
      const finish = (action: () => void): void => {
        if (done) return;
        done = true;
        cleanup();
        action();
      };
      const onError = (error: Error): void => finish(() => reject(error));
      const onClose = (): void => finish(() => reject(transportError("ECONNRESET", "socket closed during shutdown")));
      socket.once("error", onError);
      socket.once("close", onClose);
      try {
        socket.end(() => finish(() => resolve()));
      } catch (error) {
        finish(() => reject(error));
      }
    });
  }

  close(request: NetworkCloseRequest): Promise<void> {
    const socket = this.#sockets.get(request.socketId);
    if (socket !== undefined) {
      this.#sockets.delete(request.socketId);
      socket.destroy();
    }
    return Promise.resolve();
  }

  /**
   * Destroy every host socket still tracked by this transport. Call this
   * after an abandoned/resumable run (for example a `step_limit` result) or
   * whenever a sandbox is closed while live network state remains.
   */
  closeAll(): void {
    for (const socket of this.#sockets.values()) {
      socket.destroy();
    }
    this.#sockets.clear();
  }

  /** Alias for {@link closeAll} used by the optional transport dispose hook. */
  dispose(): void {
    this.closeAll();
  }
}


interface QueuedDatagram {
  sourceAddress: string;
  sourcePort: number;
  data: Uint8Array;
}

interface PendingUdpRecv {
  maxLen: number;
  resolve: (result: NetworkUdpRecvResult) => void;
  reject: (error: unknown) => void;
}

interface UdpSocketState {
  socket: DgramSocket;
  family: 4 | 6;
  v6only: boolean;
  queue: QueuedDatagram[];
  queuedBytes: number;
  pendingRecv: PendingUdpRecv | null;
  closed: boolean;
}

interface PendingUdpOpen {
  token: object;
  cancelled: boolean;
  cancel: () => void;
}

const MAX_UDP_QUEUE_PACKETS = 64;
const MAX_UDP_QUEUE_BYTES = 256 * 1024;
const UDP_MAX_PAYLOAD_V4 = 65_507;
const UDP_MAX_PAYLOAD_V6 = 65_527;

function udpMaxPayload(family: 4 | 6): number {
  return family === 4 ? UDP_MAX_PAYLOAD_V4 : UDP_MAX_PAYLOAD_V6;
}

/**
 * Promise-based UDP datagram transport backed by `node:dgram`.
 *
 * Each kernel UDP socket id maps to one nonblocking host datagram socket bound
 * to a wildcard ephemeral port (`0.0.0.0` or `::`, honoring `ipv6Only`). A
 * persistent message listener feeds a bounded queue so datagrams are never
 * dropped merely because no receive promise was attached at delivery time.
 * Outbound destinations and inbound sources are checked against the
 * transport's own literal allowlist (default deny); disallowed sources are
 * dropped. `dispose()`/`closeAll()` release every host socket.
 */
export class UdpTransport implements DatagramTransport {
  readonly #allowed: Set<string>;
  readonly #sockets = new Map<number, UdpSocketState>();
  readonly #pendingOpens = new Map<number, PendingUdpOpen>();

  constructor(options: UdpTransportOptions = {}) {
    this.#allowed = buildAllowedSet(options.allowed ?? []);
  }

  /** Number of currently tracked guest UDP sockets (diagnostics/tests). */
  get openSockets(): number {
    return this.#sockets.size;
  }

  #closeSocketQuietly(socket: DgramSocket): void {
    try {
      socket.close();
    } catch {
      // Socket already closed or never bound.
    }
  }

  #cancelPendingOpen(socketId: number): void {
    const pending = this.#pendingOpens.get(socketId);
    if (pending === undefined) return;
    this.#pendingOpens.delete(socketId);
    pending.cancel();
  }

  #closeState(socketId: number, state: UdpSocketState): void {
    if (this.#sockets.get(socketId) === state) {
      this.#sockets.delete(socketId);
    }
    if (state.closed) return;
    state.closed = true;
    const pending = state.pendingRecv;
    state.pendingRecv = null;
    state.queue.length = 0;
    state.queuedBytes = 0;
    this.#closeSocketQuietly(state.socket);
    if (pending !== null) {
      pending.reject(transportError("ENOTCONN", "UDP socket closed"));
    }
  }

  #deliverMessage(state: UdpSocketState, msg: Uint8Array, rinfo: RemoteInfo): void {
    if (state.closed) return;
    const parsed = parseIpLiteral(rinfo.address);
    if (parsed === null) return;
    if (state.family === 4 && parsed.family !== 4) return;
    if (state.family === 6 && state.v6only && parsed.family !== 6) return;
    const violation = remoteEndpointViolation(parsed.family, parsed.bytes, rinfo.port);
    if (violation !== null) return;
    const sourceAddress = formatIpAddress(parsed.family, parsed.bytes);
    const key = endpointKey(sourceAddress, rinfo.port);
    if (!this.#allowed.has(key)) return;
    const data = new Uint8Array(msg);
    if (state.pendingRecv !== null) {
      const pending = state.pendingRecv;
      state.pendingRecv = null;
      const take = Math.min(pending.maxLen, data.length);
      pending.resolve({
        sourceAddress,
        sourcePort: rinfo.port,
        data: data.slice(0, take),
      });
      return;
    }
    if (
      state.queue.length >= MAX_UDP_QUEUE_PACKETS ||
      state.queuedBytes + data.length > MAX_UDP_QUEUE_BYTES
    ) {
      return;
    }
    state.queue.push({ sourceAddress, sourcePort: rinfo.port, data });
    state.queuedBytes += data.length;
  }

  async open(request: NetworkUdpOpenRequest): Promise<NetworkUdpOpenResult> {
    if (request.family !== 4 && request.family !== 6) {
      throw transportError("EINVAL", "invalid UDP address family");
    }
    if (request.family === 4 && request.v6only) {
      throw transportError("EINVAL", "IPv4 UDP socket cannot be IPv6-only");
    }
    // A duplicate/open-while-pending replaces any previous socket or in-flight
    // bind for this kernel socket id; the older open rejects cleanly.
    this.#cancelPendingOpen(request.socketId);
    const old = this.#sockets.get(request.socketId);
    if (old !== undefined) this.#closeState(request.socketId, old);
    const socket =
      request.family === 6
        ? createSocket({ type: "udp6", ipv6Only: request.v6only })
        : createSocket({ type: "udp4" });
    const state: UdpSocketState = {
      socket,
      family: request.family,
      v6only: request.v6only,
      queue: [],
      queuedBytes: 0,
      pendingRecv: null,
      closed: false,
    };
    // Keep permanent listeners so idle socket errors cannot become uncaught
    // EventEmitter errors between operations.
    socket.on("error", () => {});
    socket.on("message", (msg, rinfo) => this.#deliverMessage(state, msg, rinfo));

    let settled = false;
    let resolveBind!: () => void;
    let rejectBind!: (error: unknown) => void;
    const bindPromise = new Promise<void>((resolve, reject) => {
      resolveBind = resolve;
      rejectBind = reject;
    });
    const token = {};
    let cleanupBind = (): void => {};
    const pending: PendingUdpOpen = {
      token,
      cancelled: false,
      cancel: () => {
        pending.cancelled = true;
        state.closed = true;
        if (this.#pendingOpens.get(request.socketId)?.token === token) {
          this.#pendingOpens.delete(request.socketId);
        }
        // If close() throws because bind is still in progress, the listening
        // handler below closes the socket once it becomes bound.
        this.#closeSocketQuietly(socket);
        if (!settled) {
          settled = true;
          rejectBind(transportError("ENOTCONN", "UDP socket closed"));
        }
      },
    };
    const onError = (error: Error): void => {
      cleanupBind();
      if (settled) {
        this.#closeSocketQuietly(socket);
        return;
      }
      settled = true;
      rejectBind(error);
    };
    const onListening = (): void => {
      cleanupBind();
      if (pending.cancelled || state.closed) {
        this.#closeSocketQuietly(socket);
        if (!settled) {
          settled = true;
          rejectBind(transportError("ENOTCONN", "UDP socket closed"));
        }
        return;
      }
      if (!settled) {
        settled = true;
        resolveBind();
      }
    };
    cleanupBind = (): void => {
      socket.off("error", onError);
      socket.off("listening", onListening);
    };
    this.#pendingOpens.set(request.socketId, pending);
    socket.once("error", onError);
    socket.once("listening", onListening);
    try {
      socket.bind({
        port: 0,
        address: request.family === 4 ? "0.0.0.0" : "::",
      });
    } catch (error) {
      onError(error as Error);
    }
    try {
      await bindPromise;
      if (
        pending.cancelled ||
        state.closed ||
        this.#pendingOpens.get(request.socketId)?.token !== token
      ) {
        throw transportError("ENOTCONN", "UDP socket closed");
      }
      const address = socket.address();
      if (typeof address === "string") {
        throw transportError("EIO", "missing local address after UDP bind");
      }
      const parsed = parseIpLiteral(address.address);
      if (parsed === null || parsed.family !== request.family) {
        throw transportError("EIO", "invalid local address after UDP bind");
      }
      validatePort(address.port, "local UDP port");
      const violation = udpLocalEndpointViolation(
        parsed.family,
        parsed.bytes,
        address.port,
      );
      if (violation !== null) {
        throw transportError("EIO", `invalid local UDP endpoint: ${violation}`);
      }
      const replaced = this.#sockets.get(request.socketId);
      if (replaced !== undefined) this.#closeState(request.socketId, replaced);
      if (this.#pendingOpens.get(request.socketId)?.token === token) {
        this.#pendingOpens.delete(request.socketId);
      }
      this.#sockets.set(request.socketId, state);
      return {
        localAddress: formatIpAddress(parsed.family, parsed.bytes),
        localPort: address.port,
      };
    } catch (error) {
      state.closed = true;
      if (this.#pendingOpens.get(request.socketId)?.token === token) {
        this.#pendingOpens.delete(request.socketId);
      }
      // When cancelled while binding, keep the once listeners attached so the
      // socket is closed if/when the asynchronous bind completes.
      if (!pending.cancelled) cleanupBind();
      this.#closeSocketQuietly(socket);
      throw error;
    }
  }

  async send(request: NetworkUdpSendRequest): Promise<void> {
    if (request.family !== 4 && request.family !== 6) {
      throw transportError("EINVAL", "invalid UDP address family");
    }
    const parsed = parseIpLiteral(request.address);
    if (parsed === null || parsed.family !== request.family) {
      throw transportError("EINVAL", "UDP send request address/family mismatch");
    }
    validatePort(request.port, "UDP send port");
    const violation = remoteEndpointViolation(parsed.family, parsed.bytes, request.port);
    if (violation !== null) {
      throw transportError("EACCES", `invalid UDP send destination: ${violation}`);
    }
    const canonicalAddress = formatIpAddress(parsed.family, parsed.bytes);
    if (!this.#allowed.has(endpointKey(canonicalAddress, request.port))) {
      throw transportError("EACCES", "destination is not in transport allowlist");
    }
    if (request.data.length > udpMaxPayload(parsed.family)) {
      throw transportError("EMSGSIZE", "UDP payload exceeds protocol maximum");
    }
    const state = this.#sockets.get(request.socketId);
    if (state === undefined || state.closed) {
      throw transportError("ENOTCONN", `unknown UDP socket ${request.socketId}`);
    }
    let destination = canonicalAddress;
    if (state.family === 4) {
      if (parsed.family !== 4) {
        throw transportError("ENETUNREACH", "IPv6 destination on IPv4 UDP socket");
      }
    } else if (parsed.family === 4) {
      if (state.v6only) {
        throw transportError("ENETUNREACH", "IPv4 destination on IPv6-only UDP socket");
      }
      // Bun/node reject dotted IPv4 on udp6 sockets; send to the mapped form.
      destination = `::ffff:${canonicalAddress}`;
    }
    await new Promise<void>((resolve, reject) => {
      try {
        state.socket.send(request.data, request.port, destination, (error) => {
          if (error !== null && error !== undefined) reject(error);
          else resolve();
        });
      } catch (error) {
        reject(error);
      }
    });
  }

  recv(request: NetworkUdpRecvRequest): Promise<NetworkUdpRecvResult> {
    try {
      if (
        !Number.isInteger(request.maxLen) ||
        request.maxLen < 1 ||
        request.maxLen > 64 * 1024
      ) {
        throw transportError("EINVAL", "invalid UDP recv maxLen");
      }
      const state = this.#sockets.get(request.socketId);
      if (state === undefined || state.closed) {
        throw transportError("ENOTCONN", `unknown UDP socket ${request.socketId}`);
      }
      if (state.pendingRecv !== null) {
        throw transportError("EIO", "UDP recv already pending");
      }
      const queued = state.queue.shift();
      if (queued !== undefined) {
        state.queuedBytes -= queued.data.length;
        const take = Math.min(request.maxLen, queued.data.length);
        return Promise.resolve({
          sourceAddress: queued.sourceAddress,
          sourcePort: queued.sourcePort,
          data: queued.data.slice(0, take),
        });
      }
      return new Promise<NetworkUdpRecvResult>((resolve, reject) => {
        state.pendingRecv = { maxLen: request.maxLen, resolve, reject };
      });
    } catch (error) {
      return Promise.reject(error);
    }
  }

  close(request: NetworkUdpCloseRequest): Promise<void> {
    this.#cancelPendingOpen(request.socketId);
    const state = this.#sockets.get(request.socketId);
    if (state !== undefined) this.#closeState(request.socketId, state);
    return Promise.resolve();
  }

  /** Close every tracked host UDP socket and cancel pending opens. */
  closeAll(): void {
    for (const socketId of Array.from(this.#pendingOpens.keys())) {
      this.#cancelPendingOpen(socketId);
    }
    for (const [socketId, state] of Array.from(this.#sockets.entries())) {
      this.#closeState(socketId, state);
    }
    this.#sockets.clear();
  }

  /** Alias for {@link closeAll} used by the optional transport dispose hook. */
  dispose(): void {
    this.closeAll();
  }
}

/** Re-export the network protocols/types from the optional Node subpath. */
export {
  encodeNetworkCompletion,
  encodeUtf8,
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
  NetworkAllowEntry,
  NetworkCompletion,
  NetworkConnectRequest,
  NetworkConnectResult,
  NetworkRecvRequest,
  NetworkRecvResult,
  NetworkRequest,
  NetworkSendRequest,
  NetworkShutdownWriteRequest,
  NetworkCloseRequest,
  NetworkTransport,
  NetworkUdpCloseRequest,
  NetworkUdpOpenRequest,
  NetworkUdpOpenResult,
  NetworkUdpRecvRequest,
  NetworkUdpRecvResult,
  NetworkUdpSendRequest,
} from "./network-types";
