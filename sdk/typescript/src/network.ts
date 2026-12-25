// Built-in Node/Bun TCP transport for the Dinoe TypeScript SDK.
//
// This subpath (`@mavec/dinoe/network`) is the only SDK module that imports
// Node networking APIs. Browser hosts can implement NetworkTransport with any
// transport they choose (or keep the default-deny policy).

import { Socket, createServer, type Server } from "node:net";
import { createSocket, type RemoteInfo, type Socket as DgramSocket } from "node:dgram";

import {
  encodeUtf8,
  formatIpAddress,
  parseIpLiteral,
  remoteEndpointViolation,
  udpLocalEndpointViolation,
  type DatagramTransport,
  type NetErrorCode,
  type NetworkAcceptRequest,
  type NetworkAcceptResult,
  type NetworkAllowEntry,
  type NetworkConnectRequest,
  type NetworkConnectResult,
  type NetworkListenRequest,
  type NetworkRecvRequest,
  type NetworkRecvResult,
  type NetworkSendRequest,
  type NetworkShutdownWriteRequest,
  type NetworkCloseRequest,
  type NetworkTransport,
  type NetworkUdpBindRequest,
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
   * depth alongside the kernel policy, which is authoritative). Used for
   * outbound destinations and accepted datagram sources of non-inbound client
   * sockets; explicit UDP server binds accept any valid canonical remote
   * source and authorize replies through bounded learned peers. Default deny.
   */
  allowed?: readonly (NetworkAllowEntry | string)[];
  /**
   * Exact concrete literal local endpoints allowed for explicit UDP server
   * binds. Default deny; wildcard/port-0/link-local/multicast/broadcast
   * entries are rejected, and IPv4-mapped IPv6 entries canonicalize to IPv4
   * (matching the kernel policy). Explicit bind requests carrying a mapped
   * IPv6 literal are rejected as noncanonical.
   */
  allowedInbound?: readonly (NetworkAllowEntry | string)[];
}

/** Options for the built-in Node/Bun TCP transport. */
export interface TcpTransportOptions {
  /**
   * Exact literal destinations allowed by the host transport (defense in
   * depth alongside the kernel policy, which is authoritative). Entries are
   * `{host, port}` objects or `"IP:PORT"` / `"[IPv6]:PORT"` strings.
   */
  allowed?: readonly (NetworkAllowEntry | string)[];
  /**
   * Exact literal concrete local endpoints allowed for TCP inbound listeners.
   * Default deny; wildcard/port-0 entries are rejected, and IPv4-mapped IPv6
   * entries canonicalize to IPv4 (matching the kernel policy).
   */
  allowedInbound?: readonly (NetworkAllowEntry | string)[];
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

function isMappedIpv6(bytes: Uint8Array): boolean {
  if (bytes.length !== 16) return false;
  for (let i = 0; i < 10; i++) {
    if (bytes[i] !== 0) return false;
  }
  return bytes[10] === 0xff && bytes[11] === 0xff;
}

interface PendingTcpAccept {
  request: NetworkAcceptRequest;
  resolve: (result: NetworkAcceptResult) => void;
  reject: (error: unknown) => void;
}

interface PendingTcpListen {
  cancelled: boolean;
  cancel: (error: unknown) => void;
}

interface QueuedTcpConnection {
  socket: Socket;
  localAddress: string;
  localPort: number;
  peerAddress: string;
  peerPort: number;
}

interface TcpListenerState {
  server: Server;
  family: 4 | 6;
  address: string;
  port: number;
  backlog: number;
  nodelay: boolean;
  keepalive: boolean;
  capacity: number;
  queue: QueuedTcpConnection[];
  pendingAccept: PendingTcpAccept | null;
  pendingListen: PendingTcpListen | null;
  closed: boolean;
}

const MAX_LISTEN_BACKLOG = 127;

/**
 * Promise-based TCP client and listener transport backed by `node:net`.
 *
 * One socket is kept per kernel socket id; accepted sockets are inserted into
 * the same map so existing send/recv/shutdown/close methods serve them. All
 * destinations are literal IP addresses (never hostnames/DNS). The transport
 * is intentionally default deny when `allowed`/`allowedInbound` are omitted.
 */
export class TcpTransport implements NetworkTransport {
  readonly #allowed: Set<string>;
  readonly #inboundAllowed: Set<string>;
  readonly #connectTimeoutMs: number;
  readonly #sockets = new Map<number, Socket>();
  readonly #listeners = new Map<number, TcpListenerState>();
  readonly #pendingRecvs = new Set<number>();

  constructor(options: TcpTransportOptions = {}) {
    const timeout = options.connectTimeoutMs ?? 10_000;
    if (!Number.isInteger(timeout) || timeout < 1 || timeout > 300_000) {
      throw new Error("connectTimeoutMs must be an integer between 1 and 300000");
    }
    this.#connectTimeoutMs = timeout;
    this.#allowed = buildAllowedSet(options.allowed ?? []);
    this.#inboundAllowed = buildAllowedSet(options.allowedInbound ?? []);
  }

  /** Number of currently tracked guest sockets (diagnostics/tests). */
  get openSockets(): number {
    return this.#sockets.size;
  }

  /** Number of currently tracked guest listeners (diagnostics/tests). */
  get openListeners(): number {
    return this.#listeners.size;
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

  #socketIdInUse(socketId: number): boolean {
    if (this.#sockets.has(socketId) || this.#listeners.has(socketId)) return true;
    for (const listener of this.#listeners.values()) {
      if (listener.pendingAccept?.request.acceptedSocketId === socketId) return true;
    }
    return false;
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
    // Duplicate live socket ids are not generated by one kernel; fail closed
    // instead of replacing host state that may belong to another sandbox.
    if (this.#socketIdInUse(request.socketId)) {
      return Promise.reject(
        transportError("EIO", `socket ${request.socketId} is already in use`),
      );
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

  listen(request: NetworkListenRequest): Promise<void> {
    let host: string;
    let key: string;
    try {
      if (
        request.family !== 4 &&
        request.family !== 6
      ) {
        throw transportError("EINVAL", "listen request has invalid family");
      }
      const parsed = parseIpLiteral(request.address);
      if (parsed === null || parsed.family !== request.family) {
        throw transportError("EINVAL", "listen request address/family mismatch");
      }
      if (
        (parsed.family === 4 && request.address.includes(":")) ||
        (parsed.family === 6 && isMappedIpv6(parsed.bytes))
      ) {
        throw transportError("EACCES", "mapped IPv6 listen endpoint is not allowed");
      }
      validatePort(request.port, "listen port");
      const violation = remoteEndpointViolation(
        parsed.family,
        parsed.bytes,
        request.port,
      );
      if (violation !== null) {
        throw transportError("EACCES", `invalid listen endpoint: ${violation}`);
      }
      if (
        !Number.isInteger(request.backlog) ||
        request.backlog < 0 ||
        request.backlog > MAX_LISTEN_BACKLOG
      ) {
        throw transportError("EINVAL", "listen backlog must be an integer between 0 and 127");
      }
      if (
        typeof request.nodelay !== "boolean" ||
        typeof request.keepalive !== "boolean" ||
        typeof request.reuseaddr !== "boolean"
      ) {
        throw transportError("EINVAL", "listen request has invalid option flags");
      }
      host = formatIpAddress(parsed.family, parsed.bytes);
      key = endpointKey(host, request.port);
    } catch (error) {
      return Promise.reject(error);
    }
    if (!this.#inboundAllowed.has(key)) {
      return Promise.reject(
        transportError("EACCES", "listener endpoint is not in transport allowlist"),
      );
    }
    if (this.#socketIdInUse(request.socketId)) {
      return Promise.reject(
        transportError("EIO", `socket ${request.socketId} is already in use`),
      );
    }
    const server = createServer({ allowHalfOpen: true });
    // Keep a permanent error listener so post-listen resets cannot become
    // uncaught EventEmitter errors; per-request listeners still observe them.
    server.on("error", () => {});
    const state: TcpListenerState = {
      server,
      family: request.family,
      address: host,
      port: request.port,
      backlog: request.backlog,
      nodelay: request.nodelay,
      keepalive: request.keepalive,
      capacity: request.backlog + 1,
      queue: [],
      pendingAccept: null,
      pendingListen: null,
      closed: false,
    };
    this.#listeners.set(request.socketId, state);
    return new Promise<void>((resolve, reject) => {
      let settled = false;
      let pending: PendingTcpListen;
      let cleanup = (): void => {};
      const fail = (error: unknown): void => {
        if (settled) return;
        settled = true;
        cleanup();
        if (state.pendingListen === pending) state.pendingListen = null;
        reject(error);
      };
      const onError = (error: unknown): void => {
        if (settled) return;
        if (this.#listeners.get(request.socketId) === state) {
          this.#listeners.delete(request.socketId);
        }
        state.closed = true;
        try {
          server.close();
        } catch {
          // Not listening yet.
        }
        fail(error);
      };
      const onListening = (): void => {
        if (settled) return;
        if (pending.cancelled || state.closed) {
          try {
            server.close();
          } catch {
            // Already closed.
          }
          fail(transportError("ENOTCONN", "listener closed"));
          return;
        }
        const addr = server.address();
        const matches =
          addr !== null &&
          typeof addr === "object" &&
          addr.address === host &&
          addr.port === request.port &&
          ((request.family === 4 && addr.family === "IPv4") ||
            (request.family === 6 && addr.family === "IPv6"));
        if (!matches) {
          if (this.#listeners.get(request.socketId) === state) {
            this.#listeners.delete(request.socketId);
          }
          state.closed = true;
          try {
            server.close();
          } catch {
            // Already closed.
          }
          fail(transportError("EIO", "listener address mismatch"));
          return;
        }
        cleanup();
        if (state.pendingListen === pending) state.pendingListen = null;
        settled = true;
        resolve();
      };
      cleanup = (): void => {
        server.off("listening", onListening);
        server.off("error", onError);
      };
      pending = { cancelled: false, cancel: fail };
      state.pendingListen = pending;
      server.on("connection", (socket) => this.#handleConnection(state, socket));
      server.once("listening", onListening);
      server.once("error", onError);
      const options = {
        host,
        port: request.port,
        backlog: request.backlog,
        exclusive: true,
        ipv6Only: request.family === 6,
      };
      try {
        // host is a validated literal IP; Node does not perform DNS lookup.
        server.listen(options);
      } catch (error) {
        onError(error);
      }
    });
  }

  accept(request: NetworkAcceptRequest): Promise<NetworkAcceptResult> {
    let state: TcpListenerState;
    try {
      if (
        !Number.isSafeInteger(request.socketId) ||
        !Number.isSafeInteger(request.acceptedSocketId) ||
        request.socketId <= 0 ||
        request.acceptedSocketId <= 0 ||
        request.acceptedSocketId === request.socketId
      ) {
        throw transportError("EINVAL", "invalid accept request ids");
      }
      const found = this.#listeners.get(request.socketId);
      if (found === undefined || found.closed) {
        throw transportError("ENOTCONN", `unknown listener ${request.socketId}`);
      }
      if (found.pendingAccept !== null) {
        throw transportError("EIO", `listener ${request.socketId} already has a pending accept`);
      }
      if (this.#socketIdInUse(request.acceptedSocketId)) {
        throw transportError(
          "EIO",
          `accepted socket id ${request.acceptedSocketId} is already in use`,
        );
      }
      state = found;
    } catch (error) {
      return Promise.reject(error);
    }
    return new Promise<NetworkAcceptResult>((resolve, reject) => {
      const pending: PendingTcpAccept = { request, resolve, reject };
      const queued = state.queue.shift();
      if (queued !== undefined) {
        this.#resolveAccept(state, pending, queued);
      } else {
        state.pendingAccept = pending;
      }
    });
  }

  #handleConnection(state: TcpListenerState, socket: Socket): void {
    socket.on("error", () => {});
    if (state.closed) {
      socket.destroy();
      return;
    }
    if (state.nodelay) socket.setNoDelay(true);
    if (state.keepalive) socket.setKeepAlive(true);
    // Snapshot endpoints while the accepted socket is alive: Bun clears
    // localAddress/remoteAddress after the peer closes, and that must not turn
    // a queued (already-connected) guest accept into an EIO.
    const captured = this.#captureConnection(state, socket);
    if (captured instanceof Error) {
      socket.destroy();
      if (state.pendingAccept !== null) {
        const pending = state.pendingAccept;
        state.pendingAccept = null;
        pending.reject(captured);
      }
      return;
    }
    if (state.pendingAccept !== null) {
      const pending = state.pendingAccept;
      state.pendingAccept = null;
      this.#resolveAccept(state, pending, captured);
      return;
    }
    if (state.queue.length < state.capacity) {
      state.queue.push(captured);
    } else {
      socket.destroy();
    }
  }

  #captureConnection(
    state: TcpListenerState,
    socket: Socket,
  ): QueuedTcpConnection | Error {
    const localAddress = socket.localAddress;
    const localPort = socket.localPort;
    const peerAddress = socket.remoteAddress;
    const peerPort = socket.remotePort;
    if (
      localAddress === undefined ||
      localAddress === "" ||
      peerAddress === undefined ||
      peerAddress === "" ||
      localPort === undefined ||
      peerPort === undefined
    ) {
      return transportError("EIO", "accepted socket missing endpoints");
    }
    try {
      const localParsed = parseIpLiteral(localAddress);
      const peerParsed = parseIpLiteral(peerAddress);
      if (
        localParsed === null ||
        peerParsed === null ||
        localParsed.family !== state.family ||
        peerParsed.family !== state.family
      ) {
        throw transportError("EIO", "accepted socket family mismatch");
      }
      if (isMappedIpv6(localParsed.bytes) || isMappedIpv6(peerParsed.bytes)) {
        throw transportError("EIO", "accepted socket has mapped IPv6 endpoint");
      }
      validatePort(localPort, "accepted local port");
      validatePort(peerPort, "accepted peer port");
      const localViolation = remoteEndpointViolation(
        localParsed.family,
        localParsed.bytes,
        localPort,
      );
      const peerViolation = remoteEndpointViolation(
        peerParsed.family,
        peerParsed.bytes,
        peerPort,
      );
      if (localViolation !== null || peerViolation !== null) {
        throw transportError("EIO", "accepted socket has invalid endpoint");
      }
      if (
        endpointKey(localAddress, localPort) !== endpointKey(state.address, state.port)
      ) {
        throw transportError("EIO", "accepted socket local endpoint mismatch");
      }
      return {
        socket,
        localAddress: formatIpAddress(localParsed.family, localParsed.bytes),
        localPort,
        peerAddress: formatIpAddress(peerParsed.family, peerParsed.bytes),
        peerPort,
      };
    } catch (error) {
      return error instanceof Error
        ? error
        : transportError("EIO", "accepted socket has invalid endpoint");
    }
  }

  #resolveAccept(
    state: TcpListenerState,
    pending: PendingTcpAccept,
    queued: QueuedTcpConnection,
  ): void {
    if (state.closed) {
      queued.socket.destroy();
      pending.reject(transportError("ENOTCONN", "listener closed"));
      return;
    }
    if (
      this.#sockets.has(pending.request.acceptedSocketId) ||
      this.#listeners.has(pending.request.acceptedSocketId)
    ) {
      queued.socket.destroy();
      pending.reject(
        transportError(
          "EIO",
          `accepted socket id ${pending.request.acceptedSocketId} is already in use`,
        ),
      );
      return;
    }
    this.#sockets.set(pending.request.acceptedSocketId, queued.socket);
    pending.resolve({
      localAddress: queued.localAddress,
      localPort: queued.localPort,
      peerAddress: queued.peerAddress,
      peerPort: queued.peerPort,
    });
  }

  #closeListenerState(state: TcpListenerState, error: unknown): void {
    if (state.closed) return;
    state.closed = true;
    if (state.pendingListen !== null) {
      const pending = state.pendingListen;
      state.pendingListen = null;
      pending.cancelled = true;
      pending.cancel(error);
      // If the stale listen completes binding later, close it immediately.
      state.server.once("listening", () => {
        try {
          state.server.close();
        } catch {
          // Already closed.
        }
      });
    }
    if (state.pendingAccept !== null) {
      const pending = state.pendingAccept;
      state.pendingAccept = null;
      pending.reject(error);
    }
    for (const queued of state.queue) {
      queued.socket.destroy();
    }
    state.queue.length = 0;
    try {
      state.server.close();
    } catch {
      // Not listening yet; a pending listen handler will close it.
    }
  }

  #dropListener(socketId: number, error: unknown): boolean {
    const state = this.#listeners.get(socketId);
    if (state === undefined) return false;
    this.#listeners.delete(socketId);
    this.#closeListenerState(state, error);
    return true;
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
      if (this.#pendingRecvs.has(request.socketId)) {
        throw transportError("EIO", "TCP recv already pending for socket");
      }
    } catch (error) {
      return Promise.reject(error);
    }
    this.#pendingRecvs.add(request.socketId);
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
        this.#pendingRecvs.delete(request.socketId);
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
    if (
      this.#dropListener(
        request.socketId,
        transportError("ENOTCONN", "listener closed"),
      )
    ) {
      return Promise.resolve();
    }
    const socket = this.#sockets.get(request.socketId);
    if (socket !== undefined) {
      this.#sockets.delete(request.socketId);
      socket.destroy();
    } else {
      for (const state of this.#listeners.values()) {
        if (state.pendingAccept?.request.acceptedSocketId === request.socketId) {
          const pending = state.pendingAccept;
          state.pendingAccept = null;
          pending.reject(transportError("ENOTCONN", "accepted child closed"));
        }
      }
    }
    return Promise.resolve();
  }

  /**
   * Destroy every host socket and listener still tracked by this transport.
   * Call this after an abandoned/resumable run (for example a `step_limit`
   * result) or whenever a sandbox is closed while live network state remains.
   */
  closeAll(): void {
    for (const listenerId of Array.from(this.#listeners.keys())) {
      this.#dropListener(
        listenerId,
        transportError("ENOTCONN", "transport disposed"),
      );
    }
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
  inbound: boolean;
  boundKey: string | null;
  learnedPeers: string[];
  queue: QueuedDatagram[];
  queuedBytes: number;
  pendingRecv: PendingUdpRecv | null;
  closed: boolean;
}

interface PendingUdpSetup {
  token: object;
  cancelled: boolean;
  cancel: () => void;
  /** Exact concrete bind key while an explicit bind is in flight. */
  boundKey: string | null;
}

const MAX_UDP_QUEUE_PACKETS = 64;
const MAX_UDP_QUEUE_BYTES = 256 * 1024;
const HOST_UDP_MAX_LEARNED_PEERS = 128;
const UDP_MAX_PAYLOAD_V4 = 65_507;
const UDP_MAX_PAYLOAD_V6 = 65_527;

function udpMaxPayload(family: 4 | 6): number {
  return family === 4 ? UDP_MAX_PAYLOAD_V4 : UDP_MAX_PAYLOAD_V6;
}

/**
 * Promise-based UDP datagram transport backed by `node:dgram`.
 *
 * Outbound sockets (`open`) bind a wildcard ephemeral port (`0.0.0.0` or `::`,
 * honoring `ipv6Only`); explicit server sockets (`bind`) bind one exact
 * concrete literal endpoint listed in `allowedInbound` and force IPv6-only for
 * IPv6. Host binds never enable address reuse. A persistent message listener
 * feeds a bounded queue so datagrams are never dropped merely because no
 * receive promise was attached at delivery time.
 *
 * Outbound destinations and inbound sources of client sockets are checked
 * against the transport's literal allowlist (default deny). Explicit server
 * sockets accept any valid canonical remote source and may reply only to
 * outbound-policy destinations or learned peers (bounded FIFO of 128).
 * `dispose()`/`closeAll()` release every host socket and cancel pending setup.
 */
export class UdpTransport implements DatagramTransport {
  readonly #allowed: Set<string>;
  readonly #inboundAllowed: Set<string>;
  readonly #sockets = new Map<number, UdpSocketState>();
  readonly #pendingSetups = new Map<number, PendingUdpSetup>();

  constructor(options: UdpTransportOptions = {}) {
    this.#allowed = buildAllowedSet(options.allowed ?? []);
    this.#inboundAllowed = buildAllowedSet(options.allowedInbound ?? []);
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

  #cancelPendingSetup(socketId: number): void {
    const pending = this.#pendingSetups.get(socketId);
    if (pending === undefined) return;
    this.#pendingSetups.delete(socketId);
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
    state.learnedPeers.length = 0;
    this.#closeSocketQuietly(state.socket);
    if (pending !== null) {
      pending.reject(transportError("ENOTCONN", "UDP socket closed"));
    }
  }

  #learnPeer(state: UdpSocketState, key: string): void {
    if (!state.inbound || state.learnedPeers.includes(key)) return;
    if (state.learnedPeers.length >= HOST_UDP_MAX_LEARNED_PEERS) {
      state.learnedPeers.shift();
    }
    state.learnedPeers.push(key);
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
    if (!state.inbound && !this.#allowed.has(key)) return;
    const data = new Uint8Array(msg);
    if (state.pendingRecv !== null) {
      this.#learnPeer(state, key);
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
      // Dropped at the bounded host queue: do not learn an evicted/dropped
      // source that the kernel never observed.
      return;
    }
    this.#learnPeer(state, key);
    state.queue.push({ sourceAddress, sourcePort: rinfo.port, data });
    state.queuedBytes += data.length;
  }

  #createState(
    family: 4 | 6,
    v6only: boolean,
    inbound: boolean,
    boundKey: string | null,
  ): UdpSocketState {
    // Never pass reuseAddr/SO_REUSEADDR: UDP reuse would permit live port
    // sharing (even with exclusive), violating deterministic EADDRINUSE.
    const socket =
      family === 6
        ? createSocket({ type: "udp6", ipv6Only: v6only })
        : createSocket({ type: "udp4" });
    const state: UdpSocketState = {
      socket,
      family,
      v6only,
      inbound,
      boundKey,
      learnedPeers: [],
      queue: [],
      queuedBytes: 0,
      pendingRecv: null,
      closed: false,
    };
    // Keep permanent listeners so idle socket errors cannot become uncaught
    // EventEmitter errors between operations.
    socket.on("error", () => {});
    socket.on("message", (msg, rinfo) => this.#deliverMessage(state, msg, rinfo));
    return state;
  }

  async #startSocket(
    socketId: number,
    family: 4 | 6,
    v6only: boolean,
    inbound: boolean,
    bindAddress: string,
    bindPort: number,
    boundKey: string | null,
  ): Promise<NetworkUdpOpenResult> {
    // Duplicate live socket ids are not generated by one kernel; fail closed
    // instead of closing host state that may belong to another sandbox.
    if (this.#sockets.has(socketId) || this.#pendingSetups.has(socketId)) {
      throw transportError("EIO", `UDP socket ${socketId} is already in use`);
    }
    if (boundKey !== null) {
      for (const [otherId, other] of this.#sockets) {
        if (otherId !== socketId && other.inbound && other.boundKey === boundKey) {
          throw transportError("EADDRINUSE", "UDP endpoint is already bound");
        }
      }
      for (const other of this.#pendingSetups.values()) {
        if (other.boundKey === boundKey) {
          throw transportError("EADDRINUSE", "UDP endpoint is already binding");
        }
      }
    }
    const state = this.#createState(family, v6only, inbound, boundKey);
    const socket = state.socket;
    let settled = false;
    let resolveBind!: () => void;
    let rejectBind!: (error: unknown) => void;
    const bindPromise = new Promise<void>((resolve, reject) => {
      resolveBind = resolve;
      rejectBind = reject;
    });
    const token = {};
    let cleanupBind = (): void => {};
    const pending: PendingUdpSetup = {
      token,
      cancelled: false,
      cancel: () => {
        pending.cancelled = true;
        state.closed = true;
        if (this.#pendingSetups.get(socketId)?.token === token) {
          this.#pendingSetups.delete(socketId);
        }
        // If close() throws because bind is still in progress, the listening
        // handler below closes the socket once it becomes bound.
        this.#closeSocketQuietly(socket);
        if (!settled) {
          settled = true;
          rejectBind(transportError("ENOTCONN", "UDP socket closed"));
        }
      },
      boundKey,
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
    this.#pendingSetups.set(socketId, pending);
    socket.once("error", onError);
    socket.once("listening", onListening);
    try {
      socket.bind({ address: bindAddress, port: bindPort });
    } catch (error) {
      onError(error as Error);
    }
    try {
      await bindPromise;
      if (
        pending.cancelled ||
        state.closed ||
        this.#pendingSetups.get(socketId)?.token !== token
      ) {
        throw transportError("ENOTCONN", "UDP socket closed");
      }
      const address = socket.address();
      if (typeof address === "string") {
        throw transportError("EIO", "missing local address after UDP bind");
      }
      const parsed = parseIpLiteral(address.address);
      if (parsed === null || parsed.family !== family) {
        throw transportError("EIO", "invalid local address after UDP bind");
      }
      validatePort(address.port, "local UDP port");
      if (boundKey !== null) {
        if (endpointKey(formatIpAddress(parsed.family, parsed.bytes), address.port) !== boundKey) {
          throw transportError("EIO", "UDP bind endpoint mismatch");
        }
        for (const [otherId, other] of this.#sockets) {
          if (otherId !== socketId && other.inbound && other.boundKey === boundKey) {
            throw transportError("EADDRINUSE", "UDP endpoint is already bound");
          }
        }
      } else {
        const violation = udpLocalEndpointViolation(
          parsed.family,
          parsed.bytes,
          address.port,
        );
        if (violation !== null) {
          throw transportError("EIO", `invalid local UDP endpoint: ${violation}`);
        }
      }
      const replaced = this.#sockets.get(socketId);
      if (replaced !== undefined) this.#closeState(socketId, replaced);
      if (this.#pendingSetups.get(socketId)?.token === token) {
        this.#pendingSetups.delete(socketId);
      }
      this.#sockets.set(socketId, state);
      return {
        localAddress: formatIpAddress(parsed.family, parsed.bytes),
        localPort: address.port,
      };
    } catch (error) {
      state.closed = true;
      if (this.#pendingSetups.get(socketId)?.token === token) {
        this.#pendingSetups.delete(socketId);
      }
      // When cancelled while binding, keep the once listeners attached so the
      // socket is closed if/when the asynchronous bind completes.
      if (!pending.cancelled) cleanupBind();
      this.#closeSocketQuietly(socket);
      throw error;
    }
  }

  async open(request: NetworkUdpOpenRequest): Promise<NetworkUdpOpenResult> {
    if (request.family !== 4 && request.family !== 6) {
      throw transportError("EINVAL", "invalid UDP address family");
    }
    if (request.family === 4 && request.v6only) {
      throw transportError("EINVAL", "IPv4 UDP socket cannot be IPv6-only");
    }
    const bindAddress = request.family === 4 ? "0.0.0.0" : "::";
    return await this.#startSocket(
      request.socketId,
      request.family,
      request.v6only,
      false,
      bindAddress,
      0,
      null,
    );
  }

  bind(request: NetworkUdpBindRequest): Promise<void> {
    let host: string;
    let key: string;
    try {
      if (request.family !== 4 && request.family !== 6) {
        throw transportError("EINVAL", "invalid UDP bind address family");
      }
      const parsed = parseIpLiteral(request.address);
      if (parsed === null || parsed.family !== request.family) {
        throw transportError("EINVAL", "UDP bind request address/family mismatch");
      }
      if (
        (parsed.family === 4 && request.address.includes(":")) ||
        (parsed.family === 6 && isMappedIpv6(parsed.bytes))
      ) {
        throw transportError("EACCES", "mapped IPv6 UDP bind endpoint is not allowed");
      }
      validatePort(request.port, "UDP bind port");
      const violation = remoteEndpointViolation(parsed.family, parsed.bytes, request.port);
      if (violation !== null) {
        throw transportError("EACCES", `invalid UDP bind endpoint: ${violation}`);
      }
      host = formatIpAddress(parsed.family, parsed.bytes);
      key = endpointKey(host, request.port);
    } catch (error) {
      return Promise.reject(error);
    }
    if (!this.#inboundAllowed.has(key)) {
      return Promise.reject(
        transportError("EACCES", "UDP bind endpoint is not in transport allowlist"),
      );
    }
    // Explicit IPv6 server binds are always single-stack; IPv4 sockets use
    // the udp4 family. No reuse option is ever passed to the host socket.
    const v6only = request.family === 6;
    return this.#startSocket(
      request.socketId,
      request.family,
      v6only,
      true,
      host,
      request.port,
      key,
    ).then(() => undefined);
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
    if (request.data.length > udpMaxPayload(parsed.family)) {
      throw transportError("EMSGSIZE", "UDP payload exceeds protocol maximum");
    }
    const canonicalAddress = formatIpAddress(parsed.family, parsed.bytes);
    const key = endpointKey(canonicalAddress, request.port);
    const state = this.#sockets.get(request.socketId);
    if (state === undefined || state.closed) {
      throw transportError("ENOTCONN", `unknown UDP socket ${request.socketId}`);
    }
    const destinationAllowed =
      this.#allowed.has(key) ||
      (state.inbound && state.learnedPeers.includes(key));
    if (!destinationAllowed) {
      throw transportError("EACCES", "destination is not in transport allowlist");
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
    this.#cancelPendingSetup(request.socketId);
    const state = this.#sockets.get(request.socketId);
    if (state !== undefined) this.#closeState(request.socketId, state);
    return Promise.resolve();
  }

  /** Close every tracked host UDP socket and cancel pending setup. */
  closeAll(): void {
    for (const socketId of Array.from(this.#pendingSetups.keys())) {
      this.#cancelPendingSetup(socketId);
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
