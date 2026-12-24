// Built-in Node/Bun TCP transport for the Dinoe TypeScript SDK.
//
// This subpath (`@mavec/dinoe/network`) is the only SDK module that imports
// Node networking APIs. Browser hosts can implement NetworkTransport with any
// transport they choose (or keep the default-deny policy).

import { Socket } from "node:net";

import {
  encodeUtf8,
  formatIpAddress,
  parseIpLiteral,
  remoteEndpointViolation,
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
} from "./network-types";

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
    throw new Error(`${label} must be an integer between 1 and 65535`);
  }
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
    this.#allowed = new Set();
    for (const raw of options.allowed ?? []) {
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
      this.#allowed.add(endpointKey(entry.host, entry.port));
    }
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

/** Re-export the network protocols/types from the optional Node subpath. */
export {
  encodeNetworkCompletion,
  encodeUtf8,
  formatIpAddress,
  localEndpointViolation,
  parseIpLiteral,
  parseNetworkRequests,
  remoteEndpointViolation,
} from "./network-types";
export type {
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
} from "./network-types";
