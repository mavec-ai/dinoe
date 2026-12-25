import { describe, expect, test } from "bun:test";
import { Socket, createServer, type Server } from "node:net";
import { createSocket, type Socket as DgramSocket } from "node:dgram";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  DinoeError,
  Sandbox,
  encodeNetworkCompletion,
  formatIpAddress,
  parseIpLiteral,
  parseNetworkRequests,
  type DatagramTransport,
  type NetworkCompletion,
  type NetworkRequest,
  type NetworkTransport,
} from "../src/index";
import { TcpTransport, UdpTransport } from "../src/network";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = resolve(here, "../../../guest/fixtures");

async function fixture(name: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(resolve(fixtures, `${name}.elf`)));
}

function encodePendingConnect(
  family: 4 | 6,
  bytes: readonly number[],
  port: number,
  requestId = 1,
  socketId = 2,
): Uint8Array {
  const out: number[] = [1, 0, 0, 0, 1];
  for (const id of [requestId, socketId]) {
    let value = BigInt(id);
    for (let i = 0; i < 8; i++) {
      out.push(Number(value & 0xffn));
      value >>= 8n;
    }
  }
  out.push(family, ...bytes, port & 0xff, (port >>> 8) & 0xff, 0);
  return new Uint8Array(out);
}

async function closedLoopbackPort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("no port");
  const port = address.port;
  await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
  return port;
}

interface EchoServer {
  port: number;
  failures: string[];
  close: () => Promise<void>;
}

async function startEchoServer(): Promise<EchoServer> {
  const failures: string[] = [];
  let connectionIndex = 0;
  const sockets = new Set<Socket>();
  const handleConnection = (socket: Socket): void => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    const index = connectionIndex++;
    if (index === 0) {
      let buffer = Buffer.alloc(0);
      let sentPong = false;
      let gotHalf = false;
      socket.on("data", (chunk: Buffer) => {
        buffer = Buffer.concat([buffer, chunk]);
        if (!sentPong && buffer.length >= 4) {
          if (buffer.subarray(0, 4).toString() !== "ping") {
            failures.push("conn1 expected ping");
          }
          buffer = buffer.subarray(4);
          sentPong = true;
          socket.write("pongpeek");
        }
        if (sentPong && !gotHalf && buffer.length >= 4) {
          if (buffer.subarray(0, 4).toString() !== "half") {
            failures.push("conn1 expected half");
          }
          buffer = buffer.subarray(4);
          gotHalf = true;
          socket.write("bye");
        }
      });
      socket.on("end", () => {
        if (!sentPong || !gotHalf) failures.push("conn1 ended early");
        socket.end();
      });
    } else if (index === 1) {
      let sent = false;
      let buffer = Buffer.alloc(0);
      socket.on("data", (chunk: Buffer) => {
        buffer = Buffer.concat([buffer, chunk]);
        if (!sent && buffer.length >= 2) {
          if (buffer.subarray(0, 2).toString() !== "nb") {
            failures.push("conn2 expected nb");
          }
          sent = true;
          socket.write("nb");
        }
      });
      socket.on("end", () => socket.end());
    } else {
      failures.push(`unexpected connection ${index}`);
      socket.destroy();
    }
  };
  const server: Server = createServer({ allowHalfOpen: true }, handleConnection);
  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("no port");
  return {
    port: address.port,
    failures,
    close: async () => {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    },
  };
}

async function bindUdpSocket(socket: DgramSocket, address: string): Promise<number> {
  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error): void => {
      socket.off("listening", onListening);
      reject(error);
    };
    const onListening = (): void => {
      socket.off("error", onError);
      resolve();
    };
    socket.once("error", onError);
    socket.once("listening", onListening);
    socket.bind(0, address);
  });
  const addressInfo = socket.address();
  if (typeof addressInfo === "string") throw new Error("missing UDP port");
  return addressInfo.port;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe("network codec and address literals", () => {
  test("IP literal parsing, canonicalization and formatting", () => {
    expect(parseIpLiteral("127.0.0.1")).toEqual({
      family: 4,
      bytes: new Uint8Array([127, 0, 0, 1]),
    });
    expect(parseIpLiteral("::1")).toEqual({
      family: 6,
      bytes: new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
    });
    // IPv4-mapped IPv6 canonicalizes to IPv4 like the kernel policy.
    expect(parseIpLiteral("::ffff:127.0.0.1")).toEqual({
      family: 4,
      bytes: new Uint8Array([127, 0, 0, 1]),
    });
    expect(formatIpAddress(6, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]))).toBe("::1");
    expect(
      formatIpAddress(
        6,
        new Uint8Array([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
      ),
    ).toBe("2001:db8::1");
    expect(
      formatIpAddress(
        6,
        new Uint8Array([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6]),
      ),
    ).toBe("2001:db8:1:2:3:4:5:6");
    for (const bad of ["", "localhost", "1.2.3.4.5", "256.0.0.1", "::1::2", "1:2:3:4:5:6:7:8:9", "fe80::1%eth0"]) {
      expect(parseIpLiteral(bad)).toBeNull();
    }
  });

  test("completion encoding matches the documented little-endian protocol", () => {
    expect(
      Array.from(
        encodeNetworkCompletion({
          type: "connect_ok",
          requestId: 1,
          localAddress: "127.0.0.1",
          localPort: 40000,
        }),
      ),
    ).toEqual([1, 1, 0, 0, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1, 0x40, 0x9c]);
    expect(
      Array.from(encodeNetworkCompletion({ type: "connect_error", requestId: 2, error: 2 })),
    ).toEqual([2, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0]);
    expect(
      Array.from(encodeNetworkCompletion({ type: "recv_data", requestId: 3, data: new Uint8Array([1, 2]) })),
    ).toEqual([5, 3, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 2]);
    expect(
      Array.from(encodeNetworkCompletion({ type: "recv_eof", requestId: 4 })),
    ).toEqual([6, 4, 0, 0, 0, 0, 0, 0, 0, 0]);
    expect(
      Array.from(encodeNetworkCompletion({ type: "close_ok", requestId: 9 })),
    ).toEqual([10, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
    expect(() =>
      encodeNetworkCompletion({ type: "recv_data", requestId: 1, data: new Uint8Array(0) }),
    ).toThrow();
    expect(() =>
      encodeNetworkCompletion({
        type: "connect_ok",
        requestId: 1,
        localAddress: "not-an-ip",
        localPort: 80,
      }),
    ).toThrow();
    expect(() => parseNetworkRequests(new Uint8Array(0))).toThrow();
    expect(() => parseNetworkRequests(new Uint8Array([2, 0, 0, 0]))).toThrow();
    expect(parseNetworkRequests(encodePendingConnect(4, [127, 0, 0, 1], 8080))).toEqual([
      {
        kind: "connect",
        requestId: 1,
        socketId: 2,
        family: 4,
        address: "127.0.0.1",
        port: 8080,
        nodelay: false,
        keepalive: false,
      },
    ]);
    for (const [family, bytes] of [
      [4, [0, 0, 0, 0]],
      [4, [224, 0, 0, 1]],
      [4, [255, 255, 255, 255]],
      [6, [...new Array<number>(16).fill(0)]],
      [6, [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]],
      [6, [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]],
      [6, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0]],
      [6, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 224, 0, 0, 1]],
      [6, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]],
    ] as const) {
      expect(() =>
        parseNetworkRequests(
          encodePendingConnect(family as 4 | 6, bytes as readonly number[], 8080),
        ),
      ).toThrow();
    }
    for (const badLocal of ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::"]) {
      expect(() =>
        encodeNetworkCompletion({
          type: "connect_ok",
          requestId: 1,
          localAddress: badLocal,
          localPort: 40000,
        }),
      ).toThrow();
    }
    expect(() =>
      encodeNetworkCompletion({
        type: "connect_ok",
        requestId: 1,
        localAddress: "::1",
        localPort: 40000,
      }),
    ).not.toThrow();
    expect(
      Array.from(encodeNetworkCompletion({ type: "send_error", requestId: 1, error: 11 })),
    ).toEqual([4, 1, 0, 0, 0, 0, 0, 0, 0, 11, 0]);
    expect(() =>
      encodeNetworkCompletion({
        type: "send_error",
        requestId: 1,
        error: 14 as never,
      }),
    ).toThrow();
  });

  test("UDP request parsing and completion encoding matches UDP codec", () => {
    function rawRequest(op: number, requestId: number, socketId: number, body: number[]): Uint8Array {
      const out = [1, 0, 0, 0, op];
      for (const id of [requestId, socketId]) {
        let value = BigInt(id);
        for (let i = 0; i < 8; i++) {
          out.push(Number(value & 0xffn));
          value >>= 8n;
        }
      }
      out.push(...body);
      return new Uint8Array(out);
    }
    const pushPort = (port: number): number[] => [port & 0xff, (port >>> 8) & 0xff];
    const pushU32 = (value: number): number[] => [
      value & 0xff,
      (value >>> 8) & 0xff,
      (value >>> 16) & 0xff,
      (value >>> 24) & 0xff,
    ];

    expect(parseNetworkRequests(rawRequest(6, 7, 8, [6, 1]))).toEqual([
      { kind: "udp_open", requestId: 7, socketId: 8, family: 6, v6only: true },
    ]);
    expect(parseNetworkRequests(rawRequest(6, 7, 8, [4, 0]))).toEqual([
      { kind: "udp_open", requestId: 7, socketId: 8, family: 4, v6only: false },
    ]);
    for (const body of [[4, 1], [6, 2], [5, 0], [6]]) {
      expect(() => parseNetworkRequests(rawRequest(6, 7, 8, body))).toThrow();
    }
    expect(
      parseNetworkRequests(
        rawRequest(7, 9, 10, [4, 127, 0, 0, 1, ...pushPort(8080), ...pushU32(0)]),
      ),
    ).toEqual([
      {
        kind: "udp_send",
        requestId: 9,
        socketId: 10,
        family: 4,
        address: "127.0.0.1",
        port: 8080,
        data: new Uint8Array(0),
      },
    ]);
    const zeroLen = parseNetworkRequests(
      rawRequest(7, 9, 10, [4, 127, 0, 0, 1, ...pushPort(8080), ...pushU32(0)]),
    );
    expect(zeroLen[0]?.kind).toBe("udp_send");
    if (zeroLen[0]?.kind === "udp_send") expect(zeroLen[0].data.length).toBe(0);
    // Exact family payload bounds: 65507 v4 / 65527 v6 accepted, +1 rejected.
    const v4Max = [
      4,
      127,
      0,
      0,
      1,
      ...pushPort(8080),
      ...pushU32(65_507),
      ...new Array<number>(65_507).fill(7),
    ];
    const parsedV4 = parseNetworkRequests(rawRequest(7, 1, 2, v4Max));
    expect(parsedV4[0]?.kind === "udp_send" && parsedV4[0].data.length).toBe(65_507);
    expect(() =>
      parseNetworkRequests(
        rawRequest(7, 1, 2, [
          4,
          127,
          0,
          0,
          1,
          ...pushPort(8080),
          ...pushU32(65_508),
          ...new Array<number>(65_508).fill(0),
        ]),
      ),
    ).toThrow();
    const v6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const v6Max = [6, ...v6, ...pushPort(8080), ...pushU32(65_527), ...new Array<number>(65_527).fill(0)];
    const parsedV6 = parseNetworkRequests(rawRequest(7, 1, 2, v6Max));
    expect(parsedV6[0]?.kind === "udp_send" && parsedV6[0].data.length).toBe(65_527);
    expect(() =>
      parseNetworkRequests(
        rawRequest(7, 1, 2, [
          6,
          ...v6,
          ...pushPort(8080),
          ...pushU32(65_528),
          ...new Array<number>(65_528).fill(0),
        ]),
      ),
    ).toThrow();
    for (const badBody of [
      // mapped IPv6 destination is noncanonical
      [6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1, ...pushPort(8080), ...pushU32(1), 1],
      // port 0 / unspecified / multicast / broadcast / link-local
      [4, 127, 0, 0, 1, ...pushPort(0), ...pushU32(0)],
      [4, 0, 0, 0, 0, ...pushPort(80), ...pushU32(0)],
      [4, 224, 0, 0, 1, ...pushPort(80), ...pushU32(0)],
      [4, 255, 255, 255, 255, ...pushPort(80), ...pushU32(0)],
      [6, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, ...pushPort(80), ...pushU32(0)],
    ]) {
      expect(() => parseNetworkRequests(rawRequest(7, 1, 2, badBody))).toThrow();
    }
    expect(parseNetworkRequests(rawRequest(8, 11, 12, pushU32(65_536)))).toEqual([
      { kind: "udp_recv", requestId: 11, socketId: 12, maxLen: 65_536 },
    ]);
    for (const maxLen of [0, 65_537]) {
      expect(() => parseNetworkRequests(rawRequest(8, 1, 2, pushU32(maxLen)))).toThrow();
    }
    expect(parseNetworkRequests(rawRequest(9, 13, 14, []))).toEqual([
      { kind: "udp_close", requestId: 13, socketId: 14 },
    ]);
    expect(() => parseNetworkRequests(rawRequest(10, 1, 2, []))).toThrow();
    expect(() =>
      parseNetworkRequests(new Uint8Array([...rawRequest(9, 1, 2, []), 0])),
    ).toThrow();
    // The total encoded request-batch length guard matches the Rust codec
    // limit (4 + 4096 * worst-case IPv6 UdpSend bytes) even for oversized views.
    const oversizedView = new Proxy(rawRequest(9, 1, 2, []), {
      get(target, prop, receiver) {
        if (prop === "length") return 300_000_000;
        return Reflect.get(target, prop, receiver);
      },
    });
    expect(() => parseNetworkRequests(oversizedView)).toThrow(/batch|limit/);

    // Completion encodings.
    expect(
      Array.from(
        encodeNetworkCompletion({
          type: "udp_open_ok",
          requestId: 5,
          localAddress: "0.0.0.0",
          localPort: 40000,
        }),
      ),
    ).toEqual([11, 5, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, ...pushPort(40_000)]);
    expect(
      Array.from(
        encodeNetworkCompletion({
          type: "udp_open_ok",
          requestId: 5,
          localAddress: "::",
          localPort: 40000,
        }),
      ),
    ).toEqual([11, 5, 0, 0, 0, 0, 0, 0, 0, 6, ...new Array<number>(16).fill(0), ...pushPort(40_000)]);
    for (const badLocal of ["", "not-an-ip", "224.0.0.1", "255.255.255.255", "fe80::1"]) {
      expect(() =>
        encodeNetworkCompletion({
          type: "udp_open_ok",
          requestId: 1,
          localAddress: badLocal,
          localPort: 40000,
        }),
      ).toThrow();
    }
    expect(() =>
      encodeNetworkCompletion({
        type: "udp_open_ok",
        requestId: 1,
        localAddress: "127.0.0.1",
        localPort: 0,
      }),
    ).toThrow();
    expect(
      Array.from(
        encodeNetworkCompletion({ type: "udp_open_error", requestId: 2, error: 12 }),
      ),
    ).toEqual([12, 2, 0, 0, 0, 0, 0, 0, 0, 12, 0]);
    expect(() =>
      encodeNetworkCompletion({
        type: "udp_open_error",
        requestId: 2,
        error: 14 as never,
      }),
    ).toThrow();
    expect(Array.from(encodeNetworkCompletion({ type: "udp_send_ok", requestId: 3 }))).toEqual([
      13, 3, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    expect(
      Array.from(encodeNetworkCompletion({ type: "udp_send_error", requestId: 4, error: 12 })),
    ).toEqual([14, 4, 0, 0, 0, 0, 0, 0, 0, 12, 0]);
    expect(
      Array.from(
        encodeNetworkCompletion({
          type: "udp_recv_data",
          requestId: 6,
          sourceAddress: "127.0.0.1",
          sourcePort: 8080,
          data: new Uint8Array(0),
        }),
      ),
    ).toEqual([15, 6, 0, 0, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1, ...pushPort(8080), ...pushU32(0)]);
    expect(
      Array.from(
        encodeNetworkCompletion({
          type: "udp_recv_data",
          requestId: 7,
          sourceAddress: "::ffff:127.0.0.1",
          sourcePort: 8080,
          data: new Uint8Array([1]),
        }),
      ),
    ).toEqual([
      15, 7, 0, 0, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1, ...pushPort(8080), ...pushU32(1), 1,
    ]);
    for (const badSource of [
      { sourceAddress: "0.0.0.0", sourcePort: 8080 },
      { sourceAddress: "224.0.0.1", sourcePort: 8080 },
      { sourceAddress: "fe80::1", sourcePort: 8080 },
      { sourceAddress: "127.0.0.1", sourcePort: 0 },
    ]) {
      expect(() =>
        encodeNetworkCompletion({
          type: "udp_recv_data",
          requestId: 1,
          sourceAddress: badSource.sourceAddress,
          sourcePort: badSource.sourcePort,
          data: new Uint8Array(0),
        }),
      ).toThrow();
    }
    expect(() =>
      encodeNetworkCompletion({
        type: "udp_recv_data",
        requestId: 1,
        sourceAddress: "127.0.0.1",
        sourcePort: 8080,
        data: new Uint8Array(65_508),
      }),
    ).toThrow();
    expect(() =>
      encodeNetworkCompletion({
        type: "udp_recv_data",
        requestId: 1,
        sourceAddress: "::1",
        sourcePort: 8080,
        data: new Uint8Array(65_528),
      }),
    ).toThrow();
    expect(
      Array.from(
        encodeNetworkCompletion({ type: "udp_recv_error", requestId: 8, error: 6 }),
      ),
    ).toEqual([16, 8, 0, 0, 0, 0, 0, 0, 0, 6, 0]);
  });
});

describe("SDK network policy and transport pump", () => {
  test("default-deny fixture exits with deny=1", async () => {
    const program = await fixture("netdeny");
    const result = await Sandbox.run({ program });
    expect(result.status).toBe("exited");
    expect(result.exitCode).toBe(0);
    expect(new TextDecoder().decode(result.stdout)).toBe("deny=1\ndone=1\n");
    expect(result.unsupportedSyscalls).toEqual([]);
  });

  test("low-level network_wait, pending request export, completion and fork guard", async () => {
    const program = await fixture("netwait");
    const sandbox = await Sandbox.builder()
      .program(program)
      .allowTcp("127.0.0.1", 8080)
      .create();
    try {
      const waiting = await sandbox.run();
      expect(waiting.status).toBe("network_wait");
      expect(waiting.steps).toBeGreaterThan(0);
      const pending = sandbox.pendingNetworkRequests();
      expect(pending.length).toBe(1);
      const request = pending[0]!;
      expect(request.kind).toBe("connect");
      if (request.kind !== "connect") throw new Error("expected connect");
      expect(request.family).toBe(4);
      expect(request.address).toBe("127.0.0.1");
      expect(request.port).toBe(8080);
      expect(request.nodelay).toBe(false);
      expect(() => sandbox.fork()).toThrow(/fork/i);
      expect(() =>
        sandbox.completeNetworkRequest({
          type: "recv_data",
          requestId: request.requestId,
          data: new Uint8Array(0),
        }),
      ).toThrow();
      expect(sandbox.pendingNetworkRequests().length).toBe(1);
      const refused: NetworkCompletion = {
        type: "connect_error",
        requestId: request.requestId,
        error: 2,
      };
      sandbox.completeNetworkRequest(refused);
      expect(sandbox.pendingNetworkRequests()).toEqual([]);
      const done = await sandbox.run();
      expect(done.status).toBe("exited");
      expect(done.exitCode).toBe(0);
      expect(new TextDecoder().decode(done.stdout)).toBe("connect_errno=111\n");
    } finally {
      sandbox.close();
    }
  });

  test("mock transport pumps connect/close and maps refused errors", async () => {
    const program = await fixture("netwait");
    const sandbox = await Sandbox.builder()
      .program(program)
      .allowTcp("127.0.0.1", 8080)
      .create();
    const calls: NetworkRequest[] = [];
    const transport: NetworkTransport = {
      connect: async (request) => {
        calls.push(request);
        return { localAddress: "127.0.0.1", localPort: 40001 };
      },
      send: async () => {
        throw new Error("unexpected send");
      },
      recv: async () => {
        throw new Error("unexpected recv");
      },
      shutdownWrite: async () => {
        throw new Error("unexpected shutdown");
      },
      close: async (request) => {
        calls.push(request);
      },
    };
    try {
      const result = await sandbox.run({ networkTransport: transport });
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(new TextDecoder().decode(result.stdout)).toBe("connected=1\n");
      expect(calls.map((call) => call.kind)).toEqual(["connect", "close"]);
      expect(sandbox.pendingNetworkRequests()).toEqual([]);
    } finally {
      sandbox.close();
    }

    const sandbox2 = await Sandbox.builder()
      .program(program)
      .allowTcp("127.0.0.1", 8080)
      .create();
    const refused: NetworkTransport = {
      connect: async () => {
        throw Object.assign(new Error("refused"), { code: "ECONNREFUSED" });
      },
      send: async () => {
        throw new Error("unexpected");
      },
      recv: async () => {
        throw new Error("unexpected");
      },
      shutdownWrite: async () => {
        throw new Error("unexpected");
      },
      close: async () => {},
    };
    try {
      const result = await sandbox2.run({ networkTransport: refused });
      expect(result.status).toBe("exited");
      expect(new TextDecoder().decode(result.stdout)).toBe("connect_errno=111\n");
    } finally {
      sandbox2.close();
    }

    const sandbox3 = await Sandbox.builder()
      .program(program)
      .allowTcp("127.0.0.1", 8080)
      .create();
    const broken: NetworkTransport = {
      connect: async () => {
        throw Object.assign(new Error("broken pipe"), { code: "EPIPE" });
      },
      send: async () => {
        throw new Error("unexpected");
      },
      recv: async () => {
        throw new Error("unexpected");
      },
      shutdownWrite: async () => {
        throw new Error("unexpected");
      },
      close: async () => {},
    };
    try {
      const result = await sandbox3.run({ networkTransport: broken });
      expect(result.status).toBe("exited");
      expect(new TextDecoder().decode(result.stdout)).toBe("connect_errno=32\n");
    } finally {
      sandbox3.close();
    }
  });

  test("large SO_RCVTIMEO deadlines are not clamped to a short host timer", async () => {
    const program = await fixture("netlongtimeout");
    let resolveRecv: ((result: { eof: true }) => void) | undefined;
    let notifyRecv: (() => void) | undefined;
    const recvStarted = new Promise<void>((resolve) => {
      notifyRecv = resolve;
    });
    const transport: NetworkTransport = {
      connect: async () => ({ localAddress: "127.0.0.1", localPort: 40002 }),
      send: async () => {
        throw new Error("unexpected send");
      },
      recv: async () => {
        const result = await new Promise<{ eof: true }>((resolve) => {
          resolveRecv = resolve;
          notifyRecv?.();
        });
        return result;
      },
      shutdownWrite: async () => {
        throw new Error("unexpected shutdown");
      },
      close: async () => {},
    };
    const sandbox = await Sandbox.builder()
      .program(program)
      .allowTcp("127.0.0.1", 8080)
      .create();
    try {
      const runPromise = sandbox.run({ networkTransport: transport });
      await recvStarted;
      const early = await Promise.race([
        runPromise.then(() => true),
        new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 100)),
      ]);
      expect(early).toBe(false);
      resolveRecv?.({ eof: true });
      const result = await runPromise;
      expect(result.status).toBe("exited");
      expect(new TextDecoder().decode(result.stdout)).toBe("r=0\n");
    } finally {
      sandbox.close();
    }
  });

  test("host progress does not restart a guest socket timeout", async () => {
    const program = await fixture("netchunks");
    const transport: NetworkTransport = {
      connect: async () => ({ localAddress: "127.0.0.1", localPort: 40004 }),
      send: async () => {
        throw new Error("unexpected send");
      },
      recv: async () => {
        await new Promise<void>((resolve) => setTimeout(resolve, 30));
        return { data: new Uint8Array([120]) };
      },
      shutdownWrite: async () => {
        throw new Error("unexpected shutdown");
      },
      close: async () => {},
    };
    const sandbox = await Sandbox.builder()
      .program(program)
      .allowTcp("127.0.0.1", 8080)
      .create();
    const started = Date.now();
    try {
      const result = await sandbox.run({ networkTransport: transport });
      const elapsed = Date.now() - started;
      expect(result.status).toBe("exited");
      const stdout = new TextDecoder().decode(result.stdout).trim();
      const match = /^r=(-?\d+)$/.exec(stdout);
      expect(match).not.toBeNull();
      const count = Number(match![1]);
      expect(count).not.toBe(6);
      expect(count === -11 || (count >= 1 && count <= 5)).toBe(true);
      expect(elapsed).toBeGreaterThanOrEqual(70);
      expect(elapsed).toBeLessThan(1000);
    } finally {
      sandbox.close();
    }
  });

  test("static Sandbox.run forwards network transport and slice options", async () => {
    const program = await fixture("netwait");
    const calls: NetworkRequest[] = [];
    const transport: NetworkTransport = {
      connect: async (request) => {
        calls.push(request);
        return { localAddress: "127.0.0.1", localPort: 40003 };
      },
      send: async () => {
        throw new Error("unexpected send");
      },
      recv: async () => {
        throw new Error("unexpected recv");
      },
      shutdownWrite: async () => {
        throw new Error("unexpected shutdown");
      },
      close: async (request) => {
        calls.push(request);
      },
    };
    const result = await Sandbox.run({
      program,
      networkAllows: [{ host: "127.0.0.1", port: 8080 }],
      networkTransport: transport,
      networkSliceSteps: 10,
    });
    expect(result.status).toBe("exited");
    expect(new TextDecoder().decode(result.stdout)).toBe("connected=1\n");
    expect(calls.map((call) => call.kind)).toEqual(["connect", "close"]);
    await expect(
      Sandbox.run({
        program,
        networkAllows: [{ host: "127.0.0.1", port: 8080 }],
        networkTransport: transport,
        networkSliceSteps: 0,
      }),
    ).rejects.toThrow(/networkSliceSteps/);
  });

  test("deadlocked sandbox still drains terminal Close requests", async () => {
    const program = await fixture("netdeadlock");
    const calls: NetworkRequest[] = [];
    const transport: NetworkTransport = {
      connect: async (request) => {
        calls.push(request);
        return { localAddress: "127.0.0.1", localPort: 40005 };
      },
      send: async () => {
        throw new Error("unexpected send");
      },
      recv: async () => {
        throw new Error("unexpected recv");
      },
      shutdownWrite: async () => {
        throw new Error("unexpected shutdown");
      },
      close: async (request) => {
        calls.push(request);
      },
    };
    const sandbox = await Sandbox.builder()
      .program(program)
      .allowTcp("127.0.0.1", 8080)
      .create();
    try {
      const result = await sandbox.run({ networkTransport: transport });
      expect(result.status).toBe("deadlock");
      expect(sandbox.pendingNetworkRequests()).toEqual([]);
      expect(calls.map((call) => call.kind)).toEqual(["connect", "close"]);
    } finally {
      sandbox.close();
    }
  });

  test("builder validates allow entries through the engine", async () => {
    const program = await fixture("netwait");
    expect(() => Sandbox.builder().allowTcp("127.0.0.1", 0)).toThrow();
    await expect(
      (async () =>
        await Sandbox.builder().program(program).allowTcp("localhost", 80).create())(),
    ).rejects.toThrow();
    await expect(
      (async () =>
        await Sandbox.builder().program(program).allowTcp("0.0.0.0", 80).create())(),
    ).rejects.toThrow();
  });
});

describe("Node/Bun TcpTransport with the real guest fixture", () => {
  test("net fixture passes every check over real loopback TCP", async () => {
    const server = await startEchoServer();
    const refusedPort = await closedLoopbackPort();
    const transport = new TcpTransport({
      allowed: [
        { host: "127.0.0.1", port: server.port },
        { host: "127.0.0.1", port: refusedPort },
      ],
      connectTimeoutMs: 2000,
    });
    try {
      const program = await fixture("net");
      const sandbox = await Sandbox.builder()
        .program(program)
        .arg(String(server.port))
        .arg(String(refusedPort))
        .allowTcp("127.0.0.1", server.port)
        .allowTcp("127.0.0.1", refusedPort)
        .create();
      const result = await sandbox.run({ networkTransport: transport });
      sandbox.close();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      const lines = new TextDecoder().decode(result.stdout).trimEnd().split("\n");
      expect(lines).toEqual([
        "socket=1",
        "options=1",
        "unconnected=1",
        "blocking=1",
        "timeout=1",
        "shutdown=1",
        "nonblocking=1",
        "refused=1",
        "done=1",
      ]);
      expect(server.failures).toEqual([]);
      expect(transport.openSockets).toBe(0);
    } finally {
      await server.close();
    }
  });

  test("TcpTransport enforces its own allowlist and rejects invalid endpoints", async () => {
    const transport = new TcpTransport({ allowed: [{ host: "127.0.0.1", port: 1 }] });
    await expect(
      transport.connect({
        kind: "connect",
        requestId: 1,
        socketId: 1,
        family: 4,
        address: "127.0.0.1",
        port: 2,
        nodelay: false,
        keepalive: false,
      }),
    ).rejects.toMatchObject({ code: "EACCES" });
    expect(() => new TcpTransport({ connectTimeoutMs: 0 })).toThrow();
    expect(() => new TcpTransport({ allowed: [{ host: "localhost", port: 1 }] })).toThrow();
    expect(() => new TcpTransport({ allowed: ["::1:1"] })).toThrow();
    expect(() => new TcpTransport({ allowed: ["[127.0.0.1:1"] })).toThrow();
    expect(() => new TcpTransport({ allowed: [null as never] })).toThrow();
    expect(() => new TcpTransport({ allowed: ["127.0.0.1:1", "[::1]:1"] })).not.toThrow();
    for (const bad of [
      "0.0.0.0:80",
      "224.0.0.1:80",
      "255.255.255.255:80",
      "fe80::1:80",
      "[::]:80",
      "[ff02::1]:80",
      "[::ffff:224.0.0.1]:80",
    ]) {
      expect(() => new TcpTransport({ allowed: [bad] })).toThrow();
    }
    for (const bad of [
      { host: "0.0.0.0", port: 80 },
      { host: "224.0.0.1", port: 80 },
      { host: "fe80::1", port: 80 },
    ]) {
      expect(() => new TcpTransport({ allowed: [bad] })).toThrow();
    }
    // Even if an invalid request bypasses the kernel, connect fails closed
    // before creating a host socket.
    const guarded = new TcpTransport({ allowed: [{ host: "127.0.0.1", port: 1 }] });
    for (const bad of [
      { family: 4 as const, address: "0.0.0.0", port: 1 },
      { family: 4 as const, address: "224.0.0.1", port: 1 },
      { family: 6 as const, address: "fe80::1", port: 1 },
    ]) {
      await expect(
        guarded.connect({
          kind: "connect",
          requestId: 1,
          socketId: 1,
          family: bad.family,
          address: bad.address,
          port: bad.port,
          nodelay: false,
          keepalive: false,
        }),
      ).rejects.toMatchObject({ code: "EACCES" });
      expect(guarded.openSockets).toBe(0);
    }
    // An IPv4-mapped allowed endpoint canonicalizes like the kernel policy.
    expect(
      () => new TcpTransport({ allowed: ["[::ffff:127.0.0.1]:1"] }),
    ).not.toThrow();
  });

  test("TcpTransport dispose closes all tracked host sockets", async () => {
    const accepted = new Set<Socket>();
    const server = createServer((socket) => {
      accepted.add(socket);
      socket.on("close", () => accepted.delete(socket));
    });
    await new Promise<void>((resolveListen, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolveListen());
    });
    const address = server.address();
    if (address === null || typeof address === "string") throw new Error("no port");
    const transport = new TcpTransport({ allowed: [{ host: "127.0.0.1", port: address.port }] });
    try {
      await transport.connect({
        kind: "connect",
        requestId: 1,
        socketId: 1,
        family: 4,
        address: "127.0.0.1",
        port: address.port,
        nodelay: false,
        keepalive: false,
      });
      expect(transport.openSockets).toBe(1);
      transport.dispose();
      expect(transport.openSockets).toBe(0);
    } finally {
      for (const socket of accepted) socket.destroy();
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    }
  });
});

describe("SDK UDP pump and builder policy", () => {
  function mockTcpTransport(): NetworkTransport {
    return {
      connect: async () => {
        throw new Error("unexpected TCP connect");
      },
      send: async () => {
        throw new Error("unexpected TCP send");
      },
      recv: async () => {
        throw new Error("unexpected TCP recv");
      },
      shutdownWrite: async () => {
        throw new Error("unexpected TCP shutdown");
      },
      close: async () => {},
    };
  }

  function mockDatagramTransport(data: Uint8Array, calls: NetworkRequest[]): DatagramTransport {
    return {
      open: async (request) => {
        calls.push(request);
        return { localAddress: "0.0.0.0", localPort: 40000 };
      },
      send: async (request) => {
        calls.push(request);
      },
      recv: async (request) => {
        calls.push(request);
        return { sourceAddress: "127.0.0.1", sourcePort: 8080, data };
      },
      close: async (request) => {
        calls.push(request);
      },
    };
  }

  test("udp fixture pumps open/recv/close through static Sandbox.run options", async () => {
    const program = await fixture("netudpwait");
    for (const [payload, expected] of [
      [new TextEncoder().encode("ok"), "recv=2 data=ok\n"],
      [new Uint8Array(0), "recv=0 data=\n"],
    ] as const) {
      const calls: NetworkRequest[] = [];
      const result = await Sandbox.run({
        program,
        networkUdpAllows: [{ host: "127.0.0.1", port: 8080 }],
        datagramTransport: mockDatagramTransport(payload, calls),
      });
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(new TextDecoder().decode(result.stdout)).toBe(expected);
      expect(result.unsupportedSyscalls).toEqual([]);
      // The kernel keeps a standing UdpRecv armed after delivering a
      // datagram, so the pump may submit a second receive before guest close.
      const kinds = calls.map((call) => call.kind);
      expect(kinds[0]).toBe("udp_open");
      expect(kinds.at(-1)).toBe("udp_close");
      expect(kinds.slice(1, -1).length).toBeGreaterThanOrEqual(1);
      expect(kinds.slice(1, -1).every((kind) => kind === "udp_recv")).toBe(true);
      const open = calls[0];
      expect(open).toMatchObject({
        kind: "udp_open",
        family: 4,
        v6only: false,
      });
      const recv = calls[1];
      expect(recv).toMatchObject({ kind: "udp_recv", maxLen: 65_536 });
    }
  });

  test("low-level UDP network_wait and typed completion flow works without a pump", async () => {
    const program = await fixture("netudpwait");
    const sandbox = await Sandbox.builder()
      .program(program)
      .allowUdp("127.0.0.1", 8080)
      .create();
    try {
      const waiting = await sandbox.run();
      expect(waiting.status).toBe("network_wait");
      const open = sandbox.pendingNetworkRequests();
      expect(open).toHaveLength(1);
      expect(open[0]).toMatchObject({ kind: "udp_open", family: 4, v6only: false });
      if (open[0]?.kind !== "udp_open") throw new Error("expected udp_open");
      const openPort = 41234;
      sandbox.completeNetworkRequest({
        type: "udp_open_ok",
        requestId: open[0].requestId,
        localAddress: "0.0.0.0",
        localPort: openPort,
      });
      const waiting2 = await sandbox.run();
      expect(waiting2.status).toBe("network_wait");
      const recv = sandbox.pendingNetworkRequests();
      expect(recv).toHaveLength(1);
      expect(recv[0]).toMatchObject({ kind: "udp_recv", maxLen: 65_536 });
      if (recv[0]?.kind !== "udp_recv") throw new Error("expected udp_recv");
      sandbox.completeNetworkRequest({
        type: "udp_recv_data",
        requestId: recv[0].requestId,
        sourceAddress: "127.0.0.1",
        sourcePort: 8080,
        data: new TextEncoder().encode("hi"),
      });
      const done = await sandbox.run();
      expect(done.status).toBe("exited");
      expect(done.exitCode).toBe(0);
      expect(new TextDecoder().decode(done.stdout)).toBe("recv=2 data=hi\n");
      const close = sandbox.pendingNetworkRequests();
      expect(close).toHaveLength(1);
      expect(close[0]).toMatchObject({ kind: "udp_close" });
      if (close[0]?.kind !== "udp_close") throw new Error("expected udp_close");
      sandbox.completeNetworkRequest({ type: "close_ok", requestId: close[0].requestId });
      expect(sandbox.pendingNetworkRequests()).toEqual([]);
    } finally {
      sandbox.close();
    }
  });

  test("missing protocol transports fail with clear configuration errors", async () => {
    const udpProgram = await fixture("netudpwait");
    const sandbox = await Sandbox.builder()
      .program(udpProgram)
      .allowUdp("127.0.0.1", 8080)
      .create();
    try {
      await expect(
        sandbox.run({ networkTransport: mockTcpTransport() }),
      ).rejects.toThrow(/datagramTransport/);
    } finally {
      sandbox.close();
    }
    const tcpProgram = await fixture("netwait");
    const calls: NetworkRequest[] = [];
    const sandbox2 = await Sandbox.builder()
      .program(tcpProgram)
      .allowTcp("127.0.0.1", 8080)
      .create();
    try {
      await expect(
        sandbox2.run({ datagramTransport: mockDatagramTransport(new Uint8Array(0), calls) }),
      ).rejects.toThrow(/networkTransport/);
    } finally {
      sandbox2.close();
    }
  });

  test("builder validates UDP allow entries and the combined 64-rule limit", async () => {
    expect(() => Sandbox.builder().allowUdp("127.0.0.1", 0)).toThrow();
    expect(() => Sandbox.builder().allowUdp("", 80)).toThrow();
    expect(() => Sandbox.builder().allowUdp("127.0.0.1", 65_536)).toThrow();
    const program = await fixture("netudpwait");
    await expect(
      Sandbox.builder().program(program).allowUdp("localhost", 80).create(),
    ).rejects.toThrow(/literal IP/);
    await expect(
      Sandbox.builder().program(program).allowUdp("0.0.0.0", 80).create(),
    ).rejects.toThrow();
    const builder = Sandbox.builder().program(program);
    for (let port = 1; port <= 33; port++) builder.allowTcp("127.0.0.1", port);
    for (let port = 1; port <= 32; port++) builder.allowUdp("127.0.0.1", 1000 + port);
    await expect(builder.create()).rejects.toThrow(/64|rule|policy/i);
  });
});

describe("Node/Bun UdpTransport with real loopback sockets", () => {
  test("UdpTransport opens, queues, filters sources, handles zero-length, and closes", async () => {
    const server = createSocket({ type: "udp4" });
    server.on("error", () => {});
    const serverPort = await bindUdpSocket(server, "127.0.0.1");
    const bad = createSocket({ type: "udp4" });
    bad.on("error", () => {});
    server.on("message", (msg, rinfo) => {
      if (msg.length > 0 && msg.toString() === "ping") {
        bad.send(Buffer.from("bad"), rinfo.port, rinfo.address);
        server.send(Buffer.from("ok"), rinfo.port, rinfo.address);
      } else if (msg.length === 0) {
        server.send(Buffer.alloc(0), rinfo.port, rinfo.address);
      }
    });
    const transport = new UdpTransport({ allowed: [{ host: "127.0.0.1", port: serverPort }] });
    try {
      const opened = await transport.open({
        kind: "udp_open",
        requestId: 1,
        socketId: 10,
        family: 4,
        v6only: false,
      });
      expect(opened.localAddress).toBe("0.0.0.0");
      expect(opened.localPort).toBeGreaterThan(0);
      expect(transport.openSockets).toBe(1);

      // Datagrams arriving while no recv promise is attached persist in the
      // bounded host queue.
      server.send(Buffer.from("q1"), opened.localPort, "127.0.0.1");
      server.send(Buffer.from("q2"), opened.localPort, "127.0.0.1");
      await sleep(30);
      const q1 = await transport.recv({
        kind: "udp_recv",
        requestId: 2,
        socketId: 10,
        maxLen: 16,
      });
      expect(q1).toEqual({
        sourceAddress: "127.0.0.1",
        sourcePort: serverPort,
        data: new TextEncoder().encode("q1"),
      });
      const q2 = await transport.recv({
        kind: "udp_recv",
        requestId: 3,
        socketId: 10,
        maxLen: 16,
      });
      expect(new TextDecoder().decode(q2.data)).toBe("q2");

      await transport.send({
        kind: "udp_send",
        requestId: 4,
        socketId: 10,
        family: 4,
        address: "127.0.0.1",
        port: serverPort,
        data: new TextEncoder().encode("ping"),
      });
      const reply = await transport.recv({
        kind: "udp_recv",
        requestId: 5,
        socketId: 10,
        maxLen: 16,
      });
      // The disallowed-source "bad" datagram from another port is filtered.
      expect(reply).toEqual({
        sourceAddress: "127.0.0.1",
        sourcePort: serverPort,
        data: new TextEncoder().encode("ok"),
      });

      // Zero-length datagrams are sent and received as real datagrams.
      await transport.send({
        kind: "udp_send",
        requestId: 6,
        socketId: 10,
        family: 4,
        address: "127.0.0.1",
        port: serverPort,
        data: new Uint8Array(0),
      });
      const empty = await transport.recv({
        kind: "udp_recv",
        requestId: 7,
        socketId: 10,
        maxLen: 16,
      });
      expect(empty.sourceAddress).toBe("127.0.0.1");
      expect(empty.sourcePort).toBe(serverPort);
      expect(empty.data.length).toBe(0);

      await transport.close({ kind: "udp_close", requestId: 8, socketId: 10 });
      expect(transport.openSockets).toBe(0);

      // Pending receive is rejected on close; unknown sockets fail closed.
      await transport.open({
        kind: "udp_open",
        requestId: 9,
        socketId: 11,
        family: 4,
        v6only: false,
      });
      const pending = transport.recv({
        kind: "udp_recv",
        requestId: 10,
        socketId: 11,
        maxLen: 8,
      });
      await transport.close({ kind: "udp_close", requestId: 11, socketId: 11 });
      await expect(pending).rejects.toMatchObject({ code: "ENOTCONN" });
      await expect(
        transport.send({
          kind: "udp_send",
          requestId: 12,
          socketId: 99,
          family: 4,
          address: "127.0.0.1",
          port: serverPort,
          data: new Uint8Array(1),
        }),
      ).rejects.toMatchObject({ code: "ENOTCONN" });
      await expect(
        transport.recv({ kind: "udp_recv", requestId: 13, socketId: 99, maxLen: 8 }),
      ).rejects.toMatchObject({ code: "ENOTCONN" });
    } finally {
      transport.dispose();
      server.close();
      bad.close();
    }
    expect(transport.openSockets).toBe(0);
  });

  test("UdpTransport enforces allowlist, payload bounds, and validation", async () => {
    const transport = new UdpTransport({ allowed: [{ host: "127.0.0.1", port: 1 }] });
    await transport.open({
      kind: "udp_open",
      requestId: 1,
      socketId: 1,
      family: 4,
      v6only: false,
    });
    expect(transport.openSockets).toBe(1);
    await expect(
      transport.send({
        kind: "udp_send",
        requestId: 2,
        socketId: 1,
        family: 4,
        address: "127.0.0.1",
        port: 2,
        data: new Uint8Array(1),
      }),
    ).rejects.toMatchObject({ code: "EACCES" });
    await expect(
      transport.send({
        kind: "udp_send",
        requestId: 3,
        socketId: 1,
        family: 4,
        address: "0.0.0.0",
        port: 1,
        data: new Uint8Array(1),
      }),
    ).rejects.toMatchObject({ code: "EACCES" });
    await expect(
      transport.send({
        kind: "udp_send",
        requestId: 4,
        socketId: 1,
        family: 4,
        address: "127.0.0.1",
        port: 1,
        data: new Uint8Array(65_508),
      }),
    ).rejects.toMatchObject({ code: "EMSGSIZE" });
    await expect(
      transport.send({
        kind: "udp_send",
        requestId: 5,
        socketId: 1,
        family: 6,
        address: "127.0.0.1",
        port: 1,
        data: new Uint8Array(1),
      }),
    ).rejects.toMatchObject({ code: "EINVAL" });
    await expect(
      transport.send({
        kind: "udp_send",
        requestId: 50,
        socketId: 1,
        family: 4,
        address: "127.0.0.1",
        port: 0,
        data: new Uint8Array(1),
      }),
    ).rejects.toMatchObject({ code: "EINVAL" });
    await expect(
      transport.open({
        kind: "udp_open",
        requestId: 6,
        socketId: 2,
        family: 4,
        v6only: true,
      }),
    ).rejects.toMatchObject({ code: "EINVAL" });
    await expect(
      transport.recv({ kind: "udp_recv", requestId: 7, socketId: 1, maxLen: 0 }),
    ).rejects.toMatchObject({ code: "EINVAL" });
    transport.dispose();
    expect(transport.openSockets).toBe(0);

    // Allowlist constructor validation matches TcpTransport.
    expect(() => new UdpTransport({ allowed: [{ host: "localhost", port: 1 }] })).toThrow();
    expect(() => new UdpTransport({ allowed: ["::1:1"] })).toThrow();
    expect(() => new UdpTransport({ allowed: ["0.0.0.0:80"] })).toThrow();
    expect(() => new UdpTransport({ allowed: ["[::ffff:127.0.0.1]:1"] })).not.toThrow();
  });

  test("UdpTransport dual-stack udp6 maps IPv4 destinations and canonicalizes sources", async () => {
    const server6 = createSocket({ type: "udp6" });
    server6.on("error", () => {});
    let port6: number;
    try {
      port6 = await bindUdpSocket(server6, "::1");
    } catch {
      server6.close();
      return;
    }
    const server4 = createSocket({ type: "udp4" });
    server4.on("error", () => {});
    const port4 = await bindUdpSocket(server4, "127.0.0.1");
    server6.on("message", (msg, rinfo) => {
      if (msg.toString() === "v6") {
        server6.send(Buffer.from("r6"), rinfo.port, rinfo.address);
      }
    });
    server4.on("message", (msg, rinfo) => {
      if (msg.toString() === "v4") {
        server4.send(Buffer.from("r4"), rinfo.port, rinfo.address);
      }
    });
    const transport = new UdpTransport({
      allowed: [
        { host: "::1", port: port6 },
        { host: "127.0.0.1", port: port4 },
      ],
    });
    try {
      const opened = await transport.open({
        kind: "udp_open",
        requestId: 1,
        socketId: 20,
        family: 6,
        v6only: false,
      });
      expect(opened.localAddress).toBe("::");
      await transport.send({
        kind: "udp_send",
        requestId: 2,
        socketId: 20,
        family: 6,
        address: "::1",
        port: port6,
        data: new TextEncoder().encode("v6"),
      });
      const reply6 = await transport.recv({
        kind: "udp_recv",
        requestId: 3,
        socketId: 20,
        maxLen: 16,
      });
      expect(reply6.sourceAddress).toBe("::1");
      expect(reply6.sourcePort).toBe(port6);
      expect(new TextDecoder().decode(reply6.data)).toBe("r6");

      // Dual-stack udp6 maps a canonical IPv4 destination onto ::ffff:a.b.c.d
      // and reports the mapped reply source as canonical IPv4.
      await transport.send({
        kind: "udp_send",
        requestId: 4,
        socketId: 20,
        family: 4,
        address: "127.0.0.1",
        port: port4,
        data: new TextEncoder().encode("v4"),
      });
      const reply4 = await transport.recv({
        kind: "udp_recv",
        requestId: 5,
        socketId: 20,
        maxLen: 16,
      });
      expect(reply4.sourceAddress).toBe("127.0.0.1");
      expect(reply4.sourcePort).toBe(port4);
      expect(new TextDecoder().decode(reply4.data)).toBe("r4");
      await transport.close({ kind: "udp_close", requestId: 6, socketId: 20 });

      const only = await transport.open({
        kind: "udp_open",
        requestId: 7,
        socketId: 21,
        family: 6,
        v6only: true,
      });
      expect(only.localAddress).toBe("::");
      await expect(
        transport.send({
          kind: "udp_send",
          requestId: 8,
          socketId: 21,
          family: 4,
          address: "127.0.0.1",
          port: port4,
          data: new TextEncoder().encode("v4"),
        }),
      ).rejects.toMatchObject({ code: "ENETUNREACH" });
      await transport.close({ kind: "udp_close", requestId: 9, socketId: 21 });
    } finally {
      transport.dispose();
      server6.close();
      server4.close();
    }
  });
});

describe("Node/Bun UdpTransport with the real UDP guest fixture", () => {
  test("netudp fixture passes every check over real loopback UDP", async () => {
    const echoServer = createSocket({ type: "udp4" });
    const otherServer = createSocket({ type: "udp4" });
    echoServer.on("error", () => {});
    otherServer.on("error", () => {});
    const echoPort = await bindUdpSocket(echoServer, "127.0.0.1");
    const otherPort = await bindUdpSocket(otherServer, "127.0.0.1");
    echoServer.on("message", (msg, rinfo) => {
      echoServer.send(msg, rinfo.port, rinfo.address);
    });
    otherServer.on("message", (msg, rinfo) => {
      otherServer.send(msg, rinfo.port, rinfo.address);
    });
    const transport = new UdpTransport({
      allowed: [
        { host: "127.0.0.1", port: echoPort },
        { host: "127.0.0.1", port: otherPort },
        { host: "127.0.0.1", port: 1 },
      ],
    });
    try {
      const program = await fixture("netudp");
      const sandbox = await Sandbox.builder()
        .program(program)
        .arg(String(echoPort))
        .arg(String(otherPort))
        .allowUdp("127.0.0.1", echoPort)
        .allowUdp("127.0.0.1", otherPort)
        .allowUdp("127.0.0.1", 1)
        .create();
      const result = await sandbox.run({ datagramTransport: transport });
      sandbox.close();
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      const lines = new TextDecoder().decode(result.stdout).trimEnd().split("\n");
      expect(lines).toEqual([
        "socket=1",
        "options=1",
        "names=1",
        "malformed=1",
        "unconnected=1",
        "source=1",
        "zero=1",
        "peek=1",
        "trunc=1",
        "count0=1",
        "waitall=1",
        "efault=1",
        "fresh_poll=1",
        "poll=1",
        "epoll=1",
        "timeout=1",
        "max=1",
        "closed=1",
        "rw=1",
        "rwv=1",
        "connect=1",
        "override=1",
        "reconnect=1",
        "disconnect=1",
        "shutdown_wr=1",
        "shutdown_rd=1",
        "shutdown_rdwr=1",
        "done=1",
      ]);
      expect(transport.openSockets).toBe(0);
    } finally {
      transport.dispose();
      echoServer.close();
      otherServer.close();
    }
  });

  test("netudpdeny default-deny fixture exits with deny=1", async () => {
    const program = await fixture("netudpdeny");
    const result = await Sandbox.run({ program });
    expect(result.status).toBe("exited");
    expect(result.exitCode).toBe(0);
    expect(new TextDecoder().decode(result.stdout)).toBe("deny=1\ndone=1\n");
    expect(result.unsupportedSyscalls).toEqual([]);
  });

  test("UdpTransport cancels in-flight opens on close/dispose and handles reopen ordering", async () => {
    const transport = new UdpTransport();
    const first = transport.open({
      kind: "udp_open",
      requestId: 1,
      socketId: 1,
      family: 4,
      v6only: false,
    });
    const closeFirst = transport.close({
      kind: "udp_close",
      requestId: 2,
      socketId: 1,
    });
    await closeFirst;
    await expect(first).rejects.toMatchObject({ code: "ENOTCONN" });
    expect(transport.openSockets).toBe(0);

    const second = transport.open({
      kind: "udp_open",
      requestId: 3,
      socketId: 2,
      family: 4,
      v6only: false,
    });
    transport.dispose();
    await expect(second).rejects.toMatchObject({ code: "ENOTCONN" });
    expect(transport.openSockets).toBe(0);

    const third = transport.open({
      kind: "udp_open",
      requestId: 4,
      socketId: 3,
      family: 4,
      v6only: false,
    });
    // Duplicate live socket ids fail closed instead of replacing host state.
    const fourth = transport.open({
      kind: "udp_open",
      requestId: 5,
      socketId: 3,
      family: 4,
      v6only: false,
    });
    await expect(fourth).rejects.toMatchObject({ code: "EIO" });
    const opened = await third;
    expect(opened.localAddress).toBe("0.0.0.0");
    expect(opened.localPort).toBeGreaterThan(0);
    expect(transport.openSockets).toBe(1);
    await transport.close({ kind: "udp_close", requestId: 6, socketId: 3 });
    expect(transport.openSockets).toBe(0);
  });

  test("UdpTransport enforces protocol max and surfaces host maxdgram limits", async () => {
    const server = createSocket({ type: "udp4" });
    server.on("error", () => {});
    let received = -1;
    server.on("message", (msg, rinfo) => {
      received = msg.length;
      server.send(msg, rinfo.port, rinfo.address);
    });
    const port = await bindUdpSocket(server, "127.0.0.1");
    const transport = new UdpTransport({ allowed: [{ host: "127.0.0.1", port }] });
    try {
      await transport.open({
        kind: "udp_open",
        requestId: 1,
        socketId: 1,
        family: 4,
        v6only: false,
      });
      await expect(
        transport.send({
          kind: "udp_send",
          requestId: 2,
          socketId: 1,
          family: 4,
          address: "127.0.0.1",
          port,
          data: new Uint8Array(65_508),
        }),
      ).rejects.toMatchObject({ code: "EMSGSIZE" });
      const big = new Uint8Array(65_507);
      big[0] = 42;
      let hostError: unknown = null;
      try {
        await transport.send({
          kind: "udp_send",
          requestId: 3,
          socketId: 1,
          family: 4,
          address: "127.0.0.1",
          port,
          data: big,
        });
      } catch (error) {
        hostError = error;
      }
      if (hostError !== null) {
        // Host OS UDP limit lower than the protocol maximum (macOS default
        // net.inet.udp.maxdgram is 9216); surfaced explicitly as EMSGSIZE.
        expect(hostError).toMatchObject({ code: "EMSGSIZE" });
        expect(process.platform).toBe("darwin");
      } else {
        const reply = await transport.recv({
          kind: "udp_recv",
          requestId: 4,
          socketId: 1,
          maxLen: 65_536,
        });
        expect(received).toBe(65_507);
        expect(reply.data.length).toBe(65_507);
        expect(reply.data[0]).toBe(42);
        expect(reply.sourceAddress).toBe("127.0.0.1");
        expect(reply.sourcePort).toBe(port);
      }
    } finally {
      transport.dispose();
      server.close();
    }
  });
});

describe("TCP server codec, builder policy and TcpTransport listeners", () => {
  const pushU64 = (value: number): number[] => {
    const out: number[] = [];
    let big = BigInt(value);
    for (let i = 0; i < 8; i++) {
      out.push(Number(big & 0xffn));
      big >>= 8n;
    }
    return out;
  };
  const pushPort = (port: number): number[] => [port & 0xff, (port >>> 8) & 0xff];
  function rawRequest(op: number, requestId: number, socketId: number, body: number[]): Uint8Array {
    return new Uint8Array([1, 0, 0, 0, op, ...pushU64(requestId), ...pushU64(socketId), ...body]);
  }
  async function freeTcpPort(host = "127.0.0.1"): Promise<number> {
    const probe = createServer();
    try {
      const port = await new Promise<number>((resolve, reject) => {
        probe.once("error", reject);
        probe.listen(0, host, () => {
          const addr = probe.address();
          if (addr === null || typeof addr === "string") reject(new Error("no address"));
          else resolve(addr.port);
        });
      });
      return port;
    } finally {
      await new Promise<void>((resolveClose) => probe.close(() => resolveClose()));
    }
  }
  async function connectClient(host: string, port: number, family: 4 | 6): Promise<Socket> {
    const socket = new Socket();
    socket.on("error", () => {});
    await new Promise<void>((resolveConnect, reject) => {
      socket.once("error", reject);
      socket.once("connect", () => resolveConnect());
      socket.connect({ host, port, family });
    });
    return socket;
  }

  test("TCP listener request parsing and completion encoding matches TCP codec", () => {
    const listen = parseNetworkRequests(
      rawRequest(10, 1, 2, [4, 127, 0, 0, 1, ...pushPort(8080), 7, 0, 0b101]),
    );
    expect(listen).toEqual([
      {
        kind: "listen",
        requestId: 1,
        socketId: 2,
        family: 4,
        address: "127.0.0.1",
        port: 8080,
        backlog: 7,
        nodelay: true,
        keepalive: false,
        reuseaddr: true,
      },
    ]);
    const accept = parseNetworkRequests(rawRequest(11, 3, 2, pushU64(4)));
    expect(accept).toEqual([
      { kind: "accept", requestId: 3, socketId: 2, acceptedSocketId: 4 },
    ]);
    for (const bad of [
      rawRequest(10, 1, 2, [4, 127, 0, 0, 1, ...pushPort(8080), 128, 0, 0]),
      rawRequest(10, 1, 2, [4, 127, 0, 0, 1, ...pushPort(8080), 1, 0, 0x08]),
      rawRequest(10, 1, 2, [4, 0, 0, 0, 0, ...pushPort(8080), 1, 0, 0]),
      rawRequest(10, 1, 2, [4, 127, 0, 0, 1, ...pushPort(0), 1, 0, 0]),
      rawRequest(10, 1, 2, [
        6,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1,
        ...pushPort(8080),
        1,
        0,
        0,
      ]),
      rawRequest(11, 3, 2, pushU64(0)),
      rawRequest(11, 3, 2, pushU64(2)),
    ]) {
      expect(() => parseNetworkRequests(bad)).toThrow();
    }
    expect(
      Array.from(encodeNetworkCompletion({ type: "listen_ok", requestId: 1 })),
    ).toEqual([17, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    expect(
      Array.from(
        encodeNetworkCompletion({ type: "listen_error", requestId: 2, error: 13 }),
      ),
    ).toEqual([18, 2, 0, 0, 0, 0, 0, 0, 0, 13, 0]);
    const acceptDone = encodeNetworkCompletion({
      type: "accept_ok",
      requestId: 3,
      localAddress: "127.0.0.1",
      localPort: 8080,
      peerAddress: "127.0.0.1",
      peerPort: 40000,
    });
    expect(Array.from(acceptDone)).toEqual([
      19,
      ...pushU64(3),
      4, 127, 0, 0, 1, ...pushPort(8080),
      4, 127, 0, 0, 1, ...pushPort(40000),
    ]);
    expect(
      Array.from(encodeNetworkCompletion({ type: "accept_error", requestId: 4, error: 13 })),
    ).toEqual([20, 4, 0, 0, 0, 0, 0, 0, 0, 13, 0]);
    for (const bad of [
      { type: "listen_error" as const, requestId: 1, error: 14 as never },
      { type: "accept_error" as const, requestId: 1, error: 0 as never },
      {
        type: "accept_ok" as const,
        requestId: 1,
        localAddress: "0.0.0.0",
        localPort: 8080,
        peerAddress: "127.0.0.1",
        peerPort: 40000,
      },
      {
        type: "accept_ok" as const,
        requestId: 1,
        localAddress: "127.0.0.1",
        localPort: 8080,
        peerAddress: "::1",
        peerPort: 40000,
      },
      {
        type: "accept_ok" as const,
        requestId: 1,
        localAddress: "::ffff:127.0.0.1",
        localPort: 8080,
        peerAddress: "::ffff:127.0.0.1",
        peerPort: 40000,
      },
    ]) {
      expect(() => encodeNetworkCompletion(bad)).toThrow();
    }
  });

  test("builder validates TCP inbound policy and combined 64-rule limit", async () => {
    const program = await fixture("hello");
    const ok = await Sandbox.builder()
      .program(program)
      .allowTcpInbound("127.0.0.1", 8080)
      .create();
    ok.close();
    await expect(
      Sandbox.builder().program(program).allowTcpInbound("0.0.0.0", 8080).create(),
    ).rejects.toThrow(/unspecified/i);
    await expect(
      Sandbox.builder().program(program).allowTcpInbound("localhost", 8080).create(),
    ).rejects.toThrow(/literal IP/i);
    let builder = Sandbox.builder().program(program);
    for (let port = 1; port <= 22; port++) builder = builder.allowTcp("127.0.0.1", port);
    for (let port = 1; port <= 21; port++) builder = builder.allowUdp("127.0.0.1", 1000 + port);
    for (let port = 1; port <= 22; port++) {
      builder = builder.allowTcpInbound("127.0.0.1", 2000 + port);
    }
    await expect(builder.create()).rejects.toThrow(/exceeds|limit/i);
    const result = await Sandbox.run({
      program,
      networkTcpInboundAllows: [{ host: "127.0.0.1", port: 8080 }],
    });
    expect(result.status).toBe("exited");
    expect(result.exitCode).toBe(0);
  });

  test("TcpTransport listens, accepts, transfers data, enforces policy and survives listener close", async () => {
    const port = await freeTcpPort();
    const transport = new TcpTransport({
      allowedInbound: [`127.0.0.1:${port}`],
    });
    const base = {
      kind: "listen" as const,
      socketId: 10,
      family: 4 as const,
      address: "127.0.0.1",
      port,
      backlog: 4,
      nodelay: true,
      keepalive: false,
      reuseaddr: false,
    };
    await expect(
      transport.listen({ ...base, requestId: 90, port: port === 65535 ? 1 : port + 1 }),
    ).rejects.toMatchObject({ code: "EACCES" });
    await expect(
      transport.listen({ ...base, requestId: 91, address: "0.0.0.0" }),
    ).rejects.toMatchObject({ code: "EACCES" });
    await expect(
      transport.listen({ ...base, requestId: 92, backlog: 128 }),
    ).rejects.toMatchObject({ code: "EINVAL" });
    await transport.listen({ ...base, requestId: 1 });
    expect(transport.openListeners).toBe(1);
    // Duplicate live listener maps EADDRINUSE.
    await expect(
      transport.listen({ ...base, requestId: 2, socketId: 12, reuseaddr: true }),
    ).rejects.toMatchObject({ code: "EADDRINUSE" });
    expect(transport.openListeners).toBe(1);

    const acceptPromise = transport.accept({
      kind: "accept",
      requestId: 3,
      socketId: 10,
      acceptedSocketId: 11,
    });
    const client = await connectClient("127.0.0.1", port, 4);
    const accepted = await acceptPromise;
    expect(accepted.localAddress).toBe("127.0.0.1");
    expect(accepted.localPort).toBe(port);
    expect(accepted.peerAddress).toBe("127.0.0.1");
    expect(accepted.peerPort).toBeGreaterThan(0);
    expect(transport.openSockets).toBe(1);
    expect(
      await transport.send({
        kind: "send",
        requestId: 4,
        socketId: 11,
        data: new TextEncoder().encode("hello"),
      }),
    ).toBe(5);
    const first = await new Promise<string>((resolveData) => {
      client.once("data", (chunk: Buffer) => resolveData(chunk.toString()));
    });
    expect(first).toBe("hello");
    client.write("world");
    const received = await transport.recv({
      kind: "recv",
      requestId: 5,
      socketId: 11,
      maxLen: 16,
    });
    expect("data" in received).toBe(true);
    if ("data" in received) {
      expect(new TextDecoder().decode(received.data)).toBe("world");
    }
    // Closing the listener leaves the delivered accepted child stream active.
    await transport.close({ kind: "close", requestId: 6, socketId: 10 });
    expect(transport.openListeners).toBe(0);
    const second = new Promise<string>((resolveData) => {
      client.once("data", (chunk: Buffer) => resolveData(chunk.toString()));
    });
    await transport.send({
      kind: "send",
      requestId: 7,
      socketId: 11,
      data: new TextEncoder().encode("still-open"),
    });
    expect(await second).toBe("still-open");
    const ended = new Promise<void>((resolveEnd) => client.once("end", () => resolveEnd()));
    await transport.shutdownWrite({ kind: "shutdown_write", requestId: 8, socketId: 11 });
    await ended;
    await transport.close({ kind: "close", requestId: 9, socketId: 11 });
    client.destroy();
    expect(transport.openSockets).toBe(0);

    // Cancel a pending accept by closing its listener, then reuse the port.
    await transport.listen({ ...base, requestId: 10, socketId: 20, reuseaddr: true });
    const pendingAccept = transport.accept({
      kind: "accept",
      requestId: 11,
      socketId: 20,
      acceptedSocketId: 21,
    });
    await transport.close({ kind: "close", requestId: 12, socketId: 20 });
    await expect(pendingAccept).rejects.toMatchObject({ code: "ENOTCONN" });
    expect(transport.openListeners).toBe(0);
    await transport.listen({ ...base, requestId: 13, socketId: 30, reuseaddr: true });
    expect(transport.openListeners).toBe(1);
    await transport.close({ kind: "close", requestId: 14, socketId: 30 });
    transport.dispose();
    expect(transport.openListeners).toBe(0);
    expect(transport.openSockets).toBe(0);
  });

  test("TcpTransport IPv6 listener and dispose cancel pending listener state", async () => {
    let port6: number;
    try {
      port6 = await freeTcpPort("::1");
    } catch {
      return;
    }
    const transport = new TcpTransport({
      allowedInbound: [`[::1]:${port6}`],
    });
    await transport.listen({
      kind: "listen",
      requestId: 1,
      socketId: 40,
      family: 6,
      address: "::1",
      port: port6,
      backlog: 2,
      nodelay: false,
      keepalive: true,
      reuseaddr: false,
    });
    const acceptPromise = transport.accept({
      kind: "accept",
      requestId: 2,
      socketId: 40,
      acceptedSocketId: 41,
    });
    const client = await connectClient("::1", port6, 6);
    const accepted = await acceptPromise;
    expect(accepted.localAddress).toBe("::1");
    expect(accepted.localPort).toBe(port6);
    expect(accepted.peerAddress).toBe("::1");
    const pendingAccept = transport.accept({
      kind: "accept",
      requestId: 3,
      socketId: 40,
      acceptedSocketId: 42,
    });
    transport.dispose();
    await expect(pendingAccept).rejects.toMatchObject({ code: "ENOTCONN" });
    expect(transport.openListeners).toBe(0);
    expect(transport.openSockets).toBe(0);
    client.destroy();
  });

  test("TcpTransport accepts queued connections that close before accept", async () => {
    const port = await freeTcpPort();
    const transport = new TcpTransport({ allowedInbound: [`127.0.0.1:${port}`] });
    const base = {
      kind: "listen" as const,
      family: 4 as const,
      address: "127.0.0.1",
      port,
      backlog: 4,
      nodelay: false,
      keepalive: false,
      reuseaddr: false,
    };
    try {
      await transport.listen({ ...base, requestId: 1, socketId: 100 });
      for (const mode of ["end", "reset"] as const) {
        const socketId = mode === "end" ? 101 : 102;
        const client = await connectClient("127.0.0.1", port, 4);
        const clientPort = client.localPort;
        if (clientPort === undefined) throw new Error("client has no local port");
        expect(clientPort).toBeGreaterThan(0);
        // Let the server accept the connection into its bounded queue.
        await sleep(20);
        if (mode === "end") {
          client.end();
        } else {
          client.destroy();
        }
        await sleep(20);
        const accepted = await transport.accept({
          kind: "accept",
          requestId: mode === "end" ? 2 : 3,
          socketId: 100,
          acceptedSocketId: socketId,
        });
        expect(accepted).toEqual({
          localAddress: "127.0.0.1",
          localPort: port,
          peerAddress: "127.0.0.1",
          peerPort: clientPort,
        });
        const recvOutcome = await transport
          .recv({ kind: "recv", requestId: mode === "end" ? 4 : 5, socketId, maxLen: 16 })
          .then(
            (value) => ({ value }),
            (error: unknown) => ({ error }),
          );
        if ("error" in recvOutcome) {
          expect(recvOutcome.error).toMatchObject({ code: "ECONNRESET" });
        } else {
          expect("eof" in recvOutcome.value && recvOutcome.value.eof).toBe(true);
        }
        await transport.close({ kind: "close", requestId: 10, socketId });
        client.destroy();
      }
    } finally {
      await transport.close({ kind: "close", requestId: 99, socketId: 100 });
      transport.dispose();
    }
  });

  test("TcpTransport bounds the accept queue and drops queued sockets on listener close", async () => {
    const waitClosed = (socket: Socket): Promise<boolean> =>
      Promise.race([
        new Promise<boolean>((resolveClose) => socket.once("close", () => resolveClose(true))),
        sleep(1000).then(() => false),
      ]);
    const port = await freeTcpPort();
    const transport = new TcpTransport({ allowedInbound: [`127.0.0.1:${port}`] });
    const base = {
      kind: "listen" as const,
      family: 4 as const,
      address: "127.0.0.1",
      port,
      backlog: 0,
      nodelay: false,
      keepalive: false,
      reuseaddr: false,
    };
    try {
      await transport.listen({ ...base, requestId: 1, socketId: 200 });
      const first = await connectClient("127.0.0.1", port, 4);
      const firstPort = first.localPort;
      if (firstPort === undefined) throw new Error("client has no local port");
      await sleep(20);
      // backlog 0 => capacity 1; additional connections are destroyed.
      for (let attempt = 0; attempt < 2; attempt++) {
        const excess = new Socket();
        excess.on("error", () => {});
        const closed = waitClosed(excess);
        excess.connect({ host: "127.0.0.1", port, family: 4 });
        expect(await closed).toBe(true);
      }
      const accepted = await transport.accept({
        kind: "accept",
        requestId: 2,
        socketId: 200,
        acceptedSocketId: 201,
      });
      expect(accepted.peerPort).toBe(firstPort);
      expect(accepted.localAddress).toBe("127.0.0.1");
      expect(accepted.localPort).toBe(port);
      await transport.close({ kind: "close", requestId: 3, socketId: 201 });
      first.destroy();
      await transport.close({ kind: "close", requestId: 4, socketId: 200 });
      expect(transport.openListeners).toBe(0);
    } finally {
      transport.dispose();
    }

    const port2 = await freeTcpPort();
    const transport2 = new TcpTransport({ allowedInbound: [`127.0.0.1:${port2}`] });
    let queuedClients: Socket[] = [];
    try {
      await transport2.listen({
        ...base,
        port: port2,
        backlog: 2,
        requestId: 10,
        socketId: 300,
      });
      queuedClients = await Promise.all([
        connectClient("127.0.0.1", port2, 4),
        connectClient("127.0.0.1", port2, 4),
        connectClient("127.0.0.1", port2, 4),
      ]);
      const closed = queuedClients.map((client) => waitClosed(client));
      await sleep(30);
      await transport2.close({ kind: "close", requestId: 11, socketId: 300 });
      expect(transport2.openListeners).toBe(0);
      for (const clientClosed of closed) {
        expect(await clientClosed).toBe(true);
      }
      // Listener close releases the port immediately for a fresh bind.
      await transport2.listen({
        ...base,
        port: port2,
        backlog: 2,
        requestId: 12,
        socketId: 301,
      });
      expect(transport2.openListeners).toBe(1);
      await transport2.close({ kind: "close", requestId: 13, socketId: 301 });
    } finally {
      for (const client of queuedClients) client.destroy();
      transport2.dispose();
    }
  });

  test("TcpTransport cancels a pending listen on close and dispose", async () => {
    for (const mode of ["close", "dispose"] as const) {
      const port = await freeTcpPort();
      const transport = new TcpTransport({ allowedInbound: [`127.0.0.1:${port}`] });
      try {
        const request = {
          kind: "listen" as const,
          requestId: 1,
          socketId: 400,
          family: 4 as const,
          address: "127.0.0.1",
          port,
          backlog: 4,
          nodelay: false,
          keepalive: false,
          reuseaddr: false,
        };
        const settled = transport.listen(request).then(
          () => "resolved" as const,
          (error: unknown) => error,
        );
        if (mode === "close") {
          await transport.close({ kind: "close", requestId: 2, socketId: 400 });
        } else {
          transport.dispose();
        }
        const outcome = await settled;
        expect(outcome).toMatchObject({ code: "ENOTCONN" });
        expect(transport.openListeners).toBe(0);
        // Allow any late "listening" callback to close its stale server.
        await sleep(20);
        if (mode === "close") {
          await transport.listen({ ...request, requestId: 3, socketId: 401 });
          expect(transport.openListeners).toBe(1);
          await transport.close({ kind: "close", requestId: 4, socketId: 401 });
        } else {
          const second = new TcpTransport({ allowedInbound: [`127.0.0.1:${port}`] });
          try {
            await second.listen({ ...request, requestId: 5, socketId: 402 });
            expect(second.openListeners).toBe(1);
            await second.close({ kind: "close", requestId: 6, socketId: 402 });
          } finally {
            second.dispose();
          }
        }
      } finally {
        transport.dispose();
      }
    }
  });

  test("TcpTransport canonicalizes IPv4-mapped inbound allowlist entries", async () => {
    const port = await freeTcpPort();
    const transport = new TcpTransport({
      allowedInbound: [`[::ffff:127.0.0.1]:${port}`],
    });
    try {
      await transport.listen({
        kind: "listen",
        requestId: 1,
        socketId: 500,
        family: 4,
        address: "127.0.0.1",
        port,
        backlog: 1,
        nodelay: false,
        keepalive: false,
        reuseaddr: false,
      });
      expect(transport.openListeners).toBe(1);
      await transport.close({ kind: "close", requestId: 2, socketId: 500 });
      expect(transport.openListeners).toBe(0);
    } finally {
      transport.dispose();
    }
  });
});


describe("Node/Bun TcpTransport with real TCP server fixtures", () => {
  async function freePort(host = "127.0.0.1"): Promise<number> {
    const probe = createServer();
    try {
      return await new Promise<number>((resolve, reject) => {
        probe.once("error", reject);
        probe.listen(0, host, () => {
          const addr = probe.address();
          if (addr === null || typeof addr === "string") reject(new Error("no address"));
          else resolve(addr.port);
        });
      });
    } finally {
      await new Promise<void>((resolveClose) => probe.close(() => resolveClose()));
    }
  }

  test("netserver fixture passes over real loopback TCP with explicit inbound policy", async () => {
    const port = await freePort();
    const transport = new TcpTransport({
      allowed: [`127.0.0.1:${port}`],
      allowedInbound: [`127.0.0.1:${port}`],
    });
    try {
      const program = await fixture("netserver");
      const result = await Sandbox.run({
        program,
        args: [String(port)],
        networkAllows: [{ host: "127.0.0.1", port }],
        networkTcpInboundAllows: [{ host: "127.0.0.1", port }],
        networkTransport: transport,
      });
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      expect(new TextDecoder().decode(result.stdout)).toBe(
        "socket=1\nbind=1\nlisten=1\naccept_errors=1\naccept=1\ndefaults=1\naccept_addr=1\nfifo=1\nclose_listener=1\ndone=1\n",
      );
      expect(transport.openListeners).toBe(0);
      expect(transport.openSockets).toBe(0);
    } finally {
      transport.dispose();
    }
  });

  test("netserver6 fixture passes over a ::1 listener when available", async () => {
    let port6: number;
    try {
      port6 = await freePort("::1");
    } catch {
      return;
    }
    const transport = new TcpTransport({
      allowed: [`[::1]:${port6}`, `127.0.0.1:${port6}`],
      allowedInbound: [`[::1]:${port6}`],
    });
    try {
      const program = await fixture("netserver6");
      const result = await Sandbox.run({
        program,
        args: [String(port6)],
        networkAllows: [
          { host: "::1", port: port6 },
          { host: "127.0.0.1", port: port6 },
        ],
        networkTcpInboundAllows: [{ host: "::1", port: port6 }],
        networkTransport: transport,
      });
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      expect(new TextDecoder().decode(result.stdout)).toBe(
        "socket=1\nlisten=1\naccept=1\ndone=1\n",
      );
      expect(transport.openListeners).toBe(0);
      expect(transport.openSockets).toBe(0);
    } finally {
      transport.dispose();
    }
  });

  test("netservertimeout and netserverfork fixtures pass over real loopback TCP", async () => {
    for (const [name, expected] of [
      ["netservertimeout", "timeout=1\ninherit=1\ndone=1\n"],
      ["netserverfork", "fork_accept=1\n"],
    ] as const) {
      const port = await freePort();
      const transport = new TcpTransport({
        allowed: [`127.0.0.1:${port}`],
        allowedInbound: [`127.0.0.1:${port}`],
      });
      try {
        const program = await fixture(name);
        const result = await Sandbox.run({
          program,
          args: [String(port)],
          networkAllows: [{ host: "127.0.0.1", port }],
          networkTcpInboundAllows: [{ host: "127.0.0.1", port }],
          networkTransport: transport,
        });
        expect(result.status).toBe("exited");
        expect(result.exitCode).toBe(0);
        expect(result.unsupportedSyscalls).toEqual([]);
        expect(new TextDecoder().decode(result.stdout)).toBe(expected);
        expect(transport.openListeners).toBe(0);
        expect(transport.openSockets).toBe(0);
      } finally {
        transport.dispose();
      }
    }
  });

  test("netserverdeny fixture default-denies inbound without a host listener", async () => {
    const program = await fixture("netserverdeny");
    for (const options of [
      { program },
      {
        program,
        networkAllows: [{ host: "127.0.0.1", port: 8080 }],
        networkTcpInboundAllows: [],
      },
    ]) {
      const result = await Sandbox.run(options);
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      expect(new TextDecoder().decode(result.stdout)).toBe("deny=1\ndone=1\n");
    }
  });

  test("mock transport pumps listen and accept requests without host sockets", async () => {
    const program = await fixture("netserverwait");
    const calls: NetworkRequest[] = [];
    const transport: NetworkTransport = {
      connect: async () => {
        throw new Error("unexpected connect");
      },
      send: async () => {
        throw new Error("unexpected send");
      },
      recv: async () => {
        throw new Error("unexpected recv");
      },
      shutdownWrite: async () => {
        throw new Error("unexpected shutdown");
      },
      close: async (request) => {
        calls.push(request);
      },
      listen: async (request) => {
        calls.push(request);
      },
      accept: async (request) => {
        calls.push(request);
        return {
          localAddress: "127.0.0.1",
          localPort: 8080,
          peerAddress: "127.0.0.1",
          peerPort: 40000,
        };
      },
    };
    const result = await Sandbox.run({
      program,
      args: ["8080"],
      networkTcpInboundAllows: [{ host: "127.0.0.1", port: 8080 }],
      networkTransport: transport,
    });
    expect(result.status).toBe("exited");
    expect(result.exitCode).toBe(0);
    expect(result.unsupportedSyscalls).toEqual([]);
    expect(new TextDecoder().decode(result.stdout)).toBe("serverwait=1\n");
    expect(calls.map((call) => call.kind)).toEqual([
      "listen",
      "accept",
      "accept",
      "close",
      "close",
      "close",
    ]);
    const listen = calls[0];
    const accept = calls[1];
    const standingAccept = calls[2];
    if (
      listen?.kind !== "listen" ||
      accept?.kind !== "accept" ||
      standingAccept?.kind !== "accept"
    ) {
      throw new Error("expected listen, accept, stood-up accept");
    }
    expect(listen).toMatchObject({
      family: 4,
      address: "127.0.0.1",
      port: 8080,
      backlog: 4,
      nodelay: false,
      keepalive: false,
      reuseaddr: false,
    });
    expect(listen.socketId).toBeGreaterThan(0);
    expect(accept.socketId).toBe(listen.socketId);
    expect(accept.acceptedSocketId).toBeGreaterThan(0);
    expect(accept.acceptedSocketId).not.toBe(listen.socketId);
    // The kernel re-arms one standing accept with a fresh pre-allocated child.
    expect(standingAccept.socketId).toBe(listen.socketId);
    expect(standingAccept.acceptedSocketId).toBeGreaterThan(0);
    expect(standingAccept.acceptedSocketId).not.toBe(accept.acceptedSocketId);
    expect(standingAccept.acceptedSocketId).not.toBe(listen.socketId);
    const closes = calls.filter(
      (call): call is Extract<NetworkRequest, { kind: "close" }> => call.kind === "close",
    );
    // Guest-closed accepted child, listener, then preemptively cancelled
    // standing-accept child.
    expect(closes.map((call) => call.socketId)).toEqual([
      accept.acceptedSocketId,
      listen.socketId,
      standingAccept.acceptedSocketId,
    ]);
  });

  test("missing listener methods and transport inbound policy fail clearly", async () => {
    const program = await fixture("netserverwait");
    const runOptions = {
      program,
      args: ["8080"],
      networkTcpInboundAllows: [{ host: "127.0.0.1", port: 8080 }],
    };
    const base: NetworkTransport = {
      connect: async () => {
        throw new Error("unexpected connect");
      },
      send: async () => {
        throw new Error("unexpected send");
      },
      recv: async () => {
        throw new Error("unexpected recv");
      },
      shutdownWrite: async () => {
        throw new Error("unexpected shutdown");
      },
      close: async () => {},
    };
    await expect(
      Sandbox.run({ ...runOptions, networkTransport: base }),
    ).rejects.toThrow(/networkTransport\.listen/);
    await expect(
      Sandbox.run({
        ...runOptions,
        networkTransport: { ...base, listen: async () => {} },
      }),
    ).rejects.toThrow(/networkTransport\.accept/);

    const transport = new TcpTransport({});
    try {
      await expect(
        transport.listen({
          kind: "listen",
          requestId: 1,
          socketId: 2,
          family: 4,
          address: "127.0.0.1",
          port: await freePort(),
          backlog: 4,
          nodelay: false,
          keepalive: false,
          reuseaddr: false,
        }),
      ).rejects.toMatchObject({ code: "EACCES" });
      expect(transport.openListeners).toBe(0);
    } finally {
      transport.dispose();
    }
  });
});

describe("UDP server codec, builder policy and UdpTransport binds", () => {
  const pushU64 = (value: number): number[] => {
    const out: number[] = [];
    let big = BigInt(value);
    for (let i = 0; i < 8; i++) {
      out.push(Number(big & 0xffn));
      big >>= 8n;
    }
    return out;
  };
  const pushPort = (port: number): number[] => [port & 0xff, (port >>> 8) & 0xff];
  function rawRequest(op: number, requestId: number, socketId: number, body: number[]): Uint8Array {
    return new Uint8Array([1, 0, 0, 0, op, ...pushU64(requestId), ...pushU64(socketId), ...body]);
  }
  async function freeUdpPort(host = "127.0.0.1"): Promise<number> {
    const probe = createSocket({ type: host.includes(":") ? "udp6" : "udp4" });
    probe.on("error", () => {});
    try {
      return await bindUdpSocket(probe, host);
    } finally {
      probe.close();
    }
  }
  async function makeUdpClient(host = "127.0.0.1"): Promise<{ socket: DgramSocket; port: number }> {
    const socket = createSocket({ type: host.includes(":") ? "udp6" : "udp4" });
    socket.on("error", () => {});
    const port = await bindUdpSocket(socket, host);
    return { socket, port };
  }

  test("UDP bind request parsing and completion encoding matches ABI 9 codec", () => {
    const v6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    expect(
      parseNetworkRequests(
        rawRequest(12, 1, 2, [4, 127, 0, 0, 1, ...pushPort(5353)]),
      ),
    ).toEqual([
      {
        kind: "udp_bind",
        requestId: 1,
        socketId: 2,
        family: 4,
        address: "127.0.0.1",
        port: 5353,
      },
    ]);
    expect(
      parseNetworkRequests(rawRequest(12, 3, 4, [6, ...v6, ...pushPort(5353)])),
    ).toEqual([
      {
        kind: "udp_bind",
        requestId: 3,
        socketId: 4,
        family: 6,
        address: "::1",
        port: 5353,
      },
    ]);
    for (const badBody of [
      // unspecified / port 0 / multicast / broadcast
      [4, 0, 0, 0, 0, ...pushPort(5353)],
      [4, 127, 0, 0, 1, ...pushPort(0)],
      [4, 224, 0, 0, 1, ...pushPort(5353)],
      [4, 255, 255, 255, 255, ...pushPort(5353)],
      // link-local and mapped IPv6 are not concrete canonical local endpoints
      [6, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, ...pushPort(5353)],
      [
        6,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1,
        ...pushPort(5353),
      ],
      [6, 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, ...pushPort(5353)],
      // invalid family
      [5, 127, 0, 0, 1, ...pushPort(5353)],
    ]) {
      expect(() => parseNetworkRequests(rawRequest(12, 1, 2, badBody))).toThrow();
    }
    expect(Array.from(encodeNetworkCompletion({ type: "udp_bind_ok", requestId: 5 }))).toEqual([
      21, ...pushU64(5), 0,
    ]);
    expect(
      Array.from(encodeNetworkCompletion({ type: "udp_bind_error", requestId: 6, error: 13 })),
    ).toEqual([22, ...pushU64(6), 13, 0]);
    for (const error of [0, 14]) {
      expect(() =>
        encodeNetworkCompletion({
          type: "udp_bind_error",
          requestId: 6,
          error: error as never,
        }),
      ).toThrow();
    }
  });

  test("builder validates UDP inbound policy and combined 64-rule limit", async () => {
    const program = await fixture("hello");
    const ok = await Sandbox.builder()
      .program(program)
      .allowUdpInbound("127.0.0.1", 5353)
      .create();
    ok.close();
    for (const bad of ["0.0.0.0", "::", "localhost", "224.0.0.1", "255.255.255.255", "fe80::1"]) {
      await expect(
        Sandbox.builder().program(program).allowUdpInbound(bad, 5353).create(),
      ).rejects.toThrow();
    }
    expect(() => Sandbox.builder().allowUdpInbound("127.0.0.1", 0)).toThrow();
    let builder = Sandbox.builder().program(program);
    for (let port = 1; port <= 22; port++) builder = builder.allowTcp("127.0.0.1", port);
    for (let port = 1; port <= 21; port++) builder = builder.allowUdp("127.0.0.1", 1000 + port);
    for (let port = 1; port <= 22; port++) {
      builder = builder.allowUdpInbound("127.0.0.1", 2000 + port);
    }
    await expect(builder.create()).rejects.toThrow(/exceeds|limit/i);
    const result = await Sandbox.run({
      program,
      networkUdpInboundAllows: [{ host: "127.0.0.1", port: 5353 }],
    });
    expect(result.status).toBe("exited");
    expect(result.exitCode).toBe(0);
  });

  test("UdpTransport binds exact endpoint, serves arbitrary sources and learned replies", async () => {
    const port = await freeUdpPort();
    const allowedTarget = createSocket({ type: "udp4" });
    allowedTarget.on("error", () => {});
    const actualAllowedTargetPort = await bindUdpSocket(allowedTarget, "127.0.0.1");
    const transport = new UdpTransport({
      allowed: [`127.0.0.1:${actualAllowedTargetPort}`],
      allowedInbound: [`127.0.0.1:${port}`],
    });
    const clients: DgramSocket[] = [];
    try {
      // Constructor validates concrete inbound allow entries.
      expect(() => new UdpTransport({ allowedInbound: ["0.0.0.0:80"] })).toThrow();
      expect(() => new UdpTransport({ allowedInbound: ["localhost:80"] })).toThrow();
      expect(() => new UdpTransport({ allowedInbound: ["127.0.0.1:0"] })).toThrow();
      expect(
        () => new UdpTransport({ allowedInbound: ["[::ffff:127.0.0.1]:80"] }),
      ).not.toThrow();

      const base = {
        kind: "udp_bind" as const,
        socketId: 10,
        family: 4 as const,
        address: "127.0.0.1",
        port,
      };
      await expect(
        transport.bind({ ...base, requestId: 1, port: port === 65535 ? 1 : port + 1 }),
      ).rejects.toMatchObject({ code: "EACCES" });
      await expect(
        transport.bind({ ...base, requestId: 2, address: "0.0.0.0" }),
      ).rejects.toMatchObject({ code: "EACCES" });
      await expect(transport.bind({ ...base, requestId: 3, port: 0 })).rejects.toMatchObject({
        code: "EINVAL",
      });
      await expect(
        transport.bind({ ...base, requestId: 4, family: 6 }),
      ).rejects.toMatchObject({ code: "EINVAL" });
      await expect(
        transport.bind({ ...base, requestId: 5, family: 4, address: "::ffff:127.0.0.1" }),
      ).rejects.toMatchObject({ code: "EACCES" });
      const outboundOnly = new UdpTransport({ allowed: [`127.0.0.1:${port}`] });
      await expect(outboundOnly.bind({ ...base, requestId: 6 })).rejects.toMatchObject({
        code: "EACCES",
      });
      outboundOnly.dispose();

      await transport.bind({ ...base, requestId: 1 });
      expect(transport.openSockets).toBe(1);
      // Duplicate live bind in this transport is deterministic EADDRINUSE.
      await expect(
        transport.bind({ ...base, requestId: 2, socketId: 11 }),
      ).rejects.toMatchObject({ code: "EADDRINUSE" });
      expect(transport.openSockets).toBe(1);
      // Duplicate bind from a separate transport is rejected by the host OS
      // because reuse is never enabled.
      const second = new UdpTransport({ allowedInbound: [`127.0.0.1:${port}`] });
      try {
        await expect(
          second.bind({ ...base, requestId: 3, socketId: 12 }),
        ).rejects.toMatchObject({ code: "EADDRINUSE" });
      } finally {
        second.dispose();
      }

      const client1 = await makeUdpClient();
      clients.push(client1.socket);
      const client2 = await makeUdpClient();
      clients.push(client2.socket);
      const receivedPromise = transport.recv({
        kind: "udp_recv",
        requestId: 4,
        socketId: 10,
        maxLen: 64,
      });
      client1.socket.send(Buffer.from("hello"), port, "127.0.0.1");
      const received = await receivedPromise;
      expect(received).toEqual({
        sourceAddress: "127.0.0.1",
        sourcePort: client1.port,
        data: new TextEncoder().encode("hello"),
      });
      const replyPromise = new Promise<Buffer>((resolveMessage) => {
        client1.socket.once("message", (msg) => resolveMessage(msg));
      });
      await transport.send({
        kind: "udp_send",
        requestId: 5,
        socketId: 10,
        family: 4,
        address: received.sourceAddress,
        port: received.sourcePort,
        data: new TextEncoder().encode("world"),
      });
      expect((await replyPromise).toString()).toBe("world");
      // Zero-length datagrams work in both directions from learned peers.
      const zeroPromise = transport.recv({
        kind: "udp_recv",
        requestId: 6,
        socketId: 10,
        maxLen: 64,
      });
      client1.socket.send(Buffer.alloc(0), port, "127.0.0.1");
      const zero = await zeroPromise;
      expect(zero.data.length).toBe(0);
      expect(zero.sourcePort).toBe(client1.port);
      const zeroReply = new Promise<Buffer>((resolveMessage) => {
        client1.socket.once("message", (msg) => resolveMessage(msg));
      });
      await transport.send({
        kind: "udp_send",
        requestId: 7,
        socketId: 10,
        family: 4,
        address: "127.0.0.1",
        port: client1.port,
        data: new Uint8Array(0),
      });
      expect((await zeroReply).length).toBe(0);
      // Unlearned sources remain denied.
      await expect(
        transport.send({
          kind: "udp_send",
          requestId: 8,
          socketId: 10,
          family: 4,
          address: "127.0.0.1",
          port: client2.port,
          data: new TextEncoder().encode("no"),
        }),
      ).rejects.toMatchObject({ code: "EACCES" });
      // Outbound-policy destinations still work from a bound socket.
      const targetMessage = new Promise<Buffer>((resolveMessage) => {
        allowedTarget.once("message", (msg) => resolveMessage(msg));
      });
      await transport.send({
        kind: "udp_send",
        requestId: 9,
        socketId: 10,
        family: 4,
        address: "127.0.0.1",
        port: actualAllowedTargetPort,
        data: new TextEncoder().encode("out"),
      });
      expect((await targetMessage).toString()).toBe("out");

      await transport.close({ kind: "udp_close", requestId: 10, socketId: 10 });
      expect(transport.openSockets).toBe(0);
      // Port release after close permits immediate rebind.
      await transport.bind({ ...base, requestId: 11, socketId: 13 });
      expect(transport.openSockets).toBe(1);
      await transport.close({ kind: "udp_close", requestId: 12, socketId: 13 });
      expect(transport.openSockets).toBe(0);
    } finally {
      for (const client of clients) client.close();
      allowedTarget.close();
      transport.dispose();
    }
  });

  test("UdpTransport bind maps failures, retries and cancels pending setup", async () => {
    const blocker = createSocket({ type: "udp4" });
    blocker.on("error", () => {});
    const port = await bindUdpSocket(blocker, "127.0.0.1");
    const transport = new UdpTransport({ allowedInbound: [`127.0.0.1:${port}`] });
    const request = {
      kind: "udp_bind" as const,
      requestId: 1,
      socketId: 1,
      family: 4 as const,
      address: "127.0.0.1",
      port,
    };
    try {
      await expect(transport.bind(request)).rejects.toMatchObject({ code: "EADDRINUSE" });
      expect(transport.openSockets).toBe(0);
    } finally {
      blocker.close();
    }
    try {
      // Retrying the same transport socket id succeeds once the OS port frees.
      await transport.bind({ ...request, requestId: 2 });
      expect(transport.openSockets).toBe(1);
      await transport.close({ kind: "udp_close", requestId: 3, socketId: 1 });
      expect(transport.openSockets).toBe(0);

      // A nonlocal concrete address surfaces synchronous host EADDRNOTAVAIL.
      const unavailable = new UdpTransport({ allowedInbound: ["192.0.2.1:5353"] });
      try {
        await expect(
          unavailable.bind({
            kind: "udp_bind",
            requestId: 4,
            socketId: 2,
            family: 4,
            address: "192.0.2.1",
            port: 5353,
          }),
        ).rejects.toMatchObject({ code: "EADDRNOTAVAIL" });
        expect(unavailable.openSockets).toBe(0);
      } finally {
        unavailable.dispose();
      }

      for (const mode of ["close", "dispose"] as const) {
        const cancelPort = await freeUdpPort();
        const cancelling = new UdpTransport({
          allowedInbound: [`127.0.0.1:${cancelPort}`],
        });
        try {
          const bindRequest = {
            kind: "udp_bind" as const,
            requestId: 5,
            socketId: 5,
            family: 4 as const,
            address: "127.0.0.1",
            port: cancelPort,
          };
          const settled = cancelling.bind(bindRequest).then(
            () => "resolved" as const,
            (error: unknown) => error,
          );
          if (mode === "close") {
            await cancelling.close({ kind: "udp_close", requestId: 6, socketId: 5 });
          } else {
            cancelling.dispose();
          }
          expect(await settled).toMatchObject({ code: "ENOTCONN" });
          expect(cancelling.openSockets).toBe(0);
          await sleep(20);
          // Any late listening event closes the stale socket; the port is free.
          const replacement = new UdpTransport({
            allowedInbound: [`127.0.0.1:${cancelPort}`],
          });
          try {
            await replacement.bind({ ...bindRequest, requestId: 7, socketId: 7 });
            expect(replacement.openSockets).toBe(1);
            await replacement.close({ kind: "udp_close", requestId: 8, socketId: 7 });
          } finally {
            replacement.dispose();
          }
          if (mode === "close") {
            await cancelling.bind({ ...bindRequest, requestId: 9, socketId: 9 });
            expect(cancelling.openSockets).toBe(1);
            await cancelling.close({ kind: "udp_close", requestId: 10, socketId: 9 });
          }
        } finally {
          cancelling.dispose();
        }
      }
    } finally {
      transport.dispose();
    }
  });

  test("UdpTransport binds concrete IPv6 endpoints and serves learned replies", async () => {
    let port6: number;
    try {
      port6 = await freeUdpPort("::1");
    } catch {
      return;
    }
    const transport = new UdpTransport({ allowedInbound: [`[::1]:${port6}`] });
    const client = createSocket({ type: "udp6" });
    client.on("error", () => {});
    try {
      await transport.bind({
        kind: "udp_bind",
        requestId: 1,
        socketId: 20,
        family: 6,
        address: "::1",
        port: port6,
      });
      expect(transport.openSockets).toBe(1);
      const clientPort = await bindUdpSocket(client, "::1");
      const receiving = transport.recv({
        kind: "udp_recv",
        requestId: 2,
        socketId: 20,
        maxLen: 64,
      });
      client.send(Buffer.from("v6"), port6, "::1");
      const datagram = await receiving;
      expect(datagram).toEqual({
        sourceAddress: "::1",
        sourcePort: clientPort,
        data: new TextEncoder().encode("v6"),
      });
      const reply = new Promise<Buffer>((resolveMessage) => {
        client.once("message", (msg) => resolveMessage(msg));
      });
      await transport.send({
        kind: "udp_send",
        requestId: 3,
        socketId: 20,
        family: 6,
        address: "::1",
        port: clientPort,
        data: new TextEncoder().encode("ok"),
      });
      expect((await reply).toString()).toBe("ok");
    } finally {
      client.close();
      transport.dispose();
    }
  });

  test("UdpTransport bind learns at most 128 peers FIFO", async () => {
    const port = await freeUdpPort();
    const transport = new UdpTransport({ allowedInbound: [`127.0.0.1:${port}`] });
    const clients: DgramSocket[] = [];
    try {
      await transport.bind({
        kind: "udp_bind",
        requestId: 1,
        socketId: 30,
        family: 4,
        address: "127.0.0.1",
        port,
      });
      let firstPort = 0;
      let lastPort = 0;
      for (let index = 0; index < 129; index++) {
        const client = await makeUdpClient();
        clients.push(client.socket);
        if (index === 0) firstPort = client.port;
        lastPort = client.port;
        const receiving = transport.recv({
          kind: "udp_recv",
          requestId: 100 + index,
          socketId: 30,
          maxLen: 8,
        });
        client.socket.send(Buffer.from([index & 0xff]), port, "127.0.0.1");
        const datagram = await receiving;
        expect(datagram.sourcePort).toBe(client.port);
      }
      await expect(
        transport.send({
          kind: "udp_send",
          requestId: 2,
          socketId: 30,
          family: 4,
          address: "127.0.0.1",
          port: firstPort,
          data: new Uint8Array([1]),
        }),
      ).rejects.toMatchObject({ code: "EACCES" });
      const newest = clients.at(-1)!;
      const reply = new Promise<Buffer>((resolveMessage) => {
        newest.once("message", (msg) => resolveMessage(msg));
      });
      await transport.send({
        kind: "udp_send",
        requestId: 3,
        socketId: 30,
        family: 4,
        address: "127.0.0.1",
        port: lastPort,
        data: new Uint8Array([9]),
      });
      expect(Array.from(await reply)).toEqual([9]);
    } finally {
      for (const client of clients) client.close();
      transport.dispose();
    }
  }, 15_000);

  test("udpserver fixture passes over real loopback UDP via UdpTransport", async () => {
    const port = await freeUdpPort();
    const transport = new UdpTransport({
      allowed: [`127.0.0.1:${port}`],
      allowedInbound: [`127.0.0.1:${port}`],
    });
    try {
      const program = await fixture("udpserver");
      const result = await Sandbox.run({
        program,
        args: [String(port)],
        networkUdpAllows: [{ host: "127.0.0.1", port }],
        networkUdpInboundAllows: [{ host: "127.0.0.1", port }],
        datagramTransport: transport,
      });
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      expect(result.stderr.length).toBe(0);
      expect(new TextDecoder().decode(result.stdout)).toBe(
        "socket=1\nmalformed=1\nbind=1\nconflict=1\nsource=1\nreply=1\nzero=1\nmeta=1\npoll=1\nepoll=1\ntimeout=1\nconnect=1\nrebind=1\ndone=1\n",
      );
      expect(transport.openSockets).toBe(0);
    } finally {
      transport.dispose();
    }
  });

  test("udpserver6 fixture passes over real loopback UDP when IPv6 is available", async () => {
    let port: number;
    try {
      port = await freeUdpPort("::1");
    } catch {
      return;
    }
    const transport = new UdpTransport({
      allowed: [`[::1]:${port}`],
      allowedInbound: [`[::1]:${port}`],
    });
    try {
      const program = await fixture("udpserver6");
      const result = await Sandbox.run({
        program,
        args: [String(port)],
        networkUdpAllows: [{ host: "::1", port }],
        networkUdpInboundAllows: [{ host: "::1", port }],
        datagramTransport: transport,
      });
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      expect(result.stderr.length).toBe(0);
      expect(new TextDecoder().decode(result.stdout)).toBe(
        "malformed=1\nsocket=1\nbind=1\nconflict=1\nsource=1\nreply=1\nrebind=1\ndone=1\n",
      );
      expect(transport.openSockets).toBe(0);
    } finally {
      transport.dispose();
    }
  });

  test("udpserverdeny fixture default-denies inbound across policies without host requests", async () => {
    const program = await fixture("udpserverdeny");
    for (const options of [
      { program },
      { program, networkTcpInboundAllows: [{ host: "127.0.0.1", port: 8080 }] },
      { program, networkUdpAllows: [{ host: "127.0.0.1", port: 8080 }] },
      { program, networkAllows: [{ host: "127.0.0.1", port: 8080 }] },
    ]) {
      const result = await Sandbox.run(options);
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(result.unsupportedSyscalls).toEqual([]);
      expect(new TextDecoder().decode(result.stdout)).toBe("deny=1\ndone=1\n");
    }
  });

  test("mock transport pumps udp_bind/recv/send and reports missing bind clearly", async () => {
    const program = await fixture("udpserverwait");
    const calls: NetworkRequest[] = [];
    let releaseSecondRecv: (() => void) | undefined;
    let recvCount = 0;
    const transport: DatagramTransport = {
      bind: async (request) => {
        calls.push(request);
      },
      open: async () => {
        throw new Error("unexpected udp open");
      },
      send: async (request) => {
        calls.push(request);
        // Let the guest's second blocking receive complete only after the
        // first queued reply has reached the host transport.
        releaseSecondRecv?.();
        releaseSecondRecv = undefined;
      },
      recv: async (request) => {
        calls.push(request);
        const index = recvCount++;
        if (index > 0) {
          await new Promise<void>((resolveRecv) => {
            const fallback = setTimeout(() => {
              releaseSecondRecv = undefined;
              resolveRecv();
            }, 250);
            releaseSecondRecv = () => {
              clearTimeout(fallback);
              resolveRecv();
            };
          });
        }
        return {
          sourceAddress: "127.0.0.1",
          sourcePort: 40000,
          data: new TextEncoder().encode(index === 0 ? "hi" : "yo"),
        };
      },
      close: async (request) => {
        calls.push(request);
      },
    };
    const result = await Sandbox.run({
      program,
      args: ["8080"],
      networkUdpInboundAllows: [{ host: "127.0.0.1", port: 8080 }],
      datagramTransport: transport,
    });
    expect(result.status).toBe("exited");
    expect(result.exitCode).toBe(0);
    expect(result.unsupportedSyscalls).toEqual([]);
    expect(new TextDecoder().decode(result.stdout)).toBe(
      "recv=2 data=hi send=2\nrecv=2 data=yo send=2\n",
    );
    const kinds = calls.map((call) => call.kind);
    expect(kinds[0]).toBe("udp_bind");
    expect(kinds).toContain("udp_recv");
    expect(kinds).toContain("udp_send");
    expect(kinds.at(-1)).toBe("udp_close");
    const bind = calls[0];
    if (bind?.kind !== "udp_bind") throw new Error("expected udp_bind");
    expect(bind).toMatchObject({
      family: 4,
      address: "127.0.0.1",
      port: 8080,
    });
    expect(bind.requestId).toBeGreaterThan(0);
    expect(bind.socketId).toBeGreaterThan(0);
    const recv = calls.find(
      (call): call is Extract<NetworkRequest, { kind: "udp_recv" }> =>
        call.kind === "udp_recv",
    );
    expect(recv).toMatchObject({ maxLen: 65_536 });
    const send = calls.find(
      (call): call is Extract<NetworkRequest, { kind: "udp_send" }> =>
        call.kind === "udp_send",
    );
    expect(send).toMatchObject({
      family: 4,
      address: "127.0.0.1",
      port: 40000,
    });
    expect(send === undefined ? [] : Array.from(send.data)).toEqual(
      Array.from(new TextEncoder().encode("hi")),
    );

    const missingBind: DatagramTransport = {
      open: async () => {
        throw new Error("unexpected udp open");
      },
      send: async () => {
        throw new Error("unexpected udp send");
      },
      recv: async () => {
        throw new Error("unexpected udp recv");
      },
      close: async () => {},
    };
    await expect(
      Sandbox.run({
        program,
        args: ["8080"],
        networkUdpInboundAllows: [{ host: "127.0.0.1", port: 8080 }],
        datagramTransport: missingBind,
      }),
    ).rejects.toThrow(/datagramTransport\.bind/);

    const tcpStub: NetworkTransport = {
      connect: async () => {
        throw new Error("unexpected connect");
      },
      send: async () => {
        throw new Error("unexpected send");
      },
      recv: async () => {
        throw new Error("unexpected recv");
      },
      shutdownWrite: async () => {
        throw new Error("unexpected shutdown");
      },
      close: async () => {},
    };
    await expect(
      Sandbox.run({
        program,
        args: ["8080"],
        networkUdpInboundAllows: [{ host: "127.0.0.1", port: 8080 }],
        networkTransport: tcpStub,
      }),
    ).rejects.toThrow(/datagramTransport/);
  });

  test("UdpTransport bind does not learn sources dropped at the queue bound", async () => {
    const port = await freeUdpPort();
    const transport = new UdpTransport({ allowedInbound: [`127.0.0.1:${port}`] });
    const clients: DgramSocket[] = [];
    try {
      await transport.bind({
        kind: "udp_bind",
        requestId: 1,
        socketId: 31,
        family: 4,
        address: "127.0.0.1",
        port,
      });
      const first = await makeUdpClient();
      clients.push(first.socket);
      const receiving = transport.recv({
        kind: "udp_recv",
        requestId: 2,
        socketId: 31,
        maxLen: 8,
      });
      first.socket.send(Buffer.from("q"), port, "127.0.0.1");
      const got = await receiving;
      expect(got.sourcePort).toBe(first.port);

      // With no pending receive, the 64-packet host queue fills; later
      // distinct sources are dropped and must not evict the learned source.
      for (let i = 0; i < 140; i++) {
        const client = await makeUdpClient();
        clients.push(client.socket);
        client.socket.send(Buffer.from([i & 0xff]), port, "127.0.0.1");
        await sleep(1);
      }
      await sleep(20);
      const reply = new Promise<Buffer>((resolveMessage) => {
        first.socket.once("message", (msg) => resolveMessage(msg));
      });
      await transport.send({
        kind: "udp_send",
        requestId: 3,
        socketId: 31,
        family: 4,
        address: "127.0.0.1",
        port: first.port,
        data: new TextEncoder().encode("ok"),
      });
      expect((await reply).toString()).toBe("ok");
    } finally {
      for (const client of clients) client.close();
      transport.dispose();
    }
  }, 15_000);
});

describe("phase0 network resume and transport fail-closed hardening", () => {
  test("step_limit network run keeps in-flight recv and rejects changed transports", async () => {
    const program = await fixture("netresume");
    let firstRecvRequestId: number | undefined;
    let resolveRecv: ((value: { data: Uint8Array }) => void) | undefined;
    const recvRequestCounts = new Map<number, number>();
    const transport: NetworkTransport = {
      connect: async () => ({ localAddress: "127.0.0.1", localPort: 40010 }),
      send: async () => {
        throw new Error("unexpected send");
      },
      recv: async (request) => {
        const count = (recvRequestCounts.get(request.requestId) ?? 0) + 1;
        recvRequestCounts.set(request.requestId, count);
        if (count > 1) {
          throw Object.assign(new Error("duplicate recv request id"), { code: "EIO" });
        }
        if (firstRecvRequestId === undefined) {
          firstRecvRequestId = request.requestId;
          return await new Promise<{ data: Uint8Array }>((resolve) => {
            resolveRecv = resolve;
          });
        }
        // Later prefetch requests from the kernel stream window after the
        // first payload is delivered end cleanly.
        return { eof: true };
      },
      shutdownWrite: async () => {
        throw new Error("unexpected shutdown");
      },
      close: async () => {},
    };
    const sandbox = await Sandbox.builder()
      .program(program)
      .allowTcp("127.0.0.1", 8080)
      .maxSteps(30_000)
      .create();
    try {
      let result = await sandbox.run({ networkTransport: transport });
      expect(result.status).toBe("step_limit");
      expect(firstRecvRequestId).toBeDefined();
      expect(recvRequestCounts.get(firstRecvRequestId!)).toBe(1);
      const pending = sandbox.pendingNetworkRequests();
      expect(pending).toHaveLength(1);
      expect(pending[0]?.kind).toBe("recv");
      expect(resolveRecv).toBeDefined();

      // A pending network run cannot silently switch to a different transport
      // or to a non-network run(); both must fail closed.
      const other: NetworkTransport = { ...transport };
      await expect(sandbox.run({ networkTransport: other })).rejects.toThrow(
        /incomplete network run/,
      );
      await expect(sandbox.run()).rejects.toThrow("pending network I/O");

      resolveRecv!({ data: new TextEncoder().encode("hello") });
      let resumes = 0;
      while (result.status === "step_limit" && resumes < 20) {
        resumes += 1;
        result = await sandbox.run({ networkTransport: transport });
      }
      expect(result.status).toBe("exited");
      expect(result.exitCode).toBe(0);
      expect(new TextDecoder().decode(result.stdout)).toBe("resume_ok=1\n");
      expect(recvRequestCounts.get(firstRecvRequestId!)).toBe(1);
    } finally {
      sandbox.close();
    }
  });

  test("TcpTransport rejects duplicate live socket ids without replacing existing sockets", async () => {
    const server = await startEchoServer();
    const transport = new TcpTransport({
      allowed: [{ host: "127.0.0.1", port: server.port }],
    });
    try {
      const first = transport.connect({
        kind: "connect",
        requestId: 1,
        socketId: 7,
        family: 4,
        address: "127.0.0.1",
        port: server.port,
        nodelay: false,
        keepalive: false,
      });
      const duplicate = transport.connect({
        kind: "connect",
        requestId: 2,
        socketId: 7,
        family: 4,
        address: "127.0.0.1",
        port: server.port,
        nodelay: false,
        keepalive: false,
      });
      await expect(duplicate).rejects.toMatchObject({ code: "EIO" });
      await expect(first).resolves.toEqual({
        localAddress: "127.0.0.1",
        localPort: expect.any(Number),
      });
      expect(transport.openSockets).toBe(1);
      await transport.close({ kind: "close", requestId: 3, socketId: 7 });
      expect(transport.openSockets).toBe(0);

      const listenPort = await closedLoopbackPort();
      const inbound = new TcpTransport({
        allowedInbound: [{ host: "127.0.0.1", port: listenPort }],
      });
      try {
        await inbound.listen!({
          kind: "listen",
          requestId: 4,
          socketId: 9,
          family: 4,
          address: "127.0.0.1",
          port: listenPort,
          backlog: 4,
          nodelay: false,
          keepalive: false,
          reuseaddr: false,
        });
        await expect(
          inbound.listen!({
            kind: "listen",
            requestId: 5,
            socketId: 9,
            family: 4,
            address: "127.0.0.1",
            port: listenPort,
            backlog: 4,
            nodelay: false,
            keepalive: false,
            reuseaddr: false,
          }),
        ).rejects.toMatchObject({ code: "EIO" });
        expect(inbound.openListeners).toBe(1);
        await inbound.close({ kind: "close", requestId: 6, socketId: 9 });
        expect(inbound.openListeners).toBe(0);
      } finally {
        inbound.dispose?.();
      }
    } finally {
      transport.dispose?.();
      await server.close();
    }
  });
});
