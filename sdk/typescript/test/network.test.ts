import { describe, expect, test } from "bun:test";
import { createServer, type Server, type Socket } from "node:net";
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
  type NetworkCompletion,
  type NetworkRequest,
  type NetworkTransport,
} from "../src/index";
import { TcpTransport } from "../src/network";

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
        error: 12 as never,
      }),
    ).toThrow();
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
