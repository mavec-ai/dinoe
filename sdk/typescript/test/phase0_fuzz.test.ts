// Phase 0 deterministic fuzz/property tests for the TypeScript network codec.
// Fixed-seed xorshift keeps failures reproducible in CI.
import { describe, expect, test } from "bun:test";

import {
  NetworkCodecError,
  encodeNetworkCompletion,
  formatIpAddress,
  localEndpointViolation,
  parseIpLiteral,
  parseNetworkRequests,
  remoteEndpointViolation,
  udpLocalEndpointViolation,
  type NetworkCompletion,
} from "../src/index";

class Rng {
  #state: bigint;
  constructor(seed: bigint) {
    this.#state = seed;
  }
  nextU64(): bigint {
    let x = this.#state;
    x ^= x >> 12n;
    x ^= (x << 25n) & 0xffffffffffffffffn;
    x ^= x >> 27n;
    this.#state = x & 0xffffffffffffffffn;
    return (x * 0x2545f4914f6cdd1dn) & 0xffffffffffffffffn;
  }
  nextU32(): number {
    return Number(this.nextU64() >> 32n);
  }
  below(upper: number): number {
    return upper <= 0 ? 0 : Number(this.nextU64() % BigInt(upper));
  }
  byte(): number {
    return Number(this.nextU64() >> 56n);
  }
  bytes(len: number): Uint8Array {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = this.byte();
    return out;
  }
}

function connectSeed(): Uint8Array {
  const out: number[] = [1, 0, 0, 0, 1];
  for (const id of [1, 2]) {
    let value = BigInt(id);
    for (let i = 0; i < 8; i++) {
      out.push(Number(value & 0xffn));
      value >>= 8n;
    }
  }
  out.push(4, 127, 0, 0, 1, 80, 0, 0);
  return new Uint8Array(out);
}

function completionType(rng: Rng): string {
  const types = [
    "connect_ok",
    "connect_error",
    "send_ok",
    "send_error",
    "recv_data",
    "recv_eof",
    "recv_error",
    "shutdown_ok",
    "shutdown_error",
    "close_ok",
    "udp_open_ok",
    "udp_open_error",
    "udp_send_ok",
    "udp_send_error",
    "udp_recv_data",
    "udp_recv_error",
    "udp_bind_ok",
    "udp_bind_error",
    "listen_ok",
    "listen_error",
    "accept_ok",
    "accept_error",
    "unknown_type",
  ];
  return types[rng.below(types.length)]!;
}

describe("phase0 deterministic network codec fuzz", () => {
  test("parseNetworkRequests only returns valid arrays or NetworkCodecError", () => {
    const rng = new Rng(0x0e7a_0a4c_2026_1225n);
    const seed = connectSeed();
    expect(parseNetworkRequests(seed)).toHaveLength(1);

    const inputs: Uint8Array[] = [];
    for (let len = 0; len <= seed.length; len++) inputs.push(seed.slice(0, len));
    for (let i = 0; i < 800; i++) {
      const len = rng.below(320);
      inputs.push(rng.bytes(len));
    }
    for (let i = 0; i < 400; i++) {
      const candidate = seed.slice();
      const flips = 1 + rng.below(4);
      for (let j = 0; j < flips; j++) {
        candidate[rng.below(candidate.length)]! ^= rng.byte();
      }
      inputs.push(candidate);
    }

    for (const input of inputs) {
      try {
        const requests = parseNetworkRequests(input);
        expect(Array.isArray(requests)).toBe(true);
        for (const request of requests) {
          expect(typeof request.kind).toBe("string");
          expect(Number.isSafeInteger(request.requestId)).toBe(true);
          expect(Number.isSafeInteger(request.socketId)).toBe(true);
        }
      } catch (error) {
        expect(error).toBeInstanceOf(NetworkCodecError);
      }
    }
  });

  test("decode length prefixes reject before allocating oversized payloads", () => {
    // Send op with declared 64 KiB+1 length but no body.
    const bytes = new Uint8Array(4 + 1 + 8 + 8 + 4);
    bytes[0] = 1; // count = 1
    bytes[4] = 2; // Send
    bytes[5] = 1; // request_id = 1 (LE)
    bytes[13] = 2; // socket_id = 2
    const length = 64 * 1024 + 1;
    bytes[21] = length & 0xff;
    bytes[22] = (length >> 8) & 0xff;
    bytes[23] = (length >> 16) & 0xff;
    bytes[24] = (length >> 24) & 0xff;
    expect(() => parseNetworkRequests(bytes)).toThrow(NetworkCodecError);
    // Huge declared request count must reject immediately.
    expect(() => parseNetworkRequests(new Uint8Array([255, 255, 255, 255]))).toThrow(NetworkCodecError);
  });

  test("parseIpLiteral/formatIpAddress round-trip and random strings are total", () => {
    const rng = new Rng(0x1234_5678_9abc_def0n);
    const alphabet = "0123456789abcdefABCDEF:.g-z[]% /";
    for (let i = 0; i < 1500; i++) {
      const len = rng.below(48);
      let text = "";
      for (let j = 0; j < len; j++) text += alphabet[rng.below(alphabet.length)]!;
      const parsed = parseIpLiteral(text);
      if (parsed === null) continue;
      expect([4, 6]).toContain(parsed.family);
      expect(parsed.bytes.length).toBe(parsed.family === 4 ? 4 : 16);
      const formatted = formatIpAddress(parsed.family, parsed.bytes);
      const reparsed = parseIpLiteral(formatted);
      expect(reparsed).not.toBeNull();
      expect(reparsed!.family).toBe(parsed.family);
      expect(Array.from(reparsed!.bytes)).toEqual(Array.from(parsed.bytes));
    }
    const mapped = parseIpLiteral("::ffff:127.0.0.1");
    expect(mapped).not.toBeNull();
    expect(mapped!.family).toBe(4);
    expect(Array.from(mapped!.bytes)).toEqual([127, 0, 0, 1]);
  });

  test("endpoint validators are total and consistent on random inputs", () => {
    const rng = new Rng(0xdead_beef_cafe_f00dn);
    for (let i = 0; i < 1500; i++) {
      const family = rng.below(2) === 0 ? 4 : 6;
      const bytes = rng.bytes(family === 4 ? 4 : 16);
      const port = rng.below(4) === 0 ? rng.nextU32() % 70000 : rng.below(65536);
      const remote = remoteEndpointViolation(family, bytes, port);
      const local = localEndpointViolation(family, bytes, port);
      const udpLocal = udpLocalEndpointViolation(family, bytes, port);
      for (const result of [remote, local, udpLocal]) {
        expect(result === null || typeof result === "string").toBe(true);
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        expect(remote).not.toBeNull();
        expect(local).not.toBeNull();
        expect(udpLocal).not.toBeNull();
      }
    }
    // Wildcard unspecified is accepted only for host-reported UDP local endpoints.
    expect(remoteEndpointViolation(4, new Uint8Array([0, 0, 0, 0]), 53)).not.toBeNull();
    expect(localEndpointViolation(4, new Uint8Array([0, 0, 0, 0]), 53)).not.toBeNull();
    expect(udpLocalEndpointViolation(4, new Uint8Array([0, 0, 0, 0]), 53)).toBeNull();
    expect(udpLocalEndpointViolation(6, new Uint8Array(16), 53)).toBeNull();
  });

  test("encodeNetworkCompletion either encodes bytes or throws NetworkCodecError", () => {
    const rng = new Rng(0x0bad_f00d_2026_1225n);
    const addressPool = ["127.0.0.1", "0.0.0.0", "::1", "::", "224.0.0.1", "fe80::1", "bad", ""];
    for (let i = 0; i < 800; i++) {
      const type = completionType(rng);
      const requestId =
        rng.below(5) === 0 ? [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, Number.NaN][rng.below(5)]! : 1 + rng.below(1000);
      const port = rng.below(4) === 0 ? rng.below(70000) : 1 + rng.below(65535);
      const error = rng.below(4) === 0 ? rng.below(20) : 1 + rng.below(13);
      const bytes = rng.bytes(rng.below(32));
      const completion = {
        type,
        requestId,
        localAddress: addressPool[rng.below(addressPool.length)]!,
        localPort: port,
        peerAddress: addressPool[rng.below(addressPool.length)]!,
        peerPort: port,
        sourceAddress: addressPool[rng.below(addressPool.length)]!,
        sourcePort: port,
        error,
        bytes: rng.below(5) === 0 ? rng.below(100_000) : rng.below(16),
        data: bytes,
      } as unknown as NetworkCompletion;
      try {
        const encoded = encodeNetworkCompletion(completion);
        expect(encoded).toBeInstanceOf(Uint8Array);
        expect(encoded.length).toBeGreaterThan(0);
        expect(encoded.length).toBeLessThanOrEqual(4 + 64 * 1024 + 64);
      } catch (err) {
        expect(err).toBeInstanceOf(NetworkCodecError);
      }
    }
  });
});
