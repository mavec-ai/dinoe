// Internal shared host-side I/O helpers for the control plane and image cache.
//
// These helpers are deliberately not re-exported from the package entry point:
// they are implementation details shared by `control.ts` and `image-cache.ts`.

import { type FileHandle, lstat, open } from "node:fs/promises";

import { DinoeError } from "./index";

const decoder = new TextDecoder("utf-8", { fatal: true });

export class DinoeControlError extends DinoeError {}

export function asDinoeError(error: unknown): DinoeError {
  if (error instanceof DinoeError) return error;
  if (error instanceof Error) return new DinoeControlError(error.message);
  return new DinoeControlError(String(error));
}

export function errno(error: unknown): string | undefined {
  return typeof error === "object" && error !== null && "code" in error
    ? String((error as { code?: unknown }).code)
    : undefined;
}

export async function realDirState(
  path: string,
  label: string,
  prefix: string,
): Promise<boolean> {
  let st;
  try {
    st = await lstat(path);
  } catch (error) {
    if (errno(error) === "ENOENT") return false;
    throw error;
  }
  if (!st.isDirectory()) {
    throw new DinoeControlError(`${prefix}${label} ${path} is not a real directory`);
  }
  return true;
}

export function decodeStrictUtf8(bytes: Uint8Array, message: string): string {
  try {
    return decoder.decode(bytes);
  } catch {
    throw new DinoeControlError(message);
  }
}

export type BoundedRead =
  | { kind: "ok"; data: Uint8Array }
  | { kind: "missing" }
  | { kind: "not-regular" }
  | { kind: "too-large" };

export async function readHandleBounded(
  handle: FileHandle,
  max: number,
): Promise<Uint8Array | undefined> {
  // Returns undefined when the file grows beyond `max` while being read.
  const chunks: Uint8Array[] = [];
  let total = 0;
  const chunkSize = Math.min(64 * 1024, max + 1);
  const buffer = new Uint8Array(chunkSize);
  for (;;) {
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
    if (bytesRead === 0) break;
    total += bytesRead;
    if (total > max) return undefined;
    chunks.push(buffer.slice(0, bytesRead));
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

export async function readBounded(path: string, max: number): Promise<BoundedRead> {
  let st;
  try {
    st = await lstat(path);
  } catch (error) {
    if (errno(error) === "ENOENT") return { kind: "missing" };
    throw error;
  }
  if (!st.isFile()) return { kind: "not-regular" };
  if (st.size > max) return { kind: "too-large" };
  let handle;
  try {
    handle = await open(path, "r");
  } catch (error) {
    if (errno(error) === "ENOENT") return { kind: "missing" };
    throw error;
  }
  try {
    const fst = await handle.stat();
    if (!fst.isFile()) return { kind: "not-regular" };
    if (fst.size > max) return { kind: "too-large" };
    const data = await readHandleBounded(handle, max);
    if (data === undefined) return { kind: "too-large" };
    return { kind: "ok", data };
  } finally {
    await handle.close();
  }
}

export function hasDuplicateTopLevelKey(text: string): boolean {
  let depth = 0;
  let i = 0;
  const keys = new Set<string>();
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      let escaped = false;
      while (j < text.length) {
        const c = text[j];
        if (escaped) {
          escaped = false;
          j += 1;
          continue;
        }
        if (c === "\\") {
          escaped = true;
          j += 1;
          continue;
        }
        if (c === '"') break;
        j += 1;
      }
      if (j >= text.length) return false;
      let k = j + 1;
      while (k < text.length && /\s/.test(text[k] ?? "")) k += 1;
      if (depth === 1 && text[k] === ":") {
        let decoded: string;
        try {
          decoded = JSON.parse(text.slice(i, j + 1)) as string;
        } catch {
          return false;
        }
        if (keys.has(decoded)) return true;
        keys.add(decoded);
      }
      i = j + 1;
      continue;
    }
    if (ch === "{" || ch === "[") depth += 1;
    else if (ch === "}" || ch === "]") depth -= 1;
    i += 1;
  }
  return false;
}

/**
 * Detect duplicate object keys anywhere in a JSON document. The scanner is
 * only a guard ahead of `JSON.parse`: malformed input returns `false` so the
 * actual parser reports the syntax error.
 */
export function hasDuplicateJsonKeys(text: string): boolean {
  type Frame =
    | { type: "root"; state: "value" | "done" }
    | {
        type: "object";
        keys: Set<string>;
        state: "keyOrEnd" | "key" | "colon" | "value" | "commaOrEnd";
      }
    | { type: "array"; state: "valueOrEnd" | "value" | "commaOrEnd" };
  const stack: Frame[] = [{ type: "root", state: "value" }];
  let i = 0;

  const skipWhitespace = (): void => {
    while (i < text.length && /\s/.test(text[i] ?? "")) i += 1;
  };

  const readString = (): string | undefined => {
    let j = i + 1;
    let escaped = false;
    while (j < text.length) {
      const c = text[j];
      if (escaped) {
        escaped = false;
        j += 1;
        continue;
      }
      if (c === "\\") {
        escaped = true;
        j += 1;
        continue;
      }
      if (c === '"') {
        try {
          const decoded = JSON.parse(text.slice(i, j + 1)) as unknown;
          if (typeof decoded !== "string") return undefined;
          i = j + 1;
          return decoded;
        } catch {
          return undefined;
        }
      }
      j += 1;
    }
    return undefined;
  };

  const markStarted = (frame: Frame): void => {
    if (frame.type === "root") frame.state = "done";
    else frame.state = "commaOrEnd";
  };

  const startValue = (frame: Frame, ch: string): boolean => {
    if (ch === "{" || ch === "[") {
      markStarted(frame);
      i += 1;
      if (ch === "{") {
        stack.push({ type: "object", keys: new Set<string>(), state: "keyOrEnd" });
      } else {
        stack.push({ type: "array", state: "valueOrEnd" });
      }
      return true;
    }
    if (ch === '"') {
      const value = readString();
      if (value === undefined) return false;
      markStarted(frame);
      return true;
    }
    if (ch === "}" || ch === "]" || ch === "," || ch === ":") return false;
    const start = i;
    while (i < text.length) {
      const c = text[i] ?? "";
      if (/\s/.test(c) || c === "," || c === "}" || c === "]") break;
      i += 1;
    }
    if (i === start) return false;
    markStarted(frame);
    return true;
  };

  while (i < text.length) {
    skipWhitespace();
    if (i >= text.length) break;
    const ch = text[i] ?? "";
    const frame = stack[stack.length - 1];
    if (frame === undefined) return false;

    if (frame.type === "root") {
      if (frame.state !== "value") return false;
      if (!startValue(frame, ch)) return false;
      continue;
    }

    if (frame.type === "object") {
      if (frame.state === "keyOrEnd" || frame.state === "key") {
        if (ch === "}") {
          if (frame.state !== "keyOrEnd") return false;
          stack.pop();
          i += 1;
          continue;
        }
        if (ch !== '"') return false;
        const key = readString();
        if (key === undefined) return false;
        if (frame.keys.has(key)) return true;
        frame.keys.add(key);
        frame.state = "colon";
        continue;
      }
      if (frame.state === "colon") {
        if (ch !== ":") return false;
        i += 1;
        frame.state = "value";
        continue;
      }
      if (frame.state === "value") {
        if (!startValue(frame, ch)) return false;
        continue;
      }
      if (frame.state === "commaOrEnd") {
        if (ch === "}") {
          stack.pop();
          i += 1;
          continue;
        }
        if (ch === ",") {
          i += 1;
          frame.state = "key";
          continue;
        }
        return false;
      }
      return false;
    }

    if (frame.state === "valueOrEnd" || frame.state === "value") {
      if (ch === "]") {
        if (frame.state !== "valueOrEnd") return false;
        stack.pop();
        i += 1;
        continue;
      }
      if (!startValue(frame, ch)) return false;
      continue;
    }
    if (frame.state === "commaOrEnd") {
      if (ch === "]") {
        stack.pop();
        i += 1;
        continue;
      }
      if (ch === ",") {
        i += 1;
        frame.state = "value";
        continue;
      }
      return false;
    }
    return false;
  }
  return false;
}

export function hasNonIntegerJsonNumber(text: string): boolean {
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      let escaped = false;
      while (j < text.length) {
        const c = text[j];
        if (escaped) {
          escaped = false;
          j += 1;
          continue;
        }
        if (c === "\\") {
          escaped = true;
          j += 1;
          continue;
        }
        if (c === '"') {
          j += 1;
          break;
        }
        j += 1;
      }
      i = j;
      continue;
    }
    if (ch === "-" || (ch !== undefined && ch >= "0" && ch <= "9")) {
      let j = i + 1;
      while (j < text.length && /[0-9eE+.\-]/.test(text[j] ?? "")) j += 1;
      const token = text.slice(i, j);
      if (!/^-?(0|[1-9][0-9]*)$/.test(token)) return true;
      i = j;
      continue;
    }
    i += 1;
  }
  return false;
}
