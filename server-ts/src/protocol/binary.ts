import iconv from "iconv-lite";
import { CP950_DECODE_OVERRIDES, CP950_ENCODE_OVERRIDES } from "./cp950-overrides.ts";

export const CLIENT_VERSION = Buffer.from("A187FC0631150D53", "ascii");
export const MAX_PASSWORD_BYTES = 32;

export function decodeCp950(bytes: Uint8Array): string {
  const raw = Buffer.from(bytes);
  if (raw.indexOf(0xc6) < 0 && raw.indexOf(0xc7) < 0) return iconv.decode(raw, "cp950");

  let cursor = 0;
  let offset = 0;
  let output: string[] | undefined;
  while (offset + 1 < raw.length) {
    const lead = raw[offset]!;
    if (lead < 0x80) {
      offset += 1;
      continue;
    }

    const pair = (lead << 8) | raw[offset + 1]!;
    const override = CP950_DECODE_OVERRIDES.get(pair);
    if (override !== undefined) {
      output ??= [];
      output.push(iconv.decode(raw.subarray(cursor, offset), "cp950"), override);
      offset += 2;
      cursor = offset;
      continue;
    }

    // iconv-lite reparses the second byte after an unmapped pair. Skip it only when
    // iconv-lite itself recognizes the pair, so a C6/C7 byte that is actually a trail
    // cannot be mistaken for the start of one of Python's compatibility mappings.
    const pairBytes = raw.subarray(offset, offset + 2);
    const decodedPair = iconv.decode(pairBytes, "cp950");
    const decodedSingles = iconv.decode(raw.subarray(offset, offset + 1), "cp950")
      + iconv.decode(raw.subarray(offset + 1, offset + 2), "cp950");
    offset += decodedPair === decodedSingles ? 1 : 2;
  }

  return output === undefined
    ? iconv.decode(raw, "cp950")
    : output.join("") + iconv.decode(raw.subarray(cursor), "cp950");
}

export function encodeCp950(value: string): Buffer {
  let offset = 0;
  let segmentStart = 0;
  const chunks: Buffer[] = [];
  while (offset < value.length) {
    const codePoint = value.codePointAt(offset)!;
    const width = codePoint > 0xffff ? 2 : 1;
    const encoded = CP950_ENCODE_OVERRIDES.get(codePoint);
    if (encoded !== undefined) {
      if (segmentStart < offset) chunks.push(iconv.encode(value.slice(segmentStart, offset), "cp950"));
      chunks.push(Buffer.from([encoded >>> 8, encoded & 0xff]));
      offset += width;
      segmentStart = offset;
    } else {
      offset += width;
    }
  }
  if (chunks.length === 0) return iconv.encode(value, "cp950");
  chunks.push(iconv.encode(value.slice(segmentStart), "cp950"));
  return Buffer.concat(chunks);
}

/** Encode exactly as Python's strict CP950 codec, including non-roundtripping encoder aliases. */
export function encodeCp950Strict(value: string): Buffer {
  const chunks: Buffer[] = [];
  for (let offset = 0; offset < value.length;) {
    const codePoint = value.codePointAt(offset)!;
    const width = codePoint > 0xffff ? 2 : 1;
    const encoded = CP950_ENCODE_OVERRIDES.get(codePoint);
    if (encoded !== undefined) {
      chunks.push(Buffer.from([encoded >>> 8, encoded & 0xff]));
    } else {
      const character = value.slice(offset, offset + width);
      const raw = iconv.encode(character, "cp950");
      if (character !== "?" && raw.length === 1 && raw[0] === 0x3f) {
        throw new Error("text is not representable in CP950");
      }
      chunks.push(raw);
    }
    offset += width;
  }
  return Buffer.concat(chunks);
}

/** Strict password encoding: no NUL, no replacement characters, and at most 32 wire bytes. */
export function passwordBytes(password: string): Buffer {
  if (typeof password !== "string") throw new TypeError("password must be text");
  if (password.includes("\0")) throw new Error("password must not contain NUL");
  const raw = encodeCp950Strict(password);
  if (raw.length > MAX_PASSWORD_BYTES) throw new Error(`password exceeds ${MAX_PASSWORD_BYTES} CP950 bytes`);
  return raw;
}

/**
 * Keep a CP950 field on a character boundary. Encoded strings are valid CP950; this routine
 * also handles arbitrary bytes conservatively by dropping a final unmatched lead byte.
 */
export function truncateCp950Bytes(raw: Uint8Array, maxBytes: number): Buffer {
  if (maxBytes <= 0) return Buffer.alloc(0);
  const out = Buffer.from(raw.subarray(0, maxBytes));
  let i = 0;
  let boundary = 0;
  while (i < out.length) {
    const byte = out[i]!;
    if (byte <= 0x7f) {
      boundary = ++i;
      continue;
    }
    if (byte >= 0x81 && byte <= 0xfe) {
      if (i + 1 >= out.length) break;
      const trail = out[i + 1]!;
      if ((trail >= 0x40 && trail <= 0x7e) || (trail >= 0xa1 && trail <= 0xfe)) {
        i += 2;
        boundary = i;
        continue;
      }
      // Preserve malformed input bytes rather than silently rewiring the field.
      boundary = ++i;
      continue;
    }
    boundary = ++i;
  }
  return out.subarray(0, boundary);
}

export function truncateCp950Text(value: string, maxBytes: number): string {
  return decodeCp950(truncateCp950Bytes(encodeCp950(value), maxBytes));
}

/** Fixed-width, NUL-terminated CP950 field with replacement for display-only text. */
export function writeCstr(value: string | Uint8Array, size: number): Buffer {
  if (size <= 0) return Buffer.alloc(0);
  const raw = typeof value === "string" ? encodeCp950(value) : Buffer.from(value);
  const beforeNul = raw.indexOf(0);
  const bounded = beforeNul >= 0 ? raw.subarray(0, beforeNul) : raw;
  const encoded = truncateCp950Bytes(bounded, size - 1);
  const result = Buffer.alloc(size);
  encoded.copy(result);
  return result;
}

export function readCstr(bytes: Uint8Array): string {
  const raw = Buffer.from(bytes);
  const nul = raw.indexOf(0);
  return decodeCp950(nul >= 0 ? raw.subarray(0, nul) : raw);
}

export function readI32(bytes: Uint8Array, offset = 0): number {
  if (bytes.byteLength < offset + 4) throw new RangeError("short i32 field");
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).readInt32LE(offset);
}

export function writeI32(value: number): Buffer {
  const result = Buffer.alloc(4);
  result.writeInt32LE(value, 0);
  return result;
}
