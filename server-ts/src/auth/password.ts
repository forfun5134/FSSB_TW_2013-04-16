import { pbkdf2, randomBytes, timingSafeEqual } from "node:crypto";
import { passwordBytes } from "../protocol/binary.ts";

export const DEFAULT_PBKDF2_ITERATIONS = 120_000;
export const MIN_PBKDF2_ITERATIONS = 1_000;
export const MAX_PBKDF2_ITERATIONS = 1_000_000;
export const PBKDF2_SALT_BYTES = 16;
export const PBKDF2_HASH_BYTES = 32;

export interface PasswordHash {
  salt: Buffer;
  digest: Buffer;
  iterations: number;
}

export function normalizeIterations(iterations: number): number {
  if (!Number.isInteger(iterations)) {
    throw new Error("PBKDF2 iterations must be an integer");
  }
  if (iterations > MAX_PBKDF2_ITERATIONS) {
    throw new Error(`PBKDF2 iterations exceed the local maximum ${MAX_PBKDF2_ITERATIONS}`);
  }
  return Math.max(MIN_PBKDF2_ITERATIONS, iterations);
}

function derive(password: Buffer, salt: Uint8Array, iterations: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    pbkdf2(password, Buffer.from(salt), iterations, PBKDF2_HASH_BYTES, "sha256", (error, digest) => {
      if (error) reject(error);
      else resolve(digest);
    });
  });
}

export async function hashPassword(
  password: string,
  options: { salt?: Uint8Array; iterations?: number } = {},
): Promise<PasswordHash> {
  const raw = passwordBytes(password);
  if (raw.length === 0) throw new Error("password must not be empty");
  const iterations = normalizeIterations(options.iterations ?? DEFAULT_PBKDF2_ITERATIONS);
  const salt = options.salt === undefined ? randomBytes(PBKDF2_SALT_BYTES) : Buffer.from(options.salt);
  if (salt.length !== PBKDF2_SALT_BYTES) throw new Error(`salt must be exactly ${PBKDF2_SALT_BYTES} bytes`);
  const digest = await derive(raw, salt, iterations);
  return { salt, digest, iterations };
}

export async function verifyPassword(
  password: string,
  saltInput: Uint8Array,
  expectedInput: Uint8Array,
  iterations: number,
): Promise<boolean> {
  const salt = Buffer.from(saltInput);
  const expected = Buffer.from(expectedInput);
  if (salt.length !== PBKDF2_SALT_BYTES || expected.length !== PBKDF2_HASH_BYTES) return false;
  if (!Number.isInteger(iterations) || iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS) {
    return false;
  }
  let raw: Buffer;
  try {
    raw = passwordBytes(password);
  } catch {
    return false;
  }
  if (raw.length === 0) return false;
  const actual = await derive(raw, salt, iterations);
  return timingSafeEqual(actual, expected);
}
