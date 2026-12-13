import {
  DEFAULT_AUTH_ATTEMPTS_PER_MINUTE,
  DEFAULT_AUTH_ATTEMPT_BURST,
  DEFAULT_AUTH_RATE_LIMIT_MAX_IPS,
  MAX_AUTH_ATTEMPTS_PER_MINUTE,
  MAX_AUTH_ATTEMPT_BURST,
  MAX_AUTH_RATE_LIMIT_MAX_IPS,
} from "../resource-limits.ts";

interface Bucket {
  tokens: number;
  updatedAt: number;
}

/** Bounded per-source token bucket matching the Python server's local abuse-control policy. */
export class AuthAttemptLimiter {
  private readonly buckets = new Map<string, Bucket>();

  constructor(
    private readonly attemptsPerMinute = DEFAULT_AUTH_ATTEMPTS_PER_MINUTE,
    private readonly burst = DEFAULT_AUTH_ATTEMPT_BURST,
    private readonly maxEntries = DEFAULT_AUTH_RATE_LIMIT_MAX_IPS,
  ) {
    if (!Number.isSafeInteger(attemptsPerMinute)
        || attemptsPerMinute < 0
        || attemptsPerMinute > MAX_AUTH_ATTEMPTS_PER_MINUTE) {
      throw new Error(`auth rate must be in 0..${MAX_AUTH_ATTEMPTS_PER_MINUTE}`);
    }
    if (!Number.isSafeInteger(burst) || burst < 1 || burst > MAX_AUTH_ATTEMPT_BURST) {
      throw new Error(`auth burst must be in 1..${MAX_AUTH_ATTEMPT_BURST}`);
    }
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > MAX_AUTH_RATE_LIMIT_MAX_IPS) {
      throw new Error(`auth limiter capacity must be in 1..${MAX_AUTH_RATE_LIMIT_MAX_IPS}`);
    }
  }

  allow(peerIp: string, now = performance.now() / 1000): boolean {
    if (this.attemptsPerMinute === 0) return true;
    const key = peerIp.startsWith("::ffff:") ? peerIp.slice(7) : peerIp;
    let bucket = this.buckets.get(key);
    if (bucket === undefined) bucket = { tokens: this.burst, updatedAt: now };
    else {
      const elapsed = Math.max(0, now - bucket.updatedAt);
      bucket.tokens = Math.min(this.burst, bucket.tokens + elapsed * this.attemptsPerMinute / 60);
      bucket.updatedAt = Math.max(bucket.updatedAt, now);
    }
    const allowed = bucket.tokens >= 1;
    if (allowed) bucket.tokens -= 1;
    this.buckets.delete(key);
    this.buckets.set(key, bucket);
    while (this.buckets.size > this.maxEntries) {
      const oldest = this.buckets.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      this.buckets.delete(oldest);
    }
    return allowed;
  }

  get trackedSources(): number {
    return this.buckets.size;
  }
}
