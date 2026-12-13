/**
 * Local operational bounds shared by the incremental TypeScript server.
 * These mirror the Python implementation's private-service policy; they are not
 * official server capacities or client wire limits unless explicitly noted.
 */
export const DEFAULT_MAX_TCP_CONNECTIONS = 1_024;
export const MAX_CONFIGURED_TCP_CONNECTIONS = 65_536;

export const DEFAULT_AUTH_ATTEMPTS_PER_MINUTE = 60;
export const MAX_AUTH_ATTEMPTS_PER_MINUTE = 1_000_000;
export const DEFAULT_AUTH_ATTEMPT_BURST = 64;
export const MAX_AUTH_ATTEMPT_BURST = 65_536;
export const DEFAULT_AUTH_KDF_CONCURRENCY = 4;
export const MAX_AUTH_KDF_CONCURRENCY = 32;
export const DEFAULT_AUTH_RATE_LIMIT_MAX_IPS = 4_096;
export const MAX_AUTH_RATE_LIMIT_MAX_IPS = 1_000_000;
