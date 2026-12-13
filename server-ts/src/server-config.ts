import { isIPv4 } from "node:net";
import { fileURLToPath } from "node:url";
import type { AuthMode } from "./auth/types.ts";
import {
  DEFAULT_PBKDF2_ITERATIONS,
  MAX_PBKDF2_ITERATIONS,
  normalizeIterations,
} from "./auth/password.ts";
import { encodeCp950Strict } from "./protocol/binary.ts";
import {
  DEFAULT_CHANNEL_INFO,
  DEFAULT_CHANNELS,
  MAX_CHAR_LEVEL,
  MAX_CURRENCY_I32,
  type ChannelInfo,
} from "./protocol/packets.ts";
import {
  DEFAULT_AUTH_ATTEMPTS_PER_MINUTE,
  DEFAULT_AUTH_ATTEMPT_BURST,
  DEFAULT_AUTH_KDF_CONCURRENCY,
  DEFAULT_MAX_TCP_CONNECTIONS,
  MAX_AUTH_ATTEMPTS_PER_MINUTE,
  MAX_AUTH_ATTEMPT_BURST,
  MAX_AUTH_KDF_CONCURRENCY,
  MAX_CONFIGURED_TCP_CONNECTIONS,
} from "./resource-limits.ts";
import { unicodeCaseFold } from "./unicode-casefold.ts";
import {
  DEFAULT_CHAR_HEIGHT_CM,
  DEFAULT_CHAR_POSITION,
  DEFAULT_CHAR_TYPE,
  validateStarterTemplate,
} from "./storage/starter-template.ts";

export interface ServerConfig {
  host: string;
  port: number;
  advertiseIp: string;
  redirectPort?: number;
  dbPath: string;
  authMode: AuthMode;
  allowRemoteOpenLogin: boolean;
  pbkdf2Iterations: number;
  strictVersion: boolean;
  maxC2SPayload: number;
  maxTcpConnections: number;
  handshakeTimeoutMs: number;
  idleTimeoutMs: number;
  bodyTimeoutMs: number;
  chatMinIntervalMs: number;
  authAttemptsPerMinute: number;
  authAttemptBurst: number;
  authKdfConcurrency: number;
  autoCreateCharacter: boolean;
  defaultCharacterName: string;
  defaultCharacterType: number;
  defaultCharacterPosition: number;
  defaultCharacterHeight: number;
  initialBp: number;
  initialSp: number;
  defaultRoomSize: 2 | 4 | 6;
  defaultRoomMapId: number;
  roomMaps: readonly number[];
  channels: readonly ChannelInfo[];
}

const DEFAULT_DB_PATH = fileURLToPath(new URL("../../server/data/fs_server.db", import.meta.url));
export const MIN_SERVER_TIMEOUT_MS = 100;
export const MAX_SERVER_TIMEOUT_MS = 86_400_000;
export const MAX_C2S_PAYLOAD_FIELD_VALUE = 0xffff;
export const MAX_ROOM_MAP_ID = 0x7fff;
export const DEFAULT_ROOM_MAPS: readonly number[] = Object.freeze([
  1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17,
]);
const MAX_CHANNEL_COUNT = 10;
const I32_MIN = -(2 ** 31);
const I32_MAX = MAX_CURRENCY_I32;
const U16_MAX = 2 ** 16 - 1;
const U8_MAX = 2 ** 8 - 1;
const MAX_CHAR_NAME_BYTES = 14;
const FORBIDDEN_NAME_CHARS = new Set("/\\:*?\"<>|");
const RESERVED_CHARACTER_NAMES = new Set(["system", "unknown"]);
// Python str.strip() whitespace set (Python 3.11); JS String.trim() differs at U+0085/U+FEFF.
const PYTHON_STRIP_WHITESPACE = /^[\u0009-\u000D\u001C-\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]$/u;

export function stripPythonWhitespace(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && PYTHON_STRIP_WHITESPACE.test(value[start]!)) start += 1;
  while (end > start && PYTHON_STRIP_WHITESPACE.test(value[end - 1]!)) end -= 1;
  return value.slice(start, end);
}

export const DEFAULT_SERVER_CONFIG: ServerConfig = {
  host: "0.0.0.0",
  port: 10001,
  advertiseIp: "127.0.0.1",
  dbPath: DEFAULT_DB_PATH,
  authMode: "register",
  allowRemoteOpenLogin: false,
  pbkdf2Iterations: DEFAULT_PBKDF2_ITERATIONS,
  strictVersion: true,
  maxC2SPayload: 16 * 1024,
  maxTcpConnections: DEFAULT_MAX_TCP_CONNECTIONS,
  handshakeTimeoutMs: 10_000,
  idleTimeoutMs: 180_000,
  bodyTimeoutMs: 10_000,
  chatMinIntervalMs: 350,
  authAttemptsPerMinute: DEFAULT_AUTH_ATTEMPTS_PER_MINUTE,
  authAttemptBurst: DEFAULT_AUTH_ATTEMPT_BURST,
  authKdfConcurrency: DEFAULT_AUTH_KDF_CONCURRENCY,
  autoCreateCharacter: true,
  defaultCharacterName: "TestPlayer",
  defaultCharacterType: DEFAULT_CHAR_TYPE,
  defaultCharacterPosition: DEFAULT_CHAR_POSITION,
  defaultCharacterHeight: DEFAULT_CHAR_HEIGHT_CM,
  initialBp: 5000,
  initialSp: 0,
  defaultRoomSize: 6,
  defaultRoomMapId: 1,
  roomMaps: DEFAULT_ROOM_MAPS,
  channels: DEFAULT_CHANNELS,
};

function integerSetting(name: string, value: unknown, minimum: number, maximum: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(`${name} must be an integer in ${minimum}..${maximum}`);
  }
  return value;
}

function textSetting(name: string, value: unknown): string {
  if (typeof value !== "string" || value.includes("\0")) {
    throw new Error(`${name} must be NUL-free text`);
  }
  return value;
}

function strictCp950(name: string, value: string): Buffer {
  try {
    return encodeCp950Strict(value);
  } catch {
    throw new Error(`${name} must be representable in CP950`);
  }
}

function validateAdvertiseIp(value: unknown): string {
  if (typeof value !== "string" || !isIPv4(value)) {
    throw new Error("advertiseIp must be a usable IPv4 literal");
  }
  const firstOctet = Number(value.slice(0, value.indexOf(".")));
  if (value === "0.0.0.0" || (firstOctet >= 224 && firstOctet <= 239) || value === "255.255.255.255") {
    throw new Error("advertiseIp must be a usable unicast IPv4 destination");
  }
  return value;
}

function normalizeCurrency(name: string, value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value > I32_MAX) {
    throw new Error(`${name} must be an integer no greater than signed-i32 maximum ${I32_MAX}`);
  }
  return Math.max(0, value);
}

function validateDefaultCharacterName(value: unknown): string {
  const name = textSetting("defaultCharacterName", value);
  if (!name || name !== name.trim()) {
    throw new Error("defaultCharacterName must be non-empty and have no surrounding whitespace");
  }
  if ([...name].some((character) => {
    const codePoint = character.codePointAt(0)!;
    return codePoint < 0x20 || codePoint === 0x7f || /\s/u.test(character) || FORBIDDEN_NAME_CHARS.has(character);
  })) {
    throw new Error("defaultCharacterName contains whitespace, a control character, or reserved punctuation");
  }
  const encoded = strictCp950("defaultCharacterName", name);
  if (encoded.length < 4 || encoded.length > MAX_CHAR_NAME_BYTES) {
    throw new Error(`defaultCharacterName must be 4..${MAX_CHAR_NAME_BYTES} CP950 bytes`);
  }
  if (RESERVED_CHARACTER_NAMES.has(unicodeCaseFold(name))) {
    throw new Error("defaultCharacterName is reserved");
  }
  return name;
}

function optionalInteger(
  channel: Record<string, unknown>,
  field: string,
  label: string,
  fallback: number,
  minimum: number,
  maximum: number,
): number {
  const value = channel[field] === undefined ? fallback : channel[field];
  return integerSetting(label, value, minimum, maximum);
}

function optionalBooleanInteger(
  channel: Record<string, unknown>, field: string, label: string, fallback: number,
): number {
  const value = channel[field] === undefined ? fallback : channel[field];
  if (typeof value === "boolean") return Number(value);
  return integerSetting(label, value, 0, 1);
}

export function validateChannels(value: unknown): readonly ChannelInfo[] {
  if (!Array.isArray(value)) {
    throw new Error("channels must be an array of channel entries");
  }
  if (value.length < 1 || value.length > MAX_CHANNEL_COUNT) {
    throw new Error(`channels must contain 1..${MAX_CHANNEL_COUNT} entries`);
  }

  const seen = new Set<number>();
  const channels: ChannelInfo[] = [];
  for (const [index, raw] of value.entries()) {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      throw new Error(`channels[${index}] must be an object`);
    }
    const channel = raw as Record<string, unknown>;
    const channelId = integerSetting(
      `channels[${index}].channelId`,
      channel.channelId === undefined ? DEFAULT_CHANNEL_INFO.channelId : channel.channelId,
      1,
      I32_MAX,
    );
    if (seen.has(channelId)) throw new Error(`channel IDs must be unique (duplicate ${channelId})`);
    seen.add(channelId);

    const rawName = channel.name === undefined ? DEFAULT_CHANNEL_INFO.name : channel.name;
    if (typeof rawName !== "string") throw new Error(`channels[${index}].name must be text`);
    if ([...rawName].some((character) => {
      const codePoint = character.codePointAt(0)!;
      return codePoint < 0x20 || codePoint === 0x7f;
    })) {
      throw new Error(`channels[${index}].name must not contain control characters`);
    }
    const name = stripPythonWhitespace(rawName);
    if (!name) throw new Error(`channels[${index}].name must not be empty`);
    const encodedName = strictCp950(`channels[${index}].name`, name);
    if (encodedName.length > 40) throw new Error(`channels[${index}].name must be at most 40 CP950 bytes`);

    const maxLoad = optionalInteger(
      channel, "maxLoad", `channels[${index}].maxLoad`, DEFAULT_CHANNEL_INFO.maxLoad, 1, I32_MAX,
    );
    const minLevel = optionalInteger(
      channel, "minLevel", `channels[${index}].minLevel`, DEFAULT_CHANNEL_INFO.minLevel, 1, MAX_CHAR_LEVEL,
    );
    const maxLevel = optionalInteger(
      channel, "maxLevel", `channels[${index}].maxLevel`, DEFAULT_CHANNEL_INFO.maxLevel, 1, MAX_CHAR_LEVEL,
    );
    if (minLevel > maxLevel) throw new Error(`channels[${index}] has an invalid level range`);

    channels.push({
      channelId,
      name,
      curLoad: 0,
      maxLoad,
      minLevel,
      maxLevel,
      extraU16: optionalInteger(
        channel, "extraU16", `channels[${index}].extraU16`, DEFAULT_CHANNEL_INFO.extraU16, 0, U16_MAX,
      ),
      isOpen: optionalBooleanInteger(channel, "isOpen", `channels[${index}].isOpen`, DEFAULT_CHANNEL_INFO.isOpen),
      isMentor: optionalBooleanInteger(
        channel, "isMentor", `channels[${index}].isMentor`, DEFAULT_CHANNEL_INFO.isMentor,
      ),
      flag65: optionalInteger(
        channel, "flag65", `channels[${index}].flag65`, DEFAULT_CHANNEL_INFO.flag65, 0, U8_MAX,
      ),
      emblemFlags: optionalInteger(
        channel, "emblemFlags", `channels[${index}].emblemFlags`, DEFAULT_CHANNEL_INFO.emblemFlags, I32_MIN, I32_MAX,
      ),
      flags70: optionalInteger(
        channel, "flags70", `channels[${index}].flags70`, DEFAULT_CHANNEL_INFO.flags70, I32_MIN, I32_MAX,
      ),
      flags74: optionalInteger(
        channel, "flags74", `channels[${index}].flags74`, DEFAULT_CHANNEL_INFO.flags74, I32_MIN, I32_MAX,
      ),
    });
  }
  return channels;
}

/**
 * Strictly validate and normalize direct ServerConfig values before the store or listener starts.
 * Operational limits are private local policy. The payload ceiling is only the encrypted frame's
 * u16 representation bound; it is not an asserted stock-client or official packet-size limit.
 */
function validateRoomMapId(name: string, value: unknown): number {
  return integerSetting(name, value, 0, MAX_ROOM_MAP_ID);
}

function validateRoomMaps(value: unknown): readonly number[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new Error("roomMaps must be a non-empty array of integer map IDs");
  }
  const seen = new Set<number>();
  const maps = value.map((mapId, index) => {
    const normalized = validateRoomMapId(`roomMaps[${index}]`, mapId);
    if (seen.has(normalized)) throw new Error(`roomMaps contains duplicate map ID ${normalized}`);
    seen.add(normalized);
    return normalized;
  });
  return Object.freeze(maps);
}

export function validateServerConfig(config: ServerConfig): ServerConfig {
  textSetting("host", config.host);
  integerSetting("port", config.port, 0, 65_535);
  if (config.redirectPort !== undefined) integerSetting("redirectPort", config.redirectPort, 1, 65_535);
  validateAdvertiseIp(config.advertiseIp);
  textSetting("dbPath", config.dbPath);

  if (!(config.authMode === "open" || config.authMode === "register" || config.authMode === "strict")) {
    throw new Error("invalid authMode");
  }
  const pbkdf2Iterations = normalizeIterations(integerSetting(
    "pbkdf2Iterations", config.pbkdf2Iterations, 0, MAX_PBKDF2_ITERATIONS,
  ));
  if (typeof config.strictVersion !== "boolean") throw new Error("strictVersion must be boolean");
  if (typeof config.allowRemoteOpenLogin !== "boolean") throw new Error("allowRemoteOpenLogin must be boolean");
  integerSetting("maxC2SPayload", config.maxC2SPayload, 0, MAX_C2S_PAYLOAD_FIELD_VALUE);
  integerSetting("maxTcpConnections", config.maxTcpConnections, 1, MAX_CONFIGURED_TCP_CONNECTIONS);

  for (const name of ["handshakeTimeoutMs", "idleTimeoutMs", "bodyTimeoutMs"] as const) {
    integerSetting(name, config[name], MIN_SERVER_TIMEOUT_MS, MAX_SERVER_TIMEOUT_MS);
  }
  integerSetting("chatMinIntervalMs", config.chatMinIntervalMs, 0, MAX_SERVER_TIMEOUT_MS);
  integerSetting("authAttemptsPerMinute", config.authAttemptsPerMinute, 0, MAX_AUTH_ATTEMPTS_PER_MINUTE);
  integerSetting("authAttemptBurst", config.authAttemptBurst, 1, MAX_AUTH_ATTEMPT_BURST);
  integerSetting("authKdfConcurrency", config.authKdfConcurrency, 1, MAX_AUTH_KDF_CONCURRENCY);
  if (typeof config.autoCreateCharacter !== "boolean") throw new Error("autoCreateCharacter must be boolean");

  const defaultCharacterName = validateDefaultCharacterName(config.defaultCharacterName);
  const starterTemplate = validateStarterTemplate(
    config.defaultCharacterType,
    config.defaultCharacterPosition,
    config.defaultCharacterHeight,
  );
  const initialBp = normalizeCurrency("initialBp", config.initialBp);
  const initialSp = normalizeCurrency("initialSp", config.initialSp);
  if (config.defaultRoomSize !== 2 && config.defaultRoomSize !== 4 && config.defaultRoomSize !== 6) {
    throw new Error("defaultRoomSize must be 2, 4, or 6");
  }
  const defaultRoomMapId = validateRoomMapId("defaultRoomMapId", config.defaultRoomMapId);
  const roomMaps = validateRoomMaps(config.roomMaps);
  const channels = validateChannels(config.channels);

  return {
    ...config,
    pbkdf2Iterations,
    defaultCharacterName,
    defaultCharacterType: starterTemplate.charType,
    defaultCharacterPosition: starterTemplate.position,
    defaultCharacterHeight: starterTemplate.heightCm,
    initialBp,
    initialSp,
    defaultRoomMapId,
    roomMaps,
    channels,
  };
}
