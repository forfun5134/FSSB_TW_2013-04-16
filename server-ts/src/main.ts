import { FreeStyleServer } from "./server.ts";
import type { ServerConfig } from "./server.ts";
import type { AuthMode } from "./auth/types.ts";
import {
  DEFAULT_PBKDF2_ITERATIONS,
  MAX_PBKDF2_ITERATIONS,
  MIN_PBKDF2_ITERATIONS,
} from "./auth/password.ts";
import { loadChannelsJson } from "./channels-config.ts";
import {
  MAX_C2S_PAYLOAD_FIELD_VALUE,
  MAX_ROOM_MAP_ID,
  MAX_SERVER_TIMEOUT_MS,
  MIN_SERVER_TIMEOUT_MS,
} from "./server-config.ts";
import { MAX_CURRENCY_I32 } from "./protocol/packets.ts";
import {
  MAX_AUTH_ATTEMPTS_PER_MINUTE,
  MAX_AUTH_ATTEMPT_BURST,
  MAX_AUTH_KDF_CONCURRENCY,
  MAX_CONFIGURED_TCP_CONNECTIONS,
} from "./resource-limits.ts";

function usage(): string {
  return `FreeStyle TW 2013-04-16 TypeScript/Bun server (incremental port)

Usage: bun src/main.ts [options]
  --host <ip>                 TCP bind address (default: 0.0.0.0)
  --port <0..65535>           TCP port (default: 10001; 0 selects an ephemeral port)
  --advertise-ip <ip>         address embedded in redirect replies (default: 127.0.0.1)
  --redirect-port <port>      override redirect port (default: listening port)
  --db <path|:memory:>        SQLite path (default: shared server/data/fs_server.db)
  --auth-mode <register|open|strict> (default: register)
  --allow-remote-open-login  opt in to password-ignoring fresh logins from non-loopback peers
  --pbkdf2-iters <n>          PBKDF2-HMAC-SHA256 local work factor, 0..${MAX_PBKDF2_ITERATIONS}
                               (default: ${DEFAULT_PBKDF2_ITERATIONS}; values below ${MIN_PBKDF2_ITERATIONS} use ${MIN_PBKDF2_ITERATIONS})
  --max-c2s-payload <n>       encrypted C2S payload policy, 0..65535 (default: 16384)
  --max-tcp-connections <n>   local active-connection cap, 1..65536 (default: 1024)
  --handshake-timeout-ms <n>  handshake timeout, 100..86400000 (default: 10000)
  --idle-timeout-ms <n>       idle timeout, 100..86400000 (default: 180000)
  --body-timeout-ms <n>       body timeout, 100..86400000 (default: 10000)
  --chat-min-interval-ms <n>  per-connection 5001 rate limit, 0..86400000 (default: 350; 0 disables)
  --auth-attempts-per-minute <n> fresh-login rate, 0..1000000 (default: 60)
  --auth-attempt-burst <n>    fresh-login burst, 1..65536 (default: 64)
  --auth-kdf-concurrency <n>  concurrent PBKDF2 jobs, 1..32 (default: 4)
  --default-character-name <name> local starter-character name
  --default-char-type <1..5>  local auto-created starter type (default: 1)
  --default-char-position <0..2> local auto-created starter position (default: 0)
  --default-char-height <160..200> local auto-created starter height in cm (default: 180)
  --initial-bp <n>            local starting BP (default: 5000)
  --initial-sp <n>            local starting SP (default: 0)
  --room-size <2|4|6>         default room capacity (default: 6)
  --map-id <n>                default room map ID, 0..${MAX_ROOM_MAP_ID} (default: 1)
  --room-maps <ids>           comma-separated private map cycle (default: 1,2,3,4,5,6,7,8,10,11,12,13,14,15,16,17)
  --no-strict-version         accept a different client-version field
  --no-auto-create-character  disable starter creation for new accounts and empty stored accounts
  --channels-json <path>      strict JSON channel list (default: built-in channels)
  --help                      show this message

Open mode is intended only for isolated development. Resource limits and starter values are local
policy; 65535 is the encrypted frame's u16 field ceiling, not a stock-client acceptance limit.
The database stores the schema-v3 account/character tables; session tokens are process-local.
`;
}

export function parseArgs(args: string[]): { config: Record<string, unknown>; help: boolean } {
  const config: Record<string, unknown> = {};
  let help = false;
  for (let index = 0; index < args.length; index += 1) {
    const flag = args[index]!;
    const takeValue = (): string => {
      const value = args[index + 1];
      if (value === undefined || value.startsWith("--")) throw new Error(`${flag} requires a value`);
      index += 1;
      return value;
    };
    switch (flag) {
      case "--host": config.host = takeValue(); break;
      case "--port": config.port = parseInteger(flag, takeValue(), 0, 65535); break;
      case "--advertise-ip": config.advertiseIp = takeValue(); break;
      case "--redirect-port": config.redirectPort = parseInteger(flag, takeValue(), 1, 65535); break;
      case "--db": config.dbPath = takeValue(); break;
      case "--auth-mode": {
        const mode = takeValue();
        if (mode !== "register" && mode !== "open" && mode !== "strict") throw new Error("--auth-mode must be register, open, or strict");
        config.authMode = mode satisfies AuthMode;
        break;
      }
      case "--allow-remote-open-login": config.allowRemoteOpenLogin = true; break;
      case "--pbkdf2-iters": config.pbkdf2Iterations = parseInteger(flag, takeValue(), 0, MAX_PBKDF2_ITERATIONS); break;
      case "--max-c2s-payload": config.maxC2SPayload = parseInteger(flag, takeValue(), 0, MAX_C2S_PAYLOAD_FIELD_VALUE); break;
      case "--max-tcp-connections": config.maxTcpConnections = parseInteger(flag, takeValue(), 1, MAX_CONFIGURED_TCP_CONNECTIONS); break;
      case "--handshake-timeout-ms": config.handshakeTimeoutMs = parseInteger(flag, takeValue(), MIN_SERVER_TIMEOUT_MS, MAX_SERVER_TIMEOUT_MS); break;
      case "--idle-timeout-ms": config.idleTimeoutMs = parseInteger(flag, takeValue(), MIN_SERVER_TIMEOUT_MS, MAX_SERVER_TIMEOUT_MS); break;
      case "--body-timeout-ms": config.bodyTimeoutMs = parseInteger(flag, takeValue(), MIN_SERVER_TIMEOUT_MS, MAX_SERVER_TIMEOUT_MS); break;
      case "--chat-min-interval-ms": config.chatMinIntervalMs = parseInteger(flag, takeValue(), 0, MAX_SERVER_TIMEOUT_MS); break;
      case "--auth-attempts-per-minute": config.authAttemptsPerMinute = parseInteger(flag, takeValue(), 0, MAX_AUTH_ATTEMPTS_PER_MINUTE); break;
      case "--auth-attempt-burst": config.authAttemptBurst = parseInteger(flag, takeValue(), 1, MAX_AUTH_ATTEMPT_BURST); break;
      case "--auth-kdf-concurrency": config.authKdfConcurrency = parseInteger(flag, takeValue(), 1, MAX_AUTH_KDF_CONCURRENCY); break;
      case "--default-character-name": config.defaultCharacterName = takeValue(); break;
      case "--default-char-type": config.defaultCharacterType = parseInteger(flag, takeValue(), 1, 5); break;
      case "--default-char-position": config.defaultCharacterPosition = parseInteger(flag, takeValue(), 0, 2); break;
      case "--default-char-height": config.defaultCharacterHeight = parseInteger(flag, takeValue(), 160, 200); break;
      case "--initial-bp": config.initialBp = parseInteger(flag, takeValue(), Number.MIN_SAFE_INTEGER, MAX_CURRENCY_I32); break;
      case "--initial-sp": config.initialSp = parseInteger(flag, takeValue(), Number.MIN_SAFE_INTEGER, MAX_CURRENCY_I32); break;
      case "--room-size": {
        const size = parseInteger(flag, takeValue(), 2, 6);
        if (size !== 2 && size !== 4 && size !== 6) throw new Error("--room-size must be 2, 4, or 6");
        config.defaultRoomSize = size;
        break;
      }
      case "--map-id": config.defaultRoomMapId = parseInteger(flag, takeValue(), 0, MAX_ROOM_MAP_ID); break;
      case "--room-maps": config.roomMaps = parseRoomMaps(takeValue()); break;
      case "--no-strict-version": config.strictVersion = false; break;
      case "--no-auto-create-character": config.autoCreateCharacter = false; break;
      case "--channels-json": config.channelsJson = takeValue(); break;
      case "--help": case "-h": help = true; break;
      default: throw new Error(`unknown option ${flag}`);
    }
  }
  return { config, help };
}

/** Resolve CLI-only file settings into the validated runtime ServerConfig shape. */
export function resolveConfigOverrides(cliConfig: Record<string, unknown>): Partial<ServerConfig> {
  const config = { ...cliConfig };
  const channelsJson = config.channelsJson;
  delete config.channelsJson;
  if (channelsJson === undefined || channelsJson === "") return config as Partial<ServerConfig>;
  if (typeof channelsJson !== "string") throw new Error("--channels-json must be a path string");
  try {
    config.channels = loadChannelsJson(channelsJson);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`--channels-json: ${message}`);
  }
  return config as Partial<ServerConfig>;
}

function parseInteger(flag: string, raw: string, min: number, max: number): number {
  if (!/^-?\d+$/.test(raw)) throw new Error(`${flag} must be an integer`);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) throw new Error(`${flag} must be in ${min}..${max}`);
  return value;
}

function parseRoomMaps(raw: string): number[] {
  const fields = raw.split(",");
  if (fields.length === 0 || fields.some((field) => !field.trim())) {
    throw new Error("--room-maps expects one or more comma-separated map IDs");
  }
  const maps = fields.map((field) => parseInteger("--room-maps", field.trim(), 0, MAX_ROOM_MAP_ID));
  if (new Set(maps).size !== maps.length) throw new Error("--room-maps must not contain duplicate IDs");
  return maps;
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.help) { console.log(usage()); return; }
  const server = new FreeStyleServer(resolveConfigOverrides(parsed.config));
  const address = await server.start();
  console.log(`Ready on ${address.host}:${address.port}; listening is not evidence of stock-client compatibility.`);
  const shutdown = async (): Promise<void> => {
    console.log("Stopping TypeScript server...");
    await server.stop();
  };
  process.once("SIGINT", () => { void shutdown().then(() => process.exit(0)); });
  process.once("SIGTERM", () => { void shutdown().then(() => process.exit(0)); });
}

if (import.meta.main) {
  main().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
