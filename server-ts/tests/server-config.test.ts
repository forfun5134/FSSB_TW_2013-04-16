import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuthAttemptLimiter } from "../src/auth/rate-limiter.ts";
import { MIN_PBKDF2_ITERATIONS } from "../src/auth/password.ts";
import {
  DEFAULT_SERVER_CONFIG,
  validateServerConfig,
  type ServerConfig,
} from "../src/server-config.ts";
import { MAX_CURRENCY_I32, type ChannelInfo } from "../src/protocol/packets.ts";
import { parseArgs, resolveConfigOverrides } from "../src/main.ts";
import { loadChannelsJson } from "../src/channels-config.ts";

function config(overrides: Partial<ServerConfig> = {}): ServerConfig {
  return { ...DEFAULT_SERVER_CONFIG, ...overrides };
}

function malformedConfig(overrides: Record<string, unknown>): ServerConfig {
  return { ...DEFAULT_SERVER_CONFIG, ...overrides } as unknown as ServerConfig;
}

describe("server configuration module", () => {
  test("exposes an explicit CLI opt-in for remote password-ignoring open-mode logins", () => {
    expect(parseArgs(["--auth-mode", "open", "--allow-remote-open-login"]).config)
      .toMatchObject({ authMode: "open", allowRemoteOpenLogin: true });
    expect(parseArgs(["--auth-mode", "open"]).config.allowRemoteOpenLogin).toBeUndefined();
  });

  test("exposes every remaining ServerConfig setting through bounded CLI flags", () => {
    const parsed = parseArgs([
      "--pbkdf2-iters", "0",
      "--max-c2s-payload", "65535",
      "--max-tcp-connections", "65536",
      "--handshake-timeout-ms", "86400000",
      "--idle-timeout-ms", "200",
      "--body-timeout-ms", "500",
      "--chat-min-interval-ms", "500",
      "--auth-attempts-per-minute", "1000000",
      "--auth-attempt-burst", "65536",
      "--auth-kdf-concurrency", "32",
      "--default-character-name", "Rookie",
      "--default-char-type", "4",
      "--default-char-position", "2",
      "--default-char-height", "200",
      "--initial-bp", "-25",
      "--initial-sp", "2147483647",
      "--room-size", "4",
      "--map-id", "0",
      "--room-maps", "2,5,7",
      "--no-auto-create-character",
    ]);
    const overrides = resolveConfigOverrides(parsed.config);
    expect(overrides).not.toHaveProperty("channelsJson");
    expect(validateServerConfig(config(overrides))).toMatchObject({
      pbkdf2Iterations: MIN_PBKDF2_ITERATIONS,
      maxC2SPayload: 65_535,
      maxTcpConnections: 65_536,
      handshakeTimeoutMs: 86_400_000,
      idleTimeoutMs: 200,
      bodyTimeoutMs: 500,
      chatMinIntervalMs: 500,
      authAttemptsPerMinute: 1_000_000,
      authAttemptBurst: 65_536,
      authKdfConcurrency: 32,
      defaultCharacterName: "Rookie",
      defaultCharacterType: 4,
      defaultCharacterPosition: 2,
      defaultCharacterHeight: 200,
      autoCreateCharacter: false,
      initialBp: 0,
      initialSp: MAX_CURRENCY_I32,
      defaultRoomSize: 4,
      defaultRoomMapId: 0,
      roomMaps: [2, 5, 7],
    });

    for (const args of [
      ["--pbkdf2-iters", "-1"],
      ["--pbkdf2-iters", "1000001"],
      ["--max-c2s-payload", "65536"],
      ["--max-tcp-connections", "0"],
      ["--max-tcp-connections", "65537"],
      ["--handshake-timeout-ms", "99"],
      ["--idle-timeout-ms", "86400001"],
      ["--chat-min-interval-ms", "-1"],
      ["--chat-min-interval-ms", "86400001"],
      ["--chat-min-interval-ms", "1.5"],
      ["--auth-attempts-per-minute", "1000001"],
      ["--auth-attempt-burst", "0"],
      ["--auth-kdf-concurrency", "33"],
      ["--default-char-type", "0"],
      ["--default-char-type", "6"],
      ["--default-char-position", "-1"],
      ["--default-char-position", "3"],
      ["--default-char-height", "159"],
      ["--default-char-height", "201"],
      ["--initial-bp", "2147483648"],
      ["--initial-sp", "1.5"],
      ["--initial-sp"],
      ["--room-size", "3"],
      ["--map-id", "-1"],
      ["--map-id", "32768"],
      ["--room-maps", ""],
      ["--room-maps", "1,,2"],
      ["--room-maps", "1,1"],
      ["--room-maps", "32768"],
    ]) {
      expect(() => parseArgs(args)).toThrow();
    }
    expect(() => validateServerConfig(config(resolveConfigOverrides(
      parseArgs(["--default-character-name", "Bad Name"]).config,
    )))).toThrow(/defaultCharacterName/);
  });

  test("accepts defaults and valid boundary values, normalizing private currency policy", () => {
    expect(DEFAULT_SERVER_CONFIG.allowRemoteOpenLogin).toBe(false);
    expect(DEFAULT_SERVER_CONFIG.defaultCharacterType).toBe(1);
    expect(DEFAULT_SERVER_CONFIG.defaultCharacterPosition).toBe(0);
    expect(DEFAULT_SERVER_CONFIG.defaultCharacterHeight).toBe(180);
    expect(DEFAULT_SERVER_CONFIG.chatMinIntervalMs).toBe(350);
    expect(() => validateServerConfig(DEFAULT_SERVER_CONFIG)).not.toThrow();
    const zeroIterations = validateServerConfig(config({ port: 0, maxC2SPayload: 0, pbkdf2Iterations: 0 }));
    expect(zeroIterations.pbkdf2Iterations).toBe(MIN_PBKDF2_ITERATIONS);
    expect(() => validateServerConfig(config({
      port: 65_535,
      redirectPort: 65_535,
      maxC2SPayload: 65_535,
      maxTcpConnections: 65_536,
      pbkdf2Iterations: 1_000_000,
      handshakeTimeoutMs: 86_400_000,
      idleTimeoutMs: 86_400_000,
      bodyTimeoutMs: 86_400_000,
      chatMinIntervalMs: 86_400_000,
      authAttemptsPerMinute: 1_000_000,
      authAttemptBurst: 65_536,
      authKdfConcurrency: 32,
      defaultCharacterType: 5,
      defaultCharacterPosition: 2,
      defaultCharacterHeight: 200,
      initialBp: MAX_CURRENCY_I32,
      initialSp: MAX_CURRENCY_I32,
    }))).not.toThrow();
    expect(() => validateServerConfig(config({
      handshakeTimeoutMs: 100,
      idleTimeoutMs: 100,
      bodyTimeoutMs: 100,
      chatMinIntervalMs: 0,
      authAttemptsPerMinute: 0,
      authAttemptBurst: 1,
      authKdfConcurrency: 1,
      advertiseIp: "203.0.113.1",
      redirectPort: 1,
    }))).not.toThrow();

    const normalized = validateServerConfig(config({ initialBp: -1, initialSp: -50 }));
    expect(normalized.initialBp).toBe(0);
    expect(normalized.initialSp).toBe(0);
    expect(DEFAULT_SERVER_CONFIG.initialBp).toBe(5000);
  });

  test("rejects malformed listener, payload, connection, PBKDF2, and redirect ports", () => {
    for (const port of [-1, 65_536, 1.5, Number.NaN]) {
      expect(() => validateServerConfig(config({ port }))).toThrow(/port/);
    }
    for (const redirectPort of [0, 65_536, 1.5, Number.NaN]) {
      expect(() => validateServerConfig(malformedConfig({ redirectPort }))).toThrow(/redirectPort/);
    }
    for (const maxC2SPayload of [-1, 65_536, 2.5]) {
      expect(() => validateServerConfig(config({ maxC2SPayload }))).toThrow(/maxC2SPayload/);
    }
    for (const maxTcpConnections of [0, 65_537, 1.5, true]) {
      expect(() => validateServerConfig(malformedConfig({ maxTcpConnections }))).toThrow(/maxTcpConnections/);
    }
    for (const pbkdf2Iterations of [-1, 1_000_001, 1.5]) {
      expect(() => validateServerConfig(config({ pbkdf2Iterations }))).toThrow(/pbkdf2Iterations/);
    }
  });

  test("validates text, IPv4 redirect fields, booleans, and millisecond timers before startup", () => {
    for (const overrides of [
      { host: null },
      { host: "127.0.0.1\0bad" },
      { dbPath: 12 },
      { dbPath: "bad\0path" },
      { advertiseIp: "example.invalid" },
      { advertiseIp: "::1" },
      { advertiseIp: "0.0.0.0" },
      { advertiseIp: "224.0.0.1" },
      { advertiseIp: "255.255.255.255" },
      { authMode: "bogus" },
      { strictVersion: "false" },
      { allowRemoteOpenLogin: "true" },
      { autoCreateCharacter: 1 },
      { defaultCharacterType: 0 },
      { defaultCharacterType: 6 },
      { defaultCharacterType: 1.5 },
      { defaultCharacterType: true },
      { defaultCharacterPosition: -1 },
      { defaultCharacterPosition: 3 },
      { defaultCharacterHeight: 159 },
      { defaultCharacterHeight: 201 },
      { defaultCharacterHeight: "180" },
    ]) {
      expect(() => validateServerConfig(malformedConfig(overrides))).toThrow();
    }
    expect(() => validateServerConfig(config({ host: "", dbPath: ":memory:" }))).not.toThrow();

    for (const field of ["handshakeTimeoutMs", "idleTimeoutMs", "bodyTimeoutMs"] as const) {
      for (const value of [0, 99, 86_400_001, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "1000"]) {
        expect(() => validateServerConfig(malformedConfig({ [field]: value }))).toThrow(new RegExp(field));
      }
    }
    for (const value of [-1, 86_400_001, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "350", true]) {
      expect(() => validateServerConfig(malformedConfig({ chatMinIntervalMs: value })))
        .toThrow(/chatMinIntervalMs/);
    }
  });

  test("bounds auth-rate/KDF controls and signed-i32 starting currency", () => {
    for (const overrides of [
      { authAttemptsPerMinute: -1 },
      { authAttemptsPerMinute: 1_000_001 },
      { authAttemptBurst: 0 },
      { authAttemptBurst: 65_537 },
      { authKdfConcurrency: 0 },
      { authKdfConcurrency: 33 },
      { initialBp: true },
      { initialBp: Number.NaN },
      { initialBp: "5000" },
      { initialBp: MAX_CURRENCY_I32 + 1 },
      { initialSp: Number.POSITIVE_INFINITY },
      { initialSp: MAX_CURRENCY_I32 + 1 },
    ]) {
      expect(() => validateServerConfig(malformedConfig(overrides))).toThrow();
    }
  });

  test("rejects invalid default starter names without silently truncating wire fields", () => {
    for (const defaultCharacterName of [
      "abc",
      "a".repeat(15),
      "System",
      "Unknown",
      "Test Player",
      "Bad/Name",
      "🙂🙂",
      "bad\nname",
    ]) {
      expect(() => validateServerConfig(config({ defaultCharacterName }))).toThrow(/defaultCharacterName/);
    }
    expect(() => validateServerConfig(malformedConfig({ defaultCharacterName: null }))).toThrow(/defaultCharacterName/);
    expect(() => validateServerConfig(config({ defaultCharacterName: "測試" }))).not.toThrow();
    expect(() => validateServerConfig(config({ defaultCharacterName: "\u00a2\u00a2" }))).not.toThrow();
  });

  test("validates and normalizes all channel wire fields before listener startup", () => {
    const first = DEFAULT_SERVER_CONFIG.channels[0]!;
    expect(() => validateServerConfig(config({ channels: [{ ...first, name: "\u00a2" }] }))).not.toThrow();
    const tooMany = Array.from({ length: 11 }, (_, index) => ({ ...first, channelId: index + 1 }));
    expect(() => validateServerConfig(config({ channels: tooMany }))).toThrow(/1\.\.10/);
    expect(() => validateServerConfig(config({ channels: [] }))).toThrow(/1\.\.10/);
    expect(() => validateServerConfig(malformedConfig({ channels: null }))).toThrow(/channels/);

    const duplicate = [{ ...first }, { ...first, name: "duplicate" }];
    expect(() => validateServerConfig(config({ channels: duplicate }))).toThrow(/unique/);

    const invalidChannels: Array<Partial<ChannelInfo>> = [
      { channelId: -1 },
      { channelId: 0x80000000 },
      { channelId: true as unknown as number },
      { name: "" },
      { name: "too-long-".repeat(5) },
      { name: "Not CP950 🙂" },
      { name: "bad\nname" },
      { maxLoad: 0 },
      { maxLoad: 0x80000000 },
      { minLevel: 0 },
      { maxLevel: 46 },
      { minLevel: 20, maxLevel: 19 },
      { extraU16: -1 },
      { extraU16: 65_536 },
      { isOpen: 2 },
      { isMentor: -1 },
      { flag65: 256 },
      { emblemFlags: 0x80000000 },
      { flags70: -0x80000001 },
      { flags74: 1.5 },
    ];
    for (const override of invalidChannels) {
      expect(() => validateServerConfig(config({ channels: [{ ...first, ...override }] }))).toThrow(/channels/);
    }

    const source: ChannelInfo[] = [{
      ...first,
      name: "  Valid Name  ",
      curLoad: -7,
      isOpen: false as unknown as number,
      isMentor: true as unknown as number,
    }];
    const normalized = validateServerConfig(config({ channels: source }));
    expect(normalized.channels[0]).toMatchObject({
      name: "Valid Name",
      curLoad: 0,
      isOpen: 0,
      isMentor: 1,
    });
    source[0]!.maxLoad = 0;
    expect(normalized.channels[0]?.maxLoad).toBe(first.maxLoad);
  });

  test("loads Python-compatible strict channels JSON before config validation", () => {
    const directory = mkdtempSync(join(tmpdir(), "freestyle-ts-channels-"));
    const path = join(directory, "channels.json");
    try {
      writeFileSync(path, JSON.stringify({ channels: [
        {
          channel_id: 7,
          name: "  R14  ",
          max_load: 20,
          min_level: 5,
          max_level: 45,
          extra_u16: 65_535,
          is_open: true,
          is_mentor: false,
          flag65: 255,
          emblem_flags: -0x80000000,
          flags70: 0x7fffffff,
          flags74: 0,
        },
        { channel_id: 8, name: "Minimal" },
        { channel_id: 9, name: "新手頻道" },
        { channel_id: 10, name: "\u0085NELTrim\u0085" },
        { channel_id: 11, name: "\u00a0NBSPTrim\u00a0" },
        { channel_id: 12, name: "\u3000WideTrim\u3000" },
      ] }), "utf8");

      const channels = loadChannelsJson(path);
      expect(channels.map((channel) => channel.channelId)).toEqual([7, 8, 9, 10, 11, 12]);
      expect(channels[0]).toMatchObject({
        name: "R14",
        curLoad: 0,
        maxLoad: 20,
        minLevel: 5,
        maxLevel: 45,
        extraU16: 65_535,
        isOpen: 1,
        isMentor: 0,
        flag65: 255,
        emblemFlags: -0x80000000,
        flags70: 0x7fffffff,
      });
      expect(channels[1]).toMatchObject({
        name: "Minimal",
        curLoad: 0,
        maxLoad: 100,
        minLevel: 1,
        maxLevel: 45,
        extraU16: 0,
        isOpen: 1,
        isMentor: 0,
      });
      expect(channels[2]?.name).toBe("新手頻道");
      expect(channels[3]?.name).toBe("NELTrim");
      expect(channels[4]?.name).toBe("NBSPTrim");
      expect(channels[5]?.name).toBe("WideTrim");

      const cli = parseArgs(["--channels-json", path]).config;
      expect(cli.channelsJson).toBe(path);
      const overrides = resolveConfigOverrides(cli);
      expect(overrides).not.toHaveProperty("channelsJson");
      expect(validateServerConfig({ ...DEFAULT_SERVER_CONFIG, ...overrides }).channels)
        .toEqual(channels);

      writeFileSync(path, JSON.stringify([{ channel_id: 10, name: "Defaults" }]), "utf8");
      expect(loadChannelsJson(path)[0]?.maxLevel).toBe(45);
      writeFileSync(path, "[{}]", "utf8");
      expect(loadChannelsJson(path)[0]).toMatchObject({
        channelId: 1,
        name: "Free 1",
        curLoad: 0,
        maxLoad: 100,
        minLevel: 1,
        maxLevel: 45,
      });
      writeFileSync(path, JSON.stringify([{ channel_id: 10, name: "x".repeat(40) }]), "utf8");
      expect(loadChannelsJson(path)[0]?.name).toBe("x".repeat(40));
      writeFileSync(path, JSON.stringify(Array.from({ length: 10 }, (_, index) => ({
        channel_id: index + 1, name: `C${index}`,
      }))), "utf8");
      expect(loadChannelsJson(path)).toHaveLength(10);
      writeFileSync(path, JSON.stringify([{ channel_id: 9, name: "Array" }]), "utf8");
      expect(loadChannelsJson(path)[0]?.channelId).toBe(9);
      expect(resolveConfigOverrides(parseArgs(["--channels-json", ""]).config))
        .not.toHaveProperty("channels");

      const invalidJson = [
        '{"channels":[{"channel_id":1,"channel_id":2,"name":"duplicate"}]}',
        '{"channels":[{"channel_id":1,"name":"escaped duplicate","\\u006eame":"again"}]}',
        '{"channels":[],"unknown":{"nested":{"key":1,"key":2}}}',
        '{"__proto__":1,"channels":[]}',
        '{"channels":[],"typo":[]}',
        '{"channels":[{"channel_id":1,"name":"unknown","typo":1}]}',
        '{"channels":[{"channel_id":1,"name":"runtime load","cur_load":0}]}',
        '{"channels":[{"channel_id":1,"name":"float","max_load":1.0}]}',
        '{"channels":[{"channel_id":1,"name":"exponent","max_load":1e0}]}',
        '{"channels":[{"channel_id":1,"name":"boolean","max_load":true}]}',
        '{"channels":{}}',
        '{"channels":[]}',
        '{"channels":[],}',
        '{"channels":[{"channel_id":01,"name":"leading zero"}]}',
        '{"channels":[{"channel_id":1,"name":"bad\\q"}]}',
        "[] trailing",
        JSON.stringify({ channels: [{ channel_id: 0, name: "bad id" }] }),
        JSON.stringify({ channels: [{ channel_id: 0x80000000, name: "id overflow" }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "load overflow", max_load: 0x80000000 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "min level low", min_level: 0 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "max level high", max_level: 46 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "level inversion", min_level: 20, max_level: 19 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "u16 low", extra_u16: -1 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "u16 high", extra_u16: 65_536 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "open flag", is_open: 2 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "mentor flag", is_mentor: -1 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "u8 high", flag65: 256 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "i32 high", emblem_flags: 0x80000000 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "i32 low", flags70: -0x80000001 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "i32 low", flags74: -0x80000001 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "Not CP950 🙂" }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "x".repeat(41) }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "\uFEFFBOM\uFEFF" }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "NEL\u0085inside" }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "Control\nName" }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "zero load", max_load: 0 }] }),
        JSON.stringify({ channels: [{ channel_id: 1, name: "duplicate" }, { channel_id: 1, name: "duplicate" }] }),
        JSON.stringify({ channels: Array.from({ length: 11 }, (_, index) => ({ channel_id: index + 1, name: `C${index}` })) }),
        "42",
        "[",
      ];
      for (const source of invalidJson) {
        writeFileSync(path, source, "utf8");
        expect(() => loadChannelsJson(path)).toThrow();
      }
      writeFileSync(path, Buffer.from([0xff, 0xfe]));
      expect(() => loadChannelsJson(path)).toThrow(/UTF-8|read channels JSON/);
      writeFileSync(path, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from("[]", "utf8")]));
      expect(() => loadChannelsJson(path)).toThrow(/JSON value|read channels JSON/);
      const missingPath = join(directory, "missing.json");
      expect(() => loadChannelsJson(missingPath)).toThrow(/cannot read channels JSON/);
      expect(() => resolveConfigOverrides({ channelsJson: missingPath }))
        .toThrow(/--channels-json: cannot read channels JSON/);
      expect(() => parseArgs(["--channels-json"])).toThrow(/requires a value/);
      expect(() => resolveConfigOverrides({ channelsJson: 7 })).toThrow(/--channels-json/);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("validates private room defaults and the configured signed-i16 map cycle", () => {
    expect(validateServerConfig(config({
      defaultRoomSize: 2,
      defaultRoomMapId: 0,
      roomMaps: [0, 0x7fff],
    }))).toMatchObject({ defaultRoomSize: 2, defaultRoomMapId: 0, roomMaps: [0, 0x7fff] });
    expect(DEFAULT_SERVER_CONFIG.roomMaps).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17]);

    for (const overrides of [
      { defaultRoomSize: 3 },
      { defaultRoomSize: 1 },
      { defaultRoomSize: 2.5 },
      { defaultRoomMapId: -1 },
      { defaultRoomMapId: 0x8000 },
      { defaultRoomMapId: 1.5 },
      { roomMaps: [] },
      { roomMaps: "1,2" },
      { roomMaps: [1, 1] },
      { roomMaps: [1, true] },
      { roomMaps: [1, 2.5] },
      { roomMaps: [-1] },
      { roomMaps: [0x8000] },
    ]) {
      expect(() => validateServerConfig(malformedConfig(overrides))).toThrow();
    }
  });
});

describe("authentication attempt limiter", () => {
  test("enforces safe constructor bounds and a capped LRU source map", () => {
    expect(() => new AuthAttemptLimiter(-1)).toThrow(/auth rate/);
    expect(() => new AuthAttemptLimiter(1_000_001)).toThrow(/auth rate/);
    expect(() => new AuthAttemptLimiter(60, 0)).toThrow(/auth burst/);
    expect(() => new AuthAttemptLimiter(60, 65_537)).toThrow(/auth burst/);
    expect(() => new AuthAttemptLimiter(60, 64, 0)).toThrow(/capacity/);
    expect(() => new AuthAttemptLimiter(60, 64, 1_000_001)).toThrow(/capacity/);

    const limiter = new AuthAttemptLimiter(0, 64, 1);
    expect(limiter.allow("203.0.113.1", 0)).toBe(true);
    expect(limiter.trackedSources).toBe(0);
  });

  test("charges mapped IPv4 consistently, refills tokens, and bounds LRU history", () => {
    const limiter = new AuthAttemptLimiter(60, 1, 2);
    expect(limiter.allow("198.51.100.8", 0)).toBe(true);
    expect(limiter.allow("::ffff:198.51.100.8", 0)).toBe(false);
    expect(limiter.allow("198.51.100.8", 1)).toBe(true);
    expect(limiter.trackedSources).toBe(1);

    expect(limiter.allow("198.51.100.9", 1)).toBe(true);
    expect(limiter.allow("198.51.100.10", 1)).toBe(true);
    expect(limiter.trackedSources).toBe(2);
    // LRU eviction can discard older per-source history; this is a bounded local control, not a DDoS shield.
    expect(limiter.allow("198.51.100.8", 1)).toBe(true);
    expect(limiter.trackedSources).toBe(2);
  });
});
