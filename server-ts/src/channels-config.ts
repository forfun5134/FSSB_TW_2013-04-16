import { readFileSync } from "node:fs";
import { TextDecoder } from "node:util";
import { DEFAULT_CHANNEL_INFO, type ChannelInfo } from "./protocol/packets.ts";
import { validateChannels } from "./server-config.ts";

const CHANNEL_FIELDS = new Set([
  "channel_id",
  "name",
  "max_load",
  "min_level",
  "max_level",
  "extra_u16",
  "is_open",
  "is_mentor",
  "flag65",
  "emblem_flags",
  "flags70",
  "flags74",
]);

const JSON_NUMBER_WITH_FRACTION_OR_EXPONENT = /[.eE]/;

class NonIntegerJsonNumber {
  constructor(readonly source: string) {}
}

/** Parse JSON while rejecting duplicate keys at every object depth. */
class UniqueKeyJsonParser {
  private offset = 0;

  constructor(private readonly source: string) {}

  parse(): unknown {
    this.skipWhitespace();
    const value = this.parseValue();
    this.skipWhitespace();
    if (this.offset !== this.source.length) this.fail("unexpected trailing input");
    return value;
  }

  private parseValue(): unknown {
    this.skipWhitespace();
    const next = this.source[this.offset];
    if (next === "{") return this.parseObject();
    if (next === "[") return this.parseArray();
    if (next === '"') return this.parseString();
    if (next === "t") return this.parseLiteral("true", true);
    if (next === "f") return this.parseLiteral("false", false);
    if (next === "n") return this.parseLiteral("null", null);
    if (next === "-" || (next !== undefined && next >= "0" && next <= "9")) {
      return this.parseNumber();
    }
    this.fail("expected a JSON value");
  }

  private parseObject(): Record<string, unknown> {
    this.offset += 1; // {
    this.skipWhitespace();
    const result = Object.create(null) as Record<string, unknown>;
    if (this.consume("}")) return result;

    while (true) {
      this.skipWhitespace();
      if (this.source[this.offset] !== '"') this.fail("expected an object key string");
      const key = this.parseString();
      if (Object.hasOwn(result, key)) this.fail(`duplicate JSON key ${JSON.stringify(key)}`);
      this.skipWhitespace();
      this.expect(":");
      result[key] = this.parseValue();
      this.skipWhitespace();
      if (this.consume("}")) return result;
      this.expect(",");
    }
  }

  private parseArray(): unknown[] {
    this.offset += 1; // [
    this.skipWhitespace();
    const result: unknown[] = [];
    if (this.consume("]")) return result;

    while (true) {
      result.push(this.parseValue());
      this.skipWhitespace();
      if (this.consume("]")) return result;
      this.expect(",");
    }
  }

  private parseString(): string {
    const start = this.offset;
    this.offset += 1; // opening quote
    while (this.offset < this.source.length) {
      const character = this.source[this.offset]!;
      if (character === '"') {
        this.offset += 1;
        try {
          return JSON.parse(this.source.slice(start, this.offset)) as string;
        } catch {
          this.fail("invalid JSON string escape");
        }
      }
      if (character === "\\") {
        // Skip the escaped character here; JSON.parse below validates the full escape sequence.
        this.offset += 2;
        continue;
      }
      if (this.source.charCodeAt(this.offset) < 0x20) this.fail("unescaped control character in JSON string");
      this.offset += 1;
    }
    this.fail("unterminated JSON string");
  }

  private parseNumber(): number | NonIntegerJsonNumber {
    const remaining = this.source.slice(this.offset);
    const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(remaining);
    if (!match) this.fail("invalid JSON number");
    const token = match[0];
    this.offset += token.length;
    if (JSON_NUMBER_WITH_FRACTION_OR_EXPONENT.test(token)) return new NonIntegerJsonNumber(token);
    return Number(token);
  }

  private parseLiteral<T>(literal: string, value: T): T {
    if (!this.source.startsWith(literal, this.offset)) this.fail(`invalid JSON literal (expected ${literal})`);
    this.offset += literal.length;
    return value;
  }

  private skipWhitespace(): void {
    while (this.offset < this.source.length && " \t\r\n".includes(this.source[this.offset]!)) {
      this.offset += 1;
    }
  }

  private consume(character: string): boolean {
    if (this.source[this.offset] !== character) return false;
    this.offset += 1;
    return true;
  }

  private expect(character: string): void {
    if (!this.consume(character)) this.fail(`expected ${JSON.stringify(character)}`);
  }

  private fail(message: string): never {
    throw new Error(`${message} at character ${this.offset}`);
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Read the Python-compatible strict `--channels-json` schema. It accepts either a channel list
 * or `{ "channels": [...] }`, rejects duplicate/unknown keys and JSON numeric coercions, then
 * applies the same CP950 and wire-width validation as direct ServerConfig values.
 */
export function loadChannelsJson(path: string): readonly ChannelInfo[] {
  let source: string;
  try {
    const bytes = readFileSync(path);
    // Keep a UTF-8 BOM visible so, like the Python reference's strict UTF-8 loader, JSON rejects it.
    source = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch (error) {
    throw new Error(`cannot read channels JSON ${JSON.stringify(path)}: ${errorMessage(error)}`);
  }

  let parsed: unknown;
  try {
    parsed = new UniqueKeyJsonParser(source).parse();
  } catch (error) {
    throw new Error(`cannot read channels JSON ${JSON.stringify(path)}: ${errorMessage(error)}`);
  }

  let entries: unknown;
  if (Array.isArray(parsed)) {
    entries = parsed;
  } else if (typeof parsed === "object" && parsed !== null) {
    const root = parsed as Record<string, unknown>;
    const unknownRootKeys = Object.keys(root).filter((key) => key !== "channels").sort();
    if (unknownRootKeys.length > 0) {
      throw new Error(`channels JSON ${JSON.stringify(path)} unknown root keys: ${unknownRootKeys.join(", ")}`);
    }
    entries = root.channels;
  } else {
    entries = undefined;
  }
  if (!Array.isArray(entries)) {
    throw new Error(`channels JSON ${JSON.stringify(path)} must be a list (or {"channels": [...]})`);
  }

  const channels: Array<Record<string, unknown>> = [];
  for (const [index, entry] of entries.entries()) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new Error(`channels[${index}] must be a JSON object`);
    }
    const fields = entry as Record<string, unknown>;
    const unknownKeys = Object.keys(fields).filter((key) => !CHANNEL_FIELDS.has(key)).sort();
    if (unknownKeys.length > 0) {
      throw new Error(`channels[${index}] unknown keys: ${unknownKeys.join(", ")}`);
    }

    const field = (name: string, fallback: unknown): unknown =>
      Object.hasOwn(fields, name) ? fields[name] : fallback;
    channels.push({
      channelId: field("channel_id", DEFAULT_CHANNEL_INFO.channelId),
      name: field("name", DEFAULT_CHANNEL_INFO.name),
      curLoad: DEFAULT_CHANNEL_INFO.curLoad,
      maxLoad: field("max_load", DEFAULT_CHANNEL_INFO.maxLoad),
      minLevel: field("min_level", DEFAULT_CHANNEL_INFO.minLevel),
      maxLevel: field("max_level", DEFAULT_CHANNEL_INFO.maxLevel),
      extraU16: field("extra_u16", DEFAULT_CHANNEL_INFO.extraU16),
      isOpen: field("is_open", DEFAULT_CHANNEL_INFO.isOpen),
      isMentor: field("is_mentor", DEFAULT_CHANNEL_INFO.isMentor),
      flag65: field("flag65", DEFAULT_CHANNEL_INFO.flag65),
      emblemFlags: field("emblem_flags", DEFAULT_CHANNEL_INFO.emblemFlags),
      flags70: field("flags70", DEFAULT_CHANNEL_INFO.flags70),
      flags74: field("flags74", DEFAULT_CHANNEL_INFO.flags74),
    });
  }

  // Fractional/exponent JSON numbers remain sentinel objects above and are rejected here by the
  // same integer/type validators that reject booleans, strings, and unsafe direct config values.
  return validateChannels(channels);
}
