import { CLIENT_VERSION, encodeCp950, readCstr, truncateCp950Bytes, writeCstr } from "./binary.ts";
import type { AccountRecord, StoredCharacter } from "../storage/store.ts";

export interface ChannelInfo {
  channelId: number;
  name: string;
  curLoad: number;
  maxLoad: number;
  minLevel: number;
  maxLevel: number;
  extraU16?: number;
  isOpen?: number;
  isMentor?: number;
  flag65?: number;
  emblemFlags?: number;
  flags70?: number;
  flags74?: number;
}

export const MAX_CHAR_LEVEL = 45;
/** Largest non-negative balance representable by the protocol's signed-i32 currency fields. */
export const MAX_CURRENCY_I32 = 0x7fffffff;

/** Python ChannelInfo dataclass defaults, shared by JSON config and the built-in channel table. */
export const DEFAULT_CHANNEL_INFO: Readonly<Required<ChannelInfo>> = Object.freeze({
  channelId: 1,
  name: "Free 1",
  curLoad: 0,
  maxLoad: 100,
  minLevel: 1,
  maxLevel: MAX_CHAR_LEVEL,
  extraU16: 0,
  isOpen: 1,
  isMentor: 0,
  flag65: 0,
  emblemFlags: 0,
  flags70: 0,
  flags74: 0,
});

export const DEFAULT_CHANNELS: readonly ChannelInfo[] = Object.freeze([
  DEFAULT_CHANNEL_INFO,
  { ...DEFAULT_CHANNEL_INFO, channelId: 2, name: "Free 2" },
  { ...DEFAULT_CHANNEL_INFO, channelId: 3, name: "Rookie 1", maxLevel: 15 },
]);

export interface LoginRequest {
  pid: 1003 | 1023;
  rawLength: number;
  accountInput: string;
  charName: string;
  password: string;
  ticket37: Buffer;
  sessionToken: string;
  versionRaw: Buffer;
  versionOk: boolean;
}

export function parseLoginRequest(pid: 1003 | 1023, payloadInput: Uint8Array, expectedVersion = CLIENT_VERSION): LoginRequest {
  const payload = Buffer.from(payloadInput);
  if (payload.length < 205) throw new Error(`short ${pid} login payload: ${payload.length}`);
  const versionRaw = payload.subarray(188, 204);
  const hasIp = pid === 1003 && payload.length >= 225;
  const tail = payload.subarray(hasIp ? 225 : 209);
  return {
    pid,
    rawLength: payload.length,
    accountInput: readCstr(payload.subarray(0, 41)),
    charName: readCstr(payload.subarray(70, 85)),
    password: readCstr(payload.subarray(85, 118)),
    ticket37: Buffer.from(payload.subarray(151, 188)),
    sessionToken: readCstr(tail.subarray(0, 21)),
    versionRaw: Buffer.from(versionRaw),
    versionOk: versionRaw.equals(Buffer.from(expectedVersion)),
  };
}

export interface WebLoginRequest {
  versionRaw: Buffer;
  versionOk: boolean;
  accountInput: string;
  password: string;
}

export function parse15001Request(payloadInput: Uint8Array, expectedVersion = CLIENT_VERSION): WebLoginRequest {
  const payload = Buffer.from(payloadInput);
  if (payload.length !== 197) throw new Error(`15001 expects 197B, got ${payload.length}B`);
  const versionRaw = Buffer.from(payload.subarray(0, 16));
  return {
    versionRaw,
    versionOk: versionRaw.equals(Buffer.from(expectedVersion)),
    accountInput: readCstr(payload.subarray(86, 127)),
    password: readCstr(payload.subarray(127, 160)),
  };
}

export interface SlotCRequest {
  account: string;
  charName: string;
  ticket: Buffer;
  versionOk: boolean;
}

export function parse1031Request(payloadInput: Uint8Array, expectedVersion = CLIENT_VERSION): SlotCRequest {
  const payload = Buffer.from(payloadInput);
  if (payload.length !== 172) throw new Error(`1031 expects 172B, got ${payload.length}B`);
  return {
    account: readCstr(payload.subarray(4, 45)),
    charName: readCstr(payload.subarray(70, 85)),
    ticket: Buffer.from(payload.subarray(118, 155)),
    versionOk: payload.subarray(155, 171).equals(Buffer.from(expectedVersion)),
  };
}

export function build1004Error(code: number, message = ""): Buffer {
  if (code === 0) throw new Error("success requires a context-specific 1004 builder");
  if (code === -50) return Buffer.concat([i32(code), writeCstr(message, 128)]);
  return i32(code);
}

export function build1004Login(
  sessionToken: string,
  account: AccountRecord,
  channels: readonly ChannelInfo[] = DEFAULT_CHANNELS,
): Buffer {
  if (channels.length > 10) throw new RangeError("1004 supports at most 10 channel load entries");
  const loadRows = channels.flatMap((channel, index) => {
    const percent = Math.min(100, Math.round(100 * channel.curLoad / Math.max(1, channel.maxLoad)));
    return [u32(index), u32(percent)];
  });
  const prefix = Buffer.concat([
    i32(0), writeCstr(sessionToken, 21), u32(account.uid), u32(0), Buffer.from([0, 0]), i32(channels.length),
    ...loadRows, writeCstr(account.ticket, 37), Buffer.from([account.isGm ? 1 : 0]),
  ]);
  if (prefix.length !== 77 + channels.length * 8) throw new Error("internal 1004 login payload length mismatch");
  return prefix;
}

export function build1004Channel(flag5712 = 0, mode = 0, flag5713 = 0): Buffer {
  const result = Buffer.alloc(20);
  result.writeInt32LE(0, 0);
  result.writeUInt32LE(0, 4);
  result.writeUInt32LE(flag5712 >>> 0, 8);
  result.writeUInt32LE(mode >>> 0, 12);
  result.writeUInt32LE(flag5713 >>> 0, 16);
  return result;
}

export function build1024(result = 0): Buffer { return i32(result); }

export function build6007Channels(tab: number, channels: readonly ChannelInfo[]): Buffer {
  if (channels.length > 10) throw new RangeError("6007 supports at most 10 channels");
  const entries = channels.map((channel) => {
    if (channel.maxLoad <= 0) throw new Error("channel maxLoad must be positive");
    const out = Buffer.alloc(78);
    out.writeInt32LE(channel.channelId, 0);
    writeCstr(channel.name, 41).copy(out, 4);
    out.writeInt32LE(channel.curLoad, 45);
    out.writeInt32LE(channel.maxLoad, 49);
    out.writeInt32LE(channel.minLevel, 53);
    out.writeInt32LE(channel.maxLevel, 57);
    out.writeUInt16LE(channel.extraU16 ?? 0, 61);
    out[63] = (channel.isOpen ?? 1) & 0xff;
    out[64] = (channel.isMentor ?? 0) & 0xff;
    out[65] = (channel.flag65 ?? 0) & 0xff;
    out.writeInt32LE(channel.emblemFlags ?? 0, 66);
    out.writeInt32LE(channel.flags70 ?? 0, 70);
    out.writeInt32LE(channel.flags74 ?? 0, 74);
    return out;
  });
  return Buffer.concat([i32(tab), u32(channels.length), ...entries]);
}

export function build6009(res: number, advertiseIp = "127.0.0.1", port = 10001, tag = ""): Buffer {
  if (res !== 0) return Buffer.concat([i32(res), writeCstr(tag, 15), writeCstr(advertiseIp, 16), u32(port)]);
  return Buffer.concat([i32(0), writeCstr(tag, 15), writeCstr(advertiseIp, 16), u32(port)]);
}

export function build9185(res: number, advertiseIp = "127.0.0.1", port = 10001): Buffer {
  if (res !== 0) return i32(res);
  return Buffer.concat([i32(0), writeCstr(advertiseIp, 16), u32(port)]);
}

export function build6135(charCount: number, canCreate: number, accountLevel: number, flags = 0): Buffer {
  return Buffer.concat([i32(charCount), i32(canCreate), i32(accountLevel), i32(flags)]);
}

export function build8498(): Buffer {
  return Buffer.concat([i32(0), i32(0), i32(0), i32(1), i32(0), i32(0)]);
}

export function build6100(requestedSlot: number, character: StoredCharacter | null, trophies = 0): Buffer {
  if (character === null) return Buffer.concat([i32(0), i32(requestedSlot), i32(1), i32(2)]);
  const items = character.items;
  const out = Buffer.alloc(83 + items.length * 4);
  out.writeInt32LE(0, 0);
  out.writeInt32LE(requestedSlot, 4);
  out.writeInt32LE(1, 8);
  out.writeInt32LE(1, 12);
  writeCstr(character.name, 15).copy(out, 16);
  const fields = [character.level, 0, 0, 0, character.charType, character.face, character.height, 0, 0, trophies];
  fields.forEach((value, index) => out.writeInt32LE(value, 31 + index * 4));
  out.writeInt32LE(items.length, 71);
  items.forEach((item, index) => out.writeUInt32LE(item >>> 0, 75 + index * 4));
  out.writeInt32LE(0, 75 + items.length * 4);
  out.writeInt32LE(0, 79 + items.length * 4);
  return out;
}

export function build6017MarkDirty(scope = 0): Buffer { return Buffer.concat([i32(0), i32(scope)]); }
export function build6017Sweep(scope = 0): Buffer { return Buffer.concat([i32(4), i32(scope)]); }
export function build6017Remove(name: string, scope = 0): Buffer {
  return Buffer.concat([i32(3), i32(scope), writeCstr(name, 15)]);
}

/** Minimal lobby observer record matching the Python build_6017_add_user layout. */
export function build6017AddUser(uid: number, character: StoredCharacter): Buffer {
  if (character.charType < 1 || character.charType > 5) throw new Error("char_type must be 1..5");
  const items = character.items;
  const out = Buffer.alloc(150 + items.length * 4);
  out.writeInt32LE(1, 0);
  out.writeInt32LE(uid, 4);
  writeCstr(character.name, 15).copy(out, 8);
  out.writeInt32LE(0, 23); // chief
  out.writeInt32LE(0, 27); // ready
  out.writeUInt16LE(0, 31);
  out.writeUInt16LE(0, 33);
  out[35] = 0;
  out[36] = 0;
  [0, 0, character.level, character.position, character.charType, character.face, character.height].forEach(
    (value, index) => out.writeInt32LE(value, 37 + index * 4),
  );
  out.writeInt32LE(items.length, 65);
  items.forEach((item, index) => out.writeUInt32LE(item >>> 0, 69 + index * 4));
  const offset = 69 + items.length * 4;
  out.writeInt32LE(0, offset + 57); // lobby club logo
  out.writeInt32LE(0, offset + 61); // lobby slot
  out.writeInt32LE(0, offset + 65);
  out.writeInt32LE(0, offset + 69);
  out.writeInt32LE(0, offset + 73);
  out.writeInt32LE(0, offset + 77);
  return out;
}

export interface RoomSummary {
  roomNo: number;
  mode: number;
  title: string;
  password?: string;
  maxPlayers: number;
  mapId: number;
  playing: boolean;
}

export function build8002Begin(clubTab = 0, listMode = 1, page = 0): Buffer {
  // The target client reads listMode at @12. Keep all 20 bytes present.
  return Buffer.concat([i32(0), i32(0), i32(clubTab), i32(listMode), i32(page)]);
}

export function build8002Upsert(room: RoomSummary, subcmd: 1 | 2 = 1): Buffer {
  const out = Buffer.alloc(101);
  out.writeInt32LE(subcmd, 0);
  out.writeInt32LE(room.roomNo, 4);
  out.writeInt32LE(room.mode, 8);
  writeCstr(room.title, 33).copy(out, 12);
  writeCstr(room.password ?? "", 17).copy(out, 45);
  out.writeInt32LE(0, 62);
  writeRoomMapThumbs(room.mapId).copy(out, 66);
  out.writeInt32LE(room.playing ? 1 : 0, 86);
  out.writeInt32LE(1, 90); // show the five legacy map preview slots
  // @94 u16, @96 u8, @97 i32: event/league badges stay zero in this port.
  return out;
}

export function build8002Remove(roomNo: number): Buffer {
  return Buffer.concat([i32(3), i32(roomNo)]);
}
export function build8002End(): Buffer { return i32(4); }

export function build8006(reqType: 0 | 1, result: number, extra = 0, roomKind = 0): Buffer {
  const out = Buffer.alloc(13);
  out.writeInt32LE(reqType, 0);
  out.writeInt32LE(result, 4);
  out.writeInt32LE(extra, 8);
  out[12] = roomKind & 0xff;
  return out;
}

export function build8024(room: RoomSummary): Buffer {
  const out = Buffer.alloc(105);
  out.writeInt32LE(room.roomNo, 0);
  out.writeInt32LE(0, 4);
  writeCstr(room.title, 33).copy(out, 8);
  writeCstr(room.password ?? "", 17).copy(out, 41);
  out.writeInt32LE(0, 58);
  writeRoomMapThumbs(room.mapId).copy(out, 62);
  out.writeInt32LE(room.maxPlayers, 86);
  out.writeUInt16LE(0, 90); // normal room kind
  out[92] = 0; // observer flag; no observer-mode controls in this slice
  return out;
}

export function build6033(maxPlayers = 6, subMode = 0, flag = 0): Buffer {
  return Buffer.concat([i32(1), i32(0), i32(0), i32(maxPlayers), i32(flag), i32(subMode)]);
}
export function build6041(mapId: number): Buffer { return i32(mapId); }
export function build6174(teamTitle: string, v20 = -1, v18 = 0): Buffer {
  return Buffer.concat([i32(v20), i32(v18), writeCstr(teamTitle, 33)]);
}
export function build6176(roomTitle: string): Buffer { return writeCstr(roomTitle, 33); }
export function build6021(result = 0): Buffer { return i32(result); }
export function build4002(result = 0): Buffer { return i32(result); }

export function build6017RoomAddUser(
  team: number,
  character: StoredCharacter,
  chief: boolean,
  ready: boolean,
  slot: number,
): Buffer {
  const out = build6017AddUser(team, character);
  const itemEnd = 69 + character.items.length * 4;
  out.writeInt32LE(chief ? 1 : 0, 23);
  out.writeInt32LE(ready ? 1 : 0, 27);
  out.writeInt32LE(0, itemEnd + 57);
  out.writeInt32LE(slot, itemEnd + 61);
  return out;
}

export function build6017RoomUpdateUser(
  name: string,
  team: number,
  chief: boolean,
  ready: boolean,
  slot: number,
): Buffer {
  const out = Buffer.alloc(43);
  out.writeInt32LE(2, 0);
  out.writeInt32LE(team, 4);
  writeCstr(name, 15).copy(out, 8);
  out.writeInt32LE(chief ? 1 : 0, 23);
  out.writeInt32LE(ready ? 1 : 0, 27);
  out.writeUInt16LE(0, 31);
  out.writeUInt16LE(0, 33);
  out.writeInt32LE(0, 35);
  out.writeInt32LE(slot, 39);
  return out;
}

function writeRoomMapThumbs(mapId: number): Buffer {
  if (!Number.isInteger(mapId) || mapId < 0 || mapId > 0x7fff) throw new RangeError("room map ID must fit a non-negative signed i16");
  const out = Buffer.alloc(20);
  for (let index = 0; index < 5; index += 1) {
    out.writeInt16LE(mapId, index * 4);
    out.writeUInt16LE(0, index * 4 + 2);
  }
  return out;
}

export function build15402(result = 1): Buffer { return i32(result); }
export function build6122(result = 1): Buffer { return u32(result); }
export function build6082(result = 1): Buffer { return u32(result); }
export function build20001(): Buffer { return Buffer.alloc(0); }

export function build5002(chatType: number, sender: string, text: string, isGm = false): Buffer {
  // Client copies into Destination[1000] via strcpy; keep the 999-byte CP950 boundary.
  const rawText = encodeCp950(text.split("\0", 1)[0]!);
  const bounded = truncateCp950Bytes(rawText, 999);
  return Buffer.concat([
    i32(chatType), Buffer.from([isGm ? 1 : 0]), writeCstr(sender, 15), u32(bounded.length), bounded, Buffer.from([0]),
  ]);
}

export function parse5001(payloadInput: Uint8Array): { chatType: number; target: string; text: string; layout: "text" | "tournament" | "control" } {
  const payload = Buffer.from(payloadInput);
  if (payload.length < 4) throw new Error("short 5001 payload");
  const chatType = payload.readInt32LE(0);
  if ((chatType === 6 || chatType === 13) && payload.length === 8) return { chatType, target: "", text: "", layout: "control" };
  const whisper = chatType === 3;
  const offset = whisper ? 23 : 8;
  if (whisper && payload.length < 24) throw new Error("short 5001 whisper payload");
  if (payload.length < offset) throw new Error("short 5001 payload header");
  const target = whisper ? readCstr(payload.subarray(4, 19)) : "";
  const messageLength = payload.readUInt32LE(offset - 4);
  if (messageLength > 1024) throw new Error(`5001 declared text length ${messageLength} exceeds local guard`);
  let textLength: number;
  let layout: "text" | "tournament";
  if (payload.length === offset + messageLength + 1) { textLength = messageLength + 1; layout = "text"; }
  else if ([4, 7, 12].includes(chatType) && messageLength > 0 && payload.length === offset + messageLength) { textLength = messageLength; layout = "tournament"; }
  else throw new Error("5001 declared text length does not match payload size");
  const textWire = payload.subarray(offset, offset + textLength);
  if (textWire.length === 0 || textWire.at(-1) !== 0 || textWire.subarray(0, -1).includes(0)) throw new Error("5001 text must have a single trailing NUL");
  return { chatType, target, text: readCstr(textWire), layout };
}

function i32(value: number): Buffer { const b = Buffer.alloc(4); b.writeInt32LE(value, 0); return b; }
function u32(value: number): Buffer { const b = Buffer.alloc(4); b.writeUInt32LE(value >>> 0, 0); return b; }
