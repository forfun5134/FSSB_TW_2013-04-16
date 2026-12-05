/**
 * In-memory mail / gift / friend model (63xx).
 *
 * The official `CFSGameUser` keeps three lists — `m_paperList`,
 * `m_presentList` and `m_FriendList` — and does all of its work through
 * `CCenterSvrProxy` / `CFSGameODBC`, i.e. neither the mail nor the friend graph
 * lives on the game server.  The emulator has no center server and no mail
 * tables, so everything below is a process-lifetime (optionally SQLite backed
 * by `World`) stand-in that reproduces the *observable* protocol surface.
 *
 * Layouts reproduced here (`docs/packet_semantics.md` §friend / paper /
 * present):
 *
 *   6300 `S2C_FRIEND_LIST`   BYTE cnt ; cnt × { char id[15], BYTE status, BYTE pos }
 *   6301 `S2C_PAPER_LIST`    BYTE cnt ; cnt × { BYTE index, BYTE isCheck,
 *                                                char from[15], char title[21],
 *                                                DWORD date }
 *   6302 `S2C_PRESENT_LIST`  same shape as 6301
 */
import { Writer } from './protocol.ts';

/** `MAX_USERID_LENGTH + 1` in `FSGameCommon.h`. */
export const MAX_USERID_LENGTH = 14;
export const USERID_FIELD = 15;
/** `MAX_PAPER_TITLE_LENGTH` / `MAX_PRESENT_TITLE_LENGTH` in `BaseMailList.h`. */
export const TITLE_FIELD = 21;
/** `MAX_PAPER_TEXT_LENGTH` in `BaseMailList.h`. */
export const MAX_PAPER_TEXT = 200;
/** `MAX_CHATBUFF_LENGTH` used by the whisper path. */
export const MAX_CHAT_TEXT = 128;

export type MailEntry = {
  /** `SPaper::GetIndex()` / `SPresent::GetIndex()` — a byte, stable per account. */
  index: number;
  /** 0 = unread, 1 = read (`bIsCheck`). */
  isCheck: number;
  /** Sender's game id (`szSendID`, always 15 bytes on the wire). */
  sendId: string;
  /** Title, 21 bytes on the wire. */
  title: string;
  /** 2005-07-05 style `GetTickCount`-ish DWORD. */
  date: number;
  /** Body; `6306` streams it, `6308` streams it too (present message). */
  text: string;
  /** Present only: item code / level / property kind / bonus values. */
  itemCode?: number;
  level?: number;
  propertyKind?: number;
  value0?: number;
  value1?: number;
  property0?: number;
  property1?: number;
  /** Present only: accepted (`bIsCheck == 1` blocks a second `6309`). */
  accepted?: boolean;
};

export type FriendEntry = {
  id: string;
  /** 0 offline … 3 lobby, 99 playing (`Process_FriendUpdate` strings). */
  status: number;
  /** Avatar slot position, 0..? */
  position: number;
};

export type MailBox = {
  papers: MailEntry[];
  presents: MailEntry[];
  friends: FriendEntry[];
  /** Next `SPaper`/`SPresent` index; the official code reuses freed indices, but a
   * monotone counter keeps the emulator's writes idempotent. */
  nextMailIndex: number;
};

export function newMailBox(): MailBox {
  return { papers: [], presents: [], friends: [], nextMailIndex: 0 };
}

/** Fake-but-stable timestamp so `6301`/`6302` rows look like the real thing. */
export function mailDate(now = Date.now()): number {
  // The client only formats it, any DWORD works; use seconds since 2000-01-01.
  return Math.floor(now / 1000) & 0xffffffff;
}

export function listPayload(
  rows: MailEntry[],
): Uint8Array {
  const w = new Writer().u8(rows.length & 0xff);
  for (const r of rows) {
    w.u8(r.index & 0xff);
    w.u8(r.isCheck & 0xff);
    w.str(r.sendId, USERID_FIELD);
    w.str(r.title, TITLE_FIELD);
    w.i32(r.date);
  }
  return w.toBytes();
}

export function friendListPayload(friends: FriendEntry[]): Uint8Array {
  const w = new Writer().u8(friends.length & 0xff);
  for (const f of friends) {
    w.str(f.id, USERID_FIELD);
    w.u8(f.status & 0xff);
    w.u8(f.position & 0xff);
  }
  return w.toBytes();
}

/**
 * 6306 `S2C_PAPER_INFO_RES`: `BYTE index, short textLen, char text[textLen]`.
 * `CFSGameUser::SendPaperInfo` (`:2413`) adds `strlen(pText)` — **no** NUL, unlike
 * `6308`.  The client's `PopupMailBox::Command(0)` reads exactly that.
 */
export function paperInfoPayload(entry: MailEntry): Uint8Array {
  const text = new TextEncoder().encode(entry.text);
  const w = new Writer().u8(entry.index & 0xff).i16(text.length);
  w.bytes(text);
  return w.toBytes();
}

/**
 * 6308 `S2C_PRESENT_INFO_RES` (`CFSGameUser::SendPresentInfo`, `:2477`):
 *
 *   BYTE  index
 *   short textLen              ; strlen(text) + 1 — **includes** the NUL
 *   char  text[textLen]
 *   int   iItemCode
 *   int   iLevel               ; ItemInfo.iLvCondition
 *   int   iPropertyKind        ; 0 exp bonus, 1 one stat, 2 two stats, 3 char slot
 *   … property payload depends on iPropertyKind:
 *       -1                            → `int -1`   (nothing / unsupported)
 *       0  (MIN..MAX_BONUS_EXP)       → `int 0, int iValue0, int iValue1`
 *       1                             → `int 1, int iProperty0, int iValue0`
 *       2                             → `int 2, int iProperty0, int iValue0,
 *                                              int iProperty1, int iValue1`
 */
export function presentInfoPayload(entry: MailEntry): Uint8Array {
  const text = new TextEncoder().encode(entry.text);
  const w = new Writer()
    .u8(entry.index & 0xff)
    .i16(text.length + 1)
    .bytes(text)
    .u8(0); // NUL that `textLen` counts
  w.i32(entry.itemCode ?? 0);
  w.i32(entry.level ?? 0);
  const kind = entry.propertyKind ?? -1;
  w.i32(kind);
  if (kind === 0) {
    w.i32(0);
    w.i32(entry.value0 ?? 0);
    w.i32(entry.value1 ?? 0);
  } else if (kind === 1) {
    w.i32(1);
    w.i32(entry.property0 ?? 0);
    w.i32(entry.value0 ?? 0);
  } else if (kind === 2) {
    w.i32(2);
    w.i32(entry.property0 ?? 0);
    w.i32(entry.value0 ?? 0);
    w.i32(entry.property1 ?? 0);
    w.i32(entry.value1 ?? 0);
  } else if (kind === 3) {
    w.i32(3);
    w.i32(entry.value0 ?? 0);
  } else {
    w.i32(-1);
  }
  return w.toBytes();
}

/**
 * 6317 `S2C_DEL_PAPER_RES` (`CProcessPacket::Process_DelPaperOrPresent`, `:1512`):
 *
 *   BYTE opcode ; BYTE indexCnt ; indexCnt × BYTE index
 *
 * The client (`PopupMailBox::Command(2)`) removes exactly the indices echoed
 * back, so an index that failed on the server side must be dropped here.
 */
export function delPaperPayload(opcode: number, indices: number[]): Uint8Array {
  const w = new Writer().u8(opcode & 0xff).u8(indices.length & 0xff);
  for (const i of indices) w.u8(i & 0xff);
  return w.toBytes();
}

/**
 * 6331 `S2C_ADD_FRIEND_RES` (`CProcessPacket::Process_AddFriend`, `:1581`):
 *
 *   BYTE opcode ; char friendID[15] ; [opcode == 1] BYTE res, BYTE position
 */
export function addFriendPayload(
  opcode: number,
  friendId: string,
  res?: number,
  position?: number,
): Uint8Array {
  const w = new Writer().u8(opcode & 0xff).str(friendId, USERID_FIELD);
  if (opcode === 1) {
    w.u8((res ?? 0) & 0xff);
    w.u8((position ?? 0) & 0xff);
  }
  return w.toBytes();
}

/** 6336 `S2C_DEL_FRIEND_RES`: `char friendID[15]`. */
export function delFriendPayload(friendId: string): Uint8Array {
  return new Writer().str(friendId, USERID_FIELD).toBytes();
}

/**
 * 6311 `S2C_SEND_PAPER` (`CProcessPacket::Process_SendPaper`, `:1496`):
 *
 *   BYTE errCode ; char recvID[15]
 *
 * `errCode`: 0 ok, 1 no such user, 2 refused, 3 receiver disabled mail.
 */
export function sendPaperPayload(errCode: number, recvId: string): Uint8Array {
  return new Writer().u8(errCode & 0xff).str(recvId, USERID_FIELD).toBytes();
}

/**
 * 6314 `S2C_RECV_PAPER` — read by `CB_...::sub_4597E0`:
 *
 *   BYTE index ; char sendID[15] ; char title[21] ; DWORD date
 *
 * Note the 15-byte id field (the decompiled `memcpy` reads 15 and the following
 * `memcpy(…, a2 + 16, 0x15u)` is exactly `MAX_MSGTITLE_LENGTH + 1 = 21`), **not**
 * the `MAX_USERID_LENGTH + 1 = 16` that `PacketDef.h` would suggest.
 */
export function recvPaperPayload(entry: MailEntry): Uint8Array {
  return new Writer()
    .u8(entry.index & 0xff)
    .str(entry.sendId, USERID_FIELD)
    .str(entry.title, TITLE_FIELD)
    .i32(entry.date)
    .toBytes();
}

/** 6341 `S2C_ACCEPT_PRESENT_RESULT`: `int iErrorCode ; BYTE index`. */
export function acceptPresentPayload(errCode: number, index: number): Uint8Array {
  return new Writer().i32(errCode).u8(index & 0xff).toBytes();
}

/**
 * 6322 `S2C_MSG_AT_FRIEND` is **dead** in this build: `CenterSvrProxy.cpp:170`
 * has the composer commented out and sends `5002 S2C_CHAT` instead (iType 3 for
 * a whisper back, iType 5 + iResult for a failure).  Kept as a helper so the
 * historical layout stays documented; `handlers.ts` uses the `5002` path.
 */
export function msgAtFriendPayload(sendId: string, text: string): Uint8Array {
  const body = new TextEncoder().encode(text);
  return new Writer()
    .str(sendId, USERID_FIELD)
    .i16(body.length)
    .bytes(body)
    .toBytes();
}
