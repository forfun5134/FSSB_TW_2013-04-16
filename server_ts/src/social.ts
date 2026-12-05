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
 *   6300 `S2C_FRIEND_LIST`   int cnt ; cnt × 28 B row (see `FriendEntry`)
 *   6301 `S2C_PAPER_LIST`    BYTE cnt ; cnt × { BYTE index, BYTE isCheck,
 *                                                char from[15], char title[21],
 *                                                DWORD date }
 *   6302 `S2C_PRESENT_LIST`  int iType ; [iType == 1] BYTE cnt + 6301-style rows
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

/**
 * One entry of `6300` — a **28-byte** row, which is what the shipped exe
 * actually parses (`sub_5FC870`, the base-class handler `sub_5ECE70` runs
 * before any layer switch; opcode `0x189C`).
 *
 * The 2006 server source (`CFSGameUser::SendFriendList`, `CFSGameUser.cpp:2713`)
 * and every client source drop in `/tmp/fssb/program/client` emit/read only
 * `char id[15] + BYTE status + BYTE position` (17 B) with a `BYTE` count.  The
 * 2013 exe disagrees on **both**, so the exe wins (same rule as 6162/6302).
 *
 * Verified instruction by instruction in `FreeStyleU_DEVM.exe`:
 *
 *   $5FC870  push $0x4      -> `int` count, *not* a byte
 *   $5FC95A  push $0xf      -> name[15]
 *   $5FC975..$5FC9EB        -> five separate 1-byte copies  (status, level?)
 *   $5FC9FC  push $0x4      -> dword A
 *   $5FCA17  push $0x4      -> dword B
 *                           = 15 + 5 + 4 + 4 = 28 bytes per row
 *
 * and `sub_5B71C0` (`CInfoSys::AddFriend`) stores the record as
 * `node+8 = name[15]`, `node+23..26 = byte 15..18`, `node+27 = byte 19`,
 * `node+32 = dword at 20`, `node+48 = dword at 24`.
 *
 * **Open question (do not guess).**  What the client *shows* is known from the
 * popup framer `sub_6B4000`: `strcpy(dst, row)` / `dst[15] = row[15]` then
 * `row[16] … row[19]` and the two dwords are copied verbatim, and `sub_6B4000`
 * **skips the row when `row[16] == 0`**.  Reading the two dwords as
 * `int16`+`int16` (A) and `char`/`char`/`WORD` (B) also works, and gives
 * self-consistent fields (level / level-emblem index / club mark / fame).  The
 * emulator fills only `id`, `status` and `position`; the remaining 11 bytes stay
 * zero, exactly like the official server's rows do when parsed with this layout.
 */
export type FriendEntry = {
  id: string;
  /**
   * Byte 15 — the **relation / list kind**, not the online state.
   *
   * `CInterfaceLayer_UserListClub` uses it to decide which page a row is shown
   * on and which popup menu opens (`:271318-271343`, mirrored at `:509127`):
   *
   *   4 -> "friend" list, opens the invite menu (`sub_5B7610`)
   *   5 -> "blocked" list (`T_MSG_FRIEND_005` on remove)
   *   2 -> "pending/sent request" list
   *   1 -> "guild member" list, and only *that* branch looks at `status`
   *        below (3 / 1 / 2 / 99 light the row up)
   *
   * The 2006 server source calls the same byte `byte 16` and compares it
   * against `USER_ST_*`, which is how the offset got shifted by one here; the
   * exe is unambiguous because it tests 1/2/4/5 *and* reads `+16` for the
   * `USER_ST_*` values.  Default `4` = ordinary friend.
   */
  relation: number;
  /**
   * Byte 16 — `USER_ST_*` from `FSCenterCommon.h:197`:
   * `OFFLINE=0, WAIT_RES=1, SHOULD_RES=2, ONLINE=3, PLAYING=4, SHOP=5,
   * DIFFCHANNEL=99`.  Only the `relation == 1` branch inspects it, so an
   * offline friend still has to be listed (with 0).
   */
  status: number;
  /** Byte 17 — avatar slot (`btPosition`).  `0` hides the row in `sub_6B4000`. */
  position: number;
  /** Bytes 18-19. */
  b18?: number;
  b19?: number;
  /** Bytes 20-23. */
  dword20?: number;
  /** Bytes 24-27. */
  dword24?: number;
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

/**
 * 6301 `S2C_PAPER_LIST_RES` — `BYTE cnt ; cnt × { BYTE index, BYTE isCheck,
 * char sendId[15], char title[21], DWORD date }`, 42 bytes per row.
 *
 * Consumer: `CInterfaceLayer_Lobby::Process_PaperList` (`:5389`), exe
 * `sub_71D350`; composer `CFSGameUser::SendPaperList` (`CFSGameUser.cpp:2372`).
 * There is **no** list-type prefix here (unlike 6302) — verified against both
 * the source consumer and the exe.
 */
export function listPayload(rows: MailEntry[]): Uint8Array {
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

/** 6302 list type: `0` = clear the client's present list, `1` = fill it. */
export const PRESENT_LIST_CLEAR = 0;
export const PRESENT_LIST_FILL = 1;

/**
 * 6302 `S2C_PRESENT_LIST_RES` — **`int iType` first**, then the same rows as
 * 6301.
 *
 *   int  iType             ; 0 = clear (`sub_5C43B0` deletes every entry),
 *                          ; 1 = fill from the rows below
 *   BYTE cnt
 *   cnt × { BYTE index, BYTE isCheck, char sendId[15], char title[21],
 *           DWORD date }   ; 42 bytes per row
 *
 * ⚠ The 2006 composer (`CFSGameUser::SendPresentList`, `CFSGameUser.cpp:2434`)
 * writes only `cnt` + rows — it predates the shipped build.  The TW client's
 * consumer `CInterfaceLayer_Lobby::Process_PresentList` (`:5411`) is the older
 * text version of the function; the code that actually runs is the exe's
 * `sub_71E030`, which reads `int iType` and only then the count.  Sending the
 * source layout makes the client take our `BYTE cnt` as the high byte of
 * `iType`, land in the "clear" branch with `iType != 1`, and leave the gift
 * mailbox empty.  See `docs/gaps.md` §10.9.
 */
export function presentListPayload(
  rows: MailEntry[],
  type: number = PRESENT_LIST_FILL,
): Uint8Array {
  if (type === PRESENT_LIST_CLEAR) return new Writer().i32(PRESENT_LIST_CLEAR).toBytes();
  const w = new Writer().i32(PRESENT_LIST_FILL).u8(rows.length & 0xff);
  for (const r of rows) {
    w.u8(r.index & 0xff);
    w.u8(r.isCheck & 0xff);
    w.str(r.sendId, USERID_FIELD);
    w.str(r.title, TITLE_FIELD);
    w.i32(r.date);
  }
  return w.toBytes();
}

/**
 * 6300 `S2C_FRIEND_LIST` — `int cnt ; cnt × 28 B` (exe layout, see
 * `FriendEntry`).  `CFSGameUser::SendFriendList` (`CFSGameUser.cpp:2713`)
 * skips friends whose status is `USER_ST_SHOULD_RES` (pending incoming
 * request), so those must be filtered by the caller.
 */
export function friendListPayload(friends: FriendEntry[]): Uint8Array {
  const w = new Writer().i32(friends.length);
  for (const f of friends) {
    w.str(f.id, USERID_FIELD);
    w.u8(f.relation & 0xff);
    w.u8(f.status & 0xff);
    w.u8(f.position & 0xff);
    w.u8((f.b18 ?? 0) & 0xff);
    w.u8((f.b19 ?? 0) & 0xff);
    w.i32(f.dword20 ?? 0);
    w.i32(f.dword24 ?? 0);
  }
  return w.toBytes();
}

/** `6300` row size in bytes; asserted by the unit tests. */
export const FRIEND_ROW_BYTES = 28;

/**
 * 6340 `S2C_USER_STATUS_UPDATE` — the official composer
 * (`CCenterSvrProxy::Process_UserStatusUpdate`, `CenterSvrProxy.cpp:355`) writes
 * `char friendID[15], BYTE status, BYTE position`, but the exe's
 * `sub_63D2C0` is position-for-position identical to the `sub_5FC870` row
 * reader: `$0F` copy, five `$1` copies, then `$4` and `$4`
 * (`objdump` at `0x63D2FB … 0x63D350`).  So a status push must carry the same
 * 28-byte record, **not** 17 bytes.
 */
export function friendUpdatePayload(f: FriendEntry): Uint8Array {
  const out = new Writer();
  out.bytes(friendListPayload([f]).slice(4));
  return out.toBytes();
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
 * 6331 `S2C_ADD_FRIEND_RES` (`CProcessPacket::Process_AddFriend`, `:1581`).
 *
 * The exe reader is `sub_A66810` (`case 6331`), and its reads are:
 *
 *   BYTE opcode                     `0xA6684B` `push $0x1`
 *   char friendID[15]               `0xA66866` `push $0xf`
 *   [opcode == 1] BYTE res          `0xA66A1A` `push $0x1`   FR_RES_*
 *   [opcode == 1] BYTE position     `0xA66A38` `push $0x1`
 *   [opcode == 1] BYTE unknown      `0xA66A53` `push $0x1`
 *   [opcode == 1] int  unknown      `0xA66A71` `push $0x4`
 *   [opcode == 1] int  unknown      `0xA66A8C` `push $0x4`
 *
 * so opcode 0 is **16 B** and opcode 1 is **27 B**.  An earlier 18-byte version
 * (res + position only) left the last nine bytes unread; the extra BYTE and the
 * two ints are only ever stored, never displayed, but they still occupy the
 * packet — a 18-byte body makes the client read 9 bytes past the end.
 */
export function addFriendPayload(
  opcode: number,
  friendId: string,
  res?: number,
  position?: number,
  unknown18?: number,
  unknown20?: number,
): Uint8Array {
  const w = new Writer().u8(opcode & 0xff).str(friendId, USERID_FIELD);
  if (opcode === 1) {
    w.u8((res ?? 0) & 0xff);
    w.u8((position ?? 0) & 0xff);
    w.u8(0); // BYTE at offset 18 — never read by the client UI
    w.i32(unknown18 ?? 0); // int at 19
    w.i32(unknown20 ?? 0); // int at 23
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
