/**
 * Club / guild (6411–6493) — the community page off the lobby.
 *
 * The original stack keeps clubs behind a separate `CClubSvrProxy` +
 * `CClubManager` (`ClubServer/ClubManager.cpp`), so the emulator models the one
 * state such a server always starts in: **no clubs exist**.  Every account sits
 * at `GetClubSN() == 0` ("not in a club") and the club manager is empty.  That
 * is not a stub — it is the exact state the official handlers answer for:
 *
 *   • 6411 / 6413 (enter / leave the club page) always succeed — they only move
 *     the session between the lobby and the club lobby
 *     (`CLobbyProcessPacket.cpp:2067`, `CClubProcessPacket.cpp:104`).
 *   • 6440 / 6442 (club list / club PR list) reply with an empty list.
 *   • 6450 (create) is refused with result 3 = "not enough points", because the
 *     emulator's `GetUserSkillPoint()` is 0 and `CLUB_CREATE_PRICE` is 10000
 *     (`FSClubCommon.h:94`) — the official precondition genuinely fails.
 *   • Everything else needs a club the account belongs to and bails out
 *     *before* composing a packet, so those handlers stay silent instead of
 *     inventing a success.  Each one is listed in `handlers.ts`.
 *
 * Wire layouts come from the **exe's consumers**; the 2006 server source is
 * older than the shipped build in one place per packet (marked ⚠), and per the
 * project rule the exe wins.  Divergences: `docs/gaps.md` §10.11.
 *
 * 6441 `S2C_CLUB_LIST_RES` — `CInterfaceLayer_ClubList::Process_ClubList`
 *      (exe `sub_637510`, `case 0x1929`; source `CClubProcessPacket.cpp:210`)
 *   BYTE btCount
 *   btCount × {
 *     int   iClubID
 *     char  szClubName[17]   ⚠ exe copies 17 bytes; source writes 15
 *     DWORD dwClubMark       ⚠ exe reads it *before* the master id; source
 *                              writes it after `szMasterID`
 *     char  szMasterID[15]
 *     BYTE  btNumMembers
 *     BYTE  btYear, btMonth, btDay      (client adds 2000 to the year)
 *   }
 *   BYTE btLen ; char m_szFindWord[btLen]        ← search-word echo
 *
 * 6443 `S2C_CLUB_PR_LIST_RES` — `Process_ClubPRList` (exe `sub_6377A0`, 0x192B;
 *      source `CFSGameUser::SendClubPRList`, `CFSGameUser.cpp:2874`)
 *   BYTE btCount
 *   btCount × {
 *     int   iClubID
 *     char  szClubName[17]   ⚠ 17 in this consumer too
 *     DWORD dwClubMark
 *     BYTE  btLen ; char szPR[btLen]
 *   }
 *   BYTE btLen ; char findWord[btLen]  — `strlen(str)+1`, NUL included
 *
 * 6412 / 6414 `S2C_ENTER_CLUE_RES` / `S2C_EXIT_CLUE_RES`
 *   int iCode — `CInterfaceLayer_Lobby::Process_EnterClub`
 *   (`InterfaceLayer_Lobby.cpp:3009`) and `Process_ClubExit`
 *   (`InterfaceLayer_ClubList.cpp:732`) read this single int and act only on 0.
 *
 * 6451 `S2C_CLUB_CREATE_RES` — `Process_ClubCreate`
 *   (`InterfaceLayer_ClubList.cpp:587`)
 *   char szClubName[15] ; BYTE btResult
 *   0 = created, 1 = duplicate name, 2 = reserved word, 3 = not enough points,
 *   4 = already in a club.  The 15-byte name is `MAX_CLUB_NAME_LENGTH+1` *here*
 *   because this composer writes `MAX_CLUB_NAME_LENGTH+1` and the consumer reads
 *   `MAX_LOGINID_LENGTH+1` — both 15.
 */
import { Writer } from './protocol.ts';

/** `MAX_LOGINID_LENGTH + 1` — `szMasterID` width, and the name width in 6451. */
export const CLUB_ID_FIELD = 15;
/** The exe copies `0x11` = 17 bytes for a club name, in 6441 *and* 6443. */
export const CLUB_LIST_NAME_FIELD = 17;
/** Club serial numbers start at 1; 0 means "no club". */
export const NO_CLUB = 0;
/** `CLUB_CREATE_PRICE` (`FSClubCommon.h:94`) — 6451 result 3 below this. */
export const CLUB_CREATE_PRICE = 10000;

export type ClubRow = {
  /** `dwSerialNum`. */
  id: number;
  name: string;
  /** `dwEmblemNum` — the client indexes its club-mark texture table with it. */
  mark: number;
  masterId: string;
  members: number;
  /** `sDate`; the client adds 2000 to the year. */
  year: number;
  month: number;
  day: number;
};

/**
 * 6441 `S2C_CLUB_LIST_RES`.
 *
 * An empty page is `BYTE 0` plus the search echo — two bytes for a plain list
 * request.  The echo is not decorative: the exe memcpy's it straight into
 * `m_szFindWord` (`this+301`), which it then shows in the search box, so
 * dropping it leaves the previous query on screen.
 */
export function clubListPayload(clubs: ClubRow[], findWord = ''): Uint8Array {
  const w = new Writer().u8(clubs.length & 0xff);
  for (const c of clubs) {
    w.i32(c.id);
    w.str(c.name, CLUB_LIST_NAME_FIELD);
    w.i32(c.mark);
    w.str(c.masterId, CLUB_ID_FIELD);
    w.u8(c.members & 0xff);
    w.u8((c.year - 2000) & 0xff);
    w.u8(c.month & 0xff);
    w.u8(c.day & 0xff);
  }
  const word = new TextEncoder().encode(findWord).subarray(0, 63);
  w.u8(word.length);
  w.bytes(word);
  return w.toBytes();
}

export type ClubPrRow = { id: number; name: string; mark: number; text: string };

/**
 * 6443 `S2C_CLUB_PR_LIST_RES`.
 *
 * The search echo here is written by the same composer
 * (`CFSGameUser.cpp:2885`): `len = strlen(m_listPageInfo.str)+1`, then `len`
 * bytes — the NUL is part of the payload, so "no search" is `01 00`, not `00`.
 * `szPR` (the notice body) uses the same `strlen+1` convention.
 */
export function clubPrListPayload(rows: ClubPrRow[], findWord = ''): Uint8Array {
  const w = new Writer().u8(rows.length & 0xff);
  for (const r of rows) {
    w.i32(r.id);
    w.str(r.name, CLUB_LIST_NAME_FIELD);
    w.i32(r.mark);
    const text = new TextEncoder().encode(r.text).subarray(0, 254);
    w.u8(text.length + 1);
    w.bytes(text);
    w.u8(0);
  }
  const word = new TextEncoder().encode(findWord).subarray(0, 62);
  w.u8(word.length + 1);
  w.bytes(word);
  w.u8(0);
  return w.toBytes();
}

/** 6412 / 6414 — a bare `int iCode`. The consumers ignore every non-zero value. */
export function clubResultPayload(success: number): Uint8Array {
  return new Writer().i32(success).toBytes();
}

/** `MAX_CLUB_NAME_LENGTH + 1` — the name field of 6451 (also 15). */
export const CLUB_CREATE_NAME_FIELD = 15;

/** 6451 result codes, spelled out so the caller cannot pass a naked number. */
export const ClubCreateResult = {
  OK: 0,
  DuplicateName: 1,
  ForbiddenWord: 2,
  NotEnoughPoint: 3,
  AlreadyInClub: 4,
} as const;

/**
 * The `szClubName` field of a 6450 request: cut at the first NUL, then
 * `FSStrTrim` (spaces/tabs only — the official `FSStrTrim` does not touch
 * anything else), capped at 14 bytes so a NUL always fits.
 */
export function clubNameField(payload: Uint8Array): Uint8Array {
  const raw = payload.subarray(0, CLUB_CREATE_NAME_FIELD);
  let end = raw.length;
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === 0) {
      end = i;
      break;
    }
  }
  let start = 0;
  while (start < end && (raw[start] === 0x20 || raw[start] === 0x09)) start++;
  while (end > start && (raw[end - 1] === 0x20 || raw[end - 1] === 0x09)) end--;
  return raw.subarray(start, Math.min(end, 14));
}

/**
 * `CProcessPacket::CheckID` (`CProcessPacket.cpp:1335`) — the club-name
 * validator every 6450 request goes through.
 *
 * ASCII letters and digits pass; a double-byte character passes only inside
 * `0xB0A1..0xC8FE` (the KS X 1001 hangul range the Korean service used); an
 * empty name, a space, punctuation, or a stray lead byte all fail.  A failure is
 * reported to the client as result 2 ("특수문자나 욕설이 포함된 클럽 이름은 만들 수
 * 없습니다") — which is what the official code does, rather than "invalid name".
 */
export function isValidClubName(name: Uint8Array): boolean {
  if (name.length === 0) return false;
  for (let i = 0; i < name.length; i++) {
    const b = name[i]!;
    if (b & 0x80) {
      if (i + 1 >= name.length) return false; // lead byte with no trail
      const w = (b << 8) | name[i + 1]!;
      if (w < 0xb0a1 || w > 0xc8fe) return false;
      i++;
      continue;
    }
    const isAlnum =
      (b >= 0x61 && b <= 0x7a) || (b >= 0x41 && b <= 0x5a) || (b >= 0x30 && b <= 0x39);
    if (!isAlnum) return false;
  }
  return true;
}

/**
 * 6451 `S2C_CLUB_CREATE_RES` — `char szClubName[15] ; BYTE btResult`.
 *
 * The name is echoed even on failure; every client branch prints it in its
 * popup ("'<name>' 클럽이 생성되었습니다" / "포인트가 부족합니다" …).  The name is
 * taken as raw bytes so nothing is lost re-encoding a Korean name.
 */
export function clubCreatePayload(name: Uint8Array, result: number): Uint8Array {
  const w = new Writer();
  for (let i = 0; i < CLUB_CREATE_NAME_FIELD; i++) {
    w.u8(i < name.length ? name[i]! : 0);
  }
  return w.u8(result).toBytes();
}

/**
 * 10011 `S2C_DUPLICATION_CLUBNAME_RES` —
 * `Process_FSGetDuplicationClubName` (`CClubProcessPacket.cpp:851`).
 *
 * The request asks "is my club one of the two renameable kinds?", and the answer
 * is a **variable-length** 1- or 17-byte record, not an int:
 *
 *   BYTE btResult;                    // 0 = not renameable, 1 = renameable
 *   [btResult == 1] BYTE btCamp;
 *   [btResult == 1] char szClubName[15];
 *
 * The server only says yes when the player is the club master **and** the name
 * already ends in `_p` or `_J`; those suffixes mark the clubs the service let
 * players rename.  Nothing about a player's own club is modelled here, so the
 * answer is always the 1-byte "no".
 */
export function clubDuplicateNamePayload(camp: number, name: Uint8Array): Uint8Array {
  if (!name.length) return new Uint8Array([0]);
  const out = new Uint8Array(1 + 1 + CLUB_CREATE_NAME_FIELD);
  out[0] = 1;
  out[1] = camp & 0xff;
  out.set(name.subarray(0, CLUB_CREATE_NAME_FIELD), 2);
  return out;
}

/**
 * 10013 `S2C_CHECK_DUPLICATION_CLUBNAME_RES` — `int iResult`
 * (`Process_FSCheckDuplicationClubName`, `:890`).
 *
 * **The sign convention is inverted from what "result" suggests**: the ODBC call
 * returns `-10` for "name is free" and `0` for "already taken", and the handler
 * maps them to `1` and `0` respectively.  So:
 *
 *   1  name is free (client proceeds)
 *   0  name is taken
 *  -1  `CheckID` rejected the name, or the ODBC call failed
 *
 * The request carries the **whole 15-byte field**, NUL-padded, not a length-
 * prefixed string (`Read(…, MAX_USERID_LENGTH+1)`).
 */
export const CLUB_NAME_FREE = 1;
export const CLUB_NAME_TAKEN = 0;
export const CLUB_NAME_INVALID = -1;

export function clubNameCheckPayload(result: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setInt32(0, result, true);
  return b;
}

/**
 * 10015 `S2C_SET_DUPLICATION_CLUBNAME_RES` — `int iResult`
 * (`Process_FSSetDuplicationClubName`, `:918`).
 *
 * Same field on the wire (15 raw bytes) but a **different result encoding**:
 * here `1` means the rename was committed and anything else means it was not.
 * On success the official server also asks the club server to broadcast the new
 * name (`SendRequestClubNameChange`), which this emulator cannot do.
 */
export const CLUB_RENAME_OK = 1;
export const CLUB_RENAME_FAILED = 0;

export function clubRenamePayload(result: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setInt32(0, result, true);
  return b;
}
