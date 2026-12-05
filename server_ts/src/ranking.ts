/**
 * Ranking pages (6151–6164).
 *
 * The ranking graph lives on a separate rank server in the original stack
 * (`CRankProcessPacket` + `CRankManager` + `RankODBC`), and the emulator has no
 * match-history table worth ranking, so every list here is **empty**.  What this
 * module pins down is the exact *shape* of each reply, because the TW client and
 * the 2006 server source disagree in several places and only the client matters.
 *
 * Three-way cross-check for each id:
 *
 *   6152 `S2C_ENTER_RANKING_RES`
 *     server `CLobbyProcessPacket.cpp:1961` / `CClubProcessPacket.cpp:781`
 *       → `iLeague, iYear, iMonth` (12 B)                         ← MATCHES
 *     client `InterfaceLayer_Lobby::Process_EnterRanking` (:2917) and
 *       `CInterfaceLayer_ClubList::Process_EnterRanking`  (:1559)
 *       → `iLeague, iYear, iMonth` (12 B), then `iYear += 2000`
 *     exe `sub_458B20` (RandomCardShop switch, `case 0x1808`)       → 3 ints
 *     **note:** `iYear` is sent *without* the 2000 offset (2026 → 26).
 *
 *   6154 `S2C_TOTAL_RANKING_RES`
 *     server `CRankProcessPacket.cpp:80`
 *       → `iGameMode, iType, iCategory, iPage, iListNum` + rows
 *          `{iRank, iGameIDIndex, id[15], iValue}` = 10 + 27·n
 *     client `InterfaceLayer_Rank::Process_RankList` (:403)
 *       → `iRankType, iCategory, iPage, iNumRank` (**4** ints, no `iGameMode`),
 *          then 14 × `{iGrade, id[15], iValue}` = 23 B
 *     exe `sub_7D3550` (Rank layer, `case 0x180A`)
 *       → SIX ints: `iType, iLeague(=a2[1]), iCategory(=a2[2]), iPage,
 *          iTotalRows, iCount` then the same 23-byte rows
 *     **the exe is authoritative**: the 2006 source is older than this client,
 *     so the reply carries `iGameMode` as the first int (ignored) and the
 *     page/total triple at the end.  Sending the source layout would make the
 *     client print the wrong page count and read rows past the frame.
 *
 *   6158 `S2C_USER_RANKING_RES`
 *     server `CRankProcessPacket.cpp:308`
 *       → `iSuccess, id[15], characterType, face, itemNum, items…`,
 *          then 17 season ranks and 10 total ranks
 *     client `InterfaceLayer_Rank::Process_RankerInfo` (:578)
 *       → `iCode, id[15], iCharacterType, iFaceID, iItemNum, itemNum × int`,
 *          then 17 + 10 int rank slots
 *     exe `sub_7D4820` (`case 0x180E`)
 *       → `iCode`, then on `iCode == 0`: id[15], iItemCode(=face), iCharacterType,
 *          wearItemIdx, slotType, iLv(cat), iLv, iItemNum, items…, 17 ranks,
 *          10 ranks, then `17 · iItemSlotCount` category indices and the two
 *         "has spent" arrays guarded by the item list count
 *     **only reachable when a 6154 row exists to click** — with an empty ranking
 *     there is no 6157 at all, which is why the emulator never sends 6158.
 *
 *   6162 `S2C_CLUB_RANK_LIST_RES`  (exe `sub_7DA800`, `case 0x1812`)
 *     → 3-int header `iType, iCategory, iPage`, then `iNumRank` rows of
 *       `{iClubSN, iClubMark, name[17], iGrade, iValue}` (33 B), then
 *       `iIsMyClub` (0 for "not in a club").
 *     The server composer matches except that it uses `MAX_CLUB_NAME_LENGTH+1`
 *     for the name; the exe copies 17 bytes, so that is what gets written.
 *
 *   6164 `S2C_CLUB_RANK_RES`  (exe `sub_7DB450`, `case 0x1814`)
 *     → `iClubSN, id[15], openDate[11], iCharacterType, iFaceID, iItemNum,
 *        items…`, then uniform mark / season+total rank counts.  Only reachable
 *     by clicking a club rank row, i.e. never with an empty list.
 */
import { Writer } from './protocol.ts';

/** `MAX_SEASON_RANK_NUM` / `MAX_TOTAL_RANK_NUM` (`FSCommon.h:180`). */
export const MAX_SEASON_RANK = 17;
export const MAX_TOTAL_RANK = 10;
/** The client's rank list has 15 text rows, 14 of them list rows + "me". */
export const MAX_RANK_ROWS = 14;
/** `MAX_LOGINID_LENGTH + 1`. */
export const RANK_ID_FIELD = 15;
/** `MAX_CLUB_NAME_LENGTH` as the exe copies it. */
export const CLUB_NAME_FIELD = 17;
/** Season ids are `YYMM` (`CFSGameUser::GetSeasonInfo` = m_iSeason/100, %100). */
export function seasonId(now = new Date()): { year: number; month: number } {
  return { year: now.getUTCFullYear() % 100, month: now.getUTCMonth() + 1 };
}

/**
 * 6152 `S2C_ENTER_RANKING_RES` — `int iLeague, int iYear, int iMonth`.
 *
 * `iYear` is two digits: both client consumers do `iYear += 2000` before showing
 * it (`Process_EnterRanking`), so the wire value is 26 for 2026.
 */
export function enterRankingPayload(league: number, year: number, month: number): Uint8Array {
  return new Writer().i32(league).i32(year).i32(month).toBytes();
}

/** One 6154 row: `int iGrade, char id[15], int iValue` = 23 B. */
export type RankRow = { grade: number; id: string; value: number };

/**
 * 6154 `S2C_TOTAL_RANKING_RES`, **exe layout** (`sub_7D3550`).
 *
 * The header is **six** ints, not seven — verified with `objdump` on the shipped
 * binary: after the `push $0x4` that feeds `sub_7E69B0` there are exactly five
 * more `push $0x4` reads (`$7D35C8 … $7D3667`), i.e. 24 header bytes.
 *
 *   int 0               → `v102` → `sub_7E69B0` (the rank mode selector)
 *   int 1  iLeague      → `v109` / `v69[51]`; drives which category label shows
 *   int 2  iCategory    → `v69[52]`
 *   int 3  iPage        → `v69[53]`; also the scroll position
 *   int 4  iType        → `v69[47]`; **page count** = `((iType - 1) / 15) + 1`
 *   int 5  iNumRank     → `v98`; the row loop runs `while (j < iNumRank)`
 *
 * then `iNumRank` rows of `{ int iGrade, char id[15], int iValue }` (23 B), and
 * — only when `iPage == 0` — one extra "my row" in the same shape.
 *
 * `iGrade == -100` makes the client print the localised "no record" string
 * (`dword_11B69BC == 1 && v112 == -100`), which is what an empty ranking wants.
 *
 * The 2006 composer (`CRankProcessPacket.cpp:80`) writes a *different* header
 * (`iGameMode, iType, iCategory, iPage, iListNum`) and a 23-byte row without the
 * trailing row count, so it must not be used here either.
 */
export function totalRankingPayload(
  gameMode: number,
  league: number,
  category: number,
  page: number,
  totalRows: number,
  rows: RankRow[],
  myRow: RankRow | null,
  selfId = '',
): Uint8Array {
  const w = new Writer()
    .i32(gameMode) // int 0 → sub_7E69B0
    .i32(league) // int 1 → v69[51]
    .i32(category) // int 2 → v69[52]
    .i32(page) // int 3 → v69[53]; `page === 0` also appends the self row
    .i32(totalRows) // int 4 → v69[47]: page count = ((totalRows - 1) / 15) + 1
    .i32(rows.length); // int 5 → v98: the row loop reads while j < iNumRank
  for (const r of rows.slice(0, MAX_RANK_ROWS)) {
    w.i32(r.grade).str(r.id, RANK_ID_FIELD).i32(r.value);
  }
  if (page === 0) {
    // Official `Process_FSRTotalRankingList` copies `pUser->GetUserID()` into the
    // self row even when the account has no ranked record, and uses `-1` for the
    // grade; the client prints the "no record" string for `-100`.
    const me = myRow ?? { grade: -100, id: selfId, value: 0 };
    w.i32(me.grade).str(me.id, RANK_ID_FIELD).i32(me.value);
  }
  return w.toBytes();
}

/**
 * 6158 `S2C_USER_RANKING_RES`, **exe layout** (`sub_7D4820`, `push` sizes read with
 * objdump — `$4` at `0x7D4857`, `$0xF` at `0x7D4883`, then six `$4`s at
 * `0x7D48A7 / 0x7D48C2 / 0x7D48E0 / 0x7D48FE / 0x7D491C / 0x7D493A`):
 *
 *   int  iCode          non-zero → the handler bails at `je 0x7d4883`/`jmp 0x7d4e69`,
 *                       so a reject packet is those 4 bytes and nothing more
 *   char id[15]         memcpy'd to `this+0xa34`; **before** the char-type ints
 *   int  iCharacterType → `sub_57B400(tbl, iCharType)` + `sub_904100`; the value
 *                       picks the base `customize\\item\\i*` id
 *   int  iFace          → `customize\\item\\c%d.xml`
 *   int  iPosition      → `sub_7DC090(_, iPosition, iTitleIcon, iFameIcon)` →
 *                       the `vartexture_position` texture id
 *   int  iTitleIcon     → `s2%d.png` (`sub_5FDE70`) under `sprite_title_icon`
 *   int  iFameIcon      → `vartexture_fame_small` texture id
 *   int  iItemNum       loop bound only; each item is one plain int
 *   int  items[iItemNum]
 *   int  seasonRank[17] one read per slot, bounded by `sub_7E7A10()` = 17
 *   int  totalRank[10]  one read per slot, bounded by `sub_7E7AE0()` = 10
 *
 * Four ints between `iFace` and `iItemNum` — an early reading that stopped after
 * `iItemNum` was wrong and would have fed `iItemNum` into the title sprite.
 *
 * Differences from the 2006 composer (`CRankProcessPacket.cpp:255`), which writes
 * `iCode, iGameIDIndex, id[15], …`: the id comes **before** the type ints (the
 * source's `iGameIDIndex` has no client consumer at all here), and the 21-byte
 * alias the source appends after every total slot equal to `1` is simply not read
 * — the exe reads exactly one int per total slot.
 *
 * The client source drops do not match either (their `Process_RankerInfo` has
 * neither `iGameIDIndex` nor the three texture ints); the binary is the authority.
 *
 * The emulator has no history, so every rank slot is `-1` ("no record").
 */
export function userRankingPayload(
  code: number,
  id: string,
  characterType: number,
  face: number,
  position: number,
  titleIcon: number,
  fameIcon: number,
  items: number[],
): Uint8Array {
  const w = new Writer().i32(code);
  if (code !== 0) return w.toBytes();
  w.str(id, RANK_ID_FIELD);
  w.i32(characterType);
  w.i32(face);
  w.i32(position);
  w.i32(titleIcon);
  w.i32(fameIcon);
  w.i32(items.length);
  for (const it of items) w.i32(it);
  for (let i = 0; i < MAX_SEASON_RANK; i++) w.i32(-1);
  for (let i = 0; i < MAX_TOTAL_RANK; i++) w.i32(-1);
  return w.toBytes();
}

/** 6160 `S2C_EXIT_RANKING_RES` — `int iSuccess` (`CProcessPacket.cpp:1307`). */
export function exitRankingPayload(success: number): Uint8Array {
  return new Writer().i32(success).toBytes();
}

/**
 * One 6162 row, exactly as the client consumes it (`sub_7DA800`):
 *
 *   int  iClubSN
 *   int  iClubMark
 *   char szClubName[17]
 *   int  iGrade      ; what the client prints as "T_INFO_DATA_018"
 *   int  iValue      ; >0 = up, 0 = same, <0 = down, 1000000 = new entry
 *   int  iUnknown    ; read into `v20[36*row + 111]` and immediately used as a
 *                    ; member id lookup — never rendered.  Kept in the layout so
 *                    ; the 36-byte stride stays aligned.
 *
 * = **36 bytes per row**, not 33: the name field is 17 bytes and there are four
 * ints around it.
 */
export type ClubRankRow = {
  clubSN: number;
  mark: number;
  name: string;
  grade: number;
  value: number;
  /** `0` in the emulator; the client only uses it as a lookup key. */
  unknown?: number;
};

/** The exe renders at most 15 rows (`for (Value = 0; Value < 15; ++Value)`). */
export const CLUB_RANK_ROWS = 15;

/**
 * 6162 `S2C_CLUB_RANK_LIST_RES`, **exe layout** (`sub_7DA800`, `case 0x1812`):
 *
 *   int iType        ; v20[47], the type the request asked for
 *   int iCategory    ; v20[53]
 *   int iNumRank     ; the row count — read *third*, `a2[2]`
 *   rows[iNumRank]   ; 36 bytes each, at most 15 rendered
 *
 * There is **no** `iPage` and **no** trailing `iIsMyClub` on the wire: the
 * consumer derives "this is my club" by `strcmp(row.name, own club name)`
 * (`:472592`) and derives the page count from `(iType-1)/15+1`.  The 2006 source
 * (`CProcessPacket.cpp:1044`) writes `iType, iCategory, iPage, iListNum` + a
 * 31-byte row + `iIsMyClub` — five field-level disagreements with the shipped
 * client.  See `docs/gaps.md` §10.10.
 */
export function clubRankListPayload(
  type: number,
  category: number,
  rows: ClubRankRow[],
): Uint8Array {
  const page = rows.slice(0, CLUB_RANK_ROWS);
  const w = new Writer().i32(type).i32(category).i32(page.length);
  for (const r of page) {
    w.i32(r.clubSN);
    w.i32(r.mark);
    w.str(r.name, CLUB_NAME_FIELD);
    w.i32(r.grade);
    w.i32(r.value);
    w.i32(r.unknown ?? 0);
  }
  return w.toBytes();
}

/**
 * 6164 `S2C_CLUB_RANK_RES`, exe layout (`sub_7DB450`):
 *
 *   int  iClubSN
 *   char id[15]          (club master)
 *   char openDate[11]    ("2006.5.31\0")
 *   int  iCharacterType
 *   int  iFaceID
 *   int  iItemNum
 *   int  items[iItemNum]
 *   int  iClubUniformMark  (-1 = none)
 *   int  iSeasonNum, seasonRank[iSeasonNum]
 *   int  iTotalNum,  totalRank[iTotalNum]
 */
export function clubRankPayload(
  clubSN: number,
  masterId: string,
  openDate: string,
  characterType: number,
  face: number,
  items: number[],
  uniformMark: number,
  seasonRanks: number[],
  totalRanks: number[],
): Uint8Array {
  const w = new Writer()
    .i32(clubSN)
    .str(masterId, RANK_ID_FIELD)
    .str(openDate, 11)
    .i32(characterType)
    .i32(face)
    .i32(items.length);
  for (const it of items) w.i32(it);
  w.i32(uniformMark);
  w.i32(seasonRanks.length);
  for (const r of seasonRanks) w.i32(r);
  w.i32(totalRanks.length);
  for (const r of totalRanks) w.i32(r);
  return w.toBytes();
}
