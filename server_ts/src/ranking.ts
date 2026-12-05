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
 * 6154 `S2C_TOTAL_RANKING_RES`, **exe layout** (`sub_7D3550`):
 *
 *   int iGameMode       (read but unused by this client build)
 *   int iType           → `v69[51]`
 *   int iLeague         → `v69[51]` comparison only
 *   int iCategory       → `v69[52]`
 *   int iPage           → `v69[53]`, also the scroll position
 *   int iTotalRows      → `v69[47]`, drives `((rows - 1) / 15) + 1` pages
 *   int iNumRank        → row loop bound (rows are read only while j < iNumRank)
 *   rows[14]            { int iGrade, char id[15], int iValue }
 *   [iPage == 0]        { int iGrade, char id[15], int iValue }   ← "my row"
 *
 * `iGrade == -100` makes the client print the localised "no record" string
 * (`dword_11B69BC == 1 && v112 == -100`), which is what an empty ranking wants.
 */
export function totalRankingPayload(
  gameMode: number,
  type: number,
  league: number,
  category: number,
  page: number,
  totalRows: number,
  rows: RankRow[],
  myRow: RankRow | null,
  selfId = '',
): Uint8Array {
  const w = new Writer()
    .i32(gameMode)
    .i32(type)
    .i32(league)
    .i32(category)
    .i32(page)
    .i32(totalRows)
    .i32(rows.length);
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
 * 6158 `S2C_USER_RANKING_RES`, client layout (`Process_RankerInfo`):
 *
 *   int  iCode           (non-zero → the client stops after 4 bytes)
 *   char id[15]
 *   int  iCharacterType
 *   int  iFaceID
 *   int  iItemNum
 *   int  items[iItemNum]
 *   int  seasonRank[17]
 *   int  totalRank[10]
 *
 * The emulator has no history, so every slot is `-1`.
 */
export function userRankingPayload(code: number, id: string, characterType: number, face: number, items: number[]): Uint8Array {
  const w = new Writer().i32(code);
  if (code !== 0) return w.toBytes();
  w.str(id, RANK_ID_FIELD);
  w.i32(characterType);
  w.i32(face);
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
