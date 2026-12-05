/**
 * Game layer (7xxx): the in-room state machine, per-player records and the
 * 6025/6030/7052/7013 payload builders.
 *
 * Everything here is a transcription of the official JCE game server
 * (`/tmp/fssb/program/server/FSServer_Ver_0_8/GameServer/`), cross-checked
 * against the TW client's own parser.  The two files that matter:
 *
 *   CFSGameRoom.cpp  SetReady / GameLoad / GameStartReady / GameStart /
 *                    DisplayCounter / ChangeScore / SendHalfTimeRecord /
 *                    SendGameResult(Half|Full)Court / GameEnd
 *   InterfaceLayer_Result.cpp  Com_(Half|Full)CourtInit  — the client side of 7052
 *
 * Two version traps are recorded in docs/game_layer.md and deliberately
 * reproduced here:
 *
 *  - 7052 decides *team names present* by the **game mode** (`bFullCourt` on
 *    the client, `CFSGameServer::GetGameMode() != 0` on the server), not by
 *    `sMode`.  `sMode` (0 = 半場/中場成績, 1 = 最終成績) only gates the trailing
 *    win/point/exp block.
 *  - 5004 `S2C_GAME_END` is really **7013**: `CFSGameRoom::GameEnd` sends
 *    `BYTE byGroup + int iTeam` **per team** (team0 gets `awayGroup, 0`;
 *    team1 gets `homeGroup, 1`), never one packet for the whole room.
 */
import { Writer } from './protocol.ts';
import type { Conn } from './conn.ts';
import type { Room, World } from './world.ts';

/** `CFSGameRoom::FS_ROOM_STATUS`, restricted to the states we drive. */
export type RoomStatus = 'wait' | 'netcheck' | 'tcpready' | 'load' | 'game' | 'game_end';

/** `CFSGameRecord` counters we keep (the rest are DB-only). */
export interface PlayerRecord {
  /** `GAME_RECORD_POINT2` — points scored on 2-pointers (2 per basket), not the count. */
  point2: number;
  /** `GAME_RECORD_POINT3` — points scored on 3-pointers (3 per basket). */
  point3: number;
  rebound: number;
  assist: number;
  steal: number;
  block: number;
  /** `GAME_RECORD_EFF` — the weighted stat sum `CFSGameRoom::ProcessGameResult` ranks by. */
  rawEff: number;
  /** `GetEstPoint()` — GAME_ESTIMATE_AAA..F, i.e. 0..6, derived from the team rank. */
  est: number;
  trial2: number;
  trial3: number;
}

/**
 * `CFSGameRoom::m_iaMaxGameRecord[6]` — the room-wide best for the six
 * thumbnail categories, in the official order
 * `RANK_POINT(0), RANK_3POINT(1), RANK_ASIST(2), RANK_REBOUND(3), RANK_BLOCK(4),
 * RANK_STEAL(5)` (`FSGameCommon.h:38-43` has the thresholds).
 *
 * `CFSGameRoom::CheckThumbnailRecord` (`:5947`) compares the player's running
 * total against these, and only broadcasts `7043 S2C_THUMBNAIL_RECORD` every
 * **third** improvement (`m_iThumbnailTurn % 3 == 0`) so the thumbnail overlay
 * does not spam.
 */
export const THUMBNAIL_MIN_POINT = 6;
export const THUMBNAIL_MIN_POINT3 = 9;
export const THUMBNAIL_MIN_ASSIST = 3;
export const THUMBNAIL_MIN_REBOUND = 3;
export const THUMBNAIL_MIN_BLOCK = 3;
export const THUMBNAIL_MIN_STEAL = 3;

export const RANK_POINT = 0;
export const RANK_3POINT = 1;
export const RANK_ASSIST = 2;
export const RANK_REBOUND = 3;
export const RANK_BLOCK = 4;
export const RANK_STEAL = 5;

export interface ThumbnailState {
  /** `m_iaMaxGameRecord[6]` — best value per category, room-wide. */
  max: number[];
  /** `m_iThumbnailTurn` — improvements since the last broadcast. */
  turn: number;
}

export interface Game {
  roomId: number;
  status: RoomStatus;
  /** `CFSGameServer::GetGameMode() != 0` -> the client parses `Com_FullCourtInit`. */
  fullCourt: boolean;
  gameMode: number;
  /** `[home, away]`, i.e. team 0 / team 1. */
  score: [number, number];
  records: Map<number, PlayerRecord>;
  /** connections that answered 6084 with iType=1 (keyed by `Conn.id`). */
  tcpReady: Set<number>;
  /** Connections that reported their 4 address pairs (6048). */
  ipReported: Set<number>;
  /** connections that acked 6031 (keyed by `Conn.id`). */
  initialAck: Set<number>;
  /** `m_iaMaxGameRecord` + `m_iThumbnailTurn` for 7043 (see `ThumbnailState`). */
  thumbnail: ThumbnailState;
  /** the seat the server told everyone is the P2P host. */
  hostSeq: number | null;
  /**
   * `CFSGameRoom::GetNetWorkType()` — 0 = TCP (a real-IP host runs the game
   * socket, `6083 S2C_TCP_CONNECT_READY_REQ`), 1 = UDP (`6049
   * S2C_USER_IPADDRESS_REQ` + `6027 S2C_READY_HOST_REQ`).  The emulator picks
   * the TCP path because the client hard-codes the host port there.
   */
  networkOption: number;
  quarter: number;
  /** 7067 `C2S_GAME_TIME_RES` — remaining seconds reported by the host. */
  playTime: number;
  /** `GS_EXTRA`: the client opened an extra quarter (7003). */
  extra: boolean;
  /** team of a seat, mirrored from `Room.members` when the game starts. */
  teamOf: Map<number, number>;
  /**
   * `iShootSeed` from 6085 `C2S_GAME_START_OK_REQ`.  The official server only
   * uses it as a `rand()` seed for the "big ball"/event rolls inside
   * `CFSGameRoom::GameStartOK`; we keep it so a replay can be deterministic.
   */
  shootSeed: number;
  /**
   * `CFSGameTeam::m_iHalfTimeStatus`, one counter per team (0 = not yet asked,
   * 1 = 6059 sent, 2 = 6060 sent).  See `onStartHalfTime`.
   */
  halfTime: Map<number, number>;
}

export function newRecord(): PlayerRecord {
  return {
    point2: 0,
    point3: 0,
    rebound: 0,
    assist: 0,
    steal: 0,
    block: 0,
    rawEff: 0,
    est: 0,
    trial2: 0,
    trial3: 0,
  };
}

export function newGame(roomId: number): Game {
  return {
    roomId,
    status: 'wait',
    fullCourt: false,
    gameMode: 0,
    score: [0, 0],
    records: new Map(),
    tcpReady: new Set(),
    ipReported: new Set(),
    initialAck: new Set(),
    thumbnail: { max: new Array(6).fill(-1), turn: 0 },
    hostSeq: null,
    networkOption: 0,
    quarter: 0,
    playTime: 0,
    extra: false,
    teamOf: new Map(),
    shootSeed: 0,
    halfTime: new Map(),
  };
}

/** The game state of a room, created on first use. */
export function gameOf(world: World, room: Room): Game {
  let g = world.games.get(room.id);
  if (!g) {
    g = newGame(room.id);
    world.games.set(room.id, g);
  }
  return g;
}

export function recordOf(g: Game, seq: number): PlayerRecord {
  let r = g.records.get(seq);
  if (!r) {
    r = newRecord();
    g.records.set(seq, r);
  }
  return r;
}

/** `CFGCODE_EFF_VALUE` default weights (iParam 0..4 = assist/rebound/block/steal/point). */
export const EFF_WEIGHT = { assist: 1, rebound: 1, block: 1, steal: 1, point: 1 };

/** `GAME_ESTIMATE_AAA` .. `GAME_ESTIMATE_F` (FSGameCommon.h:46). */
export const ESTIMATE_MAX = 6;

/**
 * `CFSGameRoom::ProcessGameResult` (`CFSGameRoom.cpp:5009/5158`).
 *
 * Two passes: first the weighted stat sum per player, then the *rank inside
 * the team* turned into a grade.  `iESTIMATE_EFF[team][rank]` is config
 * (`CFGCODE_ESTIMATE_EFF`, split by player count: 6 players -> param 0/1,
 * 4 -> 2, 2 -> 3, 8 -> 5/6, 10 -> 7/8), then `iWinPlus`/`iLosePlus` from
 * `ReprocessGameESTIMATE_EFF` is added and `SetEstPoint` clamps to 0..6.
 * Without the config DB we use "one grade per rank" and no win bonus, which
 * reproduces the shape (best player on each team gets AAA).
 */
export function computeEstimates(g: Game, teams: TeamSplit): void {
  for (const team of [teams.home, teams.away]) {
    const ranked = team
      .map((m) => {
        const r = recordOf(g, m.seq);
        const raw =
          EFF_WEIGHT.assist * r.assist +
          EFF_WEIGHT.rebound * r.rebound +
          EFF_WEIGHT.block * r.block +
          EFF_WEIGHT.steal * r.steal +
          EFF_WEIGHT.point * (r.point2 + r.point3);
        return { seq: m.seq, raw };
      })
      .sort((a, b) => b.raw - a.raw);
    ranked.forEach((e, rank) => {
      const r = recordOf(g, e.seq);
      r.rawEff = e.raw;
      r.est = Math.min(ESTIMATE_MAX, rank);
    });
  }
}

/** Reset everything that belongs to a single match (not the room itself). */
export function resetGame(g: Game): void {
  g.status = 'wait';
  g.score = [0, 0];
  g.records.clear();
  g.tcpReady.clear();
  g.ipReported.clear();
  g.initialAck.clear();
  g.hostSeq = null;
  g.networkOption = 0;
  g.quarter = 0;
  g.playTime = 0;
  g.extra = false;
  g.teamOf.clear();
  g.shootSeed = 0;
  g.halfTime.clear();
}

// ---------------------------------------------------------------- builders

/** One `CFSGameRecord::GetGameResultRecord` entry: 15 + 6*2 bytes. */
export function addRecord(w: Writer, gameid: string, r: PlayerRecord): void {
  w.str(gameid, 15);
  w.i16(r.point2 + r.point3);
  w.i16(r.rebound);
  w.i16(r.assist);
  w.i16(r.steal);
  w.i16(r.block);
  w.i16(r.est); // `GetEstPoint()`, i.e. the grade — not the raw EFF sum
}

/** A team block: `[char name[33]] + short memberNum + members`. */
function addTeam(
  w: Writer,
  g: Game,
  team: number,
  members: Array<{ seq: number; gameid: string }>,
  withName: boolean,
): void {
  // `SendHalfTimeRecord` / `SendGameResult*Court` write 33 zero bytes when the
  // team is empty, and the full name otherwise.
  if (withName) {
    const name = members.length ? teamName(team, members) : '';
    w.str(name, 33);
  }
  w.i16(members.length);
  for (const m of members) {
    addRecord(w, m.gameid, recordOf(g, m.seq));
  }
}

function teamName(team: number, members: Array<{ gameid: string }>): string {
  // The official server keeps a real team name (club / team match).  A public
  // room has none, and the client only prints what it gets, so we synthesise
  // the same "TEAM n" the room layer shows.
  return members.length === 0 ? '' : `TEAM ${team}`;
}

export interface TeamSplit {
  home: Array<{ seq: number; gameid: string }>;
  away: Array<{ seq: number; gameid: string }>;
}

/**
 * 7052 `S2C_GAME_RESULT_RES`.
 *
 * Layout (client `CInterfaceLayer_Result::Command`, `Com_*CourtInit`,
 * InterfaceLayer_Result.cpp:1711):
 *   short sMode;                 // 0 = half time, 1 = final
 *   short sHomeScore;
 *   short sAwayScore;
 *   [char name[33]]              // only when bFullCourt
 *   short nHome; records[nHome];
 *   [char name[33]]              // only when bFullCourt
 *   short nAway; records[nAway];
 *   if (sMode) { win, skillPoint, 5x short, int expInc, 5x short,
 *                expCur/Min/Max, BYTE lvup, [lvup block], POG[15] }
 *
 * Two official behaviours are per-player rather than per-room, which is why
 * 7052 is unicast even though the layout looks like a broadcast:
 *
 *  - the tail (`CFSGameRecord::GetGameResultInfo`) is that player's own
 *    win/EXP/POG;
 *  - in **half court** the *final* result (`SendGameResultHalfCourt`,
 *    CFSGameRoom.cpp:6332) puts **only the receiver's own record** in the home
 *    slot (`TeamMemberNum = 1`, then that record, then a 0 count for the other
 *    slot) — the client's `SetGameRecord` loop only walks the home list, so
 *    the own record has to be in slot 0 even when the player is on team 1.
 *    The half-time packet (`SendHalfTimeRecord`, :6897) is the exception: every
 *    roster row of both teams is sent to everybody.
 */
export function gameResult(
  g: Game,
  teams: TeamSplit,
  sMode: 0 | 1,
  opts: { win?: boolean; gameid?: string; exp?: number; selfSeq?: number } = {},
): Uint8Array {
  const w = new Writer();
  w.i16(sMode);
  w.i16(g.score[0]);
  w.i16(g.score[1]);
  if (!g.fullCourt && sMode === 1) {
    // Own record in the home slot, the other slot empty (official half court).
    const self = opts.selfSeq;
    const mine = teams.home.find((m) => m.seq === self) ??
      teams.away.find((m) => m.seq === self);
    if (mine) {
      w.i16(1);
      addRecord(w, mine.gameid, recordOf(g, mine.seq));
    } else {
      w.i16(0);
    }
    w.i16(0);
  } else {
    addTeam(w, g, 0, teams.home, g.fullCourt);
    addTeam(w, g, 1, teams.away, g.fullCourt);
  }
  if (sMode) addResultTail(w, g, Boolean(opts.win), Number(opts.exp ?? 0));
  return w.toBytes();
}

/** `CFSGameRecord::GetGameResultInfo` — the trailing half-court/full-court block. */
function addResultTail(w: Writer, g: Game, win: boolean, gap: number): void {
  w.i16(win ? 1 : 0);
  w.i32(0); // GAME_RECORD_SKILLPOINT
  const bonus = [0, 0, 0, 0, 0];
  for (const b of bonus) w.i16(b); // win-continue / team-power / item / PC / event
  w.i32(0); // iExpInc
  for (const b of bonus) w.i16(b); // same five, EXP flavour
  w.i32(0); // iExpCur
  w.i32(0); // iExpMin
  w.i32(0); // iExpMax
  w.u8(0); // bIsLvUp
  w.str('', 15); // szGameIDPOG
  void g;
  void gap;
}

/**
 * 7013 `S2C_END_GAME`: `BYTE byGroup + int iTeam`, addressed per team.
 *
 * `CFSGameRoom::GameEnd` (CFSGameRoom.cpp:2293) sends the *other* team's
 * `GetSvrGroup()` to each team, plus its own index: team 0 (home) gets
 * `(bAwayGroup, 0)`, team 1 (away) gets `(bHomeGroup, 1)`.  `byGroup` is a
 * server/site group (`CFSGameUser::GetSvrGroup`, the same value that selects
 * the club manager), **not** a win flag — the TW client compares it with its
 * own site code (`ProcessTCPPacket_GameEnd`, LogicLayer_Game.cpp:6401) and only
 * swaps the background texture when they differ.  Single-site emulator
 * therefore always sends 0.
 */
export function gameEnd(byGroup: number, iTeam: number): Uint8Array {
  return new Writer().u8(byGroup & 0xff).i32(iTeam).toBytes();
}

/** 7025 `S2C_DISPLAY_COUNTER`: `int iType + int iCounter`. */
export function displayCounter(iType: number, iCounter: number): Uint8Array {
  return new Writer().i32(iType).i32(iCounter).toBytes();
}

/** 7063 `S2C_GAME_TERMINATED_REQ`: `int iErrorCode + char szUserID[15]`. */
export function gameTerminated(code: number, gameid: string): Uint8Array {
  return new Writer().i32(code).str(gameid, 15).toBytes();
}

// ------------------------------------------------------------- room helpers

/** Split the room seats into the two teams, keeping join order. */
export function splitTeams(room: Room): TeamSplit {
  const home: TeamSplit['home'] = [];
  const away: TeamSplit['away'] = [];
  for (const m of room.members) {
    (m.team === 1 ? away : home).push({ seq: m.seq, gameid: m.gameid });
  }
  return { home, away };
}

/** Every connection seated in `room`. */
export function connsIn(world: World, room: Room): Conn[] {
  const seats = new Set(room.members.map((m) => m.seq));
  const out: Conn[] = [];
  for (const c of world.conns) {
    if (c.roomId === room.id && seats.has(c.seq)) out.push(c as Conn);
  }
  return out;
}
