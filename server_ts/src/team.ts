/**
 * Team layer (80xx): the lobby/wait-room team lists.
 *
 * The emulator has no team lobby: teams are a *second* room state machine
 * (`CFSGameTeamManager` + `CFSGameTeamRoom`) layered on top of the room one, and
 * a client only reaches it after 8019 `C2S_CREATE_TEAM_REQ`.  Every list is
 * therefore empty — but empty is not "send nothing": `Process_TeamList` in the
 * client walks an **OP stream** and stays on the previous page unless it sees
 * `OP0_CLEAN … OP4_END`, exactly like the 3004 user list.
 *
 * Layouts below are pinned to the shipped exe, not to the 2006 composer:
 *
 *   8002 `Process_TeamList` (lobby)  — `sub_A8B1B0`, `case 0x1F42` (`:786680`)
 *   OP0_CLEAN  int iOp, int iGameMode, int iType, int iMode, int iPage     (5 ints)
 *   OP1_CREATE int iOp, then a `TEAM_INFO_SIZE` blob (`GetTeamInfoInLobby`)
 *   OP4_END    int iOp                                                     (1 int)
 *
 * The official `SendWholeTeamListInLobbyInPage` (`CFSGameTeamManager.cpp:229`)
 * writes the same five ints for `OP0_CLEAN`; its `OP4_END` is a bare `int`.
 *
 * `OP1_CREATE`'s blob is **not** modelled here.  `TEAM_INFO_SIZE` is defined in
 * the 2006 source but no team ever exists in the emulator, so a row never has to
 * be serialised; guessing it would be worse than an empty list.
 */

/** `OP*` opcodes shared by every S→C list stream (`FSGameCommon.h`). */
export const OP0_CLEAN = 0;
export const OP1_CREATE = 1;
export const OP4_END = 4;

/** One `Process_TeamList` page: `iType` 2 = whole list, 3 = wait list. */
export interface TeamListPage {
  /** `iGameMode`: 0 = whole list, 1 = half court, 2 = full court. */
  gameMode: number;
  /** `iType` echoed by the server: 2 (whole) or 3 (wait). */
  type: number;
  /** `iMode`: 0 = whole team list, 1 = tournament (wait) list. */
  mode: number;
  /** `iSentPage` — the page the server actually filled, or 0. */
  page: number;
}

/**
 * 8002 `S2C_WAIT_TEAM_LIST_RES`, `OP0_CLEAN` frame: **five ints**.
 *
 * `iGameMode` was added 2006-08-29 (`CFSGameTeamManager.cpp:335`), which is why
 * the older `SendWaitTeamList` above it only writes `iOp` — this client build is
 * the newer one and reads all five.
 */
export function teamListClean(p: TeamListPage): Uint8Array {
  const b = new Uint8Array(20);
  const dv = new DataView(b.buffer);
  dv.setInt32(0, OP0_CLEAN, true);
  dv.setInt32(4, p.gameMode, true);
  dv.setInt32(8, p.type, true);
  dv.setInt32(12, p.mode, true);
  dv.setInt32(16, p.page, true);
  return b;
}

/** 8002 `OP4_END` frame: a bare `int iOp`. */
export function teamListEnd(): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setInt32(0, OP4_END, true);
  return b;
}

/**
 * 8019/8020 `C2S_CREATE_TEAM_REQ` -> `S2C_CREATE_TEAM_RES(int iErrorCode)`.
 *
 * `Process_FSLCreateTeam` (`CLobbyProcessPacket.cpp`) only writes the error code,
 * so a refusal ("team creation is not modelled") is a single 0 or -1.
 */
export const TEAM_RES_OK = 0;
export const TEAM_RES_FAIL = -1;

/**
 * 8020 `S2C_CREATE_TEAM_RES`: `int iErrorCode`.
 *
 * `CLobbyProcessPacket.cpp` answers with `iErrorCode` only — there is no team
 * name or id attached, unlike 8006 which carries `iMode, iErrorCode, iType`.
 */
export function createTeamResult(code: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setInt32(0, code, true);
  return b;
}
