/**
 * Special-character band handlers (RE 2026-12-17 — docs/11 §9 gap7).
 *
 *   C2S 8716 [u16 page]  → S2C 8717 team list (special_teams, seeded from
 *                          teamstring.bml). RE 2026-12-17: the u16 = the
 *                          `ui_createchar_<page>` page id (Special1 init
 *                          sub_667100; 15 = special page, the ==15 gates);
 *                          no group→team mapping asset exists anywhere
 *                          (both bml loaders parse id+name only) and the
 *                          team carousel only renders on page 15, where
 *                          all 39 rows = the pak's complete set → sending
 *                          every team for any page is correct.
 *   C2S 8053 []          → S2C 8052 char list (special_chars: face_id →
 *                          client-side map → sp_text name/TEXT1 lookup).
 *   C2S 8043 [sub-op][23 B token] → S2C 8044 state (fields underivable →
 *                          zeros, docs/11 §7) + remembers face_id for 6201.
 *   C2S 8051 [u16 teamKey][u16 pageState] → S2C 8054 refresh once the
 *                          mode is known (echoed from 8043 @27); before
 *                          any select → no reply [I] (8717's reader
 *                          auto-sends 8051 without gating on a reply).
 *   C2S 6201 [u32 typeId][u32 selector] → S2C 8037:
 *        account max level < 16 → status2 code −6 (T_MSG_CHAR_046, RE'd
 *          popup in sub_665170) — the Lv16+ rule from docs/11 §9 gap7;
 *        no 8043 selection on this connection → status2 code 1 (the RE'd
 *          silent re-enable path, sub_665170 case1) [V];
 *        otherwise create the special character with the FIXED Big5 name
 *          from special_chars.char_name (6201 carries no name — the asset
 *          table is the only name source), next free slot, appearance
 *          params 0 (special models are fixed client-side; customize
 *          underivable → 0, documented) → status0 real state.
 */

import { createCharacter, findCharacterByName, type Db, type CharacterRow } from "../db/sqlite";
import { logger } from "../logger";
import { build8037Error, build8037State } from "../proto/char";
import {
  build8044State,
  build8052Chars,
  build8054State,
  build8717Teams,
  parse6201,
  parse8043,
  parseU16,
} from "../proto/special";
import { registerConnAHandler } from "./registry";

const log = logger("special");

interface SpecialCharDbRow {
  face_id: number;
  char_id: string;
  char_name: string;
}

export function registerSpecialHandlers({ db }: { db: Db }): void {
  // ---- C2S 8716 page request → 8717 team list ---------------------------
  // The u16 = ui_createchar_<page> id (RE sub_667100); no mapping asset
  // exists and the team UI only renders on page 15 → all 39 rows correct.
  registerConnAHandler(8716, (conn, _op, body) => {
    const page = parseU16(body);
    const teams = db
      .query("SELECT team_id, team_name FROM special_teams ORDER BY team_id")
      .all() as { team_id: number; team_name: string }[];
    conn.send(8717, build8717Teams(teams.map((t) => ({ teamId: t.team_id, teamName: t.team_name }))));
    log.info(`${conn.remote} special C2S 8716 (page=${page}) → 8717 teams=${teams.length} (all — no mapping asset)`);
  });

  // ---- C2S 8053 list request → 8052 char slots --------------------------
  registerConnAHandler(8053, (conn) => {
    const rows = db
      .query("SELECT face_id, char_id, char_name FROM special_chars ORDER BY face_id")
      .all() as SpecialCharDbRow[];
    conn.send(8052, build8052Chars(rows.map((r) => ({ faceId: r.face_id, charId: r.char_id, charName: r.char_name }))));
    log.info(`${conn.remote} special C2S 8053 → 8052 chars=${rows.length}`);
  });

  // ---- C2S 8043 select → 8044 state + 8054 bar stats (+ face_id) --------
  registerConnAHandler(8043, (conn, _op, body) => {
    const sel = parse8043(body);
    if (sel === null) {
      log.warn(`${conn.remote} bad 8043 (${body.length} B) — dropped`);
      return;
    }
    conn.pendingSpecialFaceId = sel.faceId;
    conn.send(8044, build8044State());
    // Sub-op 0 also pushes 8054 (bar-page values): status/x are ECHOES of
    // the client's own @27/@31 → profile+6600/this+484 stay unchanged [V
    // trigger, shipped as select-time companion — idempotent by design].
    if (sel.subOp === 0 && sel.mode !== null && sel.x !== null) {
      conn.pendingSpecialMode = sel.mode;
      conn.pendingSpecialX = sel.x;
      conn.send(8054, build8054State(sel.mode, sel.x));
      log.info(
        `${conn.remote} special C2S 8043 (sub=0 face=${sel.faceId} mode=${sel.mode}) → 8044 + 8054 (56 B echo)`,
      );
    } else {
      log.info(
        `${conn.remote} special C2S 8043 (sub=${sel.subOp} face=${sel.faceId}) → 8044 state, pending set [I pairing]`,
      );
    }
  });

  // ---- C2S 8051 team page → 8054 once the mode is known [V trigger] -----
  registerConnAHandler(8051, (conn, _op, body) => {
    const key = parseU16(body);
    const pageState = body.length >= 4 ? body[2]! | (body[3]! << 8) : -1;
    if (conn.pendingSpecialMode !== undefined) {
      // Team carousel re-select: refresh the bar-page push with the same
      // echoed mode/x (values stay honest-0 [V] — no playernote source).
      conn.send(8054, build8054State(conn.pendingSpecialMode, conn.pendingSpecialX ?? 0xffffffff));
      log.info(`${conn.remote} special C2S 8051 (teamKey=${key} page=${pageState}) → 8054 refresh`);
    } else {
      log.info(
        `${conn.remote} special C2S 8051 (teamKey=${key} page=${pageState}) — no reply (mode unknown) [I]`,
      );
    }
  });

  // ---- C2S 6201 special create → 8037 -----------------------------------
  registerConnAHandler(6201, (conn, _op, body) => {
    const req = parse6201(body);
    if (req === null || conn.accountId === undefined) {
      log.warn(`${conn.remote} bad 6201 or unbound account — dropped`);
      return;
    }

    // Lv16+ rule: 8037 status2 code −6 → T_MSG_CHAR_046 (RE'd popup).
    const maxRow = db
      .query("SELECT MAX(level) AS m FROM characters WHERE account_id = ?")
      .get(conn.accountId) as { m: number | null } | undefined;
    const maxLevel = maxRow?.m ?? 0;
    if (maxLevel < 16) {
      conn.send(8037, build8037Error(-6));
      log.info(`${conn.remote} 6201 special create rejected (max level ${maxLevel} < 16) → 8037 code −6`);
      return;
    }

    const faceId = conn.pendingSpecialFaceId;
    if (faceId === undefined) {
      // No 8043 selection on this connection — official behavior unknown;
      // status2 code 1 is the RE'd silent re-enable path (no popup) [V].
      conn.send(8037, build8037Error(1));
      log.info(`${conn.remote} 6201 without 8043 selection → 8037 code 1 (silent re-enable) [V]`);
      return;
    }

    const special = db
      .query("SELECT face_id, char_id, char_name FROM special_chars WHERE face_id = ?")
      .get(faceId) as SpecialCharDbRow | null;
    if (special === null) {
      conn.send(8037, build8037Error(1));
      log.warn(`${conn.remote} 6201 unknown face_id ${faceId} → 8037 code 1 [V]`);
      return;
    }
    if (findCharacterByName(db, special.char_name)) {
      // Same special char already created — duplicate name path is the
      // only client-rendered code that genuinely applies here.
      conn.send(8037, build8037Error(-1));
      log.info(`${conn.remote} 6201 special '${special.char_name}' already exists → 8037 code −1`);
      return;
    }

    // Next free slot (6201 carries no slot — the client shows the char in
    // whichever slot the server assigns via 8037).
    const slotRow = db
      .query("SELECT COALESCE(MAX(slot), -1) + 1 AS s FROM characters WHERE account_id = ?")
      .get(conn.accountId) as { s: number };
    const slot = slotRow.s;
    // appearance params: special models are fixed client-side (FaceID map);
    // customize/appearance params have no asset source → 0, documented.
    const char = createCharacter(db, conn.accountId, special.char_name, slot, req.typeId, {
      p: [0, 0, 0, 0, 0, 0, 0, 0, 0],
      pos: 6, // special position (cmd5 gate / 8037 case1 pos==6 branch)
      rawType: req.selector,
      specialFaceId: faceId,
    });

    conn.charId = char.id;
    conn.charName = special.char_name;
    conn.send(
      8037,
      build8037State({ id: char.id, appearance: new Array<number>(12).fill(0) }),
    );
    log.info(
      `${conn.remote} 6201 special create '${special.char_name}' (face ${faceId}, type ${req.typeId}, slot ${slot}, char ${char.id}) → 8037 status0`,
    );
  });
}
