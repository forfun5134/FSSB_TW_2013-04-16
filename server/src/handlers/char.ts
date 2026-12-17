/**
 * Character-creation handlers (RE'd 2026-12-16 — docs/09 §3.2).
 *
 *   C2S 8036 cmd2 [73 B] → S2C 8037 status0 [124 B real state]   (create)
 *                     └→ S2C 8037 status2 [code] on rejection:
 *                          -1 duplicate name   (T_MSG_CHAR_012)
 *                          -3 banned word      (T_MSG_CHAR_044, curse.pak)
 *                          -4 illegal symbol   (T_MSG_CHAR_045)
 *   C2S 8038 [15B name] → bind session to that character; reply is
 *                          inferred [I] (see below) — live-verify docs/10.
 *
 * No lazy zeros: the 8037 state frame carries the db character id, the
 * real type id / slot / 12 appearance params parsed from the client's own
 * 8036, level 1 (schema default = a genuinely new character), and empty
 * customize stacks (true initial state).  Fields the decompile only shows
 * being stored (④⑤⑦) are 0 with a documented "semantics unverified"
 * note in proto/char.ts — not invented content.
 *
 * Name validation order mirrors the client popups: length is pre-checked
 * client-side (4..14 bytes); the server enforces symbol → banned-word →
 * duplicate, matching the error codes the client actually renders.
 */

import { logger } from "../logger";
import {
  createCharacter,
  findCharacterByName,
  findCharactersByAccount,
  isBannedName,
  type Db,
} from "../db/sqlite";
import { build8037Error, build8037State, build6013Gate, parse8036, parse8038 } from "../proto/char";
import { build6011Type1 } from "../proto/lobby";
import { world } from "../state/world";
import { registerConnAHandler } from "./registry";

const log = logger("char");

/** Printable-name rule [I]: ASCII letters/digits/underscore + bytes ≥ 0x80
 *  (Big5 double-byte).  The client only pre-checks length, so symbol
 *  rejection genuinely happens server-side (error -4). */
function hasIllegalSymbol(name: string): boolean {
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    const ok =
      (c >= 0x30 && c <= 0x39) || // 0-9
      (c >= 0x41 && c <= 0x5a) || // A-Z
      (c >= 0x61 && c <= 0x7a) || // a-z
      c === 0x5f || // _
      c >= 0x80; // Big5 lead/trail bytes (latin1-decoded view ≥0x80)
    if (!ok) return true;
  }
  return false;
}

export function registerCharHandlers({ db }: { db: Db }): void {
  // ---- C2S 8036 character create ---------------------------------------
  registerConnAHandler(8036, (conn, _op, body) => {
    let req;
    try {
      req = parse8036(body);
    } catch (err) {
      log.warn(`${conn.remote} bad 8036: ${String(err)}`);
      return;
    }
    if (conn.accountId === undefined) {
      log.warn(`${conn.remote} 8036 without bound account — dropped`);
      return;
    }
    if (req.cmd !== 2) {
      // 8036 cmd table (senders RE'd 2026-12-17): cmd0 = 24 B appearance
      // sync (sub_664590), cmd1 = 34 B extended sync incl. type id + pos
      // (sub_664DC0), cmd3 = 4 B DEAD CODE (sub_664CC0 has no callers),
      // cmd5 = 20 B gated this+284==6 special position (sub_664FE0).
      // cmd0/1/5 are state pushes: the client neither disables the create
      // button nor waits for a reply — logged, no reply [I] (see
      // handlers/special.ts for the special band's 6201/8043 chain).
      log.info(`${conn.remote} 8036 cmd=${req.cmd} (sync variant) — logged, no reply [I]`);
      return;
    }

    const name = req.name.trim();
    const reject = (code: number, why: string): void => {
      conn.send(8037, build8037Error(code));
      log.info(`${conn.remote} 8036 create '${name}' rejected (${why}) → 8037 status2 code=${code}`);
    };

    // client pre-checks 4..14 BYTES on the wire (Big5: ASCII=1B, CJK=2B).
    // [I: length maps to the symbol code because no dedicated length code
    // is RE'd]
    let byteLen = 0;
    for (const ch of name) byteLen += (ch.codePointAt(0) ?? 0) <= 0x7f ? 1 : 2;
    if (byteLen < 4 || byteLen > 14) return reject(-4, `length ${byteLen}`);
    if (hasIllegalSymbol(name)) return reject(-4, "illegal symbol");
    if (isBannedName(db, name)) return reject(-3, "banned word");
    if (findCharacterByName(db, name)) return reject(-1, "duplicate name");

    // RE offsets: p[0..8] = appearance params (@23..@55), p[9] = mode flag
    // (@59), p[10] = raw type selector (@63), p[11] = type id 300/302/307/308
    // (@67, profile+6684), pos = u16 @71.
    const typeId = req.p[11] ?? 300;
    const char = createCharacter(db, conn.accountId, name, req.slot, typeId, {
      p: req.p,
      pos: req.pos,
      rawType: req.p[10],
    });

    // bind the session to the fresh character (profile+4057 semantics)
    conn.charId = char.id;
    conn.charName = name;
    world.bind(conn.accountId, name, conn);

    conn.send(
      8037,
      build8037State({ id: char.id, typeId, slot: req.slot, appearance: req.p.slice(0, 9) }),
    );
    log.info(
      `${conn.remote} 8036 create '${name}' ok (char ${char.id}, type ${typeId}, slot ${req.slot}) → 8037 status0`,
    );
  });

  // ---- C2S 8038 announce current char (Channel layer event 4) ----------
  // The client echoes its stored profile+4057 name; we re-bind the session
  // to the matching db character.  Reply pairing is not RE-provable from
  // the client binary alone (the receiver of the answer lives in the
  // server) — inferred [I]: push the char-features frame 6011 with the
  // REAL db name, mirroring the 6012→6011 pair; when the name is unknown
  // push the create gate 6013=1 (the client's own no-char path).
  registerConnAHandler(8038, (conn, _op, body) => {
    let name: string;
    try {
      name = parse8038(body).trim();
    } catch (err) {
      log.warn(`${conn.remote} bad 8038: ${String(err)}`);
      return;
    }
    if (conn.accountId === undefined) {
      log.warn(`${conn.remote} 8038 without bound account — dropped`);
      return;
    }
    const char = findCharacterByName(db, name);
    if (!char || char.account_id !== conn.accountId) {
      conn.send(6013, build6013Gate());
      log.info(`${conn.remote} 8038 announce '${name}' → no such char on account → 6013 gate [I]`);
      return;
    }
    conn.charId = char.id;
    conn.charName = char.name;
    world.bind(conn.accountId, char.name, conn);
    // REAL level/points/money → 6011 @35/@51/@55 (migration-003 columns)
    conn.send(6011, build6011Type1(char.name, char.level, char.points, char.game_money));
    log.info(
      `${conn.remote} 8038 announce '${name}' → bound char ${char.id} → 6011 type1 (Lv=${char.level} pts=${char.points}) [I]`,
    );
  });
}
