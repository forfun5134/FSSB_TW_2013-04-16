/**
 * Shop-family C2S handlers (M7a) — docs/09 §3.1, docs/08 §7.
 *
 * RE-verified pairs (FreeStyleU_DEVM.exe.c):
 *   6061 [u32 kind]  → 6062 [u32 0]  + 6066 REAL inventory (inventory wave)
 *     kind: 0 from MyItemShop "button_item", 1 from ItemShop "button_myitem"
 *     (sub_6D3520 @358270 parses 6062 status; sub_749330 @410105 parses 6066;
 *      records from `character_items` — migration 004, DERIVED starters).
 *   6101 (empty)     → 6102 [u32 0]                          (skill panel open-ack)
 *     composed by button_skill / button_myskill (sub_6D3960 @358383).
 *   6113 [u32] (open-time request, sub_763D00/sub_85A840)
 *     → 6116 equip-pool list (character_skills equipped=0) [I pairing]
 *   6115 [u32|empty] (refresh request, sub_763DD0/sub_85A8F0)
 *     → 6114 equipped list (character_skills equipped=1) [I pairing]
 *     (both fire together on panel open — either pairing delivers both
 *      lists; the client dispatches by reply opcode, not correlation.)
 *   6117 [u32 kind][u32 skillNo] (equip/unequip action, sub_766960 qword)
 *     → 6118 [u32 0][kind][skillNo] silent success — equip MUTATION is not
 *       modeled yet (lists stay consistent because the client's refresh
 *       round-trip returns the same static DERIVED state) [I].
 *   ActionSlot tab band (RE 2026-12-18 — 持有動作 = button_skill_radio
 *     child 2 → layer state 7139=5; docs/09 §3.1b):
 *   6886 (empty) → 6887 [u16 n][n×[u32 code][u8 panel][u32 sec]] inventory
 *     (reader sub_767910; panel 1 = Key list, else Ceremony) — n=0 honest
 *     (no ownership source: actionslot.txt = catalog only).
 *   6888 (empty) → 6889 [u16 n][n×[u32 code][u32 sec]] Key slots (rows 5..9)
 *   6890 (empty) → 6891 same → Ceremony slots (rows 15..19; −1 = empty) —
 *     both n=0 honest (no slot model).
 *   6892 [u8 list][u8 op][u32 code] (+ [u8 slot] if list==1) → 6893
 *     [i16 status][u8][u8][u32][u8]: status0 → client re-fires the trio;
 *     −2/−3 → T_INFO_DATA_628/629 popups. We answer status0 (no-op) [I].
 *   6897 (empty, reset button) → 6898 [i16 0] → client re-fires the trio.
 *   (6895/6896 = snapshot-ack + ActionSlot state sync — RE'd
 *     2026-12-16, gated on 6030: we never send the snapshot, so the
 *     pair never fires; no handlers.)
 *   6063 (empty)     → 6064 [u32 0]   (RE 2026-12-16) — button_icon_goback
 *     back-nav; status0 closes comps 61/19 + refresh (sub_6DB4E0 @361941).
 *   6067 [u32×3]     → 6068 [u32 5]   (RE 2026-12-16) — info-tab query from
 *     sub_641790 (args = [viewFlag][12][0], viewFlag = profile+4072∈{4,5});
 *     type5 skips every payload read in sub_6D49D0 — inert ack.
 *   6069 (20 B)      → 6070 [u32 -1]  (RE 2026-12-16) — undress/item-op;
 *     6070 = `[type][…] … [u32 -1]` event stream, terminator-only = no-op
 *     (sub_6D7CB0 while-loop exits on -1) — honest until equip/use actions
 *     can emit real events.
 *
 * No reply by design: 6065 (C2S-only ack, M8b), 6073 (local-sync —
 * button_lobby_characterinfo_original does its local toggle sub_45C330
 * BEFORE sending, nothing waits). Remaining band (6078–6099, 6103–6175 …)
 * stays on the catalog-aware ignore fallback in index.ts.
 */

import type { Db } from "../db/sqlite";
import { logger } from "../logger";
import {
  build6066Inventory,
  build6114Equipped,
  build6116Pool,
  build6118Status,
  build6887ActionInv,
  build6893ActionResult,
  build6898ResetAck,
  buildActionSlotSlots,
  buildInfoAck,
  buildItemEventEmpty,
  buildShopBackAck,
  buildShopOpenAck,
} from "../proto/shop";
import { registerConnAHandler } from "./registry";

const log = logger("shop");

interface SkillRow {
  kind: number;
  skill_no: number;
}

/** Register the shop family on conn-A (called from startServer). */
export function registerShopHandlers(opts: { db: Db }): void {
  const { db } = opts;

  // MyItem / inventory request → open-ack + REAL inventory list
  registerConnAHandler(6061, (conn, _op, body) => {
    const kind = body.length >= 4 ? body[0]! | (body[1]! << 8) | (body[2]! << 16) | (body[3]! << 24) : 0;
    const items =
      conn.charId !== undefined
        ? (db
            .query("SELECT rowid AS id, item_code FROM character_items WHERE char_id = ? ORDER BY sort, item_code")
            .all(conn.charId) as { id: number; item_code: number }[])
        : [];
    conn.send(6062, buildShopOpenAck());
    conn.send(6066, build6066Inventory(kind >>> 0, items.map((r) => ({ id: r.id, code: r.item_code }))));
    log.info(`${conn.remote} shop C2S 6061 (kind=${kind >>> 0}) → 6062 ack + 6066 n=${items.length}`);
  });

  // skill / myskill panel request → panel-open ack
  registerConnAHandler(6101, (conn) => {
    log.info(`${conn.remote} shop C2S 6101 → 6102 ack`);
    conn.send(6102, buildShopOpenAck());
  });

  // 6113 (panel-open request) → 6116 equip-pool list [I pairing]
  registerConnAHandler(6113, (conn) => {
    const owned =
      conn.charId !== undefined
        ? (db
            .query("SELECT kind, skill_no FROM character_skills WHERE char_id = ? ORDER BY skill_no")
            .all(conn.charId) as SkillRow[])
        : [];
    const poolRows =
      conn.charId !== undefined
        ? (db
            .query(
              "SELECT kind, skill_no FROM character_skills WHERE char_id = ? AND equipped = 0 ORDER BY skill_no",
            )
            .all(conn.charId) as SkillRow[])
        : [];
    conn.send(6116, build6116Pool(owned.length, poolRows.map((r) => ({ kind: r.kind, no: r.skill_no }))));
    log.info(
      `${conn.remote} shop C2S 6113 → 6116 pool (owned=${owned.length} pool=${poolRows.length}) [I pairing]`,
    );
  });

  // 6115 (refresh request) → 6114 equipped list [I pairing]
  registerConnAHandler(6115, (conn) => {
    const eq =
      conn.charId !== undefined
        ? (db
            .query(
              "SELECT kind, skill_no FROM character_skills WHERE char_id = ? AND equipped = 1 ORDER BY skill_no",
            )
            .all(conn.charId) as SkillRow[])
        : [];
    conn.send(6114, build6114Equipped(eq.map((r) => ({ kind: r.kind, no: r.skill_no }))));
    log.info(`${conn.remote} shop C2S 6115 → 6114 equipped n=${eq.length} [I pairing]`);
  });

  // 6117 equip/unequip action → 6118 silent success (mutation not modeled) [I]
  registerConnAHandler(6117, (conn, _op, body) => {
    const kind = body.length >= 4 ? body[0]! | (body[1]! << 8) | (body[2]! << 16) | (body[3]! << 24) : 0;
    const no = body.length >= 8 ? body[4]! | (body[5]! << 8) | (body[6]! << 16) | (body[7]! << 24) : 0;
    conn.send(6118, build6118Status(kind >>> 0, no >>> 0, 0));
    log.info(`${conn.remote} shop C2S 6117 action (kind=${kind >>> 0} no=${no >>> 0}) → 6118 status0 [I no-op]`);
  });

  // ---- ActionSlot tab (持有動作) — RE 2026-12-18, docs/09 §3.1b ----
  // The third MySkillShop tab (button_skill_radio child 2 → layer state
  // 7139=5) fires this trio instead of 6113/6115. No action-ownership or
  // slot model exists (actionslot.txt = catalog only) → honest empty lists;
  // the client renders blank Key/Ceremony panels (identical to no-reply,
  // but the pairs are now complete).
  registerConnAHandler(6886, (conn) => {
    conn.send(6887, build6887ActionInv());
    log.info(`${conn.remote} shop C2S 6886 (ActionSlot inventory) → 6887 n=0 [I no ownership source]`);
  });
  registerConnAHandler(6888, (conn) => {
    conn.send(6889, buildActionSlotSlots());
    log.info(`${conn.remote} shop C2S 6888 (Key slots) → 6889 n=0 [I no slot model]`);
  });
  registerConnAHandler(6890, (conn) => {
    conn.send(6891, buildActionSlotSlots());
    log.info(`${conn.remote} shop C2S 6890 (Ceremony slots) → 6891 n=0 [I no slot model]`);
  });
  // 6892 [u8 list][u8 op][u32 code] (+ [u8 slot] when list==1) → 6893
  // status0 → the client re-fires the whole trio (still empty). Unreachable
  // while the inventory is empty (equip needs a selected row) — kept for
  // protocol completeness, same no-op pattern as 6117→6118 [I].
  registerConnAHandler(6892, (conn, _op, body) => {
    const list = body.length >= 1 ? body[0]! : 0;
    const op = body.length >= 2 ? body[1]! : 0;
    conn.send(6893, build6893ActionResult(0));
    log.info(`${conn.remote} shop C2S 6892 (list=${list} op=${op}, ${body.length} B) → 6893 status0 [I no-op]`);
  });
  // 6897 (reset button, ActionSlot mode) → 6898 status0 → client re-fires trio
  registerConnAHandler(6897, (conn) => {
    conn.send(6898, build6898ResetAck(0));
    log.info(`${conn.remote} shop C2S 6897 (ActionSlot reset) → 6898 status0`);
  });

  // back-nav (button_icon_goback) → status ack
  registerConnAHandler(6063, (conn) => {
    log.info(`${conn.remote} shop C2S 6063 (back) → 6064 status0`);
    conn.send(6064, buildShopBackAck());
  });

  // info-tab query [viewFlag][12][0] → inert type5 ack
  registerConnAHandler(6067, (conn, _op, body) => {
    const flag = body.length >= 4 ? body[0]! | (body[1]! << 8) | (body[2]! << 16) | (body[3]! << 24) : 0;
    log.info(`${conn.remote} shop C2S 6067 info (flag=${flag >>> 0}) → 6068 type5`);
    conn.send(6068, buildInfoAck());
  });

  // undress / item-op (20 B) → empty event stream
  registerConnAHandler(6069, (conn, _op, body) => {
    log.info(`${conn.remote} shop C2S 6069 item-op (${body.length} B) → 6070 terminator`);
    conn.send(6070, buildItemEventEmpty());
  });
}
