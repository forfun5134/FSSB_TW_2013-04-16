/**
 * Shop-family C2S handlers (M7a) — docs/09 §3.1, docs/08 §7.
 *
 * RE-verified pairs (FreeStyleU_DEVM.exe.c):
 *   6061 [u32 kind]  → 6062 [u32 0]  + 6066 [u32×4 = 0]   (open ack + empty inventory)
 *     kind: 0 from MyItemShop "button_item", 1 from ItemShop "button_myitem"
 *     (sub_6D3520 @358270 parses 6062 status; sub_749330 @410105 parses 6066).
 *   6101 (empty)     → 6102 [u32 0]                          (skill panel open-ack)
 *     composed by button_skill / button_myskill (sub_6D3960 @358383).
 *   6063 (empty)     → 6064 [u32 0]   (RE 2026-12-16) — button_icon_goback
 *     back-nav; status0 closes comps 61/19 + refresh (sub_6DB4E0 @361941).
 *   6067 [u32×3]     → 6068 [u32 5]   (RE 2026-12-16) — info-tab query from
 *     sub_641790 (args = [viewFlag][12][0], viewFlag = profile+4072∈{4,5});
 *     type5 skips every payload read in sub_6D49D0 — inert ack.
 *   6069 (20 B)      → 6070 [u32 -1]  (RE 2026-12-16) — undress/item-op;
 *     6070 = `[type][…] … [u32 -1]` event stream, terminator-only = no-op
 *     (sub_6D7CB0 while-loop exits on -1).
 *
 * No reply by design: 6065 (C2S-only ack, M8b), 6073 (local-sync —
 * button_lobby_characterinfo_original does its local toggle sub_45C330
 * BEFORE sending, nothing waits). Remaining band (6078–6099, 6103–6175 …)
 * stays on the catalog-aware ignore fallback in index.ts.
 */

import { logger } from "../logger";
import {
  buildInfoAck,
  buildInventoryEmpty,
  buildItemEventEmpty,
  buildShopBackAck,
  buildShopOpenAck,
} from "../proto/shop";
import { registerConnAHandler } from "./registry";

const log = logger("shop");

/** Register the shop family on conn-A (called from startServer). */
export function registerShopHandlers(): void {
  // MyItem / inventory request → open-ack + empty inventory list
  registerConnAHandler(6061, (conn, _op, body) => {
    const kind = body.length >= 4 ? body[0]! | (body[1]! << 8) | (body[2]! << 16) | (body[3]! << 24) : -1;
    log.info(`${conn.remote} shop C2S 6061 (kind=${kind >>> 0}) → 6062 ack + 6066 empty list`);
    conn.send(6062, buildShopOpenAck());
    conn.send(6066, buildInventoryEmpty());
  });

  // skill / myskill panel request → panel-open ack
  registerConnAHandler(6101, (conn) => {
    log.info(`${conn.remote} shop C2S 6101 → 6102 ack`);
    conn.send(6102, buildShopOpenAck());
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
