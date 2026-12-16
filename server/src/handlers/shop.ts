/**
 * Shop-family C2S handlers (M7a) — docs/09 §3.1, docs/08 §7.
 *
 * RE-verified pairs (FreeStyleU_DEVM.exe.c):
 *   6061 [u32 kind]  → 6062 [u32 0]  + 6066 [u32×4 = 0]   (open ack + empty inventory)
 *     kind: 0 from MyItemShop "button_item", 1 from ItemShop "button_myitem"
 *     (sub_6D3520 @358270 parses 6062 status; sub_749330 @410105 parses 6066).
 *   6101 (empty)     → 6102 [u32 0]                          (skill panel open-ack)
 *     composed by button_skill / button_myskill (sub_6D3960 @358383).
 *
 * Everything else in the 6061–6172 band stays on the catalog-aware
 * "known C2S — safely ignored" fallback in index.ts: their reply opcodes or
 * layouts are not RE-verified (6069 undress → 6070 event stream, 6073
 * local-refresh, 6065 action-ack, …).
 */

import { logger } from "../logger";
import { buildInventoryEmpty, buildShopOpenAck } from "../proto/shop";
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
}
