/**
 * Quest/mission C2S handlers (M5) — docs/09 §3, docs/08 §7.
 *
 * Pairs (RE-verified builders/parsers, see proto/quest.ts; M8e fn fixes):
 *   15007 [u16 id][u32 arg][u32]   → 15010  (sub_A6F920  → sub_5F4970; the
 *                                        14 B zero body parses as type0/id0/param0)
 *   15011 [u16 id][u32 arg][u32]   → 15012 reward-empty  (sub_A6FEF0  → sub_A6FAA0)
 *   15013 [u32]                    → 15014 list-empty    (sub_A6F310  → sub_A6EDE0)
 *   15017 [u16][u32]               → 15016 update-empty  (sub_A700C0  → sub_A6EBF0)
 *
 * Gated/debug variants (docs/09 §3.1: only sent when dword_11B680C gate is
 * set, or via debug chat). RE'd 2026-12-16 — replies now:
 *   15004 (empty)   → 15014 list-empty   (trigger: room-state transitions via
 *                     sub_81AE40 → sub_5F4750; pairing inferred — log)
 *   15009 [u16][u32] → 15008 state       (sub_5F4A70 ← Mission `button_msg_yes`;
 *                     layout RE-verified from sub_A6F3E0)
 *   15015 [u32]     → no reply identified (fire-and-forget state echo from
 *                     sub_5F4970 after a 15010 apply; still ignored + log)
 *   15018/15019/15020 [u16][u32][f32] (debug "%d %d %f") — reply 15021 is a
 *                     pure console echo ("[cheat] Quest Cheat OK/Failed!!"),
 *                     no state → never sent by us.
 */

import { logger } from "../logger";
import {
  build15008State,
  buildQuestNpcListEmpty,
  buildQuestRewardEmpty,
  buildQuestUpdateEmpty,
} from "../proto/quest";
import { registerConnAHandler } from "./registry";

const log = logger("quest");

/** Register the quest family on conn-A (called from startServer). */
export function registerQuestHandlers(): void {
  // quest action → reward grant (success, zero rewards)
  registerConnAHandler(15007, (conn) => conn.send(15010, buildQuestRewardEmpty()));
  registerConnAHandler(15011, (conn) => conn.send(15012, buildQuestRewardEmpty()));
  // NPC quest list request → empty list
  registerConnAHandler(15013, (conn) => conn.send(15014, buildQuestNpcListEmpty()));
  // quest update request → no-op update (questId 0 misses the lookup)
  registerConnAHandler(15017, (conn) => conn.send(15016, buildQuestUpdateEmpty()));

  // gated variants — RE'd 2026-12-16 (see header); replies where paired:
  // 15004 = quest refresh on room-state transitions → empty list (inferred)
  registerConnAHandler(15004, (conn) => {
    conn.send(15014, buildQuestNpcListEmpty());
    log.info(`${conn.remote} quest C2S 15004 (refresh) → 15014 list-empty`);
  });
  // 15009 = Mission button_msg_yes → quest state (layout from sub_A6F3E0)
  registerConnAHandler(15009, (conn, _op, body) => {
    const keyA = body.length >= 2 ? body[0]! | (body[1]! << 8) : 0;
    const keyB = body.length >= 6 ? body[2]! | (body[3]! << 8) | (body[4]! << 16) | (body[5]! << 24) : 0;
    conn.send(15008, build15008State(keyA, keyB));
    log.info(`${conn.remote} quest C2S 15009 key=(${keyA},${keyB >>> 0}) → 15008 state (16 B)`);
  });
  // 15015 = fire-and-forget state echo (sub_5F4970 → sub_5F4B70); no reply
  registerConnAHandler(15015, (conn) => log.info(`${conn.remote} quest C2S 15015 state-echo (no reply expected)`));
  for (const op of [15018, 15019, 15020]) {
    registerConnAHandler(op, (conn) => log.info(`${conn.remote} quest C2S ${op} safely ignored (debug chat)`));
  }
}
