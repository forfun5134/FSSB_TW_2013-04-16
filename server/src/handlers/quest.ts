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
 * set, or via debug chat) are safely ignored with a log — the server has no
 * quest state yet, and their reply opcodes are not RE-verified:
 *   15004 (empty), 15009 [u16][u32], 15015 [u32],
 *   15018/15019/15020 [u16][u32][f32] (debug "%d %d %f").
 */

import { logger } from "../logger";
import {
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

  // gated/debug variants — safely ignored with log (no verified reply layout)
  for (const op of [15004, 15009, 15015]) {
    registerConnAHandler(op, (conn) => log.info(`${conn.remote} quest C2S ${op} safely ignored (gated)`));
  }
  for (const op of [15018, 15019, 15020]) {
    registerConnAHandler(op, (conn) => log.info(`${conn.remote} quest C2S ${op} safely ignored (debug chat)`));
  }
}
