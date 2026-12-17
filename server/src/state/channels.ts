/**
 * Channel definitions — server config (DERIVED, docs/11 §3).
 *
 * S2C 6007 carries the channel list (RE 2026-12-16: sub_6181C0 →
 * sub_6321D0 fills the ChannelList popup — scroll_channel_list +
 * textgroup_channel_name/level + occupancy bar).  The client has NO local
 * channel table: names/level-bands/ capacities are server data, so they
 * live here (config, not player state).
 *
 * Evidence for the values:
 *   - exactly 6 quick-select slots exist (button_channel_list_select_1..6,
 *     5/6 behind config flag dword_11B68B8) → 6 channels on tab 0
 *   - 新手頻道 is documented in text.txt (T_MSG_MATCH_058) and its cap is
 *     Lv14: T_MSG_CHAR_025 clamps Lv15+ characters to 14 *in that channel*
 *   - progressive unlock by level (T_MSG_ARENA_001 / T_MSG_MAXLV_CHL:
 *     "因角色等級提升，您可前往到下一個頻道") → level bands
 *   - Lv15 is the position-change gate (T_DESC_CHAR_001/003) → first band
 *     boundary
 *   - level bands beyond that and the exact level cap are NOT in the
 *     assets (server-side config of the real service) — bands below are a
 *     DERIVED fit, marked in docs/11; max 999 on the top band = "no cap
 *     configured" (HONEST, not a guessed cap)
 *   - tabs 1..3 have no channel data (league/club channels were
 *     time-gated server features — T_MSG_LEAGUE_001/CLUB_041) → empty
 *     lists there (count 0 = honest)
 *
 * pop (occupancy) is NOT stored here — it is computed live from
 * world.channels membership (REAL online count).
 */

export interface ChannelDef {
  id: number;
  tab: number;
  name: string;
  minLevel: number;
  maxLevel: number;
  capacity: number;
  open: number; // record byte @63: 0 = show "closed" texture (sub_6321D0)
}

export const CHANNEL_DEFS: ChannelDef[] = [
  { id: 1, tab: 0, name: "新手頻道", minLevel: 1, maxLevel: 14, capacity: 100, open: 1 },
  { id: 2, tab: 0, name: "初級頻道", minLevel: 15, maxLevel: 19, capacity: 100, open: 1 },
  { id: 3, tab: 0, name: "中級頻道", minLevel: 20, maxLevel: 24, capacity: 100, open: 1 },
  { id: 4, tab: 0, name: "高級頻道", minLevel: 25, maxLevel: 29, capacity: 100, open: 1 },
  { id: 5, tab: 0, name: "專家頻道", minLevel: 30, maxLevel: 999, capacity: 100, open: 1 },
  { id: 6, tab: 0, name: "自由頻道", minLevel: 1, maxLevel: 999, capacity: 100, open: 1 },
];

export function channelsForTab(tab: number): ChannelDef[] {
  return CHANNEL_DEFS.filter((c) => c.tab === tab);
}

export function channelById(id: number): ChannelDef | undefined {
  return CHANNEL_DEFS.find((c) => c.id === id);
}
