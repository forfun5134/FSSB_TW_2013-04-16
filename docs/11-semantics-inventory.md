# Packet Semantic Inventory — meaning + data source per opcode

**Purpose.** Standing directive: exhaustively determine what every packet
structure *means* and where its values can really come from, cross-verify
against the decompile (`FreeStyleU_DEVM.exe.c`) and the shipped assets
(`*.pak`), and refuse lazy zero-fills — a zero is only acceptable when it
is the *genuine* value (empty list, new character 0 %) or when the field's
content is impossible to derive (then it is documented as such).

**Method.** Every row below is anchored to a decompile function (Hex-Rays
`sub_XXXXXX` / line in `FreeStyleU_DEVM.exe.c`) and/or a pak text table.
Layouts are asserted by tests in `server/tests/*` (67 green as of `ceb22ea`
+ char batch) and cross-checked against `docs/09-message-bodies.md`.

## Classification legend

| Tag | Meaning |
|---|---|
| **REAL-REQ** | value comes verbatim from the client's own request body |
| **REAL-DB** | value read from SQLite (`characters`, `accounts`, …) |
| **ASSET** | value mined from a `.pak` text table (server seeds it) |
| **DERIVED** | computed by the server from REAL/ASSET inputs |
| **[V]** | semantics verified in the decompile (client behavior known) |
| **[I]** | pairing/timing inferred — cannot be proven client-side; on the docs/10 live-verify list |
| **HONEST-0** | zero is the true initial state (empty list, new char, absent flag) |
| **UNVERIFIED-0** | field shown being *stored* by the client but its meaning is not yet RE'd — currently 0, explicitly flagged, *not* invented content |
| **NONE-POSSIBLE** | data cannot be derived from client+assets (e.g. other players' accounts) — documented, never faked |

Encoding note: all name/string fields on conn-A are **Big5/CP950** on the
wire (TW client). Server: `TextDecoder("big5")` decode +
`server/src/proto/big5.ts` reverse-map encode (ASCII byte-identical).

---

## 1. Login & session

| Op | Dir | Meaning | Data source | Status |
|---|---|---|---|---|
| 15001 | C2S | credentials (magic + login id + password) | REAL-REQ | [V] docs/09 §1 |
| 1501 | S2C | auth result 0/1 | DERIVED (password verify) | [V] |
| 1004 | S2C | session bootstrap: status, 21 B token, config k/v pairs | REAL-DB (token, account) — `count N` = HONEST-0 (no server config pairs yet) | [V] docs/09 §1; N>0 = future real config |
| 3407/3408 | C2S/S2C | file-verification cursor → empty ack | HONEST-0 (no file manifest served) | [V] |
| 20001/20002 | S2C/C2S | error.log upload — discarded | NONE-POSSIBLE (telemetry) | [V] log-only |

## 2. Stage handshake & character context

| Op | Dir | Meaning | Data source | Status |
|---|---|---|---|---|
| 1003/1023 | C2S | stage entry: P blob + token/password; `charName @70,15` echoes client profile+4057 | REAL-REQ (validated), **db character overrides** the echoed name | [V] docs/09 §2; override = server-authoritative choice |
| 6013 | S2C | create-character gate `T_MSG_CHAR_002` (pushed after 1004 when account has no character) | REAL-DB (absence of row) | **[I] push timing — live-verify** |
| 8036 | C2S | **create character** 73 B: cmd, slot, 15 B name, 12 appearance/type params, pos | REAL-REQ — stored verbatim into `characters.appearance` JSON | [V] sender `sub_664730` |
| 8037 | S2C | create reply: status 0 = 124 B state (db id, type id, slot, appearance pairs, exp% 0 = genuine new char; three `?` fields = UNVERIFIED-0) / status 2 = −1 dup, −3 banned word, −4 symbol | REAL-DB + REAL-REQ; banned list = **ASSET** (`curse.pak` → `banned_words`, 609 unique) | [V] reader `sub_665170`; field `?`s flagged |
| 8038 | C2S | announce current char name (15 B) | REAL-REQ | [V] sender `sub_623B20` |
| 8038 reply | S2C | rebind session → push 6011 with real db name | REAL-DB | **[I] pairing — live-verify** |
| 6009 | S2C | channel-list reply code0 39 B `[0][15B name][16B sub][u32]` — carries the **real character name** (was empty) | REAL-DB (`conn.charName`) | name slot [V]; pairing 6008/6010→6009 [V]/[I] |
| 6011 | S2C | char-features type1 87 B: name@20, Lv@35→+4236, points@51→+3912, money@55→+3916 | REAL-DB (name, level, points, money — quest-state wave 2026-12-17; level schema default 1 = genuine start, points default 15000 = T_MSG_ITEM_092 evidence); feature list n = HONEST-0 (no feature model — **open**) | [V] layout; @39/@43/@47/@59/@63/@67/@73 UNVERIFIED-0 |
| 6201 | C2S | alt create (8 B, no name) — special-char flows | not implemented (NONE for main flow) | [V] logged |
| 8044/8052/8054/8717/8503… | C2S | `CreateChar_Special*` / PCBang create variants | not implemented | [V] catalog-only |

## 3. Channel / lobby

| Op | Dir | Meaning | Data source | Status |
|---|---|---|---|---|
| 6006 | C2S | initial channel-ready `[empty]` (sole sender sub_7120E0; NOT a select) | REAL-REQ; server auto-joins default channel | [V] |
| 6007 | S2C | **channel list** `[tab][count][78 B ×]` — id/name/pop/cap/minLv/maxLv/open | DERIVED config (`CHANNEL_DEFS`) + REAL-DB pop (live online count) | [V] |
| 6008 | C2S | channel-list tab request `[u32]` | REAL-REQ → stored `conn.listTab` | [V] |
| 6121 | C2S | list request `[empty]` (after every 6009 code0, sub_5E9130) | REAL-REQ → server replies 6007 | [V] (server-side pairing [I]) |
| 15401 | C2S | enter-channel select `[41 B profile+1416 prefix]` (no channel id!) | REAL-REQ → 15402 status0 [I] | [V] |
| 15402 | S2C | enter-channel result `[u32 status]` (0 = accept → client fires 6010) | DERIVED (status0 accept) | [V] |
| 6010 | C2S | enter-channel confirm `[u32 channelId][17 B pass]` ← sub_6320D0 | REAL-REQ; server validates band/capacity (db char level) | [V]; 6010→6009 code0 pairing [I] |
| 6012 | C2S | char-feature query `[u32 id]` | REAL-REQ | [V] |
| 6017 | S2C | room member burst t1/t3/t4 (150/23/8 B) | REAL-DB (room state) | [V] |
| 6025 | S2C | start-accept / NET_012 | DERIVED | [V] |
| 3001/3002 | C2S/S2C | room-list request / record (91 B + subentries) | REAL-DB (rooms) | [V] |
| 4001/4002/4003/4005/4006 | C2S/S2C | room status/join family; 4006 = own char name | REAL-DB name | [V] |
| 5001/5002/5031 | C2S/S2C | ready/state | REAL-DB | [V] |
| 8005/8007/8010/8019 | C2S/S2C | join/create room, cue, 8019 config | REAL-REQ + REAL-DB | [V] |
| **channel list content** | — | the *list of channels* itself (names, level gates: `T_MSG_ARENA_001` shows channels are level-gated) | no pak table found → likely server-defined or UI-side | **OPEN — biggest remaining data gap** |

## 4. Quest / mission (all layouts [V], docs/09 §4)

| Op | Dir | Meaning | Data source | Status |
|---|---|---|---|---|
| 15007→15010 | C2S/S2C | quest accept → offer-erase ack | REAL-REQ (key echo) + REAL-DB (`character_quests` insert status0) | shipped REAL (2026-12-17) |
| 15009→15008 | C2S/S2C | quest state: keys + objectives/rewards tables | keys REAL-REQ; rows REAL-DB (`quest_objectives`/`quest_rewards`; unknown key → status1 inert) | shipped REAL |
| 15013/15004→15014 | C2S/S2C | NPC quest list | REAL-DB (`quest_defs` − `character_quests`, npc 0 = global DERIVED offer; m/k rows from defs) + **ASSET** titles resolve client-side from `mission.pak` (quest_title/targetmode/targettype seeded) | shipped REAL (2026-12-17); per-NPC assignment DERIVED (no NPC→quest map in any pak) |
| 15011→15012 | C2S/S2C | reward apply | REAL-DB: status0 + `quest_rewards` rows; server persists amounts → `characters.points/game_money/trophy` (rtype 1/2/4 → +3912/+3916/+3920); error paths → status1 | shipped REAL |
| 15017→15016 | C2S/S2C | quest update | HONEST-0 (id 0 misses lookup — no update content source exists) | shipped |
| 15015 | C2S | state echo after 15010 apply | log-only | shipped |

## 5. Shop / inventory (docs/09 M7a)

| Op | Dir | Meaning | Data source | Status |
|---|---|---|---|---|
| 6061→6062+6066 | C2S/S2C | open shop → ack + **real item list** | REAL-DB (`character_items`, migration 004; codes from `item_defs`, DERIVED basic starters 100401/310001/400001/510301 [I]); client resolves names/icons from itemshop.txt by code | shipped REAL (inventory wave 2026-12-17) |
| 6063→6064 | C2S/S2C | goback → `[u32 0]` | HONEST-0 | shipped |
| 6067→6068 | C2S/S2C | info tab → `[u32 5]` (provably inert) | constant [V] | shipped |
| 6069→6070 | C2S/S2C | undress → `[-1]` empty stream | HONEST-0 (no equipment model) | shipped |
| 6073 | C2S | local toggle (no server data) | none | no-reply [V] |
| 6101→6102 | C2S/S2C | skill panel open-ack → `[u32 0]` | **status-only packet — no list exists in 6102** (4 readers verified) | shipped correct |
| 6113→6116 | C2S/S2C | equip-pool list (skill panel open) | REAL-DB (`character_skills` equipped=0 + owned count; kind/skill_no REAL from skillshop.txt, starter set DERIVED) [I pairing] | shipped REAL |
| 6115→6114 | C2S/S2C | equipped-skill list (refresh) | REAL-DB (`character_skills` equipped=1) [I pairing] | shipped REAL |
| 6117→6118 | C2S/S2C | equip/unequip action → silent success | REAL-REQ echo (kind/skill_no); **mutation not modeled** [I] — refresh round-trip keeps state consistent | shipped (no-op) |
| 6076/6077 | S2C | equipment pushes | no equipment model — skipped | documented |

## 6. Match / conn-B / relay

| Op | Dir | Meaning | Data source | Status |
|---|---|---|---|---|
| 8014 | S2C | start result (0 accept, −1..−6 tournament errors, time field) | DERIVED | [V] |
| 8024 | S2C | match config 82 B (room id, name, stages) | REAL-DB + REAL-REQ | [V] |
| 8066/8072/8070/8063/8724/8726 | S2C/C2S | conn-B address + session bind | REAL-DB (host/port from config) | [V] |
| 8725/8727 | S2C | pre-match sync | DERIVED | [V] |
| 9000/9002/9004/9009 | C2S (B) | connect/one-shot/state/drain | DERIVED | [V] |
| 9005/9006 | S2C (B) | session replies | DERIVED | [V] |
| 6500-band + inner | both | gameplay relay (movement/score/time) | client-authoritative — server relays REAL-REQ bytes | [V] docs/05 |
| 6046 | C2S | match cancel | REAL-REQ | [V] |

## 7. Zero-fill audit (every remaining zero, justified)

| Where | Zero | Why it is honest (or flagged) |
|---|---|---|
| 1004 `count N` | 0 | no server config pairs defined yet — HONEST-0; when config exists, fill with real k/v (RE: `profile[1887+2·key]`) |
| 3408 | empty | no file manifest served (client accepts; docs/09 §1) |
| 6066 record fields @52/@56, rec0, @88 | 0 | UNVERIFIED-0 — renderer (`sub_74C330`) never reads them; the Item-layer variant reads rec0 as v6[0] (semantics open) |
| 6066 type@84 = −1, k = 0, state = 0 | −1/0 | type-id mapping (0/20/957/4100–4200 special tables) not derivable from assets → −1 = info panel hidden (render-verified clean path); no stat-line source → k=0; unequipped bag item → state 0 [I] |
| 6116 nCounts/3×u16 = 0 | 0 | no skill-point/slot economy modeled (honest); totalOwned/m/records REAL from `character_skills` |
| 6070 = `[u32 −1]` | terminator | honest: no equip/use action can emit a real event yet (event stream parser `sub_74B5C0` re'd: mode/u32 TLV until −1) |
| 6102 = `[u32 0]` | status | correct-by-design: packet carries NO list (4 readers verified) |
| 15016 | id 0 | quest update has no content source — HONEST-0 no-op (15010/15012/15014 now REAL via migration 003) |
| 8037 status0 `?` fields ×3 | 0 | UNVERIFIED-0 — `sub_665170` only stores them; semantics open (flagged in `proto/char.ts`) |
| 8037 exp% | 0 | genuine: a newly created character has 0 % exp (HONEST-0) |
| 6011 feature n | 0 | no char-feature model — open (name/level are REAL now) |
| 6009 sub/v101 | 0 | −42 path: `strcpy(this+304, [16B@19][15B@4])` + `this+320 = u32@35` then event200 passes both to `sub_5A7D80` — i.e. @19 is the string HEAD, not an opaque sub-field; exact per-status semantics (which statuses carry which role) still UNVERIFIED-0 |

**Rule of thumb going forward:** any new handler must classify every field
it emits with a tag from this document's legend; a bare `0` without a tag
is a review failure.

## 8. Pak → server data map (already seeded by `tools/seed_defs.py`)

| Asset | Table | Rows | Feeds |
|---|---|---|---|
| `item_text.pak/itemshop.txt` | `item_defs` | 6416 | shop lists (open) |
| `text_data.pak/skillshop.txt` | `skill_defs` | 141 | skill panel (open) |
| `curse.pak/curse.txt` | `banned_words` | 609 unique | **8036 −3 check (live)** |
| `mission.pak/quest_title.txt` | `quest_titles` | 62+ | client-side qkey→title lookup for 15008/15014 (server sends ids) |
| `mission.pak/quest_targetmode.txt` | `quest_targetmodes` | 8 | 15014 b_field candidates (mode/place) [I] |
| `mission.pak/quest_targettype.txt` | `quest_targettypes` | 30+ | 15008/15014 objective `target` ids (text-aligned qkey↔tt mapping) |

## 9. Open semantic gaps (priority order)

1. **Channel list wave** — ✅ DONE (RE + implementation 2026-12-16):
   6006 empty-body, 6007 packed channel records (pop/cap/bands/open),
   6008→6009→6121→6007 tab chain, 15401→15402, 6010 level/capacity gate,
   `CHANNEL_DEFS` DERIVED (新手頻道 cap 14 = T_MSG_CHAR_025 evidence; other
   bands fit, exact real-server values unknowable from assets). Remaining
   sub-gaps: tabs 1-3 have no channel data (honest empty), 6010 server-reject
   signal to the client undocumented [I], 6007 u16@61/@64/@65/u32@66/70/74
   UNVERIFIED-0.
2. **6009 −42/−41 201 B record** — ✅ LAYOUT RE'd (2026-12-17): header
   `[u32 −42/−41][15B@4][16B@19][u32@35]` + **201 B null-terminated Big5
   string @39** (comp19 notice text); −42 → event200 → `sub_5E9130` →
   C2S 6121; −41 → comp51 buttons on; Logic `sub_A72440` mirrors (default
   path sends 6121 via `sub_C6E650(32118, 6121, …)`); 15402 Logic reader
   `sub_A723B0` = forwarder to `sub_6317E0` (closed). Remaining: league/
   club feature model (when to EMIT −42/−41) + event200 flag source [I].
3. **6013 push timing / 8038 reply pairing** — [I], docs/10 live rows.
4. **15014 content + quest state** — ✅ DONE (layout 2026-12-17 morning,
   state + rows 2026-12-17): u16 header, record `[u16 a][u32 qkey][u16 b][u16
   m][m×14 B][u16 k][k×14 B]`; migration 003 = `character_quests` +
   `quest_defs`/`quest_objectives`/`quest_rewards` (DERIVED starter set
   qkey1–8, global npc0 offer — no NPC→quest map exists in any pak, probed
   npc/stage/script/ui_mission); 15007/15009/15011/15013/15004 all REAL.
   Remaining here: objective **progress** tracking (completion is trusted
   from the client 15011 today) [I].
5. **6011 field semantics** beyond name/level/points/money (feature list
   ids; @39/@43/@47/@59/@63/@67/@73 UNVERIFIED-0).
6. **Inventory/skill lists** — ✅ DONE (inventory wave 2026-12-17): migration
   004 `character_items`/`character_skills` (DERIVED starters, granted at
   create + backfill), 6066 real records (39 B shape, renderer-verified
   semantics), 6113→6116 / 6115→6114 real lists, 6117→6118 no-op ack.
   Remaining here: equip/unequip MUTATION (6117 changes lists — needs the
   equip-slot model), 6066 @52/@56/@88 field semantics, Item-layer 6066
   variant (dormant), item use/consume events for 6070.
7. **Special-char band** (6201, cmds 3/5 of 8036, 8044+) — requires the
   Lv16+ rule (`T_MSG_CHAR_046`) and special-char assets.
8. **UNVERIFIED-0 fields** listed in §7 — each needs one decompile pass.
