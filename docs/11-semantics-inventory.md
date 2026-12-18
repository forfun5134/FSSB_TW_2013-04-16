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
| 1004 | S2C | session bootstrap: status, 21 B token, config k/v pairs + **37 B stage blob** (RE'd 2026-12-17: 32 B court atlas = profile[1887+2k] pairs + mode profile[1190] + stage entry `[0][1][1][0][0]` — @16 of the blob must be 0, old [0,1,0,0,0] caused the mode-2 bug, fixed) | REAL-DB (token, account) + REAL court atlas (`court_ground_ad` p01..p10 pairs, keys 0..9 = court slot; N=10) | [V] docs/09 §1; stage-entry byte16 fix = correctness patch |
| 3407/3408 | C2S/S2C | file-verification cursor → empty ack | HONEST-0 (no file manifest served) | [V] |
| 20001/20002 | S2C/C2S | error.log upload — discarded | NONE-POSSIBLE (telemetry) | [V] log-only |

## 2. Stage handshake & character context

| Op | Dir | Meaning | Data source | Status |
|---|---|---|---|---|
| 1003/1023 | C2S | stage entry: P blob + token/password; `charName @70,15` echoes client profile+4057 | REAL-REQ (validated), **db character overrides** the echoed name | [V] docs/09 §2; override = server-authoritative choice |
| 6013 | S2C | create-character gate `T_MSG_CHAR_002` (pushed after 1004 when account has no character) | REAL-DB (absence of row) | **[I] push timing — live-verify** |
| 8036 | C2S | **create character** 73 B: cmd, slot, 15 B name, 12 appearance/type params, pos | REAL-REQ — stored verbatim into `characters.appearance` JSON | [V] sender `sub_664730` |
| 8037 | S2C | create reply: **status 0 = 128 B (status@0 + 124 B body — RE-FIXED 2026-12-17**: the old 124 B layout without the status dword sent id≥1 at @0 into the reader's discriminator switch) — body fields: id@4 [I], charactertype@8, skincolor@12, height MIN/MAX@16/20, height@24, weight@28=70 [V], 12 customize pairs byte472+20j from @32 (docs/09 row has the full map; **exp%@28 was a phantom — exactly 7 body dwords**) / status 2 = −1 dup, −3 banned word, −4 symbol | REAL-DB + REAL-REQ; banned list = **ASSET** (`curse.pak` → `banned_words`, 609 unique) | reader `sub_665170` sole dispatcher (case 0x1F65); no mystery fields remain |
| 8038 | C2S | announce current char name (15 B) | REAL-REQ | [V] sender `sub_623B20` |
| 8038 reply | S2C | rebind session → push 6011 with real db name | REAL-DB | **[I] pairing — live-verify** |
| 6009 | S2C | channel-list reply code0 39 B `[0][15B tail@4][16B head@19][u32 port@35]` — **reconnect address, NOT a display name** (RE sub_61FB00: composed `[head][tail]` → strcpy profile+596 hostname, port → +852; consumed only by S2C 6082 reconnects) | REAL (`config.gameHost` + `conn.listenPort`) — the old charName-in-tail was wrong semantics (and inert: empty head ⇒ strcpy stops at byte0) | pairing 6008/6010→6009 [V]/[I] |
| 6011 | S2C | char-features type1 87 B — ALL fields RE'd 2026-12-17 (reader `sub_70D5E0`): @4/8/12/16 dead; @20 name; @35→+4236; @39→+4436; @43→+4248 dropdown gate (sole writer, keep 0 [I]); @47→+4252; @51→+3912; @55→+3916 money; @59→+4256; @63→+4072 [V]; @67→+4076 FaceID (`sub_B14160`, gate `sub_61B360`: contains && +4252∈{1,2}); u16@71 dead; u16@73→+4268 PCBang; **n@75 = REAL-REQ account-item list (n=0 honest)**; tail→+4240/+4244 | REAL-DB (name, level, points, money — quest-state wave 2026-12-17; level schema default 1 = genuine start, points default 15000 = T_MSG_ITEM_092 evidence); feature n = HONEST-0 (no feature model — **open**) | [V] layout; all former UNVERIFIED-0 markers closed by RE |
| 6201 | C2S | alt create (8 B, no name) — special-char create; **Lv16+ rule** + fixed asset name (see below) | REAL-DB (max level, `special_chars` from `specialcharacter_info.pak`) | shipped (special wave 2026-12-17) |
| 8716→8717 | C2S/S2C | page request → **team list** `[u16 0][u32 n]` + n×39 B (teamId + u16 key + 33 B name) | **ASSET** (`teamstring.bml` → `special_teams`, 39 rows); **filter question CLOSED 2026-12-17**: group = `ui_createchar_<page>` id (RE sub_667100), teamstring has no group column, both bml loaders (Team @850822 / Group @851033) parse only id+name — **no mapping asset exists anywhere**, records carry no state field, and the team carousel widgets render only on page 15 where all 39 = the pak's complete special-team set → **all teams = correct** | shipped |
| 8053→8052 | C2S/S2C | empty list request → **char slots** 12 + **54n** B (wire stride = reader `sub_668E70` Src 4+23+4+4+4+14+1 — the old 55 B was the padded struct size and **misaligned record 2+**; fixed 2026-12-17); **E@35 = face_id** (client map → sp_text TEXT1/CharName chain RE'd), token[0..3] = face_id (8043 echo), state@53 0 selectable; A/C/D/F write-only [V]; F[0] low byte = select gate (≠2 → allow) | **ASSET** (`special_chars`: characterstring.bml + special_text.txt, 104 rows) | shipped (stride fixed) |
| 8043→8044 | C2S/S2C | slot select (23 B token echo) → 104 B state `[0][13×0][12×0]` + face_id remembered for 6201; **RE'd 2026-12-17**: 13 detail fields = write-only on Special1 (no reader anywhere in class) [V]; 12 abilities = Special1 stat panel `sub_66B840` family (run/jump/str/pass/dribble/rebound/block/steal/2pt/3pt/drive/close @byte388+8i, max dword **hardcoded 100**, display `value/10 "." value%10`) — **values = playernote data, `SNSD_PLAYERNOTE.txt` absent from all paks** → 0 (shows 0.0) [V] | REAL-REQ (token); ability values underivable (no asset) | shipped (honest zeros) |
| 8051 | C2S | team page `[u16 key][u16 group]` | REAL-REQ (logged) | no-reply [I] |
| 6201 reply | S2C | 8037: status2 **−6** (max level <16, T_MSG_CHAR_046) / status2 **1** (no 8043 selection) [V] / status0 create with fixed Big5 `char_name`, next free slot, pos 6, appearance 0 (model fixed client-side) | REAL-DB + **ASSET** name | shipped |
| 8054 | S2C | **RE'd + shipped 2026-12-17** — 56 B `[u32 status][u32 x][12×u32 value]`, reader `sub_668D90` (case 0x1F76 of `sub_668C50`); status→profile+6600+this+500, x→this+484, values→byte220+8i = bar page (`sub_66C850`, max=100 client-side). No C2S sibling → push; **shipped as 8043-sub-op-0 companion (status/x = echoes of @27/@31, idempotent)** + 8051 refresh once mode tracked | ECHO (mode/x from 8043) + values [V] no playernote source → 0 | shipped (bars page data path live) |
| 8502→8503, 8504→8505, 8506→8507, 8508→8509 | C2S/S2C | **PCBang create band — structures ALL RE'd 2026-12-17** (full table in docs/09 §PCBang): empty/empty/[u32]/[15B name+3×u32] requests ↔ state-screen/`[i16 status]`-eligibility/12 B digits/`[i16 status]`-ack. **GATE: only reachable when 1004 status −18/−19 sets `profile+6593=1`** (base dispatcher `sub_5F0CD0`, popups T_MSG_ENTH_001/002) — our server sends status 0 → flow unreachable | not implemented (deliberate: partial band would stall the screen; 8503's modelId/percent/groups data sources also unlocated) | **RE done, implementation gated** [I] — needs a product decision on PCBang accounts + 8503 data RE |

## 3. Channel / lobby

| Op | Dir | Meaning | Data source | Status |
|---|---|---|---|---|
| 6006 | C2S | initial channel-ready `[empty]` (sole sender sub_7120E0; NOT a select) | REAL-REQ; server auto-joins default channel | [V] |
| 6007 | S2C | **channel list** `[tab][count][78 B ×]` — id/name/pop/cap/minLv/maxLv/open | DERIVED config (`CHANNEL_DEFS`) + REAL-DB pop (live online count) | [V] |
| 6008 | C2S | channel-list tab request `[u32]` | REAL-REQ → stored `conn.listTab` | [V] |
| 6121 | C2S | list request `[empty]` (after every 6009 code0, sub_5E9130) | REAL-REQ → server replies 6007 | [V] (server-side pairing [I]) |
| 15401 | C2S | enter-channel select `[41 B profile+1416 prefix]` (no channel id!) | REAL-REQ → 15402 status0 [I] | [V] |
| 15402 | S2C | enter-channel result `[u32 status]` (0 = accept → client fires 6010) | DERIVED (status0 accept) | [V] |
| 6010 | C2S | enter-channel confirm `[u32 channelId][17 B pass]` ← sub_6320D0 | REAL-REQ; server validates band/capacity (db char level); accept → 6009 code0, **reject → 6009 [−23] → T_MSG_MATCH_018** (RE 2026-12-17) | [V] |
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
| 6886→6887, 6888→6889, 6890→6891 | C2S/S2C | ActionSlot tab (持有動作) inventory + Key/Ceremony slot lists (RE 2026-12-18) | **honest empty** — action codes exist only in actionslot.txt (catalog); no ownership table, absent from item_defs → n=0 [I] | shipped honest-0 |
| 6892→6893 | C2S/S2C | ActionSlot equip/remove → status0 (client re-fires trio); −2/−3 = T_INFO_DATA_628/629 popups | REAL-REQ echo; **no slot model** — status0 no-op [I] (unreachable while inventory empty) | shipped (no-op) |
| 6897→6898 | C2S/S2C | ActionSlot reset → status0 (client re-fires trio) | status echo | shipped |
| 6895/6896 | C2S/S2C | **snapshot-ack + ActionSlot state sync** (RE 2026-12-16): 6895 `[empty]` fired by all four layers after their 6030 reader; 6896 = per-stored-player `3×[u32][u32][u32] + [u16 k] + k×[u8 type][u32][u32][u32]` → member containers + `CActionSlotManager` | **gated on 6030** — chain unreachable (server never sends 6030; its purpose/trigger [I], blind-send unsafe per 6017 precedent); gameplay meaning [V] | RE'd, deferred |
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
| 1004 `count N` | 0 | **no longer zero** — ship-side update 2026-12-17: N = 10 REAL court-atlas pairs (`court_ground_ad` p01..p10 → profile[1887+2k], key<10 rule) + the 37 B stage blob RE'd (docs/09 §S2C 1004). Generic config pairs beyond key 9 still unmodeled → if N grows past the atlas, keep HONEST-0 for unknown keys |
| 3408 | empty | no file manifest served (client accepts; docs/09 §1) |
| 6066 record fields @52/@56, rec0, @88 | 0 | RE'd 2026-12-17 (renderer `sub_74C330` full read audit): **rec0 = item INSTANCE id** (click `button_itemlock` → cmd28 lock carries rec0 = our `character_items` rowid; feed gate `rec0 ∈ (−10,0)` = synthetic negatives) — REAL-DB shipped; **@52/@88 = never read on this path** [V]; **@56 = item-lock flag** (read `*((_WORD*)v162+32)` @411725 → button badge case1 `dword_11B68FC` → `button_itemlock_%d` vs `button_sell_%d`) — shipped 0 (badge 0 → dead branch, visually identical) |
| 6066 type@84 = −1, k = 0, state = 0 | −1/0 | type-id mapping (0/20/957/4100–4200 special tables) not derivable from assets → −1 = info panel hidden (render-verified clean path); no stat-line source → k=0 (type0 stat rows read v162[j+27]/[j+39] but only for 3001401/3001411/957/4100..4200 types); unequipped bag item → state 0 [I]; Item-layer variant (`sub_AF63A0`, 188 B) reads only rec0/name/type-0 rows — docs/06:662 conflict stands (our reply = MyItem shape, only sent in reply to 6061) |
| 6084 skill points | not sent | **RE'd 2026-12-17** = `[u32 remaining][u32 spent]` → profile+4440/4444 (+ vartexture digits; docs/09) — no skill-point economy/source → not sent (digits show 00 = honest) |
| 6116 nCounts/3×i16 | (m,0,0)/(−1,−1,−1) | **RE'd 2026-12-17** (reader @420253 + render @419964): 3 catCounts segment rows cumulatively (sum covers m; **sole read = the hour label @419957 — NOT a tab filter; band meaning [V]**; tabs pinned 2026-12-18: 持有技能=6113[2], 持有FREE STYLE=6113[3], 持有動作=ActionSlot band 6886+); 3×i16 = per-category hours as "%d小時" with **−1 = blank** → all −1 = no hour text (no hour economy). totalOwned/m/records REAL from `character_skills` |
| 6070 = `[u32 −1]` | terminator | honest: no equip/use action can emit a real event yet — **parser fully RE'd 2026-12-17** (`sub_74B5C0` @410978): event = `[mode][code][textId→sub_5E9BF0]` + mode≤1 → 2 B + code 11/12 → +u32, until lone −1; code semantics deferred until an item-op model exists [V]. 6069 request also RE'd: 20 B default `[op=0][1][id][−1][−1]` + 8 B RandomCard `[op][id]` (op 7 special) |
| 6102 = `[u32 0]` | status | correct-by-design: packet carries NO list (4 readers verified) |
| 15016 | id 0 | **RE'd 2026-12-17** (reader `sub_A6EBF0` → `sub_AD7D80` state-map upsert: `x` = per-quest u16 state, enum [V]; `id` = key in the `(this+3)` provider table — **contents unpinned [V]**, id ≠ QKey proven for sibling scene providers; quest_title QKeys 1..207 lack the literal ids 88/1002) — id 0 = guaranteed miss = honest no-op (15010/15012/15014 REAL via migration 003) |
| 8037 status0 `?` fields ×3 | 0 | **RE'd 2026-12-17** (reader `sub_665170` else-branch @312341): **all seven fields now sourced** — @0=id [I], @4=charactertype 1..5, @8=skincolor, @12=height MIN, @16=height MAX (180/190 template), @20=height cm, @24=weight 70 [V] (client `CUICharEditInfo::applyInfo` hardcodes); pairs byte472+20j = per-slot appearance (slot15 = height). None of @0..@24 is a mystery field anymore (the old "×3 ?" row referred to the label-less tail — now closed) |
| 8037 exp% | n/a | **field does not exist** — the else-branch reads exactly 7 body dwords (id/type/skin/hmin/hmax/height/weight); the old exp%@28 entry was a phantom of the miscounted layout (closed by the 2026-12-17 status-dword RE-fix) |
| 6011 feature n | 0 | no char-feature model — open (name/level are REAL now) |
| 6009 sub/v101 | REAL (host/port) | **RE'd 2026-12-17** — composed `Source = [16B head@19][15B tail@4]` → strcpy profile+596 = reconnect hostname (gethostbyname on S2C 6082), v101@35 → profile+852 = reconnect port; per-status: code0/−42 store it (−42 via this+304/320 + event200), −41 record-only, else = popup table (docs/09). Shipped: `gameHost` + `conn.listenPort` (charName-in-@4 reading was wrong) |
| 8052 A@0 / C@27 / D@31 / 7×u16 F | 0 | **RE'd 2026-12-17 — write-only [V]** (grep of the whole `CreateChar_Special1` span: only `sub_668E70` stores them; the renderers read E/state and echo the 23 B token only). Exception: **F[0] low byte = select gate** — `sub_668200`'s caller at313479 sends8043 only when `byte(record+40 struct) ≠ 2` → 0 = selectable. Wire stride corrected 55→54 B this pass (see §6 8052 row) |
| 8052 state@53 = 0 | 0 | [I] all slots selectable — account ownership of specials is not modeled (1 would show T_INFO_CHANGE_CHARACTER_02 on click; state offset = 53 on the 54 B wire record, 54 in the padded struct) |
| 8044 13×u32 + 12×u32 | 0 | **RE'd 2026-12-17**: the 13 detail fields (a2[1..13] → this+79..90,96 = byte316..352 + byte384) are **write-only** — no reader anywhere in `CreateChar_Special1` [V]; the 12 values = the Special1 stat-panel abilities (`sub_66B840` family, byte388+8i, max dword **hardcoded 100**, rendered `value/10 "." value%10` + gauge; binding order run, jump, str, pass, dribble, rebound, block, steal, 2point, 3point, drive, close). Values = per-char playernote data; **`SNSD_PLAYERNOTE.txt` absent from all paks** (only `ui_game.pak/ui_playernote.bml` template) → no source → 0 (displays 0.0) [V] |
| 8054 12×u32 values | 0 | [V] no playernote source (`SNSD_PLAYERNOTE.txt` absent from all paks — same evidence as 8044's abilities); they feed the bar page `byte220+8i` (bar_run1…bar_close1, digits value/10.value%10, max=100 client-side) → bars render empty, visually identical to the ctor-zero state. status/x are NOT zeros — they echo 8043 @27/@31 (ECHO tag) |
| 8717 u16@4 (B field) | teamId | **RE'd 2026-12-17 — VERIFIED purpose**: record u16@4 = the **team key** that (a) `sub_6691F0`'s tail auto-sends in C2S 8051 right after the list parse and (b) the carousel clicks re-send (`*(record+4)` of the current node). teamstring.bml has only TeamID+TeamName — **no separate key column** → we send `teamId & 0xffff` [V — key==TeamID assumed; index would be the alternative]. teamId@0 + 33 B name are REAL; all 39 ids fit u16 |
| 6201 appearance = 0 | 0 | **verified honest 2026-12-17** — dumped ALL 4 files of `specialcharacter_info.pak`: `characterstring.bml` = FaceID+CharacterName only, `characteroption.bml` = feature flags (INGAMENOTE/INGAMEMOTION/STYLECOUNT…), `charactermotion.bml` = Face+Type+MotionName, `special_text.txt` = texts — **no appearance/customize field exists in any asset**. Special model keys off FaceID (characterstring map) + special motions (Face+Type 12/13); charactertype@4=0 → sub_662930 label switch (type−1=−1) = no label + sub_914780 transform gate `type≠0` skipped (default pose) — both benign; the 300-series typeId is preserved in `characters.appearance.typeId` |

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
| `specialcharacter_info.pak` (characterstring.bml + special_text.txt) | `special_chars` | 104 | **8052 face_id → 6201 fixed name** (E chain: map[face_id]=char_id → sp_text TEXT1/CharName) |
| `specialcharacter_info.pak` (teamstring.bml) | `special_teams` | 39 | 8717 team list |
| `specialcharacter_info.pak` (groupstring.bml) | `special_groups` | 9 | 8716 group context (1/15 = SpecialCharacter …) |

## 9. Open semantic gaps (priority order)

1. **Channel list wave** — ✅ DONE (RE + implementation 2026-12-16):
   6006 empty-body, 6007 packed channel records (pop/cap/bands/open),
   6008→6009→6121→6007 tab chain, 15401→15402, 6010 level/capacity gate,
   `CHANNEL_DEFS` DERIVED (新手頻道 cap 14 = T_MSG_CHAR_025 evidence; other
   bands fit, exact real-server values unknowable from assets). Remaining
   sub-gaps: tabs 1-3 have no channel data (honest empty), 6007 u16@61/
   @64/@65/u32@66/70/74 UNVERIFIED-0. (6010 server-reject signal CLOSED
   2026-12-17: 6009 [−23] → T_MSG_MATCH_018 popup — see §4 6010 row.)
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
5. **6011 field semantics** — ✅ DONE (RE 2026-12-17, reader `sub_70D5E0`
   full head decode): dead @4/8/12/16, name@20, @35→+4236, @39→+4436,
   @43→+4248 dropdown gate (keep 0 [I]), @47→+4252, @51→+3912, @55→+3916,
   @59→+4256, @63→+4072 [V], @67→+4076 FaceID (gate +4252∈{1,2}),
   u16@71 dead, u16@73→+4268 PCBang, n@75 account-item list (n=0 honest),
   tail→+4240/+4244. Remaining: the n=75 account-item LIST content [open].
6. **Inventory/skill lists** — ✅ DONE (inventory wave 2026-12-17): migration
   004 `character_items`/`character_skills` (DERIVED starters, granted at
   create + backfill), 6066 real records (39 B shape, renderer-verified
   semantics), 6113→6116 / 6115→6114 real lists, 6117→6118 no-op ack.
   **ActionSlot band (6886-6893, 6897/6898) ✅ RE'd + shipped 2026-12-18**
   (持有動作 tab = button_skill_radio child 2 → state 7139=5; three tabs
   pinned from myskillshop_base02.png labels: 持有技能/持有FREE STYLE/持有
   動作): all lists honest n=0 (no ownership/slot source), 6892/6897 →
   status0 no-op. Remaining here: equip/unequip MUTATION (6117 changes
   lists — needs the equip-slot model), Item-layer 6066 variant (dormant),
   item use/consume events for 6070; 6895/6896 — ✅ RE'd 2026-12-16
   (snapshot-ack + ActionSlot state sync), gated on 6030 [open]. **6066 @52/@56/@88/rec0 — ✅ RE'd 2026-12-17**
   (rec0 = item instance id = `character_items` rowid → shipped REAL;
   @56 = item-lock flag → button badge, shipped 0; @52/@88 never read [V]).
7. **Special-char band** (6201, cmds 3/5 of 8036, 8044+) — ✅ CORE DONE
   (special wave 2026-12-17): Lv16+ rule (8037 status2 −6, T_MSG_CHAR_046),
   8716→8717 team list, 8053→8052 char slots (E = face_id → sp_text chain
   fully RE'd through characterstring.bml/special_text.txt, migration 005),
   8043→8044 select + face_id echo, 6201 special create (fixed asset name),
   8036 cmd0/1/5 documented no-reply + cmd3 dead. Remaining here:
   **PCBang band — structures ✅ RE'd 2026-12-17 (docs/09 §PCBang),**
   **implementation gated** on 1004 status −18/−19 → `profile+6593` (our
   login always sends 0; needs a product decision) + 8503 data sources
   (modelId/percent/groups) still unlocated; group→team membership
   filter [I].
   **8054 reader + reply — ✅ RE'd + shipped 2026-12-17** (56 B, see §6;
   no C2S sibling → pushed as 8043 companion with echoed mode/x + 8051
   refresh), **8717 u16@4 = team key — ✅ VERIFIED** (feeds the auto-8051;
   now sent as teamId), **8051 reply — ✅ shipped** (8054 once mode known).
   **8044 detail/ability + 8052 A/C/D/F — ✅ RE'd 2026-12-17** (§7:
   13 detail write-only [V]; 12 = stat-panel abilities run..close, values
   underivable; A/C/D/F write-only, F[0] low = select gate; **8052 wire
   stride corrected 55→54 B — the old size misaligned record 2+**).
8. **UNVERIFIED-0 fields** listed in §7 — **sweep in progress (2026-12-17)**:
   ✅ closed this pass: 1004 (stage blob RE'd + entry-byte fix), 6011 head,
   8037 status0, 6066 rec0/@52/@56/@88, 8044, 8052 (stride fix + gates),
   8054 (reader+reply shipped), 8717 u16@4 (team key verified), 8051 reply.
   Still open in §7: PCBang band (§6) — includes its 8503 groups→team
   membership data source (unlocated, gated with the band).
   (Closed 2026-12-17: 6201 appearance — no asset source, full pak dump;
   8037 status0 layout RE-fixed; 8716/8717 group→team filter — group =
   ui_createchar page id, no mapping asset exists, all 39 correct.)
