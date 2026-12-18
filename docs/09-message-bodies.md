# 09 — Core message body layouts (hand-decoded)

Hand-transcribed from client handler/builder bodies in `FreeStyleU_DEVM.exe.c`
(this is the phase requested after `01`–`08`: decode the *reply* bodies so the
server knows exactly what to send). Confidence legend:

- **[V]** verified: read end-to-end from decompiled code, offsets consistent.
- **[P]** provisional: key fields read, tail/semantics partially inferred.
- **[?]** open: behavior known, exact body pending.

Every layout is the **conn-A frame body** (after the 8-byte header, no inner
header). Offsets are bytes from body start. All multi-byte fields LE.

---

## 1. Login & session bootstrap

### C2S 15001 — credentials (unchanged from `03` §5.1) [V]
197 B: magic `"A187FC0631150D53"`@0, u32s@53/78/82, id string@86 (41 B),
password@127 (33 B, plaintext), strings@57/@160.

### S2C 1501 — auth result [V] (`sub_72DF40`, line ≈396100)
```
u32 @0   (unused by handler)
u32 @4   status: 0 → success (sets UI flag); ≠0 → popup T_MSG_NET_048 + disconnect (sub_C6E5C0)
```

### S2C 1004 — session bootstrap (the big one) [V] (`sub_72AF20`)
```
u32 @0   status
status ≠ 0 → error popup, no further parsing:
   -50 → next 128 B (offset 4) = server-supplied message string
   -51 → T_MSG_NET_044 | -31 → T_MSG_NET_048 | -11 → T_MSG_NET_005
   -3  → T_MSG_NET_008 | -2 → T_MSG_NET_003 + disconnect + obj+440=1
   any other → T_MSG_NET_004
status = 0 → session setup (parse continues at offset 4):
   21 B  @4    token (NUL-padded) → profile+5602 (stage token, getter sub_5A7E70)
   u32   @25   → sub_B25CB0: profile dword@108 = v if 1≤v≤3 else 0
   u32   @29   → sub_5B86A0: profile dword@6012 = v if v<4
   u8    @33   → profile+3857 (if 0<v<100)
   u8    @34   → profile+3858 (if 0<v<3)
   u32   @35   count N
   N × { u32 key, u32 value }  → sub_5A3000: profile dword[1887+2·key] = value
        (key<10; key==9 triggers 10-slot percentage renormalization)
   37 B  @…    → profile+1527 = **stage blob** (RE'd 2026-12-17, `sub_A879E0`
        case 0x3EC → `sub_A28430`/`sub_5A7FB0`/`sub_711D60`):
        32 B court atlas = profile[2i+1887] for key0..15 pairs (court_ground_ad p01..p10);
        u32 @32 = profile[1190] = stage-select mode; 5 B @32..36 = stage entry
        `[u8 0][u8 1][u8 1][u8 0][u8 0]` — **@16 of the 37 B blob must be 0**
        (`==1` → `byte_11B7574D = 1` → `sub_709170` mode-2 bug; old server
        sent [0,1,0,0,0] = "FreeStyle" style-id → fixed this pass)
   u8    @…    → boolean switch (==1) into sub_603800() state
   (side effects: profile+328=1 via sub_5A7FB0; MD5-of-id-string computed via
    CMD5Checksum::possible_ctor_or_dtor_1 → sub_9F3D30 stores session record
    when mode∈{1,3}: +20 md5string, +48 profile+3857, +52 profile+3858,
    +56 profile+3812; profile+6706 read into sub_9F1E60)
   loading text T_MSG_LOAD_004, progress 100.0 → proceeds to lobby.
```
**Server rule:** after successful 1501, send 1004 with status 0 and a 21-byte
token (random, ≤20 chars + NUL); token is echoed by the client in C2S 1003/1023
(token @225..246 in the 246 B 1003 / @209..230 in the 230 B 1023) — validate it
there.

**Full status table (RE'd 2026-12-17 from the base dispatcher `sub_5F0CD0`
@259263 — this layer always sees 1004 before/alongside the Login-layer
`sub_72AF20` parse):**

| status | client action |
|---|---|
| **0** (and any unlisted) | no popup here; the Login layer's `sub_72AF20` runs the bootstrap (token/config/stage) |
| **−18** | `T_MSG_ENTH_001` popup + **`profile+6593 = 1` → PCBang session ON** + `sub_5F7DB0(…,1,nullptr)` proceed (opens the PCBang band, see below) |
| **−19** | `T_MSG_ENTH_002` popup + **`profile+6593 = 1` → PCBang session ON** + proceed |
| −21 | `T_MSG_LEAGUE_001` |
| −22 | `T_MSG_LEAGUE_006` |
| −23 | `T_MSG_MATCH_018` |
| −24 | `T_MSG_LEAGUE_005` |
| −25 | `T_MSG_LEAGUE_007` |
| −26 | `T_MSG_LEAGUE_012` |
| −27 | `T_MSG_LEAGUE_013` |
| −28 | `T_MSG_LEAGUE_014` |
| −29/−30/−33/−39/−40 | **silent no-op** (return without popup) |
| −31 | `T_MSG_LEAGUE_015` |
| −32 | `T_MSG_LEAGUE_016` |
| −34 | `T_MSG_LEAGUE_017` |
| −35 | `T_MSG_LEAGUE_018` |
| −36 | `T_MSG_LEAGUE_019` |
| −37 | `T_MSG_LEAGUE_020` |
| −38 | `T_MSG_LEAGUE_012` |
| −41 | `T_MSG_MENTOR_003` |

(−50/−51/−31/−11/−3/−2 and the generic `T_MSG_NET_004` fallback are handled
by the Login-layer parse `sub_72AF20` as documented above; the two tables
coexist because both dispatchers receive the packet.) The Logic-layer mirror
of the −18/−19 flag set is `sub_A37FD0` @749825 (same `profile+6593 = 1`).

### C2S 3407 / S2C 3408 — **file verification**, not accounts [V]
(`sub_72BBB0`; initial send at line 395491; MD5 = `CMD5Checksum` file mode
line 679935: `cwd + record-as-path`, read 1 KB chunks, hex via `"%02x"` →
**lowercase standard MD5**)
```
C2S 3407:  u32 cursor  (initial 0 after connect when update flag obj-dword190≠0
                        and global dword_11B6918≠0; else client sends 15001)
S2C 3408:  u32 @0  status (read into scratch, unused)
           u32 @4  count
           count × { 51 B file path (NUL-padded) , 33 B md5-hex (32+NUL) }
client:    MD5 local file (cwd+path) vs hex; mismatch → T_MSG_NET_005 popup, abort
           all match → cursor += count → resend 3407 [cursor]
count = 0 → sub_72BAC0() swaps staged updates (FSBox.exe_→FSBox.exe,
           FSLauncher.exe_→FSLauncher.exe, interface.dll_→interface.dll),
           message T_MSG_NET_031, reopen login popup (ui_pop_login).
```
**Server rule:** reply `3408 [0][0]` to every 3407 (no files to verify) →
client proceeds to the login popup → normal 15001 login.

### S2C 20001 → C2S 20002 — error.log upload [V] (`sub_72C230`)
20001: body ignored; client reads local `error.log` and sends
**20002** with ≤2049 B of its text (then deletes the file).

### Channel notices [V]
- **S2C 1502** `[u32 param]` → formats `T_MSG_ENTH_012` with param, queues it
  (`sub_602DA0`).
- **S2C 1503** (body unused) → popup `T_MSG_ENTH_013` + client replies
  **C2S 1504 empty** (`sub_602ED0`/`sub_602FC0`).
- **S2C 7114** `[48 B skipped][4 × 31 B strings]` → strings stored at
  profile+3928+31·i (`sub_72C5F0`). 12 leading u32s are walked but unused.
- **S2C 5555** → forwarded verbatim to Channel handler `sub_622A10`.

---

## 2. Stage handshake (Process_EnterChannel, `sub_5F5330`) [V]

Buffer prefix **P (205 B)** — built from profile (base = profile):

```
off   len  source
0     41   profile+1416  login id (NUL-padded)
41     4   profile+3860  u32 (cmdline case6)
45    21   profile+3864  (cmdline case7)
66     4   profile+4052  u32
70    15   profile+4057  character name
85    33   profile+1457  password (plaintext)
118   33   profile+3613  string
151   37   profile+1527  string (set by S2C 1004!)
188   17   "A187FC0631150D53\0"
```
then:
- **C2S 1003** (a2≠0, first stage connect) = `P` + **16 B local IP string**
  (from `inet_ntoa(getsockname)`, NUL-padded) + **u32 = profile+5600 (byte)**
  + **21 B token = profile+5602** → total **246 B**.
- **C2S 1023** (a2==0, follow-up) = `P` + u32 + 21 B token → total **230 B**.

**M8e — which handshake is actually sent (a2 resolved):** there are **nine**
twin composers containing this exact `if (a2≠0) 1003 else 1023` branch —
`sub_5F5330`, `sub_623490`, `sub_636F30`, `sub_648340`, `sub_6883D0`,
`sub_6ADE60`, `sub_7117B0`, `sub_730360`, `sub_A735D0` — and **each call sends
exactly one of the two, never both**. Rule found from the call sites:
- `sub_5F5330` (Process_EnterChannel family): **all three callers pass
  a2=0 → only 1023** — its 1003-with-IP branch is unreachable. Triggers:
  ① S2C `1004` → `CInterfaceLayer_VSLobby::sub_A879E0` case `0x3EC` →
  `sub_AA1550` → stage connect `sub_C6E590` ok → `sub_5F5330(this,0)`;
  ② S2C `6082` → `sub_5EB290` → (gates `sub_5FC7E0`/`sub_5F5E00`) →
  `sub_5F2D40` (writes "Process_EnterChannel TCPClientDisconnected!" log when
  profile+6604==1 && +4828==3, resolves, reconnects) → `sub_5F5330(this,0)`.
- a2=1 (**→1003**) callers exist and are gated by config flag
  **`dword_11B6844 != 0`** (no code writers — bulk-config like the `11B69xx`
  family): `sub_623490` from `sub_620760` (6082 Channel connect path) and a
  case-10 UI path in `sub_618C30`, `sub_A735D0` from `sub_A72F90` (6082 logic
  pump); plus `sub_6ADE60` from `sub_6AE650` (6082 IDCheck) which sends 1003
  straight after a successful reconnect without the flag test.
- a2=0 (**→1023**) everywhere else (all `sub_5F5330` paths + the 0-branches
  of the twins).

So a stage connect receives **one** handshake — 1023 by default, 1003 only on
the flagged/IDCheck 6082-reconnect paths. (The old "sends 1003 + 1023"
reading of `03` §2 was wrong.) Server validates: id/password/token
(= the 1004 token) and binds the connection as that account's stage session.

**M3 implementation notes** (decoded from `sub_A245B0`-adjacent paths):
- Field offsets: magic@188, loginId@0, charName@70 (15 B), password@85;
  token@225 (1003) / @209 (1023).
- Reply = **S2C 1004 status 0** (full 77 B session body, existing token) — the
  logic pump `sub_A37FD0` treats 1004 as the entry ack: `0` = ok,
  `-18`/`-19` = entry refused (`T_MSG_ENTH_001/002` + disconnect); other
  codes are no-ops there but parsed by the lobby `1004` handler, so errors
  use the short `[u32 code]` form (M3 rejects with `-11`).
- Auth order: token → session lookup, fallback id+password verify.

### Other stage C2S (in-game progression, all [V] from builders)

| op | layout | builder / trigger |
|---|---|---|
| 15003 | small/unclear **[?]** | keybind (`a3==260 && a4=='s'`) — dev/screenshot path, low priority |
| 15007 | `[u16 id][u32 arg][u32 layer62+2264]` (10 B packed) | `sub_A6F920` |
| 15011 | `[u16 id][u32 arg][u32 layer62+2264]` (10 B packed) | `sub_A6FEF0` |
| 15013 | `[u32]` | `sub_A6F310` |
| 15017 | `[u16][u32]` (6 B packed) | `sub_A700C0` |
| 15018 | `[u16][u32][u32(float bits)]` (10 B) | debug chat `"%d %d %f"` → quest set |
| 15019 | `[u32]` | debug chat `"clear %d"` |
| 15020 | `[u32][u16][u32]` (approx) | debug chat `"add %d %d %d"` — whitelist admin only |

---

## 3. Connection-B address delivery

### S2C 8066 — full conn-B setup [V] (Lobby `sub_709670`, Tournament `sub_8ADB50`)
```
u32 @0   type (Lobby: switch decides apply; known-good path applies)
u32 @4   → observer obj dword[5]   (= C2S 9002 field 1, sys+20)
u32 @8   → observer obj dword[6]   (= C2S 9002 field 2, sys+24)
16 B @12 IP string (NUL-terminated) → observer obj+32 (host)
u16 @28  port                      → observer obj+48
u32 @30  (read, applied in Tournament variant)
side: profile+6744 = 1 (conn-B enabled)
```
### S2C 8072 — host/port refresh only [V] (Room `sub_83CFA0`)
```
16 B @0  IP string → observer obj+32
u16 @16  port      → observer obj+48
side: profile+6745 = 1 (6744 NOT set)
```
**Server rule:** before match loading completes, send 8066 with
`[type][sys20][sys24][ip][port][…]`; client then dials conn-B and sends
9000/9002 per `04` §2. Port comes from *this packet*, not config — resolves
the `08` open item.

---

## 4. Lobby / room core opcodes

### C2S (client → server)

| op | layout | evidence / meaning |
|---|---|---|
| 3001 | `[u32=1][u32 filter 0..3][u32 param][u32 page]` (16 B; default path degrades to `[u32=1][u32 page]` 8 B) **[P]** | builders `sub_713560`/`sub_713B10`/line 386814 — room-list request: filter via button state (remap 9→11/10→12 when `button_Filter_new`==4), param = selection (a2=9) or current page (a2=10..12), page/direction a4 ∈ {−1,0,1} normalized to 1 |
| 3003 | variants: `[]` \| `[u32=2]` \| `[u32=0][u32 arg]` **[V]** | `sub_60A9C0`, `sub_60AD60`, `sub_830260` — list refresh / mode request |
| 3005 | create-room variants: `[u32 0][u32 0][33 B name][17 B][u32][u32][+u8 gate][u32 -1][u32 -1]` (`sub_7121C0`, 74/75 B) or `[u32 1][u32 channel][33 B name][17 B][u32×4]` (`sub_7125E0`, 74 B) **[V]** | both carry name+17 B → legacy **room create** (M3 treats as alias of 8019). **M8e:** `sub_7121C0`'s sole caller = `sub_6F1310` case cmd1 — the **response to S2C 3004** (echoes the pushed record back; see 3004 row); `sub_7125E0`'s sole caller = `sub_6F1310` case **20** (internal cmd). `sub_655180` (ClubLobby twin, same layout, caller `sub_644C40` case cmd1) exists for the club channel |
| 3007 | `[u32 src][u32 f][u32 id(-1 or ≥0)][u32 a3][u32 a4]` = 20 B **[V]** | `sub_648920` + `sub_7127C0` — list/detail **query** (f=1 ⇔ id=-1); also fired by the 200-tick refresh path `sub_712E00` — answer with a 3002 burst (or one record for f=0,id≥0) |
| **8005** | `[u32 0][u32 roomId]` (8 B) **[V]** | `sub_712AE0` else-branch — **the room-list join opcode** (row double-click). `a2==-1` variant sends **`[u32 1]` = quick-join** (M6 fix: quickjoin/quickstart buttons — NOT leave-room; leave is `8007`); packed `[u32 1][u8][u32][u32][u8]` (14 B) form when `dword_11B6A84≠0` (channel-layer `sub_645C50` sends `[u32 0][u32][u32]`) |
| **8007** | `[u32 0]` (4 B) **[V]** | `sub_8124F0`/`sub_5E10A0`/`sub_AAE220` — **LEAVE room** (M6 RE: fired by room-back button only when in-room state via `sub_808DB0`; the not-in-room path sends `4001` instead). Server: remove player, `8008 [0]` ack to leaver, record/list refresh |
| **8019** | `[33 B room name][17 B sub][u8 flags@50][u16 stageCount][stageCount×u16 stage ids][+u32 if profile-slot==2]` **[P]** | `sub_712400` — **room create** (template form reuses the 3002 record blobs) |
| 8001 | `[u32 param][u32 direction]` (8 B) **[P]** | list pagination (a2=5→param; a2=6→page of mode-6 list) |
| 8009 | `[u32 3]` **[V]** | `button_cancelfind` — cancel matchmaking/find |
| 8013 | `[u32]` **[V]** | `sub_8119E0` |
| 8027 | `[u32 3]` (approx) **[P]** | `button_autoteamselect` — auto team select |
| **15301** | **empty** **[V]** | `button_Ready` / `button_ReadyCancel` → `sub_812190` — **ready toggle** (server flips state) |
| **6022** | `[u32 0]` **[V]** | `button_gamestart` → `sub_812240(1)` — **start request** |
| 6046 | `[u32 0]` **[V]** | `sub_812240(0)` — cancel start |
| 7093 | `[u32 1]` **[P]** | automatch start (cancel path also observed with `[u32]`) |
| 8053 / 8057 | **empty** **[V]** | 8053 = special-char list request (→ 8052, docs/09 §3.3); 8057 = recommend-mentor |
| 8063 | **empty** **[V]** | sent from Loading while profile+6744 (conn-B armed) — conn-B staged confirm |
| 8061 | `[fields of S2C 9001 after first dword]` **[P]** | emitted while processing 9001 — conn-B handshake relay |
| 4001 | `[u32 (roomState==5)][u32 0]` **[V]** | senders `sub_8123D0` (fires right after 4006 success) and `sub_5E0FA0` — room-enter complete / state confirm |
| 4003 | `[15 B name]` **or** `[u32 code∈{0,1,2}][15 B name]` **[V]** | `sub_6B2D10` (Invite), `sub_82DBC0` — join/invite accept |
| 4005 | `[15 B player name]` **[V]** | `sub_830090` — **join that player's room** (callers pass char names from friend/user lists, self-check vs profile+4057; NOT a password) |
| 5001 | `[u32 chatType][u32 len][text len+1 B]`; optional 15 B block between type and len when caller passes one **[V]** | `sub_5E8D70` — chat send (text sanitized to 1024) |
| 5031 | `[15 B charname@4057][101 B text][u32 target]` = 120 B **[V]** | `sub_5E8BC0` — whisper |
| 5033 | `[u32]` **[V]** | `sub_5E9060` |
| 15004 / 15009 / 15015 | `[]` / `[u16][u32]` / `[u32]` **[V]** | `03` §5.4; replies RE'd 2026-12-16: 15004→`15014` (server: refresh of the last 15013 NPC's list), 15009→`15008` state (verified; server: real rows, unknown key → status1), 15015 = no reply (state echo) |
| **6061** | `[u32 kind]` (kind 0 = MyItemShop `button_item`, 1 = ItemShop `button_myitem`) **[V]** | MyItem/inventory request → **server:** `6062` ack + `6066` **real** inventory from `character_items` (inventory wave) |
| **6101** | **empty** **[V]** | `button_skill` / `button_myskill` → skill panel request → **server:** `6102 [u32 0]` |
| **6113** | `[u32]` (arg = layer dword+7139, ignored) **[V]** | skill-panel open-time request (`sub_763D00` MySkillShop / `sub_85A840` SkillShop, empty there) → **server:** `6116` equip-pool list [I pairing] |
| **6115** | `[u32]` or **empty** (`sub_763DD0` / `sub_85A8F0`) **[V]** | skill list refresh request → **server:** `6114` equipped list [I pairing] |
| **6117** | `[u32 kind][u32 skillNo]` (8 B — the acted record's qword) **[V]** | equip/unequip action (`sub_766960`) → **server:** `6118 [0][kind][skillNo]` silent success (mutation not modeled) |
| **6886** | **empty** (sub_767860) | **ActionSlot tab (持有動作)** open/refresh request — the tab = `button_skill_radio` **child 2** (label baked in `myskillshop_base02.png` rect 369/230; the three tabs are 持有技能 / 持有FREE STYLE / 持有動作 — RE 2026-12-18) → layer state 7139=5 → fires trio 6886+6890+6888 → **server:** `6887` inventory [I] |
| **6888** | **empty** (sub_767AA0) | Key-slot list request (same trio) → **server:** `6889` [I] |
| **6890** | **empty** (sub_767D60) | Ceremony-slot list request (same trio) → **server:** `6891` [I] |
| **6892** | list==1: **7 B** `[u8 1][u8 op][u32 code][u8 slot]` (slot 1-based, free/row+1); else **6 B** `[u8 list 0/2][u8 op][u32 code]` (sub_769B10) | ActionSlot equip (op=1, from `button_skill_equip` with list = sub-tab `this+29656` ∈{1,2}) / remove (op=0, list from row band: rows 5..9→1, 15..19→2, else 0) → **server:** `6893` [I] |
| **6897** | **empty** (sub_76A2A0) | ActionSlot reset (`button_skill_reset` while state 7139=5) → **server:** `6898` [I] |
| **8724** | `[u8 want]` **[V]** (M7b) | `sub_5EE370` @258045 — owner match-config toggle: `(profile+5308 + want + 2) % 2` → 0 = time system / 1 = score system; gated `profile+6864 == 1` (room owner). **M7b server:** rebroadcasts `8725` + `8727` to the room |
| **8726** | `[u8 periods]` **[V]** (M7b) | `sub_5EE4D0` @258067 → `sub_5EE620` — owner score-periods ±1 (client clamps `1..3`, or `4..6` when `profile+4760 == 2` half-court) before send; owner + score-system only. **M7b server:** stores `room.periods` (clamped 1..6) + rebroadcasts `8727` |

### S2C (server → client)

| op | layout | handler behavior |
|---|---|---|
| 3004 | `[u32 type][33 B name][17 B sub][u32 id][u32 n][u8 flag]` = **63 B fixed record** (one per packet — no stride/list) **[V]** (M8e) | `sub_5FFB60` (case `0xBBC` in **both** Lobby `sub_6F4690` and Room `sub_80D250`): type ∈ {0,1,4,10,11} → `comp23`/`comp28` (fallback when 23 inactive) `vtable+160 = OnCommand(cmd=1, payload, len)`; {2,3,5..9,12,13} dropped; 14 → only if profile+5708==1. Target handler = **`CInterfaceLayer_Lobby::sub_6F1310` case cmd1** (vtable `0x1093684` slot **40 = +160** → `0x6f1310` proven in `tools/out/vtables.json`; comp23/28-instance-class link is [P] from payload-shape match): reads type@0 into a dead local (filter already applied), name@4, sub@37, id@54, n@58, flag@62 → mirrors flag to this+2448 → **responds with C2S `3005`** type-0 (`sub_7121C0`: `[u32 0][u32 0][name][sub][id][n][+u8 if byte_11B6A99][u32 -1][u32 -1]`, 74/75 B) — i.e. server must expect a 3005 echo after sending 3004 (server never sends 3004 today) |
| **3002** | see below **[V]** | `sub_709E00` — room list protocol |
| **5002** | `[u32 type][u8 flag][u32 if type==5][15 B sender][u32 textlen][text NUL]` **[V]** | `sub_819DD0` chat broadcast; type: 3=room, 2=club, 4=team, 9=alarm (sets sprite), 5=extra u32; text sanitized when `dword_11B6A80`; routed to scroll per type (0/1/3 general/room, 2 club, 4 team) |
| 4002 / 8008 | `[u32 status]` (+tail unused on success) **[V]** | `sub_81AE40`: status 1 → popup `T_MSG_MATCH_060`; status 0 → enter-room UI transitions (gates obj+1893/1894/2016; profile+5708 selects layer 57 vs 2) |
| **8006** (Lobby) | `[u32 code][u32][u32][u32][u32]` **[V]** (M8d) | `CInterfaceLayer_Lobby::sub_6F4690` case `0x1F46` → `sub_721470`: **tournament board** update. code0 → `profile+6604=1`, UI component pushes (cmd5→comp14, cmd1→comp77), `sub_8C1980(CTournamentBoard, code, a2[1], a2[3], a2[2], 1)` buffer config, board +226/+227=1, `profile+4824=0`; negatives → popup `sub_5E9920`: **−1→`T_TOUR_ERROR_01`, −2→02, −3→04, −4→05 (formats `a2[4]` seconds as h:mm), −5→06** (no −6/03/07 in this fn). Server never sends it (not tournament) |
| 4006 | `[15 B field1][15 B charname]` **[V]** | `sub_8306A0`: second 15 B **must equal profile+4057** (character name) → success path (obj+1893=1; then room state: 0/5 → `sub_8123D0`, 1 → `sub_8124F0`); mismatch → `T_MSG_MATCH_006` in chat scroll. **M8d: first 15 B is read into a local and never used** (dead field — any value OK; we send the room name) |
| 8060 | `[u32 flag==1][15 B name]` **[V]** | `sub_80F490`: flag==1 → obj+2148 = name, obj+2180=1; else 0 |
| 8056 | `[u32]` **[V]** | `sub_80F530`: obj+216 = value, obj+1894=1, then UI transition by obj+1228 state |
| 3052 | (body unused) **[V]** | `sub_80F640`: popup `T_MSG_MATCH_018` auto-close 900 |
| 5061 | opaque forward **[V]** | `sub_80F3E0`: raw body → layer-17 component as type 10 |
| 5002 | chat broadcast — exact layout **[V]** at §4 (`sub_819DD0`): `[u32 type][u8 flag][u32 if type==5][15 B sender][u32 textlen][text NUL]` | (stale pointer — full row lives with the other chat entries in §4) |
| 1501 (Lobby/Room/Channel) | same as Login variant semantics **[V]** | `sub_723EA0` / `sub_841350` / `sub_625F30` (bodies not re-read; Login variant is normative) |

#### S2C 3002 — room list protocol (exact) [V] (`sub_709E00`)

```
u32 @0   v110  group flag (0 → list at this+368, 1 → list at this+392)
u32 @4   v111  command
v111 == 0  (list init/reset):
   u32  category code c (v110=1: 0→mode9,1→10,2→11,3→12 | v110=0: 0→mode1,1→2,2→3,3→4)
   if mode ∉ {10 (v110=1) / 2 (v110=0)}: u32 total-count → this+572
   client clears list (sub_7263E0) and rebuilds (sub_715B30/sub_7167F0)
v111 == 1 or 2  (one room record — **M8d: client handles 1 and 2 IDENTICALLY**
   (shared case body at sub_709E00: upsert by room id — match → in-place
   update, else insert, then list refresh). No behavioral difference; we send 1):
   [entry, packed, 91 + 10·n bytes] where n = player count:
   u32  type/flags
   33 B name-ish blob
   17 B sub blob
   u32  ROOM ID      ← match key (client compares record[16] dword idx)
   u32  n = player count (inner loop bound)
   u32, u32, u32, u32, u8, u32, u32, u32, u16, u16
   n × { u32, u16, u32 }   (player slot: id, flags, sub)
v111 == 3  (list refresh variant — group-scoped, gated dword_11B6904==0)
v111 == 4  (list refresh variant — group-scoped)
```

#### Other list/info S2C packets

| op | layout | notes |
|---|---|---|
| 3006 (Lobby) | `[u32 code][u32 a][u32 b]` **[P]** | `sub_707E00`: code0+b0 → profile+4824=1 + UI enter; code1+b0 → other UI path |
| 3008 (Lobby) | `[u32][u32][u32 v51][u32 v50]` **[P]** | `sub_7083E0`: v51==1 && v50==-1 → … |
| 6006 (C2S) | `[empty]` **[V]** | initial channel-ready request — sole sender `sub_7120E0` (fired from `sub_707910` case0 = the 1004 LOBBY-layer handler; no u1/u2/type on the wire — the old "channel select" reading was wrong). Server: auto-join default channel + reply **6007** directly (the 6009→6121→6007 refresh chain is for later tab requests) |
| 6007 (Channel) | `[u32 tab][u32 n][n × 78 B]` **[V]** | `sub_6181C0`→`sub_6321D0` **CHANNEL LIST** (RE 2026-12-16 — NOT a user list: fields are channel name/level-band/occupancy). Record (packed, `sub_6321D0` Src walk): `u32 id@0`, `41 B Big5 name@4`, `u32 pop@45` (occupancy bar ← live online count), `u32 cap@49`, `u32 minLv@53`, `u32 maxLv@57` (→ `textgroup_channel_level` `"%d - %d"`), `u16@61`, `u8 open@63` (0 → `vartexgroup_channel_closed`), `u8@64/65`, `u32@66/70/74` (UNVERIFIED-0). Feeds `scroll_channel_list` (4 rows/page) + `button_channel_list_select_1..6`. **Replacement semantics**: handler clears the container first (always full-list). `tab` = channel **list tab** — `sub_633330` compares it against the current `button_channel_list_tab` state (0→0,1→1,2→3,3→2) to decide UI refresh (echo of C2S 6008 `u32` / `conn.listTab`; initial 6006 + 4001 use 0). **Server (implemented)**: `CHANNEL_DEFS` (server config, DERIVED — see `state/channels.ts`) + live pops; full 6007 broadcast to other channel members on enter/leave/disconnect (`world.broadcastChannelList`) |
| 6008 (C2S) | `[u32 tab]` | channel-list UI → `sub_631400` composer (refresh `sub_631400` / auto `sub_6233C0`; tab state remap 2↔3 client-side); reply = **6009 code0** (store `conn.listTab` + refresh), then the client fires **6121** → server answers **6007** for that tab (full chain RE'd 2026-12-16) |
| 6121 (C2S) | `[empty]` | **list request** fired by `sub_5E9130` after every 6009 code0 (tournament gates first); no client-side reader exists → server-only consume → replies **6007** for `conn.listTab`. Implemented 2026-12-16 |
| 6009 (Channel) | `[u32 status]` then **(per status)** — see note **[V]** (M8e full) | `sub_61FB00` league/club result; shared head **RE'd 2026-12-17**: client composes `Source = [16B head@19][15B tail@4]` (memcpy @4→Source[16..30], @19→Source[0..15]) + `v101=u32@35`, record payload@39. **code 0** → `sub_5A7D80(profile, Source, v101)` = **strcpy → profile+596 = reconnect HOSTNAME, profile+852 = v101 = reconnect PORT** + `sub_5E9130` refresh (no record). Consumers: `gethostbyname(profile+596)` + `sub_C6E590(ip, profile+852)` in the **S2C 6082** reconnect paths — `sub_620760` Channel @281315 (case 0x17C2), `sub_A72F90` Logic, `sub_6AE650` IDCheck (sends 1003), base `sub_5F2D40` ("Process_EnterChannel TCPClientDisconnected!") — with `profile+5708==2` the Channel path switches to the **config pair** `sub_5A7E10` (profile+336/+592, written from globals `dword_11B6C60/C6C`); tail@4 = hostname split continuation (head NUL-terminated ≤16 B; empty head ⇒ strcpy stops at byte0). **Server:** `gameHost` + `conn.listenPort` (RE fix — the old charName-in-@4 reading was wrong). **−42** → **exactly one** 201B record @39 (no count field, no loop) + `Source→this+304`, `this+320 = v101` + comps 1/19 (`sub_7855F0(comp19, this, 200,0,0)`). **−41** → one 201B record + comps 1/19/51 (`sub_6331E0(comp51,1)`). *(2026-12-17 completion:)* the 201 B is a **null-terminated Big5 string** (comp19 field ← `sub_4459C0` string assign; `strcpy(this+304, [16B@19][15B@4])` order) = server notice text. Event200 handler (`sub_618C30`): flag≠0 → `sub_5A7D80(obj, this+304, this+320)` + **`sub_5E9130` → C2S 6121** (so −42 also enters the list-request chain); flag==0 → clear name/`this+320` + `sub_6331E0(comp51,1)`. Logic layer mirrors: `sub_A72440` (6009 reader) does the same −41 handling and its default path **sends 6121** via `sub_C6E650(32118, 6121, …)`. **else** → message popup via `sub_784FF0/784EB0/7855F0` + `CInterfaceLayerCommand(comp1,1,comp19)` + `sub_788350`: −1→`MATCH_034`, −2→`LEAGUE_002`, −3→`CLUB_022`, −4→`TOUR_ENTER_ERROR_01`, −5→`TOUR_ENTER_ERROR_02`, −6→`CHAR_010` (−5/−4 also read the u32@39 — the would-be record field — into a dead local while formatting), −21→`LEAGUE_001`, −22→`LEAGUE_006`, −23→`MATCH_018`, −24→`LEAGUE_005`, −25→`LEAGUE_007`, −26→`LEAGUE_012`, −27→`LEAGUE_013`, −28→`LEAGUE_014`, −30→`CLUB_041`, −31→`LEAGUE_015`, −32→`LEAGUE_016`, −34→`LEAGUE_017`, −35→`LEAGUE_018`, −36→`LEAGUE_019`, −37→`LEAGUE_020`, −38→`LEAGUE_012` (−33/−29/−7..−20/−39+ → default, no popup) |
| 6010 (C2S) | `[u32 channelId][17B pass]` | **enter-channel confirm** fired by `sub_6320D0` right after 15402 status0 (memcpy node name/flags → profile first); pass = gated-channel input (empty here). Server validates against `CHANNEL_DEFS` (db char level vs band, live pop vs capacity) → join + **6009 code0** (+ broadcast). **Reject signal RE'd 2026-12-17: 6009 [−23]** → sub_61FB00's popup table maps −23 to `T_MSG_MATCH_018` 「等級不符合，無法進入該頻道。」 — the same text the client's own local gate shows on 15402 status≠0 (level check runs there only); the old code0-on-reject was silent [bug fixed]. Capacity rejects use the same −23 (the only channel-enter reject text in the table) [I]. Implemented 2026-12-16 |
| 15401 (C2S) | `[41 B = profile+1416 prefix]` | **enter-channel select** — `button_channel_list_select_N` → `sub_6316D0` (sole sender); does NOT name the channel (that arrives later in 6010) → server replies **15402 status0** (accept) [I]. Implemented 2026-12-16 |
| 15402 | `[u32 status]` | enter-channel result — readers: Channel `sub_618250`→`sub_6317E0` (status0 → fire 6010 + store name/flags; ≠0 → local `T_MSG_CHAR_001`/`T_MSG_MATCH_018`/`T_MSG_MENTOR_003` pops) + Logic `sub_A723B0` = **thin forwarder**: if comp51 active (`sub_633310`) → same `sub_6317E0`, else drop (RE 2026-12-17 — pair closed) |
| 6011 (Lobby) | `[u32 type==1]` + 71 B head + `[u32 n][n×u32 id][u32][u32]` **[V]** (M8e full) | `sub_70D5E0` = `CInterfaceLayer_Lobby::Process_CharFeature` (debug string "InterfaceLayer_Lobby.cpp:8805"); type≠1 → no-op. Head: 4×u32 (dead locals), 15B name→profile+4057, u32→+4236 (Lv), u32→+4436, u32→+4248, u32→+4252, u32→+3912 (via +1416 base), u32→+3916, u32→+4256, u32→+4072, u32→+4076, u16 (dead), u16→+4268. Then byte profile+6699 gates pure-UI button visibility (item/skill/cash/gacha/club/mailbox, or comp cmd3 forward). **Count = u32 `n` (≤ any), each entry = plain u32 id** resolved `sub_557630` into the char-feature list (profile+4056+28, cleared first); **tail = u32→profile+4240, u32→+4244**; everything after is UI refresh (champion-count text `T_TOUR_CHAMPION_COUNT`) — **no further payload reads**. Total = **`87 + 4n`** B (re-derived 2026-12-16 from `sub_70D5E0`: 4 type + 71 head + 4 n + 4n + 8 two-tail; the former `83 + 4n` omitted one tail u32) |
| 6012 (C2S) | `[u32 id]` | Item/Shop UI feature query (`sub_6DB7A0`/`sub_714EF0`/`sub_74C180`/`sub_AAFA00`… — all `sub_C6E600(6012,…)` senders); reply = **6011** type1 (6011's receivers are exactly these UIs + Lobby/ClubLobby). RE'd 2026-12-16 |
| 6013 (Channel) | `[u32==1]` **[V]** | `sub_6215D0`: ==1 → popup `T_MSG_CHAR_002` = **"點選[創造角色]創造新的角色。"** (text_data.pak extraction 2026-12-16) — the no-character gate |
| 6017 (Room) | type-switch **[V]** (M8e): **t1 ADD** `[u32 1][u32 a@4][15 B name@8][u32@23→+736 iChief][u32@27→+704][u16@31→+708][u16@33→+710][u8@35→+700][u8@36→+701][u32@37 iLevel→+684][u32@41→+976][u32@45→+692][u32@49→+688][u32@53 iCharacterType→+24][u32@57 iFace→+28][u32@61 iHeight→+32][u32@65 n][n×u32 equip-id][u32@69 iClubNum→+904][u32@73 iEmblemNum→+908][u32@77 iClubGrade→+912][u32@81 iUniformNum→+916][17 B sub@85][6×u32 Mission1-6→+928..+948][u32@109 iClubLogo→+48][u32@113 iSlotNum→+696][u32@117→+920][u32@121→+924][u32@125→+992][u32@129→+996]` = **150 B at n=0** (RE'd 2026-12-16 — the row previously claimed 33 B; the client reads unconditionally, `a3` length unused; our `build6017Type1` 150-B form is exact); **t2 UPDATE** `[u32 2][u32 a@4][15 B name@8][u32@23][u32@27][u16@31][u16@33][u32@35][u32@39]` (43 B); **t3 DELETE** `[u32 3][u32 a][15 B name]`; **t4 CLEAR-ALL** header only (8 B) | `sub_813C60` = `CInterfaceLayer_Room::Process_RoomUserList` ("RoomUserList.log" writes `Update User`/`iChief = %d` — live-observable). Common prefix `a@4 → member+16` (slot), **`u32@23 → member+736 = "iChief"`** (0/1/2 — the value `sub_834880` returns; gates 6025/6047 tails), `@27 → +704`, `@31 → +708`; t2 adds `@33 → +710`, `@35 → +48`, `@39 → +696`, slot-change → actor visuals (state5 → random `EVENT_FACE_*`), self && `dword_11B690C` → `this+1852 = (+704==1)`; t1 find-or-create member (`sub_5A7FD0`) + DGrpActor (+720 ptr, +728=0.1f), t3 tears down picture frames, t4 clears the whole list. Same prefix in twins: Lobby `sub_B0BE80` (case `0x1781`, longer roster tail incl 17 B sub-blob), VSLobby `sub_AA1BB0`, logic `sub_982800`. **IMPLEMENTED (M8e tail+)**: server sends **t4-then-t1 burst** on room enter (create/join; `iChief=0`, `n=0` default avatar), **t1** for the joiner to peers, **t3** on leave/disconnect (`world.leaveRoom`) — occupancy live-verify. Still deferred: in-match TeamMemberInfo `iChief=1` flow + equipment `n>0`. **Occupancy paths (M8e follow-up):** in-match roster = inner **1101** `ProcessPacket_UserLogin` (client-composed `sub_A4DA90` ← send-dispatch `sub_A4BE60`; logic `case 0x44D` in `sub_97EB90`/`sub_A30320` → find-or-create) — **relayed by our 9004/9005** ✓ (only while bound/in-match); room-lobby avatars = **6017 only** (slot frames bound via `sub_837170`, t3 clears). ⚠ **Do not send 6017 blind**: `iChief` is read by conn-B send-gate `sub_A3AD00` (self-member `+736==0` → returns 0 when `profile+4824!=1`, suppressing server-state transmit; also early-outs on `+6744==1`/`+4760!=0`; callers `sub_A35060`, `sub_A3AF50`, lobby `sub_6A7C00`) — pin the 0/1/2 meaning live (`RoomUserList.log` prints `iChief = %d`) before implementing |
| 6021 (Room) | `[u32 status]` **[V]** | `sub_80E3B0`: −4/−5 → `T_MSG_PRACTICEROOM_ERR_02`, −6 → … practice-room errors |
| 6077 (Channel) | `[u32@0][u32 SP@4][u32 BP@8]` **[V]** | `sub_6216D0` → profile SP/BP display (`text_userinfo_sp/bp`) |

#### Room status / match-start S2C (M4 relevant)

| op | layout | notes |
|---|---|---|
| 6025 / 8070 | `[u32 code]` **[V]** (M8d table + M8e tail/startgame) | `sub_818590` — **shared** Room case `0x1789`(6025)/`0x1F86`(8070) (code → `this+2136`): pre-branch **`code ≠ −8 && room state(this+1228)==4` → `T_MSG_MATCH_077`** (chat scroll); then if code≠0: hide `vartexgroup_ping`[0..9] + UI cmds; code table → chat scroll: **−1→`T_MSG_NET_012`, −2→`T_MSG_NET_025`, −3→`T_MSG_LEAGUE_008`, −4→`T_MSG_LEAGUE_009`, −5→`T_MSG_LEAGUE_010`, −6→`T_MSG_NET_013`, −7→`T_MSG_NET_014`, −10→`T_MSG_NET_025`** (−6/−7/−10 additionally re-show via comp1/19 command + `this+1924=0`); −8/−9/positives → no code message. **M8e tail (code≠0):** gate `sub_834880(self)` = self-member **`+736` ("iChief", fed by S2C 6017 @23; 0 if no member record)**: **==1** → `this+1884=1`, `this+1853=0`, f32@+1888=0, comp446/447 set, **state4 → comp448 + `button_quickinventory` + `button_skillbag` shown**; else → comp447 off, state4 && `==2` → comp448, `dword_11B690C` → comp462 on. **M8e: code0 ≠ "store only" — it is the STARTGAME path** (corrects M8d): `CInterfaceLayerCommand(4,0)` + logic/render pushes keyed by role `profile+4740` (==16 → one pair, ==128 → another, default → third pair + `this+160=1`), writes client **`start.log` = `S2C_STARTGAME_REQ\t6025\tProcess_StartGame\tLogicLayer Start`** (live-observable), then if `dword_11B69A8` → match-net bring-up (`sub_A00C90/A01000/A02D90` + addr profile+4756/6768/6772) and **registers every room member as peer** (`sub_A023C0` over member list) — skipped when `profile+6744` (conn-B already armed by 8066). **Our server sends 0 (accept → startgame) / −1 (reject → NET_012)** |
| 6030 | `[u32 n][n × [15 B name + u8→member+712 + u8→+713 + 5×u32 (+716/+20/+16 slot/+32/dead-read) + 14×u32 (+52..+104, own name mirrors profile+40..) + 5×u32 (→ member+808/+744 equip ops `sub_5B94E0/5B9560`)]] + [u32 k][k × [u32][u32] → profile+1732/+1736] + [u32 trailing → `sub_549CA0()+84]` = **113n + 8k + 8** **[P]** | `sub_816B00` @498132 (Room case `0x178E`; twins Lobby-UI `sub_70FC30` @385350 / logic `sub_B0D6D0` @848543 (route: `profile+6744≠0`) / VSLobby `sub_A8BEE0` @788472) — fills the member records + pushes the snapshot-name list (stride 7) + computes the face-cluster flags (`sub_582490` face→category; see 6896) + **fires C2S 6895**. Constraint: every name must resolve to an existing member (null lookup skips the field reads → stream desync) [V] |
| 6033 | `[u32 × ~6]` **[P]** | `sub_819BF0` — stores into room obj (incl. +4752/+4756 region) |
| 6039, 6142, 6144, 6146, 6171, 6186, 6222 | `[u8 flag][+u16 if flag==1]` **[V]** | `sub_A6C560`/`sub_81B900`: flag 0 → popup `T_MSG_FRIEND_007`; flag 1 → forward raw to layer-32 component |
| 6041 | `[u32 …]` **[P]** | `sub_81BAC0` |
| 6047 | `[u32 code]` **[V]** (M8d table + M8e tail) | `sub_819600` → chat scroll `textscroll_chat`: **code0 → state(this+1228)==5 ? `T_MSG_MATCH_055` : `T_MSG_MATCH_029`; code1 → state==5 ? `T_MSG_MATCH_056` : `T_MSG_MATCH_024`; code≥2 → `T_MSG_MATCH_012`**. **M8e tail (full):** if state4 → show `button_quickinventory` + `button_skillbag`; then gate `sub_834880(self)` (self-member +736 "iChief" from 6017): **==1** → same UI set as 6025 (`this+1884=1/+1853=0/f32+1888=0`, comp446/447, state4 → comp448) + **`sub_831840(this)` refresh**; else → comp447 off, `dword_11B690C` block (state≠5 → comp447 off; `profile+5708≠1` → `profile+4752==6 || state5` ? comp462 off : comp462 on×2), state4 && `==2` → comp448; finally **hide `vartexgroup_ping[0..9]`** — same ping hide as 6025 |
| 8004 | `[u32 cmd][u32 …]` **[P]** | `sub_834150` — room state: cmd0 → obj+260 = 0/1, obj+248 = next u32 |
| 8010 | `[u32][u32 flag]…` **[P]** | `sub_8350E0` — enter-room transition (plays "RoomIn", `T_MSG_FRIENDLYMATCH_01` when `dword_11B6AFC==1`), `sub_805F10(4)` |
| 8064 | **empty (body unused)** **[V]** | **game end → result screen** (M6): Logic pump dispatches `8064`/`8107`/`8280`/`8405`/`7013` → `sub_A2C910` "GameENDPacket" (logs `GameEnd Gamemode`, switches to layer 57/2). `8107` = return-to-lobby end (clears profile+4824, the 8007-vs-4001 gate), `8280` = error end + `T_MSG_NET_045`, `8405` = tournament end. Server sends plain `8064` when the match finishes |
| 8012 | `[u32 code][33 B name]` **[P]** | `sub_836890` → `T_MSG_MATCH_009` / `T_MSG_MATCH_079` |
| 8014 | `[u32 code][u32 data1][u32][u32][u32]` **[V]** (M8d exact — supersedes the old "error codes" claim) | Room `sub_834A90`→`sub_8429B0` / VSLobby `sub_A8A130`→`sub_AB4410`: **pure state machine, NO messages, negatives are no-ops. `code0 && data1==0` → accept** (Room: `this+2180=1`, `sub_805F10(this,1)` = **room state 4→1**, widget enable if `profile+4760==2 && state≠0`; VSLobby: state1068=3 + tick); `code0 && data1≠0` → **packet is a NO-OP** (only pre-resets `this+2144=0`, `button_challenge=0`); `code1 && data1==0` → cleanup (`sub_805F10(this,2)`, chat clear if `profile+5708==1`, …); `code2 && data1==0` → abort path. **Server must send `data1=0`** (fixed M8d — stage id there disabled the accept path) |
| 8601 | `[u32 code][u32][u32][u32][u32]` **[V]** (M8d exact) | `sub_834B00`: code0 → `sub_8C1980(...,0)` result-buffer config; **−1→`T_TOUR_ERROR_01`, −2→02, −3→04, −4→05 (formats `a2[4]` seconds), −5→06, −6→07** (switch skips 03); VSLobby twin `fn00AAF050` same table. Tournament/result errors only — server never sends it |
| 8017 | (body unused) **[V]** | `sub_835400` → `sub_842C80` + `sub_5EC450` UI transition |
| 8024 | `[u32][u32 → obj+1960][33 B name][17 B sub][u32 → obj+212][n × (u16, u16)]` **[P]** | `sub_8132F0` — room record (name/sub/stage pairs), category switch mirrors 3002 |
| 8050 | `[u32 flag]` **[V]** | `sub_83CF10` → profile+4264 = flag |
| 8703 | `[u16 ==0 …]` **[?]** | `sub_80F370` |
| **8725** | `[u8 system]` **[V]** (M7b) | `sub_5EE440` @258053 (interface dispatcher `005ECE70` case `0x2215`) — profile+5308 = match system (0 = `T_MSG_TIMESYSTEM`, 1 = `T_MSG_SCORESYSTEM`); room UI refresh `(*this)[31]`. **M7b server:** pushed on room enter + match start, and on owner `8724` |
| **8727** | `[u8 a][u32 b]` — u32 **unaligned @1**, 5 B total **[V]** (M7b) | `sub_5EE6F0` @258131 (case `0x2217`) — time system: `a` → profile+5312, `b` → profile+5316 = **match duration seconds** (game init `fn00A452F0` @756105 sets HUD clock `this+192 = b`, halved on half-court `profile+4760 == 2`); score system: `a` → profile+5320 (periods), `b` → profile+5324 (target; profile+5328 = `b/2` derived). System 2 → fixed 180 s; mode-bits `profile+4740` ∈ {260,288}→180, {516,544}→240, {1028,1056}→300, `&1/&2`→300, `profile+4752`∈{6,7}→300. **M7b server:** `MATCH_SECONDS` (default 300) / `SCORE_TARGET`×`SCORE_PERIODS` |
| 9301 | `[u32 code]` **[V]** | `sub_5FCCF0` → `T_MSG_SWEARREPORT_01/03/04/05` |
| **6062** | `[u32 status]` — 0 ⇒ open shop panels (layers 16/14/61); −2 ⇒ `T_MSG_NET_033`; other ⇒ `T_MSG_NET_029` **[V]** | `sub_6D3520` @358270 — shop open-ack (ItemShop + MyItemShop switch 0x17AE). **M7a answer:** `[u32 0]` |
| **6066** | `[u32 mode][u32 totalCount][u32 scrollPos][u32 n]` + `n ×` variable record: `[u32 rec0][u32 itemCode][u32@52][u16@56][u32 cat@60][u32 tag]` (+3×u32 if tag 1/-2 = time payload @68/72/76; +1×u32 if tag 2 = stack count @80) `[u32 type@84][u32@88][u32 badge@244][u32 k@248]` + `k×(u32,u32,u32)` + `[u8 state@252]` — **39 B fixed shape when tag=0,k=0** **[V]** (inventory wave 2026-12-17 re-verified against renderer `sub_74C330`; **rec0/@52/@56/@88 RE'd 2026-12-17**: **rec0 = item INSTANCE id = `character_items` rowid** — click `button_itemlock` → cmd28 lock carries it, feed gate `rec0 ∈ (−10,0)`; **@56 = item-lock flag** → `button_itemlock_%d` vs `button_sell_%d` badge; @52/@88 never read [V]) | `sub_749330` @410105 — MyItemShop inventory list (switch 0x17B2). Renderer semantics: itemCode → `u{code}.png` sprite + name via `sub_5E9BF0` (client-side, NOT on the wire); cat 0 = plain → badge switch @244 case0; tag 1/-2 → time text (@68 = −1 permanent), tag 2 → stack @80; type@84 = info-panel group (−1 = hidden, 0/20/957/4100–4200 special tables); k-rows = stat lines (T_INFO_DATA_065+); state@252 ∈0..3 badge. **Server now REAL** (migration 004): records from `character_items` (DERIVED starters, **id = rowid**), header mode = 6061 kind echoed [I], totalCount = real count, scrollPos = 0. **CONFLICT [V]**: `CInterfaceLayer_Item` case 0x17B2 (`sub_AF63A0` @838949) parses a different record (u32,u32,u32,u32,tag … k×2u32, no u8) — but the Item layer never sends 6061 (senders = MySkill/Skill/RandomCard/SpecialClothes/CoachCard shops → MyItem view), so the MyItemShop shape is normative for our replies |
| **6102** | `[u32 status]` — 0 ⇒ open skill panel (branch on layer `+5168`: 1 → layer 20, 2 → layer 27) **[V]** — **status ONLY, no list** (re-verified: `sub_70BE00` Lobby / `sub_859B60` SkillShop / `sub_75F650` MySkillShop all branch on `*a2 == 0` and drive UI commands, zero payload reads past status) | `sub_6D3960` @358383 — skill panel ack (ItemShop switch 0x17D6). **Answer:** `[u32 0]` |
| **6114** | `[u32 n] + n × [u32 kind][u32 skillNo][u32 stored][u32 k][k×(u32,u32)]` **[V]** (inventory wave) | `sub_75F860` @419304 (MySkillShop switch 0x17E2) → fills `scroll_myskill_unequip_list` = **currently-EQUIPPED skills** [I]. kind/skillNo → `sub_5EA1A0/5EA480` (kind==1 → "training" table by no, else "skill" table key `"no+kind"` — both loaded from skillshop.txt); k-pairs → `sub_5F69D0(textKey, signedValue)` stat lines (no source → k=0 honest). **Server:** REAL rows from `character_skills equipped=1` — reply to **C2S 6115** [I pairing] |
| **6116** | `[u32 totalOwned][u32 nCounts=3][3×u32 catCounts][3×i16 hours][u32 m][m × (u32 kind, u32 skillNo, u32, u32 k) + k×(u32,u32)]` = **30 + m×16** | `sub_762260` @420177 (MySkillShop switch 0x17E4) → fills `scroll_myskill_equip_list` = **equip POOL** [I]. **RE'd 2026-12-17 (render `sub_760DE0` @419964):** totalOwned feeds `(total-1)/20+1` pages + the 20/20 full check; the 3 catCounts segment rows **cumulatively** (row→cat via `idx >= c0`, `>= c0+c1` …, sum must cover m — **sole read is the hour label @419957, NOT a tab filter**; band meaning [V]) and **3×i16 = per-category hours shown as `T_INFO_DATA_300` "%d小時" with −1 = blank** (the `word == −1` check hides the widget). **Tabs pinned 2026-12-18** (`button_skill_radio` 3 children, labels baked in `myskillshop_base02.png`): child0 = **持有技能** → state 7139=2 → 6113[2]; child1 = **持有FREE STYLE** → 7139=3 → 6113[3]; child2 = **持有動作** → 7139=5 = ActionSlot mode (equip list hidden, own band 6886+ — no 6113). **Server:** REAL rows; counts = (m,0,0) single category; hours = (−1,−1,−1) honest-blank (no hour economy) — reply to **C2S 6113** [I pairing] |
| **6118** | `[u32 status][u32 kind][u32 skillNo]` = 12 B; status −3 adds `[u32]` tail (T_MSG_ITEM_012 name pair), −2/−4 = error popups (T_MSG_ITEM_111/055/072), status 0 = default → silent no-op **[V]** (inventory wave) | `sub_763580` @420543 (MySkillShop switch 0x17E6) — equip/unequip ACTION result. **Reply to C2S 6117** `[u32 kind][u32 skillNo]` (the acted record's qword, `sub_766960`); server answers status0 — equip MUTATION not modeled, refresh round-trip returns the same static DERIVED state [I] |
| **6887** | `[u16 n][n × [u32 code][u8 panel][u32 sec]]` = 2+9n | `sub_767910` @422364 — **ActionSlot inventory** (reply to C2S 6886): panel 1 → Key list (this+29660), else → Ceremony list (this+29676); sec → `text_ActionSlot_Inventory_period%d` via `sub_769FE0` (formats seconds → `%d 天`/`%d 小時`/`%d 分鐘`, T_INFO_DATA_616/617/618). **Server: n=0 honest** — action codes (10010001.., actionslot.txt, 87 rows) exist only as a catalog: no ownership table, absent from item_defs [I] |
| **6889** | `[u16 n][n × [u32 code][u32 sec]]` = 2+8n | `sub_767B50` @422418 — **Key slots** (reply to 6888) → widget rows **5..9** (≤5; `button_skill_remove` maps rows 5..9 → list 1); empty slot = code −1 (`!= -1` gate @423237). **Server: n=0** (no slot model) [I] |
| **6891** | `[u16 n][n × [u32 code][u32 sec]]` = 2+8n | `sub_767E10` @422502 — **Ceremony slots** (reply to 6890) → widget rows **15..19** (fixed 5; remove maps 15..19 → list 2). **Server: n=0** [I] |
| **6893** | `[i16 status][u8@2][u8@3][u32@4][u8@8]` = 9 B (tail read but never used → zeros) | `sub_769E20` @423408 — **ActionSlot equip/remove result** (reply to C2S 6892): status 0 → client **re-fires 6886+6890+6888** (full refresh); **−2 → `T_INFO_DATA_628`「動作欄位不足，無法繼續裝備動作。」**, **−3 → `T_INFO_DATA_629`「示威動作必須要裝備上取消中的一個。」**; −1 = silent. **Server: status0** (no-op; unreachable while inventory empty) [I] |
| **6898** | `[i16 status]` = 2 B | `sub_76A350` @423600 — **ActionSlot reset ack** (reply to C2S 6897): status 0 → client re-fires the trio. **Server: `[0]`** [I] |
| 6895/6896 | **6895 C2S `[empty]`** — fired by each layer the moment its **6030** snapshot reader finishes (Room `sub_816B00` @498132 · VSLobby `sub_A8BEE0` @788472 · logic `sub_B0D6D0` @848543 (Lobby dispatch `0x178E` routes here when `profile+6744≠0`) · Lobby-UI `sub_70FC30` @385350; senders `sub_7252D0` @393774 / `sub_843190` @517606 / `sub_AB4530` @806450 / `sub_B0E2D0` @848851 — byte-identical bodies, no payload) = **"snapshot applied" ack** (each reader first stores the snapshot's trailing `u32` → `sub_549CA0()+84`). **6896 S2C** = the reply; **no global header** — the player count comes from the client's stored snapshot-name list (pushed by the matching 6030 reader; stride 7; Room layer+554 dword · VSLobby +623 · CObserverSystem +169 · **Lobby-UI fills layer+876 but no6896 reader consumes it [V]**), which the reader walks and then clears (`sub_726170`). Bodies: Room `sub_843240` @517623 · VSLobby `sub_AB45E0` @806468 · Lobby `sub_B0E380` @848869 (dispatch `0x1AF0` routes via `CObserverSystem` singleton getter `sub_68E9F0`) — identical. **Per player**: `3 × [u32 A][u32 B][u32 C]` (record[7]=A → member+1000 stride-52 container via `sub_436370`; record[10]=j∈{0,1,2}; B only gates `A++` when member `byte700==1 && B==−1`; **C read-but-unused**) + `[u16 k]` + `k × [u8 type][u32 D][u32 E][u32 F]` (record[7]=D, record[9]=type, record[11]=E; **F read-but-unused**; when `byte700==1`: `type==1 && F==−1 → D+1`, `type==2 && E==−1 → D+3`) via `sub_436610`; **type==2 additionally registers into `CActionSlotManager`** singleton (`sub_549350`/`dword_11A8EC0` — PyClassInformer) via `sub_436AD0`. `byte700` = the member's 6017-t1 `@35` field. **Consumers**: `CRenderCharacter::sub_919710` → case `0x24` `sub_9231E0` (queries the manager's current key `+20`, renders the record's string = `sprintf("%d", key)` with mode±3 band-shift when record[11]==−1: mode1 `key%10≥4 → −3`, mode2 `key%10<4 → +3`; mode = member byte700) and case `0x25` `sub_923640` (plays anim-cat 37 = `N_VICTORY_1/2`); `sub_4A0DB0` (container+40==2 → manager+20 = container+44, then action vcall +196 with type/value); `CLogicCharacter::sub_4E6EB0` (gates event-36 on manager counts `+40/+44` and face-cluster flags `+32/+36` — computed by the 6030 tail: per slot-group (`member+16`∈{0,1}) among members with int16@710<1, face CATEGORY via `sub_582490(iFace@28)`; ≥3 in group && ≥2 share the first category → flag=1); `sub_A229C0`/`sub_A231C0` (≤3-iteration formation positioning ±π/2). **Gameplay meaning [V]** (ActionSlot/WinCeremony state sync — `sub_436750` maps event ptrs → `"20200014"` / `"EVENT_CEREMONY_WIN_03"`). **Server: gated on 6030** — the chain is unreachable (we never send6030; its purpose/trigger [I]; blind-send unsafe per the 6017 precedent), so no builders/handlers ship this wave |
| 6064 | `[u32 status]` **[V]** (M8b) | case `0x17B0` in **both** shop dispatchers → `sub_6DB4E0`: status 0 → open commands to components 1/61/19 (+57/2 via profile+5708), clears layer +161/+148; other status → no-op. Server currently never sends it (shop opens via 6062); if ever needed: `[u32 0]` |
| 8404 | two u32 result params **[?]** (M8b) | `Process_TournamentGameResult` = `fn005F9BC0` @263647 (case `0x20D4` in `fn005EB290`) → result store + component 2/62 popup via `sub_5FFDD0`; family 8403/8405 (tournament end). Server never sends tournament packets — ignore stance unchanged |

#### Stage-logic S2C (dispatcher `00A60CD0`, 210 cases — in-game layer)

| op | layout | notes |
|---|---|---|
| 15008 | `[u32 0][u16 keyA][u32 keyB@6][u16 v44][u16 n1][n1×(u16,u32,f32,f32)][u16 n2][n2×(u16,u32,u32,u32)]` = **16+14(n1+n2) B** **[V]** (RE 2026-12-16; row math corrected 2026-12-17 — `sub_A6F3E0` reads the objective row as **14 B** (u16+u32+2×f32), the M5-era "12·n1" was wrong) | recv pump `case 15008` → `sub_A6F3E0`: status0 → quest-key (keyA,keyB) lookup `sub_AD64B0` (miss ⇒ create `CDataMyQuest`, key → +4/+8, v44 → +30); objective rows → `sub_AD4F00` (u16+u32+2×f32); reward rows → `sub_AD4FA0` (u16+3×u32); status≠0 ⇒ reads nothing (inert). **Reply to C2S 15009** (Mission `button_msg_yes`). **Server now REAL**: status0 + rows from `quest_objectives`/`quest_rewards` (migration 003; unknown key → status1 inert) |
| 15010 | `[u32 type==0][u16 questId][u32 param]` = **10 B packed** (param read unaligned @6); other types ignored **[V]** (M8e fix) | recv pump `sub_A60CD0` `case 15010` → `sub_A70070` redirect → comp62 `sub_5ECE70` `case 0x3AA2` → **`sub_5F4970`** (NOT `sub_A6FAA0` — M5 attribution corrected; `sub_A72340` does not exist in the export). Gate `dword_11B680C` (stage-gate); type0 → quest-mgr **erase entry (questId, param)** (`sub_AD6340` — vector remove by elem+4/+8 match) + `sub_5F4B70` which, if `comp62+2264 ≠ 0`, **auto-sends C2S `15015 [u32]`** back; then (type or not) shows comp66. **Server now REAL** (10 B `[u32 0][u16 keyA][u32 keyB]` echoing the accepted key) → client erases the offer entry; expect the 15015 echo |
| 15012 | `[u32 type==0][u16 v30][u32 v31][u16 v32][u16 n][n × (u16 id, u32, u32, u32 amount)]` **[V]** (M8e full) | recv pump `case 15012` → **`sub_A6FAA0`** directly (sole caller). v30/v31 = quest key `(u16, u32)` looked up via `sub_AD64B0` (elem+4/+8) — **miss ⇒ whole handler aborts (pure no-op)**; v32 is read and **never used** (skip field) — the M8e "v31/v32" answer: v31 = key param stored/erased, v32 = dead. n>0 rows: 14 B each `[u16 type][u32 x][u32 y][u32 amount]` stored via `sub_AD4FA0`; amount>0 accumulates into **profile +3912/+3916/+3920** (dwords `v27[624..626]`, base = profile+1416) for type 1/2/4 — the same +3912/+3916 slots 6011 writes, then quest name → `T_MSG_QUEST_12` popup + comp66 show. **Server now REAL**: status0 + the quest's `quest_rewards` rows (client applies + server persists `characters.points/game_money/trophy` per type1/2/4); unknown/never-accepted/already-completed key → **status1** (client early-error) |
| 15014 | `[u16 n][n × record]` **[V]** *(RE 2026-12-17 fix: header is a **u16** — reader `_WORD *a2`, `v43 = *a2`, `Src = a2+1` = +2 B; the M5 "dword count" note was wrong; `[u32 0]` only worked because n=0 reads the same low u16)* record = `[u16 a][u32 qkey][u16 b][u16 m][m × (u16,u32,u32,u32) objective rows = 14 B each → CDataNPCQuest vector@+64][u16 k][k × (u16,u32,u32,u32) reward rows = 14 B each → vector@+76]` | `sub_A6EDE0` (gated by `dword_11B680C`): qkey → `sub_AD5040` resolves the **title client-side** from the local `questTitle`/`Text` table (mission.pak) — server only needs real qkeys; n>0 also flips a comp66 UI flag. **Server now REAL** (migration 003): rows = `quest_defs` for the requested NPC (npc_id 0 = global offer — per-NPC assignment is not derivable from assets, documented DERIVED) **minus quests already in `character_quests`**, with m/k rows from `quest_objectives`/`quest_rewards`; empty ⇒ 2 B `[u16 0]`. Sub-row field semantics (which u32 = count/param) UNVERIFIED-0 |
| 15016 | `[u32 id][u16 x]` **[P]** | `sub_A6EBF0` @774921 — single quest update; **RE'd 2026-12-17:** `id` looked up via `sub_5CA900` (map find → def object, miss ⇒ no-op); **hit ⇒ `sub_AD7D80` upserts a state map keyed by `def.field@1928`, storing `x` as the u16 state** (`sub_ADC820(node, x)`; insert-if-absent or update). `x` = per-quest u16 state value — exact enum [V] (node consumers unpinned). **id space = the `(this+3)` provider's table — contents unpinned [V]**; sibling providers' instances are scene/trigger tables (literal ids 88 `sub_A6CEE0` region-gate, 1002 `sub_A3E9B0`) and `quest_title.txt` QKeys are 1..207 (88/1002 absent ⇒ id ≠ QKey for those). **M5 server answer kept:** `[u32 0][u16 0]` (6 B, guaranteed miss = honest no-op) |

**Reply pairing (implemented, `server/src/handlers/quest.ts` + migration 003;
M8e handler fns fixed, quest-state wave 2026-12-17):** C2S `15007`
`[u16 keyA][u32 keyB][u32]` → `15010 [0][keyA][keyB]` (accept persists
`character_quests` status0; client erases the offer), `15011` same body →
`15012` (complete: status0 + `quest_rewards` rows, server adds amounts to
`characters.points/game_money/trophy`; already-done/never-accepted/unknown →
status1), `15013` `[u32 npcId]` → `15014` real records (defs minus taken;
npc remembered for refresh), `15017` → `15016` (no-op by design — no update
content source). Gated C2S `15004`/`15009`/`15015` (stage-gate flag
`dword_11B680C`):
`15004` (empty; fired from the `sub_81AE40` room-state path via
`sub_5F4750`) → **`15014`** = re-served list for the last 15013 NPC (pairing inferred — logged);
`15009` `[u16 keyA][u32 keyB]` (Mission `button_msg_yes` → `sub_5F4A70`)
→ **`15008` state** (layout row below; real objective/reward rows, unknown
key → status1 inert);
`15015` = fire-and-forget state echo, **no reply** (logged);
`15021` = pure console echo of `15018`–`15020` (`[cheat] Quest Cheat
OK/Failed!!`, no state) — never sent by us.
**M8e:** `15015` is additionally *auto-sent by the client* right after it
processes a `15010` (`sub_5F4B70`, when `comp62+2264 ≠ 0`) — expect it as a
follow-up to our 15010, not only as a manual gated send.

**M7a/M8 shop reply pairing (implemented, `server/src/handlers/shop.ts`):**
C2S `6061 [u32 kind]` → `6062 [u32 0]` + **`6066` real inventory**
(migration 004 `character_items`, DERIVED starters — inventory wave
2026-12-17), C2S `6101` → `6102 [u32 0]`; **skill family (same wave):**
C2S `6113 [u32]` → `6116` equip-pool list, C2S `6115 [u32|empty]` →
`6114` equipped list (pairing **[I]** — both fire together on panel open),
C2S `6117 [u32 kind][u32 no]` → `6118 [0][kind][no]` silent success
(equip mutation not modeled). **RE 2026-12-16 round** added three more pairs:
C2S `6063` (empty; `button_icon_goback`) → **`6064 [u32 0]`** (status0
closes comps 61/19 + refresh, `sub_6DB4E0`);
C2S `6067 [u32 viewFlag][u32 12][u32 0]` (info-tab query, `sub_641790`;
viewFlag = profile+4072∈{4,5}) → **`6068 [u32 5]`** (type5 skips every
payload read in `sub_6D49D0` — inert ack);
C2S `6069` — **two sender shapes (RE'd 2026-12-17)**: (a) `sub_45AF10`
@66574 **20 B `[u32 op=0][u32 1][u32 a1][u32 -1][u32 -1]`** (~25 call sites,
the default undress/item-op); (b) `sub_4658E0` @71226 **8 B `[u32 op][u32 id]`**
(RandomCard slot path — `op == 7` → special branch: `1−(this+2676)` vs
`sub_467090`, id membership check in list `this+2772`, then appends
`[id, v7[4]]` before sending) → **`6070 [u32 0xFFFFFFFF]`** — 6070 is an
event stream; **parser `sub_74B5C0` @410978: per event `[u32 mode][u32
code][u32 textId → sub_5E9BF0 → string]`, mode ≤ 1 ⇒ +2 bytes (2nd stored
`this+188`), code 11/12 ⇒ +u32**, loop until a lone `[u32 -1]`
(`sub_6D7CB0` while-loop); terminator-only = empty event stream, no-op.
Event-code action semantics = needed only when we can EMIT events
(item-op model absent) → deferred [V].
No-reply by design: **`6065`** (M8b: no `case 0x17B1` in any S2C
dispatcher — C2S-only) and **`6073`** (`button_lobby_characterinfo_original`
local-sync: the client does its local toggle `sub_45C330` *before* sending,
nothing waits). Remaining band (`6078`–`6099`, `6103`–`6175` …) stays on
the catalog-aware ignore fallback.

**M7b match config + timer (implemented, `server/src/handlers/match.ts`):**
duration source found — C2S `8724`/`8726` are the owner controls
(`sub_5EE370`/`sub_5EE4D0`), S2C `8725`/`8727` carry system + duration
(`sub_5EE440`/`sub_5EE6F0`, dispatcher `005ECE70` cases `0x2215`/`0x2217`),
consumed by game init `fn00A452F0` → HUD clock. **No client C2S sets the
time duration** (only the system toggle + score periods), so the server
originates `8725`/`8727`: pushed right after the enter-room `8010` cue
(creator + joiner) and re-pushed at match start; owner `8724` flips the
system (full pair rebroadcast), `8726` changes periods (only `8727`).
The server arms a match timer in `startMatch` (`MATCH_SECONDS`, default
300 s, `0` disables; score system uses `SCORE_CAP_SECONDS` as a safety
cap) → `finishMatch` → S2C `8064` empty + `3002` status=0 (timer cleared
on `6046` cancel / conn-B drain).

| 9xxx family | relayed gameplay inner | dispatched by `00A60CD0` — see `05` inner catalog; decode per need |

### Character creation & context (8036/8037/8038, 6013) — RE 2026-12-16 [V]/[I]

All strings on this path are **Big5/CP950** on the wire (TW client); the
server codecs decode with `TextDecoder("big5")` and encode with
`server/src/proto/big5.ts` (reverse-map encoder — ASCII byte-identical).

| Op | Dir | Layout | Evidence |
|---|---|---|---|
| **8036** | C2S | **73 B** `[u32 cmd][u32 slot][15B name][12×u32 p][u16 pos]` — cmd 2 = create; `p[0..8]` = appearance params (screen fields `this+208..+244,+460,+456`), `p[9]` = mode flag (`this+248` 5/6→1, 4→2), `p[10]` = raw type selector (`this+452`, e.g. `0x3BA9E9`), `p[11]` = type id 300/302/307/308 (`profile+6684`), `pos` = `this+284` | sender `sub_664730` @311737 — `button_character_top_create`, name from `textinput_charid` (client pre-validates **4..14 bytes**). **raw selector → typeId (RE-verified 2026-12-18):** the sender maps `this+452` → `profile+6684` *before* building the packet (only when `this+284 ≠ 6`): `0x3BA9E9→302`, `0x3BAD81→308`, `0x30D41→307`, default→300 — so `p[10]`/`p[11]` are consistent by construction. **cmd table (RE'd 2026-12-17):** cmd0 = 24 B `[u32 0][u32 this+252][4×u32 appearance]` (`sub_664590` — charactertype/skincolor/height/upper sync), cmd1 = 34 B `[u32 1][u32 this+252][u32 typeId][u32][u32][3×u32][u16 pos]` (`sub_664DC0` — extended sync), cmd2 = create (row above), **cmd3 = DEAD CODE** (`sub_664CC0` 4 B `[u32 3]`, no callers), cmd5 = 20 B `[u32 5][u32 this+252][u32 typeId][u32][u32]` (`sub_664FE0`, gated `this+284==6`). cmd0/1/5 = state pushes — client neither disables the create button nor waits → **no reply [I]** |
| **8037** | S2C | status `u32` first (**@0 = discriminator — RE-fixed 2026-12-17**: reader `sub_665170` @312044 does `v122 = *a2`; 0 → body from a2+1, 1 → detail, 5 → 1 dword). **status 0 = success, 128 B = [u32 0] + 124 B body** — seven body fields RE'd (else-branch @312346, **packet offsets**): `id@4` [I], `charactertype@8 ∈1..5` (CreateChar_1 click → C2S cmd0 slot+type → config `sub_662230` memcpy188; sub_662930 `text_charactertype` = value−1 → T_INFO_DATA_062/063/064/139/140), `skincolor@12`, **`height MIN@16`** (slot15 index), **`height MAX@20`** (slot16 index), `height@24` (v58[55] → `text_height` "%d cm" + scale height/100 — click clamps `idx55−1` ≥ idx57 / ≤ idx58), `weight@28 = 70` [V] (v58[56] → `text_weight` "%d kg"), then 12 customize pairs **byte472+20j** from @32 (slot j → id@pair, colour@pair+4, …, 3rd dword `≥2 → slot disabled`). **The old `exp%@28` was a phantom — the else-branch reads exactly 7 dwords** (weight is the 7th; there is no exp field). **status 2 = error, 8 B** `[u32 2][u32 code]` → popup: **−1** `T_MSG_CHAR_012`「這個暱稱已被使用」, **−2/−5/−7/−3** `T_MSG_CHAR_044`「禁止語詞」, **−4** `T_MSG_CHAR_045`「無法使用特殊符號」, **−6** `T_MSG_CHAR_046`「無Lv16以上角色無法創」, **−10/−11/−22/−110** `T_MSG_ITEM_*` (purchase band); **code 1** = silent re-enable of `button_character_top_create` (no popup; when `this+284==6` also fires UI command 40) — used as the benign ack for 6201-without-selection [V]. status 1 = char-detail variant (id/type + customize list), status 5 = `[u32]` | reader `sub_665170` @311910 (CreateChar_2 vtable); popup keys read verbatim; C2S cmd0/1/2/5 = `proto/char.ts` |
| **8038** | C2S | **15 B** NUL-padded char name | sender `sub_623B20` @278600, sole caller = `CInterfaceLayer_Channel::sub_618C30` case 4 with `profile+4057` (the stored char name) |
| **6013** | S2C | `[u32 1]` → popup `T_MSG_CHAR_002`「點選[創造角色]創造新的角色。」; status 0 = no-op | reader `sub_6215D0` @280429 (Channel layer) |
| 6201 | C2S | **8 B** `[u32 type300-series][u32 selector]` — special create (no name; `CreateChar_Special*` + `this+252≠0` branch). **Implemented 2026-12-17:** account max level < 16 → 8037 status2 **−6** (T_MSG_CHAR_046); no prior 8043 selection → status2 **1** [V]; else create the fixed Big5 name from `special_chars.char_name` (seeded from `specialcharacter_info.pak`), next free slot → 8037 status0 | senders `sub_663280`/`sub_671560`/`sub_672A00`; handler `handlers/special.ts` |
| **8716** | C2S | **2 B** `[u16 group]` — **RE'd 2026-12-17: group = the `ui_createchar_<page>` page id** (Special1 init `sub_667100` @312684 builds the layout name from `this+512` via `sub_B13D70`/`sub_66FB00("ui_createchar_", …)` @312740, then sends it; the page word is set by UI cmd 3 → `sub_668630` @313194 `*(this+512) = …`); **15 = the special page** — the `==15` gates the char-list request (8053), the 8043 x-echo and the special widgets | sole sender `sub_668030` @312815 (Special1 init only) → reply 8717 [I pairing] |
| **8717** | S2C | **6 + 39n B** `[u16 0][u32 count]` + n × `[u32 teamId][u16 teamKey][33 B name]` — team list (`teamstring.bml`, 39 rows seeded). **u16@4 = the team key** — confirmed 2026-12-17: `sub_6691F0`'s tail auto-sends **8051 `[u16 teamKey][u16 pageState]`** with `*(record+4)` of the current node, and the team-carousel clicks (`button_team_chargedpopup_left/right`) re-send it with the newly selected node's key. Group→team membership not derivable → all teams sent [I] | reader `sub_6691F0` @313516 (count = dword@2, records@6; u16@0 read-and-ignored) |
| **8053** | C2S | **empty** — Special1 init requests the char list only when group==15 | sender `sub_667F80` → reply 8052 [I pairing] |
| **8052** | S2C | **12 + 54n B** `[u32 0][u32 0][u32 count]` + n × **54 B** `[u32 A][23 B token][u32 C][u32 D][u32 E][7×u16 F][u8 state@53]` (**stride = the reader's Src advance 4+23+4+4+4+14+1 — re-verified 2026-12-17; the old 55 B was the padded *struct* size and drifted record 2+; fixed this pass**). **E = face_id** → client `map[face_id]=char_id` (characterstring.bml, loader `sub_B11540`) → `sp_text[CharID]` name/TEXT1 (`sub_5B8BF0`→`sub_66BBF0`); token[0..3] echoes face_id in 8043; state 0 = selectable (1 → T_INFO_CHANGE_CHARACTER_02 popup, 2 = locked). A/C/D/F = **write-only [V]** (whole-class grep, no reader); F[0] low byte = select gate `≠2 → send 8043` (0 = allow) | reader `sub_668E70` @313437 (count = dword@8 via `a2+2`, records@12) |
| **8043** | C2S | `[u32 sub-op][23 B token][u32 mode@27][u32 x@31]` (35 B, sub-op 0 from Special1; sub-op 6 = 51 B `sub_6742C0` with a different layout: name@4, token@19, mode@42) — slot select / confirm; the 23 B token is echoed verbatim (our face_id lives in bytes 0..3). **@27 = `this+500` = the client's own profile+6600 mode; @31 = `this+484` (−1 unless page-state==15)** — we echo both into the 8054 push | senders `sub_668200`/`sub_673AA0`/`sub_6742C0`… → reply **8044 + 8054** (sub-op 0) + face_id/mode remembered for 6201 |
| **8044** | S2C | **104 B** `[u32 0][13×u32][12×u32]` — selected-char state; **RE'd 2026-12-17**: the 13 (a2[1..13] → this+79..90,96) = **write-only** on the Special1 path (no reader anywhere in class) → 0 [V]; the 12 = Special1 stat-panel abilities (`sub_66B840` family, byte388+8i, **max dword hardcoded 100**, display `value/10 "." value%10` + gauge; order run, jump, str, pass, dribble, rebound, block, steal, 2point, 3point, drive, close) — values = playernote data, `SNSD_PLAYERNOTE.txt` absent from all paks → 0 (0.0 shown) [V] | reader `sub_66A070` @313789 |
| **8054** | S2C | **56 B** `[u32 status][u32 x][12×u32 value]` — bar-page stat push (widgets `bar_run1…bar_close1` via `sub_66C850`, digits `value/10 "." value%10`; the max dword is a **client-side literal 100**, not on the wire). **RE'd 2026-12-17** (reader `sub_668D90`, dispatch case `0x1F76` in `sub_668C50` @313386): status@0 → Special1 `this+500` **and profile+6600** (the special-create mode/flags — typeId switch → {1,16,31,41}/−1); x@4 → `this+484` (echoed in 8043 @31 when page-state==15; carried in confirm buffer `sub_668690` @157); values → `byte220+8i` (the ONLY writer besides ctor-zero). **No C2S sibling exists** (Special1 sends only {8053,8716,8051,8043}) → server push; shipped as the select-time companion to 8043→8044 with **status/x = echoes of 8043 @27/@31** (idempotent, never clobbers profile+6600), plus an 8051-triggered refresh once the mode is tracked. Values = playernote data (no pak source) → 0 [V] | reader `sub_668D90` @313397 |
| **8051** | C2S | **4 B** `[u16 teamKey][u16 pageState]` — team page/select. **RE'd 2026-12-17**: second u16 = Special1's **page-state `this+512`** (UI-command-3-set variant word; `==15` selects the bar page + makes 8043 @31 carry `this+484`), NOT a group id. Sent (a) automatically at the end of the 8717 parse with the current node's `record+4` key, (b) on every `button_team_chargedpopup_left/right` carousel click | sender `sub_668100` @313053 — **reply = 8054 refresh once the mode is known** (tracked from 8043 @27; before any select → no reply [I]) |

**Server implementation** (`server/src/handlers/char.ts`, `proto/char.ts`):
8036 cmd2 → validate (byte length 4..14 → −4 [I], illegal symbol → −4,
banned word → −3 via `banned_words` seeded from **curse.pak/curse.txt**
(661 lines → 609 unique), duplicate → −1) → `INSERT characters` with the
verbatim `p[12]+pos` stored as JSON → **8037 status 0** (128 B, status
discriminator @0 — RE-fixed 2026-12-17) carrying the real db id @4, type
id, slot and appearance params (weight = config default 70, documented
zeros are honest, not invented data — there is NO exp% field; the old
docs entry was a phantom of the 7-dword body).
8038 → rebind session to the db character → **6011 type1 with the real
name, level @35, points @51, game money @55** (all from db; quest-state wave
2026-12-17 — same path via C2S 6012). Pairing **[I]** — the answer receiver
lives server-side; live-verify.
Stage handshake (1003/1023) → if the account has **no** character, push
**6013 `[u32 1]`** right after 1004 (**[I]** timing, live-verify); if it
has one, bind `conn.charName` from db (authoritative over the handshake
blob) so 6009/6011 replies carry the **real** character name instead of
the login id / empty string.

### PCBang create band (8502–8509) — RE'd 2026-12-17, NOT implemented [I]

**Gate:** the flow only exists when `profile+6593 = 1`, which the client sets
**only on 1004 status −18/−19** (base dispatcher `sub_5F0CD0`, popups
`T_MSG_ENTH_001/002`; Logic mirror `sub_A37FD0`). Our server always sends
status 0 → the band is unreachable → handlers deliberately not shipped
(a partial band would stall the screen mid-flow).

**Pairings (dispatch switch in `CreateChar_PCBang`, cases 0x2137/0x213B/
0x213D + the Channel layer for 8504/8505):**

| op | dir | body | semantics |
|---|---|---|---|
| 8502 | C2S | **empty** (`sub_899200`, sent at PCBang-screen init @555363) | request create-screen state |
| 8503 | S2C | `[u32 modelId][u32 ?][u32 cfgId][u32 percent][u32 n1][n1×u32 itemIds][u32 n2][n2×{u32,u32,u32 k, k×u32}]` (reader `sub_8996E0`) | modelId → `sub_57B400` id/name table → showroom model; cfgId → `customize\item\c%d.xml`; itemIds → `i%4d.xml` (feature-resolved `sub_557630`); percent → gauge `value/100`; n2 = nested grouped list (24 B records: u32, u32, ptr→k×u32). **Data sources for modelId/percent/groups not located** → reply deferred |
| 8504 | C2S | **empty** (`sub_623EE0`, Channel class) | PCBang eligibility check |
| 8505 | S2C | `[i16 status]` (reader `sub_623140`) | **0 = proceed** (cmd3 → child layer 12), **1/2/3 = `T_PCBANG_ERROR_01/02/03`** popups |
| 8506 | C2S | `[u32 id]` (`sub_899130`, payload = list index − 1 @555943) | id query from a screen list click |
| 8507 | S2C | `[u32 num][u32][u32]` = 12 B (reader `sub_8995E0`) | num → three digit widgets (hundreds/tens/units `num/100`, `num%100/10`, `num%100%10`) at this+352/356/360; the other two u32 → this+248/252 (readers not traced) |
| 8508 | C2S | **31 B** `[15 B name][u32][u32][u32]` (`sub_898FA0` — name from `textinput_charid`, three u32 = this+64/65/66 appearance fields) | PCBang **create request** |
| 8509 | S2C | `[i16 status]` (reader `sub_8992B0`) | **0 = success** (cmd3 → layer transition), **−1 = `T_MSG_CHAR_012`** (dup name), **−2 = `T_MSG_CHAR_013`** |

---

## 5. Happy-path server script (what to send, in order)

1. accept → pkt10 → (pkt11) → pkt12 → encrypted (`02` §5)
2. `1501 [0][0]` on valid 15001 (or error code)
3. `1004 [0][token21][u32][u32][u8][u8][N=0…][37 B][u8]` — N=0 acceptable
4. if client sends `3407 [cur]` → `3408 [0][0]`
5. channel/lobby: `1502 [param]` / `1503` (+ack 1504) as notices; room list
   via `3002` (record format exact, §4) — `3004` is now decoded too (63 B
   single record → client answers with `3005`; we never send 3004)
6. on stage connect: validate `1003`/`1023` (token == step-3 token; the
   client sends **one** of them per connect — usually `1023`, `1003` only on
   the `dword_11B6844`/IDCheck 6082-reconnect paths, see §2)
7. before loading ends: `8066 [type][sys20][sys24][ip][port][u32…]`
8. room flow: `4002 [0]` → `4006 [15B?][charname]` → expect `4001`;
   room state via `8004`/`8024`, enter-room cue `8010` → **`8725 [0]` +
   `8727 time [0][MATCH_SECONDS]`** (M7b match config, room UI reads
   profile+5308/5316)
9. ready/start: client sends `15301` (empty) per player → broadcast ready
   state (opcode TBD live); host `6022 [0]` → on accept, drive match start
   (`6025 [−1]` shows `T_MSG_NET_012` on reject; `8014` itself is a state
   machine — send `8014 [0][0][0][0][0]`, `data1` must be 0) + `8066`
   conn-B address; server
   re-pushes `8725`/`8727` before `8014` and arms the match timer
   (`MATCH_SECONDS`)
10. match: conn-B per `04` (`9001`/`9005`…), inner traffic per `05`;
    on finish (timer expiry, or all conn-B closed) → **`8064` empty**
    (result screen) + `3002` status=0 broadcast
11. leave room: client `8007 [0]` → server `8008 [0]` ack + `3002`
    record (room alive) or full channel list refresh (room dissolved)
12. `20001` → receive `20002` (log intake, optional)

---

## 6. Open items (updated from `08` §9)

- ~~conn-B port~~ — **resolved**: delivered in S2C 8066/8072.
- ~~3408 MD5~~ — **resolved**: standard lowercase MD5 of the local file
  (cwd + record path); record layout is (51 B path, 33 B hex).
- Stage 1003/1023 exact token check — **resolved** (profile+5602 from 1004).
- Still open (live-only): order of 1501 vs 1004 (confirm live with
  PacketLog), and whether **6010→6009 pairing** is right (vs 6013 —
  6008/6010/6012 are request-response, RE 2026-12-16; handlers + tests
  shipped for 6008→6009, 6010→6009, 6012→6011),
  and **whether room occupancy/avatars render with the new 6017** (M8e
  implemented: t4+t1 burst on enter, t1 to peers on join, t3 on leave —
  `iChief=0`, `n=0`; the `sub_A3AD00` send-gate risk was analysed: t1
  leaves member+20=0 so its id-match never fires). Still open: in-match
  TeamMemberInfo `iChief=1` (chief transmitter) and `n>0` equipment
  avatars. In-match roster is separate: inner **1101** (client-composed,
  relayed by our 9004/9005 ✓). Client-side observables for the run:
  `start.log` (`S2C_STARTGAME_REQ … Process_StartGame`) on accept,
  `RoomUserList.log` (`Update User` / `iChief = %d`) once 6017 flows.
- Resolved in this revision: **M8e tail round** (the two M8d unread
  tails): **6025/8070 `code0` = STARTGAME path** — corrects M8d "store
  only": `CInterfaceLayerCommand(4,0)` + role pushes (`profile+4740`
  16/128/default → three command pairs, default also `this+160=1`),
  client `start.log` line `S2C_STARTGAME_REQ\t6025\tProcess_StartGame\t
  LogicLayer Start`, then match-net bring-up + **register every room member
  as peer** (`sub_A023C0`, skipped when `profile+6744` conn-B armed);
  **tail gate `sub_834880(self)`** = self-member **+736 "iChief"** (fed by
  S2C 6017 @23, 0 if no member): ==1 → `this+1884=1/+1853=0/f32+1888=0`,
  comp446/447, **state4 → comp448 + `button_quickinventory` +
  `button_skillbag`**; else → comp447 off, state4 && ==2 → comp448,
  `dword_11B690C` → comp462 (6025); **6047 tail** = state4 buttons, same
  gate (+ `sub_831840` refresh), `dword_11B690C`/`profile+5708`/
  `+4752==6` comp462 rules, then hide `vartexgroup_ping[0..9]`;
  **6017 fully decoded** = `Process_RoomUserList` t1 ADD 33 B / t2 UPDATE
  43 B / t3 DELETE / t4 CLEAR-ALL, prefix `a@4→member+16`, **`@23→+736
  iChief`**, `@27→+704`, `@31→+708` (+ t2 `@33→+710`, `@35→+48`,
  `@39→+696`), twins Lobby `sub_B0BE80` / VSLobby `sub_AA1BB0` / logic
  `sub_982800` — see rows 6017/6025/6047.
- Resolved in this revision: **M8e round**: `3004` stride fully decoded —
  63 B single record (`type` u32 dead-read, name 33 B@4, sub 17 B@37,
  id u32@54, n u32@58, flag u8@62) forwarded by `sub_5FFB60` to comp23/28
  `vtable+160 = OnCommand(cmd=1)`, target **proven** = `sub_6F1310` case1
  (CInterfaceLayer_Lobby vtable `0x1093684` slot40 → `0x6f1310`,
  `tools/out/vtables.json`) which **answers C2S 3005** (`sub_7121C0`);
  `6009` count = **exactly one** 201 B record on −42/−41 (no count field,
  no loop) + full message ladder −1..−38 captured; `6011` tail = `[u32 n]
  [n × u32 id]` feature-id list (+ tail u32 → profile+4240/4244), fn
  identified as `CInterfaceLayer_Lobby::Process_CharFeature`, type≠1 no-op;
  `sub_5F5330` a2 = **all callers pass 0 → only 1023** ever sent from those
  paths (nine 1003/1023 twin composers exist; 1003 only on
  `dword_11B6844`-gated 6082-reconnect paths — "1003 + 1023 both" was
  wrong); `15010` vs `15012` **split corrected**: 15010 → `sub_5F4970`
  (10 B `[u32 0][u16 questId][u32 param@6]`, erase + auto-`15015` echo +
  comp66 show; 15007-pair), 15012 → `sub_A6FAA0` (v31 = quest-key param,
  v32 = dead skip; `sub_A72340` does not exist); profile accumulators
  +3912/+3916/+3920.
- Resolved in this revision: **M8d round**: exact code tables —
  `6025`/`8070` (state4 pre-branch `MATCH_077` + −1..−10 → NET/LEAGUE
  messages), `6047` (0/1/≥2 × state5 → MATCH_055/029/056/024/012),
  **conn-A `8006`** newly documented (Lobby tournament board,
  `sub_721470`, −1..−5 → `T_TOUR_ERROR_01/02/04/05/06` with `a2[4]`
  seconds on −4), `8601` (−1..−6 → `T_TOUR_ERROR_01/02/04/05/06/07`),
  `8014` = pure state machine (`code0 && data1==0` accept, room state
  4→1 via `sub_805F10`; negatives no-op — **server bug fixed**: stage id
  in `data1` disabled the accept path), `4006` first-15B = read-but-unused,
  `3002` cmd1/cmd2 = client-identical upsert (+cmd3/4 refresh variants),
  M4's "8014 → sub_8C1980 / T_TOUR" misattribution corrected (=8006/8601);
  `3001`/`3002`/`5002`/`6007` layouts, ready
  (`15301`), start (`6022`), room create (`8019`), conn-B address
  (`8066`/`8072`), match-start S2C first pass;
  **M3 round**: `8005` join-by-id, `4005` join-by-name, `3005` create
  variants, `3007` = query (not leave), stage handshake offsets + `1004`
  entry-ack semantics, `5001`/`5031` send paths vs `5002` broadcast;
  **M4 round**: `8066` exact 34 B layout + type0 = arm conn-B
  (`sub_709670` → `profile+6744`, sys20/sys24/host/port), `8014`
  (M8d correction: state machine `sub_8429B0`, accept = code0 && data1==0;
  the `sub_8C1980` + `T_TOUR_ERROR_*` path found here belongs to conn-A
  `8006`/`8601`, not 8014),
  `8024` fixed **82 B** (5×(u16 stage, u16 stage+10) pairs — not n×),
  `8070` observer-go (`sub_B0DE60`), conn-B relay + dedupe design,
  match-start send order `6025→[3002]→8014→8024→8066→8070` (live
  PacketLog may still adjust);
  **M5 round**: quest family pairing + exact reply layouts
  (`15007/15011`→`15010/15012` reward-empty 14 B, `15013`→`15014`
  `[u32 0]`, `15017`→`15016` `[u32 0][u16 0]`), `15014` header = dword
  count *(later corrected 2026-12-17: u16, see the 15014 row)*,
  gated/debug quest C2S (`15004`/`15009`/`15015`/`15018`–`20`)
  identified and safely ignored with log, catalog-aware C2S ignore
  logging (`proto/catalog.ts`,410 known conn-A ops), item/skill display
  defs seeded from `item_text.pak`/`text_data.pak` TSVs (Big5 →
  `seed_defs.sql`,6416 items /81 unique skills);
  **M6 round**: **leave-room = C2S `8007 [u32 0]`** (4 identical
  composers `sub_8124F0`/`sub_5E10A0`/`sub_AAE220`/`sub_8043B0`, fired
  by room-back when in-room — the old `8005 [u32 1]` candidate is
  **quick-join**, not leave), server acks leaver with `8008 [0]`
  (`sub_81AE40` exit transitions) + record/list refresh;
  `8005` mode1 = quick-join (first open room else create);
  **match end = S2C `8064` empty** (`sub_A2C910` "GameENDPacket";
  variants `8107`/`8280`/`8405`/`7013` decoded) — sent when the match
  finishes;
  **M7a round**: shop open pairs — C2S `6061 [u32 kind]` → `6062 [u32 0]`
  (open-ack, `sub_6D3520`) + `6066` empty inventory header
  (`sub_749330`, `[mode][totalCount][scroll][n]` — records variable-len,
  deferred to live verify); C2S `6101` (empty) → `6102 [u32 0]` (skill
  panel ack, `sub_6D3960`); **`8066` extra@30 resolved** = `profile+4756`,
  whose source is the first u32 of S2C `6041` (`sub_6F74F0`) — our server
  sends no `6041`, so extra stays 0 (verified default); **`9001`/`8061`
  closed as server-originated by design** (client echoes S2C 9001
  payload[4..] as C2S 8061 on conn-A, `sub_B0B290` @847766 — our server
  never sends 9001, so 8061 remains ignored).
  **M7b round**: match-duration source found — `8724`/`8726` owner
  controls (`sub_5EE370`/`sub_5EE4D0`, gates profile+6864==1 + score
  system), `8725 [u8]` system / `8727 [u8][u32@+1]` duration
  (`sub_5EE440`/`sub_5EE6F0` via dispatcher `005ECE70` cases
  `0x2215`/`0x2217`) → profile+5308/+5316 → game init `fn00A452F0`
  (time: `this+192 = duration`, halved on half-court; score: clock off +
  target at `this+268`; system2/mode-bits → fixed 180/240/300). Server
  pushes the pair on room enter + match start, rebroadcasts on owner
  changes, and arms a match timer (`MATCH_SECONDS` default 300) →
  `finishMatch` → **S2C `8064`** (server-side timer — the client never
  ends a normal match itself; only load-fail `profile+7280==1` forces a
  local (0,0,0) end).
  **M8b round**: 6501-band fully mapped — every case → opcode → handler
  across the Game/GamePlayGround/GamePractice vtables (PE `.rdata` scan,
  slot = 4×index; full table in `05` §3.6); highlights: **`6604` time sync**
  `[u32]` → layer+776 (sent with world+192 remaining by `fn00A57C60`/
  `fn00A590B0`), `6600`/`6607`/`6608`/`6611` state pings → +128, `6640` =
  inner→conn-A bridge (`sub_C6E600`), `6661` = UI notice popup, `6707` =
  physics snapshot (25×f32, no scores). Leads closed: **`6064`** = shop-open
  commands (status 0), **`6065`** = C2S-only ack/command (no S2C case),
  **`8404`** = `Process_TournamentGameResult`.
  Still open: **score-chain live confirmation** — offline RE identified the
  full chain (`6702` goal → world `fn00A481F0` applies `+208/+212` → `6603`
  score sync → layer slot384 `sub_A35800`/`sub_99FB30` → display `+752/+756`,
  plus `6708` state snapshot with scores first; layouts in `05` §3.5) —
  confirm via the inner histogram on a live match (M8), remaining shop-band
  actions (`6069` undress → `6070`, `6073`, buy flows — safe-ignored
  with log), leaver layer-switch confirmation
  on a live client.
