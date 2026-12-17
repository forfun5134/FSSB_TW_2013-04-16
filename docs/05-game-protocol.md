# 05 — Game protocol (inner packets: P2P + connection-B relay)

## 1. Inner packet

`[0] u8 checksum = (u8) Σ bytes[1 .. bodyLen+4]` · `[1..2] u16 LE opcode` ·
`[3..4] u16 LE bodyLen` · `[5..] body` · total = `bodyLen+5` (cap 0x4000).

- Composer: `CPacketComposer` (vtable `0x10B09CC`): ctor writes pos=5; writers
  `sub_C6F530` raw, `C6F580/5C0/600` u16, `C6F640/680/8C0` u8, `C6F6C0/700/740/780/7C0/800`
  u32, `C6F840/880` float; `sub_C6F4C0` finalize (computes checksum, stores bodyLen@+7);
  `sub_C6F920` size, `sub_C6F940`=0x4000, `sub_C6F950` free space.
- Decomposer: `sub_C6EF10(this, bytes, len)` — validates size [5,0x4000] + checksum,
  copies to buffer at `this+4`, sets valid flag; `sub_C6EFF0` = opcode (u16@5),
  `sub_C6F020` = total size, `sub_C6F050` = bodyLen, readers `C6F080` bytes,
  `C6F0E0/320` u8, `C6F140` u16, `C6F1A0/200/260/2C0` u32.

Carried by: P2P sends (`sub_AEEFE0`), connection B 9004/9005 (see `04-protocol-B.md`).

## 2. Send routing — `sub_A1A8D0` (line ~737560 region)

```
if state(dword_11B5ED8) != 2 and (dword_11B687C==0 or profile+6744==0):
    if (profile+4740 & 0x2F) != 0 or dword_11B69B0 == 1:
        sub_A4BDA0(composer)                  # loopback: deliver locally
    else:
        sub_C6F4C0(composer); send via FSP2PNet sub_AEEFE0(buf, size, channel 1)
```

Also: `CLogicLayer_Game::sub_A28000` P2P event 7 → forwards `[u16 opcode][…]` to
**connection A** via `sub_C6E600` (server-bound InterLayer message generated from P2P).

Flag sources (verified): `dword_11B69B0` = TestMode — `sub_727290` reads
`<cwd>\TestCharData.xml` `root/TestMode` (atoi==1 → 1); **file not shipped → 0 in
retail**, so the loopback branch above fires for host-role only in practice.
`profile+6744` = armed by S2C **8066 type 0** (`sub_709670` also stores the net-sys
dest) or after C2S 8065; conn-B then connects one-shot at stage tick (`sub_6EAD60`
→ `sub_6E9BA0` → `sub_B0B0A0` → C2S **9002 `[sys20][sys24]`**). The alternate
8072/`+6745` path uses `sub_B0AEE0` + C2S **9000** hello (needs `+6745≠0 ∧ +6744==0`,
relay-mode, role 0 — not our flow). Full flag table: `01` §4; P2P conclusion: `08` §9.

## 3. Receive dispatch

### 3.1 P2P event 6 → `CLogicLayer_Game::sub_A25300` (vtable slot 63)

`sub_A28000` (line 743404): `sub_C6EF10` parse → `(*this)[63](this, opcode, decomposer)`.

Connection B 9005 (flag=1) → same slot 63 via `sub_A28230`.

### 3.2 `CLogicLayer_Game::sub_A25300` (line 742630) — the game dispatcher

Structure (verified cases):

1. **Relay**: if `dword_11B687C != 0` → `sub_B0BD80(sys, 1, packet)` — every incoming
   inner packet is re-sent to the server on connection B (flag=1).
2. Recorder gate: `dword_11B69A8 != 0 && sub_A01000(dword_11B5ED8)==1 && obj+6744==0`
   → `sub_A022C0` (packet recorder).
3. Band switch on `v32` (opcode) — precise structure (M8b verified):
   - `a2 > 1300`:
     - `v32 > 6500`: **20005 / 20006** handled first (control); else
       `v32 -= 6501` → the 6501-band **case table in §3.6**
       (mapping = opcode − 6501; direct-call cases + vtable-slot cases).
     - else (`1301..6500`): direct handlers `6500`, `1305`, `5011`, `5013`.
   - `a2 == 1300` → vtable +244.
   - `a2 < 1300`: `v32 -= 1001` → low-level game-event cases
     (`0, 2, 3, 6, 7, 8, 10–12, 14–46, 59, 229, 239, 240` → opcodes 1001+case).

### 3.6 6501-band handler map (M8b — vtable scan + body skim)

Method: `.rdata` scan for each handler pointer, walk back to the vtable start
(RTTI COL precedes it), `slot = 4 × index` (validated: slot 384 → `00A35800`).
Three layers carry the same primary vtable with overrides — `Game`/
`GamePlayGround` (identical except slots 372/376) and `GamePractice`
(overrides 372/376/384/388/392/408/420 with `009Axxxx`/`0099xxxx` practice fns).

| case | op | handler (Game / GamePlayGround / GamePractice) | body reads | effect hint |
|---|---|---|---|---|
| 0 | 6501 | direct `sub_A25200` | u32s | state/session sync (layer +1024/+1036 area) + `sub_549600` |
| 99 | 6600 | `00A31CB0` (all) | 4×u32 | → +128 state, +912/+920/+928; `sub_A17310` state helper — round/state control |
| 100 | 6601 | `0097FB00` / `00A32A90` / `009A0FE0` | 7×u32+1×u32 | GPG → +128/+912/+920; sound-ish calls — round/event info |
| 101 | 6602 | `00981250` / `00A35060` / `009A2600` | 3×u32+1×f32 | entity ops + `sub_A3DD80` (win/lose region) — score companion event |
| 102 | **6603** | `00A35800` / `00A35800` / `0099FB30` | 8×u8 | **score sync** → +752/+756 (§3.5) |
| 103 | **6604** | `00A35DF0` (all) / `009A2840` | 1×u32 | **time sync** → layer+776; senders `fn00A57C60` @763148 (value = world+192 remaining) and `fn00A590B0` @763684; calls `sub_A3D560` (clock) + `sub_A1A820` (end seq) |
| 104 | 6605 | `00A361A0` (all) / `009A28F0` | 1×u32 | flow event (`sub_A1A820`) |
| 105 | 6606 | `00A368B0` (all) / `009A2990` | — | UI/sound event (`sub_438E30`, `445920/58BC10`) |
| 106 | 6607 | `00A37120` (all) / `0099FDD0` | 1×u32 | → +128 state, +852; `sub_A2B7F0` |
| 107 | 6608 | direct `sub_A371B0` | — | → +128 (state ping) |
| 108 | 6609 | direct `sub_A37510` | — | → +128, +768 |
| 109 | 6610 | direct `sub_A360C0` | 1×u32 | (composer `sub_A47740` = `[u32]`) |
| 110 | 6611 | `00A34AC0` (all) | 1×u32 | → +128 (state set) |
| 111 | 6612 | `00A363B0` (all) | — | bare event |
| — | 6613 | *not in this dispatcher* (world-side `sub_A4BE60` only → `sub_A487A0`) | | |
| 113 | 6614 | `00A36C90` (all) | — | flow event (`445920/58BC10` + `A1A820`) |
| 114 | 6615 | `00A36AB0` (all) | — | same family as 6614 |
| 115 | 6616 | `00A36680` (all) | 2×u32 | flow event (`sub_A1A820`) |
| 116 | 6617 | `00A36280` (all) | 2×u32 | flow event (`sub_A1A820`) |
| 117 | 6618 | direct `sub_A36E80` | — | flow event (`445920/58BC10`) |
| 118 | 6619 | direct `sub_A31C90` (stdcall) | — | bare event |
| 124 | 6625 | `00A36570` (all) | — | bare event |
| 128 | 6629 | direct `sub_A364C0` | — | bare event |
| 129 | 6630 | direct `sub_A36F70` | — | flow event (`445920/58BC10`) |
| 130 | 6631 | `00A367C0` (all) | 1×u32 | flow event (`sub_A1A820`) |
| 139 | 6640 | direct `sub_A37200` | — | **conn-A bridge**: calls `sub_C6E600/C6E650` (sends a server-bound conn-A packet from inner context) |
| 160 | 6661 | direct `sub_A29E20` | — | **UI notice popup** (`T_MSG` formatting + command layer `784FF0/7855F0/788350`) |
| 205 | 6706 | `sub_C6F260` reads 1×u32 into a local only | 1×u32 | consume/discard (tick?), no apply |
| 206 | 6707 | direct `sub_A31A50` | 2×u32+1×u32+25×f32 | physics/state snapshot (no scores — sibling of 6708) |
| 207 | **6708** | direct `sub_A3A220` | full | **state snapshot** (§3.5) |

Not exhaustively traced: exact effects of the bare/flow events (they mostly
forward to `sub_A1A820` end-sequence + sound/UI helpers). Live histogram +
case-by-case capture remains the confirmation path.

### 3.3 `sub_A4BE60` (line 758675 region, called by `sub_A1A8D0` loopback / `sub_A58E70`
CLogicLayer_Host P2P event 6) — second inner dispatcher, case list:

```
1000,1001,1003,1004,1007,1008,1009,1011,1012,1013,1015,1016,1017,1018,1019,1020,
1021,1022,1023,1024,1025,1026,1027,1028,1031,1032,1033,1034,1035,1038,1039,1040,
1041,1042,1043,1044,1045,1046,1047,1060,1101,1102,1103,1200,1230,1240,1242,1243,
1244,1245,1300,1301,1304,5014,5015,6612,6613,6619,6620,6621,6622,6625,6627,6628,
6632,6633,6660,6702,6703,6704,6705,20005
```

(each case → a handler `sub_A4xxxx/sub_A5xxxx`; targets in `tools/out/funcs.json`).

### 3.4 Inner C2S composers (client → server/peers)

From `tools/out/compose_ops.json` (constant opcodes) — built by
`CLogicLayer_Game/GamePractice/GamePlayGround/Host` functions `00A18B20`–`00A59970`:

```
1000–1047, 1060, 1101–1103, 1230–1245, 1300–1305, 20005,
5011–5015, 6500–6501, 6600–6662, 6702–6708
(+ variable opcode `v2` in ~55 handlers)
```

Gameplay examples: **6708** emitted when `obj+975` set by S2C 9008; movement/combat
packets are in the 1000–1245 band — full layouts + topology in §3.7 (M8c): composed
by the game layers, looped back locally under host-role or sent over the FSP2P net
interface, received via event 6 into `sub_A4BE60`, relayed by `sub_A57890` — sharing
the conn-B transport with the inner band.

### 3.5 Score chain (M8a RE — relay-only on the server)

Full path from a goal to the score display, all inner packets riding the
conn-B 9004/9005 relay (server = generic relay + 3 s byte-hash dedupe + histogram):

```
ball controller fn004E4270 (hoop flag v61+1395)
  → C2S inner 6702 "goal event"        composer sub_A37650 @749618
      [u8 entityId][u8 points][u8 x][u8 y][u32 roundId]
      (scoring send: points = game-world+1372, roundId = game-world+1360;
       a points=0 variant is also emitted and fails the receiver's gate)
  → world handler fn00A481F0 @757244 (sub_A4BE60 case 6702 @758928)
      gates: points≠0, roundId == world+104, host state, clock world+192
      apply: entity team (entity+32) == 1 → world+212 (away) += points + x
             else               → world+208 (home)  += points + x
      host state dword_11B6084 → 5, celebration timer; logs "Home/Away !!"
  → C2S inner 6603 "score sync"        composer sub_A47360 @756932 → out-router sub_A57890
      [u8 entityId][u8 points][u8 0][u8 homeScore][u8 1][u8 awayScore][u8 x][u8 y]
  → layer dispatch sub_A25300 case 102 → vtable slot 384
      CLogicLayer_Game::sub_A35800 @748706 / CLogicLayer_GamePractice::sub_99FB30 @676246
      read 8×u8 → layer+752 = home, layer+756 = away (display fields)
      → UI push {0, home, 1, away, …} via vtable+160; layer+128 = 5
      time-up check (layer+776 ≤ 0) → end sequence sub_A1A820(6,16)/(3,10)
```

**6708 state snapshot** (host, send-site fn00A15760 @735642 gated by `obj+975`
← S2C 9008; composer fn00A39B30 @750610; parser fn00A3A220 @750802 =
`sub_A25300` case 207) — full-body layout (vtable slot 384 confirmed by PE
.rdata vtable scan: index 96 in the CLogicLayer_Game / GamePlayGround /
GamePractice vtables):

```
[u32 homeScore][u32 awayScore]           ← scores are the FIRST two fields
[u8][u8][u32][u32]                       ← flags/ids
[f32 ×17]                                ← position/orientation vectors + world floats
[u32 ×3]
[u32 playerCount] × n:
    [u32 id][f32 ×6][u32 ×4][f32]
[optional: u32, u32] (dword_11B6A6C gate)
```

Score field map: game-world home/away = **+208/+212** (fn00A481F0), display
home/away = **CLogicLayer +752/+756** (6603/6708 parsers), remaining clock =
world+192 (set from profile+5316 by fn00A452F0 — docs/09 M7b). Match end
itself stays server-driven: S2C 8064 (M7b timer).

**Time sync (M8b)**: inner **6604** `[u32 value]` → layer+776 (the field the
duration display subtracts from); senders `fn00A57C60` @763148 — value =
world+192 (remaining seconds), sitting right next to its duration table — and
`fn00A590B0` @763684. So M7b's S2C 8727 sets the initial duration once, and
the host keeps peers' clocks current over 6604 during the match.

Also closed in M8a: **inner 8006** = match notice/error → `T_MSG_MATCH_*`
popups (sub_708AE0 @382170, statuses −2/−5/−6/−7 …); stage-logic dispatcher
`fn00A60CD0` @767674 LABEL_133 = forward raw to sub-component 62,
LABEL_171 = unknown-opcode skip.

**Server stance:** relay-only — no score computation. A live match histogram
(`finishMatch` log) should show 6702/6603/6708 as the dominant gameplay
opcodes; use it to confirm this chain (M8 live acceptance).

### 3.7 Movement band 1000–1245 payload layouts (M8c — composer × handler cross-verified)

55 opcodes composed by `CLogicLayer_Game`/`GamePlayGround` vtable methods
(`fn00A1Axxx`–`fn00A4xxxx`; GamePractice overrides in `fn0099xxxx`) and dispatched
by `sub_A4BE60` (case list §3.3). Method: ordered writer sequence per composer vs
ordered reader sequence per handler, split on the half-float mode branches — both
sides match on every opcode once per-branch code duplication is accounted for
(33/55 union-exact; remainder verified by body reads: 1000/1001/1028).

**Wire primitives** (read cursor `this+4097`, data at `+4`): `sub_C6F080` raw-n,
`sub_C6F0E0`/`sub_C6F320` u8, `sub_C6F140` u16, `sub_C6F1A0`/`sub_C6F260` u32,
`sub_C6F2C0` f32; writers (§1): `C6F680/640/8C0` u8, `C6F580/5C0/600` u16,
`C6F6C0–C6F800` u32, `C6F840/880` f32, `C6F530` raw (length-prefixed).

**Half-float mode** — coordinate fields are dual-encoded; no direct writer for the
flags exists in the decompile (bulk config copy presumed; live capture fixes the
active mode). Server stance: our conn-B relay forwards inner payloads verbatim,
so the mode is **server-neutral** — it only matters (a) if we ever *originate*
movement-band packets (currently none — 1200 row) and (b) when decoding captured
payloads for debugging (parse BOTH variants):

| flag | opcodes | effect |
|---|---|---|
| `dword_11B696C` | 1001, 1018, 1021 | ≠0 → coords as u16 f16 (encode `sub_9A7F70`), else f32 (decode `sub_A424B0` = f16→f32) |
| `dword_11B6A68` | 1003–1017, 1019/1020, 1022–1028, 1031, 1033/1034, 1040–1044, 1242 | same pattern |
| `dword_11B6A6C` | 1037 (and 6708 tail) | special gates |
| `dword_11B6CF0` | 1101 | first blob length (`v2 = CF0−1`, 0 → empty) |

**Path** (all three layers): compose → `sub_A1A8D0` (§2) — host-role
(`profile+4740 & 0x2F` or `dword_11B69B0==1`) → local loopback `sub_A4BDA0` →
`sub_A4BE60`; else finalize → `sub_AEEFE0(FSGameStartProcessMgr, net-if vtable+28)`.
Receive: `IFSP2PNetEventHandler::sub_A58E70` event 6 (4-dword context `a5[0..3]`)
→ `sub_A4BE60` → per-opcode handler → most end in out-router `sub_A57890` (§4):
role → local `vtable+252` dispatch (66xx inner packets continue into the
`sub_A25300` stage, §3.6), else network `sub_AEEE60`. The same event path carries
the inner band (6702 etc. dispatch here too) → movement band shares the conn-B
transport, so server relay = the existing M4 path (M8 histogram must show
1000-band counts to confirm).

**Payload table** — `coords{f32×N | u16×N}` = flag==0 / flag≠0 variants; other
fields fixed. `R` = handler relays via `sub_A57890`. Offsets are byte offsets on
the entity/world object. "compose-only" = no `sub_A4BE60` case (client emits but
this dispatcher never consumes — consumer elsewhere or server-side).

| op | payload | handler | apply / notes |
|---|---|---|---|
| 1000 | `[u32 id][u32 state][f32 x][f32 y][f32 z]` | sub_A4E430 | entity+300 = xyz, entity+4 = state; state≠0 → world+188 = id; **no relay** |
| 1001 | `[u8 id][u8 a][u8 b] coords{3}` (96C) | sub_A4E620 | entity+312←+316, +316←a; pos+300 (y forced 0); R |
| 1003 | `[u8×5] coords{8} [u8]` | sub_A4ECB0 | state stores 88…144; R |
| 1004 | `[u8×3] coords{2}` | sub_A4F3E0 | entity-table lookup; R |
| 1007 | `[u8×3] coords{3} [u32][u8×5]` | sub_A4F950 | stores 92…136; R |
| 1008 | `[u8×7] coords{8} [u8]` | sub_A50180 | stores 80…128; R |
| 1009 | `[u8×5] coords{2}` | sub_A50C40 | world+188; calls sub_477F30/487D10/57B2B0; R |
| 1011 | `[u8×4] coords{5}` | sub_A512D0 | stores 80…184; R |
| 1012 | `[u8×4] coords{2} [u8]` | sub_A52810 | world+188; R |
| 1013 | `[u8×4] coords{2}` | sub_A56980 | sub_A46070; stores incl. +1712; R |
| 1015 | `[u8×3] coords{2}` | sub_A57590 | entity-only; R |
| 1016 | `[u8×4] coords{3} [u32][u8×2]` | sub_A55C20 | stores 80…140; sub_5542E0/5DE810; R |
| 1017 | `[u8×4] coords{8} [u8]` | sub_A56210 | stores 108…140; R |
| 1018 | `[u8×4] coords{9}` (96C) | sub_A51AC0 | stores 120…232; R |
| 1019 | `[u8×3] coords{2} [u8×2]` | sub_A52CC0 | R |
| 1020 | `[u8×3] coords{3} [u8]` | sub_A52FA0 | R |
| 1021 | `[u8×4] coords{5}` (96C) | sub_A556D0 | world+128; R |
| 1022 | `[u8×4] coords{3}` | sub_A53220 | R |
| 1023 | `[u8×3] coords{3}` | sub_A534A0 | R |
| 1024 | `[u8×3] coords{3}` | sub_A536E0 | R |
| 1025 | `[u8×4] coords{2}` | sub_A53B60 | R |
| 1026 | `[u8×3] coords{3}` | sub_A54090 | R |
| 1027 | `[u8×3] coords{4}` | sub_A542D0 | R |
| 1028 | `[u8×3] coords{2}` (A68) | sub_A4E9A0 | entity+312/+316, pos+300; R |
| 1029 | `[u32×3][f32×3]` | — | compose-only |
| 1030 | `[u32×2][f32×6]` | — | compose-only |
| 1031 | `[u8×3] coords{2} [u8×2][u32×2]` | sub_A54CB0 | R |
| 1032 | `[u8×2]` | sub_A54FB0 | R |
| 1033 | `[u8] coords{3}` | sub_A55090 | R |
| 1034 | `[u8×3] coords{3} [u8]` | sub_A55450 | R |
| 1035 | `[u8×2]` | sub_A55250 | R |
| 1036 | `[u32][f32×6]` | — | compose-only |
| 1037 | special: raw state packet (`dword_11B6084=4` path, no field writers in window) | — | compose-only (A6C gate) |
| 1038 | `[u8×3][f32×3]` | sub_A4CB90 | R |
| 1039 | `[u8×3][f32×3]` | sub_A4C790 | R |
| 1040 | `[u8×3] coords{3}` | sub_A53920 | R |
| 1041 | `[u8×3] coords{2}` | sub_A57020 | R |
| 1042 | `[u8×4] coords{3}` | sub_A54550 | R |
| 1043 | `[u8×4] coords{2}` | sub_A53E50 | R |
| 1044 | `[u8×4] coords{3}` | sub_A54A30 | R |
| 1045 | `[u8×2]` | sub_A547D0 | R |
| 1046 | `[u8×2]` | sub_A54900 | R |
| 1047 | `[u8×2]` | sub_A59970 | R |
| 1060 | `[u8×3][f32]` | sub_A55330 | R |
| 1101 | **variable**: `[u32 a][u32 n0][raw n0][u32×4][f32][u32 cnt] cnt×{[u32 n][raw n]}[u32 z]`; `n0 = dword_11B6CF0 ? CF0−1 : 0`; raw = length-prefixed blobs (`dword_11B6D14[60]` triples) | sub_A4DA90 | sub_A5ABF0/4719A0/B333C0; R |
| 1102 | `[u32]` | sub_A4E2A0 | world+340; R |
| 1103 | `[u32]` | sub_A4DEE0 | sub_A5B520/A5B550; this+20/+188; R |
| 1200 | `[u32×4][f32×6]` — **no client composer exists (verified)**: zero composer inits with `1200`/`0x4B0` anywhere in the binary; `case 1200` in `sub_A4BE60` → `sub_A572F0` only re-serializes the received arg-list and re-emits through out-router `sub_A57890` | sub_A572F0 (relay) | world+1552 gate; obj+4=0; R |
| 1230 | `[u8]` | sub_A4CEE0 | **relay-translation: re-emits opcode 1231** `[u8]`; R |
| 1231 | `[u8]` — composed only inside the 1230 handler | — | outbound form of 1230 |
| 1240 | `[u8×3]` | sub_A4D080 | **relay-translation: re-emits opcode 1241** `[u8×3]`; R |
| 1241 | `[u8×3]` — composed only inside the 1240 handler | — | outbound form of 1240 |
| 1242 | `[u8×3] coords{2} [u32][u8×2]` | sub_A4D190 | R |
| 1243 | `[u8×3]` | sub_A4D450 | entity stores 92…136; **no relay** |
| 1244 | `[u8×2]` | sub_A4C900 | world+64 store; **no relay** |
| 1245 | `[]` (opcode only) | sub_A4CA70 | **world+192 = 0 (clock reset)**; if world+264==1 → sub_A59150; **no relay** |

Same-pattern sibling: case 1304 → `sub_A4CFA0` re-emits **1305** (`[u8×2]`
translation, outside this band). Server stance: relay-only — the movement band
rides the same conn-B pipe as the inner band (M4 relay + hash dedupe + histogram
already cover it); no field interpretation needed server-side. **1200 origin
CLOSED: the client never composes it** (no composer init with `1200`/`0x4B0` in
the whole binary — only the `case 1200` re-relay path `sub_A572F0`→`sub_A57890`),
so if 1200 ever appears on the wire the *server* originated it: live PacketLog
check = either we must then compose `[u32×4][f32×6]` (gameplay-object/ball state
candidate) or the opcode is dead and stays unimplemented. Relay re-serialization
note: movement-band relay fns re-encode per the local flag (e.g. `sub_A57590`
`case 1015`: `dword_11B6A68`≠0 → u16 half + `sub_A424B0` decode, else f32) —
irrelevant server-side because our relay forwards inner payloads byte-for-byte.

## 4. Out-router `sub_A57890` (line ~756xxx)

```
state = (*(this+20))+92 → … → slot 63 target layer:
if (state & 0x2F) or dword_11B69B0 == 1:  vtable+252 (slot 63) dispatch locally
else: P2P send sub_AEEE60(sub_808D30()) …
```
`sub_A57A80`: sends P2P via `sub_AEEF20` and emits inner **20006** `[u8][u32 this+41][u32 tick]`.

`sub_A58E70` = `CLogicLayer_Host` handler for P2P event 6 (feeds `sub_A4BE60`).

## 5. Number-space caution

Inner opcodes **overlap numerically** with connection-A opcodes (e.g. 1003, 6501, 6703,
6705, 6707, 7103, 8005 appear on both channels). They are different messages on different
channels. Always disambiguate by channel; `06-packet-catalog.md` tags each entry.

## 6. Open questions (game protocol)

1. Per-opcode payload layouts for the 1000–1245 band (movement/act) — extract from the
   `00A1xxxx` composers + `sub_A4BE60` handler targets.
   **RESOLVED (M8c):** full table in §3.7 — payload layouts, half-float mode flags
   (`dword_11B696C`/`11B6A68`), compose/loopback/relay path, handler apply effects,
   compose-only orphans (1029/1030/1036/1037) and relay-translations (1230→1231,
   1240→1241). Follow-ups closed in the 1200-origin round: half-float mode is
   **server-neutral** (verbatim relay; no originated movement packets; the flags
   only steer the client's own relay re-encoding, e.g. `sub_A57590` case 1015),
   and 1200 is **verified client-never-composed** → server-or-dead, decided by the
   M8 PacketLog (presence ⇒ we compose `[u32×4][f32×6]`; absence ⇒ dead).
2. Exact vtable slot mapping for the `v32 −= 6501` band (slots 368–428 → functions).
   **RESOLVED (M8b):** full case → opcode → per-layer handler table in §3.6.
   Method: scan `.rdata` for the function pointer, walk back to the vtable start
   (preceded by the RTTI COL), `slot = 4 × index` — reuse for any other band.
3. Whether the server must process inner packets at all in normal play (relay-only vs
   authoritative) — **M8a evidence: relay-only suffices for the score chain**
   (`6702`/`6603`/`6708` all client-computed, server relays + histograms + dedupes);
   `dword_11B687C` still read as the "in game" gate.
4. P2P transport details (FSP2PNet packet ids, channel 1) — **CLOSED: server never
   speaks P2P** — RakNet peer registration is unreachable in our flow (6025
   `sub_A023C0` branch needs `profile+6744==0`; our 8066 type0 arms it — reasoning
   in `08` §9, flag table in `01` §4).
