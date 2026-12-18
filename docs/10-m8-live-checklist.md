# M8 Live Verification Checklist — real TW client vs. our server

Run the actual `FreeStyleU_DEVM.exe` client (HackShield + DirectX; **not**
possible inside the sandbox — this checklist is for the operator's Windows
machine). Server code + offline suites are green; everything below is what
only a live client can prove.

## 0. Setup

```bash
cd server && bun run src/index.ts     # login 10001, stages 10010-12, conn-B 10002
bun server/tools/smoke.ts             # must print SMOKE PASS 15/15 first
```

- DB auto-provisions at `server/data/fssb.db`; accounts are auto-created on
  first login (`handlers/login.ts`), so any ID/password works.
- Point the client's server address at this machine (same field you used
  for prior private-server setups; `game.cfg` holds client options).
- Server console = the observability surface. Platform HTTP health probes
  hitting the game ports (`plain len 21576 exceeds max`) are **benign**.

## 1. Login stage → channel

| Step | Client action | Pass evidence (server log / client) |
|---|---|---|
| 1.1 | enter ID/password | `login ok '<id>' (account N), token issued` |
| 1.2 | — | watch **order of `1501` vs `1004`** (open item — note which arrives first) |
| 1.3 | stage reconnect | `[stage-A:100xx] handshake complete — encrypted` (1003 vs 1023 path noted in docs/09 §2); **fresh account (no character) → `stage … (no char) → 6013 create gate [I]`** — the 「點選[創造角色]」popup should appear right after 1004 (timing [I] — if it appears later or not at all, note when) |
| 1.4 | channel screen opens | `6008 channel-list tab=N → 6009 code0 (reconnect host:port)` when tabs/refresh clicked; **channel list renders** (client-side data + our ack). RE 2026-12-17: 6009 code0 = **reconnect address** (profile+596/+852 — NOT a char name; consumed only on S2C 6082, which we never send). Empty/stale list = report |
| 1.5 | pick a channel | initial `6006` (empty body) → `6007` **channel list** (6 records, `新手頻道` etc., pop = online count). Tab switch/refresh → `6008 [tab] → 6009 code0 → 6121 (empty) → 6007 (tab echo)`. Row click → `15401 (41 B) → 15402 status0` → `6010 [ch][17B] → 6009 code0` + pop bump. Level outside band → **6009 [−23] → 「等級不符合，無法進入該頻道。」 popup** (RE'd 2026-12-17 — no join, no 6121 chain; note the popup appears). A **「點選[創造角色]」popup** (6013 status1) is also a valid outcome when charless — note which happened |
| 1.6 | **create character** | click 創造角色 → `8036 create '<name>' ok (char N, type T, slot S) → 8037 status0`; duplicate name → popup「這個暱稱已被使用」(`rejected (duplicate name) → 8037 status2 code=-1`); cursed word → `code=-3`; symbol → `code=-4` (banned list = curse.pak, 609 words). Then `8038 announce '<name>' → bound char N → 6011 type1 (real name) [I]` — **verify the client accepts this 6011 reply** (pairing inferred) |

## 2. Lobby / room / chat

| Step | Action | Pass evidence |
|---|---|---|
| 2.1 | create room | `room #N '<name>' created (stages=)`; client gets 8010 + room record 3002 |
| 2.2 | occupancy | 6017 burst: client `RoomUserList.log` shows `Update User` / `iChief = %d`; second client sees the slot |
| 2.3 | second client joins | `joined room #N '<name>' slot=1` + 6017 t1 to peers |
| 2.4 | room chat (type=3) | sender + others see the 5002 line; `5001 … type=3` in log |
| 2.5 | general chat (type=0) | channel-wide 5002 visibility |
| 2.6 | ready → start | `ready (room #N)` → `room #N start accepted` |

## 3. Match (conn-B + inner relay)

| Step | Action | Pass evidence |
|---|---|---|
| 3.1 | client connects conn-B | `conn-B handshake complete` ×2 → `conn-B bound account=N room#N (relay on)` |
| 3.2 | — | 9002 → 9006 binding; **9000 hello should NOT appear** (our flow = 8066→6744 one-shot 9002 path, docs/05 §2) |
| 3.3 | in-match play | 9004/9005 relay both ways; dedupe: identical inner re-relayed within 3 s is dropped |
| 3.4 | score a goal | **score chain**: 6702 goal → 6603 score sync → 6708 snapshot — client scoreboard updates (offline RE confirmed chain; live visual = the proof) |
| 3.5 | match ends | `match room#N ended (all conn-B closed); inner opcodes [op:n,…]` — **copy this histogram** (peaks expected: 9039/9024/9007 + a 1000-band cluster) |
| 3.6 | P2P check | **no peer-directed UDP** should leave the client (8066 type0 sets 6744 → RakNet peer-reg unreachable, docs/08 §9). Watch OS firewall for any UDP from the client during match — present = report |
| 3.7 | 1200 check | **no 1200 traffic** expected (client never composes it; absent = correct, docs/01 §4) |
| 3.8 | disconnect mid-match | close one client → `conn-B left (account N)` → match ends when all leave; **no server crash**, no abortMatch expected |

## 4. Quest / mission / shops (new handlers — verify logs fire)

| Step | Action | Pass evidence |
|---|---|---|
| 4.1 | accept a mission (if UI reachable) | `button_msg_accept` → `quest C2S 15007 → 15010`; `button_msg_yes` → `15009 key=(A,B) → 15008 state (16 B)` |
| 4.2 | after any 15010 | follow-up `15015 state-echo (no reply expected)` (auto-send; only when stage-gate `dword_11B680C` is on — **absence is not a failure**) |
| 4.3 | leave a room | possible `quest C2S 15004 (refresh) → 15014 list-empty` (inferred pairing — note if it fires) |
| 4.4 | open item/skill shop | 6061 → 6062 + 6066; 6101 → 6102 (catalog opens, M7a). In MySkillShop click the three tabs: 持有技能/持有FREE STYLE fire `6113[2]/[3] → 6116`; 持有動作 fires `6886+6888+6890 → 6887/6889/6891` all **n=0** (honest empty — panels blank; RE 2026-12-18), reset → `6897 → 6898 [0]` |
| 4.5 | view own features | `6012 feature query → 6011 type1 n=0 (name=<real char name>)` — name is now db-backed (empty only before a character exists) |
| 4.6 | back-nav / undress / info tab | `6063 (back) → 6064 status0`, `6069 item-op → 6070 terminator`, `6067 info → 6068 type5` (all RE'd; log lines present = pair confirmed live) |

## 5. Log-line quick index (grep targets)

```
login ok                       → auth path
handshake complete             → stage / conn-B encrypted
6008 channel-list / 6010 entrance / 6012 feature   → new query replies
room #N created / joined / start accepted / ready   → room lifecycle
match start room# → conn-B 127.0.0.1:10002         → 8066 dispatch
conn-B bound account=          → 9002→9006 binding
inner opcodes [...]            → end-of-match histogram (capture!)
match room#N ended             → relay teardown
quest C2S                      → gated quest family (gate-off = silent)
8036 create / 8037 status      → character creation (docs/09 §4 char section)
8038 announce                  → char context bind (reply pairing [I])
6013 create gate               → no-character push at stage handshake [I]
plain len ... exceeds max      → platform HTTP probes (benign)
```

## 6. Known-open items (report, don't panic)

1. **1501 vs 1004 order** — record which the client processes first.
2. **Channel list content** — 6007 carries the real `CHANNEL_DEFS` rows; if
   the screen shows an empty/stale list, note it (6009 code0 itself is only
   the reconnect address since the 2026-12-17 RE, not list data).
3. **6010 pairing** — 6009-code0 vs 6013-创角 prompt: note which reply the
   client acts on (log line `6010 entrance …` identifies the moment).
4. **In-match iChief=1 TeamMemberInfo / equipment avatars (n>0)** — deferred
   (M8e shipped iChief=0, n=0).
5. **Leaver layer-switch confirmation**, **half-float mode capture**
   (byte-for-byte relay — if the client renders half-float, no server code
   changes), **score-chain visual** (§3.4).
6. **Shop buy flow specifics** — 6063/6067/6069 replies are RE'd minimal
   acks (status0 / type5 / terminator); if a shop UI still stalls after
   them, capture which packet the client was waiting on (6078–6099 /
   6103–6175 band remains on ignore+log).
7. **Character flow [I] items** — (a) 6013 gate push timing (after 1004 vs
   later); (b) 8038 → 6011 pairing (if the client ignores our 6011, capture
   what it waits for instead — candidates: 9303 comp63 command, a 6009
   refresh, or nothing at all); (c) **8037 status0 layout RE-FIXED
   2026-12-17** (128 B with the status discriminator @0 — the old 124 B
   id@0 layout fell into the reader's wrong switch branch) — if the create
   screen mis-renders after the fix, capture the client-side values.

## 7. M8 pass criteria

Client completes: **login → (fresh account: 6013 gate → create character
via 8036 → 8037 accepted) → channel → lobby → room (2 clients) → match
start → in-match relay + score → match end → back to lobby**, without hang
or crash, with §5 log lines present and the §3.5 histogram captured. Any
deviation = attach the server log excerpt + which checklist row it maps to.
For accounts that already have a character, the create step is skipped and
6013 must **not** appear at the handshake.
