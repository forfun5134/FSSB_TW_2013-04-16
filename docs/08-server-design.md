# 08 — Server design: TypeScript 7.1 + Bun 1.4.5 + SQLite

Design document. Implementation is permitted only after packets and assets
are fully documented (condition now met: `02`–`07`).

**Status (2026-12-16):** `server/` exists — **M0–M7a implemented**:
transport byte-exact against Python KATs; login (`15001`→`1501`/`1004`,
`3407`→`3408`, auto-create); **M3** lobby/room/stage (channels/`6007`,
room list `3002`, create `8019`, join `8005`/`4003`/`4005`, ready
`15301`, start `6022`, chat, stage `1003`/`1023`→`1004`); **M4** match —
start sequence `6025`→`8014`→`8024`→`8066`→`8070`, conn-B listener
(pkt10-12, `9002` bind via per-player sys ids, `9006`), inner relay
`9004`→`9005` with checksum + 3 s dedupe (breaks client re-relay loop),
`match_history` row on match end + room back to waiting; **M5** breadth —
quest family `15007/15011/15013/15017` answered (`15010/15012/15014/15016`);
**quest-state wave (2026-12-17)** upgraded them to real state via
migration `003_queststate.sql` (`character_quests` + `quest_defs`/
`quest_objectives`/`quest_rewards` DERIVED starter set, money columns
`points`/`game_money`/`trophy` feeding 6011 @51/@55 and 15012 grants),
all other conn-A C2S either handled
or **safely ignored with a catalog-aware log** (`proto/catalog.ts`,410
known ops → info, else warn), display defs seeded from client paks
(`tools/seed_defs.py` → `seed_defs.sql`:6416 items /81 skills Big5→UTF-8);
  **M6** room lifecycle + match end — **leave-room `8007 [0]`** (state +
  `8008 [0]` ack + record/list refresh), **quick-join `8005` mode1**
  (first open room else create), **game-end S2C `8064`** sent when the
  match finishes (`sub_A2C910` "GameENDPacket" RE);
  **M7a** shop opens — C2S `6061` → `6062 [u32 0]` + `6066` empty
  inventory header, C2S `6101` → `6102 [u32 0]` (pairings RE'd from
  `sub_6D3520`/`sub_749330`/`sub_6D3960`); `8066` extra@30 documented
  as `profile+4756` (source: S2C `6041` first u32, default 0), `9001`/
  `8061` closed as server-originated-by-design;
  **M7b** match config + timer — duration chain RE'd (`8724`/`8726`
  owner controls, `8725`/`8727` → profile+5308/5316 → game init
  `fn00A452F0` HUD clock), server pushes `8725`/`8727` on room enter +
  match start / owner changes, match timer (`MATCH_SECONDS` default
  300) → `finishMatch` → S2C `8064`;
  **M8a** score-chain RE — inner `6702` goal → world `fn00A481F0`
  (home/away `+208/+212`) → `6603` score sync → layer slot384
  (`sub_A35800`/`sub_99FB30`, display `+752/+756`) + `6708` state
  snapshot (scores = first two u32); inner `8006` notice + `fn00A60CD0`
  LABEL_133/171 closed; layouts in `05` §3.5;
  **M8b** 6501-band handler map (all cases → opcodes → per-layer handlers,
  `05` §3.6) + `6604` time sync + leads `6064`/`6065`/`8404` closed;
  **M8c** movement band `1000`–`1245` — all 55 composer × handler payload
  layouts cross-verified, half-float mode flags (`11B696C`/`11B6A68`),
  event-6 receive path + `sub_A57890` relay (conn-B shared transport),
  relay-translations `1230→1231`/`1240→1241`, `1245` clock reset
  (`05` §3.7);
  **M8d** open-item closure round (`09` §6) — exact `6025`/`6047` code
  tables, conn-A `8006` tournament board newly decoded (`sub_721470`),
  `8601` T_TOUR table, **`8014` = pure state machine: accept requires
  `code0 && data1==0` → room state 4→1 — server fix: match-start now
  sends `data1=0`** (the stage id there made the packet a no-op),
  `4006` first-15B = dead field, `3002` cmd1/cmd2 client-identical,
  M4's `8014→sub_8C1980` attribution corrected (=8006/8601);
  `tools/out/*.json` + `docs/06` regenerated (post-re-clone, zero diff).
`bun test` 57/57 green, `tsc --noEmit` (TypeScript 7.1.1-rc) clean.
Next: M8 live — client acceptance runs (M1–M7b) + inner histogram
confirmation of the score/time/movement chains (1000-band counts),
remaining shop-band actions (`6069`/`6073`/buy — safe-ignored).
M8e-tail observables for the run: 6025 `code0` accept → client writes
`start.log` (`S2C_STARTGAME_REQ  6025  Process_StartGame`) and loads;
reject `−1` → `T_MSG_NET_012` popup; **room occupancy** — 6017 now sent
(t4+t1 burst on enter, t1 to peers, t3 on leave; `iChief=0`, `n=0`
default avatar — layouts in `09` §4), so other players' slots should
render; `RoomUserList.log` (`Update User` / `iChief = %d`) confirms the
client processed it. Deferred: in-match `iChief=1` TeamMemberInfo and
equipment `n>0` avatars.
Offline leftovers all closed in **M8e**: `3004` stride (=63 B record →
answers `3005`), `6009` count (=1) / `6011` tail (`[u32 n][n×u32]`),
`15010`/`15012` split (`sub_5F4970`/`sub_A6FAA0`), `sub_5F5330` a2
(= only 1023 from those paths; 1003 exists on flagged 6082 reconnects —
`09` §2/§4/§6).

## 1. Goal and scope

Emulate enough of the 2013-04-16 TW server that the unmodified
`FreeStyleU_DEVM.exe` client can:

1. connect (TCP), pass the 10/11/12 handshake, sustain the 20 s heartbeat;
2. log in (`C2S 15001` → `S2C 1501` / account-list `3408` flow) against a
   SQLite-backed account store;
3. enter lobby/channel, list users, create/join rooms, chat;
4. start a match: stage handshake (`1003`/`1023`), open the **connection-B**
   session (`9000`/`9002`), relay gameplay inner packets (`9004`/`9005`) and
   score/result flow;
5. return to lobby and repeat.

**Non-goals (initially):** client P2P (RakNet `FSP2PNetRaknetClient` — client
addresses are coordinated, not proxied, unless relay mode forces it), patcher/
launcher protocol (`Fullfileinfo.patch`, `FSLauncher`), HackShield, cash shop
completeness, tournaments. These are additive later.

## 2. Stack and project layout

- **Runtime:** Bun 1.4.5 (`bun run`, `bun test`).
- **Language:** TypeScript 7.1, `strict`, ESNext, no decorators.
- **DB:** SQLite via **`bun:sqlite`** (native, zero-dep). WAL mode, one
  writer, prepared statements. No ORM — a thin typed query layer (keeps the
  schema visible; migrations as numbered `.sql` files).
- **Concurrency:** single Bun process, event loop only. All gameplay state is
  in-memory; SQLite holds durable state. Optional worker for match simulation
  later (structured-clone messages), not needed for relay.

```
server/
  package.json            # typescript@7.1, @types/bun
  tsconfig.json
  src/
    index.ts              # boot: parse config, open DB, bind listeners
    config.ts             # host/port(s), stage table, feature flags
    net/
      framer.ts           # ring buffer, 8-byte header, encode/decode (02 §3)
      coder.ts            # CTCPPacketCoder crypto, byte-exact (02 §4)
      handshake.ts        # pkt10 → pkt11 → pkt12 state machine (02 §5)
      connection.ts       # per-socket: recv loop, send queue, heartbeat (02 §6)
    proto/
      inner.ts            # inner packet build/parse + checksum (05 §1)
      connA.ts            # body builders/parsers per opcode (03)
      connB.ts            # 9000–9009 wrappers (04)
      opcodes.ts          # constants + tables generated from tools/out
    handlers/
      login.ts  lobby.ts  channel.ts  room.ts  chat.ts  game.ts  items.ts
    game/
      stage.ts            # stage session: enter/reconnect, 1003/1023
      relay.ts            # conn-B jitter/budget mirror of sub_B0B290 (04 §3)
      match.ts            # match lifecycle, results, rewards
    state/
      online.ts           # account → session, presence
      channels.ts  rooms.ts          # in-memory channel/room registry
    db/
      sqlite.ts  schema.sql  migrations/  seed.ts
  tests/
    coder.test.ts  framer.test.ts  inner.test.ts  login.test.ts …
```

## 3. Transport, crypto, handshake (must be byte-exact)

Implement exactly what `02-transport.md` §3–§5 specifies; these are the
hardest correctness gates because the client disconnects on any mismatch.

- **Framer:** 8-byte header `[0..3]=0, [4..5]=op LE, [6..7]=len LE` + body;
  server *sends* through `encode` (counter init `K&0xFFF ^0xCCC` state) and
  *receives* through `decode` (counter init `K&0xFFF` state) — i.e. the server
  mirrors the client's opposite halves (02 §4 “server rule”).
- **Handshake:** on accept send **pkt 10** plaintext; expect **pkt 11**
  (≥16 B): `skey = u32@3 ^0x453A2CB9`, `ckey = u32@7 ^0x177E8A32`; derive the
  coder keys/counter/step/shift tables per `02` §4.2 (all constants are in the
  doc); reply **pkt 12** plaintext; both directions encrypted afterwards.
  Version magic `A187FC0631150D53` is a *client body* field (login 15001),
  not part of the handshake — validate it in the login handler.
- **Failure policy:** any deviation → send nothing, log
  `*_DecodePacket_returns_Fail.log`-style entry, close (client does the same).
- **Heartbeat:** reply `S2C 20000` with a server tickstamp at +156; drop
  connections idle >120 s when last send >10 s (client-side rule; server keeps
  its own symmetric idle timer).

**Test strategy:** unit vectors generated by a TS port of the *client*
encode/decode (round-trip: server-encode → client-decode is the same code
mirrored, so round-trip + known-answer against `objdump` byte maps from `02`
suffice); later, live capture against the real client using the client's own
`PacketLog%i.csv` output as oracle.

## 4. Connection A handler model

- One TCP listener per configured endpoint (`game.cfg` style: login port
  10001, stage ports, lobby ports). A **virtual stage table** maps
  stage-id → host:port (mirrors `sub_5A7CF0(profile)`), so one process can
  answer “where is stage N” with its own addresses.
- Per-opcode dispatch: `switch (op)` tables transcribed from
  `06-packet-catalog.md` §2; each handler reads body fields **body-first**
  (`u32@0`-style, no inner header on conn A — `03` §1).
- Handler shape:

  ```ts
  type Handler = (c: Conn, body: Uint8Array) => void | Promise<void>;
  const table: Record<number, Handler> = { 15001: onLogin, 3407: onAccountList, … };
  ```

- Sends use `connA.ts` builders that mirror the client's builders
  (`sub_C72AF0(op,len,data)` → framer), e.g. `send(1501, u32(status))`.

### Login flow (M2)

`C2S 15001` (197 B: magic@0, id@86 41 B, password@127 33 B plaintext,
u32s@53/78/82, strings@57/160 — `03` §5.1) → lookup account:

- unknown id / bad password → `S2C 1501` with `u32@+4 ≠ 0`
  (client shows `T_MSG_NET_048` and disconnects);
- ok → follow the client's expected sequence (per `03` §5.2): account-list
  style `S2C 3408` (`u32 status, u32 count, count × (51 B record + 33 B MD5)`
  — MD5 must match the record or client re-sends `3407`; count 0 →
  `T_MSG_NET_031` + popup), then proceed to lobby.

Auto-login shortcut (`obj+190==0` → straight `3407` with stored profile) is
client-side; server just answers `3407`.

**Schema (SQLite):**

```sql
accounts(id INTEGER PK, login_id TEXT UNIQUE, password_hash TEXT,
         status INTEGER, created_at, last_login, flags JSON);
characters(id, account_id, name, slot, appearance JSON, stats JSON, …);
items(id, character_id, item_code, durability, expire_at, …);
skills(id, character_id, skill_no, kind, level);
match_history(id, room, stage, teams JSON, score, started_at, ended_at);
server_meta(key TEXT PK, value);   -- schema version, seed markers
```

Passwords: the client sends plaintext (2013 design) — store
`sha256(salt+pw)`; never log bodies. Seed item/skill display data from
`text_data.pak` extraction (07 §6) into `item_defs`/`skill_defs`.

## 5. Channels, rooms, stage (M3)

In-memory mirrors of the client's model (`03` §2):

- `Channel { id, name, users:Set<sessionId>, rooms:Map<id,Room> }`
- `Room { id, name, host, stage, state: idle|loading|playing|result,
  slots[8], ready[], settings }`
- Stage enter: client runs `Process_EnterChannel` → tears down, reconnects to
  the stage endpoint, sends **one** `1023` handshake (`a2=0`; the `1003`
  with-IP variant only fires on flagged 6082 reconnects — `09` §2 M8e) — the stage
  listener must accept the second connection as the *same account* (link by
  IP+account, or a one-time stage ticket the client echoes — verified from
  `sub_5F5330` bodies: token = profile+5602 @209 in 1023 / @225 in 1003).
- Room lifecycle opcodes (create/join/leave/ready/start) are transcribed from
  `06` §1 (3001/3003/3005/3007/4001/4003/4005/5001/5031/5033/5041/5060/…)
  into `handlers/room.ts`; exact body layouts are read from each client
  *sender* (they are the spec — `w_*` hint column in the catalog) and each
  client *handler* for the reply.

## 6. Connection B and gameplay relay (M4)

Mirror `04-protocol-B.md` exactly:

- Listener (port from config; client side connects with `9000` empty or
  `9002 [u32 sys+20][u32 sys+24]` — reply semantics per `04` §2).
- **Server → client game events:** wrap inner packets as
  `9005 [u8 flag][u32 servertick][inner]` (flag=1 → client dispatches via
  slot63, i.e. the logic layer, per `sub_A28230`).
- **Client → server:** parse `9004 [u8 flag][u32 clienttick][inner]`; apply
  the same jitter/budget policy the client uses (budget init 10 ms, 2×avg
  smoothing, cap 2000, floor 0.9×budget — `04` §3) when *sending* bursts so
  the client's decoder queue behaves as designed; forward/apply inner
  payloads.
- Auto-replies: `9001` → `C2S 8061` body[4..12] (client already does this;
  server just answers `9001`), `9008` handled client-side.
- Inner packet opcodes: dispatch tables from `06` §2 (inner column) and
  composers from `06` §3 — server parses the same bodies the client's
  `sub_A4BE60`/`sub_A25300` parse, and produces packets the client's
  composers/handlers expect (movement, skill, shot, rebound, score…).
  **Implementation order:** follow actual match flow (user joins room → host
  starts → loading → `6708`-family ready → play events → result → back),
  decoding each needed opcode's body from its client handler on demand.

**Match state:** authoritative-enough: track scores, period clock, possessed
ball owner (from client-declared events), validate only what the client's own
logic would reject; full anti-cheat is out of scope.

## 7. Milestones and acceptance

| milestone | delivers | acceptance |
|---|---|---|
| **M0 scaffolding** | project boots, config, DB migrate, logger | `bun test` green, server binds |
| **M1 transport** | framer + coder + handshake + heartbeat | client reaches “connected”, no disconnect for 5 min |
| **M2 login** | 15001/1501/3407/3408, accounts in SQLite | client shows lobby instead of `T_MSG_NET_048` |
| **M3 lobby/room** | channels (6006→6007 list, 6008/6121 tab chain, 15401/15402/6010 enter), chat, room lifecycle, stage handshake | two clients see each other, room starts |
| **M4 match** | conn-B session + inner relay + result | full game playable, score recorded, return to lobby |
| **M5 breadth** ✅ | quest family answered (`15007/15011/15013/15017`), catalog-aware safe-ignore log for the rest, item/skill defs seeded from paks | catalog opcodes answered or safely ignored with log — **met** (41 tests) |
| **M6 lifecycle** ✅ | leave-room `8007`, quick-join `8005` mode1, game-end S2C `8064` on match finish | room leave/dissolve + match end observable by clients — **met** (48 tests) |
| **M7a shop opens** ✅ | `6061` → `6062 [0]` + `6066` (**real inventory** since migration 004 — inventory wave), `6101` → `6102 [0]`, `6113`/`6115` → `6116`/`6114` real skill lists, `6117` → `6118` no-op ack; `8066` extra + `9001`/`8061` doc closes | shop/skill panel requests answerable with verified layouts + real owned rows — **met** (51 tests → 73) |
| **M7b match config + timer** ✅ | `8725`/`8727` pushed on room enter + match start (duration via `MATCH_SECONDS`), owner `8724`/`8726` rebroadcast, server timer → S2C `8064` | client shows the configured clock and a normal match ends by itself — **met** (56 tests; duration values live-confirmable via M8 capture) |
| **M8a score-chain RE** ✅ | inner `6702` goal → `fn00A481F0` world apply → `6603` score sync → layer slot384 display; `6708` snapshot layout; `8006` notice + dispatcher labels closed (`05` §3.5) | score opcodes identified offline with layouts + relay/dedupe test — **met** (57 tests; live histogram confirmation = M8) |
| **M8b band map** ✅ | 6501-band: every case → opcode → handler across 3 layer vtables (`05` §3.6); `6604` time sync → layer+776; leads `6064`/`6065`/`8404` closed | inner gameplay band has a named handler map + time chain — **met** (docs-only, 57 tests) |
| **M8c movement band** ✅ | `1000`–`1245`: 55 opcodes composer × handler cross-verified (`05` §3.7) — payload layouts, f16/f32 mode flags, event-6 → `sub_A4BE60` → `sub_A57890` relay on the conn-B transport, translations `1230→1231`/`1240→1241`, `1245` = clock reset | movement/act band fully laid out for the relay — **met** (docs-only, 57 tests; live histogram must show 1000-band counts) |
| **M8d open-item closure** ✅ | exact code tables `6025`/`8070`, `6047`, `8601`; conn-A `8006` decoded (tournament board); **`8014` state machine + server `data1=0` fix** (accept gate); `4006` first-15B dead; `3002` cmd1≡cmd2; `tools/out` + `06` regenerated (`09` §6) | remaining open list = live-confirmable + deep-stride items only — **met** (server fix + docs; 57 tests green) |
| **M8f special-char band** ✅ | migration 005 (`special_chars`/`special_teams`/`special_groups` seeded from `specialcharacter_info.pak`), `8716`→`8717` team list, `8053`→`8052` char slots (E = face_id → sp_text chain), `8043`→`8044` select, `6201` special create with the **Lv16+ rule** (8037 `−6`/`1`), `8036` cmd0/1/5 documented no-reply (cmd3 dead) | create flow answerable for the special band, all data asset/DB-sourced — **met** (73 tests → 78; PCBang 85xx + 8054 remain open) |

Each milestone updates `06-packet-catalog.md` status column (planned) and
adds handler tests.

## 8. Verification loop (from `02`–`07`)

1. **Byte-level:** `coder.test.ts` vs `02` §4 tables (from `objdump`).
2. **Body-level:** every handler tested with the exact bytes the client's
   builder produces (re-implemented builders are the fixture).
3. **Live oracle:** the client logs `PacketLog%i.csv` and
   `*_DecodePacket_returns_Fail.log` — run the real client against the dev
   server and diff.
4. **Cross-ref:** `tools/out/funcs.json` + `vtables.json` (regenerate with
   `tools/parse_c.py` + `tools/dump_vtables.py`) and `06` (via
   `tools/gen_catalog.py`) whenever a new dispatcher is decoded; keep
   generated docs in sync.

## 9. Open items to resolve during implementation

Superseded in part by `09-message-bodies.md` (hand-decoded bodies):

- ~~Conn-B destination port~~ — resolved: server sends it in S2C 8066/8072.
- ~~Stage linking~~ — resolved: token = profile+5602, delivered in S2C 1004,
  echoed in C2S 1003/1023 (offsets in `09` §2).
- ~~3408 MD5~~ — resolved: standard lowercase MD5 of local file (cwd+path).
- Still open (live): 1501-vs-1004 ordering (confirm with live PacketLog);
  `3001`/`3002`/`3004`/`5002` formats closed (`09` §4, M8d/M8e); channel
  list implemented (6006→6007, 6008→6009→6121→6007 tab chain, 15401→
  15402, 6010 level/capacity gate — `09` 6006-6010/6121/15401/15402 rows;
  live-verify tab echo + reject behavior).
- ~~Whether P2P (RakNet) negotiation needs server participation beyond address
  exchange~~ — **RESOLVED**: no P2P component in our server. RakNet peer registration
  (`sub_A023C0` over the room-member list, inside S2C 6025-code0 `sub_818590`)
  requires `dword_11B69A8 ≠ 0 && profile+6744 == 0 && sub_A01000(dword_11B5ED8) == 1`;
  our S2C **8066 type 0** sets `profile+6744 = 1` (`sub_709670`, `case 0x1F82`) and
  match-net mode goes passive (`sub_A00C90(…, 0)`), so the branch is **structurally
  unreachable** — address exchange (the 8066 we already send) + conn-B (C2S **9002**
  `[sys20][sys24]` hello → `9004`/`9005` relay, `04`) is the complete transport.
  `11B69B0` = TestMode from `<cwd>\TestCharData.xml` (not shipped → 0); `11B687C` =
  server-relay wrap (`01` §4). Live check at M8: no UDP peer connections from the
  client (netstat/PacketLog) while in a match.
