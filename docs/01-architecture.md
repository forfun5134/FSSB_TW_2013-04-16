# 01 — Architecture

All statements below are verified against `FreeStyleU_DEVM.exe.c` unless marked *(inferred)*.

## 1. Big picture

The client talks to the game server over **two independent TCP connections** ("connection A"
and "connection B"), plus a **P2P mesh** (FSP2PNet/ENet-based) between clients for gameplay.
There is also a patch/launcher channel (`FSLauncher.exe`, `[PATCH] FTPIP`, `[LINK]` URLs in
`game.cfg`) which is out of scope for gameplay servers.

```
                 +---------------------- game server (port from game.cfg [GAME] PORT=10001)
                 |                       |
   TCP conn A ---+--- InterLayer protocol (opcodes 1003..40002, login/lobby/room/items/…)
                 |
   TCP conn B ---+--- session protocol (opcodes 9000..9009) carrying inner game packets
                 |
   P2P mesh  ----+--- clients exchange inner game packets directly (FSP2PNet)
```

### Connection A — `dword_11FAA60`

- Object created by `sub_C6E450`, connected by `sub_C6E590(host, port)` (many call sites:
  `005F2D40`, `005FC230`, `00620760`, `00620DF0`, `00636960`, `0064B610`, `006881D0`,
  `006AE650`, `006E76A0` region, … — the client (re)connects at different UI stages).
- Send: `sub_C6E600(opcode, payloadLen, payload)` → `sub_C72AF0` (8-byte header frame).
  **Payload is the packet BODY only** — no inner header, no checksum (see §3).
- Receive: `sub_C6E6A0(&opcode, &len, buf)` → `sub_C72330` (frame extraction + decrypt).
- Owner/dispatchers (all drain the same socket; the active one is game-state dependent):

  | Pump | Site | Role |
  |---|---|---|
  | `CInterfaceLayer::sub_5E77E0` | line 254591 | UI pump: pre-dispatch `sub_5ECE70`, then virtual `+172` = `CInterfaceLayer_*::ProcessPacket(opcode, rawBuf, len)`; heartbeat handling |
  | `sub_A28430` | line 743506 | logic-layer pump (called from `00979240`, `00986C80` = CLogicLayer_GamePlayGround/GamePractice, `00A15760` = CLogicLayer_Game region) |
  | `sub_A60CD0` | line 767675 | second logic pump (called from `sub_A5E4E0`) — handles 6007…9366, 12002, 15008–15021, 32108–32114 |
  | `sub_A4BD30` | line 758675 | drain/purge (discards pending packets, used during transitions) |

- `CInterfaceLayer::sub_5E77E0` details (verified):
  - gated by `*(this+148) != 0` (network-enabled flag of the layer);
  - event `sub_C6E6D0` value `5` → virtual `+220` cleanup and disable;
  - **S2C opcode 20000** → record `timeGetTime()` at `this+156` (last heartbeat rx);
  - all other opcodes → `sub_5ECE70(this, op, buf, len)` (base pre-dispatcher, handles
    6758/6760/6762/6877/6901/8280/8302/8304/8306/8309/8313/8322/8352/8497/8498/8500/…)
    then `ProcessPacket` (vtable +172) with **the raw payload buffer**;
  - if handler sets `*(this+160)` the loop breaks;
  - **C2S heartbeat: opcode 20000, empty payload, every 20 000 ms** (`this+152` = last send);
  - watchdog: no 20000 received for 120 000 ms while last send >10 000 ms ago →
    `sub_C6E5C0()` disconnect.

### Connection B — `dword_11FAA68`

- Object created by `sub_C6E730`, connected by `sub_C6E870(host, port)`, owned by the
  **CObserverSystem singleton** (`sub_68E9F0()` → `&unk_11B14B8`).
- Connect functions:
  - `sub_B0AEE0(sys, host=char*@sys+32, port=*(u16*)(sys+24), arg)` → sends **9000** (empty);
  - `sub_B0B0A0(sys, host, port, *(u32*)(sys+20), *(u32*)(sys+24))` → on success sends
    **9002** with 8-byte payload `[u32 @sys+20][u32 @sys+24]` (session identifiers assigned
    by the server).
  - Both are called from the Loading UI (`CInterfaceLayer_Loading::sub_6E76A0`,
    `sub_6E9BA0`) when profile `+6744 != 0` *(inferred: "online match" mode flag)*.
  - The host/port the client uses for B are stored in the CObserverSystem object
    (`+32` = hostname string, `+24` = port) — they are delivered by a connection-A S2C
    packet during match setup (exact opcode TBD, see §08 open questions).
- Send: `sub_C6E8E0(opcode, len, payload)`; receive loop `sub_C6E920`/`sub_B0B290`.
- C2S opcodes: **9000, 9002, 9004, 9009**; S2C: **9001, 9005, 9006, 9007, 9008**.
  Full semantics in `04-protocol-B.md`.

### P2P mesh

- `FSP2PNetPlugin` (vtables `0x10C2024`, `0x10C2034`), `sub_C6FB40` prefixes packet id `0xD1`;
  events: 1 = connect/RTT, 2 = payload → callback, 4 = disconnect, 6 = inner packet,
  7 = "send this InterLayer message to the server".
- `CLogicLayer_Game::sub_A28000` (virtual) pumps events from `sub_808D30()`:
  - event 6 → `sub_C6EF10` parse **inner packet** → vtable slot 63 (`ProcessPacket`);
  - event 4 → `sub_A31450(this, 0)`;
  - event 7 → payload `[u16 opcode][…]` → `sub_C6E600` **sends it on connection A**.
- Send router `sub_A1A8D0(this, composer, …)`:
  - if state checks pass and local-own (`state & 0x2F` or `dword_11B69B0 == 1`)
    → `sub_A4BDA0(composer)` = loopback dispatch;
  - else → `sub_C6F4C0(composer)` (finalize inner) → `sub_AEEFE0(FSP2PNet, buf, size, 1)`
    = P2P send.

## 2. Inner game packets

Gameplay messages (opcodes 1000–6708, see `05-game-protocol.md`) use the **inner packet**
format `[checksum u8][opcode u16 LE][bodyLen u16 LE][body]` (total `bodyLen+5`, cap 0x4000):

- built by `CPacketComposer` (vtable `0x10B09CC`), finalized by `sub_C6F4C0`;
- checksum = `(u8) sum(bytes[1 .. bodyLen+4])`;
- parsed by `sub_C6EF10` (rejects on checksum mismatch or size outside `[5, 0x4000]`);
- carried **verbatim** as payload of:
  - P2P sends (`sub_AEEFE0`, via `sub_A1A8D0`),
  - connection B **9004** (C2S) and **9005** (S2C).

The same numbers can ALSO appear on connection A (request/response pairs, service messages)
— the number spaces are separate; see `06-packet-catalog.md` for per-channel disambiguation.

## 3. Connection A payload rule (important!)

Connection A frames are `[8-byte header][payload]` where the header carries
`opcode` and `payloadLen` (plain: `[0..3]=0, [4..5]=op LE, [6..7]=len LE`).
The payload is the **raw packet body** — the 5-byte inner header and checksum are *not*
present on this channel. Verified by handlers that parse `*(u32*)buf` as the first body
field (`sub_70CD10` reads status/count at body+0, `sub_5EDC50` reads a u32 count at
body+0, `sub_A29BD0` reads u32 at body+0 then bytes from body+8) and by C2S builders that
pass bare stack bodies to `sub_C6E600` (`sub_69C790` → 5001 `[u32][u32]`,
`sub_728EC0` → 15001 197-byte body, `sub_72BBB0` → 3407 `[u32]`).

Connection B and P2P DO carry the full checksummed inner packet inside their payloads.

## 4. Global flags (routing state)

| Flag | Meaning (verified usage) |
|---|---|
| `dword_11B687C` | "server-relay mode" (**no decompile writer** — config-set class, like the half-float flags). ≠0 → `CLogicLayer_Game::sub_A25300` re-wraps **every** inner packet it dispatches (fed by both P2P event 6 and conn-B 9005 arrivals — hence our M4 hash-dedupe) via `sub_B0BD80` → C2S **9004 `[u8 flag=1][u32 GetTickCount][inner]`**; also enables `006E76A0` auto-connect (role 0) and — together with `+6744`≠0 — suppresses `sub_A1A8D0` compose sends. Live value → M8 histogram (1000-band inside 9004 ⇒ on) |
| `dword_11B69A8` + `sub_A01000(dword_11B5ED8)` | recorder gate → `sub_A022C0` (in `sub_A25300` only when `+6744==0`); at S2C 6025-code0 (`sub_818590`) ≠0 → `sub_A00C90(mode 0 if (+4830==0 ∥ +4760≠0 ∥ +6744≠0 ∥ room-state 5) else 1)` and **RakNet peer registration** (`sub_A023C0` over the room-member list) **only when `A01000==1 && +6744==0`** |
| `dword_11B69B0` | **TestMode**: `sub_727290` sets =1 when `<cwd>\TestCharData.xml` `root/TestMode` atoi==1 — **file not shipped → 0 live**; =1 forces `sub_A1A8D0` loopback, out-router local dispatch (`sub_A57890` mode 3) and `sub_A452F0` state bytes (`+224=1, +228=0, +233=1`) |
| `dword_11B5ED8` | state object for `sub_A01000` (0/1/2 = states; 2 blocks `sub_A1A8D0` sends) |
| profile `+6744` | "8066/8065 armed". **=1**: S2C **8066 type 0** handler `sub_709670` (`case 0x1F82` — also stores `[2×u32 ids][16B ip][u16 port]` into net-sys, `+4756`←extra) or after C2S **8065** send (`sub_712F50`/`sub_713080`/`sub_8AD9A0`); **=0**: 8066 negative codes (`T_MSG_*` error) or session resets. Gates: skip `006E76A0` auto-connect (needs `+6745≠0 && +6744==0`), skip 6025 peer registration (needs `==0`), suppress compose (with relay-mode ≠0). Our flow: conn-B connect one-shot at stage tick (`sub_6EAD60`→`sub_6E9BA0`→`sub_B0B0A0` → C2S **9002 `[sys20][sys24]`**) |
| profile `+6745` | "conn-B dest pending": **=1** via S2C **8072** (`case 0x1F88` → `sub_83CFA0` writes net-sys `+32` ip / `+48` port); `006E76A0` connects via `sub_B0AEE0` → C2S **9000** hello + 12×12 slot grid init (`720895` each; purpose unverified — hash/dedupe candidate) when relay-mode ∧ role 0 ∧ `+6745≠0 ∧ +6744==0`; **unused by our flow** (8066/9002 instead) |
| `byte_11B13CC` | one-shot guard for `sub_728EC0` (login packet sent once) |
| `dword_11B6918` | non-zero → auto-login path sends 3407 right after connect (instead of showing the login popup) |

## 5. Login flow (connection A) — verified

1. `CInterfaceLayer_Login::sub_727FB0` resolves host (`gethostbyname(this+394)`),
   port `*(u16*)(this+412)`, calls `sub_C6E450` + `sub_C6E590(host, port)`.
   On failure prints `Fail to Connect Server`.
2. After connect:
   - `dword_11B6918 != 0` → immediately send **3407** `[u32 = *(this+452)]` (auto-login);
   - else if `*(this+190) == 0` → `sub_728EC0` (send **15001**, see below);
   - else → show login popup (`ui_login`, `ui_pop_login.bml`,
     `textinput_login_id`, `textinput_login_pass`).
3. Login button → `sub_728BA0`: copies ID → profile `+1416` (≤40 chars),
   password → profile `+1457` (≤32 chars, **plaintext on the wire**), then `sub_728EC0`.
4. **C2S 15001** (auth), 197-byte body — layout in `03-protocol-A.md`.
5. **S2C 1501** → `sub_72DF40`: reads `*(u32*)(buf+4)`; non-zero → error `T_MSG_NET_048`
   + disconnect (`sub_C6E5C0`); zero → proceed (`sub_5E0F20`).
6. **S2C 3408** → `sub_72BBB0`: reads `[u32 hdr][u32 count]` then `count × (51-byte record +
   33-byte MD5 hex)`; verifies MD5 of each record (mismatch → `T_MSG_NET_030`/`T_MSG_NET_005`
   popup + re-send **3407** `[u32 counter]`); on success increments counter and continues.
   *(inferred: server/asset-list download with integrity records)*
7. **S2C 1004**, **5555**, **7114**, **20001** are also handled by the Login layer
   (handlers `sub_72AF20`, `sub_72C140`, `sub_72C5F0`, `sub_72C230`); 20001 → client
   replies **20002**.

## 6. Threading / pump model

- Single main-thread message pump; network pumps run inside layer/logic `OnTick` methods.
- Multiple pumps exist for connection A but only the one belonging to the active game state
  has its enable flag set (`*(layer+148)` etc.) — they do not race in practice.
