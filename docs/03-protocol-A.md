# 03 — Connection A (InterLayer protocol)

Connection A is the primary client↔server channel: login, channel/lobby, room, items,
shops, clubs, tournaments, mail, matchmaking, result, observer control, heartbeats.
Object `dword_11FAA60`; helpers `sub_C6E600` (send), `sub_C6E6A0` (recv),
`sub_C6E590` (connect), `sub_C6E5C0` (disconnect).

## 1. Frame & payload

See `02-transport.md`. Payload = packet **body only** (no checksum, no inner header).
Opcode lives in the frame header (bytes 4..5). Body starts at frame byte 8.

## 2. Stage model — the client reconnects to different servers

`CInterfaceLayer_*::Process_EnterChannel` (`sub_5F2D40`, line 260352):

```
sub_C6E5C0(); sub_C6E540(); sub_C6E450();          // tear down connection A
sub_C6E590(resolve(sub_5A7CF0(profile) → host, port)); // reconnect to next stage
sub_5F5330(this, 0);                               // stage handshake: 1023 only (a2=0)
```

So a single TCP connection A walks through server stages (login → channel → lobby/room …),
each stage beginning with its own first packet. The host:port for each stage comes from
the profile (filled by earlier server responses or by command line — see §5).

Stage-handshake candidates observed: **15001** (login stage, §5), **1003 *or* 1023**
(one per connect — never both from one trigger; `09` §2 M8e: nine twin composers,
`sub_5F5330` paths always send 1023, 1003 only on `dword_11B6844`-gated 6082
reconnects — `sub_5F5330` / `sub_623490` / `sub_636F30` / `sub_648340` … one per
channel type), **15004/15009/15015** family (gated by `dword_11B680C`).

## 3. Receive dispatch (S2C)

Four pumps (see `01-architecture.md` §1). Handler signature after the base pump:

```
ProcessPacket(this, u16 opcode, u8* body, u16 bodyLen)     // body = payload
```

- Base pre-dispatcher `sub_5ECE70` (line ~396xxx region, called by `sub_5E77E0` before
  the layer handler) handles these opcodes itself:
  `6758, 6760, 6762, 6877, 6901, 8280, 8302, 8304, 8306, 8309, 8313, 8322, 8352,
   8497, 8498, 8500, …` (hex cases 0x1A66…0x2134 in the switch).
- Layer handlers: `CInterfaceLayer_*::sub_XXXXXX` per layer (vtable slot 43 = +172),
  e.g. Login `0x72AE20`, Lobby `0x6F4690`, Room `0x80D250`, Channel `0x617160`,
  ItemShop `0x6CD310`, VSLobby `0xA879E0`. Full slot table: `tools/out/vtables.json`.
  Note: `CInterfaceLayer_Game::sub_685DD0` (Game/GamePlayGround/GamePractice) is an
  **empty stub** — gameplay packets are not pushed to the game UI layer; the logic layers
  handle them (see `05-game-protocol.md`).
- Logic pumps: `sub_A28430` (filters then dispatches e.g. `1004 → sub_A37FD0`,
  `15001..15003`, `32100 → sub_A29BD0` (replies 32101), `9500..10023`, `8058/8064/8006…`),
  `sub_A60CD0` (huge switch: 6007–6832, 7018–7422, 8006–8760, 9101–9366, 12002,
  15008–15021, 32108–32114).
- Per-layer dispatch tables: see `06-packet-catalog.md`.

## 4. Heartbeat

`C2S 20000` empty every 20 s; `S2C 20000` accepted (records rx time); watchdog120 s
(`02-transport.md` §6).

## 5. Login stage — verified packet layouts

### 5.1 C2S 15001 — auth request (`sub_728EC0`, line 395640), body = 197 bytes

| offset | size | content |
|---|---|---|
| 0 | 17 | `"A187FC0631150D53\0"` — client build/version magic (same constant used by every connect path: lines 261523, 265172, 281412, 282604, 292119, 299292, 325805, 343135, 386114, 395656, 398898, 776522, 777192) |
| 17 | 36 | reserved — source region is zeroed before copy (sent as zeros in this build) |
| 53 | u32 LE | `profile+3860` — numeric arg from command line / stage setup (also passed to `sub_B25D00`) |
| 57 | 21 | `profile+3864` — string arg from command line (NUL-padded) |
| 78 | u32 LE | login-layer `+432` (also copied to `profile+4052`; usually 0 — TBD) |
| 82 | u32 LE | `profile+3812` — numeric arg from command line |
| 86 | 41 | **login ID** (`profile+1416`, strncpy 40, NUL-padded) |
| 127 | 33 | **password** (`profile+1457`, strncpy 32, NUL-padded) — PLAINTEXT |
| 160 | 37 | `profile+1490` — extra string from command line (TBD semantics) |

Guard: sent at most once (`byte_11B13CC`).

### 5.2 S2C 1501 — auth result (`sub_72DF40`, line 397805)

- body: `u32 status @0` — client reads `*(u32*)(body+4)`… *(note: handler reads offset 4;
  verify against a live capture before implementing — flagged in §8)*. Non-zero → popup
  `T_MSG_NET_048` + disconnect; zero → proceed.

### 5.3 C2S 3407 / S2C 3408 — continuation / record list

- **C2S 3407** body = `u32 counter` (auto-login path: `*(login+452)` initial 0; retry path:
  count of verified records — `sub_72BBB0` line 396869).
- **S2C 3408** body (`sub_72BBB0`):
  ```
  u32 @0   header field (copied to local)
  u32 @4   count
  repeat count times:
      51 bytes  record (MD5-verified: MD5(record) must equal the following string)
      33 bytes  MD5 hex string (NUL-terminated, 32 hex chars)
  ```
  MD5 mismatch → popup `T_MSG_NET_030`/`T_MSG_NET_005` + re-send 3407.
  Empty count → error `T_MSG_NET_031`, re-show login popup.

### 5.4 C2S 15001-family variants

`sub_5F4750` → **15004** empty (gated `dword_11B680C`); `sub_5F4A70` → **15009**
`[u16 x][u32 y]`; `sub_5F4B70` → **15015** `[u32]` (value = layer-62 object `+2264`).
S2C counterparts exist in `sub_A60CD0`'s table (15008/15010/15012/15014/15016/15021).

### 5.5 Other login-stage opcodes

| dir | op | builder/handler | notes |
|---|---|---|---|
| C2S | 1003, 1023 | nine twin composers (`sub_5F5330`, `sub_623490`, …) | stage handshake after channel-enter/reconnect — **one per connect** (1023 default; 1003 only when `dword_11B6844`/IDCheck path, `09` §2 M8e) |
| C2S | 6078 | `sub_5F5210` | |
| C2S | 32101 | `sub_A29BD0` reply | `[u32 v][u32 -2][u32 0]` in response to S2C 32100 |
| C2S | 20002 | `sub_72C230` | reply to S2C 20001 |
| S2C | 1004 | `sub_72AF20` | |
| S2C | 5555 | `sub_72C140` | |
| S2C | 7114 | `sub_72C5F0` | |
| S2C | 20001 | `sub_72C230` | |

## 6. Command line → profile fields (`sub_7292D0`, line 395700)

`GetCommandLineA` tokenized; number of args selects a case:

| case | effect |
|---|---|
| 1 | `login+190=1` (auto-login), host=arg1, port=arg2, `profile+3860=0` |
| 3 | host, port, ID→`+1416`, PW→`+1457` |
| 4 | ID→`+1416`, PW→`+1457`, host→`login+394`, port→`login+412`, `+3860=atoi`; then builds `"ID:PW:+3860"`, XORs each byte with `0x64` then `0x7A` (net `0x1A`), hex-uppercases it into `profile+6081` |
| 6 / 7 | `+3860=atoi`, `sub_B25D00(game, v)`, `+3864=arg`, `+3812=atoi`, ID→`+1416`, `+1490=arg`, host→`login+394`, port→`login+412`, `+1564=arg` |

## 7. Send mechanics

- `sub_C6E600(op, len, body)` — the universal C2S send (returns frame handle, or −1 if
  not connected).
- After sends, code often does `if (err) sub_C6E650(32118, op, handle, err)` — the
  32118 status frame (rarely fires; see `02-transport.md` §5).

## 8. Open questions (connection A)

1. Exact `S2C 1501` status offset (handler reads `body+4`, expected `body+0`) — verify
   with a live capture.
2. Semantics of `profile+3812/3860/3864/1490/1564` and `login+432` — command-line driven;
   identify what the server is expected to echo/validate.
3. Which S2C opcodes tell the client the **connection-B host:port** and session tokens
   (`CObserverSystem+20/+24/+32`) during match setup — candidates in `sub_A60CD0` table
   (6054/6055/6076/6084/6122/6132/6140/6142/6144/6146/6171/6186/6222 …).
4. Full body layouts for the remaining C2S opcodes — extraction recipe:
   `tools/gen_catalog.py` gives sender addresses; read the builder (pattern:
   stack buffer → field writes → `sub_C6E600`).
