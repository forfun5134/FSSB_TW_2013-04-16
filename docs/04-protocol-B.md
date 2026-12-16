# 04 — Connection B (game session channel, opcodes 9000–9009)

Connection B (`dword_11FAA68`) is a second TCP connection to the game server, owned by the
**CObserverSystem singleton** (`sub_68E9F0()` → `&unk_11B14B8`). It carries gameplay
traffic as **relayed inner packets** (see `05-game-protocol.md`) plus a small control
protocol (this document). Same transport/handshake as connection A (`02-transport.md`).

## 1. Connection setup

- Host/port come from the CObserverSystem object: `char* host @ +32`, `u16 port @ +24`
  (delivered by a connection-A S2C during match setup — opcode TBD, `03-protocol-A.md` §8).
- Two entry points (both called from `CInterfaceLayer_Loading`, profile `+6744 != 0`):

| function | line | sends |
|---|---|---|
| `sub_B0AEE0(sys, host, port, arg)` | 847545 | **C2S 9000**, empty payload |
| `sub_B0B0A0(sys, host, port, *(u32*)(sys+20), *(u32*)(sys+24))` | 847584 | on connect success: **C2S 9002**, 8-byte payload `[u32 sys+20][u32 sys+24]` (session identifiers assigned by the server) |

- `sub_B0B0A0` also sets `sys+1=1` (connected), `sys+3=1`, `sys+19=0`, `sys+20=0`,
  `sys+21=10`.
- Teardown: `sub_B0B210` (clears flags, flushes queue `sub_B0EFB0`).

## 2. Receive loop — `sub_B0B290` (line 847636)

Drains `sub_C6E920(&op, &len, buf)` (frame payload = buf):

| op | hex | payload | action |
|---|---|---|---|
| 9005 | 0x232D | `[u8 flag][u32 servertick][inner packet]` (len−5 = inner size) | parse inner with `sub_C6EF10` (checksum verified), enqueue `{flag, servertick, decomposer}` into ring queue at `sys+52`; run **latency adaptation** (below) |
| 9006 | 0x232E | — | `sys+16 = 1` (relay enabled) |
| 9007 | 0x232F | — | `sys+16 = 0` (relay disabled) |
| 9001 | 0x2329 | ≥12 bytes | copy payload; **re-send as C2S 8061** with body = `payload[4..12]` (8 bytes) |
| 9008 | — | — | if `sys+28` object exists: `vtable+44 → (*(slot10))(obj, 1)` → set `result+975 = 1` (triggers the gameplay composer for **6708**) |

Event 5 (`sub_C6E950`) → `sub_B0B210` teardown, return 0.

### 2.1 Latency adaptation (9005)

State: `+76` base GetTickCount, `+80` base servertick, `+84` **delay budget ms**
(init **10**), `+88/+92` drift sum/count, `+96` last adjust time.

```
drift  = GetTickCount - baseTick
offset = servertick - baseServertick
if drift >= offset:
    excess = drift - offset
    if excess <= budget:            # within budget
        if excess > 100: sum += excess; count++
        if now-last > 1500ms and count > 20:
            budget = clamp( 2*avg(sum/count), 0.9*budget, 2000 )
    else:                           # too late
        budget = clamp( 2*excess, 0, 2000 )
else:
    rebase (baseTick = now - offset)
```

The dequeue side (`sub_B0B960`, line 847794) releases a queued packet only when
`GetTickCount - baseTick >= budget` (`sys+21` holds the budget copy) — i.e. the server's
`servertick` field drives client-side jitter buffering (5..2000 ms). **The server should
put its own tick counter (same units as GetTickCount) in 9005.**

### 2.2 Queue drain → game dispatch — `sub_A28230` (line 743455)

```
if connected (sub_B0B290 ok and sys enabled):
    while sub_B0B960(&flag, decomposer):
        if flag == 1:
            opcode = sub_C6EFF0(decomposer)
            vtable[63](logicLayer, opcode, decomposer)   # CLogicLayer_Game::sub_A25300
else if profile+221…+6744:  send C2S 8063 (empty, via connection A)
```

So **only 9005 packets with flag == 1 are dispatched into the game logic** (which may
re-relay them to the server if `dword_11B687C != 0` — see `05-game-protocol.md`).

## 3. Send side — `sub_B0BD80` (line 847898)

```
if sys+16 (relay enabled) && sys+4 && sys+8 && composer:
    sub_C6F4C0(composer)                    # finalize inner packet
    if sub_B0E060(sys, composer) != 0:      # packet filter (0 = drop)
        payload = [u8 a2][u32 GetTickCount()][inner packet bytes…]
        sub_C6E8E0(9004, innerSize + 5, payload)
```

- **C2S 9004 = `[flag u8][client tick u32][inner packet]`** — the relay of gameplay
  packets (inner = `[chk][op][len][body]`, checksummed).
- Callers: `CLogicLayer_Game::sub_A25300` relays with `flag=1`; gameplay send sites
  (lines 735824 op 6708, 742646 relay path).
- `sub_B0BE50` (line 847938): **C2S 9009** empty (keepalive/ack, sent when `sys+1`).

## 4. Control-opcode summary

| dir | op | payload | meaning |
|---|---|---|---|
| C2S | 9000 | empty | session announce (variant A of connect) |
| C2S | 9002 | `[u32][u32]` | session announce with 2 server-assigned ids |
| C2S | 9004 | `[u8 flag][u32 tick][inner]` | relay gameplay packet |
| C2S | 9009 | empty | keepalive / end marker |
| C2S | 8061 | 8 bytes | automatic reply to S2C 9001 (body = 9001[4..12]) |
| S2C | 9001 | ≥12 bytes | request → client echoes 8061 on connection A |
| S2C | 9005 | `[u8 flag][u32 servertick][inner]` | relay gameplay packet to client |
| S2C | 9006 | — | enable relay (`sys+16=1`) |
| S2C | 9007 | — | disable relay (`sys+16=0`) |
| S2C | 9008 | — | set gameplay flag `obj+975=1` (client will emit 6708) |

## 5. Open questions (connection B)

1. ~~Who sends the host/port/session ids~~ — **resolved (M4)**: **S2C 8066**
   `[u32 type][u32 sys20][u32 sys24][16B ip][u16 port][u32 extra]` (34 B,
   `sub_709670`): type 0 → `profile+6744=1`, observer `sys[5]=sys20`,
   `sys[6]=sys24`, host@+32, port, `profile+4756=extra` (**M7a: extra's
   source = first u32 of S2C `6041`, `sub_6F74F0`; server sends no 6041
   ⇒ extra stays 0**). Server sends it per
   player with **unique sys20/sys24**; errors: type −1..−3/−20/−21.
2. ~~Contents of 9002's two u32s~~ — **resolved (M4)**: exact echo of that
   player's 8066 `sys20/sys24` → server-side bind to accountId/room;
   unknown ids → close. `9000` (no ids) → best-effort bind to the only
   active match.
3. ~~Meaning of 9001's payload fields and why 8061 is echoed on **connection A**~~ —
   **closed as server-originated by design (M7a)**: the client side is complete
   (`sub_B0B290` @847766 copies the S2C 9001 payload after the first dword and
   re-sends it as C2S `8061` on conn-A); what the request *means* is the
   server's choice. Our server never sends `9001`, so `8061` stays on the
   ignore fallback — introduce `9001` only if a live flow demands an echo.
4. `sub_B0E060` filter rules (what inner packets are dropped client-side).
5. Whether both `sub_B0AEE0` (9000) and `sub_B0B0A0` (9002) paths are used in different
   builds/modes (only one is called per flow site) — M4 server accepts both.

**M4 server behavior:** relay = fan-out `9004` → `9005` to the *other* bound
players with server `Date.now()` as servertick; inner packets are
checksum-verified (`docs/05` §1) and **deduped by body hash for 3 s** — the
client re-relays every `9005` it receives (`sub_A25300` case 1), so without
dedupe the hub would loop. Match ends when the room's last conn-B closes →
`match_history` row + room returns to waiting (3002 status 0).
