# 02 — Transport: framing, handshake, crypto (CTCPPacketCoder)

Everything here is verified against the decompile and `objdump` of `FreeStyleU_DEVM.exe`
(imagebase 0x400000, `.text` file offset = VA − 0x400000). Function addresses are VAs.

Used by **both** connection A (`sub_C6E590` → `sub_C72710`) and connection B
(`sub_C6E870` → `sub_C72710`) — each TCP connection performs its own handshake.

## 1. Frame format (both directions, both connections)

```
byte  0..3   u32  always 0 (plain); scrambled after encryption enabled
byte  4..5   u16 LE  packet number (opcode)
byte  6..7   u16 LE  payload length N
byte  8..    N bytes payload
total frame  = N + 8      (max payload: inner-packet cap 0x4000 ⇒ frame ≤ 0x4008)
```

- Build (`sub_C72AF0`): `memset(frame,0,N+8); frame.u16[2]=op; frame.u16[3]=N;
  memcpy(frame+8, payload, N); sub_C78BA0(coder, frame, N+8); WSASend`.
  `sub_C78BA0` is a no-op while the encode flag is off.
- Receive: ring buffer 0x8000 at `conn+30`, read cursor `u16@32798`, available `u16@32800`.
  `sub_C71FA0` = `select`+`recv` into ring; `sub_C72330` = extract one frame:
  `sub_C78660` (GetPacketSize) → copy payload (`frameSize-8`) out → `sub_C78740`
  (DecodePacket: header check + payload XOR in place) → advance cursors.
- On decrypt failure: writes `…_LogOut_CheckTag_Failed.log` /
  `…_LogOut_DecodePacket_returns_Fail.log` and disconnects.

**Payload content per channel** (see 01-architecture §3): connection A carries the raw
packet **body**; connection B payloads (9000–9009) and P2P payloads carry the **inner
packet** (`[chk][op][len][body]`) where applicable.

## 2. Handshake (per connection) — `sub_C72710` line 1024958

```
client                                     server
  |-- TCP connect -------------------------->|
  |-- frame op=10, N=0 (PLAIN) ------------->|     (encode flag still off)
  |<-- frame op=11, N>=16 (PLAIN) -----------|     server-chosen key material
  |   ProcessCoderPacket (line 1025203):
  |     skey = u32@payload[3] ^ 0x453A2CB9
  |     ckey = 0x177E8A32 ^ u32@payload[7]
  |     CTCPPacketCoder::InitializeInstance(coder, skey, ckey)
  |     decode flag (coder+8) := 1
  |-- frame op=12, N=0 (PLAIN) ------------->|     still PLAIN (encode off)
  |   encode flag (coder+4) := 1             |     (SetOwningNode(coder,1))
  |======= encrypted from here on ===========|
```

Rules (verified):

- `ProcessCoderPacket` **requires `op == 11 && len >= 16`**; any other packet during the
  handshake → return 0 → client logs `ProcessCoderPacket returns Fail` and disconnects.
  **The server must send pkt 11 promptly after receiving pkt 10.**
- pkt 11 payload layout: bytes `[0..2]` unused by client, `[3..6]` = `skey ^ 0x453A2CB9`
  (LE), `[7..10]` = `ckey ^ 0x177E8A32` (LE), `[11..15]` unused (len must be ≥ 16).
  Constants come from `sub_5C8D60` (line 237983): returns `1161474809 (0x453A2CB9)` and
  `394193426 (0x177E8A32)`.
- Server picks `skey`, `ckey` (random u32 each); `K = skey ^ ckey` must be identical on
  both sides (XOR is commutative — client stores them in the same order).
- After handshake the server must **decode C2S with the client's encode algorithm** and
  **encode S2C with the client's decode algorithm** (the two directions use different
  scrambles — see §4).

## 3. Coder state (`CTCPPacketCoder` at `conn+32860`) — `InitializeInstance` line 1025242

Offsets in bytes. `sub_C73420(skey)` stores skey at **+60**; `sub_C73480(ckey)` stores
ckey at **+52** and derives everything below:

```
K  = skey ^ ckey                     → +84
encodeCounter  @140 : init = (K & 0xFFF) ^ 0xCCC        (after reset at end of init)
decodeCounter  @144 : init =  K & 0xFFF
V = K ^ 0xAAAAAAAA   (used for encode-ks initial values)
W = K ^ 0x55555555   (used for decode-ks initial values)
```

**Encode-side keystream words** (from `V`, computed once in `sub_C73480`):

| field | init | shift const |
|---|---|---|
| `k92`  u8  | `(V >> 5)  & 0xFF`     | +292 = 5 |
| `k94`  u16 | `(V >> 9)  & 0xFFFF`   | +296 = 9 |
| `k100` u8  | `(V >> 17) & 0xFF`     | +300 = 17 |
| `k104` u32 | `(ckey >> 21) \| (V << 11)` | +312 = 21, +308 = 11 |

**Decode-side keystream words** (from `W`):

| field | init | shift const |
|---|---|---|
| `k116` u8  | `(W >> 3)  & 0xFF`     | +344 = 3 |
| `k118` u16 | `(W >> 7)  & 0xFFFF`   | +352 = 7 |
| `k120` u8  | `(W >> 2)  & 0xFF`     | +356 = 2 |
| `k132` u32 | `(skey >> 5) \| (W << 27)` | +368 = 5, +364 = 27 |

**Step counters** (advanced after every packet, post-increment):

| encode steps | init | decode steps | init |
|---|---|---|---|
| `+248` u8  | 5  | `+268` u8  | 31 |
| `+250` u16 | 1  | `+270` u16 | 12 |
| `+252` u8  | 9  | `+276` u8  | 3  |
| `+264` u32 | 1023 | `+280` u32 | 11 |

Flags: `+4` = encode-enabled, `+8` = decode-enabled.

## 4. Packet protection algorithms

### 4.1 Client ENCODE — `sub_C78BA0` (line 1029…, VA 0xC78BA0) — server must DECODE this

```
1. ++encodeCounter;  tag = K ^ encodeCounter            (u32, LE bytes tag0..tag3)
2. header.u16[2] ^= k94        // opcode field
   header.u16[3] ^= k94        // length field
3. scramble 8-byte header (objdump-verified):
   h0 = tag0        h1 = opcodeLo'    h2 = tag2       h3 = tag1
   h4 = lengthLo'   h5 = tag3         h6 = opcodeHi'  h7 = lengthHi'
   (primed header: bytes0..3 = 0, [4..5]=opcode, [6..7]=length; ' = after step 2)
4. payload XOR: for each full 8 bytes: two u32 ^= k104; remainder:
   1 byte : ^= k92  (low byte)
   2 bytes: ^= k94
   3 bytes: ^= k94 (u16) then byte2 ^= k100
5. advance: k92 += step248++;  k94 += step250++;  k100 += step252++;  k104 += step264++
```

Server decode of a C2S frame: recover `tag = h0 | h3<<8 | h2<<16 | h5<<24`, check
`++decodeCounter == K ^ tag`; recover `opcode' = h1 | h6<<8`, `length' = h4 | h7<<8`,
`opcode = opcode' ^ k94`, `length = length' ^ k94`; XOR payload with `k104/k92/k94/k100`;
advance steps. Server's decode state must be initialized exactly like the client's encode
state (§3: encodeCounter init `(K&0xFFF)^0xCCC`, encode-ks from V, encode steps).

### 4.2 Client DECODE — `sub_C78740` (VA 0xC78740) / size `sub_C78660` (VA 0xC78660) — server must ENCODE this

Client reads from the wire:

```
length  = k118 ^ ( h2 | h4 << 8 )          (sub_C78660; rejects if length > avail-8)
tag     = h3 | h7<<8 | h1<<16 | h5<<24      (sub_C78E50: ++decodeCounter == K ^ tag)
opcode  = k118 ^ ( h6 | h0 << 8 )
payload XOR: u32s ^= k132; tails:
   1 byte : ^= k116     2 bytes: ^= k118     3 bytes: ^= k118 (u16), byte2 ^= k120
advance: k116 += step268++; k118 += step270++; k120 += step276++; k132 += step280++
```

Server encode of an S2C frame (inverse):

```
++encodeCounter; tag = K ^ encodeCounter
h3 = tag0; h7 = tag1; h1 = tag2; h5 = tag3
h6 = (opcode ^ k118) & 0xFF ; h0 = (opcode ^ k118) >> 8
h2 = (length ^ k118) & 0xFF ; h4 = (length ^ k118) >> 8
h0..h7 written; bytes at positions not listed stay from the primed zero header
   (note h0/h1 are shared: h0 carries opcodeHi, h1 carries tag2 — see table below)
payload XOR with k132/k116/k118/k120; advance decode-steps.
```

**Important:** the two scrambles are different (asymmetric). Server-side state:

| server direction | algorithm | counter init | ks source |
|---|---|---|---|
| decode C2S | client-encode (§4.1) | `(K&0xFFF)^0xCCC` | V, ckey, steps 5/1/9/1023 |
| encode S2C | client-decode (§4.2) | `K&0xFFF` | W, skey, steps 31/12/3/11 |

Each direction's counter/ks advances independently and in lockstep with the peer's
opposite-direction state. Payload XOR covers the payload only (never the 8-byte header).

### 4.3 Header byte map (quick reference)

Encode-produced wire (client → server):

| wire byte | content |
|---|---|
| h0 | tag0 |
| h1 | opcode low (after ^k94) |
| h2 | tag2 |
| h3 | tag1 |
| h4 | length low (after ^k94) |
| h5 | tag3 |
| h6 | opcode high (after ^k94) |
| h7 | length high (after ^k94) |

Decode-expected wire (server → client):

| wire byte | content |
|---|---|
| h0 | (opcode ^ k118) >> 8 |
| h1 | tag2 |
| h2 | (length ^ k118) & 0xFF |
| h3 | tag0 |
| h4 | (length ^ k118) >> 8 |
| h5 | tag3 |
| h6 | (opcode ^ k118) & 0xFF |
| h7 | tag1 |

## 5. Auxiliary frame: op 32118 (`sub_C72940`, via `sub_C6E650`)

18-byte frame, always: `[hdr8][u16 subOp][u32 x][u32 y]` — header opcode is `32118`
in practice (`sub_C6E650(32118, packetNum, handle, err)` after a send; mostly guarded by
`if (err != 0)` so it fires only on send errors / special paths). Server should tolerate
(ignoring) 32118 frames in both directions.

## 6. Heartbeat (connection A only, `CInterfaceLayer::sub_5E77E0` line 254591)

- C2S **20000** empty payload every 20 000 ms (jitter-free timer at `layer+152`).
- S2C **20000** records `timeGetTime()` at `layer+156`.
- Client disconnects if nothing received for 120 000 ms while its last send was
  >10 000 ms ago (`sub_C6E5C0`).
- The server should reply to (or at least accept) 20000 and should send its own
  20000 keepalives if it wants the client's watchdog quiet — the client only *records*
  S2C 20000; it does not require it, but a silent server for 120 s drops the connection.

## 7. Server implementation checklist (transport)

1. Accept TCP; expect **plain** pkt 10 (`op=10,len=0`).
2. Reply pkt 11 with ≥16-byte payload embedding `skey^0x453A2CB9` at [3..6] and
   `0x177E8A32^ckey` at [7..10]; choose random skey/ckey per connection.
3. Expect pkt 12 plain; from then on all frames encrypted (§4).
4. Maintain per-connection coder state exactly as §3/§4 (two independent directions).
5. Frame sizes: payload ≤ 0x4000 for inner-carrying channels.
6. Handle op 32118 gracefully; answer 20000 heartbeat on connection A.
