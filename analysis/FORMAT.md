# FreeStyleU_DEVM.exe (TW 2013-04-16) — Protocol & Container Reference

Reverse-engineered from the Hex-Rays C dump (`FreeStyleU_DEVM.exe.c`, 1,898,268 lines,
59,141 functions) and cross-checked against the PE (`FreeStyleU_DEVM.exe`) and the 811
shipped `.pak` files. Every claim below is either read directly from a decompiled
function (address cited) or validated by an executable script in this directory.

Validated artifacts:

| Artifact | What it is | Status |
|---|---|---|
| `parse_pak.py` | `.pak` container parser | 811/811 files, 46,369 entries, 0 errors |
| `cipher_sim.py` | Wire crypto round-trip model | 4/4 trials, both directions OK |
| `packet_codec.py` | End-to-end codec (cipher frame + logic packet + field schemas) | self-test OK (400 cipher round-trips, 361 schemas) |
| `opcode_literals.txt` / `packets_final.json` | Send opcode → field table | 146 handlers / 106 opcodes (83 with fields) |
| `recv_dispatch_v2.json` | Per-layer receive dispatch tables | 6 dispatchers, 0 unresolved |
| `recv_fields.json` / `recv_fields.txt` | Recv opcode → field table | 378 opcodes; 584 handler records, 241 with extracted fields (343 `null`/no extracted field sequence; see `AUDIT.md`) |
| `BUILD.json` | Target-build identity | Pins PE + Hex-Rays dump SHA-256; `audit_completeness.py` fails on mismatch |
| `audit_completeness.py` / `AUDIT.md` | Catalog consistency + uncertainty census | Internal checks pass; external/server behavior and listed static-analysis gaps remain unverified |

---

## 1. On-disk container: `.pak` ("PGFN" / DFileGPack v2)

A `.pak` is a flat concatenation of **pack elements**, optionally followed by a 16-byte
trailer. All integers are little-endian.

```
Header (28 bytes):
  +0x00 u32 magic   = 0x4E464750  ("PGFN" LE)   // Hex-Rays shows decimal 1313228624
  +0x04 u32 version = 2                          // 2 for all 811 shipped files
  +0x08 u32 reserved                              // 0 (always, all files)
  +0x0C u32 reserved                              // 0
  +0x10 u32 reserved                              // 0
  +0x14 u32 reserved                              // 0
  +0x18 u32 entryCount

Then entryCount entries, each:
  u32 nameLen        // includes trailing NUL
  u32 offset         // start of payload = headerPos + 16 + nameLen
  u32 size           // payload byte length
  u32 end            // == offset + size ; == next header position
  char name[nameLen] // NUL-terminated asset path
  byte payload[size]

Entry headers are 16 bytes. `end` is redundant with `offset+size` and in practice is
exactly the next header offset, so parsing is: `pos = 28; repeat entryCount:
read 16B + name at pos; payload is [offset, end); pos = end`.
```

* Validation (`analysis/parse_pak.py`, full sweep): **811 files, 46,369 entries, 0
  bounds/consistency failures**. Entries are tightly packed with **no padding and no
  alignment**: `offset == headerPos + 16 + nameLen` and `next headerPos == end` for
  every checked entry (payload offsets are uniformly distributed mod 4).
* **Trailer:** every `.pak` ends with 16 bytes
  `{0x53554349, 1, 0, 0}` = `"ICUS"`, version 1, 0, 0. The two trailing dwords are
  **always 0** across all 811 files (verified), so they carry no per-file data.
* 84 files contain additional `ICUS` byte sequences inside payload data; these are
  asset data coincidences, not structural. Only the final 16 bytes are the trailer.
* Loader functions: `sub_B30090` → `sub_B304A0`. A separate sound-pack variant lives
  at `sub_560E70` / `sub_560F00` / `sub_560FE0`.

---

## 2. Wire protocol stack

The client speaks **two different framing stacks** that share one cipher:

### A. TCP cipher-frame stack (opcodes 3xxx, 4xxx, 5xxx, 6xxx, 7xxx, 8xxx, 9xxx, 15xxx, 20xxx, 321xx)

```
[ 8-byte cipher header ][ raw field bytes ]
   plaintext before crypto:  bytes 0..3 = 0
                             u16 @4  = opcode
                             u16 @6  = len(payload)
                             payload @8
```

* Built by `sub_C72AF0(this, op, len, payload, &err)` (memset zero gap, stores
  opcode at `+4` and len at `+6`, `memcpy(payload, buf+8, len)`, total `len+8`),
  then `sub_C78BA0(this+32860, buf, total)` encrypts the **whole** frame from
  offset 0 (§3). It is sent via `sub_C79280` (WSASend).
* Raw (unframed, no len word) variant `sub_C72940`: 18-byte fixed frame,
  `WORD@4 = opcode`, `WORD@6 = 10` (len), `WORD@8 = sub`, `DWORD@10`, `DWORD@14`.
* Receive: `sub_C72330` peeks the length (`sub_C78660`), copies out `declen-8`
  bytes, decrypts via `sub_C78740` (payload XOR, header permutation), and
  returns `(opcode, declen-8, payload)` to `sub_C6E6A0`. **The payload is raw
  field bytes read from offset 0 by the handler** (e.g. `sub_A60CD0` VSLobby,
  `sub_5ECE70`, `sub_A28430` call `(*(*this+172))(this, op, Src, len)` with
  `Src` = payload base). There is **no** 5-byte checksum header in this stack.
* Handshake: server opcode **11** (`len >= 16`) carries the two key words.
  `CTCPClient::ProcessCoderPacket` computes `skey = u32@payload[3] ^ 0x453ab2f9`,
  `ckey = u32@payload[7] ^ 0x177eea12` (`sub_5C8D60`), calls
  `CTCPPacketCoder::InitializeInstance(this+32860, skey, ckey)` and replies
  with opcode **12** (empty payload). Before that, opcode **10** is sent on
  connect and a `sub_C72940` ping uses `sub=0x12B/299`.

#### TCP-stack opcode catalog (`analysis/tcp_opcodes.json` / `.txt`)

`sub_C6E600(op, size, buf)` is the only send entry point for this stack.
Static scan finds **946 calls with literal opcodes / 410 literal opcode values**.
Four additional calls use runtime opcodes and are recorded separately in
`tcp_dynamic_opcodes.json`: two caller-supplied-opcode wrappers (resolved below
at their 12 literal caller sites) and two P2P route-7 forwards (opcode/length
copied from the incoming relay packet). This avoids silently omitting computed
opcode sends. Opcode buckets below cover the 946 literal sites only:
`6000–6999` (175), `8000–8999` (90), `7000–7999` (40), `9000–9999` (35),
`10000–19999` (19), `3000–3999` (14), `5000–5999` (14), `30000–39999` (7),
`4000–4999` (7), `1000–1999` (4), `20000–29999` (2), `40000–49999` (2),
`<1000` (1: `2`).

* Payload size is the 2nd argument; the payload buffer is a hand-packed local
  array whose end is a pointer variable advanced by `memcpy`/`+=`.
* **Payload sizes** are fixed-size resolved for 818 of 946 literal-opcode sites:
  196 literal-zero payloads, 603 stack-address differences (including inline-array
  bases), 18 cursor sizes recovered from straight-line stack-pointer arithmetic,
  and one suffixed literal `4u`. Nonzero resolved sizes range from 1 to 2049 bytes.
  Another 70 sites have a variable size but conservative branch-derived bounds
  recorded as `size_bounds` (opcodes 6038, 6330, 6343, 6345); their `size` remains
  null because the exact branch-selected length is not a single constant. The 58
  remaining literal sites have no recovered bounds and retain `null` / `dynamic_ptr`.
  The two P2P route-7 sends in `tcp_dynamic_opcodes.json` also have runtime lengths
  (`incoming length - 2`). A bare local name is used as a stack address only when
  declared as an inline array; pointer locals are not guessed as array bases.
* `tcp_wrapper_sends.json` records 12 literal caller sites to `sub_647D60` /
  `sub_836BF0`. Both wrappers send exactly 4 bytes (`&v4 - &v3`), and the call
  sites enumerate their opcodes; they are wrapper invocations, not extra direct
  `sub_C6E600` call instructions.
* At least 6 of these opcode numbers (`1003`, `1023`, `1031`, `6501`, `6703`,
  `6705`) are **also** used by the logic-packet stack — see the overlay note
  below. Attribute by transport + payload shape, not by opcode number alone.
* Example (opcode `6357`, fn `sub_44C5E0`): payload is one `i32` (`&v7`..`&v8`
  = 4 bytes).
* **Receive side (same connection, `sub_C6E6A0` pump).** Only 4 functions call
  the decrypt/dequeue pump `sub_C6E6A0(op, len, payload)`:
  * `CInterfaceLayer::sub_5E77E0` (`this+148` gate) — calls the UI handler
    `sub_5ECE70(this, op, payload, len)` (61 tested opcodes) and then the layer's
    `+172` virtual with the same `(op, payload, len)`;
  * `sub_A4BD30` — drain loop only (discards);
  * `CLogicLayer_VSLobby::sub_A5E4E0` → `sub_A60CD0(this, dt)` — **225 distinct TCP-frame
    opcodes**;
  * Game/Practice/PlayGround update VMs (`sub_979240`, `sub_986C80`,
    `sub_A15760`) → `sub_A28430(this, dt)` — **82 TCP-frame opcodes** (shared
    two-stage dispatcher).

  These two dispatchers (`sub_A60CD0` / `sub_A28430`, 273 distinct opcodes,
  range 1004–32114) are therefore **TCP-frame dispatchers, not logic-packet
  dispatchers**: their handlers receive a raw `(Src, len)` pointer (they never
  call the `sub_C6Fxxx` reader helpers — `recv_fields` resolves 0 fields for
  them). Their opcode sets are **disjoint from the TCP send opcodes above**
  (410 send ∩ 273 recv = 0), but often adjacent: 188 send opcodes have
  `op±1` in the receive set (e.g. 8xxx: send 8001/8003/8005/8007/8009 ↔ recv
  8006/8008/8010/8014; 6xxx: send 6006/6008/6010 ↔ recv 6007/6009/6017).
  The 9xxx block is split: observer control `9000–9009` on `dword_11FAA68`
  (§2A above), `9100–9444` on the main connection.
* The two TCP-frame dispatchers do **not** share opcode numbers with the
  logic-packet dispatchers except `1004` and `1024` (2 of 273/107).

#### Two TCP connections (`dword_11FAA60` main, `dword_11FAA68` observer)

There are **two independent TCP coder singletons**, each with its own socket and
cipher state, created lazily by a distinct wrapper family:

| Connection | Singleton | Ctor | Send / recv / poll wrappers | Target |
|---|---|---|---|---|
| **Main (game)** | `dword_11FAA60` | `sub_C6E450` (dtor `sub_C6E540`) | `sub_C6E600` (framed send), `sub_C6E650` (raw send), `sub_C6E6A0` (recv), `sub_C6E6D0` / `sub_C6E5E0` (readiness) | game server, `Option.ini [GAME]` |
| **Observer / mirror** | `dword_11FAA68` | `sub_C6E730` (dtor `sub_C6E820`) | `sub_C6E8E0` (send), `sub_C6E920` (recv), `sub_C6E950` (readiness), `sub_C6E870` (connect), `sub_C6E8A0` (disconnect) | observer (`CObserverSystem`, singleton `sub_68E9F0`) |

Both use the same frame/cipher code (`sub_C72AF0`, `sub_C72330`, `sub_C72DB0`),
so wire format is identical — only the opcode vocabulary differs.

**Observer control channel (`dword_11FAA68`, opcodes 9000–9009).** Sent via
`sub_C6E8E0` / received by the `switch` in `sub_B0B290`:

| Opcode | Dir | Meaning | Evidence |
|---|---|---|---|
| `9000` | tx | observer session start (empty payload) | `sub_B0AEE0` |
| `9002` | tx | attach with two `u32`s (`Src`,`a5`) | `sub_B0B0A0` → `[u32,u32]` (8 B) |
| `9004` | tx | **tunneled logic packet**: `[u8 flag][u32 tick][logic packet]` (payload len = logicLen+5) | `sub_B0BD80`: `v8=flag; TickCount=GetTickCount(); memcpy(v10, logic); sub_C6E8E0(9004, len+5, &v8)` |
| `9005` (`0x232D`) | rx | parse `[u8][u32][logic packet]`, `sub_C6EF10` then `sub_B0EA00` ring enqueue | `sub_B0B290` |
| `9006` (`0x232E`) / `9007` (`0x232F`) | rx | observer-mode flag = 1 / 0 (`this+16`) | `sub_B0B290` |
| `9008` | rx | request game-layer flag (`+975` on object 1) | `sub_B0B290` default branch |
| `9009` | tx | observer session stop (empty payload) | `sub_B0BE50` |
| `9001` (`0x2329`) | rx | read 3 dwords, reply with `sub_C6E600(8061, 8, [u32,u32])` on the main connection | `sub_B0B290` |

The tunneled logic packets (9004/9005) are drained by `sub_B0B960` and if
`kind == 1` dispatched through the layer's slot-252 dispatcher
(`sub_A28230`: `v5 = sub_C6EFF0(decomposer); (*(*this+252))(this, v5, decomposer)`).

**Two taps into the observer** (both gated by `dword_11B687C`):
* **receive tap** — `CLogicLayer_Game::sub_A25300` (Game receive dispatcher)
  clones the *incoming* decomposer into a composer
  (`CPacketComposer(sub_C6EFF0(a3))`, `sub_C6F080(a3,..)`/`sub_C6F530`) and
  calls `sub_B0BD80(observer, 1, v93)` — every received logic packet is forwarded
  to the observer for logging.
* **send tap** — `CLogicLayer_Game::sub_A15760` clones the outgoing 6708 packet
  (field writer `sub_A39B30`, 41 fields, see §5) and calls
  `sub_B0BD80(observer, 1, v70)`.

`dword_11B687C` gates the observer integration (`sub_68E9F0` → `CObserverSystem`).
The main server address and port come from `Option.ini [GAME]`; there is a
separate `dword_11B69B0 == 1` debug/offline mode in `sub_A57890` that feeds the
local dispatcher (factory id 3) instead of the network path.

### B. Logic-packet stack (game opcodes 1000–6708, 20005)

```
[ 1B checksum ][ u16 opcode ][ u16 len ][ field bytes ]     (5-byte header)
```

* `CPacketComposer` (`sub_C6F480(this, op)` zeroes `WORD@16388 = 5` cursor,
  writes checksum byte 0, opcode at +5, len at +7; writers append; `sub_C6F4C0`
  sets `fieldLen = cursor - 5` and `checksum = sum(bytes[1..fieldLen+5]) & 0xFF`;
  buffer base is `this+4`).
* Delivered either:
  * **locally/in-process loopback** — `sub_A4BDA0(composer)` → `CPacketDecomposer`
    ctor (recompute checksum) → `sub_A4BE60(op, decomposer)` (channels
    `a5[0..3]` = out-of-band 16-byte context block, all zero here);
  * **via the FSGameStartProcessMgr send queue** — `sub_AEEE60` (queue at
    `this+168`, type 6), `sub_AEEFE0` (queue at `this+60`, type 6),
    `sub_AEEF20` (queue at `this+168`, type 6 when `a2+4 == 0`); node layout
    `{u32 pad, u32 type, payload[0x1000], u32 size@1026, 16B ctx@1027}` pushed by
    `sub_AEAFC0` / `FSP2PNetPacketQueue::sub_AEABB0`;
  * **over P2P** — the transport prepends a 1-byte route tag
    (`sub_C6FB40`/`sub_C70CE0`: `0xD1` + logic packet, priority 3, reliability
    3 or 1). On receive `sub_C6FBE0` case 3: `0xD1` (209) → node type 6 (logic
    packet), `0xD2` (210) → node type 7.
* Two consumers drain the P2P queue (node layout from `sub_AEACE0`: `[u32 type]
  [payload@+8][u32 size@1026][16B ctx@1027]`):
  * **Logic layers** (`CLogicLayer_Game::sub_A28000`, and identically
    `CLogicLayer_GamePractice::sub_9898B0`) — pop the **game queue**
    (`sub_808D30() + 42*4`, i.e. the send queue at `FSGameStartProcessMgr+168`).
    Node type **6** → validate the 5-byte-header logic packet with
    `sub_C6EF10`, read opcode via `sub_C6EFF0`, dispatch to the layer's
    virtual slot 63 (`(*this)[63]` = `(*(*this+252))`). Node type **4** →
    `sub_A31450(this, 0)`. Node type **7** → `[u16 op][rest]` re-sent as a raw
    cipher frame via `sub_C6E600(op, len-2, rest)` on the main connection.
  * **Worker thread** `sub_AEF090` — pops the **P2P queue** (`+60`) and invokes
    the registered callback `node[0](node[0], node[1], payload, size, ctx[16])`;
  * **P2P event callback** `IFSP2PNetEventHandler::sub_A58E70` — node type **6**
    → `CPacketDecomposer_0` + `sub_C6EF10` + `sub_A4BE60(decomposer, ctx[0..3])`;
    other types ignored here.
* Validation `sub_C6EF10`; accessors `sub_C6EFF0` (opcode), `sub_C6F020`
  (fieldLen+5), `sub_C6F050` (fieldLen); read cursor at `this+16388`.

**Opcode numbers are not a strict partition between the two stacks.** At least
`1003`, `1023`, `1031`, `6501`, `6703`, `6705` are sent on *both*: as a composer
logic packet (e.g. 6501 via `sub_A4BB00` → `sub_A57890`) and as a raw cipher
frame (`sub_C6E600(6501, 0, ...)` in `sub_65E530`, empty payload; 6703 in
`sub_865AD0` with `[i32]`; 6705 in `sub_868BF0` with a ≤20-byte string). A
capture/disassembler must attribute by transport and payload shape, not by
opcode number alone. `sub_C6E600` has 410 distinct literal opcodes across 946
call sites (ranges 2, 1xxx, 3xxx–9xxx, 10xxx, 12xxx, 15xxx, 20xxx, 32xxx,
40xxx), almost all outside the composer send table.

`analysis/packet_codec.py` implements both stacks end-to-end:
`encode_tcp_frame`/`decode_tcp_frame` (cipher frame §3),
`build_logic_packet`/`parse_logic_packet`, `encode_p2p_payload`/
`decode_p2p_payload`, `derive_keys`, and schema-driven `pack_fields`/
`unpack_fields` using the extracted send/recv field tables.

### Configuration (shipped)

* `Option.ini` — FTP patch server `patch2k8.fsonline.com.tw`;
  `[GAME] IP=203.73.22.71 PORT=10001`.
* `game.cfg` — GB2312 XML client options.

---

## 3. Transport cipher (resolved & round-trip validated)

Source of truth: `analysis/cipher_sim.py`. The cipher is **intentionally asymmetric**:
the wire encryption used by the client is *not* reversed by the client's own decryptor.
The true inverse pairs are:

| Direction | Encoder | Decoder |
|---|---|---|
| Client → Server | `sub_C78BA0` (client-encode) | server-side mirror |
| Server → Client | server-side mirror | `sub_C78740` (client-decode) |

Do **not** assume `client_decode` is the inverse of `client_encode`; they use different
header byte permutations and different keystream states by design.

### State initialisation

```
K = skey ^ ckey
A = K ^ 0xAAAAAAAA
B = K ^ 0x55555555

Encode keystream (client→server):
  E92  = (A >> 5)  & 0xFF            // 8-bit tail
  E94  = (A >> 9)  & 0xFFFF          // 16-bit word
  E100 = (A >> 17) & 0xFF            // 8-bit tail
  E104 = ((A << 11) | (ckey >> 21)) & 0xFFFFFFFF
  increments: [5, 1, 9, 1023]        // E92, E94, E100, E104 (each increment grows by 1)
  enc_ctr = (K & 0xFFF) ^ 0xCCC

Decode keystream (client-decode / server-encode):
  D116 = (B >> 3)  & 0xFF
  D118 = (B >> 7)  & 0xFFFF
  D120 = (B >> 2)  & 0xFF
  D132 = ((B << 27) | (skey >> 5)) & 0xFFFFFFFF
  increments: [31, 12, 3, 11]
  dec_ctr = (K & 0xFFF)
```

Order of operations after each packet (for the relevant direction):
`E92 += inc[0]; inc[0] += 1;` etc. — the step size itself increments on every packet.

### Keys / handshake

* Key holders `sub_C73420(this, skey)` / `sub_C73480(this, ckey)`, ctor
  `sub_C782E0` (constant shift/mask table), initializer
  `CTCPPacketCoder::InitializeInstance(this, skey, ckey)`.
  Exact byte offsets: `sub_C73420` (`_DWORD *this`) stores `skey` at byte 60
  (`*(this+15)`); `sub_C73480` (`int this`) stores `ckey` at byte 52 and computes
  `K = *(this+60) ^ *(this+52) = skey ^ ckey` at byte 84, then
  `A = K ^ 0xAAAAAAAA` (byte 140), `B = K ^ 0x55555555` (byte 144), and the
  keystream seeds from the ctor's constants: `E92=A>>5, E94=A>>9, E100=A>>17,
  E104=(A<<11)|(ckey>>21), D116=B>>3, D118=B>>7, D120=B>>2,
  D132=(B<<27)|(skey>>5)`, finally `enc_ctr=(K&0xFFF)^0xCCC` (byte 140) and
  `dec_ctr=K&0xFFF` (byte 144).
* Handshake packet opcode **11** (`len >= 16`):
  `skey = u32le(payload[3:7]) ^ 0x453ab2f9`,
  `ckey = u32le(payload[7:11]) ^ 0x177eea12` — the two masks returned by
  `sub_5C8D60`; `CTCPClient::ProcessCoderPacket` then calls
  `InitializeInstance(this+32860, skey, ckey)` and replies with opcode **12**
  (empty payload). `analysis/packet_codec.py::derive_keys()` implements this.
* Length peek `sub_C78660`:
  `len = WORD(this+118) ^ (buf[(a3+2)&0x7FFF] | (buf[(a3+4)&0x7FFF] << 8))`.

### Client-encode header layout (`sub_C78BA0`)

```
enc_ctr += 1;  S = enc_ctr ^ K;  s[i] = (S >> 8*i) & 0xFF
opx  = op  ^ E94
lenx = len ^ E94
b4 = opx & 0xFF;  b5 = opx >> 8
b6 = lenx & 0xFF; b7 = lenx >> 8
header = [ s0, b4, s2, s1, b7, s3, b5, b6 ]
```

Payload XOR keystream (per 8-byte chunk both dwords use E104; then a 4-byte dword;
tail 3B = WORD@E94 + BYTE@E100, 2B = WORD@E94, 1B = BYTE@E92). Server-decode is the
exact inverse of this layout.

### Server-encode header layout (`server_encode`)

```
dec_ctr += 1;  tag = dec_ctr ^ K
opx  = op  ^ D118
lenx = len ^ D118
header bytes [w0..w7] =
  [ opx>>8, tag>>16, lenx&0xFF, tag&0xFF, lenx>>8, tag>>24, opx&0xFF, tag>>8 ]
```

Client-decode (`sub_C78740` + `sub_C78660` + `sub_C78E50`) is the exact inverse; it
checks `dec_ctr == K ^ tag` and rejects on mismatch.

---

## 4. Logic packet: `CPacketComposer`

* Constructor: `CPacketComposer::possible_ctor_or_dtor_0(this, opcode)`.
* 5-byte header: `[checksum][u16 opcode][u16 fieldLen]`, checksum = `sub_C6F4C0`.
* Validation: `sub_C6EF10`.
* Cursor: `this+16388` (u16). Data begins at `this+4`.
* **Out-of-band 16-byte context block** at `this+16396` (`sub_C6F3B0` read,
  `sub_C6F380` write — `sub_C6F380` has no callers in the dump). Unlike the
  field readers, `sub_C6F3B0` is a plain `memcpy` from `this+16396` that does
  **not** advance the payload cursor `this+16388`; the block lives outside the
  5-byte-header payload stream and is filled by the delivery context (the
  `a5[0..3]` dwords passed through `sub_A58E70` → `sub_A4BE60`), not by wire
  bytes. It is **not** a payload field; the recv field extractor ignores it.

### Field write API (send side)

| Function | Width | Meaning |
|---|---|---|
| `sub_C6F680` / `sub_C6F8C0` / `sub_C6F640` | 1 | byte (value / value / char*) |
| `sub_C6F5C0` / `sub_C6F600` / `sub_C6F580` | 2 | short (value / value / ptr) |
| `sub_C6F780` / `sub_C6F800` | 4 | int (value) |
| `sub_C6F6C0` / `sub_C6F700` / `sub_C6F7C0` / `sub_C6F740` | 4 | int (ptr / ptr / ptr / value) |
| `sub_C6F880` / `sub_C6F840` | 4 | float (value / float*) |
| `sub_C6F530` | n | raw bytes (ptr, size) |
| `sub_C6F380` | 16 | out-of-band context block write (not payload; no callers) |

### Field read API (recv side)

| Function | Width | Meaning |
|---|---|---|
| `sub_C6F0E0` / `sub_C6F320` | 1 | byte |
| `sub_C6F140` | 2 | WORD (i16; half-float in quantized mode) |
| `sub_C6F1A0` / `sub_C6F200` / `sub_C6F260` | 4 | DWORD |
| `sub_C6F2C0` | 4 | DWORD (also carries float when destination is float*) |
| `sub_C6F080` | n | memcpy bytes (ptr, size) |
| `sub_C6F380` / `sub_C6F3B0` | 16 | out-of-band context block write / read (**not** payload; no cursor advance) |

### Float packing (`m_Udpsizepacking`, `dword_11B696C`; `m_Onemanteam`, `dword_11B6A68`)

When either flag is non-zero, floats are sent as **half-floats** via `sub_9A7F70`
(1 sign, 4 exponent bias 7, 11 mantissa); inverse `sub_A424B0`. In the C dump this
shows up as an `if (dword_11B696C)` branch reading/writing `i16` values, with the
`else` branch using plain `f32` (`sub_C6F2C0`/`sub_C6F880`). The extractor skips the
quantized branch and records the `f32` (else) branch. Decoded float values in handlers
go through `sub_A424B0` to convert half→float.

---

## 5. Send opcodes (client → server)

Extraction: literal `CPacketComposer` constructor opcode + field writes, merging the
float-mode `if/else` pair. **146 handler functions, 106 distinct opcodes.**

Ranges: `1000–1047`, `1060`, `1101–1103`, `1230–1231`, `1240–1245`, `1300–1305`,
`5011–5015`, `6500–6501`, `6600–6633`, `6640`, `6660–6662`, `6702–6708`, `20005`.

Full table: `analysis/opcode_literals.txt` (grouped by opcode, one line per handler).

Examples:

| Opcode | Field sequence |
|---|---|
| 1000 | `i32, i32, f32, f32, f32` |
| 1001 | `u8, u8, u8, f32, f32, f32` |
| 1003 | `u8 ×5, f32 ×8, u8` |
| 1007 | `u8 ×3, f32 ×3, i32, u8 ×5` |
| 1008 | `u8 ×7, f32 ×8, u8` |
| 20005 | `i32 (i32 optional)` |

Note: several handlers call `sub_C6F740` (4-byte int) — identical write layout to
`sub_C6F780`; `sub_C6F780`/`C6F800`/`sub_C6F740` are interchangeable synonyms at wire level.

**Field-writer helper (6708).** The composer is sometimes created by the caller
and handed to a helper that performs all `sub_C6Fxxx` writes:
`CLogicLayer_Game::sub_A15760` does `CPacketComposer(v70, 6708); sub_A39B30(a1,
v70); sub_B0BD80(observer, 1, v70)` — i.e. gate `dword_11B687C`, mirror to the
observer connection (`9004`), and send. `sub_A39B30` writes **41 fields**
(`i32,i32,u8,u8,i32,i32,f32×17,i32×5,f32×6,i32×4,f32,i32,i32`) — identical
width sequence to the 6708 recv handler `sub_A3A220`. `extract_final.py` now
detects this pattern (`writer_helper_fields`) and records 6708 as 41 fields
(previously 0). `sub_A15760`'s first composer ctor is 20005 — that entry is the
other call site in the same function and is kept separately.

---

## 6. Receive dispatch (server → client)

There are **two receive dispatch families**, one per framing stack:

**Logic-packet stack (5-byte checksum header, §2B)** — each logic layer's virtual
table slot **63** (byte offset `+0xFC`, i.e. `(*(*this + 252))(this, opcode,
decomposer)`) is the per-layer receive dispatcher. The pump calls
`(*(...*this + 252))(this, opcode, decomposer)`, where `opcode =
sub_C6EFF0(decomposer)`.

| Stack | Layer / function | Dispatcher VA | Label | Cases | Handler style |
|---|---|---|---|---|---|
| logic | Game | `sub_A25300` | `CLogicLayer_Game` | 83 | 66 direct + 17 virtual (`*this + 160..428`) |
| logic | Practice | `sub_989D30` | `CLogicLayer_GamePractice` | 58 | 50 direct + 8 virtual |
| logic | PlayGround | `sub_979E30` | `CLogicLayer_GamePlayGround` | 63 | 56 direct + 7 virtual |
| logic | Game lobby/logic | `sub_A4BE60` | `RecvGame` | 72 | 72 direct |
| **TCP frame** | VSLobby | `sub_A60CD0` | `CLogicLayer_VSLobby` | 225 | 89 direct + 1 helper goto + 135 `LABEL_133` relay |
| **TCP frame** | — | `sub_A28430` | shared layer dispatch | 82 | 62 direct + 21 virtual, two-stage |

**The last two rows are NOT fed by the logic-packet pump.** `sub_A60CD0` and
`sub_A28430` are called from the update VMs and call `sub_C6E6A0` directly — they
consume **raw TCP cipher-frame payloads `(Src, len)`** (no 5-byte header, no
decomposer). Hence their opcode space (273 distinct opcodes, range 1004–32114)
is disjoint from the logic-packet opcodes except `1004`/`1024`, and their
handlers never use the `sub_C6Fxxx` field readers (0 resolved fields in
`recv_fields.json`). `sub_5ECE70` (61 explicitly tested opcodes, called from
`CInterfaceLayer::sub_5E77E0`'s TCP pump with the same raw payload) is the
layer-agnostic UI pre-dispatch consumer of the same TCP frames; the pump then
invokes the concrete layer dispatcher through vtable slot 43 (`+172`).

**Excluded** (not packet dispatchers): `sub_A64710` and `sub_A65600` — these are
VL mini-game message switches (`T_MSG_VL_MINIGAME_014` …), switching on a
`u16` sub-type word, not on the packet opcode.

`sub_A25300` structure: switch on opcode with cases `100–139`, `160`, `205–207`,
`6500/6501`, then a `v32 -= 6501` sub-switch (`6501+`), `1305/5011/5013`, a
`v32 -= 1001` sub-switch (`1001–1047`), `1300`, `20005/20006`. The three game layers
share the same `1001+` switch body.

Virtual-call handlers: `(*(...)(*this + OFF))(this, a3)` resolves through the class
vtable in the PE (slot = `OFF/4`):

* Game vtable `0x10B00D4`, Practice `0x10AD484`, PlayGround `0x10ACF9C`.
* Slot 63 (`+0xFC`) is the receive dispatcher itself.
* Slots 92–107 (`+368..+428`) are the layer's handler methods used by `6600–6631`
  (e.g. Game `6600` → slot 92 → `sub_A31CB0`, `6601` → slot 93 → `sub_A32A90`, …).

`sub_A28430` is the shared layer-agnostic pump, called from the Game / Practice /
PlayGround update VMs. It is a **two-stage dispatcher**: stage 1 switches on the
opcode (`v21`), stage 2 (`LABEL_59`) re-dispatches on the same opcode (`v14`) with
its own `v14 -= 6204/6199`-style relative bases and equality trees. Its virtual
calls are on the layer object, so they resolve per layer via the three vtables above
(recorded in `handler_resolved`).

`sub_A60CD0`'s `LABEL_133` relay resolves the resource manager through
`CSystemWin32Imp` slot 11 (`+44`), then requests registry id 62 through
`CResourceSysWin32Imp` slot 11 (`+44`). The returned object is
`CInterfaceLayer_VSLobby`; its slot 43 (`+172`) receives `(opcode, Src, len)`.
Cross-checking the source control-flow guards against the v2 catalog exposed
four missed `if`/range-to-goto paths (`6300`, `9450`, `10022`, `10023`). The
v2 extractor now records these edges explicitly and the audit confirms the full
135-opcode relay set matches the source scan. `6300` was also a false direct-call
match caused by the old short-window `if` parser spilling into a later switch;
that false entry is removed. Other switch paths in the function dispatch directly
or take other branches.

Resolved tables (relative bases, virtual-call resolution, two-stage, goto relays):
`analysis/recv_dispatch_v2.json` (supersedes `recv_dispatch_full.json`).

Decoded-packet routing example: `sub_9898B0` / `sub_A28000` — pop the
FSGameStartProcessMgr P2P queue (`sub_AEACE0(sub_808D30()+42*4, ...)`), node
type 6 → `sub_C6EF10` + `sub_C6EFF0` + slot 252; node type 7 → relay via
`sub_C6E600`; node type 4 → `sub_A31450`.

**P2P queue node layout** (`sub_AEACE0` copies `0x101C` bytes = 1055 dwords):
`+0 type`, `+8 payload[0x1000]`, `+1026 size`, `+1027` 16-byte context block
(`a5[0..3]`) — the context block becomes `this+16396` of the decomposer in
`sub_A4BE60`/`sub_A4DEE0` (§4). `sub_AEAFC0` pushes from the send side (type 6).

### CInterfaceLayer UI receive family

The TCP UI pump is `sub_5E77E0` (base vtable `0x1087744`, slot 50). It dequeues
raw frames with `sub_C6E6A0`, runs shared preprocessing in `sub_5ECE70`, then
dispatches through slot 43 (`+172`). The base class slot is `_purecall`; 113 of
115 identified `CInterfaceLayer*` vtables provide concrete slot-43 dispatchers
(108 unique handler bodies). The layer-specific cases and aliases are catalogued
in `analysis/ui_dispatch.json`.

`sub_5EB290` is the shared base handler (68 opcode tests, including two
if-chain tests beyond its switch cases); `sub_5ECE70` handles 61 tested opcodes
(55 switch cases plus six equality checks). The VSLobby handler `sub_A879E0`
combines both helpers with its own switch (88 cases). Across those three sets,
134 of 135 source-derived VSLobby relay opcodes are covered; `7095` is the sole
unmatched opcode, so the coverage report is an explicit near-complete cross-check,
not proof that every relay has a recovered UI case.

### Recv field sequences

`analysis/recv_fields.txt` / `recv_fields.json`: opcode → [(layer, handler, fields)].
`recv_handlers` are the same per-layer functions, taking the reader as their first
argument.

Cross-check against send table (normalized by byte width — a 4-byte read may be
`i32` or `f32` depending on destination type; recv entries for the same opcode
differ per layer and matching requires at least one layer to agree):

* **106 send opcodes, 107 logic-packet recv opcodes; 102 operate on both sides,
  81 have resolved fields on both sides.**
* **78 opcodes match exactly** in field-width sequence (was 77 before the 6708
  writer-helper fix).
* **3 differ**: `6501`, `6601`, `6704` — all verified as legitimate
  counted / looped / optional or per-layer shapes, not extraction bugs:
  * `6501`: host-side sender `sub_A4BB00` writes `i32,i32,f32,f32,f32,i32,u8`
    (25 B); the three game-layer receivers `sub_A25200` read `i32×5,u8,u8`
    (22 B) — the sender has one extra 4-byte field before the trailing bytes
    (22 of 25 bytes consumed); shapes differ for the same opcode number.
    (Compare `6500` recv `sub_A25270` = `i32×6`.)
  * `6601`: counted array on both sides. Header is `i32×3` with the 3rd word
    being the record count (`Src`), then 5 dwords per record on the receiver
    (`sub_A32A90`). The sender `sub_A468A0` writes the same 3-word header and
    then 5 dwords per record, but with branchy alternative `sub_C6F780` sites
    (selected-value vs 0, counter variants, `dword_11B6A6C`-gated extra word);
    the extractor collects each syntactic write site, so it lists 12 vs 8 —
    the wire layout matches (3 + 5 per record).
  * `6704`: send `[u8,u8,u8,i32,bytes(0xF)]` vs lobby recv `[u8,u8,u8]` — the
    receiver reads only the 3-byte prefix; the 4-byte word + 15-byte blob are
    conditional (`sub_A378D0` appends `i32 + 0xF bytes` only when a flag is
    set; `sub_A37AD0` always appends them).
* `1101` matches after the `sub_C6F740` fix (12 fields on both sides: two
  count-prefixed blobs and plain ints/floats).
* `1103` also matches after dropping the false `guid` field: the lobby handler
  `sub_A4DEE0` reads one i32 (matching the send side) and calls `sub_C6F3B0`
  only for the out-of-band context block described in §4.
* Send-only opcodes with fields: `1036`, `6623` (no recv handler bound).
* Recv-only opcodes with fields: `1200`, `6616`, `6707`, `20006`.
  `6708` is no longer recv-only: its send side (`sub_A39B30`, 41 fields via the
  writer helper) matches the recv handler `sub_A3A220` exactly.
* Send-only opcodes (any fields): `1036`, `1037`, `6623`, `6662`.
* Remaining recv opcodes have no field reads in the extracted handlers (dispatch-only
  / relay handlers, and all 273 TCP-frame opcodes listed above).

---

## 7. Transport façades & sockets

Two socket singletons: `dword_11FAA60` (ctor `sub_C6E450`, dtor `sub_C6E540` —
the **main/game** connection) and `dword_11FAA68` (ctor `sub_C6E730`, dtor
`sub_C6E820` — the **observer** connection; see §2A). Thin wrappers:

| Wrapper (`11FAA60`) | Target | Purpose |
|---|---|---|
| `sub_C6E590` | `sub_C72710` | connect |
| `sub_C6E5C0` | `sub_C728F0` | disconnect |
| `sub_C6E5E0` | `sub_C71FA0` | reset/ready poll |
| `sub_C6E600` | `sub_C72AF0` | send (builds 8-byte-header cipher frame) |
| `sub_C6E650` | `sub_C72940` | raw send (18-byte fixed frame) |
| `sub_C6E6A0` | `sub_C72330` | receive/pop `(op, len, payload)` |
| `sub_C6E6D0` | `sub_C72DB0` | socket readiness/event query |
| `sub_C6E700` | `sub_C72EF0` | peer address |

| Wrapper (`11FAA68`) | Target | Purpose |
|---|---|---|
| `sub_C6E870` | `sub_C72710` | connect |
| `sub_C6E8A0` | `sub_C728F0` | disconnect |
| `sub_C6E8C0` | `sub_C71FA0` | reset/ready poll |
| `sub_C6E8E0` | `sub_C72AF0` | send (builds cipher frame) |
| `sub_C6E920` | `sub_C72330` | receive/pop |
| `sub_C6E950` | `sub_C72DB0` | socket readiness/event query |
| `sub_C6E980` | `sub_C72EF0` | peer address |

Observer control codes (9000–9009, §2A): `CObserverSystem` (`sub_68E9F0`,
`unk_11B14B8`) sends `9000`/`9002`/`9004`/`9009` and receives
`9001`/`9005`/`9006`/`9007`/`9008` in `CObserverSystem::sub_B0B290`. `9004` and
`9005` tunnel a whole 5-byte-header logic packet (`[u8 flag][u32 tick][logic
packet]`), which is re-validated with `sub_C6EF10` and dispatched through the
layer's slot 252 (`sub_A28230`). Logic packets are mirrored into this tunnel
from `sub_A25300` (received packets) and `sub_A15760` (outgoing 6708) via
`sub_B0BD80` when `dword_11B687C` is set.

Thick client: `sub_AEF150` plus `sub_A591D0`/`sub_A51E10` (in `CEntetainClient`) send
through the `AEAF80` callback `+0x1D4` → `sub_C6E600`. `sub_A57890` sends a composer.
`sub_AEEE60` is a send queue with mutex at `this+32`; enqueue `sub_AEAFC0`, drain
`sub_AEB090`.

---

## 8. Tooling index

| Script | Output | Notes |
|---|---|---|
| `parse_pak.py` | — | `.pak` parser (see §1); magic `0x4E464750`, `ICUS` trailer |
| `cipher_sim.py` | — | Round-trip crypto model; `python3 analysis/cipher_sim.py` prints ALL OK |
| `packet_codec.py` | — | End-to-end codec: cipher frames, logic packets, P2P route tags, schema field pack/unpack; `python3 analysis/packet_codec.py` prints SELFTEST OK |
| `extract_final.py` | `packets_final.json`, `opcode_literals.txt` | send handlers (incl. writer-helper fallback, e.g. 6708 → `sub_A39B30`), recv reader fields, dispatch switches (raw) |
| `extract_dispatch_full.py` | `recv_dispatch_full.json` | resolved per-layer recv switches (v1 — superseded) |
| `extract_dispatch_v2.py` | `recv_dispatch_v2.json` | **authoritative** recv dispatch: per-case bodies, relative bases, vtable vcall resolution, goto relays, two-stage (`sub_A28430`) |
| `extract_recv_fields.py` | `recv_fields.json`, `recv_fields.txt` | typed recv opcode→field table (merged float mode, consumes v2 dispatch) |
| `extract_tcp_ops.py` | `tcp_opcodes.json`, `tcp_dynamic_opcodes.json`, `tcp_wrapper_sends.json`, `tcp_opcodes.txt` | TCP cipher-frame literal/dynamic-opcode sends, fixed-size wrapper callers, conservative stack-size recovery (946 literal sites / 410 literal opcodes) |
| `extract_ui_dispatch.py` | `ui_dispatch.json` | CInterfaceLayer slot-43 dispatcher family, shared UI helper cases, VSLobby `LABEL_133` relay and coverage cross-check |
| `audit_completeness.py` | — | Cross-catalog consistency checks and explicit counts of unresolved/dynamic areas; see `AUDIT.md` for scope and limits |
| `harness/funcs.txt` | — | decompiled cipher function bodies (reference only) |

### Pitfalls (learned the hard way)

* `xxd`/`file` are unavailable in the sandbox — use `od`/`hexdump`/`python3`.
* In `.rdata`, file offset == VA (offset base 0xC6D000); map VAs through the PE
  section table, not `va - 0x400000`.
* `extract_opcodes.py`-style scanning must require an *integer literal* opcode as the
  composer constructor's 2nd argument; otherwise variable names get captured.
* `sub_C6EFF0` is the *get-opcode-from-decomposer* helper, not a dispatch function.
* `CLogicLayer_Game::ProcessPacket_UserRequest` is not an opcode switch.
* Send handlers duplicate float fields as `i16` then `f32` inside the quantized
  `if (dword_11B696C/11B6A68)` branch; take only the `else` branch.
* `dword_11B6A68`: only `cmp` instructions reference it in the dump — no write site
  found; do not conclude it is always 0.
* The `raw` dispatch_switches list has many false positives; filter by opcode range
  and handler adjacency.
* `sub_A15760` does construct 20005 first, but it also constructs 6708 and
  fills it through helper `sub_A39B30` (41 fields, matching recv `sub_A3A220`).
  The earlier "6708 send empty/unknown" note was an extractor artifact; the
  composer-writer helper fallback in `extract_final.py` now recovers it.
* Dispatch v1 (`extract_dispatch_full.py`) had four defects fixed in v2:
  1. its per-case scan did not stop at `break`/`return` at the same brace depth,
     so a case with no direct call inherited the *next* case's handler (e.g. `6501`
     got `sub_A25200`, `6500` got `sub_A25270`, `1101` got `sub_A30320` via
     bleed-through);
  2. it never parsed virtual-call handlers `(*(...)(*this + OFF))(...)` (regex did
     not handle the nested cast parens), leaving ~35 game-layer cases as `None`;
  3. it carried a relative base across sibling switches, inventing phantom opcodes:
     `7806` (=1305+6501), `11512` (=5011+6501), `11514` (=5013+6501) and
     `13001` (=6500+6501). Real opcodes are literal `1305`, `5011`, `5013`, `6500`
     in a `switch (v32)` with base 0;
  4. it treated `sub_A64710`/`sub_A65600` (VL mini-game message switches) as opcode
     dispatchers.
* In a case body, the dispatch handler is the **first** statement-level call
  (`sub_XXX(...)` or `(*(...)(*this+OFF))(...)`). Later calls in the body are
  forwarding to factory/helper objects (e.g. `(*(*v82+160))(v82, 3, ...)`) and must
  not be taken as the handler.
* Stacked `case A: case B: goto LABEL_X;` labels share one body; the label body must
  be followed (VSLobby: 135 opcodes reach `LABEL_133`, which relays via
  `(*(*v7 + 172))(v7, opcode, Src, len)`).
* `sub_A60CD0` (VSLobby) and `sub_A28430` are **TCP-frame** dispatchers (raw
  `Src,len` from `sub_C6E6A0`), not logic-packet dispatchers — do not expect
  `sub_C6Fxxx` field reads or send/recv width matches for their opcodes.
* Two TCP coder singletons exist (`dword_11FAA60` main via `sub_C6E600`;
  `dword_11FAA68` observer via `sub_C6E8E0`/`sub_C6E920`). The `9000–9009`
  opcodes belong to the observer connection, not the main one.
* Send 6708's composer is constructed in `sub_A15760` but all 41 field writes
  are in helper `sub_A39B30` — a plain "same-function composer ctor" scan
  reports 0 fields. Use the writer-helper fallback in `extract_final.py`.
* The `sub_C6E600` opcode space and the `sub_A60CD0`/`sub_A28430` receive space
  are disjoint (0 intersection); only `1004`/`1024` overlap with the
  logic-packet dispatchers.
