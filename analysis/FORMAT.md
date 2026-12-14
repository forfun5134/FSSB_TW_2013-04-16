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
| `packet_codec.py` | End-to-end codec (cipher frame + logic packet + field schemas) | self-test OK (400 cipher round-trips, 360 schemas) |
| `opcode_literals.txt` / `packets_final.json` | Send opcode → field table | 146 handlers / 106 opcodes |
| `recv_dispatch_v2.json` | Per-layer receive dispatch tables | 6 dispatchers, 0 unresolved |
| `recv_fields.json` / `recv_fields.txt` | Recv opcode → field table | 378 opcodes, 85 with resolved fields |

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
Static scan of the dump finds **946 call sites / 410 distinct literal opcodes**
(`analysis/extract_tcp_ops.py`). Opcode buckets:
`6000–6999` (175), `8000–8999` (90), `7000–7999` (40), `9000–9999` (35),
`10000–19999` (19), `3000–3999` (14), `5000–5999` (14), `30000–39999` (7),
`4000–4999` (7), `1000–1999` (4), `20000–29999` (2), `40000–49999` (2),
`<1000` (1: `2`).

* Payload size is the 2nd argument; the payload buffer is a hand-packed local
  array whose end is a pointer variable advanced by `memcpy`/`+=`.
* **Payload sizes** are statically resolved for 391 of 946 sites (216 opcodes):
  the size expression is either the literal `0` (196 sites / 117 opcodes →
  **empty payload**) or a difference of two `&local` stack addresses
  (`(char *)&v8 - (char *)&v7`, resolved from the `[esp+...]` declaration
  offsets: 195 sites). Resolved non-zero sizes seen: `4` (177), `2` (12),
  `8` (3), `15` (2), `19` (1). The remaining 554 sites (194 opcodes) compute
  the size from a runtime pointer (`(char *)&local - ptr`), e.g. a hand-packed
  buffer of fields; these are marked `null` / `dynamic_ptr` in the JSON.
* At least 6 of these opcode numbers (`1003`, `1023`, `1031`, `6501`, `6703`,
  `6705`) are **also** used by the logic-packet stack — see the overlay note
  below. Attribute by transport + payload shape, not by opcode number alone.
* Example (opcode `6357`, fn `sub_44C5E0`): payload is one `i32` (`&v7`..`&v8`
  = 4 bytes).

### B. Logic-packet stack (game opcodes 1000–6708, 20005)

```
[ 1B checksum ][ u16 opcode ][ u16 len ][ field bytes ]     (5-byte header)
```

* `CPacketComposer` (`sub_C6F480(this, op)` zeroes `WORD@16388 = 5` cursor,
  writes checksum byte 0, opcode at +5, len at +7; writers append; `sub_C6F4C0`
  sets `fieldLen = cursor - 5` and `checksum = sum(bytes[1..fieldLen+5]) & 0xFF`;
  buffer base is `this+4`).
* Delivered either:
  * **locally** — `sub_A4BDA0(composer)` → `CPacketDecomposer` ctor (recompute
    checksum) → `sub_A4BE60(op, decomposer)`;
  * **via the FSGameStartProcessMgr send queue** — `sub_AEEFE0` (queue at
    `+60`), `sub_AEEE60` (queue at `+168`), `sub_AEEF20`; the queue node is
    `{0, type=6, Src, Size, Size@1026, 16B pad}` (`sub_AEAFC0`); worker thread
    `sub_AEF090` pops via `sub_AEACE0` and calls back `sub_A58E70(node[0],
    node[1], Src, Size, ctx[4])`; for `node[1] == 6` it re-validates with
    `sub_C6EF10` (5 ≤ total ≤ 0x4000 + checksum) and dispatches via
    `sub_A4BE60`;
  * **over P2P** — the transport prepends a 1-byte route tag
    (`sub_C6FB40`/`sub_C70CE0`: `0xD1` + logic packet, priority 3, reliability
    3 or 1). On receive `sub_C6FBE0` case 3: `0xD1` (209) → node type 6 (logic
    packet → `sub_A58E70` re-validate + `sub_A4BE60`), `0xD2` (210) → node type
    7 (`[u16 op][payload]` → re-sent over the TCP stack via
    `sub_C6E600(op, len-2, payload)`; `sub_A28000`/`sub_9898B0` handle node
    types 6/4/7 themselves).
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
`sub_C6F780`; `sub_C6F780`/`C6F800`/`C6F740` are interchangeable synonyms at wire level.

---

## 6. Receive dispatch (server → client)

Each logic layer's virtual table slot **63** (byte offset `+0xFC`, i.e.
`(*(*this + 252))(this, opcode, decomposer)`) is the per-layer receive dispatcher. The
pump calls `(*(...*this + 252))(this, opcode, decomposer)`, where `opcode =
sub_C6EFF0(decomposer)`.

| Layer / function | Dispatcher VA | Label | Cases | Handler style |
|---|---|---|---|---|
| Game | `sub_A25300` | `CLogicLayer_Game` | 83 | 66 direct + 17 virtual (`*this + 160..428`) |
| Practice | `sub_989D30` | `CLogicLayer_GamePractice` | 58 | 50 direct + 8 virtual |
| PlayGround | `sub_979E30` | `CLogicLayer_GamePlayGround` | 63 | 56 direct + 7 virtual |
| Game lobby/logic | `sub_A4BE60` | `RecvGame` | 72 | 72 direct |
| VSLobby | `sub_A60CD0` | `CLogicLayer_VSLobby` | 222 | 90 direct + 1 goto + 131 `goto LABEL_133` relay |
| — | `sub_A28430` | shared layer dispatch | 83 | 62 direct + 21 virtual, two-stage |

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

`CLogicLayer_VSLobby` has no dedicated PE vtable symbol in the dump's type table —
its `LABEL_133` relay gets a manager object via factory id 62 and forwards
`(*(*v7 + 172))(v7, opcode, Src, len)`. 131 VSLobby opcodes go through this relay;
the remaining 91 are direct calls.

Resolved tables (relative bases, virtual-call resolution, two-stage, goto relays):
`analysis/recv_dispatch_v2.json` (supersedes `recv_dispatch_full.json`).

Decoded-packet routing example: `sub_9898B0` (`v10 = sub_C6EFF0(...); call slot252`).

### Recv field sequences

`analysis/recv_fields.txt` / `recv_fields.json`: opcode → [(layer, handler, fields)].
`recv_handlers` are the same per-layer functions, taking the reader as their first
argument.

Cross-check against send table (normalized by byte width — a 4-byte read may be
`i32` or `f32` depending on destination type; recv entries for the same opcode
differ per layer and matching requires at least one layer to agree):

* **106 send opcodes, 378 recv opcodes; 102 opcodes appear on both sides, 80
  have resolved fields on both sides.**
* **77 opcodes match exactly** in field-width sequence.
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
* Recv-only opcodes with fields: `1200`, `6616`, `6707`, `6708`, `20006` —
  `6708` has an empty send handler (`sub_A15760` is a spurious attribution: its
  first composer constructor is 20005).
* Remaining recv opcodes have no field reads in the extracted handlers (dispatch-only
  / relay handlers).

---

## 7. Transport façades & sockets

Two socket singletons: `dword_11FAA60` (ctor `0xC6E450`) and `dword_11FAA68`.
Thin wrappers:

| Wrapper | Target | Purpose |
|---|---|---|
| `sub_C6E590` | `sub_C72710` | send wrapper |
| `sub_C6E5C0` | `sub_C728F0` | send wrapper |
| `sub_C6E5E0` | `sub_C71FA0` | queue/poll |
| `sub_C6E600` | `sub_C72AF0` | send (builds cipher framing) |
| `sub_C6E650` | `sub_C72940` | raw send (opcode 32118) |
| `sub_C6E6A0` | `sub_C72330` | receive / pop |

Secondary connection opcodes (`sub_C6E870`/`C6E8A0`/`C6E8C0`/`C6E8E0`) use the
9000-range control codes (`9000`, `9002`, `9004`, `9009`) — e.g. `CObserverSystem`
uses 9000/9002, and a helper sends 9004/9009.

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
| `extract_final.py` | `packets_final.json`, `opcode_literals.txt` | send handlers, recv reader fields, dispatch switches (raw) |
| `extract_dispatch_full.py` | `recv_dispatch_full.json` | resolved per-layer recv switches (v1 — superseded) |
| `extract_dispatch_v2.py` | `recv_dispatch_v2.json` | **authoritative** recv dispatch: per-case bodies, relative bases, vtable vcall resolution, goto relays, two-stage (`sub_A28430`) |
| `extract_recv_fields.py` | `recv_fields.json`, `recv_fields.txt` | typed recv opcode→field table (merged float mode, consumes v2 dispatch) |
| `extract_tcp_ops.py` | `tcp_opcodes.json`, `tcp_opcodes.txt` | TCP cipher-frame send catalog: `sub_C6E600` call sites, static payload sizes from `[esp+..]` offsets (946 sites / 410 opcodes) |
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
* `sub_A15760` (send 6708) is spurious: it is a giant function whose first
  composer constructor is 20005; treat 6708 send as empty/unknown.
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
  be followed (VSLobby: 131 opcodes share `LABEL_133`, which relays via
  `(*(*v7 + 172))(v7, opcode, Src, len)`).
