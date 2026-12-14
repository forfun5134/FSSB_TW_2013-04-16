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
| `opcode_literals.txt` / `packets_final.json` | Send opcode → field table | 146 handlers / 106 opcodes |
| `recv_dispatch_full.json` | Per-layer receive dispatch tables | 8 dispatchers |
| `recv_fields.json` / `recv_fields.txt` | Recv opcode → field table | 383 opcodes, 218 with fields |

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

Client↔server traffic is layered:

```
[ 8-byte cipher header ][ payload ]
        ⇧ payload is the "logic packet":
        [ 1B checksum ][ u16 opcode ][ u16 len ] + fields      (5-byte header)
```

* **8-byte cipher header** — created/destroyed by the transport crypto in §3.
* **Logic packet** — `CPacketComposer` (see §4). Header is 5 bytes:
  * byte 0: checksum = (sum of bytes `1..len-1`) mod 256 (`sub_C6F4C0`)
  * bytes 1–2: `u16 opcode`
  * bytes 3–4: `u16 fieldLen` (= total packet length − 5)
  * validated by `sub_C6EF10`; accessors `sub_C6EFF0` (opcode), `sub_C6F020`
    (fieldLen+5), `sub_C6F050` (fieldLen); cursor at `this+16388`, data at `this+4`.
* **Send façade:** `sub_C72AF0` builds the 8-byte outer header + logic packet and hands
  it to `sub_C78BA0` (encrypt). Raw variant `sub_C72940` (opcode 0x12B/299 path).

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

* Key holders `sub_C73420` / `sub_C73480`, ctor `sub_C782E0`.
* Handshake packet opcode **11** (`bytes[3..6] = skey`, `bytes[7..10] = v6`).
* Default seed `sub_5C8D60`: `*a1 = 0x453ab2f9`, `*a2 = 0x177eea12`.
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
* GUID / 16-byte block stored at `this+16396` (`sub_C6F380` write, `sub_C6F3B0` read).

### Field write API (send side)

| Function | Width | Meaning |
|---|---|---|
| `sub_C6F680` / `sub_C6F8C0` / `sub_C6F640` | 1 | byte (value / value / char*) |
| `sub_C6F5C0` / `sub_C6F600` / `sub_C6F580` | 2 | short (value / value / ptr) |
| `sub_C6F780` / `sub_C6F800` | 4 | int (value) |
| `sub_C6F6C0` / `sub_C6F700` / `sub_C6F7C0` / `sub_C6F740` | 4 | int (ptr / ptr / ptr / value) |
| `sub_C6F880` / `sub_C6F840` | 4 | float (value / float*) |
| `sub_C6F530` | n | raw bytes (ptr, size) |
| `sub_C6F380` | 16 | GUID block write |

### Field read API (recv side)

| Function | Width | Meaning |
|---|---|---|
| `sub_C6F0E0` / `sub_C6F320` | 1 | byte |
| `sub_C6F140` | 2 | WORD (i16; half-float in quantized mode) |
| `sub_C6F1A0` / `sub_C6F200` / `sub_C6F260` | 4 | DWORD |
| `sub_C6F2C0` | 4 | DWORD (also carries float when destination is float*) |
| `sub_C6F080` | n | memcpy bytes (ptr, size) |
| `sub_C6F380` / `sub_C6F3B0` | 16 | GUID write / read |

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

| Layer / function | Dispatcher VA | Label | Cases |
|---|---|---|---|
| Game | `sub_A25300` | `CLogicLayer_Game` | 83 |
| Practice | `sub_989D30` | `CLogicLayer_GamePractice` | 58 |
| PlayGround | `sub_979E30` | `CLogicLayer_GamePlayGround` | 63 |
| Game lobby/logic | `sub_A4BE60` | `RecvGame` | 72 |
| VSLobby | `sub_A60CD0` | `CLogicLayer_VSLobby` | 222 |
| — | `sub_A64710` | dispatch | 204 |
| — | `sub_A65600` | dispatch | 203 |
| — | `sub_A28430` | dispatch (`v21 -= 6199`) | 81 |

`sub_A25300` structure: switch on opcode with cases `100–139`, `160`, `205–207`,
`6500/6501`, then a `v32 -= 6501` sub-switch (`6501+`), `1305/5011/5013`, a
`v32 -= 1001` sub-switch (`1001–1047`), `1300`, `20005/20006`. The three game layers
share the same `1001+` switch body.

Resolved tables (including relative-offset bases and virtual-call handlers):
`analysis/recv_dispatch_full.json`.

Decoded-packet routing example: `sub_9898B0` (`v10 = sub_C6EFF0(...); call slot252`).

### Recv field sequences

`analysis/recv_fields.txt` / `recv_fields.json`: opcode → [(layer, handler, fields)].
`recv_handlers` are the same per-layer functions, taking the reader as their first
argument.

Cross-check against send table (normalized by byte width, since a 4-byte read may be
`i32` or `f32` depending on destination type):

* **66 opcodes match exactly** in field sequence.
* **5 differ**: `1101`, `1103`, `6501`, `6704`, `6708`.
  * `1101/1103`: Game's handler and the lobby handler are two different packet
    shapes sharing an opcode number (the send handler for 1101 contains a loop over a
    variable-length array, so its field list is context-dependent).
  * `6501`: one trailing `u8` vs `u8,u8` — a boolean encoded differently per layer.
  * `6704`/`6708`: lobby/game layer-specific shapes; `6708` send was an empty-field
    false attribution in an oversized function.
* 5 recv-only opcodes with fields: `1200`, `6707`, `7806`, `13001`, `20006`.
* Remaining recv opcodes have no field reads in the extracted handlers (dispatch-only
  / delegate handlers).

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
| `extract_final.py` | `packets_final.json`, `opcode_literals.txt` | send handlers, recv reader fields, dispatch switches (raw) |
| `extract_dispatch_full.py` | `recv_dispatch_full.json` | resolved per-layer recv switches |
| `extract_recv_fields.py` | `recv_fields.json`, `recv_fields.txt` | typed recv opcode→field table (merges float mode) |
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
