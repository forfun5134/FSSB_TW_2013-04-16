#!/usr/bin/env python3
"""
packet_codec.py -- verified packet codec for FreeStyleU_DEVM.exe (TW 2013-04-16).

The binary speaks two framing stacks (both confirmed from the dump; see
analysis/FORMAT.md sections 2-4):

  A. TCP cipher-frame stack  (opcodes 6xxx/8xxx/15xxx/20000/321xx, handshake 10/11/12)
        [ 8-byte cipher header ][ raw field bytes ]
     Built by sub_C72AF0 (plaintext layout: bytes0..3=0, u16@4=opcode,
     u16@6=len, payload@8), then sub_C78BA0 encrypts the whole frame
     (header bytes get permuted/XORed, payload gets XORed with the
     keystream).  Received by sub_C72330 (sub_C78660 peek + sub_C78740
     decrypt) and handed to sub_C6E6A0(op, len, rawFields).  The opcode
     lives ONLY in the cipher header; the payload is raw field bytes read
     from offset 0 (e.g. sub_A60CD0 VSLobby, sub_5ECE70, sub_A28430).

  B. Logic-packet stack    (game opcodes 1000-6708, 20005)
        [ 1B checksum ][ u16 opcode ][ u16 len ][ field bytes ]    (5B header)
     Built by CPacketComposer (sub_C6F480 init, writers, sub_C6F4C0
     finalize; checksum = sum(bytes[1:]) & 0xFF).  Delivered either:
       - locally:  sub_A4BDA0 -> CPacketDecomposer ctor (recompute checksum)
                   -> sub_A4BE60(op, decomposer)
       - via the FSGameStartProcessMgr send queue (sub_AEEFE0 / sub_AEEE60
         -> sub_AEAFC0 node type 6): worker sub_AEF090 calls back into
         sub_A58E70(type==6) which re-validates with sub_C6EF10
         (5 <= total <= 0x4000 + checksum) and dispatches sub_A4BE60.
       - over P2P: the transport prepends a 1-byte route tag
           sub_C6FB40 / sub_C70CE0: 0xD1 (209) + logic packet
         On receive (sub_C6FBE0 case 3):
           209 (0xD1) -> node type 6: Src+1, len-1 = logic packet ->
                         sub_A58E70 re-validates + sub_A4BE60
           210 (0xD2) -> node type 7: [u16 op][payload] -> re-sent over the
                         TCP stack via sub_C6E600(op, len-2, payload)
         (sub_A28000 / sub_9898B0 handle node type 6/4/7 themselves.)

Encryption (analysis/cipher_sim.py; FORMAT.md section 3) is asymmetric:
  client -> server : client_encode (sub_C78BA0)  <-> server_decode
  server -> client : server_encode               <-> client_decode (sub_C78740)

Field schemas come from analysis/packets_final.json (send) and
analysis/recv_fields.json (recv).  Schema tokens produced by the extractor:
  u8, i8, i16, i32, u32, f32, f32|i16, bytes
`bytes` is a raw memcpy blob (sub_C6F530 / sub_C6F080).  Its length comes
from the handler, not from the token: 6633 and 6704 are fixed 15-byte
blobs (0xF), whereas 1101 writes an i32 count word right before the blob
(the count is its own `i32` field in the extracted schema).  Use
('bytes', N) for a fixed-size blob, or plain 'bytes' with explicit
blob_lengths (encode) / lengths (decode).

`guid` is kept as a schema token for completeness (16 raw bytes), but the
16-byte block at CPacketComposer/Decomposer this+16396 is NOT a payload
field: sub_C6F3B0 is a plain memcpy from there that never advances the
payload cursor (sub_C6F380, its writer, has no callers) -- it carries the
out-of-band delivery context, so the recv-field extractor ignores it and
no current schema contains `guid`.
"""

import struct

M32 = 0xFFFFFFFF

# --------------------------------------------------------------------------
# 1. cipher (transcribed from analysis/cipher_sim.py; FORMAT.md section 3)
# --------------------------------------------------------------------------

# sub_5C8D60 returns the two XOR masks used by CTCPClient::ProcessCoderPacket
# to derive the codec key pair from the server's handshake (opcode 11):
#   skey = u32le(handshake_payload[3:7]) ^ MASK_SKEY
#   ckey = u32le(handshake_payload[7:11]) ^ MASK_CKEY
# (payload must be >= 16 bytes; the client answers with opcode 12, empty body).
MASK_SKEY = 0x453ab2f9
MASK_CKEY = 0x177eea12
SEED_SKEY, SEED_CKEY = MASK_SKEY, MASK_CKEY   # legacy aliases (cipher_sim naming)
HANDSHAKE_OP = 11
HANDSHAKE_REPLY_OP = 12


def derive_keys(handshake_payload):
    """ProcessCoderPacket: recover (skey, ckey) from an opcode-11 payload."""
    p = bytes(handshake_payload)
    if len(p) < 16:
        raise ValueError("handshake payload must be >= 16 bytes")
    skey = struct.unpack_from('<I', p, 3)[0] ^ MASK_SKEY
    ckey = struct.unpack_from('<I', p, 7)[0] ^ MASK_CKEY
    return skey, ckey


class CipherState:
    """One direction-pair of the transport cipher (CTCPPacketCoder state)."""

    def __init__(self, skey, ckey):
        K = (skey ^ ckey) & M32
        A = (K ^ 0xAAAAAAAA) & M32
        B = (K ^ 0x55555555) & M32
        self.skey = skey & M32
        self.ckey = ckey & M32
        self.K = K
        # client encode keystream (mirrored by server decode)
        self.E92 = (A >> 5) & 0xFF
        self.E94 = (A >> 9) & 0xFFFF
        self.E100 = (A >> 17) & 0xFF
        self.E104 = (((A << 11) & M32) | (self.ckey >> 21)) & M32
        self.enc_inc = [5, 1, 9, 1023]
        self.enc_ctr = ((K & 0xFFF) ^ 0xCCC) & M32
        # client decode keystream (mirrored by server encode)
        self.D116 = (B >> 3) & 0xFF
        self.D118 = (B >> 7) & 0xFFFF
        self.D120 = (B >> 2) & 0xFF
        self.D132 = (((B << 27) & M32) | (self.skey >> 5)) & M32
        self.dec_inc = [31, 12, 3, 11]
        self.dec_ctr = (K & 0xFFF) & M32

    # -- keystream XOR over the payload region ------------------------------
    @staticmethod
    def _kstream_apply(buf, off, n, k32, k8a, k16, k8b):
        i = off
        rem = n
        while rem >= 8:
            struct.pack_into('<I', buf, i, struct.unpack_from('<I', buf, i)[0] ^ k32)
            struct.pack_into('<I', buf, i + 4, struct.unpack_from('<I', buf, i + 4)[0] ^ k32)
            i += 8
            rem -= 8
        if rem >= 4:
            struct.pack_into('<I', buf, i, struct.unpack_from('<I', buf, i)[0] ^ k32)
            i += 4
            rem -= 4
        if rem == 1:
            buf[i] ^= k8a
        elif rem == 2:
            struct.pack_into('<H', buf, i, struct.unpack_from('<H', buf, i)[0] ^ k16)
        elif rem == 3:
            struct.pack_into('<H', buf, i, struct.unpack_from('<H', buf, i)[0] ^ k16)
            buf[i + 2] ^= k8b

    def _step_enc(self):
        self.E92 = (self.E92 + self.enc_inc[0]) & 0xFF
        self.enc_inc[0] = (self.enc_inc[0] + 1) & 0xFF
        self.E94 = (self.E94 + self.enc_inc[1]) & 0xFFFF
        self.enc_inc[1] = (self.enc_inc[1] + 1) & 0xFFFF
        self.E100 = (self.E100 + self.enc_inc[2]) & 0xFF
        self.enc_inc[2] = (self.enc_inc[2] + 1) & 0xFF
        self.E104 = (self.E104 + self.enc_inc[3]) & M32
        self.enc_inc[3] = (self.enc_inc[3] + 1) & M32

    def _step_dec(self):
        self.D116 = (self.D116 + self.dec_inc[0]) & 0xFF
        self.dec_inc[0] = (self.dec_inc[0] + 1) & 0xFF
        self.D118 = (self.D118 + self.dec_inc[1]) & 0xFFFF
        self.dec_inc[1] = (self.dec_inc[1] + 1) & 0xFFFF
        self.D120 = (self.D120 + self.dec_inc[2]) & 0xFF
        self.dec_inc[2] = (self.dec_inc[2] + 1) & 0xFF
        self.D132 = (self.D132 + self.dec_inc[3]) & M32
        self.dec_inc[3] = (self.dec_inc[3] + 1) & M32

    # -- client -> server (sub_C78BA0) --------------------------------------
    def client_encode(self, op, payload):
        payload = bytes(payload)
        buf = bytearray(8 + len(payload))
        struct.pack_into('<H', buf, 4, op)
        struct.pack_into('<H', buf, 6, len(payload))
        buf[8:] = payload
        self.enc_ctr = (self.enc_ctr + 1) & M32
        S = (self.enc_ctr ^ self.K) & M32
        opx = (op ^ self.E94) & 0xFFFF
        lenx = (len(payload) ^ self.E94) & 0xFFFF
        b4 = opx & 0xFF
        b5 = (opx >> 8) & 0xFF
        b6 = lenx & 0xFF
        b7 = (lenx >> 8) & 0xFF
        s = [(S >> (8 * k)) & 0xFF for k in range(4)]
        buf[0:8] = bytes([s[0], b4, s[2], s[1], b7, s[3], b5, b6])
        self._kstream_apply(buf, 8, len(payload), self.E104, self.E92, self.E94, self.E100)
        self._step_enc()
        return bytes(buf)

    def server_decode(self, wire):
        wire = bytes(wire)
        if len(wire) < 8:
            raise ValueError("cipher frame shorter than 8 bytes")
        s0, s1, s2, s3 = wire[0], wire[3], wire[2], wire[5]
        S = s0 | (s1 << 8) | (s2 << 16) | (s3 << 24)
        self.enc_ctr = (self.enc_ctr + 1) & M32
        if S != ((self.enc_ctr ^ self.K) & M32):
            raise ValueError("sequence mismatch (bad client frame tag)")
        opx = wire[1] | (wire[6] << 8)
        op = opx ^ self.E94
        lenx = wire[7] | (wire[4] << 8)
        ln = lenx ^ self.E94
        if len(wire) < 8 + ln:
            raise ValueError("truncated client frame: len=%d have=%d" % (ln, len(wire) - 8))
        payload = bytearray(wire[8:8 + ln])
        self._kstream_apply(payload, 0, ln, self.E104, self.E92, self.E94, self.E100)
        self._step_enc()
        return op, bytes(payload)

    # -- server -> client (mirror of sub_C78740 / sub_C78660) ---------------
    def server_encode(self, op, payload):
        payload = bytes(payload)
        self.dec_ctr = (self.dec_ctr + 1) & M32
        tag = (self.dec_ctr ^ self.K) & M32
        w3 = tag & 0xFF
        w7 = (tag >> 8) & 0xFF
        w1 = (tag >> 16) & 0xFF
        w5 = (tag >> 24) & 0xFF
        opx = (op ^ self.D118) & 0xFFFF
        w6 = opx & 0xFF
        w0 = (opx >> 8) & 0xFF
        lenx = (len(payload) ^ self.D118) & 0xFFFF
        w2 = lenx & 0xFF
        w4 = (lenx >> 8) & 0xFF
        buf = bytearray(8 + len(payload))
        buf[0:8] = bytes([w0, w1, w2, w3, w4, w5, w6, w7])
        buf[8:] = payload
        self._kstream_apply(buf, 8, len(payload), self.D132, self.D116, self.D118, self.D120)
        self._step_dec()
        return bytes(buf)

    def client_decode(self, wire):
        wire = bytes(wire)
        if len(wire) < 8:
            raise ValueError("cipher frame shorter than 8 bytes")
        tag = wire[3] | (wire[7] << 8) | (wire[1] << 16) | (wire[5] << 24)
        self.dec_ctr = (self.dec_ctr + 1) & M32
        if self.dec_ctr != ((self.K ^ tag) & M32):
            raise ValueError("sequence mismatch (bad server frame tag)")
        op = ((wire[6] | (wire[0] << 8)) ^ self.D118) & 0xFFFF
        ln = ((wire[2] | (wire[4] << 8)) ^ self.D118) & 0xFFFF
        if len(wire) < 8 + ln:
            raise ValueError("truncated server frame: len=%d have=%d" % (ln, len(wire) - 8))
        payload = bytearray(wire[8:8 + ln])
        self._kstream_apply(payload, 0, ln, self.D132, self.D116, self.D118, self.D120)
        self._step_dec()
        return op, bytes(payload)


# --------------------------------------------------------------------------
# 2. stack A: TCP cipher-frame codec
# --------------------------------------------------------------------------
def encode_tcp_frame(cipher, direction, op, payload, schema=None,
                     quantized=False, blob_lengths=None):
    """Build one TCP cipher frame: [8B encrypted header][fields].

    direction: 'c2s' (client->server) or 's2c' (server->client)
    payload:   raw field bytes, or field values if `schema` is given.
    """
    if schema is not None:
        payload = pack_fields(schema, payload, quantized=quantized,
                              blob_lengths=blob_lengths)
    else:
        payload = bytes(payload)
    if direction == 'c2s':
        return cipher.client_encode(op, payload)
    if direction == 's2c':
        return cipher.server_encode(op, payload)
    raise ValueError("direction must be 'c2s' or 's2c'")


def decode_tcp_frame(cipher, direction, wire, schema=None,
                     quantized=False, blob_lengths=None):
    """Decrypt one TCP cipher frame -> (opcode, raw_payload) or, if a schema
    is given, (opcode, [field values])."""
    if direction == 'c2s':
        op, payload = cipher.server_decode(wire)
    elif direction == 's2c':
        op, payload = cipher.client_decode(wire)
    else:
        raise ValueError("direction must be 'c2s' or 's2c'")
    if schema is None:
        return op, payload
    vals, used = unpack_fields(schema, payload, quantized=quantized,
                               blob_lengths=blob_lengths)
    if used != len(payload):
        raise ValueError("schema consumed %d of %d payload bytes" % (used, len(payload)))
    return op, vals


# --------------------------------------------------------------------------
# 3. stack B: logic packet (CPacketComposer 5-byte header)
# --------------------------------------------------------------------------
LOGIC_HDR = 5
LOGIC_MAX_TOTAL = 0x4000
P2P_ROUTE_LOGIC = 0xD1   # 209 -> node type 6 (logic packet)
P2P_ROUTE_RELAY = 0xD2   # 210 -> node type 7 ([u16 op][payload] re-sent on TCP)


def logic_checksum(body):
    """Sum of every byte after the checksum byte, mod 256 (sub_C6F4C0)."""
    return sum(body) & 0xFF


def build_logic_packet(opcode, fields=b""):
    """Build [checksum][u16 op][u16 len][fields] (sub_C6F480 + writers +
    sub_C6F4C0 finalize)."""
    fields = bytes(fields)
    if not (0 <= opcode <= 0xFFFF):
        raise ValueError("opcode out of range")
    if len(fields) > LOGIC_MAX_TOTAL - LOGIC_HDR:
        raise ValueError("fields too long for a logic packet")
    body = struct.pack('<HH', opcode, len(fields)) + fields
    return bytes([logic_checksum(body)]) + body


def parse_logic_packet(buf, strict=True):
    """Validate + split a logic packet (mirror of sub_C6EF10 / sub_C6EFF0).
    Returns (opcode, fields)."""
    buf = bytes(buf)
    if len(buf) < LOGIC_HDR:
        if strict:
            raise ValueError("logic packet shorter than 5 bytes")
        return 0, b""
    if len(buf) > LOGIC_MAX_TOTAL:
        if strict:
            raise ValueError("logic packet larger than 0x4000")
        buf = buf[:LOGIC_MAX_TOTAL]
    op, field_len = struct.unpack_from('<HH', buf, 1)
    total = field_len + LOGIC_HDR
    if total > len(buf):
        if strict:
            raise ValueError("logic fieldLen %d exceeds buffer %d" % (field_len, len(buf) - LOGIC_HDR))
        total = len(buf)
    if strict and logic_checksum(buf[1:total]) != buf[0]:
        raise ValueError("logic checksum mismatch")
    return op, buf[LOGIC_HDR:total]


def encode_p2p_payload(logic_packet, route=P2P_ROUTE_LOGIC):
    """Transport prefix used by sub_C6FB40 / sub_C70CE0 before handing the
    buffer to RakNet/Enet: 0xD1 + logic packet (or 0xD2 + [u16 op][payload])."""
    if route not in (P2P_ROUTE_LOGIC, P2P_ROUTE_RELAY):
        raise ValueError("unknown P2P route tag %r" % (route,))
    return bytes([route]) + bytes(logic_packet)


def decode_p2p_payload(data):
    """Split a P2P transport payload (sub_C6FBE0 case 3) into
    (node_type, inner): 0xD1 -> (6, logic_packet), 0xD2 -> (7, [u16 op][payload])."""
    data = bytes(data)
    if not data:
        raise ValueError("empty P2P payload")
    if data[0] == P2P_ROUTE_LOGIC:
        return 6, data[1:]
    if data[0] == P2P_ROUTE_RELAY:
        return 7, data[1:]
    raise ValueError("unrecognized P2P route tag 0x%02X" % data[0])


# --------------------------------------------------------------------------
# 4. field layer (typed encoder/decoder for the extracted schemas)
# --------------------------------------------------------------------------
# half-float (sub_9A7F70 / sub_A424B0): 1 sign, 4 exp bias 7, 11 mantissa
def f32_to_half(x):
    a = struct.unpack('<I', struct.pack('<f', x))[0]
    e = ((a & 0x7F800000) >> 23) - 127
    if e + 7 >= 0:
        return ((a & 0x7FFFFF) >> 12) | ((e + 7) << 11) | ((1 if (a >> 31) else 0) << 15)
    return 0


def half_to_f32(h):
    if h == 0:
        return 0.0
    sign = (h & 0x8000) >> 15
    exp = ((h & 0x7FFF) >> 11) - 7 + 127
    mant = (h & 0x7FF) << 12
    a = (mant | (exp << 23) | (sign << 31)) & M32
    return struct.unpack('<f', struct.pack('<I', a))[0]


def _iter_blob_lengths(blob_lengths):
    if blob_lengths is None:
        return iter(())
    return iter(blob_lengths)


# Opcodes whose raw memcpy blob has a fixed 0xF length rather than a
# preceding count word (sub_9848B0 6633, sub_A378D0/sub_A37AD0/sub_A580D0
# 6704 all pass 0xFu to sub_C6F530 / sub_C6F080).
FIXED_BLOB_OPCODES = {
    6633: 0xF,
    6704: 0xF,
}


def normalize_schema(opcode, fields):
    """Turn the extractor's raw field list into a codec schema by replacing
    'bytes' with ('bytes', N) for the fixed-blob opcodes.  Count-prefixed
    blobs (1101/1103) stay plain 'bytes' and inherit the preceding i32."""
    out = []
    for t in fields:
        if t == 'bytes' and opcode in FIXED_BLOB_OPCODES:
            out.append(('bytes', FIXED_BLOB_OPCODES[opcode]))
        else:
            out.append(t)
    return out


def pack_fields(schema, values, quantized=False, blob_lengths=None):
    """Serialize field values per `schema`.

    'bytes' tokens take their length from `blob_lengths` when given, else
    from len(value); ('bytes', N) tokens require len(value) == N.
    'guid' is 16 raw bytes (out-of-band context; not emitted by the current
    extractor, kept for completeness).
    """
    out = bytearray()
    it = iter(values)
    bl = _iter_blob_lengths(blob_lengths)
    for tok in schema:
        v = next(it)
        if isinstance(tok, tuple) and tok[0] == 'bytes':
            b = bytes(v)
            if len(b) != tok[1]:
                raise ValueError("bytes field expected %d bytes, got %d" % (tok[1], len(b)))
            out += b
        elif tok == 'u8':
            out += struct.pack('<B', v & 0xFF)
        elif tok == 'i8':
            out += struct.pack('<b', v)
        elif tok == 'i16':
            out += struct.pack('<h', v)
        elif tok == 'i32':
            out += struct.pack('<i', v)
        elif tok == 'u32':
            out += struct.pack('<I', v & M32)
        elif tok == 'f32':
            out += struct.pack('<f', v)
        elif tok == 'f32|i16':
            out += struct.pack('<h', f32_to_half(v)) if quantized else struct.pack('<f', v)
        elif tok == 'guid':
            b = bytes(v)
            if len(b) != 16:
                raise ValueError("guid field must be 16 bytes")
            out += b
        elif tok == 'bytes':
            b = bytes(v)
            n = next(bl) if blob_lengths is not None else len(b)
            if n != len(b):
                raise ValueError("bytes length mismatch: declared %d, value %d" % (n, len(b)))
            out += b
        else:
            raise ValueError("unknown field token: %r" % (tok,))
    return bytes(out)


def unpack_fields(schema, data, quantized=False, blob_lengths=None):
    """Parse fields per `schema`.  Returns (values, consumed_bytes).

    'bytes' needs an explicit length: from blob_lengths if given, otherwise
    derived from the immediately preceding i32/u32 field value (the 1101
    pattern: u32 count then raw blob).  ('bytes', N) is fixed-size.
    """
    pos = 0
    vals = []
    n = len(data)

    def take(k):
        nonlocal pos
        if k < 0 or pos + k > n:
            raise ValueError("field buffer truncated at %d (need %d, have %d)" % (pos, k, n - pos))
        chunk = data[pos:pos + k]
        pos += k
        return chunk

    bl = _iter_blob_lengths(blob_lengths) if blob_lengths is not None else None
    prev_tok = None
    for tok in schema:
        if isinstance(tok, tuple) and tok[0] == 'bytes':
            vals.append(take(tok[1]))
        elif tok == 'u8':
            vals.append(take(1)[0])
        elif tok == 'i8':
            vals.append(struct.unpack('<b', take(1))[0])
        elif tok == 'i16':
            vals.append(struct.unpack('<h', take(2))[0])
        elif tok == 'i32':
            vals.append(struct.unpack('<i', take(4))[0])
        elif tok == 'u32':
            vals.append(struct.unpack('<I', take(4))[0])
        elif tok == 'f32':
            vals.append(struct.unpack('<f', take(4))[0])
        elif tok == 'f32|i16':
            if quantized:
                vals.append(half_to_f32(struct.unpack('<H', take(2))[0]))
            else:
                vals.append(struct.unpack('<f', take(4))[0])
        elif tok == 'guid':
            vals.append(take(16))
        elif tok == 'bytes':
            if bl is not None:
                ln = next(bl)
            elif prev_tok in ('i32', 'u32') and vals and vals[-1] >= 0:
                ln = vals[-1]
            else:
                raise ValueError("bytes field length unknown (token %r)" % (prev_tok,))
            vals.append(take(ln))
        else:
            raise ValueError("unknown field token: %r" % (tok,))
        prev_tok = tok
    return vals, pos


# --------------------------------------------------------------------------
# 5. self-test
# --------------------------------------------------------------------------
def _selftest():
    import json
    import os
    import random

    here = os.path.dirname(os.path.abspath(__file__))
    rng = random.Random(1234)

    # 1. cipher-frame round-trips in both directions (random ops/lengths)
    #    Two mirrored states: client (enc+dec) and server (dec+enc), as in
    #    the binary, where each peer keeps its own CTCPPacketCoder counters.
    trials = 0
    for _ in range(25):
        cli = CipherState(SEED_SKEY, SEED_CKEY)
        srv = CipherState(SEED_SKEY, SEED_CKEY)
        for i in range(8):
            for direction in ('c2s', 's2c'):
                op = rng.choice([11, 12, 1000, 1001, 1007, 1101, 6500, 20005, 6006, 20000])
                n = rng.randint(0, 64)
                pay = bytes(rng.getrandbits(8) for _ in range(n))
                if direction == 'c2s':
                    wire = encode_tcp_frame(cli, 'c2s', op, pay)
                    if len(wire) != n + 8:
                        raise AssertionError("bad wire length")
                    op2, pay2 = decode_tcp_frame(srv, 'c2s', wire)
                else:
                    wire = encode_tcp_frame(srv, 's2c', op, pay)
                    if len(wire) != n + 8:
                        raise AssertionError("bad wire length")
                    op2, pay2 = decode_tcp_frame(cli, 's2c', wire)
                if (op2, pay2) != (op, pay):
                    raise AssertionError("roundtrip fail %s %d" % (direction, i))
                trials += 1

    # 1b. handshake key derivation (ProcessCoderPacket + sub_5C8D60 masks)
    hs = bytes(rng.getrandbits(8) for _ in range(16))
    sk, ck = derive_keys(hs)
    if (sk, ck) != (struct.unpack_from('<I', hs, 3)[0] ^ MASK_SKEY,
                    struct.unpack_from('<I', hs, 7)[0] ^ MASK_CKEY):
        raise AssertionError("derive_keys mismatch")
    # keys derived from the handshake drive a working cipher pair
    cli = CipherState(sk, ck)
    srv = CipherState(sk, ck)
    w = encode_tcp_frame(cli, 'c2s', HANDSHAKE_REPLY_OP, b'')
    op2, pay2 = decode_tcp_frame(srv, 'c2s', w)
    if (op2, pay2) != (HANDSHAKE_REPLY_OP, b''):
        raise AssertionError("handshake-keyed cipher roundtrip fail")

    # 2. logic packet round-trip + checksum (sub_C6F4C0 / sub_C6EF10 rules)
    for op, fields in [(1000, b''), (1001, b'\x01\x02\x03'),
                       (1101, b'\xff' * 20), (20005, b'\x00' * 4)]:
        lp = build_logic_packet(op, fields)
        if lp[0] != (sum(lp[1:]) & 0xFF):
            raise AssertionError("checksum mismatch")
        op2, f2 = parse_logic_packet(lp)
        if (op2, f2) != (op, fields):
            raise AssertionError("logic roundtrip fail")
        if len(lp) != len(fields) + 5:
            raise AssertionError("logic length wrong")
    bad = bytearray(build_logic_packet(1000, b'abc'))
    bad[0] ^= 0xFF
    try:
        parse_logic_packet(bad)
        raise AssertionError("checksum not enforced")
    except ValueError:
        pass
    try:
        parse_logic_packet(b'abc')
        raise AssertionError("short logic packet not rejected")
    except ValueError:
        pass

    # 3. P2P route tag round-trip
    lp = build_logic_packet(1007, b'\x11' * 9)
    p = encode_p2p_payload(lp)
    if p[0] != P2P_ROUTE_LOGIC:
        raise AssertionError("bad route tag")
    nt, inner = decode_p2p_payload(p)
    if nt != 6 or parse_logic_packet(inner) != (1007, b'\x11' * 9):
        raise AssertionError("p2p roundtrip fail")
    # relay frame: 0xD2 + [u16 op][payload]
    rel = encode_p2p_payload(struct.pack('<H', 6006) + b'\xaa\xbb', P2P_ROUTE_RELAY)
    nt, inner = decode_p2p_payload(rel)
    if nt != 7 or struct.unpack_from('<H', inner, 0)[0] != 6006 or inner[2:] != b'\xaa\xbb':
        raise AssertionError("p2p relay decode fail")

    # 4. field schema round-trips for every extracted send/recv schema
    def gen(tok):
        if isinstance(tok, tuple) and tok[0] == 'bytes':
            return bytes(rng.getrandbits(8) for _ in range(tok[1]))
        if tok == 'u8':
            return rng.randint(0, 255)
        if tok == 'i8':
            return rng.randint(-128, 127)
        if tok == 'i16':
            return rng.randint(-32768, 32767)
        if tok == 'i32':
            return rng.randint(-2**31, 2**31 - 1)
        if tok == 'u32':
            return rng.randint(0, 2**32 - 1)
        if tok in ('f32', 'f32|i16'):
            return rng.uniform(-100, 100)
        if tok == 'guid':
            return bytes(rng.getrandbits(8) for _ in range(16))
        if tok == 'bytes':
            return bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 12)))
        return None

    def gen_schema(flds):
        vals = []
        bl = []
        for i, t in enumerate(flds):
            if t == 'bytes':
                if i and flds[i - 1] in ('i32', 'u32'):
                    v = vals[-1]
                    if v < 0 or v > 64:
                        v = rng.randint(0, 12)
                        vals[-1] = v
                    bl.append(v)
                    vals.append(bytes(rng.getrandbits(8) for _ in range(v)))
                else:
                    n = rng.randint(0, 12)
                    bl.append(n)
                    vals.append(bytes(rng.getrandbits(8) for _ in range(n)))
            else:
                vals.append(gen(t))
        return vals, bl

    def check_schema(flds):
        vals, bl = gen_schema(flds)
        for q in (False, True):
            blob = pack_fields(flds, vals, quantized=q, blob_lengths=bl)
            back, used = unpack_fields(flds, blob, quantized=q, blob_lengths=bl)
            if used != len(blob):
                raise AssertionError("consumed mismatch %s" % (flds,))
            for t, a, b in zip(flds, vals, back):
                if t in ('f32', 'f32|i16') and q:
                    if abs(a - b) > 0.06 * max(1.0, abs(a)):
                        raise AssertionError("half-float drift")
                elif t == 'f32':
                    # compare at float32 precision
                    if struct.pack('<f', a) != struct.pack('<f', b):
                        raise AssertionError("f32 mismatch")
                elif a != b:
                    raise AssertionError("field mismatch %r %r %r" % (t, a, b))
        return 1

    schema_checks = 0
    schemas = []
    pj = os.path.join(here, 'packets_final.json')
    if os.path.exists(pj):
        for e in json.load(open(pj)).get('send', []):
            f = [t for t in (e.get('fields') or []) if t]
            if f:
                schemas.append(normalize_schema(e['opcode'], f))
    rj = os.path.join(here, 'recv_fields.json')
    if os.path.exists(rj):
        for op, entries in json.load(open(rj)).items():
            for e in entries:
                f = [t for t in (e.get('fields') or []) if t]
                if f:
                    schemas.append(normalize_schema(int(op), f))
    for f in schemas:
        schema_checks += check_schema(f)

    # 5. concrete fixed-blob schemas (6633/6704 use 15-byte blobs)
    for flds in ([('bytes', 15), 'u8', 'u8'], ['u8', 'u8', ('bytes', 15), 'u8', 'u8']):
        schema_checks += check_schema(flds)

    print("SELFTEST OK: %d cipher-frame roundtrips, handshake-keyed derive_keys, "
          "4 logic-packet, 2 P2P-route, %d schema roundtrips" % (trials, schema_checks))
    return True


if __name__ == '__main__':
    _selftest()
