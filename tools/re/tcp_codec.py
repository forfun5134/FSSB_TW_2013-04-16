#!/usr/bin/env python3
"""FreeStyleU (TW 2013-04-16) TCP wire codec — exact port of CTCPPacketCoder.

Verified against FreeStyleU_DEVM.exe (Hex-Rays .c + objdump):
  - Handshake:      0x00C72710 (L1024957), 0x00C72F40 (L1025202), 0x005C8D60 (L237983)
  - Key schedule:   0x00C73070 (L1025241), 0x00C73420 (L1025330), 0x00C73480 (L1025342)
                    (all right shifts objdump-verified as logical SHR, not SAR)
  - C->S encode:    0x00C72AF0 (L1025068), 0x00C78BA0 (L1029610), 0x00C78E90 (L1029694)
  - S->C decode:    0x00C78660 (L1029488), 0x00C78740 (L1029510), 0x00C78E50 (L1029684)

Notes:
  * C->S and S->C headers use DIFFERENT byte permutations.
  * Payload dwords in ONE packet all share that packet's k32; keys advance ONCE per packet
    (even for empty payloads), and the per-packet increments themselves post-increment.
  * Handshake IDs 10 (C->S), 11 (S->C), 12 (C->S) are PLAINTEXT 8-byte headers
    {u32 zero, u16 id, u16 len}. C->S encryption starts AFTER 12; S->C encryption starts
    on the first packet after 11 (i.e. right after server receives 12).
"""
import struct

MASK32 = 0xFFFFFFFF
SKEY_XOR = 0x453D53F9  # 1161474809
CKEY_XOR = 0x177DD912  # 394193426


def build_handshake_11(server_rand: int, client_rand: int) -> bytes:
    """Build plaintext S->C id=11 payload (16 bytes).
    Client reads u32(p+3)^SKEY_XOR as skey and u32(p+7)^CKEY_XOR as ckey; p[0:3], p[11:16] unread.
    """
    p = bytearray(16)
    struct.pack_into('<I', p, 3, (server_rand ^ SKEY_XOR) & MASK32)
    struct.pack_into('<I', p, 7, (client_rand ^ CKEY_XOR) & MASK32)
    return bytes(p)


def parse_handshake_11(payload: bytes):
    if len(payload) < 16:
        raise ValueError('handshake 11 requires >= 16 payload bytes')
    skey = struct.unpack_from('<I', payload, 3)[0] ^ SKEY_XOR
    ckey = struct.unpack_from('<I', payload, 7)[0] ^ CKEY_XOR
    return skey, ckey


def encode_plain(pid: int, payload: bytes = b'') -> bytes:
    return struct.pack('<IHH', 0, pid & 0xFFFF, len(payload)) + payload


def decode_plain_header(hdr: bytes):
    if len(hdr) < 8:
        raise ValueError('short header')
    _, pid, length = struct.unpack('<IHH', hdr[:8])
    return pid, length


class _DirState:
    __slots__ = ('x', 'k8', 'k16', 'k8b', 'k32', 's8', 's16', 's8b', 's32', 'seq')

    def xor_payload(self, data: bytes) -> bytes:
        out = bytearray(data)
        k32 = struct.pack('<I', self.k32)
        n4 = len(out) & ~3
        for i in range(0, n4, 4):
            out[i] ^= k32[0]
            out[i + 1] ^= k32[1]
            out[i + 2] ^= k32[2]
            out[i + 3] ^= k32[3]
        rem = len(out) - n4
        if rem == 1:
            out[n4] ^= self.k8
        elif rem == 2:
            out[n4] ^= self.k16 & 0xFF
            out[n4 + 1] ^= (self.k16 >> 8) & 0xFF
        elif rem == 3:
            out[n4] ^= self.k16 & 0xFF
            out[n4 + 1] ^= (self.k16 >> 8) & 0xFF
            out[n4 + 2] ^= self.k8b
        return bytes(out)

    def advance(self):
        # C: key += counter++; (all unsigned wrap at field width)
        self.k8 = (self.k8 + self.s8) & 0xFF
        self.s8 = (self.s8 + 1) & 0xFF
        self.k16 = (self.k16 + self.s16) & 0xFFFF
        self.s16 = (self.s16 + 1) & 0xFFFF
        self.k8b = (self.k8b + self.s8b) & 0xFF
        self.s8b = (self.s8b + 1) & 0xFF
        self.k32 = (self.k32 + self.s32) & MASK32
        self.s32 = (self.s32 + 1) & MASK32


class TCPPacketCoder:
    """Holds both directions from one endpoint's point of view.
    `send` uses the C->S schedule/permutation; `recv` expects the S->C permutation.
    For a server, construct TCPPacketCoder(skey, ckey) with the SAME (skey, ckey) and call
    `encode_s2c` / `decode_c2s` (or swap via TCPPacketCoder.for_server).
    """

    def __init__(self, skey: int, ckey: int):
        skey &= MASK32
        ckey &= MASK32
        x = (skey ^ ckey) & MASK32
        a = (x ^ 0xAAAAAAAA) & MASK32
        b = (x ^ 0x55555555) & MASK32

        c2s = _DirState()
        c2s.x = x
        c2s.k8 = (a >> 5) & 0xFF
        c2s.k16 = (a >> 9) & 0xFFFF
        c2s.k8b = (a >> 17) & 0xFF
        c2s.k32 = ((a << 11) | (ckey >> 21)) & MASK32
        c2s.s8, c2s.s16, c2s.s8b, c2s.s32 = 5, 1, 9, 1023
        c2s.seq = (x & 0xFFF) ^ 0xCCC

        s2c = _DirState()
        s2c.x = x
        s2c.k8 = (b >> 3) & 0xFF
        s2c.k16 = (b >> 7) & 0xFFFF
        s2c.k8b = (b >> 2) & 0xFF
        s2c.k32 = ((b << 27) | (skey >> 5)) & MASK32
        s2c.s8, s2c.s16, s2c.s8b, s2c.s32 = 31, 12, 3, 11
        s2c.seq = x & 0xFFF

        self.c2s = c2s
        self.s2c = s2c

    @staticmethod
    def encode_c2s(st: _DirState, pid: int, payload: bytes = b'') -> bytes:
        if len(payload) > 0xFFFF:
            raise ValueError('payload too large')
        st.seq = (st.seq + 1) & MASK32
        tag = (st.seq ^ st.x) & MASK32
        id_e = (pid ^ st.k16) & 0xFFFF
        len_e = (len(payload) ^ st.k16) & 0xFFFF
        hdr = bytes((
            tag & 0xFF,
            id_e & 0xFF,
            (tag >> 16) & 0xFF,
            (tag >> 8) & 0xFF,
            (len_e >> 8) & 0xFF,
            (tag >> 24) & 0xFF,
            (id_e >> 8) & 0xFF,
            len_e & 0xFF,
        ))
        body = st.xor_payload(payload)
        st.advance()
        return hdr + body

    @staticmethod
    def decode_c2s_header(st: _DirState, hdr: bytes):
        """Peek (pid, payload_len, tag) from an 8-byte C->S header without mutating state."""
        w = hdr[:8]
        if len(w) < 8:
            raise ValueError('short header')
        tag = w[0] | (w[3] << 8) | (w[2] << 16) | (w[5] << 24)
        pid = (w[1] | (w[6] << 8)) ^ st.k16
        length = (w[7] | (w[4] << 8)) ^ st.k16
        return pid, length, tag

    @staticmethod
    def decode_c2s(st: _DirState, pkt: bytes):
        if len(pkt) < 8:
            raise ValueError('short packet')
        pid, length, tag = TCPPacketCoder.decode_c2s_header(st, pkt[:8])
        if len(pkt) - 8 != length:
            raise ValueError(f'length mismatch: header={length}, actual={len(pkt)-8}')
        st.seq = (st.seq + 1) & MASK32
        if ((st.seq ^ st.x) & MASK32) != tag:
            raise ValueError(f'CheckTag failed: seq={st.seq:#x}, tag={tag:#x}')
        payload = st.xor_payload(pkt[8:])
        st.advance()
        return pid, payload

    @staticmethod
    def encode_s2c(st: _DirState, pid: int, payload: bytes = b'') -> bytes:
        if len(payload) > 0xFFFF:
            raise ValueError('payload too large')
        st.seq = (st.seq + 1) & MASK32
        tag = (st.seq ^ st.x) & MASK32
        id_e = (pid ^ st.k16) & 0xFFFF
        len_e = (len(payload) ^ st.k16) & 0xFFFF
        hdr = bytes((
            (id_e >> 8) & 0xFF,
            (tag >> 16) & 0xFF,
            len_e & 0xFF,
            tag & 0xFF,
            (len_e >> 8) & 0xFF,
            (tag >> 24) & 0xFF,
            id_e & 0xFF,
            (tag >> 8) & 0xFF,
        ))
        body = st.xor_payload(payload)
        st.advance()
        return hdr + body

    @staticmethod
    def peek_s2c_len(st: _DirState, hdr: bytes) -> int:
        """0x00C78660: length available before tag check (ring-buffer framing)."""
        w = hdr[:8]
        if len(w) < 8:
            raise ValueError('short header')
        return (w[2] | (w[4] << 8)) ^ st.k16

    @staticmethod
    def decode_s2c(st: _DirState, pkt: bytes):
        if len(pkt) < 8:
            raise ValueError('short packet')
        w = pkt[:8]
        tag = w[3] | (w[7] << 8) | (w[1] << 16) | (w[5] << 24)
        length = (w[2] | (w[4] << 8)) ^ st.k16
        if len(pkt) - 8 != length:
            raise ValueError(f'length mismatch: header={length}, actual={len(pkt)-8}')
        st.seq = (st.seq + 1) & MASK32
        if ((st.seq ^ st.x) & MASK32) != tag:
            raise ValueError(f'CheckTag failed: seq={st.seq:#x}, tag={tag:#x}')
        pid = (w[6] | (w[0] << 8)) ^ st.k16
        payload = st.xor_payload(pkt[8:])
        st.advance()
        return pid, payload

    # Client-perspective conveniences
    def client_send(self, pid: int, payload: bytes = b'') -> bytes:
        return self.encode_c2s(self.c2s, pid, payload)

    def client_recv(self, pkt: bytes):
        return self.decode_s2c(self.s2c, pkt)

    # Server-perspective conveniences
    def server_send(self, pid: int, payload: bytes = b'') -> bytes:
        return self.encode_s2c(self.s2c, pid, payload)

    def server_recv(self, pkt: bytes):
        return self.decode_c2s(self.c2s, pkt)


def _self_test():
    h11 = build_handshake_11(0xDEADBEEF, 0x81234567)
    skey, ckey = parse_handshake_11(h11)
    assert (skey, ckey) == (0xDEADBEEF, 0x81234567)
    cli = TCPPacketCoder(skey, ckey)
    srv = TCPPacketCoder(skey, ckey)
    # Round-trip across lengths 0..19 and multiple packets (checks rolling steps & asymmetry)
    for n in list(range(20)) + [255, 2049]:
        data = bytes((i * 37 + n) & 0xFF for i in range(n))
        wire_up = cli.client_send(1003 + n, data)
        pid_up, got_up = srv.server_recv(wire_up)
        assert pid_up == 1003 + n and got_up == data
        wire_dn = srv.server_send(1004 + n, data[::-1])
        pid_dn, got_dn = cli.client_recv(wire_dn)
        assert pid_dn == 1004 + n and got_dn == data[::-1]
    # Tamper / replay detection: replaying an earlier packet must fail CheckTag
    c2 = TCPPacketCoder(skey, ckey)
    s2 = TCPPacketCoder(skey, ckey)
    p1 = c2.client_send(20000)
    p2 = c2.client_send(20000)
    assert s2.server_recv(p1) == (20000, b'')
    assert s2.server_recv(p2) == (20000, b'')
    try:
        s2.server_recv(p1)
    except ValueError:
        pass
    else:
        raise AssertionError('replay not rejected')
    print('tcp_codec self-test OK: skey=%08X ckey=%08X' % (skey, ckey))


if __name__ == '__main__':
    _self_test()
