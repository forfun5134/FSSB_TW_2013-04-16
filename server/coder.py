#!/usr/bin/env python3
"""FreeStyle TW client packet coder (reverse-engineered from FreeStyleU_DEVM.exe).

Implements:
  * GenKey      (sub_C73420)
  * GenClientKey(sub_C73480)
  * client send (sub_C78BA0)  -- uses c*_key series
  * client recv (sub_C78740)  -- uses s*_key series

The server side is the mirror: decode client packets with the c*_key series and
encode server packets with the s*_key series.
"""
import struct

M32 = 0xFFFFFFFF

# handshake constants (sub_5C8D60)
HS_SKEY_MASK = 1161474809   # 0x453AB2F9
HS_CKEY_MASK = 394193426    # 0x177EEA12


class Coder:
    def __init__(self, skey=0, ckey=0):
        # constants (exe hard-coded; only s1 differs from official Encryption.h)
        self.s1 = 1942215
        self.s3n, self.s4n = 25, 7
        self.c_shift1, self.c_shift2, self.c_shift3 = 5, 9, 17
        self.c_shift4, self.c_shift5 = 11, 21
        self.s_shift1, self.s_shift2, self.s_shift3 = 3, 7, 2
        self.s_shift4, self.s_shift5 = 27, 5
        self.c1_inc, self.c2_inc, self.c3_inc, self.c4_inc = 5, 1, 9, 1023
        self.s1_inc, self.s2_inc, self.s3_inc, self.s4_inc = 31, 12, 3, 11
        self.m_b_encrypt = False   # coder+4
        self.m_b_decrypt = False   # coder+8
        if skey or ckey:
            self.init(skey, ckey)

    def init(self, skey, ckey):
        self.gen_key(skey)
        self.gen_client_key(ckey)

    # ------------------------------------------------------------------
    def gen_key(self, skey):
        self.s_key = skey & M32
        k = (self.s1 ^ self.s_key) & M32
        self.key = ((k >> self.s4n) | (k << self.s3n)) & M32

    def gen_client_key(self, ckey):
        self.c_key = ckey & M32
        self.cs_key = (self.c_key ^ self.s_key) & M32
        self.c_tag = (self.cs_key ^ 0xAAAAAAAA) & M32
        s_tag = (self.cs_key ^ 0x55555555) & M32
        self.c1_key = (self.c_tag >> self.c_shift1) & 0xFF
        self.c2_key = (self.c_tag >> self.c_shift2) & 0xFFFF
        self.c3_key = (self.c_tag >> self.c_shift3) & 0xFF
        self.c4_key = ((self.c_tag << self.c_shift4) | (self.c_key >> self.c_shift5)) & M32
        self.s1_key = (s_tag >> self.s_shift1) & 0xFF
        self.s2_key = (s_tag >> self.s_shift2) & 0xFFFF
        self.s3_key = (s_tag >> self.s_shift3) & 0xFF
        self.s4_key = ((s_tag << self.s_shift4) | (self.s_key >> self.s_shift5)) & M32
        self.s_tag = self.cs_key & 0xFFF
        self.c_tag = (self.s_tag ^ 0x0CCC) & M32

    # ------------------------------------------------------------------
    # client -> server  (sub_C78BA0)
    # ------------------------------------------------------------------
    def encode_cs(self, pid, payload):
        self.c_tag = (self.c_tag + 1) & M32
        tag = (self.cs_key ^ self.c_tag) & M32
        tb = struct.pack('<I', tag)
        pidb = struct.pack('<H', (pid ^ self.c2_key) & 0xFFFF)
        lenb = struct.pack('<H', (len(payload) ^ self.c2_key) & 0xFFFF)
        H = bytearray(8)
        H[0] = tb[0]; H[1] = pidb[0]; H[2] = tb[2]; H[3] = tb[1]
        H[4] = lenb[1]; H[5] = tb[3];  H[6] = pidb[1]; H[7] = lenb[0]
        body = self._xor(payload, self.c4_key, self.c2_key, self.c3_key, self.c1_key)
        self._bump(False)
        return bytes(H) + body

    def decode_cs(self, buf):
        """server side: inverse of encode_cs."""
        H = buf[:8]
        tag = H[0] | (H[3] << 8) | (H[2] << 16) | (H[5] << 24)
        self.c_tag = (self.c_tag + 1) & M32
        if self.c_tag != ((tag ^ self.cs_key) & M32):
            raise ValueError('CheckTag failed (C->S)')
        pid = ((H[1] | (H[6] << 8)) ^ self.c2_key) & 0xFFFF
        length = ((H[7] | (H[4] << 8)) ^ self.c2_key) & 0xFFFF
        body = self._xor(buf[8:8 + length], self.c4_key, self.c2_key, self.c3_key, self.c1_key)
        self._bump(False)
        return pid, body

    # ------------------------------------------------------------------
    # server -> client  (inverse of sub_C78740)
    # ------------------------------------------------------------------
    def encode_sc(self, pid, payload):
        self.s_tag = (self.s_tag + 1) & M32
        tag = (self.cs_key ^ self.s_tag) & M32
        tb = struct.pack('<I', tag)
        H = bytearray(8)
        H[3] = tb[0]; H[7] = tb[1]; H[1] = tb[2]; H[5] = tb[3]
        H[6] = (pid & 0xFF) ^ (self.s2_key & 0xFF)
        H[0] = ((pid >> 8) & 0xFF) ^ ((self.s2_key >> 8) & 0xFF)
        H[2] = (len(payload) & 0xFF) ^ (self.s2_key & 0xFF)
        H[4] = ((len(payload) >> 8) & 0xFF) ^ ((self.s2_key >> 8) & 0xFF)
        body = self._xor(payload, self.s4_key, self.s2_key, self.s3_key, self.s1_key)
        self._bump(True)
        return bytes(H) + body

    def decode_sc(self, buf):
        """client side (sub_C78740 + sub_C78660)."""
        H = buf[:8]
        length = ((H[2] | (H[4] << 8)) ^ self.s2_key) & 0xFFFF
        tag = H[3] | (H[7] << 8) | (H[1] << 16) | (H[5] << 24)
        self.s_tag = (self.s_tag + 1) & M32
        if self.s_tag != ((tag ^ self.cs_key) & M32):
            raise ValueError('CheckTag failed (S->C)')
        cmd = ((H[6] | (H[0] << 8)) ^ self.s2_key) & 0xFFFF
        body = self._xor(buf[8:8 + length], self.s4_key, self.s2_key, self.s3_key, self.s1_key)
        self._bump(True)
        return cmd, body

    # ------------------------------------------------------------------
    def _bump(self, server_direction):
        if server_direction:
            self.s1_key = (self.s1_key + self.s1_inc) & 0xFF; self.s1_inc = (self.s1_inc + 1) & 0xFF
            self.s2_key = (self.s2_key + self.s2_inc) & 0xFFFF; self.s2_inc = (self.s2_inc + 1) & 0xFFFF
            self.s3_key = (self.s3_key + self.s3_inc) & 0xFF; self.s3_inc = (self.s3_inc + 1) & 0xFF
            self.s4_key = (self.s4_key + self.s4_inc) & M32; self.s4_inc = (self.s4_inc + 1) & M32
        else:
            self.c1_key = (self.c1_key + self.c1_inc) & 0xFF; self.c1_inc = (self.c1_inc + 1) & 0xFF
            self.c2_key = (self.c2_key + self.c2_inc) & 0xFFFF; self.c2_inc = (self.c2_inc + 1) & 0xFFFF
            self.c3_key = (self.c3_key + self.c3_inc) & 0xFF; self.c3_inc = (self.c3_inc + 1) & 0xFF
            self.c4_key = (self.c4_key + self.c4_inc) & M32; self.c4_inc = (self.c4_inc + 1) & M32

    @staticmethod
    def _xor(data, k4, k2, k3, k1):
        b = bytearray(data)
        n = len(b)
        i = 0
        while n >= 8:
            for off in (0, 4):
                v = struct.unpack_from('<I', b, i + off)[0] ^ k4
                struct.pack_into('<I', b, i + off, v & M32)
            i += 8; n -= 8
        if n >= 4:
            v = struct.unpack_from('<I', b, i)[0] ^ k4
            struct.pack_into('<I', b, i, v & M32)
            i += 4; n -= 4
        if n == 3:
            v = struct.unpack_from('<H', b, i)[0] ^ k2
            struct.pack_into('<H', b, i, v & 0xFFFF)
            b[i + 2] ^= k3 & 0xFF
        elif n == 2:
            v = struct.unpack_from('<H', b, i)[0] ^ k2
            struct.pack_into('<H', b, i, v & 0xFFFF)
        elif n == 1:
            b[i] ^= k1 & 0xFF
        return bytes(b)


def handshake_payload(skey, ckey, length=16):
    """Build the payload of packet 11 (key exchange)."""
    p = bytearray(length)
    struct.pack_into('<I', p, 3, (skey & M32) ^ HS_SKEY_MASK)
    struct.pack_into('<I', p, 7, (ckey & M32) ^ HS_CKEY_MASK)
    return bytes(p)


def parse_handshake(payload):
    """Client side: recover (skey, ckey) from packet 11."""
    skey = struct.unpack_from('<I', payload, 3)[0] ^ HS_SKEY_MASK
    ckey = struct.unpack_from('<I', payload, 7)[0] ^ HS_CKEY_MASK
    return skey & M32, ckey & M32
