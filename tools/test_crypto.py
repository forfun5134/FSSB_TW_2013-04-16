#!/usr/bin/env python3
"""Verify the crypto description in docs/protocol_overview.md.
Implements the exe's coder (sub_C73420 / sub_C73480 / sub_C78BA0 / sub_C78740)
and checks that the server-side inverse round-trips.
"""
import struct

M32 = 0xFFFFFFFF

class Coder:
    def __init__(self, skey, ckey):
        self.s1 = 1942215
        self.s3n = 25
        self.s4n = 7
        self.c_shift1, self.c_shift2, self.c_shift3 = 5, 9, 17
        self.c_shift4, self.c_shift5 = 11, 21
        self.s_shift1, self.s_shift2, self.s_shift3 = 3, 7, 2
        self.s_shift4, self.s_shift5 = 27, 5
        self.c1_inc, self.c2_inc, self.c3_inc, self.c4_inc = 5, 1, 9, 1023
        self.s1_inc, self.s2_inc, self.s3_inc, self.s4_inc = 31, 12, 3, 11
        self.gen_key(skey)
        self.gen_client_key(ckey)

    def gen_key(self, skey):
        self.s_key = skey & M32
        k = (self.s1 ^ self.s_key) & M32
        self.key = ((k >> self.s4n) | (k << self.s3n)) & M32

    def gen_client_key(self, ckey):
        self.c_key = ckey & M32
        self.cs_key = (self.c_key ^ self.s_key) & M32
        self.c_tag = (self.cs_key ^ 0xAAAAAAAA) & M32
        self.s_tag = (self.cs_key ^ 0x55555555) & M32
        self.c1_key = (self.c_tag >> self.c_shift1) & 0xFF
        self.c2_key = (self.c_tag >> self.c_shift2) & 0xFFFF
        self.c3_key = (self.c_tag >> self.c_shift3) & 0xFF
        self.c4_key = ((self.c_tag << self.c_shift4) | (self.c_key >> self.c_shift5)) & M32
        self.s1_key = (self.s_tag >> self.s_shift1) & 0xFF
        self.s2_key = (self.s_tag >> self.s_shift2) & 0xFFFF
        self.s3_key = (self.s_tag >> self.s_shift3) & 0xFF
        self.s4_key = ((self.s_tag << self.s_shift4) | (self.s_key >> self.s_shift5)) & M32
        self.s_tag = self.cs_key & 0xFFF
        self.c_tag = (self.s_tag ^ 0x0CCC) & M32

    # ---- client send (sub_C78BA0) ----
    def encode_cs(self, pid, payload):
        self.c_tag = (self.c_tag + 1) & M32
        tag = (self.cs_key ^ self.c_tag) & M32
        tb = struct.pack('<I', tag)
        pidb = (pid ^ self.c2_key) & 0xFFFF
        lenb = (len(payload) ^ self.c2_key) & 0xFFFF
        p = struct.pack('<H', pidb)
        l = struct.pack('<H', lenb)
        H = bytearray(8)
        H[0] = tb[0]; H[1] = p[0]; H[2] = tb[2]; H[3] = tb[1]
        H[4] = l[1];  H[5] = tb[3]; H[6] = p[1];  H[7] = l[0]
        body = self._xor(payload, self.c4_key, self.c2_key, self.c3_key, self.c1_key)
        self.c1_key = (self.c1_key + self.c1_inc) & 0xFF; self.c1_inc = (self.c1_inc + 1) & 0xFF
        self.c2_key = (self.c2_key + self.c2_inc) & 0xFFFF; self.c2_inc = (self.c2_inc + 1) & 0xFFFF
        self.c3_key = (self.c3_key + self.c3_inc) & 0xFF; self.c3_inc = (self.c3_inc + 1) & 0xFF
        self.c4_key = (self.c4_key + self.c4_inc) & M32; self.c4_inc = (self.c4_inc + 1) & M32
        return bytes(H) + body

    # ---- client recv (sub_C78740) ----
    def decode_sc(self, buf):
        H = buf[:8]
        length = ((H[2] | (H[4] << 8)) ^ self.s2_key) & 0xFFFF
        tag = H[3] | (H[7] << 8) | (H[1] << 16) | (H[5] << 24)
        self.s_tag = (self.s_tag + 1) & M32
        if self.s_tag != ((tag ^ self.cs_key) & M32):
            raise ValueError('CheckTag failed')
        cmd = ((H[6] | (H[0] << 8)) ^ self.s2_key) & 0xFFFF
        body = self._xor(buf[8:8+length], self.s4_key, self.s2_key, self.s3_key, self.s1_key)
        self.s1_key = (self.s1_key + self.s1_inc) & 0xFF; self.s1_inc = (self.s1_inc + 1) & 0xFF
        self.s2_key = (self.s2_key + self.s2_inc) & 0xFFFF; self.s2_inc = (self.s2_inc + 1) & 0xFFFF
        self.s3_key = (self.s3_key + self.s3_inc) & 0xFF; self.s3_inc = (self.s3_inc + 1) & 0xFF
        self.s4_key = (self.s4_key + self.s4_inc) & M32; self.s4_inc = (self.s4_inc + 1) & M32
        return cmd, body

    # ---- server side (inverse of the above) ----
    def decode_cs(self, buf):
        H = buf[:8]
        tag = H[0] | (H[3] << 8) | (H[2] << 16) | (H[5] << 24)
        self.c_tag = (self.c_tag + 1) & M32
        if self.c_tag != ((tag ^ self.cs_key) & M32):
            raise ValueError('server CheckTag failed')
        pid = ((H[1] | (H[6] << 8)) ^ self.c2_key) & 0xFFFF
        length = ((H[7] | (H[4] << 8)) ^ self.c2_key) & 0xFFFF
        body = self._xor(buf[8:8+length], self.c4_key, self.c2_key, self.c3_key, self.c1_key)
        self.c1_key = (self.c1_key + self.c1_inc) & 0xFF; self.c1_inc = (self.c1_inc + 1) & 0xFF
        self.c2_key = (self.c2_key + self.c2_inc) & 0xFFFF; self.c2_inc = (self.c2_inc + 1) & 0xFFFF
        self.c3_key = (self.c3_key + self.c3_inc) & 0xFF; self.c3_inc = (self.c3_inc + 1) & 0xFF
        self.c4_key = (self.c4_key + self.c4_inc) & M32; self.c4_inc = (self.c4_inc + 1) & M32
        return pid, body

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
        self.s1_key = (self.s1_key + self.s1_inc) & 0xFF; self.s1_inc = (self.s1_inc + 1) & 0xFF
        self.s2_key = (self.s2_key + self.s2_inc) & 0xFFFF; self.s2_inc = (self.s2_inc + 1) & 0xFFFF
        self.s3_key = (self.s3_key + self.s3_inc) & 0xFF; self.s3_inc = (self.s3_inc + 1) & 0xFF
        self.s4_key = (self.s4_key + self.s4_inc) & M32; self.s4_inc = (self.s4_inc + 1) & M32
        return bytes(H) + body

    @staticmethod
    def _xor(data, k4, k2, k3, k1):
        b = bytearray(data)
        n = len(b)
        i = 0
        while n >= 8:
            v = struct.unpack_from('<I', b, i)[0] ^ k4
            struct.pack_into('<I', b, i, v & M32)
            v = struct.unpack_from('<I', b, i+4)[0] ^ k4
            struct.pack_into('<I', b, i+4, v & M32)
            i += 8; n -= 8
        if n >= 4:
            v = struct.unpack_from('<I', b, i)[0] ^ k4
            struct.pack_into('<I', b, i, v & M32)
            i += 4; n -= 4
        if n == 3:
            v = struct.unpack_from('<H', b, i)[0] ^ k2
            struct.pack_into('<H', b, i, v & 0xFFFF)
            b[i+2] ^= k3 & 0xFF
        elif n == 2:
            v = struct.unpack_from('<H', b, i)[0] ^ k2
            struct.pack_into('<H', b, i, v & 0xFFFF)
        elif n == 1:
            b[i] ^= k1 & 0xFF
        return bytes(b)


def main():
    import os
    for n in (0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 100):
        payload = os.urandom(n)
        skey = 0x12345678
        ckey = 0x9ABCDEF0
        cli = Coder(skey, ckey)
        srv = Coder(skey, ckey)
        # C->S
        wire = cli.encode_cs(7014, payload)
        pid, body = srv.decode_cs(wire)
        assert pid == 7014 and body == payload, (n, pid, body)
        # S->C
        wire2 = srv.encode_sc(7001, payload)
        cmd, body2 = cli.decode_sc(wire2)
        assert cmd == 7001 and body2 == payload, (n, cmd, body2)
        print(f"len {n:3d}: C->S ok, S->C ok")
    print("ALL ROUNDTRIPS OK")

if __name__ == '__main__':
    main()
