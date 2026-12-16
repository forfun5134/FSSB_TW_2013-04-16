#!/usr/bin/env python3
"""Generate known-answer vectors for the CTCPPacketCoder (docs/02 §3-§4).

Independent Python implementation used to cross-validate the TypeScript port
in server/src/net/coder.ts.  Prints JSON fixtures.
"""
import json

M8, M16, M32 = 0xFF, 0xFFFF, 0xFFFFFFFF


def u32(x):
    return x & M32


class EncodeState:  # client ENCODE (docs/02 §4.1) — server decodes this
    def __init__(self, skey, ckey):
        K = u32(skey ^ ckey)
        V = u32(K ^ 0xAAAAAAAA)
        self.K = K
        self.counter = u32((K & 0xFFF) ^ 0xCCC)
        self.k92 = (V >> 5) & M8
        self.k94 = (V >> 9) & M16
        self.k100 = (V >> 17) & M8
        self.k104 = u32(((ckey >> 21) | (V << 11)) & M32)
        self.s248, self.s250, self.s252, self.s264 = 5, 1, 9, 1023

    def protect(self, op, payload: bytes) -> bytes:
        n = len(payload)
        self.counter = u32(self.counter + 1)
        tag = u32(self.K ^ self.counter)
        op ^= self.k94
        ln = (n ^ self.k94) & M16
        h = bytearray(8)
        h[0] = tag & M8
        h[1] = op & M8
        h[2] = (tag >> 16) & M8
        h[3] = (tag >> 8) & M8
        h[4] = ln & M8
        h[5] = (tag >> 24) & M8
        h[6] = (op >> 8) & M8
        h[7] = (ln >> 8) & M8
        body = bytearray(payload)
        i = 0
        while i + 8 <= n:
            w = int.from_bytes(body[i:i + 4], "little")
            w2 = int.from_bytes(body[i + 4:i + 8], "little")
            body[i:i + 4] = u32(w ^ self.k104).to_bytes(4, "little")
            body[i + 4:i + 8] = u32(w2 ^ self.k104).to_bytes(4, "little")
            i += 8
        r = n - i
        if r == 1:
            body[i] ^= self.k92 & M8
        elif r == 2:
            w = int.from_bytes(body[i:i + 2], "little")
            body[i:i + 2] = (w ^ self.k94).to_bytes(2, "little")
        elif r == 3:
            w = int.from_bytes(body[i:i + 2], "little")
            body[i:i + 2] = (w ^ self.k94).to_bytes(2, "little")
            body[i + 2] ^= self.k100 & M8
        self.k92 = (self.k92 + self.s248) & M8
        self.s248 = (self.s248 + 1) & M8
        self.k94 = (self.k94 + self.s250) & M16
        self.s250 = (self.s250 + 1) & M16
        self.k100 = (self.k100 + self.s252) & M8
        self.s252 = (self.s252 + 1) & M8
        self.k104 = u32(self.k104 + self.s264)
        self.s264 = u32(self.s264 + 1)
        return bytes(h) + bytes(body)


class DecodeState:  # client DECODE (docs/02 §4.2) — server encodes this
    def __init__(self, skey, ckey):
        K = u32(skey ^ ckey)
        W = u32(K ^ 0x55555555)
        self.K = K
        self.counter = u32(K & 0xFFF)
        self.k116 = (W >> 3) & M8
        self.k118 = (W >> 7) & M16
        self.k120 = (W >> 2) & M8
        self.k132 = u32(((skey >> 5) | (W << 27)) & M32)
        self.s268, self.s270, self.s276, self.s280 = 31, 12, 3, 11

    def protect(self, op, payload: bytes) -> bytes:
        n = len(payload)
        self.counter = u32(self.counter + 1)
        tag = u32(self.K ^ self.counter)
        h = bytearray(8)
        ox = op ^ self.k118
        lx = (n ^ self.k118) & M16
        h[0] = (ox >> 8) & M8
        h[1] = (tag >> 16) & M8
        h[2] = lx & M8
        h[3] = tag & M8
        h[4] = (lx >> 8) & M8
        h[5] = (tag >> 24) & M8
        h[6] = ox & M8
        h[7] = (tag >> 8) & M8
        body = bytearray(payload)
        i = 0
        while i + 8 <= n:
            w = int.from_bytes(body[i:i + 4], "little")
            w2 = int.from_bytes(body[i + 4:i + 8], "little")
            body[i:i + 4] = u32(w ^ self.k132).to_bytes(4, "little")
            body[i + 4:i + 8] = u32(w2 ^ self.k132).to_bytes(4, "little")
            i += 8
        r = n - i
        if r == 1:
            body[i] ^= self.k116 & M8
        elif r == 2:
            w = int.from_bytes(body[i:i + 2], "little")
            body[i:i + 2] = (w ^ self.k118).to_bytes(2, "little")
        elif r == 3:
            w = int.from_bytes(body[i:i + 2], "little")
            body[i:i + 2] = (w ^ self.k118).to_bytes(2, "little")
            body[i + 2] ^= self.k120 & M8
        self.k116 = (self.k116 + self.s268) & M8
        self.s268 = (self.s268 + 1) & M8
        self.k118 = (self.k118 + self.s270) & M16
        self.s270 = (self.s270 + 1) & M16
        self.k120 = (self.k120 + self.s276) & M8
        self.s276 = (self.s276 + 1) & M8
        self.k132 = u32(self.k132 + self.s280)
        self.s280 = u32(self.s280 + 1)
        return bytes(h) + bytes(body)


def main():
    skey, ckey = 0x12345678, 0x9ABCDEF0
    K = u32(skey ^ ckey)

    # fixture A: client-encode wire bytes (server must decode these)
    enc = EncodeState(skey, ckey)
    frames_a = []
    for op, plen in ((15001, 197), (20000, 0), (3407, 4)):
        payload = bytes((i * 7 + 3) & M8 for i in range(plen))
        wire = enc.protect(op, payload)
        frames_a.append({
            "op": op,
            "payload": payload.hex(),
            "wire": wire.hex(),
        })

    # fixture B: server-encode (= client-decode algorithm) wire bytes
    dec = DecodeState(skey, ckey)
    frames_b = []
    for op, plen in ((1501, 8), (20000, 160), (3408, 12)):
        payload = bytes((i * 11 + 5) & M8 for i in range(plen))
        wire = dec.protect(op, payload)
        frames_b.append({
            "op": op,
            "payload": payload.hex(),
            "wire": wire.hex(),
        })

    # init-state snapshot (docs/02 §3)
    e0 = EncodeState(skey, ckey)
    d0 = DecodeState(skey, ckey)
    init = {
        "K": K,
        "enc_counter": e0.counter, "k92": e0.k92, "k94": e0.k94,
        "k100": e0.k100, "k104": e0.k104,
        "s248": e0.s248, "s250": e0.s250, "s252": e0.s252, "s264": e0.s264,
        "dec_counter": d0.counter, "k116": d0.k116, "k118": d0.k118,
        "k120": d0.k120, "k132": d0.k132,
        "s268": d0.s268, "s270": d0.s270, "s276": d0.s276, "s280": d0.s280,
    }
    print(json.dumps({"skey": skey, "ckey": ckey, "init": init,
                      "client_encode": frames_a, "server_encode": frames_b},
                     indent=1))


if __name__ == "__main__":
    main()
