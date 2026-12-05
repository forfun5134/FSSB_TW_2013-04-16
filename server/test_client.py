#!/usr/bin/env python3
"""Test client that mimics FreeStyleU_DEVM.exe's handshake + login sequence,
used to validate server/emulator.py.  Not part of the emulator itself."""
import os
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from coder import Coder, parse_handshake


def recvn(s, n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise ConnectionError('closed')
        b += c
    return b


def plain_packet(pid, payload=b''):
    H = bytearray(8)
    struct.pack_into('<H', H, 4, pid)
    struct.pack_into('<H', H, 6, len(payload))
    return bytes(H) + payload


def read_sc(s, coder):
    """Read one encrypted S->C packet."""
    H = recvn(s, 8)
    length = ((H[2] | (H[4] << 8)) ^ coder.s2_key) & 0xFFFF
    rest = recvn(s, length) if length else b''
    return coder.decode_sc(H + rest)


def main(host='127.0.0.1', port=10001):
    s = socket.create_connection((host, port), timeout=5)
    coder = Coder()

    # 1. packet 10
    s.sendall(plain_packet(10))
    # 2. read packet 11
    H = recvn(s, 8)
    length = H[6] | (H[7] << 8)
    payload = recvn(s, length) if length else b''
    pid = H[4] | (H[5] << 8)
    assert pid == 11, pid
    skey, ckey = parse_handshake(payload)
    coder.init(skey, ckey)
    print(f"got keys skey={skey:#x} ckey={ckey:#x}")
    # 3. packet 12 (plaintext, m_bEncrypt still 0)
    s.sendall(plain_packet(12))
    # 4. now encrypted
    coder.m_b_encrypt = True
    coder.m_b_decrypt = True

    # --- login sequence --------------------------------------------------
    # C2S_REQ_USERCERT (1003): userid / gameid / ukey / gamekey / ip / flags
    cert = b''.join([
        b'tester'.ljust(17, b'\0'),          # szUserID[MAX_LOGINID_LENGTH+1]
        b'TESTER'.ljust(17, b'\0'),          # szGameID
        b'0123456789abcdef'.ljust(17, b'\0'),  # szUKey
        b'A187FC0631150D53',                 # szGameKey[17]
        b'127.0.0.1'.ljust(17, b'\0'),       # szIPAddress
        struct.pack('<i', 0),                # iIsPCRoom
        struct.pack('<B', 0),                # bySvrGroup
    ])
    s.sendall(coder.encode_cs(1003, cert))
    cmd, body = read_sc(s, coder)
    print(f"1004 S2C_USERCERT_RESULT len={len(body)} body={body.hex()}")
    assert cmd == 1004, cmd

    # C2S_USER_INFO_REQ (6038)
    s.sendall(coder.encode_cs(6038, struct.pack('<i', 1)))
    cmd, body = read_sc(s, coder)
    print(f"6039 S2C_USER_INFO_RES len={len(body)} body={body.hex()}")
    assert cmd == 6039, cmd

    s.close()
    print("OK")


if __name__ == '__main__':
    main(*([sys.argv[1], int(sys.argv[2])] if len(sys.argv) > 2 else []))
