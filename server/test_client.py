#!/usr/bin/env python3
"""Test client that mimics FreeStyleU_DEVM.exe's handshake + login sequence,
used to validate server/emulator.py.  Not part of the emulator itself.

Walks the whole documented flow:
    10 -> 11 -> 12           handshake
    1003 -> 1004             user cert
    6010 -> 6009             select channel
    6012 -> 6011             select avatar
    3001 -> 3002 (OP0/OP1/OP4)
    3005 -> 3006             create room
    3001 -> 3002             room list again (now 1 room)
    3007 -> 3008             join room
    6038 -> 6039             user info
"""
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


def expect(s, coder, pid, what):
    cmd, body = read_sc(s, coder)
    status = 'OK' if cmd == pid else f'FAIL (got {cmd})'
    print(f"  {what}: {cmd} len={len(body)} {status}")
    assert cmd == pid, f"expected {pid}, got {cmd}"
    return body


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

    # --- 1003 C2S_REQ_USERCERT ------------------------------------------
    cert = b''.join([
        b'tester'.ljust(17, b'\0'),            # szUserID
        b'TESTER'.ljust(17, b'\0'),            # szGameID
        b'0123456789abcdef'.ljust(17, b'\0'),  # szUKey
        b'A187FC0631150D53',                   # szGameKey[17]
        b'127.0.0.1'.ljust(17, b'\0'),         # szIPAddress
        struct.pack('<i', 0),                  # iIsPCRoom
        struct.pack('<B', 0),                  # bySvrGroup
    ])
    s.sendall(coder.encode_cs(1003, cert))
    body = expect(s, coder, 1004, '1003 -> 1004 S2C_USERCERT_RESULT')
    print(f"    iErrorCode={struct.unpack_from('<i', body, 0)[0]}")

    # --- 6008 game server list ------------------------------------------
    s.sendall(coder.encode_cs(6008, struct.pack('<i', 0)))
    body = expect(s, coder, 6007, '6008 -> 6007 S2C_FS_GAMESVR_LIST_RES')
    iCode, iNum = struct.unpack_from('<ii', body, 0)
    print(f"    iCode={iCode} iNum={iNum}")
    off = 8
    for _ in range(iNum):
        pid_, = struct.unpack_from('<i', body, off)
        name_ = body[off + 4:off + 45].split(b'\0')[0].decode()
        cur, mx, lmin, lmax = struct.unpack_from('<iiii', body, off + 45)
        print(f"    channel {pid_} {name_!r} {cur}/{mx} lv{lmin}-{lmax}")
        off += 78

    # --- 6010 select channel --------------------------------------------
    s.sendall(coder.encode_cs(6010, struct.pack('<i', 1)))
    body = expect(s, coder, 6009, '6010 -> 6009 S2C_FS_GAMESVR_SELECT_RES')
    gameid = body[4:19].split(b'\0')[0].decode()
    ip = body[19:35].split(b'\0')[0].decode()
    port = struct.unpack_from('<i', body, 35)[0]
    print(f"    gameid={gameid!r} ip={ip!r} port={port}")

    # --- 6012 select avatar ---------------------------------------------
    s.sendall(coder.encode_cs(6012, struct.pack('<i', 1)))
    body = expect(s, coder, 6011, '6012 -> 6011 S2C_FS_AVATAR_SELECT_RES')
    print(f"    iCode={struct.unpack_from('<i', body, 0)[0]} "
          f"iIsChar={struct.unpack_from('<i', body, 4)[0]} "
          f"iCharacterType={struct.unpack_from('<i', body, 4+4+4+4+4+15+4*6)[0]}")

    # --- 3001 room list (empty) -----------------------------------------
    s.sendall(coder.encode_cs(3001, struct.pack('<iiii', 0, 0, 0, 1)))
    ops = []
    while True:
        cmd, body = read_sc(s, coder)
        assert cmd == 3002, cmd
        iRoomType, iCode = struct.unpack_from('<ii', body, 0)
        ops.append(iCode)
        if iCode == 4:
            break
    print(f"  3001 -> 3002 OP sequence: {ops} OK")

    # --- 3005 create room -----------------------------------------------
    room = b''.join([
        struct.pack('<i', 0),                              # iRoomType
        b'Test Room'.ljust(33, b'\0'),                     # szName
        b''.ljust(17, b'\0'),                              # szPass
        struct.pack('<i', 8),                              # uMaxUser
        struct.pack('<i', 1),                              # iRoomLv
    ])
    s.sendall(coder.encode_cs(3005, room))
    body = expect(s, coder, 3006, '3005 -> 3006 S2C_CREATE_ROOM_RESULT')
    print(f"    iResult={struct.unpack_from('<i', body, 0)[0]} "
          f"iErrorCode={struct.unpack_from('<i', body, 4)[0]}")

    # --- 3001 room list (1 room) ----------------------------------------
    s.sendall(coder.encode_cs(3001, struct.pack('<iiii', 0, 0, 0, 1)))
    ops = []
    while True:
        cmd, body = read_sc(s, coder)
        assert cmd == 3002, cmd
        iRoomType, iCode = struct.unpack_from('<ii', body, 0)
        ops.append(iCode)
        if iCode == 1:
            name = body[12:12 + 33].split(b'\0')[0].decode()
            print(f"    room name={name!r}")
        if iCode == 4:
            break
    print(f"  3001 -> 3002 OP sequence: {ops} OK")

    # --- 3007 join room --------------------------------------------------
    s.sendall(coder.encode_cs(3007, struct.pack('<iiiii', 0, 0, 1000, 0, 0)))
    body = expect(s, coder, 3008, '3007 -> 3008 S2C_JOIN_ROOM_RESULT')
    print(f"    iMode={struct.unpack_from('<i', body, 0)[0]} "
          f"iResult={struct.unpack_from('<i', body, 4)[0]}")

    # --- 6038 user info --------------------------------------------------
    info = b''.join([struct.pack('<h', 0), b'TESTER'.ljust(15, b'\0'), b'\0'])
    s.sendall(coder.encode_cs(6038, info))
    body = expect(s, coder, 6039, '6038 -> 6039 S2C_USER_INFO_RES')
    print(f"    btOk={body[0]}")

    s.close()
    print("OK")


if __name__ == '__main__':
    main(*([sys.argv[1], int(sys.argv[2])] if len(sys.argv) > 2 else []))
