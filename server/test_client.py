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
    # Official `Process_FSLCreateRoom` tail: SendUniformInfo(0) -> 6087 iEnable = 0
    body = expect(s, coder, 6087, '3005 -> 6087 S2C_UNIFORM_ENABLE')
    assert struct.unpack_from('<i', body, 0)[0] == 0, body
    print("    6087 iEnable=0 OK (SendUniformInfo(0) on room entry)")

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
    # Process_FSLEnterRoom also runs SendUniformInfo(0) -> 6087 iEnable = 0.
    body = expect(s, coder, 6087, '3007 -> 6087 S2C_UNIFORM_ENABLE')
    assert struct.unpack_from('<i', body, 0)[0] == 0, body

    # --- 6038 user info --------------------------------------------------
    info = b''.join([struct.pack('<h', 0), b'TESTER'.ljust(15, b'\0'), b'\0'])
    s.sendall(coder.encode_cs(6038, info))
    body = expect(s, coder, 6039, '6038 -> 6039 S2C_USER_INFO_RES')
    print(f"    btOk={body[0]}")

    # === in-room layer (docs/room_layer.md) =============================
    # --- 6018 -> 6017 OP0/OP1/OP4 ---------------------------------------
    s.sendall(coder.encode_cs(6018, b''))
    ops = []
    while True:
        cmd, body = read_sc(s, coder)
        assert cmd == 6017, cmd
        op, team = struct.unpack_from('<ii', body, 0)
        ops.append(op)
        if op == 1:
            gid = body[8:23].split(b'\0')[0].decode()
            print(f"    6017 OP1 team={team} gameid={gid!r} "
                  f"record={len(body) - 8}B")
        if op == 4:
            break
    print(f"  6018 -> 6017 OP sequence: {ops} OK")

    # --- 6020 -> 6017 ---------------------------------------------------
    s.sendall(coder.encode_cs(6020, struct.pack('<i', 1)))
    ops = []
    while True:
        cmd, body = read_sc(s, coder)
        assert cmd == 6017, cmd
        op, _team = struct.unpack_from('<ii', body, 0)
        ops.append(op)
        if op == 4:
            break
    print(f"  6020 -> 6017 OP sequence: {ops} OK")

    # --- 6022 -> 6023 (+ 6083) ------------------------------------------
    # The chief readying up in a room where everyone is present is exactly what
    # starts the match handshake, so 6083 follows here and the rest of the
    # chain continues at the "match start" block below.
    s.sendall(coder.encode_cs(6022, struct.pack('<i', 1)))
    body = expect(s, coder, 6023, '6022 -> 6023 S2C_READY_RES')
    print(f"    iErrorCode={struct.unpack_from('<i', body, 0)[0]}")
    body = expect(s, coder, 6083, '6022 -> 6083 S2C_TCP_CONNECT_READY_REQ')
    print(f"    iType={struct.unpack_from('<i', body, 0)[0]}")

    # --- 6032 -> 6033 ---------------------------------------------------
    s.sendall(coder.encode_cs(6032, struct.pack('<iiii', 1, 0, 2, 30)))
    body = expect(s, coder, 6033, '6032 -> 6033 S2C_CHANGE_GAME_MODE_RES')
    print(f"    iCode={struct.unpack_from('<i', body, 0)[0]} "
          f"iGameMode={struct.unpack_from('<i', body, 4)[0]} "
          f"iParamNum={struct.unpack_from('<i', body, 8)[0]}")

    # --- 6034 -> 4010 + 6041 -------------------------------------------
    s.sendall(coder.encode_cs(6034, b''))
    body = expect(s, coder, 4010, '6034 -> 4010 S2C_ROOM_INFO_IN_ROOM')
    print(f"    name={body[4:37].split(chr(0).encode())[0].decode()!r} "
          f"len={len(body)}")
    body = expect(s, coder, 6041, '6034 -> 6041 S2C_CHANGE_COURT_RES')
    print(f"    iCourtIdx={struct.unpack_from('<i', body, 0)[0]}")

    # --- 6040 -> 6041 ---------------------------------------------------
    s.sendall(coder.encode_cs(6040, struct.pack('<i', 1)))
    body = expect(s, coder, 6041, '6040 -> 6041 S2C_CHANGE_COURT_RES')
    print(f"    iCourtIdx={struct.unpack_from('<i', body, 0)[0]}")

    # --- 6044 -> 6045 ---------------------------------------------------
    s.sendall(coder.encode_cs(6044, struct.pack('<ii', 0, 1000)))
    body = expect(s, coder, 6045, '6044 -> 6045 S2C_ROOM_MEMBER_RES')
    iMode, iRoomID, iCount = struct.unpack_from('<iii', body, 0)
    print(f"    iMode={iMode} iRoomID={iRoomID} iCount={iCount}")

    # --- 6046 -> 6047 ---------------------------------------------------
    # 6046 has no payload; 6047 carries the requester's team index and is
    # broadcast, and `SetPause` only acts while the room is in the countdown.
    s.sendall(coder.encode_cs(6046, b''))
    body = expect(s, coder, 6047, '6046 -> 6047 S2C_GAMESTART_PAUSE_RES')
    print(f"    iTeam={struct.unpack_from('<i', body, 0)[0]}")

    # --- 6048 -> 6050 ---------------------------------------------------
    # 6049 is the server's *request* for the four address pairs; once every
    # seated player has answered, 6050 goes out with one record per player
    # (gid + 4 × (IP[16], port)).
    ipaddr = b'\0' * 16
    s.sendall(coder.encode_cs(6048, ipaddr + struct.pack('<H', 1)
                              + ipaddr + struct.pack('<H', 2)
                              + ipaddr + struct.pack('<H', 3)
                              + ipaddr + struct.pack('<H', 4)))
    # 6050 is gated by `AllUsersCheck(USER_CHECK_IP)` (`CFSGameRoom.cpp:3095`),
    # so a 2-seat room where only this client reported gets 6049 alone.
    body = expect(s, coder, 6049, '6048 -> 6049 S2C_USER_IPADDRESS_REQ')
    iNetworkCode = struct.unpack_from('<i', body, 0)[0]
    print(f"    iNetworkCode={iNetworkCode} len={len(body)}")

    # --- 8100 -> 8101, 8102 -> 8103, 8104 -> 8105 ------------------------
    # The TW "duplicate character name" flow.  8100 is *empty* (the exe calls
    # sub_C6E600(8100, 0, buf)); 8102/8104 take `int slot + char id[15]` = 19 B
    # on the wire (21 in the header's counting, which pads to 15+1 twice).
    s.sendall(coder.encode_cs(8100, b''))
    body = expect(s, coder, 8101, '8100 -> 8101 S2C_GET_DUPLICATION_GAMEID_RES')
    found, camp = body[0], body[1]
    slot = struct.unpack_from('<i', body, 2)[0]
    gid = body[6:21].split(b'\0')[0].decode()
    lv, pos = struct.unpack_from('<ii', body, 21)
    print(f"    found={found} camp={camp} slot={slot} gid={gid!r} lv={lv} pos={pos}")

    s.sendall(coder.encode_cs(8102, struct.pack('<i', 0) + b'NEWCH'.ljust(15, b'\0')))
    body = expect(s, coder, 8103, '8102 -> 8103 S2C_CHECK_DUPLICATION_GAMEID_RES')
    print(f"    iResult={struct.unpack_from('<i', body, 0)[0]}")

    s.sendall(coder.encode_cs(8104, struct.pack('<i', 0) + b'NEWCH'.ljust(15, b'\0')))
    body = expect(s, coder, 8105, '8104 -> 8105 S2C_SET_DUPLICATION_GAMEID_RES')
    print(f"    iResult={struct.unpack_from('<i', body, 0)[0]}")

    # --- 6042 / 6320: read-only, no reply ---------------------------------
    # 6042 is a network-quality sample and 6320 is forwarded to the
    # CentreServer; neither ever answers on the game socket.  Send them and
    # verify the next real request still gets its own answer (i.e. the server
    # consumed the frames without desyncing).
    s.sendall(coder.encode_cs(6042, struct.pack('<iif', 0, 12, 60.0) + b'\0' * 17))
    s.sendall(coder.encode_cs(6320, struct.pack('<h', 4) + 'hey'.encode().ljust(128, b'\0')))

    # --- 6053 -> 6054 ---------------------------------------------------
    s.sendall(coder.encode_cs(6053, b'pw1234'.ljust(17, b'\0')))
    body = expect(s, coder, 6054, '6053 -> 6054 S2C_CHANGE_ROOM_PASS_RES')
    print(f"    szPass={body[0:17].split(chr(0).encode())[0].decode()!r}")

    # --- 6055 -> 6056 ---------------------------------------------------
    s.sendall(coder.encode_cs(6055, struct.pack('<hh', 1, 2)))
    body = expect(s, coder, 6056, '6055 -> 6056 S2C_CHANGE_POSITION_RES')
    print(f"    sSlotNum={struct.unpack_from('<h', body, 0)[0]} "
          f"sPos={struct.unpack_from('<h', body, 2)[0]}")

    # --- 6058 (x2) -> 6059 + 6060 ---------------------------------------
    # SendStartHalfTime stages per team: 1st request -> 6059 (BYTE bStatus),
    # 2nd request -> empty 6060.  The chief is the only one who may drive it.
    s.sendall(coder.encode_cs(6058, b''))
    body = expect(s, coder, 6059, '6058 -> 6059 S2C_GAME_START_HALFTIME_RES')
    print(f"    bStatus={body[0]}")
    s.sendall(coder.encode_cs(6058, b''))
    body = expect(s, coder, 6060, '6058 -> 6060 HALFTIME_NOW_RES')
    print(f"    len={len(body)}")
    # 3rd request: both teams are already at stage 2 -> silently ignored
    s.sendall(coder.encode_cs(6058, b''))
    s.settimeout(0.6)
    try:
        extra = s.recv(4096)
        raise AssertionError(f'unexpected reply after 3rd 6058: {extra!r}')
    except socket.timeout:
        print("  6058 (3rd) -> no answer OK")
    finally:
        s.settimeout(5)

    # === match start (docs/game_layer.md §6) ============================
    # official chain: chief SetReady -> 6083 -> client 6084 iType 0 -> 6083
    #   iType 1 -> client 6084 iType 1 -> ReadyHost -> 6030 -> 6031 ->
    #   GameStartReady -> 6025 -> 6024 -> GameStart
    #
    # `SetReady` also needs a full room (`AllUsersCheck(USER_CHECK_START)`).
    # The 8-slot room above has one seat, so switch to a 1:1 room first; the
    # chief (this connection) then readies up and the chain starts.
    # --- create a 1:1 room and join it ----------------------------------
    room = b''.join([
        struct.pack('<i', 0),                              # iRoomType
        b'Match'.ljust(33, b'\0'),                         # szName
        b''.ljust(17, b'\0'),                              # szPass
        struct.pack('<i', 2),                              # uMaxUser = 1v1
        struct.pack('<i', 1),                              # iRoomLv
    ])
    s.sendall(coder.encode_cs(3005, room))
    body = expect(s, coder, 3006, '3005 -> 3006 S2C_CREATE_ROOM_RESULT')
    print(f"    iResult={struct.unpack_from('<i', body, 0)[0]} "
          f"(1:1 room)")
    body = expect(s, coder, 6087, '3005 -> 6087 S2C_UNIFORM_ENABLE')
    assert struct.unpack_from('<i', body, 0)[0] == 0, body

    # The 6022 above already drove the room into `netcheck`, so the rest of the
    # chain (6084 -> 6030 -> 6031 -> 6025 -> 6024) follows directly.
    # --- 6084 iType 0 -> 6083 iType 1 -----------------------------------
    s.sendall(coder.encode_cs(6084, struct.pack('<i', 0)))
    body = expect(s, coder, 6083, '6084 -> 6083 S2C_TCP_CONNECT_READY_REQ')
    print(f"    iType={struct.unpack_from('<i', body, 0)[0]} "
          f"ip={body[4:20].split(chr(0).encode())[0].decode()!r}")

    # --- 6084 iType 1 (socket up) -> 6030 -------------------------------
    s.sendall(coder.encode_cs(6084, struct.pack('<i', 1)))
    body = expect(s, coder, 6030, '6084 -> 6030 S2C_INITIALGAME_REQ')
    iCount = struct.unpack_from('<i', body, 0)[0]
    print(f"    iCount={iCount} record={113}B total={len(body)}")
    print(f"    iID={struct.unpack_from('<i', body, 4 + 17)[0]} "
          f"iTeamIdx={struct.unpack_from('<i', body, 4 + 21)[0]}")

    # --- 6052 -> 6025 (iErrorCode = -1) ----------------------------------
    # The room is in `load` right now (6030 arrived, 6031 has not).  A failed
    # load screen reports 6052 and the room rolls back to wait with -1.
    s.sendall(coder.encode_cs(6052, b''))
    body = expect(s, coder, 6025, '6052 -> 6025 S2C_GAMESTART_RES (fail)')
    print(f"    fail iErrorCode={struct.unpack_from('<i', body, 0)[0]} len={len(body)}")

    # --- 6031 -> 6025 ---------------------------------------------------
    s.sendall(coder.encode_cs(6031, struct.pack('<i', 1)))
    body = expect(s, coder, 6025, '6031 -> 6025 S2C_GAMESTART_RES')
    print(f"    iErrorCode={struct.unpack_from('<i', body, 0)[0]} "
          f"ip={body[4:20].split(chr(0).encode())[0].decode()!r} "
          f"port={struct.unpack_from('<H', body, 20)[0]} "
          f"opt={struct.unpack_from('<i', body, 22)[0]}")

    # --- 6024 (playground loaded) ---------------------------------------
    s.sendall(coder.encode_cs(6024, b''))

    # --- 6028 -> 6029 (+ 7043 every third improvement) -------------------
    # `CheckThumbnailRecord` gates on THUMBNAIL_MIN_POINT3 (9) first, so the
    # first two 3-pointers are dropped outright; from 9 points on every new
    # maximum bumps m_iThumbnailTurn, and only a multiple of 3 broadcasts.
    # Five baskets therefore produce 5 x 6029 and exactly one 7043.
    for _ in range(5):
        s.sendall(coder.encode_cs(6028, struct.pack('<iii', 1, 3, 0)))
    got = {}
    for _ in range(6):
        pid, body = read_sc(s, coder)
        got[pid] = got.get(pid, 0) + 1
        if pid == 7043:
            gid = body[0:15].split(b'\0')[0].decode()
            lv, pos, cat, val = struct.unpack_from('<iiii', body, 15)
            print(f"    7043 szGameID={gid!r} lv={lv} pos={pos} cat={cat} val={val}")
    assert got.get(6029) == 5, f'expected 5 x 6029, got {got}'
    assert got.get(7043) == 1, f'expected 1 x 7043, got {got}'

    # === in-room item page (docs/room_layer.md §7) =====================
    # --- 6063 -> 6064 ---------------------------------------------------
    s.sendall(coder.encode_cs(6063, b''))
    body = expect(s, coder, 6064, '6063 -> 6064 S2C_EXIT_ITEMPAGE_RES')
    print(f"    iSuccess={struct.unpack_from('<i', body, 0)[0]}")

    # --- 6065 -> 6066 ---------------------------------------------------
    s.sendall(coder.encode_cs(6065, struct.pack('<iii', 0, 1, 0)))
    body = expect(s, coder, 6066, '6065 -> 6066 S2C_USERITEM_LIST_RES')
    print(f"    iItemKind={struct.unpack_from('<i', body, 0)[0]} "
          f"iPage={struct.unpack_from('<i', body, 4)[0]} "
          f"iItemNum={struct.unpack_from('<i', body, 8)[0]}")

    # --- 6067 -> 6068 ---------------------------------------------------
    s.sendall(coder.encode_cs(6067, struct.pack('<iii', 0, 0, 1)))
    body = expect(s, coder, 6068, '6067 -> 6068 S2C_SHOPITEM_LIST_RES')
    print(f"    iSex={struct.unpack_from('<i', body, 0)[0]} "
          f"iItemKind={struct.unpack_from('<i', body, 4)[0]} "
          f"iPage={struct.unpack_from('<i', body, 8)[0]} "
          f"iItemNum={struct.unpack_from('<i', body, 12)[0]}")

    # --- 6069 -> 6070 ---------------------------------------------------
    s.sendall(coder.encode_cs(6069, struct.pack('<iii', 1, 0, 5)))
    body = expect(s, coder, 6070, '6069 -> 6070 S2C_ITEM_SELECT_RES')
    print(f"    iOpCode={struct.unpack_from('<i', body, 0)[0]} "
          f"iSuccess={struct.unpack_from('<i', body, 4)[0]}")

    # === pre-game 6083-6090 (docs/room_layer.md §7) ===================
    # 6083 is S->C only (`S2C_TCP_CONNECT_READY_REQ`), and it is part of the
    # match-start handshake exercised above: C2S_CHECK_ALIVE_REQ is 6084's
    # sibling 6083 on the server side, but the TW client never sends 6083.

    # --- 6089 -----------------------------------------------------------
    # SendUniformInfo(1, iType) answers *only* 6090, and only when the club
    # uniform flag flips.  6087 (iEnable) belongs to mode 0 (room entry), it is
    # never a reply to 6089.  No club uniform -> both iType values are silent.
    for iType in (0, 1):
        s.sendall(coder.encode_cs(6089, struct.pack('<i', iType)))
        s.settimeout(0.6)
        try:
            extra = s.recv(4096)
            raise AssertionError(f'unexpected reply to 6089 ({iType}): {extra!r}')
        except socket.timeout:
            print(f"  6089 type={iType} -> no answer OK (no club uniform)")
        finally:
            s.settimeout(5)

    # --- 6085 -----------------------------------------------------------
    # 6085 GameStartOK itself has no answer; 6086 needs FiveWinBonusMode,
    # which GameStartOK only rolls for rooms with >= 6 players.
    s.sendall(coder.encode_cs(6085, struct.pack('<i', 1234)))
    s.settimeout(0.6)
    try:
        extra = s.recv(4096)
        raise AssertionError(f'unexpected reply to 6085: {extra!r}')
    except socket.timeout:
        print("  6085 -> no answer OK (no 6086)")
    finally:
        s.settimeout(5)

    # === skill shop 6101-6124 (docs/room_layer.md §8) =================
    # --- 6103 -> 6104 ---------------------------------------------------
    s.sendall(coder.encode_cs(6103, struct.pack('<i', 0)))
    body = expect(s, coder, 6104, '6103 -> 6104 S2C_EXIT_SKILLPAGE_RES')
    print(f"    iSuccess={struct.unpack_from('<i', body, 0)[0]}")

    # --- 6105 -> 6106 ---------------------------------------------------
    s.sendall(coder.encode_cs(6105, struct.pack('<ii', 0, 1)))
    body = expect(s, coder, 6106, '6105 -> 6106 S2C_SKILL_LIST_RES')
    print(f"    iCategory={struct.unpack_from('<i', body, 0)[0]} "
          f"iPage={struct.unpack_from('<i', body, 4)[0]} "
          f"iTrainingNum={struct.unpack_from('<i', body, 8)[0]}")

    # --- 6107 -> 6108 ---------------------------------------------------
    s.sendall(coder.encode_cs(6107, struct.pack('<iii', 0, 1, 0)))
    body = expect(s, coder, 6108, '6107 -> 6108 S2C_BUY_SKILL_RES')
    print(f"    iSuccess={struct.unpack_from('<i', body, 0)[0]} "
          f"iCategory={struct.unpack_from('<i', body, 4)[0]} "
          f"iTrainingNo={struct.unpack_from('<i', body, 8)[0]}")

    # --- 6117 -> 6118 ---------------------------------------------------
    s.sendall(coder.encode_cs(6117, struct.pack('<ii', 1, 5)))
    body = expect(s, coder, 6118, '6117 -> 6118 S2C_INSERT_TO_SLOT_RES')
    print(f"    iSuccessCode={struct.unpack_from('<i', body, 0)[0]} "
          f"iType={struct.unpack_from('<i', body, 4)[0]} "
          f"iSkillNo={struct.unpack_from('<i', body, 8)[0]}")

    # --- 6119 -> 6120 ---------------------------------------------------
    s.sendall(coder.encode_cs(6119, struct.pack('<ii', 1, 0)))
    body = expect(s, coder, 6120, '6119 -> 6120 S2C_INSERT_TO_INVENTORY_RES')
    print(f"    iSuccessCode={struct.unpack_from('<i', body, 0)[0]} "
          f"iKind={struct.unpack_from('<i', body, 4)[0]} "
          f"iOp={struct.unpack_from('<i', body, 8)[0]}")

    # --- 6061 / 6101 (lobby page entries) -------------------------------
    # item page: 6062 + 6077 + 6011 / skill page: 6102 + 6011 + 6110 + 6077
    s.sendall(coder.encode_cs(6061, b''))
    body = expect(s, coder, 6062, '6061 -> 6062 S2C_ENTER_ITEMPAGE_RES')
    print(f"    iSuccess={struct.unpack_from('<i', body, 0)[0]} "
          f"iCategory={struct.unpack_from('<i', body, 4)[0]}")
    body = expect(s, coder, 6077, '6061 -> 6077 S2C_MONEY_CHANGE_RES')
    print(f"    iOp={struct.unpack_from('<i', body, 0)[0]}")
    body = expect(s, coder, 6011, '6061 -> 6011 S2C_FS_AVATAR_SELECT_RES')
    print(f"    len={len(body)}")
    s.sendall(coder.encode_cs(6101, b''))
    body = expect(s, coder, 6102, '6101 -> 6102 S2C_ENTER_SKILLPAGE_RES')
    print(f"    iSuccess={struct.unpack_from('<i', body, 0)[0]}")
    body = expect(s, coder, 6011, '6101 -> 6011')
    print(f"    len={len(body)}")
    body = expect(s, coder, 6110, '6101 -> 6110 S2C_STAT_CHANGE_REQ')
    print(f"    len={len(body)}")
    body = expect(s, coder, 6077, '6101 -> 6077')
    print(f"    iOp={struct.unpack_from('<i', body, 0)[0]}")

    # --- 7305 -> 7306 (ping check) --------------------------------------
    s.sendall(coder.encode_cs(7305, struct.pack('<ii', 0, 1234)))
    body = expect(s, coder, 7306, '7305 -> 7306 C2S_PING_CHECK_RES')
    print(f"    iMode={struct.unpack_from('<i', body, 0)[0]} "
          f"iTick={struct.unpack_from('<i', body, 4)[0]}")

    # --- 3003 -> 3004 (lobby user list) ---------------------------------
    s.sendall(coder.encode_cs(3003, b''))
    body = expect(s, coder, 3004, '3003 -> 3004 OP0_CLEAN')
    print(f"    iOp={struct.unpack_from('<i', body, 0)[0]} iType={struct.unpack_from('<i', body, 4)[0]}")
    body = expect(s, coder, 3004, '3003 -> 3004 OP4_END')
    print(f"    iOp={struct.unpack_from('<i', body, 0)[0]}")

    # --- 5201 -> 5202 (notice flag) -------------------------------------
    s.sendall(coder.encode_cs(5201, b''))
    body = expect(s, coder, 5202, '5201 -> 5202 S2C_NOTICE')
    print(f"    iCode={struct.unpack_from('<i', body, 0)[0]} "
          f"iType={struct.unpack_from('<i', body, 4)[0]}")

    # --- 6079 -> 6080 (shop item select) --------------------------------
    s.sendall(coder.encode_cs(6079, struct.pack('<ii', 2, 1001)))
    body = expect(s, coder, 6080, '6079 -> 6080 S2C_SHOPITEM_SELECT_RES')
    print(f"    iOp={struct.unpack_from('<i', body, 0)[0]} "
          f"iItemCode={struct.unpack_from('<i', body, 4)[0]}")

    # --- 63xx mail / gift / friend --------------------------------------
    # Mail is off for a fresh account (`m_bEnableOpt` starts zeroed), so this
    # opt-in comes first; without it every 6310 answers errCode 3.
    s.sendall(coder.encode_cs(7103, struct.pack('<ii', 2, 1)))
    body = expect(s, coder, 7104, '7103 -> 7104 SET_OPTION (mail on)')
    print(f"    iType={struct.unpack_from('<i', body, 0)[0]} "
          f"iOp={struct.unpack_from('<i', body, 4)[0]} "
          f"iResult={struct.unpack_from('<i', body, 8)[0]}")

    # 6310 C2S_SEND_PAPER: char recvID[15], char title[21], short textLen, text.
    # The target is offline (this client is the only connection), so delivery
    # stays local: errCode 1 = no such id.
    title, text = b'hello', b'first mail'
    s.sendall(coder.encode_cs(
        6310,
        b'NOBODY'.ljust(15, b'\0') + title.ljust(21, b'\0')
        + struct.pack('<h', len(text)) + text))
    body = expect(s, coder, 6311, '6310 -> 6311 S2C_SEND_PAPER')
    print(f"    errCode={body[0]} "
          f"recvID={body[1:16].split(chr(0).encode())[0].decode()!r}")

    # 6335 -> 6336 C2S_DEL_FRIEND_REQ: char friendID[15] -> char friendID[15]
    s.sendall(coder.encode_cs(6335, b'NOBODY'.ljust(15, b'\0')))
    body = expect(s, coder, 6336, '6335 -> 6336 S2C_DEL_FRIEND_RES')
    print(f"    szDelID={body[0:15].split(chr(0).encode())[0].decode()!r}")

    # 6330 -> 6331 C2S_ADD_FRIEND_REQ: BYTE opcode, char friendID[15], BYTE res.
    # opcode 0 (permission request) is echoed back as opcode 0 + the id (16 B).
    s.sendall(coder.encode_cs(
        6330, struct.pack('<B', 0) + b'NOBODY'.ljust(15, b'\0') + struct.pack('<B', 0)))
    body = expect(s, coder, 6331, '6330 -> 6331 S2C_ADD_FRIEND_RES')
    print(f"    opcode={body[0]} "
          f"friendID={body[1:16].split(chr(0).encode())[0].decode()!r} len={len(body)}")

    # 6305 -> 6306 / 6307 -> 6308 are silent for an index the box does not own;
    # the next expected packet doubles as the sentinel.
    s.sendall(coder.encode_cs(6305, struct.pack('<B', 0)))
    s.sendall(coder.encode_cs(6078, b''))
    body = expect(s, coder, 6077, '6305 (unknown index) -> silent')

    # --- 6151 -> 6152 (enter ranking page) ------------------------------
    # int iLeague, int iYear (two digits!), int iMonth
    s.sendall(coder.encode_cs(6151, struct.pack('<i', 0)))
    body = expect(s, coder, 6152, '6151 -> 6152 S2C_ENTER_RANKING_RES')
    lg, yr, mo = struct.unpack_from('<iii', body, 0)
    print(f"    iLeague={lg} iYear={yr} iMonth={mo}")
    assert 0 <= yr < 100, 'iYear must be two digits (client adds 2000)'

    # --- 6153 -> 6154 (rank list; exe 6-int header + self row on page 0) --
    s.sendall(coder.encode_cs(6153, struct.pack('<iii', 2, 3, 0)))
    body = expect(s, coder, 6154, '6153 -> 6154 S2C_TOTAL_RANKING_RES')
    hdr = struct.unpack_from('<6i', body, 0)  # 24 B header, NOT 28 B
    print(f"    mode={hdr[0]} iLeague={hdr[1]} iCategory={hdr[2]} "
          f"iPage={hdr[3]} iTotalRows={hdr[4]} iNumRank={hdr[5]}")
    assert hdr[2] == 3 and hdr[4] == 2, 'category / type must round-trip'
    assert len(body) == 24 + 23, 'page 0 = 24 B header + one 23 B self row'
    grade, selfid, value = struct.unpack_from('<i15si', body, 24)
    selfid = selfid.split(b'\0')[0].decode()
    print(f"    self: iGrade={grade} szGameID={selfid!r} iValue={value}")
    assert grade == -100, 'empty ranking -> grade -100 = the "no record" string'

    # page > 0 carries no self row at all
    s.sendall(coder.encode_cs(6153, struct.pack('<iii', 2, 3, 1)))
    body = expect(s, coder, 6154, '6153 -> 6154 (page 1)')
    print(f"    page 1 len={len(body)}")
    assert len(body) == 24, 'page > 0 = header only (no self row)'

    # --- 6157 -> 6158 (another player's card; id before the index int) ---
    s.sendall(coder.encode_cs(6157, b'TESTER'.ljust(15, b'\0')))
    body = expect(s, coder, 6158, '6157 -> 6158 S2C_USER_RANKING_RES')
    code = struct.unpack_from('<i', body, 0)[0]
    who = body[4:19].split(b'\0')[0].decode()
    char_type, face, pos, title, fame, items = struct.unpack_from('<6i', body, 19)
    print(f"    iCode={code} id={who!r} charType={char_type} face={face} "
          f"pos={pos} title={title} fame={fame} iItemNum={items} len={len(body)}")
    assert len(body) == 43 + 27 * 4, 'id, then SIX ints, then the 27 rank slots'
    assert (char_type, face) != (0, 0), 'type/face pick the avatar + face xml'

    # --- club rename handshake (10010..10014) ---------------------------
    s.sendall(coder.encode_cs(10010, b''))
    body = expect(s, coder, 10011, '10010 -> 10011 S2C_DUPLICATION_CLUBNAME_RES')
    print(f"    btResult={body[0]} len={len(body)}")
    assert len(body) == 1, 'the "not renameable" form is one byte, not an int'

    s.sendall(coder.encode_cs(10012, b'NEWCLUB'.ljust(15, b'\0')))
    body = expect(s, coder, 10013, '10012 -> 10013 (free)')
    print(f"    iResult={struct.unpack_from('<i', body, 0)[0]}")
    assert struct.unpack_from('<i', body, 0)[0] == 1, '1 means FREE here'

    s.sendall(coder.encode_cs(10012, b'BAD NAME'.ljust(15, b'\0')))
    body = expect(s, coder, 10013, '10012 -> 10013 (invalid)')
    print(f"    iResult={struct.unpack_from('<i', body, 0)[0]}")
    assert struct.unpack_from('<i', body, 0)[0] == -1, 'a bad name is -1'

    s.sendall(coder.encode_cs(10014, b'NEWCLUB'.ljust(15, b'\0')))
    body = expect(s, coder, 10015, '10014 -> 10015 S2C_SET_DUPLICATION_CLUBNAME_RES')
    print(f"    iResult={struct.unpack_from('<i', body, 0)[0]}")
    assert struct.unpack_from('<i', body, 0)[0] == 0, 'no club -> not committed (0)'

    # --- 8001 -> 8002 (team lobby: empty OP stream, 5-int clean) --------
    s.sendall(coder.encode_cs(8001, struct.pack('<4i', 0, 1, 0, 0)))
    body = expect(s, coder, 8002, '8001 -> 8002 S2C_WAIT_TEAM_LIST_RES (clean)')
    op, gmode, typ, imode, page = struct.unpack_from('<5i', body, 0)
    print(f"    OP={op} iGameMode={gmode} iType={typ} iMode={imode} iPage={page}")
    assert op == 0 and len(body) == 20, 'OP0_CLEAN is five ints, 20 B'
    body = expect(s, coder, 8002, '8001 -> 8002 (OP4_END)')
    print(f"    OP={struct.unpack_from('<i', body, 0)[0]} len={len(body)}")
    assert struct.unpack_from('<i', body, 0)[0] == 4

    # team creation is refused, not ignored
    s.sendall(coder.encode_cs(8019, b'\0' * 64))
    body = expect(s, coder, 8020, '8019 -> 8020 S2C_CREATE_TEAM_RES')
    print(f"    iErrorCode={struct.unpack_from('<i', body, 0)[0]}")
    assert struct.unpack_from('<i', body, 0)[0] == -1

    # --- dead ids stay silent (docs/gaps.md §10.13b) --------------------
    # 7105 / 7204 / 7061 and the commented-out room cases have no S->C peer;
    # the 6078 sentinel proves nothing came back.
    for pid in (7105, 7204, 7061, 7004, 7006, 7008, 7010, 7016, 7020, 7036, 7053):
        s.sendall(coder.encode_cs(pid, b'\0' * 16))
    s.sendall(coder.encode_cs(6078, b''))
    body = expect(s, coder, 6077, 'dead ids -> sentinel 6077')
    print(f"    MONEY len={len(body)}")

    # --- 6159 -> 6160 (leave ranking page) ------------------------------
    s.sendall(coder.encode_cs(6159, struct.pack('<i', 0)))
    body = expect(s, coder, 6160, '6159 -> 6160 S2C_EXIT_RANKING_RES')
    print(f"    iSuccess={struct.unpack_from('<i', body, 0)[0]}")

    # --- 6161 -> 6162 (club rank list; exe layout = 3 ints, no iIsMyClub) --
    # The shipped exe's `sub_7DA800` reads exactly
    # `int iType, int iCategory, int iNumRank` and then `iNumRank` rows of
    # 37 bytes; there is no `iPage` and no trailing `iIsMyClub` (that is the
    # 2006 server composer, which would make the client read `iPage` as the
    # row count and draw nothing).
    s.sendall(coder.encode_cs(6161, struct.pack('<iii', 1, 0, 0)))
    body = expect(s, coder, 6162, '6161 -> 6162 S2C_CLUB_RANK_LIST_RES')
    t, cat, num = struct.unpack_from('<iii', body, 0)
    print(f"    iType={t} iCategory={cat} iNumRank={num} len={len(body)}")
    assert num == 0 and len(body) == 12

    # === Club 6411-6493 (docs/packets_c2s.md §4.18 / gaps.md §10.11) =====
    # --- 6411 -> 6412 / 6413 -> 6414 (enter / leave the club page) -------
    # Both replies are a bare `int iCode`; the consumers react only to 0.
    s.sendall(coder.encode_cs(6411, struct.pack('<i', 0)))
    body = expect(s, coder, 6412, '6411 -> 6412 S2C_ENTER_CLUE_RES')
    print(f"    iCode={struct.unpack_from('<i', body, 0)[0]} len={len(body)}")
    assert len(body) == 4

    # --- 6440 -> 6441 (club list; empty page + search-word echo) ---------
    s.sendall(coder.encode_cs(6440, struct.pack('<BB', 0, 0)))
    body = expect(s, coder, 6441, '6440 -> 6441 S2C_CLUB_LIST_RES')
    print(f"    btCount={body[0]} btLen={body[1]} len={len(body)}")
    assert body[0] == 0 and body[1] == 0

    # The echo: the client keeps it in m_szFindWord for the search box.
    s.sendall(coder.encode_cs(6440, struct.pack('<BB', 0, 2) + b'AB'))
    body = expect(s, coder, 6441, '6440 -> 6441 (search echo)')
    print(f"    btLen={body[1]} findWord={body[2:]!r}")
    assert body[1] == 2 and body[2:] == b'AB'

    # --- 6442 -> 6443 (club PR list; empty + strlen+1 echo) --------------
    s.sendall(coder.encode_cs(6442, struct.pack('<BB', 0, 0)))
    body = expect(s, coder, 6443, '6442 -> 6443 S2C_CLUB_PR_LIST_RES')
    print(f"    btCount={body[0]} echo={body[1:]!r} len={len(body)}")
    assert body[0] == 0 and body[1] == 1 and body[2] == 0

    # --- 6450 -> 6451 (create: CheckID fails, then the points check) -----
    NUL = b'\0'
    for name, want, why in (
        (b'MY CLUB', 2, 'space is not allowed by CheckID -> result 2'),
        (b'SUPERCLUB', 3, 'skill point 0 < CLUB_CREATE_PRICE 10000 -> result 3'),
    ):
        s.sendall(coder.encode_cs(6450, name.ljust(15, NUL) + bytes(12)))
        body = expect(s, coder, 6451, f'6450 -> 6451 S2C_CLUB_CREATE_RES ({name.decode()})')
        echoed = body[0:15].split(NUL)[0]
        print(f"    szClubName={echoed!r} btResult={body[15]} len={len(body)}")
        assert echoed == name, f'name echo lost: {echoed!r}'
        assert body[15] == want, why

    # --- requests that need a club are silent (6440 is the sentinel) -----
    for pid in (6445, 6452, 6454, 6456, 6460, 6480, 6490):
        s.sendall(coder.encode_cs(pid, bytes(8)))
    s.sendall(coder.encode_cs(6440, struct.pack('<BB', 0, 0)))
    body = expect(s, coder, 6441, 'club requests needing a club -> silent')
    assert body == b'\x00\x00'

    s.sendall(coder.encode_cs(6413, struct.pack('<i', 0)))
    body = expect(s, coder, 6414, '6413 -> 6414 S2C_EXIT_CLUE_RES')
    print(f"    iCode={struct.unpack_from('<i', body, 0)[0]}")

    # --- 6163 (unknown club) is silent ----------------------------------
    s.sendall(coder.encode_cs(6163, b'NOCLUB'.ljust(15, b'\0')))
    s.sendall(coder.encode_cs(6078, b''))
    body = expect(s, coder, 6077, '6163 (unknown club) -> silent')

    # --- 7202 -> 7201 (position select) ---------------------------------
    # The test account is level 1 with no position, so the official
    # `SetNewPosition` gate rejects the request: iOp=1, iResult=-1, iPos echo.
    s.sendall(coder.encode_cs(7202, struct.pack('<i', 5)))
    body = expect(s, coder, 7201, '7202 -> 7201 S2C_POSITION_SELECT_REQ')
    op, result, pos = struct.unpack_from('<iii', body, 0)
    print(f"    iOp={op} iResult={result} iPos={pos}")

    # --- 6004 -> 6003 (change lobby) ------------------------------------
    s.sendall(coder.encode_cs(6004, struct.pack('<i', 0)))
    body = expect(s, coder, 6003, '6004 -> 6003 S2C_CHANGE_LOBBY_RES')
    print(f"    iErrorCode={struct.unpack_from('<i', body, 0)[0]}")

    # --- 5001 -> 5002 (chat) --------------------------------------------
    # S2C_CHAT: int iType, char szUserID[15], int iLen, szText[iLen+1]
    msg = b'hello'
    s.sendall(coder.encode_cs(5001, struct.pack('<ii', 0, len(msg)) + msg + b'\0'))
    body = expect(s, coder, 5002, '5001 -> 5002 S2C_CHAT')
    print(f"    iType={struct.unpack_from('<i', body, 0)[0]} "
          f"szUserID={body[4:19].split(chr(0).encode())[0].decode()!r} "
          f"iLen={struct.unpack_from('<i', body, 19)[0]} "
          f"text={body[23:-1].decode()!r}")

    # whisper to an offline user -> iType 5 + iResult -1
    s.sendall(coder.encode_cs(
        5001,
        struct.pack('<i', 3) + b'NOBODY'.ljust(15, b'\0')
        + struct.pack('<i', 2) + b'hi\0'))
    body = expect(s, coder, 5002, '5001 -> 5002 S2C_CHAT (whisper fail)')
    print(f"    iType={struct.unpack_from('<i', body, 0)[0]} "
          f"iResult={struct.unpack_from('<i', body, 4)[0]}")

    # === AntiCp 6381-6386 (docs/protocol_overview.md §6) ===============
    # --- 6382 -> 6383 ---------------------------------------------------
    s.sendall(coder.encode_cs(6382, b'\0' * 40))
    body = expect(s, coder, 6383, '6382 -> 6383 S2C_ANTICPSVR_RES')
    print(f"    dwRet={struct.unpack_from('<i', body, 0)[0]}")

    # --- 6385 -> 6386 ---------------------------------------------------
    s.sendall(coder.encode_cs(6385, b''))
    body = expect(s, coder, 6386, '6385 -> 6386 S2C_ANTICPGUID_ACK')
    print(f"    len={len(body)}")

    s.close()
    print("OK")


if __name__ == '__main__':
    main(*([sys.argv[1], int(sys.argv[2])] if len(sys.argv) > 2 else []))
