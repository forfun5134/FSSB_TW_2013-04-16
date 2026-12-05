#!/usr/bin/env python3
"""Minimal FreeStyle TW server emulator (protocol level).

Usage:
    python3 server/emulator.py [--port 10001] [--bind 0.0.0.0]

It performs the reverse-engineered handshake, then decodes client packets and
answers the login / channel / lobby / room sequence.  Game logic is
intentionally left as stubs; the point is to have a working reference for the
wire protocol documented in docs/.

Payload layouts follow the TW 2013-04-16 client (FreeStyleU_DEVM.exe) — see
docs/lobby_room.md for the field-by-field breakdown and the differences
against the official JCE source.
"""
import argparse
import json
import os
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from coder import Coder, handshake_payload, parse_handshake

M32 = 0xFFFFFFFF
HERE = os.path.dirname(os.path.abspath(__file__))
DISPATCH = json.load(open(os.path.join(HERE, 'dispatch.json')))

# ---------------------------------------------------------------------------
# tiny in-memory world
# ---------------------------------------------------------------------------
ROOMS = {}          # room_id -> dict
ROOM_LOCK = threading.Lock()
_NEXT_ROOM = [1000]

GAME_PORT = 10002
GAME_IP = '127.0.0.1'
CHANNELS = [dict(iProcessID=1, szChannelName='FreeStyle TW 1', iCurUser=1,
                 iMaxUser=800, iLevelMin=1, iLevelMax=60, stClubMemNum=0)]


def pkt_name(pid):
    e = DISPATCH.get(str(pid))
    return f"{e['name']}" if e else '?'


def _room_payload_exe(room):
    """3002 OP1/OP2 entry, exe layout (docs/lobby_room.md §4)."""
    members = room.get('members', [])
    b = bytearray()
    b += struct.pack('<i', room['status'])                 # Status
    b += room['name'].encode().ljust(33, b'\0')[:33]       # szName
    b += room['passwd'].encode().ljust(17, b'\0')[:17]       # szPass
    b += struct.pack('<iiii', room['id'], len(members),
                     room['max'], room['type'])            # id/count/max/type
    b += struct.pack('<i', room['level'])                  # iLevelRestrict
    b += struct.pack('<B', 0)                              # bUnk
    b += struct.pack('<iii', 0, 0, 0)                      # iUnk1..3
    b += struct.pack('<hh', 0, 0)                          # sUnk1..2
    for m in members:                                      # per-user triple
        b += struct.pack('<i', m['id'])
        b += struct.pack('<h', 0)
        b += struct.pack('<i', 0)
    return bytes(b)


class Conn(threading.Thread):
    def __init__(self, sock, addr):
        super().__init__(daemon=True)
        self.sock = sock
        self.addr = addr
        self.coder = Coder()
        self.encrypted = False
        self.alive = True
        # session state
        self.userid = ''
        self.gameid = ''
        self.channel = None
        self.room = None
        self.user_seq = 1

    # ---- low level -------------------------------------------------
    def recv_exact(self, n):
        buf = b''
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf

    def send_raw(self, buf):
        self.sock.sendall(buf)

    def send_packet(self, pid, payload, plain_frame=False):
        if plain_frame or not self.encrypted:
            H = bytearray(8)
            struct.pack_into('<H', H, 4, pid)
            struct.pack_into('<H', H, 6, len(payload))
            self.send_raw(bytes(H) + payload)
        else:
            self.send_raw(self.coder.encode_sc(pid, payload))

    def read_packet(self):
        """Returns (pid, payload) or None on disconnect."""
        H = self.recv_exact(8)
        if H is None:
            return None
        if not self.encrypted:
            pid = H[4] | (H[5] << 8)
            length = H[6] | (H[7] << 8)
            payload = self.recv_exact(length) if length else b''
            if payload is None:
                return None
            return pid, payload
        # encrypted C->S: length lives at H[7] | H[4]<<8 (xor c2_key)
        length = ((H[7] | (H[4] << 8)) ^ self.coder.c2_key) & 0xFFFF
        rest = self.recv_exact(length) if length else b''
        if rest is None:
            return None
        pid, payload = self.coder.decode_cs(H + rest)
        return pid, payload

    # ---- handshake -------------------------------------------------
    def handshake(self):
        # 1. client sends packet 10 (plaintext)
        r = self.read_packet()
        if r is None:
            return False
        pid, payload = r
        print(f"[{self.addr}] <- {pid} {pkt_name(pid)} len={len(payload)}")
        if pid != 10:
            print(f"[{self.addr}] expected packet 10, got {pid}")
            return False

        # 2. server sends packet 11 with fresh keys
        skey = int.from_bytes(os.urandom(4), 'little')
        ckey = int.from_bytes(os.urandom(4), 'little')
        self.coder.init(skey, ckey)
        self.send_packet(11, handshake_payload(skey, ckey), plain_frame=True)
        print(f"[{self.addr}] -> 11 KEY_EXCHANGE skey={skey:#x} ckey={ckey:#x}")

        # 3. client sends packet 12 (still plaintext)
        r = self.read_packet()
        if r is None:
            return False
        pid, payload = r
        print(f"[{self.addr}] <- {pid} {pkt_name(pid)} len={len(payload)}")
        if pid != 12:
            print(f"[{self.addr}] expected packet 12, got {pid}")
            return False

        self.encrypted = True
        print(f"[{self.addr}] encryption enabled")
        return True

    # ---- main loop -------------------------------------------------
    def run(self):
        try:
            if not self.handshake():
                return
            while self.alive:
                r = self.read_packet()
                if r is None:
                    break
                pid, payload = r
                self.handle(pid, payload)
        except (ConnectionError, OSError, ValueError) as e:
            print(f"[{self.addr}] error: {e}")
        finally:
            self.alive = False
            try:
                self.sock.close()
            except OSError:
                pass
            print(f"[{self.addr}] disconnected")

    # ---- packet handlers -------------------------------------------
    def handle(self, pid, payload):
        e = DISPATCH.get(str(pid), {})
        print(f"[{self.addr}] <- {pid} {e.get('name','?')} "
              f"handler={e.get('srv_handler')} len={len(payload)}")

        if pid == 1003:                                   # C2S_REQ_USERCERT
            self.on_usercert(payload)
        elif pid == 1023:                                 # C2S_REQ_USERCERT2
            self.send_packet(1024, struct.pack('<i', 0))
        elif pid == 1013:                                 # C2S_REQ_USERLOGIN
            self.send_packet(1014, struct.pack('<ii', 0, 0))
        elif pid == 6008:                                 # C2S_FS_GAMESVR_LIST_REQ
            self.on_server_list(payload)
        elif pid == 6010:                                 # C2S_FS_GAMESVR_SELECT_REQ
            self.on_select_channel(payload)
        elif pid == 6012:                                 # C2S_FS_AVATAR_SELECT_REQ
            self.on_select_avatar(payload)
        elif pid == 3001:                                 # C2S_REQ_ROOMLIST
            self.on_roomlist(payload)
        elif pid == 3005:                                 # C2S_REQ_CREATE_ROOM
            self.on_create_room(payload)
        elif pid == 3007:                                 # C2S_REQ_JOIN_ROOM
            self.on_join_room(payload)
        elif pid == 6038:                                 # C2S_USER_INFO_REQ
            self.on_user_info_req(payload)
        # 3004/3006/3008/3012/3451/3461/3502/5002/5202 ...: no response (stub)

    # 1003 ----------------------------------------------------------------
    def on_usercert(self, payload):
        # szUserID[17], szGameID[17], szUKey[17], szGameKey[17], szIP[17],
        # iIsPCRoom(int), bySvrGroup(BYTE)
        try:
            self.userid = payload[0:17].split(b'\0')[0].decode('latin1')
            self.gameid = payload[17:34].split(b'\0')[0].decode('latin1')
        except Exception:
            pass
        print(f"[{self.addr}] cert userid={self.userid!r} gameid={self.gameid!r}")
        # exe reads only the first int (iErrorCode); 0 = success
        self.send_packet(1004, struct.pack('<i', 0))

    # 6008 -> 6007 --------------------------------------------------------
    def on_server_list(self, payload):
        iLeague = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        chans = [c for c in CHANNELS if iLeague in (0, c['iProcessID'])]
        if not chans:
            chans = CHANNELS
        print(f"[{self.addr}] server list league={iLeague} -> {len(chans)} channel(s)")
        # exe layout: iCode, iNum, then one 78-byte entry per channel
        b = bytearray()
        b += struct.pack('<i', 0)
        b += struct.pack('<i', len(chans))
        for c in chans:
            b += struct.pack('<i', c['iProcessID'])
            b += c['szChannelName'].encode().ljust(41, b'\0')[:41]
            b += struct.pack('<iiii', c['iCurUser'], c['iMaxUser'],
                             c['iLevelMin'], c['iLevelMax'])
            b += struct.pack('<h', c['stClubMemNum'])
            b += b'\0\0\0'                     # bUnk1..3
            b += struct.pack('<iii', 0, 0, 0)  # iUnk4..6
        self.send_packet(6007, bytes(b))

    # 6010 -> 6009 --------------------------------------------------------
    def on_select_channel(self, payload):
        iProcessID = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        self.channel = next((c for c in CHANNELS
                             if c['iProcessID'] == iProcessID), CHANNELS[0])
        print(f"[{self.addr}] select channel {iProcessID} -> {self.channel['szChannelName']}")
        # exe layout: iCode, szGameID[15], szIP[16], int port
        body = bytearray()
        body += struct.pack('<i', 0)
        body += self.gameid.encode().ljust(15, b'\0')[:15]
        body += GAME_IP.encode().ljust(16, b'\0')[:16]
        body += struct.pack('<i', GAME_PORT)
        self.send_packet(6009, bytes(body))

    # 6012 -> 6011 --------------------------------------------------------
    def on_select_avatar(self, payload):
        iDir = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 1
        print(f"[{self.addr}] select avatar dir={iDir}")
        # exe layout (docs/lobby_room.md §3)
        b = bytearray()
        b += struct.pack('<i', 1)          # iCode / iResult
        b += struct.pack('<i', 1)          # iIsChar
        b += struct.pack('<i', 0)          # iSlotType
        b += struct.pack('<i', 1)          # iCurSlotNum
        b += struct.pack('<i', 1)          # iTotalSlotNum
        b += self.gameid.encode().ljust(15, b'\0')[:15]
        b += struct.pack('<iiii', 1, 0, 1, 0)   # Lv, League, Position, Point
        b += struct.pack('<i', 0)          # Coin
        b += struct.pack('<i', 0)          # iUnkA
        b += struct.pack('<i', 1)          # iCharacterType
        b += struct.pack('<i', 1)          # iFace
        b += struct.pack('<i', 0)          # iUnkB
        b += struct.pack('<hh', 0, 0)      # sUnkC, sUnkD
        b += struct.pack('<i', 0)          # iItemNum
        b += struct.pack('<ii', 0, 0)      # iUnkE, iUnkF
        self.send_packet(6011, bytes(b))

    # 3001 -> 3002 --------------------------------------------------------
    def on_roomlist(self, payload):
        # int iRoomType, int iMode, int iPage|iRoomID, int iDir
        if len(payload) < 4:
            return
        iRoomType, iMode = struct.unpack_from('<ii', payload, 0)
        page = struct.unpack_from('<i', payload, 8)[0] if len(payload) >= 12 else 0
        print(f"[{self.addr}] roomlist type={iRoomType} mode={iMode} page={page}")
        with ROOM_LOCK:
            rooms = [r for r in ROOMS.values() if r['type'] == iRoomType]
        # OP0: exe layout = iRoomType, iCode, iMode, iPage
        self.send_packet(3002, struct.pack('<iiii', iRoomType, 0, iMode, page))
        for r in rooms:
            self.send_packet(3002, struct.pack('<ii', iRoomType, 1) + _room_payload_exe(r))
        self.send_packet(3002, struct.pack('<ii', iRoomType, 4))

    # 3005 -> 3006 --------------------------------------------------------
    def on_create_room(self, payload):
        # int iRoomType, char szName[33], char szPass[17], int uMaxUser, int iRoomLv
        if len(payload) < 62:
            return
        iRoomType = struct.unpack_from('<i', payload, 0)[0]
        name = payload[4:37].split(b'\0')[0].decode('latin1', 'replace')
        pasw = payload[37:54].split(b'\0')[0].decode('latin1', 'replace')
        uMaxUser, iRoomLv = struct.unpack_from('<ii', payload, 54)
        with ROOM_LOCK:
            rid = _NEXT_ROOM[0]
            _NEXT_ROOM[0] += 1
            room = dict(id=rid, name=name, passwd=pasw, max=uMaxUser or 8,
                        level=iRoomLv, type=iRoomType, status=1,   # 1 = wait
                        members=[dict(id=self.user_seq)])
            ROOMS[rid] = room
            self.room = room
        print(f"[{self.addr}] create room {rid} name={name!r} max={uMaxUser}")
        # exe reads 3 ints: iResult, iErrorCode, iUnk
        self.send_packet(3006, struct.pack('<iii', 1, 0, 0))

    # 3007 -> 3008 --------------------------------------------------------
    def on_join_room(self, payload):
        # int iRoomType, int iMode, int uRoomID, int iUnk1, int iUnk2
        if len(payload) < 12:
            return
        iRoomType, iMode, uRoomID = struct.unpack_from('<iii', payload, 0)
        with ROOM_LOCK:
            room = ROOMS.get(uRoomID)
            if room is not None:
                room['members'].append(dict(id=self.user_seq))
                self.room = room
        ok = 1 if room else 0
        print(f"[{self.addr}] join room {uRoomID} -> {'ok' if ok else 'fail'}")
        # exe reads 4 ints: iMode, iResult, iUnk1, iErrorCode
        self.send_packet(3008, struct.pack('<iiii', iMode, ok, 0, 0 if ok else -2))

    # 6038 -> 6039 --------------------------------------------------------
    def on_user_info_req(self, payload):
        # short sType, char szGameID[15], BYTE bGroup
        sType = struct.unpack_from('<h', payload, 0)[0] if len(payload) >= 2 else 0
        gameid = payload[2:17].split(b'\0')[0].decode('latin1', 'replace')
        print(f"[{self.addr}] userinfo req type={sType} gameid={gameid!r}")
        b = bytearray()
        b += struct.pack('<B', 1)                       # btOk
        b += struct.pack('<h', sType)
        b += self.gameid.encode().ljust(15, b'\0')[:15]
        b += struct.pack('<i', 0)                       # iGroup
        b += struct.pack('<h', 0)                       # sIsFriend
        b += b''.ljust(21, b'\0')                       # szClubName[21]
        b += struct.pack('<hh', 1, 1)                   # iCharacterType, iFace
        b += struct.pack('<h', 0)                       # iItemNum
        b += struct.pack('<h', 0)                       # iSex
        b += struct.pack('<ii', 0, 0)                   # SeasonRecord
        b += struct.pack('<ii', 0, 0)                   # TotalRecord
        b += struct.pack('<ii', 0, 0)                   # SeasonRecordFullCrt
        b += struct.pack('<ii', 0, 0)                   # TotalRecordFullCrt
        b += struct.pack('<i', 0)                       # iDisconnectPoint
        b += struct.pack('<i', 0)                       # iExp
        self.send_packet(6039, bytes(b))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', type=int, default=10001)
    ap.add_argument('--bind', default='0.0.0.0')
    args = ap.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.bind, args.port))
    srv.listen(16)
    print(f"FreeStyle TW emulator listening on {args.bind}:{args.port}")
    try:
        while True:
            sock, addr = srv.accept()
            print(f"[{addr}] connected")
            Conn(sock, addr).start()
    except KeyboardInterrupt:
        print("shutting down")


if __name__ == '__main__':
    main()
