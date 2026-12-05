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


def _room_user_record(gameid, team=0, chief=0, level=1, position=1,
                     char_type=1, face=1, height=170, feat=()):
    """6017 OP1 per-user record, exe layout (docs/room_layer.md §4.1).

    Fixed part is 142 bytes when feat is empty; the official JCE source only
    sends 53 bytes, so this is the TW 2013-04-16 specific layout.
    """
    g = gameid.encode().ljust(15, b'\0')[:15]
    b = bytearray()
    b += g
    b += struct.pack('<i', chief)          # iChief
    b += struct.pack('<i', 0)              # iUnkA
    b += struct.pack('<hh', 0, 0)          # sUnkB, sUnkC
    b += struct.pack('<BB', 0, 0)          # btUserSex, btInPCRoom
    b += struct.pack('<i', level)          # iLevel
    b += struct.pack('<i', 0)              # iUnkD
    b += struct.pack('<i', position)       # iPosition
    b += struct.pack('<i', 0)              # iUnkE
    b += struct.pack('<i', char_type)      # iCharacterType
    b += struct.pack('<i', face)           # iFace
    b += struct.pack('<i', height)         # iHeight
    b += struct.pack('<i', len(feat))      # iFeatureNum
    for f in feat:
        b += struct.pack('<i', f)
    b += struct.pack('<iiii', 0, 0, 0, 0)  # iClubNum/Emblem/Grade/Uniform
    b += b''.ljust(17, b'\0')              # szClubName[17]
    b += struct.pack('<6i', *([0] * 6))    # iMission[6]
    b += struct.pack('<i', 0)              # iClubLogo
    b += struct.pack('<i', 0)              # iSlotNum
    b += struct.pack('<4i', 0, 0, 0, 0)
    return bytes(b)


def _load_record(gameid):
    """6030 per-player load record, exe layout (docs/room_layer.md §4.2)."""
    b = bytearray()
    b += gameid.encode().ljust(15, b'\0')[:15]
    b += struct.pack('<BB', 0, 0)
    b += struct.pack('<5i', 0, 0, 0, 0, 0)
    b += struct.pack('<14i', *([0] * 14))
    b += struct.pack('<5i', 0, 0, 0, 0, 0)
    return bytes(b)


def _room_info_in_room_exe(room):
    """4010 S2C_ROOM_INFO_IN_ROOM, exe layout (sub_812930)."""
    members = room.get('members', [])
    b = bytearray()
    b += struct.pack('<i', room['status'])                 # +0
    b += room['name'].encode().ljust(33, b'\0')[:33]       # +4
    b += room['passwd'].encode().ljust(17, b'\0')[:17]       # +37
    b += struct.pack('<i', room['id'])                     # +54
    b += struct.pack('<i', len(members))                   # +58
    b += struct.pack('<i', room['max'])                    # +62
    b += struct.pack('<i', room['type'])                   # +66
    b += struct.pack('<i', room['level'])                  # +70
    b += struct.pack('<B', 0)                              # +74
    b += struct.pack('<i', 0)                              # +75
    b += struct.pack('<i', 0)                              # +79
    b += struct.pack('<i', 0)                              # +83 iGameMode
    b += struct.pack('<hh', 0, 0)                          # +87
    b += struct.pack('<i', len(members))                   # +91 param num
    for _m in members:                                     # +95, 10 bytes each
        b += struct.pack('<i', 0)
        b += struct.pack('<h', 0)
        b += struct.pack('<i', 0)
    b += struct.pack('<i', 0)                              # v16+12
    b += struct.pack('<i', 0)                              # skipped
    b += struct.pack('<3i', 0, 0, 0)
    return bytes(b)


def _club_name_ok(name):
    """`CProcessPacket::CheckID` — ASCII alnum or a KS X 1001 hangul pair."""
    i = 0
    while i < len(name):
        b = name[i]
        if b & 0x80:
            if i + 1 >= len(name):
                return False
            if not (0xB0A1 <= ((b << 8) | name[i + 1]) <= 0xC8FE):
                return False
            i += 2
            continue
        ch = chr(b)
        if not (ch.isascii() and ch.isalnum()):
            return False
        i += 1
    return True


def _gameid_ok(name):
    """`CFSLoginThread::CheckGameID` (`:1963`) for 8102/8104.

    Same acceptance set as the club CheckID above (alnum or a 0xB0A1..0xC8FE
    pair) but *different* reject rule: an empty string is invalid here.
    Takes `bytes` (`_club_name_ok` indexes raw bytes for the DBCS check).
    """
    if isinstance(name, str):
        name = name.encode('latin1')
    return bool(name) and len(name) <= 14 and _club_name_ok(name)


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
        self.thumb_points = [0, 0]      # point2 / point3 running totals
        self.thumb_max = [-1] * 6       # m_iaMaxGameRecord[6]
        self.thumb_turn = 0             # m_iThumbnailTurn
        self.user_seq = 1
        self.halftime_stage = {}   # team idx -> 0/1/2, mirrors m_iHalfTimeStatus
        self.tcp_ready = False     # pUser->SetTCPCheck(TRUE)
        self.loaded_room = None    # room id whose 6030 already went out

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
        # ---- in-room layer (docs/room_layer.md) ----
        elif pid == 6018:                                 # C2S_TEAM_MEMBER_REQ
            self.send_team_member()
        elif pid == 6020:                                 # C2S_TEAM_CHANGE_REQ
            self.on_team_change(payload)
        elif pid == 6022:                                 # C2S_READY_REQ
            self.on_ready(payload)
        elif pid == 6024:                                 # C2S_PLAY_READY_OK_REQ
            self.on_play_ready_ok(payload)
        elif pid == 6028:                                 # C2S_SCORE_ADD_REQ
            self.on_score_add(payload)
        elif pid == 6031:                                 # C2S_INITIALGAME_RES
            self.on_initial_game(payload)
        elif pid == 6032:                                 # C2S_CHANGE_GAME_MODE_REQ
            self.on_change_game_mode(payload)
        elif pid == 6034:                                 # C2S_ROOM_INFO_IN_ROOM_REQ
            self.on_room_info_in_room(payload)
        elif pid == 6040:                                 # C2S_CHANGE_COURT_REQ
            self.on_change_court(payload)
        elif pid == 6044:                                 # C2S_ROOM_MEMBER_REQ
            self.on_room_member_req(payload)
        elif pid == 6046:                                 # C2S_GAMESTART_PAUSE_REQ
            self.send_packet(6047, struct.pack('<i', 0))
        elif pid == 6048:                                 # C2S_USER_IPADDRESS_RES
            self.on_user_ipaddress(payload)
        elif pid == 6052:                                 # C2S_GAME_START_FAIL_REQ
            self.on_game_start_fail()
        elif pid == 6053:                                 # C2S_CHANGE_ROOM_PASS_REQ
            self.on_change_room_pass(payload)
        elif pid == 6055:                                 # C2S_CHANGE_POSITION_REQ
            self.on_change_position(payload)
        elif pid == 6058:                                 # C2S_GAME_START_HALFTIME_REQ
            self.on_start_halftime()
        # ---- in-room item page (docs/room_layer.md §7) ----
        elif pid == 6063:                                 # C2S_EXIT_ITEMPAGE_REQ
            self.send_packet(6064, struct.pack('<i', 0))
        elif pid == 6065:                                 # C2S_USERITEM_LIST_REQ
            self.on_useritem_list(payload)
        elif pid == 6067:                                 # C2S_SHOPITEM_LIST_REQ
            self.on_shopitem_list(payload)
        elif pid == 6069:                                 # C2S_ITEM_SELECT_REQ
            self.on_item_select(payload)
        # ---- pre-game (docs/room_layer.md §7) ----
        elif pid == 6083:                                 # C2S_CHECK_ALIVE_REQ
            self.send_packet(6083, b'')
        elif pid == 6084:                                 # C2S_TCP_CONNECT_READY_RES
            self.on_tcp_ready(payload)
        elif pid == 6085:                                 # C2S_GAME_START_OK_REQ
            self.on_game_start_ok(payload)
        elif pid == 6089:                                 # C2S_SELECT_UNIFORM_REQ
            self.on_select_uniform(payload)
        # ---- skill shop (docs/room_layer.md §8) ----
        elif pid == 6103:                                 # C2S_EXIT_SKILLPAGE_REQ
            self.send_packet(6104, struct.pack('<i', 0))
        elif pid == 6105:                                 # C2S_SKILL_LIST_REQ
            self.on_skill_list(payload)
        elif pid == 6107:                                 # C2S_BUY_SKILL_REQ
            self.on_buy_skill(payload)
        elif pid == 6113:                                 # C2S_USER_SKILL_INVENTORY_REQ
            self.send_packet(6114, b'')
        elif pid == 6115:                                 # C2S_USER_SKILL_SLOT_REQ
            self.send_packet(6116, b'')
        elif pid == 6117:                                 # C2S_INSERT_TO_SLOT_REQ
            self.on_insert_slot(payload)
        elif pid == 6119:                                 # C2S_INSERT_TO_INVENTORY_REQ
            self.on_insert_inventory(payload)
        # ---- AntiCp (docs/protocol_overview.md §6) ----
        elif pid == 5001:                                 # C2S_CHAT
            self.on_chat(payload)
        elif pid == 3003:                                 # C2S_REQ_L_USERLIST
            self.on_lobby_user_list()
        elif pid == 5201:                                 # C2S_NOTICE_REQ
            self.send_packet(5202, struct.pack('<iii', 6, 3, 0))
        elif pid == 6004:                                 # C2S_CHANGE_LOBBY_REQ
            self.on_change_lobby(payload)
        elif pid == 6078:                                 # C2S_CASH_INFO_REQ
            self.send_packet(6077, self._money())
        elif pid == 6079:                                 # C2S_SHOPITEM_SELECT_REQ
            self.on_shopitem_select(payload)
        elif pid == 7202:                                 # C2S_POSITION_SELECT_RES
            self.on_select_position(payload)
        elif pid == 7305:                                 # C2S_PING_CHECK_REQ
            self.on_ping_check(payload)
        elif pid in (7105, 7204):                         # C2S_EXIT_USERLIST / LEAGUE_UP
            pass                                          # no S->C peer id exists
        elif pid in (7004, 7006, 7008, 7010, 7016, 7020, 7036, 7053, 7061):
            pass                                          # dead requests, see docs/packets_c2s.md
        # ---- team lobby (80xx, docs/gaps.md §10.15) ----
        elif pid == 8001:                                 # C2S_WAIT_TEAM_LIST_REQ
            self.on_wait_team_list(payload)
        elif pid == 8019:                                 # C2S_CREATE_TEAM_REQ
            self.send_packet(8020, struct.pack('<i', -1))  # teams not modelled
        elif pid in (8003, 8005, 8007, 8009, 8011, 8013, 8015, 8017,
                     8021, 8023, 8025, 8027, 8029):
            pass                                          # need a team room
        # ---- club rename handshake (docs/packets_c2s.md 10010..10014) ----
        elif pid == 10010:                                # C2S_DUPLICATION_CLUBNAME_REQ
            self.send_packet(10011, b'\0')                # 1-byte "not renameable"
        elif pid == 10012:                                # C2S_CHECK_DUPLICATION_CLUBNAME_REQ
            self.on_check_club_name(payload)
        elif pid == 10014:                                # C2S_SET_DUPLICATION_CLUBNAME_REQ
            self.send_packet(10015, struct.pack('<i', 0))  # no club -> not committed
        elif pid == 7103:                                 # C2S_SET_OPTION_REQ
            self.send_packet(7104, struct.pack('<iii',
                struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 2,
                struct.unpack_from('<i', payload, 4)[0] if len(payload) >= 8 else 1,
                0))
        elif pid == 6061:                                 # C2S_ENTER_ITEMPAGE_REQ
            self.on_enter_itempage()
        elif pid == 6101:                                 # C2S_ENTER_SKILLPAGE_REQ
            self.on_enter_skillpage()
        elif pid == 6305:                                 # C2S_PAPER_INFO_REQ
            pass                                          # no mail in this prototype
        elif pid == 6335:                                 # C2S_DEL_FRIEND_REQ
            self.send_packet(6336, payload[0:15])
        elif pid == 6330:                                 # C2S_ADD_FRIEND_REQ
            self.on_add_friend(payload)
        elif pid == 6310:                                 # C2S_SEND_PAPER
            self.on_send_paper(payload)
        elif pid == 6151:                                 # C2S_ENTER_RANKING_REQ
            # `int iLeague, int iYear, int iMonth`; iYear is two digits because
            # the client adds 2000 itself.
            league = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
            now = time.localtime()
            self.send_packet(6152, struct.pack('<iii', league, now.tm_year % 100, now.tm_mon))
        elif pid == 6153:                                 # C2S_TOTAL_RANKING_REQ
            self.on_total_ranking(payload)
        elif pid == 6157:                                 # C2S_USER_RANKING_REQ
            self.on_user_ranking(payload)
        elif pid == 6159:                                 # C2S_EXIT_RANKING_REQ
            self.send_packet(6160, struct.pack('<i', 0))
        elif pid == 6161:                                 # C2S_CLUB_RANK_LIST_REQ
            self.on_club_rank_list(payload)
        elif pid == 6163:                                 # C2S_CLUB_RANK_REQ
            pass                                          # unknown club -> silent
        elif pid == 6411:                                 # C2S_ENTER_CLUB_REQ
            self.send_packet(6412, struct.pack('<i', 0))
        elif pid == 6413:                                 # C2S_EXIT_CLUB_REQ
            self.send_packet(6414, struct.pack('<i', 0))
        elif pid == 6440:                                 # C2S_CLUB_LIST_REQ
            self.on_club_list(payload)
        elif pid == 6442:                                 # C2S_CLUB_PR_LIST_REQ
            self.on_club_pr_list(payload)
        elif pid == 6450:                                 # C2S_CLUB_CREATE_REQ
            self.on_club_create(payload)
        elif pid in (6445, 6452, 6454, 6456, 6460, 6480, 6490):
            pass                                          # needs a club -> silent
        elif pid == 6382:                                 # C2S_ANTICPSVR_ACK
            print(f"[{self.addr}] anitcp ack ({len(payload)}B)")
            self.send_packet(6383, struct.pack('<i', 0))
        # ---- duplicate gameid (81xx, added 2006.08.28) ----
        elif pid == 8100:                                 # C2S_GET_DUPLICATION_GAMEID_REQ
            self.on_get_duplication_gameid()
        elif pid == 8102:                                 # C2S_CHECK_DUPLICATION_GAMEID_REQ
            self.on_check_duplication_gameid(payload)
        elif pid == 8104:                                 # C2S_SET_DUPLICATION_GAMEID_REQ
            self.on_set_duplication_gameid(payload)
        # Explicit "read but never answer" branches.  Keeping them as named
        # cases instead of letting the chain fall through means the next person
        # can tell an intentional silence from a missing handler.
        elif pid == 6042:                                 # C2S_UDP_RESPONSE_RES
            # int iType, iResTime, float fFrmCnt, char szGameID[17].
            # `Process_FSRUDPCheckResponse` (CRoomProcessPacket.cpp:548) only
            # accumulates ProcessUDPCheckCount and logs; nothing is sent back.
            pass
        elif pid == 6320:                                 # C2S_MSG_TO_ALLFRIEND
            # short msgLen + char msg[128] (fixed 130 B frame) -> forwarded to
            # the CentreServer, which answers 5002 from its own socket.
            # A single-server emulator has no friend graph: stay silent.
            pass
        elif pid == 6321:                                 # C2S_MSG_TO_FRIEND
            # char recvID[17], short msgLen, char msg[msgLen].  Same story:
            # the reply is 5002 S2C_CHAT from the CentreServer.
            pass
        elif pid == 6385:                                 # C2S_ANTICPGUID_REQ
            print(f"[{self.addr}] antiCp guid req ({len(payload)}B)")
            self.send_packet(6386, b'')
        # 3004/3006/3008/3012/3451/3461/3502/5002/5202/6016 ...: no response
        # (6042/6052/6320/6321 used to sit in this list — they now have their
        # own branches above so the silence is deliberate and documented.)

    # ---- lobby / club / ranking helpers (exe-exact layouts) ------------
    def on_lobby_user_list(self):
        """3004 `S2C_L_USER_INFO` OP stream (`CFSLobby::SendUserList`, `:106`).

        `OP0_CLEAN + iType`, one `OP1_CREATE` per user, then `OP4_END`.
        The OP1 record is the **2013** one — the exe's consumer
        (`CInterfaceLayer_UserList::sub_8886F0`) is wider than the 2006
        `CFSGameUser::GetUserInfoLobby` (`CFSGameUser.cpp:1281`, 28 B):
        id[15], iPosition, iLevel, iLeague, BYTE bSex, iClubNum, iEmblem,
        iCharacterType, BYTE bUnk, iFace, iUnk = 49 B.  Sending the 2006 record
        here would desync every following entry.
        """
        self.send_packet(3004, struct.pack('<ii', 0, 0))     # OP0_CLEAN + iType
        # The prototype has no lobby registry, so there is nobody to list and
        # the stream goes straight to OP4_END.  The OP1_CREATE record that a
        # populated lobby needs is the 49-byte 2013 one (`on_lobby_user_create`
        # below); using the 2006 28-byte record would desync every entry.
        self.send_packet(3004, struct.pack('<i', 4))         # OP4_END

    _LOBBY_OP1_2013 = (
        "int iOp, char szGameID[15], int iPosition, int iLevel, int iLeague, "
        "BYTE bSex, int iClubNum, int iEmblem, int iCharacterType, BYTE bUnk, "
        "int iFace, int iUnk  (= 49 B)"
    )

    def on_chat(self, payload):
        """5001 `C2S_CHAT` -> 5002 `S2C_CHAT` (exe layout).

        `int iType, char szUserID[15], int iLen, char szText[iLen]` + NUL.
        iType 0 = lobby/room broadcast, 3 = whisper (recipient first), 2 = club
        channel (silent without a club), 6 = macro (no text).  A whisper to an
        offline id answers `iType 5, iResult -1, id, len, text`.
        """
        if len(payload) < 8:
            return
        iType = struct.unpack_from('<i', payload, 0)[0]
        pos = 4
        to = ''
        if iType == 3:
            to = payload[pos:pos + 15].split(b'\0')[0].decode('latin1', 'replace')
            pos += 15
        if len(payload) < pos + 4:
            return
        iLen = struct.unpack_from('<i', payload, pos)[0]
        pos += 4
        if iLen < 0:
            return
        iLen = min(iLen, 256)
        text = payload[pos:pos + iLen]
        line = struct.pack('<i', iType) + self.gameid.encode().ljust(15, b'\0')[:15]
        line += struct.pack('<i', len(text)) + text + b'\0'
        if iType == 0:
            self.send_packet(5002, line)
        elif iType == 3:
            if not to or to == self.gameid:
                return
            fail = struct.pack('<ii', 5, -1) + to.encode().ljust(15, b'\0')[:15]
            fail += struct.pack('<i', len(text)) + text + b'\0'
            self.send_packet(5002, fail)
        # iType 2 (club) / 4 (team) / 6 (macro): nothing to answer here

    def on_change_lobby(self, payload):
        iLobbyID = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        print(f"[{self.addr}] change lobby {iLobbyID}")
        if iLobbyID != 0:                       # CHANNEL_LOBBY_ID
            return                              # unknown lobby -> silence
        self.send_packet(6003, struct.pack('<i', iLobbyID))

    def on_shopitem_select(self, payload):
        if len(payload) < 8:
            return
        iOp, iItemCode = struct.unpack_from('<ii', payload, 0)
        if iOp not in (2, 3, 8):                # server-side ops: no reply
            return
        self.send_packet(6080, struct.pack('<iiii', iOp, iItemCode, 0, -1))

    def on_select_position(self, payload):
        iPos = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        # Level 1 with no position -> `SetNewPosition` rejects (iResult -1).
        self.send_packet(7201, struct.pack('<iii', 1, -1, iPos))

    def on_ping_check(self, payload):
        if len(payload) < 4:
            return
        iMode = struct.unpack_from('<i', payload, 0)[0]
        if iMode != 0 or len(payload) < 8:
            return
        iTick = struct.unpack_from('<i', payload, 4)[0]
        self.send_packet(7306, struct.pack('<ii', iMode, iTick))

    def _avatar_info(self):
        """6011 `S2C_FS_AVATAR_SELECT_RES` (`CProcessPacket::SendAvatarInfo`)."""
        b = bytearray()
        b += struct.pack('<ii', 1, 0)           # iResult, iIsEmptySlot
        b += struct.pack('<iii', 1, 0, 0)       # iSlotType, iCurSlotNum, iTotalSlotNum
        b += self.gameid.encode().ljust(15, b'\0')[:15]
        b += struct.pack('<iii', 1, 0, 1)       # iLv, iLeague, iGamePosition
        b += struct.pack('<iii', 0, 0, 0)       # skillPoint, coin, IsClubMember
        b += struct.pack('<ii', 1, 1)           # iCharacterType, iFace
        b += struct.pack('<i', 0)               # iItemNum (no equipment model)
        return bytes(b)

    def _stat_change(self):
        """6110 `S2C_STAT_CHANGE_REQ` (`SendUserStat`)."""
        b = bytearray()
        b += self.gameid.encode().ljust(15, b'\0')[:15]
        b += struct.pack('<ii', 0, 0)           # iSkill0, iSkill1
        b += struct.pack('<14i', *([0] * 14))   # iStat[MAX_STAT_NUM]
        b += struct.pack('<14i', *([0] * 14))   # iAddStat[MAX_STAT_NUM]
        return bytes(b)

    def _money(self):
        """6077 `S2C_MONEY_CHANGE_RES` (`SendUserGold(p, -1, coin, point)`)."""
        return struct.pack('<iii', -1, 0, 0)

    def on_enter_itempage(self):
        self.send_packet(6062, struct.pack('<ii', 0, 0))
        self.send_packet(6077, self._money())
        self.send_packet(6011, self._avatar_info())

    def on_enter_skillpage(self):
        self.send_packet(6102, struct.pack('<i', 0))
        self.send_packet(6011, self._avatar_info())
        self.send_packet(6110, self._stat_change())
        self.send_packet(6077, self._money())

    def on_send_paper(self, payload):
        """6310 -> 6311 `BYTE errCode, char recvID[15]` (errCode 1 = no such id)."""
        recv = payload[0:15] if len(payload) >= 15 else b''
        self.send_packet(6311, struct.pack('<B', 1) + recv.ljust(15, b'\0'))

    # Friend row layout (exe `sub_5FC870`, 28 B):
    #   id[15], relation(B15: 1 guild / 2 pending / 4 friend / 5 blocked),
    #   status(B16: USER_ST_*), position(B17), B18, B19, i32, i32
    def on_add_friend(self, payload):
        r"""6330 -> 6331.

        `sub_A66810` reads `BYTE opcode, char id[15]` and, **only for opcode 1**,
        `BYTE res, BYTE position, BYTE unk18, int unk19, int unk20` — so opcode 0
        answers with 16 B and opcode 1 with 19 B (the two ints are stored, never
        rendered, but they still occupy the packet).
        """
        if len(payload) < 17:
            return
        opcode = payload[0]
        friendID = payload[1:16]
        # The prototype has no friend database, so an incoming request is
        # accepted with FR_RES_OK = 2 and an all-zero tail.
        self.send_packet(6331, struct.pack('<B', 1 if opcode else 0) + friendID
                         + (struct.pack('<B', 2) + b'\0' * 2 + struct.pack('<ii', 0, 0)
                            if opcode else b''))

    def on_total_ranking(self, payload):
        """6154 — `sub_7D3550` reads **six** ints, then 23-byte rows.

            int 0  rank mode        -> sub_7E69B0 (unmodelled, 0)
            int 1  iLeague          -> v69[51]
            int 2  iCategory        -> v69[52]
            int 3  iPage            -> v69[53]; iPage == 0 also appends the self row
            int 4  iTotalRows       -> v69[47]; pages = ((iTotalRows - 1) / 15) + 1
            int 5  iNumRank         -> v98; the row loop runs while j < iNumRank

        Each row is `int iGrade, char id[15], int iValue` = 23 B.  A seventh int
        here would be eaten as the first row's iGrade, so the header stops at 24 B.
        """
        if len(payload) < 12:
            return
        iType, iCategory, iPage = struct.unpack_from('<iii', payload, 0)
        if iPage < 0:
            return
        b = bytearray()
        b += struct.pack('<6i', 0, 0, iCategory, iPage, iType, 0)
        if iPage == 0:
            # Empty ranking: -100 makes the client print the "no record" string.
            b += struct.pack('<i', -100)
            b += self.gameid.encode().ljust(15, b'\0')[:15]
            b += struct.pack('<i', 0)
        self.send_packet(6154, bytes(b))

    def on_wait_team_list(self, payload):
        """8001 -> 8002 — an OP stream, five-int `OP0_CLEAN` then `OP4_END`.

        C2S is always four ints: `iType, iDir, iFindStartID, iPage` (the exe
        composer `sub_714170` maps its buttons onto iType 0..4).  No team exists
        here, so the page is empty — but the client keeps the old page on screen
        unless it sees `OP0_CLEAN … OP4_END`.

        `iGameMode` in the 20-byte clean frame was added 2006-08-29
        (`CFSGameTeamManager.cpp:335`); the older `SendWaitTeamList` above it
        writes `iOp` alone and would desync this client build.
        """
        iType = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        iPage = struct.unpack_from('<i', payload, 12)[0] if len(payload) >= 16 else 0
        iMode = 1 if iType >= 3 else 0
        game_mode = iType if iType >= 2 else 0
        self.send_packet(8002, struct.pack('<5i', 0, game_mode, iType, iMode, iPage))
        self.send_packet(8002, struct.pack('<i', 4))

    def on_user_ranking(self, payload):
        r"""6158 — exe `sub_7D4820`, six ints between the id and the item array:

            int  iCode          0 only; non-zero stops after these 4 bytes
            char szGameID[15]   read *before* the type ints (source puts one first)
            int  iCharacterType -> sub_57B400 / sub_904100: customize\item\i* base
            int  iFace          -> customize\item\c%d.xml
            int  iPosition      -> sub_7DC090 -> vartexture_position
            int  iTitleIcon     -> sprite_title_icon, `s%d.png`
            int  iFameIcon      -> vartexture_fame_small
            int  iItemNum       loop bound; one plain int per item, no size field
            int  szItem[iItemNum]
            int  seasonRank[17] all -1 = no record
            int  totalRank[10]  all -1; the 2006 source's 21-byte alias is absent
        """
        b = bytearray()
        b += struct.pack('<i', 0)
        b += self.gameid.encode().ljust(15, b'\0')[:15]
        # charType, face, position, titleIcon, fameIcon, iItemNum
        b += struct.pack('<6i', 1, 1, 1, 1, 1, 0)
        b += struct.pack('<17i', *([-1] * 17))
        b += struct.pack('<10i', *([-1] * 10))
        self.send_packet(6158, bytes(b))

    def on_club_rank_list(self, payload):
        """6162 — exe layout: `int iType, iCategory, iNumRank` (no page)."""
        if len(payload) < 8:
            return
        iType, iCategory = struct.unpack_from('<ii', payload, 0)
        self.send_packet(6162, struct.pack('<iii', iType, iCategory, 0))

    def on_club_list(self, payload):
        """6441 `BYTE cnt, BYTE findLen, char find[findLen]` (no rows)."""
        if len(payload) < 2:
            return
        length = payload[1]
        word = payload[2:2 + length]
        self.send_packet(6441, struct.pack('<BB', 0, length) + word)

    def on_club_pr_list(self, payload):
        """6443 `BYTE cnt` + the `strlen+1` echo."""
        if len(payload) < 2:
            return
        length = payload[1]
        word = payload[2:2 + length]
        # `strlen(m_listPageInfo.str)+1` — the NUL is part of the payload, so
        # "no search" is `01 00`, not `00` (`CFSGameUser.cpp:2885`).
        self.send_packet(6443, struct.pack('<BB', 0, length + 1) + word + b'\0')

    def on_check_club_name(self, payload):
        """10013 — `int iResult`, and **1 means the name is free**.

        Official `Process_FSCheckDuplicationClubName` (`CClubProcessPacket.cpp:890`)
        reads the whole 15-byte field (no length prefix) and maps the ODBC answer
        `-10` -> `1` (free), `0` -> `0` (taken).  A name `CheckID` rejects is
        `-1`.  The emulator has no club table, so a well-formed name is "free".
        """
        name = payload[0:15].split(b'\0')[0]
        result = 1 if name and _club_name_ok(name) else -1
        self.send_packet(10013, struct.pack('<i', result))

    def on_club_create(self, payload):
        """6451 `char szClubName[15], BYTE btResult` (2 = CheckID, 3 = points)."""
        name = payload[0:15].ljust(15, b'\0')
        shown = name.split(b'\0')[0].decode('latin1', 'replace')
        if any(ch in shown for ch in ' \t'):
            result = 2          # `CheckID` rejects spaces
        else:
            result = 3          # skill points 0 < CLUB_CREATE_PRICE
        self.send_packet(6451, name + struct.pack('<B', result))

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
            self.tcp_ready = False
            self.loaded_room = rid
        print(f"[{self.addr}] create room {rid} name={name!r} max={uMaxUser}")
        # exe reads 3 ints: iResult, iErrorCode, iUnk
        self.send_packet(3006, struct.pack('<iii', 1, 0, 0))
        # `Process_FSLCreateRoom` then runs SendGameCourt(0) + SendUniformInfo(0)
        # (CLobbyProcessPacket.cpp:492-495).  Mode 0 always emits 6087
        # `S2C_UNIFORM_ENABLE(iEnable)`; no club uniform -> iEnable = 0.
        self.send_packet(6087, struct.pack('<i', 0))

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
        # Process_FSLEnterRoom also runs SendUniformInfo(0) -> 6087 iEnable = 0
        # (CLobbyProcessPacket.cpp:615/706).
        if ok:
            self.send_packet(6087, struct.pack('<i', 0))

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


    # ---- in-room helpers ------------------------------------------------
    def _room(self):
        if self.room is None:
            with ROOM_LOCK:
                if not ROOMS:
                    rid = _NEXT_ROOM[0]
                    _NEXT_ROOM[0] += 1
                    ROOMS[rid] = dict(id=rid, name='Room', passwd='',
                                      max=8, level=1, type=1, status=1,
                                      members=[])
                self.room = next(iter(ROOMS.values()))
        return self.room

    def _room_members(self, room):
        """[(gameid, team)] — the emulator keeps one local user per room."""
        out = []
        for m in room.get('members', []):
            gid = m.get('gameid') or (self.gameid if m.get('id') == self.user_seq
                                      else f"P{m['id']}")
            out.append((gid, m.get('team', 0)))
        if not out:
            out.append((self.gameid or 'Player1', 0))
        return out

    def send_team_member(self, op_user=None):
        """6017 S2C_TEAM_MEMBER_RES: OP0 + OP1*N + OP4 (exe layout)."""
        room = self._room()
        members = self._room_members(room)
        if op_user is None:
            self.send_packet(6017, struct.pack('<ii', 0, -1))
            for i, (gid, team) in enumerate(members):
                self.send_packet(6017, struct.pack('<ii', 1, team)
                                 + _room_user_record(gid, team=team))
            self.send_packet(6017, struct.pack('<ii', 4, -1))
        else:
            self.send_packet(6017, struct.pack('<ii', 1, op_user[1])
                             + _room_user_record(op_user[0], team=op_user[1]))

    # 6020 -> 6017 -------------------------------------------------------
    def on_team_change(self, payload):
        team = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        print(f"[{self.addr}] team change -> team {team}")
        self.send_team_member()

    # 6024 -> 6025/6037 --------------------------------------------------
    # 6022 -> 6023 (+ 6083 iType=0 when the room fills) ------------------
    def on_ready(self, payload):
        """`C2S_READY_REQ` — official `CFSGameRoom` (`CFSGameRoom.cpp:344`).

        Once the chief readies and the room is full the official room starts
        the network check by broadcasting
        `6083 { int iType = 0 ; char szGameID[15] }` (the host's game id) to
        everybody, *then* the host answers with `6084 iType=1`, which the
        server turns into `6083 iType=1 + host IP` (`SendTCPReady`, `:419`).
        """
        iReady = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 1
        print(f"[{self.addr}] ready flag={iReady}")
        self.send_packet(6023, struct.pack('<i', 0))
        if not iReady:
            return
        room = self.room
        if room is None:
            return
        # One-seat rooms are "full" by definition, which is what the test
        # client exercises.  Multi-seat rooms only start once everybody is in.
        if len(room['members']) < min(room.get('max') or 8, 2):
            return
        b = struct.pack('<i', 0) + self.gameid.encode().ljust(15, b'\0')[:15]
        self.send_packet(6083, b)

    def on_play_ready_ok(self, payload):
        room = self._room()
        print(f"[{self.addr}] play ready ok (room {room['id']})")
        # 6025 is only due once, when 6031 (`GameStartReady`) fires; echoing it
        # here as well would put a second copy in front of the 6029 the client
        # is waiting for.
        if room.get('game_started'):
            return
        body = struct.pack('<i', 0)                         # iErrorCode
        body += GAME_IP.encode().ljust(16, b'\0')[:16]      # szIPAddress
        body += struct.pack('<H', GAME_PORT)                # usPort
        body += struct.pack('<i', 1)                        # iNetworkOption = TCP
        self.send_packet(6025, body)

    # 6031 -> 6025 -------------------------------------------------------
    def on_initial_game(self, payload):
        """`Process_FSGInitialGame` (`CRoomProcessPacket.cpp:917`).

        6031 is the client's "load done" ack; the official handler never answers
        it directly — it calls `GameStartReady`, and *that* broadcasts
        `6025 { int iErrorCode = 0, char szIP[16], u16 usPort,
        int iNetworkOption }` once `AllUsersCheck(USER_CHECK_READY)` holds
        (`CFSGameRoom.cpp:1588-1612`).  6030 comes earlier, from `GameLoad()`.
        """
        iSuccess = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        room = self._room()
        members = self._room_members(room)
        print(f"[{self.addr}] initial game success={iSuccess} players={len(members)}")
        if iSuccess == 0:
            return
        if room is not None:
            if room.get('game_started'):
                return          # `if (load != GetFSRoomStatus()) return;`
            room['game_started'] = True
        body = struct.pack('<i', 0)                         # iErrorCode
        body += GAME_IP.encode().ljust(16, b'\0')[:16]      # szIPAddress
        body += struct.pack('<H', GAME_PORT)                # usPort
        body += struct.pack('<i', 1)                        # iNetworkOption = TCP
        self.send_packet(6025, body)

    # 6032 -> 6033 -------------------------------------------------------
    def on_change_game_mode(self, payload):
        if len(payload) >= 8:
            iOp, iGameMode = struct.unpack_from('<ii', payload, 0)
        else:
            iOp, iGameMode = 0, 0
        print(f"[{self.addr}] change game mode op={iOp} mode={iGameMode}")
        if iOp == 1 and len(payload) >= 16:
            iParamIdx, iParam = struct.unpack_from('<ii', payload, 8)
            b = struct.pack('<iiii', 1, iGameMode, 1, iParam)
            print(f"[{self.addr}]   param[{iParamIdx}]={iParam}")
        else:
            b = struct.pack('<iii', 0, iGameMode, 0)
        self.send_packet(6033, b)

    # 6034 -> 4010 + 6041 -----------------------------------------------
    def on_room_info_in_room(self, payload):
        room = self._room()
        print(f"[{self.addr}] room info in room (room {room['id']})")
        self.send_packet(4010, _room_info_in_room_exe(room))
        self.send_packet(6041, struct.pack('<i', 0))

    # 6040 -> 6041 -------------------------------------------------------
    def on_change_court(self, payload):
        iDir = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        print(f"[{self.addr}] change court dir={iDir}")
        self.send_packet(6041, struct.pack('<i', 0))

    # 6044 -> 6045 -------------------------------------------------------
    def on_room_member_req(self, payload):
        if len(payload) >= 8:
            iMode, iRoomID = struct.unpack_from('<ii', payload, 0)
        else:
            iMode, iRoomID = 0, 0
        room = self._room()
        members = self._room_members(room)
        print(f"[{self.addr}] room member req mode={iMode} room={iRoomID}")
        b = bytearray()
        b += struct.pack('<iii', iMode, room['id'], len(members))
        for gid, _team in members:
            b += gid.encode().ljust(15, b'\0')[:15]
            b += struct.pack('<i', 1)
        self.send_packet(6045, bytes(b))

    # 6048 -> 6049 (+ 6050 once everybody reported) ----------------------
    def on_user_ipaddress(self, payload):
        print(f"[{self.addr}] user ip address reported ({len(payload)} bytes)")
        b = struct.pack('<i', 1)                            # iNetworkCode = UDP
        b += GAME_IP.encode().ljust(16, b'\0')[:16]
        b += struct.pack('<H', GAME_PORT)
        self.send_packet(6049, b)
        # `CFSGameRoom::SendUserIPInfo` (`CFSGameRoom.cpp:3095`) only emits
        # `6050 { int iNum ; N × ( szGameID[15] + 4 × (szIP[16] + u16) ) }`
        # inside `if ( AllUsersCheck(USER_CHECK_IP) )` — i.e. after **every**
        # member has reported.  A room where only one of two seats answered
        # must stay silent here, exactly like the official server.
        room = self.room
        if room is None or len(room['members']) > 1:
            return
        rec = struct.pack('<i', 1)
        rec += self.gameid.encode().ljust(15, b'\0')[:15]
        for _i in range(4):
            rec += GAME_IP.encode().ljust(16, b'\0')[:16]
            rec += struct.pack('<H', GAME_PORT)
        self.send_packet(6050, rec)

    # 6058 -> 6059 / 6060 (per-team state machine) ------------------------
    def on_start_halftime(self):
        """`CFSGameRoom::SendStartHalfTime` -> `CFSGameTeam::SendStartHalfTime`
        (`CFSGameTeam.cpp:2400`).

        Each **team** keeps its own `m_iHalfTimeStatus`: the first request for a
        team answers `6059 BYTE bStatus` (0 = home side asked, 1 = away side),
        the second answers an empty `6060`, and every later one is ignored.
        The official code only runs this for a team chief, and broadcasts to
        the team, so with one player per team that is one packet each.
        """
        room = self.room
        if room is None:
            return
        team = self.halftime_stage.setdefault('team', 0)
        stage = self.halftime_stage.get(team, 0)
        if stage == 0:
            self.halftime_stage[team] = 1
            self.send_packet(6059, struct.pack('<B', team & 0xFF))
        elif stage == 1:
            self.halftime_stage[team] = 2
            self.send_packet(6060, b'')
        # stage 2 -> silent, exactly like the official `else return;`

    # 70xx thumbnail record ---------------------------------------------
    def on_score_add(self, payload):
        """6028 `C2S_SCORE_ADD_REQ(DWORD userID, DWORD delta, int shootTime)`.

        Answers 6029 immediately, then runs `CheckThumbnailRecord`
        (`CRoomProcessPacket.cpp:1092-1093`: a 2/3-pointer checks RANK_POINT /
        RANK_3POINT).  The prototype has no per-player game record, so only the
        room-wide best counters of the *local* player are tracked.
        """
        delta = struct.unpack_from('<i', payload, 4)[0] if len(payload) >= 8 else 0
        self.send_packet(6029, struct.pack('<i', 0))
        if delta not in (2, 3):
            return
        cat = 0 if delta == 2 else 1                     # RANK_POINT / RANK_3POINT
        self.thumb_points[cat] += delta                  # point2 / point3 totals
        total = self.thumb_points[0] + self.thumb_points[1]
        value = self.thumb_points[0] if cat == 0 else self.thumb_points[1]
        if cat == 0:
            if total < 6:                                # THUMBNAIL_MIN_POINT
                return
            value = total
        else:
            if value < 9:                                # THUMBNAIL_MIN_POINT3
                if total < 6:
                    return
                cat, value = 0, total                    # official fallback
        if self.thumb_max[cat] >= value:
            return
        self.thumb_max[cat] = value
        self.thumb_turn += 1
        if self.thumb_turn % 3 != 0:
            return
        self.thumb_turn = 0
        b = (self.gameid or '').encode().ljust(15, b'\0')[:15]
        b += struct.pack('<iiii', 1, 0, cat, self.thumb_max[cat])
        self.send_packet(7043, b)

    # 81xx duplicate gameid ---------------------------------------------
    def _dup_target(self):
        """The character 8100 reports: the *other* slot of this login account.

        The prototype has one character per connection, so it reports its own
        and `8104` renames it.
        """
        gid = self.gameid or ''
        return 0, gid

    def on_get_duplication_gameid(self):
        """8100 -> 8101 `BYTE found[, BYTE camp, int slot, char id[15],
        int lv, int pos]`.  Not found is a *single* zero byte (official
        `Process_FSGetDuplicationGameID`, `CFSLoginThread.cpp:3343`)."""
        slot, gid = self._dup_target()
        if not gid:
            self.send_packet(8101, b'\0')
            return
        b = bytes([1, 0])                              # btResult, bCamp
        b += struct.pack('<i', slot)
        b += gid.encode().ljust(15, b'\0')[:15]
        b += struct.pack('<ii', 1, 0)                  # iLevel, iPosition
        self.send_packet(8101, b)

    def _dup_name(self, payload):
        """`int iGameIDIndex, char szGameID[15]` = the 21 B request of 8102/8104."""
        slot = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        name = payload[4:19].split(b'\0')[0].decode('latin1')
        return slot, name

    def on_check_duplication_gameid(self, payload):
        """8102 -> 8103 `int iResult`: 1 = free, 0 = taken, -1 = invalid."""
        _slot, name = self._dup_name(payload)
        self.send_packet(8103, struct.pack('<i', 1 if _gameid_ok(name) else -1))

    def on_set_duplication_gameid(self, payload):
        """8104 -> 8105 `int iResult`: 1 = renamed, 0 = refused, -1 = invalid."""
        _slot, name = self._dup_name(payload)
        if not _gameid_ok(name):
            self.send_packet(8105, struct.pack('<i', -1))
            return
        self.gameid = name
        self.send_packet(8105, struct.pack('<i', 1))

    # 6052 -> 6025 (iSuccess = -1) ---------------------------------------
    def on_game_start_fail(self):
        """Client's load screen failed.  `CFSGameRoom::ProcessGameStartFail`
        (`CFSGameRoom.cpp:2208`) only fires while the room is `load`, broadcasts
        `6025 { int -1, szIP[16], u16 port, iNetworkOption }` and drops everybody
        back to the wait room.  The emulator keeps the full 6025 shape so the
        client's reader never sees a short record.
        """
        room = self._room()
        # Official gate: only during load (`GetFSRoomStatus() == load`, i.e.
        # after 6030 `MakeLoadData`, before the 6031 ack finished the start).
        if room is None or not room.get('loaded') or room.get('game_started'):
            return
        body = struct.pack('<i', -1)
        body += GAME_IP.encode().ljust(16, b'\0')[:16]
        body += struct.pack('<H', GAME_PORT)
        body += struct.pack('<i', 1)
        self.send_packet(6025, body)

    # 6053 -> 6054 -------------------------------------------------------
    def on_change_room_pass(self, payload):
        pwd = payload[0:17].split(b'\0')[0].decode('latin1', 'replace') \
            if len(payload) >= 17 else ''
        room = self._room()
        room['passwd'] = pwd
        print(f"[{self.addr}] change room password -> {pwd!r}")
        self.send_packet(6054, pwd.encode().ljust(17, b'\0')[:17])

    # 6055 -> 6056 -------------------------------------------------------
    def on_change_position(self, payload):
        slot, pos = struct.unpack_from('<hh', payload, 0) if len(payload) >= 4 else (0, 0)
        print(f"[{self.addr}] change position slot={slot} pos={pos}")
        self.send_packet(6056, struct.pack('<hh', slot, pos))

    # 6065 -> 6066 -------------------------------------------------------
    def on_useritem_list(self, payload):
        # exe sends 3 ints (iCategory, iPage, iOp=0); official reads 2
        iCategory = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        iPage = struct.unpack_from('<i', payload, 4)[0] if len(payload) >= 8 else 0
        print(f"[{self.addr}] user item list cat={iCategory} page={iPage}")
        self.send_packet(6066, struct.pack('<iii', 0, iPage, 0))

    # 6067 -> 6068 -------------------------------------------------------
    def on_shopitem_list(self, payload):
        iKind = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        iCategory = struct.unpack_from('<i', payload, 4)[0] if len(payload) >= 8 else 0
        iPage = struct.unpack_from('<i', payload, 8)[0] if len(payload) >= 12 else 0
        print(f"[{self.addr}] shop item list kind={iKind} cat={iCategory} page={iPage}")
        self.send_packet(6068, struct.pack('<iiii', 0, iKind, iPage, 0))

    # 6069 -> 6070 -------------------------------------------------------
    def on_item_select(self, payload):
        iItemNum = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        print(f"[{self.addr}] item select count={iItemNum} ({len(payload)}B)")
        self.send_packet(6070, struct.pack('<iiii', 0, 0, 0, 0))

    # 6084 -> 6083 / 6030 ---------------------------------------------------
    def on_tcp_ready(self, payload):
        """`Process_FSRRequestTCPReady` (`CRoomProcessPacket.cpp:642`).

        `iType == 0` asks the host to announce itself -> `SendTCPReady`
        (`CFSGameRoom.cpp:419`) broadcasts `6083 { int iType = 1 ; char IP[16] }`.
        `iType == 1` only does `pUser->SetTCPCheck(TRUE)`; the room then moves on
        when `AllUsersCheck(USER_CHECK_TCPREADY)` is true (`:1606`), which is what
        `GameLoad()` waits for before sending `6030 S2C_INITIALGAME_REQ`.
        A single-seat room satisfies that check immediately.
        """
        iType = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        print(f"[{self.addr}] tcp connect ready type={iType}")
        if iType == 0:
            b = struct.pack('<i', 1)                        # iType = 1
            b += GAME_IP.encode().ljust(16, b'\0')[:16]    # host local IP
            self.send_packet(6083, b)
            return
        if iType == 1:
            self.tcp_ready = True
            self._maybe_game_load()

    def _maybe_game_load(self):
        """`GameLoad()` (`CFSGameRoom.cpp:914`) — 6030 + the 6031 handshake."""
        room = self.room
        if room is None or not self.tcp_ready:
            return
        members = self._room_members(room)
        if len(members) > 1:
            return          # every seat must report USER_CHECK_TCPREADY
        if room.get('loaded'):
            return
        room['loaded'] = True
        b = bytearray()
        b += struct.pack('<i', len(members))
        for gid, _team in members:
            b += _load_record(gid)
        b += struct.pack('<i', 0)                           # iPairCount
        b += struct.pack('<i', 0)                           # iUnk
        self.send_packet(6030, bytes(b))

    # 6085 -> (game start) ------------------------------------------------
    def on_game_start_ok(self, payload):
        """`CFSGameRoom::GameStartOK` (`CFSGameRoom.cpp:2010`).

        It only rolls the bonus modes (`CheckGameBonusMode`, plus an event draw
        that the official build gates behind `GetGameModePlayerNum() >= 6`);
        6086 `S2C_GAME_BONUS_NOTICE_REQ` is not sent from here at all, so a
        normal 1:1 room answers nothing.
        """
        iShootSeed = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        print(f"[{self.addr}] game start ok shootSeed={iShootSeed}")

    # 6089 -> 6087 + 6090 ------------------------------------------------
    def on_select_uniform(self, payload):
        """`CFSGameTeam::ProcessUniform` (`CFSGameTeam.cpp:1940`).

        `iMode == 1` (an answer to 6089) sends *only* 6090, and only when the
        club-uniform flag actually flips: `iType == 1` needs `m_iClubUniformCode
        > 0` and `iType == 0` needs `m_bUseClubUniform == true`.  The emulator
        has no club uniforms, so both directions are silent -- 6087 belongs to
        `iMode == 0` (room entry), it is never a reply to 6089.
        """
        iType = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        print(f"[{self.addr}] select uniform type={iType} (no club uniform -> silent)")

    # 6105 -> 6106 -------------------------------------------------------
    def on_skill_list(self, payload):
        iCategory = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        iPage = struct.unpack_from('<i', payload, 4)[0] if len(payload) >= 8 else 0
        print(f"[{self.addr}] skill list cat={iCategory} page={iPage}")
        self.send_packet(6106, struct.pack('<iii', iCategory, iPage, 0))

    # 6107 -> 6108 -------------------------------------------------------
    def on_buy_skill(self, payload):
        iCategory = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        iTrainingNo = struct.unpack_from('<i', payload, 4)[0] if len(payload) >= 8 else 0
        print(f"[{self.addr}] buy skill cat={iCategory} no={iTrainingNo}")
        self.send_packet(6108, struct.pack('<iii', 0, iCategory, iTrainingNo))

    # 6117 -> 6118 -------------------------------------------------------
    def on_insert_slot(self, payload):
        iType = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        iSkillNo = struct.unpack_from('<i', payload, 4)[0] if len(payload) >= 8 else 0
        print(f"[{self.addr}] insert to slot type={iType} skill={iSkillNo}")
        self.send_packet(6118, struct.pack('<iiii', 0, iType, iSkillNo, 0))

    # 6119 -> 6120 -------------------------------------------------------
    def on_insert_inventory(self, payload):
        iKind = struct.unpack_from('<i', payload, 0)[0] if len(payload) >= 4 else 0
        iOp = struct.unpack_from('<i', payload, 4)[0] if len(payload) >= 8 else 0
        print(f"[{self.addr}] insert to inventory kind={iKind} op={iOp}")
        self.send_packet(6120, struct.pack('<iii', 0, iKind, iOp))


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
