#!/usr/bin/env python3
"""Loopback end-to-end smoke test for the FreeStyle TW bring-up server.

Run from repo root:
    python3 -m unittest server.test_smoke -v
"""
from __future__ import annotations

import asyncio
import struct
import unittest

from server.fs_server import ChannelInfo, FreeStyleServer, GameRoom, ServerConfig
from server.protocol import (
    CLIENT_VERSION,
    TCPPacketCoder,
    CharSummary,
    build_handshake_11,
    cstr,
    decode_plain_header,
    encode_plain,
    parse_handshake_11,
    read_cstr,
)


class WireClient:
    """Real-socket client speaking the exact handshake + CTCPPacketCoder stream format."""

    def __init__(self):
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.coder: TCPPacketCoder | None = None

    async def connect(self, port: int) -> None:
        self.reader, self.writer = await asyncio.open_connection("127.0.0.1", port)
        # 1. plaintext 10 (0B)
        self.writer.write(encode_plain(10, b""))
        await self.writer.drain()
        # 2. plaintext 11 (20B)
        hdr = await self.reader.readexactly(8)
        pid, length = decode_plain_header(hdr)
        assert pid == 11, f"expected 11, got {pid}"
        body = await self.reader.readexactly(length)
        skey, ckey = parse_handshake_11(body)
        # 3. plaintext 12 (0B)
        self.writer.write(encode_plain(12, b""))
        await self.writer.drain()
        self.coder = TCPPacketCoder(skey, ckey)

    def send(self, pid: int, payload: bytes = b"") -> None:
        assert self.coder is not None
        self.writer.write(self.coder.client_send(pid, payload))

    async def recv(self) -> tuple[int, bytes]:
        assert self.coder is not None and self.reader is not None
        hdr = await asyncio.wait_for(self.reader.readexactly(8), 3.0)
        length = self.coder.peek_s2c_len(self.coder.s2c, hdr)
        body = await asyncio.wait_for(self.reader.readexactly(length), 3.0) if length else b""
        return self.coder.client_recv(hdr + body)

    async def expect(self, pid: int) -> bytes:
        got_pid, payload = await self.recv()
        if got_pid != pid:
            raise AssertionError(f"expected S->C {pid}, got {got_pid} ({len(payload)}B: {payload[:64].hex()})")
        return payload

    async def collect_until(self, stop_pid: int, stop_op: int | None = None) -> list[tuple[int, bytes]]:
        out: list[tuple[int, bytes]] = []
        while True:
            pid, payload = await self.recv()
            out.append((pid, payload))
            if pid == stop_pid and (stop_op is None or struct.unpack_from("<i", payload, 0)[0] == stop_op):
                return out

    async def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except (ConnectionError, OSError):
                pass
            self.writer = None


def build_1003(account: str, password: str = "pw", version: bytes = CLIENT_VERSION) -> bytes:
    """sub_5F5330 (0x005F5330, L261502): 246B layout."""
    p = bytearray(246)
    p[0:41] = cstr(account, 41)
    struct.pack_into("<I", p, 41, 1)
    p[45:66] = cstr(password, 21)
    p[70:85] = cstr("127.0.0.1", 15)
    p[151:188] = cstr("", 37)
    p[188:204] = version.ljust(16, b"\x00")[:16]
    p[205:221] = cstr("127.0.0.1", 16)
    p[225:246] = cstr(account, 21)
    return bytes(p)


class SmokeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.cfg = ServerConfig(host="127.0.0.1", port=0, advertise_ip="127.0.0.1")
        self.server = FreeStyleServer(self.cfg)
        await self.server.start()
        self.clients: list[WireClient] = []

    async def asyncTearDown(self) -> None:
        for c in self.clients:
            await c.close()
        await self.server.stop()

    async def new_client(self, port: int | None = None) -> WireClient:
        c = WireClient()
        await c.connect(self.cfg.port if port is None else port)
        self.clients.append(c)
        return c

    async def do_switch(self, c: WireClient, ip: str, port: int) -> WireClient:
        """Client-side 6121 -> 6122(1) -> 6081 -> 6082(1) -> reconnect."""
        c.send(6121, b"")
        p = await c.expect(6122)
        self.assertEqual(len(p), 4)
        self.assertEqual(struct.unpack_from("<I", p, 0)[0], 1)
        c.send(6081, struct.pack("<I", 0))
        p = await c.expect(6082)
        self.assertEqual(struct.unpack_from("<I", p, 0)[0], 1)
        await c.close()
        nxt = await self.new_client(port)
        self.assertEqual(ip, "127.0.0.1")
        return nxt

    async def channel_to_redirect(self, c: WireClient, account: str) -> tuple[str, int]:
        """Real client Channel -> ChannelList -> 6009 Slot B redirect chain (docs/06)."""
        # Channel OnShow: 6134 -> 6135 -> 6099{-1} -> 6100
        c.send(6134, b"")
        p = await c.expect(6135)
        self.assertEqual(len(p), 16)
        char_cnt, can_create, acct_lv, _ = struct.unpack("<iiii", p)
        self.assertEqual(char_cnt, 1)
        self.assertEqual(can_create, 1)
        c.send(6099, struct.pack("<i", -1))
        p = await c.expect(6100)
        res, slot0, st0, st1 = struct.unpack_from("<iiii", p, 0)
        self.assertEqual((res, slot0, st1), (0, 0, 1))
        self.assertEqual(len(p), 83)  # 0 items -> 83 + 4*0
        char_type = struct.unpack_from("<i", p, 47)[0]
        self.assertIn(char_type, range(1, 6))

        # button_multiplay: optional 8740 (0B, no reply), then ChannelList OnShow: 6008 -> 6007
        c.send(8740, b"")
        c.send(6008, struct.pack("<i", 0))
        p = await c.expect(6007)
        tab, nch = struct.unpack_from("<iI", p, 0)
        self.assertEqual(tab, 0)
        self.assertEqual(nch, 3)
        self.assertEqual(len(p), 8 + 78 * nch)
        ch_id = struct.unpack_from("<i", p, 8)[0]
        max_load = struct.unpack_from("<i", p, 8 + 49)[0]
        is_open = p[8 + 63]
        self.assertGreater(max_load, 0)
        self.assertNotEqual(is_open, 0)

        # Select channel: 15401{account[41]} -> 15402{1} -> 6010{ch_id, 17B zeros} -> 6009 (39B)
        c.send(15401, cstr(account, 41))
        p = await c.expect(15402)
        self.assertEqual(struct.unpack("<i", p), (1,))
        c.send(6010, struct.pack("<i", ch_id) + b"\x00" * 17)
        p = await c.expect(6009)
        self.assertEqual(len(p), 39)
        res, = struct.unpack_from("<i", p, 0)
        self.assertEqual(res, 0)
        ip = read_cstr(p[19:35])
        port, = struct.unpack_from("<I", p, 35)
        return ip, port

    async def enter_lobby(self, account: str, port: int | None = None) -> WireClient:
        c = await self.new_client(port)
        c.send(1003, build_1003(account))
        p = await c.expect(1004)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 0)
        ip, redir_port = await self.channel_to_redirect(c, account)
        lobby = await self.do_switch(c, ip, redir_port)
        lobby.send(6385, b"")
        await lobby.expect(1024)
        return lobby

    async def recv_room_init(self, c: WireClient) -> tuple[bytes, bytes, bytes, list[bytes]]:
        """Read 8024 + 6041 + 6033 + 6017 op=0 + (op=1 ...)+ op=4 sent in reply to 6018."""
        p8024 = await c.expect(8024)
        p6041 = await c.expect(6041)
        p6033 = await c.expect(6033)
        p0 = await c.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p0, 0)[0], 0)
        adds: list[bytes] = []
        while True:
            pid, payload = await c.recv()
            self.assertEqual(pid, 6017)
            op = struct.unpack_from("<i", payload, 0)[0]
            if op == 4:
                break
            self.assertEqual(op, 1)
            adds.append(payload)
        return p8024, p6041, p6033, adds

    async def await_lobby_self(self, c: WireClient, account: str) -> None:
        """Drain until c's own 6017 op=1 arrives, skipping peer joins / 8002 announcements."""
        my_name = self.server.accounts[account].current_char().name
        while True:
            pid, pl = await c.recv()
            if pid == 6017 and len(pl) >= 23 and struct.unpack_from("<i", pl, 0)[0] == 1:
                if read_cstr(pl[8:23]) == my_name:
                    return

    # -- tests --------------------------------------------------------------

    async def test_full_login_char_channel_lobby_flow(self) -> None:
        c = await self.new_client()

        # Heartbeat before login
        c.send(20000, b"")
        self.assertEqual(await c.expect(20001), b"")

        # Login
        c.send(1003, build_1003("smoke_acct"))
        p = await c.expect(1004)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 0)
        self.assertEqual(len(p), 85)  # 77 + 8*1 channel load entry
        uid, acct_type, flag1, flag2, cnt = struct.unpack_from("<IIBBI", p, 25)
        self.assertGreater(uid, 0)
        self.assertLess(acct_type, 4)
        self.assertEqual(cnt, 1)
        self.assertEqual(read_cstr(p[4:25]), "smoke_acct")

        ip, port = await self.channel_to_redirect(c, "smoke_acct")
        self.assertEqual(port, self.cfg.port)

        # Switch server and enter Lobby via 6385
        lobby = await self.do_switch(c, ip, port)
        lobby.send(6385, b"")
        p = await lobby.expect(1024)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 0)
        p = await lobby.expect(6017)
        op, owner = struct.unpack_from("<ii", p, 0)
        self.assertEqual(op, 1)
        self.assertEqual(owner, uid)
        self.assertEqual(len(p), 150)  # 0 items -> 150 + 4*0
        # Client-side safety invariants (sub_57B400 char_type 1..5, B0BE80 tail):
        item_cnt, = struct.unpack_from("<i", p, 65)
        char_type, height = struct.unpack_from("<ii", p, 53)[0], struct.unpack_from("<i", p, 61)[0]
        k12, = struct.unpack_from("<i", p, 126 + 4 * item_cnt)
        k248, = struct.unpack_from("<i", p, 142 + 4 * item_cnt)
        self.assertIn(char_type, range(1, 6))
        self.assertGreater(height, 0)
        self.assertLessEqual(k12, 0)
        self.assertLessEqual(k248, 0)

        # Heartbeat while in lobby + codec state stays synchronized over many frames
        for _ in range(25):
            lobby.send(20000, b"")
            self.assertEqual(await lobby.expect(20001), b"")

        # Explicit 6016 refresh
        lobby.send(6016, struct.pack("<I", 0))
        p = await lobby.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 1)

        # Lobby OnInit room list request: 8001 -> 8002(0) [20B] + 8002(4) [4B] + 6017 sync
        lobby.send(8001, struct.pack("<iii", 0, 0, 1))
        frames = await lobby.collect_until(6017, stop_op=4)
        self.assertEqual([pid for pid, _ in frames[:2]], [8002, 8002])
        self.assertEqual(len(frames[0][1]), 20)
        self.assertEqual(struct.unpack("<i", frames[1][1]), (4,))
        self.assertEqual([struct.unpack_from("<i", pl, 0)[0] for pid, pl in frames[2:]], [0, 1, 4])

    async def test_channel_9184_slot_c_and_back_to_slot_a(self) -> None:
        c = await self.new_client()
        c.send(1003, build_1003("chan_acct"))
        await c.expect(1004)

        # Request channel (9184) -> 24B Slot C redirect
        c.send(9184, struct.pack("<II", 1, 0))
        p = await c.expect(9185)
        self.assertEqual(len(p), 24)
        res, = struct.unpack_from("<i", p, 0)
        ip = read_cstr(p[4:20])
        port, = struct.unpack_from("<I", p, 20)
        self.assertEqual((res, ip, port), (0, "127.0.0.1", self.cfg.port))

        # Hop to Slot C -> client sends 6385
        lobby = await self.do_switch(c, ip, port)
        lobby.send(6385, b"")
        await lobby.expect(1024)
        await lobby.expect(6017)

        # Leave lobby back to Slot A: 6121->6122->6081->6082, then client sends 1023
        back = await self.do_switch(lobby, ip, port)
        req1023 = bytearray(230)
        req1023[0:41] = cstr("chan_acct", 41)
        req1023[151:188] = cstr("", 37)
        req1023[188:204] = CLIENT_VERSION
        req1023[209:230] = cstr("chan_acct", 21)
        back.send(1023, bytes(req1023))
        p = await back.expect(1004)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 0)
        # 20B Channel format also satisfies the 8B Lobby reader ({i32 0, u32 flag}).
        self.assertEqual(len(p), 20)
        self.assertEqual(struct.unpack_from("<iI", p, 0), (0, 0))

        # Back in Channel layer, character slots work again
        back.send(6134, b"")
        p = await back.expect(6135)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 1)

    async def test_version_and_char_errors(self) -> None:
        bad = await self.new_client()
        bad.send(1003, build_1003("old_ver", version=b"0000000000000000"))
        p = await bad.expect(1004)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], -11)

        ok = await self.new_client()
        ok.send(1003, build_1003("err_acct"))
        await ok.expect(1004)
        # Unknown channel id in 6010 -> 6009(-1 T_MSG_MATCH_034) (39B)
        ok.send(6010, struct.pack("<i", 99) + b"\x00" * 17)
        p = await ok.expect(6009)
        self.assertEqual(len(p), 39)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], -1)
        # Closed channel -> 6009(-1); level outside [min,max] -> 6009(-23 T_MSG_MATCH_018)
        orig_chans = self.server.channels
        try:
            self.server.channels = [
                ChannelInfo(channel_id=10, name="Closed", is_open=0),
                ChannelInfo(channel_id=11, name="HighLv", min_level=20, max_level=50),
            ]
            ok.send(6010, struct.pack("<i", 10) + b"\x00" * 17)
            self.assertEqual(struct.unpack_from("<i", await ok.expect(6009), 0)[0], -1)
            ok.send(6010, struct.pack("<i", 11) + b"\x00" * 17)
            self.assertEqual(struct.unpack_from("<i", await ok.expect(6009), 0)[0], -23)
        finally:
            self.server.channels = orig_chans
        # Session must stay alive after an error packet
        ok.send(6134, b"")
        await ok.expect(6135)

        # Create character: 172B with name @70 -> 1032(0); duplicate name -> 1032(-3)
        req1031 = bytearray(172)
        req1031[70:85] = cstr("Second", 15)
        ok.send(1031, bytes(req1031))
        p = await ok.expect(1032)
        self.assertEqual(struct.unpack("<i", p), (0,))
        self.assertEqual([c.name for c in self.server.accounts["err_acct"].chars], ["TestPlayer", "Second"])
        ok.send(1031, bytes(req1031))
        p = await ok.expect(1032)
        self.assertEqual(struct.unpack("<i", p), (-3,))
        # 6135 now reports 2 characters
        ok.send(6134, b"")
        p = await ok.expect(6135)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 2)
        # Regression (docs/08): background 6099 chain fetch must NOT overwrite selected_char.
        acct = self.server.accounts["err_acct"]
        acct.selected_char = 0
        for slot_arg in (-1, 0):
            ok.send(6099, struct.pack("<i", slot_arg))
            self.assertGreaterEqual(len(await ok.expect(6100)), 83)
        self.assertEqual(acct.selected_char, 0)

    async def test_multi_client_lobby_presence_chat_and_gm(self) -> None:
        a = await self.enter_lobby("alice")
        p = await a.expect(6017)
        self.assertEqual(struct.unpack_from("<ii", p, 0), (1, 1001))

        # Bob logs in with a distinct default character name.
        b0 = await self.new_client()
        b0.send(1003, build_1003("bob"))
        await b0.expect(1004)
        self.server.accounts["bob"].chars[0] = CharSummary(char_id=1, name="BobChar", level=10)
        ip, port = await self.channel_to_redirect(b0, "bob")
        b = await self.do_switch(b0, ip, port)
        b.send(6385, b"")
        await b.expect(1024)
        # Bob receives Alice first, then himself; Alice receives Bob's join.
        b_names = set()
        for _ in range(2):
            p = await b.expect(6017)
            self.assertEqual(struct.unpack_from("<i", p, 0)[0], 1)
            b_names.add(read_cstr(p[8:23]))
        self.assertEqual(b_names, {"TestPlayer", "BobChar"})
        p = await a.expect(6017)
        self.assertEqual(read_cstr(p[8:23]), "BobChar")

        # Auto-uniquified default names for a third account using TestPlayer as well
        self.assertEqual(self.server.get_or_create_account("carol", "127.0.0.1").chars[0].name, "TestPlayer2")

        # Lobby broadcast chat
        msg = "哈囉大廳".encode("cp950")
        a.send(5001, struct.pack("<iI", 0, len(msg)) + msg + b"\x00")
        for c in (a, b):
            p = await c.expect(5002)
            ctype, is_gm = struct.unpack_from("<iB", p, 0)
            self.assertEqual((ctype, is_gm), (0, 0))
            self.assertEqual(read_cstr(p[5:20]), "TestPlayer")
            mlen, = struct.unpack_from("<I", p, 20)
            self.assertEqual(p[24 : 24 + mlen], msg)

        # Whisper (chat_type=3 carries char[15] target)
        w = b"psst"
        b.send(5001, struct.pack("<i", 3) + cstr("TestPlayer", 15) + struct.pack("<I", len(w)) + w + b"\x00")
        for c in (a, b):
            p = await c.expect(5002)
            self.assertEqual(struct.unpack_from("<iB", p, 0), (3, 0))
            self.assertEqual(read_cstr(p[5:20]), "BobChar")
            self.assertEqual(p[24:29], b"psst\x00")

        # GM command: level change (op=1 -> 12B reply) and BP change (op=4 -> 12B reply)
        a.send(40001, struct.pack("<iii", 1, 45, -1))
        p = await a.expect(40000)
        self.assertEqual(struct.unpack("<iii", p), (1, 1, 45))
        self.assertEqual(self.server.accounts["alice"].chars[0].level, 45)
        a.send(40001, struct.pack("<iii", 4, 77777, -1))
        p = await a.expect(40000)
        self.assertEqual(struct.unpack("<iii", p), (4, 1, 77777))

        # Bob disconnects -> Alice receives 6017 op=3 removal (23B)
        await b.close()
        p = await a.expect(6017)
        self.assertEqual(len(p), 23)
        self.assertEqual(struct.unpack_from("<ii", p, 0), (3, 0))
        self.assertEqual(read_cstr(p[8:23]), "BobChar")

    async def test_room_lifecycle_two_clients(self) -> None:
        a = await self.enter_lobby("alice")
        await a.expect(6017)  # Alice lobby avatar
        b0 = await self.new_client()
        b0.send(1003, build_1003("bob"))
        await b0.expect(1004)
        self.server.accounts["bob"].chars[0] = CharSummary(char_id=1, name="BobChar", level=10)
        ip, port = await self.channel_to_redirect(b0, "bob")
        b = await self.do_switch(b0, ip, port)
        b.send(6385, b"")
        await b.expect(1024)
        await b.expect(6017)  # Alice
        await b.expect(6017)  # Bob
        await a.expect(6017)  # Bob join announce

        # 1. Alice creates a room with 8005{i32 1} (4B)
        a.send(8005, struct.pack("<i", 1))
        p = await a.expect(8006)
        self.assertEqual(len(p), 13)
        req_type, res, room_no, kind = struct.unpack("<iiiB", p)
        self.assertEqual((req_type, res, kind), (1, 0, 0))
        self.assertEqual(room_no, 1)

        # Bob (still in Lobby) gets 8002 subcmd 1 (101B) + subcmd 4 (4B) room announcement
        p = await b.expect(8002)
        self.assertEqual(len(p), 101)
        self.assertEqual(struct.unpack_from("<ii", p, 0), (1, room_no))
        self.assertEqual(struct.unpack_from("<i", p, 86)[0], 0)  # waiting state
        self.assertEqual(await b.expect(8002), struct.pack("<i", 4))

        # 2. Room OnInit: Alice sends 6018{0} -> settings + roster (1 member)
        a.send(6018, struct.pack("<i", 0))
        p8024, p6041, p6033, adds = await self.recv_room_init(a)
        # sub_8132F0 cursor: @0 room_no, @4 i32(room+1960), @8 title[33], @41 pass[17],
        # @58 flag, @62 5x(u16,u16), @82 skip4, @86 max_players, @90 u16 room_kind -> 105B.
        self.assertEqual(len(p8024), 105)
        self.assertEqual(struct.unpack_from("<i", p8024, 0)[0], room_no)
        self.assertEqual(read_cstr(p8024[8:41]), "TestPlayer's Room")
        self.assertEqual(struct.unpack_from("<i", p8024, 86)[0], 6)  # mgr+4752 max_players
        self.assertEqual(struct.unpack_from("<H", p8024, 90)[0], 0)  # mgr+4828 room_kind
        self.assertEqual(struct.unpack("<i", p6041), (1,))
        self.assertEqual(len(p6033), 24)
        self.assertEqual(len(adds), 1)
        team, chief, ready = struct.unpack_from("<i", adds[0], 4)[0], struct.unpack_from("<i", adds[0], 23)[0], struct.unpack_from("<i", adds[0], 27)[0]
        slot = struct.unpack_from("<i", adds[0], 130)[0]
        self.assertEqual((team, chief, ready, slot), (0, 1, 0, 0))

        # 3. Bob joins 8005{0, room_no} (8B) -> 8006(0) then 6018 -> roster of 2
        b.send(8005, struct.pack("<ii", 0, room_no))
        p = await b.expect(8006)
        self.assertEqual(struct.unpack("<iiiB", p), (0, 0, room_no, 0))
        b.send(6018, struct.pack("<i", 0))
        _, _, _, b_adds = await self.recv_room_init(b)
        self.assertEqual({read_cstr(x[8:23]) for x in b_adds}, {"TestPlayer", "BobChar"})
        bob_add = next(x for x in b_adds if read_cstr(x[8:23]) == "BobChar")
        self.assertEqual(struct.unpack_from("<i", bob_add, 4)[0], 1)   # away team
        self.assertEqual(struct.unpack_from("<i", bob_add, 130)[0], 5)  # right slot 5
        # Alice receives Bob's op=1 join
        p = await a.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 1)
        self.assertEqual(read_cstr(p[8:23]), "BobChar")

        # 4a. Room normal chat (tab 0 -> chat_type=9, sub_825E40 L506268) broadcasts to all
        msg = "準備好了嗎".encode("cp950")
        b.send(5001, struct.pack("<iI", 9, len(msg)) + msg + b"\x00")
        for c in (a, b):
            p = await c.expect(5002)
            self.assertEqual(struct.unpack_from("<iB", p, 0), (9, 0))
            self.assertEqual(read_cstr(p[5:20]), "BobChar")

        # 4b. Team chat (tab 2 -> chat_type=4): Bob is team 1, Alice is team 0 -> only Bob gets it;
        # Alice's next packet must be the following room chat (not the team message).
        secret = b"team only"
        b.send(5001, struct.pack("<iI", 4, len(secret)) + secret + b"\x00")
        p = await b.expect(5002)
        self.assertEqual(struct.unpack_from("<iB", p, 0), (4, 0))
        self.assertEqual(p[24:34], secret + b"\x00")
        a.send(5001, struct.pack("<iI", 9, 2) + b"ok\x00")
        for c in (a, b):
            p = await c.expect(5002)
            self.assertEqual(struct.unpack_from("<iB", p, 0), (9, 0))
            self.assertEqual(p[24:27], b"ok\x00")

        # 5. Bob switches team to 0 -> 6021(0) + 43B 6017 op=2 on both clients
        b.send(6020, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await b.expect(6021)), (0,))
        for c in (a, b):
            p = await c.expect(6017)
            self.assertEqual(len(p), 43)
            self.assertEqual(struct.unpack_from("<ii", p, 0), (2, 0))
            self.assertEqual(read_cstr(p[8:23]), "BobChar")
            self.assertEqual(struct.unpack_from("<i", p, 39)[0], 1)  # home slot 1
        # Switch back to away team 1 -> slot 5
        b.send(6020, struct.pack("<i", 1))
        self.assertEqual(struct.unpack("<i", await b.expect(6021)), (0,))
        for c in (a, b):
            p = await c.expect(6017)
            self.assertEqual(struct.unpack_from("<ii", p, 0), (2, 1))
            self.assertEqual(struct.unpack_from("<i", p, 39)[0], 5)

        # 6. Bob toggles ready via 15301 (0B) -> no direct reply, both receive 6017 op=2 ready=1
        b.send(15301, b"")
        for c in (a, b):
            p = await c.expect(6017)
            self.assertEqual(len(p), 43)
            self.assertEqual(struct.unpack_from("<i", p, 0)[0], 2)
            self.assertEqual(struct.unpack_from("<i", p, 27)[0], 1)  # ready == 1

        # 6b. Non-master 6022 is rejected (-1); 6046 (button_gamepause/cancel) never starts a game.
        b.send(6022, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await b.expect(6025)), (-1,))
        a.send(6046, struct.pack("<i", 0))
        self.assertFalse(self.server.rooms[room_no].playing)
        # Stock clientoption.opt (m_Readybutton=0): require_ready defaults to False, so even if
        # Bob were not ready, balanced 1v1 could start; with require_ready=True it blocks.
        b.send(15301, b"")  # toggle Bob ready -> 0
        for c in (a, b):
            await c.expect(6017)
        self.cfg.require_ready = True
        a.send(6022, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await a.expect(6025)), (-1,))
        self.cfg.require_ready = False

        # 7. Master starts with 6022{0} -> both receive 6025(0) (4B) and move to stage="game"
        a.send(6022, struct.pack("<i", 0))
        for c in (a, b):
            self.assertEqual(struct.unpack("<i", await c.expect(6025)), (0,))
        self.assertTrue(self.server.rooms[room_no].playing)
        self.assertEqual(self.server.online["alice"].stage, "game")
        self.assertEqual(self.server.online["bob"].stage, "game")

        # 8. Simulate post-match return to room (Stage 4 will own match results), then leave.
        self.server.rooms[room_no].playing = False
        for acct in ("alice", "bob"):
            self.server.online[acct].stage = "room"

        # Alice (master) leaves first via 8007 -> Bob gets op=3 + becomes new chief (op=2 chief=1)
        a.send(8007, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await a.expect(8008)), (0,))
        p = await b.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 3)
        self.assertEqual(read_cstr(p[8:23]), "TestPlayer")
        p = await b.expect(6017)
        self.assertEqual(len(p), 43)
        self.assertEqual(struct.unpack_from("<i", p, 23)[0], 1)  # Bob promoted to chief

        # Bob leaves via 4001{0,0} -> 8008(0); empty room is deleted and Alice (now in lobby)
        # gets 8002 subcmd 3 + 4.
        b.send(4001, struct.pack("<ii", 0, 0))
        self.assertEqual(struct.unpack("<i", await b.expect(8008)), (0,))
        self.assertNotIn(room_no, self.server.rooms)
        self.assertEqual(struct.unpack("<ii", await a.expect(8002)), (3, room_no))
        self.assertEqual(await a.expect(8002), struct.pack("<i", 4))

        # Alice re-enters Lobby UI -> 8001 returns an empty room list and resyncs lobby avatars.
        a.send(8001, struct.pack("<iii", 0, 0, 1))
        frames = await a.collect_until(6017, stop_op=4)
        self.assertEqual([pid for pid, _ in frames[:2]], [8002, 8002])
        self.assertEqual(len(frames[0][1]), 20)
        self.assertEqual(struct.unpack("<i", frames[1][1]), (4,))
        self.assertEqual([struct.unpack_from("<i", pl, 0)[0] for pid, pl in frames[2:]], [0, 1, 1, 4])
        self.assertEqual(
            {read_cstr(pl[8:23]) for pid, pl in frames[2:] if struct.unpack_from("<i", pl, 0)[0] == 1},
            {"TestPlayer", "BobChar"},
        )

    async def test_room_solo_start_and_join_errors(self) -> None:
        a = await self.enter_lobby("solo")
        await a.expect(6017)
        # Joining a non-existent room -> 8006(req=0, res=-1)
        a.send(8005, struct.pack("<ii", 0, 999))
        self.assertEqual(struct.unpack("<iiiB", await a.expect(8006)), (0, -1, 0, 0))

        # Create + 6018 + immediate 6022 (allow_solo_start default True) -> 6025(0)
        a.send(8005, struct.pack("<i", 1))
        _, res, room_no, _ = struct.unpack("<iiiB", await a.expect(8006))
        self.assertEqual(res, 0)
        a.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(a)
        a.send(6022, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await a.expect(6025)), (0,))

        # With --no-solo-start semantics, a single-player room cannot start
        self.cfg.allow_solo_start = False
        self.server.rooms[room_no].playing = False
        self.server.online["solo"].stage = "room"
        a.send(6022, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await a.expect(6025)), (-1,))

        # Playing room rejects new joiners with -2 (T_MSG_MATCH_028).
        self.cfg.allow_solo_start = True
        a.send(6022, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await a.expect(6025)), (0,))
        b = await self.enter_lobby("late_joiner")
        await self.await_lobby_self(b, "late_joiner")
        b.send(8005, struct.pack("<ii", 0, room_no))
        self.assertEqual(struct.unpack("<iiiB", await b.expect(8006)), (0, -2, 0, 0))

        # Room-full rejection (-6 T_MSG_MATCH_053) with --room-size 2.
        self.cfg.room_max_players = 2
        b.send(8005, struct.pack("<i", 1))
        _, res, r2, _ = struct.unpack("<iiiB", await b.expect(8006))
        self.assertEqual(res, 0)
        c = await self.enter_lobby("third_player")
        await self.await_lobby_self(c, "third_player")
        c.send(8005, struct.pack("<ii", 0, r2))
        self.assertEqual(struct.unpack("<iiiB", await c.expect(8006)), (0, 0, r2, 0))
        d = await self.enter_lobby("fourth_player")
        await self.await_lobby_self(d, "fourth_player")
        d.send(8005, struct.pack("<ii", 0, r2))
        self.assertEqual(struct.unpack("<iiiB", await d.expect(8006)), (0, -6, 0, 0))

        # Idempotent leave: client may send 8007 and 4001 on the same click; only ONE 6017 op=3
        # may be broadcast to the remaining teammate.
        b.send(8007, struct.pack("<i", 0))
        b.send(4001, struct.pack("<ii", 0, 0))
        self.assertEqual(struct.unpack("<i", await b.expect(8008)), (0,))
        self.assertEqual(struct.unpack("<i", await b.expect(8008)), (0,))
        p = await c.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 3)  # first is op=3 remove
        p = await c.expect(6017)
        self.assertEqual((len(p), struct.unpack_from("<i", p, 0)[0], struct.unpack_from("<i", p, 23)[0]),
                         (43, 2, 1))  # then chief handover op=2 (no duplicate op=3)

    async def test_lobby_oninit_sync_and_cursor_paging(self) -> None:
        a = await self.enter_lobby("init_sync")
        await a.expect(6017)
        # Lobby OnInit unconditionally sends 6012{0} -> 6011{0} stub and 6167 -> 6168{-1}.
        a.send(6012, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await a.expect(6011)), (0,))
        a.send(6167, b"")
        self.assertEqual(struct.unpack("<i", await a.expect(6168)), (-1,))

        # Seed 12 rooms directly and verify list_mode=1 cursor paging (filt=1, cursor@4, dir@8).
        for n in range(1, 13):
            self.server.rooms[n] = GameRoom(room_no=n, title=f"R{n}")
        a.send(8001, struct.pack("<iii", 1, 0, 1))
        frames = await a.collect_until(6017, stop_op=4)
        rooms_p1 = [struct.unpack_from("<i", pl, 4)[0] for pid, pl in frames if pid == 8002 and len(pl) == 101]
        self.assertEqual(rooms_p1, list(range(1, 11)))
        # Next page: last room_no (10) + 1 = 11, dir=1 -> [11, 12]
        a.send(8001, struct.pack("<iii", 1, 11, 1))
        frames = await a.collect_until(6017, stop_op=4)
        rooms_p2 = [struct.unpack_from("<i", pl, 4)[0] for pid, pl in frames if pid == 8002 and len(pl) == 101]
        self.assertEqual(rooms_p2, [11, 12])
        # Prev page: first room_no (11) - 1 = 10, dir=-1 -> [1..10]
        a.send(8001, struct.pack("<iii", 1, 10, -1))
        frames = await a.collect_until(6017, stop_op=4)
        rooms_back = [struct.unpack_from("<i", pl, 4)[0] for pid, pl in frames if pid == 8002 and len(pl) == 101]
        self.assertEqual(rooms_back, list(range(1, 11)))

    async def test_split_port_mode(self) -> None:
        await self.server.stop()
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            game_port = s.getsockname()[1]
        self.cfg.game_port = game_port
        await self.server.start()
        self.assertNotEqual(self.cfg.port, self.cfg.game_port)

        lobby = await self.enter_lobby("split_acct")
        self.assertEqual(lobby.writer.get_extra_info("peername") is not None, True)
        # Verify the redirect actually landed on the game listener
        self.assertEqual(self.server.online["split_acct"].listen_port, self.cfg.game_port)
        p = await lobby.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
