#!/usr/bin/env python3
"""Loopback end-to-end smoke test for the FreeStyle TW bring-up server.

Run from repo root:
    python3 -m unittest server.test_smoke -v
"""
from __future__ import annotations

import asyncio
import re
import struct
import unittest

from server.fs_server import ChannelInfo, FreeStyleServer, GameRoom, ServerConfig
from server.protocol import (
    CLIENT_VERSION,
    DEFAULT_ITEMS_FEMALE,
    DEFAULT_ITEMS_MALE,
    ROOT,
    TCPPacketCoder,
    CharSummary,
    build_handshake_11,
    build_6011,
    build_6011_stub,
    build_6017_update_lobby_user,
    build_6039_user_info,
    cstr,
    decode_plain_header,
    default_items,
    encode_plain,
    filter_known_items,
    known_item_ids,
    parse_handshake_11,
    parse_6038_query,
    read_cstr,
)
from unpack_pgfn import iter_entries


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


def _6017_slot(add_pkt: bytes) -> int:
    """Room/Lobby 6017 op=1 slot @ (130 + 4*item_cnt); item_cnt @65."""
    n = struct.unpack_from("<i", add_pkt, 65)[0]
    return struct.unpack_from("<i", add_pkt, 130 + 4 * n)[0]


def _fill_login_205(
    p: bytearray, account: str, password: str = "pw", version: bytes = CLIENT_VERSION,
    char_name: str = "", ticket37: bytes = b"",
) -> None:
    """Shared first 205B of 1003/1023 (sub_7117B0 L386118..386126)."""
    p[0:41] = cstr(account, 41)
    struct.pack_into("<I", p, 41, 1)
    p[70:85] = cstr(char_name, 15)       # mgr+4057 selected character name
    p[85:118] = cstr(password, 33)       # mgr+1457 password
    p[151:188] = cstr(ticket37, 37)      # mgr+1527 (echo of S->C 1004 trailing 37B)
    p[188:204] = version.ljust(16, b"\x00")[:16]


def build_1003(
    account: str, password: str = "pw", version: bytes = CLIENT_VERSION,
    char_name: str = "", ticket37: bytes = b"", session_token: bytes | str = b"",
) -> bytes:
    """sub_5F5330 (0x005F5330, L261502) / sub_7117B0: 246B layout."""
    p = bytearray(246)
    _fill_login_205(p, account, password, version, char_name, ticket37)
    p[205:221] = cstr("127.0.0.1", 16)
    p[225:246] = cstr(session_token, 21)  # mgr+5602 (echo of S->C 1004 @4..24)
    return bytes(p)


def build_1023(
    account: str, password: str = "pw", version: bytes = CLIENT_VERSION,
    char_name: str = "", ticket37: bytes = b"", session_token: bytes | str = b"",
) -> bytes:
    """sub_7117B0 (a2=0): 230B layout (no local_ip; session_token at @209)."""
    p = bytearray(230)
    _fill_login_205(p, account, password, version, char_name, ticket37)
    p[209:230] = cstr(session_token, 21)
    return bytes(p)


def parse_1004_credentials(p: bytes) -> tuple[bytes, bytes]:
    """Extract (session_token[21B], ticket37[37B]) echoed by the real client on reconnect."""
    cnt = struct.unpack_from("<I", p, 35)[0]
    off = 39 + 8 * cnt
    return p[4:25], p[off:off + 37]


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

    async def channel_to_redirect(self, c: WireClient, account: str, ch_id: int = 1) -> tuple[str, int]:
        """Real client Channel -> ChannelList -> 6009 Slot B redirect chain (docs/06)."""
        # Channel OnShow: 6134 -> 6135 -> 6099{-1} -> 6100
        c.send(6134, b"")
        p = await c.expect(6135)
        self.assertEqual(len(p), 16)
        char_cnt, can_create, acct_lv, _ = struct.unpack("<iiii", p)
        self.assertGreaterEqual(char_cnt, 1)
        self.assertEqual(can_create, 1 if char_cnt < 3 else 0)
        # Real client chains 6099{-1} then 6099{0..} until char_cnt slots are loaded.
        expected_names = [ch.name for ch in self.server.accounts[account].chars]
        for i in range(char_cnt):
            req_slot = i - 1  # -1 -> slot 0, 0 -> slot 1, 1 -> slot 2 (sub_61E880 L280488)
            c.send(6099, struct.pack("<i", req_slot))
            p = await c.expect(6100)
            res, slot0, st0, st1 = struct.unpack_from("<iiii", p, 0)
            self.assertEqual((res, slot0, st1), (0, req_slot, 1))  # @4 echoes req_slot verbatim
            self.assertEqual(read_cstr(p[16:31]), expected_names[i])
            item_cnt, = struct.unpack_from("<i", p, 71)
            self.assertEqual(len(p), 83 + 4 * item_cnt)
            self.assertGreaterEqual(item_cnt, 4)  # starter hair/top/bottom/shoes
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
        entry_off = next(8 + 78 * i for i in range(nch) if struct.unpack_from("<i", p, 8 + 78 * i)[0] == ch_id)
        max_load = struct.unpack_from("<i", p, entry_off + 49)[0]
        is_open = p[entry_off + 63]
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

    async def enter_lobby(self, account: str, port: int | None = None, char_name: str | None = None) -> WireClient:
        c = await self.new_client(port)
        c.send(1003, build_1003(account))
        p = await c.expect(1004)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 0)
        if char_name is not None:
            self.server.accounts[account].chars[0] = CharSummary(char_id=1, name=char_name, level=10)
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
        self.assertEqual(len(p), 101)  # 77 + 8*3 channel load entries
        uid, acct_type, flag1, flag2, cnt = struct.unpack_from("<IIBBI", p, 25)
        self.assertGreater(uid, 0)
        self.assertLess(acct_type, 4)
        self.assertEqual(cnt, 3)
        token21, ticket37 = parse_1004_credentials(p)
        self.assertEqual(read_cstr(token21), self.server.accounts["smoke_acct"].session_token.decode())
        self.assertNotEqual(read_cstr(token21), "smoke_acct")  # @4 is session token, NOT account
        self.assertEqual(read_cstr(ticket37), self.server.accounts["smoke_acct"].ticket.decode())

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
        # Client-side safety invariants (sub_57B400 char_type 1..5, B0BE80 tail):
        item_cnt, = struct.unpack_from("<i", p, 65)
        self.assertEqual(len(p), 150 + 4 * item_cnt)
        self.assertGreaterEqual(item_cnt, 4)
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
        p1004 = await c.expect(1004)
        token21, ticket37 = parse_1004_credentials(p1004)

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
        back.send(1023, build_1023("chan_acct", char_name="TestPlayer",
                                   ticket37=ticket37, session_token=token21))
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
        got_names = []
        for slot_arg in (-1, 0):
            ok.send(6099, struct.pack("<i", slot_arg))
            pl = await ok.expect(6100)
            self.assertGreaterEqual(len(pl), 83)
            self.assertEqual(struct.unpack_from("<i", pl, 4)[0], slot_arg)
            got_names.append(read_cstr(pl[16:31]))
        self.assertEqual(got_names, ["TestPlayer", "Second"])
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

        # GM command without --gm-account is denied (res=0, level unchanged)
        a.send(40001, struct.pack("<iii", 1, 45, -1))
        self.assertEqual(struct.unpack("<iii", await a.expect(40000)), (1, 0, 0))
        self.assertEqual(self.server.accounts["alice"].chars[0].level, 1)
        # Grant GM to alice: level change (op=1 -> 12B reply) and BP change (op=4 -> 12B reply)
        self.cfg.gm_accounts = self.cfg.gm_accounts | {"alice"}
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
        slot = _6017_slot(adds[0])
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
        self.assertEqual(_6017_slot(bob_add), 5)  # right slot 5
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
        # Returning to Lobby clears chief/ready on peers' CObserverSystem via 47B Lobby op=2.
        p_upd = await a.expect(6017)
        self.assertEqual(len(p_upd), 47)
        self.assertEqual(struct.unpack_from("<ii", p_upd, 0), (2, self.server.accounts["bob"].uid))
        self.assertEqual(read_cstr(p_upd[8:23]), "BobChar")
        self.assertEqual(struct.unpack_from("<ii", p_upd, 23), (0, 0))  # chief=0, ready=0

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
        # Lobby OnInit unconditionally sends 6012{0} -> full 6011(@0==1) and 6167 -> 6168{-1}.
        a.send(6012, struct.pack("<i", 0))
        p6011 = await a.expect(6011)
        self.assertEqual(struct.unpack_from("<i", p6011, 0)[0], 1)
        n_items = struct.unpack_from("<i", p6011, 75)[0]
        self.assertEqual(len(p6011), 87 + 4 * n_items)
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

        # 8082 echoes all 3 i32 in 8083 (H-09); 8080 sort_key=1 puts playing rooms last (M-08),
        # and cursor paging still follows the sorted order without dropping rooms.
        a.send(8082, struct.pack("<iii", 7, 8, 9))
        self.assertEqual(struct.unpack("<iii", await a.expect(8083)), (7, 8, 9))
        self.server.rooms[2].playing = True
        a.send(8080, struct.pack("<i", 1))
        self.assertEqual(struct.unpack("<i", await a.expect(8081)), (1,))
        a.send(8001, struct.pack("<iii", 1, 0, 1))
        frames = await a.collect_until(6017, stop_op=4)
        s_p1 = [struct.unpack_from("<i", pl, 4)[0] for pid, pl in frames if pid == 8002 and len(pl) == 101]
        self.assertEqual(s_p1, [1, 3, 4, 5, 6, 7, 8, 9, 10, 11])
        a.send(8001, struct.pack("<iii", 1, 12, 1))  # after last room_no 11 -> [12, 2]
        frames = await a.collect_until(6017, stop_op=4)
        s_p2 = [struct.unpack_from("<i", pl, 4)[0] for pid, pl in frames if pid == 8002 and len(pl) == 101]
        self.assertEqual(s_p2, [12, 2])
        # 8029 (ClubLobby / new filter) has no 8030/8031 handler: served via the same 8002 stream.
        a.send(8029, struct.pack("<iii", 0, 1, 0))
        frames = await a.collect_until(6017, stop_op=4)
        self.assertEqual(len(frames[0][1]), 20)
        self.assertTrue(any(pid == 8002 and len(pl) == 101 for pid, pl in frames))

    async def test_redirect_token_isolation_and_char_sync(self) -> None:
        # Two accounts on the SAME IP arm redirects back-to-back before either reconnects.
        ca = await self.new_client()
        ca.send(1003, build_1003("alice"))
        tok_a, tkt_a = parse_1004_credentials(await ca.expect(1004))
        ipa, porta = await self.channel_to_redirect(ca, "alice")

        cb = await self.new_client()
        cb.send(1003, build_1003("bob"))
        tok_b, tkt_b = parse_1004_credentials(await cb.expect(1004))
        # Give Bob a second character so we can verify 1023 @70 char_name selection sync.
        req1031 = bytearray(172)
        req1031[70:85] = cstr("BobAlt", 15)
        cb.send(1031, bytes(req1031))
        self.assertEqual(struct.unpack("<i", await cb.expect(1032)), (0,))
        self.server.accounts["bob"].selected_char = 0
        ipb, portb = await self.channel_to_redirect(cb, "bob")
        self.assertEqual(len(self.server.redirects["127.0.0.1"]), 2)

        # Forged/stale token on 1023 must be rejected (-1) even from loopback.
        evil = await self.new_client()
        evil.send(1023, build_1023("alice", ticket37=b"X" * 36, session_token=b"F" * 20))
        self.assertEqual(struct.unpack("<i", await evil.expect(1004)), (-1,))
        self.assertEqual(len(self.server.redirects["127.0.0.1"]), 2)  # did not consume queue

        # Alice reconnects FIRST (not the most recent redirect!) using m_Hsserverinterlock=1's
        # 1003-to-Slot-B path (sub_620760 L281339) -> must bind ALICE, not Bob, and enter Lobby.
        la = await self.do_switch(ca, ipa, porta)
        la.send(1003, build_1003("alice", ticket37=tkt_a, session_token=tok_a))
        self.assertEqual(struct.unpack("<i", await la.expect(1024)), (0,))
        self.assertEqual(self.server.online["alice"].peer_port, la.writer.get_extra_info("sockname")[1])
        await self.await_lobby_self(la, "alice")

        # Bob first consumes Slot B (6385 -> 1024), then leaves back to Slot A (6121 -> 6081)
        # and reconnects via 1023 carrying @70="BobAlt" -> selected_char syncs to slot 1.
        lb = await self.do_switch(cb, ipb, portb)
        lb.send(6385, b"")
        self.assertEqual(struct.unpack("<i", await lb.expect(1024)), (0,))
        await self.await_lobby_self(lb, "bob")
        back_b = await self.do_switch(lb, ipb, portb)  # sends 6121 -> 6122{1} -> 6081 -> 6082{1}
        back_b.send(1023, build_1023("bob", char_name="BobAlt", ticket37=tkt_b, session_token=tok_b))
        self.assertEqual(struct.unpack_from("<i", await back_b.expect(1004), 0)[0], 0)
        self.assertEqual(self.server.accounts["bob"].selected_char, 1)
        self.assertEqual(self.server.accounts["bob"].current_char().name, "BobAlt")

        # Slot C with m_Hsserverinterlock=1: sub_6208C0 -> sub_620B10 sends 1031 (172B) on the
        # fresh Slot C connection and expects 1024{0} (not 1032).
        cc = await self.new_client()
        cc.send(1003, build_1003("carol"))
        _, tkt_c = parse_1004_credentials(await cc.expect(1004))
        cc.send(9184, struct.pack("<II", 1, 0))
        p9185 = await cc.expect(9185)
        ipc = read_cstr(p9185[4:20])
        portc = struct.unpack_from("<I", p9185, 20)[0]
        lc = await self.do_switch(cc, ipc, portc)
        req1031 = bytearray(172)
        req1031[4:45] = cstr("carol", 41)
        req1031[70:85] = cstr(self.server.accounts["carol"].chars[0].name, 15)
        req1031[118:155] = cstr(tkt_c, 37)
        req1031[155:171] = CLIENT_VERSION
        lc.send(1031, bytes(req1031))
        self.assertEqual(struct.unpack("<i", await lc.expect(1024)), (0,))
        await self.await_lobby_self(lc, "carol")

        # Slot B re-auth after the PendingRedirect TTL expires: valid own 1004 token still
        # continues into the lobby instead of being treated as a brand-new login.
        acct_c = self.server.accounts["carol"]
        self.server.arm_redirect(acct_c, "B", "127.0.0.1", channel_id=1)
        for red in self.server.redirects["127.0.0.1"]:
            red.created -= self.cfg.redirect_ttl + 10.0
        lb = await self.do_switch(lc, "127.0.0.1", self.cfg.port)
        req_b = bytearray(build_1003("carol"))
        req_b[151:188] = cstr(acct_c.ticket, 37)
        req_b[225:246] = acct_c.session_token
        lb.send(1003, bytes(req_b))
        self.assertEqual(struct.unpack("<i", await lb.expect(1024)), (0,))
        await self.await_lobby_self(lb, "carol")

    async def test_game_end_return_to_room_and_lobby(self) -> None:
        """M-02 / D-05: Room -> Game -> 8107 -> Room resync; Game 4001 -> 8064 Lobby + auto-abort."""
        self.cfg.gm_accounts = frozenset({"alice"})
        a = await self.enter_lobby("alice", char_name="AliceChar")
        await self.await_lobby_self(a, "alice")
        b = await self.enter_lobby("bob", char_name="BobChar")
        await self.await_lobby_self(b, "bob")
        # Drain Bob's join on Alice (op=1 BobChar).
        p = await a.expect(6017)
        self.assertEqual(read_cstr(p[8:23]), "BobChar")

        # Alice creates room, Bob joins & switches to team 1 -> balanced 1v1.
        a.send(8005, struct.pack("<i", 1))
        _, res, rno, _ = struct.unpack("<iiiB", await a.expect(8006))
        self.assertEqual(res, 0)
        self.assertEqual(struct.unpack_from("<ii", await b.expect(8002), 0), (1, rno))
        await b.expect(8002)
        a.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(a)
        b.send(8005, struct.pack("<ii", 0, rno))
        self.assertEqual(struct.unpack("<iiiB", await b.expect(8006)), (0, 0, rno, 0))
        b.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(b)
        await a.expect(6017)  # Bob op=1 in room
        b.send(6020, struct.pack("<i", 1))
        self.assertEqual(struct.unpack("<i", await b.expect(6021)), (0,))
        for cl in (a, b):
            self.assertEqual(struct.unpack_from("<i", await cl.expect(6017), 0)[0], 2)

        # Non-GM Bob /announce is denied via Room system chat (type 9).
        msg = b"/announce hack"
        b.send(5001, struct.pack("<iI", 9, len(msg)) + msg + b"\x00")
        self.assertIn(b"GM permission", (await b.expect(5002))[24:])

        # Start 1v1: both get 6025(0), stage == "game", room.playing is True.
        a.send(6022, struct.pack("<i", 0))
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (0,))
        room = self.server.rooms[rno]
        self.assertTrue(room.playing)
        self.assertEqual(self.server.online["alice"].stage, "game")
        self.assertEqual(self.server.online["bob"].stage, "game")

        # Real client Game OnInit sends 6024 (0B), 32117 (12B), and 60s keepalive 6197 (4B).
        for cl in (a, b):
            cl.send(6024, b"")
            cl.send(32117, struct.pack("<iii", 1000, 1, 0))
            cl.send(6197, struct.pack("<i", 0))
        await asyncio.sleep(0.03)
        self.assertTrue(room.playing)

        # 4015 (0B) -> 4016{i32 1} unlocks +2357 without needing 67B MVP data.
        a.send(4015, b"")
        self.assertEqual(struct.unpack("<i", await a.expect(4016)), (1,))

        # GM /announce from Game: in-game Alice & Bob get type=9; Lobby Dave (ch1) gets type=0;
        # Carol in ch2 gets nothing (D-05 per-layer chat_type + channel isolation).
        d = await self.enter_lobby("dave", char_name="DaveChar")
        await self.await_lobby_self(d, "dave")
        notice = "/announce Server restart in 5 min"
        raw = notice.encode("ascii")
        a.send(5001, struct.pack("<iI", 9, len(raw)) + raw + b"\x00")
        for cl in (a, b):
            pkt = await cl.expect(5002)
            self.assertEqual(struct.unpack_from("<i", pkt, 0)[0], 9)
            self.assertIn(b"Server restart", pkt[24:])
        pkt_d = await d.expect(5002)
        self.assertEqual(struct.unpack_from("<i", pkt_d, 0)[0], 0)
        self.assertIn(b"Server restart", pkt_d[24:])

        # 1) Match end -> 8107{0} to both; client re-shows Room and sends 8023 + 8710 + 6018.
        self.assertEqual(self.server.end_room_game(room, reason="unit test"), 2)
        self.assertFalse(room.playing)
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(8107)), (0,))
        await d.expect(8002)  # 8002(2) room waiting again
        await d.expect(8002)
        # Each client gets settings from 8023, 8711{0}, then settings+roster from 6018;
        # its 6018 also broadcasts op=1 to the peer. Run A then B to keep queue order explicit.
        for cl, other, acct in ((a, b, "alice"), (b, a, "bob")):
            cl.send(8023, struct.pack("<i", 0))
            await cl.expect(8024)
            await cl.expect(6041)
            await cl.expect(6033)
            cl.send(8710, struct.pack("<i", 0))
            self.assertEqual(await cl.expect(8711), b"\x00")
            cl.send(6018, struct.pack("<i", 0))
            _, _, _, adds = await self.recv_room_init(cl)
            self.assertEqual({read_cstr(x[8:23]) for x in adds}, {"AliceChar", "BobChar"})
            for x in adds:
                self.assertEqual(struct.unpack_from("<i", x, 27)[0], 0)  # all ready cleared
            self.assertEqual(self.server.online[acct].stage, "room")
            p_add = await other.expect(6017)
            self.assertEqual(struct.unpack_from("<i", p_add, 0)[0], 1)

        # 2) Start again, then Bob exits from Game via 4001{1,0}: Bob gets 8064 (NOT 8008!),
        #    and Alice (left alone in Game) is auto-pulled back to Room via 8107.
        a.send(6022, struct.pack("<i", 0))
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (0,))
        self.assertTrue(room.playing)
        b.send(4001, struct.pack("<ii", 1, 0))
        self.assertEqual(struct.unpack("<i", await b.expect(8064)), (0,))
        self.assertEqual(struct.unpack("<i", await a.expect(8107)), (0,))
        self.assertFalse(room.playing)
        self.assertIsNone(self.server.online["bob"].room)
        self.assertEqual(self.server.online["bob"].stage, "lobby")
        self.assertEqual(self.server.online["alice"].stage, "room")
        self.assertEqual(list(room.members), ["alice"])
        # Dave (in ch1 lobby) gets room 8002 updates then Bob's 47B Lobby op=2 clearing chief/ready.
        frames_d = await d.collect_until(6017)
        self.assertTrue(all(pid == 8002 for pid, _ in frames_d[:-1]))
        lu = frames_d[-1][1]
        self.assertEqual((len(lu), struct.unpack_from("<i", lu, 0)[0]), (47, 2))
        self.assertEqual(read_cstr(lu[8:23]), "BobChar")
        # After 8064 -> Lobby, Bob re-enters Lobby UI and requests 8001: sees room rno waiting.
        b.send(8001, struct.pack("<iii", 1, 0, 1))
        frames_b = await b.collect_until(6017, stop_op=4)
        self.assertIn(rno, [struct.unpack_from("<i", pl, 4)[0]
                            for pid, pl in frames_b if pid == 8002 and len(pl) == 101])

        # 3) --game-duration auto-ends a solo match back to Room via 8107.
        self.cfg.game_duration = 0.05
        a.send(6022, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await a.expect(6025)), (0,))
        self.assertTrue(room.playing)
        self.assertEqual(struct.unpack("<i", await a.expect(8107)), (0,))
        self.assertFalse(room.playing)
        self.assertEqual(self.server.online["alice"].stage, "room")

    async def test_channel_isolation_room_settings_and_kick(self) -> None:
        # Alice & Bob in channel 1; Carol in channel 2.
        a = await self.enter_lobby("alice")
        await self.await_lobby_self(a, "alice")
        b0 = await self.new_client()
        b0.send(1003, build_1003("bob"))
        await b0.expect(1004)
        self.server.accounts["bob"].chars[0] = CharSummary(char_id=1, name="BobChar", level=10)
        ip, port = await self.channel_to_redirect(b0, "bob", ch_id=1)
        b = await self.do_switch(b0, ip, port)
        b.send(6385, b"")
        await b.expect(1024)
        await self.await_lobby_self(b, "bob")
        await a.expect(6017)  # Bob join in ch1

        c0 = await self.new_client()
        c0.send(1003, build_1003("carol"))
        await c0.expect(1004)
        self.server.accounts["carol"].chars[0] = CharSummary(char_id=1, name="CarolChar", level=10)
        ipc, portc = await self.channel_to_redirect(c0, "carol", ch_id=2)
        cc = await self.do_switch(c0, ipc, portc)
        cc.send(6385, b"")
        await cc.expect(1024)
        await self.await_lobby_self(cc, "carol")
        self.assertEqual(self.server.channel_population(1), 2)
        self.assertEqual(self.server.channel_population(2), 1)

        # Alice creates room in ch1 -> Bob gets 8002(1), Carol (ch2) must NOT.
        a.send(8005, struct.pack("<i", 1))
        _, res, rno, _ = struct.unpack("<iiiB", await a.expect(8006))
        self.assertEqual(res, 0)
        self.assertEqual(struct.unpack_from("<ii", await b.expect(8002), 0), (1, rno))
        await b.expect(8002)  # end
        # Carol's 8001 in ch2 sees 0 rooms, and joining ch1's room_no is rejected (-1).
        cc.send(8001, struct.pack("<iii", 0, 0, 1))
        frames = await cc.collect_until(6017, stop_op=4)
        self.assertFalse(any(pid == 8002 and len(pl) == 101 for pid, pl in frames))
        cc.send(8005, struct.pack("<ii", 0, rno))
        self.assertEqual(struct.unpack("<iiiB", await cc.expect(8006)), (0, -1, 0, 0))

        a.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(a)
        b.send(8005, struct.pack("<ii", 0, rno))
        self.assertEqual(struct.unpack("<iiiB", await b.expect(8006)), (0, 0, rno, 0))
        b.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(b)
        await a.expect(6017)  # Bob join op=1

        # Non-chief Bob cannot change map or title -> gets 5002 system denial; state unchanged.
        b.send(6040, struct.pack("<i", 1))
        self.assertEqual(struct.unpack_from("<i", await b.expect(5002), 0)[0], 9)
        self.assertEqual(self.server.rooms[rno].map_id, 1)
        b.send(6173, cstr("Hacked", 33))
        self.assertEqual(struct.unpack_from("<i", await b.expect(5002), 0)[0], 9)
        self.assertNotEqual(self.server.rooms[rno].title, "Hacked")

        # Chief Alice: 6040{+1} -> 6041{2}; 6040{-1} -> 6041{1}
        a.send(6040, struct.pack("<i", 1))
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(6041)), (2,))
        a.send(6040, struct.pack("<i", -1))
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(6041)), (1,))

        # Chief Alice: 6173 title -> both get 6176 (33B)
        a.send(6173, cstr("Finals 1v1", 33))
        for cl in (a, b):
            self.assertEqual(read_cstr(await cl.expect(6176)), "Finals 1v1")

        # Chief Alice: 6032{1,0,0,2} -> 1v1: each gets 6017 op=2 (x2) + 6033(2) + 8024(@86==2)
        a.send(6032, struct.pack("<4i", 1, 0, 0, 2))
        for cl in (a, b):
            await cl.expect(6017)
            await cl.expect(6017)
            p6033 = await cl.expect(6033)
            self.assertEqual(struct.unpack_from("<i", p6033, 12)[0], 2)
            p8024 = await cl.expect(8024)
            self.assertEqual(struct.unpack_from("<i", p8024, 86)[0], 2)

        # Room now full (2/2): Dave in ch1 lobby gets -6 on join.
        d = await self.enter_lobby("dave", char_name="DaveChar")
        await self.await_lobby_self(d, "dave")
        d.send(8005, struct.pack("<ii", 0, rno))
        self.assertEqual(struct.unpack("<iiiB", await d.expect(8006)), (0, -6, 0, 0))

        # /find wire layout is 17B {u16 sub=0 @0, char[15] name @2} (sub_711E40 / L506042).
        q_find = struct.pack("<H", 0) + cstr("CarolChar", 15)
        self.assertEqual(parse_6038_query(q_find), (0, "CarolChar", 0, 0))
        self.assertEqual(parse_6038_query(struct.pack("<Hi", 1, 7) + cstr("DaveChar", 15) + struct.pack("<i", 9)),
                         (1, "DaveChar", 7, 9))
        # /find from Room: 5002 type=9 system message (never 6039 — Room 6039 sets map!).
        b.send(6038, q_find)
        pf = await b.expect(5002)
        self.assertIn(b"Channel 2", pf[24:])
        # /find from Lobby for an online player: 193B 6039{1, 0, ...} UserInfo card + 5002 location.
        d.send(6038, q_find)
        card = await d.expect(6039)
        self.assertEqual(len(card), 193)
        self.assertEqual(struct.unpack_from("<BH", card, 0), (1, 0))
        self.assertEqual(read_cstr(card[3:18]), "CarolChar")
        self.assertEqual(struct.unpack_from("<H", card, 47)[0], 1)   # online flag (m+300)
        self.assertEqual(struct.unpack_from("<H", card, 139)[0], 10)  # level (m+302)
        pfd = await d.expect(5002)
        self.assertEqual(struct.unpack_from("<i", pfd, 0)[0], 0)      # Lobby system = type 0
        self.assertIn(b"Channel 2", pfd[24:])
        # /find missing in Lobby: 1B 6039{0} -> T_MSG_FRIEND_007 popup.
        d.send(6038, struct.pack("<H", 0) + cstr("NoSuchChar", 15))
        self.assertEqual(await d.expect(6039), b"\x00")
        # Pure builders: Lobby 6017 op=2 is 47B (Room op=2 is 43B).
        lu = build_6017_update_lobby_user("DaveChar", uid=3, club_logo=-1, slot=0, pos_xy=(120, 340))
        self.assertEqual(len(lu), 47)
        self.assertEqual(struct.unpack_from("<ii", lu, 39), (120, 340))
        self.assertEqual(len(build_6039_user_info("X", level=45)), 193)
        with self.assertRaises(ValueError):
            build_6039_user_info("X", stats22=(0,) * 21 + (-1,))

        # Cross-channel /invite to CarolChar (ch2) is denied for inviter.
        a.send(4003, b"\x00" + cstr("CarolChar", 15))
        pden = await a.expect(5002)
        self.assertEqual(struct.unpack_from("<i", pden, 0)[0], 9)

        # /invite Dave (in ch1 lobby) -> Dave gets whisper (type=3) with room number.
        a.send(4003, b"\x00" + cstr("DaveChar", 15))
        pw = await d.expect(5002)
        self.assertEqual(struct.unpack_from("<i", pw, 0)[0], 3)
        self.assertIn(f"#{rno}".encode(), pw[24:])
        self.assertEqual(struct.unpack_from("<i", await a.expect(5002), 0)[0], 9)

        # /kick BobChar: both receive 4006{kicker, target}; Alice gets 6017 op=3 (no chief change).
        a.send(5503, cstr("BobChar", 15))
        for cl in (a, b):
            pk = await cl.expect(4006)
            self.assertEqual((read_cstr(pk[:15]), read_cstr(pk[15:30])), ("TestPlayer", "BobChar"))
        self.assertEqual(struct.unpack_from("<i", await a.expect(6017), 0)[0], 3)
        # Bob's real client auto-sends 8007 upon 4006 -> exactly ONE 8008{0}, stage back to lobby.
        b.send(8007, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await b.expect(8008)), (0,))
        self.assertIsNone(self.server.online["bob"].room)
        self.assertEqual(self.server.online["bob"].stage, "lobby")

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

    async def test_char_sync_6011_and_starter_assets(self) -> None:
        """M-03 / D-02: full 6011(@0==1) Process_CharFeature sync + asset-complete starters."""
        # 1. Pure builder layout + unknown-item filtering (sub_70D5E0 L384529..384621).
        ch = CharSummary(char_id=1, name="Sync男角", level=42, char_type=1, face=0,
                         items=(2111221, 2313381, 2411061, 2510731, 99999999, 0))
        pkt = build_6011(ch, points=12345, cash=678)
        self.assertEqual(len(pkt), 87 + 4 * 4)
        self.assertEqual(struct.unpack_from("<5i", pkt, 0), (1, 0, 0, 0, 0))
        self.assertEqual(read_cstr(pkt[20:35]), "Sync男角")
        level, f39, ui192, f47, bp, sp, ui200, ctype, face = struct.unpack_from("<9i", pkt, 35)
        self.assertEqual(
            (level, f39, ui192, f47, bp, sp, ui200, ctype, face),
            (42, 0, 0, 0, 12345, 678, 0, 1, 0),
        )
        dead71, tut73, cnt = struct.unpack_from("<hhi", pkt, 71)
        self.assertEqual((dead71, tut73, cnt), (0, 0, 4))
        self.assertEqual(struct.unpack_from("<4i", pkt, 79), (2111221, 2313381, 2411061, 2510731))
        self.assertEqual(struct.unpack_from("<ii", pkt, 95), (0, 0))
        # build_6011_stub remains the 4B no-op (@0 != 1 early return).
        self.assertEqual(build_6011_stub(), b"\x00" * 4)
        # Explicit empty items stays 87B; sub_8F6090 special-effect IDs survive filtering.
        self.assertEqual(len(build_6011(CharSummary(items=()))), 87)
        self.assertEqual(filter_known_items((52110001, 123456789)), (52110001,))
        self.assertEqual(default_items(1), DEFAULT_ITEMS_MALE)
        self.assertEqual(default_items(4), DEFAULT_ITEMS_FEMALE)
        self.assertEqual(CharSummary(char_type=5).items, DEFAULT_ITEMS_FEMALE)
        for code in DEFAULT_ITEMS_MALE + DEFAULT_ITEMS_FEMALE:
            self.assertIn(code, known_item_ids())

        # 2. Every <mesh>/<texture> referenced by c0.bml and the starter outfits for their
        #    supported char_type exists in the repo's .pak archives (prevents 3D load failure).
        pak_files = sorted(ROOT.glob("*.pak"))
        self.assertGreater(len(pak_files), 500)
        have: set[str] = set()
        for pf in pak_files:
            if pf.name.lower().startswith(("item", "item_text")):
                continue
            for nm, _ in iter_entries(str(pf)):
                have.add(nm.lower())
        wanted_bml = {"c0.bml"} | {f"i{c}.bml" for c in DEFAULT_ITEMS_MALE + DEFAULT_ITEMS_FEMALE}
        bml_map = {nm.lower(): raw for nm, raw in iter_entries(str(ROOT / "item.pak"))
                   if nm.lower() in wanted_bml}
        self.assertEqual(set(bml_map), wanted_bml)

        def check_bml(bml_name: str, expected_types: set[str]) -> None:
            xml = bytes(b ^ 0xFF for b in bml_map[bml_name]).decode("cp950", errors="replace")
            blocks = dict(re.findall(r'<character type="(\d+)">(.*?)</character>', xml, re.S))
            self.assertTrue(expected_types <= set(blocks), f"{bml_name} missing types {expected_types}")
            for t in expected_types:
                refs = re.findall(r"<(?:mesh|texture)>\s*([^<]+)", blocks[t], re.I)
                self.assertTrue(refs, f"{bml_name} type {t} has no mesh/texture")
                for r in refs:
                    base = r.strip().lower().replace("\\", "/").split("/")[-1]
                    self.assertIn(base, have, f"{bml_name} type {t} missing asset {r}")

        all_types = {"1", "2", "3", "4", "5"}
        check_bml("c0.bml", all_types)
        check_bml("i2111221.bml", all_types)
        check_bml("i2313381.bml", {"1", "2", "3"})
        check_bml("i2411061.bml", {"1", "2", "3"})
        check_bml("i2510731.bml", all_types)
        check_bml("i2112881.bml", {"4", "5"})
        check_bml("i2313461.bml", all_types)
        check_bml("i426001.bml", {"4", "5"})

        # 3. End-to-end over real sockets: 6012{0} -> 6011 reflects account BP/SP (incl. GM changes).
        self.cfg.gm_accounts = frozenset({"sync_gm"})
        a = await self.enter_lobby("sync_gm", char_name="SyncTester")
        await a.expect(6017)
        acct = self.server.accounts["sync_gm"]
        acct.chars[0] = CharSummary(char_id=1, name="SyncTester", level=17, char_type=2, face=0,
                                    items=(2111221, 2313381, 2411061, 2510731, 88888888))
        a.send(40001, struct.pack("<iii", 4, 54321, -1))
        self.assertEqual(struct.unpack("<iii", await a.expect(40000)), (4, 1, 54321))
        a.send(40001, struct.pack("<iii", 5, 777, -1))
        self.assertEqual(struct.unpack("<iii", await a.expect(40000)), (5, 1, 777))

        a.send(6012, struct.pack("<i", 0))
        p = await a.expect(6011)
        self.assertEqual(len(p), 87 + 4 * 4)  # 88888888 filtered out
        self.assertEqual(read_cstr(p[20:35]), "SyncTester")
        self.assertEqual(struct.unpack_from("<i", p, 35)[0], 17)
        self.assertEqual(struct.unpack_from("<ii", p, 51), (54321, 777))  # BP (@51), SP (@55)
        self.assertEqual(struct.unpack_from("<ii", p, 63), (2, 0))         # char_type=2, face=0
        self.assertEqual(struct.unpack_from("<4i", p, 79), (2111221, 2313381, 2411061, 2510731))


if __name__ == "__main__":
    unittest.main(verbosity=2)
