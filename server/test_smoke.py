#!/usr/bin/env python3
"""Loopback end-to-end smoke test for the FreeStyle TW bring-up server.

Run from repo root:
    python3 -m unittest server.test_smoke -v
"""
from __future__ import annotations

import asyncio
import struct
import unittest

from server.fs_server import FreeStyleServer, ServerConfig
from server.protocol import (
    CLIENT_VERSION,
    TCPPacketCoder,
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

    async def test_full_login_char_lobby_flow(self) -> None:
        c = await self.new_client()

        # Heartbeat before login
        c.send(20000, b"")
        self.assertEqual(await c.expect(20001), b"")

        # Login
        c.send(1003, build_1003("smoke_acct"))
        p = await c.expect(1004)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 0)
        self.assertEqual(len(p), 85)  # 77 + 8*1 channel
        uid, acct_type, flag1, flag2, cnt = struct.unpack_from("<IIBBI", p, 25)
        self.assertGreater(uid, 0)
        self.assertLess(acct_type, 4)
        self.assertEqual(cnt, 1)
        self.assertEqual(read_cstr(p[4:25]), "smoke_acct")

        # Character list
        c.send(6006, struct.pack("<I", 0))
        p = await c.expect(6007)
        res, nchar = struct.unpack_from("<iI", p, 0)
        self.assertEqual(res, 0)
        self.assertEqual(nchar, 1)
        self.assertEqual(len(p), 8 + 78 * nchar)

        # Select character -> 39B Slot B redirect
        c.send(6008, struct.pack("<I", 0))
        p = await c.expect(6009)
        self.assertEqual(len(p), 39)
        res, = struct.unpack_from("<i", p, 0)
        slot_b_ip = read_cstr(p[19:35])
        slot_b_port, = struct.unpack_from("<I", p, 35)
        self.assertEqual(res, 0)
        self.assertEqual(slot_b_port, self.cfg.port)

        # Switch server and enter Lobby via 6385
        lobby = await self.do_switch(c, slot_b_ip, slot_b_port)
        lobby.send(6385, b"")
        p = await lobby.expect(1024)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 0)
        p = await lobby.expect(6017)
        op, owner = struct.unpack_from("<ii", p, 0)
        self.assertEqual(op, 1)
        self.assertEqual(owner, uid)
        self.assertEqual(len(p), 150)  # 0 items -> 150 + 4*0
        # Client-side safety invariants for B0BE80 op=1:
        item_cnt, = struct.unpack_from("<I", p, 65)
        k12, = struct.unpack_from("<i", p, 126 + 4 * item_cnt)
        k248, = struct.unpack_from("<i", p, 142 + 4 * item_cnt)
        self.assertEqual(k12, 0)
        self.assertEqual(k248, 0)

        # Heartbeat while in lobby + codec state stays synchronized over many frames
        for _ in range(25):
            lobby.send(20000, b"")
            self.assertEqual(await lobby.expect(20001), b"")

        # Explicit 6016 refresh
        lobby.send(6016, struct.pack("<I", 0))
        p = await lobby.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 1)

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

    async def test_version_and_char_errors(self) -> None:
        bad = await self.new_client()
        bad.send(1003, build_1003("old_ver", version=b"0000000000000000"))
        p = await bad.expect(1004)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], -11)

        ok = await self.new_client()
        ok.send(1003, build_1003("err_acct"))
        await ok.expect(1004)
        ok.send(6008, struct.pack("<I", 99))
        p = await ok.expect(6009)
        self.assertEqual(len(p), 39)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], -6)
        # Session must stay alive after an error packet
        ok.send(6006, struct.pack("<I", 0))
        await ok.expect(6007)

        # Create-character entry: 21B {i32 char_id, char[15] name, u16} -> 6007 refresh + 6013 {i32 1}
        ok.send(6010, struct.pack("<i", 0) + cstr("Second", 15) + struct.pack("<H", 0))
        p = await ok.expect(6007)
        self.assertEqual(struct.unpack_from("<iI", p, 0), (0, 2))
        p = await ok.expect(6013)
        self.assertEqual(struct.unpack("<i", p), (1,))

    async def enter_lobby(self, account: str) -> WireClient:
        c = await self.new_client()
        c.send(1003, build_1003(account))
        p = await c.expect(1004)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 0)
        c.send(6008, struct.pack("<I", 0))
        p = await c.expect(6009)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 0)
        self.assertEqual(read_cstr(p[4:19]), "TestPlayer")
        port, = struct.unpack_from("<I", p, 35)
        lobby = await self.do_switch(c, "127.0.0.1", port)
        lobby.send(6385, b"")
        await lobby.expect(1024)
        return lobby

    async def test_multi_client_lobby_presence_chat_and_gm(self) -> None:
        a = await self.enter_lobby("alice")
        p = await a.expect(6017)
        self.assertEqual(struct.unpack_from("<ii", p, 0), (1, 1001))

        # Bob renames his default character first so the two avatars have distinct names.
        b0 = await self.new_client()
        b0.send(1003, build_1003("bob"))
        await b0.expect(1004)
        self.server.accounts["bob"].chars[0] = self.server.accounts["bob"].chars[0].__class__(
            char_id=1, name="BobChar", attr1=10
        )
        b0.send(6008, struct.pack("<I", 0))
        p = await b0.expect(6009)
        port, = struct.unpack_from("<I", p, 35)
        b = await self.do_switch(b0, "127.0.0.1", port)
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
        self.assertEqual(self.server.accounts["alice"].chars[0].attr1, 45)
        a.send(40001, struct.pack("<iii", 4, 77777, -1))
        p = await a.expect(40000)
        self.assertEqual(struct.unpack("<iii", p), (4, 1, 77777))

        # Bob disconnects -> Alice receives 6017 op=3 removal (23B)
        await b.close()
        p = await a.expect(6017)
        self.assertEqual(len(p), 23)
        self.assertEqual(struct.unpack_from("<ii", p, 0), (3, 0))
        self.assertEqual(read_cstr(p[8:23]), "BobChar")

    async def test_split_port_mode(self) -> None:
        await self.server.stop()
        self.cfg.game_port = 0
        # port=0, game_port=0 means single-port; use a fixed distinct ephemeral via socket
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            game_port = s.getsockname()[1]
        self.cfg.game_port = game_port
        await self.server.start()
        self.assertNotEqual(self.cfg.port, self.cfg.game_port)

        c = await self.new_client()
        c.send(1003, build_1003("split_acct"))
        await c.expect(1004)
        c.send(6008, struct.pack("<I", 0))
        p = await c.expect(6009)
        port, = struct.unpack_from("<I", p, 35)
        self.assertEqual(port, self.cfg.game_port)
        lobby = await self.do_switch(c, "127.0.0.1", port)
        lobby.send(6385, b"")
        await lobby.expect(1024)
        p = await lobby.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
