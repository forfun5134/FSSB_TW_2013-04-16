#!/usr/bin/env python3
"""Loopback end-to-end smoke test for the FreeStyle TW bring-up server.

Run from repo root:
    python3 -m unittest server.test_smoke -v
"""
from __future__ import annotations

import ast
import asyncio
import json
import math
from dataclasses import replace
import re
import socket
import struct
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from server import storage as storage_mod
from server.fs_server import (
    ChannelInfo,
    FreeStyleServer,
    GameRoom,
    ServerConfig,
    build_arg_parser,
    load_channels_json,
    validate_channels,
)
from server.p2p_enet import (
    MAX_UNESTABLISHED_PER_IP,
    ENetStunProtocol,
)
from server.p2p_relay import P2PRelayManager
from server.start_handshake import GameStartHandshake, _Participant
from server.catalog import load_catalog
from server.storage import (
    DEFAULT_PBKDF2_ITERS,
    INITIAL_ACCOUNT_UID,
    INITIAL_ITEM_UID,
    AccountStore,
    hash_password,
    verify_password,
)
from server.protocol import (
    CLIENT_VERSION,
    DEFAULT_ITEMS_FEMALE,
    DEFAULT_ITEMS_MALE,
    DEFAULT_NEW_CHAR_BP,
    DEFAULT_NEW_CHAR_SP,
    MAX_CHANNEL_COUNT,
    MAX_CHAR_LEVEL,
    NET_TYPE_ENET,
    ROOT,
    TCPPacketCoder,
    CharSummary,
    OwnedItem,
    P2PPeerEndpoint,
    StunReport,
    build_handshake_11,
    build_6011,
    build_6011_stub,
    build_6017_update_lobby_user,
    build_6039_user_info,
    build_32100,
    build_32102,
    build_32106,
    build_32108,
    build_32110,
    build_32112,
    build_32114,
    build_5002,
    build_6033,
    build_8002_begin,
    compose_p2p,
    cstr,
    decode_plain_header,
    decompose_p2p,
    default_items,
    encode_plain,
    filter_known_items,
    known_item_ids,
    parse_7072,
    parse_handshake_11,
    parse_32101,
    parse_32103,
    parse_32107,
    parse_32109,
    parse_32113,
    parse_32115,
    parse_6038_query,
    read_cstr,
    truncate_cp950_bytes,
    validate_account_name,
    validate_char_name,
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


class FakeENetStunClient(asyncio.DatagramProtocol):
    """Real-UDP ENet 1.1-variant client for the 32102 STUN/RTT phase (sub_AEC030).

    Performs CONNECT -> VERIFY_CONNECT -> 5 reliable ch0 `0xD1 '0' <seq> <tick>` probes,
    strictly validating the server's VERIFY_CONNECT echo, ACKs and 27B STUN observations.
    """

    def __init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None
        self.local_port: int = 0
        self.owner_name: str = ""
        self.connect_id = 0xA1B2C3D4
        self.server_addr: tuple[str, int] | None = None
        self.server_peer_id: int | None = None
        self.out_seq = 0
        self.in_seq = 0
        self.echoes: list[bytes] = []
        self.acks: list[tuple[int, int]] = []
        self.accept_connects = False
        self.accepted_peers: list[tuple[str, int]] = []
        self.punch_replies: dict[tuple[str, int], list[int]] = {}
        self.speed_packets: dict[tuple[str, int], int] = {}
        self.error: str = ""
        self._event = asyncio.Event()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        self.local_port = int(self.transport.get_extra_info("sockname")[1])

    def _wakeup(self) -> None:
        self._event.set()

    async def _wait(self, pred, timeout: float = 2.0) -> None:
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout
        while not pred():
            if self.error:
                raise AssertionError(self.error)
            rem = end - loop.time()
            if rem <= 0:
                raise AssertionError("FakeENetStunClient timed out waiting for server UDP reply")
            self._event.clear()
            if pred():
                return
            await asyncio.wait_for(self._event.wait(), rem)

    def _send(self, body: bytes, *, no_peer: bool = False, with_time: bool = True) -> None:
        assert self.transport is not None and self.server_addr is not None
        pid = 0x7FFF if no_peer else int(self.server_peer_id or 0)
        if with_time:
            hdr = struct.pack("<IHH", self.connect_id, pid | 0x8000, 0x1234)
        else:
            hdr = struct.pack("<IH", self.connect_id, pid)
        self.transport.sendto(hdr + body, self.server_addr)

    def _send_ack(self, channel: int, seq: int, sent_time: int) -> None:
        body = struct.pack(">BBHHH", 0x01, channel, 0, seq, sent_time)
        self._send(body, with_time=False)

    def send_raw0a(self, ip: str, port: int, payload: bytes) -> None:
        """Unconnected vtbl[9] probe: raw UDP [0x0A] + payload (sub_C70590 / sub_C6FD50)."""
        assert self.transport is not None
        self.transport.sendto(b"\x0a" + payload, (ip, port))

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            if data == b"\x00" * 5:
                return  # Host sub_AEDBA0 -> sub_C70710 NAT pre-poke (ignored by ENet)
            if data[:1] == b"\x0a":
                self._on_raw0a(data[1:], addr)
                return
            if len(data) < 6:
                raise AssertionError(f"short ENet datagram {len(data)}B")
            cid, pflags = struct.unpack_from("<IH", data, 0)
            if self.accept_connects and len(data) >= 48 and (data[8] & 0x0F) == 2:
                self._on_connect(data, addr, cid)
                return
            if cid != self.connect_id:
                raise AssertionError(f"bad connectID {cid:#x}")
            has_time = bool(pflags & 0x8000)
            stime = struct.unpack_from(">H", data, 6)[0] if has_time else 0
            pos = 8 if has_time else 6
            while pos + 4 <= len(data):
                cmdf, ch = data[pos], data[pos + 1]
                cmd = cmdf & 0x0F
                seq = struct.unpack_from(">H", data, pos + 2)[0]
                if cmd == 3:  # VERIFY_CONNECT (36B)
                    if len(data) < pos + 36:
                        raise AssertionError("short VERIFY_CONNECT")
                    srv_pid, mtu, win, ch_cnt, in_bw, out_bw, t0, t1, t2 = struct.unpack_from(
                        ">HHIIIIIII", data, pos + 4
                    )
                    assert (ch_cnt, mtu) == (2, 1400), (ch_cnt, mtu)
                    assert (t0, t1, t2) == (5000, 2, 2), (t0, t1, t2)
                    assert 4096 <= win <= 32768
                    self.server_peer_id = srv_pid
                    self.acks.append((ch, seq))
                    self._send_ack(ch, seq, stime)
                    pos += 36
                elif cmd == 6:  # SEND_RELIABLE
                    dlen = struct.unpack_from(">H", data, pos + 4)[0]
                    payload = data[pos + 6 : pos + 6 + dlen]
                    self.acks.append((ch, seq))
                    if cmdf & 0x80:
                        self._send_ack(ch, seq, stime)
                    if ((seq - self.in_seq) & 0xFFFF) < 0x8000 and seq != self.in_seq:
                        self.in_seq = seq
                        self.echoes.append(payload)
                    pos += 6 + dlen
                elif cmd == 1:  # ACK
                    pos += 8
                elif cmd == 4:  # DISCONNECT
                    self.server_peer_id = None
                    pos += 8
                else:
                    raise AssertionError(f"unexpected ENet cmd {cmd}")
            self._wakeup()
        except (AssertionError, struct.error) as exc:
            self.error = f"FakeENetStunClient: {exc}"
            self._wakeup()

    def _on_raw0a(self, payload: bytes, addr: tuple[str, int]) -> None:
        """Mirror sub_AEC6B0 ('1' -> '2') and sub_AED470 ('a' speed counter)."""
        if not payload:
            return
        tag = payload[0]
        if tag == 0x31 and len(payload) >= 24:  # '1' {tag, u32 seq, u32 tick, char[15] name}
            seq, tick = struct.unpack_from("<II", payload, 1)
            reply = b"\x32" + struct.pack("<II", seq, tick) + cstr(self.owner_name, 14)[:14].ljust(15, b"\x00")
            self.send_raw0a(addr[0], addr[1], reply)
        elif tag == 0x32 and len(payload) >= 9:  # '2' punch reply
            _seq, tick = struct.unpack_from("<II", payload, 1)
            self.punch_replies.setdefault(addr, []).append(tick)
        elif tag == 0x61:  # 'a' 200B upload probe
            self.speed_packets[addr] = self.speed_packets.get(addr, 0) + 1
        self._wakeup()

    def _on_connect(self, data: bytes, addr: tuple[str, int], cid: int) -> None:
        """Server-side CONNECT(40B) -> VERIFY_CONNECT(36B) (sub_C75AF0)."""
        has_time = bool(struct.unpack_from(">H", data, 4)[0] & 0x8000)
        pos = 8 if has_time else 6
        out_pid, mtu, win, ch_cnt, in_bw, out_bw, t0, t1, t2 = struct.unpack_from(">HHIIIIIII", data, pos + 4)
        cli_cid = struct.unpack_from("<I", data, pos + 36)[0]
        mtu_c = max(576, min(mtu, 4096))
        win_c = max(4096, min(win, 32768))
        body = struct.pack(
            ">BBHHHIIIIIII",
            0x83, 0xFF, 1, out_pid, mtu_c, win_c, ch_cnt, in_bw, out_bw, t0, t1, t2,
        )
        assert len(body) == 36
        hdr = struct.pack("<IHH", cli_cid, 0x8000, 0x1234)  # our server peerID = 0
        assert self.transport is not None
        self.transport.sendto(hdr + body, addr)
        # Track the connected client so subsequent reliable frames are validated & ACKed properly.
        self.connect_id = cli_cid
        self.server_addr = addr
        self.server_peer_id = out_pid
        self.in_seq = 0  # per-peer reliable receive sequence resets for the new ENet peer
        if addr not in self.accepted_peers:
            self.accepted_peers.append(addr)
        self._wakeup()

    async def enet_connect(self, ip: str, port: int) -> None:
        """State 6 (32114): plain ENet CONNECT -> VERIFY_CONNECT on the same UDP socket."""
        self.server_addr = (ip, port)
        self.server_peer_id = None
        self.connect_id = (self.connect_id + 0x101) & 0xFFFFFFFF
        self.out_seq = 1
        body = struct.pack(
            ">BBHHHIIIIIII",
            0x82, 0xFF, self.out_seq, 0, 1400, 32768, 2, 0, 0, 5000, 2, 2,
        ) + struct.pack("<I", self.connect_id)
        assert len(body) == 40
        self._send(body, no_peer=True)
        await self._wait(lambda: self.server_peer_id is not None)

    async def run_stun(self, ip: str, port: int, seq: int, count: int = 5) -> None:
        self.server_addr = (ip, port)
        # CONNECT (40B): cmd 2 | 0x80, ch 0xFF, seq 1
        self.out_seq = 1
        body = struct.pack(
            ">BBHHHIIIIIII",
            0x82, 0xFF, self.out_seq, 0, 1400, 32768, 2, 0, 0, 5000, 2, 2,
        ) + struct.pack("<I", self.connect_id)
        assert len(body) == 40
        self._send(body, no_peer=True)
        await self._wait(lambda: self.server_peer_id is not None)
        for i in range(count):
            self.out_seq += 1
            tick = 1000 + 300 * i
            probe = b"\xd1\x30" + struct.pack("<II", seq, tick)
            cmd = struct.pack(">BBHH", 0x86, 0, self.out_seq, len(probe)) + probe
            self._send(cmd)
            want = len(self.echoes) + 1
            await self._wait(lambda w=want: len(self.echoes) >= w)
            expected = (
                b"\xd1\x30"
                + struct.pack("<II", seq, tick)
                + cstr("127.0.0.1", 16)
                + struct.pack("<H", self.local_port)
            )
            if self.echoes[-1] != expected:
                raise AssertionError(f"STUN echo mismatch: {self.echoes[-1].hex()} != {expected.hex()}")
        # Client disconnects from STUN after 5 echoes (sub_AEC030 L835221).
        self.out_seq += 1
        self._send(struct.pack(">BBHI", 0x84, 0xFF, self.out_seq, 0))

    def close(self) -> None:
        if self.transport is not None:
            self.transport.close()
            self.transport = None


class P2PWireBot:
    """Step-driven Stage 4 TCP responder paired with a real UDP FakeENetStunClient."""

    def __init__(self, wire: WireClient, char_name: str, *, rtt_ms: int = 20) -> None:
        self.wire = wire
        self.char_name = char_name
        self.rtt_ms = rtt_ms
        self.enet: FakeENetStunClient | None = None
        self.host_announcements: list[str] = []
        self.last_peers: list[P2PPeerEndpoint] = []
        self.punch_rounds: list[list[P2PPeerEndpoint]] = []
        self.suppress_first_punch: bool = False

    async def open_udp(self) -> None:
        self.close()
        loop = asyncio.get_running_loop()
        _, proto = await loop.create_datagram_endpoint(FakeENetStunClient, local_addr=("127.0.0.1", 0))
        proto.owner_name = self.char_name
        self.enet = proto

    def close(self) -> None:
        if self.enet is not None:
            self.enet.close()
            self.enet = None

    def _note_32110(self, p: bytes) -> None:
        assert len(p) == 213
        missing = struct.unpack_from("<i", p, 4)[0]
        assert missing == 0
        self.host_announcements.append(read_cstr(p[8:23]))

    async def do_32100(self, *, reply: bool = True, code: int = 0) -> int:
        p = await self.wire.expect(32100)
        self._assert_32100(p)
        seq = struct.unpack_from("<I", p, 0)[0]
        if reply:
            self.wire.send(32101, struct.pack("<Iii", seq, code, 16))
        return seq

    @staticmethod
    def _assert_32100(p: bytes) -> None:
        assert len(p) == 12
        _seq, _arg1, net_type = struct.unpack("<III", p)
        assert net_type == NET_TYPE_ENET

    async def do_32102_real_stun(self, seq: int) -> None:
        p = await self.wire.expect(32102)
        assert len(p) == 22
        got_seq, = struct.unpack_from("<I", p, 0)
        assert got_seq == seq
        ip = read_cstr(p[4:20])
        port, = struct.unpack_from("<H", p, 20)
        await self.open_udp()
        assert self.enet is not None
        await self.enet.run_stun(ip, port, seq)
        lp = self.enet.local_port
        self.send_32103(seq, lp, lp)

    def send_32103(self, seq: int, pub_port: int, loc_port: int, *, status: int = 0, err: int = 0) -> None:
        pkt = (
            struct.pack("<Ib", seq, status)
            + cstr("127.0.0.1", 16)
            + struct.pack("<H", pub_port)
            + cstr("127.0.0.1", 16)
            + struct.pack("<Hiii", loc_port, self.rtt_ms, 0, err)
        )
        assert len(pkt) == 53
        self.wire.send(32103, pkt)

    async def _expect_skipping_32110(self, want_pid: int) -> bytes:
        while True:
            pid, p = await self.wire.recv()
            if pid == 32110:
                self._note_32110(p)
                continue
            assert pid == want_pid, f"{self.char_name}: expected {want_pid}, got {pid}"
            return p

    async def do_32106_32107(self, seq: int, reach: dict[str, tuple[int, int]] | None = None) -> None:
        p = await self._expect_skipping_32110(32106)
        got_seq, k = struct.unpack_from("<II", p, 0)
        assert got_seq == seq
        assert len(p) == 8 + 51 * k
        assert self.enet is not None
        peers: list[P2PPeerEndpoint] = []
        entries = bytearray()
        for i in range(k):
            off = 8 + 51 * i
            nm = read_cstr(p[off : off + 15])
            pub_ip = read_cstr(p[off + 15 : off + 31])
            pub_port = struct.unpack_from("<H", p, off + 31)[0]
            loc_ip = read_cstr(p[off + 33 : off + 49])
            loc_port = struct.unpack_from("<H", p, off + 49)[0]
            assert nm != self.char_name, "32106 must exclude the recipient itself"
            ep = P2PPeerEndpoint(nm, pub_ip, pub_port, loc_ip, loc_port)
            peers.append(ep)
        round_idx = len(self.punch_rounds)
        self.punch_rounds.append(peers)
        suppress = self.suppress_first_punch and round_idx == 0
        if not suppress:
            for ep in peers:
                probe = b"\x31" + struct.pack("<II", seq, 1000) + cstr(self.char_name, 14)[:14].ljust(15, b"\x00")
                targets = {(ep.pub_ip, ep.pub_port)}
                if ep.loc_port:
                    targets.add((ep.loc_ip, ep.loc_port))
                for ip, port in targets:
                    if ip and port:
                        self.enet.send_raw0a(ip, port, probe)
        if reach is None and not suppress:
            for ep in peers:
                await self._punch_once(ep, seq)
        for ep in peers:
            if suppress:
                obs_ip, obs_port, cnt, rtt = "", 0, 0, 0
            elif reach is None:
                # Report the endpoint we actually sent to (relay pub_port when loc_port == 0).
                dst_port = ep.loc_port or ep.pub_port
                dst_ip = ep.loc_ip if ep.loc_port else ep.pub_ip
                obs_ip, obs_port, cnt, rtt = dst_ip, dst_port, 8, 8 * self.rtt_ms
            else:
                cnt, rtt = reach.get(ep.name, (8, 8 * self.rtt_ms))
                obs_ip, obs_port = ep.loc_ip, ep.loc_port
            entries += cstr(ep.name, 15) + cstr(obs_ip, 16) + struct.pack("<Hii", obs_port, cnt, rtt)
        self.last_peers = peers
        self.wire.send(32107, struct.pack("<Iii", seq, 16, k) + bytes(entries))

    async def _punch_once(self, ep: P2PPeerEndpoint, seq: int) -> None:
        """Keep sending '1' probes until 8 '2' replies arrive on the LAN/observed endpoint."""
        assert self.enet is not None
        addr = (ep.loc_ip, ep.loc_port) if ep.loc_port else (ep.pub_ip, ep.pub_port)
        end = asyncio.get_running_loop().time() + 2.0
        while len(self.enet.punch_replies.get(addr, [])) < 8:
            probe = b"\x31" + struct.pack("<II", seq, 1000) + cstr(self.char_name, 14)[:14].ljust(15, b"\x00")
            self.enet.send_raw0a(addr[0], addr[1], probe)
            try:
                await self.enet._wait(lambda a=addr: len(self.enet.punch_replies.get(a, [])) >= 8, timeout=0.03)
            except (AssertionError, TimeoutError):
                if asyncio.get_running_loop().time() >= end:
                    raise AssertionError(f"{self.char_name}: punch to {addr} timed out")

    async def do_32108_32109(self, seq: int) -> None:
        p = await self._expect_skipping_32110(32108)
        got_seq, bw = struct.unpack("<II", p)
        assert got_seq == seq and bw > 0
        assert self.enet is not None
        for pr in self.last_peers:
            pkt = b"\x61" + b"\x00" * 199  # 200B 'a' upload probe (sub_AED470)
            ip, port = (pr.loc_ip, pr.loc_port) if pr.loc_port else (pr.pub_ip, pr.pub_port)
            for _ in range(4):
                self.enet.send_raw0a(ip, port, pkt)
        body = b"".join(cstr(pr.name, 15) + struct.pack("<i", 16000) for pr in self.last_peers)
        self.wire.send(32109, struct.pack("<Ii", seq, len(self.last_peers)) + body)

    async def do_32112_host(
        self, seq: int, *, res: int = 0, peers: list[tuple[str, int]] = (),
    ) -> tuple[int, ...]:
        """Host 32112 @4==0: accept ENet connects + sub_AEDBA0 5B pre-poke, then 32113{seq,res,0}."""
        p = await self._expect_skipping_32110(32112)
        assert len(p) == 44
        got_seq, nat_flag, _port1 = struct.unpack_from("<IiH", p, 0)
        assert got_seq == seq and nat_flag == 0
        opts = struct.unpack_from("<4i", p, 28)
        assert self.enet is not None
        self.enet.accept_connects = True
        if res == 0:
            for ip, port in peers:
                self.enet.transport.sendto(b"\x00" * 5, (ip, port))
        self.wire.send(32113, struct.pack("<IiH", seq, res, 0))
        return opts

    async def do_32114_32115(self, seq: int, *, res: int = 0, real_udp: bool = True) -> tuple[str, int]:
        """Client 32114 -> state 6 real ENet CONNECT on the SAME UDP socket -> 32115{seq,res}."""
        p = await self._expect_skipping_32110(32114)
        assert len(p) == 22
        got_seq, = struct.unpack_from("<I", p, 0)
        assert got_seq == seq
        ip = read_cstr(p[4:20])
        port = struct.unpack_from("<H", p, 20)[0]
        assert self.enet is not None
        assert port == self.enet.local_port or port > 0
        if real_udp and res == 0:
            # Same local UDP socket as 32102 STUN / 32106 punch (mgr+404 reuse).
            await self.enet.enet_connect(ip, port)
        self.wire.send(32115, struct.pack("<Ii", seq, res))
        return ip, port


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
        self.cfg.pw_iterations = 1_000  # keep ~60 smoke logins fast; KDF strength tested in #17
        self.cfg.chat_min_interval = 0.0  # rapid-fire legacy tests; rate-limit tested in P1-A
        # Existing 12 cases are TCP-only; test_stage4_p2p_start_handshake enables the full
        # 32100..32115 state machine + real UDP ENet STUN client explicitly.
        self.cfg.p2p_handshake = False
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
        gate = await c.expect(8498)  # M-18: mgr+3888=0, mgr+3900=1 delete-button gate
        self.assertEqual(struct.unpack("<6i", gate), (0, 0, 0, 1, 0, 0))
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
            acct = self.server.accounts[account]
            prev = acct.chars[0]
            # Preserve R13 v2 fields (starter owned_items UIDs, BP/SP, skills) when renaming.
            acct.chars[0] = replace(prev, name=char_name, level=10)
            acct.sync_currency()
            self.server.save_now(acct)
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

    async def expect_lobby_8002(self, c: WireClient, *, entering_char: str | None = None) -> bytes:
        """Read lobby 8002 upsert/remove + 8002(4) end, asserting F-37's leading 6017 op=3
        when a lobby peer just entered a room (create_room / join_room)."""
        if entering_char is not None:
            rm = await c.expect(6017)
            self.assertEqual(len(rm), 23)
            self.assertEqual(struct.unpack_from("<ii", rm, 0), (3, 0))
            self.assertEqual(read_cstr(rm[8:23]), entering_char)
        first = await c.expect(8002)
        self.assertEqual(await c.expect(8002), struct.pack("<i", 4))
        return first

    async def expect_lobby_3002(
        self, c: WireClient, *, entering_char: str | None = None
    ) -> list[bytes]:
        """Read 3002 incremental/page frames through sub=4, acking EVERY one with 3450.

        D-19 assertion by construction: any legacy 8002 (especially sub=0) in this stream fails.
        """
        if entering_char is not None:
            rm = await c.expect(6017)
            self.assertEqual(len(rm), 23)
            self.assertEqual(struct.unpack_from("<ii", rm, 0), (3, 0))
            self.assertEqual(read_cstr(rm[8:23]), entering_char)
        frames: list[bytes] = []
        kind0: int | None = None
        while True:
            pid, payload = await c.recv()
            self.assertEqual(pid, 3002, f"expected 3002 stream, got {pid}")
            self.assertGreaterEqual(len(payload), 8)
            kind, subcmd = struct.unpack_from("<2i", payload, 0)
            if kind0 is None:
                kind0 = kind
            self.assertEqual(kind, kind0)
            frames.append(payload)
            c.send(3450, bytes([kind + 1]))
            if subcmd == 4:
                break
        return frames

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
        await back.expect(8498)

    async def test_version_and_char_errors(self) -> None:
        bad = await self.new_client()
        bad.send(1003, build_1003("old_ver", version=b"0000000000000000"))
        p = await bad.expect(1004)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], -11)

        ok = await self.new_client()
        ok.send(1003, build_1003("err_acct"))
        await ok.expect(1004)
        # Unknown channel id in 6010 -> 6009(-2 T_MSG_LEAGUE_002) (39B)
        ok.send(6010, struct.pack("<i", 99) + b"\x00" * 17)
        p = await ok.expect(6009)
        self.assertEqual(len(p), 39)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], -2)
        # Closed channel -> 6009(-30 T_MSG_MATCH_0xx not open); level outside [min,max] -> 6009(-23)
        orig_chans = self.server.channels
        try:
            self.server.channels = [
                ChannelInfo(channel_id=10, name="Closed", is_open=0),
                ChannelInfo(channel_id=11, name="HighLv", min_level=20, max_level=50),
            ]
            ok.send(6010, struct.pack("<i", 10) + b"\x00" * 17)
            self.assertEqual(struct.unpack_from("<i", await ok.expect(6009), 0)[0], -30)
            ok.send(6010, struct.pack("<i", 11) + b"\x00" * 17)
            self.assertEqual(struct.unpack_from("<i", await ok.expect(6009), 0)[0], -23)
        finally:
            self.server.channels = orig_chans
        # Session must stay alive after an error packet
        ok.send(6134, b"")
        await ok.expect(6135)
        await ok.expect(8498)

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
        await ok.expect(8498)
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

        # Bob (still in Lobby) gets F-37 6017 op=3(Alice) then 8002 subcmd 1 (101B) + subcmd 4 (4B)
        p = await self.expect_lobby_8002(b, entering_char="TestPlayer")
        self.assertEqual(len(p), 101)
        self.assertEqual(struct.unpack_from("<ii", p, 0), (1, room_no))
        self.assertEqual(struct.unpack_from("<i", p, 86)[0], 0)  # waiting state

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

        # 6b. Non-master 6022 is rejected via room system chat (F-33); 6046 never starts a game.
        b.send(6022, struct.pack("<i", 0))
        pn = await b.expect(5002)
        self.assertEqual(struct.unpack_from("<iB", pn, 0), (9, 0))
        self.assertIn(b"room master", pn[24:])
        a.send(6046, struct.pack("<i", 0))
        self.assertFalse(self.server.rooms[room_no].playing)
        # Stock clientoption.opt (m_Readybutton=0): require_ready defaults to False, so even if
        # Bob were not ready, balanced 1v1 could start; with require_ready=True it blocks.
        b.send(15301, b"")  # toggle Bob ready -> 0
        for c in (a, b):
            await c.expect(6017)
        self.cfg.require_ready = True
        a.send(6022, struct.pack("<i", 0))
        pn = await a.expect(5002)
        self.assertEqual(struct.unpack_from("<iB", pn, 0), (9, 0))
        self.assertIn(b"Ready", pn[24:])
        self.assertEqual(struct.unpack("<i", await a.expect(6025)), (-8,))  # F-41 unlock master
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
        self.assertEqual(struct.unpack("<i", await a.expect(4002)), (0,))
        p = await b.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 3)
        self.assertEqual(read_cstr(p[8:23]), "TestPlayer")
        p = await b.expect(6017)
        self.assertEqual(len(p), 43)
        self.assertEqual(struct.unpack_from("<i", p, 23)[0], 1)  # Bob promoted to chief

        # Bob leaves via 4001{0,0} -> 4002(0); empty room is deleted and Alice (now in lobby)
        # gets 8002 subcmd 3 + 4, then F-37 full op=1 re-adding Bob's avatar.
        b.send(4001, struct.pack("<ii", 0, 0))
        self.assertEqual(struct.unpack("<i", await b.expect(4002)), (0,))
        self.assertNotIn(room_no, self.server.rooms)
        self.assertEqual(struct.unpack("<ii", await a.expect(8002)), (3, room_no))
        self.assertEqual(await a.expect(8002), struct.pack("<i", 4))
        p_upd = await a.expect(6017)
        n_items = struct.unpack_from("<i", p_upd, 65)[0]
        self.assertEqual(len(p_upd), 150 + 4 * n_items)
        self.assertEqual(struct.unpack_from("<ii", p_upd, 0), (1, self.server.accounts["bob"].uid))
        self.assertEqual(read_cstr(p_upd[8:23]), "BobChar")
        self.assertEqual(struct.unpack_from("<ii", p_upd, 23), (0, 0))  # chief=0, ready=0
        self.assertEqual(_6017_slot(p_upd), 0)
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
        # Joining a non-existent room -> 8006(req=0, res=-1) + 5002 lobby notice (F-32)
        a.send(8005, struct.pack("<ii", 0, 999))
        self.assertEqual(struct.unpack("<iiiB", await a.expect(8006)), (0, -1, 0, 0))
        pn = await a.expect(5002)
        self.assertEqual(struct.unpack_from("<iB", pn, 0), (0, 0))
        self.assertIn(b"does not exist", pn[24:])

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
        # F-33/F-41: room chat (5002 type=9) explains why, then 6025{-8} silently unlocks
        # Room+1853 / Start / Leave WITHOUT popping the misleading NET_012 virtual-IP dialog.
        pn = await a.expect(5002)
        self.assertEqual(struct.unpack_from("<iB", pn, 0), (9, 0))
        self.assertIn(b"balanced", pn[24:])
        self.assertEqual(struct.unpack("<i", await a.expect(6025)), (-8,))

        # Playing room rejects new joiners with wire -1 (MATCH_052) + 5002 explanation (F-32).
        self.cfg.allow_solo_start = True
        a.send(6022, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await a.expect(6025)), (0,))
        b = await self.enter_lobby("late_joiner")
        await self.await_lobby_self(b, "late_joiner")
        b.send(8005, struct.pack("<ii", 0, room_no))
        self.assertEqual(struct.unpack("<iiiB", await b.expect(8006)), (0, -1, 0, 0))
        pn = await b.expect(5002)
        self.assertEqual(struct.unpack_from("<iB", pn, 0), (0, 0))
        self.assertIn(b"in a match", pn[24:])

        # Room-full rejection (-1 T_MSG_MATCH_052) with --room-size 2.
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
        self.assertEqual(struct.unpack("<iiiB", await d.expect(8006)), (0, -1, 0, 0))

        # Idempotent leave: client may send 8007 and 4001 on the same click; only ONE 6017 op=3
        # may be broadcast to the remaining teammate.
        b.send(8007, struct.pack("<i", 0))
        b.send(4001, struct.pack("<ii", 0, 0))
        self.assertEqual(struct.unpack("<i", await b.expect(4002)), (0,))
        self.assertEqual(struct.unpack("<i", await b.expect(4002)), (0,))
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

        # Bob first consumes Slot B (6385 -> 1024), then leaves back to Slot A (6121 -> 6081
        # arms a fresh Slot A PendingRedirect carrying tkt_b/tok_b) and reconnects via 1023
        # carrying @70="BobAlt" -> selected_char syncs to slot 1.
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
        """M-02 / D-05 / F-36: Room -> Game -> 8107 -> Room resync; Game 4001 -> 4002 Lobby."""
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
        self.assertEqual(struct.unpack_from(
            "<ii", await self.expect_lobby_8002(b, entering_char="AliceChar"), 0), (1, rno))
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

        # 2) Start again, then Bob exits from Game via 4001{1,0}: Bob gets 4002 (NEVER 8064!),
        #    and Alice (left alone in Game) is auto-pulled back to Room via 8107.
        a.send(6022, struct.pack("<i", 0))
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (0,))
        self.assertTrue(room.playing)
        b.send(4001, struct.pack("<ii", 1, 0))
        self.assertEqual(struct.unpack("<i", await b.expect(4002)), (0,))
        self.assertEqual(struct.unpack("<i", await a.expect(8107)), (0,))
        self.assertFalse(room.playing)
        self.assertIsNone(self.server.online["bob"].room)
        self.assertEqual(self.server.online["bob"].stage, "lobby")
        self.assertEqual(self.server.online["alice"].stage, "room")
        self.assertEqual(list(room.members), ["alice"])
        # Dave (in ch1 lobby) gets room 8002 updates then F-37 full op=1 for Bob (chief=0/ready=0).
        frames_d = await d.collect_until(6017)
        self.assertTrue(all(pid == 8002 for pid, _ in frames_d[:-1]))
        lu = frames_d[-1][1]
        self.assertEqual(struct.unpack_from("<i", lu, 0)[0], 1)
        self.assertEqual(len(lu), 150 + 4 * struct.unpack_from("<i", lu, 65)[0])
        self.assertEqual(read_cstr(lu[8:23]), "BobChar")
        self.assertEqual(struct.unpack_from("<ii", lu, 23), (0, 0))
        # After 4002 -> Lobby, Bob re-enters Lobby UI and requests 8001: sees room rno waiting.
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
        self.assertEqual(struct.unpack_from(
            "<ii", await self.expect_lobby_8002(b, entering_char="TestPlayer"), 0), (1, rno))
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

        # Room now full (2/2): Dave in ch1 lobby gets -1 (T_MSG_MATCH_052) on join.
        d = await self.enter_lobby("dave", char_name="DaveChar")
        await self.await_lobby_self(d, "dave")
        d.send(8005, struct.pack("<ii", 0, rno))
        self.assertEqual(struct.unpack("<iiiB", await d.expect(8006)), (0, -1, 0, 0))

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
        # Bob's real client auto-sends 8007 upon 4006 -> exactly ONE 4002{0}, stage back to lobby,
        # and Dave (ch1 lobby) receives Bob's F-37 op=1 avatar re-add (was missing before!).
        b.send(8007, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await b.expect(4002)), (0,))
        self.assertIsNone(self.server.online["bob"].room)
        self.assertEqual(self.server.online["bob"].stage, "lobby")
        self.assertTrue(self.server.online["bob"]._in_lobby_presence)  # F-30
        frames_d = await d.collect_until(6017)
        self.assertTrue(all(pid == 8002 for pid, _ in frames_d[:-1]))
        self.assertEqual(struct.unpack_from("<i", frames_d[-1][1], 0)[0], 1)
        self.assertEqual(read_cstr(frames_d[-1][1][8:23]), "BobChar")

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

    async def test_stage4_p2p_start_handshake(self) -> None:
        """M-01: 32100..32115 wire layouts + real UDP ENet STUN + full multi-player start/abort FSM."""
        # ---- 1) Pure wire builders/parsers & Composer (exact RE-verified sizes) ----
        p100 = build_32100(7, NET_TYPE_ENET, arg1=9)
        self.assertEqual(struct.unpack("<III", p100), (7, 9, 2))  # net_type is @8, NOT @4
        with self.assertRaises(ValueError):
            build_32100(7, 1)  # net_type=1 has no plugin in client
        for pkt in (build_32102(7, "127.0.0.1", 10002), build_32114(7, "127.0.0.1", 10002)):
            self.assertEqual(len(pkt), 22)  # old docs wrongly said 42B
            self.assertEqual(struct.unpack_from("<I", pkt, 0)[0], 7)
            self.assertEqual(read_cstr(pkt[4:20]), "127.0.0.1")
            self.assertEqual(struct.unpack_from("<H", pkt, 20)[0], 10002)
        peers = [P2PPeerEndpoint("BobChar", "1.2.3.4", 5000, "192.168.1.2", 5001)]
        p106 = build_32106(7, peers)
        self.assertEqual(len(p106), 8 + 51)
        self.assertEqual(struct.unpack_from("<II", p106, 0), (7, 1))
        self.assertEqual(read_cstr(p106[8:23]), "BobChar")
        self.assertEqual(struct.unpack_from("<H", p106, 8 + 31)[0], 5000)
        self.assertEqual(struct.unpack_from("<H", p106, 8 + 49)[0], 5001)
        self.assertEqual(build_32108(7, 128), struct.pack("<II", 7, 128))
        p110 = build_32110(7, "AliceChar", [("AliceChar", 5), ("BobChar", 3)])
        self.assertEqual(len(p110), 213)
        self.assertEqual(read_cstr(p110[8:23]), "AliceChar")
        self.assertEqual(struct.unpack_from("<i", p110, 23 + 15)[0], 5)
        p112 = build_32112(7, True, "10.0.0.2", 6000, opts=(1, 0, 1, 0))
        self.assertEqual(len(p112), 44)
        self.assertEqual(struct.unpack_from("<IiH", p112, 0), (7, 1, 0))
        self.assertEqual(read_cstr(p112[10:26]), "10.0.0.2")
        self.assertEqual(struct.unpack_from("<H4i", p112, 26), (6000, 1, 0, 1, 0))
        self.assertEqual(parse_32101(struct.pack("<Iii", 7, 0, 16)), (7, 0, 16))
        rep53 = parse_32103(
            struct.pack("<Ib", 7, 0) + cstr("1.2.3.4", 16) + struct.pack("<H", 5000)
            + cstr("1.2.3.4", 16) + struct.pack("<Hiii", 5000, 12, 0, 0)
        )
        self.assertTrue(rep53.open_nat)
        self.assertEqual((rep53.pub_port, rep53.avg_rtt), (5000, 12))
        self.assertEqual(parse_32103(struct.pack("<Ib", 7, -1)).status, -1)  # 5B early-abort form
        with self.assertRaises(ValueError):
            parse_32103(b"\x00" * 52)
        p107 = struct.pack("<Iii", 7, 16, 1) + cstr("BobChar", 15) + cstr("1.2.3.4", 16) + struct.pack("<Hii", 5000, 8, 96)
        s7, dt7, pr7 = parse_32107(p107)
        self.assertEqual((s7, dt7, pr7[0].name, pr7[0].recv_cnt, pr7[0].rtt_sum), (7, 16, "BobChar", 8, 96))
        self.assertEqual(parse_32109(struct.pack("<Ii", 7, 1) + cstr("BobChar", 15) + struct.pack("<i", 16000)),
                         (7, [("BobChar", 16000)]))
        self.assertEqual(parse_32109(struct.pack("<I", 0)), (0, []))  # seq-mismatch 4B fallback
        self.assertEqual(parse_32113(struct.pack("<IiH", 7, 0, 5000)), (7, 0, 5000))
        self.assertEqual(parse_32115(struct.pack("<Ii", 7, -1)), (7, -1))
        frame = compose_p2p(6602, struct.pack("<iiif", 1, 0, 1, 0.0))
        self.assertEqual(decompose_p2p(frame), (6602, struct.pack("<iiif", 1, 0, 1, 0.0)))
        bad = bytearray(frame)
        bad[0] ^= 0xFF
        with self.assertRaises(ValueError):
            decompose_p2p(bytes(bad))

        # ---- 2) Solo full handshake with real UDP ENet STUN ----
        self.assertIsNotNone(self.server.stun)
        self.cfg.p2p_handshake = True
        self.cfg.game_duration = 0.08
        solo = await self.enter_lobby("solo", char_name="SoloChar")
        await self.await_lobby_self(solo, "solo")
        solo.send(8005, struct.pack("<i", 1))
        _, res, rno_solo, _ = struct.unpack("<iiiB", await solo.expect(8006))
        self.assertEqual(res, 0)
        solo.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(solo)
        bot_s = P2PWireBot(solo, "SoloChar", rtt_ms=5)
        solo.send(6022, struct.pack("<i", 0))
        seq = await bot_s.do_32100()
        self.assertEqual(seq, 1)
        self.assertEqual(self.server.online["solo"].stage, "room")  # still in Room during handshake!
        await bot_s.do_32102_real_stun(seq)
        await bot_s.do_32106_32107(seq)
        self.assertEqual(bot_s.last_peers, [])  # k == 0 for solo
        self.assertEqual(bot_s.host_announcements, ["SoloChar"])
        await bot_s.do_32112_host(seq)  # 32108 & 32114 skipped for solo
        self.assertEqual(struct.unpack("<i", await solo.expect(6025)), (0,))
        self.assertEqual(self.server.online["solo"].stage, "game")
        self.assertEqual(struct.unpack("<i", await solo.expect(8107)), (0,))  # game_duration starts AFTER 6025
        bot_s.close()
        await solo.close()

        # ---- 3) 1v1: Host re-election after punch (Alice lower RTT, but unreachable) ----
        self.cfg.game_duration = 0.0
        self.cfg.allow_solo_start = False
        a = await self.enter_lobby("alice", char_name="AliceChar")
        await self.await_lobby_self(a, "alice")
        b = await self.enter_lobby("bob", char_name="BobChar")
        await self.await_lobby_self(b, "bob")
        await a.expect(6017)  # Bob joined lobby
        a.send(8005, struct.pack("<i", 1))
        _, res, rno, _ = struct.unpack("<iiiB", await a.expect(8006))
        self.assertEqual(res, 0)
        await self.expect_lobby_8002(b, entering_char="AliceChar")
        a.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(a)
        b.send(8005, struct.pack("<ii", 0, rno))
        await b.expect(8006)
        b.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(b)
        await a.expect(6017)
        b.send(6020, struct.pack("<i", 1))
        await b.expect(6021)
        await a.expect(6017)
        await b.expect(6017)

        bot_a = P2PWireBot(a, "AliceChar", rtt_ms=20)
        bot_b = P2PWireBot(b, "BobChar", rtt_ms=40)
        room = self.server.rooms[rno]

        async def begin_to_punch() -> int:
            a.send(6022, struct.pack("<i", 0))
            s_a = await bot_a.do_32100()
            s_b = await bot_b.do_32100()
            self.assertEqual(s_a, s_b)
            await asyncio.gather(bot_a.do_32102_real_stun(s_a), bot_b.do_32102_real_stun(s_b))
            return s_a

        # Match 1: Alice is prelim host (20ms < 40ms), but Bob hears Alice 0 times while
        # Alice hears Bob 8 times -> Bob must win final election and be re-announced via 32110.
        seq = await begin_to_punch()
        self.assertEqual(room.game_seq, 1)  # per-room sequence; stale seq ignored below
        b.send(32101, struct.pack("<Iii", seq + 99, 0, 16))  # stale seq must not corrupt state
        await asyncio.gather(
            bot_a.do_32106_32107(seq, reach={"BobChar": (8, 160)}),
            bot_b.do_32106_32107(seq, reach={"AliceChar": (0, 0)}),
        )
        self.assertEqual(bot_a.host_announcements, ["AliceChar"])
        self.assertEqual(bot_b.host_announcements, ["AliceChar"])
        self.assertEqual([p.name for p in bot_a.last_peers], ["BobChar"])
        self.assertEqual([p.name for p in bot_b.last_peers], ["AliceChar"])
        await asyncio.gather(bot_a.do_32108_32109(seq), bot_b.do_32108_32109(seq))

        # Drive Host Bob's 32112 manually WITHOUT replying yet: Alice must NOT get 32114 or 6025.
        bot_b._note_32110(await b.expect(32110))  # re-announcement: BobChar now hosts
        bot_a._note_32110(await a.expect(32110))
        self.assertEqual(bot_a.host_announcements[-1], "BobChar")
        p112_b = await b.expect(32112)
        self.assertEqual(struct.unpack_from("<Ii", p112_b, 0), (seq, 0))  # Bob = player Host
        assert bot_a.enet is not None and bot_b.enet is not None
        bot_b.enet.accept_connects = True
        # sub_AEDBA0 pre-poke to Alice's 32107 observed endpoint (5B zero raw UDP).
        bot_b.enet.transport.sendto(b"\x00" * 5, ("127.0.0.1", bot_a.enet.local_port))
        await asyncio.sleep(0.03)
        from server.start_handshake import StartPhase
        self.assertIs(room.handshake.phase, StartPhase.HOST_BIND)
        self.assertTrue(room.playing)
        self.assertEqual(self.server.online["alice"].stage, "room")
        b.send(32113, struct.pack("<IiH", seq, 0, 0))  # Host ready (port 0, like sub_AEDB20)

        # Alice gets 32114 pointing at Bob's LAN endpoint and opens a REAL ENet connection
        # from her 32102/32106 UDP socket -> Bob's ENet Host accepts CONNECT -> VERIFY_CONNECT.
        ip_a, port_a = await bot_a.do_32114_32115(seq)
        self.assertEqual((ip_a, port_a), ("127.0.0.1", bot_b.enet.local_port))
        self.assertEqual(bot_b.enet.accepted_peers, [("127.0.0.1", bot_a.enet.local_port)])
        self.assertGreaterEqual(bot_a.enet.speed_packets.get(("127.0.0.1", bot_b.enet.local_port), 0), 4)
        self.assertGreaterEqual(bot_b.enet.speed_packets.get(("127.0.0.1", bot_a.enet.local_port), 0), 4)
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (0,))
        self.assertIsNone(room.handshake)
        self.assertEqual(self.server.online["alice"].stage, "game")
        self.assertEqual(self.server.online["bob"].stage, "game")
        self.assertEqual(self.server.end_room_game(room, reason="stage4 test"), 2)
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(8107)), (0,))
        for cl, other in ((a, b), (b, a)):
            cl.send(8023, struct.pack("<i", 0))
            await cl.expect(8024)
            await cl.expect(6041)
            await cl.expect(6033)
            cl.send(6018, struct.pack("<i", 0))
            await self.recv_room_init(cl)
            self.assertEqual(struct.unpack_from("<i", await other.expect(6017), 0)[0], 1)

        # ---- 4) Client 32115 error (-1 ENet connect timeout) aborts for EVERYONE; room reusable ----
        seq = await begin_to_punch()
        await asyncio.gather(bot_a.do_32106_32107(seq), bot_b.do_32106_32107(seq))
        await asyncio.gather(bot_a.do_32108_32109(seq), bot_b.do_32108_32109(seq))
        # Both reachable: lower RTT wins -> Alice (chief, 20ms) is Host.
        await bot_a.do_32112_host(seq, peers=[("127.0.0.1", bot_b.enet.local_port)])
        await bot_b.do_32114_32115(seq, res=-1, real_udp=False)
        for cl in (a, b):
            pkt = await cl.expect(5002)
            self.assertEqual(struct.unpack_from("<i", pkt, 0)[0], 9)
            self.assertIn(b"res=-1", pkt)
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (-2,))  # F-41 NET_025 unlock
        self.assertFalse(room.playing)
        self.assertIsNone(room.handshake)
        self.assertEqual(self.server.online["alice"].stage, "room")
        self.assertEqual(self.server.online["bob"].stage, "room")

        # ---- 5) STUN error code (32103 status=-1) aborts before 32106 ----
        a.send(6022, struct.pack("<i", 0))
        seq = await bot_a.do_32100()
        await bot_b.do_32100()
        await a.expect(32102)
        await b.expect(32102)
        bot_a.send_32103(seq, 0, 0, status=-1, err=-2)
        for cl in (a, b):
            pkt = await cl.expect(5002)
            self.assertIn(b"STUN failed", pkt)
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (-1,))  # F-41 NET_012 unlock
        self.assertFalse(room.playing)
        self.assertIsNone(room.handshake)

        # ---- 6) Per-phase timeout aborts and names the stuck player ----
        self.cfg.p2p_init_timeout = 0.08
        a.send(6022, struct.pack("<i", 0))
        seq = await bot_a.do_32100()
        await bot_b.do_32100(reply=False)  # Bob never sends 32101
        for cl in (a, b):
            pkt = await cl.expect(5002)
            self.assertIn(b"timeout waiting for 32101", pkt)
            self.assertIn(b"BobChar", pkt)
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (-2,))  # F-41 NET_025 unlock
        self.assertFalse(room.playing)
        self.assertIsNone(room.handshake)
        self.cfg.p2p_init_timeout = 1.0

        # ---- 7) Room master leaving mid-handshake cancels cleanly & transfers chief ----
        a.send(6022, struct.pack("<i", 0))
        await bot_a.do_32100(reply=False)
        await bot_b.do_32100(reply=False)
        self.assertTrue(room.playing)
        a.send(8007, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await a.expect(4002)), (0,))
        rem = await b.expect(6017)  # op=3 remove Alice
        self.assertEqual(struct.unpack_from("<i", rem, 0)[0], 3)
        chief_upd = await b.expect(6017)  # op=2 Bob becomes new room master
        self.assertEqual(struct.unpack_from("<i", chief_upd, 0)[0], 2)
        self.assertEqual(read_cstr(chief_upd[8:23]), "BobChar")
        self.assertEqual(struct.unpack_from("<i", chief_upd, 23)[0], 1)  # iChief @23
        pkt = await b.expect(5002)
        self.assertIn(b"cancelled", pkt)
        self.assertEqual(struct.unpack("<i", await b.expect(6025)), (-8,))  # F-41 silent unlock
        self.assertFalse(room.playing)
        self.assertIsNone(room.handshake)
        self.assertEqual(list(room.members), ["bob"])
        bot_a.close()
        bot_b.close()

    async def test_game_tcp_result_return_and_tutorial_acks(self) -> None:
        """M-01 (part 2): Game TCP telemetry, Result return votes (6200/7012 -> 8107),
        Host result-timeout fallback, tutorial/AI acks (8213/8263/8802/7051/4131) and 8063 exit."""
        self.cfg.allow_solo_start = False
        self.cfg.p2p_result_timeout = 0.08
        a = await self.enter_lobby("alice", char_name="AliceChar")
        await self.await_lobby_self(a, "alice")
        b = await self.enter_lobby("bob", char_name="BobChar")
        await self.await_lobby_self(b, "bob")
        await a.expect(6017)
        a.send(8005, struct.pack("<i", 1))
        _, res, rno, _ = struct.unpack("<iiiB", await a.expect(8006))
        self.assertEqual(res, 0)
        await self.expect_lobby_8002(b, entering_char="AliceChar")
        a.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(a)
        b.send(8005, struct.pack("<ii", 0, rno))
        await b.expect(8006)
        b.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(b)
        await a.expect(6017)
        room = self.server.rooms[rno]

        async def start_and_return_to_room() -> None:
            if not room.playing:
                a.send(6022, struct.pack("<i", 0))
                for cl in (a, b):
                    self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (0,))
                self.assertTrue(room.playing)
                self.assertEqual(room.host_account, "alice")  # chief fallback in TCP-only mode

        async def resync_room_after_8107() -> None:
            for cl, other in ((a, b), (b, a)):
                cl.send(8023, struct.pack("<i", 0))
                await cl.expect(8024)
                await cl.expect(6041)
                await cl.expect(6033)
                cl.send(6018, struct.pack("<i", 0))
                await self.recv_room_init(cl)
                self.assertEqual(struct.unpack_from("<i", await other.expect(6017), 0)[0], 1)

        # ---- Match 1: telemetry + tutorial/AI acks + Host timeout fallback ----
        await start_and_return_to_room()
        a.send(6085, struct.pack("<I", 0xCAFEBABE))
        await asyncio.sleep(0.01)
        self.assertEqual(room.last_seed, 0xCAFEBABE)
        a.send(7051, struct.pack("<i", 1))
        self.assertEqual(await a.expect(7052), b"")
        a.send(4131, b"")
        self.assertEqual(await a.expect(4132), struct.pack("<i", 0))
        a.send(6028, struct.pack("<3i", 1, 2, 3))
        a.send(6029, struct.pack("<i", 7))
        a.send(8213, b"")
        self.assertEqual(await a.expect(8214), struct.pack("<i", 0))
        a.send(8263, struct.pack("<3iB", 10, 2, 0, 1))
        self.assertEqual(await a.expect(8264), b"")
        a.send(8802, b"")
        self.assertEqual(await a.expect(8803), b"")

        # Only Host Alice clicked button_goroom: Bob still viewing Result -> no 8107 yet.
        a.send(6200, b"")
        a.send(7012, struct.pack("<i", 1))
        await asyncio.sleep(0.02)
        self.assertTrue(room.playing)
        self.assertIsNotNone(room.result_timer)
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(8107)), (0,))
        self.assertFalse(room.playing)
        self.assertIsNone(room.result_timer)
        self.assertEqual(room.finish_votes, set())
        await resync_room_after_8107()

        # ---- Match 2: all players report 6200/7012 -> immediate 8107 (no timeout wait) ----
        self.cfg.p2p_result_timeout = 5.0
        await start_and_return_to_room()
        a.send(7012, struct.pack("<i", 1))
        await asyncio.sleep(0.02)
        self.assertTrue(room.playing)
        b.send(6200, b"")  # last in-game player done -> immediate end_room_game()
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(8107)), (0,))
        self.assertFalse(room.playing)
        self.assertIsNone(room.result_timer)
        await resync_room_after_8107()

        # ---- Match 3: Bob exits Game to Lobby via 8063 -> single 4002 (no 8064 crash!) ----
        await start_and_return_to_room()
        b.send(8063, b"")
        self.assertEqual(struct.unpack("<i", await b.expect(4002)), (0,))
        self.assertEqual(self.server.online["bob"].stage, "lobby")
        self.assertEqual(struct.unpack("<i", await a.expect(8107)), (0,))
        self.assertEqual(self.server.online["alice"].stage, "room")
        self.assertFalse(room.playing)
        self.assertEqual(list(room.members), ["alice"])

    async def test_stage4_symmetric_nat_udp_relay(self) -> None:
        """M-01 (part 2): both-directions punch failure -> transparent UDP relay -> 2nd 32106/32107
        real UDP punch via relay -> Host pre-poke + Client ENet CONNECT via relay -> in-game 0xD1
        Composer 1101 forwarded -> relays released on 8107 match end."""
        self.assertIsNotNone(self.server.relay)
        self.cfg.p2p_handshake = True
        self.cfg.allow_solo_start = False
        self.cfg.game_duration = 0.0
        a = await self.enter_lobby("alice", char_name="AliceChar")
        await self.await_lobby_self(a, "alice")
        b = await self.enter_lobby("bob", char_name="BobChar")
        await self.await_lobby_self(b, "bob")
        await a.expect(6017)
        a.send(8005, struct.pack("<i", 1))
        _, res, rno, _ = struct.unpack("<iiiB", await a.expect(8006))
        self.assertEqual(res, 0)
        await self.expect_lobby_8002(b, entering_char="AliceChar")
        a.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(a)
        b.send(8005, struct.pack("<ii", 0, rno))
        await b.expect(8006)
        b.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(b)
        await a.expect(6017)
        room = self.server.rooms[rno]
        bot_a = P2PWireBot(a, "AliceChar", rtt_ms=10)
        bot_b = P2PWireBot(b, "BobChar", rtt_ms=20)
        bot_a.suppress_first_punch = True
        bot_b.suppress_first_punch = True
        try:
            a.send(6022, struct.pack("<i", 0))
            seq = await bot_a.do_32100()
            self.assertEqual(seq, await bot_b.do_32100())
            await asyncio.gather(bot_a.do_32102_real_stun(seq), bot_b.do_32102_real_stun(seq))
            assert bot_a.enet is not None and bot_b.enet is not None
            a_port, b_port = bot_a.enet.local_port, bot_b.enet.local_port

            # Round 1: direct punch reports 0 in BOTH directions; speed still runs on direct peers.
            await asyncio.gather(bot_a.do_32106_32107(seq), bot_b.do_32106_32107(seq))
            await asyncio.gather(bot_a.do_32108_32109(seq), bot_b.do_32108_32109(seq))
            # Server elects Alice (lower RTT), allocates relay and issues round-2 32106 with relay ports.
            await asyncio.gather(bot_a.do_32106_32107(seq), bot_b.do_32106_32107(seq))
            self.assertEqual(len(bot_a.punch_rounds), 2)
            self.assertEqual(len(bot_b.punch_rounds), 2)
            relay = self.server.relay
            assert relay is not None
            self.assertEqual(len(relay.pairs), 1)
            pair = relay.pairs[frozenset(("alice", "bob"))]
            self.assertNotIn(pair.port_for("alice"), (a_port, b_port))
            self.assertNotIn(pair.port_for("bob"), (a_port, b_port))
            # In Bob's 32106, Alice's endpoint must be side[alice]; in Alice's 32106, Bob's = side[bob].
            self.assertEqual((bot_b.last_peers[0].pub_ip, bot_b.last_peers[0].pub_port),
                             ("127.0.0.1", pair.port_for("alice")))
            self.assertEqual(bot_b.last_peers[0].loc_port, 0)
            self.assertEqual((bot_a.last_peers[0].pub_ip, bot_a.last_peers[0].pub_port),
                             ("127.0.0.1", pair.port_for("bob")))
            self.assertGreaterEqual(pair.forwarded, 16)  # 8+ '1'/'2' probes actually relayed
            # Anti-amplification: datagram from non-whitelisted IP 127.0.0.2 is dropped,
            # cannot hijack the learned 127.0.0.1 endpoint and never reaches Alice.
            fwd_before = pair.forwarded
            try:
                spoof = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    spoof.bind(("127.0.0.2", 0))
                    spoof.sendto(b"\x0a\x32spoof", ("127.0.0.1", pair.port_for("alice")))
                finally:
                    spoof.close()
            except OSError:
                pass  # non-Linux loopback may not route 127.0.0.0/8; skip spoof probe
            else:
                await asyncio.sleep(0.05)
                self.assertEqual(pair.forwarded, fwd_before)
                self.assertGreaterEqual(pair.dropped, 1)
                self.assertEqual(pair.peer_addr["bob"][0], "127.0.0.1")

            # Host Alice: 32112 @4==0 -> pre-poke Bob's OBSERVED endpoint (relay side[bob]) -> 32113.
            bob_obs = bot_a.last_peers[0]
            await bot_a.do_32112_host(seq, peers=[(bob_obs.pub_ip, bob_obs.pub_port)])
            # Client Bob: 32114 points at relay side[alice], real ENet handshake flows through relay.
            ip_b, port_b = await bot_b.do_32114_32115(seq)
            self.assertEqual((ip_b, port_b), ("127.0.0.1", pair.port_for("alice")))
            self.assertEqual(bot_a.enet.accepted_peers, [("127.0.0.1", pair.port_for("bob"))])
            for cl in (a, b):
                self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (0,))
            self.assertIsNone(room.handshake)
            self.assertEqual(room.relays, {frozenset(("alice", "bob"))})
            self.assertEqual(len(relay.pairs), 1)  # kept alive for the whole match

            # In-game P2P: Bob sends a real 0xD1 reliable Composer 1101 login frame via relay.
            login_frame = b"\xd1" + compose_p2p(1101, cstr("BobChar", 15) + struct.pack("<i", 1))
            bot_b.enet.out_seq += 1
            cmd = struct.pack(">BBHH", 0x86, 0, bot_b.enet.out_seq, len(login_frame)) + login_frame
            bot_b.enet._send(cmd)
            want = len(bot_a.enet.echoes) + 1
            await bot_a.enet._wait(lambda w=want: len(bot_a.enet.echoes) >= w)
            got_pid, got_body = decompose_p2p(bot_a.enet.echoes[-1][1:])
            self.assertEqual(got_pid, 1101)
            self.assertEqual(read_cstr(got_body[:15]), "BobChar")

            # Both players finish Result -> 8107 -> relays released.
            a.send(6200, b"")
            b.send(6200, b"")
            for cl in (a, b):
                self.assertEqual(struct.unpack("<i", await cl.expect(8107)), (0,))
            self.assertEqual(len(relay.pairs), 0)
            self.assertTrue(pair.closed)
            self.assertEqual(room.relays, set())
        finally:
            bot_a.close()
            bot_b.close()

    async def _restart_server(self, **overrides: object) -> None:
        for c in list(self.clients):
            await c.close()
        self.clients.clear()
        await self.server.stop()
        kw: dict[str, object] = dict(
            host="127.0.0.1", port=0, advertise_ip="127.0.0.1",
            p2p_handshake=False, pw_iterations=1_000,
        )
        kw.update(overrides)
        self.cfg = ServerConfig(**kw)  # type: ignore[arg-type]
        self.server = FreeStyleServer(self.cfg)
        await self.server.start()

    async def test_m14_sqlite_persistence_auth_and_ban(self) -> None:
        """M-14 + H-03: SQLite WAL survives full server restarts (BP/SP/level/trophies/chars/
        selected_char/GM flag), globally unique char_ids, PBKDF2 password gate (1004 -3),
        suspension (1004 -50 + 128B CP950 reason), offline char-name uniqueness and strict mode."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "nested" / "fs.db")
            await self._restart_server(db_path=db_path, gm_accounts=frozenset({"alice"}))

            # Empty password in register mode -> 1004(-3) T_MSG_NET_008; no account created.
            c_empty = await self.new_client()
            c_empty.send(1003, build_1003("empty_pw", password=""))
            self.assertEqual(struct.unpack("<i", await c_empty.expect(1004)), (-3,))
            self.assertNotIn("empty_pw", self.server.accounts)

            # Alice first login binds password 's3cret!', enters lobby, GM-mutates stats.
            c = await self.new_client()
            c.send(1003, build_1003("alice", password="s3cret!"))
            p = await c.expect(1004)
            self.assertEqual(struct.unpack_from("<i", p, 0)[0], 0)
            ip, redir_port = await self.channel_to_redirect(c, "alice")
            la = await self.do_switch(c, ip, redir_port)
            la.send(6385, b"")
            await la.expect(1024)
            await self.await_lobby_self(la, "alice")
            for op, val in ((1, 25), (2, 7), (3, 2), (4, 54321), (5, 6789)):
                la.send(40001, struct.pack("<iii", op, val, 0))
                self.assertEqual(struct.unpack("<iii", await la.expect(40000)), (op, 1, val))

            # Bob creates 'BobMain' offline-name collision target (account-level password 'pw').
            lb = await self.enter_lobby("bob", char_name="BobMain")
            while True:  # drain Bob's lobby-join 6017 op=1 on Alice before do_switch
                pid_j, pl_j = await la.recv()
                if pid_j == 6017 and len(pl_j) >= 23 and read_cstr(pl_j[8:23]) == "BobMain":
                    break
            uid_a = self.server.accounts["alice"].uid
            uid_b = self.server.accounts["bob"].uid
            cid_a0 = self.server.accounts["alice"].chars[0].char_id
            cid_b0 = self.server.accounts["bob"].chars[0].char_id
            self.assertNotEqual(uid_a, uid_b)
            self.assertNotEqual(cid_a0, cid_b0)  # H-03: no more char_id=1 for everyone

            # Alice switches back to Slot A -> 1023 (valid token) -> creates 2nd char 'AltChar';
            # creating a char named after OFFLINE/ONLINE BobMain must fail with -3.
            back = await self.do_switch(la, ip, self.cfg.port)
            acct_a = self.server.accounts["alice"]
            back.send(1023, build_1023(
                "alice", char_name="TestPlayer", ticket37=acct_a.ticket,
                session_token=acct_a.session_token,
            ))
            self.assertEqual(struct.unpack_from("<i", await back.expect(1004), 0)[0], 0)
            req1031 = bytearray(172)
            req1031[70:85] = cstr("BobMain", 15)
            back.send(1031, bytes(req1031))
            self.assertEqual(struct.unpack("<i", await back.expect(1032)), (-3,))
            req1031[70:85] = cstr("AltChar", 15)
            back.send(1031, bytes(req1031))
            self.assertEqual(struct.unpack("<i", await back.expect(1032)), (0,))
            cid_a1 = acct_a.chars[1].char_id
            self.assertEqual(len({cid_a0, cid_b0, cid_a1}), 3)
            await lb.close()

            # Concurrent external admin CLI (`server.storage gm alice`) while server is live:
            # shutdown's dirty flush must NOT clobber the externally-granted is_gm=1.
            admin = AccountStore(db_path)
            admin.open()
            try:
                self.assertTrue(admin.set_gm("alice", True))
            finally:
                admin.close()

            # Restart #1: fresh FreeStyleServer on same file, NO CLI --gm-account.
            await self._restart_server(db_path=db_path)
            self.assertEqual(set(self.server.accounts), {"alice", "bob"})
            re_a = self.server.accounts["alice"]
            self.assertTrue(re_a.is_gm)
            self.assertEqual((re_a.trophies, re_a.champion_count), (7, 2))
            self.assertEqual(re_a.selected_char, 1)
            # R13 / F-21: BP/SP are per-character; GM op4/5 were applied to slot 0 TestPlayer,
            # while slot 1 AltChar (newly created) keeps starter 5000/0 and mirrors acct.points/cash.
            self.assertEqual((re_a.chars[0].bp, re_a.chars[0].sp), (54321, 6789))
            self.assertEqual((re_a.chars[1].bp, re_a.chars[1].sp), (5000, 0))
            self.assertEqual((re_a.points, re_a.cash), (re_a.chars[1].bp, re_a.chars[1].sp))
            self.assertEqual(re_a.chars[0].level, 25)
            self.assertEqual([c.char_id for c in re_a.chars], [cid_a0, cid_a1])
            self.assertNotEqual(re_a.pw_hash, b"s3cret!")
            self.assertEqual(len(re_a.pw_salt), 16)
            self.assertEqual(len(re_a.pw_hash), 32)

            # Wrong password -> 1004(-3); does not bind or kick anyone.
            bad = await self.new_client()
            bad.send(1003, build_1003("alice", password="wrong"))
            self.assertEqual(struct.unpack("<i", await bad.expect(1004)), (-3,))
            self.assertNotIn("alice", self.server.online)

            # Correct password -> GM works from persisted is_gm (no CLI whitelist).
            good = await self.new_client()
            good.send(1003, build_1003("alice", password="s3cret!"))
            await good.expect(1004)
            good.send(6134, b"")
            self.assertEqual(struct.unpack_from("<i", await good.expect(6135), 0)[0], 2)
            await good.expect(8498)
            got = []
            for slot_arg in (-1, 0):
                good.send(6099, struct.pack("<i", slot_arg))
                pl = await good.expect(6100)
                got.append((read_cstr(pl[16:31]), struct.unpack_from("<i", pl, 31)[0]))
            self.assertEqual(got, [("TestPlayer", 25), ("AltChar", 1)])
            good.send(40001, struct.pack("<iii", 4, 99999, 0))
            self.assertEqual(struct.unpack("<iii", await good.expect(40000)), (4, 1, 99999))
            # /passwd even in a whisper (chat_type=3) is intercepted before broadcast: updates KDF
            # and replies locally instead of leaking the new password to BobMain / logs.
            pw_cmd = "/passwd newpass99".encode("cp950")
            good.send(5001, struct.pack("<i", 3) + cstr("BobMain", 15)
                      + struct.pack("<I", len(pw_cmd)) + pw_cmd + b"\x00")
            sys_pkt = await good.expect(5002)
            self.assertIn(b"Password updated", sys_pkt)
            self.assertNotIn(b"newpass99", sys_pkt)
            self.assertFalse(verify_password("s3cret!", re_a.pw_salt, re_a.pw_hash, re_a.pw_iters))
            self.assertTrue(verify_password("newpass99", re_a.pw_salt, re_a.pw_hash, re_a.pw_iters))
            await good.close()
            old_pw = await self.new_client()
            old_pw.send(1003, build_1003("alice", password="s3cret!"))
            self.assertEqual(struct.unpack("<i", await old_pw.expect(1004)), (-3,))

            # New account after restart gets monotonically increasing uid & char_id.
            new_c = await self.new_client()
            new_c.send(1003, build_1003("carol", password="pw3"))
            await new_c.expect(1004)
            carol = self.server.accounts["carol"]
            self.assertGreater(carol.uid, max(uid_a, uid_b))
            self.assertGreater(carol.chars[0].char_id, max(cid_a0, cid_b0, cid_a1))
            await new_c.close()

            # External admin ban -> next 1003 refreshes ACL from SQLite automatically and returns
            # 1004(-50) = 132B {i32 -50, char[128] reason} (sub_72AF20 L396542), no restart needed.
            assert self.server.store is not None
            self.assertTrue(self.server.store.set_ban("bob", True, "測試停權"))
            cb = await self.new_client()
            cb.send(1003, build_1003("bob", password="pw"))
            ban_pkt = await cb.expect(1004)
            self.assertEqual(len(ban_pkt), 132)
            self.assertEqual(struct.unpack_from("<i", ban_pkt, 0)[0], -50)
            self.assertEqual(read_cstr(ban_pkt[4:]), "測試停權")

            # Strict mode rejects brand-new accounts without creating them.
            self.cfg.auth_mode = "strict"
            cs = await self.new_client()
            cs.send(1003, build_1003("stranger", password="pw"))
            self.assertEqual(struct.unpack("<i", await cs.expect(1004)), (-3,))
            self.assertNotIn("stranger", self.server.accounts)

            # Restart #2: BP=99999, carol and ban flag all survive on disk.
            await self._restart_server(db_path=db_path)
            self.assertEqual(self.server.accounts["alice"].points, 99999)
            self.assertIn("carol", self.server.accounts)
            self.assertTrue(self.server.accounts["bob"].banned)
            self.assertEqual(self.server.accounts["bob"].ban_reason, "測試停權")

    async def test_storage_kdf_and_custom_client_version(self) -> None:
        """M-14 KDF boundaries (real default 120k PBKDF2-HMAC-SHA256) + H-01 --client-version."""
        salt, digest, iters = hash_password("密碼Pass123", iterations=DEFAULT_PBKDF2_ITERS)
        self.assertEqual(iters, DEFAULT_PBKDF2_ITERS)
        self.assertEqual(len(salt), 16)
        self.assertEqual(len(digest), 32)
        self.assertTrue(verify_password("密碼Pass123", salt, digest, iters))
        self.assertFalse(verify_password("密碼Pass124", salt, digest, iters))
        self.assertFalse(verify_password("密碼Pass123", b"\x00" * 16, digest, iters))
        s32, d32, i32_ = hash_password("x" * 32, iterations=1_000)
        self.assertTrue(verify_password("x" * 32, s32, d32, i32_))
        self.assertFalse(verify_password("x" * 33, s32, d32, i32_))  # H-10: no [:32] truncation
        self.assertFalse(verify_password("密碼Pass123", b"", b"", 0))
        with self.assertRaises(ValueError):
            hash_password("")
        with self.assertRaises(ValueError):
            hash_password("x" * 33)  # > char[33] @85 buffer (32B + NUL)
        with self.assertRaises(ValueError):
            hash_password("ok", salt=b"short")

        custom_ver = b"0123456789ABCDEF"
        await self._restart_server(db_path=":memory:", client_version=custom_ver)
        old = await self.new_client()
        old.send(1003, build_1003("ver_user", password="pw"))  # stock A187FC0631150D53
        self.assertEqual(struct.unpack("<i", await old.expect(1004)), (-11,))
        ok = await self.new_client()
        ok.send(1003, build_1003("ver_user", password="pw", version=custom_ver))
        self.assertEqual(struct.unpack_from("<i", await ok.expect(1004), 0)[0], 0)
        # 1031 Slot C re-auth version gate @155 also uses cfg.client_version (F-17: must pass
        # through a real 9184 -> Slot C redirect first; raw 1031 backdoor is rejected).
        ok.send(9184, struct.pack("<II", 1, 0))
        p9185 = await ok.expect(9185)
        ip_c = read_cstr(p9185[4:20])
        port_c = struct.unpack_from("<I", p9185, 20)[0]
        slot_c = await self.do_switch(ok, ip_c, port_c)
        req = bytearray(172)
        req[4:45] = cstr("ver_user", 41)
        req[70:85] = cstr("TestPlayer", 15)
        req[155:171] = custom_ver
        slot_c.send(1031, bytes(req))
        self.assertEqual(struct.unpack("<i", await slot_c.expect(1024)), (0,))

    # -- P1-A core protocol correctness & security regressions ------------------

    async def test_p1a_wire_layout_and_name_validation(self) -> None:
        """F-21 Big5-safe 999B/cstr truncation; F-29 name rules; F-31 8002 @12; F-34 6033 @16/@20."""
        # F-21: odd byte cut inside a 2-byte Big5 char drops the dangling lead byte.
        raw = "測試AB".encode("cp950")  # 2 + 2 + 1 + 1 = 6B
        self.assertEqual(truncate_cp950_bytes(raw, 3), "測".encode("cp950"))
        self.assertEqual(truncate_cp950_bytes(raw, 5), "測試A".encode("cp950"))
        self.assertEqual(truncate_cp950_bytes(raw, 0), b"")
        self.assertEqual(cstr("測試ABCD", 5), "測試".encode("cp950") + b"\x00")
        chat = build_5002(0, "System", "測" * 500)  # 1000B -> 998B (499 chars), NOT 999B
        msg_len = struct.unpack_from("<I", chat, 20)[0]
        self.assertEqual(msg_len, 998)
        self.assertEqual(chat[24:24 + msg_len].decode("cp950"), "測" * 499)
        self.assertEqual(len(chat), 24 + 998 + 1)

        # F-31: 8002 subcmd 0 puts list_mode at @12 (NOT @8).
        self.assertEqual(struct.unpack("<5i", build_8002_begin(club_tab=0, list_mode=1, page=0)),
                         (0, 0, 0, 1, 0))
        self.assertEqual(struct.unpack("<5i", build_8002_begin(club_tab=2, list_mode=3, page=4)),
                         (0, 0, 2, 3, 4))
        # F-34: 6033 @12=max_players, @16=flag, @20=sub_mode.
        self.assertEqual(struct.unpack("<6i", build_6033(max_players=4, sub_mode=3, flag=1)),
                         (1, 0, 0, 4, 1, 3))

        # F-29: validator unit checks (4..14B char names, reserved names/prefixes).
        self.assertIsNotNone(validate_char_name("abc"))
        self.assertIsNotNone(validate_char_name("System"))
        self.assertIsNotNone(validate_char_name("ab/cd"))
        self.assertIsNotNone(validate_char_name("測試籃球帳號名稱"))  # 16B > 14B
        self.assertIsNone(validate_char_name("測試"))  # 4B
        self.assertIsNone(validate_char_name("GoodName"))
        self.assertIsNotNone(validate_account_name("guest_abc"))
        self.assertIsNotNone(validate_account_name("System"))
        self.assertIsNone(validate_account_name("normal_user"))

        # Wire: reserved new account -> 1004(-3); invalid char name via 1031 -> 1032(-2).
        bad = await self.new_client()
        bad.send(1003, build_1003("guest_hacker"))
        self.assertEqual(struct.unpack_from("<i", await bad.expect(1004), 0)[0], -3)
        self.assertNotIn("guest_hacker", self.server.accounts)

        c = await self.new_client()
        c.send(1003, build_1003("name_tester"))
        self.assertEqual(struct.unpack_from("<i", await c.expect(1004), 0)[0], 0)
        for bad_name in ("System", "abc", "has/slash"):
            req = bytearray(172)
            req[70:85] = cstr(bad_name, 15)
            c.send(1031, bytes(req))
            self.assertEqual(struct.unpack("<i", await c.expect(1032)), (-2,))
        # Overlong CP950 char name (16B) must also be rejected, never silently truncated.
        req = bytearray(172)
        req[70:85] = "測試籃球帳號名稱".encode("cp950") + b"\x00"
        c.send(1031, bytes(req))
        self.assertEqual(struct.unpack("<i", await c.expect(1032)), (-2,))

        # Wire F-31: on_8001 emits 20B begin with @12==1 with 12 rooms (room_no >= 10 included).
        for n in range(1, 13):
            self.server.rooms[n] = GameRoom(room_no=n, title=f"R{n}", channel_id=1)
        c2 = await self.enter_lobby("list_viewer")
        await self.await_lobby_self(c2, "list_viewer")
        c2.send(8001, struct.pack("<iii", 1, 0, 1))
        frames = await c2.collect_until(6017, stop_op=4)
        self.assertEqual(frames[0][0], 8002)
        self.assertEqual(struct.unpack("<5i", frames[0][1]), (0, 0, 0, 1, 0))
        room_nos = [struct.unpack_from("<i", pl, 4)[0] for pid, pl in frames if pid == 8002 and len(pl) == 101]
        self.assertEqual(room_nos, list(range(1, 11)))
        c2.send(8001, struct.pack("<iii", 1, 11, 1))
        frames = await c2.collect_until(6017, stop_op=4)
        self.assertEqual(struct.unpack("<5i", frames[0][1]), (0, 0, 0, 1, 0))
        room_nos = [struct.unpack_from("<i", pl, 4)[0] for pid, pl in frames if pid == 8002 and len(pl) == 101]
        self.assertEqual(room_nos, [11, 12])

    async def test_p1a_preauth_gates_handshake_and_limits(self) -> None:
        """H-28 plaintext len!=0 rejected; F-17 pre-auth backdoors closed + ticket rotation;
        F-22 15001 register-mode rejection & max_c2s_payload guard."""
        # H-28a: plaintext 10 with non-zero body -> server closes without sending 11.
        r1, w1 = await asyncio.open_connection("127.0.0.1", self.cfg.port)
        w1.write(encode_plain(10, b"X"))
        await w1.drain()
        self.assertEqual(await asyncio.wait_for(r1.read(64), 2.0), b"")
        w1.close()
        await w1.wait_closed()

        # H-28b: valid 10 -> 11, then plaintext 12 with non-zero body -> EOF.
        r2, w2 = await asyncio.open_connection("127.0.0.1", self.cfg.port)
        w2.write(encode_plain(10, b""))
        await w2.drain()
        hdr = await asyncio.wait_for(r2.readexactly(8), 2.0)
        pid, ln = decode_plain_header(hdr)
        self.assertEqual(pid, 11)
        self.assertGreater(ln, 0)
        await r2.readexactly(ln)
        w2.write(encode_plain(12, b"\x01"))
        await w2.drain()
        self.assertEqual(await asyncio.wait_for(r2.read(64), 2.0), b"")
        w2.close()
        await w2.wait_closed()

        # F-17a: authenticated-only PIDs before login are closed immediately (no reply).
        for early_pid, body in ((6134, b""), (6099, struct.pack("<i", 0)),
                                (6010, struct.pack("<i", 1) + b"\x00" * 17),
                                (9184, struct.pack("<II", 1, 0))):
            cl = await self.new_client()
            cl.send(early_pid, body)
            with self.assertRaises(asyncio.IncompleteReadError):
                await cl.recv()

        # F-17b: 6385 without redirect -> 1024(-1); 1031 without redirect/ticket -> 1024(-1).
        seed = await self.new_client()
        seed.send(1003, build_1003("victim"))
        self.assertEqual(struct.unpack_from("<i", await seed.expect(1004), 0)[0], 0)
        no_red = await self.new_client()
        no_red.send(6385, b"")
        self.assertEqual(struct.unpack("<i", await no_red.expect(1024)), (-1,))
        no_tkt = await self.new_client()
        req = bytearray(172)
        req[4:45] = cstr("victim", 41)
        req[70:85] = cstr("TestPlayer", 15)
        req[155:171] = CLIENT_VERSION
        no_tkt.send(1031, bytes(req))
        self.assertEqual(struct.unpack("<i", await no_tkt.expect(1024)), (-1,))

        # F-17c: fresh 1003 rotates ticket AND drops unconsumed old redirects.
        tok1, tkt1 = await self._login_1004("rot_user", password="pw")
        await self.channel_to_redirect(self.clients[-1], "rot_user")
        self.assertEqual(len(self.server.redirects["127.0.0.1"]), 1)
        tok2, tkt2 = await self._login_1004("rot_user", password="pw")
        self.assertNotEqual(tkt1, tkt2)
        self.assertNotEqual(tok1, tok2)
        self.assertEqual(len(self.server.redirects.get("127.0.0.1", [])), 0)
        replay = await self.new_client()
        replay.send(1023, build_1023("rot_user", ticket37=tkt1, session_token=tok1))
        self.assertEqual(struct.unpack_from("<i", await replay.expect(1004), 0)[0], -1)

        # F-22a: 15001 passwordless web-login denied in register mode.
        await self._restart_server(auth_mode="register", chat_min_interval=0.0)
        reg = await self.new_client()
        reg.send(1003, build_1003("web_acct", password="pw"))
        self.assertEqual(struct.unpack_from("<i", await reg.expect(1004), 0)[0], 0)
        web = await self.new_client()
        web.send(15001, b"\x00" * 86 + cstr("web_acct", 41))
        self.assertEqual(struct.unpack_from("<i", await web.expect(1004), 0)[0], -3)

        # F-22b: oversized C->S frame is rejected before allocating/reading its body.
        big = await self.enter_lobby("big_frame")
        self.cfg.max_c2s_payload = 64
        big.send(5001, struct.pack("<iI", 0, 200) + b"A" * 201)
        with self.assertRaises(asyncio.IncompleteReadError):
            while True:
                await big.recv()

    async def sync_barrier(self, *clients: WireClient) -> None:
        """Round-trip 20000->20001 on each client so all earlier broadcasts are drained."""
        for cl in clients:
            cl.send(20000, b"")
            while True:
                pid, _ = await cl.recv()
                if pid == 20001:
                    break

    async def _login_1004(self, account: str, password: str = "") -> tuple[str, bytes]:
        c = await self.new_client()
        c.send(1003, build_1003(account, password=password))
        p = await c.expect(1004)
        self.assertEqual(struct.unpack_from("<i", p, 0)[0], 0)
        return parse_1004_credentials(p)

    async def test_p1a_empty_char_external_ban_and_gm_kickall(self) -> None:
        """F-24 empty-char account safety; F-25 live external ACL ban; F-27 GM 5507->5508."""
        # F-24: account with zero characters cannot crash 6010 / 40001 / create_room.
        c = await self.new_client()
        c.send(1003, build_1003("empty_char"))
        self.assertEqual(struct.unpack_from("<i", await c.expect(1004), 0)[0], 0)
        acct = self.server.accounts["empty_char"]
        acct.chars.clear()
        c.send(6010, struct.pack("<i", 1) + b"\x00" * 17)
        self.assertEqual(struct.unpack_from("<i", await c.expect(6009), 0)[0], -2)
        self.cfg.gm_accounts = frozenset({"empty_char"})
        c.send(40001, struct.pack("<iii", 1, 50, 0))
        self.assertEqual(struct.unpack("<iii", await c.expect(40000)), (1, 0, 0))
        conn = self.server.online["empty_char"]
        self.assertIsNone(self.server.create_room(conn))

        # F-25: external CLI ban in SQLite takes effect at 6010 and at 6385 without restart.
        with tempfile.TemporaryDirectory() as tmp:
            await self._restart_server(
                db_path=str(Path(tmp) / "acl.db"), auth_mode="register",
                gm_accounts=frozenset({"gm"}), chat_min_interval=0.0,
            )
            await self._login_1004("ban_me", password="pw")
            ba = self.clients[-1]
            self.assertTrue(self.server.store.set_ban("ban_me", True, "external CLI ban"))
            ba.send(6010, struct.pack("<i", 1) + b"\x00" * 17)
            self.assertEqual(struct.unpack_from("<i", await ba.expect(6009), 0)[0], -2)

            await self._login_1004("ban_mid", password="pw")
            bm = self.clients[-1]
            ipm, portm = await self.channel_to_redirect(bm, "ban_mid")
            self.assertTrue(self.server.store.set_ban("ban_mid", True, "banned mid-switch"))
            lb_mid = await self.do_switch(bm, ipm, portm)
            lb_mid.send(6385, b"")
            self.assertEqual(struct.unpack("<i", await lb_mid.expect(1024)), (-3,))

            # F-27: non-GM 5507 -> 5508{0}; GM 5507 -> 5508{1}, kicks ch1 non-GMs only.
            gm = await self.enter_lobby("gm", char_name="GmChar")
            await self.await_lobby_self(gm, "gm")
            u1 = await self.enter_lobby("u_one", char_name="UserOne")
            u2 = await self.enter_lobby("u_two", char_name="UserTwo")
            await self.await_lobby_self(u1, "u_one")
            await self.await_lobby_self(u2, "u_two")
            # u3 in channel 2
            c3 = await self.new_client()
            c3.send(1003, build_1003("u_three"))
            await c3.expect(1004)
            self.server.accounts["u_three"].chars[0] = CharSummary(
                char_id=self.server.accounts["u_three"].chars[0].char_id, name="UserThree", level=5
            )
            self.server.save_now(self.server.accounts["u_three"])
            ip3, port3 = await self.channel_to_redirect(c3, "u_three", ch_id=2)
            u3 = await self.do_switch(c3, ip3, port3)
            u3.send(6385, b"")
            await u3.expect(1024)
            await self.await_lobby_self(u3, "u_three")

            await self.sync_barrier(gm, u1, u2, u3)
            u1.send(5507, b"")
            self.assertEqual(struct.unpack("<i", await u1.expect(5508)), (0,))
            pn = await u1.expect(5002)
            self.assertIn(b"GM permission", pn[24:])
            self.assertFalse(u2.writer.is_closing())

            gm.send(5507, b"")
            self.assertEqual(struct.unpack("<i", await gm.expect(5508)), (1,))
            for victim in (u1, u2):
                pn = await victim.expect(5002)
                self.assertIn(b"/kickall", pn[24:])
                with self.assertRaises(asyncio.IncompleteReadError):
                    await victim.recv()
            # GM and other-channel u3 remain connected and responsive (drain 6017 op=3 first).
            await self.sync_barrier(gm, u3)
            self.assertFalse(gm.writer.is_closing())
            self.assertFalse(u3.writer.is_closing())

    async def test_p1a_host_leave_room_level_and_chat_rules(self) -> None:
        """F-18 P2P Host leave ends 2v2 immediately; F-19 room 6017 level refresh;
        F-21 '/banana' passthrough + self-ban disconnect; F-35 type=12->0 & rate-limit."""
        self.cfg.gm_accounts = frozenset({"alice"})
        a = await self.enter_lobby("alice", char_name="AliceP1A")
        b = await self.enter_lobby("bob", char_name="BobP1A")
        c = await self.enter_lobby("carol", char_name="CarolP1A")
        d = await self.enter_lobby("dave", char_name="DaveP1A")
        for cl, nm in ((a, "alice"), (b, "bob"), (c, "carol"), (d, "dave")):
            await self.await_lobby_self(cl, nm)
        await self.sync_barrier(a, b, c, d)

        # F-35: Lobby chat_type=12 is normalized to 0 so all lobby peers render it.
        b.send(5001, struct.pack("<iI", 12, 4) + b"gg12\x00")
        for cl in (a, b, c, d):
            p = await cl.expect(5002)
            self.assertEqual(struct.unpack_from("<iB", p, 0), (0, 0))
            self.assertEqual(read_cstr(p[5:20]), "BobP1A")
            self.assertEqual(p[24:29], b"gg12\x00")

        # F-21: '/banana alice' is ordinary chat, NOT a /ban prefix command.
        txt = b"/banana alice"
        b.send(5001, struct.pack("<iI", 0, len(txt)) + txt + b"\x00")
        for cl in (a, b, c, d):
            p = await cl.expect(5002)
            self.assertEqual(struct.unpack_from("<iB", p, 0), (0, 0))
            self.assertEqual(p[24:24 + len(txt) + 1], txt + b"\x00")
        self.assertFalse(self.server.accounts["alice"].banned)

        # Create 2v2 room: Alice(chief, team0) + Carol(team0) vs Bob(team1) + Dave(team1).
        a.send(8005, struct.pack("<i", 1))
        _, res, rno, _ = struct.unpack("<iiiB", await a.expect(8006))
        self.assertEqual(res, 0)
        a.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(a)
        await self.sync_barrier(b, c, d)
        for cl in (b, c, d):
            cl.send(8005, struct.pack("<ii", 0, rno))
            while True:
                pid, pl = await cl.recv()
                if pid == 8006:
                    self.assertEqual(struct.unpack("<iiiB", pl), (0, 0, rno, 0))
                    break
                self.assertIn(pid, (8002, 6017))  # F-37 op=3 + lobby 8002 precede own 8006
        # Drain join broadcasts (6017 op=1 for each joiner) before requesting full room init.
        await self.sync_barrier(a, b, c, d)
        for cl in (b, c, d):
            cl.send(6018, struct.pack("<i", 0))
            await self.recv_room_init(cl)
            await self.sync_barrier(a, b, c, d)
        # Move Bob and Dave to team 1 via 6020{target_team=1} -> 6021(0) + 6017(op=2).
        for cl in (b, d):
            cl.send(6020, struct.pack("<i", 1))
            self.assertEqual(struct.unpack("<i", await cl.expect(6021)), (0,))
            await self.sync_barrier(a, b, c, d)
        room = self.server.rooms[rno]
        self.assertEqual((room.team_count(0), room.team_count(1)), (2, 2))

        a.send(6022, struct.pack("<i", 0))
        for cl in (a, b, c, d):
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (0,))
        self.assertTrue(room.playing)
        self.assertEqual(room.host_account, "alice")

        # F-18: elected P2P Host (Alice) exits Game -> match ends immediately for ALL 3 remaining
        # players even though 2v1 could otherwise stay stuck in Game forever.
        a.send(8063, b"")
        self.assertEqual(struct.unpack("<i", await a.expect(4002)), (0,))
        self.assertFalse(room.playing)
        self.assertEqual(room.host_account, "")
        for cl in (b, c, d):
            self.assertEqual(struct.unpack("<i", await cl.expect(8107)), (0,))
            acct_name = {id(b): "bob", id(c): "carol", id(d): "dave"}[id(cl)]
            self.assertEqual(self.server.online[acct_name].stage, "room")

        # Resync room UI after 8107 (real client sends 6018): Host is gone and Bob is new chief.
        await self.sync_barrier(b, c, d)
        for cl in (b, c, d):
            cl.send(6018, struct.pack("<i", 0))
            _, _, _, adds = await self.recv_room_init(cl)
            names = [read_cstr(pl[8:23]) for pl in adds]
            self.assertEqual(sorted(names), ["BobP1A", "CarolP1A", "DaveP1A"])
            bob_add = next(pl for pl in adds if read_cstr(pl[8:23]) == "BobP1A")
            self.assertEqual(struct.unpack_from("<i", bob_add, 23)[0], 1)  # chief handed over
            await self.sync_barrier(b, c, d)
        # F-19: GM level change inside Room broadcasts full 6017 op=1 with @45 == new level.
        b.send(40001, struct.pack("<iii", 1, 42, 0))
        # Bob is not GM yet -> 40000(1,0,0), level unchanged.
        self.assertEqual(struct.unpack("<iii", await b.expect(40000)), (1, 0, 0))
        denied = await b.expect(5002)  # R14 F-19 adds a Room-visible permission notice.
        self.assertIn(b"GM command denied", denied[24:])
        self.assertEqual(self.server.accounts["bob"].current_char().level, 10)
        self.server.accounts["bob"].is_gm = True
        b.send(40001, struct.pack("<iii", 1, 42, 0))
        self.assertEqual(struct.unpack("<iii", await b.expect(40000)), (1, 1, 42))
        for cl in (b, c, d):
            while True:
                pid, pl = await cl.recv()
                if pid == 6017 and len(pl) >= 49 and struct.unpack_from("<i", pl, 0)[0] == 1:
                    if read_cstr(pl[8:23]) == "BobP1A":
                        self.assertEqual(struct.unpack_from("<i", pl, 45)[0], 42)
                        break

        # F-21: GM self-ban sends notices then closes THIS session too.
        ban_cmd = b"/ban alice selftest"
        a.send(5001, struct.pack("<iI", 0, len(ban_cmd)) + ban_cmd + b"\x00")
        seen_suspended = False
        with self.assertRaises(asyncio.IncompleteReadError):
            while True:
                pid, pl = await a.recv()
                if pid == 5002 and b"suspended" in pl[24:]:
                    seen_suspended = True
        self.assertTrue(seen_suspended)
        self.assertTrue(self.server.accounts["alice"].banned)
        self.assertNotIn("alice", self.server.online)

        # F-35 rate-limit: 0.15s window drops rapid second message, accepts after the window.
        await self.sync_barrier(b, c, d)
        self.cfg.chat_min_interval = 0.15
        for msg in (b"first1", b"burst2"):
            d.send(5001, struct.pack("<iI", 9, len(msg)) + msg + b"\x00")
        p = await d.expect(5002)
        self.assertEqual(p[24:31], b"first1\x00")
        with self.assertRaises(TimeoutError):
            await asyncio.wait_for(d.recv(), 0.06)
        await asyncio.sleep(0.12)
        d.send(5001, struct.pack("<iI", 9, 6) + b"third3\x00")
        p = await d.expect(5002)
        self.assertEqual(p[24:31], b"third3\x00")

    async def test_r12_result_golobby_race_and_avatar_sync(self) -> None:
        """F-36 / F-37: Result button_golobby (7012 BEFORE 4001) -> 4002(0) (never 8064/8008);
        lobby 3D avatars are removed (op=3) on room entry, re-added (op=1) on return/kick,
        and 8001 self-sync never includes players currently inside a room."""
        self.cfg.allow_solo_start = False
        a = await self.enter_lobby("alice", char_name="AliceChar")
        await self.await_lobby_self(a, "alice")
        b = await self.enter_lobby("bob", char_name="BobChar")
        await self.await_lobby_self(b, "bob")
        await a.expect(6017)  # Bob op=1
        c = await self.enter_lobby("carol", char_name="CarolChar")
        await self.await_lobby_self(c, "carol")
        await a.expect(6017)
        await b.expect(6017)  # Carol op=1

        # Alice creates -> Bob & Carol see op=3(AliceChar) before 8002(1)+8002(4).
        a.send(8005, struct.pack("<i", 1))
        _, res, rno, _ = struct.unpack("<iiiB", await a.expect(8006))
        self.assertEqual(res, 0)
        for cl in (b, c):
            self.assertEqual(struct.unpack_from(
                "<ii", await self.expect_lobby_8002(cl, entering_char="AliceChar"), 0), (1, rno))
        a.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(a)

        # Bob joins -> Carol sees op=3(BobChar) before 8002(2)+8002(4).
        b.send(8005, struct.pack("<ii", 0, rno))
        self.assertEqual(struct.unpack("<iiiB", await b.expect(8006)), (0, 0, rno, 0))
        self.assertEqual(struct.unpack_from(
            "<ii", await self.expect_lobby_8002(c, entering_char="BobChar"), 0), (2, rno))
        b.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(b)
        await a.expect(6017)

        # F-37 kick path (room already None server-side): Bob sends 8007 -> single 4002(0),
        # Carol gets 8002(2)+8002(4) then full op=1(BobChar, chief=0, ready=0, slot=0).
        a.send(5503, cstr("BobChar", 15))
        for cl in (a, b):
            await cl.expect(4006)
        self.assertEqual(struct.unpack_from("<i", await a.expect(6017), 0)[0], 3)
        self.assertEqual(struct.unpack_from("<ii", await c.expect(8002), 0), (2, rno))
        await c.expect(8002)
        b.send(8007, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await b.expect(4002)), (0,))
        lu = await c.expect(6017)
        self.assertEqual(struct.unpack_from("<i", lu, 0)[0], 1)
        self.assertEqual(read_cstr(lu[8:23]), "BobChar")
        self.assertEqual(struct.unpack_from("<ii", lu, 23), (0, 0))
        self.assertEqual(_6017_slot(lu), 0)

        # Bob's Lobby OnInit 8001 self-sync must contain ONLY lobby users (Bob+Carol), NOT Alice.
        b.send(8001, struct.pack("<iii", 0, 0, 1))
        frames_b = await b.collect_until(6017, stop_op=4)
        lobby_names = [
            read_cstr(pl[8:23]) for pid, pl in frames_b
            if pid == 6017 and len(pl) >= 23 and struct.unpack_from("<i", pl, 0)[0] == 1
        ]
        self.assertEqual(set(lobby_names), {"BobChar", "CarolChar"})
        self.assertNotIn("AliceChar", lobby_names)

        # Bob rejoins for a 1v1 match.
        b.send(8005, struct.pack("<ii", 0, rno))
        self.assertEqual(struct.unpack("<iiiB", await b.expect(8006)), (0, 0, rno, 0))
        await self.expect_lobby_8002(c, entering_char="BobChar")
        b.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(b)
        await a.expect(6017)

        a.send(6022, struct.pack("<i", 0))
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (0,))
        room = self.server.rooms[rno]
        self.assertTrue(room.playing)
        start_upd = await c.expect(8002)  # _enter_game_now marks room playing=1 in lobby
        self.assertEqual(struct.unpack_from("<i", start_upd, 86)[0], 1)
        await c.expect(8002)

        # Bob clicked button_goroom first; Alice (last finisher) clicks button_golobby.
        b.send(6200, b"")
        b.send(7012, struct.pack("<i", 1))
        await asyncio.sleep(0.02)
        self.assertTrue(room.playing)
        # Exact CInterfaceLayer_Result::sub_7F7B80 wire order (L485772..485774): 7012 THEN 4001!
        a.send(7012, struct.pack("<i", 1))
        a.send(4001, struct.pack("<ii", 0, 0))
        self.assertEqual(struct.unpack("<i", await a.expect(8107)), (0,))  # 7012 ended match first
        self.assertEqual(struct.unpack("<i", await a.expect(4002)), (0,))  # 4001 -> 4002 (not 8008!)
        self.assertEqual(struct.unpack("<i", await b.expect(8107)), (0,))
        self.assertEqual(self.server.online["alice"].stage, "lobby")
        self.assertIsNone(self.server.online["alice"].room)
        self.assertEqual(self.server.online["bob"].stage, "room")
        self.assertEqual(list(room.members), ["bob"])
        self.assertTrue(room.members["bob"].chief)
        # Carol gets end_room_game 8002 + leave_room 8002 + Alice's op=1 re-add.
        frames_c = await c.collect_until(6017)
        self.assertEqual([pid for pid, _ in frames_c], [8002, 8002, 8002, 8002, 6017])
        self.assertEqual(read_cstr(frames_c[-1][1][8:23]), "AliceChar")
        with self.assertRaises(TimeoutError):
            await asyncio.wait_for(a.recv(), 0.05)  # no duplicate 8064/8008 trailing frame

    async def test_r12_handshake_unlock_and_lobby_gm_kick(self) -> None:
        """F-41 / F-38: non-master leaving mid-handshake AND master 6046 cancel both emit
        6025{-8} so the master's Start/Leave buttons unlock; Lobby 5503 is GM-only disconnect
        (never silently dropped by STAGE_ALLOW, never sends Room-only 4006)."""
        self.cfg.p2p_handshake = True
        self.cfg.allow_solo_start = False
        a = await self.enter_lobby("alice", char_name="AliceChar")
        await self.await_lobby_self(a, "alice")
        b = await self.enter_lobby("bob", char_name="BobChar")
        await self.await_lobby_self(b, "bob")
        await a.expect(6017)

        async def make_1v1_room() -> int:
            a.send(8005, struct.pack("<i", 1))
            _, res, rno, _ = struct.unpack("<iiiB", await a.expect(8006))
            self.assertEqual(res, 0)
            await self.expect_lobby_8002(b, entering_char="AliceChar")
            a.send(6018, struct.pack("<i", 0))
            await self.recv_room_init(a)
            b.send(8005, struct.pack("<ii", 0, rno))
            self.assertEqual(struct.unpack("<iiiB", await b.expect(8006)), (0, 0, rno, 0))
            b.send(6018, struct.pack("<i", 0))
            await self.recv_room_init(b)
            await a.expect(6017)
            return rno

        # (a) Non-master Bob leaves while 32100.. handshake is pending -> Alice unlocked.
        rno = await make_1v1_room()
        room = self.server.rooms[rno]
        a.send(6022, struct.pack("<i", 0))
        await a.expect(32100)
        await b.expect(32100)
        self.assertIsNotNone(room.handshake)
        b.send(8007, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await b.expect(4002)), (0,))
        self.assertEqual(struct.unpack_from("<i", await a.expect(6017), 0)[0], 3)  # room op=3 Bob
        pn = await a.expect(5002)
        self.assertIn(b"left during P2P handshake", pn)
        self.assertEqual(struct.unpack("<i", await a.expect(6025)), (-8,))
        self.assertFalse(room.playing)
        self.assertIsNone(room.handshake)
        self.assertTrue(room.members["alice"].chief)
        # Master can immediately leave (Room+1853 gate cleared server-side state too).
        a.send(8007, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await a.expect(4002)), (0,))
        self.assertNotIn(rno, self.server.rooms)
        # Drain Alice's lobby op=1 on Bob before next room.
        await b.collect_until(6017)

        # (b) Master 6046 cancel mid-handshake -> everyone gets 5002 + 6025{-8}; non-chief 6046 no-op.
        rno = await make_1v1_room()
        room = self.server.rooms[rno]
        a.send(6022, struct.pack("<i", 0))
        await a.expect(32100)
        await b.expect(32100)
        b.send(6046, struct.pack("<i", 0))  # non-master cancel must NOT abort
        await asyncio.sleep(0.02)
        self.assertIsNotNone(room.handshake)
        a.send(6046, struct.pack("<i", 0))
        for cl in (a, b):
            self.assertIn(b"cancelled by AliceChar", await cl.expect(5002))
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (-8,))
        self.assertFalse(room.playing)
        self.assertIsNone(room.handshake)

        # (c) F-38: both return to Lobby; non-GM Lobby /kick denied, GM Lobby /kick disconnects.
        a.send(8007, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await a.expect(4002)), (0,))
        self.assertEqual(struct.unpack_from("<i", await b.expect(6017), 0)[0], 3)  # room op=3 Alice
        chief_b = await b.expect(6017)  # Bob promoted to chief (43B op=2)
        self.assertEqual(struct.unpack_from("<i", chief_b, 23)[0], 1)
        b.send(8007, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await b.expect(4002)), (0,))
        # Each sees the other's op=1 return announcement (after Bob's 8002 room-remove pair on a).
        self.assertEqual(struct.unpack("<ii", await a.expect(8002)), (3, rno))
        await a.expect(8002)
        await a.expect(6017)
        # Alice left while Bob was still in Room; Bob's Lobby OnInit 8001 syncs both avatars.
        b.send(8001, struct.pack("<iii", 0, 0, 1))
        frames_b = await b.collect_until(6017, stop_op=4)
        b_names = {
            read_cstr(pl[8:23]) for pid, pl in frames_b
            if pid == 6017 and len(pl) >= 23 and struct.unpack_from("<i", pl, 0)[0] == 1
        }
        self.assertEqual(b_names, {"AliceChar", "BobChar"})
        self.assertEqual(self.server.online["alice"].stage, "lobby")
        self.assertEqual(self.server.online["bob"].stage, "lobby")

        b.send(5503, cstr("AliceChar", 15))
        pn = await b.expect(5002)
        self.assertEqual(struct.unpack_from("<i", pn, 0)[0], 0)  # Lobby chat_type=0
        self.assertIn(b"GM permission", pn)
        self.assertIn("alice", self.server.online)

        self.cfg.gm_accounts = frozenset({"alice"})
        a.send(5503, cstr("BobChar", 15))
        pn_a = await a.expect(5002)
        self.assertEqual(struct.unpack_from("<i", pn_a, 0)[0], 0)
        self.assertIn(b"disconnected 'BobChar'", pn_a)
        saw_notice = False
        with self.assertRaises(asyncio.IncompleteReadError):
            while True:
                pid, pl = await b.recv()
                if pid == 5002 and b"kicked from the channel" in pl:
                    saw_notice = True
                self.assertNotEqual(pid, 4006)  # Lobby has no 4006 handler
        self.assertTrue(saw_notice)
        await asyncio.sleep(0.02)
        self.assertNotIn("bob", self.server.online)

    async def test_r12_p2p_guards_cli_and_storage(self) -> None:
        """F-39 / F-40 / H-13: relay fail-closed whitelist + peer_addr reset on reuse; ENet
        half-open per-IP cap & 5s/20s expiry; 32103 pub/loc IP validation; 40/40 CLI wiring;
        storage passwd --create account validation & collision-free default char name."""
        # --- F-39 relay: empty whitelist drops; reuse clears learned peer_addr ---
        mgr = P2PRelayManager("127.0.0.1", "127.0.0.1")
        mgr.start()
        loop = asyncio.get_running_loop()
        tr, _ = await loop.create_datagram_endpoint(asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0))
        try:
            pair = await mgr.allocate(
                "ra", "rb", label_a="A", label_b="B", ips_a=set(), ips_b={"127.0.0.1"}
            )
            assert pair is not None
            tr.sendto(b"\xd1\x31probe", ("127.0.0.1", pair.port_for("rb")))
            await asyncio.sleep(0.03)
            self.assertEqual(pair.dropped, 1)
            self.assertEqual(pair.peer_addr, {})
            pair.peer_addr["ra"] = ("127.0.0.1", 55555)
            again = await mgr.allocate(
                "ra", "rb", label_a="A", label_b="B",
                ips_a={"127.0.0.1"}, ips_b={"127.0.0.1"},
            )
            self.assertIs(again, pair)
            self.assertEqual(pair.peer_addr, {})  # F-39 stale learned port cleared
        finally:
            tr.close()
            await mgr.close()

        # --- F-39 ENet: half-open per-IP cap, ACK establishes, 5s vs 20s expiry ---
        enet = ENetStunProtocol()
        enet._send_raw = lambda addr, data: None  # type: ignore[method-assign]

        def send_connect(ip: str, port: int, cid: int) -> None:
            cmd = bytearray(40)
            struct.pack_into(">HHI", cmd, 4, 1, 1400, 32768)
            struct.pack_into(">I", cmd, 12, 2)  # ENet CONNECT channelCount is big-endian
            struct.pack_into("<I", cmd, 36, cid)
            enet._handle_connect(bytes(cmd), 0, (ip, port))

        for i in range(MAX_UNESTABLISHED_PER_IP):
            send_connect("198.51.100.1", 20000 + i, 0x1000 + i)
        self.assertEqual(len(enet._peers), MAX_UNESTABLISHED_PER_IP)
        send_connect("198.51.100.1", 29999, 0x9999)  # 17th half-open from same IP dropped
        self.assertEqual(len(enet._peers), MAX_UNESTABLISHED_PER_IP)
        send_connect("198.51.100.2", 20000, 0x2000)  # different IP unaffected
        self.assertEqual(len(enet._peers), MAX_UNESTABLISHED_PER_IP + 1)

        p0 = enet._peers[("198.51.100.1", 20000)]
        self.assertFalse(p0.established)
        (ch_ff, ack_seq), _out = next(iter(p0.unacked.items()))
        self.assertEqual(ch_ff, 0xFF)
        ack_pkt = struct.pack("<IH", p0.connect_id, 0) + struct.pack(  # dst peer = SERVER_PEER_ID (0)
            ">BBHHH", 0x01, 0xFF, 0, ack_seq, 0
        )
        enet.datagram_received(ack_pkt, p0.addr)
        self.assertTrue(p0.established)

        now = time.monotonic()
        for peer in enet._peers.values():
            peer.last_seen = now - 6.0  # > 5s unestablished TTL, < 20s established TTL
        enet._expire_peers()
        self.assertEqual(list(enet._peers), [p0.addr])
        p0.last_seen = time.monotonic() - 21.0
        enet._expire_peers()
        self.assertEqual(enet._peers, {})

        # --- F-40: 32103 endpoint validation against TCP peer ---
        hs = GameStartHandshake(
            self.server, GameRoom(room_no=1, title="t"), 1,
            on_success=lambda *_: None, on_failure=lambda *_: None,
        )
        part = _Participant(
            account="mallory", char_name="Mallory",
            conn=SimpleNamespace(peer_ip="203.0.113.50"), order=0, chief=False,  # type: ignore[arg-type]
        )
        part.stun = StunReport(1, 0, "198.51.100.99", 5000, "8.8.8.8", 5001, 20, 0, 0)
        norm = hs._normalized_endpoint(part)
        self.assertEqual(norm.pub_ip, "203.0.113.50")   # pinned to TCP peer
        self.assertEqual(norm.pub_port, 5000)           # keep NAT-mapped port when status==0
        self.assertEqual((norm.loc_ip, norm.loc_port), ("", 0))  # spoofed public loc_ip dropped
        self.assertEqual(hs._allowed_ips(part), {"203.0.113.50"})

        part.stun = StunReport(1, 0, "203.0.113.50", 5000, "192.168.1.7", 5001, 20, 0, 0)
        norm = hs._normalized_endpoint(part)
        self.assertEqual((norm.loc_ip, norm.loc_port), ("192.168.1.7", 5001))  # RFC1918 kept
        part.stun = StunReport(1, 0, "203.0.113.50", 5000, "100.64.0.7", 5001, 20, 0, 0)
        self.assertEqual(hs._normalized_endpoint(part).loc_ip, "100.64.0.7")  # CGNAT non-global kept
        part.stun = StunReport(1, 0, "203.0.113.50", 5000, "203.0.113.50", 5000, 20, 0, 0)
        self.assertEqual(hs._normalized_endpoint(part).loc_ip, "203.0.113.50")  # direct public IP kept

        # --- H-13: CLI flags parse & every ServerConfig field is wired in main() ---
        ns = build_arg_parser().parse_args([
            "--handshake-timeout", "4.5", "--idle-timeout", "90",
            "--p2p-net-type", "2", "--p2p-init-timeout", "3",
            "--p2p-stun-timeout", "6", "--p2p-punch-timeout", "7",
            "--p2p-speed-timeout", "2.5", "--p2p-host-timeout", "8",
            "--p2p-client-timeout", "11",
        ])
        self.assertEqual(
            (ns.handshake_timeout, ns.idle_timeout, ns.p2p_net_type, ns.p2p_init_timeout,
             ns.p2p_stun_timeout, ns.p2p_punch_timeout, ns.p2p_speed_timeout,
             ns.p2p_host_timeout, ns.p2p_client_timeout),
            (4.5, 90.0, 2, 3.0, 6.0, 7.0, 2.5, 8.0, 11.0),
        )
        tree = ast.parse(Path("server/fs_server.py").read_text())
        cfg_cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ServerConfig")
        cfg_fields = {
            st.target.id for st in cfg_cls.body
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name)
        }
        main_fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
        ctor = next(
            n for n in ast.walk(main_fn)
            if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "ServerConfig"
        )
        self.assertEqual(cfg_fields - {k.arg for k in ctor.keywords}, set())
        self.assertEqual(len(cfg_fields), 49)  # R14: R13(46) + initial_bp + initial_sp + channels_json
        ap = build_arg_parser()
        cli = ap.parse_args(["--initial-bp", "7500", "--initial-sp", "25", "--channels-json", "ch.json"])
        self.assertEqual((cli.initial_bp, cli.initial_sp, cli.channels_json), (7500, 25, "ch.json"))

        # --- storage CLI: passwd --create validates account name & avoids char-name collision ---
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "cli.db")
            rc_bad = storage_mod.main(["--db", db, "passwd", "guest_1", "--create", "--password", "pw"])
            self.assertEqual(rc_bad, 2)
            st = AccountStore(db)
            st.open()
            try:
                self.assertFalse(st.account_exists("guest_1"))
                next_uid, _ = st.counters()
                # Pre-occupy Player_{next_uid} so the next --create would collide without fix.
                st.unique_char_name("seed")
                uid0 = st.reserve_uid()
                from server.fs_server import AccountSession
                seed = AccountSession(
                    account="seed", uid=uid0, ticket=b"A" * 36,
                    chars=[CharSummary(char_id=st.reserve_char_id(), name=f"Player_{next_uid + 1}")],
                )
                st.save_account(seed)
            finally:
                st.close()
            rc_ok = storage_mod.main(["--db", db, "passwd", "cli_user", "--create", "--password", "pw"])
            self.assertEqual(rc_ok, 0)
            st2 = AccountStore(db)
            st2.open()
            try:
                rows = {r["account"]: r for r in st2.load_all()}
                self.assertEqual(rows["cli_user"]["chars"][0].name, f"Player_{next_uid + 1}2")
            finally:
                st2.close()

    # -- R13: M-16 / M-18 / F-23 / M-11 / F-19 / F-20 / F-26 / F-27 / M-17 / D-17 --

    @staticmethod
    def _create8036(name: str, *, pos: int = 0, ctype: int = 1, face_idx: int = 8,
                    height: int = 180, team: int = 300, sp_type: int = 0) -> bytes:
        """73B Win9 sub_664730 create commit."""
        p = bytearray(73)
        struct.pack_into("<2i", p, 0, 2, 0)
        p[8:23] = cstr(name, 15)
        struct.pack_into("<4i", p, 23, pos, ctype, face_idx, height)
        struct.pack_into("<i", p, 63, -1)
        struct.pack_into("<i", p, 67, team)
        struct.pack_into("<H", p, 71, sp_type)
        return bytes(p)

    @staticmethod
    def _parse_6070_chain(pl: bytes) -> list[tuple[int, int, int, int]]:
        out: list[tuple[int, int, int, int]] = []
        off = 0
        while off + 12 <= len(pl):
            op, rc, code = struct.unpack_from("<3i", pl, off)
            off += 12
            if op == -1:
                break
            eq = 0
            if op <= 1:
                eq = pl[off]
                off += 2
            if rc in (11, 12):
                off += 4
            out.append((op, rc, code, eq))
        return out

    @staticmethod
    def _stat7072(pts: int, reb: int = 0, ast: int = 0, sec: float = 180.0) -> bytes:
        st = [0] * 14
        st[0], st[1], st[2] = pts, reb, ast
        return struct.pack("<14if5i", *st, sec, 0, 0, 0, 0, 0)

    async def test_r13_create_and_delete_char_chain(self) -> None:
        """M-16 Win8/Win9 8716/8051/8043/8036{0,1,2,5} + M-18 8498/8038/6211 + F-23 NOCASE."""
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "chars.db")
            await self._restart_server(db_path=db, auto_create_char=False)
            c = await self.new_client()
            c.send(1003, build_1003("newbie"))
            self.assertEqual(struct.unpack_from("<i", await c.expect(1004), 0)[0], 0)
            acct = self.server.accounts["newbie"]
            self.assertEqual(acct.chars, [])

            c.send(6134, b"")
            self.assertEqual(struct.unpack("<4i", await c.expect(6135))[:2], (0, 1))
            self.assertEqual(struct.unpack("<6i", await c.expect(8498)), (0, 0, 0, 1, 0, 0))

            # Win8 init: 8716 -> 8717; 8051 -> 8052; 8043 -> 8044 (104B).
            c.send(8716, b"\x00\x00")
            p8717 = await c.expect(8717)
            self.assertEqual((len(p8717) - 6) % 39, 0)
            self.assertGreater(struct.unpack_from("<i", p8717, 2)[0], 0)
            c.send(8051, struct.pack("<hh", 0, 0))
            p8052 = await c.expect(8052)
            self.assertEqual((len(p8052) - 6) % 54, 0)
            self.assertGreaterEqual(struct.unpack_from("<i", p8052, 2)[0], 5)
            c.send(8043, struct.pack("<i23s2i", 0, b"\x00" * 23, 1, 0))
            self.assertEqual(len(await c.expect(8044)), 104)

            # Win9: 8036{0} -> 128B (@12 is FACE id for c<face>.xml, @8 is ctype, @24 height/100).
            c.send(8036, struct.pack("<6i", 0, 0, 2, 1, 8, 180))
            p0 = await c.expect(8037)
            self.assertEqual(len(p0), 128)
            self.assertEqual(struct.unpack_from("<8i", p0, 0), (0, 2, 1, 0, 160, 200, 180, 300))
            # 8036{1} (sub_664DC0 34B): @12=ctype, @16=pos, @20..28 preview items -> starter outfit.
            c.send(8036, struct.pack("<8iH", 1, 0, 300, 1, 2, 0, 0, 0, 0))
            p1 = await c.expect(8037)
            sub, ct, _a, _b, _d, cnt = struct.unpack_from("<6i", p1, 0)
            self.assertEqual((sub, ct, cnt), (1, 1, 4))
            self.assertEqual(struct.unpack_from("<4i", p1, 24), default_items(1))
            self.assertEqual(len(p1), 24 + 4 * cnt)
            # Special-char eligibility at Lv1 -> 0.
            c.send(8036, struct.pack("<5i", 5, 0, 300, 1, 2))
            self.assertEqual(struct.unpack("<2i", await c.expect(8037)), (5, 0))

            # Name validation (F-29 / curse.txt) & special-char Lv16 gate.
            from server.protocol import char_name_error_code
            self.assertEqual(char_name_error_code("WayTooLongCharName"), -3)  # >14B pre-wire
            for nm, want in (
                ("AB", -3), ("Bad Name", -7),
                ("Bad?Name", -5), ("System", -4), ("HeroFuck", -4),
            ):
                c.send(8036, self._create8036(nm))
                self.assertEqual(struct.unpack("<2i", await c.expect(8037)), (2, want), nm)
            c.send(8036, self._create8036("SpecHero", sp_type=6))
            self.assertEqual(struct.unpack("<2i", await c.expect(8037)), (2, -6))

            # Valid create commits once and persists starter outfit UIDs + BP=5000.
            c.send(8036, self._create8036("NeoHero", pos=2, height=184))
            self.assertEqual(struct.unpack("<2i", await c.expect(8037)), (2, 1))
            self.assertEqual([x.name for x in acct.chars], ["NeoHero"])
            hero = acct.chars[0]
            self.assertEqual((hero.position, hero.height, hero.face, hero.bp, hero.sp), (2, 184, 0, 5000, 0))
            self.assertTrue(hero.owned_items)
            self.assertTrue(all(o.item_uid >= INITIAL_ITEM_UID and o.equipped for o in hero.owned_items))

            # F-23: a second account cannot create case-variant 'neohero'.
            c2 = await self.new_client()
            c2.send(1003, build_1003("other"))
            await c2.expect(1004)
            c2.send(8036, self._create8036("neohero"))
            self.assertEqual(struct.unpack("<2i", await c2.expect(8037)), (2, -1))
            self.assertTrue(self.server.char_name_exists("NEOHERO"))
            await c2.close()

            # Lock char -> 6212(-1); fill remaining 2 slots; 4th rejected with -10.
            c.send(6211, cstr("NeoHero", 15))
            self.assertEqual(struct.unpack("<i", await c.expect(6212)), (-1,))
            for nm in ("Second", "ThirdX"):
                c.send(8036, self._create8036(nm, ctype=4))
                self.assertEqual(struct.unpack("<2i", await c.expect(8037)), (2, 1), nm)
            c.send(8036, self._create8036("Fourth"))
            self.assertEqual(struct.unpack("<2i", await c.expect(8037)), (2, -10))

            # 6393 = button_character_left/right carousel focus notify (sub_615380 L277176),
            # NOT delete: must sync selected_char without removing any character or replying.
            c.send(6393, struct.pack("<i", 1) + cstr("Second", 15))
            c.send(8716, b"\x00\x00")  # barrier packet after 6393
            await c.expect(8717)
            self.assertEqual([x.name for x in acct.chars], ["NeoHero", "Second", "ThirdX"])
            self.assertEqual(acct.selected_char, 1)
            c.send(6393, struct.pack("<i", 1) + cstr("NeoHero", 15))
            c.send(8716, b"\x00\x00")
            await c.expect(8717)
            self.assertEqual(acct.selected_char, 0)
            self.assertEqual(len(acct.chars), 3)

            # M-18 delete: rc=0 @8 echoes 0-based slot (client erases map key slot+1).
            c.send(8038, cstr("NoSuch", 15))
            self.assertEqual(struct.unpack("<3i", await c.expect(8039))[:1], (-1,))
            c.send(8038, cstr("Second", 15))
            self.assertEqual(struct.unpack("<3i", await c.expect(8039)), (0, 0, 1))
            self.assertEqual(struct.unpack("<6i", await c.expect(8498)), (0, 0, 0, 1, 0, 0))
            self.assertEqual([x.name for x in acct.chars], ["NeoHero", "ThirdX"])
            # Post-delete client sends 8307{120} (sub_622260 L282196) -> 8308{120, 0} (8B).
            c.send(8307, struct.pack("<i", 120))
            self.assertEqual(struct.unpack("<2i", await c.expect(8308)), (120, 0))

            # Restart on the same DB: empty-start setting honored, created chars + UIDs survive.
            hero_uid0 = hero.char_id
            hero_iuids = [o.item_uid for o in hero.owned_items]
            await self._restart_server(db_path=db, auto_create_char=False)
            re_n = self.server.accounts["NEWBIE"]  # F-23 case-insensitive account map
            self.assertEqual([x.name for x in re_n.chars], ["NeoHero", "ThirdX"])
            self.assertEqual(re_n.chars[0].char_id, hero_uid0)
            self.assertEqual([o.item_uid for o in re_n.chars[0].owned_items], hero_iuids)
            fresh = await self.new_client()
            fresh.send(1003, build_1003("brandnew"))
            await fresh.expect(1004)
            self.assertEqual(self.server.accounts["brandnew"].chars, [])

    async def test_r13_itemshop_and_myitemshop(self) -> None:
        """M-11 ItemShop/MyItemShop 8 PIDs + F-19 shop stage isolation + F-21/F-28 persistence."""
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "shop.db")
            await self._restart_server(db_path=db)
            cat = load_catalog()
            a = await self.enter_lobby("shopper", char_name="ShopHero")
            b = await self.enter_lobby("watcher", char_name="WatchMan")
            await self.await_lobby_self(a, "shopper")
            await self.await_lobby_self(b, "watcher")
            while True:  # drain WatchMan op=1 on shopper
                pid, pl = await a.recv()
                if pid == 6017 and struct.unpack_from("<i", pl, 0)[0] == 1 and read_cstr(pl[8:23]) == "WatchMan":
                    break
            acct = self.server.accounts["shopper"]
            acct.chars[0] = replace(acct.chars[0], bp=20000, sp=0)
            acct.sync_currency()
            self.server.save_now(acct)

            # F-19: entering ItemShop removes lobby avatar from peers but stays in channel pop.
            a.send(6061, struct.pack("<i", 0))
            self.assertEqual(struct.unpack("<i", await a.expect(6062)), (0,))
            self.assertEqual(struct.unpack_from("<i", await a.expect(6011), 0)[0], 1)
            p96 = await a.expect(6096)  # owned badge push `{2, cnt, cnt*(code, 1)}`
            self.assertEqual(struct.unpack("<ii", p96[:8])[0], 2)
            self.assertEqual(len(p96), 8 + 8 * struct.unpack_from("<i", p96, 4)[0])
            rm = await b.expect(6017)
            self.assertEqual((struct.unpack_from("<ii", rm, 0), read_cstr(rm[8:23])), ((3, 0), "ShopHero"))
            conn_a = self.server.online["shopper"]
            conn_b = self.server.online["watcher"]
            self.assertEqual(conn_a.stage, "itemshop")
            self.assertNotIn(conn_a, list(conn_b._lobby_peers()))
            self.assertEqual(self.server.channel_population(1), 2)

            a.send(6095, b"")
            hdr = struct.unpack("<ii", (await a.expect(6096))[:8])
            self.assertEqual(hdr[0], 2)
            self.assertGreaterEqual(hdr[1], 4)

            # 6067 male/all stream: marker 1 -> 110B-stride chunks -> marker 4; @89 == 1.
            a.send(6067, struct.pack("<3i", 0, 12, 0))
            frames = await a.collect_until(6068, stop_op=4)
            self.assertEqual(struct.unpack("<2i", frames[0][1]), (1, 0))
            total_entries = 0
            seen_prices: dict[int, tuple[int, int]] = {}
            for _pid, pl in frames[1:-1]:
                self.assertEqual((len(pl) - 12) % 110, 0)
                cnt = (len(pl) - 12) // 110
                self.assertLessEqual(cnt, 74)
                total_entries += cnt
                for i in range(cnt):
                    e = pl[12 + 110 * i : 12 + 110 * (i + 1)]
                    code = struct.unpack_from("<i", e, 16)[0]  # S[7] primary item_code
                    coin, price = struct.unpack_from("<2i", e, 49)
                    gate = struct.unpack_from("<i", e, 93)[0]   # S[36] = 49 + 11*4
                    self.assertEqual(gate, 1)
                    self.assertIn(coin, (0, 1))
                    seen_prices[code] = (coin, price)
            self.assertGreater(total_entries, 1000)
            self.assertIn(321401, seen_prices)
            self.assertEqual(seen_prices[321401], (1, 3000))  # 6068 coin: 1=BP (opposite of 6069!)

            # 6079 pre-buy popup (61B) then 6069 buy (16B 6070 + 6077 + 6011 + 6096).
            a.send(6079, struct.pack("<2i", 2, 321401))
            p80 = await a.expect(6080)
            self.assertEqual(len(p80), 61)
            self.assertEqual(struct.unpack_from("<ii", p80, 0), (2, 0))
            self.assertEqual(struct.unpack_from("<i", p80, 8)[0], 321401)
            self.assertEqual(struct.unpack_from("<i", p80, 45)[0], 3000)
            bp0 = acct.current_char().bp
            a.send(6069, struct.pack("<iiiBi", 2, 321401, 0, 0, 0))
            self.assertEqual(struct.unpack("<4i", await a.expect(6070)), (2, 0, 321401, -1))
            self.assertEqual(struct.unpack("<3i", await a.expect(6077)), (0, 0, bp0 - 3000))
            self.assertEqual(struct.unpack_from("<ii", await a.expect(6011), 51), (bp0 - 3000, 0))
            await a.expect(6096)

            # Duplicate (-5), unknown (-4), female-only (-4), SP item without SP (-1).
            for code, coin, want in ((321401, 0, -5), (999999999, 0, -4)):
                a.send(6069, struct.pack("<iiiBi", 2, code, coin, 0, 0))
                self.assertEqual(struct.unpack("<4i", await a.expect(6070)), (2, want, code, -1))
            female_only = next(it for it in cat.items.values()
                               if it.valid_types and it.valid_types <= {4, 5})
            a.send(6069, struct.pack("<iiiBi", 2, female_only.code, female_only.coin_opt, 0, 0))
            self.assertEqual(struct.unpack("<4i", await a.expect(6070)), (2, -4, female_only.code, -1))
            sp_item = next(it for it in cat.items.values()
                           if 1 in it.valid_types and it.coin_opt == 1 and it.req_level <= 10)
            a.send(6069, struct.pack("<iiiBi", 2, sp_item.code, 1, 0, 0))
            self.assertEqual(struct.unpack("<4i", await a.expect(6070)), (2, -1, sp_item.code, -1))

            # Official wire form `{op, -1 (default coin), item_code@8, color, opt_cnt}` also works:
            # buy a second channel-4 shirt (321402) for same-slot swap chain test.
            a.send(6069, struct.pack("<iiiBi", 2, -1, 321402, 0, 0))
            self.assertEqual(struct.unpack("<4i", await a.expect(6070)), (2, 0, 321402, -1))
            self.assertEqual(struct.unpack("<3i", await a.expect(6077)), (0, 0, bp0 - 6000))
            await a.expect(6011)
            await a.expect(6096)

            # MyItemShop: 6061{1} -> 6062 + 6011; 6065 kind=2 page=0 -> 39B perm entries.
            a.send(6061, struct.pack("<i", 1))
            await a.expect(6062)
            await a.expect(6011)
            self.assertEqual(conn_a.stage, "myitemshop")
            a.send(6065, struct.pack("<3i", 2, 0, 0))
            p66 = await a.expect(6066)
            kind66, total66, pg66, cnt66 = struct.unpack_from("<4i", p66, 0)
            self.assertEqual((kind66, pg66), (2, 0))
            self.assertGreaterEqual(total66, 3)  # starter upper + 321401 + 321402
            self.assertEqual(len(p66), 17 + 39 * cnt66)
            by_code: dict[int, tuple[int, int]] = {}
            for i in range(cnt66):
                uid_e, code_e, _z, _h, eq_e = struct.unpack_from("<iiiHi", p66, 16 + 39 * i)
                by_code[code_e] = (uid_e, eq_e)
            uid1, _ = by_code[321401]
            uid2, _ = by_code[321402]

            # Equip 321401: displaces starter upper 2313381 FIRST, then equips (@8 is item_code!).
            a.send(6069, struct.pack("<4i", 0, uid1, 0, 0))
            eq1 = await a.expect(6070)
            self.assertEqual(len(eq1), 32)
            self.assertEqual(self._parse_6070_chain(eq1), [(1, 0, 2313381, 0), (0, 0, 321401, 1)])
            self.assertIn(321401, acct.current_char().items)
            self.assertNotIn(2313381, acct.current_char().items)
            self.assertEqual(struct.unpack("<3i", await a.expect(6077)), (0, 0, bp0 - 6000))
            await a.expect(6011)
            a.send(6069, struct.pack("<4i", 0, uid2, 0, 0))
            sw = await a.expect(6070)
            self.assertEqual(len(sw), 32)
            self.assertEqual(self._parse_6070_chain(sw), [(1, 0, 321401, 0), (0, 0, 321402, 1)])
            await a.expect(6077)
            await a.expect(6011)

            # Sell unequipped 321401 -> +sell_bp (3000//5 = 600) + 6077 + 6011 + 6096.
            a.send(6069, struct.pack("<4i", 4, uid1, 0, 0))
            self.assertEqual(struct.unpack("<4i", await a.expect(6070)), (4, 0, 321401, -1))
            bp_after = bp0 - 6000 + cat.items[321401].sell_bp
            self.assertEqual(struct.unpack("<3i", await a.expect(6077)), (0, 0, bp_after))
            await a.expect(6011)
            await a.expect(6096)

            # 6063{0} back to Lobby -> watcher receives op=1 re-add (never op=2 after op=3).
            a.send(6063, struct.pack("<i", 0))
            self.assertEqual(struct.unpack("<i", await a.expect(6064)), (0,))
            await a.expect(6011)
            readd = await b.expect(6017)
            self.assertEqual(struct.unpack_from("<i", readd, 0)[0], 1)
            self.assertEqual(read_cstr(readd[8:23]), "ShopHero")
            self.assertEqual(conn_a.stage, "lobby")

            # F-28 / F-21: full restart preserves per-char BP, equipped 321402, sold 321401 gone.
            await self._restart_server(db_path=db)
            re_s = self.server.accounts["SHOPPER"].chars[0]
            self.assertEqual((re_s.bp, re_s.sp), (bp_after, 0))
            codes_owned = {o.item_code: o for o in re_s.owned_items}
            self.assertNotIn(321401, codes_owned)
            self.assertTrue(codes_owned[321402].equipped)
            self.assertEqual(re_s.equipped_item(4), 321402)
            all_uids = [o.item_uid for c in self.server.accounts.values() for ch in c.chars for o in ch.owned_items]
            self.assertEqual(len(all_uids), len(set(all_uids)))

    async def test_r13_skillshop_and_myskillshop(self) -> None:
        """M-11 SkillShop/MySkillShop 6 PIDs: 6101/6105/6107/6113/6115/6117/6119 + prereq -3."""
        c = await self.enter_lobby("skiller", char_name="SkillGuy")
        await self.await_lobby_self(c, "skiller")
        acct = self.server.accounts["skiller"]
        acct.chars[0] = replace(acct.chars[0], bp=20000)
        acct.sync_currency()

        c.send(6101, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await c.expect(6102)), (0,))
        await c.expect(6011)
        self.assertEqual(self.server.online["skiller"].stage, "skillshop")

        c.send(6105, struct.pack("<2i", 2, 0))
        p106 = await c.expect(6106)
        k106, tot106, pg106, cnt106 = struct.unpack_from("<4i", p106, 0)
        self.assertEqual((k106, pg106, cnt106), (2, 0, 6))
        self.assertEqual(len(p106), 16 + 36 * cnt106)
        t0, id0, _sp0, bp_cost0 = struct.unpack_from("<4i", p106, 16)
        self.assertEqual((t0, id0, bp_cost0), (2, 0, 3000))

        # Buy (2,0) 投籃假動作 -> 6108(0, id=0, type=2) + 6077 + 6011; duplicate -> -5.
        c.send(6107, struct.pack("<3i", 2, 0, 0))
        self.assertEqual(struct.unpack("<3i", await c.expect(6108)), (0, 0, 2))
        self.assertEqual(struct.unpack("<3i", await c.expect(6077)), (0, 0, 17000))
        await c.expect(6011)
        c.send(6107, struct.pack("<3i", 2, 0, 0))
        self.assertEqual(struct.unpack("<3i", await c.expect(6108)), (-5, 0, 2))

        # Training id=1 requires Lv5 (met at Lv10) AND prereq id=0 -> 6108(-3, 1, 1, req_id=0) 16B.
        c.send(6107, struct.pack("<3i", 1, 1, 0))
        self.assertEqual(struct.unpack("<4i", await c.expect(6108)), (-3, 1, 1, 0))
        # Training id=4 requires Lv20 > current Lv10 -> -5.
        c.send(6107, struct.pack("<3i", 1, 4, 0))
        self.assertEqual(struct.unpack("<3i", await c.expect(6108)), (-5, 4, 1))

        # 6101 while in skillshop exits to Lobby; 6101{1} from Lobby enters MySkillShop.
        c.send(6101, struct.pack("<i", 0))
        await c.expect(6102)
        await c.expect(6011)
        self.assertEqual(self.server.online["skiller"].stage, "lobby")
        c.send(6101, struct.pack("<i", 1))
        await c.expect(6102)
        await c.expect(6011)
        self.assertEqual(self.server.online["skiller"].stage, "myskillshop")

        c.send(6113, struct.pack("<i", 2))
        p114 = await c.expect(6114)
        self.assertEqual(struct.unpack_from("<i", p114, 0)[0], 1)
        self.assertEqual(struct.unpack_from("<2i", p114, 4), (2, 0))

        c.send(6115, struct.pack("<i", 2))
        p116 = await c.expect(6116)
        self.assertEqual(len(p116), 18)
        self.assertEqual(struct.unpack("<2i3hi", p116), (5, 0, 0, 0, 0, 0))

        c.send(6117, struct.pack("<2i", 2, 0))
        self.assertEqual(struct.unpack("<3i", await c.expect(6118)), (0, 2, 0))
        p116b = await c.expect(6116)
        self.assertEqual(len(p116b), 26)
        self.assertEqual(struct.unpack_from("<i", p116b, 14)[0], 1)
        self.assertEqual(struct.unpack_from("<2i", p116b, 18), (2, 0))

        # Cannot equip unlearned skill (2, 9).
        c.send(6117, struct.pack("<2i", 2, 9))
        self.assertEqual(struct.unpack("<3i", await c.expect(6118)), (-5, 2, 9))

        c.send(6119, struct.pack("<3i", 2, 0, 0))
        self.assertEqual(struct.unpack("<3i", await c.expect(6118)), (0, 2, 0))
        self.assertEqual(len(await c.expect(6116)), 18)
        self.assertEqual(acct.current_char().learned_skills, ((2, 0),))
        self.assertEqual(acct.current_char().equipped_skills, ())

    async def test_r13_room_modes_passwords_and_match_settlement(self) -> None:
        """F-20 6032 @4/@8 + F-26 6053 + F-27 5505/40002 + F-24 GM replace + M-17/D-17 settle."""
        self.cfg.gm_accounts = frozenset({"alice"})
        a = await self.enter_lobby("alice", char_name="AliceHero")
        b = await self.enter_lobby("bob", char_name="BobHero")
        d = await self.enter_lobby("dave", char_name="DaveHero")
        for cl, nm in ((a, "alice"), (b, "bob"), (d, "dave")):
            await self.await_lobby_self(cl, nm)
        # await_lobby_self(d) already drained AliceHero/BobHero op=1 sent before d's own add.
        for cl, target in ((a, "DaveHero"), (b, "DaveHero")):
            while True:
                pid, pl = await cl.recv()
                if pid == 6017 and struct.unpack_from("<i", pl, 0)[0] == 1 and read_cstr(pl[8:23]) == target:
                    break

        a.send(8005, struct.pack("<i", 1))
        _, _, room_no, _ = struct.unpack("<iiiB", await a.expect(8006))
        room = self.server.rooms[room_no]
        for watcher in (b, d):
            await self.expect_lobby_8002(watcher, entering_char="AliceHero")
        b.send(8005, struct.pack("<ii", 0, room_no))
        self.assertEqual(struct.unpack("<iiiB", await b.expect(8006))[1], 0)
        b.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(b)
        join_add = await a.expect(6017)
        self.assertEqual(read_cstr(join_add[8:23]), "BobHero")
        await self.expect_lobby_8002(d, entering_char="BobHero")  # F-37 + room count update

        # Non-chief cannot change password via 6053 or 5505.
        b.send(6053, cstr("hackpw", 17))
        denial = await b.expect(5002)
        self.assertEqual(struct.unpack_from("<i", denial, 0)[0], 9)
        self.assertEqual(room.password, "")
        b.send(5505, cstr("hackpw", 17))
        self.assertEqual(struct.unpack("<i", await b.expect(5506)), (0,))
        await b.expect(5002)
        self.assertEqual(room.password, "")

        # F-20: chief 6032 kind=1 sets @4 game_type=3 (16->0 normalized too) & @8 sub_mode=2, size=4.
        a.send(6032, struct.pack("<4i", 1, 3, 2, 4))
        for cl in (a, b):
            while True:
                pid, pl = await cl.recv()
                if pid == 6033:
                    self.assertEqual(len(pl), 24)
                    self.assertEqual(struct.unpack_from("<i", pl, 12)[0], 4)   # max_players @12
                    self.assertEqual(struct.unpack_from("<i", pl, 20)[0], 2)   # sub_mode @20
                    p24 = await cl.expect(8024)  # on_6032 broadcasts 6033 then 8024
                    self.assertEqual(struct.unpack_from("<i", p24, 86)[0], 4)
                    break
        self.assertEqual((room.game_type, room.sub_mode, room.max_players), (3, 2, 4))
        self.assertEqual(room.summary().mode, 3 | (2 << 8))
        up = await d.expect(8002)
        self.assertEqual(struct.unpack_from("<i", up, 8)[0], 3 | (2 << 8))
        await d.expect(8002)

        # F-26: chief 6053 -> 6054 char[17] to room + 8002 @45 plaintext lock state to lobby.
        a.send(6053, cstr("pw123", 17))
        for cl in (a, b):
            p54 = await cl.expect(6054)
            self.assertEqual((len(p54), read_cstr(p54)), (17, "pw123"))
        up_pw = await d.expect(8002)
        self.assertEqual(read_cstr(up_pw[45:62]), "pw123")
        await d.expect(8002)
        self.assertEqual(room.password, "pw123")

        # F-27: /changeentrancepw -> 5506(1) on chief (after 6054 broadcast).
        a.send(5505, cstr("pw999", 17))
        self.assertEqual(read_cstr(await a.expect(6054)), "pw999")
        self.assertEqual(struct.unpack("<i", await a.expect(5506)), (1,))
        self.assertEqual(read_cstr(await b.expect(6054)), "pw999")
        await d.expect(8002)
        await d.expect(8002)
        self.assertEqual(room.password, "pw999")

        # F-24 / GM op=1: dataclasses.replace preserves v2 BP/SP/inventory/skills/EXP.
        acct_a = self.server.accounts["alice"]
        ch_before = acct_a.current_char()
        acct_a.replace_selected_char(replace(ch_before, bp=12345, sp=67, exp=123,
                                             learned_skills=((2, 0),), equipped_skills=((2, 0, 0),)))
        snap_before = acct_a.current_char()
        a.send(40001, struct.pack("<3i", 1, 30, 0))
        self.assertEqual(struct.unpack("<3i", await a.expect(40000)), (1, 1, 30))
        for cl in (a, b):  # F-19 Room side: GM op=1 broadcasts full 6017 op=1 with new level
            lv_add = await cl.expect(6017)
            self.assertEqual(struct.unpack_from("<i", lv_add, 0)[0], 1)
            self.assertEqual(read_cstr(lv_add[8:23]), "AliceHero")
        ch_after = acct_a.current_char()
        self.assertEqual(ch_after.level, 30)
        self.assertEqual((ch_after.bp, ch_after.sp), (12345, 67))
        self.assertEqual(ch_after.owned_items, snap_before.owned_items)
        self.assertEqual(ch_after.learned_skills, ((2, 0),))

        # F-27 /rt: non-GM in room denied; GM room master refreshes 6174; GM in lobby /rt pulls
        # a shop-stuck player back to Lobby (no S->C 40003 exists).
        b.send(40002, cstr("AliceHero", 15))
        self.assertIn(b"GM", (await b.expect(5002))[24:])
        a.send(40002, cstr("BobHero", 15))
        p6174 = await a.expect(6174)
        self.assertEqual(len(p6174), 41)
        await a.expect(5002)
        await b.expect(6174)
        await d.expect(8002)
        await d.expect(8002)

        # M-17 / D-17: enable 7071 push + short grace; settle once per game_seq with W/L & EXP/BP.
        self.cfg.request_stat_report = True
        self.cfg.stat_collect_timeout = 0.15
        a.send(6022, struct.pack("<i", 0))
        for cl in (a, b):
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (0,))
        seq1 = room.game_seq
        a_ch0 = acct_a.current_char()
        b_ch0 = self.server.accounts["bob"].current_char()
        a.send(7012, struct.pack("<i", 1))
        b.send(7012, struct.pack("<i", 1))
        for cl in (a, b):
            self.assertEqual(await cl.expect(7071), b"")
            self.assertEqual(struct.unpack("<i", await cl.expect(8107)), (0,))
        # Malformed 79B / NaN sec / absurd counter rejected; valid reports accepted (first wins).
        b.send(7072, self._stat7072(8, reb=5, sec=175.0)[:79])
        b.send(7072, self._stat7072(8, sec=float("nan")))
        b.send(7072, self._stat7072(8, reb=5, sec=175.0))
        b.send(7072, self._stat7072(99, reb=50, sec=900.0))  # dup same seq must NOT overwrite
        a.send(7072, self._stat7072(14, reb=3, ast=2, sec=180.0))
        a.send(7072, self._stat7072(9999))  # dup ignored
        # Each side receives 6077 + room 6017 op=1 broadcasts for both members after commit.
        got_6077 = {"a": False, "b": False}
        for key, cl in (("a", a), ("b", b)):
            while not got_6077[key]:
                pid, pl = await cl.recv()
                if pid == 6077:
                    got_6077[key] = True
        await asyncio.sleep(0.05)
        a_ch1 = acct_a.current_char()
        b_ch1 = self.server.accounts["bob"].current_char()
        self.assertEqual((a_ch1.wins, a_ch1.losses), (a_ch0.wins + 1, a_ch0.losses))
        self.assertEqual((b_ch1.wins, b_ch1.losses), (b_ch0.wins, b_ch0.losses + 1))
        self.assertGreater(a_ch1.exp + (a_ch1.level - a_ch0.level) * 1000, a_ch0.exp)
        self.assertGreater(a_ch1.bp, a_ch0.bp)
        self.assertGreater(b_ch1.bp, b_ch0.bp)
        self.assertEqual(a_ch1.stats22[0], a_ch0.stats22[0] + 1 if a_ch0.stats22 else 1)
        self.assertLessEqual(a_ch1.stat_totals[0], a_ch0.stat_totals[0] + 30 if a_ch0.stat_totals else 30)
        self.assertEqual(room.settled_seq, seq1)

        # Late replay of 7072 for already-settled seq1 is a no-op (D-17 idempotence).
        a.send(7072, self._stat7072(20, sec=200.0))
        await asyncio.sleep(0.05)
        self.assertEqual(acct_a.current_char(), a_ch1)

        # Aborted match (Host leaves mid-game) grants ZERO credit even if 7072 was sent.
        a.send(6022, struct.pack("<i", 0))
        for cl in (a, b):
            while True:
                pid, pl = await cl.recv()
                if pid == 6025:
                    break
                self.assertEqual(pid, 6017)  # leftover post-settle roster refresh
        a.send(7072, self._stat7072(30, sec=300.0))
        a.send(4001, struct.pack("<2i", 1, 0))  # Host quits Game -> abort=True, no farming
        self.assertEqual(struct.unpack("<i", await a.expect(4002)), (0,))
        self.assertEqual(struct.unpack("<i", await b.expect(8107)), (0,))
        await asyncio.sleep(0.2)
        self.assertEqual(acct_a.current_char(), a_ch1)
        self.assertEqual(self.server.accounts["bob"].current_char(), b_ch1)

        # parse_7072 unit boundary checks (strict 80B, -1..86400 sec, -100..100000 counters).
        self.assertIsNone(parse_7072(b""))
        self.assertIsNone(parse_7072(self._stat7072(5, sec=-2.0)))
        self.assertIsNone(parse_7072(self._stat7072(5, sec=90000.0)))
        self.assertIsNone(parse_7072(self._stat7072(100001)))
        ok = parse_7072(self._stat7072(12, sec=60.5))
        self.assertIsNotNone(ok)
        self.assertEqual((ok.points, ok.play_seconds), (12, 60.5))


    # -- R14: M-19 new room-list/main path, D-19, H-02/H-11/H-12/H-20/H-23 --

    async def test_r14_new_tab_page_cursor_ack_and_d19(self) -> None:
        """3001/3002 page+cursor/filter layouts, 3450 no-reply barrier, 8029 routing and D-19."""
        c = await self.enter_lobby("r14_list", char_name="ListHero")
        await self.await_lobby_self(c, "r14_list")

        def seed_room(room_no: int, count: int, cap: int = 6, playing: bool = False) -> None:
            room = GameRoom(
                room_no=room_no, title=f"R{room_no}", channel_id=1,
                max_players=cap, map_id=(room_no % 8) + 1, playing=playing,
            )
            room.members = {
                f"m{i}": SimpleNamespace(team=i & 1, char=SimpleNamespace(position=i % 6))
                for i in range(count)
            }
            self.server.rooms[room_no] = room

        # A normal waiting room, a full room, a playing room, and an empty room (hidden by 3002).
        seed_room(1, 1)
        seed_room(2, 2, cap=2)
        seed_room(3, 1, playing=True)
        seed_room(4, 0)
        for room_no in range(5, 13):
            seed_room(room_no, 1)

        # Wire index 0 = whole-room page; list mode reply must be 1 (this+648=2), never unsafe mode 0.
        c.send(3001, struct.pack("<4i", 0, 0, 0, 1))
        page0 = await self.expect_lobby_3002(c)
        self.assertEqual(struct.unpack("<4i", page0[0]), (0, 0, 1, 0))
        rows0 = [p for p in page0 if struct.unpack_from("<i", p, 4)[0] in (1, 2)]
        ids0 = [struct.unpack_from("<i", p, 62)[0] for p in rows0]
        self.assertEqual(ids0, [1, 2, 3, 5, 6, 7, 8, 9, 10, 11])
        self.assertNotIn(4, ids0)  # cur_players==0 rows are invisible in the client
        self.assertTrue(all(len(p) == 99 + 10 * struct.unpack_from("<i", p, 66)[0] for p in rows0))
        await c.collect_until(6017, stop_op=4)  # on_3001 lobby avatar sync after 3002 end

        # 3450 is a 1B ack with NO S2C packet; 6016 is the following request/response barrier.
        c.send(3450, b"\x01")
        c.send(6016, b"")
        self.assertEqual(struct.unpack_from("<i", await c.expect(6017), 0)[0], 1)

        # Wire index 1 = waitroom cursor; full, playing and empty rooms must be excluded.
        c.send(3001, struct.pack("<4i", 0, 1, 0, 1))
        wait_long = await self.expect_lobby_3002(c)
        ids_wait = [
            struct.unpack_from("<i", p, 62)[0]
            for p in wait_long if struct.unpack_from("<i", p, 4)[0] in (1, 2)
        ]
        self.assertEqual(ids_wait, [1, 5, 6, 7, 8, 9, 10, 11, 12])
        await c.collect_until(6017, stop_op=4)

        # Filter_new waitroom uses the short 12B C2S form (wire index 3, direction at @8).
        c.send(3001, struct.pack("<3i", 0, 3, 1))
        wait_short = await self.expect_lobby_3002(c)
        ids_short = [
            struct.unpack_from("<i", p, 62)[0]
            for p in wait_short if struct.unpack_from("<i", p, 4)[0] in (1, 2)
        ]
        self.assertEqual(ids_short, ids_wait)
        await c.collect_until(6017, stop_op=4)

        # 8029 on the new tab is routed to 3002, never 8002 sub=0 (D-19 NULL+8 crash).
        c.send(8029, struct.pack("<iii", 0, 1, 0))
        refresh = await self.expect_lobby_3002(c)
        self.assertEqual(struct.unpack_from("<i", refresh[0], 4)[0], 0)
        ids_refresh = [
            struct.unpack_from("<i", p, 62)[0]
            for p in refresh if struct.unpack_from("<i", p, 4)[0] in (1, 2)
        ]
        self.assertEqual(ids_refresh, ids_wait)

        # Switching back to legacy 8001 clears the tab bit before any old 8002 sub=0 goes out.
        c.send(8001, struct.pack("<iii", 0, 0, 1))
        legacy = await c.collect_until(6017, stop_op=4)
        self.assertEqual(legacy[0][0], 8002)
        self.assertEqual(len(legacy[0][1]), 20)
        self.assertFalse(self.server.online["r14_list"].room_list_new_tab)

    async def test_r14_new_tab_create_join_and_observer_toggle(self) -> None:
        """M-19 3007->3008 direct Room entry; 8750/8751 requester-only and 8024 @92 state."""
        a = await self.enter_lobby("r14_master", char_name="Master14")
        await self.await_lobby_self(a, "r14_master")
        b = await self.enter_lobby("r14_joiner", char_name="Joiner14")
        await self.await_lobby_self(b, "r14_joiner")
        while True:
            pid, payload = await a.recv()
            if (pid == 6017 and len(payload) >= 23
                    and struct.unpack_from("<i", payload, 0)[0] == 1
                    and read_cstr(payload[8:23]) == "Joiner14"):
                break

        for client in (a, b):
            client.send(3001, struct.pack("<4i", 0, 0, 0, 1))
            frames = await self.expect_lobby_3002(client)
            self.assertEqual(struct.unpack("<4i", frames[0]), (0, 0, 1, 0))
            await client.collect_until(6017, stop_op=4)

        # C2S 3007 create: the response is 3008 (no 8006); then Room OnInit sends 8024/6041/6033/6017.
        a.send(3007, struct.pack("<5i", 0, 1, -1, -1, -1))
        self.assertEqual(struct.unpack("<4i", await a.expect(3008)), (0, -1, 1, 0))
        room = self.server.online["r14_master"].room
        self.assertIsNotNone(room)
        room_no = room.room_no
        created = await self.expect_lobby_3002(b, entering_char="Master14")
        self.assertEqual(struct.unpack_from("<2i", created[0]), (0, 1))
        self.assertEqual(struct.unpack_from("<i", created[0], 62)[0], room_no)
        self.assertEqual(created[-1], struct.pack("<2i", 0, 4))
        a.send(6018, struct.pack("<i", 0))
        init = await self.recv_room_init(a)
        self.assertEqual(init[0][92], 0)

        # The C2S request toggles the requester; only that connection gets 8751.
        a.send(8750, b"\x01")
        self.assertEqual(await a.expect(8751), b"\x01")
        self.assertTrue(room.allow_observer)
        update = await self.expect_lobby_3002(b)
        self.assertEqual(struct.unpack_from("<i", update[0], 62)[0], room_no)
        self.assertEqual(update[0][82], 1)  # 3002 observer-enabled badge
        self.assertEqual(update[-1], struct.pack("<2i", 0, 4))
        a.send(6018, struct.pack("<i", 0))  # 8751 handler sub_811D00 automatically re-requests Room init
        refreshed = await self.recv_room_init(a)
        self.assertEqual(refreshed[0][92], 1)  # 8024 @92 -> room+224

        # No 8751 was broadcast to the lobby watcher; its next explicit query remains 6017.
        b.send(6016, b"")
        self.assertEqual(struct.unpack_from("<i", await b.expect(6017), 0)[0], 1)

        # Join through 3007 and verify a non-master cannot change the observer flag.
        b.send(3007, struct.pack("<5i", 0, 0, room_no, -1, -1))
        self.assertEqual(struct.unpack("<4i", await b.expect(3008)), (0, -1, 0, 0))
        b.send(6018, struct.pack("<i", 0))
        join_init = await self.recv_room_init(b)
        self.assertEqual(join_init[0][92], 1)
        b.send(8750, b"\x00")
        denied = await b.expect(5002)
        self.assertIn(b"Only the room master", denied)
        self.assertTrue(room.allow_observer)

    async def test_r14_room_quickbag_and_shop_gm_refresh(self) -> None:
        """5060->5061 outfit chain/6017, 6040{0} no-op, and F-19 40001 refresh inside shops."""
        self.cfg.gm_accounts = frozenset({"r14_gm"})
        c = await self.enter_lobby("r14_gm", char_name="ShopHero14")
        await self.await_lobby_self(c, "r14_gm")
        c.send(8005, struct.pack("<i", 1))
        p8006 = await c.expect(8006)
        _req, res, room_no, _kind = struct.unpack("<iiiB", p8006)
        self.assertEqual(res, 0)
        room = self.server.rooms[room_no]
        c.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(c)

        acct = self.server.accounts["r14_gm"]
        item = next(o for o in acct.current_char().owned_items if o.equipped)
        uid, code = item.item_uid, item.item_code
        c.send(5060, struct.pack("<2i", 1, uid))  # unequip
        self.assertEqual(self._parse_6070_chain(await c.expect(5061)), [(1, 0, code, 0)])
        p_avatar = await c.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p_avatar, 0)[0], 1)
        self.assertFalse(next(o for o in acct.current_char().owned_items if o.item_uid == uid).equipped)

        c.send(5060, struct.pack("<2i", 0, uid))  # equip
        self.assertEqual(self._parse_6070_chain(await c.expect(5061)), [(0, 0, code, 1)])
        p_avatar = await c.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p_avatar, 0)[0], 1)
        self.assertTrue(next(o for o in acct.current_char().owned_items if o.item_uid == uid).equipped)

        c.send(5060, struct.pack("<2i", 4, uid))  # quick bag does not sell
        rejected = self._parse_6070_chain(await c.expect(5061))
        self.assertEqual(rejected[0][:2], (4, -4))
        old_map = room.map_id
        c.send(6040, struct.pack("<i", 0))
        # Zero is outside the client's ±1 direction contract: strict no-op, no 6041 ack/broadcast.
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(c.recv(), 0.06)
        self.assertEqual(room.map_id, old_map)

        c.send(8007, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await c.expect(4002)), (0,))
        c.send(6061, struct.pack("<i", 0))  # enter ItemShop
        self.assertEqual(struct.unpack("<i", await c.expect(6062)), (0,))
        await c.expect(6011)
        await c.expect(6096)

        # Lobby-only 40000 is supplemented with a shop chat receipt plus immediate 6077/6011.
        for op, value in ((1, MAX_CHAR_LEVEL + 20), (4, 8765), (5, 321)):
            c.send(40001, struct.pack("<3i", op, value, 0))
            p40000 = await c.expect(40000)
            rcop, rc, new_value = struct.unpack("<3i", p40000)
            self.assertEqual((rcop, rc, new_value), (op, 1, min(value, MAX_CHAR_LEVEL) if op == 1 else value))
            note = await c.expect(5002)
            self.assertEqual(struct.unpack_from("<i", note, 0)[0], 3)
            self.assertIn(b"GM op=", note)
            p6077 = struct.unpack("<3i", await c.expect(6077))
            self.assertEqual(p6077, (0, acct.current_char().sp, acct.current_char().bp))
            p6011 = await c.expect(6011)
            self.assertEqual(struct.unpack_from("<i", p6011, 35)[0], acct.current_char().level)
            self.assertEqual(struct.unpack_from("<2i", p6011, 51), (acct.current_char().bp, acct.current_char().sp))

    async def test_r14_channels_initial_currency_level_cap_and_uid_floor(self) -> None:
        """H-02/H-11/H-12/H-20/H-23: channel JSON validation, configurable creation currency, caps and UID floor."""
        self.assertEqual(DEFAULT_NEW_CHAR_SP, 0)
        self.assertEqual(MAX_CHANNEL_COUNT, 10)
        valid = [ChannelInfo(channel_id=7, name="R14", max_load=20, min_level=5, max_level=45)]
        self.assertEqual(validate_channels(valid)[0].max_level, MAX_CHAR_LEVEL)
        for bad in (
            [],
            [ChannelInfo(channel_id=1), ChannelInfo(channel_id=1, name="Duplicate")],
            [ChannelInfo(channel_id=1, name="X" * 41)],
            [ChannelInfo(channel_id=1, max_load=0)],
            [ChannelInfo(channel_id=1, min_level=2, max_level=46)],
            [ChannelInfo(channel_id=n + 1, name=f"C{n}") for n in range(MAX_CHANNEL_COUNT + 1)],
        ):
            with self.assertRaises(ValueError):
                validate_channels(bad)

        with tempfile.TemporaryDirectory() as tmp:
            channels_path = Path(tmp) / "channels.json"
            channels_path.write_text(json.dumps({"channels": [{
                "channel_id": 7, "name": "R14", "max_load": 20,
                "min_level": 5, "max_level": MAX_CHAR_LEVEL, "is_open": True,
            }]}), encoding="utf-8")
            loaded = load_channels_json(channels_path)
            self.assertEqual([(c.channel_id, c.name, c.cur_load, c.is_open) for c in loaded], [(7, "R14", 0, 1)])
            with self.assertRaises(ValueError):
                load_channels_json(Path(tmp) / "missing.json")

            db = str(Path(tmp) / "r14.db")
            await self._restart_server(
                db_path=db, channels_json=str(channels_path), auto_create_char=False,
                initial_bp=7654, initial_sp=87,
            )
            self.assertEqual([c.channel_id for c in self.server.live_channels()], [7])
            c = await self.new_client()
            c.send(1003, build_1003("h11_user"))
            p1004 = await c.expect(1004)
            self.assertEqual(struct.unpack_from("<I", p1004, 35)[0], 1)
            self.assertEqual(len(p1004), 77 + 8)
            acct = self.server.accounts["h11_user"]
            self.assertEqual((acct.chars, acct.points, acct.cash), ([], 7654, 87))

            # Win9 creation uses the same configured initial values, not a protocol/schema fallback.
            c.send(8036, self._create8036("H11Hero"))
            self.assertEqual(struct.unpack("<2i", await c.expect(8037)), (2, 1))
            hero = acct.current_char()
            self.assertEqual((hero.bp, hero.sp, acct.points, acct.cash), (7654, 87, 7654, 87))

            # build_6011 @35 and channel level validation agree on the global level cap.
            ch_over = CharSummary(level=MAX_CHAR_LEVEL)
            object.__setattr__(ch_over, "level", MAX_CHAR_LEVEL + 99)
            self.assertEqual(struct.unpack_from("<i", build_6011(ch_over), 35)[0], MAX_CHAR_LEVEL)

            uid_db = str(Path(tmp) / "uid.db")
            store = AccountStore(uid_db)
            store.open()
            try:
                self.assertEqual(store.reserve_uid(floor=1), INITIAL_ACCOUNT_UID)
            finally:
                store.close()



if __name__ == "__main__":
    unittest.main(verbosity=2)
