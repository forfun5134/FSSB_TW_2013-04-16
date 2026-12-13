#!/usr/bin/env python3
"""Loopback end-to-end smoke test for the FreeStyle TW bring-up server.

Run from repo root:
    python3 -m unittest server.test_smoke -v
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import gc
import io
import json
import os
import re
import socket
import sqlite3
import stat
import struct
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from server import storage as storage_mod
from server.catalog import MAX_CHAR_LEVEL as CATALOG_MAX_CHAR_LEVEL
from server.catalog import (
    MAX_SHOP_PRICE_I32,
    MAX_SHOP_SP_PRICE,
    _decode_bml,
    load_catalog,
    load_catalog_with_policy,
)
from server.fs_server import (
    DEFAULT_ROOM_MAPS,
    MAX_SERVER_TIMEOUT_SEC,
    MIN_SERVER_TIMEOUT_SEC,
    AuthAttemptLimiter,
    ChannelInfo,
    FreeStyleServer,
    GameRoom,
    ServerConfig,
    build_arg_parser,
    load_channels_json,
    main,
    normalize_cli_max_c2s_payload,
    normalize_create_char_height_cm,
    validate_channels,
    validate_default_char_template,
    validate_room_maps,
)
from server.p2p_enet import (
    CMD_SEND_FRAGMENT,
    FIXED_CMD_SIZES,
    MAX_DATAGRAM_SIZE,
    MAX_UNESTABLISHED_PER_IP,
    STUN_PROBE_BURST,
    ENetStunProtocol,
    _pack_datagram_header,
    canonical_p2p_ipv4,
)
from server.p2p_relay import P2PRelayManager
from server.protocol import (
    AUTO_NAME_FALLBACK_TEMPLATE,
    CHAR_NAME_SUFFIX_START,
    CHAR_NAME_SUFFIX_STOP,
    CLI_CREATE_CHAR_TEMPLATE,
    CLIENT_VERSION,
    DEFAULT_BAN_REASON,
    DEFAULT_CHAR_HEIGHT_CM,
    DEFAULT_CHAR_NAME,
    DEFAULT_CHAR_POSITION,
    DEFAULT_CHAR_TYPE,
    DEFAULT_GENERIC_CHAR_NAME,
    DEFAULT_ITEMS_FEMALE,
    DEFAULT_ITEMS_MALE,
    DEFAULT_NEW_CHAR_SP,
    DEFAULT_P2P_BW_KBPS,
    DEFAULT_ROOM_TITLE,
    ENCODING,
    MAX_CHANNEL_COUNT,
    MAX_CHAR_HEIGHT_CM,
    MAX_CHAR_LEVEL,
    MAX_CHAR_NAME_BYTES,
    MAX_CHARACTER_SLOTS,
    MAX_CURRENCY_I32,
    MAX_P2P_BW_KBPS,
    MAX_P2P_PEERS,
    MAX_ROOM_NO,
    MIN_CHAR_HEIGHT_CM,
    NET_TYPE_ENET,
    ROOM_TITLE_TEMPLATE,
    ROOT,
    SYSTEM_SPEAKER_NAME,
    CharSummary,
    P2PPeerEndpoint,
    PeerProbeResult,
    RoomSummary,
    StunReport,
    TCPPacketCoder,
    build_5002,
    build_6011,
    build_6011_stub,
    build_6017_add_user,
    build_6017_update_lobby_user,
    build_6033,
    build_6039_user_info,
    build_6077,
    build_6220,
    build_6222,
    build_8002_begin,
    build_8024,
    build_8037_sub0,
    build_8044,
    build_32100,
    build_32102,
    build_32106,
    build_32108,
    build_32110,
    build_32112,
    build_32114,
    compose_p2p,
    cstr,
    decode_plain_header,
    decompose_p2p,
    default_items,
    encode_plain,
    filter_known_items,
    iter_unique_char_name_suffixes,
    known_item_ids,
    pack_room_map_thumbnails,
    parse_4003_room_invite,
    parse_5001,
    parse_5001_with_layout,
    parse_6038_query,
    parse_7072,
    parse_15001_request,
    parse_32101,
    parse_32103,
    parse_32107,
    parse_32109,
    parse_32113,
    parse_32115,
    parse_handshake_11,
    read_cstr,
    truncate_cp950_bytes,
    truncate_cp950_text,
    validate_account_name,
    validate_char_name,
    validate_room_preview_map_id,
)
from server.start_handshake import (
    UNKNOWN_RTT_MS,
    GameStartHandshake,
    HandshakeError,
    StartPhase,
    _Participant,
)
from server.storage import (
    DEFAULT_PBKDF2_ITERS,
    INITIAL_ACCOUNT_UID,
    INITIAL_ITEM_UID,
    MAX_PBKDF2_ITERS,
    MIN_PBKDF2_ITERS,
    PBKDF2_HASH_BYTES,
    PBKDF2_SALT_BYTES,
    AccountIdentityConflictError,
    AccountStore,
    hash_password,
    normalize_pbkdf2_iterations,
    verify_password,
)
from tools.re.unpack_pgfn import iter_entries


class WireClient:
    """Real-socket client speaking the exact handshake + CTCPPacketCoder stream format."""

    def __init__(self):
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.coder: TCPPacketCoder | None = None
        self.skey: int | None = None
        self.ckey: int | None = None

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
        self.skey, self.ckey = skey, ckey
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
            raise AssertionError(
                f"expected S->C {pid}, got {got_pid} ({len(payload)}B: {payload[:64].hex()})"
            )
        return payload

    async def expect_no_packet(self, timeout: float = 0.05) -> None:
        try:
            pid, payload = await asyncio.wait_for(self.recv(), timeout)
        except asyncio.TimeoutError:
            return
        raise AssertionError(f"unexpected S->C {pid} ({len(payload)}B: {payload[:64].hex()})")

    async def collect_until(
        self, stop_pid: int, stop_op: int | None = None
    ) -> list[tuple[int, bytes]]:
        out: list[tuple[int, bytes]] = []
        while True:
            pid, payload = await self.recv()
            out.append((pid, payload))
            if pid == stop_pid and (
                stop_op is None or struct.unpack_from("<i", payload, 0)[0] == stop_op
            ):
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
        self.drop_punch_replies = False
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
        hdr = (
            struct.pack("<I", self.connect_id)
            + struct.pack(">H", pid | (0x8000 if with_time else 0))
            + (struct.pack(">H", 0x1234) if with_time else b"")
        )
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
                # A client ENet connectID is arbitrary LE data and may begin with 0x0A too.
                # Only classify this as raw when it is not a valid response for our peer.
                matching_enet = (
                    len(data) >= 6
                    and self.server_addr == addr
                    and struct.unpack_from("<I", data, 0)[0] == self.connect_id
                )
                if not matching_enet:
                    self._on_raw0a(data[1:], addr)
                    return
            if len(data) < 6:
                raise AssertionError(f"short ENet datagram {len(data)}B")
            cid = struct.unpack_from("<I", data, 0)[0]
            pflags = struct.unpack_from(">H", data, 4)[0]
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
                    assert (in_bw, out_bw) == (0, 0), (in_bw, out_bw)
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
            if self.drop_punch_replies:
                return  # emulate a peer/NAT path that sends no '2' reply during relay re-punch
            seq, tick = struct.unpack_from("<II", payload, 1)
            reply = (
                b"\x32"
                + struct.pack("<II", seq, tick)
                + cstr(self.owner_name, 14)[:14].ljust(15, b"\x00")
            )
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
        out_pid, mtu, win, ch_cnt, in_bw, out_bw, t0, t1, t2 = struct.unpack_from(
            ">HHIIIIIII", data, pos + 4
        )
        cli_cid = struct.unpack_from("<I", data, pos + 36)[0]
        mtu_c = max(576, min(mtu, 4096))
        win_c = max(4096, min(win, 32768))
        body = struct.pack(
            ">BBHHHIIIIIII",
            0x83,
            0xFF,
            1,
            out_pid,
            mtu_c,
            win_c,
            ch_cnt,
            in_bw,
            out_bw,
            t0,
            t1,
            t2,
        )
        assert len(body) == 36
        hdr = struct.pack("<I", cli_cid) + struct.pack(">HH", 0x8000, 0x1234)  # server peerID = 0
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
            0x82,
            0xFF,
            self.out_seq,
            0,
            1400,
            32768,
            2,
            0,
            0,
            5000,
            2,
            2,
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
            0x82,
            0xFF,
            self.out_seq,
            0,
            1400,
            32768,
            2,
            0,
            0,
            5000,
            2,
            2,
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
                raise AssertionError(
                    f"STUN echo mismatch: {self.echoes[-1].hex()} != {expected.hex()}"
                )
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
        self.punch_reports: list[dict[str, tuple[int, int]]] = []
        self.suppress_first_punch: bool = False

    async def open_udp(self) -> None:
        self.close()
        loop = asyncio.get_running_loop()
        _, proto = await loop.create_datagram_endpoint(
            FakeENetStunClient, local_addr=("127.0.0.1", 0)
        )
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
        (got_seq,) = struct.unpack_from("<I", p, 0)
        assert got_seq == seq
        ip = read_cstr(p[4:20])
        (port,) = struct.unpack_from("<H", p, 20)
        await self.open_udp()
        assert self.enet is not None
        await self.enet.run_stun(ip, port, seq)
        lp = self.enet.local_port
        self.send_32103(seq, lp, lp)

    def send_32103(
        self, seq: int, pub_port: int, loc_port: int, *, status: int = 0, err: int = 0
    ) -> None:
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

    async def do_32106_32107(
        self, seq: int, reach: dict[str, tuple[int, int]] | None = None
    ) -> None:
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
                probe = (
                    b"\x31"
                    + struct.pack("<II", seq, 1000)
                    + cstr(self.char_name, 14)[:14].ljust(15, b"\x00")
                )
                targets = {(ep.pub_ip, ep.pub_port)}
                if ep.loc_port:
                    targets.add((ep.loc_ip, ep.loc_port))
                for ip, port in targets:
                    if ip and port:
                        self.enet.send_raw0a(ip, port, probe)
        if reach is None and not suppress:
            for ep in peers:
                await self._punch_once(ep, seq)
        reported_counts: dict[str, tuple[int, int]] = {}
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
            reported_counts[ep.name] = (cnt, rtt)
            entries += (
                cstr(ep.name, 15) + cstr(obs_ip, 16) + struct.pack("<Hii", obs_port, cnt, rtt)
            )
        self.punch_reports.append(reported_counts)
        self.last_peers = peers
        self.wire.send(32107, struct.pack("<Iii", seq, 16, k) + bytes(entries))

    async def _punch_once(self, ep: P2PPeerEndpoint, seq: int) -> None:
        """Keep sending '1' probes until 8 '2' replies arrive on the LAN/observed endpoint."""
        assert self.enet is not None
        addr = (ep.loc_ip, ep.loc_port) if ep.loc_port else (ep.pub_ip, ep.pub_port)
        end = asyncio.get_running_loop().time() + 2.0
        while len(self.enet.punch_replies.get(addr, [])) < 8:
            probe = (
                b"\x31"
                + struct.pack("<II", seq, 1000)
                + cstr(self.char_name, 14)[:14].ljust(15, b"\x00")
            )
            self.enet.send_raw0a(addr[0], addr[1], probe)
            try:
                await self.enet._wait(
                    lambda a=addr: len(self.enet.punch_replies.get(a, [])) >= 8,
                    timeout=0.03,
                )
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
        self,
        seq: int,
        *,
        res: int = 0,
        peers: list[tuple[str, int]] = (),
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

    async def do_32114_32115(
        self, seq: int, *, res: int = 0, real_udp: bool = True
    ) -> tuple[str, int]:
        """Client 32114 -> state 6 real ENet CONNECT on the SAME UDP socket -> 32115{seq,res}."""
        p = await self._expect_skipping_32110(32114)
        assert len(p) == 22
        (got_seq,) = struct.unpack_from("<I", p, 0)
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
    p: bytearray,
    account: str,
    password: str = "pw",
    version: bytes = CLIENT_VERSION,
    char_name: str = "",
    ticket37: bytes = b"",
) -> None:
    """Shared first 205B of 1003/1023 (sub_7117B0 L386118..386126)."""
    p[0:41] = cstr(account, 41)
    struct.pack_into("<I", p, 41, 1)
    p[70:85] = cstr(char_name, 15)  # mgr+4057 selected character name
    p[85:118] = cstr(password, 33)  # mgr+1457 password
    p[151:188] = cstr(ticket37, 37)  # mgr+1527 (echo of S->C 1004 trailing 37B)
    p[188:204] = version.ljust(16, b"\x00")[:16]


def build_1003(
    account: str,
    password: str = "pw",
    version: bytes = CLIENT_VERSION,
    char_name: str = "",
    ticket37: bytes = b"",
    session_token: bytes | str = b"",
) -> bytes:
    """sub_5F5330 (0x005F5330, L261502) / sub_7117B0: 246B layout."""
    p = bytearray(246)
    _fill_login_205(p, account, password, version, char_name, ticket37)
    p[205:221] = cstr("127.0.0.1", 16)
    p[225:246] = cstr(session_token, 21)  # mgr+5602 (echo of S->C 1004 @4..24)
    return bytes(p)


def build_1023(
    account: str,
    password: str = "pw",
    version: bytes = CLIENT_VERSION,
    char_name: str = "",
    ticket37: bytes = b"",
    session_token: bytes | str = b"",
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
    return p[4:25], p[off : off + 37]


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

    async def wait_for_match_settlement(self, room: GameRoom) -> None:
        task = room.collect_task
        if task is not None:
            await task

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

    async def channel_to_redirect(
        self, c: WireClient, account: str, ch_id: int = 1
    ) -> tuple[str, int]:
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
        self.assertEqual(acct_lv, max(ch.level for ch in self.server.accounts[account].chars))
        # Real client chains 6099{-1} then 6099{0..} until char_cnt slots are loaded.
        expected_names = [ch.name for ch in self.server.accounts[account].chars]
        for i in range(char_cnt):
            req_slot = i - 1  # -1 -> slot 0, 0 -> slot 1, 1 -> slot 2 (sub_61E880 L280488)
            c.send(6099, struct.pack("<i", req_slot))
            p = await c.expect(6100)
            res, slot0, st0, st1 = struct.unpack_from("<iiii", p, 0)
            self.assertEqual((res, slot0, st0, st1), (0, req_slot, 1, 1))
            self.assertEqual(read_cstr(p[16:31]), expected_names[i])
            (item_cnt,) = struct.unpack_from("<i", p, 71)
            self.assertEqual(len(p), 83 + 4 * item_cnt)
            self.assertGreaterEqual(item_cnt, 4)  # starter hair/top/bottom/shoes
            char_type = struct.unpack_from("<i", p, 47)[0]
            self.assertIn(char_type, range(1, 6))

        # button_multiplay: optional 8740 is exactly 0B and has no reply. A malformed body is
        # ignored without changing the channel-select flow; the valid empty ping remains a no-op.
        online = self.server.online[account]
        account_state_before = self.server.accounts[account].snapshot()
        connection_state_before = (
            online.stage,
            online.room,
            online.channel_id,
            online.room_list_new_tab,
            online.new_tab_wait_only,
            online.new_tab_kind,
            online._in_lobby_presence,
        )
        with self.assertLogs("fs_server", level="WARNING") as malformed_logs:
            c.send(8740, b"unexpected")
            await c.expect_no_packet()
        self.assertTrue(
            any(
                "malformed 8740 length=10 (expected 0B); ignored" in line
                for line in malformed_logs.output
            )
        )
        self.assertEqual(self.server.accounts[account].snapshot(), account_state_before)
        self.assertEqual(
            (
                online.stage,
                online.room,
                online.channel_id,
                online.room_list_new_tab,
                online.new_tab_wait_only,
                online.new_tab_kind,
                online._in_lobby_presence,
            ),
            connection_state_before,
        )
        c.send(8740, b"")
        await c.expect_no_packet()
        self.assertEqual(self.server.accounts[account].snapshot(), account_state_before)
        self.assertEqual(
            (
                online.stage,
                online.room,
                online.channel_id,
                online.room_list_new_tab,
                online.new_tab_wait_only,
                online.new_tab_kind,
                online._in_lobby_presence,
            ),
            connection_state_before,
        )
        # ChannelList OnShow follows with the real 6008 -> 6007 request.
        c.send(6008, struct.pack("<i", 0))
        p = await c.expect(6007)
        tab, nch = struct.unpack_from("<iI", p, 0)
        self.assertEqual(tab, 0)
        self.assertEqual(nch, 3)
        self.assertEqual(len(p), 8 + 78 * nch)
        entry_off = next(
            8 + 78 * i for i in range(nch) if struct.unpack_from("<i", p, 8 + 78 * i)[0] == ch_id
        )
        max_load = struct.unpack_from("<i", p, entry_off + 49)[0]
        is_open = p[entry_off + 63]
        self.assertGreater(max_load, 0)
        self.assertNotEqual(is_open, 0)

        # Select channel: 15401{account[41]} -> 15402{1} -> 6010{ch_id, 17B tail} -> 6009 (39B)
        c.send(15401, cstr(account, 41))
        p = await c.expect(15402)
        self.assertEqual(struct.unpack("<i", p), (1,))
        c.send(6010, struct.pack("<i", ch_id) + b"\x00" * 17)
        p = await c.expect(6009)
        self.assertEqual(len(p), 39)
        (res,) = struct.unpack_from("<i", p, 0)
        self.assertEqual(res, 0)
        ip = read_cstr(p[19:35])
        (port,) = struct.unpack_from("<I", p, 35)
        return ip, port

    async def enter_lobby(
        self, account: str, port: int | None = None, char_name: str | None = None
    ) -> WireClient:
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

        # The target-client sender is statically 0B. Locally drop malformed bodies without an ACK.
        with self.assertLogs("fs_server", level="DEBUG") as malformed_heartbeat_logs:
            for malformed_heartbeat in (b"\x00", b"\x00" * 4):
                c.send(20000, malformed_heartbeat)
                await c.expect_no_packet()
        for malformed_len in (1, 4):
            self.assertTrue(
                any(
                    f"malformed 20000 heartbeat length={malformed_len} "
                    f"(expected 0B); ignored" in line
                    for line in malformed_heartbeat_logs.output
                )
            )

        # Empty heartbeat before login still receives its empty ACK.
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
        self.assertEqual((flag1, flag2), (0, 0))
        self.assertEqual(cnt, 3)
        token21, ticket37 = parse_1004_credentials(p)
        self.assertEqual(
            read_cstr(token21),
            self.server.accounts["smoke_acct"].session_token.decode(),
        )
        self.assertNotEqual(read_cstr(token21), "smoke_acct")  # @4 is session token, NOT account
        self.assertEqual(read_cstr(ticket37), self.server.accounts["smoke_acct"].ticket.decode())

        # Static client sender is 6006{i32 0}; malformed length/value requests stay log-only.
        account_before_6006 = self.server.accounts["smoke_acct"].snapshot()
        connection_6006 = self.server.online["smoke_acct"]
        stage_before_6006 = connection_6006.stage
        with self.assertLogs("fs_server", level="WARNING") as short_6006_logs:
            c.send(6006, b"\x00")
            await c.expect_no_packet()
        self.assertTrue(
            any("malformed 6006 shape length=1" in line for line in short_6006_logs.output)
        )
        self.assertEqual(self.server.accounts["smoke_acct"].snapshot(), account_before_6006)
        self.assertEqual(connection_6006.stage, stage_before_6006)
        with self.assertLogs("fs_server", level="WARNING") as value_6006_logs:
            c.send(6006, struct.pack("<i", 1))
            await c.expect_no_packet()
        self.assertTrue(
            any("malformed 6006 shape length=4" in line for line in value_6006_logs.output)
        )
        self.assertEqual(self.server.accounts["smoke_acct"].snapshot(), account_before_6006)
        self.assertEqual(connection_6006.stage, stage_before_6006)
        c.send(6006, struct.pack("<i", 0))
        await c.expect_no_packet()
        self.assertEqual(self.server.online["smoke_acct"].stage, "channel_select")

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
        (item_cnt,) = struct.unpack_from("<i", p, 65)
        self.assertEqual(len(p), 150 + 4 * item_cnt)
        self.assertGreaterEqual(item_cnt, 4)
        char_type, height = (
            struct.unpack_from("<ii", p, 53)[0],
            struct.unpack_from("<i", p, 61)[0],
        )
        (k12,) = struct.unpack_from("<i", p, 126 + 4 * item_cnt)
        (k248,) = struct.unpack_from("<i", p, 142 + 4 * item_cnt)
        self.assertIn(char_type, range(1, 6))
        self.assertGreater(height, 0)
        self.assertLessEqual(k12, 0)
        self.assertLessEqual(k248, 0)

        # 3407 has no trusted checksum manifest: log its client value as unverified, never as a pass.
        with self.assertLogs("fs_server", level="INFO") as md5_logs:
            lobby.send(3407, struct.pack("<I", 1))
            await lobby.expect_no_packet()
        self.assertTrue(any("verification not implemented" in line for line in md5_logs.output))
        self.assertFalse(any("check passed" in line for line in md5_logs.output))

        # Table B: 7415{-1} is a Lobby OnInit query logged locally, with no S2C ACK.
        lobby.send(7415, struct.pack("<i", -1))
        await lobby.expect_no_packet()
        self.assertEqual(self.server.online["smoke_acct"].stage, "lobby")

        # Malformed heartbeat stays silent and state-free after account binding too.
        heartbeat_connection = self.server.online["smoke_acct"]
        account_before_bad_heartbeat = self.server.accounts["smoke_acct"].snapshot()
        stage_before_bad_heartbeat = heartbeat_connection.stage
        with self.assertLogs("fs_server", level="DEBUG") as lobby_heartbeat_logs:
            lobby.send(20000, b"\x00")
            await lobby.expect_no_packet()
        self.assertTrue(
            any(
                "malformed 20000 heartbeat length=1 (expected 0B); ignored" in line
                for line in lobby_heartbeat_logs.output
            )
        )
        self.assertEqual(
            self.server.accounts["smoke_acct"].snapshot(), account_before_bad_heartbeat
        )
        self.assertEqual(heartbeat_connection.stage, stage_before_bad_heartbeat)

        # Empty heartbeat in Lobby still gets an ACK and keeps codec state synchronized.
        for _ in range(25):
            lobby.send(20000, b"")
            self.assertEqual(await lobby.expect(20001), b"")

        # Static client sender is 6016{u32 0}; malformed requests must not trigger the roster push.
        with self.assertLogs("fs_server", level="WARNING") as short_6016_logs:
            lobby.send(6016, b"")
            await lobby.expect_no_packet()
        self.assertTrue(
            any("malformed 6016 shape length=0" in line for line in short_6016_logs.output)
        )
        with self.assertLogs("fs_server", level="WARNING") as value_6016_logs:
            lobby.send(6016, struct.pack("<I", 1))
            await lobby.expect_no_packet()
        self.assertTrue(
            any("malformed 6016 shape length=4" in line for line in value_6016_logs.output)
        )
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
        (res,) = struct.unpack_from("<i", p, 0)
        ip = read_cstr(p[4:20])
        (port,) = struct.unpack_from("<I", p, 20)
        self.assertEqual((res, ip, port), (0, "127.0.0.1", self.cfg.port))

        # Hop to Slot C -> client sends 6385
        lobby = await self.do_switch(c, ip, port)
        lobby.send(6385, b"")
        await lobby.expect(1024)
        await lobby.expect(6017)

        # Leave lobby back to Slot A: 6121->6122->6081->6082, then client sends 1023
        back = await self.do_switch(lobby, ip, port)
        back.send(
            1023,
            build_1023(
                "chan_acct",
                char_name="TestPlayer",
                ticket37=ticket37,
                session_token=token21,
            ),
        )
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

    async def test_6008_6010_exact_static_request_shapes(self) -> None:
        c = await self.new_client()
        c.send(1003, build_1003("shape_guard_acct"))
        self.assertEqual(struct.unpack_from("<i", await c.expect(1004), 0)[0], 0)
        acct = self.server.accounts["shape_guard_acct"]
        online = self.server.online["shape_guard_acct"]

        def connection_state() -> tuple[object, ...]:
            return (
                online.stage,
                online.channel_id,
                online.room,
                online._close_after_flush,
                online._in_lobby_presence,
            )

        account_before = acct.snapshot()
        connection_before = connection_state()
        malformed_6008 = (b"", b"\x00" * 3, struct.pack("<i", 0) + b"\x00")
        with self.assertLogs("fs_server", level="WARNING") as logs_6008:
            for payload in malformed_6008:
                c.send(6008, payload)
                await c.expect_no_packet()
        for expected_length in (0, 3, 5):
            self.assertTrue(
                any(
                    f"malformed 6008 shape length={expected_length} "
                    "(expected 4B i32 tab); ignored" in line
                    for line in logs_6008.output
                )
            )
        self.assertEqual(acct.snapshot(), account_before)
        self.assertEqual(connection_state(), connection_before)

        c.send(6008, struct.pack("<i", 0))
        channels = await c.expect(6007)
        tab, channel_count = struct.unpack_from("<iI", channels, 0)
        self.assertEqual(tab, 0)
        self.assertEqual(channel_count, len(self.server.channels))
        self.assertEqual(len(channels), 8 + 78 * channel_count)

        valid_6010 = struct.pack("<i", 99) + b"\xa5" * 17
        malformed_6010 = (b"", struct.pack("<i", 99), valid_6010[:-1], valid_6010 + b"\x00")
        account_before = acct.snapshot()
        connection_before = connection_state()
        with self.assertLogs("fs_server", level="WARNING") as logs_6010:
            for payload in malformed_6010:
                c.send(6010, payload)
                await c.expect_no_packet()
        for expected_length in (0, 4, 20, 22):
            self.assertTrue(
                any(
                    f"malformed 6010 shape length={expected_length} (expected 21B); ignored" in line
                    for line in logs_6010.output
                )
            )
        self.assertEqual(acct.snapshot(), account_before)
        self.assertEqual(connection_state(), connection_before)

        # Exact-size 6010 remains accepted even with an opaque, nonzero 17B tail.
        c.send(6010, valid_6010)
        error = await c.expect(6009)
        self.assertEqual(len(error), 39)
        self.assertEqual(struct.unpack_from("<i", error, 0), (-2,))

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

        # A bound-session 1031 is not the verified Slot C flow and must never create a character.
        req1031 = bytearray(172)
        req1031[70:85] = cstr("Second", 15)
        ok.send(1031, bytes(req1031))
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(ok.recv(), timeout=0.1)
        self.assertEqual([c.name for c in self.server.accounts["err_acct"].chars], ["TestPlayer"])

        # Real M-16 Win9 sub=2 create path; duplicate names and invalid names use 8037, not 1032.
        ok.send(8036, self._create8036("Second"))
        self.assertEqual(struct.unpack("<2i", await ok.expect(8037)), (2, 1))
        self.assertEqual(
            [c.name for c in self.server.accounts["err_acct"].chars],
            ["TestPlayer", "Second"],
        )
        ok.send(8036, self._create8036("Second"))
        self.assertEqual(struct.unpack("<2i", await ok.expect(8037)), (2, -1))
        for bad_name, rc in (("System", -4), ("abc", -3), ("has/slash", -5)):
            ok.send(8036, self._create8036(bad_name))
            self.assertEqual(struct.unpack("<2i", await ok.expect(8037)), (2, rc), bad_name)
        # char[15] permits 15 non-NUL bytes on the wire, but valid names are <=14B.
        overlong_raw = "測試籃球帳號名A".encode("cp950")
        self.assertEqual(len(overlong_raw), 15)
        ok.send(8036, self._create8036_raw_name(overlong_raw))
        self.assertEqual(struct.unpack("<2i", await ok.expect(8037)), (2, -3))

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
        # 5001 has more than the common 5E8D70 layout. Tournament's 8A8EC0 wrapper
        # counts the terminating NUL in its length field, while 69C790 emits an 8B
        # control report for types 6/13. Keep both source-backed forms parseable without
        # inferring that the server implements their tournament/game semantics.
        generic = struct.pack("<iI", 9, 4) + b"chat\x00"
        self.assertEqual(parse_5001(generic), (9, "", "chat"))
        self.assertEqual(parse_5001_with_layout(generic), (9, "", "chat", "text"))
        whisper_text = b"hi"
        whisper = (
            struct.pack("<i", 3)
            + cstr("Target", 15)
            + struct.pack("<I", len(whisper_text))
            + whisper_text
            + b"\x00"
        )
        self.assertEqual(parse_5001(whisper), (3, "Target", "hi"))
        for chat_type in (4, 7, 12):
            with self.subTest(tournament_type=chat_type):
                text = b"cup"
                counted_nul = struct.pack("<iI", chat_type, len(text) + 1) + text + b"\x00"
                self.assertEqual(parse_5001(counted_nul), (chat_type, "", "cup"))
                self.assertEqual(
                    parse_5001_with_layout(counted_nul),
                    (chat_type, "", "cup", "tournament"),
                )
        for chat_type in (6, 13):
            control = struct.pack("<ii", chat_type, 123)
            self.assertEqual(parse_5001(control), (chat_type, "", ""))
            self.assertEqual(parse_5001_with_layout(control), (chat_type, "", "", "control"))
        malformed_5001 = (
            b"",
            struct.pack("<iI", 0, 1) + b"x",  # missing terminator
            struct.pack("<iI", 0, 1) + b"x\x00extra",  # bytes beyond declared text
            struct.pack("<iI", 0, 3) + b"x\x00y\x00",  # embedded terminator
            struct.pack("<iI", 7, 4) + b"abc\x00extra",  # tournament count mismatch
            struct.pack("<iI", 0, 1025),  # bounded text length
        )
        for malformed in malformed_5001:
            with self.subTest(malformed=malformed):
                with self.assertRaises(ValueError):
                    parse_5001(malformed)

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
        self.assertEqual(
            self.server.get_or_create_account("carol", "127.0.0.1").chars[0].name,
            "TestPlayer2",
        )

        # Tournament chat type 12 collides with the Lobby GroupBattle-recruit type, but its
        # NUL-inclusive layout is a separate sender variant and must not become lobby chat.
        tournament_recruit = b"TOURNAMENT_RECRUIT_SENTINEL"
        a.send(
            5001,
            struct.pack("<iI", 12, len(tournament_recruit) + 1) + tournament_recruit + b"\x00",
        )
        for c in (a, b):
            await c.expect_no_packet()

        # Lobby chat is delivered unchanged, but user-authored message bodies stay out of INFO logs.
        msg = b"LOBBY_CHAT_PRIVACY_SENTINEL"
        with self.assertLogs("fs_server", level="INFO") as chat_logs:
            a.send(5001, struct.pack("<iI", 0, len(msg)) + msg + b"\x00")
            for c in (a, b):
                p = await c.expect(5002)
                ctype, is_gm = struct.unpack_from("<iB", p, 0)
                self.assertEqual((ctype, is_gm), (0, 0))
                self.assertEqual(read_cstr(p[5:20]), "TestPlayer")
                (mlen,) = struct.unpack_from("<I", p, 20)
                self.assertEqual(p[24 : 24 + mlen], msg)
        captured_chat_logs = "\n".join(chat_logs.output)
        self.assertNotIn(msg.decode("ascii"), captured_chat_logs)
        self.assertIn(f"message_chars={len(msg)}", captured_chat_logs)

        # Whisper (chat_type=3 carries char[15] target); neither the online nor offline path logs text.
        w = b"WHISPER_PRIVACY_SENTINEL"
        with self.assertLogs("fs_server", level="INFO") as whisper_logs:
            b.send(
                5001,
                struct.pack("<i", 3)
                + cstr("TestPlayer", 15)
                + struct.pack("<I", len(w))
                + w
                + b"\x00",
            )
            for c in (a, b):
                p = await c.expect(5002)
                self.assertEqual(struct.unpack_from("<iB", p, 0), (3, 0))
                self.assertEqual(read_cstr(p[5:20]), "BobChar")
                self.assertEqual(p[24 : 24 + len(w) + 1], w + b"\x00")
        captured_whisper_logs = "\n".join(whisper_logs.output)
        self.assertNotIn(w.decode("ascii"), captured_whisper_logs)
        self.assertIn(f"message_chars={len(w)}", captured_whisper_logs)

        offline_msg = b"OFFLINE_WHISPER_PRIVACY_SENTINEL"
        with self.assertLogs("fs_server", level="INFO") as offline_whisper_logs:
            a.send(
                5001,
                struct.pack("<i", 3)
                + cstr("NotOnline", 15)
                + struct.pack("<I", len(offline_msg))
                + offline_msg
                + b"\x00",
            )
            await a.expect(5002)
        captured_offline_logs = "\n".join(offline_whisper_logs.output)
        self.assertNotIn(offline_msg.decode("ascii"), captured_offline_logs)
        self.assertIn(f"message_chars={len(offline_msg)}", captured_offline_logs)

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
        team, chief, ready = (
            struct.unpack_from("<i", adds[0], 4)[0],
            struct.unpack_from("<i", adds[0], 23)[0],
            struct.unpack_from("<i", adds[0], 27)[0],
        )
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
        self.assertEqual(struct.unpack_from("<i", bob_add, 4)[0], 1)  # away team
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
        # The Tournament sender also uses numeric type 4 but counts its terminator in @4.
        # It is not proven to be Room team chat, so do not leak it to same-team recipients.
        tournament_team = b"tournament"
        b.send(
            5001,
            struct.pack("<iI", 4, len(tournament_team) + 1) + tournament_team + b"\x00",
        )
        for c in (a, b):
            await c.expect_no_packet()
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
        # Server-policy test only: require_ready defaults to False, so a non-ready Bob does not
        # block balanced 1v1; with require_ready=True it blocks. This does not assume any stock
        # clientoption.opt contents or establish a client's effective m_Readybutton value.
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
        self.assertEqual(
            [struct.unpack_from("<i", pl, 0)[0] for pid, pl in frames[2:]], [0, 1, 1, 4]
        )
        self.assertEqual(
            {
                read_cstr(pl[8:23])
                for pid, pl in frames[2:]
                if struct.unpack_from("<i", pl, 0)[0] == 1
            },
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
        self.assertEqual(
            (
                len(p),
                struct.unpack_from("<i", p, 0)[0],
                struct.unpack_from("<i", p, 23)[0],
            ),
            (43, 2, 1),
        )  # then chief handover op=2 (no duplicate op=3)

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
        rooms_p1 = [
            struct.unpack_from("<i", pl, 4)[0]
            for pid, pl in frames
            if pid == 8002 and len(pl) == 101
        ]
        self.assertEqual(rooms_p1, list(range(1, 11)))
        # Next page: last room_no (10) + 1 = 11, dir=1 -> [11, 12]
        a.send(8001, struct.pack("<iii", 1, 11, 1))
        frames = await a.collect_until(6017, stop_op=4)
        rooms_p2 = [
            struct.unpack_from("<i", pl, 4)[0]
            for pid, pl in frames
            if pid == 8002 and len(pl) == 101
        ]
        self.assertEqual(rooms_p2, [11, 12])
        # Prev page: first room_no (11) - 1 = 10, dir=-1 -> [1..10]
        a.send(8001, struct.pack("<iii", 1, 10, -1))
        frames = await a.collect_until(6017, stop_op=4)
        rooms_back = [
            struct.unpack_from("<i", pl, 4)[0]
            for pid, pl in frames
            if pid == 8002 and len(pl) == 101
        ]
        self.assertEqual(rooms_back, list(range(1, 11)))

        # 8082 is a gated detail query, not a list filter: the static sender is 4B and the
        # server locally preserves a separate exact-12B echo shape without calling it stock
        # wire evidence. 8080 -> 8081 is a 4B echo; neither query may reorder room-list pages.
        a.send(8082, struct.pack("<i", 7))
        self.assertEqual(struct.unpack("<iii", await a.expect(8083)), (7, 0, 0))
        a.send(8082, struct.pack("<iii", 7, 8, 9))
        self.assertEqual(struct.unpack("<iii", await a.expect(8083)), (7, 8, 9))
        for malformed_8082 in (b"", b"\x00", b"\x00" * 5, b"\x00" * 8, b"\x00" * 13):
            a.send(8082, malformed_8082)
            await a.expect_no_packet()
        self.server.rooms[2].playing = True
        a.send(8080, struct.pack("<i", 1))
        self.assertEqual(struct.unpack("<i", await a.expect(8081)), (1,))
        for malformed_8080 in (b"", b"\x00", b"\x00" * 5):
            a.send(8080, malformed_8080)
            await a.expect_no_packet()
        a.send(8001, struct.pack("<iii", 1, 0, 1))
        frames = await a.collect_until(6017, stop_op=4)
        s_p1 = [
            struct.unpack_from("<i", pl, 4)[0]
            for pid, pl in frames
            if pid == 8002 and len(pl) == 101
        ]
        self.assertEqual(s_p1, list(range(1, 11)))
        a.send(
            8001, struct.pack("<iii", 1, 11, 1)
        )  # room-list cursor order stays room_no ascending
        frames = await a.collect_until(6017, stop_op=4)
        s_p2 = [
            struct.unpack_from("<i", pl, 4)[0]
            for pid, pl in frames
            if pid == 8002 and len(pl) == 101
        ]
        self.assertEqual(s_p2, [11, 12])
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

        # The source-audited C2S request is exactly 0B. A malformed non-empty frame must be
        # rejected before it can prune or consume Alice's pending redirect.
        malformed = await self.new_client()
        malformed.send(6385, b"\x00")
        self.assertEqual(struct.unpack("<i", await malformed.expect(1024)), (-1,))
        self.assertEqual([red.account for red in self.server.redirects["127.0.0.1"]], ["alice"])

        # D-18: a remote 0B 6385 must not claim even one pending account by default.
        # Operators can explicitly accept that compatibility risk with --allow-insecure-reauth.
        self.cfg.allow_insecure_reauth = False
        with patch("server.fs_server.ClientConnection._is_loopback", return_value=False):
            remote_default = await self.new_client()
            remote_default.send(6385, b"")
            self.assertEqual(struct.unpack("<i", await remote_default.expect(1024)), (-1,))
        self.assertEqual([red.account for red in self.server.redirects["127.0.0.1"]], ["alice"])

        cb = await self.new_client()
        cb.send(1003, build_1003("bob"))
        tok_b, tkt_b = parse_1004_credentials(await cb.expect(1004))
        # Seed Bob's second character through the real M-16 Win9 create path, then verify 1023 @70 selection sync.
        cb.send(8036, self._create8036("BobAlt"))
        self.assertEqual(struct.unpack("<2i", await cb.expect(8037)), (2, 1))
        self.server.accounts["bob"].selected_char = 0
        ipb, portb = await self.channel_to_redirect(cb, "bob")
        self.assertEqual(len(self.server.redirects["127.0.0.1"]), 2)

        # D-18: 0B 6385 cannot identify a caller when different accounts are pending on
        # the same IP. Simulate a non-loopback policy context over the loopback TCP harness;
        # the real per-IP redirect queue and on_6385 dispatch still run unchanged.
        with patch("server.fs_server.ClientConnection._is_loopback", return_value=False):
            ambiguous = await self.new_client()
            ambiguous.send(6385, b"")
            self.assertEqual(struct.unpack("<i", await ambiguous.expect(1024)), (-1,))
        self.assertEqual(
            [(red.account, red.channel_id) for red in self.server.redirects["127.0.0.1"]],
            [("alice", 1), ("bob", 1)],
        )  # fail closed before pop_redirect; neither account is silently claimed

        # The compatibility opt-in still must not turn an ambiguous same-NAT queue into FIFO auth.
        self.server.cfg.allow_insecure_reauth = True
        with patch("server.fs_server.ClientConnection._is_loopback", return_value=False):
            ambiguous_optin = await self.new_client()
            ambiguous_optin.send(6385, b"")
            self.assertEqual(struct.unpack("<i", await ambiguous_optin.expect(1024)), (-1,))
        self.server.cfg.allow_insecure_reauth = False
        self.assertEqual(len(self.server.redirects["127.0.0.1"]), 2)

        # Forged/stale token on 1023 must be rejected (-1) even from loopback.
        evil = await self.new_client()
        evil.send(1023, build_1023("alice", ticket37=b"X" * 36, session_token=b"F" * 20))
        self.assertEqual(struct.unpack("<i", await evil.expect(1004)), (-1,))
        self.assertEqual(len(self.server.redirects["127.0.0.1"]), 2)  # did not consume queue

        # Loopback keeps the stock-client 0B path compatible: even with two distinct pending
        # accounts, the local client may claim the latest redirect. Check with the option off.
        self.cfg.allow_insecure_reauth = False
        loopback_multi_default = await self.new_client()
        loopback_multi_default.send(6385, b"")
        self.assertEqual(struct.unpack("<i", await loopback_multi_default.expect(1024)), (0,))
        await self.await_lobby_self(loopback_multi_default, "bob")
        self.assertEqual([red.account for red in self.server.redirects["127.0.0.1"]], ["alice"])

        # Re-arm Bob while Alice is still pending; loopback behavior remains unchanged with the
        # compatibility option enabled as well. This also exercises a second multi-account queue.
        lb = await self.do_switch(loopback_multi_default, ipb, portb)
        self.server.cfg.allow_insecure_reauth = True
        lb.send(6385, b"")
        self.assertEqual(struct.unpack("<i", await lb.expect(1024)), (0,))
        await self.await_lobby_self(lb, "bob")
        self.server.cfg.allow_insecure_reauth = False
        self.assertEqual([red.account for red in self.server.redirects["127.0.0.1"]], ["alice"])

        # Alice reconnects FIRST (not the most recent redirect!) using m_Hsserverinterlock=1's
        # 1003-to-Slot-B path (sub_620760 L281339) -> must bind ALICE, not Bob, and enter Lobby.
        la = await self.do_switch(ca, ipa, porta)
        la.send(1003, build_1003("alice", ticket37=tkt_a, session_token=tok_a))
        self.assertEqual(struct.unpack("<i", await la.expect(1024)), (0,))
        self.assertEqual(
            self.server.online["alice"].peer_port,
            la.writer.get_extra_info("sockname")[1],
        )
        await self.await_lobby_self(la, "alice")
        # Bob is already in Lobby, so consume Alice's join broadcast before switching him back.
        self.assertEqual(read_cstr((await lb.expect(6017))[8:23]), "TestPlayer")

        # Bob leaves back to Slot A (6121 -> 6081 arms a fresh Slot A PendingRedirect carrying
        # tkt_b/tok_b), then reconnects via 1023 carrying @70="BobAlt" -> selected_char syncs.
        back_b = await self.do_switch(lb, ipb, portb)
        back_b.send(
            1023,
            build_1023("bob", char_name="BobAlt", ticket37=tkt_b, session_token=tok_b),
        )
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

        # Explicit compatibility opt-in permits a remote-looking 6385 only with one pending account.
        remote_seed = await self.new_client()
        remote_seed.send(1003, build_1003("remote6385"))
        self.assertEqual(struct.unpack_from("<i", await remote_seed.expect(1004), 0)[0], 0)
        remote_ip, remote_port = await self.channel_to_redirect(remote_seed, "remote6385")
        remote_lobby = await self.do_switch(remote_seed, remote_ip, remote_port)
        self.server.cfg.allow_insecure_reauth = True
        with patch("server.fs_server.ClientConnection._is_loopback", return_value=False):
            remote_lobby.send(6385, b"")
            self.assertEqual(struct.unpack("<i", await remote_lobby.expect(1024)), (0,))
        self.server.cfg.allow_insecure_reauth = False
        await self.await_lobby_self(remote_lobby, "remote6385")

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
        self.assertEqual(
            struct.unpack_from(
                "<ii", await self.expect_lobby_8002(b, entering_char="AliceChar"), 0
            ),
            (1, rno),
        )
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
        # 7064/7065 are client-side Game/P2P status reports with no S2C reply. All six
        # sub_A31450 callsites are accounted for: reason 0 on two P2P event-type-4 paths;
        # reason 1 on four local wait-timer paths (30s or conditional 30/60s thresholds).
        # Malformed fixed lengths are ignored without changing authoritative room state.
        a.send(7064, struct.pack("<i", 0))
        a.send(7065, struct.pack("<iI", 0, 750))
        a.send(7065, struct.pack("<iI", 1, 30_001))
        a.send(7064, b"\x00" * 3)
        a.send(7065, b"\x00" * 9)
        await asyncio.sleep(0.03)
        self.assertTrue(room.playing)
        await a.expect_no_packet()
        await b.expect_no_packet()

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
        await self.wait_for_match_settlement(room)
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
        self.assertIn(
            rno,
            [
                struct.unpack_from("<i", pl, 4)[0]
                for pid, pl in frames_b
                if pid == 8002 and len(pl) == 101
            ],
        )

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
        self.assertEqual(
            struct.unpack_from(
                "<ii", await self.expect_lobby_8002(b, entering_char="TestPlayer"), 0
            ),
            (1, rno),
        )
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

        # All source-derived 6031 send records are exactly 4B (three templates).
        # The local refresh does not depend on a specific i32 value, but malformed lengths drop.
        a.send(6031, struct.pack("<i", 1))
        await a.expect(8024)
        await a.expect(6041)
        await a.expect(6033)
        await b.expect_no_packet()
        for malformed_6031 in (b"", b"\x01\x00\x00", struct.pack("<ii", 1, 0)):
            a.send(6031, malformed_6031)
            await a.expect_no_packet()
            await b.expect_no_packet()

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

        # Exercise the server's private default policy end-to-end (not an official pool claim).
        self.assertEqual(DEFAULT_ROOM_MAPS, tuple(range(1, 9)) + tuple(range(10, 18)))
        for expected_map_id in DEFAULT_ROOM_MAPS[1:] + DEFAULT_ROOM_MAPS[:1]:
            a.send(6040, struct.pack("<i", 1))
            for cl in (a, b):
                self.assertEqual(struct.unpack("<i", await cl.expect(6041)), (expected_map_id,))

        # --room-maps is an operator-owned cycle, not a claim about the official map pool.
        self.server.cfg.room_maps = (17, 23, 5)
        room = self.server.rooms[rno]
        room.map_id = 17
        for direction, expected_map_id in ((1, 23), (-1, 17), (-1, 5), (1, 17)):
            a.send(6040, struct.pack("<i", direction))
            for cl in (a, b):
                self.assertEqual(struct.unpack("<i", await cl.expect(6041)), (expected_map_id,))

        # A configured cycle may exclude --map-id: right starts at its first entry,
        # left starts at its last entry, and a later step returns to the cycle normally.
        for direction, initial_map_id, expected_map_id in (
            (1, 1, 17),
            (-1, 1, 5),
            (1, 5, 17),
        ):
            room.map_id = initial_map_id
            a.send(6040, struct.pack("<i", direction))
            for cl in (a, b):
                self.assertEqual(struct.unpack("<i", await cl.expect(6041)), (expected_map_id,))

        # The only statically traced callbacks send exactly -1/+1 as one i32. Reject extra
        # bytes and out-of-domain directions rather than silently treating them as a step.
        room.map_id = 17
        for malformed_6040 in (
            struct.pack("<ii", 1, 23),
            struct.pack("<i", 2),
            struct.pack("<i", -2),
        ):
            a.send(6040, malformed_6040)
            for cl in (a, b):
                await cl.expect_no_packet()
            self.assertEqual(room.map_id, 17)
        # A four-byte zero direction is a valid no-op, not a right-step fallback.
        a.send(6040, struct.pack("<i", 0))
        for cl in (a, b):
            await cl.expect_no_packet()
        self.assertEqual(room.map_id, 17)

        # The sole source-reviewed 6173/6175 sender templates are exactly 33B char[33].
        room_title_before_malformed = room.title
        for malformed_title in (b"A" * 32, b"A" * 34):
            for pid in (6173, 6175):
                a.send(pid, malformed_title)
                await a.expect_no_packet()
                await b.expect_no_packet()
            self.assertEqual(room.title, room_title_before_malformed)

        # Chief Alice: 6173 title -> both get 6176 (33B), while user-authored titles stay out of logs.
        room_title = "ROOM_TITLE_PRIVACY_SENTINEL"
        with self.assertLogs("fs_server", level="INFO") as title_logs:
            a.send(6173, cstr(room_title, 33))
            for cl in (a, b):
                self.assertEqual(read_cstr(await cl.expect(6176)), room_title)
        captured_title_logs = "\n".join(title_logs.output)
        self.assertNotIn(room_title, captured_title_logs)
        self.assertIn(f"title_chars={len(room_title)}", captured_title_logs)

        team_title = "TEAM_TITLE_PRIVACY_SENTINEL"
        with self.assertLogs("fs_server", level="INFO") as team_title_logs:
            a.send(6175, cstr(team_title, 33))
            for cl in (a, b):
                team_packet = await cl.expect(6174)
                self.assertEqual(len(team_packet), 41)
                self.assertEqual(struct.unpack_from("<ii", team_packet, 0), (-1, 0))
                self.assertEqual(read_cstr(team_packet[8:41]), team_title)
        captured_team_title_logs = "\n".join(team_title_logs.output)
        self.assertNotIn(team_title, captured_team_title_logs)
        self.assertIn(f"team_title_chars={len(team_title)}", captured_team_title_logs)

        # The source-backed 6032 variants are {kind=0,arg} (8B) and
        # {kind=1,game_type,sub_mode,max_players} (16B). Mismatched, short and overlong
        # shapes must not resize or emit room updates.
        max_players_before_bad_6032 = room.max_players
        for malformed_6032 in (
            struct.pack("<2i", 1, 4),
            struct.pack("<4i", 0, 0, 0, 4),
            struct.pack("<5i", 1, 0, 0, 4, 99),
            b"\x00",
        ):
            a.send(6032, malformed_6032)
            for cl in (a, b):
                await cl.expect_no_packet()
            self.assertEqual(room.max_players, max_players_before_bad_6032)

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

        # Room `/invite` at sub_825E40 is 19B {i32 mode @0, char[15] target @4};
        # other PID 4003 sender layouts are not parsed as this slash-command route.
        invite_payloads = {
            mode: struct.pack("<i", mode) + cstr("DaveChar", 15) for mode in (0, 1, 2)
        }
        for mode, payload in invite_payloads.items():
            self.assertEqual(parse_4003_room_invite(payload), (mode, "DaveChar"))
        malformed_4003 = (
            b"",
            cstr("DaveChar", 15),
            invite_payloads[0][:-1],
            invite_payloads[0] + b"\x00",
            struct.pack("<i", 4) + cstr("DaveChar", 15),
            struct.pack("<i", 0) + b"\x00" * 15,
        )
        for bad_4003 in malformed_4003:
            with self.subTest(bad_4003_len=len(bad_4003)):
                with self.assertRaises(ValueError):
                    parse_4003_room_invite(bad_4003)

        # /find wire layout is 17B {u16 sub=0 @0, char[15] name @2} (sub_711E40 / L506042).
        q_find = struct.pack("<H", 0) + cstr("CarolChar", 15)
        self.assertEqual(parse_6038_query(q_find), (0, "CarolChar", 0, 0))
        self.assertEqual(
            parse_6038_query(
                struct.pack("<Hi", 1, 7) + cstr("DaveChar", 15) + struct.pack("<i", 9)
            ),
            (1, "DaveChar", 7, 9),
        )
        # Client sender templates do not have one uniform nonzero-subtype size:
        # type 10 can be 17B (name@2), 21B (a3@2/name@6), or 25B (+a4@21).
        self.assertEqual(
            parse_6038_query(struct.pack("<H", 10) + cstr("EveChar", 15)),
            (10, "EveChar", 0, 0),
        )
        self.assertEqual(
            parse_6038_query(struct.pack("<Hi", 10, 7) + cstr("EveChar", 15)),
            (10, "EveChar", 7, 0),
        )
        self.assertEqual(
            parse_6038_query(struct.pack("<Hi", 1, 7) + cstr("EveChar", 15)),
            (1, "EveChar", 7, 0),
        )
        self.assertEqual(
            parse_6038_query(struct.pack("<Hi", 5, 7) + cstr("EveChar", 15)),
            (5, "EveChar", 7, 0),
        )
        self.assertEqual(
            parse_6038_query(
                struct.pack("<Hi", 10, 7) + cstr("EveChar", 15) + struct.pack("<i", 9)
            ),
            (10, "EveChar", 7, 9),
        )
        # Source matrix includes the 17B subtype-8 fallback.
        self.assertEqual(
            parse_6038_query(struct.pack("<H", 8) + cstr("EveChar", 15)),
            (8, "EveChar", 0, 0),
        )
        # Reject short, overlong, wrong-subtype, and unknown layouts instead of interpreting
        # truncated bytes as an empty or shifted character name.
        malformed_6038 = (
            b"",
            b"\x00",
            struct.pack("<H", 0),
            struct.pack("<H", 1) + cstr("EveChar", 15),
            struct.pack("<H", 5) + cstr("EveChar", 15) + struct.pack("<ii", 7, 9),
            struct.pack("<H", 8) + struct.pack("<i", 7) + cstr("EveChar", 15),
            struct.pack("<H", 10) + cstr("EveChar", 15)[:-1],
            struct.pack("<H", 7) + cstr("EveChar", 15),
        )
        for bad_6038 in malformed_6038:
            with self.subTest(bad_6038_len=len(bad_6038), subtype=bad_6038[:2]):
                with self.assertRaises(ValueError):
                    parse_6038_query(bad_6038)
        # Nonzero UserInfo subtypes have no verified server-side data model: keep the explicit
        # fallback and never send the Lobby 6039 card format as a guessed reply.
        d.send(6038, struct.pack("<Hi", 1, 7) + cstr("DaveChar", 15) + struct.pack("<i", 9))
        unsupported = await d.expect(5002)
        self.assertIn(b"not supported yet", unsupported)
        await d.expect_no_packet(0.05)
        # A malformed empty 6038 must be dropped, not treated as sub=0/name="" and answered.
        d.send(6038, b"")
        await d.expect_no_packet(0.05)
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
        self.assertEqual(struct.unpack_from("<H", card, 47)[0], 1)  # online flag (m+300)
        self.assertEqual(struct.unpack_from("<H", card, 139)[0], 10)  # level (m+302)
        pfd = await d.expect(5002)
        self.assertEqual(struct.unpack_from("<i", pfd, 0)[0], 0)  # Lobby system = type 0
        self.assertIn(b"Channel 2", pfd[24:])
        # /find missing in Lobby: 1B 6039{0} -> T_MSG_FRIEND_007 popup.
        d.send(6038, struct.pack("<H", 0) + cstr("NoSuchChar", 15))
        self.assertEqual(await d.expect(6039), b"\x00")
        # Pure builders: Lobby 6017 op=2 is 47B (Room op=2 is 43B).
        lu = build_6017_update_lobby_user(
            "DaveChar", uid=3, club_logo=-1, slot=0, pos_xy=(120, 340)
        )
        self.assertEqual(len(lu), 47)
        self.assertEqual(struct.unpack_from("<ii", lu, 39), (120, 340))
        self.assertEqual(len(build_6039_user_info("X", level=45)), 193)
        with self.assertRaises(ValueError):
            build_6039_user_info("X", stats22=(0,) * 21 + (-1,))

        # Malformed/other-layout 4003 records must not become a fake empty-name invite or
        # the Room slash route. The identified sender is exactly i32 mode + char[15] (19B).
        for malformed_invite in (
            cstr("DaveChar", 15),
            invite_payloads[0][:-1],
            invite_payloads[0] + b"\x00",
            struct.pack("<i", 4) + cstr("DaveChar", 15),
            struct.pack("<i", 0) + b"\x00" * 15,
        ):
            a.send(4003, malformed_invite)
            await a.expect_no_packet()
            await d.expect_no_packet()

        # Cross-channel /invite to CarolChar (ch2) is denied for inviter.
        a.send(4003, struct.pack("<i", 0) + cstr("CarolChar", 15))
        pden = await a.expect(5002)
        self.assertEqual(struct.unpack_from("<i", pden, 0)[0], 9)

        # /invite Dave (in ch1 lobby) -> Dave gets whisper (type=3) with room number.
        a.send(4003, invite_payloads[0])
        pw = await d.expect(5002)
        self.assertEqual(struct.unpack_from("<i", pw, 0)[0], 3)
        self.assertIn(f"#{rno}".encode(), pw[24:])
        self.assertEqual(struct.unpack_from("<i", await a.expect(5002), 0)[0], 9)

        # Room /kick is exact 15B; malformed and empty target fields are dropped, and a
        # non-chief cannot remove the room chief.
        for malformed_kick in (
            cstr("BobChar", 15)[:-1],
            cstr("BobChar", 15) + b"\x00",
            b"\x00" * 15,
        ):
            a.send(5503, malformed_kick)
            await a.expect_no_packet()
            await b.expect_no_packet()
        b.send(5503, cstr("TestPlayer", 15))
        self.assertEqual(struct.unpack_from("<i", await b.expect(5002), 0)[0], 9)
        await a.expect_no_packet()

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
        ch = CharSummary(
            char_id=1,
            name="Sync男角",
            level=42,
            char_type=1,
            face=0,
            items=(2111221, 2313381, 2411061, 2510731, 99999999, 0),
        )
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
        bml_map = {
            nm.lower(): raw
            for nm, raw in iter_entries(str(ROOT / "item.pak"))
            if nm.lower() in wanted_bml
        }
        self.assertEqual(set(bml_map), wanted_bml)

        def check_bml(bml_name: str, expected_types: set[str]) -> None:
            xml = bytes(b ^ 0xFF for b in bml_map[bml_name]).decode("cp950", errors="replace")
            blocks = dict(re.findall(r'<character type="(\d+)">(.*?)</character>', xml, re.S))
            self.assertTrue(
                expected_types <= set(blocks),
                f"{bml_name} missing types {expected_types}",
            )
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
        acct.chars[0] = CharSummary(
            char_id=1,
            name="SyncTester",
            level=17,
            char_type=2,
            face=0,
            items=(2111221, 2313381, 2411061, 2510731, 88888888),
        )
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
        self.assertEqual(struct.unpack_from("<ii", p, 63), (2, 0))  # char_type=2, face=0
        self.assertEqual(struct.unpack_from("<4i", p, 79), (2111221, 2313381, 2411061, 2510731))

    async def test_stage4_p2p_start_handshake(self) -> None:
        """M-01: 32100..32115 wire layouts + real UDP ENet STUN + full multi-player start/abort FSM."""
        # ---- 1) Pure wire builders/parsers & Composer (exact RE-verified sizes) ----
        p100 = build_32100(7, NET_TYPE_ENET, arg1=9)
        self.assertEqual(struct.unpack("<III", p100), (7, 9, 2))  # net_type is @8, NOT @4
        with self.assertRaises(ValueError):
            build_32100(7, 1)  # net_type=1 has no plugin in client
        for invalid_backend in (True, 2.0, "2"):
            with (
                self.subTest(invalid_backend=invalid_backend),
                self.assertRaises(ValueError),
            ):
                build_32100(7, invalid_backend)
        for pkt in (
            build_32102(7, "127.0.0.1", 10002),
            build_32114(7, "127.0.0.1", 10002),
        ):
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
        # Parser and builder share the same defensive ceiling, although a real room has <=5 peers.
        max_peers = peers * MAX_P2P_PEERS
        self.assertEqual(len(build_32106(7, max_peers)), 8 + 51 * MAX_P2P_PEERS)
        with self.assertRaises(ValueError):
            build_32106(7, peers * (MAX_P2P_PEERS + 1))
        with self.assertRaises(ValueError):
            parse_32107(struct.pack("<Iii", 7, 0, MAX_P2P_PEERS + 1))
        with self.assertRaises(ValueError):
            parse_32109(struct.pack("<Ii", 7, MAX_P2P_PEERS + 1))
        self.assertEqual(
            len(
                parse_32107(struct.pack("<Iii", 7, 0, MAX_P2P_PEERS) + bytes(41 * MAX_P2P_PEERS))[2]
            ),
            MAX_P2P_PEERS,
        )
        self.assertEqual(
            len(parse_32109(struct.pack("<Ii", 7, MAX_P2P_PEERS) + bytes(19 * MAX_P2P_PEERS))[1]),
            MAX_P2P_PEERS,
        )
        self.assertEqual(build_32108(7), struct.pack("<II", 7, DEFAULT_P2P_BW_KBPS))
        self.assertEqual(build_32108(7, DEFAULT_P2P_BW_KBPS), struct.pack("<II", 7, 128))
        self.assertEqual(build_32108(7, -1), struct.pack("<II", 7, 0))
        self.assertEqual(
            build_32108(7, MAX_P2P_BW_KBPS + 1), struct.pack("<II", 7, MAX_P2P_BW_KBPS)
        )
        for invalid_bw in (True, 1.5, "128"):
            with (
                self.subTest(invalid_bw=invalid_bw),
                self.assertRaisesRegex(ValueError, "p2p_bw_kbps must be an integer"),
            ):
                build_32108(7, invalid_bw)
        self.assertEqual(ServerConfig().p2p_bw_kbps, DEFAULT_P2P_BW_KBPS)
        self.assertEqual(build_arg_parser().get_default("p2p_bw_kbps"), DEFAULT_P2P_BW_KBPS)

        # Helper-level no-STUN fallback must be identical for Host scoring and UI signal bars.
        policy_room = GameRoom(room_no=0, title="policy")
        policy_hs = GameStartHandshake(
            SimpleNamespace(cfg=ServerConfig()),
            policy_room,
            7,
            on_success=lambda *_: None,
            on_failure=lambda *_: None,
        )
        self.assertEqual(policy_hs.bw_kbps, DEFAULT_P2P_BW_KBPS)
        for invalid_handshake_policy in ({"net_type": 2.0}, {"bw_kbps": 1.5}):
            with (
                self.subTest(invalid_handshake_policy=invalid_handshake_policy),
                self.assertRaises(ValueError),
            ):
                GameStartHandshake(
                    SimpleNamespace(cfg=ServerConfig()),
                    policy_room,
                    7,
                    on_success=lambda *_: None,
                    on_failure=lambda *_: None,
                    **invalid_handshake_policy,
                )
        sent_policy: list[tuple[int, bytes]] = []
        no_stun = _Participant(
            account="no-stun",
            char_name="NoStun",
            conn=SimpleNamespace(
                writer=SimpleNamespace(is_closing=lambda: False),
                room=policy_room,
                send=lambda pid, payload: sent_policy.append((pid, payload)),
            ),
            order=0,
            chief=False,
        )
        policy_hs.parts[no_stun.account] = no_stun
        policy_hs._announce_host(no_stun)
        self.assertEqual(sent_policy[0][0], 32110)
        self.assertEqual(struct.unpack_from("<i", sent_policy[0][1], 23 + 15)[0], 1)
        self.assertEqual(policy_hs._host_score(no_stun)[3], -UNKNOWN_RTT_MS)

        # Client sub_83DB10 emits a four-byte {0} 32109 sentinel when its sequence is stale.
        # Even when the server sequence wraps to zero, this is not a complete speed report.
        policy_hs.seq = 0
        policy_hs.phase = StartPhase.SPEED
        self.assertTrue(policy_hs.handle_packet(no_stun.account, 32109, b"\x00" * 4))
        self.assertIsNone(no_stun.speed)
        self.assertFalse(policy_hs.done)
        # A full 8B zero-peer report at sequence zero remains a valid, distinct form.
        self.assertTrue(policy_hs.handle_packet(no_stun.account, 32109, struct.pack("<Ii", 0, 0)))
        self.assertEqual(no_stun.speed, {})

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
            struct.pack("<Ib", 7, 0)
            + cstr("1.2.3.4", 16)
            + struct.pack("<H", 5000)
            + cstr("1.2.3.4", 16)
            + struct.pack("<Hiii", 5000, 12, 0, 0)
        )
        self.assertTrue(rep53.open_nat)
        self.assertEqual((rep53.pub_port, rep53.avg_rtt), (5000, 12))
        self.assertEqual(parse_32103(struct.pack("<Ib", 7, -1)).status, -1)  # 5B early-abort form
        with self.assertRaisesRegex(ValueError, "non-zero status"):
            parse_32103(struct.pack("<Ib", 7, 0))  # success requires the full 53B endpoint report
        with self.assertRaises(ValueError):
            parse_32103(b"\x00" * 52)
        p107 = (
            struct.pack("<Iii", 7, 16, 1)
            + cstr("BobChar", 15)
            + cstr("1.2.3.4", 16)
            + struct.pack("<Hii", 5000, 8, 96)
        )
        s7, dt7, pr7 = parse_32107(p107)
        self.assertEqual(
            (s7, dt7, pr7[0].name, pr7[0].recv_cnt, pr7[0].rtt_sum),
            (7, 16, "BobChar", 8, 96),
        )
        self.assertEqual(
            parse_32109(struct.pack("<Ii", 7, 1) + cstr("BobChar", 15) + struct.pack("<i", 16000)),
            (7, [("BobChar", 16000)]),
        )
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
        assert self.server.stun is not None
        self.assertEqual(
            self.server._resolved_p2p_port, 0
        )  # `port=0` selected a separate UDP ephemeral port

        # ENet connectID is arbitrary LE data: its first byte may equal raw probe tag 0x0A.
        # That valid peer must still complete VERIFY_CONNECT and all five STUN echoes.
        loop = asyncio.get_running_loop()
        _, collision_client = await loop.create_datagram_endpoint(
            FakeENetStunClient, local_addr=("127.0.0.1", 0)
        )
        collision_client.connect_id = 0x0000000A
        try:
            await collision_client.run_stun("127.0.0.1", self.server.stun.port, 0x12345678)
            self.assertTrue(
                self.server.stun.has_observed_stun_endpoint(
                    0x12345678,
                    "127.0.0.1",
                    collision_client.local_port,
                )
            )
        finally:
            collision_client.close()

        # Verify the source comment against the executable's raw .data bytes: VA 0x118D230 maps
        # to file offset 0xD8D230 in the checked PE image (base 0x400000, .data RVA 0xD81000).
        with (ROOT / "FreeStyleU_DEVM.exe").open("rb") as executable:
            executable.seek(0xD8D230)
            enet_size_table = struct.unpack("<12I", executable.read(12 * 4))
        self.assertEqual(enet_size_table, (0, 8, 40, 36, 8, 4, 6, 8, 24, 8, 12, 16))
        self.assertEqual(
            FIXED_CMD_SIZES,
            {1: 8, 2: 40, 3: 36, 4: 8, 5: 4, 10: 12, 11: 16},
        )

        # Variable command sizes use their declared dataLength fields; for SEND_FRAGMENT that
        # field is @+6, while @+20..23 contains the unrelated fragmentOffset.
        reliable = struct.pack(">BBHH", 6, 0, 1, 3) + b"abc"
        unreliable = struct.pack(">BBHHH", 7, 0, 1, 1, 3) + b"abc"
        unsequenced = struct.pack(">BBHHH", 9, 0, 1, 0x1234, 3) + b"abc"
        for command in (reliable, unreliable, unsequenced):
            self.assertEqual(
                ENetStunProtocol._cmd_total_size(command, 0, len(command)), len(command)
            )
        self.assertEqual(ENetStunProtocol._cmd_total_size(unsequenced[:7], 0, 7), -1)
        fragment = struct.pack(">BBHHHIIII", CMD_SEND_FRAGMENT, 0, 1, 1, 3, 1, 0, 3, 0) + b"abc"
        self.assertEqual(ENetStunProtocol._cmd_total_size(fragment, 0, len(fragment)), 27)
        declared_fragment_size = ENetStunProtocol._cmd_total_size(fragment[:26], 0, 26)
        self.assertEqual(declared_fragment_size, 27)
        self.assertLess(26, declared_fragment_size)  # datagram parser rejects this declared overrun
        self.assertEqual(MAX_DATAGRAM_SIZE, 4096)

        solo = await self.enter_lobby("solo", char_name="SoloChar")
        await self.await_lobby_self(solo, "solo")
        solo.send(8005, struct.pack("<i", 1))
        req_type, res, room_no, room_kind = struct.unpack("<iiiB", await solo.expect(8006))
        self.assertEqual((req_type, res, room_kind), (1, 0, 0))
        solo_room = self.server.online["solo"].room
        self.assertIsNotNone(solo_room)
        assert solo_room is not None
        self.assertEqual(room_no, solo_room.room_no)
        solo.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(solo)
        bot_s = P2PWireBot(solo, "SoloChar", rtt_ms=5)
        solo.send(6022, struct.pack("<i", 0))
        seq = await bot_s.do_32100()
        self.assertEqual(seq, 1)
        self.assertEqual(
            self.server.online["solo"].stage, "room"
        )  # still in Room during handshake!
        await bot_s.do_32102_real_stun(seq)
        await bot_s.do_32106_32107(seq)
        self.assertEqual(bot_s.last_peers, [])  # k == 0 for solo
        self.assertEqual(bot_s.host_announcements, ["SoloChar"])
        await bot_s.do_32112_host(seq)  # 32108 & 32114 skipped for solo
        self.assertEqual(struct.unpack("<i", await solo.expect(6025)), (0,))
        self.assertEqual(self.server.online["solo"].stage, "game")
        self.assertEqual(
            struct.unpack("<i", await solo.expect(8107)), (0,)
        )  # game_duration starts AFTER 6025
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
        self.assertIs(room.handshake.phase, StartPhase.HOST_BIND)
        self.assertTrue(room.playing)
        self.assertEqual(self.server.online["alice"].stage, "room")
        b.send(32113, struct.pack("<IiH", seq, 0, 0))  # Host ready (port 0, like sub_AEDB20)

        # Alice gets 32114 pointing at Bob's LAN endpoint and opens a REAL ENet connection
        # from her 32102/32106 UDP socket -> Bob's ENet Host accepts CONNECT -> VERIFY_CONNECT.
        ip_a, port_a = await bot_a.do_32114_32115(seq)
        self.assertEqual((ip_a, port_a), ("127.0.0.1", bot_b.enet.local_port))
        self.assertEqual(bot_b.enet.accepted_peers, [("127.0.0.1", bot_a.enet.local_port)])
        self.assertGreaterEqual(
            bot_a.enet.speed_packets.get(("127.0.0.1", bot_b.enet.local_port), 0), 4
        )
        self.assertGreaterEqual(
            bot_b.enet.speed_packets.get(("127.0.0.1", bot_a.enet.local_port), 0), 4
        )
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
        await self.wait_for_match_settlement(room)

        # ---- 4) Backend init error in 32101 aborts before UDP work and unlocks everyone ----
        a.send(6022, struct.pack("<i", 0))
        seq = await bot_a.do_32100(code=-1)
        self.assertEqual(seq, await bot_b.do_32100(code=-1))
        for cl in (a, b):
            pkt = await cl.expect(5002)
            self.assertIn(b"32101 error -1", pkt)
            self.assertEqual(struct.unpack("<i", await cl.expect(6025)), (-2,))
        self.assertFalse(room.playing)
        self.assertIsNone(room.handshake)

        # ---- 5) Client 32115 failure after relay allocation releases handshake-owned sockets ----
        seq = await begin_to_punch()
        # Both clients report no direct '2' replies, causing a real pair allocation and relay
        # re-punch before the Host-ready / Client-connect failure path.
        await asyncio.gather(
            bot_a.do_32106_32107(seq, reach={"BobChar": (0, 0)}),
            bot_b.do_32106_32107(seq, reach={"AliceChar": (0, 0)}),
        )
        await asyncio.gather(bot_a.do_32108_32109(seq), bot_b.do_32108_32109(seq))
        await asyncio.gather(
            bot_a.do_32106_32107(seq, reach={"BobChar": (0, 0)}),
            bot_b.do_32106_32107(seq, reach={"AliceChar": (0, 0)}),
        )
        relay = self.server.relay
        assert relay is not None
        failure_pair = relay.pairs[frozenset(("alice", "bob"))]
        self.assertFalse(failure_pair.closed)
        self.assertEqual(room.relays, set())  # still owned by GameStartHandshake
        # Equal reachability/open-NAT reports leave RTT as the tiebreaker: Alice hosts.
        await bot_a.do_32112_host(seq)
        await bot_b.do_32114_32115(seq, res=-1, real_udp=False)
        for cl in (a, b):
            pkt = await cl.expect(5002)
            self.assertEqual(struct.unpack_from("<i", pkt, 0)[0], 9)
            self.assertIn(b"res=-1", pkt)
            self.assertEqual(
                struct.unpack("<i", await cl.expect(6025)), (-2,)
            )  # F-41 NET_025 unlock
        self.assertTrue(failure_pair.closed)
        self.assertNotIn(failure_pair.key, relay.pairs)
        self.assertEqual(room.relays, set())
        self.assertFalse(room.playing)
        self.assertIsNone(room.handshake)
        self.assertEqual(self.server.online["alice"].stage, "room")
        self.assertEqual(self.server.online["bob"].stage, "room")

        # ---- 6) STUN error code (32103 status=-1) aborts before 32106 ----
        a.send(6022, struct.pack("<i", 0))
        seq = await bot_a.do_32100()
        await bot_b.do_32100()
        await a.expect(32102)
        await b.expect(32102)
        bot_a.send_32103(seq, 0, 0, status=-1, err=-2)
        for cl in (a, b):
            pkt = await cl.expect(5002)
            self.assertIn(b"STUN failed", pkt)
            self.assertEqual(
                struct.unpack("<i", await cl.expect(6025)), (-1,)
            )  # F-41 NET_012 unlock
        self.assertFalse(room.playing)
        self.assertIsNone(room.handshake)

        # ---- 7) Per-phase timeout aborts and names the stuck player ----
        self.cfg.p2p_init_timeout = 0.1
        a.send(6022, struct.pack("<i", 0))
        seq = await bot_a.do_32100()
        await bot_b.do_32100(reply=False)  # Bob never sends 32101
        for cl in (a, b):
            pkt = await cl.expect(5002)
            self.assertIn(b"timeout waiting for 32101", pkt)
            self.assertIn(b"BobChar", pkt)
            self.assertEqual(
                struct.unpack("<i", await cl.expect(6025)), (-2,)
            )  # F-41 NET_025 unlock
        self.assertFalse(room.playing)
        self.assertIsNone(room.handshake)
        self.cfg.p2p_init_timeout = 1.0

        # ---- 8) Room master leaving mid-handshake cancels cleanly & transfers chief ----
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
        """M-01 (part 2): Game TCP telemetry/status, Result return votes (6200/7012 -> 8107),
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

        # Table B log-only Room queries have no reply and must not mutate room/game state.
        a.send(6034, struct.pack("<i", 0))
        a.send(7302, struct.pack("<i", 0))
        a.send(8003, struct.pack("<3i", 0, 0, 0))
        await a.expect_no_packet()
        self.assertEqual(self.server.online["alice"].stage, "room")
        self.assertFalse(room.playing)
        self.assertEqual(room.room_no, rno)

        async def start_and_return_to_room() -> None:
            await self.wait_for_match_settlement(room)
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
        # C2S source layouts show 6200 as 0B and 7012 as 4B. The local
        # parser drops other sizes before they can count as a result vote; this
        # is a malformed-input policy, not proof of stock-client runtime behavior.
        for pid, malformed in (
            (6200, b"\x00"),
            (6200, struct.pack("<i", 0)),
            (7012, b"\x01\x00\x00"),
            (7012, struct.pack("<i", 1) + b"\x00"),
        ):
            with self.assertLogs("fs_server", level="WARNING") as rejected_vote:
                a.send(pid, malformed)
                await a.expect_no_packet()
            self.assertIn(f"malformed {pid}", "\n".join(rejected_vote.output))
            self.assertEqual(room.finish_votes, set())
            self.assertIsNone(room.result_timer)
            self.assertTrue(room.playing)

        a.send(6085, struct.pack("<I", 0xCAFEBABE))
        await asyncio.sleep(0.01)
        self.assertEqual(room.last_seed, 0xCAFEBABE)
        a.send(7051, struct.pack("<i", 1))
        # Locks the current server placeholder only; static client analysis shows
        # 7052 dispatches via getter index 13 selectors 1/2; this empty reply proves neither a Result receiver nor the stock layout.
        self.assertEqual(await a.expect(7052), b"")
        a.send(4131, b"")
        self.assertEqual(await a.expect(4132), struct.pack("<i", 0))
        a.send(6028, struct.pack("<3i", 1, 2, 3))
        a.send(6029, struct.pack("<i", 7))
        a.send(8213, b"")
        self.assertEqual(await a.expect(8214), struct.pack("<i", 0))
        # Current local behavior warns but still sends the 0B ACK for malformed
        # 8263 lengths. This regression records local behavior only; no official
        # server acceptance rule or stock-client malformed path is known.
        for malformed_8263 in (b"\x00" * 12, b"\x00" * 14):
            with self.assertLogs("fs_server", level="WARNING") as malformed_step:
                a.send(8263, malformed_8263)
                self.assertEqual(await a.expect(8264), b"")
            self.assertIn(
                f"8263 unexpected length {len(malformed_8263)}B",
                "\n".join(malformed_step.output),
            )
            self.assertEqual(room.finish_votes, set())
            self.assertIsNone(room.result_timer)
            self.assertTrue(room.playing)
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
            # Simulate both clients timing out with zero '2' replies: the 32107 reports still arrive,
            # and 32115—not relay punch count—is the final readiness gate. The real relay path below
            # remains live so the Host pre-poke and subsequent ENet CONNECT can succeed.
            bot_a.enet.drop_punch_replies = True
            bot_b.enet.drop_punch_replies = True
            await asyncio.gather(
                bot_a.do_32106_32107(seq, reach={"BobChar": (0, 0)}),
                bot_b.do_32106_32107(seq, reach={"AliceChar": (0, 0)}),
            )
            self.assertEqual(len(bot_a.punch_rounds), 2)
            self.assertEqual(len(bot_b.punch_rounds), 2)
            self.assertEqual(bot_a.punch_reports[1], {"BobChar": (0, 0)})
            self.assertEqual(bot_b.punch_reports[1], {"AliceChar": (0, 0)})
            relay = self.server.relay
            assert relay is not None
            self.assertEqual(len(relay.pairs), 1)
            pair = relay.pairs[frozenset(("alice", "bob"))]
            self.assertNotIn(pair.port_for("alice"), (a_port, b_port))
            self.assertNotIn(pair.port_for("bob"), (a_port, b_port))
            # In Bob's 32106, Alice's endpoint must be side[alice]; in Alice's 32106, Bob's = side[bob].
            self.assertEqual(
                (bot_b.last_peers[0].pub_ip, bot_b.last_peers[0].pub_port),
                ("127.0.0.1", pair.port_for("alice")),
            )
            self.assertEqual(bot_b.last_peers[0].loc_port, 0)
            self.assertEqual(
                (bot_a.last_peers[0].pub_ip, bot_a.last_peers[0].pub_port),
                ("127.0.0.1", pair.port_for("bob")),
            )
            await asyncio.sleep(0.05)  # allow the reportless round-2 raw probes to reach the relay
            self.assertGreaterEqual(pair.forwarded, 1)  # one-way '1' traffic is still relayed
            self.assertEqual(bot_a.enet.punch_replies, {})
            self.assertEqual(bot_b.enet.punch_replies, {})  # both clients received no '2' response
            self.assertIsNotNone(pair.peer_addr["alice"])
            self.assertIsNotNone(pair.peer_addr["bob"])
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

            # A synchronous transport failure must be counted as dropped, not forwarded, and
            # must not refresh the relay idle timer as though delivery had succeeded.
            from server.p2p_relay import RelayPair, _RelaySideProtocol

            class FailingRelayTransport:
                def sendto(self, _data: bytes, _addr: tuple[str, int]) -> None:
                    raise OSError("injected relay send failure")

            failed_pair = RelayPair(
                key=frozenset(("alice", "bob")),
                label_a="Alice",
                label_b="Bob",
                advertise_ip="127.0.0.1",
                accounts=("alice", "bob"),
                allowed_ips={
                    "alice": frozenset({"127.0.0.1"}),
                    "bob": frozenset({"127.0.0.1"}),
                },
                peer_addr={
                    "alice": ("127.0.0.1", 10001),
                    "bob": ("127.0.0.1", 10002),
                },
                transports={"bob": FailingRelayTransport()},  # type: ignore[arg-type]
            )
            last_active_before = failed_pair.last_active
            failed_protocol = _RelaySideProtocol(
                SimpleNamespace(max_packet=MAX_DATAGRAM_SIZE),
                failed_pair,
                owner="alice",
                other="bob",
            )
            failed_protocol.datagram_received(b"test", ("127.0.0.1", 20002))
            self.assertEqual(failed_pair.dropped, 1)
            self.assertEqual(failed_pair.forwarded, 0)
            self.assertEqual(failed_pair.last_active, last_active_before)

            class SuccessfulRelayTransport:
                def sendto(self, _data: bytes, _addr: tuple[str, int]) -> None:
                    return None

            success_last_active_before = time.monotonic() - 5.0
            successful_pair = RelayPair(
                key=frozenset(("alice", "bob")),
                label_a="Alice",
                label_b="Bob",
                advertise_ip="127.0.0.1",
                accounts=("alice", "bob"),
                allowed_ips={
                    "alice": frozenset({"127.0.0.1"}),
                    "bob": frozenset({"127.0.0.1"}),
                },
                peer_addr={
                    "alice": ("127.0.0.1", 10001),
                    "bob": ("127.0.0.1", 10002),
                },
                transports={"bob": SuccessfulRelayTransport()},  # type: ignore[arg-type]
                last_active=success_last_active_before,
            )
            successful_protocol = _RelaySideProtocol(
                SimpleNamespace(max_packet=MAX_DATAGRAM_SIZE),
                successful_pair,
                owner="alice",
                other="bob",
            )
            successful_protocol.datagram_received(b"test", ("127.0.0.1", 20002))
            self.assertEqual(successful_pair.dropped, 0)
            self.assertEqual(successful_pair.forwarded, 1)
            self.assertGreater(successful_pair.last_active, success_last_active_before)

            # D-18③ limitation: a second source port behind the same public IPv4 is indistinguishable
            # from the expected account. This records the IP-only policy; it is not authentication.
            same_ip_protocol = _RelaySideProtocol(
                SimpleNamespace(max_packet=MAX_DATAGRAM_SIZE),
                successful_pair,
                owner="alice",
                other="bob",
            )
            same_ip_protocol.datagram_received(b"same-ip-source", ("127.0.0.1", 20003))
            self.assertEqual(successful_pair.peer_addr["bob"], ("127.0.0.1", 20003))
            self.assertEqual(successful_pair.forwarded, 2)
        finally:
            bot_a.close()
            bot_b.close()

    async def _restart_server(self, **overrides: object) -> None:
        for c in list(self.clients):
            await c.close()
        self.clients.clear()
        await self.server.stop()
        kw: dict[str, object] = dict(
            host="127.0.0.1",
            port=0,
            advertise_ip="127.0.0.1",
            p2p_handshake=False,
            pw_iterations=1_000,
        )
        kw.update(overrides)
        self.cfg = ServerConfig(**kw)  # type: ignore[arg-type]
        self.server = FreeStyleServer(self.cfg)
        await self.server.start()

    async def test_unicode_casefold_account_character_keys_and_legacy_migration(
        self,
    ) -> None:
        """F-23: Unicode casefold identity keys cover v1/v2 migration, CLI, login and load."""
        from server.fs_server import AccountSession, ClientConnection

        def create_legacy_db(
            db_path: Path,
            version: int,
            accounts: tuple[str, ...],
            characters: tuple[tuple[int, str, int, str], ...] = (),
        ) -> None:
            in_characters = False
            legacy_lines: list[str] = []
            removed_char_columns = set(storage_mod._CHAR_V2_COLUMNS) if version == 1 else set()
            for line in storage_mod._SCHEMA.splitlines():
                if line.startswith("CREATE TABLE IF NOT EXISTS characters"):
                    in_characters = True
                stripped = line.strip()
                column = stripped.split(None, 1)[0] if stripped else ""
                if column == "name_key":
                    continue
                if in_characters and column in removed_char_columns:
                    continue
                if version == 1:
                    line = line.replace(" COLLATE NOCASE", "")
                legacy_lines.append(line)
                if in_characters and stripped == ");":
                    in_characters = False
            legacy_schema = "\n".join(legacy_lines)
            conn = sqlite3.connect(db_path)
            try:
                conn.executescript(legacy_schema)
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('schema_version', ?)",
                    (version,),
                )
                for index, account in enumerate(accounts):
                    conn.execute(
                        "INSERT INTO accounts(name, uid, created_at) VALUES (?, ?, ?)",
                        (account, INITIAL_ACCOUNT_UID + index, time.time()),
                    )
                for char_id, owner, slot, char_name in characters:
                    conn.execute(
                        "INSERT INTO characters(char_id, account, slot, name, level) "
                        "VALUES (?, ?, ?, ?, 1)",
                        (char_id, owner, slot, char_name),
                    )
                conn.commit()
            finally:
                conn.close()

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy-v1.sqlite"
            create_legacy_db(db_path, 1, ("Αccount",), ((1, "Αccount", 0, "ΑΒΓΔ"),))
            store = AccountStore(str(db_path))
            store.open()
            try:
                self.assertEqual(
                    store._require()
                    .execute("SELECT value FROM meta WHERE key='schema_version'")
                    .fetchone()[0],
                    3,
                )
                self.assertTrue(store.account_exists("αccount"))
                self.assertTrue(store.char_name_taken("αβγδ"))
                loaded = store.load_all()
                self.assertEqual(len(loaded), 1)
                self.assertEqual(
                    (loaded[0]["account"], loaded[0]["chars"][0].name),
                    ("Αccount", "ΑΒΓΔ"),
                )
                identity = (
                    store._require().execute("SELECT name, name_key FROM accounts").fetchone()
                )
                self.assertEqual(
                    (identity["name"], identity["name_key"]),
                    ("Αccount", "Αccount".casefold()),
                )
                self.assertIn(
                    "bp",
                    {
                        str(row[1])
                        for row in store._require().execute("PRAGMA table_info(characters)")
                    },
                    "v1 character columns must still be upgraded during the identity migration",
                )
                with self.assertRaises(AccountIdentityConflictError):
                    store.save_account(
                        AccountSession(
                            account="αccount",
                            uid=9001,
                            ticket=b"wrong identity",
                            chars=[],
                        ),
                        touch_auth=True,
                        create_only=True,
                    )
                with self.assertRaises(sqlite3.IntegrityError):
                    store.save_account(
                        AccountSession(
                            account="other_user",
                            uid=1002,
                            ticket=b"new",
                            chars=[CharSummary(char_id=2, name="αβγδ")],
                        ),
                        touch_auth=True,
                        create_only=True,
                    )
                self.assertFalse(store.account_exists("other_user"))
            finally:
                store.close()

            # v2 already used SQLite NOCASE, but it still needs a non-rebuild ALTER/backfill path.
            legacy_v2_path = Path(tmp) / "legacy-v2.sqlite"
            create_legacy_db(legacy_v2_path, 2, ("ΓammaUser",), ((3, "ΓammaUser", 0, "ΔΕΖΗ"),))
            legacy_v2 = AccountStore(str(legacy_v2_path))
            legacy_v2.open()
            try:
                self.assertTrue(legacy_v2.account_exists("γammauser"))
                self.assertTrue(legacy_v2.char_name_taken("δεζη"))
                self.assertEqual(legacy_v2.load_all()[0]["chars"][0].name, "ΔΕΖΗ")
                with self.assertRaises(sqlite3.IntegrityError):
                    legacy_v2._require().execute(
                        "INSERT INTO accounts(name, uid, created_at) VALUES (?, ?, ?)",
                        ("γammauser", 9999, time.time()),
                    )
            finally:
                legacy_v2.close()

            # passwd --create must resolve Unicode case variants instead of creating a second row;
            # this also exercises the create path and the canonical-key admin update path.
            for account_name in ("αccount", "ΒetaCli", "βetacli"):
                with patch("server.storage.sys.stdin", io.StringIO("unicode-pass\n")):
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc = storage_mod.main(
                            [
                                "--db",
                                str(db_path),
                                "passwd",
                                account_name,
                                "--create",
                                "--password-stdin",
                                "--iterations",
                                "1000",
                            ]
                        )
                self.assertEqual(rc, 0)
            raw = sqlite3.connect(db_path)
            try:
                self.assertEqual(raw.execute("SELECT COUNT(*) FROM accounts").fetchone()[0], 2)
                self.assertEqual(raw.execute("SELECT COUNT(*) FROM characters").fetchone()[0], 2)
            finally:
                raw.close()

            unicode_server = FreeStyleServer(
                ServerConfig(
                    db_path=str(db_path),
                    auto_create_char=False,
                    p2p_port=-1,
                    p2p_handshake=False,
                    p2p_relay=False,
                )
            )
            try:
                unicode_server._load_from_store()
                self.assertEqual(set(unicode_server.accounts), {"Αccount", "ΒetaCli"})
                self.assertIs(
                    unicode_server.accounts.get("αCCOUNT"),
                    unicode_server.accounts["Αccount"],
                )
                authenticated, rc = await unicode_server.authenticate_login(
                    "αccount", "unicode-pass", "127.0.0.1"
                )
                self.assertEqual(rc, 0)
                self.assertIs(authenticated, unicode_server.accounts["Αccount"])
                assert unicode_server.store is not None
                self.assertTrue(unicode_server.store.set_gm("ΑCCOUNT", True))
                await unicode_server.refresh_acl_async(authenticated)
                acl_connection = ClientConnection(
                    unicode_server,
                    asyncio.StreamReader(),
                    SimpleNamespace(get_extra_info=lambda _name: ("127.0.0.1", 12345)),
                    0,
                )
                acl_connection.account = authenticated
                self.assertTrue(await acl_connection._is_gm())

                configured_gm_server = FreeStyleServer(
                    ServerConfig(
                        gm_accounts=frozenset({"ΑCCOUNT"}),
                    )
                )
                self.assertEqual(configured_gm_server.cfg.gm_accounts, frozenset({"αccount"}))
                configured_gm_connection = ClientConnection(
                    configured_gm_server,
                    asyncio.StreamReader(),
                    SimpleNamespace(get_extra_info=lambda _name: ("127.0.0.1", 12346)),
                    0,
                )
                configured_gm_connection.account = AccountSession(
                    account="αccount",
                    uid=INITIAL_ACCOUNT_UID + 99,
                    ticket=b"",
                    chars=[],
                )
                self.assertTrue(await configured_gm_connection._is_gm())
                with self.assertRaisesRegex(ValueError, "casefold-colliding account"):
                    unicode_server.accounts["αccount"] = authenticated
            finally:
                assert unicode_server.store is not None
                unicode_server.store.close()

            collision_cases = (
                ("account", ("Αccount", "αccount"), (), "accounts.name"),
                (
                    "character",
                    ("one_owner",),
                    ((1, "one_owner", 0, "ΑΒΓΔ"), (2, "one_owner", 1, "αβγδ")),
                    "characters.name",
                ),
            )
            for label, accounts, characters, identity_table in collision_cases:
                with self.subTest(legacy_collision=label):
                    collision_db = Path(tmp) / f"legacy-{label}-collision.sqlite"
                    create_legacy_db(collision_db, 2, accounts, characters)
                    rejected = AccountStore(str(collision_db))
                    with self.assertRaisesRegex(RuntimeError, identity_table):
                        rejected.open()
                    raw = sqlite3.connect(collision_db)
                    try:
                        self.assertEqual(
                            raw.execute(
                                "SELECT value FROM meta WHERE key='schema_version'"
                            ).fetchone()[0],
                            2,
                        )
                        self.assertEqual(
                            raw.execute("SELECT COUNT(*) FROM accounts").fetchone()[0],
                            len(accounts),
                        )
                        self.assertNotIn(
                            "name_key",
                            {row[1] for row in raw.execute("PRAGMA table_info(accounts)")},
                        )
                    finally:
                        raw.close()

    async def test_storage_save_is_atomic_and_id_reservations_are_transactional(
        self,
    ) -> None:
        """F-28: explicit transactions roll back account/character writes and serialize IDs."""
        from server.fs_server import AccountSession

        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "atomic-storage.sqlite")
            store = AccountStore(db_path)
            store.open()
            second_store: AccountStore | None = None
            try:
                baseline = AccountSession(
                    account="atomic_user",
                    uid=INITIAL_ACCOUNT_UID,
                    ticket=b"ORIGINAL",
                    chars=[
                        CharSummary(char_id=1, name="BaseOne", level=1, bp=5000),
                        CharSummary(char_id=2, name="BaseTwo", level=2, bp=5200),
                    ],
                    pw_salt=b"original-salt",
                    pw_hash=b"original-hash",
                    pw_iters=1000,
                )
                store.save_account(baseline, touch_auth=True, create_only=True)
                conn = store._require()
                conn.execute("""
                    CREATE TRIGGER fail_character_slot_one
                    BEFORE INSERT ON characters WHEN NEW.slot=1
                    BEGIN SELECT RAISE(ABORT, 'injected character write failure'); END
                """)
                before_account = tuple(
                    conn.execute(
                        "SELECT uid, ticket, pw_hash, points FROM accounts WHERE name_key=?",
                        (baseline.account.casefold(),),
                    ).fetchone()
                )
                before_chars = [
                    tuple(row)
                    for row in conn.execute(
                        "SELECT char_id, slot, name, level, bp FROM characters "
                        "WHERE account=? ORDER BY slot",
                        (baseline.account,),
                    )
                ]
                mutated = AccountSession(
                    account=baseline.account,
                    uid=baseline.uid,
                    ticket=b"ROTATED",
                    chars=[
                        CharSummary(char_id=1, name="ChangedOne", level=9, bp=9999),
                        CharSummary(char_id=2, name="ChangedTwo", level=10, bp=8888),
                    ],
                    pw_salt=b"changed-salt",
                    pw_hash=b"changed-hash",
                    pw_iters=2000,
                )
                with self.assertRaisesRegex(
                    sqlite3.IntegrityError, "injected character write failure"
                ):
                    store.save_account(mutated, touch_auth=True)
                self.assertFalse(conn.in_transaction)
                after_account = tuple(
                    conn.execute(
                        "SELECT uid, ticket, pw_hash, points FROM accounts WHERE name_key=?",
                        (baseline.account.casefold(),),
                    ).fetchone()
                )
                after_chars = [
                    tuple(row)
                    for row in conn.execute(
                        "SELECT char_id, slot, name, level, bp FROM characters "
                        "WHERE account=? ORDER BY slot",
                        (baseline.account,),
                    )
                ]
                self.assertEqual(after_account, before_account)
                self.assertEqual(after_chars, before_chars)

                new_account = AccountSession(
                    account="atomic_new",
                    uid=INITIAL_ACCOUNT_UID + 10,
                    ticket=b"NEW",
                    chars=[
                        CharSummary(char_id=10, name="NewFirst"),
                        CharSummary(char_id=11, name="NewSecond"),
                    ],
                )
                with self.assertRaisesRegex(
                    sqlite3.IntegrityError, "injected character write failure"
                ):
                    store.save_account(new_account, touch_auth=True, create_only=True)
                self.assertFalse(conn.in_transaction)
                self.assertFalse(store.account_exists("atomic_new"))
                self.assertEqual(
                    conn.execute(
                        "SELECT COUNT(*) FROM characters WHERE account='atomic_new'"
                    ).fetchone()[0],
                    0,
                )

                conn.execute("DROP TRIGGER fail_character_slot_one")
                second_store = AccountStore(db_path)
                second_store.open()
                stores = (store, second_store)
                with ThreadPoolExecutor(max_workers=8) as executor:
                    reserved_uids = list(
                        executor.map(lambda index: stores[index % 2].reserve_uid(), range(40))
                    )
                    reserved_char_ids = list(
                        executor.map(lambda index: stores[index % 2].reserve_char_id(), range(40))
                    )
                self.assertEqual(len(set(reserved_uids)), 40)
                self.assertEqual(len(set(reserved_char_ids)), 40)
            finally:
                if second_store is not None:
                    second_store.close()
                store.close()

    async def test_storage_write_failures_restore_dirty_and_auth_retry_mode(
        self,
    ) -> None:
        """F-28: failed saves remain retryable, and disconnect cleanup survives DB errors."""
        from server.fs_server import AccountSession, ClientConnection

        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "retry.db")
            server = FreeStyleServer(
                ServerConfig(
                    host="127.0.0.1",
                    port=0,
                    advertise_ip="127.0.0.1",
                    db_path=db_path,
                    save_interval=0,
                )
            )
            assert server.store is not None
            store = server.store
            store.open()
            acct = AccountSession(
                account="retry_user",
                uid=INITIAL_ACCOUNT_UID,
                ticket=b"RETRY",
                pw_salt=b"s" * PBKDF2_SALT_BYTES,
                pw_hash=b"a" * PBKDF2_HASH_BYTES,
                pw_iters=MIN_PBKDF2_ITERS,
            )
            server.accounts[acct.account] = acct
            store.save_account(acct, touch_auth=True, create_only=True)
            key = acct.account.casefold()
            original_save = store.save_account

            def fail_once(message: str):
                calls = 0

                def wrapped(*args, **kwargs):
                    nonlocal calls
                    calls += 1
                    if calls == 1:
                        raise sqlite3.OperationalError(message)
                    return original_save(*args, **kwargs)

                return wrapped

            try:
                acct.points = 7000
                server.mark_dirty(acct)
                with patch.object(
                    store, "save_account", side_effect=fail_once("sync flush failure")
                ):
                    with self.assertRaisesRegex(sqlite3.OperationalError, "sync flush failure"):
                        server.flush_dirty()
                self.assertIn(key, server._dirty_accounts)
                server.flush_dirty()
                self.assertEqual(store.load_all()[0]["points"], 7000)

                acct.points = 8000
                server.mark_dirty(acct)
                with patch.object(
                    store, "save_account", side_effect=fail_once("async flush failure")
                ):
                    with self.assertRaisesRegex(sqlite3.OperationalError, "async flush failure"):
                        await server.flush_dirty_async()
                self.assertIn(key, server._dirty_accounts)
                await server.flush_dirty_async()
                self.assertEqual(store.load_all()[0]["points"], 8000)

                acct.pw_hash = b"b" * PBKDF2_HASH_BYTES
                with patch.object(
                    store, "save_account", side_effect=fail_once("auth save failure")
                ):
                    with self.assertRaisesRegex(sqlite3.OperationalError, "auth save failure"):
                        await server.save_async(acct, touch_auth=True)
                self.assertIn(key, server._dirty_accounts)
                self.assertIn(key, server._dirty_auth_accounts)
                await server.flush_dirty_async()
                self.assertEqual(store.load_acl(acct.account)["pw_hash"], b"b" * PBKDF2_HASH_BYTES)
                self.assertNotIn(key, server._dirty_auth_accounts)

                # The synchronous setup helper must also restore an auth-aware dirty marker
                # when its immediate write fails; the next flush must persist the ACL change.
                acct.pw_hash = b"c" * PBKDF2_HASH_BYTES
                with patch.object(store, "save_account", side_effect=fail_once("save_now failure")):
                    with self.assertRaisesRegex(sqlite3.OperationalError, "save_now failure"):
                        server.save_now(acct, touch_auth=True)
                self.assertIn(key, server._dirty_accounts)
                self.assertIn(key, server._dirty_auth_accounts)
                server.flush_dirty()
                self.assertEqual(store.load_acl(acct.account)["pw_hash"], b"c" * PBKDF2_HASH_BYTES)
                self.assertNotIn(key, server._dirty_accounts)
                self.assertNotIn(key, server._dirty_auth_accounts)

                # Ordinary immediate saves (touch_auth=False) are retryable too, without
                # accidentally upgrading them into ACL writes.
                acct.points = 9000
                with patch.object(
                    store,
                    "save_account",
                    side_effect=fail_once("immediate save failure"),
                ):
                    with self.assertRaisesRegex(sqlite3.OperationalError, "immediate save failure"):
                        await server.save_async(acct)
                self.assertIn(key, server._dirty_accounts)
                self.assertNotIn(key, server._dirty_auth_accounts)
                await server.flush_dirty_async()
                loaded = {row["account"]: row for row in store.load_all()}
                self.assertEqual(loaded[acct.account]["points"], 9000)
                self.assertEqual(store.load_acl(acct.account)["pw_hash"], b"c" * PBKDF2_HASH_BYTES)

                def add_batch_account(name: str, uid: int) -> AccountSession:
                    account = AccountSession(
                        account=name,
                        uid=uid,
                        ticket=name.encode("ascii"),
                        points=100,
                        pw_salt=b"s" * PBKDF2_SALT_BYTES,
                        pw_hash=b"a" * PBKDF2_HASH_BYTES,
                        pw_iters=MIN_PBKDF2_ITERS,
                    )
                    server.accounts[name] = account
                    store.save_account(account, touch_auth=True, create_only=True)
                    return account

                def fail_on_call(index: int, message: str):
                    calls = 0

                    def wrapped(*args, **kwargs):
                        nonlocal calls
                        calls += 1
                        if calls == index:
                            raise sqlite3.OperationalError(message)
                        return original_save(*args, **kwargs)

                    return wrapped

                batch_first = add_batch_account("batch_a", INITIAL_ACCOUNT_UID + 10)
                batch_second = add_batch_account("batch_b", INITIAL_ACCOUNT_UID + 11)
                first_key = batch_first.account.casefold()
                second_key = batch_second.account.casefold()

                # A synchronous multi-account flush can fail after the first row committed.
                # The whole batch is restored, making the successful prefix safe to replay.
                batch_first.points = 110
                batch_second.points = 220
                server.mark_dirty(batch_first)
                server.mark_dirty(batch_second)
                with patch.object(
                    store,
                    "save_account",
                    side_effect=fail_on_call(2, "partial synchronous batch failure"),
                ):
                    with self.assertRaisesRegex(sqlite3.OperationalError, "partial synchronous"):
                        server.flush_dirty()
                self.assertTrue({first_key, second_key}.issubset(server._dirty_accounts))
                loaded = {row["account"]: row for row in store.load_all()}
                self.assertEqual(loaded[batch_first.account]["points"], 110)
                self.assertEqual(loaded[batch_second.account]["points"], 100)
                server.flush_dirty()
                loaded = {row["account"]: row for row in store.load_all()}
                self.assertEqual(loaded[batch_first.account]["points"], 110)
                self.assertEqual(loaded[batch_second.account]["points"], 220)
                self.assertFalse({first_key, second_key} & server._dirty_accounts)

                # Repeat through the async worker, with an auth-dirty second account. Failure
                # must restore every account and preserve the ACL retry mode across the batch.
                batch_first.points = 111
                batch_second.points = 222
                batch_second.pw_hash = b"d" * PBKDF2_HASH_BYTES
                server.mark_dirty(batch_first)
                server.mark_dirty(batch_second)
                server._dirty_auth_accounts.add(second_key)
                with patch.object(
                    store,
                    "save_account",
                    side_effect=fail_on_call(2, "partial asynchronous batch failure"),
                ):
                    with self.assertRaisesRegex(sqlite3.OperationalError, "partial asynchronous"):
                        await server.flush_dirty_async()
                self.assertTrue({first_key, second_key}.issubset(server._dirty_accounts))
                self.assertIn(second_key, server._dirty_auth_accounts)
                loaded = {row["account"]: row for row in store.load_all()}
                self.assertEqual(loaded[batch_first.account]["points"], 111)
                self.assertEqual(loaded[batch_second.account]["points"], 220)
                await server.flush_dirty_async()
                loaded = {row["account"]: row for row in store.load_all()}
                self.assertEqual(loaded[batch_first.account]["points"], 111)
                self.assertEqual(loaded[batch_second.account]["points"], 222)
                self.assertEqual(
                    store.load_acl(batch_second.account)["pw_hash"],
                    b"d" * PBKDF2_HASH_BYTES,
                )
                self.assertFalse({first_key, second_key} & server._dirty_accounts)
                self.assertFalse({first_key, second_key} & server._dirty_auth_accounts)

                # A disconnect write failure must retain its retry marker without leaving the
                # dead session registered or its transport open; log only the exception class.
                class _EofWriter:
                    def __init__(self) -> None:
                        self.closed = False

                    def get_extra_info(self, name: str, default: Any = None) -> Any:
                        return ("127.0.0.1", 45000) if name == "peername" else default

                    def close(self) -> None:
                        self.closed = True

                    async def wait_closed(self) -> None:
                        return None

                disconnect_reader = asyncio.StreamReader()
                disconnect_reader.feed_eof()
                disconnect_writer = _EofWriter()
                disconnect = ClientConnection(server, disconnect_reader, disconnect_writer, 0)
                disconnect.account = acct
                disconnect._in_lobby_presence = True
                server.online[acct.account] = disconnect
                acct.points = 9500
                with patch.object(
                    store,
                    "save_account",
                    side_effect=sqlite3.OperationalError("disconnect test path must stay private"),
                ):
                    with self.assertLogs("fs_server", level="WARNING") as disconnect_logs:
                        await disconnect.run()
                self.assertTrue(disconnect_writer.closed)
                self.assertNotIn(acct.account, server.online)
                self.assertFalse(disconnect._in_lobby_presence)
                self.assertIn(key, server._dirty_accounts)
                self.assertTrue(
                    any(
                        "account store save failed during disconnect (OperationalError)" in line
                        for line in disconnect_logs.output
                    )
                )
                self.assertFalse(
                    any(
                        "disconnect test path must stay private" in line
                        for line in disconnect_logs.output
                    )
                )
                await server.flush_dirty_async()
                self.assertEqual(
                    {row["account"]: row for row in store.load_all()}[acct.account]["points"],
                    9500,
                )
                self.assertNotIn(key, server._dirty_accounts)

                # Cancellation also propagates, but must not bypass presence/online/socket cleanup.
                cancel_reader = asyncio.StreamReader()
                cancel_reader.feed_eof()
                cancel_writer = _EofWriter()
                cancel_connection = ClientConnection(server, cancel_reader, cancel_writer, 0)
                cancel_account = batch_first
                cancel_connection.account = cancel_account
                cancel_connection._in_lobby_presence = True
                server.online[cancel_account.account] = cancel_connection
                save_started = asyncio.Event()

                async def blocked_disconnect_save(_acct: AccountSession) -> None:
                    save_started.set()
                    await asyncio.Event().wait()

                with patch.object(server, "save_async", new=blocked_disconnect_save):
                    disconnect_task = asyncio.create_task(cancel_connection.run())
                    await asyncio.wait_for(save_started.wait(), 2)
                    disconnect_task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await disconnect_task
                self.assertTrue(cancel_writer.closed)
                self.assertNotIn(cancel_account.account, server.online)
                self.assertFalse(cancel_connection._in_lobby_presence)
                self.assertIn(cancel_account.account.casefold(), server._dirty_accounts)
                await server.flush_dirty_async()
                self.assertNotIn(cancel_account.account.casefold(), server._dirty_accounts)
            finally:
                await server.stop()

    async def test_storage_writes_are_ordered_and_shutdown_waits_for_worker(
        self,
    ) -> None:
        """F-28: stale periodic snapshots cannot overwrite newer saves or race store.close()."""
        from server.fs_server import AccountSession

        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "ordered.db")
            server = FreeStyleServer(
                ServerConfig(
                    host="127.0.0.1",
                    port=0,
                    advertise_ip="127.0.0.1",
                    db_path=db_path,
                    save_interval=0.02,
                )
            )
            assert server.store is not None
            store = server.store
            store.open()
            acct = AccountSession(
                account="ordered_user",
                uid=INITIAL_ACCOUNT_UID,
                ticket=b"ORDER",
                pw_salt=b"s" * PBKDF2_SALT_BYTES,
                pw_hash=b"a" * PBKDF2_HASH_BYTES,
                pw_iters=MIN_PBKDF2_ITERS,
                points=5000,
            )
            server.accounts[acct.account] = acct
            store.save_account(acct, touch_auth=True, create_only=True)
            original_save = store.save_account
            gate: dict[str, threading.Event | None] = {"started": None, "release": None}

            def gated_save(*args, **kwargs):
                started = gate["started"]
                release = gate["release"]
                if started is not None and release is not None:
                    gate["started"] = None
                    started.set()
                    if not release.wait(3):
                        raise RuntimeError("test did not release SQLite worker")
                return original_save(*args, **kwargs)

            async def wait_for_worker(started: threading.Event) -> None:
                self.assertTrue(await asyncio.wait_for(asyncio.to_thread(started.wait, 2), 3))

            try:
                with patch.object(store, "save_account", side_effect=gated_save):
                    acct.points = 6000
                    server.mark_dirty(acct)
                    started = threading.Event()
                    release = threading.Event()
                    gate.update(started=started, release=release)
                    flush_task = asyncio.create_task(server.flush_dirty_async())
                    await wait_for_worker(started)

                    # This newer save must wait behind the older flush snapshot, then write last.
                    acct.points = 7000
                    immediate_task = asyncio.create_task(server.save_async(acct))
                    await asyncio.sleep(0.02)
                    self.assertFalse(immediate_task.done())
                    release.set()
                    await asyncio.wait_for(flush_task, 3)
                    await asyncio.wait_for(immediate_task, 3)
                    self.assertEqual(store.load_all()[0]["points"], 7000)

                    # Cancelling an asyncio waiter must not release the write lock or forget the
                    # dirty snapshot while its non-cancellable thread is still committing.
                    acct.points = 7500
                    server.mark_dirty(acct)
                    started_cancel = threading.Event()
                    release_cancel = threading.Event()
                    gate.update(started=started_cancel, release=release_cancel)
                    cancelled_flush = asyncio.create_task(server.flush_dirty_async())
                    await wait_for_worker(started_cancel)
                    cancelled_flush.cancel()
                    await asyncio.sleep(0.02)
                    self.assertFalse(cancelled_flush.done())
                    release_cancel.set()
                    with self.assertRaises(asyncio.CancelledError):
                        await asyncio.wait_for(cancelled_flush, 3)
                    self.assertIn(acct.account.casefold(), server._dirty_accounts)
                    await server.flush_dirty_async()
                    self.assertEqual(store.load_all()[0]["points"], 7500)

                    # A worker error after waiter cancellation must still be visible without
                    # leaking SQLite's exception text; the failed snapshot remains retryable.
                    acct.points = 7550
                    server.mark_dirty(acct)
                    failed_worker_started = threading.Event()
                    release_failed_worker = threading.Event()

                    def fail_gated_save(*args, **kwargs):
                        failed_worker_started.set()
                        if not release_failed_worker.wait(3):
                            raise RuntimeError("test did not release failed SQLite worker")
                        raise sqlite3.OperationalError("private test database path")

                    with patch.object(store, "save_account", side_effect=fail_gated_save):
                        failed_cancel_flush = asyncio.create_task(server.save_async(acct))
                        await wait_for_worker(failed_worker_started)
                        failed_cancel_flush.cancel()
                        await asyncio.sleep(0.02)
                        self.assertFalse(failed_cancel_flush.done())
                        release_failed_worker.set()
                        with self.assertLogs("fs_server", level="WARNING") as warning_logs:
                            with self.assertRaises(asyncio.CancelledError):
                                await asyncio.wait_for(failed_cancel_flush, 3)
                    worker_logs = " ".join(warning_logs.output)
                    self.assertIn(
                        "account store worker failed during cancellation drain", worker_logs
                    )
                    self.assertIn("OperationalError", worker_logs)
                    self.assertNotIn("private test database path", worker_logs)
                    self.assertIn(acct.account.casefold(), server._dirty_accounts)
                    await server.flush_dirty_async()
                    self.assertEqual(store.load_all()[0]["points"], 7550)

                    # Repeated cancellation must not escape the drain loop while the non-cancellable
                    # worker still owns the snapshot/write lock and is using the SQLite connection.
                    acct.points = 7600
                    server.mark_dirty(acct)
                    started_repeat = threading.Event()
                    release_repeat = threading.Event()
                    gate.update(started=started_repeat, release=release_repeat)
                    repeated_cancel_flush = asyncio.create_task(server.flush_dirty_async())
                    await wait_for_worker(started_repeat)
                    repeated_cancel_flush.cancel()
                    await asyncio.sleep(0.02)  # let the task enter its cancellation drain
                    self.assertFalse(repeated_cancel_flush.done())
                    repeated_cancel_flush.cancel()
                    await asyncio.sleep(0.02)
                    self.assertFalse(repeated_cancel_flush.done())
                    release_repeat.set()
                    with self.assertRaises(asyncio.CancelledError):
                        await asyncio.wait_for(repeated_cancel_flush, 3)
                    self.assertIn(acct.account.casefold(), server._dirty_accounts)
                    await server.flush_dirty_async()
                    self.assertEqual(store.load_all()[0]["points"], 7600)

                    # The periodic task also remains alive until its thread has stopped using
                    # AccountStore; shutdown must not cancel asyncio.to_thread and close early.
                    acct.points = 8000
                    server.mark_dirty(acct)
                    started_stop = threading.Event()
                    release_stop = threading.Event()
                    gate.update(started=started_stop, release=release_stop)
                    server._schedule_save()
                    await wait_for_worker(started_stop)
                    stop_task = asyncio.create_task(server.stop())
                    await asyncio.sleep(0.02)
                    self.assertFalse(stop_task.done())
                    release_stop.set()
                    await asyncio.wait_for(stop_task, 3)

                verify = AccountStore(db_path)
                verify.open()
                try:
                    loaded = verify.load_all()
                    self.assertEqual(loaded[0]["points"], 8000)
                finally:
                    verify.close()
            finally:
                if store.enabled:
                    await server.stop()

    async def test_auth_attempt_limits_registration_race_and_kdf_cancellation(
        self,
    ) -> None:
        """F-42: bounded per-IP fresh-login tokens, serialized first password bind, and KDF slots."""
        limiter = AuthAttemptLimiter(60, 2, max_entries=2)
        self.assertTrue(limiter.allow("192.0.2.1", now=0.0))
        self.assertTrue(limiter.allow("192.0.2.1", now=0.0))
        self.assertFalse(limiter.allow("::ffff:192.0.2.1", now=0.0))
        self.assertTrue(limiter.allow("::ffff:192.0.2.1", now=1.0))
        self.assertTrue(limiter.allow("192.0.2.2", now=1.0))
        self.assertTrue(limiter.allow("192.0.2.3", now=1.0))
        self.assertEqual(limiter.tracked_ips, 2)
        # Churn evicts least-recently-used IP history rather than growing without limit;
        # that bounded-memory tradeoff can allow a fresh burst after eviction.
        self.assertTrue(limiter.allow("192.0.2.1", now=1.0))
        self.assertEqual(limiter.tracked_ips, 2)
        self.assertTrue(AuthAttemptLimiter(0, 1).allow("198.51.100.1", now=0.0))

        defaults = build_arg_parser().parse_args([])
        self.assertEqual(
            (
                defaults.max_tcp_connections,
                defaults.tcp_backlog,
                defaults.auth_attempts_per_minute,
                defaults.auth_attempt_burst,
                defaults.max_auth_kdf_concurrency,
                defaults.allow_remote_open_login,
            ),
            (1024, 100, 60, 64, 4, False),
        )
        custom = build_arg_parser().parse_args(
            [
                "--max-tcp-connections",
                "8",
                "--tcp-backlog",
                "12",
                "--auth-attempts-per-minute",
                "0",
                "--auth-attempt-burst",
                "3",
                "--max-auth-kdf-concurrency",
                "2",
                "--max-c2s-payload",
                "65535",
                "--allow-remote-open-login",
            ]
        )
        self.assertEqual(
            (
                custom.max_tcp_connections,
                custom.tcp_backlog,
                custom.auth_attempts_per_minute,
                custom.auth_attempt_burst,
                custom.max_auth_kdf_concurrency,
                custom.max_c2s_payload,
                custom.allow_remote_open_login,
            ),
            (8, 12, 0, 3, 2, 65_535, True),
        )
        self.assertEqual(normalize_cli_max_c2s_payload(65_535), 65_535)
        self.assertEqual(normalize_cli_max_c2s_payload(-1), 1024)  # existing CLI lower clamp
        max_field_payload = b"x" * 65_535
        encoded = TCPPacketCoder(0x1234, 0x5678).client_send(4321, max_field_payload)
        self.assertEqual(len(encoded), 8 + 65_535)
        self.assertEqual(
            TCPPacketCoder(0x1234, 0x5678).server_recv(encoded),
            (4321, max_field_payload),
        )
        with self.assertRaisesRegex(ValueError, "payload too large"):
            TCPPacketCoder(0x1234, 0x5678).client_send(4321, b"x" * 65_536)
        with self.assertRaisesRegex(ValueError, "u16 length-field ceiling"):
            normalize_cli_max_c2s_payload(65_536)
        self.assertEqual(
            FreeStyleServer(ServerConfig(db_path="", max_c2s_payload=0)).cfg.max_c2s_payload,
            0,
        )
        self.assertEqual(
            FreeStyleServer(ServerConfig(db_path="", max_c2s_payload=65_535)).cfg.max_c2s_payload,
            65_535,
        )
        with self.assertRaisesRegex(ValueError, "must be an integer"):
            normalize_cli_max_c2s_payload(True)
        invalid_resource_configs = (
            {"max_tcp_connections": True},
            {"max_tcp_connections": 65_537},
            {"tcp_backlog": 0},
            {"auth_attempts_per_minute": -1},
            {"auth_attempt_burst": True},
            {"max_auth_kdf_concurrency": 33},
            {"max_c2s_payload": True},
            {"max_c2s_payload": -1},
            {"max_c2s_payload": 65_536},
        )
        for override in invalid_resource_configs:
            with (
                self.subTest(resource_config=override),
                self.assertRaisesRegex(ValueError, "invalid TCP/auth/payload resource settings"),
            ):
                FreeStyleServer(ServerConfig(db_path="", **override))
        with self.assertRaisesRegex(SystemExit, "max_tcp_connections"):
            main(
                [
                    "--max-tcp-connections",
                    "0",
                    "--no-p2p-handshake",
                    "--p2p-port",
                    "-1",
                    "--no-p2p-relay",
                    "--no-db",
                ]
            )
        with self.assertRaisesRegex(SystemExit, "u16 length-field ceiling"):
            main(
                [
                    "--max-c2s-payload",
                    "65536",
                    "--no-p2p-handshake",
                    "--p2p-port",
                    "-1",
                    "--no-p2p-relay",
                    "--no-db",
                ]
            )

        # A failed password consumes a source-IP token; IPv4-mapped IPv6 cannot bypass it.
        await self._restart_server(
            auth_mode="strict",
            auth_attempts_per_minute=60,
            auth_attempt_burst=1,
            max_auth_kdf_concurrency=1,
        )
        limited_account = self.server.get_or_create_account("limited_user", "198.51.100.20")
        salt, digest, iters = hash_password("correct", iterations=1_000)
        limited_account.pw_salt, limited_account.pw_hash, limited_account.pw_iters = (
            salt,
            digest,
            iters,
        )
        rejected, rc = await self.server.authenticate_login(
            "limited_user",
            "wrong",
            "198.51.100.20",
        )
        self.assertIsNone(rejected)
        self.assertEqual(rc, -3)
        rejected, rc = await self.server.authenticate_login(
            "limited_user",
            "correct",
            "::ffff:198.51.100.20",
        )
        self.assertIsNone(rejected)
        self.assertEqual(rc, -3)  # generic auth response; blocked before a second KDF
        accepted, rc = await self.server.authenticate_login(
            "limited_user",
            "correct",
            "198.51.100.21",
        )
        self.assertEqual(rc, 0)
        self.assertIs(accepted, limited_account)

        await self._restart_server(auth_attempts_per_minute=0, max_auth_kdf_concurrency=1)
        # Cancelling a waiter must not release its KDF slot while the worker thread is still busy.
        worker_started = threading.Event()
        release_worker = threading.Event()
        next_worker_started = threading.Event()

        def slow_worker() -> str:
            worker_started.set()
            if not release_worker.wait(2.0):
                raise TimeoutError("test worker release timed out")
            return "first"

        first_kdf = asyncio.create_task(self.server._run_auth_kdf(slow_worker))
        self.assertTrue(await asyncio.wait_for(asyncio.to_thread(worker_started.wait, 2.0), 3.0))
        first_kdf.cancel()
        second_kdf = asyncio.create_task(
            self.server._run_auth_kdf(lambda: next_worker_started.set() or "second")
        )
        await asyncio.sleep(0.03)
        self.assertFalse(next_worker_started.is_set())
        release_worker.set()
        with self.assertRaises(asyncio.CancelledError):
            await first_kdf
        self.assertEqual(await second_kdf, "second")
        self.assertTrue(next_worker_started.is_set())

        # Two simultaneous first logins for one casefolded name cannot race to bind different passwords.
        from server import fs_server as fs_server_mod

        original_hash = fs_server_mod.hash_password
        hash_calls = 0
        hash_calls_lock = threading.Lock()

        def delayed_hash(password: str, **kwargs: object) -> tuple[bytes, bytes, int]:
            nonlocal hash_calls
            with hash_calls_lock:
                hash_calls += 1
            time.sleep(0.03)
            return original_hash(password, **kwargs)  # type: ignore[arg-type]

        with patch("server.fs_server.hash_password", side_effect=delayed_hash):
            results = await asyncio.gather(
                self.server.authenticate_login("race_user", "first-pass", "203.0.113.10"),
                self.server.authenticate_login("RACE_USER", "second-pass", "203.0.113.11"),
            )
        self.assertEqual(sorted(rc for _acct, rc in results), [-3, 0])
        self.assertEqual(hash_calls, 1)
        winner = "first-pass" if results[0][1] == 0 else "second-pass"
        raced_account = self.server.accounts["race_user"]
        self.assertTrue(
            verify_password(
                winner,
                raced_account.pw_salt,
                raced_account.pw_hash,
                raced_account.pw_iters,
            )
        )

    async def test_tcp_admission_cap_and_shutdown_closes_pre_auth_clients(self) -> None:
        """F-42: active cap is global, rejects before task creation, and stop closes anonymous sockets."""
        await self._restart_server(
            max_tcp_connections=1,
            tcp_backlog=4,
            handshake_timeout=60.0,
            idle_timeout=60.0,
            p2p_port=-1,
            p2p_relay=False,
        )
        admitted = await self.new_client()
        self.assertEqual(len(self.server._conn_tasks), 1)
        self.assertEqual(len(self.server._conn_writers), 1)

        rejected_reader, rejected_writer = await asyncio.open_connection("127.0.0.1", self.cfg.port)
        try:
            self.assertEqual(await asyncio.wait_for(rejected_reader.read(1), 1.0), b"")
            self.assertEqual(len(self.server._conn_tasks), 1)
            self.assertEqual(len(self.server._conn_writers), 1)
        finally:
            rejected_writer.close()
            await rejected_writer.wait_closed()

        admitted_task = next(iter(self.server._conn_tasks))
        await admitted.close()
        self.assertEqual(await asyncio.wait_for(admitted.reader.read(1), 1.0), b"")
        await asyncio.wait_for(asyncio.gather(admitted_task, return_exceptions=True), 1.0)
        self.assertEqual(len(self.server._conn_tasks), 0)
        replacement = await self.new_client()
        self.assertEqual(len(self.server._conn_tasks), 1)

        # A pre-auth idle connection has no `online` account entry; shutdown still closes it promptly.
        await asyncio.wait_for(self.server.stop(), 1.0)
        try:
            shutdown_read = await asyncio.wait_for(replacement.reader.read(1), 1.0)
        except ConnectionResetError:
            shutdown_read = b""  # Closing with an in-flight stream may surface as EOF or RST.
        self.assertEqual(shutdown_read, b"")
        self.assertFalse(self.server._conn_writers)
        self.assertFalse(self.server._conn_tasks)

    async def test_m14_sqlite_persistence_auth_and_ban(self) -> None:
        """M-14 + H-03: SQLite WAL survives full server restarts (BP/SP/level/trophies/chars/
        selected_char/GM flag), globally unique char_ids, PBKDF2 password gate (1004 -3),
        suspension (1004 -50 + 128B CP950 reason), offline char-name uniqueness and strict mode."""
        with tempfile.TemporaryDirectory() as tmp:

            class CheckpointCursor:
                def __init__(self, result: tuple[int, int, int] | None) -> None:
                    self.result = result

                def fetchone(self) -> tuple[int, int, int] | None:
                    return self.result

            class CheckpointConnection:
                def __init__(
                    self, result: tuple[int, int, int] | None, *, fail: bool = False
                ) -> None:
                    self.result = result
                    self.fail = fail
                    self.statement: str | None = None
                    self.closed = False

                def execute(self, statement: str) -> CheckpointCursor:
                    self.statement = statement
                    if self.fail:
                        raise sqlite3.OperationalError("private test database path")
                    return CheckpointCursor(self.result)

                def close(self) -> None:
                    self.closed = True

            success = CheckpointConnection((0, 4, 4))
            successful_store = AccountStore(str(Path(tmp) / "checkpoint.db"))
            successful_store._conn = success  # type: ignore[assignment]
            with self.assertNoLogs("fs_storage", level="WARNING"):
                successful_store.close()
            self.assertTrue(success.closed)
            self.assertIsNone(successful_store._conn)

            for connection, expected in (
                (CheckpointConnection((1, 4, 2)), "remained busy"),
                (CheckpointConnection(None), "returned no status"),
                (CheckpointConnection(None, fail=True), "checkpoint failed"),
            ):
                store = AccountStore(str(Path(tmp) / "checkpoint.db"))
                store._conn = connection  # type: ignore[assignment]
                with self.assertLogs("fs_storage", level="WARNING") as captured:
                    store.close()
                messages = " ".join(captured.output)
                self.assertIn(expected, messages)
                self.assertNotIn("private test database path", messages)
                self.assertEqual(connection.statement, "PRAGMA wal_checkpoint(TRUNCATE)")
                self.assertTrue(connection.closed)
                self.assertIsNone(store._conn)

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
            back.send(
                1023,
                build_1023(
                    "alice",
                    char_name="TestPlayer",
                    ticket37=acct_a.ticket,
                    session_token=acct_a.session_token,
                ),
            )
            self.assertEqual(struct.unpack_from("<i", await back.expect(1004), 0)[0], 0)
            # M-16 is the only character-create path: an existing BobMain collision is rejected,
            # then AltChar commits through Win9 sub=2 with a globally unique char_id.
            back.send(8036, self._create8036("BobMain"))
            self.assertEqual(struct.unpack("<2i", await back.expect(8037)), (2, -1))
            back.send(8036, self._create8036("AltChar"))
            self.assertEqual(struct.unpack("<2i", await back.expect(8037)), (2, 1))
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
            good.send(
                5001,
                struct.pack("<i", 3)
                + cstr("BobMain", 15)
                + struct.pack("<I", len(pw_cmd))
                + pw_cmd
                + b"\x00",
            )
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

    async def test_f28_new_account_sqlite_work_stays_off_event_loop(self) -> None:
        """F-28: ID reservations, account saves, and ACL reads must not block asyncio."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "f28.db")
            # Keep a regression failure bounded while preserving the production timeout policy.
            with (
                patch.object(storage_mod, "DB_TIMEOUT_SEC", 0.25),
                patch.object(storage_mod, "DB_BUSY_TIMEOUT_MS", 250),
            ):
                await self._restart_server(db_path=db_path)

            blocker = sqlite3.connect(db_path, timeout=1.0, isolation_level=None)
            release_handle: asyncio.TimerHandle | None = None
            try:
                blocker.execute("BEGIN IMMEDIATE")
                loop = asyncio.get_running_loop()
                released: list[bool] = []

                def release_writer() -> None:
                    blocker.execute("COMMIT")
                    released.append(True)

                release_handle = loop.call_later(0.04, release_writer)
                acct, rc = await asyncio.wait_for(
                    self.server.authenticate_login("f28_user", "pw", "127.0.0.1"), 5.0
                )
                self.assertEqual(rc, 0)
                self.assertIsNotNone(acct)
                self.assertTrue(
                    released,
                    "event loop timer could not release the external SQLite writer",
                )
                assert acct is not None
                self.assertTrue(acct.chars)
                self.assertIn("f28_user", self.server.accounts)
                assert self.server.store is not None
                self.assertIn("f28_user", {row["account"] for row in self.server.store.load_all()})

                # A synchronous ACL read would monopolize this loop while it waits on the
                # deliberately slow storage call; the async wrapper lets the timer run first.
                original_load_acl = self.server.store.load_acl
                ticks: list[float] = []

                def slow_load_acl(name: str) -> object:
                    time.sleep(0.15)
                    return original_load_acl(name)

                def mutate_acl_while_reading() -> None:
                    ticks.append(loop.time())
                    acct.is_gm = True

                loop.call_later(0.02, mutate_acl_while_reading)
                with patch.object(self.server.store, "load_acl", side_effect=slow_load_acl):
                    await self.server.refresh_acl_async(acct)
                self.assertTrue(
                    ticks,
                    "ACL refresh blocked the event loop instead of using to_thread",
                )
                self.assertTrue(
                    acct.is_gm,
                    "stale ACL read overwrote a concurrent in-memory GM update",
                )
            finally:
                if release_handle is not None:
                    release_handle.cancel()
                if blocker.in_transaction:
                    blocker.execute("ROLLBACK")
                blocker.close()

    async def test_storage_kdf_and_custom_client_version(self) -> None:
        """M-14 KDF boundaries (real default 120k PBKDF2-HMAC-SHA256) + H-01 --client-version."""
        salt, digest, iters = hash_password("密碼Pass123", iterations=DEFAULT_PBKDF2_ITERS)
        self.assertEqual(iters, DEFAULT_PBKDF2_ITERS)
        self.assertEqual(len(salt), PBKDF2_SALT_BYTES)
        self.assertEqual(len(digest), PBKDF2_HASH_BYTES)
        self.assertTrue(verify_password("密碼Pass123", salt, digest, iters))
        self.assertFalse(verify_password("密碼Pass124", salt, digest, iters))
        self.assertFalse(verify_password("密碼Pass123", b"\x00" * 16, digest, iters))
        s32, d32, i32_ = hash_password("x" * 32, iterations=1_000)
        self.assertTrue(verify_password("x" * 32, s32, d32, i32_))
        self.assertFalse(verify_password("x" * 33, s32, d32, i32_))  # H-10: no [:32] truncation
        self.assertFalse(verify_password("密碼Pass123", b"", b"", 0))
        with self.assertRaises(ValueError):
            hash_password("")
        with self.assertRaisesRegex(ValueError, "CP950"):
            hash_password("🙂")
        self.assertFalse(verify_password("🙂", salt, digest, iters))
        with self.assertRaisesRegex(ValueError, "NUL"):
            hash_password(
                "prefix\x00suffix"
            )  # C-string terminator must not create ambiguous credentials
        self.assertFalse(verify_password("prefix\x00suffix", s32, d32, i32_))
        with self.assertRaises(ValueError):
            hash_password("x" * 33)  # > char[33] @85 buffer (32B + NUL)
        with self.assertRaises(ValueError):
            hash_password("ok", salt=b"short")
        with self.assertRaises(ValueError):
            hash_password("ok", salt=b"x" * (PBKDF2_SALT_BYTES + 1))

        self.assertEqual(normalize_pbkdf2_iterations(0), MIN_PBKDF2_ITERS)
        self.assertEqual(normalize_pbkdf2_iterations(MIN_PBKDF2_ITERS), MIN_PBKDF2_ITERS)
        self.assertEqual(normalize_pbkdf2_iterations(MAX_PBKDF2_ITERS), MAX_PBKDF2_ITERS)
        with self.assertRaisesRegex(ValueError, "local maximum"):
            normalize_pbkdf2_iterations(MAX_PBKDF2_ITERS + 1)
        with self.assertRaisesRegex(ValueError, "local maximum"):
            hash_password("pw", iterations=MAX_PBKDF2_ITERS + 1)
        for invalid_iterations in (True, 1.5, "120000", None):
            with self.subTest(invalid_iterations=invalid_iterations):
                with self.assertRaisesRegex(ValueError, "must be an integer"):
                    normalize_pbkdf2_iterations(invalid_iterations)
        self.assertFalse(verify_password("pw", s32[:-1], d32, i32_))
        self.assertFalse(verify_password("pw", s32 + b"x", d32, i32_))
        self.assertFalse(verify_password("pw", s32, d32[:-1], i32_))
        self.assertFalse(verify_password("pw", s32, d32, MIN_PBKDF2_ITERS - 1))
        self.assertFalse(verify_password("pw", s32, d32, MAX_PBKDF2_ITERS + 1))
        self.assertFalse(verify_password("pw", s32, d32, True))
        self.assertFalse(verify_password(["pw"], s32, d32, i32_))  # type: ignore[arg-type]
        low_config_server = FreeStyleServer(ServerConfig(pw_iterations=0, db_path=""))
        self.assertEqual(low_config_server.cfg.pw_iterations, MIN_PBKDF2_ITERS)
        with self.assertRaisesRegex(ValueError, "local maximum"):
            FreeStyleServer(ServerConfig(pw_iterations=MAX_PBKDF2_ITERS + 1, db_path=""))
        self.assertIn(str(MAX_PBKDF2_ITERS), build_arg_parser().format_help())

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

    async def test_storage_password_hash_audit_is_read_only(self) -> None:
        """The credential preflight emits aggregates and never mutates main DB/WAL contents."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "audit credentials.sqlite"
            salt1, digest1, _ = hash_password("audit-one", iterations=MIN_PBKDF2_ITERS)
            salt2, digest2, _ = hash_password("audit-two", iterations=1_200)
            salt3, digest3, _ = hash_password("audit-three", iterations=1_500)
            conn = sqlite3.connect(db_path)
            conn.execute(
                "CREATE TABLE accounts (name TEXT, pw_salt BLOB, pw_hash BLOB, pw_iters INTEGER)"
            )
            conn.executemany(
                "INSERT INTO accounts VALUES (?, ?, ?, ?)",
                (
                    ("private_good_one", salt1, digest1, MIN_PBKDF2_ITERS),
                    ("private_good_two", salt2, digest2, 1_200),
                    ("private_high_iterations", salt3, digest3, MAX_PBKDF2_ITERS + 1),
                    ("private_bad_format", b"short", digest3[:-1], 1_500),
                    ("private_unbound", b"", b"", 0),
                    ("private_low_iterations", salt1, digest1, MIN_PBKDF2_ITERS - 1),
                    (
                        "private_unparseable_iterations",
                        salt1,
                        digest1,
                        "bad-iterations",
                    ),
                    ("private_text_salt", "not-a-blob", digest3, 1_600),
                    ("private_text_digest", salt1, "not-a-blob", 1_600),
                ),
            )
            conn.commit()
            conn.close()
            before = db_path.read_bytes()

            report = storage_mod.audit_password_hashes(str(db_path))
            self.assertEqual(report.accounts, 9)
            self.assertEqual(report.unbound_accounts, 1)
            self.assertEqual(report.hashed_accounts, 8)
            self.assertEqual(report.compatible_hashes, 2)
            self.assertEqual(report.incompatible_hashes, 6)
            self.assertEqual(report.low_iterations, 1)
            self.assertEqual(report.high_iterations, 1)
            self.assertEqual(report.unparseable_iterations, 1)
            self.assertEqual(report.invalid_salts, 2)
            self.assertEqual(report.invalid_digests, 2)
            self.assertEqual(
                dict(report.iterations_histogram),
                {
                    "999": 1,
                    "1000": 1,
                    "1200": 1,
                    "1500": 1,
                    "1600": 2,
                    "1000001": 1,
                    "<unparseable>": 1,
                },
            )
            self.assertEqual(db_path.read_bytes(), before)
            self.assertFalse(Path(f"{db_path}-wal").exists())
            self.assertFalse(Path(f"{db_path}-shm").exists())

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                rc = storage_mod.main(["--db", str(db_path), "audit-passwords"])
            self.assertEqual(rc, 1, output.getvalue())
            self.assertIn("1200: 1", output.getvalue())
            self.assertIn("Incompatible hash rows: 6", output.getvalue())
            self.assertIn("<unparseable>: 1", output.getvalue())
            for private_value in (
                "private_good_one",
                "private_high_iterations",
                "private_bad_format",
                "private_unparseable_iterations",
                digest1.hex(),
                salt1.hex(),
            ):
                self.assertNotIn(private_value, output.getvalue())
            self.assertEqual(db_path.read_bytes(), before)

            # Production uses WAL: audit a live writer's committed WAL frames without migrating
            # the file or omitting rows that have not yet been checkpointed.
            wal_db = Path(tmp) / "active-wal.sqlite"
            wal_writer = sqlite3.connect(wal_db)
            try:
                wal_writer.execute("PRAGMA journal_mode=WAL")
                wal_writer.execute("PRAGMA wal_autocheckpoint=0")
                wal_writer.execute(
                    "CREATE TABLE accounts (name TEXT, pw_salt BLOB, pw_hash BLOB, pw_iters INTEGER)"
                )
                wal_writer.commit()
                wal_writer.execute(
                    "INSERT INTO accounts VALUES (?, ?, ?, ?)",
                    ("private_wal", salt1, digest1, MIN_PBKDF2_ITERS),
                )
                wal_writer.commit()
                wal_file = Path(f"{wal_db}-wal")
                self.assertTrue(wal_file.exists())
                main_bytes_before = wal_db.read_bytes()
                wal_bytes_before = wal_file.read_bytes()
                wal_report = storage_mod.audit_password_hashes(str(wal_db))
                self.assertEqual(wal_report.accounts, 1)
                self.assertEqual(wal_report.compatible_hashes, 1)
                self.assertTrue(wal_file.exists())
                self.assertEqual(wal_db.read_bytes(), main_bytes_before)
                self.assertEqual(wal_file.read_bytes(), wal_bytes_before)
            finally:
                wal_writer.close()

            clean_db = Path(tmp) / "compatible.sqlite"
            clean_conn = sqlite3.connect(clean_db)
            clean_conn.execute(
                "CREATE TABLE accounts (name TEXT, pw_salt BLOB, pw_hash BLOB, pw_iters INTEGER)"
            )
            clean_conn.execute(
                "INSERT INTO accounts VALUES (?, ?, ?, ?)",
                ("private_clean", salt1, digest1, MIN_PBKDF2_ITERS),
            )
            clean_conn.commit()
            clean_conn.close()
            clean_before = clean_db.read_bytes()
            clean_output = io.StringIO()
            with contextlib.redirect_stdout(clean_output):
                clean_rc = storage_mod.main(["--db", str(clean_db), "audit-passwords"])
            self.assertEqual(clean_rc, 0, clean_output.getvalue())
            self.assertIn("all stored hashes pass", clean_output.getvalue())
            self.assertNotIn("private_clean", clean_output.getvalue())
            self.assertEqual(clean_db.read_bytes(), clean_before)

            missing = Path(tmp) / "does-not-exist.db"
            error_output = io.StringIO()
            with contextlib.redirect_stderr(error_output):
                missing_rc = storage_mod.main(["--db", str(missing), "audit-passwords"])
            self.assertEqual(missing_rc, 2)
            self.assertFalse(missing.exists(), "read-only audit must never create a database")

            wrong_schema = Path(tmp) / "wrong-schema.sqlite"
            schema_conn = sqlite3.connect(wrong_schema)
            schema_conn.execute("CREATE TABLE accounts (name TEXT)")
            schema_conn.commit()
            schema_conn.close()
            schema_before = wrong_schema.read_bytes()
            schema_error = io.StringIO()
            with contextlib.redirect_stderr(schema_error):
                schema_rc = storage_mod.main(["--db", str(wrong_schema), "audit-passwords"])
            self.assertEqual(schema_rc, 2)
            self.assertIn("lacks password columns", schema_error.getvalue())
            self.assertEqual(wrong_schema.read_bytes(), schema_before)

            non_file = Path(tmp) / "not-a-database-file"
            non_file.mkdir()
            special_error = io.StringIO()
            with contextlib.redirect_stderr(special_error):
                special_rc = storage_mod.main(["--db", str(non_file), "audit-passwords"])
            self.assertEqual(special_rc, 2)
            self.assertIn("regular database file", special_error.getvalue())
            self.assertEqual(list(non_file.iterdir()), [])

    # -- P1-A core protocol correctness & security regressions ------------------

    async def test_invalid_character_json_fails_closed_without_data_loss(self) -> None:
        """Corrupt arrays fail closed; legacy and duplicate item UIDs normalize without loss."""
        from server.fs_server import AccountSession
        from server.protocol import OwnedItem

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "character-json.sqlite"
            store = AccountStore(str(db_path))
            store.open()
            try:
                store.save_account(
                    AccountSession(
                        account="json_guard",
                        uid=INITIAL_ACCOUNT_UID,
                        ticket=b"T" * 36,
                        chars=[
                            CharSummary(
                                char_id=1,
                                name="JsonGuard",
                                owned_items=(),
                                learned_skills=((2, 0),),
                                equipped_skills=((2, 0, 0),),
                                stat_totals=(1, 2),
                                stats22=(3, 4),
                            ),
                            CharSummary(
                                char_id=2,
                                name="UidFirst",
                                owned_items=(
                                    OwnedItem(DEFAULT_ITEMS_MALE[0], INITIAL_ITEM_UID, True),
                                ),
                            ),
                            CharSummary(
                                char_id=3,
                                name="UidDuplicate",
                                owned_items=(
                                    OwnedItem(DEFAULT_ITEMS_MALE[0], INITIAL_ITEM_UID, True),
                                ),
                            ),
                        ],
                    )
                )
                store.save_account(
                    AccountSession(
                        account="uid_legacy",
                        uid=INITIAL_ACCOUNT_UID + 3,
                        ticket=b"U" * 36,
                        chars=[
                            CharSummary(
                                char_id=4,
                                name="UidLegacy",
                                owned_items=(
                                    OwnedItem(DEFAULT_ITEMS_MALE[0], INITIAL_ITEM_UID - 1, True),
                                ),
                            )
                        ],
                    )
                )
                conn = store._require()
                # A valid UID repeated by another character and a synthetic v1 UID are
                # both reminted; the repaired values must then remain stable across loads.
                loaded_accounts = store.load_all()
                loaded_chars = [
                    character for account in loaded_accounts for character in account["chars"]
                ]
                item_uids = [
                    character.owned_items[0].item_uid
                    for character in loaded_chars
                    if character.owned_items
                ]
                self.assertEqual(
                    item_uids,
                    [INITIAL_ITEM_UID, INITIAL_ITEM_UID + 1, INITIAL_ITEM_UID + 2],
                )
                self.assertEqual(len(set(item_uids)), len(item_uids))
                self.assertEqual(
                    conn.execute("SELECT value FROM meta WHERE key='next_item_uid'").fetchone()[0],
                    INITIAL_ITEM_UID + 3,
                )
                reloaded_accounts = store.load_all()
                reloaded_chars = [
                    character for account in reloaded_accounts for character in account["chars"]
                ]
                self.assertEqual(
                    [
                        character.owned_items[0].item_uid
                        for character in reloaded_chars
                        if character.owned_items
                    ],
                    item_uids,
                )
                columns = (
                    "owned_items_json",
                    "items_json",
                    "learned_skills_json",
                    "equipped_skills_json",
                    "stat_totals_json",
                    "stats22_json",
                )
                for column in columns:
                    with self.subTest(column=column):
                        original = conn.execute(
                            f"SELECT {column} FROM characters WHERE char_id=1"
                        ).fetchone()[0]
                        conn.execute(
                            f"UPDATE characters SET {column}=? WHERE char_id=1",
                            ("not-json",),
                        )
                        with self.assertRaisesRegex(
                            storage_mod.StoredCharacterDataError,
                            rf"character #1 has .*{column}.*refusing lossy load",
                        ):
                            store.load_all()
                        # load_all may prepare safe UID normalization in memory, but it must not
                        # commit any repair or overwrite the malformed source row on failure.
                        persisted = conn.execute(
                            "SELECT " + ",".join(columns) + " FROM characters WHERE char_id=1"
                        ).fetchone()
                        self.assertEqual(persisted[columns.index(column)], "not-json")
                        conn.execute(
                            f"UPDATE characters SET {column}=? WHERE char_id=1",
                            (original,),
                        )

                semantic_corruption = (
                    (
                        "owned_items_json",
                        "[[2147483647,100000,1]]",
                        "unsupported item code",
                    ),
                    ("items_json", "[2147483647]", "unsupported item codes"),
                    (
                        "items_json",
                        json.dumps([DEFAULT_ITEMS_MALE[0]] * 2),
                        "filtered legacy equipment entries",
                    ),
                    (
                        "learned_skills_json",
                        "[[9999,2147483647]]",
                        "unsupported learned skill",
                    ),
                    (
                        "equipped_skills_json",
                        "[[2,0,40]]",
                        "inconsistent equipped skill",
                    ),
                    ("stats22_json", json.dumps([0] * 23), "oversized stats JSON"),
                    ("stats22_json", "null", "non-array stats22_json"),
                )
                for column, bad_value, error_fragment in semantic_corruption:
                    with self.subTest(column=column, bad_value=bad_value):
                        original = conn.execute(
                            f"SELECT {column} FROM characters WHERE char_id=1"
                        ).fetchone()[0]
                        conn.execute(
                            f"UPDATE characters SET {column}=? WHERE char_id=1",
                            (bad_value,),
                        )
                        with self.assertRaisesRegex(
                            storage_mod.StoredCharacterDataError, error_fragment
                        ):
                            store.load_all()
                        self.assertEqual(
                            conn.execute(
                                f"SELECT {column} FROM characters WHERE char_id=1"
                            ).fetchone()[0],
                            bad_value,
                        )
                        conn.execute(
                            f"UPDATE characters SET {column}=? WHERE char_id=1",
                            (original,),
                        )

                # BP/SP persist as SQLite integers but are sent in signed-i32 packet fields;
                # out-of-range rows must fail closed without being silently truncated or saved.
                for column in ("bp", "sp"):
                    original = conn.execute(
                        f"SELECT {column} FROM characters WHERE char_id=1"
                    ).fetchone()[0]
                    conn.execute(
                        f"UPDATE characters SET {column}=? WHERE char_id=1",
                        (MAX_CURRENCY_I32 + 1,),
                    )
                    with self.assertRaisesRegex(
                        storage_mod.StoredCharacterDataError, "signed-i32 balance range"
                    ):
                        store.load_all()
                    self.assertEqual(
                        conn.execute(f"SELECT {column} FROM characters WHERE char_id=1").fetchone()[
                            0
                        ],
                        MAX_CURRENCY_I32 + 1,
                    )
                    conn.execute(f"UPDATE characters SET {column}=? WHERE char_id=1", (original,))
                conn.execute(
                    "UPDATE characters SET bp=?, sp=? WHERE char_id=1",
                    (MAX_CURRENCY_I32, MAX_CURRENCY_I32),
                )
                loaded_max = store.load_all()[0]["chars"][0]
                self.assertEqual(
                    (loaded_max.bp, loaded_max.sp), (MAX_CURRENCY_I32, MAX_CURRENCY_I32)
                )

                # Empty/legacy accounts still persist account-level BP/SP columns. Both must
                # obey the same wire range on load, and the failed read must preserve the row.
                legacy_currency = AccountSession(
                    account="legacy_currency",
                    uid=INITIAL_ACCOUNT_UID + 1,
                    ticket=b"L" * 36,
                    chars=[],
                    points=MAX_CURRENCY_I32,
                    cash=MAX_CURRENCY_I32,
                )
                store.save_account(legacy_currency, touch_auth=True, create_only=True)
                loaded_legacy = next(
                    row for row in store.load_all() if row["account"] == "legacy_currency"
                )
                self.assertEqual(
                    (loaded_legacy["points"], loaded_legacy["cash"]),
                    (MAX_CURRENCY_I32, MAX_CURRENCY_I32),
                )
                for column in ("points", "cash"):
                    original = conn.execute(
                        f"SELECT {column} FROM accounts WHERE name_key=?",
                        ("legacy_currency",),
                    ).fetchone()[0]
                    conn.execute(
                        f"UPDATE accounts SET {column}=? WHERE name_key=?",
                        (MAX_CURRENCY_I32 + 1, "legacy_currency"),
                    )
                    with self.assertRaisesRegex(
                        storage_mod.StoredCharacterDataError, "signed-i32 balance range"
                    ):
                        store.load_all()
                    self.assertEqual(
                        conn.execute(
                            f"SELECT {column} FROM accounts WHERE name_key=?",
                            ("legacy_currency",),
                        ).fetchone()[0],
                        MAX_CURRENCY_I32 + 1,
                    )
                    conn.execute(
                        f"UPDATE accounts SET {column}=? WHERE name_key=?",
                        (original, "legacy_currency"),
                    )

                # Write-side guards cover character columns and the empty-account fallback.
                for column in ("bp", "sp"):
                    account_name = f"invalid_character_{column}"
                    invalid_save = AccountSession(
                        account=account_name,
                        uid=INITIAL_ACCOUNT_UID + 2,
                        ticket=b"bad",
                        chars=[
                            CharSummary(
                                char_id=2,
                                name="TooRich",
                                **{column: MAX_CURRENCY_I32 + 1},
                            )
                        ],
                    )
                    with self.assertRaisesRegex(ValueError, "0..2147483647"):
                        store.save_account(invalid_save, touch_auth=True, create_only=True)
                    self.assertFalse(store.account_exists(account_name))
                for column in ("points", "cash"):
                    account_name = f"invalid_account_{column}"
                    balances = {"points": 0, "cash": 0}
                    balances[column] = MAX_CURRENCY_I32 + 1
                    invalid_save = AccountSession(
                        account=account_name,
                        uid=INITIAL_ACCOUNT_UID + 2,
                        ticket=b"bad",
                        chars=[],
                        **balances,
                    )
                    with self.assertRaises(ValueError):
                        store.save_account(invalid_save, touch_auth=True, create_only=True)
                    self.assertFalse(store.account_exists(account_name))
            finally:
                store.close()

    async def test_p1a_wire_layout_and_name_validation(self) -> None:
        """F-21 Big5-safe 999B/cstr truncation; F-29 name rules; F-31 8002 @12; F-34 6033 @16/@20."""
        # H-25: server, protocol models and storage CLI share naming templates and byte-safe suffixes.
        self.assertEqual(ServerConfig().default_char_name, DEFAULT_CHAR_NAME)
        self.assertEqual(build_arg_parser().parse_args([]).char_name, DEFAULT_CHAR_NAME)
        self.assertEqual(CharSummary().name, DEFAULT_GENERIC_CHAR_NAME)
        self.assertEqual(RoomSummary().title, DEFAULT_ROOM_TITLE)
        self.assertEqual(DEFAULT_ROOM_TITLE, "Room")
        self.assertEqual(ROOM_TITLE_TEMPLATE.format(name="TestPlayer"), "TestPlayer's Room")
        self.assertEqual(SYSTEM_SPEAKER_NAME, "System")
        self.assertEqual(CLI_CREATE_CHAR_TEMPLATE.format(uid=1001), "Player_1001")
        self.assertEqual(AUTO_NAME_FALLBACK_TEMPLATE.format(uid=1001), "Plr1001")
        self.assertEqual(
            (MAX_CHAR_NAME_BYTES, CHAR_NAME_SUFFIX_START, CHAR_NAME_SUFFIX_STOP),
            (14, 2, 1000),
        )
        suffixes = tuple(iter_unique_char_name_suffixes("測" * 7))
        self.assertEqual(len(suffixes), 998)  # 2..999
        self.assertEqual(suffixes[0], "測" * 6 + "2")  # does not split the 14B CP950 base
        self.assertEqual(suffixes[-1], "測" * 5 + "999")
        self.assertTrue(all(len(name.encode("cp950")) <= MAX_CHAR_NAME_BYTES for name in suffixes))
        self.assertEqual(truncate_cp950_text("測" * 8), "測" * 7)
        from server.fs_server import AccountSession

        naming_server = FreeStyleServer(ServerConfig(db_path=""))
        naming_server.accounts["suffix_seed"] = AccountSession(
            account="suffix_seed",
            uid=1,
            ticket=b"",
            chars=[CharSummary(name="測" * 7)],
        )
        self.assertEqual(naming_server._unique_char_name("測" * 8), suffixes[0])

        # H-27: five separate previews; client reads map IDs as signed i16 and hides all-negative rows.
        map_previews = struct.pack("<hH", 17, 0) * 5
        self.assertEqual(ServerConfig().room_maps, DEFAULT_ROOM_MAPS)
        self.assertEqual(validate_room_maps([0, 17, 0x7FFF]), (0, 17, 0x7FFF))
        for invalid_room_maps in (
            (),
            (1, 1),
            (-1,),
            (0x8000,),
            (True,),
            ("1",),
            "1,2",
            None,
        ):
            with self.subTest(invalid_room_maps=invalid_room_maps):
                with self.assertRaises(ValueError):
                    validate_room_maps(invalid_room_maps)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "invalid room_maps"):
            FreeStyleServer(ServerConfig(room_maps=(1, 1), db_path=""))
        room_map_cli = build_arg_parser().parse_args(["--room-maps", "17, 20,32767"])
        self.assertEqual(room_map_cli.room_maps, (17, 20, 0x7FFF))
        self.assertEqual(validate_room_preview_map_id(0), 0)
        self.assertEqual(validate_room_preview_map_id(0x7FFF), 0x7FFF)
        self.assertEqual(pack_room_map_thumbnails(0x7FFF), struct.pack("<hH", 0x7FFF, 0) * 5)
        self.assertEqual(RoomSummary(map_id=17).pack_body()[62:82], map_previews)
        self.assertEqual(build_8024(1, "Map Preview", map_id=17)[62:82], map_previews)
        for invalid_map_id in (-2, -1, 0x8000, 0xFFFF, 0x1FFFF):
            with self.assertRaises(ValueError):
                validate_room_preview_map_id(invalid_map_id)
            with self.assertRaises(ValueError):
                RoomSummary(map_id=invalid_map_id).pack_body()
            with self.assertRaises(ValueError):
                build_8024(1, "Invalid", map_id=invalid_map_id)
            with self.assertRaises(ValueError):
                FreeStyleServer(ServerConfig(default_map=invalid_map_id, db_path=""))
        with contextlib.redirect_stderr(io.StringIO()):
            for invalid_cli_map_id in ("32768", "65535"):
                with self.assertRaises(SystemExit):
                    build_arg_parser().parse_args(["--map-id", invalid_cli_map_id])
            for invalid_room_maps in ("", "1,,2", "1,1", "-1", "32768", "north"):
                with self.subTest(invalid_room_maps=invalid_room_maps):
                    with self.assertRaises(SystemExit):
                        build_arg_parser().parse_args(["--room-maps", invalid_room_maps])
            with self.assertRaises(SystemExit):
                build_arg_parser().parse_args(["--char-name", "測" * 8])
        with self.assertRaises(ValueError):
            FreeStyleServer(ServerConfig(default_char_name="測" * 8, db_path=""))

        # F-21: odd byte cut inside a 2-byte Big5 char drops the dangling lead byte.
        raw = "測試AB".encode("cp950")  # 2 + 2 + 1 + 1 = 6B
        self.assertEqual(truncate_cp950_bytes(raw, 3), "測".encode("cp950"))
        self.assertEqual(truncate_cp950_bytes(raw, 5), "測試A".encode("cp950"))
        self.assertEqual(truncate_cp950_bytes(raw, 0), b"")
        self.assertEqual(cstr("測試ABCD", 5), "測試".encode("cp950") + b"\x00")
        chat = build_5002(0, "System", "測" * 500)  # 1000B -> 998B (499 chars), NOT 999B
        msg_len = struct.unpack_from("<I", chat, 20)[0]
        self.assertEqual(msg_len, 998)
        self.assertEqual(chat[24 : 24 + msg_len].decode("cp950"), "測" * 499)
        self.assertEqual(len(chat), 24 + 998 + 1)

        # F-31: 8002 subcmd 0 puts list_mode at @12 (NOT @8).
        self.assertEqual(
            struct.unpack("<5i", build_8002_begin(club_tab=0, list_mode=1, page=0)),
            (0, 0, 0, 1, 0),
        )
        self.assertEqual(
            struct.unpack("<5i", build_8002_begin(club_tab=2, list_mode=3, page=4)),
            (0, 0, 2, 3, 4),
        )
        # F-34: 6033 @12=max_players, @16=flag, @20=sub_mode.
        self.assertEqual(
            struct.unpack("<6i", build_6033(max_players=4, sub_mode=3, flag=1)),
            (1, 0, 0, 4, 1, 3),
        )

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

        # Wire: reserved new account -> 1004(-3); true M-16 create rejects malformed names via 8037.
        bad = await self.new_client()
        bad.send(1003, build_1003("guest_hacker"))
        self.assertEqual(struct.unpack_from("<i", await bad.expect(1004), 0)[0], -3)
        self.assertNotIn("guest_hacker", self.server.accounts)

        c = await self.new_client()
        c.send(1003, build_1003("name_tester"))
        self.assertEqual(struct.unpack_from("<i", await c.expect(1004), 0)[0], 0)
        for bad_name, rc in (("System", -4), ("abc", -3), ("has/slash", -5)):
            c.send(8036, self._create8036(bad_name))
            self.assertEqual(struct.unpack("<2i", await c.expect(8037)), (2, rc), bad_name)
        # The fixed char[15] wire field can carry 15 non-NUL CP950 bytes, but only 14 are valid.
        overlong_raw = "測試籃球帳號名A".encode("cp950")
        self.assertEqual(len(overlong_raw), 15)
        c.send(8036, self._create8036_raw_name(overlong_raw))
        self.assertEqual(struct.unpack("<2i", await c.expect(8037)), (2, -3))

        # Wire F-31: on_8001 emits 20B begin with @12==1 with 12 rooms (room_no >= 10 included).
        for n in range(1, 13):
            self.server.rooms[n] = GameRoom(room_no=n, title=f"R{n}", channel_id=1)
        c2 = await self.enter_lobby("list_viewer")
        await self.await_lobby_self(c2, "list_viewer")
        c2.send(8001, struct.pack("<iii", 1, 0, 1))
        frames = await c2.collect_until(6017, stop_op=4)
        self.assertEqual(frames[0][0], 8002)
        self.assertEqual(struct.unpack("<5i", frames[0][1]), (0, 0, 0, 1, 0))
        room_nos = [
            struct.unpack_from("<i", pl, 4)[0]
            for pid, pl in frames
            if pid == 8002 and len(pl) == 101
        ]
        self.assertEqual(room_nos, list(range(1, 11)))
        c2.send(8001, struct.pack("<iii", 1, 11, 1))
        frames = await c2.collect_until(6017, stop_op=4)
        self.assertEqual(struct.unpack("<5i", frames[0][1]), (0, 0, 0, 1, 0))
        room_nos = [
            struct.unpack_from("<i", pl, 4)[0]
            for pid, pl in frames
            if pid == 8002 and len(pl) == 101
        ]
        self.assertEqual(room_nos, [11, 12])

    async def test_p1a_preauth_gates_handshake_and_limits(self) -> None:
        """H-28 plaintext len!=0 rejected; F-17 pre-auth backdoors closed + ticket rotation;
        F-22 15001 password-auth policy & max_c2s_payload guard."""
        # H-28a: plaintext 10 with non-zero body -> server closes without sending 11.
        r1, w1 = await asyncio.open_connection("127.0.0.1", self.cfg.port)
        w1.write(encode_plain(10, b"X"))
        await w1.drain()
        self.assertEqual(await asyncio.wait_for(r1.read(64), 2.0), b"")
        w1.close()
        await w1.wait_closed()

        # R57/F-17: bearer credentials and per-connection cipher keys must never enter logs.
        probe_token = "LOG_SECRET_TOKEN"
        with self.assertLogs("fs_server", level="INFO") as secret_logs:
            token_probe = await self.new_client()
            token_probe.send(1023, build_1023("missing_account", session_token=probe_token))
            self.assertEqual(struct.unpack("<i", await token_probe.expect(1004)), (-1,))
        captured_secret_logs = "\n".join(secret_logs.output)
        self.assertNotIn(probe_token, captured_secret_logs)
        self.assertNotIn("skey=", captured_secret_logs)
        self.assertNotIn("ckey=", captured_secret_logs)
        self.assertIsNotNone(token_probe.skey)
        self.assertIsNotNone(token_probe.ckey)
        for key in (token_probe.skey, token_probe.ckey):
            self.assertNotIn(f"{key:08X}", captured_secret_logs.upper())
            if len(str(key)) >= 8:
                self.assertNotIn(str(key), captured_secret_logs)
        self.assertIn("session_token_present=True", captured_secret_logs)
        self.assertTrue(any(line.endswith("handshake OK") for line in secret_logs.output))

        # Unknown packet diagnostics must not hex-dump opaque payloads that may contain secrets.
        opaque_payload = b"OPAQUE_LOG_SECRET_PAYLOAD"
        with self.assertLogs("fs_server", level="INFO") as opaque_logs:
            unknown_client = await self.new_client()
            unknown_client.send(65000, opaque_payload)
            await unknown_client.expect_no_packet()
        captured_opaque_logs = "\n".join(opaque_logs.output)
        self.assertIn("UNHANDLED C->S pid=65000", captured_opaque_logs)
        self.assertNotIn(opaque_payload.decode("ascii"), captured_opaque_logs)
        self.assertNotIn(opaque_payload.hex(), captured_opaque_logs.lower())

        # Table B: 20002 is accepted pre-auth, but only report length is logged, never report bytes.
        report_secret = b"DIRECTX_REPORT_SECRET"
        report_payload = (report_secret + b"\x00").ljust(2049, b"\x00")
        with self.assertLogs("fs_server", level="WARNING") as report_logs:
            report_client = await self.new_client()
            report_client.send(20002, report_payload)
            await report_client.expect_no_packet()
        captured_report_logs = "\n".join(report_logs.output)
        self.assertIn("20002", captured_report_logs)
        self.assertIn("2049B", captured_report_logs)
        self.assertNotIn(report_secret.decode("ascii"), captured_report_logs)
        self.assertNotIn(report_secret.hex(), captured_report_logs.lower())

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

        # F-17a: auth-only PIDs close pre-login; keep 3407 gated until startup order is captured.
        for early_pid, body in (
            (6134, b""),
            (6099, struct.pack("<i", 0)),
            (6010, struct.pack("<i", 1) + b"\x00" * 17),
            (9184, struct.pack("<II", 1, 0)),
            (3407, struct.pack("<I", 0)),
        ):
            cl = await self.new_client()
            cl.send(early_pid, body)
            with self.assertRaises(asyncio.IncompleteReadError):
                await cl.recv()

        # F-17b: 6385 without redirect -> 1024(-1); 1031 requires an exact 172B request.
        seed = await self.new_client()
        seed.send(1003, build_1003("victim"))
        self.assertEqual(struct.unpack_from("<i", await seed.expect(1004), 0)[0], 0)
        req = bytearray(172)
        req[4:45] = cstr("victim", 41)
        req[70:85] = cstr("TestPlayer", 15)
        req[155:171] = CLIENT_VERSION
        for malformed in (bytes(req[:-1]), bytes(req) + bytes([0])):
            bad_len = await self.new_client()
            bad_len.send(1031, malformed)
            self.assertEqual(struct.unpack("<i", await bad_len.expect(1024)), (-1,))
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

        # F-22a: sub_728BA0 copies textinput_login_pass to mgr+1457; sub_728EC0
        # sends that 33B credential at 15001 @127. Use normal register-mode password auth.
        await self._restart_server(auth_mode="register", chat_min_interval=0.0)

        def make_15001(account: str, password: str, version: bytes = CLIENT_VERSION) -> bytes:
            request = bytearray(197)
            request[:17] = cstr(version, 17)
            request[86:127] = cstr(account, 41)
            request[127:160] = cstr(password, 33)
            return bytes(request)

        parsed_web = parse_15001_request(make_15001("web_acct", "pw"))
        self.assertEqual((parsed_web.version_raw, parsed_web.version_ok), (CLIENT_VERSION, True))
        self.assertEqual((parsed_web.account_input, parsed_web.password), ("web_acct", "pw"))
        with self.assertRaisesRegex(ValueError, "expects 197B"):
            parse_15001_request(make_15001("web_acct", "pw")[:-1])

        malformed_web = await self.new_client()
        malformed_web.send(15001, make_15001("web_acct", "pw")[:-1])
        self.assertEqual(struct.unpack_from("<i", await malformed_web.expect(1004), 0)[0], -3)

        blank_web = await self.new_client()
        blank_web.send(15001, make_15001("empty_web", ""))
        self.assertEqual(struct.unpack_from("<i", await blank_web.expect(1004), 0)[0], -3)
        self.assertNotIn("empty_web", self.server.accounts)

        # First-time registration through 15001 works remotely with a password; no insecure
        # re-auth opt-in is needed because this is ordinary fresh-login authentication.
        web = await self.new_client()
        with patch("server.fs_server.ClientConnection._is_loopback", return_value=False):
            web.send(15001, make_15001("web_acct", "pw"))
            self.assertEqual(struct.unpack_from("<i", await web.expect(1004), 0)[0], 0)
        self.assertTrue(self.server.accounts["web_acct"].pw_hash)

        wrong_web = await self.new_client()
        with patch("server.fs_server.ClientConnection._is_loopback", return_value=False):
            wrong_web.send(15001, make_15001("web_acct", "wrong"))
            self.assertEqual(struct.unpack_from("<i", await wrong_web.expect(1004), 0)[0], -3)

        valid_web = await self.new_client()
        with patch("server.fs_server.ClientConnection._is_loopback", return_value=False):
            valid_web.send(15001, make_15001("web_acct", "pw"))
            self.assertEqual(struct.unpack_from("<i", await valid_web.expect(1004), 0)[0], 0)

        # Strict mode uses the same existing-account password verification and exact version gate.
        self.cfg.auth_mode = "strict"
        self.cfg.strict_version = True
        bad_version = await self.new_client()
        bad_version.send(15001, make_15001("web_acct", "pw", version=b"\x00" * 16))
        self.assertEqual(struct.unpack_from("<i", await bad_version.expect(1004), 0)[0], -11)
        strict_unknown = await self.new_client()
        strict_unknown.send(15001, make_15001("strict_unknown", "pw"))
        self.assertEqual(struct.unpack_from("<i", await strict_unknown.expect(1004), 0)[0], -3)
        self.assertNotIn("strict_unknown", self.server.accounts)
        strict_unbound_acct = await self.server.get_or_create_account_async(
            "strict_unbound", "198.51.100.22"
        )
        self.assertFalse(strict_unbound_acct.pw_hash)
        strict_unbound = await self.new_client()
        strict_unbound.send(15001, make_15001("strict_unbound", "attacker-chosen"))
        self.assertEqual(struct.unpack_from("<i", await strict_unbound.expect(1004), 0)[0], -3)
        self.assertFalse(strict_unbound_acct.pw_hash)
        strict_wrong = await self.new_client()
        strict_wrong.send(15001, make_15001("web_acct", "wrong"))
        self.assertEqual(struct.unpack_from("<i", await strict_wrong.expect(1004), 0)[0], -3)
        strict_valid = await self.new_client()
        strict_valid.send(15001, make_15001("web_acct", "pw"))
        self.assertEqual(struct.unpack_from("<i", await strict_valid.expect(1004), 0)[0], 0)
        self.cfg.auth_mode = "register"

        # F-43: `open` ignores passwords, so fresh non-loopback logins through BOTH
        # 1003 and 15001 must be denied unless the dedicated local-policy opt-in is set.
        # The existing insecure-reauth flag is intentionally not this fresh-login opt-in.
        await self._restart_server(auth_mode="open", allow_insecure_reauth=True)
        open_15001 = bytearray(197)
        open_15001[:17] = cstr(CLIENT_VERSION, 17)
        open_15001[86:127] = cstr("open_remote_web", 41)
        for pid, payload, account_name in (
            (1003, build_1003("open_remote_normal", password=""), "open_remote_normal"),
            (15001, bytes(open_15001), "open_remote_web"),
        ):
            remote_open = await self.new_client()
            with patch("server.fs_server.ClientConnection._is_loopback", return_value=False):
                remote_open.send(pid, payload)
                self.assertEqual(struct.unpack_from("<i", await remote_open.expect(1004), 0)[0], -3)
            self.assertNotIn(account_name, self.server.accounts)

        local_open = await self.new_client()
        local_open.send(1003, build_1003("open_local", password=""))
        local_open_reply = await local_open.expect(1004)
        self.assertEqual(struct.unpack_from("<i", local_open_reply, 0)[0], 0)
        open_token, open_ticket = parse_1004_credentials(local_open_reply)
        # A valid ticket+session-token Slot B re-auth remains usable remotely; the new gate
        # applies only when a request falls through to password-ignoring fresh authentication.
        remote_reauth = await self.new_client()
        with patch("server.fs_server.ClientConnection._is_loopback", return_value=False):
            remote_reauth.send(
                1003,
                build_1003(
                    "open_local",
                    password="",
                    ticket37=open_ticket,
                    session_token=open_token,
                ),
            )
            self.assertEqual(struct.unpack_from("<i", await remote_reauth.expect(1024), 0)[0], 0)

        await self._restart_server(auth_mode="open", allow_remote_open_login=True)
        remote_open_1003 = await self.new_client()
        with patch("server.fs_server.ClientConnection._is_loopback", return_value=False):
            remote_open_1003.send(1003, build_1003("open_optin_normal", password=""))
            self.assertEqual(struct.unpack_from("<i", await remote_open_1003.expect(1004), 0)[0], 0)
        remote_open_15001 = await self.new_client()
        optin_15001 = bytearray(197)
        optin_15001[:17] = cstr(CLIENT_VERSION, 17)
        optin_15001[86:127] = cstr("open_optin_web", 41)
        with patch("server.fs_server.ClientConnection._is_loopback", return_value=False):
            remote_open_15001.send(15001, bytes(optin_15001))
            self.assertEqual(
                struct.unpack_from("<i", await remote_open_15001.expect(1004), 0)[0], 0
            )
        self.assertIn("open_optin_normal", self.server.accounts)
        self.assertIn("open_optin_web", self.server.accounts)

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
                db_path=str(Path(tmp) / "acl.db"),
                auth_mode="register",
                gm_accounts=frozenset({"gm"}),
                chat_min_interval=0.0,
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
                char_id=self.server.accounts["u_three"].chars[0].char_id,
                name="UserThree",
                level=5,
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
        D-16 Game team-chat type=4 filtering and /announce type=9; F-21 '/banana' passthrough
        + self-ban disconnect; F-35 type=12->0 & rate-limit."""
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
            self.assertEqual(p[24 : 24 + len(txt) + 1], txt + b"\x00")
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
        self.assertEqual((room.members["bob"].team, room.members["dave"].team), (1, 1))
        await self.sync_barrier(a, b, c, d)

        # D-16: static RE found a T_INFO_CHAT_020 path for non-9 chat when the participant-field
        # equality helper matches (team/side is inferred); the server filters opposite teams too.
        team_msg = b"team-only"
        b.send(5001, struct.pack("<iI", 4, len(team_msg)) + team_msg + b"\x00")
        for cl in (b, d):
            p = await cl.expect(5002)
            self.assertEqual(struct.unpack_from("<iB", p, 0), (4, 0))
            self.assertEqual(read_cstr(p[5:20]), "BobP1A")
            self.assertEqual(p[24 : 24 + len(team_msg) + 1], team_msg + b"\x00")
        for cl in (a, c):
            cl.send(20000, b"")
            self.assertEqual((await cl.recv())[0], 20001)  # no cross-team chat frame

        # D-05 / D-16: /announce uses type=9 in Game (the generic normal-chat path; the
        # server's "System" sender follows the handler's sender-not-found display branch).
        # Verify the server emits it to every in-game room member.
        announce_body = "GAME_ANNOUNCE_PRIVACY_SENTINEL"
        announcement = f"/announce {announce_body}".encode("ascii")
        with self.assertLogs("fs_server", level="INFO") as announce_logs:
            a.send(5001, struct.pack("<iI", 0, len(announcement)) + announcement + b"\x00")
            for cl in (a, b, c, d):
                p = await cl.expect(5002)
                self.assertEqual(struct.unpack_from("<iB", p, 0), (9, 0))
                self.assertEqual(read_cstr(p[5:20]), "System")
                self.assertEqual(p[24:], announce_body.encode("ascii") + b"\x00")
        captured_announce_logs = "\n".join(announce_logs.output)
        self.assertNotIn(announce_body, captured_announce_logs)
        self.assertIn(f"message_chars={len(announce_body)}", captured_announce_logs)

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
        ban_reason = "SELF_BAN_PRIVACY_SENTINEL"
        ban_cmd = f"/ban alice {ban_reason}".encode("ascii")
        seen_suspended = False
        with self.assertLogs("fs_server", level="INFO") as ban_logs:
            a.send(5001, struct.pack("<iI", 0, len(ban_cmd)) + ban_cmd + b"\x00")
            with self.assertRaises(asyncio.IncompleteReadError):
                while True:
                    pid, pl = await a.recv()
                    if pid == 5002 and b"suspended" in pl[24:]:
                        seen_suspended = True
        captured_ban_logs = "\n".join(ban_logs.output)
        self.assertNotIn(ban_reason, captured_ban_logs)
        self.assertIn(f"reason_chars={len(ban_reason)}", captured_ban_logs)
        self.assertTrue(seen_suspended)
        self.assertTrue(self.server.accounts["alice"].banned)
        self.assertNotIn("alice", self.server.online)

        # A reason-less in-game /ban uses the same shared fallback stored by the CLI.
        default_ban_cmd = b"/ban alice"
        b.send(
            5001,
            struct.pack("<iI", 0, len(default_ban_cmd)) + default_ban_cmd + b"\x00",
        )
        default_ban_notice = await b.expect(5002)
        self.assertIn(DEFAULT_BAN_REASON.encode(ENCODING), default_ban_notice[24:])
        self.assertEqual(self.server.accounts["alice"].ban_reason, DEFAULT_BAN_REASON)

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
            self.assertEqual(
                struct.unpack_from(
                    "<ii",
                    await self.expect_lobby_8002(cl, entering_char="AliceChar"),
                    0,
                ),
                (1, rno),
            )
        a.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(a)

        # Bob joins -> Carol sees op=3(BobChar) before 8002(2)+8002(4).
        b.send(8005, struct.pack("<ii", 0, rno))
        self.assertEqual(struct.unpack("<iiiB", await b.expect(8006)), (0, 0, rno, 0))
        self.assertEqual(
            struct.unpack_from("<ii", await self.expect_lobby_8002(c, entering_char="BobChar"), 0),
            (2, rno),
        )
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
            read_cstr(pl[8:23])
            for pid, pl in frames_b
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
        self.assertEqual(
            struct.unpack("<i", await a.expect(4002)), (0,)
        )  # 4001 -> 4002 (not 8008!)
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
            read_cstr(pl[8:23])
            for pid, pl in frames_b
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
        try:
            no_pair = await mgr.allocate(
                "ra", "rb", label_a="A", label_b="B", ips_a=set(), ips_b={"127.0.0.1"}
            )
            self.assertIsNone(no_pair)  # an empty side whitelist cannot waste sockets
            native_v6_pair = await mgr.allocate(
                "ra",
                "rb",
                label_a="A",
                label_b="B",
                ips_a={"2001:db8::7"},
                ips_b={"127.0.0.1"},
            )
            self.assertIsNone(native_v6_pair)  # native IPv6 is not a valid client P2P endpoint
            pair = await mgr.allocate(
                "ra",
                "rb",
                label_a="A",
                label_b="B",
                ips_a={"::ffff:127.0.0.1"},
                ips_b={"127.0.0.1"},
            )
            assert pair is not None
            self.assertEqual(pair.allowed_ips["ra"], frozenset({"127.0.0.1"}))
            self.assertEqual(mgr.max_packet, MAX_DATAGRAM_SIZE)
            pair.peer_addr["ra"] = ("127.0.0.1", 55555)
            again = await mgr.allocate(
                "ra",
                "rb",
                label_a="A",
                label_b="B",
                ips_a={"127.0.0.1"},
                ips_b={"127.0.0.1"},
            )
            self.assertIs(again, pair)
            self.assertEqual(pair.peer_addr, {})  # F-39 stale learned port cleared
        finally:
            await mgr.close()
        self.assertEqual(pair.peer_addr, {})
        self.assertEqual(pair.ports, {})

        # Concurrent room starts share one allocation per key and cannot oversubscribe the cap.
        concurrent_mgr = P2PRelayManager("127.0.0.1", "127.0.0.1", max_pairs=2)
        concurrent_mgr.start()
        try:

            async def allocate(a: str, b: str):
                return await concurrent_mgr.allocate(
                    a,
                    b,
                    label_a=a,
                    label_b=b,
                    ips_a={"127.0.0.1"},
                    ips_b={"127.0.0.1"},
                )

            same = await asyncio.gather(allocate("ca", "cb"), allocate("ca", "cb"))
            self.assertIs(same[0], same[1])
            self.assertEqual(len(concurrent_mgr.pairs), 1)
            different = await asyncio.gather(allocate("cc", "cd"), allocate("ce", "cf"))
            self.assertEqual(sum(pair is not None for pair in different), 1)
            self.assertEqual(len(concurrent_mgr.pairs), 2)
        finally:
            await concurrent_mgr.close()

        # Pairs owned by an in-flight handshake are closed both on protocol abort and cancel;
        # successful handshakes transfer them to room.relays instead (covered end-to-end below).
        abort_mgr = P2PRelayManager("127.0.0.1", "127.0.0.1")
        abort_mgr.start()
        try:

            async def allocate_abort_pair():
                return await abort_mgr.allocate(
                    "abort-a",
                    "abort-b",
                    label_a="A",
                    label_b="B",
                    ips_a={"127.0.0.1"},
                    ips_b={"127.0.0.1"},
                )

            abort_pair = await allocate_abort_pair()
            assert abort_pair is not None
            abort_hs = GameStartHandshake(
                SimpleNamespace(cfg=ServerConfig(), relay=abort_mgr),
                GameRoom(room_no=10, title="abort"),
                10,
                on_success=lambda *_: None,
                on_failure=lambda *_: None,
            )
            abort_hs.relays[abort_pair.key] = abort_pair
            abort_hs._abort("test protocol failure")
            self.assertTrue(abort_pair.closed)
            self.assertNotIn(abort_pair.key, abort_mgr.pairs)
            self.assertEqual(abort_hs.relays, {})

            cancel_pair = await allocate_abort_pair()
            assert cancel_pair is not None
            cancel_hs = GameStartHandshake(
                SimpleNamespace(cfg=ServerConfig(), relay=abort_mgr),
                GameRoom(room_no=11, title="cancel"),
                11,
                on_success=lambda *_: None,
                on_failure=lambda *_: None,
            )
            cancel_hs.relays[cancel_pair.key] = cancel_pair
            cancel_hs.cancel()
            self.assertTrue(cancel_pair.closed)
            self.assertNotIn(cancel_pair.key, abort_mgr.pairs)
        finally:
            await abort_mgr.close()

        # --- F-39 ENet: half-open per-IP cap, ACK establishes, 5s vs 20s expiry ---
        enet = ENetStunProtocol()
        self.assertEqual(canonical_p2p_ipv4("198.51.100.7"), "198.51.100.7")
        self.assertEqual(canonical_p2p_ipv4("::ffff:198.51.100.7"), "198.51.100.7")
        self.assertEqual(canonical_p2p_ipv4("2001:db8::7"), "")
        enet._remember_stun_observation(77, ("::ffff:198.51.100.7", 30000), time.monotonic())
        self.assertTrue(enet.has_observed_stun_endpoint(77, "198.51.100.7", 30000))
        # The datagram header is intentionally mixed-endian: only connectID is little-endian;
        # peerID/flags and sentTime are network-order (the client reader calls ntohs at +4).
        self.assertEqual(
            _pack_datagram_header(0x12345678, 0x0123, sent_time=0x4567),
            bytes.fromhex("7856341281234567"),
        )
        self.assertEqual(
            _pack_datagram_header(0x12345678, 0x0123),
            bytes.fromhex("785634120123"),
        )
        # UDP input is bounded to the observed client ENet host buffer; no peer state or output
        # may be created from an oversized datagram.
        oversized = b"\x00" * (MAX_DATAGRAM_SIZE + 1)
        enet.datagram_received(oversized, ("198.51.100.9", 30000))
        self.assertEqual(enet._peers, {})
        self.assertEqual(
            (
                enet.retransmit_interval,
                enet.retransmit_max,
                enet.peer_idle_timeout,
                enet.max_peers,
                enet.max_unestablished_per_ip,
                enet.unestablished_idle_timeout,
            ),
            (0.25, 12, 20.0, 512, 16, 5.0),
        )
        enet_outbound: list[bytes] = []
        enet._send_raw = lambda addr, data: enet_outbound.append(data)  # type: ignore[method-assign]

        def send_connect(ip: str, port: int, cid: int) -> None:
            cmd = bytearray(40)
            struct.pack_into(">BBH", cmd, 0, 0x82, 0xFF, 1)  # CONNECT | ACK, channel 255
            struct.pack_into(">HHI", cmd, 4, 1, 1400, 32768)
            struct.pack_into(">I", cmd, 12, 2)  # ENet CONNECT channelCount is big-endian
            struct.pack_into("<I", cmd, 36, cid)
            enet._handle_connect(bytes(cmd), 0, (ip, port))

        send_connect(
            "2001:db8::3", 20000, 0x3000
        )  # native IPv6 cannot be advertised to AF_INET client
        self.assertNotIn(("2001:db8::3", 20000), enet._peers)
        send_connect("::ffff:198.51.100.3", 20000, 0x3001)
        self.assertIn(("::ffff:198.51.100.3", 20000), enet._peers)
        self.assertEqual(enet._unestablished_by_ip["198.51.100.3"], 1)
        enet._discard_peer(("::ffff:198.51.100.3", 20000))

        for i in range(MAX_UNESTABLISHED_PER_IP):
            send_connect("198.51.100.1", 20000 + i, 0x1000 + i)
        self.assertEqual(len(enet._peers), MAX_UNESTABLISHED_PER_IP)
        self.assertEqual(enet._unestablished_by_ip, {"198.51.100.1": MAX_UNESTABLISHED_PER_IP})
        send_connect("198.51.100.1", 29999, 0x9999)  # 17th half-open from same IP dropped
        self.assertEqual(len(enet._peers), MAX_UNESTABLISHED_PER_IP)
        send_connect("198.51.100.2", 20000, 0x2000)  # different IP unaffected
        self.assertEqual(len(enet._peers), MAX_UNESTABLISHED_PER_IP + 1)
        self.assertEqual(enet._unestablished_by_ip["198.51.100.2"], 1)
        unacked_before_duplicate = enet._total_unacked
        send_connect("198.51.100.1", 20000, 0x1000)  # duplicate CONNECT resends, not re-counts
        self.assertEqual(enet._total_unacked, unacked_before_duplicate)

        p0 = enet._peers[("198.51.100.1", 20000)]
        self.assertFalse(p0.established)
        (ch_ff, ack_seq), _out = next(iter(p0.unacked.items()))
        original_verify_seq = ack_seq
        original_verify_body = bytes(_out.data[8:])
        self.assertEqual(
            bytes(_out.data[:6]),
            struct.pack("<I", p0.connect_id) + struct.pack(">H", p0.client_peer_id | 0x8000),
        )
        self.assertEqual(ch_ff, 0xFF)
        ack_pkt = (
            struct.pack("<I", p0.connect_id)
            + struct.pack(">H", 0)
            + struct.pack(">BBHHH", 0x01, 0xFF, 0, ack_seq, 0)
        )  # dst peer = SERVER_PEER_ID (0)
        enet.datagram_received(ack_pkt, p0.addr)
        self.assertTrue(p0.established)
        self.assertEqual(enet._unestablished_by_ip["198.51.100.1"], MAX_UNESTABLISHED_PER_IP - 1)
        self.assertEqual(enet._total_unacked, unacked_before_duplicate - 1)

        # A duplicate CONNECT after establishment is a retransmitted handshake, not a new peer:
        # resend the existing VERIFY_CONNECT sequence without changing established/per-IP state.
        established_unacked = enet._total_unacked
        established_peer_count = len(enet._peers)
        established_half_open = dict(enet._unestablished_by_ip)
        enet_outbound.clear()
        send_connect("198.51.100.1", 20000, 0x1000)
        self.assertIs(enet._peers[p0.addr], p0)
        self.assertEqual(len(enet._peers), established_peer_count)
        self.assertTrue(p0.established)
        self.assertEqual(enet._unestablished_by_ip, established_half_open)
        self.assertEqual(enet._total_unacked, established_unacked + 1)
        self.assertEqual(len(enet_outbound), 1)
        self.assertEqual(enet_outbound[0][8:], original_verify_body)
        verify_seq = struct.unpack_from(">H", enet_outbound[0], 10)[0]
        self.assertEqual(verify_seq, original_verify_seq)
        self.assertEqual(next(iter(p0.unacked))[1], original_verify_seq)
        duplicate_ack = (
            struct.pack("<I", p0.connect_id)
            + struct.pack(">H", 0)
            + struct.pack(
                ">BBHHH",
                0x01,
                0xFF,
                0,
                verify_seq,
                0,
            )
        )
        enet.datagram_received(duplicate_ack, p0.addr)
        self.assertTrue(p0.established)
        self.assertEqual(enet._unestablished_by_ip, established_half_open)
        self.assertEqual(enet._total_unacked, established_unacked)

        # Half-open ENet sessions may not trigger transport ACKs, STUN replies, activity refresh,
        # or endpoint observations.
        p_half = enet._peers[("198.51.100.1", 20001)]
        half_probe = b"\xd1\x30" + struct.pack("<II", 77, 1234)
        half_command = struct.pack(">BBHH", 0x86, 0, 1, len(half_probe)) + half_probe
        half_datagram = (
            struct.pack("<I", p_half.connect_id) + struct.pack(">HH", 0x8000, 0x4567) + half_command
        )
        half_last_seen = p_half.last_seen
        enet_outbound.clear()
        enet.datagram_received(half_datagram, p_half.addr)
        self.assertEqual(enet_outbound, [])
        self.assertEqual(p_half.last_seen, half_last_seen)
        self.assertNotIn((77, p_half.addr[0], p_half.addr[1]), enet._observed_stun_endpoints)

        # A matching established peer still may not make arbitrary reliable data elicit an ACK
        # or keep the peer alive; only a well-formed ch0 STUN request enters that response path.
        p0.last_seen = 1.0
        tokens_before_invalid = p0.stun_probe_tokens
        invalid_payload = b"\x99" * 10
        invalid_command = struct.pack(">BBHH", 0x86, 0, 5, len(invalid_payload)) + invalid_payload
        invalid_datagram = (
            struct.pack("<I", p0.connect_id) + struct.pack(">HH", 0x8000, 0x4567) + invalid_command
        )
        enet.datagram_received(invalid_datagram, p0.addr)
        self.assertEqual(enet_outbound, [])
        self.assertEqual(p0.last_seen, 1.0)
        self.assertEqual(p0.stun_probe_tokens, tokens_before_invalid)
        truncated_fragment = (
            struct.pack(">BBHHHIIII", CMD_SEND_FRAGMENT | 0x80, 0, 6, 1, 3, 1, 0, 3, 0) + b"ab"
        )  # declares 3 data bytes but carries only 2
        truncated_fragment_datagram = (
            struct.pack("<I", p0.connect_id)
            + struct.pack(">HH", 0x8000, 0x4567)
            + truncated_fragment
        )
        enet.datagram_received(truncated_fragment_datagram, p0.addr)
        self.assertEqual(enet_outbound, [])
        self.assertEqual(p0.last_seen, 1.0)
        self.assertEqual(p0.stun_probe_tokens, tokens_before_invalid)

        # A new reliable probe reordered behind the latest sequence is still delivered once,
        # while a duplicate retransmission is ACKed but never echoed a second time.
        delivered: list[int] = []
        original_probe_handler = enet._handle_stun_probe
        enet._handle_stun_probe = lambda peer, payload: delivered.append(  # type: ignore[method-assign]
            struct.unpack_from("<I", payload, 2)[0]
        )

        def send_probe(reliable_seq: int, app_seq: int) -> None:
            probe = b"\xd1\x30" + struct.pack("<II", app_seq, 1234)
            command = struct.pack(">BBHH", 0x86, 0, reliable_seq, len(probe)) + probe
            datagram = (
                struct.pack("<I", p0.connect_id) + struct.pack(">HH", 0x8000, 0x4567) + command
            )
            enet.datagram_received(datagram, p0.addr)

        enet_outbound.clear()
        send_probe(2, 102)
        send_probe(4, 104)
        send_probe(3, 103)  # reordered but inside bounded replay window
        send_probe(3, 103)  # duplicate sequence
        self.assertEqual(delivered, [102, 104, 103])
        self.assertEqual(sum(len(packet) == 14 for packet in enet_outbound), 4)
        enet._handle_stun_probe = original_probe_handler  # type: ignore[method-assign]

        # Ten valid probes can emit one ACK plus one echo each; excess fresh probes and duplicate
        # retransmissions are dropped before either output, so the per-peer token bucket bounds
        # transport ACK amplification as well as STUN echoes.
        enet_outbound.clear()
        p0.stun_probe_tokens = STUN_PROBE_BURST
        p0.stun_probe_updated = time.monotonic()
        for offset in range(int(STUN_PROBE_BURST) + 1):
            send_probe(10 + offset, 200 + offset)
        self.assertEqual(sum(len(packet) == 14 for packet in enet_outbound), int(STUN_PROBE_BURST))
        self.assertEqual(sum(len(packet) == 42 for packet in enet_outbound), int(STUN_PROBE_BURST))
        self.assertEqual(len(enet_outbound), int(STUN_PROBE_BURST) * 2)
        transport_ack = next(packet for packet in enet_outbound if len(packet) == 14)
        reliable_echo = next(packet for packet in enet_outbound if len(packet) == 42)
        expected_outbound_prefix = struct.pack("<I", p0.connect_id)
        self.assertEqual(transport_ack[:6], expected_outbound_prefix + struct.pack(">H", 1))
        self.assertEqual(reliable_echo[:6], expected_outbound_prefix + struct.pack(">H", 0x8001))
        send_probe(19, 209)  # duplicate is also rate-limited before transport ACK
        self.assertEqual(len(enet_outbound), int(STUN_PROBE_BURST) * 2)

        now = time.monotonic()
        for peer in enet._peers.values():
            peer.last_seen = now - 6.0  # > 5s unestablished TTL, < 20s established TTL
        enet._expire_peers()
        self.assertEqual(list(enet._peers), [p0.addr])
        p0.last_seen = time.monotonic() - 21.0
        enet._expire_peers()
        self.assertEqual(enet._peers, {})
        self.assertEqual(enet._unestablished_by_ip, {})
        self.assertEqual(enet._total_unacked, 0)

        # DISCONNECT cleanup sends its final untracked reply with the same mixed-endian header.
        send_connect("198.51.100.4", 22000, 0x4000)
        p_disc = enet._peers[("198.51.100.4", 22000)]
        (disc_channel, disc_seq), _disc_verify = next(iter(p_disc.unacked.items()))
        disc_verify_ack = (
            struct.pack("<I", p_disc.connect_id)
            + struct.pack(">H", 0)
            + struct.pack(
                ">BBHHH",
                0x01,
                disc_channel,
                0,
                disc_seq,
                0,
            )
        )
        enet.datagram_received(disc_verify_ack, p_disc.addr)
        self.assertTrue(p_disc.established)
        enet_outbound.clear()
        disc_command = struct.pack(">BBHI", 0x84, 0, 2, 0)  # DISCONNECT | ACK
        disc_datagram = (
            struct.pack("<I", p_disc.connect_id) + struct.pack(">HH", 0x8000, 0x4567) + disc_command
        )
        enet.datagram_received(disc_datagram, p_disc.addr)
        self.assertNotIn(p_disc.addr, enet._peers)
        self.assertEqual(len(enet_outbound), 2)  # transport ACK, then DISCONNECT reply
        expected_disconnect_prefix = struct.pack("<I", p_disc.connect_id) + struct.pack(">H", 1)
        self.assertEqual(enet_outbound[0][:6], expected_disconnect_prefix)
        self.assertEqual(enet_outbound[1][:6], expected_disconnect_prefix)
        self.assertEqual(enet_outbound[1][6:8], bytes((4, 0)))

        # --- F-40: 32103 endpoint validation against TCP peer ---
        observed_stun = SimpleNamespace(
            has_observed_stun_endpoint=lambda seq, ip, port: (
                (seq, ip, port) == (1, "203.0.113.50", 5000)
            )
        )
        hs = GameStartHandshake(
            SimpleNamespace(cfg=ServerConfig(), stun=observed_stun),
            GameRoom(room_no=1, title="t"),
            1,
            on_success=lambda *_: None,
            on_failure=lambda *_: None,
        )
        part = _Participant(
            account="mallory",
            char_name="Mallory",
            conn=SimpleNamespace(peer_ip="203.0.113.50"),
            order=0,
            chief=False,  # type: ignore[arg-type]
        )
        part.stun = StunReport(1, 0, "198.51.100.99", 5000, "8.8.8.8", 5001, 20, 0, 0)
        norm = hs._normalized_endpoint(part)
        self.assertEqual(norm.pub_ip, "203.0.113.50")  # pinned to TCP peer
        self.assertEqual(norm.pub_port, 5000)  # keep only the server-observed NAT port
        self.assertEqual((norm.loc_ip, norm.loc_port), ("", 0))  # spoofed public loc_ip dropped
        self.assertEqual(hs._allowed_ips(part), {"203.0.113.50"})
        part.stun = StunReport(1, 0, "203.0.113.50", 5001, "192.168.1.7", 5001, 20, 0, 0)
        self.assertEqual(hs._normalized_endpoint(part).pub_port, 0)  # forged UDP port fails closed

        part.stun = StunReport(1, 0, "203.0.113.50", 5000, "192.168.1.7", 5001, 20, 0, 0)
        norm = hs._normalized_endpoint(part)
        self.assertEqual(
            (norm.loc_ip, norm.loc_port), ("192.168.1.7", 5001)
        )  # RFC1918 kept for punching
        self.assertEqual(
            hs._allowed_ips(part), {"203.0.113.50"}
        )  # never whitelist LAN loc_ip at public relay
        part.stun = StunReport(1, 0, "203.0.113.50", 5000, "100.64.0.7", 5001, 20, 0, 0)
        self.assertEqual(hs._normalized_endpoint(part).loc_ip, "100.64.0.7")  # CGNAT kept
        part.stun = StunReport(1, 0, "203.0.113.50", 5000, "fd00::7", 5001, 20, 0, 0)
        self.assertEqual(hs._normalized_endpoint(part).loc_ip, "")  # AF_INET client cannot use IPv6
        for invalid_loc in (
            "0.0.0.0",
            "224.0.0.1",
            "192.0.2.1",
            "255.255.255.255",
            "fd00::7",
        ):
            part.stun = StunReport(1, 0, "203.0.113.50", 5000, invalid_loc, 5001, 20, 0, 0)
            self.assertEqual(hs._normalized_endpoint(part).loc_ip, "", invalid_loc)
        part.stun = StunReport(1, 0, "203.0.113.50", 5000, "203.0.113.50", 5000, 20, 0, 0)
        self.assertEqual(
            hs._normalized_endpoint(part).loc_ip, "203.0.113.50"
        )  # direct public IPv4 kept
        part.conn.peer_ip = "::ffff:203.0.113.50"
        norm = hs._normalized_endpoint(part)  # dual-stack TCP peer compares as canonical IPv4
        self.assertEqual((norm.pub_ip, norm.pub_port), ("203.0.113.50", 5000))
        self.assertEqual(hs._allowed_ips(part), {"203.0.113.50"})
        part.conn.peer_ip = "2001:db8::50"
        with self.assertRaisesRegex(HandshakeError, "client P2P backend uses IPv4"):
            hs._normalized_endpoint(part)
        part.conn.peer_ip = "203.0.113.50"

        # 32107 endpoint/count and 32109 speed data are client-reported: validate peer identity,
        # keep only the target peer's known IPs, and bound their influence on routing/election.
        report_hs = GameStartHandshake(
            self.server,
            GameRoom(room_no=9, title="reports"),
            1,
            on_success=lambda *_: None,
            on_failure=lambda *_: None,
        )
        host_part = _Participant(
            account="host",
            char_name="HostChar",
            conn=SimpleNamespace(peer_ip="203.0.113.60"),
            order=0,
            chief=True,  # type: ignore[arg-type]
            stun=StunReport(1, 0, "203.0.113.60", 6000, "192.168.1.60", 6001, 20, 0, 0),
        )
        client_part = _Participant(
            account="client",
            char_name="ClientChar",
            conn=SimpleNamespace(peer_ip="203.0.113.61"),
            order=1,
            chief=False,  # type: ignore[arg-type]
            stun=StunReport(1, 0, "203.0.113.61", 6100, "192.168.1.61", 6101, 25, 0, 0),
        )
        report_hs.parts = {"host": host_part, "client": client_part}
        sanitized = report_hs._normalize_punch_results(
            client_part,
            [
                PeerProbeResult("HostChar", "198.51.100.200", 9999, 8, 80),
            ],
        )
        self.assertEqual(sanitized["HostChar"], PeerProbeResult("HostChar", "", 0, 0, 0))
        sanitized = report_hs._normalize_punch_results(
            client_part,
            [
                PeerProbeResult("HostChar", "203.0.113.60", 6200, 99, -5),
            ],
        )
        self.assertEqual(
            sanitized["HostChar"],
            PeerProbeResult("HostChar", "203.0.113.60", 6200, 8, 0),
        )
        with self.assertRaises(ValueError):
            report_hs._normalize_punch_results(
                client_part,
                [
                    PeerProbeResult("Mallory", "203.0.113.60", 6200, 8, 80),
                ],
            )
        self.assertEqual(
            report_hs._normalize_speed_results(client_part, [("HostChar", 999_999)]),
            {"HostChar": DEFAULT_P2P_BW_KBPS * 1024},
        )
        self.assertEqual(
            report_hs._normalize_speed_results(client_part, [("HostChar", -1)]),
            {"HostChar": 0},
        )

        # --- H-04: room IDs stay positive signed-i32 and wrap without colliding with live rooms ---
        self.server._next_room_no = MAX_ROOM_NO
        self.assertEqual(self.server.allocate_room_no(), MAX_ROOM_NO)
        self.assertEqual(self.server._next_room_no, 1)
        self.server.rooms.update({1: None, 2: None})
        self.server._next_room_no = MAX_ROOM_NO + 1
        self.assertEqual(self.server.allocate_room_no(), 3)
        self.server.rooms.clear()
        self.server._next_room_no = 1

        # --- H-14: ENet tuning defaults remain stable and config reaches the live endpoint ---
        tuned_cfg = ServerConfig(
            host="127.0.0.1",
            port=0,
            p2p_port=0,
            p2p_handshake=False,
            p2p_relay=False,
            db_path="",
            p2p_enet_retransmit_interval=0.5,
            p2p_enet_retransmit_max=3,
            p2p_enet_peer_idle_timeout=30.0,
            p2p_enet_max_peers=8,
            p2p_enet_max_unestablished_per_ip=2,
            p2p_enet_unestablished_idle_timeout=1.5,
        )
        tuned_server = FreeStyleServer(tuned_cfg)
        await tuned_server.start()
        try:
            tuned_enet = tuned_server.stun
            self.assertIsNotNone(tuned_enet)
            assert tuned_enet is not None
            self.assertEqual(
                (
                    tuned_enet.retransmit_interval,
                    tuned_enet.retransmit_max,
                    tuned_enet.peer_idle_timeout,
                    tuned_enet.max_peers,
                    tuned_enet.max_unestablished_per_ip,
                    tuned_enet.unestablished_idle_timeout,
                ),
                (0.5, 3, 30.0, 8, 2, 1.5),
            )
            tuned_enet._send_raw = lambda addr, data: None  # type: ignore[method-assign]
            for idx in range(2):
                cmd = bytearray(40)
                struct.pack_into(">BBH", cmd, 0, 0x82, 0xFF, 1)
                struct.pack_into(">HHI", cmd, 4, 1, 1400, 32768)
                struct.pack_into(">I", cmd, 12, 2)
                struct.pack_into("<I", cmd, 36, 0x3000 + idx)
                tuned_enet._handle_connect(bytes(cmd), 0, ("198.51.100.77", 31000 + idx))
            self.assertEqual(len(tuned_enet._peers), 2)
            cmd = bytearray(40)
            struct.pack_into(">BBH", cmd, 0, 0x82, 0xFF, 1)
            struct.pack_into(">HHI", cmd, 4, 1, 1400, 32768)
            struct.pack_into(">I", cmd, 12, 2)
            struct.pack_into("<I", cmd, 36, 0x3999)
            tuned_enet._handle_connect(bytes(cmd), 0, ("198.51.100.77", 31999))
            self.assertEqual(len(tuned_enet._peers), 2)  # configured per-IP half-open cap
        finally:
            await tuned_server.stop()
        with self.assertRaises(ValueError):
            ENetStunProtocol(max_peers=1, max_unestablished_per_ip=2)
        # Public ServerConfig callers bypass argparse's int()/float() conversion and CLI clamps;
        # reject bools, fractional integer knobs, non-finite values and invalid bounds here too.
        invalid_enet_configs = (
            {"p2p_enet_retransmit_interval": True},
            {"p2p_enet_retransmit_interval": float("nan")},
            {"p2p_enet_retransmit_interval": 10.01},
            {"p2p_enet_retransmit_max": 3.5},
            {"p2p_enet_max_peers": True},
            {"p2p_enet_max_peers": 65_537},
            {"p2p_enet_max_unestablished_per_ip": False},
            {"p2p_enet_max_unestablished_per_ip": 17, "p2p_enet_max_peers": 16},
            {"p2p_enet_unestablished_idle_timeout": "5"},
        )
        for overrides in invalid_enet_configs:
            with (
                self.subTest(invalid_enet_config=overrides),
                self.assertRaisesRegex(ValueError, "invalid P2P ENet settings"),
            ):
                FreeStyleServer(ServerConfig(db_path="", **overrides))
        with self.assertRaisesRegex(ValueError, "retransmit_max must be an integer"):
            ENetStunProtocol(retransmit_max=2.5)

        # H-14 maintenance retries after transient UDP send errors instead of dying with the task.
        maintenance_loop = asyncio.get_running_loop()
        retry_attempts = 0
        second_send = maintenance_loop.create_future()

        def fail_once_then_send(_data: bytes, _addr: tuple[str, int]) -> None:
            nonlocal retry_attempts
            retry_attempts += 1
            if retry_attempts == 1:
                raise OSError("private UDP send details")
            if retry_attempts == 2 and not second_send.done():
                second_send.set_result(None)

        retry_enet = ENetStunProtocol(retransmit_interval=0.05)
        retry_connect = bytearray(40)
        struct.pack_into(">BBH", retry_connect, 0, 0x82, 0xFF, 1)
        struct.pack_into(">HHI", retry_connect, 4, 1, 1400, 32768)
        struct.pack_into(">I", retry_connect, 12, 2)
        struct.pack_into("<I", retry_connect, 36, 0x5151)
        retry_addr = ("198.51.100.77", 32000)
        retry_enet._handle_connect(bytes(retry_connect), 0, retry_addr)
        retry_peer = retry_enet._peers[retry_addr]
        next(iter(retry_peer.unacked.values())).last_sent = time.monotonic() - 1.0
        retry_transport = SimpleNamespace(sendto=fail_once_then_send, close=lambda: None)
        retry_enet.connection_made(retry_transport)
        retry_task = retry_enet._maintain_task
        self.assertIsNotNone(retry_task)
        assert retry_task is not None
        try:
            with self.assertLogs("fs_p2p_enet", level="DEBUG") as send_logs:
                await asyncio.wait_for(second_send, timeout=1.0)
            self.assertEqual(retry_attempts, 2)
            self.assertFalse(retry_task.done())
            self.assertTrue(
                any(
                    "ENet STUN retransmit send failed (OSError)" in line
                    for line in send_logs.output
                )
            )
            self.assertFalse(any("private UDP send details" in line for line in send_logs.output))
        finally:
            retry_enet.close()
            self.assertIsNone(retry_enet._maintain_task)
            await asyncio.gather(retry_task, return_exceptions=True)
            self.assertTrue(retry_task.cancelled())

        # Unexpected maintenance errors are retrieved, class-only logged, and not sent to the
        # event loop's "Task exception was never retrieved" handler.
        failed_enet = ENetStunProtocol()

        def fail_peer_expiry() -> None:
            raise RuntimeError("private maintenance task details")

        failed_enet._expire_peers = fail_peer_expiry  # type: ignore[method-assign]
        unhandled: list[dict[str, Any]] = []
        previous_handler = maintenance_loop.get_exception_handler()
        maintenance_loop.set_exception_handler(lambda _loop, context: unhandled.append(context))
        callback_finished = maintenance_loop.create_future()
        try:
            with self.assertLogs("fs_p2p_enet", level="ERROR") as maintenance_logs:
                failed_enet.connection_made(SimpleNamespace(close=lambda: None))
                failed_task = failed_enet._maintain_task
                self.assertIsNotNone(failed_task)
                assert failed_task is not None
                failed_task.add_done_callback(lambda _task: callback_finished.set_result(None))
                await asyncio.wait_for(callback_finished, timeout=1.0)
            self.assertIsNone(failed_enet._maintain_task)
            self.assertTrue(
                any(
                    "ENet STUN maintenance task failed (RuntimeError)" in line
                    for line in maintenance_logs.output
                )
            )
            self.assertFalse(
                any("private maintenance task details" in line for line in maintenance_logs.output)
            )
            del failed_task
            gc.collect()
            await asyncio.sleep(0)
            self.assertEqual(unhandled, [])
        finally:
            failed_enet.close()
            maintenance_loop.set_exception_handler(previous_handler)

        with self.assertRaises(ValueError):
            FreeStyleServer(ServerConfig(port=65535, db_path=""))  # default UDP port would overflow
        with self.assertRaises(ValueError):
            FreeStyleServer(ServerConfig(p2p_port=65536, db_path=""))
        with self.assertRaises(ValueError):
            FreeStyleServer(ServerConfig(p2p_port=-2, p2p_handshake=False, db_path=""))
        with self.assertRaises(ValueError):
            FreeStyleServer(ServerConfig(p2p_port=-1, db_path=""))  # handshake needs STUN
        with self.assertRaises(ValueError):
            FreeStyleServer(ServerConfig(p2p_advertise_ip="p2p.example", db_path=""))
        with self.assertRaises(ValueError):
            FreeStyleServer(ServerConfig(p2p_net_type=0, db_path=""))
        invalid_direct_p2p = (
            {"p2p_handshake": 1},
            {"p2p_relay": "false"},
            {"p2p_net_type": True},
            {"p2p_net_type": 2.0},
            {"p2p_bw_kbps": True},
            {"p2p_bw_kbps": 1.5},
            {"p2p_bw_kbps": "128"},
            {"p2p_relay_idle_timeout": "180"},
        )
        for overrides in invalid_direct_p2p:
            with (
                self.subTest(invalid_direct_p2p=overrides),
                self.assertRaises(ValueError),
            ):
                FreeStyleServer(ServerConfig(db_path="", **overrides))
        bounded_bw = FreeStyleServer(ServerConfig(db_path="", p2p_bw_kbps=-1))
        self.assertEqual(bounded_bw.cfg.p2p_bw_kbps, 0)
        bounded_bw = FreeStyleServer(ServerConfig(db_path="", p2p_bw_kbps=MAX_P2P_BW_KBPS + 1))
        self.assertEqual(bounded_bw.cfg.p2p_bw_kbps, MAX_P2P_BW_KBPS)
        with self.assertRaises(ValueError):
            FreeStyleServer(ServerConfig(p2p_relay_max_pairs=4097, db_path=""))
        with self.assertRaises(ValueError):
            FreeStyleServer(ServerConfig(p2p_relay_idle_timeout=float("inf"), db_path=""))

        # H-13: direct ServerConfig values must be finite and bounded before they reach
        # asyncio.wait_for()/call_later(); zero only disables the P2P result watchdog.
        handshake_timeout_fields = (
            "handshake_timeout",
            "idle_timeout",
            "p2p_init_timeout",
            "p2p_stun_timeout",
            "p2p_punch_timeout",
            "p2p_speed_timeout",
            "p2p_host_timeout",
            "p2p_client_timeout",
        )
        for timeout_field in (*handshake_timeout_fields, "p2p_result_timeout"):
            invalid_timeout_values = [
                float("nan"),
                float("inf"),
                float("-inf"),
                MAX_SERVER_TIMEOUT_SEC + 1.0,
                -1.0,
                True,
                "1",
            ]
            if timeout_field != "p2p_result_timeout":
                invalid_timeout_values.append(0.0)
            for invalid_timeout in invalid_timeout_values:
                with self.subTest(timeout_field=timeout_field, value=invalid_timeout):
                    with self.assertRaisesRegex(ValueError, timeout_field):
                        FreeStyleServer(
                            ServerConfig(
                                db_path="",
                                **{timeout_field: invalid_timeout},
                            )
                        )
        bounded_timeouts = {field: MIN_SERVER_TIMEOUT_SEC for field in handshake_timeout_fields}
        bounded_timeouts["p2p_result_timeout"] = 0.0
        bounded = FreeStyleServer(ServerConfig(db_path="", **bounded_timeouts))
        self.assertEqual(bounded.cfg.p2p_result_timeout, 0.0)
        for timeout_field in handshake_timeout_fields:
            self.assertEqual(getattr(bounded.cfg, timeout_field), MIN_SERVER_TIMEOUT_SEC)
        maximum_timeouts = {field: MAX_SERVER_TIMEOUT_SEC for field in handshake_timeout_fields}
        maximum_timeouts["p2p_result_timeout"] = MAX_SERVER_TIMEOUT_SEC
        max_bounded = FreeStyleServer(ServerConfig(db_path="", **maximum_timeouts))
        self.assertEqual(max_bounded.cfg.p2p_result_timeout, MAX_SERVER_TIMEOUT_SEC)

        # Direct ServerConfig construction bypasses argparse; reject coercions on every
        # security-sensitive / timer / wire-visible scalar before any DB or listener opens.
        invalid_direct_config = (
            {"strict_version": "false"},
            {"request_stat_report": 1},
            {"allow_remote_open_login": "yes"},
            {"host": None},
            {"port": True},
            {"game_port": 65_536},
            {"client_version": "A187FC0631150D53"},
            {"auth_mode": "other"},
            {"gm_accounts": "admin"},
            {"db_path": b""},
            {"initial_bp": True},
            {"initial_bp": MAX_CURRENCY_I32 + 1},
            {"initial_sp": MAX_CURRENCY_I32 + 1},
            {"redirect_ttl": float("nan")},
            {"game_duration": "0"},
            {"save_interval": -1.0},
            {"chat_min_interval": float("inf")},
            {"stat_collect_timeout": float("nan")},
            {"max_match_play_sec": float("inf")},
            {"max_stat_per_min": True},
            {"max_match_team_score": False},
            {"room_max_players": 2.0},
        )
        for overrides in invalid_direct_config:
            options = {"db_path": ""}
            options.update(overrides)
            with self.subTest(direct_config=overrides), self.assertRaises(ValueError):
                FreeStyleServer(ServerConfig(**options))
        with self.assertRaisesRegex(ValueError, "non-finite match cap"):
            FreeStyleServer(
                ServerConfig(
                    db_path="",
                    max_stat_per_min=1e308,
                    max_match_play_sec=MAX_SERVER_TIMEOUT_SEC,
                )
            )
        max_balance_cfg = FreeStyleServer(
            ServerConfig(
                db_path="",
                initial_bp=MAX_CURRENCY_I32,
                initial_sp=MAX_CURRENCY_I32,
            )
        )
        self.assertEqual(
            (max_balance_cfg.cfg.initial_bp, max_balance_cfg.cfg.initial_sp),
            (MAX_CURRENCY_I32, MAX_CURRENCY_I32),
        )
        zero_balance_cfg = FreeStyleServer(ServerConfig(db_path="", initial_bp=-1, initial_sp=-50))
        self.assertEqual((zero_balance_cfg.cfg.initial_bp, zero_balance_cfg.cfg.initial_sp), (0, 0))

        currency_char = CharSummary(name="Currency", bp=MAX_CURRENCY_I32, sp=MAX_CURRENCY_I32)
        self.assertEqual(
            struct.unpack_from("<ii", build_6011(currency_char), 51),
            (MAX_CURRENCY_I32, MAX_CURRENCY_I32),
        )
        self.assertEqual(
            struct.unpack("<3i", build_6077(MAX_CURRENCY_I32, MAX_CURRENCY_I32)),
            (0, MAX_CURRENCY_I32, MAX_CURRENCY_I32),
        )
        with self.assertRaisesRegex(ValueError, "signed-i32 maximum"):
            build_6011(replace(currency_char, bp=MAX_CURRENCY_I32 + 1))
        with self.assertRaisesRegex(ValueError, "signed-i32 maximum"):
            build_6011(replace(currency_char, sp=MAX_CURRENCY_I32 + 1))
        with self.assertRaisesRegex(ValueError, "signed-i32 maximum"):
            build_6077(MAX_CURRENCY_I32 + 1, 0)
        with self.assertRaisesRegex(ValueError, "signed-i32 maximum"):
            build_6077(0, MAX_CURRENCY_I32 + 1)
        with self.assertRaisesRegex(ValueError, "signed-i32 maximum"):
            build_6039_user_info("Currency", sp=MAX_CURRENCY_I32 + 1)
        with self.assertRaisesRegex(ValueError, "signed-i32 maximum"):
            build_6039_user_info("Currency", bp=MAX_CURRENCY_I32 + 1)

        with self.assertRaisesRegex(SystemExit, "--p2p-stun-timeout.*finite"):
            main(["--p2p-stun-timeout", "nan"])
        with self.assertRaisesRegex(SystemExit, "--p2p-client-timeout.*86400"):
            main(["--p2p-client-timeout", str(MAX_SERVER_TIMEOUT_SEC + 1)])

        # A failed UDP bind occurs after TCP listeners and the periodic-save timer are live.
        # Startup must close all partial resources and preserve the original bind exception.
        occupied_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        occupied_udp.bind(("127.0.0.1", 0))
        with tempfile.TemporaryDirectory() as tmp:
            failed_start = FreeStyleServer(
                ServerConfig(
                    host="127.0.0.1",
                    port=0,
                    p2p_port=occupied_udp.getsockname()[1],
                    p2p_handshake=False,
                    p2p_relay=False,
                    save_interval=1.0,
                    db_path=str(Path(tmp) / "startup-rollback.db"),
                )
            )
            try:
                with self.assertRaises(OSError):
                    await failed_start.start()
                self.assertEqual(failed_start._servers, [])
                self.assertIsNone(failed_start.stun)
                self.assertIsNone(failed_start._save_timer)
                assert failed_start.store is not None
                self.assertIsNone(failed_start.store._conn)
                probe_server = await asyncio.start_server(
                    lambda _r, _w: None,
                    host="127.0.0.1",
                    port=failed_start.cfg.port,
                )
                probe_server.close()
                await probe_server.wait_closed()
            finally:
                await failed_start.stop()
                occupied_udp.close()

        tcp_only = FreeStyleServer(
            ServerConfig(
                p2p_port=-1,
                p2p_handshake=False,
                p2p_relay=False,
                db_path="",
            )
        )
        self.assertEqual(tcp_only.cfg.resolved_p2p_port, -1)
        with self.assertRaises(ValueError):
            P2PRelayManager("127.0.0.1", "127.0.0.1", max_pairs=4097)
        with self.assertRaises(ValueError):
            P2PRelayManager("127.0.0.1", "127.0.0.1", max_packet=MAX_DATAGRAM_SIZE + 1)

        # --- H-13/H-16: CLI flags parse & all ServerConfig fields use the CLI builder ---
        self.assertEqual(ServerConfig().max_characters_per_account, MAX_CHARACTER_SLOTS)
        with self.assertRaises(ValueError):
            FreeStyleServer(
                ServerConfig(max_characters_per_account=MAX_CHARACTER_SLOTS + 1, db_path="")
            )
        ns = build_arg_parser().parse_args(
            [
                "--handshake-timeout",
                "4.5",
                "--idle-timeout",
                "90",
                "--p2p-net-type",
                "2",
                "--p2p-init-timeout",
                "3",
                "--p2p-stun-timeout",
                "6",
                "--p2p-punch-timeout",
                "7",
                "--p2p-speed-timeout",
                "2.5",
                "--p2p-host-timeout",
                "8",
                "--p2p-client-timeout",
                "11",
                "--p2p-enet-retransmit-interval",
                "0.5",
                "--p2p-enet-retransmit-max",
                "3",
                "--p2p-enet-peer-idle-timeout",
                "30",
                "--p2p-enet-max-peers",
                "8",
                "--p2p-enet-max-half-open-per-ip",
                "2",
                "--p2p-enet-half-open-idle-timeout",
                "1.5",
                "--room-maps",
                "5,7,11",
                "--default-char-type",
                "4",
                "--default-char-position",
                "2",
                "--default-char-height",
                "200",
            ]
        )
        self.assertEqual(
            (
                ns.handshake_timeout,
                ns.idle_timeout,
                ns.p2p_net_type,
                ns.p2p_init_timeout,
                ns.p2p_stun_timeout,
                ns.p2p_punch_timeout,
                ns.p2p_speed_timeout,
                ns.p2p_host_timeout,
                ns.p2p_client_timeout,
                ns.p2p_enet_retransmit_interval,
                ns.p2p_enet_retransmit_max,
                ns.p2p_enet_peer_idle_timeout,
                ns.p2p_enet_max_peers,
                ns.p2p_enet_max_half_open_per_ip,
                ns.p2p_enet_half_open_idle_timeout,
                ns.room_maps,
                ns.default_char_type,
                ns.default_char_position,
                ns.default_char_height,
            ),
            (
                4.5,
                90.0,
                2,
                3.0,
                6.0,
                7.0,
                2.5,
                8.0,
                11.0,
                0.5,
                3,
                30.0,
                8,
                2,
                1.5,
                (5, 7, 11),
                4,
                2,
                200,
            ),
        )
        tree = ast.parse(Path("server/fs_server.py").read_text())
        cfg_cls = next(
            n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ServerConfig"
        )
        cfg_fields = {
            st.target.id
            for st in cfg_cls.body
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name)
        }
        main_fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
        config_builder = next(
            n
            for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name == "_build_server_config_from_args"
        )
        main_builder_call = next(
            n
            for n in ast.walk(main_fn)
            if isinstance(n, ast.Call)
            and getattr(n.func, "id", "") == "_build_server_config_from_args"
        )
        ctor = next(
            n
            for n in ast.walk(config_builder)
            if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "ServerConfig"
        )
        self.assertEqual(cfg_fields - {k.arg for k in ctor.keywords}, set())
        self.assertEqual(len(main_builder_call.args), 1)
        self.assertEqual(
            len(cfg_fields), 67
        )  # F-43 remote open-login policy + F-42 resources and prior config fields
        self.assertEqual(
            (
                ServerConfig().default_char_type,
                ServerConfig().default_char_position,
                ServerConfig().default_char_height,
            ),
            (DEFAULT_CHAR_TYPE, DEFAULT_CHAR_POSITION, DEFAULT_CHAR_HEIGHT_CM),
        )
        default_cli = build_arg_parser().parse_args([])
        self.assertEqual(
            (
                default_cli.default_char_type,
                default_cli.default_char_position,
                default_cli.default_char_height,
                default_cli.no_auto_create_char,
            ),
            (DEFAULT_CHAR_TYPE, DEFAULT_CHAR_POSITION, DEFAULT_CHAR_HEIGHT_CM, False),
        )
        self.assertTrue(
            build_arg_parser().parse_args(["--no-auto-create-char"]).no_auto_create_char
        )
        self.assertEqual(
            (CharSummary().char_type, CharSummary().position, CharSummary().height),
            (DEFAULT_CHAR_TYPE, DEFAULT_CHAR_POSITION, DEFAULT_CHAR_HEIGHT_CM),
        )
        lobby_record = build_6017_add_user("Template")
        self.assertEqual(
            struct.unpack_from("<3i", lobby_record, 49),
            (DEFAULT_CHAR_POSITION, DEFAULT_CHAR_TYPE, 0),
        )
        self.assertEqual(struct.unpack_from("<i", lobby_record, 61)[0], DEFAULT_CHAR_HEIGHT_CM)
        self.assertEqual(
            struct.unpack_from("<8i", build_8037_sub0()),
            (
                0,
                DEFAULT_CHAR_POSITION,
                DEFAULT_CHAR_TYPE,
                0,
                MIN_CHAR_HEIGHT_CM,
                MAX_CHAR_HEIGHT_CM,
                DEFAULT_CHAR_HEIGHT_CM,
                300,
            ),
        )
        p8044 = struct.unpack("<26i", build_8044())
        self.assertEqual(
            p8044[:4],
            (0, DEFAULT_CHAR_HEIGHT_CM, MIN_CHAR_HEIGHT_CM, MAX_CHAR_HEIGHT_CM),
        )
        for invalid_char_type in (0, 6, True, 1.0):
            with (
                self.subTest(char_type=invalid_char_type),
                self.assertRaises(ValueError),
            ):
                CharSummary(char_type=invalid_char_type)
        self.assertEqual(validate_default_char_template(5, 2, MAX_CHAR_HEIGHT_CM), (5, 2, 200))
        self.assertEqual(validate_default_char_template(1, 0, MIN_CHAR_HEIGHT_CM), (1, 0, 160))
        # Explicit Win9 input normalization is a separate, unverified compatibility policy.
        for raw_height, expected_height in (
            (119, 180),
            (120, 160),
            (160, 160),
            (180, 180),
            (200, 200),
            (220, 200),
            (221, 180),
            (True, 180),
        ):
            self.assertEqual(normalize_create_char_height_cm(raw_height), expected_height)
        for template in (
            (0, 0, 180),
            (6, 0, 180),
            (1, 3, 180),
            (1, 0, 159),
            (1, 0, 201),
            (True, 0, 180),
            (1, False, 180),
            (1, 0, True),
            (1, 0, 180.0),
        ):
            with (
                self.subTest(default_char_template=template),
                self.assertRaises(ValueError),
            ):
                FreeStyleServer(
                    ServerConfig(
                        default_char_type=template[0],
                        default_char_position=template[1],
                        default_char_height=template[2],
                        db_path="",
                    )
                )
        with contextlib.redirect_stderr(io.StringIO()):
            for option, value in (
                ("--default-char-type", "0"),
                ("--default-char-position", "3"),
                ("--default-char-height", "201"),
            ):
                with self.assertRaises(SystemExit):
                    build_arg_parser().parse_args([option, value])

        # H-03: opt-in template values configure both sync/setup and async account creation;
        # their default outfit still goes through the character-specific asset filter.
        template_server = FreeStyleServer(
            ServerConfig(
                db_path="",
                default_char_type=4,
                default_char_position=2,
                default_char_height=200,
            )
        )
        sync_template = template_server.get_or_create_account("template_sync", "127.0.0.1").chars[0]
        async_template = (
            await template_server.get_or_create_account_async("template_async", "127.0.0.1")
        ).chars[0]
        for char in (sync_template, async_template):
            self.assertEqual((char.char_type, char.position, char.height), (4, 2, 200))
            self.assertEqual(char.items, default_items(4))

        no_auto_server = FreeStyleServer(ServerConfig(db_path="", auto_create_char=False))
        self.assertEqual(no_auto_server.get_or_create_account("sync_empty", "127.0.0.1").chars, [])
        self.assertEqual(
            (await no_auto_server.get_or_create_account_async("async_empty", "127.0.0.1")).chars,
            [],
        )

        # An existing empty account follows the same opt-out; enabling the compatibility
        # policy later may materialize the private template, but this is not official behavior.
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "empty-template.db")
            common = dict(
                host="127.0.0.1",
                port=0,
                p2p_port=-1,
                p2p_relay=False,
                p2p_handshake=False,
                db_path=db_path,
                save_interval=0,
            )
            seed_server = FreeStyleServer(ServerConfig(**common, auto_create_char=False))
            await seed_server.start()
            try:
                seeded = await seed_server.get_or_create_account_async("emptytemplate", "127.0.0.1")
                self.assertEqual(seeded.chars, [])
            finally:
                await seed_server.stop()

            no_auto_reload = FreeStyleServer(ServerConfig(**common, auto_create_char=False))
            await no_auto_reload.start()
            try:
                self.assertEqual(no_auto_reload.accounts["emptytemplate"].chars, [])
            finally:
                await no_auto_reload.stop()

            auto_reload = FreeStyleServer(
                ServerConfig(
                    **common,
                    auto_create_char=True,
                    default_char_type=4,
                    default_char_position=2,
                    default_char_height=200,
                )
            )
            await auto_reload.start()
            try:
                restored = auto_reload.accounts["emptytemplate"].chars[0]
                self.assertEqual(
                    (restored.char_type, restored.position, restored.height),
                    (4, 2, 200),
                )
                self.assertEqual(restored.items, default_items(4))
            finally:
                await auto_reload.stop()

        # SQLite NOCASE folds ASCII only, while server name policy uses Unicode casefold.
        # A two-pass startup load must see a later account's Greek CP950 character before
        # auto-creating the earlier empty account's configured name.
        with tempfile.TemporaryDirectory() as tmp:
            unicode_db = str(Path(tmp) / "unicode-name-collision.db")
            seed_store = AccountStore(unicode_db)
            seed_store.open()
            from server.fs_server import AccountSession

            seed_store.save_account(
                AccountSession(
                    account="empty_first",
                    uid=1001,
                    ticket=b"A" * 36,
                    chars=[],
                )
            )
            seed_store.save_account(
                AccountSession(
                    account="named_later",
                    uid=1002,
                    ticket=b"B" * 36,
                    chars=[CharSummary(char_id=2, name="ΑΒΓΔ")],
                )
            )
            seed_store.close()
            unicode_server = FreeStyleServer(
                ServerConfig(
                    db_path=unicode_db,
                    auto_create_char=True,
                    default_char_name="αβγδ",
                    p2p_port=-1,
                    p2p_handshake=False,
                    p2p_relay=False,
                )
            )
            try:
                unicode_server._load_from_store()
                generated = unicode_server.accounts["empty_first"].chars[0].name
                existing = unicode_server.accounts["named_later"].chars[0].name
                self.assertNotEqual(generated.casefold(), existing.casefold())
                self.assertNotEqual(generated, "αβγδ")
            finally:
                assert unicode_server.store is not None
                unicode_server.store.close()

        ap = build_arg_parser()
        cli = ap.parse_args(
            [
                "--initial-bp",
                "7500",
                "--initial-sp",
                "25",
                "--channels-json",
                "ch.json",
                "--max-characters",
                "2",
            ]
        )
        self.assertEqual(
            (cli.initial_bp, cli.initial_sp, cli.channels_json, cli.max_characters),
            (7500, 25, "ch.json", 2),
        )

        # --- storage CLI: passwd --create validates account name & avoids char-name collision ---
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "cli.db")
            too_high_db = str(Path(tmp) / "too-high.db")
            with contextlib.redirect_stdout(io.StringIO()) as too_high_out:
                rc_high_iters = storage_mod.main(
                    [
                        "--db",
                        too_high_db,
                        "passwd",
                        "cli_user",
                        "--create",
                        "--iterations",
                        str(MAX_PBKDF2_ITERS + 1),
                    ]
                )
            self.assertEqual(rc_high_iters, 2)
            self.assertIn("local maximum", too_high_out.getvalue())
            self.assertFalse(
                Path(too_high_db).exists(),
                "invalid KDF configuration must not create/open the DB",
            )
            with patch.object(
                storage_mod.getpass,
                "getpass",
                side_effect=AssertionError("must validate before prompting"),
            ):
                rc_bad = storage_mod.main(["--db", db, "passwd", "guest_1", "--create"])
            self.assertEqual(rc_bad, 2)
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    storage_mod._build_cli().parse_args(
                        [
                            "passwd",
                            "cli_user",
                            "--password",
                            "pw",
                        ]
                    )
                with self.assertRaises(SystemExit):
                    storage_mod._build_cli().parse_args(
                        [
                            "ban",
                            "cli_user",
                            "--reason",
                            "private moderation details",
                        ]
                    )
            if os.name == "posix":
                os.chmod(db, 0o644)
            st = AccountStore(db)
            st.open()
            if os.name == "posix":
                for sensitive_file in (db, db + "-wal", db + "-shm"):
                    self.assertEqual(
                        stat.S_IMODE(os.stat(sensitive_file).st_mode),
                        0o600,
                        f"SQLite credential file must be owner-only: {sensitive_file}",
                    )
            try:
                self.assertFalse(st.account_exists("guest_1"))
                next_uid, _ = st.counters()
                # Pre-occupy Player_{next_uid} so the next --create would collide without fix.
                st.unique_char_name("seed")
                uid0 = st.reserve_uid()
                from server.fs_server import AccountSession

                seed = AccountSession(
                    account="seed",
                    uid=uid0,
                    ticket=b"A" * 36,
                    chars=[
                        CharSummary(char_id=st.reserve_char_id(), name=f"Player_{next_uid + 1}"),
                        CharSummary(char_id=st.reserve_char_id(), name="測" * 7),
                    ],
                )
                st.save_account(seed)
                self.assertEqual(st.unique_char_name("測" * 8), "測" * 6 + "2")
            finally:
                st.close()
            with patch("sys.stdin", io.StringIO("pw\n")):
                with patch.object(
                    storage_mod.getpass,
                    "getpass",
                    side_effect=AssertionError("stdin mode must not prompt"),
                ):
                    rc_ok = storage_mod.main(
                        [
                            "--db",
                            db,
                            "passwd",
                            "cli_user",
                            "--create",
                            "--password-stdin",
                        ]
                    )
            self.assertEqual(rc_ok, 0)
            with patch.object(storage_mod.getpass, "getpass", side_effect=["pw2", "pw2"]) as prompt:
                rc_update = storage_mod.main(["--db", db, "passwd", "cli_user"])
            self.assertEqual(rc_update, 0)
            self.assertEqual(prompt.call_count, 2)
            rc_default_ban = storage_mod.main(["--db", db, "ban", "cli_user"])
            self.assertEqual(rc_default_ban, 0)
            st_default = AccountStore(db)
            st_default.open()
            try:
                default_rows = {r["account"]: r for r in st_default.load_all()}
                self.assertEqual(default_rows["cli_user"]["ban_reason"], DEFAULT_BAN_REASON)
            finally:
                st_default.close()
            with patch(
                "sys.stdin",
                SimpleNamespace(
                    isatty=lambda: True,
                    readline=lambda: self.fail("must not read from a TTY"),
                ),
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc_tty_reason = storage_mod.main(
                        [
                            "--db",
                            db,
                            "ban",
                            "cli_user",
                            "--reason-stdin",
                        ]
                    )
            self.assertEqual(rc_tty_reason, 2)
            for invalid_reason in ("\n", "private\x00reason\n"):
                with patch("sys.stdin", io.StringIO(invalid_reason)):
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc_bad_reason = storage_mod.main(
                            [
                                "--db",
                                db,
                                "ban",
                                "cli_user",
                                "--reason-stdin",
                            ]
                        )
                self.assertEqual(rc_bad_reason, 2)
            with patch("sys.stdin", io.StringIO("private moderation details\n")):
                rc_ban = storage_mod.main(
                    [
                        "--db",
                        db,
                        "ban",
                        "cli_user",
                        "--reason-stdin",
                    ]
                )
            self.assertEqual(rc_ban, 0)
            st2 = AccountStore(db)
            st2.open()
            try:
                rows = {r["account"]: r for r in st2.load_all()}
                self.assertEqual(rows["cli_user"]["chars"][0].name, f"Player_{next_uid + 1}2")
                self.assertEqual(rows["cli_user"]["ban_reason"], "private moderation details")
                self.assertTrue(
                    verify_password(
                        "pw2",
                        rows["cli_user"]["pw_salt"],
                        rows["cli_user"]["pw_hash"],
                        rows["cli_user"]["pw_iters"],
                    )
                )
            finally:
                st2.close()

    # -- R13: M-16 / M-18 / F-23 / M-11 / F-19 / F-20 / F-26 / F-27 / M-17 / D-17 --

    @staticmethod
    def _create8036(
        name: str,
        *,
        pos: int = 0,
        ctype: int = 1,
        face_idx: int = 8,
        height: int = 180,
        team: int = 300,
        sp_type: int = 0,
    ) -> bytes:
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
    def _create8036_raw_name(raw_name: bytes) -> bytes:
        """Build a commit with exact name-field bytes (including a full non-NUL 15B field)."""
        if len(raw_name) > 15:
            raise ValueError("8036 name field is exactly 15 bytes")
        p = bytearray(SmokeTest._create8036("WireName"))
        p[8:23] = raw_name.ljust(15, b"\x00")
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

            # Table B: 8310 keeps an empty-account dormancy/VIP panel well-formed but grants nothing.
            before_empty_state = (
                acct.points,
                acct.cash,
                len(acct.chars),
                acct.trophies,
            )
            c.send(8310, b"")
            self.assertEqual(await c.expect(6222), build_6222(0, acct.trophies))
            self.assertEqual(await c.expect(6220), build_6220(0))
            self.assertEqual(
                (acct.points, acct.cash, len(acct.chars), acct.trophies),
                before_empty_state,
            )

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
                ("AB", -3),
                ("Bad Name", -7),
                ("Bad?Name", -5),
                ("System", -4),
                ("HeroFuck", -4),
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
            self.assertEqual(
                (hero.position, hero.height, hero.face, hero.bp, hero.sp),
                (2, 184, 0, 5000, 0),
            )
            self.assertTrue(hero.owned_items)
            self.assertTrue(
                all(o.item_uid >= INITIAL_ITEM_UID and o.equipped for o in hero.owned_items)
            )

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

            # H-16: operators may lower (not raise above 3) the account creation cap.
            self.server.cfg.max_characters_per_account = 2
            fresh.send(6134, b"")
            slots = await fresh.expect(6135)
            self.assertEqual(struct.unpack("<4i", slots)[:2], (0, 1))
            self.assertEqual(struct.unpack("<6i", await fresh.expect(8498)), (0, 0, 0, 1, 0, 0))
            for nm in ("PolicyOne", "PolicyTwo"):
                fresh.send(8036, self._create8036(nm))
                self.assertEqual(struct.unpack("<2i", await fresh.expect(8037)), (2, 1), nm)
            fresh.send(8036, self._create8036("PolicyThree"))
            self.assertEqual(struct.unpack("<2i", await fresh.expect(8037)), (2, -10))
            fresh.send(6134, b"")
            slots = await fresh.expect(6135)
            self.assertEqual(struct.unpack("<4i", slots)[:2], (2, 0))
            self.assertEqual(struct.unpack("<6i", await fresh.expect(8498)), (0, 0, 0, 1, 0, 0))

    async def test_r13_itemshop_and_myitemshop(self) -> None:
        """M-11 ItemShop/MyItemShop, D-12 quote/lock flow, shop isolation and persistence."""
        import xml.etree.ElementTree as ET

        # Full product-asset census: XOR-wrapped XML must be decoded as CP950 before
        # ElementTree sees it. Keep the one source-malformed, non-shop BML fail-closed.
        product_paks = sorted(
            p
            for p in ROOT.glob("*.pak")
            if p.name.casefold().startswith("item") and p.name.casefold() != "item_text.pak"
        )
        bml_count = 0
        malformed_bml: list[tuple[str, str]] = []
        cp950_asset: tuple[bytes, ET.Element] | None = None
        for archive in product_paks:
            for name, raw in iter_entries(str(archive)):
                if not re.fullmatch(r"i\d+\.bml", name, re.IGNORECASE):
                    continue
                bml_count += 1
                decoded = _decode_bml(raw)
                try:
                    root = ET.fromstring(decoded)
                except ET.ParseError:
                    malformed_bml.append((archive.name.casefold(), name.casefold()))
                    continue
                if archive.name.casefold() == "item.pak" and name.casefold() == "i2411121.bml":
                    cp950_asset = (raw, root)
        self.assertEqual(len(product_paks), 212)
        self.assertEqual(bml_count, 9479)
        self.assertEqual(malformed_bml, [("item50.pak", "i2216173.bml")])
        if cp950_asset is None:
            self.fail("expected CP950 product BML i2411121.bml")
        encoded_bml, bml_root = cp950_asset
        self.assertEqual(bml_root.findtext("channel"), "8")
        self.assertIn("＊", bml_root.findtext(".//mesh") or "")
        with self.assertRaises(ET.ParseError):
            ET.fromstring(_decode_bml(encoded_bml).encode(ENCODING))

        # The client text tables contain identifiers/names/descriptions only; no
        # price or requirement-level data can be safely imported from these PAKs.
        for archive_name, table_name, expected_header in (
            (
                "item_text.pak",
                "itemshop.txt",
                ["ItemCode", "PakNum", "ItemName", "Comment"],
            ),
            (
                "text_data.pak",
                "skillshop.txt",
                ["SkillNo", "Kind", "Name", "Comment", "Description"],
            ),
            ("text_data.pak", "trainingshop.txt", ["TrainingNo", "Name", "Comment"]),
        ):
            archive_path = ROOT / archive_name
            table_bytes = next(
                raw
                for name, raw in iter_entries(str(archive_path))
                if name.casefold() == table_name.casefold()
            )
            header = table_bytes.decode(ENCODING).splitlines()[0].split("\t")
            self.assertEqual(header, expected_header, f"{archive_name}:{table_name}")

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
                if (
                    pid == 6017
                    and struct.unpack_from("<i", pl, 0)[0] == 1
                    and read_cstr(pl[8:23]) == "WatchMan"
                ):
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
            self.assertEqual(
                (struct.unpack_from("<ii", rm, 0), read_cstr(rm[8:23])),
                ((3, 0), "ShopHero"),
            )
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
                    gate = struct.unpack_from("<i", e, 93)[0]  # S[36] = 49 + 11*4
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
            female_only = next(
                it for it in cat.items.values() if it.valid_types and it.valid_types <= {4, 5}
            )
            a.send(
                6069,
                struct.pack("<iiiBi", 2, female_only.code, female_only.coin_opt, 0, 0),
            )
            self.assertEqual(
                struct.unpack("<4i", await a.expect(6070)),
                (2, -4, female_only.code, -1),
            )
            sp_item = next(
                it
                for it in cat.items.values()
                if 1 in it.valid_types and it.coin_opt == 1 and it.req_level <= 10
            )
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
            by_code: dict[int, tuple[int, int, int, int]] = {}
            for i in range(cnt66):
                uid_e, code_e, d8_e, d12_e, eq_e = struct.unpack_from("<iiiHi", p66, 16 + 39 * i)
                by_code[code_e] = (uid_e, d8_e, d12_e, eq_e)
            for code_e in (321401, 321402):
                self.assertEqual(
                    by_code[code_e][1], cat.items[code_e].sell_bp
                )  # quote matches local BP refund
                self.assertEqual(by_code[code_e][2], 0)  # d12: item is initially unlocked
            uid1 = by_code[321401][0]
            uid2 = by_code[321402][0]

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

            # Sell unequipped 321401 -> +sell_bp (3000//5 = 600), capped at the signed-i32 wire ceiling.
            sell_refund = cat.items[321401].sell_bp
            acct.replace_selected_char(
                replace(
                    acct.current_char(),
                    bp=MAX_CURRENCY_I32 - sell_refund + 1,
                )
            )
            a.send(6069, struct.pack("<4i", 4, uid1, 0, 0))
            self.assertEqual(struct.unpack("<4i", await a.expect(6070)), (4, 0, 321401, -1))
            bp_after = MAX_CURRENCY_I32
            self.assertEqual(struct.unpack("<3i", await a.expect(6077)), (0, 0, bp_after))
            self.assertEqual(acct.current_char().bp, MAX_CURRENCY_I32)
            await a.expect(6011)
            await a.expect(6096)

            # D-12: 6213 irreversibly locks the owned item; 6214{0} triggers a 6065 refresh.
            a.send(6213, struct.pack("<2i", uid2, 321402))
            self.assertEqual(struct.unpack("<i", await a.expect(6214)), (0,))
            a.send(6065, struct.pack("<3i", 2, 0, 0))
            p66_locked = await a.expect(6066)
            locked_row = None
            cnt_locked = struct.unpack_from("<i", p66_locked, 12)[0]
            for i in range(cnt_locked):
                uid_e, code_e, quote_e, lock_e, eq_e = struct.unpack_from(
                    "<iiiHi", p66_locked, 16 + 39 * i
                )
                if code_e == 321402:
                    locked_row = (uid_e, quote_e, lock_e, eq_e)
                    break
            self.assertIsNotNone(locked_row)
            self.assertEqual(locked_row, (uid2, cat.items[321402].sell_bp, 1, 1))
            # Repeated lock is idempotent; a mismatched UID/code pair cannot target another row.
            a.send(6213, struct.pack("<2i", uid2, 321402))
            self.assertEqual(struct.unpack("<i", await a.expect(6214)), (0,))
            a.send(6213, struct.pack("<2i", uid2, 321401))
            self.assertEqual(struct.unpack("<i", await a.expect(6214)), (-1,))
            bp_before_locked_sale = acct.current_char().bp
            a.send(6069, struct.pack("<4i", 4, uid2, 0, 0))
            self.assertEqual(self._parse_6070_chain(await a.expect(6070)), [(4, -1, 321402, 0)])
            self.assertEqual(acct.current_char().bp, bp_before_locked_sale)
            self.assertTrue(
                next(o for o in acct.current_char().owned_items if o.item_uid == uid2).locked
            )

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
            self.assertTrue(codes_owned[321402].locked)
            self.assertEqual(re_s.equipped_item(4), 321402)
            all_uids = [
                o.item_uid
                for c in self.server.accounts.values()
                for ch in c.chars
                for o in ch.owned_items
            ]
            self.assertEqual(len(all_uids), len(set(all_uids)))

    async def test_h30_private_shop_policy_overlay(self) -> None:
        """H-30: strict private overrides flow through item/skill quotes and transactions."""
        base = load_catalog()
        base_item = base.items[321401]
        base_skill = base.skills[(1, 1)]
        policy = {
            "version": 1,
            "items": [{"code": 321401, "price_bp": 4500, "price_sp": 0, "req_level": 20}],
            "skills": [
                {
                    "type": 1,
                    "id": 1,
                    "price_bp": 0,
                    "price_sp": 25,
                    "req_level": 20,
                    "req_id": 0,
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            policy_path = Path(tmp) / "shop-policy.json"
            policy_path.write_text(json.dumps(policy), encoding="utf-8")
            parsed = build_arg_parser().parse_args(["--shop-policy-json", str(policy_path)])
            self.assertEqual(parsed.shop_policy_json, str(policy_path))
            await self._restart_server(
                db_path=str(Path(tmp) / "shop.db"), shop_policy_json=str(policy_path)
            )

            catalog = self.server.catalog
            self.assertEqual(
                (
                    catalog.items[321401].price_bp,
                    catalog.items[321401].price_sp,
                    catalog.items[321401].req_level,
                    catalog.items[321401].sell_bp,
                ),
                (4500, 0, 20, 900),
            )
            self.assertEqual(
                (
                    catalog.skills[(1, 1)].price_bp,
                    catalog.skills[(1, 1)].price_sp,
                    catalog.skills[(1, 1)].req_level,
                    catalog.skills[(1, 1)].req_id,
                ),
                (0, 25, 20, 0),
            )
            self.assertEqual((base.items[321401], base.skills[(1, 1)]), (base_item, base_skill))
            self.assertEqual(
                (load_catalog().items[321401], load_catalog().skills[(1, 1)]),
                (base_item, base_skill),
            )

            invalid_policies: list[tuple[str, object]] = [
                ("bad-version.json", {"version": True}),
                (
                    "missing-price.json",
                    {"version": 1, "items": [{"code": 321401, "price_bp": 1}]},
                ),
                (
                    "no-positive-price.json",
                    {
                        "version": 1,
                        "items": [
                            {
                                "code": 321401,
                                "price_bp": 0,
                                "price_sp": 0,
                            }
                        ],
                    },
                ),
                (
                    "unknown-item.json",
                    {
                        "version": 1,
                        "items": [
                            {
                                "code": 999999999,
                                "price_bp": 1,
                                "price_sp": 0,
                            }
                        ],
                    },
                ),
                (
                    "unknown-skill.json",
                    {
                        "version": 1,
                        "skills": [
                            {
                                "type": 1,
                                "id": 999999999,
                            }
                        ],
                    },
                ),
                (
                    "price-bp-over-i32.json",
                    {
                        "version": 1,
                        "items": [
                            {
                                "code": 321401,
                                "price_bp": MAX_SHOP_PRICE_I32 + 1,
                                "price_sp": 0,
                            }
                        ],
                    },
                ),
                (
                    "price-sp-over-bp-equivalent-i32.json",
                    {
                        "version": 1,
                        "items": [
                            {
                                "code": 321401,
                                "price_bp": 0,
                                "price_sp": MAX_SHOP_SP_PRICE + 1,
                            }
                        ],
                    },
                ),
                (
                    "negative-bp-price.json",
                    {
                        "version": 1,
                        "items": [
                            {
                                "code": 321401,
                                "price_bp": -1,
                                "price_sp": 1,
                            }
                        ],
                    },
                ),
                (
                    "negative-sp-price.json",
                    {
                        "version": 1,
                        "items": [
                            {
                                "code": 321401,
                                "price_bp": 1,
                                "price_sp": -1,
                            }
                        ],
                    },
                ),
                (
                    "bool-price.json",
                    {
                        "version": 1,
                        "items": [
                            {
                                "code": 321401,
                                "price_bp": True,
                                "price_sp": 0,
                            }
                        ],
                    },
                ),
                (
                    "bad-level.json",
                    {
                        "version": 1,
                        "items": [
                            {
                                "code": 321401,
                                "price_bp": 1,
                                "price_sp": 0,
                                "req_level": 0,
                            }
                        ],
                    },
                ),
                (
                    "duplicate-item.json",
                    {
                        "version": 1,
                        "items": [
                            {"code": 321401, "price_bp": 1, "price_sp": 0},
                            {"code": 321401, "price_bp": 2, "price_sp": 0},
                        ],
                    },
                ),
                (
                    "duplicate-skill.json",
                    {
                        "version": 1,
                        "skills": [
                            {"type": 1, "id": 1},
                            {"type": 1, "id": 1},
                        ],
                    },
                ),
                (
                    "unknown-prerequisite.json",
                    {
                        "version": 1,
                        "skills": [
                            {
                                "type": 1,
                                "id": 1,
                                "req_id": 999999,
                            }
                        ],
                    },
                ),
                (
                    "prerequisite-cycle.json",
                    {
                        "version": 1,
                        "skills": [
                            {"type": 1, "id": 0, "req_id": 1},
                            {"type": 1, "id": 1, "req_id": 0},
                        ],
                    },
                ),
                (
                    "unknown-field.json",
                    {
                        "version": 1,
                        "items": [
                            {
                                "code": 321401,
                                "price_bp": 1,
                                "price_sp": 0,
                                "official": True,
                            }
                        ],
                    },
                ),
            ]
            for filename, invalid_policy in invalid_policies:
                bad_path = Path(tmp) / filename
                bad_path.write_text(json.dumps(invalid_policy), encoding="utf-8")
                with self.subTest(policy=filename), self.assertRaises(ValueError):
                    load_catalog_with_policy(bad_path)

            # The format requires both currency fields, but does not forbid a deployment
            # from assigning positive values to both currencies for one entry.
            both_prices_path = Path(tmp) / "both-positive-prices.json"
            both_prices_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "items": [{"code": 321402, "price_bp": 1, "price_sp": 1}],
                    }
                ),
                encoding="utf-8",
            )
            both_prices_catalog = load_catalog_with_policy(both_prices_path)
            self.assertEqual(
                (
                    both_prices_catalog.items[321402].price_bp,
                    both_prices_catalog.items[321402].price_sp,
                ),
                (1, 1),
            )

            max_prices_path = Path(tmp) / "inclusive-price-maxima.json"
            max_prices_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "items": [
                            {
                                "code": 321402,
                                "price_bp": MAX_SHOP_PRICE_I32,
                                "price_sp": MAX_SHOP_SP_PRICE,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            max_prices_catalog = load_catalog_with_policy(max_prices_path)
            self.assertEqual(
                (
                    max_prices_catalog.items[321402].price_bp,
                    max_prices_catalog.items[321402].price_sp,
                ),
                (MAX_SHOP_PRICE_I32, MAX_SHOP_SP_PRICE),
            )

            duplicate_key_path = Path(tmp) / "duplicate-key.json"
            duplicate_key_path.write_text('{"version":1,"version":1}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                load_catalog_with_policy(duplicate_key_path)
            with self.assertRaisesRegex(ValueError, "invalid shop_policy_json"):
                FreeStyleServer(
                    ServerConfig(shop_policy_json=str(Path(tmp) / "missing.json"), db_path="")
                )

            client = await self.enter_lobby("policybuyer", char_name="PolicyBuyer")
            await self.await_lobby_self(client, "policybuyer")
            acct = self.server.accounts["policybuyer"]
            client.send(6061, struct.pack("<i", 0))
            self.assertEqual(struct.unpack("<i", await client.expect(6062)), (0,))
            await client.expect(6011)
            await client.expect(6096)

            # The per-item price and level gate reach the list, popup, and actual purchase path.
            client.send(6067, struct.pack("<3i", 0, 12, 0))
            frames = await client.collect_until(6068, stop_op=4)
            policy_item_price = None
            for _pid, payload in frames[1:-1]:
                count = struct.unpack_from("<i", payload, 8)[0]
                for index in range(count):
                    entry = payload[12 + 110 * index : 12 + 110 * (index + 1)]
                    item_code = struct.unpack_from("<i", entry, 16)[0]
                    if item_code == 321401:
                        policy_item_price = struct.unpack_from("<2i", entry, 49)
                        break
            self.assertEqual(policy_item_price, (1, 4500))
            client.send(6079, struct.pack("<2i", 2, 321401))
            self.assertEqual(struct.unpack("<2i", await client.expect(6080)), (2, -2))

            acct.chars[0] = replace(acct.chars[0], level=20)
            acct.sync_currency()
            self.server.save_now(acct)
            client.send(6079, struct.pack("<2i", 2, 321401))
            popup = await client.expect(6080)
            self.assertEqual(len(popup), 61)
            self.assertEqual(struct.unpack_from("<i", popup, 45)[0], 4500)
            client.send(6069, struct.pack("<iiiBi", 2, -1, 321401, 0, 0))
            self.assertEqual(struct.unpack("<4i", await client.expect(6070)), (2, 0, 321401, -1))
            self.assertEqual(struct.unpack("<3i", await client.expect(6077)), (0, 0, 500))
            await client.expect(6011)
            await client.expect(6096)

            client.send(6061, struct.pack("<i", 1))
            self.assertEqual(struct.unpack("<i", await client.expect(6062)), (0,))
            await client.expect(6011)
            client.send(6065, struct.pack("<3i", 2, 0, 0))
            inventory = await client.expect(6066)
            inventory_quotes = {}
            inventory_count = struct.unpack_from("<i", inventory, 12)[0]
            for index in range(inventory_count):
                _uid, code, quote, _locked, _equipped = struct.unpack_from(
                    "<iiiHi", inventory, 16 + 39 * index
                )
                inventory_quotes[code] = quote
            self.assertEqual(inventory_quotes[321401], 900)

            client.send(6063, struct.pack("<i", 0))
            self.assertEqual(struct.unpack("<i", await client.expect(6064)), (0,))
            await client.expect(6011)
            client.send(6101, struct.pack("<i", 0))
            self.assertEqual(struct.unpack("<i", await client.expect(6102)), (0,))
            await client.expect(6011)
            # The overridden skill level gate rejects at Lv10 before checking its prerequisite.
            current = acct.current_char()
            assert current is not None
            acct.replace_selected_char(replace(current, level=10))
            self.server.save_now(acct)
            client.send(6107, struct.pack("<3i", 1, 1, 1))
            self.assertEqual(struct.unpack("<3i", await client.expect(6108)), (-5, 1, 1))
            acct.replace_selected_char(replace(acct.current_char(), level=20))
            self.server.save_now(acct)

            # Query the page containing the policy entry; order is req_level then skill ID.
            skill_rows = catalog.skills_for_kind(1)
            target_index = next(index for index, skill in enumerate(skill_rows) if skill.id == 1)
            client.send(6105, struct.pack("<2i", 1, target_index // 6))
            skill_list = await client.expect(6106)
            skill_count = struct.unpack_from("<i", skill_list, 12)[0]
            policy_skill_row = next(
                struct.unpack_from("<9i", skill_list, 16 + 36 * index)
                for index in range(skill_count)
                if struct.unpack_from("<2i", skill_list, 16 + 36 * index) == (1, 1)
            )
            self.assertEqual(policy_skill_row[:6], (1, 1, 25, 0, 0, 20))

            # The overridden prerequisite and SP charge are enforced by the actual 6107 transaction.
            client.send(6107, struct.pack("<3i", 1, 1, 1))
            self.assertEqual(struct.unpack("<4i", await client.expect(6108)), (-3, 1, 1, 0))
            current = acct.current_char()
            assert current is not None
            acct.replace_selected_char(replace(current, sp=50, learned_skills=((1, 0),)))
            acct.sync_currency()
            self.server.save_now(acct)
            client.send(6107, struct.pack("<3i", 1, 1, 1))
            self.assertEqual(struct.unpack("<3i", await client.expect(6108)), (0, 1, 1))
            self.assertEqual(struct.unpack("<3i", await client.expect(6077)), (0, 25, 500))
            await client.expect(6011)

    async def test_r13_skillshop_and_myskillshop(self) -> None:
        """M-11 SkillShop/MySkillShop 7 C2S PIDs plus prereq -3 and kind=5 fallback."""
        c = await self.enter_lobby("skiller", char_name="SkillGuy")
        await self.await_lobby_self(c, "skiller")
        acct = self.server.accounts["skiller"]
        acct.chars[0] = replace(acct.chars[0], bp=20000)
        acct.sync_currency()

        c.send(6101, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await c.expect(6102)), (0,))
        await c.expect(6011)
        self.assertEqual(self.server.online["skiller"].stage, "skillshop")

        # The original fifth SkillShop tab is ActionSlot (6880+), not 6105 kind=5.
        # Retain an empty, harmless compatibility response for non-client kind=5 requests.
        c.send(6105, struct.pack("<2i", 5, 0))
        self.assertEqual(await c.expect(6106), struct.pack("<4i", 5, 0, 0, 0))

        c.send(6105, struct.pack("<2i", 2, 0))
        p106 = await c.expect(6106)
        k106, total106, pg106, cnt106 = struct.unpack_from("<4i", p106, 0)
        self.assertEqual((k106, pg106, cnt106), (2, 0, 6))
        self.assertEqual(total106, len(self.server.catalog.skills_for_kind(2)))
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

        # `extra_slots` affects 6116 directly; RE does not tie this entitlement to 6880+.
        acct.replace_selected_char(replace(acct.current_char(), extra_slots=2))
        c.send(6115, struct.pack("<i", 2))
        p116_ext = await c.expect(6116)
        self.assertEqual(struct.unpack_from("<i", p116_ext, 0)[0], 7)
        acct.replace_selected_char(replace(acct.current_char(), extra_slots=99))
        c.send(6115, struct.pack("<i", 2))
        p116_cap = await c.expect(6116)
        self.assertEqual(struct.unpack_from("<i", p116_cap, 0)[0], 20)

    async def test_r15_m19_action_slot_readonly_fallbacks(self) -> None:
        """RE-verified ActionSlot query replies are well-formed and never mutate 6116 state."""
        c = await self.enter_lobby("actionuser", char_name="ActionHero")
        await self.await_lobby_self(c, "actionuser")
        acct = self.server.accounts["actionuser"]
        original_char = acct.current_char()
        self.assertIsNotNone(original_char)

        # The original fifth SkillShop radio enters the ActionSlot panel and requests 6880.
        c.send(6101, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await c.expect(6102)), (0,))
        await c.expect(6011)
        self.assertEqual(self.server.online["actionuser"].stage, "skillshop")
        c.send(6880)
        self.assertEqual(await c.expect(6881), struct.pack("<i", 0))

        async def assert_malformed_query_is_ignored(request_pid: int) -> None:
            c.send(request_pid, b"\x00")
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(c.recv(), timeout=0.1)

        # The query endpoints are strictly 0B; extra bytes must not trigger a reply or close.
        await assert_malformed_query_is_ignored(6880)
        self.assertEqual(acct.current_char(), original_char)

        # MySkillShop list replies use u16 count headers; no ActionSlot rows are fabricated.
        c.send(6101, struct.pack("<i", 0))
        self.assertEqual(struct.unpack("<i", await c.expect(6102)), (0,))
        await c.expect(6011)
        c.send(6101, struct.pack("<i", 1))
        self.assertEqual(struct.unpack("<i", await c.expect(6102)), (0,))
        await c.expect(6011)
        self.assertEqual(self.server.online["actionuser"].stage, "myskillshop")

        for request_pid in (6886, 6888, 6890, 6897):
            await assert_malformed_query_is_ignored(request_pid)

        list_replies = ((6886, 6887), (6888, 6889), (6890, 6891))
        for request_pid, response_pid in list_replies:
            c.send(request_pid)
            self.assertEqual(await c.expect(response_pid), struct.pack("<H", 0))
        c.send(6897)
        self.assertEqual(await c.expect(6898), struct.pack("<h", 0))
        # RE's 6898 success callback issues the three list requests; simulate those client sends.
        for request_pid, response_pid in list_replies:
            c.send(request_pid)
            self.assertEqual(await c.expect(response_pid), struct.pack("<H", 0))
        self.assertEqual(acct.current_char(), original_char)

    async def test_m07_room_password_is_client_local_and_8005_join_omits_it(self) -> None:
        """M-07 local regression: legacy 8005 join omits password; it is not server validation."""
        host = await self.enter_lobby("pw_host", char_name="PasswordHost")
        await self.await_lobby_self(host, "pw_host")
        guest = await self.enter_lobby("pw_guest", char_name="PasswordGuest")
        await self.await_lobby_self(guest, "pw_guest")
        guest_presence = await host.expect(6017)
        self.assertEqual(read_cstr(guest_presence[8:23]), "PasswordGuest")

        host.send(8005, struct.pack("<i", 1))
        _, create_res, room_no, _ = struct.unpack("<iiiB", await host.expect(8006))
        self.assertEqual(create_res, 0)
        await self.expect_lobby_8002(guest, entering_char="PasswordHost")
        host.send(6018, struct.pack("<i", 0))
        await self.recv_room_init(host)

        # The legacy lobby summary exposes the password at @45 and the client compares it
        # locally. 8005{0, room_no} has no password field, so the local server cannot verify it.
        host.send(6053, cstr("local-only", 17))
        self.assertEqual(read_cstr(await host.expect(6054)), "local-only")
        room = self.server.rooms[room_no]
        self.assertEqual(room.password, "local-only")
        room_update = await guest.expect(8002)
        self.assertEqual(read_cstr(room_update[45:62]), "local-only")
        self.assertEqual(await guest.expect(8002), struct.pack("<i", 4))

        join_request = struct.pack("<ii", 0, room_no)
        self.assertEqual(len(join_request), 8)
        guest.send(8005, join_request)
        join_reply = await guest.expect(8006)
        self.assertEqual(struct.unpack_from("<ii", join_reply, 0), (0, 0))
        self.assertEqual(struct.unpack_from("<i", join_reply, 8)[0], room_no)
        guest_state = self.server.online["pw_guest"]
        self.assertIs(guest_state.room, room)
        self.assertEqual(guest_state.stage, "room")
        self.assertIn("pw_guest", room.members)

    async def test_d17_score_caps_use_the_elected_host_report(self) -> None:
        """The elected Host's own report is capped; room-chief status is not a score proxy."""
        self.cfg.max_stat_per_min = 8.0
        self.cfg.max_match_team_score = 1_000
        room = GameRoom(room_no=77, title="score-cap")
        room.settlement_host_account = "p2p_host"
        room.members["room_chief"] = SimpleNamespace(chief=True)
        snapshot = {
            "p2p_host": (0, 1, "Host"),
            "room_chief": (0, 2, "Chief"),
            "opponent": (1, 3, "Opponent"),
        }
        raw_reports = {
            "p2p_host": self._stat7072(30, sec=60.0),
            "room_chief": self._stat7072(20, sec=60.0),
            "opponent": self._stat7072(20, sec=60.0),
        }
        reports = {name: parse_7072(payload) for name, payload in raw_reports.items()}
        self.assertTrue(all(report is not None for report in reports.values()))
        valid_reports = {name: report for name, report in reports.items() if report is not None}
        secs, clamped = self.server._clamp_match_statistics(snapshot, valid_reports, 60.0)
        self.assertEqual([clamped[name][0] for name in snapshot], [30, 20, 20])

        scores = self.server._bounded_match_scores(
            room,
            seq=1,
            host_account=room.settlement_host_account,
            snapshot=snapshot,
            reports=valid_reports,
            clamped=clamped,
            sec_cap=60.0,
        )
        # Host cap is 16 points (2 * 8/min); it removes 14 from 50 before team cap.
        self.assertEqual(scores, [36, 20])

        self.cfg.max_match_team_score = 30
        capped_scores = self.server._bounded_match_scores(
            room,
            seq=1,
            host_account=room.settlement_host_account,
            snapshot=snapshot,
            reports=valid_reports,
            clamped=clamped,
            sec_cap=60.0,
        )
        self.assertEqual(capped_scores, [30, 20])

    async def test_d17_settlement_window_blocks_a_new_match(self) -> None:
        """Keep the roster/report snapshot intact until the previous match settles."""
        self.cfg.allow_solo_start = True
        host = await self.enter_lobby("settle_gate", char_name="SettleGate")
        await self.await_lobby_self(host, "settle_gate")
        host.send(8005, struct.pack("<i", 1))
        _, _, room_no, _ = struct.unpack("<iiiB", await host.expect(8006))
        room = self.server.rooms[room_no]
        room.collecting_stats = True

        host.send(6022, struct.pack("<i", 0))
        notice = await host.expect(5002)
        self.assertIn(b"statistics", notice.lower())
        self.assertEqual(struct.unpack("<i", await host.expect(6025)), (-8,))
        self.assertFalse(room.playing)
        self.assertEqual(room.game_seq, 0)
        self.assertIsNone(room.handshake)

        # Keep the gate armed while the completed settlement awaits asynchronous persistence.
        room.collecting_stats = False
        account = self.server.accounts["settle_gate"]
        character = account.current_char()
        member = room.members["settle_gate"]
        self.assertIsNotNone(character)
        assert character is not None
        room.game_seq = room.collect_seq = 1
        room.settlement_host_account = account.account
        room.started_at = time.monotonic() - 60.0
        room.roster_snapshot = {account.account: (member.team, character.char_id, character.name)}
        report = parse_7072(self._stat7072(8, sec=60.0))
        self.assertIsNotNone(report)
        room.stat_seq = {account.account: 1}
        room.stat_reports = {account.account: report}
        self.cfg.stat_collect_timeout = 0.05
        save_entered = asyncio.Event()
        save_resume = asyncio.Event()

        async def blocked_save(_account: object) -> None:
            save_entered.set()
            await save_resume.wait()

        with patch.object(self.server, "save_async", new=blocked_save):
            task = asyncio.create_task(self.server._settle_after_grace(room, 1))
            room.collect_task = task
            room.collecting_stats = True
            try:
                await asyncio.wait_for(save_entered.wait(), timeout=1.0)
                self.assertTrue(room.collecting_stats)
                host.send(6022, struct.pack("<i", 0))
                notice = await host.expect(5002)
                self.assertIn(b"statistics", notice.lower())
                self.assertEqual(struct.unpack("<i", await host.expect(6025)), (-8,))
                self.assertFalse(room.playing)
            finally:
                save_resume.set()
                await task
        self.assertFalse(room.collecting_stats)
        self.assertIsNone(room.collect_task)

        # Retrieve unexpected fire-and-forget task errors without sending their text to logs or
        # asyncio's default loop exception handler.
        loop = asyncio.get_running_loop()
        unhandled: list[dict[str, Any]] = []
        previous_handler = loop.get_exception_handler()
        loop.set_exception_handler(lambda _loop, context: unhandled.append(context))
        callback_finished = loop.create_future()

        async def broken_settlement() -> None:
            raise RuntimeError("private settlement task details")

        failed_task = loop.create_task(broken_settlement())
        failed_task.set_name("match-settlement-room-77-seq-2")
        self.server._settle_tasks.add(failed_task)
        failed_task.add_done_callback(self.server._on_settlement_task_done)
        failed_task.add_done_callback(lambda _task: callback_finished.set_result(None))
        try:
            with self.assertLogs("fs_server", level="ERROR") as settlement_logs:
                await asyncio.wait_for(callback_finished, timeout=1.0)
            self.assertNotIn(failed_task, self.server._settle_tasks)
            self.assertTrue(
                any(
                    "match settlement task failed (RuntimeError)" in line
                    for line in settlement_logs.output
                )
            )
            self.assertFalse(
                any("private settlement task details" in line for line in settlement_logs.output)
            )
            del failed_task
            gc.collect()
            await asyncio.sleep(0)
            self.assertEqual(unhandled, [])
        finally:
            loop.set_exception_handler(previous_handler)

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
                if (
                    pid == 6017
                    and struct.unpack_from("<i", pl, 0)[0] == 1
                    and read_cstr(pl[8:23]) == target
                ):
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
                    self.assertEqual(struct.unpack_from("<i", pl, 12)[0], 4)  # max_players @12
                    self.assertEqual(struct.unpack_from("<i", pl, 20)[0], 2)  # sub_mode @20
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
        acct_a.replace_selected_char(
            replace(
                ch_before,
                bp=MAX_CURRENCY_I32 - 100,
                sp=67,
                exp=123,
                learned_skills=((2, 0),),
                equipped_skills=((2, 0, 0),),
            )
        )
        snap_before = acct_a.current_char()
        a.send(40001, struct.pack("<3i", 1, 30, 0))
        self.assertEqual(struct.unpack("<3i", await a.expect(40000)), (1, 1, 30))
        for cl in (
            a,
            b,
        ):  # F-19 Room side: GM op=1 broadcasts full 6017 op=1 with new level
            lv_add = await cl.expect(6017)
            self.assertEqual(struct.unpack_from("<i", lv_add, 0)[0], 1)
            self.assertEqual(read_cstr(lv_add[8:23]), "AliceHero")
        ch_after = acct_a.current_char()
        self.assertEqual(ch_after.level, 30)
        self.assertEqual((ch_after.bp, ch_after.sp), (MAX_CURRENCY_I32 - 100, 67))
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
        self.assertEqual(room.host_account, "alice")
        self.assertEqual(room.settlement_host_account, "alice")
        a_ch0 = acct_a.current_char()
        b_ch0 = self.server.accounts["bob"].current_char()
        a.send(7012, struct.pack("<i", 1))
        b.send(7012, struct.pack("<i", 1))
        for cl in (a, b):
            self.assertEqual(await cl.expect(7071), b"")
            self.assertEqual(struct.unpack("<i", await cl.expect(8107)), (0,))
        self.assertFalse(room.playing)
        self.assertEqual(room.host_account, "")
        self.assertEqual(room.settlement_host_account, "alice")
        self.assertTrue(room.collecting_stats)
        # Malformed 79B / NaN sec / absurd counter rejected; valid reports accepted (first wins).
        b.send(7072, self._stat7072(8, reb=5, sec=175.0)[:79])
        b.send(7072, self._stat7072(8, sec=float("nan")))
        b.send(7072, self._stat7072(8, reb=5, sec=175.0))
        b.send(7072, self._stat7072(99, reb=50, sec=900.0))  # dup same seq must NOT overwrite
        a.send(7072, self._stat7072(14, reb=3, ast=2, sec=180.0))
        a.send(7072, self._stat7072(9999))  # dup ignored
        # Each side receives 6077 + room 6017 op=1 broadcasts for both members after commit.
        balance_packets: dict[str, tuple[int, int, int]] = {}
        for key, cl in (("a", a), ("b", b)):
            while key not in balance_packets:
                pid, pl = await cl.recv()
                if pid == 6077:
                    balance_packets[key] = struct.unpack("<3i", pl)
        await asyncio.sleep(0.05)
        a_ch1 = acct_a.current_char()
        b_ch1 = self.server.accounts["bob"].current_char()
        self.assertEqual((a_ch1.wins, a_ch1.losses), (a_ch0.wins + 1, a_ch0.losses))
        self.assertEqual((b_ch1.wins, b_ch1.losses), (b_ch0.wins, b_ch0.losses + 1))
        self.assertGreater(a_ch1.exp + (a_ch1.level - a_ch0.level) * 1000, a_ch0.exp)
        self.assertEqual(a_ch1.bp, MAX_CURRENCY_I32)  # settlement credit saturates at wire i32
        self.assertEqual(balance_packets["a"], (0, a_ch1.sp, MAX_CURRENCY_I32))
        self.assertGreater(a_ch1.bp, a_ch0.bp)
        self.assertGreater(b_ch1.bp, b_ch0.bp)
        self.assertEqual(a_ch1.stats22[0], a_ch0.stats22[0] + 1 if a_ch0.stats22 else 1)
        self.assertLessEqual(
            a_ch1.stat_totals[0], a_ch0.stat_totals[0] + 30 if a_ch0.stat_totals else 30
        )
        self.assertEqual(room.settled_seq, seq1)
        self.assertEqual(room.settlement_host_account, "")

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
                room_no=room_no,
                title=f"R{room_no}",
                channel_id=1,
                max_players=cap,
                map_id=(room_no % 8) + 1,
                playing=playing,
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

        # 3450 is a 1B ack with NO S2C packet; 6016 is the following 4B-zero request/response barrier.
        c.send(3450, b"\x01")
        c.send(6016, struct.pack("<I", 0))
        self.assertEqual(struct.unpack_from("<i", await c.expect(6017), 0)[0], 1)

        # Wire index 1 = waitroom cursor; full, playing and empty rooms must be excluded.
        c.send(3001, struct.pack("<4i", 0, 1, 0, 1))
        wait_long = await self.expect_lobby_3002(c)
        ids_wait = [
            struct.unpack_from("<i", p, 62)[0]
            for p in wait_long
            if struct.unpack_from("<i", p, 4)[0] in (1, 2)
        ]
        self.assertEqual(ids_wait, [1, 5, 6, 7, 8, 9, 10, 11, 12])
        await c.collect_until(6017, stop_op=4)

        # Filter_new waitroom uses the short 12B C2S form (wire index 3, direction at @8).
        c.send(3001, struct.pack("<3i", 0, 3, 1))
        wait_short = await self.expect_lobby_3002(c)
        ids_short = [
            struct.unpack_from("<i", p, 62)[0]
            for p in wait_short
            if struct.unpack_from("<i", p, 4)[0] in (1, 2)
        ]
        self.assertEqual(ids_short, ids_wait)
        await c.collect_until(6017, stop_op=4)

        # 8029 on the new tab is routed to 3002, never 8002 sub=0 (D-19 NULL+8 crash).
        c.send(8029, struct.pack("<iii", 0, 1, 0))
        refresh = await self.expect_lobby_3002(c)
        self.assertEqual(struct.unpack_from("<i", refresh[0], 4)[0], 0)
        ids_refresh = [
            struct.unpack_from("<i", p, 62)[0]
            for p in refresh
            if struct.unpack_from("<i", p, 4)[0] in (1, 2)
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
            if (
                pid == 6017
                and len(payload) >= 23
                and struct.unpack_from("<i", payload, 0)[0] == 1
                and read_cstr(payload[8:23]) == "Joiner14"
            ):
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
        a.send(
            6018, struct.pack("<i", 0)
        )  # 8751 handler sub_811D00 automatically re-requests Room init
        refreshed = await self.recv_room_init(a)
        self.assertEqual(refreshed[0][92], 1)  # 8024 @92 -> room+224

        # No 8751 was broadcast to the lobby watcher; its next explicit query remains 6017.
        b.send(6016, struct.pack("<I", 0))
        self.assertEqual(struct.unpack_from("<i", await b.expect(6017), 0)[0], 1)

        # Join through 3007 and verify a non-master cannot change the observer flag.
        b.send(3007, struct.pack("<5i", 0, 0, room_no, -1, -1))
        self.assertEqual(struct.unpack("<4i", await b.expect(3008)), (0, -1, 0, 0))
        b.send(6018, struct.pack("<i", 0))
        join_init = await self.recv_room_init(b)
        self.assertEqual(join_init[0][92], 1)
        join_broadcast = await a.expect(6017)
        self.assertEqual(struct.unpack_from("<i", join_broadcast, 0)[0], 1)
        b.send(8750, b"\x00")
        denied = await b.expect(5002)
        self.assertIn(b"Only the room master", denied)
        self.assertTrue(room.allow_observer)

        # The statically traced sender writes one C++ bool byte (0 or 1). A multi-byte
        # payload or non-boolean value must not toggle the setting or emit 8751.
        for malformed_8750 in (b"\x00\x01", b"\x02"):
            a.send(8750, malformed_8750)
            await a.expect_no_packet()
            await b.expect_no_packet()
            self.assertTrue(room.allow_observer)

    async def test_r14_room_quickbag_and_shop_gm_refresh(self) -> None:
        """Room quick-bag 5060/6213 refresh, 6017, GM balance sync, and shop refresh."""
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
        self.assertFalse(
            next(o for o in acct.current_char().owned_items if o.item_uid == uid).equipped
        )

        c.send(5060, struct.pack("<2i", 0, uid))  # equip
        self.assertEqual(self._parse_6070_chain(await c.expect(5061)), [(0, 0, code, 1)])
        p_avatar = await c.expect(6017)
        self.assertEqual(struct.unpack_from("<i", p_avatar, 0)[0], 1)
        self.assertTrue(
            next(o for o in acct.current_char().owned_items if o.item_uid == uid).equipped
        )

        # Item-lock flow also runs from the Room quick-bag overlay; 6214{0} then sends 6065.
        c.send(6213, struct.pack("<2i", uid, code))
        self.assertEqual(struct.unpack("<i", await c.expect(6214)), (0,))
        self.assertTrue(
            next(o for o in acct.current_char().owned_items if o.item_uid == uid).locked
        )
        c.send(6065, struct.pack("<3i", 12, 0, 0))
        p66 = await c.expect(6066)
        cnt66 = struct.unpack_from("<i", p66, 12)[0]
        row66 = [
            struct.unpack_from("<iiiHi", p66, 16 + 39 * i)
            for i in range(cnt66)
            if struct.unpack_from("<i", p66, 20 + 39 * i)[0] == code
        ]
        self.assertEqual(len(row66), 1)
        self.assertEqual(row66[0][3], 1)  # d12 lock state

        c.send(5060, struct.pack("<2i", 4, uid))  # quick bag does not sell
        rejected = self._parse_6070_chain(await c.expect(5061))
        self.assertEqual(rejected[0][:2], (4, -4))
        old_map = room.map_id
        c.send(6040, struct.pack("<i", 0))
        # Zero is outside the client's ±1 direction contract: strict no-op, no 6041 ack/broadcast.
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(c.recv(), 0.06)
        self.assertEqual(room.map_id, old_map)

        # Room's own dispatcher has no 6077 binding, but common sub_5ECE70 runs
        # before slot[43] and updates the current CharManager balance fields.
        for op, value in ((4, 8765), (5, 321)):
            c.send(40001, struct.pack("<3i", op, value, 0))
            self.assertEqual(struct.unpack("<3i", await c.expect(40000)), (op, 1, value))
            current = acct.current_char()
            self.assertIsNotNone(current)
            self.assertEqual(
                struct.unpack("<3i", await c.expect(6077)),
                (0, current.sp, current.bp),
            )
        self.assertEqual((acct.current_char().bp, acct.current_char().sp), (8765, 321))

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
            self.assertEqual(
                (rcop, rc, new_value),
                (op, 1, min(value, MAX_CHAR_LEVEL) if op == 1 else value),
            )
            note = await c.expect(5002)
            self.assertEqual(struct.unpack_from("<i", note, 0)[0], 3)
            self.assertIn(b"GM op=", note)
            p6077 = struct.unpack("<3i", await c.expect(6077))
            self.assertEqual(p6077, (0, acct.current_char().sp, acct.current_char().bp))
            p6011 = await c.expect(6011)
            self.assertEqual(struct.unpack_from("<i", p6011, 35)[0], acct.current_char().level)
            self.assertEqual(
                struct.unpack_from("<2i", p6011, 51),
                (acct.current_char().bp, acct.current_char().sp),
            )

    async def test_r14_channels_initial_currency_level_cap_and_uid_floor(self) -> None:
        """H-02/H-11/H-12/H-20/H-23: channel JSON validation, configurable creation currency, caps and UID floor."""
        self.assertEqual(DEFAULT_NEW_CHAR_SP, 0)
        self.assertEqual(MAX_CHANNEL_COUNT, 10)
        valid = [ChannelInfo(channel_id=7, name="R14", max_load=20, min_level=5, max_level=45)]
        self.assertEqual(validate_channels(valid)[0].max_level, MAX_CHAR_LEVEL)
        # H-02/H-20: every serialized field is range-checked before any client request.
        wire_boundary = ChannelInfo(
            channel_id=(1 << 31) - 1,
            name="測" * 20,
            max_load=(1 << 31) - 1,
            min_level=1,
            max_level=MAX_CHAR_LEVEL,
            extra_u16=0xFFFF,
            is_open=False,
            is_mentor=True,
            flag65=0xFF,
            emblem_flags=-(1 << 31),
            flags70=(1 << 31) - 1,
            flags74=-(1 << 31),
        )
        checked_boundary = validate_channels([wire_boundary])[0]
        self.assertEqual(len(checked_boundary.pack()), 78)
        self.assertEqual((checked_boundary.is_open, checked_boundary.is_mentor), (0, 1))
        invalid_channel_fields = (
            {"channel_id": True},
            {"channel_id": 1.5},
            {"channel_id": 1 << 31},
            {"max_load": 1 << 31},
            {"extra_u16": -1},
            {"extra_u16": 1 << 16},
            {"is_open": "false"},
            {"is_open": 2},
            {"is_mentor": 2},
            {"flag65": 1 << 8},
            {"emblem_flags": 1 << 31},
            {"flags70": -(1 << 31) - 1},
            {"flags74": True},
            {"name": "A😀"},
            {"name": "Chan\x00nel"},
            {"name": "測" * 21},
        )
        for invalid_fields in invalid_channel_fields:
            with self.subTest(invalid_fields=invalid_fields):
                with self.assertRaises(ValueError):
                    validate_channels([ChannelInfo(**invalid_fields)])
        with self.assertRaises(ValueError):
            validate_channels("not a channel table")  # type: ignore[arg-type]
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
            valid_channels_json = json.dumps(
                {
                    "channels": [
                        {
                            "channel_id": 7,
                            "name": "R14",
                            "max_load": 20,
                            "min_level": 5,
                            "max_level": MAX_CHAR_LEVEL,
                            "is_open": True,
                        }
                    ]
                }
            )
            channels_path.write_text(valid_channels_json, encoding="utf-8")
            loaded = load_channels_json(channels_path)
            self.assertEqual(
                [(c.channel_id, c.name, c.cur_load, c.is_open) for c in loaded],
                [(7, "R14", 0, 1)],
            )
            invalid_channel_json = (
                '{"channels":[{"channel_id":1,"channel_id":2,"name":"duplicate"}]}',
                '{"channels":[],"typo":[]}',
                json.dumps(
                    {"channels": [{"channel_id": 1, "name": "closed?", "is_open": "false"}]}
                ),
                json.dumps(
                    {"channels": [{"channel_id": 1, "name": "overflow", "max_load": 1 << 31}]}
                ),
            )
            for invalid_json in invalid_channel_json:
                with self.subTest(invalid_json=invalid_json):
                    channels_path.write_text(invalid_json, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_channels_json(channels_path)
            channels_path.write_text(valid_channels_json, encoding="utf-8")
            with self.assertRaises(ValueError):
                load_channels_json(Path(tmp) / "missing.json")

            db = str(Path(tmp) / "r14.db")
            await self._restart_server(
                db_path=db,
                channels_json=str(channels_path),
                auto_create_char=False,
                initial_bp=7654,
                initial_sp=87,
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

            # H-12 cross-layer audit: persistence clamping and catalog skill gates must use
            # the same protocol constant, not another literal 45.
            self.assertEqual(CATALOG_MAX_CHAR_LEVEL, MAX_CHAR_LEVEL)
            self.assertEqual(storage_mod.MAX_CHAR_LEVEL, MAX_CHAR_LEVEL)
            catalog = load_catalog()
            self.assertTrue(catalog.skills)
            raw_skill_caps = [
                1 + (skill_id // 8) * 5 for kind, skill_id in catalog.skills if kind in (2, 3)
            ]
            capped_skill_levels = [
                skill.req_level for (kind, _), skill in catalog.skills.items() if kind in (2, 3)
            ]
            self.assertGreater(max(raw_skill_caps), MAX_CHAR_LEVEL)
            self.assertEqual(max(capped_skill_levels), MAX_CHAR_LEVEL)
            cap_store = AccountStore(":memory:")
            cap_store.open()
            try:
                conn = cap_store._require()
                with conn:
                    conn.execute(
                        "INSERT INTO accounts(name, uid, created_at) VALUES (?, ?, ?)",
                        ("cap_probe", INITIAL_ACCOUNT_UID, time.time()),
                    )
                    conn.execute(
                        "INSERT INTO characters(char_id, account, slot, name, level) VALUES (?, ?, ?, ?, ?)",
                        (1, "cap_probe", 0, "CapProbe", MAX_CHAR_LEVEL + 99),
                    )
                loaded = cap_store.load_all()
                self.assertEqual(loaded[0]["chars"][0].level, MAX_CHAR_LEVEL)
            finally:
                cap_store.close()

            uid_db = str(Path(tmp) / "uid.db")
            store = AccountStore(uid_db)
            store.open()
            try:
                self.assertEqual(store.reserve_uid(floor=1), INITIAL_ACCOUNT_UID)
            finally:
                store.close()

    async def test_seed_character_profile_catalog_persistence_and_lobby_sync(
        self,
    ) -> None:
        """Seed profile IDs are catalog-checked, persisted, then served through existing lobby/shop paths."""
        from server.fs_server import AccountSession

        seed_path = ROOT / "server" / "examples" / "starter_guard.json"
        profile = storage_mod.load_character_seed(seed_path)
        catalog = load_catalog()
        self.assertGreaterEqual(len(list(ROOT.glob("*.pak"))), 800)
        self.assertEqual(
            [catalog.items[code].name for code in profile.items],
            ["簡型風髮", "動感運動上衣", "襯衫牛仔褲", "運動鞋"],
        )
        self.assertEqual([catalog.items[code].channel for code in profile.items], [1, 4, 8, 16])
        self.assertEqual(
            [catalog.skills[key].name for key in profile.learned_skills],
            ["速度訓練 I", "投籃假動作"],
        )
        self.assertEqual((profile.level, profile.char_type, profile.position), (1, 1, 2))
        self.assertEqual((profile.bp, profile.sp, profile.equipped_skills), (1000, 0, ((2, 0, 0),)))

        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "bad-profile.json"
            bad_profile = json.loads(seed_path.read_text(encoding="utf-8"))
            bad_profile["character"]["char_type"] = 4
            bad_path.write_text(json.dumps(bad_profile), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "incompatible with char_type=4"):
                storage_mod.load_character_seed(bad_path)
            bad_path.write_text('{"version":1,"version":1}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                storage_mod.load_character_seed(bad_path)

            db = Path(tmp) / "seeded.db"
            store = AccountStore(str(db))
            store.open()
            try:
                acct = AccountSession(
                    account="seedacct",
                    uid=store.reserve_uid(),
                    ticket=b"T" * 36,
                    chars=[],
                    points=5_000,
                    cash=0,
                )
                store.save_account(acct, touch_auth=True, create_only=True)
            finally:
                store.close()

            cli_out, cli_err = io.StringIO(), io.StringIO()
            with (
                contextlib.redirect_stdout(cli_out),
                contextlib.redirect_stderr(cli_err),
            ):
                rc = storage_mod.main(
                    [
                        "--db",
                        str(db),
                        "seed-character",
                        "seedacct",
                        "SeedGuard",
                        "--profile",
                        str(seed_path),
                    ]
                )
            self.assertEqual(rc, 0, cli_err.getvalue())
            self.assertIn("items=4, learned_skills=2", cli_out.getvalue())

            # A repeated import is fail-closed on the global Unicode identity key.
            duplicate_err = io.StringIO()
            with contextlib.redirect_stderr(duplicate_err):
                duplicate_rc = storage_mod.main(
                    [
                        "--db",
                        str(db),
                        "seed-character",
                        "seedacct",
                        "SeedGuard",
                        "--profile",
                        str(seed_path),
                    ]
                )
            self.assertEqual(duplicate_rc, 1)
            self.assertIn("already in use", duplicate_err.getvalue())

            store = AccountStore(str(db))
            store.open()
            try:
                rows = store.load_all()
                seeded = next(row for row in rows if row["account"] == "seedacct")["chars"]
                self.assertEqual(len(seeded), 1)
                ch = seeded[0]
                self.assertEqual(ch.name, "SeedGuard")
                self.assertEqual((ch.char_type, ch.position, ch.level, ch.height), (1, 2, 1, 180))
                self.assertEqual((ch.bp, ch.sp, ch.items), (1_000, 0, profile.items))
                self.assertEqual(ch.learned_skills, ((1, 0), (2, 0)))
                self.assertEqual(ch.equipped_skills, ((2, 0, 0),))
                self.assertTrue(
                    all(
                        item.equipped and item.item_uid >= INITIAL_ITEM_UID
                        for item in ch.owned_items or ()
                    )
                )
                self.assertEqual(len({item.item_uid for item in ch.owned_items or ()}), 4)
            finally:
                store.close()

            # Legacy hole filling must retain the character selected by the existing account.
            store = AccountStore(str(db))
            store.open()
            try:
                first_id = store.reserve_char_id()
                selected_id = store.reserve_char_id()
                gap_account = AccountSession(
                    account="gapacct",
                    uid=store.reserve_uid(),
                    ticket=b"G" * 36,
                    chars=[
                        CharSummary(
                            char_id=first_id,
                            name="GapFirst",
                            items=(),
                            owned_items=(),
                            bp=11,
                        ),
                        CharSummary(
                            char_id=selected_id,
                            name="GapSelected",
                            items=(),
                            owned_items=(),
                            bp=22,
                        ),
                    ],
                    selected_char=1,
                    points=22,
                    cash=0,
                )
                store.save_account(gap_account, touch_auth=True, create_only=True)
                conn = store._require()
                conn.execute("UPDATE characters SET slot=2 WHERE char_id=?", (selected_id,))
                conn.execute("UPDATE accounts SET selected_char=1 WHERE name_key='gapacct'")
            finally:
                store.close()

            with contextlib.redirect_stderr(io.StringIO()):
                gap_rc = storage_mod.main(
                    [
                        "--db",
                        str(db),
                        "seed-character",
                        "gapacct",
                        "GapSeed",
                        "--profile",
                        str(seed_path),
                    ]
                )
            self.assertEqual(gap_rc, 0)
            gap_full_err = io.StringIO()
            with contextlib.redirect_stderr(gap_full_err):
                full_rc = storage_mod.main(
                    [
                        "--db",
                        str(db),
                        "seed-character",
                        "gapacct",
                        "FourthSeed",
                        "--profile",
                        str(seed_path),
                    ]
                )
            self.assertEqual(full_rc, 1)
            self.assertIn("already has 3 characters", gap_full_err.getvalue())
            store = AccountStore(str(db))
            store.open()
            try:
                gap_row = next(row for row in store.load_all() if row["account"] == "gapacct")
                self.assertEqual(
                    [ch.name for ch in gap_row["chars"]],
                    ["GapFirst", "GapSeed", "GapSelected"],
                )
                self.assertEqual(gap_row["selected_char"], 2)
                self.assertEqual(gap_row["points"], 22)
            finally:
                store.close()

            # Local loopback proves the persisted profile is served by this implementation;
            # it is not a Windows stock-client/runtime compatibility claim.
            await self._restart_server(db_path=str(db), auto_create_char=False)
            client = await self.enter_lobby("seedacct")
            await self.await_lobby_self(client, "seedacct")
            client.send(6012, b"\x00" * 4)
            sync = await client.expect(6011)
            self.assertEqual(struct.unpack_from("<2i", sync, 51), (1_000, 0))
            item_count = struct.unpack_from("<i", sync, 75)[0]
            self.assertEqual(item_count, 4)
            self.assertEqual(struct.unpack_from("<4i", sync, 79), profile.items)

            client.send(6101, struct.pack("<i", 1))
            self.assertEqual(struct.unpack("<i", await client.expect(6102)), (0,))
            await client.expect(6011)
            client.send(6113, struct.pack("<i", 0))
            learned_wire = await client.expect(6114)
            learned_count = struct.unpack_from("<i", learned_wire, 0)[0]
            self.assertEqual(learned_count, 2)
            self.assertEqual(
                [
                    struct.unpack_from("<4i", learned_wire, 4 + 16 * i)[:2]
                    for i in range(learned_count)
                ],
                [(1, 0), (2, 0)],
            )
            client.send(6115, struct.pack("<i", 2))
            equipped_wire = await client.expect(6116)
            self.assertEqual(struct.unpack_from("<i", equipped_wire, 0)[0], 5)
            self.assertEqual(struct.unpack_from("<i", equipped_wire, 14)[0], 1)
            self.assertEqual(struct.unpack_from("<2i", equipped_wire, 18), (2, 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
