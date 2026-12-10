#!/usr/bin/env python3
"""Minimal ENet 1.1-variant UDP endpoint for Stage 4 STUN / RTT probes (32102 -> 32103).

Wire format verified against FreeStyleU_DEVM.exe (docs/03-p2p-transport.md §4):
  * Datagram header (sub_C769D0 L1028092 / sub_C77580 L1028770):
      @0 u32 LE connectID (echo of client CONNECT @36; NO CRC32)
      @4 u16 BE peerID | 0x8000 (0x8000 = u16 BE sentTime follows at @6; 0x7FFF = no peer)
      @6/@8 commands: {u8 cmd|flags, u8 channelID, u16 reliableSequenceNumber BE, ...}
      flags: 0x80 = ENET_PROTOCOL_COMMAND_FLAG_ACKNOWLEDGE; cmd = byte & 0x0F.
  * CONNECT (2) is 40B, VERIFY_CONNECT (3) is 36B, mtu is u16 BE @+6 (clamp 576..4096).
  * sub_C76580 (L1027804) requires VERIFY_CONNECT channelCount (@12) and throttle
    interval/accel/decel (@24/@28/@32) to equal the client's CONNECT values.

Role in Stage 4: after S->C 32102{seq, ip, port}, each client binds its match UDP socket,
connects here as an ENet client (role 5) and sends reliable ch0 `0xD1 '0' <u32 seq> <u32 tick>`
every 300ms (sub_AEC030). We reply reliable ch0:
      0xD1 '0' <u32 req_seq> <u32 req_tick> <char[16] observed_ip> <u16 LE observed_port>
      = 28B total including 0xD1 (client reads IP @9..24 and LE port @25..26; L835181..195)
After 5 echoes the client reports 32103 (public/local endpoints + avg RTT) over TCP and
disconnects from this endpoint (sub_AEC030 L835221). Players then punch/connect directly
to each other — this endpoint is NOT a game relay.
"""
from __future__ import annotations

import asyncio
import logging
import math
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

from server.protocol import cstr

LOG = logging.getLogger("fs_p2p_enet")

CMD_ACKNOWLEDGE = 1
CMD_CONNECT = 2
CMD_VERIFY_CONNECT = 3
CMD_DISCONNECT = 4
CMD_PING = 5
CMD_SEND_RELIABLE = 6
CMD_SEND_UNRELIABLE = 7
CMD_SEND_FRAGMENT = 8
CMD_SEND_UNSEQUENCED = 9
CMD_BANDWIDTH_LIMIT = 10
CMD_THROTTLE_CONFIGURE = 11

FLAG_ACKNOWLEDGE = 0x80
HEADER_SENT_TIME = 0x8000
PEER_ID_NONE = 0x7FFF
SERVER_PEER_ID = 0  # each (ip, port) session sees us as its remote peer slot 0

# Fixed command sizes from dword_118D230 (0x0118D230); 6..9 carry variable payload.
FIXED_CMD_SIZES = {
    CMD_ACKNOWLEDGE: 8,
    CMD_CONNECT: 40,
    CMD_VERIFY_CONNECT: 36,
    CMD_DISCONNECT: 8,
    CMD_PING: 4,
    CMD_BANDWIDTH_LIMIT: 12,
    CMD_THROTTLE_CONFIGURE: 16,
}

RETRANSMIT_INTERVAL = 0.25
RETRANSMIT_MAX = 12
PEER_IDLE_TIMEOUT = 20.0
# F-39: unauthenticated CONNECT flood guards. A peer is "established" only once the client
# ACKs our 0xFF VERIFY_CONNECT (proving it received the server-chosen seq at that source IP).
MAX_PEERS = 512
MAX_UNESTABLISHED_PER_IP = 16
UNESTABLISHED_IDLE_TIMEOUT = 5.0

# H-14 operational bounds for the CLI-tunable values below. MTU/window clamps and the 100ms
# maintenance tick are protocol/internal implementation limits, not deployment policy knobs.
MIN_RETRANSMIT_INTERVAL = 0.05
MAX_RETRANSMIT_INTERVAL = 10.0
MAX_RETRANSMIT_RETRIES = 100
MAX_CONFIGURED_PEERS = 65_536
MAX_PEER_IDLE_TIMEOUT = 86_400.0
MAX_UNESTABLISHED_IDLE_TIMEOUT = 600.0


@dataclass
class _Outgoing:
    data: bytearray
    channel: int
    seq: int
    has_sent_time: bool
    last_sent: float
    retries: int = 0


@dataclass
class _Peer:
    addr: tuple[str, int]
    connect_id: int
    client_peer_id: int
    mtu: int
    window_size: int
    verify_tail: bytes  # CONNECT @12..35 (channelCount, inBW, outBW, throttle x3) echoed back
    out_seq: dict[int, int] = field(default_factory=dict)
    in_seq: dict[int, int] = field(default_factory=dict)
    unacked: dict[tuple[int, int], _Outgoing] = field(default_factory=dict)
    last_seen: float = field(default_factory=time.monotonic)
    verified: bool = False
    established: bool = False


def _clamp_mtu(mtu: int) -> int:
    return min(4096, max(576, mtu))


def _clamp_window(w: int) -> int:
    if w == 0:
        return 32768
    return min(32768, max(4096, w))


class ENetStunProtocol(asyncio.DatagramProtocol):
    """Asyncio datagram endpoint implementing just enough ENet 1.1-variant server for 32102.

    H-14 exposes conservative operational tuning while keeping the verified wire behavior and
    default values unchanged. Invalid programmatic values fail fast rather than silently disabling
    a timeout or flood guard.
    """

    def __init__(
        self,
        *,
        retransmit_interval: float = RETRANSMIT_INTERVAL,
        retransmit_max: int = RETRANSMIT_MAX,
        peer_idle_timeout: float = PEER_IDLE_TIMEOUT,
        max_peers: int = MAX_PEERS,
        max_unestablished_per_ip: int = MAX_UNESTABLISHED_PER_IP,
        unestablished_idle_timeout: float = UNESTABLISHED_IDLE_TIMEOUT,
    ) -> None:
        self.retransmit_interval = float(retransmit_interval)
        self.retransmit_max = int(retransmit_max)
        self.peer_idle_timeout = float(peer_idle_timeout)
        self.max_peers = int(max_peers)
        self.max_unestablished_per_ip = int(max_unestablished_per_ip)
        self.unestablished_idle_timeout = float(unestablished_idle_timeout)
        if not math.isfinite(self.retransmit_interval) or not (
            MIN_RETRANSMIT_INTERVAL <= self.retransmit_interval <= MAX_RETRANSMIT_INTERVAL
        ):
            raise ValueError(
                f"retransmit_interval must be {MIN_RETRANSMIT_INTERVAL}..{MAX_RETRANSMIT_INTERVAL}s"
            )
        if not 0 <= self.retransmit_max <= MAX_RETRANSMIT_RETRIES:
            raise ValueError(f"retransmit_max must be 0..{MAX_RETRANSMIT_RETRIES}")
        if not math.isfinite(self.peer_idle_timeout) or not (
            0.1 <= self.peer_idle_timeout <= MAX_PEER_IDLE_TIMEOUT
        ):
            raise ValueError(f"peer_idle_timeout must be 0.1..{MAX_PEER_IDLE_TIMEOUT}s")
        if not math.isfinite(self.unestablished_idle_timeout) or not (
            0.1 <= self.unestablished_idle_timeout <= MAX_UNESTABLISHED_IDLE_TIMEOUT
        ):
            raise ValueError(
                f"unestablished_idle_timeout must be 0.1..{MAX_UNESTABLISHED_IDLE_TIMEOUT}s"
            )
        if not 1 <= self.max_peers <= MAX_CONFIGURED_PEERS:
            raise ValueError(f"max_peers must be 1..{MAX_CONFIGURED_PEERS}")
        if not 1 <= self.max_unestablished_per_ip <= self.max_peers:
            raise ValueError("max_unestablished_per_ip must be 1..max_peers")
        self.transport: Optional[asyncio.DatagramTransport] = None
        self._peers: dict[tuple[str, int], _Peer] = {}
        self._maintain_task: Optional[asyncio.Task[None]] = None
        self._closed = False

    @property
    def port(self) -> int:
        assert self.transport is not None
        return int(self.transport.get_extra_info("sockname")[1])

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        self._maintain_task = asyncio.get_running_loop().create_task(self._maintain_loop())

    def error_received(self, exc: Exception) -> None:
        # Windows/Linux may surface ICMP port-unreachable when a client closes right after 32103.
        LOG.debug("ENet STUN UDP error: %s", exc)

    def close(self) -> None:
        self._closed = True
        if self._maintain_task is not None:
            self._maintain_task.cancel()
            self._maintain_task = None
        self._peers.clear()
        if self.transport is not None:
            self.transport.close()

    # -- outgoing helpers ---------------------------------------------------

    def _next_seq(self, peer: _Peer, channel: int) -> int:
        seq = (peer.out_seq.get(channel, 0) + 1) & 0xFFFF
        peer.out_seq[channel] = seq
        return seq

    def _send_raw(self, addr: tuple[str, int], data: bytes) -> None:
        if self.transport is not None and not self._closed:
            self.transport.sendto(data, addr)

    def _send_reliable_cmd(
        self, peer: _Peer, channel: int, body: bytes, *, seq: Optional[int] = None
    ) -> None:
        if seq is None:
            seq = self._next_seq(peer, channel)
        now = time.monotonic()
        sent_time = int(now * 1000) & 0xFFFF
        hdr = struct.pack(
            "<IHH", peer.connect_id, peer.client_peer_id | HEADER_SENT_TIME, sent_time
        )
        pkt = bytearray(hdr + body)
        self._send_raw(peer.addr, pkt)
        peer.unacked[(channel, seq)] = _Outgoing(
            data=pkt, channel=channel, seq=seq, has_sent_time=True, last_sent=now
        )

    def _send_verify_connect(self, peer: _Peer) -> None:
        if not peer.verified:
            peer.verified = True
            seq = self._next_seq(peer, 0xFF)
        else:
            seq = peer.out_seq.get(0xFF, 1)
        # sub_C75D58: {0x83, 0xFF, seq BE, outgoingPeerID=0 BE, mtu BE, windowSize BE32, @12..35 echo}
        body = struct.pack(">BBHHHI", 0x83, 0xFF, seq, SERVER_PEER_ID, peer.mtu, peer.window_size)
        body += peer.verify_tail
        assert len(body) == 36
        self._send_reliable_cmd(peer, 0xFF, body, seq=seq)

    def _send_ack(self, peer: _Peer, channel: int, received_seq: int, received_sent_time: int) -> None:
        # ACK datagram does NOT request another ACK and needs no sentTime (6B header + 8B cmd).
        pkt = struct.pack("<IH", peer.connect_id, peer.client_peer_id) + struct.pack(
            ">BBHHH", CMD_ACKNOWLEDGE, channel, 0, received_seq, received_sent_time
        )
        self._send_raw(peer.addr, pkt)

    def _handle_stun_probe(self, peer: _Peer, payload: bytes) -> None:
        # Connected probe from sub_AEC030: 0xD1 '0' <u32 seq LE> <u32 tick LE> [+18B optional]
        if len(payload) < 10 or payload[0] != 0xD1 or payload[1] != 0x30:
            LOG.debug("ENet STUN ignoring non-'0' ch0 payload (%dB) from %s", len(payload), peer.addr)
            return
        ip, port = peer.addr[0], peer.addr[1]
        reply = (
            b"\xd1\x30"
            + payload[2:10]
            + cstr(ip, 16)
            + struct.pack("<H", port & 0xFFFF)
        )
        seq = self._next_seq(peer, 0)
        body = struct.pack(">BBHH", CMD_SEND_RELIABLE | FLAG_ACKNOWLEDGE, 0, seq, len(reply)) + reply
        self._send_reliable_cmd(peer, 0, body, seq=seq)
        LOG.debug("ENet STUN echo -> %s:%d (seq=%d)", ip, port, seq)

    # -- incoming parser ----------------------------------------------------

    @staticmethod
    def _cmd_total_size(buf: bytes, pos: int, end: int) -> int:
        cmd = buf[pos] & 0x0F
        if cmd in FIXED_CMD_SIZES:
            return FIXED_CMD_SIZES[cmd]
        if pos + 6 > end:
            return -1
        if cmd in (CMD_SEND_RELIABLE, CMD_SEND_UNSEQUENCED):
            return 6 + struct.unpack_from(">H", buf, pos + 4)[0]
        if cmd == CMD_SEND_UNRELIABLE:
            if pos + 8 > end:
                return -1
            return 8 + struct.unpack_from(">H", buf, pos + 6)[0]
        if cmd == CMD_SEND_FRAGMENT:
            if pos + 24 > end:
                return -1
            return 24 + struct.unpack_from(">H", buf, pos + 22)[0]
        return -1

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        # Raw unconnected probes (0x0A prefix, sub_C6FD50) are player-to-player only; never reflect.
        if len(data) < 6 or data[0] == 0x0A:
            return
        connect_id, peer_flags = struct.unpack_from("<IH", data, 0)
        has_time = bool(peer_flags & HEADER_SENT_TIME)
        peer_id = peer_flags & 0x7FFF
        pos = 8 if has_time else 6
        if len(data) < pos + 4:
            return
        sent_time = struct.unpack_from(">H", data, 6)[0] if has_time else 0

        if peer_id == PEER_ID_NONE:
            if (data[pos] & 0x0F) != CMD_CONNECT or len(data) < pos + 40:
                return
            self._handle_connect(data[pos : pos + 40], connect_id, addr)
            return

        peer = self._peers.get(addr)
        if peer is None or peer.connect_id != connect_id or peer_id != SERVER_PEER_ID:
            return
        peer.last_seen = time.monotonic()

        end = len(data)
        while pos + 4 <= end:
            flags = data[pos]
            cmd = flags & 0x0F
            channel = data[pos + 1]
            seq = struct.unpack_from(">H", data, pos + 2)[0]
            size = self._cmd_total_size(data, pos, end)
            if size <= 0 or pos + size > end:
                break
            if flags & FLAG_ACKNOWLEDGE and cmd not in (CMD_CONNECT, CMD_ACKNOWLEDGE):
                self._send_ack(peer, channel, seq, sent_time)

            if cmd == CMD_ACKNOWLEDGE:
                ack_seq = struct.unpack_from(">H", data, pos + 4)[0]
                if peer.unacked.pop((channel, ack_seq), None) is not None and channel == 0xFF:
                    peer.established = True
            elif cmd == CMD_SEND_RELIABLE:
                dlen = struct.unpack_from(">H", data, pos + 4)[0]
                payload = data[pos + 6 : pos + 6 + dlen]
                # ENet reliable channel starts at incoming seq 1; drop retransmitted duplicates
                # (already ACKed above) using 16-bit wrap-aware comparison.
                prev = peer.in_seq.get(channel, 0)
                if channel == 0 and ((seq - prev) & 0xFFFF) < 0x8000 and seq != prev:
                    peer.in_seq[channel] = seq
                    self._handle_stun_probe(peer, payload)
            elif cmd == CMD_DISCONNECT:
                bye = struct.pack("<IH", peer.connect_id, peer.client_peer_id) + struct.pack(
                    ">BBHI", CMD_DISCONNECT, channel, 0, 0
                )
                self._send_raw(peer.addr, bye)
                self._peers.pop(addr, None)
                return
            pos += size

    def _handle_connect(self, cmd: bytes, datagram_connect_id: int, addr: tuple[str, int]) -> None:
        client_peer_id, mtu_raw, window_raw = struct.unpack_from(">HHI", cmd, 4)
        channel_count = struct.unpack_from(">I", cmd, 12)[0]
        if not (1 <= channel_count <= 255):
            return
        connect_id = struct.unpack_from("<I", cmd, 36)[0]
        if datagram_connect_id not in (0, connect_id):
            return
        peer = self._peers.get(addr)
        if peer is not None and peer.connect_id == connect_id:
            # Duplicate CONNECT before our VERIFY_CONNECT was ACKed: resend with same seq.
            self._send_verify_connect(peer)
            return
        if peer is None:
            # F-39: bound half-open CONNECT state per source IP before touching the global table.
            unestablished_from_ip = sum(
                1 for p in self._peers.values() if not p.established and p.addr[0] == addr[0]
            )
            if unestablished_from_ip >= self.max_unestablished_per_ip:
                return
            if len(self._peers) >= self.max_peers:
                self._expire_peers()
                if len(self._peers) >= self.max_peers:
                    # Evict the oldest half-open peer first; never drop established STUN clients.
                    half_open = [p for p in self._peers.values() if not p.established]
                    if half_open:
                        oldest = min(half_open, key=lambda p: p.last_seen)
                        self._peers.pop(oldest.addr, None)
                if len(self._peers) >= self.max_peers:
                    return
        peer = _Peer(
            addr=addr,
            connect_id=connect_id,
            client_peer_id=client_peer_id,
            mtu=_clamp_mtu(mtu_raw),
            window_size=_clamp_window(window_raw),
            verify_tail=cmd[12:36],
        )
        self._peers[addr] = peer
        self._send_verify_connect(peer)
        LOG.debug("ENet STUN CONNECT from %s:%d connectID=%08X mtu=%d", addr[0], addr[1], connect_id, peer.mtu)

    # -- maintenance --------------------------------------------------------

    def _expire_peers(self) -> None:
        now = time.monotonic()
        for addr, p in list(self._peers.items()):
            ttl = self.peer_idle_timeout if p.established else self.unestablished_idle_timeout
            if now - p.last_seen >= ttl:
                self._peers.pop(addr, None)

    async def _maintain_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(0.1)
                now = time.monotonic()
                self._expire_peers()
                for peer in list(self._peers.values()):
                    for key, out in list(peer.unacked.items()):
                        if now - out.last_sent < self.retransmit_interval:
                            continue
                        if out.retries >= self.retransmit_max:
                            peer.unacked.pop(key, None)
                            continue
                        out.retries += 1
                        out.last_sent = now
                        if out.has_sent_time:
                            struct.pack_into(">H", out.data, 6, int(now * 1000) & 0xFFFF)
                        self._send_raw(peer.addr, out.data)
        except asyncio.CancelledError:
            pass
