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
import ipaddress
import logging
import math
import struct
import time
from collections import OrderedDict, deque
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

# The executable's .data table at VA 0x0118D230 is the 12-u32 sequence
# (0, 8, 40, 36, 8, 4, 6, 8, 24, 8, 12, 16). IDs 6..9 have base sizes 6/8/24/8 and add
# variable data lengths; this map contains only fixed-size commands.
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

# The client ENet host receives into a 4096-byte buffer (ENET_MTU_MAX). Reject oversized UDP
# datagrams before parsing so the Python endpoint has the same hard wire ceiling.
MAX_DATAGRAM_SIZE = 4096
# STUN sends five reliable probes about 300ms apart. A small burst cushion tolerates a retry
# without permitting a connected UDP peer to use this endpoint as an unbounded reflector.
STUN_PROBE_RATE_PER_SEC = 20.0
STUN_PROBE_BURST = 10.0
STUN_OBSERVATION_TTL = 30.0
MAX_STUN_OBSERVATIONS = 4096
MAX_UNACKED_PER_PEER = 64
MAX_TOTAL_UNACKED = 32_768
# Ch0 probes are independent observations; retain a bounded replay window so a reordered but
# otherwise-new reliable probe is still echoed while retransmissions remain de-duplicated.
RELIABLE_DEDUP_WINDOW = 64

# H-14 operational bounds for the CLI-tunable values below. MTU/window clamps and the 100ms
# maintenance tick are protocol/internal implementation limits, not deployment policy knobs.
MIN_RETRANSMIT_INTERVAL = 0.05
MAX_RETRANSMIT_INTERVAL = 10.0
MAX_RETRANSMIT_RETRIES = 100
MAX_CONFIGURED_PEERS = 65_536
MAX_PEER_IDLE_TIMEOUT = 86_400.0
MAX_UNESTABLISHED_IDLE_TIMEOUT = 600.0


def canonical_p2p_ipv4(value: object) -> str:
    """Canonicalize the IPv4 address form used by the 2013 client P2P sockets/wire fields.

    Accept IPv4-mapped IPv6 peer strings for dual-stack server sockets, but return no address for
    native IPv6: the client uses AF_INET and serializes endpoints in char[16] fields.
    """
    if not isinstance(value, str):
        return ""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return ""
    if isinstance(address, ipaddress.IPv4Address):
        return str(address)
    if address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return ""


def validate_enet_settings(
    retransmit_interval: object,
    retransmit_max: object,
    peer_idle_timeout: object,
    max_peers: object,
    max_unestablished_per_ip: object,
    unestablished_idle_timeout: object,
) -> tuple[float, int, float, int, int, float]:
    """Strictly validate the public ENet policy knobs, including direct ServerConfig callers."""
    seconds: list[float] = []
    for label, value in (
        ("retransmit_interval", retransmit_interval),
        ("peer_idle_timeout", peer_idle_timeout),
        ("unestablished_idle_timeout", unestablished_idle_timeout),
    ):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{label} must be a finite number of seconds")
        try:
            number = float(value)
        except (OverflowError, ValueError) as exc:
            raise ValueError(f"{label} must be a finite number of seconds") from exc
        if not math.isfinite(number):
            raise ValueError(f"{label} must be a finite number of seconds")
        seconds.append(number)
    (
        retransmit_interval_value,
        peer_idle_timeout_value,
        unestablished_idle_timeout_value,
    ) = seconds

    integer_values: list[int] = []
    for label, value in (
        ("retransmit_max", retransmit_max),
        ("max_peers", max_peers),
        ("max_unestablished_per_ip", max_unestablished_per_ip),
    ):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{label} must be an integer")
        integer_values.append(value)
    retransmit_max_value, max_peers_value, half_open_per_ip_value = integer_values

    if not MIN_RETRANSMIT_INTERVAL <= retransmit_interval_value <= MAX_RETRANSMIT_INTERVAL:
        raise ValueError(
            f"retransmit_interval must be {MIN_RETRANSMIT_INTERVAL}..{MAX_RETRANSMIT_INTERVAL}s"
        )
    if not 0 <= retransmit_max_value <= MAX_RETRANSMIT_RETRIES:
        raise ValueError(f"retransmit_max must be 0..{MAX_RETRANSMIT_RETRIES}")
    if not 0.1 <= peer_idle_timeout_value <= MAX_PEER_IDLE_TIMEOUT:
        raise ValueError(f"peer_idle_timeout must be 0.1..{MAX_PEER_IDLE_TIMEOUT}s")
    if not 0.1 <= unestablished_idle_timeout_value <= MAX_UNESTABLISHED_IDLE_TIMEOUT:
        raise ValueError(
            f"unestablished_idle_timeout must be 0.1..{MAX_UNESTABLISHED_IDLE_TIMEOUT}s"
        )
    if not 1 <= max_peers_value <= MAX_CONFIGURED_PEERS:
        raise ValueError(f"max_peers must be 1..{MAX_CONFIGURED_PEERS}")
    if not 1 <= half_open_per_ip_value <= max_peers_value:
        raise ValueError("max_unestablished_per_ip must be 1..max_peers")
    return (
        retransmit_interval_value,
        retransmit_max_value,
        peer_idle_timeout_value,
        max_peers_value,
        half_open_per_ip_value,
        unestablished_idle_timeout_value,
    )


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
    in_recent: dict[int, deque[int]] = field(default_factory=dict)
    unacked: dict[tuple[int, int], _Outgoing] = field(default_factory=dict)
    last_seen: float = field(default_factory=time.monotonic)
    stun_probe_tokens: float = STUN_PROBE_BURST
    stun_probe_updated: float = field(default_factory=time.monotonic)
    verified: bool = False
    established: bool = False


def _pack_datagram_header(
    connect_id: int, peer_id: int, *, sent_time: Optional[int] = None
) -> bytes:
    """Pack this variant's mixed-endian header: LE connectID, then BE peerID/flags/time."""
    peer_flags = peer_id | (HEADER_SENT_TIME if sent_time is not None else 0)
    header = struct.pack("<I", connect_id) + struct.pack(">H", peer_flags)
    if sent_time is not None:
        header += struct.pack(">H", sent_time & 0xFFFF)
    return header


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
        (
            self.retransmit_interval,
            self.retransmit_max,
            self.peer_idle_timeout,
            self.max_peers,
            self.max_unestablished_per_ip,
            self.unestablished_idle_timeout,
        ) = validate_enet_settings(
            retransmit_interval,
            retransmit_max,
            peer_idle_timeout,
            max_peers,
            max_unestablished_per_ip,
            unestablished_idle_timeout,
        )
        self.transport: Optional[asyncio.DatagramTransport] = None
        self._peers: dict[tuple[str, int], _Peer] = {}
        # Keep the unauthenticated half-open cap O(1) per CONNECT. Scanning the full peer table
        # for every rejected CONNECT would amplify a small UDP input into work proportional to
        # the configured peer cap.
        self._unestablished_by_ip: dict[str, int] = {}
        self._total_unacked = 0
        self._observed_stun_endpoints: OrderedDict[tuple[int, str, int], float] = OrderedDict()
        self._maintain_task: Optional[asyncio.Task[None]] = None
        self._closed = False

    @property
    def port(self) -> int:
        assert self.transport is not None
        return int(self.transport.get_extra_info("sockname")[1])

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        self._maintain_task = asyncio.get_running_loop().create_task(self._maintain_loop())
        self._maintain_task.set_name("enet-stun-maintenance")
        self._maintain_task.add_done_callback(self._on_maintain_task_done)

    def _on_maintain_task_done(self, task: asyncio.Task[None]) -> None:
        """Retrieve background maintenance errors without exposing exception text."""
        if self._maintain_task is task:
            self._maintain_task = None
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            LOG.error(
                "[%s] ENet STUN maintenance task failed (%s)",
                task.get_name(),
                type(exc).__name__,
            )

    def error_received(self, exc: Exception) -> None:
        # Windows/Linux may surface ICMP port-unreachable when a client closes right after 32103.
        LOG.debug("ENet STUN UDP error: %s", exc)

    def close(self) -> None:
        self._closed = True
        if self._maintain_task is not None:
            self._maintain_task.cancel()
            self._maintain_task = None
        self._peers.clear()
        self._unestablished_by_ip.clear()
        self._total_unacked = 0
        self._observed_stun_endpoints.clear()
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

    def _discard_peer(self, addr: tuple[str, int]) -> Optional[_Peer]:
        peer = self._peers.pop(addr, None)
        if peer is not None:
            self._total_unacked = max(0, self._total_unacked - len(peer.unacked))
            if not peer.established:
                source_ip = canonical_p2p_ipv4(peer.addr[0])
                count = self._unestablished_by_ip.get(source_ip, 0)
                if count <= 1:
                    self._unestablished_by_ip.pop(source_ip, None)
                else:
                    self._unestablished_by_ip[source_ip] = count - 1
        return peer

    def _mark_established(self, peer: _Peer) -> None:
        if peer.established:
            return
        peer.established = True
        source_ip = canonical_p2p_ipv4(peer.addr[0])
        count = self._unestablished_by_ip.get(source_ip, 0)
        if count <= 1:
            self._unestablished_by_ip.pop(source_ip, None)
        else:
            self._unestablished_by_ip[source_ip] = count - 1

    def _send_reliable_cmd(
        self, peer: _Peer, channel: int, body: bytes, *, seq: Optional[int] = None
    ) -> None:
        if seq is None:
            seq = self._next_seq(peer, channel)
        key = (channel, seq)
        existing = peer.unacked.get(key)
        if existing is None and (
            len(peer.unacked) >= MAX_UNACKED_PER_PEER or self._total_unacked >= MAX_TOTAL_UNACKED
        ):
            LOG.warning(
                "ENet reliable queue limit reached for %s; dropping outbound command",
                peer.addr,
            )
            return
        now = time.monotonic()
        sent_time = int(now * 1000) & 0xFFFF
        hdr = _pack_datagram_header(peer.connect_id, peer.client_peer_id, sent_time=sent_time)
        pkt = bytearray(hdr + body)
        self._send_raw(peer.addr, pkt)
        peer.unacked[key] = _Outgoing(
            data=pkt,
            channel=channel,
            seq=seq,
            has_sent_time=True,
            last_sent=now,
            retries=existing.retries if existing is not None else 0,
        )
        if existing is None:
            self._total_unacked += 1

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

    def _send_ack(
        self, peer: _Peer, channel: int, received_seq: int, received_sent_time: int
    ) -> None:
        # ACK datagram does NOT request another ACK and needs no sentTime (6B header + 8B cmd).
        pkt = _pack_datagram_header(peer.connect_id, peer.client_peer_id) + struct.pack(
            ">BBHHH", CMD_ACKNOWLEDGE, channel, 0, received_seq, received_sent_time
        )
        self._send_raw(peer.addr, pkt)

    @staticmethod
    def _accept_reliable_seq(peer: _Peer, channel: int, seq: int) -> bool:
        """Accept each ch0 sequence once, tolerating a bounded amount of UDP reordering."""
        recent = peer.in_recent.setdefault(channel, deque(maxlen=RELIABLE_DEDUP_WINDOW))
        if seq in recent:
            return False
        previous = peer.in_seq.get(channel)
        if previous is None:
            peer.in_seq[channel] = seq
            recent.append(seq)
            return True
        ahead = (seq - previous) & 0xFFFF
        if 0 < ahead < 0x8000:
            peer.in_seq[channel] = seq
            recent.append(seq)
            return True
        behind = (previous - seq) & 0xFFFF
        if 0 < behind < RELIABLE_DEDUP_WINDOW:
            recent.append(seq)
            return True
        return False

    @staticmethod
    def _consume_stun_probe_token(peer: _Peer, now: float) -> bool:
        elapsed = max(0.0, now - peer.stun_probe_updated)
        peer.stun_probe_tokens = min(
            STUN_PROBE_BURST,
            peer.stun_probe_tokens + elapsed * STUN_PROBE_RATE_PER_SEC,
        )
        peer.stun_probe_updated = now
        if peer.stun_probe_tokens < 1.0:
            return False
        peer.stun_probe_tokens -= 1.0
        return True

    def _prune_stun_observations(self, now: float) -> None:
        while self._observed_stun_endpoints:
            _key, observed_at = next(iter(self._observed_stun_endpoints.items()))
            if (
                now - observed_at <= STUN_OBSERVATION_TTL
                and len(self._observed_stun_endpoints) <= MAX_STUN_OBSERVATIONS
            ):
                break
            self._observed_stun_endpoints.popitem(last=False)

    def has_observed_stun_endpoint(self, seq: int, ip: str, port: int) -> bool:
        """Check a reported 32103 public port against recent server-seen UDP source tuples."""
        source_ip = canonical_p2p_ipv4(ip)
        if not source_ip:
            return False
        now = time.monotonic()
        self._prune_stun_observations(now)
        key = (seq & 0xFFFFFFFF, source_ip, int(port))
        observed_at = self._observed_stun_endpoints.get(key)
        if observed_at is None or now - observed_at > STUN_OBSERVATION_TTL:
            return False
        return True

    def _remember_stun_observation(self, seq: int, addr: tuple[str, int], now: float) -> None:
        source_ip = canonical_p2p_ipv4(addr[0])
        if not source_ip:
            return
        key = (seq & 0xFFFFFFFF, source_ip, addr[1])
        self._observed_stun_endpoints[key] = now
        self._observed_stun_endpoints.move_to_end(key)
        self._prune_stun_observations(now)

    @staticmethod
    def _is_stun_probe(payload: bytes) -> bool:
        # Connected probe from sub_AEC030: 0xD1 '0' <u32 seq LE> <u32 tick LE> [+18B optional].
        return len(payload) >= 10 and payload[:2] == b"\xd1\x30"

    def _handle_stun_probe(self, peer: _Peer, payload: bytes) -> None:
        # The parser validates the application header and consumes a token before ACKing, so a
        # retransmission can be ACKed without producing an unbounded response stream.
        if not self._is_stun_probe(payload):
            LOG.debug(
                "ENet STUN ignoring non-'0' ch0 payload (%dB) from %s",
                len(payload),
                peer.addr,
            )
            return
        now = time.monotonic()
        ip, port = canonical_p2p_ipv4(peer.addr[0]), peer.addr[1]
        if not ip:
            return
        req_seq = struct.unpack_from("<I", payload, 2)[0]
        self._remember_stun_observation(req_seq, peer.addr, now)
        reply = b"\xd1\x30" + payload[2:10] + cstr(ip, 16) + struct.pack("<H", port & 0xFFFF)
        seq = self._next_seq(peer, 0)
        body = (
            struct.pack(">BBHH", CMD_SEND_RELIABLE | FLAG_ACKNOWLEDGE, 0, seq, len(reply)) + reply
        )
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
        if cmd == CMD_SEND_RELIABLE:
            return 6 + struct.unpack_from(">H", buf, pos + 4)[0]
        if cmd in (CMD_SEND_UNRELIABLE, CMD_SEND_UNSEQUENCED):
            # Both carry a 16-bit sequence/group field followed by a 16-bit data length.
            if pos + 8 > end:
                return -1
            return 8 + struct.unpack_from(">H", buf, pos + 6)[0]
        if cmd == CMD_SEND_FRAGMENT:
            if pos + 24 > end:
                return -1
            # ENetProtocolSendFragment.dataLength is at command @+6; @+20 is fragmentOffset.
            return 24 + struct.unpack_from(">H", buf, pos + 6)[0]
        return -1

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        # ENet datagrams begin with an arbitrary little-endian connectID; a valid ID can itself
        # start with 0x0A, the marker used by raw peer-to-peer punch packets. Parse the ENet
        # header first and only handle commands for a matching peer, rather than dropping every
        # datagram whose first byte happens to equal the raw-probe marker.
        if len(data) < 6 or len(data) > MAX_DATAGRAM_SIZE:
            return
        if not canonical_p2p_ipv4(addr[0]):
            return
        connect_id = struct.unpack_from("<I", data, 0)[0]
        peer_flags = struct.unpack_from(">H", data, 4)[0]
        has_time = bool(peer_flags & HEADER_SENT_TIME)
        peer_id = peer_flags & 0x7FFF
        pos = 8 if has_time else 6
        if len(data) < pos + 4:
            return
        sent_time = struct.unpack_from(">H", data, 6)[0] if has_time else 0

        if peer_id == PEER_ID_NONE:
            cmd_flags, channel = data[pos], data[pos + 1]
            if (
                (cmd_flags & 0x0F) != CMD_CONNECT
                or not (cmd_flags & FLAG_ACKNOWLEDGE)
                or (cmd_flags & 0x70) != 0
                or channel != 0xFF
                or len(data) < pos + 40
            ):
                return
            self._handle_connect(data[pos : pos + 40], connect_id, addr)
            return

        peer = self._peers.get(addr)
        if peer is None or peer.connect_id != connect_id or peer_id != SERVER_PEER_ID:
            return

        end = len(data)
        while pos + 4 <= end:
            flags = data[pos]
            cmd = flags & 0x0F
            channel = data[pos + 1]
            seq = struct.unpack_from(">H", data, pos + 2)[0]
            size = self._cmd_total_size(data, pos, end)
            if size <= 0 or pos + size > end:
                break

            if cmd == CMD_ACKNOWLEDGE:
                ack_seq = struct.unpack_from(">H", data, pos + 4)[0]
                if peer.unacked.pop((channel, ack_seq), None) is not None:
                    self._total_unacked = max(0, self._total_unacked - 1)
                    peer.last_seen = time.monotonic()
                    if channel == 0xFF:
                        self._mark_established(peer)
            elif cmd == CMD_SEND_RELIABLE:
                dlen = struct.unpack_from(">H", data, pos + 4)[0]
                payload = data[pos + 6 : pos + 6 + dlen]
                # This endpoint only implements the client's established ch0 STUN probes.
                # Consume a token before emitting either the transport ACK or STUN echo: without
                # this gate arbitrary reliable commands (or duplicate probes) could amplify UDP.
                if (
                    peer.established
                    and channel == 0
                    and flags & FLAG_ACKNOWLEDGE
                    and self._is_stun_probe(payload)
                ):
                    now = time.monotonic()
                    if self._consume_stun_probe_token(peer, now):
                        peer.last_seen = now
                        self._send_ack(peer, channel, seq, sent_time)
                        # ACK retransmissions (including duplicates) but dispatch each reliable
                        # sequence at most once; tolerate bounded reordering as normal UDP requires.
                        if self._accept_reliable_seq(peer, channel, seq):
                            self._handle_stun_probe(peer, payload)
                    else:
                        LOG.debug("ENet STUN probe rate limit reached for %s", peer.addr)
            elif cmd == CMD_DISCONNECT:
                if peer.established:
                    if flags & FLAG_ACKNOWLEDGE:
                        self._send_ack(peer, channel, seq, sent_time)
                    bye = _pack_datagram_header(peer.connect_id, peer.client_peer_id) + struct.pack(
                        ">BBHI", CMD_DISCONNECT, channel, 0, 0
                    )
                    self._send_raw(peer.addr, bye)
                self._discard_peer(addr)
                return
            pos += size

    def _handle_connect(self, cmd: bytes, datagram_connect_id: int, addr: tuple[str, int]) -> None:
        source_ip = canonical_p2p_ipv4(addr[0])
        if not source_ip:
            return
        if len(cmd) != 40 or cmd[0] != (CMD_CONNECT | FLAG_ACKNOWLEDGE) or cmd[1] != 0xFF:
            return
        client_peer_id, mtu_raw, window_raw = struct.unpack_from(">HHI", cmd, 4)
        channel_count = struct.unpack_from(">I", cmd, 12)[0]
        if client_peer_id == PEER_ID_NONE or not (1 <= channel_count <= 255):
            return
        connect_id = struct.unpack_from("<I", cmd, 36)[0]
        if datagram_connect_id not in (0, connect_id):
            return
        peer = self._peers.get(addr)
        if peer is not None and peer.connect_id == connect_id:
            # Duplicate CONNECT before our VERIFY_CONNECT was ACKed: resend with same seq.
            self._send_verify_connect(peer)
            return
        if peer is not None:
            self._discard_peer(addr)
            peer = None
        if peer is None:
            # F-39: bound half-open CONNECT state per source IP before touching the global table.
            # The counter is maintained on create/establish/discard so a rejected CONNECT remains
            # O(1) even when the global peer cap is configured large.
            unestablished_from_ip = self._unestablished_by_ip.get(source_ip, 0)
            if unestablished_from_ip >= self.max_unestablished_per_ip:
                return
            if len(self._peers) >= self.max_peers:
                self._expire_peers()
                if len(self._peers) >= self.max_peers:
                    # Evict the oldest half-open peer first; never drop established STUN clients.
                    half_open = [p for p in self._peers.values() if not p.established]
                    if half_open:
                        oldest = min(half_open, key=lambda p: p.last_seen)
                        self._discard_peer(oldest.addr)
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
        self._unestablished_by_ip[source_ip] = self._unestablished_by_ip.get(source_ip, 0) + 1
        self._send_verify_connect(peer)
        LOG.debug(
            "ENet STUN CONNECT from %s:%d connectID=%08X mtu=%d",
            addr[0],
            addr[1],
            connect_id,
            peer.mtu,
        )

    # -- maintenance --------------------------------------------------------

    def _expire_peers(self) -> None:
        now = time.monotonic()
        for addr, p in list(self._peers.items()):
            ttl = self.peer_idle_timeout if p.established else self.unestablished_idle_timeout
            if now - p.last_seen >= ttl:
                self._discard_peer(addr)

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
                            if peer.unacked.pop(key, None) is not None:
                                self._total_unacked = max(0, self._total_unacked - 1)
                            continue
                        out.retries += 1
                        out.last_sent = now
                        if out.has_sent_time:
                            sent_time = int(now * 1000) & 0xFFFF
                            struct.pack_into(">H", out.data, 6, sent_time)
                        try:
                            self._send_raw(peer.addr, out.data)
                        except OSError as exc:
                            # A transient UDP send error must not kill peer expiry/retransmission.
                            LOG.debug("ENet STUN retransmit send failed (%s)", type(exc).__name__)
        except asyncio.CancelledError:
            raise
