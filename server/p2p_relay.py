"""Transparent bidirectional UDP relay for symmetric-NAT / failed-punch Client<->Host pairs.

Why this works WITHOUT any client modification (verified against FSGameStartProcessMgr):
  * 32106 (sub_AEE4F0 L835893) REPLACES the client's peer table on every receipt, and state 2
    (sub_AEC6B0 L835239) records the FIRST observed '1' sender into peer+92 (obs_ip) / peer+120
    (obs_port). If both sides report recv_cnt == 0 in 32107, direct punching failed; we allocate
    a RelayPair and re-send 32106 substituting each side's endpoint with the relay port.
  * A RelayPair owns two UDP sockets: port_for(A) and port_for(B).
      - B is told A's endpoint is (advertise_ip, port_for(A)). Packets B sends there are learned
        as B's address and forwarded OUT of port_for(B) to A.
      - A therefore observes (advertise_ip, port_for(B)) as B's address (32107 obs_ip:obs_port),
        and replies to port_for(B), which forwards OUT of port_for(A) back to B.
  * After re-punching, Host's sub_AEDBA0 5B zero pre-poke targets Client's observed relay port,
    and 32114 points Client at Host's observed relay port. ENet CONNECT / VERIFY_CONNECT / ACK
    and all in-game 0xD1 Composer frames then flow transparently for the whole match.

Anti-amplification: each side accepts datagrams only from that player's TCP peer IP, canonicalized
to IPv4. An IPv4-mapped IPv6 socket address is normalized; a native IPv6 address is rejected. The
normalized STUN `pub_ip` is included only when it equals the same TCP peer IP, so it does not widen
the whitelist. LAN `loc_ip`, although validated and advertised for direct punching, is excluded from
the relay whitelist.

A side learns at most one (ip, port) endpoint, allowing source-port migration only from the same
canonical IPv4 address. The relay sends nothing until BOTH endpoints have been learned from traffic
admitted by the whitelist. This IP-only ACL is not account authentication, so sources behind the
same public IPv4 are indistinguishable. Any source that can reach a pair-specific socket from that
IP can be attributed to the expected peer and can claim or migrate its learned UDP endpoint. This is
an IP-level anti-reflection filter, not per-account packet authentication; the current client
protocol has no per-player relay token.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import time
from dataclasses import dataclass, field
from typing import Optional

from server.p2p_enet import MAX_DATAGRAM_SIZE, canonical_p2p_ipv4

LOG = logging.getLogger("fs_server.p2p_relay")

DEFAULT_MAX_RELAY_PAIRS = 256
MAX_RELAY_PAIRS = 4096  # hard safety ceiling; one pair owns two UDP sockets
MIN_RELAY_IDLE_TIMEOUT = 10.0
MAX_RELAY_IDLE_TIMEOUT = 86_400.0
MAX_RELAY_PACKET_SIZE = MAX_DATAGRAM_SIZE  # the verified client receive buffer / ENet MTU ceiling


def validate_p2p_advertise_ip(value: str) -> str:
    """Return a canonical IPv4 literal that fits the client's char[16] endpoint field."""
    if not isinstance(value, str) or not value:
        raise ValueError("P2P advertise address must be a non-empty IPv4 literal")
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise ValueError(
            "P2P advertise address must be an IPv4 literal (not a hostname/IPv6)"
        ) from exc
    if (
        address.is_unspecified
        or address.is_multicast
        or address == ipaddress.IPv4Address("255.255.255.255")
    ):
        raise ValueError(f"P2P advertise address {value!r} is not a usable unicast destination")
    return str(address)


def validate_relay_settings(
    max_pairs: int,
    idle_timeout: float,
    max_packet: int = MAX_RELAY_PACKET_SIZE,
) -> tuple[int, float, int]:
    """Validate operator-tunable relay resource limits before opening any listeners."""
    if (
        isinstance(max_pairs, bool)
        or not isinstance(max_pairs, int)
        or not 1 <= max_pairs <= MAX_RELAY_PAIRS
    ):
        raise ValueError(f"max_pairs must be 1..{MAX_RELAY_PAIRS}")
    if isinstance(idle_timeout, bool) or not isinstance(idle_timeout, (int, float)):
        raise ValueError("idle_timeout must be a finite number of seconds")
    try:
        idle_timeout = float(idle_timeout)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ValueError("idle_timeout must be a finite number of seconds") from exc
    if (
        not math.isfinite(idle_timeout)
        or not MIN_RELAY_IDLE_TIMEOUT <= idle_timeout <= MAX_RELAY_IDLE_TIMEOUT
    ):
        raise ValueError(
            f"idle_timeout must be {MIN_RELAY_IDLE_TIMEOUT}..{MAX_RELAY_IDLE_TIMEOUT}s"
        )
    if (
        isinstance(max_packet, bool)
        or not isinstance(max_packet, int)
        or not 1 <= max_packet <= MAX_RELAY_PACKET_SIZE
    ):
        raise ValueError(f"max_packet must be 1..{MAX_RELAY_PACKET_SIZE} bytes")
    return max_pairs, idle_timeout, max_packet


@dataclass
class RelayPair:
    key: frozenset[str]
    label_a: str
    label_b: str
    advertise_ip: str
    accounts: tuple[str, str]
    allowed_ips: dict[str, frozenset[str]]
    peer_addr: dict[str, Optional[tuple[str, int]]] = field(default_factory=dict)
    ports: dict[str, int] = field(default_factory=dict)
    transports: dict[str, asyncio.DatagramTransport] = field(default_factory=dict, repr=False)
    created: float = field(default_factory=time.monotonic)
    last_active: float = field(default_factory=time.monotonic)
    forwarded: int = 0
    dropped: int = 0
    closed: bool = False

    def port_for(self, account: str) -> int:
        return self.ports[account]

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        for tr in self.transports.values():
            tr.close()
        self.transports.clear()
        self.peer_addr.clear()
        self.ports.clear()


class _RelaySideProtocol(asyncio.DatagramProtocol):
    """Socket `owner` is the port advertised AS `owner`'s endpoint to the OTHER player.

    Hence datagrams arriving here come FROM `other` and are relayed OUT of `other`'s socket
    toward `owner`.
    """

    def __init__(self, mgr: "P2PRelayManager", pair: RelayPair, owner: str, other: str) -> None:
        self.mgr = mgr
        self.pair = pair
        self.owner = owner
        self.other = other

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        tr = transport  # type: ignore[assignment]
        self.pair.transports[self.owner] = tr
        self.pair.ports[self.owner] = int(tr.get_extra_info("sockname")[1])

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        pair = self.pair
        if pair.closed or not data or len(data) > self.mgr.max_packet:
            pair.dropped += 1
            return
        src_ip = canonical_p2p_ipv4(addr[0])
        allowed = pair.allowed_ips.get(self.other, frozenset())
        # F-39: fail closed when an account has no validated IPv4 (empty set must never mean
        # "allow any source", which would turn the relay into an open UDP reflector).
        if not src_ip or src_ip not in allowed:
            pair.dropped += 1
            return
        known = pair.peer_addr.get(self.other)
        if known is None:
            pair.peer_addr[self.other] = addr
            LOG.debug(
                "relay %s<->%s learned %s endpoint %s:%d (on port %d)",
                pair.label_a,
                pair.label_b,
                self.other,
                addr[0],
                addr[1],
                pair.ports.get(self.owner, 0),
            )
        elif known != addr:
            # Only permit port migration from the exact same IPv4 address (e.g. client socket
            # rebind); compare canonical forms so a dual-stack server's mapped form is equivalent.
            if canonical_p2p_ipv4(known[0]) != src_ip:
                pair.dropped += 1
                return
            pair.peer_addr[self.other] = addr
        dst = pair.peer_addr.get(self.owner)
        out_tr = pair.transports.get(self.other)
        if dst is None or out_tr is None:
            return  # both ends must speak first; 32106 probes retransmit every ~300ms
        try:
            out_tr.sendto(data, dst)
        except OSError as exc:
            # Count only datagrams accepted by the transport as forwarded. A synchronous
            # send failure is a dropped relay packet, not a successful forward.
            pair.dropped += 1
            LOG.debug(
                "relay %s<->%s forward from %s failed: %s",
                pair.label_a,
                pair.label_b,
                self.other,
                exc,
            )
            return
        pair.last_active = time.monotonic()
        pair.forwarded += 1

    def error_received(self, exc: Exception) -> None:
        # ICMP port-unreachable is expected while the remote NAT pinhole is not open yet.
        LOG.debug(
            "relay %s<->%s udp error on %s: %s",
            self.pair.label_a,
            self.pair.label_b,
            self.owner,
            exc,
        )


class P2PRelayManager:
    """Owns all active RelayPairs on the server; started/stopped with FreeStyleServer."""

    def __init__(
        self,
        host: str,
        advertise_ip: str,
        *,
        max_pairs: int = DEFAULT_MAX_RELAY_PAIRS,
        idle_timeout: float = 180.0,
        max_packet: int = MAX_RELAY_PACKET_SIZE,
    ) -> None:
        max_pairs, idle_timeout, max_packet = validate_relay_settings(
            max_pairs, idle_timeout, max_packet
        )
        self.host = host
        self.advertise_ip = validate_p2p_advertise_ip(advertise_ip)
        self.max_pairs = max_pairs
        self.idle_timeout = idle_timeout
        self.max_packet = max_packet
        self.pairs: dict[frozenset[str], RelayPair] = {}
        self._reaper: Optional[asyncio.Task[None]] = None
        self._allocation_lock = asyncio.Lock()
        self._closed = False

    def start(self) -> None:
        if self._reaper is None or self._reaper.done():
            self._closed = False
            self._reaper = asyncio.get_running_loop().create_task(self._reap_loop())

    async def allocate(
        self,
        acct_a: str,
        acct_b: str,
        *,
        label_a: str,
        label_b: str,
        ips_a: set[str],
        ips_b: set[str],
    ) -> Optional[RelayPair]:
        if not acct_a or not acct_b or acct_a == acct_b:
            raise ValueError("a relay pair requires two distinct non-empty accounts")
        clean_ips_a = frozenset(ip for raw_ip in ips_a if (ip := canonical_p2p_ipv4(raw_ip)))
        clean_ips_b = frozenset(ip for raw_ip in ips_b if (ip := canonical_p2p_ipv4(raw_ip)))
        if not clean_ips_a or not clean_ips_b:
            LOG.warning(
                "relay fail-closed: missing trusted source IP for %s<->%s",
                label_a,
                label_b,
            )
            return None
        key = frozenset((acct_a, acct_b))
        # Endpoint creation awaits the event loop. Serialize admission and binding so concurrent
        # room starts cannot exceed max_pairs, double-allocate the same key, or leak losing sockets.
        async with self._allocation_lock:
            if self._closed:
                return None
            existing = self.pairs.get(key)
            if existing is not None and not existing.closed:
                existing.allowed_ips[acct_a] = clean_ips_a
                existing.allowed_ips[acct_b] = clean_ips_b
                # F-39: forget UDP ports learned in a previous match so both ends must speak again
                # from the refreshed IP whitelist before any datagram is forwarded.
                existing.peer_addr.clear()
                existing.last_active = time.monotonic()
                return existing
            if len(self.pairs) >= self.max_pairs:
                LOG.warning(
                    "relay pair limit reached (%d); cannot relay %s<->%s",
                    self.max_pairs,
                    label_a,
                    label_b,
                )
                return None
            loop = asyncio.get_running_loop()
            pair = RelayPair(
                key=key,
                label_a=label_a,
                label_b=label_b,
                advertise_ip=self.advertise_ip,
                accounts=(acct_a, acct_b),
                allowed_ips={acct_a: clean_ips_a, acct_b: clean_ips_b},
            )
            try:
                for owner, other in ((acct_a, acct_b), (acct_b, acct_a)):
                    await loop.create_datagram_endpoint(
                        lambda o=owner, t=other: _RelaySideProtocol(self, pair, o, t),
                        local_addr=(self.host, 0),
                    )
            except OSError as exc:
                pair.close()
                LOG.warning(
                    "failed to bind relay sockets for %s<->%s: %s",
                    label_a,
                    label_b,
                    exc,
                )
                return None
            except BaseException:
                pair.close()
                raise
            self.pairs[key] = pair
            LOG.info(
                "relay ALLOCATE %s(%s:%d) <-> %s(%s:%d)",
                label_a,
                pair.advertise_ip,
                pair.ports[acct_a],
                label_b,
                pair.advertise_ip,
                pair.ports[acct_b],
            )
            return pair

    def release(self, key: frozenset[str]) -> None:
        pair = self.pairs.pop(key, None)
        if pair is not None:
            pair.close()
            LOG.info(
                "relay RELEASE %s<->%s (forwarded=%d, dropped=%d)",
                pair.label_a,
                pair.label_b,
                pair.forwarded,
                pair.dropped,
            )

    def release_many(self, keys: set[frozenset[str]]) -> None:
        for key in list(keys):
            self.release(key)

    async def _reap_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(min(30.0, self.idle_timeout / 2.0))
                now = time.monotonic()
                stale = [
                    k for k, p in self.pairs.items() if now - p.last_active > self.idle_timeout
                ]
                for k in stale:
                    LOG.info("relay idle timeout (>%.0fs)", self.idle_timeout)
                    self.release(k)
        except asyncio.CancelledError:
            pass

    async def close(self) -> None:
        async with self._allocation_lock:
            self._closed = True
            if self._reaper is not None:
                self._reaper.cancel()
                try:
                    await self._reaper
                except asyncio.CancelledError:
                    pass
                self._reaper = None
            self.release_many(set(self.pairs.keys()))
