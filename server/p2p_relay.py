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

Anti-amplification: a side only accepts datagrams from that player's known public/LAN/TCP IPs,
learns at most one (ip, port) per side (same-IP port updates allowed for reconnects), and never
sends anything until BOTH endpoints have been learned from legitimate client traffic.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Optional

LOG = logging.getLogger("fs_server.p2p_relay")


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
        src_ip = addr[0]
        allowed = pair.allowed_ips.get(self.other, frozenset())
        # F-39: fail closed when an account has no validated IP (empty set must never mean
        # "allow any source", which would turn the relay into an open UDP reflector).
        if src_ip not in allowed:
            pair.dropped += 1
            return
        known = pair.peer_addr.get(self.other)
        if known is None:
            pair.peer_addr[self.other] = addr
            LOG.debug(
                "relay %s<->%s learned %s endpoint %s:%d (on port %d)",
                pair.label_a, pair.label_b, self.other, addr[0], addr[1], pair.ports.get(self.owner, 0),
            )
        elif known != addr:
            # Only permit port migration from the exact same IP (e.g. client socket rebind).
            if known[0] != src_ip:
                pair.dropped += 1
                return
            pair.peer_addr[self.other] = addr
        dst = pair.peer_addr.get(self.owner)
        out_tr = pair.transports.get(self.other)
        if dst is None or out_tr is None:
            return  # both ends must speak first; 32106 probes retransmit every ~300ms
        pair.last_active = time.monotonic()
        pair.forwarded += 1
        try:
            out_tr.sendto(data, dst)
        except OSError:
            pass

    def error_received(self, exc: Exception) -> None:
        # ICMP port-unreachable is expected while the remote NAT pinhole is not open yet.
        LOG.debug("relay %s<->%s udp error on %s: %s", self.pair.label_a, self.pair.label_b, self.owner, exc)


class P2PRelayManager:
    """Owns all active RelayPairs on the server; started/stopped with FreeStyleServer."""

    def __init__(
        self,
        host: str,
        advertise_ip: str,
        *,
        max_pairs: int = 256,
        idle_timeout: float = 180.0,
        max_packet: int = 8192,
    ) -> None:
        self.host = host
        self.advertise_ip = advertise_ip
        self.max_pairs = max(1, max_pairs)
        self.idle_timeout = max(10.0, idle_timeout)
        self.max_packet = max_packet
        self.pairs: dict[frozenset[str], RelayPair] = {}
        self._reaper: Optional[asyncio.Task[None]] = None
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
        key = frozenset((acct_a, acct_b))
        existing = self.pairs.get(key)
        if existing is not None and not existing.closed:
            existing.allowed_ips[acct_a] = frozenset(ip for ip in ips_a if ip)
            existing.allowed_ips[acct_b] = frozenset(ip for ip in ips_b if ip)
            # F-39: forget UDP ports learned in a previous match so both ends must speak again
            # from the refreshed IP whitelist before any datagram is forwarded.
            existing.peer_addr.clear()
            existing.last_active = time.monotonic()
            return existing
        if len(self.pairs) >= self.max_pairs:
            LOG.warning("relay pair limit reached (%d); cannot relay %s<->%s", self.max_pairs, label_a, label_b)
            return None
        loop = asyncio.get_running_loop()
        pair = RelayPair(
            key=key,
            label_a=label_a,
            label_b=label_b,
            advertise_ip=self.advertise_ip,
            accounts=(acct_a, acct_b),
            allowed_ips={
                acct_a: frozenset(ip for ip in ips_a if ip),
                acct_b: frozenset(ip for ip in ips_b if ip),
            },
        )
        try:
            for owner, other in ((acct_a, acct_b), (acct_b, acct_a)):
                await loop.create_datagram_endpoint(
                    lambda o=owner, t=other: _RelaySideProtocol(self, pair, o, t),
                    local_addr=(self.host, 0),
                )
        except OSError as exc:
            pair.close()
            LOG.warning("failed to bind relay sockets for %s<->%s: %s", label_a, label_b, exc)
            return None
        self.pairs[key] = pair
        LOG.info(
            "relay ALLOCATE %s(%s:%d) <-> %s(%s:%d)",
            label_a, pair.advertise_ip, pair.ports[acct_a],
            label_b, pair.advertise_ip, pair.ports[acct_b],
        )
        return pair

    def release(self, key: frozenset[str]) -> None:
        pair = self.pairs.pop(key, None)
        if pair is not None:
            pair.close()
            LOG.info(
                "relay RELEASE %s<->%s (forwarded=%d, dropped=%d)",
                pair.label_a, pair.label_b, pair.forwarded, pair.dropped,
            )

    def release_many(self, keys: set[frozenset[str]]) -> None:
        for key in list(keys):
            self.release(key)

    async def _reap_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(min(30.0, self.idle_timeout / 2.0))
                now = time.monotonic()
                stale = [k for k, p in self.pairs.items() if now - p.last_active > self.idle_timeout]
                for k in stale:
                    LOG.info("relay idle timeout (>%.0fs)", self.idle_timeout)
                    self.release(k)
        except asyncio.CancelledError:
            pass

    async def close(self) -> None:
        self._closed = True
        if self._reaper is not None:
            self._reaper.cancel()
            try:
                await self._reaper
            except asyncio.CancelledError:
                pass
            self._reaper = None
        self.release_many(set(self.pairs.keys()))
