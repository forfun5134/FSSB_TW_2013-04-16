#!/usr/bin/env python3
"""Stage 4 pre-game TCP control handshake (32100..32115) before S->C 6025{0}.

Drives FSGameStartProcessMgr (0x11B1930) on every room member while all clients are still
in the Room layer (Game layer has NO 321xx TCP handlers):

  32100 {seq, arg1, net_type}          -> all 32101 {seq, 0, dt}
  32102 {seq, stun_ip, stun_port}      -> all 32103 (5x ENet '0' echoes -> pub/loc IP:port + RTT)
  32110 {seq, 0, host, 10x ping_bar}   (UI only; preliminary host + signal bars)
  32106 {seq, k, other_peers[51B]}     -> all 32107 (peer-to-peer UDP '1'/'2' punch results)
  32108 {seq, bw_kbps} (multi-player)  -> all 32109 (1500ms peer 'a' upload probe results)
  [if any Client<->Host pair got 0 '2' replies in BOTH directions and p2p_relay is on:
   allocate RelayPair -> re-send 32106 with relay ports to Host+affected Clients -> 32107]
  32112 {seq, 0, ..., opts} to Host    -> Host 32113 {seq, 0, 0} (state 5: binds mgr+404 as ENet server,
                                          sub_AEDBA0 sends 5B raw UDP pre-poke to each peer's obs_ip:obs_port)
  32114 {seq, host_ip, host_port}      -> each Client 32115 {seq, 0} (state 6: plain ENet connect, IsConnected)
  all ready                            -> on_success() sends 6025{0} and switches stage to "game"

NOTE (verified via CLogicLayer_Host::sub_A58E70 -> sub_A4BE60 L763587/L758711): a player-client Host
ONLY understands CPacketComposer P2P packets (1101, 1000, ...) and drops the raw 45B '5'+rules packet.
32112 @4!=0 (state 7/8 '5' handoff -> 32113) is for the official dedicated Host-Server (32110
host_missing>0, "host-server is now hosting"), NOT for player-hosted matches. Player-hosted Clients
MUST be connected with 32114 (state 6) -> 32115, then exchange Composer 1101 after 6025.

Any non-zero client result, member departure or per-phase timeout aborts the handshake back to Room
(no client ever receives 6025 unless the Host reported 32113 AND every Client reported 32115).
"""

from __future__ import annotations

import asyncio
import enum
import ipaddress
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Iterable, Optional, Sequence

from server.p2p_enet import canonical_p2p_ipv4
from server.p2p_relay import RelayPair
from server.protocol import (
    DEFAULT_P2P_BW_KBPS,
    NET_TYPE_ENET,
    P2PPeerEndpoint,
    PeerProbeResult,
    StunReport,
    build_32100,
    build_32102,
    build_32106,
    build_32108,
    build_32110,
    build_32112,
    build_32114,
    normalize_p2p_bw_kbps,
    parse_32101,
    parse_32103,
    parse_32107,
    parse_32109,
    parse_32113,
    parse_32115,
    validate_p2p_backend,
)

if TYPE_CHECKING:
    from server.fs_server import ClientConnection, FreeStyleServer, GameRoom

LOG = logging.getLogger("fs_start")

# Defensive fallback for helper-level use with incomplete reports. The normal _run path waits
# for every successful 32103 before announcing/electing a Host, so this is not a wire timeout value.
UNKNOWN_RTT_MS = 999

# P2P LAN punching may advertise only common non-global unicast ranges. `not ip.is_global` is
# broader (it also includes unspecified, multicast, documentation and reserved ranges), none of
# which is a valid client LAN endpoint. A public address is accepted only when it equals the
# actual TCP peer address (F-40).
_TRUSTED_P2P_LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",  # RFC 1918
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",  # loopback, link-local, CGNAT
    )
)


class StartPhase(enum.Enum):
    INIT = "32101"
    STUN = "32103"
    PUNCH = "32107"
    SPEED = "32109"
    HOST_BIND = "32113(host)"
    CLIENTS = "32115(clients)"
    DONE = "done"
    FAILED = "failed"


class HandshakeError(Exception):
    """Expected abort (timeout, client error code, invalid endpoint)."""


@dataclass
class _Participant:
    account: str
    char_name: str
    conn: "ClientConnection"
    order: int
    chief: bool
    init_code: Optional[int] = None
    stun: Optional[StunReport] = None
    punch: Optional[dict[str, PeerProbeResult]] = None
    speed: Optional[dict[str, int]] = None
    host_ready: bool = False
    ready_port: int = 0
    client_ready: bool = False


class GameStartHandshake:
    """One shot per room.game_seq; owned by FreeStyleServer and attached to GameRoom.handshake."""

    def __init__(
        self,
        server: "FreeStyleServer",
        room: "GameRoom",
        seq: int,
        *,
        on_success: Callable[["GameStartHandshake", str], None],
        on_failure: Callable[["GameStartHandshake", str], None],
        net_type: int = NET_TYPE_ENET,
        bw_kbps: int = DEFAULT_P2P_BW_KBPS,
        opts: Sequence[int] = (0, 0, 0, 0),
    ) -> None:
        self.server = server
        self.cfg = server.cfg
        self.room = room
        self.seq = seq & 0xFFFFFFFF
        self.net_type = validate_p2p_backend(net_type)
        self.bw_kbps = normalize_p2p_bw_kbps(bw_kbps)
        self.opts = tuple(int(x) for x in opts)
        self.on_success = on_success
        self.on_failure = on_failure
        self.phase = StartPhase.INIT
        self.host_account: str = ""
        self.fail_reason: str = ""
        self.parts: dict[str, _Participant] = {}
        for idx, m in enumerate(room.members.values()):
            if m.conn.account is None:
                continue
            self.parts[m.conn.account.account] = _Participant(
                account=m.conn.account.account,
                char_name=m.char.name,
                conn=m.conn,
                order=idx,
                chief=m.chief,
            )
        self._by_char = {p.char_name: p for p in self.parts.values()}
        self.relays: dict[frozenset[str], RelayPair] = {}
        self._wake = asyncio.Event()
        self._task: Optional[asyncio.Task[None]] = None
        self._finished = False

    @property
    def done(self) -> bool:
        return self._finished

    def start(self) -> None:
        self._task = asyncio.get_running_loop().create_task(self._run())

    def cancel(self) -> None:
        self._finished = True
        self._release_relays()
        if self._task is not None and not self._task.done():
            self._task.cancel()

    def _release_relays(self) -> None:
        if self.relays and self.server.relay is not None:
            self.server.relay.release_many(set(self.relays.keys()))
        self.relays.clear()

    # Note: FreeStyleServer.leave_room calls room.handshake.cancel() directly and keeps
    # the single abort notification in _on_handshake_failed().

    # -- C->S entry point ---------------------------------------------------

    def handle_packet(self, account: str, pid: int, payload: bytes) -> bool:
        """Consume a 321xx reply if it belongs to this handshake. Never raises on bad wire data."""
        part = self.parts.get(account)
        if part is None:
            return False
        if self._finished:
            return True
        try:
            if pid == 32101:
                seq, code, _dt = parse_32101(payload)
                if not self._accept(seq, StartPhase.INIT, pid, part):
                    return True
                part.init_code = code
                if code != 0:
                    self._abort(f"{part.char_name} 32101 error {code}")
                    return True
            elif pid == 32103:
                rep = parse_32103(payload)
                if not self._accept(rep.seq, StartPhase.STUN, pid, part):
                    return True
                part.stun = rep
                if rep.status != 0:
                    self._abort(
                        f"{part.char_name} 32103 STUN failed (status={rep.status}, err={rep.err})"
                    )
                    return True
            elif pid == 32107:
                seq, _dt, probes = parse_32107(payload)
                if not self._accept(seq, StartPhase.PUNCH, pid, part):
                    return True
                part.punch = self._normalize_punch_results(part, probes)
            elif pid == 32109:
                # Client sub_83DB10 sends the four-byte {0} sentinel when the 32108
                # sequence does not match. It contains no peer results, so never let it satisfy
                # the SPEED gate—even if this room's u32 game sequence has wrapped to zero.
                if len(payload) == 4:
                    return True
                seq, speeds = parse_32109(payload)
                if not self._accept(seq, StartPhase.SPEED, pid, part):
                    return True
                part.speed = self._normalize_speed_results(part, speeds)
            elif pid == 32113:
                seq, res, port = parse_32113(payload)
                if not self._accept(seq, StartPhase.HOST_BIND, pid, part):
                    return True
                if part.account != self.host_account:
                    LOG.debug(
                        "room %d [%s] ignoring non-Host 32113 res=%d (player-Host clients reply 32115)",
                        self.room.room_no,
                        part.char_name,
                        res,
                    )
                    return True
                if res != 0:
                    self._abort(f"Host {part.char_name} 32113 bind failed (res={res})")
                    return True
                part.host_ready = True
                part.ready_port = port
            elif pid == 32115:
                seq, res = parse_32115(payload)
                if not self._accept(seq, StartPhase.CLIENTS, pid, part):
                    return True
                if part.account == self.host_account:
                    return True
                if res != 0:
                    self._abort(f"{part.char_name} 32115 connect to Host failed (res={res})")
                    return True
                part.client_ready = True
            else:
                return False
        except ValueError as exc:
            LOG.warning(
                "room %d [%s] malformed %d: %s",
                self.room.room_no,
                part.char_name,
                pid,
                exc,
            )
            if pid in (32107, 32109):
                self._abort(f"{part.char_name} malformed {pid} P2P peer report")
            return True
        self._wake.set()
        return True

    def _accept(self, seq: int, want: StartPhase, pid: int, part: _Participant) -> bool:
        if seq != self.seq:
            LOG.warning(
                "room %d [%s] stale %d seq=%d (want %d)",
                self.room.room_no,
                part.char_name,
                pid,
                seq,
                self.seq,
            )
            return False
        if self.phase is not want:
            LOG.debug(
                "room %d [%s] %d arrived in phase %s (want %s)",
                self.room.room_no,
                part.char_name,
                pid,
                self.phase.value,
                want.value,
            )
            return False
        return True

    # -- state machine ------------------------------------------------------

    def _send(self, part: _Participant, pid: int, payload: bytes) -> None:
        if not part.conn.writer.is_closing() and part.conn.room is self.room:
            part.conn.send(pid, payload)

    def _broadcast(self, pid: int, payload: bytes) -> None:
        for part in self.parts.values():
            self._send(part, pid, payload)

    async def _wait_for(self, pred: Callable[[], bool], timeout: float, what: str) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.01, timeout)
        while not pred():
            if self._finished:
                raise asyncio.CancelledError
            remaining = deadline - loop.time()
            if remaining <= 0:
                missing = self._missing_description(what)
                raise HandshakeError(
                    f"timeout waiting for {what} ({timeout:.1f}s): waiting on {missing}"
                )
            self._wake.clear()
            if pred():
                return
            try:
                await asyncio.wait_for(self._wake.wait(), remaining)
            except asyncio.TimeoutError:
                continue

    def _missing_description(self, what: str) -> str:
        if what == "32101":
            names = [p.char_name for p in self.parts.values() if p.init_code is None]
        elif what == "32103":
            names = [p.char_name for p in self.parts.values() if p.stun is None]
        elif what == "32107":
            names = [p.char_name for p in self.parts.values() if p.punch is None]
        elif what == "32109":
            names = [p.char_name for p in self.parts.values() if p.speed is None]
        elif what == "32113(host)":
            host = self.parts.get(self.host_account)
            names = [host.char_name] if host is not None and not host.host_ready else []
        elif what == "32115":
            names = [
                p.char_name
                for p in self.parts.values()
                if p.account != self.host_account and not p.client_ready
            ]
        else:
            names = []
        return ", ".join(names) or "?"

    @staticmethod
    def _trusted_local_ip(loc_ip: str, peer_ip: str) -> str:
        """Accept only IPv4 loc_ip values in known local ranges or equal to the TCP peer.

        The audited client P2P sockets are AF_INET and the endpoint field is char[16]. A stock
        client fills loc_ip from getsockname() (private behind NAT, or its own public IPv4 when
        directly connected). Explicit IPv4 ranges reject third-party global, unspecified,
        multicast, documentation and reserved values that `not is_global` would otherwise admit.
        """
        if not loc_ip:
            return ""
        try:
            ip = ipaddress.ip_address(loc_ip)
        except ValueError:
            return ""
        # The audited ENet and RakPeer socket constructors use AF_INET and the 32106 field is
        # char[16]; accepting IPv6 here would serialize an unusable/truncated endpoint.
        if not isinstance(ip, ipaddress.IPv4Address):
            return ""
        peer_text = canonical_p2p_ipv4(peer_ip) if peer_ip else ""
        peer = ipaddress.IPv4Address(peer_text) if peer_text else None
        if peer is not None and ip == peer:
            return str(ip)
        return str(ip) if any(ip in network for network in _TRUSTED_P2P_LOCAL_NETWORKS) else ""

    def _normalized_endpoint(self, part: _Participant) -> StunReport:
        """Validate 32103 against the TCP peer before any endpoint is advertised to roommates.

        Stock clients copy pub_ip:pub_port verbatim from our ENet STUN '0' echo (sub_AEF100
        L835183..835203), so pub_ip must equal the TCP peer_ip; only STUN-timeout fallback
        (L835144) copies loc_ip into pub_ip. Pin pub_ip to peer_ip whenever they disagree and
        sanitize loc_ip via _trusted_local_ip (F-40).
        """
        rep = part.stun
        assert rep is not None
        peer_ip = canonical_p2p_ipv4(part.conn.peer_ip)
        if not peer_ip:
            raise HandshakeError(
                f"{part.char_name} TCP peer address {part.conn.peer_ip!r} is not IPv4; "
                "the client P2P backend uses IPv4"
            )
        pub_ip, pub_port = rep.pub_ip, rep.pub_port
        if peer_ip and pub_ip and pub_ip != peer_ip:
            LOG.warning(
                "room %d seq=%d [%s] 32103 pub_ip %s != TCP peer %s; pinning to TCP peer (F-40)",
                self.room.room_no,
                self.seq,
                part.char_name,
                pub_ip,
                peer_ip,
            )
            pub_ip = peer_ip
            if rep.status != 0:
                pub_port = 0
        if not pub_ip and peer_ip:
            pub_ip = peer_ip
        loc_ip = self._trusted_local_ip(rep.loc_ip, peer_ip)
        loc_port = rep.loc_port if loc_ip else 0
        if rep.loc_ip and not loc_ip:
            LOG.warning(
                "room %d seq=%d [%s] dropped untrusted public loc_ip %r (TCP peer %s, F-40)",
                self.room.room_no,
                self.seq,
                part.char_name,
                rep.loc_ip,
                peer_ip,
            )
        if not pub_port and pub_ip == loc_ip:
            pub_port = loc_port
        if not pub_port and pub_ip == peer_ip:
            pub_port = loc_port
        stun_endpoint = getattr(self.server, "stun", None)
        if pub_port and stun_endpoint is not None:
            observed = getattr(stun_endpoint, "has_observed_stun_endpoint", None)
            if not callable(observed) or not observed(self.seq, peer_ip, pub_port):
                LOG.warning(
                    "room %d seq=%d [%s] 32103 pub port %d was not observed from TCP peer %s; clearing port",
                    self.room.room_no,
                    self.seq,
                    part.char_name,
                    pub_port,
                    peer_ip,
                )
                pub_port = 0
        if (pub_ip, pub_port, loc_ip, loc_port) != (
            rep.pub_ip,
            rep.pub_port,
            rep.loc_ip,
            rep.loc_port,
        ):
            rep = StunReport(
                rep.seq,
                rep.status,
                pub_ip,
                pub_port,
                loc_ip,
                loc_port,
                rep.avg_rtt,
                rep.flag548,
                rep.err,
            )
            part.stun = rep
        return rep

    def _normalize_punch_results(
        self, part: _Participant, probes: Sequence[PeerProbeResult]
    ) -> dict[str, PeerProbeResult]:
        """Validate the 32107 roster and constrain observations to the named peer's endpoints.

        The client reports these fields, so they are not cryptographic reachability proofs. The
        peer name/count and endpoint checks do prevent a modified client from injecting an
        arbitrary third-party public address into 32114 or host scoring. Ports may legitimately
        be NAT-remapped for direct peers; relay observations must match the allocated side port.
        """
        expected = {p.char_name: p for p in self.parts.values() if p.account != part.account}
        names = [pr.name for pr in probes]
        if (
            len(names) != len(expected)
            or len(set(names)) != len(names)
            or set(names) != set(expected)
        ):
            raise ValueError(
                f"32107 peer roster mismatch (expected {sorted(expected)}, got {sorted(names)})"
            )
        out: dict[str, PeerProbeResult] = {}
        for report in probes:
            target = expected[report.name]
            target_stun = target.stun
            if target_stun is None:
                raise ValueError(f"32107 peer {report.name!r} has no validated 32103 endpoint")
            candidate_ips: set[ipaddress.IPv4Address] = set()
            for raw_ip in (target_stun.pub_ip, target_stun.loc_ip):
                if raw_ip:
                    try:
                        parsed_ip = ipaddress.ip_address(raw_ip)
                    except ValueError:
                        continue
                    if isinstance(parsed_ip, ipaddress.IPv4Address):
                        candidate_ips.add(parsed_ip)
            relay = self._relay_for(part, target)
            relay_ip = None
            if relay is not None:
                relay_ip = ipaddress.IPv4Address(relay.advertise_ip)
                candidate_ips.add(relay_ip)

            obs_ip = report.obs_ip
            obs_port = report.obs_port
            endpoint_valid = False
            if obs_ip and 0 < obs_port <= 0xFFFF:
                try:
                    parsed_obs_ip = ipaddress.ip_address(obs_ip)
                except ValueError:
                    parsed_obs_ip = None
                endpoint_valid = (
                    parsed_obs_ip in candidate_ips if parsed_obs_ip is not None else False
                )
                if endpoint_valid and relay is not None and parsed_obs_ip == relay_ip:
                    endpoint_valid = obs_port == relay.port_for(target.account)
            if not endpoint_valid:
                if obs_ip or obs_port:
                    LOG.warning(
                        "room %d seq=%d [%s] dropped 32107 endpoint for %s (%r:%d) outside validated peer/relay IPs",
                        self.room.room_no,
                        self.seq,
                        part.char_name,
                        report.name,
                        obs_ip,
                        obs_port,
                    )
                obs_ip, obs_port = "", 0

            recv_cnt = max(0, min(8, report.recv_cnt))
            rtt_sum = max(0, report.rtt_sum)
            if recv_cnt == 0 or not endpoint_valid:
                # A positive count without a usable observed endpoint cannot prove reachability.
                recv_cnt = 0
                rtt_sum = 0
            out[report.name] = PeerProbeResult(
                report.name,
                obs_ip,
                obs_port,
                recv_cnt,
                rtt_sum,
            )
        return out

    def _normalize_speed_results(
        self, part: _Participant, speeds: Sequence[tuple[str, int]]
    ) -> dict[str, int]:
        """Require one 32109 result per peer and cap client-reported host-score input.

        32108 controls the probe budget in kbps; one peer's reported bit rate cannot exceed the
        whole configured budget. This is a private host-election heuristic, not anti-cheat.
        """
        expected = {p.char_name for p in self.parts.values() if p.account != part.account}
        names = [name for name, _value in speeds]
        if len(names) != len(expected) or len(set(names)) != len(names) or set(names) != expected:
            raise ValueError(
                f"32109 peer roster mismatch (expected {sorted(expected)}, got {sorted(names)})"
            )
        maximum = self.bw_kbps * 1024
        return {name: max(0, min(int(value), maximum)) for name, value in speeds}

    @staticmethod
    def _ping_bar(rtt_ms: int) -> int:
        r = max(0, rtt_ms)
        if r < 50:
            return 5
        if r < 100:
            return 4
        if r < 180:
            return 3
        if r < 300:
            return 2
        return 1

    @staticmethod
    def _rtt_ms(part: _Participant) -> int:
        """Use the same conservative RTT fallback for scoring and UI signal bars."""
        return max(0, part.stun.avg_rtt if part.stun is not None else UNKNOWN_RTT_MS)

    def _announce_host(self, host: _Participant) -> None:
        bars = [(p.char_name, self._ping_bar(self._rtt_ms(p))) for p in self.parts.values()]
        self._broadcast(32110, build_32110(self.seq, host.char_name, bars, host_missing=0))

    def _host_score(self, p: _Participant) -> tuple:
        others = [q for q in self.parts.values() if q.account != p.account]
        heard_by = 0
        rtts = [self._rtt_ms(p)]
        for q in others:
            pr = q.punch.get(p.char_name) if q.punch else None
            if pr is not None and pr.recv_cnt > 0:
                heard_by += 1
                rtts.append(max(0, pr.rtt_sum // pr.recv_cnt))
        avg_rtt = sum(rtts) / max(1, len(rtts))
        open_nat = bool(p.stun and p.stun.open_nat)
        bw = sum(max(0, v) for v in (p.speed or {}).values())
        # Highest wins: everyone can reach us > open NAT > reach count > low RTT > upload > chief > join order.
        return (
            heard_by == len(others),
            open_nat,
            heard_by,
            -round(avg_rtt, 1),
            bw,
            p.chief,
            -p.order,
        )

    def _elect_host(self) -> _Participant:
        return max(self.parts.values(), key=self._host_score)

    def _relay_for(self, a: _Participant, b: _Participant) -> Optional[RelayPair]:
        pair = self.relays.get(frozenset((a.account, b.account)))
        return pair if pair is not None and not pair.closed else None

    def _peer_list_for(self, me: _Participant) -> list[P2PPeerEndpoint]:
        out: list[P2PPeerEndpoint] = []
        for q in self.parts.values():
            if q.account == me.account:
                continue
            pair = self._relay_for(me, q)
            if pair is not None:
                # Peer q is reached via the socket advertised AS q's endpoint; disable LAN guess.
                out.append(
                    P2PPeerEndpoint(q.char_name, pair.advertise_ip, pair.port_for(q.account), "", 0)
                )
                continue
            qs = q.stun
            assert qs is not None
            out.append(P2PPeerEndpoint(q.char_name, qs.pub_ip, qs.pub_port, qs.loc_ip, qs.loc_port))
        return out

    def _send_punch(self, targets: Iterable[_Participant]) -> None:
        self.phase = StartPhase.PUNCH
        for p in targets:
            p.punch = None
            self._send(p, 32106, build_32106(self.seq, self._peer_list_for(p)))

    @staticmethod
    def _allowed_ips(p: _Participant) -> set[str]:
        # F-39/F-40: only validated addresses (TCP peer + normalized STUN report). A private
        # LAN loc_ip can never arrive at a public relay, so keep the whitelist minimal.
        peer_ip = canonical_p2p_ipv4(p.conn.peer_ip)
        ips = {peer_ip} if peer_ip else set()
        if p.stun is not None and peer_ip and p.stun.pub_ip == peer_ip:
            ips.add(p.stun.pub_ip)
        return ips

    def _needs_relay(self, client: _Participant, host: _Participant) -> bool:
        """True only when NEITHER side got any '2' reply during 32106 punching.

        If at least one side got '2' replies, UDP flowed in BOTH directions along that path
        ('1' went out, '2' came back) AND both sides recorded the real mapped obs_ip:obs_port
        from the received '1' packets (even if one side is behind a symmetric NAT).
        """
        c2h = client.punch.get(host.char_name) if client.punch else None
        h2c = host.punch.get(client.char_name) if host.punch else None
        if (c2h is not None and c2h.recv_cnt > 0) or (h2c is not None and h2c.recv_cnt > 0):
            return False
        return True

    async def _ensure_host_reachability(self, host: _Participant) -> None:
        mgr = self.server.relay
        if not self.cfg.p2p_relay or mgr is None or len(self.parts) < 2:
            return
        affected: list[_Participant] = []
        for c in self.parts.values():
            if c.account == host.account or not self._needs_relay(c, host):
                continue
            pair = await mgr.allocate(
                host.account,
                c.account,
                label_a=host.char_name,
                label_b=c.char_name,
                ips_a=self._allowed_ips(host),
                ips_b=self._allowed_ips(c),
            )
            if pair is None:
                LOG.warning(
                    "room %d seq=%d direct punch failed both ways for %s<->%s and no relay slot free",
                    self.room.room_no,
                    self.seq,
                    host.char_name,
                    c.char_name,
                )
                continue
            self.relays[pair.key] = pair
            affected.append(c)
            LOG.info(
                "room %d seq=%d direct punch failed both ways %s<->%s -> relay %s:%d / :%d",
                self.room.room_no,
                self.seq,
                host.char_name,
                c.char_name,
                pair.advertise_ip,
                pair.port_for(host.account),
                pair.port_for(c.account),
            )
        if not affected:
            return
        # sub_AEE4F0 replaces the whole peer table: re-punch Host AND every relayed Client so
        # Host's sub_AEDBA0 pre-pokes the Client's relay port and 32107 learns Host's relay port.
        targets = [host, *affected]
        self._send_punch(targets)
        await self._wait_for(
            lambda: all(p.punch is not None for p in targets),
            self.cfg.p2p_punch_timeout,
            "32107",
        )
        for c in affected:
            pr = c.punch.get(host.char_name) if c.punch else None
            if pr is None or pr.recv_cnt <= 0:
                LOG.warning(
                    "room %d seq=%d %s got no '2' replies even via relay from Host %s",
                    self.room.room_no,
                    self.seq,
                    c.char_name,
                    host.char_name,
                )

    def _host_endpoint_for(self, client: _Participant, host: _Participant) -> tuple[str, int]:
        hs = host.stun
        cs = client.stun
        assert hs is not None and cs is not None
        pair = self._relay_for(client, host)
        if pair is not None:
            return pair.advertise_ip, pair.port_for(host.account)
        pr = client.punch.get(host.char_name) if client.punch else None
        # 1) Empirically punched endpoint (got '2' replies): works for same-LAN AND CGNAT cases
        #    where two households share a public IP but cannot route each other's 192.168.x.x.
        if pr is not None and pr.recv_cnt > 0 and pr.obs_ip and pr.obs_port:
            return pr.obs_ip, pr.obs_port
        # 2) Same public IP (same LAN / NAT or same machine): direct LAN address avoids hairpin NAT.
        if hs.loc_ip and hs.loc_port and (cs.pub_ip == hs.pub_ip or cs.loc_ip == hs.loc_ip):
            return hs.loc_ip, host.ready_port or hs.loc_port
        # 3) One-way observed endpoint (Client heard Host's '1' but Host's '2' never arrived).
        if pr is not None and pr.obs_ip and pr.obs_port:
            return pr.obs_ip, pr.obs_port
        # 4) Host public endpoint from STUN (works for open/cone NAT after Host's AEDBA0 pre-pokes).
        if hs.pub_ip and hs.pub_port:
            return hs.pub_ip, host.ready_port or hs.pub_port
        if hs.loc_ip and hs.loc_port:
            return hs.loc_ip, host.ready_port or hs.loc_port
        raise HandshakeError(f"Host {host.char_name} reported no usable UDP endpoint")

    async def _run(self) -> None:
        try:
            if not self.parts:
                raise HandshakeError("empty room")
            non_ipv4_peers = [
                p.char_name for p in self.parts.values() if not canonical_p2p_ipv4(p.conn.peer_ip)
            ]
            if non_ipv4_peers:
                raise HandshakeError(
                    "client P2P backend requires IPv4 TCP peers; unsupported: "
                    + ", ".join(non_ipv4_peers)
                )
            LOG.info(
                "room %d handshake seq=%d START (%d players, net_type=%d)",
                self.room.room_no,
                self.seq,
                len(self.parts),
                self.net_type,
            )
            # 1) 32100 -> 32101
            self.phase = StartPhase.INIT
            pkt = build_32100(self.seq, self.net_type, 0)
            self._broadcast(32100, pkt)
            await self._wait_for(
                lambda: all(p.init_code is not None for p in self.parts.values()),
                self.cfg.p2p_init_timeout,
                "32101",
            )

            # 2) 32102 -> 32103 (ENet STUN/RTT echo against server.stun)
            stun_ep = self.server.stun
            if self.net_type == NET_TYPE_ENET and stun_ep is None:
                raise HandshakeError("ENet STUN UDP endpoint is not running")
            stun_ip = self.cfg.p2p_advertise_ip or self.cfg.advertise_ip
            stun_port = stun_ep.port if stun_ep is not None else 0
            self.phase = StartPhase.STUN
            pkt = build_32102(self.seq, stun_ip, stun_port)
            self._broadcast(32102, pkt)
            await self._wait_for(
                lambda: all(p.stun is not None for p in self.parts.values()),
                self.cfg.p2p_stun_timeout,
                "32103",
            )
            for p in self.parts.values():
                self._normalized_endpoint(p)

            # 3) Preliminary host announcement + 32106 -> 32107 peer punching
            prelim = self._elect_host()
            self._announce_host(prelim)
            self._send_punch(self.parts.values())
            await self._wait_for(
                lambda: all(p.punch is not None for p in self.parts.values()),
                self.cfg.p2p_punch_timeout,
                "32107",
            )

            # 4) 32108 -> 32109 upload probe (only meaningful with >= 2 players)
            if len(self.parts) > 1:
                self.phase = StartPhase.SPEED
                self._broadcast(32108, build_32108(self.seq, self.bw_kbps))
                await self._wait_for(
                    lambda: all(p.speed is not None for p in self.parts.values()),
                    self.cfg.p2p_speed_timeout,
                    "32109",
                )

            # 5) Elect final Host -> relay fallback for unreachable Clients -> 32112(@4=0) -> 32113
            host = self._elect_host()
            self.host_account = host.account
            if host.account != prelim.account and len(self.parts) > 1:
                self._announce_host(host)
            await self._ensure_host_reachability(host)
            LOG.info(
                "room %d seq=%d elected Host=%s (%s) rtt=%dms pub=%s:%d loc=%s:%d",
                self.room.room_no,
                self.seq,
                host.account,
                host.char_name,
                host.stun.avg_rtt if host.stun else -1,
                host.stun.pub_ip if host.stun else "",
                host.stun.pub_port if host.stun else 0,
                host.stun.loc_ip if host.stun else "",
                host.stun.loc_port if host.stun else 0,
            )
            self.phase = StartPhase.HOST_BIND
            self._send(host, 32112, build_32112(self.seq, False, opts=self.opts))
            await self._wait_for(lambda: host.host_ready, self.cfg.p2p_host_timeout, "32113(host)")

            # 6) Clients -> 32114(host endpoint) -> state 6 ENet connect -> Client 32115{seq, 0}
            # Host already pre-poked every client's obs_ip:obs_port in sub_AEDBA0 before 32113.
            clients = [p for p in self.parts.values() if p.account != host.account]
            if clients:
                self.phase = StartPhase.CLIENTS
                for c in clients:
                    ip, port = self._host_endpoint_for(c, host)
                    LOG.info(
                        "room %d seq=%d client %s -> 32114 connect Host %s:%d",
                        self.room.room_no,
                        self.seq,
                        c.char_name,
                        ip,
                        port,
                    )
                    self._send(c, 32114, build_32114(self.seq, ip, port))
                await self._wait_for(
                    lambda: all(c.client_ready for c in clients),
                    self.cfg.p2p_client_timeout,
                    "32115",
                )

            if self._finished:
                return
            self.phase = StartPhase.DONE
            self._finished = True
            LOG.info(
                "room %d seq=%d handshake READY (%d players, Host=%s) -> 6025(0)",
                self.room.room_no,
                self.seq,
                len(self.parts),
                host.char_name,
            )
            self.on_success(self, host.account)
            self._release_relays()  # no-op once _on_handshake_success transferred them to room.relays
        except asyncio.CancelledError:
            self._release_relays()
        except HandshakeError as exc:
            self._abort(str(exc))
        except Exception:
            LOG.exception(
                "room %d seq=%d unexpected handshake failure",
                self.room.room_no,
                self.seq,
            )
            self._abort("internal handshake error")

    def _abort(self, reason: str) -> None:
        if self._finished:
            return
        self._finished = True
        self._release_relays()
        self.phase = StartPhase.FAILED
        self.fail_reason = reason
        self._wake.set()
        LOG.warning("room %d seq=%d handshake ABORT: %s", self.room.room_no, self.seq, reason)
        self.on_failure(self, reason)
