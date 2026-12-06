#!/usr/bin/env python3
"""Minimal connectable FreeStyle TW 2013-04-16 TCP server (login -> channel -> lobby -> room).

Implements:
  * Plaintext handshake 10 / 11 / 12 + encrypted CTCPPacketCoder framing (docs/01)
  * Context-dependent 1004 (Login / Channel / Lobby) + 1003 / 1023 / 15001 (docs/02, docs/06)
  * Character slots 6134->6135->(6099<->6100) and create-character 1031->1032 (docs/06)
  * Channel list 6008{tab}->6007 (78B entries) + optional 8740 (docs/06)
  * Enter channel 15401{account}->15402->6010{ch_id,17B}->6009 (39B Slot B redirect) (docs/06)
  * Channel/mode entry 9184->9185 (24B Slot C redirect)
  * Server-switch chain 6121->6122->6081->6082 + post-reconnect 6385->1024 (+ 6017)
  * Lobby room list 8001->8002 (20B begin / 101B upsert / 8B remove / 4B end) (docs/07)
  * Room create/join 8005->8006 (13B), deferred init on C->S 6018 / 8023 -> 8024 (105B),
    6041 (map), 6033 (24B mode), 6017 (room rosters & 43B op=2 updates) (docs/07)
  * Room chat (5001 type=9 room / type=4 team-only -> 5002), team switch 6020->6021+6017(op=2),
    ready 15301->6017(op=2), start 6022->6025(0) handoff to CLogicLayer_GamePlayGround,
    leave 8007/4001->8008(0) (docs/07)
  * Heartbeat 20000->20001 and client send-error report 32118 logging

Single-port mode (default): Slot B and Slot C point back to --advertise-ip:--port; the
server distinguishes a fresh login from a redirected lobby connection by the first packet
(1003/1023/15001 vs 6385). Optional --game-port advertises a separate listener port.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

from server.protocol import (
    TCPPacketCoder,
    ChannelInfo,
    ChannelLoad,
    CharSummary,
    RoomSummary,
    build_1004_channel,
    build_1004_error,
    build_1004_lobby,
    build_1004_login,
    build_1024,
    build_1032,
    build_15402,
    build_40000,
    build_5002,
    build_6007_channels,
    build_6009,
    build_6011_stub,
    build_6013,
    build_6017_add_user,
    build_6017_mark_dirty,
    build_6017_remove,
    build_6017_sweep,
    build_6017_update_room_user,
    build_6021,
    build_6025,
    build_6033,
    build_6041,
    build_6082,
    build_6100,
    build_6122,
    build_6135,
    build_6168_no_mentor,
    build_8002_begin,
    build_8002_end,
    build_8002_remove,
    build_8002_upsert,
    build_8006,
    build_8008,
    build_8024,
    build_8081,
    build_8083,
    build_9185,
    build_handshake_11,
    decode_plain_header,
    encode_plain,
    parse_32118,
    parse_5001,
    parse_login_request,
    read_cstr,
)

LOG = logging.getLogger("fs_server")

# sub_5E77E0 (0x005E77E0, L254610) pops into an 8196-byte stack buffer with no size arg.
MAX_S2C_PAYLOAD = 8192


@dataclass
class ServerConfig:
    host: str = "0.0.0.0"
    port: int = 10001
    advertise_ip: str = "127.0.0.1"
    game_port: Optional[int] = None  # None = single-port mode
    handshake_timeout: float = 10.0
    idle_timeout: float = 180.0
    strict_version: bool = True
    reject_duplicate: bool = False
    spawn_lobby_avatar: bool = True
    default_char_name: str = "TestPlayer"
    room_max_players: int = 6  # 2 (1v1), 4 (2v2), 6 (3v3)
    default_map: int = 1
    allow_solo_start: bool = True  # allow StartGame without two non-empty balanced teams
    # clientoption.opt [CLIENTOPTION] m_Readybutton defaults to 0: non-masters have NO Ready
    # button and never send 15301. Requiring ready by default would deadlock stock clients.
    require_ready: bool = False

    @property
    def redirect_port(self) -> int:
        return self.game_port if self.game_port is not None else self.port


DEFAULT_CHANNELS: tuple[ChannelInfo, ...] = (
    ChannelInfo(channel_id=1, name="Free 1", cur_load=1, max_load=100),
    ChannelInfo(channel_id=2, name="Free 2", cur_load=0, max_load=100),
    ChannelInfo(channel_id=3, name="Rookie 1", cur_load=0, max_load=100, min_level=1, max_level=15),
)


@dataclass
class AccountSession:
    account: str
    uid: int
    ticket: bytes
    chars: list[CharSummary] = field(default_factory=list)
    selected_char: int = 0
    points: int = 10000
    cash: int = 10000
    trophies: int = 0
    champion_count: int = 0
    pending_slot: Optional[str] = None  # 'A' | 'B' | 'C' | None
    peer_ip: str = ""

    def current_char(self) -> CharSummary:
        idx = min(max(self.selected_char, 0), len(self.chars) - 1)
        return self.chars[idx]


@dataclass
class PendingRedirect:
    account: str
    slot: str  # 'A' | 'B' | 'C'
    created: float


@dataclass
class RoomMember:
    conn: "ClientConnection"
    team: int  # 0 = home/left (slots 0..2), 1 = away/right (slots 5..7)
    slot: int
    chief: bool = False
    ready: bool = False

    @property
    def account(self) -> AccountSession:
        assert self.conn.account is not None
        return self.conn.account

    @property
    def char(self) -> CharSummary:
        return self.account.current_char()

    def add_packet(self) -> bytes:
        ch = self.char
        return build_6017_add_user(
            name=ch.name,
            uid_or_team=self.team,
            items=ch.items,
            char_type=ch.char_type,
            face=ch.face,
            height=ch.height,
            level=ch.level,
            position=ch.position,
            chief=1 if self.chief else 0,
            ready=1 if self.ready else 0,
            slot=self.slot,
        )

    def update_packet(self) -> bytes:
        return build_6017_update_room_user(
            name=self.char.name,
            team=self.team,
            chief=1 if self.chief else 0,
            ready=1 if self.ready else 0,
            slot=self.slot,
        )


@dataclass
class GameRoom:
    room_no: int
    title: str
    max_players: int = 6
    map_id: int = 1
    password: str = ""
    playing: bool = False
    members: dict[str, RoomMember] = field(default_factory=dict)  # keyed by account name

    def team_count(self, team: int) -> int:
        return sum(1 for m in self.members.values() if m.team == team)

    def free_slot(self, team: int) -> Optional[int]:
        used = {m.slot for m in self.members.values()}
        base = 0 if team == 0 else 5
        for s in range(base, base + max(1, self.max_players // 2)):
            if s not in used:
                return s
        return None

    def pick_team(self) -> Optional[int]:
        order = (0, 1) if self.team_count(0) <= self.team_count(1) else (1, 0)
        for t in order:
            if self.free_slot(t) is not None:
                return t
        return None

    def can_start(self, allow_solo: bool, require_ready: bool = False) -> bool:
        if self.playing or not self.members:
            return False
        if require_ready and not all(m.ready or m.chief for m in self.members.values()):
            return False
        if allow_solo:
            return True
        c0, c1 = self.team_count(0), self.team_count(1)
        return c0 > 0 and c0 == c1

    def summary(self) -> RoomSummary:
        return RoomSummary(
            room_no=self.room_no,
            title=self.title,
            max_players=self.max_players,
            cur_players=len(self.members),
            map_id=self.map_id,
            password=self.password,
            playing=self.playing,
        )

    def broadcast(self, pid: int, payload: bytes = b"", exclude: Optional["ClientConnection"] = None) -> None:
        for m in list(self.members.values()):
            if m.conn is not exclude:
                m.conn.send(pid, payload)

    def broadcast_update(self, member: RoomMember) -> None:
        self.broadcast(6017, member.update_packet())


class FreeStyleServer:
    def __init__(self, config: ServerConfig):
        self.cfg = config
        self.accounts: dict[str, AccountSession] = {}
        self.online: dict[str, "ClientConnection"] = {}
        self.redirects: dict[str, PendingRedirect] = {}  # keyed by peer_ip (most recent)
        self.channels: list[ChannelInfo] = list(DEFAULT_CHANNELS)
        self.rooms: dict[int, GameRoom] = {}
        self._next_uid = 1000
        self._next_room_no = 1
        self._servers: list[asyncio.AbstractServer] = []

    # -- session helpers ----------------------------------------------------

    def _unique_char_name(self, base: str) -> str:
        taken = {c.name for a in self.accounts.values() for c in a.chars}
        if base not in taken:
            return base
        for i in range(2, 1000):
            cand = f"{base[:11]}{i}"
            if cand not in taken:
                return cand
        return f"P{self._next_uid}"

    def get_or_create_account(self, name: str, peer_ip: str) -> AccountSession:
        key = name or f"guest{self._next_uid}"
        acct = self.accounts.get(key)
        if acct is None:
            self._next_uid += 1
            ticket_hex = secrets.token_hex(18).upper()
            acct = AccountSession(
                account=key,
                uid=self._next_uid,
                ticket=ticket_hex.encode("ascii"),
                chars=[CharSummary(char_id=1, name=self._unique_char_name(self.cfg.default_char_name), level=1)],
                peer_ip=peer_ip,
            )
            self.accounts[key] = acct
        acct.peer_ip = peer_ip
        return acct

    def lobby_peers(self) -> list["ClientConnection"]:
        seen: set[int] = set()
        out: list[ClientConnection] = []
        for conn in self.online.values():
            if conn.stage == "lobby" and id(conn) not in seen:
                seen.add(id(conn))
                out.append(conn)
        return out

    def find_by_char_name(self, name: str) -> Optional["ClientConnection"]:
        for conn in self.online.values():
            if conn.account is not None and conn.account.chars and conn.stage in ("lobby", "room", "game"):
                if conn.account.current_char().name == name:
                    return conn
        return None

    # -- room helpers (docs/07) ---------------------------------------------

    def broadcast_room_upsert(self, room: GameRoom, subcmd: int = 2) -> None:
        pkt = build_8002_upsert(room.summary(), subcmd=subcmd)
        end = build_8002_end()
        for peer in self.lobby_peers():
            peer.send(8002, pkt)
            peer.send(8002, end)

    def create_room(self, conn: "ClientConnection", title: str = "") -> GameRoom:
        assert conn.account is not None
        room_no = self._next_room_no
        self._next_room_no += 1
        room = GameRoom(
            room_no=room_no,
            title=title or f"{conn.account.current_char().name}'s Room",
            max_players=self.cfg.room_max_players,
            map_id=self.cfg.default_map,
        )
        self.rooms[room_no] = room
        member = RoomMember(conn=conn, team=0, slot=0, chief=True, ready=False)
        room.members[conn.account.account] = member
        conn.room = room
        conn.stage = "room"
        self.broadcast_room_upsert(room, subcmd=1)
        return room

    def join_room(self, conn: "ClientConnection", room_no: int) -> tuple[Optional[GameRoom], int]:
        if conn.account is None:
            return None, -31
        room = self.rooms.get(room_no)
        if room is None:
            return None, -1  # sub_708AE0: join(-1) -> T_MSG_MATCH_052
        if room.playing:
            return None, -2  # T_MSG_MATCH_028
        team = room.pick_team()
        if team is None:
            return None, -6  # T_MSG_MATCH_053 (room full)
        slot = room.free_slot(team)
        assert slot is not None
        room.members[conn.account.account] = RoomMember(conn=conn, team=team, slot=slot)
        conn.room = room
        conn.stage = "room"
        self.broadcast_room_upsert(room, subcmd=2)
        return room, 0

    def leave_room(self, conn: "ClientConnection", *, notify_self: bool = False, close_res: int = 0) -> None:
        room = conn.room
        conn.room = None
        if room is None or conn.account is None:
            return
        member = room.members.pop(conn.account.account, None)
        if member is None:
            return
        if not room.members:
            self.rooms.pop(room.room_no, None)
            rm = build_8002_remove(room.room_no)
            end = build_8002_end()
            for peer in self.lobby_peers():
                peer.send(8002, rm)
                peer.send(8002, end)
        else:
            room.broadcast(6017, build_6017_remove(member.char.name))
            if member.chief:
                new_chief = next(iter(room.members.values()))
                new_chief.chief = True
                new_chief.ready = False
                room.broadcast_update(new_chief)
            self.broadcast_room_upsert(room, subcmd=2)
        if notify_self and not conn.writer.is_closing():
            conn.stage = "lobby"
            conn.send(8008, build_8008(close_res))
            LOG.info("[%s] left room %d -> 8008(%d) (back to lobby)", conn.label, room.room_no, close_res)

    def arm_redirect(self, acct: AccountSession, slot: str, peer_ip: str) -> None:
        acct.pending_slot = slot
        acct.peer_ip = peer_ip
        self.redirects[peer_ip] = PendingRedirect(account=acct.account, slot=slot, created=time.monotonic())

    def peek_redirect(self, peer_ip: str) -> Optional[PendingRedirect]:
        red = self.redirects.get(peer_ip)
        if red is not None and time.monotonic() - red.created > 60.0:
            del self.redirects[peer_ip]
            return None
        return red

    def pop_redirect(self, peer_ip: str) -> Optional[PendingRedirect]:
        red = self.peek_redirect(peer_ip)
        if red is not None:
            del self.redirects[peer_ip]
        return red

    async def start(self) -> None:
        want_game = self.cfg.game_port is not None
        ports = [("login", self.cfg.port)]
        if want_game and self.cfg.game_port != self.cfg.port:
            ports.append(("game", self.cfg.game_port))
        for kind, p in ports:
            srv = await asyncio.start_server(
                lambda r, w: self._on_client(r, w, r._transport.get_extra_info("sockname")[1]),
                host=self.cfg.host,
                port=p,
            )
            self._servers.append(srv)
            actual = srv.sockets[0].getsockname()[1]
            if kind == "login":
                self.cfg.port = actual
                if want_game and self.cfg.game_port == 0 and len(ports) == 1:
                    self.cfg.game_port = actual
            else:
                self.cfg.game_port = actual
            LOG.info("listening on %s:%d (%s)", self.cfg.host, actual, kind)

    async def stop(self) -> None:
        for srv in self._servers:
            srv.close()
        for srv in self._servers:
            await srv.wait_closed()
        self._servers.clear()
        for conn in list(self.online.values()):
            conn.writer.close()

    async def serve_forever(self) -> None:
        await asyncio.gather(*(srv.serve_forever() for srv in self._servers))

    async def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int) -> None:
        conn = ClientConnection(self, reader, writer, port)
        await conn.run()


class ClientConnection:
    def __init__(
        self,
        server: FreeStyleServer,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        listen_port: int,
    ):
        self.server = server
        self.cfg = server.cfg
        self.reader = reader
        self.writer = writer
        self.listen_port = listen_port
        peer = writer.get_extra_info("peername") or ("?", 0)
        self.peer_ip: str = str(peer[0])
        self.peer_port: int = int(peer[1])
        self.label = f"{self.peer_ip}:{self.peer_port}->{listen_port}"
        self.coder: Optional[TCPPacketCoder] = None
        self.account: Optional[AccountSession] = None
        self.room: Optional[GameRoom] = None
        self.channel_id: int = 1
        self.stage: str = "handshake"
        self._close_after_flush = False

    # -- I/O ----------------------------------------------------------------

    def send(self, pid: int, payload: bytes = b"") -> None:
        if len(payload) > MAX_S2C_PAYLOAD:
            raise ValueError(f"S->C pid {pid} payload {len(payload)}B exceeds client 8192B buffer")
        if self.coder is None:
            wire = encode_plain(pid, payload)
        else:
            wire = self.coder.server_send(pid, payload)
        LOG.debug("[%s] S->C %d (%dB)", self.label, pid, len(payload))
        self.writer.write(wire)

    async def _handshake(self) -> bool:
        hdr = await asyncio.wait_for(self.reader.readexactly(8), self.cfg.handshake_timeout)
        pid, length = decode_plain_header(hdr)
        if pid != 10:
            LOG.warning("[%s] expected handshake 10, got pid=%d len=%d", self.label, pid, length)
            return False
        if length:
            await asyncio.wait_for(self.reader.readexactly(length), self.cfg.handshake_timeout)
        skey, ckey = struct.unpack("<II", os.urandom(8))
        self.send(11, build_handshake_11(skey, ckey))
        await self.writer.drain()

        hdr = await asyncio.wait_for(self.reader.readexactly(8), self.cfg.handshake_timeout)
        pid, length = decode_plain_header(hdr)
        if pid != 12:
            LOG.warning("[%s] expected handshake 12, got pid=%d", self.label, pid)
            return False
        if length:
            await asyncio.wait_for(self.reader.readexactly(length), self.cfg.handshake_timeout)
        self.coder = TCPPacketCoder(skey, ckey)
        self.stage = "connected"
        LOG.info("[%s] handshake OK (skey=%08X ckey=%08X)", self.label, skey, ckey)
        return True

    async def run(self) -> None:
        LOG.info("[%s] accepted", self.label)
        try:
            if not await self._handshake():
                return
            while not self._close_after_flush:
                hdr = await asyncio.wait_for(self.reader.readexactly(8), self.cfg.idle_timeout)
                _, length, _ = TCPPacketCoder.decode_c2s_header(self.coder.c2s, hdr)
                body = await asyncio.wait_for(self.reader.readexactly(length), self.cfg.idle_timeout) if length else b""
                try:
                    pid, payload = self.coder.server_recv(hdr + body)
                except ValueError as exc:
                    LOG.warning("[%s] codec error (%s); closing", self.label, exc)
                    break
                LOG.debug("[%s] C->S %d (%dB)", self.label, pid, len(payload))
                await self.dispatch(pid, payload)
                await self.writer.drain()
            if self._close_after_flush:
                # Client calls sub_C6E5C0() right after 6082; let its FIN arrive cleanly
                # so racing heartbeats don't cause a TCP RST before it reads 6082.
                try:
                    await asyncio.wait_for(self.reader.read(4096), timeout=2.0)
                except (asyncio.TimeoutError, ConnectionError):
                    pass
        except asyncio.IncompleteReadError:
            pass
        except asyncio.TimeoutError:
            LOG.info("[%s] timeout; closing", self.label)
        except (ConnectionError, OSError) as exc:
            LOG.info("[%s] connection closed: %s", self.label, exc)
        except Exception:
            LOG.exception("[%s] unhandled connection error", self.label)
        finally:
            if self.room is not None:
                self.server.leave_room(self)
            if self.account is not None and self.server.online.get(self.account.account) is self:
                was_in_lobby = self.stage == "lobby"
                del self.server.online[self.account.account]
                if was_in_lobby and self.account.chars:
                    leave_pkt = build_6017_remove(self._current_char().name)
                    for peer in self._lobby_peers():
                        peer.send(6017, leave_pkt)
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except (ConnectionError, OSError):
                pass
            LOG.info("[%s] disconnected (stage=%s)", self.label, self.stage)

    # -- packet handlers ----------------------------------------------------

    async def dispatch(self, pid: int, p: bytes) -> None:
        handler = getattr(self, f"on_{pid}", None)
        if handler is not None:
            await handler(p)
        else:
            preview = p[:64].hex(" ")
            more = f" ... (+{len(p) - 64}B)" if len(p) > 64 else ""
            LOG.info("[%s] UNHANDLED C->S pid=%d len=%d stage=%s: %s%s",
                     self.label, pid, len(p), self.stage, preview, more)

    def _bind_account(self, acct: AccountSession) -> bool:
        if self.cfg.reject_duplicate and acct.account in self.server.online:
            return False
        old = self.server.online.get(acct.account)
        if old is not None and old is not self:
            old.writer.close()
        self.account = acct
        self.server.online[acct.account] = self
        return True

    async def _do_login(self, name: str, req_version_ok: bool = True) -> None:
        if self.cfg.strict_version and not req_version_ok:
            LOG.warning("[%s] client version mismatch -> 1004(-11)", self.label)
            self.send(1004, build_1004_error(-11))
            self._close_after_flush = True
            return
        acct = self.server.get_or_create_account(name, self.peer_ip)
        if not self._bind_account(acct):
            LOG.warning("[%s] duplicate login for %r -> 1004(-2)", self.label, acct.account)
            self.send(1004, build_1004_error(-2))
            self._close_after_flush = True
            return
        acct.pending_slot = None
        self.stage = "channel_select"
        channels = [ChannelLoad(index=0, percent=10)]
        self.send(1004, build_1004_login(
            account=acct.account,
            uid=acct.uid,
            acct_type=0,
            channels=channels,
            ticket=acct.ticket,
            gm=0,
        ))
        LOG.info("[%s] login OK account=%r uid=%d", self.label, acct.account, acct.uid)

    async def on_1003(self, p: bytes) -> None:
        req = parse_login_request(1003, p)
        LOG.info(
            "[%s] 1003 len=%d acct=%r pwfield=%r tail=%r param=%d ver=%r local_ip=%r",
            self.label, req.raw_len, req.account_input, req.password_field,
            req.account_tail, req.login_param, req.version_raw, req.local_ip,
        )
        name = req.account_tail or req.account_input or req.password_field
        await self._do_login(name, req.version_ok)

    async def on_1023(self, p: bytes) -> None:
        req = parse_login_request(1023, p)
        LOG.info("[%s] 1023 len=%d acct=%r tail=%r ver_ok=%s",
                 self.label, req.raw_len, req.account_input, req.account_tail, req.version_ok)
        if self.cfg.strict_version and not req.version_ok:
            self.send(1004, build_1004_error(-11))
            self._close_after_flush = True
            return
        red = self.server.pop_redirect(self.peer_ip)
        # Match existing session by redirect token, non-zero ticket, or account string.
        acct = self.server.accounts.get(red.account) if red else None
        if acct is None:
            for cand in self.server.accounts.values():
                if req.ticket != b"\x00" * 37 and cand.ticket == read_cstr(req.ticket).encode("ascii", "ignore"):
                    acct = cand
                    break
        name = req.account_tail or req.account_input
        if acct is None and name:
            acct = self.server.accounts.get(name)
        if acct is not None and red is not None:
            self._bind_account(acct)
            slot = red.slot
            acct.pending_slot = None
            if slot == "A":
                # sub_5F2D40 path runs in Lobby/Shop/Room layers -> Lobby 1004 is 8B;
                # if client is in Channel layer (620DF0 fallback) 20B is expected.
                # Both Channel(20B) and Lobby(8B) read {i32 0, u32 flag} first; Lobby stops at 8B,
                # so 20B Channel format satisfies BOTH readers without over-read!
                # Client pops back to Channel (layer 14, sub_620DF0), NOT Lobby: do not mark
                # as lobby or lobby_peers() would broadcast 6017/8002/5002 to the char screen.
                self.stage = "channel_select"
                self.send(1004, build_1004_channel(flag5712=0, mode=0, flag5713=0))
                LOG.info("[%s] re-auth (Slot A) OK -> 1004 Channel (20B), back to char select", self.label)
                return
        await self._do_login(name or (acct.account if acct else ""), req.version_ok)

    async def on_15001(self, p: bytes) -> None:
        # sub_728EC0 (L395637): mgr+1416 (41B account) is at @86; version @0..16 when present.
        acct_name = read_cstr(p[86:127]) if len(p) >= 127 else ""
        ver_ok = p[:16] in (b"", b"\x00" * 16) or p[:16] == b"A187FC0631150D53" if len(p) >= 16 else False
        LOG.info("[%s] 15001 web-login len=%d acct=%r", self.label, len(p), acct_name)
        await self._do_login(acct_name, ver_ok)

    async def on_1031(self, p: bytes) -> None:
        """Create-character request (sub_620B10, 0x00620B10, L281396): 172B, name @70 char[15]."""
        name = read_cstr(p[70:85]).strip() if len(p) >= 85 else ""
        acct = self.account
        if acct is None:
            self.send(1032, build_1032(-1))
            return
        if not name:
            self.send(1032, build_1032(-2))
            return
        if any(c.name == name for c in acct.chars) or self.server.find_by_char_name(name) is not None:
            LOG.warning("[%s] 1031 duplicate char name %r -> 1032(-3)", self.label, name)
            self.send(1032, build_1032(-3))
            return
        if len(acct.chars) >= 3:
            self.send(1032, build_1032(-4))
            return
        acct.chars.append(CharSummary(char_id=len(acct.chars) + 1, name=name, level=1))
        acct.selected_char = len(acct.chars) - 1
        self.send(1032, build_1032(0))
        LOG.info("[%s] 1031 create char %r (%dB) -> 1032(0)", self.label, name, len(p))

    async def on_3407(self, p: bytes) -> None:
        cnt = struct.unpack_from("<I", p, 0)[0] if len(p) >= 4 else 0
        LOG.info("[%s] 3407 version MD5 check passed count=%d", self.label, cnt)

    async def on_6134(self, p: bytes) -> None:
        """Character slot count request (sub_61E480, L280345; sent from Channel OnShow L275600)."""
        acct = self.account or self.server.get_or_create_account("guest_char", self.peer_ip)
        self.account = acct
        max_lv = max((c.level for c in acct.chars), default=1)
        self.send(6135, build_6135(
            char_count=len(acct.chars),
            can_create=1 if len(acct.chars) < 3 else 0,
            account_level=max_lv,
        ))
        LOG.info("[%s] 6134 -> 6135 (%d chars, max_lv=%d)", self.label, len(acct.chars), max_lv)

    async def on_6099(self, p: bytes) -> None:
        """Character slot fetch chain (sub_61E7A0, L280418): 4B {i32 slot0 (-1 on first request)}."""
        acct = self.account or self.server.get_or_create_account("guest_char", self.peer_ip)
        self.account = acct
        req_slot = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else -1
        slot = 0 if req_slot < 0 else req_slot
        ch = acct.chars[slot] if 0 <= slot < len(acct.chars) else None
        # DO NOT mutate acct.selected_char here: the client chains 6099 in the background for
        # every occupied slot and NEVER sends which slot the user clicked (6010's trailing 17B
        # are all zero, 8740 is 0B). Mutating here silently locked multi-char accounts to the
        # last fetched slot (docs/08).
        self.send(6100, build_6100(slot, ch, trophies=acct.trophies))
        LOG.info("[%s] 6099 slot=%d -> 6100 (%s)", self.label, req_slot, ch.name if ch else "empty")

    async def on_8740(self, p: bytes) -> None:
        """Pre-multiplay ping sent by sub_623310 before opening ChannelList (0B, no S->C reply)."""
        LOG.debug("[%s] 8740 pre-channel-list (%dB)", self.label, len(p))

    async def on_6006(self, p: bytes) -> None:
        """sub_7120E0 sends 6006{i32 0}; no S->C handler consumes a dedicated 6006 reply."""
        LOG.debug("[%s] 6006 (%dB) ignored", self.label, len(p))

    async def on_6008(self, p: bytes) -> None:
        """Channel list request (sub_631400, 0x00631400, L289641): 4B {i32 tab} -> 6007."""
        tab = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 0
        chans = list(self.server.channels)
        # Reflect live lobby population on channel 1's load bar.
        if chans:
            chans[0] = ChannelInfo(
                channel_id=chans[0].channel_id,
                name=chans[0].name,
                cur_load=max(1, len(self.server.online)),
                max_load=chans[0].max_load,
                min_level=chans[0].min_level,
                max_level=chans[0].max_level,
            )
        self.send(6007, build_6007_channels(tab, chans))
        LOG.info("[%s] 6008 tab=%d -> 6007 (%d channels)", self.label, tab, len(chans))

    async def on_15401(self, p: bytes) -> None:
        """Channel-enter precheck (sub_6316D0, L289731): 41B {char[41] account} -> 15402."""
        acct_name = read_cstr(p[:41])
        self.send(15402, build_15402(1))
        LOG.info("[%s] 15401 acct=%r -> 15402(1)", self.label, acct_name)

    async def on_6010(self, p: bytes) -> None:
        """Enter channel (sub_6320D0, L289954): 21B {i32 channel_id, char[17] zeros} -> 6009."""
        ch_id = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 0
        acct = self.account or self.server.get_or_create_account("guest_char", self.peer_ip)
        self.account = acct
        chan = next((c for c in self.server.channels if c.channel_id == ch_id), None)
        if not acct.chars:
            LOG.warning("[%s] 6010 no character -> 6009(-6 T_MSG_CHAR_010)", self.label)
            self.send(6009, build_6009(-6))
            return
        if chan is None or not chan.is_open:
            LOG.warning("[%s] 6010 unknown/closed channel %d -> 6009(-1 T_MSG_MATCH_034)", self.label, ch_id)
            self.send(6009, build_6009(-1))
            return
        if chan.channel_id == 1 and len(self.server.online) >= chan.max_load:
            LOG.warning("[%s] 6010 channel %d full -> 6009(-1)", self.label, ch_id)
            self.send(6009, build_6009(-1))
            return
        lv = acct.current_char().level
        if not (chan.min_level <= lv <= chan.max_level):
            LOG.warning("[%s] 6010 level %d outside [%d,%d] -> 6009(-23 T_MSG_MATCH_018)",
                        self.label, lv, chan.min_level, chan.max_level)
            self.send(6009, build_6009(-23))
            return
        self.channel_id = ch_id
        self.stage = "entering_channel"
        self.server.arm_redirect(acct, "B", self.peer_ip)
        ch = self._current_char()
        self.send(6009, build_6009(0, ip=self.cfg.advertise_ip, port=self.cfg.redirect_port, tag=ch.name))
        LOG.info("[%s] 6010 channel=%d (%s) char=%s -> 6009 redirect Slot B %s:%d",
                 self.label, ch_id, chan.name, ch.name, self.cfg.advertise_ip, self.cfg.redirect_port)

    def _current_char(self) -> CharSummary:
        if self.account and self.account.chars:
            return self.account.current_char()
        return CharSummary()

    def _lobby_peers(self) -> list["ClientConnection"]:
        return self.server.lobby_peers()

    def _lobby_user_pkt(self, conn: "ClientConnection") -> bytes:
        assert conn.account is not None
        ch = conn._current_char()
        return build_6017_add_user(
            name=ch.name,
            uid_or_team=conn.account.uid,
            items=ch.items,
            char_type=ch.char_type,
            face=ch.face,
            height=ch.height,
            level=ch.level,
            position=ch.position,
            club_logo=0,
        )

    def _send_lobby_users(self, *, announce: bool = False, sync: bool = False) -> None:
        if not (self.cfg.spawn_lobby_avatar and self.account and self.account.chars):
            self.send(6017, build_6017_sweep())
            return
        peers = self._lobby_peers()
        if sync:
            # Full resync after returning from a Room: op=0 marks every cached entry dirty,
            # op=1 refreshes current lobby users, op=4 removes entries not re-sent.
            self.send(6017, build_6017_mark_dirty())
            for peer in peers:
                if peer.account is not None:
                    self.send(6017, self._lobby_user_pkt(peer))
            self.send(6017, build_6017_sweep())
            return
        if announce:
            for peer in peers:
                if peer is not self and peer.account is not None:
                    self.send(6017, self._lobby_user_pkt(peer))
            me_pkt = self._lobby_user_pkt(self)
            for peer in peers:
                peer.send(6017, me_pkt)
        else:
            self.send(6017, self._lobby_user_pkt(self))

    async def on_9184(self, p: bytes) -> None:
        arg, ch_id = struct.unpack_from("<II", p, 0) if len(p) >= 8 else (0, 0)
        acct = self.account or self.server.get_or_create_account("guest_ch", self.peer_ip)
        self.account = acct
        self.server.arm_redirect(acct, "C", self.peer_ip)
        self.send(9185, build_9185(0, ip=self.cfg.advertise_ip, port=self.cfg.redirect_port))
        LOG.info("[%s] 9184 arg=%d ch=%d -> 9185 redirect Slot C %s:%d",
                 self.label, arg, ch_id, self.cfg.advertise_ip, self.cfg.redirect_port)

    async def on_6121(self, p: bytes) -> None:
        self.send(6122, build_6122(1))
        LOG.info("[%s] 6121 -> 6122(1)", self.label)

    async def on_6081(self, p: bytes) -> None:
        if self.account is not None:
            red = self.server.peek_redirect(self.peer_ip)
            if red is None or red.account != self.account.account:
                # Leaving Lobby/Room back to Slot A (sub_5F2D40 -> C->S 1023).
                self.server.arm_redirect(self.account, "A", self.peer_ip)
        self.send(6082, build_6082(1))
        self.stage = "switching"
        self._close_after_flush = True
        LOG.info("[%s] 6081 -> 6082(1); awaiting client reconnect", self.label)

    async def on_6385(self, p: bytes) -> None:
        red = self.server.pop_redirect(self.peer_ip)
        if red is not None and red.account in self.server.accounts:
            acct = self.server.accounts[red.account]
            acct.pending_slot = None
            self._bind_account(acct)
        elif self.account is None:
            # Permissive bring-up: allow direct 6385 on a game listener without prior login.
            self._bind_account(self.server.get_or_create_account(f"guest{self.peer_port}", self.peer_ip))
        self.stage = "lobby"
        self.send(1024, build_1024(0))
        self._send_lobby_users(announce=True)
        LOG.info("[%s] 6385 -> 1024(0) + 6017 (entered lobby as %r)",
                 self.label, self.account.account if self.account else None)

    async def on_6016(self, p: bytes) -> None:
        self._send_lobby_users()
        LOG.info("[%s] 6016 -> 6017", self.label)

    async def on_5001(self, p: bytes) -> None:
        try:
            chat_type, target, text = parse_5001(p)
        except ValueError as exc:
            LOG.warning("[%s] bad 5001: %s", self.label, exc)
            return
        sender = self._current_char().name if self.account else "Unknown"
        if chat_type == 3:
            dst = self.server.find_by_char_name(target)
            if dst is None:
                self.send(5002, build_5002(0, "System", f"Player '{target}' is not online."))
                LOG.info("[%s] whisper %s -> %s (offline): %s", self.label, sender, target, text)
                return
            pkt = build_5002(3, sender, text)
            if dst is not self:
                dst.send(5002, pkt)
            self.send(5002, pkt)
            LOG.info("[%s] whisper %s -> %s: %s", self.label, sender, target, text)
        elif self.room is not None and chat_type in (0, 9):
            # Room tab 0 (normal room chat) sends chat_type=9 (sub_825E40 L506268:
            # sub_5E8D70(9, Str, nullptr)); Room 5002 handler sub_819DD0 routes 9 -> room tab.
            # Normalize legacy type=0 inside a room to 9 so tab alarms render correctly.
            self.room.broadcast(5002, build_5002(9, sender, text))
            LOG.info("[%s] chat[room %d type=9] %s: %s",
                     self.label, self.room.room_no, sender, text)
        elif self.room is not None and chat_type == 4:
            # Room tab 2 (team chat) sends chat_type=4 (sub_825E40 L506263) -> same team only.
            me = self._room_member()
            pkt = build_5002(4, sender, text)
            for m in list(self.room.members.values()):
                if me is not None and m.team == me.team:
                    m.conn.send(5002, pkt)
            LOG.info("[%s] chat[room %d team=%s type=4] %s: %s",
                     self.label, self.room.room_no, me.team if me else None, sender, text)
        elif chat_type == 2:
            # Club chat (sub_825E40 L506258 / Lobby): club system is not implemented.
            self.send(5002, build_5002(9 if self.room is not None else 0,
                                       "System", "Club chat is not available on this server."))
            LOG.info("[%s] chat[type=2 club] %s: %s (club unsupported)", self.label, sender, text)
        elif chat_type == 0:
            pkt = build_5002(0, sender, text)
            for peer in self._lobby_peers():
                peer.send(5002, pkt)
            LOG.info("[%s] chat[lobby] %s: %s", self.label, sender, text)
        else:
            LOG.info("[%s] chat[type=%d] %s: %s (no group subscribed; dropped)",
                     self.label, chat_type, sender, text)

    async def on_40001(self, p: bytes) -> None:
        if len(p) < 12:
            LOG.warning("[%s] short 40001 (%dB)", self.label, len(p))
            return
        op, arg, arg2 = struct.unpack_from("<iii", p, 0)
        acct = self.account
        res, val = 1, arg
        if acct is not None:
            if op == 1:
                val = min(max(arg, 1), 99)
                ch = acct.current_char()
                acct.chars[acct.chars.index(ch)] = CharSummary(
                    char_id=ch.char_id, name=ch.name, level=val, char_type=ch.char_type,
                    face=ch.face, height=ch.height, position=ch.position, items=ch.items,
                )
            elif op == 2:
                acct.trophies = max(arg, 0)
                val = acct.trophies
            elif op == 3:
                acct.champion_count = max(arg, 0)
                val = acct.champion_count
            elif op == 4:
                acct.points = max(arg, 0)
                val = acct.points
            elif op == 5:
                acct.cash = max(arg, 0)
                val = acct.cash
        self.send(40000, build_40000(op, res, val))
        LOG.info("[%s] 40001 GM op=%d arg=%d arg2=%d -> 40000(res=%d, val=%d)",
                 self.label, op, arg, arg2, res, val)

    # -- Lobby room list & Room lifecycle (docs/07) -------------------------

    def _room_member(self) -> Optional[RoomMember]:
        if self.room is None or self.account is None:
            return None
        return self.room.members.get(self.account.account)

    def _send_room_settings(self, room: GameRoom) -> None:
        self.send(8024, build_8024(
            room_no=room.room_no,
            title=room.title,
            password=room.password,
            max_players=room.max_players,
            map_id=room.map_id,
        ))
        self.send(6041, build_6041(room.map_id))
        self.send(6033, build_6033(room.max_players))

    def _send_room_roster(self, room: GameRoom) -> None:
        self.send(6017, build_6017_mark_dirty())
        for m in room.members.values():
            self.send(6017, m.add_packet())
        self.send(6017, build_6017_sweep())

    async def on_8001(self, p: bytes) -> None:
        """Room-list page/filter request (sub_714170, 0x00714170, L387022) -> 8002 stream.

        Layout: {i32 filter(0..3) @0, [i32 page_or_cursor @4], i32 dir @4|@8} (8B or 12B).
        Client Lobby OnInit (sub_6EE640 L370485) sends 8001 automatically on entering Lobby.
        """
        filt = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 0
        arg = struct.unpack_from("<i", p, 4)[0] if len(p) >= 8 else 0
        dir_flag = struct.unpack_from("<i", p, 8)[0] if len(p) >= 12 else 1
        rooms = sorted(self.server.rooms.values(), key=lambda r: r.room_no)
        page_size = 10
        if filt == 0:
            # Page-number mode (client a2=5): @4 is the target page index.
            page = max(0, arg)
            start = page * page_size
            chunk = rooms[start : start + page_size]
        else:
            # Cursor mode (client a2=6/7/8 because we advertise list_mode=1 -> this+648=6):
            # @4 is last_room_no + 1 (dir=1, sub_714170 L387152) or first_room_no - 1 (dir=-1).
            # On the very first request after entering Lobby this+648 is not 6 yet, so the
            # client sends cursor=0, dir=1 (L387160).
            if dir_flag < 0:
                chunk = [r for r in rooms if r.room_no <= arg][-page_size:]
            else:
                chunk = [r for r in rooms if r.room_no >= arg][:page_size]
            page = arg
        # list_mode=1 (v50=1 -> this+648=6) makes sub_7178C0 index rows by list order
        # (0..9) instead of `room_no - 10*page`, so any room_no renders on every page.
        self.send(8002, build_8002_begin(v48=0, list_mode=1, page=0))
        for room in chunk:
            self.send(8002, build_8002_upsert(room.summary(), subcmd=1))
        self.send(8002, build_8002_end())
        # Returning from a Room leaves room entries in the client's user map; resync lobby avatars.
        self._send_lobby_users(sync=True)
        LOG.info("[%s] 8001 filter=%d page=%d (%dB) -> 8002 (%d rooms)",
                 self.label, filt, page, len(p), len(chunk))

    async def on_8005(self, p: bytes) -> None:
        """Create or join room (sub_712AE0, 0x00712AE0, L386440) -> 8006 (13B).

        - join:   8B {i32 0, i32 room_no}
        - create: 4B {i32 1} (14B when dword_11B6A84 != 0). The create-room dialog stores
          its 44B options locally at mgr+6776 (sub_84A600 L520806); they are NOT on the wire.
        """
        if self.account is None:
            self.send(8006, build_8006(1, -31))
            return
        if self.room is not None:
            # Silently leaving without 8008 would desync the client (it is still in Room UI).
            LOG.warning("[%s] 8005 while already in room %d -> 8006(-31)",
                        self.label, self.room.room_no)
            self.send(8006, build_8006(1, -31))
            return
        if self.stage != "lobby":
            self.send(8006, build_8006(1, -31))
            return
        req_type = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 1
        if req_type == 0:
            room_no = struct.unpack_from("<i", p, 4)[0] if len(p) >= 8 else -1
            room, res = self.server.join_room(self, room_no)
            self.send(8006, build_8006(0, res, extra=room_no if room else 0))
            LOG.info("[%s] 8005 join room=%d -> 8006(res=%d)", self.label, room_no, res)
        else:
            room = self.server.create_room(self)
            # 8006 enters Room via a queued CInterfaceLayerCommand; roster/settings are sent
            # once the Room layer itself asks with 6018 / 8023 (avoids Lobby dispatch eating them).
            self.send(8006, build_8006(1, 0, extra=room.room_no))
            LOG.info("[%s] 8005 create (%dB) -> room %d -> 8006(0)", self.label, len(p), room.room_no)

    async def on_6018(self, p: bytes) -> None:
        """Room OnInit roster request (sub_806050 L491822 -> sub_811900 L496083): 4B {i32 0}."""
        room = self.room
        if room is None:
            LOG.warning("[%s] 6018 outside room ignored", self.label)
            return
        self._send_room_settings(room)
        self._send_room_roster(room)
        member = self._room_member()
        if member is not None:
            room.broadcast(6017, member.add_packet(), exclude=self)
        LOG.info("[%s] 6018 -> 8024 + 6041 + 6033 + 6017 roster (%d members)",
                 self.label, len(room.members))

    async def on_8023(self, p: bytes) -> None:
        """Room info request (sub_806050 L491838 -> sub_811F00 L496248): 4B {i32 0} -> 8024."""
        if self.room is not None:
            self._send_room_settings(self.room)
            LOG.info("[%s] 8023 -> 8024 (room %d)", self.label, self.room.room_no)

    async def on_6034(self, p: bytes) -> None:
        """Sent by Room OnInit for room+1228 in {0,4,5} (sub_811E20 L496228); no S->C 6035 handler."""
        LOG.debug("[%s] 6034 (%dB) acknowledged (no client 6035 handler)", self.label, len(p))

    async def on_7302(self, p: bytes) -> None:
        LOG.debug("[%s] 7302 (%dB) ignored (no client 7303 handler)", self.label, len(p))

    async def on_8003(self, p: bytes) -> None:
        """Room sub-list paging (sub_830360, L509266): 12B {i32 kind, i32 cursor, i32 dir}."""
        LOG.debug("[%s] 8003 room sub-list paging (%dB) ignored", self.label, len(p))

    async def on_6020(self, p: bytes) -> None:
        """Change team request (sub_8120C0): 4B {i32 target_team} -> 6021(0) + 6017(op=2)."""
        room, me = self.room, self._room_member()
        if room is None or me is None:
            self.send(6021, build_6021(-1))
            return
        want = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 1 - me.team
        want = 1 if want else 0
        slot = room.free_slot(want)
        if slot is None:
            self.send(6021, build_6021(-1))
            LOG.info("[%s] 6020 team %d full -> 6021(-1)", self.label, want)
            return
        me.team = want
        me.slot = slot
        me.ready = False
        self.send(6021, build_6021(0))
        room.broadcast_update(me)
        LOG.info("[%s] 6020 -> team=%d slot=%d (6021(0) + 6017 op=2)", self.label, want, slot)

    async def on_15301(self, p: bytes) -> None:
        """Ready toggle (sub_812190): 0B. No 1530x S->C handler exists; state goes out via 6017."""
        room, me = self.room, self._room_member()
        if room is None or me is None:
            return
        if me.chief:
            LOG.debug("[%s] 15301 from room master ignored (master starts with 6022)", self.label)
            return
        me.ready = not me.ready
        room.broadcast_update(me)
        LOG.info("[%s] 15301 ready=%s -> 6017 op=2 (slot=%d)",
                 self.label, me.ready, me.slot)

    async def _start_room_game(self, trigger_pid: int) -> None:
        room, me = self.room, self._room_member()
        if room is None or me is None:
            return
        if trigger_pid == 6022 and not me.chief:
            self.send(6025, build_6025(-1))
            return
        if not room.can_start(self.cfg.allow_solo_start, self.cfg.require_ready):
            self.send(6025, build_6025(-1))
            LOG.info("[%s] %d start rejected (teams %d vs %d, ready=%s)",
                     self.label, trigger_pid, room.team_count(0), room.team_count(1),
                     [m.ready or m.chief for m in room.members.values()])
            return
        room.playing = True
        self.server.broadcast_room_upsert(room, subcmd=2)
        for m in list(room.members.values()):
            m.conn.stage = "game"
            m.conn.send(6025, build_6025(0))
        LOG.info("[%s] %d -> room %d START: 6025(0) to %d players (map=%d, max=%d)",
                 self.label, trigger_pid, room.room_no, len(room.members), room.map_id, room.max_players)

    async def on_6022(self, p: bytes) -> None:
        """StartGame request (sub_812240, 4B {i32 0}) -> 6025(0) switches to CLogicLayer_GamePlayGround."""
        await self._start_room_game(6022)

    async def on_6046(self, p: bytes) -> None:
        """sub_812240(0) sends 6046 (4B) from button_gamepause (L504234, practice mode) or
        popup cancel (event 32, L508755). It is NOT a start-game request — never start here."""
        LOG.info("[%s] 6046 pause/cancel (%dB) in room=%s ignored (not a start request)",
                 self.label, len(p), self.room.room_no if self.room else None)

    async def on_6012(self, p: bytes) -> None:
        """Lobby OnInit (sub_6EE640 L370558) unconditionally sends 6012{0} (4B) to request the
        full local character/inventory/skill/points sync S->C 6011 (sub_70D5E0 L384308).
        Full 6011(@0==1) layout is not yet implemented (docs/08); 4B {i32 0} is a safe no-op."""
        self.send(6011, build_6011_stub())
        LOG.info("[%s] 6012 -> 6011(0) [stub: full character sync not yet implemented]", self.label)

    async def on_6167(self, p: bytes) -> None:
        """Lobby OnInit (sub_6EE640 L370564) sends 6167 (0B) for mentor info -> 6168{-1} (none)."""
        self.send(6168, build_6168_no_mentor())
        LOG.debug("[%s] 6167 -> 6168(-1) (no mentor)", self.label)

    def _leave_current_room(self) -> None:
        if self.room is not None:
            self.server.leave_room(self, notify_self=True, close_res=0)
        else:
            self.send(8008, build_8008(0))

    async def on_8007(self, p: bytes) -> None:
        """Leave room (sub_8124F0, 4B {i32 0}). Client may also send 4001 on the same click."""
        self._leave_current_room()

    async def on_4001(self, p: bytes) -> None:
        """Leave room companion packet (sub_8123D0, 8B {is_mode5, 0}) -> 4002/8008 share sub_81AE40."""
        self._leave_current_room()

    async def on_4003(self, p: bytes) -> None:
        LOG.info("[%s] 4003 room invite (%dB)", self.label, len(p))

    async def on_5503(self, p: bytes) -> None:
        LOG.info("[%s] 5503 room kick request (%dB)", self.label, len(p))

    async def on_6038(self, p: bytes) -> None:
        LOG.info("[%s] 6038 friend find (%dB)", self.label, len(p))

    async def on_8080(self, p: bytes) -> None:
        key = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 0
        self.send(8081, build_8081(key))

    async def on_8082(self, p: bytes) -> None:
        key = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 0
        self.send(8083, build_8083(key, 0, 0))

    async def on_20000(self, p: bytes) -> None:
        # Login layer handles 20001 (error.log check); other layers ignore it safely.
        self.send(20001, b"")
        LOG.debug("[%s] 20000 heartbeat -> 20001", self.label)

    async def on_20002(self, p: bytes) -> None:
        LOG.warning("[%s] 20002 client error.log/DirectX report (%dB)", self.label, len(p))

    async def on_32113(self, p: bytes) -> None:
        LOG.info("[%s] 32113 P2P debug: %r", self.label, p)

    async def on_32118(self, p: bytes) -> None:
        try:
            orig_pid, res, wsa_err = parse_32118(p)
            LOG.warning("[%s] 32118 client send failure: orig_pid=%d res=%d wsa_err=%d",
                        self.label, orig_pid, res, wsa_err)
        except ValueError as exc:
            LOG.warning("[%s] malformed 32118: %s", self.label, exc)


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="FreeStyle TW 2013-04-16 minimal TCP bring-up server")
    ap.add_argument("--host", default="0.0.0.0", help="bind address (default: 0.0.0.0)")
    ap.add_argument("--port", type=int, default=10001, help="login/channel TCP port (default: 10001)")
    ap.add_argument("--advertise-ip", default="127.0.0.1",
                    help="IP written into 6009/9185 redirects; set to LAN IP for a remote client")
    ap.add_argument("--game-port", type=int, default=None,
                    help="optional separate lobby/game port (default: same as --port)")
    ap.add_argument("--no-strict-version", action="store_true",
                    help="do not reject non-matching client version string with 1004(-11)")
    ap.add_argument("--reject-duplicate", action="store_true",
                    help="return 1004(-2) instead of kicking an existing session for the same account")
    ap.add_argument("--no-lobby-avatar", action="store_true",
                    help="send empty 6017(op=4) instead of spawning the player's 3D lobby avatar")
    ap.add_argument("--char-name", default="TestPlayer", help="default first character name (<=14 ASCII chars recommended)")
    ap.add_argument("--room-size", type=int, choices=(2, 4, 6), default=6,
                    help="default max players for created rooms: 2=1v1, 4=2v2, 6=3v3 (default: 6)")
    ap.add_argument("--map-id", type=int, default=1, help="default room map_id for 8024/6041 (default: 1)")
    ap.add_argument("--no-solo-start", action="store_true",
                    help="require two non-empty balanced teams (team0 == team1 > 0) before 6022")
    ap.add_argument("--require-ready", action="store_true",
                    help="also require all non-master players to send 15301 Ready before 6022 "
                         "(only use when clientoption.opt sets m_Readybutton=1)")
    ap.add_argument("-v", "--verbose", action="store_true", help="debug-level packet logging")
    return ap


async def _amain(cfg: ServerConfig) -> None:
    srv = FreeStyleServer(cfg)
    await srv.start()
    LOG.info("ready. Launch client with: FreeStyleU_DEVM.exe %s:%d", cfg.advertise_ip, cfg.port)
    try:
        await srv.serve_forever()
    finally:
        await srv.stop()


def main(argv: Optional[list[str]] = None) -> None:
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
    cfg = ServerConfig(
        host=args.host,
        port=args.port,
        advertise_ip=args.advertise_ip,
        game_port=args.game_port,
        strict_version=not args.no_strict_version,
        reject_duplicate=args.reject_duplicate,
        spawn_lobby_avatar=not args.no_lobby_avatar,
        default_char_name=args.char_name,
        room_max_players=args.room_size,
        default_map=args.map_id,
        allow_solo_start=not args.no_solo_start,
        require_ready=args.require_ready,
    )
    try:
        asyncio.run(_amain(cfg))
    except KeyboardInterrupt:
        LOG.info("shutting down")


if __name__ == "__main__":
    main()
