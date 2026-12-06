#!/usr/bin/env python3
"""Minimal connectable FreeStyle TW 2013-04-16 TCP server (login -> char/channel -> lobby).

Implements:
  * Plaintext handshake 10 / 11 / 12 + encrypted CTCPPacketCoder framing (docs/01)
  * Context-dependent 1004 (Login / Channel / Lobby) + 1003 / 1023 / 15001 (docs/02, docs/06)
  * Character list 6006->6007, create 6010->6013, select 6008->6009 (39B Slot B redirect)
  * Channel/mode entry 9184->9185 (24B Slot C redirect)
  * Server-switch chain 6121->6122->6081->6082 + post-reconnect 6385->1024 (+ 6017)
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
    build_6017_remove,
    CharSummary,
    ChannelLoad,
    build_1004_channel,
    build_1004_error,
    build_1004_lobby,
    build_1004_login,
    build_1024,
    build_1032,
    build_40000,
    build_5002,
    build_8081,
    build_8083,
    build_6007,
    build_6009,
    build_6013,
    build_6017_add_user,
    build_6017_sweep,
    build_6082,
    build_6122,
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

    @property
    def redirect_port(self) -> int:
        return self.game_port if self.game_port is not None else self.port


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


class FreeStyleServer:
    def __init__(self, config: ServerConfig):
        self.cfg = config
        self.accounts: dict[str, AccountSession] = {}
        self.online: dict[str, "ClientConnection"] = {}
        self.redirects: dict[str, PendingRedirect] = {}  # keyed by peer_ip (most recent)
        self._next_uid = 1000
        self._servers: list[asyncio.AbstractServer] = []

    # -- session helpers ----------------------------------------------------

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
                chars=[CharSummary(char_id=1, name=self.cfg.default_char_name, attr1=1)],
                peer_ip=peer_ip,
            )
            self.accounts[key] = acct
        acct.peer_ip = peer_ip
        return acct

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
                self.stage = "lobby"
                self.send(1004, build_1004_channel(flag5712=0, mode=0, flag5713=0))
                LOG.info("[%s] re-auth (Slot A) OK -> 1004 Channel/Lobby-compatible (20B)", self.label)
                return
        await self._do_login(name or (acct.account if acct else ""), req.version_ok)

    async def on_15001(self, p: bytes) -> None:
        # sub_728EC0 (L395637): mgr+1416 (41B account) is at @86; version @0..16 when present.
        acct_name = read_cstr(p[86:127]) if len(p) >= 127 else ""
        ver_ok = p[:16] in (b"", b"\x00" * 16) or p[:16] == b"A187FC0631150D53" if len(p) >= 16 else False
        LOG.info("[%s] 15001 web-login len=%d acct=%r", self.label, len(p), acct_name)
        await self._do_login(acct_name, ver_ok)

    async def on_1031(self, p: bytes) -> None:
        LOG.info("[%s] 1031 UserCert (%dB) -> 1032(0)", self.label, len(p))
        self.send(1032, build_1032(0))

    async def on_3407(self, p: bytes) -> None:
        cnt = struct.unpack_from("<I", p, 0)[0] if len(p) >= 4 else 0
        LOG.info("[%s] 3407 version MD5 check passed count=%d", self.label, cnt)

    async def on_6006(self, p: bytes) -> None:
        chars = self.account.chars if self.account else [CharSummary()]
        self.send(6007, build_6007(chars))
        LOG.info("[%s] 6006 -> 6007 (%d chars)", self.label, len(chars))

    async def on_6010(self, p: bytes) -> None:
        # 21B {i32 char_id @0, char[15] name @4, u16 @19} (sub_631E60 L289908 / sub_6320D0 L289955).
        # Sent when clicking an empty slot / create-character entry. Client 6013 handler (sub_6215D0)
        # only implements res == 1 -> popup T_MSG_CHAR_002 to enter the creation flow.
        char_id = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 0
        name = read_cstr(p[4:19]).strip() if len(p) >= 19 else ""
        acct = self.account or self.server.get_or_create_account("guest_create", self.peer_ip)
        if name and len(acct.chars) < 3 and all(c.name != name for c in acct.chars):
            acct.chars.append(CharSummary(char_id=len(acct.chars) + 1, name=name, attr1=1))
            self.send(6007, build_6007(acct.chars))
        self.send(6013, build_6013(1))
        LOG.info("[%s] 6010 char_id=%d name=%r -> 6013(1)", self.label, char_id, name)

    def _current_char(self) -> CharSummary:
        if self.account and self.account.chars:
            return self.account.current_char()
        return CharSummary()

    def _lobby_peers(self) -> list["ClientConnection"]:
        seen: set[int] = set()
        out: list[ClientConnection] = []
        for conn in self.server.online.values():
            if conn.stage == "lobby" and id(conn) not in seen:
                seen.add(id(conn))
                out.append(conn)
        return out

    def _send_lobby_users(self, *, announce: bool = False) -> None:
        if not (self.cfg.spawn_lobby_avatar and self.account and self.account.chars):
            self.send(6017, build_6017_sweep())
            return
        if announce:
            for peer in self._lobby_peers():
                if peer is not self and peer.account is not None:
                    pch = peer._current_char()
                    self.send(6017, build_6017_add_user(name=pch.name, uid=peer.account.uid))
            me_pkt = build_6017_add_user(name=self._current_char().name, uid=self.account.uid)
            for peer in self._lobby_peers():
                peer.send(6017, me_pkt)
        else:
            ch = self._current_char()
            self.send(6017, build_6017_add_user(name=ch.name, uid=self.account.uid))

    async def on_6008(self, p: bytes) -> None:
        idx = struct.unpack_from("<I", p, 0)[0] if len(p) >= 4 else 0
        acct = self.account or self.server.get_or_create_account("guest_char", self.peer_ip)
        self.account = acct
        if idx >= len(acct.chars):
            LOG.warning("[%s] 6008 invalid char index %d -> 6009(-6)", self.label, idx)
            self.send(6009, build_6009(-6))
            return
        acct.selected_char = idx
        self.server.arm_redirect(acct, "B", self.peer_ip)
        self.send(6009, build_6009(0, ip=self.cfg.advertise_ip, port=self.cfg.redirect_port,
                                   tag=acct.chars[idx].name))
        LOG.info("[%s] 6008 char=%d (%s) -> 6009 redirect Slot B %s:%d",
                 self.label, idx, acct.chars[idx].name, self.cfg.advertise_ip, self.cfg.redirect_port)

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
        if chat_type == 0:
            pkt = build_5002(0, sender, text)
            for peer in self._lobby_peers():
                peer.send(5002, pkt)
            LOG.info("[%s] chat[lobby] %s: %s", self.label, sender, text)
        elif chat_type == 3:
            dst = next(
                (c for c in self._lobby_peers()
                 if c.account and c.account.chars and c._current_char().name == target),
                None,
            )
            if dst is None:
                self.send(5002, build_5002(0, "System", f"Player '{target}' is not in the lobby."))
                LOG.info("[%s] whisper %s -> %s (offline): %s", self.label, sender, target, text)
                return
            pkt = build_5002(3, sender, text)
            if dst is not self:
                dst.send(5002, pkt)
            self.send(5002, pkt)
            LOG.info("[%s] whisper %s -> %s: %s", self.label, sender, target, text)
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
                    char_id=ch.char_id, name=ch.name, attr1=val, attr2=ch.attr2, attr3=ch.attr3,
                    attr4=ch.attr4, attr5_u16=ch.attr5_u16, flags3=ch.flags3,
                    attr6=ch.attr6, attr7=ch.attr7, attr8=ch.attr8,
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
    )
    try:
        asyncio.run(_amain(cfg))
    except KeyboardInterrupt:
        LOG.info("shutting down")


if __name__ == "__main__":
    main()
