#!/usr/bin/env python3
"""Packet builders/parsers for the login -> channel -> char -> lobby bring-up path.

Every layout in this module cites the verified handler VA and `.c` line range
(see docs/01-tcp-transport.md, docs/02-login-and-topology.md, docs/06-launch-channel-lobby.md).
Strings on the wire are fixed-size NUL-padded CP950 (Big5) buffers.
"""
from __future__ import annotations

import os
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
_RE_DIR = str(ROOT / "tools" / "re")
if _RE_DIR not in sys.path:
    sys.path.insert(0, _RE_DIR)

from tcp_codec import (  # noqa: E402
    TCPPacketCoder,
    build_handshake_11,
    decode_plain_header,
    encode_plain,
    parse_handshake_11,
)

__all__ = [
    "TCPPacketCoder",
    "build_handshake_11",
    "decode_plain_header",
    "encode_plain",
    "parse_handshake_11",
    "CLIENT_VERSION",
    "cstr",
    "read_cstr",
    "ChannelLoad",
    "CharSummary",
    "LoginRequest",
    "build_1004_error",
    "build_1004_login",
    "build_1004_channel",
    "build_1004_lobby",
    "build_1024",
    "build_1032",
    "build_40000",
    "build_5002",
    "build_8081",
    "build_8083",
    "build_6007",
    "build_6009",
    "build_6013",
    "build_6017_mark_dirty",
    "build_6017_sweep",
    "build_6017_remove",
    "build_6017_add_user",
    "build_6082",
    "build_6122",
    "build_9185",
    "parse_login_request",
    "parse_32118",
    "parse_5001",
]

# sub_5F5330 (0x005F5330, L261502): payload[188:204] == "A187FC0631150D53"
CLIENT_VERSION = b"A187FC0631150D53"


def cstr(value: bytes | str, size: int) -> bytes:
    """Encode as CP950, truncate to size-1 bytes without splitting a DBCS pair, NUL-pad to size."""
    if size <= 0:
        return b""
    raw = value.encode("cp950", errors="replace") if isinstance(value, str) else bytes(value)
    raw = raw.split(b"\x00", 1)[0][: max(0, size - 1)]
    # Avoid leaving a dangling Big5 lead byte (0x81..0xFE) at the truncation boundary.
    if isinstance(value, str):
        while raw:
            try:
                raw.decode("cp950")
                break
            except UnicodeDecodeError as exc:
                if exc.end == len(raw):
                    raw = raw[:-1]
                else:
                    break
    return raw.ljust(size, b"\x00")


def read_cstr(buf: bytes) -> str:
    return buf.split(b"\x00", 1)[0].decode("cp950", errors="replace")


@dataclass(frozen=True)
class ChannelLoad:
    index: int
    percent: int


@dataclass(frozen=True)
class CharSummary:
    """78-byte character entry in S->C 6007 (sub_6321D0, 0x006321D0, L289977)."""

    char_id: int = 1
    name: str = "Player"
    attr1: int = 1  # e.g. level (UI label mapping: 部分)
    attr2: int = 0
    attr3: int = 0
    attr4: int = 0
    attr5_u16: int = 0
    flags3: bytes = b"\x00\x00\x00"
    attr6: int = 0
    attr7: int = 0
    attr8: int = 0

    def __post_init__(self) -> None:
        # Normalize so 6007 (char[41]), 6009 (char[15]) and 6017 (char[15]) all carry the exact
        # same name; client looks up the local avatar via strcmp(entry_name, mgr+4057).
        object.__setattr__(self, "name", read_cstr(cstr(self.name, 15)))

    def pack(self) -> bytes:
        flags = bytes(self.flags3)[:3].ljust(3, b"\x00")
        return (
            struct.pack("<I", self.char_id & 0xFFFFFFFF)
            + cstr(self.name, 41)
            + struct.pack("<IIIIH", self.attr1, self.attr2, self.attr3, self.attr4, self.attr5_u16)
            + flags
            + struct.pack("<III", self.attr6, self.attr7, self.attr8)
        )


@dataclass
class LoginRequest:
    pid: int
    version_ok: bool
    version_raw: bytes
    account_input: str
    password_field: str
    login_param: int
    server_addr: str
    ticket: bytes
    local_ip: str | None
    account_tail: str
    raw_len: int


# ---------------------------------------------------------------------------
# 1004 — context-dependent login result (docs/06 §3)
# ---------------------------------------------------------------------------


def build_1004_error(code: int, message: bytes | str = b"") -> bytes:
    """sub_72AF20 (0x0072AF20, L396415): -50 carries char[128] custom message @4."""
    if code == 0:
        raise ValueError("use build_1004_login/channel/lobby for success")
    if code == -50:
        return struct.pack("<i", code) + cstr(message, 128)
    return struct.pack("<i", code)


def build_1004_login(
    account: str,
    uid: int,
    acct_type: int = 0,
    flag1: int = 0,
    flag2: int = 0,
    channels: Sequence[ChannelLoad] = (),
    ticket: bytes | None = None,
    gm: int = 0,
) -> bytes:
    """Login-layer success (sub_72AF20, L396590..396621): length = 77 + 8*cnt.

    Constraints enforced by the client:
      - acct_type must be < 4 (sub_5B86A0)
      - flag1 stored only if 1..99; flag2 stored only if 1..2
      - channel index < 10 (sub_5A3000); load percentages normalized if sum > 100
    """
    if not (0 <= acct_type < 4):
        raise ValueError("acct_type must be 0..3")
    if len(channels) > 10:
        raise ValueError("at most 10 channel load entries")
    tk = cstr(ticket if ticket is not None else os.urandom(18).hex().upper(), 37)
    out = bytearray(struct.pack("<i", 0))
    out += cstr(account, 21)
    out += struct.pack("<IIBBI", uid & 0xFFFFFFFF, acct_type, flag1 & 0xFF, flag2 & 0xFF, len(channels))
    for ch in channels:
        out += struct.pack("<II", ch.index & 0xFFFFFFFF, ch.percent & 0xFFFFFFFF)
    out += tk
    out += struct.pack("<B", 1 if gm == 1 else 0)
    assert len(out) == 77 + 8 * len(channels)
    return bytes(out)


def build_1004_channel(flag5712: int = 0, mode: int = 0, flag5713: int = 0) -> bytes:
    """Channel-layer success (sub_620DF0, 0x00620DF0, L281432 (reads at L281570..281580)): 20 bytes."""
    return struct.pack("<iIIII", 0, 0, flag5712, mode, flag5713)


def build_1004_lobby(flag5712: int = 0) -> bytes:
    """Lobby-layer success (sub_707910, 0x00707910, L381566 (reads at L381600..381607)): 8 bytes."""
    return struct.pack("<iI", 0, flag5712)


def build_1024(res: int = 0) -> bytes:
    """UserCertResult2 (sub_5F2F70, 0x005F2F70, L260409): 4 bytes."""
    return struct.pack("<i", res)


def build_1032(res: int = 0) -> bytes:
    """sub_6209D0 (0x006209D0, L281370): 4 bytes."""
    return struct.pack("<i", res)


# ---------------------------------------------------------------------------
# 6007 / 6009 / 6013 / 6017 / 9185 / switch handshake
# ---------------------------------------------------------------------------


def build_6007(chars: Sequence[CharSummary] = (), res: int = 0) -> bytes:
    """sub_6321D0 (0x006321D0, L289977): i32 res, u32 cnt, cnt x 78B."""
    body = b"".join(c.pack() for c in chars) if res == 0 else b""
    if res == 0 and len(body) != 78 * len(chars):
        raise AssertionError("CharSummary.pack() must be 78 bytes")
    return struct.pack("<iI", res, len(chars) if res == 0 else 0) + body


def build_6009(
    res: int = 0,
    ip: str = "127.0.0.1",
    port: int = 10001,
    tag: bytes | str = b"",
    extra: bytes | str | int = b"",
) -> bytes:
    """sub_61FB00 (0x0061FB00, L280924 (reads at L281030..281309)).

    Common header (39B): i32 res @0, char[15] @4, char[16] slotB_ip @19, u32 slotB_port @35.
      - res == 0        -> 39B (writes Slot B and sends C->S 6121)
      - res in (-41,-42)-> 39B + char[201] custom popup message = 240B
      - res in (-4,-5)  -> 39B + u32 printf arg = 43B
      - other errors    -> 39B
    """
    hdr = struct.pack("<i", res) + cstr(tag, 15) + cstr(ip, 16) + struct.pack("<I", port & 0xFFFFFFFF)
    if res == 0:
        return hdr
    if res in (-41, -42):
        assert isinstance(extra, (bytes, str))
        return hdr + cstr(extra, 201)
    if res in (-4, -5):
        val = int(extra) if isinstance(extra, (int, bytes)) else 0
        return hdr + struct.pack("<I", val & 0xFFFFFFFF)
    return hdr


def build_6013(res: int = 1) -> bytes:
    """Character-slot / create-character hint result (sub_6215D0, 0x006215D0, L281642 (res check at L281666)).

    res == 1 pops up T_MSG_CHAR_002 ("點選[創造角色]創造新的角色。"); other values are no-ops.
    """
    return struct.pack("<i", res)


def build_6017_mark_dirty(room_or_uid: int = 0) -> bytes:
    """op=0 (sub_B0BE80, L848316): mark all lobby users dirty (8B)."""
    return struct.pack("<ii", 0, room_or_uid)


def build_6017_sweep(room_or_uid: int = 0) -> bytes:
    """op=4 (sub_B0BE80, L848265): remove all dirty users (8B)."""
    return struct.pack("<ii", 4, room_or_uid)


def build_6017_remove(name: str) -> bytes:
    """op=3 (sub_B0BE80, L848252): remove named user (23B)."""
    return struct.pack("<ii", 3, 0) + cstr(name, 15)


def build_6017_add_user(
    name: str,
    uid: int = 1,
    items: Sequence[int] = (),
    char_type: int = 0,
    position: int = 0,
    pos_xy: tuple[int, int] = (0, 0),
) -> bytes:
    """op=1 (sub_B0BE80, L848015..848121): length = 150 + 4*len(items).

    Safety invariants for bring-up:
      - k[12]  (@126 + 4*item_cnt) = position = 0 -> client takes sub_90CC30 branch (no team-slot lookup)
      - k[248] (@142 + 4*item_cnt) = 0            -> skips sub_8F5E60 bonus-item lookup
    """
    p = bytearray(150 + 4 * len(items))
    struct.pack_into("<ii", p, 0, 1, uid & 0xFFFFFFFF)
    p[8:23] = cstr(name, 15)
    # @23 k[184], @27 k[176], @31 u16, @33 u16, @35 u8, @36 u8
    # @37 k[171], @41 k[244], @45 k[173], @49 k[172]
    struct.pack_into("<I", p, 53, char_type & 0xFFFFFFFF)   # k[6]
    struct.pack_into("<I", p, 65, len(items))              # v55 = item_cnt
    off = 69
    for item_id in items:
        struct.pack_into("<I", p, off, item_id & 0xFFFFFFFF)
        off += 4
    # @off+0..15: k[226..229]; @off+16..32: char[17]; @off+33..56: k[232..237]
    struct.pack_into("<i", p, off + 57, position)          # k[12]
    struct.pack_into("<ii", p, off + 65, pos_xy[0], pos_xy[1])  # k[230], k[231]
    # @off+73: k[248] = 0, @off+77: k[249] = 0
    assert off + 81 == len(p)
    return bytes(p)


def build_6122(code: int = 1) -> bytes:
    """Global sub_5ECE70 (L257638) -> sub_5E9510 (L255458) requires *a2 == 1."""
    return struct.pack("<I", code & 0xFFFFFFFF)


def build_6082(code: int = 1) -> bytes:
    """Slot A path sub_5F2D40 (L260371) requires *a2 == 1; Slot B/C ignore payload."""
    return struct.pack("<I", code & 0xFFFFFFFF)


def build_9185(res: int = 0, ip: str = "127.0.0.1", port: int = 10001) -> bytes:
    """sub_5FBF60 (0x005FBF60, L264995 (reads at L265027..265078)) / sub_617820 (L277733..277778).

    res == 0 -> 24B {i32 0, char[16] slotC_ip @4, u32 slotC_port @20}; else 4B {i32 res}.
    """
    if res != 0:
        return struct.pack("<i", res)
    return struct.pack("<i", 0) + cstr(ip, 16) + struct.pack("<I", port & 0xFFFFFFFF)


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------


def parse_login_request(pid: int, payload: bytes) -> LoginRequest:
    """Parse C->S 1003 (246/226B) or 1023 (230/232B) — docs/02 §3."""
    if pid not in (1003, 1023):
        raise ValueError(f"not a 1003/1023 packet: {pid}")
    if len(payload) < 205:
        raise ValueError(f"short login payload: {len(payload)}")
    version_raw = payload[188:204]
    has_ip = pid == 1003 and len(payload) >= 225
    local_ip = read_cstr(payload[205:221]) if has_ip else None
    tail = payload[225:] if has_ip else payload[209:]
    return LoginRequest(
        pid=pid,
        version_ok=(version_raw == CLIENT_VERSION),
        version_raw=version_raw,
        account_input=read_cstr(payload[0:41]),
        password_field=read_cstr(payload[45:66]),
        login_param=struct.unpack_from("<I", payload, 41)[0],
        server_addr=read_cstr(payload[70:85]),
        ticket=bytes(payload[151:188]),
        local_ip=local_ip,
        account_tail=read_cstr(tail[:21]),
        raw_len=len(payload),
    )


def parse_32118(payload: bytes) -> tuple[int, int, int]:
    """sub_C72940 (0x00C72940, L1025025): {u16 orig_pid @0, u32 res @2, u32 wsa_err @6} (10B)."""
    if len(payload) < 10:
        raise ValueError(f"short 32118 payload: {len(payload)}")
    return struct.unpack_from("<HII", payload, 0)


def build_40000(op: int, res: int = 1, value: int = 0) -> bytes:
    """GM/debug command reply (sub_AE81E0, 0x00AE81E0, L833366 (switch at L833471)).

      - op 1..5: 12B {i32 op, i32 res, i32 new_val} (level/trophy/champ/BP/SP)
      - op 6..9, 11: 8B {i32 op, i32 res}
      - op 10 falls through to 11 in client (missing break): send 16B {10, res, 0, 0}
    """
    if op in (1, 2, 3, 4, 5):
        return struct.pack("<iii", op, res, value)
    if op == 10:
        return struct.pack("<iiii", 10, res, 0, 0)
    return struct.pack("<ii", op, res)


def build_5002(chat_type: int, sender: str, text: bytes | str, is_gm: int = 0, extra: int = 0) -> bytes:
    """Chat message (sub_70C350, 0x0070C350, L383685 (cursor at L383764..383779)).

    {i32 chat_type @0, u8 is_gm @4, [u32 extra @5 if chat_type==5], char[15] sender,
     u32 msg_len, char[msg_len+1] text}
    """
    raw = (text.encode("cp950", errors="replace") if isinstance(text, str) else bytes(text))
    # Client sub_70C350 copies into Destination[1000] via strcpy -> cap at 999 bytes + NUL.
    raw = raw.split(b"\x00", 1)[0][:999]
    hdr = struct.pack("<iB", chat_type, 1 if is_gm else 0)
    if chat_type == 5:
        hdr += struct.pack("<I", extra & 0xFFFFFFFF)
    return hdr + cstr(sender, 15) + struct.pack("<I", len(raw)) + raw + b"\x00"


def build_8081(sort_key: int = 0) -> bytes:
    """sub_7075E0 (0x007075E0, L381482): room list sort mode (4B)."""
    return struct.pack("<i", sort_key)


def build_8083(a: int = 0, b: int = 0, c: int = 0) -> bytes:
    """sub_707630 (0x00707630, L381490): room list custom filter (12B)."""
    return struct.pack("<iii", a, b, c)


def parse_5001(payload: bytes) -> tuple[int, str, str]:
    """Parse C->S 5001 chat (sub_5E8D70, 0x005E8D70, L255233 (writes at L255253..255263)).

    Returns (chat_type, target_name, text). target_name is '' when sent without whisper target.
    """
    if len(payload) < 9:
        raise ValueError("short 5001 payload")
    chat_type = struct.unpack_from("<i", payload, 0)[0]
    # All call sites of sub_5E8D70 pass a3 != nullptr only for chat_type == 3 (whisper).
    if chat_type == 3:
        if len(payload) < 24:
            raise ValueError("short 5001 whisper payload")
        target = read_cstr(payload[4:19])
        off = 23
    else:
        target = ""
        off = 8
    msg_len = struct.unpack_from("<I", payload, off - 4)[0]
    if msg_len > 1024 or off + msg_len + 1 > len(payload):
        raise ValueError(f"bad 5001 text length {msg_len} (payload {len(payload)}B)")
    text = read_cstr(payload[off : off + msg_len + 1])
    return chat_type, target, text
