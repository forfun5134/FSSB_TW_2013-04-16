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
    "ChannelInfo",
    "CharSummary",
    "LoginRequest",
    "RoomSummary",
    "build_1004_error",
    "build_1004_login",
    "build_1004_channel",
    "build_1004_lobby",
    "build_1024",
    "build_1032",
    "build_15402",
    "build_40000",
    "build_5002",
    "build_6007_channels",
    "build_6009",
    "build_6011_stub",
    "build_6013",
    "build_6017_mark_dirty",
    "build_6017_sweep",
    "build_6017_remove",
    "build_6017_add_user",
    "build_6017_update_room_user",
    "build_6021",
    "build_6025",
    "build_6033",
    "build_6041",
    "build_6082",
    "build_6100",
    "build_6122",
    "build_6135",
    "build_6168_no_mentor",
    "build_8002_begin",
    "build_8002_upsert",
    "build_8002_remove",
    "build_8002_end",
    "build_8006",
    "build_8008",
    "build_8024",
    "build_8081",
    "build_8083",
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
class ChannelInfo:
    """78-byte channel entry in S->C 6007 (sub_6321D0, 0x006321D0, L289977).

    Client copies into an 84B aligned struct (node+8):
      @0  i32 channel_id   -> entry+0
      @4  char[41] name    -> entry+4
      @45 i32 cur_load     -> entry+48
      @49 i32 max_load     -> entry+52 (MUST be > 0; used as load-bar denominator)
      @53 i32 min_level    -> entry+56 (sub_6317E0 level gate when 15402 res != 0)
      @57 i32 max_level    -> entry+60
      @61 u16              -> entry+64
      @63 u8 is_open       -> entry+66 (sub_6324E0 L290145: != 0 enables select button)
      @64 u8 is_mentor     -> entry+67 (mentor channel badge; entry+72 gate checks mentor)
      @65 u8               -> entry+68
      @66 i32 emblem/flags -> entry+72 (entry+68 halfword -> mgr+5714; entry+72 -> mentor gate)
      @70 i32 flags        -> entry+76 (entry+72 -> mgr+6594; entry+80 -> win81 gate)
      @74 i32              -> entry+80 (keep 0 or client opens win 81 on enter)
    """

    channel_id: int = 1
    name: str = "Free 1"
    cur_load: int = 1
    max_load: int = 100
    min_level: int = 1
    max_level: int = 50
    extra_u16: int = 0
    is_open: int = 1
    is_mentor: int = 0
    flag65: int = 0
    emblem_flags: int = 0
    flags70: int = 0
    flags74: int = 0

    def pack(self) -> bytes:
        return (
            struct.pack("<i", self.channel_id)
            + cstr(self.name, 41)
            + struct.pack(
                "<iiiiHBBBiii",
                self.cur_load,
                max(1, self.max_load),
                self.min_level,
                self.max_level,
                self.extra_u16 & 0xFFFF,
                1 if self.is_open else 0,
                1 if self.is_mentor else 0,
                self.flag65 & 0xFF,
                self.emblem_flags,
                self.flags70,
                self.flags74,
            )
        )


@dataclass(frozen=True)
class CharSummary:
    """Server-side character record feeding S->C 6100 (sub_61E880, L280439) and 6017.

    char_type MUST be in 1..5: sub_57B400 (0x0057B400) indexes a 5-entry table and
    dereferences NULL for 0 or >5 when spawning the 3D avatar.
    """

    char_id: int = 1
    name: str = "Player"
    level: int = 1
    char_type: int = 1
    face: int = 2
    height: int = 180  # cm; scaled by /100.0 in sub_813C60 (L497458)
    position: int = 0  # 0=C, 1=F, 2=G (m[172])
    items: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        # Normalize so 6100/6009/6017 (all char[15]) carry the exact same name;
        # client looks up the local avatar via strcmp(entry_name, mgr+4057).
        object.__setattr__(self, "name", read_cstr(cstr(self.name, 15)))
        if not (1 <= self.char_type <= 5):
            raise ValueError("char_type must be 1..5 (sub_57B400 NULL-deref otherwise)")


@dataclass(frozen=True)
class RoomSummary:
    """97-byte room entry appended after S->C 8002 subcmd 1/2 (sub_719430, 0x00719430, L388883).

    Wire body (101B total including i32 subcmd @0):
      @4  i32 room_no                  -> Value[0]  (text column this+248)
      @8  i32 mode                     -> Value[1]
      @12 char[33] title               -> Value[2..] (text column this+252)
      @45 char[17] password            -> Value[10]+1 (non-empty -> lock icon, sub_7178C0 L388417)
      @62 i32                          -> Value[22] (not read by sub_7178C0 normal list)
      @66 5 x (u16 map_id, u16) = 20B  -> map thumbnails (0..8, 10..17, 20/21, 30/31)
      @86 i32 state                    -> Value[21]: -1 unjoinable, 0 waiting (0/1 lock icon),
                                          1 playing (icon 2), 2 starting/full (icon 3) (L388402)
      @90 i32 show_map_thumbnails      -> Value[20]: != 0 shows the 5 map sprites (L388381).
                                          NOTE: this is a boolean gate, NOT cur_players! The
                                          normal lobby room list does NOT render player counts.
      @94 u16 / @96 u8                 -> HIWORD/LOBYTE(Value[24]) (event/league badge gates)
      @97 i32                          -> Value[23] (event/league badge gate, L388432)

    `max_players` / `cur_players` are server-side metadata only; neither is rendered by
    sub_7178C0 on the normal lobby room list.
    """

    room_no: int = 1
    title: str = "Room"
    mode: int = 0
    password: str = ""
    max_players: int = 6
    cur_players: int = 1
    map_id: int = 1
    playing: bool = False
    show_map_thumbnails: bool = True

    def pack_body(self) -> bytes:
        state = 1 if self.playing else 0
        maps = b"".join(struct.pack("<HH", self.map_id & 0xFFFF, 0) for _ in range(5))
        return (
            struct.pack("<ii", self.room_no, self.mode)
            + cstr(self.title, 33)
            + cstr(self.password, 17)
            + struct.pack("<i", 0)
            + maps
            + struct.pack("<iiHBi", state, 1 if self.show_map_thumbnails else 0, 0, 0, 0)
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
# Channel list / char slots / enter-channel / 6017 presence / switch handshake
# ---------------------------------------------------------------------------


def build_6007_channels(tab: int = 0, channels: Sequence[ChannelInfo] = ()) -> bytes:
    """Channel list reply to C->S 6008{tab} (sub_6321D0, 0x006321D0, L289977).

    {i32 tab @0, u32 cnt @4, cnt x 78B ChannelInfo @8}. Each channel entry must have
    max_load > 0 and is_open(@63) != 0 for its select button to be enabled (sub_6324E0, L290059).
    """
    body = b"".join(c.pack() for c in channels)
    if len(body) != 78 * len(channels):
        raise AssertionError("ChannelInfo.pack() must be 78 bytes")
    return struct.pack("<iI", tab, len(channels)) + body


def build_15402(res: int = 1) -> bytes:
    """Channel-enter precheck reply to C->S 15401{account[41]} (sub_6317E0, 0x006317E0, L289751).

    4B {i32 res}. Client requires strlen(mgr+4057) > 0; when res != 0 it enforces the
    channel [min_level, max_level] / mentor gates locally and then sends C->S 6010 (21B).
    When res == 0 those local gates are skipped and 6010 is sent directly.
    """
    return struct.pack("<i", res)


def build_6135(char_count: int, can_create: int = 1, account_level: int = 1, flags: int = 0) -> bytes:
    """Character-slot summary reply to C->S 6134 (sub_61E530, 0x0061E530, L280363): 16B.

    {i32 char_count @0, i32 can_create @4, i32 account_level @8, i32 flags @12}.
    If char_count > 0 the client immediately sends C->S 6099{i32 -1} and chains 6099/6100
    until it has received char_count occupied slots (or 3).
    account_level >= 16 / 27 / 41 unlocks special-character badges (mgr+6688..6692).
    """
    return struct.pack("<iiii", char_count, can_create, account_level, flags)


def build_6100(
    slot: int,
    char: CharSummary | None,
    res: int = 0,
    state0: int = 1,
    state1: int | None = None,
    trophies: int = 0,
    tail: tuple[int, int] = (0, 0),
) -> bytes:
    """Character-slot entry reply to C->S 6099 (sub_61E880, 0x0061E880, L280439).

    - res != 0: 4B {i32 res}
    - empty slot (char is None or state1 > 1): 16B {0, slot0, state0, state1(default 2)}
    - occupied (state1 <= 1): (83 + 4*n)B:
        @0 res=0, @4 slot0, @8 state0, @12 state1(0 or 1),
        @16 char[15] name, @31..66 10 x i32:
            [4]=level, [5]=0, [6]=0, [7]=0, [8]=char_type(1..5), [9]=face,
            [10]=height, [11]=0, [12]=0, [13]=trophies
        @71 i32 item_cnt (n), @75 n x i32 item_id, @(75+4n) 2 x i32 tail
    """
    if res != 0:
        return struct.pack("<i", res)
    if char is None or (state1 is not None and state1 > 1):
        return struct.pack("<iiii", 0, slot, state0, 2 if state1 is None else state1)
    st1 = 1 if state1 is None else state1
    items = char.items
    p = bytearray(83 + 4 * len(items))
    struct.pack_into("<iiii", p, 0, 0, slot, state0, st1)
    p[16:31] = cstr(char.name, 15)
    struct.pack_into(
        "<10i",
        p,
        31,
        char.level,
        0,
        0,
        0,
        char.char_type,
        char.face,
        char.height,
        0,
        0,
        trophies,
    )
    struct.pack_into("<i", p, 71, len(items))
    for idx, item_id in enumerate(items):
        struct.pack_into("<I", p, 75 + 4 * idx, item_id & 0xFFFFFFFF)
    struct.pack_into("<ii", p, 75 + 4 * len(items), tail[0], tail[1])
    return bytes(p)


def build_6009(
    res: int = 0,
    ip: str = "127.0.0.1",
    port: int = 10001,
    tag: bytes | str = b"",
    extra: bytes | str | int = b"",
) -> bytes:
    """Enter-channel redirect reply to C->S 6010 (sub_61FB00, 0x0061FB00, L280924).

    Common header (39B): i32 res @0, char[15] @4, char[16] slotB_ip @19, u32 slotB_port @35.
      - res == 0        -> 39B (writes Slot B and sends C->S 6121)
      - res in (-41,-42)-> 39B + char[201] custom popup message = 240B
      - res in (-4,-5)  -> 39B + u32 printf arg @39 = 43B (sprintf varargs)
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
    """sub_6215D0 (0x006215D0, L281642): 4B {i32 res}.

    res == 1 pops up T_MSG_CHAR_002 ("點選[創造角色]創造新的角色。"); other values are no-ops.
    """
    return struct.pack("<i", res)


def build_6017_mark_dirty(scope: int = 0) -> bytes:
    """op=0 (Lobby sub_B0BE80 L847941 / Room sub_813C60 L496815): mark users dirty (8B)."""
    return struct.pack("<ii", 0, scope)


def build_6017_sweep(scope: int = 0) -> bytes:
    """op=4 (Lobby sub_B0BE80 L847941 / Room sub_813C60 L496815): remove dirty users (8B)."""
    return struct.pack("<ii", 4, scope)


def build_6017_remove(name: str, scope: int = 0) -> bytes:
    """op=3 (Lobby sub_B0BE80 L847941 / Room sub_813C60 L497856): remove named user (23B)."""
    return struct.pack("<ii", 3, scope) + cstr(name, 15)


def build_6017_add_user(
    name: str,
    uid_or_team: int = 0,
    items: Sequence[int] = (),
    char_type: int = 1,
    face: int = 2,
    height: int = 180,
    level: int = 1,
    position: int = 0,
    chief: int = 0,
    ready: int = 0,
    slot: int = 0,
    club_logo: int = -1,
    pos_xy: tuple[int, int] = (0, 0),
) -> bytes:
    """op=1 full user record (150 + 4*len(items) bytes).

    Identical wire layout in Lobby (sub_B0BE80, 0x00B0BE80, L847941) and Room
    (sub_813C60, 0x00813C60, L496815, reads at L497075..497201):
      @0  i32 op=1
      @4  i32 uid (Lobby) / team 0|1 (Room m[4]; sub_834A00 counts team members)
      @8  char[15] name
      @23 i32 iChief   (m[184]; 1 = room master, sub_834880 L510840)
      @27 i32 ready    (m[176]; 1 = Ready sprite in sub_829260 L507213)
      @31 u16, @33 u16, @35 u8, @36 u8
      @37 i32 m[171], @41 i32 m[244], @45 i32 level (m[173]), @49 i32 position (m[172]: 0=C,1=F,2=G)
      @53 i32 char_type (m[6]; MUST be 1..5 or sub_57B400 derefs NULL)
      @57 i32 face (m[7]), @61 i32 height_cm (m[8]; non-zero, e.g. 180)
      @65 i32 item_cnt (n), @69 n x i32 item_id
      @69+4n  4 x i32 m[226..229]
      @85+4n  char[17] m[238]
      @102+4n 6 x i32 m[232..237] (missions)
      @126+4n i32 iClubLogo (m[12]; <= 0 takes safe sub_90CC30 branch)
      @130+4n i32 iSlotNum  (m[174]; Room slot 0..2 left team, 5..7 right team)
      @134+4n i32 m[230], @138+4n i32 m[231] (lobby x/z)
      @142+4n i32 m[248] (<= 0 skips sub_8F5E60 bonus-item lookup), @146+4n i32 m[249]
    """
    if not (1 <= char_type <= 5):
        raise ValueError("char_type must be 1..5")
    p = bytearray(150 + 4 * len(items))
    struct.pack_into("<ii", p, 0, 1, uid_or_team)
    p[8:23] = cstr(name, 15)
    struct.pack_into("<iiHHBB", p, 23, chief, 1 if ready else 0, 0, 0, 0, 0)
    struct.pack_into("<iiiiiii", p, 37, 0, 0, level, position, char_type, face, height or 180)
    struct.pack_into("<i", p, 65, len(items))
    off = 69
    for item_id in items:
        struct.pack_into("<I", p, off, item_id & 0xFFFFFFFF)
        off += 4
    struct.pack_into("<i", p, off + 57, club_logo)
    struct.pack_into("<i", p, off + 61, slot)
    struct.pack_into("<ii", p, off + 65, pos_xy[0], pos_xy[1])
    struct.pack_into("<ii", p, off + 73, 0, 0)
    assert off + 81 == len(p)
    return bytes(p)


def build_6017_update_room_user(
    name: str,
    team: int = 0,
    chief: int = 0,
    ready: int = 0,
    slot: int = 0,
    club_logo: int = -1,
) -> bytes:
    """Room-only op=2 lightweight update (sub_813C60, 0x00813C60, case 2 at L497663): 43B.

    {i32 2 @0, i32 team @4, char[15] name @8, i32 iChief @23, i32 ready @27,
     u16 @31, u16 @33, i32 iClubLogo @35, i32 iSlotNum @39}.
    Only parsed past @23 if the named user already exists in the room map.
    """
    return (
        struct.pack("<ii", 2, team)
        + cstr(name, 15)
        + struct.pack("<iiHHii", chief, 1 if ready else 0, 0, 0, club_logo, slot)
    )


# ---------------------------------------------------------------------------
# Room list / create / join / settings / team / ready / start / leave
# ---------------------------------------------------------------------------


def build_8002_begin(v48: int = 0, list_mode: int = 1, page: int = 0) -> bytes:
    """Lobby room-list reset, S->C 8002 subcmd 0 (sub_719430, 0x00719430, L388883; case 0 at L388942).

    20B {i32 0, i32 v48 @4, i32 list_mode(v50) @8, i32 page @12, i32 pad @16}.
    - @4 v48 is only used in observer mode (mgr+5708 == 1 && v48 > -1).
    - @8 list_mode(v50): 1/2/3 set this+648 = 6/7/8; 0 sets this+648 = 5.
    - When this+648 != 6, @12 is read into this+580 (page); min required size is 16B
      (L389000..389007). We send 20B (4B trailing pad is never read).
    - IMPORTANT (sub_7178C0, 0x007178C0, L388270, L388357): in page mode (this+648 == 5)
      the UI row index is `room_no - 10 * page` and only 0..9 is rendered! In cursor
      mode (list_mode=1 -> this+648=6, this+652!=2) the row index is the list order
      v33 (0..9), so arbitrary server room numbers render correctly. Default list_mode=1.
    """
    return struct.pack("<iiiii", 0, v48, list_mode, page, 0)


def build_8002_upsert(room: RoomSummary, subcmd: int = 1) -> bytes:
    """S->C 8002 subcmd 1 (add) or 2 (update): 101B (sub_719430, case 1/2 at L389009)."""
    if subcmd not in (1, 2):
        raise ValueError("subcmd must be 1 or 2")
    body = struct.pack("<i", subcmd) + room.pack_body()
    assert len(body) == 101
    return body


def build_8002_remove(room_no: int) -> bytes:
    """S->C 8002 subcmd 3: 8B {i32 3, i32 room_no} (sub_719430, L389148)."""
    return struct.pack("<ii", 3, room_no)


def build_8002_end() -> bytes:
    """S->C 8002 subcmd 4: 4B {i32 4} — refresh list UI (sub_719430, L389188)."""
    return struct.pack("<i", 4)


def build_8006(req_type: int = 1, res: int = 0, extra: int = 0, room_kind: int = 0) -> bytes:
    """Create/join room result (sub_708AE0, 0x00708AE0, L382170): 13B.

    {i32 req_type @0 (1=create, 0=join), i32 res @4, i32 extra @8, u8 room_kind @12}.
    res == 0: writes mgr+4828 = room_kind (0 = normal match), switches to win 3 (Room),
    sets room+1228 = 1 via sub_805F10, and plays the "RoomIn" UI sound when req_type == 1.
    Errors: -2 MATCH_028, -5 MATCH_037, -6 MATCH_053, -7 OBSERVE_004, -31 sub_603800 text;
    join(-1) shows MATCH_052 ("房間不存在").
    """
    return struct.pack("<iiiB", req_type, res, extra, room_kind & 0xFF)


def build_8024(
    room_no: int,
    title: str,
    password: str = "",
    max_players: int = 6,
    map_id: int = 1,
    flag58: int = 0,
    room_kind: int = 0,
    field1960: int = 0,
    flag92: int = 0,
) -> bytes:
    """Full room info reply to C->S 8023{0} / 6018{0} (sub_8132F0, 0x008132F0, L496632): **105B**.

    Cursor verified line-by-line (L496665..496775) AND by objdump 0x813351..0x81339d:
      @0   i32 room_no       -> Value -> text_roomid
      @4   i32 field1960     -> room+1960 (0x7A8; MUST be present — title starts at @8!)
      @8   char[33] title    -> textinput_roomtitle / room+1718
      @41  char[17] password -> room+1269 (non-empty sets room+232 = 1)
      @58  i32 flag          -> room+212 (mentor/limit gate -> mgr+7240)
      @62  5 x (u16 map_id, u16) = 20B map-option thumbnails (0..8, 10..17, 20/21, 30/31)
      @82  4B skipped        (Src += 4 at L496751)
      @86  i32 max_players   -> mgr+4752 (2=1v1, 4=2v2, 6=3v3; sub_82BA60 L507531)
      @90  u16 room_kind     -> LOBYTE written to mgr+4828 (0 = normal match)
      @92  u8 flag           -> room+224
      @93  i32               -> room+228
      @97  i32 v25 (unused), @101 i32 v15 (unused)
    Total: 4+4+33+17+4+20+4+4+2+1+4+4+4 = 105 bytes.
    """
    p = bytearray(105)
    struct.pack_into("<ii", p, 0, room_no, field1960)
    p[8:41] = cstr(title, 33)
    p[41:58] = cstr(password, 17)
    struct.pack_into("<i", p, 58, flag58)
    for i in range(5):
        struct.pack_into("<HH", p, 62 + 4 * i, map_id & 0xFFFF, 0)
    struct.pack_into("<iHBi", p, 86, max_players, room_kind & 0xFFFF, flag92 & 0xFF, 0)
    return bytes(p)


def build_6021(res: int = 0) -> bytes:
    """Team-change / practice-mode ack (sub_80E3B0, 0x0080E3B0, L494562): 4B {i32 res}."""
    return struct.pack("<i", res)


def build_6033(max_players: int = 6, sub_mode: int = 0, flag: int = 0) -> bytes:
    """Room match-mode / max-player update (sub_819BF0, 0x00819BF0, L499329): 24B.

    {i32 1, i32 0, i32 unused, i32 max_players -> mgr+4752, i32 sub_mode -> mgr+4768, i32 flag}.
    When mgr+4828 != 6: flag==0 -> sub_5A79D0(mgr,0) then refreshes UI (sub_82BA60/sub_829260).
    flag!=0 only falls through to UI refresh when room+1296==6 (->sub_5A79D0(1)) or
    (flag==1 and room+1296==10 -> sub_5A79D0(2)); otherwise it returns WITHOUT refreshing UI.
    """
    return struct.pack("<6i", 1, 0, 0, max_players, sub_mode, flag)


def build_6011_stub() -> bytes:
    """Safe no-op reply to C->S 6012{0} (sub_70D5E0, 0x0070D5E0, L384308): 4B {i32 0}.

    @0 == 1 triggers the full ~600-line character/inventory/skill/points sync (NOT yet
    implemented — see docs/08). Any other value returns immediately without reading @4.
    """
    return struct.pack("<i", 0)


def build_6168_no_mentor() -> bytes:
    """Empty mentor-info reply to C->S 6167 (sub_7209B0, 0x007209B0, L391697): 4B {i32 -1}.

    -1 sets mgr+5715 = 0 and mgr+5764 = 0 without reading any further bytes.
    """
    return struct.pack("<i", -1)


def build_6041(map_id: int = 1) -> bytes:
    """Map selection broadcast, S->C 6039/6041 (sub_81BAC0, 0x0081BAC0, L500326): 4B.

    map_id != 0 updates text_map, the Stage%02d preview texture (sub_5EB090, L256578)
    and mgr+4756 = map_id (consumed by sub_818590 StartGame at L499112).
    """
    return struct.pack("<i", map_id)


def build_6025(res: int = 0) -> bytes:
    """StartGame result (sub_818590, 0x00818590, L498727): 4B {i32 res}.

    res == 0 pops Room and pushes CLogicLayer_GamePlayGround (writes start.log
    "S2C_STARTGAME_REQ\\t6025\\tProcess_StartGame\\tLogicLayer Start", L499082).
    """
    return struct.pack("<i", res)


def build_8008(res: int = 0) -> bytes:
    """Leave-room / room-closed result, S->C 4002/8008 (sub_81AE40, 0x0081AE40, L500003): 4B.

    {i32 res}: 0 pops Room back to Lobby; 1 shows T_MSG_MATCH_060 (idle room closed).
    """
    return struct.pack("<i", res)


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
