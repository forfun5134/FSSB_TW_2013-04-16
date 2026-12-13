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
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Iterator, Mapping, Sequence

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
    "ENCODING",
    "MAX_CURRENCY_I32",
    "validate_currency_i32",
    "normalize_currency_i32",
    "DEFAULT_CHAR_NAME",
    "DEFAULT_GENERIC_CHAR_NAME",
    "CHAR_TYPE_IDS",
    "CHAR_POSITION_IDS",
    "MIN_CHAR_HEIGHT_CM",
    "MAX_CHAR_HEIGHT_CM",
    "DEFAULT_CHAR_TYPE",
    "DEFAULT_CHAR_POSITION",
    "DEFAULT_CHAR_HEIGHT_CM",
    "DEFAULT_ROOM_TITLE",
    "SYSTEM_SPEAKER_NAME",
    "DEFAULT_BAN_REASON",
    "ROOM_TITLE_TEMPLATE",
    "CLI_CREATE_CHAR_TEMPLATE",
    "AUTO_NAME_FALLBACK_TEMPLATE",
    "MAX_CHAR_NAME_BYTES",
    "MAX_CHARACTER_SLOTS",
    "MAX_ROOM_NO",
    "CHAR_NAME_SUFFIX_START",
    "CHAR_NAME_SUFFIX_STOP",
    "ROOM_MAP_PREVIEW_COUNT",
    "ROOM_MAP_NONE_U16",
    "validate_room_preview_map_id",
    "pack_room_map_thumbnails",
    "iter_unique_char_name_suffixes",
    "truncate_cp950_bytes",
    "truncate_cp950_text",
    "validate_account_name",
    "validate_char_name",
    "cstr",
    "read_cstr",
    "ChannelLoad",
    "ChannelInfo",
    "CharSummary",
    "LoginRequest",
    "WebLoginRequest",
    "RoomSummary",
    "build_1004_error",
    "build_1004_login",
    "build_1004_channel",
    "build_1004_lobby",
    "build_1024",
    "build_1032",
    "build_15402",
    "build_4006",
    "build_40000",
    "build_5002",
    "build_6007_channels",
    "build_6009",
    "build_6011",
    "build_6011_stub",
    "default_items",
    "filter_known_items",
    "build_6013",
    "build_6017_mark_dirty",
    "build_6017_sweep",
    "build_6017_remove",
    "build_6017_add_user",
    "build_6017_update_room_user",
    "build_6017_update_lobby_user",
    "build_6039_not_found",
    "build_6039_user_info",
    "parse_6038_query",
    "parse_4003_room_invite",
    "build_6021",
    "build_6025",
    "build_6033",
    "build_6041",
    "build_6082",
    "build_6100",
    "build_6174",
    "build_6176",
    "build_6122",
    "build_6135",
    "build_6214",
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
    "parse_15001_request",
    "parse_32101",
    "parse_32103",
    "parse_32107",
    "parse_32109",
    "parse_32113",
    "parse_32115",
    "parse_32118",
    "parse_5001",
    "parse_5001_with_layout",
    "NET_TYPE_ENET",
    "DEFAULT_P2P_BW_KBPS",
    "MAX_P2P_BW_KBPS",
    "MAX_P2P_PEERS",
    "P2PPeerEndpoint",
    "StunReport",
    "PeerProbeResult",
    "build_32100",
    "build_32102",
    "build_32106",
    "build_32108",
    "build_32110",
    "build_32112",
    "build_32114",
    "compose_p2p",
    "decompose_p2p",
]

# sub_5F5330 (0x005F5330, L261502): payload[188:204] == "A187FC0631150D53"
CLIENT_VERSION = b"A187FC0631150D53"
ENCODING = "cp950"
# BP/SP are emitted in signed-i32 fields (6011, 6039 and 6077).
MAX_CURRENCY_I32 = (1 << 31) - 1


def validate_currency_i32(value: object, *, name: str = "currency") -> int:
    """Require a non-negative signed-i32 BP/SP value suitable for persistence and wire output."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if not 0 <= value <= MAX_CURRENCY_I32:
        raise ValueError(f"{name} must be in 0..{MAX_CURRENCY_I32} (got {value})")
    return value


def normalize_currency_i32(value: object, *, name: str = "currency") -> int:
    """Normalize legacy negative balances to zero and reject values that cannot fit on wire."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value > MAX_CURRENCY_I32:
        raise ValueError(f"{name} must not exceed signed-i32 maximum {MAX_CURRENCY_I32}")
    return max(0, value)


# H-25: shared defaults/templates for wire-visible names and generated character names.
DEFAULT_CHAR_NAME = "TestPlayer"
DEFAULT_GENERIC_CHAR_NAME = "Player"
# H-03: client-compatible character fields; the auto-created starter defaults are private
# server policy, not proven official values. Bounds follow the normal Win8/Win9 create path.
CHAR_TYPE_IDS: tuple[int, ...] = (1, 2, 3, 4, 5)
CHAR_POSITION_IDS: tuple[int, ...] = (0, 1, 2)
MIN_CHAR_HEIGHT_CM = 160
MAX_CHAR_HEIGHT_CM = 200
DEFAULT_CHAR_TYPE = 1
DEFAULT_CHAR_POSITION = 0
DEFAULT_CHAR_HEIGHT_CM = 180
DEFAULT_ROOM_TITLE = "Room"
SYSTEM_SPEAKER_NAME = "System"
DEFAULT_BAN_REASON = "帳號已停權，請聯繫管理員。"
ROOM_TITLE_TEMPLATE = "{name}'s Room"
CLI_CREATE_CHAR_TEMPLATE = "Player_{uid}"
AUTO_NAME_FALLBACK_TEMPLATE = "Plr{uid}"
MAX_CHAR_NAME_BYTES = 14  # char[15] includes its NUL terminator
MAX_CHARACTER_SLOTS = 3  # Channel client exposes at most three character slots
MAX_ROOM_NO = 0x7FFFFFFF  # room IDs are serialized as signed little-endian i32
CHAR_NAME_SUFFIX_START = 2
CHAR_NAME_SUFFIX_STOP = 1000  # exclusive: generated suffixes 2..999
ROOM_MAP_PREVIEW_COUNT = 5
ROOM_MAP_NONE_U16 = 0xFFFF

# Reserved names (case-insensitive): block spoofing system messages ("System" sender in
# 5002) and colliding with internal account naming conventions (guest*).
RESERVED_ACCOUNT_PREFIXES: tuple[str, ...] = ("guest",)
RESERVED_CHAR_NAMES: frozenset[str] = frozenset({SYSTEM_SPEAKER_NAME.casefold(), "unknown"})
# Characters that break slash-command parsing (/kick, /find, whisper) or are control chars.
_FORBIDDEN_NAME_CHARS: frozenset[str] = frozenset('/\\:*?"<>|')


def truncate_cp950_bytes(raw: bytes, max_bytes: int) -> bytes:
    """Truncate encoded CP950 bytes to <= max_bytes without leaving a dangling Big5 lead byte.

    Works on raw bytes (unlike str.encode) so build_5002's 999B cap (F-21) and cstr() share
    the exact same DBCS boundary rule: a trailing 0x81..0xFE without its trail byte is dropped.
    """
    if max_bytes <= 0:
        return b""
    out = raw[:max_bytes]
    while out:
        try:
            out.decode(ENCODING, errors="strict")
            break
        except UnicodeDecodeError as exc:
            if exc.reason == "unexpected end of data" or exc.end == len(out):
                out = out[:-1]
            else:
                # Invalid trail byte earlier in the sequence: keep as-is (caller may be
                # sanitizing foreign bytes); never loop indefinitely.
                break
    return out


def truncate_cp950_text(text: str, max_bytes: int = MAX_CHAR_NAME_BYTES) -> str:
    """Truncate text at a complete CP950 boundary for fixed-width character-name fields (H-25)."""
    raw = text.encode(ENCODING, errors="replace")
    return truncate_cp950_bytes(raw, max_bytes).decode(ENCODING)


def iter_unique_char_name_suffixes(base: str) -> Iterator[str]:
    """Yield collision candidates using the shared CP950-safe 2..999 suffix policy (H-25)."""
    base_raw = base.encode(ENCODING, errors="replace")
    for number in range(CHAR_NAME_SUFFIX_START, CHAR_NAME_SUFFIX_STOP):
        suffix = str(number)
        prefix = truncate_cp950_bytes(base_raw, MAX_CHAR_NAME_BYTES - len(suffix)).decode(ENCODING)
        yield f"{prefix}{suffix}"


def validate_room_preview_map_id(map_id: int) -> int:
    """Require an integer non-negative signed-i16 preview ID (no bool/string/float coercion)."""
    if isinstance(map_id, bool) or not isinstance(map_id, int):
        raise ValueError(f"room map_id must be an integer (got {type(map_id).__name__})")
    if not 0 <= map_id <= 0x7FFF:
        raise ValueError(
            f"room map_id must fit a non-negative i16 preview (0..0x7FFF); "
            f"negative IDs, including the 0x{ROOM_MAP_NONE_U16:04X} unset sentinel, hide the row"
        )
    return map_id


def pack_room_map_thumbnails(map_id: int) -> bytes:
    """Pack the known active map into five legacy preview slots; do not fabricate a map pool."""
    value = validate_room_preview_map_id(map_id)
    pair = struct.pack("<hH", value, 0)
    return pair * ROOM_MAP_PREVIEW_COUNT


def cstr(value: bytes | str, size: int) -> bytes:
    """Encode as CP950, truncate to size-1 bytes without splitting a DBCS pair, NUL-pad to size."""
    if size <= 0:
        return b""
    raw = value.encode(ENCODING, errors="replace") if isinstance(value, str) else bytes(value)
    raw = truncate_cp950_bytes(raw.split(b"\x00", 1)[0], size - 1)
    return raw.ljust(size, b"\x00")


def read_cstr(buf: bytes) -> str:
    return buf.split(b"\x00", 1)[0].decode(ENCODING, errors="replace")


def _name_problem(name: str, *, max_bytes: int) -> str | None:
    if not isinstance(name, str):
        return "name must be text"
    if not name or name != name.strip():
        return "name must be non-empty and have no leading/trailing whitespace"
    if any(
        ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() or c in _FORBIDDEN_NAME_CHARS for c in name
    ):
        return "name contains whitespace, control, or reserved punctuation characters"
    raw = name.encode(ENCODING, errors="replace")
    if b"?" in raw:
        return "name contains characters not representable in CP950"
    if len(raw) > max_bytes:
        return f"name exceeds {max_bytes} CP950 bytes"
    return None


def validate_account_name(name: str) -> str | None:
    """Return an error reason if `name` is invalid/reserved for a NEW account, else None (F-29).

    Existing accounts are NOT re-validated on login (never lock out pre-existing DB rows).
    Wire field: 1003/1023 @0 char[41] -> 1..40 CP950 bytes.
    """
    prob = _name_problem(name, max_bytes=40)
    if prob is not None:
        return prob
    low = name.casefold()
    if low in RESERVED_CHAR_NAMES or any(low.startswith(p) for p in RESERVED_ACCOUNT_PREFIXES):
        return "account name uses a reserved prefix/name (guest*/System)"
    return None


def validate_char_name(name: str) -> str | None:
    """Return an error reason if `name` is invalid/reserved for a NEW character, else None (F-29).

    Real client create-char button_character_top_create (sub_663280 L311537) requires
    4..14 CP950 bytes (wire char[15]); 'System'/'Unknown' are reserved against chat spoofing.
    """
    prob = _name_problem(name, max_bytes=MAX_CHAR_NAME_BYTES)
    if prob is not None:
        return prob
    if len(name.encode(ENCODING)) < 4:
        return "character name must be at least 4 CP950 bytes"
    if name.casefold() in RESERVED_CHAR_NAMES:
        return "character name is reserved"
    from .catalog import load_catalog

    if load_catalog(ROOT).is_cursed(name):
        return "character name contains a forbidden word (curse.txt)"
    return None


def char_name_error_code(name: str) -> int:
    """8037{2, rc} create-char name check code (sub_65DC40 / sub_663280 L311537).

    1 = OK (enables create button); -1 duplicate (checked by server), -3 length,
    -4 forbidden word (curse.txt), -5/-7 illegal chars, -6 requires Lv16.
    """
    raw = name.encode(ENCODING, errors="replace")
    if b"?" in raw or any(
        ord(c) < 0x20 or ord(c) == 0x7F or c in _FORBIDDEN_NAME_CHARS for c in name
    ):
        return -5
    if name != name.strip() or any(c.isspace() for c in name):
        return -7
    if len(raw) < 4 or len(raw) > MAX_CHAR_NAME_BYTES:
        return -3
    if name.casefold() in RESERVED_CHAR_NAMES:
        return -4
    from .catalog import load_catalog

    if load_catalog(ROOT).is_cursed(name):
        return -4
    return 1


# Shared caps/defaults (H-11 / H-12 / H-20): single source for ChannelInfo, CharSummary,
# build_6011, GM op=1, match settlement and channel-table validation.
# Level L -> L+1 requires 600 + 180 * (L - 1) EXP (~180s match = ~80..120 EXP, MVP bonus).
EXP_BASE_TO_LEVEL = 600
EXP_STEP_PER_LEVEL = 180
MAX_CHAR_LEVEL = 45
DEFAULT_NEW_CHAR_BP = 5000
DEFAULT_NEW_CHAR_SP = 0
MAX_CHANNEL_COUNT = 10  # build_1004_login @35 load array & 6007 list share this limit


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
    max_level: int = MAX_CHAR_LEVEL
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


# Starter outfits verified against ALL 811 .pak archives in this repo (M-03 / D-02):
# every <mesh>/<texture> referenced for the supported <character type> exists on disk,
# every ItemCode is registered in item_text.pak/itemshop.txt (client sub_557630 map), and
# i<ItemCode>.bml is present in item.pak. The old 2005 Korean basics (100401/310001/400001/
# 510101) and legacy faces c1..c8.bml reference m_*/f_* meshes stripped from this 2013 TW
# build; only c0.bml (face=0, res_char_fix\c0_*) has complete assets for all 5 char_types.
DEFAULT_ITEMS_MALE: tuple[int, ...] = (
    2111221,  # ch 1  (0x1): 簡型風髮       (types 1..5)
    2313381,  # ch 4  (0x4): 動感運動上衣   (types 1..3)
    2411061,  # ch 8  (0x8): 襯衫牛仔褲     (types 1..3)
    2510731,  # ch 16 (0x10): 運動鞋        (types 1..5)
)
DEFAULT_ITEMS_FEMALE: tuple[int, ...] = (
    2112881,  # ch 1  (0x1): 街頭風髮型     (types 4..5)
    2313461,  # ch 4  (0x4): 二緞式上裝     (types 1..5)
    426001,  # ch 8  (0x8): 迷你裙加長襪   (types 4..5)
    2510731,  # ch 16 (0x10): 運動鞋        (types 1..5)
)

# sub_8F6090 (0x008F6090, L598448): 30 legacy effect IDs exempt from the ItemShop lookup.
_SPECIAL_EFFECT_ITEMS: frozenset[int] = frozenset(
    {
        52110001,
        52110002,
        52110011,
        52110012,
        52110021,
        52110022,
        52110031,
        52110032,
        52110041,
        52110042,
        52110051,
        52110052,
        52110061,
        52110062,
        52110071,
        52110072,
        52110081,
        52110082,
        52110091,
        52110092,
        52110101,
        52110102,
        52110221,
        52110222,
        52110231,
        52110232,
        52110241,
        52110242,
        52110251,
        52110252,
    }
)


SPECIAL_EFFECT_ITEMS = _SPECIAL_EFFECT_ITEMS


def default_items(char_type: int) -> tuple[int, ...]:
    """Asset-complete 4-slot starter outfit (hair/top/bottom/shoes) for char_type 1..5."""
    base = DEFAULT_ITEMS_FEMALE if char_type in (4, 5) else DEFAULT_ITEMS_MALE
    from .catalog import filter_items_for_char

    return filter_items_for_char(base, char_type, special_effects=_SPECIAL_EFFECT_ITEMS)


@lru_cache(maxsize=1)
def known_item_ids() -> frozenset[int]:
    """All ItemCodes passing the triple asset filter (catalog) + sub_8F6090 effect IDs."""
    from .catalog import load_catalog

    return frozenset(load_catalog(ROOT).items) | _SPECIAL_EFFECT_ITEMS


def filter_known_items(items: Sequence[int], char_type: int | None = None) -> tuple[int, ...]:
    """Drop unknown/asset-incomplete/duplicate-channel ItemCodes before 6011/6017/6100."""
    from .catalog import filter_items_for_char

    return filter_items_for_char(items, char_type, special_effects=_SPECIAL_EFFECT_ITEMS)


# Server-side EXP curve (official level table lived in the game-server DB, not the client);
# EXP_BASE_TO_LEVEL / EXP_STEP_PER_LEVEL / MAX_CHAR_LEVEL / DEFAULT_NEW_CHAR_BP live above
# ChannelInfo so every consumer shares the same constants (H-11 / H-12).
MAX_OWNED_SKILLS = 200


def exp_for_next_level(level: int) -> int:
    lv = max(1, min(MAX_CHAR_LEVEL, int(level)))
    return EXP_BASE_TO_LEVEL + EXP_STEP_PER_LEVEL * (lv - 1)


@dataclass(frozen=True)
class OwnedItem:
    """Persistent inventory entry (M-11 / F-22): unique per-character item instance UID."""

    item_code: int
    item_uid: int
    equipped: bool = False
    period_sec: int = 0  # 0 = permanent; >0 = remaining seconds / rental period
    created_at: int = 0
    locked: bool = False  # one-way MyItemShop lock; old v2 JSON rows default to unlocked


@dataclass(frozen=True)
class CharSummary:
    """Server-side character record feeding S->C 6100 (sub_61E880, L280439), 6017 and 6011.

    char_type MUST be in 1..5: sub_57B400 (0x0057B400) indexes a 5-entry table and
    dereferences NULL for 0 or >5 when spawning the 3D avatar.
    face defaults to 0 (c0.bml): the only base face with complete meshes/textures for all
    5 char_types in this repo's .pak set (sub_90CC30 loads customize\\item\\c<face>.bml).
    items=None selects the asset-complete starter outfit for char_type; pass () for none.
    When owned_items is supplied, `items` is always derived from its equipped entries so
    `replace(ch, owned_items=...)` never leaves `ch.items` stale.
    """

    char_id: int = 1
    name: str = DEFAULT_GENERIC_CHAR_NAME
    level: int = 1
    char_type: int = DEFAULT_CHAR_TYPE
    face: int = 0
    height: int = DEFAULT_CHAR_HEIGHT_CM  # cm; scaled by /100.0 in sub_813C60 (L497458)
    position: int = DEFAULT_CHAR_POSITION  # 0=C, 1=F, 2=G (m[172])
    items: tuple[int, ...] | None = None
    bp: int = DEFAULT_NEW_CHAR_BP
    sp: int = 0
    exp: int = 0
    wins: int = 0
    losses: int = 0
    season_wins: int = 0
    season_losses: int = 0
    season: int = 1
    points: int = 0  # season ladder points (6222 @0 / 6221)
    play_time_sec: int = 0
    skin: int = 0
    extra_slots: int = 0  # 6116 @0 slot_cnt = min(20, 5 + extra_slots) per row
    owned_items: tuple[OwnedItem, ...] | None = None
    learned_skills: tuple[tuple[int, int], ...] = ()  # (type, id)
    equipped_skills: tuple[tuple[int, int, int], ...] = ()  # (type, id, slot 0..4+extra)
    stat_totals: tuple[int, ...] = ()  # 14 x i32 career totals (7072 order)
    stats22: tuple[int, ...] = ()  # optional 22 x i32 win/loss pairs (6039)

    def __post_init__(self) -> None:
        # Normalize so 6100/6009/6017 (all char[15]) carry the exact same name;
        # client looks up the local avatar via strcmp(entry_name, mgr+4057).
        object.__setattr__(self, "name", read_cstr(cstr(self.name, 15)))
        if (
            isinstance(self.char_type, bool)
            or not isinstance(self.char_type, int)
            or self.char_type not in CHAR_TYPE_IDS
        ):
            raise ValueError("char_type must be one of 1..5 (sub_57B400 NULL-deref otherwise)")
        object.__setattr__(self, "level", max(1, min(MAX_CHAR_LEVEL, int(self.level))))
        object.__setattr__(self, "bp", max(0, int(self.bp)))
        object.__setattr__(self, "sp", max(0, int(self.sp)))
        if self.owned_items is not None:
            owned = tuple(self.owned_items)
            object.__setattr__(self, "owned_items", owned)
            raw_items = [o.item_code for o in owned if o.equipped]
        elif self.items is None:
            raw_items = list(default_items(self.char_type))
            object.__setattr__(
                self,
                "owned_items",
                tuple(OwnedItem(code, idx + 1, True) for idx, code in enumerate(raw_items)),
            )
        else:
            raw_items = list(self.items)
            object.__setattr__(
                self,
                "owned_items",
                tuple(OwnedItem(code, idx + 1, True) for idx, code in enumerate(raw_items)),
            )
        object.__setattr__(self, "items", filter_known_items(raw_items, self.char_type))
        object.__setattr__(
            self,
            "learned_skills",
            tuple((int(t), int(i)) for t, i in self.learned_skills),
        )
        object.__setattr__(
            self,
            "equipped_skills",
            tuple((int(t), int(i), int(s)) for t, i, s in self.equipped_skills),
        )
        if self.stat_totals:
            object.__setattr__(
                self,
                "stat_totals",
                tuple(max(0, int(x)) for x in (tuple(self.stat_totals) + (0,) * 14)[:14]),
            )

    @property
    def games_played(self) -> int:
        return max(0, self.wins) + max(0, self.losses)

    @property
    def slot_count(self) -> int:
        return min(20, 5 + max(0, self.extra_slots))

    def equipped_item(self, channel: int) -> int:
        from .catalog import channel_of

        for code in self.items or ():
            if channel_of(code) == channel:
                return code
        return 0


@dataclass(frozen=True)
class RoomSummary:
    """97-byte room entry appended after S->C 8002 subcmd 1/2 (sub_719430, 0x00719430, L388883).

    Wire body (101B total including i32 subcmd @0):
      @4  i32 room_no                  -> Value[0]  (text column this+248)
      @8  i32 mode                     -> Value[1]
      @12 char[33] title               -> Value[2..] (text column this+252)
      @45 char[17] password            -> Value[10]+1 (non-empty -> lock icon, sub_7178C0 L388417)
      @62 i32                          -> Value[22] (not read by sub_7178C0 normal list)
      @66 5 x (i16 map_id, u16 second field) = 20B -> map thumbnails; the client checks the
                                          first fields as signed i16 for list-row visibility.
                                          Known sprite IDs: 0..8, 10..17, 20/21, 30/31.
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
    title: str = DEFAULT_ROOM_TITLE
    mode: int = 0
    password: str = ""
    max_players: int = 6
    cur_players: int = 1
    map_id: int = 1
    playing: bool = False
    show_map_thumbnails: bool = True

    def pack_body(self) -> bytes:
        state = 1 if self.playing else 0
        maps = pack_room_map_thumbnails(self.map_id)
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
    """C->S 1003 (246B) / 1023 (230B) — layout verified from sub_7117B0 (L386118..386155)
    and sub_5F5330 (L261527..261561). Both share the exact same first 205 bytes:

      @0   char[41] account        <- mgr+1416
      @41  u32                     <- mgr+3860
      @45  char[21] sub_field      <- mgr+3864
      @66  u32                     <- mgr+4052
      @70  char[15] char_name      <- mgr+4057 (currently selected character's name!)
      @85  char[33] password       <- mgr+1457 (mgr+1416 + 41)
      @118 char[33] sub_field2     <- mgr+3613 (mgr+1416 + 2197)
      @151 char[37] ticket37       <- mgr+1527 (echoes S->C 1004's trailing 37B ticket!)
      @188 char[17] version        <- "A187FC0631150D53"
      [1003 only] @205 char[16] local_ip, @221 u32 <- u8(mgr+5600)
      [1003] @225 / [1023] @209 char[21] session_token <- mgr+5602 via sub_5A7E70
             (echoes S->C 1004 @4..24! NOT the account name unless the server put it there.)
    """

    pid: int
    version_ok: bool
    version_raw: bytes
    account_input: str
    sub_field: str
    login_param: int
    char_name: str
    password: str
    ticket37: bytes
    local_ip: str | None
    session_token: str
    raw_len: int

    # Backward-compatible aliases for older callers.
    @property
    def password_field(self) -> str:
        return self.sub_field

    @property
    def server_addr(self) -> str:
        return self.char_name

    @property
    def ticket(self) -> bytes:
        return self.ticket37

    @property
    def account_tail(self) -> str:
        return self.session_token


@dataclass(frozen=True)
class WebLoginRequest:
    """C->S 15001 fixed 197B layout from sub_728EC0 (L395637).

    `sub_728BA0` copies the login UI's password buffer into `mgr+1457`, and
    `sub_728EC0` copies that 33B field to payload @127. The account is @86.
    """

    version_raw: bytes
    version_ok: bool
    account_input: str
    password: str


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
    session_token: bytes | str,
    uid: int,
    acct_type: int = 0,
    flag1: int = 0,
    flag2: int = 0,
    channels: Sequence[ChannelLoad] = (),
    ticket: bytes | None = None,
    gm: int = 0,
) -> bytes:
    """Login-layer success (sub_72AF20, 0x0072AF20, L396590..396621): length = 77 + 8*cnt.

    Layout:
      @0   i32 0
      @4   char[21] session_token -> sub_5A7EA0(mgr, Source) -> mgr+5602 (echoed back in
           C->S 1003 @225 / 1023 @209 via sub_5A7E70). Max 20 non-NUL bytes!
      @25  u32 uid -> sub_B25CB0
      @29  u32 acct_type (< 4, sub_5B86A0)
      @33  u8 flag1 (stored to mgr+3857 only if 1..99)
      @34  u8 flag2 (stored to mgr+3858 only if 1..2)
      @35  i32 channel_cnt (<= 10), then cnt x {u32 index, u32 percent} (sub_5A3000)
      @39+8*cnt char[37] ticket -> mgr+1527 (echoed back in C->S 1003/1023 @151..187!)
      @76+8*cnt u8 gm (== 1 -> sub_603800().SetOwningNode(1))
    """
    if not (0 <= acct_type < 4):
        raise ValueError("acct_type must be 0..3")
    if len(channels) > 10:
        raise ValueError("at most 10 channel load entries")
    tk = cstr(ticket if ticket is not None else os.urandom(18).hex().upper(), 37)
    out = bytearray(struct.pack("<i", 0))
    out += cstr(session_token, 21)
    out += struct.pack(
        "<IIBBI", uid & 0xFFFFFFFF, acct_type, flag1 & 0xFF, flag2 & 0xFF, len(channels)
    )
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


def build_6135(
    char_count: int, can_create: int = 1, account_level: int = 1, flags: int = 0
) -> bytes:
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
    - @4 `slot` MUST echo the C->S 6099 request value verbatim (-1 on first request):
      sub_61E880 L280482..280488 computes `v19 = wire_slot + 1` as the 0-based slot key, and
      L280556 sends `next_slot - 1` on the next iteration (so req -1/0/1 -> chars[0/1/2]).
    - empty slot (char is None or state1 > 1): 16B {0, req_slot, state0, state1(default 2)}
    - occupied (state1 <= 1): (83 + 4*n)B:
        @0 res=0, @4 req_slot, @8 state0, @12 state1(0 or 1),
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
    items = filter_known_items(char.items or (), char.char_type)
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
      - res in (-4,-5)  -> 39B + 32-bit `%d` argument @39 = 43B; Channel/VSLobby client
                          maps -4 to T_TOUR_ENTER_ERROR_01 and -5 to _02.
      - res in (-41,-42)-> 39B + char[201] custom popup message = 240B (Channel reader;
                          VSLobby reader has the -41 custom-message branch).
      - other errors    -> 39B
    """
    hdr = (
        struct.pack("<i", res) + cstr(tag, 15) + cstr(ip, 16) + struct.pack("<I", port & 0xFFFFFFFF)
    )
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
    char_type: int = DEFAULT_CHAR_TYPE,
    face: int = 0,
    height: int = DEFAULT_CHAR_HEIGHT_CM,
    level: int = 1,
    position: int = DEFAULT_CHAR_POSITION,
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
    if (
        isinstance(char_type, bool)
        or not isinstance(char_type, int)
        or char_type not in CHAR_TYPE_IDS
    ):
        raise ValueError("char_type must be one of 1..5")
    items = filter_known_items(items, char_type)
    p = bytearray(150 + 4 * len(items))
    struct.pack_into("<ii", p, 0, 1, uid_or_team)
    p[8:23] = cstr(name, 15)
    struct.pack_into("<iiHHBB", p, 23, chief, 1 if ready else 0, 0, 0, 0, 0)
    struct.pack_into(
        "<iiiiiii",
        p,
        37,
        0,
        0,
        level,
        position,
        char_type,
        face,
        height or DEFAULT_CHAR_HEIGHT_CM,
    )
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


def build_6017_update_lobby_user(
    name: str,
    uid: int = 0,
    chief: int = 0,
    ready: int = 0,
    club_logo: int = -1,
    slot: int = 0,
    pos_xy: tuple[int, int] = (0, 0),
) -> bytes:
    """Lobby/ObserverSystem op=2 lightweight update (sub_B0BE80, 0x00B0BE80, case 2 at L848232): 47B.

    DIFFERENT from Room's 43B op=2! Lobby reads five i32 after the name:
      @0 i32 2, @4 i32 uid (m[4]), @8 char[15] name,
      @23 i32 chief (m[184]), @27 i32 ready (m[176]), @31 i32 club_logo (m[12]),
      @35 i32 slot (m[174]), @39 i32 m[230], @43 i32 m[231].
    Only updates an already-present user (sub_5A8980 lookup); ignored if absent.
    The 2013 TW client has no walkable-lobby movement C->S packet: court-side avatars are
    stationary CObserverSystem actors, so @39/@43 stay static unless a server event moves them.
    """
    return (
        struct.pack("<ii", 2, uid)
        + cstr(name, 15)
        + struct.pack("<iiiiii", chief, 1 if ready else 0, club_logo, slot, pos_xy[0], pos_xy[1])
    )


# ---------------------------------------------------------------------------
# Room list / create / join / settings / team / ready / start / leave
# ---------------------------------------------------------------------------


def build_8002_begin(club_tab: int = 0, list_mode: int = 1, page: int = 0) -> bytes:
    """Lobby room-list reset, S->C 8002 subcmd 0 (sub_719430, 0x00719430, L388942..389003): 20B.

    FIXED (F-31, round-10 audit): list_mode is at **@12 (v50)**, NOT @8!
      @0  i32 0 (subcmd)
      @4  i32 v49        (read then unused; keep 0)
      @8  i32 v48        (club_lobby tab ONLY when mgr+5708==1 && v48>-1 -> this+644/652)
      @12 i32 v50        (list_mode: 1/2/3 -> this+648 = 6/7/8; 0 -> this+648 = 5)
      @16 i32 page       (read into this+580 whenever this+648 != 6!)

    ALWAYS send 20B: with @12=1 (this+648=6) @16 is not read, but sending all 20B guarantees
    @12 is present and no tail bytes are ever borrowed from the receive buffer. In mode 6
    (and this+652!=2) sub_7178C0 (L388354..388361) indexes rows by list order v33 (0..9),
    so room_no >= 10 renders correctly; in mode 5 it uses room_no - 10*page (<10 only).
    NEVER send subcmd=0 to clients on the new `button_Filter_new` tab (this+644==0, D-19).
    """
    return struct.pack("<5i", 0, 0, int(club_tab), int(list_mode), int(page))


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


# M-19: new `button_Filter_new` room-list tab (3001 -> 3002, 3007 -> 3008; D-19).
# Wire layout from sub_709E00 (L382826..383345), sub_7167F0 (L388047..388091) and
# sub_706C00 (L381200..381245). NOTE: 3002 entries use a DIFFERENT struct than 8002!


def build_3002_begin(kind: int = 0, list_mode: int = 1, page: int = 0) -> bytes:
    """S->C 3002 subcmd 0: 16B `{i32 kind(0=room,1=club), i32 0, i32 mode, i32 page}`.

    sub_709E00 L382872..382903: for kind==0, mode 0/1/2/3 -> this+648 = 1/2/3/4; whenever
    this+648 != 2 it also reads page @12 into this+572. Always send 16B so @12 is present.
    mode=1 (this+648=2) makes sub_7167F0 index rows by list order (0..9) instead of
    `room_no - 10*page` AND keeps sub_706C00 on the safe 2/3/4 list-index path (D-19).
    """
    return struct.pack("<4i", int(kind), 0, int(list_mode), int(page))


def build_3002_upsert(
    room: RoomSummary,
    subcmd: int = 1,
    *,
    kind: int = 0,
    allow_observer: bool = False,
    members: Sequence[tuple[int, int]] = (),
) -> bytes:
    """S->C 3002 subcmd 1/2: 8B `{kind, subcmd}` + 91B header + 10B * cur_players.

    Entry cursor (sub_709E00 L382905..382947 -> v109, rendered by sub_7167F0):
      @8  i32 state (v109[0]): 1 = waiting/joinable, 3 = full/playing (sub_706C00 blocks 0 & 3)
      @12 char[33] title
      @45 char[17] password (non-empty -> lock icon; local strcmp popup in sub_706C00)
      @62 i32 room_no (v109[14])
      @66 i32 cur_players (v109[15]; 0 hides the row; MUST stay <= 6: the client's unclamped
          loop writes v109[3*i+22] into `_DWORD v109[45]`, so i>=8 would smash its stack!)
      @70 i32 max_players (v109[16]): 2 / 4 / 6 select the 1v1 / 2v2 / 3v3 slot sprites
      @74 i32 mode (v109[17])
      @78 i32 v109[42] = 0
      @82 u8 LOBYTE(v109[39]): observer-enabled badge when state==3 (0/1)
      @83 i32 v109[40] = 0
      @87 i32 v109[41] = -1 (sub_5A5F90 default)
      @91 i32 map_id (v109[19])
      @95 u16 LOWORD(v109[18]) = 0, @97 u16 HIWORD(v109[18]) = 0
      @99 + 10*i: `{i32 team(0=A,!=0=B), u16 0, i32 slot_sprite}` per member (sub_C407F0 0..6).
    """
    if subcmd not in (1, 2):
        raise ValueError("subcmd must be 1 or 2")
    cap = room.max_players if room.max_players in (2, 4, 6) else 6
    mem = list(members)[: min(cap, 6)]
    cnt = max(0, min(int(room.cur_players), cap, 6))
    if len(mem) < cnt:
        mem.extend([(0, 0)] * (cnt - len(mem)))
    state = 3 if (room.playing or cnt >= cap) else 1
    out = bytearray(struct.pack("<ii", int(kind), subcmd))
    out += struct.pack("<i", state)
    out += cstr(room.title, 33)
    out += cstr(room.password, 17)
    out += struct.pack(
        "<5iB3i2H",
        int(room.room_no),
        cnt,
        cap,
        int(room.mode),
        0,
        1 if allow_observer else 0,
        0,
        -1,
        int(room.map_id),
        0,
        0,
    )
    for team, pos in mem[:cnt]:
        sprite = max(0, min(int(pos), 6))  # 7 is the client's empty-slot sprite
        out += struct.pack("<iHi", 1 if team else 0, 0, sprite)
    assert len(out) == 99 + 10 * cnt
    return bytes(out)


def build_3002_remove(room_no: int, *, kind: int = 0) -> bytes:
    """S->C 3002 subcmd 3: 12B `{kind, 3, room_no}` (sub_709E00 L383241..383318)."""
    return struct.pack("<3i", int(kind), 3, int(room_no))


def build_3002_end(*, kind: int = 0) -> bytes:
    """S->C 3002 subcmd 4: 8B `{kind, 4}` — refresh new-tab list UI (sub_709E00 L383321)."""
    return struct.pack("<2i", int(kind), 4)


def build_3008(kind: int = 0, slot: int = -1, is_create: int = 0, res: int = 0) -> bytes:
    """S->C 3008 reply to C->S 3007: 16B `{v48 kind, v49 slot/-1, v51 is_create, v50 res}`.

    sub_7083E0 L381987..382145: res==0 pushes Room directly via sub_805F10(layer3, 0) (no
    8006 involved; Room OnInit then sends 6018/8023 as usual). res==-1 on join pops
    T_MSG_MATCH_038; res!=0 && is_create==1 closes the create popup (T_MSG_MATCH_037/-5 etc.).
    """
    return struct.pack("<4i", int(kind), int(slot), 1 if is_create else 0, int(res))


def build_8751(allow_observer: bool | int) -> bytes:
    """S->C 8751 observer toggle state: 1B u8 (sub_811D00 L496201..496206 -> room+224).

    WARNING: sub_811D00 calls sub_831840 (which sends C->S 6018) after storing the byte, so
    the server must ONLY send 8751 in reply to 8750 — never from on_6018/on_8023 (loop!).
    """
    return struct.pack("<B", 1 if allow_observer else 0)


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
      @62  5 x (i16 map_id, u16 second field) = 20B thumbnail inputs; sub_8132F0 maps the first
                                          fields to five widgets and reads the second fields
                                          without using them in this function.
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
    p[62:82] = pack_room_map_thumbnails(map_id)
    struct.pack_into("<iHBi", p, 86, max_players, room_kind & 0xFFFF, flag92 & 0xFF, 0)
    return bytes(p)


def build_6021(res: int = 0) -> bytes:
    """Team-change / practice-mode ack (sub_80E3B0, 0x0080E3B0, L494562): 4B {i32 res}."""
    return struct.pack("<i", res)


def build_6033(max_players: int = 6, sub_mode: int = 0, flag: int = 0) -> bytes:
    """Room match-mode / max-player update (sub_819BF0, 0x00819BF0, L499329): 24B.

    FIXED (F-34, round-10 audit; sub_819BF0 L499340..499372):
      @0=1, @4=0 (gate: both must match), @8=unused (never read),
      @12 max_players -> mgr[1188] (mgr+4752),
      @16 flag (v8)   -> UI state selector: 0 -> sub_5A79D0(mgr, 0 if mgr+4828!=6 else 1);
                         1 -> 1 if room+1296==6, 2 if room+1296==10;
                         ALL v8 branches end at LABEL_12 (sub_82BA60 + sub_829260 UI refresh).
      @20 sub_mode    -> mgr[1192] (mgr+4768).  (Previously swapped with @16!)
    """
    return struct.pack("<6i", 1, 0, 0, max_players, flag, sub_mode)


def build_6011(
    char: CharSummary,
    points: int | None = None,
    cash: int | None = None,
    mode_lock: int = 0,
    tutorial_lock: int = 0,
    emblem: tuple[int, int] = (0, 0),
) -> bytes:
    """Full local character sync S->C 6011 @0==1 (87 + 4*n bytes), reply to C->S 6012{0}.

    Shared `Process_CharFeature` wire layout across all 9 interface layers that register
    6011: Lobby (sub_70D5E0, 0x0070D5E0, L384529..384621), Item (sub_AF68F0), ItemShop
    (sub_6D57C0), MyItemShop (sub_749D20), MySkillShop (sub_75D610), SkillShop
    (sub_859070, L527227..527266), ClubLobby (sub_64C070), RandomCardShop (sub_454110)
    and SpecialClothes (sub_4675E0). None of them reads past 87 + 4*n bytes.

    Wire offsets (mgr = CharManager+4056; base = CharManager):
      @0  i32 1                       (dispatch gate; != 1 returns immediately)
      @4..@16 4 x i32 0               (read into dead locals in all 9 handlers)
      @20 char[15] name               -> mgr+4057 (+1)
      @35 i32 level                   -> mgr+4236 (+180)
      @39 i32 0                       -> mgr+4436 (+380)
      @43 i32 0                       -> mgr+4248 (+192): != 0 locks shop/lobby UI buttons
      @47 i32 0                       -> mgr+4252 (+196)
      @51 i32 points (BP)             -> base+3912: GM 40000 op=4 writes here -> text_lobby_userinfo_bp
      @55 i32 cash (SP)               -> base+3916: GM 40000 op=5 writes here -> text_lobby_userinfo_sp
      @59 i32 mode_lock (MUST be 0)   -> mgr+4256 (+200): != 0 disables most UI buttons
      @63 i32 char_type (1..5)        -> mgr+4072 (+16): 1..3 male, 4..5 female
      @67 i32 face                    -> mgr+4076 (+20): sub_90CC30 loads c<face>.bml (0 = c0.bml)
      @71 i16 0                       -> dead local
      @73 i16 tutorial_lock (0)       -> mgr+4268 (+212): == 0 enables button_item/skill/club/...
      @75 i32 item_cnt (n)
      @79 n x i32 item_id             -> sub_557630 ItemShop map lookup (unknown aborts sync)
      @79+4n i32 emblem[0]            -> mgr+4240 (+184)
      @83+4n i32 emblem[1]            -> mgr+4244 (+188): title icon ID (0 = hidden, sub_5FDE70)
    """
    if (
        isinstance(char.char_type, bool)
        or not isinstance(char.char_type, int)
        or char.char_type not in CHAR_TYPE_IDS
    ):
        raise ValueError("char_type must be one of 1..5")
    if points is None:
        points = char.bp
    if cash is None:
        cash = char.sp
    points = normalize_currency_i32(points, name="points")
    cash = normalize_currency_i32(cash, name="cash")
    items = filter_known_items(char.items or (), char.char_type)
    p = bytearray(87 + 4 * len(items))
    struct.pack_into("<5i", p, 0, 1, 0, 0, 0, 0)
    p[20:35] = cstr(char.name, 15)
    struct.pack_into(
        "<9i",
        p,
        35,
        max(1, min(int(char.level), MAX_CHAR_LEVEL)),
        0,
        0,
        0,
        points,
        cash,
        mode_lock,
        char.char_type,
        char.face,
    )
    struct.pack_into("<hhi", p, 71, 0, tutorial_lock, len(items))
    off = 79
    for item_id in items:
        struct.pack_into("<I", p, off, item_id & 0xFFFFFFFF)
        off += 4
    struct.pack_into("<ii", p, off, emblem[0], emblem[1])
    assert off + 8 == len(p)
    return bytes(p)


def build_6011_stub() -> bytes:
    """Safe no-op S->C 6011 variant (sub_70D5E0, 0x0070D5E0, L384308): 4B {i32 0}.

    @0 != 1 returns immediately without reading @4. The server now answers C->S 6012
    with the full build_6011(@0==1) sync; this helper is kept for negative tests/tools.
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
    res != 0 (F-33/F-41): L499024..499041 ALWAYS resets Room+1853=0 and re-enables
    button_gamestart for the room master (without it, both Start and Leave stay disabled!).
    Popup dialogs only fire for specific codes:
      -1 T_MSG_NET_012 (虛擬IP問題) / -2 T_MSG_NET_025 (其他玩家沒有回應)
      -3..-5 T_MSG_LEAGUE_008..010 / -6 NET_013 / -7 NET_014 / -10 T_MSG_NET_025
    Any other non-zero code (e.g. -8) unlocks silently so 5002 room chat can explain why.
    """
    return struct.pack("<i", res)


def build_4002(res: int = 0) -> bytes:
    """Exit-to-lobby result valid in BOTH Room and Game/Result layers (F-36): 4B {i32 res}.

    Room sub_80D250 (L494251..494253) binds BOTH 4002 (0xFA2) and 8008 (0x1F48) to sub_81AE40
    (L500004): res==0 pops Room -> BackGround[14] + Lobby[2] (or ClubLobby[57]); res==1 also
    pops T_MSG_MATCH_060 (idle room closed).
    Game TCP pump sub_A28430 (L744072 case 4002) -> CLogicLayer_GamePlayGround::sub_982FE0
    (vtable +332, L665324): res==0 resets the Room singleton (sub_82F970) and posts event 39
    to window 60 (sub_933F60 L628231 -> sub_936830 L629313), which clears Logic/Render/UI
    (4,0) and pushes REAL BackGround[14] + Lobby[2] pointers — never NULL like 8064!
    """
    return struct.pack("<i", res)


def build_8008(res: int = 0) -> bytes:
    """Room-only leave-room result, S->C 8008 (sub_81AE40, 0x0081AE40, L500004): 4B {i32 res}.

    Prefer build_4002() for C->S 4001/8007/8063 replies: Game has NO 8008 case in sub_A28430,
    and Result button_golobby sends 7012{1} BEFORE 4001/8007 (L485772..485774), so 7012 may
    already have flipped server stage to "room" while the client is still in Game/Result.
    4002 is handled identically to 8008 in Room AND safely in Game regardless of timing.
    """
    return struct.pack("<i", res)


def build_game_end(res: int = 0) -> bytes:
    """S->C 8107 (Game -> Room) GameENDPacket: 4B {i32 0} (payload unread). DO NOT use for 8064.

    CLogicLayer_Game TCP pump sub_A28430 (0x00A28430):
      - case 8107 (L743847) -> sub_A2C910 (0x00A2C910, L745282): pops Game (Logic/Render/UI),
        clears mgr+6604/mgr+4824, pushes Room[3] and calls sub_805F10(room, 1) (L491489:
        room+1228=1, room+1853 self-ready=0). Room re-show then sends 8023 (sub_811F00
        L496248) + 6018 (sub_831840 L509921) for full room resync.
      - case 8064 (L743844) ERRATA (F-36, overturns M-02/old comment): in sub_A2C910 /
        sub_A28430 machine code, m_Observer (0x11B687C, written only at 0x5C9351 from INI)
        == 0 leaves v48 = nullptr, so case 8064 enqueues (op=1, NULL). Queue consumer
        sub_5969A0 dereferences [eax] at 0x596B4D with NO NULL check -> 0xC0000005 crash on
        every normal player! Use build_4002(0) for Game -> Lobby instead.
    GamePlayGround UI sub_933F60 (L628174) also has no event 1 (6017).
    """
    return struct.pack("<i", res)


def build_4016_unlock() -> bytes:
    """S->C 4016 (sub_A2E430, 0x00A2E430, L746002): 4B {i32 1} unlocks the 4015 button.

    When @0 != 0 (L746020..746026) the handler only clears *(render_obj+2357) = 0 and
    returns without reading the 67B MVP-vote payload {0, char[15] name, 12 x i32}.
    """
    return struct.pack("<i", 1)


def build_8711(room_kind: int = 0) -> bytes:
    """S->C 8711 (sub_80F040, 0x0080F040, L495040): 1B {u8 room_kind} reply to C->S 8710.

    Sets mgr+4828 = room_kind; kind 0 sets mgr+4740 = 0 (normal match) and updates
    text_players to T_INFO_DATA_049 ("3 on 3") before refreshing slots (sub_829260).
    """
    return struct.pack("<B", room_kind & 0xFF)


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


def parse_login_request(
    pid: int, payload: bytes, expected_version: bytes = CLIENT_VERSION
) -> LoginRequest:
    """Parse C->S 1003 (246B) or 1023 (230B) — sub_7117B0 L386118..386155 / docs/02 §3.

    expected_version defaults to CLIENT_VERSION and can be overridden via --client-version (H-01).
    """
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
        version_ok=(version_raw == expected_version),
        version_raw=version_raw,
        account_input=read_cstr(payload[0:41]),
        sub_field=read_cstr(payload[45:66]),
        login_param=struct.unpack_from("<I", payload, 41)[0],
        char_name=read_cstr(payload[70:85]),
        password=read_cstr(payload[85:118]),
        ticket37=bytes(payload[151:188]),
        local_ip=local_ip,
        session_token=read_cstr(tail[:21]),
        raw_len=len(payload),
    )


def parse_15001_request(
    payload: bytes, expected_version: bytes = CLIENT_VERSION
) -> WebLoginRequest:
    """Parse the fixed 197B C->S 15001 login request (sub_728EC0 L395637).

    `sub_728BA0` reads `textinput_login_pass` and stores it at `mgr+1457`; the
    sender copies `mgr+1416` account to @86 and `mgr+1457` password to @127.
    """
    if len(payload) != 197:
        raise ValueError(f"15001 expects 197B, got {len(payload)}B")
    version_raw = payload[:16]
    return WebLoginRequest(
        version_raw=version_raw,
        version_ok=(version_raw == expected_version),
        account_input=read_cstr(payload[86:127]),
        password=read_cstr(payload[127:160]),
    )


def parse_32118(payload: bytes) -> tuple[int, int, int]:
    """sub_C72940 (0x00C72940, L1025025): {u16 orig_pid @0, u32 res @2, u32 wsa_err @6} (10B)."""
    if len(payload) < 10:
        raise ValueError(f"short 32118 payload: {len(payload)}")
    return struct.unpack_from("<HII", payload, 0)


def build_4006(kicker: str, target: str) -> bytes:
    """Room kick notification (sub_8306A0, 0x008306A0, L509359): 30B {char[15] kicker, char[15] target}.

    If target == mgr+4057, the kicked client sets room+1893=1 and automatically sends
    8007 (sub_8124F0) or 4001 (sub_8123D0) to leave; others print T_MSG_MATCH_006.
    NEVER send 8008 proactively to the kicked client (Lobby has no 8008 handler — a second
    8008 after its own 8007 would arrive in Lobby and be dropped).
    """
    return cstr(kicker, 15) + cstr(target, 15)


def build_6039_not_found() -> bytes:
    """Lobby /find result 'not found' (sub_7188B0, 0x007188B0, L388582): 1B {u8 0} -> T_MSG_FRIEND_007.

    WARNING: PID 6039 in the Room layer is bound to sub_81BAC0 (set map), NOT /find!
    Only send this to clients in the Lobby layer.
    """
    return b"\x00"


def parse_4003_room_invite(p: bytes) -> tuple[int, str]:
    """Parse the source-identified Room `/invite` sender in `sub_825E40` (19B).

    The known branch writes an i32 mode at @0 followed by a 15-byte target at @4;
    its sender-derived mode values are 0, 1, and 2. PID 4003 also has distinct
    15B and other 19B sender records, including a mode-4 path; this parser does
    not reinterpret those records as the Room slash-command transaction.
    """
    if len(p) != 19:
        raise ValueError(f"bad 4003 Room /invite length {len(p)}B (expected 19B)")
    mode = struct.unpack_from("<i", p, 0)[0]
    if mode not in (0, 1, 2):
        raise ValueError(f"unsupported 4003 Room /invite mode {mode}")
    target = read_cstr(p[4:19])
    if not target:
        raise ValueError("empty 4003 Room /invite target")
    return mode, target


def parse_6038_query(p: bytes) -> tuple[int, str, int, int]:
    """Parse C->S 6038 user-info / friend query (sub_711E40, 0x00711E40, L386203; /find at L506042).

    @0 is a **u16** sub-type (NOT u8 + pad). Every source-audited client sender contains at least
    the 2-byte subtype plus a 15-byte name field; shorter payloads are malformed rather than an
    empty sub=0 query. Senders are template-dependent, not one uniform subtype schema:
      - 17B {u16 sub @0, char[15] name @2}: sub=0, and some narrow sub=10 wrappers.
      - 21B {u16 sub @0, i32 a3 @2, char[15] name @6}: common sub=5, plus the
        special three-argument wrapper's sub=1/5/10.
      - 25B {u16 sub @0, i32 a3 @2, char[15] name @6, i32 a4 @21}: common
        wrapper sub=1/10 and narrow-wrapper sub=1.
    These sizes vary by sender/call site; do not treat subtype alone as a unique
    wire schema. This parser's nonzero-subtype extraction is best-effort only;
    `on_6038` accepts only sub=0 and leaves all nonzero subtype semantics/replies
    unsupported. `/find <name>` and `button_myinfo` send sub=0 -> 17B.
    """
    if len(p) < 2:
        raise ValueError(f"short 6038 payload: {len(p)}B (missing u16 subtype)")

    sub = struct.unpack_from("<H", p, 0)[0]
    # Exact sender-backed matrix. In particular, sub=1 may be either the 21B
    # AFBBF0 wrapper or a 25B standard wrapper; sub=8 is the 17B fallback
    # emitted by the subtype-10 rewrite path. Do not infer a layout from a
    # minimum length and silently reinterpret a truncated/unknown request.
    layouts = {
        0: {17: 2},
        1: {21: 6, 25: 6},
        5: {21: 6},
        8: {17: 2},
        10: {17: 2, 21: 6, 25: 6},
    }
    by_length = layouts.get(sub)
    if by_length is None:
        raise ValueError(f"unsupported 6038 subtype {sub}")
    name_offset = by_length.get(len(p))
    if name_offset is None:
        expected = ", ".join(f"{size}B" for size in by_length)
        raise ValueError(f"bad 6038 subtype {sub} length {len(p)}B (expected {expected})")

    a3 = struct.unpack_from("<i", p, 2)[0] if name_offset == 6 else 0
    name = read_cstr(p[name_offset : name_offset + 15])
    a4 = struct.unpack_from("<i", p, 21)[0] if len(p) == 25 else 0
    return sub, name, a3, a4


def build_6039_user_info(
    name: str,
    *,
    level: int = 1,
    online: int = 1,
    club: str = "",
    uid: int = 0,
    stats22: Sequence[int] | None = None,
    sp: int = 0,
    bp: int = 0,
    play_time_sec: int = 0,
) -> bytes:
    """Lobby S->C 6039 player-info card (sub_7188B0 L388612 -> CInterfaceLayer_UserInfo::sub_870320 L537427).

    Layout for @1 u16 sub == 0 (echo of C->S 6038 sub=0), has_club=0, 0 badges -> 193B:
      @0   u8  1 (open CInterfaceLayer_UserInfo window 32)
      @1   u16 0 (sub-type echo; 1/2/10 select achievement/season tabs instead)
      @3   char[15] name
      @18  i32 m+332 (uid)
      @22  u16 has_club = 0 (if 1: extra u16 + char[41] + u16 = 45B before club name)
      @24  char[17] club name (m+267)
      @41  u16 m+284, @43 u16 m+286
      @45  u16 badge_cnt = 0 (n x i32 follows when > 0)
      @47  u16 online (m+300; 0 renders T_INFO_DATA_061 'offline' and disables action buttons!)
      @49  22 x i32 (m+340..424: win/loss pairs; all MUST be >= 0: UI computes 100*w/(w+l) when w != 0)
      @137 u16 m+312
      @139 u16 level (m+302; > 10 shows full match records on other players' cards)
      @141 i32 m+428
      @145 u16 m+314
      @147 i32 m+456, @151 i32 m+460 (play-time sec / total; UI clamps m+460<=0 to 1)
      @155 u16 m+316
      @157 6 x i32 (m+980..1000)
      @181 i32 m+304 (sp), @185 i32 m+308 (bp), @189 i32 m+320
    """
    if stats22 is None:
        stats22 = (0,) * 22
    if len(stats22) != 22 or any(int(x) < 0 for x in stats22):
        raise ValueError("stats22 must be 22 non-negative ints (sub_870320 win-rate idiv guard)")
    p = bytearray(193)
    struct.pack_into("<BH", p, 0, 1, 0)
    p[3:18] = cstr(name, 15)
    struct.pack_into("<iH", p, 18, uid, 0)
    p[24:41] = cstr(club, 17)
    struct.pack_into("<HHHH", p, 41, 0, 0, 0, 1 if online else 0)
    struct.pack_into("<22i", p, 49, *(int(x) for x in stats22))
    # sub_870320 L537702..537706: @147 is DWORD m+456 AND @151 is DWORD m+460 (NOT u16!).
    pt = max(0, min(0x7FFFFFFF, int(play_time_sec)))
    struct.pack_into("<HHiHii", p, 137, 0, max(0, min(65535, level)), 0, 0, pt, pt)
    struct.pack_into("<6i", p, 157, 0, 0, 0, 0, 0, 0)
    struct.pack_into(
        "<iii",
        p,
        181,
        normalize_currency_i32(sp, name="sp"),
        normalize_currency_i32(bp, name="bp"),
        0,
    )
    return bytes(p)


def build_6039_for_char(
    char: CharSummary,
    *,
    online: int = 1,
    club: str = "",
    uid: int = 0,
    mode_wins: int = 0,
    mode_losses: int = 0,
) -> bytes:
    """Build a 193B 6039 player-info card from a CharSummary (M-17 persisted W/L + BP/SP)."""
    if len(char.stats22) == 22:
        s22: tuple[int, ...] = tuple(max(0, int(x)) for x in char.stats22)
    else:
        s22 = (
            max(0, char.wins),
            max(0, char.losses),
            max(0, char.season_wins),
            max(0, char.season_losses),
            max(0, mode_wins),
            max(0, mode_losses),
        ) + (0,) * 16
    return build_6039_user_info(
        char.name,
        level=char.level,
        online=online,
        club=club,
        uid=uid,
        stats22=s22,
        sp=char.sp,
        bp=char.bp,
        play_time_sec=char.play_time_sec,
    )


# ---------------------------------------------------------------------------
# M-11: ItemShop / MyItemShop / SkillShop / MySkillShop (docs/08 §1.4)
# ---------------------------------------------------------------------------


def build_6062(res: int = 0) -> bytes:
    """Layer-switch ACK for 6061{0|1} (ItemShop 6DCCF0 / MyItemShop 74D350 / Lobby): 4B."""
    return struct.pack("<i", res)


def build_6064(res: int = 0) -> bytes:
    """Layer-switch ACK for 6063{0} return-to-lobby (AF8F80 / 6DB4E0 / 74BE20): 4B."""
    return struct.pack("<i", res)


def build_6102(res: int = 0) -> bytes:
    """Layer-switch ACK for 6101{0} (SkillShop 859990 / MySkillShop 75FD50 / Club): 4B."""
    return struct.pack("<i", res)


def build_6066(
    kind: int,
    total: int,
    page: int,
    entries: Sequence[OwnedItem],
    *,
    sell_bp_by_code: Mapping[int, int] | None = None,
    b188: int = 0,
    period_type: int = 0,
    period_extra: Sequence[int] = (),
) -> bytes:
    """MyItemShop paged inventory (sub_749330 L410132..410232): 16B hdr + n*39B + 1B b188.

    Permanent entry (period_type=0) is **39B** `<iiiH6iB`:
      @0 uid, @4 item_code (sub_5E9BF0 itemshop.txt lookup), @8 d8 is the local BP refund quote
      shown in T_MSG_ITEM_016 (supplied from the same catalog policy used by 6069 op=4),
      @12 u16 d12 (0=unlocked; 1=locked; item-lock UI reads nonzero as locked),
      @14 i32 equipped (Destination[13] -> v53[17] equip flag), @18 i32 period_type=0,
      @22 v17=0, @26 v18=0, @30 v21[36]=0, @34 v22=0 (MUST be 0 else 12B*v22 follows),
      @38 u8 v23=0 (row marker at node+260, also updated by 6070 eq).
    Trailing 1B @end -> class this+188; value 2 affects the accessory-check button state in its renderer path.
    """
    p = bytearray(struct.pack("<4i", kind, total, page, len(entries)))
    sell_bp_by_code = sell_bp_by_code or {}
    for o in entries:
        p += struct.pack(
            "<iiiH5i",
            o.item_uid,
            o.item_code,
            max(0, int(sell_bp_by_code.get(o.item_code, 0))),
            1 if o.locked else 0,
            1 if o.equipped else 0,
            period_type,
            0,
            0,
            0,
        )
        if period_type in (1, -2):
            vals = (tuple(period_extra) + (0, 0, 0))[:3]
            p += struct.pack("<3i", *(int(x) for x in vals))
        elif period_type == 2:
            val = period_extra[0] if period_extra else 0
            p += struct.pack("<i", int(val))
        p += struct.pack("<iB", 0, 0)  # v22 = 0 (no ability rows), v23 = 0
    p += struct.pack("<B", b188 & 0xFF)
    return bytes(p)


def build_6068_marker(op: int, gender: int) -> bytes:
    """6068 stream boundary: op=1 clears list, op=4 sets ready=1 (sub_6D49D0 / sub_718D10)."""
    if op not in (1, 4):
        raise ValueError("6068 marker op must be 1 or 4")
    return struct.pack("<2i", op, gender)


def build_6068_chunk(gender: int, items: Sequence["object"]) -> bytes:
    """6068 data packet `{0, gender, cnt, cnt x 110B}` (sub_6D49D0 0x6d49d0..0x6d4ffb).

    Each item is a catalog.ShopItem. 110B entry layout (S = ebp-0xdc):
      @0..15   4xi32: S[3] subtab=0, S[2] kind, S[4]=0, S[6]=0
      @16..35  5xi32: S[7..11] item_codes (S[7] = primary code)
      @36..47  3xi32: S[23]=0, S[24]=0, v31=0
      @48      u8 v32=0
      @49..104 14xi32 S[25..38]:
         S[25](@49) coin: 0=SP, 1=BP, 2=trophy (OPPOSITE of 6080/6069!)
         S[26](@53) price (>0; <=0 hides price!)
         S[30](@69) = -1 (not -1 triggers event badge sub_60EB80)
         S[32](@77) = 1 if already owned else 0 (overwritten by 6096)
         S[36](@93 = 49+11*4) = 1 (==0 sets S[1]=28 in sub_556E30 -> item completely HIDDEN!)
      @105     u8 S[40] = 0 (visible in both coin sub-tab modes)
      @106..109 i32 S[43] = 0
    """
    if len(items) > 74:
        raise ValueError("6068 chunk exceeds 74 entries (client 8196B pop buffer)")
    p = bytearray(struct.pack("<3i", 0, gender, len(items)))
    for it in items:
        code = int(getattr(it, "code"))
        kind = int(getattr(it, "kind"))
        coin_68 = int(getattr(it, "coin_6068"))
        price = int(getattr(it, "price"))
        owned = 1 if bool(getattr(it, "owned", False)) else 0
        e = bytearray(110)
        struct.pack_into("<4i", e, 0, 0, kind, 0, 0)
        struct.pack_into("<5i", e, 16, code, -1, -1, -1, -1)
        struct.pack_into("<3iB", e, 36, 0, 0, 0, 0)
        s25_38 = [0] * 14
        s25_38[0] = coin_68  # @49
        s25_38[1] = max(1, price)  # @53
        s25_38[5] = -1  # @69
        s25_38[7] = owned  # @77
        s25_38[11] = 1  # @93 = 49+11*4 (visibility gate!)
        struct.pack_into("<14i", e, 49, *s25_38)
        struct.pack_into("<Bi", e, 105, 0, 0)
        p += e
    return bytes(p)


def build_6096(owned_codes: Sequence[int]) -> bytes:
    """ItemShop owned-marker list for 6095 (sub_6DCA00): `{2, cnt, cnt x (code, flag)}`."""
    codes = list(dict.fromkeys(int(c) for c in owned_codes))
    p = bytearray(struct.pack("<2i", 2, len(codes)))
    for c in codes:
        p += struct.pack("<2i", c, 1)
    return bytes(p)


def build_6080(
    op: int,
    code: int = 0,
    *,
    coin_opt: int = 0,
    price: int = 0,
    amount: int = -1,
    flag: int = 0,
    period_type: int = 0,
) -> bytes:
    """Buy-popup reply to 6079 (sub_6D5020 -> ItemPopup::sub_6B5DB0 L346391..346518).

    Error: 8B `{op, -1|-2}` (or `{op, flag!=0}` is ignored by 6D5020).
    Success: 61B `{op, 0, code, u8 0, 5xi32(period_type@29=0), opt_cnt=1,
             {coin_opt(0=BP,1=SP,2=trophy), amount(-1=permanent), price, 0, 0}, mode=-1}`.
    mode=-1 skips all nested color/ability tables in sub_6B5DB0.
    """
    if flag != 0:
        return struct.pack("<2i", op, flag)
    return (
        struct.pack("<3iB5i", op, 0, code, 0, 0, 0, 0, 0, period_type)
        + struct.pack("<i5i", 1, coin_opt, amount, max(1, price), 0, 0)
        + struct.pack("<i", -1)
    )


def build_6070_buy(op: int, code: int, err: int = 0) -> bytes:
    """ItemShop 6069 order reply (sub_6D7CB0 L360615..360650): 16B `{op, rc, code, next_op=-1}`.

    Verified cursor: @0 op (v322), @4 rc (v314, 0=success), @8 item_code (v320 -> sub_5E9BF0!),
    [+8B when rc in (11,12)], @12 next_op (-1). Sending 12B `{op, code, -1}` would feed `code`
    into `rc` and `-1` into sub_5E9BF0! This builder is used only for the server's modeled
    self-purchase path; the client also has a separate ItemShop op=3 gift-result UI
    branch, but that does not establish this builder as the PopupPresent gift reply.
    """
    return struct.pack("<4i", op, err, code, -1)


def build_6070_myitem_chain(
    steps: Sequence[tuple[int, int, int, int]],
    *,
    b188: int = 0,
    extras: dict[int, int] | None = None,
) -> bytes:
    """MyItemShop 6070 chain (sub_74B5C0 L411180..411220).

    Each step is `(op, rc, item_code, equip_flag)`. NOTE: @8 is **item_code**, NOT uid
    (passed directly to sub_5E9BF0 itemshop.txt lookup!). For op<=1 appends u8 equip_flag
    + u8 b188. Appends i32 extra when rc in (11, 12). Terminated by i32 -1.
    Same-slot swap MUST send unequip step (1, 0, old_code, 0) before equip (0, 0, new_code, 1).
    """
    extras = extras or {}
    p = bytearray()
    for idx, (op, rc, code, equip_flag) in enumerate(steps):
        p += struct.pack("<3i", op, rc, code)
        if op <= 1:
            p += struct.pack("<2B", 1 if equip_flag else 0, b188 & 0xFF)
        if rc in (11, 12):
            p += struct.pack("<i", extras.get(idx, 0))
    p += struct.pack("<i", -1)
    return bytes(p)


def build_6077(sp: int, bp: int, flag: int = 0) -> bytes:
    """Real-time balance push (sub_5F5110 / 71A0B0 / 6D5450 / 749A70 / 858CE0).

    12B `{flag, SP @4 -> CharManager+3916, BP @8 -> CharManager+3912}`.
    6070/6108 do NOT update currency labels; always push 6077 after a transaction.
    """
    return struct.pack(
        "<3i",
        flag,
        normalize_currency_i32(sp, name="sp"),
        normalize_currency_i32(bp, name="bp"),
    )


def build_6106(kind: int, total: int, page: int, skills: Sequence["object"]) -> bytes:
    """SkillShop paged list (sub_8576F0 L526500): 16B hdr + cnt * 36B.

    Minimal entry 36B `<9i {type, id, sp, bp, trophy, req_lvl, d24, opt_cnt=0, d263=0}>`
    (v49[267]=sp, [271]=bp, [275]=trophy, [279]=req_lvl, [283]=d24; type 1 reads abil_cnt,
    type 2/3 reads opt_cnt=0; then v49[263] trailing i32).
    """
    p = bytearray(struct.pack("<4i", kind, total, page, len(skills)))
    for s in skills:
        p += struct.pack(
            "<9i",
            int(getattr(s, "type")),
            int(getattr(s, "id")),
            max(0, int(getattr(s, "price_sp"))),
            max(0, int(getattr(s, "price_bp"))),
            0,
            max(1, int(getattr(s, "req_level"))),
            0,
            0,
            0,
        )
    return bytes(p)


def build_6108(rc: int, skill_id: int, skill_type: int, req_id: int | None = None) -> bytes:
    """SkillShop 6107 buy reply (sub_858540): 12B `{rc, id, type}` (+req_id when rc==-3)."""
    if rc == -3:
        return struct.pack("<4i", rc, skill_id, skill_type, -1 if req_id is None else req_id)
    return struct.pack("<3i", rc, skill_id, skill_type)


def build_6114(
    learned: Sequence[tuple[int, int]],
    *,
    level_lookup: dict[tuple[int, int], int] | None = None,
) -> bytes:
    """MySkillShop learned list for 6113 (sub_75F860): cnt + cnt x `<4i {type,id,lvl,0}>`."""
    level_lookup = level_lookup or {}
    items = list(dict.fromkeys((int(t), int(i)) for t, i in learned))
    p = bytearray(struct.pack("<i", len(items)))
    for t, sid in items:
        p += struct.pack("<4i", t, sid, max(1, level_lookup.get((t, sid), 1)), 0)
    return bytes(p)


def build_6116(slot_cnt: int, equipped: Sequence[tuple[int, int]]) -> bytes:
    """MySkillShop equipped slots for 6115 (sub_762260 L420240..420477).

    `dword_11B6820` (.data zero-init == 0) selects the compact branch:
      @0 i32 slot_cnt (base 5, <=20; client divides by 5: `v49 = slot_cnt/5 - 1`)
      @4 i32 ext_cnt = 0
      @8 3 x i16 = 0 (extra-slot days; -1/-2 = special strings)
      @14 i32 equip_cnt
      @18 equip_cnt x `<2i {type, id}>` (8B each; L420467..420477)
    Empty minimal packet = 18B. Entries are packed in slot order.
    """
    sc = max(5, min(20, int(slot_cnt)))
    # Client slot widget array starts at this[3329] and ends before this[7063]:
    # (7063 - 3329) // 155 = 24 max slot widgets (sub_762260 L420470..420520).
    eq = [(int(t), int(sid)) for t, sid in equipped if int(sid) >= 0][: min(24, sc * 2)]
    return struct.pack("<2i3hi", sc, 0, 0, 0, 0, len(eq)) + b"".join(
        struct.pack("<2i", t, sid) for t, sid in eq
    )


def build_6118(rc: int, skill_type: int, skill_id: int, req_id: int | None = None) -> bytes:
    """Skill equip/unequip reply to 6117/6119 (sub_763580): 12B `{rc, type, id}` (+req_id if -3)."""
    if rc == -3:
        return struct.pack("<4i", rc, skill_type, skill_id, -1 if req_id is None else req_id)
    return struct.pack("<3i", rc, skill_type, skill_id)


# ---------------------------------------------------------------------------
# M-16: Real create-character flow (Channel Win8 CreateChar_Special1 -> Win9 CreateChar_2)
# ---------------------------------------------------------------------------


def build_8717(entries: Sequence[tuple[int, str]]) -> bytes:
    """Win8 special-character team list for 8716 (sub_669320 L313054): `<hi>` + cnt*39B `<ih33s>`."""
    p = bytearray(struct.pack("<hi", 0, len(entries)))
    for code, label in entries:
        p += struct.pack("<ih", int(code), 0) + cstr(label, 33)
    return bytes(p)


def build_8052(entries: Sequence[tuple[int, str, int]]) -> bytes:
    """Win8 character-type list for 8051 (sub_668E70 L312700): `<hi>` + cnt*54B `<i23s3i7hB>`.

    Each entry `(char_type, label, state)`: @0 char_type, @4 char[23] label, @27 3xi32,
    @39 7xi16, @53 u8 state (type==15 ChangeAvatar: 2 = unavailable; normal types: 1).
    """
    p = bytearray(struct.pack("<hi", 0, len(entries)))
    for ctype, label, state in entries:
        e = bytearray(54)
        struct.pack_into("<i", e, 0, int(ctype))
        e[4:27] = cstr(label, 23)
        struct.pack_into("<3i", e, 27, 0, 0, 0)
        struct.pack_into("<7hB", e, 39, 0, 0, 0, 0, 0, 0, 0, state & 0xFF)
        p += e
    return bytes(p)


def build_8044(base_stats: Sequence[int] | None = None) -> bytes:
    """Win8 -> Win9 transition for 8043 (sub_66A070 L313794..313816): 104B `<26i>`.

    [0] MUST be 0 (non-zero = error popup, no Win9 open).
    [1..5]  -> Win9 this[79..83], [6] -> this[96], [7..10] -> this[84..87],
    [11..13]-> this[89], this[90], this[88], [14..25] -> 12 base ability values.
    """
    vals = list(base_stats) if base_stats is not None else [10] * 12
    vals = (vals + [10] * 12)[:12]
    return struct.pack(
        "<26i",
        0,
        DEFAULT_CHAR_HEIGHT_CM,
        MIN_CHAR_HEIGHT_CM,
        MAX_CHAR_HEIGHT_CM,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        *(int(v) for v in vals),
    )


def build_8037_sub0(
    position: int = DEFAULT_CHAR_POSITION,
    char_type: int = DEFAULT_CHAR_TYPE,
    face: int = 0,
    height: int = DEFAULT_CHAR_HEIGHT_CM,
    min_height: int = MIN_CHAR_HEIGHT_CM,
    max_height: int = MAX_CHAR_HEIGHT_CM,
    team: int = 300,
    abilities: Sequence[int] | None = None,
) -> bytes:
    """8036{0,...} initial create-char params -> 128B 8037{0,...} (sub_665170 L312345..312375).

    `<8i` {0, pos(this[52]), char_type(this[53]), face(this[54], c<face>.xml -> MUST be 0),
           min_h(this[57]), max_h(this[58]), height(this[55], /100.0 scale), team(this[56])}
    + 12 x `<2i {val, 100}>` = 32 + 96 = 128B. Without this Win9 attribute bars never init.
    """
    ab = list(abilities) if abilities is not None else [10] * 12
    ab = (ab + [10] * 12)[:12]
    p = bytearray(
        struct.pack(
            "<8i",
            0,
            position,
            char_type,
            face,
            min_height,
            max_height,
            min(max_height, max(min_height, height)),
            team,
        )
    )
    for v in ab:
        p += struct.pack("<2i", max(1, min(100, int(v))), 100)
    assert len(p) == 128
    return bytes(p)


def build_8037_sub1(char_type: int, v59: int, upper: int, v61: int, items: Sequence[int]) -> bytes:
    """8036{1,...} 3D preview rebuild -> `24 + 4n` B `{1, ctype, v59, upper, v61, cnt, items}`."""
    codes = filter_known_items(items, char_type)
    return struct.pack("<6i", 1, char_type, v59, upper, v61, len(codes)) + b"".join(
        struct.pack("<I", c & 0xFFFFFFFF) for c in codes
    )


def build_8037_sub2(rc: int, extra: tuple[int, int] = (0, 0)) -> bytes:
    """8036{2,...} name check / 6201 create result: 8B `{2, rc}` (rc==11 appends 2xi32 -> 16B)."""
    if rc == 11:
        return struct.pack("<4i", 2, 11, extra[0], extra[1])
    return struct.pack("<2i", 2, rc)


def build_8037_sub5(value: int) -> bytes:
    """8036{5,...} special-character eligibility check -> 8B `{5, value}` (1 = allowed)."""
    return struct.pack("<2i", 5, value)


# ---------------------------------------------------------------------------
# M-18 / F-26 / F-27 / M-17
# ---------------------------------------------------------------------------


def build_8498(
    delete_gate: int = 1,
    state: int = 0,
    v3892: int = 0,
    v3896: int = 0,
    v3904: int = 0,
    v3908: int = 0,
) -> bytes:
    """Account character-management gate push (sub_5EEDF0 L258314): 24B `<6i>`.

    @0 -> CharManager+3888 (0=normal, 1=CHAR_036 lock, 2=MENTOR_001)
    @12 -> CharManager+3900 (MUST be 1! sub_61FB00 L279673 only opens the delete dialog
    when `+3888 % 100 == 0 && +3900 == 1`; otherwise clicking delete silently does nothing).
    Send `build_8498()` = `{0, 0, 0, 1, 0, 0}` on channel entry / char-list refresh.
    """
    return struct.pack("<6i", state, v3892, v3896, 1 if delete_gate else 0, v3904, v3908)


def build_8039(rc: int, a1: int = 0, slot: int = 0) -> bytes:
    """Delete-character reply to 8038 (sub_622260 L282018): 12B `<3i {rc, a1, slot0}>`.

    slot0 is the 0-based index: rc=0 erases map key `slot0 + 1` then client sends 8307{120};
    -1..-5 map to CHAR_016 / CHAR_033 / CHAR_019 / CHAR_036 / SPECIALTEAM_031.
    """
    return struct.pack("<3i", rc, a1, slot)


def build_6212(rc: int, name: str = "") -> bytes:
    """Character-lock result for 6211 (sub_6242B0): `<i rc>` + char[] name (error = 4B only)."""
    raw = name.encode(ENCODING, errors="replace").split(b"\x00", 1)[0] if rc == 0 and name else b""
    return struct.pack("<i", rc) + (raw + b"\x00" if raw else b"")


def build_6214(rc: int = 0) -> bytes:
    """MyItemShop item-lock result for 6213; client sub_741F50 reads a 4B rc."""
    return struct.pack("<i", int(rc))


def build_8308(pcbang: int = 0, cmd: int = 120) -> bytes:
    """Reply to 8307{120} (sub_623090 L282445): 8B `<2i {120, pcbang}>`.

    Reads ONLY @0 (==120) and @4, setting `mgr+6596 = 1` iff @4==1 else 0 (non-PCBang = 0).
    `tcp_layouts.json` min_len=26393 is a false positive: `result` is reassigned to `mgr`.
    """
    return struct.pack("<2i", cmd, 1 if pcbang == 1 else 0)


def build_6054(password: str) -> bytes:
    """Room password-change ACK/broadcast for 6053 (sub_836CC0 L511976): char[17] ONLY (no rc).

    Also updates RoomSummary @45 plaintext password; client compares locally via strcmp.
    """
    return cstr(password, 17)


def build_5506(rc: int) -> bytes:
    """Room-master /changeentrancepw reply to 5505 (sub_722670 L392540): 4B `<i rc>` (1 = ok)."""
    return struct.pack("<i", rc)


def build_7019(score0: int, score1: int) -> bytes:
    """Final-score / end-of-match trigger (sub_A2DBC0): 8B `<2i {score0, score1}>`.

    Triggers Game -> Result transition unless `(mgr+4740) & 0x10` (free-court mode).
    """
    return struct.pack("<2i", max(0, int(score0)), max(0, int(score1)))


def build_6222(
    points: int = 0, trophies: int = 0, *, badges: Sequence[tuple[int, int]] = ()
) -> bytes:
    """Lobby/Result season points & badge summary (sub_5EC360): variable.

    `<i v22; if v22>-1: 3i; i v16; if v16>-1: 3i, i cnt(<=3), cnt*2i; i pcroom, i v25>`
    Minimal with v22=points(>=0), v16=-1: 4 + 16 + 4 + 8 = 32B.
    """
    p = bytearray(struct.pack("<i", int(points)))
    if points > -1:
        p += struct.pack("<4i", 0, 0, 0, -1)  # 3i + v16=-1
    else:
        p += struct.pack("<i", int(trophies))
        if trophies > -1:
            bg = list(badges)[:3]
            p += struct.pack("<3i", 0, 0, 0)
            p += struct.pack("<i", len(bg))
            for b0, b1 in bg:
                p += struct.pack("<2i", int(b0), int(b1))
    p += struct.pack("<2i", 0, 0)  # pcroom=0, v25=0
    return bytes(p)


def build_6220(value: int = 0) -> bytes:
    """sub_5EC410: 4B `<i>` -> CharManager+3920."""
    return struct.pack("<i", int(value))


@dataclass(frozen=True)
class MatchStatReport:
    """Validated C2S 7072 80B self-report (sub_A2A940 L744542..744583)."""

    stats14: tuple[int, ...]  # player obj +52..+104 (14 x i32: pts/reb/ast/stl/blk/...)
    play_seconds: float  # +1224 float32
    bitmasks5: tuple[int, ...]  # sub_5BA950(+672, 3/4) + sub_5BA950(+736, 0/1/2)

    @property
    def points(self) -> int:
        return self.stats14[0]


def parse_7072(p: bytes) -> MatchStatReport | None:
    """Strict 80B parser for C2S 7072 (`<14i f 5i>`). Rejects any other length or NaN/inf."""
    if len(p) != 80:
        return None
    vals = struct.unpack("<14if5i", p)
    raw_stats = vals[:14]
    fsec = float(vals[14])
    masks = tuple(int(x) for x in vals[15:20])
    if not (-1.0 <= fsec <= 86400.0):
        return None
    # Reject absurd negative counters (a few slots may be signed rating deltas >= -100).
    if any(x < -100 or x > 100000 for x in raw_stats):
        return None
    return MatchStatReport(
        stats14=tuple(int(x) for x in raw_stats),
        play_seconds=max(0.0, fsec),
        bitmasks5=masks,
    )


def build_6174(title: str, v20: int = -1, v18: int = 0) -> bytes:
    """Club/team-name change broadcast (sub_83B980, 0x0083B980, L513933): 41B.

    Prints T_MSG_MATCH_054; updates textinput_roomtitle only when v20 != -1.
    """
    return struct.pack("<ii", v20, v18) + cstr(title, 33)


def build_6176(title: str) -> bytes:
    """Room title change broadcast for C->S 6173 (sub_83BB30, 0x0083BB30, L513988): 33B char[33].

    Prints T_MSG_MATCH_054 and updates room+1751 title.
    """
    return cstr(title, 33)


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


def build_5002(
    chat_type: int, sender: str, text: bytes | str, is_gm: int = 0, extra: int = 0
) -> bytes:
    """Chat message (sub_70C350, 0x0070C350, L383685 (cursor at L383764..383779)).

    {i32 chat_type @0, u8 is_gm @4, [u32 extra @5 if chat_type==5], char[15] sender,
     u32 msg_len, char[msg_len+1] text}
    """
    raw = text.encode(ENCODING, errors="replace") if isinstance(text, str) else bytes(text)
    # Client sub_70C350 copies into Destination[1000] via strcpy -> cap at 999 bytes + NUL,
    # without leaving a dangling Big5 lead byte at byte 999 (F-21).
    raw = truncate_cp950_bytes(raw.split(b"\x00", 1)[0], 999)
    hdr = struct.pack("<iB", chat_type, 1 if is_gm else 0)
    if chat_type == 5:
        hdr += struct.pack("<I", extra & 0xFFFFFFFF)
    return hdr + cstr(sender, 15) + struct.pack("<I", len(raw)) + raw + b"\x00"


def build_8081(value: int = 0) -> bytes:
    """S->C Lobby detail-query compatibility value (4B; sub_7075E0 / sub_721EE0)."""
    return struct.pack("<i", value)


def build_8083(a: int = 0, b: int = 0, c: int = 0) -> bytes:
    """S->C Lobby detail-query compatibility values (12B; sub_707630 / sub_721EE0)."""
    return struct.pack("<iii", a, b, c)


def parse_5001_with_layout(payload: bytes) -> tuple[int, str, str, str]:
    """Parse source-audited C->S 5001 variants; return type, target, text and wire layout.

    ``text`` is the common strlen-excluding-NUL layout; ``tournament`` is the distinct
    ``sub_8A8E60 -> sub_8A8EC0`` layout whose types 4/7/12 store ``Size`` including the NUL;
    ``control`` is the fixed 8B ``sub_69C790`` report for types 6/13, not a chat message. The
    layout tag lets the handler drop unsupported tournament traffic rather than accidentally
    route its colliding numeric types into room/team or lobby chat. These are wire-shape facts
    only, not server-side semantics for those special types.
    """
    if len(payload) < 4:
        raise ValueError(f"short 5001 payload: {len(payload)}B (missing i32 type)")
    chat_type = struct.unpack_from("<i", payload, 0)[0]

    # One verified Game sender emits an 8B non-chat report for these two types. Preserve ordinary
    # string layouts for the same types when sent through the generic text helper.
    if chat_type in (6, 13) and len(payload) == 8:
        return chat_type, "", "", "control"

    # All call sites of sub_5E8D70 pass a3 != nullptr only for chat_type == 3 (whisper).
    if chat_type == 3:
        if len(payload) < 24:
            raise ValueError(f"short 5001 whisper payload: {len(payload)}B")
        target = read_cstr(payload[4:19])
        off = 23
    else:
        target = ""
        off = 8
    msg_len = struct.unpack_from("<I", payload, off - 4)[0]
    if msg_len > 1024:
        raise ValueError(f"bad 5001 text length {msg_len} (payload {len(payload)}B)")

    # Normal senders count bytes before NUL and append one terminator. The Tournament wrapper
    # counts the terminator in msg_len; accept that alternate form only for its proven types.
    if len(payload) == off + msg_len + 1:
        text_wire_len = msg_len + 1
        wire_layout = "text"
    elif chat_type in (4, 7, 12) and msg_len > 0 and len(payload) == off + msg_len:
        text_wire_len = msg_len
        wire_layout = "tournament"
    else:
        raise ValueError(f"bad 5001 text length {msg_len} for {len(payload)}B payload")
    text_wire = payload[off : off + text_wire_len]
    if not text_wire or text_wire[-1] != 0 or b"\x00" in text_wire[:-1]:
        raise ValueError("5001 text must contain exactly one trailing NUL at its declared boundary")
    text = read_cstr(text_wire)
    return chat_type, target, text, wire_layout


def parse_5001(payload: bytes) -> tuple[int, str, str]:
    """Compatibility wrapper returning (chat_type, target_name, text)."""
    chat_type, target, text, _wire_layout = parse_5001_with_layout(payload)
    return chat_type, target, text


# ---------------------------------------------------------------------------
# Stage 4: FSGameStartProcessMgr (0x11B1930, getter sub_808D30) TCP handshake
# 32100..32115 (Room layer only; docs/03-p2p-transport.md, docs/08 §2.1).
# All integers/ports on this TCP channel are little-endian; char buffers are CP950.
# ---------------------------------------------------------------------------

NET_TYPE_RAKNET = 0
NET_TYPE_ENET = 2  # role 5 (client) / 6 (server); raw UDP 0x0A prefix for punch/speed probes
# Server policy for Stage 4 upload probing. This is not a client wire-format maximum.
DEFAULT_P2P_BW_KBPS = 128
MAX_P2P_BW_KBPS = 4096
# Defensive parser/builder ceiling; production rooms contain at most six participants (so each
# 32106 list has at most five peers), but untrusted client counts must stay bounded consistently.
MAX_P2P_PEERS = 64


def validate_p2p_backend(value: object) -> int:
    """Fail fast unless a server handshake selects the implemented ENet backend (type 2)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"p2p_net_type must be integer {NET_TYPE_ENET} (got {type(value).__name__})"
        )
    if value != NET_TYPE_ENET:
        raise ValueError(
            f"unsupported P2P net_type {value}; only ENet ({NET_TYPE_ENET}) is implemented"
        )
    return value


def normalize_p2p_bw_kbps(value: object) -> int:
    """Validate the private upload-probe policy and clamp it exactly like the CLI."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"p2p_bw_kbps must be an integer (got {type(value).__name__})")
    return max(0, min(value, MAX_P2P_BW_KBPS))


@dataclass(frozen=True)
class P2PPeerEndpoint:
    """32106 entry (51B): another room member's public + local endpoints from its 32103."""

    name: str
    pub_ip: str
    pub_port: int
    loc_ip: str
    loc_port: int


@dataclass(frozen=True)
class StunReport:
    """C->S 32103 (sub_AEF220, 0x00AEF220, L836285..836330).

    Normal completion (state 1 collected 5 echoes) is 53B; seq mismatch / early failure
    paths may emit only the 5B header {u32 seq, i8 status}.
    """

    seq: int
    status: int
    pub_ip: str = ""
    pub_port: int = 0
    loc_ip: str = ""
    loc_port: int = 0
    avg_rtt: int = 0
    flag548: int = 0
    err: int = 0

    @property
    def open_nat(self) -> bool:
        """Client sets mgr+528 when observed pub == local endpoint (sub_AEC030 L835213)."""
        return bool(self.pub_ip) and self.pub_ip == self.loc_ip and self.pub_port == self.loc_port


@dataclass(frozen=True)
class PeerProbeResult:
    """One 41B entry of C->S 32107 (sub_AEF630, 0x00AEF630, L836365..836420)."""

    name: str
    obs_ip: str
    obs_port: int
    recv_cnt: int
    rtt_sum: int


def _check_len(pid: int, p: bytes, expected: int) -> None:
    if len(p) != expected:
        raise ValueError(f"pid {pid} expects {expected}B, got {len(p)}B")


def build_32100(seq: int, net_type: int = NET_TYPE_ENET, arg1: int = 0) -> bytes:
    """S->C 32100 (sub_83D2xx L514699..514716 -> sub_AEF150 L836213): 12B.

    @0 u32 seq -> mgr+276; @4 u32 arg1 -> mgr+560; @8 u32 net_type -> mgr+552
    (0=RakNet role 1/2, 2=ENet role 5/6; 1 has no plugin implementation and must not be used).
    Client immediately replies 32101{seq, 0, mgr+556}.
    """
    if (
        isinstance(net_type, bool)
        or not isinstance(net_type, int)
        or net_type not in (NET_TYPE_RAKNET, NET_TYPE_ENET)
    ):
        raise ValueError(f"unsupported net_type {net_type!r}")
    return struct.pack("<III", seq & 0xFFFFFFFF, arg1 & 0xFFFFFFFF, net_type)


def build_32102(seq: int, ip: str, port: int) -> bytes:
    """S->C 32102 (sub_83D320 L514738 -> sub_AEE230 L835824): 22B {u32 seq, char[16] ip, u16 port}.

    Client binds its UDP socket (port 0 = ephemeral, reused for the whole match), connects
    to (ip, port) as STUN/RTT target and sends 9B {'0', seq, tick} every 300ms (sub_AEC030).
    """
    return struct.pack("<I", seq & 0xFFFFFFFF) + cstr(ip, 16) + struct.pack("<H", port & 0xFFFF)


def build_32106(seq: int, peers: Sequence[P2PPeerEndpoint]) -> bytes:
    """S->C 32106 (sub_83D520 L514803 -> sub_AEE4F0/sub_AEE7D0): 8 + 51*k B.

    Entry (51B): {char[15] name, char[16] pub_ip, u16 pub_port, char[16] loc_ip, u16 loc_port}.
    Exclude the recipient itself (k == 0 finishes state 2 immediately with 32107). Production
    rooms have at most six participants (k <= 5); also enforce the shared parser ceiling so an
    accidental oversized call cannot emit a packet our 32107/32109 handlers reject.
    """
    if len(peers) > MAX_P2P_PEERS:
        raise ValueError(f"32106 peer count {len(peers)} exceeds limit {MAX_P2P_PEERS}")
    out = bytearray(struct.pack("<II", seq & 0xFFFFFFFF, len(peers)))
    for pr in peers:
        out += cstr(pr.name, 15) + cstr(pr.pub_ip, 16) + struct.pack("<H", pr.pub_port & 0xFFFF)
        out += cstr(pr.loc_ip, 16) + struct.pack("<H", pr.loc_port & 0xFFFF)
    return bytes(out)


def build_32108(seq: int, bw_kbps: int = DEFAULT_P2P_BW_KBPS) -> bytes:
    """S->C 32108 (sub_83DB10 L514955 -> sub_AEE8E0 L835972): 8B {u32 seq, u32 bw_arg}.

    The server policy defaults to DEFAULT_P2P_BW_KBPS and clamps to 0..MAX_P2P_BW_KBPS;
    values must be integer kbps (booleans/floats/strings are rejected), matching direct config,
    handshake host scoring, and CLI behavior. These are operational bounds, not client wire limits.
    mgr+532 = bw_arg (kbps): state 4 (sub_AED470 L835531) sends 200B 'a' probes to peers'
    punched endpoints for 1500ms at bw_arg*1024/8 bytes/s split across peers, then reports
    32109 with per-peer speed = 1600*recv_cnt/0.8 bits/s (sub_AEFA40 L836462).
    """
    return struct.pack("<II", seq & 0xFFFFFFFF, normalize_p2p_bw_kbps(bw_kbps))


def build_32110(
    seq: int,
    host_name: str,
    ping_bars: Sequence[tuple[str, int]] = (),
    host_missing: int = 0,
) -> bytes:
    """S->C 32110 (sub_83DC70 L514994..515172): fixed 213B UI announcement.

    {u32 seq @0, i32 host_missing @4, char[15] host_name @8,
     10 x {char[15] name, i32 ping_bar} @23}. Does NOT change the start-process state.
    """
    out = bytearray(213)
    struct.pack_into("<Ii", out, 0, seq & 0xFFFFFFFF, int(host_missing))
    out[8:23] = cstr(host_name, 15)
    for i, (nm, bar) in enumerate(list(ping_bars)[:10]):
        off = 23 + 19 * i
        out[off : off + 15] = cstr(nm, 15)
        struct.pack_into("<i", out, off + 15, max(-1, min(int(bar), 5)))
    return bytes(out)


def build_32112(
    seq: int,
    is_client: bool,
    ip: str = "",
    port: int = 0,
    *,
    port1: int = 0,
    opts: Sequence[int] = (0, 0, 0, 0),
) -> bytes:
    """S->C 32112 (sub_83E120 L515173..515358): 44B role assignment.

    {u32 seq @0, i32 nat_flag @4 (0 = become player-Host / state 5 -> 32113;
     !=0 = HSServer client / state 7-8 '5' handoff -> 32113),
     u16 port1 @8 (read into v36 but unused), char[16] ip @10, u16 port2 @26 (HSServer ctrl port),
     4 x i32 opts @28..40} -> v33[0]=rule0, v33[4]=golden_ball (passed to sub_A57800 on Host),
     v33[5]=rule_3sec (mgr+500), v33[6]=rule2 (mgr+504).
    Host binds mgr+404 (the UDP port already bound at 32102), NOT @8/@26.
    For player-hosted matches (32110 host_missing==0), connect Clients with build_32114 instead:
    CLogicLayer_Host::sub_A4BE60 only accepts Composer P2P packets and drops raw '5'.
    """
    if len(opts) != 4:
        raise ValueError("32112 opts must contain 4 int32 values")
    return (
        struct.pack("<IiH", seq & 0xFFFFFFFF, 1 if is_client else 0, port1 & 0xFFFF)
        + cstr(ip, 16)
        + struct.pack("<H4i", port & 0xFFFF, *(int(x) for x in opts))
    )


def build_32114(seq: int, ip: str, port: int) -> bytes:
    """S->C 32114 (sub_83E6C0 L515359 -> sub_AEEB40 L836041): 22B {u32 seq, char[16] ip, u16 port}.

    state 6 (sub_AEDD10 L835684): reuses mgr+404 ENet client, connects to (ip, port) and waits up
    to 5s for IsConnected -> sub_AEFE90 sends 32115{seq, 0} (-1 on timeout). This is how Clients
    join a player-elected Host (32112 @4==0); after 6025 they send Composer 1101 on this peer.
    """
    return struct.pack("<I", seq & 0xFFFFFFFF) + cstr(ip, 16) + struct.pack("<H", port & 0xFFFF)


def parse_32101(p: bytes) -> tuple[int, int, int]:
    """C->S 32101 (L514721): 12B {u32 seq, i32 code, i32 mgr_plus_556}."""
    _check_len(32101, p, 12)
    return struct.unpack("<Iii", p)


def parse_32103(p: bytes) -> StunReport:
    """C->S 32103: 53B normal, or 5B {u32 seq, nonzero i8 status} on early abort."""
    if len(p) == 5:
        seq, status = struct.unpack("<Ib", p)
        if status == 0:
            raise ValueError("5B 32103 early-abort form requires a non-zero status")
        return StunReport(seq=seq, status=status)
    if len(p) != 53:
        raise ValueError(f"pid 32103 expects 53B (or 5B abort), got {len(p)}B")
    seq, status = struct.unpack_from("<Ib", p, 0)
    pub_ip = read_cstr(p[5:21])
    pub_port = struct.unpack_from("<H", p, 21)[0]
    loc_ip = read_cstr(p[23:39])
    loc_port = struct.unpack_from("<H", p, 39)[0]
    avg_rtt, flag548, err = struct.unpack_from("<iii", p, 41)
    return StunReport(seq, status, pub_ip, pub_port, loc_ip, loc_port, avg_rtt, flag548, err)


def parse_32107(p: bytes) -> tuple[int, int, list[PeerProbeResult]]:
    """C->S 32107 (sub_AEF630 L836365..836420): 12 + 41*k B {u32 seq, i32 dt, i32 k, entries}."""
    if len(p) < 12:
        raise ValueError(f"short 32107 payload: {len(p)}B")
    seq, dt, k = struct.unpack_from("<Iii", p, 0)
    if k < 0 or k > MAX_P2P_PEERS or len(p) != 12 + 41 * k:
        raise ValueError(f"bad 32107 count {k} for {len(p)}B")
    out: list[PeerProbeResult] = []
    for i in range(k):
        off = 12 + 41 * i
        name = read_cstr(p[off : off + 15])
        obs_ip = read_cstr(p[off + 15 : off + 31])
        obs_port = struct.unpack_from("<H", p, off + 31)[0]
        recv_cnt, rtt_sum = struct.unpack_from("<ii", p, off + 33)
        out.append(PeerProbeResult(name, obs_ip, obs_port, recv_cnt, rtt_sum))
    return seq, dt, out


def parse_32109(p: bytes) -> tuple[int, list[tuple[str, int]]]:
    """C->S 32109 (sub_AEFA40 L836420..836475): 8 + 19*k B {u32 seq, i32 k, k x {char[15] name, i32 speed}}."""
    if len(p) == 4:  # seq-mismatch fallback in sub_83DB10 L514975 sends {u32 0}
        seq = struct.unpack_from("<I", p, 0)[0]
        return seq, []
    if len(p) < 8:
        raise ValueError(f"short 32109 payload: {len(p)}B")
    seq, k = struct.unpack_from("<Ii", p, 0)
    if k < 0 or k > MAX_P2P_PEERS or len(p) != 8 + 19 * k:
        raise ValueError(f"bad 32109 count {k} for {len(p)}B")
    out = []
    for i in range(k):
        off = 8 + 19 * i
        out.append((read_cstr(p[off : off + 15]), struct.unpack_from("<i", p, off + 15)[0]))
    return seq, out


def parse_32113(p: bytes) -> tuple[int, int, int]:
    """C->S 32113 (sub_AEFD10 L836476): 10B {u32 seq, i32 res, u16 port}.

    res: 0 = ready; -1 = Host bind timeout (8s); -2 = state 7 '5' handoff timeout (8s);
    -3 = state 8 reconnect timeout (5s).
    """
    _check_len(32113, p, 10)
    seq, res, port = struct.unpack("<IiH", p)
    return seq, res, port


def parse_32115(p: bytes) -> tuple[int, int]:
    """C->S 32115 (sub_AEFE90 L836504): 8B {u32 seq, i32 res} (0 = connected, -1 = timeout)."""
    _check_len(32115, p, 8)
    return struct.unpack("<Ii", p)


def compose_p2p(pid: int, payload: bytes = b"") -> bytes:
    """CPacketComposer wire frame placed after transport byte 0xD1 (docs/03 §6).

    5B header {u8 sum(bytes[1..]), u16 id LE, u16 len LE} + payload (max 0x4000 total).
    """
    if not (0 <= pid <= 0xFFFF):
        raise ValueError(f"p2p pid out of range: {pid}")
    if len(payload) > 0x4000 - 5:
        raise ValueError(f"p2p payload {len(payload)}B exceeds 16384B composer buffer")
    frame = bytearray(5 + len(payload))
    struct.pack_into("<HH", frame, 1, pid, len(payload))
    frame[5:] = payload
    frame[0] = sum(frame[1:]) & 0xFF
    return bytes(frame)


def decompose_p2p(frame: bytes) -> tuple[int, bytes]:
    """Validate and unpack a CPacketComposer frame (sub_C6EF10, 0x00C6EF10, L1022517)."""
    if not (5 <= len(frame) <= 0x4000):
        raise ValueError(f"bad composer frame length {len(frame)}")
    if (sum(frame[1:]) & 0xFF) != frame[0]:
        raise ValueError("composer checksum mismatch")
    pid, length = struct.unpack_from("<HH", frame, 1)
    if length + 5 != len(frame):
        raise ValueError(f"composer length field {length} != {len(frame) - 5}")
    return pid, bytes(frame[5:])
