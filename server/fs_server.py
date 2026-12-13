#!/usr/bin/env python3
"""Minimal connectable FreeStyle TW 2013-04-16 TCP server (login -> channel -> lobby -> room).

Implements:
  * Plaintext handshake 10 / 11 / 12 + encrypted CTCPPacketCoder framing (docs/01)
  * Context-dependent 1004 (Login / Channel / Lobby) + 1003 / 1023 / 15001 (docs/02, docs/06)
  * Character slots 6134->6135->(6099<->6100), M-16 creation 8716/8051/8043/8036/6201, and
    fresh-connection Slot C re-auth 1031->1024 (docs/02, docs/06)
  * Channel list 6008{tab}->6007 (78B entries) + optional 8740 (docs/06)
  * Enter channel 15401{account}->15402->6010{ch_id,17B}->6009 (39B Slot B redirect) (docs/06)
  * Channel/mode entry 9184->9185 (24B Slot C redirect)
  * Server-switch chain 6121->6122->6081->6082 + post-reconnect 6385->1024 (+ 6017)
  * Lobby room list 8001->8002 (20B begin / 101B upsert / 8B remove / 4B end) (docs/07)
  * Room create/join 8005->8006 (13B), deferred init on C->S 6018 / 8023 -> 8024 (105B),
    6041 (map), 6033 (24B mode), 6017 (room rosters & 43B op=2 updates) (docs/07)
  * Room chat (5001 type=9 room / type=4 team-only -> 5002), team switch 6020->6021+6017(op=2),
    ready 15301->6017(op=2), start 6022->32100..32115 P2P handshake (ENet STUN on UDP) ->
    6025(0) handoff to CLogicLayer_GamePlayGround (docs/03, docs/07; --no-p2p-handshake for
    direct 6025 in TCP-only tests), leave 8007/4001/8063->4002(0) valid in Room & Game (F-36)
  * Heartbeat 20000->20001 and client send-error report 32118 logging
  * M-14 SQLite persistence + PBKDF2-HMAC-SHA256 auth (server/storage.py, docs/06 §8)

Single-port mode (default): Slot B and Slot C point back to --advertise-ip:--port; the
server distinguishes a fresh login from a redirected lobby connection by the first packet
(1003/1023/15001 vs 6385). Optional --game-port advertises a separate listener port.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import ipaddress
import json
import logging
import math
import os
import secrets
import struct
import time
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Optional, Sequence

from server.catalog import (
    MAX_6068_PER_PACKET,
    MAX_OWNED_ITEMS,
    MAX_SKILL_SLOTS,
    MYITEM_PAGE_SIZE,
    SKILL_PAGE_SIZE,
    Catalog,
    channel_matches_kind,
    load_catalog,
    load_catalog_with_policy,
)
from server.p2p_enet import (
    MAX_CONFIGURED_PEERS,
    MAX_PEER_IDLE_TIMEOUT,
    MAX_PEERS,
    MAX_RETRANSMIT_INTERVAL,
    MAX_RETRANSMIT_RETRIES,
    MAX_UNESTABLISHED_IDLE_TIMEOUT,
    MAX_UNESTABLISHED_PER_IP,
    MIN_RETRANSMIT_INTERVAL,
    PEER_IDLE_TIMEOUT,
    RETRANSMIT_INTERVAL,
    RETRANSMIT_MAX,
    UNESTABLISHED_IDLE_TIMEOUT,
    ENetStunProtocol,
    validate_enet_settings,
)
from server.p2p_relay import (
    MAX_RELAY_IDLE_TIMEOUT,
    MAX_RELAY_PAIRS,
    MIN_RELAY_IDLE_TIMEOUT,
    P2PRelayManager,
    validate_p2p_advertise_ip,
    validate_relay_settings,
)
from server.protocol import (
    AUTO_NAME_FALLBACK_TEMPLATE,
    CHAR_POSITION_IDS,
    CHAR_TYPE_IDS,
    CLIENT_VERSION,
    DEFAULT_BAN_REASON,
    DEFAULT_CHAR_HEIGHT_CM,
    DEFAULT_CHAR_NAME,
    DEFAULT_CHAR_POSITION,
    DEFAULT_CHAR_TYPE,
    DEFAULT_GENERIC_CHAR_NAME,
    DEFAULT_NEW_CHAR_BP,
    DEFAULT_NEW_CHAR_SP,
    DEFAULT_P2P_BW_KBPS,
    ENCODING,
    MAX_CHANNEL_COUNT,
    MAX_CHAR_HEIGHT_CM,
    MAX_CHAR_LEVEL,
    MAX_CHAR_NAME_BYTES,
    MAX_CHARACTER_SLOTS,
    MAX_CURRENCY_I32,
    MAX_OWNED_SKILLS,
    MAX_P2P_BW_KBPS,
    MAX_ROOM_NO,
    MIN_CHAR_HEIGHT_CM,
    NET_TYPE_ENET,
    ROOM_TITLE_TEMPLATE,
    SPECIAL_EFFECT_ITEMS,
    SYSTEM_SPEAKER_NAME,
    ChannelInfo,
    ChannelLoad,
    CharSummary,
    MatchStatReport,
    OwnedItem,
    RoomSummary,
    TCPPacketCoder,
    build_1004_channel,
    build_1004_error,
    build_1004_login,
    build_1024,
    build_3002_begin,
    build_3002_end,
    build_3002_remove,
    build_3002_upsert,
    build_3008,
    build_4002,
    build_4006,
    build_4016_unlock,
    build_5002,
    build_5506,
    build_6007_channels,
    build_6009,
    build_6011,
    build_6017_add_user,
    build_6017_mark_dirty,
    build_6017_remove,
    build_6017_sweep,
    build_6017_update_room_user,
    build_6021,
    build_6025,
    build_6033,
    build_6039_for_char,
    build_6039_not_found,
    build_6041,
    build_6054,
    build_6062,
    build_6064,
    build_6066,
    build_6068_chunk,
    build_6068_marker,
    build_6070_buy,
    build_6070_myitem_chain,
    build_6077,
    build_6080,
    build_6082,
    build_6096,
    build_6100,
    build_6102,
    build_6106,
    build_6108,
    build_6114,
    build_6116,
    build_6118,
    build_6122,
    build_6135,
    build_6168_no_mentor,
    build_6174,
    build_6176,
    build_6212,
    build_6214,
    build_6220,
    build_6222,
    build_8002_begin,
    build_8002_end,
    build_8002_remove,
    build_8002_upsert,
    build_8006,
    build_8024,
    build_8037_sub0,
    build_8037_sub1,
    build_8037_sub2,
    build_8037_sub5,
    build_8039,
    build_8044,
    build_8052,
    build_8081,
    build_8083,
    build_8308,
    build_8498,
    build_8711,
    build_8717,
    build_8751,
    build_9185,
    build_15402,
    build_40000,
    build_game_end,
    build_handshake_11,
    char_name_error_code,
    cstr,
    decode_plain_header,
    default_items,
    encode_plain,
    exp_for_next_level,
    iter_unique_char_name_suffixes,
    normalize_currency_i32,
    normalize_p2p_bw_kbps,
    parse_4003_room_invite,
    parse_5001_with_layout,
    parse_6038_query,
    parse_7072,
    parse_15001_request,
    parse_32118,
    parse_login_request,
    read_cstr,
    truncate_cp950_bytes,
    truncate_cp950_text,
    validate_account_name,
    validate_char_name,
    validate_p2p_backend,
    validate_room_preview_map_id,
)
from server.start_handshake import GameStartHandshake
from server.storage import (
    DEFAULT_PBKDF2_ITERS,
    INITIAL_ACCOUNT_UID,
    INITIAL_ITEM_UID,
    MAX_PBKDF2_ITERS,
    MIN_PBKDF2_ITERS,
    AccountIdentityConflictError,
    AccountStore,
    hash_password,
    normalize_pbkdf2_iterations,
    password_bytes,
    verify_password,
)

LOG = logging.getLogger("fs_server")

# sub_5E77E0 (0x005E77E0, L254610) pops into an 8196-byte stack buffer with no size arg.
MAX_S2C_PAYLOAD = 8192
# Local default cap for encrypted C->S payload (largest statically sized client send is 20002=2049B).
# It is an operator resource policy, not a proven stock-server/wire maximum. The codec's encrypted
# length field is u16, so 0xFFFF is a representational ceiling only, not a claim that such a frame
# is accepted by the stock client/server. Checked before reading body (F-22).
MAX_C2S_PAYLOAD = 16 * 1_024
MAX_C2S_PAYLOAD_FIELD_VALUE = 0xFFFF
# Sub-window for reading a frame body once its 8B header arrived (slow-drip guard, F-22).
C2S_BODY_TIMEOUT = 10.0

# Local TCP admission/resource policy (not an official server capacity or wire limit).
DEFAULT_MAX_TCP_CONNECTIONS = 1_024
MAX_CONFIGURED_TCP_CONNECTIONS = 65_536
DEFAULT_TCP_BACKLOG = 100  # asyncio's historical default, now explicit; OS may clamp it.
MAX_TCP_BACKLOG = 65_535
TCP_STREAM_READER_LIMIT = 16 * 1_024  # asyncio pause/resume watermark, not a packet-size limit.

# Fresh-login / registration protection. Every attempt reaching authenticate_login consumes
# one per-source-IP token, including bad passwords, invalid/unknown accounts, and open-mode logins;
# token-based layer re-auth does not call this gate. These are operator-tunable private-service
# defaults, not stock-client or official server limits.
DEFAULT_AUTH_ATTEMPTS_PER_MINUTE = 60  # 0 disables the source-IP token bucket.
MAX_AUTH_ATTEMPTS_PER_MINUTE = 1_000_000
DEFAULT_AUTH_ATTEMPT_BURST = 64
MAX_AUTH_ATTEMPT_BURST = 65_536
DEFAULT_AUTH_KDF_CONCURRENCY = 4
MAX_AUTH_KDF_CONCURRENCY = 32
AUTH_RATE_LIMIT_MAX_IPS = 4_096  # bounded LRU; churn can evict old per-IP history.


def _validate_int_setting(name: str, value: object, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer in {minimum}..{maximum} (got {value!r})")
    return value


def _validate_port(name: str, value: object, *, allow_none: bool = False) -> Optional[int]:
    if value is None and allow_none:
        return None
    return _validate_int_setting(name, value, 0, 0xFFFF)


def _validate_finite_number(
    name: str,
    value: object,
    *,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
) -> float:
    """Reject bools, coercions, infinities and NaNs before policy math or timer scheduling."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    try:
        number = float(value)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite number") from exc
    if not math.isfinite(number):
        raise ValueError(f"{name} must be a finite number")
    if minimum is not None and number < minimum:
        raise ValueError(f"{name} must be at least {minimum} (got {number})")
    if maximum is not None and number > maximum:
        raise ValueError(f"{name} must be no greater than {maximum} (got {number})")
    return number


def _validate_config_path(name: str, value: object) -> str:
    try:
        path = os.fspath(value)  # accept pathlib.Path for direct ServerConfig callers
    except TypeError as exc:
        raise ValueError(f"{name} must be a text path") from exc
    if not isinstance(path, str) or "\x00" in path:
        raise ValueError(f"{name} must be a NUL-free text path")
    return path


def _normalize_initial_balance(name: str, value: object) -> int:
    """Keep the existing negative-to-zero policy and require a non-overflowing wire i32."""
    return normalize_currency_i32(value, name=name)


def validate_tcp_resource_settings(max_connections: object, backlog: object) -> tuple[int, int]:
    """Validate finite local TCP admission and listen-backlog settings."""
    return (
        _validate_int_setting(
            "max_tcp_connections", max_connections, 1, MAX_CONFIGURED_TCP_CONNECTIONS
        ),
        _validate_int_setting("tcp_backlog", backlog, 1, MAX_TCP_BACKLOG),
    )


def validate_auth_resource_settings(
    attempts_per_minute: object,
    burst: object,
    kdf_concurrency: object,
) -> tuple[int, int, int]:
    """Validate login throttle and PBKDF2 worker-concurrency settings."""
    return (
        _validate_int_setting(
            "auth_attempts_per_minute",
            attempts_per_minute,
            0,
            MAX_AUTH_ATTEMPTS_PER_MINUTE,
        ),
        _validate_int_setting("auth_attempt_burst", burst, 1, MAX_AUTH_ATTEMPT_BURST),
        _validate_int_setting(
            "max_auth_kdf_concurrency", kdf_concurrency, 1, MAX_AUTH_KDF_CONCURRENCY
        ),
    )


def normalize_cli_max_c2s_payload(value: object) -> int:
    """Apply the historical 1 KiB CLI floor and reject values beyond the encrypted u16 field."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"must be an integer (got {value!r})")
    if value > MAX_C2S_PAYLOAD_FIELD_VALUE:
        raise ValueError(
            f"must not exceed the u16 length-field ceiling {MAX_C2S_PAYLOAD_FIELD_VALUE}; "
            "this is a representational bound, not an official packet-size limit"
        )
    return max(1024, value)


def _canonical_rate_limit_ip(peer_ip: str) -> str:
    """Share one bucket for IPv4 and IPv4-mapped IPv6 representations of the same peer."""
    try:
        address = ipaddress.ip_address(peer_ip.split("%", 1)[0])
    except (AttributeError, ValueError):
        return str(peer_ip)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return address.compressed


class AuthAttemptLimiter:
    """Bound fresh-login attempts per canonical source IP with an LRU token bucket.

    The map is capped because connection churn can present arbitrarily many addresses over time.
    This is a local abuse-control layer, not account authentication, NAT identity, or a DDoS shield.
    """

    def __init__(
        self,
        attempts_per_minute: int = DEFAULT_AUTH_ATTEMPTS_PER_MINUTE,
        burst: int = DEFAULT_AUTH_ATTEMPT_BURST,
        *,
        max_entries: int = AUTH_RATE_LIMIT_MAX_IPS,
    ) -> None:
        self.attempts_per_minute = _validate_int_setting(
            "auth_attempts_per_minute",
            attempts_per_minute,
            0,
            MAX_AUTH_ATTEMPTS_PER_MINUTE,
        )
        self.burst = _validate_int_setting("auth_attempt_burst", burst, 1, MAX_AUTH_ATTEMPT_BURST)
        self.max_entries = _validate_int_setting("max_entries", max_entries, 1, 1_000_000)
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()

    @property
    def tracked_ips(self) -> int:
        return len(self._buckets)

    def allow(self, peer_ip: str, *, now: float | None = None) -> bool:
        if self.attempts_per_minute == 0:
            return True
        current = time.monotonic() if now is None else float(now)
        key = _canonical_rate_limit_ip(peer_ip)
        bucket = self._buckets.get(key)
        if bucket is None:
            tokens, updated = float(self.burst), current
        else:
            tokens, updated = bucket
            elapsed = max(0.0, current - updated)
            tokens = min(
                float(self.burst),
                tokens + elapsed * self.attempts_per_minute / 60.0,
            )
            updated = max(updated, current)
        if tokens < 1.0:
            self._buckets[key] = (tokens, updated)
            self._buckets.move_to_end(key)
            return False
        self._buckets[key] = (tokens - 1.0, updated)
        self._buckets.move_to_end(key)
        while len(self._buckets) > self.max_entries:
            self._buckets.popitem(last=False)
        return True


# Handlers allowed before an account is bound. Everything else REQUIRES authentication
# (closes unauthenticated guest/backdoor paths in 6010/6099/6134/9184/etc., F-17/F-22).
PRE_AUTH_PIDS: frozenset[int] = frozenset({1003, 1023, 1031, 15001, 6385, 20000, 20002, 32118})

# Stage whitelist for state-mutating or layer-specific replies (conservative: PIDs not
# listed here are still auth-gated and checked inside their handlers). Stage-mismatch
# packets from authenticated clients are dropped (in-flight during layer transitions).
_LOBBY_LIKE = frozenset({"lobby"})
_SHOP_STAGES = frozenset({"itemshop", "myitemshop", "skillshop", "myskillshop"})
_LOBBY_OR_SHOP = _LOBBY_LIKE | _SHOP_STAGES
_ROOM_LIKE = frozenset({"room", "game"})
_CHANNEL_STAGE = frozenset({"channel_select"})
_IN_GAME = frozenset({"game"})
STAGE_ALLOW: dict[int, frozenset[str]] = {
    1003: frozenset({"connected"}),
    1023: frozenset({"connected"}),
    15001: frozenset({"connected"}),
    6385: frozenset({"connected"}),
    3407: frozenset({"connected", "channel_select", "lobby"}),
    6134: frozenset({"channel_select"}),
    6099: frozenset({"channel_select"}),
    6008: frozenset({"channel_select"}),
    15401: frozenset({"channel_select"}),
    6010: frozenset({"channel_select"}),
    8740: frozenset({"channel_select"}),
    9184: frozenset({"channel_select"}),
    1031: frozenset({"connected", "channel_select"}),
    # M-16 real create-char flow (Channel Win8 -> Win9) & M-18 delete/lock/gates.
    8716: _CHANNEL_STAGE,
    8051: _CHANNEL_STAGE,
    8043: _CHANNEL_STAGE,
    8036: _CHANNEL_STAGE,
    6201: _CHANNEL_STAGE,
    8038: _CHANNEL_STAGE,
    6211: _CHANNEL_STAGE,
    8310: _CHANNEL_STAGE,
    6393: _CHANNEL_STAGE,
    8307: _CHANNEL_STAGE,
    # M-11 shop stages (F-19: shops get their own stage, NOT lobby presence).
    6012: _LOBBY_OR_SHOP,  # Room/Game have NO 6011 handler (F-35)
    6061: _LOBBY_OR_SHOP,
    6063: frozenset({"itemshop", "myitemshop"}),
    6101: frozenset({"lobby", "skillshop", "myskillshop"}),
    6095: frozenset({"lobby", "itemshop"}),
    6065: frozenset(
        {"myitemshop", "room"}
    ),  # 6214 success refreshes MyItemShop, incl. Room quick-bag overlay
    6213: frozenset(
        {"myitemshop", "room"}
    ),  # one-way item lock from MyItemShop, incl. Room quick bag
    6067: _LOBBY_OR_SHOP,
    6069: frozenset({"itemshop", "myitemshop"}),
    6079: frozenset({"itemshop"}),
    6105: frozenset({"skillshop"}),
    6107: frozenset({"skillshop"}),
    6113: frozenset({"myskillshop"}),
    6115: frozenset({"myskillshop"}),
    6117: frozenset({"myskillshop"}),
    6119: frozenset({"myskillshop"}),
    # M-19 ActionSlot read-only queries: 6880 is the fifth SkillShop tab; the other
    # list/refresh requests are emitted by the MySkillShop ActionSlot panel.
    6880: frozenset({"skillshop"}),
    6886: frozenset({"myskillshop"}),
    6888: frozenset({"myskillshop"}),
    6890: frozenset({"myskillshop"}),
    6897: frozenset({"myskillshop"}),
    6038: _LOBBY_OR_SHOP | _ROOM_LIKE,
    7072: frozenset({"game", "room"}),
    6016: _LOBBY_LIKE,
    6167: _LOBBY_LIKE,
    7415: _LOBBY_LIKE,
    8001: _LOBBY_LIKE,
    8029: _LOBBY_LIKE,
    # M-19 / D-19: new `button_Filter_new` tab (3001->3002, 3007->3008) + 3002 per-packet 3450 ack.
    3001: _LOBBY_LIKE,
    3007: _LOBBY_LIKE,
    3450: _LOBBY_LIKE,
    # M-19: Room quick-inventory unequip/equip (5060->5061) & master observer toggle (8750->8751).
    5060: frozenset({"room", "myitemshop"}),
    8750: frozenset({"room"}),
    # ClubLobby (sub_645C50 / sub_64E770) also runs under stage="lobby". Game event 17
    # (sub_69F880, FreeCourt/M-12) has no 8006 S2C handler anyway, so keep 8005 lobby-only.
    8005: _LOBBY_LIKE,
    8080: _LOBBY_LIKE,
    8082: _LOBBY_LIKE,
    4015: frozenset({"game"}),
    4131: frozenset({"game"}),
    7051: frozenset({"game"}),
    7064: _IN_GAME,
    7065: _IN_GAME,
    8213: frozenset({"game"}),
    8263: frozenset({"game"}),
    8802: frozenset({"game"}),
    8063: frozenset({"game"}),
    6022: frozenset({"room"}),
    6020: frozenset({"room"}),
    15301: frozenset({"room"}),
    6032: frozenset({"room"}),
    6040: frozenset({"room"}),
    6173: frozenset({"room"}),
    6175: frozenset({"room"}),
    4003: frozenset({"room"}),
    6046: frozenset({"room"}),
    # F-38: Lobby /kick (sub_702D30 L380982..381005, GM/PCBang-gated locally) sends the exact
    # same 15B 5503 as Room /kick (sub_825E40 L506192); restricting to "room" dropped it.
    5503: frozenset({"lobby", "room"}),
    5507: _LOBBY_LIKE,
    8007: _ROOM_LIKE,
    4001: _LOBBY_OR_SHOP | _ROOM_LIKE,  # 8007+4001 may arrive on the same click
    6053: frozenset({"room"}),  # F-26 button_change_pass
    5505: _LOBBY_OR_SHOP | _ROOM_LIKE,  # F-27 /changeentrancepw
    40002: _LOBBY_OR_SHOP | _ROOM_LIKE,  # F-27 GM /rt <name>
}

# 6025 non-zero code outside {-1,-2,-3,-4,-5,-6,-7,-10}: sub_818590 resets Room+1853=0 and
# re-enables button_gamestart (L499024..499041) WITHOUT popping a misleading NET_012 dialog
# (F-33/F-41); the precise rejection reason is delivered via 5002 type=9 room chat.
START_REJECT_UNLOCK = -8

# Private-server policy for C->S 6040{dir +-1} (button_map_left/right, sub_81BD40 L500701).
# The static sender confirms direction values only; it does not establish this tuple as the
# official full/legal map pool. String-table map names (sub_5EAED0/sub_5EB090) and the
# 6041 nonzero map check (sub_81BAC0 L500326) are not a complete asset/legality whitelist.
# 20/21/30/31 are observer/special variants in client assets. Operators may override this
# local cycle with --room-maps; the default is retained for compatibility, not officiality.
DEFAULT_ROOM_MAPS: tuple[int, ...] = (
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    10,
    11,
    12,
    13,
    14,
    15,
    16,
    17,
)


def validate_room_maps(map_ids: Sequence[int]) -> tuple[int, ...]:
    """Validate a non-empty, unique private map cycle using the client's preview i16 bound."""
    if isinstance(map_ids, (str, bytes, bytearray)):
        raise ValueError("room_maps must be a sequence of integer map IDs")
    try:
        values = tuple(map_ids)
    except TypeError as exc:
        raise ValueError("room_maps must be a sequence of integer map IDs") from exc
    if not values:
        raise ValueError("room_maps must contain at least one map ID")
    out: list[int] = []
    seen: set[int] = set()
    for pos, map_id in enumerate(values):
        if isinstance(map_id, bool) or not isinstance(map_id, int):
            raise ValueError(f"room_maps[{pos}] must be an integer (got {type(map_id).__name__})")
        try:
            value = validate_room_preview_map_id(map_id)
        except ValueError as exc:
            raise ValueError(f"room_maps[{pos}] invalid: {exc}") from exc
        if value in seen:
            raise ValueError(f"room_maps contains duplicate map_id={value}")
        seen.add(value)
        out.append(value)
    return tuple(out)


def validate_default_char_template(
    char_type: int, position: int, height: int
) -> tuple[int, int, int]:
    """Validate the private compatibility template used only for automatic first characters."""
    fields: tuple[tuple[str, int, Sequence[int]], ...] = (
        ("default_char_type", char_type, CHAR_TYPE_IDS),
        ("default_char_position", position, CHAR_POSITION_IDS),
        (
            "default_char_height",
            height,
            range(MIN_CHAR_HEIGHT_CM, MAX_CHAR_HEIGHT_CM + 1),
        ),
    )
    for label, value, choices in fields:
        if isinstance(value, bool) or not isinstance(value, int) or value not in choices:
            if label == "default_char_height":
                allowed = f"{MIN_CHAR_HEIGHT_CM}..{MAX_CHAR_HEIGHT_CM}"
            else:
                allowed = ",".join(map(str, choices))
            raise ValueError(f"{label} must be one of {allowed} (got {value!r})")
    return char_type, position, height


# M-16 client-submitted height tolerance. The create UI advertises 160..200 cm; this broader
# 120..220 acceptance window and fallback are retained private compatibility policy, not a
# verified official server rule.
CREATE_CHAR_HEIGHT_INPUT_MIN_CM = 120
CREATE_CHAR_HEIGHT_INPUT_MAX_CM = 220


def normalize_create_char_height_cm(height: int) -> int:
    """Fallback malformed Win9 heights, then clamp to the client-visible creation interval."""
    if (
        isinstance(height, bool)
        or not isinstance(height, int)
        or not CREATE_CHAR_HEIGHT_INPUT_MIN_CM <= height <= CREATE_CHAR_HEIGHT_INPUT_MAX_CM
    ):
        height = DEFAULT_CHAR_HEIGHT_CM
    return max(MIN_CHAR_HEIGHT_CM, min(MAX_CHAR_HEIGHT_CM, height))


# Generic operational ceiling for the TCP/P2P wait phases and P2P result watchdog.
# The existing ENet peer and UDP relay TTL policies use the same one-day ceiling; this is a
# local timer/resource bound, not a client wire-protocol limit.
MIN_SERVER_TIMEOUT_SEC = 0.1
MAX_SERVER_TIMEOUT_SEC = 86_400.0


def _validate_server_timeout(
    name: str,
    value: object,
    *,
    allow_zero: bool = False,
) -> float:
    """Strict validation for public ServerConfig timer/resource values before startup."""
    minimum = 0.0 if allow_zero else MIN_SERVER_TIMEOUT_SEC
    try:
        return _validate_finite_number(
            name,
            value,
            minimum=minimum,
            maximum=MAX_SERVER_TIMEOUT_SEC,
        )
    except ValueError as exc:
        raise ValueError(
            f"{name} must be a finite number in {minimum}..{MAX_SERVER_TIMEOUT_SEC}s"
        ) from exc


def _normalize_cli_timeout(value: float, option: str, *, allow_zero: bool = False) -> float:
    """Keep historical lower-bound clamping while rejecting non-finite/unsafe CLI values."""
    minimum = 0.0 if allow_zero else MIN_SERVER_TIMEOUT_SEC
    if not math.isfinite(value):
        raise SystemExit(f"{option} must be finite and no greater than {MAX_SERVER_TIMEOUT_SEC}s")
    if value > MAX_SERVER_TIMEOUT_SEC:
        raise SystemExit(f"{option} must be no greater than {MAX_SERVER_TIMEOUT_SEC}s")
    return max(minimum, float(value))


@dataclass
class ServerConfig:
    host: str = "0.0.0.0"
    port: int = 10001
    advertise_ip: str = "127.0.0.1"
    game_port: Optional[int] = None  # None = single-port mode
    # Finite global admission cap shared across Login/Channel and optional game listeners.
    max_tcp_connections: int = DEFAULT_MAX_TCP_CONNECTIONS
    tcp_backlog: int = DEFAULT_TCP_BACKLOG  # kernel pending-accept queue; OS may clamp
    handshake_timeout: float = 10.0
    idle_timeout: float = 180.0
    strict_version: bool = True
    reject_duplicate: bool = False
    spawn_lobby_avatar: bool = True
    default_char_name: str = DEFAULT_CHAR_NAME
    # M-16: when False, new accounts start with 0 characters and use Win8/Win9 creation.
    auto_create_char: bool = True
    # H-03: private policy for the compatibility auto-created starter only (not official defaults).
    default_char_type: int = DEFAULT_CHAR_TYPE
    default_char_position: int = DEFAULT_CHAR_POSITION
    default_char_height: int = DEFAULT_CHAR_HEIGHT_CM
    # H-16: operator may lower the creation cap, never exceed the client's three visible slots.
    max_characters_per_account: int = MAX_CHARACTER_SLOTS
    # H-11: per-character starting currency (explicitly written on every character creation).
    initial_bp: int = DEFAULT_NEW_CHAR_BP
    initial_sp: int = DEFAULT_NEW_CHAR_SP
    # H-02 / H-20: optional JSON channel table (1..10 channels; validated at startup).
    channels_json: str = ""
    # H-30: optional strict per-item/skill private price and requirement overrides.
    shop_policy_json: str = ""
    room_max_players: int = 6  # 2 (1v1), 4 (2v2), 6 (3v3)
    default_map: int = 1
    # H-27: operator-configurable private 6040 cycle; never presented as the official map pool.
    room_maps: tuple[int, ...] = DEFAULT_ROOM_MAPS
    allow_solo_start: bool = True  # allow StartGame without two non-empty balanced teams
    # Clients with effective m_Readybutton == 0 have no Ready button and do not send 15301.
    # Runtime defaults/effective values are unverified; keep server-side Ready enforcement opt-in.
    require_ready: bool = False
    # Accounts allowed to use 40001 GM/debug commands (CLI --gm-account, repeatable).
    # Empty by default: nobody can mutate level/BP/SP via 40001.
    gm_accounts: frozenset[str] = frozenset()
    # Allow tokenless 1023 fallback and a single-pending 0B 6385 re-auth from non-loopback IPs.
    # Loopback always permits local bring-up; remote 6385 remains ambiguous if multiple accounts
    # are pending, even with this opt-in. This flag is a compatibility risk acceptance, not auth.
    allow_insecure_reauth: bool = False
    # F-43: open-mode fresh logins are loopback-only unless an operator explicitly opts in.
    # Credentialed 1003 redirects/re-authentication remain governed by their ticket/token checks.
    allow_remote_open_login: bool = False
    redirect_ttl: float = 60.0
    # >0: automatically end a started match after SEC seconds via S->C 8107 (-> Room).
    # Useful for real-client Room -> Game -> Room smoke tests before Stage 4 ball logic exists.
    game_duration: float = 0.0
    # Stage 4 (M-01): run 32100..32115 on every member before broadcasting 6025{0}.
    # Disable only for TCP-only smoke tests that never simulate the P2P handshake.
    p2p_handshake: bool = True
    # UDP port for the ENet 1.1-variant STUN/RTT endpoint (32102). None = port + 1
    # (0 when --port is 0 so tests get an ephemeral port); -1 disables the UDP listener.
    p2p_port: Optional[int] = None
    p2p_advertise_ip: str = ""  # empty = advertise_ip
    p2p_net_type: int = NET_TYPE_ENET  # only ENet (2) has a verified Python STUN endpoint so far
    p2p_bw_kbps: int = DEFAULT_P2P_BW_KBPS  # server policy; 32108 @4 is kbps
    # H-14 ENet maintenance / resource-policy knobs; defaults preserve the audited baseline.
    p2p_enet_retransmit_interval: float = RETRANSMIT_INTERVAL
    p2p_enet_retransmit_max: int = RETRANSMIT_MAX
    p2p_enet_peer_idle_timeout: float = PEER_IDLE_TIMEOUT
    p2p_enet_max_peers: int = MAX_PEERS
    p2p_enet_max_unestablished_per_ip: int = MAX_UNESTABLISHED_PER_IP
    p2p_enet_unestablished_idle_timeout: float = UNESTABLISHED_IDLE_TIMEOUT
    p2p_init_timeout: float = 8.0
    p2p_stun_timeout: float = 12.0
    p2p_punch_timeout: float = 10.0
    p2p_speed_timeout: float = 5.0
    p2p_host_timeout: float = 10.0
    p2p_client_timeout: float = 16.0
    # Once the Host reaches state 14 (sends 7012/6200), force-end the match via 8107 after
    # SEC seconds even if some clients never click button_goroom in CInterfaceLayer_Result.
    p2p_result_timeout: float = 45.0
    # Transparent server-side UDP relay when direct 32106->32107 punching fails in BOTH
    # directions between the elected Host and a Client (symmetric NAT / blocked hairpin).
    p2p_relay: bool = True
    p2p_relay_max_pairs: int = 256
    p2p_relay_idle_timeout: float = 180.0
    # M-14 persistence & authentication. Empty db_path = in-memory only (unit-test default);
    # CLI defaults --db-path to server/data/fs_server.db so real launches persist by default.
    db_path: str = ""
    # "register": first fresh 1003 binds @85 password (PBKDF2-HMAC-SHA256); later logins must
    #   match or get 1004(-3) T_MSG_NET_008 (sub_72AF20 L396559).
    # "open":     accept any password (development bring-up only).
    # "strict":   unknown accounts rejected; pre-create via `python3 -m server.storage passwd --create`.
    auth_mode: str = "register"
    pw_iterations: int = DEFAULT_PBKDF2_ITERS
    # Local admission policy for fresh login/password-bind attempts; 0 rate disables the bucket.
    auth_attempts_per_minute: int = DEFAULT_AUTH_ATTEMPTS_PER_MINUTE
    auth_attempt_burst: int = DEFAULT_AUTH_ATTEMPT_BURST
    max_auth_kdf_concurrency: int = DEFAULT_AUTH_KDF_CONCURRENCY
    save_interval: float = 5.0  # debounced dirty-account flush (create/GM/disconnect flush now)
    # P1-A guards (F-22 / F-35 / H-28).
    max_c2s_payload: int = MAX_C2S_PAYLOAD
    chat_min_interval: float = 0.35  # seconds between 5001 broadcasts per connection; 0 = off
    # H-01: expected 16B client version in 1003/1023 @188, 1031 @155, 15001 @0.
    client_version: bytes = CLIENT_VERSION
    # M-17 / D-17 settlement anti-cheat bounds & stat-collection grace window.
    stat_collect_timeout: float = 2.0  # seconds between 7071 request and settlement commit
    request_stat_report: bool = False  # push S->C 7071 before 8107 (7072 is always accepted)
    max_match_play_sec: float = 900.0  # regulation + OT hard cap for credited play time
    max_match_team_score: int = 200  # local cap on credited points per team
    max_stat_per_min: float = 8.0  # per-player per-counter rate cap (pts/reb/ast/stl/blk)

    @property
    def redirect_port(self) -> int:
        return self.game_port if self.game_port is not None else self.port

    @property
    def resolved_p2p_port(self) -> int:
        if self.p2p_port is None:
            return 0 if self.port == 0 else self.port + 1
        return self.p2p_port


DEFAULT_CHANNELS: tuple[ChannelInfo, ...] = (
    ChannelInfo(channel_id=1, name="Free 1", cur_load=0, max_load=100, max_level=MAX_CHAR_LEVEL),
    ChannelInfo(channel_id=2, name="Free 2", cur_load=0, max_load=100, max_level=MAX_CHAR_LEVEL),
    ChannelInfo(
        channel_id=3,
        name="Rookie 1",
        cur_load=0,
        max_load=100,
        min_level=1,
        max_level=15,
    ),
)

_CHANNEL_I32_MIN = -(1 << 31)
_CHANNEL_I32_MAX = (1 << 31) - 1
_CHANNEL_U16_MAX = (1 << 16) - 1
_CHANNEL_U8_MAX = (1 << 8) - 1


def _channel_config_int(value: object, label: str, minimum: int, maximum: int) -> int:
    """Reject JSON coercions (bool/float/string) and values that cannot fit the wire field."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label} must be an integer (got {type(value).__name__})")
    if not minimum <= value <= maximum:
        raise ValueError(f"{label} must be in {minimum}..{maximum} (got {value})")
    return value


def validate_channels(channels: Sequence[ChannelInfo]) -> list[ChannelInfo]:
    """H-02 / H-20: keep 6007 channel order and 1004 @35 load array (<=10) index-aligned.

    Rules: 1..MAX_CHANNEL_COUNT entries; unique positive channel_id; strict CP950 name <= 40B;
    every serialized scalar must fit its wire integer width; max_load >= 1; and
    1 <= min_level <= max_level <= MAX_CHAR_LEVEL. Raises ValueError before listeners start.
    """
    if not isinstance(channels, Sequence) or isinstance(channels, (str, bytes, bytearray)):
        raise ValueError("channel table must be a sequence of ChannelInfo entries")
    if not (1 <= len(channels) <= MAX_CHANNEL_COUNT):
        raise ValueError(
            f"channel table must contain 1..{MAX_CHANNEL_COUNT} channels (got {len(channels)})"
        )
    seen: set[int] = set()
    out: list[ChannelInfo] = []
    for pos, c in enumerate(channels):
        if not isinstance(c, ChannelInfo):
            raise ValueError(f"channel[{pos}] must be a ChannelInfo entry")
        cid = _channel_config_int(c.channel_id, f"channel[{pos}].channel_id", 1, _CHANNEL_I32_MAX)
        if cid in seen:
            raise ValueError(f"duplicate channel_id={cid}")
        seen.add(cid)

        if not isinstance(c.name, str):
            raise ValueError(f"channel_id={cid} name must be text")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in c.name):
            raise ValueError(f"channel_id={cid} name must not contain NUL/control characters")
        name = c.name.strip()
        if not name:
            raise ValueError(f"channel_id={cid} name must not be empty")
        try:
            name_bytes = name.encode(ENCODING, errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(f"channel_id={cid} name is not representable in {ENCODING}") from exc
        if len(name_bytes) > 40:
            raise ValueError(f"channel_id={cid} name must be at most 40 {ENCODING} bytes")

        max_load = _channel_config_int(
            c.max_load, f"channel_id={cid} max_load", 1, _CHANNEL_I32_MAX
        )
        lo = _channel_config_int(c.min_level, f"channel_id={cid} min_level", 1, MAX_CHAR_LEVEL)
        hi = _channel_config_int(c.max_level, f"channel_id={cid} max_level", 1, MAX_CHAR_LEVEL)
        if lo > hi:
            raise ValueError(
                f"channel_id={cid} level range must satisfy min_level <= max_level (got {lo}..{hi})"
            )

        if isinstance(c.is_open, bool):
            is_open = int(c.is_open)
        else:
            is_open = _channel_config_int(c.is_open, f"channel_id={cid} is_open", 0, 1)
        if isinstance(c.is_mentor, bool):
            is_mentor = int(c.is_mentor)
        else:
            is_mentor = _channel_config_int(c.is_mentor, f"channel_id={cid} is_mentor", 0, 1)

        extra_u16 = _channel_config_int(
            c.extra_u16, f"channel_id={cid} extra_u16", 0, _CHANNEL_U16_MAX
        )
        flag65 = _channel_config_int(c.flag65, f"channel_id={cid} flag65", 0, _CHANNEL_U8_MAX)
        emblem_flags = _channel_config_int(
            c.emblem_flags,
            f"channel_id={cid} emblem_flags",
            _CHANNEL_I32_MIN,
            _CHANNEL_I32_MAX,
        )
        flags70 = _channel_config_int(
            c.flags70, f"channel_id={cid} flags70", _CHANNEL_I32_MIN, _CHANNEL_I32_MAX
        )
        flags74 = _channel_config_int(
            c.flags74, f"channel_id={cid} flags74", _CHANNEL_I32_MIN, _CHANNEL_I32_MAX
        )
        out.append(
            replace(
                c,
                channel_id=cid,
                name=name,
                cur_load=0,
                max_load=max_load,
                min_level=lo,
                max_level=hi,
                extra_u16=extra_u16,
                is_open=is_open,
                is_mentor=is_mentor,
                flag65=flag65,
                emblem_flags=emblem_flags,
                flags70=flags70,
                flags74=flags74,
            )
        )
    return out


def _channel_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate JSON keys instead of silently applying last-key-wins config."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def load_channels_json(path: str | os.PathLike[str]) -> list[ChannelInfo]:
    """Load a strict `--channels-json` schema and validate all values before startup."""
    p = os.fspath(path)
    try:
        with open(p, "r", encoding="utf-8") as fh:
            raw = json.load(fh, object_pairs_hook=_channel_json_object)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"cannot read channels JSON {p!r}: {exc}") from exc
    if isinstance(raw, dict):
        unknown_root = set(raw) - {"channels"}
        if unknown_root:
            raise ValueError(f"channels JSON {p!r} unknown root keys: {sorted(unknown_root)}")
        raw = raw.get("channels")
    if not isinstance(raw, list):
        raise ValueError(f"channels JSON {p!r} must be a list (or {{'channels': [...]}})")
    allowed = {f.name for f in ChannelInfo.__dataclass_fields__.values()} - {"cur_load"}
    chans: list[ChannelInfo] = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"channels[{i}] must be a JSON object")
        unknown = set(item) - allowed
        if unknown:
            raise ValueError(f"channels[{i}] unknown keys: {sorted(unknown)}")
        try:
            chans.append(ChannelInfo(**item))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"channels[{i}] invalid: {exc}") from exc
    return validate_channels(chans)


@dataclass
class AccountSession:
    account: str
    uid: int
    ticket: bytes  # 36 hex chars + NUL -> S->C 1004 @39+8*cnt -> mgr+1527 -> C->S @151
    session_token: bytes = b""  # 20 hex chars + NUL -> S->C 1004 @4 -> mgr+5602 -> C->S @209/@225
    chars: list[CharSummary] = field(default_factory=list)
    selected_char: int = 0
    points: int = DEFAULT_NEW_CHAR_BP  # mirror of selected char.bp (empty-account fallback)
    cash: int = 0  # mirror of selected char.sp
    trophies: int = 0
    champion_count: int = 0
    pending_slot: Optional[str] = None  # 'A' | 'B' | 'C' | None
    peer_ip: str = ""
    # M-14 persisted auth & metadata (never log secrets in repr).
    pw_salt: bytes = field(default=b"", repr=False)
    pw_hash: bytes = field(default=b"", repr=False)
    pw_iters: int = 0
    # Serializes concurrent first-password binds/verification for this account only.
    # It is process-local and intentionally excluded from snapshots' equality/repr semantics.
    auth_lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False, compare=False)
    is_gm: bool = False
    banned: bool = False
    ban_reason: str = ""
    created_at: float = field(default_factory=time.time)
    last_login: float = 0.0

    def current_char(self) -> Optional[CharSummary]:
        """Selected character, or None when the account has no characters (F-24)."""
        if not self.chars:
            return None
        idx = min(max(self.selected_char, 0), len(self.chars) - 1)
        return self.chars[idx]

    def select_char_by_name(self, name: str) -> bool:
        """Sync selected slot from C->S 1003/1023 @70 (mgr+4057) when non-empty and known."""
        if not name:
            return False
        for i, ch in enumerate(self.chars):
            if ch.name == name:
                self.selected_char = i
                self.sync_currency()
                return True
        return False

    def sync_currency(self) -> None:
        """Keep the legacy account-level points/cash mirror aligned with the selected char."""
        ch = self.current_char()
        if ch is not None:
            self.points, self.cash = ch.bp, ch.sp

    def replace_selected_char(self, new_char: CharSummary) -> CharSummary:
        """Swap the selected CharSummary atomically and refresh account BP/SP mirror."""
        if not self.chars:
            self.chars.append(new_char)
            self.selected_char = 0
        else:
            idx = min(max(self.selected_char, 0), len(self.chars) - 1)
            self.chars[idx] = new_char
        self.sync_currency()
        return new_char

    def snapshot(self) -> "AccountSession":
        """Immutable-enough copy for asyncio.to_thread SQLite flushes (F-28)."""
        dup = copy.copy(self)
        dup.chars = list(self.chars)  # CharSummary is frozen; list itself is copied
        return dup


class _AccountMap(dict[str, AccountSession]):
    """Case-insensitive account registry (F-23) preserving canonical keys for iteration."""

    @staticmethod
    def _k(key: object) -> str:
        return key.casefold() if isinstance(key, str) else ""

    def _canon(self, key: object) -> str:
        k = self._k(key)
        for existing in dict.keys(self):
            if existing.casefold() == k:
                return existing
        return key if isinstance(key, str) else ""

    def __getitem__(self, key: str) -> AccountSession:
        return dict.__getitem__(self, self._canon(key))

    def __setitem__(self, key: str, value: AccountSession) -> None:
        canon = self._canon(key)
        if canon and canon != key:
            raise ValueError(
                f"refusing Unicode casefold-colliding account key {key!r} (existing {canon!r})"
            )
        dict.__setitem__(self, key, value)

    def __delitem__(self, key: str) -> None:
        dict.__delitem__(self, self._canon(key))

    def __contains__(self, key: object) -> bool:
        k = self._k(key)
        return any(existing.casefold() == k for existing in dict.keys(self))

    def get(self, key: Any, default: Any = None) -> Any:
        canon = self._canon(key)
        return dict.get(self, canon, default) if canon else default

    def pop(self, key: Any, *default: Any) -> Any:
        canon = self._canon(key)
        if canon:
            return dict.pop(self, canon)
        if default:
            return default[0]
        raise KeyError(key)


@dataclass
class PendingRedirect:
    account: str
    slot: str  # 'A' | 'B' | 'C'
    created: float
    channel_id: int = 1
    ticket: bytes = b""
    token: bytes = b""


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
        ch = self.account.current_char()
        if ch is None:
            raise RuntimeError(f"room member {self.account.account!r} has no character")
        return ch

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
    channel_id: int = 1
    max_players: int = 6
    map_id: int = 1
    password: str = ""
    playing: bool = False
    members: dict[str, RoomMember] = field(default_factory=dict)  # keyed by account name
    game_seq: int = 0
    end_timer: Optional[asyncio.TimerHandle] = field(default=None, repr=False, compare=False)
    result_timer: Optional[asyncio.TimerHandle] = field(default=None, repr=False, compare=False)
    handshake: Optional[GameStartHandshake] = field(default=None, repr=False, compare=False)
    host_account: str = ""
    settlement_host_account: str = ""  # elected Host retained until this game's reports settle
    finish_votes: set[str] = field(default_factory=set, repr=False, compare=False)
    relays: set[frozenset[str]] = field(default_factory=set, repr=False, compare=False)
    last_seed: int = 0
    # F-20: 6032 @4 game_type (mgr+4740; 16 normalized to 0) and @8 sub_mode.
    game_type: int = 0
    sub_mode: int = 0
    # M-19: master observer toggle (8750 -> 8751 -> room+224; also 3002 @82 badge).
    allow_observer: bool = False
    # M-17 / D-17 per-match settlement state (keyed by game_seq; settled once per game_seq).
    settled_seq: int = 0
    started_at: float = 0.0
    collecting_stats: bool = False
    collect_seq: int = 0
    collect_task: Optional[asyncio.Task[None]] = field(default=None, repr=False, compare=False)
    stat_reports: dict[str, MatchStatReport] = field(
        default_factory=dict, repr=False, compare=False
    )
    stat_seq: dict[str, int] = field(default_factory=dict, repr=False, compare=False)
    roster_snapshot: dict[str, tuple[int, int, str]] = field(
        default_factory=dict, repr=False, compare=False
    )

    def team_count(self, team: int) -> int:
        return sum(1 for m in self.members.values() if m.team == team)

    def is_waiting_open(self) -> bool:
        """Joinable waiting room (`button_waitroom` in both 8001/3002 tabs & 3002 state)."""
        return not self.playing and self.handshake is None and len(self.members) < self.max_players

    def observer_member_pairs(self) -> list[tuple[int, int]]:
        """(team, position) pairs for 3002's 10B member array (hard-clamped to <=6)."""
        cap = self.max_players if self.max_players in (2, 4, 6) else 6
        return [(m.team, m.char.position) for m in list(self.members.values())[: min(cap, 6)]]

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
        if self.playing or self.handshake is not None or self.collecting_stats or not self.members:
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
            mode=self.mode_code,
        )

    @property
    def mode_code(self) -> int:
        """8002 @8 mode / 6033 @8 mode: encode F-20 game_type/sub_mode (0 = standard)."""
        return (int(self.game_type) & 0xFF) | ((int(self.sub_mode) & 0xFF) << 8)

    def in_game_members(self) -> list[RoomMember]:
        return [m for m in self.members.values() if m.conn.stage == "game"]

    def broadcast(
        self,
        pid: int,
        payload: bytes = b"",
        exclude: Optional["ClientConnection"] = None,
    ) -> None:
        for m in list(self.members.values()):
            if m.conn is not exclude:
                m.conn.send(pid, payload)

    def broadcast_6017(self, payload: bytes, exclude: Optional["ClientConnection"] = None) -> None:
        """Room 6017 (813C60 format) only goes to members currently in the Room layer.

        GamePlayGround UI sub_933F60 drops event 1 (6017), and Lobby clients must never
        receive Room 43B op=2. Players returning from Game via 8107 resend 8023/6018.
        """
        for m in list(self.members.values()):
            if m.conn is not exclude and m.conn.stage == "room":
                m.conn.send(6017, payload)

    def broadcast_update(self, member: RoomMember) -> None:
        self.broadcast_6017(member.update_packet())

    def resize(self, max_players: int) -> bool:
        """Apply C->S 6032 max_players (2/4/6): validate headroom and repack team slots."""
        if max_players not in (2, 4, 6):
            return False
        per_team = max_players // 2
        if self.team_count(0) > per_team or self.team_count(1) > per_team:
            return False
        self.max_players = max_players
        for team, base in ((0, 0), (1, 5)):
            for idx, m in enumerate([x for x in self.members.values() if x.team == team]):
                m.slot = base + idx
        return True


def _validate_p2p_settings(config: ServerConfig) -> int:
    """Validate P2P endpoint, timer, and resource settings before startup side effects."""
    # -- P2P endpoints, timers, and resource policy ------------------------
    # These values feed asyncio.wait_for() or call_later(). Keep direct ServerConfig users
    # under the same finite timer policy as the CLI before any sockets or DB are opened.
    for timeout_name in (
        "handshake_timeout",
        "idle_timeout",
        "p2p_init_timeout",
        "p2p_stun_timeout",
        "p2p_punch_timeout",
        "p2p_speed_timeout",
        "p2p_host_timeout",
        "p2p_client_timeout",
    ):
        setattr(
            config,
            timeout_name,
            _validate_server_timeout(timeout_name, getattr(config, timeout_name)),
        )
    config.p2p_result_timeout = _validate_server_timeout(
        "p2p_result_timeout",
        config.p2p_result_timeout,
        allow_zero=True,
    )
    try:
        config.p2p_net_type = validate_p2p_backend(config.p2p_net_type)
        config.p2p_bw_kbps = normalize_p2p_bw_kbps(config.p2p_bw_kbps)
    except ValueError as exc:
        raise ValueError(f"invalid P2P settings: {exc}") from exc
    try:
        (
            config.p2p_enet_retransmit_interval,
            config.p2p_enet_retransmit_max,
            config.p2p_enet_peer_idle_timeout,
            config.p2p_enet_max_peers,
            config.p2p_enet_max_unestablished_per_ip,
            config.p2p_enet_unestablished_idle_timeout,
        ) = validate_enet_settings(
            config.p2p_enet_retransmit_interval,
            config.p2p_enet_retransmit_max,
            config.p2p_enet_peer_idle_timeout,
            config.p2p_enet_max_peers,
            config.p2p_enet_max_unestablished_per_ip,
            config.p2p_enet_unestablished_idle_timeout,
        )
    except ValueError as exc:
        raise ValueError(f"invalid P2P ENet settings: {exc}") from exc
    resolved_p2p_port = config.resolved_p2p_port
    if (
        isinstance(resolved_p2p_port, bool)
        or not isinstance(resolved_p2p_port, int)
        or not -1 <= resolved_p2p_port <= 0xFFFF
    ):
        raise ValueError(
            f"resolved P2P UDP port must be -1 or 0..65535 (got {resolved_p2p_port!r})"
        )
    if config.p2p_handshake and resolved_p2p_port == -1:
        raise ValueError(
            "P2P handshake requires the UDP STUN listener; use "
            "--no-p2p-handshake with --p2p-port -1"
        )
    if resolved_p2p_port >= 0 or config.p2p_relay:
        advertised = config.p2p_advertise_ip or config.advertise_ip
        try:
            normalized_advertised = validate_p2p_advertise_ip(advertised)
        except ValueError as exc:
            raise ValueError(f"invalid P2P advertise IP: {exc}") from exc
        if config.p2p_advertise_ip:
            config.p2p_advertise_ip = normalized_advertised
    try:
        config.p2p_relay_max_pairs, config.p2p_relay_idle_timeout, _ = validate_relay_settings(
            config.p2p_relay_max_pairs, config.p2p_relay_idle_timeout
        )
    except ValueError as exc:
        raise ValueError(f"invalid P2P relay settings: {exc}") from exc

    return resolved_p2p_port


def _validate_server_config(config: ServerConfig) -> int:
    """Validate and normalize direct configuration before opening files or listeners."""
    if not isinstance(config, ServerConfig):
        raise ValueError("config must be a ServerConfig instance")
    # Validate every security-sensitive and wire-visible ServerConfig value before touching
    # a database, loading optional files, or opening a listener. Dataclass annotations do not
    # enforce runtime types (notably a truthy string like \"false\" must never enable an option).

    # -- Primitive types, endpoints, and login identity ---------------------
    for flag_name in (
        "strict_version",
        "reject_duplicate",
        "spawn_lobby_avatar",
        "auto_create_char",
        "allow_solo_start",
        "require_ready",
        "allow_insecure_reauth",
        "allow_remote_open_login",
        "p2p_handshake",
        "request_stat_report",
        "p2p_relay",
    ):
        if not isinstance(getattr(config, flag_name), bool):
            raise ValueError(f"{flag_name} must be a bool")
    if not isinstance(config.host, str) or "\x00" in config.host:
        raise ValueError("host must be NUL-free text")
    config.port = _validate_port("port", config.port)  # type: ignore[assignment]
    config.game_port = _validate_port("game_port", config.game_port, allow_none=True)
    try:
        config.advertise_ip = validate_p2p_advertise_ip(config.advertise_ip)
    except ValueError as exc:
        raise ValueError(f"invalid advertise IP: {exc}") from exc
    if not isinstance(config.p2p_advertise_ip, str):
        raise ValueError("p2p_advertise_ip must be text (empty selects advertise_ip)")
    if config.p2p_advertise_ip:
        try:
            config.p2p_advertise_ip = validate_p2p_advertise_ip(config.p2p_advertise_ip)
        except ValueError as exc:
            raise ValueError(f"invalid P2P advertise IP: {exc}") from exc
    config.db_path = _validate_config_path("db_path", config.db_path)
    config.channels_json = _validate_config_path("channels_json", config.channels_json)
    config.shop_policy_json = _validate_config_path("shop_policy_json", config.shop_policy_json)
    if not isinstance(config.client_version, bytes) or len(config.client_version) != 16:
        raise ValueError("client_version must be exactly 16 bytes")
    if not isinstance(config.auth_mode, str) or config.auth_mode not in {
        "register",
        "open",
        "strict",
    }:
        raise ValueError("auth_mode must be one of: register, open, strict")
    try:
        gm_names = tuple(config.gm_accounts)
    except TypeError as exc:
        raise ValueError("gm_accounts must be an iterable of text account names") from exc
    if isinstance(config.gm_accounts, (str, bytes, bytearray)) or any(
        not isinstance(name, str) for name in gm_names
    ):
        raise ValueError("gm_accounts must contain only text account names")
    config.gm_accounts = frozenset(gm_names)
    config.gm_accounts = frozenset(name.casefold() for name in config.gm_accounts)

    # -- Timers and match-result policies ----------------------------------
    # These direct-config values use the same local timeout policy as the CLI. Zero is
    # explicitly supported only where it disables an optional timer or rate limit.
    config.redirect_ttl = _validate_server_timeout("redirect_ttl", config.redirect_ttl)
    config.game_duration = _validate_server_timeout(
        "game_duration",
        config.game_duration,
        allow_zero=True,
    )
    config.save_interval = _validate_server_timeout(
        "save_interval",
        config.save_interval,
        allow_zero=True,
    )
    config.chat_min_interval = _validate_server_timeout(
        "chat_min_interval",
        config.chat_min_interval,
        allow_zero=True,
    )
    config.stat_collect_timeout = min(
        3.0,
        max(
            0.0,
            _validate_finite_number("stat_collect_timeout", config.stat_collect_timeout),
        ),
    )
    config.max_match_play_sec = min(
        MAX_SERVER_TIMEOUT_SEC,
        max(
            60.0,
            _validate_finite_number("max_match_play_sec", config.max_match_play_sec),
        ),
    )
    if isinstance(config.max_match_team_score, bool) or not isinstance(
        config.max_match_team_score, int
    ):
        raise ValueError("max_match_team_score must be an integer")
    config.max_match_team_score = max(10, config.max_match_team_score)
    config.max_stat_per_min = max(
        1.0,
        _validate_finite_number("max_stat_per_min", config.max_stat_per_min),
    )
    if not math.isfinite(config.max_stat_per_min * max(1.0, config.max_match_play_sec / 60.0)):
        raise ValueError("max_stat_per_min and max_match_play_sec produce a non-finite match cap")
    config.initial_bp = _normalize_initial_balance("initial_bp", config.initial_bp)
    config.initial_sp = _normalize_initial_balance("initial_sp", config.initial_sp)
    if (
        isinstance(config.room_max_players, bool)
        or not isinstance(config.room_max_players, int)
        or config.room_max_players not in (2, 4, 6)
    ):
        raise ValueError("room_max_players must be one of 2, 4, or 6")
    config.max_characters_per_account = _validate_int_setting(
        "max_characters_per_account",
        config.max_characters_per_account,
        1,
        MAX_CHARACTER_SLOTS,
    )

    # -- TCP admission and authentication resources ------------------------
    # Validate local admission/KDF resource settings before opening the database or listeners.
    try:
        config.max_tcp_connections, config.tcp_backlog = validate_tcp_resource_settings(
            config.max_tcp_connections, config.tcp_backlog
        )
        config.max_c2s_payload = _validate_int_setting(
            "max_c2s_payload", config.max_c2s_payload, 0, MAX_C2S_PAYLOAD_FIELD_VALUE
        )
        (
            config.auth_attempts_per_minute,
            config.auth_attempt_burst,
            config.max_auth_kdf_concurrency,
        ) = validate_auth_resource_settings(
            config.auth_attempts_per_minute,
            config.auth_attempt_burst,
            config.max_auth_kdf_concurrency,
        )
    except ValueError as exc:
        raise ValueError(f"invalid TCP/auth/payload resource settings: {exc}") from exc
    # Server startup already writes the bound port back to this mutable config object;
    # normalize KDF policy on that same instance rather than detaching it via replace().
    config.pw_iterations = normalize_pbkdf2_iterations(config.pw_iterations)

    # -- P2P endpoints, timers, and resource policy ------------------------
    resolved_p2p_port = _validate_p2p_settings(config)

    # -- Character and room policy -----------------------------------------
    char_name_problem = validate_char_name(config.default_char_name)
    if char_name_problem is not None:
        raise ValueError(f"invalid default_char_name: {char_name_problem}")
    try:
        (
            config.default_char_type,
            config.default_char_position,
            config.default_char_height,
        ) = validate_default_char_template(
            config.default_char_type,
            config.default_char_position,
            config.default_char_height,
        )
    except ValueError as exc:
        raise ValueError(f"invalid default character template: {exc}") from exc
    if not 1 <= config.max_characters_per_account <= MAX_CHARACTER_SLOTS:
        raise ValueError(
            f"max_characters_per_account must be 1..{MAX_CHARACTER_SLOTS} "
            f"(got {config.max_characters_per_account})"
        )
    validate_room_preview_map_id(config.default_map)
    try:
        config.room_maps = validate_room_maps(config.room_maps)
    except ValueError as exc:
        raise ValueError(f"invalid room_maps: {exc}") from exc
    return resolved_p2p_port


class FreeStyleServer:
    def __init__(self, config: ServerConfig):
        self._resolved_p2p_port = _validate_server_config(config)
        try:
            self._catalog: Catalog | None = (
                load_catalog_with_policy(config.shop_policy_json)
                if config.shop_policy_json
                else None
            )
        except ValueError as exc:
            raise ValueError(f"invalid shop_policy_json: {exc}") from exc
        self.cfg = config
        self._auth_attempt_limiter = AuthAttemptLimiter(
            config.auth_attempts_per_minute,
            config.auth_attempt_burst,
        )
        self._auth_kdf_semaphore = asyncio.Semaphore(config.max_auth_kdf_concurrency)
        self.accounts: dict[str, AccountSession] = _AccountMap()
        self.online: dict[str, "ClientConnection"] = {}
        # Per-IP FIFO of armed redirects (multiple clients behind one NAT must not overwrite
        # each other — matched by 1004 ticket37 / session_token whenever present).
        self.redirects: dict[str, list[PendingRedirect]] = {}
        self.channels: list[ChannelInfo] = (
            load_channels_json(config.channels_json)
            if config.channels_json
            else validate_channels(DEFAULT_CHANNELS)
        )
        self.rooms: dict[int, GameRoom] = {}
        self._next_uid = INITIAL_ACCOUNT_UID - 1
        self._next_char_id = 1
        self._next_item_uid = INITIAL_ITEM_UID
        self._next_room_no = 1
        self._servers: list[asyncio.AbstractServer] = []
        self.stun: Optional[ENetStunProtocol] = None
        self.relay: Optional[P2PRelayManager] = None
        self.store: Optional[AccountStore] = (
            AccountStore(config.db_path) if config.db_path else None
        )
        self._dirty_accounts: set[str] = set()
        # A failed immediate ACL/auth write must be retried with touch_auth=True; ordinary
        # gameplay flushes intentionally preserve the persisted ACL columns.
        self._dirty_auth_accounts: set[str] = set()
        # Order snapshots and writes together so an older periodic snapshot cannot land after
        # a newer immediate save for the same account.
        self._storage_write_lock = asyncio.Lock()
        self._stopping = False
        # Serialize async account/default-character registration with M-16 creation so
        # database lookups and worker-thread ID reservations cannot race name uniqueness.
        self._char_creation_lock = asyncio.Lock()
        self._save_timer: Optional[asyncio.TimerHandle] = None
        self._flush_task: Optional[asyncio.Task[None]] = None
        self._conn_tasks: set[asyncio.Task[None]] = set()
        self._conn_writers: set[asyncio.StreamWriter] = set()
        self._tcp_admission_rejected = 0
        self._last_tcp_admission_log = 0.0
        self._settle_tasks: set[asyncio.Task[None]] = set()

    @property
    def catalog(self) -> Catalog:
        return self._catalog if self._catalog is not None else load_catalog()

    # -- session helpers ----------------------------------------------------

    def char_name_exists(self, name: str, *, exclude_char_id: int = 0) -> bool:
        """Global case-insensitive character name check across RAM and SQLite (F-23)."""
        low = name.casefold()
        if any(
            c.name.casefold() == low and c.char_id != exclude_char_id
            for a in self.accounts.values()
            for c in a.chars
        ):
            return True
        if self.store is not None and self.store.enabled:
            return self.store.char_name_taken(name, exclude_char_id=exclude_char_id)
        return False

    async def char_name_exists_async(self, name: str, *, exclude_char_id: int = 0) -> bool:
        """F-28: run SQLite name checks off-loop; AccountStore's RLock may wait on a writer."""
        low = name.casefold()
        if any(
            c.name.casefold() == low and c.char_id != exclude_char_id
            for a in self.accounts.values()
            for c in a.chars
        ):
            return True
        store = self.store
        if store is not None and store.enabled:
            return await asyncio.to_thread(
                store.char_name_taken, name, exclude_char_id=exclude_char_id
            )
        return False

    def _unique_char_name(self, base: str) -> str:
        base = truncate_cp950_text(base) or DEFAULT_GENERIC_CHAR_NAME
        if not self.char_name_exists(base):
            return base
        for candidate in iter_unique_char_name_suffixes(base):
            if not self.char_name_exists(candidate):
                return candidate
        fallback = (
            truncate_cp950_text(AUTO_NAME_FALLBACK_TEMPLATE.format(uid=self._next_uid))
            or DEFAULT_GENERIC_CHAR_NAME
        )
        if not self.char_name_exists(fallback):
            return fallback
        for candidate in iter_unique_char_name_suffixes(fallback):
            if not self.char_name_exists(candidate):
                return candidate
        raise RuntimeError(
            "could not allocate a unique character name after suffix/fallback exhaustion"
        )

    async def _unique_char_name_async(self, base: str) -> str:
        """Async counterpart for network paths; caller holds _char_creation_lock."""
        base = truncate_cp950_text(base) or DEFAULT_GENERIC_CHAR_NAME
        if not await self.char_name_exists_async(base):
            return base
        for candidate in iter_unique_char_name_suffixes(base):
            if not await self.char_name_exists_async(candidate):
                return candidate
        fallback = (
            truncate_cp950_text(AUTO_NAME_FALLBACK_TEMPLATE.format(uid=self._next_uid))
            or DEFAULT_GENERIC_CHAR_NAME
        )
        if not await self.char_name_exists_async(fallback):
            return fallback
        for candidate in iter_unique_char_name_suffixes(fallback):
            if not await self.char_name_exists_async(candidate):
                return candidate
        raise RuntimeError(
            "could not allocate a unique character name after suffix/fallback exhaustion"
        )

    def allocate_uid(self) -> int:
        if self.store is not None and self.store.enabled:
            uid = self.store.reserve_uid(self._next_uid + 1)
            self._next_uid = max(self._next_uid, uid)
            return uid
        self._next_uid += 1
        return self._next_uid

    def allocate_char_id(self) -> int:
        if self.store is not None and self.store.enabled:
            cid = self.store.reserve_char_id(self._next_char_id)
            self._next_char_id = max(self._next_char_id, cid + 1)
            return cid
        cid = self._next_char_id
        self._next_char_id += 1
        return cid

    def allocate_item_uid(self) -> int:
        if self.store is not None and self.store.enabled:
            iuid = self.store.reserve_item_uid(self._next_item_uid)
            self._next_item_uid = max(self._next_item_uid, iuid + 1)
            return iuid
        iuid = self._next_item_uid
        self._next_item_uid += 1
        return iuid

    async def allocate_uid_async(self) -> int:
        store = self.store
        if store is not None and store.enabled:
            uid = await asyncio.to_thread(store.reserve_uid, self._next_uid + 1)
            self._next_uid = max(self._next_uid, uid)
            return uid
        return self.allocate_uid()

    async def allocate_char_id_async(self) -> int:
        store = self.store
        if store is not None and store.enabled:
            cid = await asyncio.to_thread(store.reserve_char_id, self._next_char_id)
            self._next_char_id = max(self._next_char_id, cid + 1)
            return cid
        return self.allocate_char_id()

    async def allocate_item_uid_async(self) -> int:
        store = self.store
        if store is not None and store.enabled:
            iuid = await asyncio.to_thread(store.reserve_item_uid, self._next_item_uid)
            self._next_item_uid = max(self._next_item_uid, iuid + 1)
            return iuid
        return self.allocate_item_uid()

    # -- Persistence and account authentication -----------------------------

    def mark_dirty(self, acct: AccountSession) -> None:
        if self.store is not None and self.store.enabled:
            self._dirty_accounts.add(acct.account.casefold())

    def save_now(
        self,
        acct: AccountSession,
        *,
        touch_auth: bool = False,
        create_only: bool = False,
    ) -> None:
        """Sync-only setup/test helper; network handlers use snapshotting save_async instead."""
        store = self.store
        if store is None or not store.enabled:
            return
        key = acct.account.casefold()
        self._dirty_accounts.discard(key)
        if touch_auth:
            self._dirty_auth_accounts.discard(key)
        try:
            store.save_account(acct, touch_auth=touch_auth, create_only=create_only)
        except BaseException:
            if self.accounts.get(key) is acct:
                self._dirty_accounts.add(key)
                if touch_auth:
                    self._dirty_auth_accounts.add(key)
            raise

    async def _run_store_write(
        self, function: Callable[..., Any], /, *args: Any, **kwargs: Any
    ) -> Any:
        """Keep a SQLite worker alive until it finishes, even if its caller is cancelled."""
        worker = asyncio.create_task(asyncio.to_thread(function, *args, **kwargs))
        try:
            return await asyncio.shield(worker)
        except asyncio.CancelledError:
            # Cancelling asyncio.to_thread does not stop the underlying thread. Keep draining
            # even if another caller cancels this task again while it waits: releasing the write
            # lock early could let a later save race the worker, or let shutdown close SQLite.
            while not worker.done():
                try:
                    await asyncio.shield(worker)
                except asyncio.CancelledError:
                    continue
                except BaseException:
                    break
            # Retrieve a completed worker exception without exposing its message; cancellation
            # remains caller-visible while save_async restores the dirty marker for retry.
            try:
                worker.result()
            except BaseException as exc:
                LOG.warning(
                    "account store worker failed during cancellation drain (%s)",
                    type(exc).__name__,
                )
            raise

    async def save_async(
        self,
        acct: AccountSession,
        *,
        touch_auth: bool = False,
        create_only: bool = False,
    ) -> None:
        """F-28: serialize snapshots and offload an immediate atomic save to a worker thread."""
        store = self.store
        if store is None or not store.enabled:
            return
        key = acct.account.casefold()
        async with self._storage_write_lock:
            self._dirty_accounts.discard(key)
            if touch_auth:
                self._dirty_auth_accounts.discard(key)
            snap = acct.snapshot()
            try:
                await self._run_store_write(
                    store.save_account,
                    snap,
                    touch_auth=touch_auth,
                    create_only=create_only,
                )
            except BaseException:
                # Keep failed writes eligible for the periodic/shutdown retry. Ordinary flushes
                # do not persist ACL columns, so remember when the retry must include them.
                if self.accounts.get(key) is acct:
                    self._dirty_accounts.add(key)
                    if touch_auth:
                        self._dirty_auth_accounts.add(key)
                raise

    def _apply_acl(self, acct: AccountSession, acl: Optional[dict[str, Any]]) -> None:
        if acl is not None:
            acct.pw_salt = acl["pw_salt"]
            acct.pw_hash = acl["pw_hash"]
            acct.pw_iters = int(acl["pw_iters"])
            acct.is_gm = bool(acl["is_gm"])
            acct.banned = bool(acl["banned"])
            acct.ban_reason = str(acl["ban_reason"])

    def refresh_acl(self, acct: AccountSession) -> None:
        """Synchronous ACL refresh for setup/tests; network handlers use refresh_acl_async."""
        store = self.store
        if store is not None and store.enabled:
            self._apply_acl(acct, store.load_acl(acct.account))

    async def refresh_acl_async(self, acct: AccountSession) -> None:
        """F-28: offload ACL reads and preserve fields changed locally during the query."""
        store = self.store
        if store is None or not store.enabled:
            return
        fields = ("pw_salt", "pw_hash", "pw_iters", "is_gm", "banned", "ban_reason")
        before = {field: getattr(acct, field) for field in fields}
        acl = await asyncio.to_thread(store.load_acl, acct.account)
        if acl is not None:
            # A /passwd, /setgm, /ban, or /unban may run while the worker is reading. Merge
            # per field so a stale DB snapshot cannot roll back a newer in-memory edit.
            for field_name in fields:
                if getattr(acct, field_name) == before[field_name]:
                    setattr(acct, field_name, acl[field_name])

    def flush_dirty(self) -> None:
        store = self.store
        if store is None or not store.enabled:
            return
        pending = sorted(self._dirty_accounts | self._dirty_auth_accounts)
        snaps: list[tuple[str, AccountSession, bool]] = []
        for name in pending:
            acct = self.accounts.get(name)
            touch_auth = name in self._dirty_auth_accounts
            self._dirty_accounts.discard(name)
            self._dirty_auth_accounts.discard(name)
            if acct is not None:
                snaps.append((name, acct.snapshot(), touch_auth))
        try:
            for _name, snap, touch_auth in snaps:
                store.save_account(snap, touch_auth=touch_auth)
        except BaseException:
            # A partial batch can safely be replayed: each account write is transactional and
            # idempotent. Restore every snapshot, including rows written before the failure.
            for name, _snap, touch_auth in snaps:
                if self.accounts.get(name) is not None:
                    self._dirty_accounts.add(name)
                    if touch_auth:
                        self._dirty_auth_accounts.add(name)
            raise

    async def flush_dirty_async(self) -> None:
        """F-28: serialize dirty snapshots and write them off-loop; failures remain retryable."""
        store = self.store
        if store is None or not store.enabled:
            return
        async with self._storage_write_lock:
            pending = sorted(self._dirty_accounts | self._dirty_auth_accounts)
            if not pending:
                return
            snaps: list[tuple[str, AccountSession, bool]] = []
            for name in pending:
                acct = self.accounts.get(name)
                touch_auth = name in self._dirty_auth_accounts
                self._dirty_accounts.discard(name)
                self._dirty_auth_accounts.discard(name)
                if acct is not None:
                    snaps.append((name, acct.snapshot(), touch_auth))
            if not snaps:
                return

            def _write() -> None:
                for _name, snap, touch_auth in snaps:
                    store.save_account(snap, touch_auth=touch_auth)

            try:
                await self._run_store_write(_write)
            except BaseException:
                # A failed batch may have committed earlier rows. Replaying all snapshots is
                # safe and keeps the later accounts from being silently forgotten.
                for name, _snap, touch_auth in snaps:
                    if self.accounts.get(name) is not None:
                        self._dirty_accounts.add(name)
                        if touch_auth:
                            self._dirty_auth_accounts.add(name)
                raise

    def _schedule_save(self) -> None:
        if (
            self._stopping
            or self.store is None
            or not self.store.enabled
            or self.cfg.save_interval <= 0
        ):
            return
        if self._save_timer is not None:
            self._save_timer.cancel()

        async def _run_flush() -> None:
            try:
                await self.flush_dirty_async()
            except asyncio.CancelledError:
                raise
            except Exception:
                LOG.exception("periodic account flush failed; will retry next interval")
            finally:
                self._flush_task = None
            self._schedule_save()

        def _tick() -> None:
            self._save_timer = None
            if self._flush_task is None or self._flush_task.done():
                self._flush_task = asyncio.get_running_loop().create_task(_run_flush())
            else:
                self._schedule_save()

        self._save_timer = asyncio.get_running_loop().call_later(self.cfg.save_interval, _tick)

    def _load_from_store(self) -> None:
        if self.store is None:
            return
        self.store.open()
        if not self.store.enabled:
            return
        rows = self.store.load_all()
        empty_accounts: list[AccountSession] = []
        for row in rows:
            acct = AccountSession(**row)
            acct.sync_currency()
            self.accounts[acct.account] = acct
            self._next_uid = max(self._next_uid, acct.uid)
            for ch in acct.chars:
                self._next_char_id = max(self._next_char_id, ch.char_id + 1)
                for o in ch.owned_items or ():
                    self._next_item_uid = max(self._next_item_uid, o.item_uid + 1)
            if not acct.chars and self.cfg.auto_create_char:
                empty_accounts.append(acct)
        # Populate the entire account/character namespace before allocating any default names.
        # Python casefold() intentionally exceeds SQLite's ASCII-only NOCASE collation (e.g.
        # CP950 Greek upper/lowercase); a one-pass load could otherwise create a starter name
        # that collides with a character belonging to an account whose row appears later by UID.
        for acct in empty_accounts:
            acct.chars = [
                self._make_starter_char(
                    name=self._unique_char_name(self.cfg.default_char_name),
                )
            ]
            acct.sync_currency()
            self.store.save_account(acct)
        next_uid, next_cid = self.store.counters()
        self._next_uid = max(self._next_uid, next_uid - 1)
        self._next_char_id = max(self._next_char_id, next_cid)
        with self.store._lock:
            r_iuid = (
                self.store._require()
                .execute("SELECT value FROM meta WHERE key='next_item_uid'")
                .fetchone()
            )
            if r_iuid is not None:
                self._next_item_uid = max(self._next_item_uid, int(r_iuid[0]))
        LOG.info(
            "storage %s: loaded %d accounts (next_uid=%d, next_char_id=%d)",
            self.cfg.db_path,
            len(self.accounts),
            self._next_uid + 1,
            self._next_char_id,
        )

    async def _run_auth_kdf(
        self, function: Callable[..., Any], /, *args: Any, **kwargs: Any
    ) -> Any:
        """Bound PBKDF2 work and retain its slot until an uncancellable worker really exits."""
        async with self._auth_kdf_semaphore:
            worker = asyncio.create_task(asyncio.to_thread(function, *args, **kwargs))
            try:
                return await asyncio.shield(worker)
            except asyncio.CancelledError:
                # asyncio.to_thread cancellation does not stop the underlying PBKDF2 call.
                # Keep the semaphore slot until that worker really exits, even if this waiter
                # receives another cancellation while draining the already-running thread.
                while not worker.done():
                    try:
                        await asyncio.shield(worker)
                    except asyncio.CancelledError:
                        continue
                    except BaseException:
                        break
                raise

    async def _authenticate_account_locked(
        self,
        acct: AccountSession,
        password: str,
    ) -> tuple[Optional[AccountSession], int]:
        """Refresh ACL and serialize password verification/binding for one account.

        Register mode binds a first password; strict mode fails closed if an existing account
        has no hash, so the first unauthenticated claimant cannot choose its credential.
        """
        async with acct.auth_lock:
            await self.refresh_acl_async(acct)
            if acct.banned:
                return None, -50
            if self.cfg.auth_mode == "open":
                return acct, 0
            try:
                raw_pw = password_bytes(password)
            except ValueError:
                return None, -3
            if not raw_pw:
                return None, -3
            if acct.pw_hash:
                # Offload ~60ms PBKDF2 to a bounded worker group so login bursts never stall game traffic.
                ok = await self._run_auth_kdf(
                    verify_password,
                    password,
                    acct.pw_salt,
                    acct.pw_hash,
                    acct.pw_iters,
                )
                if not ok:
                    return None, -3
            else:
                # Strict mode must not let the first remote claimant choose a password for an
                # existing passwordless account (e.g. one created earlier under open mode).
                if self.cfg.auth_mode == "strict":
                    return None, -3
                # Register mode binds a password on first login of an account without one.
                acct.pw_salt, acct.pw_hash, acct.pw_iters = await self._run_auth_kdf(
                    hash_password,
                    password,
                    iterations=self.cfg.pw_iterations,
                )
                await self.save_async(acct, touch_auth=True)
            return acct, 0

    async def authenticate_login(
        self, name: str, password: str, peer_ip: str
    ) -> tuple[Optional[AccountSession], int]:
        """Fresh password login gate for 1003/15001 (M-14/F-22). Returns (acct, 0) or (None, -3 / -50).

        Error codes from sub_72AF20 (0x0072AF20 L396534):
          -3  -> T_MSG_NET_008 (bad auth info / wrong password)
          -50 -> custom 128B CP950 message @4 (account suspended)
        Rate-limited requests use the existing generic -3 response and do not create accounts.
        """
        if not name:
            return None, -3
        if not self._auth_attempt_limiter.allow(peer_ip):
            return None, -3
        acct = self.accounts.get(name)
        if acct is not None:
            return await self._authenticate_account_locked(acct, password)
        if validate_account_name(name) is not None:
            LOG.warning("rejected reserved/invalid new account name %r from %s", name, peer_ip)
            return None, -3
        if self.cfg.auth_mode == "strict":
            return None, -3
        if self.cfg.auth_mode != "open":
            # Reject malformed credentials before reserving an account row or starter character.
            try:
                if not password_bytes(password):
                    return None, -3
            except ValueError:
                return None, -3
        try:
            acct = await self.get_or_create_account_async(name, peer_ip)
        except AccountIdentityConflictError:
            LOG.warning("account %r was concurrently registered; rejecting until reload", name)
            return None, -3
        return await self._authenticate_account_locked(acct, password)

    @staticmethod
    def ban_message(acct: AccountSession) -> str:
        return acct.ban_reason or DEFAULT_BAN_REASON

    def get_or_create_account(self, name: str, peer_ip: str) -> AccountSession:
        """Sync-only setup/test helper; the network login path must call the async variant."""
        acct = self.accounts.get(name) if name else None
        if acct is None:
            prob = validate_account_name(name) if name else "empty account name"
            if prob is not None:
                raise ValueError(f"cannot create account {name!r}: {prob}")
            key = name
            uid = self.allocate_uid()
            starter = (
                [self._make_starter_char(name=self._unique_char_name(self.cfg.default_char_name))]
                if self.cfg.auto_create_char
                else []
            )
            acct = AccountSession(
                account=key,
                uid=uid,
                ticket=secrets.token_hex(18).upper().encode("ascii"),
                chars=starter,
                points=self.cfg.initial_bp,
                cash=self.cfg.initial_sp,
                peer_ip=peer_ip,
            )
            acct.sync_currency()
            self.save_now(acct, touch_auth=True, create_only=True)
            self.accounts[name] = acct
        acct.peer_ip = peer_ip
        acct.sync_currency()
        return acct

    async def get_or_create_account_async(self, name: str, peer_ip: str) -> AccountSession:
        """F-28: create a login account without doing SQLite I/O on the event loop."""
        acct = self.accounts.get(name) if name else None
        if acct is not None:
            acct.peer_ip = peer_ip
            acct.sync_currency()
            return acct
        prob = validate_account_name(name) if name else "empty account name"
        if prob is not None:
            raise ValueError(f"cannot create account {name!r}: {prob}")
        async with self._char_creation_lock:
            acct = self.accounts.get(name)
            if acct is None:
                uid = await self.allocate_uid_async()
                starter: list[CharSummary] = []
                if self.cfg.auto_create_char:
                    starter_name = await self._unique_char_name_async(self.cfg.default_char_name)
                    starter.append(await self._make_starter_char_async(name=starter_name))
                acct = AccountSession(
                    account=name,
                    uid=uid,
                    ticket=secrets.token_hex(18).upper().encode("ascii"),
                    chars=starter,
                    points=self.cfg.initial_bp,
                    cash=self.cfg.initial_sp,
                    peer_ip=peer_ip,
                )
                acct.sync_currency()
                # The creation lock reserves the starter name until the atomic DB insert commits.
                # Publish only after save succeeds, so a storage collision cannot leave a ghost RAM
                # account or overwrite a concurrent CLI/server registration.
                await self.save_async(acct, touch_auth=True, create_only=True)
                self.accounts[name] = acct
            acct.peer_ip = peer_ip
            acct.sync_currency()
            return acct

    def _make_starter_char(
        self,
        *,
        name: str,
        char_type: int | None = None,
        face: int = 0,
        height: int | None = None,
        position: int | None = None,
        skin: int = 0,
    ) -> CharSummary:
        """Create a character; omitted template fields use this server's private auto-create policy."""
        char_type = self.cfg.default_char_type if char_type is None else char_type
        height = self.cfg.default_char_height if height is None else height
        position = self.cfg.default_char_position if position is None else position
        starters = default_items(char_type)
        owned = tuple(
            OwnedItem(code, self.allocate_item_uid(), True, 0, int(time.time()))
            for code in starters
        )
        return CharSummary(
            char_id=self.allocate_char_id(),
            name=name,
            level=1,
            char_type=char_type,
            face=face,
            height=height,
            position=position,
            skin=skin,
            owned_items=owned,
            bp=self.cfg.initial_bp,
            sp=self.cfg.initial_sp,
        )

    async def _make_starter_char_async(
        self,
        *,
        name: str,
        char_type: int | None = None,
        face: int = 0,
        height: int | None = None,
        position: int | None = None,
        skin: int = 0,
    ) -> CharSummary:
        """Async path; omitted template fields use policy, while ID reservations use worker I/O."""
        char_type = self.cfg.default_char_type if char_type is None else char_type
        height = self.cfg.default_char_height if height is None else height
        position = self.cfg.default_char_position if position is None else position
        owned_list: list[OwnedItem] = []
        for code in default_items(char_type):
            iuid = await self.allocate_item_uid_async()
            owned_list.append(OwnedItem(code, iuid, True, 0, int(time.time())))
        return CharSummary(
            char_id=await self.allocate_char_id_async(),
            name=name,
            level=1,
            char_type=char_type,
            face=face,
            height=height,
            position=position,
            skin=skin,
            owned_items=tuple(owned_list),
            bp=self.cfg.initial_bp,
            sp=self.cfg.initial_sp,
        )

    # -- Account, channel, and lobby state ----------------------------------

    def lobby_peers(self, channel_id: Optional[int] = None) -> list["ClientConnection"]:
        seen: set[int] = set()
        out: list[ClientConnection] = []
        for conn in self.online.values():
            if conn.stage == "lobby" and id(conn) not in seen:
                if channel_id is not None and conn.channel_id != channel_id:
                    continue
                seen.add(id(conn))
                out.append(conn)
        return out

    def channel_population(self, channel_id: int) -> int:
        return sum(
            1
            for conn in self.online.values()
            if conn.channel_id == channel_id
            and conn.stage
            in (
                "entering_channel",
                "lobby",
                "room",
                "game",
                "switching",
                "itemshop",
                "myitemshop",
                "skillshop",
                "myskillshop",
            )
        )

    def live_channels(self) -> list[ChannelInfo]:
        out: list[ChannelInfo] = []
        for c in self.channels:
            pop = self.channel_population(c.channel_id)
            out.append(
                ChannelInfo(
                    channel_id=c.channel_id,
                    name=c.name,
                    cur_load=min(pop, c.max_load),
                    max_load=c.max_load,
                    min_level=c.min_level,
                    max_level=c.max_level,
                    is_open=c.is_open,
                )
            )
        return out

    def find_by_char_name(self, name: str) -> Optional["ClientConnection"]:
        low = name.casefold()
        for conn in self.online.values():
            if conn.account is not None and conn.stage in (
                "lobby",
                "room",
                "game",
                "itemshop",
                "myitemshop",
                "skillshop",
                "myskillshop",
            ):
                ch = conn.account.current_char()
                if ch is not None and ch.name.casefold() == low:
                    return conn
        return None

    def find_character(
        self, name: str
    ) -> tuple[AccountSession, CharSummary, Optional["ClientConnection"]] | None:
        """DB-style character lookup for /find & button_myinfo (works for offline characters too)."""
        online_conn = self.find_by_char_name(name)
        if online_conn is not None and online_conn.account is not None:
            ch = online_conn.account.current_char()
            if ch is not None:
                return online_conn.account, ch, online_conn
        low = name.casefold()
        for acct in self.accounts.values():
            for ch in acct.chars:
                if ch.name.casefold() == low:
                    return acct, ch, self.online.get(acct.account)
        return None

    # -- room helpers (docs/07) ---------------------------------------------

    def broadcast_room_remove(self, room: GameRoom) -> None:
        rm = build_8002_remove(room.room_no)
        end = build_8002_end()
        rm_new = build_3002_remove(room.room_no)
        end_new = build_3002_end()
        for peer in self.lobby_peers(room.channel_id):
            # D-19: never send any 8002 subcmd=0 here; route incremental updates by active tab.
            if peer.room_list_new_tab:
                if peer.new_tab_kind != 0:  # M-10 club-room list is a distinct empty namespace
                    continue
                peer.send(3002, rm_new)
                peer.send(3002, end_new)
            else:
                peer.send(8002, rm)
                peer.send(8002, end)

    def broadcast_room_upsert(self, room: GameRoom, subcmd: int = 2) -> None:
        summary = room.summary()
        pkt = build_8002_upsert(summary, subcmd=subcmd)
        end = build_8002_end()
        pkt_new = build_3002_upsert(
            summary,
            subcmd=subcmd,
            allow_observer=room.allow_observer,
            members=room.observer_member_pairs(),
        )
        end_new = build_3002_end()
        open_waiting = room.is_waiting_open()
        for peer in self.lobby_peers(room.channel_id):
            if peer.room_list_new_tab:
                if peer.new_tab_kind != 0:  # M-10 club-room list is a distinct empty namespace
                    continue
                if peer.new_tab_wait_only and not open_waiting:
                    # A room that just filled up / started leaves the wait-only view.
                    peer.send(3002, build_3002_remove(room.room_no))
                else:
                    peer.send(3002, pkt_new)
                peer.send(3002, end_new)
            else:
                peer.send(8002, pkt)
                peer.send(8002, end)

    def _remove_lobby_avatar_from_peers(self, conn: "ClientConnection") -> None:
        """F-37: entering a Room removes the player's court-side 3D avatar from lobby peers.

        Room sub_813C60 and Lobby sub_B0BE80 share ONE CObserverSystem singleton per client
        (app->vtable[92]()); peers must receive 6017 op=3 on room entry and op=1 on return
        (op=2 is ignored once the entry was removed, sub_B0BE80 case 2 L848232).
        """
        if not (conn._in_lobby_presence and self.cfg.spawn_lobby_avatar):
            return
        if conn.account is None or not conn.account.chars:
            return
        rm = build_6017_remove(conn._current_char().name)
        for peer in self.lobby_peers(conn.channel_id):
            if peer is not conn:
                peer.send(6017, rm)

    def allocate_room_no(self) -> int:
        """Return an unused positive signed-i32 room ID, wrapping only after the wire ceiling.

        Room numbers appear in signed i32 fields (e.g. 8002/3002/8006). Keep the historical
        increasing sequence while possible; after MAX_ROOM_NO, wrap to 1 and skip IDs still
        occupied. This avoids `struct.error` on long-lived servers without reusing a live room.
        """
        if len(self.rooms) >= MAX_ROOM_NO:
            raise RuntimeError("all signed-i32 room IDs are occupied")
        candidate = self._next_room_no
        if not 1 <= candidate <= MAX_ROOM_NO:
            candidate = 1
        first = candidate
        while candidate in self.rooms:
            candidate = 1 if candidate == MAX_ROOM_NO else candidate + 1
            if candidate == first:
                raise RuntimeError("all signed-i32 room IDs are occupied")
        self._next_room_no = 1 if candidate == MAX_ROOM_NO else candidate + 1
        return candidate

    def create_room(self, conn: "ClientConnection", title: str = "") -> Optional[GameRoom]:
        """Create a waiting room, or return None if the account has no character (F-24)."""
        if conn.account is None:
            return None
        ch = conn.account.current_char()
        if ch is None:
            return None
        self._remove_lobby_avatar_from_peers(conn)
        room_no = self.allocate_room_no()
        room = GameRoom(
            room_no=room_no,
            title=title or ROOM_TITLE_TEMPLATE.format(name=ch.name),
            channel_id=conn.channel_id,
            max_players=self.cfg.room_max_players,
            map_id=self.cfg.default_map,
        )
        self.rooms[room_no] = room
        member = RoomMember(conn=conn, team=0, slot=0, chief=True, ready=False)
        room.members[conn.account.account] = member
        conn.room = room
        conn.stage = "room"
        conn._in_lobby_presence = False
        self.broadcast_room_upsert(room, subcmd=1)
        return room

    def join_room(self, conn: "ClientConnection", room_no: int) -> tuple[Optional[GameRoom], int]:
        if conn.account is None:
            return None, -31
        if conn.account.current_char() is None:
            return None, -31
        room = self.rooms.get(room_no)
        if room is None:
            return (
                None,
                -1,
            )  # no dedicated 'no such room' code in 8006; on_8005 adds 5002 notice
        if room.channel_id != conn.channel_id:
            return None, -1  # rooms are isolated per channel
        if room.playing:
            # Internal 'playing' signal: on_8005 maps this to wire -1 + 5002 notice (F-32),
            # because wire -2 in 8006 is T_MSG_MATCH_028 (kicked re-entry ban).
            return None, -2
        team = room.pick_team()
        if team is None:
            # FIXED (F-32): -1 -> T_MSG_MATCH_052 (team/room full); -6 is blacklist MATCH_053.
            return None, -1
        slot = room.free_slot(team)
        assert slot is not None
        self._remove_lobby_avatar_from_peers(conn)
        room.members[conn.account.account] = RoomMember(conn=conn, team=team, slot=slot)
        conn.room = room
        conn.stage = "room"
        conn._in_lobby_presence = False
        self.broadcast_room_upsert(room, subcmd=2)
        return room, 0

    @staticmethod
    def _cancel_room_timers(room: GameRoom) -> None:
        for attr in ("end_timer", "result_timer"):
            h = getattr(room, attr)
            if h is not None:
                h.cancel()
                setattr(room, attr, None)
        if room.collect_task is not None:
            room.collect_task.cancel()
            room.collect_task = None
        room.collecting_stats = False

    def _release_room_relays(self, room: GameRoom, *, account: Optional[str] = None) -> None:
        if self.relay is None or not room.relays:
            return
        if account is None:
            keys = set(room.relays)
        else:
            keys = {k for k in room.relays if account in k}
        if keys:
            self.relay.release_many(keys)
            room.relays.difference_update(keys)

    def note_game_progress(self, conn: "ClientConnection", pid: int) -> None:
        """Track C->S 6200 (0B) / 7012 (4B {1}) sent from CInterfaceLayer_Result.

        Host sends 7012{1}+6200 when its 19s post-match celebration ends (state 13 -> 14,
        sub_A48EB0 L757714..757725). Each client sends 6200+7012{1} on button_goroom
        (sub_7F7B80 L485762) or when the Result auto-advance timer expires (L486812).
        Once every in-game member has reported, end_room_game() broadcasts 8107{0} so
        sub_A2C910 pops Game/Result and re-shows Room (room+1228=1 -> auto 8023/6018).
        """
        room = conn.room
        acct = conn.account.account if conn.account is not None else ""
        if room is None or not acct or not room.playing or conn.stage != "game":
            return
        if acct not in room.members:
            return
        first = acct not in room.finish_votes
        room.finish_votes.add(acct)
        is_host = acct == room.host_account
        if first:
            LOG.info(
                "room %d seq=%d [%s] %d result-done (%d/%d in-game)%s",
                room.room_no,
                room.game_seq,
                conn.label,
                pid,
                sum(
                    1
                    for m in room.in_game_members()
                    if m.conn.account and m.conn.account.account in room.finish_votes
                ),
                len(room.in_game_members()),
                " [Host]" if is_host else "",
            )
        if is_host and room.result_timer is None and self.cfg.p2p_result_timeout > 0:
            seq = room.game_seq
            room.result_timer = asyncio.get_running_loop().call_later(
                self.cfg.p2p_result_timeout,
                lambda r=room, s=seq: self.end_room_game(
                    r,
                    reason="result timeout after Host finished",
                    expected_seq=s,
                ),
            )
        self._maybe_finish_match(room)

    def _maybe_finish_match(self, room: GameRoom) -> None:
        if not room.playing or room.handshake is not None:
            return
        if self.rooms.get(room.room_no) is not room:
            return
        in_game = [m for m in room.in_game_members() if m.conn.account is not None]
        if in_game and all(m.conn.account.account in room.finish_votes for m in in_game):
            self.end_room_game(room, reason="all in-game players finished result")

    def end_room_game(
        self,
        room: GameRoom,
        *,
        reason: str = "match end",
        expected_seq: Optional[int] = None,
        abort: bool = False,
    ) -> int:
        """Finish/abort an in-progress match and return all in-game members to Room via S->C 8107.

        Normal completion first sends S->C 7071 (0B) to every in-game client (client sub_A28430
        immediately replies C->S 7072 80B), then 8107{0}. EXP/BP/W-L settlement is committed once
        per `game_seq` after a short stat-collection grace window (D-17), so late 7072 reports
        sent just before 8107 is processed are still counted. Aborted matches (`abort=True`,
        e.g. Host left mid-game) skip 7071 and award nothing.
        """
        if expected_seq is not None and room.game_seq != expected_seq:
            return 0
        if room.handshake is not None:
            room.handshake.cancel()
            room.handshake = None
        self._cancel_room_timers(room)
        if not room.playing:
            return 0
        if self.rooms.get(room.room_no) is not room:
            return 0
        seq = room.game_seq
        can_settle = (
            not abort
            and seq > room.settled_seq
            and bool(room.roster_snapshot)
            and self.cfg.stat_collect_timeout > 0
        )
        room.playing = False
        room.finish_votes.clear()
        room.host_account = ""
        if not can_settle:
            room.settlement_host_account = ""
        self._release_room_relays(room)
        room.resize(room.max_players)  # compact slots if anyone left mid-match
        returned = 0
        in_game_conns: list[ClientConnection] = []
        for m in list(room.members.values()):
            m.ready = False
            if m.conn.stage == "game" and not m.conn.writer.is_closing():
                in_game_conns.append(m.conn)
                m.conn.stage = "room"
                if can_settle and self.cfg.request_stat_report:
                    m.conn.send(7071, b"")
                m.conn.send(8107, build_game_end(0))
                returned += 1
        self.broadcast_room_upsert(room, subcmd=2)
        LOG.info(
            "room %d seq=%d END (%s): %s8107(0) to %d players -> back to Room",
            room.room_no,
            seq,
            reason,
            "7071 + " if (can_settle and self.cfg.request_stat_report) else "",
            returned,
        )
        if can_settle:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                self._settle_match_now(room, seq)
            else:
                room.collecting_stats = True
                room.collect_seq = seq
                task = loop.create_task(self._settle_after_grace(room, seq))
                task.set_name(f"match-settlement-room-{room.room_no}-seq-{seq}")
                room.collect_task = task
                self._settle_tasks.add(task)
                task.add_done_callback(self._on_settlement_task_done)
        return returned

    def _on_settlement_task_done(self, task: asyncio.Task[None]) -> None:
        """Retrieve background settlement errors and log metadata without exception text."""
        self._settle_tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            LOG.error(
                "[%s] match settlement task failed (%s)",
                task.get_name(),
                type(exc).__name__,
            )

    async def _settle_after_grace(self, room: GameRoom, seq: int) -> None:
        """Wait for C->S 7072 replies (sent in response to 7071 before 8107), then settle once."""
        try:
            try:
                await asyncio.sleep(min(max(0.05, self.cfg.stat_collect_timeout), 3.0))
            except asyncio.CancelledError:
                # Shutdown path: still commit whatever valid reports arrived before cancelling.
                if seq > room.settled_seq:
                    for name in self._settle_match_now(room, seq):
                        acct = self.accounts.get(name)
                        if acct is not None:
                            try:
                                await self.save_async(acct)
                            except Exception:
                                LOG.exception("failed to persist shutdown settlement for %r", name)
                raise

            if seq <= room.settled_seq:
                return
            credited = self._settle_match_now(room, seq)
            if not credited:
                return  # no 7072 reports / no eligible participation -> zero extra packets
            # Freeze the participant list before the first await; the collection gate remains
            # active until this task has persisted and pushed the completed settlement.
            participant_names = tuple(room.roster_snapshot)
            touched_conns: list[ClientConnection] = []
            for account_name in participant_names:
                acct = self.accounts.get(account_name)
                if acct is None:
                    continue
                try:
                    await self.save_async(acct)
                except Exception:
                    LOG.exception("failed to persist post-match stats for %r", account_name)
                conn = self.online.get(account_name)
                if conn is not None:
                    touched_conns.append(conn)
            for conn in touched_conns:
                acct = conn.account
                if acct is None:
                    continue
                ch = acct.current_char()
                if ch is None:
                    continue
                # 6077 is handled globally (sub_5F5110) AND in Room/Lobby/Shops; Room has no 6011.
                conn.send(6077, build_6077(ch.sp, ch.bp))
                if conn.stage == "room" and conn.room is not None:
                    member = conn._room_member()
                    if member is not None:
                        conn.room.broadcast_6017(member.add_packet())
                elif conn.stage == "lobby":
                    conn.send(6011, build_6011(ch))
                    if self.cfg.spawn_lobby_avatar:
                        pkt = conn._lobby_user_pkt(conn)
                        for peer in conn._lobby_peers():
                            peer.send(6017, pkt)
        finally:
            if room.collect_task is asyncio.current_task():
                room.collect_task = None
                room.collecting_stats = False

    def record_stat_report(self, conn: "ClientConnection", report: MatchStatReport) -> bool:
        """Accept the first 7072 report per roster player and game_seq; ignore later duplicates."""
        room = conn.room
        acct = conn.account
        if room is None or acct is None:
            return False
        active_seq = room.collect_seq if room.collecting_stats else room.game_seq
        if active_seq <= room.settled_seq:
            LOG.debug("[%s] 7072 for already-settled seq=%d ignored", conn.label, active_seq)
            return False
        if acct.account not in room.roster_snapshot:
            return False
        # First report for this (account, game_seq) wins; duplicates cannot overwrite.
        if room.stat_seq.get(acct.account) == active_seq:
            return False
        room.stat_seq[acct.account] = active_seq
        room.stat_reports[acct.account] = report
        LOG.info(
            "[%s] 7072 seq=%d pts=%d sec=%.1f stats=%s",
            conn.label,
            active_seq,
            report.points,
            report.play_seconds,
            report.stats14,
        )
        return True

    def _clamp_match_statistics(
        self,
        snapshot: dict[str, tuple[int, int, str]],
        reports: dict[str, MatchStatReport],
        sec_cap: float,
    ) -> tuple[dict[str, float], dict[str, tuple[int, ...]]]:
        """Clamp reported play time and stats to the per-match local policy bounds."""
        secs: dict[str, float] = {}
        clamped: dict[str, tuple[int, ...]] = {}
        for acct_name in snapshot:
            report = reports.get(acct_name)
            sec = min(max(0.0, report.play_seconds if report else 0.0), sec_cap)
            # Players who never reported 7072 get 0 play credit (cannot farm by idling).
            secs[acct_name] = sec
            minutes = max(1.0 / 6.0, sec / 60.0)
            per_cap = int(self.cfg.max_stat_per_min * minutes) + 5
            raw_stats = report.stats14 if report else (0,) * 14
            clamped[acct_name] = tuple(
                max(0, min(int(value), per_cap * 3 if index == 0 else per_cap))
                for index, value in enumerate(raw_stats)
            )
        return secs, clamped

    def _bounded_match_scores(
        self,
        room: GameRoom,
        seq: int,
        host_account: str,
        snapshot: dict[str, tuple[int, int, str]],
        reports: dict[str, MatchStatReport],
        clamped: dict[str, tuple[int, ...]],
        sec_cap: float,
    ) -> list[int]:
        """Apply local team-score and elected-Host contribution caps to 7072 reports."""
        team_scores = [0, 0]
        for acct_name, (team, _char_id, _char_name) in snapshot.items():
            team_index = 1 if team == 1 else 0
            team_scores[team_index] += clamped[acct_name][0]

        # 7072 carries each player's own counters, not an independent team-score consensus.
        # Keep the elected Host identity from game start; room.host_account is cleared at end.
        if host_account in snapshot and host_account in reports:
            host_team = 1 if snapshot[host_account][0] == 1 else 0
            host_points = clamped[host_account][0]
            host_cap = int(self.cfg.max_stat_per_min * max(1.0, sec_cap / 60.0)) * 2
            if host_points > host_cap:
                LOG.warning(
                    "room %d seq=%d Host %r stat anomaly (host_pts=%d cap=%d); clamping",
                    room.room_no,
                    seq,
                    host_account,
                    host_points,
                    host_cap,
                )
                team_scores[host_team] -= host_points - host_cap

        return [min(max(0, score), self.cfg.max_match_team_score) for score in team_scores]

    @staticmethod
    def _match_outcome(
        snapshot: dict[str, tuple[int, int, str]],
        reports: dict[str, MatchStatReport],
        secs: dict[str, float],
        clamped: dict[str, tuple[int, ...]],
        team_scores: list[int],
    ) -> tuple[bool, int, str]:
        """Return (has_result, winning_team, MVP account) from the bounded team scores."""
        has_result = (
            len(reports) > 0
            and any(secs[acct_name] >= 20.0 for acct_name in reports)
            and team_scores[0] != team_scores[1]
            and max(team_scores) > 0
        )
        winning_team = 0 if team_scores[0] > team_scores[1] else 1
        # MVP on winning team: pts + 1.5*reb + 1.5*ast (stats14[0], [1], [2]).
        mvp_account = ""
        if has_result:
            mvp_account = max(
                (
                    acct_name
                    for acct_name in snapshot
                    if (1 if snapshot[acct_name][0] == 1 else 0) == winning_team
                ),
                key=lambda acct_name: (
                    clamped[acct_name][0]
                    + 1.5 * clamped[acct_name][1]
                    + 1.5 * clamped[acct_name][2]
                ),
                default="",
            )
        return has_result, winning_team, mvp_account

    def _credit_match_participant(
        self,
        room: GameRoom,
        seq: int,
        account_name: str,
        roster_entry: tuple[int, int, str],
        *,
        has_report: bool,
        seconds: float,
        stats: tuple[int, ...],
        has_result: bool,
        winning_team: int,
        mvp_account: str,
    ) -> bool:
        """Apply one eligible player's settlement and report whether a character was credited."""
        if not has_report or seconds < 5.0:
            return False
        acct = self.accounts.get(account_name)
        if acct is None:
            return False
        team, char_id, char_name = roster_entry
        character = next((item for item in acct.chars if item.char_id == char_id), None)
        if character is None:
            return False

        participation = min(1.0, seconds / 120.0)
        won = has_result and (1 if team == 1 else 0) == winning_team
        exp_gain = int(round((40 + 0.35 * min(seconds, 600)) * participation))
        bp_gain = int(round((30 + 0.20 * min(seconds, 600)) * participation))
        if has_result:
            exp_gain += 40 if won else 10
            bp_gain += 60 if won else 20
            if won and account_name == mvp_account:
                exp_gain += 20
                bp_gain += 50

        level, exp = character.level, character.exp + exp_gain
        while level < MAX_CHAR_LEVEL and exp >= exp_for_next_level(level):
            exp -= exp_for_next_level(level)
            level += 1
        if level >= MAX_CHAR_LEVEL:
            exp = min(exp, exp_for_next_level(MAX_CHAR_LEVEL) - 1)

        totals = tuple(
            old + new
            for old, new in zip(
                (tuple(character.stat_totals) + (0,) * 14)[:14],
                stats,
            )
        )
        stats22 = list((tuple(character.stats22) + (0,) * 22)[:22])
        if has_result:
            indices = (0, 2, 4) if won else (1, 3, 5)
            for index in indices:
                stats22[index] += 1

        updated = replace(
            character,
            level=level,
            exp=exp,
            bp=min(MAX_CURRENCY_I32, character.bp + bp_gain),
            wins=character.wins + (1 if has_result and won else 0),
            losses=character.losses + (1 if has_result and not won else 0),
            season_wins=character.season_wins + (1 if has_result and won else 0),
            season_losses=character.season_losses + (1 if has_result and not won else 0),
            points=max(0, character.points + (10 if won else (-5 if has_result else 0))),
            play_time_sec=character.play_time_sec + int(seconds),
            stat_totals=totals,
            stats22=tuple(stats22),
        )
        acct.chars[acct.chars.index(character)] = updated
        acct.sync_currency()
        self.mark_dirty(acct)
        LOG.info(
            "settle room=%d seq=%d %s: won=%s sec=%.0f +EXP=%d (Lv%d, %d/%d) +BP=%d pts=%s",
            room.room_no,
            seq,
            char_name,
            won if has_result else "no-result",
            seconds,
            exp_gain,
            level,
            exp,
            exp_for_next_level(level),
            bp_gain,
            stats[0],
        )
        return True

    def _settle_match_now(self, room: GameRoom, seq: int) -> set[str]:
        """Apply D-17 local clamps and idempotent EXP/BP/W-L credit to the frozen roster.

        The score inputs remain client-reported; local caps do not establish authoritative
        game results. Returns account names whose characters actually received credit.
        """
        if seq <= room.settled_seq:
            return set()
        room.settled_seq = max(room.settled_seq, seq)
        snapshot = dict(room.roster_snapshot)
        host_account = room.settlement_host_account
        room.settlement_host_account = ""
        reports = {
            name: report
            for name, report in room.stat_reports.items()
            if name in snapshot and room.stat_seq.get(name) == seq
        }
        room.stat_reports.clear()
        room.stat_seq.clear()
        if not snapshot:
            return set()
        elapsed_wall = max(0.0, time.monotonic() - room.started_at) if room.started_at else 0.0
        sec_cap = min(
            self.cfg.max_match_play_sec,
            max(30.0, elapsed_wall * 1.5 + 15.0),
        )
        secs, clamped = self._clamp_match_statistics(snapshot, reports, sec_cap)
        bounded_scores = self._bounded_match_scores(
            room, seq, host_account, snapshot, reports, clamped, sec_cap
        )
        has_result, winning_team, mvp_acct = self._match_outcome(
            snapshot, reports, secs, clamped, bounded_scores
        )
        credited: set[str] = set()
        for account_name, roster_entry in snapshot.items():
            if self._credit_match_participant(
                room,
                seq,
                account_name,
                roster_entry,
                has_report=account_name in reports,
                seconds=secs[account_name],
                stats=clamped[account_name],
                has_result=has_result,
                winning_team=winning_team,
                mvp_account=mvp_acct,
            ):
                credited.add(account_name)
        return credited

    def _enter_game_now(self, room: GameRoom, *, host_account: str = "") -> None:
        """Commit room -> game transition: arm end timer, snapshot roster (D-17), send 6025{0}."""
        if self.rooms.get(room.room_no) is not room:
            return
        room.playing = True
        if not host_account:
            chief = next((m for m in room.members.values() if m.chief), None)
            host_account = chief.conn.account.account if chief and chief.conn.account else ""
        room.host_account = host_account
        room.settlement_host_account = host_account
        room.finish_votes.clear()
        room.last_seed = 0
        room.stat_reports.clear()
        room.stat_seq.clear()
        room.collecting_stats = False
        room.collect_seq = 0
        room.started_at = time.monotonic()
        room.roster_snapshot = {
            m.conn.account.account: (m.team, m.char.char_id, m.char.name)
            for m in room.members.values()
            if m.conn.account is not None
        }
        self._cancel_room_timers(room)
        room.handshake = (
            None  # relay pairs were transferred to room.relays in _on_handshake_success
        )
        if self.cfg.game_duration > 0:
            seq = room.game_seq
            room.end_timer = asyncio.get_running_loop().call_later(
                self.cfg.game_duration,
                lambda r=room, s=seq: self.end_room_game(
                    r, reason="game_duration elapsed", expected_seq=s
                ),
            )
        self.broadcast_room_upsert(room, subcmd=2)
        count = 0
        for m in list(room.members.values()):
            m.ready = False
            if not m.conn.writer.is_closing():
                m.conn.stage = "game"
                m.conn.send(6025, build_6025(0))
                count += 1
        LOG.info(
            "room %d seq=%d START: 6025(0) to %d players (map=%d, max=%d, host=%s)",
            room.room_no,
            room.game_seq,
            count,
            room.map_id,
            room.max_players,
            host_account or "(none)",
        )

    def _on_handshake_success(
        self, room: GameRoom, hs: GameStartHandshake, host_account: str
    ) -> None:
        if room.handshake is not hs or self.rooms.get(room.room_no) is not room:
            return
        # Transfer ownership of any relay pairs to the room for the whole match lifetime.
        self._release_room_relays(room)
        room.relays.update(hs.relays.keys())
        hs.relays.clear()
        self._enter_game_now(room, host_account=host_account)

    def _abort_room_start(
        self, room: GameRoom, reason: str, *, code: int = START_REJECT_UNLOCK
    ) -> None:
        """Cancel a pending P2P start and return the Room UI to its idle/unlocked state (F-41).

        Clicking button_gamestart (L504078) or the 5s auto-start (L492904) disables the Start
        AND Leave buttons locally and sets Room+1853=1 BEFORE sending 6022. Only S->C 6025
        with res!=0 (sub_818590 L499024..499041) or 6047 clears +1853 on the room master;
        sending 5002 chat alone leaves the master permanently stuck in the room.
        """
        if room.handshake is not None:
            room.handshake.cancel()
            room.handshake = None
        room.playing = False
        self._cancel_room_timers(room)
        room.finish_votes.clear()
        room.host_account = ""
        self._release_room_relays(room)
        if self.rooms.get(room.room_no) is not room or not room.members:
            return
        notice = build_5002(9, SYSTEM_SPEAKER_NAME, reason)
        unlock = build_6025(code)
        for m in list(room.members.values()):
            m.ready = False
            if m.conn.stage == "room" and not m.conn.writer.is_closing():
                m.conn.send(5002, notice)
                m.conn.send(6025, unlock)
        self.broadcast_room_upsert(room, subcmd=2)
        LOG.info(
            "room %d back to waiting after start abort (6025 res=%d): %s",
            room.room_no,
            code,
            reason,
        )

    def _on_handshake_failed(self, room: GameRoom, hs: GameStartHandshake, reason: str) -> None:
        if room.handshake is not hs:
            return
        # Official 6025 error semantics (sub_818590 L498906..499023):
        #   -1 -> T_MSG_NET_012 "因虛擬IP問題，無法執行遊戲。" (STUN / ENet init failure)
        #   -2 -> T_MSG_NET_025 "其他玩家沒有回應" (peer / Host / Client no response)
        upper = reason.upper()
        code = -1 if ("STUN" in upper or "ENET" in upper) else -2
        self._abort_room_start(room, f"Game start failed: {reason}", code=code)

    def broadcast_system(self, text: str, channel_id: Optional[int] = None) -> int:
        """Channel/global system notice with per-layer chat_type (D-05).

        Lobby sub_70C350 only renders chat_type 0/12; Room sub_819DD0 renders room chat as 9.
        A single chat_type broadcast would silently vanish in one of the two layers.
        """
        pkt_lobby = build_5002(0, SYSTEM_SPEAKER_NAME, text)
        pkt_room = build_5002(9, SYSTEM_SPEAKER_NAME, text)
        pkt_shop = build_5002(3, SYSTEM_SPEAKER_NAME, text)
        n = 0
        for conn in list(self.online.values()):
            if channel_id is not None and conn.channel_id != channel_id:
                continue
            if conn.stage in _SHOP_STAGES:
                conn.send(5002, pkt_shop)
                n += 1
                continue
            if conn.stage == "lobby":
                conn.send(5002, pkt_lobby)
                n += 1
            elif conn.stage in ("room", "game"):
                conn.send(5002, pkt_room)
                n += 1
        return n

    def leave_room(
        self, conn: "ClientConnection", *, notify_self: bool = False, close_res: int = 0
    ) -> None:
        room = conn.room
        was_in_game = conn.stage == "game"
        was_playing = bool(room and room.playing)
        conn.room = None
        if room is None or conn.account is None:
            return
        member = room.members.pop(conn.account.account, None)
        if member is None:
            return
        leaving_account = conn.account.account
        leaving_name = conn._current_char().name
        was_host = was_playing and leaving_account == room.host_account
        start_abort = ""
        if room.handshake is not None:
            room.handshake.cancel()
            room.handshake = None
            room.playing = False
            was_playing = False
            start_abort = f"Game start cancelled: {leaving_name} left during P2P handshake"
            LOG.info(
                "room %d handshake cancelled: %s left mid-start",
                room.room_no,
                leaving_name,
            )
        if not room.members:
            self._cancel_room_timers(room)
            self._release_room_relays(room)
            room.playing = False
            self.rooms.pop(room.room_no, None)
            self.broadcast_room_remove(room)
        else:
            self._release_room_relays(room, account=leaving_account)
            room.broadcast_6017(build_6017_remove(member.char.name))
            if member.chief:
                member.chief = False
                new_chief = next(iter(room.members.values()))
                new_chief.chief = True
                new_chief.ready = False
                room.broadcast_update(new_chief)
            if was_playing:
                in_game = room.in_game_members()
                if was_host:
                    # FIXED (F-18): star-topology ENet P2P has NO host migration; if the
                    # elected P2P Host leaves (even 2v2->2v1 or 3v3->3v2), end immediately.
                    self.end_room_game(
                        room,
                        reason=f"P2P Host {leaving_name} left mid-game",
                        abort=True,
                    )
                elif in_game and (
                    len(in_game) <= 1 or room.team_count(0) == 0 or room.team_count(1) == 0
                ):
                    # Nobody can finish a match alone or with an empty opposing team.
                    self.end_room_game(room, reason=f"{leaving_name} left mid-game", abort=True)
                elif room.handshake is None:
                    # Everyone still on the Result screen already clicked button_goroom.
                    self._maybe_finish_match(room)
            if start_abort:
                # F-41: if a NON-master left mid-handshake, the master still has Room+1853=1;
                # 6025{START_REJECT_UNLOCK} must reset it or Start/Leave stay greyed out.
                self._abort_room_start(room, start_abort)
            else:
                self.broadcast_room_upsert(room, subcmd=2)
        if notify_self and not conn.writer.is_closing():
            conn.stage = "lobby"
            conn._in_lobby_presence = True
            # F-36: NEVER send 8064 (NULL Lobby pointer -> 0x596B4D crash when m_Observer==0).
            # 4002 is bound to sub_81AE40 in Room AND to sub_982FE0 -> sub_936830 in Game/Result;
            # both push a REAL Lobby[2] pointer regardless of 7012/8107 transition timing.
            conn.send(4002, build_4002(close_res))
            LOG.info(
                "[%s] left room %d%s -> 4002(%d) (back to lobby)",
                conn.label,
                room.room_no,
                " from Game" if was_in_game else "",
                close_res,
            )
            conn._announce_lobby_avatar()

    # -- Redirect-ticket lifecycle -----------------------------------------

    def _prune_redirects(self, peer_ip: str) -> list[PendingRedirect]:
        now = time.monotonic()
        q = [r for r in self.redirects.get(peer_ip, ()) if now - r.created <= self.cfg.redirect_ttl]
        if q:
            self.redirects[peer_ip] = q
        else:
            self.redirects.pop(peer_ip, None)
        return q

    def arm_redirect(
        self,
        acct: AccountSession,
        slot: str,
        peer_ip: str,
        channel_id: Optional[int] = None,
    ) -> None:
        acct.pending_slot = slot
        acct.peer_ip = peer_ip
        q = [r for r in self._prune_redirects(peer_ip) if r.account != acct.account]
        q.append(
            PendingRedirect(
                account=acct.account,
                slot=slot,
                created=time.monotonic(),
                channel_id=channel_id if channel_id is not None else 1,
                ticket=acct.ticket,
                token=acct.session_token,
            )
        )
        self.redirects[peer_ip] = q

    def clear_redirects_for_account(self, account: str) -> None:
        """Drop unconsumed PendingRedirect entries on fresh password login (F-17: ticket rotation)."""
        for ip in list(self.redirects):
            q = [r for r in self.redirects[ip] if r.account != account]
            if q:
                self.redirects[ip] = q
            else:
                self.redirects.pop(ip, None)

    def _match_redirect_index(
        self,
        q: list[PendingRedirect],
        *,
        ticket: bytes = b"",
        token: str = "",
        account: str = "",
        allow_account_fallback: bool = False,
    ) -> Optional[int]:
        # 1) Strongest: exact 37B ticket echo (C->S 1003/1023 @151 <- S->C 1004 tail).
        if ticket and ticket != b"\x00" * len(ticket):
            t = read_cstr(ticket)
            if t:
                for i in range(len(q) - 1, -1, -1):
                    if read_cstr(q[i].ticket) == t:
                        return i
                return None  # ticket was supplied but is stale/foreign: never guess another user
        # 2) Next: exact 21B session_token echo (C->S 1003 @225 / 1023 @209 <- S->C 1004 @4).
        if token:
            for i in range(len(q) - 1, -1, -1):
                if read_cstr(q[i].token) == token:
                    return i
            return None
        # 3) Account-name match: ONLY for loopback / --allow-insecure-reauth (F-25). On
        # remote IPs a bare account name must never claim another user's armed redirect.
        if account:
            if not allow_account_fallback:
                return None
            for i in range(len(q) - 1, -1, -1):
                if q[i].account.casefold() == account.casefold():
                    return i
            return None
        # 4) Tokenless packet (6385 is 0B by protocol): most recent armed redirect on this IP.
        return len(q) - 1 if q else None

    def peek_redirect(
        self,
        peer_ip: str,
        *,
        ticket: bytes = b"",
        token: str = "",
        account: str = "",
        allow_account_fallback: bool = False,
    ) -> Optional[PendingRedirect]:
        q = self._prune_redirects(peer_ip)
        idx = self._match_redirect_index(
            q,
            ticket=ticket,
            token=token,
            account=account,
            allow_account_fallback=allow_account_fallback,
        )
        return q[idx] if idx is not None else None

    def pop_redirect(
        self,
        peer_ip: str,
        *,
        ticket: bytes = b"",
        token: str = "",
        account: str = "",
        allow_account_fallback: bool = False,
    ) -> Optional[PendingRedirect]:
        q = self._prune_redirects(peer_ip)
        idx = self._match_redirect_index(
            q,
            ticket=ticket,
            token=token,
            account=account,
            allow_account_fallback=allow_account_fallback,
        )
        if idx is None:
            return None
        red = q.pop(idx)
        if q:
            self.redirects[peer_ip] = q
        else:
            self.redirects.pop(peer_ip, None)
        return red

    # -- Listener lifecycle and connection admission -----------------------

    async def start(self) -> None:
        """Start TCP/UDP/relay services transactionally; rollback any partial startup on error."""
        self._stopping = False
        try:
            await self._start_services()
        except BaseException:
            try:
                await self.stop()
            except BaseException:
                # Preserve the original bind/startup exception while reporting cleanup trouble.
                LOG.exception("startup rollback failed")
            raise

    async def _start_services(self) -> None:
        # Resolve the default UDP port before port=0 is replaced with the selected TCP port;
        # otherwise an ephemeral TCP test configuration would silently bind `actual + 1`.
        p2p_port = self._resolved_p2p_port
        self._load_from_store()
        self._schedule_save()
        want_game = self.cfg.game_port is not None
        ports = [("login", self.cfg.port)]
        if want_game and self.cfg.game_port != self.cfg.port:
            ports.append(("game", self.cfg.game_port))
        for kind, p in ports:
            srv = await asyncio.start_server(
                lambda r, w: self._on_client(r, w, r._transport.get_extra_info("sockname")[1]),
                host=self.cfg.host,
                port=p,
                backlog=self.cfg.tcp_backlog,
                limit=TCP_STREAM_READER_LIMIT,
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
        if p2p_port >= 0:
            loop = asyncio.get_running_loop()
            _, stun = await loop.create_datagram_endpoint(
                lambda: ENetStunProtocol(
                    retransmit_interval=self.cfg.p2p_enet_retransmit_interval,
                    retransmit_max=self.cfg.p2p_enet_retransmit_max,
                    peer_idle_timeout=self.cfg.p2p_enet_peer_idle_timeout,
                    max_peers=self.cfg.p2p_enet_max_peers,
                    max_unestablished_per_ip=self.cfg.p2p_enet_max_unestablished_per_ip,
                    unestablished_idle_timeout=self.cfg.p2p_enet_unestablished_idle_timeout,
                ),
                local_addr=(self.cfg.host, p2p_port),
            )
            self.stun = stun
            LOG.info(
                "listening on %s:%d (udp ENet STUN for 32102)",
                self.cfg.host,
                self.stun.port,
            )
        if self.cfg.p2p_relay:
            self.relay = P2PRelayManager(
                self.cfg.host,
                self.cfg.p2p_advertise_ip or self.cfg.advertise_ip,
                max_pairs=self.cfg.p2p_relay_max_pairs,
                idle_timeout=self.cfg.p2p_relay_idle_timeout,
            )
            self.relay.start()
            LOG.info(
                "transparent P2P UDP relay enabled on %s (advertise=%s, max_pairs=%d)",
                self.cfg.host,
                self.relay.advertise_ip,
                self.cfg.p2p_relay_max_pairs,
            )

    async def stop(self) -> None:
        # Stop new periodic scheduling first. In-flight to_thread writes cannot be cancelled;
        # wait for them below before the SQLite connection is closed.
        self._stopping = True
        if self._save_timer is not None:
            self._save_timer.cancel()
            self._save_timer = None
        for room in list(self.rooms.values()):
            if room.handshake is not None:
                room.handshake.cancel()
                room.handshake = None
            self._cancel_room_timers(room)
        if self.relay is not None:
            await self.relay.close()
            self.relay = None
        if self.stun is not None:
            self.stun.close()
            self.stun = None
        for srv in self._servers:
            srv.close()
        for srv in self._servers:
            await srv.wait_closed()
        self._servers.clear()
        # Close every accepted TCP socket, including pre-auth clients that are not in `online`.
        # Otherwise a caller can make shutdown wait for their handshake/idle timeout.
        for writer in tuple(self._conn_writers):
            writer.close()
        if self._conn_tasks:
            await asyncio.gather(*list(self._conn_tasks), return_exceptions=True)
        if self._settle_tasks:
            for t in list(self._settle_tasks):
                t.cancel()
            await asyncio.gather(*list(self._settle_tasks), return_exceptions=True)
        if self._flush_task is not None:
            flush_task = self._flush_task
            await asyncio.gather(flush_task, return_exceptions=True)
            if self._flush_task is flush_task:
                self._flush_task = None
        if self.store is not None:
            try:
                self.flush_dirty()
            finally:
                self.store.close()

    async def serve_forever(self) -> None:
        await asyncio.gather(*(srv.serve_forever() for srv in self._servers))

    def _on_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int
    ) -> None:
        """Synchronous asyncio callback: reject at the cap before allocating a client task."""
        if self._stopping or len(self._conn_tasks) >= self.cfg.max_tcp_connections:
            if not self._stopping:
                self._tcp_admission_rejected += 1
                now = time.monotonic()
                if now - self._last_tcp_admission_log >= 10.0:
                    LOG.warning(
                        "TCP admission cap reached; rejected %d connection(s) in interval "
                        "(active=%d cap=%d)",
                        self._tcp_admission_rejected,
                        len(self._conn_tasks),
                        self.cfg.max_tcp_connections,
                    )
                    self._tcp_admission_rejected = 0
                    self._last_tcp_admission_log = now
            writer.close()
            return
        task = asyncio.create_task(self._serve_client(reader, writer, port))
        self._conn_tasks.add(task)
        self._conn_writers.add(writer)

    async def _serve_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        port: int,
    ) -> None:
        task = asyncio.current_task()
        try:
            await ClientConnection(self, reader, writer, port).run()
        finally:
            if task is not None:
                self._conn_tasks.discard(task)
            self._conn_writers.discard(writer)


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
        # M-19 / D-19: which Lobby room-list system this connection last queried.
        # While room_list_new_tab is True the server must NEVER send 8002 subcmd=0.
        self.room_list_new_tab: bool = False
        self.new_tab_wait_only: bool = False
        self.new_tab_kind: int = 0
        self._close_after_flush = False
        self._in_lobby_presence = False  # True while announced to lobby peers (F-30)
        self._last_chat_ts = 0.0  # monotonic timestamp of last 5001 (F-35)
        self._pending_create: dict[str, Any] = {}  # M-16 Win8/Win9 character draft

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

    async def _handshake_steps(self) -> bool:
        # Client sub_C72710 sends id=10 len=0 and id=12 len=0 (docs/01 §2): any non-zero
        # plaintext length is malformed/DoS — never readexactly(attacker_length) (H-28).
        hdr = await self.reader.readexactly(8)
        pid, length = decode_plain_header(hdr)
        if pid != 10 or length != 0:
            LOG.warning(
                "[%s] expected handshake 10 len=0, got pid=%d len=%d",
                self.label,
                pid,
                length,
            )
            return False
        skey, ckey = struct.unpack("<II", os.urandom(8))
        self.send(11, build_handshake_11(skey, ckey))
        await self.writer.drain()

        hdr = await self.reader.readexactly(8)
        pid, length = decode_plain_header(hdr)
        if pid != 12 or length != 0:
            LOG.warning(
                "[%s] expected handshake 12 len=0, got pid=%d len=%d",
                self.label,
                pid,
                length,
            )
            return False
        self.coder = TCPPacketCoder(skey, ckey)
        self.stage = "connected"
        # Session keys decrypt this connection's traffic; never persist or emit them to logs.
        LOG.info("[%s] handshake OK", self.label)
        return True

    async def _handshake(self) -> bool:
        # Single total deadline for the whole 10->11->12 exchange (not per-read reset).
        return await asyncio.wait_for(self._handshake_steps(), self.cfg.handshake_timeout)

    async def run(self) -> None:
        LOG.info("[%s] accepted", self.label)
        try:
            if not await self._handshake():
                return
            while not self._close_after_flush:
                hdr = await asyncio.wait_for(self.reader.readexactly(8), self.cfg.idle_timeout)
                _, length, _ = TCPPacketCoder.decode_c2s_header(self.coder.c2s, hdr)
                if length > self.cfg.max_c2s_payload:
                    LOG.warning(
                        "[%s] C->S frame length %dB exceeds max_c2s_payload=%d; closing",
                        self.label,
                        length,
                        self.cfg.max_c2s_payload,
                    )
                    break
                body_timeout = min(self.cfg.idle_timeout, C2S_BODY_TIMEOUT)
                body = (
                    await asyncio.wait_for(self.reader.readexactly(length), body_timeout)
                    if length
                    else b""
                )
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
            try:
                if self.room is not None:
                    self.server.leave_room(self)
                if self.account is not None:
                    self.server.mark_dirty(self.account)
                    if self.server.online.get(self.account.account) is self:
                        try:
                            await self.server.save_async(self.account)
                        except Exception as exc:
                            # save_async restores the dirty marker; do not let a disk error
                            # bypass presence/online/socket cleanup or log exception text.
                            LOG.warning(
                                "[%s] account store save failed during disconnect (%s)",
                                self.label,
                                type(exc).__name__,
                            )
            finally:
                # Cleanup must run even if persistence fails or cancellation interrupts the
                # disconnect save. Remove lobby presence before unregistering (F-30).
                try:
                    if (
                        self.server.online.get(self.account.account if self.account else None)
                        is self
                    ):
                        self._leave_lobby_presence()
                finally:
                    try:
                        if (
                            self.account is not None
                            and self.server.online.get(self.account.account) is self
                        ):
                            del self.server.online[self.account.account]
                    finally:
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
            if self.account is None and pid not in PRE_AUTH_PIDS:
                LOG.warning(
                    "[%s] unauthenticated C->S pid=%d (%dB) denied; closing (F-17)",
                    self.label,
                    pid,
                    len(p),
                )
                self._close_after_flush = True
                return
            allowed = STAGE_ALLOW.get(pid)
            if allowed is not None and self.stage not in allowed:
                LOG.warning(
                    "[%s] C->S pid=%d dropped in stage=%s (allowed=%s)",
                    self.label,
                    pid,
                    self.stage,
                    sorted(allowed),
                )
                return
            await handler(p)
        else:
            # Unknown packet payloads may carry credentials or user data; log metadata only.
            LOG.info(
                "[%s] UNHANDLED C->S pid=%d len=%d stage=%s",
                self.label,
                pid,
                len(p),
                self.stage,
            )

    # -- Account binding and login policy ----------------------------------

    def _bind_account(self, acct: AccountSession) -> bool:
        if self.cfg.reject_duplicate and acct.account in self.server.online:
            return False
        old = self.server.online.get(acct.account)
        if old is not None and old is not self:
            old.writer.close()
        self.account = acct
        self.server.online[acct.account] = self
        return True

    async def _do_login(self, name: str, req_version_ok: bool = True, password: str = "") -> None:
        if self.cfg.strict_version and not req_version_ok:
            LOG.warning("[%s] client version mismatch -> 1004(-11)", self.label)
            self.send(1004, build_1004_error(-11))
            self._close_after_flush = True
            return
        if (
            self.cfg.auth_mode == "open"
            and not self._is_loopback()
            and not self.cfg.allow_remote_open_login
        ):
            LOG.warning(
                "[%s] remote open-mode fresh login denied for %r -> 1004(-3)",
                self.label,
                name,
            )
            self.send(1004, build_1004_error(-3))
            self._close_after_flush = True
            return
        acct, auth_err = await self.server.authenticate_login(name, password, self.peer_ip)
        if auth_err == -50:
            banned_acct = self.server.accounts.get(name)
            msg = self.server.ban_message(banned_acct) if banned_acct else DEFAULT_BAN_REASON
            self.send(1004, build_1004_error(-50, msg))
            self._close_after_flush = True
            LOG.warning("[%s] banned account %r rejected -> 1004(-50)", self.label, name)
            return
        if acct is None or auth_err != 0:
            LOG.warning(
                "[%s] login auth failed for %r (mode=%s) -> 1004(%d)",
                self.label,
                name,
                self.cfg.auth_mode,
                auth_err or -3,
            )
            self.send(1004, build_1004_error(auth_err or -3))
            self._close_after_flush = True
            return
        if not self._bind_account(acct):
            LOG.warning("[%s] duplicate login for %r -> 1004(-2)", self.label, acct.account)
            self.send(1004, build_1004_error(-2))
            self._close_after_flush = True
            return
        acct.pending_slot = None
        acct.last_login = time.time()
        # FIXED (F-17): drop unconsumed redirects bound to the OLD ticket before rotating both
        # credentials, so a previously observed ticket/redirect can never be replayed.
        self.server.clear_redirects_for_account(acct.account)
        acct.session_token = secrets.token_hex(10).upper().encode("ascii")  # 20 chars + NUL
        acct.ticket = secrets.token_hex(18).upper().encode("ascii")  # 36 chars + NUL
        acct.sync_currency()
        await self.server.save_async(acct, touch_auth=True)
        self.stage = "channel_select"
        is_gm = await self._is_gm()
        channels = [
            ChannelLoad(index=i, percent=min(100, round(100 * c.cur_load / max(1, c.max_load))))
            for i, c in enumerate(self.server.live_channels()[:10])
        ]
        self.send(
            1004,
            build_1004_login(
                session_token=acct.session_token,
                uid=acct.uid,
                acct_type=0,
                channels=channels,
                ticket=acct.ticket,
                gm=1 if is_gm else 0,
            ),
        )
        LOG.info(
            "[%s] login OK account=%r uid=%d gm=%s",
            self.label,
            acct.account,
            acct.uid,
            is_gm,
        )

    async def _is_gm(self) -> bool:
        if self.account is None:
            return False
        if self.account.account.casefold() in self.cfg.gm_accounts:
            return True
        await self.server.refresh_acl_async(self.account)
        return self.account.is_gm

    def _is_loopback(self) -> bool:
        return self.peer_ip in ("127.0.0.1", "::1", "localhost")

    def _send_system(self, text: str) -> None:
        """Layer-correct system chat: Lobby 0/12; Room/Game 9; Shops only render type 3/2 (F-19)."""
        if self.stage in _SHOP_STAGES:
            ctype = 3
        elif self.room is not None:
            ctype = 9
        else:
            ctype = 0
        self.send(5002, build_5002(ctype, SYSTEM_SPEAKER_NAME, text))

    async def _enter_lobby(self, acct: AccountSession, channel_id: int) -> bool:
        """Bind and enter Lobby after re-checking live DB ACL (F-25) and bind result (F-22)."""
        await self.server.refresh_acl_async(acct)
        if acct.banned:
            LOG.warning(
                "[%s] banned account %r blocked at lobby entry -> 1024(-3)",
                self.label,
                acct.account,
            )
            self.send(1024, build_1024(-3))
            self._close_after_flush = True
            return False
        ch = acct.current_char()
        if ch is None:
            LOG.warning(
                "[%s] account %r has no character at lobby entry -> 1024(-3)",
                self.label,
                acct.account,
            )
            self.send(1024, build_1024(-3))
            self._close_after_flush = True
            return False
        if not self._bind_account(acct):
            LOG.warning(
                "[%s] duplicate login for %r at lobby entry -> 1024(-2)",
                self.label,
                acct.account,
            )
            self.send(1024, build_1024(-2))
            self._close_after_flush = True
            return False
        acct.pending_slot = None
        self.channel_id = channel_id
        self.stage = "lobby"
        self.room_list_new_tab = False
        self.new_tab_wait_only = False
        self.new_tab_kind = 0
        self._in_lobby_presence = True
        self.send(1024, build_1024(0))
        self._send_lobby_users(announce=True)
        LOG.info(
            "[%s] entered lobby ch=%d as %r (char=%s)",
            self.label,
            self.channel_id,
            acct.account,
            ch.name,
        )
        return True

    def _leave_lobby_presence(self) -> None:
        """Idempotently broadcast 6017 op=3 to lobby peers when leaving/disconnecting (F-30)."""
        if not self._in_lobby_presence:
            return
        self._in_lobby_presence = False
        if self.account is None or not self.account.chars:
            return
        # If this session was already superseded by a newer login, do NOT remove the new
        # session's freshly announced avatar.
        if self.server.online.get(self.account.account) not in (None, self):
            return
        leave_pkt = build_6017_remove(self._current_char().name)
        for peer in self._lobby_peers():
            if peer is not self:
                peer.send(6017, leave_pkt)

    def _allow_account_fallback(self) -> bool:
        return self._is_loopback() or self.cfg.allow_insecure_reauth

    # -- Fresh login and Slot A/B/C re-authentication ----------------------

    async def on_1003(self, p: bytes) -> None:
        req = parse_login_request(1003, p, expected_version=self.cfg.client_version)
        LOG.info(
            "[%s] 1003 len=%d acct=%r char=%r session_token_present=%s param=%d ver=%r local_ip=%r",
            self.label,
            req.raw_len,
            req.account_input,
            req.char_name,
            bool(req.session_token),
            req.login_param,
            req.version_raw,
            req.local_ip,
        )
        if self.cfg.strict_version and not req.version_ok:
            await self._do_login(req.account_input, req.version_ok, req.password)
            return
        # m_Hsserverinterlock=1 path (sub_620760 L281339): client sends 1003 (not 6385) right
        # after connecting to Slot B/C **carrying ticket37/session_token** (F-17: a bare password
        # 1003 with NO credential must NEVER steal an armed Slot B/C redirect by account name).
        has_cred = bool(req.session_token) or bool(read_cstr(req.ticket37))
        if has_cred:
            red = self.server.pop_redirect(
                self.peer_ip,
                ticket=req.ticket37,
                token=req.session_token,
            )
            if red is not None and red.slot in ("B", "C") and red.account in self.server.accounts:
                acct = self.server.accounts[red.account]
                if req.account_input and req.account_input.casefold() != acct.account.casefold():
                    LOG.warning(
                        "[%s] 1003 credential belongs to %r but @0 acct=%r -> 1004(-1)",
                        self.label,
                        acct.account,
                        req.account_input,
                    )
                    self.send(1004, build_1004_error(-1))
                    self._close_after_flush = True
                    return
                await self.server.refresh_acl_async(acct)
                if acct.banned:
                    self.send(1004, build_1004_error(-50, self.server.ban_message(acct)))
                    self._close_after_flush = True
                    return
                acct.select_char_by_name(req.char_name)
                self.server.mark_dirty(acct)
                await self._enter_lobby(acct, red.channel_id)
                return
            # Redirect expired (>redirect_ttl) while reconnecting to Slot B/C: valid own
            # session_token still proves identity (never a rotated/stale ticket37 alone).
            cand = self.server.accounts.get(req.account_input)
            if (
                cand is not None
                and req.session_token
                and req.session_token == read_cstr(cand.session_token)
            ):
                await self.server.refresh_acl_async(cand)
                if cand.banned:
                    self.send(1004, build_1004_error(-50, self.server.ban_message(cand)))
                    self._close_after_flush = True
                    return
                prev = self.server.online.get(cand.account)
                ch_id = prev.channel_id if prev is not None else (self.channel_id or 1)
                cand.select_char_by_name(req.char_name)
                self.server.mark_dirty(cand)
                LOG.info(
                    "[%s] 1003 Slot B/C re-auth (redirect expired, valid token) -> lobby ch=%d",
                    self.label,
                    ch_id,
                )
                await self._enter_lobby(cand, ch_id)
                return
        # Account name is ALWAYS @0..40 (sub_7117B0 L386118); @225 is mgr+5602 (session token).
        await self._do_login(req.account_input, req.version_ok, req.password)

    async def on_1023(self, p: bytes) -> None:
        req = parse_login_request(1023, p, expected_version=self.cfg.client_version)
        LOG.info(
            "[%s] 1023 len=%d acct=%r char=%r session_token_present=%s ver_ok=%s",
            self.label,
            req.raw_len,
            req.account_input,
            req.char_name,
            bool(req.session_token),
            req.version_ok,
        )
        if self.cfg.strict_version and not req.version_ok:
            self.send(1004, build_1004_error(-11))
            self._close_after_flush = True
            return
        supplied_cred = bool(req.session_token) or (
            req.ticket37 != b"\x00" * 37 and bool(read_cstr(req.ticket37))
        )
        red = self.server.pop_redirect(
            self.peer_ip,
            ticket=req.ticket37,
            token=req.session_token,
            account=req.account_input,
            allow_account_fallback=self._allow_account_fallback(),
        )
        acct = self.server.accounts.get(red.account) if red else None
        if (
            acct is not None
            and req.account_input
            and req.account_input.casefold() != acct.account.casefold()
        ):
            LOG.warning(
                "[%s] 1023 token belongs to %r but @0 acct=%r -> 1004(-1)",
                self.label,
                acct.account,
                req.account_input,
            )
            self.send(1004, build_1004_error(-1))
            self._close_after_flush = True
            return
        if (
            acct is None
            and not supplied_cred
            and (self._is_loopback() or self.cfg.allow_insecure_reauth)
        ):
            acct = self.server.accounts.get(req.account_input)
        if acct is None and req.account_input in self.server.accounts and req.session_token:
            # FIXED (F-17): after the single-use redirect expires (>redirect_ttl), ONLY the
            # per-login session_token proves continuity — NEVER the long-lived ticket37.
            cand = self.server.accounts[req.account_input]
            if read_cstr(cand.session_token) and read_cstr(cand.session_token) == req.session_token:
                acct = cand
        if acct is not None:
            await self.server.refresh_acl_async(acct)
            if acct.banned:
                self.send(1004, build_1004_error(-50, self.server.ban_message(acct)))
                self._close_after_flush = True
                return
            if not self._bind_account(acct):
                self.send(1004, build_1004_error(-2))
                self._close_after_flush = True
                return
            acct.select_char_by_name(req.char_name)
            self.server.mark_dirty(acct)
            slot = red.slot if red else "A"
            acct.pending_slot = None
            if slot in ("B", "C"):
                await self._enter_lobby(acct, red.channel_id if red else self.channel_id)
                return
            # Client pops back to Channel (layer 14, sub_620DF0). 20B satisfies both the
            # 20B Channel reader and the 8B Lobby reader ({i32 0, u32 flag}).
            self.stage = "channel_select"
            self.send(1004, build_1004_channel(flag5712=0, mode=0, flag5713=0))
            LOG.info(
                "[%s] re-auth (Slot A) OK -> 1004 Channel (20B), back to char select",
                self.label,
            )
            return
        LOG.warning(
            "[%s] 1023 re-auth rejected (no valid token/ticket/redirect) -> 1004(-1)",
            self.label,
        )
        self.send(1004, build_1004_error(-1))
        self._close_after_flush = True

    async def on_15001(self, p: bytes) -> None:
        # sub_728BA0 reads the login password into mgr+1457; sub_728EC0 (L395637)
        # sends it at @127 in the fixed 197B request. Apply the same password/auth-mode
        # policy as 1003 rather than treating this as a passwordless account-name login.
        try:
            req = parse_15001_request(p, expected_version=self.cfg.client_version)
        except ValueError as exc:
            LOG.warning("[%s] malformed 15001 len=%d (%s) -> 1004(-3)", self.label, len(p), exc)
            self.send(1004, build_1004_error(-3))
            self._close_after_flush = True
            return
        LOG.info("[%s] 15001 web-login len=%d acct=%r", self.label, len(p), req.account_input)
        if self.cfg.strict_version and not req.version_ok:
            self.send(1004, build_1004_error(-11))
            self._close_after_flush = True
            return
        # `open` mode deliberately ignores passwords; `_do_login` applies one explicit
        # loopback/opt-in gate to fresh 1003 and 15001 logins. Register/strict verify normally.
        await self._do_login(req.account_input, req.version_ok, req.password)

    async def on_1031(self, p: bytes) -> None:
        """Slot C re-authentication on a fresh connection; 1031 is not a character-create PID.

        Confirmed client senders (`sub_620B10`, `sub_A71F70`, `sub_5FC500`) use this 172B request
        when `m_Hsserverinterlock!=0`, with {@4 acct[41], @70 char_name[15], @118 ticket37[37],
        @155 ver[17]}. The new connection receives **1024**, not 1032. `sub_A8DCE0` also calls
        `sub_A71F70`, but `show.py` reports no direct callers; section-aware scans found no VA/RVA
        pointer, `.text` E8/E9 rel32 CALL/JMP, or RTTI-vtable entry to it. This excludes those
        static reference forms only; computed/runtime dispatch remains possible, so execution
        reachability is unproven. Real character creation uses M-16 `8716/8051/8043/8036/6201`.
        """
        acct = self.account
        if acct is not None:
            # A bound session has no verified 1031 create request. Do not expose an undocumented
            # alternate character-creation path; ignore it and leave the authenticated session intact.
            LOG.warning(
                "[%s] unexpected 1031 on bound session (account=%r, %dB); ignored",
                self.label,
                acct.account,
                len(p),
            )
            return
        if len(p) != 172:
            LOG.warning(
                "[%s] malformed Slot C 1031 length=%d (expected 172B)",
                self.label,
                len(p),
            )
            self.send(1024, build_1024(-1))
            self._close_after_flush = True
            return
        name = read_cstr(p[70:85]).strip()
        if self.cfg.strict_version and p[155:171] != self.cfg.client_version:
            self.send(1024, build_1024(-11))
            self._close_after_flush = True
            return
        account_name = read_cstr(p[4:45])
        ticket = p[118:155]
        red = self.server.pop_redirect(
            self.peer_ip,
            ticket=ticket,
            account=account_name,
            allow_account_fallback=self._allow_account_fallback(),
        )
        bound: Optional[AccountSession] = None
        channel_id = self.channel_id or 1
        if red is not None and red.account in self.server.accounts:
            bound = self.server.accounts[red.account]
            channel_id = red.channel_id
        elif account_name in self.server.accounts:
            # Redirect expired (>redirect_ttl): ONLY a matching non-empty current ticket37
            # may resume Slot C — never a bare account name on loopback (F-17).
            cand = self.server.accounts[account_name]
            t_str = read_cstr(ticket)
            if t_str and t_str == read_cstr(cand.ticket):
                bound = cand
        if bound is not None:
            await self.server.refresh_acl_async(bound)
            if bound.banned:
                # 1024 has no -50 128B custom-string format (that is 1004-specific); use -3.
                self.send(1024, build_1024(-3))
                self._close_after_flush = True
                return
            bound.select_char_by_name(name)
            self.server.mark_dirty(bound)
            LOG.info("[%s] 1031 Slot C re-auth as %r -> 1024(0)", self.label, bound.account)
            await self._enter_lobby(bound, channel_id)
            return
        LOG.warning("[%s] 1031 re-auth rejected (acct=%r) -> 1024(-1)", self.label, account_name)
        self.send(1024, build_1024(-1))
        self._close_after_flush = True

    # -- Channel selection and server-switch handlers ----------------------

    async def on_3407(self, p: bytes) -> None:
        """Record the client-supplied MD5 value without claiming integrity verification.

        3407 has a startup value and a post-3408 locally matched-count path. With no
        trusted manifest, this handler must not imply server-side file verification.
        """
        cnt = struct.unpack_from("<I", p, 0)[0] if len(p) >= 4 else 0
        LOG.info(
            "[%s] 3407 client-supplied MD5 count=%d; server-side verification not implemented",
            self.label,
            cnt,
        )

    async def on_6134(self, p: bytes) -> None:
        """Character slot count request (sub_61E480, L280345; sent from Channel OnShow L275600)."""
        acct = self.account
        if acct is None:
            return
        max_lv = max((c.level for c in acct.chars), default=1)
        max_chars = self.server.cfg.max_characters_per_account
        self.send(
            6135,
            build_6135(
                char_count=len(acct.chars),
                can_create=1 if len(acct.chars) < max_chars else 0,
                account_level=max_lv,
            ),
        )
        # M-18: sub_61FB00 L279673 ONLY opens delete dialog when +3888%100==0 && +3900==1.
        self.send(8498, build_8498())
        LOG.info(
            "[%s] 6134 -> 6135 (%d chars, max_lv=%d)",
            self.label,
            len(acct.chars),
            max_lv,
        )

    async def on_6099(self, p: bytes) -> None:
        """Character slot fetch chain (sub_61E7A0, L280418): 4B {i32 slot0 (-1 on first request)}."""
        acct = self.account
        if acct is None:
            return
        req_slot = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else -1
        # sub_61E880 L280482..280556: client inserts at key (wire_slot + 1) and next sends
        # (next_slot - 1). So req_slot=-1 -> chars[0], req_slot=0 -> chars[1], req_slot=1 -> chars[2],
        # and 6100 @4 MUST echo req_slot verbatim (echoing 0 for -1 shifts slot 0 into key 1!).
        slot = max(0, req_slot + 1)
        ch = acct.chars[slot] if 0 <= slot < len(acct.chars) else None
        # DO NOT mutate acct.selected_char here: the client chains 6099 in the background for
        # every occupied slot and NEVER sends which slot the user clicked (6010's trailing 17B
        # are all zero, 8740 is 0B). Mutating here silently locked multi-char accounts to the
        # last fetched slot (docs/08).
        self.send(6100, build_6100(req_slot, ch, trophies=acct.trophies))
        LOG.info(
            "[%s] 6099 slot=%d -> 6100 (%s)",
            self.label,
            req_slot,
            ch.name if ch else "empty",
        )

    async def on_8740(self, p: bytes) -> None:
        """Pre-multiplay ping sent by sub_623310 before opening ChannelList (0B, no S->C reply)."""
        if p:
            LOG.warning(
                "[%s] malformed 8740 length=%d (expected 0B); ignored",
                self.label,
                len(p),
            )
            return
        LOG.debug("[%s] 8740 pre-channel-list (0B)", self.label)

    async def on_6006(self, p: bytes) -> None:
        """sub_7120E0 sends 6006{i32 0}; no S->C handler consumes a dedicated 6006 reply."""
        if p != b"\x00" * 4:
            LOG.warning(
                "[%s] malformed 6006 shape length=%d (expected 4B i32 0); ignored",
                self.label,
                len(p),
            )
            return
        LOG.debug("[%s] 6006 (4B i32 0) ignored", self.label)

    async def on_6008(self, p: bytes) -> None:
        """Channel list request (sub_631400, 0x00631400, L289641): 4B {i32 tab} -> 6007."""
        if len(p) != 4:
            LOG.warning(
                "[%s] malformed 6008 shape length=%d (expected 4B i32 tab); ignored",
                self.label,
                len(p),
            )
            return
        tab = struct.unpack_from("<i", p, 0)[0]
        chans = self.server.live_channels()
        self.send(6007, build_6007_channels(tab, chans))
        LOG.info("[%s] 6008 tab=%d -> 6007 (%d channels)", self.label, tab, len(chans))

    async def on_15401(self, p: bytes) -> None:
        """Channel-enter precheck (sub_6316D0, L289731): 41B {char[41] account} -> 15402."""
        acct_name = read_cstr(p[:41])
        self.send(15402, build_15402(1))
        LOG.info("[%s] 15401 acct=%r -> 15402(1)", self.label, acct_name)

    async def on_6010(self, p: bytes) -> None:
        """Enter channel (sub_6320D0, L289954): 21B {i32 channel_id, 17B tail} -> 6009."""
        if len(p) != 21:
            LOG.warning(
                "[%s] malformed 6010 shape length=%d (expected 21B); ignored",
                self.label,
                len(p),
            )
            return
        ch_id = struct.unpack_from("<i", p, 0)[0]
        acct = self.account
        if acct is None:
            return
        await self.server.refresh_acl_async(acct)
        if acct.banned:
            LOG.warning("[%s] 6010 banned account %r -> 6009(-2)", self.label, acct.account)
            self.send(6009, build_6009(-2))
            self._close_after_flush = True
            return
        chan = next((c for c in self.server.channels if c.channel_id == ch_id), None)
        ch = acct.current_char()
        if ch is None:
            # -6 in 6009 is T_MSG_CHAR_010 (bad member account, F-32); -2 = condition unmet.
            LOG.warning("[%s] 6010 no character -> 6009(-2)", self.label)
            self.send(6009, build_6009(-2))
            return
        if chan is None:
            # FIXED (F-32): -1 is T_MSG_MATCH_034 (channel FULL); unknown -> -2 (LEAGUE_002).
            LOG.warning("[%s] 6010 unknown channel %d -> 6009(-2)", self.label, ch_id)
            self.send(6009, build_6009(-2))
            return
        if not chan.is_open:
            # FIXED (F-32): closed -> -30 (T_MSG_CLUB_041: not channel open hours).
            LOG.warning("[%s] 6010 closed channel %d -> 6009(-30)", self.label, ch_id)
            self.send(6009, build_6009(-30))
            return
        if self.server.channel_population(ch_id) >= chan.max_load:
            LOG.warning(
                "[%s] 6010 channel %d full (%d/%d) -> 6009(-1)",
                self.label,
                ch_id,
                self.server.channel_population(ch_id),
                chan.max_load,
            )
            self.send(6009, build_6009(-1))
            return
        lv = ch.level
        if not (chan.min_level <= lv <= chan.max_level):
            LOG.warning(
                "[%s] 6010 level %d outside [%d,%d] -> 6009(-23 T_MSG_MATCH_018)",
                self.label,
                lv,
                chan.min_level,
                chan.max_level,
            )
            self.send(6009, build_6009(-23))
            return
        self.channel_id = ch_id
        self.stage = "entering_channel"
        self.server.arm_redirect(acct, "B", self.peer_ip, channel_id=ch_id)
        ch = self._current_char()
        self.send(
            6009,
            build_6009(0, ip=self.cfg.advertise_ip, port=self.cfg.redirect_port, tag=ch.name),
        )
        LOG.info(
            "[%s] 6010 channel=%d (%s) char=%s -> 6009 redirect Slot B %s:%d",
            self.label,
            ch_id,
            chan.name,
            ch.name,
            self.cfg.advertise_ip,
            self.cfg.redirect_port,
        )

    def _current_char(self) -> CharSummary:
        ch = self.account.current_char() if self.account is not None else None
        return ch if ch is not None else CharSummary()

    def _lobby_peers(self) -> list["ClientConnection"]:
        return self.server.lobby_peers(self.channel_id)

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

    def _announce_lobby_avatar(self) -> None:
        """F-37: re-add self to lobby peers' CObserverSystem with chief=0/ready=0/slot=0.

        Called on return from Room/Game (including kicked players whose room is already None).
        Only peers already in stage="lobby" are targeted; our own client gets the full
        op=0 + op=1 + op=4 resync when its Lobby OnInit sends 8001/8029 (on_8001).
        """
        if not (self.cfg.spawn_lobby_avatar and self.account and self.account.chars):
            return
        me_pkt = self._lobby_user_pkt(self)
        for peer in self._lobby_peers():
            if peer is not self:
                peer.send(6017, me_pkt)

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
        acct = self.account
        if acct is None:
            return
        await self.server.refresh_acl_async(acct)
        if acct.banned or acct.current_char() is None:
            self.send(9185, build_9185(-1))
            self._close_after_flush = True
            return
        if ch_id:
            self.channel_id = int(ch_id)
        self.server.arm_redirect(acct, "C", self.peer_ip, channel_id=self.channel_id)
        self.send(9185, build_9185(0, ip=self.cfg.advertise_ip, port=self.cfg.redirect_port))
        LOG.info(
            "[%s] 9184 arg=%d ch=%d -> 9185 redirect Slot C %s:%d",
            self.label,
            arg,
            ch_id,
            self.cfg.advertise_ip,
            self.cfg.redirect_port,
        )

    async def on_6121(self, p: bytes) -> None:
        self.send(6122, build_6122(1))
        LOG.info("[%s] 6121 -> 6122(1)", self.label)

    async def on_6081(self, p: bytes) -> None:
        if self.account is not None:
            # FIXED (F-30): announce 6017 op=3 while still stage='lobby' (and mark cleared)
            # BEFORE setting stage='switching', otherwise run().finally never removes us.
            if self.room is None:
                self._leave_lobby_presence()
            red = self.server.peek_redirect(
                self.peer_ip,
                account=self.account.account,
                allow_account_fallback=self._allow_account_fallback(),
            )
            if red is None:
                # Leaving Lobby/Room back to Slot A (sub_5F2D40 -> C->S 1023).
                self.server.arm_redirect(
                    self.account, "A", self.peer_ip, channel_id=self.channel_id
                )
        self.send(6082, build_6082(1))
        self.stage = "switching"
        self._close_after_flush = True
        LOG.info("[%s] 6081 -> 6082(1); awaiting client reconnect", self.label)

    async def on_6385(self, p: bytes) -> None:
        # 6385 is 0B (sub_624070): no credential on the wire. Reject malformed non-empty
        # frames before pruning/consuming a redirect; a same-IP zero-byte request still cannot
        # identify its connection (D-18), so remote acceptance remains an explicit opt-in.
        # Require an armed redirect (NO guest{port} auto-account backdoor — F-17);
        # _enter_lobby re-checks ban ACL (F-25).
        if p:
            LOG.warning(
                "[%s] malformed 6385 length=%d (expected 0B) -> 1024(-1)",
                self.label,
                len(p),
            )
            self.send(1024, build_1024(-1))
            self._close_after_flush = True
            return
        pending = self.server._prune_redirects(self.peer_ip)
        is_loopback = self._is_loopback()
        pending_accounts = {red.account for red in pending}
        if not is_loopback and len(pending_accounts) > 1:
            # Never consume an ambiguous same-NAT redirect, even when compatibility is opted in.
            LOG.warning(
                "[%s] 6385 ambiguous (%d accounts pending on IP) -> 1024(-1)",
                self.label,
                len(pending_accounts),
            )
            self.send(1024, build_1024(-1))
            self._close_after_flush = True
            return
        if not is_loopback and pending and not self.cfg.allow_insecure_reauth:
            LOG.warning(
                "[%s] remote 0B 6385 rejected by default; opt in with --allow-insecure-reauth",
                self.label,
            )
            self.send(1024, build_1024(-1))
            self._close_after_flush = True
            return
        red = self.server.pop_redirect(self.peer_ip)
        if red is not None and red.account in self.server.accounts:
            await self._enter_lobby(self.server.accounts[red.account], red.channel_id)
            return
        LOG.warning("[%s] 6385 without armed redirect rejected -> 1024(-1)", self.label)
        self.send(1024, build_1024(-1))
        self._close_after_flush = True

    async def on_7415(self, p: bytes) -> None:
        """Lobby OnInit fixed query 4B {i32 -1} (sub_6EE640 L370683); no S2C handler (F-27)."""
        val = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else None
        LOG.debug("[%s] 7415 lobby OnInit query (%s) received (no reply)", self.label, val)

    async def on_6016(self, p: bytes) -> None:
        if p != b"\x00" * 4:
            LOG.warning(
                "[%s] malformed 6016 shape length=%d (expected 4B u32 0); ignored",
                self.label,
                len(p),
            )
            return
        self._send_lobby_users()
        LOG.info("[%s] 6016 -> 6017", self.label)

    # -- Lobby chat and administration -------------------------------------

    async def on_5001(self, p: bytes) -> None:
        try:
            chat_type, target, text, wire_layout = parse_5001_with_layout(p)
        except ValueError as exc:
            LOG.warning("[%s] bad 5001: %s", self.label, exc)
            return
        if wire_layout == "tournament":
            # 8A8E60's 4/7/12 values belong to the unsupported Tournament UI. Do not
            # reinterpret the colliding 4/12 values as Room team or GroupBattle lobby chat.
            LOG.info(
                "[%s] 5001 tournament-layout type=%d dropped (message_chars=%d)",
                self.label,
                chat_type,
                len(text),
            )
            return
        if self.account is None or not text.strip():
            return
        sender = self._current_char().name
        parts = text.split()
        cmd = parts[0]
        # FIXED (F-21): exact first-token match — '/banana' or '/passwd2' is ordinary chat,
        # never swallowed as an admin command. Admin commands run BEFORE rate-limiting and
        # ALWAYS terminate inside the handler (so /passwd can never fall through to broadcast).
        if cmd in ("/passwd", "/setgm", "/ban", "/unban"):
            if await self._handle_admin_command(text, chat_type):
                return
        if cmd == "/announce" and chat_type != 3:
            if not await self._is_gm():
                self._send_system("/announce: GM permission required.")
                return
            msg = text[len("/announce") :].strip()
            if msg:
                n = self.server.broadcast_system(msg, channel_id=self.channel_id)
                LOG.info(
                    "[%s] GM /announce ch=%d -> %d clients (message_chars=%d)",
                    self.label,
                    self.channel_id,
                    n,
                    len(msg),
                )
            else:
                self._send_system("Usage: /announce <message>")
            return
        if self.cfg.chat_min_interval > 0:
            now = time.monotonic()
            if now - self._last_chat_ts < self.cfg.chat_min_interval:
                LOG.debug(
                    "[%s] 5001 rate-limited (%.2fs < %.2fs)",
                    self.label,
                    now - self._last_chat_ts,
                    self.cfg.chat_min_interval,
                )
                return
            self._last_chat_ts = now
        if chat_type == 3:
            dst = self.server.find_by_char_name(target)
            if dst is None:
                self._send_system(f"Player '{target}' is not online.")
                LOG.info(
                    "[%s] whisper %s -> %s (offline, message_chars=%d)",
                    self.label,
                    sender,
                    target,
                    len(text),
                )
                return
            pkt = build_5002(3, sender, text)
            if dst is not self:
                dst.send(5002, pkt)
            self.send(5002, pkt)
            LOG.info(
                "[%s] whisper %s -> %s (message_chars=%d)",
                self.label,
                sender,
                target,
                len(text),
            )
        elif self.room is not None and chat_type in (0, 9):
            # Room tab 0 (normal room chat) sends chat_type=9 (sub_825E40 L506268:
            # sub_5E8D70(9, Str, nullptr)); Room 5002 handler sub_819DD0 routes 9 -> room tab.
            # Normalize legacy type=0 inside a room to 9 so tab alarms render correctly.
            self.room.broadcast(5002, build_5002(9, sender, text))
            LOG.info(
                "[%s] chat[room %d type=9] sender=%s message_chars=%d",
                self.label,
                self.room.room_no,
                sender,
                len(text),
            )
        elif self.room is not None and chat_type == 4:
            # Room tab 2 (team chat) sends chat_type=4 (sub_825E40 L506263) -> same team only.
            # Game's 5002 path reaches GamePlayGround::sub_933F60(event 0) then sub_6974D0.
            # For a known sender, sub_6974D0 renders non-9 chat through T_INFO_CHAT_020
            # (translated string: "Team>%s> %s") when sub_5815A0's participant fields compare equal.
            # Those fields are unsymbolized; their team/side meaning is inferred from the key and
            # player-list context. type=4 is therefore retained in Game too; keep server-side
            # filtering so opposing teams never receive the payload, independent of the client guard.
            me = self._room_member()
            pkt = build_5002(4, sender, text)
            for m in list(self.room.members.values()):
                if me is not None and m.team == me.team:
                    m.conn.send(5002, pkt)
            LOG.info(
                "[%s] chat[room %d team=%s type=4] sender=%s message_chars=%d",
                self.label,
                self.room.room_no,
                me.team if me else None,
                sender,
                len(text),
            )
        elif chat_type == 2:
            # Club chat (sub_825E40 L506258 / Lobby): club system is not implemented.
            self._send_system("Club chat is not available on this server.")
            LOG.info(
                "[%s] chat[type=2 club] sender=%s message_chars=%d (unsupported)",
                self.label,
                sender,
                len(text),
            )
        elif chat_type in (0, 12):
            # FIXED (F-35): Lobby chat tab 3 sends type=12 (GroupBattle recruit channel).
            # sub_70D370() (L384230) is false unless GroupBattle is active, so echoing 12
            # would not render on normal clients either — normalize to lobby type=0.
            pkt = build_5002(0, sender, text)
            for peer in self._lobby_peers():
                peer.send(5002, pkt)
            LOG.info(
                "[%s] chat[lobby type=%d->0] sender=%s message_chars=%d",
                self.label,
                chat_type,
                sender,
                len(text),
            )
        else:
            LOG.info(
                "[%s] chat[type=%d] sender=%s message_chars=%d (no group subscribed; dropped)",
                self.label,
                chat_type,
                sender,
                len(text),
            )

    async def _handle_admin_command(self, text: str, chat_type: int) -> bool:
        """M-14 account/ACL chat commands. /passwd is intercepted BEFORE any chat broadcast or
        plaintext logging (including chat_type=3 whispers) so passwords never leak to peers/logs."""
        parts = text.split()
        if not parts:
            return False
        cmd = parts[0]
        acct = self.account
        if cmd == "/passwd":
            if acct is None or len(parts) != 2:
                self._send_system("Usage: /passwd <new_password> (1..32 CP950 bytes, no spaces)")
                return True
            try:
                async with acct.auth_lock:
                    salt, digest, iters = await self.server._run_auth_kdf(
                        hash_password,
                        parts[1],
                        iterations=self.cfg.pw_iterations,
                    )
                    acct.pw_salt, acct.pw_hash, acct.pw_iters = salt, digest, iters
                    await self.server.save_async(acct, touch_auth=True)
            except ValueError as exc:
                self._send_system(f"/passwd failed: {exc}")
                return True
            self._send_system("Password updated.")
            LOG.info(
                "[%s] /passwd updated password hash for account=%r (iters=%d)",
                self.label,
                acct.account,
                iters,
            )
            return True
        if chat_type == 3:
            return False
        if not await self._is_gm():
            self._send_system(f"{cmd}: GM permission required.")
            return True
        if cmd == "/setgm":
            if len(parts) != 3 or parts[2] not in ("0", "1"):
                self._send_system("Usage: /setgm <account> <0|1>")
                return True
            target = self.server.accounts.get(parts[1])
            if target is None:
                self._send_system(f"Account '{parts[1]}' not found.")
                return True
            target.is_gm = parts[2] == "1"
            await self.server.save_async(target, touch_auth=True)
            self._send_system(f"GM flag for '{target.account}' = {int(target.is_gm)}.")
            LOG.info("[%s] GM /setgm %s -> %s", self.label, target.account, target.is_gm)
            return True
        if cmd in ("/ban", "/unban"):
            if len(parts) < 2:
                self._send_system(f"Usage: {cmd} <account> [reason]")
                return True
            target = self.server.accounts.get(parts[1])
            if target is None:
                self._send_system(f"Account '{parts[1]}' not found.")
                return True
            if cmd == "/unban":
                target.banned = False
                target.ban_reason = ""
                await self.server.save_async(target, touch_auth=True)
                self._send_system(f"Unbanned '{target.account}'.")
                LOG.info("[%s] GM /unban %s", self.label, target.account)
                return True
            reason = " ".join(parts[2:]).strip() or DEFAULT_BAN_REASON
            target.banned = True
            target.ban_reason = reason
            await self.server.save_async(target, touch_auth=True)
            self._send_system(f"Banned '{target.account}': {reason}")
            LOG.info(
                "[%s] GM /ban %s (reason_chars=%d)",
                self.label,
                target.account,
                len(reason),
            )
            victim = self.server.online.get(target.account)
            if victim is self:
                # FIXED (F-21): self-ban must also terminate this session — flush the notice
                # cleanly via run()'s drain loop rather than RST-ing our own socket mid-send.
                self._send_system(f"You have been suspended: {reason}")
                self._close_after_flush = True
            elif victim is not None:
                victim._send_system(f"You have been suspended: {reason}")
                victim.writer.close()
            return True
        return False

    async def on_40001(self, p: bytes) -> None:
        if len(p) < 12:
            LOG.warning("[%s] short 40001 (%dB)", self.label, len(p))
            return
        op, arg, arg2 = struct.unpack_from("<iii", p, 0)
        acct = self.account
        if not await self._is_gm():
            LOG.warning(
                "[%s] 40001 GM op=%d denied (account=%r not in gm_accounts)",
                self.label,
                op,
                acct.account if acct else None,
            )
            self.send(40000, build_40000(op, 0, 0))
            if self.stage in (_SHOP_STAGES | _ROOM_LIKE):
                # F-19: 40000 is only registered in Lobby; give non-Lobby layers a visible ack.
                self._send_system("GM command denied (insufficient permission).")
            return
        res, val = 0, 0
        if acct is not None and op in (1, 2, 3, 4, 5):
            ch = acct.current_char()
            if op == 1:
                if ch is not None:  # F-24: empty-char account must not IndexError
                    res = 1
                    val = min(max(arg, 1), MAX_CHAR_LEVEL)
                    acct.replace_selected_char(replace(ch, level=val, exp=0))
            elif op == 2:
                acct.trophies = max(arg, 0)
                res, val = 1, acct.trophies
            elif op == 3:
                acct.champion_count = max(arg, 0)
                res, val = 1, acct.champion_count
            elif op == 4:
                if ch is not None:
                    acct.replace_selected_char(replace(ch, bp=max(arg, 0)))
                else:
                    acct.points = max(arg, 0)
                res, val = 1, acct.points
            elif op == 5:
                if ch is not None:
                    acct.replace_selected_char(replace(ch, sp=max(arg, 0)))
                else:
                    acct.cash = max(arg, 0)
                res, val = 1, acct.cash
            if res:
                await self.server.save_async(acct)
        self.send(40000, build_40000(op, res, val))
        if (
            op == 1
            and res == 1
            and acct is not None
            and self.stage == "lobby"
            and self.cfg.spawn_lobby_avatar
        ):
            # Refresh court-side avatar level (@45 of 6017 op=1) for everyone in this lobby.
            me_pkt = self._lobby_user_pkt(self)
            for peer in self._lobby_peers():
                if peer is not self:
                    peer.send(6017, me_pkt)
        elif op == 1 and res == 1 and self.stage == "room" and self.room is not None:
            # F-19 (Room side): Room has no 6011 handler; broadcast full 6017 op=1 with new level.
            me = self._room_member()
            if me is not None:
                self.room.broadcast_6017(me.add_packet())
        elif op in (4, 5) and res == 1 and acct is not None and self.stage == "room":
            cur = acct.current_char()
            if cur is not None:
                # F-19: the Room-owned dispatcher has no 6077 binding, but every
                # CInterfaceLayer packet loop calls sub_5ECE70 before slot[43]. Its
                # common 6077 route updates the local CharManager SP/BP without 6011.
                self.send(6077, build_6077(cur.sp, cur.bp))
        if self.stage in _SHOP_STAGES:
            # F-19 (R14): 40000 is only registered in Lobby, so give the four shop layers a
            # layer-visible receipt (5002 type=3) AFTER any 40000 above. Room op=1 already
            # broadcasts 6017; Room op=4/5 uses the common 6077 pre-dispatch route (not 6011).
            self._send_system(f"GM op={op}: res={res} value={val}")
            if op in (1, 4, 5) and res == 1 and acct is not None:
                cur = acct.current_char()
                if cur is not None:
                    # ItemShop/MyItemShop/SkillShop/MySkillShop all register 6077 AND 6011:
                    # immediately refresh local CharManager level + BP/SP without leaving shop.
                    self._push_shop_sync(cur)
            # Room's own dispatcher has no 6077/6011 bindings; its 6077 balance update is
            # handled by common sub_5ECE70, while a full 6011 character refresh remains Lobby-only.
        LOG.info(
            "[%s] 40001 GM op=%d arg=%d arg2=%d -> 40000(res=%d, val=%d) stage=%s",
            self.label,
            op,
            arg,
            arg2,
            res,
            val,
            self.stage,
        )

    # -- Lobby room list & Room lifecycle (docs/07) -------------------------

    def _room_member(self) -> Optional[RoomMember]:
        if self.room is None or self.account is None:
            return None
        return self.room.members.get(self.account.account)

    def _send_room_settings(self, room: GameRoom) -> None:
        self.send(
            8024,
            build_8024(
                room_no=room.room_no,
                title=room.title,
                password=room.password,
                max_players=room.max_players,
                map_id=room.map_id,
                flag92=1 if room.allow_observer else 0,  # 8024 @92 -> room+224 (observer state)
            ),
        )
        self.send(6041, build_6041(room.map_id))
        self.send(6033, build_6033(room.max_players, sub_mode=room.sub_mode))

    def _send_room_roster(self, room: GameRoom) -> None:
        self.send(6017, build_6017_mark_dirty())
        for m in room.members.values():
            self.send(6017, m.add_packet())
        self.send(6017, build_6017_sweep())

    ROOM_LIST_PAGE_SIZE = 10

    def _channel_rooms_sorted(
        self, *, wait_only: bool = False, hide_empty: bool = False
    ) -> list[GameRoom]:
        # `8080` is a gated Lobby detail-overlay query, not a list-sort setting (D-07/F-20).
        # Keep the actual room-list order deterministic and independent of its opaque query key.
        return sorted(
            (
                r
                for r in self.server.rooms.values()
                if r.channel_id == self.channel_id
                and (not hide_empty or len(r.members) > 0)  # 3002 hides cur_players==0 rows
                and (not wait_only or r.is_waiting_open())
            ),
            key=lambda r: r.room_no,
        )

    def _slice_room_page(
        self, rooms: Sequence[GameRoom], page_mode: bool, arg: int, dir_flag: int
    ) -> tuple[list[GameRoom], int]:
        """Shared 8001 / 3001 slicing: page-index mode vs room_no cursor (+-1) mode."""
        page_size = self.ROOM_LIST_PAGE_SIZE
        if page_mode:
            page = max(0, arg)
            start = page * page_size
            return list(rooms[start : start + page_size]), page
        # Cursor mode: arg is last_room_no + 1 (dir=+1) or first_room_no - 1 (dir=-1)
        # (sub_714170 L387152 & sub_713B10 L386987..386991); initial query sends arg=0, dir=+1.
        if dir_flag < 0:
            pos = next((i for i, r in enumerate(rooms) if r.room_no == arg + 1), None)
            chunk = (
                rooms[max(0, pos - page_size) : pos]
                if pos is not None
                else [r for r in rooms if r.room_no <= arg][-page_size:]
            )
        else:
            pos = next((i for i, r in enumerate(rooms) if r.room_no == arg - 1), None)
            chunk = (
                rooms[pos + 1 : pos + 1 + page_size]
                if pos is not None
                else [r for r in rooms if r.room_no >= arg][:page_size]
            )
        return list(chunk), arg

    async def on_8001(self, p: bytes) -> None:
        """Legacy room-list page request (sub_714170, 0x00714170, L387022) -> 8002 stream.

        Layout: {i32 mode(0=page, 1..3=cursor) @0, [i32 page_or_cursor @4], i32 dir @4|@8}.
        Client Lobby OnInit (sub_6EE640 L370485) sends 8001 when button_roomview_radio==0.
        Selecting the legacy system marks this connection safe for 8002 subcmd=0 (D-19).
        """
        self.room_list_new_tab = False
        self.new_tab_wait_only = False
        self.new_tab_kind = 0
        filt = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 0
        arg = struct.unpack_from("<i", p, 4)[0] if len(p) >= 8 else 0
        dir_flag = struct.unpack_from("<i", p, 8)[0] if len(p) >= 12 else 1
        # D-07/F-20 correction: 8001 @0 selects page vs cursor mode, not a room-state filter.
        # The separate 8080/8082 packets feed a gated Lobby detail overlay (sub_721EE0), not
        # this list; their opaque query arguments must never affect room-list order or contents.
        rooms = self._channel_rooms_sorted()
        chunk, page = self._slice_room_page(rooms, filt == 0, arg, dir_flag)
        # list_mode=1 (v50=1 -> this+648=6) makes sub_7178C0 index rows by list order
        # (0..9) instead of `room_no - 10*page`, so any room_no renders on every page.
        self.send(8002, build_8002_begin(club_tab=0, list_mode=1, page=0))
        for room in chunk:
            self.send(8002, build_8002_upsert(room.summary(), subcmd=1))
        self.send(8002, build_8002_end())
        # Returning from a Room leaves room entries in the client's user map; resync lobby avatars.
        self._send_lobby_users(sync=True)
        LOG.info(
            "[%s] 8001 filter=%d page=%d (%dB) -> 8002 (%d rooms)",
            self.label,
            filt,
            page,
            len(p),
            len(chunk),
        )

    def _send_3002_page(self, chunk: Sequence[GameRoom], *, kind: int = 0) -> None:
        """Emit a 3002 page (begin + <=10 upserts + end). NEVER emits 8002 subcmd=0 (D-19).

        Always advertise list_mode=1 -> client this+648=2 (sub_709E00 L382878): sub_7167F0
        then indexes rows by list order (room_no >= 10 visible) and sub_706C00 double-click
        takes the non-NULL 2/3/4 list-index branch.
        """
        self.send(3002, build_3002_begin(kind=kind, list_mode=1, page=0))
        if kind == 0:
            for room in chunk[: self.ROOM_LIST_PAGE_SIZE]:
                self.send(
                    3002,
                    build_3002_upsert(
                        room.summary(),
                        subcmd=1,
                        kind=0,
                        allow_observer=room.allow_observer,
                        members=room.observer_member_pairs(),
                    ),
                )
        self.send(3002, build_3002_end(kind=kind))

    async def on_3001(self, p: bytes) -> None:
        """M-19 / D-19: new `button_Filter_new` list request (sub_713B10 / sub_713560) -> 3002.

        Wire is 16B `{i32 kind(0=room,1=club), i32 filter_index(0..3),
        i32 cursor_or_page, i32 dir}` or 12B `{kind, filter_index, dir}` (the latter occurs when
        dword_11B6904==0 and UI a2 is 3/4/11/12; tcp_layouts' 13B is a pointer-diff artifact).
        UI a2 values 1/2/3/4 and 9/10/11/12 fold to wire indices 0/1/2/3; button_Filter_new
        state==4 remaps 1->3, 2->4, 9->11, 10->12 before selecting those indices
        (sub_713B10 L386844..387011). Index 0=all-room page, 1=waitroom cursor,
        2=filtered all-room cursor, 3=filtered waitroom cursor. Club kind 1 is M-10's
        separate, currently empty namespace.
        """
        if len(p) == 16:
            kind, tab, arg, dir_flag = struct.unpack_from("<4i", p, 0)
            short_form = False
        elif len(p) == 12:
            kind, tab, dir_flag = struct.unpack_from("<3i", p, 0)
            arg, short_form = 0, True
        else:
            LOG.warning(
                "[%s] malformed 3001 (%dB; expected 12 or 16) ignored",
                self.label,
                len(p),
            )
            return
        kind = 1 if kind == 1 else 0
        tab = max(0, min(int(tab), 3))
        self.room_list_new_tab = True
        self.new_tab_kind = kind
        self.new_tab_wait_only = tab in (1, 3)
        if kind == 1:
            self._send_3002_page((), kind=1)
            LOG.info("[%s] 3001 club filter=%d -> empty 3002(kind=1) page", self.label, tab)
            return
        rooms = self._channel_rooms_sorted(
            wait_only=self.new_tab_wait_only,
            hide_empty=True,
        )
        # Only the UI's `wholeroom` (wire index 0) uses a numeric page index; all waiting-room
        # and Filter_new views use a room-number cursor (short form starts at cursor 0).
        chunk, page = self._slice_room_page(rooms, tab == 0, arg, dir_flag)
        self._send_3002_page(chunk, kind=0)
        # The client sends 3450{kind+1} after every 3002 frame (no response); no 8002 sub=0 here.
        self._send_lobby_users(sync=True)
        LOG.info(
            "[%s] 3001 filter=%d wait_only=%s arg=%d dir=%d short=%s (%dB) -> 3002 (%d/%d rooms)",
            self.label,
            tab,
            self.new_tab_wait_only,
            page,
            dir_flag,
            short_form,
            len(p),
            len(chunk),
            len(rooms),
        )

    async def on_3450(self, p: bytes) -> None:
        """1B `{kind+1}` ack sent by sub_709BA0 after EVERY 3002 packet; no S2C reply."""
        LOG.debug("[%s] 3450 ack=%d (%dB)", self.label, p[0] if p else -1, len(p))

    async def on_8029(self, p: bytes) -> None:
        """ClubLobby room list (sub_7146F0, 0x007146F0, L387187): 12/16B.

        Normal Lobby resets mgr+5708=0 in OnInit (sub_6EE640 L370261); only ClubLobby sets 1.
        D-19: if this connection is on the new `button_Filter_new` tab, refresh via 3002 —
        NEVER forward into on_8001 (which sends 8002 subcmd=0 and would poison this+648).
        """
        if self.room_list_new_tab:
            LOG.info(
                "[%s] 8029 (%dB) on new tab -> 3002 first page (D-19)",
                self.label,
                len(p),
            )
            rooms = self._channel_rooms_sorted(wait_only=self.new_tab_wait_only, hide_empty=True)
            chunk, _ = self._slice_room_page(rooms, True, 0, 1)
            self._send_3002_page(chunk, kind=self.new_tab_kind)
            return
        LOG.info(
            "[%s] 8029 (%dB) -> serve channel %d room list via 8002 stream",
            self.label,
            len(p),
            self.channel_id,
        )
        await self.on_8001(struct.pack("<iii", 0, 0, 1))

    async def on_3007(self, p: bytes) -> None:
        """M-19: new-tab create/join (sub_7127C0 L386382..386436) -> 3008 (16B, sub_7083E0).

        C2S is 20B `<5i> {club_tab, is_create, room_no (-1=create), -1, -1}`. On res==0
        sub_7083E0 pushes Room via sub_805F10(layer3, 0) WITHOUT 8006; Room OnInit then sends
        6018/8023 exactly like the 8005->8006 path. Club-team join/create remains M-10.
        """
        if len(p) != 20:
            LOG.warning("[%s] malformed 3007 (%dB; expected 20) ignored", self.label, len(p))
            self.send(3008, build_3008(0, -1, 0, -31))
            return
        club_tab, is_create, room_no = struct.unpack_from("<3i", p, 0)
        kind = 1 if club_tab else 0
        want_create = 1 if (is_create or room_no < 0) else 0
        if self.account is None or self.room is not None or self.stage != "lobby":
            self.send(3008, build_3008(kind, -1, want_create, -31))
            return
        if club_tab:
            self._send_system("Club rooms are not available on this server.")
            self.send(3008, build_3008(kind, -1, want_create, -1))
            return
        if not want_create:
            target_room = self.server.rooms.get(room_no)
            room, res = self.server.join_room(self, room_no)
            notice = ""
            wire_res = res
            if res == -2:
                # Internal -2 means match-in-progress; the client maps -2 to a kicked-room dialog.
                wire_res = -1
                notice = f"Room #{room_no} is currently in a match and cannot be joined."
            elif res == -1 and (target_room is None or target_room.channel_id != self.channel_id):
                notice = f"Room #{room_no} does not exist (it may already be closed)."
            self.send(3008, build_3008(kind, -1, 0, wire_res))
            if notice:
                self._send_system(notice)
            LOG.info(
                "[%s] 3007 join room=%d -> 3008(res=%d, wire=%d)",
                self.label,
                room_no,
                res,
                wire_res,
            )
        else:
            room = self.server.create_room(self)
            if room is None:
                self._send_system("Cannot create a room without a character.")
                self.send(3008, build_3008(kind, -1, 1, -31))
                return
            self.send(3008, build_3008(kind, -1, 1, 0))
            LOG.info(
                "[%s] 3007 create (%dB) -> room %d -> 3008(0)",
                self.label,
                len(p),
                room.room_no,
            )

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
            LOG.warning(
                "[%s] 8005 while already in room %d -> 8006(-31)",
                self.label,
                self.room.room_no,
            )
            self.send(8006, build_8006(1, -31))
            return
        if self.stage != "lobby":
            self.send(8006, build_8006(1, -31))
            return
        req_type = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 1
        if req_type == 0:
            room_no = struct.unpack_from("<i", p, 4)[0] if len(p) >= 8 else -1
            target_room = self.server.rooms.get(room_no)
            room, res = self.server.join_room(self, room_no)
            notice = ""
            wire_res = res
            if res == -2:
                # FIXED (F-32): wire -2 means kicked re-entry ban (MATCH_028); map in-progress
                # join to -1 and explain the real reason via lobby system chat.
                wire_res = -1
                notice = f"Room #{room_no} is currently in a match and cannot be joined."
            elif res == -1 and (target_room is None or target_room.channel_id != self.channel_id):
                notice = f"Room #{room_no} does not exist (it may already be closed)."
            self.send(8006, build_8006(0, wire_res, extra=room_no if room else 0))
            if notice:
                self._send_system(notice)
            LOG.info(
                "[%s] 8005 join room=%d -> 8006(res=%d, wire=%d)",
                self.label,
                room_no,
                res,
                wire_res,
            )
        else:
            room = self.server.create_room(self)
            if room is None:
                self._send_system("Cannot create a room without a character.")
                self.send(8006, build_8006(1, -31))
                return
            # 8006 enters Room via a queued CInterfaceLayerCommand; roster/settings are sent
            # once the Room layer itself asks with 6018 / 8023 (avoids Lobby dispatch eating them).
            self.send(8006, build_8006(1, 0, extra=room.room_no))
            LOG.info(
                "[%s] 8005 create (%dB) -> room %d -> 8006(0)",
                self.label,
                len(p),
                room.room_no,
            )

    async def on_6018(self, p: bytes) -> None:
        """Room OnInit/re-show roster request (sub_831840 L509921 -> sub_811B60 L496141): 4B.

        Also sent right after S->C 8107 returns a player from Game to Room (room+1228==1).
        """
        room = self.room
        if room is None:
            LOG.warning("[%s] 6018 outside room ignored", self.label)
            return
        if self.stage == "game":
            self.stage = "room"
        if not room.playing:
            member0 = self._room_member()
            if member0 is not None:
                member0.ready = False
        self._send_room_settings(room)
        self._send_room_roster(room)
        member = self._room_member()
        if member is not None:
            room.broadcast_6017(member.add_packet(), exclude=self)
        LOG.info(
            "[%s] 6018 -> 8024 + 6041 + 6033 + 6017 roster (%d members)",
            self.label,
            len(room.members),
        )

    async def on_8023(self, p: bytes) -> None:
        """Room info request (sub_806050 L491836 -> sub_811F00 L496248): 4B -> 8024+6041+6033.

        Sent both on initial Room entry and when S->C 8107 re-shows Room after a match.
        """
        if self.room is not None:
            if self.stage == "game":
                self.stage = "room"
            self._send_room_settings(self.room)
            LOG.info("[%s] 8023 -> 8024 (room %d)", self.label, self.room.room_no)

    async def on_6034(self, p: bytes) -> None:
        """Sent by Room OnInit for room+1228 in {0,4,5} (sub_811E20 L496228); no S->C 6035 handler."""
        LOG.debug(
            "[%s] 6034 (%dB) received (no wire reply; no client 6035 handler)",
            self.label,
            len(p),
        )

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
            LOG.debug(
                "[%s] 15301 from room master ignored (master starts with 6022)",
                self.label,
            )
            return
        me.ready = not me.ready
        room.broadcast_update(me)
        LOG.info("[%s] 15301 ready=%s -> 6017 op=2 (slot=%d)", self.label, me.ready, me.slot)

    async def _start_room_game(self, trigger_pid: int) -> None:
        room, me = self.room, self._room_member()
        if room is None or me is None:
            return
        # F-33 / F-41: 6025{-1} would pop the misleading T_MSG_NET_012 ("因虛擬IP問題...").
        # Explain via 5002 type=9 room chat AND send 6025{START_REJECT_UNLOCK} (-8) when no
        # handshake is running: sub_818590 L499024..499041 resets Room+1853=0 and re-enables
        # Start/Leave for any res!=0 outside {-1,-2,-3,-4,-5,-6,-7,-10} without a popup.
        if trigger_pid == 6022 and not me.chief:
            self._send_system("Only the room master can start the game.")
            return
        if not room.can_start(self.cfg.allow_solo_start, self.cfg.require_ready):
            ready_list = [m.ready or m.chief for m in room.members.values()]
            c0, c1 = room.team_count(0), room.team_count(1)
            if room.collecting_stats:
                why = "The previous match's statistics are still being collected."
            elif room.handshake is not None:
                why = "Game start is already in progress."
            elif not (c0 > 0 and c0 == c1) and not self.cfg.allow_solo_start:
                why = (
                    f"Cannot start: teams must be non-empty and balanced (currently {c0} vs {c1})."
                )
            elif self.cfg.require_ready and not all(ready_list):
                why = "Cannot start: all players must be Ready."
            else:
                why = f"Cannot start the match right now (teams {c0} vs {c1})."
            self._send_system(why)
            if room.handshake is None and not room.playing:
                self.send(6025, build_6025(START_REJECT_UNLOCK))
            LOG.info(
                "[%s] %d start rejected (teams %d vs %d, ready=%s): %s",
                self.label,
                trigger_pid,
                c0,
                c1,
                ready_list,
                why,
            )
            return
        room.playing = True
        room.game_seq += 1
        if room.end_timer is not None:
            room.end_timer.cancel()
            room.end_timer = None
        if not self.cfg.p2p_handshake:
            self.server._enter_game_now(room)
            return
        # Stage 4 (M-01): keep everyone in stage="room" while 32100..32115 runs; only after
        # Host reports 32113{seq,0,0} AND all Clients report 32115{seq,0} does _enter_game_now send 6025{0}.
        seq = room.game_seq
        hs = GameStartHandshake(
            self.server,
            room,
            seq,
            on_success=lambda h, host, r=room: self.server._on_handshake_success(r, h, host),
            on_failure=lambda h, why, r=room: self.server._on_handshake_failed(r, h, why),
            net_type=self.cfg.p2p_net_type,
            bw_kbps=self.cfg.p2p_bw_kbps,
        )
        room.handshake = hs
        self.server.broadcast_room_upsert(room, subcmd=2)
        LOG.info(
            "[%s] %d -> room %d seq=%d P2P start handshake (%d players)",
            self.label,
            trigger_pid,
            room.room_no,
            seq,
            len(room.members),
        )
        hs.start()

    async def on_6022(self, p: bytes) -> None:
        """StartGame request (sub_812240, 4B {i32 0}) -> 32100..32115 handshake -> 6025(0) to Game."""
        await self._start_room_game(6022)

    async def _dispatch_321xx(self, pid: int, p: bytes) -> None:
        room = self.room
        hs = room.handshake if room is not None else None
        if (
            hs is not None
            and self.account is not None
            and hs.handle_packet(self.account.account, pid, p)
        ):
            return
        LOG.info(
            "[%s] %d P2P reply without active handshake (%dB, room=%s, stage=%s): %s",
            self.label,
            pid,
            len(p),
            room.room_no if room else None,
            self.stage,
            p[:32].hex(" "),
        )

    async def on_32101(self, p: bytes) -> None:
        await self._dispatch_321xx(32101, p)

    async def on_32103(self, p: bytes) -> None:
        await self._dispatch_321xx(32103, p)

    async def on_32107(self, p: bytes) -> None:
        await self._dispatch_321xx(32107, p)

    async def on_32109(self, p: bytes) -> None:
        await self._dispatch_321xx(32109, p)

    async def on_32115(self, p: bytes) -> None:
        await self._dispatch_321xx(32115, p)

    async def on_6024(self, p: bytes) -> None:
        """Game OnInit room-state query (sub_A2AF90 L744670, 0B).

        Sent unconditionally by CLogicLayer_Game::sub_A0B870 (L731407) right after 6025(0)
        enters Game (also sub_978BD0 L661504 / sub_985160 L666408). There is NO S->C 6024
        handler anywhere in the client: acknowledge in log only; never re-send 6025 here.
        """
        LOG.info(
            "[%s] 6024 (%dB) game-init room query ack (stage=%s, room=%s, playing=%s)",
            self.label,
            len(p),
            self.stage,
            self.room.room_no if self.room else None,
            self.room.playing if self.room else None,
        )

    async def on_6197(self, p: bytes) -> None:
        """In-game 60s keepalive (CLogicLayer_Game::sub_A15760 L736140): 4B {i32 0}. No reply."""
        LOG.debug("[%s] 6197 in-game keepalive (%dB)", self.label, len(p))

    async def on_32117(self, p: bytes) -> None:
        """Game init telemetry (sub_A2B040 L744688 <- sub_A0B870 L731211): 12B {1000, op, val}."""
        vals = struct.unpack_from("<iii", p, 0) if len(p) >= 12 else ()
        LOG.debug("[%s] 32117 game telemetry %s (%dB)", self.label, vals, len(p))

    async def on_4015(self, p: bytes) -> None:
        """In-game vote/MVP request (sub_4D1C40 L118665 -> sub_A2C7F0 L745254, 0B).

        Reply 4016{i32 1} (sub_A2E430 L746020) to clear the client's +2357 busy flag without
        sending a fabricated 67B MVP payload.
        """
        if self.stage == "game":
            self.send(4016, build_4016_unlock())
            LOG.info("[%s] 4015 -> 4016(1) unlock", self.label)

    async def on_8710(self, p: bytes) -> None:
        """Room re-show mode query (sub_82D530 L508153, 4B {0/4/6}) -> 8711{u8 room_kind=0}."""
        if self.room is not None and self.stage in ("room", "game"):
            if self.stage == "game":
                self.stage = "room"
            self.send(8711, build_8711(0))
            LOG.info("[%s] 8710 -> 8711(room_kind=0)", self.label)

    async def on_6046(self, p: bytes) -> None:
        """sub_812240(0) sends 6046 (4B) from button_gamepause (L504234, practice mode) or
        popup cancel (event 32, L508755). It is NOT a start-game request — never start here.
        If the master cancels while our P2P start handshake is still pending, abort + unlock."""
        room, me = self.room, self._room_member()
        if room is not None and me is not None and me.chief and room.handshake is not None:
            self.server._abort_room_start(
                room, f"Game start cancelled by {self._current_char().name}."
            )
            return
        LOG.info(
            "[%s] 6046 pause/cancel (%dB) in room=%s ignored (not a start request)",
            self.label,
            len(p),
            room.room_no if room else None,
        )

    async def on_6012(self, p: bytes) -> None:
        """Lobby OnInit (sub_6EE640 L370558) sends 6012{0} (4B) to request the full local
        character/outfit/BP/SP sync S->C 6011(@0==1) (sub_70D5E0 L384308, 87+4*n bytes)."""
        acct = self.account
        ch = acct.current_char() if acct is not None else None
        if acct is None or ch is None:
            return
        points, cash = ch.bp, ch.sp
        pkt = build_6011(ch)
        self.send(6011, pkt)
        LOG.info(
            "[%s] 6012 -> 6011(1) char=%r lv=%d type=%d face=%d bp=%d sp=%d items=%d (%dB)",
            self.label,
            ch.name,
            ch.level,
            ch.char_type,
            ch.face,
            points,
            cash,
            len(ch.items or ()),
            len(pkt),
        )

    async def on_6167(self, p: bytes) -> None:
        """Lobby OnInit (sub_6EE640 L370564) sends 6167 (0B) for mentor info -> 6168{-1} (none)."""
        self.send(6168, build_6168_no_mentor())
        LOG.debug("[%s] 6167 -> 6168(-1) (no mentor)", self.label)

    def _leave_current_room(self) -> None:
        if self.room is not None:
            self.server.leave_room(self, notify_self=True, close_res=0)
        else:
            # Kicked players were already removed server-side (notify_self=False) after 4006;
            # their own 8007/4001 arrives here -> single 4002(0) pops Room/Game UI (F-36) and
            # op=1 restores their lobby avatar on peers (F-37; previously missing on kicks).
            if self.stage in ("room", "game"):
                self.stage = "lobby"
                self._in_lobby_presence = True
                self._announce_lobby_avatar()
            self.send(4002, build_4002(0))

    async def on_8007(self, p: bytes) -> None:
        """Leave room (sub_8124F0, 4B {i32 0}; Result button_golobby sub_8043B0 L490734) -> 4002(0)."""
        self._leave_current_room()

    async def on_4001(self, p: bytes) -> None:
        """Leave room (sub_8123D0, 8B; Game button_exit L628520 / Result sub_8043B0 L490726) -> 4002(0)."""
        self._leave_current_room()

    async def on_8063(self, p: bytes) -> None:
        """Game exit-to-lobby request (0B, sub_A28230 L743496 / observer button_exit L336412) -> 4002(0)."""
        if self.stage == "game":
            self._leave_current_room()
        else:
            LOG.debug("[%s] 8063 outside Game (stage=%s) ignored", self.label, self.stage)

    # -- Game-stage match telemetry / result return / tutorial & AI acknowledgements --

    async def on_6085(self, p: bytes) -> None:
        """Host quarter/kickoff RNG seed (sub_A48800 L757422): 4B {u32 seed} (also in P2P 6602 @8)."""
        if len(p) >= 4 and self.room is not None:
            seed = struct.unpack_from("<I", p, 0)[0]
            self.room.last_seed = seed
            LOG.debug(
                "room %d [%s] 6085 kickoff seed=%#x",
                self.room.room_no,
                self.label,
                seed,
            )

    async def on_7064(self, p: bytes) -> None:
        """Game/Practice update marker (sub_A31370): client emits 4B {i32 0}, no S2C reply.

        The sender's update/lifecycle condition is not fully named in the available static
        evidence. Accept only the verified fixed length, log at debug level, and do not infer
        match state or manufacture a response.
        """
        if len(p) != 4:
            LOG.warning("[%s] malformed 7064 (%dB; expected 4) ignored", self.label, len(p))
            return
        (marker,) = struct.unpack("<i", p)
        LOG.debug("[%s] 7064 Game update marker=%d (no reply)", self.label, marker)

    async def on_7065(self, p: bytes) -> None:
        """Game/P2P local status report (sub_A31450): 8B {i32 reason, u32 elapsed_ms}; no reply.

        Four reason-1 call sites are local wait timers: GamePlayGround and GamePractice use
        >30s, while the base Game path uses a conditional >30s/>60s threshold. The two reason-0
        call sites are client-side P2P event type 4 paths. These reports are diagnostic only;
        they do not prove server-side peer health or authoritative match progress.
        """
        if len(p) != 8:
            LOG.warning("[%s] malformed 7065 (%dB; expected 8) ignored", self.label, len(p))
            return
        reason, elapsed_ms = struct.unpack("<iI", p)
        LOG.debug(
            "[%s] 7065 client status reason=%d elapsed_ms=%d (no reply)",
            self.label,
            reason,
            elapsed_ms,
        )

    async def on_7051(self, p: bytes) -> None:
        """Host regulation time expired (sub_A48BD0 L757515, state 2->13): 4B {i32 1} -> 7052.

        The current 0B reply is a placeholder. Static client dispatch goes through Game UI
        selector 8 to manager getter index 13 selectors 1/2, but the getter's runtime vptr is
        unproven. Factory case 13 constructs Result, but that does not prove the getter returns it.
        The sub_69F1C0 can conditionally enqueue the getter-13 value for a type-1 push, but the
        slot-41/42 stack path still does not establish the factory case or runtime vptr.

        If the receiver is Result, sub_7FF510 does not check a4 and reads at least 60/126B on the
        zero-list branch (D-15). The official 7052 layout remains unresolved; wire behavior is
        unchanged.
        """
        val = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else -1
        LOG.info("[%s] 7051 regulation time over (%d) -> 7052", self.label, val)
        self.send(7052, b"")

    async def on_7012(self, p: bytes) -> None:
        """Result done / return-to-room (client-static sender shape: 4B; observed value {i32 1})."""
        if len(p) != 4:
            LOG.warning(
                "[%s] malformed 7012 length=%d (expected 4B); ignored",
                self.label,
                len(p),
            )
            return
        self.server.note_game_progress(self, 7012)

    async def on_6200(self, p: bytes) -> None:
        """Result done companion (client-static sender shape: 0B); no S2C 6201 handler."""
        if p:
            LOG.warning(
                "[%s] malformed 6200 length=%d (expected 0B); ignored",
                self.label,
                len(p),
            )
            return
        self.server.note_game_progress(self, 6200)

    async def on_6028(self, p: bytes) -> None:
        """Host mode event (sub_A489A0 L757448): 12B {i32 a, i32 b, i32 c}; no S2C handler."""
        vals = struct.unpack_from("<3i", p, 0) if len(p) >= 12 else ()
        LOG.debug("[%s] 6028 host event %s (%dB)", self.label, vals, len(p))

    async def on_6029(self, p: bytes) -> None:
        """Game mode event (sub_A2BCC0 L744980): 4B {i32 code}; no S2C handler."""
        val = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else None
        LOG.debug("[%s] 6029 game event %s (%dB)", self.label, val, len(p))

    async def on_4131(self, p: bytes) -> None:
        """Host state-4 query (0B, sub_A48EB0 L757997) -> 4132{i32 0} (sub_A383B0: 0 = no-op)."""
        LOG.debug("[%s] 4131 (%dB) -> 4132(0)", self.label, len(p))
        self.send(4132, struct.pack("<i", 0))

    async def on_8213(self, p: bytes) -> None:
        """Tutorial clear (0B, sub_998DE0 L673716, through.lub) -> 8214{i32 0} (sub_5ECAA0 L257387)."""
        self.send(8214, struct.pack("<i", 0))
        LOG.info("[%s] 8213 tutorial clear -> 8214(0)", self.label)

    async def on_8263(self, p: bytes) -> None:
        """Tutorial/AI step report (13B {i32,i32,i32,u8}, sub_99F5A0 L676064) -> 8264 (0B no-op)."""
        if len(p) != 13:
            LOG.warning("[%s] 8263 unexpected length %dB (want 13B)", self.label, len(p))
        self.send(8264, b"")
        LOG.debug("[%s] 8263 tutorial step (%dB) -> 8264", self.label, len(p))

    async def on_8802(self, p: bytes) -> None:
        """Practice/AI exit-or-stage ack (0B, sub_95D660 L649352 et al.) -> 8803 (0B no-op)."""
        self.send(8803, b"")
        LOG.info("[%s] 8802 practice/AI ack (%dB) -> 8803", self.label, len(p))

    def _room_chief_only(self, action: str) -> Optional[GameRoom]:
        room = self.room
        me = self._room_member()
        if room is None or me is None:
            return None
        if not me.chief:
            self._send_system(f"Only the room master can {action}.")
            return None
        if room.playing:
            self._send_system("Cannot change settings while the game is in progress.")
            return None
        return room

    async def on_6040(self, p: bytes) -> None:
        """Map prev/next (sub_82DAF0 L508281; button_map_left=-1 / right=+1, L500701): 4B {i32 dir}.

        Payload is a DIRECTION, not a map_id. Step through the validated private room_maps cycle
        and broadcast 6041{map_id}. The default is not official pool evidence.
        """
        room = self._room_chief_only("change the map")
        if room is None:
            return
        if len(p) != 4:
            LOG.warning("[%s] malformed 6040 length=%d (expected 4B)", self.label, len(p))
            return
        delta = struct.unpack_from("<i", p, 0)[0]
        if delta not in (-1, 0, 1):
            LOG.warning(
                "[%s] malformed 6040 direction=%d (expected -1, 0, or 1)",
                self.label,
                delta,
            )
            return
        if delta == 0:
            # The client only emits -1/+1 from the left/right map controls (sub_82DAF0).
            # A zero direction has no 6041 reply path: ignore it without mutating or broadcasting.
            LOG.debug(
                "[%s] 6040 dir=0 ignored (room %d stays map_id=%d)",
                self.label,
                room.room_no,
                room.map_id,
            )
            return
        step = 1 if delta > 0 else -1
        maps = self.server.cfg.room_maps
        # Off-cycle map IDs step right to the first entry and left to the last.
        idx = maps.index(room.map_id) if room.map_id in maps else (-1 if step > 0 else 0)
        room.map_id = maps[(idx + step) % len(maps)]
        room.broadcast(6041, build_6041(room.map_id))
        self.server.broadcast_room_upsert(room, subcmd=2)
        LOG.info(
            "[%s] 6040 dir=%d -> room %d map_id=%d (6041)",
            self.label,
            delta,
            room.room_no,
            room.map_id,
        )

    async def on_8750(self, p: bytes) -> None:
        """M-19: master observer toggle `8750{u8 allow}` (sub_811BF0, button_observer_left/right
        at sub_81BD40 L500770 sends `room+224 == 0`) -> broadcast 8751{u8} (sub_811D00).

        sub_811D00 stores room+224 then calls sub_831840 (-> C2S 6018) + sub_829260; therefore
        8751 is ONLY sent here (never from on_6018/on_8023, which would create a 6018 loop).
        """
        room = self._room_chief_only("change observer settings")
        if room is None:
            return
        if len(p) != 1 or p[0] not in (0, 1):
            LOG.warning(
                "[%s] malformed 8750 (%dB); expected one boolean byte",
                self.label,
                len(p),
            )
            return
        if room.playing or room.handshake is not None:
            self._send_system("Cannot change observer settings during a match.")
            return
        allow = bool(p[0])
        room.allow_observer = allow
        room.broadcast(8751, build_8751(allow))
        self.server.broadcast_room_upsert(room, subcmd=2)
        LOG.info(
            "[%s] 8750 -> room %d allow_observer=%s (8751)",
            self.label,
            room.room_no,
            allow,
        )

    async def on_6032(self, p: bytes) -> None:
        """Room mode/size change (sub_8127A0 L496453 / sub_8126A0 L496432): 8B or 16B.

        16B: {i32 1 @0, i32 game_type @4 (mgr+4740, 16->0), i32 sub_mode @8, i32 max_players @12}
             where max_players is 2 (1v1), 4 (2v2), or 6 (3v3) (sub_82D530 L508245..508274).
        8B:  {i32 0 @0, i32 arg @4}.
        """
        room = self._room_chief_only("change the room mode")
        if room is None:
            return
        # The two audited Room senders are exactly {0,arg} (8B) and
        # {1,game_type,sub_mode,max_players} (16B). Do not reinterpret a mismatched
        # header/length or trailing bytes as a valid resize request.
        if len(p) not in (8, 16):
            LOG.warning("[%s] malformed 6032 length=%d (expected 8B or 16B)", self.label, len(p))
            return
        kind = struct.unpack_from("<i", p, 0)[0]
        if (len(p) == 8 and kind != 0) or (len(p) == 16 and kind != 1):
            LOG.warning("[%s] malformed 6032 variant=%d length=%d", self.label, kind, len(p))
            return
        new_size = None
        new_gt: Optional[int] = None
        new_sub: Optional[int] = None
        if kind == 1:
            raw_gt, raw_sub, cand = struct.unpack_from("<3i", p, 4)
            if cand in (2, 4, 6):
                new_size = cand
                # F-20: client normalizes mgr+4740=16 -> 0; accept 0..7 game types & 0..15 sub.
                new_gt = 0 if raw_gt == 16 else max(0, min(7, raw_gt))
                new_sub = max(0, min(15, raw_sub))
        else:
            cand = struct.unpack_from("<i", p, 4)[0]
            if cand in (2, 4, 6):
                new_size = cand
        if new_size is not None:
            if not room.resize(new_size):
                self._send_system(
                    f"Cannot switch to {new_size // 2}v{new_size // 2}: too many players on a team."
                )
                return
            for m in list(room.members.values()):
                m.ready = False
                room.broadcast_update(m)
        if new_gt is not None and new_sub is not None:
            room.game_type, room.sub_mode = new_gt, new_sub
        room.broadcast(6033, build_6033(max_players=room.max_players, sub_mode=room.sub_mode))
        room.broadcast(
            8024,
            build_8024(
                room_no=room.room_no,
                title=room.title,
                password=room.password,
                max_players=room.max_players,
                map_id=room.map_id,
            ),
        )
        self.server.broadcast_room_upsert(room, subcmd=2)
        LOG.info(
            "[%s] 6032 (%dB) -> room %d max_players=%d",
            self.label,
            len(p),
            room.room_no,
            room.max_players,
        )

    async def on_6031(self, p: bytes) -> None:
        """Mode-change confirmation/refresh (sub_8125D0 L496412, 4B {i32}): resend room settings."""
        if len(p) != 4:
            LOG.warning("[%s] malformed 6031 length=%d (expected 4B); ignored", self.label, len(p))
            return
        if self.room is not None:
            self._send_room_settings(self.room)
            LOG.info(
                "[%s] 6031 -> resend 8024+6041+6033 (room %d)",
                self.label,
                self.room.room_no,
            )

    async def on_6173(self, p: bytes) -> None:
        """Change room title (sub_81BD40 L501110, 33B char[33]) -> broadcast 6176 (33B) + 8002(2)."""
        room = self._room_chief_only("change the room title")
        if room is None:
            return
        if len(p) != 33:
            LOG.warning("[%s] malformed 6173 length=%d (expected 33B); ignored", self.label, len(p))
            return
        title = read_cstr(cstr(read_cstr(p[:33]), 33)).strip()
        if not title or title == room.title:
            return
        room.title = title
        room.broadcast(6176, build_6176(title))
        self.server.broadcast_room_upsert(room, subcmd=2)
        LOG.info(
            "[%s] 6173 -> room %d (6176; title_chars=%d)",
            self.label,
            room.room_no,
            len(title),
        )

    async def on_6175(self, p: bytes) -> None:
        """Change club-team name (button_changeteamname, L501045, 33B) -> broadcast 6174 (41B)."""
        room = self._room_chief_only("change the team name")
        if room is None:
            return
        if len(p) != 33:
            LOG.warning("[%s] malformed 6175 length=%d (expected 33B); ignored", self.label, len(p))
            return
        title = read_cstr(cstr(read_cstr(p[:33]), 33)).strip()
        if not title:
            return
        room.broadcast(6174, build_6174(title, v20=-1))
        LOG.info(
            "[%s] 6175 -> room %d (6174; team_title_chars=%d)",
            self.label,
            room.room_no,
            len(title),
        )

    async def on_4003(self, p: bytes) -> None:
        """Room `/invite <name>` (`sub_825E40` L506129): 19B `{i32 mode @0, char[15] target @4}`.

        The identified slash-command sender emits modes 0/1/2. Other PID 4003 sender
        layouts are not assumed to be this transaction. The native friend invite UI
        (`3505/3506`) is not implemented; this route sends a same-channel Lobby player
        a downgraded whisper containing the room number.
        """
        try:
            mode, target = parse_4003_room_invite(p)
        except ValueError as exc:
            LOG.warning("[%s] malformed/unsupported 4003 (%dB): %s", self.label, len(p), exc)
            return
        sender = self._current_char().name
        dst = self.server.find_by_char_name(target)
        if self.room is None or not dst:
            self._send_system(f"/invite: player '{target}' is not available.")
            return
        if dst.channel_id != self.channel_id or dst.stage != "lobby":
            self._send_system(f"/invite: '{target}' is not in this channel's lobby.")
            return
        rno = self.room.room_no
        dst.send(
            5002,
            build_5002(3, sender, f"[Invite] Join room #{rno} in channel {self.channel_id}!"),
        )
        self._send_system(f"Invited '{target}' to room #{rno}.")
        LOG.info(
            "[%s] 4003 invite mode=%d -> room %d (whisper notification)",
            self.label,
            mode,
            rno,
        )

    async def on_5503(self, p: bytes) -> None:
        """15B char[15] /kick <name> from Room (sub_825E40 L506192) OR Lobby (sub_702D30 L380982, F-38).

        Room: master-only -> broadcast 4006 (30B, sub_8306A0); client's 4006 handler sends
        8007/4001 itself, so remove server-side with notify_self=False (single 4002 on leave).
        Lobby: client gates on sub_445880()[63] (GM/PCBang); enforce _is_gm() server-side and
        disconnect the target from the channel. Lobby has NO 4006 S2C handler (sub_707910/
        sub_70xxxx switch), so never send 4006 outside a Room.
        """
        if len(p) != 15:
            LOG.warning("[%s] malformed 5503 (%dB; expected 15B); ignored", self.label, len(p))
            return
        target_name = read_cstr(p)
        if not target_name:
            LOG.warning("[%s] malformed 5503 (empty target); ignored", self.label)
            return
        if self.room is None:
            if self.stage != "lobby":
                return
            if not await self._is_gm():
                LOG.warning("[%s] Lobby 5503 /kick %r denied (not GM)", self.label, target_name)
                self._send_system("/kick: GM permission required in the lobby.")
                return
            victim_conn = self.server.find_by_char_name(target_name) if target_name else None
            if (
                victim_conn is None
                or victim_conn is self
                or victim_conn.channel_id != self.channel_id
                or (
                    victim_conn.account is not None
                    and (
                        victim_conn.account.is_gm
                        or victim_conn.account.account.casefold() in self.cfg.gm_accounts
                    )
                )
            ):
                self._send_system(f"/kick: no kickable player '{target_name}' in this channel.")
                return
            kicker = self._current_char().name
            victim_conn._send_system(f"You have been kicked from the channel by GM {kicker}.")
            self._send_system(
                f"/kick: disconnected '{target_name}' from channel {self.channel_id}."
            )
            LOG.info(
                "[%s] Lobby 5503 GM kick %s (ch=%d) -> disconnect",
                self.label,
                target_name,
                self.channel_id,
            )
            victim_conn.writer.close()
            return
        room = self._room_chief_only("kick players")
        if room is None:
            return
        chief_name = self._current_char().name
        victim = next((m for m in room.members.values() if m.char.name == target_name), None)
        if victim is None or victim.conn is self:
            self._send_system(f"/kick: '{target_name}' is not in this room.")
            return
        victim_conn = victim.conn
        room.broadcast(4006, build_4006(chief_name, target_name))
        self.server.leave_room(victim_conn, notify_self=False)
        LOG.info(
            "[%s] 5503 kick %s from room %d -> 4006 broadcast",
            self.label,
            target_name,
            room.room_no,
        )

    async def on_5507(self, p: bytes) -> None:
        """GM chat /kickall (0B, sub_702D30 L380191) -> 5508{i32 1|0} (sub_722530 L392513)."""
        if not await self._is_gm():
            LOG.warning("[%s] 5507 /kickall denied (not GM)", self.label)
            self.send(5508, struct.pack("<i", 0))
            self._send_system("/kickall: GM permission required.")
            return
        kicked = 0
        for peer in list(self.server.online.values()):
            if peer is self or peer.channel_id != self.channel_id:
                continue
            if peer.account is not None and (
                peer.account.account.casefold() in self.cfg.gm_accounts or peer.account.is_gm
            ):
                continue
            peer._send_system("You have been disconnected by a GM (/kickall).")
            peer.writer.close()
            kicked += 1
        self.send(5508, struct.pack("<i", 1))
        LOG.info(
            "[%s] GM /kickall ch=%d -> 5508(1), disconnected %d clients",
            self.label,
            self.channel_id,
            kicked,
        )

    async def on_6038(self, p: bytes) -> None:
        """User-info / /find query (sub_711E40 L386203; /find at L380886 & L506042).

        Wire: {u16 sub @0, char[15] name @2} (17B for sub=0; sub=1/5/10 put i32 a3 at @2, name at @6).
        Lobby S->C 6039 handler is sub_7188B0: @0=0 -> T_MSG_FRIEND_007 popup; @0=1 -> open
        CInterfaceLayer_UserInfo card (sub_870320). In Room, 6039 is set-map (sub_81BAC0 reads i32!),
        so Room queries MUST be answered via 5002 type=9 system chat, never 6039.
        """
        try:
            sub, target, _a3, _a4 = parse_6038_query(p)
        except ValueError as exc:
            # Sender-backed subtype/length matrix only; do not turn malformed or unknown
            # requests into an empty-name lookup (which could fabricate a 6039/5002 reply).
            LOG.warning("[%s] malformed 6038 (%dB): %s", self.label, len(p), exc)
            return
        in_lobby = self.room is None and self.stage in _LOBBY_OR_SHOP
        if sub != 0:
            # The Lobby UserInfo sender emits nonzero subtypes (notably 1/5/8/10), but the
            # corresponding server data/reply semantics are unverified. Keep an explicit safe
            # fallback rather than fabricate a 6039 payload that could mislead the client.
            self._send_system(f"Info query type {sub} for '{target}' is not supported yet.")
            return
        found = self.server.find_character(target) if target else None
        if found is None:
            if in_lobby:
                self.send(6039, build_6039_not_found())
            else:
                self._send_system(f"/find: '{target}' does not exist.")
        else:
            acct, ch, dst = found
            if in_lobby:
                self.send(
                    6039,
                    build_6039_for_char(
                        ch,
                        online=1 if dst is not None else 0,
                        uid=acct.uid,
                    ),
                )
            if dst is not None:
                loc = f"Room #{dst.room.room_no}" if dst.room else "Lobby"
                self._send_system(
                    f"/find: {ch.name} (Lv.{ch.level}) is in Channel {dst.channel_id} ({loc})."
                )
            else:
                self._send_system(f"/find: {ch.name} (Lv.{ch.level}) is offline.")
        LOG.info(
            "[%s] 6038 sub=%d target=%r -> %s",
            self.label,
            sub,
            target,
            "not found" if found is None else f"lv={found[1].level} online={found[2] is not None}",
        )

    async def on_8080(self, p: bytes) -> None:
        """C->S Lobby detail-query argument (4B) -> S->C 8081 (4B compatibility echo).

        Static RE: sub_712E00 has one direct caller, sub_721EE0. The Lobby overlay stores the
        8081 value at this+728 and formats it as `T_TOUR_REMAIN_TIME` (minutes:seconds); it is
        not a room-list sort key. The server has no tournament/detail data source, so retain the
        legacy echo but do not let it reorder 8001/3001 room pages.
        """
        if len(p) != 4:
            LOG.warning(
                "[%s] malformed 8080 length=%d (expected 4B); ignored",
                self.label,
                len(p),
            )
            return
        key = struct.unpack("<i", p)[0]
        self.send(8081, build_8081(key))

    async def on_8082(self, p: bytes) -> None:
        """Gated Lobby detail query (4B key) -> 8083 (12B `{i32×3}` compatibility reply).

        Static RE: `sub_712E00` sends 8082 only when this+644==0 and BSS byte_11B6A99 != 0;
        the `sub_6F7F50` room-card overlay path dispatches the reply to `sub_707630`, and
        `sub_721EE0` consumes its three fields for `T_FORM_TARGET_SCORE` / `T_FORM_REMAIN_SCORE`.
        These packets are not a room filter. The static client sender is exactly 4B; this local
        compatibility handler also preserves the tested exact-12B opaque echo shape, but that
        shape is not evidence of a stock-client sender or official contract. The server has no
        backing tournament/form data, so a 4B query fills the two remaining words with zero;
        other lengths are rejected rather than partially reinterpreted. The exact meaning of
        the query key/score fields remains unresolved.
        """
        if len(p) == 4:
            vals = (struct.unpack("<i", p)[0], 0, 0)
        elif len(p) == 12:
            vals = struct.unpack("<3i", p)
        else:
            LOG.warning(
                "[%s] malformed 8082 length=%d (expected 4B or local 12B shape); ignored",
                self.label,
                len(p),
            )
            return
        self.send(8083, build_8083(*vals))

    # -- M-17: C->S 7072 match statistics self-report --------------------------

    async def on_7072(self, p: bytes) -> None:
        """C->S 7072 80B stat report (sub_A2A940 L744542..744583) triggered by S->C 7071.

        Strict 80B `<14i f 5i>` validation (parse_7072), one accepted report per player per
        game_seq; credited once in FreeStyleServer._settle_match_now (D-17).
        """
        rep = parse_7072(p)
        if rep is None:
            LOG.warning("[%s] rejected malformed/out-of-range 7072 (%dB)", self.label, len(p))
            return
        if self.room is None or self.account is None:
            return
        self.server.record_stat_report(self, rep)

    # -- M-16: Real create-character chain (Channel Win8 -> Win9) --------------

    async def on_8716(self, p: bytes) -> None:
        """Win8 CreateChar_Special1 init query (2B, sub_668030) -> 8717 team list."""
        self.send(8717, build_8717([(300, "Normal")]))
        LOG.debug("[%s] 8716 (%dB) -> 8717", self.label, len(p))

    async def on_8051(self, p: bytes) -> None:
        """Win8 char-type list query (`<hh {id, type}>`, sub_668100) -> 8052 (54B entries)."""
        req_id, req_type = struct.unpack_from("<hh", p.ljust(4, b"\x00"), 0)
        self._pending_create.clear()
        self._pending_create["req_type"] = req_type
        if req_type == 15:
            # ChangeAvatar mode: unavailable on this private server unless GM (state=2).
            st = 1 if await self._is_gm() else 2
            entries = [(15, "ChangeAvatar", st)]
        else:
            entries = [
                (1, "Male C (Type 1)", 1),
                (2, "Male F (Type 2)", 1),
                (3, "Male G (Type 3)", 1),
                (4, "Female 1", 1),
                (5, "Female 2", 1),
            ]
        self.send(8052, build_8052(entries))
        LOG.debug(
            "[%s] 8051 id=%d type=%d -> 8052 (%d entries)",
            self.label,
            req_id,
            req_type,
            len(entries),
        )

    async def on_8043(self, p: bytes) -> None:
        """Win8 -> Win9 base ability request (35B `<i23s2i>`, sub_668200) -> 8044 (104B)."""
        if len(p) >= 35:
            v0, v500, v484 = (
                struct.unpack_from("<i", p, 0)[0],
                *struct.unpack_from("<2i", p, 27),
            )
            self._pending_create["win8_sel"] = (v0, v500, v484)
            if v500 in CHAR_TYPE_IDS:
                self._pending_create["char_type"] = v500
                self._pending_create["position"] = {1: 0, 2: 1, 3: 2}.get(
                    v500, DEFAULT_CHAR_POSITION
                )
        self.send(8044, build_8044())
        LOG.debug("[%s] 8043 (%dB) -> 8044 (open Win9 CreateChar_2)", self.label, len(p))

    async def on_8036(self, p: bytes) -> None:
        """Win9 CreateChar_2 sub-packet dispatcher (sub_662230 -> 664590/664DC0/664730/664FE0).

        sub=0 (24B): init params -> 8037{0,...} 128B (attribute bars).
        sub=1 (34B): 3D preview rebuild -> 8037{1,...} with asset-complete starter outfit.
        sub=2 (73B): NORMAL CREATE COMMIT (sub_664730; rc=1 pops Win9 back to Channel!).
        sub=3 (4B):  dead sender sub_664CC0 (0 callers) -> log only, NEVER reply 8037{2,1}.
        sub=5 (20B): special-char eligibility -> 8037{5, 1|0}.
        """
        if len(p) < 4 or self.account is None:
            return
        sub = struct.unpack_from("<i", p, 0)[0]
        d = self._pending_create
        if sub == 0:
            pos, ctype, _requested_face, height = (1, 0, 0, DEFAULT_CHAR_HEIGHT_CM)
            if len(p) >= 24:
                _s, _flag, pos, ctype, _requested_face, height = struct.unpack_from("<6i", p, 0)
            ctype = ctype if ctype in CHAR_TYPE_IDS else DEFAULT_CHAR_TYPE
            height = normalize_create_char_height_cm(height)
            pos = max(CHAR_POSITION_IDS[0], min(CHAR_POSITION_IDS[-1], pos))
            d.update(position=pos, char_type=ctype, height=height)
            # Deliberately ignore the client-supplied face here: only c0.bml has verified
            # complete base meshes/textures for every supported character type in this build.
            self.send(
                8037,
                build_8037_sub0(position=pos, char_type=ctype, face=0, height=height),
            )
        elif sub == 1:
            # sub_664DC0 (u16 v9[17], 34B): @0=1, @4=this[252], @8=team, @12=+212(ctype),
            # @16=+208(pos), @20/+24/@28 = +236/+240/+244 preview slots, @32=+284(special type).
            if len(p) >= 34:
                _s, _flag, _team, ctype, pos, it_a, it_b, it_c, _sp = struct.unpack("<8iH", p[:34])
            else:
                ctype = d.get("char_type", DEFAULT_CHAR_TYPE)
                pos = d.get("position", DEFAULT_CHAR_POSITION)
                it_a, it_b, it_c = 0, 0, 0
            ctype = ctype if ctype in CHAR_TYPE_IDS else DEFAULT_CHAR_TYPE
            d["char_type"] = ctype
            d["position"] = (
                pos if pos in CHAR_POSITION_IDS else d.get("position", DEFAULT_CHAR_POSITION)
            )
            self.send(8037, build_8037_sub1(ctype, it_a, it_b, it_c, default_items(ctype)))
        elif sub == 2:
            if len(p) < 73:
                self.send(8037, build_8037_sub2(-5))
                return
            # sub_664730 (73B): @8 name[15], @23=+208(pos), @27=+212(ctype), @31=+216(face_idx
            # into this[412..], NOT c<face>.xml id!), @35=+220(height), @39/43/47=+236/240/244,
            # @63=+452, @67=mgr+6684(team), @71=+284(u16 special_type; 6 = special character).
            name = read_cstr(p[8:23])
            pos, ctype, _face_idx, height = struct.unpack_from("<4i", p, 23)
            team = struct.unpack_from("<i", p, 67)[0]
            sp_type = struct.unpack_from("<H", p, 71)[0]
            if sp_type != 6:
                sp_type = 0
            skin = int(d.get("skin", 0))
            d.update(name=name, position=pos, char_type=ctype, skin=skin, height=height)
            rc = await self._commit_create_char(
                name=name,
                position=pos,
                char_type=ctype,
                skin=skin,
                height=height,
                face=0,
                special_type=sp_type,
                team=team,
            )
            self.send(8037, build_8037_sub2(rc))
            if rc in (1, 11):
                self._pending_create.clear()
        elif sub == 3:
            LOG.debug("[%s] 8036 sub=3 (dead sub_664CC0) ack without popping Win9", self.label)
        elif sub == 5:
            max_lv = max((c.level for c in self.account.chars), default=1)
            allowed = 1 if (max_lv >= 16 or await self._is_gm()) else 0
            self.send(8037, build_8037_sub5(allowed))
        else:
            LOG.debug("[%s] 8036 unknown sub=%d (%dB) ignored", self.label, sub, len(p))

    async def on_6201(self, p: bytes) -> None:
        """Special / ChangeAvatar create commit (8B `{mgr+6684, this+452}`, sub_663280 L311575).

        Only reached when Win8 passed `this[252] != 0`; normal creation commits via 8036{2}.
        Replies with 8037{2, rc} (there is NO S->C 6202 handler).
        """
        acct = self.account
        if acct is None:
            return
        team, mode = struct.unpack_from("<2i", p.ljust(8, b"\x00"), 0)
        d = self._pending_create
        name = d.get("name") or self.server._unique_char_name(
            truncate_cp950_bytes(acct.account.encode(ENCODING, errors="replace"), 10).decode(
                ENCODING, errors="ignore"
            )
            or DEFAULT_GENERIC_CHAR_NAME
        )
        if len(name.encode(ENCODING, errors="replace")) < 4:
            name = self.server._unique_char_name(DEFAULT_GENERIC_CHAR_NAME)
        rc = await self._commit_create_char(
            name=name,
            position=int(d.get("position", DEFAULT_CHAR_POSITION)),
            char_type=int(d.get("char_type", DEFAULT_CHAR_TYPE)),
            skin=int(d.get("skin", 0)),
            height=int(d.get("height", DEFAULT_CHAR_HEIGHT_CM)),
            face=0,
            special_type=6 if team not in (300, 302, 307, 308) else 0,
            team=team,
        )
        self.send(8037, build_8037_sub2(rc))
        if rc in (1, 11):
            self._pending_create.clear()
        LOG.info(
            "[%s] 6201 team=%d mode=%#x name=%r -> 8037{2,%d}",
            self.label,
            team,
            mode,
            name,
            rc,
        )

    async def _commit_create_char(
        self,
        *,
        name: str,
        position: int,
        char_type: int,
        skin: int,
        height: int,
        face: int,
        special_type: int = 0,
        team: int = 300,
    ) -> int:
        """Serialize M-16 creation against registrations and reserve IDs off the event loop."""
        async with self.server._char_creation_lock:
            return await self._commit_create_char_locked(
                name=name,
                position=position,
                char_type=char_type,
                skin=skin,
                height=height,
                face=face,
                special_type=special_type,
                team=team,
            )

    async def _commit_create_char_locked(
        self,
        *,
        name: str,
        position: int,
        char_type: int,
        skin: int,
        height: int,
        face: int,
        special_type: int = 0,
        team: int = 300,
    ) -> int:
        """Validate & persist a new character; return 8037{2, rc} code (sub_665170 switch)."""
        acct = self.account
        if acct is None:
            return -1
        if len(acct.chars) >= self.server.cfg.max_characters_per_account:
            return -10  # T_MSG_ITEM_024 (configured cap, max 3 client slots)
        rc = char_name_error_code(name)
        if rc != 1:
            return rc
        if await self.server.char_name_exists_async(name):
            return -1  # T_MSG_CHAR_012 duplicate
        if special_type == 6:
            max_lv = max((c.level for c in acct.chars), default=1)
            if max_lv < 16 and not await self._is_gm():
                return -6  # T_MSG_CHAR_046 requires Lv16+
        if char_type not in CHAR_TYPE_IDS:
            return -5
        if position not in CHAR_POSITION_IDS:
            position = {1: 0, 2: 1, 3: 2}.get(char_type, DEFAULT_CHAR_POSITION)
        height = normalize_create_char_height_cm(height)
        # face MUST be 0: c0.bml/c0.xml is the only base face with complete assets in the 2013 TW paks.
        new_ch = await self.server._make_starter_char_async(
            name=name,
            char_type=char_type,
            face=0,
            height=height,
            position=position,
            skin=max(0, skin),
        )
        acct.chars.append(new_ch)
        acct.selected_char = len(acct.chars) - 1
        acct.sync_currency()
        await self.server.save_async(acct)
        LOG.info(
            "[%s] M-16 created char %r id=%d type=%d pos=%d h=%d team=%d sp=%d (%d/%d slots)",
            self.label,
            new_ch.name,
            new_ch.char_id,
            char_type,
            position,
            height,
            team,
            special_type,
            len(acct.chars),
            self.server.cfg.max_characters_per_account,
        )
        return 1

    # -- M-18: Character deletion / lock / VIP supply ---------------------------

    async def on_8038(self, p: bytes) -> None:
        """Delete character (15B char[15] name) -> 8039 `<3i {rc, a1, slot0}>` (sub_622260).

        On rc=0 the client erases map key `slot0 + 1` (L282141 `v42 = v46 + 1`), so @8 MUST be
        the 0-based index in acct.chars. Requires prior 8498{0,0,0,1,0,0} (sent on 6134).
        """
        acct = self.account
        if acct is None:
            return
        name = read_cstr(p[:15])
        idx = next((i for i, c in enumerate(acct.chars) if c.name == name), -1)
        if idx < 0:
            self.send(8039, build_8039(-1, 0, 0))
            return
        victim = acct.chars.pop(idx)
        if not acct.chars:
            acct.selected_char = 0
        elif acct.selected_char > idx:
            acct.selected_char -= 1
        elif acct.selected_char >= len(acct.chars):
            acct.selected_char = len(acct.chars) - 1
        acct.sync_currency()
        await self.server.save_async(acct)
        # Re-assert delete gate so the player can delete another slot without re-entering.
        self.send(8039, build_8039(0, 0, idx))
        self.send(8498, build_8498())
        LOG.info(
            "[%s] M-18 deleted char %r (id=%d, slot=%d); %d chars remain",
            self.label,
            victim.name,
            victim.char_id,
            idx,
            len(acct.chars),
        )

    async def on_6211(self, p: bytes) -> None:
        """Character lock request -> 6212{-1} (character locking not offered on this server)."""
        name = read_cstr(p[:15])
        self.send(6212, build_6212(-1, name))
        LOG.debug("[%s] 6211 lock %r -> 6212(-1)", self.label, name)

    async def on_6393(self, p: bytes) -> None:
        """Channel slot-carousel focus notify (19B `{i32 flag@0, char[15] name@4}`, sub_615380 L277176).

        Sent by `button_character_left/right` -> sub_61E2E0(1/2) -> sub_615380(a2 in {1,2}).
        **NOT a delete request** (delete is 8038 -> 8039; post-delete refresh uses a2=0 which
        does NOT send 6393). No S->C 6393/6394 handler exists: sync selected_char only.
        """
        acct = self.account
        if len(p) < 19 or acct is None:
            return
        name = read_cstr(p[4:19])
        for i, c in enumerate(acct.chars):
            if c.name == name:
                acct.selected_char = i
                break
        LOG.debug(
            "[%s] 6393 slot focus %r -> selected_char=%d",
            self.label,
            name,
            acct.selected_char,
        )

    async def on_8307(self, p: bytes) -> None:
        """PCBang state query `{i32 cmd=120}` (4B) -> 8308 `<2i {120, 0}>` (sub_623090 L282445).

        Sent by PopupCash mode 4 (sub_78EA10) and right after 8039 delete success (sub_622260
        L282196). @4==0 clears `mgr+6596` (non-PCBang); client reads only 8B for cmd==120.
        """
        cmd = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 0
        if cmd == 120:
            self.send(8308, build_8308(0, cmd=120))
        else:
            LOG.debug("[%s] 8307 unknown cmd=%d (%dB) ignored", self.label, cmd, len(p))

    async def on_8310(self, p: bytes) -> None:
        """Dormancy/VIP supply button (0B): push empty season/badge + PCBang=0 state."""
        ch = self.account.current_char() if self.account else None
        self.send(
            6222,
            build_6222(ch.points if ch else 0, self.account.trophies if self.account else 0),
        )
        self.send(6220, build_6220(0))

    # -- F-26 / F-27: Room password & /changeentrancepw & /rt -------------------

    async def on_6053(self, p: bytes) -> None:
        """Room master `button_change_pass` (17B char[17] pw [+ i32 flag @17]) -> 6054 char[17].

        6054 carries ONLY char[17] (no rc). RoomSummary @45 carries the plaintext password
        (client PopupCheckPassword validates locally via strcmp before sending 8005{0, room_no}).
        """
        room = self._room_chief_only("change the room password")
        if room is None:
            return
        pw = read_cstr(cstr(read_cstr(p[:17]), 17))
        room.password = pw
        pkt = build_6054(pw)
        room.broadcast(6054, pkt)
        self.server.broadcast_room_upsert(room, subcmd=2)
        LOG.info(
            "[%s] 6053 room %d password %s",
            self.label,
            room.room_no,
            "set" if pw else "cleared",
        )

    async def on_5505(self, p: bytes) -> None:
        """`/changeentrancepw <pw>` (17B char[17], sub_702D30 L380468) -> 5506 `<i rc>` (1 = ok)."""
        room, me = self.room, self._room_member()
        if room is None or me is None or not me.chief:
            self.send(5506, build_5506(0))
            self._send_system("/changeentrancepw: room master only.")
            return
        if room.playing:
            self.send(5506, build_5506(0))
            return
        pw = read_cstr(cstr(read_cstr(p[:17]), 17))
        room.password = pw
        room.broadcast(6054, build_6054(pw))
        self.server.broadcast_room_upsert(room, subcmd=2)
        self.send(5506, build_5506(1))
        LOG.info("[%s] 5505 /changeentrancepw room %d -> 5506(1)", self.label, room.room_no)

    async def on_40002(self, p: bytes) -> None:
        """GM `/rt <char_name>` (15B char[15], sub_702D30 L381022; Room L506226). No 40003 S2C.

        Force-return the target player from Room/Game/Shop back to Lobby (or refresh room title
        when issued by a room master for their own room). Replies via layer-correct 5002 System.
        """
        target_name = read_cstr(p[:15])
        room, me = self.room, self._room_member()
        if room is not None and me is not None and me.chief and not room.playing:
            # Room-side /rt refreshes the room title broadcast (6174) for stuck peers.
            room.broadcast(6174, build_6174(room.title, v20=-1))
            self.server.broadcast_room_upsert(room, subcmd=2)
            self._send_system(f"Room #{room.room_no} title/state refreshed.")
            return
        if not await self._is_gm():
            self._send_system("/rt: GM permission required.")
            return
        dst = self.server.find_by_char_name(target_name) if target_name else None
        if dst is None or dst.account is None:
            self._send_system(f"/rt: '{target_name}' is not online.")
            return
        if dst.stage in _SHOP_STAGES:
            dst.stage = "lobby"
            dst._in_lobby_presence = True
            dst.send(6064, build_6064(0))
            dst._announce_lobby_avatar()
        elif dst.room is not None:
            self.server.leave_room(dst, notify_self=True, close_res=0)
        self._send_system(f"/rt: returned '{target_name}' to lobby.")
        LOG.info("[%s] GM /rt %s (stage=%s)", self.label, target_name, dst.stage)

    # -- M-11: ItemShop / MyItemShop / SkillShop / MySkillShop (14 C2S PIDs) ----

    def _broadcast_avatar_refresh(self) -> None:
        """Re-announce full 6017 op=1 after an outfit change so peers see the new clothes."""
        if self.account is None or not self.account.chars:
            return
        if self.stage == "lobby" and self.cfg.spawn_lobby_avatar:
            pkt = self._lobby_user_pkt(self)
            for peer in self._lobby_peers():
                peer.send(6017, pkt)
        elif self.stage == "room" and self.room is not None:
            me = self._room_member()
            if me is not None:
                self.room.broadcast_6017(me.add_packet())

    def _push_shop_sync(self, ch: CharSummary) -> None:
        """Push 6077 + 6011 only in layers that register both (Lobby & the four shop stages).

        Room's own dispatcher (sub_80D250) has no 6011/6077 binding, but the common
        CInterfaceLayer pre-dispatch consumes 6077 there. Room GM BP/SP changes send that
        balance-only packet directly; Room quick-bag (5060) refreshes outfits via 6017 op=1.
        """
        if self.stage in _LOBBY_OR_SHOP:
            self.send(6077, build_6077(ch.sp, ch.bp))
            self.send(6011, build_6011(ch))

    def _enter_shop_stage(self, stage: str, ack_pid: int, ack_payload: bytes) -> None:
        """F-19: leave lobby avatar presence BEFORE switching to a shop stage."""
        ch = self.account.current_char() if self.account else None
        if ch is None:
            self._send_system("Create a character first.")
            return
        self._leave_lobby_presence()
        self.stage = stage
        self.send(ack_pid, ack_payload)
        self.send(6011, build_6011(ch))
        LOG.info("[%s] entered shop stage=%s (ch=%d)", self.label, stage, self.channel_id)

    def _return_lobby_from_shop(self, ack_pid: int, ack_payload: bytes) -> None:
        ch = self.account.current_char() if self.account else None
        self.stage = "lobby"
        self._in_lobby_presence = True
        self.send(ack_pid, ack_payload)
        if ch is not None:
            self.send(6011, build_6011(ch))
        self._announce_lobby_avatar()
        LOG.info("[%s] returned to lobby from shop (ch=%d)", self.label, self.channel_id)

    async def on_6061(self, p: bytes) -> None:
        """Lobby -> ItemShop (`6061{0}`) or MyItemShop (`6061{1}`) -> 6062{0} + 6011."""
        op = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 0
        stage = "myitemshop" if op == 1 else "itemshop"
        self._enter_shop_stage(stage, 6062, build_6062(0))
        if stage == "itemshop" and self.account is not None:
            ch = self.account.current_char()
            if ch is not None:
                self.send(6096, build_6096(self._owned_shop_codes(ch)))

    async def on_6063(self, p: bytes) -> None:
        """ItemShop / MyItemShop -> Lobby (`6063{0}`) -> 6064{0} + 6011 + lobby 6017 op=1."""
        self._return_lobby_from_shop(6064, build_6064(0))

    async def on_6101(self, p: bytes) -> None:
        """Lobby <-> SkillShop / MySkillShop (`6101{0|1}`) -> 6102{0}."""
        op = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 0
        if self.stage in ("skillshop", "myskillshop"):
            self._return_lobby_from_shop(6102, build_6102(0))
        else:
            stage = "myskillshop" if op == 1 else "skillshop"
            self._enter_shop_stage(stage, 6102, build_6102(0))

    def _owned_shop_codes(self, ch: CharSummary) -> list[int]:
        cat = self.server.catalog
        return [o.item_code for o in (ch.owned_items or ()) if o.item_code in cat.items]

    async def on_6065(self, p: bytes) -> None:
        """MyItemShop inventory page `6065{kind, page, 0}` -> 6066 (15/page, 39B perm entries)."""
        ch = self.account.current_char() if self.account else None
        if ch is None:
            return
        kind, page = struct.unpack_from("<2i", p.ljust(8, b"\x00"), 0)
        cat = self.server.catalog
        visible: list[OwnedItem] = []
        for o in ch.owned_items or ():
            it = cat.items.get(o.item_code)
            if it is None or ch.char_type not in it.valid_types:
                continue
            if not channel_matches_kind(it.channel, kind):
                continue
            visible.append(o)
        visible.sort(key=lambda o: (not o.equipped, -o.item_uid))
        total = len(visible)
        pg = max(0, page)
        chunk = visible[pg * MYITEM_PAGE_SIZE : (pg + 1) * MYITEM_PAGE_SIZE]
        sell_bp_by_code = {o.item_code: cat.items[o.item_code].sell_bp for o in chunk}
        self.send(6066, build_6066(kind, total, page, chunk, sell_bp_by_code=sell_bp_by_code))
        LOG.debug(
            "[%s] 6065 kind=%d page=%d -> 6066 total=%d cnt=%d",
            self.label,
            kind,
            page,
            total,
            len(chunk),
        )

    async def on_6213(self, p: bytes) -> None:
        """Permanently lock one owned item (`{uid, item_code}` 8B) and ACK with 6214{0}.

        The client dialog explicitly says the item cannot later be unlocked. The lock bit is
        persisted per item, returned as 6066 d12=1, and enforced by the sell path; repeated
        matching requests are idempotent. The client refreshes MyItemShop by sending 6065 after
        a successful 6214. Failures return nonzero rc (the client does not refresh on them).
        """
        acct = self.account
        ch = acct.current_char() if acct else None
        if acct is None or ch is None:
            return
        if len(p) != 8:
            LOG.warning("[%s] malformed 6213 item-lock request (%dB)", self.label, len(p))
            self.send(6214, build_6214(-1))
            return
        uid, item_code = struct.unpack("<2i", p)
        owned = list(ch.owned_items or ())
        idx = next((i for i, item in enumerate(owned) if item.item_uid == uid), -1)
        if (
            uid <= 0
            or item_code <= 0
            or idx < 0
            or owned[idx].item_code != item_code
            or item_code not in self.server.catalog.items
        ):
            self.send(6214, build_6214(-1))
            return
        if owned[idx].locked:
            self.send(6214, build_6214(0))
            return
        owned[idx] = replace(owned[idx], locked=True)
        acct.replace_selected_char(replace(ch, owned_items=tuple(owned)))
        await self.server.save_async(acct)
        self.send(6214, build_6214(0))
        LOG.info(
            "[%s] locked owned item uid=%d code=%d (one-way)",
            self.label,
            uid,
            item_code,
        )

    async def on_6067(self, p: bytes) -> None:
        """ItemShop/Lobby shop list `6067{gender(0M/1F), kind(12=all), 0}` -> 6068 1 -> 0*N -> 4."""
        gender, kind = struct.unpack_from("<2i", p.ljust(8, b"\x00"), 0)
        gender = 1 if gender == 1 else 0
        want_types = {4, 5} if gender == 1 else {1, 2, 3}
        ch = self.account.current_char() if self.account else None
        owned_set = set(self._owned_shop_codes(ch)) if ch is not None else set()
        items = [
            replace(it, owned=it.code in owned_set)
            for it in sorted(self.server.catalog.items.values(), key=lambda x: x.code)
            if channel_matches_kind(it.channel, kind) and bool(it.valid_types & want_types)
        ]
        self.send(6068, build_6068_marker(1, gender))
        step = min(MAX_6068_PER_PACKET, 60)
        for i in range(0, len(items), step):
            self.send(6068, build_6068_chunk(gender, items[i : i + step]))
        self.send(6068, build_6068_marker(4, gender))
        LOG.info(
            "[%s] 6067 gender=%d kind=%d -> 6068 stream (%d items, stage=%s)",
            self.label,
            gender,
            kind,
            len(items),
            self.stage,
        )

    async def on_6095(self, p: bytes) -> None:
        """ItemShop owned-badge request (0B) -> 6096 `{2, cnt, cnt*(code, 1)}`."""
        ch = self.account.current_char() if self.account else None
        codes = self._owned_shop_codes(ch) if ch is not None else []
        self.send(6096, build_6096(codes))

    async def on_6079(self, p: bytes) -> None:
        """Serve ItemShop self-buy popup queries `6079{op(2|8), code}` -> 6080.

        The client also has a distinct ItemShop present flow: S2C 6094 status=0 emits
        `6079{3, dword, dword}` (12B), then 6080 op=3 routes to PopupPresent. Client RE
        shows a gift-result UI branch in the ItemShop 6070 op=3 reader, but does not
        establish server transaction conditions or a PopupPresent reply contract. This
        lookup/UI chain has no server handler; do not reinterpret it as self-purchase or
        synthesize a success.
        """
        op, code = struct.unpack_from("<2i", p.ljust(8, b"\x00"), 0)
        ch = self.account.current_char() if self.account else None
        it = self.server.catalog.get_item(code)
        if op not in (2, 8) or ch is None:
            return
        if it is None:
            self.send(6080, build_6080(op, code, flag=-1))
            return
        if ch.level < it.req_level:
            self.send(6080, build_6080(op, code, flag=-2))
            return
        self.send(
            6080,
            build_6080(
                op,
                code,
                coin_opt=it.coin_opt,
                price=it.price,
                amount=-1,
                period_type=0,
            ),
        )

    async def on_6069(self, p: bytes) -> None:
        """Handle supported ItemShop self-buy and MyItemShop equip/unequip/sell records.

        PopupPresent's button_ok senders use a separate dynamic `55+4*N+L` 6069 layout;
        their field meanings and server transaction reply are not implemented or inferred here.
        The client ItemShop 6070 op=3 gift-result UI branch is evidence for result rendering,
        not enough to bind a server reply format or success rule to this sender.
        """
        acct = self.account
        ch = acct.current_char() if acct else None
        if acct is None or ch is None or len(p) < 8:
            return
        op, _arg1 = struct.unpack_from("<2i", p, 0)
        if op in (2, 8):
            await self._shop_buy_item(op, p, ch)
        elif op in (0, 1, 4, 11):
            await self._myitem_mutate(op, p, ch)
        else:
            LOG.debug("[%s] 6069 unsupported op=%d (%dB)", self.label, op, len(p))

    async def _shop_buy_item(self, op: int, p: bytes, ch: CharSummary) -> None:
        """ItemShop 6069 order: `{op(2|8)@0, -1|coin@4, item_code@8, u8 color@12, i32 cnt@13, ...}`.

        ItemShop self-buy sender `sub_6CC280` (gen_docs_tables.py cursor, L355258..355264)
        places item_code at **@8**, with @4 = -1 (use item's default coin) or coin
        (0=BP, 1=SP, 2=trophy — OPPOSITE of 6068 @49!). The sender's full record is
        `17+4*N` bytes (the client sends N dwords after @17; their business meaning is not
        assigned here). This server models permanent catalog purchases and also accepts the
        historical `{op, item_code@4, coin@8}` test layout. Real item_codes are >=6 digits and
        do not overlap {-1,0,1,2}. PopupPresent's separate
        `55+4*N+L` gift sender is not parsed by this method; no gift success rule is inferred.
        Each supported order buys one permanent item.
        """
        acct = self.account
        assert acct is not None
        cat = self.server.catalog
        v4, v8 = struct.unpack_from("<2i", p, 4)
        if v8 in cat.items and v4 in (-1, 0, 1, 2):
            code = v8
            it = cat.get_item(code)
            coin = it.coin_opt if (v4 == -1 and it is not None) else v4
        else:
            code, coin = v4, v8
            it = cat.get_item(code)

        async def _fail(err: int) -> None:
            self.send(6070, build_6070_buy(op, code, err))

        if it is None:
            await _fail(-4)
            return
        if ch.char_type not in it.valid_types:
            await _fail(-4)
            return
        if ch.level < it.req_level:
            await _fail(-7)
            return
        if any(o.item_code == code for o in (ch.owned_items or ())):
            # Permanent non-stackable outfit already owned: reject (-5) instead of dup channels.
            await _fail(-5)
            return
        if len(ch.owned_items or ()) >= MAX_OWNED_ITEMS:
            await _fail(-5)
            return
        expected_coin = it.coin_opt
        if coin != expected_coin:
            # Coin mismatch: charge based on requested coin only if the item supports it.
            await _fail(-1 if coin == 1 else -2 if coin == 0 else -3)
            return
        price = it.price
        if coin == 1:
            if ch.sp < price:
                await _fail(-1)
                return
            new_bp, new_sp = ch.bp, ch.sp - price
        elif coin == 0:
            if ch.bp < price:
                await _fail(-2)
                return
            new_bp, new_sp = ch.bp - price, ch.sp
        else:
            await _fail(-3)
            return
        iuid = await self.server.allocate_item_uid_async()
        owned = tuple(ch.owned_items or ()) + (OwnedItem(code, iuid, False, 0, int(time.time())),)
        acct.replace_selected_char(replace(ch, bp=new_bp, sp=new_sp, owned_items=owned))
        await self.server.save_async(acct)
        self.send(6070, build_6070_buy(op, code, 0))
        cur = acct.current_char()
        assert cur is not None
        self._push_shop_sync(cur)
        self.send(6096, build_6096(self._owned_shop_codes(cur)))
        LOG.info(
            "[%s] M-11 bought item %d (%s) uid=%d for %d %s (BP=%d SP=%d)",
            self.label,
            code,
            it.name,
            iuid,
            price,
            "SP" if coin == 1 else "BP",
            cur.bp,
            cur.sp,
        )

    async def _myitem_mutate(
        self, op: int, p: bytes, ch: CharSummary, *, reply_pid: int = 6070
    ) -> None:
        """Shared MyItemShop 6069{0,1,4,11} / Room quick-bag 5060{0,1} mutation.

        6070 (sub_74B5C0) and 5061 (sub_741C20 / Room sub_80F3E0 -> MyItemShop layer
        event 10) consume the exact same `{op, rc, item_code, ... , -1}` chain format.
        """
        acct = self.account
        assert acct is not None
        owned = list(ch.owned_items or ())
        if len(p) < 8:
            return
        _op_wire, uid_or_code = struct.unpack_from("<2i", p, 0)
        if op == 11:
            code = uid_or_code
            self.send(reply_pid, build_6070_myitem_chain([(11, 0, code, 0)]))
            return
        uid = uid_or_code
        idx = next((i for i, o in enumerate(owned) if o.item_uid == uid), -1)
        if idx < 0:
            self.send(reply_pid, build_6070_myitem_chain([(op, -4, 0, 0)]))
            return
        entry = owned[idx]
        cat = self.server.catalog
        it = cat.items.get(entry.item_code)
        if op == 0:  # equip (with same-channel chained unequip FIRST, docs/08 §1.4)
            if it is None or ch.char_type not in it.valid_types:
                self.send(reply_pid, build_6070_myitem_chain([(0, -4, entry.item_code, 0)]))
                return
            if entry.equipped:
                self.send(reply_pid, build_6070_myitem_chain([(0, 0, entry.item_code, 1)]))
                return
            steps: list[tuple[int, int, int, int]] = []
            displaced_channels = {it.channel}
            if it.channel & (4 | 8) and it.channel not in (4, 8):
                displaced_channels.update({4, 8, 4 | 8})
            elif it.channel in (4, 8):
                displaced_channels.add(4 | 8)
            for i, o in enumerate(owned):
                if i == idx or not o.equipped:
                    continue
                other = cat.items.get(o.item_code)
                if other is not None and other.channel in displaced_channels:
                    owned[i] = replace(o, equipped=False)
                    steps.append((1, 0, o.item_code, 0))
            owned[idx] = replace(entry, equipped=True)
            steps.append((0, 0, entry.item_code, 1))
            acct.replace_selected_char(replace(ch, owned_items=tuple(owned)))
            await self.server.save_async(acct)
            self.send(reply_pid, build_6070_myitem_chain(steps))
            cur = acct.current_char()
            if cur is not None:
                self._push_shop_sync(cur)
            self._broadcast_avatar_refresh()
            LOG.info(
                "[%s] M-11 equipped uid=%d code=%d (chain=%d steps)",
                self.label,
                uid,
                entry.item_code,
                len(steps),
            )
        elif op == 1:  # unequip
            owned[idx] = replace(entry, equipped=False)
            acct.replace_selected_char(replace(ch, owned_items=tuple(owned)))
            await self.server.save_async(acct)
            self.send(reply_pid, build_6070_myitem_chain([(1, 0, entry.item_code, 0)]))
            cur = acct.current_char()
            if cur is not None:
                self._push_shop_sync(cur)
            self._broadcast_avatar_refresh()
        elif op == 4:  # sell -> BP refund (cannot sell locked items or legacy special-effect IDs)
            if entry.locked:
                self.send(reply_pid, build_6070_myitem_chain([(4, -1, entry.item_code, 0)]))
                LOG.warning(
                    "[%s] rejected sale of locked item uid=%d code=%d",
                    self.label,
                    uid,
                    entry.item_code,
                )
                return
            if it is None or entry.item_code in SPECIAL_EFFECT_ITEMS:
                self.send(reply_pid, build_6070_myitem_chain([(4, -4, entry.item_code, 0)]))
                return
            owned.pop(idx)
            refund = it.sell_bp
            acct.replace_selected_char(
                replace(
                    ch,
                    bp=min(MAX_CURRENCY_I32, ch.bp + refund),
                    owned_items=tuple(owned),
                )
            )
            await self.server.save_async(acct)
            self.send(reply_pid, build_6070_myitem_chain([(4, 0, entry.item_code, 0)]))
            cur = acct.current_char()
            if cur is not None:
                self._push_shop_sync(cur)
                if self.stage != "room":
                    self.send(6096, build_6096(self._owned_shop_codes(cur)))
            self._broadcast_avatar_refresh()
            LOG.info(
                "[%s] M-11 sold uid=%d code=%d +%d BP",
                self.label,
                uid,
                entry.item_code,
                refund,
            )

    async def on_5060(self, p: bytes) -> None:
        """M-19: Room quick-inventory / quick-mode MyItemShop apply `5060{op, uid}` (8B) -> 5061.

        Sent by sub_74EDD0 (L412329..412341) instead of 6069 when the selected MyItemShop
        node has v49[24] != 0 (opened from Room button_quickinventory / sub_823C60). Room's
        5061 handler (sub_80F3E0 L495158) forwards the raw chain to MyItemShop event 10,
        identical to sub_741C20. Quick bag only equips/unequips (op 0/1); selling stays in
        the full MyItemShop via 6069{4}. Outfit changes re-broadcast Room 6017 op=1.
        """
        acct = self.account
        ch = acct.current_char() if acct else None
        if acct is None or ch is None or len(p) < 8:
            return
        op = struct.unpack_from("<i", p, 0)[0]
        if op not in (0, 1):
            LOG.warning("[%s] 5060 unsupported quick-bag op=%d rejected", self.label, op)
            self.send(5061, build_6070_myitem_chain([(op if op >= 0 else 1, -4, 0, 0)]))
            return
        if self.stage == "room":
            if self.room is None or self.room.playing or self.room.handshake is not None:
                self._send_system("Cannot change outfit during a match.")
                self.send(5061, build_6070_myitem_chain([(op, -4, 0, 0)]))
                return
        await self._myitem_mutate(op, p, ch, reply_pid=5061)

    async def on_6105(self, p: bytes) -> None:
        """Legacy `6105{kind, page}` query -> 6106; the original fifth radio uses ActionSlot `6880`."""
        kind, page = struct.unpack_from("<2i", p.ljust(8, b"\x00"), 0)
        if kind == 5:
            # Compatibility fallback only: the original SkillShop fifth tab routes to the
            # ActionSlot flow (6880+), not a 6105 kind=5 page. Keep unexpected/legacy requests
            # harmless; this list is not the paid `extra_slots` acquisition path.
            self.send(6106, build_6106(kind, 0, page, ()))
            return
        skills = self.server.catalog.skills_for_kind(kind if kind in (1, 2, 3) else 2)
        pg = max(0, page)
        chunk = skills[pg * SKILL_PAGE_SIZE : (pg + 1) * SKILL_PAGE_SIZE]
        self.send(6106, build_6106(kind, len(skills), page, chunk))

    async def on_6107(self, p: bytes) -> None:
        """SkillShop buy `6107{type, id, coin(0=BP,1=SP)}` -> 6108 `{rc, id, type}` + 6077."""
        acct = self.account
        ch = acct.current_char() if acct else None
        if acct is None or ch is None or len(p) < 12:
            return
        stype, sid, coin = struct.unpack_from("<3i", p, 0)
        sd = self.server.catalog.get_skill(stype, sid)
        learned = set(ch.learned_skills)
        rc = 0
        if sd is None or (stype, sid) in learned or len(learned) >= MAX_OWNED_SKILLS:
            rc = -5
        elif ch.level < sd.req_level:
            rc = -5
        elif sd.req_id >= 0 and (stype, sd.req_id) not in learned:
            self.send(6108, build_6108(-3, sid, stype, req_id=sd.req_id))
            return
        elif coin != sd.coin_opt:
            rc = -1 if coin == 1 else -2 if coin == 0 else -4
        elif coin == 1 and ch.sp < sd.price_sp:
            rc = -1
        elif coin == 0 and ch.bp < sd.price_bp:
            rc = -2
        if rc != 0:
            self.send(6108, build_6108(rc, sid, stype))
            return
        new_bp = ch.bp - (sd.price_bp if coin == 0 else 0)
        new_sp = ch.sp - (sd.price_sp if coin == 1 else 0)
        new_learned = tuple(ch.learned_skills) + ((stype, sid),)
        acct.replace_selected_char(replace(ch, bp=new_bp, sp=new_sp, learned_skills=new_learned))
        await self.server.save_async(acct)
        self.send(6108, build_6108(0, sid, stype))
        cur = acct.current_char()
        if cur is not None:
            self._push_shop_sync(cur)
        LOG.info(
            "[%s] M-11 learned skill type=%d id=%d (%s) for %d BP",
            self.label,
            stype,
            sid,
            sd.name,
            sd.price_bp,
        )

    async def on_6113(self, p: bytes) -> None:
        """MySkillShop learned list `6113{kind}` -> 6114."""
        ch = self.account.current_char() if self.account else None
        kind = struct.unpack_from("<i", p, 0)[0] if len(p) >= 4 else 0
        if ch is None:
            self.send(6114, build_6114(()))
            return
        learned = [
            (t, sid)
            for t, sid in ch.learned_skills
            if kind in (0, 12)
            or self.server.catalog.get_skill(t, sid) is None
            or self.server.catalog.skills[(t, sid)].kind == kind
        ]
        lvl_map = {
            (t, sid): (
                self.server.catalog.skills[(t, sid)].req_level
                if (t, sid) in self.server.catalog.skills
                else 1
            )
            for t, sid in learned
        }
        self.send(6114, build_6114(learned, level_lookup=lvl_map))

    def _equipped_pairs(self, ch: CharSummary) -> list[tuple[int, int]]:
        pairs = [(t, sid) for t, sid, _slot in ch.equipped_skills if t in (2, 3)]
        return sorted(dict.fromkeys(pairs), key=lambda x: (x[0], x[1]))

    async def on_6115(self, p: bytes) -> None:
        """MySkillShop equipped-slots query `6115{kind}` -> 6116 (compact dword_11B6820==0 branch)."""
        ch = self.account.current_char() if self.account else None
        if ch is None:
            self.send(6116, build_6116(MAX_SKILL_SLOTS, ()))
            return
        self.send(6116, build_6116(ch.slot_count, self._equipped_pairs(ch)))

    async def on_6117(self, p: bytes) -> None:
        """Equip learned skill `6117{type, id}` (8B) -> 6118{0,type,id} + re-push 6116."""
        acct = self.account
        ch = acct.current_char() if acct else None
        if acct is None or ch is None or len(p) < 8:
            return
        stype, sid = struct.unpack_from("<2i", p, 0)
        eq = list(ch.equipped_skills)
        if stype not in (2, 3) or (stype, sid) not in set(ch.learned_skills):
            self.send(6118, build_6118(-5, stype, sid))
            return
        if any(t == stype and i == sid for t, i, _ in eq):
            self.send(6118, build_6118(0, stype, sid))
            self.send(6116, build_6116(ch.slot_count, self._equipped_pairs(ch)))
            return
        same_type = [s for t, _i, s in eq if t == stype]
        used_slots = set(same_type)
        if len(same_type) >= ch.slot_count or len(eq) >= 24:
            self.send(6118, build_6118(-2, stype, sid))
            return
        free_slot = next(s for s in range(ch.slot_count) if s not in used_slots)
        eq.append((stype, sid, free_slot))
        acct.replace_selected_char(replace(ch, equipped_skills=tuple(eq)))
        await self.server.save_async(acct)
        cur = acct.current_char()
        assert cur is not None
        self.send(6118, build_6118(0, stype, sid))
        self.send(6116, build_6116(cur.slot_count, self._equipped_pairs(cur)))
        LOG.info(
            "[%s] M-11 equipped skill type=%d id=%d slot=%d",
            self.label,
            stype,
            sid,
            free_slot,
        )

    async def on_6119(self, p: bytes) -> None:
        """Unequip skill `6119{type, 0, id}` (12B) or all of kind `6119{kind, 1}` (8B) -> 6118 + 6116."""
        acct = self.account
        ch = acct.current_char() if acct else None
        if acct is None or ch is None or len(p) < 8:
            return
        v0, v1 = struct.unpack_from("<2i", p, 0)
        if v1 == 1:
            kept = tuple((t, i, s) for t, i, s in ch.equipped_skills if t != v0)
            acct.replace_selected_char(replace(ch, equipped_skills=kept))
            await self.server.save_async(acct)
            cur = acct.current_char()
            self.send(6118, build_6118(0, v0, -1))
            if cur is not None:
                self.send(6116, build_6116(cur.slot_count, self._equipped_pairs(cur)))
            return
        if len(p) < 12:
            return
        sid = struct.unpack_from("<i", p, 8)[0]
        kept = tuple((t, i, s) for t, i, s in ch.equipped_skills if not (t == v0 and i == sid))
        if len(kept) == len(ch.equipped_skills):
            self.send(6118, build_6118(-5, v0, sid))
            return
        acct.replace_selected_char(replace(ch, equipped_skills=kept))
        await self.server.save_async(acct)
        cur = acct.current_char()
        self.send(6118, build_6118(0, v0, sid))
        if cur is not None:
            self.send(6116, build_6116(cur.slot_count, self._equipped_pairs(cur)))

    # -- M-19: ActionSlot read-only empty-state replies ---------------------

    def _is_empty_action_slot_query(self, p: bytes, pid: int) -> bool:
        """Guard the RE-verified no-body ActionSlot queries against malformed payloads."""
        if p:
            LOG.warning(
                "[%s] malformed ActionSlot query pid=%d len=%d; ignored",
                self.label,
                pid,
                len(p),
            )
            return False
        return True

    async def on_6880(self, p: bytes) -> None:
        """ActionSlot shop catalogue query (0B) -> 6881{ i32 count=0 }.

        The client RE proves the 6881 row format, but the server has no verified ActionSlot
        offer/pricing table. Return a well-formed empty catalogue rather than fabricate stock.
        """
        if self._is_empty_action_slot_query(p, 6880):
            self.send(6881, struct.pack("<i", 0))

    async def on_6886(self, p: bytes) -> None:
        """MySkillShop owned-ActionSlot query (0B) -> 6887{ u16 count=0 }."""
        if self._is_empty_action_slot_query(p, 6886):
            self.send(6887, struct.pack("<H", 0))

    async def on_6888(self, p: bytes) -> None:
        """MySkillShop ActionSlot list query (0B) -> 6889{ u16 count=0 }."""
        if self._is_empty_action_slot_query(p, 6888):
            self.send(6889, struct.pack("<H", 0))

    async def on_6890(self, p: bytes) -> None:
        """MySkillShop ActionSlot list query (0B) -> 6891{ u16 count=0 }."""
        if self._is_empty_action_slot_query(p, 6890):
            self.send(6891, struct.pack("<H", 0))

    async def on_6897(self, p: bytes) -> None:
        """MySkillShop ActionSlot refresh (0B) -> 6898{ i16 status=0 }.

        The client then issues 6886/6888/6890; their empty replies keep an account with no
        modeled ActionSlot inventory in a valid empty state. This does not buy/equip actions.
        """
        if self._is_empty_action_slot_query(p, 6897):
            self.send(6898, struct.pack("<h", 0))

    async def on_20000(self, p: bytes) -> None:
        """Target client sends an empty keepalive about every 20 seconds; ACK only that shape."""
        # Static sender evidence is 0B. This is a local parser boundary, not an official contract.
        if p:
            LOG.debug(
                "[%s] malformed 20000 heartbeat length=%d (expected 0B); ignored",
                self.label,
                len(p),
            )
            return
        # Login layer handles 20001 (error.log check); other layers ignore it safely.
        self.send(20001, b"")
        LOG.debug("[%s] 20000 heartbeat -> 20001", self.label)

    async def on_20002(self, p: bytes) -> None:
        LOG.warning("[%s] 20002 client error.log/DirectX report (%dB)", self.label, len(p))

    async def on_32113(self, p: bytes) -> None:
        await self._dispatch_321xx(32113, p)

    async def on_32118(self, p: bytes) -> None:
        try:
            orig_pid, res, wsa_err = parse_32118(p)
            LOG.warning(
                "[%s] 32118 client send failure: orig_pid=%d res=%d wsa_err=%d",
                self.label,
                orig_pid,
                res,
                wsa_err,
            )
        except ValueError as exc:
            LOG.warning("[%s] malformed 32118: %s", self.label, exc)


def _parse_default_char_name(raw: str) -> str:
    problem = validate_char_name(raw)
    if problem is not None:
        raise argparse.ArgumentTypeError(problem)
    return raw


def _parse_room_map_id(raw: str) -> int:
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected an integer map ID, got {raw!r}") from exc
    try:
        validate_room_preview_map_id(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    return value


def _parse_room_maps(raw: str) -> tuple[int, ...]:
    parts = raw.split(",")
    if not parts or any(not part.strip() for part in parts):
        raise argparse.ArgumentTypeError("expected one or more comma-separated map IDs")
    try:
        values = tuple(int(part.strip(), 10) for part in parts)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"expected comma-separated integer map IDs, got {raw!r}"
        ) from exc
    try:
        return validate_room_maps(values)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _add_listener_arguments(ap: argparse.ArgumentParser) -> None:
    """Register listener and TCP admission options."""
    ap.add_argument("--host", default="0.0.0.0", help="bind address (default: 0.0.0.0)")
    ap.add_argument(
        "--port",
        type=int,
        default=10001,
        help="login/channel TCP port (default: 10001)",
    )
    ap.add_argument(
        "--advertise-ip",
        default="127.0.0.1",
        help="IP written into 6009/9185 redirects; set to LAN IP for a remote client",
    )
    ap.add_argument(
        "--game-port",
        type=int,
        default=None,
        help="optional separate lobby/game port (default: same as --port)",
    )
    ap.add_argument(
        "--max-tcp-connections",
        type=int,
        default=DEFAULT_MAX_TCP_CONNECTIONS,
        metavar="N",
        help=f"global active TCP connection cap across all listeners (default: {DEFAULT_MAX_TCP_CONNECTIONS}; "
        f"bounded to 1..{MAX_CONFIGURED_TCP_CONNECTIONS}; local policy, not official capacity)",
    )
    ap.add_argument(
        "--tcp-backlog",
        type=int,
        default=DEFAULT_TCP_BACKLOG,
        metavar="N",
        help=f"pending TCP accept backlog per listener (default: {DEFAULT_TCP_BACKLOG}; "
        f"bounded to 1..{MAX_TCP_BACKLOG}; OS may clamp)",
    )


def _add_character_room_arguments(ap: argparse.ArgumentParser) -> None:
    """Register login, character, channel, and room options."""
    ap.add_argument(
        "--no-strict-version",
        action="store_true",
        help="do not reject non-matching client version string with 1004(-11)",
    )
    ap.add_argument(
        "--reject-duplicate",
        action="store_true",
        help="return 1004(-2) instead of kicking an existing session for the same account",
    )
    ap.add_argument(
        "--no-lobby-avatar",
        action="store_true",
        help="send empty 6017(op=4) instead of spawning the player's 3D lobby avatar",
    )
    ap.add_argument(
        "--char-name",
        type=_parse_default_char_name,
        default=DEFAULT_CHAR_NAME,
        help=f"default first character name (must be valid and <= {MAX_CHAR_NAME_BYTES} CP950 bytes)",
    )
    ap.add_argument(
        "--no-auto-create-char",
        action="store_true",
        help="M-16: new accounts start with 0 characters and create via Win8/Win9 (8036/8043/8051/8716)",
    )
    ap.add_argument(
        "--default-char-type",
        type=int,
        choices=CHAR_TYPE_IDS,
        default=DEFAULT_CHAR_TYPE,
        metavar="1..5",
        help="H-03 private compatibility template for auto-created characters only",
    )
    ap.add_argument(
        "--default-char-position",
        type=int,
        choices=CHAR_POSITION_IDS,
        default=DEFAULT_CHAR_POSITION,
        metavar="0..2",
        help="H-03 private position template for auto-created characters only",
    )
    ap.add_argument(
        "--default-char-height",
        type=int,
        choices=range(MIN_CHAR_HEIGHT_CM, MAX_CHAR_HEIGHT_CM + 1),
        default=DEFAULT_CHAR_HEIGHT_CM,
        metavar="160..200",
        help="H-03 private height (cm) template for auto-created characters only",
    )
    ap.add_argument(
        "--max-characters",
        type=int,
        choices=range(1, MAX_CHARACTER_SLOTS + 1),
        default=MAX_CHARACTER_SLOTS,
        metavar="1..3",
        help=f"H-16: maximum characters an account may create (default: {MAX_CHARACTER_SLOTS}; "
        "cannot exceed the client's three character slots)",
    )
    ap.add_argument(
        "--initial-bp",
        type=int,
        default=DEFAULT_NEW_CHAR_BP,
        metavar="BP",
        help=f"H-11: starting BP for every newly created character (default: {DEFAULT_NEW_CHAR_BP})",
    )
    ap.add_argument(
        "--initial-sp",
        type=int,
        default=DEFAULT_NEW_CHAR_SP,
        metavar="SP",
        help=f"H-11: starting SP for every newly created character (default: {DEFAULT_NEW_CHAR_SP})",
    )
    ap.add_argument(
        "--channels-json",
        default="",
        metavar="PATH",
        help="H-02/H-20: load channel table from JSON list (1..10 channels, "
        "max_load>=1, 1<=min_level<=max_level<=MAX_CHAR_LEVEL)",
    )
    ap.add_argument(
        "--shop-policy-json",
        default="",
        metavar="PATH",
        help="H-30: strict private item/skill price and requirement overrides; "
        "unlisted entries keep explicitly unverified private defaults",
    )
    ap.add_argument(
        "--room-size",
        type=int,
        choices=(2, 4, 6),
        default=6,
        help="default max players for created rooms: 2=1v1, 4=2v2, 6=3v3 (default: 6)",
    )
    ap.add_argument(
        "--map-id",
        type=_parse_room_map_id,
        default=1,
        help="default room map_id for 8024/6041 (cannot encode the hidden-row sentinel 0xFFFF)",
    )
    ap.add_argument(
        "--room-maps",
        type=_parse_room_maps,
        default=DEFAULT_ROOM_MAPS,
        metavar="ID[,ID...]",
        help="H-27 private 6040 map cycle as comma-separated unique IDs (default: current private policy; "
        "each ID must fit the visible signed-i16 range 0..0x7FFF; not an official map whitelist)",
    )
    ap.add_argument(
        "--no-solo-start",
        action="store_true",
        help="require two non-empty balanced teams (team0 == team1 > 0) before 6022",
    )
    ap.add_argument(
        "--require-ready",
        action="store_true",
        help="also require all non-master players to send 15301 Ready before 6022 "
        "(only use after every client's effective m_Readybutton is runtime-confirmed nonzero; "
        ".opt contents alone do not count)",
    )
    ap.add_argument(
        "--gm-account",
        action="append",
        default=[],
        metavar="ACCOUNT",
        help="allow ACCOUNT to use 40001 GM commands (repeatable; default: none)",
    )
    ap.add_argument(
        "--allow-insecure-reauth",
        action="store_true",
        help="compatibility opt-in: allow non-loopback tokenless 1023 account fallback and 0B 6385 "
        "when pending redirects involve one distinct account; multi-account 6385 is always rejected",
    )


def _add_session_timer_arguments(ap: argparse.ArgumentParser) -> None:
    """Register session and match timer options."""
    ap.add_argument(
        "--redirect-ttl",
        type=float,
        default=60.0,
        metavar="SEC",
        help="armed redirect entry lifetime in seconds (default: 60.0)",
    )
    ap.add_argument(
        "--handshake-timeout",
        type=float,
        default=10.0,
        metavar="SEC",
        help=f"total deadline for plaintext 10->11->12 handshake (H-13; default: 10.0; "
        f"bounded to {MIN_SERVER_TIMEOUT_SEC}..{MAX_SERVER_TIMEOUT_SEC}s)",
    )
    ap.add_argument(
        "--idle-timeout",
        type=float,
        default=180.0,
        metavar="SEC",
        help=f"close TCP connection after SEC without any C->S frame header (H-13; default: 180.0; "
        f"bounded to {MIN_SERVER_TIMEOUT_SEC}..{MAX_SERVER_TIMEOUT_SEC}s)",
    )
    ap.add_argument(
        "--game-duration",
        type=float,
        default=0.0,
        metavar="SEC",
        help="auto-end started matches after SEC via 8107 back to Room (default: 0 = off)",
    )


def _add_p2p_arguments(ap: argparse.ArgumentParser) -> None:
    """Register P2P transport, ENet, and relay options."""
    ap.add_argument(
        "--no-p2p-handshake",
        action="store_true",
        help="skip Stage 4 32100..32115 and send 6025(0) immediately on 6022 "
        "(TCP-only smoke tests; real clients get no P2P Host)",
    )
    ap.add_argument(
        "--p2p-port",
        type=int,
        default=None,
        metavar="PORT",
        help="UDP port for ENet STUN/RTT probes in 32102 (default: --port + 1; -1 = off)",
    )
    ap.add_argument(
        "--p2p-advertise-ip",
        default="",
        help="IP advertised in 32102 for STUN probes (default: --advertise-ip)",
    )
    ap.add_argument(
        "--p2p-bw-kbps",
        type=int,
        default=DEFAULT_P2P_BW_KBPS,
        metavar="KBPS",
        help=f"32108 peer upload probe rate in kbps (default: {DEFAULT_P2P_BW_KBPS}; "
        f"clamped to 0..{MAX_P2P_BW_KBPS})",
    )
    ap.add_argument(
        "--p2p-net-type",
        type=int,
        choices=(NET_TYPE_ENET,),
        default=NET_TYPE_ENET,
        help="P2P network backend sent in 32100 @8 (H-18; only 2=ENet is implemented)",
    )
    ap.add_argument(
        "--p2p-enet-retransmit-interval",
        type=float,
        default=RETRANSMIT_INTERVAL,
        metavar="SEC",
        help=f"H-14: ENet reliable-command retransmit interval "
        f"(default: {RETRANSMIT_INTERVAL}; bounded to {MIN_RETRANSMIT_INTERVAL}..{MAX_RETRANSMIT_INTERVAL}s)",
    )
    ap.add_argument(
        "--p2p-enet-retransmit-max",
        type=int,
        default=RETRANSMIT_MAX,
        metavar="N",
        help=f"H-14: ENet retransmissions before dropping a command (default: {RETRANSMIT_MAX}; "
        f"bounded to 0..{MAX_RETRANSMIT_RETRIES})",
    )
    ap.add_argument(
        "--p2p-enet-peer-idle-timeout",
        type=float,
        default=PEER_IDLE_TIMEOUT,
        metavar="SEC",
        help=f"H-14: established ENet peer idle expiry "
        f"(default: {PEER_IDLE_TIMEOUT}; bounded to 0.1..{MAX_PEER_IDLE_TIMEOUT}s)",
    )
    ap.add_argument(
        "--p2p-enet-max-peers",
        type=int,
        default=MAX_PEERS,
        metavar="N",
        help=f"H-14: total ENet peer cap (default: {MAX_PEERS}; bounded to 1..{MAX_CONFIGURED_PEERS})",
    )
    ap.add_argument(
        "--p2p-enet-max-half-open-per-ip",
        type=int,
        default=MAX_UNESTABLISHED_PER_IP,
        metavar="N",
        help=f"H-14/F-39: half-open ENet cap per source IP "
        f"(default: {MAX_UNESTABLISHED_PER_IP}; never exceeds total peer cap)",
    )
    ap.add_argument(
        "--p2p-enet-half-open-idle-timeout",
        type=float,
        default=UNESTABLISHED_IDLE_TIMEOUT,
        metavar="SEC",
        help=f"H-14/F-39: half-open ENet peer idle expiry "
        f"(default: {UNESTABLISHED_IDLE_TIMEOUT}; bounded to 0.1..{MAX_UNESTABLISHED_IDLE_TIMEOUT}s)",
    )
    ap.add_argument(
        "--p2p-init-timeout",
        type=float,
        default=8.0,
        metavar="SEC",
        help=f"wait for all 32101 replies after 32100 (H-13; default: 8.0; bounded to "
        f"{MIN_SERVER_TIMEOUT_SEC}..{MAX_SERVER_TIMEOUT_SEC}s)",
    )
    ap.add_argument(
        "--p2p-stun-timeout",
        type=float,
        default=12.0,
        metavar="SEC",
        help=f"wait for all 32103 STUN reports after 32102 (H-13; default: 12.0; bounded to "
        f"{MIN_SERVER_TIMEOUT_SEC}..{MAX_SERVER_TIMEOUT_SEC}s)",
    )
    ap.add_argument(
        "--p2p-punch-timeout",
        type=float,
        default=10.0,
        metavar="SEC",
        help=f"wait for all 32107 punch reports after each 32106 round (H-13; default: 10.0; bounded to "
        f"{MIN_SERVER_TIMEOUT_SEC}..{MAX_SERVER_TIMEOUT_SEC}s)",
    )
    ap.add_argument(
        "--p2p-speed-timeout",
        type=float,
        default=5.0,
        metavar="SEC",
        help=f"wait for all 32109 upload reports after 32108 (H-13; default: 5.0; bounded to "
        f"{MIN_SERVER_TIMEOUT_SEC}..{MAX_SERVER_TIMEOUT_SEC}s)",
    )
    ap.add_argument(
        "--p2p-host-timeout",
        type=float,
        default=10.0,
        metavar="SEC",
        help=f"wait for elected Host 32113 after 32112 (H-13; default: 10.0; bounded to "
        f"{MIN_SERVER_TIMEOUT_SEC}..{MAX_SERVER_TIMEOUT_SEC}s)",
    )
    ap.add_argument(
        "--p2p-client-timeout",
        type=float,
        default=16.0,
        metavar="SEC",
        help=f"wait for all Client 32115 connect results after 32114 (H-13; default: 16.0; bounded to "
        f"{MIN_SERVER_TIMEOUT_SEC}..{MAX_SERVER_TIMEOUT_SEC}s)",
    )
    ap.add_argument(
        "--p2p-result-timeout",
        type=float,
        default=45.0,
        metavar="SEC",
        help=f"after Host finishes (7012/6200), force 8107 back to Room if any client "
        f"has not clicked button_goroom within SEC (default: 45; 0 = off; "
        f"bounded to 0..{MAX_SERVER_TIMEOUT_SEC}s)",
    )
    ap.add_argument(
        "--no-p2p-relay",
        action="store_true",
        help="disable transparent UDP relay fallback when direct 32106 punching fails "
        "in both directions between Host and a Client (symmetric NAT)",
    )
    ap.add_argument(
        "--p2p-relay-max-pairs",
        type=int,
        default=256,
        metavar="N",
        help=f"maximum concurrent transparent UDP relay pairs (2 sockets each; default: 256; "
        f"bounded to 1..{MAX_RELAY_PAIRS})",
    )
    ap.add_argument(
        "--p2p-relay-idle-timeout",
        type=float,
        default=180.0,
        metavar="SEC",
        help=f"close relay pairs with no forwarded traffic after SEC seconds "
        f"(default: 180; bounded to {MIN_RELAY_IDLE_TIMEOUT}..{MAX_RELAY_IDLE_TIMEOUT})",
    )


def _add_storage_auth_arguments(ap: argparse.ArgumentParser) -> None:
    """Register persistence, authentication, and KDF options."""
    ap.add_argument(
        "--db-path",
        default=os.path.join("server", "data", "fs_server.db"),
        metavar="PATH",
        help="SQLite database path for accounts/characters/BP/SP (M-14; default: "
        "server/data/fs_server.db; ':memory:' = ephemeral SQLite)",
    )
    ap.add_argument(
        "--no-db",
        action="store_true",
        help="disable SQLite persistence (in-memory only, reset on restart)",
    )
    ap.add_argument(
        "--auth-mode",
        choices=("register", "open", "strict"),
        default="register",
        help="register: first 1003 login binds password, later logins must match (default); "
        "open: ignore passwords (dev only); strict: reject unknown accounts "
        "(pre-create via python3 -m server.storage passwd --create)",
    )
    ap.add_argument(
        "--allow-remote-open-login",
        action="store_true",
        help="F-43: explicitly allow password-ignoring open-mode fresh logins from non-loopback peers",
    )
    ap.add_argument(
        "--auth-attempts-per-minute",
        type=int,
        default=DEFAULT_AUTH_ATTEMPTS_PER_MINUTE,
        metavar="N",
        help=f"fresh login/password-bind attempts per source IP per minute "
        f"(default: {DEFAULT_AUTH_ATTEMPTS_PER_MINUTE}; 0 disables; bounded to "
        f"0..{MAX_AUTH_ATTEMPTS_PER_MINUTE}; token re-auth is not charged)",
    )
    ap.add_argument(
        "--auth-attempt-burst",
        type=int,
        default=DEFAULT_AUTH_ATTEMPT_BURST,
        metavar="N",
        help=f"initial fresh-login burst per source IP (default: {DEFAULT_AUTH_ATTEMPT_BURST}; "
        f"bounded to 1..{MAX_AUTH_ATTEMPT_BURST})",
    )
    ap.add_argument(
        "--max-auth-kdf-concurrency",
        type=int,
        default=DEFAULT_AUTH_KDF_CONCURRENCY,
        metavar="N",
        help=f"maximum concurrent PBKDF2 verify/hash workers (default: {DEFAULT_AUTH_KDF_CONCURRENCY}; "
        f"bounded to 1..{MAX_AUTH_KDF_CONCURRENCY})",
    )
    ap.add_argument(
        "--pbkdf2-iters",
        type=int,
        default=DEFAULT_PBKDF2_ITERS,
        metavar="N",
        help=f"PBKDF2-HMAC-SHA256 iterations for new passwords (default: {DEFAULT_PBKDF2_ITERS}, "
        f"clamped to min {MIN_PBKDF2_ITERS}; max {MAX_PBKDF2_ITERS})",
    )
    ap.add_argument(
        "--save-interval",
        type=float,
        default=5.0,
        metavar="SEC",
        help="periodic flush interval for dirty accounts (default: 5.0; 0 = only "
        "flush on create/GM/disconnect/stop)",
    )


def _add_match_reporting_arguments(ap: argparse.ArgumentParser) -> None:
    """Register chat, payload, result-reporting, and diagnostic options."""
    ap.add_argument(
        "--chat-min-interval",
        type=float,
        default=0.35,
        metavar="SEC",
        help="minimum seconds between 5001 chat messages per connection (F-35; "
        "default: 0.35; 0 = disable rate-limit)",
    )
    ap.add_argument(
        "--max-c2s-payload",
        type=int,
        default=MAX_C2S_PAYLOAD,
        metavar="BYTES",
        help=f"local encrypted C->S payload guard before closing (F-22; default: {MAX_C2S_PAYLOAD}; "
        f"CLI floor: 1024; upper bound: {MAX_C2S_PAYLOAD_FIELD_VALUE} from the u16 "
        "length field only, not a stock-server/wire acceptance limit)",
    )
    ap.add_argument(
        "--stat-collect-timeout",
        type=float,
        default=2.0,
        metavar="SEC",
        help="M-17: grace seconds after match end to accept C->S 7072 before committing (default: 2.0)",
    )
    ap.add_argument(
        "--request-stat-report",
        action="store_true",
        help="M-17: push S->C 7071 before 8107 so the client Result screen sends C->S 7072",
    )
    ap.add_argument(
        "--max-match-play-sec",
        type=float,
        default=900.0,
        metavar="SEC",
        help="D-17: maximum creditable play seconds per match (default: 900)",
    )
    ap.add_argument(
        "--max-match-team-score",
        type=int,
        default=200,
        metavar="PTS",
        help="D-17: maximum creditable team score per match (default: 200)",
    )
    ap.add_argument(
        "--max-stat-per-min",
        type=float,
        default=8.0,
        metavar="RATE",
        help="D-17: per-player per-counter rate cap per minute (default: 8.0)",
    )
    ap.add_argument(
        "--client-version",
        default=CLIENT_VERSION.decode("ascii"),
        metavar="VER16",
        help="expected 16-byte client version string in 1003/1023/1031 (H-01; default: "
        f"{CLIENT_VERSION.decode('ascii')})",
    )
    ap.add_argument("-v", "--verbose", action="store_true", help="debug-level packet logging")


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="FreeStyle TW 2013-04-16 minimal TCP bring-up server")
    _add_listener_arguments(ap)
    _add_character_room_arguments(ap)
    _add_session_timer_arguments(ap)
    _add_p2p_arguments(ap)
    _add_storage_auth_arguments(ap)
    _add_match_reporting_arguments(ap)
    return ap


async def _amain(cfg: ServerConfig) -> None:
    srv = FreeStyleServer(cfg)
    await srv.start()
    LOG.info(
        "ready. Launch client with: FreeStyleU_DEVM.exe %s:%d",
        cfg.advertise_ip,
        cfg.port,
    )
    try:
        await srv.serve_forever()
    finally:
        await srv.stop()


def _build_server_config_from_args(
    args: argparse.Namespace,
    *,
    raw_ver: bytes,
    pw_iterations: int,
    max_tcp_connections: int,
    tcp_backlog: int,
    auth_attempts_per_minute: int,
    auth_attempt_burst: int,
    max_auth_kdf_concurrency: int,
    max_c2s_payload: int,
) -> ServerConfig:
    """Map parsed CLI values to one runtime config in an auditable place."""
    enet_max_peers = max(1, min(MAX_CONFIGURED_PEERS, args.p2p_enet_max_peers))
    enet_half_open_per_ip = max(1, min(enet_max_peers, args.p2p_enet_max_half_open_per_ip))
    return ServerConfig(
        host=args.host,
        port=args.port,
        advertise_ip=args.advertise_ip,
        game_port=args.game_port,
        max_tcp_connections=max_tcp_connections,
        tcp_backlog=tcp_backlog,
        strict_version=not args.no_strict_version,
        reject_duplicate=args.reject_duplicate,
        spawn_lobby_avatar=not args.no_lobby_avatar,
        default_char_name=args.char_name,
        auto_create_char=not args.no_auto_create_char,
        default_char_type=args.default_char_type,
        default_char_position=args.default_char_position,
        default_char_height=args.default_char_height,
        max_characters_per_account=args.max_characters,
        initial_bp=max(0, args.initial_bp),
        initial_sp=max(0, args.initial_sp),
        channels_json=args.channels_json,
        shop_policy_json=args.shop_policy_json,
        stat_collect_timeout=max(0.0, min(3.0, args.stat_collect_timeout)),
        request_stat_report=bool(args.request_stat_report),
        max_match_play_sec=max(60.0, args.max_match_play_sec),
        max_match_team_score=max(10, args.max_match_team_score),
        max_stat_per_min=max(1.0, args.max_stat_per_min),
        room_max_players=args.room_size,
        default_map=args.map_id,
        room_maps=args.room_maps,
        allow_solo_start=not args.no_solo_start,
        require_ready=args.require_ready,
        redirect_ttl=args.redirect_ttl,
        handshake_timeout=_normalize_cli_timeout(args.handshake_timeout, "--handshake-timeout"),
        idle_timeout=_normalize_cli_timeout(args.idle_timeout, "--idle-timeout"),
        game_duration=max(0.0, args.game_duration),
        p2p_handshake=not args.no_p2p_handshake,
        p2p_port=args.p2p_port,
        p2p_advertise_ip=args.p2p_advertise_ip,
        p2p_net_type=args.p2p_net_type,
        p2p_bw_kbps=max(0, min(MAX_P2P_BW_KBPS, args.p2p_bw_kbps)),
        p2p_enet_retransmit_interval=max(
            MIN_RETRANSMIT_INTERVAL,
            min(MAX_RETRANSMIT_INTERVAL, args.p2p_enet_retransmit_interval),
        ),
        p2p_enet_retransmit_max=max(0, min(MAX_RETRANSMIT_RETRIES, args.p2p_enet_retransmit_max)),
        p2p_enet_peer_idle_timeout=max(
            0.1, min(MAX_PEER_IDLE_TIMEOUT, args.p2p_enet_peer_idle_timeout)
        ),
        p2p_enet_max_peers=enet_max_peers,
        p2p_enet_max_unestablished_per_ip=enet_half_open_per_ip,
        p2p_enet_unestablished_idle_timeout=max(
            0.1,
            min(MAX_UNESTABLISHED_IDLE_TIMEOUT, args.p2p_enet_half_open_idle_timeout),
        ),
        p2p_init_timeout=_normalize_cli_timeout(args.p2p_init_timeout, "--p2p-init-timeout"),
        p2p_stun_timeout=_normalize_cli_timeout(args.p2p_stun_timeout, "--p2p-stun-timeout"),
        p2p_punch_timeout=_normalize_cli_timeout(args.p2p_punch_timeout, "--p2p-punch-timeout"),
        p2p_speed_timeout=_normalize_cli_timeout(args.p2p_speed_timeout, "--p2p-speed-timeout"),
        p2p_host_timeout=_normalize_cli_timeout(args.p2p_host_timeout, "--p2p-host-timeout"),
        p2p_client_timeout=_normalize_cli_timeout(args.p2p_client_timeout, "--p2p-client-timeout"),
        p2p_result_timeout=_normalize_cli_timeout(
            args.p2p_result_timeout,
            "--p2p-result-timeout",
            allow_zero=True,
        ),
        p2p_relay=not args.no_p2p_relay,
        p2p_relay_max_pairs=args.p2p_relay_max_pairs,
        p2p_relay_idle_timeout=args.p2p_relay_idle_timeout,
        db_path="" if args.no_db else args.db_path,
        auth_mode=args.auth_mode,
        allow_remote_open_login=args.allow_remote_open_login,
        pw_iterations=pw_iterations,
        auth_attempts_per_minute=auth_attempts_per_minute,
        auth_attempt_burst=auth_attempt_burst,
        max_auth_kdf_concurrency=max_auth_kdf_concurrency,
        save_interval=max(0.0, args.save_interval),
        chat_min_interval=max(0.0, args.chat_min_interval),
        max_c2s_payload=max_c2s_payload,
        client_version=raw_ver,
        gm_accounts=frozenset(args.gm_account),
        allow_insecure_reauth=args.allow_insecure_reauth,
    )


def main(argv: Optional[list[str]] = None) -> None:
    args = build_arg_parser().parse_args(argv)
    try:
        pw_iterations = normalize_pbkdf2_iterations(args.pbkdf2_iters)
    except ValueError as exc:
        raise SystemExit(f"--pbkdf2-iters: {exc}") from exc
    try:
        max_tcp_connections, tcp_backlog = validate_tcp_resource_settings(
            args.max_tcp_connections,
            args.tcp_backlog,
        )
    except ValueError as exc:
        raise SystemExit(f"--max-tcp-connections/--tcp-backlog: {exc}") from exc
    try:
        auth_attempts_per_minute, auth_attempt_burst, max_auth_kdf_concurrency = (
            validate_auth_resource_settings(
                args.auth_attempts_per_minute,
                args.auth_attempt_burst,
                args.max_auth_kdf_concurrency,
            )
        )
    except ValueError as exc:
        raise SystemExit(f"--auth-attempts/--max-auth-kdf-concurrency: {exc}") from exc
    try:
        max_c2s_payload = normalize_cli_max_c2s_payload(args.max_c2s_payload)
    except ValueError as exc:
        raise SystemExit(f"--max-c2s-payload: {exc}") from exc
    try:
        raw_ver = (
            bytes.fromhex(args.client_version[2:])
            if args.client_version.startswith("0x")
            else (args.client_version.encode("ascii"))
        )
    except ValueError:
        raise SystemExit("--client-version must be 16 ASCII bytes or 0x-prefixed 32 hex digits")
    if len(raw_ver) != 16:
        raise SystemExit(f"--client-version must be exactly 16 bytes (got {len(raw_ver)})")
    resolved_p2p_port = (
        args.p2p_port if args.p2p_port is not None else (0 if args.port == 0 else args.port + 1)
    )
    if not -1 <= resolved_p2p_port <= 0xFFFF:
        raise SystemExit(f"resolved P2P UDP port must be -1 or 0..65535 (got {resolved_p2p_port})")
    if resolved_p2p_port == -1 and not args.no_p2p_handshake:
        raise SystemExit("--p2p-port -1 requires --no-p2p-handshake")
    if resolved_p2p_port >= 0 or not args.no_p2p_relay:
        try:
            effective_p2p_ip = validate_p2p_advertise_ip(args.p2p_advertise_ip or args.advertise_ip)
        except ValueError as exc:
            raise SystemExit(f"--p2p-advertise-ip/--advertise-ip: {exc}") from exc
        if args.p2p_advertise_ip:
            args.p2p_advertise_ip = effective_p2p_ip
    try:
        args.p2p_relay_max_pairs, args.p2p_relay_idle_timeout, _ = validate_relay_settings(
            args.p2p_relay_max_pairs, args.p2p_relay_idle_timeout
        )
    except ValueError as exc:
        raise SystemExit(f"--p2p-relay: {exc}") from exc
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
    cfg = _build_server_config_from_args(
        args,
        raw_ver=raw_ver,
        pw_iterations=pw_iterations,
        max_tcp_connections=max_tcp_connections,
        tcp_backlog=tcp_backlog,
        auth_attempts_per_minute=auth_attempts_per_minute,
        auth_attempt_burst=auth_attempt_burst,
        max_auth_kdf_concurrency=max_auth_kdf_concurrency,
        max_c2s_payload=max_c2s_payload,
    )
    if cfg.channels_json:
        try:
            load_channels_json(cfg.channels_json)  # fail fast with a clean CLI error (H-20)
        except ValueError as exc:
            raise SystemExit(f"--channels-json: {exc}")
    if cfg.shop_policy_json:
        try:
            load_catalog_with_policy(cfg.shop_policy_json)  # fail before opening listeners or DB
        except ValueError as exc:
            raise SystemExit(f"--shop-policy-json: {exc}")
    try:
        asyncio.run(_amain(cfg))
    except KeyboardInterrupt:
        LOG.info("shutting down")


if __name__ == "__main__":
    main()
