"""M-14: SQLite persistence + PBKDF2-HMAC-SHA256 password hashing for FreeStyleServer.

Client login error codes (RE-verified in sub_72AF20, 0x0072AF20 L396534..396579, strings
from text_data/text.txt):
  * -2  -> T_MSG_NET_003 "重覆登入，請結束遊戲後重新登入。" (duplicate login)
  * -3  -> T_MSG_NET_008 "因錯誤的認證資訊而登入失敗，請重新登入。" (bad password / auth)
  * -11 -> T_MSG_NET_005 "版本不符合，登入失敗。" (version mismatch)
  * -50 -> 128B custom CP950 message @4 (used for account suspension notices)

Session tokens (1004 @4, 20 chars) are ALWAYS regenerated on fresh login and never persisted;
ticket37 is stored per account. All character writes for one account run in a single SQLite
transaction (WAL journal, foreign_keys ON). Account/char ID counters live in `meta` so UIDs
and char_ids stay globally unique across restarts (fixes H-03 char_id=1 per account).

Management CLI never accepts passwords or custom ban reasons as arguments (which could leak
through shell history/process listings). `passwd` uses hidden getpass prompts by default;
`--password-stdin` and `--reason-stdin` read one line from non-terminal stdin for secret-managed
automation. Ban reasons default to the shared generic message:
  python3 -m server.storage --db server/data/fs_server.db audit-passwords
  python3 -m server.storage --db server/data/fs_server.db list
  python3 -m server.storage --db server/data/fs_server.db passwd <account> [--create]
  secret-manager-command | python3 -m server.storage --db server/data/fs_server.db passwd <account> --password-stdin
  reason-source-command | python3 -m server.storage --db server/data/fs_server.db ban <account> --reason-stdin
  python3 -m server.storage --db server/data/fs_server.db unban <account>
  python3 -m server.storage --db server/data/fs_server.db gm <account> [--revoke]
  python3 -m server.storage --db server/data/fs_server.db seed-character <account> <name>
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import stat
import sys
import threading
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterator, Optional

from server.catalog import MAX_OWNED_ITEMS, MAX_SKILL_SLOTS, Catalog, load_catalog
from server.protocol import (
    CHAR_POSITION_IDS,
    CHAR_TYPE_IDS,
    CLI_CREATE_CHAR_TEMPLATE,
    DEFAULT_BAN_REASON,
    DEFAULT_GENERIC_CHAR_NAME,
    DEFAULT_NEW_CHAR_BP,
    DEFAULT_NEW_CHAR_SP,
    ENCODING,
    MAX_CHAR_HEIGHT_CM,
    MAX_CHAR_LEVEL,
    MAX_CHARACTER_SLOTS,
    MAX_CURRENCY_I32,
    MAX_OWNED_SKILLS,
    MIN_CHAR_HEIGHT_CM,
    SPECIAL_EFFECT_ITEMS,
    CharSummary,
    OwnedItem,
    filter_known_items,
    iter_unique_char_name_suffixes,
    normalize_currency_i32,
    truncate_cp950_text,
    validate_account_name,
    validate_char_name,
    validate_currency_i32,
)

if TYPE_CHECKING:
    from server.fs_server import AccountSession

LOG = logging.getLogger("fs_storage")

SCHEMA_VERSION = 3
DB_TIMEOUT_SEC = 10.0
DB_BUSY_TIMEOUT_MS = int(DB_TIMEOUT_SEC * 1000)
INITIAL_ACCOUNT_UID = 1001  # H-23: single account-uid floor for meta seed, reserve_uid & server RAM
INITIAL_ITEM_UID = 100_000
DEFAULT_CHARACTER_SEED_PATH = Path(__file__).resolve().parent / "examples" / "starter_guard.json"
DEFAULT_PBKDF2_ITERS = 120_000
MIN_PBKDF2_ITERS = 1_000
MAX_PBKDF2_ITERS = 1_000_000  # Local CPU/resource ceiling; not a client wire constraint.
PBKDF2_SALT_BYTES = 16
PBKDF2_HASH_BYTES = 32
MAX_PASSWORD_BYTES = 32  # C->S 1003 @85 char[33] password (mgr+1457, sub_7117B0 L386118)
DB_FILE_MODE = 0o600  # POSIX: account hashes/tickets and SQLite sidecars are owner-only


@contextmanager
def _immediate_transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Give multi-statement writes a real transaction despite isolation_level=None."""
    if conn.in_transaction:
        raise RuntimeError("nested AccountStore transactions are not supported")
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _sqlite_casefold_name(value: object) -> str:
    """SQLite trigger helper; exactly mirrors Python's Unicode str.casefold() policy."""
    if not isinstance(value, str):
        raise ValueError("identity name must be TEXT")
    return value.casefold()


class AccountIdentityConflictError(ValueError):
    """A create-only write found an account with the same Unicode casefold key."""


class StoredCharacterDataError(RuntimeError):
    """Persisted character data is malformed; refuse a lossy load/save cycle."""


def _stored_currency_i32(value: object, label: str) -> int:
    """Normalize legacy negative values, but fail closed on non-i32 stored BP/SP."""
    try:
        # Preserve the existing int() compatibility for legacy SQLite numeric affinity values.
        return normalize_currency_i32(int(value), name=label)
    except (TypeError, ValueError, OverflowError) as exc:
        raise StoredCharacterDataError(
            f"{label} is outside signed-i32 balance range 0..{MAX_CURRENCY_I32}; refusing lossy load"
        ) from exc


def _casefold_identity_rows(
    conn: sqlite3.Connection, table: str
) -> tuple[dict[str, str], list[tuple[int, str, str]]]:
    """Read identity names, reject Unicode casefold collisions, return key/name/rowid data."""
    if table not in {"accounts", "characters"}:
        raise ValueError(f"unsupported identity table {table!r}")
    result: dict[str, str] = {}
    rows: list[tuple[int, str, str]] = []
    collisions: dict[str, list[str]] = {}
    for row in conn.execute(f"SELECT rowid, name FROM {table} ORDER BY rowid"):
        rowid, raw_name = int(row[0]), row[1]
        if not isinstance(raw_name, str):
            raise RuntimeError(f"cannot enforce casefold uniqueness: {table}.name is not TEXT")
        key = raw_name.casefold()
        if key in result:
            collisions.setdefault(key, [result[key]]).append(raw_name)
        else:
            result[key] = raw_name
        rows.append((rowid, raw_name, key))
    if collisions:
        details = "; ".join(f"{key!r}: {names!r}" for key, names in list(collisions.items())[:5])
        raise RuntimeError(
            f"cannot enforce Unicode casefold uniqueness for {table}.name; colliding names: {details}"
        )
    return result, rows


def _secure_sqlite_file(path: Path, *, create: bool = False) -> None:
    """Restrict a regular SQLite file to its owner on POSIX; reject symlink sidecars."""
    if os.name != "posix":
        return
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if create:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | nofollow, DB_FILE_MODE)
        except FileExistsError:
            if not stat.S_ISREG(path.lstat().st_mode):
                raise RuntimeError(f"refusing non-regular SQLite file: {path}")
            fd = os.open(path, os.O_RDONLY | nofollow | nonblock)
    else:
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                raise RuntimeError(f"refusing non-regular SQLite file: {path}")
            fd = os.open(path, os.O_RDONLY | nofollow | nonblock)
        except FileNotFoundError:
            return
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError(f"refusing non-regular SQLite file: {path}")
        os.fchmod(fd, DB_FILE_MODE)
    finally:
        os.close(fd)


def _secure_sqlite_files(path: Path, *, create_main: bool = False) -> None:
    _secure_sqlite_file(path, create=create_main)
    _secure_sqlite_file(Path(f"{path}-wal"))
    _secure_sqlite_file(Path(f"{path}-shm"))


_CHAR_V2_COLUMNS: dict[str, str] = {
    "bp": "INTEGER NOT NULL DEFAULT -1",
    "sp": "INTEGER NOT NULL DEFAULT -1",
    "exp": "INTEGER NOT NULL DEFAULT 0",
    "wins": "INTEGER NOT NULL DEFAULT 0",
    "losses": "INTEGER NOT NULL DEFAULT 0",
    "season_wins": "INTEGER NOT NULL DEFAULT 0",
    "season_losses": "INTEGER NOT NULL DEFAULT 0",
    "season": "INTEGER NOT NULL DEFAULT 1",
    "season_points": "INTEGER NOT NULL DEFAULT 0",
    "play_time_sec": "INTEGER NOT NULL DEFAULT 0",
    "skin": "INTEGER NOT NULL DEFAULT 0",
    "extra_slots": "INTEGER NOT NULL DEFAULT 0",
    "owned_items_json": "TEXT NOT NULL DEFAULT '[]'",
    "learned_skills_json": "TEXT NOT NULL DEFAULT '[]'",
    "equipped_skills_json": "TEXT NOT NULL DEFAULT '[]'",
    "stat_totals_json": "TEXT NOT NULL DEFAULT '[]'",
    "stats22_json": "TEXT NOT NULL DEFAULT '[]'",
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
    name           TEXT PRIMARY KEY COLLATE NOCASE,
    name_key       TEXT NOT NULL DEFAULT '',
    uid            INTEGER NOT NULL UNIQUE,
    ticket         TEXT NOT NULL DEFAULT '',
    pw_salt        BLOB NOT NULL DEFAULT X'',
    pw_hash        BLOB NOT NULL DEFAULT X'',
    pw_iters       INTEGER NOT NULL DEFAULT 0,
    selected_char  INTEGER NOT NULL DEFAULT 0,
    points         INTEGER NOT NULL DEFAULT 5000,
    cash           INTEGER NOT NULL DEFAULT 0,
    trophies       INTEGER NOT NULL DEFAULT 0,
    champion_count INTEGER NOT NULL DEFAULT 0,
    is_gm          INTEGER NOT NULL DEFAULT 0,
    banned         INTEGER NOT NULL DEFAULT 0,
    ban_reason     TEXT NOT NULL DEFAULT '',
    created_at     REAL NOT NULL,
    last_login     REAL NOT NULL DEFAULT 0,
    extra_json     TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS characters (
    char_id    INTEGER PRIMARY KEY,
    account    TEXT NOT NULL COLLATE NOCASE REFERENCES accounts(name) ON DELETE CASCADE,
    slot       INTEGER NOT NULL,
    name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name_key   TEXT NOT NULL DEFAULT '',
    level      INTEGER NOT NULL DEFAULT 1,
    char_type  INTEGER NOT NULL DEFAULT 1,
    face       INTEGER NOT NULL DEFAULT 0,
    height     INTEGER NOT NULL DEFAULT 180,
    position   INTEGER NOT NULL DEFAULT 0,
    items_json TEXT NOT NULL DEFAULT '[]',
    bp                INTEGER NOT NULL DEFAULT -1,
    sp                INTEGER NOT NULL DEFAULT -1,
    exp               INTEGER NOT NULL DEFAULT 0,
    wins              INTEGER NOT NULL DEFAULT 0,
    losses            INTEGER NOT NULL DEFAULT 0,
    season_wins       INTEGER NOT NULL DEFAULT 0,
    season_losses     INTEGER NOT NULL DEFAULT 0,
    season            INTEGER NOT NULL DEFAULT 1,
    season_points     INTEGER NOT NULL DEFAULT 0,
    play_time_sec     INTEGER NOT NULL DEFAULT 0,
    skin              INTEGER NOT NULL DEFAULT 0,
    extra_slots       INTEGER NOT NULL DEFAULT 0,
    owned_items_json  TEXT NOT NULL DEFAULT '[]',
    learned_skills_json  TEXT NOT NULL DEFAULT '[]',
    equipped_skills_json TEXT NOT NULL DEFAULT '[]',
    stat_totals_json  TEXT NOT NULL DEFAULT '[]',
    stats22_json      TEXT NOT NULL DEFAULT '[]',
    extra_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(account, slot)
);
CREATE INDEX IF NOT EXISTS idx_characters_account ON characters(account, slot);
"""


def normalize_pbkdf2_iterations(iterations: int) -> int:
    """Clamp low requests and reject unbounded work before account creation or login."""
    if not isinstance(iterations, int) or isinstance(iterations, bool):
        raise ValueError("PBKDF2 iterations must be an integer")
    if iterations > MAX_PBKDF2_ITERS:
        raise ValueError(f"PBKDF2 iterations exceed the local maximum {MAX_PBKDF2_ITERS}")
    return max(MIN_PBKDF2_ITERS, iterations)


def password_bytes(password: str) -> bytes:
    """Encode password as CP950 (matching the client's NUL-terminated char[33] @85), max 32B."""
    if not isinstance(password, str):
        raise ValueError("password must be text")
    if "\x00" in password:
        raise ValueError("password must not contain NUL")
    try:
        raw = password.encode(ENCODING, errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("password is not representable in CP950") from exc
    if len(raw) > MAX_PASSWORD_BYTES:
        raise ValueError(f"password exceeds {MAX_PASSWORD_BYTES} CP950 bytes")
    return raw


def hash_password(
    password: str,
    *,
    salt: Optional[bytes] = None,
    iterations: int = DEFAULT_PBKDF2_ITERS,
) -> tuple[bytes, bytes, int]:
    iters = normalize_pbkdf2_iterations(iterations)
    raw = password_bytes(password)
    if not raw:
        raise ValueError("password must not be empty")
    if salt is None:
        salt = secrets.token_bytes(PBKDF2_SALT_BYTES)
    elif not isinstance(salt, bytes) or len(salt) != PBKDF2_SALT_BYTES:
        raise ValueError(f"salt must be exactly {PBKDF2_SALT_BYTES} bytes")
    digest = hashlib.pbkdf2_hmac("sha256", raw, salt, iters, dklen=PBKDF2_HASH_BYTES)
    return salt, digest, iters


def verify_password(password: str, salt: bytes, expected: bytes, iterations: int) -> bool:
    if (
        not isinstance(salt, bytes)
        or len(salt) != PBKDF2_SALT_BYTES
        or not isinstance(expected, bytes)
        or len(expected) != PBKDF2_HASH_BYTES
        or not isinstance(iterations, int)
        or isinstance(iterations, bool)
        or not MIN_PBKDF2_ITERS <= iterations <= MAX_PBKDF2_ITERS
    ):
        return False
    try:
        # H-10: share password_bytes() strict >32B rejection with hash_password (never
        # silently truncate to 32B during verification).
        raw = password_bytes(password)
    except (TypeError, ValueError, UnicodeError):
        return False
    try:
        digest = hashlib.pbkdf2_hmac("sha256", raw, salt, iterations, dklen=PBKDF2_HASH_BYTES)
    except (TypeError, ValueError, OverflowError):
        return False
    return hmac.compare_digest(digest, expected)


@dataclass(frozen=True)
class PasswordHashAudit:
    """Aggregate-only preflight report; never stores account names or credential bytes."""

    accounts: int
    unbound_accounts: int
    hashed_accounts: int
    compatible_hashes: int
    incompatible_hashes: int
    low_iterations: int
    high_iterations: int
    unparseable_iterations: int
    invalid_salts: int
    invalid_digests: int
    iterations_histogram: tuple[tuple[str, int], ...]


@dataclass(frozen=True)
class CharacterSeedProfile:
    """Catalog-checked, account-independent character template (not an official save record)."""

    char_type: int
    position: int
    level: int
    height: int
    face: int
    skin: int
    bp: int
    sp: int
    items: tuple[int, ...]
    learned_skills: tuple[tuple[int, int], ...]
    equipped_skills: tuple[tuple[int, int, int], ...]


def _seed_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate JSON keys in seed profiles rather than silently taking the last value."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _seed_int(value: object, label: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{label} must be an integer in {minimum}..{maximum}")
    return value


def _seed_object(
    value: object, *, label: str, required: frozenset[str], allowed: frozenset[str]
) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    unknown = value.keys() - allowed
    missing = required - value.keys()
    if unknown:
        raise ValueError(f"{label} has unknown fields: {', '.join(sorted(unknown))}")
    if missing:
        raise ValueError(f"{label} is missing fields: {', '.join(sorted(missing))}")
    return value


def load_character_seed(
    path: str | os.PathLike[str] = DEFAULT_CHARACTER_SEED_PATH,
) -> CharacterSeedProfile:
    """Load a strict starter profile and cross-check every item/skill against local client data.

    This proves catalog identifiers, local character-type compatibility, level/prerequisite
    consistency, and the server's persisted/wire slot bounds. It does not prove official
    ownership, official purchase history, or stock-server policy.
    """
    profile_path = Path(path).expanduser()
    try:
        raw = json.loads(
            profile_path.read_text(encoding="utf-8"),
            object_pairs_hook=_seed_json_object,
        )
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError(
            f"cannot read character seed profile {str(profile_path)!r}: {exc}"
        ) from exc

    root = _seed_object(
        raw,
        label="profile",
        required=frozenset({"version", "provenance", "character"}),
        allowed=frozenset({"version", "provenance", "character"}),
    )
    if type(root["version"]) is not int or root["version"] != 1:
        raise ValueError("profile.version must be integer 1")
    if (
        not isinstance(root["provenance"], str)
        or not root["provenance"].strip()
        or "\x00" in root["provenance"]
    ):
        raise ValueError("profile.provenance must be non-empty text without NUL")
    data = _seed_object(
        root["character"],
        label="profile.character",
        required=frozenset(
            {
                "char_type",
                "position",
                "level",
                "height",
                "face",
                "skin",
                "bp",
                "sp",
                "items",
                "learned_skills",
                "equipped_skills",
            }
        ),
        allowed=frozenset(
            {
                "char_type",
                "position",
                "level",
                "height",
                "face",
                "skin",
                "bp",
                "sp",
                "items",
                "learned_skills",
                "equipped_skills",
            }
        ),
    )
    char_type = _seed_int(data["char_type"], "character.char_type", 1, 5)
    if char_type not in CHAR_TYPE_IDS:
        raise ValueError("character.char_type is not supported by this client")
    position = _seed_int(data["position"], "character.position", 0, 2)
    if position not in CHAR_POSITION_IDS:
        raise ValueError("character.position is not supported by this server")
    level = _seed_int(data["level"], "character.level", 1, MAX_CHAR_LEVEL)
    height = _seed_int(data["height"], "character.height", MIN_CHAR_HEIGHT_CM, MAX_CHAR_HEIGHT_CM)
    # This seed format intentionally admits only the all-types asset-verified base face.
    face = _seed_int(data["face"], "character.face", 0, 0)
    # The sample is a neutral base profile; unsupported skin/effect semantics are not invented.
    skin = _seed_int(data["skin"], "character.skin", 0, 0)
    bp = _seed_int(data["bp"], "character.bp", 0, MAX_CURRENCY_I32)
    sp = _seed_int(data["sp"], "character.sp", 0, MAX_CURRENCY_I32)

    cat = load_catalog()
    raw_items = data["items"]
    if not isinstance(raw_items, list) or not 1 <= len(raw_items) <= MAX_OWNED_ITEMS:
        raise ValueError(f"character.items must be an array with 1..{MAX_OWNED_ITEMS} entries")
    items: list[int] = []
    occupied_channels: set[int] = set()
    for index, raw_code in enumerate(raw_items):
        code = _seed_int(raw_code, f"character.items[{index}]", 1, MAX_CURRENCY_I32)
        if code in items:
            raise ValueError(f"character.items contains duplicate item code {code}")
        item = cat.items.get(code)
        if item is None:
            raise ValueError(
                f"character.items[{index}] code={code} is not in the asset-verified catalog"
            )
        if char_type not in item.valid_types:
            raise ValueError(
                f"character.items[{index}] code={code} is incompatible with char_type={char_type}"
            )
        if item.channel in occupied_channels:
            raise ValueError(f"character.items has more than one item in channel={item.channel}")
        occupied_channels.add(item.channel)
        items.append(code)

    raw_learned = data["learned_skills"]
    if not isinstance(raw_learned, list) or len(raw_learned) > MAX_OWNED_SKILLS:
        raise ValueError(
            f"character.learned_skills must be an array of at most {MAX_OWNED_SKILLS} entries"
        )
    learned: list[tuple[int, int]] = []
    learned_set: set[tuple[int, int]] = set()
    for index, row in enumerate(raw_learned):
        if not isinstance(row, list) or len(row) != 2:
            raise ValueError(f"character.learned_skills[{index}] must be [type, id]")
        skill_type = _seed_int(row[0], f"character.learned_skills[{index}][0]", 1, 3)
        skill_id = _seed_int(row[1], f"character.learned_skills[{index}][1]", 0, MAX_CURRENCY_I32)
        key = (skill_type, skill_id)
        skill = cat.get_skill(*key)
        if skill is None:
            raise ValueError(
                f"character.learned_skills[{index}] {key} is not in the local skill catalog"
            )
        if key in learned_set:
            raise ValueError(f"character.learned_skills contains duplicate skill {key}")
        if level < skill.req_level:
            raise ValueError(
                f"character.learned_skills[{index}] {key} requires level {skill.req_level}"
            )
        learned.append(key)
        learned_set.add(key)
    for key in learned:
        skill = cat.get_skill(*key)
        assert skill is not None
        if skill.req_id >= 0 and (key[0], skill.req_id) not in learned_set:
            raise ValueError(
                f"character.learned_skills {key} lacks prerequisite {(key[0], skill.req_id)}"
            )

    raw_equipped = data["equipped_skills"]
    if not isinstance(raw_equipped, list) or len(raw_equipped) > 2 * MAX_SKILL_SLOTS:
        raise ValueError(
            f"character.equipped_skills must contain at most {2 * MAX_SKILL_SLOTS} entries"
        )
    equipped: list[tuple[int, int, int]] = []
    equipped_keys: set[tuple[int, int]] = set()
    occupied_skill_slots: set[tuple[int, int]] = set()
    for index, row in enumerate(raw_equipped):
        if not isinstance(row, list) or len(row) != 3:
            raise ValueError(f"character.equipped_skills[{index}] must be [type, id, slot]")
        skill_type = _seed_int(row[0], f"character.equipped_skills[{index}][0]", 2, 3)
        skill_id = _seed_int(row[1], f"character.equipped_skills[{index}][1]", 0, MAX_CURRENCY_I32)
        slot = _seed_int(row[2], f"character.equipped_skills[{index}][2]", 0, MAX_SKILL_SLOTS - 1)
        key = (skill_type, skill_id)
        if key not in learned_set:
            raise ValueError(f"character.equipped_skills[{index}] {key} is not learned")
        if key in equipped_keys:
            raise ValueError(f"character.equipped_skills contains duplicate skill {key}")
        slot_key = (skill_type, slot)
        if slot_key in occupied_skill_slots:
            raise ValueError(
                f"character.equipped_skills has duplicate slot {slot} for type={skill_type}"
            )
        equipped.append((skill_type, skill_id, slot))
        equipped_keys.add(key)
        occupied_skill_slots.add(slot_key)

    return CharacterSeedProfile(
        char_type=char_type,
        position=position,
        level=level,
        height=height,
        face=face,
        skin=skin,
        bp=bp,
        sp=sp,
        items=tuple(items),
        learned_skills=tuple(learned),
        equipped_skills=tuple(equipped),
    )


def audit_password_hashes(db_path: str) -> PasswordHashAudit:
    """Read an existing account DB without migration or writes and audit stored hash policy.

    The query reads only SQLite value types/lengths and pw_iters; it never selects account
    identifiers, salts, or digest bytes. Iteration values use the same int() conversion as
    AccountStore.load_all(), then the accepted server range is checked. SQLite may create a
    transient -shm index when reading a WAL database whose shared-memory index is absent; the
    main DB, WAL contents, schema, and account rows remain read-only.
    """
    if not db_path or db_path == ":memory:":
        raise ValueError("password audit requires an existing on-disk database")
    db_file = Path(db_path).expanduser().resolve(strict=True)
    if not stat.S_ISREG(db_file.stat().st_mode):
        raise ValueError("password audit requires an existing regular database file")
    conn = sqlite3.connect(f"{db_file.as_uri()}?mode=ro", uri=True, timeout=DB_TIMEOUT_SEC)
    try:
        conn.execute("PRAGMA query_only=ON")
        has_accounts = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='accounts' LIMIT 1"
        ).fetchone()
        if has_accounts is None:
            raise ValueError("database has no accounts table")
        columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(accounts)")}
        required = {"pw_salt", "pw_hash", "pw_iters"}
        missing = sorted(required - columns)
        if missing:
            raise ValueError("accounts table lacks password columns: " + ", ".join(missing))

        totals = Counter[str]()
        iteration_counts = Counter[str]()
        for salt_type, salt_len, hash_type, hash_len, raw_iterations in conn.execute(
            "SELECT typeof(pw_salt), length(pw_salt), typeof(pw_hash), length(pw_hash), pw_iters "
            "FROM accounts"
        ):
            totals["accounts"] += 1
            if hash_type == "null" or hash_len == 0:
                totals["unbound"] += 1
                continue
            totals["hashed"] += 1
            row_incompatible = False

            salt_ok = salt_type == "blob" and salt_len == PBKDF2_SALT_BYTES
            if not salt_ok:
                totals["invalid_salts"] += 1
                row_incompatible = True
            digest_ok = hash_type == "blob" and hash_len == PBKDF2_HASH_BYTES
            if not digest_ok:
                totals["invalid_digests"] += 1
                row_incompatible = True

            try:
                iterations = int(raw_iterations)
            except (TypeError, ValueError, OverflowError):
                totals["unparseable_iterations"] += 1
                iteration_counts["<unparseable>"] += 1
                row_incompatible = True
            else:
                iteration_counts[str(iterations)] += 1
                if iterations < MIN_PBKDF2_ITERS:
                    totals["low_iterations"] += 1
                    row_incompatible = True
                elif iterations > MAX_PBKDF2_ITERS:
                    totals["high_iterations"] += 1
                    row_incompatible = True

            if row_incompatible:
                totals["incompatible"] += 1
            else:
                totals["compatible"] += 1
    finally:
        conn.close()

    histogram = tuple(
        sorted(
            iteration_counts.items(),
            key=lambda item: (
                item[0] == "<unparseable>",
                int(item[0]) if item[0] != "<unparseable>" else 0,
            ),
        )
    )
    return PasswordHashAudit(
        accounts=totals["accounts"],
        unbound_accounts=totals["unbound"],
        hashed_accounts=totals["hashed"],
        compatible_hashes=totals["compatible"],
        incompatible_hashes=totals["incompatible"],
        low_iterations=totals["low_iterations"],
        high_iterations=totals["high_iterations"],
        unparseable_iterations=totals["unparseable_iterations"],
        invalid_salts=totals["invalid_salts"],
        invalid_digests=totals["invalid_digests"],
        iterations_histogram=histogram,
    )


def format_password_hash_audit(report: PasswordHashAudit) -> str:
    """Render a safe aggregate report without credential material or account identifiers."""
    invalid_iterations = (
        report.low_iterations + report.high_iterations + report.unparseable_iterations
    )
    lines = [
        "Password hash audit (read-only metadata only; no account names, salts, or digest bytes are shown; "
        "digest validity and CP950 provenance are not verified)",
        f"Accounts: {report.accounts}",
        f"Accounts without a stored password hash: {report.unbound_accounts}",
        f"Stored password hashes: {report.hashed_accounts}",
        f"Hashes compatible with local format/work-factor policy: {report.compatible_hashes}",
        f"Incompatible hash rows: {report.incompatible_hashes}",
        (
            "Iteration values outside 1,000..1,000,000 or unparseable: "
            f"{invalid_iterations} (below={report.low_iterations}, above={report.high_iterations}, "
            f"unparseable={report.unparseable_iterations})"
        ),
        f"Salt values not stored as exactly {PBKDF2_SALT_BYTES}B BLOB: {report.invalid_salts}",
        f"Digest values not stored as exactly {PBKDF2_HASH_BYTES}B BLOB: {report.invalid_digests}",
        "pw_iters distribution for stored hashes (after AccountStore int() conversion):",
    ]
    if report.iterations_histogram:
        lines.extend(
            f"  {iterations}: {count}" for iterations, count in report.iterations_histogram
        )
    else:
        lines.append("  (none)")
    if report.incompatible_hashes:
        lines.append("STATUS: incompatible stored hashes require administrator password resets")
    elif report.hashed_accounts:
        lines.append("STATUS: all stored hashes pass the current local format/work-factor policy")
    else:
        lines.append("STATUS: no stored password hashes to validate")
    return "\n".join(lines)


class _ItemUidAllocator:
    """Keep owned-item UIDs globally unique while normalizing legacy rows."""

    def __init__(self, next_uid: int) -> None:
        self.next_uid = max(next_uid, INITIAL_ITEM_UID)
        self.seen: set[int] = set()

    def mint(self) -> int:
        while self.next_uid in self.seen:
            self.next_uid += 1
        uid = self.next_uid
        self.seen.add(uid)
        self.next_uid += 1
        return uid

    def keep_or_remint(self, uid: int) -> tuple[int, bool]:
        if uid < INITIAL_ITEM_UID or uid in self.seen:
            return self.mint(), True
        self.seen.add(uid)
        self.next_uid = max(self.next_uid, uid + 1)
        return uid, False


def _json_list(row: sqlite3.Row, columns: set[str], col: str) -> list[Any]:
    """Read one persisted JSON array, rejecting corruption instead of loading it lossily."""
    if col not in columns:
        return []
    try:
        value = json.loads(row[col] or "[]")
    except (ValueError, TypeError) as exc:
        raise StoredCharacterDataError(
            f"character #{int(row['char_id'])} has invalid {col}; refusing lossy load"
        ) from exc
    if not isinstance(value, list):
        raise StoredCharacterDataError(
            f"character #{int(row['char_id'])} has non-array {col}; refusing lossy load"
        )
    return value


def _json_ints(row: sqlite3.Row, columns: set[str], col: str) -> list[int]:
    values = _json_list(row, columns, col)
    try:
        return [int(value) for value in values]
    except (ValueError, TypeError) as exc:
        raise StoredCharacterDataError(
            f"character #{int(row['char_id'])} has invalid integer data in {col}; refusing lossy load"
        ) from exc


def _load_owned_items(
    crow: sqlite3.Row,
    ckeys: set[str],
    char_type: int,
    catalog: Catalog,
    uid_allocator: _ItemUidAllocator,
) -> tuple[Optional[tuple[OwnedItem, ...]], bool]:
    """Load modern or legacy equipment and flag rows that need safe normalization."""
    had_owned_json = "owned_items_json" in ckeys
    raw_owned: list[Any] = []
    owned: Optional[tuple[OwnedItem, ...]] = None
    reminted = False

    if had_owned_json:
        raw_owned = _json_list(crow, ckeys, "owned_items_json")
        if raw_owned:
            normalized: list[OwnedItem] = []
            for entry in raw_owned:
                if not isinstance(entry, (list, tuple)) or not 3 <= len(entry) <= 6:
                    raise StoredCharacterDataError(
                        f"character #{int(crow['char_id'])} has invalid owned_items_json entry; refusing lossy load"
                    )
                try:
                    code = int(entry[0])
                    item_uid = int(entry[1])
                    equipped = bool(entry[2])
                    period_sec = int(entry[3]) if len(entry) > 3 else 0
                    created_at = int(entry[4]) if len(entry) > 4 else 0
                    locked = bool(int(entry[5])) if len(entry) > 5 else False
                except (ValueError, TypeError) as exc:
                    raise StoredCharacterDataError(
                        f"character #{int(crow['char_id'])} has invalid owned_items_json value; refusing lossy load"
                    ) from exc
                if code not in catalog.items and code not in SPECIAL_EFFECT_ITEMS:
                    raise StoredCharacterDataError(
                        f"character #{int(crow['char_id'])} has unsupported item code {code}; refusing lossy load"
                    )
                # Never drop an item merely because a legacy UID is synthetic or duplicated.
                item_uid, was_reminted = uid_allocator.keep_or_remint(item_uid)
                reminted = reminted or was_reminted
                normalized.append(
                    OwnedItem(code, item_uid, equipped, max(0, period_sec), created_at, locked)
                )
            owned = tuple(normalized)

    if owned is None:
        raw_items = _json_list(crow, ckeys, "items_json")
        try:
            item_codes = [int(value) for value in raw_items]
        except (ValueError, TypeError) as exc:
            raise StoredCharacterDataError(
                f"character #{int(crow['char_id'])} has invalid items_json values; refusing lossy load"
            ) from exc
        unsupported = sorted(
            {
                code
                for code in item_codes
                if code not in catalog.items and code not in SPECIAL_EFFECT_ITEMS
            }
        )
        if unsupported:
            raise StoredCharacterDataError(
                f"character #{int(crow['char_id'])} has unsupported item codes {unsupported[:5]}; refusing lossy load"
            )
        items = filter_known_items(item_codes, char_type)
        if len(items) != len(item_codes):
            raise StoredCharacterDataError(
                f"character #{int(crow['char_id'])} has filtered legacy equipment entries; refusing lossy load"
            )
        # Allocate from meta.next_item_uid; char_id-based IDs can collide with real item UIDs.
        owned = tuple(OwnedItem(code, uid_allocator.mint(), True) for code in items)

    needs_normalization = not had_owned_json or reminted or not raw_owned
    return owned, needs_normalization


def _load_character_skills(
    crow: sqlite3.Row,
    ckeys: set[str],
    catalog: Catalog,
) -> tuple[list[tuple[int, int]], list[tuple[int, int, int]]]:
    learned: list[tuple[int, int]] = []
    for pr in _json_list(crow, ckeys, "learned_skills_json"):
        if not isinstance(pr, list) or len(pr) != 2:
            raise StoredCharacterDataError(
                f"character #{int(crow['char_id'])} has invalid learned_skills_json entry; refusing lossy load"
            )
        try:
            char_type, skill_id = int(pr[0]), int(pr[1])
        except (ValueError, TypeError) as exc:
            raise StoredCharacterDataError(
                f"character #{int(crow['char_id'])} has invalid learned_skills_json value; refusing lossy load"
            ) from exc
        if catalog.get_skill(char_type, skill_id) is None:
            raise StoredCharacterDataError(
                f"character #{int(crow['char_id'])} has unsupported learned skill ({char_type}, {skill_id}); refusing lossy load"
            )
        learned.append((char_type, skill_id))

    learned_set = set(learned)
    equipped: list[tuple[int, int, int]] = []
    for tr in _json_list(crow, ckeys, "equipped_skills_json"):
        if not isinstance(tr, list) or len(tr) != 3:
            raise StoredCharacterDataError(
                f"character #{int(crow['char_id'])} has invalid equipped_skills_json entry; refusing lossy load"
            )
        try:
            char_type, skill_id, slot = int(tr[0]), int(tr[1]), int(tr[2])
        except (ValueError, TypeError) as exc:
            raise StoredCharacterDataError(
                f"character #{int(crow['char_id'])} has invalid equipped_skills_json value; refusing lossy load"
            ) from exc
        if (char_type, skill_id) not in learned_set or not 0 <= slot < 40:
            raise StoredCharacterDataError(
                f"character #{int(crow['char_id'])} has inconsistent equipped skill entry; refusing lossy load"
            )
        equipped.append((char_type, skill_id, slot))
    return learned, equipped


def _serialize_owned_items(owned_items: tuple[OwnedItem, ...]) -> str:
    """Serialize the current owned-item schema for a deferred normalization write."""
    payload = [
        [
            item.item_code,
            item.item_uid,
            int(item.equipped),
            item.period_sec,
            item.created_at,
            int(item.locked),
        ]
        for item in owned_items
    ]
    return json.dumps(payload, separators=(",", ":"))


def _load_character_summary(
    crow: sqlite3.Row,
    account_row: sqlite3.Row,
    catalog: Catalog,
    uid_allocator: _ItemUidAllocator,
) -> tuple[CharSummary, Optional[tuple[int, str]]]:
    """Build one validated character snapshot and its optional owned-item repair."""
    char_id = int(crow["char_id"])
    char_type = int(crow["char_type"])
    if not 1 <= char_type <= 5:
        LOG.warning("char %r invalid char_type=%d -> 1", crow["name"], char_type)
        char_type = 1

    ckeys = set(crow.keys())
    owned_items, needs_normalization = _load_owned_items(
        crow, ckeys, char_type, catalog, uid_allocator
    )
    normalized_owned = None
    if owned_items is not None and needs_normalization:
        normalized_owned = (char_id, _serialize_owned_items(owned_items))

    learned_skills, equipped_skills = _load_character_skills(crow, ckeys, catalog)
    stat_totals = _json_ints(crow, ckeys, "stat_totals_json")
    stats22 = _json_ints(crow, ckeys, "stats22_json")
    if len(stat_totals) > 14 or len(stats22) > 22:
        raise StoredCharacterDataError(
            f"character #{char_id} has oversized stats JSON; refusing lossy load"
        )

    try:
        raw_bp = int(crow["bp"]) if "bp" in ckeys else -1
        raw_sp = int(crow["sp"]) if "sp" in ckeys else -1
    except (TypeError, ValueError, OverflowError) as exc:
        raise StoredCharacterDataError(
            f"character #{char_id} has invalid BP/SP data; refusing lossy load"
        ) from exc
    character_bp = _stored_currency_i32(
        raw_bp if raw_bp >= 0 else account_row["points"],
        f"character #{char_id}.bp",
    )
    character_sp = _stored_currency_i32(
        raw_sp if raw_sp >= 0 else account_row["cash"],
        f"character #{char_id}.sp",
    )

    summary = CharSummary(
        char_id=char_id,
        name=str(crow["name"]),
        level=max(1, min(MAX_CHAR_LEVEL, int(crow["level"]))),
        char_type=char_type,
        face=max(0, int(crow["face"])),
        height=int(crow["height"]),
        position=int(crow["position"]),
        owned_items=owned_items,
        bp=character_bp,
        sp=character_sp,
        exp=max(0, int(crow["exp"])) if "exp" in ckeys else 0,
        wins=max(0, int(crow["wins"])) if "wins" in ckeys else 0,
        losses=max(0, int(crow["losses"])) if "losses" in ckeys else 0,
        season_wins=max(0, int(crow["season_wins"])) if "season_wins" in ckeys else 0,
        season_losses=max(0, int(crow["season_losses"])) if "season_losses" in ckeys else 0,
        season=max(1, int(crow["season"])) if "season" in ckeys else 1,
        points=int(crow["season_points"]) if "season_points" in ckeys else 0,
        play_time_sec=max(0, int(crow["play_time_sec"])) if "play_time_sec" in ckeys else 0,
        skin=max(0, int(crow["skin"])) if "skin" in ckeys else 0,
        extra_slots=max(0, int(crow["extra_slots"])) if "extra_slots" in ckeys else 0,
        learned_skills=tuple(learned_skills),
        equipped_skills=tuple(equipped_skills),
        stat_totals=tuple(stat_totals),
        stats22=tuple(stats22),
    )
    return summary, normalized_owned


class AccountStore:
    """Thread-safe SQLite store for accounts, characters and monotonic ID counters.

    path == "" disables persistence (legacy in-memory mode); ":memory:" opens an isolated
    SQLite database useful for tests.
    """

    def __init__(self, path: str) -> None:
        self.path = path
        self._conn: Optional[sqlite3.Connection] = None
        self._lock = threading.RLock()

    @property
    def enabled(self) -> bool:
        return bool(self.path) and self._conn is not None

    def open(self) -> None:
        with self._lock:
            if not self.path or self._conn is not None:
                return
            db_path: Path | None = None
            if self.path != ":memory:":
                db_path = Path(self.path).expanduser().resolve()
                db_path.parent.mkdir(parents=True, exist_ok=True)
                self.path = str(db_path)
                # The DB stores password hashes and bearer tickets. Pre-create/restrict the
                # main file before sqlite writes, and normalize existing WAL/SHM sidecars.
                _secure_sqlite_files(db_path, create_main=True)
            # F-28: check_same_thread=False allows asyncio.to_thread offloading; EVERY
            # connection access in AccountStore is serialized by self._lock (RLock).
            conn = sqlite3.connect(
                self.path,
                timeout=DB_TIMEOUT_SEC,
                isolation_level=None,
                check_same_thread=False,
            )
            try:
                conn.row_factory = sqlite3.Row
                conn.create_function(
                    "unicode_casefold", 1, _sqlite_casefold_name, deterministic=True
                )
                conn.execute("PRAGMA foreign_keys = ON")
                conn.execute(f"PRAGMA busy_timeout = {DB_BUSY_TIMEOUT_MS}")
                if self.path != ":memory:":
                    conn.execute("PRAGMA journal_mode = WAL")
                    conn.execute("PRAGMA synchronous = NORMAL")
                    if db_path is not None:
                        _secure_sqlite_files(db_path)
                conn.executescript(_SCHEMA)
                row = conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
                ver = int(row[0]) if row is not None else SCHEMA_VERSION
                if ver > SCHEMA_VERSION:
                    raise RuntimeError(
                        f"database schema v{ver} is newer than supported v{SCHEMA_VERSION}"
                    )
                self._migrate(conn, ver)
                with _immediate_transaction(conn):
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES ('schema_version', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (SCHEMA_VERSION,),
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO meta(key, value) VALUES ('next_uid', ?)",
                        (INITIAL_ACCOUNT_UID,),
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO meta(key, value) VALUES ('next_char_id', 1)"
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO meta(key, value) VALUES ('next_item_uid', ?)",
                        (INITIAL_ITEM_UID,),
                    )
                    conn.execute(
                        "UPDATE meta SET value=MAX(value, "
                        "(SELECT COALESCE(MAX(uid)+1, ?) FROM accounts)) WHERE key='next_uid'",
                        (INITIAL_ACCOUNT_UID,),
                    )
                    conn.execute(
                        "UPDATE meta SET value=MAX(value, "
                        "(SELECT COALESCE(MAX(char_id)+1, 1) FROM characters)) "
                        "WHERE key='next_char_id'"
                    )
                if db_path is not None:
                    _secure_sqlite_files(db_path)
            except Exception:
                conn.close()
                raise
            self._conn = conn

    @staticmethod
    def _needs_nocase_rebuild(conn: sqlite3.Connection) -> bool:
        rows = conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='table' AND name IN ('accounts','characters')"
        ).fetchall()
        if len(rows) < 2:
            return False
        for r in rows:
            sql = (r["sql"] or "").upper()
            if "COLLATE NOCASE" not in sql:
                return True
        return False

    def _migrate(self, conn: sqlite3.Connection, ver: int) -> None:
        """Migrate legacy schemas to v3 Unicode-casefold identity keys (F-23)."""
        rebuild = self._needs_nocase_rebuild(conn)
        if rebuild:
            LOG.info("migrating accounts/characters tables to schema v3 Unicode casefold keys")
            # SQLite NOCASE/LOWER only fold ASCII. Check using the same Python casefold policy
            # used by login, the in-memory account map, and character-name checks.
            conn.execute("PRAGMA foreign_keys = OFF")
        try:
            with _immediate_transaction(conn):
                _casefold_identity_rows(conn, "accounts")
                _casefold_identity_rows(conn, "characters")
                if rebuild:
                    old_accounts = [
                        str(row[1]) for row in conn.execute("PRAGMA table_info(accounts)")
                    ]
                    old_characters = [
                        str(row[1]) for row in conn.execute("PRAGMA table_info(characters)")
                    ]
                    conn.execute("ALTER TABLE characters RENAME TO characters_v1")
                    conn.execute("ALTER TABLE accounts RENAME TO accounts_v1")
                    # executescript() commits implicitly, so apply each latest-schema statement
                    # inside the explicit transaction already held here.
                    for statement in _SCHEMA.split(";"):
                        if statement.strip():
                            conn.execute(statement)
                    account_target = {
                        str(row[1]) for row in conn.execute("PRAGMA table_info(accounts)")
                    }
                    character_target = {
                        str(row[1]) for row in conn.execute("PRAGMA table_info(characters)")
                    }
                    account_columns = [
                        column
                        for column in old_accounts
                        if column in account_target and column != "name_key"
                    ]
                    character_columns = [
                        column
                        for column in old_characters
                        if column in character_target and column != "name_key"
                    ]
                    if "name" not in account_columns or "name" not in character_columns:
                        raise RuntimeError(
                            "cannot migrate identity tables without TEXT name columns"
                        )
                    account_list = ", ".join(account_columns)
                    character_list = ", ".join(character_columns)
                    conn.execute(
                        f"INSERT INTO accounts({account_list}, name_key) "
                        f"SELECT {account_list}, unicode_casefold(name) FROM accounts_v1"
                    )
                    conn.execute(
                        f"INSERT INTO characters({character_list}, name_key) "
                        f"SELECT {character_list}, unicode_casefold(name) FROM characters_v1"
                    )
                    conn.execute("DROP TABLE characters_v1")
                    conn.execute("DROP TABLE accounts_v1")

                character_columns = {
                    str(row[1]) for row in conn.execute("PRAGMA table_info(characters)")
                }
                for column, declaration in _CHAR_V2_COLUMNS.items():
                    if column not in character_columns:
                        conn.execute(f"ALTER TABLE characters ADD COLUMN {column} {declaration}")

                account_columns = {
                    str(row[1]) for row in conn.execute("PRAGMA table_info(accounts)")
                }
                character_columns = {
                    str(row[1]) for row in conn.execute("PRAGMA table_info(characters)")
                }
                if "name_key" not in account_columns:
                    conn.execute(
                        "ALTER TABLE accounts ADD COLUMN name_key TEXT NOT NULL DEFAULT ''"
                    )
                if "name_key" not in character_columns:
                    conn.execute(
                        "ALTER TABLE characters ADD COLUMN name_key TEXT NOT NULL DEFAULT ''"
                    )

                account_names, account_rows = _casefold_identity_rows(conn, "accounts")
                _character_names, character_rows = _casefold_identity_rows(conn, "characters")
                # Old databases could hold Unicode case variants in characters.account that
                # SQLite's ASCII-only FK collation considered different. Resolve them to the
                # unique owner spelling, and reject orphan/duplicate slots rather than cross-load.
                owner_updates: list[tuple[str, int]] = []
                seen_slots: set[tuple[str, int]] = set()
                for row in conn.execute(
                    "SELECT rowid, account, slot FROM characters ORDER BY rowid"
                ):
                    rowid, owner_raw, slot_raw = int(row[0]), row[1], row[2]
                    if not isinstance(owner_raw, str):
                        raise RuntimeError("cannot migrate character with non-TEXT account owner")
                    owner_key = owner_raw.casefold()
                    owner_name = account_names.get(owner_key)
                    if owner_name is None:
                        raise RuntimeError(
                            f"cannot migrate character row {rowid}: account owner is missing"
                        )
                    slot_key = (owner_key, int(slot_raw))
                    if slot_key in seen_slots:
                        raise RuntimeError(
                            "cannot migrate characters: duplicate slot for one Unicode-casefold account"
                        )
                    seen_slots.add(slot_key)
                    if owner_raw != owner_name:
                        owner_updates.append((owner_name, rowid))
                if owner_updates:
                    conn.executemany("UPDATE characters SET account=? WHERE rowid=?", owner_updates)

                # Refresh stale/missing materialized keys before rebuilding unique indexes. This
                # also handles a future Python Unicode database update without trusting old keys.
                key_mismatches: dict[str, list[tuple[str, int]]] = {}
                for table, identity_rows in (
                    ("accounts", account_rows),
                    ("characters", character_rows),
                ):
                    key_mismatches[table] = [
                        (key, rowid)
                        for rowid, _name, key in identity_rows
                        if conn.execute(
                            f"SELECT name_key FROM {table} WHERE rowid=?", (rowid,)
                        ).fetchone()[0]
                        != key
                    ]
                if any(key_mismatches.values()):
                    for table in ("accounts", "characters"):
                        conn.execute(f"DROP INDEX IF EXISTS idx_{table}_name_key")
                        conn.execute(f"DROP TRIGGER IF EXISTS {table}_name_key_ai")
                        conn.execute(f"DROP TRIGGER IF EXISTS {table}_name_key_au")
                        conn.execute(f"DROP TRIGGER IF EXISTS {table}_name_key_guard")
                        if key_mismatches[table]:
                            conn.executemany(
                                f"UPDATE {table} SET name_key=? WHERE rowid=?",
                                key_mismatches[table],
                            )

                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_name_key ON accounts(name_key)"
                )
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_characters_name_key "
                    "ON characters(name_key)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_characters_account ON characters(account, slot)"
                )

                self._install_name_key_triggers(conn)
                foreign_key_errors = conn.execute("PRAGMA foreign_key_check").fetchmany(5)
                if foreign_key_errors:
                    raise RuntimeError(
                        "cannot migrate identity schema: SQLite foreign-key check failed "
                        f"for {foreign_key_errors!r}"
                    )
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('schema_version', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (SCHEMA_VERSION,),
                )
                conn.execute(
                    "INSERT OR IGNORE INTO meta(key, value) VALUES ('next_item_uid', ?)",
                    (INITIAL_ITEM_UID,),
                )
        finally:
            if rebuild:
                conn.execute("PRAGMA foreign_keys = ON")

    @staticmethod
    def _install_name_key_triggers(conn: sqlite3.Connection) -> None:
        """Keep explicit unique casefold keys correct even for direct SQLite inserts/renames."""
        for table in ("accounts", "characters"):
            conn.execute(f"""
                CREATE TRIGGER IF NOT EXISTS {table}_name_key_ai
                AFTER INSERT ON {table}
                BEGIN
                    UPDATE {table} SET name_key=unicode_casefold(NEW.name)
                    WHERE rowid=NEW.rowid;
                END
            """)
            conn.execute(f"""
                CREATE TRIGGER IF NOT EXISTS {table}_name_key_au
                AFTER UPDATE OF name ON {table}
                WHEN NEW.name_key != unicode_casefold(NEW.name)
                BEGIN
                    UPDATE {table} SET name_key=unicode_casefold(NEW.name)
                    WHERE rowid=NEW.rowid;
                END
            """)
            conn.execute(f"""
                CREATE TRIGGER IF NOT EXISTS {table}_name_key_guard
                BEFORE UPDATE OF name_key ON {table}
                WHEN NEW.name_key != unicode_casefold(NEW.name)
                BEGIN
                    SELECT RAISE(ABORT, 'name_key must equal Unicode casefold(name)');
                END
            """)

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                if self.path != ":memory:":
                    try:
                        checkpoint = self._conn.execute(
                            "PRAGMA wal_checkpoint(TRUNCATE)"
                        ).fetchone()
                        if checkpoint is None:
                            LOG.warning(
                                "SQLite WAL checkpoint returned no status during close; continuing"
                            )
                        elif checkpoint[0]:
                            LOG.warning(
                                "SQLite WAL checkpoint remained busy during close; continuing"
                            )
                    except sqlite3.Error:
                        LOG.warning("SQLite WAL checkpoint failed during close; continuing")
                self._conn.close()
                self._conn = None

    def _require(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("AccountStore is not open")
        return self._conn

    # -- ID allocation ------------------------------------------------------

    def reserve_uid(self, floor: int = INITIAL_ACCOUNT_UID) -> int:
        with self._lock:
            conn = self._require()
            with _immediate_transaction(conn):
                row = conn.execute("SELECT value FROM meta WHERE key='next_uid'").fetchone()
                db_floor = conn.execute(
                    "SELECT COALESCE(MAX(uid)+1, ?) FROM accounts",
                    (INITIAL_ACCOUNT_UID,),
                ).fetchone()[0]
                cur = max(
                    int(row[0]) if row else INITIAL_ACCOUNT_UID,
                    int(db_floor),
                    floor,
                    INITIAL_ACCOUNT_UID,
                )
                conn.execute("UPDATE meta SET value=? WHERE key='next_uid'", (cur + 1,))
                return cur

    def reserve_char_id(self, floor: int = 1) -> int:
        with self._lock:
            conn = self._require()
            with _immediate_transaction(conn):
                row = conn.execute("SELECT value FROM meta WHERE key='next_char_id'").fetchone()
                db_floor = conn.execute(
                    "SELECT COALESCE(MAX(char_id)+1, 1) FROM characters"
                ).fetchone()[0]
                cur = max(int(row[0]) if row else 1, int(db_floor), floor)
                conn.execute("UPDATE meta SET value=? WHERE key='next_char_id'", (cur + 1,))
                return cur

    def reserve_item_uid(self, floor: int = INITIAL_ITEM_UID) -> int:
        with self._lock:
            conn = self._require()
            with _immediate_transaction(conn):
                row = conn.execute("SELECT value FROM meta WHERE key='next_item_uid'").fetchone()
                cur = max(int(row[0]) if row else INITIAL_ITEM_UID, floor, INITIAL_ITEM_UID)
                conn.execute("UPDATE meta SET value=? WHERE key='next_item_uid'", (cur + 1,))
                return cur

    def counters(self) -> tuple[int, int]:
        with self._lock:
            conn = self._require()
            rows = dict(
                conn.execute(
                    "SELECT key, value FROM meta WHERE key IN ('next_uid','next_char_id')"
                ).fetchall()
            )
            return int(rows.get("next_uid", INITIAL_ACCOUNT_UID)), int(rows.get("next_char_id", 1))

    # -- Load / save --------------------------------------------------------

    def load_all(self) -> list[dict[str, Any]]:
        """Load validated accounts and characters, then commit only safe UID repairs."""
        catalog = load_catalog()
        with self._lock:
            conn = self._require()
            item_uid_row = conn.execute(
                "SELECT value FROM meta WHERE key='next_item_uid'"
            ).fetchone()
            stored_next_uid = int(item_uid_row[0]) if item_uid_row else INITIAL_ITEM_UID
            uid_allocator = _ItemUidAllocator(stored_next_uid)

            account_rows = conn.execute("SELECT * FROM accounts ORDER BY uid").fetchall()
            character_rows = conn.execute(
                "SELECT * FROM characters ORDER BY account, slot"
            ).fetchall()
            account_names, _ = _casefold_identity_rows(conn, "accounts")
            _casefold_identity_rows(conn, "characters")
            for arow in account_rows:
                account_name = arow["name"]
                if not isinstance(account_name, str) or arow["name_key"] != account_name.casefold():
                    raise RuntimeError(
                        "stored account name_key does not match Unicode casefold(name)"
                    )

            chars_by_account: dict[str, list[sqlite3.Row]] = {}
            for character_row in character_rows:
                char_name = character_row["name"]
                owner_name = character_row["account"]
                if (
                    not isinstance(char_name, str)
                    or character_row["name_key"] != char_name.casefold()
                ):
                    raise RuntimeError(
                        "stored character name_key does not match Unicode casefold(name)"
                    )
                if not isinstance(owner_name, str) or owner_name.casefold() not in account_names:
                    raise RuntimeError(
                        "stored character has no unique Unicode-casefold account owner"
                    )
                chars_by_account.setdefault(owner_name.casefold(), []).append(character_row)

            accounts: list[dict[str, Any]] = []
            owned_item_updates: list[tuple[int, str]] = []
            for arow in account_rows:
                characters: list[CharSummary] = []
                for character_row in chars_by_account.get(arow["name"].casefold(), []):
                    character, owned_update = _load_character_summary(
                        character_row, arow, catalog, uid_allocator
                    )
                    characters.append(character)
                    if owned_update is not None:
                        owned_item_updates.append(owned_update)

                ticket = str(arow["ticket"] or "").encode("ascii", errors="ignore")[:36]
                selected = max(0, int(arow["selected_char"]))
                current_char = (
                    characters[min(selected, len(characters) - 1)] if characters else None
                )
                account_points = (
                    current_char.bp
                    if current_char is not None
                    else _stored_currency_i32(arow["points"], f"account {arow['name']!r}.points")
                )
                account_cash = (
                    current_char.sp
                    if current_char is not None
                    else _stored_currency_i32(arow["cash"], f"account {arow['name']!r}.cash")
                )
                accounts.append(
                    {
                        "account": str(arow["name"]),
                        "uid": int(arow["uid"]),
                        "ticket": ticket or secrets.token_hex(18).upper().encode("ascii"),
                        "chars": characters,
                        "selected_char": selected,
                        "points": account_points,
                        "cash": account_cash,
                        "trophies": max(0, int(arow["trophies"])),
                        "champion_count": max(0, int(arow["champion_count"])),
                        "pw_salt": bytes(arow["pw_salt"] or b""),
                        "pw_hash": bytes(arow["pw_hash"] or b""),
                        "pw_iters": int(arow["pw_iters"]),
                        "is_gm": bool(arow["is_gm"]),
                        "banned": bool(arow["banned"]),
                        "ban_reason": str(arow["ban_reason"] or ""),
                        "created_at": float(arow["created_at"]),
                        "last_login": float(arow["last_login"]),
                    }
                )

            if owned_item_updates or uid_allocator.next_uid > stored_next_uid:
                with _immediate_transaction(conn):
                    for char_id, payload in owned_item_updates:
                        conn.execute(
                            "UPDATE characters SET owned_items_json=? WHERE char_id=?",
                            (payload, char_id),
                        )
                    if uid_allocator.next_uid > stored_next_uid:
                        conn.execute(
                            "UPDATE meta SET value=? WHERE key='next_item_uid'",
                            (uid_allocator.next_uid,),
                        )
            return accounts

    def load_acl(self, name: str) -> Optional[dict[str, Any]]:
        """Read auth/ACL columns (pw_*, is_gm, banned, ban_reason) so external admin CLI edits
        (server.storage passwd/ban/gm) take effect on the next login / GM check without restart."""
        with self._lock:
            row = (
                self._require()
                .execute(
                    "SELECT pw_salt, pw_hash, pw_iters, is_gm, banned, ban_reason "
                    "FROM accounts WHERE name_key=?",
                    (name.casefold(),),
                )
                .fetchone()
            )
            if row is None:
                return None
            return {
                "pw_salt": bytes(row["pw_salt"] or b""),
                "pw_hash": bytes(row["pw_hash"] or b""),
                "pw_iters": int(row["pw_iters"]),
                "is_gm": bool(row["is_gm"]),
                "banned": bool(row["banned"]),
                "ban_reason": str(row["ban_reason"] or ""),
            }

    def save_account(
        self,
        acct: "AccountSession",
        *,
        touch_auth: bool = False,
        create_only: bool = False,
    ) -> None:
        """Upsert account + characters and counters in one explicit SQLite transaction.

        Routine gameplay flushes (touch_auth=False) NEVER overwrite pw_*/is_gm/banned on an
        existing row, so a dirty in-memory session cannot clobber a concurrent admin CLI edit.
        F-28: touch_auth=False ALSO leaves `ticket` untouched on an existing row (only a fresh
        login/auth update rotates the persisted ticket). New-account paths use create_only=True
        so an external process cannot be silently overwritten between a prior existence check
        and this transaction.
        """
        if not self.enabled:
            return
        selected = min(max(acct.selected_char, 0), max(0, len(acct.chars) - 1))
        cur_ch = acct.current_char()
        for slot, ch in enumerate(acct.chars):
            validate_currency_i32(ch.bp, name=f"characters[{slot}].bp")
            validate_currency_i32(ch.sp, name=f"characters[{slot}].sp")
        if cur_ch is not None:
            acct_points, acct_cash = cur_ch.bp, cur_ch.sp
        else:
            acct_points = normalize_currency_i32(acct.points, name="account.points")
            acct_cash = normalize_currency_i32(acct.cash, name="account.cash")
        max_cid = max((c.char_id for c in acct.chars), default=0)
        max_iuid = max((o.item_uid for c in acct.chars for o in (c.owned_items or ())), default=0)
        ticket_str = bytes(acct.ticket).split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        account_key = acct.account.casefold()
        with self._lock:
            conn = self._require()
            with _immediate_transaction(conn):
                existing = conn.execute(
                    "SELECT name FROM accounts WHERE name_key=?", (account_key,)
                ).fetchone()
                if create_only and existing is not None:
                    raise AccountIdentityConflictError(
                        "account already exists under the same Unicode casefold key"
                    )
                account_name = str(existing["name"]) if existing is not None else acct.account
                if touch_auth:
                    cur = conn.execute(
                        """
                        UPDATE accounts SET uid=?, ticket=?, pw_salt=?, pw_hash=?, pw_iters=?,
                            selected_char=?, points=?, cash=?, trophies=?, champion_count=?,
                            is_gm=?, banned=?, ban_reason=?, last_login=?
                        WHERE name_key=?
                        """,
                        (
                            acct.uid,
                            ticket_str,
                            acct.pw_salt,
                            acct.pw_hash,
                            acct.pw_iters,
                            selected,
                            acct_points,
                            acct_cash,
                            acct.trophies,
                            acct.champion_count,
                            1 if acct.is_gm else 0,
                            1 if acct.banned else 0,
                            acct.ban_reason,
                            acct.last_login,
                            account_key,
                        ),
                    )
                else:
                    cur = conn.execute(
                        """
                        UPDATE accounts SET uid=?, selected_char=?, points=?, cash=?,
                            trophies=?, champion_count=?, last_login=?
                        WHERE name_key=?
                        """,
                        (
                            acct.uid,
                            selected,
                            acct_points,
                            acct_cash,
                            acct.trophies,
                            acct.champion_count,
                            acct.last_login,
                            account_key,
                        ),
                    )
                if cur.rowcount == 0:
                    conn.execute(
                        """
                        INSERT INTO accounts(
                            name, name_key, uid, ticket, pw_salt, pw_hash, pw_iters,
                            selected_char, points, cash, trophies, champion_count, is_gm, banned,
                            ban_reason, created_at, last_login
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            acct.account,
                            account_key,
                            acct.uid,
                            ticket_str,
                            acct.pw_salt,
                            acct.pw_hash,
                            acct.pw_iters,
                            selected,
                            acct_points,
                            acct_cash,
                            acct.trophies,
                            acct.champion_count,
                            1 if acct.is_gm else 0,
                            1 if acct.banned else 0,
                            acct.ban_reason,
                            acct.created_at,
                            acct.last_login,
                        ),
                    )
                keep_ids = [c.char_id for c in acct.chars]
                if keep_ids:
                    marks = ",".join("?" for _ in keep_ids)
                    conn.execute(
                        f"DELETE FROM characters WHERE account=? AND char_id NOT IN ({marks})",
                        (account_name, *keep_ids),
                    )
                else:
                    conn.execute("DELETE FROM characters WHERE account=?", (account_name,))
                for slot, ch in enumerate(acct.chars):
                    owned_rows = [
                        [
                            o.item_code,
                            o.item_uid,
                            1 if o.equipped else 0,
                            o.period_sec,
                            o.created_at,
                            1 if o.locked else 0,
                        ]
                        for o in (ch.owned_items or ())
                    ]
                    conn.execute(
                        """
                        INSERT INTO characters(
                            char_id, account, slot, name, name_key, level, char_type, face, height,
                            position, items_json, bp, sp, exp, wins, losses, season_wins,
                            season_losses, season, season_points, play_time_sec, skin, extra_slots,
                            owned_items_json, learned_skills_json, equipped_skills_json,
                            stat_totals_json, stats22_json
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                        ON CONFLICT(char_id) DO UPDATE SET
                            account=excluded.account, slot=excluded.slot, name=excluded.name,
                            name_key=excluded.name_key, level=excluded.level,
                            char_type=excluded.char_type, face=excluded.face,
                            height=excluded.height, position=excluded.position,
                            items_json=excluded.items_json, bp=excluded.bp, sp=excluded.sp,
                            exp=excluded.exp, wins=excluded.wins, losses=excluded.losses,
                            season_wins=excluded.season_wins, season_losses=excluded.season_losses,
                            season=excluded.season, season_points=excluded.season_points,
                            play_time_sec=excluded.play_time_sec, skin=excluded.skin,
                            extra_slots=excluded.extra_slots,
                            owned_items_json=excluded.owned_items_json,
                            learned_skills_json=excluded.learned_skills_json,
                            equipped_skills_json=excluded.equipped_skills_json,
                            stat_totals_json=excluded.stat_totals_json,
                            stats22_json=excluded.stats22_json
                        """,
                        (
                            ch.char_id,
                            account_name,
                            slot,
                            ch.name,
                            ch.name.casefold(),
                            ch.level,
                            ch.char_type,
                            ch.face,
                            ch.height,
                            ch.position,
                            json.dumps(list(ch.items or ())),
                            ch.bp,
                            ch.sp,
                            ch.exp,
                            ch.wins,
                            ch.losses,
                            ch.season_wins,
                            ch.season_losses,
                            ch.season,
                            ch.points,
                            ch.play_time_sec,
                            ch.skin,
                            ch.extra_slots,
                            json.dumps(owned_rows),
                            json.dumps([list(x) for x in ch.learned_skills]),
                            json.dumps([list(x) for x in ch.equipped_skills]),
                            json.dumps(list(ch.stat_totals)),
                            json.dumps(list(ch.stats22)),
                        ),
                    )
                conn.execute(
                    "UPDATE meta SET value=MAX(value, ?) WHERE key='next_uid'",
                    (acct.uid + 1,),
                )
                conn.execute(
                    "UPDATE meta SET value=MAX(value, ?) WHERE key='next_char_id'",
                    (max_cid + 1,),
                )
                if max_iuid:
                    conn.execute(
                        "UPDATE meta SET value=MAX(value, ?) WHERE key='next_item_uid'",
                        (max_iuid + 1,),
                    )

    def delete_account(self, name: str) -> bool:
        with self._lock:
            cur = self._require().execute(
                "DELETE FROM accounts WHERE name_key=?", (name.casefold(),)
            )
            return cur.rowcount > 0

    # -- Admin helpers (CLI / GM tools) --------------------------------------

    def set_password(
        self, name: str, password: str, iterations: int = DEFAULT_PBKDF2_ITERS
    ) -> bool:
        salt, digest, iters = hash_password(password, iterations=iterations)
        with self._lock:
            cur = self._require().execute(
                "UPDATE accounts SET pw_salt=?, pw_hash=?, pw_iters=? WHERE name_key=?",
                (salt, digest, iters, name.casefold()),
            )
            return cur.rowcount > 0

    def set_ban(self, name: str, banned: bool, reason: str = "") -> bool:
        with self._lock:
            cur = self._require().execute(
                "UPDATE accounts SET banned=?, ban_reason=? WHERE name_key=?",
                (1 if banned else 0, reason if banned else "", name.casefold()),
            )
            return cur.rowcount > 0

    def set_gm(self, name: str, is_gm: bool) -> bool:
        with self._lock:
            cur = self._require().execute(
                "UPDATE accounts SET is_gm=? WHERE name_key=?",
                (1 if is_gm else 0, name.casefold()),
            )
            return cur.rowcount > 0

    def account_exists(self, name: str) -> bool:
        with self._lock:
            row = (
                self._require()
                .execute("SELECT 1 FROM accounts WHERE name_key=?", (name.casefold(),))
                .fetchone()
            )
            return row is not None

    def char_name_taken(self, name: str, *, exclude_char_id: int = 0) -> bool:
        """Check the persisted Unicode casefold key; the schema index enforces the same policy."""
        with self._lock:
            row = (
                self._require()
                .execute(
                    "SELECT 1 FROM characters WHERE name_key=? AND char_id!=?",
                    (name.casefold(), exclude_char_id),
                )
                .fetchone()
            )
            return row is not None

    def unique_char_name(self, base: str) -> str:
        """Collision-free <=14-byte CP950 character name across the whole DB (matches fs_server)."""
        with self._lock:
            taken = {
                str(r[0]).casefold()
                for r in self._require().execute("SELECT name FROM characters").fetchall()
            }
        base = truncate_cp950_text(base) or DEFAULT_GENERIC_CHAR_NAME
        base_cf = base.casefold()
        if base_cf not in taken:
            return base
        for candidate in iter_unique_char_name_suffixes(base):
            if candidate.casefold() not in taken:
                return candidate
        raise RuntimeError(f"could not allocate a unique character name for {base!r}")

    def add_seed_character(self, account: str, name: str, profile: CharacterSeedProfile) -> int:
        """Atomically append a catalog-checked seed character to an existing account.

        This is an offline admin operation: stop the game server before editing its DB, then
        restart it so its in-memory account snapshot includes the new character. IDs, slot,
        item instances, and character insertion are reserved in one SQLite transaction.
        """
        if not isinstance(profile, CharacterSeedProfile):
            raise TypeError("profile must come from load_character_seed()")
        name_error = validate_char_name(name)
        if name_error is not None:
            raise ValueError(f"invalid character name: {name_error}")
        if not account:
            raise ValueError("account name must not be empty")

        # Validate/normalize legacy rows and raise the item UID counter before allocating.
        # The final write below rechecks account, slot, and name under BEGIN IMMEDIATE.
        self.load_all()
        now = int(time.time())
        with self._lock:
            conn = self._require()
            with _immediate_transaction(conn):
                account_row = conn.execute(
                    "SELECT name, selected_char FROM accounts WHERE name_key=?",
                    (account.casefold(),),
                ).fetchone()
                if account_row is None:
                    raise ValueError(f"account {account!r} does not exist")
                owner = str(account_row["name"])
                slots = [
                    int(row[0])
                    for row in conn.execute(
                        "SELECT slot FROM characters WHERE account=? ORDER BY slot",
                        (owner,),
                    ).fetchall()
                ]
                if len(slots) != len(set(slots)) or any(
                    not 0 <= existing_slot < MAX_CHARACTER_SLOTS for existing_slot in slots
                ):
                    raise RuntimeError(f"account {owner!r} has invalid persisted character slots")
                if len(slots) >= MAX_CHARACTER_SLOTS:
                    raise ValueError(
                        f"account {owner!r} already has {MAX_CHARACTER_SLOTS} characters"
                    )
                occupied_slots = set(slots)
                slot = next(
                    index for index in range(MAX_CHARACTER_SLOTS) if index not in occupied_slots
                )
                if (
                    conn.execute(
                        "SELECT 1 FROM characters WHERE name_key=?", (name.casefold(),)
                    ).fetchone()
                    is not None
                ):
                    raise ValueError(f"character name {name!r} is already in use")

                # selected_char is the zero-based index into load_all()'s slot-sorted list,
                # not the DB slot number. If a legacy gap is filled before that entry, keep
                # the same existing character selected after the new row is inserted.
                selected_before = (
                    min(max(int(account_row["selected_char"]), 0), len(slots) - 1) if slots else 0
                )
                insert_index = sum(existing_slot < slot for existing_slot in slots)
                selected_after = selected_before + int(
                    bool(slots) and insert_index <= selected_before
                )

                char_floor = int(
                    conn.execute("SELECT COALESCE(MAX(char_id)+1, 1) FROM characters").fetchone()[0]
                )
                row_char_next = conn.execute(
                    "SELECT value FROM meta WHERE key='next_char_id'"
                ).fetchone()
                char_id = max(char_floor, int(row_char_next[0]) if row_char_next else 1, 1)
                if char_id > MAX_CURRENCY_I32:
                    raise ValueError("next character ID exceeds signed-i32 storage/wire range")

                row_item_next = conn.execute(
                    "SELECT value FROM meta WHERE key='next_item_uid'"
                ).fetchone()
                item_uid_start = max(
                    int(row_item_next[0]) if row_item_next else INITIAL_ITEM_UID,
                    INITIAL_ITEM_UID,
                )
                if item_uid_start + len(profile.items) - 1 > MAX_CURRENCY_I32:
                    raise ValueError("starter item UID range exceeds signed-i32 storage/wire range")
                owned_rows = [
                    [code, item_uid_start + index, 1, 0, now, 0]
                    for index, code in enumerate(profile.items)
                ]
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('next_char_id', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (char_id + 1,),
                )
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('next_item_uid', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (item_uid_start + len(profile.items),),
                )
                conn.execute(
                    """
                    INSERT INTO characters(
                        char_id, account, slot, name, name_key, level, char_type, face, height,
                        position, items_json, bp, sp, exp, wins, losses, season_wins,
                        season_losses, season, season_points, play_time_sec, skin, extra_slots,
                        owned_items_json, learned_skills_json, equipped_skills_json,
                        stat_totals_json, stats22_json
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        char_id,
                        owner,
                        slot,
                        name,
                        name.casefold(),
                        profile.level,
                        profile.char_type,
                        profile.face,
                        profile.height,
                        profile.position,
                        json.dumps(list(profile.items), separators=(",", ":")),
                        profile.bp,
                        profile.sp,
                        0,
                        0,
                        0,
                        0,
                        0,
                        1,
                        0,
                        0,
                        profile.skin,
                        0,
                        json.dumps(owned_rows, separators=(",", ":")),
                        json.dumps(
                            [list(row) for row in profile.learned_skills],
                            separators=(",", ":"),
                        ),
                        json.dumps(
                            [list(row) for row in profile.equipped_skills],
                            separators=(",", ":"),
                        ),
                        "[]",
                        "[]",
                    ),
                )
                if not slots:
                    # Empty accounts have no selected character; make the inserted slot 0 current
                    # and keep the legacy account-level currency mirror consistent.
                    conn.execute(
                        "UPDATE accounts SET selected_char=0, points=?, cash=? WHERE name_key=?",
                        (profile.bp, profile.sp, owner.casefold()),
                    )
                elif selected_after != int(account_row["selected_char"]):
                    conn.execute(
                        "UPDATE accounts SET selected_char=? WHERE name_key=?",
                        (selected_after, owner.casefold()),
                    )
                return char_id


def _build_cli() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="FreeStyle server account database tool (M-14)")
    ap.add_argument(
        "--db",
        default=os.path.join("server", "data", "fs_server.db"),
        help="SQLite DB path (default: server/data/fs_server.db)",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser(
        "audit-passwords",
        help="read-only report of stored password hashes; SQLite may create a WAL -shm index",
    )
    sub.add_parser("list", help="list accounts")
    p_pw = sub.add_parser("passwd", help="set or reset an account password (PBKDF2-HMAC-SHA256)")
    p_pw.add_argument("account")
    p_pw.add_argument(
        "--create", action="store_true", help="create the account if it does not exist"
    )
    p_pw.add_argument(
        "--password-stdin",
        action="store_true",
        help="read one password line from non-terminal stdin (never put it in argv)",
    )
    p_pw.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_PBKDF2_ITERS,
        metavar="N",
        help=f"PBKDF2-HMAC-SHA256 iterations for the new hash (default: {DEFAULT_PBKDF2_ITERS}; "
        f"clamped to min {MIN_PBKDF2_ITERS}; max {MAX_PBKDF2_ITERS})",
    )
    p_ban = sub.add_parser("ban", help="suspend an account")
    p_ban.add_argument("account")
    p_ban.add_argument(
        "--reason-stdin",
        action="store_true",
        help="read one ban-reason line from non-terminal stdin (never put it in argv)",
    )
    p_unban = sub.add_parser("unban", help="lift suspension")
    p_unban.add_argument("account")
    p_gm = sub.add_parser("gm", help="grant or revoke persistent GM flag")
    p_gm.add_argument("account")
    p_gm.add_argument("--revoke", action="store_true")
    p_seed = sub.add_parser(
        "seed-character",
        help="append a catalog-checked character from JSON to an existing account (server must be stopped)",
    )
    p_seed.add_argument("account", help="existing account name")
    p_seed.add_argument("name", help="new character name")
    p_seed.add_argument(
        "--profile",
        default=str(DEFAULT_CHARACTER_SEED_PATH),
        metavar="JSON",
        help="strict character profile (default: server/examples/starter_guard.json)",
    )
    return ap


def main(argv: Optional[list[str]] = None) -> int:
    args = _build_cli().parse_args(argv)
    if args.cmd == "audit-passwords":
        try:
            report = audit_password_hashes(args.db)
        except (OSError, RuntimeError, sqlite3.Error, ValueError) as exc:
            print(f"error: password hash audit failed: {exc}", file=sys.stderr)
            return 2
        print(format_password_hash_audit(report))
        return 1 if report.incompatible_hashes else 0
    if args.cmd == "passwd":
        try:
            args.iterations = normalize_pbkdf2_iterations(args.iterations)
        except ValueError as exc:
            print(f"error: {exc}")
            return 2
    seed_profile: CharacterSeedProfile | None = None
    if args.cmd == "seed-character":
        try:
            seed_profile = load_character_seed(args.profile)
            name_error = validate_char_name(args.name)
            if name_error is not None:
                raise ValueError(f"invalid character name: {name_error}")
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"error: character seed validation failed: {exc}", file=sys.stderr)
            return 2
    store = AccountStore(args.db)
    store.open()
    try:
        if args.cmd == "list":
            for a in store.load_all():
                flags = []
                if a["is_gm"]:
                    flags.append("GM")
                if a["banned"]:
                    flags.append("BANNED")
                if not a["pw_hash"]:
                    flags.append("NO_PW")
                names = ",".join(f"{c.name}(#{c.char_id},Lv{c.level})" for c in a["chars"])
                print(
                    f"{a['uid']:>6}  {a['account']:<24} BP={a['points']} SP={a['cash']} "
                    f"[{','.join(flags)}] {names}"
                )
            return 0
        elif args.cmd == "passwd":
            exists = store.account_exists(args.account)
            if not exists:
                if not args.create:
                    print(f"error: account {args.account!r} not found (pass --create to create)")
                    return 1
                prob = validate_account_name(args.account)
                if prob is not None:
                    print(f"error: cannot create account {args.account!r}: {prob}")
                    return 2

            if args.password_stdin:
                if sys.stdin.isatty():
                    print("error: --password-stdin requires a pipe or redirected input")
                    return 2
                line = sys.stdin.readline()
                if line == "":
                    print("error: no password was provided on stdin")
                    return 2
                pw = line[:-1] if line.endswith("\n") else line
                if pw.endswith("\r"):
                    pw = pw[:-1]
            else:
                pw = getpass.getpass(f"New password for {args.account}: ")
                if getpass.getpass("Confirm password: ") != pw:
                    print("error: passwords do not match")
                    return 2
            if not pw:
                print("error: password must not be empty")
                return 2
            try:
                password_bytes(pw)
            except ValueError as exc:
                print(f"error: {exc}")
                return 2

            if not exists:
                from server.fs_server import AccountSession

                uid = store.reserve_uid()
                cid = store.reserve_char_id()
                salt, digest, iters = hash_password(pw, iterations=args.iterations)
                cname = store.unique_char_name(CLI_CREATE_CHAR_TEMPLATE.format(uid=uid))
                acct = AccountSession(
                    account=args.account,
                    uid=uid,
                    ticket=secrets.token_hex(18).upper().encode("ascii"),
                    chars=[
                        CharSummary(
                            char_id=cid,
                            name=cname,
                            bp=DEFAULT_NEW_CHAR_BP,
                            sp=DEFAULT_NEW_CHAR_SP,
                        )
                    ],
                    pw_salt=salt,
                    pw_hash=digest,
                    pw_iters=iters,
                )
                try:
                    store.save_account(acct, touch_auth=True, create_only=True)
                except AccountIdentityConflictError:
                    print(f"error: account {args.account!r} was concurrently created")
                    return 1
                print(f"created account {args.account!r} (uid={uid}, char_id={cid})")
                return 0
            if store.set_password(args.account, pw, iterations=args.iterations):
                print(f"password updated for {args.account!r}")
                return 0
        elif args.cmd == "ban":
            reason = DEFAULT_BAN_REASON
            if args.reason_stdin:
                if sys.stdin.isatty():
                    print("error: --reason-stdin requires a pipe or redirected input")
                    return 2
                line = sys.stdin.readline()
                if line == "":
                    print("error: no ban reason was provided on stdin")
                    return 2
                reason = line[:-1] if line.endswith("\n") else line
                if reason.endswith("\r"):
                    reason = reason[:-1]
                if not reason or "\x00" in reason:
                    print("error: ban reason must be non-empty and contain no NUL")
                    return 2
            ok = store.set_ban(args.account, True, reason)
            print(f"banned {args.account!r}" if ok else f"error: {args.account!r} not found")
            return 0 if ok else 1
        elif args.cmd == "unban":
            ok = store.set_ban(args.account, False)
            print(f"unbanned {args.account!r}" if ok else f"error: {args.account!r} not found")
            return 0 if ok else 1
        elif args.cmd == "gm":
            ok = store.set_gm(args.account, not args.revoke)
            if ok:
                print(f"{'revoked GM from' if args.revoke else 'granted GM to'} {args.account!r}")
            else:
                print(f"error: {args.account!r} not found")
            return 0 if ok else 1
        elif args.cmd == "seed-character":
            assert seed_profile is not None
            try:
                char_id = store.add_seed_character(args.account, args.name, seed_profile)
            except ValueError as exc:
                print(f"error: character seed import rejected: {exc}", file=sys.stderr)
                return 1
            except (OSError, RuntimeError, sqlite3.Error) as exc:
                print(f"error: character seed import failed: {exc}", file=sys.stderr)
                return 2
            print(
                f"created seeded character {args.name!r} for {args.account!r} "
                f"(char_id={char_id}, items={len(seed_profile.items)}, "
                f"learned_skills={len(seed_profile.learned_skills)})"
            )
            return 0
    finally:
        store.close()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
