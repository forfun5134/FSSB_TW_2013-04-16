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
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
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
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from server.catalog import load_catalog
from server.protocol import (
    CLI_CREATE_CHAR_TEMPLATE,
    DEFAULT_BAN_REASON,
    DEFAULT_GENERIC_CHAR_NAME,
    DEFAULT_NEW_CHAR_BP,
    DEFAULT_NEW_CHAR_SP,
    ENCODING,
    MAX_CHAR_LEVEL,
    CharSummary,
    OwnedItem,
    SPECIAL_EFFECT_ITEMS,
    default_items,
    filter_known_items,
    iter_unique_char_name_suffixes,
    truncate_cp950_text,
    validate_account_name,
)

if TYPE_CHECKING:
    from server.fs_server import AccountSession

LOG = logging.getLogger("fs_storage")

SCHEMA_VERSION = 2
DB_TIMEOUT_SEC = 10.0
DB_BUSY_TIMEOUT_MS = int(DB_TIMEOUT_SEC * 1000)
INITIAL_ACCOUNT_UID = 1001  # H-23: single account-uid floor for meta seed, reserve_uid & server RAM
INITIAL_ITEM_UID = 100_000
DEFAULT_PBKDF2_ITERS = 120_000
MIN_PBKDF2_ITERS = 1_000
MAX_PBKDF2_ITERS = 1_000_000  # Local CPU/resource ceiling; not a client wire constraint.
PBKDF2_SALT_BYTES = 16
PBKDF2_HASH_BYTES = 32
MAX_PASSWORD_BYTES = 32  # C->S 1003 @85 char[33] password (mgr+1457, sub_7117B0 L386118)
DB_FILE_MODE = 0o600  # POSIX: account hashes/tickets and SQLite sidecars are owner-only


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
    password: str, *, salt: Optional[bytes] = None, iterations: int = DEFAULT_PBKDF2_ITERS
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
        not isinstance(salt, bytes) or len(salt) != PBKDF2_SALT_BYTES
        or not isinstance(expected, bytes) or len(expected) != PBKDF2_HASH_BYTES
        or not isinstance(iterations, int) or isinstance(iterations, bool)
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
        digest = hashlib.pbkdf2_hmac(
            "sha256", raw, salt, iterations, dklen=PBKDF2_HASH_BYTES
        )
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

    histogram = tuple(sorted(
        iteration_counts.items(),
        key=lambda item: (item[0] == "<unparseable>", int(item[0]) if item[0] != "<unparseable>" else 0),
    ))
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
        ("Iteration values outside 1,000..1,000,000 or unparseable: "
         f"{invalid_iterations} (below={report.low_iterations}, above={report.high_iterations}, "
         f"unparseable={report.unparseable_iterations})"),
        f"Salt values not stored as exactly {PBKDF2_SALT_BYTES}B BLOB: {report.invalid_salts}",
        f"Digest values not stored as exactly {PBKDF2_HASH_BYTES}B BLOB: {report.invalid_digests}",
        "pw_iters distribution for stored hashes (after AccountStore int() conversion):",
    ]
    if report.iterations_histogram:
        lines.extend(f"  {iterations}: {count}" for iterations, count in report.iterations_histogram)
    else:
        lines.append("  (none)")
    if report.incompatible_hashes:
        lines.append("STATUS: incompatible stored hashes require administrator password resets")
    elif report.hashed_accounts:
        lines.append("STATUS: all stored hashes pass the current local format/work-factor policy")
    else:
        lines.append("STATUS: no stored password hashes to validate")
    return "\n".join(lines)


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
                self.path, timeout=DB_TIMEOUT_SEC, isolation_level=None, check_same_thread=False
            )
            try:
                conn.row_factory = sqlite3.Row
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
                with conn:
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES ('schema_version', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (SCHEMA_VERSION,),
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO meta(key, value) VALUES ('next_uid', ?)",
                        (INITIAL_ACCOUNT_UID,),
                    )
                    conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('next_char_id', 1)")
                    conn.execute(
                        "INSERT OR IGNORE INTO meta(key, value) VALUES ('next_item_uid', ?)",
                        (INITIAL_ITEM_UID,),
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
        """In-place v1 -> v2 migration (F-23 COLLATE NOCASE rebuild + char v2 columns)."""
        if ver >= SCHEMA_VERSION and not self._needs_nocase_rebuild(conn):
            return
        if self._needs_nocase_rebuild(conn):
            LOG.info("migrating accounts/characters tables to COLLATE NOCASE (F-23)")
            # Detect pre-existing case-variant duplicates before rebuilding UNIQUE/PK tables.
            dup_accts = conn.execute(
                "SELECT LOWER(name) AS k, COUNT(*) AS n FROM accounts GROUP BY k HAVING n > 1"
            ).fetchall()
            if dup_accts:
                raise RuntimeError(
                    "cannot migrate to case-insensitive accounts: colliding account names "
                    + ", ".join(str(r["k"]) for r in dup_accts[:5])
                )
            dup_chars = conn.execute(
                "SELECT LOWER(name) AS k, COUNT(*) AS n FROM characters GROUP BY k HAVING n > 1"
            ).fetchall()
            if dup_chars:
                raise RuntimeError(
                    "cannot migrate to case-insensitive characters: colliding character names "
                    + ", ".join(str(r["k"]) for r in dup_chars[:5])
                )
            a_cols = [r[1] for r in conn.execute("PRAGMA table_info(accounts)").fetchall()]
            c_cols = [r[1] for r in conn.execute("PRAGMA table_info(characters)").fetchall()]
            a_list = ", ".join(a_cols)
            c_list = ", ".join(c_cols)
            conn.execute("PRAGMA foreign_keys = OFF")
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("ALTER TABLE characters RENAME TO characters_v1")
                conn.execute("ALTER TABLE accounts RENAME TO accounts_v1")
                # NOTE: executescript() implicitly COMMITs; run DDL one-by-one inside BEGIN.
                for stmt in _SCHEMA.split(";"):
                    if stmt.strip():
                        conn.execute(stmt)
                conn.execute(f"INSERT INTO accounts({a_list}) SELECT {a_list} FROM accounts_v1")
                conn.execute(f"INSERT INTO characters({c_list}) SELECT {c_list} FROM characters_v1")
                conn.execute("DROP TABLE characters_v1")
                conn.execute("DROP TABLE accounts_v1")
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.execute("PRAGMA foreign_keys = ON")
        existing = {r[1] for r in conn.execute("PRAGMA table_info(characters)").fetchall()}
        with conn:
            for col, decl in _CHAR_V2_COLUMNS.items():
                if col not in existing:
                    conn.execute(f"ALTER TABLE characters ADD COLUMN {col} {decl}")
            conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES ('next_item_uid', ?)",
                (INITIAL_ITEM_UID,),
            )

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                if self.path != ":memory:":
                    try:
                        self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    except sqlite3.Error:
                        pass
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
            with conn:
                row = conn.execute("SELECT value FROM meta WHERE key='next_uid'").fetchone()
                cur = max(
                    int(row[0]) if row else INITIAL_ACCOUNT_UID, floor, INITIAL_ACCOUNT_UID
                )
                conn.execute("UPDATE meta SET value=? WHERE key='next_uid'", (cur + 1,))
                return cur

    def reserve_char_id(self, floor: int = 1) -> int:
        with self._lock:
            conn = self._require()
            with conn:
                row = conn.execute("SELECT value FROM meta WHERE key='next_char_id'").fetchone()
                cur = max(int(row[0]) if row else 1, floor)
                conn.execute("UPDATE meta SET value=? WHERE key='next_char_id'", (cur + 1,))
                return cur

    def reserve_item_uid(self, floor: int = INITIAL_ITEM_UID) -> int:
        with self._lock:
            conn = self._require()
            with conn:
                row = conn.execute("SELECT value FROM meta WHERE key='next_item_uid'").fetchone()
                cur = max(int(row[0]) if row else INITIAL_ITEM_UID, floor, INITIAL_ITEM_UID)
                conn.execute("UPDATE meta SET value=? WHERE key='next_item_uid'", (cur + 1,))
                return cur

    def counters(self) -> tuple[int, int]:
        with self._lock:
            conn = self._require()
            rows = dict(
                conn.execute("SELECT key, value FROM meta WHERE key IN ('next_uid','next_char_id')").fetchall()
            )
            return int(rows.get("next_uid", INITIAL_ACCOUNT_UID)), int(rows.get("next_char_id", 1))

    # -- Load / save --------------------------------------------------------

    def load_all(self) -> list[dict[str, Any]]:
        """Return raw account dicts (with 'characters' list); fs_server builds AccountSession."""
        cat = load_catalog()
        with self._lock:
            conn = self._require()
            r_next = conn.execute("SELECT value FROM meta WHERE key='next_item_uid'").fetchone()
            cur_iuid = max(int(r_next[0]) if r_next else INITIAL_ITEM_UID, INITIAL_ITEM_UID)
            seen_global_uids: set[int] = set()

            def _mint() -> int:
                nonlocal cur_iuid
                while cur_iuid in seen_global_uids:
                    cur_iuid += 1
                uid = cur_iuid
                seen_global_uids.add(uid)
                cur_iuid += 1
                return uid

            def _json_ints(row: sqlite3.Row, columns: set[str], col: str) -> list[int]:
                if col not in columns:
                    return []
                try:
                    val = json.loads(row[col] or "[]")
                    return [int(x) for x in val] if isinstance(val, list) else []
                except (ValueError, TypeError):
                    return []

            normalized_owned: list[tuple[int, str]] = []
            chars_by_acct: dict[str, list[sqlite3.Row]] = {}
            for crow in conn.execute("SELECT * FROM characters ORDER BY account, slot"):
                chars_by_acct.setdefault(crow["account"].casefold(), []).append(crow)
            out: list[dict[str, Any]] = []
            for arow in conn.execute("SELECT * FROM accounts ORDER BY uid"):
                chars = []
                for crow in chars_by_acct.get(arow["name"].casefold(), []):
                    ctype = int(crow["char_type"])
                    if not 1 <= ctype <= 5:
                        LOG.warning("char %r invalid char_type=%d -> 1", crow["name"], ctype)
                        ctype = 1
                    ckeys = set(crow.keys())
                    owned: Optional[tuple[OwnedItem, ...]] = None
                    reminted = False
                    had_owned_json = "owned_items_json" in ckeys
                    raw_owned: list[Any] = []
                    if had_owned_json:
                        try:
                            raw_owned = json.loads(crow["owned_items_json"] or "[]")
                        except (ValueError, TypeError):
                            raw_owned = []
                        if raw_owned:
                            tmp: list[OwnedItem] = []
                            for entry in raw_owned:
                                if not isinstance(entry, (list, tuple)) or len(entry) < 3:
                                    continue
                                code, iuid, eq = int(entry[0]), int(entry[1]), bool(entry[2])
                                per = int(entry[3]) if len(entry) > 3 else 0
                                cat_t = int(entry[4]) if len(entry) > 4 else 0
                                locked = bool(int(entry[5])) if len(entry) > 5 else False
                                if code not in cat.items and code not in SPECIAL_EFFECT_ITEMS:
                                    continue
                                # Re-mint v1 synthetic (<100k) or cross-character duplicate UIDs;
                                # never drop an owned item just because its legacy UID collided.
                                if iuid < INITIAL_ITEM_UID or iuid in seen_global_uids:
                                    iuid = _mint()
                                    reminted = True
                                else:
                                    seen_global_uids.add(iuid)
                                    cur_iuid = max(cur_iuid, iuid + 1)
                                tmp.append(OwnedItem(code, iuid, eq, max(0, per), cat_t, locked))
                            owned = tuple(tmp)
                    if owned is None:
                        try:
                            raw_items = json.loads(crow["items_json"] or "[]")
                            items = filter_known_items((int(x) for x in raw_items), ctype)
                        except (ValueError, TypeError) as exc:
                            LOG.warning("char %r bad items_json, falling back to starter outfit: %s",
                                        crow["name"], exc)
                            items = default_items(ctype)
                        # Mint globally unique UIDs from meta.next_item_uid (never char_id*1000,
                        # which collided with INITIAL_ITEM_UID=100_000 at char_id=100).
                        owned = tuple(OwnedItem(c, _mint(), True) for c in items)

                    if owned is not None and (not had_owned_json or reminted or not raw_owned):
                        normalized_owned.append((
                            int(crow["char_id"]),
                            json.dumps(
                                [[o.item_code, o.item_uid, int(o.equipped), o.period_sec, o.created_at,
                                  int(o.locked)] for o in owned],
                                separators=(",", ":"),
                            ),
                        ))

                    learned_pairs: list[tuple[int, int]] = []
                    if "learned_skills_json" in ckeys:
                        try:
                            for pr in json.loads(crow["learned_skills_json"] or "[]"):
                                if isinstance(pr, (list, tuple)) and len(pr) == 2:
                                    t, sid = int(pr[0]), int(pr[1])
                                    if cat.get_skill(t, sid) is not None:
                                        learned_pairs.append((t, sid))
                        except (ValueError, TypeError):
                            pass
                    learned_set = set(learned_pairs)
                    equip_pairs: list[tuple[int, int, int]] = []
                    if "equipped_skills_json" in ckeys:
                        try:
                            for tr in json.loads(crow["equipped_skills_json"] or "[]"):
                                if isinstance(tr, (list, tuple)) and len(tr) == 3:
                                    t, sid, sl = int(tr[0]), int(tr[1]), int(tr[2])
                                    if (t, sid) in learned_set and 0 <= sl < 40:
                                        equip_pairs.append((t, sid, sl))
                        except (ValueError, TypeError):
                            pass

                    raw_bp = int(crow["bp"]) if "bp" in ckeys else -1
                    raw_sp = int(crow["sp"]) if "sp" in ckeys else -1
                    ch_bp = raw_bp if raw_bp >= 0 else max(0, int(arow["points"]))
                    ch_sp = raw_sp if raw_sp >= 0 else max(0, int(arow["cash"]))
                    chars.append(CharSummary(
                        char_id=int(crow["char_id"]),
                        name=str(crow["name"]),
                        level=max(1, min(MAX_CHAR_LEVEL, int(crow["level"]))),
                        char_type=ctype,
                        face=max(0, int(crow["face"])),
                        height=int(crow["height"]),
                        position=int(crow["position"]),
                        owned_items=owned,
                        bp=ch_bp,
                        sp=ch_sp,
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
                        learned_skills=tuple(learned_pairs),
                        equipped_skills=tuple(equip_pairs),
                        stat_totals=tuple(_json_ints(crow, ckeys, "stat_totals_json")[:14]),
                        stats22=tuple(_json_ints(crow, ckeys, "stats22_json")[:22]),
                    ))
                ticket = str(arow["ticket"] or "").encode("ascii", errors="ignore")[:36]
                sel = max(0, int(arow["selected_char"]))
                cur_ch = chars[min(sel, len(chars) - 1)] if chars else None
                out.append({
                    "account": str(arow["name"]),
                    "uid": int(arow["uid"]),
                    "ticket": ticket or secrets.token_hex(18).upper().encode("ascii"),
                    "chars": chars,
                    "selected_char": sel,
                    "points": cur_ch.bp if cur_ch is not None else max(0, int(arow["points"])),
                    "cash": cur_ch.sp if cur_ch is not None else max(0, int(arow["cash"])),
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
                })
            if normalized_owned or cur_iuid > (int(r_next[0]) if r_next else INITIAL_ITEM_UID):
                with conn:
                    for cid_n, payload_n in normalized_owned:
                        conn.execute(
                            "UPDATE characters SET owned_items_json=? WHERE char_id=?",
                            (payload_n, cid_n),
                        )
                    if cur_iuid > (int(r_next[0]) if r_next else INITIAL_ITEM_UID):
                        conn.execute("UPDATE meta SET value=? WHERE key='next_item_uid'", (cur_iuid,))
            return out

    def load_acl(self, name: str) -> Optional[dict[str, Any]]:
        """Read auth/ACL columns (pw_*, is_gm, banned, ban_reason) so external admin CLI edits
        (server.storage passwd/ban/gm) take effect on the next login / GM check without restart."""
        with self._lock:
            row = self._require().execute(
                "SELECT pw_salt, pw_hash, pw_iters, is_gm, banned, ban_reason "
                "FROM accounts WHERE name=?", (name,),
            ).fetchone()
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

    def save_account(self, acct: "AccountSession", *, touch_auth: bool = False) -> None:
        """Upsert account + characters atomically.

        Routine gameplay flushes (touch_auth=False) NEVER overwrite pw_*/is_gm/banned on an
        existing row, so a dirty in-memory session cannot clobber a concurrent admin CLI edit.
        F-28: touch_auth=False ALSO leaves `ticket` untouched on an existing row (only a fresh
        login/auth update rotates the persisted ticket).
        """
        if not self.enabled:
            return
        selected = min(max(acct.selected_char, 0), max(0, len(acct.chars) - 1))
        cur_ch = acct.current_char()
        acct_points = cur_ch.bp if cur_ch is not None else acct.points
        acct_cash = cur_ch.sp if cur_ch is not None else acct.cash
        max_cid = max((c.char_id for c in acct.chars), default=0)
        max_iuid = max(
            (o.item_uid for c in acct.chars for o in (c.owned_items or ())), default=0
        )
        ticket_str = bytes(acct.ticket).split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        with self._lock:
            conn = self._require()
            with conn:
                if touch_auth:
                    cur = conn.execute(
                        """
                        UPDATE accounts SET uid=?, ticket=?, pw_salt=?, pw_hash=?, pw_iters=?,
                            selected_char=?, points=?, cash=?, trophies=?, champion_count=?,
                            is_gm=?, banned=?, ban_reason=?, last_login=?
                        WHERE name=?
                        """,
                        (
                            acct.uid, ticket_str, acct.pw_salt, acct.pw_hash, acct.pw_iters,
                            selected, acct_points, acct_cash, acct.trophies, acct.champion_count,
                            1 if acct.is_gm else 0, 1 if acct.banned else 0, acct.ban_reason,
                            acct.last_login, acct.account,
                        ),
                    )
                else:
                    cur = conn.execute(
                        """
                        UPDATE accounts SET uid=?, selected_char=?, points=?, cash=?,
                            trophies=?, champion_count=?, last_login=?
                        WHERE name=?
                        """,
                        (
                            acct.uid, selected, acct_points, acct_cash,
                            acct.trophies, acct.champion_count, acct.last_login, acct.account,
                        ),
                    )
                if cur.rowcount == 0:
                    conn.execute(
                        """
                        INSERT INTO accounts(
                            name, uid, ticket, pw_salt, pw_hash, pw_iters, selected_char,
                            points, cash, trophies, champion_count, is_gm, banned, ban_reason,
                            created_at, last_login
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            acct.account, acct.uid, ticket_str,
                            acct.pw_salt, acct.pw_hash, acct.pw_iters, selected,
                            acct_points, acct_cash, acct.trophies, acct.champion_count,
                            1 if acct.is_gm else 0, 1 if acct.banned else 0, acct.ban_reason,
                            acct.created_at, acct.last_login,
                        ),
                    )
                keep_ids = [c.char_id for c in acct.chars]
                if keep_ids:
                    marks = ",".join("?" for _ in keep_ids)
                    conn.execute(
                        f"DELETE FROM characters WHERE account=? AND char_id NOT IN ({marks})",
                        (acct.account, *keep_ids),
                    )
                else:
                    conn.execute("DELETE FROM characters WHERE account=?", (acct.account,))
                for slot, ch in enumerate(acct.chars):
                    owned_rows = [
                        [o.item_code, o.item_uid, 1 if o.equipped else 0, o.period_sec,
                         o.created_at, 1 if o.locked else 0]
                        for o in (ch.owned_items or ())
                    ]
                    conn.execute(
                        """
                        INSERT INTO characters(
                            char_id, account, slot, name, level, char_type, face, height,
                            position, items_json, bp, sp, exp, wins, losses, season_wins,
                            season_losses, season, season_points, play_time_sec, skin, extra_slots,
                            owned_items_json, learned_skills_json, equipped_skills_json,
                            stat_totals_json, stats22_json
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                        ON CONFLICT(char_id) DO UPDATE SET
                            account=excluded.account, slot=excluded.slot, name=excluded.name,
                            level=excluded.level, char_type=excluded.char_type, face=excluded.face,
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
                            ch.char_id, acct.account, slot, ch.name, ch.level, ch.char_type,
                            ch.face, ch.height, ch.position, json.dumps(list(ch.items or ())),
                            ch.bp, ch.sp, ch.exp, ch.wins, ch.losses, ch.season_wins,
                            ch.season_losses, ch.season, ch.points, ch.play_time_sec, ch.skin,
                            ch.extra_slots, json.dumps(owned_rows),
                            json.dumps([list(x) for x in ch.learned_skills]),
                            json.dumps([list(x) for x in ch.equipped_skills]),
                            json.dumps(list(ch.stat_totals)), json.dumps(list(ch.stats22)),
                        ),
                    )
                conn.execute(
                    "UPDATE meta SET value=MAX(value, ?) WHERE key='next_uid'", (acct.uid + 1,)
                )
                conn.execute(
                    "UPDATE meta SET value=MAX(value, ?) WHERE key='next_char_id'", (max_cid + 1,)
                )
                if max_iuid:
                    conn.execute(
                        "UPDATE meta SET value=MAX(value, ?) WHERE key='next_item_uid'",
                        (max_iuid + 1,),
                    )

    def delete_account(self, name: str) -> bool:
        with self._lock:
            conn = self._require()
            with conn:
                cur = conn.execute("DELETE FROM accounts WHERE name=?", (name,))
                return cur.rowcount > 0

    # -- Admin helpers (CLI / GM tools) --------------------------------------

    def set_password(self, name: str, password: str, iterations: int = DEFAULT_PBKDF2_ITERS) -> bool:
        salt, digest, iters = hash_password(password, iterations=iterations)
        with self._lock:
            conn = self._require()
            with conn:
                cur = conn.execute(
                    "UPDATE accounts SET pw_salt=?, pw_hash=?, pw_iters=? WHERE name=?",
                    (salt, digest, iters, name),
                )
                return cur.rowcount > 0

    def set_ban(self, name: str, banned: bool, reason: str = "") -> bool:
        with self._lock:
            conn = self._require()
            with conn:
                cur = conn.execute(
                    "UPDATE accounts SET banned=?, ban_reason=? WHERE name=?",
                    (1 if banned else 0, reason if banned else "", name),
                )
                return cur.rowcount > 0

    def set_gm(self, name: str, is_gm: bool) -> bool:
        with self._lock:
            conn = self._require()
            with conn:
                cur = conn.execute(
                    "UPDATE accounts SET is_gm=? WHERE name=?", (1 if is_gm else 0, name)
                )
                return cur.rowcount > 0

    def account_exists(self, name: str) -> bool:
        with self._lock:
            row = self._require().execute(
                "SELECT 1 FROM accounts WHERE name=? COLLATE NOCASE", (name,)
            ).fetchone()
            return row is not None

    def char_name_taken(self, name: str, *, exclude_char_id: int = 0) -> bool:
        """Global case-insensitive character-name check (F-23 / M-16)."""
        with self._lock:
            row = self._require().execute(
                "SELECT 1 FROM characters WHERE name=? COLLATE NOCASE AND char_id!=?",
                (name, exclude_char_id),
            ).fetchone()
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


def _build_cli() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="FreeStyle server account database tool (M-14)")
    ap.add_argument("--db", default=os.path.join("server", "data", "fs_server.db"),
                    help="SQLite DB path (default: server/data/fs_server.db)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser(
        "audit-passwords",
        help="read-only report of stored password hashes; SQLite may create a WAL -shm index",
    )
    sub.add_parser("list", help="list accounts")
    p_pw = sub.add_parser("passwd", help="set or reset an account password (PBKDF2-HMAC-SHA256)")
    p_pw.add_argument("account")
    p_pw.add_argument("--create", action="store_true", help="create the account if it does not exist")
    p_pw.add_argument(
        "--password-stdin", action="store_true",
        help="read one password line from non-terminal stdin (never put it in argv)",
    )
    p_pw.add_argument(
        "--iterations", type=int, default=DEFAULT_PBKDF2_ITERS, metavar="N",
        help=f"PBKDF2-HMAC-SHA256 iterations for the new hash (default: {DEFAULT_PBKDF2_ITERS}; "
             f"clamped to min {MIN_PBKDF2_ITERS}; max {MAX_PBKDF2_ITERS})",
    )
    p_ban = sub.add_parser("ban", help="suspend an account")
    p_ban.add_argument("account")
    p_ban.add_argument(
        "--reason-stdin", action="store_true",
        help="read one ban-reason line from non-terminal stdin (never put it in argv)",
    )
    p_unban = sub.add_parser("unban", help="lift suspension")
    p_unban.add_argument("account")
    p_gm = sub.add_parser("gm", help="grant or revoke persistent GM flag")
    p_gm.add_argument("account")
    p_gm.add_argument("--revoke", action="store_true")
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
                print(f"{a['uid']:>6}  {a['account']:<24} BP={a['points']} SP={a['cash']} "
                      f"[{','.join(flags)}] {names}")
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
                    account=args.account, uid=uid,
                    ticket=secrets.token_hex(18).upper().encode("ascii"),
                    chars=[CharSummary(
                        char_id=cid, name=cname,
                        bp=DEFAULT_NEW_CHAR_BP, sp=DEFAULT_NEW_CHAR_SP,
                    )],
                    pw_salt=salt, pw_hash=digest, pw_iters=iters,
                )
                store.save_account(acct, touch_auth=True)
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
    finally:
        store.close()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
