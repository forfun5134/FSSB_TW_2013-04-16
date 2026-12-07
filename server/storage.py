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

Management CLI (no password on argv unless --password is explicitly passed):
  python3 -m server.storage --db server/data/fs_server.db list
  python3 -m server.storage --db server/data/fs_server.db passwd <account> [--create] [--password PW]
  python3 -m server.storage --db server/data/fs_server.db ban <account> [--reason TEXT]
  python3 -m server.storage --db server/data/fs_server.db unban <account>
  python3 -m server.storage --db server/data/fs_server.db gm <account> [--revoke]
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
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from server.protocol import (
    ENCODING,
    CharSummary,
    filter_known_items,
    truncate_cp950_bytes,
    validate_account_name,
)

if TYPE_CHECKING:
    from server.fs_server import AccountSession

LOG = logging.getLogger("fs_storage")

SCHEMA_VERSION = 1
DEFAULT_PBKDF2_ITERS = 120_000
MIN_PBKDF2_ITERS = 1_000
MAX_PASSWORD_BYTES = 32  # C->S 1003 @85 char[33] password (mgr+1457, sub_7117B0 L386118)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
    name           TEXT PRIMARY KEY,
    uid            INTEGER NOT NULL UNIQUE,
    ticket         TEXT NOT NULL DEFAULT '',
    pw_salt        BLOB NOT NULL DEFAULT X'',
    pw_hash        BLOB NOT NULL DEFAULT X'',
    pw_iters       INTEGER NOT NULL DEFAULT 0,
    selected_char  INTEGER NOT NULL DEFAULT 0,
    points         INTEGER NOT NULL DEFAULT 10000,
    cash           INTEGER NOT NULL DEFAULT 10000,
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
    account    TEXT NOT NULL REFERENCES accounts(name) ON DELETE CASCADE,
    slot       INTEGER NOT NULL,
    name       TEXT NOT NULL UNIQUE,
    level      INTEGER NOT NULL DEFAULT 1,
    char_type  INTEGER NOT NULL DEFAULT 1,
    face       INTEGER NOT NULL DEFAULT 0,
    height     INTEGER NOT NULL DEFAULT 180,
    position   INTEGER NOT NULL DEFAULT 0,
    items_json TEXT NOT NULL DEFAULT '[]',
    extra_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(account, slot)
);
CREATE INDEX IF NOT EXISTS idx_characters_account ON characters(account, slot);
"""


def password_bytes(password: str) -> bytes:
    """Encode password as CP950 (matching the client's char[33] @85 buffer), max 32B."""
    raw = password.encode(ENCODING, errors="replace")
    if len(raw) > MAX_PASSWORD_BYTES:
        raise ValueError(f"password exceeds {MAX_PASSWORD_BYTES} CP950 bytes")
    return raw


def hash_password(
    password: str, *, salt: Optional[bytes] = None, iterations: int = DEFAULT_PBKDF2_ITERS
) -> tuple[bytes, bytes, int]:
    iters = max(MIN_PBKDF2_ITERS, int(iterations))
    raw = password_bytes(password)
    if not raw:
        raise ValueError("password must not be empty")
    if salt is None:
        salt = secrets.token_bytes(16)
    elif len(salt) < 16:
        raise ValueError("salt must be >= 16 bytes")
    digest = hashlib.pbkdf2_hmac("sha256", raw, salt, iters, dklen=32)
    return salt, digest, iters


def verify_password(password: str, salt: bytes, expected: bytes, iterations: int) -> bool:
    if not salt or not expected or iterations <= 0:
        return False
    try:
        # H-10: share password_bytes() strict >32B rejection with hash_password (never
        # silently truncate to 32B during verification).
        raw = password_bytes(password)
    except Exception:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", raw, salt, int(iterations), dklen=len(expected))
    return hmac.compare_digest(digest, expected)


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
        if not self.path or self._conn is not None:
            return
        if self.path != ":memory:":
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        if self.path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
        with self._lock:
            conn.executescript(_SCHEMA)
            row = conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
            if row is not None and int(row[0]) > SCHEMA_VERSION:
                conn.close()
                raise RuntimeError(
                    f"database schema v{row[0]} is newer than supported v{SCHEMA_VERSION}"
                )
            with conn:
                conn.execute(
                    "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)",
                    (SCHEMA_VERSION,),
                )
                conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('next_uid', 1001)")
                conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('next_char_id', 1)")
        self._conn = conn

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

    def reserve_uid(self, floor: int = 1001) -> int:
        with self._lock:
            conn = self._require()
            with conn:
                row = conn.execute("SELECT value FROM meta WHERE key='next_uid'").fetchone()
                cur = max(int(row[0]) if row else 1001, floor)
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

    def counters(self) -> tuple[int, int]:
        with self._lock:
            conn = self._require()
            rows = dict(
                conn.execute("SELECT key, value FROM meta WHERE key IN ('next_uid','next_char_id')").fetchall()
            )
            return int(rows.get("next_uid", 1001)), int(rows.get("next_char_id", 1))

    # -- Load / save --------------------------------------------------------

    def load_all(self) -> list[dict[str, Any]]:
        """Return raw account dicts (with 'characters' list); fs_server builds AccountSession."""
        with self._lock:
            conn = self._require()
            chars_by_acct: dict[str, list[sqlite3.Row]] = {}
            for crow in conn.execute("SELECT * FROM characters ORDER BY account, slot"):
                chars_by_acct.setdefault(crow["account"], []).append(crow)
            out: list[dict[str, Any]] = []
            for arow in conn.execute("SELECT * FROM accounts ORDER BY uid"):
                chars = []
                for crow in chars_by_acct.get(arow["name"], []):
                    try:
                        raw_items = json.loads(crow["items_json"] or "[]")
                        items = filter_known_items(int(x) for x in raw_items)
                    except (ValueError, TypeError) as exc:
                        LOG.warning("char %r bad items_json, falling back to starter outfit: %s",
                                    crow["name"], exc)
                        items = None
                    ctype = int(crow["char_type"])
                    if not 1 <= ctype <= 5:
                        LOG.warning("char %r invalid char_type=%d -> 1", crow["name"], ctype)
                        ctype = 1
                    chars.append(CharSummary(
                        char_id=int(crow["char_id"]),
                        name=str(crow["name"]),
                        level=max(1, min(99, int(crow["level"]))),
                        char_type=ctype,
                        face=max(0, int(crow["face"])),
                        height=int(crow["height"]),
                        position=int(crow["position"]),
                        items=items,
                    ))
                ticket = str(arow["ticket"] or "").encode("ascii", errors="ignore")[:36]
                out.append({
                    "account": str(arow["name"]),
                    "uid": int(arow["uid"]),
                    "ticket": ticket or secrets.token_hex(18).upper().encode("ascii"),
                    "chars": chars,
                    "selected_char": max(0, int(arow["selected_char"])),
                    "points": max(0, int(arow["points"])),
                    "cash": max(0, int(arow["cash"])),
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
        """
        if not self.enabled:
            return
        selected = min(max(acct.selected_char, 0), max(0, len(acct.chars) - 1))
        max_cid = max((c.char_id for c in acct.chars), default=0)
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
                            selected, acct.points, acct.cash, acct.trophies, acct.champion_count,
                            1 if acct.is_gm else 0, 1 if acct.banned else 0, acct.ban_reason,
                            acct.last_login, acct.account,
                        ),
                    )
                else:
                    cur = conn.execute(
                        """
                        UPDATE accounts SET uid=?, ticket=?, selected_char=?, points=?, cash=?,
                            trophies=?, champion_count=?, last_login=?
                        WHERE name=?
                        """,
                        (
                            acct.uid, ticket_str, selected, acct.points, acct.cash,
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
                            acct.points, acct.cash, acct.trophies, acct.champion_count,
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
                    conn.execute(
                        """
                        INSERT INTO characters(
                            char_id, account, slot, name, level, char_type, face, height,
                            position, items_json
                        ) VALUES (?,?,?,?,?,?,?,?,?,?)
                        ON CONFLICT(char_id) DO UPDATE SET
                            account=excluded.account, slot=excluded.slot, name=excluded.name,
                            level=excluded.level, char_type=excluded.char_type, face=excluded.face,
                            height=excluded.height, position=excluded.position,
                            items_json=excluded.items_json
                        """,
                        (
                            ch.char_id, acct.account, slot, ch.name, ch.level, ch.char_type,
                            ch.face, ch.height, ch.position, json.dumps(list(ch.items or ())),
                        ),
                    )
                conn.execute(
                    "UPDATE meta SET value=MAX(value, ?) WHERE key='next_uid'", (acct.uid + 1,)
                )
                conn.execute(
                    "UPDATE meta SET value=MAX(value, ?) WHERE key='next_char_id'", (max_cid + 1,)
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
            row = self._require().execute("SELECT 1 FROM accounts WHERE name=?", (name,)).fetchone()
            return row is not None

    def unique_char_name(self, base: str) -> str:
        """Collision-free <=14-byte CP950 character name across the whole DB (matches fs_server)."""
        with self._lock:
            taken = {
                str(r[0]) for r in self._require().execute("SELECT name FROM characters").fetchall()
            }
        if base not in taken:
            return base
        base_raw = base.encode(ENCODING, errors="replace")
        for i in range(2, 1000):
            suffix = str(i)
            prefix = truncate_cp950_bytes(base_raw, 14 - len(suffix)).decode(ENCODING)
            cand = f"{prefix}{suffix}"
            if cand not in taken:
                return cand
        raise RuntimeError(f"could not allocate a unique character name for {base!r}")


def _build_cli() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="FreeStyle server account database tool (M-14)")
    ap.add_argument("--db", default=os.path.join("server", "data", "fs_server.db"),
                    help="SQLite DB path (default: server/data/fs_server.db)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list accounts")
    p_pw = sub.add_parser("passwd", help="set or reset an account password (PBKDF2-HMAC-SHA256)")
    p_pw.add_argument("account")
    p_pw.add_argument("--create", action="store_true", help="create the account if it does not exist")
    p_pw.add_argument("--password", help="password (omit to prompt securely via getpass)")
    p_pw.add_argument("--iterations", type=int, default=DEFAULT_PBKDF2_ITERS)
    p_ban = sub.add_parser("ban", help="suspend an account")
    p_ban.add_argument("account")
    p_ban.add_argument("--reason", default="帳號已停權，請聯繫管理員。")
    p_unban = sub.add_parser("unban", help="lift suspension")
    p_unban.add_argument("account")
    p_gm = sub.add_parser("gm", help="grant or revoke persistent GM flag")
    p_gm.add_argument("account")
    p_gm.add_argument("--revoke", action="store_true")
    return ap


def main(argv: Optional[list[str]] = None) -> int:
    args = _build_cli().parse_args(argv)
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
            pw = args.password
            if pw is None:
                pw = getpass.getpass(f"New password for {args.account}: ")
                if getpass.getpass("Confirm password: ") != pw:
                    print("error: passwords do not match")
                    return 2
            if not store.account_exists(args.account):
                if not args.create:
                    print(f"error: account {args.account!r} not found (pass --create to create)")
                    return 1
                from server.fs_server import AccountSession

                prob = validate_account_name(args.account)
                if prob is not None:
                    print(f"error: cannot create account {args.account!r}: {prob}")
                    return 2
                uid = store.reserve_uid()
                cid = store.reserve_char_id()
                salt, digest, iters = hash_password(pw, iterations=args.iterations)
                cname = store.unique_char_name(f"Player_{uid}")
                acct = AccountSession(
                    account=args.account, uid=uid,
                    ticket=secrets.token_hex(18).upper().encode("ascii"),
                    chars=[CharSummary(char_id=cid, name=cname)],
                    pw_salt=salt, pw_hash=digest, pw_iters=iters,
                )
                store.save_account(acct, touch_auth=True)
                print(f"created account {args.account!r} (uid={uid}, char_id={cid})")
                return 0
            if store.set_password(args.account, pw, iterations=args.iterations):
                print(f"password updated for {args.account!r}")
                return 0
        elif args.cmd == "ban":
            ok = store.set_ban(args.account, True, args.reason)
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
