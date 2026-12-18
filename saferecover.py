"""
saferecover - account recovery that is safe by default.

One object, a few calls. All five layers are ON by default:
  1. A fresh random code for every request, stored only as a hash,
     bound to one account, single use, short expiry.
  2. A lock per account: only one recovery at a time, even if
     many requests arrive in the same millisecond, from one server
     or from many servers.
  3. If the account has a trusted device (phone / passkey),
     that device must approve the reset.
  4. If there is no trusted device, the new password waits
     (default 24h). The owner gets a "This wasn't me" link
     that cancels everything.
  5. After the reset: all sessions end, and sensitive changes
     (email, payment) are frozen for a while (default 24h).

Storage:
  - SQLiteBackend("file.db")    one server, standard library only
  - PostgresBackend(connect)    many servers; works with psycopg 3,
                                psycopg2 or any DB-API driver that
                                uses %s placeholders
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Optional

GENERIC_MESSAGE = "If this email has an account, we sent a code to it."
OPEN_STATES = ("open", "waiting_device", "waiting_time")


@dataclass
class Config:
    code_ttl: int = 10 * 60               # code is valid for 10 minutes
    wait_without_device: int = 24 * 3600  # waiting period if no trusted device
    freeze_after_reset: int = 24 * 3600   # freeze sensitive changes after reset
    max_requests_per_hour: int = 5        # per account
    max_wrong_codes: int = 5              # wrong guesses before the request dies
    cancel_link_ttl: int = 72 * 3600      # "This wasn't me" link lifetime
    min_password_length: int = 10         # reject shorter new passwords
    max_requests_per_hour_ip: int = 20    # reset requests per IP
    max_confirms_per_hour_ip: int = 30    # code attempts per IP


@dataclass
class Hooks:
    """Your app plugs its own pieces in here."""
    find_user_id: Callable[[str], Optional[str]]          # email -> user id or None
    send_email: Callable[[str, str, str], None]           # (email, subject, body)
    set_password_hash: Callable[[str, str], None]         # (user_id, password_hash)
    end_all_sessions: Callable[[str], None]               # (user_id)
    has_trusted_device: Callable[[str], bool] = lambda uid: False
    ask_trusted_device: Callable[[str, str], None] = lambda uid, req_id: None
    hash_password: Callable[[str], str] = None   # defaults to scrypt below
    validate_password: Callable = None           # (password, email) -> raise WeakPassword


class RecoveryError(Exception):
    pass


class WeakPassword(RecoveryError):
    """Raised when the new password is too weak. Subclass of RecoveryError,
    so existing 'except RecoveryError' still catches it."""
    pass


# A small set of the most common / most leaked passwords. Not a full list;
# apps that want more can pass their own validate_password hook.
COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "1234567", "12345678",
    "123456789", "1234567890", "12345", "111111", "123123", "qwerty",
    "qwerty123", "abc123", "iloveyou", "admin", "welcome", "monkey",
    "letmein", "dragon", "sunshine", "princess", "football", "000000",
    "passw0rd", "p@ssw0rd", "changeme", "secret", "login", "master",
}


def default_validate_password(password, email=None, min_length=10):
    if len(password) < min_length:
        raise WeakPassword(f"Password must be at least {min_length} characters.")
    low = password.lower()
    if low in COMMON_PASSWORDS:
        raise WeakPassword("This password is too common. Choose another.")
    if email:
        local = email.split("@", 1)[0].lower()
        if len(local) >= 3 and local in low:
            raise WeakPassword("Password must not contain your email name.")


def _h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def hash_password(password: str) -> str:
    """scrypt; the plain password is never stored, not even while waiting."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return "scrypt$" + salt.hex() + "$" + dk.hex()


def check_password(password: str, stored: str) -> bool:
    _, salt, dk = stored.split("$")
    new = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1)
    return hmac.compare_digest(new.hex(), dk)


# =====================================================================
# Storage backends
# =====================================================================

class _Tx:
    """A transaction. SQL is written with ? placeholders."""

    def __init__(self, backend, conn):
        self.b, self.conn = backend, conn

    def q(self, sql, params=()):
        return self.b._run(self.conn, sql, params)

    def one(self, sql, params=()):
        rows = self.q(sql, params)
        return rows[0] if rows else None

    def lock_account(self, user_id):
        self.b._lock_account(self, user_id)


class _Backend:
    real_type = "REAL"
    for_update = ""
    skip_locked = ""

    def schema(self):
        r = self.real_type
        return [
            f"""CREATE TABLE IF NOT EXISTS requests (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                email TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                cancel_hash TEXT NOT NULL UNIQUE,
                created {r} NOT NULL,
                expires {r} NOT NULL,
                state TEXT NOT NULL,
                wrong_tries INTEGER NOT NULL DEFAULT 0,
                new_hash TEXT,
                apply_at {r})""",
            "CREATE INDEX IF NOT EXISTS idx_req_user ON requests(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_req_due ON requests(state, apply_at)",
            f"CREATE TABLE IF NOT EXISTS freezes (user_id TEXT PRIMARY KEY, until {r} NOT NULL)",
            f"CREATE TABLE IF NOT EXISTS log (at {r}, user_id TEXT, event TEXT)",
            f"CREATE TABLE IF NOT EXISTS ip_hits (ip TEXT, at {r} NOT NULL, kind TEXT)",
            "CREATE INDEX IF NOT EXISTS idx_ip ON ip_hits(ip, at)",
        ]

    @contextmanager
    def tx(self):
        conn = self._connect()
        try:
            self._begin(conn)
            t = _Tx(self, conn)
            try:
                yield t
            except BaseException:
                self._run(conn, "ROLLBACK")
                raise
            self._run(conn, "COMMIT")
        finally:
            conn.close()


class SQLiteBackend(_Backend):
    """One server. BEGIN IMMEDIATE takes the database write lock
    before any read, so check-then-act can never be split."""

    def __init__(self, path: str):
        self.path = path

    def _connect(self):
        c = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        c.execute("PRAGMA journal_mode=WAL")
        return c

    def _begin(self, conn):
        conn.execute("BEGIN IMMEDIATE")

    def _run(self, conn, sql, params=()):
        return conn.execute(sql, params).fetchall()

    def _lock_account(self, tx, user_id):
        pass   # the whole database is already locked


class PostgresBackend(_Backend):
    """Many servers. Locks only the one account (advisory lock),
    so different users never wait for each other.

        import psycopg
        backend = PostgresBackend(lambda: psycopg.connect(DSN))
    """
    real_type = "DOUBLE PRECISION"
    for_update = " FOR UPDATE"
    skip_locked = " FOR UPDATE SKIP LOCKED"

    def __init__(self, connect: Callable[[], object]):
        self.connect = connect

    def _connect(self):
        conn = self.connect()
        conn.autocommit = True      # we send BEGIN / COMMIT ourselves
        return conn

    def _begin(self, conn):
        self._run(conn, "BEGIN")

    def _run(self, conn, sql, params=()):
        cur = conn.cursor()
        try:
            cur.execute(sql.replace("?", "%s"), tuple(params) or None)
            return cur.fetchall() if cur.description else []
        finally:
            cur.close()

    def _lock_account(self, tx, user_id):
        # held until COMMIT/ROLLBACK, shared by every server on this DB
        tx.q("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))",
             ("saferecover:" + user_id,))


# =====================================================================
# The library
# =====================================================================

class SafeRecover:
    def __init__(self, backend, hooks: Hooks, config: Config | None = None,
                 clock: Callable[[], float] = time.time):
        if isinstance(backend, str):          # old style: a SQLite file path
            backend = SQLiteBackend(backend)
        self.db = backend
        self.hooks = hooks
        self.cfg = config or Config()
        self.now = clock
        with self.db.tx() as t:
            for stmt in self.db.schema():
                t.q(stmt)

    def _log(self, t, user_id, event):
        t.q("INSERT INTO log VALUES (?,?,?)", (self.now(), user_id, event))

    def _set_freeze(self, t, user_id, until):
        t.q("INSERT INTO freezes (user_id, until) VALUES (?,?) "
            "ON CONFLICT (user_id) DO UPDATE SET until = excluded.until",
            (user_id, until))

    # ---------- layer 1 + 2: request a code ----------

    def request_reset(self, email: str, ip: str = None) -> str:
        """Always returns the same message, so nobody can learn
        whether an email has an account."""
        email = email.strip().lower()
        user_id = self.hooks.find_user_id(email)
        if user_id is None:
            return GENERIC_MESSAGE

        code = None
        with self.db.tx() as t:
            t.lock_account(user_id)
            now = self.now()
            ip_ok = True
            if ip:
                t.q("INSERT INTO ip_hits (ip, at, kind) VALUES (?,?,'request')",
                    (ip, now))
                ip_hits = t.one("SELECT COUNT(*) FROM ip_hits WHERE ip=? AND "
                                "kind='request' AND at>?", (ip, now - 3600))[0]
                ip_ok = ip_hits <= self.cfg.max_requests_per_hour_ip
            active = t.one(
                "SELECT COUNT(*) FROM requests WHERE user_id=? AND state IN "
                "('open','waiting_device','waiting_time') AND expires>?",
                (user_id, now))[0]
            recent = t.one(
                "SELECT COUNT(*) FROM requests WHERE user_id=? AND created>?",
                (user_id, now - 3600))[0]
            if ip_ok and active == 0 and recent < self.cfg.max_requests_per_hour:
                # fresh secrets, local to THIS request only
                code = f"{secrets.randbelow(10**8):08d}"
                cancel = secrets.token_urlsafe(32)
                req_id = secrets.token_hex(8)
                t.q("INSERT INTO requests (id,user_id,email,code_hash,cancel_hash,"
                    "created,expires,state) VALUES (?,?,?,?,?,?,?,'open')",
                    (req_id, user_id, email, _h(req_id + code), _h(cancel),
                     now, now + self.cfg.code_ttl))
                self._log(t, user_id, "requested")

        if code is not None:
            self.hooks.send_email(
                email, "Your reset code",
                f"Request: {req_id}\nCode: {code}\n"
                f"Not you? Cancel: {cancel}")
        return GENERIC_MESSAGE

    # ---------- check the code, then layer 3 or 4 ----------

    def confirm(self, request_id: str, code: str, new_password: str,
                ip: str = None) -> str:
        # length / common-password check first (no DB, no account needed)
        if self.hooks.validate_password is not None:
            self.hooks.validate_password(new_password, None)
        else:
            default_validate_password(new_password, None, self.cfg.min_password_length)
        hasher = self.hooks.hash_password or hash_password
        new_hash = hasher(new_password)
        wrong = False
        with self.db.tx() as t:
            now = self.now()
            if ip:
                t.q("INSERT INTO ip_hits (ip, at, kind) VALUES (?,?,'confirm')",
                    (ip, now))
                ip_hits = t.one("SELECT COUNT(*) FROM ip_hits WHERE ip=? AND "
                                "kind='confirm' AND at>?", (ip, now - 3600))[0]
                if ip_hits > self.cfg.max_confirms_per_hour_ip:
                    raise RecoveryError("Too many attempts. Try again later.")
            row = t.one("SELECT user_id, code_hash, expires, state, wrong_tries, email "
                        "FROM requests WHERE id=?" + self.db.for_update, (request_id,))
            if not row or row[3] != "open" or now > row[2]:
                raise RecoveryError("Invalid request or code.")
            user_id, code_hash, _, _, tries, email = row
            # now we know the email: reject a password that contains it
            if email:
                low = new_password.lower()
                local = email.split("@", 1)[0].lower()
                if len(local) >= 3 and local in low:
                    raise WeakPassword("Password must not contain your email name.")
            if not hmac.compare_digest(code_hash, _h(request_id + code)):
                tries += 1
                t.q("UPDATE requests SET wrong_tries=?, state=? WHERE id=?",
                    (tries, "dead" if tries >= self.cfg.max_wrong_codes else "open",
                     request_id))
                self._log(t, user_id, "wrong_code")
                wrong = True          # commit the counter, then refuse
            else:
                if self.hooks.has_trusted_device(user_id):
                    state, apply_at = "waiting_device", None
                else:
                    state, apply_at = "waiting_time", now + self.cfg.wait_without_device
                t.q("UPDATE requests SET state=?, new_hash=?, apply_at=?, expires=? "
                    "WHERE id=?",
                    (state, new_hash, apply_at,
                     now + max(self.cfg.wait_without_device, self.cfg.code_ttl) + 3600,
                     request_id))
                self._log(t, user_id, state)
        if wrong:
            raise RecoveryError("Invalid request or code.")

        if state == "waiting_device":
            self.hooks.ask_trusted_device(user_id, request_id)
            self.hooks.send_email(email, "Approve on your phone",
                                  "Someone asked to reset your password. "
                                  "Approve it on your trusted device.")
            return "Approve this on your trusted device."
        self.hooks.send_email(email, "Password reset scheduled",
                              "Your password will change in 24 hours. "
                              "If this wasn't you, use the cancel link we sent.")
        return "Your new password will be active after the waiting period."

    # ---------- layer 3: trusted device approves ----------

    def approve_from_device(self, user_id: str, request_id: str) -> None:
        """Call this only after your app verified the device
        (passkey / Face ID / push approval)."""
        with self.db.tx() as t:
            row = t.one("SELECT user_id, state, expires, email FROM requests WHERE id=?"
                        + self.db.for_update, (request_id,))
            if not row or row[0] != user_id or row[1] != "waiting_device" \
                    or self.now() > row[2]:
                raise RecoveryError("Nothing to approve.")
            self._apply(t, request_id, user_id)
            email = row[3]
        self._after_reset(user_id, email)

    # ---------- layer 4: waiting period ends ----------

    def run_due(self, batch: int = 500) -> int:
        """Run this every few minutes (cron / scheduler).
        With PostgreSQL, many workers can run it at once safely."""
        done = []
        with self.db.tx() as t:
            rows = t.q("SELECT id, user_id, email FROM requests "
                       "WHERE state='waiting_time' AND apply_at<=? "
                       "ORDER BY apply_at LIMIT ?" + self.db.skip_locked,
                       (self.now(), batch))
            for req_id, user_id, email in rows:
                self._apply(t, req_id, user_id)
                done.append((user_id, email))
        for user_id, email in done:
            self._after_reset(user_id, email)
        return len(done)

    # ---------- layer 4: "This wasn't me" ----------

    def cancel(self, cancel_token: str) -> bool:
        user_id = None
        with self.db.tx() as t:
            row = t.one("SELECT user_id, created FROM requests WHERE cancel_hash=?",
                        (_h(cancel_token),))
            if row and self.now() <= row[1] + self.cfg.cancel_link_ttl:
                user_id = row[0]
                t.lock_account(user_id)
                t.q("UPDATE requests SET state='cancelled', new_hash=NULL "
                    "WHERE user_id=? AND state IN "
                    "('open','waiting_device','waiting_time')", (user_id,))
                self._log(t, user_id, "cancelled_by_owner")
        if user_id is None:
            return False
        self.hooks.end_all_sessions(user_id)
        return True

    # ---------- layer 5 ----------

    def _apply(self, t, request_id, user_id):
        pw_hash = t.one("SELECT new_hash FROM requests WHERE id=?", (request_id,))[0]
        self.hooks.set_password_hash(user_id, pw_hash)
        t.q("UPDATE requests SET state='done', new_hash=NULL WHERE id=?", (request_id,))
        self._set_freeze(t, user_id, self.now() + self.cfg.freeze_after_reset)
        self._log(t, user_id, "password_changed")

    def _after_reset(self, user_id, email):
        self.hooks.end_all_sessions(user_id)
        self.hooks.send_email(email, "Password changed",
                              "Your password was changed. All devices were "
                              "signed out. Email and payment changes are "
                              "locked for 24 hours.")

    def is_frozen(self, user_id: str) -> bool:
        """Ask this before changing email, phone or payment details."""
        with self.db.tx() as t:
            row = t.one("SELECT until FROM freezes WHERE user_id=?", (user_id,))
        return bool(row and row[0] > self.now())
