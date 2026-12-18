"""Tests: the attack from the post, plus every layer."""

import os
import re
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from saferecover import (SafeRecover, Hooks, Config, RecoveryError, WeakPassword,
                         GENERIC_MESSAGE, check_password,
                         SQLiteBackend, PostgresBackend)

PG_SOCKET = os.environ.get("PG_SOCKET", "/tmp/pg")


def _pg_connect():
    """Prefer psycopg over TCP (Windows and real servers). Fall back to the
    test-only unix-socket client used in the Linux sandbox."""
    try:
        import psycopg
    except ImportError:
        import pgmini
        return pgmini.Connection(PG_SOCKET)
    dsn = os.environ.get("DATABASE_URL")
    if dsn:
        return psycopg.connect(dsn)
    return psycopg.connect(
        host=os.environ.get("PGHOST", "localhost"),
        port=os.environ.get("PGPORT", "5432"),
        user=os.environ.get("PGUSER", "postgres"),
        password=os.environ.get("PGPASSWORD", ""),
        dbname=os.environ.get("PGDATABASE", "postgres"),
    )


def pg_available():
    try:
        _pg_connect().close()
        return True
    except Exception:
        return False


def make_pg_backend():
    return PostgresBackend(_pg_connect)


class FakeClock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


class FakeApp:
    def __init__(self):
        self.users = {"victim@mail.com": "u_victim", "attacker@mail.com": "u_attacker"}
        self.passwords = {}
        self.inbox = {}          # email -> list of bodies
        self.sessions_ended = []
        self.trusted = set()
        self.device_asks = []
        self.lock = threading.Lock()

    def hooks(self):
        return Hooks(
            find_user_id=lambda e: self.users.get(e),
            send_email=self._send,
            set_password_hash=lambda uid, h: self.passwords.__setitem__(uid, h),
            end_all_sessions=lambda uid: self.sessions_ended.append(uid),
            has_trusted_device=lambda uid: uid in self.trusted,
            ask_trusted_device=lambda uid, rid: self.device_asks.append((uid, rid)),
        )

    def _send(self, email, subject, body):
        with self.lock:
            self.inbox.setdefault(email, []).append(body)

    def codes(self, email):
        out = []
        for body in self.inbox.get(email, []):
            m = re.search(r"Request: (\w+)\nCode: (\d+)\nNot you\? Cancel: (\S+)", body)
            if m:
                out.append(m.groups())
        return out


def fire_together(n, fn):
    """Start n threads and release them at the same instant."""
    gate = threading.Barrier(n)
    results, errors = [], []

    def run(i):
        gate.wait()
        try:
            results.append(fn(i))
        except Exception as e:
            errors.append(e)

    ts = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return results, errors


class Base(unittest.TestCase):
    BACKEND = "sqlite"

    def new_backend(self):
        if self.BACKEND == "sqlite":
            return SQLiteBackend(self.db)
        b = make_pg_backend()
        with b.tx() as tx:
            for table in ("requests", "freezes", "log"):
                tx.q(f"DROP TABLE IF EXISTS {table}")
        return b

    def setUp(self):
        if self.BACKEND == "postgres" and not pg_available():
            self.skipTest("no PostgreSQL server")
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "r.db")
        self.app = FakeApp()
        self.clock = FakeClock()
        self.backend = self.new_backend()
        self.sr = SafeRecover(self.backend, self.app.hooks(), Config(), clock=self.clock)


def _raw(self):
    """Everything stored, as bytes."""
    if self.BACKEND == "sqlite":
        data = b""
        for suffix in ("", "-wal"):
            if os.path.exists(self.db + suffix):
                with open(self.db + suffix, "rb") as f:
                    data += f.read()
        return data
    with self.backend.tx() as tx:
        rows = tx.q("SELECT * FROM requests") + tx.q("SELECT * FROM log")
    return repr(rows).encode()


Base.raw_db = _raw


class TestTheAttackFromThePost(Base):
    def test_victim_and_attacker_at_same_moment_get_different_codes(self):
        emails = ["victim@mail.com", "attacker@mail.com"] * 15
        fire_together(30, lambda i: self.sr.request_reset(emails[i]))
        v = self.app.codes("victim@mail.com")
        a = self.app.codes("attacker@mail.com")
        self.assertEqual(len(v), 1)
        self.assertEqual(len(a), 1)
        self.assertNotEqual(v[0][1], a[0][1])

    def test_attacker_code_cannot_reset_victim(self):
        self.sr.request_reset("victim@mail.com")
        self.sr.request_reset("attacker@mail.com")
        v_req = self.app.codes("victim@mail.com")[0][0]
        a_code = self.app.codes("attacker@mail.com")[0][1]
        with self.assertRaises(RecoveryError):
            self.sr.confirm(v_req, a_code, "StrongPass123")

    def test_30_requests_same_victim_same_moment_only_one_code(self):
        fire_together(30, lambda i: self.sr.request_reset("victim@mail.com"))
        self.assertEqual(len(self.app.codes("victim@mail.com")), 1)


class TestLayer1Code(Base):
    def test_code_stored_only_as_hash(self):
        self.sr.request_reset("victim@mail.com")
        _, code, cancel = self.app.codes("victim@mail.com")[0]
        raw = self.raw_db()
        self.assertNotIn(code.encode(), raw)
        self.assertNotIn(cancel.encode(), raw)

    def test_code_expires(self):
        self.sr.request_reset("victim@mail.com")
        req, code, _ = self.app.codes("victim@mail.com")[0]
        self.clock.t += 11 * 60
        with self.assertRaises(RecoveryError):
            self.sr.confirm(req, code, "newpass123")

    def test_code_single_use_under_race(self):
        self.sr.request_reset("victim@mail.com")
        req, code, _ = self.app.codes("victim@mail.com")[0]
        ok, errs = fire_together(20, lambda i: self.sr.confirm(req, code, f"StrongPass{i:03d}"))
        self.assertEqual(len(ok), 1)
        self.assertEqual(len(errs), 19)

    def test_wrong_guesses_kill_request(self):
        self.sr.request_reset("victim@mail.com")
        req, code, _ = self.app.codes("victim@mail.com")[0]
        wrong = "00000000" if code != "00000000" else "11111111"
        for _ in range(5):
            with self.assertRaises(RecoveryError):
                self.sr.confirm(req, wrong, "StrongPass123")
        with self.assertRaises(RecoveryError):
            self.sr.confirm(req, code, "StrongPass123")   # even the right code is dead now

    def test_unknown_email_same_answer(self):
        self.assertEqual(self.sr.request_reset("nobody@mail.com"), GENERIC_MESSAGE)
        self.assertEqual(self.sr.request_reset("victim@mail.com"), GENERIC_MESSAGE)

    def test_rate_limit_per_hour(self):
        self.sr = SafeRecover(self.backend, self.app.hooks(), Config(code_ttl=60),
                              clock=self.clock)
        for _ in range(10):                  # 10 requests within 20 minutes
            self.sr.request_reset("victim@mail.com")
            self.clock.t += 2 * 60           # each code has expired by the next one
        self.assertEqual(len(self.app.codes("victim@mail.com")), 5)


class TestLayer3Device(Base):
    def test_trusted_device_must_approve(self):
        self.app.trusted.add("u_victim")
        self.sr.request_reset("victim@mail.com")
        req, code, _ = self.app.codes("victim@mail.com")[0]
        self.sr.confirm(req, code, "newpass123")
        self.assertNotIn("u_victim", self.app.passwords)          # not yet
        self.clock.t += 48 * 3600
        self.sr.run_due()
        self.assertNotIn("u_victim", self.app.passwords)          # time alone is not enough
        self.app.trusted.add("u_victim")
        req2 = req
        # wrong user cannot approve
        with self.assertRaises(RecoveryError):
            self.sr.approve_from_device("u_attacker", req2)

    def test_device_approval_applies(self):
        self.app.trusted.add("u_victim")
        self.sr.request_reset("victim@mail.com")
        req, code, _ = self.app.codes("victim@mail.com")[0]
        self.sr.confirm(req, code, "newpass123")
        self.sr.approve_from_device("u_victim", req)
        self.assertTrue(check_password("newpass123", self.app.passwords["u_victim"]))


class TestLayer4Waiting(Base):
    def test_waits_24h_then_applies(self):
        self.sr.request_reset("victim@mail.com")
        req, code, _ = self.app.codes("victim@mail.com")[0]
        self.sr.confirm(req, code, "newpass123")
        self.clock.t += 23 * 3600
        self.assertEqual(self.sr.run_due(), 0)
        self.clock.t += 2 * 3600
        self.assertEqual(self.sr.run_due(), 1)
        self.assertTrue(check_password("newpass123", self.app.passwords["u_victim"]))

    def test_owner_clicks_not_me_and_attack_dies(self):
        self.sr.request_reset("victim@mail.com")
        req, code, cancel = self.app.codes("victim@mail.com")[0]
        self.sr.confirm(req, code, "StrongPass123")     # attacker somehow had the code
        self.clock.t += 3600
        self.assertTrue(self.sr.cancel(cancel))       # owner: "This wasn't me"
        self.clock.t += 48 * 3600
        self.sr.run_due()
        self.assertNotIn("u_victim", self.app.passwords)
        self.assertIn("u_victim", self.app.sessions_ended)

    def test_plain_password_never_in_db(self):
        self.sr.request_reset("victim@mail.com")
        req, code, _ = self.app.codes("victim@mail.com")[0]
        self.sr.confirm(req, code, "MySecretPass!42")
        raw = self.raw_db()
        self.assertNotIn(b"MySecretPass!42", raw)


class TestLayer5After(Base):
    def test_sessions_end_and_freeze(self):
        self.sr.request_reset("victim@mail.com")
        req, code, _ = self.app.codes("victim@mail.com")[0]
        self.sr.confirm(req, code, "newpass123")
        self.clock.t += 25 * 3600
        self.sr.run_due()
        self.assertIn("u_victim", self.app.sessions_ended)
        self.assertTrue(self.sr.is_frozen("u_victim"))
        self.clock.t += 25 * 3600
        self.assertFalse(self.sr.is_frozen("u_victim"))


class TestLayer6Strength(Base):
    def _req(self, email="victim@mail.com"):
        self.sr.request_reset(email)
        return self.app.codes(email)[-1]

    def test_short_password_rejected(self):
        req, code, _ = self._req()
        with self.assertRaises(WeakPassword):
            self.sr.confirm(req, code, "short1")

    def test_common_password_rejected(self):
        req, code, _ = self._req()
        with self.assertRaises(WeakPassword):
            self.sr.confirm(req, code, "password123")

    def test_password_with_email_name_rejected(self):
        req, code, _ = self._req()
        with self.assertRaises(WeakPassword):
            self.sr.confirm(req, code, "victim-rules-99")

    def test_strong_password_accepted(self):
        req, code, _ = self._req()
        self.sr.confirm(req, code, "Tr0ub4dour-x9")   # no exception

    def test_ip_request_limit(self):
        self.sr = SafeRecover(self.backend, self.app.hooks(),
                              Config(code_ttl=60, max_requests_per_hour_ip=3),
                              clock=self.clock)
        for _ in range(6):
            self.sr.request_reset("victim@mail.com", ip="1.2.3.4")
            self.clock.t += 120           # let each code expire, isolate IP limit
        self.assertLessEqual(len(self.app.codes("victim@mail.com")), 3)

    def test_ip_confirm_limit(self):
        self.sr = SafeRecover(self.backend, self.app.hooks(),
                              Config(max_confirms_per_hour_ip=3),
                              clock=self.clock)
        req, code, _ = self._req()
        wrong = "00000000" if code != "00000000" else "11111111"
        blocked = 0
        for _ in range(6):
            try:
                self.sr.confirm(req, wrong, "StrongPass123", ip="9.9.9.9")
            except RecoveryError as e:
                if "Too many" in str(e):
                    blocked += 1
        self.assertGreater(blocked, 0)   # IP got rate-limited


class TestManyServers(Base):
    """Each thread opens its own DB connection, like separate servers."""

    def test_five_workers_apply_each_reset_once(self):
        calls = []
        lock = threading.Lock()
        hooks = self.app.hooks()
        def counted(uid, h):
            with lock:
                calls.append(uid)
        hooks.set_password_hash = counted
        self.sr = SafeRecover(self.backend, hooks, Config(), clock=self.clock)
        for email in ("victim@mail.com", "attacker@mail.com"):
            self.sr.request_reset(email)
            req, code, _ = self.app.codes(email)[-1]
            self.sr.confirm(req, code, "newpass123")
        self.clock.t += 25 * 3600
        fire_together(5, lambda i: self.sr.run_due())
        self.assertEqual(sorted(calls), ["u_attacker", "u_victim"])


# ---- run every test above on PostgreSQL too ----
_pg_suites = {}
for _name, _cls in list(globals().items()):
    if isinstance(_cls, type) and issubclass(_cls, Base) and _cls is not Base:
        _pg_suites["PG_" + _name] = type("PG_" + _name, (_cls,), {"BACKEND": "postgres"})
globals().update(_pg_suites)


class PG_TestAccountLockIsPerAccount(Base):
    BACKEND = "postgres"

    def test_other_users_do_not_wait(self):
        # hold the victim's lock, as if a slow request is in progress
        hold = self.backend.tx()
        tx = hold.__enter__()
        tx.lock_account("u_victim")
        try:
            t0 = time.time()
            self.sr.request_reset("attacker@mail.com")      # different account
            self.assertLess(time.time() - t0, 2)
            blocked = threading.Thread(
                target=lambda: self.sr.request_reset("victim@mail.com"))
            blocked.start()
            blocked.join(1)
            self.assertTrue(blocked.is_alive())             # victim waits
        finally:
            hold.__exit__(None, None, None)
        blocked.join(5)
        self.assertFalse(blocked.is_alive())
        self.assertEqual(len(self.app.codes("victim@mail.com")), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
