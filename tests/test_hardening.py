"""
Hardening tests: the hard cases that break a weak implementation.
Run:  python3 tests/test_hardening.py
PostgreSQL-specific tests skip automatically if no server is reachable.
"""

import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from saferecover import (SafeRecover, Hooks, Config, RecoveryError,
                         SQLiteBackend, check_password)
from test_saferecover import (FakeApp, FakeClock, fire_together,
                              make_pg_backend, pg_available)


class HardBase(unittest.TestCase):
    BACKEND = "postgres"

    def new_backend(self):
        if self.BACKEND == "postgres":
            b = make_pg_backend()
            with b.tx() as tx:
                for t in ("requests", "freezes", "log"):
                    tx.q(f"DROP TABLE IF EXISTS {t}")
            return b
        return SQLiteBackend(self.db)

    def setUp(self):
        if self.BACKEND == "postgres" and not pg_available():
            self.skipTest("no PostgreSQL server")
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "r.db")
        self.app = FakeApp()
        self.clock = FakeClock()
        self.backend = self.new_backend()
        self.sr = SafeRecover(self.backend, self.app.hooks(), Config(), clock=self.clock)

    def _req(self, email):
        self.sr.request_reset(email)
        return self.app.codes(email)[-1]


class TestLockReleasedOnCrash(HardBase):
    """The advisory lock must free itself if the connection dies mid-way."""

    def test_lock_frees_after_connection_drops(self):
        # hold the victim's lock on a raw connection, then kill it without commit
        conn = self.backend.connect()
        self.backend._run(conn, "BEGIN")
        self.backend._run(
            conn, "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
            ("saferecover:u_victim",))
        conn.close()                       # simulate a crash: no COMMIT

        # the lock should be gone, so this returns quickly (not blocked forever)
        t0 = time.time()
        self.sr.request_reset("victim@mail.com")
        self.assertLess(time.time() - t0, 3)
        self.assertEqual(len(self.app.codes("victim@mail.com")), 1)


class TestAtomicOnError(HardBase):
    """If applying the password fails, nothing half-changes."""

    def test_failure_rolls_back_everything(self):
        boom = self.app.hooks()
        def explode(uid, h):
            raise RuntimeError("DB died right here")
        boom.set_password_hash = explode
        sr = SafeRecover(self.backend, boom, Config(wait_without_device=1),
                         clock=self.clock)
        req, code, _ = (sr.request_reset("victim@mail.com"),
                        self.app.codes("victim@mail.com")[-1])[1]
        sr.confirm(req, code, "newpass123")
        self.clock.t += 2
        with self.assertRaises(RuntimeError):
            sr.run_due()
        # password never set, freeze never set, request not marked done
        self.assertNotIn("u_victim", self.app.passwords)
        self.assertFalse(sr.is_frozen("u_victim"))
        with self.backend.tx() as tx:
            state = tx.one("SELECT state FROM requests WHERE id=?", (req,))[0]
        self.assertEqual(state, "waiting_time")   # still pending, retryable


class TestTwoPasswordsRace(HardBase):
    """Two confirms, same code, different passwords, same instant -> one wins."""

    def test_only_one_password_wins(self):
        req, code, _ = self._req("victim@mail.com")
        self.sr.cfg.wait_without_device = 0
        ok, errs = fire_together(
            10, lambda i: self.sr.confirm(req, code, f"Password{i:02d}"))
        self.assertEqual(len(ok), 1)
        self.assertEqual(len(errs), 9)
        self.clock.t += 1
        self.sr.run_due()
        applied = self.app.passwords["u_victim"]
        wins = [i for i in range(10) if check_password(f"Password{i:02d}", applied)]
        self.assertEqual(len(wins), 1)       # exactly one password is live


class TestCancelConfirmRace(HardBase):
    """Cancel and confirm at the same instant must not corrupt state."""

    def test_no_corruption(self):
        req, code, cancel = self._req("victim@mail.com")
        self.sr.cfg.wait_without_device = 5

        def do_confirm():
            try:
                self.sr.confirm(req, code, "hacked999")
            except RecoveryError:
                pass

        def do_cancel():
            self.sr.cancel(cancel)

        fire_together(2, lambda i: do_confirm() if i == 0 else do_cancel())
        self.clock.t += 10
        self.sr.run_due()
        # whatever the interleaving, a cancelled flow must not end with the
        # attacker's password live
        with self.backend.tx() as tx:
            state = tx.one("SELECT state FROM requests WHERE id=?", (req,))[0]
        if state == "cancelled":
            self.assertNotIn("u_victim", self.app.passwords)
        self.assertIn(state, ("cancelled", "waiting_time", "done"))


class TestManyWorkersApplyOnce(HardBase):
    """10 run_due workers over many due resets: each applied exactly once."""

    def test_each_reset_applied_once(self):
        counts = {}
        lock = threading.Lock()
        hooks = self.app.hooks()
        def counted(uid, h):
            with lock:
                counts[uid] = counts.get(uid, 0) + 1
        hooks.set_password_hash = counted
        sr = SafeRecover(self.backend, hooks, Config(wait_without_device=0),
                         clock=self.clock)
        users = {f"u{i}@mail.com": f"u_{i}" for i in range(20)}
        self.app.users.update(users)
        for email in users:
            sr.request_reset(email)
            req, code, _ = self.app.codes(email)[-1]
            sr.confirm(req, code, "newpass123")
        self.clock.t += 1
        fire_together(10, lambda i: sr.run_due())
        self.assertEqual(len(counts), 20)
        self.assertTrue(all(v == 1 for v in counts.values()),
                        f"some reset applied more than once: {counts}")


# run the same suite on SQLite too (lock-crash test is PG only)
for _n, _c in list(globals().items()):
    if isinstance(_c, type) and issubclass(_c, HardBase) and _c is not HardBase:
        if _c is not TestLockReleasedOnCrash:
            globals()["SQLite_" + _n] = type("SQLite_" + _n, (_c,), {"BACKEND": "sqlite"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
