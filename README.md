# saferecover

Password recovery for Python apps that is safe **by default**.
No setting has to be turned on. Standard library only.

## Storage

```python
from saferecover import SQLiteBackend, PostgresBackend

backend = SQLiteBackend("recover.db")          # one server

import psycopg                                  # many servers
backend = PostgresBackend(lambda: psycopg.connect(DSN))
```

With PostgreSQL the lock is per account (advisory lock), so other users
never wait, and many servers and many `run_due` workers can run at once.

## Use

```python
from saferecover import SafeRecover, Hooks

sr = SafeRecover(backend, Hooks(
    find_user_id=my_find_user,           # email -> user id
    send_email=my_send_email,            # (email, subject, body)
    set_password_hash=my_save_hash,      # (user_id, scrypt hash)
    end_all_sessions=my_logout_all,      # (user_id)
    has_trusted_device=my_has_device,    # optional
    ask_trusted_device=my_push_to_phone, # optional
))

sr.request_reset(email)                  # step 1
sr.confirm(request_id, code, new_pw)     # step 2
sr.approve_from_device(user_id, req_id)  # if the user has a trusted device
sr.run_due()                             # run every few minutes
sr.cancel(cancel_token)                  # "This wasn't me" link
sr.is_frozen(user_id)                    # check before email / payment changes
```

## The five layers (all on)

1. Fresh random code per request, stored as a hash, bound to one account, single use, 10 min.
2. One recovery per account at a time, enforced with a database lock, so parallel requests cannot race, even across servers.
3. Trusted device must approve when the account has one.
4. Without a trusted device, the new password waits 24h, and the owner can cancel.
5. After reset: all sessions end; email and payment changes freeze for 24h.

## License

Apache License 2.0. Free to use, modify and redistribute. Copyright (c) 2026 Abdulaziz Jadeer.

## Run

```
python3 tests/test_saferecover.py   # 33 tests: SQLite + PostgreSQL
python3 demo_attack.py              # vulnerable site vs saferecover
```

PostgreSQL tests use psycopg if installed, else `tests/pgmini.py`
(a tiny test-only client). They expect a trust-auth server socket in
`/tmp/pg` (set `PG_SOCKET` to change) and are skipped if none is running.
