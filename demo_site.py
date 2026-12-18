"""
Demo website for saferecover.  Standard library only.

    python demo_site.py                 # safe mode   -> http://127.0.0.1:8000
    python demo_site.py --vulnerable    # the bug from the LinkedIn post

Pages: sign up, log in, forgot password, reset, a fake inbox,
a "trusted phone" page, change email (blocked while frozen).

Real email (optional): set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS,
SMTP_FROM in your environment. Otherwise mail only goes to /inbox.
PostgreSQL (optional): set DATABASE_URL and install psycopg.
"""

import argparse
import html
import os
import random
import secrets
import smtplib
import sqlite3
import threading
import time
from contextlib import closing
from email.message import EmailMessage
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from saferecover import (SafeRecover, Hooks, Config, RecoveryError,
                         SQLiteBackend, PostgresBackend,
                         hash_password, check_password, GENERIC_MESSAGE)

HERE = os.path.dirname(os.path.abspath(__file__))
APP_DB = os.path.join(HERE, "demo_app.db")


# ---------------------------------------------------------------- app data

def app_db():
    c = sqlite3.connect(APP_DB, timeout=30, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL")
    return c


def init_app_db():
    with closing(app_db()) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT UNIQUE, pw TEXT, trusted INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id TEXT);
        CREATE TABLE IF NOT EXISTS outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL, to_email TEXT,
            subject TEXT, body TEXT);
        """)


def q(sql, params=()):
    with closing(app_db()) as c:
        return c.execute(sql, params).fetchall()


def send_email(to, subject, body):
    q("INSERT INTO outbox (at,to_email,subject,body) VALUES (?,?,?,?)",
      (time.time(), to, subject, body))
    host = os.environ.get("SMTP_HOST")
    if host:
        msg = EmailMessage()
        msg["From"] = os.environ.get("SMTP_FROM", os.environ.get("SMTP_USER"))
        msg["To"], msg["Subject"] = to, subject
        msg.set_content(body)
        try:
            with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", 587)), timeout=20) as s:
                s.starttls()
                s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
                s.send_message(msg)
        except Exception as e:
            print("SMTP error:", e)


def find_user_id(email):
    r = q("SELECT id FROM users WHERE email=?", (email,))
    return r[0][0] if r else None


def set_password_hash(uid, h):
    q("UPDATE users SET pw=? WHERE id=?", (h, uid))


def end_all_sessions(uid):
    q("DELETE FROM sessions WHERE user_id=?", (uid,))


def has_trusted_device(uid):
    r = q("SELECT trusted FROM users WHERE id=?", (uid,))
    return bool(r and r[0][0])


HOOKS = Hooks(find_user_id=find_user_id, send_email=send_email,
              set_password_hash=set_password_hash, end_all_sessions=end_all_sessions,
              has_trusted_device=has_trusted_device)


# ------------------------------------------------- the vulnerable version

class VulnerableRecover:
    """Deliberately broken, to show the attack. Never use this."""

    def __init__(self):
        self.current_code = None          # shared by every request  <-- the bug
        self.codes = {}                   # user_id -> code

    def request_reset(self, email, ip=None):
        uid = find_user_id(email.strip().lower())
        if uid:
            self.current_code = f"{random.randint(0, 99999999):08d}"
            time.sleep(0.05)              # save, build the email...
            self.codes[uid] = self.current_code
            send_email(email, "Your reset code",
                       f"Request: {uid}\nCode: {self.current_code}\n")
        return GENERIC_MESSAGE

    def confirm(self, request_id, code, new_password, ip=None):
        if self.codes.get(request_id) != code:
            raise RecoveryError("Invalid request or code.")
        set_password_hash(request_id, hash_password(new_password))
        del self.codes[request_id]
        return "Password changed right away (no waiting, no checks)."


# ---------------------------------------------------------------- pages

CSS = """
body{font-family:system-ui,Segoe UI,Tahoma,sans-serif;max-width:680px;margin:30px auto;
padding:0 16px;color:#1d1d1f;background:#fafafa}
h1{font-size:22px}a{color:#0a58ca}nav a{margin-right:12px}
form{background:#fff;border:1px solid #ddd;border-radius:10px;padding:16px;margin:12px 0}
input{display:block;width:100%;box-sizing:border-box;padding:9px;margin:6px 0 12px;
border:1px solid #ccc;border-radius:6px;font-size:15px}
button{padding:9px 16px;border:0;border-radius:6px;background:#0a58ca;color:#fff;
font-size:15px;cursor:pointer}
.msg{padding:10px 14px;border-radius:8px;background:#e8f0fe;margin:12px 0}
.err{background:#fdecea}.bad{background:#b00020;color:#fff;padding:8px 12px;border-radius:8px}
.good{background:#0b7a3e;color:#fff;padding:8px 12px;border-radius:8px}
pre{background:#fff;border:1px solid #ddd;border-radius:8px;padding:10px;white-space:pre-wrap}
small{color:#666}
"""


def page(title, body, user=None):
    mode = ('<div class="bad">VULNERABLE MODE: the bug from the post is ON</div>'
            if VULNERABLE else
            '<div class="good">SAFE MODE: protected by saferecover</div>')
    who = (f'Logged in as <b>{html.escape(user[1])}</b> · <a href="/logout">Log out</a>'
           if user else '<a href="/login">Log in</a> · <a href="/signup">Sign up</a>')
    return f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>{CSS}</style></head><body>
{mode}
<nav style="margin:14px 0"><a href="/">Home</a><a href="/forgot">Forgot password</a>
<a href="/reset">Enter code</a><a href="/inbox">Inbox</a><a href="/phone">Trusted phone</a>
<a href="/account">Account</a></nav><p>{who}</p><h1>{title}</h1>{body}</body></html>"""


def form(action, fields, button, hidden=None):
    inner = "".join(
        f'<label>{label}<input name="{name}" type="{typ}" value="{html.escape(val)}" required></label>'
        for name, label, typ, val in fields)
    for k, v in (hidden or {}).items():
        inner += f'<input type="hidden" name="{k}" value="{html.escape(v)}">'
    return f'<form method="post" action="{action}">{inner}<button>{button}</button></form>'


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # --- helpers
    def user(self):
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        if "sid" not in c:
            return None
        r = q("SELECT u.id, u.email, u.trusted FROM sessions s JOIN users u "
              "ON u.id=s.user_id WHERE s.token=?", (c["sid"].value,))
        return r[0] if r else None

    def send(self, body, status=200, extra=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Frame-Options", "DENY")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, to, extra=None):
        self.send_response(303)
        self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()

    def fields(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n).decode()
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def login_cookie(self, uid):
        tok = secrets.token_urlsafe(32)
        q("INSERT INTO sessions VALUES (?,?)", (tok, uid))
        return ("Set-Cookie", f"sid={tok}; HttpOnly; SameSite=Lax; Path=/")

    # --- GET
    def do_GET(self):
        u, url = self.user(), urlparse(self.path)
        p, qs = url.path, {k: v[0] for k, v in parse_qs(url.query).items()}

        if p == "/":
            body = """<p>A small site to try the password-reset attack and the fix.</p>
<ol><li>Sign up two accounts: <b>victim@test.com</b> and <b>attacker@test.com</b>.</li>
<li>Run <code>python attack_site.py</code> in another window.</li>
<li>Open the <a href="/inbox">Inbox</a> and compare the codes.</li></ol>
<p><small>Run with <code>--vulnerable</code> to see the bug, without it to see the fix.</small></p>"""
            return self.send(page("Recovery demo", body, u))
        if p == "/signup":
            return self.send(page("Sign up", form("/signup", [
                ("email", "Email", "email", ""), ("password", "Password", "password", "")],
                "Create account"), u))
        if p == "/login":
            return self.send(page("Log in", form("/login", [
                ("email", "Email", "email", ""), ("password", "Password", "password", "")],
                "Log in"), u))
        if p == "/logout":
            return self.redirect("/", [("Set-Cookie", "sid=; Max-Age=0; Path=/")])
        if p == "/forgot":
            return self.send(page("Forgot password", form("/forgot", [
                ("email", "Your email", "email", "")], "Send me a code"), u))
        if p == "/reset":
            return self.send(page("Enter your code", form("/reset", [
                ("request", "Request ID (from the email)", "text", qs.get("r", "")),
                ("code", "Code", "text", ""),
                ("password", "New password", "password", "")], "Reset password"), u))
        if p == "/cancel":
            ok = (not VULNERABLE) and SR.cancel(qs.get("t", ""))
            msg = ("Cancelled. Nobody can change your password with that request, "
                   "and every device was signed out." if ok else
                   "This link is not valid (or expired).")
            return self.send(page("This wasn't me", f'<div class="msg">{msg}</div>', u))
        if p == "/inbox":
            rows = q("SELECT at,to_email,subject,body FROM outbox ORDER BY id DESC LIMIT 60")
            items = "".join(
                f"<h3>To: {html.escape(t)} <small>{time.strftime('%H:%M:%S', time.localtime(a))}"
                f" · {html.escape(s)}</small></h3><pre>{self.linkify(b)}</pre>"
                for a, t, s, b in rows) or "<p>Empty.</p>"
            return self.send(page("Inbox (all test emails)",
                                  '<form method="post" action="/inbox/clear">'
                                  '<button>Clear inbox</button></form>' + items, u))
        if p == "/phone":
            if not u:
                return self.send(page("Trusted phone",
                                      "<p>Log in here first. Pretend this browser is your phone.</p>"))
            body = (f"<p>Trusted phone is <b>{'ON' if u[2] else 'OFF'}</b>.</p>"
                    + form("/phone/toggle", [], "Turn " + ("off" if u[2] else "on")))
            if not VULNERABLE:
                with SR.db.tx() as t:
                    waiting = t.q("SELECT id FROM requests WHERE user_id=? AND "
                                  "state='waiting_device'", (u[0],))
                for (rid,) in waiting:
                    body += (f'<div class="msg">Someone wants to reset your password '
                             f'(request {rid}).</div>'
                             + form("/phone/approve", [], "Yes, it's me. Approve",
                                    {"request": rid}))
            return self.send(page("Trusted phone", body, u))
        if p == "/account":
            if not u:
                return self.redirect("/login")
            frozen = (not VULNERABLE) and SR.is_frozen(u[0])
            note = ('<div class="msg err">Email changes are locked for 24 hours '
                    'after a password reset.</div>' if frozen else "")
            return self.send(page("Account", note + form("/account/email", [
                ("email", "New email", "email", "")], "Change email"), u))
        self.send(page("Not found", "<p>Nothing here.</p>", u), 404)

    def linkify(self, body):
        out = html.escape(body)
        for line in body.splitlines():
            if line.startswith("Not you? Cancel: "):
                tok = line.split(": ", 1)[1]
                out = out.replace(html.escape(tok),
                                  f'<a href="/cancel?t={html.escape(tok)}">{html.escape(tok[:12])}… (click = This wasn\'t me)</a>')
            if line.startswith("Request: "):
                rid = line.split(": ", 1)[1]
                out = out.replace("Request: " + html.escape(rid),
                                  f'Request: <a href="/reset?r={html.escape(rid)}">{html.escape(rid)}</a>', 1)
        return out

    # --- POST
    def do_POST(self):
        u, p, f = self.user(), urlparse(self.path).path, self.fields()
        msg = lambda title, text, err=False: self.send(
            page(title, f'<div class="msg{" err" if err else ""}">{html.escape(text)}</div>', u))

        if p == "/signup":
            email = f.get("email", "").strip().lower()
            if len(f.get("password", "")) < 8:
                return msg("Sign up", "Password must be at least 8 characters.", True)
            try:
                uid = "u_" + secrets.token_hex(6)
                q("INSERT INTO users (id,email,pw) VALUES (?,?,?)",
                  (uid, email, hash_password(f["password"])))
            except sqlite3.IntegrityError:
                return msg("Sign up", "That email already has an account.", True)
            return self.redirect("/", [self.login_cookie(uid)])
        if p == "/login":
            r = q("SELECT id,pw FROM users WHERE email=?", (f.get("email", "").strip().lower(),))
            if r and check_password(f.get("password", ""), r[0][1]):
                return self.redirect("/", [self.login_cookie(r[0][0])])
            return msg("Log in", "Wrong email or password.", True)
        if p == "/forgot":
            return msg("Forgot password", SR.request_reset(f.get("email", ""), ip=self.client_address[0]))
        if p == "/reset":
            try:
                return msg("Reset", SR.confirm(f.get("request", ""), f.get("code", ""),
                                               f.get("password", ""),
                                               ip=self.client_address[0]))
            except RecoveryError as e:
                return msg("Reset", str(e), True)
        if p == "/inbox/clear":
            q("DELETE FROM outbox")
            return self.redirect("/inbox")
        if p == "/phone/toggle" and u:
            q("UPDATE users SET trusted=? WHERE id=?", (0 if u[2] else 1, u[0]))
            return self.redirect("/phone")
        if p == "/phone/approve" and u and not VULNERABLE:
            try:
                SR.approve_from_device(u[0], f.get("request", ""))
                return msg("Trusted phone", "Approved. The new password is active now.")
            except RecoveryError as e:
                return msg("Trusted phone", str(e), True)
        if p == "/account/email" and u:
            if not VULNERABLE and SR.is_frozen(u[0]):
                return msg("Account", "Blocked: email changes are locked for 24 hours "
                                      "after a password reset.", True)
            q("UPDATE users SET email=? WHERE id=?", (f.get("email", "").strip().lower(), u[0]))
            return msg("Account", "Email changed.")
        self.redirect("/")


def background_worker():
    while True:
        time.sleep(5)
        try:
            n = SR.run_due()
            if n:
                print(f"Applied {n} waiting password reset(s).")
        except Exception as e:
            print("worker:", e)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--vulnerable", action="store_true")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--wait", type=int, default=120,
                    help="waiting period in seconds (demo default 2 min; real 24h)")
    a = ap.parse_args()

    VULNERABLE = a.vulnerable
    init_app_db()
    if VULNERABLE:
        SR = VulnerableRecover()
    else:
        if os.environ.get("DATABASE_URL"):
            import psycopg
            backend = PostgresBackend(lambda: psycopg.connect(os.environ["DATABASE_URL"]))
        else:
            backend = SQLiteBackend(os.path.join(HERE, "demo_recover.db"))
        SR = SafeRecover(backend, HOOKS, Config(wait_without_device=a.wait,
                                                freeze_after_reset=24 * 3600))
        threading.Thread(target=background_worker, daemon=True).start()

    print(("VULNERABLE" if VULNERABLE else "SAFE") +
          f" mode -> open http://{a.host}:{a.port}")
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()
