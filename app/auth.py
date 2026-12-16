"""Login: accounts from the environment, signed session cookie, auth middleware.

Accounts:
  SUNGUR_ADMIN_USER / SUNGUR_ADMIN_PASSWORD   the admin account. web refuses to start while any account is
                                               admin / admin, unless SUNGUR_ALLOW_DEFAULT_PASSWORD=1 (local testing)
  SUNGUR_USERS                                 optional extra accounts: "alice:pass1,bob:pass2"
  SUNGUR_ROLES                                 roles: "alice:admin,bob:viewer" (admin, analyst, viewer);
                                               the admin account is always admin, others default to analyst
Session:
  SUNGUR_SECRET          signing key; if empty, a random key is kept in /data/.sungur_secret
  SUNGUR_SESSION_HOURS   cookie lifetime (default 12)
  SUNGUR_COOKIE_SECURE   1 marks the cookie Secure; app.serve (HTTPS) sets it, plain `uvicorn app.main:app` does not

A session token is "user|expiry|nonce" signed with HMAC-SHA256. The key includes the user's password, so
changing a password in .env (and restarting web) logs that user out everywhere.
"""
import asyncio
import base64
import hashlib
import hmac
import logging
import os
import secrets
import time

from fastapi import Request
from fastapi.responses import JSONResponse, RedirectResponse

from . import store

COOKIE = "sungur_session"
PUBLIC = {"/login", "/api/login", "/static/app.css", "/static/login.css", "/static/login.js", "/static/sungur.svg", "/favicon.ico"}
log = logging.getLogger("sungur.auth")


def accounts():
    acc = {os.environ.get("SUNGUR_ADMIN_USER") or "admin": os.environ.get("SUNGUR_ADMIN_PASSWORD") or "admin"}
    for pair in (os.environ.get("SUNGUR_USERS") or "").split(","):
        user, sep, pw = pair.strip().partition(":")
        if sep and user and pw:
            acc[user] = pw
    return acc


ROLES = ("viewer", "analyst", "admin")


def role(user):
    """viewer: read only. analyst: + HX triage/file acquisition, sweeps, containment requests.
    admin: + tenant settings, containment approval and release."""
    if not user:
        return None
    if user == (os.environ.get("SUNGUR_ADMIN_USER") or "admin"):
        return "admin"
    for pair in (os.environ.get("SUNGUR_ROLES") or "").split(","):
        u, sep, r = pair.strip().partition(":")
        if sep and u == user and r.strip() in ROLES:
            return r.strip()
    return "analyst"


def has_role(user, need):
    r = role(user)
    return r is not None and ROLES.index(r) >= ROLES.index(need)


def default_password_in_use():
    return any(u == "admin" and p == "admin" for u, p in accounts().items())


def _secret():
    s = os.environ.get("SUNGUR_SECRET")
    if s:
        return s.encode()
    f = store.DATA / ".sungur_secret"
    if not f.exists():
        f.write_text(secrets.token_hex(32))
        f.chmod(0o600)
    return f.read_text().strip().encode()


SECRET = _secret()


def _key(user, pw):
    return hashlib.sha256(SECRET + b"\0" + user.encode() + b"\0" + pw.encode()).digest()


def check_password(user, pw):
    acc = accounts()
    want = acc.get(user)
    # compare digests so timing does not depend on length or on whether the user exists
    a = hashlib.sha256((pw or "").encode()).digest()
    b = hashlib.sha256((want if want is not None else secrets.token_hex(16)).encode()).digest()
    return want is not None and hmac.compare_digest(a, b)


def make_token(user):
    hours = float(os.environ.get("SUNGUR_SESSION_HOURS") or 12)
    body = f"{user}|{int(time.time() + hours * 3600)}|{secrets.token_hex(8)}".encode()
    sig = hmac.new(_key(user, accounts()[user]), body, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(body).decode() + "." + base64.urlsafe_b64encode(sig).decode()


def read_token(tok):
    try:
        b, s = tok.split(".", 1)
        body = base64.urlsafe_b64decode(b)
        sig = base64.urlsafe_b64decode(s)
        user, exp, _ = body.decode().split("|", 2)
    except Exception:
        return None
    pw = accounts().get(user)
    if pw is None or int(exp) < time.time():
        return None
    good = hmac.new(_key(user, pw), body, hashlib.sha256).digest()
    return user if hmac.compare_digest(good, sig) else None


def cookie_args():
    hours = float(os.environ.get("SUNGUR_SESSION_HOURS") or 12)
    return dict(key=COOKIE, httponly=True, samesite="strict", max_age=int(hours * 3600), path="/",
                secure=os.environ.get("SUNGUR_COOKIE_SECURE") == "1")


# Failed logins, counted per user name (all tunnel users share 127.0.0.1, so not per address): a short delay
# each time, then that name is paused after a burst. Someone guessing at one account does not lock out the rest.
FAIL_WINDOW, FAIL_LIMIT = 300, 20
_fails = {}


def _recent(user, now):
    _fails[user] = [t for t in _fails.get(user, []) if now - t < FAIL_WINDOW]
    return _fails[user]


async def throttle(user=""):
    return len(_recent(user, time.time())) < FAIL_LIMIT


async def failed(user=""):
    now = time.time()
    _recent(user, now).append(now)
    for u in [u for u, ts in _fails.items() if not ts or now - ts[-1] >= FAIL_WINDOW]:
        del _fails[u]  # keep the table small when random names are tried
    await asyncio.sleep(1)


async def middleware(request: Request, call_next):
    path = request.url.path
    user = read_token(request.cookies.get(COOKIE, ""))
    request.state.user = user
    if user and request.method not in ("GET", "HEAD") and path.startswith("/api/") \
            and path not in ("/api/login", "/api/logout") and not has_role(user, "analyst"):
        return JSONResponse({"detail": "read-only account (viewer role)"}, status_code=403)
    if user or path in PUBLIC:
        return await call_next(request)
    if path.startswith("/api/"):
        return JSONResponse({"detail": "login required"}, status_code=401)
    return RedirectResponse("/login", status_code=303)


if default_password_in_use():
    if os.environ.get("SUNGUR_ALLOW_DEFAULT_PASSWORD") != "1":
        raise SystemExit("Sungur: refusing to start with the default admin/admin account. Set SUNGUR_ADMIN_PASSWORD "
                         "in .env (or SUNGUR_ALLOW_DEFAULT_PASSWORD=1 for local testing only).")
    log.warning("Sungur: default admin/admin account in use (SUNGUR_ALLOW_DEFAULT_PASSWORD=1)")
