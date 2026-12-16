"""Login: accounts from the environment and from app.db, signed session cookie, auth middleware.

Accounts (.env):
  SUNGUR_ADMIN_USER / SUNGUR_ADMIN_PASSWORD   the admin account. web refuses to start while any account is
                                               admin / admin, unless SUNGUR_ALLOW_DEFAULT_PASSWORD=1 (local testing)
  SUNGUR_USERS                                 optional extra accounts: "alice:pass1,bob:pass2"
  SUNGUR_ROLES                                 roles: "alice:admin,bob:viewer" (admin, analyst, viewer);
                                               the admin account is always admin, others default to analyst
Accounts made on Administration > Users live in app.db (app/users.py). The .env admin is the break-glass
account: always admin, never disabled from the UI. A .env name wins over an app.db account of the same name.
Session:
  SUNGUR_SECRET          signing key; if empty, a random key is kept in /data/.sungur_secret
  SUNGUR_SESSION_HOURS   cookie lifetime (default 12)
  SUNGUR_COOKIE_SECURE   1 marks the cookie Secure; app.serve (HTTPS) sets it, plain `uvicorn app.main:app` does not

A session token is "user|expiry|nonce" signed with HMAC-SHA256. The key includes the user's password (.env) or
password hash (app.db), so changing a password logs that user out everywhere; disabling ends every session.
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

from . import store, users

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


ROLES = users.ROLES


def admin_user():
    return os.environ.get("SUNGUR_ADMIN_USER") or "admin"


def env_role(user):
    if user == admin_user():
        return "admin"
    for pair in (os.environ.get("SUNGUR_ROLES") or "").split(","):
        u, sep, r = pair.strip().partition(":")
        if sep and u == user and r.strip() in ROLES:
            return r.strip()
    return "analyst"


def account(user):
    """{source, secret (session key material), role, disabled, must_change} or None."""
    if not user:
        return None
    pw = accounts().get(user)
    if pw is not None:
        return {"source": "env", "secret": pw, "role": env_role(user), "disabled": False, "must_change": False}
    u = users.get(user)
    if u:
        return {"source": "app", "secret": u["pw_hash"], "role": u["role"], "disabled": bool(u["disabled"]),
                "must_change": bool(u["must_change"])}
    return None


def role(user):
    """viewer: read only. analyst: + HX triage/file acquisition, sweeps, containment requests.
    admin: + tenant settings, users, containment approval and release."""
    a = account(user)
    return a["role"] if a and not a["disabled"] else None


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


def verify(user, pw):
    """"ok", "bad" (wrong name or password) or "disabled" (right password, account disabled)."""
    want = accounts().get(user)
    if want is not None:
        # compare digests so timing does not depend on length
        a = hashlib.sha256((pw or "").encode()).digest()
        return "ok" if hmac.compare_digest(a, hashlib.sha256(want.encode()).digest()) else "bad"
    u = users.get(user)
    if not u:
        users.burn_time(pw)
        return "bad"
    if not users.verify_pw(pw, u["pw_hash"]):
        return "bad"
    return "disabled" if u["disabled"] else "ok"


def check_password(user, pw):
    return verify(user, pw) == "ok"


def make_token(user):
    hours = float(os.environ.get("SUNGUR_SESSION_HOURS") or 12)
    body = f"{user}|{int(time.time() + hours * 3600)}|{secrets.token_hex(8)}".encode()
    sig = hmac.new(_key(user, account(user)["secret"]), body, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(body).decode() + "." + base64.urlsafe_b64encode(sig).decode()


def read_token(tok):
    try:
        b, s = tok.split(".", 1)
        body = base64.urlsafe_b64decode(b)
        sig = base64.urlsafe_b64decode(s)
        user, exp, _ = body.decode().split("|", 2)
    except Exception:
        return None
    a = account(user)
    if a is None or a["disabled"] or int(exp) < time.time():
        return None
    good = hmac.new(_key(user, a["secret"]), body, hashlib.sha256).digest()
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


# What an account with a temporary password may still reach: the sign-in page (which then asks for a new
# password), who-am-I, signing out and the password change itself.
CHANGE_ONLY = {"/login", "/api/me", "/api/logout", "/api/account/password"}


async def middleware(request: Request, call_next):
    path = request.url.path
    user = read_token(request.cookies.get(COOKIE, ""))
    request.state.user = user
    if user and path not in CHANGE_ONLY and path not in PUBLIC and (account(user) or {}).get("must_change"):
        if path.startswith("/api/"):
            return JSONResponse({"detail": "change your temporary password first"}, status_code=403)
        return RedirectResponse("/login", status_code=303)
    if user and request.method not in ("GET", "HEAD") and path.startswith("/api/") \
            and path not in ("/api/login", "/api/logout", "/api/account/password") and not has_role(user, "analyst"):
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
