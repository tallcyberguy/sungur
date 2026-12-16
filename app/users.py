"""Accounts kept in app.db (Administration > Users), next to the .env accounts in app/auth.py.

Passwords are stored as scrypt hashes with a per-user salt. A temporary password (new account or reset) must be
changed at the next sign-in. .env accounts win on a name clash, and new accounts cannot take a .env name.
"""
import hashlib
import hmac
import re
import secrets
import time

from . import store

ROLES = ("viewer", "analyst", "admin")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$")
MIN_LEN = 12
_N, _R, _P = 2 ** 14, 8, 1


def hash_pw(pw):
    salt = secrets.token_bytes(16)
    d = hashlib.scrypt(pw.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${d.hex()}"


def verify_pw(pw, stored):
    try:
        _, n, r, p, salt, want = stored.split("$")
        d = hashlib.scrypt((pw or "").encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=32)
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(d.hex(), want)


_DUMMY = hash_pw(secrets.token_hex(8))


def burn_time(pw):
    """Same work as a real check, for unknown names, so timing does not reveal which names exist."""
    verify_pw(pw, _DUMMY)


def temp_password():
    return secrets.token_urlsafe(12)  # 16 characters


def password_problem(user, pw):
    if len(pw or "") < MIN_LEN:
        return f"use at least {MIN_LEN} characters"
    if pw.lower() == user.lower() or user.lower() in pw.lower():
        return "the password must not contain the user name"
    return None


def get(user):
    with store.db() as c:
        r = c.execute("SELECT * FROM users WHERE username=?", (user,)).fetchone()
    return dict(r) if r else None


def all_users():
    with store.db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM users ORDER BY username COLLATE NOCASE")]


def name_taken(user):
    with store.db() as c:
        return c.execute("SELECT 1 FROM users WHERE lower(username)=lower(?)", (user,)).fetchone() is not None


def create(user, role, display_name, by, pw=None):
    pw = pw or temp_password()
    now = time.time()
    with store.db() as c:
        c.execute("INSERT INTO users(username, display_name, pw_hash, role, disabled, must_change, created, created_by,"
                  " changed) VALUES(?,?,?,?,0,1,?,?,?)", (user, display_name, hash_pw(pw), role, now, by, now))
    return pw


def update(user, **cols):
    cols["changed"] = time.time()
    sets = ", ".join(f"{k}=?" for k in cols)
    with store.db() as c:
        c.execute(f"UPDATE users SET {sets} WHERE username=?", (*cols.values(), user))


def set_password(user, pw, must_change):
    update(user, pw_hash=hash_pw(pw), must_change=1 if must_change else 0)


def last_sign_ins():
    """Last successful sign-in per user name, from the audit log."""
    with store.db() as c:
        try:
            rows = c.execute("SELECT user, max(ts) AS ts FROM audit WHERE action='auth.login' AND result='ok'"
                             " GROUP BY user").fetchall()
        except Exception:  # audit table not created yet
            return {}
    return {r["user"]: r["ts"] for r in rows}
