"""Two-step sign-in: TOTP codes (RFC 6238) from an authenticator app, plus one-time recovery codes.

Every account must set it up except the master admin (SUNGUR_ADMIN_USER, the break-glass account), which signs
in with its password only. The table `mfa` is keyed by user name, so the extra .env accounts are covered too.

- The TOTP secret is stored encrypted with the same Fernet key as the HX passwords (hxstore.encrypt).
- A code is accepted once: `last_step` remembers the last 30 s step used.
- Recovery codes are random, stored as SHA-256 hashes, and removed when used.
- Setup is stateless: the new secret travels to the browser and back inside an encrypted, 10 minute token,
  and is saved only when a code from it is right.

Host-side reset for a lost phone (the user sets it up again at the next sign-in):
    docker compose exec web python -m app.mfa reset <user>
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import sys
import time
from urllib.parse import quote

from . import hxstore, store

STEP, DIGITS, WINDOW = 30, 6, 1          # 30 s codes, 6 digits, accept one step either side for clock drift
RECOVERY_COUNT = 10
SETUP_TTL = 600
ISSUER = "Sungur"

SCHEMA = """CREATE TABLE IF NOT EXISTS mfa(
  username TEXT PRIMARY KEY, secret_enc TEXT NOT NULL, last_step INTEGER DEFAULT 0,
  recovery TEXT DEFAULT '[]', enrolled REAL, enrolled_by TEXT);"""


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


# ---------- TOTP ----------

def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()   # 160 bits, 32 characters, no padding


def code_at(secret, step, digits=DIGITS):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    n = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(n % 10 ** digits).zfill(digits)


def match_step(secret, code, last_step=0, now=None):
    """The step the code belongs to (within the drift window and newer than last_step), else None."""
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{%d}" % DIGITS, code):
        return None
    now_step = int((time.time() if now is None else now) // STEP)
    for step in range(now_step - WINDOW, now_step + WINDOW + 1):
        if step > last_step and hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def grouped(secret):
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


def otpauth_uri(user, secret):
    label = f"{quote(ISSUER)}:{quote(user)}"   # literal colon: some apps do not split on %3A
    return f"otpauth://totp/{label}?secret={secret}&issuer={ISSUER}&algorithm=SHA1&digits={DIGITS}&period={STEP}"


def qr_data_uri(text):
    """QR code as an SVG data: URI, drawn here (the secret never goes to an outside service)."""
    import segno
    return segno.make(text, error="m").svg_data_uri(scale=5, border=2, dark="#000", light="#fff")


# ---------- recovery codes ----------

def _norm_recovery(code):
    return re.sub(r"[^0-9a-f]", "", (code or "").lower())


def _hash(code):
    return hashlib.sha256(_norm_recovery(code).encode()).hexdigest()


def new_recovery_codes():
    out = []
    for _ in range(RECOVERY_COUNT):
        h = secrets.token_hex(5)
        out.append(f"{h[:5]}-{h[5:]}")
    return out


# ---------- storage ----------

def get(user):
    if not user:
        return None
    with store.db() as c:
        r = c.execute("SELECT * FROM mfa WHERE username=?", (user,)).fetchone()
    return dict(r) if r else None


def enrolled_users():
    with store.db() as c:
        return {r["username"] for r in c.execute("SELECT username FROM mfa")}


def stamp(user):
    """Changes whenever MFA is set up or reset: part of the session key, so those end the user's sessions."""
    row = get(user)
    return repr(row["enrolled"]) if row else ""


def save(user, secret, step, by):
    codes = new_recovery_codes()
    with store.db() as c:
        c.execute("INSERT OR REPLACE INTO mfa(username, secret_enc, last_step, recovery, enrolled, enrolled_by) "
                  "VALUES(?,?,?,?,?,?)", (user, hxstore.encrypt(secret), step,
                                          json.dumps([_hash(x) for x in codes]), time.time(), by))
    return codes


def regenerate_recovery(user):
    codes = new_recovery_codes()
    with store.db() as c:
        c.execute("UPDATE mfa SET recovery=? WHERE username=?", (json.dumps([_hash(x) for x in codes]), user))
    return codes


def remaining_recovery(user):
    row = get(user)
    return len(json.loads(row["recovery"] or "[]")) if row else 0


def reset(user):
    with store.db() as c:
        return c.execute("DELETE FROM mfa WHERE username=?", (user,)).rowcount > 0


def check(user, code):
    """"totp", "recovery" or None. A TOTP code moves last_step on (no reuse); a recovery code is used up."""
    row = get(user)
    if not row:
        return None
    raw = (code or "").strip()
    if re.fullmatch(r"\d[\d\s]*", raw):
        step = match_step(hxstore.decrypt(row["secret_enc"]), raw, row["last_step"] or 0)
        if step is None:
            return None
        with store.db() as c:   # only if no other request used this step first
            n = c.execute("UPDATE mfa SET last_step=? WHERE username=? AND last_step<?", (step, user, step)).rowcount
        return "totp" if n else None
    want = _hash(raw)
    if len(_norm_recovery(raw)) != 10:
        return None
    codes = json.loads(row["recovery"] or "[]")
    for h in codes:
        if hmac.compare_digest(h, want):
            codes.remove(h)
            with store.db() as c:
                c.execute("UPDATE mfa SET recovery=? WHERE username=?", (json.dumps(codes), user))
            return "recovery"
    return None


# ---------- setup token (the pending secret, encrypted, between the two setup calls) ----------

def setup_token(user, secret):
    return hxstore.encrypt(json.dumps({"u": user, "s": secret, "e": int(time.time()) + SETUP_TTL}))


def read_setup_token(user, token):
    try:
        d = json.loads(hxstore.decrypt(token))
    except Exception:
        return None
    if d.get("u") != user or int(d.get("e", 0)) < time.time():
        return None
    return d.get("s")


def main(argv):
    if len(argv) != 3 or argv[1] != "reset":
        print("usage: python -m app.mfa reset <user>")
        return 2
    store.init()
    hxstore.init()
    init()
    user = argv[2]
    if reset(user):
        hxstore.audit("host-cli", "mfa.reset", target=user)
        print(f"MFA reset for {user}: they set it up again at their next sign-in.")
        return 0
    print(f"{user} has no MFA set up.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
