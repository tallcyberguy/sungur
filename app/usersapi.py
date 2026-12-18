"""Administration > Users (admin only), each user's own password change and two-step sign-in (MFA) setup.

.env accounts are listed read-only: they change in .env. Temporary passwords are returned once and never
stored or logged in clear. Every change is audited.
"""
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import auth, hxstore, mfa, users

router = APIRouter(prefix="/api")


def need_admin(request: Request):
    user = request.state.user
    if not auth.has_role(user, "admin"):
        raise HTTPException(403, "admin role required")
    return user


def app_user_or_404(name):
    if name in auth.accounts():
        raise HTTPException(400, f"{name} is defined in .env: change it there")
    u = users.get(name)
    if not u:
        raise HTTPException(404, "no such user")
    return u


@router.get("/users")
def list_users(request: Request):
    need_admin(request)
    last = users.last_sign_ins()
    with_mfa = mfa.enrolled_users()

    def mfa_state(name):   # on, off (asked to set it up at the next sign-in) or exempt (the master admin)
        return "exempt" if name == auth.admin_user() else "on" if name in with_mfa else "off"
    out = []
    for name in auth.accounts():
        out.append({"username": name, "display_name": "", "source": "env", "role": auth.env_role(name),
                    "disabled": False, "must_change": False, "created": None, "created_by": None,
                    "last_sign_in": last.get(name), "break_glass": name == auth.admin_user(),
                    "mfa": mfa_state(name)})
    for u in users.all_users():
        if u["username"] in auth.accounts():
            continue  # shadowed by .env
        out.append({"username": u["username"], "display_name": u["display_name"], "source": "app", "role": u["role"],
                    "disabled": bool(u["disabled"]), "must_change": bool(u["must_change"]), "created": u["created"],
                    "created_by": u["created_by"], "last_sign_in": last.get(u["username"]), "break_glass": False,
                    "mfa": mfa_state(u["username"])})
    return {"users": out, "roles": list(users.ROLES), "min_password": users.MIN_LEN}


class NewUser(BaseModel):
    username: str
    role: str = "analyst"
    display_name: str = ""


@router.post("/users")
def create_user(req: NewUser, request: Request):
    admin = need_admin(request)
    name = req.username.strip()
    if not users.NAME_RE.match(name):
        raise HTTPException(400, "user name: 2-64 characters, letters, digits and . _ @ - (starting with a letter "
                                 "or digit)")
    if req.role not in users.ROLES:
        raise HTTPException(400, "role must be viewer, analyst or admin")
    if any(n.lower() == name.lower() for n in auth.accounts()) or users.name_taken(name):
        raise HTTPException(409, "that user name is already in use")
    pw = users.create(name, req.role, req.display_name.strip()[:100], admin)
    hxstore.audit(admin, "user.create", target=name, detail={"role": req.role})
    return {"username": name, "password": pw}


class UserChange(BaseModel):
    role: str | None = None
    display_name: str | None = None
    disabled: bool | None = None


@router.patch("/users/{name}")
def change_user(name: str, req: UserChange, request: Request):
    admin = need_admin(request)
    u = app_user_or_404(name)
    cols, detail = {}, {}
    if req.role is not None and req.role != u["role"]:
        if req.role not in users.ROLES:
            raise HTTPException(400, "role must be viewer, analyst or admin")
        if name == admin:
            raise HTTPException(400, "you cannot change your own role")
        cols["role"], detail["role"] = req.role, f"{u['role']} -> {req.role}"
    if req.disabled is not None and bool(req.disabled) != bool(u["disabled"]):
        if name == admin:
            raise HTTPException(400, "you cannot disable your own account")
        cols["disabled"], detail["disabled"] = 1 if req.disabled else 0, bool(req.disabled)
    if req.display_name is not None and req.display_name.strip()[:100] != u["display_name"]:
        cols["display_name"] = detail["display_name"] = req.display_name.strip()[:100]
    if cols:
        users.update(name, **cols)
        action = "user.disable" if detail.get("disabled") is True else \
                 "user.enable" if detail.get("disabled") is False else "user.change"
        hxstore.audit(admin, action, target=name, detail=detail)
    return {"ok": True}


@router.post("/users/{name}/reset")
def reset_password(name: str, request: Request):
    admin = need_admin(request)
    app_user_or_404(name)
    if name == admin:
        raise HTTPException(400, "change your own password from your account menu")
    pw = users.temp_password()
    users.set_password(name, pw, must_change=True)   # also ends that user's sessions
    hxstore.audit(admin, "user.reset_password", target=name)
    return {"username": name, "password": pw}


@router.post("/users/{name}/mfa-reset")
def reset_user_mfa(name: str, request: Request):
    """Lost phone: remove the user's MFA. Their sessions end and they set it up again at the next sign-in."""
    admin = need_admin(request)
    if auth.account(name) is None:
        raise HTTPException(404, "no such user")
    if name == admin:
        raise HTTPException(400, "set up your own MFA again from your account menu")
    if not mfa.reset(name):
        raise HTTPException(400, f"{name} has no MFA set up")
    hxstore.audit(admin, "mfa.reset", target=name)
    return {"ok": True}


class PasswordChange(BaseModel):
    current: str
    new: str


@router.post("/account/password")
async def change_own_password(req: PasswordChange, request: Request):
    user = request.state.user
    if not user:
        raise HTTPException(401, "login required")
    if user in auth.accounts():
        raise HTTPException(400, "this account is defined in .env: change its password there")
    if not await auth.throttle(user):
        raise HTTPException(429, "Too many failed attempts, wait a few minutes")
    if auth.verify(user, req.current) != "ok":
        hxstore.audit(user, "account.password", result="failed")
        await auth.failed(user)
        raise HTTPException(400, "current password is wrong")
    problem = users.password_problem(user, req.new)
    if problem:
        raise HTTPException(400, problem)
    if req.new == req.current:
        raise HTTPException(400, "choose a password different from the current one")
    users.set_password(user, req.new, must_change=False)   # ends this user's other sessions
    hxstore.audit(user, "account.password")
    r = JSONResponse({"ok": True})
    r.set_cookie(value=auth.make_token(user), **auth.cookie_args())   # keep this session signed in
    return r


# ---------- two-step sign-in (MFA) for your own account ----------

NO_STORE = {"Cache-Control": "no-store"}


def mfa_account(request: Request):
    user = request.state.user
    if not user:
        raise HTTPException(401, "login required")
    a = auth.account(user)
    if a["mfa_exempt"]:
        raise HTTPException(400, "the master admin signs in with its password only")
    return user, a


class MfaSetup(BaseModel):
    password: str = ""
    code: str = ""


@router.post("/mfa/setup")
async def mfa_setup(req: MfaSetup, request: Request):
    """A new secret, shown as a QR code and as a setup key. Nothing is saved until /mfa/confirm."""
    user, a = mfa_account(request)
    if a["mfa"]:   # setting up again (new phone): prove both factors
        if not await auth.throttle(user):
            raise HTTPException(429, "Too many failed attempts, wait a few minutes")
        if auth.verify(user, req.password) != "ok" or not mfa.check(user, req.code):
            hxstore.audit(user, "mfa.setup", result="failed")
            await auth.failed(user)
            raise HTTPException(400, "password or code is wrong")
    secret = mfa.new_secret()
    uri = mfa.otpauth_uri(user, secret)
    return JSONResponse({"key": mfa.grouped(secret), "account": f"{mfa.ISSUER} ({user})", "issuer": mfa.ISSUER,
                         "qr": mfa.qr_data_uri(uri), "token": mfa.setup_token(user, secret)}, headers=NO_STORE)


class MfaConfirm(BaseModel):
    token: str
    code: str


@router.post("/mfa/confirm")
async def mfa_confirm(req: MfaConfirm, request: Request):
    """Save the new secret once a code from it is right; returns the recovery codes (shown once)."""
    user, a = mfa_account(request)
    secret = mfa.read_setup_token(user, req.token)
    if not secret:
        raise HTTPException(400, "setup expired, start again")
    if not await auth.throttle(user):
        raise HTTPException(429, "Too many failed attempts, wait a few minutes")
    step = mfa.match_step(secret, req.code)
    if step is None:
        hxstore.audit(user, "mfa.enroll", result="failed")
        await auth.failed(user)
        raise HTTPException(400, "wrong code: check that the phone's time is set automatically, then try the next code")
    codes = mfa.save(user, secret, step, user)   # also ends this user's other sessions (new MFA stamp)
    hxstore.audit(user, "mfa.enroll", detail={"again": a["mfa"]})
    r = JSONResponse({"recovery_codes": codes}, headers=NO_STORE)
    r.set_cookie(value=auth.make_token(user), **auth.cookie_args())   # keep this session signed in
    return r


class MfaCode(BaseModel):
    code: str


@router.post("/mfa/recovery")
async def mfa_new_recovery(req: MfaCode, request: Request):
    """New recovery codes (the old ones stop working); needs a current code from the app."""
    user, a = mfa_account(request)
    if not a["mfa"]:
        raise HTTPException(400, "set up two-step sign-in first")
    if not await auth.throttle(user):
        raise HTTPException(429, "Too many failed attempts, wait a few minutes")
    if mfa.check(user, req.code) != "totp":
        hxstore.audit(user, "mfa.recovery_regenerated", result="failed")
        await auth.failed(user)
        raise HTTPException(400, "wrong or already used code")
    codes = mfa.regenerate_recovery(user)
    hxstore.audit(user, "mfa.recovery_regenerated")
    return JSONResponse({"recovery_codes": codes}, headers=NO_STORE)


@router.get("/mfa")
def mfa_status(request: Request):
    user, a = mfa_account(request)
    return {"enabled": a["mfa"], "recovery_left": mfa.remaining_recovery(user)}
