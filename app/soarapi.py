"""/api/v1: HX alerts for a SOAR or another system, with an API token instead of a browser session.

GET /alerts is a feed: every alert gets a number (its cursor) when Sungur first stores it, and the caller asks for
what came after the last cursor it saw. Reported times cannot do that: a late alert would be missed.

Tokens are made by an admin on the Settings page (/api/tokens), shown once and stored as a SHA-256 hash. A token
works under /api/v1 only, for its tenants only, until it expires or is revoked. The session cookie does not work here.
"""
import hashlib
import json
import logging
import secrets
import time
from datetime import datetime, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from . import auth, hxstore, store

log = logging.getLogger("sungur.api")
SCHEMA = """
CREATE TABLE IF NOT EXISTS api_tokens(
  id TEXT PRIMARY KEY, name TEXT, hash TEXT UNIQUE, tenants TEXT, can_write INTEGER, created_by TEXT, created REAL,
  expires REAL, revoked REAL, last_used REAL);
"""


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


# ---------------- tokens (admins, browser session) ----------------

router = APIRouter(prefix="/api/tokens")


class NewToken(BaseModel):
    name: str
    tenants: list[str]          # ["*"] = every tenant, later ones too
    can_write: bool = False
    days: int = Field(365, ge=1, le=730)


def need_admin(request: Request):
    if not auth.has_role(request.state.user, "admin"):
        raise HTTPException(403, "needs the admin role")
    return request.state.user


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


@router.get("")
def list_tokens(request: Request):
    need_admin(request)
    with store.db() as c:
        rows = [dict(r) for r in c.execute("SELECT id, name, tenants, can_write, created_by, created, expires, revoked, "
                                           "last_used FROM api_tokens ORDER BY created DESC")]
    names = hxstore.tenant_names()
    for r in rows:
        r["tenants"] = [names.get(t, t) for t in json.loads(r["tenants"])]
    return rows


@router.post("")
def create_token(req: NewToken, request: Request):
    user = need_admin(request)
    name = req.name.strip()
    if not 1 <= len(name) <= 80:
        raise HTTPException(400, "give the token a name (at most 80 characters)")
    if req.tenants != ["*"] and (not req.tenants or set(req.tenants) - set(hxstore.tenant_names())):
        raise HTTPException(400, "pick at least one tenant")
    token, tid = "sgr_" + secrets.token_urlsafe(32), hxstore.new_id()
    now = time.time()
    with store.db() as c:
        c.execute("INSERT INTO api_tokens(id,name,hash,tenants,can_write,created_by,created,expires) VALUES(?,?,?,?,?,?,?,?)",
                  (tid, name, _hash(token), json.dumps(req.tenants), int(req.can_write), user, now, now + req.days * 86400))
    hxstore.audit(user, "api.token.create", None, name,
                  detail={"token": tid, "tenants": req.tenants, "can_write": req.can_write, "days": req.days})
    return {"id": tid, "token": token}


@router.delete("/{tid}")
def revoke_token(tid: str, request: Request):
    user = need_admin(request)
    with store.db() as c:
        r = c.execute("SELECT name FROM api_tokens WHERE id=? AND revoked IS NULL", (tid,)).fetchone()
        if not r:
            raise HTTPException(404, "no active token with this id")
        c.execute("UPDATE api_tokens SET revoked=? WHERE id=?", (time.time(), tid))
    hxstore.audit(user, "api.token.revoke", None, r["name"], detail={"token": tid})
    return {"ok": True}


# ---------------- the API (token) ----------------

def caller(request: Request, cred: Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))]):
    """The token of this request: {name, tenants, can_write}."""
    now = time.time()
    with store.db() as c:
        t = c.execute("SELECT * FROM api_tokens WHERE hash=? AND revoked IS NULL AND expires>?",
                      (_hash(cred.credentials), now)).fetchone() if cred else None
        if not t:
            log.warning("API call refused (no valid token) from %s", request.client.host if request.client else "?")
            raise HTTPException(401, "a valid API token is required", headers={"WWW-Authenticate": "Bearer"})
        if now - (t["last_used"] or 0) > 60:  # not a write per call
            c.execute("UPDATE api_tokens SET last_used=? WHERE id=?", (now, t["id"]))
    return {**dict(t), "tenants": json.loads(t["tenants"])}


Caller = Annotated[dict, Depends(caller)]
# a sub-application: its OpenAPI document describes this API only, and the token is required on every route
api = FastAPI(title="Sungur API", version="1.0", description="HX alerts of every tenant for a SOAR.",
              docs_url=None, redoc_url=None, openapi_url=None, servers=[{"url": "/api/v1"}],
              dependencies=[Depends(caller)])


class Tenant(BaseModel):
    id: str
    name: str | None


class Host(BaseModel):
    agent_id: str | None
    hostname: str | None = Field(description="null until Sungur has read the host from the controller")
    ip: str | None
    os: str | None


class Alert(BaseModel):
    cursor: int = Field(description="position in the feed; rises with every alert Sungur stores")
    tenant: Tenant
    id: int = Field(description="alert id on the tenant's HX controller")
    group_key: str = Field(description="same for repeats of one detection on one host: use it to deduplicate")
    title: str | None
    source: str | None
    event_type: str | None
    resolution: str | None
    reported_at: str | None
    event_at: str | None
    host: Host
    status: str
    assignee: str | None
    note: str | None
    indicator: dict | None
    event_values: dict | None


class AlertPage(BaseModel):
    alerts: list[Alert]
    next_cursor: int = Field(description="pass as `after` in the next call; unchanged when there is nothing new")
    has_more: bool


class AlertChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal[hxstore.ALERT_STATUSES] | None = None
    assignee: str | None = Field(None, max_length=200)
    note: str | None = Field(None, max_length=5000, description="replaces the note")


def _alerts(where, args, limit):
    with store.db() as c:
        rows = c.execute("SELECT f.seq, a.*, t.name tenant_name, h.hostname, h.ip, h.os FROM hx_alert_feed f "
                         "JOIN hx_alerts a ON a.tenant_id=f.tenant_id AND a.alert_id=f.alert_id "
                         "JOIN hx_tenants t ON t.id=a.tenant_id "
                         "LEFT JOIN hx_hosts h ON h.tenant_id=a.tenant_id AND h.agent_id=a.agent_id "
                         f"WHERE {where} ORDER BY f.seq LIMIT ?", (*args, limit)).fetchall()
    out = []
    for r in rows:
        raw = json.loads(r["raw"] or "{}")
        ind, ev = raw.get("indicator"), raw.get("event_values")
        key = json.dumps([r["tenant_id"], r["agent_id"] or r["alert_id"], r["source"], r["event_type"], r["title"]])
        out.append({"cursor": r["seq"], "tenant": {"id": r["tenant_id"], "name": r["tenant_name"]}, "id": r["alert_id"],
                    "group_key": hashlib.sha256(key.encode()).hexdigest()[:32],
                    **{k: r[k] for k in ("title", "source", "event_type", "resolution", "reported_at", "event_at",
                                         "assignee", "note")},
                    "host": {k: r[k] for k in ("agent_id", "hostname", "ip", "os")}, "status": r["soc_status"],
                    "indicator": ind if isinstance(ind, dict) else None,
                    "event_values": ev if isinstance(ev, dict) else None})
    return out


def _allowed(token, tenant):
    return token["tenants"] == ["*"] or tenant in token["tenants"]


def _one(token, tenant, alert_id):
    got = _alerts("a.tenant_id=? AND a.alert_id=?", (tenant, alert_id), 1) if _allowed(token, tenant) else []
    if not got:
        raise HTTPException(404, "alert not found")
    return got[0]


@api.get("/alerts", response_model=AlertPage)
def alerts(token: Caller, after: Annotated[int, Query(ge=0, description="next_cursor of the previous call")] = 0,
           since: Annotated[datetime | None, Query(description="only alerts reported at or after this time (UTC when it "
                                                               "has no offset): for the first call")] = None,
           tenant: str = "", limit: Annotated[int, Query(ge=1, le=500)] = 100):
    """Alerts stored after the cursor, oldest first."""
    where, args = ["f.seq>?"], [after]
    if token["tenants"] != ["*"]:
        where.append(f"a.tenant_id IN ({','.join('?' * len(token['tenants']))})")
        args += token["tenants"]
    if tenant:
        where.append("a.tenant_id=?")
        args.append(tenant)
    if since:
        since = since if since.tzinfo else since.replace(tzinfo=timezone.utc)
        where.append("a.reported_at>=?")
        args.append(since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"))
    got = _alerts(" AND ".join(where), args, limit + 1)
    page = got[:limit]
    return {"alerts": page, "next_cursor": page[-1]["cursor"] if page else after, "has_more": len(got) > limit}


@api.get("/alerts/{tenant}/{alert_id}", response_model=Alert)
def alert(tenant: str, alert_id: int, token: Caller):
    return _one(token, tenant, alert_id)


@api.patch("/alerts/{tenant}/{alert_id}", response_model=Alert)
def change_alert(tenant: str, alert_id: int, change: AlertChange, token: Caller):
    """Set the SOC status, assignee or note in Sungur (needs a token with write access; HX itself is not changed)."""
    if not token["can_write"]:
        raise HTTPException(403, "this token is read-only")
    _one(token, tenant, alert_id)
    f = change.model_dump(exclude_none=True)
    if "status" in f:
        f["soc_status"] = f.pop("status")
    if f:
        hxstore.update_alert(tenant, alert_id, **f)
        hxstore.audit(f"api:{token['name']}", "alert.update", tenant, f"alert {alert_id}",
                      detail={**{k: v for k, v in f.items() if k != "note"}, "note": "note" in f, "token": token["id"]})
    return _one(token, tenant, alert_id)


@api.get("/openapi.json", include_in_schema=False)
def openapi_document():
    return api.openapi()
