"""/api/ti: threat intel settings, status and single lookups (VirusTotal, AbuseIPDB). See ti.py.

Roles: viewer sees cached results only; analyst triggers live lookups (they spend quota and send the
indicator to a third party); admin changes keys and limits."""
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import hxstore, store, ti
from .hxapi import need, user_of
from . import auth

router = APIRouter(prefix="/api/ti")


@router.get("/status")
def status():
    return ti.status()


class SettingsReq(BaseModel):
    vt_key: str | None = None          # None: keep; "": remove the stored key (falls back to .env)
    abuseipdb_key: str | None = None
    vt_per_min: int | None = None
    vt_per_day: int | None = None
    abuseipdb_per_day: int | None = None
    bulk_cap: int | None = None


@router.put("/settings")
def settings(req: SettingsReq, request: Request):
    user = need(request, "admin")
    changed = []
    for src, val in (("virustotal", req.vt_key), ("abuseipdb", req.abuseipdb_key)):
        if val is not None:
            v = val.strip()
            if v and (len(v) < 20 or len(v) > 200 or not v.isascii() or any(ch.isspace() for ch in v)):
                raise HTTPException(400, f"{src} key does not look like an API key")
            ti.set_key(src, v)
            changed.append(f"{src} key {'set' if v else 'removed'}")
    for src, kind, val in (("virustotal", "per_min", req.vt_per_min), ("virustotal", "per_day", req.vt_per_day),
                           ("abuseipdb", "per_day", req.abuseipdb_per_day)):
        if val is not None:
            if not 1 <= val <= 1_000_000:
                raise HTTPException(400, "limits must be between 1 and 1,000,000")
            ti.set_limit(src, kind, val)
            changed.append(f"{src} {kind}={val}")
    if req.bulk_cap is not None:
        if not 1 <= req.bulk_cap <= 100_000:
            raise HTTPException(400, "bulk cap must be between 1 and 100,000")
        ti._set("bulk_cap", req.bulk_cap)
        changed.append(f"bulk_cap={req.bulk_cap}")
    hxstore.audit(user, "ti.settings", None, "threat intel", detail={"changed": changed})  # never the key itself
    return ti.status()


@router.post("/test")
def test(request: Request):
    """One live lookup of a well-known public resolver per configured source (costs one call each)."""
    user = need(request, "admin")
    out = {}
    for s in ti.SOURCES:
        if not ti.api_key(s):
            out[s] = {"ok": False, "error": "no key"}
            continue
        r = ti.query(s, "ip", "8.8.8.8", refresh=True, user=user, case="settings-test")
        out[s] = {"ok": not r.get("error"), "error": r.get("error"), "retry_in": r.get("retry_in")}
    return out


@router.get("/lookup")
def lookup(v: str, request: Request, live: int = 0, refresh: int = 0, case: str = ""):
    """Cached result; live=1 (analyst) asks the services for what is missing or stale, refresh=1 for all."""
    user = user_of(request)
    if live and not auth.has_role(user, "analyst"):
        raise HTTPException(403, "live lookups need the analyst role")
    live = bool(live)
    try:
        return ti.lookup(v, live=live, detail=live, refresh=bool(refresh) and live, user=user, case=case or None)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.get("/seen")
def seen(v: str, request: Request):
    """Cases and HX alerts in this Sungur that contain the IP or hash (local search, nothing leaves)."""
    user_of(request)
    from . import tihash
    try:
        return tihash.seen(v)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.delete("/jobs/{jid}")
def cancel(jid: str, request: Request):
    user = need(request, "analyst")
    j = ti.get_job(jid)
    if not j or not store.visible(j["case_id"]):
        raise HTTPException(404, "job not found")
    ti.cancel_job(jid)
    hxstore.audit(user, "ti.enrich.cancel", None, j["case_id"], detail={"job": jid})
    return {"ok": True}
