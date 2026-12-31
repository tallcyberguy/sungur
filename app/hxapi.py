"""/api/hx: multi-tenant Trellix HX operations (tenants, alerts, hosts, acquisitions, sweeps, containment, audit).

Roles (auth.role): viewer reads; analyst requests triage, file acquisitions, sweeps and containment;
admin manages tenants and approves containment and release. Every call that changes something on a
controller, and every tenant change, is written to the audit log.
"""
import json
import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from . import auth, hxclient, hxstore, store
from .hxclient import HXError

router = APIRouter(prefix="/api/hx")
log = logging.getLogger("uvicorn.error")
hxstore.init()
POOL = ThreadPoolExecutor(max_workers=8)
AGENT_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")


def user_of(request: Request):
    return request.state.user


def need(request: Request, role: str):
    if not auth.has_role(request.state.user, role):
        raise HTTPException(403, f"needs the {role} role")
    return request.state.user


def tenant_or_404(tid):
    t = hxstore.get_tenant(tid)
    if not t:
        raise HTTPException(404, "tenant not found")
    return t


def check_agent(aid):
    if not AGENT_RE.match(aid or ""):
        raise HTTPException(400, "bad agent id")


def hx_call(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except HXError as e:
        raise HTTPException(502 if e.status in (0, 500, 502, 503) else 400 if e.status < 500 else 502, str(e))


# ---------------- tenants ----------------

class TenantReq(BaseModel):
    name: str | None = None
    controller: str | None = None
    port: int | None = None
    pin: str | None = None
    api_user: str | None = None
    api_password: str | None = None
    admin_user: str | None = None
    admin_password: str | None = None
    zip_password: str | None = None
    sweep_host_set: str | None = None
    sweep_host_set_name: str | None = None
    poll_minutes: int | None = None
    enabled: int | None = None
    notes: str | None = None


def _tenant_fields(req: TenantReq):
    f = req.model_dump(exclude={"api_password", "admin_password", "zip_password"})
    if f.get("controller") is not None:
        f["controller"] = f["controller"].strip()
        if not re.match(r"^[A-Za-z0-9.\-:\[\]]+$", f["controller"]):
            raise HTTPException(400, "controller must be a host name or IP address (no scheme or path)")
    if f.get("pin") is not None and f["pin"] and not re.fullmatch(r"[0-9a-f]{64}", f["pin"].lower().replace(":", "")):
        raise HTTPException(400, "pin must be a SHA-256 fingerprint (64 hex characters)")
    if f.get("poll_minutes") is not None:
        f["poll_minutes"] = max(1, min(60, f["poll_minutes"]))
    secrets = {"api_secret": req.api_password, "admin_secret": req.admin_password, "zip_secret": req.zip_password}
    return f, secrets


@router.get("/tenants")
def tenants():
    return {"tenants": hxstore.list_tenants(), "key_source": hxstore.key_source()}


@router.post("/tenants")
def create_tenant(req: TenantReq, request: Request):
    user = need(request, "admin")
    if not req.name or not req.controller:
        raise HTTPException(400, "name and controller are required")
    f, secrets = _tenant_fields(req)
    tid = hxstore.save_tenant(None, f, secrets)
    hxstore.audit(user, "tenant.create", tid, req.name, detail={"controller": req.controller, "port": req.port})
    return {"id": tid}


@router.patch("/tenants/{tid}")
def patch_tenant(tid: str, req: TenantReq, request: Request):
    user = need(request, "admin")
    t = tenant_or_404(tid)
    f, secrets = _tenant_fields(req)
    hxstore.save_tenant(tid, f, secrets)
    hxclient.drop_sessions(tid)
    changed = sorted([k for k, v in f.items() if v is not None and str(v) != str(t.get(k))]
                     + [k.replace("_secret", "_password") for k, v in secrets.items() if v])
    hxstore.audit(user, "tenant.update", tid, t["name"], detail={"changed": changed})
    return {"ok": True}


@router.delete("/tenants/{tid}/secret/{field}")
def clear_secret(tid: str, field: str, request: Request):
    user = need(request, "admin")
    t = tenant_or_404(tid)
    name = field.replace("_password", "_secret")
    if name not in hxstore.SECRET_FIELDS:
        raise HTTPException(400, "unknown field")
    hxstore.clear_secret(tid, name)
    hxclient.drop_sessions(tid)
    hxstore.audit(user, "tenant.clear_secret", tid, t["name"], detail={"field": field})
    return {"ok": True}


@router.delete("/tenants/{tid}")
def delete_tenant(tid: str, request: Request):
    user = need(request, "admin")
    t = tenant_or_404(tid)
    hxclient.drop_sessions(tid)
    hxstore.delete_tenant(tid)
    hxstore.audit(user, "tenant.delete", tid, t["name"])
    return {"ok": True}


class CertReq(BaseModel):
    controller: str
    port: int = 3000


@router.post("/cert")
def cert(req: CertReq, request: Request):
    need(request, "admin")
    try:
        return hxclient.fetch_certificate(req.controller.strip(), req.port)
    except OSError as e:
        raise HTTPException(502, f"cannot reach {req.controller}:{req.port}: {e}")


@router.post("/tenants/{tid}/test")
def test_tenant(tid: str, request: Request):
    user = need(request, "admin")
    t = tenant_or_404(tid)
    hxclient.drop_sessions(tid)
    out = {}
    t0 = time.monotonic()
    try:
        s = hxclient.session(t)
        out["version"] = hxclient.version(s)
        out["hosts"] = hxclient.host_total(s)
        out["seconds"] = round(time.monotonic() - t0, 2)
        hxstore.update_tenant_state(tid, version=out["version"], host_total=out["hosts"], last_ok=time.time(),
                                    last_error=None)
        if t.get("admin_user") and t.get("admin_secret"):
            a = hxclient.session(t, admin=True)
            hxclient.version(a)
            out["admin_account"] = "ok"
            a.logout()
        res = "ok"
    except HXError as e:
        out["error"] = str(e)
        res = "failed"
    hxstore.audit(user, "tenant.test", tid, t["name"], res, out)
    if "error" in out:
        raise HTTPException(502, out["error"])
    return out


@router.get("/tenants/{tid}/host_sets")
def tenant_host_sets(tid: str):
    t = tenant_or_404(tid)
    sets = hx_call(lambda: hxclient.host_sets(hxclient.session(t)))
    return [{"_id": str(h.get("_id")), "name": h.get("name"), "type": h.get("type")} for h in sets]


# ---------------- overview ----------------

@router.get("/summary")
def summary():
    counts = hxstore.alert_counts()
    contained = hxstore.contained_hosts()
    jobs = hxstore.list_jobs(active=True)
    out = []
    for t in hxstore.list_tenants():
        c = counts.get(t["id"], {})
        out.append({**{k: t.get(k) for k in ("id", "name", "controller", "enabled", "version", "host_total",
                                              "last_sync", "last_ok", "last_error", "poll_minutes")},
                    "alerts": c, "contained": sum(1 for h in contained if h["tenant_id"] == t["id"]),
                    "jobs": sum(1 for j in jobs if j["tenant_id"] == t["id"])})
    sweeps = [s for s in hxstore.list_sweeps() if s["status"] == "running"]
    return {"tenants": out,
            "totals": {"new_alerts": sum(c.get("new", 0) for c in counts.values()),
                       "new_groups": hxstore.new_group_count(),
                       "open_alerts": sum(c.get("open", 0) for c in counts.values()),
                       "contained": len(contained), "pending_containment": hxstore.pending_contain(),
                       "pending_rules": hxstore.pending_rule_requests(),
                       "active_jobs": len(jobs), "running_sweeps": len(sweeps)}}


# ---------------- alerts ----------------

def alerts_ti(rows):
    """Add each alert's most severe cached threat intel verdict (its IPs and hashes); drop the raw JSON. No lookups."""
    from . import ti
    for a in rows:
        try:
            raw = json.loads(a.pop("raw", None) or "{}")
            a["ti"] = ti.worst_cached(ti.indicators_in(raw.get("event_values") or {}))
        except Exception:  # noqa: BLE001  (threat intel never breaks the alert list)
            a["ti"] = None
    return rows


_IND = {}  # (tenant, alert id) -> its indicators; an alert's raw JSON never changes once stored


def groups_ti(rows):
    """Like alerts_ti, for alert groups: the most severe verdict among all alerts of the group; drops ids."""
    from . import ti
    for g in rows:
        tid, ids = g["tenant_id"], g.pop("ids")
        try:
            for aid, raw in hxstore.alert_raws(tid, [i for i in ids if (tid, i) not in _IND]).items():
                try:
                    _IND[tid, aid] = ti.indicators_in(json.loads(raw or "{}").get("event_values") or {})
                except Exception:  # noqa: BLE001  (one odd alert must not hide the verdict of the others)
                    _IND[tid, aid] = {}
            g["ti"] = ti.worst_cached({v: k for i in ids for v, k in _IND.get((tid, i), {}).items()})
        except Exception:  # noqa: BLE001  (threat intel never breaks the alert list)
            g["ti"] = None
    return rows


def _days(days):
    try:
        return float(days) if days else None
    except ValueError:
        raise HTTPException(400, "days must be a number")


@router.get("/alerts")
def alerts(tenant: str = "", status: str = "", source: str = "", q: str = "", days: str = "",
           offset: int = 0, limit: int = 100, group: bool = False):
    """group: repeats of one detection on one host as one row; total then counts groups, and alerts the alerts."""
    from . import casealerts
    f = dict(tenant_id=tenant or None, status=status or None, source=source or None, q=q or None, days=_days(days),
             offset=max(0, offset), limit=max(1, min(500, limit)))
    if group:
        res = hxstore.list_alert_groups(**f)
        casealerts.mark(res["rows"])
        groups_ti(res["rows"])
    else:
        res = hxstore.list_alerts(**f)
        casealerts.mark(res["rows"])
        alerts_ti(res["rows"])
    res["statuses"] = hxstore.ALERT_STATUSES
    res["sources"] = hxstore.alert_sources()
    return res


@router.get("/alerts/{tid}/{aid}")
def alert(tid: str, aid: int):
    a = hxstore.get_alert(tid, aid)
    if not a:
        raise HTTPException(404, "alert not found")
    a["host"] = hxstore.get_host(tid, a["agent_id"]) if a.get("agent_id") else None
    a["tenant_name"] = (hxstore.get_tenant(tid) or {}).get("name")
    from . import casealerts
    return casealerts.mark([a])[0]


# what an alert is about, per event type: the first value present tells the alerts of a group apart
WHAT = ("processEvent/processCmdLine", "processEvent/processPath", "processEvent/process", "fileWriteEvent/fullPath",
        "fileWriteEvent/fileName", "imageLoadEvent/fullPath", "regKeyEvent/path", "urlMonitorEvent/requestUrl",
        "urlMonitorEvent/hostname", "dnsLookupEvent/hostname", "ipv4NetworkEvent/remoteIP")


def _what(raw):
    """(what, user) of an alert's event values."""
    try:
        ev = json.loads(raw or "{}").get("event_values") or {}
    except ValueError:
        ev = {}
    if not isinstance(ev, dict):
        return "", ""
    user = next((str(v) for k, v in ev.items() if k.endswith("/username") and v), "")
    return next((str(ev[k]) for k in WHAT if ev.get(k)), ""), user


@router.get("/alerts/{tid}/{aid}/group")
def alert_group(tid: str, aid: int, status: str = "", source: str = "", q: str = "", days: str = ""):
    """The alerts grouped with this one under the list's filters: their ids (latest first), and the different
    command lines, files or addresses among them with how often each occurs."""
    total, rows = hxstore.alert_group(tid, aid, status=status or None, source=source or None, q=q or None,
                                      days=_days(days))
    if not rows:
        raise HTTPException(404, "alert not found")
    seen = {}
    for r in rows:
        what, user = _what(r["raw"])
        v = seen.setdefault((what, user), {"what": what[:2000], "user": user, "n": 0, "alert_id": r["alert_id"],
                                           "last_at": r["reported_at"]})
        v["n"] += 1
        v["first_at"] = r["reported_at"]
    # rarest first: the one odd command line is what a long group could hide
    return {"total": total, "ids": [r["alert_id"] for r in rows], "first_at": rows[-1]["reported_at"],
            "last_at": rows[0]["reported_at"], "variants": sorted(seen.values(), key=lambda v: v["n"])[:200],
            "variant_count": len(seen)}


class AlertPatch(BaseModel):
    soc_status: str | None = None
    assignee: str | None = None
    note: str | None = None


class AlertBulk(AlertPatch):
    ids: list[int]
    was: str             # the SOC status the analyst saw; alerts changed since then are left alone
    prev_note: str = ""


@router.post("/alerts/{tid}/bulk")
def bulk_alerts(tid: str, req: AlertBulk, request: Request):
    user = need(request, "analyst")
    tenant_or_404(tid)
    if not 0 < len(req.ids) <= hxstore.GROUP_IDS_MAX:
        raise HTTPException(400, f"give 1 to {hxstore.GROUP_IDS_MAX} alert ids")
    f = {k: v[:5000] for k, v in req.model_dump(include={"soc_status", "assignee", "note"}).items() if v is not None}
    if "soc_status" in f and f["soc_status"] not in hxstore.ALERT_STATUSES:
        raise HTTPException(400, "unknown status")
    done = hxstore.update_alerts(tid, req.ids, req.was, req.prev_note, **f) if f else []
    if done and ("soc_status" in f or "assignee" in f):
        hxstore.audit(user, "alert.update", tid, f"{len(done)} alerts",
                      detail={**{k: v for k, v in f.items() if k != "note"}, "alerts": done})
    return {"updated": len(done)}


@router.patch("/alerts/{tid}/{aid}")
def patch_alert(tid: str, aid: int, req: AlertPatch, request: Request):
    user = need(request, "analyst")
    a = hxstore.get_alert(tid, aid)
    if not a:
        raise HTTPException(404, "alert not found")
    f = {k: v[:5000] for k, v in req.model_dump().items() if v is not None}
    if "soc_status" in f and f["soc_status"] not in hxstore.ALERT_STATUSES:
        raise HTTPException(400, "unknown status")
    if f:
        hxstore.update_alert(tid, aid, **f)
        if "soc_status" in f or "assignee" in f:
            hxstore.audit(user, "alert.update", tid, f"alert {aid}",
                          detail={k: v for k, v in f.items() if k != "note"})
    return {"ok": True}


# ---------------- hosts ----------------

@router.get("/hosts/search")
def host_search(q: str, tenant: str = ""):
    q = q.strip()
    if len(q) < 2:
        raise HTTPException(400, "type at least 2 characters")
    ts = [tenant_or_404(tenant)] if tenant else hxstore.list_tenants(public=False, enabled_only=True)

    def one(t):
        try:
            rows = hxclient.search_hosts(hxclient.session(t), q)
            for h in rows:
                hxstore.upsert_host(t["id"], h)
            return {"tenant_id": t["id"], "tenant": t["name"],
                    "hosts": [hxstore.host_row(h) for h in rows]}
        except HXError as e:
            return {"tenant_id": t["id"], "tenant": t["name"], "error": str(e), "hosts": []}
    return list(POOL.map(one, ts))


@router.get("/hosts/{tid}/{aid}")
def host_detail(tid: str, aid: str):
    check_agent(aid)
    t = tenant_or_404(tid)
    out = {"tenant_id": tid, "tenant": t["name"], "agent_id": aid, "cached": hxstore.get_host(tid, aid)}
    try:
        s = hxclient.session(t)
        h = hxclient.host(s, aid)
        hxstore.upsert_host(tid, h)
        out["summary"] = h
        futs = {k: POOL.submit(fn, s, aid) for k, fn in (("sysinfo", hxclient.sysinfo),
                                                          ("containment", hxclient.containment),
                                                          ("acquisitions", hxclient.host_acquisitions))}
        for k, f in futs.items():
            try:
                out[k] = f.result()
            except HXError as e:
                out[k + "_error"] = str(e)
    except HXError as e:
        out["error"] = str(e)
    out["alerts"] = groups_ti(hxstore.list_alert_groups(tenant_id=tid, agent_id=aid, limit=200)["rows"])
    out["jobs"] = hxstore.list_jobs(tid, aid)
    out["requests"] = [_with_case(r) for r in hxstore.list_contain() if r["tenant_id"] == tid and r["agent_id"] == aid]
    return out


def _hostname(tid, aid):
    h = hxstore.get_host(tid, aid) or {}
    return h.get("hostname") or aid


class TriageReq(BaseModel):
    req_timestamp: str | None = None
    comment: str = ""


@router.post("/hosts/{tid}/{aid}/triage")
def triage(tid: str, aid: str, req: TriageReq, request: Request):
    user = need(request, "analyst")
    check_agent(aid)
    t = tenant_or_404(tid)
    ts = (req.req_timestamp or "").strip() or None
    if ts and not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?Z?", ts):
        raise HTTPException(400, "timestamp must be UTC like 2026-12-09T20:45:00Z")
    if ts and not ts.endswith("Z"):
        ts += "Z"
    host = _hostname(tid, aid)
    try:
        d = hxclient.request_triage(hxclient.session(t), aid, ts)
    except HXError as e:
        hxstore.audit(user, "hx.triage", tid, host, "failed", {"agent": aid, "error": str(e)})
        raise HTTPException(502, str(e))
    jid = hxstore.new_job(tid, aid, host, "triage", d.get("_id"), {"req_timestamp": ts, "comment": req.comment},
                          d.get("state") or "REQUESTED", user)
    hxstore.audit(user, "hx.triage", tid, host, "ok", {"agent": aid, "hx_id": d.get("_id"), "req_timestamp": ts,
                                                        "comment": req.comment})
    return {"job": jid, "hx_id": d.get("_id")}


class FileReq(BaseModel):
    path: str
    raw: bool = True
    comment: str = ""


@router.post("/hosts/{tid}/{aid}/file")
def file_acq(tid: str, aid: str, req: FileReq, request: Request):
    user = need(request, "analyst")
    check_agent(aid)
    t = tenant_or_404(tid)
    path = req.path.strip()
    if not re.match(r"^([A-Za-z]:[\\/]|/)", path) or path.endswith(("\\", "/")):
        raise HTTPException(400, "give the full path of one file, like C:\\Windows\\System32\\config\\SYSTEM")
    host = _hostname(tid, aid)
    try:
        d = hxclient.request_file(hxclient.session(t), t, aid, path, req.raw, req.comment)
    except HXError as e:
        hxstore.audit(user, "hx.file", tid, host, "failed", {"agent": aid, "path": path, "error": str(e)})
        raise HTTPException(502, str(e))
    jid = hxstore.new_job(tid, aid, host, "file", d.get("_id"), {"path": path, "raw": req.raw, "comment": req.comment},
                          d.get("state") or "REQUESTED", user)
    hxstore.audit(user, "hx.file", tid, host, "ok", {"agent": aid, "hx_id": d.get("_id"), "path": path, "raw": req.raw})
    return {"job": jid, "hx_id": d.get("_id")}


FAILED = ("ERROR", "FAILED", "CANCELLED", "CANCELED", "STOPPED", "DELETED")


class ImportReq(BaseModel):
    kind: str = "triage"
    hx_id: int
    parse: bool = True


@router.post("/hosts/{tid}/{aid}/import")
def import_acq(tid: str, aid: str, req: ImportReq, request: Request):
    """Take over an acquisition made outside Sungur (HX console, another tool) as a Sungur job: Sungur
    downloads it once the controller has it, and with parse=True opens a triage package as a case."""
    user = need(request, "analyst")
    check_agent(aid)
    t = tenant_or_404(tid)
    if req.kind not in hxclient.JOB_PATH:
        raise HTTPException(400, "kind must be triage or file")
    parse = req.parse and req.kind == "triage"
    host = _hostname(tid, aid)
    j = hxstore.find_job(tid, req.kind, req.hx_id)
    if j:
        if j["agent_id"] != aid:
            raise HTTPException(400, "that acquisition belongs to another host")
        if j.get("local_path"):
            if parse and not j.get("case_id"):
                try:
                    hxstore.open_job_case(j)
                except ValueError as e:
                    raise HTTPException(400, str(e))
        elif j["state"] in FAILED:
            raise HTTPException(409, f"the controller reports this acquisition as {j['state']}: nothing to download")
        else:
            hxstore.update_job(j["id"], fetch=1, auto_case=int(parse or bool(j.get("auto_case"))))
        return {"job": j["id"], "existing": True}
    try:
        d = hxclient.job_status(hxclient.session(t), req.kind, req.hx_id)
    except HXError as e:
        hxstore.audit(user, "hx.import", tid, host, "failed", {"agent": aid, "hx_id": req.hx_id, "error": str(e)})
        raise HTTPException(502, str(e))
    owner = (d.get("host") or {}).get("_id")
    if owner and owner != aid:
        raise HTTPException(400, "that acquisition belongs to another host")
    state = (d.get("state") or "REQUESTED").upper()
    if state in FAILED:
        raise HTTPException(409, f"the controller reports this acquisition as {state}: nothing to download")
    actor = (d.get("request_actor") or {}).get("username") or "HX console"
    params = {"imported": True, "original_actor": actor, "request_time": d.get("request_time"),
              "req_timestamp": d.get("req_timestamp"), "comment": d.get("comment") or ""}
    if req.kind == "file":
        params["path"] = "\\".join(x for x in (d.get("req_path"), d.get("req_filename")) if x)
    jid = hxstore.new_job(tid, aid, host, req.kind, req.hx_id, params, state, user,
                          message=f"Imported from the controller (requested by {actor})")
    hxstore.update_job(jid, fetch=1, auto_case=int(parse))
    hxstore.audit(user, "hx.import", tid, host, "ok", {"agent": aid, "kind": req.kind, "hx_id": req.hx_id,
                                                       "state": state, "parse": parse, "original_actor": actor})
    return {"job": jid}


# ---------------- jobs ----------------

@router.get("/jobs")
def jobs(tenant: str = ""):
    return hxstore.list_jobs(tenant or None)


@router.post("/jobs/{jid}/fetch")
def fetch_job(jid: str, request: Request):
    user = need(request, "analyst")
    j = hxstore.get_job(jid)
    if not j:
        raise HTTPException(404, "job not found")
    if j["state"] != "COMPLETE":
        raise HTTPException(409, "the acquisition is not complete yet")
    hxstore.update_job(jid, fetch=1, message="Queued for download")
    hxstore.audit(user, "hx.fetch", j["tenant_id"], j["hostname"], detail={"job": jid, "kind": j["kind"],
                                                                            "hx_id": j["hx_id"]})
    return {"ok": True}


@router.post("/jobs/{jid}/case")
def job_case(jid: str, request: Request):
    """Parse a fetched triage package (.mans) as a Sungur case."""
    user = need(request, "analyst")
    j = hxstore.get_job(jid)
    if not j:
        raise HTTPException(404, "job not found")
    existing = bool(j.get("case_id") and store.get_case(j["case_id"]))
    try:
        cid = hxstore.open_job_case(j)
    except ValueError as e:
        raise HTTPException(404 if "not downloaded" in str(e) else 400, str(e))
    if existing:
        return {"case": cid, "existing": True}
    hxstore.audit(user, "hx.case", j["tenant_id"], j["hostname"], detail={"job": jid, "case": cid})
    return {"case": cid}


@router.get("/jobs/{jid}/download")
def download_job(jid: str, request: Request):
    j = hxstore.get_job(jid)
    if not j or not j.get("local_path") or not Path(j["local_path"]).is_file():
        raise HTTPException(404, "package not downloaded yet")
    p = Path(j["local_path"])
    if hxstore.HX_DIR.resolve() not in p.resolve().parents:
        raise HTTPException(400, "bad path")
    hxstore.audit(user_of(request), "hx.download", j["tenant_id"], j["hostname"], detail={"job": jid})
    return FileResponse(p, filename=p.name, media_type="application/octet-stream")


@router.delete("/jobs/{jid}")
def delete_job(jid: str, request: Request):
    user = need(request, "analyst")
    j = hxstore.get_job(jid)
    if not j:
        raise HTTPException(404, "job not found")
    if j.get("local_path"):
        p = Path(j["local_path"])
        if hxstore.HX_DIR.resolve() in p.resolve().parents:
            p.unlink(missing_ok=True)
    hxstore.delete_job(jid)
    hxstore.audit(user, "hx.job.delete", j["tenant_id"], j["hostname"], detail={"job": jid, "kind": j["kind"]})
    return {"ok": True}


# ---------------- containment ----------------

class ContainReq(BaseModel):
    tenant_id: str
    agent_id: str
    action: str = "contain"
    reason: str
    investigation: str = ""   # the case whose response log gets it once it is approved


def four_eyes():
    return os.environ.get("SUNGUR_HX_FOUR_EYES", "0") == "1"


def _with_case(r):
    """The case of a request by name, for those who may see it; for others there is none."""
    inv = store.get_investigation(r.pop("investigation") or "")
    r["case"] = {"id": inv["id"], "name": inv["name"], "number": inv["number"]} if inv else None
    return r


def _case_fits(inv, tid):
    """A host of one customer must not get into the case, and the report, of another. Known when the customer has an HX tenant."""
    from . import casefile
    own = next((u["tenant_id"] for u in casefile.customers() if u["code"] == inv["customer"]), None)
    return not own or own == tid


@router.get("/containment/cases")
def containment_cases(tenant_id: str, agent_id: str, request: Request):
    """Open cases a containment can belong to. likely: the one of the last request for this host, else the only one with its evidence or alerts."""
    need(request, "analyst")
    check_agent(agent_id)
    out = [i for i in store.list_investigations() if i["status"] != "closed" and _case_fits(i, tenant_id)]
    ids = {i["id"] for i in out}
    with store.db() as c:
        last = c.execute("SELECT investigation FROM hx_contain WHERE tenant_id=? AND agent_id=? AND investigation IS NOT NULL ORDER BY requested_at DESC LIMIT 1",
                         (tenant_id, agent_id)).fetchone()
        seen = {r[0] for r in c.execute("SELECT k.investigation FROM hx_jobs j JOIN cases k ON k.id = j.case_id WHERE j.tenant_id=? AND j.agent_id=? UNION "
                                        "SELECT investigation FROM case_alerts WHERE tenant_id=? AND agent_id=?", (tenant_id, agent_id, tenant_id, agent_id))} & ids
    likely = last[0] if last and last[0] in ids else next(iter(seen)) if len(seen) == 1 else None
    return {"cases": [{k: i[k] for k in ("id", "name", "number")} for i in out], "likely": likely}


@router.get("/containment")
def containment_list():
    names = hxstore.tenant_names()
    reqs = [_with_case(r) for r in hxstore.list_contain()]
    hosts = hxstore.contained_hosts()
    for r in reqs + hosts:
        r["tenant"] = names.get(r["tenant_id"])
    return {"requests": reqs, "contained": hosts, "four_eyes": four_eyes()}


@router.post("/containment")
def containment_request(req: ContainReq, request: Request):
    user = need(request, "analyst")
    check_agent(req.agent_id)
    t = tenant_or_404(req.tenant_id)
    if req.action not in ("contain", "release"):
        raise HTTPException(400, "action must be contain or release")
    if len(req.reason.strip()) < 5:
        raise HTTPException(400, "give a reason (ticket, alert or finding)")
    if hxstore.pending_contain(req.tenant_id, req.agent_id):
        raise HTTPException(409, "there is already a pending request for this host")
    if req.investigation:
        from . import casefile
        if not _case_fits(casefile.need_open(req.investigation), t["id"]):
            raise HTTPException(400, "this case belongs to a customer with another HX tenant")
    host = _hostname(req.tenant_id, req.agent_id)
    cid = hxstore.new_contain(req.tenant_id, req.agent_id, host, req.action, req.reason.strip()[:1000], user, req.investigation or None)
    hxstore.audit(user, f"containment.{req.action}.request", t["id"], host, detail={"request": cid,
                                                                                    "reason": req.reason[:500]})
    return {"id": cid}


def _log_in_case(r, user, state):
    """Into the response log of the case. The host is contained by now: nothing here may turn that into an error.
    None: no case, or one the approver may not know of."""
    from . import responselog
    if not r["investigation"]:
        return None
    try:
        done = responselog.from_hx(r, user, state)
    except Exception:
        log.exception("containment %s is not in the response log", r["id"])
        done = False
    if not done:  # for those who may see the case
        hxstore.audit(user, "response.add", r["tenant_id"], r["hostname"], "failed", {"from": "Trellix HX", "request": r["id"]}, investigation=r["investigation"])
    return done if store.get_investigation(r["investigation"]) else None


@router.post("/containment/{cid}/approve")
def containment_approve(cid: str, request: Request):
    user = need(request, "admin")
    r = hxstore.get_contain(cid)
    if not r or r["state"] != "pending":
        raise HTTPException(404, "no pending request with this id")
    if four_eyes() and r["requested_by"] == user:
        raise HTTPException(403, "four-eyes rule: another admin must approve your own request")
    t = tenant_or_404(r["tenant_id"])
    if not (t.get("admin_user") and t.get("admin_secret")):
        # checked before any call, so a failed approval never leaves a half-done request on the controller
        raise HTTPException(400, f"tenant {t['name']} has no api_admin account: add one on the Tenants page "
                                 "(approval and release need it)")
    steps = []
    try:
        if r["action"] == "contain":
            st, _ = hxclient.contain(hxclient.session(t), r["agent_id"])
            steps.append(f"request {st}")
            state = (hxclient.containment(hxclient.session(t), r["agent_id"]) or {}).get("state")
            if state not in ("contained", "containing"):
                st, _ = hxclient.approve_contain(hxclient.session(t, admin=True), r["agent_id"])
                steps.append(f"approve {st}")
        else:
            st, _ = hxclient.release(hxclient.session(t, admin=True), r["agent_id"])
            steps.append(f"release {st}")
        state = (hxclient.containment(hxclient.session(t), r["agent_id"]) or {}).get("state")
        hxstore.upsert_host(r["tenant_id"], {"_id": r["agent_id"], "containment_state": state})
        hxstore.update_contain(cid, state="done", decided_by=user, decided_at=time.time(),
                               message=f"{', '.join(steps)}; controller state: {state}")
        hxstore.audit(user, f"containment.{r['action']}.approve", t["id"], r["hostname"], "ok",
                      {"request": cid, "requested_by": r["requested_by"], "steps": steps, "state": state})
        logged = _log_in_case(r, user, state)
        return {"ok": True, "state": state, "logged": logged}
    except HXError as e:
        hxstore.update_contain(cid, state="failed", decided_by=user, decided_at=time.time(),
                               message=f"{', '.join(steps)}; error: {e}")
        hxstore.audit(user, f"containment.{r['action']}.approve", t["id"], r["hostname"], "failed",
                      {"request": cid, "steps": steps, "error": str(e)})
        raise HTTPException(502, str(e))


class Decision(BaseModel):
    reason: str = ""


@router.post("/containment/{cid}/reject")
def containment_reject(cid: str, req: Decision, request: Request):
    r = hxstore.get_contain(cid)
    if not r or r["state"] != "pending":
        raise HTTPException(404, "no pending request with this id")
    user = request.state.user
    if user != r["requested_by"]:  # the requester may withdraw; anyone else needs admin
        need(request, "admin")
    hxstore.update_contain(cid, state="rejected" if user != r["requested_by"] else "withdrawn", decided_by=user,
                           decided_at=time.time(), message=req.reason[:500])
    hxstore.audit(user, f"containment.{r['action']}.reject", r["tenant_id"], r["hostname"],
                  detail={"request": cid, "reason": req.reason[:500]})
    return {"ok": True}


# ---------------- sweeps (enterprise search) ----------------
# HX combines terms of the same field with OR, but different fields with AND, and takes 25 terms per search (Trellix
# documentation, "How multiple conditions are evaluated" and "Search limits"). A sweep looks for any of its terms, so it
# starts one search per field.
SEARCH_TERMS = 25

class Term(BaseModel):
    field: str
    operator: str = "equals"
    value: str


class SweepReq(BaseModel):
    name: str
    tenants: list[str]
    terms: list[Term]
    host_sets: dict[str, str] = {}


@router.get("/sweeps/fields")
def sweep_fields():
    return {"fields": hxclient.SEARCH_FIELDS, "operators": hxclient.SEARCH_OPERATORS}


@router.get("/sweeps")
def sweeps():
    names = hxstore.tenant_names()
    out = hxstore.list_sweeps()
    for s in out:
        for r in s["runs"]:
            r["tenant"] = names.get(r["tenant_id"])
    return out


@router.post("/sweeps")
def sweep_start(req: SweepReq, request: Request):
    user = need(request, "analyst")
    terms = [t.model_dump() for t in req.terms if t.value.strip()]
    for t in terms:
        t["value"] = t["value"].strip()
        if t["field"] not in hxclient.SEARCH_FIELDS or t["operator"] not in hxclient.SEARCH_OPERATORS:
            raise HTTPException(400, f"unsupported field or operator: {t['field']} {t['operator']}")
    if not terms or len(terms) > 50:
        raise HTTPException(400, "give 1 to 50 search terms")
    if not req.tenants:
        raise HTTPException(400, "pick at least one tenant")
    ts = [tenant_or_404(tid) for tid in dict.fromkeys(req.tenants)]
    fields = {}
    for t in terms:
        fields.setdefault(t["field"], []).append(t)
    parts = [(f, same[i:i + SEARCH_TERMS]) for f, same in fields.items() for i in range(0, len(same), SEARCH_TERMS)]

    def one(t):
        hs, out = req.host_sets.get(t["id"]) or t.get("sweep_host_set"), []
        for n, (field, some) in enumerate(parts):
            r = {"tenant_id": t["id"], "part": n, "field": field, "host_set": hs, "search_id": None, "state": "FAILED", "message": ""}
            try:
                if not hs:
                    raise HXError(None, "no host set: set a default sweep host set for this tenant")
                d = hxclient.start_search(hxclient.session(t), hs, some)
                r.update(search_id=d.get("_id"), state=d.get("state") or "RUNNING")
            except HXError as e:  # the other fields are still searched
                r["message"] = str(e)
            out.append(r)
        return out
    runs = [r for rs in POOL.map(one, ts) for r in rs]
    sid = hxstore.new_sweep(req.name.strip()[:200] or "sweep", terms, user, runs)
    for r in runs:
        hxstore.audit(user, "hx.sweep", r["tenant_id"], req.name[:200], "ok" if r["search_id"] else "failed",
                      {"sweep": sid, "search_id": r["search_id"], "host_set": r["host_set"], "terms": parts[r["part"]][1],
                       "error": r["message"] or None})
    hxstore.finish_sweeps()
    return {"id": sid, "runs": runs}


@router.get("/sweeps/{sid}")
def sweep(sid: str):
    s = hxstore.get_sweep(sid)
    if not s:
        raise HTTPException(404, "sweep not found")
    names = hxstore.tenant_names()
    for r in s["runs"]:
        r["tenant"] = names.get(r["tenant_id"])
    return s


def _sweep_each(sid, user, action, fn):
    s = hxstore.get_sweep(sid)
    if not s:
        raise HTTPException(404, "sweep not found")
    errors = []
    for r in s["runs"]:
        if not r.get("search_id"):
            continue
        t = hxstore.get_tenant(r["tenant_id"])
        if not t:
            continue
        try:
            fn(hxclient.session(t), r["search_id"])
            hxstore.update_sweep_run(sid, r["tenant_id"], r["part"], state="STOPPED" if action == "stop" else "DELETED")
        except HXError as e:
            if e.status != 404:
                errors.append(f"{t['name']}: {e}")
        hxstore.audit(user, f"hx.sweep.{action}", r["tenant_id"], s["name"], detail={"sweep": sid,
                                                                                     "search_id": r["search_id"]})
    return s, errors


@router.post("/sweeps/{sid}/stop")
def sweep_stop(sid: str, request: Request):
    user = need(request, "analyst")
    _, errors = _sweep_each(sid, user, "stop", hxclient.stop_search)
    hxstore.finish_sweeps()
    return {"ok": not errors, "errors": errors}


@router.delete("/sweeps/{sid}")
def sweep_delete(sid: str, request: Request):
    """Deletes the searches on the controllers (they count against the controller's search limit) and the sweep."""
    user = need(request, "analyst")
    _, errors = _sweep_each(sid, user, "delete", hxclient.delete_search)
    hxstore.delete_sweep(sid)
    return {"ok": not errors, "errors": errors}


# ---------------- audit ----------------

# ---------------- rules (HX indicators) ----------------

CAT_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,64}$")
IOC_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$")
MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
SYSTEM_CATEGORIES = {"fireeye", "mandiant", "trellix", "fireeye_cms", "mandiant_unrestricted", "fireeye-cms"}


class RuleTest(BaseModel):
    event: str
    field: str
    operator: str
    value: str
    negate: bool = False
    preservecase: bool = False


class RuleCondition(BaseModel):
    cls: str = "execution"
    tests: list[RuleTest]


class RuleReq(BaseModel):
    name: str
    description: str = ""
    category: str = "Custom"
    platforms: list[str] = ["win"]
    conditions: list[RuleCondition]
    tenants: list[str]
    reason: str = ""


class TenantsReq(BaseModel):
    tenants: list[str]
    reason: str = ""


def pick_tenants(ids):
    """['*'] = every enabled tenant."""
    if ids == ["*"]:
        ts = hxstore.list_tenants(public=False, enabled_only=True)
    else:
        ts = [tenant_or_404(t) for t in dict.fromkeys(ids)]
    if not ts:
        raise HTTPException(400, "pick at least one tenant")
    return ts


def rule_conditions(req_conditions):
    """Validate the editor's conditions and turn them into HX test lists (HXTool's format)."""
    if not 1 <= len(req_conditions) <= 50:
        raise HTTPException(400, "a rule needs 1 to 50 conditions")
    out = []
    for i, c in enumerate(req_conditions, 1):
        if c.cls not in hxclient.CONDITION_CLASSES:
            raise HTTPException(400, f"condition {i}: class must be presence or execution")
        if not 1 <= len(c.tests) <= 20:
            raise HTTPException(400, f"condition {i}: 1 to 20 tests")
        if len({t.event for t in c.tests}) > 1:
            raise HTTPException(400, f"condition {i}: all tests of one condition must use the same event type")
        tests = []
        for t in c.tests:
            fields = dict(hxclient.RULE_FIELDS.get(t.event, []))
            if t.field not in fields:
                raise HTTPException(400, f"condition {i}: unknown field {t.event}/{t.field}")
            typ = fields[t.field]
            if t.operator not in hxclient.RULE_OPERATORS[typ]:
                raise HTTPException(400, f"condition {i}: operator {t.operator} not allowed for {t.field}")
            v = t.value.strip()
            if not v or len(v) > 2000:
                raise HTTPException(400, f"condition {i}: {t.field} needs a value (at most 2000 characters)")
            if typ == "integer" and not v.isdigit():
                raise HTTPException(400, f"condition {i}: {t.field} must be a number")
            if typ == "ipv4" and not IPV4_RE.match(v):
                raise HTTPException(400, f"condition {i}: {t.field} must be an IPv4 address")
            if typ == "md5" and not MD5_RE.match(v):
                raise HTTPException(400, f"condition {i}: {t.field} must be an MD5 hash")
            if t.operator == "matches":
                try:
                    re.compile(v)
                except re.error as e:
                    raise HTTPException(400, f"condition {i}: bad regular expression: {e}")
            test = {"token": f"{t.event}/{t.field}", "type": typ, "operator": t.operator, "value": v}
            if t.negate:
                test["negate"] = True
            if t.preservecase:
                test["preservecase"] = True
            tests.append(test)
        out.append({"cls": c.cls, "tests": tests})
    return out


def _push_rule(t, rule):
    """Create the indicator and its conditions on one controller; remove it again if a condition is refused."""
    s = hxclient.session(t)
    d = hxclient.create_indicator(s, rule["category"], rule["name"], rule["description"], rule["platforms"],
                                  create_text="Sungur")
    ioc = d.get("uri_name") or d.get("_id")
    if not ioc:
        raise HXError(0, "controller did not return the new indicator id")
    try:
        for c in rule["conditions"]:
            hxclient.add_condition(s, rule["category"], ioc, c["cls"], c["tests"])
    except HXError as e:
        try:
            hxclient.delete_indicator(s, rule["category"], ioc)
        except HXError:
            pass
        raise HXError(e.status, f"condition refused, indicator removed again: {e}")
    return str(ioc)


def push_rule(rid, tenants, user):
    rule = hxstore.get_rule(rid)
    done = {x["tenant_id"] for x in rule["tenants"] if x["state"] == "active"}

    def one(t):
        if t["id"] in done:
            return t, "active", None, "already on this tenant"
        try:
            return t, "active", _push_rule(t, rule), ""
        except HXError as e:
            return t, "failed", None, str(e)
    out = []
    for t, state, ioc, msg in POOL.map(one, tenants):
        if msg != "already on this tenant":
            hxstore.set_rule_tenant(rid, t["id"], state, ioc, rule["category"], msg)
            hxstore.audit(user, "hx.rule.push", t["id"], rule["name"], "ok" if state == "active" else "failed",
                          {"rule": rid, "indicator": ioc, "category": rule["category"], "error": msg or None,
                           "conditions": rule["conditions"]})
        out.append({"tenant_id": t["id"], "tenant": t["name"], "state": state, "indicator": ioc, "message": msg})
    return out


def remove_rule(rid, tenant_ids, user):
    """Delete the rule's indicator from the given tenants."""
    rule = hxstore.get_rule(rid)
    on = {x["tenant_id"]: x for x in rule["tenants"]}
    out = []
    for tid in [t for t in tenant_ids if t in on]:
        x = on[tid]
        t = hxstore.get_tenant(tid)
        msg = ""
        if t and x.get("ioc_id"):
            try:
                hxclient.delete_indicator(hxclient.session(t), x.get("category") or rule["category"], x["ioc_id"])
            except HXError as e:
                if e.status != 404:
                    msg = str(e)
        if msg:
            hxstore.set_rule_tenant(rid, tid, x["state"], x.get("ioc_id"), x.get("category"), msg)
        else:
            hxstore.drop_rule_tenant(rid, tid)
        hxstore.audit(user, "hx.rule.remove", tid, rule["name"], "failed" if msg else "ok",
                      {"rule": rid, "indicator": x.get("ioc_id"), "error": msg or None})
        out.append({"tenant_id": tid, "tenant": (t or {}).get("name"), "state": "failed" if msg else "removed",
                    "message": msg})
    return out


# Nothing is written to or removed from a controller before an admin approves the request, as with containment.

def rule_reason(reason):
    if len(reason.strip()) < 5:
        raise HTTPException(400, "give a reason (ticket, alert or finding)")
    return reason.strip()[:1000]


def request_rule(rid, action, tenant_ids, reason, user, forget=False):
    rule = hxstore.get_rule(rid)
    qid = hxstore.new_rule_request(rule, action, tenant_ids, reason, user, forget)
    if not qid:
        raise HTTPException(409, "there is already a pending request for this rule")
    hxstore.audit(user, f"hx.rule.{action}.request", None, rule["name"],
                  detail={"request": qid, "rule": rid, "tenants": tenant_ids, "reason": reason[:500]})
    return {"id": rid, "request": qid}


@router.get("/rules/requests")
def rule_requests():
    names = hxstore.tenant_names()
    rules_by_id = {r["id"]: r for r in hxstore.list_rules()}
    out = hxstore.list_rule_requests()
    for q in out:
        rule = rules_by_id.get(q["rule_id"]) or {}
        q["tenant_names"] = [names.get(t, t) for t in q["tenants"]]
        q.update({k: rule.get(k) for k in ("description", "category", "platforms", "conditions", "source")})
    return {"requests": out, "four_eyes": four_eyes()}


@router.post("/rules/requests/{qid}/approve")
def rule_request_approve(qid: str, request: Request):
    user = need(request, "admin")
    q = hxstore.get_rule_request(qid)
    if not q or q["state"] != "pending":
        raise HTTPException(404, "no pending request with this id")
    if four_eyes() and q["requested_by"] == user:
        raise HTTPException(403, "four-eyes rule: another admin must approve your own request")
    if not hxstore.decide_rule_request(qid, "running", user):
        raise HTTPException(409, "someone else just decided this request")
    if q["action"] == "push":
        results = push_rule(q["rule_id"], [t for t in map(hxstore.get_tenant, q["tenants"]) if t], user)
    else:
        results = remove_rule(q["rule_id"], q["tenants"], user)
        if q["forget"] and not hxstore.get_rule(q["rule_id"])["tenants"]:
            hxstore.delete_rule(q["rule_id"])
    bad = [r for r in results if r["state"] == "failed"]
    # no results: every tenant of the request was deleted, or the rule had already left them
    state = "failed" if len(bad) == len(results) else "partly failed" if bad else "done"
    hxstore.finish_rule_request(qid, state, f"{len(results) - len(bad)} of {len(results)} tenant(s) done"
                                + "".join(f"; {r['tenant']}: {r['message']}" for r in bad)[:1000])
    hxstore.audit(user, f"hx.rule.{q['action']}.approve", None, q["rule_name"], "ok" if state == "done" else "failed",
                  {"request": qid, "rule": q["rule_id"], "requested_by": q["requested_by"], "state": state})
    return {"state": state, "results": results}


@router.post("/rules/requests/{qid}/reject")
def rule_request_reject(qid: str, req: Decision, request: Request):
    q = hxstore.get_rule_request(qid)
    if not q or q["state"] != "pending":
        raise HTTPException(404, "no pending request with this id")
    user = request.state.user
    if user != q["requested_by"]:  # the requester may withdraw; anyone else needs admin
        need(request, "admin")
    state = "rejected" if user != q["requested_by"] else "withdrawn"
    if not hxstore.decide_rule_request(qid, state, user, req.reason[:500]):
        raise HTTPException(409, "someone else just decided this request")
    hxstore.audit(user, f"hx.rule.{q['action']}.reject", None, q["rule_name"],
                  detail={"request": qid, "rule": q["rule_id"], "state": state, "reason": req.reason[:500]})
    return {"ok": True}


@router.get("/rules/meta")
def rules_meta():
    return {"fields": {k: [{"name": n, "type": t} for n, t in v] for k, v in hxclient.RULE_FIELDS.items()},
            "operators": hxclient.RULE_OPERATORS, "classes": list(hxclient.CONDITION_CLASSES),
            "platforms": list(hxclient.RULE_PLATFORMS)}


@router.get("/rules")
def rules():
    names = hxstore.tenant_names()
    out = hxstore.list_rules()
    for r in out:
        for x in r["tenants"]:
            x["tenant"] = names.get(x["tenant_id"])
    return out


@router.get("/rules/categories")
def rule_categories(tenant: str = ""):
    ts = pick_tenants([tenant] if tenant else ["*"])

    def one(t):
        try:
            return t, hxclient.indicator_categories(hxclient.session(t)), ""
        except HXError as e:
            return t, [], str(e)
    cats, errors = {}, []
    for t, rows, err in POOL.map(one, ts):
        if err:
            errors.append(f"{t['name']}: {err}")
        for c in rows:
            key = c.get("uri_name") or c.get("name")
            if not key:
                continue
            e = cats.setdefault(key, {"uri_name": key, "name": c.get("name") or key, "tenants": [],
                                      "edit_policy": c.get("ui_edit_policy"),
                                      "system": key.lower() in SYSTEM_CATEGORIES})
            e["tenants"].append(t["id"])
    return {"categories": sorted(cats.values(), key=lambda c: (c["system"], c["name"].lower())), "errors": errors}


@router.post("/rules")
def rule_create(req: RuleReq, request: Request):
    user = need(request, "analyst")
    name = req.name.strip()
    if not 1 <= len(name) <= 200:
        raise HTTPException(400, "give the rule a name (at most 200 characters)")
    cat = req.category.strip() or "Custom"
    if not CAT_RE.match(cat) or cat.lower() in SYSTEM_CATEGORIES:
        raise HTTPException(400, "pick a custom category (vendor categories are read-only)")
    plats = [p for p in dict.fromkeys(req.platforms) if p in hxclient.RULE_PLATFORMS]
    if not plats:
        raise HTTPException(400, "pick at least one platform")
    conditions = rule_conditions(req.conditions)
    tenants = pick_tenants(req.tenants)
    reason = rule_reason(req.reason)
    rid = hxstore.new_rule(name, req.description.strip()[:2000], cat, plats, conditions, user, "editor")
    return request_rule(rid, "push", [t["id"] for t in tenants], reason, user)


@router.post("/rules/{rid}/push")
def rule_push(rid: str, req: TenantsReq, request: Request):
    user = need(request, "analyst")
    if not hxstore.get_rule(rid):
        raise HTTPException(404, "rule not found")
    return request_rule(rid, "push", [t["id"] for t in pick_tenants(req.tenants)], rule_reason(req.reason), user)


@router.post("/rules/{rid}/remove")
def rule_remove(rid: str, req: TenantsReq, request: Request):
    """Request deleting the rule's indicator from the given tenants (['*'] = everywhere it is, and forget the rule)."""
    user = need(request, "analyst")
    rule = hxstore.get_rule(rid)
    if not rule:
        raise HTTPException(404, "rule not found")
    on = [x["tenant_id"] for x in rule["tenants"]]
    ids = on if req.tenants == ["*"] else [t for t in req.tenants if t in on]
    if not ids:
        raise HTTPException(400, "pick at least one tenant the rule is on")
    return request_rule(rid, "remove", ids, rule_reason(req.reason), user, forget=req.tenants == ["*"])


@router.delete("/rules/{rid}")
def rule_forget(rid: str, request: Request):
    """Forget a rule in Sungur once it is on no tenant (or only failed there)."""
    user = need(request, "analyst")
    rule = hxstore.get_rule(rid)
    if not rule:
        raise HTTPException(404, "rule not found")
    if any(x["state"] == "active" for x in rule["tenants"]):
        raise HTTPException(409, "the rule is still active on a tenant: remove it there first")
    if hxstore.pending_rule_requests(rid):
        raise HTTPException(409, "the rule has a pending request: reject or withdraw it first")
    hxstore.delete_rule(rid)
    hxstore.audit(user, "hx.rule.forget", None, rule["name"], detail={"rule": rid})
    return {"ok": True}


@router.get("/indicators")
def indicators(tenant: str = "", q: str = "", category: str = "", system: int = 0):
    """Indicators on the controllers. Vendor categories are left out unless system=1 or a category is given."""
    ts = pick_tenants([tenant] if tenant else ["*"])
    if category and not CAT_RE.match(category):
        raise HTTPException(400, "bad category")

    def one(t):
        try:
            rows, total = hxclient.list_indicators(hxclient.session(t), category or None, q.strip() or None)
            return t, rows, total, ""
        except HXError as e:
            return t, [], 0, str(e)
    out, errors = [], []
    for t, rows, total, err in POOL.map(one, ts):
        if err:
            errors.append(f"{t['name']}: {err}")
        for i in rows:
            cat = i.get("category") or {}
            cname = cat.get("uri_name") or cat.get("name") or ""
            if not system and not category and cname.lower() in SYSTEM_CATEGORIES:
                continue
            st = i.get("stats") or {}
            ioc = i.get("uri_name") or i.get("_id")
            out.append({"tenant_id": t["id"], "tenant": t["name"], "id": i.get("_id"), "uri_name": ioc,
                        "name": i.get("display_name") or i.get("name"), "category": cname,
                        "description": i.get("description"), "platforms": i.get("platforms"),
                        "created_by": (i.get("create_actor") or {}).get("username") or i.get("create_text"),
                        "active_since": i.get("active_since"), "conditions": st.get("active_conditions"),
                        "alerted_hosts": st.get("alerted_agents"), "alerts": st.get("source_alerts"),
                        "sungur_rule": hxstore.rule_by_ioc(t["id"], ioc),
                        "system": cname.lower() in SYSTEM_CATEGORIES})
    return {"indicators": out, "errors": errors}


@router.get("/indicators/{tid}/{cat}/{ioc}")
def indicator_detail(tid: str, cat: str, ioc: str):
    if not CAT_RE.match(cat) or not IOC_RE.match(ioc):
        raise HTTPException(400, "bad indicator")
    t = tenant_or_404(tid)
    s = hxclient.session(t)
    return {"conditions": hx_call(hxclient.indicator_conditions, s, cat, ioc)}


@router.post("/indicators/{tid}/{cat}/{ioc}/copy")
def indicator_copy(tid: str, cat: str, ioc: str, req: TenantsReq, request: Request, name: str = "",
                   target_category: str = "Custom"):
    """Copy an indicator from one tenant to others: read its conditions and request pushing them as a Sungur rule."""
    user = need(request, "analyst")
    reason = rule_reason(req.reason)
    targets = [x["id"] for x in pick_tenants(req.tenants) if x["id"] != tid]
    if not targets:
        raise HTTPException(400, "pick at least one other tenant")
    if not CAT_RE.match(cat) or not IOC_RE.match(ioc) or not CAT_RE.match(target_category) \
            or target_category.lower() in SYSTEM_CATEGORIES:
        raise HTTPException(400, "bad indicator or target category")
    t = tenant_or_404(tid)
    s = hxclient.session(t)
    conds = hx_call(hxclient.indicator_conditions, s, cat, ioc)
    keep = ("token", "type", "operator", "value", "negate", "preservecase")
    conditions = [{"cls": cls, "tests": [{k: x[k] for k in keep if k in x and x[k] not in (None, False)}
                                         for x in (c.get("tests") or [])]}
                  for cls, rows in conds.items() for c in rows if c.get("tests")]
    if not conditions:
        raise HTTPException(400, "the indicator has no conditions to copy")
    info = next((i for i in indicators(tid, "", cat, 1)["indicators"] if str(i["uri_name"]) == ioc), {})
    rid = hxstore.new_rule((name or info.get("name") or ioc)[:200], (info.get("description") or "")[:2000],
                           target_category, info.get("platforms") or ["win"], conditions, user,
                           f"copy of {t['name']} {cat}/{ioc}")
    return request_rule(rid, "push", targets, reason, user)


@router.delete("/indicators/{tid}/{cat}/{ioc}")
def indicator_delete(tid: str, cat: str, ioc: str, request: Request):
    """Delete an indicator Sungur did not create (admin only; vendor categories are refused)."""
    user = need(request, "admin")
    if not CAT_RE.match(cat) or not IOC_RE.match(ioc) or cat.lower() in SYSTEM_CATEGORIES:
        raise HTTPException(400, "vendor indicators cannot be deleted from Sungur")
    t = tenant_or_404(tid)
    hx_call(hxclient.delete_indicator, hxclient.session(t), cat, ioc)
    rid = hxstore.rule_by_ioc(tid, ioc)
    if rid:
        hxstore.drop_rule_tenant(rid, tid)
    hxstore.audit(user, "hx.indicator.delete", tid, f"{cat}/{ioc}")
    return {"ok": True}


# ---------------- enterprise searches on the controllers ----------------

def _search_row(t, d, ours):
    st = d.get("stats") or {}
    hs = d.get("host_set") or {}
    q = d.get("query") or []
    return {"tenant_id": t["id"], "tenant": t["name"], "id": d.get("_id"), "state": d.get("state"),
            "search_state": st.get("search_state"), "running_state": st.get("running_state"),
            "hosts": st.get("hosts"), "skipped": st.get("skipped_hosts"),
            "matched": (st.get("search_state") or {}).get("MATCHED") if isinstance(st.get("search_state"), dict) else None,
            "host_set": hs.get("name") or hs.get("_id"), "host_set_id": hs.get("_id"),
            "created_by": (d.get("create_actor") or {}).get("username"), "created": d.get("create_time"),
            "updated": d.get("update_time"), "input_type": d.get("input_type"),
            "query": q if isinstance(q, list) else [], "displayname": d.get("displayname") or d.get("name"),
            "sungur_sweep": ours.get((t["id"], int(d["_id"]))) if str(d.get("_id", "")).isdigit() else None}


@router.get("/searches")
def searches(tenant: str = ""):
    ts = pick_tenants([tenant] if tenant else ["*"])
    ours = hxstore.sweep_search_ids()

    def one(t):
        try:
            return t, hxclient.list_searches(hxclient.session(t)), ""
        except HXError as e:
            return t, [], str(e)
    out, errors = [], []
    for t, rows, err in POOL.map(one, ts):
        if err:
            errors.append(f"{t['name']}: {err}")
        out += [_search_row(t, d, ours) for d in rows]
    out.sort(key=lambda r: r.get("created") or "", reverse=True)
    return {"searches": out, "errors": errors}


@router.get("/searches/{tid}/{sid}")
def search_detail(tid: str, sid: int):
    t = tenant_or_404(tid)
    s = hxclient.session(t)
    d = hx_call(hxclient.search_info, s, sid)
    hosts = []
    try:
        hosts = hxclient.search_hosts_state(s, sid)
    except HXError:
        pass
    results = hx_call(hxclient.search_results, s, sid, 500)
    return {"search": _search_row(t, d, hxstore.sweep_search_ids()), "hosts": hosts, "results": results}


@router.post("/searches/{tid}/{sid}/stop")
def search_stop(tid: str, sid: int, request: Request):
    user = need(request, "analyst")
    t = tenant_or_404(tid)
    hx_call(hxclient.stop_search, hxclient.session(t), sid)
    hxstore.audit(user, "hx.search.stop", tid, str(sid))
    return {"ok": True}


@router.delete("/searches/{tid}/{sid}")
def search_delete(tid: str, sid: int, request: Request):
    user = need(request, "analyst")
    t = tenant_or_404(tid)
    hx_call(hxclient.delete_search, hxclient.session(t), sid)
    hxstore.audit(user, "hx.search.delete", tid, str(sid))
    return {"ok": True}


@router.post("/searches/{tid}/{sid}/rerun")
def search_rerun(tid: str, sid: int, request: Request):
    """Start the same search again (same query and host set). Only for searches built from simple fields."""
    user = need(request, "analyst")
    t = tenant_or_404(tid)
    s = hxclient.session(t)
    d = hx_call(hxclient.search_info, s, sid)
    q = d.get("query")
    hs = (d.get("host_set") or {}).get("_id")
    if not isinstance(q, list) or not q or not hs:
        raise HTTPException(400, "this search was not built from simple fields (OpenIOC searches cannot be re-run here)")
    terms = [{k: x[k] for k in ("field", "operator", "value") if k in x} for x in q]
    new = hx_call(hxclient.start_search, s, hs, terms)
    hxstore.audit(user, "hx.search.rerun", tid, str(sid), detail={"new_search": new.get("_id"), "terms": terms,
                                                                  "host_set": hs})
    return {"id": new.get("_id")}


@router.get("/audit")
def audit_log(tenant: str = "", user: str = "", action: str = "", offset: int = 0, limit: int = 200):
    res = hxstore.list_audit(tenant or None, user or None, action or None, max(0, offset), max(1, min(1000, limit)))
    names = hxstore.tenant_names()
    for r in res["rows"]:
        r["tenant"] = names.get(r["tenant_id"])
    return res
