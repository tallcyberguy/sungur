"""/api/hx: multi-tenant Trellix HX operations (tenants, alerts, hosts, acquisitions, sweeps, containment, audit).

Roles (auth.role): viewer reads; analyst requests triage, file acquisitions, sweeps and containment;
admin manages tenants and approves containment and release. Every call that changes something on a
controller, and every tenant change, is written to the audit log.
"""
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from . import auth, hxclient, hxstore
from .hxclient import HXError

router = APIRouter(prefix="/api/hx")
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
                       "open_alerts": sum(c.get("open", 0) for c in counts.values()),
                       "contained": len(contained), "pending_containment": hxstore.pending_contain(),
                       "active_jobs": len(jobs), "running_sweeps": len(sweeps)}}


# ---------------- alerts ----------------

@router.get("/alerts")
def alerts(tenant: str = "", status: str = "", source: str = "", q: str = "", days: str = "",
           offset: int = 0, limit: int = 100):
    try:
        days_n = float(days) if days else None
    except ValueError:
        raise HTTPException(400, "days must be a number")
    res = hxstore.list_alerts(tenant or None, status or None, source or None, q or None, days_n,
                              offset=max(0, offset), limit=max(1, min(500, limit)))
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
    return a


class AlertPatch(BaseModel):
    soc_status: str | None = None
    assignee: str | None = None
    note: str | None = None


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
    out["alerts"] = hxstore.list_alerts(tid, agent_id=aid, limit=200)["rows"]
    out["jobs"] = hxstore.list_jobs(tid, aid)
    out["requests"] = [r for r in hxstore.list_contain() if r["tenant_id"] == tid and r["agent_id"] == aid]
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


def four_eyes():
    return os.environ.get("SUNGUR_HX_FOUR_EYES", "1") != "0"


@router.get("/containment")
def containment_list():
    names = hxstore.tenant_names()
    reqs = hxstore.list_contain()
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
    host = _hostname(req.tenant_id, req.agent_id)
    cid = hxstore.new_contain(req.tenant_id, req.agent_id, host, req.action, req.reason.strip()[:1000], user)
    hxstore.audit(user, f"containment.{req.action}.request", t["id"], host, detail={"request": cid,
                                                                                    "reason": req.reason[:500]})
    return {"id": cid}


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
        return {"ok": True, "state": state}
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
    ts = [tenant_or_404(tid) for tid in req.tenants]

    def one(t):
        hs = req.host_sets.get(t["id"]) or t.get("sweep_host_set")
        if not hs:
            return t["id"], None, None, "FAILED", "no host set: set a default sweep host set for this tenant"
        try:
            d = hxclient.start_search(hxclient.session(t), hs, terms)
            return t["id"], hs, d.get("_id"), d.get("state") or "RUNNING", ""
        except HXError as e:
            return t["id"], hs, None, "FAILED", str(e)
    runs = list(POOL.map(one, ts))
    sid = hxstore.new_sweep(req.name.strip()[:200] or "sweep", terms, user, runs)
    for tid, hs, search_id, state, msg in runs:
        hxstore.audit(user, "hx.sweep", tid, req.name[:200], "ok" if search_id else "failed",
                      {"sweep": sid, "search_id": search_id, "host_set": hs, "terms": terms, "error": msg or None})
    hxstore.finish_sweeps()
    return {"id": sid, "runs": [{"tenant_id": r[0], "search_id": r[2], "state": r[3], "message": r[4]} for r in runs]}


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
            hxstore.update_sweep_run(sid, r["tenant_id"], state="STOPPED" if action == "stop" else "DELETED")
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

@router.get("/audit")
def audit_log(tenant: str = "", user: str = "", action: str = "", offset: int = 0, limit: int = 200):
    res = hxstore.list_audit(tenant or None, user or None, action or None, max(0, offset), max(1, min(1000, limit)))
    names = hxstore.tenant_names()
    for r in res["rows"]:
        r["tenant"] = names.get(r["tenant_id"])
    return res
