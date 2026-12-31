"""Web app: JSON API + static single-page UI. Binds to 127.0.0.1 via docker-compose."""
import datetime as dt
import decimal
import fnmatch
import functools
import json
import logging
import os
import re
import shutil
import uuid
import zipfile
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import auth, casealerts, casefile, casetasks, chronicle as chron, closing, combined, conclusions, custody, dashboard, evidence, hxapi, hxstore, ioc, iocapi, iocseen, iris, irisapi, mfa, playbooks, report, responselog, rulebook, rulesapi, soarapi, spread, store, ti, tiapi, tihash, usersapi, wordreport

STATIC = Path(__file__).parent / "static"
app = FastAPI(title="Sungur", docs_url=None, redoc_url=None)
app.middleware("http")(auth.middleware)  # every route needs a session except the login page

# Browser-side limits. The UI loads nothing from other hosts and sets inline styles from script, hence
# 'unsafe-inline' for styles only. CyberChef keeps only the no-framing rule: its own page needs inline code,
# and a sandbox breaks it (no cookie for its files, no workers). It still shares Sungur's origin.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
CSP_CYBERCHEF = "frame-ancestors 'none'"


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    cyberchef = request.url.path == "/cyberchef" or request.url.path.startswith("/cyberchef/")
    resp.headers["Content-Security-Policy"] = CSP_CYBERCHEF if cyberchef else CSP
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp

app.mount("/static", StaticFiles(directory=STATIC), name="static")
CYBERCHEF = Path(os.environ.get("SUNGUR_CYBERCHEF", "/opt/cyberchef"))
if (CYBERCHEF / "index.html").is_file():  # baked into the image; absent in a bare dev checkout
    app.mount("/cyberchef", StaticFiles(directory=CYBERCHEF, html=True), name="cyberchef")
store.init()
store.backfill_facts()
mfa.init()
app.include_router(hxapi.router)
app.include_router(dashboard.router)
ti.init()
app.include_router(tiapi.router)
iris.init()
app.include_router(irisapi.router)
ioc.init()
app.include_router(iocapi.router)
conclusions.init()
app.include_router(conclusions.router)
app.include_router(evidence.router)
casefile.init()
app.include_router(casefile.router)
playbooks.init()
app.include_router(playbooks.router)
casetasks.init()
app.include_router(casetasks.router)
responselog.init()
custody.init()
app.include_router(responselog.router)
app.include_router(custody.router)
report.init()
app.include_router(report.router)
wordreport.init()
closing.init()
app.include_router(closing.router)
app.include_router(casealerts.router)
app.include_router(wordreport.router)
app.include_router(combined.router)
app.include_router(spread.router)
app.include_router(usersapi.router)
rulebook.init()
app.include_router(rulesapi.router)
soarapi.init()
app.include_router(soarapi.router)
app.mount("/api/v1", soarapi.api)

STATE_ORDER = ["not_uploaded", "missing_in_zip", "partial", "sparse", "empty", "complete"]


def qi(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def jv(v):
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, dt.datetime):
        return v.isoformat(sep=" ")
    if isinstance(v, (dt.date, dt.time, decimal.Decimal, uuid.UUID)):
        return str(v)
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    return json.dumps(v, default=str, ensure_ascii=False)


def need_case(cid):
    try:
        c = store.get_case(cid)
    except ValueError:
        c = None
    if not c:
        raise HTTPException(404, "case not found")
    return c


def need_db(cid):
    need_case(cid)
    cur = store.case_db(cid)
    if cur is None:
        raise HTTPException(409, "case not processed yet")
    return cur


def info(cur):
    return {k: json.loads(v) for k, v in cur.execute("SELECT key, value FROM case_info").fetchall()}


# ---------------- pages ----------------

# ---------------- login ----------------

class LoginReq(BaseModel):
    username: str
    password: str


@app.get("/login")
def login_page(request: Request):
    from fastapi.responses import RedirectResponse
    a = auth.account(request.state.user) or {}
    if request.state.user and not a.get("must_change") and not a.get("mfa_setup"):
        return RedirectResponse("/", status_code=303)
    return FileResponse(STATIC / "login.html", headers={"Cache-Control": "no-cache"})


def _client(request: Request):
    """Where a sign-in came from, for the audit log (never the password)."""
    return {"ip": request.client.host if request.client else None,
            "agent": (request.headers.get("user-agent") or "")[:200]}


@app.post("/api/login")
async def login(req: LoginReq, request: Request):
    name = req.username.strip()[:100]
    if not await auth.throttle(req.username):
        hxstore.audit(name, "auth.login", result="throttled", detail=_client(request))
        raise HTTPException(429, "Too many failed sign-ins, wait a few minutes")
    outcome = auth.verify(req.username, req.password)
    if outcome != "ok":
        hxstore.audit(name, "auth.login", result="failed" if outcome == "bad" else outcome, detail=_client(request))
        await auth.failed(req.username)
        # "disabled" is only said after a correct password, so it reveals nothing to someone guessing
        raise HTTPException(401, "Wrong user or password" if outcome == "bad" else "This account is disabled")
    a = auth.account(req.username)
    if a["mfa"]:   # second step: no session yet, only proof of the password for a few minutes
        hxstore.audit(req.username, "auth.login", result="mfa_required", detail=_client(request))
        r = JSONResponse({"user": req.username, "mfa": True})
        r.set_cookie(value=auth.make_pending(req.username), **auth.pending_cookie_args())
        return r
    hxstore.audit(req.username, "auth.login", detail=_client(request))
    r = JSONResponse({"user": req.username, "must_change": a["must_change"], "mfa_setup": a["mfa_setup"]})
    r.set_cookie(value=auth.make_token(req.username), **auth.cookie_args())
    return r


class MfaReq(BaseModel):
    code: str


_mfa_tries = {}   # pending-cookie nonce -> wrong codes so far (MFA_TRIES ends that pending sign-in)


@app.post("/api/login/mfa")
async def login_mfa(req: MfaReq, request: Request):
    pend = auth.read_pending(request.cookies.get(auth.MFA_COOKIE, ""))
    if not pend or _mfa_tries.get(pend[1], 0) >= auth.MFA_TRIES:
        r = JSONResponse({"detail": "Sign-in expired, enter your password again"}, status_code=401)
        r.delete_cookie(auth.MFA_COOKIE, path="/")
        return r
    user, nonce = pend
    if not await auth.throttle(user):
        hxstore.audit(user, "auth.mfa", result="throttled", detail=_client(request))
        raise HTTPException(429, "Too many failed sign-ins, wait a few minutes")
    kind = mfa.check(user, req.code)
    if not kind:
        _mfa_tries[nonce] = _mfa_tries.get(nonce, 0) + 1
        hxstore.audit(user, "auth.mfa", result="failed", detail=_client(request))
        await auth.failed(user)
        if _mfa_tries[nonce] >= auth.MFA_TRIES:
            r = JSONResponse({"detail": "Too many wrong codes, enter your password again"}, status_code=401)
            r.delete_cookie(auth.MFA_COOKIE, path="/")
            return r
        raise HTTPException(400, "Wrong or already used code")
    _mfa_tries.pop(nonce, None)
    if len(_mfa_tries) > 1000:
        _mfa_tries.clear()   # nonces of abandoned sign-ins; their cookies expire within minutes anyway
    hxstore.audit(user, "auth.mfa", result="ok" if kind == "totp" else "recovery_code", detail=_client(request))
    a = auth.account(user)
    r = JSONResponse({"user": user, "must_change": a["must_change"], "recovery_left": mfa.remaining_recovery(user)})
    r.delete_cookie(auth.MFA_COOKIE, path="/")
    r.set_cookie(value=auth.make_token(user), **auth.cookie_args())
    return r


@app.post("/api/logout")
def logout(request: Request):
    if request.state.user:
        hxstore.audit(request.state.user, "auth.logout", detail=_client(request))
    r = JSONResponse({"ok": True})
    r.delete_cookie(auth.COOKIE, path="/")
    r.delete_cookie(auth.MFA_COOKIE, path="/")
    return r


@app.get("/api/me")
def me(request: Request):
    a = auth.account(request.state.user) or {}
    return {"user": request.state.user, "role": auth.role(request.state.user), "source": a.get("source"),
            "must_change": bool(a.get("must_change")), "default_password": auth.default_password_in_use(),
            "mfa": bool(a.get("mfa")), "mfa_setup": bool(a.get("mfa_setup")), "mfa_exempt": bool(a.get("mfa_exempt")),
            "four_eyes": hxapi.four_eyes()}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})


# ---------------- cases ----------------

@app.get("/api/cases")
def cases():
    return store.list_cases()


@app.get("/api/cases/{cid}")
def case(cid: str):
    c = need_case(cid)
    c["ready"] = (store.case_dir(cid) / "case.duckdb").exists()
    inv = store.get_investigation(c.get("investigation") or "") if c.get("investigation") else None
    c["investigation_name"] = inv["name"] if inv else None
    c["closed"] = bool(inv) and inv["status"] == "closed"  # nothing in it can be changed
    c["collections"] = store.same_host(c)
    c["statuses"] = store.CASE_STATUSES
    return c


@app.put("/api/evidence")
async def stage_evidence(request: Request, name: str):
    """Step 1 of adding evidence: receive one file. It waits in tmp/stage until /api/evidence/add uses it."""
    try:
        safe = store.safe_filename(name)
    except ValueError as e:
        raise HTTPException(400, str(e))
    size = int(request.headers.get("content-length") or 0)
    free = shutil.disk_usage(store.DATA).free
    if size + store.DISK_RESERVE > free:
        raise HTTPException(507, f"Not enough disk space: the file has {size / 2**30:.1f} GB, "
                                 f"{free / 2**30:.1f} GB is free")
    sid = store.new_stage()
    try:
        with open(store.STAGE / sid / safe, "wb") as f:
            async for chunk in request.stream():
                f.write(chunk)
    except BaseException:
        store.drop_stage(sid)
        raise
    return {"id": sid, "name": safe}


@app.delete("/api/evidence/{sid}")
def drop_staged(sid: str):
    store.drop_stage(sid)
    return {"ok": True}


@app.get("/api/inbox")
def inbox():
    return [{"name": p.name, "size": p.stat().st_size}
            for p in sorted(store.INBOX.iterdir()) if p.is_file() and p.suffix.lower() in store.EVIDENCE_SUFFIXES]


class AddReq(BaseModel):
    staged: list[str] = []      # ids from PUT /api/evidence
    inbox: list[str] = []       # or file names in data/inbox
    investigation: str = ""     # "" = a new one, called title
    title: str = ""
    password: str = ""
    force: bool = False         # add a file that is already in an investigation
    disk_full: bool = False     # disk image only: parse the whole file system, not just triage artifacts


@app.post("/api/evidence/add")
def add_evidence(req: AddReq, request: Request):
    """Step 2: one evidence file, or several loose .evtx files as one set, into a new or existing investigation."""
    files = [store.staged_file(s) for s in req.staged]
    for n in req.inbox:
        p = store.INBOX / Path(n).name
        files.append(p if p.is_file() and p.suffix.lower() in store.EVIDENCE_SUFFIXES else None)
    if not files or None in files:
        raise HTTPException(404, "file not found: upload it again" if req.staged else "file not in inbox")
    if req.investigation:
        casefile.need_open(req.investigation)
    names, size = [f.name for f in files], sum(f.stat().st_size for f in files)
    warning = store.low_disk(size)
    try:
        iid, cids = store.add_evidence(files, req.investigation, req.title, req.password or None,
                                       request.state.user, req.force, req.disk_full)
    except store.DuplicateEvidence as e:
        return JSONResponse({"detail": str(e), "duplicate": e.cases}, status_code=409)
    except (ValueError, zipfile.BadZipFile) as e:
        msg = store.evidence_error(files[0], e)
        return JSONResponse({"detail": msg, "password": msg in (store.NEEDS_PASSWORD, store.WRONG_PASSWORD)},
                            status_code=400)
    for s in req.staged:
        store.drop_stage(s)
    inv = store.get_investigation(iid)
    hxstore.audit(request.state.user, "evidence.add", None, inv["name"],
                  detail={"investigation": iid, "files": names[:50], "bytes": size, "cases": cids}, investigation=iid)
    return {"investigation": iid, "name": inv["name"], "cases": cids, "warning": warning}


@app.post("/api/cases/{cid}/rerun")
def rerun(cid: str, scope: str = "full"):
    c = need_case(cid)
    if c["status"] in ("queued", "running"):
        raise HTTPException(409, "case is already queued or running")
    if scope not in ("full", "detect"):
        raise HTTPException(400, "scope must be full or detect")
    if scope == "detect" and not (store.case_dir(cid) / "case.duckdb").exists():
        raise HTTPException(409, "no parsed data yet: run a full parse first")
    store.queue_case(cid, scope)
    return {"ok": True}


@app.delete("/api/cases/{cid}")
def delete(cid: str, request: Request):
    c = need_case(cid)
    if c["status"] == "running":
        raise HTTPException(409, "case is running")
    custody.follow(c["investigation"])
    store.delete_case(cid)
    hxstore.audit(request.state.user, "evidence.delete", None, c["host"] or c["name"], detail={"case": cid, "file": c["zip_name"], "sha256": c["evidence_sha256"]})
    inv = store.get_investigation(c["investigation"])
    if inv and store.is_bare(inv):
        drop_investigation(inv["id"])
    return {"ok": True}


class MoveReq(BaseModel):
    investigation: str = ""     # another investigation's id, or "new"
    title: str = ""             # name for "new"
    host: str = ""              # or: another host_id of the same investigation, or "new" = a host of its own


@app.post("/api/cases/{cid}/move")
def move(cid: str, req: MoveReq, request: Request):
    c = need_case(cid)
    if bool(req.investigation) == bool(req.host):
        raise HTTPException(400, "give either investigation or host")
    if req.investigation and req.investigation != "new":
        casefile.need_open(req.investigation)
    try:
        if req.host:
            store.set_host(cid, req.host)
        else:
            custody.follow(c["investigation"])
            store.move_case(cid, req.investigation, req.title)
    except ValueError as e:
        raise HTTPException(404, str(e))
    n = store.get_case(cid)
    hxstore.audit(request.state.user, "case.move", None, c.get("host") or c["name"],
                  detail={"case": cid, "from": {"investigation": c["investigation"], "host": c["host_id"]},
                          "to": {"investigation": n["investigation"], "host": n["host_id"]}})
    return {"ok": True, "investigation": n["investigation"], "host": n["host_id"]}


# ---------------- case management ----------------

class CasePatch(BaseModel):
    notes: str | None = None
    case_status: str | None = None
    name: str | None = None


class InvPatch(BaseModel):
    notes: str | None = None
    status: str | None = None
    name: str | None = None


@app.get("/api/investigations")
def investigations():
    sent = iris.links()
    names = {u["code"]: u["name"] for u in casefile.customers()}
    with store.db() as c:
        tasks, late = casetasks.counts(c), responselog.overdue(c)
    return [{**i, **casefile.public(i, names), "iris": sent.get(i["id"]), "tasks": tasks.get(i["id"]), "limits_overdue": late.get(i["id"], [])} for i in store.list_investigations()]


@app.patch("/api/cases/{cid}")
def patch_case(cid: str, req: CasePatch):
    need_case(cid)
    f = {k: v for k, v in req.model_dump().items() if v is not None}
    if "case_status" in f and f["case_status"] not in store.CASE_STATUSES:
        raise HTTPException(400, f"status must be one of {store.CASE_STATUSES}")
    if f:
        store.update_case(cid, **{k: v[:20000] for k, v in f.items()})
    return {"ok": True}


@app.patch("/api/investigations/{iid}")
def patch_investigation(iid: str, req: InvPatch, request: Request):
    inv = casefile.the_case(iid)
    f = {k: v for k, v in req.model_dump().items() if v is not None}
    if f.get("status") == "closed":
        raise HTTPException(400, "close the case on its Overview tab: it needs an outcome")
    if "status" in f and f["status"] not in store.CASE_STATUSES:
        raise HTTPException(400, f"status must be one of {store.CASE_STATUSES}")
    f = {k: v[:20000] for k, v in f.items() if v[:20000] != inv[k]}
    if f:
        store.update_investigation(iid, **f)
        hxstore.audit(request.state.user, "case.change", None, f.get("name", inv["name"]), detail={"to": {k: v[:300] for k, v in f.items()}})
    return {"ok": True}


@app.delete("/api/investigations/{iid}")
def delete_investigation(iid: str, request: Request):
    user = hxapi.need(request, "admin")
    inv = next((i for i in store.list_investigations() if i["id"] == iid), None)
    if not inv:
        raise HTTPException(404, "investigation not found")
    if any(c["status"] == "running" for c in inv["cases"]):
        raise HTTPException(409, "a host in this investigation is running")
    for c in inv["cases"]:
        store.delete_case(c["id"])
    drop_investigation(iid)
    hxstore.audit(user, "case.delete", None, inv["name"], detail={"number": inv["number"], "files": sorted({c["zip_name"] for c in inv["cases"]})[:50]})
    return {"ok": True}


def drop_investigation(iid):
    store.delete_investigation(iid)
    casefile.forget(iid)
    casetasks.forget(iid)
    responselog.forget(iid)
    custody.forget(iid)
    iris.forget(iid)
    ioc.forget(iid)
    conclusions.forget(iid)
    report.forget(iid)
    wordreport.forget(iid)
    closing.forget(iid)
    casealerts.forget(iid)
    if job := ti.active_job(iid, "ioc"):
        ti.cancel_job(job["id"])


# ---------------- case data ----------------

@app.get("/api/cases/{cid}/overview")
def overview(cid: str):
    cur = need_db(cid)
    groups = cur.execute('SELECT "group", sum(count), count(*) FILTER (WHERE count > 0) '
                         'FROM nodes WHERE parent IS NULL GROUP BY "group"').fetchall()
    top = cur.execute('SELECT id, "group", label, count FROM nodes WHERE parent IS NULL AND count > 0 '
                      'AND "group" <> \'Velociraptor results\' ORDER BY count DESC LIMIT 12').fetchall()
    return {"info": info(cur),
            "groups": [{"group": g, "rows": int(r or 0), "nodes": int(n)} for g, r, n in groups],
            "top": [{"id": i, "group": g, "label": l, "count": c} for i, g, l, c in top],
            "case": need_case(cid), "marks": marks_summary(case_marks(cid, cur))}


@app.get("/api/cases/{cid}/tree")
def tree(cid: str):
    cur = need_db(cid)
    rows = cur.execute('SELECT id, "group", label, parent, status, note, count FROM nodes ORDER BY ord').fetchall()
    import yaml  # noqa: local import keeps startup light
    groups = yaml.safe_load((Path(__file__).parent / "nodes.yaml").read_text())["groups"]
    return {"groups": groups,
            "nodes": [dict(id=r[0], group=r[1], label=r[2], parent=r[3], status=r[4], note=r[5],
                           count=r[6]) for r in rows]}


@functools.lru_cache(maxsize=1)
def _artifact_notes():
    import yaml  # local import keeps startup light
    return yaml.safe_load((Path(__file__).parent / "artifact_notes.yaml").read_text())


def about(node):
    """What this artifact proves and what it does not, or None."""
    return next((n for n in _artifact_notes() if any(fnmatch.fnmatchcase(node, p) for p in n["nodes"])), None)


def node_meta(cur, node):
    row = cur.execute('SELECT "table", label, "group", hide, status, note, count FROM nodes WHERE id=?',
                      (node,)).fetchone()
    if not row:
        raise HTTPException(404, "node not found")
    return row


@app.get("/api/cases/{cid}/nodes/{node}/rows")
def rows(cid: str, node: str, offset: int = 0, limit: int = 100, sort: str = "", dir: str = "asc",
         q: str = "", ioc: str = "", part: int = 0):
    cur = need_db(cid)
    table, label, group, hide, status, note, count = node_meta(cur, node)
    if not table:
        return {"label": label, "group": group, "status": status, "note": note, "columns": [],
                "rows": [], "total": 0}
    schema = cur.execute(f"DESCRIBE {qi(table)}").fetchall()
    hidden = set(json.loads(hide or "[]"))
    cols = [(c[0], c[1]) for c in schema if c[0] not in hidden]
    names = [c for c, _ in cols]
    where, params = "", []
    if q:
        where = ("WHERE concat_ws(' | ', " + ", ".join(f"CAST({qi(c)} AS VARCHAR)" for c in names)
                 + ") ILIKE ?")
        params.append(f"%{q}%")
    if ioc:  # the rows that count for this IOC on the list, or that the search over all hosts found
        cond, p = iocseen.where(cur, table, ioc[:1000], bool(part))
        where, params = (f"{where} AND {cond}" if where else f"WHERE {cond}"), params + p
    order = "row_id" if "row_id" in names else "1"
    if sort and sort in names:
        order = f"{qi(sort)} {'DESC' if dir == 'desc' else 'ASC'} NULLS LAST, {order}"
    limit = max(1, min(limit, 500))
    total = count if not where else cur.execute(f"SELECT count(*) FROM {qi(table)} {where}", params).fetchone()[0]
    data = cur.execute(f"SELECT {', '.join(qi(c) for c in names)} FROM {qi(table)} {where} "
                       f"ORDER BY {order} LIMIT {limit} OFFSET {max(0, offset)}", params).fetchall()
    return {"label": label, "group": group, "status": status, "note": note,
            "columns": [{"name": n, "type": t} for n, t in cols],
            "rows": [[jv(v) for v in r] for r in data], "total": total, "about": about(node)}


@app.get("/api/cases/{cid}/nodes/{node}/rows/{row_id}")
def row(cid: str, node: str, row_id: int):
    cur = need_db(cid)
    table, label = node_meta(cur, node)[:2]
    if not table:
        raise HTTPException(404, "no table")
    res = cur.execute(f"SELECT * FROM {qi(table)} WHERE row_id = ? LIMIT 1", (row_id,))
    names = [d[0] for d in res.description]
    r = res.fetchone()
    if not r:
        raise HTTPException(404, "row not found")
    found = []
    if has_table(cur, "findings"):
        cte, p0 = findings_cte(cid)
        found = [dict(level=a, title=b, source=c, suppressed=d) for a, b, c, d in cur.execute(
            cte + "SELECT level, rule_title, source, suppressed FROM fx WHERE node = ? AND row_id = ? "
                  "ORDER BY suppressed, CASE level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
                  "WHEN 'low' THEN 3 ELSE 4 END", p0 + [node, row_id]).fetchall()]
    mark = case_marks(cid, cur).get(f"{node}:{row_id}")
    return {"label": label, "fields": [[n, jv(v)] for n, v in zip(names, r)], "findings": found, "mark": mark,
            "about": about(node)}


@app.get("/api/cases/{cid}/health")
def health(cid: str):
    cur = need_db(cid)
    files = cur.execute("SELECT path, accessor, file_size, uploaded_size, state FROM health_files").fetchall()
    rank = {s: i for i, s in enumerate(STATE_ORDER)}
    files.sort(key=lambda r: (rank.get(r[4], 9), r[0].lower()))
    i = info(cur)
    return {"collection": i.get("collection", {}), "health": i.get("health", {}),
            "issues": i.get("collection_log_issues", []), "layout": i.get("layout", {}),
            "extract": i.get("extract", {}), "warnings": i.get("pipeline_warnings", []),
            "source": i.get("source"),
            "files": [dict(path=p, accessor=a, file_size=fs, uploaded_size=us, state=s)
                      for p, a, fs, us, s in files]}


def tail(path: Path, n=80):
    if not path.exists():
        return ""
    lines = path.read_text(errors="replace").splitlines()
    return "\n".join(lines[-n:])


@app.get("/api/cases/{cid}/runs")
def runs(cid: str):
    c = need_case(cid)
    cur = store.case_db(cid)
    runs = []
    if cur is not None:
        res = cur.execute("SELECT * FROM parser_runs ORDER BY started")
        names = [d[0] for d in res.description]
        runs = [dict(zip(names, r)) for r in res.fetchall()]
    logs = store.case_dir(cid) / "logs"
    return {"case": c, "runs": runs, "pipeline_log": tail(logs / "pipeline.log", 200),
            "plaso_log": tail(logs / "plaso.log", 60)}


# ---------------- findings ----------------
# Analyst decisions live in <case>/analyst.json (the web side only reads DuckDB; a re-parse keeps them).

import threading  # noqa: E402
import time  # noqa: E402

import yaml  # noqa: E402

FCONF = yaml.safe_load((Path(__file__).parent / "findings.yaml").read_text())
LEVELS = ["critical", "high", "medium", "low", "info"]
_alock = threading.Lock()


def analyst(cid):
    p = store.case_dir(cid) / "analyst.json"
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return {"suppress": {}, "promoted": []}


def save_analyst(cid, data):
    p = store.case_dir(cid) / "analyst.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1, ensure_ascii=False))
    os.replace(tmp, p)


def has_table(cur, name):
    return cur.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = ?", (name,)).fetchone()[0] > 0


log = logging.getLogger("sungur")
TI_FCOLS = ["finding_id", "source", "rule_id", "rule_title", "level", "mitre", "ts", "summary", "node", "row_id",
            "details", "author", "rule_group", "suppressed"]


def ti_finding_rows(cid):
    cur = store.case_db(cid)
    if cur is None:
        return []
    try:
        return tihash.finding_rows(cid, cur)
    except Exception as e:  # noqa: BLE001  (threat intel must never break the findings page)
        log.warning("threat intel findings for %s: %s", cid, e)
        return []


def findings_cte(cid):
    """SQL prefix that exposes `fx` = findings with the analyst's suppress overrides applied."""
    over = analyst(cid).get("suppress", {})
    params = []
    if over:
        vals = []
        for key, sup in over.items():
            src, _, title = key.partition("||")
            vals.append("(?, ?, ?)")
            params += [src, title, bool(sup)]
        o = "o(osrc, otitle, osup) AS (VALUES " + ", ".join(vals) + ")"
    else:
        o = "o(osrc, otitle, osup) AS (SELECT NULL::VARCHAR, NULL::VARCHAR, NULL::BOOLEAN WHERE FALSE)"
    benign = [(m["node"], m["row_id"]) for m in analyst(cid).get("marks", {}).values()
              if m.get("verdict") == "benign" and not m.get("lost")]
    if benign:
        b = "b(bnode, brow) AS (VALUES " + ", ".join(["(?, ?::BIGINT)"] * len(benign)) + ")"
        params += [x for pair in benign for x in pair]
    else:
        b = "b(bnode, brow) AS (SELECT NULL::VARCHAR, NULL::BIGINT WHERE FALSE)"
    # threat intel findings (files VirusTotal calls malicious) are derived on read and joined in as rows
    trows = ti_finding_rows(cid)
    if trows:
        t = ("t(" + ", ".join(TI_FCOLS) + ") AS (VALUES " + ", ".join(
            ["(?::BIGINT, ?, ?, ?, ?, ?, ?::TIMESTAMP, ?, ?, ?::BIGINT, ?, ?, ?, ?::BOOLEAN)"] * len(trows)) + ")")
        params += [r[c] for r in trows for c in TI_FCOLS]
        fsrc = "(SELECT * FROM findings UNION ALL BY NAME SELECT * FROM t)"
    else:
        t, fsrc = "t(x) AS (SELECT 1 WHERE FALSE)", "findings"
    # a row the analyst cleared as benign hides its own hits (the rule stays on for every other row)
    sql = (f"WITH {o}, {b}, {t}, fx AS (SELECT f.* EXCLUDE (suppressed), "
           f"(coalesce(o.osup, f.suppressed) OR b.bnode IS NOT NULL) AS suppressed, "
           f"f.suppressed AS default_suppressed, b.bnode IS NOT NULL AS benign FROM {fsrc} f "
           f"LEFT JOIN o ON o.osrc = f.source AND o.otitle = f.rule_title "
           f"LEFT JOIN b ON b.bnode = f.node AND b.brow = f.row_id) ")
    return sql, params


def csv_list(v):
    return [x for x in (v or "").split(",") if x]


def findings_where(levels, sources, q, show_suppressed):
    conds, params = [], []
    if not show_suppressed:
        conds.append("NOT suppressed")
    if levels:
        conds.append("level IN (" + ",".join("?" * len(levels)) + ")")
        params += levels
    if sources:
        conds.append("(" + " OR ".join("starts_with(source, ?)" for _ in sources) + ")")
        params += sources
    if q:
        conds.append("concat_ws(' ', rule_title, summary, mitre, rule_id) ILIKE ?")
        params.append(f"%{q}%")
    return ("WHERE " + " AND ".join(conds)) if conds else "", params


@app.get("/api/cases/{cid}/findings")
def findings_groups(cid: str, levels: str = "", sources: str = "", q: str = "", suppressed: int = 0):
    cur = need_db(cid)
    if not has_table(cur, "findings"):
        return {"available": False}
    cte, p0 = findings_cte(cid)
    where, p1 = findings_where(csv_list(levels), csv_list(sources), q, bool(suppressed))
    rank = "CASE level " + " ".join(f"WHEN '{l}' THEN {i}" for i, l in enumerate(LEVELS)) + " END"
    groups = cur.execute(
        cte + f"SELECT source, rule_title, level, count(*), min(ts), max(ts), any_value(mitre), "
              f"any_value(author), any_value(rule_id), bool_and(suppressed), any_value(summary), "
              f"bool_and(default_suppressed), count(DISTINCT row_id) "
              f"FROM fx {where} GROUP BY source, rule_title, level "
              f"ORDER BY min({rank}), count(*) DESC LIMIT 2000", p0 + p1).fetchall()
    # facets ignore their own filter so the chips always show what is available
    w_lv, p_lv = findings_where([], csv_list(sources), q, bool(suppressed))
    by_level = dict(cur.execute(cte + f"SELECT level, count(*) FROM fx {w_lv} GROUP BY 1", p0 + p_lv).fetchall())
    w_src, p_src = findings_where(csv_list(levels), [], q, bool(suppressed))
    by_source = dict(cur.execute(cte + f"SELECT split_part(source, ':', 1) || CASE WHEN source LIKE 'list:%' "
                                       f"THEN ':' || split_part(source, ':', 2) ELSE '' END, count(*) "
                                       f"FROM fx {w_src} GROUP BY 1", p0 + p_src).fetchall())
    n_sup = cur.execute(cte + "SELECT count(*) FROM fx WHERE suppressed", p0).fetchone()[0] if not suppressed else 0
    marks = case_marks(cid, cur)
    gv = {}
    pairs = marked_pairs(marks, verdict="*")
    if pairs:
        pc, pp = pairs_cond(pairs)
        vmap = {f"{m['node']}:{m['row_id']}": m.get("verdict") for m in marks.values()}
        for src, title, lv, node, rid in cur.execute(cte + f"SELECT DISTINCT source, rule_title, level, node, row_id FROM fx "
                                                      f"WHERE {pc}", p0 + pp).fetchall():
            d = gv.setdefault(f"{src}||{title}||{lv}", {})
            v = vmap.get(f"{node}:{rid}")
            d[v] = d.get(v, 0) + 1
    return {"available": True, "levels": LEVELS, "by_level": by_level, "by_source": by_source,
            "suppressed_hidden": n_sup,
            "groups": [dict(source=g[0], title=g[1], level=g[2], count=g[3], first=jv(g[4]), last=jv(g[5]),
                            mitre=g[6], author=g[7], rule_id=g[8], suppressed=g[9], sample=g[10],
                            default_suppressed=g[11], rows=g[12],
                            verdicts=gv.get(f"{g[0]}||{g[1]}||{g[2]}", {})) for g in groups]}


@app.get("/api/cases/{cid}/findings/hits")
def findings_hits(cid: str, source: str, title: str, level: str = "", q: str = "", offset: int = 0,
                  limit: int = 100):
    cur = need_db(cid)
    cte, p0 = findings_cte(cid)
    conds, params = ["source = ?", "rule_title = ?"], [source, title]
    if level:
        conds.append("level = ?")
        params.append(level)
    if q:
        conds.append("concat_ws(' ', summary, details) ILIKE ?")
        params.append(f"%{q}%")
    where = "WHERE " + " AND ".join(conds)
    total = cur.execute(cte + f"SELECT count(*) FROM fx {where}", p0 + params).fetchone()[0]
    limit = max(1, min(limit, 500))
    rows = cur.execute(cte + f"SELECT finding_id, ts, level, summary, node, row_id, details, mitre, author, rule_id "
                             f"FROM fx {where} ORDER BY ts NULLS LAST, finding_id LIMIT {limit} OFFSET {max(0, offset)}",
                       p0 + params).fetchall()
    marks = case_marks(cid, cur)
    return {"total": total, "rows": [dict(id=r[0], ts=jv(r[1]), level=r[2], summary=r[3], node=r[4], row_id=r[5],
                                          details=r[6], mitre=r[7], author=r[8], rule_id=r[9],
                                          verdict=(marks.get(f"{r[4]}:{r[5]}") or {}).get("verdict") or "",
                                          tags=(marks.get(f"{r[4]}:{r[5]}") or {}).get("tags") or [])
                                     for r in rows]}


class SuppressReq(BaseModel):
    source: str
    title: str
    suppressed: bool


@app.post("/api/cases/{cid}/findings/suppress")
def findings_suppress(cid: str, req: SuppressReq):
    need_case(cid)
    with _alock:
        a = analyst(cid)
        a.setdefault("suppress", {})[f"{req.source}||{req.title}"] = req.suppressed
        save_analyst(cid, a)
    return {"ok": True}


# ---------------- analyst verdicts, notes and tags ----------------
# One mark per evidence row: verdict (suspicious|confirmed|benign), free-text note, tags. Kept in analyst.json
# under "node:row_id" with a hash of the row's content, so a re-parse that renumbers rows finds them again.

VERDICTS = ("suspicious", "confirmed", "benign")
TAG_RE = re.compile(r"[^a-z0-9_.:\-]+")


def hash_expr(cur, table):
    """Content hash of a row: every column but row_id, so a renumbered row keeps its hash."""
    cols = [c[0] for c in cur.execute(f"DESCRIBE {qi(table)}").fetchall() if c[0] != "row_id"]
    if not cols:
        return "NULL"
    return "md5(CAST(row(" + ", ".join(qi(c) for c in cols) + (", NULL" if len(cols) == 1 else "") + ") AS VARCHAR))"


def row_hash(cur, table, row_id):
    r = cur.execute(f"SELECT {hash_expr(cur, table)} FROM {qi(table)} WHERE row_id = ?", (row_id,)).fetchone()
    return r[0] if r else None


def find_row(cur, table, row_id, content):
    """Where the row with this content hash is now, after a new parse may have renumbered it. None: not there any more."""
    if row_hash(cur, table, row_id) == content:
        return row_id
    hit = cur.execute(f"SELECT row_id FROM {qi(table)} WHERE {hash_expr(cur, table)} = ? LIMIT 1", (content,)).fetchone()
    return hit[0] if hit else None


def row_brief(cur, node, row_id):
    """(time, summary) of a row as on the timeline, or (None, "")."""
    if not has_table(cur, "tl"):
        return None, ""
    r = cur.execute("SELECT min(ts), any_value(summary) FROM tl WHERE node = ? AND row_id = ?", (node, row_id)).fetchone()
    return jv(r[0]), r[1] or ""


def db_stamp(cid):
    """Version of the case database: the one this request is reading, else the one on disk."""
    seen = store.opened_version(cid)
    if seen is not None:
        return seen
    p = store.case_dir(cid) / "case.duckdb"
    return p.stat().st_mtime if p.exists() else 0


def case_marks(cid, cur=None, save=True):
    """The case's marks as {"node:row_id": mark}; re-checked against the rows when the database was rebuilt."""
    with _alock:
        a = analyst(cid)
        marks = a.get("marks", {})
        if a.get("promoted") and cur is not None:  # "Mark as finding" items from before: now suspicious marks
            for p in a["promoted"]:
                key = f"{p['node']}:{p['row_id']}"
                row = cur.execute('SELECT "table", label FROM nodes WHERE id = ?', (p["node"],)).fetchone()
                if key in marks or not row or not row[0]:
                    continue
                marks[key] = dict(node=p["node"], row_id=p["row_id"], label=row[1], verdict="suspicious",
                                  title=p.get("title", "")[:200], level=p.get("level") or "high",
                                  note=p.get("note", ""), tags=[], hash=row_hash(cur, row[0], p["row_id"]),
                                  db=db_stamp(cid), ts=p.get("ts"), summary=p.get("summary", ""), by="migrated",
                                  at=p.get("created") or time.time(), created=p.get("created") or time.time(),
                                  lost=False)
            a["marks"], a["promoted"] = marks, []
            if save:
                save_analyst(cid, a)
        stamp = db_stamp(cid)
        stale = [k for k, m in marks.items() if m.get("db") != stamp]
        if not stale or cur is None:
            return marks
        fixed = {k: m for k, m in marks.items() if k not in stale}
        for k in stale:
            m = dict(marks[k])
            row = cur.execute('SELECT "table" FROM nodes WHERE id = ?', (m["node"],)).fetchone()
            table = row[0] if row else None
            if table and m.get("hash"):
                at = find_row(cur, table, m["row_id"], m["hash"])
                m["row_id"], m["lost"] = m["row_id"] if at is None else at, at is None
            m["db"] = stamp
            fixed[f"{m['node']}:{m['row_id']}"] = m
        a["marks"] = fixed
        if save:
            save_analyst(cid, a)
        return fixed


def marked_pairs(marks, verdict=None, tag=None):
    out = []
    for m in marks.values():
        if m.get("lost"):
            continue
        if verdict and verdict != "*" and m.get("verdict") != verdict:
            continue
        if verdict == "*" and not m.get("verdict"):
            continue
        if tag and tag.lower() not in (m.get("tags") or []):
            continue
        out.append((m["node"], m["row_id"]))
    return out


def pairs_cond(pairs):
    if not pairs:
        return "FALSE", []
    return "(node, row_id) IN (" + ",".join(["(?, ?)"] * len(pairs)) + ")", [x for p in pairs for x in p]


class MarkReq(BaseModel):
    node: str
    row_id: int
    verdict: str = ""
    note: str = ""
    tags: list[str] = []
    title: str = ""
    level: str = ""


DEFAULT_LEVEL = {"suspicious": "medium", "confirmed": "high"}


def default_title(cur, cid, node, row_id, summary):
    """The strongest tool finding on the row, else the start of the row's summary."""
    if has_table(cur, "findings"):
        rank = "CASE level " + " ".join(f"WHEN '{l}' THEN {i}" for i, l in enumerate(LEVELS)) + " ELSE 9 END"
        cte, p0 = findings_cte(cid)
        r = cur.execute(cte + f"SELECT rule_title FROM fx WHERE node = ? AND row_id = ? ORDER BY suppressed, {rank} "
                        f"LIMIT 1", p0 + [node, row_id]).fetchone()
        if r and r[0]:
            return r[0][:200]
    return (summary or f"{node} row {row_id}")[:120]


@app.put("/api/cases/{cid}/marks")
def put_mark(cid: str, req: MarkReq, request: Request):
    cur = need_db(cid)
    if req.verdict and req.verdict not in VERDICTS:
        raise HTTPException(400, "verdict must be suspicious, confirmed, benign or empty")
    table, label = node_meta(cur, req.node)[:2]
    if not table:
        raise HTTPException(404, "no table")
    tags = []
    for t in req.tags[:20]:
        t = TAG_RE.sub("-", str(t).strip().lower().lstrip("#")).strip("-")[:40]
        if t and t not in tags:
            tags.append(t)
    key = f"{req.node}:{req.row_id}"
    case_marks(cid, cur)  # bring stored keys up to date first
    with _alock:
        a = analyst(cid)
        marks = a.setdefault("marks", {})
        if not req.verdict and not req.note.strip() and not tags:
            marks.pop(key, None)
            save_analyst(cid, a)
            return {"ok": True, "mark": None}
        h = row_hash(cur, table, req.row_id)
        if h is None:
            raise HTTPException(404, "row not found")
        ts, summary = row_brief(cur, req.node, req.row_id)
        old = marks.get(key, {})
        title = level = ""
        if req.verdict in DEFAULT_LEVEL:
            title = req.title.strip()[:200] or old.get("title") or default_title(cur, cid, req.node, req.row_id, summary)
            level = req.level if req.level in LEVELS else (old.get("level") if old.get("verdict") == req.verdict
                                                            else DEFAULT_LEVEL[req.verdict])
        m = dict(node=req.node, row_id=req.row_id, label=label, verdict=req.verdict, title=title, level=level,
                 note=req.note.strip()[:4000],
                 tags=tags, hash=h, db=db_stamp(cid), ts=ts or old.get("ts"), summary=(summary or old.get("summary") or "")[:500],
                 by=request.state.user, at=time.time(), created=old.get("created") or time.time(), lost=False)
        marks[key] = m
        save_analyst(cid, a)
    return {"ok": True, "mark": m}


def marks_summary(marks):
    counts = {v: sum(1 for m in marks.values() if m.get("verdict") == v) for v in VERDICTS}
    counts["note_only"] = sum(1 for m in marks.values() if not m.get("verdict"))
    tags = {}
    for m in marks.values():
        for t in m.get("tags") or []:
            tags[t] = tags.get(t, 0) + 1
    return {"counts": counts, "total": len(marks), "tags": sorted(tags.items(), key=lambda x: (-x[1], x[0]))}


@app.get("/api/cases/{cid}/marks")
def list_marks(cid: str, verdict: str = "", tag: str = ""):
    cur = need_db(cid)
    marks = case_marks(cid, cur)
    items = sorted(marks.values(), key=lambda m: (m.get("ts") or "", m["node"], m["row_id"]))
    if verdict:
        items = [m for m in items if (m.get("verdict") or "") == (verdict if verdict != "none" else "")]
    if tag:
        items = [m for m in items if tag.lower() in (m.get("tags") or [])]
    return {**marks_summary(marks), "marks": items}


# ---------------- timeline ----------------

TL_HIDE_SUBS = FCONF.get("timeline", {}).get("hide_subs", [])


SANE = "ts >= TIMESTAMP '1990-01-01' AND ts <= now()::TIMESTAMP + INTERVAL 2 DAY"


# Field filters (Kibana-style include/exclude). Built-in fields live on the tl table itself; any other
# name is a column of the artifact table behind each row, or a key inside a JSON column (event_data).
TL_FIELDS = {"channel": "sub", "type": "descs", "group": "grp", "level": "flevel"}
FIELD_ALIASES = {"eid": "event_identifier", "event_id": "event_identifier", "computer": "computer_name"}


def _match(expr, v, contains=False):
    v = str(v)
    if contains:
        return f"CAST({expr} AS VARCHAR) ILIKE ?", [f"%{v}%"]
    if "*" in v:
        return f"CAST({expr} AS VARCHAR) ILIKE ?", [v.replace("*", "%")]
    return f"lower(CAST({expr} AS VARCHAR)) = lower(?)", [v]


def _json_path(key):
    return '$."' + str(key).replace('"', '\\"') + '"'


def _field_cond(cur, flt, cache):
    """Rows whose artifact row has column (or JSON key) = value. Restricted to one node when given."""
    col = FIELD_ALIASES.get(str(flt.get("col", "")).lower(), str(flt.get("col", "")))
    key = flt.get("key")
    if "nodes" not in cache:
        cache["nodes"] = [n for (n,) in cur.execute("SELECT DISTINCT node FROM tl").fetchall()]
    nodes = [flt["node"]] if flt.get("node") else cache["nodes"]
    ors, params = [], []
    for n in nodes:
        if n not in cache:
            row = cur.execute('SELECT "table" FROM nodes WHERE id = ?', (n,)).fetchone()
            cols = {"\0ts": set()}
            if row and row[0]:
                desc = cur.execute(f"DESCRIBE {qi(row[0])}").fetchall()
                cols = {c[0].lower(): c[0] for c in desc}
                cols["\0ts"] = {c[0] for c in desc if "TIMESTAMP" in c[1]}
            cache[n] = (row[0] if row else None, cols)
        table, cols = cache[n]
        if not table:
            continue
        expr_p = []
        if key and col.lower() in cols:
            c = qi(cols[col.lower()])
            expr, expr_p = f"(CASE WHEN json_valid({c}) THEN json_extract_string({c}, ?) END)", [_json_path(key)]
        elif not key and col.lower() in cols:
            expr = qi(cols[col.lower()])
            if cols[col.lower()] in cols["\0ts"] and "*" not in str(flt.get("v", "")):
                ors.append(f"(node = ? AND row_id IN (SELECT row_id FROM {qi(table)} WHERE {expr} = TRY_CAST(? AS TIMESTAMP)))")
                params += [n, str(flt.get("v", "")).replace("T", " ").rstrip("Z")]
                continue
        elif not key and "event_data" in cols:  # typed name of an event_data key, e.g. TargetUserName:admin
            c = qi(cols["event_data"])
            expr, expr_p = f"(CASE WHEN json_valid({c}) THEN json_extract_string({c}, ?) END)", [_json_path(col)]
        else:
            continue
        cond, p = _match(expr, flt.get("v", ""))
        ors.append(f"(node = ? AND row_id IN (SELECT row_id FROM {qi(table)} WHERE {cond}))")
        params += [n] + expr_p + p
    return ("(" + " OR ".join(ors) + ")") if ors else "FALSE", params


def filter_conds(cur, filters, cid=None):
    conds, params, cache = [], [], {"cid": cid}
    for flt in filters:
        f, v = flt.get("f"), flt.get("v", "")
        if v is None or v == "":
            continue
        if f in ("text", "summary"):
            cond, p = _match("summary", v, contains=True)
        elif f == "artifact":
            cond, p = "(lower(node) = lower(?) OR node IN (SELECT id FROM nodes WHERE lower(label) = lower(?)))", [v, v]
            if "*" in str(v):
                pat = str(v).replace("*", "%")
                cond, p = "(node ILIKE ? OR node IN (SELECT id FROM nodes WHERE label ILIKE ?))", [pat, pat]
        elif f in TL_FIELDS:
            cond, p = _match(TL_FIELDS[f], v)
        elif f in ("verdict", "tag"):
            if "marks" not in cache:
                cache["marks"] = case_marks(cache["cid"], cur) if cache.get("cid") else {}
            pairs = marked_pairs(cache["marks"], verdict=str(v).lower() if f == "verdict" else None,
                                 tag=str(v).lower().lstrip("#") if f == "tag" else None)
            cond, p = pairs_cond(pairs)
        elif f == "field" and flt.get("col"):
            cond, p = _field_cond(cur, flt, cache)
        else:
            continue
        conds.append(f"(coalesce({cond}, FALSE) = FALSE)" if flt.get("neg") else cond)
        params += p
    return conds, params


def parse_filters(text):
    if not text:
        return []
    try:
        data = json.loads(text)
    except ValueError:
        raise HTTPException(400, "filters must be a JSON list")
    if not isinstance(data, list):
        raise HTTPException(400, "filters must be a JSON list")
    return [x for x in data if isinstance(x, dict)][:50]


def finding_cond(cid, min_level):
    ranks = LEVELS[:LEVELS.index(min_level) + 1] if min_level in LEVELS else LEVELS
    cond = "flevel IN (" + ",".join("?" * len(ranks)) + ")"
    keys = sorted({f"{r['node']}:{r['row_id']}" for r in ti_finding_rows(cid) if r["level"] in ranks}) if cid else []
    if not keys:
        return cond, ranks
    return f"({cond} OR (node || ':' || row_id) IN (" + ",".join("?" * len(keys)) + "))", ranks + keys


def tl_where(start, end, q, groups, subs_off, mft, only_findings, min_level, cur=None, filters=(), cid=None):
    conds, params = [], []
    if not start and not end:
        conds.append(SANE)  # 1970 and far-future values are parser artifacts, not activity
    if start:
        conds.append("ts >= CAST(? AS TIMESTAMP)")
        params.append(start)
    if end:
        conds.append("ts < CAST(? AS TIMESTAMP)")
        params.append(end)
    if q:
        conds.append("summary ILIKE ?")
        params.append(f"%{q}%")
    if groups:
        conds.append("grp IN (" + ",".join("?" * len(groups)) + ")")
        params += groups
    if subs_off:
        conds.append("(sub IS NULL OR sub NOT IN (" + ",".join("?" * len(subs_off)) + "))")
        params += subs_off
    if not mft:
        conds.append("node <> 'mft'")
    if only_findings:
        fc, fp = finding_cond(cid, min_level)
        conds.append(fc)
        params += fp
    if filters:
        fc, fp = filter_conds(cur, filters, cid)
        conds += fc
        params += fp
    return ("WHERE " + " AND ".join(conds)) if conds else "", params


def tl_args(start, end, q, groups, subs_off, mft, only_findings, min_level, cur=None, filters="", cid=None):
    subs = TL_HIDE_SUBS if subs_off == "default" else csv_list(subs_off)
    return tl_where(start, end, q, csv_list(groups), subs, bool(mft), bool(only_findings), min_level,
                    cur, parse_filters(filters), cid)


@app.get("/api/cases/{cid}/timeline/facets")
def timeline_facets(cid: str):
    cur = need_db(cid)
    if not has_table(cur, "tl"):
        return {"available": False}
    groups = cur.execute("SELECT grp, count(*) FROM tl WHERE node <> 'mft' GROUP BY 1 ORDER BY 2 DESC").fetchall()
    subs = cur.execute("SELECT sub, count(*) FROM tl WHERE sub IS NOT NULL AND node <> 'mft' GROUP BY 1 "
                       "ORDER BY 2 DESC LIMIT 60").fetchall()
    rng = cur.execute("SELECT min(ts), max(ts), count(*) FILTER (WHERE node = 'mft') FROM tl "
                      "WHERE ts > TIMESTAMP '1990-01-01'").fetchone()
    return {"available": True, "groups": [{"name": g, "count": c} for g, c in groups],
            "subs": [{"name": s, "count": c, "hidden": s in TL_HIDE_SUBS} for s, c in subs],
            "min": jv(rng[0]), "max": jv(rng[1]), "mft_rows": rng[2], "hide_subs": TL_HIDE_SUBS}


def tl_rows(cid, cur, tail, params):
    """Timeline rows as the pages need them, with marks and threat intel. tail: the SQL after FROM tl."""
    rows = cur.execute(f"SELECT ts, descs, node, row_id, grp, sub, summary, fcount, flevel, rowid FROM tl {tail}", params).fetchall()
    labels = dict(cur.execute("SELECT id, label FROM nodes").fetchall())
    marks = case_marks(cid, cur)
    tif = {}
    for t in ti_finding_rows(cid):
        k = f"{t['node']}:{t['row_id']}"
        if k not in tif or LEVELS.index(t["level"]) < LEVELS.index(tif[k]):
            tif[k] = t["level"]

    def mk(node, rid):
        m = marks.get(f"{node}:{rid}") or {}
        return dict(verdict=m.get("verdict") or "", tags=m.get("tags") or [], note=bool(m.get("note")))

    def lv(node, rid, fcount, flevel):  # a threat intel finding on the row counts like a rule hit
        t = tif.get(f"{node}:{rid}")
        if not t:
            return dict(fcount=fcount, flevel=flevel)
        best = t if not flevel or flevel not in LEVELS or LEVELS.index(t) < LEVELS.index(flevel) else flevel
        return dict(fcount=(fcount or 0) + 1, flevel=best, ti=True)
    return [dict(ts=jv(r[0]), desc=r[1], node=r[2], label=labels.get(r[2], r[2]), row_id=r[3], group=r[4], sub=r[5], summary=r[6],
                 rowid=r[9], **lv(r[2], r[3], r[7], r[8]), **mk(r[2], r[3])) for r in rows]


@app.get("/api/cases/{cid}/timeline")
def timeline(cid: str, start: str = "", end: str = "", q: str = "", groups: str = "", subs_off: str = "default",
             mft: int = 0, only_findings: int = 0, min_level: str = "low", offset: int = 0, limit: int = 200,
             order: str = "asc", filters: str = ""):
    cur = need_db(cid)
    where, params = tl_args(start, end, q, groups, subs_off, mft, only_findings, min_level, cur, filters, cid)
    total = cur.execute(f"SELECT count(*) FROM tl {where}", params).fetchone()[0]
    limit = max(1, min(limit, 500))
    d = "DESC" if order == "desc" else "ASC"
    return {"total": total, "rows": tl_rows(cid, cur, f"{where} ORDER BY ts {d}, node, row_id LIMIT {limit} OFFSET {max(0, offset)}", params)}


def epoch_of(text):
    return dt.datetime.fromisoformat(text.replace("T", " ")).replace(tzinfo=dt.timezone.utc).timestamp()


@app.get("/api/cases/{cid}/timeline/hist")
def timeline_hist(cid: str, start: str = "", end: str = "", q: str = "", groups: str = "",
                  subs_off: str = "default", mft: int = 0, only_findings: int = 0, min_level: str = "low",
                  bins: int = 120, filters: str = ""):
    cur = need_db(cid)
    where, params = tl_args(start, end, q, groups, subs_off, mft, only_findings, min_level, cur, filters, cid)
    where2 = (where + " AND " + SANE) if where else "WHERE " + SANE
    if start or end:
        lo, hi = cur.execute(f"SELECT epoch(min(ts)), epoch(max(ts)) FROM tl {where2}", params).fetchone()
        lo = epoch_of(start) if start else lo
        hi = epoch_of(end) if end else hi
    else:  # all time: skip the sparse oldest 0.5% so the busy period is readable
        lo, hi = cur.execute(f"SELECT epoch(quantile_disc(ts, 0.005)), epoch(max(ts)) FROM tl {where2}",
                             params).fetchone()
        if lo is not None:
            where2 += f" AND ts >= make_timestamp({int(lo * 1_000_000)})"
    if lo is None or hi is None:
        return {"bins": [], "start": None, "width": 0}
    bins = max(10, min(bins, 400))
    width = max(1.0, (hi - lo) / bins)
    rows = cur.execute(f"SELECT least(CAST(floor((epoch(ts) - ?) / ?) AS INTEGER), {bins - 1}) b, count(*), "
                       f"count(*) FILTER (WHERE flevel IN ('critical','high','medium')) "
                       f"FROM tl {where2} GROUP BY 1 ORDER BY 1", [lo, width] + params).fetchall()
    out = [[0, 0] for _ in range(bins)]
    for b, c, f in rows:
        out[b] = [c, f]
    return {"start": lo, "width": width, "bins": out}


# ---------------- chronicle ----------------
# One row per attack stage (from each finding's ATT&CK tactics), plus remote access and logons and the analyst's
# marks, over one time axis. Busy lanes are drawn as bins; a lane with few events in the window lists them.

REMOTE_SVC = ("(?i)^(rdp|smb|winrm|wmi|ssh|psexec|rpc|dcom|vnc|network logon|logon type|remote interactive|ntlm"
              "|batch logon|service logon|interactive)")
LEVEL_RANK = "CASE level " + " ".join(f"WHEN '{l}' THEN {i}" for i, l in enumerate(LEVELS)) + " ELSE 4 END"


@app.get("/api/cases/{cid}/chronicle")
def chronicle_view(cid: str, start: str = "", end: str = "", min_level: str = "medium", bins: int = 160,
                   items_max: int = 250):
    cur = need_db(cid)
    if min_level not in LEVELS:
        raise HTTPException(400, "bad min_level")
    levels = LEVELS[:LEVELS.index(min_level) + 1]
    bins = max(20, min(bins, 400))
    items_max = max(0, min(items_max, 1000))
    has_f, has_c = has_table(cur, "findings"), has_table(cur, "conn_events")
    marks = case_marks(cid, cur)

    fsql, fparams = findings_cte(cid) if has_f else ("", [])
    lvl_in = "level IN (" + ",".join("?" * len(levels)) + ")"
    base = f"FROM fx WHERE NOT suppressed AND {lvl_in} AND ts IS NOT NULL AND {SANE}"
    # range: the findings, without the sparse oldest 0.2% (clock-skewed or ancient rows)
    lo = hi = None
    if start:
        lo = epoch_of(start)
    if end:
        hi = epoch_of(end)
    if (lo is None or hi is None) and has_f:
        a, b = cur.execute(fsql + f"SELECT epoch(quantile_disc(ts, 0.002)), epoch(max(ts)) {base}",
                           fparams + levels).fetchone()
        lo = a if lo is None else lo
        hi = b if hi is None else hi
    if lo is None or hi is None:
        a, b = cur.execute(f"SELECT epoch(quantile_disc(ts, 0.005)), epoch(max(ts)) FROM tl WHERE {SANE}").fetchone()
        lo = a if lo is None else lo
        hi = b if hi is None else hi
    if lo is None or hi is None:
        return {"available": False}
    if hi <= lo:
        lo, hi = lo - 1800, hi + 1800
    width = (hi - lo) / bins
    t0, t1 = dt.datetime.fromtimestamp(lo, dt.timezone.utc).replace(tzinfo=None), \
        dt.datetime.fromtimestamp(hi, dt.timezone.utc).replace(tzinfo=None)
    bexpr = f"least(CAST(floor((epoch(ts) - {lo}) / {width}) AS INTEGER), {bins - 1})"

    lanes = {k: {"id": k, "label": l, "kind": "findings", "total": 0, "bins": {}, "rules": [], "items": None}
             for k, l in chron.LANES}
    mitres = [r[0] for r in cur.execute(fsql + f"SELECT DISTINCT coalesce(mitre, '') {base}", fparams + levels).fetchall()] \
        if has_f else []
    if mitres:
        pairs = [(m, lane) for m in mitres for lane in chron.lanes_of(m)]
        lmap = "lm(lm_mitre, lane) AS (VALUES " + ", ".join(["(?, ?)"] * len(pairs)) + ")"
        lparams = [x for p in pairs for x in p]
        w = (fsql.rstrip() + f", {lmap}, f AS (SELECT fx.*, lm.lane FROM fx JOIN lm ON lm.lm_mitre = coalesce(fx.mitre, '') "
             f"WHERE NOT suppressed AND {lvl_in} AND ts IS NOT NULL AND ts >= ? AND ts <= ?) ")
        wp = fparams + lparams + levels + [t0, t1]
        for lane, b, n, rk in cur.execute(w + f"SELECT lane, {bexpr}, count(*), min({LEVEL_RANK}) FROM f GROUP BY 1, 2",
                                          wp).fetchall():
            L = lanes[lane]
            L["bins"][b] = [n, LEVELS[rk]]
            L["total"] += n
        for lane, title, n, rk, src in cur.execute(
                w + f"SELECT lane, rule_title, count(*), min({LEVEL_RANK}), any_value(source) FROM f GROUP BY 1, 2 "
                    f"ORDER BY 1, 4, 3 DESC", wp).fetchall():
            if len(lanes[lane]["rules"]) < 12:
                lanes[lane]["rules"].append({"title": title, "count": n, "level": LEVELS[rk], "source": src})
        small = [k for k, L in lanes.items() if 0 < L["total"] <= items_max]
        if small:
            rows = cur.execute(w + "SELECT lane, ts, level, rule_title, source, node, row_id, left(summary, 220) "
                                   "FROM f WHERE lane IN (" + ",".join("?" * len(small)) + ") ORDER BY ts",
                               wp + small).fetchall()
            for k in small:
                lanes[k]["items"] = []
            for lane, ts, lv, title, src, node, rid, summ in rows:
                m = marks.get(f"{node}:{rid}")
                lanes[lane]["items"].append({"ts": jv(ts), "level": lv, "title": title, "source": src, "node": node,
                                             "row_id": rid, "summary": summ, "verdict": m.get("verdict") if m else None})

    out = [L for L in lanes.values() if L["total"]]

    if has_c:  # remote access and logons, in and out
        cw = ('FROM conn_events WHERE NOT noise AND direction IN (\'in\', \'out\') AND regexp_matches(service, ?) AND "Event Time" >= ? '
              'AND "Event Time" <= ?')
        cp = [REMOTE_SVC, t0, t1]
        cb = bexpr.replace("ts", '"Event Time"')
        L = {"id": "remote", "label": "Remote access & logons", "kind": "logons", "total": 0, "bins": {},
             "rules": [], "items": None}
        for b, n, failed in cur.execute(f"SELECT {cb}, count(*), count(*) FILTER (WHERE result IN "
                                        f"('failed','denied','blocked')) {cw} GROUP BY 1", cp).fetchall():
            L["bins"][b] = [n, "high" if failed else "info", failed]
            L["total"] += n
        for svc, d, res, n in cur.execute(f"SELECT service, direction, result, count(*) {cw} GROUP BY ALL "
                                          f"ORDER BY 4 DESC LIMIT 12", cp).fetchall():
            L["rules"].append({"title": f"{svc} {'inbound' if d == 'in' else 'outbound'}" + (f" {res}" if res else ""),
                               "count": n, "level": "high" if res in ("failed", "denied", "blocked") else "info"})
        if 0 < L["total"] <= items_max:
            L["items"] = [{"ts": jv(r[0]), "level": "high" if r[3] in ("failed", "denied", "blocked") else "info",
                           "title": f"{r[2]} {'from' if r[1] == 'in' else 'to'} {r[4]}" + (f" as {r[5]}" if r[5] else ""),
                           "source": r[2], "node": r[6], "row_id": r[7], "summary": r[8] or "", "result": r[3]}
                          for r in cur.execute(f'SELECT "Event Time", direction, service, result, remote, account, '
                                               f'evidence_node, evidence_row, detail {cw} ORDER BY 1', cp).fetchall()]
        if L["total"]:
            out.append(L)

    def mark_epoch(m):
        try:
            return epoch_of(str(m.get("ts") or ""))
        except ValueError:
            return None
    am = [m for m in marks.values() if m.get("verdict") and not m.get("lost")
          and mark_epoch(m) is not None and lo <= mark_epoch(m) <= hi]
    if am:
        rank = {"confirmed": "critical", "suspicious": "medium", "benign": "info"}
        L = {"id": "analyst", "label": "Analyst verdicts", "kind": "analyst", "total": len(am), "bins": {},
             "rules": [], "items": []}
        for m in sorted(am, key=lambda m: m["ts"]):
            L["items"].append({"ts": m["ts"], "level": m.get("level") or rank[m["verdict"]], "verdict": m["verdict"],
                               "title": m.get("title") or m.get("summary", "")[:80], "source": "analyst",
                               "node": m["node"], "row_id": m["row_id"], "summary": m.get("note") or m.get("summary", "")})
            b = min(int((mark_epoch(m) - lo) / width), bins - 1)
            old = L["bins"].get(b)
            L["bins"][b] = [(old[0] if old else 0) + 1, rank[m["verdict"]] if not old or
                            LEVELS.index(rank[m["verdict"]]) < LEVELS.index(old[1]) else old[1]]
        out.insert(0, L)

    dens = [0] * bins
    for b, n in cur.execute(f"SELECT {bexpr}, count(*) FROM tl WHERE ts >= ? AND ts <= ? GROUP BY 1",
                            [t0, t1]).fetchall():
        dens[b] = n
    for L in out:
        L["bins"] = [[b] + v for b, v in sorted(L["bins"].items())]
    first = last = None
    if has_f:
        first, last = cur.execute(fsql + f"SELECT min(ts), max(ts) {base}", fparams + levels).fetchone()
    return {"available": True, "start": lo, "end": hi, "width": width, "bins": bins, "density": dens,
            "lanes": out, "levels": levels, "first": jv(first), "last": jv(last)}


# ---------------- connections ----------------

def conn_filters(direction, scope, service, q, noise, cols_text):
    conds, params = [], []
    if not noise:
        conds.append("NOT noise")
    if scope:
        conds.append("scope IN (" + ",".join("?" * len(csv_list(scope))) + ")")
        params += csv_list(scope)
    if service:
        conds.append("services ILIKE ?" if "services" in cols_text else "service = ?")
        params.append(f"%{service}%" if "services" in cols_text else service)
    if q:
        conds.append(f"concat_ws(' ', {cols_text}) ILIKE ?")
        params.append(f"%{q}%")
    return conds, params


@app.get("/api/cases/{cid}/connections/summary")
def conn_summary(cid: str):
    cur = need_db(cid)
    if not has_table(cur, "conn_endpoints"):
        return {"available": False}
    k = cur.execute("""SELECT count(*) FILTER (WHERE NOT noise), count(*) FILTER (WHERE NOT noise AND scope = 'public'),
                              count(*) FILTER (WHERE NOT noise AND scope = 'private'),
                              count(*) FILTER (WHERE inbound > 0 AND logons_ok > 0),
                              count(*) FILTER (WHERE logons_failed > 0),
                              count(*) FILTER (WHERE outbound > 0 AND scope = 'public' AND NOT noise),
                              count(*) FILTER (WHERE noise) FROM conn_endpoints""").fetchone()
    procs = cur.execute("""SELECT count(DISTINCT lower(process)) FROM conn_events
                           WHERE direction = 'out' AND scope = 'public' AND process IS NOT NULL""").fetchone()[0]
    services = cur.execute("SELECT service, count(*) FROM conn_events WHERE NOT noise GROUP BY 1 ORDER BY 2 DESC").fetchall()
    ev = cur.execute("SELECT count(*), count(*) FILTER (WHERE noise), min(\"Event Time\"), max(\"Event Time\") FROM conn_events").fetchone()
    return {"available": True, "endpoints": k[0], "public": k[1], "private": k[2], "inbound_logon_sources": k[3],
            "failed_logon_sources": k[4], "public_out": k[5], "noise_endpoints": k[6], "public_processes": procs,
            "services": [{"name": s, "count": c} for s, c in services],
            "events": ev[0], "noise_events": ev[1], "first": jv(ev[2]), "last": jv(ev[3])}


@app.get("/api/cases/{cid}/connections/endpoints")
def conn_endpoints(cid: str, direction: str = "", scope: str = "", service: str = "", q: str = "", noise: int = 0,
                   sort: str = "events", dir: str = "desc", offset: int = 0, limit: int = 200, ti_flag: int = 0):
    cur = need_db(cid)
    conds, params = conn_filters("", scope, service, q, bool(noise), "remote, names, accounts, processes, services")
    if ti_flag:  # only endpoints VirusTotal / AbuseIPDB flag (malicious or suspicious)
        flagged = [v for v, c in case_ti(cur).items() if c and c["verdict"] in ("malicious", "suspicious")]
        conds.append("remote IN (" + ",".join("?" * len(flagged)) + ")" if flagged else "false")
        params += flagged
    if direction == "in":
        conds.append("inbound > 0")
    elif direction == "out":
        conds.append("outbound > 0")
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    cols = ["remote", "scope", "First Seen", "Last Seen", "events", "inbound", "outbound", "logons_ok", "logons_failed",
            "services", "accounts", "processes", "names", "sources", "noise", "row_id"]
    order = qi(sort) if sort in cols else "events"
    total = cur.execute(f"SELECT count(*) FROM conn_endpoints {where}", params).fetchone()[0]
    rows = cur.execute(f"SELECT {', '.join(qi(c) for c in cols)} FROM conn_endpoints {where} "
                       f"ORDER BY {order} {'ASC' if dir == 'asc' else 'DESC'} NULLS LAST, remote "
                       f"LIMIT {max(1, min(limit, 500))} OFFSET {max(0, offset)}", params).fetchall()
    out = [dict(zip(cols, [jv(v) for v in r])) for r in rows]
    tmap = ti_compact([r["remote"] for r in out if r["scope"] == "public"])
    for r in out:
        r["ti"] = tmap.get(r["remote"])
    return {"total": total, "rows": out}


# ---------------- threat intel for a case (VirusTotal, AbuseIPDB; see ti.py) ----------------

def case_public_ips(cur):
    """Public, non-noise remote IPs of the case, busiest first, that may be sent out."""
    if not has_table(cur, "conn_endpoints"):
        return []
    rows = cur.execute("SELECT remote FROM conn_endpoints WHERE scope = 'public' AND NOT noise ORDER BY events DESC").fetchall()
    return [r[0] for r in rows if ti.allowed(r[0])[1] is None]


def ti_compact(values):
    cached = ti.cached_many(values)
    return {v: ti.compact(v, "ip", cached[v]) for v in values if v in cached}


def case_ti(cur):
    return ti_compact(case_public_ips(cur))


@app.get("/api/cases/{cid}/ti")
def case_ti_state(cid: str):
    cur = need_db(cid)
    ips = case_public_ips(cur)
    res = ti_compact(ips)
    counts = {"public_ips": len(ips), "looked_up": len(res),
              "malicious": sum(1 for c in res.values() if c and c["verdict"] == "malicious"),
              "suspicious": sum(1 for c in res.values() if c and c["verdict"] == "suspicious")}
    return {"status": ti.status(), "counts": counts, "jobs": ti.case_jobs(cid, kind="ip")}


def ti_report(cid, cur):
    """Threat intel block for the case report: what was checked, and every flagged IP and file (cached results)."""
    try:
        ips = case_public_ips(cur)
        ipc = ti_compact(ips)
        cands = tihash.candidates(cid, cur)
        cached = ti.cached_many([c["value"] for c in cands])
        files = []
        for c in cands:
            vt = (cached.get(c["value"]) or {}).get("virustotal")
            if not vt or not vt.get("found"):
                continue
            verdict = ti.hash_verdict([vt])[0]
            if verdict in ("malicious", "suspicious"):
                files.append({"hash": c["value"], "verdict": verdict, "virustotal": vt.get("detection_rate"),
                              "threat_label": vt.get("popular_threat_names"), "vt_name": vt.get("file_name"),
                              "path_in_case": c.get("path"), "rows": c["rows"], "sha256": vt.get("sha256"),
                              "checked": dt.datetime.fromtimestamp(vt["_fetched"], dt.timezone.utc).isoformat(timespec="seconds")})
        flagged_ips = [{"ip": v, **{k: x[k] for k in ("verdict", "confidence", "vt", "abuse", "reports", "tor", "as_owner", "country")},
                        "checked": dt.datetime.fromtimestamp(x["fetched"], dt.timezone.utc).isoformat(timespec="seconds")}
                       for v, x in ipc.items() if x and x["verdict"] in ("malicious", "suspicious")]
        rank = {"malicious": 0, "suspicious": 1}
        return {"note": "Cached VirusTotal and AbuseIPDB results (lookups only; results are kept for a week). "
                        "Malicious files are also listed in findings, source threatintel.",
                "checked": {"public_ips": len(ips), "public_ips_checked": len(ipc),
                            "file_hashes": len(cands), "file_hashes_checked": sum(1 for c in cands if c["value"] in cached)},
                "ips": sorted(flagged_ips, key=lambda x: (rank[x["verdict"]], x["ip"])),
                "files": sorted(files, key=lambda x: (rank[x["verdict"]], x["path_in_case"] or ""))}
    except Exception as e:  # noqa: BLE001  (never break the report)
        log.warning("threat intel report for %s: %s", cid, e)
        return {"error": str(e)}


@app.get("/api/cases/{cid}/ti/hashes")
def case_ti_hashes(cid: str):
    """File hashes of the case: how many, how many checked, how many malicious (each one a finding)."""
    cur = need_db(cid)
    cands = tihash.candidates(cid, cur)
    vals = [c["value"] for c in cands]
    cached = ti.cached_many(vals)
    comp = {v: ti.compact(v, "hash", cached[v]) for v in vals if v in cached}
    tiers = {}
    for c in cands:
        t = tiers.setdefault(c["tier"], {"tier": c["tier"], "hashes": 0, "checked": 0})
        t["hashes"] += 1
        t["checked"] += c["value"] in comp
    rows = ti_finding_rows(cid)
    return {"status": ti.status(), "jobs": ti.case_jobs(cid, kind="hash"),
            "counts": {"hashes": len(cands), "checked": len(comp),
                       "malicious": sum(1 for x in comp.values() if x and x["verdict"] == "malicious"),
                       "suspicious": sum(1 for x in comp.values() if x and x["verdict"] == "suspicious"),
                       "finding_rows": len(rows), "malicious_in_case": len({json.loads(r["details"])["hash"] for r in rows})},
            "tiers": [tiers[k] for k in sorted(tiers)], "bulk_cap": ti.bulk_cap()}


class EnrichReq(BaseModel):
    kind: str = "ips"


@app.post("/api/cases/{cid}/ti/enrich")
def case_ti_enrich(cid: str, req: EnrichReq, request: Request):
    """Queue the case's public IPs for VirusTotal + AbuseIPDB (tisync works through them within the limits)."""
    user = hxapi.need(request, "analyst")
    if req.kind not in ("ips", "hashes"):
        raise HTTPException(400, "kind must be ips or hashes")
    kind = "ip" if req.kind == "ips" else "hash"
    if not any(ti.api_key(s) for s in ti.sources_for(kind)):
        raise HTTPException(409, "no threat intel key configured: add one on Administration > Settings, or in .env")
    cur = need_db(cid)
    running = ti.active_job(cid, kind)
    if running:
        return {"job": running["id"], "existing": True}
    pool = case_public_ips(cur) if kind == "ip" else [c["value"] for c in tihash.candidates(cid, cur)]
    todo = [v for v in pool if ti.missing_sources(v, kind)]
    cap = ti.bulk_cap()
    skipped = max(0, len(todo) - cap)
    todo = todo[:cap]
    jid = ti.new_job(cid, kind, todo, user)
    hxstore.audit(user, "ti.enrich", None, cid, detail={"job": jid, "kind": kind, "queued": len(todo), "over_cap": skipped})
    return {"job": jid, "queued": len(todo), "over_cap": skipped}


@app.get("/api/cases/{cid}/connections/events")
def conn_events(cid: str, remote: str = "", direction: str = "", service: str = "", q: str = "", noise: int = 1,
                source: str = "", offset: int = 0, limit: int = 100):
    cur = need_db(cid)
    conds, params = conn_filters("", "", service, q, bool(noise),
                                 "remote, remote_host, account, process, service, detail, source")
    if remote:
        conds.append("remote = ?")
        params.append(remote)
    if direction:
        conds.append("direction = ?")
        params.append(direction)
    if source:
        conds.append("starts_with(source, ?)")
        params.append(source)
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    cols = ["Event Time", "direction", "service", "result", "remote", "remote_port", "remote_host", "local_ip",
            "local_port", "account", "process", "scope", "source", "detail", "evidence_node", "evidence_row", "row_id"]
    total = cur.execute(f"SELECT count(*) FROM conn_events {where}", params).fetchone()[0]
    rows = cur.execute(f"SELECT {', '.join(qi(c) for c in cols)} FROM conn_events {where} "
                       f"ORDER BY \"Event Time\", row_id LIMIT {max(1, min(limit, 500))} OFFSET {max(0, offset)}",
                       params).fetchall()
    return {"total": total, "rows": [dict(zip(cols, [jv(v) for v in r])) for r in rows]}


# Network map: the case host in the middle, every remote it talked to around it, one edge per direction and
# service. Filters narrow the events first; nodes and edges are aggregated from what is left.
GRAPH_FILTERS = {"services": "service", "directions": "direction", "results": "result", "scopes": "scope",
                 "accounts": "account", "processes": "process"}


def graph_where(start, end, q, noise, multi):
    conds, params = [], []
    if not noise:
        conds.append("NOT noise")
    if start:
        conds.append('"Event Time" >= CAST(? AS TIMESTAMP)')
        params.append(start)
    if end:
        conds.append('"Event Time" < CAST(? AS TIMESTAMP)')
        params.append(end)
    if q:
        conds.append("concat_ws(' ', remote, remote_host, account, process, service, detail) ILIKE ?")
        params.append(f"%{q}%")
    for key, col in GRAPH_FILTERS.items():
        vals = multi.get(key) or []
        if vals:
            conds.append(f"coalesce({col}, '') IN (" + ",".join("?" * len(vals)) + ")")
            params += vals
    return conds, params


GRAPH_LINKS = 20    # links drawn per address and direction; thousands of parallel ones freeze the browser


def merge_links(edges):
    """The busiest services of an address keep a link of their own, the others share one ("merged" = how many)."""
    groups = {}
    for e in sorted(edges, key=lambda e: -e["events"]):
        groups.setdefault((e["remote"], e["direction"]), []).append(e)
    out = []
    for es in groups.values():
        if len(es) > GRAPH_LINKS:
            rest = es[GRAPH_LINKS - 1:]
            es = es[:GRAPH_LINKS - 1] + [dict(
                remote=es[0]["remote"], direction=es[0]["direction"], service=f"{len(rest)} other services", merged=len(rest),
                **{k: sum(e[k] for e in rest) for k in ("events", "failed", "flagged")},
                accounts=sorted({a for e in rest for a in e["accounts"]})[:10],
                first=min((e["first"] for e in rest if e["first"]), default=None),
                last=max((e["last"] for e in rest if e["last"]), default=None))]
        out += es
    return out


@app.get("/api/cases/{cid}/connections/graph")
def conn_graph(cid: str, start: str = "", end: str = "", q: str = "", noise: int = 0, services: str = "",
               directions: str = "", results: str = "", scopes: str = "", accounts: str = "", processes: str = "",
               max_nodes: int = 150):
    cur = need_db(cid)
    if not has_table(cur, "conn_events"):
        return {"available": False}
    multi = {"services": csv_list(services), "directions": csv_list(directions), "results": csv_list(results),
             "scopes": csv_list(scopes), "accounts": csv_list(accounts), "processes": csv_list(processes)}
    conds, params = graph_where(start, end, q, bool(noise), multi)
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    gparams = list(params)
    flag_join, flag_col = "", "0"
    if has_table(cur, "findings"):
        cte, p0 = findings_cte(cid)
        flag_join = ("LEFT JOIN (" + cte + "SELECT DISTINCT node, row_id FROM fx WHERE NOT suppressed AND level IN "
                     "('critical','high','medium')) fl ON fl.node = e.evidence_node AND fl.row_id = e.evidence_row")
        flag_col = "count(fl.row_id)"
        params = p0 + params
    fail = "result IN ('failed', 'denied', 'blocked')"
    max_nodes = max(10, min(max_nodes, 500))
    nodes = cur.execute(f"""
        SELECT remote, any_value(scope), count(*) AS n,
               count(*) FILTER (WHERE direction = 'in'), count(*) FILTER (WHERE direction = 'out'),
               count(*) FILTER (WHERE {fail}), {flag_col},
               string_agg(DISTINCT remote_host, ', ') FILTER (WHERE remote_host IS NOT NULL AND remote_host <> remote),
               list(DISTINCT service) FILTER (WHERE service IS NOT NULL),
               list(DISTINCT account) FILTER (WHERE account IS NOT NULL),
               list(DISTINCT process) FILTER (WHERE process IS NOT NULL),
               list(DISTINCT remote_port) FILTER (WHERE remote_port IS NOT NULL),
               min("Event Time"), max("Event Time")
        FROM conn_events e {flag_join} {where} GROUP BY remote ORDER BY n DESC""", params).fetchall()
    total_nodes = len(nodes)
    nodes = nodes[:max_nodes]
    keep = {r[0] for r in nodes}
    edges = cur.execute(f"""
        SELECT remote, direction, coalesce(service, '?'), count(*), count(*) FILTER (WHERE {fail}), {flag_col},
               list(DISTINCT account) FILTER (WHERE account IS NOT NULL), min("Event Time"), max("Event Time")
        FROM conn_events e {flag_join} {where} GROUP BY 1, 2, 3""", params).fetchall()
    host = (info(cur).get("host") or {})
    local_ips = [r[0] for r in cur.execute(f"SELECT local_ip FROM conn_events {where} {'AND' if where else 'WHERE'} "
                                           f"local_ip IS NOT NULL AND local_ip NOT IN ('127.0.0.1', '::1', '0.0.0.0') "
                                           f"GROUP BY 1 ORDER BY count(*) DESC LIMIT 6", gparams).fetchall()]

    def cap(xs, n=25):
        xs = [x for x in (xs or []) if x not in (None, "")]
        return sorted(map(str, xs))[:n]
    # facets over the whole case (noise setting kept) so every option stays visible
    fconds, fparams = graph_where("", "", "", bool(noise), {})
    fwhere = ("WHERE " + " AND ".join(fconds)) if fconds else ""
    facets = {}
    for key, col in GRAPH_FILTERS.items():
        lim = 60 if key in ("accounts", "processes") else 40
        facets[key] = [{"name": v, "count": c} for v, c in cur.execute(
            f"SELECT coalesce({col}, ''), count(*) FROM conn_events {fwhere} GROUP BY 1 ORDER BY 2 DESC LIMIT {lim}",
            fparams).fetchall()]
    rng = cur.execute(f'SELECT min("Event Time"), max("Event Time") FROM conn_events {fwhere}', fparams).fetchone()
    tmap = ti_compact([r[0] for r in nodes if r[1] == "public"])
    return {"available": True, "host": host.get("hostname") or "this host", "local_ips": local_ips,
            "total_nodes": total_nodes, "events": sum(r[2] for r in nodes),
            "nodes": [dict(id=r[0], scope=r[1], events=r[2], inbound=r[3], outbound=r[4], failed=r[5], flagged=r[6],
                           names=r[7], services=cap(r[8]), accounts=cap(r[9]), processes=cap(r[10]),
                           ports=cap(r[11], 15), first=jv(r[12]), last=jv(r[13]), ti=tmap.get(r[0])) for r in nodes],
            "edges": merge_links([dict(remote=r[0], direction=r[1], service=r[2], events=r[3], failed=r[4], flagged=r[5],
                                       accounts=cap(r[6], 10), first=jv(r[7]), last=jv(r[8])) for r in edges if r[0] in keep]),
            "facets": facets, "first": jv(rng[0]), "last": jv(rng[1])}


@app.get("/api/cases/{cid}/connections/logons")
def conn_logons(cid: str, q: str = "", offset: int = 0, limit: int = 200):
    cur = need_db(cid)
    conds, params = ["(starts_with(source, 'masstin') OR source IN ('ual', 'wmi:5858'))", "result <> 'logoff'"], []
    if q:
        conds.append("concat_ws(' ', remote, account, service, detail) ILIKE ?")
        params.append(f"%{q}%")
    groups = f"""SELECT coalesce(remote, '(local)') AS remote, any_value(scope), direction, service, account, result,
                        count(*) AS n, min("Event Time"), max("Event Time"),
                        string_agg(DISTINCT split_part(source, ':', 2), ', ')
                 FROM conn_events WHERE {' AND '.join(conds)} GROUP BY ALL"""
    total = cur.execute(f"SELECT count(*) FROM ({groups})", params).fetchone()[0]
    # every grouping column is in the order, so equal counts cannot move a row to another page
    rows = cur.execute(f"{groups} ORDER BY direction, n DESC, 1, service, account, result "
                       f"LIMIT {max(1, min(limit, 500))} OFFSET {max(0, offset)}", params).fetchall()
    return {"total": total, "rows": [dict(remote=r[0], scope=r[1], direction=r[2], service=r[3], account=r[4], result=r[5],
                          count=r[6], first=jv(r[7]), last=jv(r[8]), ids=r[9]) for r in rows]}


@app.get("/api/cases/{cid}/connections/host")
def conn_host(cid: str):
    cur = need_db(cid)
    if not has_table(cur, "host_network"):
        return {"rows": []}
    rows = cur.execute("SELECT kind, item, detail, ts, source, evidence, node, evidence_row FROM host_network "
                       "ORDER BY CASE WHEN starts_with(kind, 'Firewall') THEN 2 WHEN starts_with(kind, 'Network') "
                       "THEN 1 ELSE 0 END, kind, ts").fetchall()
    return {"rows": [dict(kind=r[0], item=r[1], detail=r[2], ts=jv(r[3]), source=r[4], evidence=r[5], node=r[6],
                          row_id=r[7]) for r in rows]}


# ---------------- export ----------------

EXPORT_COLS = ["host", "level", "rule_title", "source", "rule_id", "mitre", "ts", "summary", "node", "row_id",
               "suppressed", "details", "verdict", "note", "tags"]


def export_rows(cid, host, levels, suppressed, details=True):
    cur = need_db(cid)
    if not has_table(cur, "findings"):
        return []
    cte, params = findings_cte(cid)
    where, wp = findings_where(levels, [], "", suppressed)
    order = "CASE level " + " ".join(f"WHEN '{l}' THEN {i}" for i, l in enumerate(LEVELS)) + " ELSE 9 END"
    rows = cur.execute(f"{cte} SELECT level, rule_title, source, rule_id, mitre, ts, summary, node, row_id, suppressed, "
                       f"details FROM fx {where} ORDER BY {order}, ts", params + wp).fetchall()
    out = [dict(zip(EXPORT_COLS, [host] + [jv(v) for v in r])) for r in rows]
    marks = case_marks(cid, cur)
    for r in out:
        m = marks.get(f"{r['node']}:{r['row_id']}") or {}
        r.update(verdict=m.get("verdict") or "", note=m.get("note") or "", tags=" ".join(m.get("tags") or []))
    if not details:
        for r in out:
            r.pop("details", None)
    return out


def promoted_rows(cid, host):
    """Analyst findings: rows marked suspicious or confirmed, with their title, level, tags and note."""
    cur = store.case_db(cid)
    marks = case_marks(cid, cur).values() if cur is not None else analyst(cid).get("marks", {}).values()
    return [dict(host=host, verdict=m.get("verdict"), title=m.get("title") or "", level=m.get("level") or "",
                 tags=m.get("tags") or [], note=m.get("note") or "", ts=m.get("ts"), node=m["node"],
                 node_label=m.get("label"), row_id=m["row_id"], summary=m.get("summary") or "", by=m.get("by"))
            for m in sorted(marks, key=lambda m: m.get("ts") or "")
            if m.get("verdict") in ("suspicious", "confirmed") and not m.get("lost")]


def send(rows, fmt, filename, extra=None):
    from fastapi.responses import Response
    import csv
    import io
    if fmt == "json":
        body = json.dumps({**(extra or {}), "findings": rows}, ensure_ascii=False, indent=1, default=str)
        return Response(body, media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{filename}.json"'})
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=EXPORT_COLS, extrasaction="ignore")
    w.writeheader()
    for r in rows:  # spreadsheet formula injection: evidence text is attacker-influenced
        w.writerow({k: ("'" + v if isinstance(v, str) and v and v[0] in "=+-@\t\r" else v) for k, v in r.items()})
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}.csv"'})


def safe_name(s):
    return re.sub(r"[^A-Za-z0-9._-]", "_", s or "case")[:80]


@app.get("/api/cases/{cid}/export/findings")
def export_case_findings(cid: str, format: str = "csv", levels: str = "", suppressed: int = 0):
    c = need_case(cid)
    host = c.get("host") or c["name"]
    rows = export_rows(cid, host, csv_list(levels), bool(suppressed))
    extra = {"host": host, "case_id": cid, "exported": dt.datetime.now(dt.timezone.utc).isoformat(),
             "promoted": promoted_rows(cid, host)}
    return send(rows, format, f"findings_{safe_name(host)}", extra)


@app.get("/api/investigations/{iid}/export/findings")
def export_inv_findings(iid: str, format: str = "csv", levels: str = "", suppressed: int = 0):
    inv = next((i for i in store.list_investigations() if i["id"] == iid), None)
    if not inv:
        raise HTTPException(404, "investigation not found")
    rows, promoted = [], []
    for c in inv["cases"]:
        if store.case_db(c["id"]) is None:
            continue
        host = c.get("host") or c["name"]
        rows += export_rows(c["id"], host, csv_list(levels), bool(suppressed))
        promoted += promoted_rows(c["id"], host)
    extra = {"investigation": inv["name"], "investigation_id": iid,
             "hosts": [c.get("host") for c in inv["cases"]],
             "exported": dt.datetime.now(dt.timezone.utc).isoformat(), "promoted": promoted}
    return send(rows, format, f"findings_{safe_name(inv['name'])}", extra)


@app.get("/api/cases/{cid}/export/report")
def export_report(cid: str):
    """One JSON file for a case: collection facts, findings (not suppressed), analyst items, key network and registry data."""
    from fastapi.responses import Response
    c = need_case(cid)
    cur = need_db(cid)
    inf = info(cur)
    host = c.get("host") or c["name"]

    def q(sql, limit=1000):
        try:
            res = cur.execute(sql + f" LIMIT {limit}")
            cols = [d[0] for d in res.description]
            return [dict(zip(cols, [jv(v) for v in r])) for r in res.fetchall()]
        except Exception:
            return []

    inv = store.get_investigation(c.get("investigation") or "") or {}
    rep = {
        "generated": dt.datetime.now(dt.timezone.utc).isoformat(),
        "tool": "Sungur",
        "investigation": {"name": inv.get("name"), "status": inv.get("status"), "notes": inv.get("notes")},
        "case": {"id": cid, "host": host, "status": c.get("case_status"), "notes": c.get("notes")},
        "evidence": {"zip": inf.get("zip"), "host": inf.get("host"), "collection": inf.get("collection"),
                     "hunt": inf.get("hunt"), "health": inf.get("health"), "source": inf.get("source")},
        "summary": c.get("summary"),
        "promoted": promoted_rows(cid, host),
        "verdicts": [{k: m.get(k) for k in ("verdict", "tags", "note", "ts", "label", "node", "row_id", "summary", "by")}
                     for m in sorted(case_marks(cid, cur).values(), key=lambda m: m.get("ts") or "") if not m.get("lost")],
        "findings_note": "critical to low, suppressed noise left out; raw event details are in the findings export",
        "findings": export_rows(cid, host, LEVELS[:4], False, details=False),
        "connections": {
            "endpoints": q('SELECT * EXCLUDE (row_id) FROM conn_endpoints WHERE NOT noise ORDER BY events DESC', 500),
            "host_network": q("SELECT kind, item, ts, source FROM host_network WHERE kind NOT LIKE 'Firewall%'", 200)},
        "registry": {"flagged": q("SELECT artifact, name, value, flag, key_path, \"Key Last Write\" FROM reg_items "
                                  "WHERE flag IS NOT NULL"),
                     "regback_changes": q("SELECT * EXCLUDE (row_id) FROM reg_regback"),
                     "usb": q("SELECT * EXCLUDE (row_id) FROM reg_usb")},
        "parser_runs": q("SELECT stage, tool, version, status, \"rows\", warnings, message FROM parser_runs"),
        "threat_intel": ti_report(cid, cur),
    }
    body = json.dumps(rep, ensure_ascii=False, indent=1, default=str)
    return Response(body, media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="report_{safe_name(host)}.json"'})
