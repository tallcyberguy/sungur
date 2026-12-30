"""Administration > Detection rules. Everyone signed in can read; only admins change or test a rule.
Changes apply to the next analysis; a finished case picks them up with "Re-run detections"."""
import threading

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import auth, hxstore, rulebook, store

router = APIRouter(prefix="/api/rules")
TEST_SECONDS = 30
TEST_ROWS = 20


def need_admin(request: Request):
    if not auth.has_role(request.state.user, "admin"):
        raise HTTPException(403, "needs the admin role")
    return request.state.user


def qi(name):
    return '"' + name.replace('"', '""') + '"'


@router.get("")
def rules(source: str = "", q: str = "", level: str = "", state: str = "", offset: int = 0, limit: int = 100):
    every = rulebook.catalog()
    counts = {}
    for r in every:
        counts[r["source"]] = counts.get(r["source"], 0) + 1
    words = q.lower().split()
    states = {"off": lambda r: r["enabled"] is False,
              "changed": lambda r: r["updated_by"] is not None or bool(r.get("state")),
              "custom": lambda r: bool(r.get("state"))}
    hits = [r for r in every
            if (not source or r["source"] == source) and (not level or r["level"] == level)
            and (not state or states.get(state, lambda _: True)(r))
            and all(w in f"{r['title']} {r['key']} {r['target']} {' '.join(r['mitre'])}".lower() for w in words)]
    order = {lvl: i for i, lvl in enumerate(rulebook.LEVELS)}
    hits.sort(key=lambda r: (list(rulebook.SOURCES).index(r["source"]), order.get(r["level"], 9), r["title"].lower()))
    offset, limit = max(offset, 0), min(max(limit, 1), 500)
    return {"total": len(hits), "rows": hits[offset:offset + limit], "counts": counts,
            "sources": rulebook.SOURCES, "levels": rulebook.LEVELS}


@router.get("/item")
def item(source: str, key: str):
    d = rulebook.detail(source, key)
    if not d:
        raise HTTPException(404, "rule not found")
    return d


class SettingReq(BaseModel):
    source: str
    key: str
    enabled: bool | None = None
    level: str = ""


@router.put("/settings")
def set_setting(req: SettingReq, request: Request):
    user = need_admin(request)
    if req.level and (req.level not in rulebook.LEVELS or req.source == "list"):
        raise HTTPException(400, "that level cannot be set here")
    if not rulebook.detail(req.source, req.key):
        raise HTTPException(404, "rule not found")
    rulebook.set_setting(req.source, req.key, req.enabled, req.level, user)
    hxstore.audit(user, "rule setting", target=f"{req.source}:{req.key}",
                  detail={"enabled": req.enabled, "level": req.level})
    return {"ok": True}


class RuleReq(BaseModel):
    id: str
    title: str
    level: str
    node: str
    where: str
    summary: str = ""
    time: str = ""
    mitre: list[str] = []
    description: str = ""
    new: bool = False  # creating: refuse to overwrite a rule that already has this id


@router.put("/custom")
def save(req: RuleReq, request: Request):
    user = need_admin(request)
    try:
        rule = rulebook.validate(req.model_dump())
    except ValueError as e:
        raise HTTPException(400, str(e))
    shipped = rulebook.bundled().get(rule["id"])
    if req.new and (shipped or rule["id"] in rulebook.custom_rules()):
        raise HTTPException(409, "a rule with this id exists")
    if shipped and not shipped["editable"]:
        raise HTTPException(400, "this shipped rule cannot be edited here (it uses a subquery or window function)")
    rulebook.save_custom(rule, user)
    hxstore.audit(user, "rule saved", target=f"tv:{rule['id']}", detail=rule)
    return {"ok": True, "id": rule["id"]}


@router.delete("/custom/{rid}")
def delete(rid: str, request: Request):
    user = need_admin(request)
    if not rulebook.delete_custom(rid, user):
        raise HTTPException(404, "no custom rule with this id")
    hxstore.audit(user, "rule reverted" if rid in rulebook.bundled() else "rule deleted", target=f"tv:{rid}")
    return {"ok": True}


def case_tables(case_id):
    """Cursor on a parsed case and its evidence nodes {node id: table}."""
    try:
        cur = store.case_db(case_id) if store.get_case(case_id) else None
    except ValueError:
        cur = None
    if cur is None:
        raise HTTPException(404, "no parsed case with this id")
    return cur, dict(cur.execute("SELECT id, \"table\" FROM nodes WHERE status='ok' AND \"table\" <> ''").fetchall())


@router.get("/nodes")
def nodes(case_id: str, node: str = ""):
    """What a rule can read in this case: the node ids, and the columns of one of them."""
    cur, tables = case_tables(case_id)
    table = tables.get(node) or tables.get(f"{node}_c")
    cols = [c[0] for c in cur.execute(f"DESCRIBE {qi(table)}").fetchall()] if table else []
    return {"nodes": sorted(tables), "columns": cols}


class TestReq(BaseModel):
    case_id: str
    node: str
    where: str
    summary: str = ""
    time: str = ""


@router.post("/test")
def test(req: TestReq, request: Request):
    """Run unsaved rule SQL on a parsed case (read-only): how many rows it hits, and the first few."""
    need_admin(request)
    rule = req.model_dump()
    try:
        rulebook.check_sql(rule)
    except ValueError as e:
        raise HTTPException(400, str(e))
    cur, tables = case_tables(req.case_id)
    table = tables.get(req.node) or tables.get(f"{req.node}_c")
    if not table:
        return {"present": False, "total": 0, "rows": []}
    sql = rulebook.compose(rule, table.replace('"', '""'))
    timer = threading.Timer(TEST_SECONDS, cur.interrupt)
    timer.start()
    try:
        total = cur.execute(f"SELECT count(*) FROM ({sql}\n)").fetchone()[0]
        rows = cur.execute(f"SELECT * FROM ({sql}\n) LIMIT {TEST_ROWS}").fetchall()
    except Exception as e:
        raise HTTPException(400, str(e).split("\n")[0][:300])
    finally:
        timer.cancel()
    return {"present": True, "total": total,
            "rows": [{"row_id": r[0], "ts": "" if r[1] is None else str(r[1]), "summary": str(r[2] or "")[:500]}
                     for r in rows]}
