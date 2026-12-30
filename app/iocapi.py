"""/api/iocs: the IOC list of an investigation. See ioc.py. Roles: viewer reads; analyst adds, changes and removes."""
import ipaddress

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import hxstore, ioc, iocseen, iris, store, ti
from .hxapi import need

router = APIRouter(prefix="/api/iocs")


def built(iid):
    try:
        return iris.build(iid)[0]
    except KeyError:
        raise HTTPException(404, "investigation not found")


def everyone(lists):
    """{key: the investigations that have this IOC on their list}"""
    out = {}
    for inv, _, entries, _ in lists:
        for e in entries:
            out.setdefault(e["key"], []).append({"id": inv["id"], "name": inv["name"], "verdict": e["verdict"]})
    return out


def shown(inv, having):
    """The entries as the pages need them, with their investigation. Copies: the originals may be kept in iocseen._lists."""
    from . import main
    cached = ti.cached_many([e["value"] for e in inv["iocs"] if e["type"] in ("ip", "md5", "sha1", "sha256")])
    return [{**e, "investigation": inv["id"], "case": inv["name"],
             "also": [x for x in having.get(e["key"], []) if x["id"] != inv["id"]],
             "ti": ti.compact(e["value"], "ip" if e["type"] == "ip" else "hash", cached[e["value"]]) if e["value"] in cached else None,
             # after a new parse the row numbers may be different: no link then
             "source": [{**s, "open": bool(store.case_dir(s["case"]).is_dir() and s.get("db") == main.db_stamp(s["case"]))} for s in e["source"]]}
            for e in inv["iocs"]]


def actions(scope):
    """What the page needs for the buttons: is there a key, is there an HX tenant, and the lookup that runs."""
    return {"keyed": any(ti.api_key(s) for s in ti.SOURCES), "hx": bool(hxstore.list_tenants()), "job": ti.active_job(scope, "ioc")}


@router.get("")
def everywhere():
    """The IOCs of all investigations, newest investigation first."""
    lists, failed = iocseen.lists()
    having = everyone(lists)
    return {**actions("iocs"),
            "iocs": [e for inv, _, entries, _ in lists for e in shown({"id": inv["id"], "name": inv["name"], "iocs": entries}, having)],
            "searching": sum(n for *_, n in lists), "failed": failed, "restricted": [inv["id"] for inv, *_ in lists if inv["restricted"]], "types": ioc.TYPES, "tlps": ioc.TLPS}


@router.get("/{iid}")
def listing(iid: str):
    inv = built(iid)
    return {**actions(iid), "name": inv["name"], "iocs": shown(inv, everyone(iocseen.lists()[0])), "searching": inv["searching"], "restricted": [iid] if store.get_investigation(iid)["restricted"] else [], "types": ioc.TYPES, "tlps": ioc.TLPS, "iris": iris.links().get(iid)}


@router.get("/row/{cid}/{node}/{row_id}")
def in_row(cid: str, node: str, row_id: int):
    """What the row panel offers to add, and which of it is on the investigation's list already."""
    from . import main
    cur, c = main.need_db(cid), main.need_case(cid)
    table = main.node_meta(cur, node)[0]
    if not table:
        raise HTTPException(404, "no table")
    res = cur.execute(f"SELECT * FROM {main.qi(table)} WHERE row_id = ?", (row_id,))
    names, values = [d[0] for d in res.description], res.fetchone()
    if not values:
        raise HTTPException(404, "row not found")
    row = {k: main.jv(v) for k, v in zip(names, values) if v is not None and k != "row_id"}
    own, have = iris._host_facts([main.info(cur).get("host") or {}])["domain"], ioc.stored(c["investigation"])
    return {"investigation": c["investigation"],
            "iocs": [{"type": k, "value": v, "verdict": have.get(ioc.fold(v), {}).get("verdict", ""),
                      "listed": ioc.fold(v) in have} for k, v in ioc.of_row(row, node, own)]}


class ParseReq(BaseModel):
    text: str


@router.post("/{iid}/parse")
def parse(iid: str, req: ParseReq, request: Request):
    """Read pasted text without saving anything."""
    need(request, "analyst")
    if len(req.text) > 200_000:
        raise HTTPException(400, "too much text: paste at most 200,000 characters")
    have = ioc.stored(iid)
    return {"iocs": [{**e, "listed": ioc.fold(e["value"]) in have, "warning": "" if "error" in e else ioc.warning(e["type"], e["value"])}
                     for e in ioc.parse(req.text)], "types": ioc.TYPES, "tlps": ioc.TLPS}


class LookupReq(BaseModel):
    values: list[str]
    investigation: str = ""   # empty: from the page with all investigations


@router.post("/lookup")
def lookup(req: LookupReq, request: Request):
    """Queue IPs and hashes for VirusTotal and AbuseIPDB (tisync works through them within the limits)."""
    user = need(request, "analyst")
    inv = store.get_investigation(req.investigation) if req.investigation else {"name": "all IOC lists"}
    if not inv:
        raise HTTPException(404, "investigation not found")
    if not 1 <= len(req.values) <= 10_000:
        raise HTTPException(400, "give 1 to 10,000 IOCs")
    if not any(ti.api_key(s) for s in ti.SOURCES):
        raise HTTPException(409, "no threat intel key configured: add one on Administration > Settings, or in .env")
    scope = req.investigation or "iocs"
    if running := ti.active_job(scope, "ioc"):
        return {"job": running["id"], "existing": True}
    kinds = {}
    for v in req.values:
        kind, refused = ti.allowed(v)
        if kind and not refused:  # internal addresses, names and URLs never leave
            kinds[str(ipaddress.ip_address(v.strip())) if kind == "ip" else v.strip().lower()] = kind
    todo, cap = [v for v, k in kinds.items() if ti.missing_sources(v, k)], ti.bulk_cap()
    out = {"job": None, "queued": len(todo[:cap]), "over_cap": max(0, len(todo) - cap), "recent": len(kinds) - len(todo)}
    if todo:
        out["job"] = ti.new_job(scope, "ioc", todo[:cap], user)
        hxstore.audit(user, "ti.enrich", None, inv["name"], detail={**out, "kind": "ioc"}, investigation=req.investigation or None)
    return out


class Entry(BaseModel):
    value: str
    type: str = ""


class Source(BaseModel):
    case: str
    node: str
    row: int


class SaveReq(BaseModel):
    iocs: list[Entry]
    verdict: str | None = None
    tlp: str | None = None
    note: str | None = None
    source: Source | None = None   # the evidence row they were taken from


@router.post("/{iid}")
def save(iid: str, req: SaveReq, request: Request):
    """Add IOCs, or change those already there. What was found in a marked item is stored from its first change on."""
    from . import main
    user = need(request, "analyst")
    inv = store.get_investigation(iid)
    if not inv:
        raise HTTPException(404, "investigation not found")
    if not 1 <= len(req.iocs) <= ioc.MAX_PASTE:
        raise HTTPException(400, f"give 1 to {ioc.MAX_PASTE} IOCs")
    if (req.verdict is not None and req.verdict not in ioc.VERDICTS) or (req.tlp is not None and req.tlp not in ioc.TLPS):
        raise HTTPException(400, "unknown verdict or TLP")
    source = []
    if req.source:
        s, c = req.source, main.need_case(req.source.case)
        if c["investigation"] != iid:
            raise HTTPException(400, "this row is not in the investigation")
        table, label = main.node_meta(main.need_db(s.case), s.node)[:2]
        if not table:
            raise HTTPException(404, "no table")
        source = [{"case": s.case, "node": s.node, "row": s.row, "label": label, "host": c["host"] or c["name"], "db": main.db_stamp(s.case)}]
    entries = []
    for e in req.iocs:
        try:
            kind, value = ioc.classify(e.value, e.type)
        except ValueError as x:
            raise HTTPException(400, f"{e.value[:80]}: {x}")
        entries.append({"value": value, "type": kind, "verdict": req.verdict, "tlp": req.tlp,
                        "note": None if req.note is None else req.note.strip()[:2000], "source": source})
    try:
        added, changed = ioc.save(iid, entries, user)
    except ValueError as x:
        raise HTTPException(400, str(x))
    if added or changed:
        hxstore.audit(user, "ioc.save", None, inv["name"], detail={"added": added, "changed": changed, "verdict": req.verdict,
                                                                  "values": [e["value"] for e in entries[:50]]})
    return {"added": added, "changed": changed}


@router.delete("/{iid}/{ioc_id}")
def remove(iid: str, ioc_id: int, request: Request):
    user = need(request, "analyst")
    value = ioc.remove(iid, ioc_id)
    if value is None:
        raise HTTPException(404, "this IOC is not on the list")
    hxstore.audit(user, "ioc.remove", None, (store.get_investigation(iid) or {}).get("name") or iid, detail={"value": value})
    return {"ok": True}
