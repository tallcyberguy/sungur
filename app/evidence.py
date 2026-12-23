"""How strong the evidence behind a conclusion is, and what a collection can answer at all. The rules are in evidence.yaml.

- Strength looks at the kinds of artifacts behind a conclusion, not at what their rows say. It advises: an analyst can
  set another value with a reason.
- Coverage keeps "nothing found" apart from "not collected". Without the source there is no answer, not a negative one.
"""
import fnmatch
import functools
from pathlib import Path

import yaml
from fastapi import APIRouter, HTTPException

from . import store, twins

CONF = yaml.safe_load((Path(__file__).parent / "evidence.yaml").read_text())
CLASSES = CONF["classes"]
LEVELS = {"strong": "Strong", "single": "Single source", "weak": "Weak"}

LINUX = {"linux-log", "linux-logons", "audit", "shell-history", "linux-persistence", "linux-activity", "bodyfile"}

router = APIRouter()


def class_of(node):
    return next((k for k, c in CLASSES.items() if any(fnmatch.fnmatchcase(node, p) for p in c["nodes"])), None)


def _label(keys):
    return [CLASSES[k]["label"] for k in keys]


def strength(kind, rows):
    """rows: [(host, node)] of the linked rows that still exist. None when the type is not rated or there are no rows."""
    can = CONF["strength"].get(kind)
    if not can or not rows:
        return None
    found, other = {}, []
    for host, node in rows:
        k = class_of(node)
        if k in can:
            found.setdefault(host, set()).add(k)
        elif (name := CLASSES[k]["label"] if k else "other artifacts") not in other:
            other.append(name)
    for ks in found.values():
        if len(ks) > 1:
            ks.discard("connections")  # made from the other logs
    if kind == "lateral-movement":  # both ends of one movement: the same log on two computers is two sources
        n = sum(len(ks) for ks in found.values())
        by_host = {}
    else:
        by_host = {h: "strong" if len(ks) > 1 else "single" for h, ks in found.items()}
        n = min((len(ks) for ks in found.values()), default=0)
    used = {k for ks in found.values() for k in ks}
    linux = any(class_of(node) in LINUX for _, node in rows)
    level = "strong" if n > 1 else "single" if n else "weak"
    return {"level": level, "sources": _label(k for k in CLASSES if k in used), "supports": other,
            "raise": [] if level == "strong" else _label(k for k in can if k not in used and (k in LINUX) == linux),
            "by_host": by_host if len(set(by_host.values())) > 1 else {}}


def look_next(kind, collections, linked):
    """Where to look next for a conclusion of this type: [{source, linked, places: [{case, host, node, label, rows}]}].
    collections: [(case id, host)]; linked: {(case id, node)} that the conclusion has already."""
    can = CONF["strength"].get(kind) or []
    found = {k: [] for k in can}
    for cid, host in collections:
        cur = store.case_db(cid)
        for node, label, n in cur.execute("SELECT id, label, count FROM nodes WHERE count > 0 ORDER BY ord").fetchall() if cur is not None else []:
            if (k := class_of(node)) in found:
                found[k].append({"case": cid, "host": host, "node": node, "label": label, "rows": n, "linked": (cid, node) in linked})
    out = [{"source": CLASSES[k]["label"], "linked": any(p["linked"] for p in ps), "places": ps} for k, ps in found.items() if ps]
    return sorted(out, key=lambda x: x["linked"])  # what is not used yet comes first


# ---------------- coverage ----------------

@functools.lru_cache(maxsize=256)
def _case_sources(cid, stamp):
    """{class: {state, rows, first, last}} of one collection, or None when it cannot be told (HX package).
    state: ok, empty (collected, nothing in it), failed (matched, but not in the archive), none (not collected)."""
    from . import main
    cur = store.case_db(cid)
    info = main.info(cur)
    if (info.get("source") or {}).get("format") == "mans":
        return None, None
    system = "linux" if info.get("os") == "linux" else "windows"
    counts = dict(cur.execute("SELECT id, sum(count) FROM nodes GROUP BY id").fetchall())
    spans = {}
    if main.has_table(cur, "timeline"):
        spans = {n: (a, b) for n, a, b in cur.execute(
            f"SELECT node, min(ts), max(ts) FROM timeline WHERE {main.SANE} GROUP BY node").fetchall()}
    if main.has_table(cur, "p_windows_evtx_record"):
        from .pipeline import slug
        for ch, a, b in cur.execute('SELECT channel, min("Creation Time"), max("Creation Time") FROM p_windows_evtx_record '
                                    f"WHERE {main.SANE.replace('ts ', chr(34) + 'Creation Time' + chr(34) + ' ')} GROUP BY channel").fetchall():
            spans[f"evtx_{slug(ch or '(no channel)')}"] = (a, b)
    files = [(p.replace("\\", "/").lower(), s) for p, s in cur.execute("SELECT path, state FROM health_files").fetchall()] \
        if main.has_table(cur, "health_files") else []
    out = {}
    wanted = {k for need in CONF["coverage"][system].values() for x in need for k in x.split("|")}
    for k in (k for k in CLASSES if k in wanted):
        c = CLASSES[k]
        mine = [n for n in counts if class_of(n) == k]
        rows = int(sum(counts[n] or 0 for n in mine))
        seen = {s for p, s in files if any(fnmatch.fnmatchcase(p, f) for f in c.get("files", []))}
        state = "ok" if rows else "failed" if seen & {"not_uploaded", "missing_in_zip"} else "empty" if seen or mine else "none"
        times = [spans[n] for n in mine if n in spans and spans[n][0]] if c.get("log") else []
        out[k] = {"state": state, "rows": rows, "first": main.jv(min(a for a, _ in times)) if times else None,
                  "last": main.jv(max(b for _, b in times)) if times else None}
    return system, out


def _merged(parts):
    """Several collections of one host: the best state, the widest time."""
    out = {}
    for part in parts:
        for k, s in part.items():
            o = out.get(k)
            if not o:
                out[k] = dict(s)
                continue
            o["state"] = min(o["state"], s["state"], key=("ok", "empty", "failed", "none").index)
            o["rows"] = max(o["rows"], s["rows"])
            o["first"] = min(filter(None, (o["first"], s["first"])), default=None)
            o["last"] = max(filter(None, (o["last"], s["last"])), default=None)
    return out


def _has(k, s):
    """Can this source answer? An empty log cannot; an empty list of, for example, WMI subscriptions can."""
    return s["state"] == "ok" or s["state"] == "empty" and not CLASSES[k].get("log") and bool(CLASSES[k].get("files"))


def _answers(system, sources):
    """[{question, state: checked / partly / no, missing, since}]. since: from when on all of the logs used reach back."""
    out = []
    for question, need in CONF["coverage"][system].items():
        have, missing = [], []
        for x in need:
            ok = [k for k in x.split("|") if _has(k, sources[k])]
            have += ok[:1]
            if not ok:
                missing.append(" or ".join(_label(x.split("|"))))
        since = max((sources[k]["first"] for k in have if sources[k]["first"]), default=None)
        out.append({"question": question, "state": "no" if not have else "partly" if missing else "checked", "missing": missing,
                    "used": _label(have), "since": since,
                    "since_source": next((CLASSES[k]["label"] for k in have if since and sources[k]["first"] == since), None)})
    return out


def _view(collections):
    """collections: case ids of one host. None: nothing can be told."""
    from . import main
    parts, system = [], None
    for cid in collections:
        if store.case_db(cid) is None:
            continue
        system_, got = _case_sources(cid, main.db_stamp(cid))
        if got:
            system = system_
            parts = [p for p in parts if p.keys() == got.keys()] + [got]
    if not parts:
        return None
    sources = _merged(parts)
    return {"sources": [{"name": CLASSES[k]["label"], **s, "log": bool(CLASSES[k].get("log"))} for k, s in sources.items()],
            "answers": _answers(system, sources)}


def of_investigation(inv):
    """[{id, host, coverage or None}]"""
    return [{"id": hid, "host": name, "coverage": _view([c["id"] for c in cases])} for hid, name, cases in twins.hosts(inv)]


@router.get("/api/cases/{cid}/coverage")
def of_case(cid: str):
    from . import main
    main.need_db(cid)
    return {"coverage": _view([cid])}


@router.get("/api/investigations/{iid}/coverage")
def coverage(iid: str):
    inv = next((i for i in store.list_investigations() if i["id"] == iid), None)
    if not inv:
        raise HTTPException(404, "investigation not found")
    return {"hosts": of_investigation(inv)}
