"""Chain of custody of a case: /api/investigations/{iid}/custody.

- Every piece of evidence has a number in its case (E01, E02 ...). Files that are in Sungur get theirs by themselves; evidence kept
  elsewhere (a disk in a safe, an image in the evidence store) is written in by hand.
- Name, size and SHA-256 of a file in Sungur cannot be changed. The SHA-256 noted when it was collected can be written next to it,
  and Sungur says whether they are the same.
- An entry written by hand whose SHA-256 belongs to a file added later becomes the entry of that file.
- Nothing disappears: an entry or a handover that is wrong is struck out with a reason. It stays on the page, is not in the report,
  and its number is not used again.

Roles: viewer reads; analyst writes. Closed and restricted cases: access.py, by the path.
"""
import datetime as dt
import json
import re
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import access, auth, hxstore, marked, store
from .casefile import epoch, the_case, trt
from .hxapi import need

router = APIRouter(prefix="/api/investigations/{iid}/custody")
KINDS = ("triage", "memory", "disk", "logs", "files", "device", "other")
SOURCES = {"velociraptor": ("triage", "Velociraptor"), "kape": ("triage", "KAPE"), "mans": ("triage", "Trellix HX"), "evtx": ("logs", ""),
           "memory": ("memory", ""), "disk": ("disk", "")}
TEXTS = {"name": 300, "host": 300, "tool": 200, "who": 200, "storage": 500, "note": 1000, "sha256": 64, "noted": 64}
KNOWN = ("kind", "host", "tool", "at")  # what Sungur can tell about a file itself; a person can write something else over it
MAX_ITEMS, MAX_MOVES = 1000, 200

SCHEMA = """
CREATE TABLE IF NOT EXISTS custody_items(id TEXT PRIMARY KEY, investigation TEXT, n INTEGER, name TEXT, size INTEGER, sha256 TEXT DEFAULT '', noted TEXT DEFAULT '',
  known TEXT, kind TEXT DEFAULT '', host TEXT DEFAULT '', tool TEXT DEFAULT '', at REAL, who TEXT DEFAULT '', storage TEXT DEFAULT '', note TEXT DEFAULT '',
  created REAL, created_by TEXT, updated REAL, updated_by TEXT, struck REAL, struck_by TEXT, reason TEXT, UNIQUE(investigation, n));
CREATE UNIQUE INDEX IF NOT EXISTS custody_hash ON custody_items(investigation, sha256) WHERE sha256 != '';
CREATE TABLE IF NOT EXISTS custody_moves(id TEXT PRIMARY KEY, item TEXT, at REAL, giver TEXT, taker TEXT, why TEXT DEFAULT '', storage TEXT DEFAULT '',
  created REAL, created_by TEXT, struck REAL, struck_by TEXT, reason TEXT);
CREATE INDEX IF NOT EXISTS custody_moves_item ON custody_moves(item);
"""


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


def forget(iid):
    with store.db() as c:
        c.execute("DELETE FROM custody_moves WHERE item IN (SELECT id FROM custody_items WHERE investigation=?)", (iid,))
        c.execute("DELETE FROM custody_items WHERE investigation=?", (iid,))


def label(n): return f"E{n:02d}"


# ---------------- reading ----------------

def files(c, iid):
    """{sha256: what Sungur knows of a file in the case}. A hunt export is one file with several hosts."""
    out = {}
    for r in c.execute("SELECT * FROM cases WHERE investigation=? ORDER BY created, id", (iid,)):
        kind, tool = SOURCES.get(r["source_format"], ("other", ""))
        key = r["evidence_sha256"] or f"?{r['zip_name']}"  # an older file whose hash is not known yet
        f = out.setdefault(key, {"name": r["zip_name"], "size": r["evidence_size"], "sha256": r["evidence_sha256"] or "",
                                 "known": {"kind": kind, "tool": tool, "hosts": [], "at": None, "added": r["created"], "added_by": r["uploaded_by"] or ""}})
        k = f["known"]
        if r["host"] and r["host"] not in k["hosts"]:
            k["hosts"].append(r["host"])
        k["at"] = min((x for x in (k["at"], _utc(json.loads(r["facts"] or "{}").get("collected"))) if x), default=None)
    for f in out.values():
        f["known"]["host"] = ", ".join(sorted(f["known"].pop("hosts")))
    return out


def _utc(text):
    """Collection time in the evidence as epoch seconds; None when it is not a time that can be shown."""
    s = marked.utc(text)
    return dt.datetime.fromisoformat(s + "+00:00").timestamp() if s and "2000" <= s[:4] < "2100" else None


def follow(iid):
    """Give new files of the case a number, and keep what is known of the others up to date (the host is known after parsing).
    Runs when the register is read, and before a collection is deleted or moved, so that its file leaves an entry behind."""
    with store.db() as c:
        have = {r["sha256"]: r for r in c.execute("SELECT * FROM custody_items WHERE investigation=? AND sha256 != ''", (iid,))}
        there = {k: f for k, f in files(c, iid).items() if f["sha256"]}
        if all(k in have and not have[k]["struck"] and have[k]["known"] == json.dumps(f["known"]) for k, f in there.items()):
            return
        c.execute("BEGIN IMMEDIATE")
        try:
            n = c.execute("SELECT coalesce(max(n), 0) FROM custody_items WHERE investigation=?", (iid,)).fetchone()[0]
            for k, f in there.items():
                known, now = json.dumps(f["known"]), time.time()
                old = c.execute("SELECT * FROM custody_items WHERE investigation=? AND sha256=?", (iid, k)).fetchone()
                if old:  # a struck entry counts again when its file is back
                    note, noted = old["note"], old["noted"]
                    if not old["known"]:  # written by hand before the file came: its name goes to the note, its SHA-256 is the noted one
                        note, noted = "\n".join(x for x in (old["name"] if old["name"] != f["name"] else "", note) if x), k
                    c.execute("UPDATE custody_items SET known=?, name=?, size=?, note=?, noted=?, struck=NULL, struck_by=NULL, reason=NULL WHERE id=?",
                              (known, f["name"], f["size"], note, noted, old["id"]))
                else:
                    n += 1
                    c.execute("INSERT INTO custody_items(id, investigation, n, name, size, sha256, known, created, created_by) VALUES(?,?,?,?,?,?,?,?,'Sungur')",
                              (hxstore.new_id(), iid, n, f["name"], f["size"], k, known, now))
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise


def listing(iid):
    """The register of a case, for the page and the report. Struck entries and handovers are in it, marked."""
    inv = the_case(iid)
    if inv["status"] != "closed":
        follow(iid)
    with store.db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM custody_items WHERE investigation=? ORDER BY n", (iid,))]
        moves = [dict(r) for r in c.execute("SELECT m.* FROM custody_moves m JOIN custody_items i ON i.id = m.item WHERE i.investigation=? ORDER BY m.at, m.created", (iid,))]
        there = files(c, iid)
    out = []
    for r in rows:
        mine = [m for m in moves if m["item"] == r["id"]]
        out.append(_item(r, r["sha256"] in there, mine))
    seen = {r["sha256"] for r in rows}
    for k, f in there.items():  # closed before it had a register, or not hashed yet
        if k not in seen:
            out.append(_item({"id": None, "n": None, **f, "known": json.dumps(f["known"])}, True, []))
    return out


def _item(r, here, moves):
    known = json.loads(r["known"] or "{}")
    x = {k: r.get(k) or known.get(k) or ("" if k != "at" else None) for k in KNOWN}
    live = [m for m in moves if not m["struck"]]
    x |= {"id": r["id"], "no": label(r["n"]) if r["n"] else "", "file": bool(known), "here": here, "written": [k for k in KNOWN if r.get(k)],
          **{k: r.get(k) or "" for k in ("name", "sha256", "noted", "who", "note", "updated_by", "struck_by", "reason")}, "size": r["size"],
          "struck": bool(r.get("struck")), "struck_trt": trt(r.get("struck")), "at_trt": trt(x["at"]), "added_trt": trt(known.get("added")), "added_by": known.get("added_by", ""),
          "same": r["noted"] == r["sha256"] if r.get("noted") and r["sha256"] else None,
          "storage": next((m["storage"] for m in reversed(live) if m["storage"]), r.get("storage") or ""),
          "holder": live[-1]["taker"] if live else r.get("who") or "",
          "moves": [{**{k: m[k] for k in ("id", "giver", "taker", "why", "storage", "created_by", "struck_by", "reason")}, "at_trt": trt(m["at"]), "struck": bool(m["struck"]),
                     "struck_trt": trt(m["struck"])} for m in moves]}
    x["odd"] = _odd(x, live)
    return x


def _odd(x, moves):
    """What does not fit together: said on the page, not refused."""
    out = ["The SHA-256 noted at collection is not the one of the file"] if x["same"] is False else []
    if moves and x["at"] and moves[0]["at"] < x["at"] // 60 * 60:
        out.append("The first handover is before the collection")
    before = x["who"]
    for m in moves:
        if before and m["giver"].casefold() != before.casefold():
            out.append(f"{trt(m['at'])}: {m['giver']} handed it over, but {before} had it")
        before = m["taker"]
    return out


@router.get("")
def page(iid: str):
    inv = the_case(iid)
    return {"items": listing(iid), "kinds": KINDS, "people": [n for n in auth.accounts_active() if auth.has_role(n, "analyst") and access.allowed(inv, n)]}


# ---------------- writing ----------------

def _past(text, what):
    at = epoch(text.strip(), what)
    if at and at > time.time() + 300:  # clocks differ a little
        raise HTTPException(400, f"{what} is in the future")
    return at


def _short(f, limits):
    for k, n in limits.items():
        if len(f.get(k) or "") > n:
            raise HTTPException(400, f"{k}: at most {n} characters")


class Item(BaseModel):
    name: str | None = None
    kind: str | None = None
    host: str | None = None
    tool: str | None = None
    at_trt: str | None = None  # collected, "2027-01-31T14:30", Turkish time; "" is not known
    who: str | None = None     # collected by
    storage: str | None = None
    note: str | None = None
    sha256: str | None = None  # of evidence outside Sungur
    noted: str | None = None   # of a file in Sungur: the one written down when it was collected


def _checked(req, old):
    f = {k: v.strip() for k, v in req.model_dump().items() if v is not None}
    for k in ("sha256", "noted"):
        if k in f:
            f[k] = re.sub(r"\s", "", f[k]).lower()
            if f[k] and not re.fullmatch("[0-9a-f]{64}", f[k]):
                raise HTTPException(400, "a SHA-256 has 64 characters, 0 to 9 and a to f")
    _short(f, TEXTS)
    if f.get("kind") and f["kind"] not in KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(KINDS)}")
    if not f.get("name", "x"):
        raise HTTPException(400, "write what it is")
    if "at_trt" in f:
        f["at"] = _past(f.pop("at_trt"), "the collection time")
    if not old:
        return f
    known = json.loads(old["known"] or "{}")
    if not known:
        f.pop("noted", None)  # evidence outside Sungur has one SHA-256, the noted one
    if known and any(k in f and f[k] != (old[k] or "") for k in ("name", "sha256")):
        raise HTTPException(400, "name and SHA-256 are those of the file in Sungur and stay as they are")
    for k in KNOWN:
        if k in f and (trt(f[k]) == trt(known.get(k)) if k == "at" else f[k] == known.get(k)):
            f[k] = None if k == "at" else ""  # as Sungur knows it: nothing written over it
    if "at" in f and trt(f["at"]) == trt(old["at"]):  # the form knows minutes only
        del f["at"]
    return {k: v for k, v in f.items() if (v or "") != (old[k] or "")}


def _taken(c, iid, sha, but=""):
    r = sha and c.execute("SELECT n FROM custody_items WHERE investigation=? AND sha256=? AND id != ?", (iid, sha, but)).fetchone()
    if r:
        raise HTTPException(409, f"{label(r['n'])} has this SHA-256 already")


@router.post("")
def add(iid: str, req: Item, request: Request):
    user, inv, f = need(request, "analyst"), the_case(iid), _checked(req, None)
    if not f.get("name"):
        raise HTTPException(400, "write what it is")
    f.pop("noted", None)  # for a file in Sungur only: here the SHA-256 is the one noted
    follow(iid)
    now = time.time()
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            _taken(c, iid, f.get("sha256"))
            n = c.execute("SELECT coalesce(max(n), 0) + 1 FROM custody_items WHERE investigation=?", (iid,)).fetchone()[0]
            if n > MAX_ITEMS:
                raise HTTPException(400, f"a case has at most {MAX_ITEMS} pieces of evidence")
            f |= {"id": hxstore.new_id(), "investigation": iid, "n": n, "created": now, "created_by": user, "updated": now, "updated_by": user}
            c.execute(f"INSERT INTO custody_items({','.join(f)}) VALUES({','.join('?' * len(f))})", tuple(f.values()))
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
    hxstore.audit(user, "custody.add", None, inv["name"], detail={"evidence": label(n), "name": f["name"], "sha256": f.get("sha256", "")})
    return page(iid)


def _get(iid, eid):
    with store.db() as c:
        r = c.execute("SELECT * FROM custody_items WHERE id=? AND investigation=?", (eid, iid)).fetchone()
    if not r:
        raise HTTPException(404, "no such evidence")
    return dict(r)


def _live(iid, eid):
    r = _get(iid, eid)
    if r["struck"]:
        raise HTTPException(409, f"{label(r['n'])} is struck out")
    return r


def _touch(c, eid, user): c.execute("UPDATE custody_items SET updated=?, updated_by=? WHERE id=?", (time.time(), user, eid))


def _shown(e, keys): return {k: trt(e[k]) if k == "at" else (e[k] or "") for k in keys}


@router.patch("/{eid}")
def change(iid: str, eid: str, req: Item, request: Request):
    user, inv, old = need(request, "analyst"), the_case(iid), _live(iid, eid)
    f = _checked(req, old)
    if f:
        with store.db() as c:
            _taken(c, iid, f.get("sha256"), eid)
            c.execute(f"UPDATE custody_items SET {','.join(k + '=?' for k in f)}, updated=?, updated_by=? WHERE id=?", (*f.values(), time.time(), user, eid))
        hxstore.audit(user, "custody.change", None, inv["name"], detail={"evidence": label(old["n"]), "from": _shown(old, f), "to": _shown(f, f)})
    return page(iid)


class Reason(BaseModel):
    reason: str


def _why(req):
    reason = req.reason.strip()
    if not 3 <= len(reason) <= 300:
        raise HTTPException(400, "write the reason, in 3 to 300 characters")
    return reason


@router.post("/{eid}/strike")
def strike(iid: str, eid: str, req: Reason, request: Request):
    user, inv, old, reason = need(request, "analyst"), the_case(iid), _live(iid, eid), _why(req)
    with store.db() as c:
        if old["sha256"] and old["sha256"] in files(c, iid):
            raise HTTPException(409, "this file is in the case: delete or move the collection first")
        c.execute("UPDATE custody_items SET struck=?, struck_by=?, reason=? WHERE id=?", (time.time(), user, reason, eid))
    hxstore.audit(user, "custody.strike", None, inv["name"], detail={"evidence": label(old["n"]), "name": old["name"], "reason": reason})
    return page(iid)


class Move(BaseModel):
    at_trt: str
    giver: str
    taker: str
    why: str = ""
    storage: str = ""  # where it is from now on; "" is where it was


@router.post("/{eid}/moves")
def hand_over(iid: str, eid: str, req: Move, request: Request):
    user, inv, old = need(request, "analyst"), the_case(iid), _live(iid, eid)
    f = {k: v.strip() for k, v in req.model_dump().items()}
    _short(f, {"giver": 200, "taker": 200, "why": 500, "storage": 500})
    at = _past(f.pop("at_trt"), "the time of the handover")
    if not (at and f["giver"] and f["taker"]):
        raise HTTPException(400, "a handover needs a time, who gave it and who took it")
    f |= {"id": hxstore.new_id(), "item": eid, "at": at, "created": time.time(), "created_by": user}
    with store.db() as c:
        if c.execute("SELECT count(*) FROM custody_moves WHERE item=?", (eid,)).fetchone()[0] >= MAX_MOVES:
            raise HTTPException(400, f"a piece of evidence has at most {MAX_MOVES} handovers")
        c.execute(f"INSERT INTO custody_moves({','.join(f)}) VALUES({','.join('?' * len(f))})", tuple(f.values()))
        _touch(c, eid, user)
    hxstore.audit(user, "custody.handover", None, inv["name"], detail={"evidence": label(old["n"]), "at": trt(at), **{k: f[k] for k in ("giver", "taker", "why", "storage")}})
    return page(iid)


@router.post("/{eid}/moves/{mid}/strike")
def strike_move(iid: str, eid: str, mid: str, req: Reason, request: Request):
    user, inv, old, reason = need(request, "analyst"), the_case(iid), _live(iid, eid), _why(req)
    with store.db() as c:
        m = c.execute("SELECT * FROM custody_moves WHERE id=? AND item=?", (mid, eid)).fetchone()
        if not m:
            raise HTTPException(404, "no such handover")
        if m["struck"]:
            raise HTTPException(409, "this handover is struck out already")
        c.execute("UPDATE custody_moves SET struck=?, struck_by=?, reason=? WHERE id=?", (time.time(), user, reason, mid))
        _touch(c, eid, user)
    hxstore.audit(user, "custody.strike", None, inv["name"], detail={"evidence": label(old["n"]), "handover": trt(m["at"]), "giver": m["giver"], "taker": m["taker"], "reason": reason})
    return page(iid)
