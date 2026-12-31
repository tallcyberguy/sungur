"""The rows of an investigation that analysts marked suspicious or confirmed, and the IOCs in them. Used by the IOC lists (iocapi.py,
iocseen.py), the reports (report.py, wordreport.py), the custody register and the connections.

- marks(): the marked rows of one collection with their evidence; once(): the same row in two collections of a host is one item.
- investigation(): the case with its IOC list: what is found in marked rows, and what analysts added (ioc.py).
"""
import ipaddress
import re
from datetime import datetime, timezone

from . import ioc, store

VERDICTS = ("confirmed", "suspicious")
SOURCES = {"velociraptor": "Velociraptor", "kape": "KAPE", "evtx": "Event logs", "mans": "Trellix HX triage"}

# control characters and the marks that reverse the reading direction of text
_CTRL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_TAG = re.compile(r"<(?=[a-z/!?])", re.I)


def flat(s):
    """One line of plain text for a name: with a space after the "<" nothing in it is a tag, wherever it is shown."""
    s = _CTRL.sub(lambda m: f"\\x{ord(m[0]):02x}", str(s or "").replace("\r\n", "\n"))
    return _TAG.sub("< ", " ".join(s.split()))


def utc(value, form="%Y-%m-%dT%H:%M:%S"):
    """Collection times come as "2026-12-10 11:57:02 UTC" or ISO; here as ISO without a zone. None if unreadable."""
    s = str(value or "").strip().replace(" UTC", "Z").replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return (d.astimezone(timezone.utc) if d.tzinfo else d).strftime(form)


def ip(value):
    """Velociraptor stores the client address with its port."""
    s = str(value or "").strip()
    for t in (s, s.rsplit(":", 1)[0].strip("[]")):
        try:
            return str(ipaddress.ip_address(t))
        except ValueError:
            pass
    return ""


def host_facts(infos):
    """One host from its collections, the newest first: the first one that knows a value gives it."""
    def first(key, ok=lambda v: v):
        return next((ok(i[key]) for i in infos if i.get(key) and ok(i[key])), "")
    domain = first("domain", lambda v: "" if str(v).upper() == "WORKGROUP" else str(v))
    if not domain and "." in str(first("fqdn")):
        domain = str(first("fqdn")).split(".", 1)[1]
        domain = "" if domain.upper() == "WORKGROUP" else domain
    return {"os": flat(first("release")), "ip": first("ip_address", ip), "domain": flat(domain)}


def own_time(node, row):
    """When a row happened, for tables that are not in the timeline: connections, one event log channel, Sigma hits.
    Only columns that mean the event itself, not a file's or a collection's times."""
    return row.get("Event Time") or row.get("Timestamp") or (row.get("Creation Time") if node.startswith("evtx_") else None)


def marks(cur, c, save=True):
    """The case's suspicious and confirmed marks, each with its evidence row and the ATT&CK text of its best finding."""
    from . import main
    out = []
    for m in main.case_marks(c["id"], cur, save).values():
        if m.get("verdict") not in VERDICTS or m.get("lost"):
            continue
        row, mitre = {}, ""
        t = cur.execute('SELECT "table" FROM nodes WHERE id = ?', (m["node"],)).fetchone() if main.has_table(cur, "nodes") else None
        if t and t[0]:
            res = cur.execute(f"SELECT * FROM {main.qi(t[0])} WHERE row_id = ?", (m["row_id"],))
            names, values = [d[0] for d in res.description], res.fetchone()
            row = {k: main.jv(v) for k, v in zip(names, values or ()) if v is not None and k != "row_id"}
        if main.has_table(cur, "findings"):
            rank = " ".join(f"WHEN '{lv}' THEN {i}" for i, lv in enumerate(main.LEVELS))
            r = cur.execute(f"SELECT mitre FROM findings WHERE node = ? AND row_id = ? AND NOT suppressed AND mitre <> '' "
                            f"ORDER BY CASE level {rank} ELSE 9 END LIMIT 1", (m["node"], m["row_id"])).fetchone()
            mitre = r[0] if r else ""
        out.append({"verdict": m["verdict"], "title": m.get("title") or "", "level": m.get("level") or "",
                    "tags": m.get("tags") or [], "note": m.get("note") or "", "ts": m.get("ts") or own_time(m["node"], row), "node": m["node"],
                    "node_label": m.get("label") or m["node"], "row_id": m["row_id"], "summary": m.get("summary") or "",
                    "id": f"{m['node']}:{m.get('hash') or m['row_id']}", "row": row, "mitre": mitre, "files": [c["zip_name"]],
                    "source": {"case": c["id"], "node": m["node"], "row": m["row_id"], "label": m.get("label") or m["node"],
                               "host": c["host"] or c["name"], "db": m.get("db")}})
    return out


def once(rows):
    """The same row in two collections of a host is one item: the stronger verdict, both notes, both files."""
    out = {}
    for m in rows:
        a = out.setdefault(m["id"], m)
        if a is m:
            continue
        if m["verdict"] == "confirmed" != a["verdict"]:
            a["verdict"], a["title"], a["level"] = m["verdict"], m["title"], m["level"]
        if m["note"] and m["note"] not in a["note"]:
            a["note"] = "\n".join(x for x in (a["note"], m["note"]) if x)
        a["tags"] = a["tags"] + [t for t in m["tags"] if t not in a["tags"]]
        a["files"] = a["files"] + [f for f in m["files"] if f not in a["files"]]
    return sorted(out.values(), key=lambda m: m["ts"] or "")


def investigation(iid, inv=None, save=True):
    """The case with "iocs", its IOC list, and "searching", the number of collections that are still being searched for them.
    save=False: leave the files with the marks as they are, because another process may be writing them."""
    from . import main  # marks and case facts live there
    inv = inv or next((i for i in store.list_investigations() if i["id"] == iid), None)
    if not inv:
        raise KeyError(iid)
    groups = {}
    for c in sorted(inv["cases"], key=lambda c: c["created"]):
        if c["status"] not in ("queued", "running"):
            groups.setdefault(c["host_id"] or c["id"], []).append(c)
    names, found, domains, have, case_hosts, stamps = set(), {}, set(), ioc.stored(iid), {}, {}
    for cases in groups.values():
        cases.sort(key=lambda c: (utc((c["facts"] or {}).get("collected")) or "", c["created"]))
        base = name = flat(cases[-1]["host"] or cases[-1]["name"])[:200]
        n = 1
        while name.lower() in names:  # two different computers with one name
            n += 1
            name = f"{base} ({n})"
        names.add(name.lower())
        infos, rows = [], []
        for c in cases:
            cur = store.case_db(c["id"])
            if cur is not None:
                infos.insert(0, main.info(cur).get("host") or {})
                rows += marks(cur, c, save)
                case_hosts[c["id"]], stamps[c["id"]] = name, main.db_stamp(c["id"])
        domain = host_facts(infos)["domain"]
        domains.add(domain)
        for m in once(rows):
            hits, text = {}, ioc.row_text(m["row"])
            for value, kind in ioc.indicators(m["row"], m["node"], domain).items():
                hits[value] = {"value": value, "type": ioc.HASH_TYPES[len(value)] if kind == "hash" else kind}
            for key, e in have.items():
                if key not in hits and ioc.mentions(e["value"], text):
                    hits[key] = {"value": e["value"], "type": e["type"]}
            for key, e in hits.items():
                f = found.setdefault(key, {**e, "hosts": [], "rows": []})
                f["hosts"] += [name] if name not in f["hosts"] else []
                f["rows"] += [m["source"]] if m["source"] not in f["rows"] else []
    inv["iocs"] = list(ioc.merge(have, found, domains).values())
    inv["searching"] = ioc.add_seen(inv["iocs"], case_hosts, stamps)
    return inv
