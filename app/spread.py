"""How far something has spread in an investigation: every rule with the hosts it hit, and one value searched in every
artifact of a collection. Viewers may read all of it.

The search is asked once per collection (the page asks for each and shows the answers as they come), so there is no job
and an investigation of any size answers from the first second.
"""
from collections import Counter

from fastapi import APIRouter, HTTPException

from . import combined, ioc, iocseen, twins

router = APIRouter(prefix="/api")
MAX_GROUPS = 3000


# ---------------- findings ----------------

def _rules(s, q, suppressed, several):
    """One collection: ({rule: facts}, {rule: Counter of its hits}, the same for hits on rows marked benign, hidden hits).
    The counters are only filled when the host has several collections."""
    from . import main
    cte, p0 = main.findings_cte(s.id)
    where, p1 = main.findings_where([], [], q, suppressed)
    facts = {(r[0], r[1], r[2]): dict(hits=r[3], first=main.jv(r[4]), last=main.jv(r[5]), mitre=r[6], author=r[7], rule_id=r[8],
                                      sample=r[9], suppressed=r[10])
             for r in s.cur.execute(cte + f"SELECT source, rule_title, level, count(*), min(ts), max(ts), any_value(mitre), any_value(author), "
                                          f"any_value(rule_id), arg_min(summary, ts), bool_and(suppressed) FROM fx {where} GROUP BY ALL", p0 + p1).fetchall()}
    seen, benign = {}, {}
    if several:
        everything, p2 = main.findings_where([], [], q, True)
        cond = "TRUE" if suppressed else "(NOT suppressed OR benign)"
        for source, title, level, key, n, cleared in s.cur.execute(
                cte + f"SELECT source, rule_title, level, hash(ts, summary), count(*), count(*) FILTER (WHERE benign) FROM fx "
                      f"{everything + ' AND' if everything else 'WHERE'} {cond} GROUP BY ALL", p0 + p2).fetchall():
            seen.setdefault((source, title, level), Counter())[key] = n
            if cleared and not suppressed:
                benign.setdefault((source, title, level), Counter())[key] = cleared
    hidden = 0 if suppressed else s.cur.execute(cte + "SELECT count(*) FROM fx WHERE suppressed", p0).fetchone()[0]
    return s, facts, seen, benign, hidden


def _family(source):
    parts = source.split(":")
    return ":".join(parts[:2]) if parts[0] == "list" else parts[0]


@router.get("/investigations/{iid}/findings")
def findings(iid: str, levels: str = "", sources: str = "", q: str = "", suppressed: int = 0):
    """Every rule with the hosts it hit. A hit that two collections of one host share counts once."""
    from . import main
    inv, asked, several = combined.investigation(iid), [], set()
    for hid, host, cases in twins.hosts(inv):
        mine = [s for s in (combined.Source(c, hid, host) for c in cases) if s.cur is not None and main.has_table(s.cur, "findings")]
        asked += mine
        if len(mine) > 1:
            several.add(hid)
    got, failed = combined._each(lambda s: _rules(s, q, bool(suppressed), s.host_id in several), asked)
    groups, hidden = {}, 0
    for s, facts, seen, benign, n in got:
        hidden += n
        for rule, f in facts.items():
            g = groups.setdefault(rule, dict(source=rule[0], title=rule[1], level=rule[2], mitre=f["mitre"], author=f["author"],
                                             rule_id=f["rule_id"], sample=f["sample"], suppressed=True, hosts={}))
            g["suppressed"] = g["suppressed"] and f["suppressed"]
            x = g["hosts"].setdefault(s.host_id, dict(id=s.host_id, host=s.host, cases=[]))
            x["cases"].append(dict(id=s.id, hits=f["hits"], first=f["first"], last=f["last"]))
    for rule, g in groups.items():
        for hid, x in g["hosts"].items():
            if hid in several:
                every, cleared = Counter(), Counter()
                for s, _, seen, benign, _ in got:
                    if s.host_id == hid:
                        every |= seen.get(rule, Counter())
                        cleared |= benign.get(rule, Counter())
                x["hits"] = (every - cleared).total()
            else:
                x["hits"] = x["cases"][0]["hits"]
        g["hosts"] = [x for x in g["hosts"].values() if x["hits"]]
        for part in [*g["hosts"], g]:
            inner = part["cases"] if part is not g else g["hosts"]
            part["first"] = min((y["first"] for y in inner if y["first"]), default=None)
            part["last"] = max((y["last"] for y in inner if y["last"]), default=None)
        g["count"] = sum(x["hits"] for x in g["hosts"])
    # a filter does not count for its own chips, so that they always show what is there
    want_l, want_s = set(main.csv_list(levels)), set(main.csv_list(sources))
    by_level, by_source, out = Counter(), Counter(), []
    for g in groups.values():
        in_l, in_s = not want_l or g["level"] in want_l, not want_s or _family(g["source"]) in want_s
        if in_s:
            by_level[g["level"]] += g["count"]
        if in_l:
            by_source[_family(g["source"])] += g["count"]
        if in_l and in_s and g["hosts"]:
            out.append(g)
    out.sort(key=lambda g: (main.LEVELS.index(g["level"]) if g["level"] in main.LEVELS else 9, -len(g["hosts"]), -g["count"], g["title"]))
    return {"groups": out[:MAX_GROUPS], "rules": len(out), "by_level": by_level, "by_source": {k: n for k, n in by_source.items() if n},
            "hidden": hidden, "hosts": len({s.host_id for s, *_ in got}), "failed": failed}


# ---------------- search ----------------

def wanted(q, match):
    """(the value to look for, as a whole?). By itself an IP address counts only as a whole: 10.0.0.1 is not in 10.0.0.12."""
    q = q.strip()
    if not 3 <= len(q) <= 1000:
        raise HTTPException(400, "write at least 3 characters" if len(q) < 3 else "at most 1,000 characters")
    if match not in ("", "whole", "part"):
        raise HTTPException(400, "match must be whole, part or empty")
    if not match:
        try:
            kind, value = ioc.classify(q)
            if kind == "ip":
                return value, True
        except ValueError:
            pass
    return q, match == "whole"


@router.get("/cases/{cid}/search")
def search(cid: str, q: str, match: str = ""):
    """Every artifact of one collection that has this value: rows, first and last time, and the earliest row."""
    from . import main
    value, whole = wanted(q, match)
    cur, out = main.need_db(cid), []
    timed = main.has_table(cur, "tl")
    # A view shows rows of a table that is searched anyway (event logs by channel)
    for node, label, table in cur.execute('SELECT n.id, n.label, n."table" FROM nodes n JOIN information_schema.tables t ON t.table_name = n."table" '
                                          "WHERE n.count > 0 AND t.table_type = 'BASE TABLE' ORDER BY n.id").fetchall():
        cond, params = iocseen.where(cur, table, value, part=not whole)
        hit = f"h AS (SELECT row_id FROM {main.qi(table)} WHERE {cond})"
        if not timed:
            n, row = cur.execute(f"WITH {hit} SELECT count(*), min(row_id) FROM h", params).fetchone()
            first = last = text = None
        else:  # Link Time is when a program was built, not when it was used
            n, row, first, last, text, at = cur.execute(
                f"WITH {hit}, t AS (SELECT min(ts) AS a, max(ts) AS b, arg_min(summary, ts) AS s, arg_min(row_id, ts) AS r FROM tl "
                f"WHERE node = ? AND descs IS DISTINCT FROM 'Link Time' AND {main.SANE} AND row_id IN (SELECT row_id FROM h)) "
                f"SELECT (SELECT count(*) FROM h), (SELECT min(row_id) FROM h), a, b, s, r FROM t", params + [node]).fetchone()
            row = row if at is None else at
        if n:
            out.append(dict(node=node, label=label, rows=n, row=row, first=main.jv(first), last=main.jv(last), text=(text or "")[:300]))
    out.sort(key=lambda h: (h["first"] is None, h["first"] or "", -h["rows"]))
    return {"case": cid, "value": value, "whole": whole, "hits": out}
