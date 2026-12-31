"""/api/investigations/{iid}/...: all hosts and collections of an investigation together. Viewers may read all of it.

The timeline is put together when it is read. Every collection is asked with the conditions of its own timeline
(main.tl_where), then the answers are merged by time. A row that several ticked collections of one host have in common
(twins.py) is shown once: the newest copy, or every copy that carries an analyst mark.
"""
import datetime as dt
import heapq
import logging
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, HTTPException

from . import jumps, store, twins

log = logging.getLogger("sungur")
router = APIRouter(prefix="/api/investigations")
POOL = ThreadPoolExecutor(6, thread_name_prefix="combined")
MAX_OFFSET = 500_000
MAX_JUMPS = 1000
KEY_LEVELS = "('critical', 'high', 'medium')"


def _each(fn, items):
    """fn for every item at the same time. An unreadable collection is left out: ([results], [names left out])."""
    import duckdb

    def one(x):
        try:
            return fn(x)
        except duckdb.Error as e:
            log.warning("combined timeline: collection %s: %s", x.id, str(e)[:300])
            return e
    got = list(zip(items, POOL.map(one, items)))
    return [r for _, r in got if not isinstance(r, Exception)], [x.name for x, r in got if isinstance(r, Exception)]


class Source:
    """One collection, its marks, and what it shares with the other ticked collections of its host."""

    def __init__(self, c, host_id, host):
        self.id, self.case, self.host_id, self.host, self.name = c["id"], c, host_id, host, c["zip_name"] or c["name"]
        self.cur = store.case_db(c["id"])
        self.older, self.newer = [], []       # [(collection, file)] that are ticked
        self.before = None                    # files of all older collections of the same kind; None: nothing to compare with

    def files(self, paths):
        return "read_parquet([" + ", ".join(f"'{p}'" for p in paths) + "])"

    def marked(self):
        from . import main
        return main.pairs_cond(main.marked_pairs(main.case_marks(self.id, self.cur)))

    def once(self):
        """Condition that leaves out the rows shown from another collection."""
        conds = []
        if self.newer:
            conds.append(f"rowid NOT IN (SELECT a FROM {self.files(p for _, p in self.newer)} WHERE same)")
        for s, p in self.older:
            cond, params = s.marked()
            if params:
                ids = ",".join(str(r) for (r,) in s.cur.cursor().execute(f"SELECT rowid FROM tl WHERE {cond}", params).fetchall())
                if ids:
                    conds.append(f"rowid NOT IN (SELECT b FROM {self.files([p])} WHERE same AND a IN ({ids}))")
        if not conds:
            return "TRUE", []
        cond, params = self.marked()
        return f"({' AND '.join(conds)} OR {cond})", params

    def new(self):
        """Condition for the rows that no older collection of the same kind has."""
        return f"rowid NOT IN (SELECT b FROM {self.files(self.before)})" if self.before else "FALSE"


def investigation(iid):
    inv = next((i for i in store.list_investigations() if i["id"] == iid), None)
    if not inv:
        raise HTTPException(404, "investigation not found")
    return inv


def sources(inv, off=""):
    """The collections with a timeline, without those in off (comma-separated ids)."""
    from . import main
    skip, out = set(off.split(",")), {}
    for hid, host, cases in twins.hosts(inv):
        for c in cases:
            s = Source(c, hid, host)
            if s.cur is not None and main.has_table(s.cur, "tl"):
                out[c["id"]] = s
    for a, b, file in twins.pairs(inv):
        if a not in out or b not in out:
            continue
        ready = file.exists()
        if ready and a not in skip and b not in skip:
            out[a].newer.append((out[b], file))
            out[b].older.append((out[a], file))
        if out[a].case["source_format"] == out[b].case["source_format"]:
            out[b].before = (out[b].before or []) + [file if ready else None]
    for s in out.values():
        if s.before and None in s.before:  # not compared yet
            s.before = None
    return [s for s in out.values() if s.id not in skip]


def comparing(inv):
    return sum(not p.exists() for _, _, p in twins.pairs(inv))


@router.get("/{iid}")
def overview(iid: str):
    from . import casealerts, casefile, casetasks, closing, iris, main
    inv = investigation(iid)
    got = {s.id: s for s in sources(inv)}

    def facts(s):
        rows, repeated, new, first, last = s.cur.execute(
            f"SELECT count(*), count(*) FILTER (WHERE NOT {once[s.id][0]}), count(*) FILTER (WHERE {s.new()}), "
            f"min(ts) FILTER (WHERE flevel IN {KEY_LEVELS}), max(ts) FILTER (WHERE flevel IN {KEY_LEVELS}) "
            f"FROM tl WHERE node <> 'mft' AND {main.SANE}", once[s.id][1]).fetchone()
        return s.id, dict(rows=rows, repeated=repeated, new=new if s.before else None, first=main.jv(first), last=main.jv(last))
    once = {s.id: s.once() for s in got.values()}
    done, failed = _each(facts, list(got.values()))
    done = dict(done)
    hosts = []
    for hid, host, cases in twins.hosts(inv):
        hosts.append({"id": hid, "name": host, "cases": [
            {k: c[k] for k in ("id", "host", "source_format", "zip_name", "status", "stage", "message", "notes", "case_status", "summary")}
            | {"collected": (c["facts"] or {}).get("collected"), "timeline": done.get(c["id"])} for c in cases]})
    with store.db() as c:
        task_counts = casetasks.counts(c)
    return {**{k: inv[k] for k in ("id", "name", "status", "notes", "created")}, "record": {**casefile.public(inv), "related": casefile.related(iid), "tasks": task_counts.get(iid), **closing.card(iid)}, "alerts": casealerts.groups(iid), "iris": iris.links().get(iid),
            "hosts": hosts, "comparing": comparing(inv), "failed": failed}


@router.get("/{iid}/timeline/facets")
def facets(iid: str, off: str = ""):
    from . import main
    inv = investigation(iid)
    groups, subs, mft = {}, {}, 0

    def one(s):
        cond, params = s.once()
        q = f"FROM tl WHERE {cond} AND "
        return (s.cur.execute(f"SELECT grp, count(*) {q} node <> 'mft' GROUP BY 1", params).fetchall(),
                s.cur.execute(f"SELECT sub, count(*) {q} sub IS NOT NULL AND node <> 'mft' GROUP BY 1", params).fetchall(),
                s.cur.execute(f"SELECT count(*) {q} node = 'mft'", params).fetchone()[0])
    found, failed = _each(one, sources(inv, off))
    for g, s, m in found:
        for into, rows in ((groups, g), (subs, s)):
            for name, n in rows:
                into[name] = into.get(name, 0) + n
        mft += m

    def top(d):
        return sorted(d.items(), key=lambda x: (-x[1], x[0]))
    return {"available": True, "groups": [{"name": g, "count": n} for g, n in top(groups)],
            "subs": [{"name": s, "count": n, "hidden": s in main.TL_HIDE_SUBS} for s, n in top(subs)[:60]],
            "mft_rows": mft, "hide_subs": main.TL_HIDE_SUBS, "comparing": comparing(inv), "failed": failed}


def check_times(*times):
    from . import main
    for t in times:
        try:
            t and main.epoch_of(t)
        except ValueError:
            raise HTTPException(400, f"{t[:40]} is not a time: write it as 2026-12-08 10:00")


def wheres(iid, off, new, start, end, q, groups, subs_off, mft, only_findings, min_level, filters):
    """[(collection, WHERE, parameters)]. only_findings also shows the rows with a verdict, whatever their level."""
    from . import main
    check_times(start, end)
    out = []
    for s in sources(investigation(iid), off):
        if new and not s.before:
            continue
        where, params = main.tl_args(start, end, q, groups, subs_off, mft, 0, min_level, s.cur, filters, s.id)
        cond, p = s.once()
        conds, params = [where.removeprefix("WHERE ") or "TRUE", cond], params + p
        if only_findings:
            cond, p = main.finding_cond(s.id, min_level)
            seen, sp = main.pairs_cond(main.marked_pairs(main.case_marks(s.id, s.cur), verdict="*"))
            conds.append(f"({cond} OR {seen})")
            params += p + sp
        if new:
            conds.append(s.new())
        out.append((s, "WHERE " + " AND ".join(conds), params))
    return out


@router.get("/{iid}/timeline")
def timeline(iid: str, off: str = "", new: int = 0, start: str = "", end: str = "", q: str = "", groups: str = "",
             subs_off: str = "default", mft: int = 0, only_findings: int = 0, min_level: str = "low", offset: int = 0,
             limit: int = 200, order: str = "asc", filters: str = ""):
    from . import main
    if not 0 <= offset <= MAX_OFFSET:
        raise HTTPException(400, f"offset must be 0 to {MAX_OFFSET}: narrow the time range instead")
    limit, desc = max(1, min(limit, 500)), order == "desc"
    asked = wheres(iid, off, new, start, end, q, groups, subs_off, mft, only_findings, min_level, filters)
    by = {s.id: (n, s, where, params) for n, (s, where, params) in enumerate(asked)}

    def keys(s):
        n, _, where, params = by[s.id]
        total = s.cur.execute(f"SELECT count(*) FROM tl {where}", params).fetchone()[0]
        rows = s.cur.execute(f"SELECT epoch_us(ts), rowid FROM tl {where} ORDER BY ts {'DESC' if desc else 'ASC'}, node, row_id "
                             f"LIMIT {offset + limit}", params).fetchall()
        return total, [(-t if desc else t, n, i, r) for i, (t, r) in enumerate(rows)]
    found, failed = _each(keys, [s for s, _, _ in asked])
    page = list(heapq.merge(*(rows for _, rows in found)))[offset:offset + limit]

    def fill(s):
        n = by[s.id][0]
        mine = [r for _, k, _, r in page if k == n]
        if not mine:
            return []
        ids = ",".join(map(str, mine))
        rows = main.tl_rows(s.id, s.cur, f"WHERE rowid IN ({ids})", [])
        also = {}
        for mine_col, others in (("a", s.newer), ("b", s.older)):
            for other, file in others:
                for (r,) in s.cur.execute(f"SELECT {mine_col} FROM {s.files([file])} WHERE same AND {mine_col} IN ({ids})").fetchall():
                    also.setdefault(r, []).append(other.id)
        return [((n, r["rowid"]), {**r, "case": s.id, "host": s.host, "also": also.get(r["rowid"], [])}) for r in rows]
    filled, more = _each(fill, [s for s, _, _ in asked])
    rows = dict(x for part in filled for x in part)
    return {"total": sum(t for t, _ in found), "rows": [rows[(n, r)] for _, n, _, r in page if (n, r) in rows],
            "failed": sorted(set(failed + more))}


@router.get("/{iid}/timeline/hist")
def hist(iid: str, off: str = "", new: int = 0, start: str = "", end: str = "", q: str = "", groups: str = "",
         subs_off: str = "default", mft: int = 0, only_findings: int = 0, min_level: str = "low", bins: int = 120, filters: str = ""):
    from . import main
    asked = wheres(iid, off, new, start, end, q, groups, subs_off, mft, only_findings, min_level, filters)
    by = {s.id: (f"{where} AND {main.SANE}", params) for s, where, params in asked}
    srcs = [s for s, _, _ in asked]

    def hours(s):
        where, params = by[s.id]
        return s.cur.execute(f"SELECT epoch(min(ts)), epoch(max(ts)), count(*) FROM tl {where} GROUP BY date_trunc('hour', ts)", params).fetchall()
    spans = sorted(h for part in _each(hours, srcs)[0] for h in part)
    if not spans:
        return {"bins": [], "start": None, "width": 0}
    lo, hi, skip = spans[0][0], max(h[1] for h in spans), 0
    if start:
        lo = main.epoch_of(start)
    if end:
        hi = main.epoch_of(end)
    if not start and not end:  # as on the host's page: skip the sparse oldest 0.5 % so the busy period is readable
        for first, _, n in spans:
            lo, skip = first, skip + n
            if skip > 0.005 * sum(h[2] for h in spans):
                break
    bins = max(10, min(bins, 400))
    width = max(1.0, (hi - lo) / bins)
    begin = dt.datetime.fromtimestamp(lo, dt.timezone.utc).replace(tzinfo=None)

    def count(s):
        where, params = by[s.id]
        return s.cur.execute(f"SELECT least(CAST(floor((epoch(ts) - ?) / ?) AS INTEGER), {bins - 1}), count(*), "
                             f"count(*) FILTER (WHERE flevel IN {KEY_LEVELS}) FROM tl {where} AND ts >= ? GROUP BY 1",
                             [lo, width] + params + [begin]).fetchall()
    out = [[0, 0] for _ in range(bins)]
    for part in _each(count, srcs)[0]:
        for b, n, f in part:
            out[b][0] += n
            out[b][1] += f
    return {"start": lo, "width": width, "bins": out}


@router.get("/{iid}/connections")
def connections(iid: str, off: str = "", user: str = "", q: str = "", service: str = "", start: str = "", end: str = "",
                failed: int = 0, network: int = 0, machines: int = 0, inside: int = 0):
    """Jumps between computers, by time. users covers everyone, whatever user and q say."""
    from . import main
    check_times(start, end)
    srcs = [s for s in sources(investigation(iid), off) if main.has_table(s.cur, "conn_events")]
    found, broken = _each(lambda s: (s, jumps.groups(s, start, end, bool(failed)), jumps.names_of(s.case)), srcs)
    every, places = jumps.build(found)
    hidden = {"network": 0, "machines": 0}
    shown = []
    for j in every:
        if inside and not (places[j["from"]]["inside"] and places[j["to"]]["inside"]):
            continue
        if not network and not j["session"]:
            hidden["network"] += 1
        elif not machines and jumps.machine(j["user"]):
            hidden["machines"] += 1
        else:
            shown.append(j)
    services = {}
    for j in shown:
        for s in j["services"]:
            services[s] = services.get(s, 0) + 1
    if service:
        shown = [j for j in shown if service in j["services"]]
    people = jumps.users(shown)
    if user:
        shown = [j for j in shown if j["user"] == user.lower()]
    if q:
        def text(j):
            ends = [places[j[k]] for k in ("from", "to")]
            return " ".join([j["user"], *j["accounts"], *(p["label"] for p in ends), *(n for p in ends for n in p["names"])]).lower()
        shown = [j for j in shown if q.lower() in text(j)]
    jumps.number(shown)
    page = shown[:MAX_JUMPS]
    return {"total": len(shown), "jumps": page, "users": people[:500], "services": services, "hidden": hidden,
            "places": {k: places[k] for j in page for k in (j["from"], j["to"])},
            "collections": len(srcs), "failed": broken, "cut": [s.name for s, (_, _, cut), _ in found if cut]}
