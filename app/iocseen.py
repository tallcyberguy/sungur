"""Where the IOCs of an investigation appear: every table of every collection is searched for them.

Runs next to the parser (started by worker.py) at low priority. There is no job list: what has to be searched follows
from the IOC lists and from what was searched before, so new IOCs, new collections and new parses are all covered.
One pass over a collection takes all its open IOCs together. The same process compares the collections of a host (twins.py).

A value counts only as a whole, as in ioc.mentions(): evil.com is not in notevil.com.
"""
import logging
import os
import re
import secrets
import time

from . import access, ioc, store, twins

log = logging.getLogger("sungur.iocseen")
PAUSE, RETRY = 3, 600      # seconds between looks for work; before a failed collection is tried again
CHUNK, CHUNK_CHARS = 200, 10_000   # values in one regular expression


# ---------------- the lists ----------------

_lists: dict = {}  # investigation id: (state, entries, open); reading every marked row each time would be slow


def _state(inv, saved, searched):
    """Changes whenever the investigation's list can change: its hosts, evidence, marks, stored IOCs or search results."""
    from . import main

    def marks(cid):
        p = store.case_dir(cid) / "analyst.json"
        return p.stat().st_mtime_ns if p.exists() else 0
    return saved, [(c["id"], c["status"], c["host"], c["name"], c["host_id"], main.db_stamp(c["id"]), marks(c["id"]), searched.get(c["id"]))
                   for c in inv["cases"]]


def lists(save=True):
    """([(investigation, state, entries, collections still to search)], [names of unreadable ones]), newest first."""
    import duckdb
    from . import marked
    global _lists
    with store.db() as c:
        saved = {r["investigation"]: tuple(r) for r in c.execute("SELECT investigation, count(*), max(id), max(updated) FROM iocs GROUP BY investigation")}
        searched = {r["case_id"]: tuple(r) for r in c.execute("SELECT case_id, count(*), max(at) FROM ioc_searched GROUP BY case_id")}
        no = access.hidden(c)
    out, failed, keep = [], [], {}
    with access.system():  # the memory below is for all users: what this one may see is chosen at the end
        everything = store.list_investigations()
    for inv in everything:
        state, hit = _state(inv, saved.get(inv["id"]), searched), _lists.get(inv["id"])
        if not hit or hit[0] != state:
            try:
                built = marked.investigation(inv["id"], inv, save)
            except duckdb.Error:  # one unreadable case must not hide the others
                if inv["id"] not in no:
                    failed.append(inv["name"])
                continue
            hit = (state, built["iocs"], built["searching"])
        keep[inv["id"]] = hit
        if inv["id"] not in no:
            out.append((inv, *hit))
    _lists = keep
    return out, failed


# ---------------- the search ----------------

def _q(name): return '"' + name.replace('"', '""') + '"'


def _columns(cur, table):
    """SQL for each column that holds text. Lists and structures are read as JSON."""
    out = []
    for name, kind, *_ in cur.execute(f"DESCRIBE {_q(table)}").fetchall():
        if kind == "VARCHAR":
            out.append(_q(name))
        elif "VARCHAR" in kind or kind == "JSON":
            out.append(f"CAST(to_json({_q(name)}) AS VARCHAR)")
    return out


def _raw(columns): return f"lower(concat_ws(chr(10), {', '.join(columns)}))"


def _plain(columns):
    """The same text with stored JSON unescaped, so that a value next to a line break is found as a whole."""
    return _raw([f"CASE WHEN {c}[1] IN ('{{', '[') THEN replace(regexp_replace(replace(replace({c}, '\\\\', chr(1)), '\\/', '/'), "
                 f"'\\\\(?:[nrtbf]|u00[01][0-9a-fA-F])', ' ', 'g'), chr(1), '\\') ELSE {c} END" for c in columns])


def _any(spellings):
    """Finds the rows worth a closer look: the value as it is, or as JSON writes it."""
    forms = {f for s in spellings for f in (s, s.replace("\\", "\\\\"), s.replace("/", "\\/"))}
    return "|".join(re.escape(f) for f in sorted(forms, key=len, reverse=True))


def _whole(spellings):
    """ioc.mentions() for DuckDB, which has no look-behind."""
    return r"(?:^|[^\pL\pN_.-])(?:" + "|".join(map(re.escape, spellings)) + r")(?:$|[^\pL\pN_.-]|\.(?:$|[^\pL\pN_]))"


def where(cur, table, value, part=False):
    """(condition, parameters) for the rows of a table that contain this value. part: also inside a longer word."""
    columns, names = _columns(cur, table), ioc.spellings(value)
    if not columns:
        return "false", []
    if part:  # as it is, or as JSON writes it
        forms = sorted({f for s in names for f in (s, s.replace("\\", "\\\\"))})
        like = ["%" + re.sub(r"([!%_])", r"!\1", f) + "%" for f in forms]
        return "(" + " OR ".join(f"{c} ILIKE ? ESCAPE '!'" for c in columns for _ in like) + ")", like * len(columns)
    return f"regexp_matches({_raw(columns)}, ?) AND regexp_matches({_plain(columns)}, ?)", [_any(names), _whole(names)]


def _chunks(values):
    part, size = {}, 0
    for k, v in values.items():
        if part and (len(part) == CHUNK or size + len(v) > CHUNK_CHARS):
            yield part
            part, size = {}, 0
        part[k], size = v, size + len(v)
    if part:
        yield part


def search(cid, values):
    """Search one collection for {key: value}: [(key, node, label, rows, first row, first time, last time)]."""
    cur = store.case_db(cid)
    cur.execute("SET memory_limit = '2GB'")
    cur.execute(f"SET threads = {min(4, os.cpu_count() or 1)}")
    # A view shows rows of a table that is searched anyway (event logs by channel)
    tables = cur.execute('SELECT n.id, n.label, n."table" FROM nodes n JOIN information_schema.tables t ON t.table_name = n."table" '
                         "WHERE n.count > 0 AND t.table_type = 'BASE TABLE' ORDER BY n.count").fetchall()
    labels, keys = {n: label for n, label, _ in tables}, list(values)
    cur.execute("CREATE OR REPLACE TEMP TABLE ioc_hit(k INTEGER, node VARCHAR, row_id BIGINT)")
    for part in _chunks(values):
        names = {keys.index(k): ioc.spellings(v) for k, v in part.items()}
        cur.execute("CREATE OR REPLACE TEMP TABLE ioc_value(k INTEGER, v VARCHAR)")
        cur.executemany("INSERT INTO ioc_value VALUES (?, ?)", [(k, s) for k, ss in names.items() for s in ss])
        anything = _any([s for ss in names.values() for s in ss])
        for node, _, table in tables:
            columns = _columns(cur, table)
            if not columns:
                continue
            cur.execute(f"CREATE OR REPLACE TEMP TABLE ioc_row AS SELECT row_id, {_plain(columns)} AS s FROM {_q(table)} "
                        f"WHERE regexp_matches({_raw(columns)}, $1)", [anything])
            for (k,) in cur.execute("SELECT DISTINCT k FROM ioc_value, ioc_row WHERE contains(s, v)").fetchall():
                cur.execute("INSERT INTO ioc_hit SELECT ?, ?, row_id FROM ioc_row WHERE regexp_matches(s, ?)", [k, node, _whole(names[k])])
    times = "SELECT NULL::INTEGER AS k, NULL::VARCHAR AS node, NULL::TIMESTAMP AS a, NULL::TIMESTAMP AS b LIMIT 0"
    if cur.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = 'tl'").fetchone()[0]:
        times = ("SELECT k, node, min(ts) AS a, max(ts) AS b FROM ioc_hit JOIN tl USING (node, row_id) "
                 "WHERE descs IS DISTINCT FROM 'Link Time' GROUP BY ALL")  # when a program was built, not used
    found = cur.execute(f"SELECT h.k, h.node, h.n, h.r, t.a, t.b FROM (SELECT k, node, count(*) AS n, min(row_id) AS r FROM ioc_hit GROUP BY ALL) h "
                        f"LEFT JOIN ({times}) t ON t.k = h.k AND t.node = h.node ORDER BY h.k, h.n DESC").fetchall()
    return [(keys[k], node, labels[node], n, r, a and str(a)[:19], b and str(b)[:19]) for k, node, n, r, a, b in found]


_done: dict = {}    # investigation id: state in which nothing was left to search
_failed: dict = {}  # (collection, its state): when


def work_once():
    """Search one collection for what is missing. False when there is nothing to do."""
    from . import main
    for inv, state, entries, searching in lists(save=False)[0]:
        if not searching or _done.get(inv["id"]) == state:
            continue
        for c in inv["cases"]:
            stamp, cid = main.db_stamp(c["id"]), c["id"]
            if c["status"] in ("queued", "running") or not stamp or time.time() - _failed.get((cid, stamp), 0) < RETRY:
                continue
            have = ioc.searched([cid]).get(cid, {})
            values = {e["key"]: e["value"] for e in entries if e["verdict"] != "benign" and have.get(e["key"]) != stamp}
            if not values:
                continue
            t = time.time()
            try:
                hits = search(cid, values)
            except Exception as e:  # noqa: BLE001  the other collections go on
                log.warning("case %s: IOC search failed: %s", cid, str(e)[:300])
                _failed[(cid, stamp)] = time.time()
                continue
            finally:
                store.close_case_db(cid)  # gives the memory back
            _failed.pop((cid, stamp), None)
            if main.db_stamp(cid) == stamp:
                ioc.save_seen(cid, stamp, list(values), hits)
            log.info("case %s: %d IOCs searched in %.1f s, %d found", cid, len(values), time.time() - t, len({h[0] for h in hits}))
            return True
        if not any(cid in {c["id"] for c in inv["cases"]} for cid, _ in _failed):
            _done[inv["id"]] = state
    return False


def main_loop():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s iocs %(levelname)s %(message)s")
    os.nice(10)  # parsing and the pages come first
    # app.main does not load with the default password. Nobody can sign in here, so this process gets a random one.
    os.environ["SUNGUR_ADMIN_PASSWORD"] = secrets.token_hex(16)
    store.init()
    ioc.init()
    while True:
        try:
            busy = twins.work_once() or work_once()
        except Exception as e:  # noqa: BLE001  what is missing is found again on the next look
            log.exception("IOC search or comparing collections: %s", e)
            busy = False
            time.sleep(30)
        if not busy:
            time.sleep(PAUSE)


if __name__ == "__main__":
    main_loop()
