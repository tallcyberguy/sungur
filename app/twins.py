"""Rows that several collections of one host have in common, for the combined timeline.

A host collected twice shows almost everything twice. For each pair of its collections a small file lists the timeline
rows that are identical in both: columns a and b (row numbers of table tl in the older and the newer one) and same (the
finding level is equal too). The databases themselves are not changed.

There is no job list: a pair is open while its file is missing. The name holds the state of both databases, so a new
parse, or a collection that moves to another host, opens the pairs it needs. app.iocseen does the work.
"""
import logging
import time

from . import store
from .marked import utc

log = logging.getLogger("sungur.twins")
RETRY = 600  # seconds before a failed pair is tried again
_failed: dict = {}  # file: when


def hosts(inv):
    """[(host id, name, its collections, oldest first)]. Without a collection time a collection counts as the oldest."""
    groups = {}
    for c in inv["cases"]:
        groups.setdefault(c["host_id"] or c["id"], []).append(c)
    out = []
    for hid, cases in groups.items():
        cases.sort(key=lambda c: (utc((c["facts"] or {}).get("collected")) or "", c["created"]))
        out.append((hid, cases[-1]["host"] or cases[-1]["name"], cases))
    return out


def _stamp(cid):
    p = store.case_dir(cid) / "case.duckdb"
    return p.stat().st_mtime_ns if p.exists() else 0


def path(older, newer):
    return store.case_dir(newer) / f"twins-{older}-{_stamp(older)}-{_stamp(newer)}.parquet"


def pairs(inv):
    """[(older, newer, file)] of all collections that can be compared; the file is missing until they were."""
    out = []
    for _, _, cases in hosts(inv):
        ready = [c["id"] for c in cases if _stamp(c["id"])]
        out += [(a, b, path(a, b)) for i, a in enumerate(ready) for b in ready[i + 1:]]
    return out


def compare(older, newer, to):
    """The n-th copy of a row in one collection belongs to the n-th copy in the other."""
    import duckdb
    new, spill = to.with_suffix(".new"), to.with_suffix(".tmp")
    rows = """(SELECT rowid AS r, ts, node, coalesce(flevel, '') AS lv, md5(to_json([descs, sub, summary])::VARCHAR) AS h,
                      row_number() OVER (PARTITION BY ts, node, h ORDER BY rowid) AS n FROM {}.tl)"""
    con = duckdb.connect()
    try:
        con.execute("SET memory_limit = '2GB'")
        con.execute("SET threads = 4")
        con.execute(f"SET temp_directory = '{spill}'")
        for name, cid in (("older", older), ("newer", newer)):
            con.execute(f"ATTACH '{store.case_dir(cid) / 'case.duckdb'}' AS {name} (READ_ONLY)")
        con.execute(f"COPY (SELECT x.r AS a, y.r AS b, x.lv = y.lv AS same FROM {rows.format('older')} x "
                    f"JOIN {rows.format('newer')} y USING (ts, node, h, n)) TO '{new}' (FORMAT parquet)")
        for old in to.parent.glob(f"twins-{older}-*.parquet"):
            old.unlink()
        new.replace(to)
    finally:
        con.close()
        new.unlink(missing_ok=True)


def work_once():
    """Compare one pair. False when there is nothing to do."""
    for inv in store.list_investigations():
        busy = {c["id"] for c in inv["cases"] if c["status"] in ("queued", "running")}
        for older, newer, to in pairs(inv):
            if {older, newer} & busy or to.exists() or time.time() - _failed.get(to, 0) < RETRY:
                continue
            t = time.time()
            try:
                compare(older, newer, to)
            except Exception as e:  # noqa: BLE001  the other pairs go on; until then the rows are shown twice
                log.warning("collections %s and %s could not be compared: %s", older, newer, str(e)[:300])
                _failed[to] = time.time()
                continue
            log.info("collections %s and %s compared in %.1f s", older, newer, time.time() - t)
            return True
    return False
