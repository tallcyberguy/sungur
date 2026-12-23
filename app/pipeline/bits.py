"""BITS transfer jobs from qmgr.db (Windows 10 1709 / Server 2019 and later).

Why own code: Plaso has no parser for qmgr.db, and libesedb cannot read the 8-byte long value keys that newer Windows
versions use, which is where BITS keeps the jobs. pyesedb still reads the table rows; the long values and the
leftovers are read here from the database pages.

Table `g_bits_jobs`: one row per job.
  status       in queue (a live row) / leftover (a finished or cancelled job whose data is still in the file)
  created_by   program that created the job
A job in the file can be older than what the service held in memory: Windows does not write every change at once.
"""
import re
import struct
from datetime import datetime, timedelta

JOB_ID = bytes.fromhex("a15609e143afc94292e66f9856eba7f6")
FILE_ID = bytes.fromhex("e4cf9e5146d99743b73e268513051ab2")
LIST_ID = bytes.fromhex("36da56776f515a43acac44a248fff34d")
TYPES = {0: "download", 1: "upload", 2: "upload with reply"}
PRIORITIES = {0: "foreground", 1: "high", 2: "normal", 3: "low"}
STATES = {0: "queued", 1: "connecting", 2: "transferring", 3: "suspended", 4: "error", 5: "transient error",
          6: "transferred", 7: "acknowledged", 8: "cancelled"}
COLUMNS = {"row_id": "BIGINT", "Creation Time": "TIMESTAMP", "Modification Time": "TIMESTAMP",
           "Completion Time": "TIMESTAMP", "status": "VARCHAR", "name": "VARCHAR", "state": "VARCHAR",
           "type": "VARCHAR", "urls": "VARCHAR", "local_files": "VARCHAR", "notify_program": "VARCHAR",
           "notify_arguments": "VARCHAR", "created_by": "VARCHAR", "owner_sid": "VARCHAR", "description": "VARCHAR",
           "priority": "VARCHAR", "bytes": "BIGINT", "temp_files": "VARCHAR", "job_id": "VARCHAR", "source": "VARCHAR"}
SHOWN = ["Creation Time", "status", "name", "state", "urls", "local_files", "notify_program", "notify_arguments",
         "created_by", "owner_sid"]
PATH_RE = re.compile(r"^([A-Za-z]:\\|\\\\)")


def ft(v):
    if not v:
        return ""
    try:
        return (datetime(1601, 1, 1) + timedelta(microseconds=v // 10)).isoformat(sep=" ", timespec="microseconds")
    except (OverflowError, ValueError):
        return ""


def guid(b):
    a, c, d = struct.unpack_from("<IHH", b)
    return f"{{{a:08X}-{c:04X}-{d:04X}-{b[8:10].hex().upper()}-{b[10:16].hex().upper()}}}"


def text(b, o):
    """Length-prefixed UTF-16 string (length in characters, with the ending NUL). Returns (string, next offset)."""
    n = struct.unpack_from("<I", b, o)[0]
    end = o + 4 + 2 * n
    if n > 0x10000 or end > len(b):
        raise ValueError("string length")
    s = b[o + 4:end].decode("utf-16-le")
    if n and not s.endswith("\0"):
        raise ValueError("string end")
    return s.rstrip("\0"), end


def parse_job(b):
    """One serialized job. Raises ValueError / struct.error when the data is not a complete job."""
    if b[:16] != JOB_ID:
        raise ValueError("not a job")
    typ, prio, state = struct.unpack_from("<III", b, 16)
    if typ not in TYPES or prio not in PRIORITIES or state not in STATES:
        raise ValueError("job header")
    job = {"type": TYPES[typ], "priority": PRIORITIES[prio], "state": STATES[state], "id": bytes(b[32:48])}
    o = 48
    for key in ("name", "description", "notify_program", "notify_arguments", "owner_sid"):
        job[key], o = text(b, o)
    if not job["owner_sid"].startswith("S-1-"):
        raise ValueError("owner")
    o = b.find(LIST_ID, o)
    if o < 0:
        raise ValueError("no file list")
    n = struct.unpack_from("<I", b, o + 16)[0]
    end = o + 20 + 16 * n
    if b[end:end + 16] != LIST_ID:
        raise ValueError("file list")
    job["files"] = [bytes(b[i:i + 16]) for i in range(o + 20, end, 16)]
    # error count, unknown, retry delay, no-progress timeout, then the times
    job["created"], job["modified"], _, job["completed"] = struct.unpack_from("<4Q", b, end + 32)
    job["created_by"] = ""
    tail = b[end + 64:end + 700]
    for i in range(0, len(tail) - 10):
        if tail[i + 3:i + 4] == b"\0" and PATH_RE.match(tail[i + 4:i + 10].decode("utf-16-le", "replace")):
            try:
                job["created_by"] = text(tail, i)[0]
                break
            except (ValueError, struct.error):
                continue
    return job


def parse_file(b):
    if b[:16] != FILE_ID:
        raise ValueError("not a file")
    dest, o = text(b, 16)
    url, o = text(b, o)
    temp, o = text(b, o)
    done, total = struct.unpack_from("<QQ", b, o)
    if not url or not dest:
        raise ValueError("file")
    return {"dest": dest, "url": url, "temp": temp, "done": done, "total": None if total == 2 ** 64 - 1 else total}


def long_values(data, tree, lid_size):
    """{long value id: bytes} of one long value tree. ESE keeps the pieces in its leaf pages as (id, offset) -> data."""
    size = struct.unpack_from("<I", data, 236)[0] or 4096
    large = size > 8192
    head = 80 if large else 40
    pieces = {}
    for base in range(2 * size, len(data) - size + 1, size):
        page = data[base:base + size]
        if struct.unpack_from("<I", page, 24)[0] != tree:
            continue
        tags = struct.unpack_from("<H", page, 34)[0] & 0xFFF
        flags = struct.unpack_from("<I", page, 36)[0]
        if not flags & 2 or flags & 0x8:   # leaf pages only, no empty pages
            continue
        common = b""
        for t in range(tags):
            n, off = struct.unpack_from("<HH", page, size - 4 * (t + 1))
            f = off >> 13
            v = page[head + (off & (0x7FFF if large else 0x1FFF)):][:n & (0x7FFF if large else 0x1FFF)]
            if t == 0:
                common = v
                continue
            if len(v) < 4:
                continue
            first = struct.unpack_from("<H", v)[0]
            if large:
                f = first >> 13
            if f & 2:   # deleted
                continue
            o, key = 2, b""
            klen = first & 0x1FFF
            if f & 4:   # key shares its start with the page key
                key = common[:klen]
                klen = struct.unpack_from("<H", v, 2)[0] & 0x1FFF
                o = 4
            key += v[o:o + klen]
            if len(key) == lid_size + 4:
                pieces.setdefault(key[:lid_size], {})[int.from_bytes(key[lid_size:], "big")] = v[o + klen:]
    return {int.from_bytes(k, "big"): b"".join(p[i] for i in sorted(p)) for k, p in pieces.items()}


def live_rows(path, data):
    """(jobs, files) in the queue: {id: blob}."""
    import pyesedb

    db = pyesedb.file()
    db.open(str(path))
    try:
        cat = db.get_table_by_name("MSysObjects")
        cols = {c.name: i for i, c in enumerate(cat.columns)}
        ids, trees = {}, {}
        for r in cat.records:
            table, kind, oid = (r.get_value_data_as_integer(cols[c]) for c in ("ObjidTable", "Type", "Id"))
            if kind == 1:
                name = r.get_value_data(cols["Name"]) or b""
                ids[name.rstrip(b"\0").decode("latin1")] = table
            elif kind == 4:
                trees[table] = oid
        out = []
        for name in ("Jobs", "Files"):
            table = db.get_table_by_name(name)
            if table is None:
                raise ValueError(f"no {name} table")
            rows, missing, lvs = {}, 0, None
            for r in table.records:
                rid, blob = r.get_value_data(0), r.get_value_data(1)
                if r.is_long_value(1) and blob:
                    if lvs is None:
                        lvs = long_values(data, trees.get(ids.get(name)), len(blob))
                    blob = lvs.get(int.from_bytes(blob, "little"))
                if rid is None or blob is None:
                    missing += 1
                    continue
                rows[bytes(rid)] = bytes(blob)
            out.append((rows, missing))
        return out
    finally:
        db.close()


def carve(data):
    """Jobs and files anywhere in the database, also in pages Windows has freed. Returns (jobs, {file id: file})."""
    jobs, files, o = {}, {}, data.find(JOB_ID)
    while o >= 0:
        try:
            j = parse_job(data[o:o + 0x20000])
            if j["id"] not in jobs or j["modified"] > jobs[j["id"]]["modified"]:
                jobs[j["id"]] = j
        except (ValueError, struct.error):
            pass
        o = data.find(JOB_ID, o + 16)
    wanted = {f for j in jobs.values() for f in j["files"]}
    o = data.find(FILE_ID)
    while o >= 0:
        try:
            f = parse_file(data[o:o + 0x40000])
            before = data[max(0, o - 48):o]   # the row's own id sits right before its data
            for w in wanted:
                if w in before:
                    files[w] = f
        except (ValueError, struct.error):
            pass
        o = data.find(FILE_ID, o + 16)
    return jobs, files


def read(path):
    """(rows, problems) of one qmgr.db."""
    data = path.read_bytes()
    problems = []
    if struct.unpack_from("<I", data, 52)[0] != 3:
        problems.append("the BITS service had it open, so the newest jobs may be missing")
    live, files = {}, {}
    try:
        (jrows, m1), (frows, m2) = live_rows(path, data)
        bad = m1 + m2
        for k, v in frows.items():
            try:
                files[k] = parse_file(v)
            except (ValueError, struct.error):
                bad += 1
        for k, v in jrows.items():
            try:
                live[k] = parse_job(v)
            except (ValueError, struct.error):
                bad += 1
        if bad:
            problems.append(f"{bad} rows could not be read")
    except Exception as e:
        problems.append(f"tables not readable ({str(e)[:120]}), only recovered data is shown")
    old, old_files = carve(data)
    out = []
    for status, jobs in (("in queue", live), ("leftover", {k: v for k, v in old.items() if k not in live})):
        for j in jobs.values():
            fs = [files.get(f) or old_files.get(f) for f in j["files"]]
            fs = [f for f in fs if f]
            out.append([ft(j["created"]), ft(j["modified"]), ft(j["completed"]), status, j["name"], j["state"],
                        j["type"], "\n".join(f["url"] for f in fs), "\n".join(f["dest"] for f in fs),
                        j["notify_program"], j["notify_arguments"], j["created_by"], j["owner_sid"], j["description"],
                        j["priority"], sum(f["done"] for f in fs), "\n".join(f["temp"] for f in fs), guid(j["id"])])
    return out, problems
