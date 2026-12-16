"""Shared state: the app database (cases, stages) and per-case paths.

app.db is a small SQLite file shared by web and worker (rollback journal, no WAL,
because the data folder is a bind mount). Each case keeps its parsed data in its
own DuckDB file, written only by the worker and swapped in atomically when done.
"""
import json
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
import uuid
import zipfile
from contextlib import contextmanager
from pathlib import Path

# Everything Sungur writes (evidence, extracted files, databases, keys) is owner-only: evidence can hold
# private keys and credentials, and other accounts on the host have no business reading it. Every service
# imports this module, and the parsers it starts inherit the mask.
os.umask(0o077)

DATA = Path(os.environ.get("SUNGUR_DATA", "/data"))
CASES = DATA / "cases"
INVESTIGATIONS = DATA / "investigations"
INBOX = DATA / "inbox"
TMP = DATA / "tmp"
APP_DB = DATA / "app.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(
  id TEXT PRIMARY KEY, name TEXT, zip_name TEXT, created REAL, updated REAL,
  status TEXT, stage TEXT, message TEXT, host TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS investigations(
  id TEXT PRIMARY KEY, name TEXT, zip_name TEXT, created REAL, updated REAL,
  status TEXT DEFAULT 'open', notes TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS stages(
  case_id TEXT, stage TEXT, status TEXT, started REAL, ended REAL, message TEXT,
  PRIMARY KEY(case_id, stage));
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY, display_name TEXT DEFAULT '', pw_hash TEXT NOT NULL, role TEXT NOT NULL,
  disabled INTEGER DEFAULT 0, must_change INTEGER DEFAULT 1, created REAL, created_by TEXT, changed REAL);
"""

STAGES = ["intake", "extract", "plaso", "mft", "usn", "gaps", "velociraptor", "registry", "connections", "detect", "finalize"]


@contextmanager
def db():
    con = sqlite3.connect(APP_DB, timeout=30, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
        yield con
    finally:
        con.close()


# columns added after phase 2 (case management); added to older app.db files on start
CASE_COLUMNS = {"investigation": "TEXT", "host_dir": "TEXT", "zip_path": "TEXT", "notes": "TEXT DEFAULT ''",
                "case_status": "TEXT DEFAULT 'open'", "summary": "TEXT",
                "source_format": "TEXT DEFAULT 'velociraptor'"}
CASE_STATUSES = ("open", "in review", "closed")


def init():
    for d in (CASES, INVESTIGATIONS, INBOX, TMP):
        d.mkdir(parents=True, exist_ok=True)
    try:  # owner-only data folder: also shields files written before the umask above existed
        DATA.chmod(0o700)
    except OSError:
        pass  # not the owner (unusual bind-mount setups); the umask still covers new files
    with db() as c:
        c.executescript(SCHEMA)
        have = {r["name"] for r in c.execute("PRAGMA table_info(cases)")}
        for col, typ in CASE_COLUMNS.items():
            if col not in have:
                c.execute(f"ALTER TABLE cases ADD COLUMN {col} {typ}")
        # cases from before case management: one investigation each, ZIP stays in the case folder
        for r in c.execute("SELECT * FROM cases WHERE investigation IS NULL").fetchall():
            iid = uuid.uuid4().hex[:12]
            c.execute("INSERT INTO investigations(id,name,zip_name,created,updated,status,notes) "
                      "VALUES(?,?,?,?,?,'open','')", (iid, r["name"], r["zip_name"], r["created"], r["created"]))
            c.execute("UPDATE cases SET investigation=? WHERE id=?", (iid, r["id"]))


# ---------- investigations (one per uploaded ZIP; one case per host inside it) ----------

def inv_dir(iid: str) -> Path:
    if not iid or not iid.isalnum():
        raise ValueError("bad investigation id")
    return INVESTIGATIONS / iid


def new_investigation(name: str, zip_name: str) -> str:
    iid = uuid.uuid4().hex[:12]
    now = time.time()
    with db() as c:
        c.execute("INSERT INTO investigations(id,name,zip_name,created,updated,status,notes) VALUES(?,?,?,?,?,'open','')",
                  (iid, name, zip_name, now, now))
    return iid


def zip_hosts(path) -> list:
    """Host folders of a hunt export (<HOST>-<client_id>/collection_context.json), or [""] for one collection."""
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
    hosts = sorted({n.split("/")[0] for n in names if n.count("/") == 1 and n.endswith("/collection_context.json")})
    if hosts:
        return hosts
    if "collection_context.json" in names:
        return [""]
    raise ValueError("not a Velociraptor export: no collection_context.json found")


def host_label(host_dir: str) -> str:
    return host_dir.rsplit("-C.", 1)[0] if host_dir else ""


EVTX_MAGIC = b"ElfFile\x00"
SEVENZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
EVIDENCE_SUFFIXES = (".zip", ".evtx", ".7z", ".mans")


def sevenzip_bin() -> str:
    for name in ("7z", "7zz", "7za"):
        found = shutil.which(name)
        if found:
            return found
    raise ValueError("7-Zip is not installed in this image: rebuild it to read .7z files")


def is_7z(path) -> bool:
    with open(path, "rb") as f:
        return f.read(6) == SEVENZIP_MAGIC


NEEDS_PASSWORD = "password-protected archive: enter its password in the upload form"
WRONG_PASSWORD = "wrong password for the archive"


def run_7z(cmd: str, password, *args, timeout=None):
    """Run 7z with the password as -p<password> (empty = none). stdin is closed, so 7z never waits for a
    prompt. The password is only on this command line: never logged, never in case data."""
    return subprocess.run([sevenzip_bin(), cmd, "-p" + (password or ""), *args], capture_output=True,
                          text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=timeout)


def password_error(out: str, password):
    low = out.lower()
    if "wrong password" in low or "encrypted" in low or "password" in low:
        return ValueError(WRONG_PASSWORD if password else NEEDS_PASSWORD)
    return None


def sevenzip_list(path, password=None):
    """Files in a .7z as [(name, size)], and whether their data is encrypted."""
    p = run_7z("l", password, "-slt", "-ba", "--", str(path), timeout=300)
    if p.returncode:
        raise password_error(p.stdout + p.stderr, password) or \
            ValueError("cannot read .7z: " + (p.stderr.strip().splitlines() or ["unknown error"])[-1][:200])
    files, encrypted = [], False
    for block in p.stdout.split("\n\n"):
        f = dict(line.split(" = ", 1) for line in block.splitlines() if " = " in line)
        if not f.get("Path"):
            continue
        if "D" in f.get("Attributes", "").split(" ")[0] or f.get("Folder") == "+":
            continue
        encrypted |= f.get("Encrypted") == "+"
        files.append((f["Path"], int(f.get("Size") or 0)))
    return files, encrypted


def verify_password(path, password, member: str):
    """Test-decrypt one file (the first .evtx: in a solid 7z that is near the start of the stream)."""
    if not password:
        raise ValueError(NEEDS_PASSWORD)
    p = run_7z("t", password, "-bd", "-spd", "--", str(path), member, timeout=600)
    if p.returncode:
        raise password_error(p.stdout + p.stderr, password) or \
            ValueError("cannot read archive: " + (p.stderr.strip().splitlines() or ["unknown error"])[-1][:200])


def password_file(evidence_path) -> Path:
    return Path(evidence_path).parent / ".archive_password"


def save_password(evidence_path, password: str):
    """Kept next to the evidence (owner-only) so a full re-run can unpack again; removed with the investigation."""
    fd = os.open(password_file(evidence_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(password)


def load_password(evidence_path):
    try:
        return password_file(evidence_path).read_text() or None
    except OSError:
        return None


def evtx_members(zf) -> list:
    return [i for i in zf.infolist() if not i.is_dir() and i.filename.lower().endswith(".evtx")]


# KAPE (and its SANS_Triage target) writes <tdest>/<drive>/... with the drive letter as a folder (C, D)
# and shadow copies as VSS<n>; some setups have no drive folder. Wrapper folders (hostname via %m,
# timestamp via %d) may sit above it: each wrapper folder with its own drive tree is one host.
KAPE_DRIVE = re.compile(r"^(?:[a-z]|vss\d+)$", re.I)
KAPE_TOP = {"windows", "users", "programdata", "program files", "program files (x86)", "$mft", "$logfile",
            "$boot", "$extend", "$secure_$sds", "$recycle.bin", "$j", "inetpub", "perflogs"}
KAPE_LOG = re.compile(r"_(copylog|skiplog|consolelog)\.(csv|txt)$", re.I)


def kape_layout(names) -> dict:
    """{prefix: sorted drive folders ("" = no drive folder, treated as C)} for archive file paths that look
    like KAPE output. A tree with only event logs counts only if a KAPE copy log is there too."""
    found, logs, rich = {}, set(), set()
    for n in names:
        parts = [x for x in n.replace("\\", "/").split("/") if x]
        if len(parts) >= 1 and KAPE_LOG.search(parts[-1]):
            logs.add("/".join(parts[:-1]))
            continue
        for i in range(len(parts) - 1):
            if KAPE_DRIVE.match(parts[i]) and parts[i + 1].lower() in KAPE_TOP:
                prefix, drive, rest = "/".join(parts[:i]), parts[i], parts[i + 1:]
                break
        else:
            low = [x.lower() for x in parts]
            hit = next((i for i in range(len(low) - 1) if low[i] == "windows" and low[i + 1] == "system32"), None)
            if hit is None:
                continue
            prefix, drive, rest = "/".join(parts[:hit]), "", parts[hit:]
        found.setdefault(prefix, set()).add(drive)
        if [x.lower() for x in rest[:4]] != ["windows", "system32", "winevt", "logs"]:
            rich.add(prefix)
    return {k: sorted(v) for k, v in found.items() if k in rich or k in logs}


def archive_files(path, password=None):
    """([(name, size)] of files, encrypted, container) for a ZIP or .7z; None for anything else."""
    if is_7z(path):
        files, encrypted = sevenzip_list(path, password)
        return files, encrypted, "7z"
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
        return [(i.filename, i.file_size) for i in infos], any(i.flag_bits & 1 for i in infos), "zip"
    return None


def _inspect(path, password=None):
    path = Path(path)
    if not is_7z(path) and zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            if any(n == "collection_context.json" or n.endswith("/collection_context.json") for n in names):
                if any(i.flag_bits & 1 for i in zf.infolist()):
                    raise ValueError("password-protected Velociraptor ZIP is not supported yet: "
                                     "export the collection without a password")
                zip_hosts(path)  # same checks as before
                return "velociraptor", False, None
            if "manifest.json" in names:
                from .pipeline.mans_source import is_mans
                if is_mans(path):
                    return "mans", False, None
    listed = archive_files(path, password)
    if listed is None:
        with open(path, "rb") as f:
            if f.read(8) == EVTX_MAGIC:
                return "evtx", False, None
        raise ValueError("not a Velociraptor ZIP, a KAPE collection, a Trellix HX triage (.mans), an .evtx file, "
                         "or a ZIP or .7z of .evtx files")
    files, encrypted, container = listed
    label = "ZIP" if container == "zip" else ".7z"
    if any(Path(n).name == "collection_context.json" for n, _ in files):
        raise ValueError(f"Velociraptor collection inside a {label}: upload the original Velociraptor ZIP")
    layout = kape_layout(n for n, _ in files)
    evtx = [n for n, _ in files if n.lower().endswith(".evtx")]
    if layout:
        kind, probe = "kape", files[0][0]
    elif evtx:
        kind, probe = "evtx", evtx[0]
    else:
        raise ValueError(f"{label} is neither a Velociraptor export, a KAPE collection nor a set of .evtx files")
    if encrypted:
        verify_password(path, password, probe)
    return kind, encrypted, layout


def inspect_evidence(path, password=None):
    """(kind, encrypted). kind: 'velociraptor' (any ZIP with collection_context.json, checked first so these
    never change path), 'kape' (ZIP or .7z holding a KAPE target collection, SANS_Triage included) or 'evtx'
    (one .evtx file, or a ZIP or .7z holding .evtx files) or 'mans' (Trellix HX triage package). For an encrypted archive the password is checked
    here, so a wrong one fails at upload, not in the worker."""
    return _inspect(path, password)[:2]


def evidence_error(path, err) -> str:
    """A readable reason for an archive that will not open. A ZIP that starts like one but has no index at its
    end was cut off: copied or sent before the collector finished writing it, or truncated in transfer."""
    if not str(path).lower().endswith(".zip"):
        return str(err)
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            head = f.read(4)
            f.seek(max(0, size - 65558))
            tail = f.read()
    except OSError:
        return str(err)
    if head == b"PK\x03\x04" and b"PK\x05\x06" not in tail:
        return (f"This ZIP is incomplete ({size / 2**20:.1f} MiB): it has no index at its end, so it was cut off. "
                "It was most likely copied or sent before the collection finished, or the transfer stopped early. "
                "Get the finished file again and compare its SHA-256 with the source.")
    if head[:2] != b"PK":
        return "This file is not a ZIP archive, even though its name ends in .zip."
    if isinstance(err, zipfile.BadZipFile):
        return f"This ZIP is damaged and cannot be opened ({err})."
    return str(err)


def evidence_kind(path, password=None) -> str:
    return inspect_evidence(path, password)[0]


def cases_for_evidence(iid: str, path: Path, name: str, password=None) -> list:
    """Create and queue the cases for one upload; returns the case ids.
    Velociraptor: one case per host in the ZIP. KAPE: one case per wrapper folder holding a drive tree.
    EVTX: one case (host read from the events)."""
    kind, encrypted, layout = _inspect(path, password)
    if encrypted:
        save_password(path, password)
    out = []
    if kind == "evtx":
        cid = new_case(Path(name).stem, name, investigation=iid, host_dir="", zip_path=str(path),
                       source_format="evtx")
        queue_case(cid)
        return [cid]
    if kind == "mans":
        cid = new_case(Path(name).stem, name, investigation=iid, host_dir="", zip_path=str(path),
                       source_format="mans")
        queue_case(cid)
        return [cid]
    if kind == "kape":
        for prefix in sorted(layout):
            cid = new_case(Path(name).stem, name, investigation=iid, host_dir=prefix, zip_path=str(path),
                           source_format="kape")
            if prefix:
                update_case(cid, host=prefix.rsplit("/", 1)[-1])
            queue_case(cid)
            out.append(cid)
        return out
    for hd in zip_hosts(path):
        cid = new_case(Path(name).stem, name, investigation=iid, host_dir=hd, zip_path=str(path))
        if hd:
            update_case(cid, host=host_label(hd))
        queue_case(cid)
        out.append(cid)
    return out


def get_investigation(iid: str):
    with db() as c:
        row = c.execute("SELECT * FROM investigations WHERE id=?", (iid,)).fetchone()
    return dict(row) if row else None


def list_investigations():
    with db() as c:
        invs = [dict(r) for r in c.execute("SELECT * FROM investigations ORDER BY created DESC")]
        cases = [dict(r) for r in c.execute("SELECT * FROM cases ORDER BY host, created")]
    by = {}
    for k in cases:
        k["summary"] = json.loads(k["summary"]) if k.get("summary") else None
        by.setdefault(k["investigation"], []).append(k)
    for i in invs:
        i["cases"] = by.get(i["id"], [])
    return invs


def update_investigation(iid: str, **fields):
    fields["updated"] = time.time()
    cols = ",".join(f"{k}=?" for k in fields)
    with db() as c:
        c.execute(f"UPDATE investigations SET {cols} WHERE id=?", (*fields.values(), iid))


def delete_investigation(iid: str):
    with db() as c:
        c.execute("DELETE FROM investigations WHERE id=?", (iid,))
    shutil.rmtree(inv_dir(iid), ignore_errors=True)


def investigation_case_count(iid: str) -> int:
    with db() as c:
        return c.execute("SELECT count(*) FROM cases WHERE investigation=?", (iid,)).fetchone()[0]


def case_dir(cid: str) -> Path:
    if not cid or not cid.replace("-", "").isalnum():
        raise ValueError("bad case id")
    return CASES / cid


def new_case(name: str, zip_name: str, investigation=None, host_dir=None, zip_path=None,
             source_format="velociraptor") -> str:
    cid = uuid.uuid4().hex[:12]
    now = time.time()
    with db() as c:
        c.execute("INSERT INTO cases(id,name,zip_name,created,updated,status,stage,message,investigation,host_dir,"
                  "zip_path,notes,case_status,source_format) VALUES(?,?,?,?,?,'uploading','','',?,?,?,'','open',?)",
                  (cid, name, zip_name, now, now, investigation, host_dir, zip_path, source_format))
    return cid


def update_case(cid: str, **fields):
    fields["updated"] = time.time()
    cols = ",".join(f"{k}=?" for k in fields)
    with db() as c:
        c.execute(f"UPDATE cases SET {cols} WHERE id=?", (*fields.values(), cid))


def queue_case(cid: str, scope: str = "full"):
    """scope 'full' re-parses everything; 'detect' keeps parsed data and only re-runs detections."""
    marker = case_dir(cid) / "redetect"
    with db() as c:
        if scope == "detect":
            marker.touch()
            c.execute("DELETE FROM stages WHERE case_id=? AND stage IN ('registry','connections','detect','finalize')", (cid,))
        else:
            marker.unlink(missing_ok=True)
            c.execute("DELETE FROM stages WHERE case_id=?", (cid,))
    update_case(cid, status="queued", stage="", message="Waiting for worker", error=None)


def get_case(cid: str):
    with db() as c:
        row = c.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
        if not row:
            return None
        stages = c.execute("SELECT stage,status,started,ended,message FROM stages WHERE case_id=?",
                           (cid,)).fetchall()
    out = dict(row)
    out["summary"] = json.loads(out["summary"]) if out.get("summary") else None
    by = {s["stage"]: dict(s) for s in stages}
    out["stages"] = [by.get(s, {"stage": s, "status": "pending"}) for s in STAGES]
    return out


def list_cases():
    with db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM cases ORDER BY created DESC")]


def delete_case(cid: str):
    with db() as c:
        c.execute("DELETE FROM stages WHERE case_id=?", (cid,))
        c.execute("DELETE FROM cases WHERE id=?", (cid,))


def claim_next():
    with db() as c:
        row = c.execute("UPDATE cases SET status='running', updated=? WHERE id=("
                        "SELECT id FROM cases WHERE status='queued' ORDER BY created LIMIT 1) "
                        "RETURNING id", (time.time(),)).fetchone()
    return row["id"] if row else None


def requeue_stale():
    """A worker restart leaves 'running' cases behind: queue them again."""
    with db() as c:
        c.execute("UPDATE cases SET status='queued', message='Re-queued after worker restart' "
                  "WHERE status='running'")


def stage_set(cid: str, stage: str, status: str, message: str = ""):
    now = time.time()
    with db() as c:
        if status == "running":
            c.execute("INSERT OR REPLACE INTO stages VALUES(?,?,?,?,NULL,?)",
                      (cid, stage, status, now, message))
        else:
            c.execute("UPDATE stages SET status=?, ended=?, message=? WHERE case_id=? AND stage=?",
                      (status, now, message, cid, stage))


# ---------- per-case DuckDB (read side, used by the web app) ----------

_lock = threading.Lock()
_open: dict = {}


def case_db(cid: str):
    """Return a cursor on the case's finished DuckDB file, or None if not built yet."""
    import duckdb
    path = case_dir(cid) / "case.duckdb"
    if not path.exists():
        return None
    mtime = path.stat().st_mtime
    with _lock:
        hit = _open.get(cid)
        if hit and hit[0] != mtime:
            hit[1].close()
            hit = None
        if not hit:
            hit = (mtime, duckdb.connect(str(path), read_only=True))
            _open[cid] = hit
        return hit[1].cursor()


def close_case_db(cid: str):
    with _lock:
        hit = _open.pop(cid, None)
        if hit:
            hit[1].close()
