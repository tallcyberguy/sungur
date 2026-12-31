"""Shared state: the app database (cases, stages) and per-case paths.

app.db is a small SQLite file shared by web and worker (rollback journal, no WAL,
because the data folder is a bind mount). Each case keeps its parsed data in its
own DuckDB file, written only by the worker and swapped in atomically when done.
"""
import atexit
import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
import uuid
import weakref
import zipfile
from contextlib import contextmanager
from pathlib import Path

from . import access

# Everything Sungur writes (evidence, extracted files, databases, keys) is owner-only: evidence can hold
# private keys and credentials, and other accounts on the host have no business reading it. Every service
# imports this module, and the parsers it starts inherit the mask.
os.umask(0o077)

log = logging.getLogger("sungur.store")

DATA = Path(os.environ.get("SUNGUR_DATA", "/data"))
CASES = DATA / "cases"
INVESTIGATIONS = DATA / "investigations"
INBOX = DATA / "inbox"
EVIDENCE = DATA / "evidence"   # one folder per added file: <id>/<name> (before 2026-12: investigations/<id>/original/)
TMP = DATA / "tmp"
STAGE = TMP / "stage"          # uploaded, not yet added to an investigation
APP_DB = DATA / "app.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(
  id TEXT PRIMARY KEY, name TEXT, zip_name TEXT, created REAL, updated REAL,
  status TEXT, stage TEXT, message TEXT, host TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS investigations(
  id TEXT PRIMARY KEY, name TEXT, zip_name TEXT, created REAL, updated REAL,
  status TEXT DEFAULT 'open', notes TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS restricted_gone(id TEXT PRIMARY KEY, owner TEXT, people TEXT);
CREATE TABLE IF NOT EXISTS stages(
  case_id TEXT, stage TEXT, status TEXT, started REAL, ended REAL, message TEXT,
  PRIMARY KEY(case_id, stage));
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY, display_name TEXT DEFAULT '', pw_hash TEXT NOT NULL, role TEXT NOT NULL,
  disabled INTEGER DEFAULT 0, must_change INTEGER DEFAULT 1, created REAL, created_by TEXT, changed REAL);
"""

STAGES = ["intake", "extract", "hives", "plaso", "mft", "usn", "logfile", "gaps", "velociraptor", "registry", "connections", "detect", "finalize"]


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
                "source_format": "TEXT DEFAULT 'velociraptor'",
                # several collections in one investigation: which file a case came from, and which host it is
                "evidence_sha256": "TEXT", "evidence_size": "INTEGER", "uploaded_by": "TEXT",
                "facts": "TEXT", "host_id": "TEXT", "host_manual": "INTEGER DEFAULT 0",
                # disk images only: parse the whole file system (1) instead of the triage artifact set (0)
                "disk_full": "INTEGER DEFAULT 0"}
CASE_STATUSES = ("open", "in review", "closed")
# the case record of an investigation (casefile.py)
INVESTIGATION_COLUMNS = {"number": "TEXT", "customer": "TEXT", "itsm": "TEXT DEFAULT ''", "severity": "TEXT DEFAULT ''",
                         "classification": "TEXT DEFAULT ''", "owner": "TEXT DEFAULT ''", "reviewer": "TEXT DEFAULT ''",
                         "phase": "TEXT DEFAULT ''", "outcome": "TEXT DEFAULT ''", "approver": "TEXT DEFAULT ''",
                         "closed": "REAL", "closed_by": "TEXT", "created_by": "TEXT",
                         # only the owner and these people (JSON list of user names) see the case: access.py
                         "restricted": "INTEGER DEFAULT 0", "people": "TEXT DEFAULT '[]'"}


def init():
    for d in (CASES, INVESTIGATIONS, INBOX, EVIDENCE, TMP, STAGE):
        d.mkdir(parents=True, exist_ok=True)
    try:  # owner-only data folder: also shields files written before the umask above existed
        DATA.chmod(0o700)
    except OSError:
        pass  # not the owner (unusual bind-mount setups); the umask still covers new files
    with db() as c:
        c.executescript(SCHEMA)
        c.execute("BEGIN IMMEDIATE")  # web and worker start at the same time
        for table, columns in (("cases", CASE_COLUMNS), ("investigations", INVESTIGATION_COLUMNS)):
            have = {r["name"] for r in c.execute(f"PRAGMA table_info({table})")}
            for col, typ in columns.items():
                if col not in have:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS investigation_number ON investigations(number)")
        c.execute("COMMIT")
        # cases from before case management: one investigation each, ZIP stays in the case folder
        for r in c.execute("SELECT * FROM cases WHERE investigation IS NULL").fetchall():
            iid = uuid.uuid4().hex[:12]
            c.execute("INSERT INTO investigations(id,name,zip_name,created,updated,status,notes) "
                      "VALUES(?,?,?,?,?,'open','')", (iid, r["name"], r["zip_name"], r["created"], r["created"]))
            c.execute("UPDATE cases SET investigation=? WHERE id=?", (iid, r["id"]))


# ---------- investigations (any number of evidence files; one case per host in each file) ----------

def inv_dir(iid: str) -> Path:
    if not iid or not iid.isalnum():
        raise ValueError("bad investigation id")
    return INVESTIGATIONS / iid


def new_investigation(name: str, zip_name: str, user=None) -> str:
    iid = uuid.uuid4().hex[:12]
    now = time.time()
    with db() as c:
        c.execute("INSERT INTO investigations(id,name,zip_name,created,updated,status,notes,created_by) VALUES(?,?,?,?,?,'open','',?)",
                  (iid, name, zip_name, now, now, user))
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
EVIDENCE_SUFFIXES = (".zip", ".evtx", ".7z", ".mans", ".mem", ".raw", ".lime", ".vmem", ".dmp",
                     ".e01", ".ex01", ".dd", ".img", ".vmdk", ".vhd", ".vhdx", ".qcow2", ".001")


def sevenzip_bin() -> str:
    for name in ("7z", "7zz", "7za"):
        found = shutil.which(name)
        if found:
            return found
    raise ValueError("7-Zip is not installed in this image: rebuild it to read .7z files")


def is_7z(path) -> bool:
    with open(path, "rb") as f:
        return f.read(6) == SEVENZIP_MAGIC


NEEDS_PASSWORD = "password-protected archive: enter its password"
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
        from .pipeline.disk_source import is_disk      # before memory: a .raw/.img may be either
        if is_disk(path):
            return "disk", False, None
        from .pipeline.memory_source import is_memory
        if is_memory(path):
            return "memory", False, None
        raise ValueError("not a Velociraptor ZIP, a KAPE collection, a Trellix HX triage (.mans), an .evtx file, "
                         "a disk image (.e01/raw/.vmdk/.vhdx/.qcow2), a memory image (.mem/.raw/.lime/.vmem/.dmp), "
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


def cases_for_evidence(iid: str, path: Path, kind: str, layout, disk_full: bool = False, **evidence) -> list:
    """Create and queue the cases for one evidence file; returns the case ids.
    Velociraptor: one case per host in the ZIP. KAPE: one case per wrapper folder holding a drive tree.
    EVTX: one case (the worker adds one per further computer, see evtx_source.py). HX triage: one case.
    evidence: sha256, size and uploader, kept on every case."""
    if kind == "kape":
        hosts = [(prefix, prefix.rsplit("/", 1)[-1]) for prefix in sorted(layout)]
    elif kind == "velociraptor":
        hosts = [(hd, host_label(hd)) for hd in zip_hosts(path)]
    else:
        hosts = [("", "")]
    out = []
    for host_dir, label in hosts:
        cid = new_case(path.stem, path.name, investigation=iid, host_dir=host_dir, zip_path=str(path),
                       source_format=kind)
        extra = {"disk_full": 1} if (kind == "disk" and disk_full) else {}
        update_case(cid, **evidence, **extra, **({"host": label} if label else {}))
        queue_case(cid)
        out.append(cid)
    return out


# ---------- evidence files ----------
# Upload and "add" are two steps: a file that needs a password, or that is already in another investigation,
# waits in tmp/stage for the analyst's answer instead of being sent again.

STAGE_HOURS = 24
DISK_FACTOR = 6           # case data grows to about this many times the evidence (measured on six cases)
DISK_RESERVE = 2 << 30    # an upload must leave this much free


class DuplicateEvidence(ValueError):
    def __init__(self, cases):
        self.cases = cases
        where = ", ".join(sorted({f"{c['investigation_name'] or 'another investigation'}" for c in cases}))
        super().__init__(f"This file is already in: {where}")


def safe_filename(name: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(name).name)
    if not safe.lower().endswith(EVIDENCE_SUFFIXES):
        raise ValueError("only .zip, .7z, .evtx or .mans files")
    return safe


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(8 << 20):
            h.update(chunk)
    return h.hexdigest()


def new_stage() -> str:
    """Folder for one upload. Uploads nobody finished within a day are removed here."""
    for d in STAGE.iterdir():
        if d.is_dir() and time.time() - d.stat().st_mtime > STAGE_HOURS * 3600:
            shutil.rmtree(d, ignore_errors=True)
    sid = uuid.uuid4().hex
    (STAGE / sid).mkdir()
    return sid


def staged_file(sid: str):
    """The uploaded file of a stage, or None."""
    if not sid or not sid.isalnum() or not (STAGE / sid).is_dir():
        return None
    return next((p for p in (STAGE / sid).iterdir() if p.is_file()), None)


def drop_stage(sid: str):
    if sid and sid.isalnum():
        shutil.rmtree(STAGE / sid, ignore_errors=True)


def find_evidence(sha256: str) -> list:
    """Cases made from a file with this hash, with their investigation's name."""
    with db() as c:
        no = access.hidden(c)
        return [dict(r) for r in c.execute(
            "SELECT c.id, c.host, c.name, c.investigation, i.name AS investigation_name FROM cases c "
            "LEFT JOIN investigations i ON i.id = c.investigation WHERE c.evidence_sha256=? ORDER BY c.created",
            (sha256,)) if r["investigation"] not in no]


def _is_evtx(path) -> bool:
    with open(path, "rb") as f:
        return f.read(8) == EVTX_MAGIC


def _evtx_set(files) -> Path:
    """Several loose .evtx files as one ZIP. Order and dates are fixed, so the same files give the same hash."""
    bad = [f.name for f in files if not _is_evtx(f)]
    if bad:
        raise ValueError(f"not an EVTX file (bad header): {', '.join(bad[:5])}")
    out = STAGE / new_stage() / f"event_logs_{len(files)}_files.zip"
    hashed = sorted((f.name, sha256_file(f), f) for f in files)
    names = [n for n, _, _ in hashed]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED, allowZip64=True) as zf:
        for i, (name, _, f) in enumerate(hashed):
            member = name if names.count(name) == 1 else f"{i + 1}/{name}"
            info = zipfile.ZipInfo(member, date_time=(1980, 1, 1, 0, 0, 0))
            with open(f, "rb") as src, zf.open(info, "w", force_zip64=True) as dst:
                shutil.copyfileobj(src, dst, 8 << 20)
    return out


def add_evidence(files, investigation="", title="", password=None, user=None, force=False, disk_full=False):
    """Move one file (or several loose .evtx, kept as one set) into an investigation and queue its cases.
    investigation: id of an existing one, or "" for a new one called title. Returns (investigation id, case ids).
    Nothing is moved or created unless the file is readable and new: ValueError, zipfile.BadZipFile or
    DuplicateEvidence leave everything as it was, so the analyst can answer and try again."""
    files = [Path(f) for f in files]
    if investigation and not get_investigation(investigation):
        raise ValueError("investigation not found")
    made = _evtx_set(files) if len(files) > 1 else None
    src = made or files[0]
    try:
        kind, encrypted, layout = _inspect(src, password)
        sha = sha256_file(src)
        if not force and (dup := find_evidence(sha)):
            raise DuplicateEvidence(dup)
        folder = EVIDENCE / uuid.uuid4().hex[:12]
        folder.mkdir()
        path = folder / src.name
        os.replace(src, path)
    finally:
        if made:
            shutil.rmtree(made.parent, ignore_errors=True)
    for f in files if made else ():
        f.unlink()
    if encrypted:
        save_password(path, password)
    iid = investigation or new_investigation((title or "").strip()[:200] or path.stem, path.name, user)
    return iid, cases_for_evidence(iid, path, kind, layout, disk_full=disk_full, evidence_sha256=sha,
                                   evidence_size=path.stat().st_size, uploaded_by=user)


def low_disk(size: int):
    """A sentence when processing this much evidence may fill the disk, else None."""
    free = shutil.disk_usage(DATA).free
    if size * DISK_FACTOR <= free:
        return None
    return (f"Low disk space: processing may need about {size * DISK_FACTOR / 2**30:.1f} GB and "
            f"{free / 2**30:.1f} GB is free.")


def drop_unused_evidence(zip_path):
    """Remove an evidence file's folder once no case uses it (a hunt ZIP belongs to several hosts)."""
    if not zip_path:
        return
    with db() as c:
        if c.execute("SELECT 1 FROM cases WHERE zip_path=? LIMIT 1", (zip_path,)).fetchone():
            return
    folder = Path(zip_path).parent
    if any(root.resolve() in folder.resolve().parents for root in (EVIDENCE, INVESTIGATIONS)):
        shutil.rmtree(folder, ignore_errors=True)


# ---------- hosts: collections of one computer inside an investigation ----------
# host_id groups cases; it is only a label, so moving a case back undoes a wrong match.

# Addresses that many computers share: VMware and VirtualBox host-only adapters, Docker bridges.
SHARED_MACS = ("005056c0", "0a0027", "0242")
NOT_A_NAME = {"", "localhost", "unknown"}
# Velociraptor's offline collector writes no collection time, only this in its file name
COLLECTOR_TIME = re.compile(r"(\d{4}-\d\d-\d\d)T(\d\d)_(\d\d)_(\d\d)Z")


def norm_name(name) -> str:
    return str(name or "").strip().split(".")[0].lower()


def read_facts(cid: str):
    """What identifies the host and the evidence, from the finished case database (None if there is none)."""
    path = case_dir(cid) / "case.duckdb"
    if not path.exists():
        return None
    con = _connect(path, path.stat().st_mtime)
    try:
        inf = {k: json.loads(v) for k, v in con.execute(
            "SELECT key, value FROM case_info WHERE key IN ('host', 'zip', 'collection', 'source')").fetchall()}
    finally:
        con.close()
    host, col, src = (inf.get(k) or {} for k in ("host", "collection", "source"))
    at = COLLECTOR_TIME.search((inf.get("zip") or {}).get("name") or "")
    macs = {re.sub(r"[^0-9a-f]", "", str(m).lower()) for m in host.get("mac_addresses") or []}
    names = {norm_name(n) for n in [host.get("hostname"), host.get("fqdn"), *(host.get("computers") or [])]}
    if host.get("computers") == [] or host.get("hostname_source") == "file name":
        names = set()  # the evidence names no computer: the host is called after the file, which identifies nothing
    return {"names": sorted(names - NOT_A_NAME),
            "macs": sorted(m for m in macs if len(m) == 12 and m.strip("0") and m.strip("f")
                           and not m.startswith(SHARED_MACS)),
            "collected": col.get("started") or col.get("created") or src.get("created") or col.get("last_active")
            or (f"{at[1]} {at[2]}:{at[3]}:{at[4]} UTC" if at else None),
            "zip": inf.get("zip") or {}}


def _host_groups(rows) -> dict:
    out = {}
    for r in rows:
        f = json.loads(r["facts"]) if r["facts"] else {}
        g = out.setdefault(r["host_id"], {"names": set(), "macs": set()})
        g["names"] |= set(f.get("names") or [])
        g["macs"] |= set(f.get("macs") or [])
    return out


def match_host(facts: dict, groups: dict):
    """The one group this host belongs to, or None. The same network card decides; else the same computer name,
    unless both sides have network cards and none is shared (cloned machines keep their name)."""
    names, macs = set(facts.get("names") or []), set(facts.get("macs") or [])
    hits = [h for h, g in groups.items() if macs & g["macs"]] or \
           [h for h, g in groups.items() if names & g["names"] and not (macs and g["macs"])]
    return hits[0] if len(hits) == 1 else None


def finish_case(cid: str):
    """After processing: keep the host facts on the case and put it under its host."""
    facts = read_facts(cid)
    if facts is None:
        return
    z = facts.pop("zip")
    with db() as c:
        c.execute("UPDATE cases SET facts=?, evidence_sha256=COALESCE(evidence_sha256, ?), "
                  "evidence_size=COALESCE(evidence_size, ?) WHERE id=?",
                  (json.dumps(facts), z.get("sha256"), z.get("size"), cid))
        me = c.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
        if me["host_id"]:
            return
        others = c.execute("SELECT host_id, facts FROM cases WHERE investigation=? AND id<>? AND host_id IS NOT NULL",
                           (me["investigation"], cid)).fetchall()
        c.execute("UPDATE cases SET host_id=? WHERE id=?", (match_host(facts, _host_groups(others)) or cid, cid))


def backfill_facts():
    """Cases processed before hosts were grouped: read their facts once."""
    with db() as c:
        ids = [r["id"] for r in c.execute("SELECT id FROM cases WHERE facts IS NULL AND status IN ('done','failed') "
                                          "ORDER BY created")]
    for cid in ids:
        try:
            finish_case(cid)
        except Exception as e:  # noqa: BLE001  (an unreadable old case must not stop the start)
            log.warning("case %s: could not read its host: %s", cid, e)


def set_host(cid: str, host_id: str):
    """Put a case under another host of its investigation, or on its own ("new"). Kept on later re-runs."""
    c = get_case(cid)
    if host_id == "new":
        host_id = uuid.uuid4().hex[:12]
    else:
        with db() as d:
            if not d.execute("SELECT 1 FROM cases WHERE investigation=? AND host_id=? AND id<>?",
                             (c["investigation"], host_id, cid)).fetchone():
                raise ValueError("host not found in this investigation")
    update_case(cid, host_id=host_id, host_manual=1)


def move_case(cid: str, investigation: str, title=""):
    """Move a case (its evidence, marks and notes stay with it) to another investigation, or a new one ("new")."""
    c = get_case(cid)
    if investigation == "new":
        investigation = new_investigation((title or "").strip()[:200] or c["host"] or c["name"], c["zip_name"])
    elif not get_investigation(investigation):
        raise ValueError("investigation not found")
    if investigation == c["investigation"]:
        return investigation
    update_case(cid, investigation=investigation, host_id=None, host_manual=0)
    finish_case(cid)
    old = get_investigation(c["investigation"])
    if old and is_bare(old):
        delete_investigation(old["id"])  # nothing left in it, not even notes
    return investigation


def is_bare(inv) -> bool:
    """No collection, no notes, no tasks and nothing on the case record, in the response log or written on its evidence:
    made by dropping a file, and the file is gone."""
    with db() as c:
        have = {r["name"] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table, where in (("case_tasks", ""), ("response_log", ""), ("response_times", ""), ("lessons", ""), ("case_alerts", ""), ("custody_items", " AND updated_by IS NOT NULL")):
            if table in have and c.execute(f"SELECT 1 FROM {table} WHERE investigation=?{where}", (inv["id"],)).fetchone():
                return False
    return not investigation_case_count(inv["id"]) and not (inv["notes"] or "").strip() and not inv["restricted"] \
        and not any(inv[k] for k in ("number", "customer", "itsm", "severity", "classification", "owner", "outcome"))


def get_investigation(iid: str):
    with db() as c:
        row = c.execute("SELECT * FROM investigations WHERE id=?", (iid,)).fetchone()
        return dict(row) if row and iid not in access.hidden(c) else None


def visible(any_id) -> bool:
    """False for the id of a restricted case of others, or of a collection in one."""
    with db() as c:
        no = access.hidden(c)
        r = c.execute("SELECT investigation FROM cases WHERE id=?", (any_id,)).fetchone() if no else None
    return any_id not in no and not (r and r["investigation"] in no)


def list_investigations():
    with db() as c:
        no = access.hidden(c)
        invs = [dict(r) for r in c.execute("SELECT * FROM investigations ORDER BY created DESC") if r["id"] not in no]
        cases = [dict(r) for r in c.execute("SELECT * FROM cases ORDER BY host, created")]
    by = {}
    for k in cases:
        by.setdefault(k["investigation"], []).append(k)
    for i in invs:
        i["cases"] = by.get(i["id"], [])
        groups = _host_groups(k for k in i["cases"] if k["host_id"])
        decided = {k["host_id"] for k in i["cases"] if k["host_manual"]}  # the analyst put these apart on purpose
        for k in i["cases"]:  # same name, but not grouped (another network card, or several candidates): say so
            mine = groups.get(k["host_id"], {}).get("names", set())
            k["same_name"] = None if k["host_id"] in decided else \
                next((h for h, g in groups.items() if h != k["host_id"] and h not in decided and mine & g["names"]), None)
            k["summary"] = json.loads(k["summary"]) if k.get("summary") else None
            k["facts"] = json.loads(k["facts"]) if k.get("facts") else None
    return invs


def update_investigation(iid: str, **fields):
    fields["updated"] = time.time()
    cols = ",".join(f"{k}=?" for k in fields)
    with db() as c:
        c.execute(f"UPDATE investigations SET {cols} WHERE id=?", (*fields.values(), iid))


def delete_investigation(iid: str):
    folder = inv_dir(iid)
    with db() as c:
        # the audit log still names it: keep who may read those entries
        c.execute("INSERT OR REPLACE INTO restricted_gone SELECT id, owner, people FROM investigations WHERE id=? AND restricted=1", (iid,))
        c.execute("DELETE FROM investigations WHERE id=?", (iid,))
        paths = [r["zip_path"] for r in c.execute("SELECT DISTINCT zip_path FROM cases WHERE zip_path IS NOT NULL")]
    if not any(folder in Path(p).parents for p in paths):  # older evidence lives here; its case may have moved
        shutil.rmtree(folder, ignore_errors=True)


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
        if not row or row["investigation"] in access.hidden(c):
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
        no = access.hidden(c)
        return [dict(r) for r in c.execute("SELECT * FROM cases ORDER BY created DESC") if r["investigation"] not in no]


def delete_case(cid: str):
    """Remove a case, its parsed data, and its evidence file if no other host uses it."""
    c = get_case(cid)
    close_case_db(cid)
    shutil.rmtree(case_dir(cid), ignore_errors=True)
    with db() as d:
        d.execute("DELETE FROM stages WHERE case_id=?", (cid,))
        d.execute("DELETE FROM cases WHERE id=?", (cid,))
    drop_unused_evidence((c or {}).get("zip_path"))


def same_host(c: dict) -> list:
    """Every collection of this case's host, oldest first (the case itself included)."""
    if not c.get("host_id"):
        return []
    with db() as d:
        rows = [dict(r) for r in d.execute(
            "SELECT id, zip_name, source_format, status, created, facts FROM cases WHERE investigation=? AND host_id=?",
            (c["investigation"], c["host_id"]))]
    for r in rows:
        r["collected"] = (json.loads(r.pop("facts") or "{}")).get("collected")
    return sorted(rows, key=lambda r: (str(r["collected"] or ""), r["created"]))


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

# An open case costs memory and about 30 threads, so a case nobody uses is closed again (its file stays; the next
# request reopens it in about 10 ms). Closing means letting go of the connection: DuckDB frees the case once the last
# cursor on it is gone, so a running request always finishes.

def _env_number(name, default):
    try:
        return max(1, int(os.environ.get(name) or default))
    except ValueError:
        log.warning("%s is not a whole number, using %d", name, default)
        return default


CASE_IDLE = 60 * _env_number("SUNGUR_CASE_IDLE_MINUTES", 5)
CASES_OPEN = _env_number("SUNGUR_CASES_OPEN", 10)
REBUILD_WAIT = 5  # seconds a new request waits for requests that still read the replaced file, and again for DuckDB to let go of it


def _connect(path, mtime):
    """Open a case file, read only. DuckDB hands out the database it already has open for a path, also when the file was replaced
    since. Python reports a cursor as gone a moment before DuckDB has freed it, so that can happen to a new request. The file's
    version in the settings makes DuckDB refuse then (ConnectionException) instead of giving the old data."""
    import duckdb
    return duckdb.connect(str(path), read_only=True, config={"custom_user_agent": f"sungur {mtime!r}"})


class _Case:
    def __init__(self, mtime, con):
        self.mtime, self.con, self.used = mtime, con, time.monotonic()
        self.cursors = weakref.WeakKeyDictionary()  # cursor in use -> thread that asked for it

    def cursor(self):
        cur = self.con.cursor()
        self.cursors[cur] = threading.get_ident()
        self.used = time.monotonic()
        return cur

    def mine(self):
        return threading.get_ident() in list(self.cursors.values())


_lock = threading.Condition(threading.Lock())
_open: dict = {}
_sweeper = None
# Python crashes when it exits while the sweeper is freeing a case. That happens under the lock, so exit takes it and keeps it.
atexit.register(_lock.acquire, timeout=5)


def case_db(cid: str):
    """Return a cursor on the case's finished DuckDB file, or None if not built yet."""
    import duckdb
    path = case_dir(cid) / "case.duckdb"
    give_up = time.monotonic() + REBUILD_WAIT
    with _lock:
        while True:
            try:
                mtime = path.stat().st_mtime
            except FileNotFoundError:
                return None
            hit = _open.get(cid)
            if hit and (hit.mtime == mtime or hit.mine()):  # a request keeps the version it started with
                break
            # Rebuilt, or not open. The readers of the old version have to finish first.
            if not hit or not hit.cursors or time.monotonic() > give_up:
                try:
                    if hit:
                        hit.con.close()
                        del _open[cid]
                    hit = _open[cid] = _Case(mtime, _connect(path, mtime))
                    break
                except (duckdb.ConnectionException, duckdb.ResourceInUseException):  # still being freed, or a query is running
                    if time.monotonic() > give_up + REBUILD_WAIT:
                        raise  # an error is better than old data that looks new
            _lock.wait(0.05)
        cur = hit.cursor()
        _close_unused()
        _start_sweeper()
        return cur


def opened_version(cid: str):
    """Modification time of the file this thread is reading for the case, or None when it reads none."""
    with _lock:
        hit = _open.get(cid)
        return hit.mtime if hit and hit.mine() else None


def _close_unused():
    """Let go of idle cases, and of the longest unused ones above the limit. Never of one in use. Needs _lock."""
    now = time.monotonic()
    for hit in _open.values():
        if hit.cursors:
            hit.used = now
    free = sorted((c for c, hit in _open.items() if not hit.cursors), key=lambda c: _open[c].used)
    for cid in free:
        if len(_open) > CASES_OPEN or now - _open[cid].used >= CASE_IDLE:
            del _open[cid]


def _start_sweeper():
    global _sweeper
    if _sweeper is None:
        _sweeper = threading.Thread(target=_sweep, name="case-sweeper", daemon=True)
        _sweeper.start()


def _sweep():
    while True:
        time.sleep(min(30, CASE_IDLE))
        with _lock:
            _close_unused()


def close_case_db(cid: str):
    import duckdb
    with _lock:
        hit = _open.pop(cid, None)
        if hit:
            try:
                hit.con.close()
            except duckdb.ResourceInUseException:
                pass  # a query is running: DuckDB frees the case when it ends
