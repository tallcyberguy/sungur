"""Linux collections: Velociraptor offline collectors with Linux.* artifacts and/or Generic.Collection.UAC.

Extraction
  uploads/auto/<abs path>         files Velociraptor copied            -> fs/linux/<path>   (Plaso input)
  uploads/file/uac-*.tar.gz       UAC output, unpacked safely:
      [root]/<abs path>           files UAC copied                     -> fs/linux/<path>   (Plaso input)
      bodyfile, hash_executables,
      live_response, ...          UAC's own output                     -> extracted/uac/...

Stage "linux" (this module's run) builds
  l_bodyfile        every file on disk with atime/mtime/ctime/born (UAC bodyfile, the Linux $MFT)
  l_users           /etc/passwd + shadow + group: uid, shell, password state, admin groups
  l_persist         one row per meaningful line of cron, systemd Exec*, rc.local, ld.so.preload, shell
                    profiles, sudoers, PAM, udev, XDG autostart, motd and authorized_keys
  l_exec_hashes     MD5/SHA1 of executables (UAC hash_executables)
  l_live_response   UAC live-response command output, one row per line
  p_systemd_journal the systemd journal, every entry (journal.py)
  l_user_activity, l_lastlog, l_service_logs   (linux_activity.py)
and adds file and process times to the case timeline.
"""
import csv
import datetime as dt
import re
import shutil
import tarfile
import time
from pathlib import Path, PurePosixPath

from . import journal, linux_activity

ROOT = "linux"   # fs/<ROOT>/... holds the host's file system
UAC_RE = re.compile(r"^uac-.*\.tar(\.gz)?$")
MAX_LINE = 2000
# A Sungur server that is itself collected: its case folders hold evidence of other hosts. Parsed as this host's
# files they would show up as its activity. Case and evidence ids are 12 hex digits (store.py).
NESTED_RE = re.compile(r"^(.*?/(?:cases/[0-9a-f]{12}(?=/(?:extracted|parsed|logs|original)/)|evidence/[0-9a-f]{12}(?=/)))")


def is_linux(info: dict) -> bool:
    return (info.get("os") or "") == "linux"


def detect_os(client: dict, artifacts) -> str:
    system = (client.get("system") or client.get("os") or "").lower()
    if system in ("linux", "windows", "darwin"):
        return system
    arts = [a for a in artifacts or [] if isinstance(a, str)]
    if any(a.startswith("Linux.") for a in arts):
        return "linux"
    if any(a.startswith("MacOS.") for a in arts):
        return "darwin"
    return "windows"


def _safe(parts):
    return parts and not any(p in ("", ".", "..") or "\x00" in p for p in parts)


def skip_nested(parts, size, stats):
    """True for a file inside a Sungur case or evidence folder on the collected host; counted per folder."""
    m = NESTED_RE.match("/" + "/".join(parts))
    if not m:
        return False
    e = stats.setdefault("nested", {}).setdefault(m.group(1), [0, 0])
    e[0] += 1
    e[1] += size
    return True


def nested_warning(stats):
    nested = stats.get("nested")
    if not nested:
        return None
    files, size = (sum(v[i] for v in nested.values()) for i in (0, 1))
    return (f"{files:,} files ({size / 1e6:.0f} MB) left out: they are in Sungur's own case folders on this host and "
            f"hold evidence of other hosts. Folders: " + ", ".join(sorted(nested)[:10])
            + (f" and {len(nested) - 10} more" if len(nested) > 10 else ""))


def unpack_uac(ctx, tar_path: Path, stats: dict):
    """Stream the UAC archive: only regular files, no links or devices, no path escapes."""
    fs_root = (ctx.fs / ROOT).resolve()
    uac_root = (ctx.ext / "uac").resolve()
    with tarfile.open(tar_path, "r:*") as tf:
        for m in tf:
            if not m.isfile():
                stats["uac_skipped"] += 1
                continue
            parts = [p for p in m.name.split("/") if p != ""]
            if parts and parts[0] == "[root]":
                base, rest = fs_root, parts[1:]
            else:
                base, rest = uac_root, parts
            if not _safe(rest):
                stats["uac_skipped"] += 1
                continue
            if base == fs_root and skip_nested(rest, m.size, stats):
                continue
            dest = base.joinpath(*rest)
            if not dest.resolve().is_relative_to(base):
                raise RuntimeError(f"unsafe path in UAC archive: {m.name}")
            if dest.exists() and dest.stat().st_size >= m.size:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(m)
            if src is None:
                continue
            with src, open(dest, "wb") as d:
                shutil.copyfileobj(src, d, 8 << 20)
            stats["uac_files" if base == uac_root else "files"] += 1
            stats["bytes"] += m.size


# ---------------- tables ----------------

def _ts(v):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return None
    if v <= 0:
        return None
    try:
        return dt.datetime.fromtimestamp(v, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return None


def bodyfile(ctx):
    src = ctx.ext / "uac" / "bodyfile" / "bodyfile.txt"
    if not src.is_file():
        return None
    out = ctx.parsed / "l_bodyfile.csv"
    n = 0
    with open(src, encoding="utf-8", errors="replace") as f, open(out, "w", newline="") as o:
        w = csv.writer(o)
        w.writerow(["path", "link_target", "inode", "mode", "uid", "gid", "size",
                    "accessed", "modified", "changed", "born"])
        for line in f:
            p = line.rstrip("\n").split("|")
            if len(p) < 11:
                continue
            name = "|".join(p[1:len(p) - 9])  # names may contain '|': the last 9 fields are fixed
            inode, mode, uid, gid, size, at, mt, ct, bt = p[-9:]
            target = None
            if mode.startswith("l") and " -> " in name:
                name, target = name.split(" -> ", 1)
            n += 1
            w.writerow([name, target, inode, mode, uid, gid, size, _ts(at), _ts(mt), _ts(ct), _ts(bt)])
    ctx.load_csv("l_bodyfile_raw", out, {
        "path": "VARCHAR", "link_target": "VARCHAR", "inode": "VARCHAR", "mode": "VARCHAR", "uid": "VARCHAR",
        "gid": "VARCHAR", "size": "BIGINT", "accessed": "TIMESTAMP", "modified": "TIMESTAMP",
        "changed": "TIMESTAMP", "born": "TIMESTAMP"})
    con = ctx.con
    con.execute("""CREATE OR REPLACE TABLE l_bodyfile AS
        SELECT row_number() OVER (ORDER BY path) AS row_id, *,
               substr(mode, 1, 1) = 'd' AS is_dir,
               regexp_matches(mode, '^-..[sS]') AS suid, regexp_matches(mode, '^-.....[sS]') AS sgid,
               regexp_matches(mode, '^-..[xs]|^-.....[xs]|^-........[xt]') AS executable
        FROM l_bodyfile_raw""")
    con.execute("DROP TABLE l_bodyfile_raw")
    out.unlink()
    return n


def _read(path: Path):
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def users(ctx):
    root = ctx.fs / ROOT / "etc"
    passwd = _read(root / "passwd")
    if not passwd:
        return None
    shadow = {}
    for line in _read(root / "shadow").splitlines():
        p = line.split(":")
        if len(p) >= 3:
            shadow[p[0]] = p
    groups, primary = {}, {}
    for line in _read(root / "group").splitlines():
        p = line.split(":")
        if len(p) >= 4:
            primary[p[2]] = p[0]
            for u in filter(None, p[3].split(",")):
                groups.setdefault(u, []).append(p[0])
    rows = []
    for line in passwd.splitlines():
        p = line.split(":")
        if len(p) < 7 or line.startswith("#"):
            continue
        user, _, uid, gid, gecos, home, shell = p[:7]
        s = shadow.get(user)
        if s is None:
            state = "no shadow entry"
        elif s[1] == "":
            state = "empty (no password)"
        elif s[1].startswith(("!", "*")):
            state = "locked"
        else:
            state = "set"
        changed = None
        if s and s[2].isdigit():
            changed = (dt.date(1970, 1, 1) + dt.timedelta(days=int(s[2]))).isoformat()
        g = sorted(set(groups.get(user, []) + [primary.get(gid, gid)]))
        rows.append((user, int(uid) if uid.lstrip("-").isdigit() else None, gid, gecos, home, shell,
                     not re.search(r"(nologin|/false|/sync|/shutdown|/halt)$", shell or ""), state, changed,
                     ", ".join(g), bool(set(g) & {"sudo", "wheel", "admin", "root", "adm", "docker", "lxd"})))
    con = ctx.con
    con.execute("DROP TABLE IF EXISTS l_users")
    con.execute("CREATE TABLE l_users(row_id BIGINT, username VARCHAR, uid BIGINT, gid VARCHAR, gecos VARCHAR, "
                "home VARCHAR, shell VARCHAR, login_shell BOOLEAN, password VARCHAR, password_changed DATE, "
                "groups VARCHAR, privileged_group BOOLEAN)")
    con.executemany("INSERT INTO l_users VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    [(i + 1,) + r for i, r in enumerate(rows)])
    return len(rows)


# kind -> globs relative to the file-system root; "exec" means only Exec*= / RUN / Exec lines are kept
PERSIST = [
    ("cron", ["etc/crontab", "etc/anacrontab", "etc/cron.d/*", "etc/cron.hourly/*", "etc/cron.daily/*",
              "etc/cron.weekly/*", "etc/cron.monthly/*", "var/spool/cron/*", "var/spool/cron/crontabs/*",
              "var/spool/cron/atjobs/*", "var/spool/at/*"], "all"),
    ("systemd", ["etc/systemd/system/*.service", "etc/systemd/system/*.timer", "etc/systemd/system/*/*.service",
                 "etc/systemd/system/*/*.timer", "usr/lib/systemd/system/*.service", "lib/systemd/system/*.service",
                 "usr/local/lib/systemd/system/*.service", "etc/systemd/user/*.service",
                 "home/*/.config/systemd/user/*.service", "home/*/.config/systemd/user/*/*.service",
                 "root/.config/systemd/user/*.service", "run/systemd/system/*.service",
                 "etc/systemd/system-generators/*"], "exec"),
    ("rc / init", ["etc/rc.local", "etc/rc.d/rc.local"], "all"),
    ("ld.so.preload", ["etc/ld.so.preload"], "all"),
    ("shell profile", ["etc/profile", "etc/profile.d/*", "etc/bash.bashrc", "etc/bashrc", "etc/environment",
                       "etc/zsh/zshrc", "home/*/.bashrc", "home/*/.profile", "home/*/.bash_profile",
                       "home/*/.bash_login", "home/*/.bash_logout", "home/*/.zshrc", "root/.bashrc",
                       "root/.profile", "root/.bash_profile", "root/.zshrc"], "all"),
    ("sudoers", ["etc/sudoers", "etc/sudoers.d/*"], "all"),
    ("pam", ["etc/pam.d/*"], "all"),
    ("udev", ["etc/udev/rules.d/*", "lib/udev/rules.d/*", "usr/lib/udev/rules.d/*"], "exec"),
    ("xdg autostart", ["etc/xdg/autostart/*.desktop", "home/*/.config/autostart/*.desktop",
                       "root/.config/autostart/*.desktop"], "exec"),
    ("motd", ["etc/update-motd.d/*"], "all"),
    ("ssh authorized_keys", ["root/.ssh/authorized_keys*", "home/*/.ssh/authorized_keys*",
                             "etc/ssh/authorized_keys/*"], "all"),
    ("ssh config", ["etc/ssh/sshd_config", "etc/ssh/sshd_config.d/*"], "all"),
]
EXEC_RE = re.compile(r"^\s*(Exec[A-Za-z]*|Environment[A-Za-z]*|User|OnCalendar|OnBootSec|OnUnitActiveSec)\s*=|RUN\{?\+?=|"
                     r"PROGRAM=", re.I)


def persistence(ctx):
    root = ctx.fs / ROOT
    if not root.is_dir():
        return None
    rows, seen = [], set()
    for kind, globs, mode in PERSIST:
        for g in globs:
            for f in sorted(root.glob(g)):
                if not f.is_file() or f in seen:
                    continue
                seen.add(f)
                rel = "/" + f.relative_to(root).as_posix()
                text = _read(f)
                if "\x00" in text[:4096]:
                    continue  # binary
                for i, line in enumerate(text.splitlines(), 1):
                    s = line.strip()
                    if not s or s.startswith(("#", ";")):
                        continue
                    if mode == "exec" and not EXEC_RE.search(s):
                        continue
                    rows.append((kind, rel, PurePosixPath(rel).name, i, s[:MAX_LINE]))
    con = ctx.con
    con.execute("DROP TABLE IF EXISTS l_persist_raw")
    con.execute("CREATE TEMP TABLE l_persist_raw(kind VARCHAR, path VARCHAR, file VARCHAR, line_no INTEGER, line VARCHAR)")
    if rows:   # DuckDB refuses an empty list
        con.executemany("INSERT INTO l_persist_raw VALUES (?,?,?,?,?)", rows)
    body = "LEFT JOIN l_bodyfile b ON b.path = r.path" if _has(con, "l_bodyfile") else \
        "LEFT JOIN (SELECT NULL::VARCHAR path, NULL::TIMESTAMP modified, NULL::TIMESTAMP changed, NULL::TIMESTAMP born) b ON FALSE"
    con.execute("DROP TABLE IF EXISTS l_persist")
    con.execute(f"""CREATE TABLE l_persist AS
        SELECT row_number() OVER (ORDER BY r.kind, r.path, r.line_no) AS row_id,
               b.modified AS "File Modified", b.changed AS "File Changed", b.born AS "File Born",
               r.kind, r.path, r.line_no, r.line
        FROM l_persist_raw r {body}""")
    con.execute("DROP TABLE l_persist_raw")
    return len(rows)


def exec_hashes(ctx):
    d = ctx.ext / "uac" / "hash_executables"
    if not d.is_dir():
        return None
    data = {}
    for f in sorted(d.glob("*")):
        algo = f.suffix.lstrip(".").lower()
        if algo not in ("md5", "sha1", "sha256"):
            continue
        for line in _read(f).splitlines():
            h, _, path = line.partition("  ")
            if path and re.fullmatch(r"[0-9a-fA-F]{32,64}", h):
                data.setdefault(path, {"list": f.stem})[algo] = h.lower()
    con = ctx.con
    con.execute("DROP TABLE IF EXISTS l_exec_hashes")
    con.execute("CREATE TABLE l_exec_hashes(row_id BIGINT, path VARCHAR, md5 VARCHAR, sha1 VARCHAR, "
                "sha256 VARCHAR, list VARCHAR)")
    if data:
        con.executemany("INSERT INTO l_exec_hashes VALUES (?,?,?,?,?,?)",
                        [(i + 1, p, v.get("md5"), v.get("sha1"), v.get("sha256"), v["list"])
                         for i, (p, v) in enumerate(sorted(data.items()))])
    if _has(con, "l_bodyfile"):
        con.execute("ALTER TABLE l_exec_hashes RENAME TO l_exec_hashes_raw")
        con.execute("""CREATE TABLE l_exec_hashes AS
            SELECT h.*, b.modified AS "File Modified", b.born AS "File Born", b.size, b.uid, b.mode
            FROM l_exec_hashes_raw h LEFT JOIN l_bodyfile b ON b.path = h.path ORDER BY h.row_id""")
        con.execute("DROP TABLE l_exec_hashes_raw")
    return len(data)


def live_response(ctx):
    d = ctx.ext / "uac" / "live_response"
    if not d.is_dir():
        return None
    out = ctx.parsed / "l_live_response.csv"
    n = 0
    with open(out, "w", newline="") as o:
        w = csv.writer(o)
        w.writerow(["section", "command", "line_no", "line"])
        for f in sorted(d.rglob("*")):
            rel = f.relative_to(d).parts
            # live_response/<section>/<file>; per-process and per-namespace folders are skipped (proc dumps)
            if not f.is_file() or len(rel) != 2 or f.stat().st_size > 50 << 20:
                continue
            text = _read(f)
            if "\x00" in text[:4096]:
                continue
            cmd = re.sub(r"\.txt$", "", rel[1])
            for i, line in enumerate(text.splitlines(), 1):
                if line.strip():
                    w.writerow([rel[0], cmd, i, line[:MAX_LINE]])
                    n += 1
    ctx.load_csv("l_live_response_raw", out, {"section": "VARCHAR", "command": "VARCHAR", "line_no": "INTEGER",
                                           "line": "VARCHAR"})
    ctx.con.execute("CREATE OR REPLACE TABLE l_live_response AS SELECT row_number() OVER () AS row_id, * "
                    "FROM l_live_response_raw")
    ctx.con.execute("DROP TABLE l_live_response_raw")
    out.unlink()
    return n


AUDIT_HEAD = re.compile(r"^(?:node=\S+ )?type=(\S+) msg=audit\((\d+)\.(\d+):(\d+)\):\s*(.*)$")
AUDIT_KV = re.compile(r"(\w+)=('[^']*'|\"[^\"]*\"|\S+)")
AUDIT_KEEP = ("pid", "uid", "auid", "ses", "exe", "comm", "key", "op", "acct", "id", "addr", "hostname",
              "terminal", "res", "success", "cmd", "proctitle", "unit", "grantors", "syscall", "a0", "a1", "a2")
HEX = re.compile(r"^[0-9A-F]+$")


def _unhex(v):
    """auditd writes values with spaces or odd bytes as hex; decode those (NULs become spaces)."""
    if v and len(v) % 2 == 0 and len(v) >= 4 and HEX.match(v):
        try:
            return re.sub(r"[\x00-\x1f]+", " ", bytes.fromhex(v).decode("utf-8", "replace")).strip()
        except ValueError:
            return v
    return v


def audit(ctx):
    """auditd logs (/var/log/audit/audit.log*): one row per record, fields flattened, hex values decoded.
    A record's inner msg='...' (user-space messages such as USER_LOGIN or USER_CMD) is unpacked too."""
    files = sorted((ctx.fs / ROOT / "var" / "log" / "audit").glob("audit.log*"))
    if not files:
        return None
    out = ctx.parsed / "l_audit.csv"
    n = 0
    with open(out, "w", newline="") as o:
        w = csv.writer(o)
        w.writerow(["ts", "serial", "type"] + list(AUDIT_KEEP) + ["file", "raw"])
        for f in files:
            if f.suffix == ".gz":
                continue
            with open(f, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    m = AUDIT_HEAD.match(line.rstrip("\n"))
                    if not m:
                        continue
                    typ, sec, ms, serial, rest = m.groups()
                    kv = {}
                    inner = re.search(r"msg='([^']*)'", rest)
                    for k, v in AUDIT_KV.findall(rest.replace(inner.group(0), "") if inner else rest):
                        kv.setdefault(k, v.strip("'\""))
                    if inner:
                        for k, v in AUDIT_KV.findall(inner.group(1)):
                            kv.setdefault(k, v.strip("'\""))
                    ts = dt.datetime.fromtimestamp(int(sec), dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S") + "." + ms
                    vals = [_unhex(kv.get(k)) if k in ("cmd", "proctitle", "exe", "comm", "acct") else kv.get(k)
                            for k in AUDIT_KEEP]
                    vals = [re.sub(r"[\r\n]+", " ", v) if isinstance(v, str) else v for v in vals]
                    w.writerow([ts, serial, typ] + vals + ["/" + f.relative_to(ctx.fs / ROOT).as_posix(),
                                                           line.strip()[:MAX_LINE]])
                    n += 1
    cols = {"ts": "TIMESTAMP", "serial": "BIGINT", "type": "VARCHAR"}
    cols.update({k: "VARCHAR" for k in AUDIT_KEEP})
    cols.update(file="VARCHAR", raw="VARCHAR")
    ctx.load_csv("l_audit_raw", out, cols)
    ctx.con.execute("CREATE OR REPLACE TABLE l_audit AS SELECT row_number() OVER (ORDER BY ts, serial) AS row_id, "
                    "ts AS \"Event Time\", * EXCLUDE (ts) FROM l_audit_raw")
    ctx.con.execute("DROP TABLE l_audit_raw")
    out.unlink()
    return n


def _has(con, table):
    return bool(con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = ?",
                            [table]).fetchone()[0])


def add_timeline(ctx):
    """File born/modified times and process starts join the case timeline (Plaso writes the rest)."""
    con = ctx.con
    if not _has(con, "timeline"):
        con.execute("CREATE TABLE timeline(ts TIMESTAMP, ts_desc VARCHAR, node VARCHAR, row_id BIGINT)")
    n = 0
    if _has(con, "l_audit"):
        n += con.execute("""INSERT INTO timeline SELECT "Event Time", type, 'linux_audit', row_id FROM l_audit
                            WHERE type NOT IN ('PROCTITLE', 'PATH', 'CWD', 'SOCKADDR', 'EOE', 'BPF')""").fetchone()[0]
    if _has(con, "l_persist"):
        n += con.execute("""INSERT INTO timeline SELECT "File Modified", 'File Modified', 'linux_persist', row_id
                            FROM l_persist WHERE "File Modified" IS NOT NULL""").fetchone()[0]
    if _has(con, "l_exec_hashes") and "File Born" in {c[0] for c in con.execute("DESCRIBE l_exec_hashes").fetchall()}:
        n += con.execute("""INSERT INTO timeline SELECT "File Born", 'File Born', 'linux_exec_hashes', row_id
                            FROM l_exec_hashes WHERE "File Born" IS NOT NULL""").fetchone()[0]
    for table, node, col in (("p_systemd_journal", "systemd_journal", "Content Modification Time"),
                             ("l_user_activity", "linux_user_activity", "Event Time"),
                             ("l_lastlog", "linux_lastlog", "Last Logon"),
                             ("l_service_logs", "linux_service_logs", "Event Time")):
        if _has(con, table):
            n += con.execute(f"""INSERT INTO timeline SELECT "{col}", '{col}', '{node}', row_id FROM {table}
                                 WHERE "{col}" IS NOT NULL""").fetchone()[0]
    ps = "r_linux_sys_pslist"
    if _has(con, ps) and "CreateTime" in {c[0] for c in con.execute(f"DESCRIBE {ps}").fetchall()}:
        n += con.execute(f"""INSERT INTO timeline SELECT try_cast(CreateTime AS TIMESTAMP), 'Process Started',
                             'velo_linux_sys_pslist', row_id FROM {ps}
                             WHERE try_cast(CreateTime AS TIMESTAMP) IS NOT NULL""").fetchone()[0]
    return n


def run(ctx):
    if not is_linux(ctx.info):
        return "not a Linux collection"
    out = []
    root = ctx.fs / ROOT
    steps = [
        ("l_bodyfile", "linux_bodyfile", "File system", "File timeline (bodyfile)", bodyfile,
         ["path", "modified", "born", "changed", "accessed", "mode", "uid", "gid", "size", "link_target"]),
        ("l_users", "linux_users", "Accounts", "Local users", users, []),
        ("l_persist", "linux_persist", "Persistence", "Persistence (cron, systemd, profiles, keys ...)",
         persistence, []),
        ("l_audit", "linux_audit", "Event logs", "Audit log (auditd)", audit,
         ["Event Time", "type", "acct", "exe", "comm", "cmd", "proctitle", "addr", "hostname", "res", "auid", "uid",
          "pid", "ses", "key", "op", "unit", "terminal"]),
        ("p_systemd_journal", "systemd_journal", "Event logs", "systemd journal", lambda c: journal.build(c, root),
         journal.VIEW),
        ("l_service_logs", "linux_service_logs", "Event logs", "Service logs (xrdp, PostgreSQL, libvirt)",
         lambda c: linux_activity.service_logs(c, root), ["Event Time", "service", "level", "account", "message"]),
        ("l_user_activity", "linux_user_activity", "Execution", "User activity (vim, Trash, recent files, wget)",
         lambda c: linux_activity.user_activity(c, root), ["Event Time", "username", "kind", "item", "detail"]),
        ("l_lastlog", "linux_lastlog", "Accounts", "Last logon per account (lastlog)",
         lambda c: linux_activity.lastlog(c, root), []),
        ("l_exec_hashes", "linux_exec_hashes", "Execution", "Executable hashes", exec_hashes, []),
        ("l_live_response", "linux_live_response", "System", "Live response (UAC)", live_response, []),
    ]
    for table, node, group, label, fn, cols in steps:
        t0 = time.time()
        try:
            n = fn(ctx)
        except Exception as e:
            ctx.add_node(node, group, label, None, "sungur:linux", status="error", note=str(e)[:300])
            ctx.add_run(f"linux {table}", "tv 0.1", node, t0, "failed", message=str(e)[:300])
            ctx.warnings.append(f"linux/{table}: {e}")
            continue
        if n is None:
            continue
        ctx.add_node(node, group, label, table, "sungur:linux", columns=cols)
        if table != "p_systemd_journal":  # logs its own run, with the entry counts
            ctx.add_run(f"linux {table}", "tv 0.1", node, t0, "ok", rows=n)
        out.append(f"{table} {n:,}")
    try:
        out.append(f"timeline +{add_timeline(ctx):,}")
    except Exception as e:
        ctx.warnings.append(f"linux/timeline: {e}")
    return ", ".join(out) or "no Linux artifacts"
