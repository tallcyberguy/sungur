"""What people did on a Linux host, from files Plaso has no parser for.

  l_user_activity   vim history, registers and file marks (.viminfo), files moved to the Trash, recently used
                    files (GTK), less history, hosts wget reached over HTTPS (.wget-hsts)
  l_lastlog         last logon per account (/var/log/lastlog)
  l_service_logs    xrdp, PostgreSQL and libvirt / QEMU logs
"""
import datetime as dt
import gzip
import json
import os
import re
import struct
import xml.etree.ElementTree as ET
import zlib
import zoneinfo
from pathlib import Path
from urllib.parse import unquote, urlsplit

UTC = dt.timezone.utc
MAX_FILE = 200 << 20      # per file, after decompression
MAX_XML = 20 << 20
MAX_TEXT = 4000


def read_text(path, limit=MAX_FILE):
    """Text of a plain or gzip file, at most `limit` bytes; a damaged gzip gives what could be read."""
    out = bytearray()
    try:
        with (gzip.open(path) if path.suffix == ".gz" else open(path, "rb")) as f:
            while len(out) < limit and (chunk := f.read(min(1 << 20, limit - len(out)))):
                out += chunk
    except (OSError, EOFError, ValueError, zlib.error):
        pass
    return out.decode("utf-8", "replace")


def host_tz(root, uac):
    """(time zone, where it came from). Several logs write local time without a zone.
    /etc/localtime is what programs use; /etc/timezone is only a label and can be out of date."""
    f = root / "etc" / "localtime"
    try:
        with open(f, "rb") as fh:
            return zoneinfo.ZoneInfo.from_file(fh), "/etc/localtime"
    except (OSError, ValueError, struct.error):
        pass
    m = re.search(r"Time zone:\s*(\S+)", read_text(uac / "live_response" / "system" / "timedatectl_status.txt", 1 << 16))
    text = read_text(root / "etc" / "timezone", 4096).strip()
    for name, src in ((m and m.group(1), "timedatectl"), (text, "/etc/timezone")):
        try:
            if name:
                return zoneinfo.ZoneInfo(name), src
        except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
            continue
    return UTC, "not found, UTC assumed"


def sql_ts(t, tz=UTC):
    """datetime (naive = in tz) or epoch seconds -> UTC text for DuckDB."""
    try:
        if isinstance(t, (int, float)):
            if t <= 0:
                return None
            t = dt.datetime.fromtimestamp(t, UTC)
        elif t.tzinfo is None:
            t = t.replace(tzinfo=tz)
        return t.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")
    except (ValueError, OverflowError, OSError, AttributeError):
        return None


def iso(text):
    try:
        return dt.datetime.fromisoformat((text or "").strip().replace("Z", "+00:00"))
    except ValueError:
        return None


# ---------------- user activity: each reader yields (time, kind, item, detail) ----------------

VIM_HISTORY = {0: "vim command", 1: "vim search", 2: "vim expression", 3: "vim input"}
VIM_OLD = {":": "vim command", "/": "vim search", "?": "vim search", "=": "vim expression", "@": "vim input"}
VIM_REGISTERS = "0123456789abcdefghijklmnopqrstuvwxyz-"
VIM_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _vim_text(s):
    return " ".join(re.sub(r"\\(.)", lambda m: "\n" if m[1] == "n" else m[1], x) for x in VIM_STRING.findall(s))[:MAX_TEXT]


def viminfo(text, _tz):
    # "|" lines carry the times (Vim 8 and later); long values go on in "|<" lines
    lines = []
    for ln in text.splitlines():
        if ln.startswith("|<") and lines:
            lines[-1] += ln[2:]
        else:
            lines.append(ln)
    timed = any(ln.startswith("|2,") for ln in lines)
    files, current = {}, None
    for ln in lines:
        if ln.startswith("|2,"):
            p = ln.split(",", 4)
            if len(p) == 5 and p[1].isdigit() and p[2].isdigit() and int(p[1]) in VIM_HISTORY and _vim_text(p[4]):
                yield sql_ts(int(p[2])), VIM_HISTORY[int(p[1])], _vim_text(p[4]), None
        elif ln.startswith("|3,"):
            p = ln.split(",", 7)
            if len(p) == 8 and p[6].isdigit() and _vim_text(p[7]):
                name = VIM_REGISTERS[int(p[2]):][:1] if p[2].isdigit() else ""
                yield sql_ts(int(p[6])), "vim copied or deleted text", _vim_text(p[7]), f"register {name}".strip()
        elif ln.startswith("|4,"):
            p = ln.split(",", 5)
            if len(p) == 6 and p[4].isdigit() and _vim_text(p[5]):
                files.setdefault((_vim_text(p[5]), int(p[4])), f"line {p[2]}")
        elif ln.startswith("> "):
            current = ln[2:].strip()
        elif current and ln.startswith("\t*\t"):
            p = ln.split("\t")
            if len(p) > 2 and p[2].isdigit():
                files.setdefault((current, int(p[2])), None)
        elif not timed and ln[:1] in VIM_OLD and len(ln) > 1:
            yield None, VIM_OLD[ln[0]], ln[1:][:MAX_TEXT], "no time recorded (old Vim)"
    for (path, t), detail in files.items():
        yield sql_ts(t), "vim file", path, detail


def trashinfo(text, tz):
    path = re.search(r"^Path=(.*)$", text, re.M)
    when = re.search(r"^DeletionDate=(.*)$", text, re.M)
    if path:
        yield sql_ts(iso(when.group(1)) if when else None, tz), "moved to Trash", unquote(path.group(1).strip()), None


def recently_used(text, _tz):
    if "<!DOCTYPE" in text or "<!ENTITY" in text:   # never in a real file; keeps entity tricks out
        raise ValueError("unexpected DOCTYPE")
    for b in ET.fromstring(text).iter("bookmark"):
        href = b.get("href") or ""
        item = unquote(urlsplit(href).path) if href.startswith("file://") else href
        times = [t for t in (iso(b.get("visited")), iso(b.get("modified"))) if t and t.tzinfo]
        apps = [f"{a.get('name')} ({(a.get('exec') or '').strip(chr(39))}) x{a.get('count', '?')}"
                for a in b.iter() if a.tag.endswith("}application")]
        detail = "; ".join(apps + ([f"first added {b.get('added')}"] if b.get("added") else []))
        yield sql_ts(max(times) if times else None), "recent file", item, detail[:MAX_TEXT]


def lesshst(text, _tz):
    section = None
    for ln in text.splitlines():
        if ln.startswith("."):
            section = {".search": "less search", ".shell": "less shell command"}.get(ln.strip())
        elif section and ln.startswith('"') and len(ln) > 1:
            yield None, section, ln[1:][:MAX_TEXT], "no time recorded"


def wget_hsts(text, _tz):
    for ln in text.splitlines():
        p = ln.split()
        if len(p) >= 5 and not ln.startswith("#") and p[3].isdigit():
            yield sql_ts(int(p[3])), "wget HTTPS host", p[0], "last contact"


def reader_for(name):
    if name.endswith(".trashinfo"):
        return trashinfo
    return {".viminfo": viminfo, "recently-used.xbel": recently_used, ".lesshst": lesshst,
            ".wget-hsts": wget_hsts}.get(name)


def user_of(rel):
    p = rel.split("/")
    return p[1] if p[0] == "home" and len(p) > 2 else "root" if p[0] == "root" else None


def user_activity(ctx, root):
    tz, _ = host_tz(root, ctx.ext / "uac")
    rows, found = [], 0
    for top in ("home", "root"):
        for folder, dirs, names in os.walk(root / top):
            dirs.sort()
            for name in sorted(names):
                fn = reader_for(name)
                if not fn:
                    continue
                f = Path(folder) / name
                rel = f.relative_to(root).as_posix()
                found += 1
                try:
                    rows += [(t, user_of(rel), kind, item, detail, "/" + rel) for t, kind, item, detail in
                             fn(read_text(f, MAX_XML), tz)]
                except Exception as e:  # one damaged file must not hide the others
                    ctx.warnings.append(f"user activity: /{rel} not read ({str(e)[:120]})")
    if not found:
        return None
    rows.sort(key=lambda r: (r[0] or "", r[5]))
    con = ctx.con
    con.execute("DROP TABLE IF EXISTS l_user_activity")
    con.execute('CREATE TABLE l_user_activity(row_id BIGINT, "Event Time" TIMESTAMP, username VARCHAR, kind VARCHAR, '
                "item VARCHAR, detail VARCHAR, file VARCHAR)")
    if rows:
        con.executemany("INSERT INTO l_user_activity VALUES (?,?,?,?,?,?,?)", [(i,) + r for i, r in enumerate(rows, 1)])
    return len(rows)


# ---------------- last logon per account ----------------

LASTLOG = struct.Struct("<i32s256s")   # one fixed-size record per uid


def lastlog(ctx, root):
    f = root / "var" / "log" / "lastlog"
    if not f.is_file():
        return None
    names = {}
    if ctx.con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = 'l_users'").fetchone()[0]:
        names = dict(ctx.con.execute("SELECT uid, any_value(username) FROM l_users GROUP BY uid").fetchall())
    rows = []
    block = LASTLOG.size * 4096
    with open(f, "rb") as fh:
        for start in range(0, min(f.stat().st_size, 1 << 30), block):   # high uids make a large, mostly empty file
            data = fh.read(block)
            if not data.strip(b"\0"):
                continue
            for i in range(len(data) // LASTLOG.size):
                t, line, host = LASTLOG.unpack_from(data, i * LASTLOG.size)
                if t:
                    uid = start // LASTLOG.size + i
                    line, host = (x.split(b"\0")[0].decode("utf-8", "replace") for x in (line, host))
                    rows.append((len(rows) + 1, sql_ts(t & 0xffffffff), names.get(uid), uid, line, host or None))
    con = ctx.con
    con.execute("DROP TABLE IF EXISTS l_lastlog")
    con.execute('CREATE TABLE l_lastlog(row_id BIGINT, "Last Logon" TIMESTAMP, username VARCHAR, uid BIGINT, '
                "terminal VARCHAR, remote_host VARCHAR)")
    if rows:
        con.executemany("INSERT INTO l_lastlog VALUES (?,?,?,?,?,?)", rows)
    return len(rows)


# ---------------- service logs: each reader takes one line -> (time, level, account, message) or None ----------------

XRDP = re.compile(r"^\[(\d{8}-\d\d:\d\d:\d\d)\] \[(\w+)\s*\] ?(.*)$")
POSTGRES = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?) (\S+) \[(\d+)\] (?:(\S+)@(\S+) )?([A-Z]+\d?):\s+(.*)$")
LIBVIRT = re.compile(r"^(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d\.\d+)(\+0000:|Z) (.*)$")


def xrdp_line(ln, tz):
    m = XRDP.match(ln)
    if m:
        user = re.search(r"\busername (\S+?),|\buser name (\S+)|\bAUTHFAIL: user=(\S+)", m[3])
        account = next((g for g in user.groups() if g), None) if user else None
        return sql_ts(dt.datetime.strptime(m[1], "%Y%m%d-%H:%M:%S"), tz), m[2], account, m[3]


def postgres_line(ln, tz):
    m = POSTGRES.match(ln)
    if m:
        zone = UTC if m[2] in ("UTC", "GMT") else tz
        if re.fullmatch(r"[+-]\d\d", m[2]):
            zone = dt.timezone(dt.timedelta(hours=int(m[2])))
        who = f"{m[4]}@{m[5]}" if m[4] else None
        return sql_ts(iso(m[1]), zone), m[6], who, m[7]


def libvirt_line(ln, _tz):
    m = LIBVIRT.match(ln)
    if m:
        return sql_ts(iso(m[1]), UTC), None, None, m[3]


SERVICES = [
    ("xrdp", ["var/log/xrdp.log*"], xrdp_line),
    ("xrdp-sesman", ["var/log/xrdp-sesman.log*"], xrdp_line),
    ("postgresql", ["var/log/postgresql/*.log*", "var/lib/pgsql/data/log/*.log", "var/lib/pgsql/*/data/log/*.log"], postgres_line),
    ("libvirt qemu", ["var/log/libvirt/qemu/*.log*"], libvirt_line),
]


def service_logs(ctx, root):
    tz, tz_source = host_tz(root, ctx.ext / "uac")
    out, found, odd = ctx.parsed / "l_service_logs.jsonl", 0, []
    n = 0
    with open(out, "w", encoding="utf-8") as o:
        for service, globs, parse in SERVICES:
            for f in sorted({f for g in globs for f in root.glob(g) if f.is_file()}):
                rel = "/" + f.relative_to(root).as_posix()
                found += 1
                row, had = None, n
                text = read_text(f)
                for i, ln in enumerate(text.splitlines(), 1):
                    ln = ln.rstrip()
                    try:
                        hit = parse(ln, tz)
                    except ValueError:   # an impossible date
                        hit = None
                    if hit:
                        if row:
                            o.write(json.dumps(row, ensure_ascii=False) + "\n")
                        n += 1
                        row = {"row_id": n, "Event Time": hit[0], "service": service, "level": hit[1], "account": hit[2],
                               "message": hit[3][:MAX_TEXT], "file": rel, "line_no": i}
                    elif row and ln.strip() and len(row["message"]) < MAX_TEXT:   # continuation (SQL text, qemu command line)
                        row["message"] = (row["message"] + "\n" + ln)[:MAX_TEXT]
                if row:
                    o.write(json.dumps(row, ensure_ascii=False) + "\n")
                if n == had and text.strip():
                    odd.append(rel)
    if not found:
        out.unlink()
        return None
    ctx.load_json("l_service_logs", out, {"row_id": "BIGINT", "Event Time": "TIMESTAMP", "service": "VARCHAR", "level": "VARCHAR",
                                          "account": "VARCHAR", "message": "VARCHAR", "file": "VARCHAR", "line_no": "BIGINT"})
    out.unlink()
    if odd:
        ctx.warnings.append("service logs: format not recognised, no rows from " + ", ".join(odd[:10]))
    ctx.log(f"service logs: local times read as {dt.datetime.now(tz).tzname()} (zone from {tz_source})", progress=False)
    return n
