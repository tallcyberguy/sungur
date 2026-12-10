"""Stage 5: own parsers for artifacts Plaso does not cover well.

Phase 1: scheduled task XML files and PowerShell PSReadLine history.
"""
import csv
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path

TASK_COLS = ["row_id", "task_path", "registration_date", "author", "user_id", "run_level",
             "logon_type", "enabled", "hidden", "triggers", "command", "arguments", "working_dir",
             "com_class", "description", "uri", "source"]
PSH_COLS = ["row_id", "user", "line", "command", "source"]


def ci_child(base: Path, *parts):
    """Case-insensitive path walk."""
    cur = base
    for part in parts:
        if not cur.is_dir():
            return None
        match = next((c for c in cur.iterdir() if c.name.lower() == part.lower()), None)
        if match is None:
            return None
        cur = match
    return cur


def parse_xml(data: bytes):
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        for enc in ("utf-16", "utf-8-sig"):
            try:
                txt = re.sub(r"^\s*<\?xml[^>]*\?>", "", data.decode(enc))
                return ET.fromstring(txt)
            except Exception:
                continue
    return None


def win(path: Path, fs: Path) -> str:
    rel = path.relative_to(fs).as_posix()
    drive, _, rest = rel.partition("/")
    return f"{drive}:\\" + rest.replace("/", "\\")


def tasks(ctx, writer):
    n = bad = 0
    for drive in sorted(d for d in ctx.fs.iterdir() if d.is_dir()):
        root = ci_child(drive, "Windows", "System32", "Tasks")
        if root is None:
            continue
        for f in sorted(p for p in root.rglob("*") if p.is_file()):
            x = parse_xml(f.read_bytes())
            if x is None:
                bad += 1
                continue
            for el in x.iter():
                if isinstance(el.tag, str) and "}" in el.tag:
                    el.tag = el.tag.split("}", 1)[1]

            def t(path):
                return (x.findtext(path) or "").strip()

            execs = x.findall("Actions/Exec")
            trig = x.find("Triggers")
            trig_txt = ", ".join(c.tag for c in trig) if trig is not None else ""
            n += 1
            writer.writerow([
                n, "\\" + f.relative_to(root).as_posix().replace("/", "\\"),
                t("RegistrationInfo/Date"), t("RegistrationInfo/Author"),
                t("Principals/Principal/UserId") or t("Principals/Principal/GroupId"),
                t("Principals/Principal/RunLevel"), t("Principals/Principal/LogonType"),
                t("Settings/Enabled") or "true", t("Settings/Hidden") or "false", trig_txt,
                " | ".join((e.findtext("Command") or "").strip() for e in execs),
                " | ".join((e.findtext("Arguments") or "").strip() for e in execs),
                " | ".join((e.findtext("WorkingDirectory") or "").strip() for e in execs),
                t("Actions/ComHandler/ClassId"), t("RegistrationInfo/Description"),
                t("RegistrationInfo/URI"), win(f, ctx.fs),
            ])
    return n, bad


def ps_history(ctx, writer):
    n = files = 0
    for f in sorted(ctx.fs.rglob("*_history.txt")):
        if f.parent.name.lower() != "psreadline":
            continue
        parts = [p.lower() for p in f.relative_to(ctx.fs).parts]
        rel = f.relative_to(ctx.fs).parts
        user = rel[parts.index("users") + 1] if "users" in parts else (
            rel[parts.index("serviceprofiles") + 1] if "serviceprofiles" in parts else "?")
        files += 1
        for i, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if line.strip():
                n += 1
                writer.writerow([n, user, i, line, win(f, ctx.fs)])
    return n, files


def run(ctx):
    out = []
    t0 = time.time()
    path = ctx.parsed / "tasks.csv"
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(TASK_COLS)
        n, bad = tasks(ctx, w)
    ctx.load_csv("g_tasks_xml", path, {c: "BIGINT" if c == "row_id" else "VARCHAR" for c in TASK_COLS})
    path.unlink()
    ctx.add_node("tasks_xml", "Persistence", "Scheduled tasks (XML)", "g_tasks_xml", "gap:tasks")
    ctx.add_run("task XML parser", "tv 0.1", "Windows/System32/Tasks/**", t0, "ok", rows=n, warnings=bad)
    out.append(f"{n} tasks")

    t0 = time.time()
    path = ctx.parsed / "pshistory.csv"
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(PSH_COLS)
        n, files = ps_history(ctx, w)
    ctx.load_csv("g_ps_history", path, {"row_id": "BIGINT", "user": "VARCHAR", "line": "INTEGER",
                                        "command": "VARCHAR", "source": "VARCHAR"})
    path.unlink()
    ctx.add_node("ps_history", "User activity", "PowerShell history (PSReadLine)", "g_ps_history",
                 "gap:ps_history")
    ctx.add_run("PSReadLine history parser", "tv 0.1", "**/PSReadLine/*_history.txt", t0, "ok",
                rows=n, message=f"{files} files")
    out.append(f"{n} PowerShell history lines from {files} files")
    out.append(transcript_commands(ctx))
    return ", ".join(o for o in out if o)


def transcript_commands(ctx):
    """One row per `PS>` prompt from Plaso's transcript sessions (Plaso keeps all commands of a session in one cell)."""
    src = "p_powershell_transcript_log_entry"
    if not ctx.con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = ?", [src]).fetchone()[0]:
        return ""
    t0 = time.time()
    ctx.con.execute("DROP TABLE IF EXISTS g_ps_transcript_cmds")
    ctx.con.execute(f"""
        CREATE TABLE g_ps_transcript_cmds AS
        WITH s AS (SELECT row_id AS session_row, "Start Time" AS session_start, username, runas_user, host_application,
                          source, unnest(string_split(commands, 'PS>')) AS chunk, generate_subscripts(string_split(commands, 'PS>'), 1) AS n
                   FROM {src})
        SELECT row_number() OVER (ORDER BY session_start, session_row, n) AS row_id, session_start AS "Session Start",
               n - 1 AS seq, trim(regexp_replace(chunk, '(;\\s*)+$', '')) AS command, username, runas_user,
               host_application, session_row, source
        FROM s WHERE trim(chunk) <> '' AND n > 1""")
    n = ctx.add_node("ps_transcript_cmds", "User activity", "PowerShell transcript commands", "g_ps_transcript_cmds",
                     "gap:ps_transcripts", columns=["Session Start", "command", "username", "host_application"])
    ctx.add_run("transcript command split", "tv 0.4", "PS> prompts from Plaso transcript sessions", t0, "ok", rows=n)
    return f"{n} transcript commands"
