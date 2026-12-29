"""Stage 3: run log2timeline on fs/, then load the .plaso storage directly into DuckDB (no psort).

One table per Plaso data_type (p_<slug>): one row per event_data container (= artifact entry),
with each timestamp_desc pivoted into its own TIMESTAMP column. All Plaso timestamps also go to
the `timeline` table (ts, ts_desc, node, row_id) for the phase 2 timeline view.
"""
import csv
import datetime as dt
import html
import json
import os
import re
import subprocess
import time

from . import REGISTRY, ql, qi, slug

PARSERS = ("winevtx,winreg,prefetch,lnk,olecf,custom_destinations,recycle_bin,esedb,sqlite,text,"
           "text/apache_access,text/winiis,"
           "windefender_history,winpca_db0,winpca_dic,winjob")
# the systemd journal is read by journal.py: Plaso drops the rest of a file after one field that is not UTF-8
LINUX_PARSERS = ("utmp,text/syslog,text/syslog_traditional,text/apt_history,text/dpkg,"
                 "text/bash_history,text/zsh_extended_history,text/selinux,text/vsftpd,text/popularity_contest,"
                 "text/snort_fastlog,text/apache_access,jsonl,sqlite")
EPOCH = dt.datetime(1970, 1, 1)
RE_CHANNEL = re.compile(r"<Channel>([^<]*)</Channel>")
RE_DATA = re.compile(r'<Data Name="([^"]*)"\s*>([^<]*)</Data>')
RE_USERDATA = re.compile(r"<UserData>(.*)</UserData>", re.S)
RE_LEAF = re.compile(r"<([A-Za-z_][\w.-]*)(?:\s[^>]*)?>([^<]*)</\1>")
EVTX = "windows:evtx:record"


def ts_iso(us):
    if not us or us <= 0:
        return None
    try:
        return (EPOCH + dt.timedelta(microseconds=us)).isoformat(sep=" ", timespec="microseconds")
    except OverflowError:
        return None


def conv(v):
    if v is None or isinstance(v, str):
        return v
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, bytes):
        return v.hex()
    if hasattr(v, "CopyToDateTimeStringISO8601"):
        return v.CopyToDateTimeStringISO8601()
    return json.dumps(v, default=str, ensure_ascii=False)


def seq(ident) -> int:
    n = getattr(ident, "sequence_number", None)
    return n if n is not None else int(ident.CopyToString().rsplit(".", 1)[1])


def evtx_enrich(row):
    xml = row.pop("xml_string", None)
    if not xml:
        return
    m = RE_CHANNEL.search(xml)
    row["channel"] = html.unescape(m.group(1)) if m else ""
    data = {k: html.unescape(v) for k, v in RE_DATA.findall(xml)}
    if not data:  # events such as WMI 5858 and RDP 1149 keep their fields in <UserData>
        u = RE_USERDATA.search(xml)
        if u:
            data = {k: html.unescape(v) for k, v in RE_LEAF.findall(u.group(1)) if v.strip()}
    if data:
        row["event_data"] = json.dumps(data, ensure_ascii=False)
        row.pop("strings", None)


def plaso_version():
    p = subprocess.run(["log2timeline.py", "--version"], capture_output=True, text=True)
    return (p.stdout + p.stderr).strip().rsplit(" ", 1)[-1]


# Disk-image triage: ForensicArtifacts names whose files the enabled Windows PARSERS actually consume
# (event logs, registry/Amcache hives, prefetch, scheduled tasks, Recycle Bin, jump lists, Search ESE,
# browser + Timeline SQLite). $MFT / $UsnJrnl / $LogFile are left out: no Plaso parser here reads them,
# Sungur's own mft/usn parsers need extracted files (that is the later TSK step). Full mode drops the
# filter and parses the whole file system. Names verified against the ForensicArtifacts definitions.
DISK_TRIAGE_ARTIFACTS = (
    "WindowsEventLogs,WindowsSystemRegistryFiles,WindowsUserRegistryFiles,WindowsPrefetchFiles,"
    "WindowsScheduledTasks,WindowsStartupFolders,WindowsRecycleBin,WindowsAMCacheHveFile,"
    "WindowsSearchDatabaseFile,WindowsUserJumpLists,BrowserHistory,WindowsActivitiesCacheDatabase")


def build_command(ctx, storage, workers):
    """The log2timeline command for this case. A disk image is parsed in place (image path as the source,
    all partitions, triage artifact filter unless full was chosen); everything else parses the fs/ tree."""
    parsers = LINUX_PARSERS if (ctx.info.get("os") == "linux") else PARSERS
    cmd = ["log2timeline.py", "--workers", workers, "--status_view", "none", "--unattended",
           "--parsers", parsers]
    if getattr(ctx, "format", "") == "disk":
        cmd += ["--partitions", "all"]
        if not getattr(ctx, "disk_full", False):
            cmd += ["--artifact-filters", DISK_TRIAGE_ARTIFACTS]
        source = str(ctx.zip)
    else:
        source = str(ctx.fs)
    cmd += ["--storage_file", str(storage), source]
    return cmd


def run(ctx):
    if getattr(ctx, "format", "") != "disk" and not any(ctx.fs.iterdir()):
        return "no files for Plaso"
    storage = ctx.parsed / "main.plaso"
    workers = os.environ.get("SUNGUR_WORKERS", "4")
    cmd = build_command(ctx, storage, workers)
    version = plaso_version()
    ctx.log(f"log2timeline {version}: parsing ({workers} workers)")
    t0 = time.time()
    with open(ctx.logs / "plaso.log", "w") as lf:
        p = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT, cwd=ctx.logs)
    out = (ctx.logs / "plaso.log").read_text(errors="replace")
    m = re.search(r"Number of warnings generated while extracting events: (\d+)", out)
    warnings = int(m.group(1)) if m else 0
    if p.returncode != 0 or not storage.exists():
        ctx.add_run("log2timeline", version, " ".join(cmd), t0, "failed", warnings=warnings,
                    message=f"exit code {p.returncode}")
        raise RuntimeError(f"log2timeline exit code {p.returncode}, see plaso.log")
    ctx.add_run("log2timeline", version, " ".join(cmd), t0, "ok", warnings=warnings,
                message=f"{storage.stat().st_size / 1e6:.0f} MB storage")
    return load(ctx, storage, version)


def load(ctx, storage, version):
    from plaso.storage import factory

    t0 = time.time()
    ctx.log("Loading Plaso storage into the case database")
    reader = factory.StorageFactory.CreateStorageReaderForFile(str(storage))
    hidden = set(REGISTRY.get("hidden_parsers", []))
    reg = REGISTRY.get("plaso", {})

    # pass 1: timestamps per event_data
    times = {}
    for ev in reader.GetAttributeContainers("event"):
        if ev.timestamp_desc == "Not a time":
            continue
        times.setdefault(seq(ev.GetEventDataIdentifier()), []).append((ev.timestamp_desc, ev.timestamp))
    ctx.log(f"{len(times):,} entries with timestamps; writing rows")

    # pass 2: event_data -> one JSONL file per data_type
    fs_prefix = str(ctx.fs) + "/"
    streams = {}
    nodes = {}  # data_type -> dict(fh, keys(list), timecols(list), rows)
    tl_path = ctx.parsed / "timeline.csv"
    tl_f = open(tl_path, "w", newline="")
    tl = csv.writer(tl_f)
    tl.writerow(["ts", "ts_desc", "node", "row_id"])
    skipped = total = 0
    for ed in reader.GetAttributeContainers("event_data"):
        chain = getattr(ed, "_parser_chain", "") or ""
        if chain in hidden:
            skipped += 1
            continue
        dtype = ed.data_type
        n = nodes.get(dtype)
        if n is None:
            path = ctx.parsed / f"p_{slug(dtype)}.jsonl"
            n = nodes[dtype] = {"fh": open(path, "w"), "path": path, "keys": {}, "timecols": {},
                                "rows": 0, "id": slug(dtype)}
        rid = seq(ed.GetIdentifier())
        row = {"row_id": rid}
        node_id = n["id"]
        for desc, us in times.get(rid, ()):
            iso = ts_iso(us)
            if desc not in row:
                row[desc] = iso
                n["timecols"][desc] = 1
            if iso:
                tl.writerow([iso, desc, node_id, rid])
        for k, v in ed.GetAttributes():
            if k.startswith("_") or k == "data_type" or v is None:
                continue
            row[k] = conv(v)
        if dtype == EVTX:
            evtx_enrich(row)
        sid = ed.GetEventDataStreamIdentifier()
        if sid:
            key = sid.CopyToString()
            src = streams.get(key)
            if src is None:
                st = reader.GetAttributeContainerByIdentifier("event_data_stream", sid)
                ps = getattr(st, "path_spec", None)
                loc = None
                while ps is not None and loc is None:
                    loc = getattr(ps, "location", None)
                    ps = getattr(ps, "parent", None)
                src = to_win(loc or "", fs_prefix)
                streams[key] = src
            row["source"] = src
        row["parser"] = chain
        for k in row:
            n["keys"].setdefault(k, 1)
        n["fh"].write(json.dumps(row, ensure_ascii=False) + "\n")
        n["rows"] += 1
        total += 1
        if total % 200000 == 0:
            ctx.log(f"{total:,} rows written")
    tl_f.close()
    reader.Close()
    del times

    # load into DuckDB
    ctx.log(f"Building {len(nodes)} tables from {total:,} rows")
    for dtype, n in sorted(nodes.items()):
        n["fh"].close()
        conf = reg.get(dtype, {})
        preferred = conf.get("columns", [])
        keys = list(n["keys"])
        ordered = ["row_id"] + [k for k in preferred if k in n["keys"]]
        ordered += [k for k in n["timecols"] if k not in ordered]
        ordered += [k for k in keys if k not in ordered and k not in ("source", "parser")]
        ordered += [k for k in ("source", "parser") if k in n["keys"]]
        cols = {k: ("BIGINT" if k == "row_id" else "TIMESTAMP" if k in n["timecols"] else "VARCHAR")
                for k in ordered}
        table = f"p_{slug(dtype)}"
        ctx.load_json(table, n["path"], cols)
        node_id = slug(dtype)
        ctx.add_node(node_id, conf.get("group", "Other"), conf.get("label", dtype), table,
                     f"plaso:{dtype}", columns=preferred, hide=conf.get("hide"))
        n["path"].unlink()
        if dtype == EVTX:
            add_channel_nodes(ctx, table, node_id)

    ctx.con.execute("CREATE TABLE timeline AS SELECT * FROM read_csv(" + ql(str(tl_path)) +
                    ", header=true, columns={'ts':'TIMESTAMP','ts_desc':'VARCHAR',"
                    "'node':'VARCHAR','row_id':'BIGINT'})")
    tl_path.unlink()
    ctx.add_run("plaso loader", version, "direct storage read", t0, "ok", rows=total,
                message=f"{len(nodes)} data types; {skipped:,} winreg_default rows dropped")
    return f"{total:,} rows in {len(nodes)} data types ({skipped:,} generic registry rows dropped)"


def add_channel_nodes(ctx, table, parent):
    rows = ctx.con.execute(f"SELECT channel, count(*) c FROM {qi(table)} GROUP BY channel "
                           f"ORDER BY c DESC").fetchall()
    for channel, _ in rows:
        name = channel or "(no channel)"
        view = f"v_evtx_{slug(name)}"
        cond = "channel IS NULL OR channel = ''" if not channel else f"channel = {ql(channel)}"
        ctx.con.execute(f"CREATE OR REPLACE VIEW {qi(view)} AS SELECT * FROM {qi(table)} WHERE {cond}")
        ctx.add_node(f"evtx_{slug(name)}", "Event logs", name, view, "plaso:windows:evtx:record",
                     parent=parent, hide=["Content Modification Time", "channel"])


def to_win(loc: str, fs_prefix: str) -> str:
    if loc.startswith(fs_prefix):
        rel = loc[len(fs_prefix):]
        drive, _, rest = rel.partition("/")
        if drive == "linux":  # Linux collections keep POSIX paths
            return "/" + rest
        return f"{drive}:\\" + rest.replace("/", "\\")
    return loc
