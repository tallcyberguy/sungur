"""Volatility 3 over a raw memory image.

Runs one Volatility plugin per subprocess (`vol -r jsonl`), loads each result as an evidence-tree node
under an existing group with a "(memory)" label, and feeds process / connection times into the shared
timeline. No-op unless the case is a memory image. Mirrors the .mans load/add_node loop.

Volatility and its ISF symbol packs live in the worker image; the binary is `vol` on PATH (override
with SUNGUR_VOL, e.g. for a host run during development).
"""
import json
import os
import re
import subprocess
import time

from . import ql, qi, slug

VOL = os.environ.get("SUNGUR_VOL", "vol")
TIMEOUT = int(os.environ.get("SUNGUR_VOL_TIMEOUT", "1800"))  # seconds, per plugin
TL_FLOOR = "2000-01-01"  # drop zeroed FILETIMEs (1601) and epoch zeros from the timeline
_VER_RE = re.compile(r"Volatility 3 Framework ([\d.]+)")

# (plugin, node id, existing group, label, columns kept in order, time columns cast to TIMESTAMP).
PLUGINS = [
    ("windows.info.Info", "mem_info", "System", "OS info (memory)",
     ["Variable", "Value"], []),
    ("windows.pslist.PsList", "mem_pslist", "Execution", "Processes (memory)",
     ["PID", "PPID", "ImageFileName", "Threads", "Handles", "SessionId", "Wow64", "CreateTime", "ExitTime"],
     ["CreateTime", "ExitTime"]),
    ("windows.psscan.PsScan", "mem_psscan", "Execution", "Processes, carved (memory)",
     ["PID", "PPID", "ImageFileName", "Threads", "Handles", "SessionId", "Wow64", "CreateTime", "ExitTime"],
     ["CreateTime", "ExitTime"]),
    ("windows.pstree.PsTree", "mem_pstree", "Execution", "Process tree (memory)",
     ["PID", "PPID", "ImageFileName", "CreateTime", "ExitTime", "Audit", "Cmd", "Path"],
     ["CreateTime", "ExitTime"]),
    ("windows.cmdline.CmdLine", "mem_cmdline", "Execution", "Process command lines (memory)",
     ["PID", "Process", "Args"], []),
    ("windows.netscan.NetScan", "mem_netscan", "Network", "Network connections, carved (memory)",
     ["Proto", "LocalAddr", "LocalPort", "ForeignAddr", "ForeignPort", "State", "PID", "Owner", "Created"],
     ["Created"]),
    ("windows.netstat.NetStat", "mem_netstat", "Network", "Network connections (memory)",
     ["Proto", "LocalAddr", "LocalPort", "ForeignAddr", "ForeignPort", "State", "PID", "Owner", "Created"],
     ["Created"]),
    ("windows.malfind.Malfind", "mem_malfind", "Execution", "Injected / RWX memory (malfind)",
     ["PID", "Process", "Start VPN", "End VPN", "Tag", "Protection", "CommitCharge", "PrivateMemory", "Notes", "Disasm"],
     []),
    ("windows.svcscan.SvcScan", "mem_svcscan", "Persistence", "Services (memory)",
     ["PID", "Start", "State", "Type", "Name", "Display", "Binary", "Binary (Registry)", "Dll"], []),
    ("windows.registry.hashdump.Hashdump", "mem_hashdump", "Accounts", "Local account hashes (memory)",
     ["User", "rid", "lmhash", "nthash"], []),
    # Volatility's own malware-detection plugins (vol >= 2.8): the plugin is the rule. hollowprocesses,
    # suspicious_threads and svcdiff emit only suspicious rows; ghosting/ldrmodules/psxview list all and
    # are filtered by the rules in memory.yaml (psxview is reference only, no rule).
    ("windows.hollowprocesses.HollowProcesses", "mem_hollowprocesses", "Execution", "Hollowed processes (memory)",
     ["PID", "Process", "Notes"], []),
    ("windows.processghosting.ProcessGhosting", "mem_processghosting", "Execution", "Process ghosting (memory)",
     ["PID", "Process", "Path", "DeletePending", "DeleteOnClose", "Base"], []),
    ("windows.suspicious_threads.SuspiciousThreads", "mem_suspicious_threads", "Execution", "Suspicious threads (memory)",
     ["PID", "Process", "TID", "Address", "VAD Path", "Note"], []),
    ("windows.ldrmodules.LdrModules", "mem_ldrmodules", "Execution", "Module link state / unlinked DLLs (memory)",
     ["Pid", "Process", "Base", "InLoad", "InInit", "InMem", "MappedPath"], []),
    ("windows.psxview.PsXView", "mem_psxview", "Execution", "Process cross-view (memory)",
     ["PID", "Name", "pslist", "psscan", "thrdscan", "csrss", "Exit Time"], []),
    ("windows.svcdiff.SvcDiff", "mem_svcdiff", "Persistence", "Services hidden from the API (svcdiff)",
     ["PID", "Name", "Display", "State", "Start", "Binary", "Binary (Registry)", "Dll"], []),
]


def _run_plugin(ctx, plugin):
    """Run one Volatility plugin; return the path to its (blank-line-stripped) JSONL, or None."""
    out = ctx.parsed / f"{slug(plugin)}.jsonl"
    t0 = time.time()
    try:
        proc = subprocess.run([VOL, "-q", "-r", "jsonl", "-f", str(ctx.zip), plugin],
                              capture_output=True, text=True, timeout=TIMEOUT, cwd=ctx.logs)
    except subprocess.TimeoutExpired:
        ctx.add_run("volatility3", ctx.__dict__.get("_vol_ver", ""), plugin, t0, "timeout")
        ctx.warnings.append(f"{plugin}: timed out after {TIMEOUT}s")
        return None
    m = _VER_RE.search(proc.stderr or "")
    if m:
        ctx._vol_ver = m.group(1)
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    out.write_text("\n".join(lines))
    err_tail = (proc.stderr.strip().splitlines() or [""])[-1]
    ctx.add_run("volatility3", ctx.__dict__.get("_vol_ver", ""), plugin, t0,
                "ok" if proc.returncode == 0 else "error", rows=len(lines),
                message=("" if proc.returncode == 0 else err_tail)[:300])
    if proc.returncode != 0 and not lines:
        ctx.warnings.append(f"{plugin}: {err_tail or 'failed'}")
        return None
    return out


def _load_node(ctx, node, path, cols, times):
    """Load a plugin's JSONL into table `node` (row_id + the listed columns, times cast). Row count or 0."""
    con = ctx.con
    rows = []
    for ln in path.read_text().splitlines():
        if not ln.strip():
            continue
        try:
            d = json.loads(ln)
        except ValueError:
            continue
        rows.append([None if d.get(c) is None else str(d.get(c)) for c in cols])
    if not rows:
        return 0
    raw = f"{node}__raw"
    coldefs = ", ".join(f"{qi(c)} VARCHAR" for c in cols)
    con.execute(f"DROP TABLE IF EXISTS {qi(raw)}")
    con.execute(f"CREATE TABLE {qi(raw)}(row_id BIGINT, {coldefs})")
    con.executemany(f"INSERT INTO {qi(raw)} VALUES({','.join(['?'] * (len(cols) + 1))})",
                    [[i + 1, *r] for i, r in enumerate(rows)])
    sel = ["row_id"]
    for c in cols:
        if c in times:
            sel.append(f"try_cast(replace(replace({qi(c)}, 'T', ' '), 'Z', '') AS TIMESTAMP) AS {qi(c)}")
        else:
            sel.append(qi(c))
    con.execute(f"DROP TABLE IF EXISTS {qi(node)}")
    con.execute(f"CREATE TABLE {qi(node)} AS SELECT {', '.join(sel)} FROM {qi(raw)}")
    con.execute(f"DROP TABLE {qi(raw)}")
    for c in times:
        con.execute(f"INSERT INTO timeline SELECT {qi(c)}, {ql(c + ' · ' + node)}, {ql(node)}, row_id "
                    f"FROM {qi(node)} WHERE {qi(c)} > TIMESTAMP '{TL_FLOOR}'")
    return len(rows)


def _set_host(ctx):
    """Read mem_info (windows.info) to fill the OS release string, if it loaded."""
    try:
        kv = dict(ctx.con.execute('SELECT "Variable", "Value" FROM mem_info').fetchall())
    except Exception:
        return
    release = " ".join(x for x in (kv.get("NtProductType"), kv.get("NTBuildLab")) if x)
    if release:
        ctx.info.setdefault("host", {})["release"] = release


def run(ctx):
    if getattr(ctx, "format", "") != "memory":
        return ""
    ctx.con.execute("CREATE TABLE IF NOT EXISTS timeline(ts TIMESTAMP, ts_desc VARCHAR, "
                    "node VARCHAR, row_id BIGINT)")
    loaded = 0
    for plugin, node, group, label, cols, times in PLUGINS:
        ctx.log(f"running {plugin}")
        path = _run_plugin(ctx, plugin)
        n = _load_node(ctx, node, path, cols, times) if path else 0
        if n:
            ctx.add_node(node, group, label, node, f"volatility3:{plugin}", columns=cols[:8])
            loaded += 1
        else:
            ctx.add_node(node, group, label, "", f"volatility3:{plugin}", status="empty")
    _set_host(ctx)
    return f"Volatility 3 {ctx.__dict__.get('_vol_ver', '')}: {loaded}/{len(PLUGINS)} modules loaded".strip()
