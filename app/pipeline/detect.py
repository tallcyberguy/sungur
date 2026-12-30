"""Stage 7: detections -> one `findings` table.

Sources:
  hayabusa            Sigma + Hayabusa rules on EVTX (own run)
  velociraptor:hayabusa  live Hayabusa results from the ZIP not already found by the own run
  chainsaw            Chainsaw's own EVTX rules and $MFT rules (no Sigma, avoids double hits)
  tv-rule             our SQL rules (app/rules/*.yaml)
  list:<name>         LOLRMM, LOLDrivers, signature-base filename IOCs, ThreatHunting-Keywords
  hx                  alerts the Trellix HX agent raised, from a .mans package (hits.json)
Each hit is linked back to an evidence row (node, row_id) where possible.
"""
import csv
import json
import re
import subprocess
import time
from pathlib import Path

import yaml

from .. import rulebook
from . import qi, ql

APP = Path(__file__).parent.parent
CONF = yaml.safe_load((APP / "findings.yaml").read_text())
LISTS = Path("/opt/lists")
HAYABUSA = Path("/opt/hayabusa")
CHAINSAW = Path("/opt/chainsaw")
LEVEL_MAP = {"crit": "critical", "critical": "critical", "high": "high", "med": "medium", "medium": "medium",
             "low": "low", "info": "info", "informational": "info"}
EVTX_NODE = "windows_evtx_record"
EVTX_TABLE = "p_windows_evtx_record"

STAGE_COLS = ["source", "rule_id", "rule_title", "level", "mitre", "ts", "summary", "node", "row_id",
              "evtx_source", "evtx_record", "mft_table", "mft_entry", "details", "author", "rule_group"]


class Collector:
    def __init__(self, ctx):
        self.ctx = ctx
        self.path = ctx.parsed / "findings_stage.jsonl"
        self.fh = open(self.path, "w")
        self.counts = {}
        self.settings = rulebook.settings()  # what an admin switched off or re-levelled (Administration > Rules)

    def add(self, source, title, level, ts=None, summary="", rule_id="", mitre="", node=None, row_id=None,
            evtx_source=None, evtx_record=None, mft_table=None, mft_entry=None, details=None, author="",
            group=""):
        level = LEVEL_MAP.get(str(level).lower(), "info")
        override = CONF.get("level_overrides", {}).get(source.split(":")[0], {}).get(title)
        if override:
            level = override
        tuned = self.settings.get(rulebook.finding_key(source, rule_id, title))
        if tuned and tuned["level"]:
            level = tuned["level"]
        if isinstance(mitre, (list, tuple)):
            mitre = ", ".join(str(m) for m in mitre if m)
        if isinstance(details, (dict, list)):
            details = json.dumps(details, ensure_ascii=False, default=str)
        row = dict(source=source, rule_id=rule_id or "", rule_title=title, level=level, mitre=mitre or "",
                   ts=ts, summary=(summary or "")[:1000], node=node, row_id=row_id, evtx_source=evtx_source,
                   evtx_record=None if evtx_record is None else str(evtx_record), mft_table=mft_table,
                   mft_entry=mft_entry, details=details, author=author or "", rule_group=group or "")
        self.fh.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
        self.counts[source] = self.counts.get(source, 0) + 1

    def close(self):
        self.fh.close()


def tables(ctx):
    return {n["id"]: n["table"] for n in ctx.nodes if n["table"] and n["status"] == "ok"}


def to_win(path: str, root: Path) -> str:
    prefix = str(root) + "/"
    if path.startswith(prefix):
        rel = path[len(prefix):]
        drive, _, rest = rel.partition("/")
        return f"{drive}:\\" + rest.replace("/", "\\")
    return path


def flat(d, limit=400):
    """Compact 'k=v, k=v' text from a (nested) dict."""
    out = []

    def walk(x, prefix=""):
        if isinstance(x, dict):
            for k, v in x.items():
                if k.endswith("_attributes"):
                    continue
                walk(v, k)
        elif isinstance(x, list):
            for v in x:
                walk(v, prefix)
        elif x not in (None, "", "-"):
            out.append(f"{prefix}={x}" if prefix else str(x))
    walk(d)
    return ", ".join(out)[:limit]


def run_tool(ctx, name, version, cmd, t0, out_path):
    log = ctx.logs / f"{name}.log"
    with open(log, "w") as lf:
        p = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT, cwd=ctx.logs)
    ok = p.returncode == 0 and out_path.exists()
    if not ok:
        ctx.add_run(name, version, " ".join(map(str, cmd)), t0, "failed", message=f"exit {p.returncode}, see {log.name}")
    return ok


def tool_version(tool):
    try:
        for line in Path("/opt/TOOL_VERSIONS").read_text().splitlines():
            if line.startswith(tool):
                return line.split()[1]
    except OSError:
        pass
    return "?"


# ---------------- Hayabusa ----------------

def hayabusa(ctx, col):
    logs = [p for p in ctx.fs.glob("*/Windows/System32/winevt/Logs") if p.is_dir()]
    if not logs:
        return "no EVTX"
    t0 = time.time()
    out = ctx.parsed / "hayabusa.jsonl"
    cmd = [str(HAYABUSA / "hayabusa"), "dfir-timeline", "-d", str(logs[0]), "-w", "-q", "-K", "-N", "-Q", "-U", "-O",
           "-C", "-t", "jsonl", "-p", CONF["hayabusa"].get("profile", "super-verbose"),
           "-m", CONF["hayabusa"].get("min_level", "informational"),
           "-r", str(HAYABUSA / "rules"), "-c", str(HAYABUSA / "rules" / "config"), "-o", str(out)]
    version = tool_version("hayabusa")
    if not run_tool(ctx, "hayabusa", version, cmd, t0, out):
        return "hayabusa failed"
    n = 0
    seen = set()
    with open(out) as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            n += 1
            seen.add((d.get("RuleID"), str(d.get("RecordID")), str(d.get("EventID"))))
            col.add("hayabusa", d.get("RuleTitle", "?"), d.get("Level", "info"),
                    ts=(d.get("Timestamp") or "").replace("T", " ").rstrip("Z")[:26] or None,
                    summary=f"{d.get('Channel', '')} {d.get('EventID', '')}: {flat(d.get('Details'))}",
                    rule_id=d.get("RuleID", ""), mitre=(d.get("MitreTags") or []) + (d.get("MitreTactics") or []),
                    evtx_source=to_win(d.get("EvtxFile", ""), ctx.fs), evtx_record=d.get("RecordID"),
                    details={k: d.get(k) for k in ("Details", "ExtraFieldInfo", "RuleFile", "Status", "Provider",
                                                   "Computer", "OtherTags")},
                    author=d.get("RuleAuthor", ""), group=d.get("Channel", ""))
    ctx.add_run("hayabusa", version, " ".join(cmd), t0, "ok", rows=n)
    ctx._hayabusa_seen = seen
    return f"hayabusa {n:,}"


def velo_hayabusa(ctx, col):
    t = tables(ctx).get("velo_windows_eventlogs_hayabusa_results")
    if not t:
        return ""
    seen = getattr(ctx, "_hayabusa_seen", set())
    cols = {r[0] for r in ctx.con.execute(f"DESCRIBE {qi(t)}").fetchall()}
    if not {"RuleTitle", "Level", "RecordID", "EventID"} <= cols:
        return ""
    rid = "CAST(RuleID AS VARCHAR)" if "RuleID" in cols else "NULL"
    n = 0
    for r in ctx.con.execute(f"SELECT {rid}, RuleTitle, Level, CAST(timezone('UTC', Timestamp) AS VARCHAR), Channel, EventID, "
                             f"RecordID, CAST(Details AS VARCHAR), row_id FROM {qi(t)}").fetchall():
        if (r[0], str(r[6]), str(r[5])) in seen:
            continue  # own run already has it
        n += 1
        col.add("velociraptor:hayabusa", r[1], r[2], ts=(r[3] or "")[:26] or None,
                summary=f"{r[4]} {r[5]}: {(r[7] or '')[:300]}", rule_id=r[0] or "",
                node="velo_windows_eventlogs_hayabusa_results", row_id=r[8])
    return f"velociraptor hayabusa {n:,} extra"


def velo_sigma(ctx, col):
    """Linux.Sigma.Triage: Sigma rules Velociraptor ran on the host's own logs."""
    t = tables(ctx).get("velo_linux_sigma_triage")
    if not t:
        return ""
    cols = {r[0] for r in ctx.con.execute(f"DESCRIBE {qi(t)}").fetchall()}
    if not {"Title", "Level"} <= cols:
        return ""
    get = lambda c: f"CAST({qi(c)} AS VARCHAR)" if c in cols else "NULL"
    # auditd hits carry their detail in Summary / Process / Data / User rather than Details
    extra = [c for c in ("Summary", "Process", "Data", "User") if c in cols]
    ex_sql = ", ".join(f"to_json({qi(c)})" for c in extra) or "NULL"
    n = 0
    for title, level, ts, channel, details, path, row_id, *ex in ctx.con.execute(
            f"SELECT Title, Level, {get('Timestamp')}, {get('Channel')}, {get('Details')}, {get('OSPath')}, row_id, "
            f"{ex_sql} FROM {qi(t)}").fetchall():
        n += 1
        if not details:
            parts = []
            for v in ex:
                try:
                    parts.append(flat(json.loads(v)) if v else "")
                except ValueError:
                    pass
            details = ", ".join(p for p in parts if p)
        col.add("velociraptor:sigma", title, level, ts=(ts or "").replace("T", " ")[:26] or None,
                summary=f"{channel or path or ''}: {(details or '')[:400]}", node="velo_linux_sigma_triage",
                row_id=row_id, group=channel or "")
    return f"velociraptor sigma {n:,}"


# ---------------- Chainsaw ----------------

def chainsaw(ctx, col):
    version = tool_version("chainsaw")
    msgs = []
    logs = [p for p in ctx.fs.glob("*/Windows/System32/winevt/Logs") if p.is_dir()]
    jobs = []
    if logs:
        jobs.append(("evtx", CHAINSAW / "rules" / "evtx", logs[0]))
    for mft in sorted(ctx.ntfs.glob("*/$MFT")):
        jobs.append(("mft", CHAINSAW / "rules" / "mft", mft))
    tabs = tables(ctx)
    for kind, rules, target in jobs:
        t0 = time.time()
        out = ctx.parsed / f"chainsaw_{kind}_{target.parent.name if kind == 'mft' else 'evtx'}.jsonl"
        cmd = [str(CHAINSAW / "chainsaw"), "hunt", str(rules), str(target), "--jsonl", "-q", "--skip-errors",
               "-o", str(out)]
        if not run_tool(ctx, f"chainsaw {kind}", version, cmd, t0, out):
            msgs.append(f"chainsaw {kind} failed")
            continue
        n = 0
        drive = target.parent.name
        mft_table = tabs.get("mft") or tabs.get(f"mft_{drive.lower()}")
        with open(out) as f:
            for line in f:
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                n += 1
                data = (d.get("document") or {}).get("data") or {}
                common = dict(ts=(d.get("timestamp") or "").replace("T", " ")[:26] or None,
                              author=", ".join(d.get("authors") or []), group=d.get("group", ""),
                              rule_id=d.get("id", "") or "")
                if kind == "evtx":
                    ev = data.get("Event", {})
                    sysd = ev.get("System", {})
                    body = ev.get("EventData") or ev.get("UserData") or {}
                    col.add("chainsaw", d.get("name", "?"), d.get("level", "info"),
                            summary=f"{sysd.get('Channel', '')} {sysd.get('EventID', '')}: {flat(body)}",
                            evtx_source=to_win((d.get("document") or {}).get("path", ""), ctx.fs),
                            evtx_record=sysd.get("EventRecordID"), details=body, **common)
                else:
                    path = f"{drive}:\\" + str(data.get("FullPath", "")).replace("/", "\\")
                    col.add("chainsaw", d.get("name", "?"), d.get("level", "info"),
                            summary=path + ("" if not data.get("IsDeleted") else " (deleted)"),
                            mft_table=mft_table, mft_entry=data.get("EntryId"),
                            details={k: data.get(k) for k in ("FullPath", "FileSize", "StandardInfoCreated",
                                                              "FileNameCreated", "IsDeleted", "DataStreams")},
                            **common)
        ctx.add_run(f"chainsaw {kind}", version, " ".join(cmd), t0, "ok", rows=n)
        msgs.append(f"chainsaw {kind} {n:,}")
    return ", ".join(msgs)


# ---------------- own SQL rules ----------------

def own_rules(ctx, col):
    t0 = time.time()
    tabs = tables(ctx)
    n = ran = bad = 0
    for rule, group, custom in rulebook.tv_rules():
        node = rule["node"]
        table = tabs.get(node) or tabs.get(f"{node}_c")
        if not table:
            continue
        ran += 1
        try:
            if custom:  # typed in the UI: checked again here, this is the process that can see /data
                rulebook.check_sql(rule)
                sql = rulebook.compose(rule, table.replace('"', '""'))
            else:
                sql = (f"SELECT row_id, {rule.get('time', 'NULL')} AS ts, {rule.get('summary', 'NULL')} AS s "
                       f"FROM {qi(table)} WHERE {rule['where']}")
            rows = ctx.con.execute(sql).fetchall()
        except Exception as e:
            bad += 1
            ctx.log(f"rule {rule['id']} failed: {e}", progress=False)
            continue
        for row_id, ts, s in rows:
            n += 1
            col.add("tv-rule", rule["title"], rule.get("level", "medium"), ts=ts, summary=str(s or ""),
                    rule_id=rule["id"], mitre=rule.get("mitre", []), node=node, row_id=row_id,
                    author="Sungur (custom)" if custom else "Sungur", group=group)
    ctx.add_run("own rules", "tv 0.2", f"{ran} rules", t0, "ok" if not bad else "failed", rows=n, warnings=bad)
    return f"rules {n:,}"


# ---------------- Trellix HX alerts (.mans) ----------------

HX_LEVEL = {"EXD": "critical", "MAL": "high", "IOC": "high"}


def hx_alerts(ctx, col):
    """hits.json from a .mans: one finding per alert, linked to its event in the agent's event buffer."""
    tabs = tables(ctx)
    if not tabs.get("hx_hits"):
        return ""
    t0 = time.time()
    con = ctx.con
    links = {}
    for node, in con.execute("SELECT DISTINCT evidence_node FROM hx_hits WHERE evidence_node IS NOT NULL").fetchall():
        t = tabs.get(node)
        if not t or "uid" not in {c[0] for c in con.execute(f"DESCRIBE {qi(t)}").fetchall()}:
            continue
        for hid, rid in con.execute(f"SELECT h.row_id, min(x.row_id) FROM hx_hits h JOIN {qi(t)} x "
                                    f"ON x.uid = h.event_id WHERE h.evidence_node = ? GROUP BY 1", [node]).fetchall():
            links[hid] = (node, rid)
    n = 0
    for rid, ts, threat, cat, source, res, etype, summary, desc in con.execute(
            "SELECT row_id, event_at, threat, category, source, resolution, event_type, summary, description "
            "FROM hx_hits ORDER BY row_id").fetchall():
        node, row = links.get(rid, ("hx_hits", rid))
        n += 1
        col.add("hx", threat or f"HX {source or 'alert'}", HX_LEVEL.get((source or "").upper(), "high"), ts=ts,
                summary=summary or etype or "", rule_id=source or "", node=node, row_id=row,
                details={"category": cat, "resolution": res, "event_type": etype, "description": (desc or "")[:500],
                         "hx_hits_row": rid}, author=f"Trellix HX ({cat})" if cat else "Trellix HX", group=source or "")
    ctx.add_run("HX alerts", "tv 0.1", "hits.json", t0, "ok", rows=n, message=f"{len(links)} linked to agent events")
    return f"HX alerts {n}"


# ---------------- reference lists ----------------

def list_version():
    try:
        return (LISTS / "VERSION").read_text().strip()
    except OSError:
        return "?"


def lolrmm(ctx, col):
    f = LISTS / "lolrmm.json"
    if not f.exists():
        return ""
    t0 = time.time()
    tabs = tables(ctx)
    con = ctx.con
    names = {}
    for tool in json.loads(f.read_text()):
        pes = (tool.get("Details") or {}).get("PEMetadata") or []
        for pe in pes if isinstance(pes, list) else [pes]:
            for k in ("Filename", "OriginalFileName"):
                v = str((pe or {}).get(k) or "").strip().lower()
                if v.endswith(".exe") and len(v) > 5:
                    names.setdefault(v, tool.get("Name", "?"))
    # names that exist under C:\Windows on this host are Windows binaries (dwm.exe, svchost.exe, mstsc.exe ...)
    mft = tabs.get("mft") or tabs.get("mft_c")
    if mft:
        win = {r[0] for r in con.execute(f"SELECT DISTINCT lower(name) FROM {qi(mft)} WHERE ext = 'exe' "
                                         f"AND starts_with(lower(path), 'c:\\windows\\')").fetchall()}
        names = {k: v for k, v in names.items() if k not in win}
    else:  # no $MFT: learn Windows binary names from paths under C:\Windows in other artifacts
        win = set()
        for node, col_ in (("windows_registry_appcompatcache", "path"), ("windows_registry_amcache", "full_path"),
                           ("windows_registry_service", "image_path")):
            t = tabs.get(node)
            if not t:
                continue
            try:
                win |= {r[0] for r in con.execute(
                    f"SELECT DISTINCT lower(regexp_extract({qi(col_)}, '([^\\\\\"]+\\.exe)', 1)) FROM {qi(t)} "
                    f"WHERE regexp_matches(lower({qi(col_)}), '(^|\\\\|%)(c:\\\\windows|systemroot|windir)(\\\\|%)')").fetchall()
                        if r[0]}
            except Exception:
                pass
        names = {k: v for k, v in names.items() if k not in win}
    con.execute("CREATE OR REPLACE TEMP TABLE rmm_names(name VARCHAR, tool VARCHAR)")
    con.executemany("INSERT INTO rmm_names VALUES (?, ?)", list(names.items()))
    n = 0
    checks = [
        ("mft", mft, "lower(t.name)", "t.path", "t.si_created",
         "t.ext = 'exe' AND NOT starts_with(lower(t.path), 'c:\\windows\\')"),
        ("windows_registry_amcache", tabs.get("windows_registry_amcache"), "lower(t.file_name)", "t.full_path",
         't."Link Time"', "NOT starts_with(lower(t.full_path), 'c:\\windows\\')"),
        ("windows_registry_service", tabs.get("windows_registry_service"),
         "lower(regexp_extract(t.image_path, '([^\\\\\"]+\\.exe)', 1))", "t.name || ' → ' || t.image_path",
         't."Content Modification Time"', "TRUE"),
        ("windows_registry_bam", tabs.get("windows_registry_bam"), "lower(regexp_extract(t.path, '([^\\\\]+)$', 1))",
         "t.path", 't."Last Time Executed"', "TRUE"),
    ]
    for node, table, key, summ, ts, cond in checks:
        if not table:
            continue
        for row_id, s, tsv, tool in con.execute(
                f"SELECT t.row_id, {summ}, {ts}, r.tool FROM {qi(table)} t JOIN rmm_names r ON {key} = r.name "
                f"WHERE {cond}").fetchall():
            n += 1
            col.add("list:lolrmm", f"RMM tool: {tool}", "medium", ts=tsv, summary=s, node=node, row_id=row_id,
                    mitre=["T1219"], author="LOLRMM (magicsword-io)", group="RMM")
    ctx.add_run("LOLRMM", list_version(), f"{len(names)} executable names", t0, "ok", rows=n)
    return f"lolrmm {n}"


def loldrivers(ctx, col):
    f = LISTS / "loldrivers.json"
    table = tables(ctx).get("windows_registry_amcache")
    if not f.exists() or not table:
        return ""
    t0 = time.time()
    sha = {}
    for e in json.loads(f.read_text()):
        cat = str(e.get("Category") or "")
        for s in e.get("KnownVulnerableSamples") or []:
            if s.get("SHA1"):
                sha[s["SHA1"].lower()] = (cat, s.get("Filename") or s.get("OriginalFilename") or "")
    n = 0
    for row_id, path, fid, ts in ctx.con.execute(
            f'SELECT row_id, full_path, file_identifier, "Link Time" FROM {qi(table)} '
            f"WHERE file_identifier IS NOT NULL").fetchall():
        hit = sha.get(str(fid).lower()[-40:])
        if hit:
            n += 1
            col.add("list:loldrivers", f"Known {hit[0] or 'vulnerable driver'}: {hit[1]}",
                    "critical" if "malicious" in hit[0].lower() else "high", ts=ts, summary=path,
                    node="windows_registry_amcache", row_id=row_id, mitre=["T1068", "T1014"],
                    author="LOLDrivers (magicsword-io)", group="Drivers")
    ctx.add_run("LOLDrivers", list_version(), f"{len(sha)} SHA1", t0, "ok", rows=n)
    return f"loldrivers {n}"


def signature_base(ctx, col):
    f = LISTS / "filename-iocs.txt"
    if not f.exists():
        return ""
    t0 = time.time()
    min_score = CONF.get("lists", {}).get("signature_base_min_score", 50)
    con = ctx.con
    iocs, dropped = [], 0
    for line in f.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(";")
        try:
            score = int(parts[1])
        except (IndexError, ValueError):
            continue
        if score < min_score:
            continue
        try:
            rx = re.compile(parts[0], re.I)
            fp = re.compile(parts[2], re.I) if len(parts) > 2 and parts[2] else None
            con.execute("SELECT regexp_matches('', ?)", [parts[0]])  # RE2 must accept it too
        except Exception:
            dropped += 1
            continue
        iocs.append((parts[0], rx, score, fp))
    tabs = tables(ctx)
    targets = [(tabs.get("mft") or tabs.get("mft_c"), "mft", "path", "si_created"),
               (tabs.get("windows_registry_amcache"), "windows_registry_amcache", "full_path", '"Link Time"'),
               (tabs.get("windows_registry_appcompatcache"), "windows_registry_appcompatcache", "path",
                '"File Last Modification Time"')]
    n = 0
    for table, node, pcol, tcol in targets:
        if not table:
            continue
        hits = {}
        for i in range(0, len(iocs), 150):
            chunk = iocs[i:i + 150]
            big = "(?i)" + "|".join(f"(?:{p})" for p, _, _, _ in chunk)
            try:
                rows = con.execute(f"SELECT row_id, {qi(pcol)}, {tcol} FROM {qi(table)} "
                                   f"WHERE regexp_matches({qi(pcol)}, ?)", [big]).fetchall()
            except Exception:
                rows = []
                for p, _, _, _ in chunk:  # chunk too large for RE2: one by one
                    try:
                        rows += con.execute(f"SELECT row_id, {qi(pcol)}, {tcol} FROM {qi(table)} "
                                            f"WHERE regexp_matches({qi(pcol)}, ?)", ["(?i)" + p]).fetchall()
                    except Exception:
                        pass
            for row_id, path, ts in rows:
                for p, rx, score, fp in chunk:
                    if rx.search(path or "") and not (fp and fp.search(path or "")):
                        best = hits.get(row_id)
                        if not best or score > best[2]:
                            hits[row_id] = (path, ts, score, p)
        for row_id, (path, ts, score, p) in hits.items():
            n += 1
            level = "high" if score >= 80 else "medium" if score >= 60 else "low"
            col.add("list:signature-base", f"Filename IOC (score {score})", level, ts=ts, summary=path,
                    node=node, row_id=row_id, details={"regex": p, "score": score},
                    author="Florian Roth / signature-base (DRL 1.1)", group="Filename IOC")
    ctx.add_run("signature-base filename IOCs", list_version(), f"{len(iocs)} regexes (score >= {min_score})",
                t0, "ok", rows=n, warnings=dropped, message=f"{dropped} regexes not RE2-compatible")
    return f"signature-base {n}"


def keywords(ctx, col):
    files = [(LISTS / "offensive_tool_keyword.csv", "offensive", "medium"),
             (LISTS / "greyware_tool_keyword.csv", "greyware", "low")]
    if not any(p.exists() for p, _, _ in files):
        return ""
    t0 = time.time()
    lc = CONF.get("lists", {})
    min_len = lc.get("keyword_min_length", 6)
    ignore = {str(x).lower() for x in lc.get("keyword_ignore", [])}
    plain = re.compile(r"^[\w.\-]+$")
    con = ctx.con
    rows = []
    for path, kind, level in files:
        if not path.exists():
            continue
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            for r in csv.DictReader(fh):
                kw = (r.get("keyword") or "").strip()
                core = kw.replace("*", "").strip()
                if len(core) < min_len or core.lower() in ignore:
                    continue
                if kind == "greyware" and lc.get("keyword_skip_plain_greyware", True) and plain.match(core):
                    continue
                pat = kw.replace("!", "!!").replace("%", "!%").replace("_", "!_").replace("*", "%")
                rows.append((pat, kind, level, r.get("metadata_tool") or "?",
                             r.get("metadata_tool_techniques") or "", kw))
    con.execute("CREATE OR REPLACE TEMP TABLE kw(pat VARCHAR, kind VARCHAR, level VARCHAR, tool VARCHAR, "
                "mitre VARCHAR, keyword VARCHAR)")
    con.executemany("INSERT INTO kw VALUES (?,?,?,?,?,?)", rows)
    tabs = tables(ctx)
    texts = []
    if tabs.get("ps_history"):
        texts.append(f"SELECT 'ps_history' node, row_id, command txt, NULL::TIMESTAMP ts FROM {qi(tabs['ps_history'])}")
    if tabs.get("tasks_xml"):
        texts.append(f"SELECT 'tasks_xml', row_id, task_path || ' ' || command || ' ' || arguments, "
                     f"try_cast(left(registration_date, 19) AS TIMESTAMP) FROM {qi(tabs['tasks_xml'])}")
    if tabs.get("windows_registry_service"):
        texts.append(f"SELECT 'windows_registry_service', row_id, coalesce(image_path, '') || ' ' || "
                     f"coalesce(service_dll, ''), \"Content Modification Time\" "
                     f"FROM {qi(tabs['windows_registry_service'])}")
    if tabs.get("windows_registry_run"):
        texts.append(f"SELECT 'windows_registry_run', row_id, entries, \"Content Modification Time\" "
                     f"FROM {qi(tabs['windows_registry_run'])}")
    if tabs.get("hx_sai_processevent"):  # Trellix HX event buffer and persistence audit (.mans)
        texts.append(f"SELECT 'hx_sai_processevent', row_id, processCmdLine, timestamp "
                     f"FROM {qi(tabs['hx_sai_processevent'])} WHERE processCmdLine IS NOT NULL")
    if tabs.get("hx_persistence_persistenceitem"):
        pcols = {c[0] for c in con.execute(f"DESCRIBE {qi(tabs['hx_persistence_persistenceitem'])}").fetchall()}
        parts = [c for c in ("FilePath", "RegText", "arguments", "ServicePath", "serviceDLL") if c in pcols]
        if parts:
            texts.append(f"SELECT 'hx_persistence_persistenceitem', row_id, concat_ws(' ', {', '.join(qi(c) for c in parts)}), "
                         f"NULL::TIMESTAMP FROM {qi(tabs['hx_persistence_persistenceitem'])}")
    if tabs.get("hx_tasks_taskitem") and {"Name", "ActionList"} <= {
            c[0] for c in con.execute(f"DESCRIBE {qi(tabs['hx_tasks_taskitem'])}").fetchall()}:
        texts.append(f"SELECT 'hx_tasks_taskitem', row_id, concat_ws(' ', Name, ActionList), NULL::TIMESTAMP "
                     f"FROM {qi(tabs['hx_tasks_taskitem'])}")
    if not texts:
        return ""
    con.execute("CREATE OR REPLACE TEMP TABLE kw_text AS " + " UNION ALL ".join(texts))
    n = 0
    hits = con.execute("SELECT t.node, t.row_id, t.txt, t.ts, k.kind, k.level, k.tool, k.mitre, k.keyword "
                       "FROM kw_text t JOIN kw k ON t.txt ILIKE k.pat ESCAPE '!' "
                       "QUALIFY row_number() OVER (PARTITION BY t.node, t.row_id, k.tool ORDER BY length(k.pat) DESC) = 1"
                       ).fetchall()
    for node, row_id, txt, ts, kind, level, tool, mitre, kw in hits:
        n += 1
        col.add("list:keywords", f"{kind.capitalize()} tool keyword: {tool}", level, ts=ts, summary=(txt or "")[:400],
                node=node, row_id=row_id, mitre=[m.strip() for m in mitre.split(" - ") if m.strip()],
                details={"keyword": kw}, author="mthcht/ThreatHunting-Keywords", group=kind)
    ctx.add_run("ThreatHunting-Keywords", list_version(), f"{len(rows):,} keywords", t0, "ok", rows=n)
    return f"keywords {n}"


# ---------------- timeline display table ----------------

TL_SKIP = {"row_id", "source", "parser", "offset", "key_path", "strings", "xml_string"}


def build_timeline(ctx):
    """tl: one row per (time, artifact row), with a text summary and the strongest finding on that row."""
    con = ctx.con
    if not con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = 'timeline'").fetchone()[0]:
        return "no timeline"
    t0 = time.time()
    meta = {n["id"]: n for n in ctx.nodes}
    parts = []
    for (node,) in con.execute("SELECT DISTINCT node FROM timeline").fetchall():
        n = meta.get(node)
        if not n or not n.get("table"):
            continue
        table = n["table"]
        desc = con.execute(f"DESCRIBE {qi(table)}").fetchall()
        types = {c[0]: c[1] for c in desc}
        if node == EVTX_NODE:
            sub = "x.channel"
            summ = ("CAST(x.event_identifier AS VARCHAR) || ' ' || coalesce(x.source_name, '') || ': ' || "
                    "left(coalesce(CAST(x.event_data AS VARCHAR), ''), 400)")
        else:
            order = [c for c in json.loads(n.get("columns") or "[]") if c in types] + [c for c in types]
            cols = []
            for c in order:
                if c in cols or c in TL_SKIP or "TIMESTAMP" in types[c] or c.endswith("_time") or c.endswith("_date"):
                    continue
                cols.append(c)
                if len(cols) == 5:
                    break
            sub = "NULL"
            summ = "concat_ws(' · ', " + ", ".join(f"left(CAST(x.{qi(c)} AS VARCHAR), 200)" for c in cols) + ")" \
                if cols else "''"
        parts.append(f"SELECT t.ts, t.descs, t.node, t.row_id, {ql(n['group'])} AS grp, {sub} AS sub, {summ} AS summary "
                     f"FROM t JOIN {qi(table)} x ON x.row_id = t.row_id WHERE t.node = {ql(node)}")
    tabs = tables(ctx)
    mft = tabs.get("mft")
    if mft:  # file creation times ($SI) from the MFT; off by default in the UI
        parts.append(f"SELECT si_created, '$SI created', 'mft', row_id, 'File system', "
                     f"CASE WHEN in_use THEN 'file' ELSE 'deleted file' END, "
                     f"path || CASE WHEN si_before_fn THEN '  [$SI < $FN]' ELSE '' END "
                     f"FROM {qi(mft)} WHERE NOT is_dir AND si_created IS NOT NULL")
    con.execute("DROP TABLE IF EXISTS tl")
    con.execute(f"""
        CREATE TABLE tl AS
        WITH t AS (SELECT ts, string_agg(DISTINCT ts_desc, ', ') AS descs, node, row_id
                   FROM timeline WHERE ts IS NOT NULL GROUP BY ts, node, row_id),
        u AS ({" UNION ALL ".join(parts)}),
        f AS (SELECT node, row_id, count(*) AS fcount,
                     min(CASE level WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
                                    WHEN 'low' THEN 4 ELSE 5 END) AS frank
              FROM findings WHERE NOT suppressed AND row_id IS NOT NULL GROUP BY 1, 2)
        SELECT u.*, coalesce(f.fcount, 0) AS fcount,
               CASE f.frank WHEN 1 THEN 'critical' WHEN 2 THEN 'high' WHEN 3 THEN 'medium'
                            WHEN 4 THEN 'low' WHEN 5 THEN 'info' END AS flevel
        FROM u LEFT JOIN f ON f.node = u.node AND f.row_id = u.row_id
        ORDER BY u.ts, u.node, u.row_id
    """)
    n = con.execute("SELECT count(*) FROM tl").fetchone()[0]
    ctx.add_run("timeline", "tv 0.2", "dedupe + summaries", t0, "ok", rows=n)
    return f"timeline {n:,} rows"


# ---------------- assemble ----------------

def suppressed_sql():
    conds = []
    for s in CONF.get("suppress", []):
        parts = []
        if s.get("source_prefix"):
            parts.append(f"starts_with(source, {ql(s['source_prefix'])})")
        if s.get("title"):
            parts.append(f"rule_title = {ql(s['title'])}")
        if s.get("title_regex"):
            parts.append(f"regexp_matches(rule_title, {ql(s['title_regex'])})")
        if parts:
            conds.append("(" + " AND ".join(parts) + ")")
    return rulebook.suppressed_sql(" OR ".join(conds) or "FALSE", rulebook.settings())


def run(ctx):
    col = Collector(ctx)
    msgs = []
    for fn in (hx_alerts, hayabusa, velo_hayabusa, velo_sigma, chainsaw, own_rules, lolrmm, loldrivers, signature_base, keywords):
        try:
            m = fn(ctx, col)
            if m:
                msgs.append(m)
        except Exception as e:  # one detector failing must not lose the others
            ctx.log(f"{fn.__name__} failed: {e}", progress=False)
            ctx.warnings.append(f"detect/{fn.__name__}: {e}")
            msgs.append(f"{fn.__name__} failed")
        ctx.log(", ".join(msgs))
    col.close()
    con = ctx.con
    types = {c: "VARCHAR" for c in STAGE_COLS}
    types.update(ts="TIMESTAMP", row_id="BIGINT", mft_entry="BIGINT")
    cols = "{" + ",".join(f"{ql(k)}: {ql(v)}" for k, v in types.items()) + "}"
    con.execute(f"CREATE TEMP TABLE fs AS SELECT * FROM read_json({ql(str(col.path))}, "
                f"format='newline_delimited', columns={cols})")
    tabs = tables(ctx)
    evtx = tabs.get(EVTX_NODE)
    evtx_join = (f"LEFT JOIN (SELECT source es, CAST(record_number AS VARCHAR) er, min(row_id) erid FROM {qi(evtx)} "
                 f"GROUP BY 1, 2) e ON f.node IS NULL AND f.evtx_source = e.es AND f.evtx_record = e.er"
                 if evtx else "LEFT JOIN (SELECT NULL es, NULL er, NULL::BIGINT erid) e ON FALSE")
    mft_tables = sorted({r[0] for r in con.execute("SELECT DISTINCT mft_table FROM fs WHERE mft_table IS NOT NULL").fetchall()})
    mft_union = " UNION ALL ".join(f"SELECT {ql(t)} mt, entry, min(row_id) mrid FROM {qi(t)} GROUP BY 1, 2"
                                   for t in mft_tables) or "SELECT NULL mt, NULL::BIGINT entry, NULL::BIGINT mrid"
    mft_node = {t: n for n, t in tabs.items() if t in mft_tables}
    node_case = "CASE " + " ".join(f"WHEN f.mft_table = {ql(t)} THEN {ql(n)}" for t, n in mft_node.items()) + " END" \
        if mft_node else "NULL"
    con.execute(f"""
        CREATE TABLE findings AS
        SELECT row_number() OVER (ORDER BY f.ts NULLS LAST) AS finding_id,
               f.source, f.rule_id, f.rule_title, f.level, f.mitre, f.ts, f.summary,
               coalesce(f.node, CASE WHEN e.erid IS NOT NULL THEN {ql(EVTX_NODE)} END,
                        CASE WHEN m.mrid IS NOT NULL THEN {node_case} END) AS node,
               coalesce(f.row_id, e.erid, m.mrid) AS row_id,
               f.details, f.author, f.rule_group,
               ({suppressed_sql()}) AS suppressed
        FROM fs f
        {evtx_join}
        LEFT JOIN ({mft_union}) m ON f.mft_table = m.mt AND f.mft_entry = m.entry
    """)
    col.path.unlink()
    stats = con.execute("SELECT level, count(*) FILTER (WHERE NOT suppressed), count(*) FROM findings "
                        "GROUP BY 1").fetchall()
    ctx.info["findings"] = {lvl: {"visible": v, "total": t} for lvl, v, t in stats}
    linked = con.execute("SELECT count(*) FILTER (WHERE row_id IS NOT NULL), count(*) FROM findings").fetchone()
    ctx.info["findings_linked"] = {"linked": linked[0], "total": linked[1]}
    try:
        msgs.append(build_timeline(ctx))
    except Exception as e:
        ctx.log(f"timeline failed: {e}", progress=False)
        ctx.warnings.append(f"detect/timeline: {e}")
    ctx.info["detection_versions"] = {"tools": Path("/opt/TOOL_VERSIONS").read_text().split("\n")
                                      if Path("/opt/TOOL_VERSIONS").exists() else [], "lists": list_version()}
    return f"{linked[1]:,} findings ({linked[0]:,} linked to evidence): " + ", ".join(msgs)
