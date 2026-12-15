"""File hashes of a case for threat intel: which to look up first, and which rows become findings.

A case can hold tens of thousands of hashes (every executable on a Linux host, every file an HX agent saw
written) and a free VirusTotal key allows 500 lookups a day, so candidates are ranked:
  tier 0  the row already has a finding (a rule already found it interesting)
  tier 1  running or networked processes, and the agents' own detections
  tier 2  execution and persistence evidence (Amcache, HX persistence)
  tier 3  everything else that is executable (Linux exec hashes, HX file writes of executables)
Inside a tier, files outside the standard system folders go first.

Findings are not written into the case database (the web side opens it read-only and a re-parse rebuilds it).
They are derived on read from the shared cache: every row whose hash VirusTotal calls malicious is a finding,
so a hash found malicious while working one case shows up in every other case that has it.
"""
import json
import re
import threading

from . import ti

# table, hash columns (preferred first), path columns, extra WHERE, tier
SOURCES = [
    ("r_windows_network_netstatenriched_netstat", ["Hash"], ["Path", "Name"], "", 1),
    ("r_linux_network_netstatenriched", ["Hash"], ["Exe", "Path", "Name"], "", 1),
    ("r_linux_sys_pslist", ["Hash", "Sha256", "SHA256", "Sha1", "SHA1", "Md5", "MD5"], ["Exe", "Path", "Name"], "", 1),
    ("r_windows_sys_pslist", ["Hash", "SHA256", "SHA1", "MD5"], ["Exe", "Path", "Name"], "", 1),
    ("hx_sai_processevent", ["md5"], ["processPath", "process"], "", 1),
    ("hx_processes_api_processitem", ["md5sum", "md5"], ["path", "name"], "", 1),
    ("r_detectraptor_windows_detection_amcache", ["SHA1"], ["OSPath", "FileName"], "", 1),
    ("r_detectraptor_windows_detection_binaryrename", ["Hash"], ["OSPath", "FileName"], "", 1),
    ("r_detectraptor_windows_detection_hijacklibsmft", ["DllHash"], ["OSPath", "FileName"], "", 1),
    ("p_windows_registry_amcache", ["__amcache__"], ["full_path", "file_name"], "", 2),
    ("hx_persistence_persistenceitem", ["md5sum", "serviceDLLmd5sum", "pathmd5sum"], ["path", "FilePath", "serviceDLL"], "", 2),
    ("r_windows_triage_targets_uploads", ["SourceFileSha256"], ["SourceFile", "OSPath"], "", 3),
    ("l_exec_hashes", ["sha256", "sha1", "md5"], ["path"], "", 3),
    ("hx_sai_filewriteevent", ["md5"], ["fullPath", "filePath", "fileName"], "__exec_ext__", 3),
]
EXEC_EXT = r"\.(exe|dll|sys|scr|com|cpl|ocx|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|msi|lnk|jar|elf|so|sh|py)$"
EMPTY = {"d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
HEX = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")
# user-writable or unusual places: looked up before files in the system folders
UNUSUAL = re.compile(r"(\\users\\|\\programdata\\|\\temp\\|\\tmp\\|\\appdata\\|\\downloads\\|\\desktop\\|\\public\\|"
                     r"\\perflogs\\|\$recycle|^[a-z]:\\[^\\]+\.[a-z0-9]{2,4}$|"
                     r"^/(tmp|dev/shm|var/tmp|home|root|var/www|srv|run/user|opt)/)", re.I)
LEVEL_CRITICAL_AT = 15  # VirusTotal engines; malicious (>5) below this is "high"
MAX_ROWS = 2000         # TI findings per case

_lock = threading.Lock()
_memo = {}


def _cols(cur, table):
    try:
        return {r[0] for r in cur.execute(f'DESCRIBE "{table}"').fetchall()}
    except Exception:  # noqa: BLE001  (table not in this case)
        return None


def _node_of(cur, table):
    r = cur.execute('SELECT id FROM nodes WHERE "table" = ? LIMIT 1', (table,)).fetchone()
    return r[0] if r else None


def _source_sql(cur, table, hcols, pcols, extra):
    """SELECT hash, path, row_id per hash column present (one query per table)."""
    cols = _cols(cur, table)
    node = _node_of(cur, table) if cols else None
    if not cols or not node:
        return None, None
    path = next((f'CAST("{c}" AS VARCHAR)' for c in pcols if c in cols), "NULL")
    parts = []
    if hcols == ["__amcache__"]:
        if "file_identifier" not in cols:
            return None, None
        hexprs = ["CASE WHEN length(file_identifier) = 44 AND starts_with(file_identifier, '0000') "
                  "THEN substr(file_identifier, 5) END"]
    else:
        hexprs = [f'CAST("{c}" AS VARCHAR)' for c in hcols if c in cols]
    if not hexprs:
        return None, None
    where = f"WHERE regexp_matches(lower({path}), '{EXEC_EXT}')" if extra == "__exec_ext__" and path != "NULL" else ""
    for h in hexprs:
        parts.append(f"SELECT lower(trim({h})) AS h, {path} AS p, row_id FROM \"{table}\" {where}")
    return node, " UNION ALL ".join(parts)


def _case_key(cid, cur):
    from . import store
    p = store.case_dir(cid) / "case.duckdb"
    try:
        return p.stat().st_mtime
    except OSError:
        return 0


def candidates(cid, cur):
    """Ranked distinct hashes of the case: [{value, tier, unusual, rows, path}] (memoised per case version)."""
    key = ("cand", cid, _case_key(cid, cur))
    with _lock:
        if key in _memo:
            return _memo[key]
    flagged = set()
    try:
        flagged = {(n, r) for n, r in cur.execute("SELECT DISTINCT node, row_id FROM findings").fetchall()}
    except Exception:  # noqa: BLE001
        pass
    best = {}
    for table, hcols, pcols, extra, tier in SOURCES:
        node, sql = _source_sql(cur, table, hcols, pcols, extra)
        if not sql:
            continue
        for h, p, rid in cur.execute(sql).fetchall():
            if not h or h in EMPTY or not HEX.match(h):
                continue
            t = 0 if (node, rid) in flagged else tier
            u = bool(p and UNUSUAL.search(p))
            c = best.get(h)
            if c is None:
                best[h] = {"value": h, "tier": t, "unusual": u, "rows": 1, "path": p}
            else:
                c["rows"] += 1
                if (t, not u) < (c["tier"], not c["unusual"]):
                    c.update(tier=t, unusual=u, path=p)
    out = sorted(best.values(), key=lambda c: (c["tier"], not c["unusual"], c["rows"], c["path"] or ""))
    with _lock:
        if len(_memo) > 200:
            _memo.clear()
        _memo[key] = out
    return out


def finding_rows(cid, cur):
    """Rows of this case whose hash VirusTotal calls malicious, shaped like the findings table."""
    mal = ti.malicious_hashes()
    if not mal:
        return []
    key = ("rows", cid, _case_key(cid, cur), mal["_version"])
    with _lock:
        if key in _memo:
            return _memo[key]
    aliases = mal["aliases"]
    found = []
    for table, hcols, pcols, extra, _tier in SOURCES:
        node, sql = _source_sql(cur, table, hcols, pcols, "")
        if not sql:
            continue
        al = list(aliases)
        q = f"SELECT h, p, row_id FROM ({sql}) WHERE h IN ({','.join('?' * len(al))}) LIMIT {MAX_ROWS}"
        for h, p, rid in cur.execute(q, al).fetchall():
            found.append((node, rid, h, p))
        if len(found) >= MAX_ROWS:
            break
    ts = {}
    if found:
        try:
            keys = list({(n, r) for n, r, _, _ in found})
            for i in range(0, len(keys), 500):
                chunk = keys[i:i + 500]
                vals = ",".join(["(?, ?::BIGINT)"] * len(chunk))
                for n, r, t in cur.execute(f"SELECT t.node, t.row_id, min(t.ts) FROM tl t JOIN (VALUES {vals}) v(n, r) "
                                           f"ON t.node = v.n AND t.row_id = v.r GROUP BY 1, 2",
                                           [x for k in chunk for x in k]).fetchall():
                    ts[(n, r)] = t
        except Exception:  # noqa: BLE001  (no tl table in this case)
            pass
    rows = []
    for i, (node, rid, h, p) in enumerate(found[:MAX_ROWS]):
        f = mal["files"][aliases[h]]
        name = f.get("family") or f.get("name") or ""
        rows.append({
            "finding_id": -(i + 1), "source": "threatintel", "rule_id": "ti-vt-malicious-file",
            "rule_title": "Known malicious file (VirusTotal)",
            "level": "critical" if f["malicious"] >= LEVEL_CRITICAL_AT else "high", "mitre": "",
            "ts": ts.get((node, rid)), "summary": " · ".join(x for x in (p, name, f"VT {f['rate']}") if x),
            "node": node, "row_id": rid,
            "details": json.dumps({"hash": h, "sha256": f.get("sha256"), "sha1": f.get("sha1"), "md5": f.get("md5"),
                                   "virustotal": f["rate"], "threat_label": f.get("family"), "file_name": f.get("name"),
                                   "link": f"https://www.virustotal.com/gui/file/{f.get('sha256') or h}"}),
            "author": "VirusTotal", "rule_group": "Threat intel", "suppressed": False})
    with _lock:
        _memo[key] = rows
        if len(_memo) > 200:
            _memo.clear()
    return rows


def _index(cid, cur):
    key = ("idx", cid, _case_key(cid, cur))
    with _lock:
        if key in _memo:
            return _memo[key]
    idx = {c["value"]: c for c in candidates(cid, cur)}
    with _lock:
        _memo[key] = idx
    return idx


def seen(value, limit_cases=50):
    """Where an IP or file hash appears across Sungur: cases (connections / file hashes) and synced HX alerts.
    Purely local: nothing is sent anywhere. For a hash, its MD5 / SHA1 / SHA256 aliases count when VirusTotal gave them."""
    from . import store
    kind = ti.kind_of(value)
    if not kind:
        raise ValueError("not an IP address or a file hash")
    v = value.strip().lower() if kind == "hash" else value.strip()
    names = {v}
    if kind == "hash":
        hit = ti.cache_get(v, "virustotal") or {}
        names |= {x.lower() for x in (hit.get("md5"), hit.get("sha1"), hit.get("sha256")) if x}
    cases = []
    for c in store.list_cases():
        if len(cases) >= limit_cases:
            break
        cur = store.case_db(c["id"])
        if cur is None:
            continue
        try:
            if kind == "ip":
                r = cur.execute("SELECT sum(events), min(\"First Seen\"), max(\"Last Seen\") FROM conn_endpoints WHERE remote = ?", (v,)).fetchone()
                if r and r[0]:
                    cases.append({"id": c["id"], "host": c.get("host") or c["name"], "investigation": c.get("investigation"),
                                  "what": f"{int(r[0]):,} connection events", "first": str(r[1] or "")[:19], "last": str(r[2] or "")[:19]})
            else:
                idx = _index(c["id"], cur)
                m = next((idx[n] for n in names if n in idx), None)
                if m:
                    cases.append({"id": c["id"], "host": c.get("host") or c["name"], "investigation": c.get("investigation"),
                                  "what": f"{m['rows']:,} row(s)", "path": m.get("path")})
        except Exception:  # noqa: BLE001  (a case without these tables)
            continue
    with store.db() as db:
        q = " OR ".join(["raw LIKE ?"] * len(names))
        rows = db.execute(f"SELECT tenant_id, alert_id, title, reported_at FROM hx_alerts WHERE {q} "
                          f"ORDER BY reported_at DESC LIMIT 20", [f"%{n}%" for n in names]).fetchall()
        total = db.execute(f"SELECT count(*) FROM hx_alerts WHERE {q}", [f"%{n}%" for n in names]).fetchone()[0]
    return {"value": v, "kind": kind, "aliases": sorted(names - {v}), "cases": cases,
            "alerts": {"total": total, "recent": [dict(r) for r in rows]}}
