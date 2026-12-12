"""Intake + extract for Trellix (FireEye) HX triage packages (.mans).

A .mans file is a ZIP: manifest.json lists every audit (generator) and its result payloads, each payload is an
XML <itemList> (or an <IssueList> of collection warnings), metadata.json describes the agent host and the alert
that triggered the triage, and hits.json / threats.json / conditions.json hold the agent's alerts.

Every payload is loaded, not only the timeline-friendly ones:
  hx_<generator>_<itemtag>   one table per generator and item type (all fields; nested elements as JSON text)
  hx_sai_<eventtype>         stateagentinspector (the agent's event buffer): one table per event type
  hx_hits, hx_threats, hx_conditions, hx_issues, hx_script, hx_audits
Time columns are found by value (ISO-8601 UTC in every row), converted to TIMESTAMP with the audit's clock skew
applied, and written to the shared `timeline` table, so the detection, connections and timeline stages run on
them unchanged. The XML is streamed straight from the ZIP (iterparse + clear): the event buffer can be
hundreds of MB.

The generator to item map, the event buffer layout, hits.json to event linking and the skew handling follow
LDO-CERT/mans_to_es (Apache-2.0) and lewpaw/mansparse (Apache-2.0); this is a dependency-free rewrite.
"""
import json
import re
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from .. import store
from . import qi, slug
from .evtx_source import sha256_file

ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$")
SKEW = re.compile(r"^([+-])?P?T?(\d+(?:\.\d+)?)S$")
SAI = "stateagentinspector"
MAX_JSON = 64 << 20  # manifest / metadata / hits size cap

# item tag -> (group, label). Generator-specific labels win (persistence holds File/Registry/Service items too).
GROUPS = {
    "ProcessItem": ("Execution", "Processes"),
    "PrefetchItem": ("Execution", "Prefetch"),
    "PersistenceItem": ("Persistence", "Persistence"),
    "ServiceItem": ("Persistence", "Services"),
    "TaskItem": ("Persistence", "Scheduled tasks"),
    "UrlHistoryItem": ("Browsers", "URL history"),
    "FileDownloadHistoryItem": ("Browsers", "Downloads"),
    "CookieHistoryItem": ("Browsers", "Cookies"),
    "FormHistoryItem": ("Browsers", "Form history"),
    "UserItem": ("Accounts", "User accounts"),
    "PortItem": ("Network", "Open ports and connections"),
    "DnsEntryItem": ("Network", "DNS cache"),
    "ArpEntryItem": ("Network", "ARP cache"),
    "RouteEntryItem": ("Network", "Routes"),
    "EventLogItem": ("Event logs", "Event logs"),
    "FileItem": ("File system", "Files"),
    "RegistryItem": ("System", "Registry"),
    "SystemInfoItem": ("System", "System information"),
    "DiskItem": ("System", "Disks"),
    "VolumeItem": ("System", "Volumes"),
    "DriverItem": ("System", "Drivers"),
    "ModuleItem": ("System", "Driver modules"),
    "HiveItem": ("System", "Registry hives"),
    "HookItem": ("System", "Kernel hooks"),
}
GEN_LABEL = {("persistence", "FileItem"): ("Persistence", "Persistence: files"),
             ("persistence", "RegistryItem"): ("Persistence", "Persistence: registry"),
             ("persistence", "ServiceItem"): ("Persistence", "Persistence: services"),
             ("registry-raw", "RegistryItem"): ("System", "Registry (raw)"),
             ("files-raw", "FileItem"): ("File system", "Files (raw)"),
             ("processes-memory", "ProcessItem"): ("Execution", "Processes (memory)")}
SAI_GROUPS = {
    "processEvent": ("Execution", "HX events: processes"),
    "imageLoadEvent": ("Execution", "HX events: image loads"),
    "fileWriteEvent": ("File system", "HX events: file writes"),
    "regKeyEvent": ("System", "HX events: registry changes"),
    "dnsLookupEvent": ("Network", "HX events: DNS lookups"),
    "ipv4NetworkEvent": ("Network", "HX events: IPv4 connections"),
    "urlMonitorEvent": ("Network", "HX events: URL requests"),
    "addressNotificationEvent": ("Network", "HX events: address changes"),
}
# preferred column order per table key (item tag or event type); the rest follow
COLUMNS = {
    "processEvent": ["timestamp", "eventType", "process", "processCmdLine", "parentProcess", "username", "md5",
                     "pid", "parentPid", "processPath", "parentProcessPath", "startTime"],
    "imageLoadEvent": ["timestamp", "fullPath", "process", "username", "pid", "processPath"],
    "fileWriteEvent": ["timestamp", "fullPath", "process", "username", "size", "md5", "numBytesSeenWritten",
                       "writes", "closed", "processPath", "pid", "textAtLowestOffset"],
    "regKeyEvent": ["timestamp", "eventType", "path", "valueName", "text", "valueType", "process", "username", "pid"],
    "dnsLookupEvent": ["timestamp", "hostname", "process", "username", "pid", "processPath"],
    "ipv4NetworkEvent": ["timestamp", "remoteIP", "remotePort", "localIP", "localPort", "protocol", "process",
                         "username", "pid", "processPath"],
    "urlMonitorEvent": ["timestamp", "requestUrl", "hostname", "urlMethod", "remoteIpAddress", "remotePort",
                        "process", "userAgent", "username", "pid"],
    "addressNotificationEvent": ["timestamp", "address"],
    "ProcessItem": ["startTime", "name", "pid", "parentpid", "path", "arguments", "Username"],
    "PrefetchItem": ["LastRun", "ApplicationFileName", "ApplicationFullPath", "TimesExecuted", "Created"],
    "PersistenceItem": ["PersistenceType", "FilePath", "RegPath", "ServiceName", "md5sum", "SignatureExists",
                        "SignatureVerified", "CertificateSubject", "RegModified", "FileCreated", "FileModified"],
    "ServiceItem": ["name", "descriptiveName", "path", "arguments", "serviceDLL", "mode", "status", "startedAs",
                    "pathmd5sum", "pathSignatureVerified"],
    "TaskItem": ["Name", "Status", "Creator", "AccountName", "ActionList", "TriggerList", "CreationDate",
                 "MostRecentRunTime", "NextRunTime"],
    "UrlHistoryItem": ["LastVisitDate", "URL", "PageTitle", "Username", "BrowserName", "VisitCount", "Profile"],
    "FileDownloadHistoryItem": ["StartDate", "SourceURL", "TargetDirectory", "FileName", "Username", "BrowserName",
                                "Referrer", "BytesDownloaded", "State"],
    "UserItem": ["Username", "fullname", "SecurityID", "LastLogin", "disabled", "lockedout", "grouplist"],
    "PortItem": ["state", "localIP", "localPort", "remoteIP", "remotePort", "protocol", "process", "pid", "path"],
    "RegistryItem": ["Modified", "Path", "ValueName", "Text", "Type", "Username"],
    "FileItem": ["FullPath", "Created", "Modified", "Accessed", "Changed", "Md5sum", "SizeInBytes", "Username"],
    "EventLogItem": ["genTime", "log", "EID", "source", "type", "user", "message"],
    "DnsEntryItem": ["RecordName", "RecordType", "RecordData", "Host", "TimeToLive"],
    "ArpEntryItem": ["IPv4Address", "IPv6Address", "PhysicalAddress", "Interface", "State", "CacheType"],
    "RouteEntryItem": ["Destination", "Netmask", "Gateway", "Interface", "Metric"],
}
# time columns kept off the timeline: future or meaningless as event times. "created" is the item attribute the
# agent stamps at collection time (same for every row of an audit); sysinfo "date" is the host clock at collection.
NOT_EVENTS = {"NextRunTime", "ExpirationDate", "created", "date"}
TL_FLOOR = "2000-01-01"  # zero FILETIMEs (1601), epoch zeros and the "never ran" task date (1999-11-30) stay off the timeline


# ---------------- small helpers ----------------

def skew_seconds(text) -> float:
    """'+PT0S' / '-PT3.5S' / 'PT12S' -> seconds; anything else -> 0."""
    m = SKEW.match((text or "").strip())
    if not m:
        return 0.0
    v = float(m.group(2))
    return -v if m.group(1) == "-" else v


def read_json(zf, name):
    try:
        info = zf.getinfo(name)
    except KeyError:
        return None
    if info.file_size > MAX_JSON:
        raise RuntimeError(f"{name} is larger than {MAX_JSON >> 20} MB")
    return json.loads(zf.read(info))


def is_mans(path) -> bool:
    """A ZIP whose manifest.json is an HX audit manifest."""
    try:
        with zipfile.ZipFile(path) as zf:
            m = read_json(zf, "manifest.json")
        return isinstance(m, dict) and m.get("type") == "audit_manifest"
    except (zipfile.BadZipFile, ValueError, RuntimeError, OSError):
        return False


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def to_obj(el):
    """Nested XML element -> dict / str (repeated children become lists, attributes as @name)."""
    kids = list(el)
    if not kids and not el.attrib:
        return (el.text or "").strip()
    out = {f"@{local(k)}": v for k, v in el.attrib.items()}
    for c in kids:
        v = to_obj(c)
        k = local(c.tag)
        if k in out:
            if not isinstance(out[k], list):
                out[k] = [out[k]]
            out[k].append(v)
        else:
            out[k] = v
    text = (el.text or "").strip()
    if text and kids:
        out["#text"] = text
    return out


def flatten_item(el) -> dict:
    """One item: leaf children as columns, nested children as compact JSON text, attributes as columns."""
    row = {}
    for k, v in el.attrib.items():
        row[local(k)] = v
    for c in el:
        k = local(c.tag)
        if len(c) or c.attrib:
            v = json.dumps(to_obj(c), ensure_ascii=False, separators=(",", ":"))
        else:
            v = (c.text or "").strip()
        if k in row:  # repeated leaf: keep all values
            row[k] = row[k] + "\n" + v if v else row[k]
        else:
            row[k] = v
    return row


def sai_row(el) -> tuple:
    """stateagentinspector eventItem -> (event type, row)."""
    row = {"uid": el.get("uid"), "sequence_num": el.get("sequence_num")}
    etype = "unknown"
    for c in el:
        t = local(c.tag)
        if t == "timestamp":
            row["timestamp"] = (c.text or "").strip()
        elif t == "eventType":
            etype = (c.text or "").strip() or "unknown"
        elif t == "details":
            for d in c:
                name = value = None
                for x in d:
                    if local(x.tag) == "name":
                        name = (x.text or "").strip()
                    elif local(x.tag) == "value":
                        value = (x.text or "").strip() if not len(x) else json.dumps(to_obj(x), ensure_ascii=False)
                if name:
                    row[name] = value
        else:
            row[t] = (c.text or "").strip() if not len(c) else json.dumps(to_obj(c), ensure_ascii=False)
    return etype, {k: v for k, v in row.items() if v is not None}


class Tables:
    """Rows streamed to one JSONL file per table; column order, case clashes and time columns tracked."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.t = {}

    def add(self, key, meta, row):
        t = self.t.get(key)
        if t is None:
            path = self.ctx.parsed / f"{key}.jsonl"
            t = self.t[key] = dict(meta, path=path, fh=open(path, "w", encoding="utf-8"), cols={}, lower={},
                                   iso={}, rows=0)
        out = {}
        for k, v in row.items():
            name = t["cols"].get(k)
            if name is None:
                name = k
                n = 2
                while name.lower() in t["lower"] or name.lower() in ("row_id", "hx_payload"):
                    name = f"{k}_{n}"
                    n += 1
                t["cols"][k] = name
                t["lower"][name.lower()] = k
                t["iso"][name] = True
            if v not in (None, ""):
                if t["iso"][name] and not ISO.match(v):
                    t["iso"][name] = False
                out[name] = v
        t["rows"] += 1
        out["row_id"] = t["rows"]
        t["fh"].write(json.dumps(out, ensure_ascii=False) + "\n")

    def close(self):
        for t in self.t.values():
            t["fh"].close()


# ---------------- stages ----------------

def intake(ctx):
    """Stage 1 for .mans: hash, read the manifest and the host/triage metadata."""
    sha = sha256_file(ctx.zip)
    size = ctx.zip.stat().st_size
    ctx.info["zip"] = {"name": ctx.zip.name, "size": size, "sha256": sha}
    ctx.log(f"evidence sha256 {sha[:16]}…, {size / 1e6:.1f} MB")
    with zipfile.ZipFile(ctx.zip) as zf:
        manifest = read_json(zf, "manifest.json") or {}
        meta = read_json(zf, "metadata.json") or {}
        names = set(zf.namelist())
    if manifest.get("type") != "audit_manifest":
        raise RuntimeError("manifest.json is not an HX audit manifest")
    audits = []
    for a in manifest.get("audits") or []:
        for r in a.get("results") or []:
            ts = {t.get("event"): t.get("time") for t in r.get("timestamps") or []}
            skews = [t.get("skew") for t in r.get("timestamps") or [] if t.get("skew")]
            audits.append({"generator": a.get("generator"), "generator_version": a.get("generatorVersion"),
                           "type": r.get("type"), "payload": r.get("payload"),
                           "present": r.get("payload") in names, "started": ts.get("Started"),
                           "finished": ts.get("Finished"), "skew": skews[0] if skews else None})
    agent = meta.get("agent") or {}
    si = agent.get("sysinfo") or {}
    hostname = si.get("hostname") or agent.get("hostname") or ""
    ctx.info["host"] = {
        "hostname": hostname, "hostname_source": "HX agent sysinfo (metadata.json)",
        "fqdn": ".".join(x for x in (hostname, si.get("domain")) if x) or None,
        "release": " ".join(x for x in (si.get("productName") or si.get("OS"), si.get("buildNumber") and
                                        f"build {si.get('buildNumber')}") if x) or None,
        "architecture": si.get("OSbitness") or si.get("procType"), "ip_address": si.get("primaryIpAddress"),
        "mac_addresses": [si["MAC"]] if si.get("MAC") else [], "client_id": agent.get("_id"),
        "client_version": f"HX agent {si.get('appVersion')}" if si.get("appVersion") else None,
        "timezone": si.get("timezone"), "logged_on_user": si.get("loggedOnUser"), "domain": si.get("domain")}
    store.update_case(ctx.cid, host=hostname or None)
    trig = meta.get("hit") or {}
    ctx.info["source"] = {
        "format": "mans", "container": "mans", "encrypted": False, "triage_id": meta.get("triage_id"),
        "requested_by": meta.get("createUser"), "requested_at": meta.get("req_timestamp") or meta.get("createTime"),
        "created": meta.get("createTime"), "comment": meta.get("comment"), "package_version": meta.get("version"),
        "manifest_version": manifest.get("version"),
        "agent_version": next((a["generator_version"] for a in audits if a["generator_version"]), None),
        "trigger": {"source": trig.get("source"), "event_at": trig.get("event_at"),
                    "threat": ", ".join(t.get("display_name") or "" for t in trig.get("threats") or []) or None}
        if trig else None,
        "audits": audits, "note": "Trellix HX triage package: the agent's own audits and event buffer. "
                                  "No raw registry hives, event log files or $MFT unless the triage script asked for them."}
    gens = sorted({a["generator"] for a in audits if a["generator"]})
    ctx.info["layout"] = {"type": "mans", "container": "mans", "hosts": [], "processed": ""}
    ctx.info["collection"] = {
        "status": "HX triage" if audits else "HX triage (empty)",
        "artifacts": gens, "created": meta.get("createTime"), "uploaded_files": len(audits),
        "uploaded_bytes": size}
    ctx._mans_audits = audits
    return f"HX triage of {hostname or '?'}: {len(gens)} generators, {len(audits)} payloads"


def extract(ctx):
    """Stage 2 for .mans: stream every payload into tables and fill the timeline."""
    t0 = time.time()
    audits = getattr(ctx, "_mans_audits", None)
    if audits is None:
        intake(ctx)
        audits = ctx._mans_audits
    tabs = Tables(ctx)
    issues = []
    counts = {}
    with zipfile.ZipFile(ctx.zip) as zf:
        for a in audits:
            gen, payload = a["generator"] or "unknown", a["payload"]
            if not a["present"]:
                a["rows"] = 0
                a["state"] = "missing"
                continue
            n = 0
            ctx.log(f"parsing {gen} ({payload})")
            try:
                with zf.open(payload) as fh:
                    if "issues" in (a["type"] or ""):
                        for _, el in ET.iterparse(fh, events=("end",)):
                            if local(el.tag) == "Issue":
                                issues.append({"generator": gen, **{local(k): v for k, v in el.attrib.items()},
                                               "text": (el.text or "").strip() or None})
                                n += 1
                                el.clear()
                    else:
                        depth = 0
                        for ev, el in ET.iterparse(fh, events=("start", "end")):
                            if ev == "start":
                                depth += 1
                                continue
                            depth -= 1
                            if depth != 1:  # only direct children of the root item list
                                continue
                            tag = local(el.tag)
                            if gen == SAI and tag == "eventItem":
                                etype, row = sai_row(el)
                                key = f"hx_sai_{slug(etype)}"
                                g, label = SAI_GROUPS.get(etype, ("Other", f"HX events: {etype}"))
                                meta = dict(kind="sai", gen=gen, tag=etype, group=g, label=label, skew=a["skew"])
                            else:
                                row = flatten_item(el)
                                key = f"hx_{slug(gen)}_{slug(tag)}"
                                g, label = GEN_LABEL.get((gen, tag)) or GROUPS.get(tag) or ("Other", f"{gen}: {tag}")
                                meta = dict(kind="item", gen=gen, tag=tag, group=g, label=label, skew=a["skew"])
                            tabs.add(key, meta, row)
                            n += 1
                            el.clear()
                a["rows"] = n
                a["state"] = "parsed"
            except ET.ParseError as e:
                a["rows"] = n
                a["state"] = f"XML error: {e}"
                ctx.warnings.append(f"mans/{gen}: XML error in {payload}: {e}")
            counts[gen] = counts.get(gen, 0) + n
        tabs.close()
        hits = read_json(zf, "hits.json") or []
        threats = read_json(zf, "threats.json") or []
        conditions = read_json(zf, "conditions.json") or []
        script = []
        if "script.xml" in zf.namelist():
            try:
                root = ET.fromstring(zf.read("script.xml"))
                for el in root.iter():
                    if local(el.tag) == "command":
                        script.append(json.dumps(to_obj(el), ensure_ascii=False))
            except ET.ParseError as e:
                ctx.warnings.append(f"mans/script.xml: {e}")

    con = ctx.con
    has_tl = False
    tl_parts = []
    total = 0
    for key, t in sorted(tabs.t.items(), key=lambda kv: (kv[1]["group"], kv[1]["label"])):
        cols = {"row_id": "BIGINT", **{c: "VARCHAR" for c in t["cols"].values()}}
        raw = f"{key}__raw"
        ctx.load_json(raw, t["path"], cols)
        t["path"].unlink()
        times = [c for c, iso in t["iso"].items() if iso and
                 con.execute(f"SELECT count({qi(c)}) FROM {qi(raw)}").fetchone()[0]]
        skew = skew_seconds(t["skew"])
        shift = f" + to_microseconds({int(round(skew * 1e6))})" if skew else ""
        select = []
        pref = [c for c in COLUMNS.get(t["tag"], []) if c in cols]
        order = ["row_id"] + pref + [c for c in cols if c not in pref and c != "row_id"]
        for c in order:
            if c in times:
                select.append(f"try_cast(replace(replace({qi(c)}, 'T', ' '), 'Z', '') AS TIMESTAMP){shift} AS {qi(c)}")
            else:
                select.append(qi(c))
        con.execute(f"DROP TABLE IF EXISTS {qi(key)}")
        con.execute(f"CREATE TABLE {qi(key)} AS SELECT {', '.join(select)} FROM {qi(raw)}")
        con.execute(f"DROP TABLE {qi(raw)}")
        node = key
        ctx.add_node(node, t["group"], t["label"], key, f"mans:{t['gen']}" + (f":{t['tag']}" if t["kind"] == "sai" else ""),
                     columns=pref or order[1:8])
        total += t["rows"]
        for c in times:
            if c in NOT_EVENTS:
                continue
            tl_parts.append(f"SELECT {qi(c)} AS ts, {ql_(c)} AS ts_desc, {ql_(node)} AS node, row_id "
                            f"FROM {qi(key)} WHERE {qi(c)} > TIMESTAMP '{TL_FLOOR}'")
    con.execute("DROP TABLE IF EXISTS timeline")
    con.execute("CREATE TABLE timeline(ts TIMESTAMP, ts_desc VARCHAR, node VARCHAR, row_id BIGINT)")
    for part in tl_parts:
        con.execute(f"INSERT INTO timeline {part}")
        has_tl = True

    # ---- alerts and their context
    threat_by = {t.get("_id"): t for t in threats}
    threat_by.update({t.get("uri_name"): t for t in threats if t.get("uri_name")})
    sai_nodes = {t["tag"]: key for key, t in tabs.t.items() if t["kind"] == "sai"}
    hit_rows = []
    for i, h_ in enumerate(hits, 1):
        data = h_.get("data") or {}
        k = data.get("key") or {}
        th = threat_by.get(h_.get("threat_id")) or {}
        vals = data.get("values") or {}
        hit_rows.append({
            "row_id": i, "event_at": h_.get("event_at"), "threat": th.get("display_name"),
            "category": th.get("category"), "source": h_.get("source"), "resolution": h_.get("resolution"),
            "event_type": k.get("event_type"), "event_id": None if k.get("event_id") is None else str(k.get("event_id")),
            "summary": hit_summary(vals), "matched_at": h_.get("matched_at"), "reported_at": h_.get("reported_at"),
            "threat_id": h_.get("threat_id"), "condition_id": h_.get("condition_id"), "hit_id": h_.get("_id"),
            "description": th.get("description"),
            "values": json.dumps(vals, ensure_ascii=False) if vals else json.dumps(data, ensure_ascii=False)[:20000],
            "evidence_node": sai_nodes.get(k.get("event_type"))})
    json_table(ctx, "hx_hits", hit_rows, times={"event_at", "matched_at", "reported_at"})
    if hit_rows:
        ctx.add_node("hx_hits", "Other", "HX alerts in the package", "hx_hits", "mans:hits.json",
                     columns=["event_at", "threat", "category", "source", "event_type", "summary"])
        con.execute(f"INSERT INTO timeline SELECT event_at, 'HX alert', 'hx_hits', row_id FROM hx_hits "
                    f"WHERE event_at > TIMESTAMP '{TL_FLOOR}'")
        has_tl = True
    json_table(ctx, "hx_threats", [{"row_id": i, "display_name": t.get("display_name"), "category": t.get("category"),
                                    "description": t.get("description"), "origin": t.get("origin"),
                                    "active_since": t.get("active_since"), "uri_name": t.get("uri_name"),
                                    "id": t.get("_id"), "intel_version": t.get("intel_version")}
                                   for i, t in enumerate(threats, 1)])
    if threats:
        ctx.add_node("hx_threats", "Other", "HX threats (indicators)", "hx_threats", "mans:threats.json")
    json_table(ctx, "hx_conditions", [{"row_id": i, "event_type": c.get("event_type"), "enabled": c.get("enabled"),
                                       "threats": json.dumps(c.get("threats"), ensure_ascii=False),
                                       "condition": json.dumps(c.get("condition") or c.get("tests"), ensure_ascii=False),
                                       "id": c.get("_id")} for i, c in enumerate(conditions, 1)])
    if conditions:
        ctx.add_node("hx_conditions", "Other", "HX indicator conditions", "hx_conditions", "mans:conditions.json")
    json_table(ctx, "hx_issues", [{"row_id": i, **{k: v for k, v in r.items()}} for i, r in enumerate(issues, 1)])
    if issues:
        ctx.add_node("hx_issues", "Other", "HX collection issues", "hx_issues", "mans:issues",
                     columns=["generator", "level", "context", "summary"])
    json_table(ctx, "hx_script", [{"row_id": i, "command": s} for i, s in enumerate(script, 1)])
    if script:
        ctx.add_node("hx_script", "Other", "HX triage script", "hx_script", "mans:script.xml")
    json_table(ctx, "hx_audits", [{"row_id": i, "generator": a["generator"], "version": a["generator_version"],
                                   "payload_type": a["type"], "payload": a["payload"], "state": a.get("state"),
                                   "rows": a.get("rows"), "started": a["started"], "finished": a["finished"],
                                   "skew": a["skew"]} for i, a in enumerate(audits, 1)],
               times={"started", "finished"})
    ctx.add_node("hx_audits", "Other", "HX audits in the package", "hx_audits", "mans:manifest.json")

    # ---- collection health: one row per payload
    con.execute("DROP TABLE IF EXISTS health_files")
    con.execute("CREATE TABLE health_files(path VARCHAR, accessor VARCHAR, file_size BIGINT, uploaded_size BIGINT, "
                "state VARCHAR)")
    with zipfile.ZipFile(ctx.zip) as zf:
        sizes = {i.filename: i.file_size for i in zf.infolist()}
    for a in audits:
        state = "complete" if a.get("state") == "parsed" else "not_uploaded" if a.get("state") == "missing" else "error"
        con.execute("INSERT INTO health_files VALUES (?, ?, ?, ?, ?)",
                    [f"{a['generator']} ({a['payload']})", "hx", sizes.get(a["payload"], 0),
                     sizes.get(a["payload"], 0), state])
    states = {}
    for a in audits:
        s = "complete" if a.get("state") == "parsed" else "not_uploaded" if a.get("state") == "missing" else "error"
        st = states.setdefault(s, {"files": 0, "bytes": 0})
        st["files"] += 1
        st["bytes"] += sizes.get(a["payload"], 0)
    ctx.info["health"] = {"states": states, "matched_files": len(audits)}
    bad = [a["generator"] for a in audits if a.get("state") != "parsed"]
    items = [a for a in audits if "issues" not in (a["type"] or "")]
    ctx.info["collection"]["status"] = ("HX triage complete" if not bad and all(a["finished"] for a in items)
                                        else "HX triage incomplete")
    if bad:
        ctx.warnings.append("mans: payloads not parsed: " + ", ".join(sorted(set(bad))))
    ctx.info["source"]["audits"] = [{k: a.get(k) for k in ("generator", "type", "payload", "state", "rows", "started",
                                                            "finished", "skew")} for a in audits]
    ctx.info["source"]["hits"] = len(hits)
    ctx.info["source"]["issues"] = len(issues)
    ctx.info["extract"] = {"files": len(audits), "rows": total, "tables": len(tabs.t)}
    if not has_tl:
        ctx.warnings.append("mans: no time columns found")
    ctx.add_run("mans parser", "tv 0.1", "stream XML payloads from the .mans", t0, "ok", rows=total,
                warnings=sum(1 for a in audits if a.get("state") not in ("parsed", None)),
                message=f"{len(tabs.t)} tables, {len(hits)} hits, {len(issues)} issues")
    return f"{total:,} rows in {len(tabs.t)} tables from {len(counts)} generators, {len(hits)} HX alerts"


def ql_(text: str) -> str:
    return "'" + str(text).replace("'", "''") + "'"


def hit_summary(values: dict) -> str:
    """Readable text from an alert's matched values ('processEvent/processCmdLine' -> 'processCmdLine=…')."""
    pick = ("process", "processCmdLine", "parentProcess", "username", "fullPath", "hostname", "remoteIP",
            "remotePort", "requestUrl", "path", "valueName", "md5")
    flat = {k.rsplit("/", 1)[-1]: v for k, v in (values or {}).items()}
    parts = [f"{k}={flat[k]}" for k in pick if flat.get(k) not in (None, "")]
    return ", ".join(str(p) for p in parts)[:1000]


def json_table(ctx, name, rows, times=()):
    """Small table from dicts (all VARCHAR, row_id BIGINT, listed ISO columns as TIMESTAMP)."""
    con = ctx.con
    con.execute(f"DROP TABLE IF EXISTS {qi(name)}")
    cols = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    if "row_id" not in cols:
        cols.insert(0, "row_id")
    defs = ", ".join(f"{qi(c)} {'BIGINT' if c == 'row_id' else 'TIMESTAMP' if c in times else 'VARCHAR'}" for c in cols)
    con.execute(f"CREATE TABLE {qi(name)} ({defs})")
    if not rows:
        return
    ph = ", ".join(
        f"try_cast(replace(replace(?, 'T', ' '), 'Z', '') AS TIMESTAMP)" if c in times else "?" for c in cols)
    con.executemany(f"INSERT INTO {qi(name)} VALUES ({ph})",
                    [[None if r.get(c) is None else (r[c] if c == "row_id" else str(r[c])) for c in cols]
                     for r in rows])
