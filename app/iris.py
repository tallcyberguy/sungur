"""Send an investigation to DFIR-IRIS: settings, what would be sent (build), and the send job itself.

One Sungur investigation belongs to one IRIS case. What goes there:
- each host as an asset, each evidence file as an evidence entry (name, size, SHA-256: never the file),
- each item an analyst marked suspicious or confirmed as a timeline event, and the file hashes, public IPs and domains
  in it as IOCs. No other findings: only how many there are,
- one note per host and one summary, in a "Sungur" folder. Marked items without a time are listed there, because an
  IRIS event needs one.

Rules:
- Nothing leaves before an analyst has seen it: build() makes the preview, and the job sends exactly those items.
- Sending again is safe. iris_items remembers what was sent; what IRIS already has is reused, never doubled.
- Sungur overwrites only its own notes and events, and only while nobody edited them in IRIS. It never deletes there.
- IRIS shares one IOC record between all cases, of every customer. Its text therefore never names a host, a case or a
  customer, and Sungur never changes an IOC that is already there.
- Evidence text is written by attackers: in notes and events it is always inside a code block (fence(), block(),
  code()), and one-line fields have no working tags (flat()).

The job runs in the hxsync service (run_forever), so closing the page does not stop it.
"""
import hashlib
import ipaddress
import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone

from . import chronicle, hxstore, store, ti
from .irisclient import Client, IrisError

log = logging.getLogger("sungur.iris")

SCHEMA = """
CREATE TABLE IF NOT EXISTS iris_settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS iris_links(investigation TEXT PRIMARY KEY, iris_case INTEGER, name TEXT, customer TEXT,
  ref TEXT, created_by TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS iris_items(iris_case INTEGER, key TEXT, iris_id INTEGER, hash TEXT, sent_hash TEXT,
  updated REAL, PRIMARY KEY(iris_case, key));
CREATE TABLE IF NOT EXISTS iris_declined(investigation TEXT, key TEXT, PRIMARY KEY(investigation, key));
CREATE TABLE IF NOT EXISTS iris_jobs(id TEXT PRIMARY KEY, investigation TEXT, state TEXT, message TEXT DEFAULT '',
  target TEXT, items TEXT, results TEXT DEFAULT '[]', created_by TEXT, created REAL, updated REAL);
"""
FOLDER = "Sungur"
MAX_MARKS = 200            # listed per host note; the note says how many more there are
MAX_RAW = 20000            # characters of the evidence row in an event
KINDS = ("asset", "evidence", "ioc", "event", "note")  # also the order of sending: an event links to assets and IOCs
TLPS = ("red", "amber+strict", "amber", "green", "clear")
IP_TYPES = ("ip-any", "ip-dst", "ip-src")
COLORS = {"confirmed": "#F2596199", "suspicious": "#FFAD4699"}  # two of the few colours IRIS accepts
CATEGORIES = {lane: "Unspecified" if lane in ("prep", "other") else label.title().replace(" And ", " and ")
              for lane, label in chronicle.LANES}
COMPROMISE = {"to be determined": 0, "compromised": 1, "not compromised": 2, "unknown": 3}
EVIDENCE_TYPES = {"velociraptor": "Collection - Velociraptor", "kape": "Collection - KAPE"}
SOURCES = {"velociraptor": "Velociraptor", "kape": "KAPE", "evtx": "Event logs", "mans": "Trellix HX triage"}


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


# ---------------- settings ----------------

def setting(key):
    with store.db() as c:
        r = c.execute("SELECT value FROM iris_settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else ""


def save_settings(**values):
    """url, pin, key (encrypted here). None keeps the stored value."""
    with store.db() as c:
        for k, v in values.items():
            if v is not None:
                c.execute("INSERT INTO iris_settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                          (k, hxstore.encrypt(v) if k == "key" else v))


def configured():
    return bool(setting("url") and setting("pin") and setting("key"))


def client():
    if not setting("url"):
        raise IrisError(400, "DFIR-IRIS is not set up: Administration > Settings")
    try:
        key = hxstore.decrypt(setting("key"))
    except Exception:  # noqa: BLE001  (key file changed)
        raise IrisError(400, "the stored API key cannot be read: enter it again on the Settings page")
    return Client(setting("url"), setting("pin"), key)


# ---------------- text ----------------

# control characters (PostgreSQL refuses NUL) and the marks that reverse the reading direction of text
_CTRL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def clean(s):
    return _CTRL.sub(lambda m: f"\\x{ord(m[0]):02x}", str(s or "").replace("\r\n", "\n"))


# IRIS's Markdown renderer (Showdown) looks for these two tags before it looks for code blocks, so in evidence text
# they could end a block early and let a remote image or link through. A space makes them plain text.
_CODE_TAG = re.compile(r"<(?=/?(?:pre|code)\b)", re.I)


def _ticks(s, least):
    return "`" * max(least, 1 + max((len(r) for r in re.findall("`+", s)), default=0))


def fence(s):
    """A code block that its own text cannot close."""
    s = _CODE_TAG.sub("< ", clean(s))
    t = _ticks(s, 3)
    return f"{t}\n{s}\n{t}"


def code(s):
    s = _CODE_TAG.sub("< ", " ".join(clean(s).split())) or "-"
    t = _ticks(s, 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    return f"{t}{pad}{s}{pad}{t}"


# IRIS puts some fields into its pages as HTML: titles and descriptions in the hover text of the case graph, event text
# in the timeline graph. With a space after the "<" nothing in them is a tag.
_TAG = re.compile(r"<(?=[a-z/!?])", re.I)


def flat(s):
    """One line for a title, a name or a plain description."""
    return _TAG.sub("< ", " ".join(clean(s).split()))


def block(s):
    """A code block for event text. The timeline page cuts the text at empty lines, so there must be none in it."""
    return fence(re.sub(r"\n(?=\n)", "\n ", _TAG.sub("< ", clean(s)).strip()))


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def utc(value, form="%Y-%m-%dT%H:%M:%S"):
    """Collection times come as "2026-12-10 11:57:02 UTC" or ISO; IRIS wants ISO without a zone. None if unreadable."""
    s = str(value or "").strip().replace(" UTC", "Z").replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return (d.astimezone(timezone.utc) if d.tzinfo else d).strftime(form)


# ---------------- what would be sent ----------------

def _ip(value):
    """Velociraptor stores the client address with its port."""
    s = str(value or "").strip()
    for t in (s, s.rsplit(":", 1)[0].strip("[]")):
        try:
            return str(ipaddress.ip_address(t))
        except ValueError:
            pass
    return ""


def _asset_type(release):
    r = (release or "").lower()
    if "windows" in r:
        return "Windows - Server" if "server" in r else "Windows - Computer"
    if "mac" in r or "darwin" in r:
        return "Mac - Computer"
    return "Linux - Computer" if r else "Windows - Computer"


def _host_facts(infos):
    """One host from its collections, the newest first: the first one that knows a value gives it."""
    def first(key, ok=lambda v: v):
        return next((ok(i[key]) for i in infos if i.get(key) and ok(i[key])), "")
    domain = first("domain", lambda v: "" if str(v).upper() == "WORKGROUP" else str(v))
    if not domain and "." in str(first("fqdn")):
        domain = str(first("fqdn")).split(".", 1)[1]
        domain = "" if domain.upper() == "WORKGROUP" else domain
    return {"os": flat(first("release")), "ip": first("ip_address", _ip), "domain": flat(domain)}


# ---------------- marked items: events and IOCs ----------------

_IP4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_LABELLED = re.compile(r"(?i)\b(?:md5|sha-?1|sha-?256)\s*[=:]\s*([0-9a-f]{32,64})\b")  # Sysmon: "SHA256=...,IMPHASH=..."
_URL_HOST = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://(?:[^\s/@\"'<>]*@)?([a-z0-9_.-]+)")
_DOMAIN = re.compile(r"(?i)^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$")
_INTERNAL = (".local", ".localdomain", ".lan", ".internal", ".intranet", ".corp", ".home", ".arpa", ".invalid", ".test")
_NAME_COLUMNS = {"queryname", "remotehost", "destinationhostname"}
_DNS_COLUMNS = {"hostname", "host", "name", "recordname"}  # in a DNS artifact; elsewhere these name the computer itself
HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}


def _strings(value, column=""):
    """(column, text) of every string in a row, also inside stored JSON."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(v, str(k))
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v, column)
    elif isinstance(value, str) and value:
        if value[0] in "[{":
            try:
                inner = json.loads(value)
            except ValueError:
                inner = None
            if isinstance(inner, (dict, list)):
                yield from _strings(inner, column)
                return
        yield column, value


def indicators(row, node="", own_domain=""):
    """{value: kind} of the file hashes, public IPs and domains in an evidence row. Private addresses and internal
    names stay out: IRIS modules may look up every new IOC on the internet."""
    out = {}

    def add(value, kind):
        if len(out) < 20:
            out.setdefault(value, kind)

    def add_name(name):
        name = name.strip().rstrip(".").lower()
        own = own_domain.lower()
        if _DOMAIN.match(name) and not name.endswith(_INTERNAL) and not (own and (name == own or name.endswith("." + own))):
            add(name, "domain")

    for column, text in _strings(row):
        col = re.sub(r"[^a-z0-9]", "", column.lower())
        whole = text.strip()
        kind, refused = ti.allowed(whole)
        if "version" in col or "imphash" in col:
            continue
        if kind:
            if not refused and whole.lower() not in ti.EMPTY_HASHES:
                add(whole.lower() if kind == "hash" else str(ipaddress.ip_address(whole)), kind)
            continue
        for h in _LABELLED.findall(text):
            if len(h) in HASH_TYPES and h.lower() not in ti.EMPTY_HASHES:
                add(h.lower(), "hash")
        for m in _IP4.finditer(text):
            if "version" not in text[max(0, m.start() - 12):m.start()].lower() and ti.allowed(m[0]) == ("ip", None):
                add(m[0], "ip")
        for name in _URL_HOST.findall(text):
            add_name(name)
        if col in _NAME_COLUMNS or ("dns" in node.lower() and col in _DNS_COLUMNS):
            add_name(whole)
    return out


def _own_time(node, row):
    """When a row happened, for tables that are not in the timeline: connections, one event log channel, Sigma hits.
    Only columns that mean the event itself, not a file's or a collection's times."""
    return row.get("Event Time") or row.get("Timestamp") or (row.get("Creation Time") if node.startswith("evtx_") else None)


def _marks(cur, c):
    """The case's suspicious and confirmed marks, each with its evidence row and the ATT&CK text of its best finding."""
    from . import main
    out = []
    for m in main.case_marks(c["id"], cur).values():
        if m.get("verdict") not in COLORS or m.get("lost"):
            continue
        row, mitre = {}, ""
        t = cur.execute('SELECT "table" FROM nodes WHERE id = ?', (m["node"],)).fetchone() if main.has_table(cur, "nodes") else None
        if t and t[0]:
            res = cur.execute(f"SELECT * FROM {main.qi(t[0])} WHERE row_id = ?", (m["row_id"],))
            names, values = [d[0] for d in res.description], res.fetchone()
            row = {k: main.jv(v) for k, v in zip(names, values or ()) if v is not None and k != "row_id"}
        if main.has_table(cur, "findings"):
            rank = " ".join(f"WHEN '{lv}' THEN {i}" for i, lv in enumerate(main.LEVELS))
            r = cur.execute(f"SELECT mitre FROM findings WHERE node = ? AND row_id = ? AND NOT suppressed AND mitre <> '' "
                            f"ORDER BY CASE level {rank} ELSE 9 END LIMIT 1", (m["node"], m["row_id"])).fetchone()
            mitre = r[0] if r else ""
        out.append({"verdict": m["verdict"], "title": m.get("title") or "", "level": m.get("level") or "",
                    "tags": m.get("tags") or [], "note": m.get("note") or "", "ts": m.get("ts") or _own_time(m["node"], row), "node": m["node"],
                    "node_label": m.get("label") or m["node"], "row_id": m["row_id"], "summary": m.get("summary") or "",
                    "id": f"{m['node']}:{m.get('hash') or m['row_id']}", "row": row, "mitre": mitre, "files": [c["zip_name"]]})
    return out


def _once(marks):
    """The same row in two collections of a host is one item: the stronger verdict, both notes, both files."""
    out = {}
    for m in marks:
        a = out.setdefault(m["id"], m)
        if a is m:
            continue
        if m["verdict"] == "confirmed" != a["verdict"]:
            a["verdict"], a["title"], a["level"] = m["verdict"], m["title"], m["level"]
        if m["note"] and m["note"] not in a["note"]:
            a["note"] = "\n".join(x for x in (a["note"], m["note"]) if x)
        a["tags"] = a["tags"] + [t for t in m["tags"] if t not in a["tags"]]
        a["files"] = a["files"] + [f for f in m["files"] if f not in a["files"]]
    return sorted(out.values(), key=lambda m: m["ts"] or "")


def _event(hid, host, m, iocs):
    key = f"event:{hid}:{m['id']}"
    title = flat(m["title"] or m["summary"])[:200]
    if m["title"] == f"{m['node']} row {m['row_id']}" and m["row"].get("event_identifier"):  # Sungur's stand-in title
        title = flat(f"Event {m['row']['event_identifier']}, {m['row'].get('source_name') or m['node_label']}")[:200]
    if len(title) < 2:  # IRIS refuses shorter ones
        title = f"{flat(m['node_label'])}, row {m['row_id']}"
    lines = [f"Analyst: {m['note']}"] if m["note"] else []
    if m["summary"] and m["summary"] != m["title"]:
        lines.append(m["summary"])
    lines.append(f"Host: {host}")
    lines.append(f"Verdict: {m['verdict']}, {m['level'] or 'no level'}")
    raw = clean("\n".join(f"{k}: {v}" for k, v in m["row"].items()))
    if len(raw) > MAX_RAW:
        raw = raw[:MAX_RAW] + "\n[cut here: the full row is in Sungur]"
    return _item(key, "event", title, {
        "date": utc(m["ts"], "%Y-%m-%dT%H:%M:%S.%f"), "content": block("\n".join(lines)), "raw": raw,
        "source": flat(f"{m['node_label']}, row {m['row_id']} of {', '.join(m['files'])}")[:500],
        "tags": ",".join(["sungur", m["verdict"], *m["tags"]]), "color": COLORS[m["verdict"]],
        "category": CATEGORIES[chronicle.lane_of(m["mitre"])], "host": host, "iocs": sorted(iocs),
        "ref": "sungur-" + digest(key)[:16]})


def _ioc_items(found):
    """Neutral text only (see the rules above). Known to threat intel without a hit: not ticked in the preview."""
    cached, out = ti.cached_many([v for v, k in found.items() if k != "domain"]), []
    for value, kind in sorted(found.items(), key=lambda x: (x[1], x[0])):
        name = HASH_TYPES[len(value)] if kind == "hash" else "ip-any" if kind == "ip" else "domain"
        r = ti.compact(value, kind, cached[value]) if value in cached else None
        facts = [f"VirusTotal {r['vt']}" if r and r["vt"] and not r["vt"].startswith("0/0") else "",
                 f"AbuseIPDB score {r['abuse']}" if r and r["abuse"] is not None else ""]
        text = "; ".join(x for x in facts if x)
        it = _item(f"ioc:{value}", "ioc", value, {"ioc_value": value, "ioc_tags": "sungur", "type": name, "tlp": "amber",
                                                  "ioc_description": f"{text}. Added from Sungur." if text else "Added from Sungur."})
        it["tick"] = not (text and r["verdict"] == "clean_or_unknown")
        out.append(it)
    return out


def build(iid):
    """Everything this investigation would send: [{key, kind, title, body, hash}], and the hosts left out."""
    from . import main  # marks and case facts live there
    inv = next((i for i in store.list_investigations() if i["id"] == iid), None)
    if not inv:
        raise KeyError(iid)
    groups, pending = {}, []
    for c in sorted(inv["cases"], key=lambda c: c["created"]):
        if c["status"] in ("queued", "running"):
            pending.append(c["host"] or c["zip_name"])
        else:
            groups.setdefault(c["host_id"] or c["id"], []).append(c)
    items, files, names, overview, found = [], {}, set(), [], {}
    inv["hosts"] = list(groups)
    for hid, cases in groups.items():
        cases.sort(key=lambda c: (utc((c["facts"] or {}).get("collected")) or "", c["created"]))
        base = name = flat(cases[-1]["host"] or cases[-1]["name"])[:200]
        n = 1
        while name.lower() in names:  # two different computers with one name: IRIS takes a name once per case
            n += 1
            name = f"{base} ({n})"
        names.add(name.lower())
        infos, collections, marks, notes = [], [], [], []
        for c in cases:
            cur = store.case_db(c["id"])
            if cur is not None:
                infos.insert(0, main.info(cur).get("host") or {})
                marks += _marks(cur, c)
            at = utc((c["facts"] or {}).get("collected"))
            src = SOURCES.get(c["source_format"], c["source_format"] or "Evidence")
            levels = (c["summary"] or {}).get("levels") or {}
            hits = ", ".join(f"{levels[lv]:,} {lv}" for lv in ("critical", "high", "medium", "low") if levels.get(lv))
            collections.append(f"- {src}, {at.replace('T', ' ') + ' UTC' if at else 'collection time unknown'}: "
                               f"{code(c['zip_name'])}. Findings: {hits or 'none'}")
            if (c["notes"] or "").strip():
                notes.append(c["notes"].strip())
            f = files.setdefault(c["evidence_sha256"] or c["id"], {"case": c, "at": at, "src": src, "hosts": []})
            f["hosts"].append(name)
        facts = _host_facts(infos)
        desc = "\n".join(x for x in (facts["os"] and f"OS: {code(facts['os'])}", "Added from Sungur.") if x)
        items.append(_item(f"asset:{hid}", "asset", name, {
            "asset_name": name, "asset_description": desc, "asset_ip": facts["ip"], "asset_domain": facts["domain"],
            "asset_tags": "sungur", "type": _asset_type(facts["os"]), "compromise": "to be determined"}))
        marks = _once(marks)
        for m in marks:
            iocs = indicators(m["row"], m["node"], facts["domain"])
            found.update(iocs)
            if utc(m["ts"]):
                items.append(_event(hid, name, m, iocs))
        items.append(_item(f"note:{hid}", "note", f"Host {name}"[:155],
                           {"content": _host_note(name, facts, collections, notes, marks)}))
        overview.append(f"- {code(name)}: {len(cases)} collection{'s' * (len(cases) > 1)}, "
                        f"{len(marks)} marked item{'s' * (len(marks) != 1)}")
    items += _ioc_items(found)
    for key, f in files.items():
        c = f["case"]
        items.append(_item(f"evidence:{key}", "evidence", flat(c["zip_name"]), {
            "filename": flat(c["zip_name"])[:500], "file_size": int(c["evidence_size"] or 0),
            "file_hash": c["evidence_sha256"] or "", "acquisition_date": f["at"],
            "file_description": f"{f['src']} of {', '.join(code(n) for n in f['hosts'][:20])}. SHA-256 of the file; the file itself is in Sungur.",
            "type": EVIDENCE_TYPES.get(c["source_format"], "Unspecified")}))
    if groups:
        text = f"# {code(inv['name'])}\n\nHosts analysed in Sungur:\n\n" + "\n".join(overview)
        if (inv["notes"] or "").strip():
            text += "\n\n## Investigation notes\n\n" + fence(inv["notes"].strip())
        # named after the investigation: two of them can go to one IRIS case
        items.append(_item(f"note:{iid}", "note", f"Summary: {clean(inv['name'])}"[:155], {"content": text}))
    items.sort(key=lambda i: KINDS.index(i["kind"]))
    return inv, items, pending


def _item(key, kind, title, body):
    return {"key": key, "kind": kind, "title": title, "body": body, "hash": digest([title, body])}


def _host_note(name, facts, collections, notes, marks):
    out = [f"# {code(name)}", "\n".join(f"- {k}: {code(v)}" for k, v in
                                        (("OS", facts["os"]), ("IP", facts["ip"]), ("Domain", facts["domain"])) if v),
           "## Collections", "\n".join(collections),
           "Findings are rule hits, not verdicts. What an analyst marked suspicious or confirmed is in the timeline."]
    if notes:
        out += ["## Analyst notes", *(fence(n) for n in notes)]
    marks = [m for m in marks if not utc(m["ts"])]
    if marks:
        out.append(f"## Marked items without a time ({len(marks)})")
    for m in marks[:MAX_MARKS]:
        lines = [m["title"], f"Source: {m['node_label']}, row {m['row_id']}"]
        if m["summary"] and m["summary"] != m["title"]:
            lines.append(m["summary"])
        if m["note"]:
            lines.append(f"Analyst: {m['note']}")
        if m["tags"]:
            lines.append("Tags: " + ", ".join(m["tags"]))
        out += [f"### {m['verdict']}, {m['level'] or 'no level'}", fence("\n".join(lines))]
    if len(marks) > MAX_MARKS:
        out.append(f"{len(marks) - MAX_MARKS} more marked items are in Sungur.")
    return "\n\n".join(x for x in out if x)


# ---------------- links and jobs ----------------

def link(iid):
    with store.db() as c:
        r = c.execute("SELECT * FROM iris_links WHERE investigation=?", (iid,)).fetchone()
    return dict(r) if r else None


def links():
    """{investigation: {id, name, customer, url}} of those that have an IRIS case."""
    url = setting("url").rstrip("/")
    with store.db() as c:
        return {r["investigation"]: _public(dict(r), url) for r in
                c.execute("SELECT * FROM iris_links WHERE iris_case IS NOT NULL")}


def _public(r, url):
    return {"id": r["iris_case"], "name": r["name"], "customer": r["customer"], "url": f"{url}/case?cid={r['iris_case']}"}


def set_link(iid, **f):
    f["updated"] = time.time()
    with store.db() as c:
        c.execute("INSERT OR IGNORE INTO iris_links(investigation) VALUES(?)", (iid,))
        c.execute(f"UPDATE iris_links SET {','.join(k + '=?' for k in f)} WHERE investigation=?", (*f.values(), iid))


def forget(iid):
    """Drop the link and the investigation's jobs. IRIS is not touched."""
    with store.db() as c:
        c.execute("DELETE FROM iris_links WHERE investigation=?", (iid,))
        c.execute("DELETE FROM iris_declined WHERE investigation=?", (iid,))
        c.execute("DELETE FROM iris_jobs WHERE investigation=?", (iid,))


def sent_items(iris_case):
    with store.db() as c:
        return {r["key"]: dict(r) for r in c.execute("SELECT * FROM iris_items WHERE iris_case=?", (iris_case,))}


def _remember(iris_case, key, iris_id, item_hash, sent_hash=""):
    with store.db() as c:
        c.execute("INSERT OR REPLACE INTO iris_items VALUES(?,?,?,?,?,?)",
                  (iris_case, key, iris_id, item_hash, sent_hash, time.time()))


def declined(iid):
    """Keys the analyst left unticked at the last send: not ticked again by themselves."""
    with store.db() as c:
        return {r["key"] for r in c.execute("SELECT key FROM iris_declined WHERE investigation=?", (iid,))}


def set_declined(iid, keys):
    with store.db() as c:
        c.execute("DELETE FROM iris_declined WHERE investigation=?", (iid,))
        c.executemany("INSERT INTO iris_declined VALUES(?,?)", [(iid, k) for k in keys])


def active_job(iid):
    with store.db() as c:
        return c.execute("SELECT id FROM iris_jobs WHERE investigation=? AND state IN ('queued','running')", (iid,)).fetchone()


def queue(iid, target, items, user):
    """target: {} for the linked case, {"case": id, name, customer} or {"new": {...}}."""
    jid, now = uuid.uuid4().hex[:12], time.time()
    with store.db() as c:
        c.execute("INSERT INTO iris_jobs(id,investigation,state,target,items,created_by,created,updated) "
                  "VALUES(?,?,'queued',?,?,?,?,?)", (jid, iid, json.dumps(target), json.dumps(items), user, now, now))
    return jid


def last_job(iid):
    with store.db() as c:
        r = c.execute("SELECT id, state, message, results, created_by, created, updated FROM iris_jobs "
                      "WHERE investigation=? ORDER BY created DESC LIMIT 1", (iid,)).fetchone()
    return {**dict(r), "results": json.loads(r["results"])} if r else None


def _update_job(jid, **f):
    f["updated"] = time.time()
    with store.db() as c:
        c.execute(f"UPDATE iris_jobs SET {','.join(k + '=?' for k in f)} WHERE id=?", (*f.values(), jid))


# ---------------- sending ----------------

def _find_case(cl, ref):
    return next((c for c in cl.cases() if ref in c["description"]), None)


def _target_case(cl, job):
    """The IRIS case to send to, created if the analyst asked for a new one. Never creates a second one."""
    iid, target = job["investigation"], json.loads(job["target"])
    have = link(iid)
    if have and have["iris_case"]:
        return have["iris_case"]
    if target.get("case"):
        set_link(iid, iris_case=target["case"], name=target["name"], customer=target["customer"], created_by=job["created_by"])
        return target["case"]
    new = target["new"]
    ref = have["ref"] if have and have["ref"] else f"sungur-{iid}-{uuid.uuid4().hex[:6]}"
    set_link(iid, ref=ref, created_by=job["created_by"])  # before the call: found again if the answer gets lost
    case = _find_case(cl, ref)
    if not case:
        desc = f"Created from Sungur by {code(job['created_by'])}. The findings are in the notes, folder {FOLDER}.\n\nReference: {ref}"
        failed = None
        try:
            cl.add_case(new["name"], desc, new["ticket"], new["customer"], new["template"])
        except IrisError as e:
            failed = e
        case = _find_case(cl, ref)
        if not case:
            # only these are certain to have saved nothing; a failing template leaves a case nobody was given access to
            if failed and (failed.status in (401, 403) or str(failed).startswith("Data error")):
                raise failed
            raise IrisError(0, f"IRIS did not confirm the new case ({failed or 'it is not in the case list'}). It may exist "
                               f"without access for Sungur: look in IRIS for \"{new['name']}\" before you send again")
    set_link(iid, iris_case=case["id"], name=case["name"], customer=case["customer"])
    return case["id"]


def _footer(user):
    return f"\n\n---\nSent from Sungur by {code(user)}. Sungur updates this note until someone edits it here."


# what a person can change on an event; the flag and comments are not counted as an edit and stay as they are
EVENT_FIELDS = ("event_title", "event_date", "event_tz", "event_content", "event_raw", "event_source", "event_tags",
                "event_color", "event_category_id", "event_in_graph", "event_in_summary")
EVENT_FOOT = "\n\nSent from Sungur by "


def _event_state(e):
    return digest([[str(e.get(f) or "") for f in EVENT_FIELDS], sorted(e.get("event_assets") or []),
                   sorted(e.get("event_iocs") or [])])


class _Sender:
    """Sends the items of one job into one IRIS case. Each method returns (state, message, IRIS id)."""
    def __init__(self, cl, cid, user):
        self.cl, self.cid, self.user = cl, cid, user
        self.sent = sent_items(cid)
        self.lists = {}

    def _list(self, name, load):
        if name not in self.lists:
            self.lists[name] = load()
        return self.lists[name]

    def asset(self, it):
        b = dict(it["body"])
        have = self._assets()
        if b["asset_name"].lower() in have:
            return "exists", "", have[b["asset_name"].lower()]
        types = self._list("asset_types", self.cl.asset_types)
        kind, status = b.pop("type"), COMPROMISE[b.pop("compromise")]
        if kind not in types:
            raise IrisError(400, f"IRIS has no asset type \"{kind}\"")
        # IRIS saves an asset without an analysis status, but then leaves it out of the case's asset list
        analysis = self._list("analysis", self.cl.analysis_statuses)
        aid = have[b["asset_name"].lower()] = self.cl.add_asset(self.cid, {
            **b, "asset_type_id": types[kind], "asset_compromise_status_id": status,
            "analysis_status_id": analysis.get("Unspecified") or min(analysis.values())})
        return "created", "", aid

    def _assets(self):
        return self._list("assets", lambda: {a["asset_name"].lower(): a["asset_id"] for a in self.cl.assets(self.cid)})

    def _iocs(self):
        return self._list("iocs", lambda: {i["ioc_value"].lower(): i["ioc_id"] for i in self.cl.iocs(self.cid)})

    def ioc(self, it):
        b, have = dict(it["body"]), self._iocs()
        if b["ioc_value"] in have:
            return "exists", "", have[b["ioc_value"]]
        types, tlps = self._list("ioc_types", self.cl.ioc_types), self._list("tlps", self.cl.tlps)
        kind, tlp = b.pop("type"), b.pop("tlp")
        if kind not in types or tlp not in tlps:
            raise IrisError(400, f"IRIS has no IOC type \"{kind}\" or no TLP \"{tlp}\"")
        got = self.cl.add_ioc(self.cid, {**b, "ioc_type_id": types[kind], "ioc_tlp_id": tlps[tlp]})
        have[b["ioc_value"]] = got["ioc_id"]
        known = got.get("ioc_description") != b["ioc_description"] or got.get("ioc_tlp_id") != tlps[tlp]
        return "created", "known from another case: linked, its text and TLP stay as they are" if known else "", got["ioc_id"]

    def event(self, it):
        b, old = it["body"], self.sent.get(it["key"])
        events = self._list("events", lambda: {e["event_id"]: e.get("event_content") or "" for e in self.cl.events(self.cid)})
        eid = old["iris_id"] if old else next((i for i, text in events.items() if b["ref"] in text), None)
        if old and eid not in events:
            return "skipped", "deleted in IRIS", eid
        categories = self._list("categories", self.cl.categories)
        if b["category"] not in categories:
            raise IrisError(400, f"IRIS has no event category \"{b['category']}\"")
        asset = self._assets().get(b["host"].lower())
        message = "" if asset else "the host is not an asset of this case, so it is not linked"
        body = {"event_title": it["title"], "event_date": b["date"], "event_tz": "+00:00", "event_raw": b["raw"],
                "event_content": f"{b['content']}{EVENT_FOOT}{code(flat(self.user))}. Reference: {code(b['ref'])}",
                "event_source": b["source"], "event_tags": b["tags"], "event_color": b["color"],
                "event_category_id": categories[b["category"]], "event_in_graph": True, "event_in_summary": False,
                "event_assets": [asset] if asset else [], "event_iocs": [i for v, i in self._iocs().items() if v in b["iocs"]],
                "event_sync_iocs_assets": True}
        state = "created"
        if eid:
            now = self.cl.event(self.cid, eid)
            self.sent_hash = _event_state(now)
            if old and old["sent_hash"] != self.sent_hash:
                return "skipped", "edited in IRIS, left as it is", eid
            if not old:  # sent before, but the answer got lost: complete it, unless someone worked on it since
                same = [now.get("event_title"), (now.get("event_content") or "").split(EVENT_FOOT)[0], now.get("event_raw") or ""]
                if same != [it["title"], b["content"], b["raw"]]:
                    return "skipped", "already there with another text", eid
            if old and not b.get("chosen"):  # the category may have been chosen by hand at the first send
                body["event_category_id"] = now.get("event_category_id") or body["event_category_id"]
            self.cl.update_event(self.cid, eid, body)
            state = "updated" if old else "exists"
        else:
            eid = self.cl.add_event(self.cid, body)
        self.sent_hash = _event_state(self.cl.event(self.cid, eid))
        return state, message, eid

    def evidence(self, it):
        b = dict(it["body"])
        for e in self._list("evidences", lambda: self.cl.evidences(self.cid)):
            if (b["file_hash"] and (e.get("file_hash") or "").lower() == b["file_hash"].lower()) or \
                    (not b["file_hash"] and e.get("filename") == b["filename"]):
                return "exists", "", e["id"]
        types = self._list("evidence_types", self.cl.evidence_types)
        kind = b.pop("type")
        type_id = types.get(kind) or types.get("Unspecified")
        body = {k: v for k, v in {**b, "type_id": type_id}.items() if v is not None}
        return "created", "", self.cl.add_evidence(self.cid, body)

    def _folder(self):
        f = next((f for f in self.cl.folders(self.cid) if f["name"] == FOLDER), None)
        return (f["id"], {n["title"]: n["id"] for n in f["notes"]}) if f else (self.cl.add_folder(self.cid, FOLDER), {})

    def note(self, it):
        title, content = it["title"], it["body"]["content"] + _footer(self.user)
        old = self.sent.get(it["key"])
        folder, notes = self._list("folder", self._folder)
        nid = notes.get(title)
        if old and old["iris_id"] in notes.values():  # still there, perhaps renamed
            nid = old["iris_id"]
        elif old and not nid:
            return "skipped", "deleted or moved in IRIS", old["iris_id"]
        if not nid:
            nid = self.cl.add_note(self.cid, folder, title, content)
            notes[title] = nid
            self.sent_hash = digest(content)
            return "created", "", nid
        now = self.cl.note(self.cid, nid)
        text = now.get("note_content") or ""
        self.sent_hash = digest(text)
        if text == content and now.get("note_title") == title:
            return "exists", "", nid
        if not old and text.split("\n\n---\nSent from Sungur")[0] == it["body"]["content"]:
            return "exists", "", nid  # an interrupted send, by whoever
        if not old:
            return "skipped", "a note with this title is already there", nid
        if old["sent_hash"] != digest(text):
            return "skipped", "edited in IRIS, left as it is", nid
        self.cl.update_note(self.cid, nid, title, content)
        self.sent_hash = digest(content)
        return "updated", "", nid

    def send(self, it):
        old = self.sent.get(it["key"])
        if old and old["hash"] == it["hash"]:
            return "unchanged", ""
        self.sent_hash = ""
        state, message, iris_id = getattr(self, it["kind"])(it)
        if state != "skipped":
            _remember(self.cid, it["key"], iris_id, it["hash"], self.sent_hash)
        return state, message


def run_job(job):
    results, iid, state, message = [], job["investigation"], "done", ""
    items = json.loads(job["items"])
    try:
        cl = client()
        cl.check_version()
        s = _Sender(cl, _target_case(cl, job), job["created_by"])
        for it in items:
            try:
                st, msg = s.send(it)
            except IrisError as e:
                if e.status in (0, 401, 403):  # nothing after this can work
                    raise
                st, msg = "failed", str(e)
            results.append({"kind": it["kind"], "title": it["title"], "state": st, "message": msg})
            _update_job(job["id"], results=json.dumps(results), message=f"{len(results)} of {len(items)}")
        bad = sum(r["state"] == "failed" for r in results)
        if bad:
            state, message = "failed", f"{bad} of {len(items)} items were not accepted"
    except IrisError as e:
        state, message = "failed", str(e)
    except Exception as e:  # noqa: BLE001  (a surprise in one job must not stop the others)
        log.exception("IRIS job %s", job["id"])
        state, message = "failed", f"unexpected error: {type(e).__name__}"
    # the texts are not needed any more: only the result stays in Sungur
    _update_job(job["id"], state=state, message=message[:600], items="[]", results=json.dumps(results))
    counts = {}
    for r in results:
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    hxstore.audit(job["created_by"], "iris.send.done", None, (store.get_investigation(iid) or {}).get("name") or iid, state,
                  {"iris_case": (link(iid) or {}).get("iris_case"), "items": counts, "message": message[:300]})


def work_once():
    """Run the oldest queued job. True if there was one."""
    with store.db() as c:
        r = c.execute("SELECT * FROM iris_jobs WHERE state='queued' ORDER BY created LIMIT 1").fetchone()
        if not r:
            return False
        c.execute("UPDATE iris_jobs SET state='running', updated=? WHERE id=?", (time.time(), r["id"]))
    run_job(dict(r))
    return True


def run_forever(running):
    """Thread of the hxsync service. Jobs cut off by a restart are not repeated by themselves."""
    with store.db() as c:
        c.execute("UPDATE iris_jobs SET state='failed', items='[]', message='interrupted by a restart: send again, "
                  "nothing is sent twice' WHERE state='running'")
    while running():
        try:
            busy = work_once()
        except Exception:  # noqa: BLE001
            log.exception("IRIS queue")
            busy = False
        if not busy:
            time.sleep(1)
