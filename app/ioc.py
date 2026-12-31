"""The IOC list of an investigation: what was found in marked items, and what analysts add.

- Found: file hashes, public IPs and domains in rows marked suspicious or confirmed. Worked out on every read, so the
  list follows the marks. Nothing is stored until an analyst changes such an entry.
- Added: from an evidence row, selected text, the Toolbox or by hand, also defanged (hxxp, [.]).
- Verdict "benign" means "not an IOC": the value stays out, also when it is found again.

Values are written by attackers. A value with <, >, a quote or control characters is refused: no real indicator needs
them, and the systems a list is copied to may show values in places where they could do harm.
"""
import ipaddress
import json
import re
import time
from urllib.parse import urlsplit

from . import store, ti

SCHEMA = """
CREATE TABLE IF NOT EXISTS iocs(id INTEGER PRIMARY KEY, investigation TEXT, key TEXT, value TEXT, type TEXT,
  verdict TEXT, tlp TEXT, note TEXT DEFAULT '', source TEXT DEFAULT '[]', created_by TEXT, created REAL,
  updated_by TEXT, updated REAL, UNIQUE(investigation, key));
CREATE TABLE IF NOT EXISTS ioc_searched(case_id TEXT, key TEXT, db REAL, at REAL, PRIMARY KEY(case_id, key));
CREATE TABLE IF NOT EXISTS ioc_seen(case_id TEXT, key TEXT, node TEXT, label TEXT, rows INTEGER, row INTEGER, first TEXT, last TEXT,
  PRIMARY KEY(case_id, key, node));
CREATE TRIGGER IF NOT EXISTS ioc_case_gone AFTER DELETE ON cases BEGIN
  DELETE FROM ioc_searched WHERE case_id = OLD.id; DELETE FROM ioc_seen WHERE case_id = OLD.id; END;
"""
TYPES = ("ip", "domain", "url", "md5", "sha1", "sha256", "filename", "file-path", "regkey", "email")
VERDICTS = ("suspicious", "confirmed", "benign")
TLPS = ("red", "amber+strict", "amber", "green", "clear")
HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
MAX_VALUE, MAX_PASTE, MAX_LIST = 1000, 500, 2000


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


# ---------------- reading a value ----------------

_REFUSED = re.compile("[<>\"\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]")
_URL = re.compile(r"(?i)^[a-z][a-z0-9+.-]{1,15}://\S+$")
_EMAIL = re.compile(r"(?i)^[a-z0-9._%+'-]{1,64}@((?:[a-z0-9-]{1,63}\.)+[a-z]{2,24})$")
_REGKEY = re.compile(r"(?i)^(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKCC|HKU)\\.")
_PATH = re.compile(r"^(?:[A-Za-z]:\\|\\\\[^\\]|%\w+%\\|/[^/\s])")
_FILE = re.compile(r"(?i)\.(?:exe|dll|sys|scr|cpl|ocx|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|url|iso|img|cab|msi|jar|"
                   r"txt|log|tmp|dat|bin|ini|xml|json|cfg|conf|zip|7z|rar|gz|tgz|doc|docx|docm|xls|xlsx|xlsm|ppt|pptx|pptm|"
                   r"rtf|pdf|one|evtx|db|sqlite|py|sh|elf|so|php|asp|aspx|jsp)$")


def refang(s):
    s = re.sub(r"(?i)\bh(?:xx|\*\*)p(s?)(?=\W)", r"http\1", s)
    s = re.sub(r"(?i)\bfxp(?=\W)", "ftp", s)
    s = re.sub(r"\[://\]", "://", s)
    s = re.sub(r"(?i)\[\s*(?:\.|dot)\s*\]|\((?:\.|dot)\)|\{(?:\.|dot)\}", ".", s)
    s = re.sub(r"\[:\]", ":", s)
    return re.sub(r"(?i)\[(?:@|at)\]|\((?:@|at)\)", "@", s)


def _url(v):
    try:
        u = urlsplit(v)
        host, _ = u.hostname, u.port
    except ValueError:
        host = None
    if not host:
        raise ValueError("not a complete URL")
    i = v.index("://") + 3
    end = min((p for p in (v.find(ch, i) for ch in "/?#") if p >= 0), default=len(v))
    at = v.rfind("@", i, end) + 1 or i
    return v[:i].lower() + v[i:at] + v[at:end].lower() + v[end:]  # only scheme and host ignore case


def classify(text, want=""):
    """(type, value) of one indicator, refanged and in one spelling. want: the type an analyst chose instead."""
    v = refang(text.strip().strip("'\"`,;").strip())
    if not v or len(v) > MAX_VALUE:
        raise ValueError("empty or too long")
    if _REFUSED.search(v):
        raise ValueError("contains characters that no indicator has")
    kind = _kind(v)
    if want and want != kind:
        if want not in TYPES:
            raise ValueError("unknown IOC type")
        fits = {"filename": not re.search(r"[\\/]", v), "file-path": bool(re.search(r"[\\/]", v)) and kind != "url",
                "domain": bool(_DOMAIN.match(v)), "regkey": "\\" in v}
        if not fits.get(want):
            raise ValueError(f"this is not a {want}")
        kind = want
    if kind is None:
        raise ValueError("not recognised as an indicator")
    if kind in ("md5", "sha1", "sha256"):
        v = v.lower()
        if v in ti.EMPTY_HASHES:
            raise ValueError("the hash of an empty file")
    elif kind == "ip":
        v = str(ipaddress.ip_address(_without_port(v)))
    elif kind == "domain":
        v = v.rstrip(".").lower()
    elif kind == "email":
        v = v.lower()
    elif kind == "url":
        v = _url(v)
    return kind, v


def _without_port(v):
    m = re.fullmatch(r"((?:\d{1,3}\.){3}\d{1,3}):\d{1,5}|\[([0-9a-fA-F:.]+)\](?::\d{1,5})?", v)
    return (m[1] or m[2]) if m else v


def _kind(v):
    if ti.HASH_RE.match(v):
        return HASH_TYPES[len(v)]
    try:
        ipaddress.ip_address(_without_port(v))
        return "ip"
    except ValueError:
        pass
    if _URL.match(v):
        return "url"
    if _EMAIL.match(v):
        return "email"
    if _REGKEY.match(v):
        return "regkey"
    if _PATH.match(v):
        return "file-path"
    if _FILE.search(v) and not re.search(r"[\s\\/:*?|]", v):
        return "filename"
    return "domain" if _DOMAIN.match(v.rstrip(".")) else None


def parse(text):
    """Every indicator in pasted text: [{value, type}] and [{value, error}] for lines without one. A line that is not
    one indicator is read word by word."""
    out, seen = [], set()
    for line in text.splitlines():
        if not line.strip():
            continue
        if len(out) >= MAX_PASTE:
            break
        try:
            found = [classify(line)]
        except ValueError as e:
            found, why = [], str(e)
            for word in re.split(r"[\s,;|<>\"]+", refang(line)):
                try:
                    found.append(classify(word.lstrip("([{'`").rstrip(")]}'`.:")))
                except ValueError:
                    pass
            if not found:
                out.append({"value": line.strip()[:200], "error": why})
        for kind, v in found:
            if fold(v) not in seen:
                seen.add(fold(v))
                out.append({"value": v, "type": kind})
    return out[:MAX_PASTE]


def fold(value):
    """The same indicator in another spelling has the same key. Paths of URLs and Linux files keep their case."""
    return value if "://" in value or value.startswith("/") else value.lower()


def _internal_name(name, own_domains):
    name = name.rstrip(".").lower()
    return "." not in name or name.endswith(_INTERNAL) or any(d and (name == d.lower() or name.endswith("." + d.lower())) for d in own_domains)


def warning(kind, value, own_domains=()):
    """Why this value should not be shared without a look: whoever gets it may look it up on the internet."""
    host = value
    if kind == "url":
        u = urlsplit(value)
        if u.username or u.password or u.query:
            return "the URL has a query or a user name: it can contain a secret"
        host = u.hostname or ""
    elif kind == "email":
        host = value.rsplit("@", 1)[1]
    elif kind not in ("ip", "domain"):
        return ""
    if ti.kind_of(host) == "ip":
        return "internal address" if ti.allowed(host)[1] else ""
    return "internal name" if _internal_name(host, own_domains) else ""


# ---------------- in evidence rows ----------------

_IP4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_LABELLED = re.compile(r"(?i)\b(?:md5|sha-?1|sha-?256)\s*[=:]\s*([0-9a-f]{32,64})\b")  # Sysmon: "SHA256=...,IMPHASH=..."
_URL_HOST = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://(?:[^\s/@\"'<>]*@)?([a-z0-9_.-]+)")
_DOMAIN = re.compile(r"(?i)^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$")
_INTERNAL = (".local", ".localdomain", ".lan", ".internal", ".intranet", ".corp", ".home", ".arpa", ".invalid", ".test")
_NAME_COLUMNS = {"queryname", "remotehost", "destinationhostname"}
_DNS_COLUMNS = {"hostname", "host", "name", "recordname"}  # in a DNS artifact; elsewhere these name the computer itself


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
    names stay out: they are no indicators, and whoever gets the list may look them up on the internet."""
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

def row_text(row):
    return "\n".join(text for _, text in _strings(row)).lower()


_HIVES = {"hklm": "hkey_local_machine", "hkcu": "hkey_current_user", "hkcr": "hkey_classes_root", "hku": "hkey_users", "hkcc": "hkey_current_config"}


def spellings(value):
    """How evidence can write this value, in lower case: HKLM is also HKEY_LOCAL_MACHINE."""
    v = value.lower()
    hive, _, rest = v.partition("\\")
    other = _HIVES.get(hive) or next((k for k, long in _HIVES.items() if long == hive), None)
    return [v, f"{other}\\{rest}"] if other and rest else [v]


def mentions(value, text):
    """Is this value in the text (row_text()) as a whole? evil.com is not in notevil.com, 1.2.3.4 not in 1.2.3.40."""
    return any(v in text and re.search(r"(?<![\w.-])" + re.escape(v) + r"(?![\w-]|\.\w)", text) for v in spellings(value))


def of_row(row, node="", own_domain=""):
    """What the row panel offers to add: [(type, value)], URLs first."""
    out = {}
    for _, text in _strings(row):
        for m in re.findall(r"(?i)\b(?:https?|ftp)://[^\s\"'<>|]+", text)[:20]:
            try:
                kind, v = classify(m.rstrip(".,;:)]}"))
                out.setdefault(v, kind)
            except ValueError:
                pass
    for v, kind in indicators(row, node, own_domain).items():
        out.setdefault(v, HASH_TYPES[len(v)] if kind == "hash" else kind)
    return [(kind, v) for v, kind in out.items()][:30]


# ---------------- the list ----------------

def stored(iid):
    with store.db() as c:
        return {r["key"]: {**dict(r), "source": json.loads(r["source"])}
                for r in c.execute("SELECT * FROM iocs WHERE investigation=? ORDER BY created, id", (iid,))}


def merge(have, found, own_domains=()):
    """One list of stored and found entries. found: {key: {value, type, hosts, rows}}. An entry nobody judged has no verdict."""
    out = {}
    for key in [*have, *(k for k in found if k not in have)]:
        s, f = have.get(key), found.get(key)
        e = {k: s[k] for k in ("id", "value", "type", "verdict", "tlp", "note", "source", "created_by", "created")} if s else \
            {"id": None, "value": f["value"], "type": f["type"], "verdict": "", "tlp": "amber", "note": "", "source": [],
             "created_by": "", "created": None}
        e.update(key=key, found=bool(f), hosts=f["hosts"] if f else [], warning=warning(e["type"], e["value"], own_domains))
        e["source"] = e["source"] + [r for r in (f["rows"] if f else []) if r not in e["source"]]
        e["hosts"] = e["hosts"] + sorted({r["host"] for r in e["source"]} - set(e["hosts"]))
        out[key] = e
    return out


def save(iid, entries, user):
    """Add entries, or change those already there: [{value, type, verdict, tlp, note, source}]. A missing or None field
    keeps what is stored. Returns (added, changed)."""
    now, have, added, changed = time.time(), stored(iid), 0, 0
    if len({*have, *(fold(e["value"]) for e in entries)}) > MAX_LIST:
        raise ValueError(f"an investigation can have {MAX_LIST:,} IOCs")
    with store.db() as c:
        for e in entries:
            key = fold(e["value"])
            old = have.get(key)
            if not old:
                c.execute("INSERT INTO iocs(investigation,key,value,type,verdict,tlp,note,source,created_by,created,updated_by,updated) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                          (iid, key, e["value"], e["type"], e.get("verdict") or "suspicious", e.get("tlp") or "amber",
                           e.get("note") or "", json.dumps(e.get("source") or []), user, now, user, now))
                added += 1
                continue
            source = old["source"] + [s for s in e.get("source") or [] if s not in old["source"]]
            new = {k: e[k] if e.get(k) is not None else old[k] for k in ("type", "verdict", "tlp", "note")}
            if source != old["source"] or any(new[k] != old[k] for k in new):
                c.execute("UPDATE iocs SET type=?, verdict=?, tlp=?, note=?, source=?, updated_by=?, updated=? WHERE id=?",
                          (new["type"], new["verdict"], new["tlp"], new["note"], json.dumps(source[:50]), user, now, old["id"]))
                changed += 1
    return added, changed


def remove(iid, ioc_id):
    with store.db() as c:
        r = c.execute("SELECT value FROM iocs WHERE investigation=? AND id=?", (iid, ioc_id)).fetchone()
        c.execute("DELETE FROM iocs WHERE investigation=? AND id=?", (iid, ioc_id))
    return r["value"] if r else None


# ---------------- where they appear (filled by iocseen.py) ----------------

def searched(case_ids):
    """{case id: {key: state of the case database when it was searched}}"""
    out = {}
    with store.db() as c:
        for r in c.execute("SELECT * FROM ioc_searched WHERE case_id IN (SELECT value FROM json_each(?))", (json.dumps(case_ids),)):
            out.setdefault(r["case_id"], {})[r["key"]] = r["db"]
    return out


def save_seen(cid, stamp, keys, hits):
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT 1 FROM cases WHERE id=?", (cid,)).fetchone():  # not deleted meanwhile
            c.executemany("DELETE FROM ioc_seen WHERE case_id=? AND key=?", [(cid, k) for k in keys])
            c.executemany("INSERT INTO ioc_seen(case_id,key,node,label,rows,row,first,last) VALUES(?,?,?,?,?,?,?,?)", [(cid, *h) for h in hits])
            c.executemany("INSERT OR REPLACE INTO ioc_searched VALUES(?,?,?,?)", [(cid, k, stamp, time.time()) for k in keys])
        c.execute("COMMIT")


def add_seen(iocs, hosts, stamps):
    """Give each entry its "seen": [{case, host, node, label, rows, row, first, last}], and add these hosts to it.
    hosts, stamps: by case id. Returns how many collections are not searched for all entries yet."""
    done, seen = searched(list(hosts)), {}
    with store.db() as c:
        for r in c.execute("SELECT * FROM ioc_seen WHERE case_id IN (SELECT value FROM json_each(?)) ORDER BY rows DESC", (json.dumps(list(hosts)),)):
            if done.get(r["case_id"], {}).get(r["key"]) == stamps[r["case_id"]]:  # row numbers change with a new parse
                seen.setdefault(r["key"], []).append({"case": r["case_id"], "host": hosts[r["case_id"]],
                                                      **{k: r[k] for k in ("node", "label", "rows", "row", "first", "last")}})
    for e in iocs:
        e["seen"] = sorted(seen.get(e["key"], []), key=lambda s: s["host"])  # most rows first within a host
        e["hosts"] = e["hosts"] + sorted({s["host"] for s in e["seen"]} - set(e["hosts"]))
    wanted = [e["key"] for e in iocs if e["verdict"] != "benign"]
    return sum(1 for cid in hosts if any(done.get(cid, {}).get(k) != stamps[cid] for k in wanted))


def forget(iid):
    with store.db() as c:
        c.execute("DELETE FROM iocs WHERE investigation=?", (iid,))
