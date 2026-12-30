"""Detection rules as something an admin can look at and tune.

Bundled rules (app/rules/*.yaml, and Hayabusa / Chainsaw / the reference lists in the image) are never
changed. What an admin changes is a layer in app.db, read by the web app and by the detect stage:

  rule_settings   on / off / level, per rule
  rule_custom     Sungur SQL rules written or edited here (same id as a bundled rule = replaces it)

Admin-written SQL runs in the worker, which can see /data, so it goes through validate(): the whole query
must be one plain SELECT over the rule's table, built only from the expressions and functions below.
"""
import json
import re
import threading
import time
from pathlib import Path

import duckdb
import yaml

from . import store

APP = Path(__file__).parent
TV_DIR = APP / "rules"
HAYABUSA = Path("/opt/hayabusa/rules")
CHAINSAW = Path("/opt/chainsaw/rules")
LISTS = Path("/opt/lists")

LEVELS = ["critical", "high", "medium", "low", "info"]
LEVEL_MAP = {"crit": "critical", "critical": "critical", "high": "high", "med": "medium", "medium": "medium",
             "low": "low", "info": "info", "informational": "info"}
SOURCES = {"tv": "Sungur", "hayabusa": "Hayabusa / Sigma", "chainsaw": "Chainsaw", "list": "Reference lists"}
# reference lists match by indicator, so they are switched as a whole; key = the part after "list:" in findings
LIST_FILES = {"lolrmm": ("LOLRMM: remote management tools", "lolrmm.json"),
              "loldrivers": ("LOLDrivers: vulnerable and malicious drivers", "loldrivers.json"),
              "signature-base": ("signature-base: file name indicators", "filename-iocs.txt"),
              "keywords": ("ThreatHunting-Keywords: tool keywords", "offensive_tool_keyword.csv")}

SCHEMA = """
CREATE TABLE IF NOT EXISTS rule_settings(
  source TEXT, key TEXT, enabled INTEGER, level TEXT DEFAULT '', updated_by TEXT, updated REAL,
  PRIMARY KEY(source, key));
CREATE TABLE IF NOT EXISTS rule_custom(
  id TEXT PRIMARY KEY, body TEXT NOT NULL, created_by TEXT, created REAL, updated_by TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS rule_history(
  id TEXT, at REAL, user TEXT, body TEXT);
"""


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


def _rows(sql, args=()):
    """Read from app.db; nothing there yet (no file, or no rule tables) means nothing was changed."""
    if not store.APP_DB.exists():
        return []
    with store.db() as c:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE name='rule_settings'").fetchone():
            return []
        return [dict(r) for r in c.execute(sql, args).fetchall()]


# ---------------- on / off / level ----------------

def settings():
    return {(r["source"], r["key"]): r for r in _rows("SELECT * FROM rule_settings")}


def set_setting(source, key, enabled, level, user):
    """enabled: None = as shipped, True = on (also shows a rule hidden by default), False = off."""
    init()
    with store.db() as c:
        if enabled is None and not level:
            c.execute("DELETE FROM rule_settings WHERE source=? AND key=?", (source, key))
        else:
            c.execute("INSERT OR REPLACE INTO rule_settings(source,key,enabled,level,updated_by,updated) "
                      "VALUES(?,?,?,?,?,?)",
                      (source, key, None if enabled is None else int(enabled), level or "", user, time.time()))


def finding_key(source, rule_id, title):
    """The (source, key) a finding's rule is tuned under; None for findings that are not from a rule here."""
    if source == "tv-rule":
        return "tv", rule_id
    if source in ("hayabusa", "velociraptor:hayabusa"):
        return "hayabusa", rule_id or title
    if source == "chainsaw":
        return "chainsaw", title  # Chainsaw rules carry no id of their own
    if source.startswith("list:"):
        return "list", source[5:]
    return None


def suppressed_sql(default, cfg):
    """SQL over the findings columns: hidden by default unless switched on here, or switched off here."""
    def ql(s):
        return "'" + str(s).replace("'", "''") + "'"
    match = {"tv": "source = 'tv-rule' AND rule_id IN ({})",
             "hayabusa": "source IN ('hayabusa', 'velociraptor:hayabusa') AND coalesce(nullif(rule_id, ''), rule_title) IN ({})",
             "chainsaw": "source = 'chainsaw' AND rule_title IN ({})",
             "list": "source IN ({})"}

    def any_of(enabled):
        keys = {}
        for (src, key), r in cfg.items():
            if r["enabled"] == enabled and src in match:
                keys.setdefault(src, []).append(ql("list:" + key if src == "list" else key))
        return " OR ".join(f"({match[s].format(', '.join(sorted(k)))})" for s, k in sorted(keys.items())) or "FALSE"
    return f"((({default}) AND NOT ({any_of(1)})) OR ({any_of(0)}))"


# ---------------- validating admin SQL ----------------

FIELDS = ("id", "title", "level", "node", "where", "summary", "time", "mitre", "description")
MAX_SQL = 4000
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{2,63}$")
NODE_RE = re.compile(r"^[a-z0-9_]{1,80}$")
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
CLASSES = {"COLUMN_REF", "CONSTANT", "FUNCTION", "OPERATOR", "COMPARISON", "CONJUNCTION", "CAST", "TYPE", "CASE",
           "BETWEEN"}
# scalar string / number / date functions only: nothing that reads files, settings or the environment,
# and nothing that can make a value of unbounded size from a small one (repeat, lpad, range, ...)
FUNCTIONS = {
    "lower", "upper", "length", "len", "strlen", "substr", "substring", "left", "right", "trim", "ltrim", "rtrim",
    "replace", "reverse", "concat", "concat_ws", "split_part", "contains", "starts_with", "ends_with", "prefix",
    "suffix", "instr", "strpos", "position",
    "regexp_matches", "regexp_full_match", "regexp_extract",
    "nullif", "ifnull", "greatest", "least", "abs", "round", "floor", "ceil", "trunc",
    "strftime", "strptime", "try_strptime", "date_diff", "datediff", "date_part", "date_trunc", "epoch",
    "year", "month", "day", "hour", "minute", "dayofweek", "isodow", "to_days", "to_hours", "to_minutes",
    "||", "+", "-", "*", "/", "%", "~~", "!~~", "~~*", "!~~*", "like_escape",
}
_parser = threading.local()


def compose(rule, table):
    """The query a custom rule runs. Each expression is bracketed and ends on its own line, so it cannot
    comment out or re-shape what follows. A time that is no timestamp becomes empty: one such value in the
    findings would otherwise fail the whole detect stage."""
    return (f"SELECT row_id, try_cast(({rule.get('time') or 'NULL'}\n) AS TIMESTAMP) AS ts, "
            f"({rule.get('summary') or 'NULL'}\n) AS s "
            f"FROM \"{table}\" WHERE ({rule['where']}\n)")


def _walk(node):
    if isinstance(node, list):
        for v in node:
            _walk(v)
        return
    if not isinstance(node, dict):
        return
    cls = node.get("class")
    if cls is not None and cls not in CLASSES:
        names = {"SUBQUERY": "a subquery", "WINDOW": "a window function", "STAR": "*", "LAMBDA": "a lambda",
                 "PARAMETER": "a parameter"}
        raise ValueError(f"{names.get(cls, cls)} is not allowed in a rule")
    if cls == "FUNCTION":
        name = node.get("function_name", "")
        if (name not in FUNCTIONS or node.get("schema") or node.get("catalog") or node.get("filter")
                or node.get("distinct") or (node.get("order_bys") or {}).get("orders")):
            raise ValueError(f"the function {name}() is not allowed in a rule")
    for v in node.values():
        _walk(v)


def check_sql(rule):
    """Raise ValueError unless the rule's SQL is one plain SELECT made of allowed expressions."""
    for k in ("where", "summary", "time"):
        v = rule.get(k) or ""
        if len(v) > MAX_SQL:
            raise ValueError(f"'{k}' is longer than {MAX_SQL} characters")
    if not (rule.get("where") or "").strip():
        raise ValueError("'where' is empty")
    con = getattr(_parser, "con", None)
    if con is None:
        con = _parser.con = duckdb.connect()
    out = json.loads(con.execute("SELECT json_serialize_sql(?::VARCHAR)", [compose(rule, "t")]).fetchone()[0])
    if out.get("error"):
        raise ValueError("SQL error: " + str(out.get("error_message", "not a SELECT"))[:300])
    statements = out.get("statements") or []
    if len(statements) != 1:
        raise ValueError("only one statement is allowed")
    q = statements[0]["node"]
    src = q.get("from_table") or {}
    plain = (q.get("type") == "SELECT_NODE" and not q.get("modifiers") and not (q.get("cte_map") or {}).get("map")
             and not q.get("group_expressions") and not q.get("group_sets") and not q.get("having")
             and not q.get("qualify") and not q.get("sample") and len(q.get("select_list") or []) == 3
             and src.get("type") == "BASE_TABLE" and src.get("table_name") == "t" and not src.get("schema_name")
             and not src.get("catalog_name") and not src.get("sample"))
    if not plain:
        raise ValueError("each field must be a single expression (no extra columns, FROM, ORDER BY, LIMIT, UNION ...)")
    _walk(q["select_list"])
    _walk(q.get("where_clause"))


def validate(body):
    """A rule as typed in the editor -> the rule as stored. Raises ValueError."""
    rule = {k: body.get(k) for k in FIELDS}
    for k in ("id", "title", "node", "where", "summary", "time", "description"):
        rule[k] = str(rule[k] or "").strip()
    if not ID_RE.match(rule["id"]):
        raise ValueError("id: 3-64 characters, lower case letters, digits, '-' or '_'")
    if not 1 <= len(rule["title"]) <= 200:
        raise ValueError("title: 1-200 characters")
    if rule["level"] not in LEVELS:
        raise ValueError("level must be one of " + ", ".join(LEVELS))
    if not NODE_RE.match(rule["node"]):
        raise ValueError("node: an evidence node id such as windows_registry_service")
    mitre = [str(m).strip().upper() for m in (rule["mitre"] or []) if str(m).strip()]
    if any(not MITRE_RE.match(m) for m in mitre):
        raise ValueError("MITRE ids look like T1059 or T1059.001")
    rule["mitre"] = mitre
    rule["description"] = rule["description"][:2000]
    check_sql(rule)
    return rule


# ---------------- Sungur rules: bundled + custom ----------------

_cache = {}
_cache_lock = threading.Lock()


def _cached(name, build):
    with _cache_lock:
        if name not in _cache:
            _cache[name] = build()
        return _cache[name]


def clear_cache():
    with _cache_lock:
        _cache.clear()


def _load_bundled():
    out = {}
    for f in sorted(TV_DIR.glob("*.yaml")):
        for rule in yaml.safe_load(f.read_text()) or []:
            try:
                check_sql(rule)
                editable = True
            except ValueError:  # uses a subquery or window function: shipped code is trusted, typed SQL is not
                editable = False
            out[rule["id"]] = {"rule": rule, "group": f.stem, "editable": editable}
    return out


def bundled():
    return _cached("tv", _load_bundled)


def custom_rules():
    out = {}
    for r in _rows("SELECT * FROM rule_custom ORDER BY created"):
        out[r["id"]] = {**json.loads(r["body"]), "updated_by": r["updated_by"], "updated": r["updated"]}
    return out


def tv_rules():
    """What the detect stage runs: (rule, group, custom). A custom rule replaces the bundled one with its id."""
    custom = custom_rules()
    out = []
    for rid, b in bundled().items():
        out.append((custom.pop(rid), b["group"], True) if rid in custom else (b["rule"], b["group"], False))
    return out + [(r, "custom", True) for r in custom.values()]


def save_custom(rule, user):
    init()
    now = time.time()
    body = json.dumps(rule, ensure_ascii=False)
    with store.db() as c:
        old = c.execute("SELECT created_by, created FROM rule_custom WHERE id=?", (rule["id"],)).fetchone()
        c.execute("INSERT OR REPLACE INTO rule_custom(id,body,created_by,created,updated_by,updated) VALUES(?,?,?,?,?,?)",
                  (rule["id"], body, old["created_by"] if old else user, old["created"] if old else now, user, now))
        c.execute("INSERT INTO rule_history(id,at,user,body) VALUES(?,?,?,?)", (rule["id"], now, user, body))


def delete_custom(rid, user):
    """Drop a custom rule: a new rule is gone, an edited bundled rule is back as shipped. History is kept."""
    init()
    with store.db() as c:
        found = c.execute("DELETE FROM rule_custom WHERE id=?", (rid,)).rowcount
        if found:
            c.execute("INSERT INTO rule_history(id,at,user,body) VALUES(?,?,?,?)", (rid, time.time(), user, None))
            if rid not in bundled():
                c.execute("DELETE FROM rule_settings WHERE source='tv' AND key=?", (rid,))
    return bool(found)


def history(rid):
    return [{"at": r["at"], "user": r["user"], "rule": json.loads(r["body"]) if r["body"] else None}
            for r in _rows("SELECT * FROM rule_history WHERE id=? ORDER BY at DESC LIMIT 20", (rid,))]


# ---------------- catalog ----------------

def _techniques(tags):
    return [t[7:].upper() for t in tags or [] if isinstance(t, str) and re.match(r"(?i)attack\.t\d{4}", t)]


def _load_tool(source, root):
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    out = {}
    for f in sorted(root.rglob("*.yml")) if root.is_dir() else []:
        if "config" in f.relative_to(root).parts[:1]:
            continue
        try:
            d = yaml.load(f.read_text(errors="replace"), Loader=loader)
        except yaml.YAMLError:
            continue
        if not isinstance(d, dict) or not d.get("title"):
            continue
        title = str(d["title"])
        key = title if source == "chainsaw" else str(d.get("id") or title)
        if key in out:  # one setting covers every variant of the rule
            out[key]["files"].append(f)
            continue
        logsource = d.get("logsource") or {}
        target = d.get("group") or logsource.get("category") or logsource.get("service") or ""
        out[key] = {"source": source, "key": key, "title": title, "files": [f], "target": str(target),
                    "level": LEVEL_MAP.get(str(d.get("level", "")).lower(), "info"),
                    "mitre": _techniques(d.get("tags")), "root": root}
    return out


def tool_rules(source):
    root = HAYABUSA if source == "hayabusa" else CHAINSAW
    return _cached(source, lambda: _load_tool(source, root))


def _list_entries():
    try:
        version = (LISTS / "VERSION").read_text().strip()
    except OSError:
        version = ""
    return {key: {"source": "list", "key": key, "title": title, "level": "", "mitre": [],
                  "target": f"list dated {version}" if version else ""}
            for key, (title, file) in LIST_FILES.items() if (LISTS / file).exists()}


def catalog():
    """Every rule, with the admin's settings applied."""
    cfg = settings()
    custom = custom_rules()
    shipped = bundled()

    def row(source, key, title, level, mitre, target, **extra):
        s = cfg.get((source, key)) or {}
        return {"source": source, "key": key, "title": title, "level": s.get("level") or level, "shipped_level": level,
                "mitre": mitre, "target": target,
                "enabled": None if s.get("enabled") is None else bool(s["enabled"]),
                "updated_by": s.get("updated_by"), **extra}

    out = []
    for rid in [*shipped, *(i for i in custom if i not in shipped)]:
        r = custom.get(rid) or shipped[rid]["rule"]
        out.append(row("tv", rid, r["title"], r.get("level", "medium"), r.get("mitre") or [], r["node"],
                       state="edited" if rid in custom and rid in shipped else "custom" if rid in custom else "",
                       editable=rid not in shipped or shipped[rid]["editable"]))
    for source in ("hayabusa", "chainsaw"):
        for e in tool_rules(source).values():
            out.append(row(source, e["key"], e["title"], e["level"], e["mitre"], e["target"]))
    for e in _list_entries().values():
        out.append(row("list", e["key"], e["title"], e["level"], e["mitre"], e["target"]))
    return out


def detail(source, key):
    """One rule's content for the viewer / editor, or None."""
    entry = next((r for r in catalog() if r["source"] == source and r["key"] == key), None)
    if not entry:
        return None
    if source == "tv":
        custom, shipped = custom_rules().get(key), bundled().get(key)
        rule = custom or shipped["rule"]
        entry["rule"] = {k: rule.get(k) or ("" if k != "mitre" else []) for k in FIELDS}
        entry["shipped"] = {k: shipped["rule"].get(k) for k in FIELDS} if shipped and custom else None
        entry["history"] = history(key)
    elif source in ("hayabusa", "chainsaw"):
        e = tool_rules(source)[key]
        entry["files"] = [{"path": str(f.relative_to(e["root"])), "text": f.read_text(errors="replace")[:20000]}
                          for f in e["files"][:4]]
    return entry
