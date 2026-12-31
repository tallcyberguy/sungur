"""Trellix HX connector state in app.db: tenants (one per customer controller), cached hosts and alerts,
acquisition jobs, sweeps, containment requests and the audit log.

HX API passwords are encrypted with Fernet. The key comes from SUNGUR_HX_KEY or, when that is empty,
from data/.sungur_hxkey (created on first use, owner-only). Passwords are never returned by the API.
"""
import base64
import json
import os
import time
import uuid

from . import access, store

SCHEMA = """
CREATE TABLE IF NOT EXISTS hx_tenants(
  id TEXT PRIMARY KEY, name TEXT, controller TEXT, port INTEGER DEFAULT 3000, pin TEXT,
  api_user TEXT, api_secret TEXT, admin_user TEXT, admin_secret TEXT, zip_secret TEXT,
  sweep_host_set TEXT, sweep_host_set_name TEXT, poll_minutes INTEGER DEFAULT 5, enabled INTEGER DEFAULT 1,
  notes TEXT DEFAULT '', version TEXT, file_acq_path TEXT, host_total INTEGER, alert_cursor INTEGER DEFAULT 0,
  last_sync REAL, last_ok REAL, last_error TEXT, created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS hx_hosts(
  tenant_id TEXT, agent_id TEXT, hostname TEXT, domain TEXT, ip TEXT, os TEXT, agent_version TEXT,
  last_poll TEXT, containment_state TEXT, updated REAL, PRIMARY KEY(tenant_id, agent_id));
CREATE TABLE IF NOT EXISTS hx_alerts(
  tenant_id TEXT, alert_id INTEGER, agent_id TEXT, reported_at TEXT, event_at TEXT, source TEXT,
  event_type TEXT, title TEXT, resolution TEXT, raw TEXT, soc_status TEXT DEFAULT 'new', assignee TEXT,
  note TEXT DEFAULT '', updated REAL, PRIMARY KEY(tenant_id, alert_id));
CREATE INDEX IF NOT EXISTS hx_alerts_rep ON hx_alerts(reported_at);
CREATE TABLE IF NOT EXISTS hx_alert_feed(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT, alert_id INTEGER, UNIQUE(tenant_id, alert_id));
CREATE TRIGGER IF NOT EXISTS hx_alert_feed_add AFTER INSERT ON hx_alerts BEGIN
  INSERT INTO hx_alert_feed(tenant_id, alert_id) VALUES(new.tenant_id, new.alert_id); END;
CREATE TABLE IF NOT EXISTS hx_jobs(
  id TEXT PRIMARY KEY, tenant_id TEXT, agent_id TEXT, hostname TEXT, kind TEXT, hx_id INTEGER,
  params TEXT, state TEXT, message TEXT, requested_by TEXT, created REAL, updated REAL,
  fetch INTEGER DEFAULT 0, local_path TEXT, size INTEGER);
CREATE TABLE IF NOT EXISTS hx_rules(
  id TEXT PRIMARY KEY, name TEXT, description TEXT, category TEXT, platforms TEXT, conditions TEXT,
  created_by TEXT, created REAL, updated REAL, source TEXT);
CREATE TABLE IF NOT EXISTS hx_rule_tenants(
  rule_id TEXT, tenant_id TEXT, state TEXT, ioc_id TEXT, category TEXT, message TEXT, updated REAL,
  PRIMARY KEY(rule_id, tenant_id));
CREATE TABLE IF NOT EXISTS hx_rule_requests(
  id TEXT PRIMARY KEY, rule_id TEXT, rule_name TEXT, action TEXT, tenants TEXT, forget INTEGER DEFAULT 0, reason TEXT,
  requested_by TEXT, requested_at REAL, decided_by TEXT, decided_at REAL, state TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS hx_sweeps(
  id TEXT PRIMARY KEY, name TEXT, terms TEXT, created_by TEXT, created REAL, status TEXT DEFAULT 'running');
CREATE TABLE IF NOT EXISTS hx_contain(
  id TEXT PRIMARY KEY, tenant_id TEXT, agent_id TEXT, hostname TEXT, action TEXT, reason TEXT,
  requested_by TEXT, requested_at REAL, decided_by TEXT, decided_at REAL, state TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS case_alerts(
  investigation TEXT, tenant_id TEXT, alert_id INTEGER, agent_id TEXT, hostname TEXT, source TEXT, event_type TEXT, title TEXT,
  reported_at TEXT, what TEXT, user TEXT, added REAL, by TEXT, in_report INTEGER DEFAULT 1, PRIMARY KEY(investigation, tenant_id, alert_id));
CREATE INDEX IF NOT EXISTS case_alerts_host ON case_alerts(tenant_id, agent_id);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, user TEXT, tenant_id TEXT, action TEXT, target TEXT,
  result TEXT, detail TEXT);
"""
# one row per search on a controller: a sweep starts one for each field (part), see hxapi.sweep_start
SWEEP_RUNS = """CREATE TABLE IF NOT EXISTS hx_sweep_runs(
  sweep_id TEXT, tenant_id TEXT, host_set TEXT, search_id INTEGER, state TEXT, matched INTEGER DEFAULT 0,
  hosts_done INTEGER DEFAULT 0, hosts_total INTEGER DEFAULT 0, results TEXT, message TEXT, updated REAL,
  part INTEGER DEFAULT 0, field TEXT DEFAULT '', PRIMARY KEY(sweep_id, tenant_id, part))"""

SECRET_FIELDS = ("api_secret", "admin_secret", "zip_secret")
TENANT_FIELDS = ("name", "controller", "port", "pin", "api_user", "admin_user", "sweep_host_set",
                 "sweep_host_set_name", "poll_minutes", "enabled", "notes")
JOB_ACTIVE = ("REQUESTED", "QUEUED", "NEW", "RUNNING", "IN_PROGRESS", "ACCEPTED")
HX_DIR = store.DATA / "hx"


def init():
    HX_DIR.mkdir(parents=True, exist_ok=True)
    with store.db() as c:
        c.executescript(SCHEMA)
        for t in ("settings", "links", "items", "declined", "jobs"):  # the DFIR-IRIS connector is gone, its API key goes too
            c.execute(f"DROP TABLE IF EXISTS iris_{t}")
        have = {r[1] for r in c.execute("PRAGMA table_info(hx_jobs)")}
        if "investigation" not in {r[1] for r in c.execute("PRAGMA table_info(audit)")}:  # added with restricted cases
            c.execute("ALTER TABLE audit ADD COLUMN investigation TEXT")
        if "case_id" not in have:  # added with the .mans parser
            c.execute("ALTER TABLE hx_jobs ADD COLUMN case_id TEXT")
        if "auto_case" not in have:  # added with importing controller acquisitions: parse right after download
            c.execute("ALTER TABLE hx_jobs ADD COLUMN auto_case INTEGER DEFAULT 0")
        c.execute("BEGIN IMMEDIATE")  # web and hxsync start at the same time
        if "investigation" not in {r[1] for r in c.execute("PRAGMA table_info(hx_jobs)")}:  # added with cases from alerts: where the package goes
            c.execute("ALTER TABLE hx_jobs ADD COLUMN investigation TEXT")
        if "in_report" not in {r[1] for r in c.execute("PRAGMA table_info(case_alerts)")}:  # added with the alerts in the Word report
            c.execute("ALTER TABLE case_alerts ADD COLUMN in_report INTEGER DEFAULT 1")
        if "investigation" not in {r[1] for r in c.execute("PRAGMA table_info(hx_contain)")}:  # added with the response log
            c.execute("ALTER TABLE hx_contain ADD COLUMN investigation TEXT")
        c.execute(SWEEP_RUNS)
        if "part" not in {r[1] for r in c.execute("PRAGMA table_info(hx_sweep_runs)")}:  # until then one search per tenant
            old = "sweep_id,tenant_id,host_set,search_id,state,matched,hosts_done,hosts_total,results,message,updated"
            c.execute("ALTER TABLE hx_sweep_runs RENAME TO hx_sweep_runs_old")
            c.execute(SWEEP_RUNS)
            c.execute(f"INSERT INTO hx_sweep_runs({old}) SELECT {old} FROM hx_sweep_runs_old")
            c.execute("DROP TABLE hx_sweep_runs_old")
        # alerts stored before the feed (soarapi.py) existed; from then on the trigger adds them
        c.execute("INSERT INTO hx_alert_feed(tenant_id, alert_id) SELECT tenant_id, alert_id FROM hx_alerts a WHERE NOT "
                  "EXISTS (SELECT 1 FROM hx_alert_feed f WHERE f.tenant_id=a.tenant_id AND f.alert_id=a.alert_id) "
                  "ORDER BY reported_at, alert_id")
        c.execute("COMMIT")


def new_id():
    return uuid.uuid4().hex[:12]


# ---------------- secrets ----------------

_fernet = None


def _cipher():
    global _fernet
    if _fernet is None:
        from cryptography.fernet import Fernet
        key = (os.environ.get("SUNGUR_HX_KEY") or "").strip()
        if not key:
            f = store.DATA / ".sungur_hxkey"
            if not f.exists():
                fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as fh:
                    fh.write(Fernet.generate_key().decode())
            key = f.read_text().strip()
        _fernet = Fernet(key.encode())
    return _fernet


def key_source():
    return "environment" if (os.environ.get("SUNGUR_HX_KEY") or "").strip() else "data/.sungur_hxkey"


def encrypt(plain: str) -> str:
    return _cipher().encrypt(plain.encode()).decode() if plain else ""


def decrypt(token: str) -> str:
    return _cipher().decrypt(token.encode()).decode() if token else ""


# ---------------- audit ----------------

def audit(user, action, tenant_id=None, target="", result="ok", detail=None, investigation=None):
    """investigation: only needed when the request path does not name it (or outside a request)."""
    with store.db() as c:
        c.execute("INSERT INTO audit(ts,user,tenant_id,action,target,result,detail,investigation) VALUES(?,?,?,?,?,?,?,?)",
                  (time.time(), user or "system", tenant_id, action, str(target or "")[:500], str(result)[:200],
                   json.dumps(detail, default=str)[:4000] if detail is not None else None, investigation or access.about()))


def list_audit(tenant_id=None, user=None, action=None, offset=0, limit=200):
    where, args = [], []
    for col, val in (("tenant_id", tenant_id), ("user", user)):
        if val:
            where.append(f"{col}=?")
            args.append(val)
    if action:
        where.append("action LIKE ?")
        args.append(f"%{action}%")
    with store.db() as c:
        cases, ids, names = access.hidden_words(c)  # restricted cases of others
        if cases:
            where.append("coalesce(investigation, '') NOT IN (SELECT value FROM json_each(?))")
            where.append("coalesce(target, '') NOT IN (SELECT value FROM json_each(?))")
            where.append("NOT EXISTS (SELECT 1 FROM json_each(?) WHERE instr(coalesce(detail, ''), value))")
            args += [json.dumps(sorted(cases)), json.dumps(sorted(ids | names)), json.dumps(sorted(ids))]
        sql = "FROM audit" + (" WHERE " + " AND ".join(where) if where else "")
        total = c.execute("SELECT count(*) " + sql, args).fetchone()[0]
        rows = [dict(r) for r in c.execute("SELECT * " + sql + " ORDER BY id DESC LIMIT ? OFFSET ?",
                                           (*args, limit, offset))]
    return {"total": total, "rows": rows}


# ---------------- tenants ----------------

def _public(t):
    """Tenant as shown to the UI: secrets replaced by flags."""
    out = {k: v for k, v in t.items() if k not in SECRET_FIELDS}
    for f in SECRET_FIELDS:
        out["has_" + f.replace("_secret", "_password")] = bool(t.get(f))
    return out


def get_tenant(tid, public=False):
    with store.db() as c:
        r = c.execute("SELECT * FROM hx_tenants WHERE id=?", (tid,)).fetchone()
    if not r:
        return None
    return _public(dict(r)) if public else dict(r)


def list_tenants(public=True, enabled_only=False):
    with store.db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM hx_tenants" + (" WHERE enabled=1" if enabled_only else "")
                                           + " ORDER BY name COLLATE NOCASE")]
    return [_public(r) for r in rows] if public else rows


def save_tenant(tid, fields: dict, secrets: dict):
    """Create (tid None) or update a tenant. Empty secret values keep the stored one."""
    now = time.time()
    f = {k: v for k, v in fields.items() if k in TENANT_FIELDS and v is not None}
    for k, v in secrets.items():
        if k in SECRET_FIELDS and v:
            f[k] = encrypt(v)
    if "pin" in f:
        f["pin"] = (f["pin"] or "").lower().replace(":", "").strip()
    with store.db() as c:
        if tid is None:
            tid = new_id()
            f.update(id=tid, created=now, updated=now)
            cols = ",".join(f)
            c.execute(f"INSERT INTO hx_tenants({cols}) VALUES({','.join('?' * len(f))})", tuple(f.values()))
        else:
            f["updated"] = now
            c.execute(f"UPDATE hx_tenants SET {','.join(k + '=?' for k in f)} WHERE id=?", (*f.values(), tid))
    return tid


def clear_secret(tid, field):
    if field in SECRET_FIELDS:
        with store.db() as c:
            c.execute(f"UPDATE hx_tenants SET {field}='', updated=? WHERE id=?", (time.time(), tid))


def update_tenant_state(tid, **f):
    if not f:
        return
    with store.db() as c:
        c.execute(f"UPDATE hx_tenants SET {','.join(k + '=?' for k in f)} WHERE id=?", (*f.values(), tid))


def delete_tenant(tid):
    with store.db() as c:
        for t in ("hx_hosts", "hx_alerts", "hx_jobs", "hx_sweep_runs", "hx_contain", "hx_rule_tenants"):
            c.execute(f"DELETE FROM {t} WHERE tenant_id=?", (tid,))
        c.execute("DELETE FROM hx_tenants WHERE id=?", (tid,))


def tenant_names():
    with store.db() as c:
        return {r["id"]: r["name"] for r in c.execute("SELECT id, name FROM hx_tenants")}


# ---------------- hosts ----------------

def host_row(h: dict):
    """Normalise an HX host record (hosts/{id}) to cache columns."""
    os_ = h.get("os") or {}
    return {"agent_id": h.get("_id"), "hostname": h.get("hostname"), "domain": h.get("domain"),
            "ip": h.get("primary_ip_address") or h.get("ip"),
            "os": os_.get("product_name") if isinstance(os_, dict) else str(os_ or ""),
            "agent_version": h.get("agent_version"), "last_poll": h.get("last_poll_timestamp"),
            "containment_state": h.get("containment_state")}


def upsert_host(tid, h: dict):
    r = host_row(h)
    if not r["agent_id"]:
        return
    with store.db() as c:
        c.execute("INSERT INTO hx_hosts(tenant_id,agent_id,hostname,domain,ip,os,agent_version,last_poll,"
                  "containment_state,updated) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant_id,agent_id) DO UPDATE SET "
                  "hostname=coalesce(excluded.hostname,hostname), domain=coalesce(excluded.domain,domain), "
                  "ip=coalesce(excluded.ip,ip), os=coalesce(excluded.os,os), "
                  "agent_version=coalesce(excluded.agent_version,agent_version), "
                  "last_poll=coalesce(excluded.last_poll,last_poll), "
                  "containment_state=coalesce(excluded.containment_state,containment_state), updated=excluded.updated",
                  (tid, r["agent_id"], r["hostname"], r["domain"], r["ip"], r["os"], r["agent_version"],
                   r["last_poll"], r["containment_state"], time.time()))


def set_containment_states(tid, states: dict):
    """states: {agent_id: state} from containment_states. Hosts not listed go back to normal."""
    with store.db() as c:
        c.execute("UPDATE hx_hosts SET containment_state='normal' WHERE tenant_id=? AND containment_state "
                  "IS NOT NULL AND containment_state NOT IN ('normal','')", (tid,))
        for aid, st in states.items():
            c.execute("INSERT INTO hx_hosts(tenant_id,agent_id,containment_state,updated) VALUES(?,?,?,?) "
                      "ON CONFLICT(tenant_id,agent_id) DO UPDATE SET containment_state=excluded.containment_state, "
                      "updated=excluded.updated", (tid, aid, st, time.time()))


def get_host(tid, aid):
    with store.db() as c:
        r = c.execute("SELECT * FROM hx_hosts WHERE tenant_id=? AND agent_id=?", (tid, aid)).fetchone()
    return dict(r) if r else None


def hosts_missing_names(tid, limit=50):
    with store.db() as c:
        return [r[0] for r in c.execute("SELECT agent_id FROM hx_hosts WHERE tenant_id=? AND hostname IS NULL "
                                        "LIMIT ?", (tid, limit))]


def contained_hosts():
    with store.db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM hx_hosts WHERE containment_state IS NOT NULL AND "
                                           "containment_state NOT IN ('normal','') ORDER BY tenant_id, hostname")]


# ---------------- alerts ----------------

def alert_title(a: dict):
    ind = a.get("indicator") or {}
    if isinstance(ind, dict) and (ind.get("display_name") or ind.get("name")):
        return ind.get("display_name") or ind.get("name")
    ev = a.get("event_values") or {}
    if isinstance(ev, dict):
        for k in ("detections", "malware"):
            d = ev.get(k)
            if isinstance(d, dict):
                det = d.get("detection")
                if isinstance(det, list) and det:
                    inf = (det[0].get("infection") or {}) if isinstance(det[0], dict) else {}
                    if inf.get("infection-name"):
                        return inf["infection-name"]
        for k in ("processEvent/process", "fileWriteEvent/fileName", "urlMonitorEvent/hostname",
                  "dnsLookupEvent/hostname"):
            if ev.get(k):
                return f"{a.get('event_type') or ''} {ev[k]}".strip()
    return a.get("event_type") or a.get("source") or "alert"


def insert_alerts(tid, alerts: list):
    """Insert new alerts; returns how many were new. SOC fields of known alerts are kept."""
    new = 0
    with store.db() as c:
        for a in alerts:
            aid = a.get("_id")
            if aid is None:
                continue
            agent = (a.get("agent") or {}).get("_id") if isinstance(a.get("agent"), dict) else None
            cur = c.execute("INSERT OR IGNORE INTO hx_alerts(tenant_id,alert_id,agent_id,reported_at,event_at,source,"
                            "event_type,title,resolution,raw,soc_status,note,updated) VALUES(?,?,?,?,?,?,?,?,?,?,'new','',?)",
                            (tid, int(aid), agent, a.get("reported_at"), a.get("event_at"), a.get("source"),
                             a.get("event_type"), alert_title(a)[:300], a.get("resolution"),
                             json.dumps(a, default=str), time.time()))
            new += cur.rowcount
            if agent:
                c.execute("INSERT OR IGNORE INTO hx_hosts(tenant_id,agent_id,updated) VALUES(?,?,?)",
                          (tid, agent, time.time()))
    return new


ALERT_STATUSES = ("new", "investigating", "escalated", "closed: true positive", "closed: false positive",
                  "closed: benign")


def _alert_sql(tenant_id=None, status=None, source=None, q=None, days=None, agent_id=None):
    """FROM ... WHERE ... of the alert filters, and its arguments."""
    where, args = [], []
    if tenant_id:
        where.append("a.tenant_id=?"); args.append(tenant_id)
    if agent_id:
        where.append("a.agent_id=?"); args.append(agent_id)
    if status == "open":
        where.append("a.soc_status NOT LIKE 'closed%'")
    elif status:
        where.append("a.soc_status=?"); args.append(status)
    if source:
        where.append("a.source=?"); args.append(source)
    if days:
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - float(days) * 86400))
        where.append("a.reported_at>=?"); args.append(cutoff)
    if q:
        # raw: the event values, so an IP, hash, file or command line finds its alerts
        where.append("(a.title LIKE ? OR h.hostname LIKE ? OR h.ip LIKE ? OR a.event_type LIKE ? OR a.assignee LIKE ? "
                     "OR a.raw LIKE ?)")
        args += [f"%{q}%"] * 6
    sql = ("FROM hx_alerts a LEFT JOIN hx_hosts h ON h.tenant_id=a.tenant_id AND h.agent_id=a.agent_id"
           + (" WHERE " + " AND ".join(where) if where else ""))
    return sql, args


def list_alerts(tenant_id=None, status=None, source=None, q=None, days=None, agent_id=None, offset=0, limit=100):
    sql, args = _alert_sql(tenant_id, status, source, q, days, agent_id)
    with store.db() as c:
        total = c.execute("SELECT count(*) " + sql, args).fetchone()[0]
        rows = [dict(r) for r in c.execute(
            "SELECT a.tenant_id, a.alert_id, a.agent_id, a.reported_at, a.event_at, a.source, a.event_type, a.title, "
            "a.resolution, a.soc_status, a.assignee, a.note, h.hostname, h.ip, h.containment_state, a.raw "
            + sql + " ORDER BY a.reported_at DESC, a.alert_id DESC LIMIT ? OFFSET ?", (*args, limit, offset))]
    return {"total": total, "rows": rows}


# Repeats of one detection on one host are one group, as on the HX console. The SOC status is part of the key, so
# a new alert never disappears into a group that was already closed. Alerts without a host stay on their own.
GROUP_KEY = ("a.tenant_id", "COALESCE(a.agent_id, 'alert ' || a.alert_id)", "a.source", "a.event_type", "a.title",
             "a.soc_status")
GROUP_IDS_MAX = 5000  # alerts of one group the drawer loads and updates at once (newest first)


def list_alert_groups(offset=0, limit=100, **filters):
    """Alert groups, latest first. Each row is the group's latest alert plus n, first_at, assignees and ids."""
    sql, args = _alert_sql(**filters)
    by = " GROUP BY " + ", ".join(GROUP_KEY)
    with store.db() as c:
        alerts = c.execute("SELECT count(*) " + sql, args).fetchone()[0]
        total = c.execute(f"SELECT count(*) FROM (SELECT 1 {sql}{by})", args).fetchone()[0]
        groups = c.execute(
            "SELECT a.tenant_id, count(*) n, min(a.reported_at) first_at, group_concat(a.alert_id) ids, "
            "group_concat(DISTINCT NULLIF(a.assignee, '')) assignees, "
            "max(COALESCE(a.reported_at, '') || printf('|%020d', a.alert_id)) latest "
            f"{sql}{by} ORDER BY latest DESC LIMIT ? OFFSET ?", (*args, limit, offset)).fetchall()
        rows = []
        for g in groups:
            r = c.execute(
                "SELECT a.tenant_id, a.alert_id, a.agent_id, a.reported_at, a.event_at, a.source, a.event_type, a.title, "
                "a.resolution, a.soc_status, a.note, h.hostname, h.ip, h.containment_state FROM hx_alerts a "
                "LEFT JOIN hx_hosts h ON h.tenant_id=a.tenant_id AND h.agent_id=a.agent_id "
                "WHERE a.tenant_id=? AND a.alert_id=?", (g["tenant_id"], int(g["latest"].rsplit("|", 1)[1]))).fetchone()
            if r:
                rows.append({**dict(r), "n": g["n"], "first_at": g["first_at"],
                             "assignee": (g["assignees"] or "").replace(",", ", "),
                             "ids": [int(x) for x in g["ids"].split(",")]})
    return {"total": total, "alerts": alerts, "rows": rows}


def alert_group(tid, aid, **filters):
    """The alerts (within the filters) of the group that alert aid is in, latest first: (total, rows with raw)."""
    sql, args = _alert_sql(tenant_id=tid, **filters)
    same = " AND ".join(f"{k} IS (SELECT {k} FROM hx_alerts a WHERE a.tenant_id=? AND a.alert_id=?)" for k in GROUP_KEY)
    sql += " AND " + same
    args += [tid, aid] * len(GROUP_KEY)
    with store.db() as c:
        total = c.execute("SELECT count(*) " + sql, args).fetchone()[0]
        rows = [dict(r) for r in c.execute("SELECT a.alert_id, a.reported_at, a.raw " + sql +
                                           " ORDER BY a.reported_at DESC, a.alert_id DESC LIMIT ?",
                                           (*args, GROUP_IDS_MAX))]
    return total, rows


def alert_raws(tid, ids):
    """alert id -> raw JSON text."""
    out = {}
    with store.db() as c:
        for i in range(0, len(ids), 500):
            part = ids[i:i + 500]
            out.update((r[0], r[1]) for r in c.execute(
                f"SELECT alert_id, raw FROM hx_alerts WHERE tenant_id=? AND alert_id IN ({','.join('?' * len(part))})",
                (tid, *part)))
    return out


def new_group_count():
    with store.db() as c:
        return c.execute("SELECT count(*) FROM (SELECT 1 FROM hx_alerts a WHERE a.soc_status='new' GROUP BY "
                         + ", ".join(GROUP_KEY) + ")").fetchone()[0]


def get_alert(tid, aid):
    with store.db() as c:
        r = c.execute("SELECT * FROM hx_alerts WHERE tenant_id=? AND alert_id=?", (tid, aid)).fetchone()
    if not r:
        return None
    out = dict(r)
    out["raw"] = json.loads(out["raw"]) if out.get("raw") else None
    return out


def update_alert(tid, aid, **f):
    f["updated"] = time.time()
    with store.db() as c:
        c.execute(f"UPDATE hx_alerts SET {','.join(k + '=?' for k in f)} WHERE tenant_id=? AND alert_id=?",
                  (*f.values(), tid, aid))


def update_alerts(tid, ids, was, prev_note="", **f):
    """Update the listed alerts that still have SOC status `was`; returns the ids changed. A note only replaces an
    empty note or prev_note (the one the analyst was editing), never another alert's own note."""
    f["updated"] = time.time()
    sql = f"UPDATE hx_alerts SET {','.join(k + '=?' for k in f)} WHERE tenant_id=? AND alert_id=? AND soc_status=?"
    tail = [was]
    if "note" in f:
        sql += " AND COALESCE(note, '') IN ('', ?)"
        tail.append(prev_note)
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        done = [i for i in ids if c.execute(sql, (*f.values(), tid, i, *tail)).rowcount]
        c.execute("COMMIT")
    return done


def alert_counts():
    """Per tenant: open alerts, new alerts, alerts in the last 24 h and 7 days (by reported_at)."""
    d1 = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 86400))
    d7 = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 7 * 86400))
    with store.db() as c:
        rows = c.execute("SELECT tenant_id, sum(soc_status NOT LIKE 'closed%'), sum(soc_status='new'), "
                         "sum(reported_at>=?), sum(reported_at>=?) FROM hx_alerts GROUP BY tenant_id", (d1, d7)).fetchall()
    return {r[0]: {"open": r[1] or 0, "new": r[2] or 0, "d1": r[3] or 0, "d7": r[4] or 0} for r in rows}


def alert_sources():
    with store.db() as c:
        return [r[0] for r in c.execute("SELECT DISTINCT source FROM hx_alerts WHERE source IS NOT NULL ORDER BY 1")]


# ---------------- jobs (acquisitions) ----------------

def new_job(tid, aid, hostname, kind, hx_id, params, state, user, message=""):
    jid, now = new_id(), time.time()
    with store.db() as c:
        c.execute("INSERT INTO hx_jobs(id,tenant_id,agent_id,hostname,kind,hx_id,params,state,message,requested_by,"
                  "created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                  (jid, tid, aid, hostname, kind, hx_id, json.dumps(params), state, message, user, now, now))
    return jid


def update_job(jid, **f):
    f["updated"] = time.time()
    with store.db() as c:
        c.execute(f"UPDATE hx_jobs SET {','.join(k + '=?' for k in f)} WHERE id=?", (*f.values(), jid))


def get_job(jid):
    with store.db() as c:
        r = c.execute("SELECT * FROM hx_jobs WHERE id=?", (jid,)).fetchone()
    return dict(r) if r else None


def list_jobs(tenant_id=None, agent_id=None, active=False, limit=300):
    where, args = [], []
    if tenant_id:
        where.append("tenant_id=?"); args.append(tenant_id)
    if agent_id:
        where.append("agent_id=?"); args.append(agent_id)
    if active:
        where.append(f"(state IN ({','.join('?' * len(JOB_ACTIVE))}) OR fetch=1)"); args += JOB_ACTIVE
    with store.db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM hx_jobs" + (" WHERE " + " AND ".join(where) if where else "")
                                           + " ORDER BY created DESC LIMIT ?", (*args, limit))]
        no = access.hidden(c)
        secret = {r["id"] for r in c.execute("SELECT id, investigation FROM cases") if r["investigation"] in no} if no else ()
    for r in rows:
        r["params"] = json.loads(r["params"] or "{}")
        if r["case_id"] in secret:
            r["case_id"] = None
        if r["investigation"] in no:
            r["investigation"] = None
    return rows


def find_job(tid, kind, hx_id):
    with store.db() as c:
        r = c.execute("SELECT id FROM hx_jobs WHERE tenant_id=? AND kind=? AND hx_id=? ORDER BY created LIMIT 1",
                      (tid, kind, hx_id)).fetchone()
    return get_job(r["id"]) if r else None


def open_job_case(j):
    """Parse a downloaded triage package (.mans) as a Sungur case and return the case id. The package is
    hard-linked or copied into a new investigation (the case can be moved to another one later), so removing the job later does not touch the case.
    Raises ValueError with a readable reason."""
    import shutil
    import zipfile
    from pathlib import Path
    if not j.get("local_path") or not Path(j["local_path"]).is_file():
        raise ValueError("package not downloaded yet: Fetch it first")
    if j["kind"] != "triage":
        raise ValueError("only triage packages (.mans) can be opened as a case")
    if j.get("case_id") and store.get_case(j["case_id"]):
        return j["case_id"]
    src = Path(j["local_path"])
    if HX_DIR.resolve() not in src.resolve().parents:
        raise ValueError("bad path")
    iid = j.get("investigation") or ""  # asked for from a case
    if iid:
        inv = store.get_investigation(iid)
        if not inv:  # a restricted case: do not mention it
            raise ValueError("this package cannot be opened as a case")
        if inv["status"] == "closed":
            raise ValueError("the case it was requested for is not open any more")
    sid = store.new_stage()
    target = store.STAGE / sid / src.name
    try:
        try:
            os.link(src, target)
        except OSError:
            shutil.copy2(src, target)
        cids = store.add_evidence([target], investigation=iid, title=f"{j.get('hostname') or j['agent_id']} HX triage",
                                  user=j.get("requested_by"))[1]
    except store.DuplicateEvidence as e:
        cids = [e.cases[0]["id"]]  # the same package is a case already: open that one
    except (ValueError, zipfile.BadZipFile) as e:
        raise ValueError(store.evidence_error(target, e))
    finally:
        store.drop_stage(sid)
    update_job(j["id"], case_id=cids[0], auto_case=0)
    return cids[0]


def delete_job(jid):
    with store.db() as c:
        c.execute("DELETE FROM hx_jobs WHERE id=?", (jid,))


# ---------------- sweeps ----------------

def new_sweep(name, terms, user, runs):
    """runs: [{tenant_id, part, field, host_set, search_id, state, message}]"""
    sid, now = new_id(), time.time()
    with store.db() as c:
        c.execute("INSERT INTO hx_sweeps(id,name,terms,created_by,created,status) VALUES(?,?,?,?,?,'running')",
                  (sid, name, json.dumps(terms), user, now))
        for r in runs:
            c.execute("INSERT INTO hx_sweep_runs(sweep_id,tenant_id,part,field,host_set,search_id,state,message,updated) "
                      "VALUES(?,?,?,?,?,?,?,?,?)", (sid, r["tenant_id"], r["part"], r["field"], r["host_set"], r["search_id"],
                                                    r["state"], r["message"], now))
    return sid


def list_sweeps():
    with store.db() as c:
        sweeps = [dict(r) for r in c.execute("SELECT * FROM hx_sweeps ORDER BY created DESC")]
        runs = [dict(r) for r in c.execute("SELECT sweep_id, tenant_id, part, field, state, matched, hosts_done, hosts_total, "
                                           "message FROM hx_sweep_runs ORDER BY part")]
    by = {}
    for r in runs:
        by.setdefault(r["sweep_id"], []).append(r)
    for s in sweeps:
        s["terms"] = json.loads(s["terms"] or "[]")
        s["runs"] = by.get(s["id"], [])
    return sweeps


def get_sweep(sid):
    with store.db() as c:
        s = c.execute("SELECT * FROM hx_sweeps WHERE id=?", (sid,)).fetchone()
        if not s:
            return None
        runs = [dict(r) for r in c.execute("SELECT * FROM hx_sweep_runs WHERE sweep_id=? ORDER BY part", (sid,))]
    out = dict(s)
    out["terms"] = json.loads(out["terms"] or "[]")
    for r in runs:
        r["results"] = json.loads(r["results"]) if r.get("results") else []
    out["runs"] = runs
    return out


def update_sweep_run(sid, tid, part, **f):
    f["updated"] = time.time()
    with store.db() as c:
        c.execute(f"UPDATE hx_sweep_runs SET {','.join(k + '=?' for k in f)} WHERE sweep_id=? AND tenant_id=? AND part=?",
                  (*f.values(), sid, tid, part))


def active_sweep_runs():
    with store.db() as c:
        return [dict(r) for r in c.execute("SELECT r.* FROM hx_sweep_runs r JOIN hx_sweeps s ON s.id=r.sweep_id "
                                           "WHERE r.search_id IS NOT NULL AND r.state NOT IN "
                                           "('STOPPED','COMPLETE','FAILED','DELETED')")]


def finish_sweeps():
    """A sweep is done when none of its runs is still active."""
    with store.db() as c:
        c.execute("UPDATE hx_sweeps SET status='done' WHERE status='running' AND NOT EXISTS (SELECT 1 FROM "
                  "hx_sweep_runs r WHERE r.sweep_id=hx_sweeps.id AND r.search_id IS NOT NULL AND r.state NOT IN "
                  "('STOPPED','COMPLETE','FAILED','DELETED'))")


def set_sweep_status(sid, status):
    with store.db() as c:
        c.execute("UPDATE hx_sweeps SET status=? WHERE id=?", (status, sid))


def delete_sweep(sid):
    with store.db() as c:
        c.execute("DELETE FROM hx_sweep_runs WHERE sweep_id=?", (sid,))
        c.execute("DELETE FROM hx_sweeps WHERE id=?", (sid,))


# ---------------- containment requests ----------------

def new_contain(tid, aid, hostname, action, reason, user, investigation=None):
    cid = new_id()
    with store.db() as c:
        c.execute("INSERT INTO hx_contain(id,tenant_id,agent_id,hostname,action,reason,requested_by,requested_at,state,"
                  "message,investigation) VALUES(?,?,?,?,?,?,?,?,'pending','',?)", (cid, tid, aid, hostname, action, reason, user,
                                                                                    time.time(), investigation))
    return cid


def get_contain(cid):
    with store.db() as c:
        r = c.execute("SELECT * FROM hx_contain WHERE id=?", (cid,)).fetchone()
    return dict(r) if r else None


def update_contain(cid, **f):
    with store.db() as c:
        c.execute(f"UPDATE hx_contain SET {','.join(k + '=?' for k in f)} WHERE id=?", (*f.values(), cid))


def list_contain(limit=200):
    with store.db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM hx_contain ORDER BY (state='pending') DESC, requested_at DESC "
                                           "LIMIT ?", (limit,))]


def pending_contain(tid=None, aid=None):
    with store.db() as c:
        if tid:
            return [dict(r) for r in c.execute("SELECT * FROM hx_contain WHERE state='pending' AND tenant_id=? AND "
                                               "agent_id=?", (tid, aid))]
        return c.execute("SELECT count(*) FROM hx_contain WHERE state='pending'").fetchone()[0]


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


# ---------------- rules (HX indicators pushed from Sungur) ----------------

def new_rule(name, description, category, platforms, conditions, user, source=""):
    rid = new_id()
    now = time.time()
    with store.db() as c:
        c.execute("INSERT INTO hx_rules VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (rid, name, description, category, json.dumps(platforms), json.dumps(conditions), user, now, now,
                   source))
    return rid


def set_rule_tenant(rid, tid, state, ioc_id=None, category=None, message=""):
    with store.db() as c:
        c.execute("INSERT OR REPLACE INTO hx_rule_tenants VALUES(?,?,?,?,?,?,?)",
                  (rid, tid, state, ioc_id, category, message, time.time()))


def drop_rule_tenant(rid, tid):
    with store.db() as c:
        c.execute("DELETE FROM hx_rule_tenants WHERE rule_id=? AND tenant_id=?", (rid, tid))


def _rule(r, c):
    r = dict(r)
    r["platforms"] = json.loads(r["platforms"] or "[]")
    r["conditions"] = json.loads(r["conditions"] or "[]")
    r["tenants"] = [dict(x) for x in c.execute("SELECT * FROM hx_rule_tenants WHERE rule_id=? ORDER BY tenant_id",
                                               (r["id"],))]
    return r


def get_rule(rid):
    with store.db() as c:
        r = c.execute("SELECT * FROM hx_rules WHERE id=?", (rid,)).fetchone()
        return _rule(r, c) if r else None


def list_rules():
    with store.db() as c:
        return [_rule(r, c) for r in c.execute("SELECT * FROM hx_rules ORDER BY created DESC")]


def rule_by_ioc(tid, ioc_id):
    with store.db() as c:
        r = c.execute("SELECT rule_id FROM hx_rule_tenants WHERE tenant_id=? AND ioc_id=?", (tid, str(ioc_id))).fetchone()
        return r[0] if r else None


def delete_rule(rid):
    with store.db() as c:
        c.execute("DELETE FROM hx_rule_tenants WHERE rule_id=?", (rid,))
        c.execute("DELETE FROM hx_rules WHERE id=?", (rid,))


# ---------------- rule requests (push to or remove from controllers, after an admin's approval) ----------------

def new_rule_request(rule, action, tenant_ids, reason, user, forget=False):
    """The request id, or None when the rule already has a pending request."""
    qid = new_id()
    with store.db() as c:
        n = c.execute("INSERT INTO hx_rule_requests(id,rule_id,rule_name,action,tenants,forget,reason,requested_by,"
                      "requested_at,state,message) SELECT ?,?,?,?,?,?,?,?,?,'pending','' WHERE NOT EXISTS "
                      "(SELECT 1 FROM hx_rule_requests WHERE rule_id=? AND state='pending')",
                      (qid, rule["id"], rule["name"], action, json.dumps(tenant_ids), int(forget), reason, user,
                       time.time(), rule["id"])).rowcount
    return qid if n else None


def _rule_request(r):
    return {**dict(r), "tenants": json.loads(r["tenants"])}


def get_rule_request(qid):
    with store.db() as c:
        r = c.execute("SELECT * FROM hx_rule_requests WHERE id=?", (qid,)).fetchone()
    return _rule_request(r) if r else None


def list_rule_requests(limit=200):
    with store.db() as c:
        return [_rule_request(r) for r in c.execute("SELECT * FROM hx_rule_requests ORDER BY (state='pending') DESC, "
                                                    "requested_at DESC LIMIT ?", (limit,))]


def decide_rule_request(qid, state, user, message=""):
    """Take a pending request out of 'pending'. False when someone else already did, so it never runs twice."""
    with store.db() as c:
        return bool(c.execute("UPDATE hx_rule_requests SET state=?, decided_by=?, decided_at=?, message=? "
                              "WHERE id=? AND state='pending'", (state, user, time.time(), message, qid)).rowcount)


def finish_rule_request(qid, state, message):
    with store.db() as c:
        c.execute("UPDATE hx_rule_requests SET state=?, message=? WHERE id=?", (state, message, qid))


def pending_rule_requests(rid=None):
    with store.db() as c:
        return c.execute("SELECT count(*) FROM hx_rule_requests WHERE state='pending' AND (? IS NULL OR rule_id=?)",
                         (rid, rid)).fetchone()[0]


def sweep_search_ids():
    """(tenant_id, search_id) -> sweep id, to mark controller searches Sungur started."""
    with store.db() as c:
        return {(r[0], int(r[1])): r[2] for r in c.execute(
            "SELECT tenant_id, search_id, sweep_id FROM hx_sweep_runs WHERE search_id IS NOT NULL")}
