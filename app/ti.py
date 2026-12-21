"""Threat intel: VirusTotal and AbuseIPDB lookups for indicators found in a case.

Uses the public VirusTotal v3 and AbuseIPDB v2 APIs with stdlib urllib (like hxclient), a persistent cache
shared by all cases and tenants, and a rate limiter shared by every process (web, tisync) through app.db,
because free keys are small.

Rules:
- One key per source for the whole deployment (settings page, else .env). Never sent to the browser.
- Lookups only: no upload, submit or rescan calls exist here.
- Only public IPs and well-formed hashes ever leave (allowed()). Private, reserved, CGNAT, loopback,
  link-local and multicast addresses are refused.
- Every live call is audited (who, which case, what, which source).
- Results are third-party text: the UI renders them with textContent only.
"""
import ipaddress
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from . import hxstore, store

SOURCES = ("virustotal", "abuseipdb")
VT = "https://www.virustotal.com/api/v3/"
ABUSE = "https://api.abuseipdb.com/api/v2/"
UA = "Sungur-TI/1.0"

# free tiers: VT public API 4/min and 500/day; AbuseIPDB free 1,000 checks/day. Editable on the settings page.
DEFAULT_LIMITS = {"virustotal": {"per_min": 4, "per_day": 500}, "abuseipdb": {"per_min": 30, "per_day": 1000}}
BULK_SHARE = 0.75          # bulk jobs use at most this share of the per-minute budget: clicks stay responsive
WEEK = 7 * 24 * 3600
TTL = {"ip": WEEK, "hash": WEEK, "not_found": WEEK}  # results are reused for a week, then refreshed
HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
CGNAT = ipaddress.ip_network("100.64.0.0/10")

SCHEMA = """
CREATE TABLE IF NOT EXISTS ti_settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS ti_cache(value TEXT, source TEXT, kind TEXT, status TEXT, result TEXT, fetched REAL,
  PRIMARY KEY(value, source));
CREATE TABLE IF NOT EXISTS ti_calls(source TEXT, ts REAL);
CREATE INDEX IF NOT EXISTS ti_calls_ts ON ti_calls(source, ts);
CREATE TABLE IF NOT EXISTS ti_jobs(id TEXT PRIMARY KEY, case_id TEXT, kind TEXT, state TEXT, total INTEGER,
  done INTEGER DEFAULT 0, flagged INTEGER DEFAULT 0, message TEXT, created_by TEXT, created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS ti_queue(job_id TEXT, value TEXT, kind TEXT, state TEXT DEFAULT 'pending',
  PRIMARY KEY(job_id, value));
"""


def init():
    with store.db() as c:
        c.executescript(SCHEMA)


# ---------------- settings and keys ----------------

ENV_KEYS = {"virustotal": "SUNGUR_VT_KEY", "abuseipdb": "SUNGUR_ABUSEIPDB_KEY"}


def _setting(key, default=None):
    with store.db() as c:
        r = c.execute("SELECT value FROM ti_settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def _set(key, value):
    with store.db() as c:
        if value is None:
            c.execute("DELETE FROM ti_settings WHERE key=?", (key,))
        else:
            c.execute("INSERT INTO ti_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (key, str(value)))


def api_key(source):
    """Settings page first (encrypted in app.db), then the environment."""
    tok = _setting(f"key:{source}")
    if tok:
        try:
            return hxstore.decrypt(tok)
        except Exception:  # noqa: key file changed; fall back to .env
            pass
    return (os.environ.get(ENV_KEYS[source]) or "").strip()


def key_origin(source):
    if _setting(f"key:{source}"):
        return "settings"
    return ".env" if (os.environ.get(ENV_KEYS[source]) or "").strip() else None


def set_key(source, plain):
    _set(f"key:{source}", hxstore.encrypt(plain.strip()) if plain and plain.strip() else None)
    _set(f"backoff:{source}", None)  # a pause from the old key's refusal does not apply to the new one


def limits(source):
    d = dict(DEFAULT_LIMITS[source])
    for k in d:
        v = _setting(f"limit:{source}:{k}")
        if v:
            d[k] = max(1, int(v))
    return d


def set_limit(source, kind, value):
    _set(f"limit:{source}:{kind}", int(value) if value else None)


def bulk_cap():
    return int(_setting("bulk_cap") or 300)


def status():
    now = time.time()
    day0 = _day_start(now)
    out = {"sources": {}, "bulk_cap": bulk_cap(), "key_file": hxstore.key_source()}
    with store.db() as c:
        for s in SOURCES:
            k = api_key(s)
            used_min = c.execute("SELECT count(*) FROM ti_calls WHERE source=? AND ts>?", (s, now - 60)).fetchone()[0]
            used_day = c.execute("SELECT count(*) FROM ti_calls WHERE source=? AND ts>=?", (s, day0)).fetchone()[0]
            out["sources"][s] = {"configured": bool(k), "origin": key_origin(s), "hint": f"…{k[-4:]}" if len(k) > 8 else "",
                                 "limits": limits(s), "used_minute": used_min, "used_today": used_day,
                                 "backoff_until": float(_setting(f"backoff:{s}") or 0)}
        out["cached"] = c.execute("SELECT count(*) FROM ti_cache").fetchone()[0]
    return out


# ---------------- guard ----------------

def kind_of(value):
    v = (value or "").strip()
    if HASH_RE.match(v):
        return "hash"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        return None


def allowed(value):
    """(kind, None) when the indicator may be sent to a third party, else (kind, reason)."""
    v = (value or "").strip()
    k = kind_of(v)
    if k == "hash":
        return k, None
    if k == "ip":
        ip = ipaddress.ip_address(v)
        if ip.version == 4 and ip in CGNAT:
            return k, "carrier-grade NAT address (100.64.0.0/10): not public"
        if not ip.is_global or ip.is_multicast:
            return k, "private, reserved or local address: never sent out"
        return k, None
    return None, "not an IP address or an MD5/SHA1/SHA256 hash"


# ---------------- rate limiter (shared by all processes through app.db) ----------------

def _day_start(now):
    d = datetime.fromtimestamp(now, timezone.utc)
    return datetime(d.year, d.month, d.day, tzinfo=timezone.utc).timestamp()


def reserve(source, bulk=False):
    """Book one call. Returns 0 when booked, else seconds to wait (or -1 when today's quota is used)."""
    now = time.time()
    lim = limits(source)
    per_min = max(1, int(lim["per_min"] * BULK_SHARE)) if bulk and lim["per_min"] > 1 else lim["per_min"]
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        try:
            backoff = float((c.execute("SELECT value FROM ti_settings WHERE key=?", (f"backoff:{source}",)).fetchone() or [0])[0] or 0)
            if backoff > now:
                c.execute("COMMIT")
                return backoff - now
            if c.execute("SELECT count(*) FROM ti_calls WHERE source=? AND ts>=?", (source, _day_start(now))).fetchone()[0] >= lim["per_day"]:
                c.execute("COMMIT")
                return -1
            recent = [r[0] for r in c.execute("SELECT ts FROM ti_calls WHERE source=? AND ts>? ORDER BY ts", (source, now - 60))]
            if len(recent) >= per_min:
                c.execute("COMMIT")
                return max(0.5, recent[len(recent) - per_min] + 60 - now)
            c.execute("INSERT INTO ti_calls(source, ts) VALUES(?,?)", (source, now))
            c.execute("DELETE FROM ti_calls WHERE ts<?", (now - 3 * 86400,))
            c.execute("COMMIT")
            return 0
        except Exception:
            c.execute("ROLLBACK")
            raise


def _paused_until(source):
    v = float(_setting(f"backoff:{source}") or 0)
    return v if v > time.time() else 0


def _backoff(source, seconds):
    _set(f"backoff:{source}", time.time() + seconds)


# ---------------- HTTP ----------------

def _get(url, headers, params=None, timeout=30):
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        body = e.read(300).decode("utf-8", "replace")
        if e.code == 404:
            return {"error": "not_found", "status": 404}
        if e.code == 429:
            return {"error": "rate_limited", "status": 429}
        if e.code in (401, 403):
            return {"error": "unauthorized", "status": e.code, "detail": body[:200]}
        return {"error": f"http_{e.code}", "status": e.code, "detail": body[:200]}
    except TimeoutError:
        return {"error": "timeout"}
    except (urllib.error.URLError, OSError) as e:
        return {"error": str(getattr(e, "reason", e))[:200]}
    except json.JSONDecodeError:
        return {"error": "invalid_json"}


# ---------------- normalisers: one flat dict per source ----------------

def vt_ip(raw, ip):
    attrs = (raw.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    return {"source": "virustotal", "found": True, "ip": ip, "asn": attrs.get("asn"), "as_owner": attrs.get("as_owner"),
            "country": attrs.get("country"), "reputation": attrs.get("reputation"),
            "detections": {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
                           "harmless": stats.get("harmless", 0), "total": sum(stats.values()) if stats else 0},
            "detection_rate": f"{stats.get('malicious', 0)}/{sum(stats.values()) if stats else 0}",
            "tags": attrs.get("tags") or [], "last_analysis": attrs.get("last_analysis_date"),
            "network": attrs.get("network")}


def vt_resolutions(raw):
    out = []
    for item in raw.get("data") or []:
        a = item.get("attributes") or {}
        if a.get("host_name"):
            out.append({"hostname": a["host_name"], "last_resolved": datetime.fromtimestamp(a["date"], timezone.utc).strftime("%Y-%m-%d")
                        if a.get("date") else None})
    return out


def vt_file(raw):
    attrs = (raw.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    names = attrs.get("names") or []
    return {"source": "virustotal", "found": True, "sha256": attrs.get("sha256"), "sha1": attrs.get("sha1"), "md5": attrs.get("md5"),
            "file_name": attrs.get("meaningful_name") or (names[0] if names else "unknown"),
            "file_type": attrs.get("type_description"), "file_size": attrs.get("size"),
            "detections": {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
                           "undetected": stats.get("undetected", 0), "total": sum(stats.values()) if stats else 0},
            "detection_rate": f"{stats.get('malicious', 0)}/{sum(stats.values()) if stats else 0}",
            "popular_threat_names": (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label"),
            "tags": attrs.get("tags") or [], "first_submission": attrs.get("first_submission_date"),
            "last_analysis": attrs.get("last_analysis_date"), "reputation": attrs.get("reputation"),
            "signature_info": attrs.get("signature_info")}


def abuse_ip(raw):
    d = raw.get("data") or {}
    return {"source": "abuseipdb", "found": True, "ip": d.get("ipAddress"), "is_public": d.get("isPublic"),
            "abuse_confidence_score": d.get("abuseConfidenceScore"), "country": d.get("countryCode"), "isp": d.get("isp"),
            "domain": d.get("domain"), "usage_type": d.get("usageType"), "is_tor": d.get("isTor"),
            "is_whitelisted": d.get("isWhitelisted"), "total_reports": d.get("totalReports"),
            "num_distinct_users": d.get("numDistinctUsers"), "last_reported": d.get("lastReportedAt")}


# ---------------- verdicts ----------------

def ip_verdict(sources):
    found = [s["source"] for s in sources if s.get("found")]
    score = next((s.get("abuse_confidence_score") for s in sources if s.get("found") and s["source"] == "abuseipdb"), None)
    vt_mal = next(((s.get("detections") or {}).get("malicious", 0) for s in sources if s.get("found") and s["source"] == "virustotal"), 0)
    # AbuseIPDB answers "found" for every public IP; only a score, a report or a VT hit makes it a signal.
    # Reports on an IP AbuseIPDB itself allow-lists (8.8.8.8, 1.1.1.1: score 0, hundreds of bogus reports) do not.
    reported = any(s.get("found") and s["source"] == "abuseipdb" and (s.get("total_reports") or 0) > 0
                   and not s.get("is_whitelisted") for s in sources)
    answered = {s["source"] for s in sources if s.get("found") or s.get("error") in (None, "not_found")}
    if (score or 0) > 50 or vt_mal > 3:
        verdict = "malicious"
    elif vt_mal > 0 or (score or 0) > 0 or reported:
        verdict = "suspicious"
    else:
        verdict = "clean_or_unknown"
    if verdict == "malicious":
        conf = "HIGH" if (score or 0) > 75 or vt_mal > 10 or len(found) >= 3 else "MEDIUM" if (score or 0) > 25 or vt_mal > 3 else "LOW"
    elif verdict == "suspicious":
        conf = "MEDIUM" if len(found) >= 2 else "LOW"
    else:  # "clean" is only as good as the sources that answered
        conf = "HIGH" if len(answered) >= len(SOURCES) else "LOW"
    summary = {"found_in_sources": found}
    if score is not None:
        summary["abuse_confidence_score"] = score
    vt = next((s for s in sources if s.get("found") and s["source"] == "virustotal"), None)
    if vt:
        summary["virustotal_detection"] = vt.get("detection_rate")
        summary["virustotal_malicious"] = vt_mal
    return verdict, conf, summary


def hash_verdict(sources):
    found = [s["source"] for s in sources if s.get("found")]
    vt = next((s for s in sources if s.get("found") and s["source"] == "virustotal"), None)
    vt_mal = (vt.get("detections") or {}).get("malicious", 0) if vt else 0
    if not found:
        verdict = "clean_or_unknown"
    elif vt_mal > 5:
        verdict = "malicious"
    elif vt_mal > 0:
        verdict = "suspicious"
    else:
        verdict = "clean_or_unknown"  # known to VT, no engine flags it
    conf = ("HIGH" if vt_mal > 15 or len(found) >= 3 else "MEDIUM") if verdict == "malicious" else \
        ("MEDIUM" if len(found) >= 2 else "LOW") if verdict == "suspicious" else "HIGH"
    summary = {"found_in_sources": found}
    if vt:
        summary.update(virustotal_detection=vt.get("detection_rate"), virustotal_malicious=vt_mal,
                       malware_family=vt.get("popular_threat_names"), file_name=vt.get("file_name"))
    return verdict, conf, summary


# ---------------- cache ----------------

def cache_get(value, source):
    with store.db() as c:
        r = c.execute("SELECT status, result, fetched, kind FROM ti_cache WHERE value=? AND source=?", (value, source)).fetchone()
    if not r:
        return None
    ttl = TTL["not_found"] if r["status"] == "not_found" else TTL.get(r["kind"], TTL["ip"])
    res = json.loads(r["result"])
    res["_fetched"] = r["fetched"]
    res["_stale"] = time.time() - r["fetched"] > ttl
    return res


def cache_put(value, source, kind, status, result):
    with store.db() as c:
        c.execute("INSERT INTO ti_cache(value,source,kind,status,result,fetched) VALUES(?,?,?,?,?,?) "
                  "ON CONFLICT(value,source) DO UPDATE SET status=excluded.status, result=excluded.result, fetched=excluded.fetched",
                  (value, source, kind, status, json.dumps(result, default=str), time.time()))


def cached_many(values):
    """value -> {source: result} for the given values (one query)."""
    out = {}
    vals = list(values)
    with store.db() as c:
        for i in range(0, len(vals), 500):
            chunk = vals[i:i + 500]
            for r in c.execute(f"SELECT value, source, result, fetched FROM ti_cache WHERE value IN ({','.join('?' * len(chunk))})", chunk):
                res = json.loads(r["result"])
                res["_fetched"] = r["fetched"]
                out.setdefault(r["value"], {})[r["source"]] = res
    return out


# ---------------- one source, one indicator ----------------

EMPTY_HASHES = {"d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
RANK = {"malicious": 0, "suspicious": 1, "clean_or_unknown": 2}


def indicators_in(obj, limit=20):
    """Public IPs and file hashes among the scalar values of a dict / list (an alert's event values)."""
    out, stack = {}, [obj]
    while stack and len(out) < limit:
        x = stack.pop()
        if isinstance(x, dict):
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
        elif isinstance(x, str):
            v = x.strip()
            k, why = allowed(v)
            if why is None and v.lower() not in EMPTY_HASHES:
                out[v.lower() if k == "hash" else v] = k
    return out


def worst_cached(indicators):
    """The most severe cached result among indicators: {value, kind, ...compact} or None."""
    cached = cached_many(list(indicators))
    best = None
    for v, k in indicators.items():
        if v not in cached:
            continue
        c = compact(v, k, cached[v])
        if c and (best is None or RANK.get(c["verdict"], 9) < RANK.get(best["verdict"], 9)):
            best = {"value": v, "kind": k, **c}
    return best


_mal = {"key": None, "val": None}


def malicious_hashes():
    """Every cached file VirusTotal calls malicious: {"files": {sha256|value: info}, "aliases": {md5/sha1/sha256: key},
    "_version": ...}, or {} when there is none. Re-read only when the cache's hash rows change."""
    with store.db() as c:
        ver = tuple(c.execute("SELECT count(*), max(fetched) FROM ti_cache WHERE kind='hash' AND source='virustotal'").fetchone())
        if ver == _mal["key"]:
            return _mal["val"]
        rows = c.execute("SELECT value, result FROM ti_cache WHERE kind='hash' AND source='virustotal' AND status='found'").fetchall()
    files, aliases = {}, {}
    for r in rows:
        res = json.loads(r["result"])
        if hash_verdict([res])[0] != "malicious":
            continue
        k = (res.get("sha256") or r["value"]).lower()
        files[k] = {"sha256": res.get("sha256"), "sha1": res.get("sha1"), "md5": res.get("md5"),
                    "rate": res.get("detection_rate"), "malicious": (res.get("detections") or {}).get("malicious", 0),
                    "family": res.get("popular_threat_names"), "name": res.get("file_name")}
        for a in (r["value"], res.get("sha256"), res.get("sha1"), res.get("md5")):
            if a:
                aliases[a.lower()] = k
    val = {"files": files, "aliases": aliases, "_version": ver} if files else {}
    _mal.update(key=ver, val=val)
    return val


def sources_for(kind):
    return ("virustotal", "abuseipdb") if kind == "ip" else ("virustotal",)


def _fetch(source, kind, value, detail=False):
    key = api_key(source)
    if source == "virustotal":
        h = {"x-apikey": key}
        if kind == "ip":
            raw = _get(VT + f"ip_addresses/{value}", h)
            if "error" in raw:
                return raw
            res = vt_ip(raw, value)
            if detail and reserve(source) == 0:  # passive DNS costs a second call: only for a click, never in bulk
                rr = _get(VT + f"ip_addresses/{value}/resolutions", h, {"limit": 10})
                res["resolutions"] = vt_resolutions(rr) if "error" not in rr else []
            return res
        raw = _get(VT + f"files/{value}", h)
        return raw if "error" in raw else vt_file(raw)
    raw = _get(ABUSE + "check", {"Key": key}, {"ipAddress": value, "maxAgeInDays": 90, "verbose": "true"})
    return raw if "error" in raw else abuse_ip(raw)


def query(source, kind, value, bulk=False, detail=False, refresh=False, user=None, case=None):
    """Cached or live result for one source. Never raises on remote errors."""
    if not refresh:
        hit = cache_get(value, source)
        if hit and not hit["_stale"]:
            return hit
    if not api_key(source):
        return {"source": source, "found": False, "error": "no_api_key"}
    wait = reserve(source, bulk=bulk)
    if wait:
        hit = cache_get(value, source)
        if hit and not bulk:  # a click gets the stale answer; a bulk job waits for a fresh one
            return {**hit, "_note": "not refreshed (free-tier limit reached, or paused after the service refused); last answer shown"}
        return {"source": source, "found": False, "error": "quota_today" if wait < 0 else "rate_limited_local",
                "retry_in": None if wait < 0 else round(wait)}
    res = _fetch(source, kind, value, detail=detail)
    hxstore.audit(user or "tisync", "ti.lookup", None, value, "ok" if "error" not in res or res.get("error") == "not_found" else res["error"],
                  {"source": source, "kind": kind, "case": case, "bulk": bulk})
    err = res.get("error")
    if err == "not_found":
        res = {"source": source, "found": False}
        cache_put(value, source, kind, "not_found", res)
    elif err:
        if err == "rate_limited":
            _backoff(source, 65)
        elif err == "unauthorized":
            _backoff(source, 600)
        hit = cache_get(value, source)
        if hit and not bulk:  # keep the last good answer on screen, say the refresh failed
            return {**hit, "_note": f"refresh failed: {err}"}
        return {"source": source, "found": False, "error": err}
    else:
        cache_put(value, source, kind, "found", res)
    res = dict(res)
    res["_fetched"] = time.time()
    return res


def lookup(value, live=True, detail=False, refresh=False, user=None, case=None):
    """All sources for one indicator: {value, kind, sources, verdict, confidence, summary}."""
    value = (value or "").strip()
    if kind_of(value) == "hash":
        value = value.lower()
    kind, why = allowed(value)
    if why:
        raise ValueError(why)
    srcs = []
    for s in sources_for(kind):
        if live:
            srcs.append(query(s, kind, value, detail=detail, refresh=refresh, user=user, case=case))
        else:
            hit = cache_get(value, s)
            srcs.append(hit or {"source": s, "found": False, "error": "not_looked_up"})
    return assemble(value, kind, srcs)


def assemble(value, kind, srcs):
    verdict, conf, summary = (ip_verdict if kind == "ip" else hash_verdict)(srcs)
    looked = [s for s in srcs if s.get("error") in (None, "") or s.get("found")]
    return {"value": value, "kind": kind, "sources": srcs, "verdict": verdict if looked else "not_looked_up",
            "confidence": conf if looked else None, "summary": summary,
            "fetched": max((s.get("_fetched") or 0 for s in srcs), default=0) or None}


def compact(value, kind, by_source):
    """Small per-row summary for tables: verdict + the two numbers."""
    srcs = [by_source[s] for s in sources_for(kind) if s in by_source]
    if not srcs:
        return None
    a = assemble(value, kind, srcs)
    vt = next((s for s in srcs if s["source"] == "virustotal" and s.get("found")), None)
    ab = next((s for s in srcs if s["source"] == "abuseipdb" and s.get("found")), None)
    return {"verdict": a["verdict"], "confidence": a["confidence"],
            "vt": vt.get("detection_rate") if vt else ("0/0" if any(s["source"] == "virustotal" and not s.get("error") for s in srcs) else None),
            "vt_malicious": (vt.get("detections") or {}).get("malicious", 0) if vt else 0,
            "abuse": ab.get("abuse_confidence_score") if ab else None,
            "reports": ab.get("total_reports") if ab else None, "tor": ab.get("is_tor") if ab else None,
            "as_owner": (vt or {}).get("as_owner") or (ab or {}).get("isp"), "country": (vt or {}).get("country") or (ab or {}).get("country"),
            "fetched": a["fetched"]}


# ---------------- bulk jobs ----------------

def new_job(case_id, kind, values, user):
    """kind: ip or hash of a case, ioc for a list with both (case_id is then the investigation, or "iocs" for all)."""
    jid = hxstore.new_id()
    now = time.time()
    with store.db() as c:
        c.execute("INSERT INTO ti_jobs(id,case_id,kind,state,total,message,created_by,created,updated) VALUES(?,?,?,?,?,?,?,?,?)",
                  (jid, case_id, kind, "running" if values else "done", len(values), "Queued", user, now, now))
        c.executemany("INSERT OR IGNORE INTO ti_queue(job_id,value,kind) VALUES(?,?,?)", [(jid, v, kind_of(v)) for v in values])
    return jid


def get_job(jid):
    with store.db() as c:
        r = c.execute("SELECT * FROM ti_jobs WHERE id=?", (jid,)).fetchone()
    return dict(r) if r else None


def case_jobs(case_id, limit=5, kind=None):
    with store.db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM ti_jobs WHERE case_id=? AND (? IS NULL OR kind=?) ORDER BY created DESC LIMIT ?",
                                            (case_id, kind, kind, limit))]


def active_job(case_id, kind):
    with store.db() as c:
        r = c.execute("SELECT * FROM ti_jobs WHERE case_id=? AND kind=? AND state='running' ORDER BY created DESC LIMIT 1",
                      (case_id, kind)).fetchone()
    return dict(r) if r else None


def cancel_job(jid):
    with store.db() as c:
        c.execute("UPDATE ti_jobs SET state='cancelled', message='Cancelled', updated=? WHERE id=? AND state='running'", (time.time(), jid))
        c.execute("UPDATE ti_queue SET state='cancelled' WHERE job_id=? AND state='pending'", (jid,))


def missing_sources(value, kind):
    """Sources with a key whose cache entry for this value is absent or stale."""
    out = []
    for s in sources_for(kind):
        if not api_key(s):
            continue
        hit = cache_get(value, s)
        if not hit or hit["_stale"]:
            out.append(s)
    return out


def work_once(on_item_done=None, max_items=50):
    """One pass over the oldest running job. Returns seconds to sleep before the next pass."""
    with store.db() as c:
        job = c.execute("SELECT * FROM ti_jobs WHERE state='running' ORDER BY created LIMIT 1").fetchone()
        if not job:
            return 5
        job = dict(job)
        items = [dict(r) for r in c.execute("SELECT value, kind FROM ti_queue WHERE job_id=? AND state='pending' LIMIT ?",
                                            (job["id"], max_items))]
    if not items:
        _finish(job)
        return 0
    progressed, waits, quota_out = False, [], set()
    for it in items:
        for s in missing_sources(it["value"], it["kind"]):
            if s in quota_out:
                continue
            res = query(s, it["kind"], it["value"], bulk=True, user=job["created_by"], case=job["case_id"])
            if res.get("error") == "rate_limited_local":
                waits.append(res.get("retry_in") or 5)
                quota_out.add(s)
                paused = _paused_until(s)
                _job_msg(job["id"], f"{s} paused until {time.strftime('%H:%M', time.gmtime(paused))} UTC "
                                    "(it refused a lookup: check the key on Settings)" if paused else "Running (free-tier pace)")
            elif res.get("error") == "quota_today":
                quota_out.add(s)
                _job_msg(job["id"], f"{s} daily quota used: its remaining lookups continue tomorrow")
            elif res.get("error") in ("rate_limited", "unauthorized"):
                quota_out.add(s)
                waits.append(65)
                _job_msg(job["id"], f"{s} refused the lookup ({'key not accepted' if res['error'] == 'unauthorized' else 'too many requests'}); paused")
            elif res.get("error"):  # network trouble or a server error: retry in a minute, do not spin
                quota_out.add(s)
                waits.append(60)
                _job_msg(job["id"], f"{s}: {res['error']}; retrying in a minute")
            else:
                progressed = True
        left = [s for s in missing_sources(it["value"], it["kind"]) if s not in _exhausted_today()]
        if not left:
            flagged = 0
            if on_item_done:
                flagged = on_item_done(job, it) or 0
            with store.db() as c:
                c.execute("UPDATE ti_queue SET state='done' WHERE job_id=? AND value=?", (job["id"], it["value"]))
                c.execute("UPDATE ti_jobs SET done=done+1, flagged=flagged+?, updated=?, message=? WHERE id=?",
                          (flagged, time.time(), "Running", job["id"]))
            progressed = True
    if progressed:
        return 0
    return min(waits) if waits else 30


def _exhausted_today():
    now = time.time()
    out = set()
    with store.db() as c:
        for s in SOURCES:
            if c.execute("SELECT count(*) FROM ti_calls WHERE source=? AND ts>=?", (s, _day_start(now))).fetchone()[0] >= limits(s)["per_day"]:
                out.add(s)
    return out


def _job_msg(jid, msg):
    with store.db() as c:
        c.execute("UPDATE ti_jobs SET message=?, updated=? WHERE id=?", (msg, time.time(), jid))


def _finish(job):
    with store.db() as c:
        c.execute("UPDATE ti_jobs SET state='done', message='Done', updated=? WHERE id=? AND state='running'", (time.time(), job["id"]))
    hxstore.audit(job["created_by"], "ti.enrich.done", None, job["case_id"], detail={"job": job["id"], "kind": job["kind"]})
