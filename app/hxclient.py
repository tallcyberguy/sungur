"""Trellix HX REST client (API v3), one session per tenant and credential.

Paths and request bodies follow docs/HX_API_NOTES.md (HXTool, XSOAR FireEyeHXv2 and Splunk SOAR, cross-checked).
- TLS: the controller's certificate is pinned by SHA-256 (controllers use self-signed certificates). No pin, no call.
- Token: GET token with Basic auth (204 + X-FeApi-Token), refreshed tokens are picked up from any response,
  re-login once on 401, DELETE token on shutdown.
- Throttle: at most 5 requests per second per tenant and process.
- A new TLS connection per request, so sessions are safe to share between threads.
"""
import atexit
import base64
import hashlib
import http.client
import json
import socket
import ssl
import threading
import time
import urllib.parse

from . import hxstore

API = "/hx/api/v3/"
OCTET = "application/octet-stream"
TIMEOUT = 60


class HXError(Exception):
    def __init__(self, status, message, body=None):
        super().__init__(message)
        self.status, self.body = status, body


def _ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # replaced by the SHA-256 pin check below
    return ctx


def fetch_certificate(host, port, timeout=10):
    """Certificate facts for pinning: sha256 of the DER certificate, subject, issuer, validity."""
    with socket.create_connection((host, int(port)), timeout=timeout) as raw:
        with _ctx().wrap_socket(raw, server_hostname=host) as s:
            der = s.getpeercert(binary_form=True)
    out = {"sha256": hashlib.sha256(der).hexdigest()}
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        out.update(subject=cert.subject.rfc4514_string(), issuer=cert.issuer.rfc4514_string(),
                   not_before=cert.not_valid_before_utc.isoformat(), not_after=cert.not_valid_after_utc.isoformat(),
                   self_signed=cert.subject == cert.issuer)
    except Exception as e:  # noqa: the fingerprint alone is enough to pin
        out["parse_error"] = str(e)[:200]
    return out


class Session:
    def __init__(self, tenant: dict, admin=False):
        self.tid = tenant["id"]
        self.host, self.port = tenant["controller"], int(tenant.get("port") or 3000)
        self.pin = (tenant.get("pin") or "").lower()
        user = tenant.get("admin_user") if admin else tenant.get("api_user")
        secret = tenant.get("admin_secret") if admin else tenant.get("api_secret")
        if not self.host:
            raise HXError(0, "tenant has no controller address")
        if not self.pin:
            raise HXError(0, "tenant has no pinned certificate: fetch and pin it on the Tenants page")
        if not user or not secret:
            raise HXError(0, ("no api_admin account" if admin else "no API account") + " stored for this tenant")
        self.user, self.password = user, hxstore.decrypt(secret)
        self.token = None
        self.lock = threading.Lock()
        self.last = 0.0
        self.min_gap = 0.2

    # -- transport
    def _conn(self):
        conn = http.client.HTTPSConnection(self.host, self.port, context=_ctx(), timeout=TIMEOUT)
        conn.connect()
        got = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        if got != self.pin:
            conn.close()
            raise HXError(0, f"certificate changed: SHA-256 {got} does not match the pinned certificate. "
                             "If the controller certificate was renewed, pin the new one on the Tenants page")
        return conn

    def _throttle(self):
        with self.lock:
            wait = self.min_gap - (time.monotonic() - self.last)
            if wait > 0:
                time.sleep(wait)
            self.last = time.monotonic()

    def _send(self, method, url, body, headers, stream_to=None):
        self._throttle()
        conn = self._conn()
        try:
            conn.request(method, url, body=body, headers=headers)
            resp = conn.getresponse()
            tok = resp.getheader("X-FeApi-Token")
            if stream_to is not None and resp.status == 200:
                size = 0
                with open(stream_to, "wb") as f:
                    while True:
                        chunk = resp.read(1 << 20)
                        if not chunk:
                            break
                        f.write(chunk)
                        size += len(chunk)
                return resp.status, {"_bytes": size}, tok
            raw = resp.read()
            ctype = (resp.getheader("Content-Type") or "").lower()
            data = raw
            if raw and "json" in ctype:
                try:
                    data = json.loads(raw.decode("utf-8", "replace"))
                except ValueError:  # alerts/filter answers with JSON lines
                    data = [json.loads(l) for l in raw.decode("utf-8", "replace").splitlines() if l.strip()]
            return resp.status, data, tok
        finally:
            conn.close()

    def login(self):
        auth = base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        st, data, tok = self._send("GET", API + "token", None, {"Accept": "application/json",
                                                                "Authorization": "Basic " + auth})
        if st == 204 and tok:
            self.token = tok
            return
        raise HXError(st, "HX sign-in failed (HTTP %s): check the API account and its role" % st)

    def logout(self):
        if self.token:
            try:
                self._send("DELETE", API + "token", None, {"Accept": "application/json", "X-FeApi-Token": self.token})
            except Exception:
                pass
            self.token = None

    def request(self, method, path, params=None, body=None, accept="application/json", stream_to=None, ok=(200, 201, 202, 204)):
        url = path if path.startswith("/") else API + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(
                {k: v for k, v in params.items() if v is not None}, safe="+")
        payload = None if body is None else json.dumps(body)
        for attempt in (1, 2):
            if not self.token:
                self.login()
            headers = {"Accept": accept, "X-FeApi-Token": self.token}
            if payload is not None:
                headers["Content-Type"] = "application/json"
            try:
                st, data, tok = self._send(method, url, payload, headers, stream_to)
            except (OSError, http.client.HTTPException) as e:
                raise HXError(0, f"controller not reachable: {e}")
            if tok and tok != self.token:
                self.token = tok
            if st == 401 and attempt == 1:
                self.token = None
                continue
            if st not in ok:
                msg = data.get("message") if isinstance(data, dict) else None
                det = data.get("details") if isinstance(data, dict) else None
                text = f"HX {method} {path}: HTTP {st}" + (f" {msg}" if msg else "")
                if det:
                    text += " " + json.dumps(det)[:300]
                raise HXError(st, text, data)
            return st, data
        raise HXError(401, "HX sign-in rejected")

    # -- helpers
    def get(self, path, **params):
        return self.request("GET", path, params=params or None)[1]

    def data(self, path, **params):
        body = self.get(path, **params)
        return body.get("data") if isinstance(body, dict) else body

    def entries(self, path, **params):
        d = self.data(path, **params) or {}
        return (d.get("entries") or []) if isinstance(d, dict) else (d if isinstance(d, list) else []), \
            (d.get("total") if isinstance(d, dict) else None)


# ---------------- session cache ----------------

_sessions = {}
_slock = threading.Lock()


def session(tenant_or_id, admin=False):
    t = tenant_or_id if isinstance(tenant_or_id, dict) else hxstore.get_tenant(tenant_or_id)
    if not t:
        raise HXError(404, "tenant not found")
    key = (t["id"], admin, t.get("updated"))
    with _slock:
        s = _sessions.get(key)
        if s is None:
            for k in [k for k in _sessions if k[0] == t["id"] and k[1] == admin]:
                _sessions.pop(k).logout()
            s = _sessions[key] = Session(t, admin)
    return s


def drop_sessions(tid):
    with _slock:
        for k in [k for k in _sessions if k[0] == tid]:
            _sessions.pop(k).logout()


@atexit.register
def _logout_all():
    for s in list(_sessions.values()):
        s.logout()


# ---------------- API calls used by Sungur ----------------

def version(s):
    d = s.data("version") or {}
    return d.get("msoVersion") or d.get("version") or json.dumps(d)[:40]


def host_total(s):
    return s.entries("hosts", limit=1)[1]


def search_hosts(s, term, limit=25):
    return s.entries("hosts", search=term, limit=limit)[0]


def host(s, aid):
    return s.data(f"hosts/{aid}") or {}


def sysinfo(s, aid):
    try:
        return s.data(f"hosts/{aid}/sysinfo") or {}
    except HXError as e:
        if e.status in (403, 404):
            return {}
        raise


def containment(s, aid):
    try:
        return s.data(f"hosts/{aid}/containment") or {}
    except HXError as e:
        if e.status == 404:
            return {}
        raise


def containment_states(s, limit=1000):
    out, offset = {}, 0
    while True:
        rows, total = s.entries("containment_states", limit=limit, offset=offset)
        for r in rows:
            aid = r.get("_id") or (r.get("agent") or {}).get("_id")
            if aid:
                out[aid] = r.get("state") or r.get("containment_state") or "unknown"
        offset += len(rows)
        if not rows or total is None or offset >= total:
            return out


def new_alerts(s, cursor: int, max_new=500, page=100):
    """Alerts with _id above the cursor, newest first by _id, at most max_new."""
    got, offset = [], 0
    while len(got) < max_new:
        rows, total = s.entries("alerts", sort="_id+desc", limit=page, offset=offset)
        if not rows:
            break
        fresh = [r for r in rows if int(r.get("_id") or 0) > cursor]
        got += fresh
        if len(fresh) < len(rows):
            break
        offset += len(rows)
        if total is not None and offset >= total:
            break
    return got[:max_new]


def host_sets(s):
    return s.entries("host_sets", limit=500)[0]


def host_acquisitions(s, aid):
    out = []
    for kind in ("triages", "files"):
        try:
            rows, _ = s.entries(f"hosts/{aid}/{kind}", limit=50)
        except HXError:
            rows = []
        for r in rows:
            r["_kind"] = kind
        out += rows
    return out


def request_triage(s, aid, req_timestamp=None):
    body = {"req_timestamp": req_timestamp} if req_timestamp else {}
    return s.request("POST", f"hosts/{aid}/triages", body=body)[1].get("data") or {}


def request_file(s, tenant, aid, path, raw=True, comment=""):
    """File acquisition. The path differs between clients (hosts/{id}/files vs hosts/{id}/acqs/files):
    try the stored one first, then the other, and remember which worked."""
    path = path.replace("/", "\\")
    folder, _, name = path.rpartition("\\")
    body = {"req_path": folder, "req_filename": name, "req_use_api": not raw, "comment": comment[:200],
            "external_id": "sungur"}
    order = [tenant.get("file_acq_path")] if tenant.get("file_acq_path") else []
    order += [p for p in ("hosts/{aid}/files", "hosts/{aid}/acqs/files") if p not in order]
    last = None
    for tmpl in order:
        try:
            st, data = s.request("POST", tmpl.format(aid=aid), body=body)
        except HXError as e:
            if e.status in (404, 405):
                last = e
                continue
            raise
        if tenant.get("file_acq_path") != tmpl:
            hxstore.update_tenant_state(tenant["id"], file_acq_path=tmpl)
        return data.get("data") or {}
    raise last or HXError(404, "file acquisition path not found")


JOB_PATH = {"triage": "acqs/triages/{id}", "file": "acqs/files/{id}"}
JOB_EXT = {"triage": ".mans", "file": ".zip"}


def job_status(s, kind, hx_id):
    return s.data(JOB_PATH[kind].format(id=hx_id)) or {}


def download_job(s, kind, hx_id, dest):
    st, data = s.request("GET", JOB_PATH[kind].format(id=hx_id) + JOB_EXT[kind], accept=OCTET, stream_to=dest, ok=(200,))
    return data.get("_bytes", 0)


def contain(s, aid):
    return s.request("POST", f"hosts/{aid}/containment")


def approve_contain(s, aid):
    """PATCH {"state": "contain"} (HXTool, XSOAR, Splunk); some versions take POST with the state instead."""
    try:
        return s.request("PATCH", f"hosts/{aid}/containment", body={"state": "contain"})
    except HXError as e:
        if e.status in (404, 405):
            return s.request("POST", f"hosts/{aid}/containment", body={"state": "contain"})
        raise


def release(s, aid):
    return s.request("DELETE", f"hosts/{aid}/containment")


SEARCH_FIELDS = ["File MD5 Hash", "File SHA1 Hash", "File SHA256 Hash", "File Name", "File Full Path", "IP Address", "Remote IP Address",
                 "Local IP Address", "Remote Port", "DNS Hostname", "URL", "Process Name", "Process Arguments",
                 "Registry Key Full Path", "Registry Key Value Text", "Service Name", "Username"]
SEARCH_OPERATORS = ["equals", "contains", "starts with", "ends with"]


def start_search(s, host_set, query, exhaustive=True):
    body = {"host_set": {"_id": int(host_set)}, "query": query, "exhaustive": exhaustive}
    return s.request("POST", "searches", body=body)[1].get("data") or {}


def search_info(s, sid):
    return s.data(f"searches/{sid}") or {}


def search_results(s, sid, limit=1000):
    return s.entries(f"searches/{sid}/results", limit=limit)[0]


def stop_search(s, sid):
    return s.request("POST", f"searches/{sid}/actions/stop")


def delete_search(s, sid):
    return s.request("DELETE", f"searches/{sid}")


# ---------------- enterprise searches (all searches on the controller) ----------------

def list_searches(s, limit=200):
    try:
        return s.entries("searches", limit=limit, sort="_id+desc")[0]
    except HXError as e:  # older controllers refuse the sort term on this endpoint
        if e.status != 400:
            raise
        return s.entries("searches", limit=limit)[0]


def search_hosts_state(s, sid, limit=500):
    return s.entries(f"searches/{sid}/hosts", errors="true", limit=limit)[0]


# ---------------- indicators (real-time detection rules) ----------------
# Same calls as HXTool's rule editor: an indicator in a category, then one POST per condition; each condition is a
# list of tests (AND), conditions of one indicator are OR'ed. Class "execution" alerts on process start,
# "presence" on any matching event.

CONDITION_CLASSES = ("presence", "execution")
# event type -> fields as (name, HX test type). Field names as in the agent's event buffer.
RULE_FIELDS = {
    "processEvent": [("process", "text"), ("processPath", "text"), ("processCmdLine", "text"),
                     ("parentProcess", "text"), ("parentProcessPath", "text"), ("username", "text"),
                     ("md5", "md5"), ("pid", "integer"), ("parentPid", "integer"), ("eventType", "text")],
    "fileWriteEvent": [("fullPath", "text"), ("filePath", "text"), ("fileName", "text"), ("fileExtension", "text"),
                       ("drive", "text"), ("md5", "md5"), ("size", "integer"), ("textAtLowestOffset", "text"),
                       ("process", "text"), ("processPath", "text"), ("username", "text"), ("pid", "integer")],
    "imageLoadEvent": [("fullPath", "text"), ("filePath", "text"), ("fileName", "text"), ("fileExtension", "text"),
                       ("drive", "text"), ("process", "text"), ("processPath", "text"), ("username", "text"),
                       ("pid", "integer")],
    "regKeyEvent": [("keyPath", "text"), ("path", "text"), ("valueName", "text"), ("valueType", "text"),
                    ("text", "text"), ("hive", "text"), ("eventType", "text"), ("process", "text"),
                    ("processPath", "text"), ("username", "text"), ("pid", "integer")],
    "dnsLookupEvent": [("hostname", "text"), ("process", "text"), ("processPath", "text"), ("username", "text"),
                       ("pid", "integer")],
    "ipv4NetworkEvent": [("remoteIP", "ipv4"), ("remotePort", "integer"), ("localIP", "ipv4"),
                         ("localPort", "integer"), ("protocol", "text"), ("process", "text"),
                         ("processPath", "text"), ("username", "text"), ("pid", "integer")],
    "urlMonitorEvent": [("requestUrl", "text"), ("hostname", "text"), ("urlMethod", "text"), ("userAgent", "text"),
                        ("httpHeader", "text"), ("remoteIpAddress", "ipv4"), ("remotePort", "integer"),
                        ("process", "text"), ("processPath", "text"), ("username", "text"), ("pid", "integer")],
    "addressNotificationEvent": [("address", "ipv4")],
}
RULE_OPERATORS = {"text": ["equal", "contains", "starts-with", "ends-with", "matches"],
                  "md5": ["equal"], "ipv4": ["equal"], "integer": ["equal", "less-than", "greater-than"]}
RULE_PLATFORMS = ("win", "osx", "linux")


def indicator_categories(s, limit=500):
    return s.entries("indicator_categories", limit=limit)[0]


def list_indicators(s, category=None, search=None, limit=500):
    params = {"limit": limit}
    if search:
        params["search"] = search
    if category:
        params["category.uri_name"] = category
    return s.entries("indicators", **params)


def indicator_conditions(s, category, ioc, limit=1000):
    out = {}
    for cls in CONDITION_CLASSES:
        try:
            out[cls] = s.entries(f"indicators/{category}/{ioc}/conditions/{cls}", limit=limit)[0]
        except HXError as e:
            if e.status != 404:
                raise
            out[cls] = []
    return out


def create_indicator(s, category, name, description="", platforms=("win",), create_text="Sungur"):
    body = {"display_name": name, "create_text": create_text, "platforms": list(platforms)}
    if description:
        body["description"] = description
    return s.request("POST", f"indicators/{category}", body=body)[1].get("data") or {}


def add_condition(s, category, ioc, cls, tests):
    return s.request("POST", f"indicators/{category}/{ioc}/conditions/{cls}", body={"tests": tests})[1]


def delete_indicator(s, category, ioc):
    return s.request("DELETE", f"indicators/{category}/{ioc}")
