"""DFIR-IRIS REST client. Every call Sungur makes to IRIS is in this file.

Built against IRIS 2.4.29 (classic endpoints such as /manage/cases/add and /case/assets/add). IRIS 3 drops them, so
any other version line is refused by check_version().
- TLS: the server certificate is pinned by SHA-256, like the HX controllers. No pin, no call.
- The API key belongs to an IRIS service account; it goes in a header, never in a URL or a message.
- Sungur never deletes anything in IRIS: there is no delete call here.
"""
import hashlib
import http.client
import json
import urllib.parse

from .hxclient import _ctx

TESTED = "2.4.29"
TIMEOUT = 60
FULL_ACCESS = 4            # IRIS case access level: 1 no access, 2 read only, 4 full
MAX_ANSWER = 64 << 20


class IrisError(Exception):
    """status 0: no usable answer, so a write may or may not have been saved."""
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def parse_url(url):
    """(host, port) of an https://host[:port] address; ValueError for anything else."""
    u = urllib.parse.urlsplit((url or "").strip())
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.path not in ("", "/") or u.query or u.fragment:
        raise ValueError("the address must look like https://iris.example.com or https://iris.example.com:8443")
    return u.hostname, u.port or 443


def _detail(data):
    """IRIS puts field errors in data: {"asset_name": ["..."]}."""
    if isinstance(data, dict) and data:
        return "; ".join(f"{k}: {v[0] if isinstance(v, list) and v else v}" for k, v in list(data.items())[:4])[:300]
    return str(data)[:300] if data and isinstance(data, (str, list)) else ""


class Client:
    def __init__(self, url, pin, key):
        self.host, self.port = parse_url(url)
        self.pin, self.key = (pin or "").lower(), key
        if not self.pin:
            raise IrisError(400, "no pinned certificate: fetch and pin it on the Settings page")
        if not self.key:
            raise IrisError(400, "no API key stored")

    def call(self, method, path, cid=None, body=None):
        url = path + (f"?cid={int(cid)}" if cid is not None else "")
        headers = {"Accept": "application/json", "Content-Type": "application/json", "User-Agent": "Sungur",
                   "Authorization": "Bearer " + self.key}
        conn = http.client.HTTPSConnection(self.host, self.port, context=_ctx(), timeout=TIMEOUT)
        try:
            conn.connect()
            got = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            if got != self.pin:
                raise IrisError(400, f"the IRIS certificate changed (SHA-256 {got}). If it was renewed, pin the new one "
                                     "on the Settings page")
            conn.request(method, url, body=None if body is None else json.dumps(body), headers=headers)
            r = conn.getresponse()
            raw = r.read(MAX_ANSWER)
        except (OSError, http.client.HTTPException) as e:
            raise IrisError(0, f"IRIS not reachable: {e}")
        finally:
            conn.close()
        try:
            d = json.loads(raw)
        except ValueError:
            d = None
        if not isinstance(d, dict) or "status" not in d:
            # a proxy or sign-in page answered. 4xx: refused, nothing saved. Else: unknown
            raise IrisError(r.status if 400 <= r.status < 500 else 0, f"unexpected answer from IRIS (HTTP {r.status})")
        if r.status in (401, 403):
            raise IrisError(r.status, "IRIS refused the API key or its access rights: " + str(d.get("message") or "")[:200])
        if r.status != 200 or d["status"] != "success":
            text = ": ".join(x for x in (str(d.get("message") or "")[:300], _detail(d.get("data"))) if x)
            raise IrisError(r.status if r.status != 200 else 400, text or f"HTTP {r.status}")
        return d.get("data")

    # -- server
    def version(self):
        return str((self.call("GET", "/api/versions") or {}).get("iris_current") or "").lstrip("v")

    def check_version(self):
        v = self.version()
        if not v.startswith("2.4."):
            raise IrisError(400, f"IRIS {v or '(unknown version)'} is not supported: Sungur works with IRIS 2.4 "
                                 f"(tested with {TESTED})")
        return v

    def customers(self):
        return [{"id": c["customer_id"], "name": c["customer_name"]} for c in self.call("GET", "/manage/customers/list")]

    def templates(self):
        return [{"id": t["id"], "name": t.get("display_name") or t["name"], "description": t.get("description") or ""}
                for t in self.call("GET", "/manage/case-templates/list")]

    def cases(self):
        """Cases the service account can see."""
        return [{"id": c["case_id"], "name": c["case_name"], "customer": c["client_name"], "state": c.get("state_name") or "",
                 "closed": bool(c.get("case_close_date")), "writable": bool(int(c.get("access_level") or 0) & FULL_ACCESS),
                 "description": c.get("case_description") or ""} for c in self.call("GET", "/manage/cases/list")]

    def asset_types(self):
        return {t["asset_name"]: t["asset_id"] for t in self.call("GET", "/manage/asset-type/list")}

    def analysis_statuses(self):
        return {t["name"]: t["id"] for t in self.call("GET", "/manage/analysis-status/list")}

    def evidence_types(self):
        return {t["name"]: t["id"] for t in self.call("GET", "/manage/evidence-types/list")}

    def ioc_types(self):
        return {t["type_name"]: t["type_id"] for t in self.call("GET", "/manage/ioc-types/list")}

    def tlps(self):
        return {t["tlp_name"]: t["tlp_id"] for t in self.call("GET", "/manage/tlp/list")}

    def categories(self):
        return {c["name"]: c["id"] for c in self.call("GET", "/manage/event-categories/list")}

    # -- one case
    def add_case(self, name, description, soc_id, customer, template=None):
        body = {"case_name": name, "case_description": description, "case_soc_id": soc_id, "case_customer": int(customer)}
        if template:
            body["case_template_id"] = str(int(template))  # IRIS takes len() of it: a number fails after nothing is saved
        return (self.call("POST", "/manage/cases/add", body=body) or {}).get("case_id")

    def assets(self, cid):
        return self.call("GET", "/case/assets/list", cid)["assets"]

    def add_asset(self, cid, body):
        return self.call("POST", "/case/assets/add", cid, body)["asset_id"]

    def evidences(self, cid):
        return self.call("GET", "/case/evidences/list", cid)["evidences"]

    def add_evidence(self, cid, body):
        return self.call("POST", "/case/evidences/add", cid, body)["id"]

    def iocs(self, cid):
        return self.call("GET", "/case/ioc/list", cid)["ioc"]

    def add_ioc(self, cid, body):
        """IRIS keeps one record per value and type for all cases: a known one is only linked and comes back as it is.
        There is no update call here, because it would change the text in every case, also other customers'."""
        return self.call("POST", "/case/ioc/add", cid, body)

    def events(self, cid):
        return self.call("GET", "/case/timeline/events/list", cid)["timeline"]

    def event(self, cid, event_id):
        """One event with its asset and IOC ids and its category id, which the list does not have."""
        return self.call("GET", f"/case/timeline/events/{int(event_id)}", cid)

    def add_event(self, cid, body):
        return self.call("POST", "/case/timeline/events/add", cid, body)["event_id"]

    def update_event(self, cid, event_id, body):
        self.call("POST", f"/case/timeline/events/update/{int(event_id)}", cid, body)

    def folders(self, cid):
        """Note folders with their notes: [{id, name, notes: [{id, title}]}]."""
        return self.call("GET", "/case/notes/directories/filter", cid)

    def add_folder(self, cid, name):
        return self.call("POST", "/case/notes/directories/add", cid, {"name": name})["id"]

    def note(self, cid, note_id):
        return self.call("GET", f"/case/notes/{int(note_id)}", cid)

    def add_note(self, cid, folder, title, content):
        return self.call("POST", "/case/notes/add", cid,
                         {"note_title": title, "note_content": content, "directory_id": folder})["note_id"]

    def update_note(self, cid, note_id, title, content):
        self.call("POST", f"/case/notes/update/{int(note_id)}", cid, {"note_title": title, "note_content": content})
