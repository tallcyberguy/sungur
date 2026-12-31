"""HX connector poller (compose service "hxsync"): python -m app.hxsync

Every tick (20 s) it does what is due:
- per enabled tenant, every poll_minutes: version, host count, new alerts (by _id cursor), containment states,
  names for hosts it has only seen as agent IDs;
- every 30 s: state of open acquisition jobs, and downloads of jobs an analyst asked to fetch;
- every 30 s: state and results of running sweeps.
Errors are stored on the tenant (last_error) and shown on the HX overview; one failing controller never
stops the others.

A second thread sends investigations to DFIR-IRIS (iris.py), so a slow controller does not hold those up.
"""
import json
import logging
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import hxclient, hxstore, iris, store
from .hxclient import HXError

log = logging.getLogger("sungur.hxsync")
TICK = 20
JOB_EVERY = 30
DONE_STATES = ("COMPLETE", "ERROR", "FAILED", "CANCELLED", "CANCELED", "STOPPED", "DELETED")
running = True
last_tenant: dict = {}
last_jobs = last_sweeps = 0.0


def sync_tenant(t):
    tid = t["id"]
    try:
        s = hxclient.session(t)
        ver = hxclient.version(s)
        total = hxclient.host_total(s)
        alerts = hxclient.new_alerts(s, int(t.get("alert_cursor") or 0))
        new = hxstore.insert_alerts(tid, alerts)
        cursor = max([int(t.get("alert_cursor") or 0)] + [int(a.get("_id") or 0) for a in alerts])
        try:
            hxstore.set_containment_states(tid, hxclient.containment_states(s))
        except HXError as e:
            log.warning("tenant %s: containment_states: %s", t["name"], e)
        for aid in hxstore.hosts_missing_names(tid):
            try:
                hxstore.upsert_host(tid, hxclient.host(s, aid))
            except HXError as e:
                if e.status != 404:
                    raise
        now = time.time()
        hxstore.update_tenant_state(tid, version=ver, host_total=total, alert_cursor=cursor, last_sync=now,
                                    last_ok=now, last_error=None)
        if new:
            log.info("tenant %s: %d new alerts", t["name"], new)
    except Exception as e:  # noqa: keep polling the other tenants
        hxstore.update_tenant_state(tid, last_sync=time.time(), last_error=str(e)[:500])
        log.warning("tenant %s: %s", t["name"], e)


def sync_jobs():
    tenants = {t["id"]: t for t in hxstore.list_tenants(public=False)}
    for j in hxstore.list_jobs(active=True):
        t = tenants.get(j["tenant_id"])
        if not t or not j.get("hx_id"):
            continue
        try:
            s = hxclient.session(t)
            if j["state"] not in DONE_STATES:
                d = hxclient.job_status(s, j["kind"], j["hx_id"])
                st = (d.get("state") or j["state"]).upper()
                if st != j["state"]:
                    hxstore.update_job(j["id"], state=st, message=d.get("error_message") or "")
                    j["state"] = st
            if j.get("fetch") and j["state"] == "COMPLETE":
                folder = hxstore.HX_DIR / t["id"]
                folder.mkdir(parents=True, exist_ok=True)
                name = f"{(j['hostname'] or j['agent_id'])}_{j['kind']}_{j['hx_id']}{hxclient.JOB_EXT[j['kind']]}"
                dest = folder / "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
                part = dest.with_suffix(dest.suffix + ".part")
                hxstore.update_job(j["id"], message="Downloading")
                size = hxclient.download_job(s, j["kind"], j["hx_id"], part)
                part.replace(dest)
                hxstore.update_job(j["id"], fetch=0, local_path=str(dest), size=size, message="Downloaded")
                hxstore.audit("hxsync", "hx.fetch.done", t["id"], j["hostname"],
                              detail={"job": j["id"], "bytes": size})
                j["local_path"] = str(dest)
            if j.get("auto_case") and j.get("local_path") and not j.get("case_id"):
                try:
                    cid = hxstore.open_job_case(j)
                    hxstore.update_job(j["id"], message="Downloaded, parsing as a case")
                    hxstore.audit("hxsync", "hx.case", t["id"], j["hostname"],
                                  detail={"job": j["id"], "case": cid, "auto": True, "for": j["requested_by"]})
                except Exception as e:  # a bad package must not stop the loop for other jobs
                    hxstore.update_job(j["id"], auto_case=0, investigation=None, message=f"Downloaded, could not open as case: {e}"[:300])
        except HXError as e:
            hxstore.update_job(j["id"], message=str(e)[:300], **({"fetch": 0} if j.get("fetch") else {}))
            log.warning("job %s: %s", j["id"], e)


def sync_sweeps():
    tenants = {t["id"]: t for t in hxstore.list_tenants(public=False)}
    for r in hxstore.active_sweep_runs():
        t = tenants.get(r["tenant_id"])
        if not t:
            continue
        try:
            s = hxclient.session(t)
            info = hxclient.search_info(s, r["search_id"])
            stats = info.get("stats") or {}
            ss = stats.get("search_state") or {}
            rs = stats.get("running_state") or {}
            matched = int(ss.get("MATCHED") or 0)
            done = int(ss.get("MATCHED") or 0) + int(ss.get("NOT_MATCHED") or 0) + int(ss.get("ERROR") or 0)
            total = int(stats.get("hosts") or 0) or (done + int(ss.get("PENDING") or 0))
            state = (info.get("state") or "RUNNING").upper()
            # XSOAR treats a search as finished when nothing is pending; HX keeps state RUNNING for offline hosts
            if state == "RUNNING" and total and not int(ss.get("PENDING") or 0) and not any(int(v or 0) for k, v in rs.items() if k != "COMPLETE"):
                state = "COMPLETE"
            upd = dict(state=state, matched=matched, hosts_done=done, hosts_total=total, message="")
            if matched and (matched != r.get("matched") or state in ("COMPLETE", "STOPPED")):
                res = hxclient.search_results(s, r["search_id"])
                upd["results"] = json.dumps(res, default=str)[:5_000_000]
            hxstore.update_sweep_run(r["sweep_id"], r["tenant_id"], r["part"], **upd)
        except HXError as e:
            hxstore.update_sweep_run(r["sweep_id"], r["tenant_id"], r["part"], message=str(e)[:300])
            if e.status == 404:
                hxstore.update_sweep_run(r["sweep_id"], r["tenant_id"], r["part"], state="DELETED")
    hxstore.finish_sweeps()


def tick(pool):
    global last_jobs, last_sweeps
    now = time.time()
    due = [t for t in hxstore.list_tenants(public=False, enabled_only=True)
           if now - last_tenant.get(t["id"], 0) >= 60 * int(t.get("poll_minutes") or 5)]
    for t in due:
        last_tenant[t["id"]] = now
    list(pool.map(sync_tenant, due))
    if now - last_jobs >= JOB_EVERY:
        last_jobs = now
        sync_jobs()
    if now - last_sweeps >= JOB_EVERY:
        last_sweeps = now
        sync_sweeps()


def stop(*_):
    global running
    running = False


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    store.init()
    hxstore.init()
    iris.init()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    threading.Thread(target=iris.run_forever, args=(lambda: running,), daemon=True).start()
    log.info("HX connector started")
    with ThreadPoolExecutor(max_workers=6) as pool:
        while running:
            try:
                tick(pool)
            except Exception:  # noqa: never die on one bad tick
                log.exception("tick failed")
            for _ in range(TICK):
                if not running:
                    break
                time.sleep(1)
    hxclient._logout_all()
    log.info("HX connector stopped")


if __name__ == "__main__":
    main()
