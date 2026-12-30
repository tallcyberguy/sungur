"""/api/dashboard: one read-only summary for the dashboard page (HX alerts across tenants, response work, cases).

Everything comes from Sungur's own app.db (alerts the poller already synced, jobs, sweeps, containment, rules, the
audit log, case summaries): the dashboard never calls a controller.
"""
import json
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException

from . import access, casetasks, hxstore, responselog, store

router = APIRouter(prefix="/api")
SLOTS = 8  # categorical colours; tenants past the 8th fold into "Other"
CLOSED = "closed%"


def _day(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d")


@router.get("/dashboard")
def dashboard(days: int = 30, tenant: str = ""):
    if days not in (7, 14, 30, 90):
        raise HTTPException(400, "days must be 7, 14, 30 or 90")
    now = datetime.now(timezone.utc)
    start = (now - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    prev = start - timedelta(days=days)
    iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S")
    day_list = [_day(start + timedelta(days=i)) for i in range(days)]
    tw, targs = ("AND tenant_id=?", [tenant]) if tenant else ("", [])

    with store.db() as c:
        q = lambda sql, *a: c.execute(sql, a).fetchall()
        # tenants: colour slot follows the tenant (creation order), never its rank in this view
        all_t = [dict(r) for r in q("SELECT id, name, enabled, version, host_total, last_sync, last_ok, last_error, "
                                    "poll_minutes, created FROM hx_tenants ORDER BY created, name")]
        for i, t in enumerate(all_t):
            t["slot"] = i + 1 if i < SLOTS else 0
        shown = [t for t in all_t if not tenant or t["id"] == tenant]

        period = f"reported_at >= '{iso(start)}'"
        # alerts per day per tenant
        per = {t["id"]: [0] * days for t in shown}
        for tid, d, n in q(f"SELECT tenant_id, substr(reported_at,1,10), count(*) FROM hx_alerts "
                           f"WHERE {period} {tw} GROUP BY 1, 2", *targs):
            if tid in per and d in day_list:
                per[tid][day_list.index(d)] = n
        by_source = q(f"SELECT coalesce(source,'?'), count(*) FROM hx_alerts WHERE {period} {tw} "
                      f"GROUP BY 1 ORDER BY 2 DESC", *targs)
        by_status = q(f"SELECT soc_status, count(*) FROM hx_alerts WHERE 1=1 {tw} AND "
                      f"(soc_status NOT LIKE '{CLOSED}' OR {period}) GROUP BY 1", *targs)
        top_threats = q(f"SELECT title, count(*), count(DISTINCT tenant_id), count(DISTINCT agent_id), max(reported_at) "
                        f"FROM hx_alerts WHERE {period} {tw} GROUP BY 1 ORDER BY 2 DESC LIMIT 10", *targs)
        top_hosts = q(f"SELECT a.tenant_id, a.agent_id, coalesce(h.hostname, a.agent_id), count(*), max(a.reported_at), "
                      f"sum(a.soc_status NOT LIKE '{CLOSED}'), max(h.containment_state) "
                      f"FROM hx_alerts a LEFT JOIN hx_hosts h ON h.tenant_id=a.tenant_id AND h.agent_id=a.agent_id "
                      f"WHERE a.{period} {tw.replace('tenant_id', 'a.tenant_id')} AND a.agent_id IS NOT NULL "
                      f"GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 10", *targs)
        heat = [[0] * 24 for _ in range(7)]  # weekday (Mon=0) x hour, UTC
        for wd, hr, n in q(f"SELECT CAST(strftime('%w', substr(reported_at,1,19)) AS INTEGER), "
                           f"CAST(substr(reported_at,12,2) AS INTEGER), count(*) FROM hx_alerts "
                           f"WHERE {period} {tw} GROUP BY 1, 2", *targs):
            if wd is not None and hr is not None and 0 <= hr < 24:
                heat[(wd + 6) % 7][hr] = n
        cur_n = q(f"SELECT count(*) FROM hx_alerts WHERE {period} {tw}", *targs)[0][0]
        prev_n = q(f"SELECT count(*) FROM hx_alerts WHERE reported_at >= ? AND reported_at < ? {tw}",
                   iso(prev), iso(start), *targs)[0][0]
        d1 = iso(now - timedelta(days=1))
        d2 = iso(now - timedelta(days=2))
        new24 = q(f"SELECT count(*) FROM hx_alerts WHERE reported_at >= ? {tw}", d1, *targs)[0][0]
        new48 = q(f"SELECT count(*) FROM hx_alerts WHERE reported_at >= ? AND reported_at < ? {tw}", d2, d1, *targs)[0][0]
        open_n = q(f"SELECT count(*) FROM hx_alerts WHERE soc_status NOT LIKE '{CLOSED}' {tw}", *targs)[0][0]
        unassigned = q(f"SELECT count(*) FROM hx_alerts WHERE soc_status='new' AND coalesce(assignee,'')='' {tw}",
                       *targs)[0][0]
        open_by_t = dict(q("SELECT tenant_id, count(*) FROM hx_alerts WHERE soc_status NOT LIKE ? GROUP BY 1", CLOSED))
        hosts_seen = dict(q("SELECT tenant_id, count(*) FROM hx_hosts GROUP BY 1"))
        contained = q(f"SELECT count(*) FROM hx_hosts WHERE containment_state IN ('contained','containing','contain') "
                      f"{tw}", *targs)[0][0]

        t0 = start.timestamp()
        pending_contain = q(f"SELECT count(*) FROM hx_contain WHERE state='pending' {tw}", *targs)[0][0]
        contain_period = q(f"SELECT action, state, count(*) FROM hx_contain WHERE requested_at >= ? {tw} GROUP BY 1, 2",
                           t0, *targs)
        jobs = q(f"SELECT kind, state, count(*) FROM hx_jobs WHERE created >= ? {tw} GROUP BY 1, 2", t0, *targs)
        active_jobs = q(f"SELECT count(*) FROM hx_jobs WHERE (state IN ({','.join('?' * len(hxstore.JOB_ACTIVE))}) "
                        f"OR fetch=1) {tw}", *hxstore.JOB_ACTIVE, *targs)[0][0]
        sweeps_run = q("SELECT count(*) FROM hx_sweeps WHERE status='running'")[0][0]
        sweeps_period = q("SELECT count(*) FROM hx_sweeps WHERE created >= ?", t0)[0][0]
        rules_active = q(f"SELECT count(DISTINCT rule_id) FROM hx_rule_tenants WHERE state='active' {tw}", *targs)[0][0]
        rule_pushes = q(f"SELECT count(*) FROM hx_rule_tenants WHERE state='active' {tw}", *targs)[0][0]

        # analyst activity from the audit log, by kind of work, per day
        kinds = {"hx.triage": "Acquisitions", "hx.file": "Acquisitions", "hx.fetch": "Acquisitions",
                 "hx.contain": "Containment", "hx.sweep": "Searches", "hx.search": "Searches",
                 "hx.rule": "Rules", "hx.indicator": "Rules", "hx.alert": "Alert triage", "hx.case": "Acquisitions"}
        act = {}
        for ts, action in q(f"SELECT ts, action FROM audit WHERE ts >= ? {tw}", t0, *targs):
            k = next((v for p, v in kinds.items() if (action or "").startswith(p)), None)
            if not k:
                continue
            d = _day(datetime.fromtimestamp(ts, timezone.utc))
            if d in day_list:
                act.setdefault(k, [0] * days)[day_list.index(d)] += 1

        # forensic cases (not tenant-scoped)
        no = access.hidden(c)
        limits = len(responselog.overdue(c))
        overdue = sum(x["overdue"] for x in casetasks.counts(c).values())
        cases = [dict(r) for r in q("SELECT id, name, host, status, case_status, created, summary, source_format, investigation "
                                    "FROM cases ORDER BY created DESC") if r["investigation"] not in no]
    levels = {k: 0 for k in ("critical", "high", "medium", "low")}
    for k in cases:
        try:
            lv = (json.loads(k["summary"]) or {}).get("levels") or {} if k.get("summary") else {}
        except ValueError:
            lv = {}
        if k.get("case_status") != "closed":
            for name in levels:
                levels[name] += int(lv.get(name) or 0)
        k["levels"] = lv
        k.pop("summary", None)
    case_status = {}
    for k in cases:
        case_status[k.get("case_status") or "open"] = case_status.get(k.get("case_status") or "open", 0) + 1

    stale = []
    tenants_out = []
    for t in shown:
        ok = bool(t["last_ok"]) and not t["last_error"] and \
            time.time() - (t["last_ok"] or 0) < max(900, 3 * 60 * (t["poll_minutes"] or 5))
        if t["enabled"] and not ok:
            stale.append(t["name"])
        tenants_out.append({"id": t["id"], "name": t["name"], "slot": t["slot"], "enabled": bool(t["enabled"]),
                            "ok": ok, "error": t["last_error"], "last_ok": t["last_ok"], "version": t["version"],
                            "hosts": t["host_total"], "hosts_seen": hosts_seen.get(t["id"], 0),
                            "open": open_by_t.get(t["id"], 0), "period": sum(per.get(t["id"], [])),
                            "series": per.get(t["id"], [0] * days)})
    return {
        "range": {"days": days, "from": day_list[0], "to": day_list[-1], "generated": time.time()},
        "kpis": {"open_alerts": open_n, "unassigned": unassigned, "new_24h": new24, "new_prev_24h": new48,
                 "alerts_period": cur_n, "alerts_prev_period": prev_n, "contained": contained,
                 "pending_containment": pending_contain, "active_jobs": active_jobs, "running_sweeps": sweeps_run,
                 "sweeps_period": sweeps_period, "rules_active": rules_active, "rule_deployments": rule_pushes,
                 "tenants": sum(1 for t in tenants_out if t["enabled"]),
                 "tenants_ok": sum(1 for t in tenants_out if t["enabled"] and t["ok"]), "stale": stale,
                 "cases_open": sum(1 for k in cases if (k.get("case_status") or "open") != "closed"),
                 "findings_open": levels, "tasks_overdue": overdue, "limits_overdue": limits},
        "days": day_list, "tenants": tenants_out,
        "by_source": [{"name": s, "n": n} for s, n in by_source],
        "by_status": [{"name": s, "n": n} for s, n in by_status],
        "top_threats": [{"title": a, "n": b, "tenants": c_, "hosts": d, "last": e} for a, b, c_, d, e in top_threats],
        "top_hosts": [{"tenant_id": a, "agent_id": b, "hostname": c_, "n": d, "last": e, "open": f, "containment": g}
                      for a, b, c_, d, e, f, g in top_hosts],
        "heat": heat,
        "containment": [{"action": a, "state": s, "n": n} for a, s, n in contain_period],
        "jobs": [{"kind": k, "state": s, "n": n} for k, s, n in jobs],
        "activity": [{"name": k, "series": v} for k, v in sorted(act.items())],
        "cases": {"status": case_status, "recent": cases[:8]},
    }
