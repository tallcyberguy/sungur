"""Who went from which computer to which: remote sessions and logons of all hosts of an investigation, put together.

Every collection knows its own connections (table conn_events). An inbound event means remote -> this host, an outbound
one this host -> remote. A remote address or name that belongs to another host of the investigation becomes that host.
One RDP logon leaves many events, often on both computers: events with the same start, target and user that are at most
GAP apart are one jump.
"""
import ipaddress

from .marked import ip as without_port

GAP = 300            # seconds
MAX_GROUPS = 20_000  # per collection
FAILED = ("failed", "denied", "blocked")
# A session on the other computer. Network logons and file shares are no jump by themselves: every domain user makes
# them on every domain controller. Within a jump they only add evidence.
SESSION = ("RDP", "SSH", "WinRM", "WMI", "PsExec", "DCOM", "VNC", "Remote interactive")
NETWORK = ("SMB", "RPC", "Network logon")
USER = r"lower(coalesce(nullif(split_part(regexp_extract(account, '[^\\]*$'), '@', 1), '-'), ''))"
MACHINE = ("system", "network service", "local service", "anonymous logon")

SQL = f"""
WITH e AS (
  SELECT "Event Time" AS ts, direction AS d, service AS s, coalesce(result, '') AS r, remote_ip AS ip, remote_host AS name,
         {USER} AS u, account, evidence_node, evidence_row, source, row_id
  FROM conn_events
  WHERE direction IN ('in', 'out') AND "Event Time" IS NOT NULL AND coalesce(result, '') <> 'logoff' AND service IN ({{services}})
    AND (NOT noise OR (scope = 'link-local' AND starts_with(source, 'masstin'))) AND ({{more}})),
g AS (SELECT *, coalesce(epoch(ts) - epoch(lag(ts) OVER w) > {GAP}, TRUE)::INTEGER AS first FROM e
      WINDOW w AS (PARTITION BY d, s, r, ip, name, u ORDER BY ts, row_id)),
n AS (SELECT *, sum(first) OVER (PARTITION BY d, s, r, ip, name, u ORDER BY ts, row_id ROWS UNBOUNDED PRECEDING) AS k FROM g)
SELECT d, s, r, ip, name, u, epoch(min(ts)), epoch(max(ts)), count(*), list(DISTINCT account) FILTER (WHERE account IS NOT NULL),
       arg_min(evidence_node, row_id), arg_min(evidence_row, row_id), string_agg(DISTINCT source, ', ' ORDER BY source)
FROM n GROUP BY d, s, r, ip, name, u, k ORDER BY 7 LIMIT {MAX_GROUPS + 1}"""


def machine(user):
    return user.endswith("$") or user in MACHINE or user.startswith(("dwm-", "umfd-"))


def address(value):
    """The address in its usual form, or "" when it says nothing about a computer."""
    try:
        ip = ipaddress.ip_address(without_port(value).split("%")[0])
    except ValueError:
        return ""
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return "" if ip.is_loopback or ip.is_unspecified or ip.is_multicast else str(ip)


def short(name):
    """SRV-01.corp.local and \\\\srv-01 are srv-01."""
    return str(name or "").strip().strip("\\").split(".")[0].lower()


def own_addresses(cur):
    """Addresses of the computer itself: its interfaces, what the collector saw, and the local side of its connections."""
    from . import main
    found = [(main.info(cur).get("host") or {}).get("ip_address")]
    if main.has_table(cur, "host_network"):
        for (item,) in cur.execute("SELECT item FROM host_network WHERE kind = 'Interface'").fetchall():
            found += str(item).split(", ")
    found += [r[0] for r in cur.execute("SELECT DISTINCT local_ip FROM conn_events WHERE local_ip IS NOT NULL").fetchall()]
    return {a for a in map(address, found) if a and not ipaddress.ip_address(a).is_link_local}


def groups(source, start="", end="", failed=False):
    """What one collection knows: (rows of SQL, own addresses, cut off?)."""
    services = SESSION + NETWORK
    more, params = [], list(services)
    if not failed:
        more.append("coalesce(result, '') NOT IN (" + ",".join("?" * len(FAILED)) + ")")
        params += FAILED
    if start:
        more.append('"Event Time" >= CAST(? AS TIMESTAMP)')
        params.append(start)
    if end:
        more.append('"Event Time" < CAST(? AS TIMESTAMP)')
        params.append(end)
    rows = source.cur.execute(SQL.format(services=",".join("?" * len(services)), more=" AND ".join(more) or "TRUE"), params).fetchall()
    return rows[:MAX_GROUPS], own_addresses(source.cur), len(rows) > MAX_GROUPS


def build(found):
    """found: [(collection, its groups(), its host's names)]. Returns (jumps by time, places).
    A jump goes from one place to another; places: {key: {label, inside, names}}; inside = a host of the investigation."""
    places, by_ip, by_name, seen_as = {}, {}, {}, {}
    for s, (rows, own, _), names in found:
        places[s.host_id] = {"label": s.host, "inside": True, "names": sorted(names)}
        for a in own:
            by_ip.setdefault(a, set()).add(s.host_id)
        for n in {short(x) for x in names} - {""}:
            by_name.setdefault(n, set()).add(s.host_id)
        for r in rows:
            if address(r[3]) and short(r[4]) and not address(r[4]):
                seen_as.setdefault(short(r[4]), set()).add(address(r[3]))

    def place(ip, name):
        ip, name = address(ip) or address(name), "" if address(name) else short(name)
        for table, k in ((by_ip, ip), (by_name, name)):
            if k and len(table.get(k, ())) == 1:  # an address two hosts had, at different times, decides nothing
                return next(iter(table[k]))
        if not ip and len(seen_as.get(name, ())) == 1:
            ip = next(iter(seen_as[name]))
            return place(ip, "")
        if not (ip or name):
            return None
        p = places.setdefault(f"~{ip or name}", {"label": ip or name, "inside": False, "names": []})
        if ip and name and name not in p["names"]:
            p["names"].append(name)
        return f"~{ip or name}"

    events = []
    for s, (rows, _, _), _ in found:
        for d, svc, result, ip, name, user, first, last, n, accounts, node, row, src in rows:
            other = place(ip, name)
            if other is None or other == s.host_id:
                continue
            a, b = (other, s.host_id) if d == "in" else (s.host_id, other)
            events.append({"from": a, "to": b, "user": user, "first": first, "last": last, "accounts": accounts or [], "service": svc,
                           "result": "failed" if result in FAILED else "success" if result == "success" else "connection",
                           "seen": {"case": s.id, "host": s.host, "host_id": s.host_id, "service": svc, "result": result, "count": n,
                                    "first": first, "node": node, "row_id": row, "source": src}})
    events.sort(key=lambda e: e["first"])
    jumps, latest = [], {}

    def add(j, e):
        j["first"], j["last"] = min(j["first"], e["first"]), max(j["last"], e["last"])
        for k in ("services", "results", "accounts"):
            j[k] |= e[k]
        j["seen"] += e["seen"]
    for e in events:
        e = {"from": e["from"], "to": e["to"], "user": e["user"], "first": e["first"], "last": e["last"], "accounts": set(e["accounts"]),
             "services": {e["service"]}, "results": {e["result"]}, "seen": [e["seen"]]}
        key = (e["from"], e["to"], e["user"])
        if key in latest and e["first"] <= latest[key]["last"] + GAP:
            add(latest[key], e)
        else:
            latest[key] = e
            jumps.append(e)
    # Some events do not name the user. They belong to a jump on the same way at the same time, if there is just one.
    named = {}
    for j in jumps:
        if j["user"]:
            named.setdefault((j["from"], j["to"]), []).append(j)
    out = []
    for j in jumps:
        near = [] if j["user"] else [x for x in named.get((j["from"], j["to"]), [])
                                     if x["first"] <= j["last"] + GAP and j["first"] <= x["last"] + GAP]
        if len(near) == 1:
            add(near[0], j)
        else:
            out.append(j)
    out.sort(key=lambda j: (j["first"], j["from"], j["to"], j["user"]))
    for j in out:
        j["session"] = any(s in SESSION for s in j["services"])
        j["result"] = next(r for r in ("success", "connection", "failed") if r in j["results"])
        j["services"] = sorted(s for s in j["services"] if s in SESSION or not j["session"])
        j["accounts"] = sorted(j["accounts"])
        j["count"] = _count(j["seen"])
        del j["results"]
    return out, places


def _count(seen):
    """Events of a jump. Collections of one host hold the same events: the fullest one counts."""
    per = {}
    for s in seen:
        c = per.setdefault(s["host_id"], {})
        c[s["case"]] = c.get(s["case"], 0) + s["count"]
    return sum(max(c.values()) for c in per.values())


def users(jumps):
    """[{user, jumps, hosts, first, last}], those who reached the most computers first."""
    out = {}
    for j in jumps:
        u = out.setdefault(j["user"], {"user": j["user"], "jumps": 0, "to": set(), "first": j["first"], "last": j["last"]})
        u["jumps"] += 1
        u["to"].add(j["to"])
        u["last"] = max(u["last"], j["last"])
    return sorted(({**{k: v for k, v in u.items() if k != "to"}, "hosts": len(u["to"])} for u in out.values()),
                  key=lambda u: (-u["hosts"], -u["jumps"], u["user"]))


def number(jumps):
    """n counts the jumps shown. via: the last jump of this user before, that ended where this one starts."""
    landed = {}
    for n, j in enumerate(jumps, 1):
        j["n"], j["via"] = n, landed.get((j["user"], j["from"])) if j["user"] else None
        landed[(j["user"], j["to"])] = n
    return jumps


def names_of(case):
    return ({case["host"] or ""} | set((case["facts"] or {}).get("names") or [])) - {""}

