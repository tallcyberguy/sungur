"""Stage: connections to and from the host.

Tables
  c_masstin      masstin timeline (logons and remote access, 37 event IDs, AGPL-3.0 tool run as-is)
  conn_events    one row per connection-relevant event from all sources, linked to evidence rows
  conn_endpoints one row per remote address / host
  host_network   the host's own network context (interfaces, networks, shares, saved clients, firewall changes)
Trellix HX packages (.mans) add the agent's DNS, IPv4 and URL events and its open-ports snapshot.
Field codes for firewall events follow EvtxHussar's parameter maps (MIT, yarox24/EvtxHussar).
"""
import json
import subprocess
import time
from pathlib import Path

from . import qi, ql
from .detect import tables, tool_version, to_win

MASSTIN = Path("/opt/masstin/masstin")
EVTX_NODE = "windows_evtx_record"
OWN_NODES = ("c_masstin", "conn_events", "conn_endpoints", "host_network")

# port -> service (lateral movement ports as in masstin, plus common ones)
PORTS = {3389: "RDP", 445: "SMB", 139: "SMB", 5985: "WinRM", 5986: "WinRM", 135: "RPC", 22: "SSH", 53: "DNS",
         80: "HTTP", 443: "HTTPS", 88: "Kerberos", 389: "LDAP", 636: "LDAPS", 3268: "LDAP-GC", 1433: "MSSQL",
         3306: "MySQL", 5900: "VNC", 21: "FTP", 25: "SMTP", 587: "SMTP", 8080: "HTTP-alt", 8443: "HTTPS-alt",
         137: "NetBIOS", 138: "NetBIOS", 5353: "mDNS", 5355: "LLMNR", 3702: "WS-Discovery", 1900: "SSDP",
         67: "DHCP", 68: "DHCP", 123: "NTP", 161: "SNMP", 514: "Syslog"}
NOISE_SERVICES = ("NetBIOS", "mDNS", "LLMNR", "WS-Discovery", "SSDP", "DHCP", "NTP")
FW_DIR = {"1": "In", "2": "Out"}
FW_ACTION = {"1": "IPsec bypass", "2": "Allow", "3": "Block"}
FW_PROTO = {"1": "ICMP", "6": "TCP", "17": "UDP", "58": "ICMPv6", "256": "Any"}
FW_EVENTS = {"2004": "rule added", "2097": "rule added", "2005": "rule modified", "2099": "rule modified",
             "2006": "rule deleted", "2052": "rule deleted", "2033": "all rules deleted", "2003": "setting changed",
             "2002": "setting changed", "2010": "profile changed", "2011": "notification blocked app"}

COLS = ["ts", "direction", "service", "result", "local_ip", "local_port", "remote_ip", "remote_port",
        "remote_host", "account", "process", "source", "detail", "node", "row_id"]


def ev(field):
    return f"json_extract_string(e.event_data, '$.{field}')"


def service_sql(port_expr, proto_expr="NULL"):
    cases = " ".join(f"WHEN {p} THEN '{s}'" for p, s in PORTS.items())
    return (f"CASE try_cast({port_expr} AS INTEGER) {cases} ELSE "
            f"coalesce(lower({proto_expr}) || '/', 'port/') || coalesce({port_expr}, '?') END")


def scope_sql(ip):
    """Classify an address. IPv4-mapped IPv6 (::ffff:a.b.c.d) is judged as IPv4; long-form ::1 is loopback."""
    ip = f"regexp_replace(lower({ip}), '^(::ffff:|0:0:0:0:0:ffff:)', '')"
    return f"""CASE
      WHEN {ip} IS NULL OR {ip} IN ('', '-') THEN NULL
      WHEN {ip} IN ('local', 'localhost', '::1', '0:0:0:0:0:0:0:1') OR starts_with({ip}, '127.') THEN 'loopback'
      WHEN starts_with({ip}, '169.254.') OR starts_with({ip}, 'fe80') THEN 'link-local'
      WHEN regexp_matches({ip}, '^(22[4-9]|23\\d)\\.') OR {ip} = '255.255.255.255' OR regexp_matches({ip}, '^[\\d.]+\\.255$')
           OR starts_with({ip}, 'ff0') THEN 'multicast/broadcast'
      WHEN regexp_matches({ip}, '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2\\d|3[01])\\.|100\\.(6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.)')
           OR regexp_matches({ip}, '^f[cd][0-9a-f]{{2}}:') THEN 'private'
      WHEN {ip} IN ('0.0.0.0', '::', '0:0:0:0:0:0:0:0') THEN 'unspecified'
      WHEN regexp_matches({ip}, '^\\d{{1,3}}(\\.\\d{{1,3}}){{3}}$') OR position(':' IN {ip}) > 0 THEN 'public'
      ELSE 'name' END"""


# ---------------- masstin ----------------

def masstin(ctx, host):
    if not MASSTIN.exists():
        return None, "masstin not in image"
    if not any(p.is_dir() for p in ctx.fs.glob("*/Windows/System32/winevt/Logs")):
        return None, "no event logs for masstin"
    t0 = time.time()
    out = ctx.parsed / "masstin.csv"
    cmd = [str(MASSTIN), "-a", "parse", "-d", str(ctx.fs), "-o", str(out), "--overwrite"]
    with open(ctx.logs / "masstin.log", "w") as lf:
        p = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT, cwd=ctx.logs)
    version = tool_version("masstin")
    if p.returncode != 0 or not out.exists():
        ctx.add_run("masstin", version, " ".join(cmd), t0, "failed", message=f"exit {p.returncode}, see masstin.log")
        return None, "masstin failed"
    con = ctx.con
    con.execute("DROP TABLE IF EXISTS c_masstin")
    con.execute(f"""CREATE TABLE c_masstin AS
        SELECT row_number() OVER () AS row_id,
               try_cast(replace(replace(time_created, 'T', ' '), 'Z', '') AS TIMESTAMP) AS "Event Time",
               * EXCLUDE (time_created, hunt, hunt_score, hunt_why, verdict, notes)
        FROM read_csv({ql(str(out))}, header=true, all_varchar=true)""")
    # link to the event-log row: same file, event ID and time (masstin has no record number)
    con.execute("ALTER TABLE c_masstin ADD COLUMN evtx_row BIGINT")
    evtx = tables(ctx).get(EVTX_NODE)
    if evtx:
        prefix = str(ctx.fs) + "/"
        con.execute(f"""
            UPDATE c_masstin m SET evtx_row = x.rid FROM (
              SELECT c.row_id cid, min(e.row_id) rid
              FROM c_masstin c JOIN {qi(evtx)} e
                ON e.event_identifier = c.event_id
               AND date_trunc('millisecond', e."Creation Time") = date_trunc('millisecond', c."Event Time")
               AND e.source = upper(substr(replace(c.log_filename, {ql(prefix)}, ''), 1, 1)) || ':\\'
                              || replace(substr(replace(c.log_filename, {ql(prefix)}, ''), 3), '/', '\\')
              GROUP BY 1) x
            WHERE m.row_id = x.cid""")
    n, linked = con.execute("SELECT count(*), count(evtx_row) FROM c_masstin").fetchone()
    ctx.add_run("masstin", version, " ".join(cmd), t0, "ok", rows=n, message=f"{linked} linked to event records")
    try:
        meta = json.loads(out.with_suffix(".masstin").read_text())
        ctx._masstin_hosts = meta.get("hosts", [])
    except (OSError, ValueError):
        ctx._masstin_hosts = []
    return "c_masstin", f"masstin {n:,}"


def masstin_events(host):
    """masstin rows -> conn_events rows. UAL rows are skipped: the Plaso UAL table keeps the access counts."""
    svc = """CASE
      WHEN event_id IN ('1149','21','22','24','25','131','140','4778','4779','1024','1102') OR logon_type = '10' THEN 'RDP'
      WHEN event_id IN ('5140','5145','551','1009','31001','SMB') OR starts_with(event_id, '308') THEN 'SMB'
      WHEN event_id = '6' THEN 'WinRM'
      WHEN event_id = '5858' THEN 'WMI'
      WHEN starts_with(event_id, 'SSH') OR event_id IN ('3','4') AND log_filename ILIKE '%OpenSSH%' THEN 'SSH'
      WHEN event_id IN ('4768','4769','4770','4771') THEN 'Kerberos'
      WHEN event_id = '4776' THEN 'NTLM'
      WHEN logon_type = '3' THEN 'Network logon'
      WHEN logon_type IN ('2','11') THEN 'Interactive logon'
      ELSE 'Logon type ' || coalesce(logon_type, '?') END"""
    src = "coalesce(nullif(nullif(src_ip, '-'), ''), nullif(nullif(src_computer, '-'), ''))"
    h = ql(host.lower())
    return f"""
    SELECT "Event Time" AS ts,
           CASE WHEN lower(dst_computer) = {h} AND lower(coalesce({src}, '')) NOT IN ({h}, 'local', '') THEN 'in'
                WHEN lower(coalesce({src}, '')) IN ({h}, 'local') AND lower(dst_computer) <> {h} THEN 'out'
                ELSE 'local' END AS direction,
           {svc} AS service,
           CASE event_type WHEN 'SUCCESSFUL_LOGON' THEN 'success' WHEN 'FAILED_LOGON' THEN 'failed'
                           WHEN 'LOGOFF' THEN 'logoff' ELSE 'connect' END AS result,
           NULL AS local_ip, NULL AS local_port,
           CASE WHEN lower(dst_computer) = {h} THEN nullif(nullif(src_ip, '-'), '') END AS remote_ip, NULL AS remote_port,
           CASE WHEN lower(dst_computer) = {h} THEN nullif(nullif(src_computer, '-'), '') ELSE dst_computer END AS remote_host,
           nullif(concat_ws('\\', nullif(target_domain_name, ''), nullif(target_user_name, '')), '') AS account,
           NULL AS process, 'masstin:' || event_id AS source,
           concat_ws(' · ', 'logon type ' || nullif(logon_type, ''), nullif(detail, '')) AS detail,
           CASE WHEN evtx_row IS NOT NULL THEN '{EVTX_NODE}' ELSE 'c_masstin' END AS node,
           coalesce(evtx_row, row_id) AS row_id
    FROM c_masstin WHERE NOT log_filename ILIKE '%.mdb'"""


# ---------------- event-log SQL sources ----------------

def evtx_events(evtx):
    t = qi(evtx)
    sysmon_in = f"{ev('Initiated')} = 'false'"
    return [
        # Sysmon 3: process-level network connections
        f"""SELECT e."Creation Time", CASE WHEN {sysmon_in} THEN 'in' ELSE 'out' END,
              {service_sql(f"CASE WHEN {sysmon_in} THEN {ev('DestinationPort')} ELSE {ev('DestinationPort')} END", ev('Protocol'))},
              'connect',
              CASE WHEN {sysmon_in} THEN {ev('DestinationIp')} ELSE {ev('SourceIp')} END,
              CASE WHEN {sysmon_in} THEN {ev('DestinationPort')} ELSE {ev('SourcePort')} END,
              CASE WHEN {sysmon_in} THEN {ev('SourceIp')} ELSE {ev('DestinationIp')} END,
              CASE WHEN {sysmon_in} THEN {ev('SourcePort')} ELSE {ev('DestinationPort')} END,
              nullif(CASE WHEN {sysmon_in} THEN {ev('SourceHostname')} ELSE {ev('DestinationHostname')} END, '-'),
              {ev('User')}, {ev('Image')}, 'sysmon:3', {ev('Protocol')}, '{EVTX_NODE}', e.row_id
           FROM {t} e WHERE e.channel = 'Microsoft-Windows-Sysmon/Operational' AND e.event_identifier = '3'""",
        # Security 5156 / 5157: Windows Filtering Platform (source = local side, destination = remote side)
        f"""SELECT e."Creation Time", CASE {ev('Direction')} WHEN '%%14592' THEN 'in' WHEN '%%14593' THEN 'out' END,
              {service_sql(f"CASE {ev('Direction')} WHEN '%%14592' THEN {ev('SourcePort')} ELSE {ev('DestPort')} END",
                           f"CASE {ev('Protocol')} WHEN '6' THEN 'tcp' WHEN '17' THEN 'udp' ELSE 'proto' || {ev('Protocol')} END")},
              CASE e.event_identifier WHEN '5156' THEN 'allowed' ELSE 'blocked' END,
              {ev('SourceAddress')}, {ev('SourcePort')}, {ev('DestAddress')}, {ev('DestPort')}, NULL, NULL,
              regexp_replace({ev('Application')}, '^\\\\device\\\\harddiskvolume\\d+', 'C:', 'i'),
              'wfp:' || e.event_identifier, 'protocol ' || {ev('Protocol')}, '{EVTX_NODE}', e.row_id
           FROM {t} e WHERE e.channel = 'Security' AND e.event_identifier IN ('5156', '5157')""",
        # Sysmon 22: DNS queries
        f"""SELECT e."Creation Time", 'out', 'DNS', 'query', NULL, NULL, NULL, NULL, {ev('QueryName')}, {ev('User')},
              {ev('Image')}, 'sysmon:22', left({ev('QueryResults')}, 300), '{EVTX_NODE}', e.row_id
           FROM {t} e WHERE e.channel = 'Microsoft-Windows-Sysmon/Operational' AND e.event_identifier = '22'""",
        # BITS job started (URL)
        f"""SELECT e."Creation Time", 'out', 'BITS', 'connect', NULL, NULL,
              CASE WHEN regexp_matches(regexp_extract({ev('url')}, '^[a-z]+://([^/:]+)', 1), '^\\d{{1,3}}(\\.\\d{{1,3}}){{3}}$')
                   THEN regexp_extract({ev('url')}, '^[a-z]+://([^/:]+)', 1) END, NULL,
              regexp_extract({ev('url')}, '^[a-z]+://([^/:]+)', 1), NULL, NULL, 'bits:59',
              left({ev('url')}, 300) || ' → ' || coalesce({ev('name')}, ''), '{EVTX_NODE}', e.row_id
           FROM {t} e WHERE e.channel = 'Microsoft-Windows-Bits-Client/Operational' AND e.event_identifier = '59'""",
        # WMI client failures with the client machine
        f"""SELECT e."Creation Time", 'in', 'WMI', 'failed', NULL, NULL, NULL, NULL, {ev('ClientMachine')}, {ev('User')},
              NULL, 'wmi:5858', concat_ws(' · ', {ev('Operation')}, {ev('ResultCode')}), '{EVTX_NODE}', e.row_id
           FROM {t} e WHERE e.channel = 'Microsoft-Windows-WMI-Activity/Operational' AND e.event_identifier = '5858'
             AND {ev('ClientMachine')} IS NOT NULL""",
    ]


def ual_events(tabs):
    t = tabs.get("windows_user_access_logging_clients")
    if not t:
        return []
    return [f"""SELECT coalesce("Last Access Time", "First Access Time"), 'in',
              CASE WHEN role_name ILIKE '%file server%' THEN 'SMB' ELSE coalesce(role_name, 'UAL') END, 'success',
              NULL, NULL, source_ip_address, NULL, NULL, authenticated_username, NULL, 'ual',
              coalesce(role_name, '') || ': ' || coalesce(total_accesses, '?') || ' accesses, first '
                || coalesce(CAST("First Access Time" AS VARCHAR), '?'),
              'windows_user_access_logging_clients', row_id
           FROM {qi(t)}"""]


# ---------------- registry (regipy) + host context ----------------

def regipy_context(ctx, rows):
    try:
        from regipy.plugins.utils import run_relevant_plugins
        from regipy.registry import RegistryHive
    except ImportError:
        return "regipy not installed"
    want = ["network_data", "networklist", "shares", "host_domain_name", "tsclient", "network_drives", "putty",
            "winscp_saved_sessions"]
    hives = []
    for drive in sorted(p for p in ctx.fs.iterdir() if p.is_dir()):
        cfg = drive / "Windows" / "System32" / "config"
        hives += [cfg / "SYSTEM", cfg / "SOFTWARE"]
        hives += sorted((drive / "Users").glob("*/NTUSER.DAT")) if (drive / "Users").exists() else []
    n = 0
    for hive in hives:
        if not hive.exists():
            continue
        src = to_win(str(hive), ctx.fs)
        try:
            res = run_relevant_plugins(RegistryHive(str(hive)), as_json=True, plugins=want)
        except Exception as e:  # dirty or damaged hive
            ctx.log(f"regipy {src}: {e}", progress=False)
            continue
        user = hive.parent.name if hive.name == "NTUSER.DAT" else ""
        for plugin, data in res.items():
            if plugin == "network_data":
                for key, block in (data or {}).items():
                    for itf in (block or {}).get("interfaces", []):
                        ips = itf.get("ip_address") or itf.get("dhcp_ip_address")
                        if not ips and not itf.get("dhcp_server"):
                            continue
                        ips = ips if isinstance(ips, list) else [ips]
                        detail = {k: v for k, v in itf.items() if v not in (None, "", [], False)}
                        rows.append(("Interface", ", ".join(str(i) for i in ips if i), json.dumps(detail, default=str),
                                     itf.get("last_modified"), f"regipy:{plugin}", src))
                        n += 1
                continue
            items = data if isinstance(data, list) else ([data] if data else [])
            for it in items:
                if plugin == "host_domain_name":
                    name, kind = f"{it.get('hostname')} / {it.get('domain') or '(no domain)'}", "Host name"
                elif plugin == "networklist":
                    if it.get("type") != "profile":
                        continue
                    name, kind = f"{it.get('profile_name')} ({it.get('category')}, {it.get('name_type')})", "Network joined"
                elif plugin == "shares":
                    name, kind = str(it.get("share_name") or it.get("name") or it), "Share served"
                elif plugin == "tsclient":
                    name, kind = str(it.get("server") or it.get("value_name") or it), "Saved RDP destination"
                elif plugin == "network_drives":
                    name, kind = str(it.get("remote_path") or it.get("drive_letter") or it), "Mapped network drive"
                elif plugin == "putty":
                    name, kind = str(it.get("host") or it.get("session") or it), "PuTTY host"
                elif plugin == "winscp_saved_sessions":
                    name, kind = str(it.get("hostname") or it.get("session") or it), "WinSCP session"
                else:
                    continue
                ts = it.get("last_write") or it.get("timestamp") or it.get("last_modified") if isinstance(it, dict) else None
                rows.append((kind, name + (f" [{user}]" if user else ""), json.dumps(it, default=str)[:4000], ts,
                             f"regipy:{plugin}", src))
                n += 1
    return f"regipy {n} items"


def build_host_network(ctx, evtx):
    con = ctx.con
    rows = []
    msg = regipy_context(ctx, rows)
    for h in getattr(ctx, "_masstin_hosts", []):
        rows.append(("Address seen by masstin", f"{h.get('host')} = {h.get('address')}", h.get("source", ""), None,
                     "masstin", ""))
    con.execute("DROP TABLE IF EXISTS host_network")
    con.execute("CREATE TABLE host_network(row_id BIGINT, kind VARCHAR, item VARCHAR, detail VARCHAR, "
                "ts TIMESTAMP, source VARCHAR, evidence VARCHAR, node VARCHAR, evidence_row BIGINT)")
    rows = list(dict.fromkeys(rows))  # SYSTEM plugins report CurrentControlSet and ControlSet001 alike
    for i, (kind, item, detail, ts, source, evid) in enumerate(rows, 1):
        con.execute("INSERT INTO host_network VALUES (?, ?, ?, ?, try_cast(left(?, 26) AS TIMESTAMP), ?, ?, NULL, NULL)",
                    [i, kind, item, detail, str(ts).replace("T", " ") if ts else None, source, evid])
    if evtx:
        fw = "CASE e.event_identifier " + " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in FW_EVENTS.items()) + " END"
        d = "CASE " + ev("Direction") + " " + " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in FW_DIR.items()) + " END"
        a = "CASE " + ev("Action") + " " + " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in FW_ACTION.items()) + " END"
        p = "CASE " + ev("Protocol") + " " + " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in FW_PROTO.items()) + " END"
        con.execute(f"""INSERT INTO host_network
            SELECT (SELECT coalesce(max(row_id), 0) FROM host_network) + row_number() OVER (ORDER BY e."Creation Time"),
                   'Firewall ' || {fw},
                   coalesce({ev('RuleName')}, {ev('SettingValueString')}, {ev('InterfaceName')}, '?')
                     || coalesce(' [' || concat_ws(' ', {d}, {a}, {p}, 'local ' || nullif({ev('LocalPorts')}, '*'),
                                         'remote ' || nullif({ev('RemotePorts')}, '*'),
                                         'from ' || nullif({ev('RemoteAddresses')}, '*')) || ']', ''),
                   concat_ws(' · ', {ev('ApplicationPath')}, 'by ' || {ev('ModifyingApplication')}),
                   e."Creation Time", 'evtx:' || e.event_identifier, e.source, '{EVTX_NODE}', e.row_id
            FROM {qi(evtx)} e
            WHERE e.channel = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
              AND e.event_identifier IN ({','.join(ql(k) for k in FW_EVENTS)})""")
        con.execute(f"""INSERT INTO host_network
            SELECT (SELECT coalesce(max(row_id), 0) FROM host_network) + row_number() OVER (ORDER BY e."Creation Time"),
                   CASE e.event_identifier WHEN '10000' THEN 'Network connected' ELSE 'Network disconnected' END,
                   {ev('Name')}, {ev('Description')}, e."Creation Time", 'evtx:' || e.event_identifier, e.source,
                   '{EVTX_NODE}', e.row_id
            FROM {qi(evtx)} e WHERE e.channel = 'Microsoft-Windows-NetworkProfile/Operational'
              AND e.event_identifier IN ('10000', '10001') AND {ev('Name')} <> 'Identifying...'""")
    return msg


# ---------------- Trellix HX (.mans) ----------------

def hx_events(tabs):
    """The HX agent's event buffer: ipv4NetworkEvent has no direction field, so a connection from a
    well-known local port to a high remote port counts as inbound, everything else as outbound. Linux clients
    connect from 32768 up, so a local port that the port list shows as listening is inbound from any remote port.
    Local ports from 49152 up are left out of that: the list is from the collection, and the port may have been a
    client port when the event was written."""
    out = []
    ports = tabs.get("hx_ports_portitem")
    listening = "upper(state) IN ('LISTEN', 'LISTENING')"  # HX writes LISTENING
    listen = f"(SELECT localPort FROM {qi(ports)} WHERE {listening} AND localPort IS NOT NULL)" if ports else "(NULL)"

    def direction(lp, rp):
        return (f"CASE WHEN try_cast({lp} AS INTEGER) BETWEEN 1 AND 49151 "
                f"AND (try_cast({rp} AS INTEGER) >= 49152 OR {lp} IN {listen}) THEN 'in' ELSE 'out' END")
    t = tabs.get("hx_sai_ipv4networkevent")
    if t:
        d = direction("localPort", "remotePort")
        out.append(f"""SELECT CAST(timestamp AS VARCHAR), {d},
                  CASE {d} WHEN 'in' THEN {service_sql('localPort', 'protocol')} ELSE {service_sql('remotePort', 'protocol')} END,
                  NULL, localIP, localPort, remoteIP, remotePort, NULL, username, coalesce(processPath, process),
                  'hx:ipv4', protocol, 'hx_sai_ipv4networkevent', CAST(row_id AS VARCHAR) FROM {qi(t)}""")
    t = tabs.get("hx_sai_dnslookupevent")
    if t:
        out.append(f"""SELECT CAST(timestamp AS VARCHAR), 'out', 'DNS', NULL, NULL, NULL, NULL, NULL, hostname,
                  username, coalesce(processPath, process), 'hx:dns', 'lookup', 'hx_sai_dnslookupevent',
                  CAST(row_id AS VARCHAR) FROM {qi(t)}""")
    t = tabs.get("hx_sai_urlmonitorevent")
    if t:
        out.append(f"""SELECT CAST(timestamp AS VARCHAR), 'out', {service_sql('remotePort')}, NULL, NULL, localPort,
                  remoteIpAddress, remotePort, hostname, username, coalesce(processPath, process), 'hx:url',
                  concat_ws(' ', urlMethod, requestUrl), 'hx_sai_urlmonitorevent', CAST(row_id AS VARCHAR) FROM {qi(t)}""")
    t = ports
    if t:
        d = direction("localPort", "remotePort")
        out.append(f"""SELECT NULL, CASE WHEN {listening} THEN 'listen' ELSE {d} END,
                  CASE WHEN {listening} OR {d} = 'in' THEN {service_sql('localPort', 'protocol')}
                       ELSE {service_sql('remotePort', 'protocol')} END,
                  lower(state), localIP, localPort, CASE WHEN regexp_full_match(remoteIP, '[0:.]+') THEN NULL ELSE remoteIP END,
                  nullif(remotePort, '0'),
                  NULL, NULL, coalesce(path, process), 'hx:ports', concat_ws(' ', protocol, state, 'pid ' || pid),
                  'hx_ports_portitem', CAST(row_id AS VARCHAR) FROM {qi(t)}""")
    return out


# ---------------- Linux ----------------

def linux_events(tabs):
    """Velociraptor Linux.Network.NetstatEnriched snapshot: a connection whose local port is also a listening
    port counts as inbound."""
    out = []
    t = tabs.get("velo_linux_network_netstatenriched")
    if t:
        listen = f"(SELECT DISTINCT Lport FROM {qi(t)} WHERE upper(Status) = 'LISTEN')"
        d = f"CASE WHEN upper(Status) = 'LISTEN' THEN 'listen' WHEN Lport IN {listen} THEN 'in' ELSE 'out' END"
        out.append(f"""SELECT NULL, {d},
                  CASE WHEN {d} IN ('listen', 'in') THEN {service_sql('Lport')} ELSE {service_sql('Rport')} END,
                  lower(Status), Laddr, CAST(Lport AS VARCHAR),
                  CASE WHEN upper(Status) = 'LISTEN' THEN NULL ELSE Raddr END,
                  CASE WHEN upper(Status) = 'LISTEN' THEN NULL ELSE CAST(Rport AS VARCHAR) END,
                  NULL, NULL, coalesce(ProcInfo.Name, CallChain), 'velociraptor:netstat',
                  concat_ws(' ', Status, 'pid ' || Pid, left(ProcInfo.CommandLine, 200)),
                  'velo_linux_network_netstatenriched', CAST(row_id AS VARCHAR) FROM {qi(t)}""")
    # sshd logons and failures from syslog / auth.log. The journal holds the same lines and often reaches further
    # back, so it only adds what is older than the first sshd line there (everything when there is no syslog).
    # Plaso's ssh plugin misses ISO-timestamped auth.log (Ubuntu 22.04+), so the generic lines are read here.
    ok = r"^Accepted (\S+) for (\S+) from (\S+) port (\d+)"
    bad = (r"^(?:Failed (?:\S+) for (?:invalid user )?(\S+)|Invalid user (\S*)) from (\S+) port (\d+)")
    where = "reporter LIKE 'sshd%' AND (source IS NULL OR NOT starts_with(source, '/var/lib/'))"
    syslog, src = tabs.get("syslog_line"), None
    for node, label in (("syslog_line", "auth.log"), ("systemd_journal", "journal")):
        t = tabs.get(node)
        if not t:
            continue
        src = t
        cond = where
        if syslog and node == "systemd_journal":
            cond += (f""" AND "Content Modification Time" < coalesce((SELECT min("Content Modification Time") FROM {qi(syslog)}
                     WHERE {where}), TIMESTAMP '9999-01-01')""")
        out.append(f"""SELECT CAST("Content Modification Time" AS VARCHAR), 'in', 'SSH', 'success', NULL, NULL,
                  regexp_extract(body, {ql(ok)}, 3), regexp_extract(body, {ql(ok)}, 4), NULL,
                  regexp_extract(body, {ql(ok)}, 2), 'sshd', {ql(label)}, regexp_extract(body, {ql(ok)}, 1),
                  {ql(node)}, CAST(row_id AS VARCHAR) FROM {qi(t)} WHERE {cond} AND regexp_matches(body, {ql(ok)})""")
        out.append(f"""SELECT CAST("Content Modification Time" AS VARCHAR), 'in', 'SSH', 'failed', NULL, NULL,
                  regexp_extract(body, {ql(bad)}, 3), regexp_extract(body, {ql(bad)}, 4), NULL,
                  coalesce(nullif(regexp_extract(body, {ql(bad)}, 1), ''), regexp_extract(body, {ql(bad)}, 2)),
                  'sshd', {ql(label)}, left(body, 200), {ql(node)}, CAST(row_id AS VARCHAR) FROM {qi(t)}
                  WHERE {cond} AND regexp_matches(body, {ql(bad)})""")
    # xrdp: remote desktop sessions into this host (sesman logs the account and the client address)
    t = tabs.get("linux_service_logs")
    if t:
        ok = r"access granted\): username (\S+), ip (?:::ffff:)?(\S+?):(\d+)(?: |$)"
        bad = r"AUTHFAIL: user=(\S*) ip=(?:::ffff:)?(\S+?)(?: |$)"
        for rx, result, port in ((ok, "success", f"regexp_extract(message, {ql(ok)}, 3)"), (bad, "failed", "NULL")):
            out.append(f"""SELECT CAST("Event Time" AS VARCHAR), 'in', 'RDP', {ql(result)}, NULL, NULL,
                  regexp_extract(message, {ql(rx)}, 2), {port}, NULL, regexp_extract(message, {ql(rx)}, 1), 'xrdp',
                  'xrdp', left(message, 200), 'linux_service_logs', CAST(row_id AS VARCHAR) FROM {qi(t)}
                  WHERE service = 'xrdp-sesman' AND regexp_matches(message, {ql(rx)})""")
    # wtmp / btmp (type 7 = user logon; btmp holds failed logons) only when auth.log is missing: same events
    t = tabs.get("linux_utmp_event")
    if t and not src:
        out.append(f"""SELECT CAST("Content Modification Time" AS VARCHAR), 'in',
                  CASE WHEN regexp_matches(coalesce(terminal, ''), '^(pts|ssh)') THEN 'SSH' ELSE 'Console' END,
                  CASE WHEN source LIKE '%btmp%' THEN 'failed' ELSE 'success' END, NULL, NULL,
                  nullif(nullif(ip_address, '0.0.0.0'), '::'), NULL, nullif(hostname, ''), username, NULL,
                  CASE WHEN source LIKE '%btmp%' THEN 'btmp' ELSE 'wtmp' END, concat_ws(' ', 'terminal', terminal),
                  'linux_utmp_event', CAST(row_id AS VARCHAR) FROM {qi(t)}
                  WHERE type = '7' AND (nullif(nullif(ip_address, '0.0.0.0'), '::') IS NOT NULL OR source LIKE '%btmp%')""")
    return out


# ---------------- assemble ----------------

def run(ctx):
    con = ctx.con
    ctx.nodes = [n for n in ctx.nodes if n["id"] not in OWN_NODES]  # re-run safe
    host = (ctx.info.get("host") or {}).get("hostname") or ""
    tabs = tables(ctx)
    evtx = tabs.get(EVTX_NODE)
    msgs = []
    try:
        table, m = masstin(ctx, host)
        msgs.append(m)
    except Exception as e:
        table = None
        ctx.log(f"masstin failed: {e}", progress=False)
        ctx.warnings.append(f"connections/masstin: {e}")
    parts = []
    if table:
        parts.append(masstin_events(host))
    if evtx:
        parts += evtx_events(evtx)
    parts += ual_events(tabs)
    parts += hx_events(tabs)
    parts += linux_events(tabs)
    t0 = time.time()
    con.execute("DROP TABLE IF EXISTS conn_events")
    if not parts:
        return "no connection sources"
    union = " UNION ALL ".join(f"SELECT * FROM ({p})" for p in parts)
    con.execute(f"CREATE TEMP TABLE ce_raw({', '.join(c + ' VARCHAR' for c in COLS)})")
    con.execute(f"INSERT INTO ce_raw {union}")
    if host:  # the host talking to itself by name (e.g. local WMI queries) is local, not a remote endpoint
        con.execute("UPDATE ce_raw SET direction = 'local' WHERE remote_ip IS NULL "
                    "AND lower(split_part(remote_host, '.', 1)) = lower(?)", [host])
    noise = (f"(scope IN ('loopback', 'link-local', 'multicast/broadcast', 'unspecified') "
             f"OR service IN ({', '.join(ql(s) for s in NOISE_SERVICES)}) "
             f"OR (service = 'DNS' AND source <> 'sysmon:22' AND regexp_matches(lower(coalesce(process, '')), "
             f"'(svchost\\.exe|^system$|dns\\.exe)$')))")
    con.execute(f"""
        CREATE TABLE conn_events AS
        WITH r AS (SELECT try_cast(ts AS TIMESTAMP) ts, direction, service, result, local_ip, local_port,
                          nullif(nullif(remote_ip, '-'), '') remote_ip, remote_port, remote_host, account, process,
                          source, detail, node, try_cast(row_id AS BIGINT) row_id FROM ce_raw),
             s AS (SELECT *, coalesce({scope_sql('remote_ip')}, {scope_sql('remote_host')}) scope FROM r)
        SELECT row_number() OVER (ORDER BY ts, source, row_id) AS row_id, ts AS "Event Time",
               direction, service, result, coalesce(remote_ip, remote_host) AS remote, remote_ip, remote_port,
               remote_host, local_ip, local_port, account, process, scope, {noise} AS noise, source, detail,
               node AS evidence_node, row_id AS evidence_row
        FROM s""")
    con.execute("DROP TABLE ce_raw")
    con.execute("DROP TABLE IF EXISTS conn_endpoints")
    con.execute("""
        CREATE TABLE conn_endpoints AS
        SELECT row_number() OVER (ORDER BY bool_and(noise), count(*) DESC) AS row_id,
               remote, any_value(scope) AS scope, min("Event Time") AS "First Seen", max("Event Time") AS "Last Seen",
               count(*) AS events, count(*) FILTER (WHERE direction = 'in') AS inbound,
               count(*) FILTER (WHERE direction = 'out') AS outbound,
               count(*) FILTER (WHERE result = 'success') AS logons_ok,
               count(*) FILTER (WHERE result = 'failed') AS logons_failed,
               string_agg(DISTINCT service, ', ' ORDER BY service) AS services,
               string_agg(DISTINCT account, ', ' ORDER BY account) AS accounts,
               string_agg(DISTINCT lower(regexp_extract(process, '[^\\\\]+$')), ', ') AS processes,
               string_agg(DISTINCT remote_host, ', ') FILTER (WHERE remote_host <> remote) AS names,
               string_agg(DISTINCT split_part(source, ':', 1), ', ') AS sources,
               bool_and(noise) AS noise
        FROM conn_events WHERE remote IS NOT NULL AND direction <> 'local'
        GROUP BY remote""")
    n_ev, n_noise = con.execute("SELECT count(*), count(*) FILTER (WHERE noise) FROM conn_events").fetchone()
    n_ep, n_pub = con.execute("SELECT count(*), count(*) FILTER (WHERE scope = 'public' AND NOT noise) "
                              "FROM conn_endpoints").fetchone()
    msgs.append(f"{n_ev:,} events ({n_noise:,} noise), {n_ep:,} endpoints ({n_pub} public)")
    try:
        msgs.append(build_host_network(ctx, evtx))
    except Exception as e:
        ctx.log(f"host network failed: {e}", progress=False)
        ctx.warnings.append(f"connections/host_network: {e}")
    ctx.add_run("connections", "tv 0.3", "conn_events + endpoints + host_network", t0, "ok", rows=n_ev)
    if table:
        ctx.add_node("c_masstin", "Network", "Logons and remote access (masstin)", "c_masstin", "masstin")
    ctx.add_node("conn_events", "Network", "Connections (all sources)", "conn_events", "sungur")
    ctx.add_node("conn_endpoints", "Network", "Remote endpoints", "conn_endpoints", "sungur")
    ctx.add_node("host_network", "Network", "Host network context", "host_network", "regipy + event logs")
    stats = con.execute("""SELECT count(*) FILTER (WHERE NOT noise), count(*) FILTER (WHERE scope = 'public' AND NOT noise),
                                  count(*) FILTER (WHERE logons_ok > 0 AND inbound > 0),
                                  count(*) FILTER (WHERE logons_failed > 0) FROM conn_endpoints""").fetchone()
    ctx.info["connections"] = {"endpoints": stats[0], "public": stats[1], "inbound_logon_sources": stats[2],
                               "failed_logon_sources": stats[3], "events": n_ev}
    return ", ".join(msgs)
