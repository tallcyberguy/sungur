# Sungur

DFIR triage and Trellix HX operations. (Sungur: Old Turkic for the gyrfalcon. Working name was Triage Viewer.)


Self-hosted web app for Velociraptor `Windows.Triage.Targets` collections: upload a hunt export ZIP,
it parses the uploads (Plaso, record-based `$MFT`, own gap parsers, Velociraptor results) and shows an
evidence tree with counts, a grid per artifact, findings (Hayabusa, Chainsaw, own SQL rules, reference
lists), a deduplicated timeline, connections, collection health and the parser log.
A hunt ZIP with several hosts becomes one investigation with one case per host; findings export as CSV or JSON.

KAPE target output (KapeTriage, `!SANS_Triage` or any other target) is accepted as a ZIP or `.7z` of the `--tdest`
folder: the `C/` (or `VSS<n>/`) tree is mapped onto the same layout as a Velociraptor collection, so every parser and
detector runs on it (`$Extend/$J` and `$Secure_$SDS` are read as the USN journal and `$Secure:$SDS`). Several
wrapper folders with their own drive tree (for example `%m` hostname folders) become one case per host. Collection
health comes from KAPE's `*_CopyLog.csv`; the host name from the SYSTEM hive. KAPE's `--vhdx` / `--vhd` containers
are not read: upload the `--tdest` folder or `--zip` output instead. KAPE support has so far been tested on a KAPE-layout
rebuild of a Velociraptor collection, not yet on real KAPE output: please open an issue if your layout is not recognised.

Windows event logs on their own are accepted too: one `.evtx` file, or a ZIP or `.7z` of `.evtx` files (any folder layout). For a password-protected
archive, type the password in the upload form before choosing the file (or before **Import**); it is checked
at upload and kept only as `original/.archive_password` (mode 600) next to the evidence, for re-runs.
They run through the same pipeline (Plaso, Hayabusa, Chainsaw, connections); the host name comes from the events.
Such a case has no registry, file system or collection health, so its findings cover event logs only.
A ZIP that holds `collection_context.json` is always treated as a Velociraptor export.

Trellix (FireEye) HX triage packages (`.mans`) are accepted as uploads, from `data/inbox/`, or with **Open as case**
on the HX Acquisitions page. Every payload in the package is loaded, not only the timeline-friendly ones:

- each audit (generator) becomes one table per item type (processes, services, tasks, persistence, ports, DNS / ARP /
  route caches, user accounts, URL and download history, registry, files, event logs when collected ...), with nested
  elements kept as JSON text;
- the agent's event buffer (`stateagentinspector`) becomes one table per event type (process, image load, file write,
  registry, DNS, IPv4, URL ...);
- `hits.json` becomes findings (source "Trellix HX alerts"), each linked to its event in the buffer;
  `threats.json`, `conditions.json`, the agent's collection issues, the triage script and the audit list are kept as tables;
- time columns are found by value and go to the timeline with the audit's clock skew applied; DNS, IPv4 and URL events
  and the open-ports snapshot feed Connections, so the connection rules and keyword lists run on them.

The XML is streamed from the ZIP, so large event buffers are fine. A triage holds no raw hives, `.evtx` or `$MFT` unless
the triage script collected them, so Plaso, Hayabusa, Chainsaw and the registry parsers have little to work on. Tested
on one real package (agent 36.x, 17 generators); other generators load through the same generic path.

## Linux collections

A Velociraptor offline collector built for Linux is accepted like a Windows one. The OS comes from the collector's
`client_info.json` (or from `Linux.*` artifact names). Recommended artifacts, measured on an Ubuntu 24.04 host
(about 4 minutes, most of it UAC):

| Artifact | What Sungur does with it |
|---|---|
| `Generic.Collection.UAC` (profile `ir_triage`) | The UAC archive is unpacked safely (regular files only, no links). Files UAC copied go to the Plaso input; `bodyfile`, `hash_executables` and `live_response` become tables. |
| `Linux.Sys.Pslist` | Process table, process start times in the timeline, process rules |
| `Linux.Network.NetstatEnriched` | Connections view (listening ports and established connections with their process) |
| `Linux.Sigma.Triage` | Findings (source "velociraptor:sigma") |
| `Linux.Sys.BashHistory` | Shell history rules |
| `Linux.Ssh.KnownHosts`, `Linux.Applications.Docker.Info` / `.Ps` | Velociraptor result tables |

`Linux.Forensics.Targets` overlaps UAC and misses `wtmp`, `btmp` and the audit log; files it uploads under
`uploads/auto/` are still parsed if present.

Tables built for Linux (evidence tree):

- **File timeline (bodyfile)**: every file with accessed, modified, changed and born times, mode, owner, SUID/SGID and
  executable flags (UAC's bodyfile, the Linux counterpart of `$MFT`);
- **Local users**: `/etc/passwd`, `shadow` and `group` with password state (set, locked, empty), last password change,
  login shell and privileged groups (sudo, wheel, adm, docker, lxd);
- **Persistence**: one row per meaningful line of cron, systemd `Exec*=` lines, `rc.local`, `ld.so.preload`, shell
  profiles, sudoers, PAM, udev `RUN`, XDG autostart, motd, `authorized_keys` and `sshd_config`, with the file's times;
- **Executable hashes** (UAC `hash_executables`) and **Live response** (UAC command output, one row per line).

Plaso runs with its Linux parsers (systemd journal, `wtmp`/`btmp`, syslog and `auth.log`, the audit log, apt and dpkg,
shell history, Docker logs, SQLite browser history). Own rules for Linux are in `app/rules/linux.yaml`: accounts with
UID 0 or no password, persistence entries that download code, open a shell or run from temporary folders,
`ld.so.preload`, passwordless sudo, PAM `pam_exec`, SSH key options, unusual SUID files, executables in `/tmp` or
`/dev/shm`, deleted or masquerading processes, miners, reverse shells, and shell-history anti-forensics, defence
evasion, account and SSH-key changes. Tested on one Ubuntu 24.04 host.

## Trellix HX (multi-tenant)

Sungur can also work with Trellix (FireEye) HX controllers, one **tenant** per customer controller. The menus are
in the sidebar under **Trellix HX**:

| Page | What it does |
|---|---|
| Overview | One card per tenant (sync status, HX version, hosts, new / open / 7-day alerts, contained hosts) and the latest open alerts |
| Alerts | Alerts of every tenant in one queue, polled from each controller. Filter by tenant, SOC status, source (IOC, MAL, EXD), time and text. Each alert has a SOC status, an assignee and a note in Sungur (nothing is changed on the controller) |
| Hosts | Live host search on every controller at once; a host page with summary, system info, alerts, acquisitions and containment history |
| Acquisitions | Triage (standard or around a UTC time) and single-file acquisitions (raw NTFS read by default). **Fetch** downloads a finished package to `data/hx/<tenant>/`, **Download** saves it to your computer |
| IOC sweeps | One enterprise search on several tenants at once. Paste IOCs (hashes, IPs, domains, paths, file names) and Sungur picks the HX field for each; matches per host, CSV export |
| Enterprise searches | Every enterprise search on the controllers, including ones started in the HX console: state, host set, matches, who started it. **Stop**, **Delete**, **Run again** (same query and host set; simple-field searches only) and a detail page with matches and per-host state. New searches start from IOC sweeps |
| Rules | HX indicators (real-time detection rules). An editor like HXTool's: name, description, category, platforms, and presence or execution conditions whose tests are AND'ed (conditions are OR'ed). Push a rule to one tenant, several, or **All**; push it to more tenants later, or remove it from some or all. If a controller refuses a condition, the half-made indicator is deleted again. The live list shows the indicators on the controllers (vendor categories hidden unless asked), their conditions and alerted hosts, and **Copy to…** copies any indicator to other tenants. Vendor categories cannot be written or deleted; deleting an indicator Sungur did not create needs the admin role |
| Containment | Request with a reason on a host page; another admin approves (four-eyes, `SUNGUR_HX_FOUR_EYES=1`). Sungur then calls the controller: the request with the tenant's API account, the approval or release with its `api_admin` account |
| Tenants | Add a controller: address, port 3000, **Fetch certificate** and pin its SHA-256, API accounts, the host set used for sweeps, poll interval. **Test connection** signs in and reads the version |
| Audit log | Every tenant change and every call that changes something on a controller, with user, tenant, target and the controller's answer |

Set up a tenant:

1. On the controller, create an API user with the `api_analyst` role, and one with `api_admin` if Sungur may contain hosts.
   API users cannot sign in to the HX web UI.
2. In Sungur: **Tenants → Add tenant**, enter the controller, click **Fetch certificate**, compare the fingerprint with the
   controller's certificate, **Pin this certificate**, enter the accounts, save, then **Load host sets** and pick the
   host set for sweeps (usually "All Hosts"), save, **Test connection**.
3. The `hxsync` container polls each enabled tenant every few minutes (alerts by ID, host count, containment states)
   and follows open acquisitions and sweeps every 30 seconds.

Security notes:
- Calls only go to a controller whose certificate matches the pinned SHA-256. A renewed certificate stops the tenant
  until you pin the new one.
- HX passwords are encrypted (Fernet) with `SUNGUR_HX_KEY` from `.env`. Without it a key is generated in
  `data/.sungur_hxkey`; then a copy of `data/` holds both the key and the passwords, so set `SUNGUR_HX_KEY` in production.
  Passwords are never sent back to the browser.
- Roles (`SUNGUR_ROLES`): `viewer` reads only, `analyst` requests acquisitions, sweeps and containment, `admin` also
  manages tenants and approves containment and release. The admin account from `.env` is always admin.
- `hxsync` and `web` need to reach the controllers on 3000/tcp; allow only those addresses on the host firewall.
  The parsing worker still has no network.
- A fetched triage package opens as a case with **Open as case** on the Acquisitions page (the package is copied into
  the new investigation, so removing the job later does not touch the case).

The connector follows the HX REST API v3 as used by HXTool (HXTool Software License 2.0; API usage only, no code), the XSOAR FireEyeHXv2 integration (MIT) and the
Splunk SOAR connector (Apache-2.0). It has been tested against a mock controller; please report differences on real
controllers (for example the file acquisition path, which differs between versions: Sungur tries both and remembers
the one that works).

## Chronicle

The **Chronicle** tab puts the case on one time axis, one lane per attack stage, to show the order things happened
in: initial access, execution, persistence, privilege escalation, defense evasion, credential access, discovery,
lateral movement, collection, command and control, exfiltration, impact. Extra lanes show remote access and logons
(inbound and outbound, failed in red) and the analyst's verdicts. A strip on top shows the volume of all events.

- Each finding goes to one lane: the main tactic of its first ATT&CK technique, else its first tactic tag, else
  "Other findings" (`app/chronicle.py`).
- A lane with few events in the window shows each one as a dot (colour = level, ringed if the analyst marked it);
  a busy lane shows bins. Hover for details, click a dot to open the row, click a bin to zoom into it, drag across
  the chart to zoom to a period. **Zoom out** and **Whole case** go back.
- Click a lane name to list its rules in the window. Below the chart, **Story** lists the window's events in order
  (busy lanes are left out until you zoom in).
- The level chips choose which findings are drawn (medium and up by default).

## Network map

Connections → **Map** draws the case host in the middle and every address it talked to around it: private
addresses nearest, host names next, public addresses outside, the busiest of each nearest the host. Built from the
same connection events as the Endpoints table (masstin, Sysmon 3/22, WFP 5156, BITS, WMI, UAL).

- Node size is the number of events; a red ring means failed logons or connections; a glow means some of its
  events sit on rows with medium or higher findings.
- One link per direction and service, coloured by kind: remote access and logons, authentication, web, name
  resolution, other. Red is failed, dashed is partly failed, dotted is local.
- Filters: direction, scope, services, result, accounts, processes, free text, time range, local noise, how many
  addresses to draw (the busiest first). **Rings** or **Force** layout, **Fit**, and **PNG** to save the map for a report.
- Click an address or a link: who, how and when, with its services, accounts and processes (click one to filter on
  it), **Show events** for the raw events and a jump to the Timeline.

## Analyst review: verdicts, findings, tags and notes

Every evidence row can carry one analyst decision. Open a row (from Findings, the Timeline or an artifact) and the
drawer starts with **Not reviewed / Benign / Suspicious / Confirmed**, plus tags (`+ tag`, Enter to add) and a note
(`✎ note`). It saves as you go.

- **Suspicious** and **Confirmed** make the row an analyst finding. Its title is the strongest rule on the row, or the
  start of the row's summary, and its level is medium (Suspicious) or high (Confirmed). Both can be edited.
- **Benign** marks a false positive: the tool findings on that row only are hidden (shown again with "show
  suppressed"). The rule stays on for every other row; use **Suppress** on the rule to hide all of its hits.
- Findings shows one **Analyst findings** card (confirmed first, then suspicious, then rows cleared as benign) with
  chips by verdict and tag. Each rule says how many of its rows were marked, and hit rows show their verdict and tags.
- The Timeline shows them beside the level, and filters on them: `verdict:confirmed`, `-verdict:benign`, `tag:c2`, or
  the **Verdict…** menu. Click a badge or a tag to filter on it.
- The case Overview counts them. The findings export (CSV and JSON) has `verdict`, `note` and `tags` columns, and the
  JSON export and report list the analyst findings with title, level, verdict, tags and note.
- Marks live in `<case>/analyst.json` with a hash of the row's content, so a re-parse that renumbers rows finds them
  again; a row that no longer exists is shown as lost instead of moving the mark to another row. Analyst findings
  made with the older "Mark as finding" button are turned into Suspicious marks the first time the case is opened.

## Timeline search and filters

The Timeline tab filters the way Kibana Discover does:

- Hover a value in the table (artifact or channel, time type, finding level, or any `·` part of a summary) and click **+** to
  keep only rows with that value, or **−** to drop them. Selecting any text in the table offers the same as "contains".
- Open a row: every column, and every key inside `event_data`, has **+** and **−** too.
- Filters show as pills above the histogram. Click a pill to flip include/exclude, double-click to switch it off for a
  moment, × to remove it.
- The search box takes a small query language. Terms are ANDed:

| You type | Matches |
|---|---|
| `powershell` or `"invoke webrequest"` | summary contains the word or phrase |
| `-svchost` | summary does not contain it |
| `channel:Security`, `type:"Link Time"`, `level:high`, `artifact:Amcache` | the built-in fields |
| `verdict:confirmed`, `verdict:*`, `tag:lateral-movement` | rows the analyst marked |
| `eid:4624` or `event_identifier:4624` | any artifact column with that name |
| `TargetUserName:adm*` | a key inside `event_data`; `*` is a wildcard |
| `-eid:5156` | excludes that value |

- Histogram: click a bar to zoom into it, or press and drag across bars to select any range (Esc cancels). **Zoom out**
  steps back through earlier ranges; **All time** resets.

## SOC dashboard and TV mode

**Operations → Dashboard** (`#/dashboard`) sums up every tenant on one page. Pick the period (7, 14, 30 or 90 days)
and one tenant or all. It reads only Sungur's own database (synced alerts, jobs, sweeps, containment, rules, the
audit log and case summaries) and never calls a controller. It refreshes every 2 minutes.

- **Tiles:**
  - open alerts, and how many are new and unassigned;
  - new alerts in 24 h and alerts in the period, each against the period before;
  - contained hosts and containments waiting for approval;
  - running acquisitions and sweeps;
  - active detection rules;
  - tenant sync health;
  - open forensic cases.

  Each tile links to its page.
- **Charts:**
  - alerts per day stacked by tenant;
  - triage status;
  - alerts by detection source;
  - top detections;
  - most alerted hosts;
  - a weekday by hour heatmap (UTC);
  - response actions per day from the audit log;
  - a card per tenant with a trend line;
  - findings in open cases by level;
  - response work requested in the period.
- **Hover and tables:** every chart shows details on hover, and **Table** shows the same numbers as a table.
- **Colours:**
  - A tenant keeps its colour (fixed by the order tenants were added). Tenants past the eighth fold into "Other".
  - Severity uses the status colours with a text label.
  - The chart colours were checked for colour-blind separation in both themes.

**TV mode** is for SOC wall screens. Open it with **📺 TV mode** on the dashboard, which also gives a link to open on
the TV's browser (sign in there once, ideally with a viewer account).
- Full screen with no menus, larger type, and a clock in local time and UTC.
- Refreshes every minute and keeps the screen awake where the browser allows it.
- Two pages that each fit one screen: operations (tiles, alerts over time, triage status, top detections and hosts,
  tenants) and activity (heatmap, response activity, forensic cases, response work).
- Options, also as URL parameters:

  | Option | URL parameter | Values |
  |---|---|---|
  | Period | `days=` | 7, 14, 30 or 90 |
  | Tenant | `tenant=` | a tenant ID |
  | Rotate through all tenants and the combined view | `rotate=` | seconds |
  | Alternate the two pages | `pages=` | seconds |
  | Force a theme | `theme=` | `dark` or `light` |

  Example: `#/dashboard?tv=1&days=7&rotate=60&pages=30&theme=dark`.
- **Esc** leaves TV mode.

## Run locally

```bash
cp .env.example .env           # then set SUNGUR_ADMIN_PASSWORD (default admin / admin)
docker compose up -d --build   # first build pulls Ubuntu + Plaso from the GIFT PPA
open http://127.0.0.1:8080
```

- Sign-in: accounts come from `.env` (`SUNGUR_ADMIN_USER` / `SUNGUR_ADMIN_PASSWORD`, extra accounts in `SUNGUR_USERS`,
  roles in `SUNGUR_ROLES`).
  Every page and API call needs a session; the header shows a warning while admin / admin is in use.
  Sessions are signed cookies (HttpOnly, SameSite=Strict, 12 h); changing a password and restarting `web` ends that user's sessions.

- Upload a Velociraptor ZIP, a KAPE ZIP / `.7z`, a Trellix HX triage (`.mans`), or EVTX (`.evtx`, ZIP, `.7z`) in the browser, or copy large files into `data/inbox/` and click **Import**.
- Each ZIP is an investigation (`data/investigations/<id>/original/`); each host in it is a case in
  `data/cases/<id>/` (`extracted/`, `logs/`, `case.duckdb`). Hosts are processed one after the other.
- Export: Findings tab or Case card (CSV / JSON, report JSON per host), home page (all hosts of an investigation).
- The worker container has no network (`network_mode: none`); the web UI binds to 127.0.0.1 only.
- `SUNGUR_WORKERS` (Plaso worker processes) comes from `.env` (default 4; on a 16-core host 12 works well).
- On Linux the containers run as UID/GID 1000 so they can write `./data`; set `SUNGUR_UID` / `SUNGUR_GID` in `.env` if the owner differs.
- Rules and lists: `app/rules/*.yaml`, `app/findings.yaml`. After changing them use **Parser log → Re-run detections**
  (keeps parsed data, ~2 min) instead of a full re-run.

## Run on a remote Linux host

Build on the host itself (the image is built for that host's CPU architecture, amd64 or arm64):

```bash
git clone https://github.com/tallcyberguy/sungur.git && cd sungur
cp .env.example .env            # set SUNGUR_ADMIN_PASSWORD, SUNGUR_WORKERS, SUNGUR_UID / SUNGUR_GID (id -u / id -g)
docker compose up -d --build    # the build needs internet access; parsing afterwards does not
```

The UI listens on 127.0.0.1 only. Reach it from your workstation with an SSH tunnel:
`ssh -N -L 8080:127.0.0.1:8080 user@host`, then open http://127.0.0.1:8080. To share it with others, put it
behind an HTTPS reverse proxy, set `SUNGUR_COOKIE_SECURE=1` and give each person an account in `SUNGUR_USERS`.

Large ZIPs: `scp file.zip user@host:sungur/data/inbox/` and click **Import**.

## Layout

| Path | Purpose |
|---|---|
| `app/main.py` | FastAPI: JSON API + static UI |
| `app/auth.py` | Sign-in, session cookie, auth middleware |
| `app/worker.py` | Job loop |
| `app/hxclient.py` | Trellix HX REST client (certificate pinning, token handling, throttle) |
| `app/hxstore.py` | HX tenants, encrypted credentials, cached hosts and alerts, jobs, sweeps, containment requests, audit log |
| `app/hxapi.py` | `/api/hx` routes and role checks |
| `app/hxsync.py` | HX poller (`hxsync` service) |
| `app/dashboard.py` | `/api/dashboard`: the dashboard and TV mode summary (read-only, from app.db) |
| `app/pipeline/` | intake, extract, plaso_stage, mft_stage, usn_stage, gaps, velo_results, registry, connections, detect; `kape_source`, `evtx_source`, `mans_source` adapt the other input formats |
| `app/rules/` | Own SQL detection rules (YAML) |
| `app/findings.yaml` | Level overrides, suppressions, list settings, hidden timeline channels |
| `app/nodes.yaml` | Evidence tree: Plaso data_type to group/label/columns |
| `app/static/` | UI, no external assets or CDN; `dash.js` is the dashboard, its SVG charts and TV mode; `netmap.js` the network map; `chronicle.js` the Chronicle; `vendor/` holds Cytoscape.js (see `THIRD_PARTY.md`) |

## Licence

Sungur is licensed under the GNU Affero General Public License v3.0 (`LICENSE`). The Docker image downloads
third-party tools and lists at build time under their own licences: see `THIRD_PARTY.md`.
