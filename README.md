# Sungur

DFIR triage and Trellix HX operations. (Sungur: Old Turkic for the gyrfalcon. Working name was Triage Viewer.)


Self-hosted web app for Velociraptor `Windows.Triage.Targets` collections: upload a hunt export ZIP,
it parses the uploads (Plaso, record-based `$MFT`, own gap parsers, Velociraptor results) and shows an
evidence tree with counts, a grid per artifact, findings (Hayabusa, Chainsaw, own SQL rules, reference
lists), a deduplicated timeline, connections, collection health and the parser log.
An investigation holds any number of evidence files; findings export as CSV or JSON.

## Several files in one investigation

- **Add evidence** on the Cases page takes many files at once, into a new or an existing investigation. Each file has its
  own progress and result: one bad file does not stop the others, and a missing password can be typed without sending the
  file again. `data/inbox/` files are ticked and imported the same way.
- Every collection stays its own case with its own database, marks and notes. A hunt ZIP gives one case per host.
- Collections of one computer are shown under one host: the same network card (MAC), or the same computer name when that
  does not contradict it. The host page then has a switch between them. If only the name matches and the network cards
  differ (cloned machines), Sungur says so and leaves them apart.
- **Move** puts a collection under another host, on its own, or into another investigation, and back. It is also how an HX
  triage opened from the Acquisitions page joins an investigation.
- Loose `.evtx` files added together are one set. A computer that was renamed keeps all its names, the newest one is shown.
  Logs of several computers become one case each. `ForwardedEvents` never names the host.
- A file that is already in an investigation (same SHA-256) is reported with its place, and added only on request.
- Processing needs about 6 times the size of the evidence on disk; Sungur warns when that may not fit.

KAPE target output (KapeTriage, `!SANS_Triage` or any other target) is accepted as a ZIP or `.7z` of the `--tdest`
folder: the `C/` (or `VSS<n>/`) tree is mapped onto the same layout as a Velociraptor collection, so every parser and
detector runs on it (`$Extend/$J` and `$Secure_$SDS` are read as the USN journal and `$Secure:$SDS`). Several
wrapper folders with their own drive tree (for example `%m` hostname folders) become one case per host. Collection
health comes from KAPE's `*_CopyLog.csv`; the host name from the SYSTEM hive. KAPE's `--vhdx` / `--vhd` containers
are not read: upload the `--tdest` folder or `--zip` output instead. KAPE support has so far been tested on a KAPE-layout
rebuild of a Velociraptor collection, not yet on real KAPE output: please open an issue if your layout is not recognised.

Windows event logs on their own are accepted too: one `.evtx` file, or a ZIP or `.7z` of `.evtx` files (any folder layout). For a password-protected
archive, type the password before choosing the file, or when Sungur asks for it; it is checked
at upload and kept only as `.archive_password` (mode 600) next to the evidence, for re-runs.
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

Raw memory images (`.mem`, `.raw`, `.lime`, `.vmem`, `.dmp`) are accepted as single-file uploads and analysed with
Volatility 3. Each module becomes a node under its usual group with a `(memory)` label: processes (pslist / psscan /
pstree), command lines, network connections (netscan / netstat), injected memory (malfind), services, local account
hashes and OS info; process and connection times feed the timeline. Volatility and its ISF symbol packs ship in the
worker image, so analysis runs offline. A memory image carries no host name until it is parsed: set it with **Move**.
Reports the state at the moment of capture, not a timeline of the whole incident.

Forensic disk images (`.e01`/`.ex01`, raw `.dd`/`.raw`/`.img`, `.vmdk`, `.vhd`/`.vhdx`, `.qcow2`) are accepted as
single-file uploads. Plaso parses the image in place (its dfVFS/libewf/pytsk3 stack, already in the worker image),
recursing every partition and reading registry, event logs, prefetch, jump lists, Recycle Bin, browser and Windows
Timeline artifacts into the same nodes a collection produces, so the existing rules and Hayabusa/Chainsaw apply.
By default only a triage artifact set is parsed; tick **Full disk parse** on upload to parse the whole file system
(much slower). Alongside Plaso, `image_export` pulls the raw `$MFT`, `$LogFile`, `$UsnJrnl:$J` and registry hives out
of the image, so Sungur's own record-level parsers (`$MFT`, USN journal, `$LogFile`, registry) run on a disk image
just as they do on a collection. `.raw`/`.img` is shared with memory images, so the type is decided by content (a
partition table or file-system boot record means a disk). A disk image carries its host name in the SYSTEM hive: set
it with **Move**.

## Windows artifacts read by Sungur's own parsers

Plaso does not read these, or not completely:

- **WMI event subscriptions** (`Persistence`, `app/pipeline/wmi.py`): filters, consumers and bindings from the WMI
  repository, with the command or script a consumer runs, also for consumer classes somebody added. `active` rows are
  in the repository now, `leftover` rows were deleted or replaced but are still in `OBJECTS.DATA`. The repository does
  not store when an object was made: **Written After** is the earliest possible time, and **Registered Time** is the
  first matching event 5861 of the WMI-Activity log, if that log was collected and still goes back far enough;
- **BITS jobs** (`Persistence`, `app/pipeline/bits.py`): jobs from `qmgr.db` with URL, local file, state, owner, the
  program that created the job and the command it runs at the end. `leftover` rows are finished or cancelled jobs.
  Windows does not write every change to disk at once, so a notify command that was just set can be missing. The older
  `qmgr0.dat` format (before Windows 10 1709) is not read; Collection health says so;
- **`$LogFile`** (`File system`, `app/pipeline/logfile_stage.py`): files created, deleted, renamed, moved, and
  timestamps that were set back, with the old and new value. It often covers only minutes or hours. Its times come from
  the USN records inside the log; `time_source` is `nearest` when a change has none of its own;
- **USB devices of all kinds** (`System`, `app/pipeline/usb.py`): keyboards, phones and network adapters as well as
  storage, one row per device, from the registry and the setup logs (`setupapi.dev*.log`). A device that is a keyboard and
  a storage device at once gives a finding, as does the name or id of a known keystroke injection tool. Such a tool can
  copy the name and id of a normal keyboard, so no finding does not mean there was none. The setup logs are in local
  time; their times are converted to UTC with the time zone in the SYSTEM hive, using the rules valid at collection;
- **Registry transaction logs** (`.LOG1`, `.LOG2`, `app/pipeline/hives.py`): Windows saves registry changes there first.
  They are written into the extracted copy of each hive before anything reads it; the evidence file stays as it is. The
  Overview warns when a hive has unsaved changes and its logs are missing, damaged or in the format of Windows 8 and older;
- **USN journal**, record-based **`$MFT`**, scheduled task XML, PowerShell history and transcript commands.

Two checks look at the logs themselves: records missing inside an event log (`app/rules/evtx.yaml`; a full log that lost
its oldest records gives no finding), and event logs, the EventLog service or Sysmon switched off in the registry
(`app/rules/registry.yaml`).

Own rules for them are in `app/rules/windows_gaps.yaml`, `app/rules/registry.yaml` and `app/rules/usn.yaml`. The WMI, BITS and `$LogFile` parsers
are tested on one Windows Server lab host. Cases from before need **Re-run pipeline**.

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

`Linux.Forensics.Targets` overlaps UAC and misses `wtmp`, `btmp` and the audit log, but on the test host it was the
only artifact that brought the Firefox profile (history, cookies): collect it too. Its files are under `uploads/auto/`.

If the collected host itself runs Sungur, files inside its case and evidence folders are left out, because they are
evidence of other hosts. Collection health says how many and from which folders.

Tables built for Linux (evidence tree):

- **File timeline (bodyfile)**: every file with accessed, modified, changed and born times, mode, owner, SUID/SGID and
  executable flags (UAC's bodyfile, the Linux counterpart of `$MFT`);
- **Local users**: `/etc/passwd`, `shadow` and `group` with password state (set, locked, empty), last password change,
  login shell and privileged groups (sudo, wheel, adm, docker, lxd);
- **Persistence**: one row per meaningful line of cron, systemd `Exec*=` lines, `rc.local`, `ld.so.preload`, shell
  profiles, sudoers, PAM, udev `RUN`, XDG autostart, motd, `authorized_keys` and `sshd_config`, with the file's times;
- **systemd journal**: read by Sungur's own reader (`app/pipeline/journal.py`), because Plaso drops the rest of a file
  after one field that is not UTF-8 text. Besides message, program and pid it keeps the unit, executable, command line,
  uid, login uid and session; other fields are in the `fields` column. The number of entries read is compared with the
  count in each file's header, and a file that falls short is listed in Collection health;
- **User activity**: vim commands, searches, copied text and edited files, files moved to the Trash, recently used files
  (GTK), `less` history and the hosts `wget` reached over HTTPS, per user;
- **Last logon per account** (`/var/log/lastlog`);
- **Service logs**: xrdp, PostgreSQL and libvirt / QEMU. xrdp sessions also appear in Connections as RDP;
- **Executable hashes** (UAC `hash_executables`) and **Live response** (UAC command output, one row per line).

xrdp and Trash entries hold local time. Sungur converts them with `/etc/localtime`, else `timedatectl` from UAC, else
`/etc/timezone`; the pipeline log names the zone used.

Plaso runs with its Linux parsers (`wtmp`/`btmp`, syslog and `auth.log`, the audit log, apt and dpkg,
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
| Alerts | Alerts of every tenant in one queue, polled from each controller. Filter by tenant, SOC status, source (IOC, MAL, EXD), time and text. Repeats of one detection on one host (same SOC status) are one row with a count; opening it steps through the alerts, lists the different command lines among them (rarest first), and applies a status, assignee or note to all of them or to one. *Group repeats* turns this off. Each alert has a SOC status, an assignee and a note in Sungur (nothing is changed on the controller) |
| Hosts | Live host search on every controller at once; a host page with summary, system info, alerts, acquisitions and containment history |
| Acquisitions | Triage (standard or around a UTC time) and single-file acquisitions (raw NTFS read by default). **Fetch** downloads a finished package to `data/hx/<tenant>/`, **Download** saves it to your computer |
| IOC sweeps | One enterprise search on several tenants at once. Paste IOCs (hashes, IPs, domains, paths, file names) and Sungur picks the HX field for each; matches per host, CSV export. A host matches with any of the terms: HX itself wants all fields of one search to match (AND), so Sungur starts one search per field, with at most 25 terms each |
| Enterprise searches | Every enterprise search on the controllers, including ones started in the HX console: state, host set, matches, who started it. **Stop**, **Delete**, **Run again** (same query and host set; simple-field searches only) and a detail page with matches and per-host state. New searches start from IOC sweeps |
| Rules | HX indicators (real-time detection rules). An editor like HXTool's: name, description, category, platforms, and presence or execution conditions whose tests are AND'ed (conditions are OR'ed). Push a rule to one tenant, several, or **All**; push it to more tenants later, or remove it from some or all. Each push, copy and removal is a request with a reason: nothing changes on a controller until an admin approves it on this page (`SUNGUR_HX_FOUR_EYES=1` requires a different admin, as for containment). If a controller refuses a condition, the half-made indicator is deleted again. The live list shows the indicators on the controllers (vendor categories hidden unless asked), their conditions and alerted hosts, and **Copy to…** copies any indicator to other tenants. Vendor categories cannot be written or deleted; deleting an indicator Sungur did not create needs the admin role |
| Containment | Request with a reason on a host page; an admin approves (their own requests too, unless `SUNGUR_HX_FOUR_EYES=1` requires a different admin). Sungur then calls the controller: the request with the tenant's API account, the approval or release with its `api_admin` account |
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
- With threat intel keys, `tisync` and `web` also need HTTPS out to `www.virustotal.com` and `api.abuseipdb.com`.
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

## Detection rules (Administration > Detection rules)

Every rule in one list: Sungur's SQL rules, Hayabusa/Sigma, Chainsaw and the reference lists, with search, filters and
each rule's content. Everyone signed in can read; admins can

- switch a rule **off** or back **on** (also showing one that is hidden by default). A rule that is off still runs: its
  hits are stored as suppressed. Reference lists are switched as a whole.
- change a rule's **level**.
- **write or edit Sungur's own SQL rules**, after trying them on a parsed case. Each field is one expression over the
  evidence node's table; subqueries, file functions and anything outside an allow list are refused
  (`app/rulebook.py`), because the worker that runs rules can see the data folder. Shipped rules that use a subquery or
  window function can be switched off but not edited.

Shipped files are never changed: settings and custom rules are kept in `app.db`, every change is in the audit log, and
an edited rule can be reverted. Changes apply to new analyses; for a finished case use **Re-run connections +
detections**. Trellix HX IOC rules are managed under Trellix HX > Rules.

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

## Case record

An investigation is a case. **Open a case** on the Cases page makes one before there is any evidence; dropping files still makes
one too, and **Edit** on its Overview tab fills in the record later.

- **Number:** `1121-ACME-2027-001`: day of opening in Turkish time (month and day), customer code, year, and a counter per customer
  and year. It is given with the first customer and never changes, also when the customer is corrected. A deleted case's number is not used again.
- **Customers** are kept by an admin under Administration > Customers. The code cannot be changed, because it is in the numbers.
- **Closing** needs an outcome (resolved, false positive, handed over to IT, not confirmed). With a number it also needs a severity, and
  P1 and P2 need the name of the person who approved it. Sungur keeps that name, it does not ask that person.
- **Closing check:** the closing dialog lists what is still open. Sungur looks by itself at failed collections, hosts still contained on HX,
  unfinished tasks, open conclusions, evidence without a collector, a missing final report (P1 to P3), and response times and lessons learned (P1 and P2).
  People tick the closing criteria of the playbook; each tick keeps the name and time. Any analyst can close a case with open points, but only with a
  closing note. The note and the open points stay on the case and in the audit log.
- After a false positive or a case that was not confirmed, only collections, contained hosts and tasks are looked at.
- **Lessons learned** (Overview tab or the closing dialog): date, who took part, what went well, what to improve. They are not in the Word report.
- **A closed case is read only**, for admins too: evidence, marks, IOCs, conclusions, notes. Only an admin opens it again, with a reason.
  Investigations that were already closed before this version are locked as well.
- Only an admin deletes a case. An analyst can delete a collection; the case stays, unless it never had more than that one file.
- **Related cases** are linked by number, with a reason.
- **From HX alerts:** **Open case...** in an alert's drawer opens a case from the alert or its whole group, or adds them to an open case of the same
  customer. Name, customer and *Detected* (the time HX reported the first alert) are filled in. New alerts become "investigating" and are assigned to you.
  If you tick the box, the host is asked for a triage package, which goes into the case once it is downloaded.
  The Overview tab lists the alerts, and the case keeps its own copy of what they said. The alert list shows the case number, also on later repeats of the
  same detection ("repeats of ..."); those are not added by themselves. The closing dialog offers to close the alerts too: resolved as true positive,
  false positive as false positive, other outcomes leave them. All of this is SOC status in Sungur; nothing changes on the HX controller except the collection.

### Playbooks and tasks

A playbook is a case template: a checklist for the first hour, tasks, and the text to read next to them (severity rules, decision points,
queries, closing criteria, notes). Sungur ships none. An admin imports or writes them under Administration > Playbooks.

- **Import** takes DFIR-IRIS case templates (JSON) and Sungur's own export. IRIS tasks have no phase or due time, and the first note
  with `- [ ]` lines becomes the checklist. Add the rest with **Edit**. A file does not replace an existing playbook without asking.
- **On a case:** choose the playbook in **Open a case**, or add it later on the **Tasks** tab. A case can have several. It gets a copy, so
  editing or deleting a playbook does not change cases that have it. One added by mistake can be taken back until work on its tasks starts.
- **Tasks:** status, assignee, due time and note. "Not needed" asks for a reason. Tasks of your own can be added. Every change is in the audit log.
- **Due times** count from the opening of the case and depend on its severity, so they move when the severity changes. Without a severity
  they do not run. A time set by hand stays. A day is 24 hours: weekends and holidays are not left out.
- Overdue tasks are shown on the case, on the Cases page and on the dashboard. Nobody gets a message about them.
- **A playbook for restricted cases** (an insider case, for example): with **Restricted** ticked in the playbook, a new case starts as restricted.
  Whoever opens it can untick that. Adding such a playbook to a case that everybody sees does not restrict it, but the Tasks tab warns.
- **Decision points** can set the severity or open a related case with another playbook. A related case of a restricted case starts as restricted.

### Restricted cases

Everybody who signs in sees every case. A case marked **Restricted** is seen only by its owner and the people ticked on it. For everybody
else, admins included, it does not exist: lists, IOCs ("also in"), search, dashboard, exports and the audit log leave it out, and its
address answers "not found". Only the owner changes who sees it. It cannot be sent to IRIS.

- Open the case as restricted first, then add the files to it. A file dropped into a new investigation is visible until you restrict it.
- What is outside the case stays visible: files in the inbox, and HX alerts, acquisitions, sweeps and containment of its hosts.
- A gap in the case numbers can be seen, for example 002 without 001.
- Whoever has access to the server can read everything in `data/`. When the owner's account is gone, that person lets someone in:
  `docker compose exec web python -m app.casefile allow <case number> <user>`

## All hosts of an investigation together

Click the name of an investigation on the Cases page, or **Timeline** and **Connections** beside it.

**Overview:** hosts and collections, findings, first and last finding, and what a second collection of a host added.

**Timeline:** one timeline of all hosts, with the same search, filters, verdicts and tags as on a host.
- It opens with findings (medium or higher) and rows that have a verdict. Take the tick away to see every row.
- Hosts and single collections can be switched off and on. A mark made here is the same mark on the host.
- A host that was collected more than once: rows that are identical in both collections are shown once, marked ×2. A copy
  with a verdict is never the one left out. **Only new since the last collection** shows what the newer one added; it
  compares collections of the same kind. An HX triage and a Velociraptor collection describe events differently, so their
  rows stay side by side.
- The worker compares the collections by itself after processing. Until it is done, rows can show twice.

**Findings:** every rule with the hosts it hit, for example "4 of 6". Order by severity, by most or fewest hosts, or by time.
- Click a rule for its hosts, and a host for the hits there. **Suppress** hides a rule on all hosts of the investigation.
- A hit that two collections of one host share (same rule, time and text) counts once. A row marked benign does not count.

**Search:** one hash, address, account, file name or text in every artifact of every host, not only in the timeline. The
host with the earliest time comes first. Click a host for the artifacts, and an artifact for the rows.
- An IP address has to match as a whole: `10.0.0.1` is not in `10.0.0.12`. Everything else is also found inside a longer
  text, `john.doe` also in `CORP\john.doe`. **whole value only** changes that.
- It looks at the text of the parsed artifacts, not into the collected files themselves.

**Connections:** who went from which computer to which. Pick a user to see each jump in order, as a map and as a list, with
the jump that brought the user to the computer before.
- A jump is one session: RDP, SSH, WinRM, WMI, VNC. Events with the same start, target and user that are at most 5
  minutes apart count as one, also when they come from both computers. Click a jump for the events behind it.
- File shares and network logons, failed attempts, and computer or system accounts are hidden until you tick them.
- `CORP\john.doe`, `PC-1\john.doe` and `john.doe@corp.example` are listed as one user, `john.doe`. The account column shows
  the names as recorded, so a local account with the same name can be told apart.
- An address becomes a host of the investigation when exactly one host had it (network interfaces, collector, local side of
  its connections). An address that two hosts had stays an address. Computers without evidence are grey.
- It can only show what was logged and collected: cleared or short event logs leave gaps, and a session through a tool
  without a logon event (for example a remote support program) is not a jump.

## Conclusions

The **Conclusions** tab of an investigation says what happened, with the evidence behind each statement.

- A conclusion has a title, a text, a type (execution, persistence, lateral movement, ...), an ATT&CK technique and a
  status: open, supported or rejected.
- Open a row anywhere and choose **Add to conclusion** to link it. One conclusion can hold rows of several hosts. Linking
  does not change the verdict of the row.
- Linked rows are found again after a new parse, like marks. When a row or its collection is gone, its text stays and
  the conclusion says so.
- **Questions of this case:** what the investigation has to answer. A conclusion can answer one; open ones are easy to see.
- **Evidence strength** looks at the kinds of artifacts behind a conclusion: strong with two independent ones that can show
  it, else single source or weak, with what would make it stronger. Shimcache alone is weak for "a program ran". It does not
  read what the rows say, and you can set another value with a reason. Rules: `app/evidence.yaml`.
- **Where to look next** lists the artifacts that can show this type of event on the hosts of the conclusion, with their
  number of rows; the ones not linked yet come first.
- **What the collected evidence can answer** keeps "nothing found" apart from "not collected", per host and question, with
  how far back the logs go. Collection health lists each source with its first and last record.
- Viewers can read them. Writing needs the analyst role, and every change is in the audit log.

**ⓘ What ... proves** on an artifact and in the row panel says what a row shows, what it does not, and what its time means.
Shimcache, for example, shows that a file was there, not that it ran. The texts are in `app/artifact_notes.yaml`.

## Investigation report

The **Report** tab of an investigation makes one HTML file that opens without a network, or the same data as JSON. Print the
HTML to get a PDF.
- Write the title, who prepared it and the summary. Tick the sections: questions with their answers, conclusions with
  evidence, marked rows, findings by rule (critical, high, medium), hosts and collections with SHA-256, movement between
  computers, IOCs with saved threat intel, and what the evidence can and cannot answer. Investigation notes are off at first.
- Benign rows, suppressed findings and values marked "not an IOC" are left out. Rejected conclusions are listed as such.
- Nothing is looked up for the report. IOCs that are also in another investigation do not say so.
- Every export is in the audit log.

### Response log
The **Response** tab of a case says what the team did and when: customer notifications, containment, eradication, recovery, and other entries such as
decisions. All times on it are Turkish time.

- **From Trellix HX by itself:** a request for containment or release can name the case. Once an admin approves it and the controller took it, the log has
  it with both names. These facts cannot be changed, the text can. A case of a customer with another HX tenant cannot be chosen.
- **Milestones:** attack started, detected, first response, confirmed, contained, back in service. The first notification comes from the log.
- **Time limits** by severity for the first response, the first notification and the next status update (Administration > Time limits, admin). Sungur has none
  of its own. They count from the detection, or from the opening of the case while no detection time is set; days are calendar days. The list of cases and
  the dashboard show the ones that ran out.
- Analysts write, viewers read, and every change is in the audit log. A closed case refuses new entries.

### Chain of custody
The **Custody** tab of a case lists every piece of evidence with a number (E01, E02 ...): what it is, source host, tool, when and by whom it was
collected, SHA-256, where it is kept and who has it now.

- **Files in Sungur** are there by themselves. Their name, size and SHA-256 cannot be changed. Write the SHA-256 noted at collection next to it,
  and Sungur says whether they are the same. A file that is deleted from the case or moved to another one leaves its entry behind.
- A collection added by an old version of Sungur may have no SHA-256. It gets one, and its number, with **Parser log → Re-run pipeline**.
- **Evidence outside Sungur** (a disk in a safe, an image in the evidence store) is added by hand. When its file is added to the case later,
  the same SHA-256 joins the two.
- **Handovers:** time, given by, taken by, purpose, new place. They cannot be changed. The tab points out what does not fit, such as a handover
  by somebody who did not have it.
- **Nothing disappears:** a wrong entry or handover is struck out with a reason. It stays on the tab, is not in the report, and its number is not used again.
- Section 3.6 of the Word report has the evidence and the handovers. Where a piece is kept, and the notes, stay in Sungur.
- Analysts write, viewers read, and every change is in the audit log. A closed case refuses changes.

### Incident report in Word
The **Report** tab also makes the report that goes to a customer, as a Word file in Turkish, with times in Turkish time.

- **Built from the case, new each time:** hosts, the kill chain (supported conclusions by ATT&CK tactic, with their evidence rows), IOCs, chronology,
  evidence with SHA-256 and handovers, version history. Open and rejected conclusions stay out.
- **HX alerts of the case** (section 3.2): a box for each detection on a host, with time, number of repeats, user and command line. All are in until you take the
  tick away on the tab. Alerts of other systems, a SIEM for example, are written in the text above them.
- **Built from the response log:** notifications (section 3.2 as well), response times, containment, eradication, recovery. A text can stand above each table; without entries
  they are written like the sections below.
- **Written by people:** summary, scope, classification, diamond model, root causes and recommendations. **Insert draft from the case** fills in what the case knows and leaves `«gaps»`. While the response log has nothing for containment, eradication or recovery, finished tasks become rows; their times are when the task
  was ticked off, so check them. Lines with `- ` become a list, lines in `| bars |` a table, text between ` ``` ` lines an evidence box.
- **Pictures** (PNG, JPEG) with a caption are numbered in the order of the report.
- **Versions:** drafts are 0.1, 0.2 and so on, final ones 1.0, 2.0. Each file is kept as it was made, with its SHA-256. A final version needs every section
  written, no gaps left and a reviewer on the case. **Preview** keeps nothing.
- Known IOCs and links are written so that nobody opens them by accident, also inside command lines (`hxxp://`, `1[.]2[.]3[.]4`).
- **Navigator layer:** the techniques of the supported conclusions, for the MITRE ATT&CK Navigator.
- **Template:** an admin can upload an own `.docx` with `{{ customer }}`, `{{ kill_chain }}` and so on; the plain one that comes with Sungur (link on the tab)
  shows all names. A name is looked up, never evaluated. Templates with macros, embedded objects or anything loaded from outside the file are refused.
  The styles `Sungur Table`, `Sungur Code`, `Sungur Bullet`, `Sungur Caption` and `Sungur Heading` set the look of what Sungur puts in.
- Word updates the table of contents when it opens the file, or with a right click on it.

## Investigator Toolbox and CyberChef

**⚒ Toolbox** in the top bar (shortcut `T`) opens a floating panel. Decoding runs entirely in the browser and
sends nothing anywhere. Only the IOC tab asks Sungur for cached threat intel verdicts (see below).

| Tab | Does |
|---|---|
| Base64 | Decodes Base64, standard or URL-safe. Peels nested layers on its own: gzip/zlib, UTF-16LE, further Base64. Each layer is shown. |
| PowerShell | Paste a whole command line: finds `-e/-enc/-EncodedCommand`, decodes the script, unwraps `FromBase64String` + Gzip/Deflate and tidies simple obfuscation. Nothing is executed. |
| Timestamp | Shows every plausible reading: Unix s/ms/µs/ns, FILETIME (decimal, hex, little-endian bytes), WebKit/Chrome, .NET ticks, Mac absolute, HFS+, date text. Inside a case, **timeline ›** opens the timeline ±30 min around it. |
| URL, Hex | Encode and decode, plus `\u`, `%u` and `\x` escapes. |
| Defang / Refang | Converts IOCs in a block of text in either direction. |
| IOC extract | Pulls IPs, domains, URLs, e-mail addresses and hashes out of any text. Public IPs and hashes show their cached threat intel verdict; click one for the card (live lookup, "Seen in Sungur"). |

Ways in from the data:
- Select text in the timeline, or in the row drawer, and choose **⚒ Decode** or **CyberChef ↗**.
- Every drawer field has a ⚒ button on hover.

**CyberChef** (GCHQ, Apache-2.0) is built into the image at a pinned version and served at `/cyberchef/`.
- Only signed-in users can open it, and it works offline.
- "Open in CyberChef" passes the input in the URL fragment, which the browser never sends to the server.
- Some CyberChef operations (for example "HTTP request") do reach the network from the analyst's browser.
  Use them knowingly.

## Threat intel: VirusTotal and AbuseIPDB

Sungur can look up a case's **public IP addresses** on VirusTotal and AbuseIPDB, and its **file hashes** on
VirusTotal.

**Keys.** One key per service serves every tenant. Set `SUNGUR_VT_KEY` and `SUNGUR_ABUSEIPDB_KEY` in `.env`, or
paste them on **Administration > Settings** (admin only). Keys saved there are encrypted with the HX key and take
precedence over `.env`. Keys never reach the browser, the logs or the audit log. Free keys are enough.

**Where it shows:**
- **Connections > Endpoints**: a *Threat intel* bar with **Enrich public IPs**, progress, **Cancel**, today's
  usage and an **only flagged** filter. Each public row gets a verdict with VT detections and the AbuseIPDB score.
  Expanding a row shows the full card: network owner, reports, Tor, passive DNS and links to both sites.
- **Network map**: malicious nodes get a solid red ring, suspicious ones a dashed amber ring.
- **Findings**: a *File hashes* bar checks the case's file hashes on VirusTotal. A file VirusTotal calls
  malicious (more than 5 engines) **becomes a finding on its own**: every row with that hash (MD5, SHA1 or
  SHA256) is listed under *Known malicious file (VirusTotal)*, from source *Threat intel*. 15 or more engines
  make it critical, fewer make it high. These findings also count in the timeline's "only findings" view, and
  they can be suppressed like any rule. A hash found malicious in one case also flags every other case that has it.
- **Row drawer**: hashes and public IPs in a row get a *Threat intel* line (cached verdict). Click it for the card.
- **HX alerts**: the alert list has a *Threat intel* column (the worst cached verdict among the alert's IPs and
  hashes), and the alert drawer lists each one like the row drawer. Alert search also matches event values, so a
  hash or an IP finds its alerts.
- **Seen in Sungur**: every card shows which other cases (connections or file hashes) and which synced HX alerts
  contain the same IP or hash, including a file's other hashes when VirusTotal gave them. This search is local.
- **Case report** (`export/report`): a `threat_intel` block with what was checked and every flagged IP and file.

**Which hashes first.** A case can hold tens of thousands of hashes, and a free key allows 500 lookups a day,
so **Check N hashes** queues the most useful ones first (up to the bulk cap):
1. Rows that already have a finding.
2. Running or networked processes (netstat, process lists, HX process events) and agent detections.
3. Execution and persistence (Amcache, HX persistence).
4. Other executables (Linux executable hashes, HX file writes of executables).

Within each step, files in user-writable or unusual folders (Users, Temp, AppData, ProgramData, `/tmp`,
`/dev/shm`, `/home`) come before files in system folders. Empty-file hashes are skipped. Run it again to check the
next batch; results already cached are not looked up again.

**Verdicts.** Malicious: AbuseIPDB confidence above 50 or more than 3 VirusTotal engines. Suspicious: any VT
detection or any AbuseIPDB report (reports on an IP AbuseIPDB allow-lists, such as 8.8.8.8, do not count). A "clean" verdict is LOW confidence
when one service did not answer. VT colours: 15+ red, 5+ amber. AbuseIPDB: 75+ red, 25+ amber.

**What leaves Sungur and how fast:**
- Only public IP addresses (never private, loopback, link-local, CGNAT or multicast) and file hashes, as
  lookups. No file is uploaded or submitted.
- Every live lookup is in the audit log. Viewers see cached results only; analysts start lookups.
- Bulk enrichment runs in the `tisync` service. A limiter shared by every container keeps within the free tiers
  (VirusTotal 4 a minute and 500 a day, AbuseIPDB 1,000 a day). Bulk jobs use at most 3 of the 4 VirusTotal
  lookups a minute, so a single click still goes through. With a paid plan, raise the limits on Settings.
- Results are cached for a week and shared by all cases and tenants. After that the next lookup or enrichment
  refreshes them; **Refresh** on a card asks again sooner.
- If a service refuses a key or says "too many requests", that service pauses and the job says why.
- The parsing worker stays offline (`network_mode: none`).

## IOC list

Each investigation has one list for all its hosts, with verdict, TLP, note, hosts and the rows each value comes from.
Open it with the **IOCs** tab inside a case or **IOCs** on the investigation. **IOCs** in the left menu shows the lists of
all investigations together, with a search and filters for case, host, type and verdict.

- **Found by itself:** file hashes, public IPs and domains in rows marked suspicious or confirmed. The list follows the
  marks. Set a harmless one to **not an IOC**: it stays out, also when it is found again.
- **Added by you:** with **Add as IOC** in the panel of an evidence row, **+ IOC** on selected text there, the IOC tab of
  the Toolbox, or **Add IOCs** to paste many at once. Defanged text (`hxxp`, `[.]`) is read as it is meant.
- **Seen on which hosts:** the worker searches every table of every collection of the investigation for the IOCs on its
  list, also when an IOC or a collection is added later or a case is parsed again. **Show where** lists artifacts, rows,
  first and last time; a click opens exactly these rows. Only whole values count: `evil.com` is not found in
  `notevil.com`. `HKLM` and `HKEY_LOCAL_MACHINE` are the same. Values marked "not an IOC" are not searched.
- **Also in:** an IOC that is on the list of another investigation too shows its name and verdict there. The lists stay apart.
- **Look up threat intel** asks VirusTotal and AbuseIPDB about the whole list, within the same limits as "Enrich". Only
  public IPs and hashes are sent; internal addresses and values with TLP:red are left out.
- **Sweep in HX** opens a new IOC sweep with these values. With several tenants none is chosen for you: check that you
  search the right customer. E-mail addresses are left out, HX has no field for them.
- **Export CSV** saves value, verdict, hosts, times, threat intel and notes. Text that a spreadsheet would run as a formula
  gets a `'` in front. These three work on the ticked IOCs, or on all that the filters show when none is ticked. Values
  marked "not an IOC" are never included.
- **Types:** IP, domain, URL, MD5, SHA-1, SHA-256, file name, file path, registry key, e-mail address.
- **Copy** gives a value defanged. Values with `<`, `>`, `"` or control characters are refused.
- Viewers can read the list; adding and changing needs the analyst role and is in the audit log.

## DFIR-IRIS

**Send to IRIS** on an investigation puts its results into a [DFIR-IRIS](https://dfir-iris.org) case, new or existing.
Works with IRIS 2.4 (tested with 2.4.29); IRIS 3 has other endpoints and is refused.

| Sungur | IRIS |
|---|---|
| Investigation | Case: name, customer, case template (its tasks and notes stay as they are), ticket number |
| Host | Asset with OS, IP and domain. Type and compromise status are chosen in the preview |
| Evidence file | Evidence entry: name, size, SHA-256, collection time. Never the file itself |
| Item marked suspicious or confirmed | Timeline event: time in UTC, title, analyst note, evidence row, category from its ATT&CK tactic, linked to the host and its IOCs |
| [IOC list](#ioc-list) of the investigation | IOC with type and TLP, linked to the events that contain it |
| Notes, finding counts, the IOC list with verdicts and notes | One note per host and a summary, in a folder "Sungur" |

- The preview shows every item with its full text. Nothing leaves Sungur before **Send to IRIS** is clicked, and raw
  findings are never sent: mark an item to include it.
- An IRIS event needs a time. Marked items without one (for example shell history) are listed in the host note instead.
- The same row in two collections of one host becomes one event.
- **Update IRIS** sends what is new or changed; what you left unticked before stays unticked. Nothing is created twice, also after an interrupted send. A note or an
  event that someone edited or deleted in IRIS is left alone, and Sungur never deletes anything there: an event whose
  item is no longer marked is named in the preview, so you can remove it in IRIS.
- **IOCs go with every send and update.** An IOC you add later is also linked to the events that are already in IRIS.
  One you take off the list is named in the preview, but stays in IRIS until you remove it there.
- **Check the IOCs before you send them.** A marked row can also name harmless files and addresses: set those to "not
  an IOC". Not ticked by themselves are: values found in a row that VirusTotal or AbuseIPDB already answered for without
  a hit, internal addresses and names, and URLs with a query or a user name (they can contain a secret). IRIS modules
  (VirusTotal, MISP, IntelOwl) may look up new IOCs on the internet.
- IRIS keeps one record per IOC for the cases of all customers. Its text therefore never names a host, a case or a
  customer, and Sungur never changes an IOC that IRIS already has. Your notes on an IOC go into the summary note only.
- Text from evidence is always inside code blocks, so HTML, links or images in a command line stay plain text. In
  titles and event text a space is added after the `<` of a tag, because some IRIS pages show these fields as HTML; in
  notes only for `<pre>` and `<code>`. The evidence row of an event is unchanged.

Setup, once:

1. In IRIS, create a service account in a group with only `standard_user` and `customers_read`. Assign it the customers
   Sungur may use, and full access to existing cases it should add to.
2. In Sungur, Administration > Settings > DFIR-IRIS (admin): address, **Fetch certificate**, compare the fingerprint,
   pin it, API key, **Save**, **Test connection**. The key is stored encrypted and never shown again.
3. Allow `web` and `hxsync` to reach the IRIS server over HTTPS. IRIS does not need to reach Sungur.

A new case can be opened by its creator, users assigned to that customer, and groups with auto-follow. If colleagues do not
see it, check those in IRIS. Sending needs the analyst role; every send and settings change is in the audit log.

## SOAR API

A SOAR (or any other system) reads the HX alerts of every tenant from one place: `https://<sungur>:8443/api/v1`.
An admin makes a token under **Administration > Settings > API tokens**: its tenants, read or read and change, and
how long it lives. It is shown once and stored as a hash. It works for `/api/v1` only, not for the rest of Sungur.

| Call | What it does |
|---|---|
| `GET /alerts?after=<cursor>&limit=100` | Alerts stored after the cursor, oldest first, with their event values. Optional: `since` (reported at or after a time, for the first call) and `tenant` (tenant id) |
| `GET /alerts/{tenant}/{id}` | One alert as it is now |
| `PATCH /alerts/{tenant}/{id}` | Set `status`, `assignee` or `note` in Sungur. Needs a token that may change alerts; HX is not changed |
| `GET /openapi.json` | The API description (OpenAPI 3.1), for generating a client |

```bash
curl --cacert sungur.pem -H "Authorization: Bearer $TOKEN" "https://sungur.example.local:8443/api/v1/alerts?since=2026-12-01T00:00:00Z"
```

- **Polling:** save `next_cursor` and send it as `after` in the next call; ask again at once while `has_more` is true.
  The cursor follows the order in which Sungur stored the alerts, so an alert that HX reports late is not missed.
- **Repeats:** alerts of one detection on one host have the same `group_key`. Add them to one incident instead of
  opening one for each.
- A new host's `hostname` can be null for a moment; the single-alert call has it once Sungur has read the host.
- The feed holds new alerts only. A later change of status is not a new entry: read the alert again to see it.
- Changes are in the audit log as `api:<token name>`, and so are creating and revoking tokens.
- The SOAR must reach Sungur's port: see [HTTPS and direct access](#https-and-direct-access-from-the-network). Allow only its address on the host firewall.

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
cp .env.example .env           # then set SUNGUR_ADMIN_PASSWORD (web will not start with admin / admin)
docker compose up -d --build   # first build pulls Ubuntu + Plaso from the GIFT PPA
open https://127.0.0.1:8443     # self-signed certificate: accept the browser warning once
```

- Sign-in: the admin account comes from `.env` (`SUNGUR_ADMIN_USER` / `SUNGUR_ADMIN_PASSWORD`). It is the break-glass
  account: always admin, cannot be changed or disabled from the UI, and signs in with its password only.
- Two-step sign-in (MFA): every other account signs in with its password plus a 6-digit code from an authenticator app
  (Google Authenticator, Microsoft Authenticator or any TOTP app). An account without it is asked to set it up at its
  next sign-in, by scanning a QR code or typing the setup key, and gets 10 one-time recovery codes for a lost phone.
  Users make new recovery codes or move to a new phone from the account menu (their name in the header). The secret is
  stored encrypted in `app.db`; the QR code is drawn by Sungur itself. The host's clock must be right (NTP).
  Administration > Users shows each account's two-step state (on, not set up, password only for the master admin).
  Lost phone and no recovery codes: an admin clicks **Reset MFA** there (or on the host:
  `docker compose exec web python -m app.mfa reset <user>`), and the user sets it up again at the next sign-in.
- Users: admins create everyone else on **Administration > Users** (role viewer, analyst or admin). Sungur shows a
  temporary password once, and the user must set their own (12+ characters) at the first sign-in. Admins can change
  roles (applies at once), disable accounts (signs them out everywhere) and reset passwords; users change their own
  password by clicking their name in the header. Passwords are stored as salted scrypt hashes in `app.db`, and every
  change is in the audit log. `.env` accounts in `SUNGUR_USERS` / `SUNGUR_ROLES` still work and are listed read-only.
  Every page and API call needs a session (`/api/v1` an API token). `web` refuses to start while an account is admin / admin
  (`SUNGUR_ALLOW_DEFAULT_PASSWORD=1` allows it for local testing, with a warning in the header).
  Sessions are signed cookies (HttpOnly, Secure, SameSite=Strict, 12 h); changing a password and restarting `web` ends that user's sessions.
  Repeated wrong passwords pause sign-in for that user name for up to 5 minutes; other accounts are not affected.
  Every sign-in (successful, failed or paused) and sign-out is recorded in the audit log with the client address.
- Hardening: pages carry a Content-Security-Policy (no outside scripts, no inline scripts, no framing).
  Everything under `data/` is owner-only; on an install from before this, also run `chmod -R go-rwx data` once.

- Upload a Velociraptor ZIP, a KAPE ZIP / `.7z`, a Trellix HX triage (`.mans`), or EVTX (`.evtx`, ZIP, `.7z`) in the browser, or copy large files into `data/inbox/`, tick them and click **Import selected**.
- Evidence files are kept in `data/evidence/<id>/` (before December 2026: `data/investigations/<id>/original/`); each
  host in a file is a case in
  `data/cases/<id>/` (`extracted/`, `logs/`, `case.duckdb`). Hosts are processed one after the other.
- Export: Findings tab or Case card (CSV / JSON, report JSON per host), home page (all hosts of an investigation).
- The worker container has no network (`network_mode: none`); the web UI binds to 127.0.0.1 only.
- `SUNGUR_WORKERS` (Plaso worker processes) comes from `.env` (default 4; on a 16-core host 12 works well).
- The web server lets go of a case database after `SUNGUR_CASE_IDLE_MINUTES` (default 5) without use, and keeps about
  `SUNGUR_CASES_OPEN` (default 10) loaded. Nothing is deleted: the next click loads the case again. A case in use stays.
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

By default the UI listens on 127.0.0.1 only. Reach it from your workstation with an SSH tunnel:
`ssh -N -L 8443:127.0.0.1:8443 user@host`, then open https://127.0.0.1:8443.

### HTTPS and direct access from the network

Sungur always serves HTTPS (port 8443 in the container). For analysts to open it directly, without a tunnel:

```bash
# .env on the host
SUNGUR_BIND=10.0.0.5                    # the host's LAN address (example); 0.0.0.0 means every interface
SUNGUR_TLS_HOSTS=sungur.example.local,10.0.0.5   # what people type in the browser
```

- On first start `web` creates a self-signed certificate in `data/tls/` for those names plus `localhost` and
  `127.0.0.1`, and reuses it. Changing `SUNGUR_TLS_HOSTS` makes a new one; so does a certificate with less
  than 30 days left (it is valid for 2 years).
- The `web` log prints the certificate's SHA-256 fingerprint (`docker compose logs web | grep fingerprint`).
  Browsers warn about a self-signed certificate: compare the fingerprint they show with the log before
  accepting it, or install `data/tls/cert.pem` as trusted on the analysts' machines.
- Own certificate (for example from the company CA): put the PEM files in `data/tls/` and set
  `SUNGUR_TLS_CERT=/data/tls/<file>.crt` and `SUNGUR_TLS_KEY=/data/tls/<file>.key`. Nothing is generated then.
- Anyone who can reach the port can see the sign-in page: give each person their own strong password
  (`SUNGUR_USERS`). Docker-published ports bypass ufw, so limit who can connect by binding to one interface
  (`SUNGUR_BIND`) and filtering source addresses in the `DOCKER-USER` iptables chain or on the network firewall.
- Behind your own HTTPS reverse proxy instead: run `uvicorn app.main:app --host 0.0.0.0 --port 8080` as the
  `web` command and set `SUNGUR_COOKIE_SECURE=1`.

Large ZIPs: `scp file.zip user@host:sungur/data/inbox/`, tick it and click **Import selected**.

## Layout

| Path | Purpose |
|---|---|
| `app/main.py` | FastAPI: JSON API + static UI |
| `app/auth.py` | Sign-in, session cookie, auth middleware |
| `app/mfa.py` | Two-step sign-in: authenticator codes, recovery codes, QR code, host-side reset |
| `app/users.py`, `app/usersapi.py` | Accounts stored in the app, Administration > Users, own password change |
| `app/serve.py`, `app/tls.py` | Starts `web` over HTTPS; self-signed or own certificate |
| `app/health.py` | Container health check for `web` (`docker compose ps` shows healthy / unhealthy) |
| `app/store.py` | app.db, evidence files, investigations, cases and the hosts they belong to |
| `app/worker.py` | Job loop |
| `app/hxclient.py` | Trellix HX REST client (certificate pinning, token handling, throttle) |
| `app/hxstore.py` | HX tenants, encrypted credentials, cached hosts and alerts, jobs, sweeps, containment requests, audit log |
| `app/hxapi.py` | `/api/hx` routes and role checks |
| `app/hxsync.py` | HX poller (`hxsync` service) |
| `app/soarapi.py` | API tokens and the alert API for a SOAR (`/api/v1`) |
| `app/irisclient.py`, `app/iris.py`, `app/irisapi.py` | DFIR-IRIS: every call to it, what is sent and the send job (runs in `hxsync`), API |
| `app/ti.py`, `app/tiapi.py`, `app/tisync.py`, `app/tihash.py` | Threat intel lookups, API, bulk worker (`tisync` service), case hashes and their findings |
| `app/static/evidence.js` | Upload queue, inbox, moving collections |
| `app/ioc.py`, `app/iocapi.py`, `app/static/ioc.js` | IOC list: reading values, finding them in rows, storage; API; page and dialog |
| `app/iocseen.py` | Searches all collections for the IOCs on the lists; started by the worker at low priority |
| `app/combined.py`, `app/static/investigation.js` | All hosts of an investigation: overview, timeline and connections, API and pages |
| `app/conclusions.py`, `app/static/conclusions.js` | Conclusions and questions of an investigation: storage and API; page and row panel |
| `app/report.py` | Investigation report: collects the data, writes HTML and JSON |
| `app/responselog.py`, `app/static/responselog.js` | What the team did in a case: log, milestones, time limits |
| `app/custody.py`, `app/static/custody.js` | Chain of custody: evidence register and handovers |
| `app/closing.py`, `app/static/closing.js` | Closing a case: open points, closing criteria, lessons learned |
| `app/casealerts.py`, `app/static/casealerts.js` | HX alerts of a case: open a case from alerts, add them to one, close them with it |
| `app/wordreport.py`, `app/wordfile.py` | Incident report in Word: sections, versions, pictures; filling and checking a template |
| `app/evidence.py`, `app/evidence.yaml` | Evidence strength of a conclusion, and what a collection can answer |
| `app/artifact_notes.yaml` | What each artifact proves and does not prove |
| `app/spread.py` | Findings by rule over all hosts, and the search in every artifact of a collection |
| `app/twins.py` | Which timeline rows the collections of one host have in common; runs in the `app/iocseen.py` process |
| `app/jumps.py` | Jumps of users between computers, from the connection events of all hosts |
| `app/static/iris.js` | Send to IRIS page and its settings card |
| `app/static/toolbox.js`, `app/static/ti.js` | Investigator Toolbox; threat intel UI |
| `app/dashboard.py` | `/api/dashboard`: the dashboard and TV mode summary (read-only, from app.db) |
| `app/pipeline/` | intake, extract, hives, plaso_stage, mft_stage, usn_stage, logfile_stage, gaps (with `wmi`, `bits`), velo_results, registry, connections, detect; `kape_source`, `evtx_source`, `mans_source` adapt the other input formats; `linux_source`, `journal`, `linux_activity` handle Linux collections |
| `app/rules/` | Own SQL detection rules (YAML) |
| `app/findings.yaml` | Level overrides, suppressions, list settings, hidden timeline channels |
| `app/nodes.yaml` | Evidence tree: Plaso data_type to group/label/columns |
| `app/static/` | UI, no external assets or CDN; `dash.js` is the dashboard, its SVG charts and TV mode; `netmap.js` the network map; `chronicle.js` the Chronicle; `vendor/` holds Cytoscape.js (see `THIRD_PARTY.md`) |

## Development

Tests: `python -m unittest tests.test_ti tests.test_tihash tests.test_security tests.test_tls tests.test_users tests.test_mfa tests.test_evidence tests.test_iris tests.test_conclusions tests.test_evidence_weight tests.test_report tests.test_wordreport tests.test_responselog tests.test_custody tests.test_closing tests.test_casealerts tests.test_linux tests.test_windows tests.test_usb_logs tests.test_hives tests.test_alert_groups tests.test_rule_approval tests.test_soarapi` (needs `requirements.txt`) and `node --test tests/toolbox.test.js`.
CI runs both, plus `ruff check --select F`, on every pull request; the Security workflow adds Trivy and pip-audit.
The Image scan workflow builds the Docker image and runs Trivy on it weekly and when the Dockerfile or `requirements.txt` changes.

Commit hook (once per clone): `git config core.hooksPath .githooks`. It blocks files over 1 MB, merge conflict
markers and, when ruff is installed, ruff errors. It also reads an optional, git-ignored `.opsec-denylist`: one
regular expression per line (case-insensitive) for strings that must never be published, such as lab addresses,
host names or customer names. A commit whose added lines or file paths match is blocked. Skip the hook once with
`git commit --no-verify`.

## Licence

Sungur is licensed under the GNU Affero General Public License v3.0 (`LICENSE`). The Docker image downloads
third-party tools and lists at build time under their own licences: see `THIRD_PARTY.md`.
