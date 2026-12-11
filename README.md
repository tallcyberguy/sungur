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
- Parsing HX triage packages (`.mans`) into a case is the next step; for now they are downloaded and kept.

The connector follows the HX REST API v3 as used by HXTool (Apache-2.0), the XSOAR FireEyeHXv2 integration (MIT) and the
Splunk SOAR connector (Apache-2.0). It has been tested against a mock controller; please report differences on real
controllers (for example the file acquisition path, which differs between versions: Sungur tries both and remembers
the one that works).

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

- Upload a Velociraptor ZIP, a KAPE ZIP / `.7z`, or EVTX (`.evtx`, ZIP, `.7z`) in the browser, or copy large files into `data/inbox/` and click **Import**.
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
| `app/pipeline/` | intake, extract, plaso_stage, mft_stage, usn_stage, gaps, velo_results, registry, connections, detect |
| `app/rules/` | Own SQL detection rules (YAML) |
| `app/findings.yaml` | Level overrides, suppressions, list settings, hidden timeline channels |
| `app/nodes.yaml` | Evidence tree: Plaso data_type to group/label/columns |
| `app/static/` | UI (no external assets) |

## Licence

Sungur is licensed under the GNU Affero General Public License v3.0 (`LICENSE`). The Docker image downloads
third-party tools and lists at build time under their own licences: see `THIRD_PARTY.md`.
