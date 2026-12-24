# Third-party software and data

Sungur's own source code is licensed under the GNU Affero General Public License v3.0 (see `LICENSE`).

This repository contains third-party material, listed under "Bundled in this repository". The `Dockerfile` downloads the tools and lists below
when the image is built, so a built `sungur` image contains them, each under its own licence. If you
distribute a built image, you must meet each licence's terms (for example, offering the source of the
AGPL, GPL and RPL components and keeping the DRL attribution).

## Bundled in this repository

| Component | Use in Sungur | Licence | Source |
|---|---|---|---|
| Cytoscape.js 3.35.1 (`app/static/vendor/cytoscape.min.js`, unmodified, licence header kept) | Network map in the Connections tab | MIT, Copyright (c) 2016-2026 The Cytoscape Consortium | https://github.com/cytoscape/cytoscape.js |
| forensic-knowledge (shortened and adapted in `app/artifact_notes.yaml`, licence text in the file) | What an artifact proves and does not prove | MIT, Copyright (c) 2026 AppliedIncidentResponse.com | https://github.com/AppliedIR/forensic-knowledge |
| CyberChef 11.7.0 (downloaded at build into `/opt/cyberchef`, pinned by SHA-256, unmodified except the `.gz`/`.br` copies removed) | Toolbox: any decoding the native tabs do not cover, served at `/cyberchef/` | Apache-2.0, Crown Copyright | https://github.com/gchq/CyberChef |

## Tools in the image

| Component | Use in Sungur | Licence | Source |
|---|---|---|---|
| Plaso (plaso-tools, GIFT PPA) | Timeline parsing (log2timeline / psort) | Apache-2.0 | https://github.com/log2timeline/plaso |
| Hayabusa | Sigma and Hayabusa rules on EVTX | Reciprocal Public License 1.5 | https://github.com/Yamato-Security/hayabusa |
| Hayabusa rules (bundled with the Hayabusa release) | Detection rules | Detection Rule License 1.1 | https://github.com/Yamato-Security/hayabusa-rules |
| Chainsaw (binary and its `rules/`) | Sigma and Chainsaw rules on EVTX and $MFT | GPL-3.0 | https://github.com/WithSecureLabs/chainsaw |
| masstin | Lateral movement and logon parsing (built from source) | AGPL-3.0 | https://github.com/jupyterj0nes/masstin |
| 7-Zip (Ubuntu `7zip` package) | .7z and encrypted ZIP extraction | LGPL-2.1 with unRAR restriction | https://www.7-zip.org/ |

Sigma rules shipped inside Hayabusa and Chainsaw come from the SigmaHQ project under the
Detection Rule License 1.1: https://github.com/SigmaHQ/sigma

## Reference lists in the image

| List | Licence | Source |
|---|---|---|
| LOLRMM (`rmm_tools.json`) | Apache-2.0 | https://github.com/magicsword-io/LOLRMM |
| LOLDrivers (`drivers.json`) | Apache-2.0 | https://github.com/magicsword-io/LOLDrivers |
| signature-base `filename-iocs.txt` (Florian Roth, Nextron Systems) | Detection Rule License 1.1 | https://github.com/Neo23x0/signature-base |
| ThreatHunting-Keywords (mthcht) | No licence published | https://github.com/mthcht/ThreatHunting-Keywords |

ThreatHunting-Keywords has no published licence. Sungur only downloads it at build time for local use and does
not redistribute it. If you distribute a built image, remove those two CSV files from the `Dockerfile` or get the
author's permission first.

### Detection Rule License 1.1 attribution

The DRL 1.1 rule sets above (hayabusa-rules, SigmaHQ Sigma rules, signature-base) are used unmodified. Their
authors are credited in each rule's `author` field and in the source repositories linked above.

## External services (optional)

Sungur calls these only when an operator configures their own key. Their terms of service apply to that key and its
use. No code or data from them is bundled.

| Service | Use in Sungur | API |
|---|---|---|
| VirusTotal | Reputation of public IP addresses (and file hashes) | https://docs.virustotal.com/reference/overview |
| AbuseIPDB | Abuse reports for public IP addresses | https://docs.abuseipdb.com/ |

## Projects Sungur's code is adapted from

| Project | What was adapted | Licence | Source |
|---|---|---|---|
| mans_to_es (LDO-CERT) | `.mans` generator to item map, event buffer layout, hits.json to event linking, clock skew handling (rewritten without its dependencies in `app/pipeline/mans_source.py`) | Apache-2.0 | https://github.com/LDO-CERT/mans_to_es |
| mansparse (lewpaw) | `.mans` package layout (reference) | Apache-2.0 | https://github.com/lewpaw/mansparse |
| HXTool (FireEye / Trellix) | HX REST API v3 usage (reference only for `app/hxclient.py`, no code) | HXTool Software License 2.0 | https://github.com/fireeye/HXTool |

No code from these projects is copied verbatim.

## Python packages (installed with pip)

| Package | Licence |
|---|---|
| duckdb | MIT |
| fastapi | MIT |
| uvicorn | BSD-3-Clause |
| mft | MIT |
| pyyaml | MIT |
| regipy | MIT |
