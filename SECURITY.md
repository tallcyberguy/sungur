# Security policy

Sungur processes evidence from compromised hosts and holds credentials for Trellix HX controllers and threat
intel services, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Please do **not** open a public issue, pull request or discussion for a security problem.

Report it privately: on GitHub, open the repository's **Security** tab and choose **Report a vulnerability**.
The report stays visible only to you and the maintainer until a fix is published.

Helpful to include:

- what is affected (an API route, a parser and the input format, the UI, the Docker setup) and the impact
- the version or commit
- steps or a proof of concept; leave out real evidence and customer data

## What to expect

- an acknowledgement within a few working days
- updates while a fix is prepared, and credit in the advisory if you want it
- a GitHub security advisory once a fix is on `main`

Only the latest `main` is supported. Pull and rebuild (`docker compose build --pull`) to get fixes.

## Scope notes

Sungur is meant to run on 127.0.0.1 and be reached over SSH tunnels. Problems that need it to be exposed
directly to an untrusted network are still worth reporting, but say so. Bugs in bundled third-party tools
(Plaso, Hayabusa, Chainsaw, masstin, CyberChef, 7-Zip) are best reported upstream; tell us too if Sungur's
use of them makes things worse.
