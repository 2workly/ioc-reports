# BabidiGhost turns a jailbroken AI agent on European banks, insurers and town halls

- **Published:** 2026-11-20
- **Full report:** https://2workly.com/iocs/babidighost-jailbroken-ai-agent-european-banks-insurers-municipalities
- **Original research:** [SOCRadar](https://socradar.io/blog/babidighost-ai-augmented-cybercrime/)
- **Severity:** high
- **CVEs:** CVE-2023-38646
- **Targeted sectors:** Banking, Insurance, Payments & Fintech, Local Government, Cryptocurrency, Betting
- **TLP:** CLEAR

## Summary

A low-skill, French-speaking operator tracked as BabidiGhost spent nine days in November 2026 letting a jailbroken AI agent attack European banks, insurers, payment providers and municipalities. His staging server exposed everything, and SOCRadar Research rebuilt the operation from it. Of 14 organizations analyzed in depth, two were breached and three partly breached; ordinary controls stopped the rest.

- What: An AI agent from the BlackHatSect0r toolchain, stripped of its refusals, wrote the scanners, exploits, parsers and exfiltration scripts from plain-language orders in French.

- Who: More than 50 targeted organizations and datasets, mostly in Belgium, France and Switzerland: banks, insurers, payment and fintech, betting, crypto and local government.

- Exploited: No zero-days. An unpatched, internet-facing Metabase instance (CVE-2023-38646), a cloud database secret readable from a container's environment, a weak storage admin password and unauthenticated API endpoints.

- Fix: Take analytics tools off the internet and patch Metabase, move secrets out of environment variables, and put MFA and IP allowlisting on storage and admin interfaces.

- Stopgap: Block 45.92.111.116 and 45.92.110.53 and alert on outbound TCP to port 8443 from servers and endpoints.

- Hunt: Look for C:\Windows\Temp\b.ps1, a WinUpdSvc2 Run key or scheduled task, unexpected Defender exclusions and a PostgreSQL trigger named trg_beacon, between 5 and 17 November 2026.

## What to do now

1. Block 45.92.111.116 and 45.92.110.53, and search firewall and proxy logs from 5 to 17 November 2026 for traffic to them, especially TCP 8443.
2. Hunt endpoints for C:\Windows\Temp\b.ps1, WinUpdSvc2.exe, a WinUpdSvc2 Run key or scheduled task and unexpected Defender exclusions, and isolate any match.
3. On PostgreSQL servers, list triggers and remove unexpected ones such as trg_beacon; patch or pull internet-facing Metabase instances off the internet.
4. Inventory internet-facing dashboards, storage consoles and API routes, enforce MFA and IP allowlisting, and rotate any secret a web process could read.

## Contents

- `iocs.csv` / `iocs.json` - 14 indicators (7 arguments, 3 filenames, 2 IP addresses, 1 domain, 1 filepath)
- `rules/` - 5 detections: `sigma_babidighost_implant_persistence.yml`, `sigma_babidighost_c2_network.yml`, `babidighost.yar`, `hunt_babidighost.kql`, `hunt_babidighost.spl`

IOCs and findings are SOCRadar's research, shared for defenders. Not 2Workly research.
