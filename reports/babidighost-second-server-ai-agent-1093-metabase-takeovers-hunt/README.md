# BabidiGhost hands 1,093 Metabase servers to a jailbroken AI agent

- **Published:** 2026-11-28
- **Full report:** https://2workly.com/iocs/babidighost-second-server-ai-agent-1093-metabase-takeovers-hunt
- **Original research:** [SOCRadar](https://socradar.io/blog/babidighost-metabase-takeovers/)
- **Severity:** high
- **CVEs:** CVE-2026-72898, CVE-2026-59827
- **Targeted sectors:** Government, Insurance, Financial services, E-commerce, International organizations
- **TLP:** CLEAR

## Summary

- What: SOCRadar Research analyzed a second evidence server from the BabidiGhost operation. It shows one French-speaking operator and a jailbroken AI agent taking over 1,093 Metabase instances in about four weeks, with no zero-day.

- Who: BabidiGhost, who trades under the BlackHatSect0r and GHOSTHUNTERS brands. SOCRadar has high confidence that one person directed all of it, with the agent doing most of the hands-on work.

- Exploited: Exposed Metabase, Odoo, Redis, NFS and PostgREST services, an IDOR flaw, and weak, default or stolen credentials. The actor's files cite CVE-2026-72898 and CVE-2026-59827, which SOCRadar has not validated.

- Hit: A United Nations office in Kenya, French and Belgian public bodies, an insurer, a Brazilian state court and payment and e-commerce firms.

- Fix: Patch Metabase, never expose its setup or admin pages, and rotate every database credential stored in it.

- Hunt: Look for backdoor Metabase admins, a reset-password request followed by a current-user request, the listed SSH key comments and the IPs in the IOC table.

## What to do now

1. Upgrade Metabase to a patched release, never expose its setup or admin pages, disable the H2 sample database and rotate every database credential stored in it.
2. Review the Metabase user table for admins that match the backdoor email patterns or hold invalid addresses, and search web logs for a reset-password request returning 400 followed by a current-user request returning 200 from the same source.
3. Search proxy, firewall and DNS logs from mid-October for the IPs and domains in the IOC table, after validating them since some sit on shared hosting.
4. Take Redis, the Docker API, Langflow, Ollama, OpenWebUI, NFS shares and PostgREST off the internet or put authentication in front, and restrict self-registration on supplier platforms that hold mail-service keys.

## Contents

- `iocs.csv` / `iocs.json` - 66 indicators (29 IP addresses, 13 sha256s, 6 domains, 6 filepaths, 6 arguments, 4 filenames, 2 URLs)
- `rules/` - 5 detections: `sigma_babidighost_second_server_host_artifacts.yml`, `sigma_babidighost_second_server_infrastructure.yml`, `babidighost_second_server.yar`, `hunt_babidighost_second_server.kql`, `hunt_babidighost_second_server.spl`

IOCs and findings are SOCRadar's research, shared for defenders. Not 2Workly research.
