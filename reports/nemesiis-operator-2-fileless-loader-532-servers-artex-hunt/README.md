# NemesIIS operator #2: a fileless loader on 532 IIS servers and AI-assisted intrusion

- **Published:** 2026-12-13
- **Full report:** https://2workly.com/iocs/nemesiis-operator-2-fileless-loader-532-servers-artex-hunt
- **Original research:** [SOCRadar](https://socradar.io/blog/global-nemesiis-pandemic/)
- **Severity:** critical
- **CVEs:** CVE-2026-142748
- **Targeted sectors:** Government, Defense, Technology, Pharmaceuticals
- **TLP:** CLEAR

## Summary

- What: A second, separate operator is exploiting NemesIIS, the ASP.NET remote code execution flaw Microsoft patched on 8 December as CVE-2026-142748. SOCRadar rebuilt the operation from the working files the operator left exposed on its own server.

- Scale: On 10 December it sent a NemesIIS marker request to 25,405 internet-facing IIS endpoints and left an in-memory .NET loader on 532 hosts in 56 countries; 576 of 594 endpoints still answered at its evening check.

- Depth: At 23 organizations it went past the web server, taking domain credential databases, LSASS memory, Kerberos tickets, cloud role keys and Graph mail in archives of up to 1.5 GB.

- AI in the loop: An open-source autonomous pentesting platform, ARTEX, ran on the same server with a DeepSeek model and worked 43 tasks against identifiable organizations, 20 of them U.S. federal portals. The intrusions were worked by hand.

- Evidence limits: Every figure comes from the operator's own files, not from the victims. Hudson Rock read the same workspace independently: 527 hosts with retained Windows identities, 273 organizational domains, a hostname never proof of ownership.

- Fix and hunt: Patch, then recycle application pools and restart IIS, because the loader lives only in memory and survives the patch. Hunt for X-Marker and X-K headers and POST requests with an application/octet-stream body to .aspx paths.

## What to do now

1. Patch every IIS server running classic ASP.NET with the December 2026 .NET Framework update, then recycle application pools and restart IIS; capture a w3wp.exe memory image first if a server may have been hit.
2. Hunt IIS, WAF and proxy logs back to 4 December for POST requests with an application/octet-stream body to .aspx paths, requests with X-K or X-Op headers, and X-Marker responses.
3. Where anything matches, check hosts for the Temp-path files in the IOC table, the task SysSh2, the SQL Agent job hwmjob, services named zc plus 14 digits, and LSASS access by w3wp.exe. Assume credential theft on any domain-joined server with a confirmed loader: reset krbtgt twice, rotate privileged and service accounts, revoke certificates issued since 4 December, and rotate cloud instance-role keys.

## Contents

- `iocs.csv` / `iocs.json` - 26 indicators (10 sha256s, 8 arguments, 8 filepaths)
- `rules/` - 4 detections: `sigma_nemesiis2_iis_worker_temp_binary.yml`, `sigma_nemesiis2_service_task_persistence.yml`, `hunt_nemesiis2_loader.kql`, `hunt_nemesiis2_staging.spl`

IOCs and findings are SOCRadar's research, shared for defenders. Not 2Workly research.
