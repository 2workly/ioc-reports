# NemesIIS week one: 26 million attempts and a backdoor that survives the patch

- **Published:** 2026-12-18
- **Full report:** https://2workly.com/iocs/nemesiis-week-one-26-million-attempts-backdoor-survives-patch-hunt
- **Original research:** [ESET Research, ANY.RUN and N-able](https://www.eset.com/blog/en/research/iis-servers-siege-week-nemesiis-exploitation/)
- **Severity:** critical
- **CVEs:** CVE-2026-142748, CVE-2026-105519
- **Targeted sectors:** Government, Technology, Financial Services, Manufacturing
- **TLP:** CLEAR

## Summary

- What: NemesIIS (CVE-2026-142748, CVSS 9.8), the pre-authentication remote code execution flaw in classic ASP.NET on IIS that Microsoft patched on 8 December, has become the most heavily exploited web server bug of the year. ESET

- blocked more than 26 million exploitation attempts between 9 and 15 December and recorded 544,000 web shell payload detections.

- Who: Three China-aligned APT groups (Evasive Panda, RubySerpent and a ShadowPad-related cluster) are exploiting it alongside criminals running miners, web shells and ransomware. Scanning for vulnerable IIS servers began on 4 December, four days before the patch, from an operational relay network those groups share.

- What changed this week: Ransomware is now a documented outcome, one observed chain disables antivirus before it drops a remote access implant, and a Python backdoor called EtherSnake reads its C2 address from an Ethereum smart contract, so it keeps working on servers that have been patched.

- Hunt: w3wp.exe spawning cmd.exe or PowerShell with the NEMESIIS-END marker, pythonw.exe running from %TEMP%\EdgeComponentStaging while resolving several Ethereum providers, and C:\ProgramData\winsvc.exe with WinComponent, WinUpdate or WinWatchdog persistence. Rotate ASP.NET machine keys and any secrets the server could reach.

## What to do now

1. Patch and actually restart. Verify the December 8 .NET Framework update is live on every internet-facing IIS server, install the separate December 10 update for CVE-2026-105519, and restart the server rather than only IIS. Servers on Windows Server 2012 or 2012 R2 have no fix and should not be returned to the public internet.
2. Treat a patched server as an unverified server. Search IIS logs for the exposure window and endpoint telemetry for w3wp.exe spawning cmd.exe or PowerShell with NEMESIIS-END in the command line, folders named C:\Windows\Temp\W<digits>, C:\ProgramData\winsvc.exe, WinComponent, WinUpdate or WinWatchdog persistence, MicrosoftEdgeUpdate.cmd in a Startup folder, and pythonw.exe running from %TEMP%\EdgeComponentStaging.
3. Rotate what the server could reach: ASP.NET machine keys, application secrets and connection strings, cloud and AI provider API keys, and SSH keys. A stolen machine key survives the patch, and EtherSnake's C2 address can be changed on chain at any time, so blocklisting one domain is not containment.
4. Block and alert on the infrastructure in the table, and watch for a single Python process resolving four or more public Ethereum providers within about ten seconds, at startup and again roughly every five minutes. The providers themselves are legitimate services, so weight the alert on the process path and the Edge themed persistence beside it.

## Contents

- `iocs.csv` / `iocs.json` - 23 indicators (6 IP addresses, 6 arguments, 5 URLs, 3 filepaths, 2 domains, 1 sha256)
- `rules/` - 5 detections: `nemesiis-cmd-wrapper-sigma.yml`, `nemesiis-fleetagent-persistence-sigma.yml`, `nemesiis-end-wrapper.yar`, `nemesiis-post-exploitation.kql`, `nemesiis-web-server-egress.spl`

IOCs and findings are ESET Research, ANY.RUN and N-able's research, shared for defenders. Not 2Workly research.
