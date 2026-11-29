# AuditTeam's OpsAgent framework disguises ransomware extortion as a paid security audit

- **Published:** 2026-11-18
- **Full report:** https://2workly.com/iocs/auditteam-opsagent-ransomware-disguised-as-security-audit
- **Original research:** [Kaspersky](https://securelist.com/auditteam-opsagent-forced-audit/122031/)
- **Severity:** high
- **TLP:** CLEAR

## Summary

- What: AuditTeam, documented by Kaspersky's GReAT team, is a ransomware crew that presents extortion as an "Audit & Consulting fee" in return for a vulnerability report. By the time that note appears, files are already encrypted. The group runs OpsAgent, a custom post-exploitation framework that looks like a penetration-testing tool, plus a signed-driver AV/EDR killer and a cryptor.

- Who: Dozens of organizations in China, the Philippines, Senegal, Italy, Finland, Hong Kong and Russia. The leak site claims seven more countries. Victims come from different industries, so no single sector stands out.

- Exploited: Yes. The campaign started on 5 January 2026, according to the commit history of a public GitHub repository tied to the operation, and remained active through at least October 2026. Researchers first saw OpsAgent on 10 March 2026 at an organization in Hong Kong. The leak site listed its first victim on 21 February. The repository was removed in November 2026; that does not mean the campaign has ended.

- Fix: There is no CVE or vendor patch for this activity. Treat any hit as a ransomware precursor: isolate the host, assume credentials reachable from it are exposed, and confirm that offline backups are intact before the cryptor runs.

- Stopgap: Block the listed CloudFront subdomains and 157.20.104.111, and review proxy logs for WebSocket sessions to unfamiliar cloudfront.net hosts. Because the controller sits behind shared CDN infrastructure, domain-level and behavioral detection will age better than IP blocking.

- Hunt: syscache.dat in the listed cache paths, kvcore.sys in the drivers folders, C:\Users\Public\kv_dbg.log, and msiexec.exe or notepad.exe acting as shellcode hosts.

## What to do now

1. Block the listed CloudFront subdomains and 157.20.104.111, and review proxy logs for WebSocket sessions to unfamiliar cloudfront.net hosts.
2. Hunt endpoints for syscache.dat in the listed cache paths, kvcore.sys in the drivers folders and C:\Users\Public\kv_dbg.log; isolate any match.
3. Deny the kvcore.sys driver hash with application-control driver rules and confirm EDR tamper protection is on.
4. Verify that offline backups exist and alert on shadow-copy deletion plus mass termination of SQL, Oracle, MySQL, PostgreSQL, MongoDB, Redis and Veeam processes.

## Contents

- `iocs.csv` / `iocs.json` - 18 indicators (8 filepaths, 6 hashes, 2 domains, 1 ip, 1 url)
- `rules/` - 5 detections: `sigma_auditteam_kvcore_driver.yml`, `sigma_auditteam_opsagent_files.yml`, `auditteam_opsagent.yar`, `hunt_auditteam_opsagent.kql`, `hunt_auditteam_opsagent.spl`

IOCs and findings are Kaspersky's research, shared for defenders. Not 2Workly research.
