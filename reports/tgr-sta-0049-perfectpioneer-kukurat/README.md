# TGR-STA-0049 deploys PerfectPioneer and KUKURAT RATs against Southeast Asian governments

- **Published:** 2026-11-17
- **Full report:** https://2workly.com/iocs/tgr-sta-0049-perfectpioneer-kukurat
- **Original research:** [Unit 42](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)
- **Severity:** high
- **Targeted sectors:** Government
- **TLP:** CLEAR

## Summary

- What: A multi-stage espionage campaign by TGR-STA-0049, documented by Unit 42. The operators deployed two previously undocumented custom RATs — PerfectPioneer (July 2025) and its modular successor KUKURAT (March 2026) — both preferring HTTP/3 (QUIC) for command and control, then tried to steal politically sensitive documents and expand access to Exchange mailboxes.

- Who: Government bodies in Southeast Asia, from at least July 2025. Unit 42 says the cluster dates back to March 2023 at the earliest, with government organizations in Southeast Asia as well as in South America and Europe in its sights. Named victim agencies in this wave were not disclosed.

- Exploited: Yes. The main way in was unpatched Microsoft Exchange hosts and other web servers, followed by custom and public web shells. Phishing was a secondary path. The specific vulnerabilities exploited were not disclosed.

- Fix: Patch internet-facing Exchange and web servers first, then hunt for the published shells before looking only for the RATs. There is no single CVE listed on this report.

- Stopgap: Inspect or restrict outbound UDP 443 / QUIC so HTTP/3 command channels cannot bypass TCP-centric proxies and sensors, and sessions fall back to inspectable HTTP/2 or TLS.

- Hunt: ASPXSpy, Godzilla, Bysunue.aspx, Suo5 and other shells; SYSVOL and Group Policy log-on scripts, and uncommon processes starting under a domain user SID at logon; LSASS dumps via rundll32 and comsvcs.dll (including ordinal #+000024); unexpected Exchange ApplicationImpersonation roles or PowerShell that grants FullAccess across all mailboxes; PerfectPioneer and KUKURAT behaviors such as DLL side-loading, a self-removing PsExec service, and a watchdog on the WINDOW_SEC_WATCHDOG pipe.

## What to do now

1. Patch internet-facing Exchange and web servers first, and hunt for ASPXSpy, Godzilla, Bysunue.aspx, Suo5 and other shells.
2. Inspect or restrict outbound UDP 443 / QUIC so HTTP/3 command channels cannot bypass TCP-centric proxies and sensors.
3. Audit SYSVOL and Group Policy log-on scripts, and alert when uncommon processes start under a domain user SID at logon.
4. Detect LSASS memory dumps via rundll32 and comsvcs.dll (including ordinal #+000024), and review Exchange for unexpected ApplicationImpersonation roles or PowerShell that grants FullAccess across all mailboxes.

## Contents

- `iocs.csv` / `iocs.json` - 83 indicators (71 sha256s, 9 domains, 2 IP addresses, 1 filename)
- `rules/` - 5 detections: `sigma_tgr_sta_0049_lsass_comsvcs.yml`, `sigma_tgr_sta_0049_kukurat_artifacts.yml`, `tgr_sta_0049_perfectpioneer_kukurat.yar`, `hunt_tgr_sta_0049.kql`, `hunt_tgr_sta_0049.spl`

IOCs and findings are Unit 42's research, shared for defenders. Not 2Workly research.
