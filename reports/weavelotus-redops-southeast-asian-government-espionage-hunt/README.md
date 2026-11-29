# RedOps: WeaveLotus breaches Thai and Philippine government networks

- **Published:** 2026-11-27
- **Full report:** https://2workly.com/iocs/weavelotus-redops-southeast-asian-government-espionage-hunt
- **Original research:** [SOCRadar](https://socradar.io/blog/redops-weavelotus-southeast-asian-governments/)
- **Severity:** high
- **CVEs:** CVE-2024-36401, CVE-2021-42235
- **Targeted sectors:** Government, Defense, Legislative
- **TLP:** CLEAR

## Summary

- What: SOCRadar Research documented RedOps, an espionage campaign run in August and September 2026 against military, government and legislative bodies in Thailand and the Philippines, with reconnaissance against more than 30 Indonesian organizations.

- Who: SOCRadar tracks the actor as WeaveLotus and assesses with moderate confidence that it is Vietnam-sponsored. A direct link to OceanLotus (APT32) is rated low confidence.

- Exploited: Exposed open-source web applications: GeoServer (CVE-2024-36401), osTicket (CVE-2021-42235), JasperReports with default credentials and a Laravel app running in debug mode.

- Taken: 19 GB of documents from a Thai legislative environment, 31,418 files from a Thai military organization and 349,782 records from a Thai government application.

- Fix: Patch GeoServer and osTicket, remove default credentials and turn off debug mode on production web apps.

- Hunt: Look for reverse SSH tunnels over port 443, a database server spawning PowerShell, bulk uploads to the three IPs in the IOC table, and the listed script hashes.

## What to do now

1. Block and search for the three IPs in the IOC table, and hunt EDR and file telemetry for the listed script hashes, after validating them in your environment.
2. Patch internet-facing GeoServer and osTicket, remove default credentials such as jasperadmin on JasperReports, and turn off debug mode on production Laravel apps.
3. Alert on outbound SSH tunnels over port 443, SOCKS proxies, and database servers that spawn PowerShell or run xp_cmdshell.
4. Restrict anonymous read access to internal APIs and file services, watch for password spraying and token requests against identity platforms, and review third-party access between agencies.

## Contents

- `iocs.csv` / `iocs.json` - 21 indicators (16 sha256s, 3 IP addresses, 1 argument, 1 filename)
- `rules/` - 5 detections: `sigma_weavelotus_redops_sql_powershell.yml`, `sigma_weavelotus_redops_infrastructure.yml`, `weavelotus_redops_tooling.yar`, `hunt_weavelotus_redops.kql`, `hunt_weavelotus_redops.spl`

IOCs and findings are SOCRadar's research, shared for defenders. Not 2Workly research.
