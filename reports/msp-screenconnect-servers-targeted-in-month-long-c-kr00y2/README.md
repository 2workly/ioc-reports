# MSP ScreenConnect Servers Targeted in Month-Long Campaign

- **Published:** 2026-11-17
- **Full report:** https://2workly.com/iocs/msp-screenconnect-servers-targeted-in-month-long-c-kr00y2
- **Original research:** [Huntress](https://www.huntress.com/blog/cve-2026-84869-screenconnect-technician-exploitation)
- **Severity:** critical
- **CVEs:** CVE-2026-84869
- **Targeted sectors:** Managed Service Providers
- **TLP:** CLEAR

## Summary

- What: A client-side authorization flaw in ConnectWise ScreenConnect, CVE-2026-84869, lets a session guest push a file to a technician's machine and have the host client run it with no prompt, including with elevated rights. Huntress tied a month-long spray against MSP servers to this bug, culminating in a confirmed workstation takeover.

- Who: Technicians connecting to MSP ScreenConnect servers. A technician workstation usually holds RMM consoles, saved credentials and a path into every customer, so one join can expose far more than a single machine.

- Exploited: Yes. ConnectWise disclosed the CVE on 8 September 2026, rating it 9.9 on CVSS, and CISA added it to the Known Exploited Vulnerabilities catalog on 11 September. Between 20 October and 16 November, Huntress counted about 688,000 guest "run file" requests against 42 MSP servers from 29 source addresses. On 12 November a technician joined, and within about nine seconds a rogue ScreenConnect client was calling home to masterdarky.com.

- Fix: Update every technician's ScreenConnect host client and the Access agents ConnectWise lists to 26.6.5 or later. Updating the server alone does not fix this flaw.

- Stopgap: Until you can patch, remove the TransferFiles permission from roles and session groups, as ConnectWise recommends.

- Hunt: In a copy of the server's Session.db, guest-originated RanFiles or SentFiles events that overlap an open host connection, especially update*.bat, marker.txt and paths containing ../. On technician machines: wclient_ folders under LocalAppData, wupdate_ MSIs in Temp, unexpected Startup scripts, and ScreenConnect clients pointing at relays you do not own, often on port 8041.

## What to do now

1. Update every technician ScreenConnect host client and listed Access agents to 26.6.5 or later; updating the server alone does not fix this flaw.
2. Until you can patch, remove the TransferFiles permission from roles and session groups.
3. In a copy of the server's Session.db, hunt guest-originated RanFiles or SentFiles events that overlap an open host connection, especially update*.bat, marker.txt and paths containing ../.
4. On technician machines, hunt wclient_ folders under LocalAppData, wupdate_ MSIs in Temp, unexpected Startup scripts, and ScreenConnect clients pointing at relays you do not own (often port 8041). Isolate any confirmed hit and rotate every credential reachable from that workstation.

## Contents

- `iocs.csv` / `iocs.json` - 46 indicators (33 IP addresses, 6 filenames, 3 filepaths, 1 domain, 1 url, 1 sha256, 1 argument)
- `rules/` - 5 detections: `sigma_screenconnect_cve_2026_84869_chain.yml`, `sigma_screenconnect_cve_2026_84869_network.yml`, `screenconnect_cve_2026_84869.yar`, `hunt_screenconnect_cve_2026_84869.kql`, `hunt_screenconnect_cve_2026_84869.spl`

IOCs and findings are Huntress's research, shared for defenders. Not 2Workly research.
