# Q-Dir and DesktopOK trojanized: official downloads plant a Python RAT

- **Published:** 2026-11-29
- **Full report:** https://2workly.com/iocs/q-dir-desktopok-trojanized-softwareok-installers-updates-python-rat-hunt
- **Original research:** [AhnLab ASEC](https://asec.ahnlab.com/en/96827/)
- **Severity:** high
- **CVEs:** none
- **Targeted sectors:** IT Services, Software, Technology
- **TLP:** CLEAR

## Summary

- What: AhnLab's ASEC team reported that installers for the free Windows tools Q-Dir and DesktopOK, served from the official SoftwareOK site, were replaced with trojanized copies that install a hidden Python remote access trojan. ASEC published the report on November 26, 2026, and BleepingComputer and The Hacker News covered it on November 27 and 28.

- Scope: Five versions are confirmed: Q-Dir 12.83.0.0, 12.84.0.0 and 12.85.0.0, and DesktopOK 12.82.0.0 and 12.85.0.0. Not every file in those versions is bad, and ASEC warns that other versions may be affected too.

- Two paths: Fresh downloads from the official page were tampered with, and so were updates of programs that were already installed.

- Trust signals fail: The genuine program inside the installer keeps its valid signature from the developer, so the app opens normally and looks clean.

- Cleanup: ASEC advises reinstalling only a hash-verified latest version, and warns that uninstalling or reinstalling does not remove a RAT that is already installed. Hunt for the Python folder, the scheduled task and the network traffic.

- Hunt: Look for a DeviceSync folder under ProgramData, a scheduled task named like Microsoft Edge that runs pythonw.exe, and traffic to mail.c1a2[.]top and 8.210.69[.]51 on port 9876.

## What to do now

1. Inventory Q-Dir and DesktopOK across your estate, including portable copies, and compare every installer against the SHA-256 on the SoftwareOK download page and the malicious hashes in the IOC table.
2. Search endpoints for the DeviceSync b2 folder under ProgramData, the MicrosoftEdge_dcntel scheduled task, pythonw.exe running py_client_dsv2.py, and 7zr.exe appearing right after an installer or update.
3. Block and alert on mail.c1a2[.]top and 8.210.69[.]51, and review proxy and DNS logs for earlier contact. Isolate any host with a hit and check it for follow-on malware and data loss.
4. Pause Q-Dir and DesktopOK updates until the developer or ASEC confirms clean builds, and prefer hash-verified installs from an internal software repository.

## Contents

- `iocs.csv` / `iocs.json` - 26 indicators (17 sha256s, 3 filenames, 3 arguments, 1 ip, 1 domain, 1 md5)
- `rules/` - 5 detections: `sigma_qdir_desktopok_rat.yml`, `sigma_qdir_desktopok_c2.yml`, `qdir_desktopok_python_rat.yar`, `hunt_qdir_desktopok.kql`, `hunt_qdir_desktopok.spl`

IOCs and findings are AhnLab ASEC's research, shared for defenders. Not 2Workly research.
