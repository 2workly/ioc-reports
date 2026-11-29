# OXLoader uses DLL hijacking to turn fake copyright notices and cracked activators into Remcos, PureRAT and Hermes infections

- **Published:** 2026-11-24
- **Full report:** https://2workly.com/iocs/oxloader-dll-hijacking-fake-copyright-notices-activators-hunt
- **Original research:** [Malwarebytes](https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families)
- **Severity:** high
- **TLP:** CLEAR

## Summary

- What: Malwarebytes reports a rise in activity from OXLoader, a loader that installs other malware. Elastic first documented it in June 2026. The payload changes by campaign: Remcos, OverLord, PureRAT, Lunex Stealer, LOLD and Hermes. New in these campaigns is DLL hijacking to decrypt and run the loader.

- Lures: ZIP files posing as complaint or copyright-infringement notices, archives named Evidence_of_Violation.zip pulled from Google Sites, and fake software activators and cracks hosted on GitLab.

- Impact: Depending on the payload, attackers can steal saved browser passwords and other data, take remote control of a Windows PC, or pull down more malware.

- Hunt: Look for executables with double extensions such as .docx.exe or .pdf.exe, legitimate programs running from a random seven-character folder under C:\ProgramData\, and a RunOnce value that launches them.

- Stopgap: Block the listed domains and the two LOLD C2 addresses, and tell users not to run anything tied to a copyright complaint or to download cracks and activators.

## What to do now

1. Block the listed domains and the two LOLD C2 IPs, and search DNS and proxy logs for earlier hits.
2. Hunt endpoints for double-extension executables, signed programs running from random seven-character folders under ProgramData, and RunOnce values that point there; isolate any match.
3. Alert on archives named Evidence_of_Violation.zip and on downloads of cracks or activators from GitLab and Google Sites.
4. Train users that a copyright complaint never requires running a file, and keep Browser Guard or equivalent web filtering on.

## Contents

- `iocs.csv` / `iocs.json` - 26 indicators (7 filenames, 5 domains, 5 URLs, 5 hashes, 2 IP addresses, 1 filepath, 1 argument)
- `rules/` - 5 detections: `sigma_oxloader_runonce_persistence.yml`, `sigma_oxloader_distribution_domains.yml`, `oxloader.yar`, `hunt_oxloader.kql`, `hunt_oxloader.spl`

IOCs and findings are Malwarebytes's research, shared for defenders. Not 2Workly research.
