# Eclipse and LostTrust share one build server: a ransomware crew tests implants against Defender and drives its C2 with an AI agent

- **Published:** 2026-11-26
- **Full report:** https://2workly.com/iocs/losttrust-eclipse-ransomware-defender-tested-implants-ai-driven-c2-hunt
- **Original research:** [SOCRadar](https://socradar.io/blog/losttrust-revival-eclipse-ransomware-targets-us/)
- **Severity:** high
- **CVEs:** CVE-2020-1472, CVE-2019-6340, CVE-2022-22536, CVE-2020-6287, CVE-2021-26855, CVE-2021-27065, CVE-2021-34473, CVE-2021-34523, CVE-2021-31207, CVE-2024-47769
- **Targeted sectors:** Government, Energy, Healthcare, Waste Management, Media, Telecommunications, IT Services
- **TLP:** CLEAR

## Summary

- What: SOCRadar Research found the infrastructure of a Russian-speaking ransomware crew that tests its implants against its own Microsoft Defender for Endpoint lab, and ties it to the MetaEncryptor/LostTrust extortion platform and to Eclipse ransomware.

- Who: SOCRadar links one developer and one toolkit to both brands with high confidence. Whether they are one crew or two operations buying from the same developer is still open.

- Victims: Of 17 organizations named in the operators' own material, 14 are in the United States, including a federal agency, three energy cooperatives and a healthcare provider.

- Evasion: Defender caught a side-loading build on October 16, 2026. Five days later a reworked build called back with no alert.

- AI: The C2 exposes its implant functions to a language model. In one recorded lab session, eight short instructions produced 329 tool calls.

- Hunt: Look for signed security-branded programs loading a same-named DLL from a user-writable folder, and for the callback IPs and domains in the IOC table.

## What to do now

1. Block and search for the eight IPs and seven domains in the IOC table, and hunt EDR timelines for the listed hashes and file names, after validating them in your environment.
2. Hunt for signed security-branded or system programs loading a same-named library from a user-writable folder, and for Graph or OneDrive requests from unexpected processes.
3. Alert on new outbound tunnels and unknown remote-support tools from servers, and allow-list only approved tools and relay hosts. Check Linux authorized_keys for the listed SSH key fingerprint.
4. Patch or isolate internet-facing Exchange, Drupal, SAP NetWeaver and IDURAR systems, shorten cloud refresh-token lifetimes, and check that shared providers do not reuse identical keys across sites.

## Contents

- `iocs.csv` / `iocs.json` - 36 indicators (13 sha256s, 9 domains, 8 IP addresses, 4 filenames, 2 arguments)
- `rules/` - 5 detections: `sigma_losttrust_eclipse_sideloading.yml`, `sigma_losttrust_eclipse_infrastructure.yml`, `losttrust_eclipse_tooling.yar`, `hunt_losttrust_eclipse.kql`, `hunt_losttrust_eclipse.spl`

IOCs and findings are SOCRadar's research, shared for defenders. Not 2Workly research.
