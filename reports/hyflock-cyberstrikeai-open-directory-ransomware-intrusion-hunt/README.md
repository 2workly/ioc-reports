# Hyflock's operator left the AI platform open: 1,000 scripts and 420 TB deleted

- **Published:** 2026-12-31
- **Full report:** https://2workly.com/iocs/hyflock-cyberstrikeai-open-directory-ransomware-intrusion-hunt
- **Original research:** [Ransom-ISAC](https://ransom-isac.org/blog/hyflock-behind-the-mask)
- **Severity:** critical
- **CVEs:** none
- **Targeted sectors:** Government, Energy, Manufacturing
- **TLP:** CLEAR

## Summary

- What: An open directory on 46.151.182[.]234 turned out to be the working folder of a CyberStrikeAI project, an AI attack platform, and it was still in use while Ransom-ISAC read it. The folder held 2,973 entries: a Hyflock encryptor built for one victim, about 1,000 attack scripts from a single week, and the operator's own notes and playbooks. Ransom-ISAC published the reconstruction on 30 December.

- Why it matters: This is the first public view of an AI-driven ransomware intrusion end to end, from the first VPN sign-in to the ransom note on a printer, and it is also a record of how much of it failed. The operator deleted about 420 TB of storage before running the encryptor, killed Defender with a vulnerable K7 driver, and still reached no encrypted file in the logs.

- The caution: Victims appear only as codes, and the damage has not been independently verified. The nine killchain stages are capability and intent read from the operator's files; a stage in the folder does not prove it worked on every host. The language in the files points to a Chinese-speaking team behind a Russian-language brand, and that is an assessment, not an attribution.

## What to do now

1. Put MFA on the SSL-VPN and delete accounts that no longer log in; this intrusion started with a working VPN account signed in through Tor, and the same session copied the domain passwords.
2. Separate the storage arrays from the domain. The deletion script used Dell SMcli.exe with an array password reachable from a domain account, and it removed a volume that held live file shares.
3. Alert on any load of K7RKScan.sys or a new kernel driver service outside the antivirus install path, and treat a stopped security agent as a possible intrusion rather than a licensing problem.
4. Hunt for rclone, AzCopy or similar bulk uploads from server accounts to storage you do not own, and for PrintFix-named MSIs or C:\Users\Public\sy.bat on endpoints.

## Contents

- `iocs.csv` / `iocs.json` - 19 indicators (6 filenames, 4 ips, 4 urls, 3 hashs, 1 domain, 1 filepath)
- `rules/` - 5 detections: `sigma_hyflock_k7_driver.yml`, `sigma_hyflock_defender_policy.yml`, `hunt_hyflock_bulk_exfil.kql`, `hunt_hyflock_encryptor_push.spl`, `hyflock_encryptor.yar`

IOCs and findings are Ransom-ISAC's research, shared for defenders. Not 2Workly research.
