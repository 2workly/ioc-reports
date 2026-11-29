# ROMULUS ClickFix lures hide the CNCMachineRMS RAT behind a signed Stardock tool

- **Published:** 2026-11-21
- **Full report:** https://2workly.com/iocs/romulus-clickfix-cncmachinerms-rat-stardock-dll-sideloading
- **Original research:** [Blackpoint Cyber](https://blackpointcyber.com/blog/romulus-cncmachinerms/)
- **Severity:** high
- **TLP:** CLEAR

## Summary

Since late September 2026, the ROMULUS ClickFix delivery service has been pushing fake software installers that end in a full remote access trojan. Blackpoint Cyber's Adversary Pursuit Group has now named that trojan: CNCMachineRMS, a RAT first documented by LevelBlue SpiderLabs in a separate chain. The Stardock variant below is one of several installer disguises.

- What: A fake "verification" prompt makes the user paste a PowerShell command. It pulls an MSI, strips its Mark of the Web and installs it silently, and a signed Stardock program then loads a tampered DLL that unpacks the RAT in memory.

- Who: Business and MSP endpoints where users can run PowerShell and install software. No sector targeting is reported.

- Exploited: No software flaw. The chain relies on user execution through copy and paste and on DLL sideloading from a user-writable folder.

- Fix: Restrict software installs and execution from user-writable paths and train staff that no real CAPTCHA asks them to run a command.

- Stopgap: Block the nine C2 IP addresses and the two cloubflare look-alike domains in the IOC table.

- Hunt: Look for a folder named Stardock Smart DeElevation Tool under %LOCALAPPDATA%\Programs, a Run value or scheduled task with that name, and the file I++u.dll.

## What to do now

1. Block the nine ROMULUS C2 IP addresses and the cloubflare.top and cloubflare.net domains, and search proxy, firewall and DNS logs for past contact.
2. Hunt endpoints for %LOCALAPPDATA%\Programs\Stardock Smart DeElevation Tool, I++u.dll, Build.dat and the listed SHA-256 hashes, and isolate any host that matches.
3. On affected hosts, remove the Stardock DeElevation Tool Run value and scheduled task together, then reimage, because the RAT recreates each one within minutes.
4. Restrict PowerShell and MSI installs from user-writable paths, alert on non-browser DNS over HTTPS, and teach users that no CAPTCHA ever asks them to paste a command.

## Contents

- `iocs.csv` / `iocs.json` - 28 indicators (10 hashes, 9 IP addresses, 2 filepaths, 2 arguments, 2 domains, 2 URLs, 1 filename)
- `rules/` - 5 detections: `sigma_romulus_clickfix_msi_persistence.yml`, `sigma_romulus_stardock_dll_sideload.yml`, `romulus_cncmachinerms.yar`, `hunt_romulus_cncmachinerms.kql`, `hunt_romulus_cncmachinerms.spl`

IOCs and findings are Blackpoint Cyber's research, shared for defenders. Not 2Workly research.
