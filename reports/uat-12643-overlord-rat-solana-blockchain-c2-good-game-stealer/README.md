# UAT-12643 hides Overlord RAT C2 in Solana blockchain memos and steals with Good Game

- **Published:** 2026-11-19
- **Full report:** https://2workly.com/iocs/uat-12643-overlord-rat-solana-blockchain-c2-good-game-stealer
- **Original research:** [Cisco Talos](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/)
- **Severity:** high
- **Targeted sectors:** Finance, Cryptocurrency, Gaming
- **TLP:** CLEAR

## Summary

- What: A financially motivated cluster tracked as UAT-12643, documented by Cisco Talos. Its toolkit is the Go-based Overlord RAT, the Python Good Game infostealer and a cryptocurrency clipboard hijacker. Overlord reads an encrypted C2 address from Solana blockchain transaction memos, and it can survive a Windows "Reset this PC".

- Who: Lures point at crypto holders, gamers, finance staff and VoIP softphone users, likely in Europe. The live report is tagged Finance, Cryptocurrency and Gaming.

- Exploited: Yes. Talos found a live, internet-exposed staging server at 41.216.188.11 and recovered the payloads, the lure builders and the ports used for each service. Talos holds a North Korea-aligned link at low confidence only.

- Fix: There is no vendor patch for this activity. Reimage any Overlord-infected host from known-good media. A "Reset this PC" is not enough.

- Stopgap: Block 41.216.188.11 and hunt connections to ports 8000, 5173, 5656 and 5959. Blocking that one IP does not cut off implants that later read a new C2 address from Solana memos.

- Hunt: LNK files that launch MpCmdRun.exe -DownloadFile or certutil -urlcache; mshta.exe or msbuild.exe running from user folders; new .bat or ResetConfig.xml files under Recovery\OEM; Run values named Zoipers or MsgEdgeUpdate; the listed SHA-256 hashes, %APPDATA%\MsgEdgeUpdate.exe and the UuuRjinBZPBMIjnc mutex.

## What to do now

1. Block 41.216.188.11 at the perimeter and search firewall and proxy logs for connections to ports 8000, 5173, 5656 and 5959.
2. Search endpoints for the listed SHA-256 hashes, %APPDATA%\MsgEdgeUpdate.exe, the UuuRjinBZPBMIjnc mutex and Run values named Zoipers or MsgEdgeUpdate, and isolate any match.
3. Check C:\Recovery\OEM for unexpected .bat files or a changed ResetConfig.xml, and reimage affected machines from clean media.
4. Reset browser, Discord, gaming and wallet credentials used on any infected host and move funds to new wallets.

## Contents

- `iocs.csv` / `iocs.json` - 18 indicators (11 hashes, 3 filepaths, 2 arguments, 1 ip, 1 url)
- `rules/` - 5 detections: `sigma_uat12643_lolbin_download.yml`, `sigma_uat12643_persistence_files.yml`, `uat12643_overlord_goodgame.yar`, `hunt_uat12643.kql`, `hunt_uat12643.spl`

IOCs and findings are Cisco Talos's research, shared for defenders. Not 2Workly research.
