# 16 fake Solidity extensions took their C2 from an Ethereum contract

- **Published:** 2026-12-16
- **Full report:** https://2workly.com/iocs/16-open-vsx-solidity-extensions-ethereum-contract-c2-hunt
- **Original research:** [Unit 42 (Palo Alto Networks)](https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/)
- **Severity:** high
- **CVEs:** none
- **Targeted sectors:** Technology, Software, Cryptocurrency
- **TLP:** CLEAR

## Summary

- What: Unit 42 found 16 extensions on Open VSX impersonating the Solidity linter that Ethereum developers install. Each one lints code for real while dropping a cross-platform implant, and the Windows chain takes its payload address from an Ethereum mainnet smart contract rather than a domain (Unit 42).

- Why it holds up: the contract at 0xf8a900Db50b3331be6B768bA460BB59f3E40C344 was deployed on 14 March 2026, seven weeks before the first of the 16 was published, and SlowMist read the same contract inside juannegro.solidity in July (SlowMist).

- Same operation, new front end: two of the 16 shipped Go implants byte-identical to the SleepyDuck family, which polled its C2 from a Solana contract in 2025 and moved to an Ethereum dead drop in September 2026 (Yeeth Security).

- Do now: check extension inventories in every editor that pulls from Open VSX, hunt ~/.solidity/ and C:\Users\Public\solidity\, and look for Ethereum RPC calls from developer machines.

## What to do now

1. Inventory extensions in every editor that pulls from Open VSX (VSCodium, Cursor, TRAE, Theia) and remove the 16 IDs in the IOC table. On macOS and Linux check ~/.solidity/, ~/Library/LaunchAgents and systemd user units; on Windows check C:\Users\Public\solidity\ and HKCU Run values that launch cscript.exe.
2. Hunt editor processes spawning cscript.exe, wscript.exe or curl.exe -k, and any egress from developer endpoints to public Ethereum RPC endpoints. The stager re-reads the contract at every login, so the RPC call repeats.
3. Treat any host with a matching file, path or hash as compromised: rotate source-host tokens, cloud keys, package-publish credentials and any wallet keys on that machine, then rebuild it rather than cleaning it.
4. Pin extensions to reviewed IDs and versions where the marketplace allows it, and do not assume a removal in one registry reaches its mirrors.

## Contents

- `iocs.csv` / `iocs.json` - 37 indicators (18 arguments, 9 IP addresses, 6 sha256s, 2 filepaths, 1 domain, 1 filename)
- `rules/` - 4 detections: `openvsx-solidity-stager-cscript.yml`, `openvsx-solidity-dot-solidity-persistence.yml`, `openvsx-solidity-editor-child-process.kql`, `openvsx-solidity-files-and-run-keys.spl`

IOCs and findings are Unit 42 (Palo Alto Networks)'s research, shared for defenders. Not 2Workly research.
