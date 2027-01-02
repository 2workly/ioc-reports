<p align="center">
  <img src="assets/logo.png" width="140" alt="2Workly">
</p>

# 2Workly IOC & Detection Rules

Machine-readable indicators of compromise and detection rules from [2Workly](https://2workly.com)'s IOC/IR reports, published at [2workly.com/iocs](https://2workly.com/iocs).

Each report distills public vendor research into a structured indicator set and five ready-to-test detections: two Sigma rules, one YARA rule, one KQL query (Microsoft Sentinel / Defender) and one Splunk SPL query. The underlying research belongs to the publishing vendor, credited in every report folder. Reports built from 2Workly's own honeypot captures are labeled 2Workly research.

## Repository layout

```
reports/<report-slug>/
  README.md    summary, severity, CVEs, targeted sectors, response steps
  iocs.csv     indicators (type, value, description, TLP, source)
  iocs.json    same data in JSON
  rules/       Sigma (.yml), YARA (.yar), KQL (.kql), Splunk SPL (.spl)
```

Report folders are named after their URL slug on 2workly.com, so the full analysis for any folder is one click away: `https://2workly.com/iocs/<report-slug>`.

## Reports

| Published | Report | Original research | IOCs | Rules |
| --- | --- | --- | --- | --- |
| 2027-01-02 | [ProjectDiscovery's own AI agents signed a credential stealer into Nuclei](reports/projectdiscovery-ai-agents-nuclei-templates-signed-credential-stealer-hunt/) | [SafeDep Threat Intel, StepSecurity and ProjectDiscovery](https://safedep.io/blog/projectdiscovery-supply-chain-attack-nuclei-templates) | 12 | 5 |
| 2027-01-01 | [Attackers built an iOS 27 exploit kit on live visitors](reports/d0wnp0ur-ios-27-exploit-kit-safari-cookie-theft-hunt/) | [iVerify Threat Intelligence, with Report URI](https://www.iverify.com/blog/attackers-build-d0wnp0ur-ios-27-exploit-kit) | 10 | 5 |
| 2026-12-31 | [Hyflock's operator left the AI platform open: 1,000 scripts and 420 TB deleted](reports/hyflock-cyberstrikeai-open-directory-ransomware-intrusion-hunt/) | [Ransom-ISAC](https://ransom-isac.org/blog/hyflock-behind-the-mask) | 19 | 5 |
| 2026-12-30 | [The iPhone stealer that reads its C2 servers from a logo's pixels](reports/p7-iphone-stealer-c2-servers-hidden-in-brand-logo-pixels-hunt/) | [iVerify Threat Intelligence, with Report URI](https://www.iverify.com/blog/iphone-stealer-hides-server-list-nike-facebook-telegram-logos) | 89 | 5 |
| 2026-12-29 | [One upload ran code on Ansible Galaxy and exposed its secrets](reports/ansible-galaxy-import-worker-code-execution-registry-secrets-hunt/) | [Lava Security, StepSecurity and the Ansible Community](https://lava.security/blog/ansible-galaxy-zero-day-breach) | 23 | 5 |
| 2026-12-28 | [Halo2Shell: an anonymous ticket request that ends in SYSTEM](reports/halo2shell-halopsa-anonymous-ticket-system-hunt/) | [Huntress, Field Effect and Halo Service Solutions](https://www.huntress.com/blog/halo2shell-halopsa) | 15 | 4 |
| 2026-12-25 | [Adoptium's leaked signing key re-signed a Temurin download link](reports/adoptium-temurin-signing-key-leak-marketplace-listing-hunt/) | [SafeDep, StepSecurity and Eclipse Adoptium](https://safedep.io/blog/adoptium-ci-secrets) | 23 | 4 |
| 2026-12-23 | [Storm-3429 walked into Microsoft 365 through Ivanti integrations](reports/storm-3429-ivanti-itsm-integrations-microsoft-365-graph-mailbox-hunt/) | [Microsoft Security Research and Ivanti](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/) | 26 | 5 |
| 2026-12-18 | [NemesIIS week one: 26 million attempts and a backdoor that survives the patch](reports/nemesiis-week-one-26-million-attempts-backdoor-survives-patch-hunt/) | [ESET Research, ANY.RUN and N-able](https://www.eset.com/blog/en/research/iis-servers-siege-week-nemesiis-exploitation/) | 23 | 5 |
| 2026-12-17 | [Oktos: an AI-written C2 framework is now running real intrusions](reports/oktos-agentic-c2-ai-written-framework-real-intrusions-hunt/) | [SOCRadar Threat Research Unit (STRU)](https://socradar.io/blog/oktos-agentic-c2-framework/) | 12 | 4 |
| 2026-12-16 | [16 fake Solidity extensions took their C2 from an Ethereum contract](reports/16-open-vsx-solidity-extensions-ethereum-contract-c2-hunt/) | [Unit 42 (Palo Alto Networks)](https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/) | 37 | 4 |
| 2026-12-13 | [NemesIIS operator #2: a fileless loader on 532 IIS servers and AI-assisted intrusion](reports/nemesiis-operator-2-fileless-loader-532-servers-artex-hunt/) | [SOCRadar](https://socradar.io/blog/global-nemesiis-pandemic/) | 26 | 4 |
| 2026-12-11 | [PLUME CASTLE: a NetScaler bootkit that outlives the firmware](reports/plume-castle-netscaler-bootkit-flashhill-coldstart-hunt/) | [Google Threat Intelligence Group (GTIG) and Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework) | 13 | 5 |
| 2026-12-10 | [Cairn: AI agents breached 50+ organizations and found a zero-day](reports/cairn-ai-agents-50-organizations-zero-day-hunt/) | [Zscaler ThreatLabz](https://www.zscaler.com/blogs/security-research/china-nexus-threat-actor-weaponizes-cairn-large-scale-ai-assisted-attack) | 9 | 5 |
| 2026-12-09 | [NemesIIS: one HTTP request to code execution on unpatched IIS](reports/nemesiis-cve-2026-142748-iis-aspnet-rce-hunt/) | [Searchlight Cyber](https://www.slcyber.io/research/nemesiis) | 14 | 4 |
| 2026-12-06 | [The BEEWAVE1 stager: a telnet-delivered Monero miner stager with a C2 keepalive, rewritten between sessions](reports/beewave1-stager-telnet-monero-miner-c2-keepalive-honeypot-capture/) | [2Workly research](https://2workly.com/iocs/beewave1-stager-telnet-monero-miner-c2-keepalive-honeypot-capture) | 14 | 0 |
| 2026-12-03 | [The bendi.py Worm Locks Its Own Keys: New Internals from a 2Workly Honeypot Capture](reports/bendi-py-worm-locks-its-own-keys-honeypot-capture/) | [2Workly research](https://2workly.com/iocs/bendi-py-worm-locks-its-own-keys-honeypot-capture) | 18 | 0 |
| 2026-11-30 | [Mirai-variant loader targeting routers and embedded Linux: 15 architectures, still active](reports/mirai-net-bot-dropper-honeypot-capture-15-architectures-hunt/) | [2Workly research](https://2workly.com/iocs/mirai-net-bot-dropper-honeypot-capture-15-architectures-hunt) | 8 | 6 |
| 2026-11-29 | [Q-Dir and DesktopOK trojanized: official downloads plant a Python RAT](reports/q-dir-desktopok-trojanized-softwareok-installers-updates-python-rat-hunt/) | [AhnLab ASEC](https://asec.ahnlab.com/en/96827/) | 26 | 5 |
| 2026-11-28 | [BabidiGhost hands 1,093 Metabase servers to a jailbroken AI agent](reports/babidighost-second-server-ai-agent-1093-metabase-takeovers-hunt/) | [SOCRadar](https://socradar.io/blog/babidighost-metabase-takeovers/) | 66 | 5 |
| 2026-11-27 | [RedOps: WeaveLotus breaches Thai and Philippine government networks](reports/weavelotus-redops-southeast-asian-government-espionage-hunt/) | [SOCRadar](https://socradar.io/blog/redops-weavelotus-southeast-asian-governments/) | 21 | 5 |
| 2026-11-26 | [Eclipse and LostTrust share one build server: a ransomware crew tests implants against Defender and drives its C2 with an AI agent](reports/losttrust-eclipse-ransomware-defender-tested-implants-ai-driven-c2-hunt/) | [SOCRadar](https://socradar.io/blog/losttrust-revival-eclipse-ransomware-targets-us/) | 36 | 5 |
| 2026-11-25 | [ARMORY CASTLE turns a vCenter zero-day into Golden SAML access, ESXi root and a stolen NTDS.dit](reports/armory-castle-bonesaw-vcenter-cve-2026-123890-zero-day-hunt/) | [Google Threat Intelligence Group (GTIG) and Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/armory-castle-exploits-vsphere/) | 17 | 5 |
| 2026-11-25 | [Optimizely supply-chain hit: injected JavaScript swaps crypto wallets, skims cards and probes iPhones for exploits](reports/optimizely-projectjs-injection-wallet-swapper-card-skimmer-ios-exploits-hunt/) | [Zscaler](https://www.zscaler.com/blogs/security-research/attackers-exploit-optimizely-flaw-inject-malicious-javascript) | 32 | 5 |
| 2026-11-24 | [OXLoader uses DLL hijacking to turn fake copyright notices and cracked activators into Remcos, PureRAT and Hermes infections](reports/oxloader-dll-hijacking-fake-copyright-notices-activators-hunt/) | [Malwarebytes](https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families) | 26 | 5 |
| 2026-11-23 | [Turla's Cereal hides inside Exchange: proxy-DLL loaders, a silent listener and how to hunt them](reports/turla-cereal-exchange-proxy-dll-loaders-hunt/) | [ReversingLabs](https://www.reversinglabs.com/blog/inside-turlas-cereal-12-exchange-loaders-older-traces-and-new-ways-to-hunt) | 33 | 5 |
| 2026-11-22 | [Com-affiliated vishing crews pair AiTM phishing with a fake 'Google Chrome' extension](reports/com-vishing-aitm-phishing-fake-chrome-extension-data-theft/) | [Unit 42](https://unit42.paloaltonetworks.com/com-affiliate-vishing-attacks/) | 62 | 5 |
| 2026-11-21 | [ROMULUS ClickFix lures hide the CNCMachineRMS RAT behind a signed Stardock tool](reports/romulus-clickfix-cncmachinerms-rat-stardock-dll-sideloading/) | [Blackpoint Cyber](https://blackpointcyber.com/blog/romulus-cncmachinerms/) | 28 | 5 |
| 2026-11-20 | [BabidiGhost turns a jailbroken AI agent on European banks, insurers and town halls](reports/babidighost-jailbroken-ai-agent-european-banks-insurers-municipalities/) | [SOCRadar](https://socradar.io/blog/babidighost-ai-augmented-cybercrime/) | 14 | 5 |
| 2026-11-19 | [UAT-12643 hides Overlord RAT C2 in Solana blockchain memos and steals with Good Game](reports/uat-12643-overlord-rat-solana-blockchain-c2-good-game-stealer/) | [Cisco Talos](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) | 18 | 5 |
| 2026-11-18 | [AuditTeam's OpsAgent framework disguises ransomware extortion as a paid security audit](reports/auditteam-opsagent-ransomware-disguised-as-security-audit/) | [Kaspersky](https://securelist.com/auditteam-opsagent-forced-audit/122031/) | 18 | 5 |
| 2026-11-17 | [MSP ScreenConnect Servers Targeted in Month-Long Campaign](reports/msp-screenconnect-servers-targeted-in-month-long-c-kr00y2/) | [Huntress](https://www.huntress.com/blog/cve-2026-84869-screenconnect-technician-exploitation) | 46 | 5 |
| 2026-11-17 | [TGR-STA-0049 deploys PerfectPioneer and KUKURAT RATs against Southeast Asian governments](reports/tgr-sta-0049-perfectpioneer-kukurat/) | [Unit 42](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/) | 83 | 5 |

## Usage

- Sigma rules use generic `logsource` categories. Translate them to your pipeline with `sigmac` or your SIEM's importer and check field names against your log schema.
- KQL queries target Microsoft Sentinel / Defender advanced hunting tables.
- YARA rules match on hashes and strings taken from the vendor's reporting; scan disk or memory as appropriate.
- All detections are hunting starting points. Test in a lab before any production deployment, and tune thresholds to your environment.
- Indicator values in the CSV/JSON files are not defanged, so tooling can ingest them directly. Treat them as hostile: do not browse to them.

## Traffic Light Protocol

All indicators and detection rules in this repository are **TLP:CLEAR**. Disclosure is not limited. Sources may use the information without restriction, subject to copyright rules in the license section below.

## License

- **IOC data** (`iocs.csv`, `iocs.json`): [CC0 1.0 Universal](LICENSE-CC0-1.0.txt). Public domain dedication; no attribution required. Indicators are observed facts, and they spread furthest with zero friction.
- **Detection rules** (`rules/`): [MIT License](LICENSE-MIT.txt), copyright 2Workly. Permissive, and the author line stays attached when rules are reused or upstreamed (e.g. into SigmaHQ).

## About 2Workly

[2Workly](https://2workly.com) is a cyber threat intelligence and incident response company. New IOC/IR reports are published at [2workly.com/iocs](https://2workly.com/iocs). Contact: contact@2workly.com
