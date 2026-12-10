# Cairn: AI agents breached 50+ organizations and found a zero-day

- **Published:** 2026-12-10
- **Full report:** https://2workly.com/iocs/cairn-ai-agents-50-organizations-zero-day-hunt
- **Original research:** [Zscaler ThreatLabz](https://www.zscaler.com/blogs/security-research/china-nexus-threat-actor-weaponizes-cairn-large-scale-ai-assisted-attack)
- **Severity:** high
- **CVEs:** none
- **Targeted sectors:** Government, Technology, Financial Services, Telecommunications
- **TLP:** CLEAR

## Summary

- What: Zscaler ThreatLabz says a Chinese-speaking threat actor ran Cairn, an open-source agentic offensive framework, against more than 50 organizations between September and November 2026, and exploited at least one zero-day along the way. The agent was configured with Claude Code as its harness and a model called DeepSeek-Flash-Cyber that is not publicly available.

- Who: ThreatLabz does not tie the actor to a known intrusion set. It notes TTP overlap with UNC5174, the China-linked crew behind the SNOWLIGHT dropper and the VShell RAT, both of which appear in this campaign (Sysdig).

- How: Government ministries came first, then cryptocurrency exchanges and trading bots, with remote code execution as the only accepted success condition. Documented intrusions include a semiconductor manufacturer, a Ministry of Home Affairs, a personnel management system, an immigration application, a telecom HR portal and a Power BI Report Server.

- Why now: This is the fifth Cairn case reported in about two months, after Unit 42, AWS, Gambit Security and NorForge. The framework is doing recon-to-RCE work that used to need operators, and the weaknesses it walked through were ordinary ones.

- Hunt: Two SHA256 hashes and three network indicators from Zscaler, plus Cairn controller and staging addresses from the earlier Unit 42 and AWS campaigns, are in the table below. Detection guidance covers web-server shell spawns and memfd execution.

## What to do now

1. Inventory internet-facing applications for the weaknesses named here, starting with admin APIs that skip authorization checks, upload endpoints that keep the original extension, JWT-based role grants, and Firestore or Supabase Studio instances reachable by any authenticated user.
2. Hunt web, WAF and proxy logs for the playbook: route-by-route enumeration such as /admin, /api/admin, verify-otp, .env, .git and Docker API paths, upload-then-fetch sequences within minutes, and steady probing held under two requests per second from residential proxies or Tor.
3. Treat any exposed ASP.NET machine key, including on Power BI Report Server, as compromised: rotate it and search for forged __VIEWSTATE requests in IIS logs.
4. Hunt hosts for SNOWLIGHT and VShell behaviour: a web server user running curl piped to a shell, chmod and execution out of /tmp, crontab or systemd units created by a web account, and processes running from memfd with names like [kworker/0:2].

## Contents

- `iocs.csv` / `iocs.json` - 9 indicators (6 IP addresses, 2 sha256s, 1 domain)
- `rules/` - 5 detections: `sigma_cairn_web_shell_spawn.yml`, `sigma_cairn_memfd_vshell.yml`, `cairn_snowlight_vshell.yar`, `hunt_cairn_agents.kql`, `hunt_cairn_agents.spl`

IOCs and findings are Zscaler ThreatLabz's research, shared for defenders. Not 2Workly research.
