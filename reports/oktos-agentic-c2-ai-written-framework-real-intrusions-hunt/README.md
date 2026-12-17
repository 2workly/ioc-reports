# Oktos: an AI-written C2 framework is now running real intrusions

- **Published:** 2026-12-17
- **Full report:** https://2workly.com/iocs/oktos-agentic-c2-ai-written-framework-real-intrusions-hunt
- **Original research:** [SOCRadar Threat Research Unit (STRU)](https://socradar.io/blog/oktos-agentic-c2-framework/)
- **Severity:** high
- **CVEs:** none
- **Targeted sectors:** Financial Services, Retail, Gambling
- **TLP:** CLEAR

## Summary

- What: SOCRadar's threat research unit says Oktos, a post-exploitation C2 framework whose author says it was written entirely by AI, is running real intrusions: payment gateways in Indonesia, and more than 60 e-commerce and gambling sites.

- Why the default profile matters: Windows sessions execute as Beacon Object Files inside the agent process, so most commands create no child process, and listeners can ride Alibaba Cloud OSS, Tencent Cloud COS, Redis or RabbitMQ, where domain reputation does not apply.

- What the framework itself adds: its changelog, as CN-SEC's September write-up reads it, starts collecting credentials from browsers, admin tools and AI agents in 0.1.4, so the API keys of the agents a company runs are now loot.

- Exposure: 67 Oktos teamservers were internet-facing from early August, most of them on the default port 8080 that the project ships with, hosted in China, Hong Kong and the United States.

## What to do now

1. Sweep internet-facing hosts for the console: HTTP title 'Oktos · Adaptive Offensive Intelligence.', favicon MurmurHash3 128846438 or favicon SHA-256 19931731ea35d1d1b5724e26062aa67ad4ee59ac4242e14c1e7315e70a92ed08, and check port 8080 on anything you did not expect to expose a C2.
2. Hunt the default beacon in proxy and web logs: POST to /v1/init, /auth or /login from a new host, then repeated GETs to /v1/status, /favicon.ico, /static/logo.png or /jquery-3.3.1.min.js with a numeric timestamp and a four-character cb parameter, with https://www.google.com/ as the referrer and the hostname in a SESSID cookie.
3. On web servers, alert on the IIS worker process spawning cmd.exe, powershell.exe or curl.exe, and on new .aspx files appearing in a web root outside a deployment window. That is how both campaigns delivered the agents.
4. Rotate credentials that a compromised web server could reach, including the API keys and tokens of AI agents and admin tooling, since 0.1.4 of the framework collects them.

## Contents

- `iocs.csv` / `iocs.json` - 12 indicators (6 sha256s, 6 arguments)
- `rules/` - 4 detections: `oktos-default-beacon-proxy.yml`, `iis-worker-spawns-shell.yml`, `oktos-iis-delivery.kql`, `oktos-web-server-egress.spl`

IOCs and findings are SOCRadar Threat Research Unit (STRU)'s research, shared for defenders. Not 2Workly research.
