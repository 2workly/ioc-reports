# Mirai-variant loader targeting routers and embedded Linux: 15 architectures, still active

- **Published:** 2026-11-30
- **Full report:** https://2workly.com/iocs/mirai-net-bot-dropper-honeypot-capture-15-architectures-hunt
- **Source:** 2Workly research (own honeypot capture)
- **Severity:** high
- **Targeted sectors:** Technology, Telecommunications, IT Services
- **TLP:** CLEAR

## Summary

- What: On November 29, 2026, a sensor in 2Workly's own honeypot network caught a live Mirai-variant botnet loader: a 3,241-byte shell script, SHA-256 39be6853...10b96, delivered over Telnet, quarantined before it could run.

- Data source: All findings come from 2Workly's own honeypot network and passive public sources. No production systems were involved.

- Confidence: Moderate to high. The capture, timings and script content are first-hand; the Mirai-variant classification and the DDoS purpose are assessments based on the fingerprint command, the credential list and public classifications.

- The hit: One source address, 160.119.66.206, opened 15 Telnet connections in five seconds, logged in with factory router credentials, fingerprinted the device with /bin/busybox BOTNET and dropped the script.

- The loader: It pulls a `net.<architecture>` binary over plain HTTP from /bins/ on the same server, covering 15 CPU architectures, from x86_64 to MIPS, ARM, PowerPC and SPARC. Routers, cameras and embedded Linux are the targets.

- Not new, still alive: The same loader and server appear in public honeypot write-ups from September and October 2026. Our capture is independent, first-party confirmation that the operation is still running today.

- Hunt: Block 160.119.66.206, look for net_bot and net_http.sh, and find any device that still answers Telnet with default credentials.

## What to do now

1. Block 160.119.66.206 inbound and outbound at the perimeter, and alert on any HTTP request whose path contains /bins/net. in proxy, firewall and DNS logs.
2. Hunt Linux and embedded estates for net_bot and net_http.sh, for executables launched from /tmp or /var/run, and for the string BOTNET in shell and audit logs.
3. Find every device answering Telnet or SSH with factory credentials, starting with the pairs above, and change the passwords or turn the service off.
4. Review outbound traffic from IoT and OT segments for connections a device has no reason to make; a camera or router that initiates HTTP to a foreign hosting range is already a finding.

## Contents

- `iocs.csv` / `iocs.json` - 8 indicators (3 filenames, 2 URLs, 1 sha256, 1 ip, 1 argument)
- `rules/` - 6 detections: `sigma_netbot_loader.yml`, `sigma_netbot_c2.yml`, `mirai_netbot_loader.yar`, `hunt_netbot_loader.kql`, `hunt_netbot_loader.spl`, `suricata_netbot_server.rules`

This is 2Workly's own research, from captures on 2Workly honeypot sensors, shared for defenders.
