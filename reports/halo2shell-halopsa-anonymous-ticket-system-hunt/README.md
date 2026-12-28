# Halo2Shell: an anonymous ticket request that ends in SYSTEM

- **Published:** 2026-12-28
- **Full report:** https://2workly.com/iocs/halo2shell-halopsa-anonymous-ticket-system-hunt
- **Original research:** [Huntress, Field Effect and Halo Service Solutions](https://www.huntress.com/blog/halo2shell-halopsa)
- **Severity:** critical
- **CVEs:** none
- **Targeted sectors:** Technology, Managed Service Providers, Professional Services, Financial Services, Government
- **TLP:** CLEAR

## Summary

- What: On 27 December 2026 at 20:35 UTC, independent researcher Sean Bales published Halo2Shell, a working exploit chain that carries a self-hosted HaloPSA server from an anonymous HTTP request to code execution as NT AUTHORITY\SYSTEM. He demonstrated it against HaloPSA 2.250.112 with database version 2250 and rates it 9.8. No CVE has been assigned and Halo has published no affected-version list.

- How: An anonymous POST to /api/Tickets carrying HaloPSA's Slack-import flags is treated as trusted, and a caller-supplied sqllookup runs SQL as the application pool's database login. That access mints an administrator API application named HALOPSA-OP-*, stages files in email storage, and uses an email template preview rendered by the bundled wkhtmltoimage.exe to launch cmd.exe and PowerShell. The app pool's SeImpersonatePrivilege takes it to SYSTEM and a reverse shell on TCP 4444.

- Vendor response: Halo put WAF rules in front of its hosted platform at about 21:10 UTC, took every hosted instance offline at 22:37 UTC, patched and restored them by 06:25 UTC on 28 December, and uploaded fixed files for self-hosted customers without naming a version. It has confirmed that some of the researcher's later findings are valid.

- Exposure: Self-hosted deployments are the open risk. Field Effect's advice is to treat every one of them as vulnerable until a version range exists. Huntress identified about 56 servers in its own customer base that likely run HaloPSA and warned those partners. Neither Huntress nor Halo's firewall review has seen exploitation.

- Stopgap: Install Halo's fixed files. Until then block POST requests to /api/tickets and /api/kbarticle/vote at a WAF or take the server offline, and hunt for API applications named HALOPSA-OP-*, wkhtmltoimage.exe children, and staged r-*.ps1 files under Attachments\SentItems.

## What to do now

1. Self-hosted: install the fixed files Halo uploaded for on-premises customers, confirm the build under ? > About, and treat the instance as vulnerable until Halo publishes a version range. Hosted: confirm the instance is back and re-test anonymous portals and integrations, because Halo said it would disable anonymous access and unauthenticated functions.
2. Until patched: block POST requests to /api/tickets and /api/kbarticle/vote at a WAF, check that the rule blocks rather than logs, and keep the application server unreachable except through the WAF. These are pattern matches, so a modified exploit can walk around them.
3. Preserve and review: snapshot the server and copy IIS, application, database and endpoint logs before any cleanup. Look for API applications named HALOPSA-OP-*, unexpected administrator password resets, wkhtmltoimage.exe spawning cmd.exe or PowerShell, and r-*.ps1 or h-*.exe files under Attachments\SentItems.
4. If you find signs: isolate the server, rebuild where code execution is confirmed, and rotate every secret it held, Microsoft 365, RMM, documentation and payment integrations included, then review those platforms for activity you did not start.

## Contents

- `iocs.csv` / `iocs.json` - 15 indicators (7 arguments, 5 filepaths, 3 filenames)
- `rules/` - 4 detections: `sigma_halopsa_renderer_child_process.yml`, `sigma_halopsa_sentitems_powershell.yml`, `hunt_halopsa_renderer.kql`, `hunt_halopsa_renderer.spl`

IOCs and findings are Huntress, Field Effect and Halo Service Solutions's research, shared for defenders. Not 2Workly research.
