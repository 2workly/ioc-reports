# Com-affiliated vishing crews pair AiTM phishing with a fake 'Google Chrome' extension

- **Published:** 2026-11-22
- **Full report:** https://2workly.com/iocs/com-vishing-aitm-phishing-fake-chrome-extension-data-theft
- **Original research:** [Unit 42](https://unit42.paloaltonetworks.com/com-affiliate-vishing-attacks/)
- **Severity:** high
- **Targeted sectors:** Financial Services, Healthcare, Legal Services
- **TLP:** CLEAR

## Summary

- What: Unit 42 ties months of vishing-driven data theft and extortion to Com-affiliated actors: Bling Libra (aka ShinyHunters), four known clusters (CL-CRI-1116, CL-CRI-1147, CL-CRI-1182, CL-CRI-1192) and two newly uncovered ones, Vortex (CL-CRI-1264) and Cinder (CL-CRI-1274). No ransomware is deployed; the stolen data itself is the leverage.

- Who: Data-rich organizations in financial services, healthcare and legal services, mostly in the US, UK and Australia, typically with distributed workforces, centralized single sign-on and heavy cloud collaboration. Healthcare overtook financial services as the most-targeted sector in September 2026.

- Exploited: No CVE; identity is the attack surface. Attackers phone employees posing as IT support and walk them onto adversary-in-the-middle pages that relay credentials and MFA approvals in real time, then enroll their own MFA device within minutes of the first sign-in.

- Fix: Move to phishing-resistant MFA (FIDO2/passkeys), tighten help-desk identity verification, allowlist browser extensions, get visibility into identity actions and alert on unauthorized data exports.

- Stopgap: Block the 56 listed lure apex domains and both IPs, and watch DNS for Cloudflare Pages redirectors matching connect-pages-{company}.pages[.]dev.

- Hunt: A sideloaded browser extension named Google Chrome (manifest versions 1.6.111 and 1.6.112) that never appeared on the Chrome Web Store, the two listed SHA-256 hashes, and Microsoft 365 access carrying python-requests/2.34.2, kiota-dotnet/1.17.1 or Microsoft.Graph.Client/6.2.0 user agents.

## What to do now

1. Move users to phishing-resistant MFA (FIDO2/passkeys) and tighten help-desk identity verification for MFA and password resets.
2. Review MFA device enrollments from the past 90 days, focusing on enrollments within minutes of a first sign-in and any device named Pixel 10a or Pixel 9 Pro XL.
3. Block the listed domains, URLs and IPs at DNS and proxy, and hunt for redirectors matching connect-pages-*.pages.dev.
4. Enforce a browser extension allowlist and remove sideloaded extensions, starting with the two listed SHA-256 hashes.

## Contents

- `iocs.csv` / `iocs.json` - 62 indicators (56 domains, 2 hashes, 2 URLs, 2 IP addresses)
- `rules/` - 5 detections: `sigma_com_vishing_aitm_lure_domains.yml`, `sigma_com_vishing_m365_scripted_access.yml`, `com_vishing_fake_chrome_extension.yar`, `hunt_com_vishing.kql`, `hunt_com_vishing.spl`

IOCs and findings are Unit 42's research, shared for defenders. Not 2Workly research.
