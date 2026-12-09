# The bendi.py Worm Locks Its Own Keys: New Internals from a 2Workly Honeypot Capture

- **Published:** 2026-12-03
- **Full report:** https://2workly.com/iocs/bendi-py-worm-locks-its-own-keys-honeypot-capture
- **Source:** 2Workly research (own honeypot capture)
- **Severity:** high
- **TLP:** CLEAR

## Summary

- On 2 December 2026, 2Workly's Cowrie honeypots captured a 40KB build of the Chinese-language SSH worm bendi.py and four companion files staged from del.sou.pp.ua. The worm family is well covered by prior public reporting (section 8 lists every reporter we found, going back to October 2025), and the build we caught was already public: networkshard published its 16-character SHA256 prefix, size and source IP on 26 May 2026. We make no claim of discovering the family or the build.

- What this report adds comes from static analysis of our own captures, cross-checked against the sources linked below:

- The "key-lock" lives inside the worm's code. bendi.py itself overwrites and immutable-locks authorized_keys with an embedded ed25519 key, both locally and on every remote victim it infects. We recovered the key from the code and matched its fingerprint, by computation, to a key we watched being planted on a second sensor the same day. Prior reports describe key-planting in this campaign but never published the key or bound any key to the worm's source.

- The installers were re-packed between April and December 2026. Our install.sh and install_tm.sh differ by hash and in details from the copies Deirdre Hennigar documented on 19 April 2026, while the Komari enrollment key stays identical.

- One Traffmonetizer token appears in both of the worm's install paths, which points to a single operator account. We did not find this token in public sources.

- The staging host was observed serving in April, May and December 2026 (one September report, Pillai, found it down), and the build reports to a Telegram bot identity that appears in no prior report.

- Everything below is static analysis. We executed no sample. Live tokens are redacted. Originality statements use the wording "not found in public sources as of 2 December 2026" and are itemized in section 10.

## Contents

- `iocs.csv` / `iocs.json` - 18 indicators (7 sha256s, 5 filepaths, 3 domains, 3 IP addresses)
- `rules/` - none: this report states that detection rules are not included, only the patterns described in the text.

This is 2Workly's own research, from captures on 2Workly honeypot sensors, shared for defenders.
