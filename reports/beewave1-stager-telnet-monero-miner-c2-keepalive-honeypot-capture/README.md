# The BEEWAVE1 stager: a telnet-delivered Monero miner stager with a C2 keepalive, rewritten between sessions

- **Published:** 2026-12-06
- **Full report:** https://2workly.com/iocs/beewave1-stager-telnet-monero-miner-c2-keepalive-honeypot-capture
- **Source:** 2Workly research (own honeypot capture)
- **Severity:** medium
- **TLP:** CLEAR

## Summary

- On 6 December 2026, one of 2Workly's honeypot sensors received six telnet connections from 93.115.172.195 (AS43641, Netherlands). Three of them delivered a script. The first two of those were 70 minutes apart (05:27 and 06:37 UTC, 07:27 and 08:37 IST; IST is Israel Standard Time, UTC+2) and the third came about 91 minutes after the second (08:09 UTC, 10:09 IST). Each of the three delivered a shell script in base64 chunks, decoded it to /tmp/.a and tried to run it in the background. The script's header comment calls it "Beekeeper stage-1". We do not use that name, because it collides with unrelated legitimate software. We call the script the BEEWAVE1 stager, after the campaign code inside it.

- The script is a stager. It contains logic to pick a CPU architecture, write a cron line, run an XMRig-style miner against a pool endpoint that is already known to public threat feeds, if a binary is already on disk, and send a keepalive to a C2 on port 18443. Versions 1 and 2 do not download the miner. They expect a separate deployer to put the binary at /tmp/.bkx.

- The second session carried a changed script, and the third session repeated the second script byte for byte. Between the first two sessions the script changed: a subshell became sh -c, a POST keepalive became a GET that carries the token, and a comment that names emulated shells. Section 3 lists three explanations that fit this and says why we cannot choose between them. We do not claim the script's author reacted to our sensor in particular.

- Public records already exist for this IP. AbuseIPDB shows automated reports from other honeypot operators from 02:07 UTC the same day, including an Android Debug Bridge (ADB) vector on port 5555 and the same .bk and .bkx file names, and a truncated copy of the same telnet command sequence. As of 6 December 2026 we found no earlier public analysis of the script text.

- Later the same day the same host came back, making six connections in all: the three script deliveries above, then connections at 17:12, 18:46 and 19:57 UTC. At 17:12 UTC (19:12 IST) it connected without logging in. At 18:46 UTC (20:46 IST) it logged in as root and only tested whether a copied binary runs from /tmp. At 19:57 UTC (21:57 IST) it ran a command that fetched a third version of the script from the C2, 4,538 bytes. Section 3 describes version 3. Section 7 separates what we observed from what we infer.

- What this report adds, from static analysis of our own captures (updated 7 December 2026 with version 3):

- The full decoded stage-1 script in three versions, with a line-level diff of versions 1 and 2 and a feature table for all three.

- The pairing of the Monero wallet with the pool endpoint, the C2 endpoints (/join, /report), the token (withheld here) and the campaign code BEEWAVE1, all taken from the script text. The pool address itself was already known to public feeds (section 4).

- The two-stage design: this script is the stager, the miner and a copy of the agent arrive by another route. Third-party ADB reports suggest that route for Android devices; we did not observe it.

- The retry and version 3: what changed in the second session and in the third script version, what our sensor did and did not show the sender, and the alternative explanations.

- A fact about the C2: it answered a keepalive request from our sensor with {"ok": true}.

- Everything below is static analysis. This report was first published on 6 December 2026 and updated on 7 December 2026 to add the version 3 capture (19:57 UTC) and to correct statements that the later capture changed. We executed no sample. Originality statements use the wording "not found in public sources as of 6 December 2026" and are itemized in section 7.

## Contents

- `iocs.csv` / `iocs.json` - 14 indicators (4 URLs, 4 sha256s, 2 IP addresses, 2 filenames, 1 crypto-address, 1 argument)
- `rules/` - none: this report states that detection rules are not included, only the patterns described in the text.

This is 2Workly's own research, from captures on 2Workly honeypot sensors, shared for defenders.
