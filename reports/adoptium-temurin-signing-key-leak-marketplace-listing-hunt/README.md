# Adoptium's leaked signing key re-signed a Temurin download link

- **Published:** 2026-12-25
- **Full report:** https://2workly.com/iocs/adoptium-temurin-signing-key-leak-marketplace-listing-hunt
- **Original research:** [SafeDep, StepSecurity and Eclipse Adoptium](https://safedep.io/blog/adoptium-ci-secrets)
- **Severity:** high
- **CVEs:** none
- **Targeted sectors:** Technology, Software, Financial Services, Government, Manufacturing
- **TLP:** CLEAR

## Summary

- What: Two Adoptium bot accounts pushed 61 commits, reverts included, to 11 Eclipse Temurin repositories on 24 December and printed CI secrets into public GitHub Actions logs as lists of decimal numbers, a form GitHub's log masking does not recognise. One of the leaked secrets was TEMURIN_RSA_PRIVATE, the key that signs Adoptium's marketplace listings.

- Who: Unattributed. Four commit messages on api.adoptium.net refer to a penetration test and one says "authorized pentest". Neither Adoptium nor the Eclipse Foundation has confirmed that claim, and nobody has said how the two bot accounts were taken over.

- What it reached: The marketplace key was used to re-sign a Temurin 17 Linux x64 listing whose download link pointed at a dnslog.cn host for four minutes and ten seconds. A workflow pushed to the production branch of api.adoptium.net signed in to Adoptium's Azure subscription with Contributor rights and printed live tokens. Fifteen direct pushes to the repository Jenkins runs from tried for the GPG key that signs Temurin releases.

- Not established: No changed Temurin release file, no change in the package indexes, no confirmed fetch of the altered link, and no word on whether Jenkins ran the Groovy probes, because its logs are not public.

- Fix: Adoptium rotated every affected secret, took its API offline at 19:10 UTC on 24 December and restored it within hours; its test-results service is still down and there is no all-clear on build and release integrity. Pause apt installs from packages.adoptium.net, block dnslog.cn, and turn on signature checks in setup-java.

## What to do now

1. Pause new installs and upgrades from packages.adoptium.net, including adoptium-ca-certificates, until Adoptium confirms rotation and a repository review. Keep gpgcheck=1 on rpm and set pkg_gpgcheck=1 for the repository on zypper.
2. Verify any Temurin archive you fetched on or after 24 December against the release's GPG signature from fingerprint 3B04 D753 C905 0D9A 5D34 3F39 843C 48A5 65F8 F04B and its .sha256.txt file. Search DNS, proxy and CI logs for dnslog.cn, probe957-cc47de5a0092 and the probe file names below.
3. Enforce signatures in builds: verify-signature: true on actions/setup-java v6, actions pinned to a commit SHA, and adoptopenjdk/* images pinned to digests recorded before 24 December.
4. Move publishing secrets into GitHub environments with required reviewers and self-review blocked, stop bot accounts pushing to default and deploy branches, and alert on new workflow files on non-default branches plus bursts of branch creation, force pushes and run deletion.

## Contents

- `iocs.csv` / `iocs.json` - 23 indicators (12 arguments, 5 filenames, 4 filepaths, 1 domain, 1 url)
- `rules/` - 4 detections: `sigma_dns_dnslog_callback.yml`, `sigma_ci_groovy_tmp_script.yml`, `hunt_adoptium_ci_oidc.kql`, `hunt_adoptium_ci_agents.spl`

IOCs and findings are SafeDep, StepSecurity and Eclipse Adoptium's research, shared for defenders. Not 2Workly research.
