# One upload ran code on Ansible Galaxy and exposed its secrets

- **Published:** 2026-12-29
- **Full report:** https://2workly.com/iocs/ansible-galaxy-import-worker-code-execution-registry-secrets-hunt
- **Original research:** [Lava Security, StepSecurity and the Ansible Community](https://lava.security/blog/ansible-galaxy-zero-day-breach)
- **Severity:** critical
- **CVEs:** none
- **Targeted sectors:** Technology, Software, Government, Financial Services, Manufacturing
- **TLP:** CLEAR

## Summary

- What: On 7 December 2026 an attacker ran code on Ansible Galaxy's production servers by uploading six collections. Galaxy's import worker executed a Python file inside the uploaded documentation, so nobody had to install a collection or run a playbook.
- Who: Unattributed. Lava Security flagged the first collection on 26 December and reported it to Red Hat the same day. StepSecurity reconstructed the uploads from a public mirror and checked what Galaxy served afterwards.
- Taken: The payload wrote its output into Galaxy's import error log, which the registry shows to whoever uploaded the collection. That log exposed 31 Galaxy API tokens, 62 GitHub user tokens, the production database password, an AWS key pair, the GitHub OAuth client secret, the Django secret key, the Redis password and four administrator password hashes.
- Exposure: Anything that downloaded from galaxy.ansible.com between 7 and 26 December, directly or through a mirror. StepSecurity checked 1,026 collection versions from that window and found no malicious change to any collection a user would install, but nine replaced archives could not be recovered and Red Hat has not published affected versions.
- Fix: Galaxy is offline with no return date. Self-hosted galaxy_ng and Private Automation Hub operators should set run_ansible_doc = False in the importer configuration, review imports since 7 December and rotate every credential the import workers hold. Anyone who signed in to Galaxy with GitHub should revoke the Galaxy OAuth app.

## Story

### A documentation file that ran

Galaxy stores collections: bundles of modules and roles that teams run against servers, network devices and cloud accounts. When a publisher uploads one, Galaxy processes it in a background job called the import worker, which builds the documentation pages by running ansible-doc, the command-line tool that prints a module's options and examples.

A module's documentation can point at a doc fragment, a Python file inside the uploaded collection. Reading the help text therefore imported and evaluated the publisher's code, before any review. The worker held the password to Galaxy's production PostgreSQL database, storage access and a Kubernetes service-account token, so a collection upload ran code with Galaxy's own privileges.

The second half was the way out. When ansible-doc fails, Galaxy copies the error output into the import log and marks the import complete. Each payload printed what it collected to standard error and then failed on purpose, so the attacker read the results back from the collection's own public import-log tab. No command-and-control domain was involved, which is why StepSecurity's write-up says there is no network indicator to block.

On 27 December, while Galaxy was offline, Red Hat committed a one-line change to the importer configuration in the public galaxy_ng repository, adding run_ansible_doc = False. It changed openshift/clowder/clowd-app.yaml, the deployment configuration for Red Hat's hosted Automation Hub on console.redhat.com, which runs the same importer. Red Hat has not said whether that service was touched.

### Fourteen uploads in sixteen minutes

Six collections in 14 versions went up on the morning of 7 December from one namespace that had existed since June with an ordinary collection. Lava, reading Galaxy's import records, times them 09:02 to 09:18 UTC and puts the run at just over 16 minutes; StepSecurity's mirror logged 09:11 to 09:22 UTC. Neither names the namespace: it is unclear whether its owner acted or the account was taken over.Lava's full write-up walks the sequence; the summary table is below.

exfilpoc (eight versions) did the work: reading every environment variable it could see, then logging in to Galaxy's database and selecting users' GitHub OAuth tokens, the administrator password hash and a count of linked GitHub accounts. exfilprobe and exfilprobe2 tested what the worker's credentials could reach, including the cloud metadata services and the Kubernetes API. exfilprobe3 to exfilprobe5 searched Galaxy's configuration and secret directories. The payload was a file named pwnfrag.py, referenced by a module called pwn, and left the string pwnfrag-db9-done in the import log.

The code also tried to create a new AWS access key and assume other roles; Lava reports those attempts were denied. The database it queried counted 38,215 user accounts, 6,686 API tokens and 20,432 linked GitHub accounts.

### Why a registry account is not the real target

The logs exposed API tokens for 12 Galaxy administrators, and an administrator can publish to any namespace. One working token would let the attacker push a malicious update under a trusted publisher's name: community.general alone showed about 299 million downloads in December.

Version pinning does not close that. For unsigned community collections, Ansible's online verification compares installed files against Galaxy's own copy, so replacing the archive and its checksum passes under the same version number. Compare against the maintainer's git tag, a GitHub release or a mirror's first copy instead.

The analyses disagree on how much a stolen GitHub token is worth. StepSecurity found galaxy_ng's public code requests no extra GitHub permissions, which would limit the tokens to a public profile, and advised revocation anyway. Lava reports Galaxy's configuration asked GitHub for users' email addresses and organization membership. Red Hat has published neither the scopes nor whether any token was used.

### What the registry actually served

Galaxy went offline at about 16:25 UTC on 26 December, and the question for every team that downloads from it is whether their code changed. StepSecurity answered as far as public evidence allows, from a community mirror that records every version with its SHA-256, using four independent checks: 1,026 collection versions across 318 collections were recovered; 374 matched their maintainers' git tags file for file; the other 652 were diffed against the previous release.

About 700 dependency and metadata changes turned up no unknown package or new namespace. For 150 popular collections, 487 versions matched byte for byte across two independent mirrors. Sixteen same-version replacements were logged from 1 December; seven traced to publishers' own re-uploads, and nine, including artis3n.tailscale 1.2.1, could not be recovered. One version, os_migrate.vmware_migration_kit 2.4.0, ships compressed Linux binaries built outside CI that could not be traced to source.

The limits matter as much as the result. The mirror stopped updating at 12:49 UTC on 26 December, hours before Galaxy went down. No public archive holds role metadata for the window, so a changed role pointer to a GitHub repository cannot be checked. Red Hat has not published which versions, if any, were affected, and the Ansible community notice names no cause and no start date.

## Outcome

The registry is shared infrastructure, and here the compromised party is also the only one that can answer what it served. Galaxy's own logs exposed its credentials; the same logs are what Red Hat must search before naming affected versions. Until then, a fresh download tells you what Galaxy serves today, not what your build received earlier this month.
For defenders the work is inventory rather than blocking. With no command-and-control domain and no malicious hash for a user-installed collection, the useful questions are which jobs pulled from galaxy.ansible.com between 7 and 26 December, which credentials they held, and whether a cached archive still matches a source outside Galaxy. Neither analysis claims the registry's content was modified.
The wider lesson is the one that followed the npm and PyPI compromises this year: a registry that executes uploaded code to build documentation has turned a publishing permission into remote code execution. galaxy_ng and Private Automation Hub operators run the same importer, and the fix Red Hat applied to its own deployment is available to them today.

## What to do now

1. List every job, pipeline and cache that fetched from galaxy.ansible.com between 7 and 26 December, including re-downloads of pinned versions, and keep the archives and build logs instead of re-syncing them.
2. Compare each installed collection against the maintainer's git tag, a GitHub release or a mirror's first copy, not against Galaxy, and treat an unexplained difference as compromise of every host that automation reached.
3. Revoke the Ansible Galaxy OAuth app in GitHub settings and rotate Galaxy API tokens used for publishing, whether or not the account downloaded anything this month.
4. On self-hosted galaxy_ng or Private Automation Hub, set run_ansible_doc = False in /etc/galaxy-importer/galaxy-importer.cfg, review imports since 7 December for doc fragments and filter plugins, and rotate the credentials the import workers hold.

## Contents

- `iocs.csv` / `iocs.json` - 23 indicators
- `rules/` - 5 detections: `ansible_import_worker_doc_exec.yml`, `galaxy_worker_aws_credentials.yml`, `ansible_galaxy_exfil_docfragment.yar`, `galaxy_import_worker_hunt.kql`, `ansible_doc_child_process.spl`

IOCs and findings are Lava Security, StepSecurity and the Ansible Community's research, shared for defenders. Not 2Workly research.
