# Storm-3429 walked into Microsoft 365 through Ivanti integrations

- **Published:** 2026-12-23
- **Full report:** https://2workly.com/iocs/storm-3429-ivanti-itsm-integrations-microsoft-365-graph-mailbox-hunt
- **Original research:** [Microsoft Security Research and Ivanti](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/)
- **Severity:** critical
- **CVEs:** none
- **Targeted sectors:** Technology, Government, Financial Services, Manufacturing, Healthcare
- **TLP:** CLEAR

## Summary

- What: Ivanti suspended every IT Service Management (ITSM) cloud environment on 21 December after attackers reached a database holding the credentials customers had shared with the platform. Microsoft, which tracks the follow-on activity as Storm-3429, says those credentials were then used to sign in to customers' Microsoft 365 tenants. Ivanti advisory

- How: The stolen values are application client secrets. The actor authenticates as the customer's own Ivanti integration, application-only, with no user account and no multifactor prompt, from rotating cloud addresses in Hong Kong and Singapore.

- What it did next: Inside a tenant it mapped users, groups, directory roles and applications through Microsoft Graph within minutes, added its own secrets and certificates to other applications, read Azure storage account keys and AKS credentials where permissions allowed, and searched mailboxes for further passwords and secrets.

- Why it matters: Rotating the credential that leaked is not enough. Microsoft matched later sign-ins to client secrets the actor had added itself, some set to expire in December 2028, so an environment can be re-entered after the original secret is replaced.

- What to do now: Rotate every secret stored in Ivanti ITSM, then separately audit what was added to the affected applications and service principals since 17 December, and block inbound service-principal traffic that claims to come from the platform.

## What to do now

1. Rotate every credential you stored in Ivanti ITSM, starting with email and collaboration and identity integrations: Exchange and Graph client secrets, Gmail service-account keys, Entra ID and OIDC client secrets, ADFS and SAML certificate private keys, LDAP bind passwords, then DevOps, GitHub, SAP and Salesforce tokens.
2. Then audit what was added. In Entra ID, review every credential added to the applications and service principals linked to Ivanti since 17 December, and remove anything you cannot account for. Rotating the original secret does not remove an attacker-created one.
3. Hunt Graph activity for the pair that matters: a service principal sign-in from a hosting provider followed by a burst of tenant-wide enumeration, and any mailbox-wide $search made by an application rather than a person. Microsoft's advanced hunting queries cover both.
4. Treat inbound traffic claiming to come from Ivanti ITSM as hostile until Ivanti says otherwise, as its advisory instructs, and check Key Vault and Azure activity logs for SecretList, KeyList, CertificateList and virtual machine runCommand calls by the integration's identity.

## Contents

- `iocs.csv` / `iocs.json` - 26 indicators (26 IP addresses)
- `rules/` - 5 detections: `storm3429-sp-signin-scripted-client-sigma.yml`, `storm3429-app-credential-added-sigma.yml`, `storm3429-graph-reconnaissance-burst.kql`, `storm3429-mailbox-search-by-app.kql`, `storm3429-sp-signin-tencent.spl`

IOCs and findings are Microsoft Security Research and Ivanti's research, shared for defenders. Not 2Workly research.
