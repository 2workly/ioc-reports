# PLUME CASTLE: a NetScaler bootkit that outlives the firmware

- **Published:** 2026-12-11
- **Full report:** https://2workly.com/iocs/plume-castle-netscaler-bootkit-flashhill-coldstart-hunt
- **Original research:** [Google Threat Intelligence Group (GTIG) and Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework)
- **Severity:** high
- **CVEs:** CVE-2026-56164
- **Targeted sectors:** Telecommunications, Aerospace, Government
- **TLP:** CLEAR

## Summary

- What: Google Threat Intelligence Group and Mandiant attribute months-long intrusions from July 2025 to July 2026 to PLUME CASTLE, a suspected China-nexus espionage cluster formerly tracked as UNC6851 and overlapping with the actor Microsoft calls Storm-2562.

- Why it matters: Patching and rebooting do not remove this actor. On Citrix NetScaler appliances it replaces the boot loader with a bootkit that reinfects the appliance at every boot and rebuilds itself during firmware upgrades.

- How it gets in: A suspected NetScaler vulnerability on the perimeter, and a SharePoint authentication bypass, CVE-2026-56164, that Mandiant reported to Microsoft after the actor used it as a zero-day in May 2026.

- What to do: Treat a suspected NetScaler compromise as a rebuild, audit ns.conf for header-based policies, rotate ASP.NET machine keys twice after eviction, and patch SharePoint to the July 2026 builds.

## What to do now

1. Inventory NetScaler appliances and read /nsconfig/ns.conf, its archived backups and HA synchronization logs for add cs policy or add authentication Policy entries matching the Sec-Fetch-VpnAuth and Sec-Fetch-Vpnmfa headers. Check /flash/boot/loader, /flash/nsconfig/.sigchk.disabled, /var/python/bin/sh, /var/python/bin/pyrs and the LogonPoint files listed below, and look for Apache modules you did not install (mod_auth_main.so, authnx_module). Run the current NetScaler Console IoC scan, then verify by hand: Citrix says a clean scan result does not prove an appliance is clean.
2. Rebuild rather than clean. NetScaler's guidance is to preserve evidence first, isolate the node, and replace a virtual appliance from trusted media or factory-reset an SDX; a physical MPX needs vendor support. Restore only a verified pre-compromise configuration, rotate nsroot, the key encryption keys, certificates and backend service credentials, and stop HA synchronization while you audit the peer nodes.
3. Patch SharePoint to the July 2026 builds and then rotate the ASP.NET machine keys twice across every node in the farm, after the rogue assemblies are evicted, so that previously forged VIEWSTATE payloads and tokens stop working. Before recycling application pools or rebooting suspect hosts, take full memory dumps of w3wp.exe and wsmprovhost.exe, because the framework only exists there.
4. Hunt the web tier: outbound responses from /_layouts/15/SignOut.aspx carrying key material in SPRequestGuid or request-id headers, cookie-heavy requests to that path, unauthenticated POSTs to AddGallery.aspx, w3wp.exe or wsmprovhost.exe loading System.Xml.Xsl.CompiledQuery or EntityFrameworkDynamicProxies, and web worker processes opening SMB, WinRM or RPC connections to internal hosts.

## Contents

- `iocs.csv` / `iocs.json` - 13 indicators (8 filepaths, 3 arguments, 2 filenames)
- `rules/` - 5 detections: `sigma_plume_castle_iis_assembly_write.yml`, `sigma_plume_castle_web_worker_lateral.yml`, `plume_castle_flashhill_smokehill.yar`, `hunt_plume_castle_coldstart.kql`, `hunt_plume_castle_coldstart.spl`

IOCs and findings are Google Threat Intelligence Group (GTIG) and Mandiant's research, shared for defenders. Not 2Workly research.
