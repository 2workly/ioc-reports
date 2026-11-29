# Turla's Cereal hides inside Exchange: proxy-DLL loaders, a silent listener and how to hunt them

- **Published:** 2026-11-23
- **Full report:** https://2workly.com/iocs/turla-cereal-exchange-proxy-dll-loaders-hunt
- **Original research:** [ReversingLabs](https://www.reversinglabs.com/blog/inside-turlas-cereal-12-exchange-loaders-older-traces-and-new-ways-to-hunt)
- **Severity:** high
- **Targeted sectors:** Government
- **TLP:** CLEAR

## Summary

- What: ReversingLabs extends ESET's disclosure of Cereal, a modular Turla espionage toolset that lives inside Microsoft Exchange servers. RL found 12 related loader files, two extra WTSAPI32.dll candidates and four byte-different copies of known builds, and warns that hunting for one family name misses matches.

- Who: ESET attributes the activity to the Russia-aligned Turla group with high confidence. The victims were two government organizations, one in Kazakhstan (detected November 28, 2025) and one in Romania (compromise dating to December 23, 2025).

- Hunt: Look for unexpected managed DLLs named version.dll, WTSAPI32.dll, SensApi.dll or dbghelp.dll in Exchange and Windows service directories, check live HTTP.sys listeners and proxy logs for five CerealNeuron paths, and review module loads in EdgeTransport.exe and WmiPrvSE.exe.

- Limit: The new files widen what defenders can search for. They do not show additional victims or a new initial access method.

## What to do now

1. Search Exchange servers for the 14 listed SHA-256 hashes and for unsigned managed DLLs named version.dll, WTSAPI32.dll, SensApi.dll, dbghelp.dll, Microsoft.Ceres.dll or Microsoft.Search.Platform.dll.
2. Run netsh http show servicestate on each Exchange server and search proxy and WAF logs for requests to the five CerealNeuron paths.
3. Inspect the .NET native image cache and C:\Windows\System32\wbem for the names in the IOC table, comparing each against a known-good Exchange host of the same build.
4. Baseline the detection rules in this report against legitimate Exchange files before alerting, and treat the shared import hash as a hunting lead, not a verdict.

## Contents

- `iocs.csv` / `iocs.json` - 33 indicators (15 hashes, 13 filenames, 5 URLs)
- `rules/` - 5 detections: `sigma_turla_cereal_proxy_dll_load.yml`, `sigma_turla_cereal_neuron_paths.yml`, `turla_cereal.yar`, `hunt_turla_cereal.kql`, `hunt_turla_cereal.spl`

IOCs and findings are ReversingLabs's research, shared for defenders. Not 2Workly research.
