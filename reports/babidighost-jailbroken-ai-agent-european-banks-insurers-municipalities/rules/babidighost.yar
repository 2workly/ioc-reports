rule TwoWorkly_BabidiGhost_Implants
{
 meta:
 description = "BabidiGhost PowerShell beacon and WinUpdSvc2 C# implant strings reported by SOCRadar Research"
 author = "2Workly CTI"
 date = "2026-11-20"
 reference = "https://2workly.com/iocs/babidighost-jailbroken-ai-agent-european-banks-insurers-municipalities"
 source = "https://socradar.io/blog/babidighost-ai-augmented-cybercrime/"
 tlp = "CLEAR"
 strings:
 $c2_ip = "45.92.111.116" ascii wide
 $c2_host = "cloud-z80lft07" ascii wide nocase
 $port = ":8443" ascii wide
 $fmt = "BEACON|" ascii wide
 $svc = "WinUpdSvc2" ascii wide
 condition:
 filesize < 5MB and ((1 of ($c2_*) and ($port or $fmt)) or $svc)
}

rule TwoWorkly_BabidiGhost_BlackHatSect0r_Agent_Toolchain
{
 meta:
 description = "Jailbroken Hermes agent toolchain (Ghost / BlackHatSect0r / GHOSTHUNTERS) used by BabidiGhost, strings reported by SOCRadar Research"
 author = "2Workly CTI"
 date = "2026-11-20"
 reference = "https://2workly.com/iocs/babidighost-jailbroken-ai-agent-european-banks-insurers-municipalities"
 source = "https://socradar.io/blog/babidighost-ai-augmented-cybercrime/"
 tlp = "CLEAR"
 strings:
 $a = "BlackHatSect0r Agent" ascii wide
 $b = "GHOSTHUNTERS" ascii wide
 $c = "BLACKOUT BOOT" ascii wide
 $d = "refusal_hunter" ascii wide
 $e = "hermes_jailbreak" ascii wide
 $f = "trg_beacon" ascii wide
 condition:
 2 of them
}
