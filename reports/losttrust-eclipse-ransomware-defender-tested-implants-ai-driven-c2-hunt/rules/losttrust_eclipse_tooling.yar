rule TwoWorkly_LostTrust_Eclipse_Tooling
{
 meta:
 description = "Tooling strings from the LostTrust and Eclipse build-server investigation published by SOCRadar"
 author = "2Workly CTI"
 date = "2026-11-26"
 reference = "https://2workly.com/iocs/losttrust-eclipse-ransomware-defender-tested-implants-ai-driven-c2-hunt"
 source = "https://socradar.io/blog/losttrust-revival-eclipse-ransomware-targets-us/"
 tlp = "CLEAR"
 strings:
 $d1 = "clubown.com" ascii wide
 $d2 = "lojo2.com" ascii wide
 $d3 = "mimarjewellery.com" ascii wide
 $d4 = "bssrzwkhugoi.net" ascii wide
 $d5 = "customerlop.top" ascii wide
 $d6 = "rasedy.com" ascii wide
 $s1 = "HTSOCKS Build Signing" ascii wide
 $s2 = "malcolmbetruger" ascii wide
 $s3 = "nodejs-hypersocks3" ascii wide
 $s4 = "rust-streamer3" ascii wide
 condition:
 filesize < 100MB and ( any of ($d*) or 2 of ($s*) )
}
