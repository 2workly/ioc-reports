import "hash"

rule TwoWorkly_OXLoader_Known_Hashes
{
 meta:
 description = "Exact MD5 matches for OXLoader artifacts published by Malwarebytes"
 author = "2Workly CTI"
 date = "2026-11-24"
 reference = "https://2workly.com/iocs/oxloader-dll-hijacking-fake-copyright-notices-activators-hunt"
 source = "https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families"
 tlp = "CLEAR"
 condition:
 filesize < 50MB and (
 hash.md5(0, filesize) == "ac8547f5af42dc6932367ebcb162fb0e" or
 hash.md5(0, filesize) == "a9d620b690f84d552986a4872d57849e" or
 hash.md5(0, filesize) == "b97730ba59b158f400e67050406cb3ea" or
 hash.md5(0, filesize) == "27b3fd4a4ac2c2f62f7b175ca904c8f7" or
 hash.md5(0, filesize) == "5a0b0bae87a464228398696517fcf6f5"
 )
}

rule TwoWorkly_OXLoader_LOLD_Strings
{
 meta:
 description = "PE files carrying LOLD downloader strings and OXLoader distribution infrastructure named by Malwarebytes"
 author = "2Workly CTI"
 date = "2026-11-24"
 reference = "https://2workly.com/iocs/oxloader-dll-hijacking-fake-copyright-notices-activators-hunt"
 tlp = "CLEAR"
 strings:
 $inj1 = "GhostedHollowingSelfDonor" ascii wide
 $inj2 = "ElevatedGhostedHollowing" ascii wide
 $mtx = "LOLD_" ascii wide
 $cfg = ".mscfg" ascii
 $ip1 = "217.60.102.123" ascii wide
 $ip2 = "91.92.243.204" ascii wide
 condition:
 uint16(0) == 0x5A4D and filesize < 30MB and
 ( any of ($ip*) or any of ($inj*) or ($mtx and $cfg) )
}
