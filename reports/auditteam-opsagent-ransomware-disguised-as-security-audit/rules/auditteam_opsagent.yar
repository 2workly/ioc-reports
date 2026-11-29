import "hash"

rule TwoWorkly_AuditTeam_OpsAgent_Known_Hashes
{
 meta:
 description = "Exact MD5 matches for AuditTeam OpsAgent stagers and the abused Jiangmin KV driver (kvcore.sys) published by Kaspersky"
 author = "2Workly CTI"
 date = "2026-11-18"
 reference = "https://2workly.com/iocs/auditteam-opsagent-ransomware-disguised-as-security-audit"
 source = "https://securelist.com/auditteam-opsagent-forced-audit/122031/"
 tlp = "CLEAR"
 condition:
 filesize < 50MB and (
 hash.md5(0, filesize) == "d3e49dceb89a25f5da4ff0c42e996857" or
 hash.md5(0, filesize) == "bd4c327ad208cb722ad25e43ea3f35fc" or
 hash.md5(0, filesize) == "5d1425ab3dad1d2de053f69529d227e1" or
 hash.md5(0, filesize) == "f0d5752054f6b7af1325ea340c4326d0" or
 hash.md5(0, filesize) == "83768e994c6bb72d0b430b98a71ec8d6" or
 hash.md5(0, filesize) == "109cdc24ccd4872a3e4bf6f2d4f3c3d4"
 )
}

rule TwoWorkly_AuditTeam_OpsAgent_Infrastructure_Strings
{
 meta:
 description = "PE files embedding AuditTeam OpsAgent C2/dead-drop infrastructure or AV/EDR killer artifact names from the Kaspersky report"
 author = "2Workly CTI"
 date = "2026-11-18"
 reference = "https://2workly.com/iocs/auditteam-opsagent-ransomware-disguised-as-security-audit"
 tlp = "CLEAR"
 strings:
 $c2a = "d19v1tntmz2i98.cloudfront.net" ascii wide nocase
 $c2b = "d35htktbyt7nxc.cloudfront.net" ascii wide nocase
 $c2ip = "157.20.104.111" ascii wide
 $gh = "RonaldCMalcolm1983/staticPage" ascii wide nocase
 $drv = "kvcore.sys" ascii wide nocase
 $log = "kv_dbg.log" ascii wide nocase
 $cache = "syscache.dat" ascii wide nocase
 condition:
 uint16(0) == 0x5A4D and filesize < 30MB and
 ( any of ($c2*) or $gh or ($drv and $log) or ($cache and ($drv or $log)) )
}

rule TwoWorkly_AuditTeam_Ransom_Note
{
 meta:
 description = "AuditTeam ransom note formatted as an audit log demanding an 'Audit & Consulting fee'"
 author = "2Workly CTI"
 date = "2026-11-18"
 reference = "https://2workly.com/iocs/auditteam-opsagent-ransomware-disguised-as-security-audit"
 tlp = "CLEAR"
 strings:
 $fee = "Audit & Consulting fee" ascii wide nocase
 $onion = ".onion" ascii wide nocase
 condition:
 filesize < 1MB and $fee and $onion
}
