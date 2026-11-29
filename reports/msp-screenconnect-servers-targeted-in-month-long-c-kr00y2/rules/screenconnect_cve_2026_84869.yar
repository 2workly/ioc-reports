import "hash"

rule TwoWorkly_ScreenConnect_CVE_2026_84869_Rogue_Client
{
 meta:
 description = "Rebranded ScreenConnect client WindowsUpdate.WindowsClient.exe (relay masterdarky.com:8041) from the CVE-2026-84869 MSP campaign"
 author = "2Workly CTI"
 date = "2026-11-18"
 reference = "https://2workly.com/iocs/msp-screenconnect-servers-targeted-in-month-long-c-kr00y2"
 source = "https://www.huntress.com/blog/cve-2026-84869-screenconnect-technician-exploitation"
 tlp = "CLEAR"
 condition:
 uint16(0) == 0x5A4D and
 hash.sha256(0, filesize) == "f8871b1561d5c77c297378a7f49c84de52a01ff297395544f0e95d13ef972841"
}

rule TwoWorkly_ScreenConnect_CVE_2026_84869_Stage1_Script
{
 meta:
 description = "First-stage batch/command script (update_<8hex>.bat) that fetches WindowsUpdate.msi from masterdarky.com and unpacks it as an admin image"
 author = "2Workly CTI"
 date = "2026-11-18"
 reference = "https://2workly.com/iocs/msp-screenconnect-servers-targeted-in-month-long-c-kr00y2"
 tlp = "CLEAR"
 strings:
 $c2 = "masterdarky.com" ascii wide nocase
 $msi = "WindowsUpdate.msi" ascii wide nocase
 $tmp = "wupdate_" ascii wide nocase
 $dir = "wclient_" ascii wide nocase
 $client = "WindowsUpdate.WindowsClient.exe" ascii wide nocase
 $arg = "xhsdf_wrwerhjf_shhdga" ascii wide
 $seclog = "seclogon" ascii wide nocase
 $trust = "/trustlevel" ascii wide nocase
 condition:
 filesize < 200KB and
 ( $c2 or $arg or ( $msi and ( $tmp or $dir or $client ) ) or ( $seclog and $trust and ( $msi or $client ) ) )
}
