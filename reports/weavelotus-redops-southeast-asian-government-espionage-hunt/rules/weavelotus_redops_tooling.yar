rule TwoWorkly_WeaveLotus_RedOps_Tooling
{
 meta:
 description = "Strings from WeaveLotus RedOps tooling published by SOCRadar"
 author = "2Workly CTI"
 date = "2026-11-27"
 reference = "https://2workly.com/iocs/weavelotus-redops-southeast-asian-government-espionage-hunt"
 source = "https://socradar.io/blog/redops-weavelotus-southeast-asian-governments/"
 tlp = "CLEAR"
 strings:
 $s1 = "xp_redops" ascii wide nocase
 $s2 = "?b=JRS1" ascii wide
 $s3 = "redops" ascii wide nocase
 $s4 = "jrs_c2v3" ascii wide
 condition:
 filesize < 5MB and ( $s1 or $s4 or ( $s2 and $s3 ) )
}
