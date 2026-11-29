import "hash"

rule TwoWorkly_UAT12643_Known_Hashes
{
 meta:
 description = "Exact SHA-256 matches for UAT-12643 Overlord RAT, Good Game stealer, clipboard hijacker and lure files published by Cisco Talos"
 author = "2Workly CTI"
 date = "2026-11-19"
 reference = "https://2workly.com/iocs/uat-12643-overlord-rat-solana-blockchain-c2-good-game-stealer"
 source = "https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/"
 tlp = "CLEAR"
 condition:
 filesize < 100MB and (
 hash.sha256(0, filesize) == "b7dfd524b305f476eebf5fc05c4689ed105df44e66353b0d21212a2192c9c26c" or
 hash.sha256(0, filesize) == "16622bb8df60403217ccf8e326e2e9e718e01c85d7b52fe5c5e1cf44d62d25c8" or
 hash.sha256(0, filesize) == "b0b636f5c7e40af94aacf9ebd9a696dac57debcd628127414248908562380d33" or
 hash.sha256(0, filesize) == "5a52d6773840fd5ab45d781d572d9fbd6a8dacb08dcda65036ce8b28548a5224" or
 hash.sha256(0, filesize) == "f1e5174084bfded283b9dcf081615478e6941d12b652793197556beb72cc7588" or
 hash.sha256(0, filesize) == "f7951b11be06d59a3e8fdd9bde4f19869978de8385c9107129c635b2cdba5082" or
 hash.sha256(0, filesize) == "19ca4e0e8e7dd62d130afbfed49646f1566dce2633cf937b848d990da3e3e9a2" or
 hash.sha256(0, filesize) == "1b268a08e83839f6e89acf0987657776398de2ba5a323b04b1dd3925ce3a5b45" or
 hash.sha256(0, filesize) == "c8f9ce4b58acec3ce5640041cbc6d4802e30b2dded4a88766ee2de2cefde45f7" or
 hash.sha256(0, filesize) == "eb5730784e7d63e1fe38a0bc28be8f2210666662e9a660efcc3282f0489ef870" or
 hash.sha256(0, filesize) == "68786345f67152eb0d52bb198b5904924cfbdbf50c078432e5329e5d02fc6659"
 )
}

rule TwoWorkly_UAT12643_Tool_Strings
{
 meta:
 description = "PE files carrying strings Cisco Talos reports for the UAT-12643 clipboard hijacker, Good Game stealer and Overlord WinRE persistence"
 author = "2Workly CTI"
 date = "2026-11-19"
 reference = "https://2workly.com/iocs/uat-12643-overlord-rat-solana-blockchain-c2-good-game-stealer"
 source = "https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/"
 tlp = "CLEAR"
 strings:
 $mutex = "UuuRjinBZPBMIjnc" ascii wide
 $hj_run = "MsgEdgeUpdate" ascii wide
 $gg_run = "Zoipers" ascii wide
 $gg_flag = "url_opened_" ascii wide
 $gg_mod1 = "kora.pyc" ascii
 $gg_mod2 = "final_build.pyc" ascii
 $ov_env = "%TARGETOSDRIVE%" ascii wide nocase
 $ov_oem = "Recovery\\OEM" ascii wide nocase
 $ov_cfg = "ResetConfig.xml" ascii wide nocase
 condition:
 uint16(0) == 0x5A4D and filesize < 100MB and (
 $mutex or
 ($hj_run and $mutex) or
 2 of ($gg_*) or
 all of ($ov_*)
 )
}
