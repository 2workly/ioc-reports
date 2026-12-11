rule APT_PLUME_CASTLE_FLASHHILL_NetScaler_Bootkit
{
    meta:
        author = "2Workly CTI"
        date = "2026-12-11"
        description = "FLASHHILL bootkit that replaces /flash/boot/loader on Citrix NetScaler appliances"
        reference = "https://2workly.com/iocs/plume-castle-netscaler-bootkit-flashhill-coldstart-hunt"
    strings:
        $bootstrap = "FreeBSD/x86 bootstrap loader" ascii
        $xor_loop = { BA 14 00 00 00 89 C8 89 D6 31 D2 F7 F6 8A 44 15 ?? 30 04 19 41 3B 4D ?? 75 ?? }
        $tar_patch = { 55 89 E5 57 56 53 83 EC ?? C6 45 F0 ?? C6 45 F1 ?? C6 45 F2 ?? C6 45 F3 ?? 8D 7D ?? BE ?? ?? ?? ?? FC B9 ?? 00 00 00 F3 A5 A4 6A 04 8D 45 F0 50 E8 }
        $httpd_flag = { 55 89 E5 57 56 53 83 EC ?? 8D 7D ?? BE ?? ?? ?? ?? FC A5 A5 A5 A5 66 A5 A4 C6 45 F1 ?? C6 45 F2 ?? C6 45 F3 ?? 6A 13 8D 5D ?? 53 E8 }
    condition:
        uint32(0) == 0x0086010B
        and uint32(0x2002) == 0x01585442
        and filesize < 1MB
        and $bootstrap
        and $xor_loop
        and 1 of ($tar_patch, $httpd_flag)
}

rule APT_PLUME_CASTLE_SMOKEHILL_Trojanized_Tar
{
    meta:
        author = "2Workly CTI"
        date = "2026-12-11"
        description = "SMOKEHILL, a trojanized FreeBSD tar that restores the FLASHHILL bootkit during NetScaler firmware upgrades"
        reference = "https://2workly.com/iocs/plume-castle-netscaler-bootkit-flashhill-coldstart-hunt"
    strings:
        $bsdtar_usage = "-c Create  -r Add/Replace  -t List  -u Update  -x Extract" ascii
        $bsdtar_sym = "archive_read_extract2" ascii fullword
        $tgz = "bootloader.tgz" ascii
        $bak = "/flash/boot/loader.bak" ascii
        $sys = { 00 73 79 73 74 65 6d 00 }
        $strstr = { 00 73 74 72 73 74 72 00 }
    condition:
        uint32(0) == 0x464c457f
        and filesize < 5MB
        and 1 of ($bsdtar_*)
        and ( all of ($sys, $strstr) and any of ($tgz, $bak) )
}
