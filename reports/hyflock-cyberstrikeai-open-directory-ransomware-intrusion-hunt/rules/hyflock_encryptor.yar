rule Hyflock_Rust_Encryptor
{
    meta:
        description = "Hyflock encryptor, Rust build with embedded JSON configuration"
        author = "2Workly Threat Intelligence"
        date = "2026-12-31"
        reference = "https://ransom-isac.org/blog/hyflock-behind-the-mask"
    strings:
        $cfg = "HYFLOCK_NIS_CFG" ascii
        $note = "How to Restore My Files.txt" ascii wide
        $ext1 = ".locked_" ascii
        $ext2 = ".locked" ascii
        $drv = "\\DosK7RKScnDrv" ascii wide
        $full = "full_mode" ascii
        $ratio = "encrypt_ratio" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and
        ($cfg and 1 of ($note, $ext1, $ext2) and 1 of ($drv, $full, $ratio))
}
