rule P7_iOS_Stealer_Image_Drop
{
    meta:
        author = "2Workly CTI"
        description = "P7 iPhone stealer that reads its server list from the pixels of a PNG"
        reference = "https://2workly.com/iocs/p7-iphone-stealer-c2-servers-hidden-in-brand-logo-pixels-hunt"
        date = "2026-12-30"
    strings:
        $a = "dsBucketBootstrapEnc" ascii
        $b = "dsBucketAesKeySha256Hex" ascii
        $c = "dsBucketCosStateHex" ascii
        $d = "[COS-BOOTSTRAP]" ascii
        $e = "/tmp/.dn_c2_agent.lock" ascii
        $f = "e0e65d55905b9342.js" ascii
    condition:
        filesize < 10MB and 3 of them
}
