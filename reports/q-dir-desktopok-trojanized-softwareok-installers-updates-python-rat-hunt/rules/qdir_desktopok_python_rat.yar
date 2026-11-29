rule TwoWorkly_QDir_DesktopOK_Python_RAT
{
    meta:
        description = "Strings from the Python RAT delivered by trojanized Q-Dir and DesktopOK installers, as published by AhnLab ASEC"
        author = "2Workly CTI"
        date = "2026-11-29"
        reference = "https://2workly.com/iocs/q-dir-desktopok-trojanized-softwareok-installers-updates-python-rat-hunt"
        source = "https://asec.ahnlab.com/en/96827/"
        tlp = "CLEAR"
    strings:
        $s1 = "py_client_dsv2" ascii wide
        $s2 = "dsv2_py39_agent" ascii wide
        $s3 = "MicrosoftEdge_dcntel" ascii wide
        $s4 = "mail.c1a2.top" ascii wide
        $s5 = "8.210.69.51" ascii wide
    condition:
        filesize < 100MB and any of them
}
