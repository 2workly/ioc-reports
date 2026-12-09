rule TwoWorkly_Mirai_NetBot_Loader_Script
{
    meta:
        description = "Verbatim strings from the 33-line Mirai-variant loader captured live in a 2Workly honeypot on 2026-11-29 (SHA-256 39be6853a8204ce6455a373a6ffb4cb4672d4a62d90be69f7d6eeb66cda10b96)"
        author = "2Workly CTI"
        date = "2026-11-30"
        reference = "https://2workly.com/iocs/mirai-net-bot-dropper-honeypot-capture-15-architectures-hunt"
        tlp = "CLEAR"
    strings:
        $s1 = "cd /tmp || cd /var/run || cd /mnt || cd /root || cd /;" ascii
        $s2 = "rm -rf net_bot net_http.sh" ascii
        $s3 = "160.119.66.206/bins/net." ascii
        $s4 = "chmod 777 net_bot" ascii
        $s5 = "./net_bot net." ascii
    condition:
        filesize < 20KB and 3 of them
}
