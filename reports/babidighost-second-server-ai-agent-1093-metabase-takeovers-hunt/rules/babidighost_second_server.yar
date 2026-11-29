rule TwoWorkly_BabidiGhost_Agent_Host_Artifacts
{
    meta:
        description = "Strings from the BabidiGhost agent host published by SOCRadar"
        author = "2Workly CTI"
        date = "2026-11-28"
        reference = "https://2workly.com/iocs/babidighost-second-server-ai-agent-1093-metabase-takeovers-hunt"
        source = "https://socradar.io/blog/babidighost-metabase-takeovers/"
        tlp = "CLEAR"
    strings:
        $s1 = "BabidiGhost" ascii wide nocase
        $s2 = "refusal_hunter" ascii wide
        $s3 = "ghost-rce" ascii wide
        $s4 = "ghostscan-tg" ascii wide
        $s5 = "bhsp-ops.local" ascii wide
        $s6 = "/etc/ghost_keys" ascii wide
    condition:
        filesize < 5MB and 2 of them
}
