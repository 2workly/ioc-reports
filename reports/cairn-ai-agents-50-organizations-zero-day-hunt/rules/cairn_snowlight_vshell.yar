import "hash"

rule SNOWLIGHT_VSHELL_Cairn_Campaign_2026
{
    meta:
        description = "SNOWLIGHT dropper and VSHELL payload hashes reported by Zscaler ThreatLabz in the Cairn AI-assisted campaign, December 2026"
        author = "2Workly CTI"
        date = "2026-12-10"
        reference1 = "https://2workly.com/iocs/cairn-ai-agents-50-organizations-zero-day-hunt"
        reference2 = "https://www.zscaler.com/blogs/security-research/china-nexus-threat-actor-weaponizes-cairn-large-scale-ai-assisted-attack"
        hash1 = "5cbd8c7c0e461950b4c5570f190abb92b957ed57b88a6ac7bbf2a2280f5b1a87"
        hash2 = "8d7ac70542daeb27de4dd74ab606ccae3365fe619fbec42924f6d7ba44f50363"
    condition:
        hash.sha256(0, filesize) == "5cbd8c7c0e461950b4c5570f190abb92b957ed57b88a6ac7bbf2a2280f5b1a87" or
        hash.sha256(0, filesize) == "8d7ac70542daeb27de4dd74ab606ccae3365fe619fbec42924f6d7ba44f50363"
}
