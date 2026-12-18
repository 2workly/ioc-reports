rule NEMESIIS_Exploit_Cmd_Wrapper
{
    meta:
        description = "NemesIIS (CVE-2026-142748) exploit command wrapper: output to %TEMP%\\o and %TEMP%\\e, end marker NEMESIIS-END."
        author = "ANY.RUN, packaged by 2Workly CTI"
        date = "2026-12-18"
        reference = "https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/"
    strings:
        $end   = "NEMESIIS-END>>%TEMP%\\o" ascii wide
        $mark  = "echo NEMESIIS-END" ascii wide
        $redir = "> %TEMP%\\o 2> %TEMP%\\e" ascii wide
    condition:
        filesize < 200KB and any of them
}
