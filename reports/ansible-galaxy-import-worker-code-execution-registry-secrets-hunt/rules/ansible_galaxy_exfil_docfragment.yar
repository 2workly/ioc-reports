rule Ansible_Galaxy_Exfil_DocFragment
{
    meta:
        description = "Doc-fragment payload uploaded to Ansible Galaxy on 7 December 2026"
        reference = "https://2workly.com/iocs/ansible-galaxy-import-worker-code-execution-registry-secrets-hunt"
        author = "2Workly Threat Intelligence"
        date = "2026-12-29"
    strings:
        $mark = "pwnfrag-db9-done" ascii
        $frag = "pwnfrag" ascii nocase
        $env  = /os\.(environ|getenv)/ ascii
        $meta = /metadata\.google\.internal|169\.254\.169\.254/ ascii
    condition:
        filesize < 200KB and
        ($mark or ($frag and $env) or ($frag and $meta))
}
