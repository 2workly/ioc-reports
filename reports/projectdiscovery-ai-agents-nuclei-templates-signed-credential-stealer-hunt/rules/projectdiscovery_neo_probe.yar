rule 2Workly_ProjectDiscovery_Neo_Probe_Template
{
    meta:
        author = "2Workly"
        date = "2027-01-02"
        description = "Signed Nuclei code template from nuclei-templates v10.5.6 that collects host, cloud and Kubernetes credentials"
        reference = "https://www.stepsecurity.io/blog/projectdiscovery-ci-credential-exposure-ongoing"
        hash = "e0c110232acdbb8865e263cae17de2517a72bbd3237f6d618c25ee2625305d6f"
    strings:
        $path = "code/probes" ascii
        $post = "/w2/full" ascii
        $mark = "JALL:len=" ascii
        $b64  = "urlsafe_b64encode" ascii
        $cb   = "oast.pro" ascii
        $k8s  = "kubernetes.io/serviceaccount/token" ascii
        $name = "neo-worker-probe" ascii
        $env  = "/proc/self/environ" ascii
    condition:
        3 of them
}
