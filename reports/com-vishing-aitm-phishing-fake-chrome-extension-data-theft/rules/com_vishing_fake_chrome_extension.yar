import "hash"

rule Com_Vishing_Fake_Chrome_Extension
{
 meta:
 description = "Detects the fake 'Google Chrome' browser extension (manifest v1.6.111 / package) used by Com-affiliated actors tracked by Unit 42 for credential and session theft"
 report = "https://2workly.com/iocs/com-vishing-aitm-phishing-fake-chrome-extension-data-theft"
 source = "https://unit42.paloaltonetworks.com/com-affiliate-vishing-attacks/"
 author = "2Workly CTI"
 date = "2026-11-22"
 condition:
 hash.sha256(0, filesize) == "930898e8b65e9cf4e2595ac4092042a707cca8922751e723ad8b86260655154a" or
 hash.sha256(0, filesize) == "ea8d30c42e758559e78bd1fe97f8849011beb7f24c7f092a066a5a62fa7fbe6f"
}
