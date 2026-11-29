import "hash"
import "pe"

rule TwoWorkly_ROMULUS_CNCMachineRMS_Known_Files
{
 meta:
 description = "ROMULUS ClickFix installers and CNCMachineRMS loader components by SHA-256, as published by Blackpoint Cyber"
 author = "2Workly CTI"
 date = "2026-11-21"
 reference = "https://2workly.com/iocs/romulus-clickfix-cncmachinerms-rat-stardock-dll-sideloading"
 source = "https://blackpointcyber.com/blog/romulus-cncmachinerms/"
 tlp = "CLEAR"
 condition:
 filesize < 50MB and (
 hash.sha256(0, filesize) == "6761aad48a3f987238994d92bca97e4b8550e0150607bd67b47b1b6366a371fc" or
 hash.sha256(0, filesize) == "91a22cf3154944897cbcaffc7d20d4596e972d280ee134197d41d8d8eefb0fe2" or
 hash.sha256(0, filesize) == "9ac13a8ef7bab76c4d074385fd783e8c9542a8db7a166c3d3921a48add092455" or
 hash.sha256(0, filesize) == "917f2bc33faba15236be1bf6c5a121dbca3fdf38b56c03ad08e6c46b464509fe" or
 hash.sha256(0, filesize) == "f4d7c5321bb0d1bda439304a753bcf9b467b98ca53c7e9493b9c2c3451092e4a" or
 hash.sha256(0, filesize) == "0457414c4504b70115798eee9c8384a8bf9e793461ffb2e0661a6dcc6ed4809f" or
 hash.sha256(0, filesize) == "3cd1484cc5bf10e22d79784beba58a75d7b126c46efb5e1a85d6aab884447621" or
 hash.sha256(0, filesize) == "b59a21a8d4c0c11a9ecbbdbe2a2938499c99c5ebb210c9c6db9683c7ad19f4c4" or
 hash.sha256(0, filesize) == "a27cafb84876a3374ef4aba1062345def6cd0b029eaf8e0dc44fa24fc943f3c6" or
 hash.sha256(0, filesize) == "d3fda1e6cf886fd530bf62e2d16c39ad23ed12a2c933fc211f1f4876ceaa033e"
 )
}

rule TwoWorkly_ROMULUS_Tampered_DeElevator64_Import
{
 meta:
 description = "Modified Stardock DeElevator64.dll that imports the malicious I++u.dll dependency (ROMULUS chain, Blackpoint Cyber)"
 author = "2Workly CTI"
 date = "2026-11-21"
 reference = "https://2workly.com/iocs/romulus-clickfix-cncmachinerms-rat-stardock-dll-sideloading"
 source = "https://blackpointcyber.com/blog/romulus-cncmachinerms/"
 tlp = "CLEAR"
 strings:
 $imp = "I++u.dll" ascii nocase
 condition:
 uint16(0) == 0x5A4D and $imp and pe.imports(/^i\+\+u\.dll$/i, /.*/)
}

rule TwoWorkly_CNCMachineRMS_Runtime_Strings
{
 meta:
 description = "CNCMachineRMS task staging strings decoded at runtime (memory or unpacked payload scanning), reported by Blackpoint Cyber"
 author = "2Workly CTI"
 date = "2026-11-21"
 reference = "https://2workly.com/iocs/romulus-clickfix-cncmachinerms-rat-stardock-dll-sideloading"
 source = "https://blackpointcyber.com/blog/romulus-cncmachinerms/"
 tlp = "CLEAR"
 strings:
 $a = "CNCMachineRMS\\tasks" ascii wide nocase
 $b = "task_payload.bin" ascii wide
 $c = "execute_engine_disconnect.raw" ascii wide
 condition:
 2 of them
}
