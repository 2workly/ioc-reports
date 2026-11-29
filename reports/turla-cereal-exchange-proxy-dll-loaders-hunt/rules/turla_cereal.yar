import "hash"

rule Turla_Cereal_Loader_Known_Hashes
{
 meta:
 description = "Detects CerealLoader related files and NetInjector files from the Turla Cereal reporting by ReversingLabs and ESET, matched by SHA-256"
 report = "https://2workly.com/iocs/turla-cereal-exchange-proxy-dll-loaders-hunt"
 source = "https://www.reversinglabs.com/blog/inside-turlas-cereal-12-exchange-loaders-older-traces-and-new-ways-to-hunt"
 author = "2Workly CTI"
 date = "2026-11-23"
 condition:
 hash.sha256(0, filesize) == "13fe1eb9b182b076a815f84d34b66365809d0cff32df6f5b85aa7ef4deee98e0" or
 hash.sha256(0, filesize) == "12e2060236a9b2a2933dfdb92b571949f7595fbe884642de83fea2817f17b94f" or
 hash.sha256(0, filesize) == "41164eb06adc72b187edaf90d73ca73be729d4ebfdecf57d7398561136941651" or
 hash.sha256(0, filesize) == "6119d25ae51d04264384f5d738c104e42596b0774609666b357a43608a48404c" or
 hash.sha256(0, filesize) == "d3b6065eb001d169421fcd146f64b087055dadebd973d8d69ae2bf97fbf288e2" or
 hash.sha256(0, filesize) == "241aac14756a0f29edd084b858623db259d59c77ea44889de93431c42ff10036" or
 hash.sha256(0, filesize) == "35e4a9ecc12d8c4276dbdfd8e476acbe118bd5915c19fbde0345d2ac75e5cf1b" or
 hash.sha256(0, filesize) == "2751ae95b46986c6b954768480cf599a53bb7697e2e9172407031e156d50e338" or
 hash.sha256(0, filesize) == "2b9ce8e85327a1507806ce597c0d81ebb7c579af58b0dac9021de3deeb2f93c1" or
 hash.sha256(0, filesize) == "5f80fbc869b9c7ce1d17682f70224db74476aebcd194a1450e2dfef36dd0ff93" or
 hash.sha256(0, filesize) == "fa21558cff3738784fab53f55e28964c4a53c4cf733b0283213a58057b5e9334" or
 hash.sha256(0, filesize) == "38f28aa6381d972e2e82faabf90c05d0434468ed7bd6a252775377e528edbdca" or
 hash.sha256(0, filesize) == "b6158a9b3ad825684072093d53a8b3982e3ef5390c097aae47e2a4157c88bba2" or
 hash.sha256(0, filesize) == "cfbe108f2ca32a8badaae8c863996f89f6588d837d87f78925ddbf986f298239"
}
