# The iPhone stealer that reads its C2 servers from a logo's pixels

- **Published:** 2026-12-30
- **Full report:** https://2workly.com/iocs/p7-iphone-stealer-c2-servers-hidden-in-brand-logo-pixels-hunt
- **Original research:** [iVerify Threat Intelligence, with Report URI](https://www.iverify.com/blog/iphone-stealer-hides-server-list-nike-facebook-telegram-logos)
- **Severity:** high
- **CVEs:** none
- **Targeted sectors:** Consumer, Financial Services, Technology, Telecommunications
- **TLP:** CLEAR

## Summary

- What: iVerify's threat intelligence team reported on 29 December that P7, an iPhone stealer it first described in October, no longer carries a command-and-control address. It downloads a 512 by 512 PNG of a Nike swoosh, a Facebook logo or a Telegram logo from one of 25 cloud storage buckets, then reads its server list out of the least significant bits of the image. Replacing the picture changes the servers.

- Why it matters: Blocking a domain no longer ends the campaign. The stealer carries 25 encrypted bucket addresses and no server address, falls back to another bucket when one fails, and each of the 36 customer channels has its own key and list. iVerify found thousands of infected iPhones in more than 90 countries and territories in late December.

- Takedown: iVerify reported the buckets to all three providers on 22 December. AWS disabled all six of its buckets. Alibaba (6) and Tencent (13) had not answered at publication, so the stealer can still fall back to 19 live buckets that hold the same images.

- Fix: iOS 27.3.1, or iOS 18.7.13 where iOS 27 does not run. The oldest supported phones need iOS 16.7.16 or iOS 15.8.8. Hunt DNS and proxy logs back to 19 June 2026 for the 25 bucket hostnames and for HTTPS uploads to ports 20110 and 20120.

## What to do now

1. Enforce iOS 27.3.1 through device management, or iOS 18.7.13 where iOS 27 does not run; the oldest supported phones need iOS 16.7.16 or iOS 15.8.8. Coruna's flaws were fixed in March 2026 on the older line.
2. Hunt DNS and proxy logs from 19 June 2026 for the 25 bucket hostnames in the table below, and for HTTPS from phones to ports 20110 and 20120. Block the exact hostnames, never the shared Amazon, Alibaba or Tencent parent domains.
3. Treat a bucket match on an iPhone as a compromise: restart the phone, rotate every password stored in the keychain from another device, log out unrecognised WhatsApp linked devices, and move wallet funds to a new wallet with a new recovery phrase created on a clean device.
4. Limit direct DNS from managed phones to outside resolvers. Two other stealers on the same buckets query public resolvers directly, so those lookups never reach a corporate resolver log.

## Contents

- `iocs.csv` / `iocs.json` - 89 indicators (34 domains, 25 hostnames, 30 sha256s)
- `rules/` - 5 detections: `p7_image_drop_proxy.yml`, `p7_bucket_dns.yml`, `p7_ios_stealer_image_drop.yar`, `hunt_p7_image_drop.kql`, `hunt_p7_image_drop.spl`

IOCs and findings are iVerify Threat Intelligence's and Report URI's research, shared for defenders. Not 2Workly research.
