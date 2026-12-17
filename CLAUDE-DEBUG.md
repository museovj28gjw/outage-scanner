# outage-scanner — handoff for Claude debugging

## Prompt to give Claude
You are debugging and improving my Go project "outage-scanner" (GABRIEL). Read the whole
source and data layout first. Keep exactly the 3 features: (1) IP TCP scan, (2) DNS resolver
test, (3) SNI scan. Do not add useless features that slow it down; borrow good ideas from
other scanners only if they fit. Find bugs, weak spots, and incomplete work listed below,
fix them with tests, and explain every change in simple Persian. The user is a Persian-speaking
ninth-grader running it from an Android phone (Termux, arm64) and Linux servers. Menu text is
Persian. Never scan whole ranges by default; sampling must stay fair across providers.

## What it is
- Single Go module, stdlib only. Menu: تست IP (TCP) / تست DNS ریزالورها / اسکن SNI.
- View question: server in Iran vs abroad, asked once. The new "all important foreign IPs"
  TCP option appears ONLY in Iran view.
- Data files in data/: iran-ranges.txt, foreign-ranges.txt (33,082 CIDRs, 48 sections:
  Google/GCP, Cloudflare, Fastly, AWS/CloudFront, Gcore, Telegram, Akamai, Bunny, CDN77,
  CacheFly, Zoom, Discord, Vercel, Fly, Vultr, DigitalOcean, Oracle, GitHub, Microsoft,
  Meta, Apple, X, TikTok, Netflix, Steam, PlayStation, Wikimedia, Anthropic, Railway,
  Hetzner, OVH, Alibaba, Tencent, Huawei, Yandex, VK, Linode, Scaleway, Medianova, KeyCDN,
  CDNetworks, Servers.com, Proton, Mozilla, Adobe, Epic, Netlify known IPs),
  cdn-ranges.txt, sni-candidates.txt (359 SNIs incl. Railway/Gcore/Netlify subdomains),
  resolvers.txt (~19,649), exclude.txt, ipv6-targets.txt.
- tools/update-foreign-ranges.py rebuilds foreign-ranges.txt from official feeds +
  RIPEstat announced prefixes. Data files are also embedded (embed.go).
- Blockpage verdict: only 10.10.34.0/23 counts as blockpage; other private/reserved
  answers are "hijacked" with at most a Detail label, never a new verdict.
- Clean Cloudflare IP mode with trace verification exists in cleanips.go.

## Known weaknesses / unfinished (please verify and fix)
1. Full `go test ./...` currently fails TestResolveDataDir/local_data_wins in this
   environment (got a /tmp data path, want "data"). Range/embed tests pass.
2. sampleRanges: quota is per-CIDR, so providers with many tiny CIDRs (GitHub, AWS,
   Tencent) dominate the foreign sample; no per-provider fairness or attribution.
   Results do not say which provider/section an open IP came from.
3. cidrIPs sampling is deterministic from range edges; check bias vs random sampling.
4. Azure uses AS8075 announced prefixes, not the official ServiceTags JSON feed.
5. Akamai section is only 6 origin-ACL supernets, not full edge ranges.
6. Netlify has no public IP list; only 4 known load-balancer IPs, may be stale.
7. Twitch AS46489 returned no prefixes and was dropped; verify current ASN.
8. foreign-ranges.txt is IPv4-only; IPv6 ranges from feeds are discarded.
9. TCP-open does not prove a usable relay (needs TLS/SNI + real traffic test);
   consider chaining foreign-IP hits into the SNI stage without slowing the scan.
10. Data freshness: no in-tool update command; ranges go stale silently.
11. Check rate/worker defaults for phone use (battery, mobile data, NAT limits)
    and that the Iran-only gating of the foreign option cannot be bypassed via flags
    in a way that surprises the user.
12. dist/ tarballs and the committed binary may be stale vs source; rebuild + sha256.

## Build / test
- go test ./...
- VERSION=v6-phone10 bash release.sh   (linux amd64 + arm64 tarballs in dist/)
