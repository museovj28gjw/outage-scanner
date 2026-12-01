# outage-scanner

A fast network scanner in Go (stdlib only — no external dependencies).
Made for testing which IPs / DNS resolvers / SNIs / sites still work during
an internet outage — from inside Iran and from outside it.

یک اسکنر سریع با Go — فقط با کتابخانه استاندارد، بدون وابستگی خارجی.
برای اینکه بفهمیم موقع قطعی اینترنت، کدام IPها / ریزالورهای DNS / نام‌های SNI
و سایت‌ها هنوز کار می‌کنند — هم از داخل ایران، هم از خارج.

> ⚠️ **Warning / هشدار**
> Only scan IP ranges you own or are allowed to test.
> Scanning other people's networks or the whole internet without permission
> is not allowed and can get you blocked.
>
> فقط رنج‌هایی را اسکن کنید که مال خودتان است یا اجازه تست آن را دارید.
> اسکن شبکه دیگران یا کل اینترنت بدون اجازه درست نیست و ممکن است مسدود شوید.
>
> Real scans run on YOUR OWN servers. Do not run wide scans from a
> laptop or from a sandbox — the results will be wrong and the traffic
> will look like an attack.
> اسکن واقعی روی سرور خودتان انجام می‌شود، نه روی لپ‌تاپ.

## What v2 adds / نسخه ۲ چه چیز جدیدی دارد

- **Interactive menu** — run `./scanner` with no flags and answer the
  questions: server or computer? Iran or abroad? Then pick a scan.
  **منوی تعاملی** — بدون هیچ پرچمی اجرا کن و به سوال‌ها جواب بده.
- **Real Iran IP ranges** — `data/iran-ranges.txt`: 1,976 CIDRs,
  10,841,088 IPs, from RIPE (see below).
- **12,028 DNS resolvers** — `data/resolvers.txt`: your list + well-known
  public resolvers + public-dns.info extras.
- **Sites list** — `data/sites.txt`: 70 domains (Iranian + global) to
  resolve and test on 443.
- **SNI candidates** — `data/sni-candidates.txt`: 22 SNI names to test.
- **New modes**: resolver sweep, site check, SNI list, ranges sampling,
  re-check of previous results.
- **Rate limiting** (`-rate`) so a sweep does not hammer a network,
  **CSV output** (`-csv`), **custom output prefix** (`-out`),
  **shuffle** for sampled ranges, and a hard size guard
  (over 500,000 checks needs `-yes`).
- **Unit tests** (`parse_test.go`) for the DNS parser and the list loaders.

## Build / ساخت

```bash
go vet ./...
go test ./...
go build -o scanner .
```

Needs Go 1.23 or newer. / به Go نسخه 1.23 یا جدیدتر نیاز دارد.

## Menu mode / حالت منو

No flags to remember — just type the binary name and press Enter:

```bash
./outage-scanner          # or: ./outage-scanner -menu
```

The menu opens when the program is run with **no arguments at all**
in a terminal (an SSH session), or with the `-menu` flag. It asks
two setup questions, then shows the scan list:

1. **Where is this running?** — server or your own computer.
   On a computer only small/quick scans are offered; big sweeps need a server.
2. **Server in Iran or abroad?** — this changes the plan:
   - **Iran server → outbound view**: which foreign sites, resolvers and
     SNIs are reachable FROM Iran.
   - **Abroad server → inbound view**: which Iran IPs answer the outside,
     which Iran resolvers answer from outside, which SNIs Iran IPs accept.

Then pick a scan — only the essentials, with sensible defaults
(press Enter to accept the default). The advanced tools live one
level deeper, under item 8 ("ابزارهای بیشتر"), so the main list
stays short:

| # | Menu item | What it does (same code as the flags) |
|---|---|---|
| 1 | بررسی سریع | سایت‌ها + چند ریزالور اول |
| 2 | تست DNS | بررسی عمیق ریزالورها + DoT و DoH و دامنه‌ی دوم (اختیاری) |
| 3 | بررسی سایت‌ها | فایل سایت‌ها، TCP و TLS و HTTP GET — یا QUIC |
| 4 | اسکن SNI | یک SNI یا کل لیست SNI، روی IPهای هدف |
| 5 | اسکن TCP | رنج‌های ایران (نمونه‌ای) یا CIDR دلخواه |
| 6 | تست QUIC | پروب QUIC روی UDP/443 برای IPهای هدف |
| 7 | تنظیمات | فایل خروجی، برچسب، CSV، سرعت، ورکر، تایم‌اوت |
| 8 | ابزارهای بیشتر | منوی ابزارهای پیشرفته (جدول بعدی) |
| 0 | خروج | — |

ابزارهای بیشتر (منوی دوم):

| # | Submenu item | What it does |
|---|---|---|
| 1 | IP معکوس | کدام سایت‌ها یک IP مشترک دارند (کاندید SNI fronting) |
| 2 | مقایسه‌ی دو نتیجه | تغییرها بین دو اجرا (باز/بسته شدن، تغییر رأی) |
| 3 | چک دوباره‌ی نتایج باز | فقط هدف‌های قبلاً باز، دوباره تست شوند |
| 4 | اسکن ساب‌دامین | پیدا کردن SNI برای یک دامنه (bug-host) |
| 5 | اسکن کامل | بررسی سریع + DNS + SNI + نمونه‌ی رنج‌ها، با هم |
| 6 | اسکن لیست IP | TCP، DNS، SNI یا QUIC روی یک فایل لیست |
| 7 | تست DoT / DoH | DNS روی TLS (853) و روی HTTPS (443)، جدا از اسکن DNS |
| 0 | بازگشت | برگشت به منوی اصلی |

The menu is all Persian now (technical words stay in English: DNS,
SNI, QUIC, TCP, CIDR, CSV, IP). Numbers can be typed in Persian too
(۳ works like 3).

The menu finds the data files by itself: an explicit `-data` wins,
else `./data` next to where you run it, else the installed folder
(`/usr/local/share/outage-scanner/data`). If it finds none, the error
says where it looked and how to fix it.

After a scan finishes it prints the short summary (تمام شد: N بررسی،
M باز) and the saved files, then returns to the menu it came from
(main menu, or the "ابزارهای بیشتر" submenu). `0` in the submenu
goes back to the main menu; `0` in the main menu exits. Ctrl+C
exits, and closing the terminal (EOF) exits too.
With any flag given, the menu never appears — the flags run exactly
as before. (Piped stdin with no flags prints usage instead of the menu.)

## Data files / فایل‌های داده

| File | Contents | Source / date |
|---|---|---|
| `data/iran-ranges.txt` | 1,976 CIDRs, 10,841,088 IPs | RIPE NCC delegated stats 2026-11-28, cross-checked with ipdeny ir.zone |
| `data/resolvers.txt` | 12,028 resolvers | 37 well-known + 5,737 from Arian's list + 6,254 from public-dns.info (2026-11-30) |
| `data/resolvers-private.txt` | 130 private 10.x resolvers | Arian's list — only usable INSIDE Iran's network |
| `data/sites.txt` | 70 domains | Curated: Iranian services, banks, gov, telecom, CDNs + global SNIs |
| `data/sni-candidates.txt` | 22 SNI names | Curated: global, gaming/CDN, Iranian |

### Iran ranges — how they were built

```text
RIPE: https://ftp.ripe.net/ripe/stats/delegated-ripencc-latest
filter: country=IR, type=ipv4 -> start+count -> minimal CIDRs
Cross-check: https://www.ipdeny.com/ipblocks/data/countries/ir.zone
RIPE gave 1,973 allocations -> 1,976 CIDRs (10,841,088 IPs).
ipdeny gave 1,972 CIDRs (10,840,064 IPs) — a subset, 4 x /24 behind.
The file is the union (1,976 CIDRs). Re-fetch to update (see below).
```

### Resolvers — how they were built

- **Well-known (37)**: Google 8.8.8.8/8.8.4.4, Cloudflare 1.1.1.1/1.0.0.1,
  Quad9 9.9.9.9/149.112.112.112, OpenDNS, Yandex, AdGuard, CleanBrowsing,
  Control D, NextDNS, Mullvad, dns0.eu, DNS.WATCH, UncensoredDNS, Comodo,
  Verisign, SafeDNS, CenturyLink, Level3. Most also run DoT (853) / DoH.
- **Arian's list (5,737 public + 130 private)**: 5,873 lines, all valid
  and unique. 5,277 of the public ones fall inside the Iran ranges
  (Iranian resolvers). One line dropped: `0.150.1.66` (0.0.0.0/8 is not
  usable — probably a typo of 10.150.1.66).
- **public-dns.info extras (6,254)**: `nameservers.txt` (validated public
  DNS list), minus everything already present. None of these are in the
  Iran ranges — they are foreign resolvers, useful for the outbound view.

### Updating the Iran ranges / به‌روزرسانی رنج‌های ایران

```bash
curl -sL -o delegated-ripencc-latest \
  https://ftp.ripe.net/ripe/stats/delegated-ripencc-latest
# filter lines: ripencc|IR|ipv4|START|COUNT|... -> CIDR
# (each START+COUNT block splits into minimal CIDRs; keep the file
#  sorted, one CIDR per line, with the header comment updated)
curl -sL -o ir.zone https://www.ipdeny.com/ipblocks/data/countries/ir.zone
# compare the two lists; RIPE is the source of truth.
```

## Usage / استفاده

### 1. TCP scan — تست باز بودن پورت‌ها

```bash
./scanner -cidr 8.8.8.8/32 -ports 443,53,80 -workers 100 -timeout 2s
```

### 2. DNS scan — کدام ریزالورها جواب می‌دهند؟

```bash
./scanner -cidr 8.8.8.0/24 -dns google.com -workers 100 -timeout 2s
```

Sends a DNS query for `google.com` to each IP on port 53 (UDP).
An IP that answers is a working DNS resolver.

### 3. SNI scan — کدام IPها این SNI را قبول می‌کنند؟

```bash
./scanner -cidr 1.1.1.0/24 -sni example.com -workers 100 -timeout 2s
```

Does a TLS handshake on port 443 with the given SNI name.
An IP that completes the handshake accepts that SNI.

### 4. Resolver sweep — همه ریزالورهای فایل را تست کن

```bash
./scanner -resolvers data/resolvers.txt -dns google.com -workers 200 -rate 200
```

### 5. Site check — سایت‌ها باز می‌شوند؟

```bash
./scanner -sites data/sites.txt -workers 20 -timeout 3s
```

Resolves each domain (system DNS + 8.8.8.8), TCP-connects to its IPs
on 443, then does a TLS handshake with the domain as SNI.

### 6. SNI list — چند SNI را روی یک رنج تست کن

```bash
./scanner -cidr 1.1.1.0/24 -sni-list data/sni-candidates.txt -workers 100
```

### 7. Iran ranges — نمونه‌برداری از رنج‌های ایران (نه همه!)

```bash
# sample 1000 IPs from the start of the file, shuffled
./scanner -ranges data/iran-ranges.txt -max-ips 1000 -shuffle -ports 443,53,80 -workers 200 -rate 500
```

The file holds ~10.8M IPs. `-max-ips` caps the sample; without it the
default is 1000. There is no flag that scans the whole country.

### 8. Re-check — فقط نتیجه‌های قبلی را دوباره تست کن

```bash
./scanner -recheck results.json -ports 443 -workers 50
./scanner -recheck results.json -dns google.com   # re-check as DNS
./scanner -recheck results.json -sni www.google.com
```

### 9. IP list file — لیست IP دلخواه

```bash
./scanner -list my-ips.txt -ports 443 -workers 100
```

## Example runs for the two views / مثال برای دو دید

**Server in Iran (outbound — what can Iran reach?):**

```bash
# quick: sites + first resolvers
./scanner -sites data/sites.txt -workers 20
./scanner -resolvers data/resolvers.txt -dns google.com -workers 200 -rate 200
# SNI test: handshake to well-known foreign IPs with a gaming SNI
./scanner -cidr 1.1.1.1/32 -sni gaijinent.com
```

**Server abroad (inbound — which Iran IPs answer?):**

```bash
# sample Iran ranges from outside
./scanner -ranges data/iran-ranges.txt -max-ips 2000 -shuffle -ports 443,53,80 -workers 200 -rate 500
# which Iran resolvers answer from outside?
./scanner -resolvers data/resolvers.txt -dns google.com -workers 200 -rate 200
# SNI test on one Iran range (use a range you may test)
./scanner -cidr 2.57.3.0/24 -sni-list data/sni-candidates.txt -workers 100
```

## Flags / پرچم‌ها

| Flag | Default | Meaning / معنی |
|---|---|---|
| `-cidr` | `8.8.8.8/32` | CIDR range to scan / رنج IP برای اسکن |
| `-ports` | `443,53,80` | Ports for TCP mode / پورت‌ها در حالت TCP |
| `-workers` | `100` | Parallel workers / تعداد تست همزمان |
| `-timeout` | `2s` | Timeout per check / مهلت هر تست |
| `-dns` | _(empty)_ | DNS mode: domain to query / حالت DNS: دامنه برای پرسیدن |
| `-sni` | _(empty)_ | SNI mode: SNI name for TLS / حالت SNI: نام SNI |
| `-list` | _(empty)_ | IP list file (one per line) / فایل لیست IP |
| `-ranges` | _(empty)_ | CIDR list file to sample from / فایل لیست CIDR |
| `-max-ips` | `1000` | Max IPs taken from `-ranges` / سقف نمونه از رنج‌ها |
| `-resolvers` | _(empty)_ | Resolver sweep file / فایل ریزالورها |
| `-sites` | _(empty)_ | Site mode file (one domain per line) / فایل سایت‌ها |
| `-sni-list` | _(empty)_ | SNI list file (one SNI per line) / فایل SNIها |
| `-recheck` | _(empty)_ | Re-check a previous results.json/.txt / تست دوباره نتیجه قبلی |
| `-rate` | `0` | Max checks/second (0 = unlimited) / سقف سرعت |
| `-out` | `results` | Output prefix: `<prefix>.txt/.json/.csv` |
| `-csv` | `false` | Also write `<prefix>.csv` |
| `-yes` | `false` | Skip the >500k-check confirmation |
| `-data` | `data` | Data directory / پوشه فایل‌های داده |
| `-shuffle` | `false` | Shuffle sampled IPs from `-ranges` |
| `-menu` | `false` | Interactive menu — every scan, no other flags needed (same as running with no flags) / منوی تعاملی |

No scan flags at all (in a terminal) → the interactive menu starts.
With `-menu` → the menu starts even with other flags given.
بدون هیچ پرچمی (در ترمینال) → منوی تعاملی باز می‌شود.

## Output / خروجی

- Live: open hosts are printed as they are found.
  بازها همان لحظه که پیدا شوند چاپ می‌شوند.
- `results.txt` — open results, one per line.
- `results.json` — open results as JSON.
- `results.csv` — with `-csv`: ip,port,open,latency_ms,mode,detail.

Example `results.txt`:

```
8.8.8.8:443 open 15ms [tcp]
8.8.8.8:53 open 20ms [tcp]
```

## Files / فایل‌ها

- `main.go` — all the scanner code (one file, easy to read)
- `parse_test.go` — unit tests (DNS parser, CIDR sampling, loaders)
- `go.mod` — Go module (no dependencies)
- `data/` — Iran ranges, resolvers, private resolvers, sites, SNI candidates, subdomain prefixes
- `README.md` — this file

`results.txt` / `results.json` / `results.csv` are local run outputs —
they are not part of the repository.

---

## Version 3 — what changed / نسخه ۳ — چه چیزی عوض شد

v3 takes the best ideas from other open-source scanners — as a model,
improved for our job — and adds them without slowing the tool down.
All v2 flags and the menu still work; v3 only adds.

### Ideas borrowed, and what we improved / ایده‌هایی که گرفتیم و بهتر کردیم

- **PYDNS-Scanner** (DNS scanner): hijack detection, open-resolver check,
  DNSSEC validation, several record types, shuffle/resume scanning,
  per-server latency ranking, smart detection even on error responses.
  → **Our version:** the resolver sweep now runs a *deep* check per
  resolver — A + AAAA (+ any `-qtypes`: TXT, MX, NS, CNAME), EDNS0 with the
  DNSSEC DO bit, a random-subdomain wildcard probe, and the answers are
  compared with trusted control resolvers (`-control`, default
  8.8.8.8,1.1.1.1). Each result gets a verdict: `clean`, `hijacked`,
  `filtered`, `refused`, `timeout`, `nxdomain`, `servfail`, `nodata` or
  `open-unverified` (never "hijacked" when the control itself is
  unreachable — that would be a false accusation). After a sweep the
  tool prints verdict counts and the 10 fastest clean resolvers.
  The default probe domain is `example.com` (one stable answer worldwide),
  so geo-DNS differences cannot cause false hijack verdicts.
  Range sampling is now bidirectional (both ends of each CIDR).
- **BugScanX** (SNI bug-host toolkit): subdomain scanning, domains hosted
  on the same IP, TXT records, open-port checks.
  → **Our version:** `-subdomains <domain>` tries the prefixes in
  `data/subdomains.txt`, resolves each host, and TLS-tests it with that
  name as SNI, reporting SAN match/wildcard/mismatch; `-reverse` groups
  `sites.txt` by resolved IP to find SNI fronting candidates.
- **mr-scanner** (SNI/DPI research): SAN-aware SNI analysis, DoH/DoT
  checks, QUIC probe, confidence scoring.
  → **Our version:** SNI results now record the certificate SANs and a
  verdict (`sni-match`, `sni-wildcard`, `sni-mismatch`, `sni-no-cert`);
  `-dot` tests DNS-over-TLS on 853 and `-doh` tests DNS-over-HTTPS on 443
  with a real DNS query and the same control verdicts; `-quic` sends a
  minimal QUIC v1 Initial (stdlib only, hand-built ClientHello) to
  UDP/443 — any reply means a QUIC stack is there. Verdicts are the
  confidence score, in plain words.
- **OONI / Censored Planet** (methodology): compare what the tested path
  returns against a trusted control, and separate *blocking* from
  *failure*.
  → **Our version:** every deep DNS/DoT/DoH verdict is control-vs-
  experiment, and verdicts distinguish hijack/filter/refuse/timeout
  instead of a single open/closed.
- **SanicDNS** (raw speed): parallelism ideas only.
  → **Our version:** nothing new to add — the worker pool and rate limit
  were already there. Its DPDK raw-socket engine was deliberately NOT
  taken (see below).

### New flags / پرچم‌های جدید

| Flag | Default | Meaning / معنی |
|---|---|---|
| `-qtypes` | `A,AAAA` | DNS record types for deep checks / نوع رکوردهای DNS |
| `-control` | `8.8.8.8,1.1.1.1` | Trusted control resolvers / ریزالورهای مرجع برای مقایسه |
| `-dot` | `false` | Also test DNS-over-TLS on 853 / تست DoT |
| `-doh` | `false` | Also test DNS-over-HTTPS on 443 / تست DoH |
| `-quic` | `false` | QUIC probe on UDP/443 instead of TCP / تست QUIC |
| `-subdomains` | _(empty)_ | Bug-host scan for a base domain / اسکن ساب‌دامین |
| `-subdomains-file` | `data/subdomains.txt` | Prefix list for `-subdomains` / لیست پیشوندها |
| `-reverse` | `false` | Group `-sites` domains by resolved IP / گروه‌بندی معکوس IP |

Menu: the resolver sweep (option 2) now does the deep hijack check,
and the QUIC probe was added (now option 6). The subdomain scan and
reverse IP first left the menu in the cleanup — they still work from
the flags — and later came back under item 8 ("ابزارهای بیشتر"),
together with diff, re-check, full sweep, IP list scan and the
standalone DoT/DoH test.

### Output changes / تغییر خروجی

- `results.json` is extended, not broken: new fields `verdict`,
  `answers`, `dnssec`, `edns` (empty for old modes).
- `results.csv` has the same 4 extra columns.
- `-reverse` also writes `results-reverse.txt` (IP → domains table).

### Deliberately NOT added / عمداً اضافه نشد

- **DPDK / raw sockets** (SanicDNS): needs root, hugepages, kernel
  ≥ 5.11, x86_64 — too heavy for a tool that must run anywhere.
- **Slipstream / SlipNet proxy + tunnel testing** (PYDNS-Scanner): tests
  DNS tunneling proxies, not outage reachability — out of scope.
- **ISP lookup via ip-api.com** (PYDNS-Scanner): needs an outside
  service; during an outage it is unreachable anyway.
- **JA3 fingerprinting and TLS record fragmentation as bypass**
  (mr-scanner): research/bypass tooling, not scanning; fragmentation
  needs raw control over TLS records that stdlib does not give.
- **41-plugin DAG, SQLite persistence, TUI, Android app, audio
  alerts, MTU setting, internet-wide scanning**: bloat. The scanner
  stays one Go file, stdlib only, no root, no dependencies.
- **MX / NS as default query types**: available via `-qtypes`, but not
  default — A/AAAA is enough to judge a resolver, and more queries
  per resolver would slow the sweep.

---

## Version 4 — what changed / نسخه ۴ — چه چیزی عوض شد

v4 fixes the bugs a real-network test on a foreign server found in v3,
and adds the analytical features the review asked for. All v3 flags and
the menu still work; v4 only fixes and adds. `go vet` clean, 28 tests pass.

### Correctness fixes / رفع باگ‌ها

- **QUIC probe now really works.** v3 sent an *unencrypted* Initial,
  which real QUIC servers drop silently (RFC 9000) — so it always
  reported no-response. v4 builds a proper encrypted Initial: HKDF-SHA256
  + AES-128-GCM + header protection, stdlib only, and *verifies* the
  server's Initial reply by decrypting it (a verified reply is the
  strongest proof a QUIC stack is listening). It also retries once on
  timeout, and `-sites -quic` now really probes QUIC instead of silently
  running the TCP+TLS site check.
- **DoH fixed — it could never work in v3.** The HTTP status parser used
  `fmt.Sscanf(line, "HTTP/%*s %d", ...)` — but Go's Scanf has no `%*`
  assignment suppression, so it errored and the status stayed 0, and
  every DoH query failed with "DoH HTTP status 0" for *every* resolver.
  Fixed by parsing the status line directly. Also: per-resolver DoH
  hostnames (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`) instead
  of hardcoding `dns.google` for all, with a `dns.google` fallback when a
  resolver's own hostname rejects HTTP/1.1 (Quad9 answers 505 to it),
  one TLS connection reused for both qtypes, and the real error kept in
  the result Detail so a failure is diagnosable.
- **CIDR bugs:** `-cidr 1.2.3.5/30` now starts at the network address
  (1.2.3.4) instead of shifting the range; IPv6 CIDRs return a clear
  error instead of panicking; a `/8` is rejected *before* allocating
  16M IPs.
- **UDP retry + EDNS fallback:** DNS queries retry once on timeout (lost
  packets no longer mark live resolvers dead); a DO-bit query that gets
  no answer is retried once as a plain query before the resolver is
  called dead.

### Analytical value / ارزش تحلیلی

- **All verdicts are saved now.** `results-verdicts.json` (and
  `results-verdicts.csv` with `-csv`) holds *every* result —
  hijacked/filtered/refused/timeout included — not just the open ones.
  `results.json` keeps its old open-only format.
- **Stratified range sampling:** a sample from `iran-ranges.txt` now
  takes a fair share from *every* range (round-robin), not only from
  the first ranges in file order.
- **Site mode proves the page loads:** after the TLS handshake it does
  a real HTTP GET and records the status (`http=200`, ...); a handshake
  alone is no longer "open". It also dials only once per IP (v3 dialled
  twice: plain TCP, then a fresh TLS dial).
- **Control resolvers fetch AAAA too** (v3 fetched A only) and are
  queried **in parallel**; the verdict now matches answers against
  control A *and* AAAA addresses.
- **Diff mode:** `-diff old.json,new.json` compares two results files
  and prints newly open, newly closed and verdict changes.
- **Second probe domain:** `-dns2 cloudflare.com` runs the resolver
  sweep against a second domain as well, for more accurate verdicts.
- **`-tag` flag:** `-tag foreign-server` stamps a label on every result
  in the output files, so you know where a scan ran from.

### Small optimizations / بهینه‌سازی‌های کوچک

- DoH reuses one TLS connection for both qtypes (see above).
- `-rate` now applies in site, subdomain and reverse modes too (v3 only
  rate-limited `runJobs`).
- One UDP socket per (resolver, check) instead of a fresh socket per
  query (a shared `dnsClient` for the deep check's A + AAAA + wildcard
  probes and for the control's A + AAAA).
- SNI errors are classified like dial errors: a refused port is
  `closed`, a real timeout is `timeout` (v3 called everything `timeout`).

### Deliberately NOT added (still) / هنوز عمداً اضافه نشد

SQLite, TUI, Android app, internet-wide scanning, JA3, TLS-fragmentation
bypass — same reasons as v3. The scanner stays one Go file, stdlib only.

### New flags / پرچم‌های جدید

| Flag | Default | Meaning / معنی |
|---|---|---|
| `-tag` | _(empty)_ | Label stamped on results, e.g. `foreign-server` / برچسب اسکن |
| `-dns2` | _(empty)_ | Second probe domain for resolver sweeps / دامنه دوم برای تست |
| `-diff` | _(empty)_ | Compare two results files: `-diff old.json,new.json` / مقایسه دو خروجی |
| `-menu` | `false` | Interactive menu — 7 essentials + a "More tools" submenu / منوی دسته‌بندی‌شده |

The menu (bare run, or `-menu`) is two levels: the main list covers
the essentials — quick check, DNS sweep with DoT/DoH and a second
domain, site check with optional QUIC, SNI scan, TCP scan (Iran
ranges or a custom CIDR), QUIC probe — plus a Settings item for
output prefix, tag, CSV, rate, workers and timeout. Item 8,
"ابزارهای بیشتر", opens the advanced tools: reverse IP, diff,
re-check, subdomain scan, full sweep, IP list scan and standalone
DoT/DoH. Every one of those also still works from the flags. The
menu also finds the installed data folder by itself now. See "Menu
mode" above.

### Live re-test still needed / هنوز باید روی سرور واقعی تست شود

The sandbox blocks direct TCP/UDP, so the live behaviour of the QUIC
and DoH fixes against real servers (Google/Cloudflare/Quad9) still needs
one run on the foreign server: a 3-resolver sweep with `-dot -doh` and a
`-sites` run with `-quic`.
