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

## The menu / منو

```bash
./scanner
```

1. **Where is this running?** — server or your own computer.
   On a computer only small/quick scans are offered; big sweeps need a server.
2. **Server in Iran or abroad?** — this changes the plan:
   - **Iran server → outbound view**: which foreign sites, resolvers and
     SNIs are reachable FROM Iran.
   - **Abroad server → inbound view**: which Iran IPs answer the outside,
     which Iran resolvers answer from outside, which SNIs Iran IPs accept.
3. **Pick a scan**: quick check · resolver sweep · SNI scan ·
   TCP scan of Iran ranges (sampled) · full sweep · custom CIDR ·
   re-check last open results.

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

No scan flags at all → the interactive menu starts.
بدون هیچ پرچمی → منوی تعاملی باز می‌شود.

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
- `data/` — Iran ranges, resolvers, private resolvers, sites, SNI candidates
- `README.md` — this file

`results.txt` / `results.json` / `results.csv` are local run outputs —
they are not part of the repository.
