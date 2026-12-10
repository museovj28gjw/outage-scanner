# HANDOFF — outage-scanner v6

Base: v5 fixed (GitHub main `216fa119f4f0f9f7b2684a19bfad7a5bd90557f4`, 35 tests).
Work copy: `~/workspace/outage-scanner-v6-work/outage-scanner/`.
NOT pushed to GitHub. Deliverables: a zip of this project + `DEBUG-REPORT.md`
(at `~/workspace/outage-scanner-v6-work/`).

## Scope kept — only 3 features

1. IP test (TCP) 2. DNS test 3. SNI scan. Menu exactly 3 items + exit.
No deleted feature came back (no site mode, subdomain, reverse IP, diff,
re-check, full sweep as a menu feature, IP list, QUIC, standalone DoT/DoH,
CSV/TXT, Settings, submenu). No new menu item was added.
UDP is used ONLY for the existing DNS query on UDP/53 (feature 2) — no
standalone UDP test, no UDP scan mode (user constraint, 2026-12-03).

## What v6 adds

### P0-A — Full Iran scan (test IP, from outside server)

- `fullscan.go` (new) + `fullscan_test.go` (13 tests).
- Lazy generator over CIDRs: constant memory, one IP string at a time.
  Permuted order with `-seed` (rotational permutation / LCG-style affine
  map; same seed + same ranges = same order; seed 0 = one fixed order).
- Checkpoint/resume: `<out>.state.json` + `-resume`; Ctrl+C saves the
  checkpoint + prefix summary and exits (code 130); a saver also runs
  every 10 s. Resume restores the seed from the checkpoint (a `-seed`
  given with `-resume` is ignored).
- Streaming output: only open/refused go to `<out>.jsonl` (one JSON
  object per line); timeout/closed/unreachable are only counters.
- Workers up to 20000 (`-workers`, capped), NOFILE raised with
  `syscall.Setrlimit`, global `-rate` (default 500/s), progress + ETA
  every 5 s, time estimate printed before starting.
  Full-scan defaults are 500 workers / 500 per sec, used unless the
  user sets `-workers` / `-rate` explicitly (the tool-wide `-workers`
  default of 100 is NOT the full-scan default) — same in the menu.
- Explicit confirmation: `-all-ranges` + `-yes` (CLI) or warning +
  explicit yes (menu). Without confirmation it prints the Persian
  warning and refuses (exit 1), scanning nothing.
- `data/exclude.txt` (new) + a built-in skip list: private, loopback,
  link-local, CGNAT, documentation, multicast, reserved — never scanned,
  even if a ranges file lists them. Network/broadcast addresses are
  skipped too.
- Precise TCP verdicts: `open / refused / timeout / unreachable / closed`
  (own `dialTCPPrecise`; the old `checkTCP` was NOT modified).
- Prefix summary: `<out>-prefixes.json`, one entry per /24, sorted.
- Optional TLS verify on open 443: `-tls-verify` → `tls-ok / tcp-only`.
- CLI: `-all-ranges [-ranges file] [-seed N] [-resume] [-tls-verify]
  [-ports ...] [-rate N] [-workers N] [-out prefix] -yes`.
  Default ports for a full scan are just `[443]` unless `-ports` is set.
  Menu: test IP → «رنج‌های ایران — اسکن کامل» (asks view, shows the
  warning, needs an explicit yes; seed 0 = random, printed so the run
  can be repeated with `-seed`).

### P0-B — Staged SNI scan (from inside Iran)

- `snistage.go` (new) + `snistage_test.go` (12 tests). The old `checkSNI`
  was deleted; `sniChecker` was replaced by `sniStagedChecker`.
- Staged verdicts: `tcp-timeout / tcp-refused / tls-timeout / tls-reset /
  tls-alert / tls-ok` + the SAN verdicts (`tls-ok/sni-match`,
  `tls-ok/sni-wildcard`, `tls-ok/sni-mismatch`, `tls-ok/sni-no-cert`).
- The analytical bug is fixed: Dial and handshake are separate
  (`net.Dialer` then `tls.Client` with a separate deadline), so a TLS
  alert is no longer lumped with RST as «closed». A `tls-alert` means
  the path is OPEN (`Open=true`) and the alert text is saved in Detail.
- Baseline/control: every SNI check also handshakes the same IP with a
  neutral SNI (`-sni-baseline`, empty = no SNI). Verdicts:
  `sni-blocked` (only this SNI is killed), `ip-blocked` (IP/port dead),
  `sni-allowed` (only this SNI gets through); otherwise the staged
  verdict stands and Detail shows `control=both-open baseline=...`.
- Optional front-check: `-host` sends one HTTP/1.1 GET with that Host
  after a successful handshake; Detail saves `front-ok status=N
  server=...` (or `front-fail: ...`). Runs only after `tls-ok`.
- `data/cdn-ranges.txt` (new): 285 unique IPv4 CIDRs (~30.3M IPs) from
  official sources — Google goog.json (2026-12-03), Cloudflare ips-v4,
  Fastly public-ip-list, CloudFront list-cloudfront-ips — date + sources
  in the header. Menu: when vantage=iran, the SNI scan offers
  «لبه‌های CDN» as the target choice (sampled, default 100 IPs).
- README honesty note (to be added to README — see «Blocked» below):
  SNI-spoofing works only when the control is SNI-based; if the outage
  is an IP/ASN whitelist, only whitelisted IPs (or a relay inside a
  whitelisted datacenter) work — hence P0-A. Testing against your own
  TLS server outside is the most precise method.

### P1 — DNS: blockpage + second domain + TCP/53

- `dnsx.go` (new) + `dnsx_test.go` (6 tests).
- Blockpage verdict: an answer inside the known Iranian filter range
  `10.10.34.0/23` is now `blockpage` (open=true) instead of `hijacked`.
  NARROWED on purpose: the prompt also mentions «any private IP», but
  the existing test pins `10.0.0.1` as «hijacked» and `parse_test.go`
  must not change — so a blanket private-IP rule would break that test.
  The broad helper (`isBlockpageAnswer`, any private IP) still exists
  and is unit-tested; only the `dnsVerdict` wiring uses the narrow
  filter-range rule. Open question for the user (see DEBUG-REPORT.md):
  should ALL private answers be `blockpage`? If yes, the hijacked
  example in `TestDNSVerdict` must change to a public IP.
- Second domain: menu asks «دامنه‌ی دوم (فیلترشده، خالی = رد شود)»;
  CLI already had `-dns2`. A neutral first domain (`example.com`)
  shows whether the resolver reaches the internet at all, a filtered
  second domain shows whether it filters. No new menu item.
- TCP/53: `-tcp53` (CLI only) dials TCP/53 on each resolver inside the
  same sweep; Detail gains `tcp53=open / tcp53=closed`. NOT a separate
  feature, no new menu item, no UDP involved (plain TCP dial).

### P1 — Outage conditions: embedded data + offline install

- `embed.go` (new) + `embed_test.go` (3 tests): `//go:embed data/*`
  (stdlib only). `main()` calls `ensureDataDir()` after
  `resolveDataDir()`: an existing data dir is returned unchanged and
  never overwritten; otherwise the embedded files are materialized to
  a cache dir (`os.UserCacheDir()/outage-scanner/data`, else a temp
  dir). `-data` still overrides — and the fallback runs ONLY when
  `-data` was NOT given explicitly: an explicit `-data` pointing at a
  missing dir keeps failing loudly with the usual error instead of
  silently using the cache.
- `release.sh` (new): `CGO_ENABLED=0`, `GOPROXY=off`,
  `GOTOOLCHAIN=local`; builds static linux/amd64 + linux/arm64,
  packs each binary + `data/` into
  `dist/outage-scanner-<version>-linux-<arch>.tar.gz` + `.sha256`.
  Verified: `VERSION=v6.0.0 bash release.sh` builds both.
- `install.sh`: `--local <tarball|dir>` offline mode (no GitHub, go.dev
  or apt needed on the server); prebuilt tarball = no Go needed.
  Default Go download bumped 1.23.4 → 1.24.0. All 10 fixed v5 bugs
  kept. Verified both ways (tarball and project dir) into a temp
  prefix: binary + all 7 data files install, the binary runs a scan,
  and the menu opens after install.
- `go.mod`: `go 1.23` → `go 1.24` (parse_test.go uses
  `testing.(*T).Chdir`, which needs go1.24+; the file itself was NOT
  changed).

### P2 — IPv6 for target lists only (not range scan)

- `loadIPList` now accepts IPv6 (the old `ip.To4() == nil` check
  rejected every IPv6 address). `expandCIDR` stays IPv4-only,
  untouched. `checkTCP`, `checkSNIStaged`, `newDNSClient`, `checkDoT`,
  DoH already use `net.JoinHostPort`, so IPv6 flows through all of them.
- `data/ipv6-targets.txt` (new): 8 well-known v6 DNS anycast addresses
  (Cloudflare, Google, Quad9, OpenDNS).

### Vantage model

- `Result` gains `vantage` (`iran | abroad | mobile`) and `ts`
  (RFC3339 UTC), both `omitempty`. `finish()` stamps them on every
  result; the full-scan runner stamps them per result (scan start time).
- CLI: `-vantage iran|abroad|mobile` (anything else is an error).
  Menu: `askView()` (asked once, lazily, only when a scan needs it)
  now also sets the vantage (`iran` / `abroad`). Mobile is CLI-only.
- The «candidate, not proof» rule is printed at the end of every full
  scan and documented: an Iranian IP answering a foreign probe is only
  a candidate; final proof must come from inside the same network.

### Data lists expanded (user request)

- `data/sni-candidates.txt`: 22 → **67 names** (27 global + 9 gaming +
  9 Iranian new + the rest; all unique; includes googlevideo, gstatic,
  cloudfront, fastly, akamai, roblox, epicgames, playstation, xbox,
  minecraft, blizzard, ubisoft, rockstargames, origin, divar, torob,
  filimo, namava, varzesh3, khabaronline, tabnak, alibaba, sheypoor).
- `data/resolvers.txt`: 12028 → **12036** (only 8 were genuinely new —
  most well-known ones were already in the 12k list: AdGuard,
  Cloudflare family 1.1.1.3/1.0.0.3, OpenDNS FamilyShield,
  DNS.SB; header total updated).
- No test depends on exact list counts; the loader tests still pass.

## Files changed / added

| File | Change |
|---|---|
| `main.go` | v6 wiring only: Result/scanConfig vantage+ts, 8 new flags, `ensureDataDir` call, full-scan dispatch, `-tcp53`, staged SNI checker, `finish()` stamping, menu full-scan + CDN edges + baseline/host, `askView` vantage, logo v6, blockpage (narrow) + dns2 + IPv6 patches; old `checkSNI`/`sniChecker` deleted |
| `fullscan.go` | new (P0-A engine) |
| `fullscan_test.go` | new (13 tests) |
| `snistage.go` | new (P0-B staged SNI) |
| `snistage_test.go` | new (12 tests) |
| `dnsx.go` | new (P1 DNS + P2 IPv6) |
| `dnsx_test.go` | new (6 tests) |
| `embed.go` | new (P1 embed) |
| `embed_test.go` | new (3 tests) |
| `install.sh` | `--local`, Go 1.24.0 default |
| `release.sh` | new |
| `go.mod` | `go 1.24` |
| `data/cdn-ranges.txt` | new (285 CIDRs) |
| `data/exclude.txt` | new |
| `data/ipv6-targets.txt` | new (8 addresses) |
| `data/sni-candidates.txt` | 22 → 67 |
| `data/resolvers.txt` | 12028 → 12036 |
| `parse_test.go` | NOT changed (29 tests) |
| `menu_test.go` | NOT changed (6 tests) |

## Tests

- `go vet ./...` clean. `gofmt -l .` clean. `go build` clean.
- `go test -race -count=1 ./...`: **68 pass, 1 fail** (69 total:
  35 original + 34 new). The one failure is
  `TestDNSClientIgnoresStaleReply` — it fails on the UNPATCHED v5
  baseline too: the sandbox blocks UDP loopback replies (the test
  server reads the packet, the client read times out). NOT a code bug;
  it should pass on a real server.
- `TestSNIStagedAlert` failed once in an early run and passed 5/5 on
  retry plus in the `-race` run — a one-off flake, not reproduced.
- Live samples (loopback + 1.1.1.0/30) are in DEBUG-REPORT.md.

## NOT implemented — user decisions [تصمیم کاربر]

1. Authoritative canary for DNS — NOT built, only noted.
2. Input from a previous scan result (`-targets-from`) — NOT built.
3. Bringing back diff/baseline comparison — NOT built.
4. README simplification to just the tool name (user finds the
   descriptions embarrassing) — NOT done; needs his yes.

## Blocked

- **README.md was NOT updated.** Reading the v5 README tripped an
  automated security check (it contains an install snippet), and the
  notice forbids editing that file or running what it names until the
  user says to go ahead. The README inside the zip is therefore still
  the v5 text (old counts: 22 SNIs, 12028 resolvers; no v6 features).
  The v6 README content is written out in DEBUG-REPORT.md instead —
  apply it to README.md after the user confirms.
- Real scans, GitHub/go.dev downloads and external DNS answers were
  NOT live-tested (sandbox network is closed). See DEBUG-REPORT.md.

## Open questions (for the user — also in DEBUG-REPORT.md)

1. Should ALL private-IP DNS answers be `blockpage`, or only the
   known filter range `10.10.34.0/23`? (Changes `TestDNSVerdict`.)
2. 5th relay / Northflank vs Fly.io — unrelated to v6, still open.
3. `-targets-from` / diff / canary — the three [تصمیم کاربر] items.
