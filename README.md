# outage-scanner

## نصب / Install

روی یک سرور لینوکس (Debian/Ubuntu و مشابه)، با root:

```bash
curl -Ls https://raw.githubusercontent.com/museovj28gjw/outage-scanner/main/install.sh | sudo bash
```

برای شاخه‌ی v6 (هنوز روی main نیست):

```bash
curl -Ls https://raw.githubusercontent.com/museovj28gjw/outage-scanner/v6/install.sh -o install.sh
sudo BRANCH=v6 bash install.sh
```

نصب‌کننده: Go نسخه‌ی ۱٫۲۴ یا بالاتر را در صورت نبودن خودش دانلود و نصب
می‌کند (نسخه‌ی `apt install golang-go` روی بیشتر سرورها قدیمی‌تر از ۱٫۲۴
است و کافی نیست)، سورس را می‌سازد، `/usr/local/bin/outage-scanner` و
`/usr/local/share/outage-scanner/data` را نصب می‌کند و **بلافاصله منوی
اسکنر را باز می‌کند**. نتیجه‌ی اسکن‌ها در همان پوشه‌ای ذخیره می‌شود که
نصب‌کننده را از آن اجرا کردی. اگر فقط نصب می‌خواهی (بدون منو):

```bash
curl -Ls https://raw.githubusercontent.com/museovj28gjw/outage-scanner/main/install.sh | sudo bash -s -- --no-menu
```

بعد از نصب، هر وقت خواستی فقط بنویس: `outage-scanner`

نصب آفلاین (در قطعی، بدون GitHub و go.dev و apt):

```bash
sudo bash install.sh --local outage-scanner-v6.0.0-linux-amd64.tar.gz
```

اگر فایل `.sha256` کنار tarball باشد، hash خودکار چک می‌شود؛ اگر نباشد،
hash محاسبه‌شده چاپ می‌شود تا خودت مقایسه کنی. tarball را با `release.sh`
می‌سازی (`VERSION=v6.0.0 bash release.sh` — برای amd64 و arm64).

## قابلیت‌ها — فقط ۳ تا

| # | قابلیت | حکم‌ها |
|---|---|---|
| 1 | **تست IP** (TCP، و حالت «مسیرهای باز جامانده») | `open / refused / timeout / unreachable / closed / local-error`؛ مسیرها: `answered / accepted / refused / icmp-unreachable / no-answer / unreachable` |
| 2 | **تست DNS** | `clean / hijacked / filtered / refused / timeout / nxdomain / servfail / nodata / error / open-unverified / answered` (`answered` = جواب عمومی متفاوت در دامنه‌ی دوم، عادی برای CDN) + `blockpage` فقط وقتی جواب داخل رنج شناخته‌شده‌ی صفحه‌ی فیلتر ایران `10.10.34.0/23` باشد. بقیه‌ی جواب‌های خصوصی `hijacked` می‌مانند و برچسب `private-answer` در Detail می‌گیرند. A + AAAA، DNSSEC، EDNS، تست wildcard. DoT/DoH و TCP/53 فقط به‌عنوان بخش اختیاری همین اسکن. |
| 3 | **اسکن SNI** | مرحله‌ای: `tcp-timeout / tcp-refused / tls-timeout / tls-reset / tls-alert / tls-ok` + حکم SAN: `tls-ok/sni-match / sni-wildcard / sni-mismatch / sni-no-cert`. `tls-alert` یعنی مسیر باز است (قبلاً با RST یکی شمرده می‌شد). خط مبنا با SNI خنثی: `sni-blocked / ip-blocked / sni-allowed`. front-check اختیاری با `-host`. |

SNI-spoofing فقط وقتی کار می‌کند که کنترل بر اساس SNI باشد؛ اگر قطعی بر
اساس لیست سفید IP/ASN باشد، فقط IPهای لیست سفید کار می‌کنند — برای همین
اسکن کامل ایران لازم است.

## اسکن کامل ایران (تست IP، از سرور خارج)

همه‌ی رنج‌های ایران (`data/iran-ranges.txt`، حدود ۱۰٫۸ میلیون IP) با ترتیب
شبه‌تصادفی، حافظه‌ی ثابت و خروجی جریانی. فقط از سرور خودت اجرا کن — نه از
کامپیوتر شخصی و نه از شبکه‌ای که مال تو نیست.

```bash
outage-scanner -all-ranges -yes -seed 7 -rate 500 -out results-full -vantage abroad
```

- بدون `-all-ranges` و `-yes` با هم، اسکن رد می‌شود و هشدار abuse چاپ می‌شود.
- نرخ پیش‌فرض ۵۰۰ در ثانیه یعنی حدود ۶ ساعت برای ۱۰٫۸ میلیون IP روی یک
  پورت. با `-rate 3000` حدود ۱ ساعت می‌شود، ولی خطر شکایت abuse بیشتر است.
- `-resume` از `<out>.state.json` ادامه می‌دهد (Ctrl+C هم چک‌پوینت می‌سازد).
- `-tls-verify`: روی 443 باز handshakeـِ TLS هم می‌زند (`tls-ok / tcp-only`).
- `data/exclude.txt` + رنج‌های private/reserved/multicast هرگز اسکن نمی‌شوند.
- IPای که از بیرون جواب می‌دهد فقط «کاندید» است — اثبات نهایی دسترسی باید
  از داخل همان شبکه باشد.

## منو / Menu

بدون هیچ پرچمی، `outage-scanner` را اجرا کن (یا `outage-scanner -menu`):

```text
منوی اصلی
  1) تست IP (TCP)
  2) تست DNS ریزالورها
  3) اسکن SNI
  0) خروج
```

- بالای منو لوگوی قرمز **GABRIEL** چاپ می‌شود (در `install.sh` هم). رنگ‌ها فقط در ترمینال واقعی‌اند و با `NO_COLOR=1` خاموش می‌شوند.
- فقط همین ۳ گزینه + خروج. تنظیمات و زیرمنوی دیگری نیست.
- هر گزینه فقط همان چیزی را می‌پرسد که لازم دارد، و با اینتر مقدار پیش‌فرض قبول می‌شود.
- روی منوی اصلی، اینتر خالی خارج نمی‌شود؛ فقط `0` (یا Ctrl+C) خارج می‌شود.
- سؤال «سرور کجاست؟» (ایران / خارج) فقط یک بار، و فقط وقتی لازم است پرسیده می‌شود.
- اعداد فارسی هم قبول است (۳ مثل 3).
- هر اسکن فایل‌های خودش را دارد: `results-tcp-<تاریخ>-<ساعت>.json`، `results-dns-...`، `results-sni-...`
  (اسکن بعدی فایل قبلی را پاک نمی‌کند).
- اسکن معمولیِ خیلی بزرگ (بیش از ۵۰۰٬۰۰۰ بررسی) در منو رد می‌شود؛ اسکن کامل
  ایران گزینه‌ی جدا با هشدار و تأیید صریح است.
- در منو، وقتی محل سرور «ایران» است، اسکن SNI گزینه‌ی «لبه‌های CDN» را به‌عنوان
  هدف پیشنهاد می‌کند.

پوشه‌ی دیتا خودکار پیدا می‌شود: `-data` اگر داده شود، وگرنه `./data`، وگرنه
`/usr/local/share/outage-scanner/data`. اگر پوشه‌ی دیتا روی دیسک نباشد، داده‌های
داخل باینری در پوشه‌ی کش ساخته می‌شوند؛ پوشه‌ی دیتای کاربر هرگز بازنویسی نمی‌شود.

## خط فرمان / Command line

```bash
# 1. تست IP
outage-scanner -cidr 1.2.3.0/24 -ports 443,80
outage-scanner -ranges data/iran-ranges.txt -max-ips 1000 -shuffle -ports 443 -rate 500

# 1b. اسکن کامل ایران (فقط از سرور خودت)
outage-scanner -all-ranges -yes -seed 7 -rate 500 -out results-full -vantage abroad
outage-scanner -all-ranges -yes -resume -out results-full

# 2. تست DNS
outage-scanner -resolvers data/resolvers.txt -dns example.com -dns2 google.com -workers 200 -rate 200
outage-scanner -resolvers data/resolvers.txt -dot -doh -tcp53   # فقط داخل همین اسکن

# 3. اسکن SNI
outage-scanner -cidr 1.1.1.1/32 -sni www.google.com
outage-scanner -cidr 2.57.3.0/24 -sni-list data/sni-candidates.txt
outage-scanner -cidr 1.1.1.1/32 -sni www.google.com -sni-baseline example.com -host www.google.com -vantage iran
```

| Flag | Default | معنی / Meaning |
|---|---|---|
| `-menu` | `false` | منوی تعاملی (بدون پرچم در ترمینال هم باز می‌شود) |
| `-cidr` | `8.8.8.8/32` | رنج IP (حداکثر /16) |
| `-ports` | `443,53,80` | پورت‌ها در تست IP |
| `-ranges` | | فایل CIDR برای نمونه‌برداری، مثلاً `data/iran-ranges.txt` |
| `-max-ips` | `1000` | سقف نمونه از `-ranges` |
| `-shuffle` | `false` | نمونه قاطی شود |
| `-all-ranges` | `false` | اسکن کامل ایران (با `-yes` لازم است) |
| `-seed` | `0` | seed ترتیب اسکن کامل (همان seed = همان ترتیب) |
| `-resume` | `false` | ادامه‌ی اسکن کامل از `<out>.state.json` |
| `-tls-verify` | `false` | در اسکن کامل، روی 443 باز TLS هم چک شود |
| `-resolvers` | | فایل ریزالورها (تست DNS) |
| `-dns` | | دامنه‌ی تست DNS (پیش‌فرض در sweep: `example.com`) |
| `-dns2` | | دامنه‌ی دوم برای دقت بیشتر |
| `-qtypes` | `A,AAAA` | نوع رکوردها |
| `-control` | `8.8.8.8,1.1.1.1,9.9.9.9,208.67.222.222` | ریزالورهای مطمئن برای مقایسه (فقط IP؛ جواب خصوصی/ساختگی نادیده گرفته می‌شود) |
| `-dot` / `-doh` | `false` | فقط همراه `-resolvers` |
| `-tcp53` | `false` | در sweep ریزالورها، TCP/53 هم dial شود |
| `-sni` | | یک SNI روی پورت 443 |
| `-sni-list` | | فایل SNI (هر خط یک نام) |
| `-sni-baseline` | | SNI خنثی برای خط مبنا در اسکن SNI |
| `-host` | | Host برای front-check اختیاری در اسکن SNI |
| `-repeat` | `5` | رتبه‌بندی پایداری: تست تکراری نتیجه‌های باز IP و SNI. در تست DNS: ۳ کوئری واقعی برای حداکثر ۲۰۰ ریزالورِ clean/answered (۱ = هر دو خاموش) |
| `-paths` | `false` | داخل تست IP: مسیرهای باز جامانده (چند پورت TCP + UDP/53 + QUIC) |
| `-paths-ext` / `-udp` / `-tcp-ports` | | فقط همراه `-paths`: حالت گسترده / خاموش‌کردن UDP (`-udp=false`) / پورت‌های TCP |
| `-vantage` | | محل اسکن: `iran` / `abroad` / `mobile` |
| `-workers` | `100` | تعداد تست همزمان (اسکن کامل: پیش‌فرض ۵۰۰) |
| `-timeout` | `2s` | مهلت هر تست |
| `-rate` | `0` | سقف تست در ثانیه (0 = بدون سقف؛ اسکن کامل: پیش‌فرض ۵۰۰) |
| `-out` | `results` | پیشوند خروجی |
| `-tag` | | برچسب روی همه‌ی نتیجه‌ها (مثلاً `foreign-server`) |
| `-yes` | `false` | رد کردن تأیید اسکن بزرگ (بیش از ۵۰۰٬۰۰۰ بررسی) و اسکن کامل |
| `-data` | `data` | پوشه‌ی فایل‌های دیتا |

## خروجی / Output

اسکن معمولی دو فایل JSON می‌نویسد:

- `<out>.json` — فقط نتیجه‌های باز
- `<out>-verdicts.json` — همه‌ی حکم‌ها (جریانی نوشته می‌شود؛ حافظه محدود می‌ماند)
- `<out>-best.txt` — فهرست آماده‌ی کپی (فقط ASCII): `IP`، `IP:پورت` یا `IP SNI`

نتیجه‌ی باز بعد از چند بار تست دوباره با `stability` (loss، jitter، median) و `rank` رتبه می‌گیرد؛ ترتیب: اول loss، بعد jitter، بعد median، پس IP سریعِ ناپایدار هیچ‌وقت جلوی IP کندِ پایدار نمی‌افتد.
در تست DNS هر ریزالور برتر ۳ کوئری با ID تازه می‌گیرد؛ جواب‌ها اعتبارسنجی می‌شوند (`ok / mismatch / blockpage / timeout / malformed / error`) و حکم `stable / unstable / failed` و ده ریزالور برتر چاپ می‌شود.
همین ریزالورها یک تست «بزرگ‌ترین پاسخ دریافتی» هم می‌گیرند (حداکثر ۳ کوئری هرکدام، نزولی ۴۰۹۶ ← ۱۲۳۲ ← ۵۱۲، با اولین پاسخ معتبر تمام می‌شود). کوئری ثابت برای همه: `. DNSKEY` با DO=1. نتیجه `large-ok` (پاسخ معتبر و بدون TC با حداقل ۱۲۳۲ بایت) / `small-only` (پاسخ معتبر ولی کوچک‌تر یا TC=1، یا اندازه‌ی بزرگ timeout و کوچک جواب داد) / `unknown` (بی‌جواب، FORMERR/BADVERS، خطای محلی، یا rcode خطا). در JSON زیر `stability.reply_size` با `max_reply_bytes` است. **این MTU نیست و fragmentation را نمی‌بیند؛ فقط مسیر برگشت سنجیده می‌شود.** ترتیب رتبه‌ی DNS: خطا، کلاس پاسخ (`large-ok` > `small-only` > `unknown`)، jitter، median؛ رتبه‌ی IP/SNI تغییر نکرده.
در اسکن SNI برای هر SNI یک خط مبنای تازه، موازی با تست اصلی، زده می‌شود (بدون کش)؛ خطای محلی در خط مبنا حکم موفقِ هندشیک هدف را پاک نمی‌کند.
حالت مسیرها (`-paths`) فایل `<out>-paths.json` (یا در منو `results-paths-<زمان>.json`) و `-best.txt` می‌نویسد. در UDP «بی‌جواب» یعنی «نامعلوم».
با Ctrl+C نتیجه‌ی بخش انجام‌شده ذخیره می‌شود (علامت «ناقص»)؛ در اسکن کامل چک‌پوینت دقیق است و `-resume` بدون جاافتادگی و تکرار ادامه می‌دهد.

اسکن کامل ایران سه فایل می‌نویسد:

- `<out>.jsonl` — جریانی، هر خط یک JSON؛ فقط open و refused
- `<out>.state.json` — چک‌پوینت برای `-resume`
- `<out>-prefixes.json` — خلاصه‌ی /24 (مرتب‌شده)

```json
{"ip":"8.8.8.8","port":443,"open":true,"latency_ms":15,"mode":"tcp","vantage":"abroad","ts":"2026-12-03T20:45:03Z"}
```

هر نتیجه `vantage` (محل اسکن: `iran` / `abroad` / `mobile`) و `ts` (زمان
اسکن، RFC3339) دارد؛ اگر خالی باشند حذف می‌شوند.

## فایل‌های دیتا / Data files

| File | Contents |
|---|---|
| `data/iran-ranges.txt` | 1,976 CIDR، 10,841,088 IP (RIPE NCC، 2026-11-28، مقایسه با ipdeny) |
| `data/resolvers.txt` | 19,649 ریزالور (معروف‌ها + لیست Arian + public-dns.info) |
| `data/resolvers-private.txt` | 130 ریزالور خصوصی 10.x — فقط از داخل شبکه‌ی ایران کار می‌کند |
| `data/sni-candidates.txt` | 359 نام SNI (جهانی، گیمینگ/CDN، ایرانی) |
| `data/cdn-ranges.txt` | 651 CIDR از منابع رسمی (Google، Cloudflare، Fastly، CloudFront) |
| `data/exclude.txt` | رنج‌های private/reserved/multicast که هرگز اسکن نمی‌شوند |
| `data/ipv6-targets.txt` | 8 هدف IPv6 شناخته‌شده (فقط لیست هدف، نه اسکن رنج) |

## ساخت و تست / Build & test

```bash
go vet ./...
go test -race ./...   # 70 تست
go build -o outage-scanner .
```

نیاز به Go 1.24 یا بالاتر. / Needs Go 1.24+.

## فایل‌ها / Files

- `main.go` — کد اصلی اسکنر
- `fullscan.go` — اسکن کامل ایران
- `snistage.go` — اسکن SNI مرحله‌ای
- `dnsx.go` — حکم بلاک‌پیج و TCP/53 و IPv6
- `embed.go` — داده‌های داخل باینری (نصب آفلاین)
- `engine.go` — موتور اسکن (قطع امن، آمار زنده، حافظه‌ی محدود)
- `robust.go` — خطای محلی، محدودیت‌های Termux، اعتبارسنجی ورودی
- `stability.go` — رتبه‌بندی پایداری و خروجی best
- `dnsstability.go` — رتبه‌بندی پایداری ریزالورهای DNS
- `dnsreply.go` — تست «بزرگ‌ترین پاسخ دریافتی» (مسیر برگشت) برای ریزالورها
- `paths.go` — حالت مسیرهای باز جامانده (داخل تست IP)
- `tools/update-datacenter-ranges.py` — ساخت `data/datacenter-ranges.txt` از RIPEstat (اختیاری؛ آفلاین چیزی نمی‌نویسد)
- `parse_test.go`, `menu_test.go`, `fullscan_test.go`, `snistage_test.go`, `dnsx_test.go`, `embed_test.go`, `regress_test.go`, `paths_test.go`, `dnsstability_test.go` — تست‌ها (شامل بزرگ‌ترین پاسخ دریافتی)
- `install.sh` — نصب‌کننده (می‌سازد، نصب می‌کند، منو را باز می‌کند؛ `--local` آفلاین)
- `release.sh` — ساخت tarball آفلاین (amd64 + arm64 + sha256)
- `data/` — فایل‌های دیتا
- `go.mod` — بدون وابستگی (فقط stdlib)

## قابلیت‌های حذف‌شده / Removed

site mode، subdomain scan، reverse IP، diff، re-check، full sweep، IP list scan،
QUIC، DoT/DoH جداگانه، CSV/TXT، Settings و زیرمنوی «ابزارهای بیشتر». برنمی‌گردند.
