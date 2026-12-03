# outage-scanner v5

اسکنر ساده‌ی شبکه با Go — فقط کتابخانه‌ی استاندارد، بدون هیچ وابستگی خارجی.
برای اینکه بفهمیم موقع قطعی اینترنت چه چیزی هنوز کار می‌کند.

A simple network scanner in Go — stdlib only, no external dependencies.
It does exactly **3 things**:

| # | قابلیت / Feature | کار / What it does |
|---|---|---|
| 1 | **تست IP** (TCP) | کدام IPها روی پورت‌های داده‌شده باز هستند (پیش‌فرض 443). یک CIDR یا نمونه‌ای از رنج‌های ایران. / TCP connect scan of a CIDR or a sample of the Iran ranges. |
| 2 | **تست DNS** | تست ریزالورها با حکم عمیق نسبت به ریزالورهای مطمئن: `clean / hijacked / filtered / refused / timeout`. A + AAAA، DNSSEC، EDNS، تست wildcard. DoT/DoH فقط به‌عنوان بخش اختیاری همین اسکن. / Resolver sweep with deep verdicts. |
| 3 | **اسکن SNI** | TLS handshake با یک SNI روی IPهای هدف؛ حکم بر اساس SAN: `sni-match / sni-wildcard / sni-mismatch`. / TLS handshake with an SNI, SAN-aware verdicts. |

> ⚠️ **هشدار / Warning** — فقط رنج‌هایی را اسکن کنید که مال خودتان است یا اجازه‌ی تستشان را دارید.
> اسکن واقعی را روی سرور خودتان انجام دهید، نه روی لپ‌تاپ.
> Only scan ranges you own or are allowed to test. Run real scans on your own server.

## نصب / Install

روی یک سرور لینوکس (Debian/Ubuntu و مشابه)، با root:

```bash
curl -Ls https://raw.githubusercontent.com/museovj28gjw/outage-scanner/main/install.sh | sudo bash
```

یا اول فایل را دانلود کن:

```bash
curl -Ls https://raw.githubusercontent.com/museovj28gjw/outage-scanner/main/install.sh -o install.sh
sudo bash install.sh
```

نصب‌کننده: Go (نسخه ۱٫۲۳ یا بالاتر) را در صورت نبودن نصب می‌کند، سورس را می‌سازد،
`/usr/local/bin/outage-scanner` و `/usr/local/share/outage-scanner/data` را نصب می‌کند
و **بلافاصله منوی اسکنر را باز می‌کند**. نتیجه‌ی اسکن‌ها در همان پوشه‌ای ذخیره می‌شود
که نصب‌کننده را از آن اجرا کردی. اگر فقط نصب می‌خواهی (بدون منو):

```bash
curl -Ls https://raw.githubusercontent.com/museovj28gjw/outage-scanner/main/install.sh | sudo bash -s -- --no-menu
```

بعد از نصب، هر وقت خواستی فقط بنویس: `outage-scanner`

The installer installs Go >= 1.23 if needed, builds, installs, and then
opens the menu right away (it also works through `curl | bash`: the menu
reads the keyboard from `/dev/tty`).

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
- سؤال «سرور کجاست؟ (ایران / خارج)» فقط یک بار، و فقط داخل اسکن SNI پرسیده می‌شود.
- اعداد فارسی هم قبول است (۳ مثل 3).
- هر اسکن فایل‌های خودش را دارد: `results-tcp-<تاریخ>-<ساعت>.json`، `results-dns-...`، `results-sni-...`
  (اسکن بعدی فایل قبلی را پاک نمی‌کند).
- اسکن خیلی بزرگ (بیش از ۵۰۰٬۰۰۰ بررسی) در منو رد می‌شود و منو بسته نمی‌شود.

پوشه‌ی دیتا خودکار پیدا می‌شود: `-data` اگر داده شود، وگرنه `./data`، وگرنه
`/usr/local/share/outage-scanner/data`.

## خط فرمان / Command line

```bash
# 1. تست IP
outage-scanner -cidr 1.2.3.0/24 -ports 443,80
outage-scanner -ranges data/iran-ranges.txt -max-ips 1000 -shuffle -ports 443 -rate 500

# 2. تست DNS
outage-scanner -resolvers data/resolvers.txt -dns example.com -workers 200 -rate 200
outage-scanner -resolvers data/resolvers.txt -dot -doh        # DoT/DoH فقط داخل همین اسکن

# 3. اسکن SNI
outage-scanner -cidr 1.1.1.1/32 -sni www.google.com
outage-scanner -cidr 2.57.3.0/24 -sni-list data/sni-candidates.txt
```

| Flag | Default | معنی / Meaning |
|---|---|---|
| `-menu` | `false` | منوی تعاملی (بدون پرچم در ترمینال هم باز می‌شود) |
| `-cidr` | `8.8.8.8/32` | رنج IP (حداکثر /16) |
| `-ports` | `443,53,80` | پورت‌ها در تست IP |
| `-ranges` | | فایل CIDR برای نمونه‌برداری، مثلاً `data/iran-ranges.txt` |
| `-max-ips` | `1000` | سقف نمونه از `-ranges` |
| `-shuffle` | `false` | نمونه قاطی شود |
| `-resolvers` | | فایل ریزالورها (تست DNS) |
| `-dns` | | دامنه‌ی تست DNS (پیش‌فرض در sweep: `example.com`) |
| `-dns2` | | دامنه‌ی دوم برای دقت بیشتر |
| `-qtypes` | `A,AAAA` | نوع رکوردها |
| `-control` | `8.8.8.8,1.1.1.1` | ریزالورهای مطمئن برای مقایسه |
| `-dot` / `-doh` | `false` | فقط همراه `-resolvers` |
| `-sni` | | یک SNI روی پورت 443 |
| `-sni-list` | | فایل SNI (هر خط یک نام) |
| `-workers` | `100` | تعداد تست همزمان |
| `-timeout` | `2s` | مهلت هر تست |
| `-rate` | `0` | سقف تست در ثانیه (0 = بدون سقف) |
| `-out` | `results` | پیشوند خروجی |
| `-tag` | | برچسب روی همه‌ی نتیجه‌ها (مثلاً `foreign-server`) |
| `-yes` | `false` | رد کردن تأیید اسکن بزرگ (بیش از ۵۰۰٬۰۰۰ بررسی) |
| `-data` | `data` | پوشه‌ی فایل‌های دیتا |

## خروجی / Output

هر اسکن دقیقاً دو فایل JSON می‌نویسد، و چیز دیگری نه:

- `<out>.json` — فقط نتیجه‌های باز
- `<out>-verdicts.json` — همه‌ی حکم‌ها (open, hijacked, filtered, refused, timeout, ...)

```json
{"ip":"8.8.8.8","port":443,"open":true,"latency_ms":15,"mode":"tcp"}
```

## فایل‌های دیتا / Data files

| File | Contents |
|---|---|
| `data/iran-ranges.txt` | 1,976 CIDR، 10,841,088 IP (RIPE NCC، 2026-11-28، مقایسه با ipdeny) |
| `data/resolvers.txt` | 12,028 ریزالور (معروف‌ها + لیست Arian + public-dns.info) |
| `data/resolvers-private.txt` | 130 ریزالور خصوصی 10.x — فقط از داخل شبکه‌ی ایران کار می‌کند |
| `data/sni-candidates.txt` | 22 نام SNI (جهانی، گیمینگ/CDN، ایرانی) |

## ساخت و تست / Build & test

```bash
go vet ./...
go test ./...        # 35 test: 29 در parse_test.go + 6 در menu_test.go
go build -o outage-scanner .
```

نیاز به Go 1.23 یا بالاتر. / Needs Go 1.23+.

## فایل‌ها / Files

- `main.go` — کل کد اسکنر
- `parse_test.go`, `menu_test.go` — تست‌ها
- `install.sh` — نصب‌کننده (می‌سازد، نصب می‌کند، منو را باز می‌کند)
- `data/` — فایل‌های دیتا
- `go.mod` — بدون وابستگی

## قابلیت‌های حذف‌شده / Removed

site mode، subdomain scan، reverse IP، diff، re-check، full sweep، IP list scan،
QUIC، DoT/DoH جداگانه، CSV/TXT، Settings و زیرمنوی «ابزارهای بیشتر». برنمی‌گردند.
