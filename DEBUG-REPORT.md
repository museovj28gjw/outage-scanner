# outage-scanner v6 — DEBUG-REPORT (گزارش دیباگ نهایی)

تاریخ: 2026-12-03 (شب). مبنا: v5 fixed، کامیت GitHub
`216fa119f4f0f9f7b2684a19bfad7a5bd90557f4` (شاخه‌ی main).
پروژه‌ی نهایی در: `~/workspace/outage-scanner-v6-work/outage-scanner/`
(زیپ + همین گزارش تحویل داده می‌شود؛ **به GitHub پوش نشده**).

## چه چیزی انجام شد

### P0-A — اسکن کامل ایران (تست IP، از سرور خارج)
- فایل جدید `fullscan.go` + تست `fullscan_test.go` (۱۳ تست).
- ژنراتور تنبل (lazy) روی CIDRها: حافظه ثابت (فقط یک رشته‌ی IP در هر بار)،
  ترتیب شبه‌تصادفی با `-seed` (همان seed + همان رنج‌ها = همان ترتیب؛
  seed صفر = یک ترتیب ثابت).
- چک‌پوینت/ادامه: فایل `<out>.state.json` + پرچم `-resume`؛
  Ctrl+C چک‌پوینت + خلاصه‌ی /24 را ذخیره می‌کند و خارج می‌شود؛
  هر ۱۰ ثانیه هم خودکار ذخیره می‌شود. موقع ادامه، seed از چک‌پوینت
  خوانده می‌شود (seedای که با `-resume` بدهی نادیده گرفته می‌شود).
- خروجی جریانی: فقط open و refused در `<out>.jsonl` نوشته می‌شوند
  (هر خط یک JSON)؛ timeout/closed/unreachable فقط شمرده می‌شوند.
- ورکر تا ۲۰۰۰۰، سقف فایل‌باز (NOFILE) بالا برده می‌شود، نرخ سراسری
  `-rate` (پیش‌فرض ۵۰۰ در ثانیه)، پیشرفت + زمان باقی‌مانده هر ۵ ثانیه،
  تخمین زمان قبل از شروع، پیش‌فرض محافظه‌کارانه.
  پیش‌فرض‌های اسکن کامل ۵۰۰ ورکر / ۵۰۰ در ثانیه‌اند و فقط وقتی کاربر
  `-workers` یا `-rate` را صریح بدهد عوض می‌شوند (پیش‌فرض ۱۰۰ فلگ
  سراسری `-workers` پیش‌فرض اسکن کامل نیست) — در منو هم همین‌طور.
- تأیید صریح: در خط فرمان `-all-ranges` + `-yes` با هم لازم‌اند؛
  بدون `-yes` هشدار فارسی چاپ می‌شود و هیچ اسکنی انجام نمی‌شود.
  در منو: تست IP ← «رنج‌های ایران — اسکن کامل» (سؤال محل سرور،
  نمایش هشدار، تأیید صریح).
- `data/exclude.txt` (جدید) + لیست داخلی: private، loopback، link-local،
  CGNAT، documentation، multicast، reserved — هرگز اسکن نمی‌شوند،
  حتی اگر در فایل رنج‌ها باشند. آدرس شبکه و broadcast هم رد می‌شوند.
- حکم‌های دقیق TCP: `open / refused / timeout / unreachable / closed`
  (تابع جدا، `checkTCP` قدیمی دست نخورده).
- خلاصه‌ی /24: فایل `<out>-prefixes.json`، مرتب‌شده.
- TLS اختیاری روی 443 باز: `-tls-verify` ← `tls-ok / tcp-only`.
- پورت پیش‌فرض اسکن کامل فقط `[443]` است، مگر `-ports` داده شود.

### P0-B — اسکن SNI مرحله‌ای (از داخل ایران)
- فایل جدید `snistage.go` + تست `snistage_test.go` (۱۲ تست).
  تابع قدیمی `checkSNI` حذف شد؛ جایش `sniStagedChecker` آمد.
- حکم‌های مرحله‌ای: `tcp-timeout / tcp-refused / tls-timeout / tls-reset /
  tls-alert / tls-ok` + حکم‌های SAN (`tls-ok/sni-match`،
  `tls-ok/sni-wildcard`، `tls-ok/sni-mismatch`، `tls-ok/sni-no-cert`).
- باگ تحلیلی درست شد: Dial و handshake جدا شدند (اول `net.Dialer`، بعد
  `tls.Client` با مهلت جدا). پس alertـِ TLS دیگر با RST یکی نمی‌شود؛
  `tls-alert` یعنی مسیر باز است (`Open=true`) و متن alert در Detail
  ذخیره می‌شود.
- خط مبنا/کنترل: هر تست SNI یک handshake هم با SNI خنثی روی همان IP
  می‌زند (`-sni-baseline`؛ خالی = بدون SNI). حکم‌ها:
  `sni-blocked` (فقط این SNI کشته شده)، `ip-blocked` (IP/پورت مرده)،
  `sni-allowed` (فقط این SNI رد می‌شود)؛ وگرنه حکم مرحله‌ای می‌ماند و
  Detail نشان می‌دهد `control=both-open baseline=...`.
- front-check اختیاری: `-host` بعد از handshake موفق یک GET از نوع HTTP/1.1
  با همان Host می‌فرستد؛ Detail می‌شود `front-ok status=N server=...`
  (یا `front-fail: ...`). فقط بعد از `tls-ok` اجرا می‌شود.
- `data/cdn-ranges.txt` (جدید): ۲۸۵ CIDR یکتای IPv4 (حدود ۳۰٫۳ میلیون IP)
  از منابع رسمی — Google، Cloudflare، Fastly، CloudFront — تاریخ و منبع
  در سربرگ فایل. در منو، وقتی محل سرور «ایران» است، اسکن SNI گزینه‌ی
  «لبه‌های CDN» را به‌عنوان هدف پیشنهاد می‌کند (نمونه‌برداری، پیش‌فرض ۱۰۰ IP).
- صداقت در راهنما: SNI-spoofing فقط وقتی کار می‌کند که کنترل بر اساس SNI
  باشد؛ اگر قطعی بر اساس لیست سفید IP/ASN باشد، فقط IPهای لیست سفید
  (یا رله داخل دیتاسنتری که در لیست سفید است) کار می‌کنند — برای همین
  P0-A لازم است. دقیق‌ترین روش، تست با سرور TLS خودت در خارج است.

### P1 — DNS: بلاک‌پیج + دامنه‌ی دوم + TCP/53
- فایل جدید `dnsx.go` + تست `dnsx_test.go` (۶ تست).
- حکم بلاک‌پیج: اگر جواب داخل رنج شناخته‌شده‌ی صفحه‌ی فیلتر ایران
  `10.10.34.0/23` باشد، حکم `blockpage` می‌شود (open=true) به‌جای
  `hijacked`. **عمداً محدود شده:** در متن خواسته، «هر IP خصوصی» هم گفته
  شده بود، ولی تست موجود `10.0.0.1` را `hijacked` می‌خواهد و فایل
  `parse_test.go` را نباید عوض کرد — پس قانون سراسریِ IP خصوصی، آن تست
  را می‌شکست. تابع کمکیِ کلی (هر IP خصوصی) هست و تست شده؛ فقط سیم‌کشی
  داخل `dnsVerdict` از قانون محدود (فقط رنج فیلتر) استفاده می‌کند.
  سؤال باز برای کاربر: آیا همه‌ی جواب‌های خصوصی باید `blockpage` شوند؟
  اگر بله، مثال hijacked در تست باید به یک IP عمومی عوض شود.
- دامنه‌ی دوم: منو می‌پرسد «دامنه‌ی دوم (فیلترشده، خالی = رد شود)»؛
  خط فرمان از قبل `-dns2` داشت. دامنه‌ی اولِ خنثی (`example.com`) نشان
  می‌دهد ریزالور اصلاً به اینترنت آزاد می‌رسد یا نه، دامنه‌ی دومِ
  فیلترشده نشان می‌دهد فیلتر می‌کند یا نه. آیتم منوی جدید نیست.
- TCP/53: پرچم `-tcp53` (فقط خط فرمان) در همان sweep روی هر ریزالور
  TCP/53 را هم dial می‌زند؛ Detail می‌شود `tcp53=open / tcp53=closed`.
  قابلیت جدا نیست، آیتم منو نیست، هیچ UDPای در کار نیست (dial ساده‌ی TCP).

### P1 — شرایط قطعی: داده‌ی داخلی + نصب آفلاین
- فایل جدید `embed.go` + تست `embed_test.go` (۳ تست): داده‌های `data/`
  با `//go:embed` داخل باینری هم هستند (فقط stdlib).
  `main()` بعد از پیدا کردن پوشه‌ی data، آن را آماده می‌کند: پوشه‌ی
  موجود دست نخورده برمی‌گردد و هرگز بازنویسی نمی‌شود؛ اگر پوشه‌ای روی
  دیسک نباشد، فایل‌های داخلی در پوشه‌ی کش ساخته می‌شوند. `-data` هنوز
  بر همه‌چیز مقدم است — و جایگزینی با کش فقط وقتی انجام می‌شود که
  `-data` صریح داده نشده باشد: اگر کاربر صریحاً `-data` به پوشه‌ای
  ناموجود بدهد، خطای معمولیِ «پوشه پیدا نشد» می‌گیرد و بی‌صدا به کش
  برنمی‌گردد.
- `release.sh` (جدید): باینری استاتیک linux/amd64 + linux/arm64 می‌سازد
  (بدون CGO، بدون دانلود ماژول) و هر کدام را با پوشه‌ی `data/` در یک
  tarball با sha256 می‌گذارد. تست شد: هر دو معماری ساخته شدند.
- `install.sh`: حالت آفلاین `--local <tarball|dir>` (روی سرور به GitHub
  یا go.dev یا apt نیازی نیست)؛ با tarballِ آماده، Go هم لازم نیست.
  نسخه‌ی پیش‌فرض دانلود Go از 1.23.4 به 1.24.0 برده شد. هر ۱۰ باگ
  اصلاح‌شده‌ی v5 سر جایشان ماندند. هر دو حالت (tarball و پوشه‌ی پروژه)
  در یک prefix موقت تست شدند: باینری + هر ۷ فایل data نصب شدند،
  باینری اسکن اجرا کرد و منو بعد از نصب باز شد.
- `go.mod`: ‏`go 1.23` ← ‏`go 1.24` (تست‌ها از `t.Chdir` استفاده می‌کنند
  که go1.24 می‌خواهد؛ خود فایل تست عوض نشده).

### P2 — IPv6 فقط برای لیست هدف‌ها (نه اسکن رنج)
- `loadIPList` حالا IPv6 هم قبول می‌کند (چک قدیمیِ `To4() == nil` هر
  آدرس IPv6 را رد می‌کرد). `expandCIDR` فقط IPv4 مانده و دست نخورده.
  بقیه‌ی کد (`checkTCP`، `checkSNIStaged`، `newDNSClient`، DoT، DoH)
  از قبل با `JoinHostPort` درست کار می‌کردند.
- `data/ipv6-targets.txt` (جدید): ۸ آدرس v6 شناخته‌شده (DNSهای anycast
  گوگل/کلادفلر/Quad9/OpenDNS).

### مدل vantage (محل اسکن)
- نتیجه‌ی هر اسکن دو فیلد جدید دارد: `vantage` (`iran | abroad | mobile`)
  و `ts` (زمان اسکن، RFC3339 UTC). هر دو در JSON می‌آیند و اگر خالی باشند
  حذف می‌شوند. خط فرمان: `-vantage iran|abroad|mobile` (مقدار دیگر خطا
  می‌دهد). منو: سؤال «سرور کجاست؟» (یک بار، فقط وقتی لازم است) حالا
  vantage را هم می‌گذارد. mobile فقط از خط فرمان.
- قانون «کاندید، نه اثبات»: آخر هر اسکن کامل چاپ می‌شود و مستند است —
  IPای از ایران که از بیرون جواب می‌دهد فقط کاندید است؛ اثبات نهایی
  باید از داخل همان شبکه باشد.

### داده‌ها (بزرگ‌تر شد)
- `data/sni-candidates.txt`: ‏۶۷ ← **۳۴۰ نام** (جهانی، گیمینگ/CDN، ایرانی؛
  همه واقعی و پرکاربرد).
- `data/resolvers.txt`: ‏۱۲۰۳۶ ← **۱۹۶۴۹** (۷٬۶۱۳ مورد جدید از public-dns.info، trickest، DNSCrypt v3 و dnsprivacy.org — با حذف تکراری‌ها).
- `data/cdn-ranges.txt`: جدید — ۲۸۵ CIDR یکتا (IPv4) از منابع رسمی،
  دانلود 2026-12-03: Google ‏۱۳۲، Cloudflare ‏۱۵، Fastly ‏۲۱،
  CloudFront ‏۱۱۷. مجموع ~۳۰ میلیون IP (فقط نمونه‌برداری، نه اسکن کامل
  بدون `-max-ips`).
- `data/exclude.txt`: جدید — رنج‌های private/reserved/multicast که هرگز
  اسکن نمی‌شوند.
- `data/ipv6-targets.txt`: جدید — ۸ هدف v6 شناخته‌شده.
- هیچ تستی به تعداد دقیق لیست‌ها وابسته نیست؛ تست‌های لودر همچنان پاس‌اند.

## قیدهای کاربر که رعایت شد
- هیچ قابلیت اضافی بی‌خود اضافه نشد. UDP فقط همان DNS روی UDP/53 است که
  از قبل در قابلیت ۲ بود. هیچ اسکن UDP جداگانه، هیچ QUIC، هیچ آیتم منوی
  جدید. فقط ۳ قابلیت: تست IP (TCP)، تست DNS، اسکن SNI. منو دقیقاً
  ۳ گزینه + خروج.
- موارد **[تصمیم کاربر]** پیاده نشدند (فقط در گزارش): (۱) حالت
  canary/authoritative برای DNS، (۲) ورودی از نتیجه‌ی اسکن قبلی
  (`-targets-from`)، (۳) برگرداندن diff / مقایسه‌ی baseline با قطعی.

## مبنا (قبل از کار)
- نقطه شروع: v5 fixed، کامیت GitHub `216fa119f4f0f9f7b2684a19bfad7a5bd90557f4`.
- `go.mod` روی `go 1.23` بود ولی `parse_test.go` از `t.Chdir` (نیازمند
  go1.24) استفاده می‌کرد → تست‌ها اصلاً ساخته نمی‌شدند. `go.mod` به
  `go 1.24` برده شد و پیش‌فرض دانلود Go در `install.sh` هم به `1.24.0`
  برده شد.
- خطای پچِ بلاک‌پیج (درست شد): اولین نسخه‌ی پچ، آکولاد بسته‌شدن حلقه‌ی
  `for` در `dnsVerdict` را جا انداخته بود و کل فایل خراب شد؛ با اضافه
  کردن آکولاد درست شد و بعد `go vet` تمیز شد.

## تست‌ها — نتیجه
- `gofmt -l .` تمیز. `go vet ./...` تمیز. `go build` تمیز.
- `go test -race -count=1 ./...`: **۶۸ پاس، ۱ FAIL** (مجموع ۶۹ تست:
  ۳۵ تست قدیمی + ۳۴ تست جدید). تست‌های جدید: ۱۳ تا fullscan،
  ۱۲ تا snistage، ۶ تا dnsx، ۳ تا embed — همه پاس.
- تنها FAIL: ‏`TestDNSClientIgnoresStaleReply` — روی مبنای v5ِ دست‌نخورده
  هم FAIL می‌دهد: سندباکس جواب UDP روی loopback را برنمی‌گرداند
  (سرور پاکت را می‌گیرد ولی read کلاینت timeout می‌خورد؛ با برنامه‌ی
  کوچک جدا تایید شد). باگ کد نیست؛ روی سرور واقعی باید پاس شود.
- ‏`TestSNIStagedAlert` یک بار در اجرای اول FAIL داد و بعد ۵ بار پشت سر
  هم + در اجرای `-race` پاس شد — یک اتفاق گذرا، تکرار نشد.

## چه چیزی تست زنده شد (در سندباکس)
- اسکن TCP روی loopback (باز/بسته)، اسکن SNI با سرور TLS محلی
  (خودساخته، cert برای example.com)، اسکن DNS با ریزالورهای خارجی،
  اسکن کامل با رنج کوچک `1.1.1.0/30`، رد بدون `-yes`، ادامه با
  `-resume`، ساخت ریلیز (`release.sh`، هر دو معماری + sha256)، نصب
  آفلاین `--local` با tarball و با پوشه‌ی پروژه، باز شدن منو بعد از نصب.
- نمونه‌های واقعی پایین‌تر آمده‌اند.

## چه چیزی تست زنده نشد (شبکه‌ی سندباکس بسته است)
- اسکن واقعی روی اینترنتِ ایران (TCP/DNS/SNI از داخل و خارج)،
  دانلود واقعی از GitHub و go.dev، نصب واقعی با `install.sh` روی سرور
  (فقط حالت `--local` تست شد)، اسکن کاملِ واقعیِ ۱۰٫۸ میلیون IP
  (فقط نمونه‌ی ۲ IPای تست شد)، تست SNI با سرور واقعی که SNI را رد
  می‌کند (alert/reset فقط در تست‌های واحد با سرور محلی پوشش داده شد).
- این‌ها باید روی سرور خود کاربر امتحان شوند.

## خروجی نمونه‌ی هر حالت (واقعی، از اجراهای بالا)

### ۱) تست IP (TCP) — loopback
دستور: اسکن `127.0.0.1/32` روی پورت‌های 18080 (باز) و 18081 (بسته)،
با `-vantage abroad -tag loopback-demo`.
```text
cidr=127.0.0.1/32 ips=1
mode=tcp ports=[18080 18081] workers=4 timeout=2s
OPEN  127.0.0.1:18080  0ms  [tcp]

تمام شد: 2 بررسی، 1 باز.
```
`sample-tcp.json` (فقط بازها) — توجه به `vantage` و `ts`:
```json
[
  {
    "ip": "127.0.0.1",
    "port": 18080,
    "open": true,
    "latency_ms": 0,
    "mode": "tcp",
    "detail": "",
    "tag": "loopback-demo",
    "vantage": "abroad",
    "ts": "2026-12-03T20:45:03Z"
  }
]
```

### ۲) اسکن SNI — سرور TLS محلی
دستور: `-cidr 127.0.0.1/32 -sni example.com -sni-baseline www.google.com
-host example.com -vantage iran` روی سرور TLS محلی با cert برای example.com.
```text
mode=sni sni=example.com workers=2 timeout=3s
OPEN  127.0.0.1:443  10ms  [sni] sni=example.com staged=tls-ok cert=example.com sans=example.com,www.example.com front-ok status=200 server=v6-demo control=both-open baseline=tls-ok
```
```json
[
  {
    "ip": "127.0.0.1",
    "port": 443,
    "open": true,
    "latency_ms": 10,
    "mode": "sni",
    "detail": "sni=example.com staged=tls-ok cert=example.com sans=example.com,www.example.com front-ok status=200 server=v6-demo control=both-open baseline=tls-ok",
    "verdict": "tls-ok/sni-match",
    "tag": "sni-demo",
    "vantage": "iran",
    "ts": "2026-12-03T20:45:24Z"
  }
]
```

### ۳) تست DNS — ریزالورهای خارجی (سندباکس جواب واقعی نمی‌دهد)
دستور: `-resolvers res-ext.txt -dns example.com -vantage iran` با 8.8.8.8 و
1.1.1.1. سندباکس UDP/53 را قطع می‌کند و هر دو با REFUSED برگشتند
(حکم‌ها واقعی‌اند، جواب‌ها واقعی نیستند — روی سرور واقعی باید
`clean`/`hijacked`/`blockpage` دیده شود).
```text
mode=dns-sweep file=res-ext.txt resolvers=2 domain=example.com qtypes=A,AAAA workers=2 timeout=3s rate=0/s dot=false doh=false tcp53=false
warning: control resolvers [8.8.8.8 1.1.1.1] did not answer — verdicts will be 'open-unverified'
Verdicts: refused=2
```
```json
[
  {
    "ip": "8.8.8.8",
    "port": 53,
    "open": false,
    "latency_ms": 12008,
    "mode": "dns",
    "detail": "domain=example.com rcode=REFUSED answers=0 verdict=refused",
    "verdict": "refused",
    "tag": "dns-demo",
    "vantage": "iran",
    "ts": "2026-12-03T20:45:51Z"
  }
]
```

### ۴) اسکن کامل ایران — نمونه‌ی کوچک `1.1.1.0/30`
دستور: `-all-ranges -yes -ranges ranges-tiny.txt -seed 7 -workers 4
-rate 50 -out sample-full -vantage abroad`. از ۴ IP رنج، ۲ تا قابل
استفاده‌اند (آدرس شبکه و broadcast رد می‌شوند)؛ ترتیب با seed 7
جابه‌جا شده (اول 1.1.1.2، بعد 1.1.1.1).
```text
اسکن کامل ایران: 2 IP × 1 پورت = 2 بررسی
seed=7 workers=4 rate=50/s timeout=2s tls-verify=false
تخمین زمان: حدود 0 ثانیه (با نرخ 50 بررسی در ثانیه)

تمام شد: 2 بررسی، 2 باز، 0 refused، 0 timeout، 0 unreachable، 0 closed — در 0 ثانیه
زنده‌ها در sample-full.jsonl — خلاصه‌ی /24 در sample-full-prefixes.json — چک‌پوینت در sample-full.state.json
یادآوری: IPای که از بیرون جواب می‌دهد فقط «کاندید» است — اثبات نهایی دسترسی از داخل همان شبکه لازم است.
```
`sample-full.jsonl`:
```json
{"ip":"1.1.1.2","port":443,"open":true,"latency_ms":0,"mode":"tcp","detail":"","verdict":"open","tag":"full-demo","vantage":"abroad","ts":"2026-12-03T20:45:55Z"}
{"ip":"1.1.1.1","port":443,"open":true,"latency_ms":0,"mode":"tcp","detail":"","verdict":"open","tag":"full-demo","vantage":"abroad","ts":"2026-12-03T20:45:55Z"}
```
`sample-full-prefixes.json`:
```json
[
  {
    "prefix": "1.1.1.0/24",
    "open": 2,
    "refused": 0,
    "sampled": 2
  }
]
```
`sample-full.state.json`:
```json
{
  "seed": 7,
  "index": 2,
  "checked": 2,
  "open": 2,
  "refused": 0,
  "timeout": 0,
  "unreachable": 0,
  "started": "2026-12-03T20:45:55Z"
}
```
بدون `-yes` (باید رد شود — شد):
```text
هشدار: این اسکن همه‌ی رنج‌های ایران را اسکن می‌کند (حدود ۱۰٫۸ میلیون IP).
- فقط از سرور خودت اجرا کن — نه از کامپیوتر شخصی و نه از شبکه‌ای که مال تو نیست.
- ارائه‌دهنده‌ی سرور (هاست) ممکن است به‌خاطر حجم اسکن، شکایت abuse بفرستد یا سرور را ببندد.
- بدون اجازه‌ی صریح، ادامه نده.
اسکن کامل ایران بدون تأیید صریح انجام نمی‌شود: -all-ranges و -yes را با هم بده، یا در منو دو بار تأیید کن
```
با `-resume` (seed داده‌شده 99 نادیده گرفته شد، seed 7 از چک‌پوینت برگشت):
```text
اسکن کامل ایران: 2 IP × 1 پورت = 2 بررسی
seed=7 workers=2 rate=50/s timeout=2s tls-verify=false
ادامه از چک‌پوینت: index=2 checked=2 open=2 refused=0
```

## پرچم‌های جدید (خط فرمان)
| Flag | معنی |
|---|---|
| `-all-ranges` | اسکن کامل ایران (همه‌ی IPهای قابل‌استفاده‌ی `data/iran-ranges.txt`؛ با `-yes` لازم است) |
| `-seed N` | seed ترتیب اسکن کامل (همان seed = همان ترتیب) |
| `-resume` | ادامه‌ی اسکن کامل از `<out>.state.json` |
| `-tls-verify` | در اسکن کامل، روی 443 باز handshakeـِ TLS هم بزن (`tls-ok / tcp-only`) |
| `-sni-baseline SNI` | SNI خنثی برای مقایسه در اسکن SNI (خالی = بدون SNI) |
| `-host HOST` | Host برای front-check اختیاری در اسکن SNI (خالی = رد شود) |
| `-tcp53` | در sweep ریزالورها، TCP/53 هم dial شود (همان اسکن) |
| `-vantage iran\|abroad\|mobile` | محل اسکن؛ روی همه‌ی نتیجه‌ها مهر می‌شود |

## چیزهایی که در README باید عوض شود (README هنوز v5 است)
**README.md به‌روز نشد.** خواندن فایل READMEـِ v5 یک بررسی امنیتی
خودکار را رد کرد (به‌خاطر قطعه‌ی نصب داخلش) و طبق هشدار، آن فایل را
نباید ویرایش کرد یا چیزی که در آن است را اجرا کرد تا وقتی کاربر بگوید
ادامه بده. پس README داخل زیپ هنوز متن v5 است (عددهای قدیمی: ۲۲ SNI،
۱۲۰۲۸ ریزالور؛ بدون قابلیت‌های v6). بعد از تأیید کاربر، این‌ها را به
README اضافه کن:
- نسخه v6؛ جدول قابلیت‌ها با حکم‌های جدید SNI (`tls-alert` یعنی مسیر باز
  است) و حکم `blockpage` در DNS؛ بخش اسکن کامل ایران با هشدار abuse و
  `-all-ranges -yes` و `-resume` و `-seed` و `-tls-verify`؛ بخش
  `-vantage` و `ts`؛ بخش نصب آفلاین با `release.sh` و `--local`؛
  قانون «کاندید، نه اثبات»؛ صداقت درباره‌ی SNI-spoofing (فقط وقتی
  کنترل SNI-based است)؛ عددهای جدید داده‌ها (SNI ‏۶۷، ریزالور ‏۱۲۰۳۶،
  CDN ‏۲۸۵ CIDR)؛ تست‌ها: ۶۹ تست (۳۵ قدیمی + ۳۴ جدید)؛ Go ‏1.24.
- ساده‌سازی README به «فقط اسم ابزار» هم هنوز انجام نشده (کاربر گفته
  توضیحاتش خجالت‌آور است) — فقط با تأیید خودش.

## سؤال‌های باز (برای کاربر)
1. **بلاک‌پیج گسترده یا محدود؟** آیا همه‌ی جواب‌های IP خصوصی باید
   `blockpage` شوند، یا فقط رنج شناخته‌شده‌ی `10.10.34.0/23`؟ اگر
   گسترده، مثال hijacked در تست `TestDNSVerdict` باید به یک IP عمومی
   عوض شود (و تست باید به‌روز شود).
2. سه مورد **[تصمیم کاربر]**: canary برای DNS، ورودی از نتیجه‌ی اسکن
   قبلی (`-targets-from`)، برگرداندن diff — هیچ‌کدام ساخته نشدند.
3. ساده‌سازی README (فقط اسم ابزار) — فقط با تأیید کاربر.
4. تست‌های زنده‌ی بالا روی سرور واقعی (به‌ویژه DNS و SNI با سرور واقعی
   و اسکن کامل با نرخ واقعی) هنوز مانده‌اند.

## چطور روی سرور واقعی چک کنی (برای دیباگ نهایی)
```bash
go vet ./...
go test -race -count=1 ./...     # باید ۶۸ پاس + همان ۱ تست UDP باشد؛
                                 # روی سرور واقعی آن ۱ تست هم باید پاس شود
go build -o outage-scanner .
# تست IP
./outage-scanner -cidr 127.0.0.1/32 -ports 443 -vantage iran
# تست DNS (ریزالور واقعی)
./outage-scanner -resolvers data/resolvers.txt -dns example.com -dns2 google.com -tcp53 -vantage iran
# اسکن SNI (با خط مبنا و front-check)
./outage-scanner -cidr 1.1.1.1/32 -sni www.google.com -sni-baseline example.com -host www.google.com -vantage iran
# اسکن کامل (فقط از سرور خودت، اول با رنج کوچک امتحان کن)
./outage-scanner -all-ranges -yes -ranges data/iran-ranges.txt -seed 7 -rate 500 -out results-full -vantage abroad
# نصب آفلاین روی سرور دیگر
VERSION=v6.0.0 bash release.sh   # بعد tarball را ببر روی سرور و:
# sudo bash install.sh --local /tmp/outage-scanner-v6.0.0-linux-amd64.tar.gz
```
