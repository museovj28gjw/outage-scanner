# outage-scanner

A fast, simple network scanner in Go (stdlib only — no external dependencies).
Made for testing which IPs / DNS resolvers / SNIs still work during an internet outage.

یک اسکنر ساده و سریع با Go — فقط با کتابخانه استاندارد، بدون وابستگی خارجی.
برای اینکه بفهمیم موقع قطعی اینترنت، کدام IPها / ریزالورهای DNS / نام‌های SNI هنوز کار می‌کنند.

> ⚠️ **Warning / هشدار**
> Only scan IP ranges you own or are allowed to test.
> Scanning other people's networks or the whole internet without permission
> is not allowed and can get you blocked.
>
> فقط رنج‌هایی را اسکن کنید که مال خودتان است یا اجازه تست آن را دارید.
> اسکن شبکه دیگران یا کل اینترنت بدون اجازه درست نیست و ممکن است مسدود شوید.

## Build / ساخت

```bash
go vet ./...
go build -o scanner .
```

Needs Go 1.23 or newer. / به Go نسخه 1.23 یا جدیدتر نیاز دارد.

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

به هر IP روی پورت 53 یک سوال DNS برای `google.com` می‌فرستد.
هر IP که جواب بدهد، یک ریزالور DNS سالم است.

### 3. SNI scan — کدام IPها این SNI را قبول می‌کنند؟

```bash
./scanner -cidr 1.1.1.0/24 -sni example.com -workers 100 -timeout 2s
```

Does a TLS handshake on port 443 with the given SNI name.
An IP that completes the handshake accepts that SNI.

روی پورت 443 با SNI داده‌شده یک دست‌دهی TLS انجام می‌دهد.
هر IP که دست‌دهی را کامل کند، آن SNI را قبول می‌کند.

## Flags / پرچم‌ها

| Flag | Default | Meaning / معنی |
|---|---|---|
| `-cidr` | `8.8.8.8/32` | CIDR range to scan / رنج IP برای اسکن |
| `-ports` | `443,53,80` | Ports for TCP mode / پورت‌ها در حالت TCP |
| `-workers` | `100` | Parallel workers / تعداد تست همزمان |
| `-timeout` | `2s` | Timeout per check / مهلت هر تست |
| `-dns` | _(empty)_ | DNS mode: domain to query / حالت DNS: دامنه برای پرسیدن |
| `-sni` | _(empty)_ | SNI mode: SNI name for TLS / حالت SNI: نام SNI |

## Examples for Iran ranges / مثال برای رنج‌های ایران

> Replace these with the real ranges you are allowed to test.
> این‌ها فقط مثال‌اند — رنج واقعی‌ای که اجازه تستش را دارید جایگذاری کنید.

```bash
# One Iranian datacenter range (example only)
./scanner -cidr 185.0.0.0/24 -ports 443,80 -workers 200 -timeout 3s

# Test DNS resolvers in a range
./scanner -cidr 185.0.0.0/24 -dns google.com -workers 200 -timeout 3s

# Test which IPs accept a given SNI
./scanner -cidr 185.0.0.0/24 -sni example.com -workers 200 -timeout 3s
```

## Output / خروجی

- Live: open hosts are printed as they are found.
  بازها همان لحظه که پیدا شوند چاپ می‌شوند.
- `results.txt` — open results, one per line.
- `results.json` — open results as JSON.

Example `results.txt`:

```
8.8.8.8:443 open 15ms [tcp]
8.8.8.8:53 open 20ms [tcp]
```

## Files / فایل‌ها

- `main.go` — all the scanner code (one file, easy to read)
- `go.mod` — Go module (no dependencies)
- `README.md` — this file
