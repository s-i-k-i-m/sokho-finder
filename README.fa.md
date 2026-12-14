# SOKHO Finder

**جعبهابزار ماژولار OSINT** برای بررسی نام کاربری، ایمیل، دامنه، آی‌پی، شمارهٔ تلفن و فایل‌های محلی —
با یک دستور، یک مدل نتیجهٔ یکسان و یک قالب گزارش.

![version](https://img.shields.io/badge/version-0.3.0-blue)
![python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![dependencies](https://img.shields.io/badge/runtime-typer%20%2B%20rich-informational)
![license](https://img.shields.io/badge/use-authorized%20targets%20only-red)

SOKHO Finder یک **اسکنر بومی** دارد که بدون هیچ ابزار جانبی کار می‌کند و در کنارش
می‌تواند ابزارهای کلاسیک OSINT را هم اجرا کند:

`Sherlock` · `Maigret` · `holehe` · `theHarvester` · `subfinder` · `phoneinfoga` · `exiftool`

همهٔ ماژول‌ها خروجی یکسان (`Finding`) تولید می‌کنند؛ بنابراین ترمینال، گزارش
JSON/HTML، تاریخچهٔ SQLite و داشبورد وب همیشه یک چیز را نشان می‌دهند.

> English: [README.md](README.md)

---

## فهرست

- [قابلیت‌ها](#قابلیتها)
- [نصب](#نصب)
- [شروع سریع](#شروع-سریع)
- [مرجع دستورها](#مرجع-دستورها)
- [خواندن نتیجه‌ها](#خواندن-نتیجهها)
- [گزارش‌ها و تاریخچه](#گزارشها-و-تاریخچه)
- [داشبورد وب](#داشبورد-وب)
- [منطق اسکنر بومی](#منطق-اسکنر-بومی)
- [ساختار پروژه](#ساختار-پروژه)
- [توسعه](#توسعه)
- [عیب‌یابی](#عیبیابی)
- [تست‌ها](#تستها)
- [هشدار قانونی](#هشدار-قانونی)

---

## قابلیت‌ها

| ماژول | کار | ابزار جانبی (اختیاری) |
| ----- | --- | --------------------- |
| `username` | بررسی هم‌زمان **۵۳ سایت**، تشخیص صفحهٔ جعلی ۴۰۴، فیلتر دسته‌بندی | — |
| `username -x sherlock` | جست‌وجوی عمیق نام کاربری در ۴۰۰+ شبکه | `sherlock` |
| `username -x maigret` | شناسایی نام کاربری با جزئیات بیشتر | `maigret` |
| `email` | Gravatar، Keybase، EmailRep، رکوردهای MX و DMARC | `holehe` |
| `domain` | DNS، RDAP و WHOIS، اثر انگشت HTTP، robots/security.txt، زیردامنه از crt.sh | `theHarvester`، `subfinder` |
| `ip` | موقعیت جغرافیایی، ASN/سازمان، RDAP، reverse DNS (ip-api با fallback به ipwho.is) | — |
| `phone` | نرمال‌سازی E.164، کشور، اپراتور/منطقه زمانی، لینک‌های ردپا | `phoneinfoga` |
| `file` | SHA-256/MD5، تشخیص نوع واقعی فایل، آنتروپی | `exiftool` |
| `dorks` | ۱۷ لینک جست‌وجوی آماده (گوگل، گیت‌هاب، Shodan، Wayback و…) | — |

ترکیب پایگاه دادهٔ سایت‌ها: `social` ۱۵، `code` ۱۴، `media` ۸، `writing` ۷،
`creative` ۵، `gaming` ۴. شش سایت ضدربات با اطمینان پایین علامت خورده‌اند و فقط با
`--all-sites` بررسی می‌شوند.

خروجی‌ها: نمایش زنده در ترمینال، **گزارش JSON و HTML**، **تاریخچهٔ SQLite** و
**داشبورد وب محلی**.

---

## نصب

### ویندوز (PowerShell)

```powershell
cd SOKHO-FINDER
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

اگر PowerShell اجازهٔ اجرای اسکریپت فعال‌سازی را نداد:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

یا بدون فعال‌سازی، همیشه مسیر exe را مستقیم صدا بزن:

```powershell
.\.venv\Scripts\sokho.exe --help
```

### لینوکس / مک

```bash
cd SOKHO-FINDER
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

### موارد اختیاری

```bash
python -m pip install phonenumbers     # اپراتور / منطقه زمانی / نوع خط
sokho install holehe                   # بررسی ثبت ایمیل در سایت‌ها
sokho install sherlock maigret         # موتورهای نام کاربری
```

موتور بومی فقط به `typer` و `rich` نیاز دارد؛ HTTP، DNS و گزارش‌گیری با
کتابخانهٔ استاندارد پایتون انجام می‌شود، پس روی پایتون ۳.۱۰+ بدون وابستگی هم کار می‌کند.

---

## شروع سریع

```bash
sokho dashboard                                   # وضعیت ماژول‌ها و ابزارها
sokho username scan torvalds                      # موتور بومی (سریع)
sokho username scan torvalds -x sherlock,maigret  # + ابزارهای جانبی
sokho username scan torvalds -c code --verbose    # فقط سایت‌های کد، نمایش همهٔ بررسی‌ها
sokho email someone@example.com -x holehe
sokho domain example.com
sokho domain example.com -x theharvester,subfinder
sokho ip 8.8.8.8
sokho phone +14155552671
sokho file .\photo.jpg
sokho dorks torvalds
sokho scan example.com --dorks                    # تشخیص خودکار + dorks
sokho serve                                       # http://127.0.0.1:8765
```

خروجی واقعی یک اسکن بومی:

```text
SOKHO | username scan | torvalds
native engine | probing 3 sites with 24 workers...
  [+] PyPI                 https://pypi.org/user/torvalds/
  [+] GitLab               https://gitlab.com/torvalds
  [+] GitHub               https://github.com/torvalds
native engine done | 3 profile(s) found

Summary  3 found | 0 info | 0 blocked | 0 not found | 0 error  (1.3s)
Status         Platform     Detail       Link
found          PyPI         HTTP 200     https://pypi.org/user/torvalds/
found          GitLab       HTTP 200     https://gitlab.com/torvalds
found          GitHub       HTTP 200     https://github.com/torvalds

JSON  -> reports\torvalds\torvalds_report.json
HTML  -> reports\torvalds\torvalds_report.html
```

دستورهای نسخهٔ ۰.۲ هم هنوز کار می‌کنند:

```bash
sokho username sherlock torvalds
sokho username maigret torvalds
sokho username both torvalds
sokho modules status
sokho history
sokho report torvalds
```

---

## مرجع دستورها

| دستور | کار |
| ----- | --- |
| `sokho dashboard` | بنر، وضعیت ماژول‌ها، وضعیت ابزارهای جانبی |
| `sokho username scan <username>` | اسکنر بومی نام کاربری (+ موتورهای جانبی) |
| `sokho email <address>` | ردپای ایمیل و رکوردهای دامنهٔ ایمیل |
| `sokho domain <domain>` | DNS، RDAP/WHOIS، اثر انگشت HTTP، زیردامنه از CT |
| `sokho ip <ip>` | موقعیت، ASN/سازمان، RDAP، reverse DNS |
| `sokho phone <number>` | نرمال‌سازی E.164، کشور، لینک‌های ردپا |
| `sokho file <path>` | هش‌ها، نوع واقعی فایل، آنتروپی، EXIF |
| `sokho dorks <target>` | لینک‌های جست‌وجوی آماده |
| `sokho scan <target>` | تشخیص خودکار نوع و اجرای همهٔ بررسی‌های مرتبط |
| `sokho tools` | نمایش ابزارهای جانبی نصب‌شده |
| `sokho install <tool…>` | نصب ابزار جانبی (`--yes` برای ابزارهای pip) |
| `sokho history` | اسکن‌های اخیر از SQLite |
| `sokho report <target>` | مسیر گزارش JSON/HTML |
| `sokho modules status\|enable\|disable` | روشن/خاموش کردن ماژول‌ها در `config/modules.json` |
| `sokho serve` | داشبورد وب محلی |
| `sokho version` / `sokho --version` | نمایش نسخه |

### `sokho username scan <username>`

| گزینه | توضیح |
| ----- | ----- |
| `-c, --category` | فیلتر دسته (`code`، `social`، `creative`، `media`، `writing`، `gaming`) |
| `--only` / `--exclude` | لیست نام سایت‌ها با کاما |
| `--all-sites` | بررسی سایت‌های دارای محافظ ضدربات/کم‌اطمینان |
| `-x, --external` | `sherlock`، `maigret` یا `all` |
| `-t, --timeout` | تایم‌اوت هر درخواست (پیش‌فرض ۱۰ ثانیه) |
| `-w, --workers` | تعداد کارگر هم‌زمان (پیش‌فرض ۲۴) |
| `-v, --verbose` | نمایش همهٔ بررسی‌ها، از جمله پیدا نشده‌ها و خطاها |
| `--json` / `--html` | مسیر دلخواه گزارش |
| `--no-report` | بدون نوشتن گزارش |
| `--open` | باز کردن گزارش HTML در مرورگر |

### `sokho email <address>`
پروفایل و آواتار Gravatar، Keybase، اعتبار EmailRep، رکوردهای DNS/MX/DMARC دامنهٔ
ایمیل، لینک HIBP و در صورت نصب `holehe`.

### `sokho domain <domain>`
با `--no-subdomains` جست‌وجوی crt.sh انجام نمی‌شود. با `-x theharvester,subfinder`
ابزارهای جانبی هم اجرا می‌شوند.

### `sokho ip <ip>` / `sokho phone <number>` / `sokho file <path>`
بررسی‌های بومی مستقل؛ برای فایل، در صورت نصب `exiftool` خودکار اجرا می‌شود.

### `sokho scan <target>`
نوع هدف را خودکار تشخیص می‌دهد (`--kind` برای تعیین دستی) و همهٔ ماژول‌های مرتبط را
اجرا می‌کند. `--dorks` لینک‌های جست‌وجو را هم اضافه می‌کند.

### `sokho tools` / `sokho install <tool…>`
وضعیت نصب ابزارهای جانبی و روش نصب آن‌ها را نشان می‌دهد. ابزارهای pip با `--yes`
خودکار نصب می‌شوند؛ برای Go/winget دستور دقیق چاپ می‌شود.

---

## خواندن نتیجه‌ها

| وضعیت | معنی | کار |
| ----- | ---- | --- |
| `found` | پروفایل/صفحه وجود دارد (HTTP 200/201/202 بدون نشانهٔ صفحهٔ جعلی) | لینک را باز کن |
| `info` | اطلاعات زمینه‌ای، نه یافته (رکورد DNS، کشور، لینک) | جزئیات را بخوان |
| `not_found` | نبودِ تأییدشده (404/410 یا نشانهٔ «کاربر وجود ندارد») | نادیده بگیر |
| `blocked` | 401/403/429/451 — محافظ ضدربات یا دیوار ورود | با `-x sherlock` دوباره امتحان کن |
| `unknown` | وضعیت غیرمنتظره (ریدایرکت، 5xx) | دستی بررسی کن |
| `error` | خطای اتصال/TLS/DNS | مشکل شبکه است، نه نتیجهٔ منفی |

خط `blocked` یا `error` هرگز به معنی «حساب وجود ندارد» نیست.

---

## گزارش‌ها و تاریخچه

هر اسکن این فایل‌ها را می‌سازد:

```text
reports/<target>/<target>_report.json      # اسکن نام کاربری
reports/<target>/<target>_report.html
reports/<kind>/<target>/...                # email, domain, ip, phone, file
```

نمونهٔ JSON (ساختار ثابت و قابل پردازش):

```json
{
  "application": "SOKHO Finder",
  "kind": "username",
  "target": "torvalds",
  "counts": {"found": 5, "info": 0, "blocked": 4, "unknown": 0, "not_found": 30, "error": 0},
  "findings": [
    {
      "module": "username",
      "platform": "GitHub",
      "status": "found",
      "url": "https://github.com/torvalds",
      "detail": "HTTP 200",
      "confidence": "high",
      "extra": {"http_status": 200, "category": "code"}
    }
  ]
}
```

خلاصهٔ اسکن‌ها در `database/sokho_history.db` ذخیره و با `sokho history` نمایش داده
می‌شود. گزارش HTML یک فایل مستقل است — با `--open` یا دوبار کلیک باز می‌شود.

---

## داشبورد وب

```bash
sokho serve                 # http://127.0.0.1:8765
sokho serve --port 9000     # پورت دلخواه
```

داشبورد با `http.server` استاندارد پایتون ساخته شده: هدف را وارد کن، نوع را انتخاب کن
(یا روی auto بگذار) و همان یافته‌های CLI را در مرورگر ببین. فقط روی localhost گوش
می‌دهد. ابزارهای جانبی فقط از CLI اجرا می‌شوند.

---

## منطق اسکنر بومی

هر سایت در `sokho_finder/data/sites.json` یک قالب URL، دسته و سیاست وضعیت دارد:

```json
{
  "name": "GitHub",
  "url": "https://github.com/{username}",
  "category": "code",
  "reliable": true,
  "error_text": ["Not Found"]
}
```

- `{username}` و `{username_lower}` قبل از درخواست URL-encode می‌شوند.
- HTTP 200/201/202 بدون نشانهٔ صفحهٔ جعلی → `found`.
- 404/410 یا تطابق `error_text` → `not_found`.
- 401/403/429/451 → `blocked`.
- خطای اتصال/TLS/DNS → `error` (هرگز منفیِ کاذب نیست).

شبکه‌هایی با محافظ ضدربات قوی (اینستاگرام، تیک‌تاک، X، فیسبوک، لینکدین) عمداً در
لیست بومی نیستند؛ برای آن‌ها از `-x sherlock` یا `-x maigret` استفاده کن.

جست‌وجوی DNS اول با رزولور سیستم انجام می‌شود (برای شبکه‌های محدود) و در صورت نیاز
به DNS-over-HTTPS گوگل/کلادفلر برمی‌گردد.

---

## ساختار پروژه

```text
sokho_finder/
├── cli.py                 # دستورهای Typer
├── web.py                 # داشبورد وب محلی (http.server)
├── main.py                # نقطهٔ ورود `sokho`
├── models/__init__.py     # Finding و ScanResult
├── core/
│   ├── engine.py          # اجرای هم‌زمان، نمایش زنده، ساخت نتیجه
│   ├── scan.py            # تشخیص نوع هدف و توزیع به ماژول‌ها
│   ├── http.py            # کلاینت HTTP استاندارد (status 0 در خطا)
│   ├── tools.py           # رجیستری ابزارهای جانبی + resolver
│   ├── reporter.py        # گزارش JSON/HTML
│   └── module_manager.py  # config/modules.json
├── modules/
│   ├── username.py        # اسکنر بومی + wrapperهای قدیمی
│   ├── external.py        # آداپترها و parserهای Sherlock/Maigret/…
│   ├── email.py
│   ├── domain.py
│   ├── ip.py
│   ├── phone.py
│   ├── files.py
│   └── dorks.py
└── data/sites.json        # پایگاه دادهٔ سایت‌ها
```

---

## توسعه

**افزودن سایت** به اسکنر بومی: یک ورودی به `sokho_finder/data/sites.json` اضافه کن.
بدون تغییر کد و بدون نصب مجدد.

**افزودن ماژول**: `Finding` بساز و `engine.add()` را صدا بزن؛ CLI، گزارش‌ها و تاریخچه
خودکار آن را برمی‌دارند.

**افزودن ابزار جانبی**: یک ورودی در `core/tools.py` (نام، هدف‌ها، دستور نصب) و یک
parser در `modules/external.py`.

---

## عیب‌یابی

| نشانه | علت | راه‌حل |
| ----- | --- | ------ |
| خطاهای زیاد `error` / `blocked` | شبکه یا محافظ ضدربات | طبیعی است؛ نتیجهٔ منفی نیست. با `-t 15` یا `-x sherlock` دوباره امتحان کن |
| `sherlock` پیام `Problem while attempting to access data file URL` می‌دهد | Sherlock اولین اجرا باید لیست سایت‌ها را دانلود کند | یک‌بار به اینترنت نیاز دارد؛ موتور بومی همچنان کار می‌کند |
| `No module named sokho_finder` | پکیج در venv فعال نصب نیست | `python -m pip install -e .` |
| `sokho` شناخته نمی‌شود | venv فعال نیست | `.\.venv\Scripts\sokho.exe` یا فعال‌سازی venv |
| `Activate.ps1 cannot be loaded` | Execution Policy | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| `database ... no such column: kind` | دیتابیس نسخهٔ ۰.۲ | مهاجرت خودکار است؛ برای شروع تازه `database/sokho_history.db` را حذف کن |
| اطلاعات اپراتور تلفن خالی است | `phonenumbers` نصب نیست | `python -m pip install phonenumbers` |

---

## تست‌ها

```bash
python -m unittest discover -s tests -v
```

تست‌ها شامل ساخت URL، دسته‌بندی وضعیت، تشخیص نوع هدف، نرمال‌سازی شماره، parserهای
ابزارهای جانبی و escape کردن HTML هستند (بدون نیاز به شبکه).

---

## هشدار قانونی

SOKHO Finder فقط اطلاعات **عمومی** را جمع‌آوری می‌کند. آن را تنها روی هدفی اجرا کن
که مالک آن هستی یا اجازهٔ صریح بررسی آن را داری. استفاده برای آزار، تعقیب،
افشای اطلاعات خصوصی (doxxing) یا هر فعالیت خلاف قانون و شرایط سرویس‌ها ممنوع است.
مسئولیت سوءاستفاده با کاربر است.
