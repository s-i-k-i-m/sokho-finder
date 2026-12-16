# Sokho Finder v2.0

پلتفرم یکپارچه جمع‌آوری اطلاعات متن‌باز (**OSINT**)، تحلیل همبستگی و تولید پرونده تعاملی (CLI / JSON / Markdown / HTML Graph Dashboard).

## قابلیت‌ها

- **Username (`sokho username`)**: ادغام Sherlock + استخراج متادیتا و سرنخ‌های واقعی از GitHub (ایمیل کامیت‌ها)، GitLab، Reddit، HackerNews، Dev.to، Keybase و Telegram.
- **Email (`sokho email`)**: بررسی ساختار، ایمیل‌های موقت، رکوردهای MX/SPF/DMARC با DNS-over-HTTPS، پروفایل Gravatar، حساب GitHub و بررسی نشت اطلاعات (HIBP / h8mail).
- **Phone (`sokho phone`)**: تحلیل مخابراتی و اپراتور (با پشتیبانی کامل داخلی از اپراتورهای ایران و کتابخانه `phonenumbers`) + لینک مستقیم پیام‌رسان‌ها و Dork.
- **Domain (`sokho domain`)**: استعلام موازی DNS (DoH)، نمره‌دهی امنیت ایمیل (SPF/DMARC)، RDAP/WHOIS، کشف زیردامنه از Certificate Transparency (`crt.sh`) و `subfinder`، بررسی Wayback Machine و آنالیز فعال SSL/HTTP/Tech/Security Headers.
- **IP (`sokho ip`)**: ژئولوکیشن، ASN، Reverse DNS، RDAP و اسکن پورت‌های رایج (`--ports`).
- **Metadata (`sokho meta`)**: محاسبه هش‌ها (MD5/SHA1/SHA256)، خواندن EXIF و استخراج مختصات GPS به همراه لینک Google Maps.
- **Dorks (`sokho dorks`)**: تولید هوشمند کوئری‌های Google، GitHub، Shodan و Censys.
- **Multi-Vector Scan & Auto-Pivot (`sokho scan` / `sokho interactive`)**: اجرای همزمان ماژول‌ها، پیگیری خودکار سرنخ‌ها (`--auto-pivot`)، ساخت گراف ارتباطی موجودیت‌ها و خروجی سه‌گانه **JSON + Markdown + HTML Dashboard**.

## نصب و تست

```powershell
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
