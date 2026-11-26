برای بخش **About** گیت‌هاب، این توضیح کوتاه مناسب است:

> CyberShield is a Windows desktop security console that integrates Microsoft Defender for on-demand scans and confirmed encrypted quarantine, with heuristic network monitoring.

و این متن کامل را می‌توانی در فایل `README.md` مخزن قرار بدهی:

```markdown
# CyberShield

کنسول دسکتاپ امنیتی برای ویندوز؛ برای اجرای اسکن با Microsoft Defender، بررسی یافته‌ها و قرنطینهٔ رمزگذاری‌شده با تأیید کاربر، به‌همراه پایش رفتاری شبکه.

> **وضعیت پروژه:** آزمایشی  
> CyberShield یک ضدویروس مستقل نیست و جایگزین Microsoft Defender یا Windows Security نمی‌شود.

## امکانات

- رابط دسکتاپ با PyQt6 و پشتیبانی از فارسی و انگلیسی
- پوستهٔ روشن و تاریک
- نمایش وضعیت Microsoft Defender و امکان درخواست به‌روزرسانی اطلاعات امنیتی
- اسکن سفارشی یک فایل یا پوشه با موتور Microsoft Defender
- بررسی چند پوشهٔ رایج کاربر، مانند پوشه‌های موقت، شروع خودکار و دانلودها
- اسکن سفارشی درایو ویندوز
- نمایش یافته‌های قابل شناسایی و درخواست تأیید پیش از قرنطینه
- قرنطینهٔ محلی با DPAPI ویندوز و بررسی SHA-256 هنگام بازگردانی
- پایش شبکه و ثبت هشدارهای رفتاری مبتنی بر قواعدی مانند اسکن پورت و افزایش غیرعادی بسته‌ها

## اسکن و قرنطینه چگونه کار می‌کنند؟

اسکن فایل‌ها را Microsoft Defender انجام می‌دهد. CyberShield در اسکن‌های سفارشی، درخواست می‌کند که اقدام خودکار انجام نشود و نتیجه را برای بررسی به رابط کاربری برمی‌گرداند. اگر خروجی اسکن مبهم باشد، برنامه باید نتیجه را «نیازمند بررسی» نشان دهد.

پس از تأیید کاربر، فایل در قرنطینهٔ محلی حساب ویندوز رمزگذاری می‌شود و از مسیر اصلی برداشته می‌شود. هنگام بازگردانی، SHA-256 فایل بررسی می‌شود. فایل‌های بزرگ‌تر از ۲۵۶ مگابایت از مسیر قرنطینهٔ CyberShield پشتیبانی نمی‌شوند.

**توجه:** حفاظت بلادرنگ ویندوز مستقل از اسکن CyberShield است و طبق تنظیمات Windows Security عمل می‌کند. ممکن است Defender فایل را پیش از آنکه اسکن CyberShield اجرا شود شناسایی یا قرنطینه کند.

## پایش شبکه

پایش شبکه با Scapy انجام می‌شود و هشدارها بر اساس قواعد رفتاری ثبت می‌شوند. این قابلیت برای مشاهده و هشدار است؛ ترافیک را مسدود نمی‌کند و جایگزین فایروال یا سامانهٔ تشخیص نفوذ سازمانی نیست. در ویندوز، برای دریافت بسته‌ها ممکن است به Npcap و دسترسی مناسب نیاز داشته باشد.

## نیازمندی‌ها

- Windows 10 یا جدیدتر
- Python 3.10 یا جدیدتر
- Microsoft Defender Antivirus برای اسکن‌های ضدویروس
- بسته‌های Python: Flask، PyQt6 و Scapy
- Npcap برای قابلیت پایش بسته‌های شبکه در ویندوز

## راه‌اندازی

در PowerShell، از پوشهٔ اصلی پروژه:

```powershell
py -m pip install Flask PyQt6 scapy
```

ابتدا بک‌اند را اجرا کن:

```powershell
py -m backend.app
```

سپس در یک پنجرهٔ PowerShell دیگر، رابط کاربری را اجرا کن:

```powershell
py frontend\main.py
```

بک‌اند محلی روی `127.0.0.1:5000` در دسترس است.

> برخی عملیات Microsoft Defender ممکن است به دسترسی Administrator نیاز داشته باشند. API محلی پروژه در حال حاضر احراز هویت ندارد؛ بک‌اند را در شبکه در دسترس قرار نده و با دسترسی Administrator اجرا نکن.

## API

| مسیر | کاربرد |
|---|---|
| `GET /api/health` | بررسی وضعیت بک‌اند |
| `GET /api/protection/status` | وضعیت Microsoft Defender |
| `POST /api/protection/update` | درخواست به‌روزرسانی اطلاعات امنیتی |
| `POST /api/protection/scan` | اسکن سفارشی، پوشه‌های رایج یا درایو ویندوز |
| `GET /api/protection/quarantine` | فهرست قرنطینه |
| `POST /api/protection/quarantine` | قرنطینه پس از تأیید صریح |
| `POST /api/protection/quarantine/<id>/restore` | بازگردانی پس از تأیید صریح |
| `GET /api/network/stats` | آمار پایش شبکه |
| `POST /api/network/start` | شروع پایش شبکه |
| `POST /api/network/stop` | توقف پایش شبکه |

## آزمون امن

برای بررسی واکنش ضدویروس، از فایل آزمایشی بی‌خطر EICAR استفاده کن؛ از بدافزار واقعی برای آزمایش استفاده نکن. Microsoft Defender ممکن است این فایل را با حفاظت بلادرنگ خودش بگیرد، بنابراین ناپدیدشدن فایل الزاماً به معنای اجرای موفق اسکن CyberShield نیست.

- [دریافت فایل آزمایشی EICAR](https://www.eicar.org/download-anti-malware-testfile/)
- [راهنمای Microsoft برای آزمون EICAR](https://learn.microsoft.com/en-us/defender-endpoint/validate-antimalware)
- [مستندات گزینه‌های اسکن MpCmdRun](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)

## محدودیت‌ها

- تشخیص فایل‌ها به موتور و اطلاعات امنیتی Microsoft Defender وابسته است.
- CyberShield موتور امضا، درایور فیلتر فایل یا محافظت بلادرنگ مستقل ندارد.
- هشدارهای شبکه مبتنی بر قواعد رفتاری‌اند و تضمین نمی‌کنند همهٔ حمله‌ها شناسایی شوند.
- کد خروجی اسکن Defender ممکن است هم به معنی تهدیدِ نیازمند اقدام باشد و هم خطای اسکن؛ نتیجهٔ مبهم باید در Windows Security بررسی شود.
- این پروژه را برای حفاظت سازمانی یا جایگزین راهکار ضدویروس تأییدشده در نظر نگیر.

## مجوز

مجوز پروژه هنوز مشخص نشده است. پیش از انتشار عمومی یا پذیرش مشارکت، فایل `LICENSE` را اضافه کنید.
```

جزئیات مربوط به اینکه EICAR فایل آزمایشی بی‌خطر است و Defender آن را تشخیص می‌دهد، در [مستندات رسمی EICAR](https://www.eicar.org/download-anti-malware-testfile/) و [راهنمای Microsoft](https://learn.microsoft.com/en-us/defender-endpoint/validate-antimalware) آمده است.
