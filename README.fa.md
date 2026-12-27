<div dir="rtl">

<div align="center">

<p dir="ltr">
  <a href="README.md">English</a> · <strong>فارسی (Persian)</strong>
</p>

<img src="apps/winlock-ui/src/assets/winlock-logo.png" alt="لوگوی WinLock" width="128" />

<h1>WinLock — قفل‌گذار بومی و حرفه‌ای برنامه‌های ویندوز</h1>

<p>
  <strong>نرم‌افزار متن‌باز و بومی قفل برنامه‌های ویندوز ۱۰ و ۱۱، ساخته‌شده با Rust، Tauri v2 و طراحی خالص Fluent 2 / WinUI 3</strong>
</p>

<p dir="ltr">
  <a href="https://github.com/nexu3s/winlock/releases/latest">
    <img src="https://img.shields.io/github/v/release/nexu3s/winlock?display_name=tag&style=flat-square&color=0078D4" alt="Latest Release" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg?style=flat-square" alt="License: GPL-3.0-or-later" />
  </a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64%20%26%20ARM64)-0078D4?style=flat-square&logo=windows11&logoColor=white" alt="Windows 10/11 x64 & ARM64" />
  <img src="https://img.shields.io/badge/Built%20with-Rust%20%2B%20Tauri%20v2-orange?style=flat-square&logo=rust&logoColor=white" alt="Rust + Tauri v2" />
  <img src="https://img.shields.io/badge/Privacy-100%25%20Offline%20%E2%80%A2%20Zero%20Telemetry-107C10?style=flat-square" alt="100% Offline, Zero Telemetry" />
</p>

<p>
  <a href="https://nexu3s.github.io/winlock/"><strong>وب‌سایت و راهنماها</strong></a> ·
  <a href="https://github.com/nexu3s/winlock/releases/latest"><strong>دانلود نسخه v1.0.4</strong></a> ·
  <a href="#تصاویر-محیط-نرم‌افزار">تصاویر برنامه</a> ·
  <a href="#امکانات-کلیدی">امکانات</a> ·
  <a href="#معماری-و-امنیت">معماری و امنیت</a> ·
  <a href="#ساخت-از-سورس-کد">ساخت از سورس‌کد</a>
</p>

<br />

<img src="docs/assets/winlock-demo.gif" alt="نمایش تعاملی امکانات WinLock — داشبورد، صفحه قفل، سپر استریم، حالت تعمیرگاه و محیط فارسی" width="900" />

</div>

---

## چرا WinLock؟

بیشتر برنامه‌های قفل‌گذار ویندوز یا آن‌قدر کند هستند که قبل از آمدن صفحه رمز، خود برنامه و محتوایش دیده می‌شود، یا ظاهر قدیمی دارند، یا سورس‌کدشان بسته است و قابل بررسی امنیتی نیستند.

**WinLock** یک **سرویس ویندوزی قدرتمند با زبان Rust (`LocalSystem`)** را با **رابط کاربری تماماً بومی ویندوز ۱۱ (Fluent 2 / WinUI 3)** ترکیب کرده است؛ تا هر برنامه کلاسیک **Win32 (`.exe`)**، **برنامه‌های Microsoft Store (UWP/MSIX)**، **برنامه‌های از قبل باز یا درون System Tray** و حتی **برنامه‌های با دسترسی Administrator / UAC** را در **کمتر از ۱۵ میلی‌ثانیه** قفل کند — کاملاً آفلاین، بدون هیچ‌گونه تله‌متری و با رمزنگاری محلی.

---

## تصاویر محیط نرم‌افزار

<table>
  <tr>
    <td width="50%" align="center">
      <strong>صفحه قفل آنی برنامه‌ها (پیش‌فرض Windows Hello)</strong><br />
      <img src="docs/screenshots/lock-overlay-dark.png" alt="صفحه قفل آنی برنامه‌ها در WinLock" />
    </td>
    <td width="50%" align="center">
      <strong>داشبورد اصلی در حالت تیره ویندوز ۱۱ (Mica)</strong><br />
      <img src="docs/screenshots/home-dark.png" alt="داشبورد WinLock حالت تیره" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>سپر استریم و اشتراک‌گذاری صفحه (<code>Ctrl+Shift+H</code>)</strong><br />
      <img src="docs/screenshots/stream-guard-dark.png" alt="سپر استریم WinLock" />
    </td>
    <td width="50%" align="center">
      <strong>حالت تعمیرگاه و امانت دادن لپ‌تاپ (Repair &amp; Guest)</strong><br />
      <img src="docs/screenshots/repair-mode-dark.png" alt="حالت تعمیرگاه WinLock" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>امنیت چندلایه (Windows Hello، پین، الگو، تایید دومرحله‌ای)</strong><br />
      <img src="docs/screenshots/security-dark.png" alt="تنظیمات امنیت WinLock" />
    </td>
    <td width="50%" align="center">
      <strong>تور آموزشی تعاملی اولین اجرا (Spotlight Tour)</strong><br />
      <img src="docs/screenshots/spotlight-tour-dark.png" alt="تور آموزشی WinLock" />
    </td>
  </tr>
</table>

---

## امکانات کلیدی

### قفل آنی و زیر ۱۵ میلی‌ثانیه
- **موتور دوگانه (`WinLockService`):** ترکیب **ETW کرنل ویندوز (`Microsoft-Windows-Kernel-Process`)** با شتاب‌دهنده **۱۲ میلی‌ثانیه‌ای** برای متوقف کردن (`NtSuspendProcess`) برنامه‌های قفل‌شده پیش از نمایش صفحه بارگذاری (Splash Screen).
- **قفل فوری برنامه‌های از قبل باز و System Tray:** به محض اینکه برنامه‌ای را که از قبل باز است (یا در System Tray قرار دارد) قفل کنید، بلافاصله متوقف و مخفی می‌شود و پس از وارد کردن رمز دوباره به حالت قبل بازمی‌گردد.
- **پشتیبانی کامل از برنامه‌های Administrator / UAC:** مخفی‌سازی میان‌نشستی (Session 0 → Session 1) بدون برخورد با محدودیت‌های UIPI، حتی برای ابزارهای سیستمی و ادمین.
- **شناسایی ضد تغییر نام (Anti-Rename):** ذخیره اثرانگشت رمزنگاری‌شده **PE `SHA-256` و `OriginalFilename`** تا با تغییر نام فایل `.exe` یا کپی کردن آن در پوشه دیگر نتوان قفل را دور زد.
- **گروه‌بندی هوشمند چندپروسسی:** برای مرورگرها (Chrome، Edge، Brave، Firefox) و برنامه‌های Electron تنها یک پنجره قفل نمایش داده می‌شود.

### احراز هویت چندلایه و خزانه رمزنگاری‌شده
- **Windows Hello (پیش‌فرض تک‌کلیکی):** پشتیبانی از اثرانگشت، تشخیص چهره و پین ویندوز متصل به پنجره قفل.
- **روش‌های جایگزین کامل:** **رمز عبور اصلی (Master Password)**، **پین ۴ تا ۱۲ رقمی** (با قابلیت به‌هم‌ریختگی صفحه‌کلید)، **قفل الگو (Pattern)** در ابعاد ۳×۳، ۴×۴ و ۵×۵ با حالت مخفی (Stealth Mode)، **تایید دومرحله‌ای Authenticator (RFC 6238 TOTP)** با کد QR زنده و **۸ کلید بازیابی یک‌بارمصرف**.
- **رمزنگاری استاندارد:** **Argon2id** (`m=65536, t=3, p=4`)، دیتابیس SQLite رمزنگاری‌شده با **AES-256-GCM** و کلید محافظت‌شده با **Windows DPAPI**، قفل تصاعدی در برابر حدس رمز و پاک‌سازی امن حافظه (`zeroize`).
- **قفل خود برنامه و شروع بی‌سروصدا با ویندوز:** باز کردن خود WinLock همیشه نیازمند احراز هویت است؛ اما هنگام روشن شدن سیستم (`--minimized`) کاملاً بی‌صدا در System Tray بالا می‌آید و پنجره Windows Hello به صورت مزاحم باز نمی‌شود.
- **گزارش رویدادهای غیرقابل دستکاری:** زنجیره هش **SHA-256** برای تمامی رویدادها با قابلیت بررسی یکپارچگی و خروجی CSV سازگار با اکسل.

### حالت‌های منحصربه‌فرد حریم خصوصی
- **سپر استریم و کلید اضطراری (`Ctrl+Shift+H`):** به محض باز شدن **OBS Studio، Zoom، Teams، Discord یا Slack** به‌طور خودکار برنامه‌های حساس را مخفی و قفل کرده و اعلان‌های گوشه ویندوز را بی‌صدا می‌کند — بدون تزریق DLL و کاملاً ایمن در برابر آنتی‌ویروس. پنجره قفل نیز با پرچم `WDA_EXCLUDEFROMCAPTURE` در ضبط صفحه و اشتراک‌گذاری نمایش داده نمی‌شود.
- **حالت تعمیرگاه و امانت دادن سیستم (1-Click Repair &amp; Guest):** قفل سخت‌گیرانه بر پایه لیست سفید که دسترسی به برنامه‌های شخصی و **۲۸ ابزار مدیریتی ویندوز** (حتی نسخه‌های تغییرنام‌یافته) را می‌بندد، وضعیت **BitLocker** را پیش از تحویل بررسی می‌کند و در پایان، گزارش کامل **«در غیاب شما چه گذشت»** را نمایش می‌دهد.

### تجربه خالص ویندوز ۱۱
- **هماهنگی زنده با ظاهر ویندوز:** پیروی خودکار از تم روشن/تیره ویندوز (و Auto Dark Mode)، رنگ تاکیدی ویندوز (Accent Color) و پس‌زمینه شفاف **Wallpaper Mica / Mica Alt / Acrylic** بدون تغییر رنگ هنگام کلیک روی تسک‌بار.
- **پشتیبانی کامل دو زبانه:** تغییر آنی میان **فارسی (راست‌به‌چپ کامل)** و **انگلیسی (چپ‌به‌راست)**.
- **راه‌اندازی گام‌به‌گام و تور تعاملی:** ویزارد ۴ مرحله‌ای تنظیم اولیه در اولین نصب به همراه تور انیمیشنی ۷ مرحله‌ای معرفی بخش‌ها (با امکان رد کردن یا اجرای مجدد از بخش راهنما).
- **امکانات کامل یک اپ ویندوزی:** اجرای خودکار با ویندوز، تنظیم رفتار دکمه بستن پنجره (`×`)، پشتیبان‌گیری رمزنگاری‌شده (`WLBK1`) و **آپدیت خودکار امن از گیت‌هاب با پاپ‌آپ بومی و تأیید اجباری SHA-256** (قابل خاموش کردن در تنظیمات).

---

## نصب و دانلود

### دانلود فایل نصبی آماده (پیشنهادی)

آخرین نسخه نصبی را مستقیم از صفحه [**GitHub Releases**](https://github.com/nexu3s/winlock/releases/latest) دانلود کنید:

| معماری سیستم | فایل نصبی | بررسی اصالت |
| :--- | :--- | :--- |
| **x64 (۶۴ بیتی)** | [`WinLock-Setup-1.0.4-x64.exe`](https://github.com/nexu3s/winlock/releases/latest/download/WinLock-Setup-1.0.4-x64.exe) | تأیید با [`SHA256SUMS.txt`](https://github.com/nexu3s/winlock/releases/latest/download/SHA256SUMS.txt) و [صفحه دانلود](https://nexu3s.github.io/winlock/#/download) |
| **ARM64** | [`WinLock-Setup-1.0.4-arm64.exe`](https://github.com/nexu3s/winlock/releases/latest/download/WinLock-Setup-1.0.4-arm64.exe) | تأیید با [`SHA256SUMS.txt`](https://github.com/nexu3s/winlock/releases/latest/download/SHA256SUMS.txt) و [صفحه دانلود](https://nexu3s.github.io/winlock/#/download) |

۱. فایل نصبی مناسب سیستم خود را دانلود کرده (و در صورت تمایل هش آن را با [`SHA256SUMS.txt`](https://github.com/nexu3s/winlock/releases/latest/download/SHA256SUMS.txt) تطبیق دهید).  
۲. فایل را اجرا و دسترسی UAC را تایید کنید؛ WinLock در مسیر `C:\Program Files\WinLock\` نصب شده، سرویس `WinLockService` را فعال می‌کند و ویزارد راه‌اندازی اولیه را باز می‌کند.  
۳. هر زمان خواستید می‌توانید از بخش **Settings → Apps → Installed apps** آن را به‌صورت کامل حذف کنید.

> **نکته درباره اخطار Windows SmartScreen:** چون WinLock یک پروژه متن‌باز مستقل است و هنوز با گواهی پولی EV امضا نشده، ممکن است ویندوز در اولین اجرا هشدار اعتبار نمایش دهد. تمامی فایل‌های نصبی مستقیماً توسط GitHub Actions از همین سورس عمومی بیلد شده‌اند و می‌توانید هش SHA-256 و لینک VirusTotal را بررسی یا خودتان از سورس بیلد بگیرید.

---

## ساخت از سورس‌کد

**پیش‌نیازها:**
- ویندوز ۱۰ (2004+) یا ویندوز ۱۱
- Rust (`rustup` با هدف MSVC) + ابزارهای Visual Studio 2022 C++ Build Tools
- Node.js 22+ و npm
- [Inno Setup 6](https://jrsoftware.org/isinfo.php) *(فقط برای ساخت فایل نصبی `.exe`)*

<div dir="ltr">

```powershell
# 1. Run all 70 Rust unit, cryptographic, IPC & live E2E tests
cargo test --workspace

# 2. Build frontend + Release binaries + standalone Inno Setup installer
powershell -ExecutionPolicy Bypass -File .\installer\build-installer.ps1
```

</div>

برای اجرا در حالت توسعه (`--dev`) بدون نصب سرویس ویندوز:

<div dir="ltr">

```powershell
powershell -ExecutionPolicy Bypass -File .\run-winlock.ps1
```

</div>

---

## معماری و امنیت

WinLock برای حداکثر امنیت، لایه رابط کاربری (بدون دسترسی ادمین) را از سرویس محافظتی (`LocalSystem`) جدا کرده است:

| ماژول | وظیفه |
| :--- | :--- |
| `crates/winlock-core` | هسته خالص Rust برای Argon2id، AES-256-GCM، TOTP، موتور سیاست‌ها، خزانه SQLite و زنجیره ممیزی SHA-256 |
| `crates/winlock-ipc` | ارتباط JSON امن بر بستر Windows Named Pipe با کنترل دسترسی SDDL (`\\.\pipe\winlock-ipc`) |
| `crates/winlock-windows` | مانیتورینگ ETW + شتاب‌دهنده ۱۲ میلی‌ثانیه‌ای، `NtSuspendProcess`، مخفی‌سازی میان‌نشستی، هش PE، Windows Hello، DPAPI و Wallpaper Mica |
| `crates/winlock-service` | سرویس ویندوزی `LocalSystem` (`--service`) و حالت توسعه (`--dev`) |
| `apps/winlock-ui` | اپلیکیشن دسکتاپ Tauri v2 + React 19 + TypeScript + Tailwind CSS v4، منوی System Tray و پنجره قفل ضدضبط |

برای جزئیات بیشتر فایل‌های [ARCHITECTURE.md](ARCHITECTURE.md)، [SECURITY.md](SECURITY.md) و [SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md) را مطالعه کنید.

---

## مشارکت و مجوز (License)

از هرگونه مشارکت، گزارش باگ، بهبود ترجمه و بررسی امنیتی استقبال می‌کنیم! پیش از ارسال Pull Request لطفاً [CONTRIBUTING.md](CONTRIBUTING.md) و [SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md) را مطالعه نمایید.

این پروژه تحت مجوز **GNU General Public License v3.0 or later** ([`GPL-3.0-or-later`](LICENSE)) منتشر شده است تا هم برای استفاده شخصی و بررسی امنیتی کاملاً رایگان و شفاف بماند و هم از سوءاستفاده تجاری بسته‌متن (بدون انتشار تغییرات) محافظت شود.

</div>
