export interface GuideSection {
  headingEn: string;
  headingFa: string;
  paragraphsEn: string[];
  paragraphsFa: string[];
  bulletsEn?: string[];
  bulletsFa?: string[];
  codeBlock?: {
    label: string;
    code: string;
  };
  callout?: {
    kind: "info" | "tip" | "warning";
    titleEn: string;
    titleFa: string;
    bodyEn: string;
    bodyFa: string;
  };
}

export interface GuideDoc {
  slug: string;
  category: "basics" | "protection" | "privacy" | "operations";
  categoryLabelEn: string;
  categoryLabelFa: string;
  titleEn: string;
  titleFa: string;
  summaryEn: string;
  summaryFa: string;
  readMinutes: number;
  screenshot?: {
    src: string;
    captionEn: string;
    captionFa: string;
  };
  sections: GuideSection[];
}

export const GUIDES: GuideDoc[] = [
  {
    slug: "getting-started",
    category: "basics",
    categoryLabelEn: "Getting Started",
    categoryLabelFa: "شروع سریع",
    titleEn: "Installation, First-Run Wizard & Verification",
    titleFa: "نصب، راه‌اندازی اولیه و بررسی اصالت فایل",
    summaryEn:
      "Install WinLock on Windows 10 or 11 (x64 or ARM64), verify SHA-256 checksums, understand Windows SmartScreen, and complete the 4-step Setup Wizard.",
    summaryFa:
      "راهنمای گام‌به‌گام نصب WinLock روی ویندوز ۱۰ و ۱۱ (x64 و ARM64)، تطبیق هش SHA-256، توضیح Windows SmartScreen و تکمیل ویزارد ۴ مرحله‌ای.",
    readMinutes: 3,
    screenshot: {
      src: "screenshots/home-dark.png",
      captionEn: "WinLock Home Dashboard running live with Kernel ETW protection active.",
      captionFa: "داشبورد اصلی WinLock با موتور محافظتی فعال Kernel ETW.",
    },
    sections: [
      {
        headingEn: "1. Download & Verify Integrity",
        headingFa: "۱. دانلود و بررسی اصالت فایل نصبی",
        paragraphsEn: [
          "Download the standalone Inno Setup installer matching your Windows CPU architecture (x64 for Intel/AMD PCs, or ARM64 for Snapdragon Windows 11 laptops) from GitHub Releases or the Download page.",
          "Every official binary is compiled directly from this public repository by GitHub Actions. Before running the installer, you can confirm its exact SHA-256 hash in PowerShell:",
        ],
        paragraphsFa: [
          "فایل نصبی مستقل متناسب با معماری سیستم خود (x64 برای پردازنده‌های Intel/AMD یا ARM64 برای لپ‌تاپ‌های Snapdragon) را از صفحه دانلود یا GitHub Releases دریافت کنید.",
          "تمام فایل‌های رسمی مستقیماً توسط GitHub Actions از همین سورس عمومی بیلد شده‌اند. برای اطمینان کامل می‌توانید هش SHA-256 فایل را در PowerShell بررسی کنید:",
        ],
        codeBlock: {
          label: "PowerShell — Verify SHA-256 Checksum",
          code: "Get-FileHash .\\WinLock-Setup-1.0.4-x64.exe -Algorithm SHA256",
        },
        callout: {
          kind: "warning",
          titleEn: "Seeing a Windows SmartScreen notice?",
          titleFa: "مشاهده اخطار آبی Windows SmartScreen در اولین اجرا",
          bodyEn:
            "WinLock is an independent open-source project without a paid EV certificate yet. Click 'More info' → 'Run anyway' only after verifying the SHA-256 checksum against GitHub Releases (or build directly from source with Cargo).",
          bodyFa:
            "چون WinLock یک پروژه متن‌باز مستقل است و هنوز گواهی پولی EV ندارد، ویندوز ممکن است هشدار نمایش دهد. پس از تطبیق هش SHA-256 با صفحه Release، روی More info و سپس Run anyway کلیک کنید.",
        },
      },
      {
        headingEn: "2. What the Installer Sets Up",
        headingFa: "۲. فایل نصبی دقیقاً چه کاری انجام می‌دهد؟",
        paragraphsEn: [
          "When you approve the UAC elevation prompt, Inno Setup performs a clean, reversible installation:",
        ],
        paragraphsFa: [
          "پس از تایید دسترسی Administrator (UAC)، نصاب به صورت تمیز و قابل حذف کامل مراحل زیر را انجام می‌دهد:",
        ],
        bulletsEn: [
          "Installs `winlock-service.exe` and `winlock-ui.exe` into `C:\\Program Files\\WinLock\\`.",
          "Registers & starts `WinLockService` (`LocalSystem`, `AutoStart`) with hardened service DACL and automatic crash recovery.",
          "Optionally enables silent System Tray startup (`--minimized`) so Windows Hello never interrupts your sign-in.",
          "Launches the 4-step Setup Wizard to set your Master Password, optional PIN/Pattern, Windows Hello, TOTP 2FA, and 8 single-use Recovery Keys.",
        ],
        bulletsFa: [
          "نصب `winlock-service.exe` و `winlock-ui.exe` در مسیر `C:\\Program Files\\WinLock\\`.",
          "ثبت و اجرای سرویس `WinLockService` با دسترسی `LocalSystem`، محافظت DACL و بازیابی خودکار.",
          "اجرای بی‌صدا در System Tray هنگام ورود به ویندوز (`--minimized`) بدون باز کردن مزاحم پنجره Windows Hello.",
          "اجرای ویزارد ۴ مرحله‌ای برای تنظیم رمز اصلی، پین/الگو، Windows Hello، تایید دومرحله‌ای و ۸ کلید بازیابی.",
        ],
      },
    ],
  },
  {
    slug: "locking-apps",
    category: "protection",
    categoryLabelEn: "App Protection",
    categoryLabelFa: "قفل برنامه‌ها",
    titleEn: "Locking Win32, Store (UWP), Tray & Admin Apps",
    titleFa: "قفل برنامه‌های Win32، فروشگاه مایکروسافت، Tray و ادمین",
    summaryEn:
      "Learn how WinLock suspends protected apps in under 15ms, locks already-running and System-Tray apps immediately, and defeats exe renaming with PE SHA-256.",
    summaryFa:
      "چگونگی قفل زیر ۱۵ میلی‌ثانیه، قفل فوری برنامه‌های از قبل باز و System Tray، گروه‌بندی و جلوگیری از دور زدن قفل با تغییر نام فایل اجرایی.",
    readMinutes: 4,
    screenshot: {
      src: "screenshots/apps-dark.png",
      captionEn: "Apps & Groups manager showing locked Win32 and Store apps with green PE/SHA-256 anti-rename badges.",
      captionFa: "مدیریت برنامه‌ها و گروه‌ها همراه با نشان سبز PE/SHA-256 ضدتغییرنام و تگ سپر استریم.",
    },
    sections: [
      {
        headingEn: "Four Ways to Lock Any Application",
        headingFa: "۴ روش سریع برای قفل کردن هر برنامه",
        paragraphsEn: [
          "Open the Apps page in WinLock to protect any desktop software in seconds:",
        ],
        paragraphsFa: [
          "از بخش برنامه‌ها (Apps) می‌توانید به ۴ روش مختلف هر برنامه‌ای را در چند ثانیه قفل کنید:",
        ],
        bulletsEn: [
          "Installed Win32 tab: Automatically discovers installed `.exe` programs from Windows Registry and Start Menu.",
          "Microsoft Store (UWP/MSIX) tab: Locks modern Store apps such as WhatsApp, Telegram Store, or Photos by Package Family Name.",
          "Running Processes tab: Immediately locks and parks apps that are already open or minimized in the System Tray.",
          "Drag & Drop or Pick `.exe`: Drop any `.exe` or `.lnk` desktop shortcut straight into the dropzone.",
        ],
        bulletsFa: [
          "تب نصب‌شده Win32: شناسایی خودکار برنامه‌های نصب‌شده از رجیستری و منوی استارت.",
          "تب فروشگاه مایکروسافت (UWP/MSIX): قفل برنامه‌های مدرن مثل واتس‌اپ یا Photos بر اساس Package Family Name.",
          "تب فرآیندهای جاری: قفل و مخفی‌سازی آنی برنامه‌هایی که هم‌اکنون باز یا در System Tray هستند.",
          "کشیدن و رها کردن (Drag & Drop): کافی است شورتکات `.lnk` یا فایل `.exe` را داخل کادر بالا رها کنید.",
        ],
      },
      {
        headingEn: "How Anti-Rename PE SHA-256 Works",
        headingFa: "نحوه کارکرد شناسایی ضدتغییرنام (PE SHA-256)",
        paragraphsEn: [
          "Simple app lockers only check the filename (like `chrome.exe`). Anyone could copy `chrome.exe` to `notes.exe` and bypass the lock completely.",
          "WinLock computes and stores both the cryptographic SHA-256 digest and the PE header `OriginalFilename` of every locked Win32 executable (displayed as the green `PE/SHA-256` badge). Even if the binary is copied to a USB drive and renamed, `WinLockService` still recognizes and intercepts it.",
        ],
        paragraphsFa: [
          "برنامه‌های ساده فقط نام فایل (مثل `chrome.exe`) را چک می‌کنند و با تغییر نام آن به `notes.exe` به‌راحتی دور می‌خورند.",
          "WinLock هنگام قفل کردن هر برنامه Win32، هم هش رمزنگاری‌شده `SHA-256` فایل و هم فیلد `OriginalFilename` هدر PE آن را ذخیره می‌کند (نشان سبز `PE/SHA-256`). بنابراین حتی اگر فایل کپی و تغییر نام داده شود باز هم شناسایی و قفل می‌شود.",
        ],
        callout: {
          kind: "tip",
          titleEn: "Per-App Custom Policies & Browser Grouping",
          titleFa: "سیاست اختصاصی برای هر برنامه و گروه‌بندی مرورگرها",
          bodyEn:
            "Click 'Policy' next to any app to enforce 2FA only on sensitive apps (like banking browsers or password managers), set shorter session timeouts, or enable auto-relock on minimize. Multi-process browsers automatically trigger a single unified prompt instead of spamming popups.",
          bodyFa:
            "با کلیک روی دکمه Policy کنار هر برنامه می‌توانید مثلاً فقط برای مرورگر یا پیام‌رسان‌های حساس الزام کد 2FA یا مدت نشست کوتاه‌تر تعریف کنید. مرورگرهای چندپروسسی نیز به‌طور هوشمند فقط یک پنجره قفل نمایش می‌دهند.",
        },
      },
    ],
  },
  {
    slug: "authentication",
    category: "protection",
    categoryLabelEn: "App Protection",
    categoryLabelFa: "قفل برنامه‌ها",
    titleEn: "Windows Hello, PIN Scramble, Pattern & TOTP 2FA",
    titleFa: "Windows Hello، پین تصادفی، الگوی مخفی و تایید دومرحله‌ای",
    summaryEn:
      "Configure one-tap biometric unlocking, shoulder-surfing defenses, Authenticator 2FA, brute-force lockout, and offline recovery keys.",
    summaryFa:
      "تنظیم بازگشایی یک‌لمسی بیومتریک، محافظت در برابر دید زدن رمز، اپلیکیشن Authenticator و کلیدهای بازیابی آفلاین.",
    readMinutes: 4,
    screenshot: {
      src: "screenshots/security-dark.png",
      captionEn: "Security & Authentication settings with Windows Hello, PIN Scramble, Stealth Pattern, TOTP 2FA, and Recovery Keys.",
      captionFa: "تنظیمات امنیت و احراز هویت چندلایه در WinLock.",
    },
    sections: [
      {
        headingEn: "One-Tap Windows Hello Default + Fallback Choices",
        headingFa: "پیش‌فرض تک‌کلیکی Windows Hello و روش‌های جایگزین",
        paragraphsEn: [
          "Whenever a locked app or WinLock itself is opened, Windows Hello (fingerprint, face recognition, or Windows PIN bound directly to the lock window) is presented as the fastest default path.",
          "Click 'More choices' on any lock overlay to switch smoothly to your Master Password, 4–12 digit PIN, 3×3 / 4×4 / 5×5 Pattern Lock, or single-use Recovery Key.",
        ],
        paragraphsFa: [
          "هنگام باز کردن هر برنامه قفل‌شده یا خود WinLock، گزینه Windows Hello (اثرانگشت، تشخیص چهره یا پین ویندوز متصل به پنجره قفل) به‌صورت خودکار و سریع‌ترین مسیر اجرا می‌شود.",
          "با کلیک روی «گزینه‌های بیشتر» (More choices) می‌توانید از رمز اصلی، پین ۴ تا ۱۲ رقمی، الگو (۳×۳، ۴×۴ یا ۵×۵) یا کلید بازیابی استفاده کنید.",
        ],
      },
      {
        headingEn: "Two-Factor Authenticator (RFC 6238 TOTP) & Shoulder-Surfing Defenses",
        headingFa: "تایید دومرحله‌ای (TOTP) و جلوگیری از لو رفتن رمز",
        paragraphsEn: [
          "Enable TOTP 2FA in Security and scan the live QR code with Google Authenticator, Microsoft Authenticator, Aegis, or 2FAS. Once active, WinLock requests your 6-digit rotating code as Step 2 after your primary unlock.",
        ],
        paragraphsFa: [
          "در بخش امنیت می‌توانید کد QR زنده را با Google Authenticator، Microsoft Authenticator یا Aegis اسکن کنید تا پس از تأیید مرحله اول، کد ۶ رقمی به‌عنوان لایه دوم امنیتی درخواست شود.",
        ],
        bulletsEn: [
          "PIN Scramble randomizes keypad digits on every lock prompt to defeat gaze/shoulder-surfing.",
          "Pattern Stealth hides the drawn trail while connecting nodes.",
          "Persistent Exponential Lockout triggers after 3 consecutive failed attempts (30s → 5m → 15m) and survives restarts.",
          "8 Single-Use Recovery Keys let you reset a forgotten password offline without losing your locked app rules.",
        ],
        bulletsFa: [
          "به‌هم‌ریختن صفحه‌کلید پین (PIN Scramble) جای اعداد را در هر بار نمایش عوض می‌کند.",
          "حالت مخفی الگو (Pattern Stealth) خط اتصال نقاط را حین کشیدن نمایش نمی‌دهد.",
          "قفل ضدتلاش تصاعدی (۳۰ ثانیه ← ۵ دقیقه ← ۱۵ دقیقه) پس از ۳ خطای پیاپی فعال شده و با ریستارت پاک نمی‌شود.",
          "۸ کلید بازیابی یک‌بارمصرف امکان بازیابی آفلاین رمز فراموش‌شده را بدون از دست رفتن تنظیمات فراهم می‌کنند.",
        ],
      },
    ],
  },
  {
    slug: "stream-guard",
    category: "privacy",
    categoryLabelEn: "Privacy Modes",
    categoryLabelFa: "حالت‌های حریم خصوصی",
    titleEn: "Stream Guard & Ctrl+Shift+H Panic Veil",
    titleFa: "سپر استریم و کلید اضطراری Ctrl+Shift+H",
    summaryEn:
      "Automatically shield private chats, browsers, and Windows corner notifications whenever OBS Studio, Zoom, Teams, Discord, or Slack starts — zero DLL injection.",
    summaryFa:
      "مخفی‌سازی خودکار پیام‌رسان‌ها، مرورگرهای شخصی و اعلان‌های گوشه ویندوز به محض باز شدن OBS، Zoom، Teams، Discord یا Slack بدون تزریق DLL.",
    readMinutes: 3,
    screenshot: {
      src: "screenshots/stream-guard-dark.png",
      captionEn: "Stream Guard armed automatically upon detecting OBS Studio, hiding private apps and muting corner toasts.",
      captionFa: "فعال شدن خودکار سپر استریم پس از تشخیص OBS همراه با بی‌صدا کردن اعلان‌ها.",
    },
    sections: [
      {
        headingEn: "Zero-Injection Protection for Streamers & Remote Calls",
        headingFa: "محافظت بدون DLL Injection برای استریمرها و جلسات آنلاین",
        paragraphsEn: [
          "Unlike overlays that inject DLLs into game or browser processes (often flagged by anti-cheat or antivirus tools), Stream Guard operates cleanly at the Windows Service & DWM level.",
          "When Auto-arm is enabled, `WinLockService` watches for `obs64.exe`, `zoom.exe`, `ms-teams.exe`, `discord.exe`, `slack.exe`, or any custom executable you add. The instant a trigger starts, WinLock hides and suspends tagged private apps so they cannot leak during `Alt+Tab`, and mutes Windows corner Toast notifications via `HKEY_USERS\\<SID>` — cleanly restoring your notification setting the second your stream ends.",
        ],
        paragraphsFa: [
          "برخلاف ابزارهایی که به پروسس‌ها DLL تزریق می‌کنند (و باعث تداخل با آنتی‌چیت یا آنتی‌ویروس می‌شوند)، سپر استریم کاملاً تمیز در سطح سرویس ویندوز و DWM کار می‌کند.",
          "با روشن کردن فعال‌سازی خودکار، به محض باز شدن OBS، Zoom، Teams، Discord یا Slack، برنامه‌های تگ‌شده فوراً مخفی و قفل می‌شوند (حتی در Alt+Tab دیده نمی‌شوند) و اعلان‌های گوشه صفحه بی‌صدا شده و پس از اتمام جلسه به‌صورت خودکار به حالت اول برمی‌گردند.",
        ],
        callout: {
          kind: "info",
          titleEn: "Global Panic Veil Hotkey & Screen-Capture Exclusion",
          titleFa: "کلید اضطراری سراسری و نامرئی بودن پنجره قفل در ضبط صفحه",
          bodyEn:
            "Press Ctrl+Shift+H from anywhere in Windows to trigger Panic Veil immediately. Every WinLock unlock prompt also enforces `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` so your PIN, Pattern, or Password prompt is completely invisible to OBS, Discord, and Zoom screen capture.",
          bodyFa:
            "در هر لحظه با فشردن Ctrl+Shift+H تمامی برنامه‌های حساس فوراً مخفی و قفل می‌شوند. علاوه بر این، پنجره قفل WinLock با پرچم `WDA_EXCLUDEFROMCAPTURE` در ضبط OBS و اشتراک‌گذاری صفحه کاملاً نامرئی است.",
        },
      },
    ],
  },
  {
    slug: "repair-mode",
    category: "privacy",
    categoryLabelEn: "Privacy Modes",
    categoryLabelFa: "حالت‌های حریم خصوصی",
    titleEn: "1-Click Repair & Guest / Lend My PC Mode",
    titleFa: "حالت تعمیرگاه و امانت دادن لپ‌تاپ (Repair & Guest Mode)",
    summaryEn:
      "Hand your PC to a repair shop, coworker, or friend with a strict allowlist, 28 blocked admin tools, BitLocker pre-flight check, reboot persistence, and activity audit.",
    summaryFa:
      "تحویل امن لپ‌تاپ به تعمیرکار، همکار یا دوست با لیست سفید سخت‌گیرانه، مسدودسازی ۲۸ ابزار ادمین، بررسی BitLocker، ماندگاری پس از ریستارت و گزارش فعالیت.",
    readMinutes: 4,
    screenshot: {
      src: "screenshots/repair-mode-dark.png",
      captionEn: "1-Click Repair & Guest Mode with BitLocker pre-flight verification and diagnostic allowlist.",
      captionFa: "حالت تعمیرگاه تک‌کلیکی همراه با بررسی وضعیت BitLocker و لیست سفید ابزارهای عیب‌یابی.",
    },
    sections: [
      {
        headingEn: "Strict Allowlist Lockdown & Reboot Persistence",
        headingFa: "قفل لیست سفید سخت‌گیرانه و ماندگاری پس از ریستارت",
        paragraphsEn: [
          "Choose from three presets before handing off your PC: Repair Diagnostic (allows only Notepad, Calculator, DxDiag, msinfo32), Guest / Lend My PC (allows a browser plus basic utilities), or a Custom Allowlist.",
          "The moment you enable Repair Mode:",
        ],
        paragraphsFa: [
          "پیش از تحویل سیستم، یکی از سه پروفایل «تعمیرگاه» (فقط ابزارهای عیب‌یابی)، «مهمان / امانت» یا «لیست سفید سفارشی» را انتخاب و فعال کنید.",
          "به محض فعال شدن حالت تعمیرگاه:",
        ],
        bulletsEn: [
          "Already-open disallowed personal apps and tray windows are closed automatically across user sessions.",
          "28 administrative tools (Task Manager, Registry Editor, PowerShell, Command Prompt, Control Panel, Services, Group Policy, Windows Settings, etc.) are blocked — even if copied and renamed.",
          "Active Repair Mode state is stored encrypted in `vault.db` so it remains enforced automatically even if the technician reboots Windows.",
          "Exiting Repair Mode requires fresh master authentication and opens the 'While you were away' report listing every blocked attempt with exact timestamps.",
        ],
        bulletsFa: [
          "تمام برنامه‌های شخصی غیرمجاز که از قبل باز یا در System Tray هستند بلافاصله بسته می‌شوند.",
          "۲۸ ابزار مدیریتی ویندوز (Task Manager، Registry، PowerShell، CMD، Control Panel، تنظیمات و...) حتی در صورت کپی و تغییر نام مسدود می‌مانند.",
          "وضعیت فعال حالت تعمیرگاه به‌صورت رمزنگاری‌شده در دیتابیس ذخیره می‌شود تا حتی با ریستارت سیستم غیرفعال نشود.",
          "خروج از این حالت نیازمند احراز هویت تازه است و بلافاصله گزارش کامل «در غیاب شما چه گذشت» را با ساعت دقیق تلاش‌های مسدودشده نمایش می‌دهد.",
        ],
        callout: {
          kind: "warning",
          titleEn: "Hardware Repair? Verify BitLocker First",
          titleFa: "پیش از تحویل سخت‌افزاری، وضعیت BitLocker را چک کنید",
          bodyEn:
            "WinLock protects your running Windows session. If a technician physically removes your SSD or boots a Linux USB drive, full-disk encryption (Windows BitLocker / Device Encryption) is required. Always check WinLock's built-in BitLocker pre-flight banner before hardware handoffs.",
          bodyFa:
            "WinLock از سیستم‌عامل در حال اجرا محافظت می‌کند؛ اگر تعمیرکار SSD را جدا کند یا با فلش بوت شود، رمزنگاری دیسک (BitLocker) ضروری است. همیشه پیش از تحویل سخت‌افزاری، بنر بررسی BitLocker بالای این صفحه را چک کنید.",
        },
      },
    ],
  },
  {
    slug: "audit-and-backups",
    category: "operations",
    categoryLabelEn: "Operations & Trust",
    categoryLabelFa: "عملیات و اعتماد",
    titleEn: "Tamper-Evident Audit Chain & WLBK1 Backups",
    titleFa: "گزارش ممیزی ضددستکاری و پشتیبان رمزنگاری‌شده WLBK1",
    summaryEn:
      "Verify cryptographic integrity of every recorded security event, export Excel-safe CSV logs, and create portable Argon2id + AES-256-GCM vault backups.",
    summaryFa:
      "بررسی یکپارچگی رمزنگاری گزارش رویدادها، خروجی CSV سازگار با اکسل و تهیه پشتیبان رمزنگاری‌شده با استاندارد WLBK1.",
    readMinutes: 3,
    screenshot: {
      src: "screenshots/audit-dark.png",
      captionEn: "Tamper-evident SHA-256 hash-chained Audit Log with integrity verification and CSV export.",
      captionFa: "گزارش رویدادهای زنجیره‌ای SHA-256 همراه با تأیید یکپارچگی و خروجی CSV.",
    },
    sections: [
      {
        headingEn: "SHA-256 Hash-Chained Audit Logs",
        headingFa: "زنجیره هش SHA-256 غیرقابل دستکاری",
        paragraphsEn: [
          "Every lock, unlock, failed attempt, brute-force lockout, backup export, and policy change is sealed sequentially with `entry_hash = SHA-256(prev_hash || payload)` inside your encrypted vault.",
          "Click 'Verify hash chain' anytime on the Audit Logs page to mathematically prove no entry was deleted or altered. Click 'Export CSV' to save filtered logs with UTF-8 BOM and formula-injection neutralization (`=`, `+`, `-`, `@`) so Persian and English reports open safely in Microsoft Excel.",
        ],
        paragraphsFa: [
          "تمامی رویدادها (قفل، بازگشایی، تلاش ناموفق، قفل ضدتلاش و تغییرات سیاست) با زنجیره هش `SHA-256` به رکورد قبلی پیوند می‌خورند.",
          "با کلیک روی «بررسی زنجیره درهم‌سازی» یکپارچگی تمام رکوردها تأیید می‌شود. خروجی CSV نیز با UTF-8 BOM و خنثی‌سازی تزریق فرمول اکسل، متن فارسی و انگلیسی را کاملاً تمیز در Excel باز می‌کند.",
        ],
      },
      {
        headingEn: "Portable Encrypted Backups (WLBK1)",
        headingFa: "پشتیبان‌گیری قابل حمل و رمزنگاری‌شده (WLBK1)",
        paragraphsEn: [
          "Under Settings → Encrypted Vault Backup, enter an 8+ character backup passphrase to export a `.wlbk` file encrypted with Argon2id + AES-256-GCM. You can safely restore your locked apps, groups, profiles, and policies on a fresh Windows installation without re-entering credentials.",
        ],
        paragraphsFa: [
          "در بخش تنظیمات می‌توانید با یک گذرواژه حداقل ۸ کاراکتری فایل `.wlbk` رمزنگاری‌شده با Argon2id + AES-256-GCM بسازید و هنگام نصب مجدد ویندوز تمام قوانین، گروه‌ها و پروفایل‌های خود را در چند ثانیه بازیابی کنید.",
        ],
      },
    ],
  },
  {
    slug: "auto-updates",
    category: "operations",
    categoryLabelEn: "Operations & Trust",
    categoryLabelFa: "عملیات و اعتماد",
    titleEn: "Automatic GitHub Updates & Building From Source",
    titleFa: "آپدیت خودکار امن از GitHub و ساخت از سورس‌کد",
    summaryEn:
      "How WinLock's SHA-256 verified auto-updater checks GitHub Releases without telemetry, how to opt out for air-gapped use, and how to compile locally.",
    summaryFa:
      "نحوه عملکرد آپدیتر خودکار با تأیید SHA-256 و بدون تله‌متری، نحوه خاموش کردن آن برای استفاده ۱۰۰٪ آفلاین و آموزش بیلد از سورس.",
    readMinutes: 3,
    sections: [
      {
        headingEn: "How Automatic Updates Work (Zero Telemetry)",
        headingFa: "نحوه عملکرد آپدیت خودکار (صفر تله‌متری)",
        paragraphsEn: [
          "Starting in WinLock v1.0.4, WinLock checks `https://api.github.com/repos/nexu3s/winlock/releases/latest` at most once every 12 hours — strictly 5 seconds after you manually open and unlock WinLock (never during silent `--minimized` startup).",
        ],
        paragraphsFa: [
          "از نسخه v1.0.4 به بعد، WinLock حداکثر هر ۱۲ ساعت یک‌بار — و تنها ۵ ثانیه پس از اینکه خودتان برنامه را باز و آنلاک کنید (نه هنگام بوت بی‌صدای `--minimized`) — آخرین نسخه را از GitHub Releases بررسی می‌کند.",
        ],
        bulletsEn: [
          "Strict HTTPS Allowlist: Only contacts official GitHub hosts (`api.github.com`, `github.com`, `objects/release-assets.githubusercontent.com`) and validates every redirect hop.",
          "Mandatory SHA-256 Check: Downloads the architecture-matched installer (`x64` or `arm64`) to `%LOCALAPPDATA%\\WinLock\\Updates\\` and verifies its SHA-256 against the official release digest before executing. Any mismatch deletes the file immediately.",
          "Full User Control: Choose 'Download & install', 'Later', or 'Skip version' — or disable automatic checks permanently under Settings → Check for updates automatically.",
        ],
        bulletsFa: [
          "Allowlist سخت‌گیرانه HTTPS: فقط به دامنه‌های رسمی GitHub متصل می‌شود و تمام ریدایرکت‌ها را اعتبارسنجی می‌کند.",
          "تأیید اجباری SHA-256: فایل نصبی متناسب با معماری (`x64` یا `arm64`) را دانلود کرده و پیش از اجرا با هش رسمی تطبیق می‌دهد؛ در صورت کوچک‌ترین اختلاف فایل بلافاصله حذف می‌شود.",
          "کنترل کامل کاربر: می‌توانید آپدیت را نصب کنید، به بعد موکول کنید، یک نسخه را رد کنید، یا کلاً از بخش Settings بررسی خودکار را خاموش کنید.",
        ],
      },
      {
        headingEn: "Build & Verify Locally From Source",
        headingFa: "ساخت و تست مستقیم از سورس‌کد",
        paragraphsEn: [
          "Prefer compiling WinLock yourself? Install Rust (MSVC), Node.js 22+, and Inno Setup 6, then run:",
        ],
        paragraphsFa: [
          "اگر می‌خواهید فایل اجرایی را مستقیم روی سیستم خودتان بیلد بگیرید، کافی است Rust (MSVC)، Node.js 22+ و Inno Setup 6 را نصب کرده و دستورات زیر را اجرا کنید:",
        ],
        codeBlock: {
          label: "PowerShell — Test & Build Installer",
          code: "git clone https://github.com/nexu3s/winlock.git\ncd winlock\ncargo test --workspace\npowershell -ExecutionPolicy Bypass -File .\\installer\\build-installer.ps1",
        },
      },
    ],
  },
  {
    slug: "troubleshooting",
    category: "operations",
    categoryLabelEn: "Operations & Trust",
    categoryLabelFa: "عملیات و اعتماد",
    titleEn: "Shortcuts, Troubleshooting & FAQ",
    titleFa: "کلیدهای میانبر، عیب‌یابی و سوالات پرتکرار",
    summaryEn:
      "Keyboard shortcuts, fixing service connection issues, Windows Hello enrollment checks, and clean uninstallation.",
    summaryFa:
      "کلیدهای میانبر، رفع مشکل اتصال سرویس، بررسی Windows Hello و نحوه حذف کامل برنامه.",
    readMinutes: 3,
    sections: [
      {
        headingEn: "Essential Keyboard Shortcuts",
        headingFa: "کلیدهای میانبر کاربردی",
        paragraphsEn: [
          "Control WinLock rapidly without leaving your keyboard:",
        ],
        paragraphsFa: [
          "میانبرهای سریع برای کنترل لحظه‌ای WinLock:",
        ],
        bulletsEn: [
          "`Ctrl+Shift+H` — Global Panic Veil: immediately hides and locks all Stream Guard sensitive apps from anywhere in Windows.",
          "`Esc` — Dismisses active auth prompts or modals inside WinLock.",
          "`Titlebar Search` — Jump straight to any setting, feature, or locked app from the top search bar.",
        ],
        bulletsFa: [
          "`Ctrl+Shift+H` — کلید اضطراری سراسری (Panic Veil): مخفی‌سازی و قفل آنی تمام برنامه‌های حساس در هر نقطه از ویندوز.",
          "`Esc` — بستن سریع پنجره‌های تأیید یا مودال‌ها درون WinLock.",
          "`جستجوی نوار عنوان` — پرش سریع به هر تنظیم، قابلیت یا برنامه قفل‌شده.",
        ],
      },
      {
        headingEn: "Common Questions & Fixes",
        headingFa: "رفع مشکلات رایج",
        paragraphsEn: [
          "If WinLock ever reports 'Service disconnected', open an elevated PowerShell window and verify that `WinLockService` is running:",
        ],
        paragraphsFa: [
          "اگر زمانی پیام «سرویس قطع است» مشاهده کردید، در PowerShell با دسترسی Administrator وضعیت سرویس را بررسی و اجرا کنید:",
        ],
        codeBlock: {
          label: "PowerShell (Admin) — Check or Restart WinLockService",
          code: "Get-Service WinLockService\nStart-Service WinLockService",
        },
        bulletsEn: [
          "Forgot Master Password? Click 'More choices' → 'Recovery Key' on any lock gate and enter one of your 8 offline keys to set a new Master Password without losing locked apps.",
          "Windows Hello unavailable? Ensure a PIN, fingerprint, or face is enrolled in Windows Settings → Accounts → Sign-in options.",
          "Clean Uninstall: Open Windows Settings → Apps → Installed apps → WinLock → Uninstall. The uninstaller automatically stops `WinLockService`, cleans startup entries, and removes binaries cleanly.",
        ],
        bulletsFa: [
          "فراموشی رمز اصلی: در صفحه قفل روی «گزینه‌های بیشتر» ← «کلید بازیابی» بزنید و با یکی از ۸ کلید آفلاین، رمز جدید تعیین کنید.",
          "عدم نمایش Windows Hello: در تنظیمات ویندوز بخش Accounts → Sign-in options مطمئن شوید PIN یا اثرانگشت/چهره فعال است.",
          "حذف کامل: از مسیر Windows Settings → Apps → Installed apps برنامه WinLock را حذف کنید تا سرویس و تمام فایل‌ها تمیز پاک شوند.",
        ],
      },
    ],
  },
];
