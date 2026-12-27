const RELEASES = {
  x64: {
    file: "WinLock-Setup-1.0.3-x64.exe",
    url: "https://github.com/nexu3s/winlock/releases/download/v1.0.3/WinLock-Setup-1.0.3-x64.exe",
    hash: "5d4b4f84470a1096f8191981a0fc78eeaf00574ed25c94b0724601a3c05dbf51",
    metaEn: "9.0 MB standalone Inno Setup installer · Windows 10 (2004+) & Windows 11",
    metaFa: "فایل نصبی مستقل ۹ مگابایتی · ویندوز ۱۰ (نسخه 2004 به بعد) و ویندوز ۱۱ (Intel / AMD)"
  },
  arm64: {
    file: "WinLock-Setup-1.0.3-arm64.exe",
    url: "https://github.com/nexu3s/winlock/releases/download/v1.0.3/WinLock-Setup-1.0.3-arm64.exe",
    hash: "ee0f590e51681687b0394230311c397d7a89607b6a9076902224f2788989624f",
    metaEn: "8.7 MB standalone Inno Setup installer · Windows 11 on ARM (Snapdragon)",
    metaFa: "فایل نصبی مستقل ۸.۷ مگابایتی · لپ‌تاپ‌های ویندوز ۱۱ نسخه ARM (Snapdragon)"
  }
};

const SHOTS = {
  home: { src: "screenshots/home-dark.png", capKey: "capHome" },
  stream: { src: "screenshots/stream-guard-dark.png", capKey: "capStream" },
  repair: { src: "screenshots/repair-mode-dark.png", capKey: "capRepair" },
  gate: { src: "screenshots/lock-gate-dark.png", capKey: "capGate" },
  fa: { src: "screenshots/home-light-fa.png", capKey: "capFa" }
};

const COPY = {
  en: {
    navModes: "Privacy modes",
    navSecurity: "Security",
    navDownload: "Download",
    navGithub: "GitHub",
    heroTitle: "Lock any Windows app before it paints.",
    heroSubtitle:
      "Open-source Rust security with native Windows 11 design, Windows Hello, Stream Guard for screen shares, and 1-Click Repair Mode.",
    heroCta: "Download WinLock v1.0.3",
    heroMeta: "Windows 10 & 11 (x64 / ARM64) · Free & Open Source (GPL-3.0) · 100% Offline",
    tabHome: "Dashboard",
    tabStream: "Stream Guard",
    tabRepair: "Repair Mode",
    tabGate: "Lock Gate",
    tabFa: "Persian RTL",
    capHome: "Native Windows 11 Fluent 2 interface syncing live with your desktop wallpaper and accent color.",
    capStream: "Auto-shield private chats and browsers whenever OBS, Zoom, Teams, Discord, or Slack opens.",
    capRepair: "Strict allowlist lockdown for repair shops and guest sessions with BitLocker pre-flight checks.",
    capGate: "Windows Hello default unlock with PIN, Pattern, Master Password, and TOTP 2FA fallback.",
    capFa: "Full bilingual Persian (RTL) and English (LTR) support with live Light and Dark Mode switching.",
    streamTitle: "Stay private when sharing your screen",
    streamBody:
      "Stream Guard watches for OBS Studio, Zoom, Microsoft Teams, Discord, and Slack. The moment a call or stream starts, WinLock hides and locks your private chats, browsers, and tools while muting Windows corner notifications cleanly without DLL injection.",
    streamPoint1: "Instant Ctrl+Shift+H Panic Veil hotkey hides sensitive apps on demand",
    streamPoint2: "Lock prompts enforce WDA_EXCLUDEFROMCAPTURE so passwords never appear on stream",
    streamPoint3: "Automatic restoration of Windows notifications the second your session ends",
    repairTitle: "Hand over your PC without worry",
    repairBody:
      "Activate Repair or Guest Mode with one click before leaving your laptop with a technician or friend. WinLock immediately closes open personal apps, enforces a strict diagnostic allowlist, blocks 28 system admin tools, and persists safely across reboots.",
    repairPoint1: "Checks BitLocker disk encryption status before you hand over the device",
    repairPoint2: "Blocks renamed copies of Task Manager, Registry Editor, PowerShell, and Settings",
    repairPoint3: "Shows a complete \"While you were away\" log of every blocked attempt upon return",
    secTitle: "Engineered like a system security tool",
    secSubtitle:
      "WinLock separates its unprivileged Windows 11 interface from a hardened LocalSystem Rust service. Every rule, credential, and audit entry stays strictly on your machine.",
    secCard1Title: "Sub-15ms process interception",
    secCard1Body:
      "Kernel ETW events paired with a 12ms Toolhelp32 fast path suspend locked processes before their splash screen or main window can paint, including already-running tray apps and UAC-elevated utilities.",
    secCard2Title: "Anti-rename binary identity",
    secCard2Body:
      "Each rule fingerprints the executable with PE SHA-256 and OriginalFilename. Renaming an .exe or copying it into another folder will not bypass protection.",
    secCard3Title: "Windows Hello and multi-factor auth",
    secCard3Body:
      "Unlock with one tap via fingerprint or facial recognition, or fall back to Master Password, scrambled PIN, stealth Pattern lock, RFC 6238 Authenticator (TOTP), and single-use recovery keys.",
    secCard4Title: "Auditable local cryptography",
    secCard4Body:
      "Argon2id key derivation, AES-256-GCM encrypted SQLite vault with Windows DPAPI wrapping, SHA-256 hash-chained audit logs, and zero network telemetry.",
    galSec: "Windows Hello, PIN, Pattern, TOTP 2FA, and encrypted vault backup.",
    galGate: "WinLock protects itself on every open while booting silently into the System Tray.",
    dlTitle: "Download and verify WinLock v1.0.3",
    dlSubtitle:
      "Choose your Windows architecture, verify the official SHA-256 checksum, or inspect and build directly from source on GitHub.",
    dlBtn: "Download installer",
    copyBtn: "Copy",
    copiedBtn: "Copied",
    vtLink: "Check on VirusTotal",
    relNotes: "Release notes",
    ssSummary: "Seeing a Windows SmartScreen prompt on first run?",
    ssBody:
      "WinLock is an independent open-source project and the installer is not yet signed with a paid EV certificate. Windows SmartScreen displays a reputation notice for new unsigned installers until enough users install it or open-source code signing is enabled. Every release binary is built reproducibly by GitHub Actions directly from the public repository, and you can verify the SHA-256 hash above or compile from source with Cargo.",
    footRepo: "Source Code",
    footArch: "Architecture",
    footSec: "Security Policy",
    footIssues: "Report Issue"
  },
  fa: {
    navModes: "حالت‌های حریم خصوصی",
    navSecurity: "امنیت",
    navDownload: "دانلود",
    navGithub: "گیت‌هاب",
    heroTitle: "قفل هر برنامه ویندوز، پیش از باز شدن.",
    heroSubtitle:
      "قفل‌گذار متن‌باز و بومی ویندوز ۱۱ ساخته‌شده با Rust؛ مجهز به Windows Hello، سپر استریم برای OBS و Zoom و حالت تعمیرگاه تک‌کلیکی.",
    heroCta: "دانلود WinLock نسخه v1.0.3",
    heroMeta: "ویندوز ۱۰ و ۱۱ (x64 / ARM64) · رایگان و متن‌باز (GPL-3.0) · ۱۰۰٪ آفلاین",
    tabHome: "داشبورد",
    tabStream: "سپر استریم",
    tabRepair: "حالت تعمیرگاه",
    tabGate: "صفحه قفل",
    tabFa: "محیط فارسی",
    capHome: "رابط کاربری خالص Windows 11 Fluent 2 با هماهنگی زنده رنگ والپیپر و تم ویندوز.",
    capStream: "مخفی‌سازی و قفل خودکار پیام‌رسان‌ها و مرورگرها هنگام اجرای OBS، Zoom، Teams، Discord یا Slack.",
    capRepair: "قفل سخت‌گیرانه لیست سفید برای تحویل لپ‌تاپ به تعمیرکار یا مهمان به همراه بررسی BitLocker.",
    capGate: "بازگشایی پیش‌فرض با Windows Hello در کنار پین، الگو، رمز اصلی و تایید دومرحله‌ای TOTP.",
    capFa: "پشتیبانی کامل دو زبانه فارسی (راست‌به‌چپ) و انگلیسی با هماهنگی زنده حالت روشن و تیره.",
    streamTitle: "خیالتان هنگام اشتراک‌گذاری صفحه راحت باشد",
    streamBody:
      "سپر استریم به محض اجرای OBS Studio، Zoom، Teams، Discord یا Slack وارد عمل می‌شود؛ برنامه‌های خصوصی شما را مخفی و قفل می‌کند و اعلان‌های گوشه ویندوز را بدون تزریق DLL و بدون تداخل با آنتی‌ویروس بی‌صدا می‌کند.",
    streamPoint1: "کلید اضطراری Ctrl+Shift+H برای مخفی‌سازی و قفل فوری برنامه‌های حساس در هر لحظه",
    streamPoint2: "پنجره قفل با پرچم WDA_EXCLUDEFROMCAPTURE هرگز در ضبط یا استریم صفحه دیده نمی‌شود",
    streamPoint3: "بازگردانی خودکار اعلان‌های ویندوز بلافاصله پس از پایان جلسه یا استریم",
    repairTitle: "لپ‌تاپ را با آرامش خاطر امانت بدهید",
    repairBody:
      "پیش از تحویل سیستم به تعمیرکار، همکار یا دوست، با یک کلیک حالت تعمیر یا مهمان را فعال کنید. WinLock برنامه‌های شخصی باز را می‌بندد، فقط ابزارهای مجاز را باز می‌گذارد، ۲۸ ابزار مدیریتی ویندوز را مسدود می‌کند و حتی پس از ریستارت فعال می‌ماند.",
    repairPoint1: "بررسی وضعیت رمزنگاری دیسک BitLocker پیش از تحویل دستگاه",
    repairPoint2: "مسدودسازی حتی نسخه‌های تغییرنام‌یافته Task Manager، Registry، PowerShell و تنظیمات",
    repairPoint3: "نمایش گزارش کامل «در غیاب شما چه گذشت» شامل تمام تلاش‌های مسدودشده هنگام بازگشت",
    secTitle: "ساخته‌شده با استاندارد یک ابزار امنیتی واقعی",
    secSubtitle:
      "WinLock رابط کاربری عادی ویندوز ۱۱ را از سرویس محافظتی LocalSystem در Rust جدا کرده است. تمامی قوانین، کلیدها و گزارش‌ها صرفاً روی سیستم شما باقی می‌مانند.",
    secCard1Title: "قفل آنی زیر ۱۵ میلی‌ثانیه",
    secCard1Body:
      "ترکیب رویدادهای کرنل ETW و شتاب‌دهنده ۱۲ میلی‌ثانیه‌ای، پروسس قفل‌شده را پیش از نمایش صفحه بارگذاری متوقف می‌کند؛ از جمله برنامه‌های System Tray و ابزارهای Administrator.",
    secCard2Title: "شناسایی ضد تغییر نام فایل",
    secCard2Body:
      "اثرانگشت هر برنامه با هش PE SHA-256 و OriginalFilename ذخیره می‌شود تا با تغییر نام فایل .exe یا انتقال آن به پوشه دیگر نتوان قفل را دور زد.",
    secCard3Title: "Windows Hello و احراز هویت چندلایه",
    secCard3Body:
      "بازگشایی تک‌کلیکی با اثرانگشت یا تشخیص چهره، همراه با رمز اصلی، پین با صفحه‌کلید تصادفی، الگوی مخفی، اپلیکیشن Authenticator (TOTP) و ۸ کلید بازیابی.",
    secCard4Title: "رمزنگاری محلی و قابل ممیزی",
    secCard4Body:
      "مبتنی بر Argon2id، خزانه SQLite رمزنگاری‌شده با AES-256-GCM و Windows DPAPI، گزارش رویداد با زنجیره هش SHA-256 و صفر تله‌متری اینترنتی.",
    galSec: "تنظیمات Windows Hello، پین، الگو، تایید دومرحله‌ای و پشتیبان‌گیری رمزنگاری‌شده.",
    galGate: "خود WinLock نیز هنگام باز شدن قفل است و در شروع ویندوز کاملاً بی‌صدا اجرا می‌شود.",
    dlTitle: "دانلود و بررسی اصالت WinLock v1.0.3",
    dlSubtitle:
      "معماری ویندوز خود را انتخاب کنید، هش رسمی SHA-256 را تطبیق دهید یا سورس‌کد را مستقیم از گیت‌هاب بررسی و بیلد کنید.",
    dlBtn: "دانلود فایل نصبی",
    copyBtn: "کپی",
    copiedBtn: "کپی شد",
    vtLink: "بررسی در VirusTotal",
    relNotes: "تغییرات نسخه",
    ssSummary: "هنگام اولین اجرا اخطار آبی Windows SmartScreen دیدید؟",
    ssBody:
      "WinLock یک پروژه متن‌باز مستقل است و فایل نصبی آن هنوز با گواهی پولی EV امضا نشده است. ویندوز SmartScreen برای فایل‌های نصبی تازه منتشرشده تا زمان دریافت امضای اوپن‌سورس یا نصب توسط کاربران بیشتر، هشدار اعتبار نمایش می‌دهد. تمامی فایل‌های انتشار مستقیم توسط GitHub Actions از سورس عمومی بیلد شده‌اند و می‌توانید هش SHA-256 بالا را بررسی یا خودتان با Cargo بیلد بگیرید.",
    footRepo: "سورس‌کد",
    footArch: "معماری",
    footSec: "سیاست امنیتی",
    footIssues: "گزارش مشکل"
  }
};

let currentLang = "en";
let currentShot = "home";
let currentArch = "x64";

const header = document.getElementById("siteHeader");
const stageImage = document.getElementById("stageImage");
const stageCaption = document.getElementById("stageCaption");
const dlFileName = document.getElementById("dlFileName");
const dlFileMeta = document.getElementById("dlFileMeta");
const dlButton = document.getElementById("dlButton");
const dlHash = document.getElementById("dlHash");
const vtLink = document.getElementById("vtLink");
const copyHashBtn = document.getElementById("copyHashBtn");

function updateHeaderScroll() {
  header.classList.toggle("is-scrolled", window.scrollY > 18);
}

function renderDownload() {
  const rel = RELEASES[currentArch];
  dlFileName.textContent = rel.file;
  dlFileMeta.textContent = currentLang === "fa" ? rel.metaFa : rel.metaEn;
  dlButton.href = rel.url;
  dlHash.textContent = rel.hash;
  vtLink.href = `https://www.virustotal.com/gui/file/${rel.hash}`;
}

function renderStage(shotKey) {
  currentShot = shotKey;
  const shot = SHOTS[shotKey];
  if (!shot) return;
  document.querySelectorAll(".stage-tab").forEach((btn) => {
    const active = btn.dataset.shot === shotKey;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  stageImage.classList.add("is-swapping");
  window.setTimeout(() => {
    const caption = COPY[currentLang][shot.capKey];
    stageImage.src = shot.src;
    stageImage.alt = caption;
    stageCaption.textContent = caption;
    stageImage.classList.remove("is-swapping");
  }, 110);
}

function applyLanguage(lang) {
  currentLang = lang;
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";

  document.querySelectorAll(".lang-option").forEach((btn) => {
    const active = btn.dataset.lang === lang;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-pressed", String(active));
  });

  const dict = COPY[lang];
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.dataset.i18n;
    if (dict[key]) {
      el.textContent = dict[key];
    }
  });

  stageCaption.textContent = dict[SHOTS[currentShot].capKey];
  stageImage.alt = stageCaption.textContent;
  renderDownload();

  if (lang === "fa" && currentShot !== "fa") {
    renderStage("fa");
  } else if (lang === "en" && currentShot === "fa") {
    renderStage("home");
  }
}

window.addEventListener("scroll", updateHeaderScroll, { passive: true });
updateHeaderScroll();

document.querySelectorAll(".lang-option").forEach((btn) => {
  btn.addEventListener("click", () => applyLanguage(btn.dataset.lang));
});

document.querySelectorAll(".stage-tab").forEach((btn) => {
  btn.addEventListener("click", () => renderStage(btn.dataset.shot));
});

document.querySelectorAll(".arch-tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    currentArch = btn.dataset.arch;
    document.querySelectorAll(".arch-tab").forEach((item) => {
      const active = item.dataset.arch === currentArch;
      item.classList.toggle("is-active", active);
      item.setAttribute("aria-selected", String(active));
    });
    renderDownload();
  });
});

copyHashBtn.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(RELEASES[currentArch].hash);
    copyHashBtn.textContent = COPY[currentLang].copiedBtn;
    window.setTimeout(() => {
      copyHashBtn.textContent = COPY[currentLang].copyBtn;
    }, 1600);
  } catch {
    const range = document.createRange();
    range.selectNodeContents(dlHash);
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }
});

renderDownload();
