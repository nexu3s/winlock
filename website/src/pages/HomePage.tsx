import React, { useState } from "react";
import {
  ArrowRight,
  BookOpen,
  Check,
  ChevronDown,
  Cpu,
  Download,
  Fingerprint,
  Github,
  Globe,
  Lock,
  MonitorOff,
  RefreshCw,
  ShieldCheck,
  Wrench,
  X,
} from "lucide-react";
import type { RoutePath } from "../components/CommandSearch";
import { InteractiveLockDemo } from "../components/InteractiveLockDemo";
import { ZoomableScreenshot } from "../components/LightboxModal";
import { GUIDES } from "../data/guides";
import type { ReleaseMeta } from "../data/releases";

interface HomePageProps {
  isFa: boolean;
  release: ReleaseMeta;
  onNavigate: (path: RoutePath) => void;
  onZoomImage: (src: string, caption?: string) => void;
}

type HeroShotId = "home" | "overlay" | "apps" | "stream" | "repair" | "fa";

export const HomePage: React.FC<HomePageProps> = ({
  isFa,
  release,
  onNavigate,
  onZoomImage,
}) => {
  const [heroShot, setHeroShot] = useState<HeroShotId>(isFa ? "fa" : "home");
  const [openFaq, setOpenFaq] = useState<number | null>(0);

  const heroShots: Array<{
    id: HeroShotId;
    labelEn: string;
    labelFa: string;
    src: string;
    captionEn: string;
    captionFa: string;
  }> = [
    {
      id: "home",
      labelEn: "Dashboard",
      labelFa: "داشبورد",
      src: "screenshots/home-dark.png",
      captionEn:
        "WinLock Home Dashboard running Kernel ETW protection in native Windows 11 Dark Mode.",
      captionFa:
        "داشبورد اصلی WinLock با موتور محافظتی Kernel ETW در ظاهر خالص ویندوز ۱۱.",
    },
    {
      id: "overlay",
      labelEn: "App Lock Overlay",
      labelFa: "پنجره قفل برنامه",
      src: "screenshots/lock-overlay-dark.png",
      captionEn:
        "Appears in under 15ms whenever a locked app is opened — Windows Hello default + WDA_EXCLUDEFROMCAPTURE.",
      captionFa:
        "در کمتر از ۱۵ میلی‌ثانیه هنگام باز کردن برنامه قفل‌شده ظاهر می‌شود — پیش‌فرض Windows Hello و نامرئی در ضبط صفحه.",
    },
    {
      id: "apps",
      labelEn: "Apps & SHA-256",
      labelFa: "برنامه‌ها و SHA-256",
      src: "screenshots/apps-dark.png",
      captionEn:
        "Manage Win32, Microsoft Store (UWP), and running tray apps with PE SHA-256 anti-rename identity.",
      captionFa:
        "مدیریت برنامه‌های Win32، فروشگاه مایکروسافت و Tray همراه با نشان ضدتغییرنام PE/SHA-256.",
    },
    {
      id: "stream",
      labelEn: "Stream Guard",
      labelFa: "سپر استریم",
      src: "screenshots/stream-guard-dark.png",
      captionEn:
        "Automatically hides private chats and mutes Windows notifications when OBS, Zoom, Discord, or Teams runs.",
      captionFa:
        "مخفی‌سازی خودکار پیام‌رسان‌ها و بی‌صدا کردن اعلان‌های ویندوز هنگام اجرای OBS، Zoom یا Discord.",
    },
    {
      id: "repair",
      labelEn: "Repair Mode",
      labelFa: "حالت تعمیرگاه",
      src: "screenshots/repair-mode-dark.png",
      captionEn:
        "1-click strict allowlist lockdown with BitLocker pre-flight check and blocked-attempt report.",
      captionFa:
        "حالت تعمیرگاه تک‌کلیکی همراه با بررسی BitLocker و گزارش تلاش‌های مسدودشده.",
    },
    {
      id: "fa",
      labelEn: "Persian RTL",
      labelFa: "محیط فارسی روشن",
      src: "screenshots/home-light-fa.png",
      captionEn:
        "Full right-to-left Persian localization synced live with Windows 11 Light Mode.",
      captionFa:
        "پشتیبانی کامل فارسی راست‌به‌چپ هماهنگ زنده با حالت روشن ویندوز ۱۱.",
    },
  ];

  const activeHero =
    heroShots.find((s) => s.id === heroShot) ?? heroShots[0];

  const capabilities = [
    {
      icon: <Cpu className="w-5 h-5" />,
      titleEn: "Sub-15ms Kernel ETW Locking",
      titleFa: "قفل زیر ۱۵ میلی‌ثانیه با کرنل ETW",
      descEn:
        "Hardened LocalSystem Rust service pairs Kernel ETW with a 12ms fast path and NtSuspendProcess so splash screens never flash.",
      descFa:
        "سرویس Rust در سطح LocalSystem با ترکیب کرنل ETW و شتاب‌دهنده ۱۲ میلی‌ثانیه‌ای پروسس را قبل از نمایش پنجره متوقف می‌کند.",
    },
    {
      icon: <Lock className="w-5 h-5" />,
      titleEn: "Anti-Rename PE SHA-256 Identity",
      titleFa: "شناسایی ضدتغییرنام PE SHA-256",
      descEn:
        "Fingerprints every Win32 app by cryptographic hash and PE header OriginalFilename — renaming or copying an .exe cannot bypass it.",
      descFa:
        "اثرانگشت رمزنگاری‌شده هر فایل اجرایی ذخیره می‌شود تا تغییر نام یا کپی کردن فایل .exe نتواند قفل را دور بزند.",
    },
    {
      icon: <Fingerprint className="w-5 h-5" />,
      titleEn: "Windows Hello + 5 Auth Factors",
      titleFa: "Windows Hello و ۵ لایه احراز هویت",
      descEn:
        "One-tap fingerprint or face unlock by default, plus Master Password, scrambled PIN, stealth Pattern, TOTP 2FA, and 8 recovery keys.",
      descFa:
        "بازگشایی یک‌لمسی اثرانگشت و چهره به عنوان پیش‌فرض در کنار رمز اصلی، پین تصادفی، الگوی مخفی، Authenticator و کلید بازیابی.",
    },
    {
      icon: <MonitorOff className="w-5 h-5" />,
      titleEn: "Stream Guard & Panic Veil",
      titleFa: "سپر استریم و کلید Ctrl+Shift+H",
      descEn:
        "Auto-shields private apps and mutes corner notifications during OBS, Zoom, Discord, or Teams calls with zero DLL injection.",
      descFa:
        "مخفی‌سازی و قفل خودکار چت‌ها و بی‌صدا کردن اعلان‌ها هنگام استریم و جلسه آنلاین بدون تزریق DLL.",
    },
    {
      icon: <Wrench className="w-5 h-5" />,
      titleEn: "1-Click Repair & Guest Mode",
      titleFa: "حالت تعمیرگاه و امانت لپ‌تاپ",
      descEn:
        "Closes open personal apps, blocks 28 admin tools, survives reboots, checks BitLocker, and logs every blocked attempt.",
      descFa:
        "بستن فوری برنامه‌های شخصی، مسدودسازی ۲۸ ابزار ادمین، ماندگاری پس از ریستارت، چک BitLocker و گزارش کامل غیاب.",
    },
    {
      icon: <RefreshCw className="w-5 h-5" />,
      titleEn: "SHA-256 Verified Auto-Updates",
      titleFa: "آپدیت خودکار با تأیید SHA-256",
      descEn:
        "Optional GitHub Releases update popup downloads architecture-matched installers and verifies SHA-256 before launch — zero telemetry.",
      descFa:
        "بررسی اختیاری نسخه‌های جدید از گیت‌هاب، نمایش پاپ‌آپ بومی، دانلود متناسب با معماری و تأیید اجباری هش پیش از نصب.",
    },
  ];

  const comparisonRows = [
    {
      metricEn: "Interception latency (blocks splash screen)",
      metricFa: "سرعت قفل (جلوگیری از دیده شدن صفحه برنامه)",
      winlockEn: "< 15ms (Kernel ETW + NtSuspendProcess)",
      winlockFa: "زیر ۱۵ میلی‌ثانیه (ETW + NtSuspendProcess)",
      otherEn: "300–1000ms polling (flashes app contents)",
      otherFa: "۳۰۰ تا ۱۰۰۰ میلی‌ثانیه (محتوا لو می‌رود)",
    },
    {
      metricEn: "Open-source & auditable cryptography",
      metricFa: "متن‌باز و قابل ممیزی امنیتی",
      winlockEn: "GPL-3.0 · Argon2id + AES-256-GCM + DPAPI",
      winlockFa: "GPL-3.0 · Argon2id + AES-256-GCM + DPAPI",
      otherEn: "Closed-source binaries / weak obfuscation",
      otherFa: "بسته‌متن و غیرقابل بررسی",
    },
    {
      metricEn: "Anti-rename binary protection",
      metricFa: "مقاومت در برابر تغییر نام فایل .exe",
      winlockEn: "PE SHA-256 + OriginalFilename",
      winlockFa: "هش PE SHA-256 + OriginalFilename",
      otherEn: "Filename matching only (easy bypass)",
      otherFa: "فقط نام فایل (قابل دور زدن ساده)",
    },
    {
      metricEn: "Stream Guard & Repair / Guest Mode",
      metricFa: "سپر استریم و حالت تعمیرگاه تک‌کلیکی",
      winlockEn: "Built-in · Zero DLL injection",
      winlockFa: "داخلی و یکپارچه · بدون DLL Injection",
      otherEn: "Not available",
      otherFa: "ندارند",
    },
    {
      metricEn: "Native Windows 11 UI + Persian RTL",
      metricFa: "ظاهر خالص ویندوز ۱۱ + فارسی کامل RTL",
      winlockEn: "Fluent 2 / Mica · Full EN & FA",
      winlockFa: "Fluent 2 / Mica · دوزبانه کامل",
      otherEn: "Legacy WinForms / English only",
      otherFa: "ظاهر قدیمی و فقط انگلیسی",
    },
    {
      metricEn: "Telemetry, accounts & cost",
      metricFa: "تله‌متری، اجبار حساب کاربری و هزینه",
      winlockEn: "100% Offline · Free Forever",
      winlockFa: "۱۰۰٪ آفلاین · کاملاً رایگان",
      otherEn: "$20–$40 paid / ad-supported",
      otherFa: "پولی ۲۰ تا ۴۰ دلار یا تبلیغاتی",
    },
  ];

  const faqs = [
    {
      qEn: "Why does Windows SmartScreen warn on first run?",
      qFa: "چرا ویندوز SmartScreen در اولین اجرا هشدار می‌دهد؟",
      aEn: "WinLock is an independent open-source release without a paid EV code-signing certificate yet. Every release installer is compiled reproducibly by GitHub Actions directly from the public repo — verify its SHA-256 hash on the Download page, check the VirusTotal link, or build locally from source with Cargo.",
      aFa: "چون WinLock یک پروژه متن‌باز مستقل است و هنوز گواهی پولی EV ندارد، SmartScreen روی فایل‌های جدید هشدار اعتبار نمایش می‌دهد. تمام فایل‌ها مستقیم توسط GitHub Actions از سورس عمومی بیلد شده‌اند و می‌توانید هش SHA-256 و لینک VirusTotal را بررسی یا خودتان بیلد بگیرید.",
    },
    {
      qEn: "Does WinLock lock already-open apps, System Tray apps, and UAC/Admin tools?",
      qFa: "آیا برنامه‌های از قبل باز، System Tray و برنامه‌های Administrator هم قفل می‌شوند؟",
      aEn: "Yes. Because WinLockService runs as LocalSystem across sessions, locking an already-open or System-Tray app immediately parks and hides its windows (in ~31ms) and restores them cleanly after unlock — including Administrator/UAC utilities.",
      aFa: "بله. چون سرویس WinLockService در سطح LocalSystem و میان‌نشستی کار می‌کند، به محض قفل کردن برنامه‌های باز یا System Tray (و حتی ابزارهای Administrator/UAC)، پنجره‌هایشان در حدود ۳۱ میلی‌ثانیه مخفی و متوقف شده و پس از زدن رمز تمیز برمی‌گردند.",
    },
    {
      qEn: "Can I disable automatic update checks for 100% offline use?",
      qFa: "آیا می‌توانم بررسی خودکار آپدیت را برای استفاده کاملاً آفلاین خاموش کنم؟",
      aEn: "Absolutely. WinLock only checks GitHub Releases at most once every 12h when you manually open WinLock, sends zero telemetry, and includes a one-click toggle under Settings → Check for updates automatically.",
      aFa: "بله، حتماً. بررسی آپدیت فقط هنگام باز کردن خود برنامه (حداکثر هر ۱۲ ساعت) و بدون هیچ تله‌متری انجام می‌شود و در Settings می‌توانید با یک کلیک آن را کاملاً غیرفعال کنید.",
    },
    {
      qEn: "What happens if I forget my Master Password?",
      qFa: "اگر رمز اصلی را فراموش کردم چه کار کنم؟",
      aEn: "During initial setup, WinLock generates 8 single-use offline Recovery Keys. On any lock gate or overlay, click 'More choices' → 'Recovery Key' to set a new Master Password safely without losing your locked apps.",
      aFa: "در زمان نصب اولیه ۸ کلید بازیابی یک‌بارمصرف آفلاین دریافت می‌کنید. در هر صفحه قفل کافی است روی «گزینه‌های بیشتر» ← «کلید بازیابی» بزنید و رمز جدید تنظیم کنید.",
    },
  ];

  return (
    <div>
      {/* HERO SECTION — Product-Led (Linear / Raycast / Files App discipline) */}
      <section className="relative overflow-hidden hero-backdrop">
        <div className="pointer-events-none absolute inset-0 subtle-grid" />
        <div className="relative max-w-[1200px] mx-auto px-4 sm:px-6 pt-16 pb-20 sm:pt-22 sm:pb-24">
          <div className="max-w-3xl mx-auto text-center">
            <h1
              className="text-4xl sm:text-6xl font-extrabold tracking-tight leading-[1.06]"
              style={{ color: "var(--text-primary)" }}
            >
              {isFa
                ? "قفل بومی و فوق‌سریع برای تمام برنامه‌های ویندوز ۱۱."
                : "Lock any Windows app before it paints."}
            </h1>
            <p
              className="mt-5 text-base sm:text-lg max-w-2xl mx-auto"
              style={{ color: "var(--text-secondary)" }}
            >
              {isFa
                ? "نرم‌افزار متن‌باز و ۱۰۰٪ آفلاین ساخته‌شده با Rust و طراحی خالص Fluent 2. مجهز به Windows Hello، سپر استریم برای OBS و Zoom، حالت تعمیرگاه تک‌کلیکی و آپدیت خودکار تأییدشده با SHA-256."
                : "Open-source Rust security built for Windows 10 & 11. Sub-15ms process interception, Windows Hello, Stream Guard for screen shares, 1-Click Repair Mode, and SHA-256 verified updates."}
            </p>

            <div className="mt-8 flex items-center justify-center gap-3 flex-wrap">
              <a
                href={release.assets.x64.url}
                className="inline-flex items-center gap-2 px-6 py-3 rounded-xl text-sm sm:text-base font-bold transition-transform hover:-translate-y-0.5"
                style={{
                  backgroundColor: "var(--accent)",
                  color: "var(--accent-ink)",
                }}
              >
                <Download className="w-4 h-4" />
                <span>
                  {isFa
                    ? `دانلود WinLock ${release.tag}`
                    : `Download WinLock ${release.tag}`}
                </span>
              </a>

              <button
                type="button"
                onClick={() => onNavigate("/guides/getting-started")}
                className="inline-flex items-center gap-2 px-5 py-3 rounded-xl text-sm sm:text-base font-semibold border cursor-pointer transition-colors hover:bg-[var(--bg-subtle-hover)]"
                style={{
                  backgroundColor: "var(--bg-surface)",
                  borderColor: "var(--border-strong)",
                  color: "var(--text-primary)",
                }}
              >
                <BookOpen className="w-4 h-4" />
                <span>{isFa ? "راهنمای کامل" : "Read Guides"}</span>
              </button>

              <a
                href="https://github.com/nexu3s/winlock"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 px-5 py-3 rounded-xl text-sm sm:text-base font-semibold border transition-colors hover:bg-[var(--bg-subtle-hover)]"
                style={{
                  backgroundColor: "var(--bg-surface)",
                  borderColor: "var(--border-subtle)",
                  color: "var(--text-secondary)",
                }}
              >
                <Github className="w-4 h-4" />
                <span>GitHub</span>
              </a>
            </div>

            <p
              className="mt-4 text-xs sm:text-sm"
              style={{ color: "var(--text-muted)" }}
            >
              {isFa
                ? "ویندوز ۱۰ و ۱۱ (x64 و ARM64) · رایگان و متن‌باز (GPL-3.0) · ۷۵ تست خودکار · صفر تله‌متری"
                : "Windows 10 & 11 (x64 / ARM64) · Free & Open Source (GPL-3.0) · 75 Automated Tests · Zero Telemetry"}
            </p>
          </div>

          {/* 2x Retina Interactive Tabbed Product Showcase */}
          <div className="mt-12 flex flex-col items-center gap-4">
            <div
              className="inline-flex flex-wrap justify-center gap-1 p-1 rounded-xl border"
              style={{
                backgroundColor: "var(--bg-surface)",
                borderColor: "var(--border-subtle)",
              }}
              role="tablist"
              aria-label="WinLock screenshots"
            >
              {heroShots.map((s) => {
                const active = s.id === heroShot;
                return (
                  <button
                    key={s.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setHeroShot(s.id)}
                    className="px-3.5 py-1.5 rounded-lg text-xs sm:text-sm font-semibold cursor-pointer transition-colors"
                    style={{
                      backgroundColor: active
                        ? "var(--bg-elevated)"
                        : "transparent",
                      color: active
                        ? "var(--text-primary)"
                        : "var(--text-secondary)",
                    }}
                  >
                    {isFa ? s.labelFa : s.labelEn}
                  </button>
                );
              })}
            </div>

            <div className="w-full max-w-[1040px]">
              <ZoomableScreenshot
                src={activeHero.src}
                alt={isFa ? activeHero.captionFa : activeHero.captionEn}
                caption={isFa ? activeHero.captionFa : activeHero.captionEn}
                onZoom={onZoomImage}
              />
              <p
                className="mt-3 text-center text-xs sm:text-sm"
                style={{ color: "var(--text-muted)" }}
              >
                {isFa ? activeHero.captionFa : activeHero.captionEn}{" "}
                <span className="opacity-75">
                  ({isFa ? "برای بزرگ‌نمایی 2x کلیک کنید" : "Click screenshot to zoom 2x Retina"})
                </span>
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* LIVE INTERACTIVE LOCK SIMULATOR */}
      <section
        className="border-t py-20"
        style={{ borderColor: "var(--border-subtle)" }}
      >
        <div className="max-w-[1040px] mx-auto px-4 sm:px-6">
          <div className="max-w-2xl mb-8">
            <h2
              className="text-2xl sm:text-4xl font-extrabold tracking-tight"
              style={{ color: "var(--text-primary)" }}
            >
              {isFa
                ? "عملکرد قفل زنده را همین‌جا تست کنید"
                : "Experience WinLock right in your browser"}
            </h2>
            <p
              className="mt-3 text-sm sm:text-base"
              style={{ color: "var(--text-secondary)" }}
            >
              {isFa
                ? "بدون نیاز به نصب، روی برنامه‌های قفل‌شده زیر کلیک کنید تا صفحه قفل آنی، بازگشایی Windows Hello و کلید اضطراری Ctrl+Shift+H را ببینید."
                : "Click any locked app below to see how WinLock intercepts launches in 12ms, prompts with Windows Hello or PIN, and hides everything on Ctrl+Shift+H."}
            </p>
          </div>
          <InteractiveLockDemo isFa={isFa} />
        </div>
      </section>

      {/* CAPABILITIES BENTO GRID */}
      <section
        className="border-t py-20"
        style={{
          borderColor: "var(--border-subtle)",
          backgroundColor: "var(--bg-subtle)",
        }}
      >
        <div className="max-w-[1200px] mx-auto px-4 sm:px-6">
          <div className="max-w-2xl">
            <h2
              className="text-2xl sm:text-4xl font-extrabold tracking-tight"
              style={{ color: "var(--text-primary)" }}
            >
              {isFa
                ? "مهندسی‌شده در سطح یک ابزار امنیتی واقعی"
                : "Engineered like a real Windows security tool"}
            </h2>
            <p
              className="mt-3 text-sm sm:text-base"
              style={{ color: "var(--text-secondary)" }}
            >
              {isFa
                ? "رابط کاربری عادی کاملاً از سرویس LocalSystem جدا شده است و تمام رمزنگاری‌ها ۱۰۰٪ محلی روی سیستم شما انجام می‌شود."
                : "WinLock isolates its unprivileged Fluent 2 desktop UI from a hardened LocalSystem Rust service over SDDL-protected Named Pipes."}
            </p>
          </div>

          <div className="mt-10 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
            {capabilities.map((cap, i) => (
              <div key={i} className="surface-card surface-card-hover p-6 flex flex-col gap-3">
                <span
                  className="w-10 h-10 rounded-xl flex items-center justify-center"
                  style={{
                    backgroundColor: "var(--accent-tint)",
                    color: "var(--accent)",
                  }}
                >
                  {cap.icon}
                </span>
                <h3
                  className="text-base font-bold"
                  style={{ color: "var(--text-primary)" }}
                >
                  {isFa ? cap.titleFa : cap.titleEn}
                </h3>
                <p
                  className="text-sm leading-relaxed"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {isFa ? cap.descFa : cap.descEn}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* DEEP-DIVE ALTERNATING CHAPTERS WITH 2x RETINA SCREENSHOTS */}
      <section
        className="border-t py-24"
        style={{ borderColor: "var(--border-subtle)" }}
      >
        <div className="max-w-[1200px] mx-auto px-4 sm:px-6 flex flex-col gap-24">
          {/* Deep Dive 1: App Lock Overlay */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
            <div className="lg:col-span-5 flex flex-col gap-4">
              <h2
                className="text-2xl sm:text-3xl font-extrabold tracking-tight"
                style={{ color: "var(--text-primary)" }}
              >
                {isFa
                  ? "پنجره قفل بومی و نامرئی در اشتراک‌گذاری صفحه"
                  : "Instant Lock Overlay, invisible in screen shares"}
              </h2>
              <p className="text-sm sm:text-base" style={{ color: "var(--text-secondary)" }}>
                {isFa
                  ? "به محض کلیک روی هر برنامه قفل‌شده، صفحه قفل بومی ویندوز ۱۱ قبل از لود شدن پنجره ظاهر می‌شود. Windows Hello پیش‌فرض است و با یک کلیک روی گزینه‌های بیشتر، پین تصادفی، الگو و تایید دومرحله‌ای در دسترس است."
                  : "The moment a locked app launches, WinLock suspends the process and raises a crisp Windows 11 authentication overlay with Windows Hello as the one-tap default and WDA_EXCLUDEFROMCAPTURE protection."}
              </p>
              <button
                type="button"
                onClick={() => onNavigate("/guides/locking-apps")}
                className="inline-flex items-center gap-1.5 text-sm font-semibold cursor-pointer self-start hover:underline"
                style={{ color: "var(--accent)" }}
              >
                <span>
                  {isFa
                    ? "مطالعه راهنمای قفل برنامه‌ها و PE SHA-256"
                    : "Read App Locking & Anti-Rename Guide"}
                </span>
                <ArrowRight className="w-4 h-4 rtl:rotate-180" />
              </button>
            </div>
            <div className="lg:col-span-7">
              <ZoomableScreenshot
                src="screenshots/lock-overlay-dark.png"
                alt="WinLock App Lock Overlay prompting Windows Hello when opening Chrome"
                caption={
                  isFa
                    ? "صفحه قفل آنی WinLock هنگام باز کردن Google Chrome با پیش‌فرض Windows Hello"
                    : "WinLock App Lock Overlay intercepting Chrome with Windows Hello default and More choices"
                }
                onZoom={onZoomImage}
              />
            </div>
          </div>

          {/* Deep Dive 2: Stream Guard */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
            <div className="lg:col-span-7 order-2 lg:order-1">
              <ZoomableScreenshot
                src="screenshots/stream-guard-dark.png"
                alt="WinLock Stream Guard controls and Ctrl+Shift+H Panic Veil"
                caption={
                  isFa
                    ? "تنظیمات سپر استریم در حالت فعال با تشخیص OBS و بی‌صدا کردن اعلان‌ها"
                    : "Stream Guard auto-armed on OBS Studio with toast suppression and Ctrl+Shift+H Panic Veil"
                }
                onZoom={onZoomImage}
              />
            </div>
            <div className="lg:col-span-5 order-1 lg:order-2 flex flex-col gap-4">
              <h2
                className="text-2xl sm:text-3xl font-extrabold tracking-tight"
                style={{ color: "var(--text-primary)" }}
              >
                {isFa
                  ? "خیال راحت در استریم و جلسات آنلاین"
                  : "Stay private during every stream and call"}
              </h2>
              <p className="text-sm sm:text-base" style={{ color: "var(--text-secondary)" }}>
                {isFa
                  ? "سپر استریم با دیدن OBS، Zoom، Discord، Teams یا Slack به‌طور خودکار چت‌های خصوصی و مرورگرها را مخفی و قفل می‌کند و اعلان‌های گوشه ویندوز را بی‌صدا نگه می‌دارد — بدون تزریق DLL و بدون تداخل با آنتی‌چیت."
                  : "Stream Guard auto-arms whenever OBS Studio, Zoom, Microsoft Teams, Discord, or Slack opens. Tagged private apps vanish from Alt+Tab and Windows corner toasts mute cleanly until your call ends."}
              </p>
              <button
                type="button"
                onClick={() => onNavigate("/guides/stream-guard")}
                className="inline-flex items-center gap-1.5 text-sm font-semibold cursor-pointer self-start hover:underline"
                style={{ color: "var(--accent)" }}
              >
                <span>
                  {isFa ? "راهنمای کامل سپر استریم" : "Read Stream Guard Guide"}
                </span>
                <ArrowRight className="w-4 h-4 rtl:rotate-180" />
              </button>
            </div>
          </div>

          {/* Deep Dive 3: Repair Mode */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
            <div className="lg:col-span-5 flex flex-col gap-4">
              <h2
                className="text-2xl sm:text-3xl font-extrabold tracking-tight"
                style={{ color: "var(--text-primary)" }}
              >
                {isFa
                  ? "لپ‌تاپ را با آرامش به تعمیرکار یا مهمان بدهید"
                  : "Hand over your laptop without anxiety"}
              </h2>
              <p className="text-sm sm:text-base" style={{ color: "var(--text-secondary)" }}>
                {isFa
                  ? "با یک کلیک برنامه‌های شخصی بسته می‌شوند، ۲۸ ابزار مدیریتی ویندوز حتی در صورت تغییر نام مسدود می‌مانند، وضعیت BitLocker چک می‌شود و هنگام بازگشت گزارش دقیق «در غیاب شما چه گذشت» تحویل می‌گیرید."
                  : "One click closes open personal apps, enforces a strict diagnostic or guest allowlist, blocks 28 admin tools even if renamed, survives reboots, and hands you a timestamped report of every blocked attempt."}
              </p>
              <button
                type="button"
                onClick={() => onNavigate("/guides/repair-mode")}
                className="inline-flex items-center gap-1.5 text-sm font-semibold cursor-pointer self-start hover:underline"
                style={{ color: "var(--accent)" }}
              >
                <span>
                  {isFa
                    ? "راهنمای حالت تعمیرگاه و گزارش غیاب"
                    : "Read Repair & Guest Mode Guide"}
                </span>
                <ArrowRight className="w-4 h-4 rtl:rotate-180" />
              </button>
            </div>
            <div className="lg:col-span-7">
              <ZoomableScreenshot
                src="screenshots/repair-mode-dark.png"
                alt="WinLock 1-Click Repair and Guest Mode presets with BitLocker pre-flight check"
                caption={
                  isFa
                    ? "حالت تعمیرگاه و مهمان با بررسی BitLocker و گزارش تلاش‌های مسدودشده"
                    : "1-Click Repair & Guest Mode with BitLocker status verification and activity log"
                }
                onZoom={onZoomImage}
              />
            </div>
          </div>
        </div>
      </section>

      {/* COMPARISON TABLE */}
      <section
        className="border-t py-20"
        style={{
          borderColor: "var(--border-subtle)",
          backgroundColor: "var(--bg-subtle)",
        }}
      >
        <div className="max-w-[1040px] mx-auto px-4 sm:px-6">
          <div className="max-w-2xl mb-10">
            <h2
              className="text-2xl sm:text-4xl font-extrabold tracking-tight"
              style={{ color: "var(--text-primary)" }}
            >
              {isFa
                ? "تفاوت WinLock با قفل‌گذارهای معمولی ویندوز"
                : "How WinLock compares to typical app lockers"}
            </h2>
          </div>

          <div
            className="rounded-2xl border overflow-x-auto"
            style={{
              backgroundColor: "var(--bg-surface)",
              borderColor: "var(--border-subtle)",
            }}
          >
            <table className="w-full text-start border-collapse text-sm min-w-[640px]">
              <thead>
                <tr
                  className="border-b"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <th
                    className="py-4 px-5 font-semibold text-start"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {isFa ? "معیار" : "Capability"}
                  </th>
                  <th
                    className="py-4 px-5 font-bold text-start"
                    style={{ color: "var(--accent)" }}
                  >
                    WinLock
                  </th>
                  <th
                    className="py-4 px-5 font-semibold text-start"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {isFa ? "قفل‌گذارهای رایج" : "Typical App Lockers"}
                  </th>
                </tr>
              </thead>
              <tbody>
                {comparisonRows.map((row, idx) => (
                  <tr
                    key={idx}
                    className="border-b last:border-b-0"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <td
                      className="py-3.5 px-5 font-medium"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {isFa ? row.metricFa : row.metricEn}
                    </td>
                    <td className="py-3.5 px-5">
                      <span className="inline-flex items-center gap-2 font-medium" style={{ color: "var(--text-primary)" }}>
                        <Check className="w-4 h-4 shrink-0" style={{ color: "var(--success)" }} />
                        <span>{isFa ? row.winlockFa : row.winlockEn}</span>
                      </span>
                    </td>
                    <td className="py-3.5 px-5">
                      <span className="inline-flex items-center gap-2" style={{ color: "var(--text-muted)" }}>
                        <X className="w-4 h-4 shrink-0 opacity-65" />
                        <span>{isFa ? row.otherFa : row.otherEn}</span>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* GUIDES HUB PREVIEW */}
      <section
        className="border-t py-20"
        style={{ borderColor: "var(--border-subtle)" }}
      >
        <div className="max-w-[1200px] mx-auto px-4 sm:px-6">
          <div className="flex items-end justify-between gap-4 flex-wrap mb-10">
            <div className="max-w-2xl">
              <h2
                className="text-2xl sm:text-4xl font-extrabold tracking-tight"
                style={{ color: "var(--text-primary)" }}
              >
                {isFa
                  ? "راهنمای کامل تمام بخش‌های WinLock"
                  : "Complete Guides & Documentation"}
              </h2>
              <p
                className="mt-2.5 text-sm sm:text-base"
                style={{ color: "var(--text-secondary)" }}
              >
                {isFa
                  ? "از نصب و بررسی SHA-256 تا پیکربندی 2FA، سپر استریم، حالت تعمیرگاه و بیلد از سورس."
                  : "Step-by-step documentation covering installation, anti-rename hashing, Windows Hello, Stream Guard, Repair Mode, and auto-updates."}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("/guides")}
              className="inline-flex items-center gap-1.5 text-sm font-semibold cursor-pointer hover:underline"
              style={{ color: "var(--accent)" }}
            >
              <span>{isFa ? "مشاهده همه ۸ راهنما" : "Browse all 8 guides"}</span>
              <ArrowRight className="w-4 h-4 rtl:rotate-180" />
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {GUIDES.slice(0, 4).map((g) => (
              <button
                key={g.slug}
                type="button"
                onClick={() => onNavigate(`/guides/${g.slug}`)}
                className="surface-card surface-card-hover p-5 text-start flex flex-col justify-between gap-4 cursor-pointer"
              >
                <div>
                  <div
                    className="text-xs font-semibold mb-2"
                    style={{ color: "var(--accent)" }}
                  >
                    {isFa ? g.categoryLabelFa : g.categoryLabelEn}
                  </div>
                  <h3
                    className="text-sm font-bold leading-snug"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {isFa ? g.titleFa : g.titleEn}
                  </h3>
                  <p
                    className="mt-2 text-xs leading-relaxed"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {isFa ? g.summaryFa : g.summaryEn}
                  </p>
                </div>
                <span
                  className="inline-flex items-center gap-1 text-xs font-semibold"
                  style={{ color: "var(--text-primary)" }}
                >
                  <span>{isFa ? "مطالعه راهنما" : "Read guide"}</span>
                  <ArrowRight className="w-3.5 h-3.5 rtl:rotate-180" />
                </span>
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* FAQ SECTION */}
      <section
        className="border-t py-20"
        style={{
          borderColor: "var(--border-subtle)",
          backgroundColor: "var(--bg-subtle)",
        }}
      >
        <div className="max-w-[820px] mx-auto px-4 sm:px-6">
          <h2
            className="text-2xl sm:text-3xl font-extrabold tracking-tight mb-8"
            style={{ color: "var(--text-primary)" }}
          >
            {isFa ? "سوالات متداول" : "Frequently asked questions"}
          </h2>

          <div className="flex flex-col gap-3">
            {faqs.map((item, idx) => {
              const open = openFaq === idx;
              return (
                <div key={idx} className="surface-card overflow-hidden">
                  <button
                    type="button"
                    onClick={() => setOpenFaq(open ? null : idx)}
                    className="w-full px-5 py-4 flex items-center justify-between gap-4 text-start cursor-pointer"
                  >
                    <span
                      className="text-sm sm:text-base font-semibold"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {isFa ? item.qFa : item.qEn}
                    </span>
                    <ChevronDown
                      className={`w-4 h-4 shrink-0 transition-transform ${open ? "rotate-180" : ""}`}
                      style={{ color: "var(--text-muted)" }}
                    />
                  </button>
                  {open && (
                    <div
                      className="px-5 pb-4 text-sm leading-relaxed border-t pt-3"
                      style={{
                        borderColor: "var(--border-subtle)",
                        color: "var(--text-secondary)",
                      }}
                    >
                      {isFa ? item.aFa : item.aEn}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* BOTTOM CONVERSION BAND */}
      <section className="max-w-[1040px] mx-auto px-4 sm:px-6 pt-20">
        <div
          className="rounded-3xl p-8 sm:p-12 border text-center flex flex-col items-center gap-4 hero-backdrop"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-strong)",
          }}
        >
          <div className="inline-flex items-center gap-2 text-xs font-semibold" style={{ color: "var(--accent)" }}>
            <ShieldCheck className="w-4 h-4" />
            <Globe className="w-4 h-4" />
            <span>{isFa ? "رایگان، متن‌باز و دوزبانه" : "Free, Open Source & Bilingual"}</span>
          </div>
          <h2
            className="text-2xl sm:text-4xl font-extrabold tracking-tight max-w-xl"
            style={{ color: "var(--text-primary)" }}
          >
            {isFa
              ? "حریم خصوصی برنامه‌های ویندوزتان را همین امروز قفل کنید."
              : "Protect every private app on your Windows PC."}
          </h2>
          <p
            className="text-sm sm:text-base max-w-lg"
            style={{ color: "var(--text-secondary)" }}
          >
            {isFa
              ? "در کمتر از ۱ دقیقه نصب می‌شود، با ویندوز ۱۱ هماهنگ است و بدون هیچ حساب کاربری یا اشتراکی کار می‌کند."
              : "Installs in under a minute with native Windows 11 design, zero accounts, zero telemetry, and verifiable open-source builds."}
          </p>
          <div className="mt-2 flex items-center justify-center gap-3 flex-wrap">
            <button
              type="button"
              onClick={() => onNavigate("/download")}
              className="inline-flex items-center gap-2 px-6 py-3 rounded-xl text-sm font-bold cursor-pointer"
              style={{
                backgroundColor: "var(--accent)",
                color: "var(--accent-ink)",
              }}
            >
              <Download className="w-4 h-4" />
              <span>
                {isFa ? `دانلود و بررسی اصالت (${release.tag})` : `Download & Verify (${release.tag})`}
              </span>
            </button>
          </div>
        </div>
      </section>
    </div>
  );
};
