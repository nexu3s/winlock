export interface ReleaseAssetInfo {
  arch: "x64" | "arm64";
  labelEn: string;
  labelFa: string;
  fileName: string;
  url: string;
  sizeMb: string;
  sha256: string;
}

export interface ReleaseMeta {
  version: string;
  tag: string;
  publishedAt: string;
  releaseUrl: string;
  checksumsUrl: string;
  assets: Record<"x64" | "arm64", ReleaseAssetInfo>;
}

export const FALLBACK_RELEASE: ReleaseMeta = {
  version: "1.0.4",
  tag: "v1.0.4",
  publishedAt: "2026-12-27",
  releaseUrl: "https://github.com/nexu3s/winlock/releases/latest",
  checksumsUrl: "https://github.com/nexu3s/winlock/releases/latest/download/SHA256SUMS.txt",
  assets: {
    x64: {
      arch: "x64",
      labelEn: "Windows x64 (Intel / AMD)",
      labelFa: "ویندوز ۶۴ بیتی (Intel / AMD)",
      fileName: "WinLock-Setup-1.0.4-x64.exe",
      url: "https://github.com/nexu3s/winlock/releases/latest/download/WinLock-Setup-1.0.4-x64.exe",
      sizeMb: "9.1 MB",
      sha256: "5d4b4f84470a1096f8191981a0fc78eeaf00574ed25c94b0724601a3c05dbf51",
    },
    arm64: {
      arch: "arm64",
      labelEn: "Windows ARM64 (Snapdragon)",
      labelFa: "ویندوز ARM64 (Snapdragon)",
      fileName: "WinLock-Setup-1.0.4-arm64.exe",
      url: "https://github.com/nexu3s/winlock/releases/latest/download/WinLock-Setup-1.0.4-arm64.exe",
      sizeMb: "8.8 MB",
      sha256: "ee0f590e51681687b0394230311c397d7a89607b6a9076902224f2788989624f",
    },
  },
};

export interface ChangelogEntry {
  version: string;
  date: string;
  titleEn: string;
  titleFa: string;
  highlightsEn: string[];
  highlightsFa: string[];
}

export const CHANGELOG: ChangelogEntry[] = [
  {
    version: "v1.0.4",
    date: "2026-12-27",
    titleEn: "Automatic SHA-256 Verified Updates & Flagship Documentation Hub",
    titleFa: "سیستم آپدیت خودکار با تأیید SHA-256 و وب‌سایت جامع + راهنماها",
    highlightsEn: [
      "Added automatic privacy-respecting GitHub Releases update checker (checks at most once per 12h when opening WinLock, opt-out toggle in Settings).",
      "Added native Windows 11 Fluent 2 Update Available popup with release highlights, live download progress, and mandatory SHA-256 verification before launching the installer.",
      "Strict WinHTTP HTTPS host allowlist (`api.github.com`, `github.com`, `objects/release-assets.githubusercontent.com`) with manual redirect validation.",
      "Launched the official bilingual WinLock website & searchable Guides Hub with 2x Retina screenshots and interactive in-browser lock demo.",
    ],
    highlightsFa: [
      "افزوده شدن بررسی خودکار نسخه‌های جدید از GitHub Releases (حداکثر هر ۱۲ ساعت هنگام باز کردن WinLock، همراه با سوییچ خاموش/روشن در تنظیمات).",
      "پاپ‌آپ بومی Windows 11 Fluent 2 هنگام انتشار نسخه جدید شامل خلاصه تغییرات، نوار پیشرفت دانلود زنده و تأیید اجباری هش SHA-256 پیش از اجرا.",
      "اعمال Allowlist سخت‌گیرانه HTTPS در WinHTTP با بررسی امنیتی تمام ریدایرکت‌ها و بدون ارسال هیچ‌گونه تله‌متری.",
      "راه‌اندازی وب‌سایت رسمی دوزبانه به همراه مرکز کامل راهنماها، دموی تعاملی قفل و اسکرین‌شات‌های 2x Retina.",
    ],
  },
  {
    version: "v1.0.3",
    date: "2026-12-27",
    titleEn: "Adversarial Security & Stability Hardening + Automated Isolated QA Suite",
    titleFa: "مقاوم‌سازی جامع امنیتی و پایداری + مجموعه تست خودکار ایزوله",
    highlightsEn: [
      "Eliminated double-suspend deadlocks via atomic `suspended_pids` tracking and zero data-loss parking for already-running apps.",
      "Closed `is_under_windows_root` path-spoofing edge case and persisted Repair Mode safely across Windows reboots.",
      "Fixed Session-0 Stream Guard Toast suppression under `LocalSystem` with unconditional restore on shutdown or pause.",
      "Added permanent 20-check live isolated QA suite (`scripts/qa-suite.ps1`) alongside 70 Rust workspace tests.",
    ],
    highlightsFa: [
      "حذف کامل بن‌بست Double-Suspend با رهگیری اتمیک `suspended_pids` و پارک امن برنامه‌های باز بدون از دست رفتن اطلاعات.",
      "بستن مسیر دور زدن `is_under_windows_root` و ماندگاری حالت تعمیرگاه پس از ریستارت ویندوز.",
      "رفع بی‌صدا کردن اعلان‌های Toast در Session 0 تحت `LocalSystem` با بازگردانی تضمینی تنظیمات.",
      "افزوده شدن سوئیت تست زنده ایزوله ۲۰ موردی (`scripts/qa-suite.ps1`) در کنار ۷۰ تست Rust.",
    ],
  },
  {
    version: "v1.0.2",
    date: "2026-12-26",
    titleEn: "Repair Mode Open-App Closure & Audit Noise Elimination",
    titleFa: "بستن خودکار برنامه‌های باز در حالت تعمیرگاه و حذف لاگ‌های اضافی سیستمی",
    highlightsEn: [
      "Enabling Repair Mode now immediately closes already-open disallowed desktop apps and tray windows across sessions.",
      "Filtered genuine Windows Session-0 background plumbing processes and added 5-second per-exe audit deduplication.",
    ],
    highlightsFa: [
      "فعال‌سازی حالت تعمیرگاه بلافاصله برنامه‌های غیرمجاز از قبل باز و پنجره‌های System Tray را می‌بندد.",
      "فیلتر کردن پروسس‌های پس‌زمینه سیستمی ویندوز و جلوگیری از تکرار لاگ‌ها با Deduplication پنج‌ثانیه‌ای.",
    ],
  },
  {
    version: "v1.0.1",
    date: "2026-12-26",
    titleEn: "31ms Already-Running App Locking & Window-Core Seal Embedded Icon",
    titleFa: "قفل ۳۱ میلی‌ثانیه‌ای برنامه‌های در حال اجرا و آیکون جدید Window-Core Seal",
    highlightsEn: [
      "Replaced full-disk SHA-256 scanning with size-matched fast PE checks (locking already-running apps dropped from 32s to 31ms).",
      "Embedded the Window-Core Seal icon across `.exe`, installer, and Windows shortcuts with automatic Shell icon-cache refresh.",
    ],
    highlightsFa: [
      "جایگزینی اسکن کامل با بررسی هوشمند PE (کاهش زمان قفل برنامه‌های در حال اجرا از ۳۲ ثانیه به ۳۱ میلی‌ثانیه).",
      "جاسازی کامل آیکون جدید Window-Core Seal در فایل اجرایی، نصاب و شورتکات‌های ویندوز.",
    ],
  },
  {
    version: "v1.0.0",
    date: "2026-12-26",
    titleEn: "Initial Open-Source Public Launch (x64 & ARM64)",
    titleFa: "انتشار عمومی نسخه اول متن‌باز (x64 و ARM64)",
    highlightsEn: [
      "Rust LocalSystem Windows Service with Kernel ETW + 12ms fast-path interception and PE SHA-256 anti-rename identity.",
      "Windows 11 Fluent 2 / Wallpaper Mica UI with Windows Hello, PIN Scramble, Stealth Pattern, TOTP 2FA, Stream Guard, Repair Mode, and Persian RTL.",
    ],
    highlightsFa: [
      "سرویس LocalSystem با زبان Rust، کرنل ETW + شتاب‌دهنده ۱۲ میلی‌ثانیه‌ای و اثرانگشت ضدتغییرنام PE SHA-256.",
      "رابط بومی ویندوز ۱۱ به همراه Windows Hello، پین تصادفی، الگوی مخفی، TOTP 2FA، سپر استریم، حالت تعمیرگاه و فارسی RTL.",
    ],
  },
];

export async function fetchLatestReleaseMeta(): Promise<ReleaseMeta> {
  try {
    const res = await fetch(
      "https://api.github.com/repos/nexu3s/winlock/releases/latest",
      { headers: { Accept: "application/vnd.github+json" } }
    );
    if (!res.ok) return FALLBACK_RELEASE;
    const data = await res.json();
    const tag: string = data.tag_name || FALLBACK_RELEASE.tag;
    const version = tag.replace(/^v/i, "");
    const assetsList: Array<{
      name?: string;
      browser_download_url?: string;
      size?: number;
      digest?: string;
    }> = Array.isArray(data.assets) ? data.assets : [];

    const pick = (arch: "x64" | "arm64"): ReleaseAssetInfo => {
      const fb = FALLBACK_RELEASE.assets[arch];
      const match = assetsList.find((a) =>
        (a.name || "").toLowerCase().endsWith(`-${arch}.exe`)
      );
      if (!match || !match.browser_download_url || !match.name) return fb;
      const digest = (match.digest || "").replace(/^sha256:/i, "");
      const sizeMb = match.size
        ? `${(match.size / (1024 * 1024)).toFixed(1)} MB`
        : fb.sizeMb;
      return {
        ...fb,
        fileName: match.name,
        url: match.browser_download_url,
        sizeMb,
        sha256: digest.length === 64 ? digest : fb.sha256,
      };
    };

    const sumsAsset = assetsList.find(
      (a) => (a.name || "").toLowerCase() === "sha256sums.txt"
    );

    return {
      version,
      tag,
      publishedAt: (data.published_at || FALLBACK_RELEASE.publishedAt).slice(0, 10),
      releaseUrl: data.html_url || FALLBACK_RELEASE.releaseUrl,
      checksumsUrl: sumsAsset?.browser_download_url || FALLBACK_RELEASE.checksumsUrl,
      assets: {
        x64: pick("x64"),
        arm64: pick("arm64"),
      },
    };
  } catch {
    return FALLBACK_RELEASE;
  }
}
