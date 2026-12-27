/* WinLock 2.5D Scroll-Driven Multi-Plane Parallax Engine */

const RELEASES = {
  x64: {
    file: "WinLock-Setup-1.0.3-x64.exe",
    url: "https://github.com/nexu3s/winlock/releases/download/v1.0.3/WinLock-Setup-1.0.3-x64.exe",
    hash: "5d4b4f84470a1096f8191981a0fc78eeaf00574ed25c94b0724601a3c05dbf51",
    metaEn: "9.0 MB standalone installer · LocalSystem service + Fluent 2 UI",
    metaFa: "فایل نصبی مستقل ۹ مگابایتی · ویندوز ۱۰ و ۱۱ (Intel / AMD)"
  },
  arm64: {
    file: "WinLock-Setup-1.0.3-arm64.exe",
    url: "https://github.com/nexu3s/winlock/releases/download/v1.0.3/WinLock-Setup-1.0.3-arm64.exe",
    hash: "ee0f590e51681687b0394230311c397d7a89607b6a9076902224f2788989624f",
    metaEn: "8.7 MB standalone installer · Windows 11 on ARM (Snapdragon)",
    metaFa: "فایل نصبی مستقل ۸.۷ مگابایتی · ویندوز ۱۱ نسخه ARM (Snapdragon)"
  }
};

const GALLERY_SHOTS = {
  home: "screenshots/home-dark.png",
  overlay: "screenshots/lock-overlay-dark.png",
  security: "screenshots/security-dark.png",
  fa: "screenshots/home-light-fa.png"
};

const COPY = {
  en: {
    hdrDownload: "Download",
    hdrGithub: "GitHub",
    coverTagline:
      "Native Windows 11 app security built in Rust. Sub-15ms locking, Windows Hello, Stream Guard, and Repair Mode.",
    s2Title: "Locked before the window paints.",
    s2Body1:
      "Click any protected app and WinLock intercepts it in under 15 milliseconds via Kernel ETW and NtSuspendProcess before its splash screen appears.",
    s2Body2:
      "Unlock with one tap in Windows Hello, or fall back to scrambled PIN, stealth Pattern, Master Password, and TOTP 2FA. Every executable is fingerprinted by PE SHA-256 so renaming an .exe never bypasses protection.",
    s3Title: "Share your screen, keep your privacy.",
    s3Body1:
      "Stream Guard watches for OBS Studio, Zoom, Microsoft Teams, Discord, and Slack. The moment a call or broadcast starts, private chats and browsers hide and lock automatically while Windows corner notifications go silent.",
    s3Body2:
      "Press Ctrl+Shift+H anytime for instant Panic Veil. Lock prompts enforce WDA_EXCLUDEFROMCAPTURE so authentication never leaks into recordings, with zero DLL injection.",
    s4Title: "Hand over your PC without worry.",
    s4Body1:
      "Enable Repair or Guest Mode with one click before leaving your laptop with a technician or friend. Open personal apps close immediately, only your allowlist can launch, and 28 admin tools stay blocked even if renamed.",
    s4Body2:
      "WinLock checks BitLocker encryption before handoff, persists safely across reboots, and presents a complete \"While you were away\" log of every blocked attempt when you return.",
    s5Title: "Built in Rust. Strictly offline. Open source.",
    s5Body:
      "Argon2id, AES-256-GCM, Windows DPAPI, and SHA-256 tamper-evident audit logs in a pure Windows 11 interface with native English and Persian RTL support.",
    tabDash: "Dashboard",
    tabOverlay: "Lock Overlay",
    tabSecurity: "Security",
    tabFa: "Persian RTL",
    finaleCta: "Download WinLock for Windows",
    finaleGithub: "Explore Source on GitHub",
    footArch: "Architecture",
    footSec: "Security Policy",
    footReleases: "Releases",
    dlTitle: "Download and verify WinLock",
    dlSub: "Windows 10 (2004+) & Windows 11 standalone Inno Setup installers built by GitHub Actions.",
    dlAction: "Download .exe",
    copyBtn: "Copy",
    copiedBtn: "Copied",
    vtLink: "Inspect on VirusTotal",
    relNotes: "Release notes",
    ssSummary: "Why does Windows SmartScreen show a prompt on first run?",
    ssBody:
      "WinLock is an independent open-source release without a paid EV signing certificate yet. Windows SmartScreen warns on newly published unsigned installers until community reputation grows or open-source signing is active. Every release binary is compiled directly from this public repository by GitHub Actions, so you can verify the SHA-256 hash above or build from source with Cargo."
  },
  fa: {
    hdrDownload: "دانلود",
    hdrGithub: "گیت‌هاب",
    coverTagline:
      "قفل‌گذار متن‌باز و بومی ویندوز ۱۱ ساخته‌شده با Rust؛ قفل زیر ۱۵ میلی‌ثانیه، Windows Hello، سپر استریم و حالت تعمیرگاه.",
    s2Title: "قفل آنی، پیش از باز شدن پنجره.",
    s2Body1:
      "به محض کلیک روی برنامه قفل‌شده، سرویس Rust با Kernel ETW و NtSuspendProcess در کمتر از ۱۵ میلی‌ثانیه پروسس را پیش از نمایش صفحه بارگذاری متوقف می‌کند.",
    s2Body2:
      "با یک لمس Windows Hello باز کنید یا از پین تصادفی، الگوی مخفی، رمز اصلی و تایید دومرحله‌ای TOTP استفاده کنید. اثرانگشت PE SHA-256 اجازه دور زدن با تغییر نام فایل .exe را نمی‌دهد.",
    s3Title: "صفحه را به اشتراک بگذارید، با خیال راحت.",
    s3Body1:
      "سپر استریم به محض اجرای OBS Studio، Zoom، Teams، Discord یا Slack برنامه‌های شخصی و پیام‌رسان‌ها را مخفی و قفل می‌کند و اعلان‌های گوشه ویندوز را بی‌صدا نگه می‌دارد.",
    s3Body2:
      "با کلید اضطراری Ctrl+Shift+H در هر لحظه همه چیز را مخفی کنید. پنجره قفل با WDA_EXCLUDEFROMCAPTURE هرگز در ضبط یا استریم دیده نمی‌شود و بدون تزریق DLL کار می‌کند.",
    s4Title: "لپ‌تاپ را بدون نگرانی امانت بدهید.",
    s4Body1:
      "پیش از تحویل سیستم به تعمیرکار یا دوست، حالت تعمیرگاه یا مهمان را با یک کلیک فعال کنید. برنامه‌های شخصی باز بسته می‌شوند، فقط لیست سفید اجازه اجرا دارد و ۲۸ ابزار مدیریتی ویندوز حتی در صورت تغییر نام مسدود می‌مانند.",
    s4Body2:
      "WinLock پیش از تحویل وضعیت رمزنگاری BitLocker را بررسی می‌کند، پس از ریستارت همچنان فعال می‌ماند و در بازگشت گزارش کامل تلاش‌های مسدودشده را نمایش می‌دهد.",
    s5Title: "ساخته‌شده با Rust. کاملاً آفلاین. متن‌باز.",
    s5Body:
      "رمزنگاری Argon2id، AES-256-GCM و Windows DPAPI همراه با گزارش ممیزی زنجیره‌ای SHA-256 در رابط کاربری خالص ویندوز ۱۱ با پشتیبانی کامل فارسی راست‌به‌چپ.",
    tabDash: "داشبورد",
    tabOverlay: "پنجره قفل",
    tabSecurity: "امنیت",
    tabFa: "محیط فارسی",
    finaleCta: "دانلود WinLock برای ویندوز",
    finaleGithub: "مشاهده سورس در گیت‌هاب",
    footArch: "معماری",
    footSec: "سیاست امنیتی",
    footReleases: "نسخه‌ها",
    dlTitle: "دانلود و بررسی اصالت WinLock",
    dlSub: "فایل‌های نصبی مستقل ویندوز ۱۰ (2004 به بعد) و ویندوز ۱۱ بیلدشده توسط GitHub Actions.",
    dlAction: "دانلود فایل نصبی",
    copyBtn: "کپی",
    copiedBtn: "کپی شد",
    vtLink: "بررسی در VirusTotal",
    relNotes: "تغییرات نسخه",
    ssSummary: "چرا در اولین اجرا اخطار آبی Windows SmartScreen نمایش داده می‌شود؟",
    ssBody:
      "WinLock یک پروژه متن‌باز مستقل است و هنوز گواهی پولی EV ندارد. ویندوز برای فایل‌های نصبی جدید تا زمان افزایش اعتبار عمومی یا فعال شدن امضای اوپن‌سورس هشدار می‌دهد. همه فایل‌های انتشار مستقیماً توسط GitHub Actions از همین مخزن عمومی بیلد شده‌اند و می‌توانید هش SHA-256 بالا را تطبیق دهید یا خودتان با Cargo بیلد بگیرید."
  }
};

const params = new URLSearchParams(window.location.search);
const isScreenshotMode = params.get("screenshot") === "1";
const forcedP = params.has("p") ? Number(params.get("p")) : null;
const forcedReducedMotion = params.get("reducedMotion") === "1";
const mediaReduced = window.matchMedia("(prefers-reduced-motion: reduce)");
const isCoarsePointer = window.matchMedia("(pointer: coarse)").matches;

let reducedMotion = forcedReducedMotion || mediaReduced.matches;
let currentLang = params.get("lang") === "fa" ? "fa" : "en";
let currentArch = "x64";
let currentShot = "home";

let targetP = forcedP !== null && Number.isFinite(forcedP) ? clamp01(forcedP) : 0;
let smoothP = targetP;
let pointerX = 0;
let pointerY = 0;
let smoothPtrX = 0;
let smoothPtrY = 0;

// DOM refs
const loader = document.getElementById("stage-loader");
const cornerHeader = document.getElementById("cornerHeader");
const progressFill = document.getElementById("progressFill");
const backToTopBtn = document.getElementById("backToTopBtn");
const headerDownloadBtn = document.getElementById("headerDownloadBtn");
const finaleDownloadBtn = document.getElementById("finaleDownloadBtn");
const downloadDialog = document.getElementById("downloadDialog");
const closeDialogBtn = document.getElementById("closeDialogBtn");
const dlFileName = document.getElementById("dlFileName");
const dlFileMeta = document.getElementById("dlFileMeta");
const dlDirectLink = document.getElementById("dlDirectLink");
const dlHashCode = document.getElementById("dlHashCode");
const vtScanLink = document.getElementById("vtScanLink");
const copyHashBtn = document.getElementById("copyHashBtn");
const finaleImage = document.getElementById("finaleImage");

const scenes = {
  s1: document.getElementById("scene1"),
  s2: document.getElementById("scene2"),
  s3: document.getElementById("scene3"),
  s4: document.getElementById("scene4"),
  s5: document.getElementById("scene5")
};

const el = {
  s1Scene: document.getElementById("s1Scene"),
  s1Title: document.getElementById("s1TitleLayer"),
  s1Mid: document.getElementById("s1Mid"),
  s1NearL: document.getElementById("s1NearLeft"),
  s1NearR: document.getElementById("s1NearRight"),

  s2Scene: document.getElementById("s2Scene"),
  s2Content: document.getElementById("s2Content"),
  s2Card3d: document.getElementById("s2Card3d"),

  s3Scene: document.getElementById("s3Scene"),
  s3Content: document.getElementById("s3Content"),
  s3Card3d: document.getElementById("s3Card3d"),
  s3Near: document.getElementById("s3Near"),

  s4Scene: document.getElementById("s4Scene"),
  s4Content: document.getElementById("s4Content"),
  s4Card3d: document.getElementById("s4Card3d"),

  s5Scene: document.getElementById("s5Scene"),
  s5Content: document.getElementById("s5Content"),
  s5Card3d: document.getElementById("s5Card3d"),
  s5NearL: document.getElementById("s5NearLeft"),
  s5NearR: document.getElementById("s5NearRight")
};

function clamp01(v) {
  return Math.max(0, Math.min(1, v));
}

function norm(p, start, end) {
  if (end <= start) return p >= end ? 1 : 0;
  return clamp01((p - start) / (end - start));
}

function easeOutCubic(t) {
  return 1 - Math.pow(1 - clamp01(t), 3);
}

function easeInOutQuad(t) {
  const x = clamp01(t);
  return x < 0.5 ? 2 * x * x : 1 - Math.pow(-2 * x + 2, 2) / 2;
}

function setSceneActive(sceneEl, active) {
  if (sceneEl.classList.contains("is-active") !== active) {
    sceneEl.classList.toggle("is-active", active);
  }
}

/* Pure reversible function of scroll progress p in [0..1] */
function renderStage(p, px, py) {
  const mp = reducedMotion || isCoarsePointer ? 0 : 1;
  const rx = px * mp;
  const ry = py * mp;

  progressFill.style.height = `${(p * 100).toFixed(2)}%`;

  // Top chrome hidden strictly at p = 0, revealed cleanly once scroll starts
  const showHeader = p > 0.035;
  cornerHeader.classList.toggle("is-visible", showHeader);
  if (showHeader) {
    cornerHeader.removeAttribute("inert");
  } else {
    cornerHeader.setAttribute("inert", "");
  }

  // --- SCENE 1: Opening Cover [0.00 .. 0.24] ---
  const s1Active = p < 0.245;
  setSceneActive(scenes.s1, s1Active);
  if (s1Active) {
    const t1 = norm(p, 0.0, 0.22);
    const scaleScene = 1.04 + t1 * 0.12;
    el.s1Scene.style.transform = `translate3d(${(rx * -12).toFixed(1)}px, ${(ry * -8 - t1 * 18).toFixed(1)}px, 0) scale(${scaleScene.toFixed(4)})`;

    // Z-Sandwiched Title drifts up & fades out behind the rising monolith
    const titleFade = 1 - norm(p, 0.06, 0.16);
    const titleY = -t1 * 88;
    el.s1Title.style.opacity = titleFade.toFixed(3);
    el.s1Title.style.transform = `translate3d(${(rx * 10).toFixed(1)}px, ${(titleY + ry * 6).toFixed(1)}px, 0) scale(${(1 + t1 * 0.06).toFixed(4)})`;

    // Midground 3D obsidian monolith pushes toward camera & drops cleanly below viewport
    const midScale = 1.02 + t1 * 0.34;
    const midY = t1 * 28; // % downward outward tuck
    el.s1Mid.style.transform = `translate3d(${(rx * 22).toFixed(1)}px, ${(midY * 6 + ry * 12).toFixed(1)}px, 0) scale(${midScale.toFixed(4)})`;

    // Near-lens anodized pillars part smoothly outward 100% offscreen (one-way)
    const part = easeInOutQuad(norm(p, 0.02, 0.22));
    const pillarOut = part * 28; // % outward past edge
    el.s1NearL.style.transform = `translate3d(calc(${-pillarOut.toFixed(2)}% + ${(rx * 34).toFixed(1)}px), ${(ry * 16).toFixed(1)}px, 0) scale(${(1.04 + part * 0.14).toFixed(4)})`;
    el.s1NearR.style.transform = `translate3d(calc(${pillarOut.toFixed(2)}% + ${(rx * 34).toFixed(1)}px), ${(ry * 16).toFixed(1)}px, 0) scale(${(1.04 + part * 0.14).toFixed(4)})`;
  }

  // --- SCENE 2: Instant Sub-15ms Lock [0.16 .. 0.44] ---
  const s2Active = p >= 0.155 && p < 0.455;
  setSceneActive(scenes.s2, s2Active);
  if (s2Active) {
    const enter2 = easeOutCubic(norm(p, 0.16, 0.23));
    const travel2 = norm(p, 0.20, 0.42);
    const exit2 = norm(p, 0.38, 0.45);

    // Clean one-way curtain reveal from bottom-up into studio vitrine
    const clipTop = (1 - enter2) * 100;
    scenes.s2.style.clipPath = enter2 < 0.999 ? `inset(${clipTop.toFixed(2)}% 0 0 0)` : "none";

    el.s2Scene.style.transform = `translate3d(${(-10 + travel2 * 20 + rx * -12).toFixed(1)}px, ${(ry * -8).toFixed(1)}px, 0) scale(${(1.08 + travel2 * 0.07).toFixed(4)})`;

    const c2Op = Math.min(norm(p, 0.19, 0.24), 1 - exit2);
    el.s2Content.style.opacity = c2Op.toFixed(3);
    el.s2Content.style.transform = `translate3d(0, ${((1 - enter2) * 32 - exit2 * 26).toFixed(1)}px, 0)`;

    const tiltY = -7 + travel2 * 6 + rx * 6;
    const tiltX = 2.5 - travel2 * 2.5 - ry * 4;
    el.s2Card3d.firstElementChild.style.transform = reducedMotion
      ? "none"
      : `rotateY(${tiltY.toFixed(2)}deg) rotateX(${tiltX.toFixed(2)}deg) translateZ(18px)`;
  }

  // --- SCENE 3: Stream Guard [0.38 .. 0.66] ---
  const s3Active = p >= 0.375 && p < 0.675;
  setSceneActive(scenes.s3, s3Active);
  if (s3Active) {
    const enter3 = easeOutCubic(norm(p, 0.38, 0.45));
    const travel3 = norm(p, 0.42, 0.64);
    const exit3 = norm(p, 0.60, 0.67);

    // One-way lateral wipe right-to-left
    const clipLeft = (1 - enter3) * 100;
    scenes.s3.style.clipPath = enter3 < 0.999 ? `inset(0 0 0 ${clipLeft.toFixed(2)}%)` : "none";

    el.s3Scene.style.transform = `translate3d(${(12 - travel3 * 24 + rx * -12).toFixed(1)}px, ${(ry * -8).toFixed(1)}px, 0) scale(${(1.08 + travel3 * 0.06).toFixed(4)})`;

    // Near-lens broadcast microphone drifts faster along bottom-left with subtle optical blur on exit
    const micOutX = -travel3 * 18;
    const micOutY = travel3 * 12;
    el.s3Near.style.transform = `translate3d(calc(${micOutX.toFixed(2)}% + ${(rx * 28).toFixed(1)}px), calc(${micOutY.toFixed(2)}% + ${(ry * 16).toFixed(1)}px), 0) scale(${(1.04 + travel3 * 0.14).toFixed(4)})`;
    const blurPx = exit3 > 0.05 && !reducedMotion ? (exit3 * 5).toFixed(1) : 0;
    el.s3Near.style.filter = blurPx > 0.2 ? `blur(${blurPx}px)` : "none";

    const c3Op = Math.min(norm(p, 0.41, 0.46), 1 - exit3);
    el.s3Content.style.opacity = c3Op.toFixed(3);
    el.s3Content.style.transform = `translate3d(0, ${((1 - enter3) * 28 - exit3 * 24).toFixed(1)}px, 0)`;

    const tiltY3 = 7 - travel3 * 6 + rx * 6;
    const tiltX3 = 2 - travel3 * 2 - ry * 4;
    el.s3Card3d.firstElementChild.style.transform = reducedMotion
      ? "none"
      : `rotateY(${tiltY3.toFixed(2)}deg) rotateX(${tiltX3.toFixed(2)}deg) translateZ(18px)`;
  }

  // --- SCENE 4: 1-Click Repair Mode [0.60 .. 0.84] ---
  const s4Active = p >= 0.595 && p < 0.855;
  setSceneActive(scenes.s4, s4Active);
  if (s4Active) {
    const enter4 = easeOutCubic(norm(p, 0.60, 0.67));
    const travel4 = norm(p, 0.64, 0.82);
    const exit4 = norm(p, 0.78, 0.85);

    const clipTop4 = (1 - enter4) * 100;
    scenes.s4.style.clipPath = enter4 < 0.999 ? `inset(${clipTop4.toFixed(2)}% 0 0 0)` : "none";

    el.s4Scene.style.transform = `translate3d(${(-10 + travel4 * 22 + rx * -12).toFixed(1)}px, ${(ry * -8).toFixed(1)}px, 0) scale(${(1.08 + travel4 * 0.06).toFixed(4)})`;

    const c4Op = Math.min(norm(p, 0.63, 0.68), 1 - exit4);
    el.s4Content.style.opacity = c4Op.toFixed(3);
    el.s4Content.style.transform = `translate3d(0, ${((1 - enter4) * 28 - exit4 * 24).toFixed(1)}px, 0)`;

    const tiltY4 = -7 + travel4 * 6 + rx * 6;
    const tiltX4 = 2 - travel4 * 2 - ry * 4;
    el.s4Card3d.firstElementChild.style.transform = reducedMotion
      ? "none"
      : `rotateY(${tiltY4.toFixed(2)}deg) rotateX(${tiltX4.toFixed(2)}deg) translateZ(18px)`;
  }

  // --- SCENE 5: Finale & Interactive Vault [0.78 .. 1.00] ---
  const s5Active = p >= 0.775;
  setSceneActive(scenes.s5, s5Active);
  if (s5Active) {
    const enter5 = easeOutCubic(norm(p, 0.78, 0.86));
    const settle5 = norm(p, 0.85, 1.0);

    const clipRight5 = (1 - enter5) * 100;
    scenes.s5.style.clipPath = enter5 < 0.999 ? `inset(0 ${clipRight5.toFixed(2)}% 0 0)` : "none";

    el.s5Scene.style.transform = `translate3d(${(rx * -10).toFixed(1)}px, ${(ry * -6).toFixed(1)}px, 0) scale(${(1.12 - settle5 * 0.06).toFixed(4)})`;

    // Architectural side pillars part outward cleanly as finale settles
    const open5 = easeOutCubic(norm(p, 0.80, 0.94));
    const out5 = 12 + open5 * 14;
    el.s5NearL.style.transform = `translate3d(calc(${-out5.toFixed(2)}% + ${(rx * 24).toFixed(1)}px), 0, 0) scale(1.05)`;
    el.s5NearR.style.transform = `translate3d(calc(${out5.toFixed(2)}% + ${(rx * 24).toFixed(1)}px), 0, 0) scale(1.05)`;

    const c5Op = norm(p, 0.81, 0.88);
    el.s5Content.style.opacity = c5Op.toFixed(3);
    el.s5Content.style.transform = `translate3d(0, ${((1 - c5Op) * 26).toFixed(1)}px, 0)`;

    el.s5Card3d.style.transform = reducedMotion
      ? "none"
      : `perspective(1400px) rotateY(${(rx * 3.5).toFixed(2)}deg) rotateX(${(-ry * 2.5).toFixed(2)}deg)`;
  }
}

function updateScrollTarget() {
  if (forcedP !== null && Number.isFinite(forcedP)) {
    targetP = clamp01(forcedP);
    return;
  }
  const maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
  targetP = clamp01(window.scrollY / maxScroll);
}

function tick() {
  if (isScreenshotMode || reducedMotion) {
    smoothP = targetP;
    smoothPtrX = 0;
    smoothPtrY = 0;
  } else {
    smoothP += (targetP - smoothP) * 0.14;
    smoothPtrX += (pointerX - smoothPtrX) * 0.09;
    smoothPtrY += (pointerY - smoothPtrY) * 0.09;
  }
  renderStage(smoothP, smoothPtrX, smoothPtrY);
  if (!isScreenshotMode) {
    window.requestAnimationFrame(tick);
  }
}

/* Interactive Controls: Language, Gallery, Download Dialog */
function renderDownloadDialog() {
  const rel = RELEASES[currentArch];
  dlFileName.textContent = rel.file;
  dlFileMeta.textContent = currentLang === "fa" ? rel.metaFa : rel.metaEn;
  dlDirectLink.href = rel.url;
  dlHashCode.textContent = rel.hash;
  vtScanLink.href = `https://www.virustotal.com/gui/file/${rel.hash}`;
}

const GALLERY_ALTS = {
  home: "WinLock Dashboard in Windows 11 Dark Mode",
  overlay: "WinLock Sub-15ms App Lock Overlay with Windows Hello",
  security: "WinLock Multi-Factor Authentication and Security Settings",
  fa: "WinLock Native Persian RTL Light Mode Interface"
};

function setGalleryShot(shotKey) {
  currentShot = shotKey;
  document.querySelectorAll(".gallery-tab").forEach((btn) => {
    const active = btn.dataset.shot === shotKey;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  finaleImage.classList.add("is-swapping");
  window.setTimeout(() => {
    finaleImage.src = GALLERY_SHOTS[shotKey] || GALLERY_SHOTS.home;
    finaleImage.alt = GALLERY_ALTS[shotKey] || GALLERY_ALTS.home;
    finaleImage.classList.remove("is-swapping");
  }, isScreenshotMode ? 0 : 100);
}

function applyLanguage(lang) {
  currentLang = lang;
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";

  document.querySelectorAll(".lang-btn").forEach((btn) => {
    const active = btn.dataset.lang === lang;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-pressed", String(active));
  });

  const dict = COPY[lang];
  document.querySelectorAll("[data-i18n]").forEach((node) => {
    const key = node.dataset.i18n;
    if (dict[key]) {
      node.textContent = dict[key];
    }
  });

  renderDownloadDialog();
  if (lang === "fa" && currentShot !== "fa") {
    setGalleryShot("fa");
  } else if (lang === "en" && currentShot === "fa") {
    setGalleryShot("home");
  }
}

/* Events */
window.addEventListener("scroll", updateScrollTarget, { passive: true });
window.addEventListener("resize", () => {
  updateScrollTarget();
  renderStage(smoothP, smoothPtrX, smoothPtrY);
});

window.addEventListener("pointermove", (e) => {
  if (reducedMotion || isCoarsePointer || isScreenshotMode) return;
  pointerX = (e.clientX / window.innerWidth - 0.5) * 2;
  pointerY = (e.clientY / window.innerHeight - 0.5) * 2;
}, { passive: true });

mediaReduced.addEventListener("change", (e) => {
  reducedMotion = forcedReducedMotion || e.matches;
});

backToTopBtn.addEventListener("click", (e) => {
  e.preventDefault();
  window.scrollTo({ top: 0, behavior: reducedMotion ? "auto" : "smooth" });
});

function openDownloadModal() {
  if (typeof downloadDialog.showModal === "function") {
    downloadDialog.showModal();
  }
}

headerDownloadBtn.addEventListener("click", openDownloadModal);
finaleDownloadBtn.addEventListener("click", openDownloadModal);
closeDialogBtn.addEventListener("click", () => downloadDialog.close());
downloadDialog.addEventListener("click", (e) => {
  if (e.target === downloadDialog) downloadDialog.close();
});

document.querySelectorAll(".lang-btn").forEach((btn) => {
  btn.addEventListener("click", () => applyLanguage(btn.dataset.lang));
});

document.querySelectorAll(".gallery-tab").forEach((btn) => {
  btn.addEventListener("click", () => setGalleryShot(btn.dataset.shot));
});

document.querySelectorAll(".arch-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    currentArch = btn.dataset.arch;
    document.querySelectorAll(".arch-btn").forEach((item) => {
      const active = item.dataset.arch === currentArch;
      item.classList.toggle("is-active", active);
      item.setAttribute("aria-selected", String(active));
    });
    renderDownloadDialog();
  });
});

copyHashBtn.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(RELEASES[currentArch].hash);
    copyHashBtn.textContent = COPY[currentLang].copiedBtn;
    window.setTimeout(() => {
      copyHashBtn.textContent = COPY[currentLang].copyBtn;
    }, 1500);
  } catch {
    const range = document.createRange();
    range.selectNodeContents(dlHashCode);
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }
});

/* Boot sequence: gate on Beat-0 image readiness + fonts, warm-decode offscreen layers */
function waitForImage(img) {
  if (img.complete && img.naturalWidth > 0) return Promise.resolve();
  return new Promise((resolve) => {
    const done = () => resolve();
    img.addEventListener("load", done, { once: true });
    img.addEventListener("error", done, { once: true });
    window.setTimeout(done, 3500);
  });
}

async function boot() {
  applyLanguage(currentLang);
  updateScrollTarget();
  smoothP = targetP;
  renderStage(smoothP, 0, 0);

  if (isScreenshotMode) {
    loader.style.display = "none";
  }

  const criticalImgs = [el.s1Scene, el.s1Mid, el.s1NearL, el.s1NearR];
  await Promise.all([
    ...criticalImgs.map(waitForImage),
    document.fonts ? document.fonts.ready : Promise.resolve()
  ]);

  loader.classList.add("is-ready");

  if (isScreenshotMode) {
    // Wait for visible images in target beat before marking screenshot-ready
    const allImgs = Array.from(document.querySelectorAll(".scene.is-active img"));
    await Promise.all(allImgs.map(waitForImage));
    renderStage(targetP, 0, 0);
    window.requestAnimationFrame(() => {
      window.requestAnimationFrame(() => {
        document.body.id = "screenshot-ready";
      });
    });
  } else {
    // Warm-decode offscreen 2.5D layers asynchronously so wipes never flash
    window.setTimeout(() => {
      document.querySelectorAll(".layer").forEach((img) => {
        if (typeof img.decode === "function") {
          img.decode().catch(() => {});
        }
      });
    }, 300);
    window.requestAnimationFrame(tick);
  }
}

boot();
