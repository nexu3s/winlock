import React from "react";
import {
  AppWindow,
  BookOpen,
  FileText,
  Home,
  Keyboard,
  Lock,
  MonitorOff,
  Palette,
  Play,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import {
  FluentInfoBar,
  FluentSection,
  SettingsCard,
  SettingsExpander,
} from "../components/fluent";
import type { NavPage } from "../components/Sidebar";
import { usePreferences } from "../i18n";

interface GuideProps {
  onNavigate: (page: NavPage) => void;
  onStartTour?: () => void;
}

interface GuideTopic {
  id: string;
  icon: React.ReactNode;
  titleFa: string;
  titleEn: string;
  summaryFa: string;
  summaryEn: string;
  targetPage: NavPage;
  stepsFa: string[];
  stepsEn: string[];
  tipFa: string;
  tipEn: string;
}

const GUIDE_TOPICS: GuideTopic[] = [
  {
    id: "home",
    icon: <Home className="w-5 h-5" />,
    titleFa: "خانه، وضعیت محافظت و پروفایل‌ها",
    titleEn: "Home, protection status & profiles",
    summaryFa: "کنترل سریع قفل فوری، توقف موقت و پروفایل‌های کاری/شخصی.",
    summaryEn: "Quick lock all apps, pause protection, and switch context profiles.",
    targetPage: "dashboard",
    stepsFa: [
      "«قفل فوری همه» (Quick Lock All) تمام نشست‌های بازشده را فوراً می‌بندد و اپ‌های قفل‌شده در حال اجرا را معلق و قفل می‌کند.",
      "«پروفایل‌ها» (Profiles) به شما اجازه می‌دهند مثلاً در حالت کار فقط پیام‌رسان‌های شخصی را قفل کنید و در حالت عادی همه گروه‌ها را فعال بگذارید.",
      "«توقف موقت محافظت» برای زمانی است که نیاز به نصب/آپدیت دارید و حتماً نیازمند تأیید هویت مدیر است.",
    ],
    stepsEn: [
      "Quick Lock All immediately invalidates all active unlock sessions and suspends/locks running protected apps.",
      "Profiles let you switch active app groups on the fly (e.g., Work vs. Personal).",
      "Pause Protection temporarily suspends interception for maintenance and always requires master authentication.",
    ],
    tipFa:
      "برای قفل آنی خود برنامه WinLock کافی است پنجره را ببندید (به System Tray می‌رود) یا از پایین منوی کناری روی «قفل کردن WinLock» کلیک کنید.",
    tipEn:
      "WinLock automatically re-locks itself whenever closed to the System Tray or via the 'Lock WinLock' button in the sidebar.",
  },
  {
    id: "apps",
    icon: <AppWindow className="w-5 h-5" />,
    titleFa: "قفل کردن برنامه‌ها، گروه‌ها و ضدتغییرنام PE/SHA-256",
    titleEn: "Locking apps, groups & PE SHA-256 anti-rename",
    summaryFa: "چگونه برنامه‌های Win32، فروشگاه مایکروسافت (UWP) یا فرآیندهای جاری را قفل کنیم.",
    summaryEn: "Lock Win32, Microsoft Store (UWP), or running apps with cryptographic anti-rename.",
    targetPage: "apps",
    stepsFa: [
      "از تب‌های «نصب‌شده Win32»، «فروشگاه مایکروسافت» یا «فرآیندهای در حال اجرا» برنامه دلخواه را با یک کلیک قفل کنید، یا فایل .exe/.lnk را داخل کادر بالا بکشید و رها کنید.",
      "هنگام قفل هر برنامه Win32، اثرانگشت رمزنگاری‌شده SHA-256 و نام اصلی هدر PE ذخیره می‌شود (نشان سبز PE/SHA-256)؛ بنابراین تغییر نام فایل اجرایی یا کپی در پوشه دیگر قفل را دور نمی‌زند.",
      "از دکمه «سیاست» (Policy) کنار هر برنامه می‌توانید روش‌های مجاز، الزام کد 2FA، مدت اعتبار نشست و قفل هنگام کوچک‌شدن را اختصاصی تنظیم کنید.",
    ],
    stepsEn: [
      "Lock apps from Installed Win32, Microsoft Store, Running Processes, or by dragging & dropping any .exe/.lnk shortcut.",
      "WinLock computes and stores each Win32 app's SHA-256 hash and PE OriginalFilename (green PE/SHA-256 badge) so renaming or copying the executable cannot bypass the lock.",
      "Click Policy on any locked app to customize allowed unlock methods, 2FA requirement, session TTL, and auto-relock rules.",
    ],
    tipFa:
      "در حالت اجرایی `--dev` پایش فرآیندها هر ۲۰ میلی‌ثانیه انجام می‌شود؛ برای حداکثر سرعت در سطح کرنل ETW می‌توانید سرویس ویندوز (`winlock-service.exe --install`) را با دسترسی Administrator نصب کنید.",
    tipEn:
      "In --dev mode, process interception runs a 20ms fast native snapshot watcher. For zero-latency kernel ETW interception, install the Windows Service with administrator privileges (`winlock-service.exe --install`).",
  },
  {
    id: "security",
    icon: <ShieldCheck className="w-5 h-5" />,
    titleFa: "احراز هویت، Windows Hello، پین، الگو و 2FA",
    titleEn: "Authentication, Windows Hello, PIN, Pattern & 2FA",
    summaryFa: "تنظیم روش‌های بازگشایی چندلایه، کد دو مرحله‌ای Authenticator و کلیدهای بازیابی.",
    summaryEn: "Configure multi-factor unlock methods, Authenticator TOTP 2FA, and recovery keys.",
    targetPage: "security",
    stepsFa: [
      "Windows Hello به صورت پیش‌فرض و خودکار در صفحه قفل برنامه‌ها و خود WinLock فراخوانی می‌شود؛ برای استفاده از رمز، پین یا الگو روی «گزینه‌های بیشتر» کلیک کنید.",
      "با فعال کردن «احراز هویت دو مرحله‌ای (TOTP)» و اسکن QR در Google/Microsoft Authenticator، پس از تأیید مرحله اول (مثل Windows Hello یا پین)، کد ۶ رقمی به‌صورت خودکار برای بازگشایی برنامه‌ها و خود WinLock درخواست می‌شود.",
      "گزینه «به‌هم‌ریختن ترتیب ارقام پین» (PIN Scramble) و «حالت مخفی الگو» (Pattern Stealth) از لو رفتن رمز در حضور دیگران جلوگیری می‌کنند.",
      "۸ کلید بازیابی یک‌بارمصرف را همیشه در جای امن نگه دارید تا در صورت فراموشی رمز، دسترسی به گاوصندوق را بازیابی کنید.",
    ],
    stepsEn: [
      "Windows Hello triggers automatically as the default method on both app lock prompts and WinLock's own Lock Gate; click 'More choices' to switch to PIN, Pattern, Password, or Recovery Key.",
      "Enabling TOTP 2FA automatically requires your 6-digit Authenticator code as Step 2 after Windows Hello/PIN/Pattern/Password for both locked apps and WinLock itself.",
      "Enable PIN Scramble and Pattern Stealth to protect against shoulder-surfing.",
      "Store your 8 single-use offline Recovery Keys safely to reset a forgotten master password without losing your vault.",
    ],
    tipFa:
      "پس از ۳ تلاش ناموفق پیاپی، قفل ضدتلاش (Brute-Force Lockout) با زمان‌بندی تصاعدی ۳۰ ثانیه ← ۵ دقیقه ← ۱۵ دقیقه فعال می‌شود.",
    tipEn:
      "After 3 consecutive wrong attempts, exponential Brute-Force Lockout activates (30s → 5m → 15m) and persists across restarts.",
  },
  {
    id: "stream_guard",
    icon: <MonitorOff className="w-5 h-5" />,
    titleFa: "سپر استریم و اشتراک‌گذاری صفحه (Stream Guard & Panic Veil)",
    titleEn: "Stream Guard & Panic Veil",
    summaryFa: "مخفی‌سازی خودکار برنامه‌های خصوصی هنگام جلسات و استریم بدون DLL Injection.",
    summaryEn: "Auto-shield private apps during meetings/streams with zero DLL injection.",
    targetPage: "stream_guard",
    stepsFa: [
      "با روشن کردن «فعال‌سازی خودکار»، به محض باز شدن OBS، Zoom، Microsoft Teams، Discord یا Slack، برنامه‌های حساس شما فوراً مخفی و قفل می‌شوند.",
      "می‌توانید در بخش «برنامه‌های حساس» دقیقاً مشخص کنید کدام برنامه‌ها هنگام استریم مخفی شوند (اگر هیچ برنامه‌ای تگ نشود، همه برنامه‌های قفل‌شده پوشش داده می‌شوند).",
      "گزینه «بی‌صدا کردن اعلان‌های Toast» از نمایش پیش‌نمایش پیام‌ها در گوشه صفحه جلوگیری کرده و بعد از جلسه تنظیم ویندوز را برمی‌گرداند.",
      "در هر لحظه با فشردن کلید میانبر سراسری Ctrl+Shift+H (Panic Veil) همه پنجره‌های حساس در یک لحظه مخفی و قفل می‌شوند.",
    ],
    stepsEn: [
      "Turn on Auto-arm so OBS, Zoom, Teams, Discord, or Slack automatically trigger hiding & locking of tagged private apps.",
      "Tag specific private apps under Stream-sensitive applications (if none are tagged, all locked apps are shielded).",
      "Enable toast suppression to mute corner notification popups while sharing — your Windows setting is cleanly restored afterward.",
      "Press the global shortcut Ctrl+Shift+H (Panic Veil) anytime to hide & lock sensitive apps instantaneously.",
    ],
    tipFa:
      "پنجره قفل WinLock به‌صورت ذاتی از WDA_EXCLUDEFROMCAPTURE استفاده می‌کند؛ یعنی در اشتراک‌گذاری صفحه و ضبط OBS کاملاً نامرئی است.",
    tipEn:
      "WinLock's lock overlay enforces WDA_EXCLUDEFROMCAPTURE so authentication prompts never appear on screen shares or recordings.",
  },
  {
    id: "repair_mode",
    icon: <Wrench className="w-5 h-5" />,
    titleFa: "حالت تعمیرگاه و امانت دادن لپ‌تاپ (Repair & Guest Mode)",
    titleEn: "Repair & guest mode",
    summaryFa: "قفل کامل تمام اپ‌های شخصی با لیست سفید سخت‌گیرانه و گزارش «در غیاب شما چه گذشت؟».",
    summaryEn: "Strict allowlist lockdown with BitLocker check and post-session blocked-attempt report.",
    targetPage: "repair_mode",
    stepsFa: [
      "پیش از تحویل لپ‌تاپ به تعمیرکار یا امانت دادن به دیگران، یکی از پروفایل‌های «حالت تعمیرگاه»، «حالت مهمان» یا «لیست سفید سفارشی» را انتخاب و با یک کلیک فعال کنید.",
      "تمام برنامه‌های خارج از لیست سفید (و حتی کپی تغییرنام‌یافته ابزارهایی مثل cmd.exe یا chrome.exe با نام notepad.exe!) مسدود و در گزارش ثبت می‌شوند.",
      "هنگام بازگشت، با وارد کردن احراز هویت اصلی از حالت تعمیرگاه خارج شوید تا لیست کامل تلاش‌های غیرمجاز همراه با ساعت دقیق به شما نمایش داده شود.",
    ],
    stepsEn: [
      "Before handing off your PC, choose Repair Diagnostic, Guest / Lend PC, or Custom Allowlist and enable with one click.",
      "Every non-allowlisted app — plus renamed system tools like cmd.exe copied as notepad.exe — is blocked and logged.",
      "When you return, exit Repair Mode with fresh master authentication to review the full 'While you were away' report.",
    ],
    tipFa:
      "برای تحویل سخت‌افزاری به تعمیرگاه، همیشه به هشدار BitLocker بالای این صفحه توجه کنید تا هارد شما در برابر دسترسی آفلاین نیز رمزنگاری باشد.",
    tipEn:
      "Always check the BitLocker pre-flight banner before leaving your laptop for hardware repair so offline SSD data stays encrypted.",
  },
  {
    id: "audit",
    icon: <FileText className="w-5 h-5" />,
    titleFa: "گزارش رویدادها و زنجیره ضددستکاری (Audit Chain)",
    titleEn: "Tamper-evident audit logs (SHA-256 chain)",
    summaryFa: "بررسی تمام ورودها، تلاش‌های ناموفق و صحت رمزنگاری تاریخچه.",
    summaryEn: "Inspect unlock history, failed attempts, and verify cryptographic integrity.",
    targetPage: "audit",
    stepsFa: [
      "تمام رویدادها (قفل شدن برنامه، بازگشایی، تلاش ناموفق، قفل ضدتلاش، بکاپ و تغییر سیاست) با هش زنجیره‌ای SHA-256 ذخیره می‌شوند.",
      "با کلیک روی «بررسی زنجیره درهم‌سازی» (Verify hash chain)، یکپارچگی کل رکوردها بررسی می‌شود تا مطمئن شوید هیچ رکوردی حذف یا دستکاری نشده است.",
      "با دکمه «خروجی CSV» می‌توانید تاریخچه رویدادها را به‌صورت استاندارد (با پشتیبانی کامل از فارسی در Excel) ذخیره کنید.",
    ],
    stepsEn: [
      "Every security event is chained with SHA-256 hashes sealed inside your encrypted SQLite vault.",
      "Click 'Verify hash chain' anytime to confirm no audit entry has been altered or truncated.",
      "Use 'Export CSV' to save a spreadsheet-safe report of up to 5,000 audit entries.",
    ],
    tipFa:
      "تلاش‌های ناموفق برای باز کردن خود WinLock نیز در گزارش‌ها با هدف admin_auth ثبت می‌شوند.",
    tipEn:
      "Failed attempts to unlock WinLock itself are also logged under the target 'admin_auth'.",
  },
  {
    id: "settings",
    icon: <Palette className="w-5 h-5" />,
    titleFa: "شخصی‌سازی ویندوز ۱۱، سیاست‌های عمومی و بکاپ WLBK1",
    titleEn: "Personalization, global policies & WLBK1 backups",
    summaryFa: "تنظیم تم، Mica Alt، فارسی/انگلیسی، قفل مجدد و پشتیبان‌گیری رمزنگاری‌شده.",
    summaryEn: "Configure Windows theme sync, Mica Alt, language, auto-relock, and encrypted backups.",
    targetPage: "settings",
    stepsFa: [
      "گزینه «پیروی از ویندوز» به‌صورت زنده با تم روشن/تاریک سیستم (و Auto Dark Mode)، والپیپر Mica پایدار و رنگ Accent ویندوز ۱۱ هماهنگ می‌شود.",
      "در بخش «یکپارچگی با ویندوز» می‌توانید اجرای خودکار در System Tray هنگام روشن شدن سیستم و رفتار دکمه بستن (×) را تنظیم کنید.",
      "در بخش «پیش‌فرض‌های قفل خودکار» می‌توانید الزام کد 2FA، قفل هنگام بستن/کوچک‌شدن/قفل ویندوز و مهلت بی‌کاری را تنظیم و با دکمه «ذخیره تنظیمات» ثبت کنید.",
      "از بخش «پشتیبان رمزنگاری‌شده (WLBK1)» با یک گذرواژه حداقل ۸ کاراکتری از کل تنظیمات و برنامه‌های قفل‌شده نسخه پشتیبان رمزنگاری‌شده تهیه یا بازیابی کنید.",
    ],
    stepsEn: [
      "'Follow Windows' syncs live with Windows Light/Dark mode (including Auto Dark Mode), persistent wallpaper Mica, and your Windows Accent color.",
      "Under Windows Integration, toggle automatic System Tray startup on logon and choose whether the Close (×) button minimizes to tray or prompts to quit.",
      "Configure global 2FA enforcement, auto-relock triggers (close, minimize, workstation lock, idle timeout), and click Save Settings.",
      "Export or restore an encrypted WLBK1 vault backup using an 8+ character passphrase.",
    ],
    tipFa:
      "بکاپ WLBK1 با Argon2id و AES-256-GCM رمزنگاری می‌شود و بدون گذرواژه پشتیبان غیرقابل خواندن است.",
    tipEn:
      "WLBK1 backups are encrypted with Argon2id + AES-256-GCM and cannot be decrypted without your backup passphrase.",
  },
];

export const Guide: React.FC<GuideProps> = ({ onNavigate, onStartTour }) => {
  const { language } = usePreferences();
  const isFa = language === "fa";

  return (
    <div className="flex flex-col gap-5">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0 flex-1">
          <h1 className="fluent-page-title">
            {isFa ? "راهنمای کامل WinLock" : "WinLock Guide"}
          </h1>
          <p className="text-[13px] mt-1" style={{ color: "var(--text-muted)" }}>
            {isFa
              ? "آموزش دقیق عملکرد تمام بخش‌ها، میانبرها و نکات امنیتی — همگام با تمام قابلیت‌های جدید نرم‌افزار."
              : "Complete walkthrough of every WinLock feature, shortcut, and security best practice — updated with every new capability."}
          </p>
        </div>
        {onStartTour && (
          <button
            type="button"
            onClick={onStartTour}
            className="wl-btn-primary wl-transition px-4 py-1.5 shrink-0 cursor-pointer"
          >
            <Play className="w-4 h-4" />
            <span>
              {isFa ? "اجرای تور راهنمای تعاملی" : "Replay interactive tour"}
            </span>
          </button>
        )}
      </div>

      <FluentInfoBar
        severity="info"
        title={isFa ? "نکته شروع سریع:" : "Quick start:"}
        message={
          isFa
            ? "برای پیدا کردن سریع هر تنظیم یا قابلیت، کافی است نام آن را در کادر جستجوی بالای پنجره تایپ کنید و رویش کلیک کنید."
            : "Use the 'Find a setting or app' search bar in the titlebar to jump straight to any feature or setting."
        }
      />

      <FluentSection title={isFa ? "راهنمای بخش به بخش" : "Feature-by-feature guide"}>
        {GUIDE_TOPICS.map((topic, index) => (
          <SettingsExpander
            key={topic.id}
            defaultExpanded={index === 0}
            icon={topic.icon}
            title={isFa ? topic.titleFa : topic.titleEn}
            description={isFa ? topic.summaryFa : topic.summaryEn}
            action={
              <button
                type="button"
                onClick={() => onNavigate(topic.targetPage)}
                className="wl-btn-secondary wl-transition min-w-[96px] h-[30px] px-3 text-[12px] cursor-pointer"
              >
                {isFa ? "رفتن به بخش" : "Open"}
              </button>
            }
          >
            <div className="p-4 flex flex-col gap-3">
              <ul className="flex flex-col gap-2 text-[13px] leading-relaxed list-disc ps-5">
                {(isFa ? topic.stepsFa : topic.stepsEn).map((step, idx) => (
                  <li key={idx} style={{ color: "var(--text-primary)" }}>
                    {step}
                  </li>
                ))}
              </ul>
              <FluentInfoBar
                severity="success"
                title={isFa ? "نکته حرفه‌ای:" : "Pro tip:"}
                message={isFa ? topic.tipFa : topic.tipEn}
              />
            </div>
          </SettingsExpander>
        ))}
      </FluentSection>

      <FluentSection title={isFa ? "میانبرها و نکات کلیدی" : "Shortcuts & key concepts"}>
        <SettingsCard
          icon={<Keyboard className="w-5 h-5" />}
          title={isFa ? "میانبر اضطراری Panic Veil" : "Panic Veil global shortcut"}
          description={
            isFa
              ? "در هر پنجره‌ای از ویندوز، تمام برنامه‌های حساس را بلافاصله مخفی و قفل می‌کند."
              : "Instantly hides and locks all stream-sensitive apps from anywhere in Windows."
          }
          action={
            <kbd
              className="px-2.5 py-1 rounded-[4px] text-[12px] font-mono border"
              style={{
                backgroundColor: "var(--bg-control)",
                borderColor: "var(--border-strong)",
                color: "var(--text-primary)",
              }}
            >
              Ctrl+Shift+H
            </kbd>
          }
        />
        <SettingsCard
          icon={<Lock className="w-5 h-5" />}
          title={isFa ? "قفل خودکار خود WinLock" : "Self-locking WinLock app gate"}
          description={
            isFa
              ? "هر زمان پنجره WinLock را ببندید (انتقال به System Tray) یا روی «قفل کردن WinLock» بزنید، نشست مدیر پاک شده و ورود مجدد نیازمند احراز هویت است."
              : "Closing WinLock to the System Tray or clicking 'Lock WinLock' clears the admin session and requires fresh authentication on reopen."
          }
        />
        <SettingsCard
          icon={<BookOpen className="w-5 h-5" />}
          title={isFa ? "به‌روزرسانی همگام با فیچرهای جدید" : "Always up to date"}
          description={
            isFa
              ? "هر قابلیت جدیدی که به WinLock اضافه شود، همراه با چک‌لیست امنیتی در همین راهنما مستند می‌شود."
              : "Every new WinLock capability ships with both security verification and an updated section in this Guide."
          }
        />
      </FluentSection>
    </div>
  );
};
