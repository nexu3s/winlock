import React, { useCallback, useEffect, useLayoutEffect, useState } from "react";
import { createPortal } from "react-dom";
import {
  AppWindow,
  ArrowLeft,
  ArrowRight,
  Home,
  Lock,
  MonitorOff,
  Search,
  ShieldCheck,
  Sparkles,
  Wrench,
  X,
} from "lucide-react";
import { usePreferences } from "../i18n";
import type { NavPage } from "./Sidebar";

export const STORAGE_TOUR_DONE_KEY = "winlock.ui.tour_completed_v1";

interface TourStep {
  id: string;
  selector: string;
  page?: NavPage;
  icon: React.ReactNode;
  titleEn: string;
  titleFa: string;
  bodyEn: string;
  bodyFa: string;
  tipEn: string;
  tipFa: string;
}

const TOUR_STEPS: TourStep[] = [
  {
    id: "home",
    selector: '[data-tour="nav-dashboard"]',
    page: "dashboard",
    icon: <Home className="w-4 h-4" />,
    titleEn: "Home & Instant Controls",
    titleFa: "خانه و کنترل‌های فوری محافظت",
    bodyEn:
      "See live Kernel ETW service health, lock all running protected apps in one click, or switch between Work & Personal profiles.",
    bodyFa:
      "وضعیت زنده سرویس کرنل ویندوز را ببینید، با یک کلیک کل برنامه‌های باز را قفل کنید یا بین پروفایل‌های کاری و شخصی جابه‌جا شوید.",
    tipEn: "Everything runs locally inside your hardened Windows service — zero cloud or telemetry.",
    tipFa: "تمامی عملیات به‌صورت ۱۰۰٪ آفلاین روی سیستم خودتان اجرا می‌شود و هیچ داده‌ای به اینترنت ارسال نمی‌شود.",
  },
  {
    id: "search",
    selector: '[data-tour="global-search"]',
    icon: <Search className="w-4 h-4" />,
    titleEn: "Find Any Setting Instantly",
    titleFa: "جستجوی سریع تنظیمات و ابزارها",
    bodyEn:
      "Type any keyword in English or Persian (like 'PIN', 'Mica', 'Backup', or 'Stream') to jump straight to that setting.",
    bodyFa:
      "کافی است نام هر بخش یا قابلیت را به فارسی یا انگلیسی (مثلاً «بکاپ»، «الگو»، «تم» یا «استریم») تایپ کنید تا مستقیماً به همان صفحه بروید.",
    tipEn: "Use Arrow keys + Enter to navigate search results without touching the mouse.",
    tipFa: "می‌توانید با کلیدهای جهت‌نما و Enter خیلی سریع نتیجه موردنظر را باز کنید.",
  },
  {
    id: "apps",
    selector: '[data-tour="nav-apps"]',
    page: "apps",
    icon: <AppWindow className="w-4 h-4" />,
    titleEn: "Lock Any Win32 or Store App",
    titleFa: "قفل کردن هر برنامه ویندوزی و ضدتغییرنام",
    bodyEn:
      "Lock installed desktop apps, Microsoft Store apps, running processes, or simply drag & drop any .exe / .lnk shortcut.",
    bodyFa:
      "برنامه‌های نصب‌شده، اپ‌های فروشگاه مایکروسافت یا فرآیندهای جاری را با یک کلیک قفل کنید یا فایل .exe/.lnk را مستقیم داخل صفحه بکشید.",
    tipEn: "WinLock fingerprints each app with PE SHA-256 so renaming or copying the .exe cannot bypass your lock.",
    tipFa: "اثرانگشت رمزنگاری‌شده PE/SHA-256 باعث می‌شود تغییر نام یا کپی کردن فایل اجرایی نتواند قفل را دور بزند.",
  },
  {
    id: "stream",
    selector: '[data-tour="nav-stream-guard"]',
    page: "stream_guard",
    icon: <MonitorOff className="w-4 h-4" />,
    titleEn: "Stream Guard & Panic Veil",
    titleFa: "سپر استریم و کلید اضطراری Panic Veil",
    bodyEn:
      "Auto-hide and lock private chats or personal browsers whenever OBS, Zoom, Teams, or Discord launches — zero DLL injection.",
    bodyFa:
      "به محض اجرای OBS، Zoom، Teams یا Discord، برنامه‌های شخصی شما خودکار مخفی و قفل شده و اعلان‌های گوشه صفحه بی‌صدا می‌شوند.",
    tipEn: "Press Ctrl+Shift+H anywhere in Windows to trigger Panic Veil instantly.",
    tipFa: "در هر لحظه با میانبر سراسری Ctrl+Shift+H می‌توانید فوراً کل پنجره‌های حساس را مخفی و قفل کنید.",
  },
  {
    id: "repair",
    selector: '[data-tour="nav-repair-mode"]',
    page: "repair_mode",
    icon: <Wrench className="w-4 h-4" />,
    titleEn: "1-Click Repair & Lend My PC Mode",
    titleFa: "حالت تعمیرگاه و امانت دادن لپ‌تاپ",
    bodyEn:
      "Handing your PC to a repair shop or friend? Switch to strict Allowlist mode so only approved diagnostic or guest apps can open.",
    bodyFa:
      "پیش از سپردن لپ‌تاپ به تعمیرکار یا امانت دادن به دیگران، با یک کلیک کل برنامه‌های شخصی و ابزارهای سیستمی را ببندید.",
    tipEn: "When you exit Repair Mode, WinLock shows a 'While you were away' report of every blocked attempt.",
    tipFa: "پس از بازگشت و خروج با رمز اصلی، گزارش کامل «در غیاب شما چه گذشت؟» نمایش داده می‌شود.",
  },
  {
    id: "security",
    selector: '[data-tour="nav-security"]',
    page: "security",
    icon: <ShieldCheck className="w-4 h-4" />,
    titleEn: "Multi-Layer Auth & Tamper-Evident Logs",
    titleFa: "احراز هویت چندلایه و گزارش‌های ضددستکاری",
    bodyEn:
      "Manage Windows Hello, PIN Scramble, Pattern Stealth, Authenticator 2FA, and Recovery Keys here anytime.",
    bodyFa:
      "در هر زمان می‌توانید Windows Hello، پین با کیپد درهم، الگوی مخفی، Authenticator دو مرحله‌ای و کلیدهای بازیابی را مدیریت کنید.",
    tipEn: "Every unlock and failed attempt is sealed in a SHA-256 hash chain under Audit logs.",
    tipFa: "تمام ورودها و تلاش‌های ناموفق در بخش گزارش‌ها با زنجیره SHA-256 غیرقابل دستکاری ثبت می‌شوند.",
  },
  {
    id: "lock",
    selector: '[data-tour="nav-lock-ui"]',
    page: "dashboard",
    icon: <Lock className="w-4 h-4" />,
    titleEn: "Self-Locking WinLock & Built-In Guide",
    titleFa: "قفل خودکار WinLock و راهنمای همیشگی",
    bodyEn:
      "Click 'Lock WinLock' or close the window to System Tray to immediately re-lock WinLock itself. Visit Guide anytime to replay this tour.",
    bodyFa:
      "با کلیک روی «قفل کردن WinLock» یا بستن پنجره به System Tray، خود برنامه فوراً قفل می‌شود. هر زمان خواستید از صفحه راهنما می‌توانید دوباره این تور را اجرا کنید.",
    tipEn: "You're all set — enjoy native Windows 11 security!",
    tipFa: "همه‌چیز آماده است — از امنیت بومی ویندوز ۱۱ لذت ببرید!",
  },
];

interface SpotlightTourProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (page: NavPage) => void;
}

interface SpotlightRect {
  top: number;
  left: number;
  width: number;
  height: number;
}

export const SpotlightTour: React.FC<SpotlightTourProps> = ({
  open,
  onClose,
  onNavigate,
}) => {
  const { language, dir } = usePreferences();
  const isFa = language === "fa";
  const [stepIdx, setStepIdx] = useState(0);
  const [rect, setRect] = useState<SpotlightRect | null>(null);

  const step = TOUR_STEPS[stepIdx] ?? TOUR_STEPS[0];

  const finishTour = useCallback(() => {
    try {
      localStorage.setItem(STORAGE_TOUR_DONE_KEY, "true");
    } catch {
      // ignore
    }
    setStepIdx(0);
    onClose();
  }, [onClose]);

  const goNext = useCallback(() => {
    if (stepIdx >= TOUR_STEPS.length - 1) {
      finishTour();
    } else {
      setStepIdx((i) => i + 1);
    }
  }, [finishTour, stepIdx]);

  const goPrev = useCallback(() => {
    setStepIdx((i) => Math.max(0, i - 1));
  }, []);

  // Reset to step 0 whenever reopened
  useEffect(() => {
    if (open) {
      setStepIdx(0);
    }
  }, [open]);

  // Navigate workspace to the relevant page so the user sees the real view behind the spotlight
  useEffect(() => {
    if (!open) return;
    if (step.page) {
      onNavigate(step.page);
    }
  }, [open, step, onNavigate]);

  const measureTarget = useCallback(() => {
    if (!open) return;
    const el = document.querySelector(step.selector);
    if (!el) {
      setRect(null);
      return;
    }
    const r = el.getBoundingClientRect();
    const pad = 6;
    setRect({
      top: Math.max(4, r.top - pad),
      left: Math.max(4, r.left - pad),
      width: r.width + pad * 2,
      height: r.height + pad * 2,
    });
  }, [open, step.selector]);

  useLayoutEffect(() => {
    if (!open) return;
    measureTarget();
    const t1 = window.setTimeout(measureTarget, 120);
    window.addEventListener("resize", measureTarget);
    window.addEventListener("scroll", measureTarget, true);
    return () => {
      window.clearTimeout(t1);
      window.removeEventListener("resize", measureTarget);
      window.removeEventListener("scroll", measureTarget, true);
    };
  }, [open, measureTarget]);

  useEffect(() => {
    if (!open) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        finishTour();
      } else if (ev.key === "Enter" || ev.key === "ArrowRight") {
        if (dir === "rtl" && ev.key === "ArrowRight") {
          goPrev();
        } else {
          ev.preventDefault();
          goNext();
        }
      } else if (ev.key === "ArrowLeft") {
        ev.preventDefault();
        if (dir === "rtl") {
          goNext();
        } else {
          goPrev();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, dir, finishTour, goNext, goPrev]);

  if (!open) return null;

  // Calculate smart popover placement so it never overlaps the highlighted element or clips off-screen
  const cardWidth = 372;
  const estCardHeight = 250;
  const vw = typeof window !== "undefined" ? window.innerWidth : 1160;
  const vh = typeof window !== "undefined" ? window.innerHeight : 760;

  let cardTop = Math.round((vh - estCardHeight) / 2);
  let cardLeft = Math.round((vw - cardWidth) / 2);

  if (rect) {
    if (step.id === "search") {
      // Below the centered titlebar search pill
      cardTop = Math.min(vh - estCardHeight - 16, rect.top + rect.height + 14);
      cardLeft = Math.min(
        vw - cardWidth - 16,
        Math.max(16, rect.left + rect.width / 2 - cardWidth / 2)
      );
    } else if (dir === "rtl") {
      // Sidebar is on the right in RTL -> place tooltip to the LEFT of the sidebar
      cardLeft = Math.max(16, rect.left - cardWidth - 18);
      cardTop = Math.min(
        vh - estCardHeight - 20,
        Math.max(58, rect.top - 12)
      );
    } else {
      // Sidebar is on the left in LTR -> place tooltip to the RIGHT of the sidebar
      cardLeft = Math.min(vw - cardWidth - 16, rect.left + rect.width + 18);
      cardTop = Math.min(
        vh - estCardHeight - 20,
        Math.max(58, rect.top - 12)
      );
    }
  }

  return createPortal(
    <div
      dir={dir}
      className="fixed inset-0 z-[9990] select-none"
      role="dialog"
      aria-modal="true"
      aria-label={isFa ? "تور راهنمای تعاملی WinLock" : "WinLock interactive tour"}
    >
      {/* Clean SVG Spotlight Cutout Backdrop (zero giant box-shadow GPU artifacts on transparent WebView2) */}
      <svg
        className="fixed inset-0 w-full h-full pointer-events-none"
        aria-hidden="true"
      >
        <defs>
          <mask id="winlock-spotlight-mask">
            <rect x="0" y="0" width="100%" height="100%" fill="#ffffff" />
            {rect && (
              <rect
                x={rect.left}
                y={rect.top}
                width={rect.width}
                height={rect.height}
                rx="8"
                ry="8"
                fill="#000000"
              />
            )}
          </mask>
        </defs>
        <rect
          x="0"
          y="0"
          width="100%"
          height="100%"
          fill="rgba(0, 0, 0, 0.56)"
          mask="url(#winlock-spotlight-mask)"
        />
      </svg>

      {/* Animated Accent Highlight Ring */}
      {rect && (
        <div
          className="fixed pointer-events-none rounded-[8px]"
          style={{
            top: `${rect.top}px`,
            left: `${rect.left}px`,
            width: `${rect.width}px`,
            height: `${rect.height}px`,
            border: "2px solid var(--accent)",
            transition:
              "top 340ms cubic-bezier(0.16, 1, 0.3, 1), left 340ms cubic-bezier(0.16, 1, 0.3, 1), width 340ms cubic-bezier(0.16, 1, 0.3, 1), height 340ms cubic-bezier(0.16, 1, 0.3, 1)",
          }}
        />
      )}

      {/* Animated Fluent 2 Tooltip Card */}
      <div
        key={step.id}
        className="fluent-dialog-enter fixed rounded-[10px] border p-5 flex flex-col gap-3.5"
        style={{
          top: `${cardTop}px`,
          left: `${cardLeft}px`,
          width: `${cardWidth}px`,
          backgroundColor: "var(--bg-dialog-body)",
          borderColor: "var(--border-strong)",
          boxShadow: "var(--shadow-dialog)",
          transition:
            "top 360ms cubic-bezier(0.16, 1, 0.3, 1), left 360ms cubic-bezier(0.16, 1, 0.3, 1)",
        }}
      >
        {/* Top bar: icon + step counter + close/skip */}
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span
              className="w-7 h-7 rounded-[6px] flex items-center justify-center shrink-0"
              style={{
                backgroundColor: "var(--accent-tint)",
                color: "var(--accent)",
              }}
            >
              {step.icon}
            </span>
            <span
              className="px-2 py-0.5 rounded-[4px] text-[11.5px] font-semibold tabular-nums"
              style={{
                backgroundColor: "var(--bg-control)",
                color: "var(--text-muted)",
              }}
            >
              {stepIdx + 1} / {TOUR_STEPS.length}
            </span>
          </div>

          <button
            type="button"
            onClick={finishTour}
            className="wl-transition inline-flex items-center gap-1 px-2 py-1 rounded-[4px] text-[12px] hover:bg-[var(--bg-subtle-hover)] cursor-pointer"
            style={{ color: "var(--text-muted)" }}
          >
            <span>{isFa ? "رد کردن (Skip)" : "Skip tour"}</span>
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* Title & Body */}
        <div className="flex flex-col gap-1.5">
          <h3
            className="text-[16px] font-semibold leading-snug"
            style={{ color: "var(--text-primary)" }}
          >
            {isFa ? step.titleFa : step.titleEn}
          </h3>
          <p
            className="text-[13px] leading-relaxed"
            style={{ color: "var(--text-muted)" }}
          >
            {isFa ? step.bodyFa : step.bodyEn}
          </p>
        </div>

        {/* Pro tip strip */}
        <div
          className="rounded-[6px] px-3 py-2 text-[12px] leading-snug flex items-start gap-2 border"
          style={{
            backgroundColor: "var(--accent-tint)",
            borderColor: "rgba(var(--win-accent-rgb), 0.25)",
            color: "var(--text-primary)",
          }}
        >
          <Sparkles
            className="w-3.5 h-3.5 shrink-0 mt-0.5"
            style={{ color: "var(--accent)" }}
          />
          <span>{isFa ? step.tipFa : step.tipEn}</span>
        </div>

        {/* Progress dots + Prev/Next */}
        <div className="flex items-center justify-between gap-3 pt-1">
          <div className="flex items-center gap-1.5">
            {TOUR_STEPS.map((s, i) => (
              <button
                key={s.id}
                type="button"
                aria-label={`Step ${i + 1}`}
                onClick={() => setStepIdx(i)}
                className="wl-transition h-1.5 rounded-full cursor-pointer"
                style={{
                  width: i === stepIdx ? "18px" : "6px",
                  backgroundColor:
                    i === stepIdx ? "var(--accent)" : "var(--border-strong)",
                }}
              />
            ))}
          </div>

          <div className="flex items-center gap-2">
            {stepIdx > 0 && (
              <button
                type="button"
                onClick={goPrev}
                className="wl-transition wl-btn-secondary px-3 py-1 cursor-pointer"
              >
                {dir === "rtl" ? (
                  <ArrowRight className="w-3.5 h-3.5" />
                ) : (
                  <ArrowLeft className="w-3.5 h-3.5" />
                )}
                <span>{isFa ? "قبلی" : "Back"}</span>
              </button>
            )}
            <button
              type="button"
              onClick={goNext}
              className="wl-transition wl-btn-primary px-4 py-1 cursor-pointer"
            >
              <span>
                {stepIdx >= TOUR_STEPS.length - 1
                  ? isFa
                    ? "شروع استفاده"
                    : "Get started"
                  : isFa
                    ? "بعدی"
                    : "Next"}
              </span>
              {stepIdx < TOUR_STEPS.length - 1 &&
                (dir === "rtl" ? (
                  <ArrowLeft className="w-3.5 h-3.5" />
                ) : (
                  <ArrowRight className="w-3.5 h-3.5" />
                ))}
            </button>
          </div>
        </div>
      </div>
    </div>,
    document.body
  );
};
