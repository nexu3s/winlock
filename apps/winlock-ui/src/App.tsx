import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { isTauriRuntime, tauriApi, tauriEvents } from "./api/tauri";
import {
  getShowcaseParam,
  isShowcaseMode,
  SHOWCASE_SECURITY,
  SHOWCASE_STATUS,
} from "./api/showcaseMock";
import { AppLockGate } from "./components/AppLockGate";
import { AuthPromptModal } from "./components/AuthPromptModal";
import { LockOverlay } from "./components/LockOverlay";
import { ServiceOfflineBanner } from "./components/ServiceOfflineBanner";
import { Sidebar, type NavPage } from "./components/Sidebar";
import {
  SpotlightTour,
  STORAGE_TOUR_DONE_KEY,
} from "./components/SpotlightTour";
import { TitleBar, type GlobalSearchEntry } from "./components/TitleBar";
import { UpdateAvailableModal } from "./components/UpdateAvailableModal";
import {
  AdminAuthProvider,
  AuthCancelledError,
  useAdminAuth,
} from "./context/AdminAuthContext";
import {
  PreferencesProvider,
  STORAGE_LANG_KEY,
  STORAGE_THEME_KEY,
  usePreferences,
} from "./i18n";
import { About } from "./pages/About";
import { AppsManager } from "./pages/AppsManager";
import { AuditLogs } from "./pages/AuditLogs";
import { Dashboard } from "./pages/Dashboard";
import { Guide } from "./pages/Guide";
import { Onboarding } from "./pages/Onboarding";
import { RepairMode } from "./pages/RepairMode";
import { Security } from "./pages/Security";
import { Settings, STORAGE_AUTO_UPDATE_KEY } from "./pages/Settings";
import { StreamGuard } from "./pages/StreamGuard";
import type {
  SecurityConfigSnapshot,
  ServiceStatus,
  UpdateCheckResult,
} from "./types/ipc";

const STORAGE_LAST_UPDATE_CHECK_KEY = "winlock.ui.last_update_check_ms";
const STORAGE_SKIPPED_UPDATE_KEY = "winlock.ui.skipped_update_version";
const UPDATE_CHECK_INTERVAL_MS = 12 * 60 * 60 * 1000;

function resolveWindowLabel(): string {
  if (isShowcaseMode() && getShowcaseParam("window") === "lock-overlay") {
    return "lock-overlay";
  }
  if (!isTauriRuntime()) return "main";
  try {
    return getCurrentWindow().label;
  } catch {
    return "main";
  }
}

const MainWorkspaceInner: React.FC<{
  status: ServiceStatus | null;
  setStatus: React.Dispatch<React.SetStateAction<ServiceStatus | null>>;
}> = ({ status, setStatus }) => {
  const { t, language, setLanguage, setTheme } = usePreferences();
  const isFa = language === "fa";
  const { withAdminAuth, setAdminToken, clearAdminToken } = useAdminAuth();

  const initialShowcasePage = (getShowcaseParam("page") as NavPage | null) ?? "dashboard";
  const [navStack, setNavStack] = useState<NavPage[]>([initialShowcasePage]);
  const [navDirection, setNavDirection] = useState<"forward" | "back">("forward");
  const [navTick, setNavTick] = useState(0);
  const activePage = navStack[navStack.length - 1];
  const mainScrollRef = useRef<HTMLElement>(null);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  const [serviceConnected, setServiceConnected] = useState(() => isShowcaseMode());
  const [connectionEpoch, setConnectionEpoch] = useState(0);
  const [uiUnlocked, setUiUnlocked] = useState(
    () => isShowcaseMode() && getShowcaseParam("locked") !== "1"
  );
  const uiUnlockedRef = useRef(false);
  const pendingTrayProfileRef = useRef<string | null>(null);
  const [onboardingActive, setOnboardingActive] = useState(false);
  const [tourOpen, setTourOpen] = useState(false);
  const [lockEpoch, setLockEpoch] = useState(0);
  const hydratedPrefsRef = useRef(false);
  const [secConfig, setSecConfig] = useState<SecurityConfigSnapshot | null>(
    null
  );
  const [externalPauseOpen, setExternalPauseOpen] = useState(false);
  const [quitAuthOpen, setQuitAuthOpen] = useState(false);
  const [availableUpdate, setAvailableUpdate] =
    useState<UpdateCheckResult | null>(null);
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const autoUpdateCheckedRef = useRef(false);

  useEffect(() => {
    uiUnlockedRef.current = uiUnlocked;
  }, [uiUnlocked]);

  // Automatic privacy-respecting GitHub update check (5s after user unlocks WinLock,
  // throttled to once per 12h, disabled on silent --minimized boot or if user opted out).
  useEffect(() => {
    if (!uiUnlocked || !isTauriRuntime() || autoUpdateCheckedRef.current) return;
    let enabled = true;
    let lastChecked = 0;
    let skippedVersion = "";
    try {
      enabled = localStorage.getItem(STORAGE_AUTO_UPDATE_KEY) !== "false";
      lastChecked = Number(
        localStorage.getItem(STORAGE_LAST_UPDATE_CHECK_KEY) ?? "0"
      );
      skippedVersion =
        localStorage.getItem(STORAGE_SKIPPED_UPDATE_KEY) ?? "";
    } catch {
      // ignore storage errors
    }
    if (!enabled) return;
    if (Date.now() - lastChecked < UPDATE_CHECK_INTERVAL_MS) return;

    const timer = window.setTimeout(() => {
      autoUpdateCheckedRef.current = true;
      void tauriApi
        .isMainWindowVisible()
        .then((visible) => {
          if (!visible) return null;
          try {
            localStorage.setItem(
              STORAGE_LAST_UPDATE_CHECK_KEY,
              String(Date.now())
            );
          } catch {
            // ignore
          }
          return tauriApi.checkGithubUpdates();
        })
        .then((res) => {
          if (!res || res.status !== "update_available") return;
          setAvailableUpdate(res);
          if (res.latest_version && res.latest_version !== skippedVersion) {
            setUpdateModalOpen(true);
          }
        })
        .catch(() => {});
    }, 5000);

    return () => window.clearTimeout(timer);
  }, [uiUnlocked]);

  const lockUiNow = useCallback(() => {
    clearAdminToken();
    setUiUnlocked(false);
    setLockEpoch((e) => e + 1);
    void tauriApi
      .getSecurityConfig()
      .then((cfg) => setSecConfig(cfg))
      .catch(() => {});
  }, [clearAdminToken]);

  const navigateTo = useCallback((page: NavPage) => {
    setNavDirection("forward");
    setNavTick((n) => n + 1);
    setNavStack((prev) => {
      if (prev[prev.length - 1] === page) return prev;
      return [...prev.slice(-15), page];
    });
    mainScrollRef.current?.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

  const navigateBack = useCallback(() => {
    setNavDirection("back");
    setNavTick((n) => n + 1);
    setNavStack((prev) => (prev.length > 1 ? prev.slice(0, -1) : prev));
    mainScrollRef.current?.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

  const refreshState = useCallback(async () => {
    if (isShowcaseMode()) {
      setStatus(SHOWCASE_STATUS);
      setServiceConnected(true);
      setSecConfig(SHOWCASE_SECURITY);
      const qLang = getShowcaseParam("lang");
      const qTheme = getShowcaseParam("theme");
      if (qLang === "fa" || qLang === "en") setLanguage(qLang);
      if (qTheme === "light" || qTheme === "dark") setTheme(qTheme);
      return;
    }
    if (!isTauriRuntime()) return;
    try {
      const connected = await tauriApi.getServiceConnectionStatus();
      setServiceConnected(connected);
      const st = await tauriApi.getStatus();
      setStatus(st);
      setServiceConnected(true);
      if (!st.initialized) {
        setOnboardingActive(true);
      }
      if (st.initialized) {
        const [uiSettings, cfg] = await Promise.all([
          tauriApi.getSettings().catch(() => null),
          tauriApi.getSecurityConfig().catch(() => null),
        ]);
        if (uiSettings && !hydratedPrefsRef.current) {
          hydratedPrefsRef.current = true;
          let hasLocalLang = false;
          let hasLocalTheme = false;
          try {
            hasLocalLang = localStorage.getItem(STORAGE_LANG_KEY) !== null;
            hasLocalTheme = localStorage.getItem(STORAGE_THEME_KEY) !== null;
          } catch {
            // ignore
          }
          if (
            !hasLocalLang &&
            (uiSettings.language === "fa" || uiSettings.language === "en")
          ) {
            setLanguage(uiSettings.language);
          }
          if (
            !hasLocalTheme &&
            (uiSettings.theme === "system" ||
              uiSettings.theme === "dark" ||
              uiSettings.theme === "light")
          ) {
            setTheme(uiSettings.theme);
          }
        }
        if (cfg) setSecConfig(cfg);
      }
    } catch {
      setServiceConnected(false);
    }
  }, [setLanguage, setStatus, setTheme]);

  useEffect(() => {
    void refreshState();
    if (!isTauriRuntime()) return;

    // Sync saved Close button behavior (tray vs quit) with native Tauri window handler
    try {
      const savedClose = localStorage.getItem("winlock.ui.close_behavior");
      void tauriApi.setCloseToTray(savedClose !== "quit").catch(() => {});
    } catch {
      // ignore
    }

    const u1 = tauriEvents.onServiceConnection((connected) => {
      setServiceConnected(connected);
      if (connected) {
        setConnectionEpoch((e) => e + 1);
        void refreshState();
      } else {
        setQuitAuthOpen(false);
        lockUiNow();
      }
    });
    const u6 = tauriEvents.onUiLocked(() => {
      lockUiNow();
    });
    const u2 = tauriEvents.onStatusChanged((nextStatus) => {
      setStatus(nextStatus);
      setServiceConnected(true);
    });
    const u3 = tauriEvents.onOpenPauseModal(() => {
      navigateTo("dashboard");
      setExternalPauseOpen(true);
    });
    const u4 = tauriEvents.onOpenQuitAuth(() => {
      void tauriApi
        .getSecurityConfig()
        .then((cfg) => setSecConfig(cfg))
        .catch(() => {})
        .finally(() => setQuitAuthOpen(true));
    });
    const u5 = tauriEvents.onTrayAuthRequired((payload) => {
      if (payload.action === "set_active_profile" && payload.profile_id) {
        const targetId = payload.profile_id;
        // If WinLock is currently locked on AppLockGate, queue the profile switch until unlock
        // instead of stacking AuthPromptModal on top of AppLockGate!
        if (!uiUnlockedRef.current) {
          pendingTrayProfileRef.current = targetId;
          return;
        }
        void withAdminAuth((auth) =>
          tauriApi.setActiveProfile(auth, targetId)
        )
          .then(() => refreshState())
          .catch((err) => {
            if (!(err instanceof AuthCancelledError)) {
              // ignore benign cancellation
            }
          });
      }
    });

    return () => {
      void u1.then((fn) => fn());
      void u2.then((fn) => fn());
      void u3.then((fn) => fn());
      void u4.then((fn) => fn());
      void u5.then((fn) => fn());
      void u6.then((fn) => fn());
    };
  }, [lockUiNow, navigateTo, refreshState, setStatus, withAdminAuth]);

  const searchEntries = useMemo<GlobalSearchEntry[]>(
    () => [
      {
        id: "home",
        title: isFa ? "خانه و وضعیت محافظت" : "Home & protection overview",
        subtitle: isFa ? "پروفایل‌ها، توقف موقت، قفل فوری" : "Profiles, quick lock, pause protection",
        category: isFa ? "خانه" : "Home",
        page: "dashboard",
        keywords: ["home", "dashboard", "profile", "pause", "lock all", "خانه", "داشبورد", "پروفایل", "توقف"],
      },
      {
        id: "apps",
        title: isFa ? "برنامه‌ها و قوانین قفل" : "Apps & lock rules",
        subtitle: isFa ? "قفل Win32، UWP و هویت‌سنجی ضدتغییرنام PE" : "Lock Win32/UWP apps, groups & PE SHA-256 anti-rename",
        category: isFa ? "برنامه‌ها" : "Apps",
        page: "apps",
        keywords: ["apps", "exe", "uwp", "hash", "pe", "sha256", "lock", "group", "برنامه", "قفل", "گروه"],
      },
      {
        id: "stream",
        title: isFa ? "سپر استریم و اشتراک‌گذاری صفحه" : "Stream Guard & Panic Veil",
        subtitle: isFa ? "قفل خودکار هنگام OBS / Zoom / Teams + Ctrl+Shift+H" : "Auto-arm on OBS/Zoom/Teams/Discord, mute toasts, Ctrl+Shift+H",
        category: isFa ? "سپر استریم" : "Stream Guard",
        page: "stream_guard",
        keywords: ["stream", "obs", "zoom", "teams", "discord", "slack", "panic", "veil", "hotkey", "toast", "استریم", "اشتراک", "اعلان"],
      },
      {
        id: "repair",
        title: isFa ? "حالت تعمیرگاه و امانت دادن لپ‌تاپ" : "Repair & guest mode",
        subtitle: isFa ? "لیست سفید سخت‌گیرانه، چک BitLocker و گزارش غیبت" : "Allowlist lockdown, BitLocker check, while-away report",
        category: isFa ? "تعمیرگاه" : "Repair",
        page: "repair_mode",
        keywords: ["repair", "guest", "lend", "bitlocker", "allowlist", "task manager", "تعمیرگاه", "مهمان", "امانت", "لیست سفید"],
      },
      {
        id: "security-password",
        title: isFa ? "گذرواژه اصلی و پین عددی" : "Master password & numeric PIN",
        subtitle: isFa ? "تغییر رمز عبور، تنظیم پین ۴ تا ۱۲ رقمی و Scramble" : "Change password, 4-12 digit PIN & keypad scramble",
        category: isFa ? "امنیت" : "Security",
        page: "security",
        keywords: ["password", "pin", "scramble", "credential", "رمز", "گذرواژه", "پین"],
      },
      {
        id: "security-pattern",
        title: isFa ? "قفل الگویی (Pattern) و حالت مخفی" : "Pattern lock & stealth mode",
        subtitle: isFa ? "شبکه ۳×۳، ۴×۴ یا ۵×۵ بدون نمایش خطوط مسیر" : "3x3, 4x4, or 5x5 grid with stealth invisible path",
        category: isFa ? "امنیت" : "Security",
        page: "security",
        keywords: ["pattern", "stealth", "grid", "الگو", "مخفی"],
      },
      {
        id: "security-hello",
        title: isFa ? "Windows Hello و تأیید دو مرحله‌ای (2FA)" : "Windows Hello & TOTP 2FA",
        subtitle: isFa ? "اثر انگشت، چهره، کد QR و کلیدهای بازیابی" : "Biometrics, authenticator QR code & recovery keys",
        category: isFa ? "امنیت" : "Security",
        page: "security",
        keywords: ["hello", "biometric", "fingerprint", "totp", "2fa", "qr", "recovery", "اثر انگشت", "بازیابی", "دو مرحله"],
      },
      {
        id: "audit",
        title: isFa ? "گزارش امنیتی و زنجیره SHA-256" : "Audit logs & tamper chain",
        subtitle: isFa ? "تاریخچه بازگشایی‌ها، تلاش‌های ناموفق و بررسی یکپارچگی" : "Unlock timeline, failed attempts & hash chain verification",
        category: isFa ? "گزارش‌ها" : "Audit",
        page: "audit",
        keywords: ["audit", "log", "history", "tamper", "chain", "verify", "گزارش", "تاریخچه", "رویداد"],
      },
      {
        id: "settings-theme",
        title: isFa ? "تم روشن / تاریک و Mica Alt" : "Light / Dark mode & Mica Alt",
        subtitle: isFa ? "پیروی از تم ویندوز، رنگ Accent و جنس پس‌زمینه" : "Follow Windows, Light, Dark, Mica Alt, Mica, Acrylic",
        category: isFa ? "تنظیمات" : "Settings",
        page: "settings",
        keywords: ["theme", "dark", "light", "system", "mica", "acrylic", "backdrop", "accent", "color", "تم", "روشن", "تاریک", "رنگ"],
      },
      {
        id: "settings-lang",
        title: isFa ? "زبان نمایش (فارسی / انگلیسی)" : "Display language (English / Persian)",
        subtitle: isFa ? "تغییر آنی زبان رابط کاربری و چیدمان راست‌چین RTL" : "Switch between English LTR and Persian RTL",
        category: isFa ? "تنظیمات" : "Settings",
        page: "settings",
        keywords: ["language", "persian", "farsi", "english", "rtl", "ltr", "زبان", "فارسی", "انگلیسی"],
      },
      {
        id: "settings-relock",
        title: isFa ? "سیاست قفل مجدد، شروع با ویندوز و بکاپ" : "Auto-relock, startup & encrypted backup",
        subtitle: isFa ? "اجرای خودکار با ویندوز، رفتار دکمه بستن، قفل مجدد و WLBK1" : "Start with Windows, close behavior, relock policy & WLBK1 backup",
        category: isFa ? "تنظیمات" : "Settings",
        page: "settings",
        keywords: ["relock", "timeout", "idle", "ttl", "backup", "export", "import", "wlbk", "capture", "startup", "autostart", "tray", "close", "بکاپ", "پشتیبان", "قفل مجدد", "شروع خودکار", "ویندوز"],
      },
      {
        id: "guide",
        title: isFa ? "راهنمای کامل WinLock (Guide)" : "WinLock Guide & tutorials",
        subtitle: isFa ? "آموزش دقیق تمام بخش‌ها، میانبرها و نکات امنیتی" : "Step-by-step guide for every feature, shortcut & security tip",
        category: isFa ? "راهنما" : "Guide",
        page: "guide",
        keywords: ["guide", "help", "docs", "tutorial", "how", "راهنما", "آموزش", "کمک"],
      },
      {
        id: "about",
        title: isFa ? "درباره WinLock و لایسنس متن‌باز" : "About WinLock & license",
        subtitle: "GNU GPLv3, Rust + Tauri v2, Threat Model",
        category: isFa ? "درباره" : "About",
        page: "about",
        keywords: ["about", "license", "github", "version", "threat", "درباره", "لایسنس", "نسخه"],
      },
    ],
    [isFa]
  );

  const quitAuthModal = (
    <AuthPromptModal
      open={quitAuthOpen}
      title={t.dashboard.quitAuthTitle}
      description={t.dashboard.quitAuthDesc}
      securityConfig={secConfig}
      helloAvailable={status?.hello_available ?? false}
      onCancel={() => setQuitAuthOpen(false)}
      onAuthenticated={async () => {
        setQuitAuthOpen(false);
        await tauriApi.confirmQuitApp();
      }}
    />
  );

  if (serviceConnected && (onboardingActive || (status && !status.initialized))) {
    return (
      <div className="h-screen w-screen flex flex-col overflow-hidden bg-transparent">
        <TitleBar
          canGoBack={false}
          onGoBack={() => {}}
          sidebarCollapsed
          onToggleSidebar={() => {}}
          searchEntries={[]}
          onNavigate={() => {}}
          minimal
        />
        <div className="flex-1 overflow-y-auto">
          <Onboarding
            onInitialized={() => {
              setOnboardingActive(false);
              setUiUnlocked(true);
              setConnectionEpoch((e) => e + 1);
              void refreshState();
              // Launch the animated interactive spotlight tour on first entry!
              let alreadyDone = false;
              try {
                alreadyDone = localStorage.getItem(STORAGE_TOUR_DONE_KEY) === "true";
              } catch {
                // ignore
              }
              if (!alreadyDone) {
                window.setTimeout(() => setTourOpen(true), 450);
              }
            }}
          />
        </div>
        {quitAuthModal}
      </div>
    );
  }

  // Self-Locking WinLock App Gate: keep mounted whenever initialized & locked (even on transient
  // service disconnect so workspace data is never exposed without authentication!).
  if (status?.initialized && !uiUnlocked) {
    return (
      <div className="h-screen w-screen flex flex-col overflow-hidden bg-transparent">
        <TitleBar
          canGoBack={false}
          onGoBack={() => {}}
          sidebarCollapsed
          onToggleSidebar={() => {}}
          searchEntries={[]}
          onNavigate={() => {}}
          minimal
        />
        {!serviceConnected && (
          <div className="px-6 pt-3">
            <ServiceOfflineBanner onRetry={() => void refreshState()} />
          </div>
        )}
        <AppLockGate
          securityConfig={secConfig}
          helloAvailable={status.hello_available}
          lockEpoch={lockEpoch}
          onUnlocked={(proof) => {
            if (proof.proof_kind === "admin_token") {
              setAdminToken(proof.token);
            }
            setUiUnlocked(true);
            setConnectionEpoch((e) => e + 1);
            const queuedProfileId = pendingTrayProfileRef.current;
            pendingTrayProfileRef.current = null;
            if (queuedProfileId) {
              void tauriApi
                .setActiveProfile(proof, queuedProfileId)
                .catch(() => {})
                .finally(() => void refreshState());
            } else {
              void refreshState();
            }
          }}
        />
        {quitAuthModal}
      </div>
    );
  }

  return (
    <div className="h-screen w-screen flex flex-col overflow-hidden bg-transparent">
      <TitleBar
        canGoBack={navStack.length > 1}
        onGoBack={navigateBack}
        sidebarCollapsed={sidebarCollapsed}
        onToggleSidebar={() => setSidebarCollapsed((c) => !c)}
        searchEntries={searchEntries}
        onNavigate={navigateTo}
      />

      <div className="flex-1 flex min-h-0 overflow-hidden">
        <Sidebar
          activePage={activePage}
          onSelectPage={navigateTo}
          collapsed={sidebarCollapsed}
          serviceConnected={serviceConnected}
          streamGuardArmed={status?.stream_guard_armed ?? false}
          repairModeActive={status?.repair_mode_active ?? false}
          hasUpdateAvailable={availableUpdate?.status === "update_available"}
          onLockUi={status?.initialized ? lockUiNow : undefined}
        />

        <main
          ref={mainScrollRef}
          className="fluent-page-layer flex-1 overflow-y-auto px-7 py-6 lg:px-10 lg:py-7"
        >
          <div className="max-w-[920px] mx-auto flex flex-col gap-5 pb-8">
            {!serviceConnected && (
              <ServiceOfflineBanner onRetry={() => void refreshState()} />
            )}

            <div
              key={`${activePage}-${navTick}`}
              className={
                navDirection === "back"
                  ? "fluent-page-back"
                  : "fluent-page-enter"
              }
            >
              {activePage === "dashboard" && (
                <Dashboard
                  key={`dash-${connectionEpoch}`}
                  status={status}
                  onNavigate={navigateTo}
                  onRefreshStatus={() => void refreshState()}
                  externalPauseOpen={externalPauseOpen}
                  onClearExternalPause={() => setExternalPauseOpen(false)}
                />
              )}
              {activePage === "apps" && (
                <AppsManager key={`apps-${connectionEpoch}`} />
              )}
              {activePage === "stream_guard" && (
                <StreamGuard key={`sg-${connectionEpoch}`} />
              )}
              {activePage === "repair_mode" && (
                <RepairMode key={`rm-${connectionEpoch}`} />
              )}
              {activePage === "security" && (
                <Security key={`sec-${connectionEpoch}`} />
              )}
              {activePage === "audit" && (
                <AuditLogs key={`audit-${connectionEpoch}`} />
              )}
              {activePage === "guide" && (
                <Guide
                  onNavigate={navigateTo}
                  onStartTour={() => {
                    navigateTo("dashboard");
                    window.setTimeout(() => setTourOpen(true), 250);
                  }}
                />
              )}
              {activePage === "settings" && (
                <Settings key={`settings-${connectionEpoch}`} status={status} />
              )}
              {activePage === "about" && (
                <About
                  availableUpdate={availableUpdate}
                  onUpdateFound={(upd) => {
                    setAvailableUpdate(upd);
                    setUpdateModalOpen(true);
                  }}
                  onOpenUpdateModal={() => setUpdateModalOpen(true)}
                />
              )}
            </div>
          </div>
        </main>
      </div>

      <SpotlightTour
        open={tourOpen}
        onClose={() => setTourOpen(false)}
        onNavigate={navigateTo}
      />

      <UpdateAvailableModal
        open={updateModalOpen}
        update={availableUpdate}
        onRemindLater={() => setUpdateModalOpen(false)}
        onSkipVersion={(ver) => {
          try {
            localStorage.setItem(STORAGE_SKIPPED_UPDATE_KEY, ver);
          } catch {
            // ignore
          }
          setUpdateModalOpen(false);
        }}
      />

      {quitAuthModal}
    </div>
  );
};

const MainWorkspace: React.FC = () => {
  const [status, setStatus] = useState<ServiceStatus | null>(null);
  return (
    <AdminAuthProvider helloAvailable={status?.hello_available ?? false}>
      <MainWorkspaceInner status={status} setStatus={setStatus} />
    </AdminAuthProvider>
  );
};

export const App: React.FC = () => {
  const windowLabel = resolveWindowLabel();

  return (
    <PreferencesProvider>
      {windowLabel === "lock-overlay" ? <LockOverlay /> : <MainWorkspace />}
    </PreferencesProvider>
  );
};

export default App;
