import React, { useEffect, useState } from "react";
import {
  open as openDialog,
  save as saveDialog,
} from "@tauri-apps/plugin-dialog";
import {
  Clock,
  Download,
  EyeOff,
  Globe,
  Layers,
  Lock,
  Palette,
  Power,
  RefreshCw,
  Save,
  ShieldCheck,
  Upload,
  XSquare,
} from "lucide-react";
import { tauriApi } from "../api/tauri";
import {
  FluentInfoBar,
  FluentSection,
  FluentSelect,
  FluentToggle,
  SettingsCard,
  SettingsExpander,
  SettingsSubRow,
} from "../components/fluent";
import { AuthCancelledError, useAdminAuth } from "../context/AdminAuthContext";
import { usePreferences } from "../i18n";
import type {
  CloseBehavior,
  Language,
  OverlayAffinityStatus,
  ServiceStatus,
  Theme,
  UiAndSecuritySettings,
  WindowBackdrop,
} from "../types/ipc";

const STORAGE_CLOSE_BEHAVIOR_KEY = "winlock.ui.close_behavior";
export const STORAGE_AUTO_UPDATE_KEY = "winlock.ui.auto_check_updates";

interface SettingsProps {
  status: ServiceStatus | null;
}

export const Settings: React.FC<SettingsProps> = ({ status }) => {
  void status;
  const {
    t,
    language,
    setLanguage,
    theme,
    setTheme,
    backdrop,
    setBackdrop,
    systemTheme,
  } = usePreferences();
  const isFa = language === "fa";
  const { adminToken, withAdminAuth } = useAdminAuth();

  const [settings, setSettings] = useState<UiAndSecuritySettings | null>(null);
  const [autostart, setAutostart] = useState<boolean>(false);
  const [autoCheckUpdates, setAutoCheckUpdates] = useState<boolean>(() => {
    try {
      return localStorage.getItem(STORAGE_AUTO_UPDATE_KEY) !== "false";
    } catch {
      return true;
    }
  });
  const [closeBehavior, setCloseBehavior] = useState<CloseBehavior>(() => {
    try {
      return localStorage.getItem(STORAGE_CLOSE_BEHAVIOR_KEY) === "quit"
        ? "quit"
        : "tray";
    } catch {
      return "tray";
    }
  });
  const [passphrase, setPassphrase] = useState("");
  const [affinityStatus, setAffinityStatus] =
    useState<OverlayAffinityStatus | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void tauriApi
      .getSettings()
      .then((s) => {
        setSettings(s);
        setError(null);
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : String(err));
      });
    void tauriApi
      .getAutostartEnabled()
      .then(setAutostart)
      .catch(() => {});
  }, [status?.initialized]);

  const handleToggleAutostart = async (next: boolean) => {
    setError(null);
    setNotice(null);
    try {
      const actual = await tauriApi.setAutostartEnabled(next);
      setAutostart(actual);
      setNotice(
        actual
          ? isFa
            ? "اجرای خودکار WinLock هنگام ورود به ویندوز فعال شد."
            : "WinLock will start automatically in the System Tray on Windows sign-in."
          : isFa
            ? "اجرای خودکار هنگام ورود به ویندوز غیرفعال شد."
            : "Automatic startup on Windows sign-in disabled."
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCloseBehaviorChange = (next: CloseBehavior) => {
    setCloseBehavior(next);
    try {
      localStorage.setItem(STORAGE_CLOSE_BEHAVIOR_KEY, next);
    } catch {
      // ignore
    }
    void tauriApi.setCloseToTray(next === "tray").catch(() => {});
  };

  const handleToggleAutoUpdates = (next: boolean) => {
    setAutoCheckUpdates(next);
    try {
      localStorage.setItem(STORAGE_AUTO_UPDATE_KEY, next ? "true" : "false");
    } catch {
      // ignore
    }
    setNotice(
      next
        ? isFa
          ? "بررسی خودکار به‌روزرسانی‌ها از GitHub فعال شد (فقط هنگام باز کردن WinLock، حداکثر هر ۱۲ ساعت)."
          : "Automatic GitHub update checks enabled (checks at most once every 12h when opening WinLock)."
        : isFa
          ? "بررسی خودکار به‌روزرسانی غیرفعال شد؛ برنامه ۱۰۰٪ آفلاین باقی می‌ماند."
          : "Automatic update checks disabled; WinLock stays 100% offline."
    );
  };

  const silentlySyncPrefsToService = (nextLang: Language, nextTheme: Theme) => {
    if (!settings) return;
    const updated: UiAndSecuritySettings = {
      ...settings,
      language: nextLang,
      theme: nextTheme,
    };
    setSettings(updated);
    if (adminToken) {
      void tauriApi
        .updateSettings({ proof_kind: "admin_token", token: adminToken }, updated)
        .catch(() => {});
    }
  };

  const handleThemeChange = (nextTheme: Theme) => {
    setTheme(nextTheme);
    silentlySyncPrefsToService(language, nextTheme);
  };

  const handleLanguageChange = (nextLang: Language) => {
    setLanguage(nextLang);
    silentlySyncPrefsToService(nextLang, theme);
  };

  const handleSaveSettings = async (override?: UiAndSecuritySettings) => {
    const target = override ?? settings;
    if (!target) return;
    setError(null);
    setNotice(null);
    const nextSettings: UiAndSecuritySettings = {
      ...target,
      language,
      theme,
    };
    try {
      await withAdminAuth((auth) =>
        tauriApi.updateSettings(auth, nextSettings)
      );
      setSettings(nextSettings);
      setNotice(t.settings.settingsSaved);
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleExportBackup = async () => {
    if (passphrase.trim().length < 8) {
      setError(
        isFa
          ? "گذرواژه پشتیبان باید حداقل ۸ کاراکتر باشد."
          : "Backup passphrase must be at least 8 characters."
      );
      return;
    }
    setError(null);
    setNotice(null);
    const outPath = await saveDialog({
      defaultPath: "winlock-backup.wlbk",
      filters: [{ name: "WinLock Backup", extensions: ["wlbk"] }],
    });
    if (!outPath) return;
    try {
      await withAdminAuth((auth) =>
        tauriApi.exportEncryptedBackup(auth, passphrase, outPath)
      );
      setNotice(t.settings.backupExportSuccess);
      setPassphrase("");
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleImportBackup = async () => {
    if (!passphrase.trim()) return;
    setError(null);
    setNotice(null);
    const inPath = await openDialog({
      multiple: false,
      filters: [{ name: "WinLock Backup", extensions: ["wlbk"] }],
    });
    if (typeof inPath !== "string" || !inPath) return;
    try {
      await withAdminAuth((auth) =>
        tauriApi.importEncryptedBackup({
          auth,
          inputPath: inPath,
          passphrase,
        })
      );
      setNotice(t.settings.backupImportSuccess);
      setPassphrase("");
      const updated = await tauriApi.getSettings();
      setSettings(updated);
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleCheckAffinity = async () => {
    try {
      const res = await tauriApi.getOverlayAffinityStatus();
      setAffinityStatus(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <div className="flex items-center justify-between gap-4">
        <h1 className="fluent-page-title">{t.settings.title}</h1>
        {settings && (
          <button
            type="button"
            onClick={() => void handleSaveSettings()}
            className="wl-btn-primary wl-transition px-4 py-1.5 inline-flex items-center gap-2 cursor-pointer"
          >
            <Save className="w-4 h-4" />
            <span>{t.settings.saveSettings}</span>
          </button>
        )}
      </div>

      {error && (
        <FluentInfoBar
          severity="error"
          message={error}
          onDismiss={() => setError(null)}
        />
      )}
      {notice && (
        <FluentInfoBar
          severity="success"
          message={notice}
          onDismiss={() => setNotice(null)}
        />
      )}

      {/* Personalization (Matches Windows 11 Settings & Auto Dark Mode) */}
      <FluentSection
        title={isFa ? "شخصی‌سازی و هماهنگی با ویندوز ۱۱" : "Personalization"}
      >
        <SettingsCard
          icon={<Palette className="w-5 h-5" />}
          title={isFa ? "حالت رنگ اپلیکیشن" : "Choose your mode"}
          description={
            isFa
              ? "حالت «پیروی از ویندوز» به صورت زنده با Auto Dark Mode و تم سیستم هماهنگ می‌شود."
              : "Follow Windows syncs automatically with Windows Light/Dark mode and Auto Dark Mode."
          }
          action={
            <FluentSelect<Theme>
              value={theme}
              onChange={handleThemeChange}
              ariaLabel="Theme mode"
              minWidthClass="w-[248px]"
              options={[
                {
                  value: "system",
                  label: isFa
                    ? "پیروی از ویندوز (توصیه‌شده)"
                    : "Follow Windows (recommended)",
                },
                { value: "light", label: isFa ? "روشن (Light)" : "Light" },
                { value: "dark", label: isFa ? "تاریک (Dark)" : "Dark" },
              ]}
            />
          }
        />

        <SettingsCard
          icon={<Layers className="w-5 h-5" />}
          title={isFa ? "جنس پس‌زمینه پنجره (Backdrop)" : "Window backdrop material"}
          description={
            isFa
              ? "Mica Alt رنگ والپیپر دسکتاپ را دقیقاً مشابه تنظیمات ویندوز ۱۱ و Auto Dark Mode منعکس می‌کند."
              : "Mica Alt samples your live desktop wallpaper exactly like Windows 11 Settings and Auto Dark Mode."
          }
          action={
            <FluentSelect<WindowBackdrop>
              value={backdrop}
              onChange={setBackdrop}
              ariaLabel="Window backdrop"
              minWidthClass="w-[248px]"
              options={[
                {
                  value: "mica_alt",
                  label: isFa ? "Mica Alt (پیش‌فرض ویندوز ۱۱)" : "Mica Alt (default)",
                },
                { value: "mica", label: "Mica" },
                { value: "acrylic", label: "Acrylic" },
              ]}
            />
          }
        />

        <SettingsCard
          icon={<Globe className="w-5 h-5" />}
          title={t.settings.languageLabel}
          description={
            isFa
              ? "تغییر آنی زبان رابط کاربری و جهت راست‌چین / چپ‌چین"
              : "Switch interface language and automatic RTL/LTR layout mirroring"
          }
          action={
            <FluentSelect<Language>
              value={language}
              onChange={handleLanguageChange}
              ariaLabel="Display language"
              minWidthClass="w-[248px]"
              options={[
                { value: "en", label: "English (LTR)" },
                { value: "fa", label: "فارسی (RTL)" },
              ]}
            />
          }
        />

        <FluentInfoBar
          severity="info"
          title={isFa ? "هماهنگی رنگ Accent:" : "Windows Accent synced:"}
          message={
            isFa
              ? `رنگ اصلی دکمه‌ها، کلیدهای تاگل و نشانگر منو به صورت خودکار با رنگ سیستم (${systemTheme.accent_hex.toUpperCase()}) هماهنگ شده است.`
              : `Primary buttons, toggles, and active navigation indicators automatically mirror your Windows accent color (${systemTheme.accent_hex.toUpperCase()}).`
          }
        />
      </FluentSection>

      {/* Windows Startup & Window Behavior */}
      <FluentSection
        title={isFa ? "یکپارچگی با ویندوز" : "Windows integration"}
      >
        <SettingsCard
          icon={<Power className="w-5 h-5" />}
          title={
            isFa
              ? "اجرای خودکار در System Tray هنگام روشن شدن ویندوز"
              : "Start WinLock automatically with Windows"
          }
          description={
            isFa
              ? "رابط WinLock به‌صورت بی‌صدا در سینی سیستم بالا می‌آید تا پنجره قفل همیشه آماده باشد."
              : "Launches WinLock minimized in the System Tray on sign-in so lock prompts appear immediately."
          }
          action={
            <FluentToggle
              checked={autostart}
              onChange={(v) => void handleToggleAutostart(v)}
              ariaLabel="Start with Windows"
            />
          }
        />

        <SettingsCard
          icon={<XSquare className="w-5 h-5" />}
          title={isFa ? "رفتار دکمه بستن پنجره (×)" : "Close button behavior"}
          description={
            isFa
              ? "در حالت انتقال به System Tray، نشست مدیر بلافاصله قفل می‌شود؛ خروج کامل نیازمند احراز هویت است."
              : "Minimize to System Tray immediately re-locks WinLock; quitting still requires master authentication."
          }
          action={
            <FluentSelect<CloseBehavior>
              value={closeBehavior}
              onChange={handleCloseBehaviorChange}
              ariaLabel="Close button behavior"
              minWidthClass="w-[248px]"
              options={[
                {
                  value: "tray",
                  label: isFa
                    ? "انتقال به Tray (توصیه‌شده)"
                    : "Minimize to Tray (recommended)",
                },
                {
                  value: "quit",
                  label: isFa
                    ? "خروج از برنامه (نیازمند رمز)"
                    : "Quit WinLock (requires auth)",
                },
              ]}
            />
          }
        />

        <SettingsCard
          icon={<RefreshCw className="w-5 h-5" />}
          title={
            isFa
              ? "بررسی خودکار به‌روزرسانی از GitHub"
              : "Check for updates automatically"
          }
          description={
            isFa
              ? "هنگام باز کردن WinLock نسخه جدید را از GitHub Releases بررسی می‌کند و با تأیید SHA-256 پاپ‌آپ آپدیت نمایش می‌دهد."
              : "Checks GitHub Releases at most once every 12h when you open WinLock and prompts with SHA-256 verified updates."
          }
          action={
            <FluentToggle
              checked={autoCheckUpdates}
              onChange={handleToggleAutoUpdates}
              ariaLabel="Automatic update checks"
            />
          }
        />
      </FluentSection>

      {/* Global Lock & Auto-Relock Policy */}
      {settings && (
        <FluentSection title={t.settings.policySection}>
          <SettingsExpander
            defaultExpanded
            icon={<Clock className="w-5 h-5" />}
            title={
              isFa
                ? "سیاست قفل مجدد و زمان نشست"
                : "Auto-relock triggers & session timing"
            }
            description={
              isFa
                ? "تعیین کنید برنامه‌های بازشده چه زمانی به طور خودکار دوباره قفل شوند."
                : "Control when unlocked applications automatically re-lock."
            }
          >
            <SettingsSubRow
              title={
                isFa
                  ? "الزام کد دو مرحله‌ای Authenticator (TOTP) در بازگشایی برنامه‌ها"
                  : "Require 2FA Authenticator (TOTP) code on app unlock"
              }
              description={
                isFa
                  ? "پس از تأیید Windows Hello، پین یا رمز، کد ۶ رقمی Authenticator نیز درخواست می‌شود."
                  : "Prompts for your 6-digit Authenticator code right after Windows Hello, PIN, Pattern, or Password."
              }
              action={
                <FluentToggle
                  checked={settings.global_policy.require_totp_2fa}
                  onChange={(v) =>
                    setSettings({
                      ...settings,
                      global_policy: {
                        ...settings.global_policy,
                        require_totp_2fa: v,
                      },
                    })
                  }
                />
              }
            />
            <SettingsSubRow
              title={t.settings.onAppClose}
              action={
                <FluentToggle
                  checked={settings.global_policy.auto_relock.on_app_close}
                  onChange={(v) =>
                    setSettings({
                      ...settings,
                      global_policy: {
                        ...settings.global_policy,
                        auto_relock: {
                          ...settings.global_policy.auto_relock,
                          on_app_close: v,
                        },
                      },
                    })
                  }
                />
              }
            />
            <SettingsSubRow
              title={t.settings.onMinimize}
              action={
                <FluentToggle
                  checked={settings.global_policy.auto_relock.on_minimize}
                  onChange={(v) =>
                    setSettings({
                      ...settings,
                      global_policy: {
                        ...settings.global_policy,
                        auto_relock: {
                          ...settings.global_policy.auto_relock,
                          on_minimize: v,
                        },
                      },
                    })
                  }
                />
              }
            />
            <SettingsSubRow
              title={t.settings.onWorkstationLock}
              action={
                <FluentToggle
                  checked={
                    settings.global_policy.auto_relock.on_workstation_lock
                  }
                  onChange={(v) =>
                    setSettings({
                      ...settings,
                      global_policy: {
                        ...settings.global_policy,
                        auto_relock: {
                          ...settings.global_policy.auto_relock,
                          on_workstation_lock: v,
                        },
                      },
                    })
                  }
                />
              }
            />
            <SettingsSubRow
              title={t.settings.promptTimeoutLabel}
              action={
                <input
                  type="number"
                  min={15}
                  max={600}
                  value={settings.prompt_timeout_secs === 0 ? "" : settings.prompt_timeout_secs}
                  onChange={(e) => {
                    const raw = e.target.value.trim();
                    setSettings({
                      ...settings,
                      prompt_timeout_secs: raw === "" ? 0 : Math.min(600, Number(raw) || 0),
                    });
                  }}
                  onBlur={() =>
                    setSettings({
                      ...settings,
                      prompt_timeout_secs: Math.min(
                        600,
                        Math.max(15, settings.prompt_timeout_secs || 120)
                      ),
                    })
                  }
                  className="wl-input w-24 px-2.5 py-1 text-center tabular-nums"
                />
              }
            />
            <SettingsSubRow
              title={t.settings.sessionTtlLabel}
              action={
                <input
                  type="number"
                  min={0}
                  max={86400}
                  value={settings.global_policy.session_ttl_secs}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      global_policy: {
                        ...settings.global_policy,
                        session_ttl_secs: Math.max(
                          0,
                          Number(e.target.value) || 0
                        ),
                      },
                    })
                  }
                  className="wl-input w-24 px-2.5 py-1 text-center tabular-nums"
                />
              }
            />
            <SettingsSubRow
              title={t.settings.idleTimeoutLabel}
              action={
                <input
                  type="number"
                  min={0}
                  max={7200}
                  value={
                    settings.global_policy.auto_relock.idle_timeout_secs ?? 0
                  }
                  onChange={(e) => {
                    const n = Number(e.target.value) || 0;
                    setSettings({
                      ...settings,
                      global_policy: {
                        ...settings.global_policy,
                        auto_relock: {
                          ...settings.global_policy.auto_relock,
                          idle_timeout_secs: n > 0 ? n : null,
                        },
                      },
                    });
                  }}
                  className="wl-input w-24 px-2.5 py-1 text-center tabular-nums"
                />
              }
            />
          </SettingsExpander>
        </FluentSection>
      )}

      {/* Screen Capture Exclusion Check */}
      <FluentSection title={t.settings.overlayPreviewSection}>
        <SettingsCard
          icon={<EyeOff className="w-5 h-5" />}
          title={
            isFa
              ? "حفاظت ضد اسکرین‌شات صفحه قفل (WDA_EXCLUDEFROMCAPTURE)"
              : "Lock overlay screen-capture exclusion"
          }
          description={
            affinityStatus
              ? affinityStatus.excluded
                ? t.settings.affinityExcluded
                : t.settings.affinityNotExcluded
              : t.settings.overlayPreviewDesc
          }
          action={
            <button
              type="button"
              onClick={() => void handleCheckAffinity()}
              className="wl-btn-secondary wl-transition px-3 py-1.5 text-[13px] inline-flex items-center gap-1.5 cursor-pointer"
            >
              <ShieldCheck className="w-4 h-4" />
              <span>{t.settings.checkAffinity}</span>
            </button>
          }
        />
      </FluentSection>

      {/* Encrypted Backup & Restore */}
      <FluentSection title={t.settings.backupSection}>
        <SettingsExpander
          icon={<Lock className="w-5 h-5" />}
          title={
            isFa
              ? "پشتیبان‌گیری و بازیابی رمزنگاری‌شده (WLBK1)"
              : "Encrypted vault backup & restore"
          }
          description={t.settings.backupDesc}
        >
          <div className="p-4 flex flex-col gap-3">
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder={t.settings.backupPassphraseLabel}
              className="wl-input max-w-md px-3 py-2"
            />
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={!passphrase.trim()}
                onClick={() => void handleExportBackup()}
                className="wl-btn-primary wl-transition px-3.5 py-1.5 inline-flex items-center gap-2 cursor-pointer"
              >
                <Download className="w-4 h-4" />
                <span>{t.settings.exportBackup}</span>
              </button>
              <button
                type="button"
                disabled={!passphrase.trim()}
                onClick={() => void handleImportBackup()}
                className="wl-btn-secondary wl-transition px-3.5 py-1.5 inline-flex items-center gap-2 cursor-pointer"
              >
                <Upload className="w-4 h-4" />
                <span>{t.settings.importBackup}</span>
              </button>
            </div>
          </div>
        </SettingsExpander>
      </FluentSection>
    </div>
  );
};
