import React, { useCallback, useEffect, useState } from "react";
import {
  BellOff,
  EyeOff,
  Keyboard,
  MonitorOff,
  Plus,
  Radio,
  ShieldAlert,
  X,
} from "lucide-react";
import { tauriApi, tauriEvents } from "../api/tauri";
import {
  FluentInfoBar,
  FluentSection,
  FluentToggle,
  SettingsCard,
  SettingsExpander,
} from "../components/fluent";
import { AuthCancelledError, useAdminAuth } from "../context/AdminAuthContext";
import { usePreferences } from "../i18n";
import type {
  LockedApp,
  StreamGuardConfig,
  StreamGuardStatus,
  UiAndSecuritySettings,
} from "../types/ipc";

const DEFAULT_SG_CONFIG: StreamGuardConfig = {
  enabled: false,
  auto_arm_triggers: [
    "obs64.exe",
    "obs32.exe",
    "zoom.exe",
    "ms-teams.exe",
    "teams.exe",
    "discord.exe",
    "slack.exe",
    "streamlabs obs.exe",
  ],
  hide_windows_on_arm: true,
  suppress_notifications: true,
  panic_hotkey: "Ctrl+Shift+H",
};

export const StreamGuard: React.FC = () => {
  const { language } = usePreferences();
  const isFa = language === "fa";
  const { withAdminAuth } = useAdminAuth();

  const [sgStatus, setSgStatus] = useState<StreamGuardStatus | null>(null);
  const [settings, setSettings] = useState<UiAndSecuritySettings | null>(null);
  const [apps, setApps] = useState<LockedApp[]>([]);
  const [newTrigger, setNewTrigger] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadAll = useCallback(async () => {
    try {
      const [status, uiSettings, lockedApps] = await Promise.all([
        tauriApi.getStreamGuardStatus(),
        tauriApi.getSettings(),
        tauriApi.listLockedApps(),
      ]);
      setSgStatus(status);
      setSettings(uiSettings);
      setApps(lockedApps);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void loadAll();
    const unlisten = tauriEvents.onStreamGuardChanged((next) => {
      setSgStatus(next);
    });
    return () => {
      void unlisten.then((fn) => fn());
    };
  }, [loadAll]);

  const config: StreamGuardConfig =
    sgStatus?.config ?? settings?.stream_guard ?? DEFAULT_SG_CONFIG;

  const saveConfig = async (nextConfig: StreamGuardConfig) => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const baseSettings = settings ?? (await tauriApi.getSettings());
      const nextSettings: UiAndSecuritySettings = {
        ...baseSettings,
        stream_guard: nextConfig,
      };
      await withAdminAuth((auth) =>
        tauriApi.updateSettings(auth, nextSettings)
      );
      setSettings(nextSettings);
      const refreshed = await tauriApi.getStreamGuardStatus();
      setSgStatus(refreshed);
      setNotice(
        isFa ? "تنظیمات سپر استریم ذخیره شد." : "Stream Guard settings saved."
      );
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleManualToggle = async (nextArmed: boolean) => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      if (nextArmed) {
        const res = await tauriApi.setStreamGuardManual(null, true);
        setSgStatus(res);
      } else {
        const res = await withAdminAuth((auth) =>
          tauriApi.setStreamGuardManual(auth, false)
        );
        setSgStatus(res);
      }
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  };

  const handlePanicVeil = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await tauriApi.triggerPanicVeil();
      setSgStatus(res);
      setNotice(
        isFa
          ? "حالت اضطراری Panic Veil فعال شد؛ تمام پنجره‌های حساس مخفی و قفل شدند."
          : "Panic Veil activated — sensitive windows are now hidden and locked."
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleAppStreamSensitive = async (
    app: LockedApp,
    sensitive: boolean
  ) => {
    setError(null);
    try {
      const updated: LockedApp = { ...app, stream_sensitive: sensitive };
      await withAdminAuth((auth) => tauriApi.upsertLockedApp(auth, updated));
      setApps((prev) =>
        prev.map((item) => (item.id === app.id ? updated : item))
      );
      const nextSg = await tauriApi.getStreamGuardStatus().catch(() => null);
      if (nextSg) setSgStatus(nextSg);
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleAddTrigger = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = newTrigger.trim().toLowerCase();
    if (!raw) return;
    const cleaned = raw.includes(".") ? raw : `${raw}.exe`;
    if (config.auto_arm_triggers.some((t) => t.toLowerCase() === cleaned)) {
      setNewTrigger("");
      return;
    }
    setNewTrigger("");
    await saveConfig({
      ...config,
      auto_arm_triggers: [...config.auto_arm_triggers, cleaned],
    });
  };

  const handleRemoveTrigger = async (name: string) => {
    await saveConfig({
      ...config,
      auto_arm_triggers: config.auto_arm_triggers.filter((t) => t !== name),
    });
  };

  return (
    <div className="flex flex-col gap-5">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0 flex-1">
          <h1 className="fluent-page-title">
            {isFa ? "سپر استریم و اشتراک‌گذاری صفحه" : "Stream Guard"}
          </h1>
          <p className="text-[13px] mt-1" style={{ color: "var(--text-muted)" }}>
            {isFa
              ? "حفاظت خودکار از چت‌ها، مرورگر شخصی و رمزها هنگام جلسات Zoom / Teams / Discord یا استریم OBS — بدون تزریق DLL و بدون هشدار آنتی‌ویروس."
              : "Automatically shield private chats, personal browsers, and credentials during Zoom, Teams, Discord, or OBS sessions — zero DLL injection, AV-clean."}
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handlePanicVeil()}
          disabled={busy}
          className="wl-btn-primary wl-transition px-4 py-1.5 shrink-0 cursor-pointer"
        >
          <ShieldAlert className="w-4 h-4" />
          <span>{isFa ? "فعال‌سازی آنی Panic Veil" : "Trigger Panic Veil"}</span>
        </button>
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

      {sgStatus?.armed ? (
        <FluentInfoBar
          severity="info"
          title={isFa ? "سپر استریم فعال است" : "Stream Guard is armed"}
          message={
            sgStatus.detected_triggers.length > 0
              ? isFa
                ? `فعال‌شده توسط: ${sgStatus.detected_triggers.join("، ")} — ${sgStatus.protected_app_count} برنامه حساس تحت محافظت است.`
                : `Triggered by: ${sgStatus.detected_triggers.join(", ")} — ${sgStatus.protected_app_count} private apps shielded.`
              : isFa
                ? `فعال‌شده به صورت دستی — ${sgStatus.protected_app_count} برنامه حساس تحت محافظت است.`
                : `Manually armed — ${sgStatus.protected_app_count} private apps shielded.`
          }
        />
      ) : (
        <FluentInfoBar
          severity="info"
          message={
            isFa
              ? "پنجره قفل WinLock با فناوری WDA_EXCLUDEFROMCAPTURE در ضبط صفحه و اشتراک‌گذاری کاملاً نامرئی است."
              : "WinLock's lock overlay enforces WDA_EXCLUDEFROMCAPTURE so authentication prompts never appear in screen shares or recordings."
          }
        />
      )}

      <FluentSection
        title={isFa ? "کنترل‌های محافظت" : "Protection controls"}
      >
        <SettingsCard
          icon={<MonitorOff className="w-5 h-5" />}
          title={isFa ? "وضعیت دستی سپر استریم" : "Manual Stream Guard"}
          description={
            isFa
              ? "فعال‌سازی آنی با یک کلیک؛ غیرفعال‌سازی نیازمند احراز هویت اصلی است."
              : "Arm instantly with one click; disarming requires master authentication."
          }
          action={
            <FluentToggle
              checked={sgStatus?.manual_override ?? false}
              disabled={busy}
              onChange={(next) => void handleManualToggle(next)}
              ariaLabel="Manual Stream Guard"
            />
          }
        />

        <SettingsCard
          icon={<Radio className="w-5 h-5" />}
          title={
            isFa
              ? "فعال‌سازی خودکار هنگام شروع جلسه یا استریم (توصیه‌شده)"
              : "Auto-arm when sharing or streaming (recommended)"
          }
          description={
            isFa
              ? "به محض اجرای OBS، Zoom، Microsoft Teams، Discord یا Slack سپر استریم به طور خودکار فعال می‌شود."
              : "Automatically arms Stream Guard whenever OBS, Zoom, Teams, Discord, or Slack is running."
          }
          action={
            <FluentToggle
              checked={config.enabled}
              disabled={busy}
              onChange={(next) => void saveConfig({ ...config, enabled: next })}
              ariaLabel="Auto-arm Stream Guard"
            />
          }
        />

        <SettingsCard
          icon={<EyeOff className="w-5 h-5" />}
          title={
            isFa
              ? "مخفی‌سازی و قفل فوری پنجره‌های حساس"
              : "Hide and lock sensitive windows on arm"
          }
          description={
            isFa
              ? "پنجره‌های برنامه‌های حساس را بلافاصله مخفی و معلق می‌کند تا هنگام Alt+Tab لو نروند."
              : "Immediately hides and suspends tagged private apps so they cannot leak during Alt+Tab."
          }
          action={
            <FluentToggle
              checked={config.hide_windows_on_arm}
              disabled={busy}
              onChange={(next) =>
                void saveConfig({ ...config, hide_windows_on_arm: next })
              }
              ariaLabel="Hide windows on arm"
            />
          }
        />

        <SettingsCard
          icon={<BellOff className="w-5 h-5" />}
          title={
            isFa
              ? "بی‌صدا کردن اعلان‌های Toast ویندوز"
              : "Suppress Windows toast notifications while armed"
          }
          description={
            isFa
              ? "از نمایش پیش‌نمایش پیام‌ها در گوشه صفحه جلوگیری کرده و پس از اتمام جلسه حالت قبلی را برمی‌گرداند."
              : "Blocks corner notification popups while sharing and cleanly restores your Windows setting afterward."
          }
          action={
            <FluentToggle
              checked={config.suppress_notifications}
              disabled={busy}
              onChange={(next) =>
                void saveConfig({ ...config, suppress_notifications: next })
              }
              ariaLabel="Suppress notifications"
            />
          }
        />

        <SettingsCard
          icon={<Keyboard className="w-5 h-5" />}
          title={isFa ? "کلید میانبر اضطراری Panic Veil" : "Panic Veil global hotkey"}
          description={
            isFa
              ? "در هر لحظه با فشردن این میانبر سراسری، تمام پنجره‌های حساس در یک لحظه مخفی و قفل می‌شوند."
              : "Press this global shortcut anytime to instantly hide and lock all stream-sensitive apps."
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
              {config.panic_hotkey || "Ctrl+Shift+H"}
            </kbd>
          }
        />
      </FluentSection>

      <FluentSection
        title={isFa ? "برنامه‌های حساس در اشتراک‌گذاری صفحه" : "Stream-sensitive applications"}
      >
        {apps.length === 0 ? (
          <FluentInfoBar
            severity="info"
            message={
              isFa
                ? "هنوز برنامه‌ای در بخش «برنامه‌ها» قفل نشده است. اگر برنامه‌ای را تگ نکنید، سپر استریم همه برنامه‌های قفل‌شده شما را پوشش می‌دهد."
                : "No locked apps configured yet. Add apps in Apps & rules, then tag private apps here (if none are tagged, all locked apps are shielded)."
            }
          />
        ) : (
          apps.map((app) => (
            <SettingsCard
              key={app.id}
              icon={
                app.icon_data_uri ? (
                  <img
                    src={app.icon_data_uri}
                    alt=""
                    className="w-5 h-5 rounded-[3px] object-contain"
                  />
                ) : (
                  <MonitorOff className="w-4 h-4" />
                )
              }
              title={app.display_name}
              description={app.exe_name}
              action={
                <FluentToggle
                  checked={Boolean(app.stream_sensitive)}
                  onChange={(next) =>
                    void handleToggleAppStreamSensitive(app, next)
                  }
                  ariaLabel={`Stream sensitive ${app.display_name}`}
                />
              }
            />
          ))
        )}
      </FluentSection>

      <FluentSection
        title={isFa ? "برنامه‌های محرک تشخیص خودکار" : "Auto-arm trigger applications"}
      >
        <SettingsExpander
          icon={<Radio className="w-5 h-5" />}
          title={
            isFa
              ? `لیست فرآیندهای محرک (${config.auto_arm_triggers.length})`
              : `Trigger executables (${config.auto_arm_triggers.length})`
          }
          description={
            isFa
              ? "اجرای هر یک از این فایل‌ها به طور خودکار سپر استریم را مسلح می‌کند."
              : "Running any of these executables automatically arms Stream Guard."
          }
        >
          <div className="p-4 flex flex-col gap-3">
            <div className="flex flex-wrap gap-2">
              {config.auto_arm_triggers.map((trig) => (
                <span
                  key={trig}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] border text-[12.5px] font-mono"
                  style={{
                    backgroundColor: "var(--bg-control)",
                    borderColor: "var(--border-subtle)",
                    color: "var(--text-primary)",
                  }}
                >
                  <span>{trig}</span>
                  <button
                    type="button"
                    onClick={() => void handleRemoveTrigger(trig)}
                    className="hover:text-[var(--danger)] cursor-pointer"
                    aria-label={`Remove ${trig}`}
                  >
                    <X className="w-3 h-3" />
                  </button>
                </span>
              ))}
            </div>

            <form onSubmit={handleAddTrigger} className="flex gap-2 max-w-md">
              <input
                type="text"
                value={newTrigger}
                onChange={(e) => setNewTrigger(e.target.value)}
                placeholder="e.g. twitchstudio.exe"
                className="wl-input flex-1 px-3 py-1.5"
              />
              <button
                type="submit"
                disabled={!newTrigger.trim() || busy}
                className="wl-btn-secondary wl-transition px-3 py-1.5 inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Plus className="w-4 h-4" />
                <span>{isFa ? "افزودن" : "Add"}</span>
              </button>
            </form>
          </div>
        </SettingsExpander>
      </FluentSection>
    </div>
  );
};
