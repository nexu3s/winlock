import React, { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  HardDrive,
  Laptop,
  Lock,
  Plus,
  ShieldAlert,
  Unlock,
  UserCheck,
  Wrench,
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
  BitLockerStatus,
  RepairModeConfig,
  RepairModePreset,
  RepairModeStatus,
} from "../types/ipc";

const PRESET_ALLOWLISTS: Record<RepairModePreset, string[]> = {
  repair_diagnostic: [
    "notepad.exe",
    "calc.exe",
    "calculatorapp.exe",
    "dxdiag.exe",
    "msinfo32.exe",
    "snippingtool.exe",
  ],
  guest_lend: [
    "msedge.exe",
    "chrome.exe",
    "calc.exe",
    "calculatorapp.exe",
    "notepad.exe",
  ],
  custom: ["notepad.exe"],
};

export const RepairMode: React.FC = () => {
  const { language } = usePreferences();
  const isFa = language === "fa";
  const { withAdminAuth } = useAdminAuth();

  const [status, setStatus] = useState<RepairModeStatus | null>(null);
  const [bitlocker, setBitlocker] = useState<BitLockerStatus>("unknown");
  const [draftConfig, setDraftConfig] = useState<RepairModeConfig>({
    preset: "repair_diagnostic",
    allowed_exe_names: PRESET_ALLOWLISTS.repair_diagnostic,
    block_system_tools: true,
  });
  const [newAllowed, setNewAllowed] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadData = useCallback(async () => {
    try {
      const [rmStatus, blStatus] = await Promise.all([
        tauriApi.getRepairModeStatus(),
        tauriApi.checkBitLockerStatus().catch(() => "unknown" as BitLockerStatus),
      ]);
      setStatus(rmStatus);
      setDraftConfig(rmStatus.config);
      setBitlocker(blStatus);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void loadData();
    const unlisten = tauriEvents.onRepairModeChanged((next) => {
      setStatus(next);
    });
    return () => {
      void unlisten.then((fn) => fn());
    };
  }, [loadData]);

  const handleSelectPreset = (preset: RepairModePreset) => {
    setDraftConfig((prev) => ({
      ...prev,
      preset,
      allowed_exe_names:
        preset === "custom"
          ? prev.allowed_exe_names
          : [...PRESET_ALLOWLISTS[preset]],
    }));
  };

  const handleAddAllowed = (e: React.FormEvent) => {
    e.preventDefault();
    const raw = newAllowed.trim().toLowerCase();
    if (!raw) return;
    const cleaned = raw.includes(".") ? raw : `${raw}.exe`;
    if (draftConfig.allowed_exe_names.some((a) => a.toLowerCase() === cleaned)) {
      setNewAllowed("");
      return;
    }
    setNewAllowed("");
    setDraftConfig((prev) => ({
      ...prev,
      preset: "custom",
      allowed_exe_names: [...prev.allowed_exe_names, cleaned],
    }));
  };

  const handleRemoveAllowed = (name: string) => {
    setDraftConfig((prev) => ({
      ...prev,
      preset: "custom",
      allowed_exe_names: prev.allowed_exe_names.filter((a) => a !== name),
    }));
  };

  const handleEnable = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await withAdminAuth((auth) =>
        tauriApi.enableRepairMode(auth, draftConfig)
      );
      setStatus(res);
      setNotice(
        isFa
          ? "حالت تعمیرگاه / امانت فعال شد. فقط برنامه‌های لیست سفید اجازه اجرا دارند."
          : "Repair / Lend Mode is now active. Only allowlisted applications can launch."
      );
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleDisable = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await withAdminAuth((auth) =>
        tauriApi.disableRepairMode(auth)
      );
      setStatus(res);
      setNotice(
        isFa
          ? "حالت تعمیرگاه غیرفعال شد و گزارش فعالیت غیاب شما آماده است."
          : "Repair / Lend Mode disabled — your session activity report is ready below."
      );
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  };

  const isActive = status?.active ?? false;
  const lastReport = status?.last_report ?? null;

  return (
    <div className="flex flex-col gap-5">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0 flex-1">
          <h1 className="fluent-page-title">
            {isFa ? "حالت تعمیرگاه و امانت دادن لپ‌تاپ" : "Repair & guest mode"}
          </h1>
          <p className="text-[13px] mt-1" style={{ color: "var(--text-muted)" }}>
            {isFa
              ? "پیش از سپردن لپ‌تاپ به تعمیرکار یا امانت دادن به دیگران، کل برنامه‌های شخصی و ابزارهای سیستمی را با یک کلیک در حالت لیست سفید (Allowlist) قفل کنید."
              : "Hand your laptop to a repair technician, friend, or coworker safely — lock every personal app except a strict diagnostic or guest allowlist."}
          </p>
        </div>

        {isActive ? (
          <button
            type="button"
            onClick={() => void handleDisable()}
            disabled={busy}
            className="wl-btn-primary wl-transition px-4 py-1.5 shrink-0 cursor-pointer"
          >
            <Unlock className="w-4 h-4" />
            <span>
              {isFa ? "خروج از حالت تعمیرگاه" : "Exit Repair / Guest Mode"}
            </span>
          </button>
        ) : (
          <button
            type="button"
            onClick={() => void handleEnable()}
            disabled={busy}
            className="wl-btn-primary wl-transition px-4 py-1.5 shrink-0 cursor-pointer"
          >
            <Lock className="w-4 h-4" />
            <span>
              {isFa ? "فعال‌سازی با یک کلیک" : "Enable Repair / Guest Mode"}
            </span>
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

      {/* Live Active Mode Banner */}
      {isActive && status && (
        <FluentInfoBar
          severity="warning"
          title={
            isFa ? "حالت محدودسازی سخت‌گیرانه فعال است" : "Allowlist lockdown is active"
          }
          message={
            isFa
              ? `تا این لحظه ${status.blocked_attempts_count} تلاش غیرمجاز برای باز کردن برنامه مسدود و ثبت شده است.`
              : `${status.blocked_attempts_count} unauthorized app launch attempts have been blocked and logged so far.`
          }
        />
      )}

      {/* BitLocker Pre-Flight Check */}
      {bitlocker === "protected" ? (
        <FluentInfoBar
          severity="success"
          title={isFa ? "رمزنگاری دیسک BitLocker فعال است" : "BitLocker disk encryption detected"}
          message={
            isFa
              ? "داده‌های آفلاین درایو شما در برابر خارج‌کردن هارد محافظت می‌شوند."
              : "Your OS drive appears encrypted against offline physical SSD removal."
          }
        />
      ) : (
        <FluentInfoBar
          severity="warning"
          title={
            isFa
              ? "بررسی پیش‌ازتحویل BitLocker"
              : "Pre-flight check: BitLocker status"
          }
          message={
            isFa
              ? "اگر لپ‌تاپ را برای تعمیر سخت‌افزاری تحویل می‌دهید، روشن بودن BitLocker / Device Encryption را در تنظیمات ویندوز بررسی کنید."
              : "BitLocker encryption could not be confirmed as active. Before leaving your PC at a repair shop, verify Windows Device Encryption is enabled."
          }
        />
      )}

      {/* Post-Session "While You Were Away" Report */}
      {!isActive && lastReport && (
        <FluentSection
          title={
            isFa
              ? "گزارش آخرین نشست (در غیاب شما چه گذشت؟)"
              : "Last session report (While you were away)"
          }
        >
          <SettingsExpander
            defaultExpanded
            icon={
              lastReport.blocked_attempts.length > 0 ? (
                <ShieldAlert className="w-5 h-5" />
              ) : (
                <CheckCircle2 className="w-5 h-5" />
              )
            }
            title={
              lastReport.blocked_attempts.length > 0
                ? isFa
                  ? `${lastReport.blocked_attempts.length} تلاش غیرمجاز مسدود شد`
                  : `${lastReport.blocked_attempts.length} unauthorized launch attempt(s) blocked`
                : isFa
                  ? "هیچ تلاش غیرمجازی ثبت نشد"
                  : "Clean session — zero unauthorized app attempts"
            }
            description={`${new Date(lastReport.started_at).toLocaleString()} → ${new Date(lastReport.ended_at).toLocaleString()}`}
          >
            {lastReport.blocked_attempts.length === 0 ? (
              <div
                className="p-4 text-[13px]"
                style={{ color: "var(--text-muted)" }}
              >
                {isFa
                  ? "در طول مدت فعال بودن حالت تعمیرگاه/امانت، هیچ تلاشی برای باز کردن برنامه‌های شخصی شما انجام نشد."
                  : "No attempts to open disallowed applications were recorded during this session."}
              </div>
            ) : (
              lastReport.blocked_attempts.map((attempt, idx) => (
                <div
                  key={idx}
                  className="px-4 py-2.5 flex items-center justify-between gap-4 text-[13px]"
                  style={{ borderColor: "var(--border-divider)" }}
                >
                  <div className="min-w-0">
                    <div
                      className="font-medium font-mono"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {attempt.exe_name}
                    </div>
                    {attempt.image_path && (
                      <div
                        className="text-[11.5px] truncate"
                        style={{ color: "var(--text-muted)" }}
                      >
                        {attempt.image_path}
                      </div>
                    )}
                  </div>
                  <span
                    className="text-[12px] shrink-0 tabular-nums"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {new Date(attempt.timestamp).toLocaleTimeString()}
                  </span>
                </div>
              ))
            )}
          </SettingsExpander>
        </FluentSection>
      )}

      {/* Preset Selection */}
      <FluentSection title={isFa ? "انتخاب پروفایل محدودسازی" : "Choose lockdown preset"}>
        {(
          [
            {
              id: "repair_diagnostic" as RepairModePreset,
              icon: <Wrench className="w-5 h-5" />,
              title: isFa
                ? "حالت تعمیرگاه (تست سخت‌افزار)"
                : "Repair diagnostic (recommended for repair shops)",
              desc: isFa
                ? "فقط Notepad، ماشین‌حساب، DxDiag، اطلاعات سیستم و ابزار اسکرین‌شات مجازند؛ کل مرورگرها و اپ‌های شخصی مسدود می‌شوند."
                : "Allows only diagnostic basics (Notepad, Calculator, DxDiag, msinfo32). Blocks all browsers, chats, and personal apps.",
            },
            {
              id: "guest_lend" as RepairModePreset,
              icon: <UserCheck className="w-5 h-5" />,
              title: isFa
                ? "حالت مهمان / امانت دادن به دوست"
                : "Guest / Lend my PC",
              desc: isFa
                ? "اجازه استفاده محدود از مرورگر، ماشین‌حساب و Notepad را می‌دهد و باقی برنامه‌های شخصی و تنظیمات را قفل می‌کند."
                : "Permits quick web browsing and basic utilities while blocking all other personal apps and system tools.",
            },
            {
              id: "custom" as RepairModePreset,
              icon: <Laptop className="w-5 h-5" />,
              title: isFa ? "لیست سفید سفارشی" : "Custom allowlist",
              desc: isFa
                ? "فقط فایل‌های اجرایی که خودتان در لیست زیر تعیین می‌کنید اجازه اجرا خواهند داشت."
                : "Only executables explicitly listed in your allowlist below are permitted to run.",
            },
          ] as const
        ).map((preset) => {
          const selected = draftConfig.preset === preset.id;
          return (
            <SettingsCard
              key={preset.id}
              icon={preset.icon}
              title={preset.title}
              description={preset.desc}
              disabled={isActive}
              onClick={() => handleSelectPreset(preset.id)}
              action={
                <span
                  className="w-5 h-5 rounded-full border-2 flex items-center justify-center shrink-0"
                  style={{
                    borderColor: selected
                      ? "var(--accent)"
                      : "var(--border-input-bottom)",
                  }}
                >
                  {selected && (
                    <span
                      className="w-2.5 h-2.5 rounded-full"
                      style={{ backgroundColor: "var(--accent)" }}
                    />
                  )}
                </span>
              }
            />
          );
        })}
      </FluentSection>

      {/* Hardening & Allowlist */}
      <FluentSection
        title={isFa ? "سخت‌سازی و لیست سفید برنامه‌های مجاز" : "Hardening & allowed apps"}
      >
        <SettingsCard
          icon={<HardDrive className="w-5 h-5" />}
          title={
            isFa
              ? "مسدودسازی ابزارهای سیستمی و ادمین"
              : "Block system & administrative tools"
          }
          description={
            isFa
              ? "اجرای Task Manager، Registry Editor، Command Prompt، PowerShell و Settings را در طول نشست مسدود می‌کند."
              : "Blocks Task Manager, Registry Editor, Command Prompt, PowerShell, Control Panel, and Windows Settings."
          }
          action={
            <FluentToggle
              checked={draftConfig.block_system_tools}
              disabled={isActive}
              onChange={(next) =>
                setDraftConfig((prev) => ({
                  ...prev,
                  block_system_tools: next,
                }))
              }
              ariaLabel="Block system tools"
            />
          }
        />

        <SettingsExpander
          defaultExpanded
          icon={<CheckCircle2 className="w-5 h-5" />}
          title={
            isFa
              ? `برنامه‌های مجاز در لیست سفید (${draftConfig.allowed_exe_names.length})`
              : `Allowed executables (${draftConfig.allowed_exe_names.length})`
          }
          description={
            isFa
              ? "هر برنامه دیگری غیر از این لیست در زمان فعال بودن حالت تعمیرگاه بلافاصله مسدود و گزارش می‌شود."
              : "Any user application not listed here is automatically blocked and logged."
          }
        >
          <div className="p-4 flex flex-col gap-3">
            <div className="flex flex-wrap gap-2">
              {draftConfig.allowed_exe_names.map((exe) => (
                <span
                  key={exe}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] border text-[12.5px] font-mono"
                  style={{
                    backgroundColor: "var(--bg-control)",
                    borderColor: "var(--border-subtle)",
                    color: "var(--text-primary)",
                  }}
                >
                  <span>{exe}</span>
                  {!isActive && (
                    <button
                      type="button"
                      onClick={() => handleRemoveAllowed(exe)}
                      className="hover:text-[var(--danger)] cursor-pointer"
                      aria-label={`Remove ${exe}`}
                    >
                      <X className="w-3 h-3" />
                    </button>
                  )}
                </span>
              ))}
            </div>

            {!isActive && (
              <form onSubmit={handleAddAllowed} className="flex gap-2 max-w-md">
                <input
                  type="text"
                  value={newAllowed}
                  onChange={(e) => setNewAllowed(e.target.value)}
                  placeholder="e.g. furmark.exe"
                  className="wl-input flex-1 px-3 py-1.5"
                />
                <button
                  type="submit"
                  disabled={!newAllowed.trim()}
                  className="wl-btn-secondary wl-transition px-3 py-1.5 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Plus className="w-4 h-4" />
                  <span>{isFa ? "افزودن" : "Add"}</span>
                </button>
              </form>
            )}
          </div>
        </SettingsExpander>
      </FluentSection>
    </div>
  );
};
