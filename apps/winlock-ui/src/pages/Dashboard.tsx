import React, { useEffect, useState } from "react";
import {
  AppWindow,
  Layers,
  Lock,
  MonitorOff,
  Pause,
  Play,
  Plus,
  ShieldCheck,
  Trash2,
  Wrench,
} from "lucide-react";
import { tauriApi } from "../api/tauri";
import winlockLogo from "../assets/winlock-logo.png";
import { AuthPromptModal } from "../components/AuthPromptModal";
import {
  FluentHeroHeader,
  FluentInfoBar,
  FluentSection,
  SettingsCard,
} from "../components/fluent";
import type { NavPage } from "../components/Sidebar";
import { AuthCancelledError, useAdminAuth } from "../context/AdminAuthContext";
import { usePreferences } from "../i18n";
import type {
  AppGroup,
  AuthProof,
  LockedApp,
  Profile,
  SecurityConfigSnapshot,
  ServiceStatus,
} from "../types/ipc";

interface DashboardProps {
  status: ServiceStatus | null;
  onNavigate: (page: NavPage) => void;
  onRefreshStatus: () => void;
  externalPauseOpen: boolean;
  onClearExternalPause: () => void;
}

export const Dashboard: React.FC<DashboardProps> = ({
  status,
  onNavigate,
  onRefreshStatus,
  externalPauseOpen,
  onClearExternalPause,
}) => {
  const { t, language } = usePreferences();
  const isFa = language === "fa";
  const { withAdminAuth, setAdminToken } = useAdminAuth();

  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [groups, setGroups] = useState<AppGroup[]>([]);
  const [apps, setApps] = useState<LockedApp[]>([]);
  const [secConfig, setSecConfig] = useState<SecurityConfigSnapshot | null>(
    null
  );
  const [error, setError] = useState<string | null>(null);

  const [pauseModalOpen, setPauseModalOpen] = useState(false);
  const [pauseDuration, setPauseDuration] = useState<number | null>(300);
  const [pauseAuthOpen, setPauseAuthOpen] = useState(false);

  const [editingProfile, setEditingProfile] = useState<Profile | null>(null);

  const loadData = async () => {
    try {
      const [p, g, a, s] = await Promise.all([
        tauriApi.listProfiles(),
        tauriApi.listGroups(),
        tauriApi.listLockedApps(),
        tauriApi.getSecurityConfig(),
      ]);
      setProfiles(p);
      setGroups(g);
      setApps(a);
      setSecConfig(s);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  useEffect(() => {
    void loadData();
  }, [status?.active_profile_id, status?.locked_app_count]);

  useEffect(() => {
    if (externalPauseOpen) {
      setPauseModalOpen(true);
      onClearExternalPause();
    }
  }, [externalPauseOpen, onClearExternalPause]);

  const handleQuickLockAll = async () => {
    setError(null);
    try {
      await tauriApi.lockAllNow();
      onRefreshStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleResume = async () => {
    setError(null);
    try {
      await withAdminAuth((auth) => tauriApi.resumeProtection(auth));
      onRefreshStatus();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handlePauseAuthenticated = async (proof: AuthProof) => {
    setPauseAuthOpen(false);
    setPauseModalOpen(false);
    setError(null);
    if (proof.proof_kind === "admin_token") {
      setAdminToken(proof.token);
    }
    try {
      await tauriApi.pauseProtection(proof, pauseDuration);
      onRefreshStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleActivateProfile = async (profileId: string) => {
    setError(null);
    try {
      await withAdminAuth((auth) => tauriApi.setActiveProfile(auth, profileId));
      await loadData();
      onRefreshStatus();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingProfile || !editingProfile.name.trim()) return;
    const payload: Profile = {
      ...editingProfile,
      name: editingProfile.name.trim(),
    };
    setError(null);
    try {
      await withAdminAuth((auth) => tauriApi.upsertProfile(auth, payload));
      setEditingProfile(null);
      await loadData();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleDeleteProfile = async (profileId: string) => {
    setError(null);
    try {
      await withAdminAuth((auth) => tauriApi.removeProfile(auth, profileId));
      await loadData();
      onRefreshStatus();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const isActive = status?.protection_active ?? false;
  const isRepair = status?.repair_mode_active ?? false;
  const isStreamArmed = status?.stream_guard_armed ?? false;
  const lockedCount = status?.locked_app_count ?? apps.length;
  const sessionCount = status?.active_session_count ?? 0;

  return (
    <div className="flex flex-col gap-5">
      <h1 className="fluent-page-title">
        {isFa ? "خانه" : "Home"}
      </h1>

      {/* Authentic Windows 11 Settings Hero Header */}
      <FluentHeroHeader
        icon={
          <img
            src={winlockLogo}
            alt="WinLock"
            className="w-11 h-11 object-contain"
          />
        }
        title={
          isRepair
            ? isFa
              ? "حالت تعمیرگاه فعال است"
              : "Repair & guest lockdown active"
            : isActive
              ? isFa
                ? "محافظت WinLock فعال است"
                : "WinLock protection active"
              : isFa
                ? "محافظت متوقف شده است"
                : "Protection paused"
        }
        subtitle={
          status?.monitor_backend === "etw_kernel_process"
            ? isFa
              ? "سرویس رسمی ویندوز (LocalSystem · ETW کرنل · محافظت کامل از برنامه‌های ادمین)"
              : "Production Windows Service (LocalSystem · Kernel ETW · Admin apps protected)"
            : status?.monitor_backend
              ? isFa
                ? `موتور نظارت زنده: ${status.monitor_backend}`
                : `Real-time guard engine: ${status.monitor_backend}`
              : isFa
                ? "در انتظار اتصال به سرویس پس‌زمینه..."
                : "Waiting for background guard service..."
        }
        badge={
          <span
            className="px-2 py-0.5 rounded-[4px] text-[11.5px] font-medium"
            style={{
              backgroundColor: isActive
                ? "var(--success-tint)"
                : "var(--warning-tint)",
              color: isActive ? "var(--success-text)" : "var(--warning-text)",
            }}
          >
            {isActive
              ? isFa
                ? "محافظت‌شده"
                : "Protected"
              : isFa
                ? "متوقف"
                : "Paused"}
          </span>
        }
        stats={[
          {
            icon: <AppWindow className="w-4 h-4" />,
            label: isFa ? "برنامه‌های قفل‌شده" : "Locked apps",
            value: String(lockedCount),
            onClick: () => onNavigate("apps"),
          },
          {
            icon: <MonitorOff className="w-4 h-4" />,
            label: isFa ? "سپر استریم" : "Stream Guard",
            value: isStreamArmed
              ? isFa
                ? "مسلح"
                : "Armed"
              : isFa
                ? "آماده‌باش"
                : "Standby",
            onClick: () => onNavigate("stream_guard"),
          },
          {
            icon: <ShieldCheck className="w-4 h-4" />,
            label: isFa ? "نشست‌های باز" : "Active unlocks",
            value: String(sessionCount),
          },
        ]}
      />

      {error && (
        <FluentInfoBar
          severity="error"
          message={error}
          onDismiss={() => setError(null)}
        />
      )}

      {!isActive && status?.initialized && (
        <FluentInfoBar
          severity="warning"
          title={isFa ? "محافظت موقتاً متوقف است" : "Protection is paused"}
          message={
            status.paused_until
              ? isFa
                ? `تا ساعت ${new Date(status.paused_until).toLocaleTimeString()} متوقف می‌ماند.`
                : `Paused until ${new Date(status.paused_until).toLocaleTimeString()}.`
              : isFa
                ? "تا زمان فعال‌سازی مجدد، برنامه‌ها قفل نمی‌شوند."
                : "Apps will not be intercepted until you resume protection."
          }
          action={
            <button
              type="button"
              onClick={() => void handleResume()}
              className="wl-btn-primary wl-transition px-3 py-1 text-[12.5px] inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{t.dashboard.resumeProtection}</span>
            </button>
          }
        />
      )}

      {status?.monitor_backend === "dev_fallback_wmi_polling" && (
        <FluentInfoBar
          severity="info"
          title={isFa ? "حالت توسعه (--dev):" : "Dev mode (--dev):"}
          message={
            isFa
              ? "برنامه‌های عادی با سرعت ۲۰ میلی‌ثانیه قفل می‌شوند؛ اما قفل کردن برنامه‌های نیازمند دسترسی Administrator (مثل 3uTools) فقط با نصب سرویس ویندوز LocalSystem امکان‌پذیر است."
              : "Standard apps lock via the 20ms watcher; locking Administrator/UAC apps (such as 3uTools) requires installing the LocalSystem Windows Service."
          }
        />
      )}

      {isRepair && (
        <FluentInfoBar
          severity="warning"
          title={isFa ? "حالت تعمیرگاه / امانت فعال است" : "Repair / Guest Mode is active"}
          message={
            isFa
              ? "فقط برنامه‌های لیست سفید اجازه اجرا دارند."
              : "Strict allowlist lockdown is active — all non-approved apps are blocked."
          }
          action={
            <button
              type="button"
              onClick={() => onNavigate("repair_mode")}
              className="wl-btn-secondary wl-transition px-3 py-1 text-[12.5px] cursor-pointer"
            >
              {isFa ? "مدیریت" : "Manage"}
            </button>
          }
        />
      )}

      {/* Quick Actions (SettingsCard rows matching Windows 11 Settings) */}
      <FluentSection
        title={isFa ? "اقدامات سریع و حالت‌های هوشمند" : "Protection & quick modes"}
      >
        <SettingsCard
          reserveChevronSpace
          icon={<Lock className="w-5 h-5" />}
          title={t.dashboard.quickLockAll}
          description={
            isFa
              ? "بستن تمام نشست‌های باز و قفل فوری همه برنامه‌های محافظت‌شده در حال اجرا"
              : "Invalidate all active unlock sessions and lock protected running apps immediately"
          }
          action={
            <button
              type="button"
              onClick={() => void handleQuickLockAll()}
              className="wl-btn-secondary wl-card-action-btn-sm wl-transition cursor-pointer"
            >
              {isFa ? "قفل فوری" : "Lock now"}
            </button>
          }
        />

        <SettingsCard
          icon={<MonitorOff className="w-5 h-5" />}
          title={isFa ? "سپر استریم و اشتراک‌گذاری صفحه" : "Stream Guard & Panic Veil"}
          description={
            isFa
              ? "قفل خودکار برنامه‌های حساس هنگام Zoom/Teams/OBS + میانبر فوری Ctrl+Shift+H"
              : "Auto-shield private apps during Zoom, Teams, Discord, or OBS + instant Ctrl+Shift+H Panic Veil"
          }
          chevron
          onClick={() => onNavigate("stream_guard")}
          action={
            <span
              className="px-2 py-0.5 rounded-[4px] text-[11.5px] font-medium"
              style={{
                backgroundColor: isStreamArmed
                  ? "var(--accent-tint)"
                  : "var(--bg-control)",
                color: isStreamArmed ? "var(--accent)" : "var(--text-muted)",
              }}
            >
              {isStreamArmed
                ? isFa
                  ? "مسلح"
                  : "Armed"
                : isFa
                  ? "آماده‌باش"
                  : "Standby"}
            </span>
          }
        />

        <SettingsCard
          icon={<Wrench className="w-5 h-5" />}
          title={isFa ? "حالت تعمیرگاه و امانت دادن لپ‌تاپ" : "Repair & guest mode"}
          description={
            isFa
              ? "قفل کامل تمام برنامه‌های شخصی با لیست سفید مجاز و گزارش فعالیت غیاب شما"
              : "1-click strict allowlist mode with BitLocker check and post-session blocked-attempt report"
          }
          chevron
          onClick={() => onNavigate("repair_mode")}
          action={
            <span
              className="px-2 py-0.5 rounded-[4px] text-[11.5px] font-medium"
              style={{
                backgroundColor: isRepair
                  ? "var(--warning-tint)"
                  : "var(--bg-control)",
                color: isRepair ? "var(--warning-text)" : "var(--text-muted)",
              }}
            >
              {isRepair ? (isFa ? "فعال" : "Active") : isFa ? "خاموش" : "Off"}
            </span>
          }
        />

        <SettingsCard
          reserveChevronSpace
          icon={isActive ? <Pause className="w-5 h-5" /> : <Play className="w-5 h-5" />}
          title={
            isActive
              ? t.dashboard.pauseProtection
              : t.dashboard.resumeProtection
          }
          description={
            isFa
              ? "توقف موقت محافظت (نیازمند تأیید رمز اصلی یا Windows Hello)"
              : "Temporarily pause interception for maintenance (requires master authentication)"
          }
          action={
            isActive ? (
              <button
                type="button"
                onClick={() => setPauseModalOpen(true)}
                className="wl-btn-secondary wl-card-action-btn-sm wl-transition cursor-pointer"
              >
                {isFa ? "توقف موقت" : "Pause"}
              </button>
            ) : (
              <button
                type="button"
                onClick={() => void handleResume()}
                className="wl-btn-primary wl-card-action-btn-sm wl-transition cursor-pointer"
              >
                {isFa ? "ادامه محافظت" : "Resume"}
              </button>
            )
          }
        />
      </FluentSection>

      {/* Context Profiles */}
      <FluentSection
        title={t.dashboard.profilesTitle}
        action={
          <button
            type="button"
            onClick={() =>
              setEditingProfile({
                id: `profile-${Date.now()}`,
                name: "",
                is_active: false,
                lock_all_groups: false,
                active_group_ids: [],
              })
            }
            className="wl-btn-secondary wl-transition px-3 py-1 text-[12.5px] inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{t.dashboard.createProfile}</span>
          </button>
        }
      >
        {profiles.map((prof) => {
          const isCurrent =
            prof.is_active || status?.active_profile_id === prof.id;
          return (
            <SettingsCard
              key={prof.id}
              icon={<Layers className="w-5 h-5" />}
              title={prof.name}
              description={
                prof.lock_all_groups
                  ? t.dashboard.profileLockAllGroups
                  : isFa
                    ? `${prof.active_group_ids.length} گروه انتخاب‌شده`
                    : `${prof.active_group_ids.length} active group(s)`
              }
              action={
                <div className="flex items-center gap-2">
                  {isCurrent ? (
                    <span
                      className="px-2.5 py-1 rounded-[4px] text-[12px] font-medium"
                      style={{
                        backgroundColor: "var(--accent-tint)",
                        color: "var(--accent)",
                      }}
                    >
                      {t.common.active}
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => void handleActivateProfile(prof.id)}
                      className="wl-btn-secondary wl-transition px-3 py-1 text-[12.5px] cursor-pointer"
                    >
                      {t.dashboard.activateProfile}
                    </button>
                  )}
                  {prof.id !== "default" && (
                    <button
                      type="button"
                      onClick={() => void handleDeleteProfile(prof.id)}
                      className="wl-transition p-1.5 rounded-[4px] hover:bg-[var(--danger-tint)] hover:text-[var(--danger)] cursor-pointer"
                      style={{ color: "var(--text-muted)" }}
                      aria-label={`Delete ${prof.name}`}
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  )}
                </div>
              }
            />
          );
        })}
      </FluentSection>

      {/* Pause Duration ContentDialog */}
      {pauseModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          style={{ backgroundColor: "var(--bg-smoke)" }}
        >
          <div
            className="w-full max-w-md rounded-[8px] border overflow-hidden"
            style={{
              backgroundColor: "var(--bg-dialog-body)",
              borderColor: "var(--border-subtle)",
              boxShadow: "var(--shadow-dialog)",
            }}
          >
            <div className="p-6 flex flex-col gap-4">
              <h3 className="text-[18px] font-semibold">
                {t.dashboard.pauseDurationLabel}
              </h3>
              <div className="grid grid-cols-2 gap-2">
                {[
                  { label: t.dashboard.pause5m, val: 300 },
                  { label: t.dashboard.pause15m, val: 900 },
                  { label: t.dashboard.pause60m, val: 3600 },
                  { label: t.dashboard.pauseIndefinite, val: null },
                ].map((opt) => (
                  <button
                    key={String(opt.val)}
                    type="button"
                    onClick={() => setPauseDuration(opt.val)}
                    className="wl-transition px-3 py-2 rounded-[4px] border text-[13px] cursor-pointer"
                    style={{
                      backgroundColor:
                        pauseDuration === opt.val
                          ? "var(--accent-tint)"
                          : "var(--bg-control)",
                      borderColor:
                        pauseDuration === opt.val
                          ? "var(--accent)"
                          : "var(--border-subtle)",
                      color:
                        pauseDuration === opt.val
                          ? "var(--accent)"
                          : "var(--text-primary)",
                    }}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
            <div
              className="px-6 py-4 border-t flex justify-end gap-2"
              style={{
                backgroundColor: "var(--bg-dialog)",
                borderColor: "var(--border-divider)",
              }}
            >
              <button
                type="button"
                onClick={() => setPauseModalOpen(false)}
                className="wl-btn-secondary px-4 py-1.5 cursor-pointer"
              >
                {t.common.cancel}
              </button>
              <button
                type="button"
                onClick={() => setPauseAuthOpen(true)}
                className="wl-btn-primary px-4 py-1.5 cursor-pointer"
              >
                {t.common.confirm}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* New / Edit Profile ContentDialog */}
      {editingProfile && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          style={{ backgroundColor: "var(--bg-smoke)" }}
        >
          <form
            onSubmit={handleSaveProfile}
            className="w-full max-w-md rounded-[8px] border overflow-hidden"
            style={{
              backgroundColor: "var(--bg-dialog-body)",
              borderColor: "var(--border-subtle)",
              boxShadow: "var(--shadow-dialog)",
            }}
          >
            <div className="p-6 flex flex-col gap-4">
              <h3 className="text-[18px] font-semibold">
                {t.dashboard.createProfile}
              </h3>
              <input
                type="text"
                required
                value={editingProfile.name}
                onChange={(e) =>
                  setEditingProfile({ ...editingProfile, name: e.target.value })
                }
                placeholder={t.dashboard.profileNameLabel}
                className="wl-input px-3 py-2"
              />
              <label className="flex items-center gap-2 text-[13.5px] cursor-pointer">
                <input
                  type="checkbox"
                  checked={editingProfile.lock_all_groups}
                  onChange={(e) =>
                    setEditingProfile({
                      ...editingProfile,
                      lock_all_groups: e.target.checked,
                    })
                  }
                />
                <span>{t.dashboard.profileLockAllGroups}</span>
              </label>

              {!editingProfile.lock_all_groups && groups.length > 0 && (
                <div className="flex flex-col gap-1.5 max-h-40 overflow-y-auto">
                  {groups.map((grp) => {
                    const checked = editingProfile.active_group_ids.includes(
                      grp.id
                    );
                    return (
                      <label
                        key={grp.id}
                        className="flex items-center gap-2 text-[13px] cursor-pointer"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) => {
                            const nextIds = e.target.checked
                              ? [...editingProfile.active_group_ids, grp.id]
                              : editingProfile.active_group_ids.filter(
                                  (id) => id !== grp.id
                                );
                            setEditingProfile({
                              ...editingProfile,
                              active_group_ids: nextIds,
                            });
                          }}
                        />
                        <span>{grp.name}</span>
                      </label>
                    );
                  })}
                </div>
              )}
            </div>
            <div
              className="px-6 py-4 border-t flex justify-end gap-2"
              style={{
                backgroundColor: "var(--bg-dialog)",
                borderColor: "var(--border-divider)",
              }}
            >
              <button
                type="button"
                onClick={() => setEditingProfile(null)}
                className="wl-btn-secondary px-4 py-1.5 cursor-pointer"
              >
                {t.common.cancel}
              </button>
              <button
                type="submit"
                className="wl-btn-primary px-4 py-1.5 cursor-pointer"
              >
                {t.common.save}
              </button>
            </div>
          </form>
        </div>
      )}

      <AuthPromptModal
        open={pauseAuthOpen}
        title={t.dashboard.pauseAuthTitle}
        description={t.dashboard.pauseAuthDesc}
        securityConfig={secConfig}
        helloAvailable={status?.hello_available ?? false}
        onCancel={() => setPauseAuthOpen(false)}
        onAuthenticated={handlePauseAuthenticated}
      />
    </div>
  );
};
