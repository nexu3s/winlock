import React, { useEffect, useState } from "react";
import {
  Fingerprint,
  Grid3X3,
  Hash,
  KeyRound,
  Lock,
  ShieldCheck,
} from "lucide-react";
import { tauriApi } from "../api/tauri";
import {
  FluentInfoBar,
  FluentSection,
  FluentToggle,
  SettingsCard,
  SettingsExpander,
  SettingsSubRow,
} from "../components/fluent";
import { PatternPad } from "../components/PatternPad";
import { RecoveryKeysModal } from "../components/RecoveryKeysModal";
import { AuthCancelledError, useAdminAuth } from "../context/AdminAuthContext";
import { usePreferences } from "../i18n";
import type {
  AuthProof,
  HelloAvailabilityDto,
  PatternGridSize,
  SecurityConfigSnapshot,
  TotpEnrollment,
  UiAndSecuritySettings,
} from "../types/ipc";

type PendingAction = (proof: AuthProof) => Promise<void>;

export const Security: React.FC = () => {
  const { t } = usePreferences();
  const { withAdminAuth } = useAdminAuth();
  const [config, setConfig] = useState<SecurityConfigSnapshot | null>(null);
  const [settings, setSettings] = useState<UiAndSecuritySettings | null>(null);
  const [helloAvail, setHelloAvail] = useState<HelloAvailabilityDto | null>(
    null
  );
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [newPin, setNewPin] = useState("");
  const [patternGrid, setPatternGrid] = useState<PatternGridSize>("grid3x3");
  const [patternNodes, setPatternNodes] = useState<number[]>([]);

  const [totpEnrollment, setTotpEnrollment] = useState<TotpEnrollment | null>(
    null
  );
  const [totpConfirmCode, setTotpConfirmCode] = useState("");
  const [newRecoveryKeys, setNewRecoveryKeys] = useState<string[] | null>(null);

  const loadAll = async () => {
    try {
      const [cfg, st, hello] = await Promise.all([
        tauriApi.getSecurityConfig(),
        tauriApi.getSettings(),
        tauriApi.checkWindowsHelloAvailability(),
      ]);
      setConfig(cfg);
      setSettings(st);
      setPatternGrid(cfg.pattern_grid);
      setHelloAvail(hello);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const runProtected = async (action: PendingAction) => {
    setError(null);
    setNotice(null);
    try {
      await withAdminAuth(action);
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleUpdatePassword = (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword.length < 8 || newPassword.length > 256) {
      setError(t.onboarding.passwordTooShort);
      return;
    }
    if (newPassword !== confirmPassword) {
      setError(t.onboarding.passwordMismatch);
      return;
    }
    const pw = newPassword;
    void runProtected(async (proof) => {
      await tauriApi.updateAuthMethod(proof, { method: "password", value: pw });
      setNewPassword("");
      setConfirmPassword("");
      setNotice(t.security.updatePassword);
      await loadAll();
    });
  };

  const handleSavePin = (e: React.FormEvent) => {
    e.preventDefault();
    if (!/^\d{4,12}$/.test(newPin)) {
      setError(t.onboarding.pinInvalid);
      return;
    }
    const val = newPin;
    void runProtected(async (proof) => {
      await tauriApi.updateAuthMethod(proof, { method: "pin", value: val });
      setNewPin("");
      await loadAll();
    });
  };

  const handleRemovePin = () => {
    void runProtected(async (proof) => {
      await tauriApi.disableAuthMethod(proof, "pin");
      await loadAll();
    });
  };

  const handleTogglePinScramble = async (checked: boolean) => {
    if (!settings) return;
    const updated: UiAndSecuritySettings = {
      ...settings,
      pin_scramble: checked,
    };
    await runProtected(async (proof) => {
      await tauriApi.updateSettings(proof, updated);
      setSettings(updated);
      await loadAll();
    });
  };

  const handleSavePattern = () => {
    if (patternNodes.length < 4) {
      setError(t.onboarding.patternTooShort);
      return;
    }
    const grid = patternGrid;
    const nodes = [...patternNodes];
    void runProtected(async (proof) => {
      await tauriApi.updateAuthMethod(proof, {
        method: "pattern",
        grid,
        nodes,
      });
      setPatternNodes([]);
      await loadAll();
    });
  };

  const handleRemovePattern = () => {
    void runProtected(async (proof) => {
      await tauriApi.disableAuthMethod(proof, "pattern");
      await loadAll();
    });
  };

  const handleTogglePatternStealth = async (checked: boolean) => {
    if (!settings) return;
    const updated: UiAndSecuritySettings = {
      ...settings,
      pattern_stealth: checked,
    };
    await runProtected(async (proof) => {
      await tauriApi.updateSettings(proof, updated);
      setSettings(updated);
      await loadAll();
    });
  };

  const handleEnableHello = () => {
    void runProtected(async (proof) => {
      const res = await tauriApi.triggerWindowsHello(t.security.helloSection);
      if (res.status === "canceled") {
        return;
      }
      if (res.status !== "verified") {
        throw new Error(res.detail ?? t.overlay.invalidCredentials);
      }
      await tauriApi.updateAuthMethod(proof, {
        method: "windows_hello",
        ui_session_nonce: res.ui_session_nonce ?? "verified",
      });
      await loadAll();
    });
  };

  const handleDisableHello = () => {
    void runProtected(async (proof) => {
      await tauriApi.disableAuthMethod(proof, "windows_hello");
      await loadAll();
    });
  };

  const handleBeginTotp = () => {
    void runProtected(async (proof) => {
      const enrollment = await tauriApi.beginTotpSetup(proof, "WinLock");
      setTotpEnrollment(enrollment);
      setTotpConfirmCode("");
    });
  };

  const handleConfirmTotp = (e: React.FormEvent) => {
    e.preventDefault();
    if (!totpEnrollment) return;
    const secret = totpEnrollment.secret_base32;
    const code = totpConfirmCode.trim();
    void runProtected(async (proof) => {
      await tauriApi.confirmTotpSetup(proof, secret, code);
      setTotpEnrollment(null);
      setTotpConfirmCode("");
      await loadAll();
    });
  };

  const handleDisableTotp = () => {
    void runProtected(async (proof) => {
      await tauriApi.disableAuthMethod(proof, "totp");
      await loadAll();
    });
  };

  const handleRegenerateRecovery = () => {
    void runProtected(async (proof) => {
      const keys = await tauriApi.regenerateRecoveryKeys(proof);
      setNewRecoveryKeys(keys);
      await loadAll();
    });
  };

  return (
    <div className="flex flex-col gap-5">
      <h1 className="fluent-page-title">{t.security.title}</h1>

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

      <FluentSection>
        {/* Master Password */}
        <SettingsExpander
          defaultExpanded
          icon={<Lock className="w-5 h-5" />}
          title={t.security.passwordSection}
          description={t.security.passwordDesc}
          action={
            <span
              className="px-2 py-0.5 rounded-[4px] text-[11.5px] font-medium"
              style={{
                backgroundColor: "var(--success-tint)",
                color: "var(--success-text)",
              }}
            >
              {t.common.enabled}
            </span>
          }
        >
          <form
            onSubmit={handleUpdatePassword}
            className="p-4 grid grid-cols-1 sm:grid-cols-2 gap-3 max-w-2xl"
          >
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder={t.security.newPasswordLabel}
              className="wl-input px-3 py-2"
            />
            <input
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder={t.security.confirmNewPasswordLabel}
              className="wl-input px-3 py-2"
            />
            <div className="sm:col-span-2">
              <button
                type="submit"
                className="wl-transition wl-btn-primary px-4 py-1.5 cursor-pointer"
              >
                {t.security.updatePassword}
              </button>
            </div>
          </form>
        </SettingsExpander>

        {/* Numeric PIN */}
        <SettingsExpander
          icon={<Hash className="w-5 h-5" />}
          title={t.security.pinSection}
          description={t.security.pinDesc}
          action={
            <span
              className="px-2 py-0.5 rounded-[4px] text-[11.5px] font-medium"
              style={{
                backgroundColor: config?.pin_configured
                  ? "var(--success-tint)"
                  : "var(--bg-control)",
                color: config?.pin_configured
                  ? "var(--success-text)"
                  : "var(--text-muted)",
              }}
            >
              {config?.pin_configured ? t.common.enabled : t.common.disabled}
            </span>
          }
        >
          <form
            onSubmit={handleSavePin}
            className="p-4 flex flex-wrap items-center gap-2.5"
          >
            <input
              type="password"
              inputMode="numeric"
              maxLength={12}
              value={newPin}
              onChange={(e) => setNewPin(e.target.value.replace(/\D/g, ""))}
              placeholder={t.security.newPinLabel}
              className="wl-input px-3 py-1.5 w-56 tabular-nums"
              dir="ltr"
            />
            <button
              type="submit"
              className="wl-transition wl-btn-primary px-4 py-1.5 cursor-pointer"
            >
              {t.security.updatePin}
            </button>
            {config?.pin_configured && (
              <button
                type="button"
                onClick={handleRemovePin}
                className="wl-transition wl-btn-danger px-4 py-1.5 cursor-pointer"
              >
                {t.security.disablePin}
              </button>
            )}
          </form>
          <SettingsSubRow
            title={t.security.pinScrambleLabel}
            action={
              <FluentToggle
                checked={settings?.pin_scramble ?? false}
                onChange={(v) => void handleTogglePinScramble(v)}
                ariaLabel={t.security.pinScrambleLabel}
              />
            }
          />
        </SettingsExpander>

        {/* Pattern Lock */}
        <SettingsExpander
          icon={<Grid3X3 className="w-5 h-5" />}
          title={t.security.patternSection}
          description={t.security.patternDesc}
          action={
            <span
              className="px-2 py-0.5 rounded-[4px] text-[11.5px] font-medium"
              style={{
                backgroundColor: config?.pattern_configured
                  ? "var(--success-tint)"
                  : "var(--bg-control)",
                color: config?.pattern_configured
                  ? "var(--success-text)"
                  : "var(--text-muted)",
              }}
            >
              {config?.pattern_configured
                ? t.common.enabled
                : t.common.disabled}
            </span>
          }
        >
          <div className="p-4 flex flex-wrap items-start gap-6">
            <PatternPad
              grid={patternGrid}
              nodes={patternNodes}
              onChange={setPatternNodes}
              sizePx={220}
            />
            <div className="flex flex-col gap-4">
              <div className="flex flex-col gap-1.5">
                <span
                  className="wl-sm font-medium"
                  style={{ color: "var(--text-primary)" }}
                >
                  {t.security.patternGridLabel}
                </span>
                <div
                  className="grid grid-cols-3 p-1 rounded-[6px] border w-48"
                  style={{
                    backgroundColor: "var(--bg-input)",
                    borderColor: "var(--border-subtle)",
                  }}
                >
                  {(["grid3x3", "grid4x4", "grid5x5"] as PatternGridSize[]).map(
                    (g) => (
                      <button
                        key={g}
                        type="button"
                        onClick={() => {
                          setPatternGrid(g);
                          setPatternNodes([]);
                        }}
                        className="wl-transition py-1 rounded-[4px] wl-sm font-medium tabular-nums cursor-pointer"
                        style={{
                          backgroundColor:
                            patternGrid === g
                              ? "var(--bg-surface)"
                              : "transparent",
                          color:
                            patternGrid === g
                              ? "var(--text-primary)"
                              : "var(--text-muted)",
                        }}
                      >
                        {g === "grid3x3"
                          ? "3x3"
                          : g === "grid4x4"
                            ? "4x4"
                            : "5x5"}
                      </button>
                    )
                  )}
                </div>
              </div>

              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={handleSavePattern}
                  className="wl-transition wl-btn-primary px-4 py-1.5 cursor-pointer"
                >
                  {t.security.updatePattern}
                </button>
                {config?.pattern_configured && (
                  <button
                    type="button"
                    onClick={handleRemovePattern}
                    className="wl-transition wl-btn-danger px-4 py-1.5 cursor-pointer"
                  >
                    {t.security.disablePattern}
                  </button>
                )}
              </div>
            </div>
          </div>
          <SettingsSubRow
            title={t.security.patternStealthLabel}
            action={
              <FluentToggle
                checked={settings?.pattern_stealth ?? false}
                onChange={(v) => void handleTogglePatternStealth(v)}
                ariaLabel={t.security.patternStealthLabel}
              />
            }
          />
        </SettingsExpander>

        {/* Windows Hello */}
        <SettingsCard
          reserveChevronSpace
          icon={<Fingerprint className="w-5 h-5" />}
          title={t.security.helloSection}
          description={`${t.security.helloDesc} — ${
            helloAvail?.available
              ? t.security.helloStatusAvailable
              : t.security.helloStatusUnavailable
          }`}
          action={
            config?.windows_hello_enabled ? (
              <button
                type="button"
                onClick={handleDisableHello}
                className="wl-transition wl-btn-danger wl-card-action-btn cursor-pointer"
              >
                {t.security.disableHello}
              </button>
            ) : (
              <button
                type="button"
                disabled={!helloAvail?.available}
                onClick={handleEnableHello}
                className="wl-transition wl-btn-primary wl-card-action-btn cursor-pointer"
              >
                {t.security.enableHello}
              </button>
            )
          }
        />

        {/* TOTP 2FA */}
        <SettingsExpander
          defaultExpanded={Boolean(totpEnrollment)}
          icon={<ShieldCheck className="w-5 h-5" />}
          title={t.security.totpSection}
          description={t.security.totpDesc}
          action={
            config?.totp_enabled ? (
              <button
                type="button"
                onClick={handleDisableTotp}
                className="wl-transition wl-btn-danger wl-card-action-btn cursor-pointer"
              >
                {t.security.disableTotp}
              </button>
            ) : (
              !totpEnrollment && (
                <button
                  type="button"
                  onClick={handleBeginTotp}
                  className="wl-transition wl-btn-primary wl-card-action-btn cursor-pointer"
                >
                  {t.security.beginTotp}
                </button>
              )
            )
          }
        >
          {totpEnrollment ? (
            <form
              onSubmit={handleConfirmTotp}
              className="p-4 flex flex-wrap items-start gap-6"
            >
              <div className="p-3 rounded-[6px] bg-white shrink-0">
                <img
                  src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(totpEnrollment.qr_svg)}`}
                  alt="TOTP QR Code"
                  className="w-40 h-40 block"
                />
              </div>
              <div className="flex flex-col gap-3 max-w-sm">
                <p className="wl-sm" style={{ color: "var(--text-muted)" }}>
                  {t.security.totpScanPrompt}
                </p>
                <div className="flex flex-col gap-1">
                  <span className="wl-sm" style={{ color: "var(--text-muted)" }}>
                    {t.security.totpSecretLabel}
                  </span>
                  <span
                    className="wl-body font-semibold tabular-nums select-all"
                    style={{ color: "var(--text-primary)" }}
                    dir="ltr"
                  >
                    {totpEnrollment.secret_base32}
                  </span>
                </div>
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={totpConfirmCode}
                  onChange={(e) =>
                    setTotpConfirmCode(e.target.value.replace(/\D/g, ""))
                  }
                  placeholder={t.security.totpCodeLabel}
                  className="wl-input px-3 py-1.5 tabular-nums"
                  dir="ltr"
                />
                <div className="flex gap-2">
                  <button
                    type="submit"
                    disabled={totpConfirmCode.length !== 6}
                    className="wl-transition wl-btn-primary px-4 py-1.5 cursor-pointer"
                  >
                    {t.security.confirmTotp}
                  </button>
                  <button
                    type="button"
                    onClick={() => setTotpEnrollment(null)}
                    className="wl-transition wl-btn-secondary px-4 py-1.5 cursor-pointer"
                  >
                    {t.common.cancel}
                  </button>
                </div>
              </div>
            </form>
          ) : (
            <div className="p-4 text-[13px]" style={{ color: "var(--text-muted)" }}>
              {config?.totp_enabled
                ? t.common.enabled
                : t.security.totpDesc}
            </div>
          )}
        </SettingsExpander>

        {/* Recovery Keys */}
        <SettingsCard
          reserveChevronSpace
          icon={<KeyRound className="w-5 h-5" />}
          title={t.security.recoverySection}
          description={`${t.security.recoveryDesc} (${t.security.unusedKeysCount} ${config?.unused_recovery_keys ?? 0})`}
          action={
            <button
              type="button"
              onClick={handleRegenerateRecovery}
              className="wl-transition wl-btn-secondary wl-card-action-btn cursor-pointer"
            >
              {t.security.regenerateRecovery}
            </button>
          }
        />
      </FluentSection>

      {newRecoveryKeys && (
        <RecoveryKeysModal
          keys={newRecoveryKeys}
          onConfirm={() => setNewRecoveryKeys(null)}
        />
      )}
    </div>
  );
};
