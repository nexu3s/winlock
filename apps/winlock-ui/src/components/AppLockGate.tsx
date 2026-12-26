import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronDown,
  Fingerprint,
  Grid3X3,
  Hash,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { isTauriRuntime, tauriApi, tauriEvents } from "../api/tauri";
import winlockLogo from "../assets/winlock-logo.png";
import { usePreferences } from "../i18n";
import type {
  AuthProof,
  CredentialInput,
  SecurityConfigSnapshot,
} from "../types/ipc";
import { PatternPad } from "./PatternPad";
import { PinPad } from "./PinPad";

interface AppLockGateProps {
  securityConfig: SecurityConfigSnapshot | null;
  helloAvailable: boolean;
  lockEpoch: number;
  onUnlocked: (proof: AuthProof) => void;
}

type GateMethod =
  | "windows_hello"
  | "pin"
  | "pattern"
  | "password"
  | "recovery_key";

export const AppLockGate: React.FC<AppLockGateProps> = ({
  securityConfig,
  helloAvailable,
  lockEpoch,
  onUnlocked,
}) => {
  const { t, language } = usePreferences();
  const isFa = language === "fa";

  const [localHelloAvailable, setLocalHelloAvailable] = useState(false);
  const [helloChecked, setHelloChecked] = useState(false);
  const [windowVisible, setWindowVisible] = useState(false);
  const [showEpoch, setShowEpoch] = useState(0);
  const [activeMethod, setActiveMethod] = useState<GateMethod>("password");
  const [moreOptionsOpen, setMoreOptionsOpen] = useState(false);

  const [password, setPassword] = useState("");
  const [pin, setPin] = useState("");
  const [pinAttemptSeed, setPinAttemptSeed] = useState(0);
  const [patternNodes, setPatternNodes] = useState<number[]>([]);

  // Seamless 2-step TOTP Authenticator flow (Step 1: Hello/PIN/Pattern/Password -> Step 2: 6-digit TOTP)
  const [totpStep, setTotpStep] = useState(false);
  const [pendingPrimaryCred, setPendingPrimaryCred] =
    useState<CredentialInput | null>(null);
  const [totpCode, setTotpCode] = useState("");

  const [recoveryKey, setRecoveryKey] = useState("");
  const [newMasterPassword, setNewMasterPassword] = useState("");
  const [clearPin, setClearPin] = useState(false);
  const [clearPattern, setClearPattern] = useState(false);
  const [recoveryNotice, setRecoveryNotice] = useState<string | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const autoHelloTriggerRef = useRef<string>("");

  useEffect(() => {
    let mounted = true;
    let unlistenShown: Promise<() => void> | undefined;
    if (isTauriRuntime()) {
      void tauriApi
        .isMainWindowVisible()
        .then((visible) => {
          if (mounted) setWindowVisible(visible);
        })
        .catch(() => {
          if (mounted) setWindowVisible(true);
        });
      unlistenShown = tauriEvents.onMainWindowShown(() => {
        if (mounted) {
          setWindowVisible(true);
          setShowEpoch((s) => s + 1);
        }
      });
      void tauriApi
        .checkWindowsHelloAvailability()
        .then((res) => {
          if (mounted) {
            setLocalHelloAvailable(res.available);
            setHelloChecked(true);
          }
        })
        .catch(() => {
          if (mounted) setHelloChecked(true);
        });
    } else {
      setWindowVisible(true);
      setHelloChecked(true);
    }
    return () => {
      mounted = false;
      if (unlistenShown) void unlistenShown.then((fn) => fn());
    };
  }, [lockEpoch]);

  const canUseHello =
    Boolean(securityConfig?.windows_hello_enabled) &&
    (helloAvailable || localHelloAvailable);

  useEffect(() => {
    if (!helloChecked) return;
    if (canUseHello) {
      setActiveMethod("windows_hello");
    } else if (securityConfig?.pin_configured) {
      setActiveMethod("pin");
    } else if (securityConfig?.pattern_configured) {
      setActiveMethod("pattern");
    } else {
      setActiveMethod("password");
    }
    setMoreOptionsOpen(false);
    setPassword("");
    setPin("");
    setPatternNodes([]);
    setTotpStep(false);
    setPendingPrimaryCred(null);
    setTotpCode("");
    setError(null);
  }, [
    canUseHello,
    helloChecked,
    lockEpoch,
    securityConfig?.pattern_configured,
    securityConfig?.pin_configured,
  ]);

  const allMethods = useMemo(() => {
    const list: Array<{
      id: GateMethod;
      label: string;
      icon: React.ReactNode;
    }> = [];
    if (canUseHello) {
      list.push({
        id: "windows_hello",
        label: t.overlay.methodHello,
        icon: <Fingerprint className="w-4 h-4" />,
      });
    }
    if (securityConfig?.pin_configured) {
      list.push({
        id: "pin",
        label: t.overlay.methodPin,
        icon: <Hash className="w-4 h-4" />,
      });
    }
    if (securityConfig?.pattern_configured) {
      list.push({
        id: "pattern",
        label: t.overlay.methodPattern,
        icon: <Grid3X3 className="w-4 h-4" />,
      });
    }
    list.push({
      id: "password",
      label: t.overlay.methodPassword,
      icon: <Lock className="w-4 h-4" />,
    });
    list.push({
      id: "recovery_key",
      label: t.overlay.methodRecovery,
      icon: <KeyRound className="w-4 h-4" />,
    });
    return list;
  }, [
    canUseHello,
    securityConfig?.pattern_configured,
    securityConfig?.pin_configured,
    t.overlay.methodHello,
    t.overlay.methodPassword,
    t.overlay.methodPattern,
    t.overlay.methodPin,
    t.overlay.methodRecovery,
  ]);

  const otherMethods = useMemo(
    () => allMethods.filter((m) => m.id !== activeMethod),
    [activeMethod, allMethods]
  );

  const verifyCredential = useCallback(
    async (credential: CredentialInput, explicitTotp: string | null = null) => {
      setBusy(true);
      setError(null);
      try {
        const res = await tauriApi.verifyAuth(credential, explicitTotp);
        if (res.verified) {
          const proof: AuthProof = res.admin_token
            ? { proof_kind: "admin_token", token: res.admin_token }
            : { proof_kind: "credential", credential, totp_code: explicitTotp };
          onUnlocked(proof);
        } else {
          if (credential.method === "pin") {
            setPin("");
            setPinAttemptSeed((s) => s + 1);
          } else if (credential.method === "pattern") {
            setPatternNodes([]);
          }
          if (res.locked_out_secs && res.locked_out_secs > 0) {
            setError(
              `${t.overlay.lockoutMessage} ${res.locked_out_secs} ${t.common.seconds}`
            );
          } else {
            setError(t.overlay.invalidCredentials);
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.toLowerCase().includes("totp_required")) {
          // Step 1 verified! Transition smoothly into Step 2 Authenticator 6-digit code!
          setPendingPrimaryCred(credential);
          setTotpStep(true);
          setTotpCode("");
          setError(null);
        } else {
          setError(msg);
        }
      } finally {
        setBusy(false);
      }
    },
    [
      onUnlocked,
      t.common.seconds,
      t.overlay.invalidCredentials,
      t.overlay.lockoutMessage,
    ]
  );

  const handleWindowsHello = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const promptMsg = isFa
        ? "بازگشایی قفل برنامه WinLock"
        : "Unlock WinLock";
      const result = await tauriApi.triggerWindowsHello(promptMsg);
      if (result.status === "verified" && result.ui_session_nonce) {
        await verifyCredential(
          {
            method: "windows_hello",
            ui_session_nonce: result.ui_session_nonce,
          },
          null
        );
      } else if (result.status !== "canceled") {
        setError(result.detail ?? t.overlay.invalidCredentials);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }, [isFa, t.overlay.invalidCredentials, verifyCredential]);

  // Auto-request Windows Hello ONLY when the WinLock window is actually visible to the user
  // (never when started silently with `--minimized` in the System Tray on Windows logon!).
  useEffect(() => {
    const triggerKey = `${lockEpoch}:${showEpoch}`;
    if (
      !windowVisible ||
      !helloChecked ||
      !canUseHello ||
      activeMethod !== "windows_hello" ||
      totpStep ||
      autoHelloTriggerRef.current === triggerKey
    ) {
      return;
    }
    autoHelloTriggerRef.current = triggerKey;
    // Allow WebView2 D3D11/Graphite first-paint to settle before presenting the native Windows Hello modal.
    const timer = window.setTimeout(() => {
      void handleWindowsHello();
    }, 650);
    return () => window.clearTimeout(timer);
  }, [
    activeMethod,
    canUseHello,
    handleWindowsHello,
    helloChecked,
    lockEpoch,
    showEpoch,
    totpStep,
    windowVisible,
  ]);

  const handleRecoveryReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newMasterPassword.length < 8) {
      setError(t.onboarding.passwordTooShort);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await tauriApi.resetCredentialsWithRecoveryKey({
        recoveryKey,
        newMasterPassword,
        clearPin,
        clearPattern,
      });
      setRecoveryNotice(t.overlay.recoverySuccess);
      setActiveMethod("password");
      setPassword("");
      setRecoveryKey("");
      setNewMasterPassword("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex-1 w-full flex items-center justify-center p-6 overflow-y-auto">
      <div
        key={lockEpoch}
        className="fluent-lock-enter w-full max-w-[430px] flex flex-col items-center gap-5"
      >
        {/* Custom WinLock Ribbon Logo Hero with Animated Halo */}
        <div className="flex flex-col items-center text-center gap-3">
          <div className="relative flex items-center justify-center">
            <span
              aria-hidden="true"
              className="fluent-halo-pulse absolute inset-[-10px] rounded-2xl"
              style={{
                border: "2px solid var(--accent)",
                backgroundColor: "var(--accent-tint)",
              }}
            />
            <div
              className="relative w-18 h-18 rounded-[16px] flex items-center justify-center border p-2.5"
              style={{
                backgroundColor: "var(--bg-surface)",
                borderColor: "var(--border-subtle)",
                boxShadow: "var(--shadow-flyout)",
              }}
            >
              <img
                src={winlockLogo}
                alt="WinLock"
                className="w-12 h-12 object-contain"
              />
            </div>
          </div>

          <div>
            <h1
              className="text-[22px] font-semibold leading-tight"
              style={{ color: "var(--text-primary)" }}
            >
              {isFa ? "WinLock قفل شده است" : "WinLock is locked"}
            </h1>
            <p
              className="text-[13px] mt-1"
              style={{ color: "var(--text-muted)" }}
            >
              {isFa
                ? "برای دسترسی به برنامه‌های قفل‌شده و تنظیمات امنیتی احراز هویت کنید."
                : "Authenticate to access your locked apps, policies, and security controls."}
            </p>
          </div>
        </div>

        {recoveryNotice && (
          <div
            className="w-full p-3 rounded-[6px] border wl-sm font-medium"
            style={{
              backgroundColor: "var(--success-tint)",
              borderColor: "var(--success)",
              color: "var(--success-text)",
            }}
          >
            {recoveryNotice}
          </div>
        )}

        {/* Primary Auth Card */}
        <div
          className="w-full fluent-card p-5 flex flex-col gap-4"
          style={{ boxShadow: "var(--shadow-flyout)" }}
        >
          {totpStep && pendingPrimaryCred ? (
            <form
              key="totp-step-2"
              className="fluent-page-enter flex flex-col gap-3.5"
              onSubmit={(e) => {
                e.preventDefault();
                void verifyCredential(pendingPrimaryCred, totpCode.trim());
              }}
            >
              <div className="flex flex-col items-center text-center gap-1.5">
                <div
                  className="w-11 h-11 rounded-full flex items-center justify-center"
                  style={{
                    backgroundColor: "var(--accent-tint)",
                    color: "var(--accent)",
                  }}
                >
                  <ShieldCheck className="w-5 h-5" />
                </div>
                <h2
                  className="text-[15px] font-semibold"
                  style={{ color: "var(--text-primary)" }}
                >
                  {t.overlay.totpStepTitle}
                </h2>
                <p className="wl-sm" style={{ color: "var(--text-muted)" }}>
                  {t.overlay.totpStepDesc}
                </p>
              </div>
              <input
                type="text"
                inputMode="numeric"
                autoFocus
                disabled={busy}
                maxLength={6}
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ""))}
                placeholder={t.overlay.totpPlaceholder}
                className="wl-input px-4 py-2.5 text-center text-lg tracking-widest tabular-nums"
                dir="ltr"
              />
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setTotpStep(false);
                    setPendingPrimaryCred(null);
                    setTotpCode("");
                    setError(null);
                  }}
                  className="wl-transition wl-btn-secondary px-3.5 py-2 cursor-pointer"
                >
                  {t.common.back}
                </button>
                <button
                  type="submit"
                  disabled={busy || totpCode.length !== 6}
                  className="wl-transition wl-btn-primary flex-1 py-2 cursor-pointer"
                >
                  {t.overlay.verifyTotpButton}
                </button>
              </div>
            </form>
          ) : (
            <div key={activeMethod} className="fluent-page-enter">
              {activeMethod === "windows_hello" && (
                <div className="flex flex-col items-center text-center gap-3.5 py-1">
                  <div
                    className="w-12 h-12 rounded-full flex items-center justify-center"
                    style={{
                      backgroundColor: "var(--accent-tint)",
                      color: "var(--accent)",
                    }}
                  >
                    <Fingerprint className="w-6 h-6" />
                  </div>
                  <div>
                    <div
                      className="text-[14.5px] font-semibold"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {isFa ? "ورود با Windows Hello" : "Sign in with Windows Hello"}
                    </div>
                    <p
                      className="text-[12px] mt-0.5"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {busy
                        ? t.overlay.helloWaiting
                        : securityConfig?.totp_enabled
                          ? isFa
                            ? "مرحله ۱ از ۲: تأیید Windows Hello (سپس کد ۶ رقمی Authenticator)"
                            : "Step 1 of 2: Verify Windows Hello (followed by 6-digit Authenticator code)"
                          : isFa
                            ? "اثر انگشت، چهره یا پین ویندوز را تأیید کنید."
                            : "Use biometrics or Windows PIN to unlock WinLock."}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleWindowsHello()}
                    className="wl-transition wl-btn-primary w-full py-2.5 flex items-center justify-center gap-2 cursor-pointer"
                  >
                    <Fingerprint className="w-4 h-4" />
                    <span>
                      {busy ? t.overlay.helloWaiting : t.overlay.helloButton}
                    </span>
                  </button>
                </div>
              )}

              {activeMethod === "password" && (
                <form
                  className="flex flex-col gap-3"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void verifyCredential({ method: "password", value: password }, null);
                  }}
                >
                  <label
                    className="text-[13px] font-medium"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {t.overlay.methodPassword}
                  </label>
                  <input
                    type="password"
                    autoFocus
                    disabled={busy}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={t.overlay.passwordPlaceholder}
                    className="wl-input px-3.5 py-2.5"
                  />
                  <button
                    type="submit"
                    disabled={busy || password.length === 0}
                    className="wl-transition wl-btn-primary w-full py-2.5 cursor-pointer"
                  >
                    {t.overlay.unlockButton}
                  </button>
                </form>
              )}

              {activeMethod === "pin" && (
                <PinPad
                  value={pin}
                  onChange={setPin}
                  disabled={busy}
                  scramble={securityConfig?.pin_scramble ?? false}
                  scrambleSeed={pinAttemptSeed}
                  submitLabel={t.overlay.unlockButton}
                  onSubmit={() =>
                    void verifyCredential({ method: "pin", value: pin }, null)
                  }
                />
              )}

              {activeMethod === "pattern" && (
                <div className="flex flex-col items-center gap-2">
                  <PatternPad
                    grid={securityConfig?.pattern_grid ?? "grid3x3"}
                    nodes={patternNodes}
                    onChange={setPatternNodes}
                    stealth={securityConfig?.pattern_stealth ?? false}
                    disabled={busy}
                    sizePx={220}
                    onComplete={(nodes) =>
                      void verifyCredential(
                        {
                          method: "pattern",
                          grid: securityConfig?.pattern_grid ?? "grid3x3",
                          nodes,
                        },
                        null
                      )
                    }
                  />
                  <p
                    className="wl-sm text-center"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {securityConfig?.pattern_stealth
                      ? t.overlay.stealthPatternHint
                      : t.overlay.drawPatternHint}
                  </p>
                </div>
              )}

              {activeMethod === "recovery_key" && (
                <form
                  className="flex flex-col gap-2.5"
                  onSubmit={(e) => void handleRecoveryReset(e)}
                >
                  <div className="flex items-center gap-2">
                    <KeyRound
                      className="w-4 h-4 shrink-0"
                      style={{ color: "var(--accent)" }}
                    />
                    <span
                      className="text-[13.5px] font-medium"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {t.overlay.recoveryTitle}
                    </span>
                  </div>
                  <input
                    type="text"
                    disabled={busy}
                    value={recoveryKey}
                    onChange={(e) => setRecoveryKey(e.target.value)}
                    placeholder="XXXX-XXXX-XXXX-XXXX"
                    className="wl-input px-3 py-2 tabular-nums"
                    dir="ltr"
                  />
                  <input
                    type="password"
                    disabled={busy}
                    value={newMasterPassword}
                    onChange={(e) => setNewMasterPassword(e.target.value)}
                    placeholder={t.overlay.newMasterPasswordLabel}
                    className="wl-input px-3 py-2"
                  />
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      disabled={busy}
                      checked={clearPin}
                      onChange={(e) => setClearPin(e.target.checked)}
                      className="w-4 h-4 accent-[var(--accent)]"
                    />
                    <span className="wl-sm" style={{ color: "var(--text-muted)" }}>
                      {t.overlay.clearPinOnReset}
                    </span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      disabled={busy}
                      checked={clearPattern}
                      onChange={(e) => setClearPattern(e.target.checked)}
                      className="w-4 h-4 accent-[var(--accent)]"
                    />
                    <span className="wl-sm" style={{ color: "var(--text-muted)" }}>
                      {t.overlay.clearPatternOnReset}
                    </span>
                  </label>
                  <button
                    type="submit"
                    disabled={
                      busy ||
                      recoveryKey.trim().length < 8 ||
                      newMasterPassword.length < 8
                    }
                    className="wl-transition wl-btn-primary w-full py-2 cursor-pointer"
                  >
                    {t.overlay.resetAndUnlock}
                  </button>
                </form>
              )}
            </div>
          )}

          {error && (
            <div
              className="p-2.5 rounded-[5px] flex items-center gap-2 text-[12.5px] font-medium"
              style={{
                backgroundColor: "var(--danger-tint)",
                color: "var(--danger-text)",
              }}
            >
              <ShieldAlert className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}
        </div>

        {/* Progressive Disclosure: "More choices" */}
        {!totpStep && otherMethods.length > 0 && (
          <div className="w-full flex flex-col items-center gap-2">
            <button
              type="button"
              onClick={() => setMoreOptionsOpen((v) => !v)}
              className="wl-transition inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] text-[12.5px] font-medium hover:bg-[var(--bg-subtle-hover)] cursor-pointer"
              style={{ color: "var(--accent-text)" }}
            >
              <span>
                {isFa ? "گزینه‌های بیشتر برای ورود" : "More choices"}
              </span>
              <ChevronDown
                className="wl-transition w-3.5 h-3.5"
                style={{
                  transform: moreOptionsOpen ? "rotate(180deg)" : "none",
                }}
              />
            </button>

            <div
              className="fluent-accordion-grid w-full"
              data-expanded={moreOptionsOpen}
            >
              <div className="fluent-accordion-inner">
                <div className="grid grid-cols-2 gap-1.5 pt-1">
                  {otherMethods.map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => {
                        setActiveMethod(m.id);
                        setMoreOptionsOpen(false);
                        setError(null);
                      }}
                      className="wl-transition fluent-card-interactive px-3 py-2 flex items-center gap-2 text-[12.5px] font-medium cursor-pointer"
                      style={{ color: "var(--text-primary)" }}
                    >
                      <span style={{ color: "var(--accent)" }}>{m.icon}</span>
                      <span className="truncate">{m.label}</span>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
