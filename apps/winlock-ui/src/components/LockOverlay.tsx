import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronDown,
  EyeOff,
  Fingerprint,
  Grid3X3,
  Hash,
  KeyRound,
  Lock,
  ShieldAlert,
  X,
} from "lucide-react";
import { isTauriRuntime, tauriApi, tauriEvents } from "../api/tauri";
import winlockLogo from "../assets/winlock-logo.png";
import { usePreferences } from "../i18n";
import type {
  AuthMethod,
  CredentialInput,
  LockPromptPayload,
} from "../types/ipc";
import { PatternPad } from "./PatternPad";
import { PinPad } from "./PinPad";

type OverlayTab =
  | "windows_hello"
  | "password"
  | "pin"
  | "pattern"
  | "recovery_key";

function extractLockoutSeconds(message: string): number | null {
  const lower = message.toLowerCase();
  if (!lower.includes("locked_out") && !lower.includes("lockout")) {
    return null;
  }
  const match = message.match(/(\d+)\s*s/);
  if (match) {
    const secs = Number(match[1]);
    return Number.isFinite(secs) && secs > 0 ? secs : null;
  }
  return 30;
}

export const LockOverlay: React.FC = () => {
  const { t, language } = usePreferences();
  const isFa = language === "fa";

  const [prompt, setPrompt] = useState<LockPromptPayload | null>(null);
  const [queueCount, setQueueCount] = useState(0);
  const [localHelloAvailable, setLocalHelloAvailable] = useState(false);
  const localHelloRef = useRef(false);
  const currentChallengeIdRef = useRef<string | null>(null);

  const [activeTab, setActiveTab] = useState<OverlayTab>("password");
  const [moreOptionsOpen, setMoreOptionsOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [pin, setPin] = useState("");
  const [pinAttemptSeed, setPinAttemptSeed] = useState(0);
  const [patternNodes, setPatternNodes] = useState<number[]>([]);
  const [totpStep, setTotpStep] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [recoveryKey, setRecoveryKey] = useState("");
  const [newMasterPassword, setNewMasterPassword] = useState("");
  const [clearPin, setClearPin] = useState(false);
  const [clearPattern, setClearPattern] = useState(false);
  const [recoveryDoneMessage, setRecoveryDoneMessage] = useState<string | null>(
    null
  );

  const [lockoutSecs, setLockoutSecs] = useState(0);
  const [timeoutSecs, setTimeoutSecs] = useState(0);
  const [initialTimeoutSecs, setInitialTimeoutSecs] = useState(120);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const autoHelloTriggeredRef = useRef<string | null>(null);

  const pickDefaultMethod = useCallback(
    (next: LockPromptPayload, helloReady: boolean): OverlayTab => {
      const allowed = new Set<AuthMethod>(next.allowed_methods);
      // Priority 1: Windows Hello default whenever allowed & available.
      if (allowed.has("windows_hello") && (next.hello_available || helloReady)) {
        return "windows_hello";
      }
      if (allowed.has("pin")) return "pin";
      if (allowed.has("pattern")) return "pattern";
      return "password";
    },
    []
  );

  const applyPrompt = useCallback(
    (next: LockPromptPayload | null, helloReady = localHelloRef.current) => {
      currentChallengeIdRef.current = next?.challenge_id ?? null;
      setPrompt(next);
      setPassword("");
      setPin("");
      setPinAttemptSeed(0);
      setPatternNodes([]);
      setTotpStep(false);
      setTotpCode("");
      setRecoveryKey("");
      setNewMasterPassword("");
      setRecoveryDoneMessage(null);
      setMoreOptionsOpen(false);
      setError(null);
      setBusy(false);

      if (next) {
        setLockoutSecs(next.lockout_remaining_secs ?? 0);
        const total = next.timeout_secs ?? 120;
        setTimeoutSecs(total);
        setInitialTimeoutSecs(Math.max(1, total));
        setActiveTab(pickDefaultMethod(next, helloReady));
      }
    },
    [pickDefaultMethod]
  );

  useEffect(() => {
    let active = true;

    const refreshQueue = () => {
      if (!isTauriRuntime()) return;
      void tauriApi
        .getPendingLockPrompts()
        .then((list) => {
          if (!active) return;
          setQueueCount(list.length);
          const front = list[0] ?? null;
          if (!front) {
            if (currentChallengeIdRef.current !== null) {
              applyPrompt(null);
            }
          } else if (currentChallengeIdRef.current !== front.challenge_id) {
            applyPrompt(front);
          }
        })
        .catch(() => {});
    };

    if (isTauriRuntime()) {
      void Promise.all([
        tauriApi
          .checkWindowsHelloAvailability()
          .then((res) => res.available)
          .catch(() => false),
        tauriApi.getPendingLockPrompts().catch(() => []),
      ]).then(([helloOk, list]) => {
        if (!active) return;
        localHelloRef.current = helloOk;
        setLocalHelloAvailable(helloOk);
        setQueueCount(list.length);
        if (list[0]) applyPrompt(list[0], helloOk);
      });
    }

    const unlistenPrompt = tauriEvents.onLockPrompt((payload) => {
      if (currentChallengeIdRef.current !== payload.challenge_id) {
        applyPrompt(payload);
      }
      refreshQueue();
    });
    const unlistenDismissed = tauriEvents.onLockDismissed((payload) => {
      if (currentChallengeIdRef.current === payload.challenge_id) {
        applyPrompt(null);
      }
      refreshQueue();
    });
    const unlistenQueue = tauriEvents.onLockQueueChanged((count) => {
      setQueueCount(count);
    });

    return () => {
      active = false;
      void unlistenPrompt.then((fn) => fn());
      void unlistenDismissed.then((fn) => fn());
      void unlistenQueue.then((fn) => fn());
    };
  }, [applyPrompt]);

  useEffect(() => {
    if (lockoutSecs <= 0 && timeoutSecs <= 0) return;
    const id = window.setInterval(() => {
      setLockoutSecs((s) => (s > 0 ? s - 1 : 0));
      setTimeoutSecs((s) => (s > 0 ? s - 1 : 0));
    }, 1000);
    return () => window.clearInterval(id);
  }, [lockoutSecs > 0, timeoutSecs > 0]);

  const methodOptions = useMemo(() => {
    if (!prompt) return [];
    const allowed = new Set<AuthMethod>(prompt.allowed_methods);
    const items: Array<{
      id: OverlayTab;
      label: string;
      icon: React.ReactNode;
    }> = [];
    if (
      allowed.has("windows_hello") &&
      (prompt.hello_available || localHelloAvailable)
    ) {
      items.push({
        id: "windows_hello",
        label: t.overlay.methodHello,
        icon: <Fingerprint className="w-4 h-4" />,
      });
    }
    if (allowed.has("pin")) {
      items.push({
        id: "pin",
        label: t.overlay.methodPin,
        icon: <Hash className="w-4 h-4" />,
      });
    }
    if (allowed.has("pattern")) {
      items.push({
        id: "pattern",
        label: t.overlay.methodPattern,
        icon: <Grid3X3 className="w-4 h-4" />,
      });
    }
    if (allowed.has("password") || items.length === 0) {
      items.push({
        id: "password",
        label: t.overlay.methodPassword,
        icon: <Lock className="w-4 h-4" />,
      });
    }
    items.push({
      id: "recovery_key",
      label: t.overlay.methodRecovery,
      icon: <KeyRound className="w-4 h-4" />,
    });
    return items;
  }, [prompt, localHelloAvailable, t]);

  const otherMethods = useMemo(
    () => methodOptions.filter((m) => m.id !== activeTab),
    [methodOptions, activeTab]
  );

  const handleSubmitUnlock = useCallback(
    async (credential: CredentialInput, code: string | null = null) => {
      if (!prompt || lockoutSecs > 0) return;
      setBusy(true);
      setError(null);
      try {
        const outcome = await tauriApi.submitUnlock(
          prompt.challenge_id,
          credential,
          code
        );
        if (outcome.granted || outcome.terminated) {
          const remaining = await tauriApi
            .getPendingLockPrompts()
            .catch(() => []);
          setQueueCount(remaining.length);
          applyPrompt(remaining[0] ?? null);
          return;
        }
        if (outcome.locked_out_secs && outcome.locked_out_secs > 0) {
          setLockoutSecs(outcome.locked_out_secs);
        }
        if (outcome.require_totp_step) {
          setTotpStep(true);
          setTotpCode("");
          setError(outcome.error ?? null);
          return;
        }
        setError(outcome.error ?? t.overlay.invalidCredentials);
        if (credential.method === "pin") {
          setPin("");
          setPinAttemptSeed((s) => s + 1);
        } else if (credential.method === "pattern") {
          setPatternNodes([]);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const lockedSecs = extractLockoutSeconds(msg);
        if (lockedSecs !== null) {
          setLockoutSecs(lockedSecs);
        }
        setError(msg);
      } finally {
        setBusy(false);
      }
    },
    [applyPrompt, lockoutSecs, prompt, t.overlay.invalidCredentials]
  );

  const handleWindowsHello = useCallback(async () => {
    if (!prompt || lockoutSecs > 0) return;
    setBusy(true);
    setError(null);
    try {
      const res = await tauriApi.triggerWindowsHello(
        `${t.overlay.lockedSubtitle}: ${prompt.app_name}`
      );
      if (res.status === "verified" && res.ui_session_nonce) {
        await handleSubmitUnlock({
          method: "windows_hello",
          ui_session_nonce: res.ui_session_nonce,
        });
      } else if (res.status !== "canceled") {
        setError(res.detail ?? t.overlay.invalidCredentials);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }, [
    handleSubmitUnlock,
    lockoutSecs,
    prompt,
    t.overlay.invalidCredentials,
    t.overlay.lockedSubtitle,
  ]);

  // Auto-request Windows Hello once per challenge when it is the default method!
  useEffect(() => {
    if (
      !prompt ||
      activeTab !== "windows_hello" ||
      totpStep ||
      lockoutSecs > 0 ||
      autoHelloTriggeredRef.current === prompt.challenge_id
    ) {
      return;
    }
    autoHelloTriggeredRef.current = prompt.challenge_id;
    const timer = window.setTimeout(() => {
      void handleWindowsHello();
    }, 280);
    return () => window.clearTimeout(timer);
  }, [activeTab, handleWindowsHello, lockoutSecs, prompt, totpStep]);

  const handleRecoveryReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!prompt || lockoutSecs > 0) return;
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
      setRecoveryDoneMessage(t.overlay.recoverySuccess);
      setActiveTab("password");
      setPassword("");
      setRecoveryKey("");
      setNewMasterPassword("");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const lockedSecs = extractLockoutSeconds(msg);
      if (lockedSecs !== null) {
        setLockoutSecs(lockedSecs);
        setError(`${t.overlay.lockoutMessage} ${lockedSecs} ${t.common.seconds}`);
      } else {
        setError(msg || t.overlay.invalidCredentials);
      }
    } finally {
      setBusy(false);
    }
  };

  const handleCancel = async () => {
    if (!prompt) {
      await tauriApi.hideLockOverlay().catch(() => {});
      return;
    }
    try {
      await tauriApi.cancelUnlock(prompt.challenge_id);
      const remaining = await tauriApi.getPendingLockPrompts().catch(() => []);
      setQueueCount(remaining.length);
      applyPrompt(remaining[0] ?? null);
    } catch {
      await tauriApi.hideLockOverlay().catch(() => {});
    }
  };

  if (!prompt) {
    return (
      <div
        className="h-screen w-screen flex flex-col items-center justify-center p-6 select-none"
        style={{ backgroundColor: "var(--bg-app)" }}
      >
        <Lock
          className="w-8 h-8 mb-3"
          style={{ color: "var(--accent)" }}
        />
        <p className="wl-body" style={{ color: "var(--text-muted)" }}>
          {t.common.loading}
        </p>
      </div>
    );
  }

  const progressPct = Math.max(
    0,
    Math.min(100, (timeoutSecs / initialTimeoutSecs) * 100)
  );

  return (
    <div
      key={prompt.challenge_id}
      className="fluent-lock-enter h-screen w-screen flex flex-col justify-between select-none overflow-hidden relative"
      style={{
        backgroundColor: "var(--bg-layer-page)",
        border: "1px solid var(--border-strong)",
      }}
    >
      {/* Top Signature Windows Security Accent Sheen */}
      <div
        aria-hidden="true"
        className="h-[3px] w-full shrink-0"
        style={{
          background:
            "linear-gradient(90deg, transparent 0%, var(--accent) 50%, transparent 100%)",
        }}
      />

      {/* Draggable Header Bar */}
      <div
        data-tauri-drag-region
        className="px-5 pt-3.5 pb-1 flex items-center justify-between gap-2 shrink-0"
      >
        <div
          data-tauri-drag-region
          className="flex items-center gap-2 pointer-events-none"
        >
          <img
            src={winlockLogo}
            alt="WinLock"
            className="w-5 h-5 object-contain shrink-0"
          />
          <span
            className="text-[12px] font-semibold tracking-tight"
            style={{ color: "var(--text-primary)" }}
          >
            WinLock Security
          </span>
          {queueCount > 1 && (
            <span
              className="px-1.5 py-0.5 rounded-[4px] text-[11px] font-medium tabular-nums"
              style={{
                backgroundColor: "var(--accent-tint)",
                color: "var(--accent)",
              }}
            >
              1 / {queueCount}
            </span>
          )}
        </div>

        <button
          type="button"
          onClick={() => void handleCancel()}
          aria-label={t.overlay.cancelAndClose}
          className="wl-transition w-8 h-7 rounded-[4px] flex items-center justify-center hover:bg-[#c42b1c] hover:text-white cursor-pointer"
          style={{ color: "var(--text-muted)" }}
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Main Content */}
      <div className="flex-1 overflow-y-auto px-6 py-4 flex flex-col items-center gap-4">
        {/* Hero Locked App Identity with Pulsing Accent Halo */}
        <div className="flex flex-col items-center text-center gap-2.5 pt-1">
          <div className="relative flex items-center justify-center">
            <span
              aria-hidden="true"
              className="fluent-halo-pulse absolute inset-[-8px] rounded-2xl"
              style={{
                border: "2px solid var(--accent)",
                backgroundColor: "var(--accent-tint)",
              }}
            />
            <div
              className="relative w-16 h-16 rounded-[14px] flex items-center justify-center border"
              style={{
                backgroundColor: "var(--bg-surface)",
                borderColor: "var(--border-subtle)",
                boxShadow: "var(--shadow-card)",
              }}
            >
              {prompt.icon_data_uri ? (
                <img
                  src={prompt.icon_data_uri}
                  alt={prompt.app_name}
                  className="w-10 h-10 rounded-[6px] object-contain"
                />
              ) : (
                <Lock className="w-7 h-7" style={{ color: "var(--accent)" }} />
              )}
            </div>
          </div>

          <div className="flex flex-col items-center">
            <h1
              className="text-[19px] font-semibold leading-snug max-w-[340px] truncate"
              style={{ color: "var(--text-primary)" }}
            >
              {prompt.app_name}
            </h1>
            <span
              className="text-[12px] mt-0.5 tabular-nums"
              style={{ color: "var(--text-muted)" }}
            >
              {isFa
                ? `برنامه محافظت‌شده (${prompt.exe_name})`
                : `Protected application · ${prompt.exe_name}`}
            </span>
          </div>
        </div>

        {/* Status Banners */}
        {lockoutSecs > 0 && (
          <div
            className="w-full p-3 rounded-[6px] border flex items-center gap-2.5"
            style={{
              backgroundColor: "var(--danger-tint)",
              borderColor: "var(--danger)",
            }}
          >
            <ShieldAlert
              className="w-4 h-4 shrink-0"
              style={{ color: "var(--danger-text)" }}
            />
            <span
              className="wl-sm font-medium tabular-nums"
              style={{ color: "var(--danger-text)" }}
            >
              {t.overlay.lockoutMessage} {lockoutSecs} {t.common.seconds}
            </span>
          </div>
        )}

        {recoveryDoneMessage && (
          <div
            className="w-full p-3 rounded-[6px] border wl-sm font-medium"
            style={{
              backgroundColor: "var(--success-tint)",
              borderColor: "var(--success)",
              color: "var(--success-text)",
            }}
          >
            {recoveryDoneMessage}
          </div>
        )}

        {/* Authentication Surface */}
        <div className="w-full fluent-card p-4 flex flex-col gap-3.5">
          {totpStep ? (
            <form
              className="flex flex-col gap-3.5"
              onSubmit={(e) => {
                e.preventDefault();
                void handleSubmitUnlock(
                  { method: "totp", code: totpCode },
                  totpCode
                );
              }}
            >
              <div className="flex flex-col gap-0.5 text-center">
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
                disabled={busy || lockoutSecs > 0}
                maxLength={6}
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ""))}
                placeholder={t.overlay.totpPlaceholder}
                className="wl-input px-4 py-2.5 text-center text-lg tracking-widest tabular-nums"
                dir="ltr"
              />
              <button
                type="submit"
                disabled={busy || lockoutSecs > 0 || totpCode.length !== 6}
                className="wl-transition wl-btn-primary w-full py-2.5 cursor-pointer"
              >
                {t.overlay.verifyTotpButton}
              </button>
            </form>
          ) : (
            <div key={activeTab} className="fluent-page-enter flex flex-col gap-3">
              {activeTab === "windows_hello" && (
                <div className="flex flex-col items-center text-center gap-3.5 py-2">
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
                      {isFa ? "احراز هویت با Windows Hello" : "Verify with Windows Hello"}
                    </div>
                    <p
                      className="text-[12px] mt-0.5"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {busy
                        ? t.overlay.helloWaiting
                        : isFa
                          ? "اثر انگشت، چهره یا پین ویندوز را تأیید کنید."
                          : "Confirm your identity using biometrics or Windows PIN."}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={busy || lockoutSecs > 0}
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

              {activeTab === "password" && (
                <form
                  className="flex flex-col gap-3"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void handleSubmitUnlock({
                      method: "password",
                      value: password,
                    });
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
                    disabled={busy || lockoutSecs > 0}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={t.overlay.passwordPlaceholder}
                    className="wl-input px-3.5 py-2.5"
                  />
                  <button
                    type="submit"
                    disabled={busy || lockoutSecs > 0 || password.length === 0}
                    className="wl-transition wl-btn-primary w-full py-2.5 cursor-pointer"
                  >
                    {t.overlay.unlockButton}
                  </button>
                </form>
              )}

              {activeTab === "pin" && (
                <PinPad
                  value={pin}
                  onChange={setPin}
                  scramble={prompt.pin_scramble}
                  scrambleSeed={pinAttemptSeed}
                  disabled={busy || lockoutSecs > 0}
                  onSubmit={() =>
                    void handleSubmitUnlock({ method: "pin", value: pin })
                  }
                />
              )}

              {activeTab === "pattern" && (
                <div className="flex flex-col items-center gap-2">
                  <PatternPad
                    grid={prompt.pattern_grid}
                    nodes={patternNodes}
                    onChange={setPatternNodes}
                    stealth={prompt.pattern_stealth}
                    disabled={busy || lockoutSecs > 0}
                    sizePx={220}
                    onComplete={(nodes) =>
                      void handleSubmitUnlock({
                        method: "pattern",
                        grid: prompt.pattern_grid,
                        nodes,
                      })
                    }
                  />
                  <p
                    className="wl-sm text-center"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {prompt.pattern_stealth
                      ? t.overlay.stealthPatternHint
                      : t.overlay.drawPatternHint}
                  </p>
                </div>
              )}

              {activeTab === "recovery_key" && (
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
                    disabled={busy || lockoutSecs > 0}
                    value={recoveryKey}
                    onChange={(e) => setRecoveryKey(e.target.value)}
                    placeholder="XXXX-XXXX-XXXX-XXXX"
                    className="wl-input px-3 py-2 tabular-nums"
                    dir="ltr"
                  />
                  <input
                    type="password"
                    disabled={busy || lockoutSecs > 0}
                    value={newMasterPassword}
                    onChange={(e) => setNewMasterPassword(e.target.value)}
                    placeholder={t.overlay.newMasterPasswordLabel}
                    className="wl-input px-3 py-2"
                  />
                  <div className="flex flex-col gap-1.5 py-0.5">
                    <label className="flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        disabled={busy || lockoutSecs > 0}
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
                        disabled={busy || lockoutSecs > 0}
                        checked={clearPattern}
                        onChange={(e) => setClearPattern(e.target.checked)}
                        className="w-4 h-4 accent-[var(--accent)]"
                      />
                      <span className="wl-sm" style={{ color: "var(--text-muted)" }}>
                        {t.overlay.clearPatternOnReset}
                      </span>
                    </label>
                  </div>
                  <button
                    type="submit"
                    disabled={
                      busy ||
                      lockoutSecs > 0 ||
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
            <p
              className="wl-sm font-medium text-center"
              style={{ color: "var(--danger-text)" }}
            >
              {error}
            </p>
          )}
        </div>

        {/* Windows Security Style "More choices" Progressive Disclosure */}
        {!totpStep && otherMethods.length > 0 && (
          <div className="w-full flex flex-col items-center gap-2">
            <button
              type="button"
              onClick={() => setMoreOptionsOpen((v) => !v)}
              className="wl-transition inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] text-[12.5px] font-medium hover:bg-[var(--bg-subtle-hover)] cursor-pointer"
              style={{ color: "var(--accent-text)" }}
            >
              <span>
                {isFa ? "گزینه‌های بیشتر برای بازگشایی" : "More choices"}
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
                        setActiveTab(m.id);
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

      {/* Footer with Anti-Capture Shield & Live Timeout Progress */}
      <div
        className="shrink-0 border-t"
        style={{
          borderColor: "var(--border-divider)",
          backgroundColor: "var(--bg-surface-secondary)",
        }}
      >
        <div className="h-[2px] w-full bg-transparent overflow-hidden">
          <div
            className="h-full transition-all duration-1000 ease-linear"
            style={{
              width: `${progressPct}%`,
              backgroundColor: "var(--accent)",
            }}
          />
        </div>
        <div className="px-5 py-2.5 flex items-center justify-between gap-3">
          <div
            className="flex items-center gap-2 text-[11.5px] tabular-nums"
            style={{ color: "var(--text-muted)" }}
          >
            <EyeOff className="w-3.5 h-3.5 shrink-0" />
            <span>
              {timeoutSecs > 0
                ? `${timeoutSecs}${t.common.secondsShort}`
                : "WDA_EXCLUDEFROMCAPTURE"}
            </span>
          </div>
          <button
            type="button"
            onClick={() => void handleCancel()}
            className="wl-transition wl-btn-secondary px-3 py-1 text-[12.5px] cursor-pointer"
          >
            {t.overlay.cancelAndClose}
          </button>
        </div>
      </div>
    </div>
  );
};
