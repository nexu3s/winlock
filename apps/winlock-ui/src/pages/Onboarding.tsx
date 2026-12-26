import React, { useEffect, useState } from "react";
import { CheckCircle2, Fingerprint, ShieldCheck, Sparkles } from "lucide-react";
import { tauriApi } from "../api/tauri";
import winlockLogo from "../assets/winlock-logo.png";
import { FluentInfoBar } from "../components/fluent";
import { PatternPad } from "../components/PatternPad";
import { RecoveryKeysModal } from "../components/RecoveryKeysModal";
import { useAdminAuth } from "../context/AdminAuthContext";
import { usePreferences } from "../i18n";
import type {
  AuthProof,
  HelloAvailabilityDto,
  PatternGridSize,
  TotpEnrollment,
} from "../types/ipc";

interface OnboardingProps {
  onInitialized: () => void;
}

function passwordStrength(pw: string): { score: number; labelEn: string; labelFa: string } {
  if (pw.length === 0) return { score: 0, labelEn: "", labelFa: "" };
  let score = 0;
  if (pw.length >= 8) score += 1;
  if (pw.length >= 12) score += 1;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score += 1;
  if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) score += 1;
  if (score <= 1) return { score: 1, labelEn: "Weak", labelFa: "ضعیف" };
  if (score === 2) return { score: 2, labelEn: "Fair", labelFa: "متوسط" };
  if (score === 3) return { score: 3, labelEn: "Strong", labelFa: "قوی" };
  return { score: 4, labelEn: "Very strong", labelFa: "بسیار قوی" };
}

export const Onboarding: React.FC<OnboardingProps> = ({ onInitialized }) => {
  const { t, language, setLanguage, theme, setTheme } = usePreferences();
  const isFa = language === "fa";
  const { setAdminToken } = useAdminAuth();

  const [step, setStep] = useState<1 | 2 | 3 | 4>(1);
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pin, setPin] = useState("");
  const [patternGrid, setPatternGrid] = useState<PatternGridSize>("grid3x3");
  const [patternNodes, setPatternNodes] = useState<number[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Step 4 (post-init enhanced security: Windows Hello & TOTP 2FA) + Recovery Keys modal
  const [sessionToken, setSessionToken] = useState<string | null>(null);
  const [pendingRecoveryKeys, setPendingRecoveryKeys] = useState<string[] | null>(null);
  const [showRecoveryModal, setShowRecoveryModal] = useState(false);

  const [helloAvail, setHelloAvail] = useState<HelloAvailabilityDto | null>(null);
  const [helloEnabled, setHelloEnabled] = useState(false);
  const [totpEnrollment, setTotpEnrollment] = useState<TotpEnrollment | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [totpEnabled, setTotpEnabled] = useState(false);

  useEffect(() => {
    void tauriApi
      .checkWindowsHelloAvailability()
      .then(setHelloAvail)
      .catch(() => {});
  }, []);

  const authProof = (): AuthProof =>
    sessionToken
      ? { proof_kind: "admin_token", token: sessionToken }
      : {
          proof_kind: "credential",
          credential: { method: "password", value: masterPassword },
          totp_code: null,
        };

  const handleNextFromStep2 = (e: React.FormEvent) => {
    e.preventDefault();
    if (masterPassword.length < 8 || masterPassword.length > 256) {
      setError(t.onboarding.passwordTooShort);
      return;
    }
    if (masterPassword !== confirmPassword) {
      setError(t.onboarding.passwordMismatch);
      return;
    }
    setError(null);
    setStep(3);
  };

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedPin = pin.trim();
    if (trimmedPin.length > 0 && !/^\d{4,12}$/.test(trimmedPin)) {
      setError(t.onboarding.pinInvalid);
      return;
    }
    if (patternNodes.length > 0 && patternNodes.length < 4) {
      setError(t.onboarding.patternTooShort);
      return;
    }

    setBusy(true);
    setError(null);
    try {
      const result = await tauriApi.initializeVault({
        masterPassword,
        pin: trimmedPin.length > 0 ? trimmedPin : null,
        pattern:
          patternNodes.length >= 4 ? [patternGrid, patternNodes] : null,
        language,
        theme,
      });
      if (result.admin_token) {
        setSessionToken(result.admin_token);
        setAdminToken(result.admin_token);
      }
      setPendingRecoveryKeys(result.recovery_keys);
      setStep(4);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleEnableHello = async () => {
    setError(null);
    setBusy(true);
    try {
      const res = await tauriApi.triggerWindowsHello(
        isFa ? "فعال‌سازی Windows Hello در WinLock" : "Enable Windows Hello for WinLock"
      );
      if (res.status !== "verified") {
        throw new Error(
          res.detail ??
            (isFa ? "تأیید Windows Hello انجام نشد." : "Windows Hello verification was not completed.")
        );
      }
      await tauriApi.updateAuthMethod(authProof(), {
        method: "windows_hello",
        ui_session_nonce: res.ui_session_nonce ?? "verified",
      });
      // Re-acquire fresh admin token since updateAuthMethod revokes old tokens (SEC-05).
      const refreshed = await tauriApi.verifyAuth({
        method: "password",
        value: masterPassword,
      });
      if (refreshed.admin_token) {
        setSessionToken(refreshed.admin_token);
        setAdminToken(refreshed.admin_token);
      }
      setHelloEnabled(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleBeginTotp = async () => {
    setError(null);
    setBusy(true);
    try {
      const enrollment = await tauriApi.beginTotpSetup(authProof(), "WinLock");
      setTotpEnrollment(enrollment);
      setTotpCode("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!totpEnrollment) return;
    setError(null);
    setBusy(true);
    try {
      await tauriApi.confirmTotpSetup(
        authProof(),
        totpEnrollment.secret_base32,
        totpCode.trim()
      );
      setTotpEnabled(true);
      setTotpEnrollment(null);
      setTotpCode("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const strength = passwordStrength(masterPassword);
  const strengthColor =
    strength.score <= 1
      ? "var(--danger)"
      : strength.score === 2
        ? "var(--warning)"
        : "var(--success)";

  const stepItems = [
    { num: 1, label: t.onboarding.stepPreferences },
    { num: 2, label: t.onboarding.stepPassword },
    { num: 3, label: isFa ? "پین و الگو" : "PIN & pattern" },
    { num: 4, label: isFa ? "Hello و 2FA" : "Hello & 2FA" },
  ];

  return (
    <div
      className="min-h-full w-full flex items-center justify-center p-6"
      style={{ backgroundColor: "transparent" }}
    >
      <div className="fluent-card fluent-dialog-enter rounded-[8px] w-full max-w-2xl p-7 flex flex-col gap-5">
        {/* Header */}
        <div className="flex items-center gap-3.5">
          <img
            src={winlockLogo}
            alt="WinLock"
            className="w-12 h-12 object-contain shrink-0"
          />
          <div className="flex flex-col">
            <h1 className="wl-h1" style={{ color: "var(--text-primary)" }}>
              {t.onboarding.title}
            </h1>
            <p className="wl-sm" style={{ color: "var(--text-muted)" }}>
              {t.onboarding.subtitle}
            </p>
          </div>
        </div>

        {/* 4-Step Progress Bar */}
        <div
          className="grid grid-cols-4 gap-2 pb-4 border-b"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          {stepItems.map((item) => {
            const completed = step > item.num;
            const active = step === item.num;
            return (
              <div key={item.num} className="flex items-center gap-2 min-w-0">
                <span
                  className="w-6 h-6 rounded-full flex items-center justify-center wl-sm font-semibold tabular-nums shrink-0"
                  style={{
                    backgroundColor:
                      completed || active ? "var(--accent-btn)" : "var(--bg-input)",
                    color:
                      completed || active
                        ? "var(--accent-fg)"
                        : "var(--text-muted)",
                  }}
                >
                  {completed ? "✓" : item.num}
                </span>
                <span
                  className="wl-sm font-medium truncate"
                  style={{
                    color: active ? "var(--text-primary)" : "var(--text-muted)",
                  }}
                >
                  {item.label}
                </span>
              </div>
            );
          })}
        </div>

        {error && (
          <FluentInfoBar
            severity="error"
            message={error}
            onDismiss={() => setError(null)}
          />
        )}

        {/* STEP 1: Language & Theme */}
        {step === 1 && (
          <div key="step1" className="fluent-page-enter flex flex-col gap-5">
            <div className="flex flex-col gap-2">
              <label
                className="wl-body font-medium"
                style={{ color: "var(--text-primary)" }}
              >
                {t.onboarding.languageLabel}
              </label>
              <div
                className="grid grid-cols-2 p-1 rounded-[6px] border"
                style={{
                  backgroundColor: "var(--bg-input)",
                  borderColor: "var(--border-subtle)",
                }}
              >
                <button
                  type="button"
                  onClick={() => setLanguage("en")}
                  className="wl-transition py-2 rounded-[4px] wl-body font-medium cursor-pointer"
                  style={{
                    backgroundColor:
                      language === "en" ? "var(--bg-surface)" : "transparent",
                    color:
                      language === "en"
                        ? "var(--text-primary)"
                        : "var(--text-muted)",
                  }}
                >
                  {t.nav.langEn}
                </button>
                <button
                  type="button"
                  onClick={() => setLanguage("fa")}
                  className="wl-transition py-2 rounded-[4px] wl-body font-medium cursor-pointer"
                  style={{
                    backgroundColor:
                      language === "fa" ? "var(--bg-surface)" : "transparent",
                    color:
                      language === "fa"
                        ? "var(--text-primary)"
                        : "var(--text-muted)",
                  }}
                >
                  {t.nav.langFa}
                </button>
              </div>
            </div>

            <div className="flex flex-col gap-2">
              <label
                className="wl-body font-medium"
                style={{ color: "var(--text-primary)" }}
              >
                {t.onboarding.themeLabel}
              </label>
              <div
                className="grid grid-cols-3 p-1 rounded-[6px] border"
                style={{
                  backgroundColor: "var(--bg-input)",
                  borderColor: "var(--border-subtle)",
                }}
              >
                <button
                  type="button"
                  onClick={() => setTheme("system")}
                  className="wl-transition py-2 rounded-[4px] wl-body font-medium cursor-pointer"
                  style={{
                    backgroundColor:
                      theme === "system" ? "var(--bg-surface)" : "transparent",
                    color:
                      theme === "system"
                        ? "var(--text-primary)"
                        : "var(--text-muted)",
                  }}
                >
                  {isFa ? "هماهنگ با ویندوز" : "Follow Windows"}
                </button>
                <button
                  type="button"
                  onClick={() => setTheme("light")}
                  className="wl-transition py-2 rounded-[4px] wl-body font-medium cursor-pointer"
                  style={{
                    backgroundColor:
                      theme === "light" ? "var(--bg-surface)" : "transparent",
                    color:
                      theme === "light"
                        ? "var(--text-primary)"
                        : "var(--text-muted)",
                  }}
                >
                  {t.nav.themeLight}
                </button>
                <button
                  type="button"
                  onClick={() => setTheme("dark")}
                  className="wl-transition py-2 rounded-[4px] wl-body font-medium cursor-pointer"
                  style={{
                    backgroundColor:
                      theme === "dark" ? "var(--bg-surface)" : "transparent",
                    color:
                      theme === "dark"
                        ? "var(--text-primary)"
                        : "var(--text-muted)",
                  }}
                >
                  {t.nav.themeDark}
                </button>
              </div>
            </div>

            <FluentInfoBar
              severity="info"
              message={
                isFa
                  ? "این راه‌انداز مرحله‌به‌مرحله به شما کمک می‌کند رمز اصلی، پین، الگو، Windows Hello و کد دو مرحله‌ای Authenticator را یکجا تنظیم کنید."
                  : "This guided wizard walks you through setting up your Master Password, optional PIN/Pattern, Windows Hello, and 2FA Authenticator."
              }
            />

            <div className="flex justify-end pt-1">
              <button
                type="button"
                onClick={() => setStep(2)}
                className="wl-transition wl-btn-primary px-6 py-1.5 cursor-pointer"
              >
                {t.common.next}
              </button>
            </div>
          </div>
        )}

        {/* STEP 2: Master Password */}
        {step === 2 && (
          <form
            key="step2"
            onSubmit={handleNextFromStep2}
            className="fluent-page-enter flex flex-col gap-4"
          >
            <div className="flex flex-col gap-1.5">
              <label
                className="wl-body font-medium"
                style={{ color: "var(--text-primary)" }}
              >
                {t.onboarding.masterPasswordLabel}
              </label>
              <input
                type="password"
                autoFocus
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
                placeholder={isFa ? "حداقل ۸ کاراکتر" : "At least 8 characters"}
                className="wl-input px-3.5 py-2"
              />
              {strength.score > 0 && (
                <div className="flex items-center gap-2 mt-1">
                  <div className="flex-1 flex gap-1 h-1.5">
                    {[1, 2, 3, 4].map((bar) => (
                      <span
                        key={bar}
                        className="flex-1 rounded-full transition-colors"
                        style={{
                          backgroundColor:
                            bar <= strength.score
                              ? strengthColor
                              : "var(--border-subtle)",
                        }}
                      />
                    ))}
                  </div>
                  <span className="text-[11.5px] font-medium" style={{ color: strengthColor }}>
                    {isFa ? strength.labelFa : strength.labelEn}
                  </span>
                </div>
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <label
                className="wl-body font-medium"
                style={{ color: "var(--text-primary)" }}
              >
                {t.onboarding.confirmPasswordLabel}
              </label>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="wl-input px-3.5 py-2"
              />
            </div>

            <div className="flex justify-between pt-2">
              <button
                type="button"
                onClick={() => {
                  setError(null);
                  setStep(1);
                }}
                className="wl-transition wl-btn-secondary px-4 py-1.5 cursor-pointer"
              >
                {t.common.back}
              </button>
              <button
                type="submit"
                className="wl-transition wl-btn-primary px-6 py-1.5 cursor-pointer"
              >
                {t.common.next}
              </button>
            </div>
          </form>
        )}

        {/* STEP 3: Optional PIN & Pattern Lock */}
        {step === 3 && (
          <form
            key="step3"
            onSubmit={(e) => void handleCreateVault(e)}
            className="fluent-page-enter flex flex-col gap-4"
          >
            <p className="text-[13px]" style={{ color: "var(--text-muted)" }}>
              {isFa
                ? "اختیاری — می‌توانید همین الان پین عددی یا الگو تعیین کنید، یا این بخش را خالی بگذارید و مستقیم به مرحله بعد بروید."
                : "Optional — add a quick numeric PIN or Pattern Lock now, or leave them blank to continue."}
            </p>

            <div className="flex flex-col gap-1.5">
              <label
                className="wl-body font-medium"
                style={{ color: "var(--text-primary)" }}
              >
                {t.onboarding.optionalPinLabel}
              </label>
              <input
                type="password"
                inputMode="numeric"
                maxLength={12}
                value={pin}
                onChange={(e) => setPin(e.target.value.replace(/\D/g, ""))}
                placeholder={t.onboarding.pinPlaceholder}
                className="wl-input px-3.5 py-2 tabular-nums"
                dir="ltr"
              />
            </div>

            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between gap-3">
                <label
                  className="wl-body font-medium"
                  style={{ color: "var(--text-primary)" }}
                >
                  {t.onboarding.optionalPatternLabel}
                </label>
                <div
                  className="grid grid-cols-3 p-1 rounded-[6px] border"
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
                        className="wl-transition px-2.5 py-1 rounded-[4px] wl-sm font-medium tabular-nums cursor-pointer"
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

              <PatternPad
                grid={patternGrid}
                nodes={patternNodes}
                onChange={setPatternNodes}
                sizePx={196}
              />
            </div>

            <div className="flex justify-between pt-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setError(null);
                  setStep(2);
                }}
                className="wl-transition wl-btn-secondary px-4 py-1.5 cursor-pointer"
              >
                {t.common.back}
              </button>
              <button
                type="submit"
                disabled={busy}
                className="wl-transition wl-btn-primary px-5 py-1.5 cursor-pointer"
              >
                {busy
                  ? t.onboarding.initializing
                  : isFa
                    ? "ساخت گاوصندوق و ادامه"
                    : "Create vault & continue"}
              </button>
            </div>
          </form>
        )}

        {/* STEP 4: Optional Windows Hello & Authenticator (TOTP 2FA) */}
        {step === 4 && (
          <div key="step4" className="fluent-page-enter flex flex-col gap-4">
            <FluentInfoBar
              severity="success"
              title={isFa ? "گاوصندوق رمزنگاری‌شده ساخته شد!" : "Encrypted vault created!"}
              message={
                isFa
                  ? "در صورت تمایل همین الان Windows Hello یا کد دو مرحله‌ای Authenticator را فعال کنید، یا این مرحله را رد کنید."
                  : "Optionally enable Windows Hello biometrics or 2FA Authenticator right now, or skip to finish setup."
              }
            />

            {/* Windows Hello setup card */}
            <div className="fluent-card p-4 flex items-center justify-between gap-4">
              <div className="flex items-center gap-3.5 min-w-0">
                <div
                  className="w-9 h-9 rounded-[6px] flex items-center justify-center shrink-0"
                  style={{
                    backgroundColor: "var(--accent-tint)",
                    color: "var(--accent)",
                  }}
                >
                  <Fingerprint className="w-5 h-5" />
                </div>
                <div className="min-w-0">
                  <div className="text-[14px] font-medium">Windows Hello</div>
                  <div
                    className="text-[12px] mt-0.5"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {helloAvail?.available
                      ? isFa
                        ? "بازگشایی سریع و پیش‌فرض با اثر انگشت، چهره یا پین ویندوز"
                        : "Fast default unlock with fingerprint, face, or Windows PIN"
                      : isFa
                        ? "سخت‌افزار Windows Hello روی این دستگاه فعال نیست"
                        : "Windows Hello is not currently configured on this PC"}
                  </div>
                </div>
              </div>
              {helloEnabled ? (
                <span
                  className="inline-flex items-center gap-1.5 px-3 py-1 rounded-[4px] text-[12.5px] font-medium shrink-0"
                  style={{
                    backgroundColor: "var(--success-tint)",
                    color: "var(--success-text)",
                  }}
                >
                  <CheckCircle2 className="w-4 h-4" />
                  <span>{t.common.enabled}</span>
                </span>
              ) : (
                <button
                  type="button"
                  disabled={busy || !helloAvail?.available}
                  onClick={() => void handleEnableHello()}
                  className="wl-transition wl-btn-primary wl-card-action-btn shrink-0 cursor-pointer"
                >
                  {isFa ? "فعال‌سازی Windows Hello" : "Enable Windows Hello"}
                </button>
              )}
            </div>

            {/* TOTP 2FA setup card */}
            <div className="fluent-card overflow-hidden">
              <div className="p-4 flex items-center justify-between gap-4">
                <div className="flex items-center gap-3.5 min-w-0">
                  <div
                    className="w-9 h-9 rounded-[6px] flex items-center justify-center shrink-0"
                    style={{
                      backgroundColor: "var(--accent-tint)",
                      color: "var(--accent)",
                    }}
                  >
                    <ShieldCheck className="w-5 h-5" />
                  </div>
                  <div className="min-w-0">
                    <div className="text-[14px] font-medium">
                      {isFa
                        ? "احراز هویت دو مرحله‌ای (Authenticator)"
                        : "Two-factor Authenticator (TOTP)"}
                    </div>
                    <div
                      className="text-[12px] mt-0.5"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {isFa
                        ? "الزام کد ۶ رقمی Google / Microsoft Authenticator برای حداکثر امنیت"
                        : "Require a 6-digit code from Google or Microsoft Authenticator"}
                    </div>
                  </div>
                </div>
                {totpEnabled ? (
                  <span
                    className="inline-flex items-center gap-1.5 px-3 py-1 rounded-[4px] text-[12.5px] font-medium shrink-0"
                    style={{
                      backgroundColor: "var(--success-tint)",
                      color: "var(--success-text)",
                    }}
                  >
                    <CheckCircle2 className="w-4 h-4" />
                    <span>{t.common.enabled}</span>
                  </span>
                ) : (
                  !totpEnrollment && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleBeginTotp()}
                      className="wl-transition wl-btn-secondary wl-card-action-btn shrink-0 cursor-pointer"
                    >
                      {isFa ? "راه‌اندازی Authenticator" : "Set up authenticator"}
                    </button>
                  )
                )}
              </div>

              {totpEnrollment && !totpEnabled && (
                <form
                  onSubmit={(e) => void handleConfirmTotp(e)}
                  className="p-4 border-t flex flex-wrap items-center gap-5"
                  style={{
                    backgroundColor: "var(--bg-surface-secondary)",
                    borderColor: "var(--border-divider)",
                  }}
                >
                  <div className="p-2.5 rounded-[6px] bg-white shrink-0">
                    <img
                      src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(totpEnrollment.qr_svg)}`}
                      alt="TOTP QR Code"
                      className="w-32 h-32 block"
                    />
                  </div>
                  <div className="flex-1 min-w-[200px] flex flex-col gap-2.5">
                    <p className="text-[12.5px]" style={{ color: "var(--text-muted)" }}>
                      {t.security.totpScanPrompt}
                    </p>
                    <div
                      className="text-[12.5px] font-mono select-all"
                      style={{ color: "var(--text-primary)" }}
                      dir="ltr"
                    >
                      {totpEnrollment.secret_base32}
                    </div>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        value={totpCode}
                        onChange={(e) =>
                          setTotpCode(e.target.value.replace(/\D/g, ""))
                        }
                        placeholder="000000"
                        className="wl-input px-3 py-1.5 w-32 tabular-nums text-center"
                        dir="ltr"
                      />
                      <button
                        type="submit"
                        disabled={busy || totpCode.length !== 6}
                        className="wl-transition wl-btn-primary px-4 py-1.5 cursor-pointer"
                      >
                        {t.security.confirmTotp}
                      </button>
                      <button
                        type="button"
                        onClick={() => setTotpEnrollment(null)}
                        className="wl-transition wl-btn-secondary px-3 py-1.5 cursor-pointer"
                      >
                        {t.common.cancel}
                      </button>
                    </div>
                  </div>
                </form>
              )}
            </div>

            <div className="flex items-center justify-between pt-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => setShowRecoveryModal(true)}
                className="wl-transition wl-btn-secondary px-4 py-1.5 cursor-pointer"
              >
                {isFa ? "رد کردن فعلاً (Skip)" : "Skip for now"}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => setShowRecoveryModal(true)}
                className="wl-transition wl-btn-primary px-5 py-1.5 cursor-pointer"
              >
                <Sparkles className="w-4 h-4" />
                <span>
                  {isFa ? "مشاهده کلیدهای بازیابی و ورود" : "View recovery keys & finish"}
                </span>
              </button>
            </div>
          </div>
        )}
      </div>

      {showRecoveryModal && pendingRecoveryKeys && (
        <RecoveryKeysModal
          keys={pendingRecoveryKeys}
          requireAcknowledgement
          confirmLabel={t.onboarding.enterWorkspace}
          onConfirm={() => {
            setShowRecoveryModal(false);
            setPendingRecoveryKeys(null);
            onInitialized();
          }}
        />
      )}
    </div>
  );
};
