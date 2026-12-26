import React, { useEffect, useState } from "react";
import { Fingerprint, X } from "lucide-react";
import { isTauriRuntime, tauriApi } from "../api/tauri";
import { usePreferences } from "../i18n";
import type {
  AuthProof,
  CredentialInput,
  SecurityConfigSnapshot,
} from "../types/ipc";
import { PatternPad } from "./PatternPad";
import { PinPad } from "./PinPad";

interface AuthPromptModalProps {
  open: boolean;
  title: string;
  description: string;
  securityConfig: SecurityConfigSnapshot | null;
  helloAvailable: boolean;
  onCancel: () => void;
  onAuthenticated: (proof: AuthProof) => void | Promise<void>;
}

type ModalMethod = "password" | "pin" | "pattern" | "windows_hello";

export const AuthPromptModal: React.FC<AuthPromptModalProps> = ({
  open,
  title,
  description,
  securityConfig,
  helloAvailable,
  onCancel,
  onAuthenticated,
}) => {
  const { t } = usePreferences();
  const [method, setMethod] = useState<ModalMethod>("password");
  const [password, setPassword] = useState("");
  const [pin, setPin] = useState("");
  const [pinAttemptSeed, setPinAttemptSeed] = useState(0);
  const [patternNodes, setPatternNodes] = useState<number[]>([]);
  const [totpStep, setTotpStep] = useState(false);
  const [pendingPrimaryCred, setPendingPrimaryCred] =
    useState<CredentialInput | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [localHelloAvailable, setLocalHelloAvailable] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setMethod("password");
      setPassword("");
      setPin("");
      setPinAttemptSeed(0);
      setPatternNodes([]);
      setTotpStep(false);
      setPendingPrimaryCred(null);
      setTotpCode("");
      setError(null);
      setBusy(false);

      if (isTauriRuntime()) {
        void tauriApi
          .checkWindowsHelloAvailability()
          .then((res) => setLocalHelloAvailable(res.available))
          .catch(() => setLocalHelloAvailable(false));
      }
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        onCancel();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onCancel]);

  if (!open) return null;

  const canUseHello =
    Boolean(securityConfig?.windows_hello_enabled) &&
    (helloAvailable || localHelloAvailable);

  const availableMethods: Array<{ id: ModalMethod; label: string }> = [
    { id: "password", label: t.overlay.methodPassword },
  ];
  if (securityConfig?.pin_configured) {
    availableMethods.push({ id: "pin", label: t.overlay.methodPin });
  }
  if (securityConfig?.pattern_configured) {
    availableMethods.push({ id: "pattern", label: t.overlay.methodPattern });
  }
  if (canUseHello) {
    availableMethods.push({ id: "windows_hello", label: t.overlay.methodHello });
  }

  const verifyCredential = async (
    credential: CredentialInput,
    explicitTotp?: string | null
  ) => {
    setBusy(true);
    setError(null);
    try {
      const code =
        explicitTotp !== undefined
          ? explicitTotp
          : securityConfig?.totp_enabled
            ? totpCode.trim() || null
            : null;
      const res = await tauriApi.verifyAuth(credential, code);
      if (res.verified) {
        const proof: AuthProof = res.admin_token
          ? { proof_kind: "admin_token", token: res.admin_token }
          : { proof_kind: "credential", credential, totp_code: code };
        await onAuthenticated(proof);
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
  };

  const handleWindowsHello = async () => {
    setBusy(true);
    setError(null);
    try {
      const result = await tauriApi.triggerWindowsHello(title);
      if (result.status === "verified" && result.ui_session_nonce) {
        await verifyCredential({
          method: "windows_hello",
          ui_session_nonce: result.ui_session_nonce,
        });
      } else if (result.status !== "canceled") {
        setError(result.detail ?? t.overlay.invalidCredentials);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-6"
      style={{ backgroundColor: "var(--bg-smoke)" }}
    >
      <div
        className="fluent-dialog-enter rounded-[8px] border w-full max-w-md p-6 flex flex-col gap-5"
        style={{
          backgroundColor: "var(--bg-dialog-body)",
          borderColor: "var(--border-subtle)",
          boxShadow: "var(--shadow-dialog)",
        }}
        role="dialog"
        aria-modal="true"
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex flex-col gap-1">
            <h2 className="wl-heading" style={{ color: "var(--text-primary)" }}>
              {title}
            </h2>
            <p className="wl-sm" style={{ color: "var(--text-muted)" }}>
              {description}
            </p>
          </div>
          <button
            type="button"
            onClick={onCancel}
            aria-label={t.common.close}
            className="p-1.5 rounded-lg cursor-pointer"
            style={{ color: "var(--text-muted)" }}
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {totpStep && pendingPrimaryCred ? (
          <form
            className="flex flex-col gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              void verifyCredential(pendingPrimaryCred, totpCode.trim());
            }}
          >
            <label
              className="wl-sm font-medium"
              style={{ color: "var(--text-primary)" }}
            >
              {t.security.totpCodeLabel}
            </label>
            <input
              type="text"
              autoFocus
              inputMode="numeric"
              maxLength={6}
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ""))}
              placeholder={t.overlay.totpPlaceholder}
              className="wl-input px-3.5 py-2.5 rounded-lg tabular-nums text-center tracking-widest"
              dir="ltr"
            />
            <div className="flex justify-end gap-2.5">
              <button
                type="button"
                onClick={() => {
                  setTotpStep(false);
                  setPendingPrimaryCred(null);
                  setTotpCode("");
                  setError(null);
                }}
                className="wl-transition wl-btn-secondary px-4 py-2 rounded-lg cursor-pointer"
              >
                {t.common.cancel}
              </button>
              <button
                type="submit"
                disabled={busy || totpCode.trim().length < 6}
                className="wl-transition wl-btn-primary px-4 py-2 rounded-lg cursor-pointer"
              >
                {t.common.confirm}
              </button>
            </div>
          </form>
        ) : (
          <>
            {availableMethods.length > 1 && (
              <div
                className="grid gap-1 p-1 rounded-lg border"
                style={{
                  gridTemplateColumns: `repeat(${availableMethods.length}, minmax(0, 1fr))`,
                  backgroundColor: "var(--bg-input)",
                  borderColor: "var(--border-subtle)",
                }}
                role="tablist"
              >
                {availableMethods.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    role="tab"
                    aria-selected={method === m.id}
                    onClick={() => {
                      setMethod(m.id);
                      setError(null);
                    }}
                    className="wl-transition py-1.5 rounded-md wl-sm font-medium cursor-pointer"
                    style={{
                      backgroundColor:
                        method === m.id ? "var(--bg-surface)" : "transparent",
                      color:
                        method === m.id
                          ? "var(--text-primary)"
                          : "var(--text-muted)",
                    }}
                  >
                    {m.label}
                  </button>
                ))}
              </div>
            )}

            {method === "password" && (
              <form
                className="flex flex-col gap-3"
                onSubmit={(e) => {
                  e.preventDefault();
                  void verifyCredential({ method: "password", value: password });
                }}
              >
                <input
                  type="password"
                  autoFocus
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={t.overlay.passwordPlaceholder}
                  className="wl-input px-3.5 py-2.5 rounded-lg"
                />
                <div className="flex justify-end gap-2.5">
                  <button
                    type="button"
                    onClick={onCancel}
                    className="wl-transition wl-btn-secondary px-4 py-2 rounded-lg cursor-pointer"
                  >
                    {t.common.cancel}
                  </button>
                  <button
                    type="submit"
                    disabled={busy || password.length < 1}
                    className="wl-transition wl-btn-primary px-4 py-2 rounded-lg cursor-pointer"
                  >
                    {t.common.confirm}
                  </button>
                </div>
              </form>
            )}

            {method === "pin" && (
              <div className="flex flex-col gap-3">
                <PinPad
                  value={pin}
                  onChange={setPin}
                  disabled={busy}
                  scramble={securityConfig?.pin_scramble ?? false}
                  scrambleSeed={pinAttemptSeed}
                  submitLabel={t.common.confirm}
                  onSubmit={() => void verifyCredential({ method: "pin", value: pin })}
                />
                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={onCancel}
                    className="wl-transition wl-btn-secondary px-4 py-1.5 rounded-lg cursor-pointer"
                  >
                    {t.common.cancel}
                  </button>
                </div>
              </div>
            )}

            {method === "pattern" && (
              <div className="flex flex-col items-center gap-3">
                <PatternPad
                  grid={securityConfig?.pattern_grid ?? "grid3x3"}
                  nodes={patternNodes}
                  onChange={setPatternNodes}
                  stealth={securityConfig?.pattern_stealth ?? false}
                  disabled={busy}
                  onComplete={(nodes) =>
                    void verifyCredential({
                      method: "pattern",
                      grid: securityConfig?.pattern_grid ?? "grid3x3",
                      nodes,
                    })
                  }
                />
                <div className="w-full flex justify-end">
                  <button
                    type="button"
                    onClick={onCancel}
                    className="wl-transition wl-btn-secondary px-4 py-1.5 rounded-lg cursor-pointer"
                  >
                    {t.common.cancel}
                  </button>
                </div>
              </div>
            )}

            {method === "windows_hello" && (
              <div className="flex flex-col items-center gap-3 py-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleWindowsHello()}
                  className="wl-transition wl-btn-primary w-full py-2.5 rounded-lg flex items-center justify-center gap-2 cursor-pointer"
                >
                  <Fingerprint className="w-5 h-5" />
                  <span>{t.overlay.helloButton}</span>
                </button>
                <button
                  type="button"
                  onClick={onCancel}
                  className="wl-transition wl-btn-secondary px-4 py-1.5 rounded-lg cursor-pointer self-end"
                >
                  {t.common.cancel}
                </button>
              </div>
            )}
          </>
        )}

        {error && (
          <p className="wl-sm font-medium" style={{ color: "var(--danger-text)" }}>
            {error}
          </p>
        )}
      </div>
    </div>
  );
};
