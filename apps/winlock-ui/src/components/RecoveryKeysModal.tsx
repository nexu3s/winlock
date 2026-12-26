import React, { useState } from "react";
import { Check, Copy, Printer } from "lucide-react";
import { usePreferences } from "../i18n";

interface RecoveryKeysModalProps {
  keys: string[];
  requireAcknowledgement?: boolean;
  onConfirm: () => void;
  confirmLabel?: string;
}

export const RecoveryKeysModal: React.FC<RecoveryKeysModalProps> = ({
  keys,
  requireAcknowledgement = false,
  onConfirm,
  confirmLabel,
}) => {
  const { t } = usePreferences();
  const [copied, setCopied] = useState(false);
  const [acknowledged, setAcknowledged] = useState(!requireAcknowledgement);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(keys.join("\n"));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-6"
      style={{ backgroundColor: "var(--bg-smoke)" }}
    >
      <div
        className="rounded-[8px] border w-full max-w-lg p-6 flex flex-col gap-5"
        style={{
          backgroundColor: "var(--bg-dialog-body)",
          borderColor: "var(--border-subtle)",
          boxShadow: "var(--shadow-dialog)",
        }}
        role="dialog"
        aria-modal="true"
      >
        <div className="flex flex-col gap-1.5">
          <h2 className="wl-heading" style={{ color: "var(--text-primary)" }}>
            {t.onboarding.recoveryTitle}
          </h2>
          <p className="wl-body" style={{ color: "var(--text-muted)" }}>
            {t.onboarding.recoveryWarning}
          </p>
        </div>

        <div
          className="grid grid-cols-2 gap-2.5 p-4 rounded-lg border"
          style={{
            backgroundColor: "var(--bg-input)",
            borderColor: "var(--border-subtle)",
          }}
          dir="ltr"
        >
          {keys.map((key, idx) => (
            <div
              key={idx}
              className="text-[13px] font-mono font-medium tabular-nums tracking-wide whitespace-nowrap px-2.5 py-1.5 rounded-[4px] border text-center"
              style={{
                backgroundColor: "var(--bg-surface)",
                borderColor: "var(--border-subtle)",
                color: "var(--text-primary)",
              }}
            >
              {key}
            </div>
          ))}
        </div>

        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={handleCopy}
            className="wl-transition wl-btn-secondary px-3.5 py-1.5 cursor-pointer"
          >
            {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
            <span>{copied ? t.common.copied : t.common.copyAll}</span>
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="wl-transition wl-btn-secondary px-3.5 py-1.5 cursor-pointer"
          >
            <Printer className="w-4 h-4" />
            <span>{t.common.print}</span>
          </button>
        </div>

        {requireAcknowledgement && (
          <label className="flex items-center gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              checked={acknowledged}
              onChange={(e) => setAcknowledged(e.target.checked)}
              className="w-4 h-4 accent-[var(--accent)]"
            />
            <span className="wl-body" style={{ color: "var(--text-primary)" }}>
              {t.onboarding.recoveryAcknowledge}
            </span>
          </label>
        )}

        <div className="flex justify-end">
          <button
            type="button"
            disabled={!acknowledged}
            onClick={onConfirm}
            className="wl-transition wl-btn-primary px-5 py-2 cursor-pointer"
          >
            {confirmLabel ?? t.common.finish}
          </button>
        </div>
      </div>
    </div>
  );
};
