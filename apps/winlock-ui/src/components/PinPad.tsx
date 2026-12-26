import React, { useEffect, useMemo } from "react";
import { Delete, RotateCcw } from "lucide-react";
import { usePreferences } from "../i18n";

interface PinPadProps {
  value: string;
  onChange: (next: string) => void;
  onSubmit?: () => void;
  scramble?: boolean;
  scrambleSeed?: number;
  disabled?: boolean;
  maxLength?: number;
  minLength?: number;
  submitLabel?: string;
}

function shuffleDigits(): number[] {
  const digits = [1, 2, 3, 4, 5, 6, 7, 8, 9, 0];
  for (let i = digits.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [digits[i], digits[j]] = [digits[j], digits[i]];
  }
  return digits;
}

export const PinPad: React.FC<PinPadProps> = ({
  value,
  onChange,
  onSubmit,
  scramble = false,
  scrambleSeed = 0,
  disabled = false,
  maxLength = 12,
  minLength = 4,
  submitLabel,
}) => {
  const { t } = usePreferences();

  const layout = useMemo(() => {
    void scrambleSeed;
    return scramble ? shuffleDigits() : [1, 2, 3, 4, 5, 6, 7, 8, 9, 0];
  }, [scramble, scrambleSeed]);

  const appendDigit = (digit: number) => {
    if (disabled || value.length >= maxLength) return;
    onChange(`${value}${digit}`);
  };

  const handleBackspace = () => {
    if (disabled || value.length === 0) return;
    onChange(value.slice(0, -1));
  };

  const handleClear = () => {
    if (disabled || value.length === 0) return;
    onChange("");
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (disabled) return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT")
      ) {
        return;
      }
      if (/^[0-9]$/.test(e.key)) {
        e.preventDefault();
        if (value.length < maxLength) {
          onChange(`${value}${e.key}`);
        }
      } else if (e.key === "Backspace") {
        e.preventDefault();
        if (value.length > 0) onChange(value.slice(0, -1));
      } else if (e.key === "Enter" && onSubmit && value.length >= minLength) {
        e.preventDefault();
        onSubmit();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [disabled, maxLength, minLength, onChange, onSubmit, value]);

  const topNine = layout.slice(0, 9);
  const lastDigit = layout[9];

  return (
    <div className="flex flex-col items-center gap-3 w-full max-w-xs mx-auto" dir="ltr">
      <div
        className="w-full h-11 rounded-lg border px-4 flex items-center justify-between"
        style={{
          backgroundColor: "var(--bg-input)",
          borderColor: "var(--border-subtle)",
        }}
      >
        <div className="flex items-center gap-1.5 overflow-hidden">
          {value.length === 0 ? (
            <span className="wl-sm" style={{ color: "var(--text-muted)" }}>
              {t.onboarding.pinPlaceholder}
            </span>
          ) : (
            Array.from({ length: value.length }).map((_, i) => (
              <span
                key={i}
                className="w-2.5 h-2.5 rounded-full inline-block"
                style={{ backgroundColor: "var(--accent)" }}
              />
            ))
          )}
        </div>
        <span
          className="wl-sm tabular-nums"
          style={{ color: "var(--text-muted)" }}
        >
          {value.length}/{maxLength}
        </span>
      </div>

      {scramble && (
        <span className="wl-sm" style={{ color: "var(--text-muted)" }}>
          {t.overlay.scrambleActive}
        </span>
      )}

      <div className="grid grid-cols-3 gap-2 w-full">
        {topNine.map((digit) => (
          <button
            key={digit}
            type="button"
            disabled={disabled}
            onClick={() => appendDigit(digit)}
            className="wl-transition h-12 rounded-lg border font-semibold text-lg tabular-nums cursor-pointer"
            style={{
              backgroundColor: "var(--bg-surface)",
              borderColor: "var(--border-subtle)",
              color: "var(--text-primary)",
            }}
          >
            {digit}
          </button>
        ))}

        <button
          type="button"
          disabled={disabled || value.length === 0}
          onClick={handleClear}
          aria-label={t.common.clear}
          className="wl-transition h-12 rounded-lg border flex items-center justify-center cursor-pointer disabled:opacity-40"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-subtle)",
            color: "var(--text-muted)",
          }}
        >
          <RotateCcw className="w-4 h-4" />
        </button>

        <button
          type="button"
          disabled={disabled}
          onClick={() => appendDigit(lastDigit)}
          className="wl-transition h-12 rounded-lg border font-semibold text-lg tabular-nums cursor-pointer"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-subtle)",
            color: "var(--text-primary)",
          }}
        >
          {lastDigit}
        </button>

        <button
          type="button"
          disabled={disabled || value.length === 0}
          onClick={handleBackspace}
          aria-label={t.common.backspace}
          className="wl-transition h-12 rounded-lg border flex items-center justify-center cursor-pointer disabled:opacity-40"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-subtle)",
            color: "var(--text-muted)",
          }}
        >
          <Delete className="w-4 h-4" />
        </button>
      </div>

      {onSubmit && (
        <button
          type="button"
          disabled={disabled || value.length < minLength}
          onClick={onSubmit}
          className="wl-transition wl-btn-primary w-full py-2.5 rounded-lg cursor-pointer"
        >
          {submitLabel ?? t.overlay.unlockButton}
        </button>
      )}
    </div>
  );
};
