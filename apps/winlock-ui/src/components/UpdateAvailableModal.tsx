import React, { useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  Download,
  ExternalLink,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { tauriApi, tauriEvents } from "../api/tauri";
import winlockLogo from "../assets/winlock-logo.png";
import { usePreferences } from "../i18n";
import type { UpdateCheckResult, UpdateDownloadProgress } from "../types/ipc";

interface UpdateAvailableModalProps {
  open: boolean;
  update: UpdateCheckResult | null;
  onRemindLater: () => void;
  onSkipVersion: (version: string) => void;
}

function formatBytes(bytes?: number | null): string {
  if (!bytes || bytes <= 0) return "";
  const mb = bytes / (1024 * 1024);
  if (mb >= 1) return `${mb.toFixed(1)} MB`;
  return `${Math.round(bytes / 1024)} KB`;
}

function extractHighlights(notes?: string | null): string[] {
  if (!notes) return [];
  const lines = notes
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith("- ") || l.startsWith("* "))
    .map((l) =>
      l
        .replace(/^[-*]\s+/, "")
        .replace(/\*\*/g, "")
        .replace(/`/g, "")
        .trim()
    )
    .filter((l) => l.length > 0);
  return lines.slice(0, 6);
}

export const UpdateAvailableModal: React.FC<UpdateAvailableModalProps> = ({
  open,
  update,
  onRemindLater,
  onSkipVersion,
}) => {
  const { language } = usePreferences();
  const isFa = language === "fa";

  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<UpdateDownloadProgress | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      setBusy(false);
      setProgress(null);
      setError(null);
      return;
    }
    const unlisten = tauriEvents.onUpdateProgress((p) => {
      setProgress(p);
      if (p.stage === "error" && p.message) {
        setError(p.message);
      }
    });
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) {
        onRemindLater();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      void unlisten.then((fn) => fn());
    };
  }, [open, busy, onRemindLater]);

  const highlights = useMemo(
    () => extractHighlights(update?.release_notes),
    [update?.release_notes]
  );

  if (!open || !update || update.status !== "update_available") return null;

  const canDirectInstall = Boolean(
    update.installer_url && update.installer_sha256 && update.installer_name
  );
  const latestTag = update.latest_version ?? "";

  const handleInstallNow = async () => {
    if (!canDirectInstall) {
      if (update.release_url) {
        void tauriApi.openExternalUrl(update.release_url).catch(() => {});
      }
      return;
    }
    setBusy(true);
    setError(null);
    setProgress({
      stage: "downloading",
      downloaded_bytes: 0,
      total_bytes: update.installer_size_bytes ?? 0,
      percent: 0,
      message: null,
    });
    try {
      await tauriApi.downloadAndInstallUpdate({
        installerUrl: update.installer_url!,
        expectedSha256: update.installer_sha256!,
        installerName: update.installer_name!,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  const handleOpenReleasePage = () => {
    const url =
      update.release_url ?? "https://github.com/nexu3s/winlock/releases/latest";
    void tauriApi.openExternalUrl(url).catch(() => {});
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{
        backgroundColor: "rgba(4, 7, 13, 0.62)",
        backdropFilter: "blur(8px)",
      }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="wl-update-title"
    >
      <div
        className="fluent-card w-full max-w-[490px] overflow-hidden flex flex-col"
        style={{
          backgroundColor: "var(--bg-surface-solid)",
          borderColor: "var(--border-strong)",
          boxShadow: "var(--shadow-flyout)",
        }}
      >
        {/* Top accent line */}
        <div
          aria-hidden="true"
          className="h-[3px] w-full"
          style={{
            background:
              "linear-gradient(90deg, transparent 0%, var(--accent) 50%, transparent 100%)",
          }}
        />

        <div className="p-5 flex flex-col gap-4">
          {/* Header */}
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <div
                className="w-11 h-11 rounded-[10px] flex items-center justify-center border shrink-0"
                style={{
                  backgroundColor: "var(--accent-tint)",
                  borderColor: "var(--border-subtle)",
                }}
              >
                <img
                  src={winlockLogo}
                  alt="WinLock"
                  className="w-7 h-7 object-contain"
                />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <Sparkles
                    className="w-4 h-4 shrink-0"
                    style={{ color: "var(--accent)" }}
                  />
                  <h2
                    id="wl-update-title"
                    className="text-[16px] font-semibold truncate"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {isFa
                      ? `نسخه جدید WinLock آماده است`
                      : `A new version of WinLock is available`}
                  </h2>
                </div>
                <div
                  className="flex items-center gap-2 text-[12.5px] mt-1 tabular-nums"
                  style={{ color: "var(--text-muted)" }}
                  dir="ltr"
                >
                  <span>v{update.current_version}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                  <span
                    className="font-semibold"
                    style={{ color: "var(--accent)" }}
                  >
                    {latestTag}
                  </span>
                  {update.installer_size_bytes ? (
                    <span>· {formatBytes(update.installer_size_bytes)}</span>
                  ) : null}
                </div>
              </div>
            </div>

            {!busy && (
              <button
                type="button"
                onClick={onRemindLater}
                aria-label={isFa ? "بستن" : "Close"}
                className="wl-transition w-8 h-8 rounded-[4px] flex items-center justify-center hover:bg-[var(--bg-subtle-hover)] cursor-pointer shrink-0"
                style={{ color: "var(--text-muted)" }}
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>

          {/* Highlights */}
          {highlights.length > 0 && (
            <div
              className="rounded-[6px] border p-3.5 max-h-[170px] overflow-y-auto flex flex-col gap-1.5"
              style={{
                backgroundColor: "var(--bg-card-secondary)",
                borderColor: "var(--border-subtle)",
              }}
            >
              <div
                className="text-[12px] font-semibold"
                style={{ color: "var(--text-primary)" }}
              >
                {isFa ? "تغییرات کلیدی این نسخه" : "What's new in this release"}
              </div>
              <ul
                className="text-[12.5px] leading-relaxed list-disc ps-4 flex flex-col gap-1"
                style={{ color: "var(--text-muted)" }}
                dir="ltr"
              >
                {highlights.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Cryptographic Verification Note */}
          {canDirectInstall && (
            <div
              className="rounded-[6px] border px-3 py-2 flex items-center gap-2.5 text-[12px]"
              style={{
                backgroundColor: "var(--success-tint)",
                borderColor: "var(--success)",
                color: "var(--success-text)",
              }}
            >
              <ShieldCheck className="w-4 h-4 shrink-0" />
              <span>
                {isFa
                  ? "فایل نصبی مستقیماً از GitHub دانلود شده و پیش از اجرا با هش SHA-256 تأیید می‌شود."
                  : "Installer downloads directly from GitHub HTTPS and is SHA-256 verified before launch."}
              </span>
            </div>
          )}

          {/* Live Download / Verification Progress */}
          {busy && progress && (
            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between text-[12.5px]">
                <span style={{ color: "var(--text-primary)" }}>
                  {progress.stage === "verifying"
                    ? isFa
                      ? "در حال تأیید اصالت SHA-256..."
                      : "Verifying SHA-256 integrity..."
                    : progress.stage === "launching"
                      ? isFa
                        ? "تأیید شد — در حال اجرای نصاب..."
                        : "Verified — launching installer..."
                      : isFa
                        ? "در حال دانلود به‌روزرسانی..."
                        : "Downloading update..."}
                </span>
                <span
                  className="tabular-nums font-medium"
                  style={{ color: "var(--accent)" }}
                >
                  {progress.stage === "downloading"
                    ? `${progress.percent}%${progress.total_bytes ? ` (${formatBytes(progress.downloaded_bytes)} / ${formatBytes(progress.total_bytes)})` : ""}`
                    : progress.stage === "launching"
                      ? "100%"
                      : "..."}
                </span>
              </div>
              <div
                className="w-full h-2 rounded-full overflow-hidden"
                style={{ backgroundColor: "var(--bg-subtle-hover)" }}
              >
                <div
                  className="h-full rounded-full transition-all duration-150"
                  style={{
                    width: `${progress.stage === "downloading" ? Math.max(4, progress.percent) : 100}%`,
                    backgroundColor:
                      progress.stage === "launching"
                        ? "var(--success)"
                        : "var(--accent)",
                  }}
                />
              </div>
            </div>
          )}

          {error && (
            <div
              className="rounded-[6px] border p-2.5 text-[12.5px]"
              style={{
                backgroundColor: "var(--danger-tint)",
                borderColor: "var(--danger)",
                color: "var(--danger-text)",
              }}
            >
              {error}
            </div>
          )}

          {/* Actions */}
          <div className="flex items-center justify-between gap-2 pt-1 flex-wrap">
            <div className="flex items-center gap-2">
              {!busy && latestTag && (
                <button
                  type="button"
                  onClick={() => onSkipVersion(latestTag)}
                  className="wl-transition px-2.5 py-1.5 rounded-[4px] text-[12.5px] hover:bg-[var(--bg-subtle-hover)] cursor-pointer"
                  style={{ color: "var(--text-muted)" }}
                >
                  {isFa ? "رد کردن این نسخه" : "Skip version"}
                </button>
              )}
              {!busy && (
                <button
                  type="button"
                  onClick={handleOpenReleasePage}
                  className="wl-transition inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[4px] text-[12.5px] hover:bg-[var(--bg-subtle-hover)] cursor-pointer"
                  style={{ color: "var(--text-muted)" }}
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>{isFa ? "صفحه GitHub" : "GitHub"}</span>
                </button>
              )}
            </div>

            <div className="flex items-center gap-2">
              {!busy && (
                <button
                  type="button"
                  onClick={onRemindLater}
                  className="wl-btn-secondary wl-transition px-3.5 py-1.5 text-[13px] cursor-pointer"
                >
                  {isFa ? "بعداً یادآوری کن" : "Later"}
                </button>
              )}
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleInstallNow()}
                className="wl-btn-primary wl-transition px-4 py-1.5 text-[13px] inline-flex items-center gap-2 cursor-pointer"
              >
                {progress?.stage === "launching" ? (
                  <CheckCircle2 className="w-4 h-4" />
                ) : (
                  <Download className="w-4 h-4" />
                )}
                <span>
                  {busy
                    ? isFa
                      ? "در حال آماده‌سازی..."
                      : "Updating..."
                    : canDirectInstall
                      ? isFa
                        ? "دانلود و نصب آپدیت"
                        : "Download & install"
                      : isFa
                        ? "باز کردن صفحه دانلود"
                        : "Open download page"}
                </span>
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
