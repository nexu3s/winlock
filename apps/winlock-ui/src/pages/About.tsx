import React, { useState } from "react";
import { Code2, Cpu, Heart, Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { tauriApi } from "../api/tauri";
import pkg from "../../package.json";
import winlockLogo from "../assets/winlock-logo.png";
import {
  FluentInfoBar,
  FluentSection,
  SettingsCard,
} from "../components/fluent";
import { usePreferences } from "../i18n";
import type { UpdateCheckResult } from "../types/ipc";

interface AboutProps {
  availableUpdate?: UpdateCheckResult | null;
  onUpdateFound?: (update: UpdateCheckResult) => void;
  onOpenUpdateModal?: () => void;
}

export const About: React.FC<AboutProps> = ({
  availableUpdate = null,
  onUpdateFound,
  onOpenUpdateModal,
}) => {
  const { language, systemTheme } = usePreferences();
  const isFa = language === "fa";
  const [checking, setChecking] = useState(false);
  const [updateResult, setUpdateResult] = useState<UpdateCheckResult | null>(
    availableUpdate
  );

  const handleCheckUpdates = async () => {
    setChecking(true);
    try {
      const res = await tauriApi.checkGithubUpdates();
      setUpdateResult(res);
      if (res.status === "update_available") {
        onUpdateFound?.(res);
      }
    } catch {
      setUpdateResult({
        status: "offline",
        current_version: pkg.version,
        latest_version: null,
        release_url: "https://github.com/nexu3s/winlock/releases",
        detail: null,
      });
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <h1 className="fluent-page-title">
        {isFa ? "درباره WinLock" : "About WinLock"}
      </h1>

      <div className="fluent-card p-5 flex items-center justify-between gap-4 flex-wrap">
        <div className="flex items-center gap-4 min-w-0 flex-1">
          <img
            src={winlockLogo}
            alt="WinLock"
            className="w-16 h-16 object-contain shrink-0"
          />
          <div className="min-w-0">
            <div className="text-[18px] font-semibold">
              WinLock v{pkg.version}
            </div>
            <div
              className="text-[13px] mt-0.5"
              style={{ color: "var(--text-muted)" }}
            >
              {isFa
                ? "قفل‌کننده متن‌باز، بومی و سریع اپلیکیشن‌های ویندوز ۱۱ — ساخته‌شده با Rust، Tauri v2 و طراحی خالص Fluent 2 / Mica."
                : "Open-source native Windows 11 application locker — built with Rust, Tauri v2, and authentic Windows 11 Mica / Fluent 2 design."}
            </div>
          </div>
        </div>
        <button
          type="button"
          disabled={checking}
          onClick={() => void handleCheckUpdates()}
          className="wl-btn-secondary wl-transition px-4 py-1.5 shrink-0 cursor-pointer"
        >
          <RefreshCw className={`w-4 h-4 ${checking ? "animate-spin" : ""}`} />
          <span>
            {checking
              ? isFa
                ? "در حال بررسی..."
                : "Checking..."
              : isFa
                ? "بررسی به‌روزرسانی"
                : "Check for updates"}
          </span>
        </button>
      </div>

      {updateResult && (
        <FluentInfoBar
          severity={
            updateResult.status === "update_available"
              ? "info"
              : updateResult.status === "up_to_date"
                ? "success"
                : "warning"
          }
          title={
            updateResult.status === "update_available"
              ? isFa
                ? `نسخه جدید ${updateResult.latest_version} در دسترس است!`
                : `New version ${updateResult.latest_version} available!`
              : updateResult.status === "up_to_date"
                ? isFa
                  ? "شما از آخرین نسخه استفاده می‌کنید"
                  : "You're up to date"
                : isFa
                  ? "امکان بررسی آنلاین وجود نداشت"
                  : "Unable to check GitHub Releases"
          }
          message={
            updateResult.status === "update_available"
              ? isFa
                ? `نسخه فعلی: v${updateResult.current_version} — می‌توانید مستقیم با تأیید SHA-256 آپدیت کنید.`
                : `Installed: v${updateResult.current_version} — click below to download & install with SHA-256 verification.`
              : updateResult.status === "up_to_date"
                ? isFa
                  ? `نسخه نصب‌شده: v${updateResult.current_version} (هیچ تله‌متری ارسال نمی‌شود).`
                  : `Installed: v${updateResult.current_version} (zero telemetry sent).`
                : isFa
                  ? "اتصال اینترنت یا دسترسی به GitHub برقرار نشد؛ برنامه به‌صورت ۱۰۰٪ آفلاین کار می‌کند."
                  : "GitHub Releases could not be reached. WinLock works 100% offline."
          }
          action={
            updateResult.status === "update_available" && onOpenUpdateModal ? (
              <button
                type="button"
                onClick={onOpenUpdateModal}
                className="wl-btn-primary wl-transition px-3 py-1 text-[12.5px] cursor-pointer"
              >
                {isFa ? "مشاهده و نصب آپدیت" : "View & install"}
              </button>
            ) : undefined
          }
          onDismiss={() => setUpdateResult(null)}
        />
      )}

      <FluentInfoBar
        severity="info"
        title={isFa ? "مدل امنیتی شفاف (Threat Model)" : "Transparent security model"}
        message={
          isFa
            ? "WinLock با سرویس LocalSystem، هش Argon2id، رمزنگاری AES-256-GCM، محافظت DPAPI، هویت‌سنجی SHA-256/PE و WDA_EXCLUDEFROMCAPTURE حداکثر امنیت عملی سطح User-Mode/Service را بدون درایور کرنل ناامضا ارائه می‌دهد."
            : "WinLock combines a hardened LocalSystem Rust service, Argon2id, AES-256-GCM, DPAPI, PE SHA-256 identity matching, and WDA_EXCLUDEFROMCAPTURE without fragile unsigned kernel drivers."
        }
      />

      <FluentSection title={isFa ? "مشخصات فنی" : "Technical specifications"}>
        <SettingsCard
          icon={<Cpu className="w-5 h-5" />}
          title={isFa ? "معماری هسته" : "Core architecture"}
          description="Rust 2021 (winlock-core, winlock-ipc, winlock-windows, winlock-service) + Tauri v2"
        />
        <SettingsCard
          icon={<Lock className="w-5 h-5" />}
          title={isFa ? "رمزنگاری و حریم خصوصی" : "Cryptography & privacy"}
          description={
            isFa
              ? "Argon2id + AES-256-GCM + DPAPI + زنجیره Audit با SHA-256 — ۱۰۰٪ آفلاین و بدون تله‌متری"
              : "Argon2id + AES-256-GCM + DPAPI + SHA-256 Audit Chain — 100% offline, zero telemetry"
          }
        />
        <SettingsCard
          icon={<ShieldCheck className="w-5 h-5" />}
          title={isFa ? "رنگ Accent زنده ویندوز" : "Live Windows Accent sync"}
          description={
            isFa
              ? `رنگ فعلی سیستم شما: ${systemTheme.accent_hex.toUpperCase()} (هماهنگ زنده با DWM Mica Alt)`
              : `Synced live from Windows DWM: ${systemTheme.accent_hex.toUpperCase()} with native Mica Alt backdrop`
          }
          action={
            <span
              className="w-5 h-5 rounded-full border"
              style={{
                backgroundColor: systemTheme.accent_hex,
                borderColor: "var(--border-strong)",
              }}
            />
          }
        />
        <SettingsCard
          icon={<Code2 className="w-5 h-5" />}
          title={isFa ? "لایسنس متن‌باز" : "Open-source license"}
          description="GNU GPLv3 (Open Source) — github.com/nexu3s/winlock"
        />
        <SettingsCard
          icon={<Heart className="w-5 h-5" />}
          title={isFa ? "حمایت و مشارکت" : "Contribute & sponsor"}
          description={
            isFa
              ? "ساخته‌شده برای جامعه کاربران ویندوز و برنامه‌نویسان — آماده مشارکت متن‌باز در گیت‌هاب."
              : "Built for Windows users, developers, streamers, and privacy advocates — PRs welcome on GitHub."
          }
        />
      </FluentSection>
    </div>
  );
};
