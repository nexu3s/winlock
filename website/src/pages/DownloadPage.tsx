import React, { useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  ExternalLink,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type { ReleaseMeta } from "../data/releases";

interface DownloadPageProps {
  isFa: boolean;
  release: ReleaseMeta;
}

export const DownloadPage: React.FC<DownloadPageProps> = ({ isFa, release }) => {
  const [arch, setArch] = useState<"x64" | "arm64">("x64");
  const [pkgTab, setPkgTab] = useState<"winget" | "scoop" | "source">("winget");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const asset = release.assets[arch];
  const vtUrl = `https://www.virustotal.com/gui/file/${asset.sha256}`;
  const psVerifyCmd = `Get-FileHash .\\${asset.fileName} -Algorithm SHA256`;

  const pkgCommands: Record<"winget" | "scoop" | "source", { label: string; code: string }> = {
    winget: {
      label: "Windows Package Manager (Manifest ready in packaging/winget/)",
      code: "winget install nexu3s.WinLock",
    },
    scoop: {
      label: "Scoop Manifest (packaging/scoop/winlock.json)",
      code: "scoop install https://raw.githubusercontent.com/nexu3s/winlock/main/packaging/scoop/winlock.json",
    },
    source: {
      label: "Build & Verify From Source (Rust + Node 22 + Inno Setup 6)",
      code: "git clone https://github.com/nexu3s/winlock.git\ncd winlock\ncargo test --workspace\npowershell -ExecutionPolicy Bypass -File .\\installer\\build-installer.ps1",
    },
  };

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // ignore
    }
  };

  return (
    <div className="max-w-[980px] mx-auto px-4 sm:px-6 py-12 sm:py-16 flex flex-col gap-10">
      <header className="max-w-2xl">
        <h1
          className="text-3xl sm:text-5xl font-extrabold tracking-tight"
          style={{ color: "var(--text-primary)" }}
        >
          {isFa
            ? `دانلود و تأیید اصالت WinLock ${release.tag}`
            : `Download & Verify WinLock ${release.tag}`}
        </h1>
        <p
          className="mt-3 text-base"
          style={{ color: "var(--text-secondary)" }}
        >
          {isFa
            ? "معماری ویندوز خود را انتخاب کنید، فایل نصبی را دریافت کنید و هش رسمی SHA-256 را با بیلد GitHub Actions تطبیق دهید."
            : "Select your Windows architecture, grab the standalone Inno Setup installer, and verify the SHA-256 hash built directly by GitHub Actions."}
        </p>
      </header>

      {/* Architecture Switcher & Download Card */}
      <div className="flex flex-col gap-4">
        <div
          className="inline-flex flex-wrap gap-1 p-1 rounded-xl border self-start"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-subtle)",
          }}
          role="tablist"
        >
          {(["x64", "arm64"] as const).map((a) => {
            const active = arch === a;
            return (
              <button
                key={a}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setArch(a)}
                className="px-4 py-2 rounded-lg text-sm font-semibold cursor-pointer transition-colors"
                style={{
                  backgroundColor: active ? "var(--bg-elevated)" : "transparent",
                  color: active ? "var(--text-primary)" : "var(--text-secondary)",
                }}
              >
                {isFa ? release.assets[a].labelFa : release.assets[a].labelEn}
              </button>
            );
          })}
        </div>

        <div className="surface-card p-6 sm:p-8 flex flex-col gap-6">
          <div className="flex items-center justify-between gap-4 flex-wrap">
            <div>
              <h2
                className="text-xl font-bold"
                style={{ color: "var(--text-primary)" }}
                dir="ltr"
              >
                {asset.fileName}
              </h2>
              <p
                className="text-sm mt-1"
                style={{ color: "var(--text-secondary)" }}
              >
                {isFa
                  ? `حجم ${asset.sizeMb} · ویندوز ۱۰ (2004 به بعد) و ویندوز ۱۱ · شامل سرویس LocalSystem و آپدیتر خودکار`
                  : `${asset.sizeMb} standalone installer · Windows 10 (2004+) & Windows 11 · LocalSystem service + Fluent 2 UI`}
              </p>
            </div>

            <a
              href={asset.url}
              className="inline-flex items-center gap-2 px-6 py-3 rounded-xl text-sm font-bold transition-transform hover:-translate-y-0.5"
              style={{
                backgroundColor: "var(--accent)",
                color: "var(--accent-ink)",
              }}
            >
              <Download className="w-4 h-4" />
              <span>{isFa ? "دانلود فایل نصبی" : "Download Installer"}</span>
            </a>
          </div>

          {/* SHA-256 Verification Row */}
          <div
            className="pt-5 border-t flex flex-col gap-3"
            style={{ borderColor: "var(--border-subtle)" }}
          >
            <div className="flex items-center gap-2 text-xs font-bold" style={{ color: "var(--text-primary)" }}>
              <ShieldCheck className="w-4 h-4" style={{ color: "var(--success)" }} />
              <span>{isFa ? "هش رسمی SHA-256 برای تأیید اصالت" : "Official SHA-256 Checksum"}</span>
            </div>

            <div className="flex items-center gap-2 flex-wrap" dir="ltr">
              <code
                className="flex-1 min-w-[240px] px-3.5 py-2.5 rounded-xl border text-xs break-all"
                style={{
                  backgroundColor: "var(--bg-canvas)",
                  borderColor: "var(--border-subtle)",
                  color: "var(--text-primary)",
                }}
              >
                {asset.sha256}
              </code>
              <button
                type="button"
                onClick={() => void copyText("sha", asset.sha256)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl border text-xs font-semibold cursor-pointer"
                style={{
                  backgroundColor: "var(--bg-elevated)",
                  borderColor: "var(--border-strong)",
                  color: "var(--text-primary)",
                }}
              >
                {copiedKey === "sha" ? (
                  <>
                    <Check className="w-3.5 h-3.5" style={{ color: "var(--success)" }} />
                    <span>{isFa ? "کپی شد" : "Copied"}</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>{isFa ? "کپی هش" : "Copy hash"}</span>
                  </>
                )}
              </button>
            </div>

            <div className="flex items-center gap-5 flex-wrap text-xs font-semibold pt-1">
              <a
                href={vtUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 hover:underline"
                style={{ color: "var(--accent)" }}
              >
                <span>{isFa ? "بررسی در VirusTotal" : "Inspect on VirusTotal"}</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
              <a
                href={release.checksumsUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 hover:underline"
                style={{ color: "var(--accent)" }}
              >
                <span>SHA256SUMS.txt</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
              <a
                href={release.releaseUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 hover:underline"
                style={{ color: "var(--accent)" }}
              >
                <span>{isFa ? "صفحه کامل GitHub Release" : "GitHub Release Page"}</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
            </div>
          </div>

          {/* PowerShell one-liner */}
          <div
            className="rounded-xl border overflow-hidden"
            style={{
              backgroundColor: "var(--bg-canvas)",
              borderColor: "var(--border-subtle)",
            }}
            dir="ltr"
          >
            <div
              className="px-4 py-2 border-b flex items-center justify-between text-xs"
              style={{
                borderColor: "var(--border-subtle)",
                color: "var(--text-muted)",
              }}
            >
              <span>PowerShell — Verify downloaded file</span>
              <button
                type="button"
                onClick={() => void copyText("ps", psVerifyCmd)}
                className="inline-flex items-center gap-1 font-semibold cursor-pointer hover:underline"
                style={{ color: "var(--text-primary)" }}
              >
                {copiedKey === "ps" ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedKey === "ps" ? "Copied" : "Copy"}</span>
              </button>
            </div>
            <pre className="p-3.5 text-xs overflow-x-auto">
              <code style={{ color: "var(--text-primary)" }}>{psVerifyCmd}</code>
            </pre>
          </div>
        </div>
      </div>

      {/* Package Managers & Build From Source */}
      <section className="surface-card p-6 sm:p-7 flex flex-col gap-4">
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <div className="flex items-center gap-2 font-bold text-base" style={{ color: "var(--text-primary)" }}>
            <Terminal className="w-5 h-5" style={{ color: "var(--accent)" }} />
            <span>{isFa ? "پکیج‌منیجرها و ساخت از سورس" : "Package Managers & Source Build"}</span>
          </div>

          <div
            className="inline-flex gap-1 p-1 rounded-lg border"
            style={{
              backgroundColor: "var(--bg-canvas)",
              borderColor: "var(--border-subtle)",
            }}
          >
            {(["winget", "scoop", "source"] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setPkgTab(tab)}
                className="px-3 py-1 rounded-md text-xs font-semibold cursor-pointer capitalize"
                style={{
                  backgroundColor: pkgTab === tab ? "var(--bg-elevated)" : "transparent",
                  color: pkgTab === tab ? "var(--text-primary)" : "var(--text-secondary)",
                }}
              >
                {tab}
              </button>
            ))}
          </div>
        </div>

        <div
          className="rounded-xl border overflow-hidden"
          style={{
            backgroundColor: "var(--bg-canvas)",
            borderColor: "var(--border-subtle)",
          }}
          dir="ltr"
        >
          <div
            className="px-4 py-2 border-b flex items-center justify-between text-xs"
            style={{
              borderColor: "var(--border-subtle)",
              color: "var(--text-muted)",
            }}
          >
            <span>{pkgCommands[pkgTab].label}</span>
            <button
              type="button"
              onClick={() => void copyText("pkg", pkgCommands[pkgTab].code)}
              className="inline-flex items-center gap-1 font-semibold cursor-pointer hover:underline"
              style={{ color: "var(--text-primary)" }}
            >
              {copiedKey === "pkg" ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedKey === "pkg" ? "Copied" : "Copy"}</span>
            </button>
          </div>
          <pre className="p-4 text-xs overflow-x-auto leading-relaxed">
            <code style={{ color: "var(--text-primary)" }}>
              {pkgCommands[pkgTab].code}
            </code>
          </pre>
        </div>
      </section>

      {/* Transparent SmartScreen Info */}
      <div
        className="rounded-2xl p-5 border flex items-start gap-3.5"
        style={{
          backgroundColor: "var(--warning-tint)",
          borderColor: "var(--warning)",
        }}
      >
        <AlertTriangle
          className="w-5 h-5 shrink-0 mt-0.5"
          style={{ color: "var(--warning)" }}
        />
        <div className="flex flex-col gap-1">
          <div className="text-sm font-bold" style={{ color: "var(--text-primary)" }}>
            {isFa
              ? "شفافیت درباره اخطار Windows SmartScreen"
              : "Transparency Note on Windows SmartScreen"}
          </div>
          <p className="text-sm leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            {isFa
              ? "WinLock یک پروژه متن‌باز مستقل است و هنوز گواهی پولی EV ندارد؛ بنابراین ویندوز ممکن است در اولین اجرا هشدار SmartScreen نشان دهد. هر نسخه مستقیم توسط GitHub Actions از کد عمومی بیلد می‌شود و می‌توانید هش SHA-256 بالا را پیش از اجرا تطبیق دهید."
              : "Because WinLock is an independent open-source project without a paid EV certificate yet, Windows SmartScreen may show a reputation prompt on new releases. Every installer is compiled reproducibly by GitHub Actions — verify the SHA-256 hash above before clicking 'More info → Run anyway'."}
          </p>
        </div>
      </div>
    </div>
  );
};
