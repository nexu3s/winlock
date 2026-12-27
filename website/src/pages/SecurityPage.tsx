import React from "react";
import { Cpu, Database, EyeOff, KeyRound, Lock, ShieldCheck } from "lucide-react";
import { renderRichText } from "../components/RichText";

export const SecurityPage: React.FC<{ isFa: boolean }> = ({ isFa }) => {
  const crates = [
    {
      name: "crates/winlock-core",
      roleEn: "Pure-Rust cryptography, policy engine & tamper-evident vault",
      roleFa: "هسته خالص Rust برای رمزنگاری، موتور سیاست‌ها و خزانه ضددستکاری",
      detailEn:
        "Argon2id (m=65536, t=3, p=4), AES-256-GCM encrypted SQLite rows with per-row AAD, RFC 6238 TOTP, zeroized secrets, and SHA-256 hash-chained audit logs.",
      detailFa:
        "Argon2id (m=65536, t=3, p=4)، رمزنگاری AES-256-GCM با AAD اختصاصی هر رکورد، کد دومرحله‌ای TOTP، پاک‌سازی امن حافظه (`zeroize`) و زنجیره هش SHA-256.",
    },
    {
      name: "crates/winlock-ipc",
      roleEn: "SDDL-hardened Windows Named Pipe boundary",
      roleFa: "لایه ارتباطی ایزوله بر بستر Named Pipe با SDDL",
      detailEn:
        "Separates the unprivileged desktop UI from the LocalSystem service over `\\\\.\\pipe\\winlock-ipc` with typed JSON RPC, 64KB frame limits, and peer PID checks.",
      detailFa:
        "جداسازی کامل رابط کاربری عادی از سرویس LocalSystem روی `\\\\.\\pipe\\winlock-ipc` با پروتکل تایپ‌شده، محدودیت حجم پیام و بررسی هویت پروسس.",
    },
    {
      name: "crates/winlock-windows",
      roleEn: "Kernel ETW, NtSuspendProcess, PE hashing & DWM hardening",
      roleFa: "مانیتورینگ ETW، توقف پروسس، هش PE و سخت‌سازی DWM",
      detailEn:
        "Combines Kernel ETW with a 12ms Toolhelp32 fast path, cross-session Session 0 → Session 1 window hiding, PE SHA-256 + OriginalFilename matching, DPAPI, and Windows Hello.",
      detailFa:
        "ترکیب کرنل ETW با شتاب‌دهنده ۱۲ میلی‌ثانیه‌ای، مخفی‌سازی میان‌نشستی برای اپ‌های UAC، اثرانگشت PE SHA-256، DPAPI و Windows Hello.",
    },
    {
      name: "crates/winlock-service + apps/winlock-ui",
      roleEn: "LocalSystem SCM Service & non-admin Tauri v2 Fluent 2 UI",
      roleFa: "سرویس ویندوزی LocalSystem و رابط کاربری بدون دسترسی ادمین",
      detailEn:
        "Service runs hardened with DACL protection and crash recovery while the UI runs unprivileged with WDA_EXCLUDEFROMCAPTURE lock overlays and SHA-256 verified updates.",
      detailFa:
        "سرویس با DACL سخت‌سازی‌شده و بازیابی خودکار اجرا می‌شود در حالی که UI بدون دسترسی ادمین با پنجره قفل ضدضبط و آپدیتر تأییدشده با SHA-256 کار می‌کند.",
    },
  ];

  const cryptoSpecs = [
    {
      labelEn: "Password / PIN / Pattern KDF",
      labelFa: "تبدیل کلید رمز / پین / الگو",
      value: "Argon2id (64 MiB, 3 iterations, 4 lanes) + 128-bit random salt",
    },
    {
      labelEn: "Vault & Portable Backup Encryption",
      labelFa: "رمزنگاری دیتابیس و بکاپ WLBK1",
      value: "AES-256-GCM (AEAD with per-row Associated Data) + Windows DPAPI wrapping",
    },
    {
      labelEn: "Anti-Rename Binary Identity",
      labelFa: "شناسایی ضدتغییرنام فایل اجرایی",
      value: "PE SHA-256 digest + PE VersionInfo OriginalFilename",
    },
    {
      labelEn: "Two-Factor Authentication",
      labelFa: "تایید دومرحله‌ای",
      value: "RFC 6238 TOTP (HMAC-SHA1, 6-digit, 30s window, ±1 skew)",
    },
    {
      labelEn: "Screen-Capture Defense",
      labelFa: "محافظت در برابر ضبط صفحه",
      value: "SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)",
    },
    {
      labelEn: "Auto-Update Integrity",
      labelFa: "تأیید اصالت آپدیت خودکار",
      value: "Allowlisted GitHub HTTPS (manual redirect validation) + Mandatory SHA-256 check",
    },
  ];

  return (
    <div className="max-w-[1100px] mx-auto px-4 sm:px-6 py-12 sm:py-16 flex flex-col gap-14">
      <header className="max-w-3xl">
        <div
          className="inline-flex items-center gap-2 text-xs font-bold mb-3"
          style={{ color: "var(--accent)" }}
        >
          <ShieldCheck className="w-4 h-4" />
          <span>{isFa ? "امنیت قابل ممیزی" : "Auditable Security Architecture"}</span>
        </div>
        <h1
          className="text-3xl sm:text-5xl font-extrabold tracking-tight"
          style={{ color: "var(--text-primary)" }}
        >
          {isFa
            ? "طراحی‌شده برای شفافیت، نه امنیت در تاریکی."
            : "Designed for transparency, never security by obscurity."}
        </h1>
        <p
          className="mt-4 text-base leading-relaxed"
          style={{ color: "var(--text-secondary)" }}
        >
          {isFa
            ? "WinLock ۱۰۰٪ متن‌باز تحت GPL-3.0 است تا هر توسعه‌دهنده یا پژوهشگر امنیتی بتواند کد رمزنگاری، لایه IPC و منطق سرویس را خط‌به‌خط بررسی کند."
            : "Every line of WinLock's cryptography, service isolation, process monitor, and updater is open-source under GPL-3.0 so anyone can audit, verify, or compile it independently."}
        </p>
      </header>

      {/* 4-Crate Isolation Architecture */}
      <section>
        <h2
          className="text-xl sm:text-2xl font-bold mb-5 flex items-center gap-2"
          style={{ color: "var(--text-primary)" }}
        >
          <Cpu className="w-5 h-5" style={{ color: "var(--accent)" }} />
          <span>
            {isFa ? "معماری جداسازی دسترسی در ۴ ماژول Rust" : "Privilege-Isolated 4-Crate Rust Architecture"}
          </span>
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {crates.map((c) => (
            <div key={c.name} className="surface-card p-6 flex flex-col gap-2">
              <code
                className="text-xs font-semibold px-2.5 py-1 rounded-md self-start"
                style={{
                  backgroundColor: "var(--accent-tint)",
                  color: "var(--accent)",
                }}
                dir="ltr"
              >
                {c.name}
              </code>
              <h3
                className="text-base font-bold mt-1"
                style={{ color: "var(--text-primary)" }}
              >
                {isFa ? c.roleFa : c.roleEn}
              </h3>
              <p
                className="text-sm leading-relaxed"
                style={{ color: "var(--text-secondary)" }}
              >
                {renderRichText(isFa ? c.detailFa : c.detailEn)}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Cryptographic Specifications */}
      <section>
        <h2
          className="text-xl sm:text-2xl font-bold mb-5 flex items-center gap-2"
          style={{ color: "var(--text-primary)" }}
        >
          <KeyRound className="w-5 h-5" style={{ color: "var(--accent)" }} />
          <span>{isFa ? "مشخصات رمزنگاری" : "Cryptographic Specifications"}</span>
        </h2>
        <div
          className="rounded-2xl border overflow-hidden"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-subtle)",
          }}
        >
          {cryptoSpecs.map((spec, idx) => (
            <div
              key={idx}
              className="px-5 py-4 border-b last:border-b-0 grid grid-cols-1 sm:grid-cols-[260px_1fr] gap-2 items-center"
              style={{ borderColor: "var(--border-subtle)" }}
            >
              <span
                className="text-sm font-semibold"
                style={{ color: "var(--text-primary)" }}
              >
                {isFa ? spec.labelFa : spec.labelEn}
              </span>
              <code
                className="text-xs sm:text-[13px]"
                style={{ color: "var(--text-secondary)" }}
                dir="ltr"
              >
                {spec.value}
              </code>
            </div>
          ))}
        </div>
      </section>

      {/* Honest Threat Model */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-5">
        <div className="surface-card p-6 flex flex-col gap-3">
          <div className="flex items-center gap-2 font-bold text-base" style={{ color: "var(--text-primary)" }}>
            <Lock className="w-5 h-5" style={{ color: "var(--success)" }} />
            <span>{isFa ? "مواردی که WinLock از آن‌ها محافظت می‌کند" : "What WinLock Protects Against"}</span>
          </div>
          <ul className="list-disc ps-5 text-sm flex flex-col gap-2" style={{ color: "var(--text-secondary)" }}>
            <li>{isFa ? "باز کردن غیرمجاز برنامه‌ها، مرورگرها، پیام‌رسان‌ها و برنامه‌های System Tray در غیاب شما." : "Unauthorized launching or resuming of private apps, browsers, chats, and System-Tray tools."}</li>
            <li>{isFa ? "دور زدن قفل با تغییر نام فایل .exe یا کپی کردن آن در مسیر دیگر." : "Bypassing locks by copying or renaming executables (defeated via PE SHA-256 + OriginalFilename)."}</li>
            <li>{isFa ? "لو رفتن پیام‌ها و پنجره‌های خصوصی در استریم یا اشتراک‌گذاری صفحه (OBS/Zoom/Discord)." : "Accidental leaks during screen sharing, calls, or streams (Stream Guard + WDA_EXCLUDEFROMCAPTURE)."}</li>
            <li>{isFa ? "دسترسی فضولانه تعمیرکار یا مهمان به اپ‌ها و ابزارهای ادمین در ویندوز در حال اجرا." : "Snooping by technicians, friends, or guests while your Windows session is unlocked (Repair Mode)."}</li>
          </ul>
        </div>

        <div className="surface-card p-6 flex flex-col gap-3">
          <div className="flex items-center gap-2 font-bold text-base" style={{ color: "var(--text-primary)" }}>
            <Database className="w-5 h-5" style={{ color: "var(--warning)" }} />
            <EyeOff className="w-5 h-5" style={{ color: "var(--warning)" }} />
            <span>{isFa ? "مرزهای شفاف مدل تهدید" : "Honest Threat Boundaries"}</span>
          </div>
          <ul className="list-disc ps-5 text-sm flex flex-col gap-2" style={{ color: "var(--text-secondary)" }}>
            <li>{isFa ? "WinLock عمداً از درایور کرنل ناامضا (Ring-0) استفاده نمی‌کند تا سیستم پایدار بماند و با آنتی‌چیت تداخل نکند." : "WinLock intentionally avoids fragile unsigned kernel drivers (Ring-0) for OS stability and anti-cheat compatibility."}</li>
            <li>{isFa ? "در برابر مهاجم دارای دسترسی فیزیکی آفلاین به SSD یا بوت USB، حتماً Windows BitLocker را فعال نگه دارید." : "Against offline physical SSD removal or Live-USB boot attacks, always keep Windows BitLocker / Device Encryption enabled."}</li>
            <li>{isFa ? "گزارش آسیب‌پذیری‌های امنیتی از طریق فایل SECURITY.md در مخزن گیت‌هاب پشتیبانی می‌شود." : "Responsible vulnerability disclosure is documented in SECURITY.md in our GitHub repository."}</li>
          </ul>
        </div>
      </section>
    </div>
  );
};
