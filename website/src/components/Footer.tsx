import React from "react";
import type { RoutePath } from "./CommandSearch";

interface FooterProps {
  isFa: boolean;
  onNavigate: (path: RoutePath) => void;
}

export const Footer: React.FC<FooterProps> = ({ isFa, onNavigate }) => (
  <footer
    className="border-t mt-24"
    style={{
      borderColor: "var(--border-subtle)",
      backgroundColor: "var(--bg-surface)",
    }}
  >
    <div className="max-w-[1200px] mx-auto px-4 sm:px-6 py-12 grid grid-cols-1 md:grid-cols-4 gap-10">
      <div className="md:col-span-2 flex flex-col gap-3">
        <div className="inline-flex items-center gap-2.5">
          <img
            src="assets/winlock-logo.png"
            alt="WinLock"
            width={28}
            height={28}
            className="w-7 h-7 rounded-lg"
          />
          <span
            className="text-base font-extrabold"
            style={{ color: "var(--text-primary)" }}
          >
            WinLock
          </span>
        </div>
        <p
          className="text-sm max-w-md"
          style={{ color: "var(--text-secondary)" }}
        >
          {isFa
            ? "قفل‌گذار متن‌باز و بومی برنامه‌های ویندوز ۱۰ و ۱۱ ساخته‌شده با Rust و Fluent 2. رایگان، ۱۰۰٪ آفلاین و بدون تله‌متری تحت مجوز GPL-3.0."
            : "Open-source, native Windows 10 & 11 application locker engineered with Rust and Fluent 2. Free, 100% offline, zero telemetry, GPL-3.0-or-later."}
        </p>
      </div>

      <div className="flex flex-col gap-2.5 text-sm">
        <div
          className="font-semibold mb-1"
          style={{ color: "var(--text-primary)" }}
        >
          {isFa ? "محصول و مستندات" : "Product & Docs"}
        </div>
        <button
          type="button"
          onClick={() => onNavigate("/guides/getting-started")}
          className="text-start cursor-pointer hover:underline"
          style={{ color: "var(--text-secondary)" }}
        >
          {isFa ? "راهنمای شروع سریع" : "Getting Started Guide"}
        </button>
        <button
          type="button"
          onClick={() => onNavigate("/guides/stream-guard")}
          className="text-start cursor-pointer hover:underline"
          style={{ color: "var(--text-secondary)" }}
        >
          {isFa ? "سپر استریم (Stream Guard)" : "Stream Guard Guide"}
        </button>
        <button
          type="button"
          onClick={() => onNavigate("/guides/repair-mode")}
          className="text-start cursor-pointer hover:underline"
          style={{ color: "var(--text-secondary)" }}
        >
          {isFa ? "حالت تعمیرگاه (Repair Mode)" : "Repair & Guest Mode"}
        </button>
        <button
          type="button"
          onClick={() => onNavigate("/security")}
          className="text-start cursor-pointer hover:underline"
          style={{ color: "var(--text-secondary)" }}
        >
          {isFa ? "امنیت و معماری" : "Security & Architecture"}
        </button>
      </div>

      <div className="flex flex-col gap-2.5 text-sm">
        <div
          className="font-semibold mb-1"
          style={{ color: "var(--text-primary)" }}
        >
          {isFa ? "منابع گیت‌هاب" : "Open Source"}
        </div>
        <a
          href="https://github.com/nexu3s/winlock"
          target="_blank"
          rel="noopener noreferrer"
          className="hover:underline"
          style={{ color: "var(--text-secondary)" }}
        >
          {isFa ? "مخزن سورس‌کد" : "GitHub Repository"}
        </a>
        <a
          href="https://github.com/nexu3s/winlock/releases"
          target="_blank"
          rel="noopener noreferrer"
          className="hover:underline"
          style={{ color: "var(--text-secondary)" }}
        >
          {isFa ? "انتشارها و فایل‌های نصبی" : "GitHub Releases"}
        </a>
        <a
          href="https://github.com/nexu3s/winlock/issues"
          target="_blank"
          rel="noopener noreferrer"
          className="hover:underline"
          style={{ color: "var(--text-secondary)" }}
        >
          {isFa ? "گزارش باگ و پیشنهاد" : "Issues & Feature Requests"}
        </a>
        <a
          href="https://github.com/nexu3s/winlock/blob/main/LICENSE"
          target="_blank"
          rel="noopener noreferrer"
          className="hover:underline"
          style={{ color: "var(--text-secondary)" }}
        >
          GNU GPL-3.0-or-later
        </a>
      </div>
    </div>
  </footer>
);
