import React from "react";
import { ExternalLink, Tag } from "lucide-react";
import { renderRichText } from "../components/RichText";
import { CHANGELOG } from "../data/releases";

export const ChangelogPage: React.FC<{ isFa: boolean }> = ({ isFa }) => (
  <div className="max-w-[900px] mx-auto px-4 sm:px-6 py-12 sm:py-16 flex flex-col gap-10">
    <header>
      <h1
        className="text-3xl sm:text-5xl font-extrabold tracking-tight"
        style={{ color: "var(--text-primary)" }}
      >
        {isFa ? "تاریخچه انتشارها و تغییرات" : "Releases & Changelog"}
      </h1>
      <p className="mt-3 text-base" style={{ color: "var(--text-secondary)" }}>
        {isFa
          ? "تمامی نسخه‌های منتشرشده WinLock همراه با بهبودهای امنیتی، عملکردی و امکانات جدید."
          : "Every WinLock release, security hardening milestone, and verified installer update."}
      </p>
    </header>

    <div className="flex flex-col gap-6">
      {CHANGELOG.map((rel, idx) => (
        <article key={rel.version} className="surface-card p-6 sm:p-7 flex flex-col gap-4">
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <div className="flex items-center gap-2.5">
              <span
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-bold"
                style={{
                  backgroundColor: idx === 0 ? "var(--accent-tint)" : "var(--bg-subtle)",
                  color: idx === 0 ? "var(--accent)" : "var(--text-primary)",
                }}
                dir="ltr"
              >
                <Tag className="w-3.5 h-3.5" />
                {rel.version}
              </span>
              <span className="text-xs font-mono" style={{ color: "var(--text-muted)" }}>
                {rel.date}
              </span>
            </div>

            <a
              href={`https://github.com/nexu3s/winlock/releases/tag/${rel.version}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs font-semibold hover:underline"
              style={{ color: "var(--accent)" }}
            >
              <span>{isFa ? "مشاهده در GitHub" : "View on GitHub"}</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>

          <h2 className="text-lg sm:text-xl font-bold" style={{ color: "var(--text-primary)" }}>
            {isFa ? rel.titleFa : rel.titleEn}
          </h2>

          <ul
            className="list-disc ps-5 flex flex-col gap-2 text-sm leading-relaxed"
            style={{ color: "var(--text-secondary)" }}
          >
            {(isFa ? rel.highlightsFa : rel.highlightsEn).map((h, i) => (
              <li key={i}>{renderRichText(h)}</li>
            ))}
          </ul>
        </article>
      ))}
    </div>
  </div>
);
