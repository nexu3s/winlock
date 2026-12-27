import React, { useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  BookOpen,
  Check,
  Clock,
  Copy,
  Info,
  Lightbulb,
  Search,
} from "lucide-react";
import type { RoutePath } from "../components/CommandSearch";
import { ZoomableScreenshot } from "../components/LightboxModal";
import { renderRichText } from "../components/RichText";
import { GUIDES, type GuideDoc } from "../data/guides";

interface GuidesPageProps {
  slug?: string;
  isFa: boolean;
  onNavigate: (path: RoutePath) => void;
  onOpenSearch: () => void;
  onZoomImage: (src: string, caption?: string) => void;
}

export const GuidesPage: React.FC<GuidesPageProps> = ({
  slug,
  isFa,
  onNavigate,
  onOpenSearch,
  onZoomImage,
}) => {
  const [copiedCode, setCopiedCode] = useState<string | null>(null);

  const activeIdx = Math.max(
    0,
    GUIDES.findIndex((g) => g.slug === slug)
  );
  const activeGuide: GuideDoc = GUIDES[activeIdx] ?? GUIDES[0];
  const prevGuide = activeIdx > 0 ? GUIDES[activeIdx - 1] : null;
  const nextGuide = activeIdx < GUIDES.length - 1 ? GUIDES[activeIdx + 1] : null;

  const categories = [
    { id: "basics", labelEn: "Getting Started", labelFa: "شروع سریع" },
    { id: "protection", labelEn: "App Protection", labelFa: "قفل برنامه‌ها" },
    { id: "privacy", labelEn: "Privacy Modes", labelFa: "حالت‌های حریم خصوصی" },
    { id: "operations", labelEn: "Operations & Trust", labelFa: "عملیات و اعتماد" },
  ] as const;

  const handleCopy = async (code: string) => {
    try {
      await navigator.clipboard.writeText(code);
      setCopiedCode(code);
      window.setTimeout(() => setCopiedCode(null), 1600);
    } catch {
      // ignore
    }
  };

  return (
    <div className="max-w-[1200px] mx-auto px-4 sm:px-6 py-10 sm:py-14">
      <div className="grid grid-cols-1 lg:grid-cols-[270px_1fr] gap-10 items-start">
        {/* Sticky Documentation Sidebar */}
        <aside className="lg:sticky lg:top-24 flex flex-col gap-5">
          <button
            type="button"
            onClick={onOpenSearch}
            className="w-full px-3.5 py-2.5 rounded-xl border flex items-center justify-between gap-2 text-xs cursor-pointer transition-colors hover:bg-[var(--bg-subtle-hover)]"
            style={{
              backgroundColor: "var(--bg-surface)",
              borderColor: "var(--border-subtle)",
              color: "var(--text-secondary)",
            }}
          >
            <span className="inline-flex items-center gap-2">
              <Search className="w-3.5 h-3.5" />
              <span>{isFa ? "جستجو در راهنماها..." : "Search guides..."}</span>
            </span>
            <kbd
              className="px-1.5 py-0.5 rounded text-[10px]"
              style={{
                backgroundColor: "var(--bg-subtle)",
                border: "1px solid var(--border-subtle)",
              }}
              dir="ltr"
            >
              Ctrl K
            </kbd>
          </button>

          <nav className="flex flex-col gap-5" aria-label="Guides sidebar">
            {categories.map((cat) => {
              const docs = GUIDES.filter((g) => g.category === cat.id);
              return (
                <div key={cat.id} className="flex flex-col gap-1">
                  <div
                    className="px-2.5 text-xs font-bold mb-1"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {isFa ? cat.labelFa : cat.labelEn}
                  </div>
                  {docs.map((doc) => {
                    const selected = doc.slug === activeGuide.slug;
                    return (
                      <button
                        key={doc.slug}
                        type="button"
                        onClick={() => onNavigate(`/guides/${doc.slug}`)}
                        className="w-full text-start px-3 py-2 rounded-lg text-[13.5px] font-medium cursor-pointer transition-colors"
                        style={{
                          backgroundColor: selected
                            ? "var(--accent-tint)"
                            : "transparent",
                          color: selected
                            ? "var(--accent)"
                            : "var(--text-secondary)",
                        }}
                      >
                        {isFa ? doc.titleFa : doc.titleEn}
                      </button>
                    );
                  })}
                </div>
              );
            })}
          </nav>
        </aside>

        {/* Main Guide Reading Canvas */}
        <article className="min-w-0 flex flex-col gap-8">
          <header
            className="pb-6 border-b"
            style={{ borderColor: "var(--border-subtle)" }}
          >
            <div className="flex items-center gap-3 text-xs font-semibold mb-3">
              <span
                className="inline-flex items-center gap-1.5"
                style={{ color: "var(--accent)" }}
              >
                <BookOpen className="w-3.5 h-3.5" />
                <span>
                  {isFa ? activeGuide.categoryLabelFa : activeGuide.categoryLabelEn}
                </span>
              </span>
              <span style={{ color: "var(--text-muted)" }}>·</span>
              <span
                className="inline-flex items-center gap-1"
                style={{ color: "var(--text-muted)" }}
              >
                <Clock className="w-3.5 h-3.5" />
                <span>
                  {isFa
                    ? `${activeGuide.readMinutes} دقیقه مطالعه`
                    : `${activeGuide.readMinutes} min read`}
                </span>
              </span>
            </div>

            <h1
              className="text-2xl sm:text-4xl font-extrabold tracking-tight"
              style={{ color: "var(--text-primary)" }}
            >
              {isFa ? activeGuide.titleFa : activeGuide.titleEn}
            </h1>
            <p
              className="mt-3 text-base leading-relaxed max-w-3xl"
              style={{ color: "var(--text-secondary)" }}
            >
              {isFa ? activeGuide.summaryFa : activeGuide.summaryEn}
            </p>
          </header>

          {activeGuide.screenshot && (
            <figure className="flex flex-col gap-2.5">
              <ZoomableScreenshot
                src={activeGuide.screenshot.src}
                alt={
                  isFa
                    ? activeGuide.screenshot.captionFa
                    : activeGuide.screenshot.captionEn
                }
                caption={
                  isFa
                    ? activeGuide.screenshot.captionFa
                    : activeGuide.screenshot.captionEn
                }
                onZoom={onZoomImage}
              />
              <figcaption
                className="text-xs text-center"
                style={{ color: "var(--text-muted)" }}
              >
                {isFa
                  ? activeGuide.screenshot.captionFa
                  : activeGuide.screenshot.captionEn}
              </figcaption>
            </figure>
          )}

          {/* Sections */}
          <div className="flex flex-col gap-10">
            {activeGuide.sections.map((sec, idx) => (
              <section key={idx} className="flex flex-col gap-4">
                <h2
                  className="text-xl sm:text-2xl font-bold"
                  style={{ color: "var(--text-primary)" }}
                >
                  {isFa ? sec.headingFa : sec.headingEn}
                </h2>

                {(isFa ? sec.paragraphsFa : sec.paragraphsEn).map((p, pIdx) => (
                  <p
                    key={pIdx}
                    className="text-[15px] leading-relaxed max-w-[70ch]"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {renderRichText(p)}
                  </p>
                ))}

                {(isFa ? sec.bulletsFa : sec.bulletsEn) && (
                  <ul
                    className="list-disc ps-5 flex flex-col gap-2 text-[15px] leading-relaxed max-w-[70ch]"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {(isFa ? sec.bulletsFa : sec.bulletsEn)!.map((b, bIdx) => (
                      <li key={bIdx}>{renderRichText(b)}</li>
                    ))}
                  </ul>
                )}

                {sec.codeBlock && (
                  <div
                    className="rounded-xl overflow-hidden border"
                    style={{
                      backgroundColor: "var(--bg-surface)",
                      borderColor: "var(--border-subtle)",
                    }}
                    dir="ltr"
                  >
                    <div
                      className="px-4 py-2 border-b flex items-center justify-between text-xs"
                      style={{
                        borderColor: "var(--border-subtle)",
                        backgroundColor: "var(--bg-subtle)",
                        color: "var(--text-muted)",
                      }}
                    >
                      <span>{sec.codeBlock.label}</span>
                      <button
                        type="button"
                        onClick={() => void handleCopy(sec.codeBlock!.code)}
                        className="inline-flex items-center gap-1.5 font-semibold cursor-pointer hover:underline"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {copiedCode === sec.codeBlock.code ? (
                          <>
                            <Check className="w-3.5 h-3.5" style={{ color: "var(--success)" }} />
                            <span>Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3.5 h-3.5" />
                            <span>Copy</span>
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="p-4 text-[13px] overflow-x-auto leading-relaxed">
                      <code style={{ color: "var(--text-primary)" }}>
                        {sec.codeBlock.code}
                      </code>
                    </pre>
                  </div>
                )}

                {sec.callout && (
                  <div
                    className="rounded-xl p-4 border flex items-start gap-3"
                    style={{
                      backgroundColor:
                        sec.callout.kind === "warning"
                          ? "var(--warning-tint)"
                          : sec.callout.kind === "tip"
                            ? "var(--success-tint)"
                            : "var(--accent-tint)",
                      borderColor:
                        sec.callout.kind === "warning"
                          ? "var(--warning)"
                          : sec.callout.kind === "tip"
                            ? "var(--success)"
                            : "var(--accent-border)",
                    }}
                  >
                    <span
                      className="mt-0.5 shrink-0"
                      style={{
                        color:
                          sec.callout.kind === "warning"
                            ? "var(--warning)"
                            : sec.callout.kind === "tip"
                              ? "var(--success)"
                              : "var(--accent)",
                      }}
                    >
                      {sec.callout.kind === "warning" ? (
                        <AlertTriangle className="w-5 h-5" />
                      ) : sec.callout.kind === "tip" ? (
                        <Lightbulb className="w-5 h-5" />
                      ) : (
                        <Info className="w-5 h-5" />
                      )}
                    </span>
                    <div className="flex flex-col gap-1">
                      <div
                        className="text-sm font-bold"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {isFa ? sec.callout.titleFa : sec.callout.titleEn}
                      </div>
                      <p
                        className="text-sm leading-relaxed"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {renderRichText(isFa ? sec.callout.bodyFa : sec.callout.bodyEn)}
                      </p>
                    </div>
                  </div>
                )}
              </section>
            ))}
          </div>

          {/* Prev / Next Navigation */}
          <div
            className="pt-8 border-t grid grid-cols-1 sm:grid-cols-2 gap-4"
            style={{ borderColor: "var(--border-subtle)" }}
          >
            {prevGuide ? (
              <button
                type="button"
                onClick={() => onNavigate(`/guides/${prevGuide.slug}`)}
                className="surface-card surface-card-hover p-4 text-start flex flex-col gap-1 cursor-pointer"
              >
                <span
                  className="inline-flex items-center gap-1 text-xs font-medium"
                  style={{ color: "var(--text-muted)" }}
                >
                  <ArrowLeft className="w-3.5 h-3.5 rtl:rotate-180" />
                  <span>{isFa ? "راهنمای قبلی" : "Previous guide"}</span>
                </span>
                <span
                  className="text-sm font-bold"
                  style={{ color: "var(--text-primary)" }}
                >
                  {isFa ? prevGuide.titleFa : prevGuide.titleEn}
                </span>
              </button>
            ) : (
              <div />
            )}

            {nextGuide && (
              <button
                type="button"
                onClick={() => onNavigate(`/guides/${nextGuide.slug}`)}
                className="surface-card surface-card-hover p-4 text-end flex flex-col items-end gap-1 cursor-pointer"
              >
                <span
                  className="inline-flex items-center gap-1 text-xs font-medium"
                  style={{ color: "var(--text-muted)" }}
                >
                  <span>{isFa ? "راهنمای بعدی" : "Next guide"}</span>
                  <ArrowRight className="w-3.5 h-3.5 rtl:rotate-180" />
                </span>
                <span
                  className="text-sm font-bold"
                  style={{ color: "var(--text-primary)" }}
                >
                  {isFa ? nextGuide.titleFa : nextGuide.titleEn}
                </span>
              </button>
            )}
          </div>
        </article>
      </div>
    </div>
  );
};
