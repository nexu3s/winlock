import React, { useEffect, useMemo, useRef, useState } from "react";
import { ArrowRight, BookOpen, Download, Search, Shield, X } from "lucide-react";
import { GUIDES } from "../data/guides";

export type RoutePath =
  | "/"
  | "/guides"
  | `/guides/${string}`
  | "/security"
  | "/download"
  | "/changelog";

interface CommandSearchProps {
  open: boolean;
  isFa: boolean;
  onClose: () => void;
  onNavigate: (path: RoutePath) => void;
}

export const CommandSearch: React.FC<CommandSearchProps> = ({
  open,
  isFa,
  onClose,
  onNavigate,
}) => {
  const [query, setQuery] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      window.setTimeout(() => inputRef.current?.focus(), 30);
    }
  }, [open]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (open) onClose();
      } else if (e.key === "Escape" && open) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  const items = useMemo(() => {
    const base = [
      ...GUIDES.map((g) => ({
        id: g.slug,
        title: isFa ? g.titleFa : g.titleEn,
        subtitle: isFa ? g.summaryFa : g.summaryEn,
        badge: isFa ? g.categoryLabelFa : g.categoryLabelEn,
        path: `/guides/${g.slug}` as RoutePath,
        icon: <BookOpen className="w-4 h-4" />,
        haystack: `${g.titleEn} ${g.titleFa} ${g.summaryEn} ${g.summaryFa} ${g.slug}`.toLowerCase(),
      })),
      {
        id: "security",
        title: isFa ? "معماری امنیتی و مدل تهدید" : "Security Architecture & Threat Model",
        subtitle: isFa
          ? "جزئیات ۴ ماژول Rust، Argon2id، AES-256-GCM و DPAPI"
          : "4-crate Rust isolation, Argon2id, AES-256-GCM, DPAPI & threat boundaries",
        badge: isFa ? "امنیت" : "Security",
        path: "/security" as RoutePath,
        icon: <Shield className="w-4 h-4" />,
        haystack: "security architecture rust argon2id aes dpapi threat model امنیت معماری",
      },
      {
        id: "download",
        title: isFa ? "دانلود WinLock و بررسی SHA-256" : "Download WinLock & Verify SHA-256",
        subtitle: isFa
          ? "فایل‌های نصبی x64 و ARM64، لینک VirusTotal و Winget"
          : "Standalone x64 & ARM64 installers, VirusTotal scan, Winget & Scoop",
        badge: isFa ? "دانلود" : "Download",
        path: "/download" as RoutePath,
        icon: <Download className="w-4 h-4" />,
        haystack: "download installer x64 arm64 winget scoop virustotal sha256 دانلود نصب",
      },
    ];
    const q = query.trim().toLowerCase();
    if (!q) return base;
    return base.filter((it) => it.haystack.includes(q));
  }, [query, isFa]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] px-4"
      style={{
        backgroundColor: "rgba(4, 7, 13, 0.72)",
        backdropFilter: "blur(8px)",
      }}
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={isFa ? "جستجو در راهنماها" : "Search guides and pages"}
    >
      <div
        className="w-full max-w-[580px] rounded-2xl overflow-hidden border shadow-2xl"
        style={{
          backgroundColor: "var(--bg-surface)",
          borderColor: "var(--border-strong)",
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center gap-3 px-4 py-3.5 border-b"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <Search className="w-4 h-4 shrink-0" style={{ color: "var(--text-muted)" }} />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={
              isFa
                ? "جستجو در راهنماها، Stream Guard، Repair Mode، SHA-256..."
                : "Search guides, Stream Guard, Repair Mode, Windows Hello..."
            }
            className="flex-1 bg-transparent outline-none text-sm"
            style={{ color: "var(--text-primary)" }}
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close search"
            className="p-1 rounded-md cursor-pointer"
            style={{ color: "var(--text-muted)" }}
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="max-h-[54vh] overflow-y-auto p-2 flex flex-col gap-1">
          {items.length === 0 ? (
            <div
              className="py-10 text-center text-sm"
              style={{ color: "var(--text-muted)" }}
            >
              {isFa ? "موردی یافت نشد." : "No matching guides or pages found."}
            </div>
          ) : (
            items.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onNavigate(item.path);
                  onClose();
                }}
                className="w-full text-start px-3.5 py-2.5 rounded-xl flex items-center justify-between gap-3 cursor-pointer transition-colors hover:bg-[var(--bg-subtle-hover)]"
              >
                <div className="flex items-start gap-3 min-w-0">
                  <span
                    className="mt-0.5 shrink-0"
                    style={{ color: "var(--accent)" }}
                  >
                    {item.icon}
                  </span>
                  <div className="min-w-0">
                    <div
                      className="text-sm font-semibold truncate"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {item.title}
                    </div>
                    <div
                      className="text-xs truncate mt-0.5"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {item.subtitle}
                    </div>
                  </div>
                </div>
                <ArrowRight
                  className="w-4 h-4 shrink-0 rtl:rotate-180"
                  style={{ color: "var(--text-muted)" }}
                />
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
