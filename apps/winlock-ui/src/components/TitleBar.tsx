import React, { useEffect, useMemo, useRef, useState } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  ArrowLeft,
  ArrowRight,
  Copy,
  Menu,
  Minus,
  Search,
  Square,
  X,
} from "lucide-react";
import { isTauriRuntime } from "../api/tauri";
import winlockLogo from "../assets/winlock-logo.png";
import { usePreferences } from "../i18n";
import type { NavPage } from "./Sidebar";

export interface GlobalSearchEntry {
  id: string;
  title: string;
  subtitle: string;
  category?: string;
  page: NavPage;
  keywords: string[];
}

interface TitleBarProps {
  canGoBack: boolean;
  onGoBack: () => void;
  sidebarCollapsed: boolean;
  onToggleSidebar: () => void;
  searchEntries: GlobalSearchEntry[];
  onNavigate: (page: NavPage) => void;
  minimal?: boolean;
}

export const TitleBar: React.FC<TitleBarProps> = ({
  canGoBack,
  onGoBack,
  onToggleSidebar,
  searchEntries,
  onNavigate,
  minimal = false,
}) => {
  const { language, dir } = usePreferences();
  const [maximized, setMaximized] = useState(false);
  const [query, setQuery] = useState("");
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [highlightedIdx, setHighlightedIdx] = useState(0);
  const searchBoxRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    const win = getCurrentWindow();
    void win
      .isMaximized()
      .then(setMaximized)
      .catch(() => {});
    const unlisten = win.onResized(() => {
      void win
        .isMaximized()
        .then(setMaximized)
        .catch(() => {});
    });
    return () => {
      void unlisten.then((fn) => fn());
    };
  }, []);

  useEffect(() => {
    const handleOutside = (ev: MouseEvent) => {
      if (
        searchBoxRef.current &&
        !searchBoxRef.current.contains(ev.target as Node)
      ) {
        setDropdownOpen(false);
      }
    };
    document.addEventListener("mousedown", handleOutside);
    return () => document.removeEventListener("mousedown", handleOutside);
  }, []);

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return [];
    const tokens = q.split(/\s+/).filter(Boolean);
    return searchEntries
      .filter((item) => {
        const haystack = [
          item.title,
          item.subtitle,
          item.category ?? "",
          ...item.keywords,
        ]
          .join(" ")
          .toLowerCase();
        return tokens.every((tok) => haystack.includes(tok));
      })
      .slice(0, 8);
  }, [query, searchEntries]);

  useEffect(() => {
    setHighlightedIdx(0);
  }, [query]);

  const selectEntry = (item: GlobalSearchEntry) => {
    onNavigate(item.page);
    setDropdownOpen(false);
    setQuery("");
    inputRef.current?.blur();
  };

  const handleMinimize = () => {
    if (isTauriRuntime()) void getCurrentWindow().minimize();
  };

  const handleToggleMaximize = () => {
    if (isTauriRuntime()) void getCurrentWindow().toggleMaximize();
  };

  const handleClose = () => {
    if (isTauriRuntime()) void getCurrentWindow().close();
  };

  const placeholder =
    language === "fa"
      ? "جستجوی تنظیمات یا برنامه..."
      : "Find a setting or app";

  return (
    <header className="h-[46px] w-full shrink-0 flex items-center justify-between ps-2 pe-0 select-none relative z-40">
      {/* Start: Back + Hamburger + App Icon + Title */}
      <div className="flex items-center gap-1 shrink-0">
        {!minimal && (
          <>
            <button
              type="button"
              onClick={onGoBack}
              disabled={!canGoBack}
              title={language === "fa" ? "بازگشت" : "Back"}
              className="wl-transition w-9 h-8 rounded-[4px] flex items-center justify-center hover:bg-[var(--bg-subtle-hover)] disabled:opacity-35 disabled:pointer-events-none cursor-pointer"
              style={{ color: "var(--text-primary)" }}
            >
              {dir === "rtl" ? (
                <ArrowRight className="w-4 h-4" />
              ) : (
                <ArrowLeft className="w-4 h-4" />
              )}
            </button>

            <button
              type="button"
              onClick={onToggleSidebar}
              title={language === "fa" ? "منو" : "Toggle navigation"}
              className="wl-transition w-9 h-8 rounded-[4px] flex items-center justify-center hover:bg-[var(--bg-subtle-hover)] cursor-pointer"
              style={{ color: "var(--text-primary)" }}
            >
              <Menu className="w-4 h-4" />
            </button>
          </>
        )}

        <div
          data-tauri-drag-region
          onDoubleClick={handleToggleMaximize}
          className="flex items-center gap-2 ms-1.5 h-[46px] pe-3"
        >
          <img
            src={winlockLogo}
            alt="WinLock"
            className="w-[22px] h-[22px] object-contain pointer-events-none shrink-0"
          />
          <span
            className="text-[12.5px] font-medium pointer-events-none"
            style={{ color: "var(--text-primary)" }}
          >
            WinLock
          </span>
        </div>
      </div>

      {/* Left flexible drag spacer */}
      <div
        data-tauri-drag-region
        onDoubleClick={handleToggleMaximize}
        className="flex-1 h-full min-w-[16px]"
      />

      {/* Center: Windows 11 Settings Pill Search Box (hidden in minimal/locked mode) */}
      {!minimal && (
      <div
        ref={searchBoxRef}
        data-tour="global-search"
        className="relative w-full max-w-[380px] shrink-0 z-50"
      >
        <div className="fluent-search-pill wl-transition h-[32px] px-3 flex items-center gap-2">
          <Search
            className="w-3.5 h-3.5 shrink-0"
            style={{ color: "var(--text-muted)" }}
          />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onFocus={() => setDropdownOpen(true)}
            onChange={(e) => {
              setQuery(e.target.value);
              setDropdownOpen(true);
            }}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                setDropdownOpen(false);
                setQuery("");
                inputRef.current?.blur();
              } else if (e.key === "ArrowDown" && matches.length > 0) {
                e.preventDefault();
                setHighlightedIdx((i) => (i + 1) % matches.length);
              } else if (e.key === "ArrowUp" && matches.length > 0) {
                e.preventDefault();
                setHighlightedIdx(
                  (i) => (i - 1 + matches.length) % matches.length
                );
              } else if (e.key === "Enter" && matches.length > 0) {
                e.preventDefault();
                selectEntry(matches[highlightedIdx] ?? matches[0]);
              }
            }}
            placeholder={placeholder}
            className="w-full bg-transparent outline-none text-[13px] placeholder:text-[var(--text-muted)]"
            style={{ color: "var(--text-primary)" }}
          />
          {query && (
            <button
              type="button"
              onMouseDown={(e) => {
                e.preventDefault();
                setQuery("");
                inputRef.current?.focus();
              }}
              className="p-0.5 rounded-full hover:bg-[var(--bg-subtle-hover)] cursor-pointer"
              style={{ color: "var(--text-muted)" }}
            >
              <X className="w-3 h-3" />
            </button>
          )}
        </div>

        {dropdownOpen && query.trim().length > 0 && (
          <div
            className="fluent-flyout-enter absolute top-[38px] inset-x-0 rounded-[8px] border py-1.5 z-50 overflow-hidden"
            style={{
              backgroundColor: "var(--bg-dialog-body)",
              borderColor: "var(--border-subtle)",
              boxShadow: "var(--shadow-dialog)",
            }}
            role="listbox"
          >
            {matches.length === 0 ? (
              <div
                className="px-3.5 py-2.5 text-[12.5px]"
                style={{ color: "var(--text-muted)" }}
              >
                {language === "fa"
                  ? "نتیجه‌ای پیدا نشد"
                  : "No matching settings found"}
              </div>
            ) : (
              matches.map((item, idx) => {
                const active = idx === highlightedIdx;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="option"
                    aria-selected={active}
                    onMouseEnter={() => setHighlightedIdx(idx)}
                    onMouseDown={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      selectEntry(item);
                    }}
                    onClick={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                    }}
                    className="wl-transition w-full px-3.5 py-2 text-start flex items-center justify-between gap-3 cursor-pointer"
                    style={{
                      backgroundColor: active
                        ? "var(--bg-subtle-hover)"
                        : "transparent",
                    }}
                  >
                    <div className="min-w-0 flex-1 flex flex-col">
                      <span
                        className="text-[13px] font-medium truncate"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {item.title}
                      </span>
                      <span
                        className="text-[11.5px] truncate"
                        style={{ color: "var(--text-muted)" }}
                      >
                        {item.subtitle}
                      </span>
                    </div>
                    {item.category && (
                      <span
                        className="px-1.5 py-0.5 rounded-[4px] text-[10.5px] shrink-0"
                        style={{
                          backgroundColor: "var(--bg-control)",
                          color: "var(--text-muted)",
                        }}
                      >
                        {item.category}
                      </span>
                    )}
                  </button>
                );
              })
            )}
          </div>
        )}
      </div>
      )}

      {/* Right flexible drag spacer */}
      <div
        data-tauri-drag-region
        onDoubleClick={handleToggleMaximize}
        className="flex-1 h-full min-w-[16px]"
      />

      {/* End: Native Windows 11 Caption Buttons (flush to top-end corner) */}
      <div className="flex items-stretch h-full self-stretch shrink-0">
        <button
          type="button"
          onClick={handleMinimize}
          className="win-caption-btn cursor-pointer"
          aria-label="Minimize"
        >
          <Minus className="w-3.5 h-3.5" strokeWidth={1.6} />
        </button>
        <button
          type="button"
          onClick={handleToggleMaximize}
          className="win-caption-btn cursor-pointer"
          aria-label={maximized ? "Restore" : "Maximize"}
        >
          {maximized ? (
            <Copy className="w-3 h-3" strokeWidth={1.6} />
          ) : (
            <Square className="w-3 h-3" strokeWidth={1.6} />
          )}
        </button>
        <button
          type="button"
          onClick={handleClose}
          className="win-caption-btn win-caption-close cursor-pointer"
          aria-label="Close"
        >
          <X className="w-3.5 h-3.5" strokeWidth={1.6} />
        </button>
      </div>
    </header>
  );
};
