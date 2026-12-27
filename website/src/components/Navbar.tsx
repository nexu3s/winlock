import React, { useState } from "react";
import {
  Download,
  Github,
  Menu,
  Moon,
  Search,
  Sun,
  X,
} from "lucide-react";
import type { RoutePath } from "./CommandSearch";

interface NavbarProps {
  currentPath: RoutePath;
  isFa: boolean;
  theme: "dark" | "light";
  onNavigate: (path: RoutePath) => void;
  onToggleLang: () => void;
  onToggleTheme: () => void;
  onOpenSearch: () => void;
}

export const Navbar: React.FC<NavbarProps> = ({
  currentPath,
  isFa,
  theme,
  onNavigate,
  onToggleLang,
  onToggleTheme,
  onOpenSearch,
}) => {
  const [mobileOpen, setMobileOpen] = useState(false);

  const navItems: Array<{ label: string; path: RoutePath; match: (p: string) => boolean }> = [
    {
      label: isFa ? "خانه" : "Overview",
      path: "/",
      match: (p) => p === "/",
    },
    {
      label: isFa ? "راهنماها" : "Guides",
      path: "/guides",
      match: (p) => p.startsWith("/guides"),
    },
    {
      label: isFa ? "امنیت و معماری" : "Security",
      path: "/security",
      match: (p) => p === "/security",
    },
    {
      label: isFa ? "دانلود" : "Download",
      path: "/download",
      match: (p) => p === "/download",
    },
    {
      label: isFa ? "تغییرات" : "Changelog",
      path: "/changelog",
      match: (p) => p === "/changelog",
    },
  ];

  const handleNav = (p: RoutePath) => {
    onNavigate(p);
    setMobileOpen(false);
  };

  return (
    <header
      className="sticky top-0 z-40 border-b backdrop-blur-xl"
      style={{
        backgroundColor: "var(--bg-nav)",
        borderColor: "var(--border-subtle)",
      }}
    >
      <div className="max-w-[1200px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
        {/* Brand Wordmark */}
        <button
          type="button"
          onClick={() => handleNav("/")}
          className="inline-flex items-center gap-2.5 cursor-pointer shrink-0"
        >
          <img
            src="assets/winlock-logo.png"
            alt="WinLock"
            width={30}
            height={30}
            className="w-[30px] h-[30px] rounded-lg"
          />
          <span
            className="text-[18px] font-extrabold tracking-tight"
            style={{ color: "var(--text-primary)" }}
          >
            WinLock
          </span>
        </button>

        {/* Desktop Links */}
        <nav className="hidden md:flex items-center gap-1" aria-label="Primary">
          {navItems.map((item) => {
            const active = item.match(currentPath);
            return (
              <button
                key={item.path}
                type="button"
                onClick={() => handleNav(item.path)}
                className="px-3 py-1.5 rounded-lg text-[13.5px] font-medium cursor-pointer transition-colors"
                style={{
                  color: active ? "var(--text-primary)" : "var(--text-secondary)",
                  backgroundColor: active ? "var(--bg-subtle-hover)" : "transparent",
                }}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        {/* Right Utility Controls */}
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onOpenSearch}
            className="hidden sm:inline-flex items-center gap-2 px-2.5 py-1.5 rounded-lg border text-xs cursor-pointer transition-colors hover:bg-[var(--bg-subtle-hover)]"
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border-subtle)",
              color: "var(--text-secondary)",
            }}
            aria-label={isFa ? "جستجو در راهنماها" : "Search documentation"}
          >
            <Search className="w-3.5 h-3.5" />
            <span className="hidden lg:inline">
              {isFa ? "جستجو..." : "Search..."}
            </span>
            <kbd
              className="hidden lg:inline px-1.5 py-0.5 rounded text-[10px]"
              style={{
                backgroundColor: "var(--bg-surface)",
                border: "1px solid var(--border-subtle)",
              }}
              dir="ltr"
            >
              Ctrl K
            </kbd>
          </button>

          <button
            type="button"
            onClick={onToggleLang}
            className="px-2.5 py-1.5 rounded-lg border text-xs font-semibold cursor-pointer transition-colors hover:bg-[var(--bg-subtle-hover)]"
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border-subtle)",
              color: "var(--text-primary)",
            }}
            aria-label="Switch language"
          >
            {isFa ? "EN" : "فارسی"}
          </button>

          <button
            type="button"
            onClick={onToggleTheme}
            className="p-2 rounded-lg border cursor-pointer transition-colors hover:bg-[var(--bg-subtle-hover)]"
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border-subtle)",
              color: "var(--text-secondary)",
            }}
            aria-label={isFa ? "تغییر تم روشن و تیره" : "Toggle light and dark theme"}
          >
            {theme === "dark" ? (
              <Sun className="w-4 h-4" />
            ) : (
              <Moon className="w-4 h-4" />
            )}
          </button>

          <a
            href="https://github.com/nexu3s/winlock"
            target="_blank"
            rel="noopener noreferrer"
            className="hidden sm:inline-flex p-2 rounded-lg border transition-colors hover:bg-[var(--bg-subtle-hover)]"
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border-subtle)",
              color: "var(--text-secondary)",
            }}
            aria-label="WinLock on GitHub"
          >
            <Github className="w-4 h-4" />
          </a>

          <button
            type="button"
            onClick={() => handleNav("/download")}
            className="hidden sm:inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-[13px] font-bold cursor-pointer transition-opacity hover:opacity-90"
            style={{
              backgroundColor: "var(--accent)",
              color: "var(--accent-ink)",
            }}
          >
            <Download className="w-3.5 h-3.5" />
            <span>{isFa ? "دانلود" : "Download"}</span>
          </button>

          <button
            type="button"
            onClick={() => setMobileOpen((v) => !v)}
            className="md:hidden p-2 rounded-lg border cursor-pointer"
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border-subtle)",
              color: "var(--text-primary)",
            }}
            aria-label="Toggle menu"
          >
            {mobileOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {/* Mobile Navigation Drawer */}
      {mobileOpen && (
        <div
          className="md:hidden border-t px-4 py-3 flex flex-col gap-1"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-subtle)",
          }}
        >
          {navItems.map((item) => {
            const active = item.match(currentPath);
            return (
              <button
                key={item.path}
                type="button"
                onClick={() => handleNav(item.path)}
                className="w-full text-start px-3 py-2.5 rounded-lg text-sm font-medium cursor-pointer"
                style={{
                  color: active ? "var(--text-primary)" : "var(--text-secondary)",
                  backgroundColor: active ? "var(--bg-subtle-hover)" : "transparent",
                }}
              >
                {item.label}
              </button>
            );
          })}
          <button
            type="button"
            onClick={() => {
              setMobileOpen(false);
              onOpenSearch();
            }}
            className="w-full text-start px-3 py-2.5 rounded-lg text-sm font-medium flex items-center gap-2 cursor-pointer"
            style={{ color: "var(--text-secondary)" }}
          >
            <Search className="w-4 h-4" />
            <span>{isFa ? "جستجو در راهنماها" : "Search documentation"}</span>
          </button>
        </div>
      )}
    </header>
  );
};
