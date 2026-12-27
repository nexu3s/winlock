import React from "react";
import {
  AppWindow,
  BookOpen,
  FileText,
  Home,
  Info,
  Lock,
  MonitorOff,
  Settings,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import { usePreferences } from "../i18n";

export type NavPage =
  | "dashboard"
  | "apps"
  | "stream_guard"
  | "repair_mode"
  | "security"
  | "audit"
  | "guide"
  | "settings"
  | "about";

interface SidebarProps {
  activePage: NavPage;
  onSelectPage: (page: NavPage) => void;
  collapsed: boolean;
  serviceConnected: boolean;
  streamGuardArmed?: boolean;
  repairModeActive?: boolean;
  hasUpdateAvailable?: boolean;
  onLockUi?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activePage,
  onSelectPage,
  collapsed,
  serviceConnected,
  streamGuardArmed = false,
  repairModeActive = false,
  hasUpdateAvailable = false,
  onLockUi,
}) => {
  const { t, language } = usePreferences();

  const mainItems: Array<{
    id: NavPage;
    label: string;
    icon: React.ReactNode;
    dotColor?: string;
  }> = [
    {
      id: "dashboard",
      label: language === "fa" ? "خانه" : "Home",
      icon: <Home className="w-[16px] h-[16px] shrink-0" />,
    },
    {
      id: "apps",
      label: t.nav.apps,
      icon: <AppWindow className="w-[16px] h-[16px] shrink-0" />,
    },
    {
      id: "stream_guard",
      label: language === "fa" ? "سپر استریم" : "Stream Guard",
      icon: <MonitorOff className="w-[16px] h-[16px] shrink-0" />,
      dotColor: streamGuardArmed ? "var(--accent)" : undefined,
    },
    {
      id: "repair_mode",
      label: language === "fa" ? "حالت تعمیرگاه" : "Repair & guest",
      icon: <Wrench className="w-[16px] h-[16px] shrink-0" />,
      dotColor: repairModeActive ? "var(--warning)" : undefined,
    },
    {
      id: "security",
      label: t.nav.security,
      icon: <ShieldCheck className="w-[16px] h-[16px] shrink-0" />,
    },
    {
      id: "audit",
      label: t.nav.audit,
      icon: <FileText className="w-[16px] h-[16px] shrink-0" />,
    },
  ];

  const footerItems: Array<{
    id: NavPage;
    label: string;
    icon: React.ReactNode;
    dotColor?: string;
  }> = [
    {
      id: "guide",
      label: language === "fa" ? "راهنما (Guide)" : "Guide",
      icon: <BookOpen className="w-[16px] h-[16px] shrink-0" />,
    },
    {
      id: "about",
      label: language === "fa" ? "درباره WinLock" : "About",
      icon: <Info className="w-[16px] h-[16px] shrink-0" />,
      dotColor: hasUpdateAvailable ? "var(--accent)" : undefined,
    },
    {
      id: "settings",
      label: t.nav.settings,
      icon: <Settings className="w-[16px] h-[16px] shrink-0" />,
    },
  ];

  const renderItem = (item: {
    id: NavPage;
    label: string;
    icon: React.ReactNode;
    dotColor?: string;
  }) => {
    const isActive = activePage === item.id;
    return (
      <button
        key={item.id}
        type="button"
        data-tour={`nav-${item.id.replace("_", "-")}`}
        onClick={() => onSelectPage(item.id)}
        title={collapsed ? item.label : undefined}
        className="wl-transition relative w-full h-[36px] px-3 rounded-[4px] flex items-center gap-3 text-start cursor-pointer hover:bg-[var(--bg-subtle-hover)] active:bg-[var(--bg-subtle-pressed)]"
        style={{
          backgroundColor: isActive ? "var(--bg-nav-active)" : "transparent",
          color: "var(--text-primary)",
          fontWeight: isActive ? 500 : 400,
        }}
      >
        {/* Authentic Windows 11 3px Vertical Accent Selection Pill */}
        {isActive && (
          <span
            aria-hidden="true"
            className="fluent-pill-enter absolute start-0 top-1/2 w-[3px] h-[16px] rounded-full"
            style={{ backgroundColor: "var(--accent)" }}
          />
        )}

        <span
          className="flex items-center justify-center shrink-0"
          style={{
            color: isActive ? "var(--accent)" : "var(--text-primary)",
          }}
        >
          {item.icon}
        </span>

        {!collapsed && (
          <span className="text-[13.5px] truncate flex-1">{item.label}</span>
        )}

        {!collapsed && item.dotColor && (
          <span
            className="w-2 h-2 rounded-full shrink-0"
            style={{ backgroundColor: item.dotColor }}
          />
        )}
      </button>
    );
  };

  return (
    <aside
      className="wl-transition shrink-0 flex flex-col justify-between px-1.5 pb-2 pt-1 select-none"
      style={{
        width: collapsed ? "48px" : "248px",
        backgroundColor: "transparent",
      }}
    >
      <nav className="flex flex-col gap-0.5" aria-label="Main navigation">
        {mainItems.map(renderItem)}
      </nav>

      <div className="flex flex-col gap-1">
        {!collapsed && (
          <div className="px-3 py-1.5 flex items-center gap-2">
            <span
              className="w-2 h-2 rounded-full shrink-0"
              style={{
                backgroundColor: serviceConnected
                  ? "var(--success)"
                  : "var(--warning)",
              }}
            />
            <span
              className="text-[11.5px] truncate"
              style={{ color: "var(--text-muted)" }}
            >
              {serviceConnected
                ? t.nav.serviceConnected
                : t.nav.serviceDisconnected}
            </span>
          </div>
        )}

        <div
          className="h-px mx-2 my-1"
          style={{ backgroundColor: "var(--border-divider)" }}
        />

        <div className="flex flex-col gap-0.5">
          {onLockUi && (
            <button
              type="button"
              data-tour="nav-lock-ui"
              onClick={onLockUi}
              title={language === "fa" ? "قفل کردن WinLock" : "Lock WinLock"}
              className="wl-transition relative w-full h-[36px] px-3 rounded-[4px] flex items-center gap-3 text-start cursor-pointer hover:bg-[var(--bg-subtle-hover)] active:bg-[var(--bg-subtle-pressed)]"
              style={{ color: "var(--text-primary)" }}
            >
              <span
                className="flex items-center justify-center shrink-0"
                style={{ color: "var(--accent)" }}
              >
                <Lock className="w-[16px] h-[16px] shrink-0" />
              </span>
              {!collapsed && (
                <span className="text-[13.5px] truncate flex-1">
                  {language === "fa" ? "قفل کردن WinLock" : "Lock WinLock"}
                </span>
              )}
            </button>
          )}
          {footerItems.map(renderItem)}
        </div>
      </div>
    </aside>
  );
};
