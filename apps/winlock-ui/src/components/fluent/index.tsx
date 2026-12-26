import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Info,
  X,
} from "lucide-react";
import { usePreferences } from "../../i18n";

/* --------------------------------------------------------------------------
 * FluentSelect — Authentic Windows 11 (WinUI 3) ComboBox & Acrylic Flyout
 * Matches Windows 11 Settings dropdown with 8px radius, layered shadow,
 * backdrop blur, and 3px vertical Windows Accent indicator pill.
 * ------------------------------------------------------------------------*/
export interface FluentSelectOption<T extends string = string> {
  value: T;
  label: string;
}

export interface FluentSelectProps<T extends string = string> {
  value: T;
  options: Array<FluentSelectOption<T>>;
  onChange: (next: T) => void;
  disabled?: boolean;
  ariaLabel?: string;
  className?: string;
  minWidthClass?: string;
}

export function FluentSelect<T extends string = string>({
  value,
  options,
  onChange,
  disabled = false,
  ariaLabel,
  className = "",
  minWidthClass = "min-w-[195px]",
}: FluentSelectProps<T>) {
  const { dir } = usePreferences();
  const [open, setOpen] = useState(false);
  const [highlightedIdx, setHighlightedIdx] = useState(0);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{
    top: number;
    left: number;
    width: number;
    maxHeight: number;
  }>({ top: 0, left: 0, width: 195, maxHeight: 280 });

  const selectedIndex = Math.max(
    0,
    options.findIndex((o) => o.value === value)
  );
  const selectedOption = options[selectedIndex] ?? options[0];

  const computePosition = () => {
    const btn = triggerRef.current;
    if (!btn) return;
    const rect = btn.getBoundingClientRect();
    const width = Math.max(rect.width, 180);
    const estHeight = Math.min(options.length * 36 + 12, 300);
    const spaceBelow = window.innerHeight - rect.bottom - 12;
    const spaceAbove = rect.top - 12;

    let top = rect.bottom + 4;
    let maxHeight = Math.min(300, Math.max(140, spaceBelow));
    if (spaceBelow < estHeight && spaceAbove > spaceBelow) {
      maxHeight = Math.min(300, Math.max(140, spaceAbove));
      top = Math.max(12, rect.top - Math.min(estHeight, maxHeight) - 4);
    }

    let left = dir === "rtl" ? rect.right - width : rect.left;
    if (left + width > window.innerWidth - 10) {
      left = Math.max(10, window.innerWidth - width - 10);
    }
    if (left < 10) left = 10;

    setPos({ top, left, width, maxHeight });
  };

  useLayoutEffect(() => {
    if (open) {
      setHighlightedIdx(selectedIndex);
      computePosition();
    }
  }, [open, selectedIndex, options.length, dir]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (ev: MouseEvent) => {
      const target = ev.target as Node;
      if (
        triggerRef.current?.contains(target) ||
        menuRef.current?.contains(target)
      ) {
        return;
      }
      setOpen(false);
    };
    const onScrollOrResize = (ev?: Event) => {
      if (ev && ev.target instanceof Node && menuRef.current?.contains(ev.target)) {
        return;
      }
      const rect = triggerRef.current?.getBoundingClientRect();
      if (rect && (rect.top < 46 || rect.bottom > window.innerHeight)) {
        setOpen(false);
        return;
      }
      computePosition();
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      } else if (options.length === 0) {
        return;
      } else if (ev.key === "ArrowDown") {
        ev.preventDefault();
        setHighlightedIdx((i) => (i + 1) % options.length);
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        setHighlightedIdx((i) => (i - 1 + options.length) % options.length);
      } else if (ev.key === "Home") {
        ev.preventDefault();
        setHighlightedIdx(0);
      } else if (ev.key === "End") {
        ev.preventDefault();
        setHighlightedIdx(options.length - 1);
      } else if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        const opt = options[highlightedIdx];
        if (opt) {
          onChange(opt.value);
        }
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    window.addEventListener("resize", onScrollOrResize);
    window.addEventListener("scroll", onScrollOrResize, true);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("resize", onScrollOrResize);
      window.removeEventListener("scroll", onScrollOrResize, true);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open, highlightedIdx, options, onChange]);

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        role="combobox"
        aria-expanded={open}
        aria-haspopup="listbox"
        aria-label={ariaLabel}
        disabled={disabled}
        onClick={() => {
          if (!disabled) setOpen((v) => !v);
        }}
        className={`wl-transition inline-flex items-center justify-between gap-2.5 h-[32px] px-3 rounded-[4px] border text-[13px] text-start cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed ${minWidthClass} ${className}`}
        style={{
          backgroundColor: open ? "var(--bg-control-hover)" : "var(--bg-control)",
          borderColor: "var(--border-subtle)",
          borderBottomColor: open
            ? "var(--accent)"
            : "var(--border-control-bottom)",
          color: "var(--text-primary)",
        }}
      >
        <span className="truncate">{selectedOption?.label ?? ""}</span>
        <ChevronDown
          className="wl-transition w-3.5 h-3.5 shrink-0"
          style={{
            color: "var(--text-muted)",
            transform: open ? "rotate(180deg)" : "none",
          }}
        />
      </button>

      {open &&
        createPortal(
          <div
            ref={menuRef}
            role="listbox"
            dir={dir}
            className="fluent-flyout-enter fixed z-[9999] rounded-[8px] border p-1 overflow-y-auto select-none"
            style={{
              top: `${pos.top}px`,
              left: `${pos.left}px`,
              width: `${pos.width}px`,
              maxHeight: `${pos.maxHeight}px`,
              backgroundColor: "var(--bg-flyout)",
              backdropFilter: "blur(28px) saturate(160%)",
              WebkitBackdropFilter: "blur(28px) saturate(160%)",
              borderColor: "var(--border-subtle)",
              boxShadow: "var(--shadow-flyout)",
            }}
          >
            {options.map((opt, idx) => {
              const isSelected = opt.value === value;
              const isHighlighted = idx === highlightedIdx;
              return (
                <button
                  key={opt.value}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  onMouseEnter={() => setHighlightedIdx(idx)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    onChange(opt.value);
                    setOpen(false);
                    triggerRef.current?.focus();
                  }}
                  className="wl-transition relative w-full min-h-[34px] px-3 py-1.5 rounded-[5px] flex items-center text-[13px] text-start cursor-pointer"
                  style={{
                    backgroundColor: isSelected
                      ? "var(--bg-nav-active)"
                      : isHighlighted
                        ? "var(--bg-subtle-hover)"
                        : "transparent",
                    color: "var(--text-primary)",
                    fontWeight: isSelected ? 500 : 400,
                  }}
                >
                  {isSelected && (
                    <span
                      aria-hidden="true"
                      className="fluent-pill-enter absolute start-[3px] top-1/2 w-[3px] h-[16px] rounded-full"
                      style={{ backgroundColor: "var(--accent)" }}
                    />
                  )}
                  <span className="ps-1.5 truncate">{opt.label}</span>
                </button>
              );
            })}
          </div>,
          document.body
        )}
    </>
  );
}

/* --------------------------------------------------------------------------
 * FluentToggle — Authentic Windows 11 (WinUI 3) ToggleSwitch
 * ------------------------------------------------------------------------*/
export interface FluentToggleProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  showLabel?: boolean;
  onLabel?: string;
  offLabel?: string;
  ariaLabel?: string;
}

export const FluentToggle: React.FC<FluentToggleProps> = ({
  checked,
  onChange,
  disabled = false,
  showLabel = true,
  onLabel,
  offLabel,
  ariaLabel,
}) => {
  const { language, dir } = usePreferences();
  const labelOn = onLabel ?? (language === "fa" ? "روشن" : "On");
  const labelOff = offLabel ?? (language === "fa" ? "خاموش" : "Off");

  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        if (!disabled) onChange(!checked);
      }}
      className="group inline-flex items-center gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed select-none"
    >
      {showLabel && (
        <span
          className="text-[13px] min-w-[26px] text-end"
          style={{ color: "var(--text-primary)" }}
        >
          {checked ? labelOn : labelOff}
        </span>
      )}
      <span
        className="wl-transition relative inline-flex items-center w-[40px] h-[20px] rounded-full shrink-0"
        style={{
          backgroundColor: checked ? "var(--accent)" : "transparent",
          border: checked
            ? "1px solid var(--accent)"
            : "1px solid var(--border-input-bottom)",
        }}
      >
        <span
          className="wl-transition block w-[12px] h-[12px] rounded-full group-hover:scale-110"
          style={{
            backgroundColor: checked
              ? "var(--accent-fg)"
              : "var(--text-muted)",
            transform: checked
              ? dir === "rtl"
                ? "translateX(-22px)"
                : "translateX(22px)"
              : dir === "rtl"
                ? "translateX(-3px)"
                : "translateX(3px)",
          }}
        />
      </span>
    </button>
  );
};

/* --------------------------------------------------------------------------
 * SettingsCard — Authentic Windows 11 Settings / Auto Dark Mode Card Row
 * ------------------------------------------------------------------------*/
export interface SettingsCardProps {
  icon?: React.ReactNode;
  title: React.ReactNode;
  description?: React.ReactNode;
  action?: React.ReactNode;
  chevron?: boolean;
  /** Reserves the exact 16px trailing chevron slot so action controls align vertically with adjacent SettingsExpander rows. */
  reserveChevronSpace?: boolean;
  onClick?: () => void;
  disabled?: boolean;
  className?: string;
}

export const SettingsCard: React.FC<SettingsCardProps> = ({
  icon,
  title,
  description,
  action,
  chevron = false,
  reserveChevronSpace = false,
  onClick,
  disabled = false,
  className = "",
}) => {
  const { dir } = usePreferences();
  const isClickable = Boolean(onClick) && !disabled;

  const content = (
    <>
      <div className="flex items-center gap-4 min-w-0 flex-1">
        {icon && (
          <div
            className="w-5 h-5 flex items-center justify-center shrink-0"
            style={{
              color: disabled ? "var(--text-tertiary)" : "var(--text-primary)",
            }}
          >
            {icon}
          </div>
        )}
        <div className="min-w-0 flex-1 text-start">
          <div
            className="fluent-card-title truncate"
            style={{
              color: disabled ? "var(--text-tertiary)" : "var(--text-primary)",
            }}
          >
            {title}
          </div>
          {description && (
            <div
              className="fluent-card-desc mt-0.5 leading-snug"
              style={{
                color: disabled
                  ? "var(--text-tertiary)"
                  : "var(--text-muted)",
              }}
            >
              {description}
            </div>
          )}
        </div>
      </div>

      {(action || chevron || reserveChevronSpace) && (
        <div className="flex items-center gap-3 shrink-0">
          {action}
          {chevron ? (
            dir === "rtl" ? (
              <ChevronLeft
                className="w-4 h-4 shrink-0"
                style={{ color: "var(--text-muted)" }}
              />
            ) : (
              <ChevronRight
                className="w-4 h-4 shrink-0"
                style={{ color: "var(--text-muted)" }}
              />
            )
          ) : (
            reserveChevronSpace && (
              <span className="w-4 h-4 shrink-0" aria-hidden="true" />
            )
          )}
        </div>
      )}
    </>
  );

  if (isClickable) {
    return (
      <button
        type="button"
        onClick={onClick}
        className={`wl-transition fluent-card-interactive w-full min-h-[66px] px-4 py-3 flex items-center justify-between gap-4 cursor-pointer ${className}`}
      >
        {content}
      </button>
    );
  }

  return (
    <div
      className={`fluent-card w-full min-h-[66px] px-4 py-3 flex items-center justify-between gap-4 ${
        disabled ? "opacity-60" : ""
      } ${className}`}
    >
      {content}
    </div>
  );
};

/* --------------------------------------------------------------------------
 * SettingsExpander — WinUI 3 Expandable SettingsCard with Sub-Rows
 * ------------------------------------------------------------------------*/
export interface SettingsExpanderProps {
  icon?: React.ReactNode;
  title: React.ReactNode;
  description?: React.ReactNode;
  action?: React.ReactNode;
  defaultExpanded?: boolean;
  children: React.ReactNode;
}

export const SettingsExpander: React.FC<SettingsExpanderProps> = ({
  icon,
  title,
  description,
  action,
  defaultExpanded = false,
  children,
}) => {
  const [expanded, setExpanded] = useState(defaultExpanded);

  useEffect(() => {
    if (defaultExpanded) {
      setExpanded(true);
    }
  }, [defaultExpanded]);

  return (
    <div className="fluent-card overflow-hidden">
      <div
        role="button"
        tabIndex={0}
        onClick={() => setExpanded((v) => !v)}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            setExpanded((v) => !v);
          }
        }}
        className="wl-transition w-full min-h-[66px] px-4 py-3 flex items-center justify-between gap-4 cursor-pointer hover:bg-[var(--bg-surface-hover)]"
      >
        <div className="flex items-center gap-4 min-w-0 flex-1">
          {icon && (
            <div
              className="w-5 h-5 flex items-center justify-center shrink-0"
              style={{ color: "var(--text-primary)" }}
            >
              {icon}
            </div>
          )}
          <div className="min-w-0 flex-1 text-start">
            <div className="fluent-card-title">{title}</div>
            {description && (
              <div
                className="fluent-card-desc mt-0.5"
                style={{ color: "var(--text-muted)" }}
              >
                {description}
              </div>
            )}
          </div>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          {action && (
            <div
              className="flex items-center gap-2 shrink-0"
              onClick={(e) => e.stopPropagation()}
            >
              {action}
            </div>
          )}
          <ChevronDown
            className="wl-transition w-4 h-4 shrink-0"
            style={{
              color: "var(--text-muted)",
              transform: expanded ? "rotate(180deg)" : "rotate(0deg)",
            }}
          />
        </div>
      </div>

      <div className="fluent-accordion-grid" data-expanded={expanded}>
        <div className="fluent-accordion-inner">
          <div
            className="border-t divide-y"
            style={{
              backgroundColor: "var(--bg-surface-secondary)",
              borderColor: "var(--border-divider)",
            }}
          >
            {children}
          </div>
        </div>
      </div>
    </div>
  );
};

export const SettingsSubRow: React.FC<{
  title: React.ReactNode;
  description?: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
}> = ({ title, description, action, className = "" }) => (
  <div
    className={`px-4 ps-12 py-3 flex items-center justify-between gap-4 ${className}`}
    style={{ borderColor: "var(--border-divider)" }}
  >
    <div className="min-w-0 flex-1 text-start">
      <div className="text-[13.5px]" style={{ color: "var(--text-primary)" }}>
        {title}
      </div>
      {description && (
        <div className="fluent-card-desc mt-0.5" style={{ color: "var(--text-muted)" }}>
          {description}
        </div>
      )}
    </div>
    {action && <div className="shrink-0">{action}</div>}
  </div>
);

/* --------------------------------------------------------------------------
 * FluentInfoBar — Authentic Windows 11 Settings / Auto Dark Mode InfoBar
 * ------------------------------------------------------------------------*/
export type InfoBarSeverity = "info" | "warning" | "success" | "error";

export interface FluentInfoBarProps {
  severity?: InfoBarSeverity;
  title?: React.ReactNode;
  message: React.ReactNode;
  action?: React.ReactNode;
  onDismiss?: () => void;
  className?: string;
}

export const FluentInfoBar: React.FC<FluentInfoBarProps> = ({
  severity = "info",
  title,
  message,
  action,
  onDismiss,
  className = "",
}) => {
  const palette = {
    info: {
      bg: "var(--info-tint)",
      iconColor: "var(--info-badge)",
      icon: <Info className="w-4 h-4 shrink-0" />,
    },
    warning: {
      bg: "var(--warning-tint)",
      iconColor: "var(--warning-text)",
      icon: <AlertTriangle className="w-4 h-4 shrink-0" />,
    },
    success: {
      bg: "var(--success-tint)",
      iconColor: "var(--success-text)",
      icon: <CheckCircle2 className="w-4 h-4 shrink-0" />,
    },
    error: {
      bg: "var(--danger-tint)",
      iconColor: "var(--danger-text)",
      icon: <AlertCircle className="w-4 h-4 shrink-0" />,
    },
  }[severity];

  return (
    <div
      className={`w-full rounded-[6px] border px-4 py-3 flex items-center justify-between gap-3 ${className}`}
      style={{
        backgroundColor: palette.bg,
        borderColor: "var(--border-subtle)",
      }}
    >
      <div className="flex items-center gap-3 min-w-0 flex-1">
        <span style={{ color: palette.iconColor }}>{palette.icon}</span>
        <div className="text-[13px] leading-snug min-w-0">
          {title && (
            <span
              className="font-semibold me-2"
              style={{ color: "var(--text-primary)" }}
            >
              {title}
            </span>
          )}
          <span style={{ color: "var(--text-primary)" }}>{message}</span>
        </div>
      </div>

      <div className="flex items-center gap-2 shrink-0">
        {action}
        {onDismiss && (
          <button
            type="button"
            onClick={onDismiss}
            className="wl-transition p-1 rounded-[4px] hover:bg-[var(--bg-subtle-hover)] cursor-pointer"
            style={{ color: "var(--text-muted)" }}
            aria-label="Dismiss"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        )}
      </div>
    </div>
  );
};

/* --------------------------------------------------------------------------
 * FluentSection — Section Heading + Tightly Stacked SettingsCards
 * ------------------------------------------------------------------------*/
export const FluentSection: React.FC<{
  title?: React.ReactNode;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}> = ({ title, action, children, className = "" }) => (
  <section className={`flex flex-col gap-2 ${className}`}>
    {(title || action) && (
      <div className="flex items-center justify-between gap-2 px-0.5">
        {title && <h2 className="fluent-section-title">{title}</h2>}
        {action}
      </div>
    )}
    <div className="flex flex-col gap-1">{children}</div>
  </section>
);

/* --------------------------------------------------------------------------
 * FluentHeroHeader — Windows 11 Settings Top Status Strip
 * ------------------------------------------------------------------------*/
export interface HeroStatItem {
  icon: React.ReactNode;
  label: string;
  value: string;
  onClick?: () => void;
}

export const FluentHeroHeader: React.FC<{
  icon: React.ReactNode;
  title: string;
  subtitle: string;
  badge?: React.ReactNode;
  stats: HeroStatItem[];
}> = ({ icon, title, subtitle, badge, stats }) => {
  const { dir } = usePreferences();
  return (
    <div className="flex flex-wrap items-center justify-between gap-6 py-2">
      <div className="flex items-center gap-4 min-w-0">
        <div
          className="w-14 h-14 rounded-[8px] flex items-center justify-center shrink-0"
          style={{
            backgroundColor: "var(--accent-tint)",
            color: "var(--accent)",
          }}
        >
          {icon}
        </div>
        <div className="min-w-0">
          <div className="flex items-center gap-2.5 flex-wrap">
            <h2
              className="text-[18px] font-semibold leading-tight"
              style={{ color: "var(--text-primary)" }}
            >
              {title}
            </h2>
            {badge}
          </div>
          <p
            className="text-[13px] mt-1"
            style={{ color: "var(--text-muted)" }}
          >
            {subtitle}
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-6">
        {stats.map((item, idx) => {
          const inner = (
            <div className="flex items-center gap-3 text-start">
              <div
                className="w-8 h-8 rounded-[6px] flex items-center justify-center shrink-0"
                style={{
                  backgroundColor: "var(--bg-surface)",
                  color: "var(--text-primary)",
                }}
              >
                {item.icon}
              </div>
              <div>
                <div
                  className="text-[13px] font-medium leading-tight"
                  style={{ color: "var(--text-primary)" }}
                >
                  {item.label}
                </div>
                <div
                  className="text-[12px] mt-0.5 tabular-nums"
                  style={{ color: "var(--text-muted)" }}
                >
                  {item.value}
                </div>
              </div>
              {item.onClick &&
                (dir === "rtl" ? (
                  <ChevronLeft
                    className="w-3.5 h-3.5 ms-1"
                    style={{ color: "var(--text-muted)" }}
                  />
                ) : (
                  <ChevronRight
                    className="w-3.5 h-3.5 ms-1"
                    style={{ color: "var(--text-muted)" }}
                  />
                ))}
            </div>
          );

          return item.onClick ? (
            <button
              key={idx}
              type="button"
              onClick={item.onClick}
              className="wl-transition px-2.5 py-1.5 rounded-[6px] hover:bg-[var(--bg-subtle-hover)] cursor-pointer"
            >
              {inner}
            </button>
          ) : (
            <div key={idx} className="px-2 py-1">
              {inner}
            </div>
          );
        })}
      </div>
    </div>
  );
};
