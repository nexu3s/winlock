import type {
  AppGroup,
  AuditChainStatus,
  AuditLogsPage,
  LockedApp,
  LockPromptPayload,
  Profile,
  RepairModeStatus,
  SecurityConfigSnapshot,
  ServiceStatus,
  StreamGuardStatus,
  UiAndSecuritySettings,
  WindowsSystemTheme,
} from "../types/ipc";

function svgDataUri(svg: string): string {
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
}

const ICON_CHROME = svgDataUri(
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#4285F4"/><path d="M32 4a28 28 0 0 1 24.2 14H32a14 14 0 0 0-12.1 7L7.8 18A28 28 0 0 1 32 4z" fill="#EA4335"/><path d="M56.2 18A28 28 0 0 1 32 60l12.1-21A14 14 0 0 0 32 18h24.2z" fill="#FBBC05"/><path d="M32 60A28 28 0 0 1 7.8 18L19.9 39A14 14 0 0 0 32 46l0 14z" fill="#34A853"/><circle cx="32" cy="32" r="14" fill="#fff"/><circle cx="32" cy="32" r="10.5" fill="#4285F4"/></svg>`
);

const ICON_DISCORD = svgDataUri(
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="#5865F2"/><path d="M44 21c-2.8-1.3-5.8-2.2-9-2.7l-1.1 2.2c-2.6-.4-5.2-.4-7.8 0L25 18.3c-3.2.5-6.2 1.4-9 2.7C10.5 29.2 9 37.2 9.8 45c3.7 2.8 7.3 4.4 10.9 5.5l2.3-3.7c-1.8-.7-3.5-1.5-5.1-2.6l1.2-1c7.8 3.6 16.3 3.6 24 0l1.2 1c-1.6 1.1-3.3 1.9-5.1 2.6l2.3 3.7c3.6-1.1 7.2-2.7 10.9-5.5.9-9.1-1.5-17-6.4-24zM24 39.2c-2.2 0-4-2-4-4.5s1.8-4.5 4-4.5 4 2 4 4.5-1.8 4.5-4 4.5zm16 0c-2.2 0-4-2-4-4.5s1.8-4.5 4-4.5 4 2 4 4.5-1.8 4.5-4 4.5z" fill="#fff"/></svg>`
);

const ICON_TELEGRAM = svgDataUri(
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#229ED9"/><path d="M15 31.5l30.5-11.8c1.4-.5 2.6.3 2.2 2.4l-5.2 24.4c-.4 1.8-1.4 2.2-2.9 1.4l-8-5.9-3.9 3.7c-.4.4-.8.8-1.6.8l.6-8.2 15-13.5c.7-.6-.1-.9-1-.3L22.2 36.2l-8-2.5c-1.7-.5-1.7-1.7.8-2.2z" fill="#fff"/></svg>`
);

const ICON_VSCODE = svgDataUri(
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#007ACC"/><path d="M44 13L21 32l23 19 8-4V17l-8-4zm0 9v20L30 32l14-10zM14 23l-4 3 10 6-10 6 4 3 12-9-12-9z" fill="#fff"/></svg>`
);

const ICON_WHATSAPP = svgDataUri(
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#25D366"/><path d="M44 37.8c-.6-.3-3.6-1.8-4.2-2-.6-.2-1-.3-1.4.3s-1.6 2-2 2.4c-.4.4-.7.5-1.3.2-3.5-1.7-5.8-3.1-8.1-7-.6-1 .6-1 1.7-3.2.2-.4.1-.8-.1-1.1-.2-.3-1.4-3.4-1.9-4.6-.5-1.2-1-1-1.4-1h-1.2c-.4 0-1.1.2-1.7.8-.6.6-2.2 2.2-2.2 5.3s2.3 6.2 2.6 6.6c.3.4 4.5 6.9 10.9 9.7 4 1.7 5.6 1.9 7.6 1.6 1.2-.2 3.6-1.5 4.1-2.9.5-1.4.5-2.6.4-2.9-.2-.3-.6-.4-1.2-.7z" fill="#fff"/></svg>`
);

export function isShowcaseMode(): boolean {
  if (!import.meta.env.DEV || typeof window === "undefined") return false;
  return new URLSearchParams(window.location.search).get("showcase") === "1";
}

export function getShowcaseParam(key: string): string | null {
  if (!isShowcaseMode()) return null;
  return new URLSearchParams(window.location.search).get(key);
}

const DEFAULT_POLICY = {
  allowed_methods: ["windows_hello", "pin", "pattern", "password"] as (
    | "windows_hello"
    | "pin"
    | "pattern"
    | "password"
  )[],
  require_totp_2fa: true,
  auto_relock: {
    on_app_close: true,
    idle_timeout_secs: 600,
    on_minimize: false,
    on_workstation_lock: true,
  },
  session_ttl_secs: 900,
  terminate_on_wrong_attempt: false,
};

export const SHOWCASE_STATUS: ServiceStatus = {
  initialized: true,
  protection_active: true,
  paused_until: null,
  active_profile_id: "prof-work",
  locked_app_count: 5,
  active_session_count: 1,
  monitor_backend: "kernel_etw_active",
  hello_available: true,
  brute_force_locked_until: null,
  stream_guard_armed: true,
  repair_mode_active: false,
};

export const SHOWCASE_APPS: LockedApp[] = [
  {
    id: "app-chrome",
    display_name: "Google Chrome",
    kind: "win32",
    exe_path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    exe_name: "chrome.exe",
    package_family_name: null,
    aumid: null,
    group_id: "grp-browsers",
    enabled: true,
    custom_policy: null,
    icon_data_uri: ICON_CHROME,
    sha256: "9b4f8c2a7d1e4f09a3b8c5d6e7f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9",
    pe_original_filename: "chrome.exe",
    stream_sensitive: true,
    created_at: "2026-12-26T10:15:00Z",
  },
  {
    id: "app-discord",
    display_name: "Discord",
    kind: "win32",
    exe_path: "C:\\Users\\alex\\AppData\\Local\\Discord\\app-1.0.9168\\Discord.exe",
    exe_name: "Discord.exe",
    package_family_name: null,
    aumid: null,
    group_id: "grp-chats",
    enabled: true,
    custom_policy: null,
    icon_data_uri: ICON_DISCORD,
    sha256: "4e7a1b9c3d5f8a2e6c0b4d8f1a3e5c7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c",
    pe_original_filename: "Discord.exe",
    stream_sensitive: true,
    created_at: "2026-12-26T10:18:00Z",
  },
  {
    id: "app-telegram",
    display_name: "Telegram Desktop",
    kind: "win32",
    exe_path: "C:\\Users\\alex\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe",
    exe_name: "Telegram.exe",
    package_family_name: null,
    aumid: null,
    group_id: "grp-chats",
    enabled: true,
    custom_policy: null,
    icon_data_uri: ICON_TELEGRAM,
    sha256: "a1c3e5f7b9d1a3c5e7f9b1d3a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3",
    pe_original_filename: "Telegram.exe",
    stream_sensitive: true,
    created_at: "2026-12-26T10:21:00Z",
  },
  {
    id: "app-whatsapp",
    display_name: "WhatsApp",
    kind: "uwp_msix",
    exe_path: null,
    exe_name: "WhatsApp.exe",
    package_family_name: "5319275A.WhatsAppDesktop_cv1g1gvanyjgm",
    aumid: "5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App",
    group_id: "grp-chats",
    enabled: true,
    custom_policy: null,
    icon_data_uri: ICON_WHATSAPP,
    sha256: null,
    pe_original_filename: null,
    stream_sensitive: true,
    created_at: "2026-12-26T11:02:00Z",
  },
  {
    id: "app-vscode",
    display_name: "Visual Studio Code",
    kind: "win32",
    exe_path: "C:\\Users\\alex\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
    exe_name: "Code.exe",
    package_family_name: null,
    aumid: null,
    group_id: "grp-work",
    enabled: true,
    custom_policy: null,
    icon_data_uri: ICON_VSCODE,
    sha256: "7f2e9d4c1b8a5f3e6d0c9b2a4f7e1d8c5b3a6f9e2d4c7b1a8f5e3d6c9b2a4f7e",
    pe_original_filename: "Code.exe",
    stream_sensitive: false,
    created_at: "2026-12-26T11:15:00Z",
  },
];

export const SHOWCASE_GROUPS: AppGroup[] = [
  { id: "grp-chats", name: "Private Chats", policy: DEFAULT_POLICY, enabled: true },
  { id: "grp-browsers", name: "Browsers", policy: DEFAULT_POLICY, enabled: true },
  { id: "grp-work", name: "Work & Code", policy: DEFAULT_POLICY, enabled: true },
];

export const SHOWCASE_PROFILES: Profile[] = [
  {
    id: "prof-work",
    name: "Daily Protection",
    is_active: true,
    lock_all_groups: true,
    active_group_ids: ["grp-chats", "grp-browsers", "grp-work"],
  },
  {
    id: "prof-meeting",
    name: "Screen Share & Meetings",
    is_active: false,
    lock_all_groups: false,
    active_group_ids: ["grp-chats", "grp-browsers"],
  },
];

export const SHOWCASE_SECURITY: SecurityConfigSnapshot = {
  password_configured: true,
  pin_configured: true,
  pattern_configured: true,
  pattern_grid: "grid3x3",
  pin_scramble: true,
  pattern_stealth: true,
  windows_hello_enabled: true,
  totp_enabled: true,
  unused_recovery_keys: 8,
};

export const SHOWCASE_SETTINGS: UiAndSecuritySettings = {
  language: "en",
  theme: "system",
  pin_scramble: true,
  pattern_stealth: true,
  pattern_grid: "grid3x3",
  prompt_timeout_secs: 120,
  global_policy: DEFAULT_POLICY,
};

export const SHOWCASE_STREAM_GUARD: StreamGuardStatus = {
  config: {
    enabled: true,
    auto_arm_triggers: ["obs64.exe", "zoom.exe", "ms-teams.exe", "discord.exe", "slack.exe"],
    hide_windows_on_arm: true,
    suppress_notifications: true,
    panic_hotkey: "Ctrl+Shift+H",
  },
  armed: true,
  manual_override: false,
  detected_triggers: ["obs64.exe"],
  protected_app_count: 4,
  notifications_suppressed: true,
};

export const SHOWCASE_REPAIR_MODE: RepairModeStatus = {
  active: false,
  config: {
    preset: "repair_diagnostic",
    allowed_exe_names: ["notepad.exe", "calc.exe", "calculatorapp.exe", "dxdiag.exe", "msinfo32.exe"],
    block_system_tools: true,
  },
  started_at: null,
  blocked_attempts_count: 0,
  last_report: {
    preset: "repair_diagnostic",
    started_at: "2026-12-26T14:00:00Z",
    ended_at: "2026-12-26T16:15:00Z",
    blocked_attempts: [
      { timestamp: "2026-12-26T14:22:18Z", exe_name: "chrome.exe", image_path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" },
      { timestamp: "2026-12-26T14:24:05Z", exe_name: "regedit.exe", image_path: "C:\\Windows\\regedit.exe" },
      { timestamp: "2026-12-26T15:08:41Z", exe_name: "Telegram.exe", image_path: "C:\\Users\\alex\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe" },
    ],
  },
};

export const SHOWCASE_AUDIT: AuditLogsPage = {
  total: 6,
  entries: [
    {
      seq: 42,
      timestamp: "2026-12-27T17:42:11Z",
      event_kind: "app_unlocked",
      target: "chrome.exe",
      outcome: "success",
      details: { method: "windows_hello", latency_ms: 12 },
      prev_hash: "8c3e1a9d0b4f2e7a",
      entry_hash: "f2a9c4e18b7d03a5e6f1c2d4a8b9e0f3",
    },
    {
      seq: 41,
      timestamp: "2026-12-27T17:42:08Z",
      event_kind: "app_locked",
      target: "chrome.exe",
      outcome: "info",
      details: { engine: "kernel_etw", anti_rename_verified: true },
      prev_hash: "4b1d9f2e6a8c3d01",
      entry_hash: "8c3e1a9d0b4f2e7a19c6e4b2d8f0a3c5",
    },
    {
      seq: 40,
      timestamp: "2026-12-27T17:30:02Z",
      event_kind: "policy_updated",
      target: "stream_guard",
      outcome: "success",
      details: { trigger: "obs64.exe", toasts_suppressed: true },
      prev_hash: "1a7f3c5e9b2d4a6f",
      entry_hash: "4b1d9f2e6a8c3d01e5f7a9b3c1d2e4f6",
    },
    {
      seq: 39,
      timestamp: "2026-12-27T16:15:00Z",
      event_kind: "policy_updated",
      target: "repair_mode",
      outcome: "info",
      details: { blocked_attempts: 3 },
      prev_hash: "9d2b4f6a8c0e1d3f",
      entry_hash: "1a7f3c5e9b2d4a6f8c0e2a4b6d8f0a2c",
    },
    {
      seq: 38,
      timestamp: "2026-12-27T14:24:05Z",
      event_kind: "unlock_failed",
      target: "regedit.exe",
      outcome: "denied",
      details: { reason: "repair_mode_admin_tool_blocked" },
      prev_hash: "5e8c2a4d6f1b3e9a",
      entry_hash: "9d2b4f6a8c0e1d3f5a7b9c1d3e5f7a9b",
    },
    {
      seq: 37,
      timestamp: "2026-12-27T13:55:19Z",
      event_kind: "backup_exported",
      target: "vault.wlbk",
      outcome: "success",
      details: { cipher: "AES-256-GCM + Argon2id" },
      prev_hash: "0000000000000000",
      entry_hash: "5e8c2a4d6f1b3e9a7c2d4f6a8b0c2e4f",
    },
  ],
};

export const SHOWCASE_AUDIT_CHAIN: AuditChainStatus = {
  valid: true,
  checked_count: 42,
  error: null,
};

export const SHOWCASE_SYSTEM_THEME: WindowsSystemTheme = {
  is_dark: true,
  accent_r: 76,
  accent_g: 182,
  accent_b: 255,
  accent_hex: "#4cb6ff",
  accent_light_1: "#70c5ff",
  accent_light_2: "#99d6ff",
  accent_light_3: "#bfe6ff",
  accent_dark_1: "#2898eb",
  accent_dark_2: "#0078d4",
  accent_dark_3: "#005a9e",
  accent_fg_light_mode: "#ffffff",
  accent_fg_dark_mode: "#061324",
  supports_mica: true,
  wallpaper_r: 18,
  wallpaper_g: 28,
  wallpaper_b: 46,
  wallpaper_mica_data_uri: null,
};

export const SHOWCASE_LOCK_PROMPT: LockPromptPayload = {
  challenge_id: "showcase-challenge-1",
  app_id: "app-chrome",
  app_name: "Google Chrome",
  exe_name: "chrome.exe",
  icon_data_uri: ICON_CHROME,
  pids: [14820],
  allowed_methods: ["windows_hello", "pin", "pattern", "password"],
  require_totp_2fa: false,
  hello_available: true,
  pin_scramble: true,
  pattern_grid: "grid3x3",
  pattern_stealth: false,
  lockout_remaining_secs: 0,
  timeout_secs: 118,
};
