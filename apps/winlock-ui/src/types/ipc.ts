export type Language = "en" | "fa";
export type Theme = "system" | "dark" | "light";
export type ResolvedTheme = "dark" | "light";
export type WindowBackdrop = "mica_alt" | "mica" | "acrylic";

export interface WindowsSystemTheme {
  is_dark: boolean;
  accent_r: number;
  accent_g: number;
  accent_b: number;
  accent_hex: string;
  accent_light_1: string;
  accent_light_2: string;
  accent_light_3: string;
  accent_dark_1: string;
  accent_dark_2: string;
  accent_dark_3: string;
  accent_fg_light_mode: string;
  accent_fg_dark_mode: string;
  supports_mica: boolean;
  wallpaper_r?: number;
  wallpaper_g?: number;
  wallpaper_b?: number;
  wallpaper_mica_data_uri?: string | null;
}

export type AppKind = "win32" | "uwp_msix";

export type AuthMethod =
  | "password"
  | "pin"
  | "pattern"
  | "windows_hello"
  | "totp"
  | "recovery_key";

export type PatternGridSize = "grid3x3" | "grid4x4" | "grid5x5";

export type CredentialInput =
  | { method: "password"; value: string }
  | { method: "pin"; value: string }
  | { method: "pattern"; grid: PatternGridSize; nodes: number[] }
  | { method: "totp"; code: string }
  | { method: "recovery_key"; key: string }
  | { method: "windows_hello"; ui_session_nonce: string };

export type AuthProof =
  | {
      proof_kind: "credential";
      credential: CredentialInput;
      totp_code: string | null;
    }
  | {
      proof_kind: "admin_token";
      token: string;
    };

export interface AutoRelockPolicy {
  on_app_close: boolean;
  idle_timeout_secs: number | null;
  on_minimize: boolean;
  on_workstation_lock: boolean;
}

export interface LockPolicy {
  allowed_methods: AuthMethod[];
  require_totp_2fa: boolean;
  auto_relock: AutoRelockPolicy;
  session_ttl_secs: number;
  terminate_on_wrong_attempt: boolean;
}

export interface LockedApp {
  id: string;
  display_name: string;
  kind: AppKind;
  exe_path: string | null;
  exe_name: string;
  package_family_name: string | null;
  aumid: string | null;
  group_id: string | null;
  enabled: boolean;
  custom_policy: LockPolicy | null;
  icon_data_uri: string | null;
  sha256?: string | null;
  pe_original_filename?: string | null;
  stream_sensitive?: boolean;
  created_at: string;
}

export interface StreamGuardConfig {
  enabled: boolean;
  auto_arm_triggers: string[];
  hide_windows_on_arm: boolean;
  suppress_notifications: boolean;
  panic_hotkey: string;
}

export type RepairModePreset = "repair_diagnostic" | "guest_lend" | "custom";

export interface RepairModeConfig {
  preset: RepairModePreset;
  allowed_exe_names: string[];
  block_system_tools: boolean;
}

export interface RepairBlockedAttempt {
  timestamp: string;
  exe_name: string;
  image_path: string | null;
}

export interface RepairSessionReport {
  preset: RepairModePreset;
  started_at: string;
  ended_at: string;
  blocked_attempts: RepairBlockedAttempt[];
}

export interface StreamGuardStatus {
  config: StreamGuardConfig;
  armed: boolean;
  manual_override: boolean;
  detected_triggers: string[];
  protected_app_count: number;
  notifications_suppressed: boolean;
}

export interface RepairModeStatus {
  active: boolean;
  config: RepairModeConfig;
  started_at: string | null;
  blocked_attempts_count: number;
  last_report: RepairSessionReport | null;
}

export type BitLockerStatus = "protected" | "unprotected" | "unknown";

export interface PeIdentity {
  sha256: string | null;
  original_filename: string | null;
  product_name: string | null;
}

export type CloseBehavior = "tray" | "quit";

export interface UpdateCheckResult {
  status: "up_to_date" | "update_available" | "offline";
  current_version: string;
  latest_version: string | null;
  release_url: string | null;
  release_notes?: string | null;
  published_at?: string | null;
  installer_name?: string | null;
  installer_url?: string | null;
  installer_size_bytes?: number | null;
  installer_sha256?: string | null;
  detail: string | null;
}

export interface UpdateDownloadProgress {
  stage: "downloading" | "verifying" | "launching" | "error";
  downloaded_bytes: number;
  total_bytes: number;
  percent: number;
  message: string | null;
}

export interface AppGroup {
  id: string;
  name: string;
  policy: LockPolicy;
  enabled: boolean;
}

export interface Profile {
  id: string;
  name: string;
  is_active: boolean;
  lock_all_groups: boolean;
  active_group_ids: string[];
}

export interface UiAndSecuritySettings {
  language: string;
  theme: string;
  pin_scramble: boolean;
  pattern_stealth: boolean;
  pattern_grid: PatternGridSize;
  prompt_timeout_secs: number;
  global_policy: LockPolicy;
  stream_guard?: StreamGuardConfig;
  repair_mode_defaults?: RepairModeConfig;
}

export interface ServiceStatus {
  initialized: boolean;
  protection_active: boolean;
  paused_until: string | null;
  active_profile_id: string | null;
  locked_app_count: number;
  active_session_count: number;
  monitor_backend: string;
  hello_available: boolean;
  brute_force_locked_until: string | null;
  stream_guard_armed?: boolean;
  repair_mode_active?: boolean;
}

export interface VaultInitializedResult {
  recovery_keys: string[];
  admin_token: string;
}

export interface SecurityConfigSnapshot {
  password_configured: boolean;
  pin_configured: boolean;
  pattern_configured: boolean;
  pattern_grid: PatternGridSize;
  windows_hello_enabled: boolean;
  totp_enabled: boolean;
  unused_recovery_keys: number;
  pin_scramble: boolean;
  pattern_stealth: boolean;
}

export interface LockPromptPayload {
  challenge_id: string;
  app_id: string;
  app_name: string;
  exe_name: string;
  icon_data_uri: string | null;
  pids: number[];
  allowed_methods: AuthMethod[];
  require_totp_2fa: boolean;
  pin_scramble: boolean;
  pattern_grid: PatternGridSize;
  pattern_stealth: boolean;
  hello_available: boolean;
  lockout_remaining_secs: number;
  timeout_secs: number;
}

export interface UnlockOutcome {
  challenge_id: string;
  granted: boolean;
  terminated: boolean;
  require_totp_step: boolean;
  locked_out_secs: number | null;
  error: string | null;
}

export interface AuthResult {
  verified: boolean;
  admin_token: string | null;
  locked_out_secs: number | null;
  remaining_attempts: number | null;
}

export type AuditEventKind =
  | "vault_initialized"
  | "app_locked"
  | "app_unlocked"
  | "unlock_failed"
  | "lock_canceled"
  | "process_terminated"
  | "protection_paused"
  | "protection_resumed"
  | "brute_force_lockout"
  | "auth_method_updated"
  | "recovery_key_used"
  | "policy_updated"
  | "backup_exported"
  | "backup_restored"
  | "service_started"
  | "service_stopped";

export type AuditOutcome = "success" | "failure" | "denied" | "info";

export interface AuditEntry {
  seq: number;
  timestamp: string;
  prev_hash: string;
  event_kind: AuditEventKind;
  target: string;
  outcome: AuditOutcome;
  details: Record<string, unknown>;
  entry_hash: string;
}

export interface AuditLogsPage {
  entries: AuditEntry[];
  total: number;
}

export interface AuditChainStatus {
  valid: boolean;
  checked_count: number;
  error: string | null;
}

export interface TotpEnrollment {
  secret_base32: string;
  otpauth_uri: string;
  qr_svg: string;
}

export interface DiscoveredApp {
  id: string;
  display_name: string;
  kind: AppKind;
  exe_path: string | null;
  exe_name: string;
  package_family_name: string | null;
  aumid: string | null;
  icon_data_uri: string | null;
}

export interface RunningProcess {
  pid: number;
  name: string;
  exe_path: string | null;
  package_family_name: string | null;
  icon_data_uri: string | null;
}

export interface InstalledAppsScan {
  win32: DiscoveredApp[];
  uwp: DiscoveredApp[];
}

export interface HelloAvailabilityDto {
  available: boolean;
  status: string;
  detail: string | null;
}

export interface WindowsHelloPromptResult {
  status: "verified" | "canceled" | "not_available" | "failed";
  detail: string | null;
  ui_session_nonce: string | null;
}

export interface OverlayAffinityStatus {
  excluded: boolean;
  affinity: number;
}

export interface PongInfo {
  version: string;
  dev_mode: boolean;
}

export interface LockDismissedPayload {
  challenge_id: string;
  reason: string;
}

export interface TrayAuthRequiredPayload {
  action: string;
  profile_id?: string;
}

export function defaultLockPolicy(): LockPolicy {
  return {
    allowed_methods: ["password", "pin", "pattern", "windows_hello"],
    require_totp_2fa: false,
    auto_relock: {
      on_app_close: true,
      idle_timeout_secs: null,
      on_minimize: false,
      on_workstation_lock: true,
    },
    session_ttl_secs: 0,
    terminate_on_wrong_attempt: true,
  };
}
