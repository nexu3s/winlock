import { invoke } from "@tauri-apps/api/core";
import { emit, listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AppGroup,
  AuditChainStatus,
  AuditEntry,
  AuditEventKind,
  AuditLogsPage,
  AuthMethod,
  AuthProof,
  AuthResult,
  BitLockerStatus,
  CredentialInput,
  HelloAvailabilityDto,
  InstalledAppsScan,
  Language,
  LockDismissedPayload,
  LockPromptPayload,
  LockedApp,
  OverlayAffinityStatus,
  PatternGridSize,
  PeIdentity,
  PongInfo,
  Profile,
  RepairModeConfig,
  RepairModeStatus,
  RunningProcess,
  SecurityConfigSnapshot,
  ServiceStatus,
  StreamGuardStatus,
  Theme,
  TotpEnrollment,
  TrayAuthRequiredPayload,
  UiAndSecuritySettings,
  UnlockOutcome,
  UpdateCheckResult,
  VaultInitializedResult,
  WindowBackdrop,
  WindowsHelloPromptResult,
  WindowsSystemTheme,
} from "../types/ipc";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function isAdminAuthError(err: unknown): boolean {
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  return (
    msg.includes("unauthenticated") ||
    msg.includes("admin_token_expired") ||
    msg.includes("expired admin verification token") ||
    (msg.includes("auth_failed") && msg.includes("token"))
  );
}

export const tauriApi = {
  getServiceConnectionStatus: () =>
    invoke<boolean>("get_service_connection_status"),
  getCachedAdminToken: () =>
    invoke<string | null>("get_cached_admin_token"),
  clearCachedAdminToken: () =>
    invoke<void>("clear_cached_admin_token"),
  pingService: () => invoke<PongInfo>("ping_service"),
  getStatus: () => invoke<ServiceStatus>("get_status"),

  initializeVault: (params: {
    masterPassword: string;
    pin: string | null;
    pattern: [PatternGridSize, number[]] | null;
    language: string;
    theme: string;
  }) =>
    invoke<VaultInitializedResult>("initialize_vault", {
      masterPassword: params.masterPassword,
      pin: params.pin,
      pattern: params.pattern,
      language: params.language,
      theme: params.theme,
    }),

  verifyAuth: (credential: CredentialInput, totpCode: string | null = null) =>
    invoke<AuthResult>("verify_auth", { credential, totpCode }),

  submitUnlock: (
    challengeId: string,
    credential: CredentialInput,
    totpCode: string | null = null
  ) =>
    invoke<UnlockOutcome>("submit_unlock", {
      challengeId,
      credential,
      totpCode,
    }),

  cancelUnlock: (challengeId: string) =>
    invoke<void>("cancel_unlock", { challengeId }),

  resetCredentialsWithRecoveryKey: (params: {
    recoveryKey: string;
    newMasterPassword: string;
    clearPin: boolean;
    clearPattern: boolean;
  }) =>
    invoke<void>("reset_credentials_with_recovery_key", {
      recoveryKey: params.recoveryKey,
      newMasterPassword: params.newMasterPassword,
      clearPin: params.clearPin,
      clearPattern: params.clearPattern,
    }),

  listLockedApps: () => invoke<LockedApp[]>("list_locked_apps"),
  upsertLockedApp: (auth: AuthProof, app: LockedApp) =>
    invoke<void>("upsert_locked_app", { auth, app }),
  removeLockedApp: (auth: AuthProof, appId: string) =>
    invoke<void>("remove_locked_app", { auth, appId }),

  listGroups: () => invoke<AppGroup[]>("list_groups"),
  upsertGroup: (auth: AuthProof, group: AppGroup) =>
    invoke<void>("upsert_group", { auth, group }),
  removeGroup: (auth: AuthProof, groupId: string) =>
    invoke<void>("remove_group", { auth, groupId }),

  listProfiles: () => invoke<Profile[]>("list_profiles"),
  setActiveProfile: (auth: AuthProof, profileId: string) =>
    invoke<void>("set_active_profile", { auth, profileId }),
  upsertProfile: (auth: AuthProof, profile: Profile) =>
    invoke<void>("upsert_profile", { auth, profile }),
  removeProfile: (auth: AuthProof, profileId: string) =>
    invoke<void>("remove_profile", { auth, profileId }),

  getSecurityConfig: () =>
    invoke<SecurityConfigSnapshot>("get_security_config"),

  updateAuthMethod: (auth: AuthProof, credential: CredentialInput) =>
    invoke<void>("update_auth_method", { auth, credential }),

  beginTotpSetup: (auth: AuthProof, accountLabel: string) =>
    invoke<TotpEnrollment>("begin_totp_setup", { auth, accountLabel }),

  confirmTotpSetup: (auth: AuthProof, secretBase32: string, code: string) =>
    invoke<void>("confirm_totp_setup", { auth, secretBase32, code }),

  disableAuthMethod: (auth: AuthProof, method: AuthMethod) =>
    invoke<void>("disable_auth_method", { auth, method }),

  regenerateRecoveryKeys: (auth: AuthProof) =>
    invoke<string[]>("regenerate_recovery_keys", { auth }),

  getSettings: () => invoke<UiAndSecuritySettings>("get_settings"),
  updateSettings: (auth: AuthProof, settings: UiAndSecuritySettings) =>
    invoke<void>("update_settings", { auth, settings }),

  lockAllNow: () => invoke<void>("lock_all_now"),
  pauseProtection: (auth: AuthProof, durationSecs: number | null) =>
    invoke<void>("pause_protection", { auth, durationSecs }),
  resumeProtection: (auth: AuthProof) =>
    invoke<void>("resume_protection", { auth }),

  queryAuditLogs: (params: {
    limit: number;
    offset: number;
    eventKind: AuditEventKind | null;
    search: string | null;
  }) =>
    invoke<AuditLogsPage>("query_audit_logs", {
      limit: params.limit,
      offset: params.offset,
      eventKind: params.eventKind,
      search: params.search,
    }),

  verifyAuditChain: () => invoke<AuditChainStatus>("verify_audit_chain"),

  exportEncryptedBackup: (
    auth: AuthProof,
    passphrase: string,
    outputPath: string | null = null
  ) =>
    invoke<string>("export_encrypted_backup", {
      auth,
      passphrase,
      outputPath,
    }),

  importEncryptedBackup: (params: {
    auth: AuthProof;
    backupBytesB64?: string | null;
    inputPath?: string | null;
    passphrase: string;
  }) =>
    invoke<void>("import_encrypted_backup", {
      auth: params.auth,
      backupBytesB64: params.backupBytesB64 ?? null,
      inputPath: params.inputPath ?? null,
      passphrase: params.passphrase,
    }),

  scanInstalledApps: () => invoke<InstalledAppsScan>("scan_installed_apps"),
  listRunningApps: () => invoke<RunningProcess[]>("list_running_apps"),
  resolveShortcutTarget: (path: string) =>
    invoke<string>("resolve_shortcut_target", { path }),
  extractAppIcon: (path: string) =>
    invoke<string | null>("extract_app_icon", { path }),

  checkWindowsHelloAvailability: () =>
    invoke<HelloAvailabilityDto>("check_windows_hello_availability"),
  triggerWindowsHello: (promptMessage: string) =>
    invoke<WindowsHelloPromptResult>("trigger_windows_hello", {
      promptMessage,
    }),

  getOverlayAffinityStatus: () =>
    invoke<OverlayAffinityStatus>("get_overlay_affinity_status"),
  getPendingLockPrompt: () =>
    invoke<LockPromptPayload | null>("get_pending_lock_prompt"),
  getPendingLockPrompts: () =>
    invoke<LockPromptPayload[]>("get_pending_lock_prompts"),
  showLockOverlayPreview: (payload: LockPromptPayload) =>
    invoke<void>("show_lock_overlay_preview", { payload }),
  hideLockOverlay: () => invoke<void>("hide_lock_overlay_cmd"),
  confirmQuitApp: () => invoke<void>("confirm_quit_app"),

  getSystemTheme: () => invoke<WindowsSystemTheme>("get_system_theme"),
  applyWindowTheme: (themeMode: Theme, backdrop: WindowBackdrop | null = null) =>
    invoke<WindowsSystemTheme>("apply_window_theme", {
      themeMode,
      backdrop,
    }),

  getStreamGuardStatus: () =>
    invoke<StreamGuardStatus>("get_stream_guard_status"),
  setStreamGuardManual: (auth: AuthProof | null, armed: boolean) =>
    invoke<StreamGuardStatus>("set_stream_guard_manual", { auth, armed }),
  triggerPanicVeil: () => invoke<StreamGuardStatus>("trigger_panic_veil"),

  getRepairModeStatus: () =>
    invoke<RepairModeStatus>("get_repair_mode_status"),
  enableRepairMode: (auth: AuthProof, config: RepairModeConfig) =>
    invoke<RepairModeStatus>("enable_repair_mode", { auth, config }),
  disableRepairMode: (auth: AuthProof) =>
    invoke<RepairModeStatus>("disable_repair_mode", { auth }),
  checkBitLockerStatus: () =>
    invoke<BitLockerStatus>("check_bitlocker_status_cmd"),
  inspectAppPeIdentity: (path: string) =>
    invoke<PeIdentity>("inspect_app_pe_identity", { path }),

  getAutostartEnabled: () => invoke<boolean>("get_autostart_enabled"),
  setAutostartEnabled: (enabled: boolean) =>
    invoke<boolean>("set_autostart_enabled", { enabled }),
  setCloseToTray: (closeToTray: boolean) =>
    invoke<void>("set_close_to_tray", { closeToTray }),
  isMainWindowVisible: () => invoke<boolean>("is_main_window_visible"),
  checkGithubUpdates: () =>
    invoke<UpdateCheckResult>("check_github_updates"),
  exportAuditLogsCsv: (
    outputPath: string,
    eventKind: AuditEventKind | null = null,
    search: string | null = null
  ) =>
    invoke<number>("export_audit_logs_csv", {
      outputPath,
      eventKind,
      search,
    }),
};

export const tauriEvents = {
  emitPreferencesChanged: (payload: { language: Language; theme: Theme }) =>
    emit("preferences-changed", payload),

  onPreferencesChanged: (
    cb: (payload: { language?: Language; theme?: Theme }) => void
  ): Promise<UnlistenFn> =>
    listen<{ language?: Language; theme?: Theme }>(
      "preferences-changed",
      (e) => cb(e.payload)
    ),

  onServiceConnection: (cb: (connected: boolean) => void): Promise<UnlistenFn> =>
    listen<boolean>("winlock://service-connection", (e) => cb(e.payload)),

  onStatusChanged: (cb: (status: ServiceStatus) => void): Promise<UnlistenFn> =>
    listen<ServiceStatus>("winlock://status-changed", (e) => cb(e.payload)),

  onLockPrompt: (
    cb: (payload: LockPromptPayload) => void
  ): Promise<UnlistenFn> =>
    listen<LockPromptPayload>("winlock://lock-prompt", (e) => cb(e.payload)),

  onLockDismissed: (
    cb: (payload: LockDismissedPayload) => void
  ): Promise<UnlistenFn> =>
    listen<LockDismissedPayload>("winlock://lock-dismissed", (e) =>
      cb(e.payload)
    ),

  onLockQueueChanged: (cb: (count: number) => void): Promise<UnlistenFn> =>
    listen<number>("winlock://lock-queue-changed", (e) => cb(e.payload)),

  onAuditRecorded: (cb: (entry: AuditEntry) => void): Promise<UnlistenFn> =>
    listen<AuditEntry>("winlock://audit-recorded", (e) => cb(e.payload)),

  onProfilesChanged: (
    cb: (profiles: Profile[]) => void
  ): Promise<UnlistenFn> =>
    listen<Profile[]>("winlock://profiles-changed", (e) => cb(e.payload)),

  onOpenPauseModal: (cb: () => void): Promise<UnlistenFn> =>
    listen<void>("winlock://open-pause-modal", () => cb()),

  onOpenQuitAuth: (cb: () => void): Promise<UnlistenFn> =>
    listen<void>("winlock://open-quit-auth", () => cb()),

  onTrayAuthRequired: (
    cb: (payload: TrayAuthRequiredPayload) => void
  ): Promise<UnlistenFn> =>
    listen<TrayAuthRequiredPayload>("tray-auth-required", (e) =>
      cb(e.payload)
    ),

  onSystemThemeChanged: (
    cb: (theme: WindowsSystemTheme) => void
  ): Promise<UnlistenFn> =>
    listen<WindowsSystemTheme>("winlock://system-theme-changed", (e) =>
      cb(e.payload)
    ),

  onStreamGuardChanged: (
    cb: (status: StreamGuardStatus) => void
  ): Promise<UnlistenFn> =>
    listen<StreamGuardStatus>("winlock://stream-guard-changed", (e) =>
      cb(e.payload)
    ),

  onRepairModeChanged: (
    cb: (status: RepairModeStatus) => void
  ): Promise<UnlistenFn> =>
    listen<RepairModeStatus>("winlock://repair-mode-changed", (e) =>
      cb(e.payload)
    ),

  onUiLocked: (cb: () => void): Promise<UnlistenFn> =>
    listen<void>("winlock://ui-locked", () => cb()),

  onMainWindowShown: (cb: () => void): Promise<UnlistenFn> =>
    listen<void>("winlock://main-window-shown", () => cb()),
};
