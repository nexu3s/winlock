import React, { useEffect, useMemo, useState } from "react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import {
  FilePlus2,
  FolderPlus,
  RefreshCw,
  Shield,
  SlidersHorizontal,
  Trash2,
  Upload,
} from "lucide-react";
import { isTauriRuntime, tauriApi } from "../api/tauri";
import { FluentInfoBar, FluentSelect, FluentToggle } from "../components/fluent";
import { AuthCancelledError, useAdminAuth } from "../context/AdminAuthContext";
import { usePreferences } from "../i18n";
import {
  defaultLockPolicy,
  type AppGroup,
  type AuthMethod,
  type DiscoveredApp,
  type LockPolicy,
  type LockedApp,
  type RunningProcess,
} from "../types/ipc";

type AppsTab = "locked" | "win32" | "uwp" | "running" | "groups";

function exeNameFromPath(path: string): string {
  const parts = path.split(/[\\/]/);
  return (parts[parts.length - 1] ?? path).trim();
}

function displayNameFromExe(exeName: string): string {
  return exeName.replace(/\.exe$/i, "");
}

function fnv1aHex(normalizedPath: string): string {
  const bytes = new TextEncoder().encode(normalizedPath);
  let hash = 0x811c9dc5;
  for (const b of bytes) {
    hash ^= b;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, "0");
}

function win32AppId(exeName: string, exePath: string | null): string {
  const lowerExe = exeName.toLowerCase();
  const trimmed = exePath?.trim() ?? "";
  if (!trimmed) {
    return `win32:${lowerExe}`;
  }
  const normalized = trimmed.replace(/\//g, "\\").toLowerCase();
  return `win32:${lowerExe}:${fnv1aHex(normalized)}`;
}

export const AppsManager: React.FC = () => {
  const { t } = usePreferences();
  const { withAdminAuth } = useAdminAuth();
  const [tab, setTab] = useState<AppsTab>("locked");
  const [search, setSearch] = useState("");
  const [lockedApps, setLockedApps] = useState<LockedApp[]>([]);
  const [groups, setGroups] = useState<AppGroup[]>([]);
  const [win32Apps, setWin32Apps] = useState<DiscoveredApp[]>([]);
  const [uwpApps, setUwpApps] = useState<DiscoveredApp[]>([]);
  const [runningApps, setRunningApps] = useState<RunningProcess[]>([]);
  const [scanning, setScanning] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [dragHover, setDragHover] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [policyModalApp, setPolicyModalApp] = useState<LockedApp | null>(null);
  const [editingPolicy, setEditingPolicy] = useState<LockPolicy>(
    defaultLockPolicy()
  );
  const [useCustomPolicy, setUseCustomPolicy] = useState(false);

  const [editingGroup, setEditingGroup] = useState<AppGroup | null>(null);

  const loadVaultAppsAndGroups = async () => {
    try {
      const [apps, grps] = await Promise.all([
        tauriApi.listLockedApps(),
        tauriApi.listGroups(),
      ]);
      setLockedApps(apps);
      setGroups(grps);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  useEffect(() => {
    void loadVaultAppsAndGroups();
  }, []);

  const handleScanInstalled = async () => {
    setScanning(true);
    setError(null);
    try {
      const res = await tauriApi.scanInstalledApps();
      setWin32Apps(res.win32);
      setUwpApps(res.uwp);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  };

  const handleRefreshRunning = async () => {
    setScanning(true);
    setError(null);
    try {
      const procs = await tauriApi.listRunningApps();
      setRunningApps(procs);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  };

  useEffect(() => {
    if (
      (tab === "win32" || tab === "uwp") &&
      win32Apps.length === 0 &&
      uwpApps.length === 0
    ) {
      void handleScanInstalled();
    } else if (tab === "running" && runningApps.length === 0) {
      void handleRefreshRunning();
    }
  }, [tab]);

  const lockExeFromPath = async (rawPath: string) => {
    let targetPath = rawPath.trim();
    if (targetPath.toLowerCase().endsWith(".lnk")) {
      targetPath = await tauriApi.resolveShortcutTarget(targetPath);
    }
    if (!targetPath.toLowerCase().endsWith(".exe")) {
      throw new Error(t.apps.dropZoneError);
    }
    const exeName = exeNameFromPath(targetPath);
    const iconUri = await tauriApi.extractAppIcon(targetPath).catch(() => null);
    const newApp: LockedApp = {
      id: win32AppId(exeName, targetPath),
      display_name: displayNameFromExe(exeName),
      kind: "win32",
      exe_path: targetPath,
      exe_name: exeName,
      package_family_name: null,
      aumid: null,
      group_id: null,
      enabled: true,
      custom_policy: null,
      icon_data_uri: iconUri,
      created_at: new Date().toISOString(),
    };
    await withAdminAuth((auth) => tauriApi.upsertLockedApp(auth, newApp));
  };

  useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlisten: (() => void) | undefined;
    void getCurrentWebview()
      .onDragDropEvent(async (event) => {
        if (event.payload.type === "enter" || event.payload.type === "over") {
          setDragHover(true);
        } else if (event.payload.type === "leave") {
          setDragHover(false);
        } else if (event.payload.type === "drop") {
          setDragHover(false);
          setError(null);
          for (const path of event.payload.paths) {
            try {
              await lockExeFromPath(path);
            } catch (err) {
              if (err instanceof AuthCancelledError) {
                break;
              }
              setError(err instanceof Error ? err.message : String(err));
            }
          }
          await loadVaultAppsAndGroups();
        }
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});

    return () => {
      if (unlisten) unlisten();
    };
  }, [withAdminAuth]);

  const handlePickExe = async () => {
    setError(null);
    try {
      const selected = await openDialog({
        multiple: false,
        filters: [{ name: "Windows Apps", extensions: ["exe", "lnk"] }],
      });
      if (typeof selected === "string" && selected.length > 0) {
        await lockExeFromPath(selected);
        await loadVaultAppsAndGroups();
      }
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleLockDiscovered = async (item: DiscoveredApp) => {
    const opKey = `disc:${item.id}`;
    if (busyKey === opKey) return;
    setBusyKey(opKey);
    setError(null);
    try {
      const resolvedId =
        item.kind === "win32"
          ? win32AppId(item.exe_name, item.exe_path)
          : item.id;
      const app: LockedApp = {
        id: resolvedId,
        display_name: item.display_name,
        kind: item.kind,
        exe_path: item.exe_path,
        exe_name: item.exe_name,
        package_family_name: item.package_family_name,
        aumid: item.aumid,
        group_id: null,
        enabled: true,
        custom_policy: null,
        icon_data_uri: item.icon_data_uri,
        created_at: new Date().toISOString(),
      };
      await withAdminAuth((auth) => tauriApi.upsertLockedApp(auth, app));
      await loadVaultAppsAndGroups();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleLockRunning = async (proc: RunningProcess) => {
    const opKey = `run:${proc.pid}`;
    if (busyKey === opKey) return;
    setBusyKey(opKey);
    setError(null);
    try {
      const isUwp = Boolean(proc.package_family_name);
      const app: LockedApp = {
        id: isUwp
          ? `uwp:${proc.package_family_name}`
          : win32AppId(proc.name, proc.exe_path),
        display_name: displayNameFromExe(proc.name),
        kind: isUwp ? "uwp_msix" : "win32",
        exe_path: proc.exe_path,
        exe_name: proc.name,
        package_family_name: proc.package_family_name,
        aumid: null,
        group_id: null,
        enabled: true,
        custom_policy: null,
        icon_data_uri: proc.icon_data_uri,
        created_at: new Date().toISOString(),
      };
      await withAdminAuth((auth) => tauriApi.upsertLockedApp(auth, app));
      await loadVaultAppsAndGroups();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleToggleAppEnabled = async (app: LockedApp) => {
    const opKey = `toggle:${app.id}`;
    if (busyKey === opKey) return;
    setBusyKey(opKey);
    try {
      await withAdminAuth((auth) =>
        tauriApi.upsertLockedApp(auth, { ...app, enabled: !app.enabled })
      );
      await loadVaultAppsAndGroups();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleAssignGroup = async (app: LockedApp, groupId: string) => {
    try {
      await withAdminAuth((auth) =>
        tauriApi.upsertLockedApp(auth, {
          ...app,
          group_id: groupId === "" ? null : groupId,
        })
      );
      await loadVaultAppsAndGroups();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleRemoveLockedApp = async (appId: string) => {
    try {
      await withAdminAuth((auth) => tauriApi.removeLockedApp(auth, appId));
      await loadVaultAppsAndGroups();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const openPolicyModal = (app: LockedApp) => {
    setPolicyModalApp(app);
    setUseCustomPolicy(app.custom_policy !== null);
    setEditingPolicy(app.custom_policy ?? defaultLockPolicy());
  };

  const saveAppPolicy = async () => {
    if (!policyModalApp) return;
    try {
      await withAdminAuth((auth) =>
        tauriApi.upsertLockedApp(auth, {
          ...policyModalApp,
          custom_policy: useCustomPolicy ? editingPolicy : null,
        })
      );
      setPolicyModalApp(null);
      await loadVaultAppsAndGroups();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleSaveGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingGroup || !editingGroup.name.trim()) return;
    const payload: AppGroup = {
      ...editingGroup,
      name: editingGroup.name.trim(),
    };
    try {
      await withAdminAuth((auth) => tauriApi.upsertGroup(auth, payload));
      setEditingGroup(null);
      await loadVaultAppsAndGroups();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleDeleteGroup = async (groupId: string) => {
    try {
      await withAdminAuth((auth) => tauriApi.removeGroup(auth, groupId));
      await loadVaultAppsAndGroups();
    } catch (err) {
      if (!(err instanceof AuthCancelledError)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const lockedLookup = useMemo(() => {
    const ids = new Set<string>();
    const paths = new Set<string>();
    const uwpPfns = new Set<string>();
    const exeOnly = new Set<string>();
    for (const a of lockedApps) {
      ids.add(a.id.toLowerCase());
      if (a.exe_path) {
        paths.add(a.exe_path.trim().replace(/\//g, "\\").toLowerCase());
      } else {
        exeOnly.add(a.exe_name.toLowerCase());
      }
      if (a.package_family_name) {
        uwpPfns.add(a.package_family_name.toLowerCase());
      }
    }
    return { ids, paths, uwpPfns, exeOnly };
  }, [lockedApps]);

  const isDiscoveredLocked = (item: DiscoveredApp): boolean => {
    if (item.package_family_name && lockedLookup.uwpPfns.has(item.package_family_name.toLowerCase())) {
      return true;
    }
    const candidateId =
      item.kind === "win32"
        ? win32AppId(item.exe_name, item.exe_path).toLowerCase()
        : item.id.toLowerCase();
    if (lockedLookup.ids.has(candidateId)) return true;
    if (item.exe_path) {
      const norm = item.exe_path.trim().replace(/\//g, "\\").toLowerCase();
      return lockedLookup.paths.has(norm);
    }
    return lockedLookup.exeOnly.has(item.exe_name.toLowerCase());
  };

  const isRunningLocked = (proc: RunningProcess): boolean => {
    if (proc.package_family_name && lockedLookup.uwpPfns.has(proc.package_family_name.toLowerCase())) {
      return true;
    }
    if (proc.exe_path) {
      const norm = proc.exe_path.trim().replace(/\//g, "\\").toLowerCase();
      if (lockedLookup.paths.has(norm)) return true;
      return lockedLookup.ids.has(win32AppId(proc.name, proc.exe_path).toLowerCase());
    }
    return lockedLookup.exeOnly.has(proc.name.toLowerCase());
  };

  const query = search.trim().toLowerCase();

  const filteredLocked = lockedApps.filter(
    (a) =>
      !query ||
      a.display_name.toLowerCase().includes(query) ||
      a.exe_name.toLowerCase().includes(query)
  );
  const filteredWin32 = win32Apps.filter(
    (a) =>
      !query ||
      a.display_name.toLowerCase().includes(query) ||
      a.exe_name.toLowerCase().includes(query)
  );
  const filteredUwp = uwpApps.filter(
    (a) =>
      !query ||
      a.display_name.toLowerCase().includes(query) ||
      a.exe_name.toLowerCase().includes(query)
  );
  const filteredRunning = runningApps.filter(
    (p) =>
      !query ||
      p.name.toLowerCase().includes(query) ||
      (p.exe_path?.toLowerCase().includes(query) ?? false)
  );

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="fluent-page-title">{t.apps.title}</h1>
        <button
          type="button"
          onClick={() => void handlePickExe()}
          className="wl-transition wl-btn-primary px-4 py-1.5 flex items-center gap-2 cursor-pointer"
        >
          <FilePlus2 className="w-4 h-4" />
          <span>{t.apps.pickExe}</span>
        </button>
      </div>

      <div
        className="wl-transition rounded-[6px] border border-dashed px-4 py-3 flex items-center gap-3"
        style={{
          borderColor: dragHover ? "var(--accent)" : "var(--border-strong)",
          backgroundColor: dragHover
            ? "var(--accent-tint)"
            : "var(--bg-surface)",
        }}
      >
        <Upload
          className="w-4 h-4 shrink-0"
          style={{
            color: dragHover ? "var(--accent-text)" : "var(--text-muted)",
          }}
        />
        <span className="wl-sm" style={{ color: "var(--text-muted)" }}>
          {t.apps.dropZoneText}
        </span>
      </div>

      {error && (
        <FluentInfoBar
          severity="error"
          message={error}
          onDismiss={() => setError(null)}
        />
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          className="flex flex-wrap p-1 rounded-lg border gap-1"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border-subtle)",
          }}
          role="tablist"
        >
          {(
            [
              { id: "locked", label: t.apps.tabLocked },
              { id: "win32", label: t.apps.tabWin32 },
              { id: "uwp", label: t.apps.tabUwp },
              { id: "running", label: t.apps.tabRunning },
              { id: "groups", label: t.apps.tabGroups },
            ] as Array<{ id: AppsTab; label: string }>
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              onClick={() => setTab(item.id)}
              className="wl-transition px-3.5 py-1.5 rounded-md wl-sm font-medium cursor-pointer"
              style={{
                backgroundColor:
                  tab === item.id ? "var(--accent-tint)" : "transparent",
                color:
                  tab === item.id ? "var(--accent-text)" : "var(--text-muted)",
              }}
            >
              {item.label}
            </button>
          ))}
        </div>

        {tab !== "groups" && (
          <div className="flex items-center gap-2">
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t.apps.searchPlaceholder}
              className="wl-input px-3.5 py-1.5 rounded-lg w-64"
            />
            {(tab === "win32" || tab === "uwp") && (
              <button
                type="button"
                disabled={scanning}
                onClick={() => void handleScanInstalled()}
                className="wl-transition wl-btn-secondary px-3 py-1.5 cursor-pointer"
              >
                <RefreshCw
                  className={`w-4 h-4 ${scanning ? "animate-spin" : ""}`}
                />
                <span>{t.apps.scanApps}</span>
              </button>
            )}
            {tab === "running" && (
              <button
                type="button"
                disabled={scanning}
                onClick={() => void handleRefreshRunning()}
                className="wl-transition wl-btn-secondary px-3 py-1.5 cursor-pointer"
              >
                <RefreshCw
                  className={`w-4 h-4 ${scanning ? "animate-spin" : ""}`}
                />
                <span>{t.apps.refreshRunning}</span>
              </button>
            )}
          </div>
        )}
      </div>

      <div key={tab} className="fluent-page-enter">
      {tab === "locked" && (
        <div
          className="wl-surface rounded-xl divide-y"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          {filteredLocked.length === 0 ? (
            <p className="p-6 wl-body" style={{ color: "var(--text-muted)" }}>
              {t.dashboard.noAppsYet}
            </p>
          ) : (
            filteredLocked.map((app) => (
              <div
                key={app.id}
                className="p-4 flex flex-wrap items-center justify-between gap-4"
                style={{ borderColor: "var(--border-subtle)" }}
              >
                <div className="flex items-center gap-3 min-w-0 flex-1">
                  {app.icon_data_uri ? (
                    <img
                      src={app.icon_data_uri}
                      alt={app.display_name}
                      className="w-8 h-8 rounded object-contain shrink-0"
                    />
                  ) : (
                    <Shield
                      className="w-7 h-7 shrink-0"
                      style={{ color: "var(--accent-text)" }}
                    />
                  )}
                  <div className="flex flex-col min-w-0">
                    <span
                      className="wl-body font-medium truncate"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {app.display_name}
                    </span>
                    <span
                      className="wl-sm truncate"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {app.exe_name} (
                      {app.kind === "win32"
                        ? t.apps.kindWin32
                        : t.apps.kindUwp}
                      )
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5 mt-1">
                      {app.sha256 && (
                        <span
                          className="px-1.5 py-0.5 rounded-[4px] text-[11px] font-mono"
                          style={{
                            backgroundColor: "var(--success-tint)",
                            color: "var(--success-text)",
                          }}
                          title={`SHA-256: ${app.sha256}${app.pe_original_filename ? ` | PE: ${app.pe_original_filename}` : ""}`}
                        >
                          PE/SHA-256 {app.sha256.slice(0, 8)}
                        </span>
                      )}
                      {app.stream_sensitive && (
                        <span
                          className="px-1.5 py-0.5 rounded-[4px] text-[11px] font-medium"
                          style={{
                            backgroundColor: "var(--accent-tint)",
                            color: "var(--accent)",
                          }}
                        >
                          Stream Guard
                        </span>
                      )}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  <FluentSelect
                    value={app.group_id ?? ""}
                    onChange={(val) => void handleAssignGroup(app, val)}
                    ariaLabel={t.apps.assignGroup}
                    minWidthClass="min-w-[175px]"
                    options={[
                      { value: "", label: t.apps.unassignedGroup },
                      ...groups.map((g) => ({ value: g.id, label: g.name })),
                    ]}
                  />

                  <FluentToggle
                    checked={app.enabled}
                    showLabel={false}
                    onChange={() => void handleToggleAppEnabled(app)}
                    ariaLabel={app.display_name}
                  />

                  <button
                    type="button"
                    onClick={() => openPolicyModal(app)}
                    className="wl-transition wl-btn-secondary px-3 py-1.5 flex items-center gap-1.5 wl-sm cursor-pointer"
                  >
                    <SlidersHorizontal className="w-3.5 h-3.5" />
                    <span>{t.apps.configurePolicy}</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => void handleRemoveLockedApp(app.id)}
                    aria-label={t.apps.removeApp}
                    className="wl-transition p-1.5 rounded-[4px] hover:bg-[var(--danger-tint)] cursor-pointer"
                    style={{ color: "var(--danger-text)" }}
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {(tab === "win32" || tab === "uwp") && (
        <div
          className="wl-surface rounded-xl divide-y"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          {(tab === "win32" ? filteredWin32 : filteredUwp).map((item) => {
            const isLocked = isDiscoveredLocked(item);
            return (
              <div
                key={item.id + (item.exe_path ?? "")}
                className="p-4 flex items-center justify-between gap-4"
                style={{ borderColor: "var(--border-subtle)" }}
              >
                <div className="flex items-center gap-3 min-w-0">
                  {item.icon_data_uri ? (
                    <img
                      src={item.icon_data_uri}
                      alt={item.display_name}
                      className="w-8 h-8 rounded object-contain shrink-0"
                    />
                  ) : (
                    <Shield
                      className="w-7 h-7 shrink-0"
                      style={{ color: "var(--text-muted)" }}
                    />
                  )}
                  <div className="flex flex-col min-w-0">
                    <span
                      className="wl-body font-medium truncate"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {item.display_name}
                    </span>
                    <span
                      className="wl-sm truncate"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {item.exe_path ?? item.package_family_name ?? item.exe_name}
                    </span>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={isLocked || busyKey === `disc:${item.id}`}
                  onClick={() => void handleLockDiscovered(item)}
                  className="wl-transition wl-btn-primary wl-card-action-btn-sm shrink-0 cursor-pointer"
                >
                  {isLocked ? t.apps.alreadyLocked : t.apps.lockApp}
                </button>
              </div>
            );
          })}
        </div>
      )}

      {tab === "running" && (
        <div
          className="wl-surface rounded-xl divide-y"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          {filteredRunning.map((proc) => {
            const isLocked = isRunningLocked(proc);
            return (
              <div
                key={`${proc.pid}-${proc.name}`}
                className="p-4 flex items-center justify-between gap-4"
                style={{ borderColor: "var(--border-subtle)" }}
              >
                <div className="flex items-center gap-3 min-w-0">
                  {proc.icon_data_uri ? (
                    <img
                      src={proc.icon_data_uri}
                      alt={proc.name}
                      className="w-8 h-8 rounded object-contain shrink-0"
                    />
                  ) : (
                    <Shield
                      className="w-7 h-7 shrink-0"
                      style={{ color: "var(--text-muted)" }}
                    />
                  )}
                  <div className="flex flex-col min-w-0">
                    <span
                      className="wl-body font-medium truncate tabular-nums"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {proc.name} ({t.apps.pidLabel} {proc.pid})
                    </span>
                    <span
                      className="wl-sm truncate"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {proc.exe_path ?? proc.package_family_name ?? ""}
                    </span>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={isLocked || busyKey === `run:${proc.pid}`}
                  onClick={() => void handleLockRunning(proc)}
                  className="wl-transition wl-btn-primary wl-card-action-btn-sm shrink-0 cursor-pointer"
                >
                  {isLocked ? t.apps.alreadyLocked : t.apps.lockApp}
                </button>
              </div>
            );
          })}
        </div>
      )}

      {tab === "groups" && (
        <div className="wl-surface rounded-xl p-6 flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <h2 className="wl-heading" style={{ color: "var(--text-primary)" }}>
              {t.apps.tabGroups}
            </h2>
            <button
              type="button"
              onClick={() =>
                setEditingGroup({
                  id: crypto.randomUUID(),
                  name: "",
                  policy: defaultLockPolicy(),
                  enabled: true,
                })
              }
              className="wl-transition wl-btn-primary px-3.5 py-1.5 rounded-lg flex items-center gap-1.5 wl-sm cursor-pointer"
            >
              <FolderPlus className="w-4 h-4" />
              <span>{t.apps.groupCreate}</span>
            </button>
          </div>

          {groups.length === 0 && !editingGroup ? (
            <p className="wl-body" style={{ color: "var(--text-muted)" }}>
              {t.apps.groupEmpty}
            </p>
          ) : (
            <div
              className="divide-y"
              style={{ borderColor: "var(--border-subtle)" }}
            >
              {groups.map((g) => (
                <div
                  key={g.id}
                  className="py-3 flex items-center justify-between gap-3"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex flex-col">
                    <span
                      className="wl-body font-medium"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {g.name}
                    </span>
                    <span
                      className="wl-sm tabular-nums"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {g.policy.allowed_methods.join(", ")} (
                      {g.policy.session_ttl_secs}
                      {t.common.secondsShort})
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setEditingGroup(g)}
                      className="wl-transition wl-btn-secondary px-3 py-1 rounded-lg wl-sm cursor-pointer"
                    >
                      {t.common.edit}
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDeleteGroup(g.id)}
                      aria-label={t.common.delete}
                      className="p-1.5 rounded-lg cursor-pointer"
                      style={{ color: "var(--danger-text)" }}
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {editingGroup && (
            <form
              onSubmit={(e) => void handleSaveGroup(e)}
              className="pt-4 border-t flex flex-col gap-4"
              style={{ borderColor: "var(--border-subtle)" }}
            >
              <div className="flex flex-col gap-1.5">
                <label
                  className="wl-sm font-medium"
                  style={{ color: "var(--text-primary)" }}
                >
                  {t.apps.groupNameLabel}
                </label>
                <input
                  type="text"
                  required
                  value={editingGroup.name}
                  onChange={(e) =>
                    setEditingGroup({ ...editingGroup, name: e.target.value })
                  }
                  className="wl-input px-3.5 py-2 rounded-lg max-w-sm"
                />
              </div>

              <PolicyFieldsEditor
                policy={editingGroup.policy}
                onChange={(policy) =>
                  setEditingGroup({ ...editingGroup, policy })
                }
              />

              <div className="flex items-center gap-2.5">
                <button
                  type="submit"
                  className="wl-transition wl-btn-primary px-4 py-2 rounded-lg wl-sm cursor-pointer"
                >
                  {t.common.save}
                </button>
                <button
                  type="button"
                  onClick={() => setEditingGroup(null)}
                  className="wl-transition wl-btn-secondary px-4 py-2 rounded-lg wl-sm cursor-pointer"
                >
                  {t.common.cancel}
                </button>
              </div>
            </form>
          )}
        </div>
      )}
      </div>

      {policyModalApp && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-6"
          style={{ backgroundColor: "var(--bg-smoke)" }}
        >
          <div
            className="rounded-[8px] border w-full max-w-lg p-6 flex flex-col gap-4 max-h-[90vh] overflow-y-auto"
            style={{
              backgroundColor: "var(--bg-dialog-body)",
              borderColor: "var(--border-subtle)",
              boxShadow: "var(--shadow-dialog)",
            }}
          >
            <h2 className="wl-heading" style={{ color: "var(--text-primary)" }}>
              {t.apps.policyModalTitle}: {policyModalApp.display_name}
            </h2>

            <label className="flex items-center gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={useCustomPolicy}
                onChange={(e) => setUseCustomPolicy(e.target.checked)}
                className="w-4 h-4 accent-[var(--accent)]"
              />
              <span className="wl-body" style={{ color: "var(--text-primary)" }}>
                {t.apps.useCustomPolicy}
              </span>
            </label>

            {useCustomPolicy && (
              <PolicyFieldsEditor
                policy={editingPolicy}
                onChange={setEditingPolicy}
              />
            )}

            <div className="flex justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setPolicyModalApp(null)}
                className="wl-transition wl-btn-secondary px-4 py-2 rounded-lg cursor-pointer"
              >
                {t.common.cancel}
              </button>
              <button
                type="button"
                onClick={() => void saveAppPolicy()}
                className="wl-transition wl-btn-primary px-4 py-2 rounded-lg cursor-pointer"
              >
                {t.common.save}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

const PolicyFieldsEditor: React.FC<{
  policy: LockPolicy;
  onChange: (next: LockPolicy) => void;
}> = ({ policy, onChange }) => {
  const { t } = usePreferences();

  const toggleMethod = (method: AuthMethod) => {
    const exists = policy.allowed_methods.includes(method);
    const next = exists
      ? policy.allowed_methods.filter((m) => m !== method)
      : [...policy.allowed_methods, method];
    onChange({
      ...policy,
      allowed_methods: next.length > 0 ? next : ["password"],
    });
  };

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-col gap-1.5">
        <span
          className="wl-sm font-medium"
          style={{ color: "var(--text-primary)" }}
        >
          {t.apps.allowedMethodsLabel}
        </span>
        <div className="flex flex-wrap gap-3">
          {(
            [
              { id: "password", label: t.overlay.methodPassword },
              { id: "pin", label: t.overlay.methodPin },
              { id: "pattern", label: t.overlay.methodPattern },
              { id: "windows_hello", label: t.overlay.methodHello },
            ] as Array<{ id: AuthMethod; label: string }>
          ).map((m) => (
            <label key={m.id} className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={policy.allowed_methods.includes(m.id)}
                onChange={() => toggleMethod(m.id)}
                className="w-4 h-4 accent-[var(--accent)]"
              />
              <span className="wl-sm" style={{ color: "var(--text-primary)" }}>
                {m.label}
              </span>
            </label>
          ))}
        </div>
      </div>

      <label className="flex items-center gap-2 cursor-pointer">
        <input
          type="checkbox"
          checked={policy.require_totp_2fa}
          onChange={(e) =>
            onChange({ ...policy, require_totp_2fa: e.target.checked })
          }
          className="w-4 h-4 accent-[var(--accent)]"
        />
        <span className="wl-sm" style={{ color: "var(--text-primary)" }}>
          {t.apps.requireTotpLabel}
        </span>
      </label>

      <label className="flex items-center gap-2 cursor-pointer">
        <input
          type="checkbox"
          checked={policy.terminate_on_wrong_attempt}
          onChange={(e) =>
            onChange({
              ...policy,
              terminate_on_wrong_attempt: e.target.checked,
            })
          }
          className="w-4 h-4 accent-[var(--accent)]"
        />
        <span className="wl-sm" style={{ color: "var(--text-primary)" }}>
          {t.apps.terminateOnWrongLabel}
        </span>
      </label>

      <label className="flex items-center gap-2 cursor-pointer">
        <input
          type="checkbox"
          checked={policy.auto_relock.on_app_close}
          onChange={(e) =>
            onChange({
              ...policy,
              auto_relock: {
                ...policy.auto_relock,
                on_app_close: e.target.checked,
              },
            })
          }
          className="w-4 h-4 accent-[var(--accent)]"
        />
        <span className="wl-sm" style={{ color: "var(--text-primary)" }}>
          {t.apps.relockOnCloseLabel}
        </span>
      </label>

      <label className="flex items-center gap-2 cursor-pointer">
        <input
          type="checkbox"
          checked={policy.auto_relock.on_minimize}
          onChange={(e) =>
            onChange({
              ...policy,
              auto_relock: {
                ...policy.auto_relock,
                on_minimize: e.target.checked,
              },
            })
          }
          className="w-4 h-4 accent-[var(--accent)]"
        />
        <span className="wl-sm" style={{ color: "var(--text-primary)" }}>
          {t.apps.relockOnMinimizeLabel}
        </span>
      </label>

      <label className="flex items-center gap-2 cursor-pointer">
        <input
          type="checkbox"
          checked={policy.auto_relock.on_workstation_lock}
          onChange={(e) =>
            onChange({
              ...policy,
              auto_relock: {
                ...policy.auto_relock,
                on_workstation_lock: e.target.checked,
              },
            })
          }
          className="w-4 h-4 accent-[var(--accent)]"
        />
        <span className="wl-sm" style={{ color: "var(--text-primary)" }}>
          {t.apps.relockOnWorkstationLabel}
        </span>
      </label>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div className="flex flex-col gap-1">
          <label className="wl-sm" style={{ color: "var(--text-muted)" }}>
            {t.apps.sessionTtlLabel}
          </label>
          <input
            type="number"
            min={0}
            value={policy.session_ttl_secs}
            onChange={(e) =>
              onChange({
                ...policy,
                session_ttl_secs: Math.max(0, Number(e.target.value) || 0),
              })
            }
            className="wl-input px-3 py-1.5 rounded-lg tabular-nums"
          />
        </div>
        <div className="flex flex-col gap-1">
          <label className="wl-sm" style={{ color: "var(--text-muted)" }}>
            {t.apps.relockIdleLabel}
          </label>
          <input
            type="number"
            min={0}
            value={policy.auto_relock.idle_timeout_secs ?? ""}
            onChange={(e) =>
              onChange({
                ...policy,
                auto_relock: {
                  ...policy.auto_relock,
                  idle_timeout_secs:
                    e.target.value === ""
                      ? null
                      : Math.max(10, Number(e.target.value) || 10),
                },
              })
            }
            className="wl-input px-3 py-1.5 rounded-lg tabular-nums"
          />
        </div>
      </div>
    </div>
  );
};
