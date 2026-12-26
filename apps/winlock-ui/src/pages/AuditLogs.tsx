import React, { useEffect, useState } from "react";
import { save as saveDialog } from "@tauri-apps/plugin-dialog";
import { Download, ShieldCheck } from "lucide-react";
import { tauriApi, tauriEvents } from "../api/tauri";
import { FluentInfoBar, FluentSelect } from "../components/fluent";
import { usePreferences } from "../i18n";
import type {
  AuditChainStatus,
  AuditEntry,
  AuditEventKind,
} from "../types/ipc";

const EVENT_KINDS: AuditEventKind[] = [
  "vault_initialized",
  "app_locked",
  "app_unlocked",
  "unlock_failed",
  "lock_canceled",
  "process_terminated",
  "protection_paused",
  "protection_resumed",
  "brute_force_lockout",
  "auth_method_updated",
  "recovery_key_used",
  "policy_updated",
  "backup_exported",
  "backup_restored",
  "service_started",
  "service_stopped",
];

const PAGE_SIZE = 25;

export const AuditLogs: React.FC = () => {
  const { t, language } = usePreferences();
  const isFa = language === "fa";
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [eventKind, setEventKind] = useState<AuditEventKind | "">("");
  const [search, setSearch] = useState("");
  const [chainStatus, setChainStatus] = useState<AuditChainStatus | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fetchLogs = async () => {
    try {
      const page = await tauriApi.queryAuditLogs({
        limit: PAGE_SIZE,
        offset,
        eventKind: eventKind === "" ? null : eventKind,
        search: search.trim() === "" ? null : search.trim(),
      });
      setEntries(page.entries);
      setTotal(page.total);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  useEffect(() => {
    void fetchLogs();
  }, [offset, eventKind, search]);

  useEffect(() => {
    const unlisten = tauriEvents.onAuditRecorded(() => {
      if (offset === 0 && eventKind === "" && search.trim() === "") {
        void fetchLogs();
      }
    });
    return () => {
      void unlisten.then((fn) => fn());
    };
  }, [offset, eventKind, search]);

  const handleVerifyChain = async () => {
    setVerifying(true);
    setError(null);
    try {
      const status = await tauriApi.verifyAuditChain();
      setChainStatus(status);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifying(false);
    }
  };

  const handleExportCsv = async () => {
    if (exporting) return;
    setError(null);
    setExportNotice(null);
    setExporting(true);
    try {
      const outPath = await saveDialog({
        defaultPath: "winlock-audit-logs.csv",
        filters: [{ name: "CSV Spreadsheet", extensions: ["csv"] }],
      });
      if (!outPath) return;
      const count = await tauriApi.exportAuditLogsCsv(
        outPath,
        eventKind === "" ? null : eventKind,
        search.trim() === "" ? null : search.trim()
      );
      setExportNotice(
        isFa
          ? `${count} رویداد امنیتی با موفقیت در فایل CSV ذخیره شد.`
          : `Exported ${count} audit log entries to CSV.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="fluent-page-title">{t.audit.title}</h1>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={exporting}
            onClick={() => void handleExportCsv()}
            className="wl-transition wl-btn-secondary px-3.5 py-1.5 cursor-pointer"
          >
            <Download className="w-4 h-4" />
            <span>{isFa ? "خروجی CSV" : "Export CSV"}</span>
          </button>
          <button
            type="button"
            disabled={verifying}
            onClick={() => void handleVerifyChain()}
            className="wl-transition wl-btn-primary px-4 py-1.5 cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4" />
            <span>{verifying ? t.audit.verifying : t.audit.verifyChain}</span>
          </button>
        </div>
      </div>

      {exportNotice && (
        <FluentInfoBar
          severity="success"
          message={exportNotice}
          onDismiss={() => setExportNotice(null)}
        />
      )}

      {chainStatus && (
        <FluentInfoBar
          severity={chainStatus.valid ? "success" : "error"}
          message={
            chainStatus.valid
              ? `${t.audit.chainValid} ${chainStatus.checked_count} ${t.audit.entriesChecked}`
              : `${t.audit.chainInvalid}: ${chainStatus.error ?? ""}`
          }
          onDismiss={() => setChainStatus(null)}
        />
      )}

      {error && (
        <FluentInfoBar
          severity="error"
          message={error}
          onDismiss={() => setError(null)}
        />
      )}

      <div className="flex flex-wrap items-center gap-3">
        <FluentSelect<AuditEventKind | "">
          value={eventKind}
          onChange={(val) => {
            setOffset(0);
            setEventKind(val);
          }}
          ariaLabel={t.audit.filterKindLabel}
          minWidthClass="min-w-[210px]"
          options={[
            { value: "", label: t.audit.allEvents },
            ...EVENT_KINDS.map((k) => ({
              value: k,
              label: t.audit.events[k],
            })),
          ]}
        />

        <input
          type="search"
          value={search}
          onChange={(e) => {
            setOffset(0);
            setSearch(e.target.value);
          }}
          placeholder={t.audit.searchPlaceholder}
          className="wl-input px-3.5 py-1.5 flex-1 min-w-[220px] max-w-sm"
        />
      </div>

      <div className="fluent-card overflow-x-auto">
        <table className="w-full text-start border-collapse">
          <thead>
            <tr
              className="border-b"
              style={{ borderColor: "var(--border-subtle)" }}
            >
              <th className="p-3.5 wl-sm font-semibold text-start" style={{ color: "var(--text-muted)" }}>
                {t.audit.colSeq}
              </th>
              <th className="p-3.5 wl-sm font-semibold text-start" style={{ color: "var(--text-muted)" }}>
                {t.audit.colTime}
              </th>
              <th className="p-3.5 wl-sm font-semibold text-start" style={{ color: "var(--text-muted)" }}>
                {t.audit.colEvent}
              </th>
              <th className="p-3.5 wl-sm font-semibold text-start" style={{ color: "var(--text-muted)" }}>
                {t.audit.colTarget}
              </th>
              <th className="p-3.5 wl-sm font-semibold text-start" style={{ color: "var(--text-muted)" }}>
                {t.audit.colOutcome}
              </th>
              <th className="p-3.5 wl-sm font-semibold text-start" style={{ color: "var(--text-muted)" }}>
                {t.audit.colHash}
              </th>
            </tr>
          </thead>
          <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
            {entries.length === 0 ? (
              <tr>
                <td
                  colSpan={6}
                  className="p-6 text-center wl-body"
                  style={{ color: "var(--text-muted)" }}
                >
                  {t.audit.noEntries}
                </td>
              </tr>
            ) : (
              entries.map((entry) => (
                <tr
                  key={entry.seq}
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <td
                    className="p-3.5 wl-sm tabular-nums"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {entry.seq}
                  </td>
                  <td
                    className="p-3.5 wl-sm tabular-nums whitespace-nowrap"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {new Date(entry.timestamp).toLocaleString()}
                  </td>
                  <td
                    className="p-3.5 wl-sm font-medium"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {t.audit.events[entry.event_kind] ?? entry.event_kind}
                  </td>
                  <td
                    className="p-3.5 wl-sm"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {entry.target}
                  </td>
                  <td
                    className="p-3.5 wl-sm font-medium"
                    style={{
                      color:
                        entry.outcome === "success"
                          ? "var(--success-text)"
                          : entry.outcome === "failure" ||
                              entry.outcome === "denied"
                            ? "var(--danger-text)"
                            : "var(--text-muted)",
                    }}
                  >
                    {t.audit.outcomes[entry.outcome] ?? entry.outcome}
                  </td>
                  <td
                    className="p-3.5 wl-sm tabular-nums"
                    style={{ color: "var(--text-muted)" }}
                    dir="ltr"
                    title={entry.entry_hash}
                  >
                    {entry.entry_hash.slice(0, 12)}...
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="flex items-center justify-between">
        <span className="wl-sm tabular-nums" style={{ color: "var(--text-muted)" }}>
          {total} {t.audit.entriesChecked}
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
            className="wl-transition wl-btn-secondary px-3.5 py-1.5 cursor-pointer disabled:opacity-40"
          >
            {t.audit.prevPage}
          </button>
          <button
            type="button"
            disabled={offset + PAGE_SIZE >= total}
            onClick={() => setOffset(offset + PAGE_SIZE)}
            className="wl-transition wl-btn-secondary px-3.5 py-1.5 cursor-pointer disabled:opacity-40"
          >
            {t.audit.nextPage}
          </button>
        </div>
      </div>
    </div>
  );
};
