import React, { useState } from "react";
import {
  CheckCircle2,
  EyeOff,
  Fingerprint,
  Lock,
  MonitorOff,
  RotateCcw,
  ShieldCheck,
  Unlock,
} from "lucide-react";

interface DemoApp {
  id: string;
  name: string;
  exe: string;
  color: string;
  letter: string;
  locked: boolean;
  unlockedSession: boolean;
  streamSensitive: boolean;
}

const INITIAL_APPS: DemoApp[] = [
  {
    id: "chrome",
    name: "Google Chrome",
    exe: "chrome.exe",
    color: "#4285F4",
    letter: "C",
    locked: true,
    unlockedSession: false,
    streamSensitive: true,
  },
  {
    id: "discord",
    name: "Discord",
    exe: "Discord.exe",
    color: "#5865F2",
    letter: "D",
    locked: true,
    unlockedSession: false,
    streamSensitive: true,
  },
  {
    id: "telegram",
    name: "Telegram",
    exe: "Telegram.exe",
    color: "#229ED9",
    letter: "T",
    locked: true,
    unlockedSession: false,
    streamSensitive: true,
  },
  {
    id: "notepad",
    name: "Notepad",
    exe: "notepad.exe",
    color: "#64748b",
    letter: "N",
    locked: false,
    unlockedSession: true,
    streamSensitive: false,
  },
];

export const InteractiveLockDemo: React.FC<{ isFa: boolean }> = ({ isFa }) => {
  const [apps, setApps] = useState<DemoApp[]>(INITIAL_APPS);
  const [intercepted, setIntercepted] = useState<DemoApp | null>(null);
  const [openApp, setOpenApp] = useState<DemoApp | null>(null);
  const [streamArmed, setStreamArmed] = useState(false);
  const [authTab, setAuthTab] = useState<"hello" | "pin">("hello");
  const [pinInput, setPinInput] = useState("");
  const [statusLog, setStatusLog] = useState<string>(
    isFa
      ? "روی یک برنامه قفل‌شده (مثل Chrome یا Discord) کلیک کنید تا قفل ۱۲ میلی‌ثانیه‌ای را زنده ببینید."
      : "Click any locked app (Chrome, Discord, or Telegram) to test WinLock's 12ms interception live."
  );

  const handleLaunchApp = (app: DemoApp) => {
    if (streamArmed && app.streamSensitive) {
      setIntercepted(app);
      setOpenApp(null);
      setAuthTab("hello");
      setPinInput("");
      setStatusLog(
        isFa
          ? `سپر استریم فعال است — ${app.exe} در ۱۲ میلی‌ثانیه متوقف و مخفی شد.`
          : `Stream Guard armed — intercepted ${app.exe} in 12ms before painting.`
      );
      return;
    }

    if (app.locked && !app.unlockedSession) {
      setIntercepted(app);
      setOpenApp(null);
      setAuthTab("hello");
      setPinInput("");
      setStatusLog(
        isFa
          ? `پروسس ${app.exe} با Kernel ETW در ۱۲ میلی‌ثانیه معلق شد (PE SHA-256 تأیید شد).`
          : `Intercepted ${app.exe} via Kernel ETW in 12ms (PE SHA-256 verified).`
      );
      return;
    }

    setIntercepted(null);
    setOpenApp(app);
    setStatusLog(
      isFa
        ? `${app.name} با نشست معتبر باز شد.`
        : `${app.name} opened cleanly.`
    );
  };

  const handleUnlockSuccess = () => {
    if (!intercepted) return;
    const target = intercepted;
    setApps((prev) =>
      prev.map((a) => (a.id === target.id ? { ...a, unlockedSession: true } : a))
    );
    setIntercepted(null);
    setOpenApp({ ...target, unlockedSession: true });
    setStatusLog(
      isFa
        ? `احراز هویت موفق! نشست ${target.name} بازگشایی شد و در زنجیره SHA-256 ثبت گردید.`
        : `Authenticated! ${target.name} resumed cleanly and logged to SHA-256 audit chain.`
    );
  };

  const handlePanicVeil = () => {
    const next = !streamArmed;
    setStreamArmed(next);
    if (next) {
      setOpenApp((curr) => (curr?.streamSensitive ? null : curr));
      setIntercepted(null);
      setApps((prev) =>
        prev.map((a) =>
          a.streamSensitive ? { ...a, unlockedSession: false } : a
        )
      );
      setStatusLog(
        isFa
          ? "کلید اضطراری Ctrl+Shift+H فعال شد — تمام برنامه‌های حساس مخفی و قفل شدند و اعلان‌ها بی‌صدا شدند."
          : "Ctrl+Shift+H Panic Veil armed — all private apps hidden & locked, Windows toasts muted."
      );
    } else {
      setStatusLog(
        isFa
          ? "سپر استریم غیرفعال شد و اعلان‌های ویندوز به حالت اول بازگشت."
          : "Stream Guard disarmed — Windows toast notifications restored."
      );
    }
  };

  const handleReset = () => {
    setApps(INITIAL_APPS);
    setIntercepted(null);
    setOpenApp(null);
    setStreamArmed(false);
    setPinInput("");
    setStatusLog(
      isFa
        ? "محیط تست ریست شد — روی هر برنامه کلیک کنید."
        : "Sandbox reset — click any desktop app to test."
    );
  };

  return (
    <div
      className="rounded-2xl overflow-hidden border"
      style={{
        backgroundColor: "var(--bg-surface)",
        borderColor: "var(--border-strong)",
        boxShadow: "var(--shadow-frame)",
      }}
    >
      {/* Top Interactive Bar */}
      <div
        className="px-4 py-3 border-b flex items-center justify-between gap-3 flex-wrap"
        style={{
          borderColor: "var(--border-subtle)",
          backgroundColor: "var(--bg-subtle)",
        }}
      >
        <div className="flex items-center gap-2.5 text-xs font-semibold">
          <ShieldCheck className="w-4 h-4" style={{ color: "var(--accent)" }} />
          <span style={{ color: "var(--text-primary)" }}>
            {isFa
              ? "شبیه‌ساز تعاملی قفل زنده WinLock"
              : "Interactive WinLock Sandbox"}
          </span>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={handlePanicVeil}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border cursor-pointer transition-colors"
            style={{
              backgroundColor: streamArmed
                ? "var(--accent)"
                : "var(--bg-surface)",
              color: streamArmed ? "var(--accent-ink)" : "var(--text-primary)",
              borderColor: streamArmed
                ? "var(--accent)"
                : "var(--border-strong)",
            }}
          >
            <MonitorOff className="w-3.5 h-3.5" />
            <span>
              {streamArmed
                ? isFa
                  ? "سپر استریم فعال (خاموش کردن)"
                  : "Stream Guard Armed (Disarm)"
                : isFa
                  ? "تست Ctrl+Shift+H (سپر استریم)"
                  : "Trigger Ctrl+Shift+H Panic Veil"}
            </span>
          </button>

          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium border cursor-pointer"
            style={{
              backgroundColor: "var(--bg-surface)",
              color: "var(--text-secondary)",
              borderColor: "var(--border-subtle)",
            }}
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>{isFa ? "ریست" : "Reset"}</span>
          </button>
        </div>
      </div>

      {/* Simulated Windows 11 Desktop Canvas */}
      <div
        className="relative min-h-[390px] p-5 sm:p-7 flex flex-col justify-between gap-6"
        style={{
          background:
            "radial-gradient(55% 65% at 62% 38%, rgba(59, 158, 255, 0.22) 0%, rgba(12, 22, 42, 0.92) 60%, #070b14 100%)",
        }}
      >
        <div className="grid grid-cols-1 md:grid-cols-[210px_1fr] gap-6 items-start">
          {/* Desktop App Icons */}
          <div className="grid grid-cols-2 md:grid-cols-1 gap-2.5">
            {apps.map((app) => {
              const isLockedNow =
                (app.locked && !app.unlockedSession) ||
                (streamArmed && app.streamSensitive);
              return (
                <button
                  key={app.id}
                  type="button"
                  onClick={() => handleLaunchApp(app)}
                  className="flex items-center gap-3 px-3 py-2.5 rounded-xl border text-start cursor-pointer transition-all hover:scale-[1.01]"
                  style={{
                    backgroundColor: "rgba(18, 24, 38, 0.78)",
                    borderColor:
                      intercepted?.id === app.id || openApp?.id === app.id
                        ? "rgba(96, 181, 255, 0.65)"
                        : "rgba(255, 255, 255, 0.1)",
                  }}
                >
                  <span
                    className="w-9 h-9 rounded-lg flex items-center justify-center text-white font-bold text-sm shrink-0"
                    style={{ backgroundColor: app.color }}
                  >
                    {app.letter}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-semibold text-[#f2f5fa] truncate">
                      {app.name}
                    </div>
                    <div className="text-[11px] text-[#9aa8be] flex items-center gap-1 mt-0.5">
                      {isLockedNow ? (
                        <>
                          <Lock className="w-3 h-3 text-[#60b5ff]" />
                          <span>{isFa ? "قفل‌شده" : "Locked"}</span>
                        </>
                      ) : (
                        <>
                          <Unlock className="w-3 h-3 text-[#4ade80]" />
                          <span>{isFa ? "باز" : "Unlocked"}</span>
                        </>
                      )}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Active Stage: Lock Overlay OR Unlocked App OR Idle Hint */}
          <div className="flex items-center justify-center min-h-[290px]">
            {intercepted ? (
              <div
                className="w-full max-w-[390px] rounded-2xl overflow-hidden border shadow-2xl"
                style={{
                  backgroundColor: "#1a1f29",
                  borderColor: "rgba(96, 181, 255, 0.4)",
                }}
              >
                <div
                  className="h-[3px] w-full"
                  style={{
                    background:
                      "linear-gradient(90deg, transparent, #3b9eff, transparent)",
                  }}
                />
                <div className="p-5 flex flex-col items-center text-center gap-3.5">
                  <div className="flex items-center justify-between w-full text-[11px] text-[#9aa8be]">
                    <span className="inline-flex items-center gap-1.5 font-semibold text-[#f2f5fa]">
                      <img
                        src="assets/winlock-logo.png"
                        alt=""
                        className="w-4 h-4 rounded"
                      />
                      WinLock Security
                    </span>
                    <span className="inline-flex items-center gap-1 text-[#60b5ff]">
                      <EyeOff className="w-3 h-3" />
                      WDA_EXCLUDEFROMCAPTURE
                    </span>
                  </div>

                  <div
                    className="w-14 h-14 rounded-2xl flex items-center justify-center text-white text-xl font-bold border-2"
                    style={{
                      backgroundColor: intercepted.color,
                      borderColor: "#60b5ff",
                      boxShadow: "0 0 0 6px rgba(59, 158, 255, 0.16)",
                    }}
                  >
                    {intercepted.letter}
                  </div>

                  <div>
                    <div className="text-base font-bold text-[#f2f5fa]">
                      {intercepted.name}
                    </div>
                    <div className="text-xs text-[#9aa8be] mt-0.5" dir="ltr">
                      Protected · {intercepted.exe} · 12ms intercept
                    </div>
                  </div>

                  {authTab === "hello" ? (
                    <div className="w-full rounded-xl p-3.5 bg-[#232936] border border-white/10 flex flex-col items-center gap-2.5">
                      <Fingerprint className="w-7 h-7 text-[#60b5ff]" />
                      <div className="text-xs text-[#c7d3e6]">
                        {isFa
                          ? "احراز هویت یک‌لمسی Windows Hello"
                          : "Verify with Windows Hello"}
                      </div>
                      <button
                        type="button"
                        onClick={handleUnlockSuccess}
                        className="w-full py-2 rounded-lg text-xs font-bold cursor-pointer transition-colors"
                        style={{
                          backgroundColor: "#4cb6ff",
                          color: "#051224",
                        }}
                      >
                        {isFa
                          ? "بازگشایی با Windows Hello"
                          : "Unlock with Windows Hello"}
                      </button>
                    </div>
                  ) : (
                    <form
                      className="w-full rounded-xl p-3.5 bg-[#232936] border border-white/10 flex flex-col gap-2.5"
                      onSubmit={(e) => {
                        e.preventDefault();
                        if (pinInput.length >= 4) handleUnlockSuccess();
                      }}
                    >
                      <input
                        type="password"
                        value={pinInput}
                        onChange={(e) =>
                          setPinInput(e.target.value.replace(/\D/g, "").slice(0, 6))
                        }
                        placeholder={
                          isFa ? "پین ۴ رقمی دلخواه وارد کنید (مثلاً 1234)" : "Enter any 4-digit PIN (e.g. 1234)"
                        }
                        className="w-full px-3 py-2 rounded-lg text-xs text-center bg-[#121620] text-[#f2f5fa] border border-white/15 outline-none"
                        dir="ltr"
                      />
                      <button
                        type="submit"
                        disabled={pinInput.length < 4}
                        className="w-full py-2 rounded-lg text-xs font-bold cursor-pointer disabled:opacity-45"
                        style={{
                          backgroundColor: "#4cb6ff",
                          color: "#051224",
                        }}
                      >
                        {isFa ? "بازگشایی با پین" : "Unlock with PIN"}
                      </button>
                    </form>
                  )}

                  <button
                    type="button"
                    onClick={() =>
                      setAuthTab((t) => (t === "hello" ? "pin" : "hello"))
                    }
                    className="text-xs font-medium text-[#60b5ff] cursor-pointer hover:underline"
                  >
                    {authTab === "hello"
                      ? isFa
                        ? "گزینه‌های بیشتر: استفاده از پین"
                        : "More choices: Use PIN instead"
                      : isFa
                        ? "بازگشت به Windows Hello"
                        : "Back to Windows Hello"}
                  </button>
                </div>
              </div>
            ) : openApp ? (
              <div className="w-full max-w-[420px] rounded-2xl p-6 bg-[#131a28]/90 border border-[#22c55e]/40 text-center flex flex-col items-center gap-3">
                <CheckCircle2 className="w-10 h-10 text-[#4ade80]" />
                <div className="text-base font-bold text-[#f2f5fa]">
                  {openApp.name}{" "}
                  {isFa ? "با موفقیت باز شد" : "is now running"}
                </div>
                <p className="text-xs text-[#9aa8be] max-w-xs">
                  {isFa
                    ? "این برنامه تا پایان مدت نشست یا فشردن Ctrl+Shift+H باز می‌ماند. روی «تست سپر استریم» بالا کلیک کنید تا مخفی شدن آنی آن را ببینید!"
                    : "The app stays unlocked for its session TTL or until you press Ctrl+Shift+H. Try clicking 'Trigger Ctrl+Shift+H Panic Veil' above!"}
                </p>
              </div>
            ) : (
              <div className="text-center max-w-sm px-4 flex flex-col items-center gap-2.5">
                <img
                  src="assets/winlock-logo.png"
                  alt="WinLock"
                  className="w-12 h-12 rounded-xl opacity-90"
                />
                <div className="text-sm font-semibold text-[#f2f5fa]">
                  {isFa
                    ? "روی Google Chrome، Discord یا Telegram کلیک کنید"
                    : "Click Google Chrome, Discord, or Telegram"}
                </div>
                <p className="text-xs text-[#9aa8be]">
                  {isFa
                    ? "ببینید WinLock چطور قبل از باز شدن پنجره برنامه، صفحه قفل بومی ویندوز ۱۱ را بالا می‌آورد."
                    : "See how WinLock intercepts locked apps in 12ms and displays the capture-hidden Windows Hello overlay."}
                </p>
              </div>
            )}
          </div>
        </div>

        {/* Live Telemetry / Audit Strip */}
        <div
          className="px-3.5 py-2 rounded-xl text-xs flex items-center justify-between gap-3 flex-wrap"
          style={{
            backgroundColor: "rgba(9, 13, 22, 0.85)",
            border: "1px solid rgba(255, 255, 255, 0.08)",
            color: "#c7d3e6",
          }}
        >
          <span>{statusLog}</span>
          <span className="text-[11px] text-[#60b5ff] font-mono shrink-0">
            kernel_etw_active · LocalSystem
          </span>
        </div>
      </div>
    </div>
  );
};
