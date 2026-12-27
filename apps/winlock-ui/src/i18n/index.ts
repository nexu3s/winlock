import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { isTauriRuntime, tauriApi, tauriEvents } from "../api/tauri";
import { getShowcaseParam, isShowcaseMode } from "../api/showcaseMock";
import type {
  Language,
  ResolvedTheme,
  Theme,
  WindowBackdrop,
  WindowsSystemTheme,
} from "../types/ipc";
import { en, type Translations } from "./en";
import { fa } from "./fa";

interface PreferencesContextValue {
  language: Language;
  setLanguage: (lang: Language) => void;
  theme: Theme;
  resolvedTheme: ResolvedTheme;
  setTheme: (theme: Theme) => void;
  backdrop: WindowBackdrop;
  setBackdrop: (backdrop: WindowBackdrop) => void;
  systemTheme: WindowsSystemTheme;
  t: Translations;
  dir: "ltr" | "rtl";
}

const PreferencesContext = createContext<PreferencesContextValue | null>(null);

export const STORAGE_LANG_KEY = "winlock.ui.language";
export const STORAGE_THEME_KEY = "winlock.ui.theme";
export const STORAGE_BACKDROP_KEY = "winlock.ui.backdrop";

const DEFAULT_SYSTEM_THEME: WindowsSystemTheme = {
  is_dark: false,
  accent_r: 0,
  accent_g: 103,
  accent_b: 192,
  accent_hex: "#0067c0",
  accent_light_1: "#1975c5",
  accent_light_2: "#4cc2ff",
  accent_light_3: "#99ebff",
  accent_dark_1: "#005fb8",
  accent_dark_2: "#003e92",
  accent_dark_3: "#001a68",
  accent_fg_light_mode: "#ffffff",
  accent_fg_dark_mode: "#000000",
  supports_mica: true,
};

function readInitialLanguage(): Language {
  if (isShowcaseMode()) {
    const q = getShowcaseParam("lang");
    if (q === "fa" || q === "en") return q;
  }
  try {
    const saved = localStorage.getItem(STORAGE_LANG_KEY);
    if (saved === "fa" || saved === "en") return saved;
  } catch {
    // ignore storage errors
  }
  return "en";
}

function readInitialTheme(): Theme {
  if (isShowcaseMode()) {
    const q = getShowcaseParam("theme");
    if (q === "light" || q === "dark" || q === "system") return q;
  }
  try {
    const saved = localStorage.getItem(STORAGE_THEME_KEY);
    if (saved === "system" || saved === "light" || saved === "dark") {
      return saved;
    }
  } catch {
    // ignore storage errors
  }
  return "system";
}

function readInitialBackdrop(): WindowBackdrop {
  try {
    const saved = localStorage.getItem(STORAGE_BACKDROP_KEY);
    if (saved === "mica_alt" || saved === "mica" || saved === "acrylic") {
      return saved;
    }
  } catch {
    // ignore storage errors
  }
  return "mica_alt";
}

function applyAccentCssVars(sys: WindowsSystemTheme) {
  const root = document.documentElement;
  root.style.setProperty("--win-accent", sys.accent_hex);
  root.style.setProperty(
    "--win-accent-rgb",
    `${sys.accent_r}, ${sys.accent_g}, ${sys.accent_b}`
  );
  const wr = sys.wallpaper_r ?? sys.accent_r;
  const wg = sys.wallpaper_g ?? sys.accent_g;
  const wb = sys.wallpaper_b ?? sys.accent_b;
  root.style.setProperty("--win-wallpaper-rgb", `${wr}, ${wg}, ${wb}`);
  root.style.setProperty(
    "--win-wallpaper-mica-url",
    sys.wallpaper_mica_data_uri
      ? `url("${sys.wallpaper_mica_data_uri}")`
      : "none"
  );
  root.style.setProperty("--win-accent-light-1", sys.accent_light_1);
  root.style.setProperty("--win-accent-light-2", sys.accent_light_2);
  root.style.setProperty("--win-accent-light-3", sys.accent_light_3);
  root.style.setProperty("--win-accent-dark-1", sys.accent_dark_1);
  root.style.setProperty("--win-accent-dark-2", sys.accent_dark_2);
  root.style.setProperty("--win-accent-dark-3", sys.accent_dark_3);
  root.style.setProperty("--win-accent-fg-light", sys.accent_fg_light_mode);
  root.style.setProperty("--win-accent-fg-dark", sys.accent_fg_dark_mode);
}

export const PreferencesProvider: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const [language, setLanguageState] = useState<Language>(readInitialLanguage);
  const [theme, setThemeState] = useState<Theme>(readInitialTheme);
  const [backdrop, setBackdropState] =
    useState<WindowBackdrop>(readInitialBackdrop);
  const [systemTheme, setSystemTheme] = useState<WindowsSystemTheme>(() => ({
    ...DEFAULT_SYSTEM_THEME,
    is_dark:
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-color-scheme: dark)").matches,
  }));

  const dir: "ltr" | "rtl" = language === "fa" ? "rtl" : "ltr";
  const resolvedTheme: ResolvedTheme =
    theme === "system" ? (systemTheme.is_dark ? "dark" : "light") : theme;

  useEffect(() => {
    document.documentElement.lang = language;
    document.documentElement.dir = dir;
    try {
      localStorage.setItem(STORAGE_LANG_KEY, language);
    } catch {
      // ignore
    }
  }, [language, dir]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", resolvedTheme);
    document.documentElement.setAttribute("data-backdrop", backdrop);
    document.documentElement.setAttribute(
      "data-mica",
      isTauriRuntime() ? "true" : "false"
    );
    applyAccentCssVars(systemTheme);
  }, [resolvedTheme, backdrop, systemTheme]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_THEME_KEY, theme);
      localStorage.setItem(STORAGE_BACKDROP_KEY, backdrop);
    } catch {
      // ignore
    }
    if (isTauriRuntime()) {
      void tauriApi
        .applyWindowTheme(theme, backdrop)
        .then((sys) => setSystemTheme(sys))
        .catch(() => {});
    }
  }, [theme, backdrop]);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (
        e.key === STORAGE_LANG_KEY &&
        (e.newValue === "en" || e.newValue === "fa")
      ) {
        setLanguageState(e.newValue);
      } else if (
        e.key === STORAGE_THEME_KEY &&
        (e.newValue === "system" ||
          e.newValue === "dark" ||
          e.newValue === "light")
      ) {
        setThemeState(e.newValue);
      } else if (
        e.key === STORAGE_BACKDROP_KEY &&
        (e.newValue === "mica_alt" ||
          e.newValue === "mica" ||
          e.newValue === "acrylic")
      ) {
        setBackdropState(e.newValue);
      }
    };
    window.addEventListener("storage", onStorage);

    let unlistenPrefs: Promise<() => void> | undefined;
    let unlistenSys: Promise<() => void> | undefined;
    let unlistenFocus: Promise<() => void> | undefined;

    document.documentElement.setAttribute("data-window-focused", "true");
    const onWinFocus = () =>
      document.documentElement.setAttribute("data-window-focused", "true");
    const onWinBlur = () =>
      document.documentElement.setAttribute("data-window-focused", "false");
    window.addEventListener("focus", onWinFocus);
    window.addEventListener("blur", onWinBlur);

    if (isTauriRuntime()) {
      void tauriApi
        .getSystemTheme()
        .then((sys) => setSystemTheme(sys))
        .catch(() => {});

      unlistenFocus = getCurrentWindow()
        .onFocusChanged(({ payload: focused }) => {
          document.documentElement.setAttribute(
            "data-window-focused",
            focused ? "true" : "false"
          );
        })
        .catch(() => () => {});

      unlistenPrefs = tauriEvents.onPreferencesChanged((payload) => {
        if (payload.language === "en" || payload.language === "fa") {
          setLanguageState(payload.language);
        }
        if (
          payload.theme === "system" ||
          payload.theme === "dark" ||
          payload.theme === "light"
        ) {
          setThemeState(payload.theme);
        }
      });

      unlistenSys = tauriEvents.onSystemThemeChanged((nextSys) => {
        setSystemTheme(nextSys);
      });
    } else if (typeof window !== "undefined" && window.matchMedia) {
      const mql = window.matchMedia("(prefers-color-scheme: dark)");
      const handleMedia = (ev: MediaQueryListEvent) => {
        setSystemTheme((prev) => ({ ...prev, is_dark: ev.matches }));
      };
      mql.addEventListener("change", handleMedia);
      return () => {
        window.removeEventListener("storage", onStorage);
        mql.removeEventListener("change", handleMedia);
      };
    }

    return () => {
      window.removeEventListener("storage", onStorage);
      window.removeEventListener("focus", onWinFocus);
      window.removeEventListener("blur", onWinBlur);
      if (unlistenPrefs) void unlistenPrefs.then((fn) => fn());
      if (unlistenSys) void unlistenSys.then((fn) => fn());
      if (unlistenFocus) void unlistenFocus.then((fn) => fn());
    };
  }, []);

  const languageRef = useRef<Language>(language);
  const themeRef = useRef<Theme>(theme);
  languageRef.current = language;
  themeRef.current = theme;

  const setLanguage = useCallback((lang: Language) => {
    languageRef.current = lang;
    setLanguageState(lang);
    try {
      localStorage.setItem(STORAGE_LANG_KEY, lang);
    } catch {
      // ignore
    }
    if (isTauriRuntime()) {
      void tauriEvents
        .emitPreferencesChanged({ language: lang, theme: themeRef.current })
        .catch(() => {});
    }
  }, []);

  const setTheme = useCallback((nextTheme: Theme) => {
    themeRef.current = nextTheme;
    setThemeState(nextTheme);
    try {
      localStorage.setItem(STORAGE_THEME_KEY, nextTheme);
    } catch {
      // ignore
    }
    if (isTauriRuntime()) {
      void tauriEvents
        .emitPreferencesChanged({ language: languageRef.current, theme: nextTheme })
        .catch(() => {});
    }
  }, []);

  const setBackdrop = useCallback((nextBackdrop: WindowBackdrop) => {
    setBackdropState(nextBackdrop);
    try {
      localStorage.setItem(STORAGE_BACKDROP_KEY, nextBackdrop);
    } catch {
      // ignore
    }
  }, []);

  const t = language === "fa" ? fa : en;

  return React.createElement(
    PreferencesContext.Provider,
    {
      value: {
        language,
        setLanguage,
        theme,
        resolvedTheme,
        setTheme,
        backdrop,
        setBackdrop,
        systemTheme,
        t,
        dir,
      },
    },
    children
  );
};

export function usePreferences(): PreferencesContextValue {
  const ctx = useContext(PreferencesContext);
  if (!ctx) {
    throw new Error("usePreferences must be used within PreferencesProvider");
  }
  return ctx;
}
