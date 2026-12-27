import React, { useCallback, useEffect, useState } from "react";
import { CommandSearch, type RoutePath } from "./components/CommandSearch";
import { Footer } from "./components/Footer";
import { LightboxModal } from "./components/LightboxModal";
import { Navbar } from "./components/Navbar";
import { FALLBACK_RELEASE, fetchLatestReleaseMeta, type ReleaseMeta } from "./data/releases";
import { ChangelogPage } from "./pages/ChangelogPage";
import { DownloadPage } from "./pages/DownloadPage";
import { GuidesPage } from "./pages/GuidesPage";
import { HomePage } from "./pages/HomePage";
import { SecurityPage } from "./pages/SecurityPage";

function parseHashRoute(): RoutePath {
  const raw = window.location.hash.replace(/^#/, "") || "/";
  if (
    raw === "/" ||
    raw === "/guides" ||
    raw.startsWith("/guides/") ||
    raw === "/security" ||
    raw === "/download" ||
    raw === "/changelog"
  ) {
    return raw as RoutePath;
  }
  return "/";
}

export const App: React.FC = () => {
  const [route, setRoute] = useState<RoutePath>(() => parseHashRoute());
  const [lang, setLang] = useState<"en" | "fa">(() => {
    const q = new URLSearchParams(window.location.search).get("lang");
    if (q === "fa" || q === "en") return q;
    try {
      return localStorage.getItem("winlock.site.lang") === "fa" ? "fa" : "en";
    } catch {
      return "en";
    }
  });
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    try {
      return localStorage.getItem("winlock.site.theme") === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  });
  const [searchOpen, setSearchOpen] = useState(false);
  const [lightbox, setLightbox] = useState<{ src: string; caption?: string } | null>(null);
  const [release, setRelease] = useState<ReleaseMeta>(FALLBACK_RELEASE);

  const isFa = lang === "fa";

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = isFa ? "rtl" : "ltr";
    try {
      localStorage.setItem("winlock.site.lang", lang);
    } catch {
      // ignore
    }
  }, [lang, isFa]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("winlock.site.theme", theme);
    } catch {
      // ignore
    }
  }, [theme]);

  useEffect(() => {
    void fetchLatestReleaseMeta().then(setRelease);
  }, []);

  useEffect(() => {
    const onHashChange = () => {
      setRoute(parseHashRoute());
      window.scrollTo({ top: 0, behavior: "auto" });
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearchOpen((v) => !v);
      }
    };
    window.addEventListener("hashchange", onHashChange);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("hashchange", onHashChange);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, []);

  const navigate = useCallback((path: RoutePath) => {
    window.location.hash = path === "/" ? "" : `#${path}`;
    setRoute(path);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

  const openZoom = useCallback((src: string, caption?: string) => {
    setLightbox({ src, caption });
  }, []);

  const guideSlug = route.startsWith("/guides/")
    ? route.slice("/guides/".length)
    : undefined;

  return (
    <div className="min-h-screen flex flex-col">
      <Navbar
        currentPath={route}
        isFa={isFa}
        theme={theme}
        onNavigate={navigate}
        onToggleLang={() => setLang((l) => (l === "en" ? "fa" : "en"))}
        onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
        onOpenSearch={() => setSearchOpen(true)}
      />

      <main className="flex-1">
        {route === "/" && (
          <HomePage
            isFa={isFa}
            release={release}
            onNavigate={navigate}
            onZoomImage={openZoom}
          />
        )}
        {(route === "/guides" || route.startsWith("/guides/")) && (
          <GuidesPage
            slug={guideSlug}
            isFa={isFa}
            onNavigate={navigate}
            onOpenSearch={() => setSearchOpen(true)}
            onZoomImage={openZoom}
          />
        )}
        {route === "/security" && <SecurityPage isFa={isFa} />}
        {route === "/download" && <DownloadPage isFa={isFa} release={release} />}
        {route === "/changelog" && <ChangelogPage isFa={isFa} />}
      </main>

      <Footer isFa={isFa} onNavigate={navigate} />

      <CommandSearch
        open={searchOpen}
        isFa={isFa}
        onClose={() => setSearchOpen(false)}
        onNavigate={navigate}
      />

      <LightboxModal
        src={lightbox?.src ?? null}
        caption={lightbox?.caption}
        onClose={() => setLightbox(null)}
      />
    </div>
  );
};

export default App;
