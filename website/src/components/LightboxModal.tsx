import React, { useEffect } from "react";
import { X, ZoomIn } from "lucide-react";

interface LightboxModalProps {
  src: string | null;
  caption?: string;
  onClose: () => void;
}

export const LightboxModal: React.FC<LightboxModalProps> = ({
  src,
  caption,
  onClose,
}) => {
  useEffect(() => {
    if (!src) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [src, onClose]);

  if (!src) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 sm:p-8"
      style={{
        backgroundColor: "rgba(4, 7, 13, 0.86)",
        backdropFilter: "blur(10px)",
      }}
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={caption || "Screenshot preview"}
    >
      <div
        className="relative w-full max-w-[1280px] flex flex-col items-center gap-3"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          type="button"
          onClick={onClose}
          aria-label="Close preview"
          className="self-end inline-flex items-center justify-center w-10 h-10 rounded-full border cursor-pointer transition-colors"
          style={{
            backgroundColor: "rgba(18, 24, 36, 0.9)",
            borderColor: "rgba(255, 255, 255, 0.18)",
            color: "#f2f5fa",
          }}
        >
          <X className="w-5 h-5" />
        </button>

        <div className="w-full rounded-2xl overflow-hidden border border-white/15 shadow-2xl bg-[#0d121c]">
          <img
            src={src}
            alt={caption || "WinLock 2x Retina screenshot"}
            className="w-full h-auto max-h-[80vh] object-contain mx-auto"
          />
        </div>

        {caption && (
          <p className="text-sm text-center text-[#c7d3e6] max-w-2xl">
            {caption}
          </p>
        )}
      </div>
    </div>
  );
};

export const ZoomableScreenshot: React.FC<{
  src: string;
  alt: string;
  caption?: string;
  onZoom: (src: string, caption?: string) => void;
  className?: string;
}> = ({ src, alt, caption, onZoom, className = "" }) => (
  <button
    type="button"
    onClick={() => onZoom(src, caption || alt)}
    className={`group relative block w-full text-start retina-frame cursor-zoom-in ${className}`}
    aria-label={`Zoom screenshot: ${alt}`}
  >
    <img src={src} alt={alt} loading="lazy" />
    <span
      className="pointer-events-none absolute bottom-3 end-3 inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-semibold opacity-0 group-hover:opacity-100 transition-opacity"
      style={{
        backgroundColor: "rgba(7, 10, 16, 0.84)",
        color: "#f2f5fa",
        border: "1px solid rgba(255, 255, 255, 0.16)",
      }}
    >
      <ZoomIn className="w-3.5 h-3.5" />
      <span>2x Retina</span>
    </span>
  </button>
);
