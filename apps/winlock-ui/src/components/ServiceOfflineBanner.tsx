import React from "react";
import { RefreshCw } from "lucide-react";
import { usePreferences } from "../i18n";
import { FluentInfoBar } from "./fluent";

interface ServiceOfflineBannerProps {
  onRetry: () => void;
}

export const ServiceOfflineBanner: React.FC<ServiceOfflineBannerProps> = ({
  onRetry,
}) => {
  const { t } = usePreferences();

  return (
    <FluentInfoBar
      severity="warning"
      title={t.serviceBanner.title}
      message={t.serviceBanner.description}
      action={
        <button
          type="button"
          onClick={onRetry}
          className="wl-btn-secondary wl-transition px-3 py-1 text-[12.5px] inline-flex items-center gap-1.5 cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>{t.serviceBanner.retryConnection}</span>
        </button>
      }
    />
  );
};
