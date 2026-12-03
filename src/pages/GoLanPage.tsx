import { Home, RefreshCw } from "lucide-react";

import { triggerGoLanHandshakes } from "@/api/ipc";
import GoLanModal from "@/components/GoLanModal";
import ProGate from "@/components/ProGate";
import { toast } from "@/components/ui/Toast";
import { translateBackendMessage, useTranslation } from "@/i18n";
import { Feature } from "@/pro/gating";
import { useCoreStore } from "@/stores/core";
import { useProStore } from "@/stores/pro";

/** 桌面端 Go Lan 独立一级工作区（复用 GoLanModal 全部已验证的 WireGuard + 智能组网能力） */
export default function GoLanPage() {
  const { t, resolved: lang } = useTranslation();
  const proUnlocked = useProStore((s) => s.unlocked);
  const running = useCoreStore((s) => s.status === "running");

  const handleWake = async () => {
    try {
      await triggerGoLanHandshakes();
      toast.success(t("desktop.dashboard.handshakeSent"));
    } catch (e) {
      toast.error(translateBackendMessage(String(e), lang));
    }
  };

  if (!proUnlocked) {
    return (
      <div className="space-y-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-text">{t("engine.goLan")}</h1>
          <p className="text-xs text-text-muted mt-0.5">{t("desktop.goLan.pageSubtitle")}</p>
        </div>
        <ProGate feature={Feature.GoLan}>
          <div />
        </ProGate>
      </div>
    );
  }

  return (
    <div className="flex-1 flex flex-col gap-3.5 min-h-0">
      <div className="flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <span className="p-2 rounded-xl bg-orange-500/12 text-surge-orange shrink-0">
            <Home size={18} />
          </span>
          <div className="min-w-0">
            <h1 className="text-xl font-bold tracking-tight text-text">{t("engine.goLan")}</h1>
            <p className="text-xs text-text-muted mt-0.5 truncate">
              {t("desktop.goLan.pageSubtitle")}
            </p>
          </div>
        </div>
        {running && (
          <button
            type="button"
            onClick={() => void handleWake()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface-card px-3 py-1.5 text-xs font-medium text-text hover:border-accent/40 hover:text-accent transition-colors shrink-0"
          >
            <RefreshCw size={12} />
            {t("desktop.dashboard.handshake")}
          </button>
        )}
      </div>

      <GoLanModal open inline onClose={() => undefined} />
    </div>
  );
}
