import { FileText } from "lucide-react";

import LogViewerModal from "@/components/LogViewerModal";
import { useTranslation } from "@/i18n";

/** 桌面端运行日志与诊断控制台（一级工作区，复用 LogViewerModal 全部分类增量引擎） */
export default function LogsPage() {
  const { t } = useTranslation();

  return (
    <div className="flex-1 flex flex-col gap-3.5 min-h-0">
      <div className="flex items-center gap-2.5 shrink-0">
        <span className="p-2 rounded-xl bg-accent/12 text-accent shrink-0">
          <FileText size={18} />
        </span>
        <div className="min-w-0">
          <h1 className="text-xl font-bold tracking-tight text-text">{t("nav.logs")}</h1>
          <p className="text-xs text-text-muted mt-0.5 truncate">
            {t("desktop.logs.pageSubtitle")}
          </p>
        </div>
      </div>

      <LogViewerModal open inline onClose={() => undefined} />
    </div>
  );
}
