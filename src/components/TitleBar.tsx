import type { MouseEvent } from "react";
import { Minus, X } from "lucide-react";
import { invoke } from "@tauri-apps/api/core";

import { useTranslation } from "@/i18n";
import { isDesktop, isMacOS } from "@/pro/gating";

/// 桌面端专属无边框窗口标题栏（移动端 / iPadOS 恒返回 null，零影响）：
/// - macOS（x64 / arm64）：左上角原生红/黄/灰（固定尺寸）交通灯 + 全宽顶部拖拽区
/// - Windows / Linux：左侧品牌名 + 右上角最小化 / 隐藏到托盘按钮 + 全宽顶部拖拽区
export default function TitleBar() {
  const { t } = useTranslation();

  if (!isDesktop()) {
    return null;
  }

  const mac = isMacOS();
  const ctrl = (action: string) => {
    void invoke("app_window_control", { action }).catch(() => undefined);
  };
  const onDragMouseDown = (e: MouseEvent<HTMLDivElement>) => {
    if (e.button === 0 && e.target === e.currentTarget) {
      ctrl("start_dragging");
    }
  };

  if (mac) {
    return (
      <div
        data-tauri-drag-region
        onMouseDown={onDragMouseDown}
        className="flex h-9 shrink-0 items-center justify-between bg-surface-card/90 px-3.5 border-b border-border select-none"
      >
        {/* macOS 交通灯：红=隐藏到托盘，黄=最小化到程序坞，灰=固定窗口尺寸 */}
        <div className="group/lights flex items-center gap-2">
          <button
            type="button"
            onClick={() => ctrl("close")}
            title={t("titlebar.closeToTray")}
            aria-label={t("titlebar.closeToTray")}
            className="flex h-3 w-3 items-center justify-center rounded-full bg-[#FF5F56] ring-1 ring-black/15 transition-all hover:brightness-95 active:brightness-90"
          >
            <span className="text-[9px] font-bold leading-none text-black/70 opacity-0 transition-opacity group-hover/lights:opacity-100">
              ×
            </span>
          </button>
          <button
            type="button"
            onClick={() => ctrl("minimize")}
            title={t("titlebar.minimize")}
            aria-label={t("titlebar.minimize")}
            className="flex h-3 w-3 items-center justify-center rounded-full bg-[#FFBD2E] ring-1 ring-black/15 transition-all hover:brightness-95 active:brightness-90"
          >
            <span className="text-[9px] font-bold leading-none text-black/70 opacity-0 transition-opacity group-hover/lights:opacity-100">
              −
            </span>
          </button>
          <span
            aria-hidden="true"
            className="h-3 w-3 cursor-default rounded-full bg-gray-300/80 ring-1 ring-black/10 dark:bg-gray-600/60"
          />
        </div>

        <span
          data-tauri-drag-region
          className="pointer-events-none text-xs font-medium tracking-wide text-text-muted"
        >
          Prism
        </span>

        {/* 右侧对称占位，保持标题居中 */}
        <div className="w-12" data-tauri-drag-region />
      </div>
    );
  }

  return (
    <div
      data-tauri-drag-region
      onMouseDown={onDragMouseDown}
      className="flex h-9 shrink-0 items-center justify-between pl-4 pr-2 bg-surface-card/90 border-b border-border select-none"
    >
      <span
        data-tauri-drag-region
        className="pointer-events-none text-xs text-text-muted font-medium tracking-wide"
      >
        Prism
      </span>

      <div className="flex items-center gap-1">
        <button
          type="button"
          onClick={() => ctrl("minimize")}
          className="p-1.5 rounded-md hover:bg-surface-hover text-gray-400 hover:text-gray-200 transition-colors"
          title={t("titlebar.minimize")}
          aria-label={t("titlebar.minimize")}
        >
          <Minus size={14} />
        </button>
        <button
          type="button"
          onClick={() => ctrl("close")}
          className="p-1.5 rounded-md hover:bg-latency-bad/80 text-gray-400 hover:text-white transition-colors"
          title={t("titlebar.closeToTray")}
          aria-label={t("titlebar.closeToTray")}
        >
          <X size={14} />
        </button>
      </div>
    </div>
  );
}
