import { useEffect, useState, type MouseEvent } from "react";
import { useNavigate } from "react-router-dom";
import {
  Globe,
  Loader2,
  Maximize2,
  Minus,
  Power,
  Shield,
  Sliders,
  Wifi,
  X,
} from "lucide-react";
import { invoke } from "@tauri-apps/api/core";
import clsx from "clsx";

import { setOutboundMode, startCore, stopCore } from "@/api/ipc";
import { toast } from "@/components/ui/Toast";
import { translateBackendMessage, useTranslation } from "@/i18n";
import { isDesktop, isMacOS } from "@/pro/gating";
import { useCoreStore, type OutboundMode } from "@/stores/core";
import { formatUptime } from "@/utils/format";

const OUTBOUND_MODES: Array<{ key: OutboundMode; labelKey: string; icon: typeof Sliders }> = [
  { key: "rule", labelKey: "outbound.rule", icon: Sliders },
  { key: "global", labelKey: "outbound.global", icon: Globe },
  { key: "direct", labelKey: "outbound.direct", icon: Power },
];

/// 桌面端融合式商业标题栏（44px，移动端 / iPadOS 恒返回 null，零影响）：
/// - macOS：左侧红/黄/绿原生交通灯（支持最大化缩放 + 双击缩放）、中央全局出站模式切换、
///   右侧接入模式状态胶囊与全局一键启停按钮（任意页面 1 秒操作，不必切回仪表盘）
/// - Windows / Linux：同步融合工具栏 + 右侧窗口控制按钮
export default function TitleBar() {
  const { t, resolved: lang } = useTranslation();
  const navigate = useNavigate();

  const status = useCoreStore((s) => s.status);
  const mode = useCoreStore((s) => s.mode);
  const outboundMode = useCoreStore((s) => s.outboundMode);
  const mixedPort = useCoreStore((s) => s.settings.mixedPort);
  const startedAtMs = useCoreStore((s) => s.startedAtMs);
  const uptimeSecs = useCoreStore((s) => s.uptimeSecs);

  const [modeBusy, setModeBusy] = useState(false);
  const [toggleBusy, setToggleBusy] = useState(false);
  const [tick, setTick] = useState(0);

  const running = status === "running";
  const starting = status === "starting" || status === "stopping";

  useEffect(() => {
    if (!running || !isDesktop()) return;
    const id = window.setInterval(() => setTick((n) => n + 1), 1000);
    return () => window.clearInterval(id);
  }, [running]);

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
  const onDoubleClickDrag = (e: MouseEvent<HTMLDivElement>) => {
    if (e.target === e.currentTarget) {
      ctrl("toggle_maximize");
    }
  };

  // 实时连接时长（tick 触发每秒刷新，依赖 startedAtMs 无漂移）
  void tick;
  const displayUptime =
    running && startedAtMs
      ? Math.max(0, Math.floor((Date.now() - startedAtMs) / 1000))
      : uptimeSecs;

  const switchOutbound = async (next: OutboundMode) => {
    if (modeBusy || next === outboundMode) return;
    const prev = outboundMode;
    useCoreStore.getState().setOutboundMode(next);
    setModeBusy(true);
    try {
      await setOutboundMode(next);
    } catch (e) {
      useCoreStore.getState().setOutboundMode(prev);
      toast.error(
        t("toast.outboundFailed", {
          error: translateBackendMessage(String(e), lang),
        }),
      );
    } finally {
      setModeBusy(false);
    }
  };

  const handleToggleCore = async () => {
    if (toggleBusy || starting) return;
    setToggleBusy(true);
    const store = useCoreStore.getState();
    try {
      if (running) {
        await stopCore();
        store.resetAnalytics();
        store.setStatus("stopped");
        store.setUptime(0);
        store.setStartedAtMs(null);
      } else {
        store.setStatus("starting");
        await startCore();
        store.resetAnalytics();
        store.setStatus("running");
      }
    } catch (e) {
      store.setStatus("error");
      toast.error(translateBackendMessage(String(e), lang));
    } finally {
      setToggleBusy(false);
    }
  };

  const stopProp = (e: MouseEvent) => e.stopPropagation();

  return (
    <div
      data-tauri-drag-region
      onMouseDown={onDragMouseDown}
      onDoubleClick={onDoubleClickDrag}
      className="flex h-11 shrink-0 items-center justify-between gap-3 bg-surface-card/95 backdrop-blur-md px-3.5 border-b border-border select-none"
    >
      {/* 左侧：macOS 红/黄/绿交通灯 或 非 macOS 品牌名 */}
      <div className="flex items-center gap-3 min-w-[140px]" data-tauri-drag-region>
        {mac ? (
          <div className="group/lights flex items-center gap-2" onMouseDown={stopProp}>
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
            <button
              type="button"
              onClick={() => ctrl("toggle_maximize")}
              title={t("titlebar.zoom")}
              aria-label={t("titlebar.zoom")}
              className="flex h-3 w-3 items-center justify-center rounded-full bg-[#27C93F] ring-1 ring-black/15 transition-all hover:brightness-95 active:brightness-90"
            >
              <span className="text-[9px] font-bold leading-none text-black/70 opacity-0 transition-opacity group-hover/lights:opacity-100">
                +
              </span>
            </button>
          </div>
        ) : (
          <span
            data-tauri-drag-region
            className="pointer-events-none text-xs font-semibold tracking-wide text-text-muted"
          >
            Prism
          </span>
        )}
        {mac && (
          <span
            data-tauri-drag-region
            className="pointer-events-none text-[12px] font-semibold tracking-wide text-text-muted"
          >
            Prism
          </span>
        )}
      </div>

      {/* 中央：全局紧凑出站模式分段器（规则 / 全局 / 直连，任意页面 1 秒切换） */}
      <div
        onMouseDown={stopProp}
        className="flex items-center rounded-lg border border-border bg-surface-hover/80 p-0.5"
      >
        {OUTBOUND_MODES.map(({ key, labelKey, icon: Icon }) => {
          const active = outboundMode === key;
          return (
            <button
              key={key}
              type="button"
              disabled={modeBusy}
              onClick={() => void switchOutbound(key)}
              className={clsx(
                "flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-md px-3 py-1 text-xs font-medium transition-all",
                active
                  ? "bg-accent text-white shadow-sm"
                  : "text-text-muted hover:text-text",
              )}
            >
              <Icon size={12} />
              <span>{t(labelKey)}</span>
            </button>
          );
        })}
      </div>

      {/* 右侧：接入模式胶囊 + 全局启停按钮 (+ 非 macOS 窗口控制) */}
      <div className="flex items-center gap-2" onMouseDown={stopProp}>
        <button
          type="button"
          onClick={() => navigate("/settings?focus=mode")}
          title={t("settings.mode")}
          className={clsx(
            "flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-colors",
            mode === "tun"
              ? "border-accent/30 bg-accent/10 text-accent hover:bg-accent/15"
              : "border-border bg-surface-hover/70 text-text-muted hover:text-text",
          )}
        >
          {mode === "tun" ? <Shield size={12} /> : <Wifi size={12} />}
          <span className="tabular-nums">
            {mode === "tun"
              ? t("settings.runMode.tun")
              : `${t("runMode.systemProxy")} :${mixedPort}`}
          </span>
        </button>

        <button
          type="button"
          disabled={toggleBusy || starting}
          onClick={() => void handleToggleCore()}
          className={clsx(
            "flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-lg px-3 py-1 text-xs font-semibold transition-all disabled:opacity-60",
            running
              ? "bg-emerald-500/12 text-emerald-500 border border-emerald-500/25 hover:bg-red-500/12 hover:text-red-500 hover:border-red-500/25"
              : "bg-accent text-white hover:brightness-105 shadow-sm",
          )}
        >
          {starting || toggleBusy ? (
            <Loader2 size={12} className="animate-spin" />
          ) : (
            <Power size={12} />
          )}
          {running ? (
            <span className="tabular-nums">
              {formatUptime(displayUptime)} · {t("action.stop")}
            </span>
          ) : starting ? (
            <span>{t("action.starting")}</span>
          ) : (
            <span>{t("action.start")}</span>
          )}
        </button>

        {!mac && (
          <div className="flex items-center gap-0.5 pl-1 border-l border-border">
            <button
              type="button"
              onClick={() => ctrl("minimize")}
              className="p-1.5 rounded-md hover:bg-surface-hover text-gray-400 hover:text-gray-200 transition-colors"
              title={t("titlebar.minimize")}
              aria-label={t("titlebar.minimize")}
            >
              <Minus size={13} />
            </button>
            <button
              type="button"
              onClick={() => ctrl("toggle_maximize")}
              className="p-1.5 rounded-md hover:bg-surface-hover text-gray-400 hover:text-gray-200 transition-colors"
              title={t("titlebar.zoom")}
              aria-label={t("titlebar.zoom")}
            >
              <Maximize2 size={12} />
            </button>
            <button
              type="button"
              onClick={() => ctrl("close")}
              className="p-1.5 rounded-md hover:bg-latency-bad/80 text-gray-400 hover:text-white transition-colors"
              title={t("titlebar.closeToTray")}
              aria-label={t("titlebar.closeToTray")}
            >
              <X size={13} />
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
