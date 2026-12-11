import { useEffect, useRef, useState, type MouseEvent } from "react";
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
/// - macOS：启用原生 decorations + titleBarStyle=Overlay（自带系统连续圆角、阴影与原生交通灯，
///   左侧预留交通灯占位避免重叠，支持拖拽与双击缩放），中央全局出站模式切换、
///   右侧接入模式状态胶囊与全局一键启停按钮（任意页面 1 秒操作，不必切回仪表盘）
/// - 其他桌面端：无边框融合工具栏 + 右侧窗口控制按钮
export default function TitleBar() {
  const { t, resolved: lang } = useTranslation();
  const navigate = useNavigate();

  const status = useCoreStore((s) => s.status);
  const mode = useCoreStore((s) => s.mode);
  const outboundMode = useCoreStore((s) => s.outboundMode);
  const mixedPort = useCoreStore((s) => s.settings.mixedPort);
  const startedAtMs = useCoreStore((s) => s.startedAtMs);
  const uptimeSecs = useCoreStore((s) => s.uptimeSecs);

  const modeSeqRef = useRef(0);
  const settledModeRef = useRef<OutboundMode>(outboundMode);
  const [animReady, setAnimReady] = useState(false);
  const [toggleBusy, setToggleBusy] = useState(false);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    const raf = requestAnimationFrame(() => setAnimReady(true));
    return () => cancelAnimationFrame(raf);
  }, []);

  useEffect(() => {
    if (modeSeqRef.current === 0) {
      settledModeRef.current = outboundMode;
    }
  }, [outboundMode]);

  const activeModeIdx = Math.max(
    0,
    OUTBOUND_MODES.findIndex((m) => m.key === outboundMode),
  );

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
    if (next === outboundMode) return;
    const seq = ++modeSeqRef.current;
    const rollbackTo = settledModeRef.current;
    useCoreStore.getState().setOutboundMode(next);
    try {
      await setOutboundMode(next);
      if (seq === modeSeqRef.current) {
        settledModeRef.current = next;
      }
    } catch (e) {
      if (seq === modeSeqRef.current) {
        useCoreStore.getState().setOutboundMode(rollbackTo);
        toast.error(
          t("toast.outboundFailed", {
            error: translateBackendMessage(String(e), lang),
          }),
        );
      }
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
      {/* 左侧：macOS 原生交通灯安全占位（避免与 Overlay 交通灯重叠）+ 品牌名 */}
      <div
        className="flex items-center gap-2 min-w-[148px]"
        data-tauri-drag-region
        onMouseDown={onDragMouseDown}
      >
        {mac && (
          <span
            aria-hidden="true"
            className="pointer-events-none block h-4 w-[66px] shrink-0"
          />
        )}
        <span
          data-tauri-drag-region
          className="pointer-events-none text-[12px] font-semibold tracking-wide text-text-muted"
        >
          Prism
        </span>
      </div>

      {/* 中央：全局紧凑出站模式分段器（静默切换 + GPU 弹簧滑块，支持连续快切） */}
      <div
        role="tablist"
        aria-label="Outbound mode"
        onMouseDown={stopProp}
        className="relative grid grid-cols-3 rounded-xl border border-border/80 bg-surface-elevated p-0.5 shadow-inner"
      >
        <span
          aria-hidden="true"
          className={clsx(
            "pointer-events-none absolute top-0.5 bottom-0.5 left-0.5 rounded-[9px] bg-accent shadow-sm",
            animReady && "seg-thumb",
          )}
          style={{
            width: "calc((100% - 4px) / 3)",
            transform: `translate3d(${activeModeIdx * 100}%, 0, 0)`,
          }}
        />
        {OUTBOUND_MODES.map(({ key, labelKey, icon: Icon }) => {
          const active = outboundMode === key;
          return (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => void switchOutbound(key)}
              className={clsx(
                "relative z-10 flex min-w-[70px] shrink-0 whitespace-nowrap items-center justify-center gap-1.5 rounded-[9px] px-3 py-1 text-xs font-semibold transition-colors duration-200 active:scale-[0.97]",
                active
                  ? "text-white"
                  : "text-text-muted hover:text-text",
              )}
            >
              <Icon size={12} className="shrink-0" />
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
            "pressable flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-xl px-3 py-1 text-xs font-semibold transition-all disabled:opacity-60",
            running
              ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400 border border-emerald-500/25 hover:bg-rose-500/12 hover:text-rose-600 dark:hover:text-rose-400 hover:border-rose-500/25"
              : "bg-accent text-white hover:bg-accent-hover shadow-sm",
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
