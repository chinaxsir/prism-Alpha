import { useEffect, useRef, useState } from "react";
import { Sliders, Globe, Power } from "lucide-react";
import clsx from "clsx";

import { setOutboundMode } from "@/api/ipc";
import { useCoreStore, type OutboundMode } from "@/stores/core";
import { toast } from "@/components/ui/Toast";
import { useTranslation } from "@/i18n";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";

const MODES: { key: OutboundMode; labelKey: string; Icon: typeof Globe }[] = [
  { key: "rule", labelKey: "outbound.rule", Icon: Sliders },
  { key: "global", labelKey: "outbound.global", Icon: Globe },
  { key: "direct", labelKey: "outbound.direct", Icon: Power },
];

/**
 * 出站模式快捷切换条（仪表盘 / 节点页共用）。
 * - 切换成功保持静默（仅滑块与高亮色即时响应，不弹打扰式 Toast）；
 * - 失败时自动回滚至切换前模式并提示友好错误；
 * - 使用请求序号 latest-wins 并发守卫，支持用户连续快切而不锁死按钮。
 */
export default function OutboundModeSwitch() {
  const { t, resolved: lang } = useTranslation();
  const mode = useCoreStore((s) => s.outboundMode);
  const setStoreMode = useCoreStore((s) => s.setOutboundMode);
  const reqSeqRef = useRef(0);
  const settledModeRef = useRef<OutboundMode>(mode);
  const [animReady, setAnimReady] = useState(false);

  useEffect(() => {
    const raf = requestAnimationFrame(() => setAnimReady(true));
    return () => cancelAnimationFrame(raf);
  }, []);

  useEffect(() => {
    if (reqSeqRef.current === 0) {
      settledModeRef.current = mode;
    }
  }, [mode]);

  const activeIndex = Math.max(
    0,
    MODES.findIndex((m) => m.key === mode),
  );

  const choose = async (key: OutboundMode) => {
    if (key === mode) return;
    const seq = ++reqSeqRef.current;
    const rollbackTo = settledModeRef.current;
    setStoreMode(key);
    try {
      await setOutboundMode(key);
      if (seq === reqSeqRef.current) {
        settledModeRef.current = key;
      }
    } catch (e) {
      if (seq === reqSeqRef.current) {
        setStoreMode(rollbackTo);
        toast.error(t("toast.outboundFailed", { error: sanitizeUiErrorText(e, lang) }));
      }
    }
  };

  return (
    <div
      role="tablist"
      aria-label="Outbound mode"
      className="relative grid w-full grid-cols-3 rounded-[13px] border border-border/80 bg-surface-elevated p-1 shadow-inner select-none"
    >
      <span
        aria-hidden="true"
        className={clsx(
          "pointer-events-none absolute top-1 bottom-1 left-1 rounded-[10px] bg-accent shadow-sm",
          animReady && "seg-thumb",
        )}
        style={{
          width: "calc((100% - 8px) / 3)",
          transform: `translate3d(${activeIndex * 100}%, 0, 0)`,
        }}
      />
      {MODES.map(({ key, labelKey, Icon }) => {
        const active = mode === key;
        return (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => void choose(key)}
            className={clsx(
              "relative z-10 flex min-w-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-[10px] px-2.5 py-1.5 text-xs font-semibold transition-colors duration-200 active:scale-[0.98]",
              active ? "text-white" : "text-text-muted hover:text-text",
            )}
          >
            <Icon size={13} className="shrink-0" />
            <span className="truncate">{t(labelKey)}</span>
          </button>
        );
      })}
    </div>
  );
}
