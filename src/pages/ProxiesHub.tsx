import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import clsx from "clsx";
import { Lock } from "lucide-react";

import Proxies from "./Proxies";
import Connections from "./Connections";
import Rules from "./Rules";
import GoCus from "./GoCus";
import { useTranslation } from "@/i18n";
import { isDesktop } from "@/pro/gating";
import { useProStore } from "@/stores/pro";

type TabKey = "nodes" | "connections" | "rules" | "goCus";

const TABS: Array<{
  key: TabKey;
  labelKey: string;
  /** 是否 Pro 专属（已激活后完整解锁） */
  pro?: boolean;
}> = [
  { key: "nodes", labelKey: "proxyHub.tab.nodes" },
  { key: "connections", labelKey: "proxyHub.tab.connections", pro: true },
  { key: "rules", labelKey: "proxyHub.tab.rules", pro: true },
  { key: "goCus", labelKey: "proxyHub.tab.goCus", pro: true },
];

/** 代理中心：节点 / 连接 / 规则 / Go Cus 四合一。
 *  【APP-4 任务3】未激活时 4 栏导航常驻、Pro 项置灰带锁并 disabled
 *  静默禁用（点击无任何反馈，不弹 Toast / 激活窗）；激活后正常切换。 */
export default function ProxiesHub() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const proUnlocked = useProStore((s) => s.unlocked);
  const [animReady, setAnimReady] = useState(false);

  useEffect(() => {
    const raf = requestAnimationFrame(() => setAnimReady(true));
    return () => cancelAnimationFrame(raf);
  }, []);

  const raw = params.get("tab");
  const rawTab = TABS.some((it) => it.key === raw) ? (raw as TabKey) : "nodes";
  const tab: TabKey =
    !proUnlocked && TABS.find((it) => it.key === rawTab)?.pro ? "nodes" : rawTab;
  const activeIdx = Math.max(
    0,
    TABS.findIndex((it) => it.key === tab),
  );

  // 桌面端已将「实时连接 / 分流规则 / Go Cus」提升为侧栏一级工作区，
  // 因此 /proxies 直接作为清爽的「节点与策略」工作区（若显式带 ?tab= 仍兼容展示对应子页）。
  if (isDesktop() && !raw) {
    return (
      <div className="min-w-0 max-w-full space-y-4">
        <h1 className="text-xl font-bold tracking-tight text-text">{t("nav.nodes")}</h1>
        <Proxies />
      </div>
    );
  }

  return (
    <div className="min-w-0 max-w-full space-y-3">
      <h1 className="text-[20px] md:text-[22px] leading-tight font-bold tracking-tight">{t("nav.proxies")}</h1>

      {/* 4 栏分段导航：GPU 弹簧滑块过渡，完整展示标签不溢出 */}
      <div
        role="tablist"
        className="relative grid w-full grid-cols-4 rounded-[14px] border border-border bg-surface-elevated p-1 shadow-inner select-none"
      >
        <span
          aria-hidden="true"
          className={clsx(
            "pointer-events-none absolute top-1 bottom-1 left-1 rounded-[11px] bg-surface-card shadow-sm ring-1 ring-border dark:bg-accent dark:ring-0",
            animReady && "seg-thumb",
          )}
          style={{
            width: "calc((100% - 8px) / 4)",
            transform: `translate3d(${activeIdx * 100}%, 0, 0)`,
          }}
        />
        {TABS.map((tabItem) => {
          const locked = !!tabItem.pro && !proUnlocked;
          const active = !locked && tab === tabItem.key;
          return (
            <button
              key={tabItem.key}
              type="button"
              role="tab"
              aria-selected={active}
              disabled={locked}
              onClick={() =>
                locked
                  ? undefined
                  : setParams(tabItem.key === "nodes" ? {} : { tab: tabItem.key })
              }
              className={clsx(
                "relative z-10 flex h-9 min-w-0 items-center justify-center gap-1 whitespace-nowrap rounded-[11px] px-1.5 py-1.5 text-[13px] font-semibold transition-colors duration-200",
                locked
                  ? "text-gray-500 opacity-50 cursor-not-allowed"
                  : active
                    ? "text-text dark:text-white"
                    : "text-gray-400 hover:text-gray-200",
              )}
            >
              <span className="truncate">{t(tabItem.labelKey)}</span>
              {locked && <Lock size={11} className="shrink-0" />}
            </button>
          );
        })}
      </div>

      <div key={tab} className="animate-view-in min-w-0 max-w-full">
        {tab === "nodes" && <Proxies />}
        {tab === "connections" && <Connections />}
        {tab === "rules" && <Rules />}
        {tab === "goCus" && <GoCus />}
      </div>
    </div>
  );
}
