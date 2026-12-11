import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  Globe2,
  ListFilter,
  PieChart,
  Plus,
} from "lucide-react";

import {
  getCustomRules,
  getRules,
  getRuntimeSnapshot,
  saveCustomRules,
} from "@/api/ipc";
import AppBrandAvatar from "@/components/AppBrandAvatar";
import { toast } from "@/components/ui/Toast";
import { useTranslation } from "@/i18n";
import { isIpLiteral, useCoreStore } from "@/stores/core";
import { useProStore } from "@/stores/pro";
import { resolveAppBrand } from "@/utils/appBrand";
import { extractRootDomain, isIpHost } from "@/utils/domain";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";
import { formatBytes } from "@/utils/format";

interface Agg {
  count: number;
  down: number;
  up: number;
}

interface RuleItem {
  type: string;
  payload: string;
  proxy: string;
}

type RuleAction = "DIRECT" | "PROXY" | "REJECT";

/// 分析页：主机名 / 策略 / 规则聚合统计。
/// 聚合数据由后端在 kernel.rs + events.rs 中持续累积（store.analytics），
/// 切页与后台不丢；本页仅保留规则类型的本地查询。
export default function Analytics() {
  const { t, resolved: lang } = useTranslation();
  const proUnlocked = useProStore((s) => s.unlocked);
  const status = useCoreStore((s) => s.status);
  const analytics = useCoreStore((s) => s.analytics);
  const ipToDomain = useCoreStore((s) => s.ipToDomain);
  const domainToIp = useCoreStore((s) => s.domainToIp);
  const running = status === "running";
  // 【APP35 任务3】Top 主机名默认显示域名，可一键切换为 IP 聚合
  const [hostDisplayMode, setHostDisplayMode] = useState<"domain" | "ip">("domain");
  // 【APP49 任务4】Top 主机搜索（大小写不敏感）与「+规则」弹层
  const [hostQuery, setHostQuery] = useState("");
  const [ruleHost, setRuleHost] = useState<string | null>(null);

  // 复用 App.tsx 的全局 1000ms 运行时快照轮询（不再叠加第二套 1s 定时器），
  // 仅在进入分析页与回前台瞬间立即补拉一次，零延迟且避免双倍 IPC 负载。
  const analyticsBusyRef = useRef(false);
  useEffect(() => {
    if (!running) return;
    const tick = () => {
      if (document.visibilityState !== "visible" || analyticsBusyRef.current) return;
      analyticsBusyRef.current = true;
      getRuntimeSnapshot()
        .then((snap) => useCoreStore.getState().applyRuntimeSnapshot(snap))
        .catch(() => undefined)
        .finally(() => {
          analyticsBusyRef.current = false;
        });
    };
    const onVisible = () => {
      if (document.visibilityState === "visible") tick();
    };
    tick();
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [running]);

  // 内核聚合按 key 归类，部分 key 为后端占位（未知/其他）——按语言归一显示
  const mapKey = (k: string) =>
    k === "未知" ? t("common.unknown") : k === "其他" ? t("analytics.other") : k;

  const ruleTop: [string, Agg][] = analytics.rules as [string, Agg][];

  // 【APP51 任务3】三色分流占比：后端已按连接 chains 归类并做总量差额兜底，
  // 前端直接消费累计字节（proxy / direct / lan），不再从 outbounds 推测。
  const share = useMemo(() => {
    let proxy = analytics.proxyBytes ?? 0;
    let direct = analytics.directBytes ?? 0;
    let goLan = analytics.lanBytes ?? 0;
    // 兜底：后端尚未上报分类字节时，按 outbounds 首跳粗略归属（只在极早期生效）
    if (proxy + direct + goLan === 0) {
      for (const [key, agg] of analytics.outbounds) {
        const total = agg.down + agg.up;
        const lower = key.toLowerCase();
        if (lower.startsWith("go-lan")) goLan += total;
        else if (lower.includes("direct")) direct += total;
        else proxy += total;
      }
    }
    const total = proxy + direct + goLan;
    return [
      { key: "analytics.shareProxy", value: proxy, color: "#007AFF" },
      { key: "analytics.shareDirect", value: direct, color: "#24B414" },
      { key: "analytics.shareGoLan", value: goLan, color: "#EA7117" },
    ].map((s) => ({ ...s, pct: total > 0 ? (s.value / total) * 100 : 0 }));
  }, [analytics.proxyBytes, analytics.directBytes, analytics.lanBytes, analytics.outbounds]);

  // 【APP39 任务3】后端已分别维护「域名」与「IP」两套独立聚合：
  // - 域名视图：analytics.domains（只含有效域名，副标题显示关联 IP）
  // - IP 视图：analytics.ips（只含纯 IP，绝不混入域名）
  // 这样点击切换按钮时列表内容会在两种视图间发生显著变化，
  // 不再出现「切了没反应」（旧版 host 字段同时存 IP 导致两视图相同）。
  const mapLegacyRows = (): [string, Agg, string?][] => {
    const hostRows = analytics.hosts.map(([key, agg]) => {
      const keyIsIp = isIpLiteral(key);
      if (keyIsIp) {
        return { domain: ipToDomain[key] ?? key, ip: key, agg } as HostRow;
      }
      return { domain: key, ip: domainToIp[key] ?? "", agg } as HostRow;
    });
    const groupedHosts = new Map<string, { key: string; sub?: string; agg: Agg }>();
    for (const row of hostRows) {
      const groupKey = hostDisplayMode === "ip" ? row.ip || row.domain : row.domain;
      const sub =
        hostDisplayMode === "domain"
          ? row.ip && row.ip !== row.domain
            ? row.ip
            : undefined
          : row.domain !== groupKey
            ? row.domain
            : undefined;
      const prev = groupedHosts.get(groupKey);
      if (prev) {
        prev.agg = {
          count: prev.agg.count + row.agg.count,
          up: prev.agg.up + row.agg.up,
          down: prev.agg.down + row.agg.down,
        };
      } else {
        groupedHosts.set(groupKey, { key: groupKey, sub, agg: row.agg });
      }
    }
    return [...groupedHosts.values()]
      .sort((a, b) => b.agg.down + b.agg.up - (a.agg.down + a.agg.up))
      .slice(0, 12)
      .map(({ key, sub, agg }) => [key, agg, sub] as [string, Agg, string?]);
  };

  const hostTop: [string, Agg, string?][] = (() => {
    const rows = hostDisplayMode === "ip" ? analytics.ips : analytics.domains;
    if (!rows || rows.length === 0) return mapLegacyRows();
    return rows
      .slice()
      .sort((a, b) => b[1].down + b[1].up - (a[1].down + a[1].up))
      .slice(0, 12)
      .map(([key, agg]) => {
        const sub =
          hostDisplayMode === "ip"
            ? ipToDomain[key] || undefined
            : domainToIp[key] || undefined;
        return [key, agg, sub] as [string, Agg, string?];
      });
  })();

  // 【APP49 任务4】搜索过滤（大小写不敏感，同时匹配主标题与副标题）
  const filteredHostTop = useMemo(() => {
    const q = hostQuery.trim().toLowerCase();
    if (!q) return hostTop;
    return hostTop.filter(
      ([key, , sub]) =>
        key.toLowerCase().includes(q) || (sub ?? "").toLowerCase().includes(q),
    );
  }, [hostTop, hostQuery]);

  // 规则统计：内核规则全集按类型计数（非实时统计，独立查询）
  const [ruleTypes, setRuleTypes] = useState<[string, number][]>([]);
  useEffect(() => {
    if (!running) {
      setRuleTypes([]);
      return;
    }
    getRules()
      .then((data) => {
        const rules = (data as { rules?: RuleItem[] }).rules ?? [];
        const byType = new Map<string, number>();
        for (const r of rules) byType.set(r.type, (byType.get(r.type) ?? 0) + 1);
        setRuleTypes([...byType.entries()].sort((a, b) => b[1] - a[1]));
      })
      .catch(() => setRuleTypes([]));
  }, [running]);

  // 【APP49 任务4】快捷规则：域名折算根域用 DOMAIN-SUFFIX，IP 用 IP-CIDR 精确匹配
  const applyQuickRule = async (action: RuleAction) => {
    const host = ruleHost;
    if (!host) return;
    const isIp = isIpHost(host);
    const target = isIp ? host : extractRootDomain(host);
    const rule = isIp
      ? `IP-CIDR,${target}${host.includes(":") ? "/128" : "/32"},${action}`
      : `DOMAIN-SUFFIX,${target},${action}`;
    try {
      const existing = await getCustomRules();
      if (!existing.includes(rule)) await saveCustomRules([...existing, rule]);
      toast.success(t("analytics.ruleAdded", { rule }));
      setRuleHost(null);
    } catch (e) {
      console.error("quick rule failed:", e);
      toast.error(sanitizeUiErrorText(e, lang));
    }
  };

  return (
    <div className="min-w-0 max-w-full space-y-3.5">
      <div className="flex items-center justify-between gap-3">
        <h1 className="text-[20px] md:text-[22px] leading-tight font-bold tracking-tight">{t("analytics.title")}</h1>
        <div className="flex items-center gap-3">
          {!running && (
            <span className="text-xs text-gray-500">{t("analytics.coreNotRunningHint")}</span>
          )}
        </div>
      </div>

      {/* 【APP51 任务3】分流占比堆叠条（唯一的分流视图，三色三行） */}
      <div className="prism-card card-sheen rounded-2xl p-3.5 sm:p-4">
        <h2 className="text-[15px] sm:text-[16px] font-bold tracking-tight mb-2.5 flex items-center gap-2">
          <PieChart size={16} className="text-surge-green" />
          {t("analytics.shareTitle")}
        </h2>
        {share.every((s) => s.value === 0) ? (
          <div className="py-3 text-center text-xs sm:text-sm text-gray-500">{t("analytics.shareEmpty")}</div>
        ) : (
          <>
            <div className="flex h-6 w-full overflow-hidden rounded-lg bg-glass">
              {share.map((s) =>
                s.pct > 0 ? (
                  <div
                    key={s.key}
                    className="flex items-center justify-center overflow-hidden whitespace-nowrap text-[11px] font-medium text-white transition-all duration-300 ease-out"
                    style={{ width: `${s.pct}%`, backgroundColor: s.color }}
                    title={`${t(s.key)} ${s.pct.toFixed(1)}%`}
                  >
                    {s.pct >= 12 ? `${t(s.key)} ${s.pct.toFixed(0)}%` : null}
                  </div>
                ) : null,
              )}
            </div>
            <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-gray-400">
              {share.map((s) => (
                <div key={s.key} className="flex items-center gap-1.5">
                  <span
                    className="inline-block h-2 w-2 rounded-full"
                    style={{ backgroundColor: s.color }}
                  />
                  {t(s.key)} {s.pct.toFixed(1)}% · {formatBytes(s.value)}
                </div>
              ))}
            </div>
          </>
        )}
      </div>

      {/* 聚合统计：实时曲线在仪表盘，本页专注聚合 */}
      <div className="grid grid-cols-1 gap-3.5">
        {/* Top 主机名 */}
        <AggCard
          icon={<Globe2 size={17} className="text-surge-orange" />}
          title={t("analytics.hostsTitle")}
          rows={filteredHostTop}
          empty={t("analytics.emptyConnections")}
          mapLabel={mapKey}
          showBrandIcons
          toolbar={
            <input
              value={hostQuery}
              onChange={(e) => setHostQuery(e.target.value)}
              placeholder={t("analytics.searchPlaceholder")}
              className="w-full rounded-xl bg-surface-elevated/80 border border-border px-3 py-2 text-xs text-text placeholder:text-gray-500 focus:border-accent focus:outline-none transition-colors"
            />
          }
          onAddRule={proUnlocked ? (k) => setRuleHost(k) : undefined}
          headerExtra={
            <div className="relative grid shrink-0 grid-cols-2 rounded-xl bg-surface-elevated p-0.5 border border-border text-[11px] select-none">
              <span
                aria-hidden="true"
                className="seg-thumb pointer-events-none absolute top-0.5 bottom-0.5 left-0.5 rounded-lg bg-accent shadow-sm"
                style={{
                  width: "calc((100% - 4px) / 2)",
                  transform: `translate3d(${hostDisplayMode === "ip" ? "100%" : "0%"}, 0, 0)`,
                }}
              />
              <button
                type="button"
                onClick={() => setHostDisplayMode("domain")}
                className={`relative z-10 whitespace-nowrap px-2.5 py-0.5 rounded-lg font-medium transition-colors duration-200 ${
                  hostDisplayMode === "domain"
                    ? "text-white"
                    : "text-text-muted hover:text-text"
                }`}
              >
                {t("analytics.displayDomain")}
              </button>
              <button
                type="button"
                onClick={() => setHostDisplayMode("ip")}
                className={`relative z-10 whitespace-nowrap px-2.5 py-0.5 rounded-lg font-medium transition-colors duration-200 ${
                  hostDisplayMode === "ip"
                    ? "text-white"
                    : "text-text-muted hover:text-text"
                }`}
              >
                {t("analytics.displayIp")}
              </button>
            </div>
          }
        />
      </div>

      {/* 规则统计 */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3.5">
        <div className="prism-card card-sheen rounded-2xl p-3.5 sm:p-4">
          <h2 className="text-[15px] sm:text-[16px] font-bold tracking-tight mb-2.5 flex items-center gap-2">
            <ListFilter size={16} className="text-surge-blue" />
            {t("analytics.ruleTypesTitle")}
          </h2>
          {ruleTypes.length === 0 ? (
            <div className="py-4 text-center text-xs sm:text-sm text-gray-500">
              {running ? t("analytics.emptyRules") : t("analytics.coreNotRunning")}
            </div>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {ruleTypes.map(([type, n]) => (
                <span
                  key={type}
                  className="px-2.5 py-1 rounded-lg bg-surface-hover text-xs text-gray-300"
                >
                  {type} <span className="text-accent font-medium">{n}</span>
                </span>
              ))}
            </div>
          )}
        </div>
        <AggCard
          icon={<ListFilter size={17} className="text-surge-purple" />}
          title={t("analytics.ruleHitsTitle")}
          rows={ruleTop}
          empty={t("analytics.emptyHits")}
          mapLabel={mapKey}
        />
      </div>

      {/* 【APP49 任务4】快捷规则弹层：直连 / 代理 / 拦截（仅 Pro 展示，走 Portal 挂载至 body 杜绝裁剪） */}
      {ruleHost &&
        proUnlocked &&
        createPortal(
          <div
            className="modal-overlay fixed inset-0 z-[90] flex items-center justify-center bg-black/50 backdrop-blur-sm"
            onClick={() => setRuleHost(null)}
          >
            <div
              className="animate-modal-in max-h-full w-full max-w-xs overflow-y-auto scroll-touch rounded-2xl border border-border bg-surface-card p-4 shadow-xl"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="mb-3 text-sm font-medium">
                {t("analytics.addRuleTitle", { host: ruleHost })}
              </div>
              <div className="space-y-2">
                {(
                  [
                    ["DIRECT", "analytics.ruleDirect"],
                    ["PROXY", "analytics.ruleProxy"],
                    ["REJECT", "analytics.ruleReject"],
                  ] as const
                ).map(([action, key], i) => (
                  <button
                    key={action}
                    type="button"
                    onClick={() => void applyQuickRule(action)}
                    className={`w-full rounded-lg px-3 py-2 text-left text-sm transition-colors ${
                      i === 0
                        ? "bg-accent/15 text-accent hover:bg-accent/25"
                        : "bg-surface-hover text-gray-200 hover:bg-accent/20 hover:text-accent"
                    }`}
                  >
                    {t(key)}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => setRuleHost(null)}
                className="mt-3 w-full rounded-lg bg-surface-card py-1.5 text-xs text-gray-400 hover:text-gray-200"
              >
                {t("common.cancel")}
              </button>
            </div>
          </div>,
          document.body,
        )}
    </div>
  );
}

interface HostRow {
  domain: string;
  ip: string;
  agg: Agg;
}

function AggCard({
  icon,
  title,
  rows,
  empty,
  headerExtra,
  toolbar,
  mapLabel,
  showBrandIcons,
  onAddRule,
}: {
  icon: React.ReactNode;
  title: string;
  rows: [string, Agg, string?][];
  empty: string;
  headerExtra?: React.ReactNode;
  toolbar?: React.ReactNode;
  mapLabel?: (key: string) => string;
  showBrandIcons?: boolean;
  onAddRule?: (host: string) => void;
}) {
  const { t, resolved } = useTranslation();
  const max = rows.reduce((m, [, a]) => Math.max(m, a.down + a.up), 1);
  return (
    <div className="prism-card card-sheen rounded-2xl p-3.5 sm:p-4">
      <div className="mb-2.5 flex items-center justify-between gap-3">
        <h2 className="text-[15px] sm:text-[16px] font-bold tracking-tight flex items-center gap-2">
          {icon}
          {title}
        </h2>
        {headerExtra}
      </div>
      {toolbar ? <div className="mb-2.5">{toolbar}</div> : null}
      {rows.length === 0 ? (
        <div className="py-4 text-center text-xs sm:text-sm text-gray-500">{empty}</div>
      ) : (
        <div className="space-y-2.5">
          {rows.map(([key, a, sub]) => {
            const total = a.down + a.up;
            const pct = Math.max((total / max) * 100, 2);
            const label = mapLabel ? mapLabel(key) : key;
            const brand = showBrandIcons
              ? resolveAppBrand({
                  host: isIpLiteral(key) && sub ? sub : key,
                  destinationIP: isIpLiteral(key) ? key : sub,
                })
              : null;
            return (
              <div key={key} className="flex items-center gap-2.5">
                {brand && <AppBrandAvatar brand={brand} size="sm" />}
                <div className="min-w-0 flex-1">
                  <div className="mb-1 flex items-center justify-between gap-2 text-xs">
                    <span className="min-w-0 truncate text-gray-200 font-medium" title={label}>
                      {brand?.recognized
                        ? `${resolved === "zh" ? brand.nameZh : brand.nameEn}`
                        : label}
                      {brand?.recognized && label !== brand.nameEn && label !== brand.nameZh ? (
                        <span className="ml-1.5 font-mono text-[11px] font-normal text-gray-500">
                          {label}
                        </span>
                      ) : sub ? (
                        <span className="ml-1.5 font-mono text-[11px] font-normal text-gray-500">
                          {sub}
                        </span>
                      ) : null}
                    </span>
                    <div className="flex shrink-0 items-center gap-2">
                      <span className="pl-1 text-gray-500 font-mono text-[11px] tabular-nums">
                        {t("analytics.hitsCount", { count: a.count })} · {formatBytes(total)}
                      </span>
                      {onAddRule ? (
                        <button
                          type="button"
                          onClick={() => onAddRule(key)}
                          title={t("analytics.addRule")}
                          className="pressable inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap rounded-lg border border-border bg-surface-elevated/60 px-2 py-0.5 text-[10px] font-medium text-text-muted transition-colors hover:border-accent hover:text-accent"
                        >
                          <Plus size={10} />
                          {t("analytics.addRule")}
                        </button>
                      ) : null}
                    </div>
                  </div>
                  <div className="relative h-1.5 rounded-full bg-surface-elevated overflow-hidden">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-accent/60 via-accent/85 to-accent transition-[width] duration-500 ease-out"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
