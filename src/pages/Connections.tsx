import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import clsx from "clsx";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  ChevronDown,
  Copy,
  Database,
  Globe,
  Pause,
  Play,
  Plus,
  Search,
  ShieldBan,
  ShieldCheck,
  Trash2,
  WifiOff,
  X,
  XCircle,
} from "lucide-react";

import {
  closeAllConnections,
  closeConnection,
  getCustomRules,
  getRuntimeSnapshot,
  saveCustomRules,
} from "@/api/ipc";
import AppBrandAvatar from "@/components/AppBrandAvatar";
import ProGate from "@/components/ProGate";
import { toast } from "@/components/ui/Toast";
import { useAppVisible } from "@/hooks/useAppVisible";
import { useTranslation } from "@/i18n";
import { Feature } from "@/pro/gating";
import { useCoreStore, type ConnItem } from "@/stores/core";
import { useProStore } from "@/stores/pro";
import {
  classifyConnectionState,
  formatProcessLabel,
  resolveAppBrand,
  type ConnectionState,
} from "@/utils/appBrand";
import { extractRootDomain } from "@/utils/domain";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";
import { formatBytes, formatSpeed } from "@/utils/format";

type FilterKey = "all" | ConnectionState | "tcp" | "udp";

const STATE_BADGE_STYLE: Record<
  ConnectionState,
  { pill: string; dot: string; bar: string; labelKey: string }
> = {
  active: {
    pill: "bg-emerald-500/12 text-emerald-700 dark:text-emerald-400",
    dot: "bg-emerald-500",
    bar: "from-emerald-400 to-emerald-500",
    labelKey: "proxies.conn.state.active",
  },
  connecting: {
    pill: "bg-amber-500/12 text-amber-700 dark:text-amber-400",
    dot: "bg-amber-400 animate-pulse",
    bar: "from-amber-400 to-orange-400",
    labelKey: "proxies.conn.state.connecting",
  },
  rejected: {
    pill: "bg-rose-500/12 text-rose-700 dark:text-rose-400",
    dot: "bg-rose-500",
    bar: "from-rose-400 to-rose-500",
    labelKey: "proxies.conn.state.rejected",
  },
  closed: {
    pill: "bg-surface-hover text-gray-500 dark:text-gray-400",
    dot: "bg-zinc-400 dark:bg-zinc-500",
    bar: "from-zinc-300 to-zinc-400 dark:from-zinc-600 dark:to-zinc-500",
    labelKey: "proxies.conn.state.closed",
  },
};

function chainToneClass(chain: string, state: ConnectionState): string {
  const upper = chain.toUpperCase();
  if (state === "rejected" || upper.includes("REJECT") || upper.includes("BLOCK") || upper.includes("DROP")) {
    return "bg-rose-500/12 text-rose-700 dark:text-rose-400";
  }
  if (upper.includes("GO-LAN")) {
    return "bg-amber-500/12 text-amber-700 dark:text-amber-400";
  }
  if (upper === "DIRECT" || upper.endsWith("→ DIRECT")) {
    return "bg-emerald-500/12 text-emerald-700 dark:text-emerald-400";
  }
  return "bg-accent/12 text-accent";
}

function buildQuickRulePreview(host: string, action: "DIRECT" | "PROXY" | "REJECT"): string {
  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(":");
  const target = isIp ? host : extractRootDomain(host);
  return isIp
    ? `IP-CIDR,${target}${host.includes(":") ? "/128" : "/32"},${action}`
    : `DOMAIN-SUFFIX,${target},${action}`;
}

export default function Connections() {
  const { t, resolved } = useTranslation();
  const isZh = resolved === "zh";
  const connections = useCoreStore((s) => s.connections);
  const downSpeed = useCoreStore((s) => s.downSpeed);
  const upSpeed = useCoreStore((s) => s.upSpeed);
  const coreStatus = useCoreStore((s) => s.status);
  const proUnlocked = useProStore((s) => s.unlocked);
  const proReady = useProStore((s) => s.ready);
  const proStatus = useProStore((s) => s.entitlement.status);

  const [filter, setFilter] = useState<FilterKey>("all");
  const [query, setQuery] = useState("");
  const [paused, setPaused] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [ruleTarget, setRuleTarget] = useState<{ host: string; process?: string } | null>(null);

  const frozenRef = useRef<ConnItem[]>([]);
  const hiddenRef = useRef<Set<string>>(new Set());
  const terminatedRef = useRef<Set<string>>(new Set());
  const snapBusyRef = useRef(false);
  const [listRev, bumpListRev] = useState(0);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const appVisible = useAppVisible();

  // 进入页面立即补拉一次运行时快照，确保切换后即刻展现最新连接态
  useEffect(() => {
    if (!appVisible || coreStatus !== "running" || paused || !proUnlocked) return;
    if (snapBusyRef.current) return;
    snapBusyRef.current = true;
    getRuntimeSnapshot()
      .then((snap) => useCoreStore.getState().applyRuntimeSnapshot(snap))
      .catch(() => undefined)
      .finally(() => {
        snapBusyRef.current = false;
      });
  }, [appVisible, coreStatus, paused, proUnlocked]);

  // 前台每秒仅更新时钟读数，绝不触发全量品牌识别与连接筛选重算（滑动更跟手）
  useEffect(() => {
    if (!appVisible || paused) return;
    setNowMs(Date.now());
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [appVisible, paused]);

  const enriched = useMemo(() => {
    void listRev;
    const source = paused ? frozenRef.current : connections;
    return source
      .filter((c) => !hiddenRef.current.has(c.id))
      .map((conn) => {
        const state = classifyConnectionState(conn, terminatedRef.current.has(conn.id));
        const procLabel = formatProcessLabel(conn.process);
        const brand = resolveAppBrand({
          process: procLabel,
          host: conn.host,
          destinationIP: conn.destinationIP,
          destinationPort: conn.destinationPort,
          rulePayload: conn.rulePayload,
        });
        const displayName = isZh ? brand.nameZh : brand.nameEn;
        const category = isZh ? brand.categoryZh : brand.categoryEn;
        const chain = (conn.chains ?? []).slice().reverse().join(" → ") || "DIRECT";
        const network = (conn.network || "tcp").toLowerCase();
        const bytes = (conn.upload || 0) + (conn.download || 0);
        return { conn, state, procLabel, brand, displayName, category, chain, network, bytes };
      });
  }, [connections, paused, isZh, listRev]);

  const counts = useMemo(() => {
    const c = { all: 0, active: 0, connecting: 0, rejected: 0, closed: 0, tcp: 0, udp: 0 };
    for (const item of enriched) {
      c.all += 1;
      c[item.state] += 1;
      if (item.network === "udp") c.udp += 1;
      else c.tcp += 1;
    }
    return c;
  }, [enriched]);

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return enriched
      .filter((item) => {
        if (filter === "tcp" || filter === "udp") {
          if (item.network !== filter) return false;
        } else if (filter !== "all" && item.state !== filter) {
          return false;
        }
        if (!q) return true;
        const { conn, displayName, procLabel, chain, category } = item;
        return (
          displayName.toLowerCase().includes(q) ||
          (conn.host || "").toLowerCase().includes(q) ||
          (conn.destinationIP || "").toLowerCase().includes(q) ||
          procLabel.toLowerCase().includes(q) ||
          (conn.rule || "").toLowerCase().includes(q) ||
          (conn.rulePayload || "").toLowerCase().includes(q) ||
          chain.toLowerCase().includes(q) ||
          category.toLowerCase().includes(q)
        );
      })
      .slice(0, 150);
  }, [enriched, filter, query]);

  const maxRowBytes = useMemo(
    () => rows.reduce((m, r) => Math.max(m, r.bytes), 1),
    [rows],
  );

  const totals = useMemo(() => {
    let up = 0;
    let down = 0;
    for (const c of connections) {
      up += c.upload;
      down += c.download;
    }
    return { up, down };
  }, [connections]);

  const fmtTime = (start?: string) => {
    if (!start) return "—";
    const d = new Date(start);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleTimeString(isZh ? "zh-CN" : "en-US", { hour12: false });
  };

  const fmtDuration = (start?: string) => {
    if (!start) return "—";
    const ms = nowMs - new Date(start).getTime();
    if (!Number.isFinite(ms) || ms < 0) return "0:00";
    const s = Math.floor(ms / 1000);
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    return h > 0
      ? `${h}:${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}`
      : `${m}:${String(sec).padStart(2, "0")}`;
  };

  const copyTarget = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      toast.success(t("proxies.conn.copied"));
    } catch {
      toast.error(t("proxies.conn.copyFailed"));
    }
  };

  const togglePause = () => {
    if (!paused) frozenRef.current = connections;
    setPaused((p) => !p);
  };

  const clearList = () => {
    for (const c of connections) hiddenRef.current.add(c.id);
    frozenRef.current = [];
    setExpandedId(null);
    setPaused(false);
    bumpListRev((n) => n + 1);
  };

  const handleClose = async (id: string) => {
    try {
      await closeConnection(id);
      // 保留在列表中并即时切换为「已终止」，用户可直观确认已断开
      terminatedRef.current.add(id);
      toast.success(t("proxies.conn.closedOne"));
      bumpListRev((n) => n + 1);
    } catch (e) {
      console.error("close connection failed:", e);
      toast.error(sanitizeUiErrorText(e, resolved));
    }
  };

  const handleCloseAll = async () => {
    try {
      for (const c of connections) {
        if (c.active) terminatedRef.current.add(c.id);
      }
      await closeAllConnections();
      toast.success(t("proxies.conn.allClosed"));
      bumpListRev((n) => n + 1);
    } catch (e) {
      console.error("close all connections failed:", e);
      toast.error(sanitizeUiErrorText(e, resolved));
    }
  };

  const applyQuickRule = async (action: "DIRECT" | "PROXY" | "REJECT") => {
    if (!ruleTarget) return;
    const rule = buildQuickRulePreview(ruleTarget.host, action);
    try {
      const existing = await getCustomRules();
      if (!existing.includes(rule)) {
        await saveCustomRules([...existing, rule]);
      }
      toast.success(t("proxies.conn.ruleAdded", { rule }));
      setRuleTarget(null);
    } catch (e) {
      console.error("quick rule failed:", e);
      toast.error(sanitizeUiErrorText(e, resolved));
    }
  };

  if (proReady && !proUnlocked) {
    const expired = proStatus === "expired";
    return (
      <ProGate
        feature={Feature.Connections}
        title={t(expired ? "pro.conn.expiredTitle" : "pro.conn.lockedTitle")}
        description={t("pro.conn.lockedDesc")}
      >
        {null}
      </ProGate>
    );
  }

  const filterChips: Array<{ key: FilterKey; label: string; count: number; dot?: string }> = [
    { key: "all", label: t("common.all"), count: counts.all },
    { key: "active", label: t("proxies.conn.state.active"), count: counts.active, dot: "bg-emerald-500" },
    { key: "connecting", label: t("proxies.conn.state.connecting"), count: counts.connecting, dot: "bg-amber-400" },
    { key: "rejected", label: t("proxies.conn.state.rejected"), count: counts.rejected, dot: "bg-rose-500" },
    { key: "closed", label: t("proxies.conn.state.closed"), count: counts.closed, dot: "bg-zinc-400" },
    { key: "tcp", label: t("proxies.conn.tcp"), count: counts.tcp },
    { key: "udp", label: t("proxies.conn.udp"), count: counts.udp },
  ];

  const ruleBrand = ruleTarget
    ? resolveAppBrand({ host: ruleTarget.host, process: ruleTarget.process })
    : null;

  return (
    <div className="min-w-0 max-w-full space-y-4">
      {/* 顶部实时遥测卡片 */}
      <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-4">
        <TelemetryCard
          icon={<ArrowDown size={14} />}
          iconBg="bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
          label={t("proxies.conn.statDownSpeed")}
          value={formatSpeed(downSpeed)}
          sub={`↓ ${formatBytes(totals.down)}`}
          tone="text-emerald-600 dark:text-emerald-400"
        />
        <TelemetryCard
          icon={<ArrowUp size={14} />}
          iconBg="bg-sky-500/12 text-sky-600 dark:text-sky-400"
          label={t("proxies.conn.statUpSpeed")}
          value={formatSpeed(upSpeed)}
          sub={`↑ ${formatBytes(totals.up)}`}
          tone="text-sky-600 dark:text-sky-400"
        />
        <TelemetryCard
          icon={<Database size={14} />}
          iconBg="bg-violet-500/12 text-violet-600 dark:text-violet-400"
          label={t("proxies.conn.statTraffic")}
          value={formatBytes(totals.down + totals.up)}
          sub={`${counts.tcp} TCP · ${counts.udp} UDP`}
          tone="text-text"
        />
        <TelemetryCard
          icon={<Activity size={14} />}
          iconBg="bg-accent/12 text-accent"
          label={t("proxies.conn.statActive")}
          value={String(counts.active + counts.connecting)}
          sub={
            <span className="inline-flex items-center gap-2 tabular-nums">
              {counts.connecting > 0 && (
                <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400">
                  <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
                  {counts.connecting}
                </span>
              )}
              <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400">
                <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />
                {counts.rejected}
              </span>
              <span className="inline-flex items-center gap-1 text-gray-500">
                <span className="h-1.5 w-1.5 rounded-full bg-zinc-400" />
                {counts.closed}
              </span>
            </span>
          }
          tone="text-text"
        />
      </div>

      {/* 搜索与控制工具栏 */}
      <div className="prism-card rounded-2xl p-3 space-y-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex min-w-0 flex-1 items-center gap-2 rounded-xl border border-border bg-surface-elevated/80 px-3 py-2 focus-within:border-accent transition-colors">
            <Search size={14} className="shrink-0 text-gray-500" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t("proxies.conn.searchPlaceholder")}
              className="min-w-0 flex-1 bg-transparent text-[13px] text-text placeholder:text-gray-500 outline-none"
            />
            {query && (
              <button
                type="button"
                onClick={() => setQuery("")}
                className="shrink-0 rounded-full p-0.5 text-gray-500 hover:bg-surface-hover hover:text-text"
                aria-label="Clear"
              >
                <X size={13} />
              </button>
            )}
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={togglePause}
              title={paused ? t("proxies.conn.resume") : t("proxies.conn.pause")}
              className={clsx(
                "pressable inline-flex h-9 items-center gap-1.5 whitespace-nowrap rounded-xl px-3 text-xs font-semibold transition-colors",
                paused
                  ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                  : "bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-500/20",
              )}
            >
              {paused ? (
                <>
                  <Play size={12} fill="currentColor" />
                  <span>{t("proxies.conn.pausedBadge")}</span>
                </>
              ) : (
                <>
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse" />
                  <Pause size={12} />
                  <span>{t("proxies.conn.live")}</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleCloseAll}
              disabled={counts.active + counts.connecting === 0}
              title={t("proxies.conn.closeAllTip")}
              className="pressable inline-flex h-9 w-9 items-center justify-center rounded-xl bg-surface-elevated text-gray-500 transition-colors hover:bg-rose-500/15 hover:text-rose-600 dark:hover:text-rose-400 disabled:opacity-40"
            >
              <XCircle size={15} />
            </button>
            <button
              type="button"
              onClick={clearList}
              disabled={enriched.length === 0}
              title={t("proxies.conn.clearList")}
              className="pressable inline-flex h-9 w-9 items-center justify-center rounded-xl bg-surface-elevated text-gray-500 transition-colors hover:bg-surface-hover hover:text-text disabled:opacity-40"
            >
              <Trash2 size={15} />
            </button>
          </div>
        </div>

        {/* 状态与协议胶囊筛选条 */}
        <div className="no-scrollbar scroll-x-strip flex items-center gap-1.5 overflow-x-auto pb-0.5">
          {filterChips.map((chip) => {
            const selected = filter === chip.key;
            return (
              <button
                key={chip.key}
                type="button"
                onClick={() => setFilter(chip.key)}
                className={clsx(
                  "pressable inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-3 py-1 text-xs font-medium transition-all",
                  selected
                    ? "bg-accent text-white shadow-sm"
                    : "bg-surface-elevated text-gray-400 hover:bg-surface-hover hover:text-text",
                )}
              >
                {chip.dot && (
                  <span
                    className={clsx(
                      "h-1.5 w-1.5 rounded-full",
                      selected ? "bg-white" : chip.dot,
                    )}
                  />
                )}
                <span>{chip.label}</span>
                <span
                  className={clsx(
                    "font-mono text-[10px] tabular-nums",
                    selected ? "text-white/85" : "text-gray-500",
                  )}
                >
                  {chip.count}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* 连接卡片列表 */}
      {rows.length === 0 ? (
        <div className="prism-card flex flex-col items-center justify-center rounded-2xl border-dashed py-14 px-6 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-surface-elevated text-gray-500">
            <WifiOff size={22} />
          </div>
          <p className="mt-3 text-sm font-medium text-text">
            {paused
              ? t("proxies.conn.paused")
              : enriched.length > 0
                ? t("proxies.conn.emptyFilter")
                : t("proxies.conn.empty")}
          </p>
        </div>
      ) : (
        <div className="space-y-2">
          {rows.map(({ conn: r, state, procLabel, brand, displayName, category, chain, network, bytes }) => {
            const host = r.host || r.destinationIP || "";
            const target = host ? `${host}${r.destinationPort ? `:${r.destinationPort}` : ""}` : "";
            const badge = STATE_BADGE_STYLE[state];
            const expanded = expandedId === r.id;
            const barPct = bytes > 0 ? Math.max((bytes / maxRowBytes) * 100, 3) : state === "connecting" ? 18 : 0;
            const showProcPill =
              Boolean(procLabel) &&
              procLabel.toLowerCase() !== displayName.toLowerCase();
            const showSubtitleHost =
              Boolean(target) &&
              host.toLowerCase() !== displayName.toLowerCase();

            return (
              <div
                key={r.id}
                className={clsx(
                  "prism-card group overflow-hidden rounded-2xl transition-all hover:border-accent/35",
                  state === "closed" && "opacity-80",
                  state === "rejected" && "border-rose-500/20",
                )}
              >
                <div
                  role="button"
                  tabIndex={0}
                  onClick={() => setExpandedId(expanded ? null : r.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setExpandedId(expanded ? null : r.id);
                    }
                  }}
                  className="w-full cursor-pointer p-3.5 text-left"
                >
                  <div className="flex items-start gap-3">
                    <AppBrandAvatar
                      brand={brand}
                      size="md"
                      status={state}
                      dimmed={state === "closed"}
                    />

                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="max-w-full truncate text-[14px] font-semibold tracking-tight text-text">
                          {displayName || t("common.unknown")}
                        </span>
                        <span
                          className={clsx(
                            "inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-[10px] font-semibold",
                            badge.pill,
                          )}
                        >
                          <span className={clsx("h-1.5 w-1.5 rounded-full", badge.dot)} />
                          {t(badge.labelKey)}
                        </span>
                        {showProcPill && (
                          <span className="max-w-[120px] shrink-0 truncate rounded-md bg-surface-elevated px-1.5 py-0.5 text-[10px] font-medium text-gray-500">
                            {procLabel}
                          </span>
                        )}
                      </div>

                      <div className="mt-0.5 flex items-center gap-1.5 text-[11.5px] text-gray-500">
                        <span className="min-w-0 truncate font-mono" title={target}>
                          {showSubtitleHost
                            ? target
                            : `${category}${r.destinationPort ? ` · :${r.destinationPort}` : ""}`}
                        </span>
                        {target && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              void copyTarget(target);
                            }}
                            title={t("proxies.conn.copy")}
                            className="shrink-0 rounded p-0.5 text-gray-500/70 transition-colors hover:bg-surface-hover hover:text-accent"
                          >
                            <Copy size={11} />
                          </button>
                        )}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      <div className="text-right font-mono text-[11px] leading-tight tabular-nums">
                        <div className="font-medium text-emerald-600 dark:text-emerald-400">
                          ↓ {formatBytes(r.download)}
                        </div>
                        <div className="mt-0.5 text-amber-600 dark:text-amber-400">
                          ↑ {formatBytes(r.upload)}
                        </div>
                      </div>
                      {(state === "active" || state === "connecting") && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleClose(r.id);
                          }}
                          title={t("proxies.conn.closeThis")}
                          className="rounded-lg p-1.5 text-gray-500 transition-colors hover:bg-rose-500/15 hover:text-rose-600 dark:hover:text-rose-400"
                        >
                          <X size={14} />
                        </button>
                      )}
                      <ChevronDown
                        size={14}
                        className={clsx(
                          "text-gray-500/70 transition-transform duration-200",
                          expanded && "rotate-180 text-accent",
                        )}
                      />
                    </div>
                  </div>

                  {/* 相对流量占比微进度条 */}
                  <div className="mt-2.5 h-1 w-full overflow-hidden rounded-full bg-surface-elevated">
                    {barPct > 0 && (
                      <div
                        className={clsx(
                          "h-full rounded-full bg-gradient-to-r transition-[width] duration-300",
                          badge.bar,
                          state === "connecting" && "animate-pulse",
                        )}
                        style={{ width: `${barPct}%` }}
                      />
                    )}
                  </div>

                  {/* 协议 · 命中规则 · 出站链路 */}
                  <div className="mt-2 flex flex-wrap items-center justify-between gap-1.5">
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <span
                        className={clsx(
                          "shrink-0 rounded-md px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase",
                          network === "udp"
                            ? "bg-purple-500/12 text-purple-700 dark:text-purple-400"
                            : "bg-sky-500/12 text-sky-700 dark:text-sky-400",
                        )}
                      >
                        {network}
                      </span>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          if (host) setRuleTarget({ host, process: procLabel });
                        }}
                        title={t("proxies.conn.quickRule")}
                        className="inline-flex max-w-[200px] items-center gap-1 truncate rounded-md bg-surface-elevated px-2 py-0.5 text-[11px] text-gray-400 transition-colors hover:bg-accent/12 hover:text-accent sm:max-w-[280px]"
                      >
                        <span className="truncate">
                          {r.rule
                            ? `${r.rule}${r.rulePayload ? ` · ${r.rulePayload}` : ""}`
                            : "—"}
                        </span>
                        <Plus size={10} className="shrink-0 opacity-60" />
                      </button>
                      <span className="hidden font-mono text-[10px] text-gray-500 tabular-nums sm:inline">
                        {fmtDuration(r.start)}
                      </span>
                    </div>
                    <span
                      className={clsx(
                        "max-w-[52%] truncate rounded-md px-2 py-0.5 text-[11px] font-medium",
                        chainToneClass(chain, state),
                      )}
                      title={chain}
                    >
                      {chain}
                    </span>
                  </div>
                </div>

                {/* 展开后的连接详情抽屉 */}
                {expanded && (
                  <div className="border-t border-border bg-surface-elevated/45 px-3.5 py-3 text-[11.5px]">
                    <div className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-3">
                      <MetaCell
                        label={t("proxies.conn.detailDest")}
                        value={`${r.destinationIP || "—"}:${r.destinationPort || "—"}`}
                        mono
                      />
                      <MetaCell
                        label={t("proxies.conn.detailSource")}
                        value={r.sourceIP ? `${r.sourceIP}:${r.sourcePort}` : "—"}
                        mono
                      />
                      <MetaCell
                        label={t("proxies.conn.detailApp")}
                        value={procLabel ? `${category} · ${procLabel}` : category}
                      />
                      <MetaCell label={t("proxies.conn.detailStart")} value={fmtTime(r.start)} mono />
                      <MetaCell label={t("proxies.conn.detailDuration")} value={fmtDuration(r.start)} mono />
                      <MetaCell label={t("proxies.conn.detailChain")} value={chain} />
                    </div>
                    {host && (
                      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-border pt-2.5">
                        <button
                          type="button"
                          onClick={() => setRuleTarget({ host, process: procLabel })}
                          className="pressable inline-flex items-center gap-1 whitespace-nowrap rounded-lg bg-accent px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-accent-hover"
                        >
                          <Plus size={11} />
                          {t("proxies.conn.quickRule")}
                        </button>
                        <button
                          type="button"
                          onClick={() => void copyTarget(target)}
                          className="pressable inline-flex items-center gap-1 whitespace-nowrap rounded-lg border border-border bg-surface-card px-2.5 py-1 text-[11px] font-medium text-text hover:bg-surface-hover"
                        >
                          <Copy size={11} />
                          {t("proxies.conn.copy")}
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* 快捷分流弹层：Portal 挂载至 body */}
      {ruleTarget &&
        ruleBrand &&
        createPortal(
          <div
            className="modal-overlay fixed inset-0 z-[90] flex items-center justify-center bg-black/50 backdrop-blur-sm"
            onClick={() => setRuleTarget(null)}
          >
            <div
              className="animate-modal-in max-h-full w-full max-w-sm overflow-y-auto scroll-touch rounded-2xl border border-border bg-surface-card p-5 shadow-2xl"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="mb-4 flex items-center gap-3">
                <AppBrandAvatar brand={ruleBrand} size="md" />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm font-semibold text-text">
                    {isZh ? ruleBrand.nameZh : ruleBrand.nameEn}
                  </div>
                  <div className="truncate font-mono text-[11px] text-gray-500">
                    {ruleTarget.host}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setRuleTarget(null)}
                  className="rounded-lg p-1 text-gray-500 hover:bg-surface-hover hover:text-text"
                >
                  <X size={16} />
                </button>
              </div>
              <div className="space-y-2">
                {(
                  [
                    [
                      "DIRECT",
                      "proxies.conn.quickRuleDirect",
                      <ShieldCheck key="d" size={16} className="text-emerald-600 dark:text-emerald-400" />,
                      "hover:border-emerald-500/40 hover:bg-emerald-500/10",
                    ],
                    [
                      "PROXY",
                      "proxies.conn.quickRuleProxy",
                      <Globe key="p" size={16} className="text-accent" />,
                      "hover:border-accent/40 hover:bg-accent/10",
                    ],
                    [
                      "REJECT",
                      "proxies.conn.quickRuleReject",
                      <ShieldBan key="r" size={16} className="text-rose-600 dark:text-rose-400" />,
                      "hover:border-rose-500/40 hover:bg-rose-500/10",
                    ],
                  ] as const
                ).map(([action, key, icon, hoverTone]) => (
                  <button
                    key={action}
                    type="button"
                    onClick={() => void applyQuickRule(action)}
                    className={clsx(
                      "pressable flex w-full items-center gap-3 rounded-xl border border-border bg-surface-elevated/70 px-3.5 py-2.5 text-left transition-colors",
                      hoverTone,
                    )}
                  >
                    <span className="shrink-0">{icon}</span>
                    <span className="min-w-0 flex-1">
                      <span className="block text-[13px] font-semibold text-text">{t(key)}</span>
                      <span className="block truncate font-mono text-[10px] text-gray-500">
                        {t("proxies.conn.quickRulePreview", {
                          rule: buildQuickRulePreview(ruleTarget.host, action),
                        })}
                      </span>
                    </span>
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => setRuleTarget(null)}
                className="mt-3 w-full rounded-xl bg-surface-elevated py-2 text-xs font-medium text-gray-400 transition-colors hover:bg-surface-hover hover:text-text"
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

function TelemetryCard({
  icon,
  iconBg,
  label,
  value,
  sub,
  tone,
}: {
  icon: React.ReactNode;
  iconBg: string;
  label: string;
  value: string;
  sub?: React.ReactNode;
  tone: string;
}) {
  return (
    <div className="prism-card card-sheen rounded-2xl p-2.5 sm:p-3">
      <div className="flex items-center gap-1.5 sm:gap-2">
        <span className={clsx("flex h-5 w-5 sm:h-6 sm:w-6 shrink-0 items-center justify-center rounded-lg", iconBg)}>
          {icon}
        </span>
        <span className="truncate text-[11px] sm:text-[11.5px] font-medium text-gray-500">{label}</span>
      </div>
      <div className={clsx("mt-1.5 font-mono text-[16px] sm:text-[18px] font-bold leading-none tracking-tight tabular-nums", tone)}>
        {value}
      </div>
      {sub && (
        <div className="mt-1 truncate font-mono text-[10.5px] text-gray-500 tabular-nums">
          {sub}
        </div>
      )}
    </div>
  );
}

function MetaCell({
  label,
  value,
  mono,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="min-w-0">
      <div className="text-[10px] font-medium text-gray-500">{label}</div>
      <div className={clsx("mt-0.5 break-all text-text leading-snug", mono && "font-mono")} title={value}>
        {value}
      </div>
    </div>
  );
}
