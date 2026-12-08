import { useCallback, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Globe,
  RefreshCw,
  Route,
  Search,
  ShieldCheck,
  Wifi,
  X,
  XCircle,
} from "lucide-react";
import clsx from "clsx";

import {
  runNetworkDiagnostics,
  testRouteMatch,
  type DiagProbeItem,
  type NetworkDiagnosticsReport,
  type RouteMatchResult,
} from "@/api/ipc";
import { toast } from "@/components/ui/Toast";
import { useTranslation } from "@/i18n";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";

interface Props {
  open: boolean;
  onClose: () => void;
  initialTab?: "health" | "route";
}

const SAMPLE_TARGETS = [
  "www.baidu.com",
  "chat.openai.com",
  "github.com",
  "www.google.com",
  "192.168.1.1",
];

function probeBadgeStyle(status: string): string {
  if (status === "ok") return "bg-emerald-500/15 text-emerald-500";
  if (status === "slow") return "bg-amber-500/15 text-amber-500";
  if (status === "skipped") return "bg-surface-hover text-text-muted";
  return "bg-red-500/15 text-red-500";
}

function actionBadgeStyle(action: string): string {
  if (action === "direct") return "bg-emerald-500/15 text-emerald-500 border-emerald-500/30";
  if (action === "proxy") return "bg-accent/15 text-accent border-accent/30";
  if (action === "lan") return "bg-orange-500/15 text-surge-orange border-orange-500/30";
  if (action === "block") return "bg-red-500/15 text-red-500 border-red-500/30";
  return "bg-surface-hover text-text-muted border-border";
}

export default function NetworkDiagnosticsModal({
  open,
  onClose,
  initialTab = "health",
}: Props) {
  const { t, resolved: lang } = useTranslation();
  const [tab, setTab] = useState<"health" | "route">(initialTab);
  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<NetworkDiagnosticsReport | null>(null);
  const [diagErr, setDiagErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [query, setQuery] = useState("");
  const [matching, setMatching] = useState(false);
  const [matchResult, setMatchResult] = useState<RouteMatchResult | null>(null);
  const [matchErr, setMatchErr] = useState<string | null>(null);

  const runHealthCheck = useCallback(async () => {
    setRunning(true);
    setDiagErr(null);
    try {
      const res = await runNetworkDiagnostics();
      setReport(res);
    } catch (e) {
      setDiagErr(sanitizeUiErrorText(e, lang));
    } finally {
      setRunning(false);
    }
  }, [lang]);

  useEffect(() => {
    if (!open) return;
    setTab(initialTab);
    if (initialTab === "health" && !report && !running) {
      void runHealthCheck();
    }
  }, [open, initialTab]); // eslint-disable-line react-hooks/exhaustive-deps

  const runRouteTest = useCallback(async (raw?: string) => {
    const input = (raw ?? query).trim();
    if (!input) return;
    if (raw !== undefined) setQuery(raw);
    setMatching(true);
    setMatchErr(null);
    try {
      const res = await testRouteMatch(input);
      setMatchResult(res);
    } catch (e) {
      setMatchErr(sanitizeUiErrorText(e, lang));
      setMatchResult(null);
    } finally {
      setMatching(false);
    }
  }, [query, lang]);

  const handleCopySummary = async () => {
    if (!report?.sanitizedSummary) return;
    try {
      await navigator.clipboard.writeText(report.sanitizedSummary);
      setCopied(true);
      toast.success(t("diag.summaryCopied"));
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error(t("common.copyFailed"));
    }
  };

  if (!open) return null;

  const renderProbeRow = (
    label: string,
    item: DiagProbeItem | undefined,
    icon: React.ReactNode,
  ) => {
    const statusText = !item
      ? "—"
      : item.status === "ok"
        ? t("diag.statusOk")
        : item.status === "slow"
          ? t("diag.statusSlow")
          : item.status === "skipped"
            ? t("diag.statusSkipped")
            : t("diag.statusFailed");

    return (
      <div className="flex items-start justify-between gap-3 px-3.5 py-3">
        <div className="flex items-start gap-2.5 min-w-0 flex-1">
          <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-glass text-text-muted">
            {icon}
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold text-text truncate">{label}</span>
              {item?.target && (
                <span className="text-[10px] font-mono text-text-muted truncate">
                  {item.target}
                </span>
              )}
            </div>
            <div className="mt-0.5 text-[11px] text-text-muted leading-relaxed break-words">
              {item ? item.detail : t("diag.waiting")}
            </div>
          </div>
        </div>
        <div className="flex flex-col items-end gap-1 shrink-0">
          <span
            className={clsx(
              "rounded-full px-2 py-0.5 text-[10px] font-semibold",
              item ? probeBadgeStyle(item.status) : "bg-surface-hover text-text-muted",
            )}
          >
            {statusText}
          </span>
          {item?.latencyMs != null && (
            <span className="text-[11px] font-mono text-text-muted tabular-nums">
              {item.latencyMs} ms
            </span>
          )}
        </div>
      </div>
    );
  };

  const actionLabel = (action: string) => {
    if (action === "direct") return t("diag.actionDirect");
    if (action === "proxy") return t("diag.actionProxy");
    if (action === "lan") return t("diag.actionLan");
    if (action === "block") return t("diag.actionBlock");
    return action;
  };

  const modal = (
    <div
      className="fixed inset-0 z-[95] flex items-center justify-center bg-black/60 backdrop-blur-sm p-4 pb-[calc(env(safe-area-inset-bottom,16px)+16px)]"
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="flex max-h-[86vh] w-full max-w-lg flex-col overflow-hidden rounded-2xl border border-border bg-surface-card shadow-2xl"
      >
        {/* 顶栏 */}
        <div className="flex items-center justify-between gap-3 border-b border-border px-5 py-3.5 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0 flex-1">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-accent/12 text-accent">
              <Activity size={16} />
            </span>
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-text truncate">{t("diag.title")}</h3>
              <p className="text-[11px] text-text-muted truncate">{t("diag.subtitle")}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t("common.close")}
            className="shrink-0 rounded-lg p-1.5 text-text-muted hover:bg-surface-hover hover:text-text transition-colors"
          >
            <X size={16} />
          </button>
        </div>

        {/* 双 Tab 切换 */}
        <div className="px-5 pt-3.5 shrink-0">
          <div className="grid grid-cols-2 gap-1 rounded-xl bg-surface-hover p-1 text-xs">
            <button
              type="button"
              onClick={() => setTab("health")}
              className={clsx(
                "flex min-w-0 items-center justify-center gap-1.5 rounded-lg px-2 py-1.5 font-medium transition-colors",
                tab === "health"
                  ? "bg-accent text-white shadow-sm"
                  : "text-text-muted hover:text-text",
              )}
            >
              <Wifi size={13} className="shrink-0" />
              <span className="truncate">{t("diag.tabHealth")}</span>
            </button>
            <button
              type="button"
              onClick={() => setTab("route")}
              className={clsx(
                "flex min-w-0 items-center justify-center gap-1.5 rounded-lg px-2 py-1.5 font-medium transition-colors",
                tab === "route"
                  ? "bg-accent text-white shadow-sm"
                  : "text-text-muted hover:text-text",
              )}
            >
              <Route size={13} className="shrink-0" />
              <span className="truncate">{t("diag.tabRoute")}</span>
            </button>
          </div>
        </div>

        {/* 主体滚动区 */}
        <div className="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-3.5">
          {tab === "health" ? (
            <>
              {/* 当前运行摘要条 */}
              {report && (
                <div className="flex flex-wrap items-center gap-2 rounded-xl border border-border bg-surface/60 px-3.5 py-2.5 text-[11px]">
                  <span
                    className={clsx(
                      "inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 font-medium",
                      report.coreRunning
                        ? "bg-emerald-500/15 text-emerald-500"
                        : "bg-surface-hover text-text-muted",
                    )}
                  >
                    <span
                      className={clsx(
                        "h-1.5 w-1.5 rounded-full",
                        report.coreRunning ? "bg-emerald-500" : "bg-gray-400",
                      )}
                    />
                    {report.coreRunning ? t("status.connected") : t("status.disconnected")}
                  </span>
                  <span className="text-text-muted">
                    {t(`outbound.${report.outboundMode}`)}
                  </span>
                  {report.selectedNode && (
                    <span className="truncate max-w-[200px] font-mono text-text">
                      · {report.selectedNode}
                    </span>
                  )}
                </div>
              )}

              {diagErr && (
                <div className="flex items-start gap-2 rounded-xl border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-500">
                  <XCircle size={15} className="mt-0.5 shrink-0" />
                  <span className="break-words">{diagErr}</span>
                </div>
              )}

              {/* 4 项连通与 DNS 体检 */}
              <div className="divide-y divide-border rounded-xl border border-border bg-surface/40">
                {renderProbeRow(t("diag.cnDirect"), report?.cnDirect, <Wifi size={14} />)}
                {renderProbeRow(t("diag.proxyEgress"), report?.proxyEgress, <Globe size={14} />)}
                {renderProbeRow(t("diag.directDns"), report?.directDns, <Activity size={14} />)}
                {renderProbeRow(t("diag.remoteDns"), report?.remoteDns, <ShieldCheck size={14} />)}
              </div>

              {/* DNS 泄漏与防污染评估卡 */}
              {report && (
                <div
                  className={clsx(
                    "rounded-xl border p-3.5 text-xs space-y-1.5",
                    report.dnsLeak.status === "protected"
                      ? "border-emerald-500/30 bg-emerald-500/8"
                      : report.dnsLeak.status === "warning"
                        ? "border-amber-500/30 bg-amber-500/8"
                        : "border-border bg-surface/50",
                  )}
                >
                  <div className="flex items-center gap-2 font-semibold text-text">
                    {report.dnsLeak.status === "protected" ? (
                      <CheckCircle2 size={15} className="text-emerald-500 shrink-0" />
                    ) : (
                      <AlertTriangle size={15} className="text-amber-500 shrink-0" />
                    )}
                    <span>{t("diag.dnsProtectionTitle")}</span>
                  </div>
                  <p className="text-[11px] leading-relaxed text-text-muted">
                    {report.dnsLeak.detail}
                  </p>
                  {(report.dnsLeak.directSampleIp || report.dnsLeak.dohSampleIp) && (
                    <div className="flex flex-wrap gap-3 pt-1 text-[10px] font-mono text-text-muted">
                      {report.dnsLeak.directSampleIp && (
                        <span>ISP DNS: {report.dnsLeak.directSampleIp}</span>
                      )}
                      {report.dnsLeak.dohSampleIp && (
                        <span>DoH: {report.dnsLeak.dohSampleIp}</span>
                      )}
                    </div>
                  )}
                </div>
              )}
            </>
          ) : (
            <>
              {/* 分流命中实时输入区 */}
              <div className="space-y-2.5">
                <div className="flex gap-2">
                  <div className="relative flex-1 min-w-0">
                    <Search
                      size={14}
                      className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-text-muted"
                    />
                    <input
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void runRouteTest();
                      }}
                      placeholder={t("diag.routePlaceholder")}
                      className="w-full rounded-xl border border-border bg-surface py-2 pl-9 pr-3 text-xs text-text placeholder:text-text-muted/70 focus:border-accent focus:outline-none"
                    />
                  </div>
                  <button
                    type="button"
                    disabled={matching || !query.trim()}
                    onClick={() => void runRouteTest()}
                    className="shrink-0 whitespace-nowrap rounded-xl bg-accent px-4 py-2 text-xs font-medium text-white hover:bg-accent-hover disabled:opacity-50 transition-colors"
                  >
                    {matching ? t("diag.testing") : t("diag.testBtn")}
                  </button>
                </div>

                {/* 快捷示例胶囊 */}
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-text-muted">{t("diag.quickSamples")}:</span>
                  {SAMPLE_TARGETS.map((sample) => (
                    <button
                      key={sample}
                      type="button"
                      onClick={() => void runRouteTest(sample)}
                      className="rounded-lg border border-border bg-surface px-2 py-0.5 font-mono text-[11px] text-text-muted hover:border-accent/40 hover:text-accent transition-colors"
                    >
                      {sample}
                    </button>
                  ))}
                </div>
              </div>

              {matchErr && (
                <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-500">
                  {matchErr}
                </div>
              )}

              {matchResult ? (
                <div className="rounded-xl border border-border bg-surface/50 p-4 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-xs font-mono font-semibold text-text truncate">
                        {matchResult.normalizedTarget}
                      </div>
                      <div className="text-[10px] text-text-muted mt-0.5 uppercase">
                        {matchResult.targetType} · {t(`outbound.${matchResult.outboundMode}`)}
                      </div>
                    </div>
                    <span
                      className={clsx(
                        "shrink-0 rounded-full border px-2.5 py-0.5 text-xs font-semibold",
                        actionBadgeStyle(matchResult.action),
                      )}
                    >
                      {actionLabel(matchResult.action)}
                    </span>
                  </div>

                  <div className="divide-y divide-border/70 rounded-lg border border-border bg-surface-card text-xs">
                    <div className="flex items-center justify-between gap-3 px-3 py-2">
                      <span className="text-text-muted shrink-0">{t("diag.outboundLabel")}</span>
                      <span className="font-mono text-text truncate">{matchResult.outbound}</span>
                    </div>
                    <div className="flex items-center justify-between gap-3 px-3 py-2">
                      <span className="text-text-muted shrink-0">{t("diag.matchedRuleLabel")}</span>
                      <span className="font-mono text-text text-right break-all">
                        {matchResult.matchedRule}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-3 px-3 py-2">
                      <span className="text-text-muted shrink-0">{t("diag.dnsRouteLabel")}</span>
                      <span className="text-text text-right">{matchResult.dnsRoute}</span>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="rounded-xl border border-dashed border-border px-4 py-8 text-center text-xs text-text-muted">
                  {t("diag.routeEmptyHint")}
                </div>
              )}
            </>
          )}
        </div>

        {/* 底栏 */}
        <div className="flex items-center justify-between gap-3 border-t border-border bg-surface/40 px-5 py-3 shrink-0">
          {tab === "health" ? (
            <>
              <button
                type="button"
                disabled={!report}
                onClick={() => void handleCopySummary()}
                className="inline-flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-xl border border-border bg-surface px-3 py-2 text-xs font-medium text-text hover:bg-surface-hover disabled:opacity-40 transition-colors"
              >
                {copied ? <Check size={13} className="shrink-0 text-emerald-500" /> : <Copy size={13} className="shrink-0" />}
                <span>{t("diag.copySummary")}</span>
              </button>
              <button
                type="button"
                disabled={running}
                onClick={() => void runHealthCheck()}
                className="inline-flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-xl bg-accent px-4 py-2 text-xs font-medium text-white hover:bg-accent-hover disabled:opacity-60 transition-colors"
              >
                <RefreshCw size={13} className={clsx("shrink-0", running && "animate-spin")} />
                <span>{running ? t("diag.running") : t("diag.retest")}</span>
              </button>
            </>
          ) : (
            <div className="flex w-full items-center justify-between gap-3 text-[11px] text-text-muted">
              <span className="min-w-0 flex-1 leading-relaxed">{t("diag.routeFooterNote")}</span>
              <button
                type="button"
                onClick={onClose}
                className="shrink-0 whitespace-nowrap rounded-xl border border-border bg-surface px-4 py-2 text-xs font-medium text-text hover:bg-surface-hover transition-colors"
              >
                {t("common.done")}
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );

  return typeof document !== "undefined" ? createPortal(modal, document.body) : modal;
}
