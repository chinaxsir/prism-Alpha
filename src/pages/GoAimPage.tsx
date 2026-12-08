import { useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  Crosshair,
  Download,
  Lock,
  RefreshCw,
  RotateCcw,
  Sparkles,
  Terminal,
} from "lucide-react";
import clsx from "clsx";

import {
  clearGoAimPinnedNode,
  exportSingleNodeReport,
  getCoreStatus,
  getGoAimStatus,
  getSettings,
  runGoAimProbe,
  selectProxy,
  setGoAimEnabled,
  type AimNodeResult,
} from "@/api/ipc";
import ProGate from "@/components/ProGate";
import Switch from "@/components/ui/Switch";
import { toast } from "@/components/ui/Toast";
import { translateBackendMessage, useTranslation } from "@/i18n";
import { Feature } from "@/pro/gating";
import {
  ensureAimListenersRegistered,
  syncAimSnapshot,
  useCoreStore,
} from "@/stores/core";
import { useProStore } from "@/stores/pro";
import { formatAimVerdict, translateAimText } from "@/utils/aimI18n";
import { formatStandardNodeAimReport } from "@/utils/aimReport";
import { delayClass, delayText } from "@/utils/latency";

const PLATFORMS = ["GPT", "Claude", "Gemini", "NF", "YT", "Disney+", "TK"] as const;

const VERDICT_BADGE: Record<string, string> = {
  VERIFIED: "bg-[#24B414]/15 text-[#24B414] border-[#24B414]/30",
  ACCESSIBLE: "bg-[#4169E1]/15 text-[#5B8DEF] border-[#4169E1]/30",
  PARTIAL: "bg-[#FF9F0A]/12 text-[#FF9F0A] border-[#FF9F0A]/30",
  BLOCKED: "bg-[#FF6B6B]/12 text-[#FF6B6B] border-[#FF6B6B]/30",
  UNKNOWN: "bg-surface-hover text-text-muted border-border",
};

/** 桌面端 Go Aim 独立控制台：7 平台解锁覆盖矩阵 + 节点解锁评分榜 + 实时探测事件流 */
export default function GoAimPage() {
  const { t, resolved: lang } = useTranslation();
  const proUnlocked = useProStore((s) => s.unlocked);

  const coreStatus = useCoreStore((s) => s.status);
  const running = coreStatus === "running";
  const aimStatus = useCoreStore((s) => s.goAimStatus);
  const aimResults: Record<string, AimNodeResult> = aimStatus?.results ?? {};
  const aimProgress = useCoreStore((s) => s.aimProgress);
  const aimEvents = useCoreStore((s) => s.aimEvents);
  const currentNode = useCoreStore((s) => s.settings.selectedNode ?? s.goAimStatus?.lockedNode ?? null);

  const [selectedPlatform, setSelectedPlatform] = useState<string>("ALL");
  const [probingClick, setProbingClick] = useState(false);
  const [toggling, setToggling] = useState(false);
  const [switchingNode, setSwitchingNode] = useState<string | null>(null);
  const [exportingNode, setExportingNode] = useState<string | null>(null);

  useEffect(() => {
    if (!proUnlocked) return;
    void ensureAimListenersRegistered().catch(() => undefined);
    void syncAimSnapshot();
    getGoAimStatus()
      .then((st) => useCoreStore.getState().setGoAimStatus(st))
      .catch(() => undefined);
  }, [proUnlocked]);

  const isProbing = Boolean(
    probingClick ||
      aimProgress.running ||
      aimStatus?.probing ||
      aimProgress.phase === "SCREEN" ||
      aimProgress.phase === "DEEP_PROBE",
  );

  // 各平台 VERIFIED 节点计数
  const platformCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const p of PLATFORMS) counts[p] = 0;
    for (const r of Object.values(aimResults)) {
      for (const p of PLATFORMS) {
        if (r.services?.[p]?.verdict === "VERIFIED") {
          counts[p] += 1;
        }
      }
    }
    return counts;
  }, [aimResults]);

  // 节点解锁评分榜（支持按点击的平台卡片筛选）
  const rankedNodes = useMemo(() => {
    const rows = Object.entries(aimResults)
      .filter(([, r]) => r.probed)
      .filter(([, r]) =>
        selectedPlatform === "ALL"
          ? true
          : r.services?.[selectedPlatform]?.verdict === "VERIFIED",
      )
      .sort((a, b) => {
        const scoreDiff = (b[1].score ?? 0) - (a[1].score ?? 0);
        if (scoreDiff !== 0) return scoreDiff;
        const da = a[1].delayMs && a[1].delayMs > 0 ? a[1].delayMs : 99999;
        const db = b[1].delayMs && b[1].delayMs > 0 ? b[1].delayMs : 99999;
        return da - db;
      });
    return rows;
  }, [aimResults, selectedPlatform]);

  const handleToggle = async (next: boolean) => {
    if (toggling) return;
    setToggling(true);
    try {
      await setGoAimEnabled(next);
      const st = await getGoAimStatus();
      useCoreStore.getState().setGoAimStatus(st);
    } catch (e) {
      toast.error(translateBackendMessage(String(e), lang));
    } finally {
      setToggling(false);
    }
  };

  const handleProbe = async () => {
    if (isProbing) return;
    setProbingClick(true);
    try {
      await runGoAimProbe();
    } catch (e) {
      toast.error(
        t("dashboard.aim.retestFailed", {
          error: translateBackendMessage(String(e), lang),
        }),
      );
    } finally {
      setProbingClick(false);
    }
  };

  const handleClearPin = async () => {
    try {
      await clearGoAimPinnedNode();
      const st = await getGoAimStatus();
      useCoreStore.getState().setGoAimStatus(st);
      toast.success(t("desktop.aim.autoPicking"));
    } catch (e) {
      toast.error(translateBackendMessage(String(e), lang));
    }
  };

  const handleUseNode = async (nodeName: string) => {
    if (!running || switchingNode) return;
    setSwitchingNode(nodeName);
    try {
      const st = await getCoreStatus().catch(() => null);
      const group = st?.mainSelector || "";
      await selectProxy(group, nodeName);
      const latestSettings = await getSettings().catch(() => null);
      if (latestSettings) {
        useCoreStore.getState().setSettings(latestSettings);
      }
      toast.success(t("dashboard.pickerSwitched", { name: nodeName }));
    } catch (e) {
      toast.error(translateBackendMessage(String(e), lang));
    } finally {
      setSwitchingNode(null);
    }
  };

  const handleExportReport = async (nodeName: string, res: AimNodeResult) => {
    if (exportingNode) return;
    setExportingNode(nodeName);
    try {
      const text = formatStandardNodeAimReport({
        node: nodeName,
        result: res,
        lang,
      });
      await navigator.clipboard?.writeText(text).catch(() => undefined);
      await exportSingleNodeReport(nodeName, text);
      toast.success(t("proxies.aimDetail.exported"));
    } catch (e) {
      toast.error(translateBackendMessage(String(e), lang));
    } finally {
      setExportingNode(null);
    }
  };

  if (!proUnlocked) {
    return (
      <div className="space-y-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-text">{t("engine.goAim")}</h1>
          <p className="text-xs text-text-muted mt-0.5">{t("desktop.aim.consoleSubtitle")}</p>
        </div>
        <ProGate feature={Feature.GoAim}>
          <div />
        </ProGate>
      </div>
    );
  }

  return (
    <div className="flex-1 flex flex-col gap-4 min-h-full pb-2">
      {/* 顶部控制栏 */}
      <div className="flex items-center justify-between gap-4 rounded-2xl border border-border bg-surface-card px-5 py-4 shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <span className="p-2 rounded-xl bg-emerald-500/12 text-surge-green shrink-0">
            <Crosshair size={20} />
          </span>
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <h1 className="text-lg font-bold tracking-tight text-text">{t("engine.goAim")}</h1>
              {aimStatus?.pinnedNode ? (
                <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/12 px-2.5 py-0.5 text-[11px] font-medium text-amber-500 border border-amber-500/25">
                  <Lock size={10} />
                  {t("desktop.aim.pinnedNode")}: {aimStatus.pinnedNode}
                </span>
              ) : aimStatus?.lockedNode ? (
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/12 px-2.5 py-0.5 text-[11px] font-medium text-emerald-500 border border-emerald-500/25">
                  <Sparkles size={10} />
                  {aimStatus.lockedNode}
                </span>
              ) : null}
            </div>
            <p className="text-xs text-text-muted mt-0.5 truncate">
              {t("desktop.aim.consoleSubtitle")}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          {aimStatus?.pinnedNode && (
            <button
              type="button"
              onClick={() => void handleClearPin()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border px-3 py-1.5 text-xs font-medium text-text-muted hover:text-text hover:border-accent/40 transition-colors"
            >
              <RotateCcw size={12} />
              {t("desktop.aim.clearPin")}
            </button>
          )}
          <button
            type="button"
            disabled={!running || isProbing}
            onClick={() => void handleProbe()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3.5 py-1.5 text-xs font-semibold text-white hover:brightness-105 transition-all disabled:opacity-50"
          >
            <RefreshCw size={13} className={isProbing ? "animate-spin" : ""} />
            <span>
              {isProbing
                ? `${t("dashboard.aim.probing")} ${aimProgress.percent}%`
                : t("desktop.aim.startProbe")}
            </span>
          </button>
          <Switch
            checked={Boolean(aimStatus?.enabled)}
            disabled={toggling}
            onChange={(v) => void handleToggle(v)}
          />
        </div>
      </div>

      {/* 7 平台解锁覆盖矩阵卡片 */}
      <div className="space-y-2 shrink-0">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold text-text-muted">{t("desktop.aim.matrixTitle")}</span>
          {selectedPlatform !== "ALL" && (
            <button
              type="button"
              onClick={() => setSelectedPlatform("ALL")}
              className="text-xs text-accent hover:underline"
            >
              {t("desktop.aim.filterAll")}
            </button>
          )}
        </div>
        <div className="grid grid-cols-7 gap-2.5">
          {PLATFORMS.map((plat) => {
            const cnt = platformCounts[plat] ?? 0;
            const active = selectedPlatform === plat;
            return (
              <button
                key={plat}
                type="button"
                onClick={() => setSelectedPlatform(active ? "ALL" : plat)}
                className={clsx(
                  "rounded-xl border px-3 py-2.5 text-left transition-all",
                  active
                    ? "border-accent bg-accent/12 shadow-sm"
                    : "border-border bg-surface-card hover:border-accent/40",
                )}
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="text-xs font-bold text-text">{plat}</span>
                  <CheckCircle2
                    size={12}
                    className={cnt > 0 ? "text-emerald-500" : "text-text-muted/40"}
                  />
                </div>
                <div className="mt-1 text-base font-bold font-mono tabular-nums text-text">
                  {cnt}
                </div>
                <div className="text-[10px] text-text-muted truncate">
                  {t("desktop.aim.verifiedNodes", { count: cnt })}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* 双栏主区：左节点解锁评分榜（col-span-7）+ 右实时探测事件流（col-span-5） */}
      <div className="grid grid-cols-12 gap-4 flex-1 min-h-[320px]">
        <div className="col-span-7 flex flex-col rounded-2xl border border-border bg-surface-card overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-border shrink-0">
            <span className="text-xs font-semibold text-text">
              {t("desktop.aim.nodeRankTitle")} ({rankedNodes.length})
            </span>
            {selectedPlatform !== "ALL" && (
              <span className="rounded-full bg-accent/12 px-2 py-0.5 text-[11px] font-medium text-accent">
                {selectedPlatform}
              </span>
            )}
          </div>
          <div className="flex-1 min-h-0 overflow-y-auto divide-y divide-border/70">
            {rankedNodes.length === 0 ? (
              <div className="flex h-full items-center justify-center p-8 text-xs text-text-muted text-center">
                {t("desktop.aim.noRatedNodes")}
              </div>
            ) : (
              rankedNodes.map(([name, res]) => {
                const isSelected = currentNode === name;
                return (
                  <div
                    key={name}
                    className={clsx(
                      "px-4 py-3 flex flex-col gap-2 transition-colors",
                      isSelected ? "bg-accent/8" : "hover:bg-surface-hover/50",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <button
                        type="button"
                        disabled={!running || switchingNode === name}
                        onClick={() => void handleUseNode(name)}
                        className="flex items-center gap-2 min-w-0 text-left group disabled:cursor-default"
                      >
                        <span
                          className={clsx(
                            "w-2 h-2 rounded-full shrink-0",
                            isSelected ? "bg-accent" : "bg-emerald-500/40",
                          )}
                        />
                        <span className="text-sm font-semibold text-text truncate group-hover:text-accent">
                          {name}
                        </span>
                      </button>
                      <div className="flex items-center gap-2.5 shrink-0">
                        <span className="rounded-md bg-emerald-500/12 px-1.5 py-0.5 text-[11px] font-bold text-emerald-500 tabular-nums">
                          {res.score} pt
                        </span>
                        <span
                          className={clsx(
                            "text-xs font-mono tabular-nums",
                            delayClass(res.delayMs ?? 0),
                          )}
                        >
                          {delayText(res.delayMs ?? 0, lang)}
                        </span>
                        <button
                          type="button"
                          disabled={exportingNode === name}
                          onClick={() => void handleExportReport(name, res)}
                          title={t("desktop.proxies.exportReport")}
                          className="p-1 rounded-md text-text-muted hover:text-accent hover:bg-surface-hover transition-colors"
                        >
                          <Download size={13} />
                        </button>
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-1.5 pl-4">
                      {PLATFORMS.map((p) => {
                        const verdict = res.services?.[p]?.verdict ?? "UNKNOWN";
                        return (
                          <span
                            key={p}
                            title={`${p}: ${formatAimVerdict(verdict, lang)}`}
                            className={clsx(
                              "px-1.5 py-0.5 rounded border text-[10px] font-medium",
                              VERDICT_BADGE[verdict] ?? VERDICT_BADGE.UNKNOWN,
                            )}
                          >
                            {p}
                          </span>
                        );
                      })}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* 右侧：实时探测事件流 */}
        <div className="col-span-5 flex flex-col rounded-2xl border border-border bg-surface-card overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-border shrink-0">
            <span className="flex items-center gap-1.5 text-xs font-semibold text-text">
              <Terminal size={13} className="text-accent" />
              {t("desktop.aim.eventLogTitle")}
            </span>
            <span className="text-[11px] text-text-muted tabular-nums">
              {aimEvents.length}
            </span>
          </div>
          <div className="flex-1 min-h-0 overflow-y-auto p-3 space-y-1.5 font-mono text-[11px]">
            {aimEvents.length === 0 ? (
              <div className="flex h-full items-center justify-center p-6 text-center font-sans text-xs text-text-muted">
                {t("desktop.aim.noEvents")}
              </div>
            ) : (
              aimEvents.slice(-80).reverse().map((ev) => (
                <div
                  key={`${ev.runId}-${ev.sequence}`}
                  className="rounded-lg border border-border/60 bg-surface/60 px-2.5 py-1.5"
                >
                  <div className="flex items-center justify-between gap-2 text-[10px] text-text-muted">
                    <span className="font-semibold text-accent">{ev.phase}</span>
                    {ev.nodeName && <span className="truncate">{ev.nodeName}</span>}
                  </div>
                  <div className="mt-0.5 text-text/90 break-words leading-relaxed">
                    {translateAimText(translateBackendMessage(ev.message, lang), lang)}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
