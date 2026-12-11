import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import clsx from "clsx";
import {
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ListChecks,
  ListFilter,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  X,
} from "lucide-react";

import {
  getCustomRules,
  getProxyGroups,
  getRules,
  saveCustomRules,
} from "@/api/ipc";
import AppBrandAvatar from "@/components/AppBrandAvatar";
import ProGate from "@/components/ProGate";
import Spinner from "@/components/ui/Spinner";
import { toast } from "@/components/ui/Toast";
import { useTranslation } from "@/i18n";
import { Feature } from "@/pro/gating";
import { resolveAppBrand } from "@/utils/appBrand";
import { extractRootDomain } from "@/utils/domain";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";
import { ruleTypeClass } from "@/utils/ruleType";

// 兼容旧引用（Connections / 其他地方从本页导入根域提取）
export { extractRootDomain } from "@/utils/domain";

interface Rule {
  type: string;
  payload: string;
  proxy?: string;
  outbound?: string;
}

type PolicyBucket = "all" | "proxy" | "direct" | "block";

const RULE_TYPES = [
  "DOMAIN",
  "DOMAIN-SUFFIX",
  "DOMAIN-KEYWORD",
  "IP-CIDR",
  "GEOIP",
  "GEOSITE",
];

const PAGE_STEP = 200;

function classifyPolicy(target: string): Exclude<PolicyBucket, "all"> {
  const upper = target.trim().toUpperCase();
  if (upper.includes("REJECT") || upper.includes("BLOCK") || upper.includes("DROP")) {
    return "block";
  }
  if (upper === "DIRECT" || upper.includes("LAN")) {
    return "direct";
  }
  return "proxy";
}

function policyPillClass(target: string): string {
  const bucket = classifyPolicy(target);
  if (bucket === "block") return "bg-rose-500/12 text-rose-700 dark:text-rose-400";
  if (bucket === "direct") return "bg-emerald-500/12 text-emerald-700 dark:text-emerald-400";
  return "bg-accent/12 text-accent";
}

function shouldShowBrandAvatar(ruleType: string, payload: string): boolean {
  if (!payload || payload === "*") return false;
  const upper = ruleType.toUpperCase();
  return upper === "DOMAIN" || upper === "DOMAIN-SUFFIX" || upper === "IP-CIDR";
}

function cleanBrandPayload(ruleType: string, payload: string): string {
  if (ruleType.toUpperCase() === "IP-CIDR") {
    return payload.split("/")[0].trim();
  }
  return payload.trim();
}

export default function Rules() {
  const { t, resolved: lang } = useTranslation();
  const [rules, setRules] = useState<Rule[]>([]);
  const [loading, setLoading] = useState(false);

  const [custom, setCustom] = useState<string[]>([]);
  const [kind, setKind] = useState("DOMAIN-SUFFIX");
  const [payload, setPayload] = useState("");
  const [policy, setPolicy] = useState("");
  const [saving, setSaving] = useState(false);
  const [policyOptions, setPolicyOptions] = useState<string[]>(["direct", "block"]);

  const [pickerIndex, setPickerIndex] = useState<number | null>(null);
  const [pickerQuery, setPickerQuery] = useState("");
  const [formOpen, setFormOpen] = useState(false);

  const [effectiveQuery, setEffectiveQuery] = useState("");
  const [effectiveBucket, setEffectiveBucket] = useState<PolicyBucket>("all");
  const [visibleLimit, setVisibleLimit] = useState(PAGE_STEP);
  const [expandedRuleIdx, setExpandedRuleIdx] = useState<number | null>(null);

  const payloadRef = useRef<HTMLInputElement>(null);
  const loadingRef = useRef(false);

  // 隐藏内部自动优选探针规则
  const visibleRules = useMemo(
    () =>
      rules.filter((r) => {
        const target = `${r.proxy ?? ""} ${r.outbound ?? ""}`.toUpperCase();
        return !target.includes("AIM");
      }),
    [rules],
  );

  const bucketCounts = useMemo(() => {
    const counts = { all: visibleRules.length, proxy: 0, direct: 0, block: 0 };
    for (const r of visibleRules) {
      const target = r.proxy ?? r.outbound ?? "direct";
      counts[classifyPolicy(target)] += 1;
    }
    return counts;
  }, [visibleRules]);

  const filteredEffectiveRules = useMemo(() => {
    const q = effectiveQuery.trim().toLowerCase();
    return visibleRules.filter((r) => {
      const target = r.proxy ?? r.outbound ?? "—";
      if (effectiveBucket !== "all" && classifyPolicy(target) !== effectiveBucket) {
        return false;
      }
      if (!q) return true;
      return (
        r.payload.toLowerCase().includes(q) ||
        r.type.toLowerCase().includes(q) ||
        target.toLowerCase().includes(q)
      );
    });
  }, [visibleRules, effectiveQuery, effectiveBucket]);

  const quickPresets = useMemo(() => {
    const out: string[] = [];
    for (const name of policyOptions) {
      if (!out.includes(name)) out.push(name);
      if (out.length >= 5) break;
    }
    return out;
  }, [policyOptions]);

  const filteredPolicies = useMemo(() => {
    const q = pickerQuery.trim().toLowerCase();
    if (!q) return policyOptions;
    return policyOptions.filter((p) => p.toLowerCase().includes(q));
  }, [policyOptions, pickerQuery]);

  useEffect(() => {
    setVisibleLimit(PAGE_STEP);
  }, [effectiveQuery, effectiveBucket]);

  useEffect(() => {
    loadRules();
    getCustomRules()
      .then((r) => setCustom(r ?? []))
      .catch((e) => console.error("load custom rules failed:", e));
    getProxyGroups()
      .then((resp) => {
        const map =
          (resp as { proxies?: Record<string, { name: string }> }).proxies ?? {};
        const names = Object.values(map)
          .map((p) => p.name)
          .filter((n) => n && n !== "GLOBAL");
        setPolicyOptions(Array.from(new Set(["direct", "block", ...names])));
      })
      .catch(() => undefined);
  }, []);

  const loadRules = async () => {
    if (loadingRef.current) return;
    loadingRef.current = true;
    setLoading(true);
    try {
      const resp = (await getRules()) as { rules?: Rule[] };
      setRules(resp.rules ?? []);
    } catch (e) {
      console.error("load rules failed:", e);
    } finally {
      loadingRef.current = false;
      setLoading(false);
    }
  };

  const persist = async (next: string[]) => {
    if (saving) return;
    setSaving(true);
    try {
      await saveCustomRules(next);
      setCustom(next);
      toast.success(t("proxies.rules.saved"));
      void loadRules();
    } catch (e) {
      console.error("save custom rules failed:", e);
      toast.error(sanitizeUiErrorText(e, lang));
    } finally {
      setSaving(false);
    }
  };

  const handleAdd = () => {
    let p = payload.trim();
    if (!p) {
      toast.error(t("proxies.rules.err.emptyPayload"));
      return;
    }
    if (kind === "DOMAIN" || kind === "DOMAIN-SUFFIX") {
      p = extractRootDomain(p);
    }
    if (!p) {
      toast.error(t("proxies.rules.err.emptyPayload"));
      return;
    }
    const line = `${kind},${p},${policy.trim() || "direct"}`;
    if (custom.includes(line)) {
      toast.error(t("proxies.rules.err.exists"));
      return;
    }
    setPayload("");
    void persist([...custom, line]);
  };

  const applyPolicy = (nextPolicy: string) => {
    if (pickerIndex == null) return;
    const line = custom[pickerIndex];
    const parts = line.split(",").map((s) => s.trim());
    const next = `${parts[0]},${parts[1]},${nextPolicy}`;
    setPickerIndex(null);
    setPickerQuery("");
    if (next === line) return;
    void persist(custom.map((l, i) => (i === pickerIndex ? next : l)));
  };

  const move = (index: number, delta: number) => {
    const target = index + delta;
    if (target < 0 || target >= custom.length) return;
    const next = [...custom];
    [next[index], next[target]] = [next[target], next[index]];
    void persist(next);
  };

  const removeAt = (index: number) =>
    void persist(custom.filter((_, i) => i !== index));

  const pickerParts =
    pickerIndex != null ? (custom[pickerIndex] ?? "").split(",").map((s) => s.trim()) : null;
  const pickerCurrentPolicy = pickerParts?.[2] ?? "direct";
  const pickerBrand =
    pickerParts && shouldShowBrandAvatar(pickerParts[0] ?? "", pickerParts[1] ?? "")
      ? resolveAppBrand({ host: cleanBrandPayload(pickerParts[0] ?? "", pickerParts[1] ?? "") })
      : null;

  const displayedEffective = filteredEffectiveRules.slice(0, visibleLimit);
  const remainingCount = filteredEffectiveRules.length - displayedEffective.length;

  return (
    <div className="min-w-0 max-w-full space-y-3">
      <ProGate feature={Feature.Rules}>
        {/* 规则概览指标条 */}
        <div className="mb-3 grid grid-cols-2 gap-2 lg:grid-cols-4">
          <RuleStatCard
            label={t("proxies.rules.statCustom")}
            value={String(custom.length)}
            tone="text-accent"
          />
          <RuleStatCard
            label={t("proxies.rules.statEffective")}
            value={String(bucketCounts.all)}
            tone="text-text"
          />
          <RuleStatCard
            label={t("proxies.rules.statProxyDirect")}
            value={`${bucketCounts.proxy} / ${bucketCounts.direct}`}
            tone="text-emerald-600 dark:text-emerald-400"
          />
          <RuleStatCard
            label={t("proxies.rules.statBlock")}
            value={String(bucketCounts.block)}
            tone="text-rose-600 dark:text-rose-400"
          />
        </div>

        {/* 自定义规则卡片 */}
        <div className="prism-card mb-3 rounded-2xl p-3.5 sm:p-4">
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex min-w-0 items-center gap-3">
              <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-surge-blue/12 text-surge-blue">
                <ListFilter size={17} />
              </span>
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <h2 className="truncate text-[15px] font-bold tracking-tight text-text">
                    {t("proxies.rules.customTitle", { count: custom.length })}
                  </h2>
                </div>
                <p className="mt-0.5 text-xs text-gray-500">
                  {t("proxies.rules.customDesc")}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                setFormOpen((v) => !v);
                if (!formOpen) window.setTimeout(() => payloadRef.current?.focus(), 60);
              }}
              className={clsx(
                "pressable inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl px-3.5 py-2 text-xs font-semibold transition-colors",
                formOpen
                  ? "bg-surface-elevated text-text hover:bg-surface-hover"
                  : "bg-accent text-white shadow-sm hover:bg-accent-hover",
              )}
            >
              {formOpen ? <X size={13} /> : <Plus size={13} />}
              <span>{formOpen ? t("proxies.rules.collapseAdd") : t("proxies.rules.manualAdd")}</span>
            </button>
          </div>

          {formOpen && (
            <div className="mt-4 space-y-3 rounded-xl border border-border bg-surface-elevated/65 p-3.5">
              <div className="grid grid-cols-1 gap-2 md:grid-cols-[156px_minmax(0,1fr)_180px_auto]">
                <select
                  value={kind}
                  onChange={(e) => setKind(e.target.value)}
                  className="h-9 rounded-xl border border-border bg-surface-card px-3 font-mono text-xs font-medium text-text outline-none focus:border-accent"
                >
                  {RULE_TYPES.map((rt) => (
                    <option key={rt} value={rt}>
                      {rt}
                    </option>
                  ))}
                </select>
                <input
                  ref={payloadRef}
                  value={payload}
                  onChange={(e) => setPayload(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && handleAdd()}
                  placeholder={t("proxies.rules.payloadPlaceholder")}
                  className="h-9 min-w-0 rounded-xl border border-border bg-surface-card px-3 font-mono text-xs text-text placeholder:font-sans placeholder:text-gray-500 outline-none focus:border-accent"
                />
                <input
                  value={policy}
                  onChange={(e) => setPolicy(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && handleAdd()}
                  list="rule-policy-options"
                  placeholder={t("proxies.rules.policyPlaceholder")}
                  className="h-9 min-w-0 rounded-xl border border-border bg-surface-card px-3 text-xs text-text placeholder:text-gray-500 outline-none focus:border-accent"
                />
                <datalist id="rule-policy-options">
                  {policyOptions.map((n) => (
                    <option key={n} value={n} />
                  ))}
                </datalist>
                <button
                  type="button"
                  onClick={handleAdd}
                  disabled={saving}
                  className="pressable inline-flex h-9 items-center justify-center gap-1.5 whitespace-nowrap rounded-xl bg-accent px-4 text-xs font-semibold text-white shadow-sm transition-colors hover:bg-accent-hover disabled:opacity-50"
                >
                  <Plus size={14} />
                  <span>{t("proxies.rules.add")}</span>
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-gray-500">{t("proxies.rules.quickPresets")}:</span>
                {quickPresets.map((preset) => {
                  const active = (policy.trim() || "direct") === preset;
                  return (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => setPolicy(preset)}
                      className={clsx(
                        "whitespace-nowrap rounded-full px-2.5 py-0.5 text-[11px] font-medium transition-colors",
                        active
                          ? "bg-accent text-white"
                          : "bg-surface-card text-gray-400 border border-border hover:border-accent/40 hover:text-text",
                      )}
                    >
                      {preset}
                    </button>
                  );
                })}
              </div>

              <div className="space-y-0.5 text-[11px] text-gray-500">
                <p>{t("proxies.rules.policyHint")}</p>
                {(kind === "DOMAIN" || kind === "DOMAIN-SUFFIX") && (
                  <p>{t("proxies.rules.rootHint")}</p>
                )}
              </div>
            </div>
          )}

          {custom.length === 0 ? (
            !formOpen && (
              <div className="mt-4 rounded-xl border border-dashed border-border bg-surface-elevated/35 px-4 py-6 text-center text-xs text-gray-500">
                {t("proxies.rules.emptyCustom")}
              </div>
            )
          ) : (
            <div className="scroll-touch mt-4 max-h-80 space-y-2 overflow-y-auto pr-0.5">
              {custom.map((line, index) => {
                const parts = line.split(",").map((s) => s.trim());
                const rType = parts[0] ?? "";
                const rPayload = parts[1] ?? "";
                const rPolicy = parts[2] ?? "direct";
                const brand = shouldShowBrandAvatar(rType, rPayload)
                  ? resolveAppBrand({ host: cleanBrandPayload(rType, rPayload) })
                  : null;
                return (
                  <div
                    key={`${line}-${index}`}
                    onDoubleClick={() => {
                      setPickerIndex(index);
                      setPickerQuery("");
                    }}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-surface-elevated/55 px-3 py-2 transition-colors hover:border-accent/35 hover:bg-surface-elevated/90"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2.5">
                      <span className="w-6 shrink-0 text-center font-mono text-[10.5px] font-medium text-gray-500 tabular-nums">
                        #{index + 1}
                      </span>
                      {brand && <AppBrandAvatar brand={brand} size="xs" />}
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate font-mono text-[12.5px] font-medium text-text" title={rPayload}>
                            {rPayload}
                          </span>
                          {brand?.recognized && (
                            <span className="hidden shrink-0 text-[10.5px] text-gray-500 sm:inline">
                              {lang === "zh" ? brand.nameZh : brand.nameEn}
                            </span>
                          )}
                        </div>
                        <span
                          className={clsx(
                            "mt-0.5 inline-block font-mono text-[10px] font-semibold tracking-tight",
                            ruleTypeClass(rType),
                          )}
                        >
                          {rType}
                        </span>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-1 pl-8 sm:pl-0">
                      <button
                        type="button"
                        onClick={() => {
                          setPickerIndex(index);
                          setPickerQuery("");
                        }}
                        title={t("proxies.rules.pickPolicy")}
                        className={clsx(
                          "pressable inline-flex max-w-[140px] items-center gap-1 whitespace-nowrap rounded-lg px-2 py-1 text-[11px] font-semibold transition-opacity hover:opacity-85",
                          policyPillClass(rPolicy),
                        )}
                      >
                        <span className="truncate">{rPolicy}</span>
                        <Pencil size={10} className="shrink-0 opacity-75" />
                      </button>
                      <button
                        type="button"
                        onClick={() => move(index, -1)}
                        disabled={saving || index === 0}
                        className="rounded-lg p-1.5 text-gray-500 transition-colors hover:bg-surface-card hover:text-text disabled:opacity-25"
                      >
                        <ArrowUp size={13} />
                      </button>
                      <button
                        type="button"
                        onClick={() => move(index, 1)}
                        disabled={saving || index === custom.length - 1}
                        className="rounded-lg p-1.5 text-gray-500 transition-colors hover:bg-surface-card hover:text-text disabled:opacity-25"
                      >
                        <ArrowDown size={13} />
                      </button>
                      <button
                        type="button"
                        onClick={() => removeAt(index)}
                        disabled={saving}
                        className="rounded-lg p-1.5 text-gray-500 transition-colors hover:bg-rose-500/15 hover:text-rose-600 dark:hover:text-rose-400 disabled:opacity-25"
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* 生效规则卡片（只读 + 搜索 + 分类筛选 + 分页加载） */}
        <div className="prism-card rounded-2xl p-4 sm:p-5">
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex min-w-0 items-center gap-3">
              <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-surge-green/12 text-surge-green">
                <ListChecks size={17} />
              </span>
              <h2 className="truncate text-[15px] font-bold tracking-tight text-text">
                {t("proxies.rules.effectiveTitle", { count: filteredEffectiveRules.length })}
              </h2>
            </div>
            <button
              type="button"
              onClick={loadRules}
              disabled={loading}
              className="pressable inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl bg-surface-elevated px-3 py-1.5 text-xs font-medium text-gray-400 transition-colors hover:bg-surface-hover hover:text-text disabled:opacity-50"
            >
              <RefreshCw size={12} className={loading ? "animate-spin" : ""} />
              <span>{t("common.refresh")}</span>
            </button>
          </div>

          {visibleRules.length > 0 && (
            <div className="mt-3.5 space-y-2.5">
              <div className="flex items-center gap-2 rounded-xl border border-border bg-surface-elevated/80 px-3 py-1.5 focus-within:border-accent transition-colors">
                <Search size={13} className="shrink-0 text-gray-500" />
                <input
                  value={effectiveQuery}
                  onChange={(e) => setEffectiveQuery(e.target.value)}
                  placeholder={t("proxies.rules.searchEffective")}
                  className="min-w-0 flex-1 bg-transparent text-xs text-text placeholder:text-gray-500 outline-none"
                />
                {effectiveQuery && (
                  <button
                    type="button"
                    onClick={() => setEffectiveQuery("")}
                    className="rounded-full p-0.5 text-gray-500 hover:bg-surface-hover hover:text-text"
                  >
                    <X size={12} />
                  </button>
                )}
              </div>
              <div className="no-scrollbar scroll-x-strip flex items-center gap-1.5 overflow-x-auto">
                {(
                  [
                    ["all", "proxies.rules.filterAll", bucketCounts.all],
                    ["proxy", "proxies.rules.filterProxy", bucketCounts.proxy],
                    ["direct", "proxies.rules.filterDirect", bucketCounts.direct],
                    ["block", "proxies.rules.filterBlock", bucketCounts.block],
                  ] as const
                ).map(([bucket, key, cnt]) => {
                  const selected = effectiveBucket === bucket;
                  return (
                    <button
                      key={bucket}
                      type="button"
                      onClick={() => setEffectiveBucket(bucket)}
                      className={clsx(
                        "inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-3 py-1 text-xs font-medium transition-colors",
                        selected
                          ? "bg-accent text-white shadow-sm"
                          : "bg-surface-elevated text-gray-400 hover:bg-surface-hover hover:text-text",
                      )}
                    >
                      <span>{t(key)}</span>
                      <span className={clsx("font-mono text-[10px] tabular-nums", selected ? "text-white/85" : "text-gray-500")}>
                        {cnt}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {loading && rules.length === 0 ? (
            <div className="flex justify-center py-10">
              <Spinner />
            </div>
          ) : visibleRules.length === 0 ? (
            <p className="py-10 text-center text-xs text-gray-500">
              {t("proxies.rules.empty")}
            </p>
          ) : displayedEffective.length === 0 ? (
            <p className="py-10 text-center text-xs text-gray-500">
              {t("proxies.rules.emptyFilter")}
            </p>
          ) : (
            <>
              <div className="scroll-touch mt-3.5 max-h-[28rem] space-y-1.5 overflow-y-auto pr-0.5">
                {displayedEffective.map((rule, index) => {
                  const target = rule.proxy ?? rule.outbound ?? "—";
                  const brand = shouldShowBrandAvatar(rule.type, rule.payload)
                    ? resolveAppBrand({ host: cleanBrandPayload(rule.type, rule.payload) })
                    : null;
                  const isExpanded = expandedRuleIdx === index;
                  return (
                    <div
                      key={`${rule.type}-${rule.payload}-${index}`}
                      role="button"
                      tabIndex={0}
                      onClick={() => setExpandedRuleIdx(isExpanded ? null : index)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setExpandedRuleIdx(isExpanded ? null : index);
                        }
                      }}
                      className="flex cursor-pointer items-center justify-between gap-2.5 rounded-xl bg-surface-elevated/55 px-3 py-2 transition-colors hover:bg-surface-elevated"
                    >
                      <div className="flex min-w-0 flex-1 items-center gap-2.5">
                        <span className="w-7 shrink-0 text-right font-mono text-[10px] text-gray-500 tabular-nums">
                          {index + 1}
                        </span>
                        {brand && <AppBrandAvatar brand={brand} size="xs" />}
                        <div className="min-w-0 flex-1 sm:flex sm:items-center sm:gap-2.5">
                          <span
                            className={clsx(
                              "block shrink-0 font-mono text-[10.5px] font-semibold sm:w-28",
                              ruleTypeClass(rule.type),
                            )}
                          >
                            {rule.type}
                          </span>
                          <span
                            className={clsx(
                              "block min-w-0 flex-1 font-mono text-xs text-text",
                              isExpanded ? "break-all whitespace-normal" : "truncate",
                            )}
                            title={rule.payload}
                          >
                            {rule.payload || "*"}
                          </span>
                        </div>
                      </div>
                      <span
                        className={clsx(
                          "max-w-[36%] shrink-0 whitespace-nowrap rounded-lg px-2 py-0.5 text-[11px] font-semibold",
                          isExpanded ? "max-w-[48%] break-all whitespace-normal text-right" : "truncate",
                          policyPillClass(target),
                        )}
                        title={target}
                      >
                        {target}
                      </span>
                    </div>
                  );
                })}
              </div>
              {remainingCount > 0 && (
                <button
                  type="button"
                  onClick={() => setVisibleLimit((n) => n + PAGE_STEP)}
                  className="mt-3 flex w-full items-center justify-center gap-1.5 rounded-xl bg-surface-elevated py-2 text-xs font-medium text-text-secondary transition-colors hover:bg-surface-hover hover:text-text"
                >
                  <ChevronDown size={13} />
                  <span>{t("proxies.rules.loadMore", { count: remainingCount })}</span>
                </button>
              )}
            </>
          )}
        </div>
      </ProGate>

      {/* 策略选择器弹窗：Portal 挂载至 body */}
      {pickerIndex != null &&
        createPortal(
          <div
            className="modal-overlay fixed inset-0 z-[90] flex items-center justify-center bg-black/55 backdrop-blur-sm"
            onClick={() => {
              setPickerIndex(null);
              setPickerQuery("");
            }}
          >
            <div
              className="animate-modal-in flex max-h-[78%] w-full max-w-sm flex-col overflow-hidden rounded-2xl border border-border bg-surface-card p-5 shadow-2xl"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="mb-3.5 flex items-center gap-2.5">
                {pickerBrand && <AppBrandAvatar brand={pickerBrand} size="sm" />}
                <div className="min-w-0 flex-1">
                  <h3 className="text-sm font-semibold text-text">
                    {t("proxies.rules.pickPolicy")}
                  </h3>
                  {pickerParts?.[1] && (
                    <p className="truncate font-mono text-[11px] text-gray-500">
                      {pickerParts[1]}
                    </p>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setPickerIndex(null);
                    setPickerQuery("");
                  }}
                  className="rounded-lg p-1 text-gray-400 hover:bg-surface-hover hover:text-text"
                >
                  <X size={16} />
                </button>
              </div>
              <div className="mb-2.5 flex items-center gap-2 rounded-xl border border-border bg-surface-elevated px-3 py-2 focus-within:border-accent">
                <Search size={13} className="shrink-0 text-gray-500" />
                <input
                  autoFocus
                  value={pickerQuery}
                  onChange={(e) => setPickerQuery(e.target.value)}
                  placeholder={t("proxies.rules.searchPolicy")}
                  className="min-w-0 flex-1 bg-transparent text-xs text-text outline-none"
                />
              </div>
              <div className="min-h-0 flex-1 space-y-1 overflow-y-auto pr-0.5">
                {filteredPolicies.length === 0 ? (
                  <p className="py-8 text-center text-xs text-gray-500">
                    {t("proxies.rules.noPolicy")}
                  </p>
                ) : (
                  filteredPolicies.map((p) => {
                    const selected = p === pickerCurrentPolicy;
                    return (
                      <button
                        key={p}
                        type="button"
                        onClick={() => applyPolicy(p)}
                        className={clsx(
                          "flex w-full items-center justify-between gap-2 rounded-xl px-3 py-2.5 text-left text-xs transition-colors",
                          selected
                            ? "bg-accent/12 font-semibold text-accent"
                            : "text-text hover:bg-surface-elevated",
                        )}
                      >
                        <span className="truncate font-mono">{p}</span>
                        {selected && <Check size={14} className="shrink-0" />}
                      </button>
                    );
                  })
                )}
              </div>
            </div>
          </div>,
          document.body,
        )}
    </div>
  );
}

function RuleStatCard({
  label,
  value,
  tone,
}: {
  label: string;
  value: string;
  tone: string;
}) {
  return (
    <div className="prism-card card-sheen rounded-2xl px-3 py-2 sm:py-2.5">
      <div className="text-[11px] font-medium text-gray-500">{label}</div>
      <div className={clsx("mt-1 font-mono text-[16px] sm:text-[17px] font-bold leading-none tracking-tight tabular-nums", tone)}>
        {value}
      </div>
    </div>
  );
}
