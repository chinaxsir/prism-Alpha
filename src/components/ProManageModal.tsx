import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import {
  ArrowUpCircle,
  Check,
  Copy,
  Download,
  ExternalLink,
  Fingerprint,
  RefreshCw,
  ShieldAlert,
  Smartphone,
  Sparkles,
  Tag,
  X,
} from "lucide-react";
import clsx from "clsx";

import { getDeviceId, openExternalUrl, type EntitlementState } from "@/api/ipc";
import { useAppVisible } from "@/hooks/useAppVisible";
import { useAppControlStore } from "@/stores/appControl";
import { useProStore } from "@/stores/pro";
import { toast } from "@/components/ui/Toast";
import { useTranslation } from "@/i18n";

/** 【APP-12 任务2.3】Prism Pro 授权信息弹窗
 *
 * 承载原 Settings 页 PRISM PRO 大表格的全部内容：
 * 设备 ID（带复制）/ 订阅方案 / 到期时间（含剩余）/ 设备名额 / 上次校验，
 * 底部保留「校验授权」「反向激活」两个操作。
 * 【APP58 任务3】移除 APP 版本行（版本号已在设置页「关于帮助」展示），
 * 「当前方案」统一更名为「订阅方案」。
 */

/** 授权状态 → 文案 key 与状态点颜色 */
const STATUS_META: Record<EntitlementState, { key: string; dot: string }> = {
  active: { key: "pro.status.active", dot: "bg-latency-good" },
  offline: { key: "pro.status.offline", dot: "bg-yellow-400" },
  expired: { key: "pro.status.expired", dot: "bg-latency-bad" },
  revoked: { key: "pro.status.revoked", dot: "bg-latency-bad" },
  inactive: { key: "pro.status.inactive", dot: "bg-gray-500" },
};

/** 服务端方案名 → 文案 key（API: free=试用版 / pro=Pro 订阅版 / team=终身买断版） */
const PLAN_LABEL: Record<string, string> = {
  free: "pro.plan.free",
  pro: "pro.plan.pro",
  team: "pro.plan.team",
};

function fmtDate(secs: number | null): string {
  if (!secs) return "—";
  return new Date(secs * 1000).toLocaleDateString();
}

/** Unix 秒 → "YYYY-MM-DD HH:mm"（本地时区），用于展示授权到期时间 */
export function fmtDateTime(secs: number | null): string {
  if (!secs) return "—";
  const d = new Date(secs * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** 距到期不足 3 天（用于「即将到期」黄色提醒） */
function expiringSoon(secs: number | null): boolean {
  if (!secs) return false;
  const diff = secs * 1000 - Date.now();
  return diff > 0 && diff < 3 * 86_400_000;
}

/** 状态标签：激活后按档位显示，未激活沿用状态文案 */
function statusTextT(
  plan: string | null,
  status: EntitlementState,
  t: (k: string) => string,
  alpha = false,
): string {
  if (status !== "active") return t(STATUS_META[status].key);
  // 【APP48】Alpha 内测授权独立文案：绝不显示成 Pro 订阅/团队买断
  if (alpha) return t("pro.status.alphaActive");
  if (plan === "team") return t("pro.status.teamPermanent");
  if (plan === "pro") return t("pro.status.proActive");
  if (plan === "free") return t("pro.status.freeActive");
  return t("pro.status.active");
}

/** 方案名展示（Settings 紧凑卡与授权详情弹窗共用） */
export function planTextT(
  plan: string | null,
  kind: string | null,
  t: (k: string) => string,
  alpha = false,
): string {
  // 【APP48】内测 Key 激活后固定展示「Alpha 内测版」
  if (alpha) return t("pro.plan.alpha");
  if (plan && PLAN_LABEL[plan]) return t(PLAN_LABEL[plan]);
  if (kind === "lifetime") return t("pro.plan.lifetime");
  if (kind === "subscription") return t("pro.plan.subscription");
  return "—";
}

interface Props {
  open: boolean;
  onClose: () => void;
}

export default function ProManageModal({ open, onClose }: Props) {
  const { t } = useTranslation();
  const appVisible = useAppVisible();
  const entitlement = useProStore((s) => s.entitlement);
  const proBusy = useProStore((s) => s.busy);
  const refreshPro = useProStore((s) => s.refresh);
  const pollStatus = useProStore((s) => s.pollStatus);
  const syncSeats = useProStore((s) => s.syncSeats);
  const deactivateDevice = useProStore((s) => s.deactivateDevice);
  const [deviceId, setDeviceId] = useState<string | null>(null);

  // 【APP-4 任务2】剩余天数：订阅版在到期时间旁展示
  const remainDays = (() => {
    const permanent =
      !entitlement.alpha &&
      (entitlement.plan === "team" ||
        (entitlement.kind === "lifetime" && !entitlement.expiresAt));
    if (permanent || !entitlement.expiresAt) return null;
    const ms = entitlement.expiresAt * 1000 - Date.now();
    if (Number.isNaN(ms) || ms <= 0) return null;
    return Math.ceil(ms / 86_400_000);
  })();

  useEffect(() => {
    if (!open) return;
    getDeviceId()
      .then(setDeviceId)
      .catch((e) => console.error("get device id failed:", e));
    // 打开弹窗即发起单次实时 /api/license/status 同步（不锁死「校验授权」按钮）：
    // 立即对齐管理后台的已激活设备数、到期时间与解绑态。
    void pollStatus().catch(() => undefined);
  }, [open, pollStatus]);

  // 弹窗打开且处于前台时实时同步设备名额：
  // 1) 从官网管理后台切回 App（visibilitychange/focus）立即同步一次；
  // 2) 仅在弹窗打开且可见时每 15 秒轻量刷新席位，关闭或退后台立即清理，保持零闲置耗电。
  useEffect(() => {
    if (!open || !appVisible) return;
    const onWake = () => {
      if (document.visibilityState === "visible") {
        void syncSeats();
      }
    };
    const timer = window.setInterval(() => {
      void syncSeats();
    }, 15_000);
    window.addEventListener("focus", onWake);
    document.addEventListener("visibilitychange", onWake);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onWake);
      document.removeEventListener("visibilitychange", onWake);
    };
  }, [open, appVisible, syncSeats]);

  const copyDeviceId = async () => {
    if (!deviceId) return;
    try {
      await navigator.clipboard.writeText(deviceId);
      toast.success(t("pro.deviceIdCopy"));
    } catch {
      toast.error(t("common.copyFailed"));
    }
  };

  // ipa-8：「立即校验」直连后端强制联网校验（verify_remote_forced），完成后给出明确 Toast
  const handleVerifyEntitlement = async () => {
    await refreshPro();
    const s = useProStore.getState();
    if (s.error) {
      const m = s.error;
      if (m.startsWith("rate_limited:")) {
        toast.error(
          t("pro.verifyTooFrequent", { secs: m.split(":")[1] ?? "30" }),
        );
      } else {
        toast.error(m);
      }
      return;
    }
    const st = s.entitlement.status;
    if (st === "active") {
      toast.success(t("pro.verifySuccess"));
    } else if (s.revokeReason === "unbound") {
      // IPA-3 任务2：设备被官网解绑 ≠ 授权到期，必须给出独立的重新激活引导
      toast.error(t("pro.verifyUnbound"));
    } else if (s.revokeReason === "alpha_unbound") {
      toast.error(t("pro.verifyAlphaUnbound"));
    } else if (s.revokeReason === "alpha_expired") {
      toast.error(t("pro.verifyAlphaExpired"));
    } else if (st === "expired" || st === "revoked") {
      toast.error(t("pro.verifyExpired"));
    } else if (st === "offline") {
      toast.info(t("pro.verifyOffline"));
    } else {
      toast.info(t("pro.verifyNone"));
    }
  };

  // 【APC4 任务1.2】反向激活：必须二次确认后才发起服务端解绑；
  // 429 按 retry_after 提示冷却时间，失败绝不清除本地授权。
  const [deactivating, setDeactivating] = useState(false);
  // 【APC5 任务2.1】单步反激活：移除 window.confirm，点击即刻生效。
  // 后端 deactivate_license_device 是串行等待（先 POST /deactivate-app 成功再清本地），
  // 失败（断网/403/429）时后端保留 Pro，前端展示具体错误文案。
  const handleDeactivate = async () => {
    if (deactivating) return;
    setDeactivating(true);
    try {
      await deactivateDevice();
      toast.success(t("pro.removedToast"));
      onClose();
    } catch (e) {
      const raw = String(e).replace(/^Error:\s*/, "");
      const m = raw.match(/rate_limited:(\d+)/);
      if (m) {
        const mins = Math.ceil(Number(m[1]) / 60);
        toast.error(t("pro.unbindRateLimited", { mins }));
      } else {
        toast.error(raw);
      }
    } finally {
      setDeactivating(false);
    }
  };

  if (!open) return null;

  const modalNode = (
    <div
      className="modal-overlay fixed inset-0 z-[999] flex touch-manipulation items-center justify-center bg-black/60 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="animate-modal-in scroll-touch max-h-full w-full max-w-md overflow-y-auto rounded-2xl border border-border bg-surface-card shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* 标题栏：左侧标题，右侧状态点 + 关闭 */}
        <div className="flex items-center justify-between px-5 pb-3 pt-4">
          <div className="flex items-center gap-2">
            <Sparkles size={16} className="text-accent" />
            <h3 className="text-sm font-semibold">{t("pro.infoTitle")}</h3>
          </div>
          <div className="flex items-center gap-2">
            <span className="flex items-center gap-1.5 text-xs text-gray-400">
              <span
                className={`inline-block h-1.5 w-1.5 rounded-full ${STATUS_META[entitlement.status].dot}`}
              />
              {statusTextT(
                entitlement.plan,
                entitlement.status,
                t,
                entitlement.alpha
              )}
            </span>
            <button
              onClick={onClose}
              className="rounded p-1 text-gray-400 transition-colors hover:bg-surface-hover hover:text-gray-200"
              aria-label="关闭"
            >
              <X size={16} />
            </button>
          </div>
        </div>

        {entitlement.status === "offline" && (
          <div className="flex items-start gap-2 border-y border-border bg-yellow-500/5 px-5 py-2.5 text-xs text-yellow-400">
            <ShieldAlert size={14} className="mt-0.5 shrink-0" />
            <span>{t("pro.offlineBanner")}</span>
          </div>
        )}

        {/* 买断超出版本范围：基础功能继续可用，Pro 功能受限，提供升级与授权内回退下载双入口 */}
        {entitlement.buyoutOutOfScope && (
          <div className="space-y-2 border-y border-border bg-amber-500/8 px-5 py-3 text-xs text-amber-700 dark:text-amber-300">
            <div className="flex items-start gap-2">
              <ShieldAlert size={14} className="mt-0.5 shrink-0" />
              <span>
                {t("pro.buyoutOutOfScopeBanner", {
                  included: entitlement.includedMajor ?? 1,
                })}
              </span>
            </div>
            <BuyoutActionButtons includedMajor={entitlement.includedMajor ?? 1} />
          </div>
        )}

        {/* 已到期：红色提示行（后端已自动停止全部 Pro 功能） */}
        {entitlement.status === "expired" && (
          <div className="flex items-start gap-2 border-y border-border bg-latency-bad/5 px-5 py-2.5 text-xs text-latency-bad">
            <ShieldAlert size={14} className="mt-0.5 shrink-0" />
            <span>
              {t("pro.expiredAt", {
                time: fmtDateTime(entitlement.expiresAt),
              })}
            </span>
          </div>
        )}

        <div className="border-t border-border">
          {/* 设备 ID：激活时与服务端绑定，点击复制 */}
          <button
            onClick={copyDeviceId}
            className="flex w-full items-center justify-between gap-3 overflow-hidden border-b border-border px-5 py-3 text-left transition-colors hover:bg-surface-hover/40"
          >
            <span className="flex min-w-0 items-center gap-3">
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-glass">
                <Fingerprint size={16} className="text-gray-400" />
              </span>
              <span className="min-w-0">
                <span className="block text-sm">{t("pro.deviceId")}</span>
                <span className="block text-[11px] text-gray-500">
                  {t("pro.deviceIdHint")}
                </span>
              </span>
            </span>
            <span className="flex min-w-0 items-center gap-1.5 font-mono text-[11px] text-gray-400">
              <span className="max-w-[150px] truncate">
                {deviceId ?? t("common.loading")}
              </span>
              <Copy size={12} className="shrink-0 text-gray-500" />
            </span>
          </button>

          <DetailRow
            icon={<Sparkles size={16} className="text-accent" />}
            iconBg="bg-accent/10"
            title={t("pro.currentPlan")}
            value={planTextT(
              entitlement.plan,
              entitlement.kind,
              t,
              entitlement.alpha
            )}
          />
          <DetailRow
            icon={<Check size={16} className="text-gray-400" />}
            title={t("pro.expiry")}
            value={
              <span className="flex items-center gap-1.5">
                {!entitlement.alpha &&
                (entitlement.plan === "team" ||
                  (entitlement.kind === "lifetime" && !entitlement.expiresAt))
                  ? t("pro.permanent")
                  : fmtDateTime(entitlement.expiresAt)}
                {/* 【APP-4 任务2】到期时间附剩余天数 */}
                {remainDays !== null && (
                  <span className="text-[11px] text-gray-500">
                    ({t("pro.remainDays", { days: remainDays })})
                  </span>
                )}
                {expiringSoon(entitlement.expiresAt) && (
                  <span className="text-[11px] text-yellow-400">
                    {t("pro.expiringSoon")}
                  </span>
                )}
              </span>
            }
          />
          {!entitlement.alpha &&
            entitlement.plan === "team" &&
            entitlement.includedMajor != null && (
              <DetailRow
                icon={<Tag size={15} className="text-surge-blue" />}
                iconBg="bg-surge-blue/10"
                title={t("pro.buyoutVersionScope")}
                subtitle={
                  entitlement.purchasedVersion
                    ? t("pro.buyoutPurchasedAt", {
                        ver: entitlement.purchasedVersion.startsWith("v")
                          ? entitlement.purchasedVersion
                          : `v${entitlement.purchasedVersion}`,
                      })
                    : undefined
                }
                value={t("pro.buyoutMajorSeries", {
                  major: entitlement.includedMajor,
                })}
              />
            )}
          {entitlement.maxSeats != null && (
            <DetailRow
              icon={<Smartphone size={16} className="text-gray-400" />}
              title={t("pro.seats")}
              value={`${entitlement.usedSeats ?? 1} / ${entitlement.maxSeats}`}
            />
          )}
          <DetailRow
            icon={<RefreshCw size={16} className="text-gray-400" />}
            title={t("pro.lastVerify")}
            value={fmtDate(entitlement.lastVerifiedAt)}
          />
        </div>

        {/* 底部操作：校验授权 / 反向激活 */}
        <div className="flex gap-2 px-5 py-4">
          <button
            onClick={handleVerifyEntitlement}
            disabled={proBusy}
            className="flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-surface-hover px-3 py-2 text-xs transition-colors hover:bg-glass-strong disabled:opacity-50"
          >
            <RefreshCw size={12} className={proBusy ? "animate-spin" : ""} />
            {proBusy ? t("pro.licensingBusy") : t("pro.verifyNow")}
          </button>
          {/* api-license-activate.md §1.1 & §4.8：Alpha 内测与试用版（plan=free）
              一律不支持客户端自行反激活，隐藏按钮并展示明确提示 */}
          {entitlement.alpha ? (
            <div className="flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-surface-hover px-3 py-2 text-center text-[11px] text-gray-400">
              {t("pro.alphaNoUnbind")}
            </div>
          ) : entitlement.plan === "free" ? (
            <div className="flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-surface-hover px-3 py-2 text-center text-[11px] text-gray-400">
              {t("pro.trialNoUnbind")}
            </div>
          ) : (
            <button
              onClick={handleDeactivate}
              disabled={deactivating}
              className="flex-1 rounded-lg bg-surface-hover px-3 py-2 text-xs text-gray-400 transition-colors hover:bg-latency-bad/20 hover:text-latency-bad disabled:cursor-not-allowed disabled:opacity-50"
            >
              {deactivating ? t("common.processing") : t("pro.remove")}
            </button>
          )}
        </div>
        <div className="border-t border-border/60 px-5 py-2.5 text-center">
          <button
            type="button"
            onClick={() => {
              openExternalUrl("https://prism.sarl/license").catch(() => {
                void navigator.clipboard?.writeText("https://prism.sarl/license");
              });
            }}
            className="inline-flex items-center gap-1 text-[11px] text-text-muted hover:text-accent transition-colors"
          >
            <span>{t("pro.manageWebLicense")}</span>
            <ExternalLink size={11} />
          </button>
        </div>
      </div>
    </div>
  );

  return typeof document !== "undefined"
    ? createPortal(modalNode, document.body)
    : modalNode;
}

/// 买断跨大版本双操作入口：前往官网升级大版本 / 下载当前授权末代安装包
function BuyoutActionButtons({ includedMajor }: { includedMajor: number }) {
  const { t } = useTranslation();
  const buyoutUpgrade = useAppControlStore((s) => s.versionPolicy?.buyoutUpgrade);
  const upgradeUrl =
    buyoutUpgrade?.upgradeUrl || "https://prism.sarl/dashboard/subscribe?upgrade=major";
  const fallbackUrl = buyoutUpgrade?.inScopeDownloadUrl;
  return (
    <div className="flex flex-wrap gap-2 pl-5">
      <button
        type="button"
        onClick={() => {
          openExternalUrl(upgradeUrl).catch(() => void navigator.clipboard?.writeText(upgradeUrl));
        }}
        className="inline-flex items-center gap-1 whitespace-nowrap rounded-lg bg-accent px-2.5 py-1 text-[11px] font-medium text-white hover:bg-accent-hover transition-colors"
      >
        <ArrowUpCircle size={12} />
        <span>{t("appControl.buyoutUpgradeBtn")}</span>
      </button>
      {fallbackUrl && (
        <button
          type="button"
          onClick={() => {
            openExternalUrl(fallbackUrl).catch(() => void navigator.clipboard?.writeText(fallbackUrl));
          }}
          className="inline-flex items-center gap-1 whitespace-nowrap rounded-lg border border-border bg-surface-card px-2.5 py-1 text-[11px] font-medium text-text hover:bg-surface-hover transition-colors"
        >
          <Download size={12} />
          <span>{t("appControl.buyoutFallbackBtn", { major: includedMajor })}</span>
        </button>
      )}
    </div>
  );
}

/// 授权详情行：图标 + 标题（可选副标题）+ 右侧值
function DetailRow({
  icon,
  iconBg = "bg-glass",
  title,
  subtitle,
  value,
}: {
  icon: React.ReactNode;
  iconBg?: string;
  title: string;
  subtitle?: string;
  value: React.ReactNode;
}) {
  return (
    <div className="flex items-center justify-between gap-3 border-b border-border px-5 py-3 last:border-b-0">
      <span className="flex min-w-0 items-center gap-3">
        <span
          className={clsx(
            "flex h-7 w-7 shrink-0 items-center justify-center rounded-md",
            iconBg
          )}
        >
          {icon}
        </span>
        <span className="min-w-0">
          <span className="block text-sm">{title}</span>
          {subtitle && (
            <span className="block truncate text-[11px] text-gray-500">{subtitle}</span>
          )}
        </span>
      </span>
      <span className="min-w-0 shrink-0 text-right text-xs text-gray-400">{value}</span>
    </div>
  );
}
