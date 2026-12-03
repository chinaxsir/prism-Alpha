import { useState } from "react";
import { createPortal } from "react-dom";
import {
  ArrowRight,
  ArrowUpCircle,
  Check,
  Clock,
  Copy,
  ExternalLink,
  RefreshCw,
  ShieldBan,
  Ticket,
  X,
} from "lucide-react";

import { openExternalUrl, recheckAppControl, type VersionPolicy } from "@/api/ipc";
import { toast } from "@/components/ui/Toast";
import { useTranslation } from "@/i18n";
import { isDesktop } from "@/pro/gating";
import { useAppControlStore } from "@/stores/appControl";
import { useProStore } from "@/stores/pro";
import {
  dismissWarnForToday,
  formatDeadlineCountdown,
  formatVersionTag,
  isWarnDismissedToday,
  pickPolicyHighlights,
  pickPolicySummary,
  resolvePolicyDownloadTarget,
} from "@/utils/versionPolicy";

const SUPPORT_TICKET_URL = "https://prism.sarl/ticket";

function openExternally(url: string) {
  openExternalUrl(url).catch(() => {
    window.location.assign(url);
  });
}

async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // WKWebView 权限回落到隐式 textarea 复制
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

/** 顶部非阻塞商业提示条：
 *  1) 优雅退场（graceful force，运行中不断网，提示断开后需升级）；
 *  2) 日落宽限期（warn + 倒计时，支持每日忽略 1 次）。
 *  正常态与 optional 态恒返回 null，零高度占用。 */
export function AppControlBanner() {
  const { t, resolved: lang } = useTranslation();
  const controlBlock = useAppControlStore((s) => s.controlBlock);
  const versionPolicy = useAppControlStore((s) => s.versionPolicy);
  const warnDismissTick = useAppControlStore((s) => s.warnDismissTick);
  const setUpdateSheetOpen = useAppControlStore((s) => s.setUpdateSheetOpen);
  const bumpWarnDismiss = useAppControlStore((s) => s.bumpWarnDismiss);

  // 优雅退场态：内核仍在运行，展示柔和品牌蓝提示条，不强断当前会话
  if (controlBlock?.pendingDisconnect) {
    const policy = controlBlock.versionPolicy ?? versionPolicy;
    const latest = policy?.latestVersion ? formatVersionTag(policy.latestVersion) : null;
    const text = latest
      ? t("appControl.gracefulBanner", { latest })
      : t("appControl.gracefulBannerNoVer");
    return (
      <div className="mb-3 shrink-0 rounded-xl border border-accent/30 bg-accent/10 px-3.5 py-2.5 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <ArrowUpCircle size={16} className="shrink-0 text-accent" />
          <span className="text-xs leading-relaxed text-text truncate">{text}</span>
        </div>
        <button
          type="button"
          onClick={() => setUpdateSheetOpen(true)}
          className="shrink-0 rounded-lg bg-accent px-2.5 py-1 text-xs font-medium text-white hover:bg-accent-hover transition-colors"
        >
          {t("appControl.viewUpdate")}
        </button>
      </div>
    );
  }

  // 宽限期预警态：warn 且今日未忽略
  void warnDismissTick;
  if (
    !controlBlock &&
    versionPolicy?.status === "warn" &&
    !isWarnDismissedToday(versionPolicy)
  ) {
    const latest = formatVersionTag(versionPolicy.latestVersion ?? versionPolicy.minVersion);
    const countdown = formatDeadlineCountdown(versionPolicy.deadlineAt, Date.now(), lang);
    const text = countdown
      ? t("appControl.warnBanner", { countdown, latest })
      : t("appControl.warnBannerNoDate", { latest });
    return (
      <div className="mb-3 shrink-0 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 flex items-center justify-between gap-2.5">
        <div className="flex items-center gap-2.5 min-w-0">
          <Clock size={15} className="shrink-0 text-amber-500" />
          <span className="text-xs leading-relaxed text-text truncate">{text}</span>
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={() => setUpdateSheetOpen(true)}
            className="rounded-lg bg-amber-500/20 px-2.5 py-1 text-xs font-medium text-amber-600 dark:text-amber-300 hover:bg-amber-500/30 transition-colors"
          >
            {t("appControl.viewUpdate")}
          </button>
          <button
            type="button"
            onClick={() => {
              dismissWarnForToday(versionPolicy);
              bumpWarnDismiss();
            }}
            title={t("appControl.dismissToday")}
            aria-label={t("appControl.dismissToday")}
            className="rounded-lg p-1 text-text-muted hover:text-text transition-colors"
          >
            <X size={14} />
          </button>
        </div>
      </div>
    );
  }

  return null;
}

interface UpdateCardProps {
  policy: VersionPolicy | null;
  fallbackMessage?: string;
  required: boolean;
  onClose?: () => void;
}

function UpdateCard({ policy, fallbackMessage, required, onClose }: UpdateCardProps) {
  const { t, resolved: lang } = useTranslation();
  const rechecking = useAppControlStore((s) => s.rechecking);
  const setRechecking = useAppControlStore((s) => s.setRechecking);
  const setControlBlock = useAppControlStore((s) => s.setControlBlock);
  const setVersionPolicy = useAppControlStore((s) => s.setVersionPolicy);
  const entitlementAlpha = useProStore((s) => s.entitlement.alpha);
  const [copied, setCopied] = useState(false);

  const { primaryUrl, copyUrl, isAlpha } = resolvePolicyDownloadTarget(policy, entitlementAlpha);
  const currentTag = formatVersionTag(policy?.currentVersion);
  const latestTag = policy?.latestVersion ? formatVersionTag(policy.latestVersion) : null;
  const highlights = pickPolicyHighlights(policy, lang);
  const summary =
    pickPolicySummary(policy, lang) ||
    (fallbackMessage && !fallbackMessage.includes("https://prism.sarl") ? fallbackMessage : null) ||
    (required ? t("appControl.updateRequiredDesc") : t("appControl.updateOptionalDesc"));
  const title =
    policy?.title?.trim() ||
    (required ? t("appControl.versionBlocked") : t("appControl.updateAvailableTitle"));

  const handleCopy = async () => {
    const ok = await copyToClipboard(copyUrl);
    if (ok) {
      setCopied(true);
      toast.success(t("appControl.linkCopied"));
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  const handleRecheck = async () => {
    if (rechecking) return;
    setRechecking(true);
    try {
      const snap = await recheckAppControl();
      setControlBlock(snap.controlBlock);
      if (snap.versionPolicy) setVersionPolicy(snap.versionPolicy);
      if (required) {
        if (!snap.controlBlock) {
          toast.success(t("appControl.recheckCleared"));
        } else {
          toast.info(t("appControl.recheckStillBlocked"));
        }
      } else if (!snap.versionPolicy || snap.versionPolicy.status === "ok") {
        toast.success(t("appControl.upToDate"));
        onClose?.();
      }
    } catch (e) {
      toast.error(String(e));
    } finally {
      setRechecking(false);
    }
  };

  return (
    <div className="relative w-full max-w-sm rounded-2xl border border-border bg-surface-card p-6 shadow-2xl">
      {!required && onClose && (
        <button
          type="button"
          onClick={onClose}
          aria-label={t("common.cancel")}
          className="absolute right-4 top-4 rounded-lg p-1.5 text-text-muted hover:bg-surface-hover hover:text-text transition-colors"
        >
          <X size={16} />
        </button>
      )}

      <div className="flex flex-col items-center text-center">
        <span className="flex h-12 w-12 items-center justify-center rounded-2xl bg-accent/12 text-accent ring-1 ring-accent/20">
          <ArrowUpCircle size={24} />
        </span>

        <h2 className="mt-3.5 text-base font-semibold tracking-tight text-text">{title}</h2>

        {/* 版本对比胶囊 + 通道标识 */}
        <div className="mt-2.5 flex flex-wrap items-center justify-center gap-1.5 text-[11px] font-mono">
          {policy?.currentVersion && (
            <span className="rounded-md bg-surface px-2 py-0.5 text-text-muted border border-border">
              {t("appControl.currentVersion")} {currentTag}
            </span>
          )}
          {latestTag && (
            <>
              <ArrowRight size={12} className="text-text-muted" />
              <span className="rounded-md bg-accent/12 px-2 py-0.5 font-semibold text-accent border border-accent/25">
                {t("appControl.latestVersion")} {latestTag}
              </span>
            </>
          )}
          {isAlpha && (
            <span className="rounded-md bg-amber-500/15 px-2 py-0.5 font-sans font-medium text-amber-600 dark:text-amber-300">
              {t("appControl.alphaChannel")}
            </span>
          )}
        </div>

        <p className="mt-3 text-xs leading-relaxed text-text-muted">{summary}</p>
      </div>

      {/* 更新要点列表 */}
      {highlights.length > 0 && (
        <div className="mt-4 rounded-xl border border-border bg-surface/80 p-3.5 text-left">
          <div className="mb-2 text-[11px] font-medium text-text-muted">
            {t("appControl.highlightsTitle")}
          </div>
          <ul className="space-y-1.5">
            {highlights.map((item, idx) => (
              <li key={idx} className="flex items-start gap-2 text-xs leading-relaxed text-text">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-accent" />
                <span className="min-w-0 break-words">{item}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {isAlpha && (
        <p className="mt-3 text-[11px] leading-relaxed text-amber-600/90 dark:text-amber-300/90 text-center">
          {t("appControl.alphaDownloadHint")}
        </p>
      )}

      {/* 主操作 + 辅助操作 */}
      <div className="mt-5 space-y-2.5">
        <button
          type="button"
          onClick={() => openExternally(primaryUrl)}
          className="flex w-full items-center justify-center gap-2 rounded-xl bg-accent py-2.5 px-4 text-sm font-medium text-white hover:bg-accent-hover active:opacity-90 transition-all"
        >
          <ExternalLink size={15} />
          <span>{t("appControl.downloadNow")}</span>
        </button>

        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            onClick={handleCopy}
            className="flex items-center justify-center gap-1.5 rounded-xl border border-border bg-surface py-2 px-3 text-xs font-medium text-text hover:bg-surface-hover transition-colors"
          >
            {copied ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
            <span className="truncate">{t("appControl.copyDownloadUrl")}</span>
          </button>

          {required ? (
            <button
              type="button"
              onClick={handleRecheck}
              disabled={rechecking}
              className="flex items-center justify-center gap-1.5 rounded-xl border border-border bg-surface py-2 px-3 text-xs font-medium text-text hover:bg-surface-hover disabled:opacity-60 transition-colors"
            >
              <RefreshCw size={13} className={rechecking ? "animate-spin" : ""} />
              <span className="truncate">
                {rechecking ? t("appControl.rechecking") : t("appControl.recheck")}
              </span>
            </button>
          ) : (
            <button
              type="button"
              onClick={onClose}
              className="flex items-center justify-center rounded-xl border border-border bg-surface py-2 px-3 text-xs font-medium text-text-muted hover:bg-surface-hover hover:text-text transition-colors"
            >
              {t("appControl.later")}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

/** 全屏强制管控弹层：
 *  - version_blocked → 商业升级引导卡（品牌蓝，绝不用红盾）；
 *  - device_blocked / user_blocked → 独立风控限制卡（红盾 + 终端短码 + 工单出口）；
 *  - 桌面端从 top-9 起铺，保留 macOS TitleBar 最小化/关闭交通灯完全可用。 */
export function AppControlModal() {
  const { t } = useTranslation();
  const controlBlock = useAppControlStore((s) => s.controlBlock);
  const versionPolicy = useAppControlStore((s) => s.versionPolicy);
  const rechecking = useAppControlStore((s) => s.rechecking);
  const setRechecking = useAppControlStore((s) => s.setRechecking);
  const setControlBlock = useAppControlStore((s) => s.setControlBlock);
  const setVersionPolicy = useAppControlStore((s) => s.setVersionPolicy);
  const [refCopied, setRefCopied] = useState(false);

  if (!controlBlock || controlBlock.pendingDisconnect) {
    return null;
  }

  const desktopOffset = isDesktop() ? "top-11" : "top-0";

  const handleRecheckSecurity = async () => {
    if (rechecking) return;
    setRechecking(true);
    try {
      const snap = await recheckAppControl();
      setControlBlock(snap.controlBlock);
      if (snap.versionPolicy) setVersionPolicy(snap.versionPolicy);
      if (!snap.controlBlock) {
        toast.success(t("appControl.recheckCleared"));
      }
    } catch (e) {
      toast.error(String(e));
    } finally {
      setRechecking(false);
    }
  };

  const handleCopyRef = async (code: string) => {
    const ok = await copyToClipboard(code);
    if (ok) {
      setRefCopied(true);
      toast.success(t("appControl.deviceRefCopied"));
      window.setTimeout(() => setRefCopied(false), 1800);
    }
  };

  return createPortal(
    <div
      className={`fixed inset-x-0 bottom-0 ${desktopOffset} z-[100] flex items-center justify-center overflow-y-auto overscroll-contain bg-black/65 backdrop-blur-sm p-5`}
    >
      {controlBlock.reason === "version_blocked" ? (
        <UpdateCard
          policy={controlBlock.versionPolicy ?? versionPolicy}
          fallbackMessage={controlBlock.message}
          required
        />
      ) : (
        <div className="w-full max-w-sm rounded-2xl border border-latency-bad/35 bg-surface-card p-6 text-center shadow-2xl">
          <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-latency-bad/15 text-latency-bad ring-1 ring-latency-bad/25">
            <ShieldBan size={22} />
          </span>
          <h2 className="mt-3.5 text-base font-semibold text-text">
            {controlBlock.reason === "device_blocked"
              ? t("appControl.deviceBlocked")
              : controlBlock.reason === "user_blocked"
                ? t("appControl.userBlocked")
                : t("appControl.blocked")}
          </h2>
          <p className="mt-2.5 break-words text-xs leading-relaxed text-text-muted">
            {controlBlock.message}
          </p>

          {controlBlock.deviceShortId && (
            <button
              type="button"
              onClick={() => handleCopyRef(controlBlock.deviceShortId!)}
              className="mt-3.5 inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 py-1 text-[11px] font-mono text-text-muted hover:text-text transition-colors"
            >
              <span>
                {t("appControl.deviceRef")}: {controlBlock.deviceShortId}
              </span>
              {refCopied ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
            </button>
          )}

          <div className="mt-5 space-y-2.5">
            <button
              type="button"
              onClick={() => openExternally(SUPPORT_TICKET_URL)}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-accent py-2.5 px-4 text-sm font-medium text-white hover:bg-accent-hover transition-colors"
            >
              <Ticket size={15} />
              <span>{t("appControl.contactSupport")}</span>
            </button>
            <button
              type="button"
              onClick={handleRecheckSecurity}
              disabled={rechecking}
              className="flex w-full items-center justify-center gap-1.5 rounded-xl border border-border bg-surface py-2 px-3 text-xs font-medium text-text hover:bg-surface-hover disabled:opacity-60 transition-colors"
            >
              <RefreshCw size={13} className={rechecking ? "animate-spin" : ""} />
              <span>{rechecking ? t("appControl.rechecking") : t("appControl.recheck")}</span>
            </button>
          </div>
        </div>
      )}
    </div>,
    document.body,
  );
}

/** 非阻塞更新详情弹窗（从设置页「软件版本」徽章或顶部宽限期/优雅退场横幅点开） */
export function UpdateSheetModal() {
  const open = useAppControlStore((s) => s.updateSheetOpen);
  const setOpen = useAppControlStore((s) => s.setUpdateSheetOpen);
  const controlBlock = useAppControlStore((s) => s.controlBlock);
  const versionPolicy = useAppControlStore((s) => s.versionPolicy);

  if (!open) return null;
  // 若已进入全屏强阻断态，由 AppControlModal 唯一接管，避免双层弹窗叠加
  if (controlBlock && !controlBlock.pendingDisconnect) return null;

  const desktopOffset = isDesktop() ? "top-11" : "top-0";

  return createPortal(
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) setOpen(false);
      }}
      className={`fixed inset-x-0 bottom-0 ${desktopOffset} z-[95] flex items-center justify-center overflow-y-auto overscroll-contain bg-black/55 backdrop-blur-sm p-5`}
    >
      <UpdateCard
        policy={controlBlock?.versionPolicy ?? versionPolicy}
        fallbackMessage={controlBlock?.message}
        required={false}
        onClose={() => setOpen(false)}
      />
    </div>,
    document.body,
  );
}
