import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { listen } from "@tauri-apps/api/event";
import {
  ArrowRight,
  ArrowUpCircle,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  ExternalLink,
  FileText,
  FolderOpen,
  RefreshCw,
  ShieldBan,
  ShieldCheck,
  Ticket,
  WifiOff,
  X,
} from "lucide-react";

import {
  cancelDesktopUpdate,
  downloadDesktopUpdate,
  getGeoDbStatus,
  getKernelInfo,
  openDownloadedUpdate,
  openExternalUrl,
  recheckAppControl,
  updateGeoDatabases,
  type DownloadedUpdateInfo,
  type GeoDbStatus,
  type UpdateProgressEvent,
  type VersionPolicy,
} from "@/api/ipc";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";
import { formatBytes } from "@/utils/format";
import { toast } from "@/components/ui/Toast";
import { useTranslation } from "@/i18n";
import { isDesktop } from "@/pro/gating";
import { useAppControlStore } from "@/stores/appControl";
import { useProStore } from "@/stores/pro";
import {
  dismissOptionalVersion,
  dismissWarnForToday,
  formatDeadlineCountdown,
  formatVersionTag,
  hasUpdateBadge,
  isWarnDismissedToday,
  pickPolicyHighlights,
  pickPolicySummary,
  resolvePolicyDownloadTarget,
} from "@/utils/versionPolicy";

const SUPPORT_TICKET_URL = "https://prism.sarl/tickets";
const OFFICIAL_WEBSITE_URL = "https://prism.sarl";
const OFFICIAL_TERMS_URL = "https://prism.sarl/terms";
const OFFICIAL_PRIVACY_URL = "https://prism.sarl/privacy";

function openExternally(url: string) {
  openExternalUrl(url).catch(() => {
    void copyToClipboard(url).then((ok) => {
      if (ok) {
        toast.info(url);
      } else {
        window.open(url, "_blank", "noopener,noreferrer");
      }
    });
  });
}

function formatFriendlyRecheckError(
  err: unknown,
  t: (key: string, params?: Record<string, string | number>) => string,
): string {
  const raw = String(err ?? "");
  if (raw.includes("update_service_unavailable")) {
    return t("appControl.checkFailedServiceDesc");
  }
  return t("appControl.checkFailedNetworkDesc");
}

function formatCheckedTime(
  ts: number | null,
  t: (key: string, params?: Record<string, string | number>) => string,
): string {
  if (!ts) return t("appControl.notCheckedYet");
  if (Date.now() - ts < 15_000) return t("appControl.justNow");
  const d = new Date(ts);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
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
          onClick={() => setUpdateSheetOpen(true, "update")}
          className="shrink-0 whitespace-nowrap rounded-lg bg-accent px-2.5 py-1 text-xs font-medium text-white hover:bg-accent-hover transition-colors"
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
            onClick={() => setUpdateSheetOpen(true, "update")}
            className="shrink-0 whitespace-nowrap rounded-lg bg-amber-500/20 px-2.5 py-1 text-xs font-medium text-amber-600 dark:text-amber-300 hover:bg-amber-500/30 transition-colors"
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
  const setRecheckError = useAppControlStore((s) => s.setRecheckError);
  const setLastCheckedAt = useAppControlStore((s) => s.setLastCheckedAt);
  const setControlBlock = useAppControlStore((s) => s.setControlBlock);
  const setVersionPolicy = useAppControlStore((s) => s.setVersionPolicy);
  const setUpdateSheetOpen = useAppControlStore((s) => s.setUpdateSheetOpen);
  const bumpWarnDismiss = useAppControlStore((s) => s.bumpWarnDismiss);
  const entitlementAlpha = useProStore((s) => s.entitlement.alpha);
  const [copied, setCopied] = useState(false);
  const desktop = isDesktop();
  const [dlBusy, setDlBusy] = useState(false);
  const [dlProgress, setDlProgress] = useState<UpdateProgressEvent | null>(null);
  const [dlReady, setDlReady] = useState<DownloadedUpdateInfo | null>(null);
  const [dlError, setDlError] = useState<string | null>(null);

  const { primaryUrl, copyUrl, notesUrl, isAlpha } = resolvePolicyDownloadTarget(
    policy,
    entitlementAlpha,
  );
  // 桌面端稳定版且具备官方安装包直链（非网页页）时，支持应用内流式下载 + SHA-256 校验 + 一键安装
  const canInAppDownload =
    desktop &&
    !isAlpha &&
    Boolean(policy?.downloadUrl) &&
    !primaryUrl.endsWith("/downloads") &&
    !primaryUrl.endsWith("/alpha");

  useEffect(() => {
    if (!desktop) return;
    const unlisten = listen<UpdateProgressEvent>("updater://progress", (e) => {
      if (e.payload) setDlProgress(e.payload);
    });
    return () => {
      void unlisten.then((fn) => fn());
    };
  }, [desktop]);

  const handleInAppDownload = async () => {
    if (dlBusy) return;
    setDlBusy(true);
    setDlError(null);
    setDlReady(null);
    setDlProgress({
      downloadedBytes: 0,
      totalBytes: policy?.fileSize ?? null,
      percent: 0,
      stage: "downloading",
      fileName: "",
    });
    try {
      const info = await downloadDesktopUpdate(
        primaryUrl,
        policy?.latestVersion || "latest",
        policy?.sha256 ?? null,
      );
      setDlReady(info);
      toast.success(t("appControl.downloadVerifiedToast"));
    } catch (e) {
      const msg = sanitizeUiErrorText(e, lang);
      if (!String(e).includes("已取消")) {
        setDlError(msg);
      }
      setDlProgress(null);
    } finally {
      setDlBusy(false);
    }
  };

  const handleOpenInstaller = async () => {
    if (!dlReady) return;
    try {
      await openDownloadedUpdate(dlReady.filePath);
      toast.success(t("appControl.installerLaunched"));
    } catch (e) {
      toast.error(String(e));
    }
  };

  const handleCancelDownload = () => {
    void cancelDesktopUpdate();
    setDlBusy(false);
    setDlProgress(null);
  };
  const currentTag = formatVersionTag(policy?.currentVersion);
  const latestTag = policy?.latestVersion ? formatVersionTag(policy.latestVersion) : null;
  const highlights = pickPolicyHighlights(policy, lang);
  const warnCountdown =
    policy?.status === "warn"
      ? formatDeadlineCountdown(policy.deadlineAt, Date.now(), lang)
      : null;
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
    setRecheckError(null);
    setRechecking(true);
    try {
      const snap = await recheckAppControl();
      setControlBlock(snap.controlBlock);
      if (snap.versionPolicy) setVersionPolicy(snap.versionPolicy);
      setLastCheckedAt(Date.now());
      if (required) {
        if (!snap.controlBlock) {
          toast.success(t("appControl.recheckCleared"));
        } else {
          toast.info(t("appControl.recheckStillBlocked"));
        }
      } else if (!snap.versionPolicy || snap.versionPolicy.status === "ok") {
        setUpdateSheetOpen(true, "status");
      }
    } catch (e) {
      if (required) {
        toast.error(formatFriendlyRecheckError(e, t));
      } else {
        setRecheckError(String(e));
        setUpdateSheetOpen(true, "status");
      }
    } finally {
      setRechecking(false);
    }
  };

  const handleSecondaryDismiss = () => {
    if (policy?.status === "warn") {
      dismissWarnForToday(policy);
      bumpWarnDismiss();
    } else if (policy?.status === "optional") {
      dismissOptionalVersion(policy);
    }
    onClose?.();
  };

  return (
    <div className="animate-modal-in scroll-touch relative max-h-full w-full max-w-sm overflow-y-auto rounded-2xl border border-border bg-surface-card p-6 shadow-2xl">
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
        <span
          className={`flex h-12 w-12 items-center justify-center rounded-2xl ring-1 ${
            policy?.status === "warn" && !required
              ? "bg-amber-500/12 text-amber-500 ring-amber-500/25"
              : "bg-accent/12 text-accent ring-accent/20"
          }`}
        >
          {policy?.status === "warn" && !required ? (
            <Clock size={23} />
          ) : (
            <ArrowUpCircle size={24} />
          )}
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

        {warnCountdown && !required && (
          <div className="mt-2 inline-flex items-center gap-1 rounded-full border border-amber-500/25 bg-amber-500/10 px-2.5 py-0.5 text-[11px] font-medium text-amber-600 dark:text-amber-300">
            <Clock size={11} />
            <span>{t("appControl.warnDeadlinePill", { countdown: warnCountdown })}</span>
          </div>
        )}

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

      {/* 桌面端应用内下载进度与 SHA-256 校验结果卡 */}
      {canInAppDownload && (dlBusy || dlReady || dlError) && (
        <div className="mt-3.5 rounded-xl border border-border bg-surface/80 p-3 text-left text-xs space-y-2">
          {dlBusy && dlProgress && (
            <>
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-medium text-text">
                  {dlProgress.stage === "verifying"
                    ? t("appControl.verifyingSha256")
                    : t("appControl.downloadingPkg")}
                </span>
                <span className="font-mono text-text-muted tabular-nums">
                  {dlProgress.totalBytes
                    ? `${formatBytes(dlProgress.downloadedBytes)} / ${formatBytes(dlProgress.totalBytes)} (${dlProgress.percent}%)`
                    : formatBytes(dlProgress.downloadedBytes)}
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-hover">
                <div
                  className="h-full rounded-full bg-accent transition-all duration-150"
                  style={{ width: `${Math.max(4, dlProgress.percent)}%` }}
                />
              </div>
              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={handleCancelDownload}
                  className="text-[11px] text-text-muted hover:text-text"
                >
                  {t("common.cancel")}
                </button>
              </div>
            </>
          )}
          {dlReady && !dlBusy && (
            <div className="space-y-1.5">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold text-emerald-500">
                <ShieldCheck size={14} className="shrink-0" />
                <span className="truncate">
                  {dlReady.verifiedAgainstExpected
                    ? t("appControl.sha256Matched")
                    : t("appControl.sha256Computed")}
                </span>
              </div>
              <div className="font-mono text-[10px] text-text-muted break-all">
                {dlReady.fileName} ({formatBytes(dlReady.bytes)})
              </div>
            </div>
          )}
          {dlError && !dlBusy && (
            <div className="text-[11px] text-amber-500 leading-relaxed break-words">
              {dlError}
            </div>
          )}
        </div>
      )}

      {/* 主操作 + 辅助操作 */}
      <div className="mt-5 space-y-2.5">
        {canInAppDownload && dlReady ? (
          <button
            type="button"
            onClick={() => void handleOpenInstaller()}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 py-2.5 px-4 text-sm font-medium text-white hover:bg-emerald-600 active:opacity-90 transition-all"
          >
            <FolderOpen size={15} />
            <span>{t("appControl.installNow")}</span>
          </button>
        ) : canInAppDownload ? (
          <button
            type="button"
            disabled={dlBusy}
            onClick={() => void handleInAppDownload()}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-accent py-2.5 px-4 text-sm font-medium text-white hover:bg-accent-hover active:opacity-90 disabled:opacity-60 transition-all"
          >
            <Download size={15} className={dlBusy ? "animate-bounce" : ""} />
            <span>
              {dlBusy ? t("appControl.downloadingPkg") : t("appControl.inAppDownloadNow")}
            </span>
          </button>
        ) : (
          <button
            type="button"
            onClick={() => openExternally(primaryUrl)}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-accent py-2.5 px-4 text-sm font-medium text-white hover:bg-accent-hover active:opacity-90 transition-all"
          >
            <ExternalLink size={15} />
            <span>{t("appControl.downloadNow")}</span>
          </button>
        )}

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
              onClick={handleSecondaryDismiss}
              className="flex items-center justify-center rounded-xl border border-border bg-surface py-2 px-3 text-xs font-medium text-text-muted hover:bg-surface-hover hover:text-text transition-colors"
            >
              {policy?.status === "warn" ? t("appControl.dismissToday") : t("appControl.later")}
            </button>
          )}
        </div>

        {/* 底部轻量入口：查看更新日志 & 手动重检 */}
        <div className="flex items-center justify-center gap-4 pt-1 text-[11px] text-text-muted">
          <button
            type="button"
            onClick={() => openExternally(notesUrl)}
            className="inline-flex items-center gap-1 hover:text-text transition-colors"
          >
            <FileText size={11} />
            <span>{t("appControl.viewChangelog")}</span>
          </button>
          {!required && (
            <button
              type="button"
              onClick={handleRecheck}
              disabled={rechecking}
              className="inline-flex items-center gap-1 hover:text-text disabled:opacity-50 transition-colors"
            >
              <RefreshCw size={11} className={rechecking ? "animate-spin" : ""} />
              <span>{rechecking ? t("appControl.rechecking") : t("appControl.recheck")}</span>
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

/** 商业化版本与更新状态中心（设置页点击「软件版本」弹出）：
 *  - 检查中：品牌加载态 + 本地真实版本/通道/内核信息；
 *  - 已是最新：绿盾校验态 + 当前版本/官方最新/通道/内核/检查时间 + 重检与更新日志；
 *  - 网络/服务异常：友好引导 + 一键重试与官网直达（绝不暴露底层报错或误报内核启动失败）。 */
function VersionCenterCard({
  policy,
  onClose,
}: {
  policy: VersionPolicy | null;
  onClose: () => void;
}) {
  const { t, resolved: lang } = useTranslation();
  const rechecking = useAppControlStore((s) => s.rechecking);
  const recheckError = useAppControlStore((s) => s.recheckError);
  const lastCheckedAt = useAppControlStore((s) => s.lastCheckedAt);
  const setRechecking = useAppControlStore((s) => s.setRechecking);
  const setRecheckError = useAppControlStore((s) => s.setRecheckError);
  const setLastCheckedAt = useAppControlStore((s) => s.setLastCheckedAt);
  const setControlBlock = useAppControlStore((s) => s.setControlBlock);
  const setVersionPolicy = useAppControlStore((s) => s.setVersionPolicy);
  const setUpdateSheetOpen = useAppControlStore((s) => s.setUpdateSheetOpen);
  const entitlementAlpha = useProStore((s) => s.entitlement.alpha);

  const [localVersion, setLocalVersion] = useState("");
  const [kernelVersion, setKernelVersion] = useState("");
  const [geoStatus, setGeoStatus] = useState<GeoDbStatus | null>(null);
  const [geoUpdating, setGeoUpdating] = useState(false);

  useEffect(() => {
    let mounted = true;
    import("@tauri-apps/api/app")
      .then((m) => m.getVersion())
      .then((v) => {
        if (mounted && v) setLocalVersion(v);
      })
      .catch(() => undefined);
    getKernelInfo()
      .then((info) => {
        if (mounted && info?.version) setKernelVersion(info.version);
      })
      .catch(() => undefined);
    getGeoDbStatus()
      .then((st) => {
        if (mounted) setGeoStatus(st);
      })
      .catch(() => undefined);
    return () => {
      mounted = false;
    };
  }, []);

  const handleUpdateGeo = async () => {
    if (geoUpdating) return;
    setGeoUpdating(true);
    try {
      const res = await updateGeoDatabases();
      setGeoStatus(res.status);
      toast.success(
        res.updated
          ? t("settings.toolGeoDbUpdatedToast")
          : t("settings.toolGeoDbUpToDateToast"),
      );
    } catch (e) {
      toast.error(sanitizeUiErrorText(e, lang));
    } finally {
      setGeoUpdating(false);
    }
  };

  const { primaryUrl, notesUrl, isAlpha } = resolvePolicyDownloadTarget(policy, entitlementAlpha);
  const currentTag = formatVersionTag(localVersion || policy?.currentVersion);
  const latestTag = policy?.latestVersion ? formatVersionTag(policy.latestVersion) : null;

  const handleRecheck = async () => {
    if (rechecking) return;
    setRecheckError(null);
    setRechecking(true);
    try {
      const snap = await recheckAppControl();
      setControlBlock(snap.controlBlock);
      if (snap.versionPolicy) setVersionPolicy(snap.versionPolicy);
      setLastCheckedAt(Date.now());
      setRecheckError(null);
      if (snap.controlBlock && !snap.controlBlock.pendingDisconnect) {
        return;
      }
      if (hasUpdateBadge(snap.versionPolicy)) {
        setUpdateSheetOpen(true, "update");
      }
    } catch (e) {
      setRecheckError(String(e));
    } finally {
      setRechecking(false);
    }
  };

  const isFailed = !rechecking && Boolean(recheckError);

  return (
    <div className="animate-modal-in scroll-touch relative max-h-full w-full max-w-sm overflow-y-auto rounded-2xl border border-border bg-surface-card p-6 shadow-2xl">
      <button
        type="button"
        onClick={onClose}
        aria-label={t("common.close")}
        className="absolute right-4 top-4 rounded-lg p-1.5 text-text-muted hover:bg-surface-hover hover:text-text transition-colors"
      >
        <X size={16} />
      </button>

      <div className="flex flex-col items-center text-center">
        {rechecking ? (
          <span className="flex h-12 w-12 items-center justify-center rounded-2xl bg-accent/12 text-accent ring-1 ring-accent/20">
            <RefreshCw size={22} className="animate-spin" />
          </span>
        ) : isFailed ? (
          <span className="flex h-12 w-12 items-center justify-center rounded-2xl bg-amber-500/12 text-amber-500 ring-1 ring-amber-500/25">
            <WifiOff size={22} />
          </span>
        ) : (
          <span className="flex h-12 w-12 items-center justify-center rounded-2xl bg-emerald-500/12 text-emerald-500 ring-1 ring-emerald-500/25">
            <CheckCircle2 size={24} />
          </span>
        )}

        <h2 className="mt-3.5 text-base font-semibold tracking-tight text-text">
          {rechecking
            ? t("appControl.checkingTitle")
            : isFailed
              ? t("appControl.checkFailedTitle")
              : t("appControl.upToDateTitle")}
        </h2>

        <p className="mt-2 text-xs leading-relaxed text-text-muted">
          {rechecking
            ? t("appControl.checkingDesc")
            : isFailed
              ? formatFriendlyRecheckError(recheckError, t)
              : t("appControl.upToDateDesc")}
        </p>
      </div>

      {/* 真实版本与运行环境详情卡 */}
      <div className="mt-4 divide-y divide-border/70 rounded-xl border border-border bg-surface/80 text-xs">
        <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
          <span className="shrink-0 text-text-muted">{t("appControl.currentVersionLabel")}</span>
          <div className="flex items-center gap-1.5 min-w-0">
            <span className="font-mono font-medium text-text truncate">{currentTag}</span>
            <span
              className={`shrink-0 whitespace-nowrap rounded-md px-1.5 py-0.5 text-[10px] font-medium ${
                isAlpha
                  ? "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                  : "bg-accent/12 text-accent"
              }`}
            >
              {isAlpha ? t("appControl.alphaChannel") : t("appControl.stableChannel")}
            </span>
          </div>
        </div>

        {!isFailed && latestTag && (
          <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
            <span className="shrink-0 text-text-muted">{t("appControl.latestVersionLabel")}</span>
            <span className="font-mono text-text truncate">{latestTag}</span>
          </div>
        )}

        {kernelVersion && (
          <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
            <span className="shrink-0 text-text-muted">{t("appControl.kernelLabel")}</span>
            <span className="font-mono text-text truncate">Prism Core v{kernelVersion}</span>
          </div>
        )}

        {/* 路由规则库版本信息归入软件版本中心，支持原地刷新 */}
        {geoStatus && (
          <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
            <span className="shrink-0 text-text-muted">{t("appControl.geoDbLabel")}</span>
            <div className="flex items-center gap-1.5 min-w-0">
              <span className="font-mono text-text truncate">
                {geoStatus.source === "online"
                  ? t("appControl.geoDbOnline", {
                      ver:
                        geoStatus.version ||
                        (geoStatus.updatedAt > 0
                          ? new Date(geoStatus.updatedAt * 1000).toLocaleDateString()
                          : geoStatus.appVersion),
                    })
                  : t("appControl.geoDbBundled", { ver: geoStatus.appVersion })}
              </span>
              <button
                type="button"
                disabled={geoUpdating}
                onClick={() => void handleUpdateGeo()}
                title={t("settings.toolGeoDbUpdateBtn")}
                className="shrink-0 rounded-md p-1 text-text-muted hover:bg-surface-hover hover:text-accent disabled:opacity-50 transition-colors"
              >
                <RefreshCw size={11} className={geoUpdating ? "animate-spin text-accent" : ""} />
              </button>
            </div>
          </div>
        )}

        <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
          <span className="shrink-0 text-text-muted">{t("appControl.checkedAtLabel")}</span>
          <span className="font-mono text-text-muted truncate">
            {rechecking ? t("appControl.rechecking") : formatCheckedTime(lastCheckedAt, t)}
          </span>
        </div>
      </div>

      {/* 买断版跨大版本提示：小版本更新自动封顶在授权范围内，新大版本透明告知不诱导覆盖 */}
      {policy?.buyoutUpgrade?.available && (
        <div className="mt-3 rounded-xl border border-amber-500/25 bg-amber-500/8 p-3 text-left text-xs">
          <div className="flex items-center justify-between gap-2 font-medium text-amber-700 dark:text-amber-300">
            <span>
              {t("appControl.buyoutMajorTitle", {
                ver: formatVersionTag(policy.buyoutUpgrade.latestVersion),
              })}
            </span>
            <span className="shrink-0 rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-mono">
              {policy.buyoutUpgrade.includedMajor}.x
            </span>
          </div>
          <p className="mt-1 text-[11px] leading-relaxed text-text-secondary">
            {t("appControl.buyoutMajorDesc", {
              included: policy.buyoutUpgrade.includedMajor,
              latest: policy.buyoutUpgrade.latestMajor,
            })}
          </p>
          <div className="mt-2.5 flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => {
                const url = policy.buyoutUpgrade?.upgradeUrl || "https://prism.sarl/dashboard/subscribe?upgrade=major";
                openExternalUrl(url).catch(() => void navigator.clipboard?.writeText(url));
              }}
              className="inline-flex items-center gap-1 whitespace-nowrap rounded-lg bg-accent px-2.5 py-1.5 text-[11px] font-medium text-white hover:bg-accent-hover transition-colors"
            >
              <ArrowUpCircle size={12} />
              <span>{t("appControl.buyoutUpgradeBtn")}</span>
            </button>
            {policy.buyoutUpgrade.inScopeDownloadUrl && (
              <button
                type="button"
                onClick={() => {
                  const url = policy.buyoutUpgrade?.inScopeDownloadUrl;
                  if (!url) return;
                  openExternalUrl(url).catch(() => void navigator.clipboard?.writeText(url));
                }}
                className="inline-flex items-center gap-1 whitespace-nowrap rounded-lg border border-border bg-surface-card px-2.5 py-1.5 text-[11px] font-medium text-text hover:bg-surface-hover transition-colors"
              >
                <Download size={12} />
                <span>
                  {t("appControl.buyoutFallbackBtn", {
                    major: policy.buyoutUpgrade.includedMajor,
                  })}
                </span>
              </button>
            )}
          </div>
        </div>
      )}

      {/* 操作区 */}
      <div className="mt-5 grid grid-cols-2 gap-2">
        <button
          type="button"
          onClick={handleRecheck}
          disabled={rechecking}
          className={`flex items-center justify-center gap-1.5 rounded-xl py-2.5 px-3 text-xs font-medium transition-colors disabled:opacity-60 ${
            isFailed
              ? "bg-accent text-white hover:bg-accent-hover"
              : "border border-border bg-surface text-text hover:bg-surface-hover"
          }`}
        >
          <RefreshCw size={13} className={rechecking ? "animate-spin" : ""} />
          <span className="truncate">
            {rechecking
              ? t("appControl.rechecking")
              : isFailed
                ? t("appControl.retryCheck")
                : t("appControl.checkNow")}
          </span>
        </button>

        <button
          type="button"
          onClick={() => openExternally(isFailed ? primaryUrl : notesUrl)}
          className="flex items-center justify-center gap-1.5 rounded-xl border border-border bg-surface py-2.5 px-3 text-xs font-medium text-text hover:bg-surface-hover transition-colors"
        >
          {isFailed ? <ExternalLink size={13} /> : <FileText size={13} />}
          <span className="truncate">
            {isFailed ? t("appControl.openWebsite") : t("appControl.viewChangelog")}
          </span>
        </button>
      </div>

      {/* 极简合规与官网入口收纳于软件版本详情底部，不占用设置主列表空间 */}
      <div className="mt-4 flex items-center justify-center gap-2.5 text-[11px] text-text-muted">
        <button
          type="button"
          onClick={() => openExternally(OFFICIAL_WEBSITE_URL)}
          className="hover:text-accent transition-colors"
        >
          {t("settings.helpWebsite")}
        </button>
        <span className="opacity-35">·</span>
        <button
          type="button"
          onClick={() => openExternally(OFFICIAL_TERMS_URL)}
          className="hover:text-accent transition-colors"
        >
          {t("settings.helpTerms")}
        </button>
        <span className="opacity-35">·</span>
        <button
          type="button"
          onClick={() => openExternally(OFFICIAL_PRIVACY_URL)}
          className="hover:text-accent transition-colors"
        >
          {t("settings.helpPrivacy")}
        </button>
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
  const setLastCheckedAt = useAppControlStore((s) => s.setLastCheckedAt);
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
      setLastCheckedAt(Date.now());
      if (!snap.controlBlock) {
        toast.success(t("appControl.recheckCleared"));
      }
    } catch (e) {
      toast.error(formatFriendlyRecheckError(e, t));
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
      className={`modal-overlay fixed inset-x-0 bottom-0 ${desktopOffset} z-[100] flex items-center justify-center overflow-y-auto bg-black/65 backdrop-blur-sm`}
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

/** 非阻塞版本与更新弹窗：
 *  - 启动自动发现新版本（optional/warn）或点击横幅「查看更新」→ 展示商业升级卡；
 *  - 设置页点击「软件版本」→ 展示版本与更新中心（检查中 / 已是最新 / 发现新版 / 离线重试）。 */
export function UpdateSheetModal() {
  const open = useAppControlStore((s) => s.updateSheetOpen);
  const mode = useAppControlStore((s) => s.updateSheetMode);
  const setOpen = useAppControlStore((s) => s.setUpdateSheetOpen);
  const controlBlock = useAppControlStore((s) => s.controlBlock);
  const versionPolicy = useAppControlStore((s) => s.versionPolicy);
  const rechecking = useAppControlStore((s) => s.rechecking);
  const recheckError = useAppControlStore((s) => s.recheckError);

  if (!open) return null;
  // 若已进入全屏强阻断态，由 AppControlModal 唯一接管，避免双层弹窗叠加
  if (controlBlock && !controlBlock.pendingDisconnect) return null;

  const effectivePolicy = controlBlock?.versionPolicy ?? versionPolicy;
  const showStatusCenter =
    mode === "status" &&
    (rechecking || Boolean(recheckError) || !hasUpdateBadge(effectivePolicy));

  const handleClose = () => {
    if (!showStatusCenter && effectivePolicy?.status === "optional") {
      dismissOptionalVersion(effectivePolicy);
    }
    setOpen(false);
  };

  const desktopOffset = isDesktop() ? "top-11" : "top-0";

  return createPortal(
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) handleClose();
      }}
      className={`modal-overlay fixed inset-x-0 bottom-0 ${desktopOffset} z-[95] flex items-center justify-center overflow-y-auto bg-black/55 backdrop-blur-sm`}
    >
      {showStatusCenter ? (
        <VersionCenterCard policy={effectivePolicy} onClose={handleClose} />
      ) : (
        <UpdateCard
          policy={effectivePolicy}
          fallbackMessage={controlBlock?.message}
          required={false}
          onClose={handleClose}
        />
      )}
    </div>,
    document.body,
  );
}
