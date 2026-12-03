import type { VersionPolicy } from "@/api/ipc";

const WARN_DISMISS_STORAGE_KEY = "prism_version_warn_dismissed_v1";
const DEFAULT_STABLE_WEB = "https://prism.sarl/downloads";
const DEFAULT_ALPHA_WEB = "https://prism.sarl/alpha";
const DEFAULT_CHANGELOG_WEB = "https://prism.sarl/changelog";

export function formatVersionTag(ver: string | null | undefined): string {
  const clean = (ver ?? "").trim().replace(/^v/i, "");
  return clean ? `v${clean}` : "—";
}

export function isSafeHttpsUrl(url: string | null | undefined): url is string {
  if (!url) return false;
  const trimmed = url.trim();
  return trimmed.startsWith("https://") && trimmed.length > "https://".length && !trimmed.includes(" ");
}

export function resolvePolicyDownloadTarget(
  policy: VersionPolicy | null | undefined,
  fallbackAlpha = false,
): {
  primaryUrl: string;
  copyUrl: string;
  notesUrl: string;
  isAlpha: boolean;
} {
  const isAlpha = policy ? policy.channel === "alpha" : fallbackAlpha;
  const defaultWeb = isAlpha ? DEFAULT_ALPHA_WEB : DEFAULT_STABLE_WEB;
  const webUrl = isSafeHttpsUrl(policy?.webUrl) ? policy.webUrl.trim() : defaultWeb;
  // Alpha 通道始终引导至 /alpha 网页完成内测账号登录下载，避免未带 Cookie 直链返回 401
  const primaryUrl = isAlpha
    ? webUrl
    : isSafeHttpsUrl(policy?.downloadUrl)
      ? policy.downloadUrl.trim()
      : webUrl;
  const notesUrl = isSafeHttpsUrl(policy?.releaseNotesUrl)
    ? policy.releaseNotesUrl.trim()
    : DEFAULT_CHANGELOG_WEB;

  return {
    primaryUrl,
    copyUrl: primaryUrl,
    notesUrl,
    isAlpha,
  };
}

export function pickPolicyHighlights(
  policy: VersionPolicy | null | undefined,
  lang: "zh" | "en",
): string[] {
  if (!policy) return [];
  if (lang === "en" && policy.highlightsEn && policy.highlightsEn.length > 0) {
    return policy.highlightsEn.slice(0, 4);
  }
  return (policy.highlights ?? []).slice(0, 4);
}

export function pickPolicySummary(
  policy: VersionPolicy | null | undefined,
  lang: "zh" | "en",
): string | null {
  if (!policy) return null;
  if (lang === "en" && policy.summaryEn?.trim()) {
    return policy.summaryEn.trim();
  }
  if (policy.summary?.trim()) {
    return policy.summary.trim();
  }
  return null;
}

/** 将宽限期截止时间格式化为可读倒计时（如「3 天后」「6 小时后」「2026-12-10」） */
export function formatDeadlineCountdown(
  deadlineIso: string | null | undefined,
  nowMs: number,
  lang: "zh" | "en",
): string | null {
  if (!deadlineIso) return null;
  const ts = Date.parse(deadlineIso);
  if (!Number.isFinite(ts)) return null;
  const diffMs = ts - nowMs;
  if (diffMs <= 0) {
    return lang === "en" ? "shortly" : "即将";
  }
  const hours = Math.ceil(diffMs / (60 * 60 * 1000));
  if (hours < 24) {
    return lang === "en"
      ? `in ${hours} hour${hours > 1 ? "s" : ""}`
      : `${hours} 小时后`;
  }
  const days = Math.ceil(diffMs / (24 * 60 * 60 * 1000));
  if (days <= 14) {
    return lang === "en"
      ? `in ${days} day${days > 1 ? "s" : ""}`
      : `${days} 天后`;
  }
  const d = new Date(ts);
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

export function getWarnDismissKey(
  policy: VersionPolicy | null | undefined,
  now: Date = new Date(),
): string {
  const ver = (policy?.latestVersion || policy?.minVersion || "warn").trim();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  return `${ver}:${y}-${m}-${d}`;
}

export function isWarnDismissedToday(
  policy: VersionPolicy | null | undefined,
  now: Date = new Date(),
): boolean {
  if (!policy || policy.status !== "warn") return false;
  try {
    return window.localStorage.getItem(WARN_DISMISS_STORAGE_KEY) === getWarnDismissKey(policy, now);
  } catch {
    return false;
  }
}

export function dismissWarnForToday(
  policy: VersionPolicy | null | undefined,
  now: Date = new Date(),
): void {
  if (!policy) return;
  try {
    window.localStorage.setItem(WARN_DISMISS_STORAGE_KEY, getWarnDismissKey(policy, now));
  } catch {
    // 隐私模式或存储受限时忽略
  }
}

export function hasUpdateBadge(policy: VersionPolicy | null | undefined): boolean {
  if (!policy) return false;
  return (
    (policy.status === "optional" || policy.status === "warn" || policy.status === "force") &&
    Boolean(policy.latestVersion && policy.latestVersion.trim())
  );
}
