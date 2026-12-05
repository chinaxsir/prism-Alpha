import { beforeEach, describe, expect, it } from "vitest";
import type { ControlBlock, VersionPolicy } from "@/api/ipc";
import {
  dismissOptionalVersion,
  dismissWarnForToday,
  formatDeadlineCountdown,
  formatVersionTag,
  hasUpdateBadge,
  isOptionalDismissed,
  pickPolicyHighlights,
  resolvePolicyDownloadTarget,
  shouldAutoPromptOnLaunch,
} from "./versionPolicy";

const basePolicy: VersionPolicy = {
  status: "warn",
  enforceMode: "graceful",
  channel: "stable",
  currentVersion: "0.4.35",
  latestVersion: "0.4.39",
  minVersion: "0.4.38",
  deadlineAt: "2026-12-10T00:00:00.000Z",
  highlights: ["修复 macOS TUN 切换", "升级版本引导"],
  highlightsEn: ["Fixed macOS TUN switch", "Upgraded update guide"],
  downloadUrl: "https://prism.sarl/download/prism-proxy/ios",
  webUrl: "https://prism.sarl/downloads",
  releaseNotesUrl: "https://prism.sarl/changelog",
};

describe("versionPolicy helpers", () => {
  it("normalizes version tags cleanly", () => {
    expect(formatVersionTag("0.4.39")).toBe("v0.4.39");
    expect(formatVersionTag("v0.4.39")).toBe("v0.4.39");
    expect(formatVersionTag("")).toBe("—");
  });

  it("routes Alpha channel to /alpha portal and rejects unsafe URLs", () => {
    const stable = resolvePolicyDownloadTarget(basePolicy);
    expect(stable.primaryUrl).toBe("https://prism.sarl/download/prism-proxy/ios");
    expect(stable.isAlpha).toBe(false);

    const alpha = resolvePolicyDownloadTarget({
      ...basePolicy,
      channel: "alpha",
      downloadUrl: "https://prism.sarl/download/prism-test/ios",
      webUrl: "https://prism.sarl/alpha",
    });
    expect(alpha.primaryUrl).toBe("https://prism.sarl/alpha");
    expect(alpha.isAlpha).toBe(true);

    const unsafe = resolvePolicyDownloadTarget({
      ...basePolicy,
      downloadUrl: "javascript:alert(1)",
      webUrl: "http://insecure.example",
    });
    expect(unsafe.primaryUrl).toBe("https://prism.sarl/downloads");
  });

  it("formats countdown in days, hours, and date", () => {
    const now = Date.parse("2026-12-07T00:00:00.000Z");
    expect(formatDeadlineCountdown("2026-12-10T00:00:00.000Z", now, "zh")).toBe("3 天后");
    expect(formatDeadlineCountdown("2026-12-10T00:00:00.000Z", now, "en")).toBe("in 3 days");
    expect(formatDeadlineCountdown("2026-12-07T06:00:00.000Z", now, "zh")).toBe("6 小时后");
    expect(formatDeadlineCountdown("2026-12-06T00:00:00.000Z", now, "zh")).toBe("即将");
  });

  it("picks bilingual highlights and badge visibility", () => {
    expect(pickPolicyHighlights(basePolicy, "zh")[0]).toBe("修复 macOS TUN 切换");
    expect(pickPolicyHighlights(basePolicy, "en")[0]).toBe("Fixed macOS TUN switch");
    expect(hasUpdateBadge(basePolicy)).toBe(true);
    expect(hasUpdateBadge({ ...basePolicy, status: "ok" })).toBe(false);
  });
});

describe("shouldAutoPromptOnLaunch", () => {
  const storage = new Map<string, string>();
  beforeEach(() => {
    storage.clear();
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: {
        localStorage: {
          getItem: (k: string) => storage.get(k) ?? null,
          setItem: (k: string, v: string) => void storage.set(k, v),
          removeItem: (k: string) => void storage.delete(k),
        },
      },
    });
  });

  it("stays completely silent when no update is needed (status === ok)", () => {
    expect(shouldAutoPromptOnLaunch({ ...basePolicy, status: "ok" }, null)).toBe(false);
    expect(shouldAutoPromptOnLaunch(null, null)).toBe(false);
  });

  it("prompts once per optional target version and re-prompts when a newer version ships", () => {
    const opt41: VersionPolicy = {
      ...basePolicy,
      status: "optional",
      currentVersion: "0.4.40",
      latestVersion: "0.4.41",
    };
    expect(shouldAutoPromptOnLaunch(opt41, null)).toBe(true);
    dismissOptionalVersion(opt41);
    expect(isOptionalDismissed(opt41)).toBe(true);
    expect(shouldAutoPromptOnLaunch(opt41, null)).toBe(false);

    const opt42: VersionPolicy = { ...opt41, latestVersion: "0.4.42" };
    expect(isOptionalDismissed(opt42)).toBe(false);
    expect(shouldAutoPromptOnLaunch(opt42, null)).toBe(true);
  });

  it("prompts on warn unless dismissed today, and defers when force/controlBlock is active", () => {
    const today = new Date("2026-12-07T10:00:00Z");
    const tomorrow = new Date("2026-12-08T10:00:00Z");
    expect(shouldAutoPromptOnLaunch(basePolicy, null, today)).toBe(true);
    dismissWarnForToday(basePolicy, today);
    expect(shouldAutoPromptOnLaunch(basePolicy, null, today)).toBe(false);
    expect(shouldAutoPromptOnLaunch(basePolicy, null, tomorrow)).toBe(true);

    const forcePolicy: VersionPolicy = { ...basePolicy, status: "force" };
    expect(shouldAutoPromptOnLaunch(forcePolicy, null, today)).toBe(false);

    const block: ControlBlock = {
      reason: "version_blocked",
      message: "Required update",
      pendingDisconnect: false,
      versionPolicy: forcePolicy,
    };
    expect(shouldAutoPromptOnLaunch(basePolicy, block, tomorrow)).toBe(false);
  });
});
