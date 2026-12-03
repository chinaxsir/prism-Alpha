import { describe, expect, it } from "vitest";
import type { VersionPolicy } from "@/api/ipc";
import {
  formatDeadlineCountdown,
  formatVersionTag,
  hasUpdateBadge,
  pickPolicyHighlights,
  resolvePolicyDownloadTarget,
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
