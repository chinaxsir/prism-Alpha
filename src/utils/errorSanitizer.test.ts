import { describe, expect, it } from "vitest";
import { hasTechnicalLeak, sanitizeUiError } from "./errorSanitizer";

describe("errorSanitizer", () => {
  it("redacts raw Tauri IPC argument mismatch errors instead of leaking them to UI", () => {
    const raw =
      "invalid args `requestedMode` for command `set_mode`: command set_mode missing required key requestedMode";
    expect(hasTechnicalLeak(raw)).toBe(true);

    const zh = sanitizeUiError(raw, "zh");
    expect(zh.message).not.toContain("requestedMode");
    expect(zh.message).not.toContain("invalid args");
    expect(zh.title).toBeTruthy();

    const en = sanitizeUiError(raw, "en");
    expect(en.message).not.toContain("requestedMode");
    expect(en.message).not.toContain("missing required key");
  });

  it("preserves desktop TUN admin/sudo guidance without rewriting it into mobile VPN dialog copy", () => {
    const raw =
      "TUN 模式需要管理员/root 权限：请完全退出 Prism 后以管理员身份重新运行（macOS/Linux 使用 sudo） [ERR_VPN_PERMISSION_DENIED]";
    expect(hasTechnicalLeak(raw)).toBe(false);

    const zh = sanitizeUiError(raw, "zh");
    expect(zh.isPermissionGuide).toBeUndefined();
    expect(zh.message).toBe(raw);
  });

  it("still maps mobile system VPN permission rejections to friendly permission guide", () => {
    const res = sanitizeUiError("NEVPNErrorDomain code=5", "zh");
    expect(res.isPermissionGuide).toBe(true);
    expect(res.title).toContain("VPN");
  });
});
