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

  it("preserves macOS TUN one-click helper cancellation and error guidance cleanly", () => {
    const cancel = "已取消 macOS 管理员授权，未启用 TUN 模式 [ERR_VPN_PERMISSION_DENIED]";
    expect(hasTechnicalLeak(cancel)).toBe(false);
    expect(sanitizeUiError(cancel, "zh").message).toBe(cancel);

    const fail =
      "安装或连接 macOS TUN 权限服务失败，请确认当前账户具有管理员权限后重试 [ERR_VPN_PERMISSION_DENIED]";
    expect(hasTechnicalLeak(fail)).toBe(false);
    expect(sanitizeUiError(fail, "zh").message).toBe(fail);
  });

  it("still maps mobile system VPN permission rejections to friendly permission guide", () => {
    const res = sanitizeUiError("NEVPNErrorDomain code=5", "zh");
    expect(res.isPermissionGuide).toBe(true);
    expect(res.title).toContain("VPN");
  });

  it("redacts storage, encryption, and source-code leaks strictly (Iron Rule 4)", () => {
    for (const leak of [
      "AES-256-GCM decrypt failed at src-tauri/src/core/backup.rs:244",
      "SQLite constraint error on license.dat",
      "备份盐值已损坏，无法读取密文",
      "Ed25519 verify failed: reqwest::Error",
    ]) {
      expect(hasTechnicalLeak(leak)).toBe(true);
      const out = sanitizeUiError(leak, "zh");
      expect(out.message).not.toContain("AES");
      expect(out.message).not.toContain("SQLite");
      expect(out.message).not.toContain("盐值");
      expect(out.message).not.toContain("Ed25519");
      expect(out.message).not.toContain(".rs:");
    }
  });
});
