import { afterEach, describe, expect, it, vi } from "vitest";

const platformMock = vi.fn<() => string>();

vi.mock("@tauri-apps/plugin-os", () => ({
  platform: () => platformMock(),
}));

async function loadGating() {
  vi.resetModules();
  return import("./gating");
}

afterEach(() => {
  delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  delete (window as unknown as Record<string, unknown>).__TAURI__;
  platformMock.mockReset();
});

describe("desktop / mobile platform isolation (Tauri v2)", () => {
  it("recognizes Tauri v2 __TAURI_INTERNALS__ on macOS without __TAURI__", async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    platformMock.mockReturnValue("macos");

    const gating = await loadGating();
    expect(gating.isTauriRuntime()).toBe(true);
    expect(gating.isMobile()).toBe(false);
    expect(gating.isDesktop()).toBe(true);
    expect(gating.isMacOS()).toBe(true);
  });

  it("recognizes Windows desktop and disables macOS chrome", async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    platformMock.mockReturnValue("windows");

    const gating = await loadGating();
    expect(gating.isDesktop()).toBe(true);
    expect(gating.isMacOS()).toBe(false);
    expect(gating.getDesktopOs()).toBe("windows");
  });

  it("strictly returns isDesktop()=false on iOS/iPadOS and Android even inside Tauri", async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};

    platformMock.mockReturnValue("ios");
    const iosGating = await loadGating();
    expect(iosGating.isMobile()).toBe(true);
    expect(iosGating.isDesktop()).toBe(false);
    expect(iosGating.isMacOS()).toBe(false);

    platformMock.mockReturnValue("android");
    const androidGating = await loadGating();
    expect(androidGating.isMobile()).toBe(true);
    expect(androidGating.isDesktop()).toBe(false);
    expect(androidGating.isMacOS()).toBe(false);
  });
});
