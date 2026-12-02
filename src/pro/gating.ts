import { platform } from "@tauri-apps/plugin-os";

export enum Feature {
  MultiSubscription = "multiSubscription",
  Connections = "connections",
  Rules = "rules",
  GoAim = "goAim",
  GoLan = "goLan",
  GoCus = "goCus",
}

export const FEATURE_LABEL: Record<Feature, string> = {
  [Feature.MultiSubscription]: "多订阅",
  [Feature.Connections]: "连接管理",
  [Feature.Rules]: "规则自定义",
  [Feature.GoAim]: "Go Aim 解锁加速",
  [Feature.GoLan]: "Go Lan 回家网络",
  [Feature.GoCus]: "Go Cus 覆写引擎",
};

let cachedMobile: boolean | null = null;
let cachedDesktopOs: "macos" | "windows" | "linux" | null | undefined = undefined;

/**
 * 是否运行在 Tauri 原生 WebView 内（兼容 Tauri v2 的 __TAURI_INTERNALS__ 与 v1/withGlobalTauri 的 __TAURI__）。
 */
export function isTauriRuntime(): boolean {
  if (typeof window === "undefined") return false;
  const w = window as unknown as Record<string, unknown>;
  return Boolean(w.__TAURI_INTERNALS__ || w.__TAURI__);
}

/**
 * 是否移动端。移动端额外提供 StoreKit / Google Play 购买入口；
 * 桌面端通过激活码授权。授权本身全平台一致（服务端统一签发）。
 * 调试后门：URL query ?forceMobile=1 强制移动端，?forceMobile=0 强制桌面端。
 * 非 Tauri 环境（platform 调用失败）默认按桌面端处理。
 */
export function isMobile(): boolean {
  if (cachedMobile !== null) return cachedMobile;

  try {
    const force = new URLSearchParams(window.location.search).get(
      "forceMobile"
    );
    if (force === "1") {
      cachedMobile = true;
      return true;
    }
    if (force === "0") {
      cachedMobile = false;
      return false;
    }
  } catch {
    // ignore
  }

  try {
    const p = platform();
    cachedMobile = p === "ios" || p === "android";
  } catch {
    cachedMobile = false;
  }
  return cachedMobile;
}

/**
 * 是否桌面端 Tauri 运行环境（macOS / Windows / Linux）。
 * iOS / iPadOS / Android 一律返回 false，确保桌面标题栏与窗口控制绝不渗入移动端。
 */
export function isDesktop(): boolean {
  return isTauriRuntime() && !isMobile();
}

/**
 * 桌面端操作系统类型；移动端或非 Tauri 环境一律返回 null。
 */
export function getDesktopOs(): "macos" | "windows" | "linux" | null {
  if (!isDesktop()) return null;
  if (cachedDesktopOs !== undefined) return cachedDesktopOs;
  try {
    const p = platform();
    if (p === "macos" || p === "windows" || p === "linux") {
      cachedDesktopOs = p;
      return cachedDesktopOs;
    }
  } catch {
    // fallback to userAgent below
  }
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  if (/Macintosh|Mac OS X/i.test(ua)) {
    cachedDesktopOs = "macos";
  } else if (/Windows/i.test(ua)) {
    cachedDesktopOs = "windows";
  } else if (/Linux/i.test(ua)) {
    cachedDesktopOs = "linux";
  } else {
    cachedDesktopOs = null;
  }
  return cachedDesktopOs;
}

export function isMacOS(): boolean {
  return getDesktopOs() === "macos";
}
