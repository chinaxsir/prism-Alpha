import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  Activity,
  Lock,
  ShieldAlert,
  Sparkles,
  ChevronRight,
  Wifi,
  Network,
  Sliders,
  Power,
  Globe,
  Blocks,
  RefreshCw,
  Home,
  Languages,
  Palette,
  FileTerminal,
  Rss,
  Send,
  BookOpen,
  Ticket,
  Layers,
  Cloud,
  Download,
  Wrench,
} from "lucide-react";

import {
  getCoreStatus,
  getLanIp,
  getSettings,
  saveSettings,
  setMode,
  getGoLanSettings,
  saveGoLanSettings,
  isGoLanConfigured,
  openExternalUrl,
  recheckAppControl,
  getMacOsTunHelperStatus,
  installMacOsTunHelper,
  uninstallMacOsTunHelper,
  type GoLanSettings,
  type MacOsTunHelperStatus,
} from "@/api/ipc";
import { useAppControlStore } from "@/stores/appControl";
import { formatVersionTag, hasUpdateBadge } from "@/utils/versionPolicy";
import type { RunMode, UserSettings } from "@/stores/core";
import { useCoreStore } from "@/stores/core";
import { RUN_MODES } from "@/constants/modes";
import { ActivateProModal } from "@/components/ProGate";
import BackupMigrateModal from "@/components/BackupMigrateModal";
import GoLanModal from "@/components/GoLanModal";
import LogViewerModal from "@/components/LogViewerModal";
import NetworkDiagnosticsModal from "@/components/NetworkDiagnosticsModal";
import ProManageModal, { fmtDateTime } from "@/components/ProManageModal";
import { useProStore } from "@/stores/pro";
import { toast } from "@/components/ui/Toast";
import { isDesktop, isMacOS, isMobile } from "@/pro/gating";
import Switch from "@/components/ui/Switch";
import { usePrefsStore, type Language, type ThemePref } from "@/stores/prefs";
import { translateBackendMessage, useTranslation } from "@/i18n";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";
import {
  clampScrollTop,
  shouldPreventTouchOverscroll,
  shouldPreventWheelOverscroll,
} from "@/utils/settingsScrollBounds";
import clsx from "clsx";

const OFFICIAL_GUIDE_URL = "https://prism.sarl/guide";
const OFFICIAL_TICKETS_URL = "https://prism.sarl/tickets";
const OFFICIAL_TG_URL = "https://t.me/prism_proxy";
const OFFICIAL_X_URL = "https://x.com/prism_sarl";

/// iOS 深色模式外链行防点击黑块统一样式
const CLEAN_TAP_STYLE: React.CSSProperties = {
  WebkitTapHighlightColor: "transparent",
  backgroundColor: "transparent",
  boxShadow: "none",
  outline: "none",
};

/// 原生级打开外链：Android 走 Kotlin Intent.ACTION_VIEW、iOS 走 UIApplication.shared.open、
/// 桌面端走系统默认浏览器。仅在设备无可用浏览器时复制链接并友好提示，绝不劫持当前 App 窗口。
function openHelpLink(url: string, copiedFallbackMsg: string) {
  openExternalUrl(url).catch(() => {
    const copy = async () => {
      try {
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(url);
          toast.info(copiedFallbackMsg);
          return;
        }
      } catch {
        // fallback below
      }
      window.open(url, "_blank", "noopener,noreferrer");
    };
    void copy();
  });
}

/// 接入模式图标
const RUN_MODE_ICON: Record<RunMode, typeof Wifi> = {
  systemProxy: Wifi,
  tun: Network,
};

export default function Settings() {
  const { t, resolved: lang } = useTranslation();
  const navigate = useNavigate();
  const [mode, setRunMode] = useState<RunMode>(() => useCoreStore.getState().mode);
  const [modeBusy, setModeBusy] = useState(false);
  const [form, setForm] = useState<UserSettings>(() => ({
    // 【APP-10 任务4】首帧直出全局 store 中的真实设置（App 启动已水合），
    // 杜绝 useState(默认 false) → 异步 true 的开关闪烁；store 未水合时
    // 回落默认值，由 Switch 挂载帧动画锁兜底。
    // store.settings 必含 mixedPort/allowLan/systemProxy/mode/autoStart
    // 必填字段，展开在后覆盖下方可选字段默认值
    outboundMode: "rule",
    ipv6: false,
    blockQuic: false,
    closeConnectionsOnSwitch: true,
    autoUpdateSubsDaily: true,
    language: "system",
    theme: "system",
    ...useCoreStore.getState().settings,
  }));
  // 【APP45 任务3】自动保存提示：任何修改成功持久化后闪烁 1.5s「✓ 已自动保存」
  const [autoSaved, setAutoSaved] = useState(false);
  const autoSaveFlashTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const kernelSaveTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  // 端口草稿：仅 blur/Enter 提交（校验 1024-65535），提交前不回写 form
  const [portDraft, setPortDraft] = useState<string | null>(null);
  const mobile = isMobile();
  const desktop = isDesktop();
  const macOS = isMacOS();
  const [tunHelper, setTunHelper] = useState<MacOsTunHelperStatus | null>(null);
  const [tunHelperBusy, setTunHelperBusy] = useState(false);

  const refreshTunHelper = useCallback(() => {
    if (!macOS) return;
    getMacOsTunHelperStatus()
      .then(setTunHelper)
      .catch(() => undefined);
  }, [macOS]);

  useEffect(() => {
    refreshTunHelper();
  }, [refreshTunHelper, mode]);

  const handleInstallTunHelper = async () => {
    if (tunHelperBusy) return;
    setTunHelperBusy(true);
    try {
      const next = await installMacOsTunHelper();
      setTunHelper(next);
      toast.success(t("desktop.tunHelper.installedToast"));
    } catch (e) {
      toast.error(translateBackendMessage(String(e), lang));
    } finally {
      setTunHelperBusy(false);
    }
  };

  const handleUninstallTunHelper = async () => {
    if (tunHelperBusy) return;
    setTunHelperBusy(true);
    try {
      const next = await uninstallMacOsTunHelper();
      setTunHelper(next);
      const st = await getCoreStatus().catch(() => null);
      if (st) {
        setRunMode(st.mode);
        setForm((f) => ({ ...f, mode: st.mode }));
        useCoreStore.getState().setMode(st.mode);
        useCoreStore.getState().setStatus(st.status);
      }
      toast.success(t("desktop.tunHelper.uninstalledToast"));
    } catch (e) {
      toast.error(translateBackendMessage(String(e), lang));
    } finally {
      setTunHelperBusy(false);
    }
  };
  const [showActivate, setShowActivate] = useState(false);
  // 【APP-12 任务2.2/2.3】Go Lan 配置弹窗与 Pro 授权详情弹窗开关
  const [goLanModalOpen, setGoLanModalOpen] = useState(false);
  const closeGoLanModal = useCallback(() => setGoLanModalOpen(false), []);
  const [proManageOpen, setProManageOpen] = useState(false);
  // 【APP6 任务1.2】运行日志弹窗（仅移动端展示入口，桌面端走左侧栏 /logs 避免重复）
  const [logViewerOpen, setLogViewerOpen] = useState(false);
  // 工具弹窗：网络诊断与分流测试 / 配置备份与云端同步
  const [diagOpen, setDiagOpen] = useState(false);
  const [backupOpen, setBackupOpen] = useState(false);
  // 【APP58 任务2.2】软件版本：运行时从 Tauri 读取当前真实版本，杜绝写死漂移
  const [appVersion, setAppVersion] = useState("");
  const versionPolicy = useAppControlStore((s) => s.versionPolicy);
  const versionChecking = useAppControlStore((s) => s.rechecking);
  const setVersionChecking = useAppControlStore((s) => s.setRechecking);
  const setRecheckError = useAppControlStore((s) => s.setRecheckError);
  const setLastCheckedAt = useAppControlStore((s) => s.setLastCheckedAt);
  const setControlBlock = useAppControlStore((s) => s.setControlBlock);
  const setVersionPolicy = useAppControlStore((s) => s.setVersionPolicy);
  const setUpdateSheetOpen = useAppControlStore((s) => s.setUpdateSheetOpen);
  const showUpdateBadge = hasUpdateBadge(versionPolicy);

  const handleVersionClick = async () => {
    if (showUpdateBadge) {
      setRecheckError(null);
      setUpdateSheetOpen(true, "update");
      return;
    }
    setRecheckError(null);
    setUpdateSheetOpen(true, "status");
    if (versionChecking) return;
    setVersionChecking(true);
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
      setVersionChecking(false);
    }
  };
  useEffect(() => {
    import("@tauri-apps/api/app")
      .then((m) => m.getVersion())
      .then((v) => setAppVersion(v))
      .catch(() => undefined);
  }, []);

  const proUnlocked = useProStore((s) => s.unlocked);
  const entitlement = useProStore((s) => s.entitlement);
  // 【APP-13 任务4】到期胶囊：永久/买断版直接显示「永久有效」，
  // 订阅版显示到期时间，日期本身作为可点击入口打开授权信息弹窗
  const permanent =
    !entitlement.alpha &&
    (entitlement.plan === "team" ||
      (entitlement.kind === "lifetime" && !entitlement.expiresAt));
  const tunGated = !proUnlocked;

  // 语言与外观偏好（全局 store，改动即时生效；同时持久化到后端 settings.json）
  const language = usePrefsStore((s) => s.language);
  const themePref = usePrefsStore((s) => s.theme);
  const setLanguage = usePrefsStore((s) => s.setLanguage);
  const setThemePref = usePrefsStore((s) => s.setTheme);

  // 仅作用于设置页自身的独立滚动容器：
  // - 向下滑最多到「设置」刚好贴住顶部可视边缘（scrollTop = 0）；
  // - 向上滑最多到「Prism Pro」刚好贴住底部可视边缘（scrollTop = maxScroll）；
  // - 零全局容器改动，绝不影响其他页面或窗口切换。
  const scrollRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;

    const mainEl = el.closest("main");
    if (mainEl && mainEl.scrollTop !== 0) {
      mainEl.scrollTop = 0;
    }

    let startX: number | null = null;
    let startY: number | null = null;
    let lastTouchY: number | null = null;
    let lockedAxis: "x" | "y" | null = null;
    let isTouching = false;
    let clampRaf: number | null = null;

    // 命中嵌套独立可滚动子容器（或输入控件）且其在当前方向仍有滚动余量时一律放行，避免卡死手势
    const canNestedScroll = (target: EventTarget | null, deltaY: number): boolean => {
      let node = target instanceof HTMLElement ? target : null;
      while (node && node !== el) {
        const tag = node.tagName;
        if (tag === "TEXTAREA" || tag === "SELECT") return true;
        if (tag === "INPUT" && (node as HTMLInputElement).type === "range") return true;
        const style = window.getComputedStyle(node);
        const oy = style.overflowY;
        if ((oy === "auto" || oy === "scroll") && node.scrollHeight > node.clientHeight + 1) {
          const atTop = node.scrollTop <= 0;
          const atBottom = node.scrollTop + node.clientHeight >= node.scrollHeight - 1;
          if ((deltaY > 0 && !atTop) || (deltaY < 0 && !atBottom)) {
            return true;
          }
        }
        node = node.parentElement;
      }
      return false;
    };

    const scheduleClamp = () => {
      // 触控拖拽期间绝不同步回写 scrollTop，避免打断 iOS WKWebView 合成器惯性滚动造成发僵
      if (isTouching || clampRaf !== null) return;
      clampRaf = requestAnimationFrame(() => {
        clampRaf = null;
        if (isTouching) return;
        const clamped = clampScrollTop(el.scrollTop, el.scrollHeight, el.clientHeight);
        if (Math.abs(el.scrollTop - clamped) > 0.5) {
          el.scrollTop = clamped;
        }
      });
    };

    const onTouchStart = (e: TouchEvent) => {
      if (e.touches.length === 1) {
        isTouching = true;
        startX = e.touches[0].clientX;
        startY = e.touches[0].clientY;
        lastTouchY = startY;
        lockedAxis = null;
      } else {
        isTouching = false;
        startX = null;
        startY = null;
        lastTouchY = null;
        lockedAxis = null;
      }
    };

    const onTouchMove = (e: TouchEvent) => {
      if (e.touches.length !== 1 || startX === null || startY === null || lastTouchY === null) {
        return;
      }
      const curX = e.touches[0].clientX;
      const curY = e.touches[0].clientY;
      const dy = curY - lastTouchY;
      lastTouchY = curY;

      // 累计位移达到 6px 后再锁定主手势轴，防止单帧抖动误拦水平滑条或边缘返回手势
      if (lockedAxis === null) {
        const totalDx = Math.abs(curX - startX);
        const totalDy = Math.abs(curY - startY);
        if (totalDx < 6 && totalDy < 6) return;
        lockedAxis = totalDx > totalDy ? "x" : "y";
      }
      if (lockedAxis === "x") return;
      if (canNestedScroll(e.target, dy)) return;

      if (shouldPreventTouchOverscroll(el.scrollTop, el.scrollHeight, el.clientHeight, dy)) {
        if (e.cancelable) e.preventDefault();
      }
    };

    const onTouchEnd = () => {
      isTouching = false;
      startX = null;
      startY = null;
      lastTouchY = null;
      lockedAxis = null;
      scheduleClamp();
    };

    const onWheel = (e: WheelEvent) => {
      // 水平滚轮 / 触控板双指左右滑动一律放行
      if (Math.abs(e.deltaX) > Math.abs(e.deltaY)) return;
      if (canNestedScroll(e.target, -e.deltaY)) return;
      if (shouldPreventWheelOverscroll(el.scrollTop, el.scrollHeight, el.clientHeight, e.deltaY)) {
        if (e.cancelable) e.preventDefault();
      }
    };

    el.addEventListener("scroll", scheduleClamp, { passive: true });
    el.addEventListener("touchstart", onTouchStart, { passive: true });
    el.addEventListener("touchmove", onTouchMove, { passive: false });
    el.addEventListener("touchend", onTouchEnd, { passive: true });
    el.addEventListener("touchcancel", onTouchEnd, { passive: true });
    el.addEventListener("wheel", onWheel, { passive: false });

    return () => {
      if (clampRaf !== null) cancelAnimationFrame(clampRaf);
      el.removeEventListener("scroll", scheduleClamp);
      el.removeEventListener("touchstart", onTouchStart);
      el.removeEventListener("touchmove", onTouchMove);
      el.removeEventListener("touchend", onTouchEnd);
      el.removeEventListener("touchcancel", onTouchEnd);
      el.removeEventListener("wheel", onWheel);
    };
  }, []);

  // 跳转锚点：支持 ?focus=goLan / ?focus=mode / ?focus=pro 平滑定位
  // 桌面端已有左侧独立 /go-lan 一级工作区，收到 ?focus=goLan 时直接跳转避免重复卡片
  const [searchParams] = useSearchParams();
  useEffect(() => {
    const focus = searchParams.get("focus");
    if (focus === "goLan" && desktop) {
      navigate("/go-lan", { replace: true });
      return;
    }
    const targetId =
      focus === "goLan"
        ? "go-lan-card"
        : focus === "mode"
          ? "inbound-mode-section"
          : focus === "pro"
            ? "pro-license-section"
            : null;
    if (!targetId) return;
    const timer = setTimeout(() => {
      document
        .getElementById(targetId)
        ?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 150);
    return () => clearTimeout(timer);
  }, [searchParams, desktop, navigate]);

  // 【APP-9 任务1.3】本机局域网 IP（allow_lan 开启后展示给其他设备配置代理）
  const [lanIp, setLanIp] = useState<string | null>(null);

  // Go Lan · 回家网络（Pro）：【APP-12 任务2.2】配置编辑已收进 GoLanModal，
  // 设置页仅移动端渲染紧凑卡片（桌面端已移至左侧栏 /go-lan，零重复）
  const goLanCfg = useCoreStore((s) => s.goLanSettings);
  const goLanTransportMap = useCoreStore((s) => s.goLanTransportMap);
  const goLanConfigured = goLanCfg ? isGoLanConfigured(goLanCfg) : false;

  useEffect(() => {
    if (!proUnlocked) return;
    getGoLanSettings()
      .then((s) => {
        // 回写全局 store，保持后续切页首帧为最新值
        useCoreStore.getState().setGoLanSettings(s);
      })
      .catch((e) => console.error("get go lan settings failed:", e));
  }, [proUnlocked]);

  // 【APP-9 任务1.3】开启「允许局域网连接」后动态获取本机局域网 IP，
  // 在设置行副标题中展示完整代理地址，方便其他设备一键对照填写
  useEffect(() => {
    if (!form.allowLan) {
      setLanIp(null);
      return;
    }
    getLanIp()
      .then(setLanIp)
      .catch(() => setLanIp(null));
  }, [form.allowLan]);


  useEffect(() => {
    getSettings()
      .then((s) => {
        setForm(s);
        // 回写全局 store，保持后续切页首帧为最新值
        useCoreStore.getState().setSettings(s);
      })
      .catch((e) => console.error(e));
    getCoreStatus()
      .then((data) => {
        setRunMode(data.mode);
        useCoreStore.getState().setMode(data.mode);
        // 出站模式以内核当前状态为权威（热切换后与 settings.json 一致）
        if (data.outboundMode) {
          useCoreStore.getState().syncOutboundModeFromBackend(data.outboundMode);
          // 表单同步内核当前模式：避免用户在仪表盘切换后，设置页「保存」
          // 把过期的 form.outboundMode 覆盖回 settings.json
          setForm((f) => ({ ...f, outboundMode: data.outboundMode }));
        }
      })
      .catch(() => undefined);
  }, []);

  /// 【APP45 任务3】form 实时镜像（避免防抖闭包读取过期 state）
  const formRef = useRef(form);
  formRef.current = form;

  // 【v0.4.45】实时同步由标题栏/托盘/云端同步弹窗独立修改的权威字段，
  // 防止设置页副标题滞后或保存其他偏好时携带过期快照。
  const storeOutboundMode = useCoreStore((s) => s.outboundMode);
  const storeCloudAutoSync = useCoreStore((s) => s.settings.cloudBackupAutoSync);
  const storeRunMode = useCoreStore((s) => s.mode);
  useEffect(() => {
    setForm((prev) => {
      if (
        prev.outboundMode === storeOutboundMode &&
        prev.cloudBackupAutoSync === storeCloudAutoSync &&
        prev.mode === storeRunMode
      ) {
        return prev;
      }
      const next = {
        ...prev,
        outboundMode: storeOutboundMode,
        cloudBackupAutoSync: storeCloudAutoSync,
        mode: storeRunMode,
      };
      formRef.current = next;
      return next;
    });
    setRunMode(storeRunMode);
  }, [storeOutboundMode, storeCloudAutoSync, storeRunMode]);

  const flashAutoSaved = () => {
    setAutoSaved(true);
    if (autoSaveFlashTimer.current) clearTimeout(autoSaveFlashTimer.current);
    autoSaveFlashTimer.current = setTimeout(() => setAutoSaved(false), 1500);
  };

  /// 立即持久化 + 成功提示
  const persistSettings = (next: UserSettings) => {
    saveSettings(next)
      .then(flashAutoSaved)
      .catch((e) => toast.error(sanitizeUiErrorText(e, lang)));
  };

  /// 【APP45 任务3】内核网络栈相关（allowLan / mixedPort / ipv6 / blockQuic）：
  /// 300ms 防抖保存，后端 saveSettings 运行中自动热重载内核
  const patchKernel = (p: Partial<UserSettings>) => {
    const next = { ...formRef.current, ...p };
    formRef.current = next;
    setForm(next);
    useCoreStore.getState().setSettings(next);
    if (kernelSaveTimer.current) clearTimeout(kernelSaveTimer.current);
    kernelSaveTimer.current = setTimeout(() => persistSettings(next), 300);
  };

  /// 端口提交：blur / Enter 时校验 1024-65535，非法则还原并提示
  const commitPort = () => {
    if (portDraft === null) return;
    const v = Number(portDraft.trim());
    if (!Number.isInteger(v) || v < 1024 || v > 65535) {
      toast.error(t("settings.portInvalid"));
      setPortDraft(null);
      return;
    }
    setPortDraft(null);
    if (v !== formRef.current.mixedPort) {
      patchKernel({ mixedPort: v });
    }
  };

  /// 语言 / 外观 / 通用开关：立即生效 + 立即持久化（无需再点「保存」）
  const patchPrefs = (p: Partial<UserSettings>) => {
    const prev = formRef.current;
    const next = { ...prev, ...p };
    formRef.current = next;
    setForm(next);
    useCoreStore.getState().setSettings(next);
    saveSettings(next)
      .then(flashAutoSaved)
      .catch((e) => {
        formRef.current = prev;
        setForm(prev);
        useCoreStore.getState().setSettings(prev);
        toast.error(sanitizeUiErrorText(e, lang));
      });
  };

  const chooseLanguage = (l: Language) => {
    setLanguage(l);
    patchPrefs({ language: l });
  };

  const chooseTheme = (th: ThemePref) => {
    setThemePref(th);
    patchPrefs({ theme: th });
  };

  const chooseMode = async (m: RunMode) => {
    // 【APP-4 任务3】未激活时 TUN 静默禁用：按钮本身 disabled，此处兜底直接返回
    if (m === "tun" && tunGated) {
      return;
    }
    if (modeBusy || m === mode) return;
    const prevMode = mode;
    setRunMode(m);
    setForm((f) => ({ ...f, mode: m }));
    useCoreStore.getState().setMode(m);
    setModeBusy(true);
    try {
      await setMode(m);
      const data = await getCoreStatus();
      setRunMode(data.mode);
      setForm((f) => ({ ...f, mode: data.mode }));
      useCoreStore.getState().setStatus(data.status);
      useCoreStore.getState().setMode(data.mode);
      toast.success(
        data.status === "running"
          ? t("settings.modeSwitchedRunning")
          : t("settings.modeSwitchedNext")
      );
    } catch (e) {
      console.error(e);
      // 切换失败立即回滚本地与全局状态，防止界面残留「TUN 已选」和权限提示条
      setRunMode(prevMode);
      setForm((f) => ({ ...f, mode: prevMode }));
      useCoreStore.getState().setMode(prevMode);
      toast.error(translateBackendMessage(String(e), lang));
    } finally {
      setModeBusy(false);
    }
  };

  /// 【APP-11 任务3 / APP-12 任务2.2】设置页 Go Lan 开关拨动即刻保存生效
  /// （与仪表盘同一数据源：全局 store），配置编辑收进 GoLanModal；
  /// 未配置时拦截开启并直接弹出配置弹窗。
  const handleGoLanToggle = async (v: boolean) => {
    const current = useCoreStore.getState().goLanSettings;
    if (!current) return;
    if (v && !isGoLanConfigured(current)) {
      toast.error(t("dashboard.lan.configureFirst"));
      setGoLanModalOpen(true);
      return;
    }
    const payload: GoLanSettings = { ...current, enabled: v };
    // 乐观更新全局 store，失败回滚，避免前端显示"已开启"但后端未生效
    useCoreStore.getState().setGoLanSettings(payload);
    try {
      const warnings = await saveGoLanSettings(payload);
      warnings?.forEach((w) => toast.info(w));
    } catch (e) {
      useCoreStore.getState().setGoLanSettings(current);
      toast.error(sanitizeUiErrorText(e, lang));
    }
  };

  const runModes = MODES.filter((m) => (mobile ? m.key === "tun" : true));
  const isCloudEligible = Boolean(
    proUnlocked &&
      entitlement.syncAvailable &&
      !entitlement.alpha &&
      (entitlement.plan === "pro" || entitlement.plan === "team"),
  );
  const cloudSyncActive = isCloudEligible && form.cloudBackupAutoSync !== false;

  return (
    <>
      <div
        ref={scrollRef}
        className="scroll-touch flex-1 min-h-0 min-w-0 w-full max-w-full overflow-y-auto overflow-x-hidden overscroll-y-none"
      >
        <div className={clsx("space-y-5", desktop ? "max-w-4xl" : "max-w-3xl")}>
      <div className="flex items-center justify-between">
        <h1 className="text-[22px] font-bold tracking-tight">{t("settings.title")}</h1>
        {/* 【APP45 任务3】全量自动保存：彻底移除右上角「保存」按钮，
            任何修改即时持久化并闪烁 1.5s 提示 */}
        <span
          className={clsx(
            "text-xs text-latency-good font-medium transition-opacity duration-300",
            autoSaved ? "opacity-100" : "opacity-0",
          )}
        >
          {t("settings.autoSaved")}
        </span>
      </div>

      {/* 外观与语言：语言 / 深浅色外观，均可跟随系统 */}
      <SettingsGroup
        title={t("settings.appearance")}
        icon={<Palette size={18} />}
        iconColor="text-surge-pink"
        desc={t("settings.appearanceDesc")}
      >
        <div className="flex flex-wrap items-center justify-between gap-3 px-3 py-3 border-b border-border">
          <div className="flex items-center gap-3">
            <RowIcon>
              <Languages size={16} className="text-gray-400" />
            </RowIcon>
            <div className="text-sm">{t("settings.language")}</div>
          </div>
          <Segmented
            value={language}
            onChange={(v) => chooseLanguage(v as Language)}
            options={[
              { value: "system", label: t("settings.language.system") },
              { value: "zh", label: t("settings.language.zh") },
              { value: "en", label: t("settings.language.en") },
            ]}
          />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3 px-3 py-3">
          <div className="flex items-center gap-3">
            <RowIcon>
              <Palette size={16} className="text-gray-400" />
            </RowIcon>
            <div className="text-sm">{t("settings.theme")}</div>
          </div>
          <Segmented
            value={themePref}
            onChange={(v) => chooseTheme(v as ThemePref)}
            options={[
              { value: "system", label: t("settings.theme.system") },
              { value: "dark", label: t("settings.theme.dark") },
              { value: "light", label: t("settings.theme.light") },
            ]}
          />
        </div>
      </SettingsGroup>

      {/* 接入模式：iOS/Android 系统强制 TUN 接管，无切换意义，移动端不渲染 */}
      {!mobile && (
        <div id="inbound-mode-section">
        <SettingsGroup
          title={t("settings.mode")}
          icon={<Wifi size={18} />}
          iconColor="text-surge-blue"
          desc={t("settings.modeDesc")}
        >
          {runModes.map((m) => {
            const Icon = RUN_MODE_ICON[m.key] ?? Wifi;
            const active = mode === m.key;
            // 【APP-4 任务3】未激活时 TUN 模式按钮静默禁用
            const disabled = modeBusy || (m.key === "tun" && tunGated);
            return (
              <button
                key={m.key}
                onClick={() => chooseMode(m.key)}
                disabled={disabled}
                className={`w-full text-left disabled:opacity-60 ${
                  m.key === "tun" && tunGated ? "opacity-50 cursor-not-allowed" : ""
                }`}
              >
                <Row
                  icon={
                    <Icon size={16} className={active ? "text-accent" : "text-gray-400"} />
                  }
                  iconBg={active ? "bg-accent/10" : "bg-glass"}
                  title={
                    <span className="flex items-center gap-1.5">
                      {t(`settings.runMode.${m.key}`)}
                      {m.key === "tun" && tunGated && (
                        <Lock size={12} className="text-accent" />
                      )}
                    </span>
                  }
                  value={active ? t("settings.modeSelected") : ""}
                  chevron={!active}
                  valueClass={active ? "text-accent" : ""}
                />
              </button>
            );
          })}
          {modeBusy && (
            <div className="px-3 py-2 text-xs text-gray-400 border-t border-border">
              {t("settings.modeSwitching")}
            </div>
          )}
          {mode === "tun" && (
            <div
              className={clsx(
                "px-3 py-2.5 flex items-start gap-2 text-xs border-t border-border",
                macOS
                  ? "bg-accent/5 text-accent"
                  : "bg-yellow-500/5 text-yellow-400",
              )}
            >
              <ShieldAlert size={14} className="mt-0.5 shrink-0" />
              {macOS ? t("settings.tunHintMac") : t("settings.tunHint")}
            </div>
          )}
          {/* macOS 专属：TUN 特权服务状态与一键授权 / 修复 / 卸载控制栏 */}
          {macOS && (
            <div className="px-3.5 py-3 border-t border-border bg-surface/40 flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold text-text">
                    {t("desktop.tunHelper.title")}
                  </span>
                  <span
                    className={clsx(
                      "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold",
                      tunHelper?.elevated || (tunHelper?.installed && tunHelper?.upToDate)
                        ? "bg-emerald-500/12 text-emerald-500"
                        : tunHelper?.installed
                          ? "bg-amber-500/12 text-amber-500"
                          : "bg-surface-hover text-text-muted",
                    )}
                  >
                    <span
                      className={clsx(
                        "w-1.5 h-1.5 rounded-full",
                        tunHelper?.elevated || (tunHelper?.installed && tunHelper?.upToDate)
                          ? "bg-emerald-500"
                          : tunHelper?.installed
                            ? "bg-amber-500"
                            : "bg-gray-400",
                      )}
                    />
                    {tunHelper?.elevated
                      ? t("desktop.tunHelper.elevated")
                      : tunHelper?.installed && tunHelper?.upToDate
                        ? t("desktop.tunHelper.ready")
                        : tunHelper?.installed
                          ? t("desktop.tunHelper.outdated")
                          : t("desktop.tunHelper.notInstalled")}
                  </span>
                </div>
                <div className="text-[11px] text-text-muted mt-0.5 leading-relaxed">
                  {tunHelper?.installed && tunHelper?.upToDate
                    ? t("desktop.tunHelper.descReady", {
                        ver: tunHelper.helperVersion || tunHelper.expectedVersion,
                      })
                    : tunHelper?.installed
                      ? t("desktop.tunHelper.descOutdated")
                      : t("desktop.tunHelper.descNeedAuth")}
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  disabled={tunHelperBusy}
                  onClick={() => void handleInstallTunHelper()}
                  className="rounded-lg bg-accent px-3 py-1.5 text-xs font-medium text-white hover:brightness-105 transition-all disabled:opacity-50"
                >
                  {tunHelper?.installed
                    ? t("desktop.tunHelper.repair")
                    : t("desktop.tunHelper.install")}
                </button>
                {tunHelper?.installed && (
                  <button
                    type="button"
                    disabled={tunHelperBusy}
                    onClick={() => void handleUninstallTunHelper()}
                    className="rounded-lg border border-red-500/30 bg-red-500/8 px-3 py-1.5 text-xs font-medium text-red-500 hover:bg-red-500/15 transition-colors disabled:opacity-50"
                  >
                    {t("desktop.tunHelper.uninstall")}
                  </button>
                )}
              </div>
            </div>
          )}
        </SettingsGroup>
        </div>
      )}

      {/* 本地入站 */}
      <SettingsGroup title={t("settings.inbound")} icon={<Network size={18} />} iconColor="text-surge-teal">
        <div className="flex items-center justify-between overflow-hidden px-3 py-3 border-b border-border">
          <div className="flex items-center gap-3">
            <RowIcon><Network size={16} className="text-gray-400" /></RowIcon>
            <div>
              <div className="text-sm">{t("settings.mixedPort")}</div>
              <div className="text-[11px] text-gray-500">{t("settings.mixedPortDesc")}</div>
            </div>
          </div>
          <input
            type="number"
            min={1024}
            max={65535}
            value={portDraft ?? String(form.mixedPort)}
            onChange={(e) => setPortDraft(e.target.value)}
            onBlur={commitPort}
            onWheel={(e) => (e.currentTarget as HTMLInputElement).blur()}
            onKeyDown={(e) => {
              if (e.key === "Enter") (e.target as HTMLInputElement).blur();
            }}
            className="w-24 px-3 py-1.5 rounded-lg bg-surface-hover border border-border focus:border-accent outline-none text-sm text-right"
          />
        </div>
        <ToggleRow
          icon={<Globe size={16} className="text-gray-400" />}
          title={t("settings.allowLan")}
          desc={
            form.allowLan && lanIp
              ? `${t("settings.allowLanOn")} · ${t("settings.allowLanAddr")}: ${lanIp}:${form.mixedPort}`
              : t("settings.allowLanDesc")
          }
          checked={form.allowLan}
          onChange={(v) => patchKernel({ allowLan: v })}
        />
        {!mobile && (
          <ToggleRow
            icon={<Wifi size={16} className="text-gray-400" />}
            title={t("settings.systemProxy")}
            desc={t("settings.systemProxyDesc")}
            checked={form.systemProxy}
            onChange={(v) => patchPrefs({ systemProxy: v })}
          />
        )}
        {!mobile && (
          <ToggleRow
            icon={<Power size={16} className="text-gray-400" />}
            title={t("settings.autoStart")}
            desc={t("settings.autoStartDesc")}
            checked={form.autoStart}
            onChange={(v) => patchPrefs({ autoStart: v })}
          />
        )}
      </SettingsGroup>

      {/* Go Lan · 回家网络：桌面端已设独立一级工作区 /go-lan，此处仅移动端渲染避免重复模块 */}
      {!desktop && (
      <div
        id="go-lan-card"
        className="rounded-xl border border-border bg-surface-card px-4 py-3 flex items-center justify-between gap-3"
      >
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <Home className="w-4 h-4 text-surge-orange shrink-0" />
            <span className="font-semibold text-sm text-text">{t("engine.goLan")}</span>
          </div>
          <div className="text-xs text-text-muted mt-1 leading-relaxed break-words">
            {!proUnlocked
              ? t("engine.goLan.desc")
              : goLanCfg?.enabled && goLanConfigured
              ? `${t("pro.configured")}: ${
                  (goLanCfg?.profiles ?? [])
                    .filter((p) => p.enabled)
                    .map((p) => {
                      const isDirect = Boolean(
                        p.enabled &&
                          p.bypassOnLocalLan &&
                          (goLanCfg?.goLanProfileDirectMap?.[p.id] === true ||
                            goLanCfg?.goLanProfileDirectMap?.[p.name] === true),
                      );
                      const tMode = goLanTransportMap[p.id] ?? goLanTransportMap[p.name];
                      const badge = isDirect
                        ? t("goLan.path.direct_lan")
                        : tMode && tMode !== "idle"
                          ? t(`goLan.path.${tMode}`)
                          : t("goLan.statusTunnel");
                      return `${p.name} (${badge})`;
                    })
                    .join(" · ") ||
                  (goLanCfg?.wgConfig?.server
                    ? `${goLanCfg.wgConfig.server}:${goLanCfg.wgConfig.serverPort} · ${(goLanCfg.lanCidrs ?? []).join(", ")}`
                    : `${goLanCfg?.deviceCode || t("goLan.mode.managed")} · ${(goLanCfg?.lanCidrs ?? []).join(", ")}`)
                }`
              : t("engine.goLan.desc")}
          </div>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          {proUnlocked && (
            <button
              type="button"
              onClick={() => setGoLanModalOpen(true)}
              className="text-xs text-accent hover:underline font-medium"
            >
              {t("common.configure")}
            </button>
          )}
          <Switch
            checked={proUnlocked ? Boolean(goLanCfg?.enabled) : false}
            disabled={!proUnlocked}
            onChange={handleGoLanToggle}
          />
        </div>
      </div>
      )}

      {/* 高级 */}
      <SettingsGroup
        title={t("settings.advanced")}
        icon={<Sliders size={18} />}
        iconColor="text-surge-green"
        desc={t("settings.advancedDesc")}
      >
        <ToggleRow
          icon={<Globe size={16} className="text-gray-400" />}
          title={t("settings.ipv6")}
          desc={t("settings.ipv6Desc")}
          checked={form.ipv6 ?? false}
          onChange={(v) => patchKernel({ ipv6: v })}
        />
        <ToggleRow
          icon={<Blocks size={16} className="text-gray-400" />}
          title={t("settings.blockQuic")}
          desc={t("settings.blockQuicDesc")}
          checked={form.blockQuic ?? false}
          onChange={(v) => patchKernel({ blockQuic: v })}
        />
        <ToggleRow
          icon={<RefreshCw size={16} className="text-gray-400" />}
          title={t("settings.closeConns")}
          desc={t("settings.closeConnsDesc")}
          checked={form.closeConnectionsOnSwitch ?? true}
          onChange={(v) => patchPrefs({ closeConnectionsOnSwitch: v })}
        />
        {/* 【APP49 任务2.2】启动时自动更新全部订阅（每天一次，默认开启） */}
        <ToggleRow
          icon={<Rss size={16} className="text-gray-400" />}
          title={t("sub.autoUpdateDaily")}
          desc={t("sub.autoUpdateDailyDesc")}
          checked={form.autoUpdateSubsDaily ?? true}
          onChange={(v) => patchPrefs({ autoUpdateSubsDaily: v })}
        />
      </SettingsGroup>

      {/* 工具与数据：商业化清爽排版（诊断测试 / 备份与同步 / 移动端运行日志；分流规则库统一收口至「软件版本」中心，零重复） */}
      <SettingsGroup
        title={t("settings.toolsGroup")}
        desc={isCloudEligible ? t("settings.toolsGroupDesc") : t("settings.toolsGroupDescLocal")}
        icon={<Wrench size={17} />}
        iconColor="text-surge-blue"
      >
        {/* 一键网络诊断与分流命中实时测试 */}
        <button
          type="button"
          onClick={() => setDiagOpen(true)}
          style={CLEAN_TAP_STYLE}
          className="flex w-full select-none items-center justify-between gap-3 border-b border-border px-3 py-3 text-left hover:bg-transparent active:bg-transparent focus:bg-transparent active:shadow-none focus:outline-none"
        >
          <div className="flex items-center gap-3 flex-1 min-w-0">
            <RowIcon>
              <Activity size={14} className="text-emerald-400" />
            </RowIcon>
            <div className="min-w-0">
              <div className="text-sm truncate">{t("settings.toolDiag")}</div>
              <div className="text-[11px] text-gray-500 truncate">
                {t("settings.toolDiagDesc")}
              </div>
            </div>
          </div>
          <ChevronRight size={14} className="shrink-0 text-gray-600" />
        </button>

        {/* 配置备份与同步（激活 Pro / 买断显示云端自动同步 + 本地迁移；未激活仅显示本地备份与迁移） */}
        <button
          type="button"
          onClick={() => setBackupOpen(true)}
          style={CLEAN_TAP_STYLE}
          className={clsx(
            "flex w-full select-none items-center justify-between gap-3 px-3 py-3 text-left hover:bg-transparent active:bg-transparent focus:bg-transparent active:shadow-none focus:outline-none",
            !desktop && "border-b border-border",
          )}
        >
          <div className="flex items-center gap-3 flex-1 min-w-0">
            <RowIcon>
              {isCloudEligible ? (
                <Cloud size={14} className="text-accent" />
              ) : (
                <Download size={14} className="text-accent" />
              )}
            </RowIcon>
            <div className="min-w-0">
              <div className="text-sm truncate">
                {isCloudEligible ? t("settings.toolBackup") : t("settings.toolBackupLocal")}
              </div>
              <div className="text-[11px] text-gray-500 truncate">
                {!isCloudEligible
                  ? t("settings.toolBackupLocalDesc")
                  : cloudSyncActive
                    ? t("settings.toolBackupSyncOn")
                    : t("settings.toolBackupDesc")}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {cloudSyncActive && (
              <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/12 px-2 py-0.5 text-[10px] font-medium text-emerald-500">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                {t("settings.toolBackupBadgeOn")}
              </span>
            )}
            <ChevronRight size={14} className="text-gray-600" />
          </div>
        </button>

        {/* 运行日志：仅移动端展示入口（整行点击进入查看器，内置导出与清空，彻底消除手机端按钮挤压文字截断） */}
        {!desktop && (
          <button
            type="button"
            onClick={() => setLogViewerOpen(true)}
            style={CLEAN_TAP_STYLE}
            className="flex w-full select-none items-center justify-between gap-3 px-3 py-3 text-left hover:bg-transparent active:bg-transparent focus:bg-transparent active:shadow-none focus:outline-none"
          >
            <div className="flex items-center gap-3 flex-1 min-w-0">
              <RowIcon>
                <FileTerminal size={14} className="text-surge-purple" />
              </RowIcon>
              <div className="min-w-0">
                <div className="text-sm truncate">{t("logs.cardTitle")}</div>
                <div className="text-[11px] text-gray-500 truncate">
                  {t("logs.cardDesc")}
                </div>
              </div>
            </div>
            <ChevronRight size={14} className="shrink-0 text-gray-600" />
          </button>
        )}
      </SettingsGroup>

      {/* 关于与支持：极简原生商业排版（软件版本内含核心/规则库版本、更新日志与底栏合规链接；设置主列表无冗余页脚条） */}
      <SettingsGroup
        title={t("settings.aboutHelp")}
        desc={t("settings.aboutHelpDesc")}
        icon={<BookOpen size={17} />}
      >
        {/* 软件版本（点击打开版本与更新中心：含核心版本、规则库版本、更新日志及合规入口） */}
        <button
          type="button"
          onClick={handleVersionClick}
          disabled={versionChecking}
          style={CLEAN_TAP_STYLE}
          className="flex w-full select-none items-center justify-between gap-3 border-b border-border px-3 py-3 text-left hover:bg-transparent active:bg-transparent focus:bg-transparent active:shadow-none focus:outline-none disabled:opacity-70"
        >
          <div className="flex items-center gap-3 flex-1 min-w-0">
            <RowIcon>
              <Layers size={14} className="text-accent" />
            </RowIcon>
            <div className="min-w-0">
              <div className="text-sm truncate">{t("settings.appVersion")}</div>
              <div className="text-[11px] text-gray-500 truncate">
                {t("settings.appVersionDesc")}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {showUpdateBadge && versionPolicy?.latestVersion && (
              <span
                className={clsx(
                  "rounded-full px-2 py-0.5 text-[11px] font-medium",
                  versionPolicy.status === "warn" || versionPolicy.status === "force"
                    ? "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                    : "bg-accent/15 text-accent",
                )}
              >
                {t("appControl.newVersionBadge", {
                  version: formatVersionTag(versionPolicy.latestVersion),
                })}
              </span>
            )}
            <span className="text-xs font-mono text-gray-300">
              {appVersion ? `v${appVersion}` : "—"}
            </span>
            {versionChecking ? (
              <RefreshCw size={13} className="animate-spin text-accent shrink-0" />
            ) : (
              <ChevronRight size={14} className="text-gray-600 shrink-0" />
            )}
          </div>
        </button>

        {/* 帮助中心 */}
        <button
          type="button"
          onClick={() => openHelpLink(OFFICIAL_GUIDE_URL, t("settings.helpOpenFailedCopied"))}
          style={CLEAN_TAP_STYLE}
          className="flex w-full select-none items-center justify-between gap-3 border-b border-border px-3 py-3 text-left hover:bg-transparent active:bg-transparent focus:bg-transparent active:shadow-none focus:outline-none"
        >
          <div className="flex items-center gap-3 flex-1 min-w-0">
            <RowIcon>
              <BookOpen size={14} className="text-accent" />
            </RowIcon>
            <div className="min-w-0">
              <div className="text-sm truncate">{t("settings.helpGuide")}</div>
              <div className="text-[11px] text-gray-500 truncate">
                {t("settings.helpGuideDesc")}
              </div>
            </div>
          </div>
          <ChevronRight size={14} className="shrink-0 text-gray-600" />
        </button>

        {/* 客服工单 */}
        <button
          type="button"
          onClick={() => openHelpLink(OFFICIAL_TICKETS_URL, t("settings.helpOpenFailedCopied"))}
          style={CLEAN_TAP_STYLE}
          className="flex w-full select-none items-center justify-between gap-3 border-b border-border px-3 py-3 text-left hover:bg-transparent active:bg-transparent focus:bg-transparent active:shadow-none focus:outline-none"
        >
          <div className="flex items-center gap-3 flex-1 min-w-0">
            <RowIcon>
              <Ticket size={14} className="text-accent" />
            </RowIcon>
            <div className="min-w-0">
              <div className="text-sm truncate">{t("settings.helpTickets")}</div>
              <div className="text-[11px] text-gray-500 truncate">
                {t("settings.helpTicketsDesc")}
              </div>
            </div>
          </div>
          <ChevronRight size={14} className="shrink-0 text-gray-600" />
        </button>

        {/* 官方社区双卡：Telegram 频道 + X 官方账号 */}
        <div className="grid grid-cols-2 gap-2.5 p-3">
          <button
            type="button"
            onClick={() => openHelpLink(OFFICIAL_TG_URL, t("settings.helpOpenFailedCopied"))}
            style={CLEAN_TAP_STYLE}
            className="flex select-none items-center gap-2.5 rounded-xl border border-border px-3 py-2.5 text-left hover:border-sky-500/40 transition-colors"
          >
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-sky-500/15 text-sky-400">
              <Send size={14} />
            </span>
            <div className="min-w-0 flex-1">
              <div className="text-xs font-medium text-text truncate">
                {t("settings.helpChannel")}
              </div>
              <div className="text-[10px] text-text-muted truncate">
                {t("settings.helpChannelDesc")}
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => openHelpLink(OFFICIAL_X_URL, t("settings.helpOpenFailedCopied"))}
            style={CLEAN_TAP_STYLE}
            className="flex select-none items-center gap-2.5 rounded-xl border border-border px-3 py-2.5 text-left hover:border-text-muted/40 transition-colors"
          >
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-glass text-text">
              <svg viewBox="0 0 24 24" width="13" height="13" fill="currentColor" aria-hidden="true">
                <path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z" />
              </svg>
            </span>
            <div className="min-w-0 flex-1">
              <div className="text-xs font-medium text-text truncate">
                {t("settings.helpX")}
              </div>
              <div className="text-[10px] text-text-muted truncate">
                {t("settings.helpXDesc")}
              </div>
            </div>
          </button>
        </div>
      </SettingsGroup>

      {/* Prism Pro：【APP-5 任务4】未激活展示 5 大模块引导，已激活/离线待校验/买断超版本展示紧凑授权卡 */}
      {!proUnlocked &&
      entitlement.status !== "offline" &&
      !(entitlement.status === "active" && entitlement.buyoutOutOfScope) ? (
        <div id="pro-license-section" className="rounded-xl bg-surface border border-border p-4 space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-8 h-8 rounded-lg bg-surge-amber/15 flex items-center justify-center shrink-0">
                <Sparkles className="w-4 h-4 text-surge-amber" />
              </div>
              <div className="min-w-0">
                <div className="font-semibold text-sm text-text">Prism Pro</div>
                <div className="text-[11px] text-text-muted truncate">
                  {t("pro.activateDesc")}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setShowActivate(true)}
              className="px-3.5 py-1.5 rounded-lg bg-accent hover:bg-accent/90 text-white text-xs font-medium shrink-0 transition-colors"
            >
              {t("pro.activatePro")}
            </button>
          </div>
          {/* 激活后可解锁的 Pro 功能模块（2-col grid） */}
          <div className="pt-2.5 border-t border-border grid grid-cols-2 gap-2 text-xs text-text-muted">
            <div className="flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-accent shrink-0" />
              <span className="truncate">{t("pro.modules.goAim")}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-accent shrink-0" />
              <span className="truncate">{t("pro.modules.goLan")}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-accent shrink-0" />
              <span className="truncate">{t("pro.modules.goCus")}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-accent shrink-0" />
              <span className="truncate">{t("pro.modules.proxySuite")}</span>
            </div>
            <div className="flex items-center gap-1.5 col-span-2">
              <span className="w-1.5 h-1.5 rounded-full bg-accent shrink-0" />
              <span className="truncate">{t("pro.modules.cloudSync")}</span>
            </div>
          </div>
        </div>
      ) : (
        /* 已激活：上下两行排版（第一行标题+徽章，第二行订阅到期时间），
           与上方 Go Lan 卡片视觉层次完全统一；整张卡片含第二行与右侧
           「授权信息 >」入口，点击任意位置均弹出授权信息窗口 */
        <button
          id="pro-license-section"
          type="button"
          onClick={() => setProManageOpen(true)}
          className="flex w-full items-center justify-between gap-3 rounded-xl border border-border bg-surface px-4 py-3 text-left transition-colors hover:border-emerald-500/30"
        >
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 shrink-0 text-surge-amber" />
              <span className="truncate text-sm font-semibold text-text">
                {entitlement.alpha
                  ? `Prism ${t("pro.plan.alpha")}`
                  : "Prism Pro"}
              </span>
              <span
                className={`shrink-0 rounded px-1.5 py-0.5 text-[11px] font-medium ${
                  entitlement.buyoutOutOfScope || entitlement.status === "offline"
                    ? "bg-yellow-500/15 text-yellow-400"
                    : entitlement.alpha
                      ? "bg-surge-amber/15 text-surge-amber"
                      : "bg-emerald-500/15 text-emerald-400"
                }`}
              >
                {/* 【APP48】内测授权显示「内测」徽章；买断超版本/离线显示对应提醒徽章 */}
                {entitlement.buyoutOutOfScope
                  ? t("pro.buyoutOutOfScopeBadge")
                  : entitlement.status === "offline"
                    ? t("pro.status.offline")
                    : entitlement.alpha
                      ? t("pro.alphaBadge")
                      : t("pro.status.active")}
              </span>
            </div>
            <div className="mt-1 truncate text-xs text-text-muted">
              {t("pro.subscribeExpiry")}:{" "}
              {permanent ? t("pro.permanent") : fmtDateTime(entitlement.expiresAt)}
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1 text-xs font-medium text-emerald-400">
            <span>{t("pro.infoTitle")}</span>
            <ChevronRight className="h-4 w-4" />
          </div>
        </button>
      )}

      {/* 【APC5 任务2.1】反激活移除设置页入口，仅保留授权信息弹窗内单步按钮 */}
        </div>
      </div>

      <ActivateProModal
        open={showActivate}
        onClose={() => setShowActivate(false)}
      />
      <GoLanModal
        open={goLanModalOpen}
        onClose={closeGoLanModal}
      />
      <LogViewerModal
        open={logViewerOpen}
        onClose={() => setLogViewerOpen(false)}
      />
      <ProManageModal
        open={proManageOpen}
        onClose={() => setProManageOpen(false)}
      />
      <NetworkDiagnosticsModal
        open={diagOpen}
        onClose={() => setDiagOpen(false)}
      />
      <BackupMigrateModal
        open={backupOpen}
        onClose={() => setBackupOpen(false)}
      />
    </>
  );
}

const MODES = RUN_MODES;

// ---- 复用组件 ----

/// 分段切换器（语言 / 外观等三态选择）
function Segmented({
  value,
  onChange,
  options,
}: {
  value: string;
  onChange: (v: string) => void;
  options: Array<{ value: string; label: string }>;
}) {
  const activeIdx = Math.max(
    0,
    options.findIndex((o) => o.value === value),
  );
  const count = Math.max(1, options.length);
  const [animReady, setAnimReady] = useState(false);
  useEffect(() => {
    const raf = requestAnimationFrame(() => setAnimReady(true));
    return () => cancelAnimationFrame(raf);
  }, []);
  return (
    <div
      className="relative grid shrink-0 max-w-full rounded-xl border border-border bg-surface-elevated p-0.5 text-xs select-none"
      style={{ gridTemplateColumns: `repeat(${count}, minmax(0, 1fr))` }}
    >
      <span
        aria-hidden="true"
        className={clsx(
          "pointer-events-none absolute top-0.5 bottom-0.5 left-0.5 rounded-[9px] bg-accent shadow-sm",
          animReady && "seg-thumb",
        )}
        style={{
          width: `calc((100% - 4px) / ${count})`,
          transform: `translate3d(${activeIdx * 100}%, 0, 0)`,
        }}
      />
      {options.map((o) => {
        const active = value === o.value;
        return (
          <button
            key={o.value}
            type="button"
            onClick={() => onChange(o.value)}
            className={clsx(
              "relative z-10 rounded-[9px] px-2.5 py-1 text-center font-medium whitespace-nowrap transition-colors duration-200",
              active ? "text-white" : "text-gray-400 hover:text-gray-200",
            )}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}

function SettingsGroup({
  title,
  desc,
  icon,
  iconColor,
  headerRight,
  children,
  id,
}: {
  title: string;
  desc?: string;
  icon?: React.ReactNode;
  /** 【APP45 任务4】Surge 风格模块标题图标颜色类（如 text-surge-orange） */
  iconColor?: string;
  headerRight?: React.ReactNode;
  children: React.ReactNode;
  /** DOM 锚点：供其他页面跳转定位（如仪表盘 Go Lan「配置」按钮） */
  id?: string;
}) {
  return (
    <section id={id}>
      <div className="flex items-center justify-between px-1 mb-2">
        <div className="flex items-center gap-2 text-[17px] font-bold tracking-tight text-gray-100">
          {icon && (
            <span className={clsx("flex items-center", iconColor ?? "text-accent")}>
              {icon}
            </span>
          )}
          <span>{title}</span>
        </div>
        {headerRight}
      </div>
      {desc && (
        <p className="px-1 mb-1.5 text-[11px] text-gray-500 leading-relaxed">
          {desc}
        </p>
      )}
      <div className="prism-card card-sheen rounded-2xl overflow-hidden">
        {children}
      </div>
    </section>
  );
}

function RowIcon({ children }: { children: React.ReactNode }) {
  return (
    <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-surface-elevated">
      {children}
    </span>
  );
}

function Row({
  icon,
  iconBg,
  title,
  value,
  valueClass,
  chevron,
}: {
  icon: React.ReactNode;
  iconBg?: string;
  title: React.ReactNode;
  value?: React.ReactNode;
  valueClass?: string;
  chevron?: boolean;
}) {
  return (
    <div className="flex items-center justify-between gap-3 overflow-hidden px-3 py-3 border-b border-border last:border-0">
      <div className="flex items-center gap-3 flex-1 min-w-0">
        <span
          className={clsx(
            "flex h-7 w-7 shrink-0 items-center justify-center rounded-md",
            iconBg ?? "bg-glass"
          )}
        >
          {icon}
        </span>
        <div className="text-sm truncate">{title}</div>
      </div>
      {value !== undefined && value !== "" && (
        <span className={clsx("shrink-0 text-xs text-gray-400", valueClass)}>{value}</span>
      )}
      {chevron && <ChevronRight size={14} className="shrink-0 text-gray-600 ml-2" />}
    </div>
  );
}

function ToggleRow({
  icon,
  title,
  desc,
  checked,
  onChange,
}: {
  icon?: React.ReactNode;
  title: string;
  desc: string;
  checked: boolean;
  onChange: (v: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3 overflow-hidden px-3 py-3 border-b border-border last:border-0">
      <div className="flex items-center gap-3 flex-1 min-w-0">
        {icon && (
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-glass">
            {icon}
          </span>
        )}
        <div className="min-w-0">
          <div className="text-sm truncate">{title}</div>
          <div className="text-[11px] text-gray-500 truncate">{desc}</div>
        </div>
      </div>
      <Switch checked={checked} onChange={onChange} />
    </div>
  );
}
