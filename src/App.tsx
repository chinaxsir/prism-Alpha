import { Suspense, lazy, useCallback, useEffect, useRef, useState } from "react";
import { Routes, Route, Navigate, useLocation, useNavigate } from "react-router-dom";
import {
  AppControlBanner,
  AppControlModal,
  UpdateSheetModal,
} from "@/components/AppControlOverlay";
import { useAppControlStore } from "@/stores/appControl";
import { listen } from "@tauri-apps/api/event";
import { invoke } from "@tauri-apps/api/core";
import Sidebar from "@/components/Sidebar";
import TitleBar from "@/components/TitleBar";
import BottomNav from "@/components/BottomNav";
import ToastViewport, { toast } from "@/components/ui/Toast";
import Dashboard from "@/pages/Dashboard";
const Subscription = lazy(() => import("@/pages/Subscription"));
const Analytics = lazy(() => import("@/pages/Analytics"));
const Settings = lazy(() => import("@/pages/Settings"));
const ProxiesHub = lazy(() => import("@/pages/ProxiesHub"));
const Connections = lazy(() => import("@/pages/Connections"));
const Rules = lazy(() => import("@/pages/Rules"));
const GoCus = lazy(() => import("@/pages/GoCus"));
const GoAimPage = lazy(() => import("@/pages/GoAimPage"));
const GoLanPage = lazy(() => import("@/pages/GoLanPage"));
const LogsPage = lazy(() => import("@/pages/LogsPage"));
import DesktopPageFrame from "@/pages/DesktopPageFrame";
import {
  applyThemeToDom,
  ensureAimListenersRegistered,
  resolveSystemLanguage,
  syncAimSnapshot,
  useCoreStore,
  type CoreStatus,
  type OutboundMode,
  type RunMode,
  type UserSettings,
} from "@/stores/core";
import { useProStore } from "@/stores/pro";
import { usePrefsStore } from "@/stores/prefs";
import { resolveLang, useTranslation } from "@/i18n";
import { useAppVisible } from "@/hooks/useAppVisible";
import {
  getControlBlock,
  getVersionPolicy,
  getCoreStatus,
  getRuntimeSnapshot,
  getSettings,
  startCore,
  stopCore,
  takePendingQuickAction,
  getGoAimStatus,
  getGoLanSettings,
  getGoCusSettings,
  listSubscriptions,
  normalizeGoLanSettings,
  setAppForeground,
  type Entitlement,
  type GoCusSettings,
  type GoLanSettings,
  type ProbeProgress,
  type VersionPolicy,
} from "@/api/ipc";
import { isDesktop, isMobile } from "@/pro/gating";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";
import { shouldAutoPromptOnLaunch } from "@/utils/versionPolicy";

export default function App() {
  const { t, resolved: lang } = useTranslation();
  const navigate = useNavigate();
  const location = useLocation();
  const mainRef = useRef<HTMLElement | null>(null);
  const desktop = isDesktop();

  // 切页重置主滚动区顶部位置，避免从长列表页切到新页时停在中段
  useEffect(() => {
    if (mainRef.current) mainRef.current.scrollTop = 0;
  }, [location.pathname]);

  // 移动端软键盘收起、visualViewport 缩放或屏幕旋转后复位外层 WebView 滚动偏移（80ms + 320ms 覆盖 iOS 键盘退场动画）
  useEffect(() => {
    if (desktop) return;
    const timers: number[] = [];
    const clearTimers = () => {
      while (timers.length > 0) {
        const id = timers.pop();
        if (id !== undefined) window.clearTimeout(id);
      }
    };
    const flushScroll = () => {
      const active = document.activeElement?.tagName;
      if (active === "INPUT" || active === "TEXTAREA" || active === "SELECT") return;
      if (window.scrollX !== 0 || window.scrollY !== 0) {
        window.scrollTo(0, 0);
      }
    };
    const resetWindowScroll = () => {
      clearTimers();
      timers.push(window.setTimeout(flushScroll, 80));
      timers.push(window.setTimeout(flushScroll, 320));
    };
    const vv = window.visualViewport;
    window.addEventListener("focusout", resetWindowScroll);
    window.addEventListener("orientationchange", resetWindowScroll);
    vv?.addEventListener("resize", resetWindowScroll);
    return () => {
      clearTimers();
      window.removeEventListener("focusout", resetWindowScroll);
      window.removeEventListener("orientationchange", resetWindowScroll);
      vv?.removeEventListener("resize", resetWindowScroll);
    };
  }, [desktop]);
  const initPro = useProStore((s) => s.init);

  // 窗口尺寸变化监听（移动端安全区适配）
  const theme = usePrefsStore((s) => s.theme);
  const language = usePrefsStore((s) => s.language);
  const setLanguage = usePrefsStore((s) => s.setLanguage);
  const setTheme = usePrefsStore((s) => s.setTheme);

  /** 拉取后端运行时快照并写入全局 store（今日流量 / 速率 / 60s 曲线 / 连接 / 分析）。
   *  【APP43 任务2.2】未运行时先拉一次内核状态：后端会借此检测「系统 VPN 仍在运行」
   *  并自动接管，重开 APP 无需再点启动即可恢复「已连接」与计时器。
   *  【APP43 任务1.4】防重入：上一次 IPC 未返回前不叠加新请求，避免慢响应时
   *  轮询队列堆积把后端 Mutex 压死 → IPC 5s 超时 → 误判掉授权。 */
  const runtimeBusyRef = useRef(false);
  // 【APP51 任务2】IPC 硬超时保护：后端异常/内核无响应时 1.8s 内必返回，
  // 全局定时器不会被单次请求卡死（速率卡死的根因之一）
  const withIpcTimeout = <T,>(p: Promise<T>, ms = 1800): Promise<T> =>
    Promise.race([
      p,
      new Promise<T>((_, reject) => window.setTimeout(() => reject(new Error("ipc-timeout")), ms)),
    ]);
  const refreshRuntime = useCallback(async () => {
    if (runtimeBusyRef.current) return;
    runtimeBusyRef.current = true;
    try {
      const store = useCoreStore.getState();
      if (store.status !== "running") {
        const st = await withIpcTimeout(getCoreStatus());
        store.setStatus(st.status);
        store.setMode(st.mode);
        if (st.outboundMode) store.syncOutboundModeFromBackend(st.outboundMode);
        if (st.goLanProfileTransportMap) {
          store.setGoLanTransportMap(st.goLanProfileTransportMap);
        }
        store.setGoLanRelayQuota(st.goLanRelayQuota ?? null);
        // 【APP54 任务4/5】状态查询同时对齐测速 / Go AIM 进度
        store.setDelayProgress({
          running: st.delayProgress?.running === true,
          done: st.delayProgress?.done ?? 0,
          total: st.delayProgress?.total ?? 0,
          percent: st.delayProgress?.percent ?? 0,
          unlockedCount: st.delayProgress?.unlockedCount ?? 0,
        });
        store.setAimProgress({
          running: st.aimProgress?.running === true,
          done: st.aimProgress?.done ?? 0,
          total: st.aimProgress?.total ?? 0,
          percent: st.aimProgress?.percent ?? 0,
          unlockedCount: st.aimProgress?.unlockedCount ?? 0,
        });
        store.syncStartedAt(st);
        if (st.status !== "running") return;
      }
      const snap = await withIpcTimeout(getRuntimeSnapshot());
      store.applyRuntimeSnapshot(snap);
    } catch {
      /* 内核未就绪/超时：静默忽略，等下一轮 1s 定时器 */
    } finally {
      runtimeBusyRef.current = false;
    }
  }, []);

  // 启动时读取授权状态（命令层从 license 缓存恢复）
  useEffect(() => {
    initPro();
  }, [initPro]);

  // 启动预加载 Go 三引擎状态到全局 store（APP 任务1：消除切页闪烁，
  // Dashboard 直接从 store 读作渲染数据源，切回仪表盘不再「先关后开」；
  // 非 Pro 时 get_go_lan_settings / get_go_cus_settings 会 reject，静默忽略）
  useEffect(() => {
    const store = useCoreStore.getState();
    getGoAimStatus().then(store.setGoAimStatus).catch(() => undefined);
    getGoLanSettings().then(store.setGoLanSettings).catch(() => undefined);
    getGoCusSettings().then(store.setGoCusSettings).catch(() => undefined);
    // 【APP-10 任务4】订阅列表同步入 store：订阅页启用开关首帧直出真实状态
    listSubscriptions().then(store.setSubscriptions).catch(() => undefined);
  }, []);

  // 启动时恢复语言与外观偏好（持久化于后端 settings.json）
  useEffect(() => {
    getSettings()
      .then((s) => {
        if (s.language) setLanguage(s.language);
        if (s.theme) setTheme(s.theme);
        // 【APP-10 任务4】settings 写入全局 store：设置页各开关
        // （allowLan/ipv6/blockQuic 等）首帧直接读取真实状态，零闪烁
        useCoreStore.getState().setSettings(s);
        if (s.outboundMode) useCoreStore.getState().syncOutboundModeFromBackend(s.outboundMode);
      })
      .catch(() => undefined);
  }, [setLanguage, setTheme]);

  // 【APP49 任务5】应用外观（统一收口 applyThemeToDom），并实时监听系统
  // 深浅色变化；document visibilitychange 与 window focus 时重新应用，
  // 保证 iOS 控制中心切深浅色后回到 App 0 延迟跟随
  useEffect(() => {
    applyThemeToDom(theme);
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const reapply = () => {
      if (usePrefsStore.getState().theme === "system") applyThemeToDom("system");
    };
    mq.addEventListener?.("change", reapply);
    // 兼容旧 WebView（addEventListener 缺失时走 addListener）
    mq.addListener?.(reapply);
    document.addEventListener("visibilitychange", reapply);
    window.addEventListener("focus", reapply);
    return () => {
      mq.removeEventListener?.("change", reapply);
      mq.removeListener?.(reapply);
      document.removeEventListener("visibilitychange", reapply);
      window.removeEventListener("focus", reapply);
    };
  }, [theme]);

  // 【APP49 任务5】语言跟随系统：system 时按 navigator.languages[0] 解析，
  // 监听 languagechange 与 visibilitychange 触发重算（重渲染后
  // 各组件 t() 会重新读取系统语言）
  const [, setLangTick] = useState(0);
  useEffect(() => {
    if (language !== "system") return;
    const bump = () => setLangTick((n) => n + 1);
    window.addEventListener("languagechange", bump);
    document.addEventListener("visibilitychange", bump);
    return () => {
      window.removeEventListener("languagechange", bump);
      document.removeEventListener("visibilitychange", bump);
    };
  }, [language]);

  // 同步 <html lang>，保持无障碍与排版字体正确
  useEffect(() => {
    document.documentElement.lang =
      (language === "system" ? resolveSystemLanguage() : resolveLang(language)) === "zh"
        ? "zh-CN"
        : "en";
  }, [language]);

  // 【APP36 任务2.2】拦截全局撤销/重做输入事件：焦点不在输入框时调用
  // preventDefault()，彻底杜绝 iOS 晃动手机弹出 Undo Typing / Undo Paste。
  useEffect(() => {
    const onBeforeInput = (e: Event) => {
      const ie = e as InputEvent;
      if (ie.inputType !== "historyUndo" && ie.inputType !== "historyRedo") return;
      const ae = document.activeElement as HTMLElement | null;
      const inField =
        !!ae &&
        (ae.tagName === "TEXTAREA" ||
          (ae.tagName === "INPUT" && !(ae as HTMLInputElement).readOnly));
      if (!inField) e.preventDefault();
    };
    document.addEventListener("beforeinput", onBeforeInput, true);
    return () => document.removeEventListener("beforeinput", onBeforeInput, true);
  }, []);

  // 【APP-11 任务3】后端权威状态广播 → 全局 store，实现全 APP 开关实时双向同步：
  // 任意页面（仪表盘 / 设置 / 代理）改动开关，其余页面立即跟随，绝不回弹。
  useEffect(() => {
    const store = useCoreStore.getState();
    const unsubs: Array<() => void> = [];
    listen<UserSettings>("settings://updated", (e) => {
      if (e.payload) {
        store.setSettings(e.payload);
        if (e.payload.outboundMode) store.syncOutboundModeFromBackend(e.payload.outboundMode);
      }
    }).then((fn) => unsubs.push(fn));
    listen<OutboundMode>("outbound-mode://changed", (e) => {
      if (e.payload === "rule" || e.payload === "global" || e.payload === "direct") {
        store.syncOutboundModeFromBackend(e.payload);
      }
    }).then((fn) => unsubs.push(fn));
    listen<GoLanSettings>("go-lan://updated", (e) => {
      // 【APP24 任务4.1】事件 payload 同样需规范化，防止后端字段缺失
      // 直接入 store 后在渲染期触发 undefined.join/map 崩溃黑屏
      if (e.payload) store.setGoLanSettings(normalizeGoLanSettings(e.payload));
    }).then((fn) => unsubs.push(fn));
    listen<GoCusSettings>("go-cus://updated", (e) => {
      if (e.payload) store.setGoCusSettings(e.payload);
    }).then((fn) => unsubs.push(fn));
    return () => {
      unsubs.forEach((fn) => fn());
    };
  }, []);

  // 授权状态广播（每日同步 / 激活 / 解绑后，Rust 侧推送；当天内只读本地缓存不联网）
  useEffect(() => {
    const unlisten = listen<Entitlement>("pro://status", (event) => {
      useProStore.getState().setEntitlement(event.payload);
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, []);

  // 授权到期广播（兼容旧事件）：与 pro://revoked 同时发出，这里只做状态收口，
  // 提示统一由下方 pro://revoked 处理，避免重复弹两次 Toast。
  useEffect(() => {
    const unlisten = listen("pro://expired", () => {
      const store = useProStore.getState();
      store.setRevokeReason("expired");
      store.setEntitlement({ ...store.entitlement, status: "expired" });
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, []);

  // 【APP6 任务3】Pro 激活/启动校验后的云端订阅自动同步完成通知
  useEffect(() => {
    const unlisten = listen<{ ok?: number; fail?: number }>(
      "subscriptions://auto-synced",
      (event) => {
        const ok = event.payload?.ok ?? 0;
        const fail = event.payload?.fail ?? 0;
        toast.success(
          t("toast.autoSynced", { ok, fail: ok + fail }),
        );
      },
    );
    return () => {
      unlisten.then((fn) => fn());
    };
  }, [t]);

  // 【APP22 任务1】授权剥夺广播（设备解绑 / 授权到期）：只允许静默更新状态
  // 收口 Pro 功能，严禁弹任何全局 Toast / 横幅 / 自动打开激活弹窗——
  // 启动与巡检时的到期提示已全部清除。
  useEffect(() => {
    const unlisten = listen<{
      reason?: string;
      zh?: string;
      en?: string;
    }>("pro://revoked", (event) => {
      const reason = event.payload?.reason;
      // 【APC 任务5】Alpha 解绑/到期使用独立原因，其余（含未知）按到期处理
      useProStore
        .getState()
        .setRevokeReason(
          reason === "unbound" || reason === "alpha_unbound"
            ? reason
            : reason === "alpha_expired"
              ? "alpha_expired"
              : reason === "deactivated"
                ? "deactivated"
                : "expired"
        );
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, []);

  // 【APC4 任务1.3】新事件 `license://revoked`：与 pro://revoked 同时发出，
  // 这里只同步权威 entitlement（原因横幅仍由上面的事件统一处理）。
  useEffect(() => {
    const unlisten = listen<{
      reason?: string;
      entitlement?: Entitlement;
    }>("license://revoked", (event) => {
      if (event.payload?.entitlement) {
        useProStore.getState().setEntitlement(event.payload.entitlement);
      }
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, []);

  // 【APC8 任务4】买断超出版本范围：Pro 受限 + 升级引导。
  // 后端已按目标主版本去重，这里只负责提示，不再重复弹。
  useEffect(() => {
    const unlisten = listen<{ current_major?: number; included_major?: number }>(
      "buyout://upgrade",
      (event) => {
        toast.info(
          t("toast.buyoutUpgrade", {
            included: event.payload?.included_major ?? 0,
            major: event.payload?.current_major ?? 0,
          }),
        );
      },
    );
    return () => {
      unlisten.then((fn) => fn());
    };
  }, [t]);

  // 监听内核状态广播：订阅增删改/设置变更触发的 restart_core
  // 对前端透明，重启成功或失败转 Error 都能即时对齐，无需轮询
  useEffect(() => {
    const unlisten = listen<{
      status: CoreStatus;
      mode: RunMode;
      uptimeSecs: number;
      startedAtMs?: number | null;
      outboundMode?: OutboundMode;
    }>("core://status", (event) => {
      const { status, mode, uptimeSecs, startedAtMs, outboundMode } = event.payload;
      const store = useCoreStore.getState();
      store.setStatus(status);
      store.setMode(mode);
      store.setUptime(uptimeSecs);
      // IPA-12：对齐连接起始基准时钟（亮屏 0ms 差值渲染）
      store.syncStartedAt({ status, uptimeSecs, startedAtMs });
      if (outboundMode) store.syncOutboundModeFromBackend(outboundMode);
      // 状态切换（启动/停止/重启）后立即对齐一次后端快照
      if (status === "stopped") store.clearRuntime();
      void refreshRuntime();
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, [refreshRuntime]);

  // 运行期被动故障转移：内核连续 2 次探测到当前节点不可用并自动换点后轻提示
  useEffect(() => {
    const unlisten = listen<{ from: string }>("failover://switched", (event) => {
      toast.info(t("proxies.failover", { from: event.payload.from }));
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, [t]);

  // 移动端系统级快捷入口统一执行器（Android 通知栏磁贴 / 桌面长按快捷方式 / iOS 主屏快捷动作 / prism://）
  useEffect(() => {
    let lastAct = "";
    let lastActAt = 0;
    const runQuickAction = async (raw: string | null | undefined) => {
      const act = (raw ?? "").trim().toLowerCase();
      if (!act) return;
      const now = Date.now();
      if (act === lastAct && now - lastActAt < 600) return;
      lastAct = act;
      lastActAt = now;
      const store = useCoreStore.getState();
      try {
        if (act === "start" || (act === "toggle" && store.status !== "running")) {
          if (store.status !== "running") {
            await startCore();
            store.setStatus("running");
          }
        } else if (act === "stop" || (act === "toggle" && store.status === "running")) {
          if (store.status === "running") {
            await stopCore();
            store.setStatus("stopped");
          }
        } else if (act === "mode:rule" || act === "mode:global" || act === "mode:direct") {
          const next = act.split(":")[1] as OutboundMode;
          await store.switchOutboundMode(next);
        }
      } catch (e) {
        toast.error(sanitizeUiErrorText(e, lang));
      }
    };

    const drainPending = () => {
      takePendingQuickAction()
        .then((act) => {
          if (act) void runQuickAction(act);
        })
        .catch(() => undefined);
    };

    drainPending();
    const onVisible = () => {
      if (document.visibilityState === "visible") drainPending();
    };
    document.addEventListener("visibilitychange", onVisible);
    const unlisten = listen<string>("prism://quick-action", (event) => {
      // 同步清空原生 pending 槽，防止暖唤醒时事件 + visibilitychange 重复执行同一动作
      void takePendingQuickAction().catch(() => undefined);
      void runQuickAction(event.payload);
    });
    return () => {
      document.removeEventListener("visibilitychange", onVisible);
      void unlisten.then((fn) => fn());
    };
  }, [t, lang]);

  // 实时速率与内存：以 WS traffic://tick 为主通道（1Hz），telemetry://tick 仅同步今日流量
  // 并在 WS 短暂重连期间（>2.2s 无推送）接管速率，彻底消除双源互相覆盖造成的锯齿波纹
  const lastWsTrafficAtRef = useRef(0);
  useEffect(() => {
    const traffic = listen<{ up: number; down: number }>("traffic://tick", (e) => {
      lastWsTrafficAtRef.current = Date.now();
      useCoreStore.getState().pushTraffic(e.payload.up ?? 0, e.payload.down ?? 0);
    });
    // 【APP52 任务2】后台遥测常驻广播：同步今日流量并在 WS 未就绪时作为兜底速率源
    const telemetry = listen<{
      up: number;
      down: number;
      today?: number;
      running?: boolean;
      selectedNode?: string | null;
    }>("telemetry://tick", (e) => {
      const store = useCoreStore.getState();
      if (typeof e.payload.today === "number") store.setTodayBytes(e.payload.today);
      if (Date.now() - lastWsTrafficAtRef.current > 2200) {
        const up = e.payload.up ?? 0;
        const down = e.payload.down ?? 0;
        if (e.payload.running === false) {
          store.setTrafficRate(0, 0);
        } else {
          store.pushTraffic(up, down);
        }
      }
    });
    const memory = listen<{ inuse: number }>("memory://tick", (e) => {
      useCoreStore.getState().setMemoryUsage(e.payload.inuse);
    });
    // 【APP54 任务4/5】测速进度广播：全局 store 收口，任意页面实时渲染
    const delayProgress = listen<ProbeProgress>("delays://progress", (e) => {
      if (e.payload) useCoreStore.getState().setDelayProgress(e.payload);
    });
    // 【APP71 任务2.3】Go AIM 事件单例监听 + 首次快照：
    // 启动即注册，杜绝「定时器延迟 + listen 异步注册」期间的丢包。
    void ensureAimListenersRegistered().catch(() => undefined);
    void syncAimSnapshot();
    // 【APP57 任务2】后端在启动 / 停止 / 重启 / 内核计数器归零时广播，
    // 前端立即清空分析统计，避免旧数据残留或显示旧会话排行
    const analyticsReset = listen("analytics://reset", () => {
      useCoreStore.getState().resetAnalytics();
    });
    return () => {
      traffic.then((fn) => fn());
      telemetry.then((fn) => fn());
      memory.then((fn) => fn());
      delayProgress.then((fn) => fn());
      analyticsReset.then((fn) => fn());
    };
  }, []);

  // 【APP58 任务1.2】智能前后台轮询：
  // - 后台（document.hidden / 锁屏 / 切 App）→ 定时器彻底不创建，
  //   跳过所有 fetchStatus / getRuntimeSnapshot，WebView 与 Rust 主进程
  //   在后台保持 0% CPU；
  // - 回到前台 → visibilitychange / focus 立即补拉一次（网速与流量基于
  //   内核累计字节差值计算，切回瞬间即可无缝显示），随后以 1000ms 稳定间隔更新。
  const appVisible = useAppVisible();
  useEffect(() => {
    // 上报后端：遥测协程据此在后台跳过 /connections 网络请求
    void setAppForeground(appVisible).catch(() => undefined);
    if (!appVisible) return;
    // 【APP43】即使显示未连接也要轮询：后台隧道可能仍在运行，
    // refreshRuntime 会先查状态并触发后端自动接管。
    // 【APP66 任务3/4】1000ms 稳定采样：仪表盘插值有稳定目标值，
    // 分析页分流占比与 Top 主机每秒实时刷新。
    void refreshRuntime();
    const id = window.setInterval(() => void refreshRuntime(), 1000);
    const onWake = () => {
      if (document.visibilityState === "visible") {
        void refreshRuntime();
        // 【APP62 任务1 机制2】后台期间 WireGuard 空闲 >150s 可能已休眠，
        // 回到前台立即主动触发一次 go-lan-* 握手，防止首访卡顿
        void invoke("trigger_go_lan_handshakes").catch(() => undefined);
      }
    };
    window.addEventListener("focus", onWake);
    document.addEventListener("visibilitychange", onWake);
    return () => {
      window.clearInterval(id);
      window.removeEventListener("focus", onWake);
      document.removeEventListener("visibilitychange", onWake);
    };
  }, [appVisible, refreshRuntime]);

  // 【APC4 任务1.3】授权在线复核：前台每 60s 一次 + 切回前台时由 appVisible 变化触发单次补拉
  // （useAppVisible 已统一监听 visibilitychange / focus / pageshow，不再重复叠加三路事件，
  // 配合 store 侧单飞与 15s 冷却，彻底消除唤醒瞬间并发 3~4 次 /api/license/status）。
  useEffect(() => {
    if (!appVisible) return;
    const poll = () => void useProStore.getState().pollStatus();
    poll();
    const id = window.setInterval(poll, 60_000);
    return () => {
      window.clearInterval(id);
    };
  }, [appVisible]);

  // 系统 VPN 被撤销（Android onRevoke：用户在系统设置关闭 / 其他 VPN 抢占）
  // → 停止内核并对齐前端状态
  useEffect(() => {
    const unlisten = listen("pro://vpn-revoked", () => {
      stopCore()
        .then(() => {
          const store = useCoreStore.getState();
          store.setStatus("stopped");
          store.setUptime(0);
          store.setStartedAtMs(null);
          store.clearRuntime();
        })
        .catch(() => undefined);
      toast.error(t("app.vpnRevoked"));
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, [t]);

  // APP 远程管控与商业版本生命周期同步（app://control + app://version-policy）：
  // 1) 挂载时并行拉取 getControlBlock + getVersionPolicy，消除启动检查早于监听注册的竞态；
  // 2) 若检测到新版本（optional/warn），按后台策略自动弹出一次商业升级卡；
  // 3) 若已是最新（status === "ok"），保持 100% 静默不打扰；
  // 4) 若触发强管控（force / device_blocked / user_blocked），交由 AppControlModal / AppControlBanner 接管。
  const startupPromptedKeyRef = useRef<string | null>(null);
  useEffect(() => {
    let active = true;
    const maybePromptOnPolicy = (pol: VersionPolicy) => {
      if (!active) return;
      const s = useAppControlStore.getState();
      s.setVersionPolicy(pol);
      s.setLastCheckedAt(Date.now());
      if (!shouldAutoPromptOnLaunch(pol, s.controlBlock)) {
        return;
      }
      const promptKey = `${pol.status}:${pol.channel}:${pol.latestVersion ?? ""}`;
      if (startupPromptedKeyRef.current === promptKey || s.updateSheetOpen) {
        return;
      }
      startupPromptedKeyRef.current = promptKey;
      s.setUpdateSheetOpen(true, "update");
    };

    Promise.all([
      getControlBlock().catch(() => null),
      getVersionPolicy().catch(() => null),
    ]).then(([blk, pol]) => {
      if (!active) return;
      useAppControlStore.getState().setControlBlock(blk ?? null);
      if (pol) {
        maybePromptOnPolicy(pol);
      }
    });

    const unlistenControl = listen<{
      allowed: boolean;
      reason: string;
      message: string;
      pendingDisconnect?: boolean;
      versionPolicy?: VersionPolicy | null;
      deviceShortId?: string | null;
    }>("app://control", (event) => {
      const s = useAppControlStore.getState();
      if (event.payload.allowed) {
        s.setControlBlock(null);
        return;
      }
      s.setControlBlock({
        reason: event.payload.reason,
        message: event.payload.message,
        pendingDisconnect: event.payload.pendingDisconnect ?? false,
        versionPolicy: event.payload.versionPolicy ?? null,
        deviceShortId: event.payload.deviceShortId ?? null,
      });
      if (event.payload.versionPolicy) {
        s.setVersionPolicy(event.payload.versionPolicy);
        s.setLastCheckedAt(Date.now());
      }
    });
    const unlistenPolicy = listen<VersionPolicy>("app://version-policy", (event) => {
      if (event.payload) {
        maybePromptOnPolicy(event.payload);
      }
    });
    return () => {
      active = false;
      unlistenControl.then((fn) => fn());
      unlistenPolicy.then((fn) => fn());
    };
  }, []);

  // 桌面端商业级全局快捷键（仅 isDesktop 生效，输入框聚焦时自动忽略）：
  // ⌘1~⌘9 快速切页 / ⌘, 打开设置 / ⌘K 聚焦节点搜索 / ⌘⇧P 一键启停内核
  useEffect(() => {
    if (!desktop) return;
    const routesByDigit: Record<string, string> = {
      "1": "/dashboard",
      "2": "/proxies",
      "3": "/connections",
      "4": "/rules",
      "5": "/subscription",
      "6": "/go-aim",
      "7": "/go-lan",
      "8": "/go-cus",
      "9": "/analytics",
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.altKey) return;
      const ae = document.activeElement as HTMLElement | null;
      const inField =
        !!ae &&
        (ae.tagName === "INPUT" ||
          ae.tagName === "TEXTAREA" ||
          ae.tagName === "SELECT" ||
          ae.isContentEditable);
      if (inField) return;

      if (!e.shiftKey && e.key in routesByDigit) {
        e.preventDefault();
        navigate(routesByDigit[e.key]);
        return;
      }
      if (!e.shiftKey && e.key === ",") {
        e.preventDefault();
        navigate("/settings");
        return;
      }
      if (!e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        navigate("/proxies?focus=search");
        return;
      }
      if (e.shiftKey && e.key.toLowerCase() === "p") {
        e.preventDefault();
        const store = useCoreStore.getState();
        if (store.status === "starting" || store.status === "stopping") return;
        if (store.status === "running") {
          void stopCore()
            .then(() => {
              store.resetAnalytics();
              store.setStatus("stopped");
              store.setUptime(0);
              store.setStartedAtMs(null);
            })
            .catch((err) => toast.error(sanitizeUiErrorText(err, lang)));
        } else {
          store.setStatus("starting");
          void startCore()
            .then(() => {
              store.resetAnalytics();
              store.setStatus("running");
            })
            .catch((err) => {
              store.setStatus("error");
              toast.error(sanitizeUiErrorText(err, lang));
            });
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [desktop, navigate, lang]);

  return (
    <div className="fixed inset-0 flex flex-col w-full h-full bg-surface text-gray-200 overflow-hidden">
      <TitleBar />
      {/* 移动端顶部状态栏独立安全区（ipa-8）：占位条固定不滚动，页面标题
          不会与系统时间/信号栏重叠，滚动时内容也不会穿透到状态栏下方 */}
      {isMobile() && (
        <div
          className="w-full shrink-0 bg-surface"
          style={{ height: "max(env(safe-area-inset-top, 0px), var(--prism-safe-top, 0px), 48px)" }}
        />
      )}
      <div className="flex flex-1 min-h-0 min-w-0 overflow-hidden">
        <Sidebar />
        <main
          ref={mainRef}
          className={
            isDesktop()
              ? "scroll-touch w-full max-w-full flex-1 flex flex-col min-h-0 min-w-0 overflow-y-auto overflow-x-hidden box-border px-4 pt-3 pb-4 md:pt-4 md:pb-4"
              : "scroll-touch w-full max-w-full flex-1 flex flex-col min-h-0 min-w-0 overflow-y-auto overflow-x-hidden box-border px-4 pt-1.5 pb-2 md:pt-4 md:pb-[max(1rem,env(safe-area-inset-bottom,0px))]"
          }
        >
          {/* APP-5 任务1：全局常驻横幅已移除。到期/解绑提示仅在激活 Pro 弹窗
              与设置 → PRISM PRO 激活区内展示，平时界面保持清爽；仅在命中版本宽限期
              或优雅退场待升级时展示单行非阻塞商业提示条。 */}
          <AppControlBanner />
          <div
            key={location.pathname}
            className={`animate-view-in flex flex-1 flex-col min-w-0 max-w-full ${
              location.pathname === "/settings" ||
              location.pathname === "/go-lan" ||
              location.pathname === "/logs" ||
              location.pathname === "/go-aim"
                ? "min-h-0"
                : ""
            }`}
          >
          <Suspense fallback={<div className="flex-1" />}>
            <Routes>
              <Route path="/" element={<Navigate to="/dashboard" replace />} />
              <Route path="/dashboard" element={<Dashboard />} />
              <Route path="/proxies" element={<ProxiesHub />} />
              <Route path="/subscription" element={<Subscription />} />
              <Route
                path="/rules"
                element={
                  desktop ? (
                    <DesktopPageFrame titleKey="nav.rules">
                      <Rules />
                    </DesktopPageFrame>
                  ) : (
                    <Navigate to="/proxies?tab=rules" replace />
                  )
                }
              />
              <Route
                path="/connections"
                element={
                  desktop ? (
                    <DesktopPageFrame titleKey="nav.connections">
                      <Connections />
                    </DesktopPageFrame>
                  ) : (
                    <Navigate to="/proxies?tab=connections" replace />
                  )
                }
              />
              <Route
                path="/go-aim"
                element={desktop ? <GoAimPage /> : <Navigate to="/proxies" replace />}
              />
              <Route
                path="/go-lan"
                element={desktop ? <GoLanPage /> : <Navigate to="/settings?focus=goLan" replace />}
              />
              <Route
                path="/go-cus"
                element={
                  desktop ? (
                    <DesktopPageFrame titleKey="engine.goCus">
                      <GoCus />
                    </DesktopPageFrame>
                  ) : (
                    <Navigate to="/proxies?tab=goCus" replace />
                  )
                }
              />
              <Route
                path="/logs"
                element={desktop ? <LogsPage /> : <Navigate to="/settings" replace />}
              />
              <Route path="/analytics" element={<Analytics />} />
              <Route path="/settings" element={<Settings />} />
            </Routes>
          </Suspense>
          </div>
        </main>
      </div>
      <BottomNav />
      <ToastViewport />
      <AppControlModal />
      <UpdateSheetModal />
    </div>
  );
}
