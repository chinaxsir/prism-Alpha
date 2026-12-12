import { useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import {
  Power,
  Globe,
  Activity,
  X,
  ChevronRight,
  Crosshair,
  Home,
  Wand2,
  Shield,
  Wifi,
  Copy,
  Check,
  Gauge,
  RefreshCw,
  ArrowUpRight,
  Lock,
  AlertCircle,
} from "lucide-react";
import { listen } from "@tauri-apps/api/event";
import clsx from "clsx";

import {
  getCachedProxies,
  getCoreStatus,
  getProxyGroups,
  getSettings,
  selectProxy,
  startCore,
  stopCore,
  getGoAimStatus,
  setGoAimEnabled,
  runGoAimProbe,

  getGoLanSettings,
  saveGoLanSettings,
  getGoCusSettings,
  saveGoCusSettings,
  isGoLanConfigured,
  getMacOsTunHelperStatus,
  setMode as setCoreRunMode,
  testAllDelays,
  triggerGoLanHandshakes,
  type MacOsTunHelperStatus,
} from "@/api/ipc";
import { isDesktop, isMacOS } from "@/pro/gating";
import {
  useCoreStore,
  isDummyNodeName,
  ensureAimListenersRegistered,
  syncAimSnapshot,
} from "@/stores/core";
import { useProStore } from "@/stores/pro";
import { useTranslation, translateBackendMessage } from "@/i18n";
import { useAppVisible } from "@/hooks/useAppVisible";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";
import { formatBytes, formatSpeed, formatUptime } from "@/utils/format";
import { delayClass, delayText } from "@/utils/latency";
import {
  WAVE_VIEWBOX_H,
  WAVE_VIEWBOX_W,
  buildMonotoneWavePath,
  buildWaveAreaPath,
  computeWaveDynamicMax,
  seedWaveSeries,
  speedToWaveY,
} from "@/utils/trafficWave";
import { toast } from "@/components/ui/Toast";
import OutboundModeSwitch from "@/components/OutboundModeSwitch";
import GoLanModal from "@/components/GoLanModal";
import Switch from "@/components/ui/Switch";

/// 与节点页一致的组类型过滤：只保留真实节点
const GROUP_TYPES = ["Selector", "URLTest", "Fallback", "LoadBalance"];

interface ProxyEntry {
  name: string;
  type: string;
  now?: string;
  all?: Array<ProxyEntry | string>;
  history?: Array<{ delay: number }>;
}

/// 【APP66 任务3】仪表盘丝滑网速插值：
/// 后端每 1000ms 采样一次，若直接渲染会 "瞬移" 跳动。以 160ms（约 6fps）
/// 指数阻尼 0.32 向目标值缓动，纯前端数学插值，0 IPC、CPU 占用 < 0.05%。
function useSmoothSpeed(target: number, active: boolean): number {
  const initial = active ? Math.max(0, target) : 0;
  const [display, setDisplay] = useState(initial);
  const currentRef = useRef(initial);
  const targetRef = useRef(initial);

  useEffect(() => {
    const nextTarget = active ? Math.max(0, target) : 0;
    targetRef.current = nextTarget;
    if (!active) {
      currentRef.current = 0;
      setDisplay(0);
    } else if (currentRef.current === 0 && nextTarget > 0) {
      // 首次从 0 恢复流量或刚切回仪表盘时立即响应，杜绝首帧停留在 0 B/s
      currentRef.current = nextTarget;
      setDisplay(nextTarget);
    }
  }, [target, active]);

  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => {
      const cur = currentRef.current;
      const tgt = targetRef.current;
      if (cur === tgt) return;
      const diff = tgt - cur;
      const next = Math.abs(diff) < 64 ? tgt : Math.round(cur + diff * 0.32);
      if (next !== cur) {
        currentRef.current = next;
        setDisplay(next);
      }
    }, 160);
    return () => window.clearInterval(timer);
  }, [active]);

  return display;
}

/// 【APC5 任务3】后端 VPN 权限未授予错误特征列表（iOS NEVPNManager / Android
/// VpnService 拒绝 / 取消系统「添加 VPN 配置」弹窗时返回）。命中任一即视为
/// 「用户主动拒绝系统权限」，不再展示内核错误堆栈，改渲染商业级友好引导。
const VPN_PERMISSION_DENIED_HINTS = [
  "permission denied",
  "NEVPNErrorDomain",
  "code=5",
  "configuration is invalid",
  "configuration read write failed",
  "user denied",
  "canceled",
  "cancelled",
  "not allowed",
  "VPN 权限",
  "VPN permission",
];

function isVpnPermissionDeniedError(msg: string | null | undefined): boolean {
  if (!msg) return false;
  const lower = msg.toLowerCase();
  return VPN_PERMISSION_DENIED_HINTS.some((h) =>
    lower.includes(h.toLowerCase()),
  );
}

export default function Dashboard() {
  const { t, resolved: lang } = useTranslation();
  // 【APP49 任务6】App 前台可见性：后台时所有动画与定时器暂停清理，保持零功耗
  const appVisible = useAppVisible();
  const status = useCoreStore((s) => s.status);
  const upSpeed = useCoreStore((s) => s.upSpeed);
  const downSpeed = useCoreStore((s) => s.downSpeed);
  // 【APP66 任务3】渲染值走 160ms 缓动插值，数字连续滚动不顿挫；后台或未连接时停止
  const smoothDown = useSmoothSpeed(downSpeed, status === "running" && appVisible);
  const smoothUp = useSmoothSpeed(upSpeed, status === "running" && appVisible);
  const desktop = isDesktop();
  const macOS = isMacOS();
  // 双轨流量波形图：PC 宽屏展示完整 60s 缓冲，移动端展示 36s 紧凑窗口；
  // 以全局 store 60s 历史缓冲（前后台持续由后端记录并在唤醒瞬间回填）作为单一权威数据源，
  // 并在刚启动首帧镜像瞬时速率，消除首秒空档与双路写点锯齿。
  const WAVE_POINTS = desktop ? 60 : 36;
  const trafficHistory = useCoreStore((s) => s.traffic);
  const { downSeries, upSeries, windowPeakDown, windowPeakUp } = useMemo(() => {
    if (status !== "running") {
      return {
        downSeries: new Array<number>(WAVE_POINTS).fill(0),
        upSeries: new Array<number>(WAVE_POINTS).fill(0),
        windowPeakDown: 0,
        windowPeakUp: 0,
      };
    }
    const seeded = seedWaveSeries(trafficHistory, WAVE_POINTS);
    const lastIdx = WAVE_POINTS - 1;
    let peakD = seeded.peakDown;
    let peakU = seeded.peakUp;
    if (seeded.downSeries[lastIdx] === 0 && downSpeed > 0) {
      seeded.downSeries[lastIdx] = downSpeed;
      if (downSpeed > peakD) peakD = downSpeed;
    }
    if (seeded.upSeries[lastIdx] === 0 && upSpeed > 0) {
      seeded.upSeries[lastIdx] = upSpeed;
      if (upSpeed > peakU) peakU = upSpeed;
    }
    return {
      downSeries: seeded.downSeries,
      upSeries: seeded.upSeries,
      windowPeakDown: peakD,
      windowPeakUp: peakU,
    };
  }, [status, trafficHistory, WAVE_POINTS, downSpeed, upSpeed]);

  const [peakDown, setPeakDown] = useState(0);
  const [peakUp, setPeakUp] = useState(0);

  // 会话峰值单调累计（含后台期间产生的流量峰值）；停止后归零
  useEffect(() => {
    if (status !== "running") {
      setPeakDown(0);
      setPeakUp(0);
      return;
    }
    const curDown = Math.max(windowPeakDown, Math.max(0, downSpeed));
    const curUp = Math.max(windowPeakUp, Math.max(0, upSpeed));
    setPeakDown((p) => (curDown > p ? curDown : p));
    setPeakUp((p) => (curUp > p ? curUp : p));
  }, [status, windowPeakDown, windowPeakUp, downSpeed, upSpeed]);
  const uptimeSecs = useCoreStore((s) => s.uptimeSecs);
  const startedAtMs = useCoreStore((s) => s.startedAtMs);
  // 今日流量：后端持久化基数 + 当前会话内核绝对累计（前后台不间断）
  const todayBytes = useCoreStore((s) => s.todayBytes);
  const setStatus = useCoreStore((s) => s.setStatus);
  // 【APP53 任务1.1】运行模式已从主控卡移除，但 start/stop/runtime 同步
  // 仍需调用这些 setter（内核 API 会上报 mode + outboundMode）
  const setMode = useCoreStore((s) => s.setMode);
  const syncOutboundModeFromBackend = useCoreStore((s) => s.syncOutboundModeFromBackend);
  const setUptime = useCoreStore((s) => s.setUptime);

  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  /// 【APP53 任务1.1】只有当用户亲手点击了「启动」按钮后发生的错误才展示红点；
  /// 新装/冷启动/无订阅时一律静默显示灰点「未连接」，绝不误报
  /// 同步 ref：避免 React 异步更新导致 catch 里读到旧值 false
  const manualStartRef = useRef(false);
  /// 【APP55 任务1】手动启动失败标记：仅用户亲手点启动且本次启动失败才为 true；
  /// 页面初始化恒 false，冷启动/自动同步/订阅更新等非手动操作绝不置红
  const [manualStartFailed, setManualStartFailed] = useState(false);
  const navigate = useNavigate();

  // Pro 授权状态（APP-13 任务3：入口常驻，未激活时卡片整体置灰）
  const proUnlocked = useProStore((s) => s.unlocked);
  // 【APP-12 任务2.2】Go Lan 配置弹窗：仪表盘「配置」按钮页内直开，不再跳设置页
  const [goLanModalOpen, setGoLanModalOpen] = useState(false);
  // 稳定回调引用，配合 React.memo(GoLanModal) 避免仪表盘 160ms/1s 速率刷新反复重渲染弹窗
  const closeGoLanModal = useCallback(() => setGoLanModalOpen(false), []);

  // 当前节点状态：主选择组、当前选中节点名、可选节点列表、选择器弹窗
  const [mainSelector, setMainSelector] = useState("");
  const [currentNode, setCurrentNode] = useState("");
  /// 【APP47 任务1.2】后端持久化的选中节点名：未启动时也直接展示，
  /// 避免「当前节点」卡出现「—」死状态
  const [persistedNode, setPersistedNode] = useState("");
  const [nodes, setNodes] = useState<ProxyEntry[]>([]);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [selecting, setSelecting] = useState(false);

  // Pro 引擎矩阵状态（Go AIM / Go Lan / Go Cus）：APP 任务1 提升到全局
  // store（App.tsx 启动预加载），切页切回仪表盘时直接命中缓存渲染，
  // 消除「先关后开」闪烁
  const aim = useCoreStore((s) => s.goAimStatus);
  const lan = useCoreStore((s) => s.goLanSettings);
  const lanTransportMap = useCoreStore((s) => s.goLanTransportMap);
  const lanRelayQuota = useCoreStore((s) => s.goLanRelayQuota);
  const cus = useCoreStore((s) => s.goCusSettings);
  // 【APP54 任务5】Go AIM 实时进度（全局 store，事件驱动）
  const aimProgress = useCoreStore((s) => s.aimProgress);
  // 【v0.4.17】Go AIM 最近事件：探测中用它展示「正在检测: 节点」
  const aimEvent = useCoreStore((s) => s.aimEvent);
  const aimResults = aim?.results ?? {};
  const runMode = useCoreStore((s) => s.mode);
  const settings = useCoreStore((s) => s.settings);
  const memoryBytes = useCoreStore((s) => s.memoryUsage);
  const rawActiveConns = useCoreStore((s) =>
    s.connections.reduce((n, c) => n + (c.active ? 1 : 0), 0),
  );
  const analytics = useCoreStore((s) => s.analytics);

  const [tunHelper, setTunHelper] = useState<MacOsTunHelperStatus | null>(null);
  const [speedTesting, setSpeedTesting] = useState(false);
  const [switchingInbound, setSwitchingInbound] = useState(false);
  const [copiedProxy, setCopiedProxy] = useState(false);

  useEffect(() => {
    if (!macOS) return;
    getMacOsTunHelperStatus()
      .then(setTunHelper)
      .catch(() => undefined);
  }, [macOS, runMode, status]);

  const running = status === "running";
  // 【APP53 任务1.2】运行模式字样已从主控卡移除，outboundMode/mode 不再直接渲染；
  // 内核运行模式仍由 start/stop/runtime 同步调用 store.setMode/setOutboundMode 记录。
  // 拉取主选择组与当前节点（内核运行时才有实时数据）
  const loadCurrentNode = async () => {
    try {
      const st = await getCoreStatus();
      const store = useCoreStore.getState();
      if (st.goLanProfileTransportMap) {
        store.setGoLanTransportMap(st.goLanProfileTransportMap);
      }
      store.setGoLanRelayQuota(st.goLanRelayQuota ?? null);
      setPersistedNode(st.selectedNode ?? "");
      const group = st.mainSelector ?? "";
      setMainSelector(group);
      if (st.status !== "running" || !group) {
        setCurrentNode("");
        // 未启动兜底：读取订阅缓存节点展示第一个，并支持点击预选
        // （ipa-8 方案：启动前卡片不再显示「—」死状态）
        // 【APP33 任务3.2】过滤「剩余流量/到期时间」等信息/广告类假节点
        try {
          const cached = await getCachedProxies();
          setNodes(
            cached
              .filter((c) => !isDummyNodeName(c.name))
              .map((c) => ({ name: c.name, type: c.kind, history: [] }))
          );
        } catch {
          setNodes([]);
        }
        return;
      }
      const resp = (await getProxyGroups()) as {
        proxies?: Record<string, ProxyEntry>;
      };
      const map = resp.proxies ?? {};
      const g = map[group];
      if (!g) return;
      // 【APP33 任务3.2】过滤「剩余流量/到期时间」等信息/广告类假节点
      const realNodes = (g.all ?? [])
        .map((item) => (typeof item === "string" ? map[item] : item))
        .filter((item): item is ProxyEntry => Boolean(item))
        .filter((item) => !GROUP_TYPES.includes(item.type))
        .filter((item) => !isDummyNodeName(item.name));
      setNodes(realNodes);

      const now = g.now ?? "";
      // 当前选中节点是假节点或不在真实列表中 → 自动纠偏到首个真实节点
      const nowValid = now && !isDummyNodeName(now) && realNodes.some((n) => n.name === now);
      if (!nowValid) {
        setCurrentNode("");
        if (realNodes.length > 0) {
          const first = realNodes[0].name;
          try {
            await selectProxy(group, first);
            setCurrentNode(first);
          } catch {
            /* 后端 select_proxy 可能因内核未就绪拒绝，保持空态等待下次刷新 */
          }
        }
      } else {
        setCurrentNode(now);
      }
    } catch {
      /* 内核未运行 / API 未就绪：保持空态 */
    }
  };

  // 当前节点随内核状态与节点变化刷新（启动自动选点、节点页手动切换、
  // 云端订阅同步补拉）
  useEffect(() => {
    loadCurrentNode();
    const unStatus = listen("core://status", () => loadCurrentNode());
    const unProxies = listen("proxies://changed", () => loadCurrentNode());
    const unSubs = listen("subscriptions://changed", () => loadCurrentNode());
    return () => {
      unStatus.then((fn) => fn());
      unProxies.then((fn) => fn());
      unSubs.then((fn) => fn());
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // 【APP71 任务3】Go AIM 快照同步：挂载与回前台时对齐真实进度 / 结果，
  // 与 go-aim://event 事件流合并后不会出现「进度停在中途 / 结果缺失」。
  useEffect(() => {
    void ensureAimListenersRegistered().catch(() => undefined);
    void syncAimSnapshot();
    const onVisible = () => {
      if (document.visibilityState === "visible") void syncAimSnapshot();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => document.removeEventListener("visibilitychange", onVisible);
  }, []);

  // 本地运行时长时钟（IPA-12）：维护 nowMs 本地时钟，以 1000ms 轻量间隔刷新，
  // 时长 = (nowMs - startedAtMs) 差值实时计算；亮屏/回前台第一帧由唤醒监听 0ms 校准。
  // 相比 250ms 降低 75% 全页重渲染开销，秒级显示零差异。
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (!running || !appVisible) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [running, appVisible]);

  // 关键唤醒监听（IPA-12）：亮屏/回前台瞬间第 1 步 0ms 刷新本地时钟
  // （时长立刻跳到准确值，不等任何异步请求），第 2 步后台静默拉取
  // 最新状态对齐基准时间戳与流量快照
  useEffect(() => {
    const syncClockImmediately = () => {
      if (document.visibilityState === "visible") {
        setNowMs(Date.now());
        getCoreStatus()
          .then((data) => {
            const store = useCoreStore.getState();
            store.setStatus(data.status);
            store.setMode(data.mode);
            store.setUptime(data.uptimeSecs);
            store.syncStartedAt({
              status: data.status,
              uptimeSecs: data.uptimeSecs,
              startedAtMs: data.startedAtMs,
            });
            if (data.outboundMode) store.syncOutboundModeFromBackend(data.outboundMode);
            if (data.goLanProfileTransportMap) {
              store.setGoLanTransportMap(data.goLanProfileTransportMap);
            }
            store.setGoLanRelayQuota(data.goLanRelayQuota ?? null);
          })
          .catch(() => undefined);
      }
    };
    document.addEventListener("visibilitychange", syncClockImmediately);
    window.addEventListener("focus", syncClockImmediately);
    window.addEventListener("pageshow", syncClockImmediately);
    return () => {
      document.removeEventListener("visibilitychange", syncClockImmediately);
      window.removeEventListener("focus", syncClockImmediately);
      window.removeEventListener("pageshow", syncClockImmediately);
    };
  }, []);

  // 【APP26 任务2.2】启动期间 250ms 快速轮询：iOS 隧道通常约 1.5s 建好，
  // 若后端状态事件滞后，界面也能立即切到「已连接」，不必等默认轮询周期；
  // 【APP49 任务6】后台时清理定时器，回前台立即补拉一次再恢复
  useEffect(() => {
    if (status !== "starting" || !appVisible) return;
    let stopped = false;
    let timer: number | undefined;
    const poll = () => {
      getCoreStatus()
        .then((data) => {
          if (stopped || data.status === "starting") return;
          const store = useCoreStore.getState();
          store.setStatus(data.status);
          store.setMode(data.mode);
          store.setUptime(data.uptimeSecs);
          store.syncStartedAt({
            status: data.status,
            uptimeSecs: data.uptimeSecs,
            startedAtMs: data.startedAtMs,
          });
          if (data.outboundMode) store.syncOutboundModeFromBackend(data.outboundMode);
          stopped = true;
          if (timer !== undefined) window.clearInterval(timer);
        })
        .catch(() => undefined);
    };
    poll();
    timer = window.setInterval(poll, 250);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [status, appVisible]);

  // 实时展示的已连接秒数：固定公式 nowMs - startedAtMs 差值（IPA-12）；
  // 基准尚未就绪时回退 store 内 uptimeSecs（启动事件与首次拉取的间隙）
  const displayUptimeSecs = running
    ? startedAtMs
      ? Math.max(0, Math.floor((nowMs - startedAtMs) / 1000))
      : uptimeSecs
    : 0;

  // 启动时与后端对齐一次状态（含运行模式：权威来源是后端持久化的 settings.json）
  useEffect(() => {
    getCoreStatus()
      .then((data) => {
        setStatus(data.status);
        setMode(data.mode);
        setUptime(data.uptimeSecs);
        useCoreStore.getState().syncStartedAt({
          status: data.status,
          uptimeSecs: data.uptimeSecs,
          startedAtMs: data.startedAtMs,
        });
        if (data.outboundMode) syncOutboundModeFromBackend(data.outboundMode);
      })
      .catch(() => undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Pro 引擎状态：挂载与 Pro 解锁变化时静默刷新全局缓存（未激活 Pro 时不打
  // Pro 专属接口，避免无谓的鉴权拒绝噪声）；Go AIM 评级结果经事件实时刷新
  useEffect(() => {
    const store = useCoreStore.getState();
    getGoAimStatus().then(store.setGoAimStatus).catch(() => undefined);
    if (proUnlocked) {
      getGoLanSettings().then(store.setGoLanSettings).catch(() => undefined);
      getGoCusSettings().then(store.setGoCusSettings).catch(() => undefined);
    }
    const unAim = listen<{ hint?: string }>("go-aim://updated", (e) => {
      // 【APP66 任务1】未连隧道时只做真实延迟测速：后端随事件下发 hint，
      // 这里明确告知用户「解锁徽章需先启动代理后重新检测」，绝不含糊其辞
      if (e.payload?.hint) toast.info(e.payload.hint);
      getGoAimStatus()
        .then(useCoreStore.getState().setGoAimStatus)
        .catch(() => undefined);
    });
    return () => {
      unAim.then((fn) => fn());
    };
  }, [proUnlocked]);

  // 【APP51 任务1.3】全开关 0ms 乐观 UI：先同步改前端状态，再异步落盘；
  // 失败时回滚并 toast，点击后界面立即变色，绝不等待 IPC/内核重启
  const toggleAim = async (v: boolean) => {
    const store = useCoreStore.getState();
    const prevStatus = store.goAimStatus;
    if (prevStatus) store.setGoAimStatus({ ...prevStatus, enabled: v });
    try {
      await setGoAimEnabled(v);
    } catch (e) {
      if (prevStatus) useCoreStore.getState().setGoAimStatus(prevStatus);
      toast.error(sanitizeUiErrorText(e, lang));
    }
  };

  const toggleLan = async (v: boolean) => {
    const store = useCoreStore.getState();
    const s = store.goLanSettings;
    // APP 任务5：未配置时拦截开启，Toast 引导并跳转对应端配置区
    if (v && (!s || !isGoLanConfigured(s))) {
      toast.error(t("dashboard.lan.configureFirst"));
      navigate(desktop ? "/go-lan" : "/settings?focus=goLan");
      return;
    }
    if (!s) return;
    const next = { ...s, enabled: v };
    store.setGoLanSettings(next); // 乐观更新
    try {
      await saveGoLanSettings(next);
    } catch (e) {
      useCoreStore.getState().setGoLanSettings(s);
      toast.error(sanitizeUiErrorText(e, lang));
    }
  };

  const toggleCus = async (v: boolean) => {
    const store = useCoreStore.getState();
    const s = store.goCusSettings;
    // APP 任务5：无模块时拦截开启，Toast 引导并跳转对应端 Go Cus 工作区
    if (v && (!s || s.modules.length === 0)) {
      toast.error(t("dashboard.cus.configureFirst"));
      navigate(desktop ? "/go-cus" : "/proxies?tab=goCus");
      return;
    }
    if (!s) return;
    const next = { ...s, enabled: v };
    store.setGoCusSettings(next); // 乐观更新
    try {
      await saveGoCusSettings(next);
    } catch (e) {
      useCoreStore.getState().setGoCusSettings(s);
      toast.error(sanitizeUiErrorText(e, lang));
    }
  };

  const toggle = async () => {
    setErrorMsg(null);
    try {
      if (running) {
        await stopCore();
        // 【APP57 任务2】停止即清空分析统计，页面立即归零
        useCoreStore.getState().resetAnalytics();
        setStatus("stopped");
        setUptime(0);
        useCoreStore.getState().setStartedAtMs(null);
        // 停止后重置手动启动标记：下次要手动点启动才会再次显示错误
        manualStartRef.current = false;
        setManualStartFailed(false);
      } else {
        // 【APP53 任务1.1】标记用户已亲手点过启动，只有此后的错误才展示红点
        manualStartRef.current = true;
        setManualStartFailed(false);
        setStatus("starting");
        await startCore();
        // 【APP57 任务2】新会话启动即清空上一会话的分析统计
        useCoreStore.getState().resetAnalytics();
        setStatus("running");
      }
    } catch (e) {
      console.error("toggle core failed:", e);
      // 【APP53 任务1.1】只在用户明确手动点过启动后才展示 error；
      // 冷启动/自动恢复/切网重试的失败一律静默显示「未连接」
      if (manualStartRef.current) {
        setManualStartFailed(true);
        setStatus("error");
        setErrorMsg(String(e));
      } else {
        setStatus("stopped");
      }
    }
  };

  // 【APP55 任务1】连接成功后清空失败标记，状态灯回归绿色
  useEffect(() => {
    if (running) setManualStartFailed(false);
  }, [running]);

  /// 节点最近一次延迟（无测速记录为 undefined）
  const nodeDelay = (n: ProxyEntry): number | undefined =>
    n.history && n.history.length > 0
      ? n.history[n.history.length - 1].delay
      : undefined;

  /// 选择器列表：有延迟数据的按延迟从低到高，无数据保持原顺序靠后
  const sortedNodes = useMemo(() => {
    const delayOf = (n: ProxyEntry) => nodeDelay(n) ?? -1;
    const measured = nodes
      .filter((n) => (nodeDelay(n) ?? 0) > 0)
      .sort((a, b) => delayOf(a) - delayOf(b));
    const rest = nodes.filter((n) => !((nodeDelay(n) ?? 0) > 0));
    return [...measured, ...rest];
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodes]);

  /// 从仪表盘直接指定使用节点（运行中实时热切；未启动时持久化预选，启动后立即沿用）
  const pickNode = async (name: string) => {
    if (selecting) return;
    setSelecting(true);
    try {
      await selectProxy(mainSelector || "", name);
      setCurrentNode(name);
      setPersistedNode(name);
      const latestSettings = await getSettings().catch(() => null);
      if (latestSettings) {
        useCoreStore.getState().setSettings(latestSettings);
      }
      setPickerOpen(false);
      toast.success(
        running
          ? t("dashboard.pickerSwitched", { name })
          : t("dashboard.pickerPreselected", { name }),
      );
    } catch (e) {
      console.error("pick node failed:", e);
      toast.error(t("dashboard.pickerFailed", { error: sanitizeUiErrorText(e, lang) }));
    } finally {
      setSelecting(false);
    }
  };

  // ---- 【v0.4.17 任务3】Pro 引擎状态：胶囊只放「短状态」，长句仅出现在底行简介 ----
  // 仅统计本轮或历史有效存活节点（delayMs > 0），避免全部超时写入的 dead_result 占位被误报为「已优选 · N 节点」。
  const aimAliveCount = Object.values(aim?.results ?? {}).filter(
    (r) => (r.delayMs ?? 0) > 0 && (r.delayMs ?? 0) < 3500,
  ).length;
  const aimFailed = Boolean(aim?.enabled && aimProgress.phase === "ERROR");
  // 【v0.4.19 任务2.2】完成态加固：后端在 28/28 后若 running 尚未收敛，
  // 前端也必须立即判定为完成，绝不再卡在「探测中 28/28」。
  const isAimProbing = Boolean(
    aimProgress.running &&
    aimProgress.phase !== "FINISHED" &&
    aimProgress.phase !== "ERROR" &&
    aimProgress.phase !== "CANCELLED" &&
    !(
      aimProgress.total > 0 &&
      aimProgress.done >= aimProgress.total &&
      (aimProgress.fullTotal ?? 0) > 0 &&
      (aimProgress.fullDone ?? 0) >= (aimProgress.fullTotal ?? 0)
    )
  );
  const aimRunning = isAimProbing;
  const aimPill = !aim?.enabled
    ? t("engine.status.standby")
    : aimRunning
      ? t("engine.status.probing", {
          done: aimProgress.done,
          total: aimProgress.total || aimAliveCount || nodes.length,
        })
      : aimFailed
        ? t("proxies.aimBoard.error")
        : aimAliveCount > 0
          ? t("engine.status.optimized", { count: aimAliveCount })
          : t("engine.status.active");
  // Go AIM 底行：探测中动态展示当前检测节点与进度，平时展示功能简介
  const aimDesc = aimRunning
    ? t("dashboard.aim.probingDetail", {
        // 【ACP7 任务2】Go AIM 动态进度是后端英文原文（如 Probing 12/28），
        // 渲染前必须经 translateBackendMessage 转成当前语言
        node:
          translateBackendMessage(aimEvent?.message?.trim() || "", lang) ||
          t("dashboard.aim.probing"),
        percent: aimProgress.percent,
      })
    : t("engine.goAim.desc");
  const lanPill = lan?.enabled
    ? t("engine.status.active")
    : t("engine.status.standby");

  const resolveLanBadge = (p: { id: string; name: string; bypassOnLocalLan: boolean }) => {
    const direct =
      p.bypassOnLocalLan &&
      (lan?.goLanProfileDirectMap?.[p.id] || lan?.goLanProfileDirectMap?.[p.name]);
    if (direct) return t("goLan.path.direct_lan");
    const mode = lanTransportMap[p.id] ?? lanTransportMap[p.name];
    if (mode && mode !== "idle") return t(`goLan.path.${mode}`);
    return t("goLan.statusTunnel");
  };

  const mobileLanSubtitle = (() => {
    if (!proUnlocked || !lan?.enabled) return t("engine.goLan.desc");
    const active = (lan.profiles ?? []).filter((p) => p.enabled);
    if (active.length === 0) return t("engine.goLan.desc");
    const paths = active.map((p) => `${p.name} · ${resolveLanBadge(p)}`).join(" | ");
    if (lanRelayQuota && lanRelayQuota.quotaBytes > 0) {
      return `${paths} · ${t("goLan.quotaShort", {
        used: formatBytes(lanRelayQuota.usedBytes),
        total: formatBytes(lanRelayQuota.quotaBytes),
      })}`;
    }
    return paths;
  })();
  const cusPill = cus?.enabled
    ? t("engine.status.active")
    : t("engine.status.standby");

  // 【v0.4.17 任务1】当前节点展示名与实时延迟（未启动时回退持久化选择）
  const rawNodeName =
    currentNode || persistedNode || nodes[0]?.name || t("dashboard.noSelection");
  // 【v0.4.18 任务1】英文模式下翻译特殊占位符（自动/未选择/未测速/超时/代理不可用）
  const displayNodeName = translateBackendMessage(rawNodeName, lang);
  const activeNode = nodes.find((n) => n.name === rawNodeName);
  const currentDelay = activeNode ? (nodeDelay(activeNode) ?? 0) : 0;

  // Go AIM 开启时的「重测」：立即触发一轮评级探测（结果经 go-aim://updated 事件刷新）
  const runAimProbe = async () => {
    try {
      await runGoAimProbe();
    } catch (e) {
      toast.error(
        t("dashboard.aim.retestFailed", {
          error: translateBackendMessage(String(e), lang),
        })
      );
    }
  };

  // ---- 桌面端（macOS）专属 12 栅格 Bento 指挥舱 ----
  if (desktop) {
    const activeConnsCount = running ? rawActiveConns : 0;
    const proxyBytes = analytics.proxyBytes ?? 0;
    const directBytes = analytics.directBytes ?? 0;
    const lanBytes = analytics.lanBytes ?? 0;
    const shareTotal = proxyBytes + directBytes + lanBytes;
    const proxyPct = shareTotal > 0 ? Math.round((proxyBytes / shareTotal) * 100) : 0;
    const directPct = shareTotal > 0 ? Math.round((directBytes / shareTotal) * 100) : 0;
    const lanPct = shareTotal > 0 ? Math.max(0, 100 - proxyPct - directPct) : 0;

    const activeNodeAim = aimResults[rawNodeName];
    const verifiedPlatforms = activeNodeAim
      ? ["GPT", "Claude", "Gemini", "NF", "YT", "Disney+", "TK"].filter(
          (p) => activeNodeAim.services?.[p]?.verdict === "VERIFIED",
        )
      : [];

    const enabledLanProfiles = (lan?.profiles ?? []).filter((p) => p.enabled);
    const cusEnabledModules = (cus?.modules ?? []).filter((m) => m.enabled).length;

    const handleQuickSpeedtest = async () => {
      if (speedTesting) return;
      setSpeedTesting(true);
      try {
        await testAllDelays();
        toast.success(t("proxies.tested"));
      } catch (e) {
        toast.error(translateBackendMessage(String(e), lang));
      } finally {
        setSpeedTesting(false);
      }
    };

    const handleQuickSwitchInbound = async () => {
      if (switchingInbound) return;
      const targetMode = runMode === "tun" ? "systemProxy" : "tun";
      if (targetMode === "tun" && !proUnlocked) return;
      const prev = runMode;
      setSwitchingInbound(true);
      setMode(targetMode);
      try {
        await setCoreRunMode(targetMode);
        const st = await getCoreStatus();
        setMode(st.mode);
        setStatus(st.status);
        const storeState = useCoreStore.getState();
        storeState.setSettings({ ...storeState.settings, mode: st.mode });
        toast.success(
          st.status === "running"
            ? t("settings.modeSwitchedRunning")
            : t("settings.modeSwitchedNext"),
        );
      } catch (e) {
        setMode(prev);
        toast.error(translateBackendMessage(String(e), lang));
      } finally {
        setSwitchingInbound(false);
      }
    };

    const handleCopyProxy = () => {
      const addr = `127.0.0.1:${settings.mixedPort}`;
      navigator.clipboard?.writeText(addr).catch(() => undefined);
      setCopiedProxy(true);
      toast.success(`${t("common.copied")}: ${addr}`);
      window.setTimeout(() => setCopiedProxy(false), 1500);
    };

    const handleWakeGoLan = async () => {
      try {
        await triggerGoLanHandshakes();
        toast.success(t("desktop.dashboard.handshakeSent"));
      } catch (e) {
        toast.error(translateBackendMessage(String(e), lang));
      }
    };

    const helperReady = Boolean(tunHelper?.elevated || (tunHelper?.installed && tunHelper?.upToDate));

    return (
      <div className="flex-1 flex flex-col gap-3.5 min-h-full min-w-0 max-w-full pb-2">
        {/* 顶部轻量标题与快捷操作行（启停与出站模式已融合至顶部 TitleBar） */}
        <div className="flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <h1 className="text-xl font-bold tracking-tight text-text">{t("dashboard.title")}</h1>
            <span
              className={clsx(
                "inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium border tabular-nums",
                running
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-500"
                  : status === "starting"
                    ? "border-amber-500/30 bg-amber-500/10 text-amber-500"
                    : manualStartFailed
                      ? "border-red-500/30 bg-red-500/10 text-red-500"
                      : "border-border bg-surface-card text-text-muted",
              )}
            >
              <span
                className={clsx(
                  "w-1.5 h-1.5 rounded-full",
                  running
                    ? "bg-emerald-500 animate-pulse"
                    : status === "starting"
                      ? "bg-amber-400 animate-pulse"
                      : manualStartFailed
                        ? "bg-red-500"
                        : "bg-gray-400",
                )}
              />
              {running
                ? `${t("status.connected")} · ${formatUptime(displayUptimeSecs)}`
                : status === "starting"
                  ? t("status.starting")
                  : manualStartFailed
                    ? t("status.startFailed")
                    : t("status.disconnected")}
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={speedTesting || nodes.length === 0}
              onClick={() => void handleQuickSpeedtest()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface-card px-3 py-1.5 text-xs font-medium text-text hover:border-accent/40 hover:text-accent transition-colors disabled:opacity-50"
            >
              <Gauge size={13} className={speedTesting ? "animate-spin" : ""} />
              <span>{t("desktop.dashboard.quickSpeedtest")}</span>
            </button>
          </div>
        </div>

        {/* 紧凑内联错误条（带一键跳转修复，绝不挤占首屏） */}
        {errorMsg && (
          <div className="shrink-0 rounded-xl border border-red-500/30 bg-red-500/8 px-3.5 py-2.5 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <AlertCircle size={15} className="shrink-0 text-red-500" />
              <span className="text-xs text-red-700 dark:text-red-300 truncate">
                {translateBackendMessage(errorMsg, lang)}
              </span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {errorMsg.includes("ERR_VPN_PERMISSION_DENIED") && (
                <button
                  type="button"
                  onClick={() => navigate("/settings?focus=mode")}
                  className="rounded-lg bg-red-500/15 px-2.5 py-1 text-[11px] font-semibold text-red-600 dark:text-red-300 hover:bg-red-500/25 transition-colors"
                >
                  {t("desktop.dashboard.fixAuth")}
                </button>
              )}
              {errorMsg.includes("ERR_NO_SUBSCRIPTION") && (
                <button
                  type="button"
                  onClick={() => navigate("/subscription")}
                  className="rounded-lg bg-accent px-2.5 py-1 text-[11px] font-semibold text-white hover:brightness-105 transition-colors"
                >
                  {t("desktop.dashboard.goSub")}
                </button>
              )}
              <button
                type="button"
                onClick={() => setErrorMsg(null)}
                className="p-1 text-red-400 hover:text-red-600"
              >
                <X size={13} />
              </button>
            </div>
          </div>
        )}

        {/* 第一层：12 栅格核心指标 Bento 行（当前节点 5 + 接入与入站 4 + 会话与分流 3） */}
        <div className="grid grid-cols-12 gap-3.5 shrink-0">
          {/* 当前节点与解锁快览卡 */}
          <div className="prism-card card-sheen col-span-5 min-w-0 rounded-2xl p-4 flex flex-col justify-between gap-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-medium text-text-muted">
                <Globe size={14} className="text-accent" />
                <span>{t("metric.currentNode")}</span>
                {mainSelector && (
                  <span className="rounded bg-surface-hover px-1.5 py-0.2 text-[10px] text-text-muted">
                    {mainSelector}
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2">
                {currentDelay > 0 && (
                  <span
                    className={clsx(
                      "text-xs font-mono font-semibold tabular-nums",
                      delayClass(currentDelay),
                    )}
                  >
                    {delayText(currentDelay, lang)}
                  </span>
                )}
                <button
                  type="button"
                  disabled={nodes.length === 0}
                  onClick={() => setPickerOpen(true)}
                  className="inline-flex items-center gap-1 rounded-lg bg-accent/10 px-2 py-0.5 text-[11px] font-medium text-accent hover:bg-accent/20 transition-colors disabled:opacity-40"
                >
                  <span>{t("desktop.dashboard.switchNode")}</span>
                  <ChevronRight size={11} />
                </button>
              </div>
            </div>

            <div className="text-base font-bold text-text truncate" title={displayNodeName}>
              {displayNodeName}
            </div>

            <div className="flex items-center gap-1.5 flex-wrap min-h-[22px]">
              {verifiedPlatforms.length > 0 ? (
                verifiedPlatforms.map((p) => (
                  <span
                    key={p}
                    className="rounded-md border border-[#24B414]/30 bg-[#24B414]/12 px-1.5 py-0.5 text-[10px] font-semibold text-[#24B414]"
                  >
                    {p}
                  </span>
                ))
              ) : (
                <span className="text-[11px] text-text-muted truncate">
                  {t("desktop.dashboard.noUnlockedYet")}
                </span>
              )}
            </div>
          </div>

          {/* 接入与本地入站卡 */}
          <div className="prism-card card-sheen col-span-4 min-w-0 rounded-2xl p-4 flex flex-col justify-between gap-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-medium text-text-muted">
                {runMode === "tun" ? (
                  <Shield size={14} className="text-accent" />
                ) : (
                  <Wifi size={14} className="text-surge-teal" />
                )}
                <span>{t("desktop.dashboard.inboundCard")}</span>
              </div>
              {proUnlocked && (
                <button
                  type="button"
                  disabled={switchingInbound}
                  onClick={() => void handleQuickSwitchInbound()}
                  className="rounded-lg border border-border bg-surface-hover px-2 py-0.5 text-[11px] font-medium text-text-muted hover:text-accent hover:border-accent/40 transition-colors disabled:opacity-50"
                >
                  {runMode === "tun"
                    ? t("desktop.dashboard.switchToSysProxy")
                    : t("desktop.dashboard.switchToTun")}
                </button>
              )}
            </div>

            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-text">
                {runMode === "tun" ? t("settings.runMode.tun") : t("settings.runMode.systemProxy")}
              </span>
              {macOS && runMode === "tun" && (
                <button
                  type="button"
                  onClick={() => navigate("/settings?focus=mode")}
                  className={clsx(
                    "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium",
                    helperReady
                      ? "bg-emerald-500/12 text-emerald-500"
                      : "bg-amber-500/12 text-amber-500",
                  )}
                >
                  <span
                    className={clsx(
                      "w-1.5 h-1.5 rounded-full",
                      helperReady ? "bg-emerald-500" : "bg-amber-500",
                    )}
                  />
                  {helperReady
                    ? t("desktop.tunHelper.ready")
                    : t("desktop.tunHelper.notInstalled")}
                </button>
              )}
            </div>

            <div className="flex items-center justify-between gap-2 text-[11px] text-text-muted">
              <button
                type="button"
                onClick={handleCopyProxy}
                className="inline-flex items-center gap-1 font-mono tabular-nums hover:text-text transition-colors"
              >
                <span>127.0.0.1:{settings.mixedPort}</span>
                {copiedProxy ? <Check size={11} className="text-emerald-500" /> : <Copy size={11} />}
              </button>
              <span>
                {t("desktop.dashboard.lanShare")}:{" "}
                <strong className={settings.allowLan ? "text-emerald-500" : "text-text-muted"}>
                  {settings.allowLan ? t("logs.diagOn") : t("logs.diagOff")}
                </strong>
              </span>
            </div>
          </div>

          {/* 会话流量与三色分流卡 */}
          <div className="prism-card card-sheen col-span-3 min-w-0 rounded-2xl p-4 flex flex-col justify-between gap-2.5">
            <div className="flex items-center justify-between gap-1.5 text-xs font-medium text-text-muted">
              <span className="flex items-center gap-1.5">
                <Activity size={14} className="text-[#00C7BE]" />
                {t("metric.todayTraffic")}
              </span>
              {running && memoryBytes > 0 && (
                <span className="text-[10px] font-mono tabular-nums">
                  {formatBytes(memoryBytes)}
                </span>
              )}
            </div>

            <div className="flex items-baseline justify-between gap-2">
              <span className="text-lg font-bold font-mono tabular-nums text-text">
                {formatBytes(todayBytes || 0)}
              </span>
              <span className="text-[11px] text-text-muted tabular-nums">
                {t("desktop.dashboard.activeConns")}{" "}
                <strong className="text-text">{activeConnsCount}</strong>
              </span>
            </div>

            {/* 迷你三色分流条 */}
            <div className="space-y-1">
              <div className="h-1.5 w-full rounded-full bg-surface-hover overflow-hidden flex">
                {shareTotal > 0 ? (
                  <>
                    <div className="bg-accent h-full" style={{ width: `${proxyPct}%` }} />
                    <div className="bg-[#24B414] h-full" style={{ width: `${directPct}%` }} />
                    <div className="bg-[#EA7117] h-full" style={{ width: `${lanPct}%` }} />
                  </>
                ) : (
                  <div className="bg-border h-full w-full" />
                )}
              </div>
              <div className="flex items-center justify-between text-[10px] text-text-muted tabular-nums">
                <span>
                  {t("analytics.shareProxy")} {proxyPct}%
                </span>
                <span>
                  {t("analytics.shareDirect")} {directPct}%
                </span>
              </div>
            </div>
          </div>
        </div>

        {/* 第二层：实时吞吐与 60s 双轨波形卡（有界弹性布局：既保证 960×640 单屏无滚动，也避免高屏留出过长空白带） */}
        <div className="flex-1 flex flex-col min-h-[168px] max-h-[260px]">
          <TrafficWaveformCard
            down={smoothDown}
            up={smoothUp}
            downSeries={downSeries}
            upSeries={upSeries}
            peakDown={peakDown}
            peakUp={peakUp}
            running={running}
            appVisible={appVisible}
            desktop
            t={t}
          />
        </div>

        {/* 第三层：Pro 三大商业引擎宽敞卡片（完整徽章、绝不截断、直达桌面独立工作区） */}
        <div className="grid grid-cols-3 gap-3.5 shrink-0">
          {/* Go Aim */}
          <div className="prism-card card-sheen min-w-0 rounded-2xl p-4 flex flex-col justify-between gap-2.5 transition-colors hover:border-accent/30">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <span className="p-1.5 rounded-lg bg-emerald-500/12 text-surge-green shrink-0">
                  <Crosshair size={15} />
                </span>
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <span className="text-sm font-semibold text-text">{t("engine.goAim")}</span>
                    {!proUnlocked && <Lock size={11} className="text-text-muted" />}
                  </div>
                  <div
                    className={clsx(
                      "text-[11px] font-medium leading-tight mt-0.5",
                      aimFailed
                        ? "text-rose-500 dark:text-rose-400"
                        : "text-emerald-500",
                    )}
                  >
                    {aimPill}
                  </div>
                </div>
              </div>
              <Switch
                checked={proUnlocked && (aim?.enabled ?? false)}
                disabled={!proUnlocked}
                onChange={toggleAim}
              />
            </div>
            <div className="text-xs text-text-muted line-clamp-1">{aimDesc}</div>
            <div className="flex items-center justify-between pt-1 border-t border-border">
              {proUnlocked && aim?.enabled ? (
                <button
                  type="button"
                  disabled={isAimProbing}
                  onClick={() => void runAimProbe()}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline disabled:opacity-50"
                >
                  <RefreshCw size={11} className={isAimProbing ? "animate-spin" : ""} />
                  {isAimProbing ? t("dashboard.aim.probing") : t("dashboard.aim.retest")}
                </button>
              ) : (
                <span className="text-[11px] text-text-muted">7 Platforms</span>
              )}
              <button
                type="button"
                onClick={() => navigate("/go-aim")}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-text-muted hover:text-accent transition-colors"
              >
                {t("desktop.dashboard.openConsole")}
                <ArrowUpRight size={12} />
              </button>
            </div>
          </div>

          {/* Go Lan */}
          <div className="prism-card card-sheen min-w-0 rounded-2xl p-4 flex flex-col justify-between gap-2.5 transition-colors hover:border-accent/30">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <span className="p-1.5 rounded-lg bg-orange-500/12 text-surge-orange shrink-0">
                  <Home size={15} />
                </span>
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <span className="text-sm font-semibold text-text">{t("engine.goLan")}</span>
                    {!proUnlocked && <Lock size={11} className="text-text-muted" />}
                  </div>
                  <div className="text-[11px] text-surge-orange font-medium leading-tight mt-0.5">
                    {lanPill}
                    {proUnlocked && enabledLanProfiles.length > 0
                      ? ` · ${enabledLanProfiles.length}`
                      : ""}
                  </div>
                </div>
              </div>
              <Switch
                checked={proUnlocked && (lan?.enabled ?? false)}
                disabled={!proUnlocked}
                onChange={toggleLan}
              />
            </div>
            <div className="space-y-1.5">
              <div className="text-xs text-text-muted line-clamp-1">
                {proUnlocked && lan?.enabled && enabledLanProfiles.length > 0
                  ? enabledLanProfiles
                      .map((p) => `${p.name} (${resolveLanBadge(p)})`)
                      .join(" · ")
                  : t("engine.goLan.desc")}
              </div>
              {proUnlocked && lan?.enabled && lanRelayQuota && lanRelayQuota.quotaBytes > 0 && (
                <div className="space-y-0.5">
                  <div className="flex items-center justify-between text-[10px] text-text-muted">
                    <span>
                      {t("goLan.quotaShort", {
                        used: formatBytes(lanRelayQuota.usedBytes),
                        total: formatBytes(lanRelayQuota.quotaBytes),
                      })}
                    </span>
                    <span className="font-mono tabular-nums">
                      {Math.min(100, Math.round((lanRelayQuota.usedBytes / lanRelayQuota.quotaBytes) * 100))}%
                    </span>
                  </div>
                  <div className="h-1 w-full overflow-hidden rounded-full bg-border">
                    <div
                      className="h-full rounded-full bg-surge-orange/80 transition-all"
                      style={{
                        width: `${Math.min(100, Math.max(3, (lanRelayQuota.usedBytes / lanRelayQuota.quotaBytes) * 100))}%`,
                      }}
                    />
                  </div>
                </div>
              )}
            </div>
            <div className="flex items-center justify-between pt-1 border-t border-border">
              {proUnlocked && lan?.enabled ? (
                <button
                  type="button"
                  onClick={() => void handleWakeGoLan()}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
                >
                  <RefreshCw size={11} />
                  {t("desktop.dashboard.handshake")}
                </button>
              ) : (
                <span className="text-[11px] text-text-muted">WireGuard / P2P</span>
              )}
              <button
                type="button"
                onClick={() => navigate("/go-lan")}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-text-muted hover:text-accent transition-colors"
              >
                {t("desktop.dashboard.manageProfiles")}
                <ArrowUpRight size={12} />
              </button>
            </div>
          </div>

          {/* Go Cus */}
          <div className="prism-card card-sheen min-w-0 rounded-2xl p-4 flex flex-col justify-between gap-2.5 transition-colors hover:border-accent/30">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <span className="p-1.5 rounded-lg bg-purple-500/12 text-surge-purple shrink-0">
                  <Wand2 size={15} />
                </span>
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <span className="text-sm font-semibold text-text">{t("engine.goCus")}</span>
                    {!proUnlocked && <Lock size={11} className="text-text-muted" />}
                  </div>
                  <div className="text-[11px] text-surge-purple font-medium leading-tight mt-0.5">
                    {cusPill}
                    {proUnlocked && cusEnabledModules > 0 ? ` · ${cusEnabledModules}` : ""}
                  </div>
                </div>
              </div>
              <Switch
                checked={proUnlocked && (cus?.enabled ?? false)}
                disabled={!proUnlocked}
                onChange={toggleCus}
              />
            </div>
            <div className="text-xs text-text-muted line-clamp-1">{t("engine.goCus.desc")}</div>
            <div className="flex items-center justify-between pt-1 border-t border-border">
              <span className="text-[11px] text-text-muted">Rewrite · MitM · JS</span>
              <button
                type="button"
                onClick={() => navigate("/go-cus")}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-text-muted hover:text-accent transition-colors"
              >
                {t("desktop.dashboard.manageModules")}
                <ArrowUpRight size={12} />
              </button>
            </div>
          </div>
        </div>

        {/* 快捷选点弹窗（Portal 挂载至 body，与移动端共享同一逻辑） */}
        {pickerOpen &&
          createPortal(
            <div
              className="modal-overlay fixed inset-0 z-[90] flex items-center justify-center"
              onClick={() => setPickerOpen(false)}
            >
              <div className="absolute inset-0 bg-black/50 backdrop-blur-[2px]" />
              <div
                className="animate-modal-in relative w-full max-w-md flex flex-col max-h-[76%] overflow-hidden rounded-2xl bg-surface-card border border-border-strong shadow-xl"
                onClick={(e) => e.stopPropagation()}
              >
                <div className="flex items-center justify-between px-5 py-3.5 border-b border-border">
                  <div className="flex items-center gap-2 text-sm font-semibold text-text">
                    <Globe size={15} className="text-accent" />
                    {t("dashboard.pickerTitle")}
                  </div>
                  <button
                    type="button"
                    onClick={() => setPickerOpen(false)}
                    className="p-1 text-text-muted hover:text-text"
                  >
                    <X size={16} />
                  </button>
                </div>
                <div className="scroll-touch min-h-0 flex-1 overflow-y-auto p-2">
                  {sortedNodes.map((n) => {
                    const d = nodeDelay(n);
                    const selected = (currentNode || persistedNode) === n.name;
                    return (
                      <button
                        key={n.name}
                        onClick={() => pickNode(n.name)}
                        disabled={selecting}
                        className={clsx(
                          "w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-left transition-colors",
                          selected ? "bg-accent/10" : "hover:bg-surface-hover",
                        )}
                      >
                        <span
                          className={clsx(
                            "shrink-0 w-1.5 h-1.5 rounded-full",
                            selected ? "bg-accent" : "bg-transparent",
                          )}
                        />
                        <span
                          className={clsx(
                            "flex-1 truncate text-sm",
                            selected ? "text-text font-medium" : "text-text-muted",
                          )}
                        >
                          {n.name}
                        </span>
                        <span className={clsx("shrink-0 text-xs font-mono tabular-nums", delayClass(d))}>
                          {delayText(d, lang)}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>,
            document.body,
          )}
      </div>
    );
  }

  return (
    // 【铁律 8 + 商业黄金比例】全屏单屏自适应、非必要不滚动：
    // 外层 flex-1 + justify-between + min-h-full 消除底部留白；
    // 波形卡设定合理高度上限（移动端占屏约 24%~27%），将释放出的纵向空间均衡还给顶部状态卡、
    // 双栏指标卡与底部 Pro 智联引擎区，避免 6.1"~6.9" 大屏手机出现过高空框。
    <div className="flex-1 flex flex-col justify-between gap-2 min-[390px]:gap-2.5 md:gap-3.5 min-h-full min-w-0 max-w-full pb-0.5 md:pb-2">
      {/* 第一层：标题 + 出站模式分段控制器 */}
      <div className="shrink-0 space-y-1.5 min-[390px]:space-y-2">
        <h1 className="text-[20px] md:text-[22px] leading-tight font-bold tracking-tight">{t("dashboard.title")}</h1>
        <OutboundModeSwitch />
      </div>

      {/* 卡片 A：连接状态与启停控制 */}
      <div className="prism-card card-sheen rounded-2xl px-3.5 py-2.5 min-[390px]:px-4 min-[390px]:py-3 md:p-4 shrink-0">
        <div className="flex items-center justify-between gap-3">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 text-xs text-gray-400">
              <span
                className={`inline-block w-2 h-2 shrink-0 rounded-full ${
                  running
                    ? "bg-emerald-500"
                    : status === "starting"
                      ? "bg-amber-400"
                      : manualStartFailed
                        ? "bg-latency-bad"
                        : "bg-gray-500"
                } ${running || status === "starting" ? "animate-pulse" : ""}`}
              />
              {running
                ? t("status.connected")
                : status === "starting"
                  ? t("status.starting")
                  : manualStartFailed
                    ? t("status.startFailed")
                    : t("status.disconnected")}
            </div>
            <div className="mt-0.5 min-[390px]:mt-1 truncate text-xl leading-7 min-[390px]:text-2xl min-[390px]:leading-8 md:text-3xl font-bold font-mono tracking-tight tabular-nums text-gray-100">
              {running ? formatUptime(displayUptimeSecs) : "Prism"}
            </div>
          </div>
          <button
            onClick={toggle}
            disabled={status === "starting"}
            className={`shrink-0 flex items-center gap-2 px-4 py-2 md:px-5 md:py-2.5 rounded-xl text-sm font-medium transition-all disabled:opacity-50 disabled:cursor-not-allowed ${
              running
                ? "bg-latency-bad/20 text-latency-bad hover:bg-latency-bad/30"
                : "bg-accent text-white hover:bg-accent-hover"
            }`}
          >
            <Power size={16} className={status === "starting" ? "animate-pulse" : ""} />
            {running
              ? t("action.stop")
              : status === "starting"
                ? t("action.starting")
                : t("action.start")}
          </button>
        </div>
      </div>

      {/* 卡片 B：当前节点 + 今日流量 独立双栏 Bento 网格 */}
      <div className="grid grid-cols-12 gap-2 min-[390px]:gap-2.5 md:gap-3 shrink-0">
        <button
          type="button"
          onClick={nodes.length > 0 ? () => setPickerOpen(true) : undefined}
          disabled={nodes.length === 0}
          className={clsx(
            "prism-card col-span-7 md:col-span-8 min-w-0 rounded-2xl px-3 py-2 min-[390px]:px-3.5 min-[390px]:py-2.5 md:p-4 text-left flex flex-col justify-between transition-all",
            nodes.length > 0
              ? "cursor-pointer hover:border-accent/30 active:opacity-80"
              : "cursor-default"
          )}
        >
          <div className="flex items-center gap-1.5 min-w-0">
            <Globe size={14} className="shrink-0 text-[#007AFF] dark:text-[#0A84FF]" />
            <span className="text-xs font-medium text-text-muted whitespace-nowrap">
              {t("metric.currentNode")}
            </span>
            {currentDelay > 0 && (
              <span
                className={clsx(
                  "ml-auto shrink-0 text-[11px] font-mono tabular-nums",
                  delayClass(currentDelay)
                )}
              >
                {delayText(currentDelay, lang)}
              </span>
            )}
            {nodes.length > 0 && (
              <ChevronRight
                size={14}
                className={clsx(
                  "shrink-0 text-text-muted",
                  currentDelay <= 0 && "ml-auto"
                )}
              />
            )}
          </div>
          <div
            className="mt-0.5 min-[390px]:mt-1 min-w-0 truncate text-sm md:text-base font-semibold text-text"
            title={displayNodeName}
          >
            {displayNodeName}
          </div>
        </button>

        <div className="prism-card col-span-5 md:col-span-4 min-w-0 rounded-2xl px-3 py-2 min-[390px]:px-3.5 min-[390px]:py-2.5 md:p-4 flex flex-col justify-between">
          <div className="flex items-center gap-1.5 min-w-0">
            <Activity size={14} className="shrink-0 text-[#00C7BE]" />
            <span className="text-xs font-medium text-text-muted whitespace-nowrap">
              {t("metric.todayTraffic")}
            </span>
          </div>
          <div className="mt-0.5 min-[390px]:mt-1 min-w-0 truncate text-sm md:text-base font-bold font-mono tabular-nums text-text">
            {formatBytes(todayBytes || 0)}
          </div>
        </div>
      </div>

      {/* 【APC5 任务3】启动错误提示：命中 VPN 权限拒绝特征时，
          渲染商业级友好引导（代替生硬的内核错误堆栈）；
          其他类型错误仍用 translateBackendMessage 原样翻译 */}
      {errorMsg && isVpnPermissionDeniedError(errorMsg) && (
        <div className="rounded-xl p-4 text-sm bg-accent/5 text-text border border-accent/30 shrink-0">
          <div className="font-semibold mb-1">
            {t("dashboard.vpnPermissionTitle")}
          </div>
          <div className="text-xs leading-relaxed text-text-muted">
            {t("dashboard.vpnPermissionBody")}
          </div>
        </div>
      )}
      {errorMsg && !isVpnPermissionDeniedError(errorMsg) && (
        <div className="rounded-xl p-4 text-sm bg-red-500/10 text-red-700 dark:text-red-300 border border-red-500/30 shrink-0">
          <div className="font-semibold mb-1">{t("dashboard.errorTitle")}</div>
          <div className="text-xs break-all text-red-700/90 dark:text-red-200">
            {translateBackendMessage(errorMsg, lang)}
          </div>
        </div>
      )}

      {/* 第三层：实时速率监控 + 双轨流量波形图（有界弹性高度，移动端锁定合理占比 ~24%-27%，拒绝大屏空框） */}
      <div className="flex-1 flex flex-col min-h-[124px] max-h-[176px] min-[390px]:max-h-[192px] md:min-h-[180px] md:max-h-[260px]">
        <TrafficWaveformCard
          down={smoothDown}
          up={smoothUp}
          downSeries={downSeries}
          upSeries={upSeries}
          peakDown={peakDown}
          peakUp={peakUp}
          running={running}
          appVisible={appVisible}
          desktop={false}
          t={t}
        />
      </div>

      {/* 第四层：Go AIM / Go Lan / Go Cus Pro 引擎卡片 */}
      <div className="shrink-0 space-y-1.5 min-[390px]:space-y-2 md:space-y-0">
        <div className="px-1 text-[11px] font-semibold tracking-wide text-text-muted md:hidden">
          {t("dashboard.proEngines")}
        </div>
        <div className="grid grid-cols-1 gap-1.5 min-[390px]:gap-2.5 md:grid-cols-3 md:gap-3.5">
          <EngineCard
            icon={<Crosshair size={16} className="text-surge-green" />}
            tone="text-surge-green"
            name={t("engine.goAim")}
            status={aimPill}
            statusTone={aimFailed ? "error" : undefined}
            subtitle={aimDesc}
            enabled={proUnlocked && (aim?.enabled ?? false)}
            locked={!proUnlocked}
            onToggle={toggleAim}
            action={
              proUnlocked && aim?.enabled ? (
                <button
                  onClick={runAimProbe}
                  disabled={isAimProbing}
                  className="text-xs font-medium px-2.5 py-1 rounded-lg bg-accent/10 text-accent hover:bg-accent/20 transition-colors whitespace-nowrap disabled:opacity-50"
                >
                  {isAimProbing ? t("dashboard.aim.probing") : t("dashboard.aim.retest")}
                </button>
              ) : undefined
            }
          />
          <EngineCard
            icon={<Home size={16} className="text-surge-orange" />}
            tone="text-surge-orange"
            name={t("engine.goLan")}
            status={lanPill}
            subtitle={mobileLanSubtitle}
            enabled={proUnlocked && (lan?.enabled ?? false)}
            locked={!proUnlocked}
            onToggle={toggleLan}
            action={
              proUnlocked ? (
                <button
                  onClick={() => setGoLanModalOpen(true)}
                  className="text-xs font-medium px-2.5 py-1 rounded-lg bg-accent/10 text-accent hover:bg-accent/20 transition-colors whitespace-nowrap"
                >
                  {t("common.configure")}
                </button>
              ) : undefined
            }
          />
          <EngineCard
            icon={<Wand2 size={16} className="text-surge-purple" />}
            tone="text-surge-purple"
            name={t("engine.goCus")}
            status={cusPill}
            subtitle={t("engine.goCus.desc")}
            enabled={proUnlocked && (cus?.enabled ?? false)}
            locked={!proUnlocked}
            onToggle={toggleCus}
            action={
              proUnlocked ? (
                <button
                  onClick={() => navigate("/proxies?tab=goCus")}
                  className="text-xs font-medium px-2.5 py-1 rounded-lg bg-accent/10 text-accent hover:bg-accent/20 transition-colors whitespace-nowrap"
                >
                  {t("common.configure")}
                </button>
              ) : undefined
            }
          />
        </div>
      </div>

      {/* 节点选择器弹窗：Portal 挂载至 body，点击「当前节点」指标卡打开，按延迟从低到高排列 */}
      {pickerOpen &&
        createPortal(
          <div
            className="modal-overlay fixed inset-0 z-[90] flex items-center justify-center"
            onClick={() => setPickerOpen(false)}
          >
            <div className="absolute inset-0 bg-black/60" />
            <div
              className="animate-modal-in relative w-full max-w-md flex flex-col max-h-[76%] overflow-hidden rounded-2xl bg-surface-card border border-border-strong shadow-xl"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center justify-between px-5 py-4 border-b border-border">
                <div className="flex items-center gap-2 text-sm font-semibold text-gray-100">
                  <Globe size={15} className="text-accent" />
                  {t("dashboard.pickerTitle")}
                </div>
                <button
                  onClick={() => setPickerOpen(false)}
                  className="p-1 text-gray-500 hover:text-gray-200"
                >
                  <X size={16} />
                </button>
              </div>
              <div className="scroll-touch min-h-0 flex-1 overflow-y-auto p-2">
                {sortedNodes.map((n) => {
                  const d = nodeDelay(n);
                  const selected = (currentNode || persistedNode) === n.name;
                  return (
                    <button
                      key={n.name}
                      onClick={() => pickNode(n.name)}
                      disabled={selecting}
                      className={clsx(
                        "w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-left transition-colors",
                        selected ? "bg-accent/10" : "hover:bg-glass"
                      )}
                    >
                      <span
                        className={clsx(
                          "shrink-0 w-1.5 h-1.5 rounded-full",
                          selected ? "bg-accent" : "bg-transparent"
                        )}
                      />
                      <span
                        className={clsx(
                          "flex-1 truncate text-sm",
                          selected ? "text-gray-100 font-medium" : "text-gray-300"
                        )}
                      >
                        {n.name}
                      </span>
                      <span
                        className={clsx(
                          "shrink-0 text-xs font-mono",
                          delayClass(d)
                        )}
                      >
                        {delayText(d, lang)}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>,
          document.body,
        )}

      {/* 【APP-4 任务3】未激活不再提供任何激活弹窗入口，Pro 功能一律静默禁用 */}
      <GoLanModal
        open={goLanModalOpen}
        onClose={closeGoLanModal}
      />
    </div>
  );
}

/// 【v0.4.17 任务3】Pro 引擎卡两行结构：
/// 顶行：图标 + 标题 + 短状态胶囊 | 右侧：配置/重测按钮 + Switch
/// 底行：唯一一行功能简介（禁止与胶囊文案重复）
function EngineCard({
  icon,
  name,
  status,
  statusTone,
  subtitle,
  enabled,
  onToggle,
  action,
  locked = false,
  tone,
}: {
  icon: ReactNode;
  name: string;
  status: string;
  statusTone?: "error";
  subtitle: string;
  enabled: boolean;
  onToggle: (v: boolean) => void;
  action?: ReactNode;
  locked?: boolean;
  tone?: string;
}) {
  const isErrorTone = statusTone === "error" && enabled;
  return (
    <div
      className={`prism-card card-sheen flex flex-col gap-0.5 min-[390px]:gap-1 md:gap-1.5 py-2 min-[390px]:py-2.5 px-3 min-[390px]:px-3.5 md:p-4 rounded-2xl transition-all ${
        locked ? "select-none cursor-not-allowed" : "hover:border-accent/35"
      }`}
    >
      {/* 顶行：图标 + 标题（永不压缩消失） + 短状态胶囊（超宽时平滑截断） | 操作按钮 + 开关 */}
      <div className="flex items-center gap-1.5 min-w-0">
        <div className="flex items-center gap-1.5 shrink-0">
          <span className="shrink-0">{icon}</span>
          <span
            className={clsx(
              "whitespace-nowrap text-[15px] font-bold tracking-tight",
              tone ?? "text-gray-100"
            )}
            title={name}
          >
            {name}
          </span>
        </div>
        <span
          className={clsx(
            "inline-flex min-w-0 items-center gap-1 text-[11px] px-1.5 py-0.5 rounded-full font-medium whitespace-nowrap overflow-hidden",
            isErrorTone
              ? "bg-rose-500/12 text-rose-500 dark:text-rose-400"
              : enabled
                ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                : "bg-surface-elevated text-gray-500"
          )}
          title={status}
        >
          <span
            className={clsx(
              "w-1.5 h-1.5 shrink-0 rounded-full",
              isErrorTone
                ? "bg-rose-500"
                : enabled
                  ? "bg-emerald-500 animate-pulse"
                  : "bg-gray-500"
            )}
          />
          <span className="truncate">{status}</span>
        </span>
        <div className="ml-auto flex shrink-0 items-center gap-1.5">
          {action}
          <Switch checked={enabled} disabled={locked} onChange={onToggle} />
        </div>
      </div>

      {/* 底行：唯一一行功能简介，字号紧凑 mt-1 消行高 */}
      <div
        className="min-w-0 truncate text-[11px] leading-tight md:text-xs text-text-muted md:mt-0.5"
        title={subtitle}
      >
        {subtitle}
      </div>
    </div>
  );
}

/// 实时速率监控 + 双轨流量波形图（iPhone / Android / iPadOS / macOS / Windows 全端 1:1 像素完美适配）：
/// 1. 共享对数压缩 Y 轴（单调保序：下载 > 上传时绿线恒高于蓝线），解决下载远大于上传时上传贴底不可见；
/// 2. Fritsch-Carlson 单调三次样条：彻底消除普通 Catmull-Rom 在归零段的下陷越界；
/// 3. ResizeObserver 1:1 真实像素 viewBox（无 preserveAspectRatio="none" 拉伸畸变）：
///    无论窄屏手机还是超宽桌面显示器，曲线切线、虚线网格与 SVG 实时脉冲圆点都严格等比正圆、零偏移；
/// 4. React useId 隔离渐变 ID，退后台（!appVisible）自动停止脉冲动画，保持低功耗铁律。
function TrafficWaveformCard({
  down,
  up,
  downSeries,
  upSeries,
  peakDown,
  peakUp,
  running,
  appVisible,
  desktop = false,
  t,
}: {
  down: number;
  up: number;
  downSeries: number[];
  upSeries: number[];
  peakDown: number;
  peakUp: number;
  running: boolean;
  appVisible: boolean;
  desktop?: boolean;
  t: (k: string) => string;
}) {
  const uid = useId();
  const downGradId = `prism-wave-down-${uid}`;
  const upGradId = `prism-wave-up-${uid}`;

  const canvasRef = useRef<HTMLDivElement>(null);
  const [canvasSize, setCanvasSize] = useState<{ w: number; h: number }>(() => ({
    w: desktop ? 640 : WAVE_VIEWBOX_W,
    h: desktop ? 132 : WAVE_VIEWBOX_H,
  }));

  useEffect(() => {
    const el = canvasRef.current;
    if (!el) return;
    const syncSize = () => {
      const rect = el.getBoundingClientRect();
      const nextW = Math.max(180, Math.round(rect.width));
      const nextH = Math.max(54, Math.round(rect.height));
      setCanvasSize((prev) =>
        Math.abs(prev.w - nextW) >= 2 || Math.abs(prev.h - nextH) >= 2
          ? { w: nextW, h: nextH }
          : prev,
      );
    };
    syncSize();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(syncSize);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const W = canvasSize.w;
  const H = canvasSize.h;
  const topPad = desktop ? 12 : 10;
  const bottomY = Math.max(topPad + 24, H - 7);
  const rightPad = desktop ? 10 : 8;
  const endX = Math.max(1, W - rightPad);

  const dynamicMax = computeWaveDynamicMax(downSeries, upSeries);
  const downPath = buildMonotoneWavePath(downSeries, dynamicMax, W, topPad, bottomY, rightPad);
  const upPath = buildMonotoneWavePath(upSeries, dynamicMax, W, topPad, bottomY, rightPad);
  const hasDownSignal = downSeries.some((v) => v > 0);
  const hasUpSignal = upSeries.some((v) => v > 0);
  const hasAnySignal = hasDownSignal || hasUpSignal;
  const downArea = hasDownSignal
    ? buildWaveAreaPath(downPath, downSeries, W, bottomY, rightPad)
    : "";
  const upArea = hasUpSignal
    ? buildWaveAreaPath(upPath, upSeries, W, bottomY, rightPad)
    : "";

  const lastDown = downSeries[downSeries.length - 1] ?? 0;
  const lastUp = upSeries[upSeries.length - 1] ?? 0;
  const lastDownY = speedToWaveY(lastDown, dynamicMax, topPad, bottomY);
  const lastUpY = speedToWaveY(lastUp, dynamicMax, topPad, bottomY);
  const showDownDot = running && lastDown > 0;
  const showUpDot = running && lastUp > 0;
  const gridYs = [0.25, 0.5, 0.75].map((r) => topPad + (bottomY - topPad) * r);
  const strokeWidth = desktop ? 2.15 : 2;

  return (
    <div className="prism-card card-sheen flex-1 flex flex-col justify-between rounded-2xl px-3.5 py-2.5 md:p-4">
      {/* 顶部：左右严格对称 2 等分网格，中间细分隔线 */}
      <div className="grid grid-cols-2 gap-3 pb-2 md:pb-3 border-b border-border shrink-0">
        {/* 左栏：下载 */}
        <div className="flex min-w-0 flex-col justify-between overflow-hidden">
          <div className="flex min-w-0 items-center justify-between gap-1.5 overflow-hidden">
            <div className="flex min-w-0 items-center gap-1.5">
              <span className="w-2 h-2 shrink-0 rounded-full bg-emerald-500" />
              <span className="min-w-0 truncate text-xs font-medium text-text-secondary">
                ↓ {t("metric.download")}
              </span>
            </div>
            {running && peakDown > 0 && (
              <span className="hidden shrink-0 text-[11px] font-mono text-text-muted tabular-nums whitespace-nowrap md:inline">
                {t("dashboard.peak")} {formatSpeed(peakDown)}
              </span>
            )}
          </div>
          <div className="mt-0.5 min-w-0 overflow-hidden truncate text-xl md:mt-1.5 md:text-2xl font-bold font-mono text-emerald-500 tracking-tight tabular-nums">
            {formatSpeed(down)}
          </div>
          {running && peakDown > 0 && (
            <div className="mt-0.5 min-w-0 overflow-hidden truncate text-[10px] font-mono text-text-muted tabular-nums md:hidden">
              {t("dashboard.peak")} {formatSpeed(peakDown)}
            </div>
          )}
        </div>

        {/* 右栏：上传 */}
        <div className="flex min-w-0 flex-col justify-between overflow-hidden border-l border-border pl-3">
          <div className="flex min-w-0 items-center justify-between gap-1.5 overflow-hidden">
            <div className="flex min-w-0 items-center gap-1.5">
              <span className="w-2 h-2 shrink-0 rounded-full bg-blue-500" />
              <span className="min-w-0 truncate text-xs font-medium text-text-secondary">
                ↑ {t("metric.upload")}
              </span>
            </div>
            {running && peakUp > 0 && (
              <span className="hidden shrink-0 text-[11px] font-mono text-text-muted tabular-nums whitespace-nowrap md:inline">
                {t("dashboard.peak")} {formatSpeed(peakUp)}
              </span>
            )}
          </div>
          <div className="mt-0.5 min-w-0 overflow-hidden truncate text-xl md:mt-1.5 md:text-2xl font-bold font-mono text-blue-500 tracking-tight tabular-nums">
            {formatSpeed(up)}
          </div>
          {running && peakUp > 0 && (
            <div className="mt-0.5 min-w-0 overflow-hidden truncate text-[10px] font-mono text-text-muted tabular-nums md:hidden">
              {t("dashboard.peak")} {formatSpeed(peakUp)}
            </div>
          )}
        </div>
      </div>

      {/* 下部：1:1 真实像素无边框双轨波形画布（有界比例，去除嵌套内框与过高空框） */}
      <div
        ref={canvasRef}
        className="relative flex-1 min-h-[54px] max-h-[92px] min-[390px]:max-h-[104px] md:min-h-[110px] md:max-h-[168px] mt-1.5 min-[390px]:mt-2 md:mt-2.5 w-full overflow-hidden"
      >
        <svg
          viewBox={`0 0 ${W} ${H}`}
          className="absolute inset-0 w-full h-full block"
          aria-hidden="true"
        >
          <defs>
            <linearGradient id={downGradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10B981" stopOpacity="0.32" />
              <stop offset="85%" stopColor="#10B981" stopOpacity="0.06" />
              <stop offset="100%" stopColor="#10B981" stopOpacity="0.01" />
            </linearGradient>
            <linearGradient id={upGradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#3B82F6" stopOpacity="0.30" />
              <stop offset="85%" stopColor="#3B82F6" stopOpacity="0.06" />
              <stop offset="100%" stopColor="#3B82F6" stopOpacity="0.01" />
            </linearGradient>
          </defs>

          {/* 3 条水平等距参考虚线 + 底部零基线 */}
          {gridYs.map((gy) => (
            <line
              key={gy}
              x1="0"
              y1={gy}
              x2={W}
              y2={gy}
              stroke="currentColor"
              strokeOpacity="0.10"
              strokeWidth="1"
              strokeDasharray="3 4"
              className="text-gray-400"
            />
          ))}
          <line
            x1="0"
            y1={bottomY}
            x2={W}
            y2={bottomY}
            stroke="currentColor"
            strokeOpacity="0.14"
            strokeWidth="1"
            className="text-gray-400"
          />
          {running && hasAnySignal && (
            <line
              x1={endX}
              y1={topPad}
              x2={endX}
              y2={bottomY}
              stroke="currentColor"
              strokeOpacity="0.12"
              strokeWidth="1"
              strokeDasharray="2 3"
              className="text-gray-400"
            />
          )}

          {/* 下载波形层（绿色） */}
          {downArea && <path d={downArea} fill={`url(#${downGradId})`} />}
          {downPath && (
            <path
              d={downPath}
              fill="none"
              stroke="#10B981"
              strokeWidth={strokeWidth}
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeOpacity={hasDownSignal ? 1 : 0.28}
            />
          )}

          {/* 上传波形层（蓝色，叠于下载层之上保证清晰辨识） */}
          {upArea && <path d={upArea} fill={`url(#${upGradId})`} />}
          {upPath && (
            <path
              d={upPath}
              fill="none"
              stroke="#3B82F6"
              strokeWidth={strokeWidth}
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeOpacity={hasUpSignal ? 1 : 0.28}
            />
          )}

          {/* 最新采样点指示圆点（1:1 像素 SVG 正圆：精准锁死曲线末端，后台零动画） */}
          {showDownDot && (
            <g>
              <circle
                cx={endX}
                cy={lastDownY}
                r={desktop ? 7 : 6}
                fill="#10B981"
                fillOpacity="0.24"
                className={appVisible ? "animate-pulse" : undefined}
              />
              <circle
                cx={endX}
                cy={lastDownY}
                r={desktop ? 3.5 : 3.2}
                fill="#10B981"
                stroke="rgb(var(--surface-card))"
                strokeWidth="1.4"
              />
            </g>
          )}
          {showUpDot && (
            <g>
              <circle
                cx={endX}
                cy={lastUpY}
                r={desktop ? 7 : 6}
                fill="#3B82F6"
                fillOpacity="0.24"
                className={appVisible ? "animate-pulse" : undefined}
              />
              <circle
                cx={endX}
                cy={lastUpY}
                r={desktop ? 3.5 : 3.2}
                fill="#3B82F6"
                stroke="rgb(var(--surface-card))"
                strokeWidth="1.4"
              />
            </g>
          )}
        </svg>

        {/* 动态量程上限轻盈角标（无外框，极低视觉干扰） */}
        {running && hasAnySignal && (
          <span className="pointer-events-none absolute right-1 top-0.5 font-mono text-[9px] md:text-[10px] text-text-muted/70 tabular-nums">
            {formatSpeed(dynamicMax)}
          </span>
        )}
      </div>
    </div>
  );
}
