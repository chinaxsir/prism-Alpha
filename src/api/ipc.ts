import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import type {
  CoreStatus,
  OutboundMode,
  RunMode,
  RuntimeSnapshot,
  UserSettings,
} from "@/stores/core";
import { currentUiLang, sanitizeUiErrorText } from "@/utils/errorSanitizer";

/** 内核报错脱敏：界面任何路径都不得出现内核商标字样（统一显示为「内核」） */
export const sanitizeKernelText = (msg: string): string =>
  msg.replace(/sing-?box|libbox/gi, "内核");

/** 需要原样透传给业务层解析的错误码（Pro 激活 / 限流 / 反激活 / 验签 / VPN 权限引导） */
const PRESERVE_ERROR_RE =
  /(rate_limited:|err_code:|err_raw:|invalid_key\b|email_mismatch\b|seat_limit_reached\b|activation_failed\b|activation_locked\b|activation_throttled\b|license_expired\b|license_blocked\b|alpha_device_bound\b|signature_invalid\b|trial_unbind_not_allowed\b|alpha_unbind_not_allowed\b|unbind_not_allowed\b|server_error\b)/i;
const PRESERVE_HINTS = [
  "nevnperrordomain",
  "permission denied",
  "user denied",
  "vpn 权限",
  "vpn permission",
  "vpnservice",
  "configuration read write failed",
];

/**
 * 统一 invoke 包装：后端返回的错误消息脱敏后再抛给调用方，
 * 兜底防止底层内核自带的报错文本直接漏到界面。
 * 业务错误码与 VPN 权限引导保留原文，交给页面做精准映射；
 * 其余疑似技术堆栈由 sanitizeUiError 统一替换为商业文案。
 */
const invoke = <T,>(cmd: string, args?: Record<string, unknown>): Promise<T> =>
  tauriInvoke<T>(cmd, args).catch((e) => {
    if (typeof e !== "string") throw e;
    const cleaned = sanitizeKernelText(e);
    const lower = cleaned.toLowerCase();
    if (
      PRESERVE_ERROR_RE.test(cleaned) ||
      PRESERVE_HINTS.some((hint) => lower.includes(hint))
    ) {
      throw cleaned;
    }
    throw sanitizeUiErrorText(cleaned, currentUiLang());
  });

export const startCore = () => invoke<void>("start_core");
export const stopCore = () => invoke<void>("stop_core");
export const addTrafficTick = (up: number, down: number) =>
  invoke<{ todayBytes: number; weekBytes: number; monthBytes: number }>("add_traffic_tick", { up, down });

export interface GoLanRelaySummary {
  usedBytes: number;
  quotaBytes: number;
  effectiveRateMbps: number;
}

export interface CoreStatusDto {
  status: CoreStatus;
  mode: RunMode;
  uptimeSecs: number;
  /** 连接起始 Unix 毫秒时间戳（IPA-12）：亮屏 0ms 差值渲染的时钟基准；未运行时为 null */
  startedAtMs?: number | null;
  /** 主选择组（route.final 链上最深的 selector；内核未运行时为 null） */
  mainSelector?: string | null;
  /** 出站模式（规则/全局/直连） */
  outboundMode?: OutboundMode;
  /** 【APP47 任务1.2】持久化选中节点名（内核未运行时仪表盘也展示） */
  selectedNode?: string | null;
  /** 【APP54 任务1】任一启用 Go Lan 档案处于局域网直连 */
  goLanAnyDirect?: boolean;
  /** 【APP54 任务1】档案 id → 是否直连 */
  goLanProfileDirectMap?: Record<string, boolean>;
  /** 无公网穿透实时传输路径映射（档案 id/名称 → GoLanTransportMode） */
  goLanProfileTransportMap?: Record<string, GoLanTransportMode>;
  /** 聚合后的 Go Lan 密文中继月度配额摘要 */
  goLanRelayQuota?: GoLanRelaySummary | null;
  /** 【APP54 任务4/5】全量测速进度快照 */
  delayProgress?: ProbeProgress;
  /** 【APP54 任务4/5】Go AIM 检测进度快照 */
  aimProgress?: ProbeProgress;
}

/** 【APP54 任务4】测速 / Go AIM 进度快照（事件 + 状态查询共用） */
export interface ProbeProgress {
  running: boolean;
  done: number;
  total: number;
  percent: number;
  unlockedCount: number;
  fastDone?: number;
  fastTotal?: number;
  fullDone?: number;
  fullTotal?: number;
  cacheHits?: number;
  pendingCount?: number;
  verifiedCount?: number;
  unknownCount?: number;
  elapsedMs?: number;
  // ---- 【APP71 任务2】双阶段实时进度扩展字段 ----
  /** 本轮探测批次号（aim-xxxxxxxx），用于事件去重 */
  runId?: string;
  /** 事件序号（严格单调递增） */
  sequence?: number;
  /** IDLE | START | SCREEN | DEEP_PROBE | FINISHED | CANCELLED | ERROR */
  phase?: string;
  fastAlive?: number;
  currentNodes?: string[];
  currentServices?: string[];
  activeSlots?: number;
  failedCount?: number;
  timeoutCount?: number;
  retryCount?: number;
  errorMessage?: string;
}

/** 【APP71 任务2】Go AIM 结构化实时事件（runId + sequence 严格去重） */
export interface GoAimEvent {
  runId: string;
  sequence: number;
  timestamp: number;
  phase:
    | "START"
    | "SCREEN"
    | "DEEP_PROBE"
    | "NODE_RESULT"
    | "FINISHED"
    | "CANCELLED"
    | "ERROR";
  nodeName?: string;
  slot?: number;
  service?: string;
  status?: string;
  elapsedMs?: number;
  message: string;
  progress: ProbeProgress;
  details?: AimNodeResult;
}

/** 【APP71 任务3】Go AIM 全量快照（页面挂载 / 后台唤醒同步） */
export interface GoAimSnapshot {
  progress: ProbeProgress;
  events: GoAimEvent[];
  results: Record<string, AimNodeResult>;
  bestNode: string | null;
  lastError: string | null;
  enabled: boolean;
  probing: boolean;
  pinnedNode: string | null;
}

export const getCoreStatus = () => invoke<CoreStatusDto>("get_core_status");
/// 前后台切换上报：后台时后端暂停高频事件推送与连接聚合，降低待机功耗
export const setAppForeground = (foreground: boolean) =>
  invoke<void>("set_app_foreground", { foreground });
/// 同步移动端全面屏原生底色与系统栏外观（桌面端空操作）
export const syncMobileChrome = (themeSetting: string, resolved: "dark" | "light") =>
  invoke<void>("sync_mobile_chrome", { themeSetting, resolved });
/// 【APP58 任务2.2】原生打开外链：iOS 由 UIApplication 在系统浏览器打开，
/// 其余平台走系统默认浏览器
export const openExternalUrl = (url: string) =>
  invoke<void>("open_external_url", { url });
export const setMode = (mode: RunMode) => invoke<void>("set_mode", { mode });
export const setOutboundMode = (mode: OutboundMode) =>
  invoke<void>("set_outbound_mode", { mode });

export const urlTest = (group: string) =>
  invoke("url_test", { req: { group, url: null, timeoutMs: null } });
export const selectProxy = (group: string, name: string) =>
  invoke("select_proxy", { group, name });

export const updateSubscription = (url: string, name?: string | null) =>
  invoke("update_subscription", { url, name: name ?? null });

/** 【APP49 任务2.2】一键更新全部已启用订阅 */
export const updateAllSubscriptions = () =>
  invoke<void>("update_all_subscriptions");

/** 【APP42 任务2.1】重命名订阅备注（本地立即生效，Pro 用户静默上行云端） */
export const renameSubscription = (url: string, name: string) =>
  invoke<void>("rename_subscription", { url, name });

/** 设置订阅分组名（空串或 null 归入未分组） */
export const setSubscriptionGroup = (url: string, group?: string | null) =>
  invoke<void>("set_subscription_group", { url, group: group ?? null });

export interface SubscriptionRecord {
  url: string;
  updatedAt: number;
  name?: string | null;
  /** 可选订阅分组名 */
  group?: string | null;
  /** 是否参与配置合并 */
  enabled: boolean;
  /** 节点数 */
  nodeCount?: number | null;
  /** 机场流量配额（subscription-userinfo 头解析） */
  uploadBytes?: number | null;
  downloadBytes?: number | null;
  totalBytes?: number | null;
  /** 到期时间（Unix 秒） */
  expireAt?: number | null;
}

export const listSubscriptions = () =>
  invoke<SubscriptionRecord[]>("list_subscriptions");

export const toggleSubscription = (url: string, enabled: boolean) =>
  invoke<void>("toggle_subscription", { url, enabled });

export const getCustomRules = () => invoke<string[]>("get_custom_rules");

export const saveCustomRules = (rules: string[]) =>
  invoke<void>("save_custom_rules", { rules });

export const deleteSubscription = (url: string) =>
  invoke<boolean>("delete_subscription", { url });

/** 【ACP7 任务1】扫码 / 粘贴导入结果 */
export interface ImportOutcome {
  /** subscription（订阅链接）| nodes（节点/手动） */
  kind: "subscription" | "nodes";
  nodeCount: number;
  total: number;
  name: string;
}

/** 桌面端交互式截屏返回 PNG Base64（macOS 原生 screencapture，取消返回 null） */
export const captureScreenQrPng = () =>
  invoke<string | null>("capture_screen_qr_png");

/** 扫码 / 粘贴导入：自动识别订阅链接、节点 URI、Base64、YAML */
export const importQrOrTextPayload = (payload: string, name?: string | null) =>
  invoke<ImportOutcome>("import_qr_or_text_payload", {
    payload,
    name: name ?? null,
  });

/** 可视化表单自建节点入参（Clash 字段 camelCase） */
export interface ManualNodeInput {
  name: string;
  /** ss / vmess / vless / trojan / hysteria2 / socks5 / http */
  protocol: string;
  server: string;
  port: number;
  password?: string | null;
  uuid?: string | null;
  cipher?: string | null;
  alterId?: number | null;
  tls?: boolean | null;
  sni?: string | null;
  /** tcp / ws / grpc */
  network?: string | null;
  wsPath?: string | null;
  wsHost?: string | null;
  skipCertVerify?: boolean | null;
}

/** 结构化表单节点 → 合并进 local://manual-nodes */
export const addManualNodeStruct = (node: ManualNodeInput) =>
  invoke<ImportOutcome>("add_manual_node_struct", { node });

/** 授权类型 */
export type EntitlementKind = "lifetime" | "subscription";
/** 授权来源 */
export type EntitlementSource = "code" | "apple" | "google";
/** 授权状态 */
export type EntitlementState =
  | "inactive"
  | "active"
  | "offline"
  | "expired"
  | "revoked";

/** 授权状态快照（与后端 EntitlementStatus 对齐） */
export interface Entitlement {
  status: EntitlementState;
  kind: EntitlementKind | null;
  expiresAt: number | null;
  source: EntitlementSource | null;
  lastVerifiedAt: number;
  /** 服务端方案：free（试用）| pro（月付订阅）| team（买断） */
  plan: string | null;
  /** 授权席位上限 */
  maxSeats: number | null;
  /** 已用席位（与管理后台实时同步） */
  usedSeats: number | null;
  /** 【APP48】服务端是否允许订阅云端同步（Alpha 内测与试用授权恒为 false） */
  syncAvailable: boolean;
  /** 【APP48】Alpha 内测授权标记：true 时展示「Alpha 内测版」并隐藏云端同步 */
  alpha: boolean;
  /** 买断锁定的大版本号（plan=team 时有效） */
  includedMajor?: number | null;
  /** 买断购买当时的稳定版本号快照（仅展示用，plan=team 时有效） */
  purchasedVersion?: string | null;
  /** 服务端判定的当前版本是否在买断范围内 */
  versionInScope?: boolean | null;
  /** 买断超出版本范围：基础 VPN 继续可用，Pro 功能受限 */
  buyoutOutOfScope?: boolean;
}

export type VersionPolicyStatus = "ok" | "optional" | "warn" | "force";
export type VersionEnforceMode = "graceful" | "immediate";
export type VersionChannel = "stable" | "alpha";

export interface BuyoutUpgradeNotice {
  available: boolean;
  includedMajor: number;
  latestMajor: number;
  latestVersion: string;
  inScopeLatestVersion?: string | null;
  inScopeDownloadUrl?: string | null;
  upgradeUrl: string;
}

export interface VersionPolicy {
  status: VersionPolicyStatus;
  enforceMode: VersionEnforceMode;
  channel: VersionChannel;
  currentVersion: string;
  latestVersion?: string | null;
  minVersion?: string | null;
  deadlineAt?: string | null;
  title?: string | null;
  summary?: string | null;
  summaryEn?: string | null;
  highlights: string[];
  highlightsEn?: string[];
  downloadUrl?: string | null;
  webUrl?: string | null;
  releaseNotesUrl?: string | null;
  /** 安装包 SHA-256 校验值（桌面端应用内下载校验） */
  sha256?: string | null;
  /** 安装包字节大小（用于下载进度显示） */
  fileSize?: number | null;
  /** 买断版跨大版本可选升级与授权内末代兜底包信息 */
  buyoutUpgrade?: BuyoutUpgradeNotice | null;
}

export interface ControlBlock {
  reason: string;
  message: string;
  pendingDisconnect?: boolean;
  versionPolicy?: VersionPolicy | null;
  deviceShortId?: string | null;
}

export interface AppControlSnapshot {
  controlBlock: ControlBlock | null;
  versionPolicy: VersionPolicy | null;
}

export const activatePro = (code: string, email: string) =>
  invoke<Entitlement>("activate_pro", { code, email });
export const getEntitlement = () =>
  invoke<Entitlement>("get_entitlement");
export const getControlBlock = () =>
  invoke<ControlBlock | null>("get_control_block");
export const getVersionPolicy = () =>
  invoke<VersionPolicy | null>("get_version_policy");
export const recheckAppControl = () =>
  invoke<AppControlSnapshot>("recheck_app_control");
/** 最近一次授权剥夺原因：unbound / expired / alpha_unbound / alpha_expired / deactivated / null */
export const getRevokeReason = () =>
  invoke<
    | "unbound"
    | "expired"
    | "alpha_unbound"
    | "alpha_expired"
    | "deactivated"
    | null
  >("get_revoke_reason");
/** 读取本机设备 ID（激活绑定与设置页展示用） */
export const getDeviceId = () => invoke<string>("get_device_id");
export const refreshEntitlement = () =>
  invoke<Entitlement>("refresh_entitlement");
/** 【ACP7 任务2】只刷新席位（used/max）实时值，绝不影响授权有效性 */
export const syncLicenseSeats = () =>
  invoke<Entitlement>("sync_license_seats");
export const deactivatePro = () =>
  invoke<Entitlement>("deactivate_pro");
/** 【APC4】解绑本机（反激活）：先释放服务端席位，成功后才清本地授权 */
export const deactivateLicenseDevice = () =>
  invoke<Entitlement>("deactivate_license_device");
/** 【APC4】前台 60s / 切回前台的授权在线复核（断网保持现有授权） */
export const pollLicenseStatus = () =>
  invoke<Entitlement>("poll_license_status");
export const submitReceipt = (
  store: "apple" | "google",
  receipt: unknown,
) => invoke<Entitlement>("submit_receipt", { store, receipt });

/** 授权状态变更事件 */
export const PRO_STATUS_EVENT = "pro://status";

export const getConnections = () => invoke("get_connections");
export const getTrafficStats = () => invoke("get_traffic_stats");

/** 运行时快照：今日流量 / 速率 / 60 秒曲线 / 连接 / 分析聚合（前后台不间断） */
export const getRuntimeSnapshot = () =>
  invoke<RuntimeSnapshot>("get_runtime_snapshot");

export const closeConnection = (id: string) =>
  invoke<void>("close_connection", { id });

export const closeAllConnections = () =>
  invoke<void>("close_all_connections");

/** 【APP49 任务4】清空分析聚合统计（分析页「清空统计」按钮） */
export const resetAnalyticsStats = () =>
  invoke<void>("reset_analytics_stats");
export const getRules = () => invoke("get_rules");
export const getProxyGroups = () => invoke("get_proxy_groups");

/// 内核未运行时从订阅缓存读取节点列表（节点页预览）
export const getCachedProxies = () =>
  invoke<
    Array<{
      name: string;
      kind: string;
      server: string;
      port: number;
      fromSubscription: string;
      /** 【APP52 任务1】持久化延迟：undefined=未测速；0=超时；>0=实测 */
      delay?: number;
    }>
  >("get_cached_proxies");

/// 【APP44 任务1.3】内核未运行时的真实测速（DoH + TCP 握手），返回 name→delay
export const testCachedProxies = (timeoutMs?: number) =>
  invoke<Record<string, number>>("test_cached_proxies", { timeoutMs });

/** 【APP54 任务2】全量测速：100% 覆盖全部节点（DoH 预解析 + 20 并发滑窗），
 *  返回 name→delay（0 表示超时）。运行中/未运行均可调用。 */
export const testAllDelays = () =>
  invoke<Record<string, number>>("test_all_delays");

export const getSettings = () => invoke<UserSettings>("get_settings");
export const saveSettings = (settings: UserSettings) =>
  invoke("save_settings", { settings });

/** 获取本机局域网 IPv4 地址（UDP connect 223.5.5.5:80 读 local_addr） */
export const getLanIp = () => invoke<string | null>("get_lan_ip");

export interface KernelInfo {
  exists: boolean;
  path: string | null;
  version: string | null;
}

export const getKernelInfo = () => invoke<KernelInfo>("get_kernel_info");
export const ensureKernel = () => invoke<KernelInfo>("ensure_kernel");

export interface MacOsTunHelperStatus {
  supported: boolean;
  elevated: boolean;
  installed: boolean;
  upToDate: boolean;
  runningPid: number;
  helperVersion: string | null;
  expectedVersion: string;
}

export const getMacOsTunHelperStatus = () =>
  invoke<MacOsTunHelperStatus>("get_macos_tun_helper_status");
export const installMacOsTunHelper = () =>
  invoke<MacOsTunHelperStatus>("install_macos_tun_helper");
export const uninstallMacOsTunHelper = () =>
  invoke<MacOsTunHelperStatus>("uninstall_macos_tun_helper");

// ============================== Go 三引擎（Pro） ==============================

// ---- Go AIM ----

export type AimProbeMode = "FAST" | "FULL" | "SELECTED";
export type ProbeVerdict = "VERIFIED" | "ACCESSIBLE" | "PARTIAL" | "BLOCKED" | "UNKNOWN";

export interface ServiceProbeResult {
  service: string;
  verdict: ProbeVerdict;
  statusCode?: number;
  evidence: string;
  failureReason?: string;
  /** 【APP73 任务2.2】标准错误分类（DNS_ERROR / CONNECT_TIMEOUT / ...） */
  errorKind?: string;
  // 【APP71 任务4】证据级详情字段
  elapsedMs?: number;
  retryCount?: number;
  verdictBasis?: string;
}

export interface AimNodeResult {
  nodeName: string;
  unlockedTags: string[];
  aiUnlocked: boolean;
  mediaUnlocked: boolean;
  score: number;
  delayMs: number;
  updatedAt: number;
  /** 【APP74 任务1.3】DeepProbed/CacheHit 才为 true；Dead/Fast/ProxyFailed 一律 false */
  probed?: boolean;
  nodeId?: string;
  egressIp?: string;
  egressCountry?: string;
  egressAsn?: string;
  detectedAt?: number;
  probeVersion?: number;
  ruleVersion?: number;
  mode?: AimProbeMode;
  services?: Record<string, ServiceProbeResult>;
  evidence?: Record<string, string>;
  failureReasons?: Record<string, string>;
  // ---- 【APP74 新增三字段 ----
  /** 基础代理健康状态：PROXY_OK / PROXY_FAILED / PROXY_UNKNOWN */
  proxyHealth?: "PROXY_OK" | "PROXY_FAILED" | "PROXY_UNKNOWN";
  /** 节点所处检测阶段：NOT_TESTED / SCREENED_ALIVE / SCREENED_DEAD / PROXY_FAILED / DEEP_PROBED / CACHE_HIT / PREVIEW_ONLY */
  probeStage?:
    | "NOT_TESTED"
    | "SCREENED_ALIVE"
    | "SCREENED_DEAD"
    | "PROXY_FAILED"
    | "DEEP_PROBED"
    | "CACHE_HIT"
    | "PREVIEW_ONLY";
  /** 节点总体状态：PROXY_FAILED / VERIFIED / MIXED / PLATFORMS_BLOCKED / UNKNOWN */
  overallStatus?:
    | "PROXY_FAILED"
    | "VERIFIED"
    | "MIXED"
    | "PLATFORMS_BLOCKED"
    | "UNKNOWN";
}

export interface GoAimStatus {
  enabled: boolean;
  lockedNode: string | null;
  probing: boolean;
  /** 手动指定的锁定节点（APP-4 任务3.3；null = 自动评级模式） */
  pinnedNode: string | null;
  /** 选点模式："manual"（手动指定优先）| "auto"（评级自动） */
  selectionMode: "manual" | "auto";
  results: Record<string, AimNodeResult>;
}

export const getGoAimStatus = () => invoke<GoAimStatus>("get_go_aim_status");
/** 【APP71 任务3】一次性拉取 Go AIM 全量快照（进度 / 最近事件 / 结果） */
export const getGoAimSnapshot = () => invoke<GoAimSnapshot>("get_go_aim_snapshot");
/** 【APP72 任务1.4】导出单节点 AIM 报告（iOS 系统分享 / 桌面 Downloads） */
export const exportSingleNodeReport = (nodeName: string, content: string) =>
  invoke<string>("export_single_node_report", { nodeName, content });
export const setGoAimEnabled = (enabled: boolean) =>
  invoke<void>("set_go_aim_enabled", { enabled });
export const runGoAimProbe = (mode?: AimProbeMode) =>
  invoke<boolean>("run_go_aim_probe", mode ? { mode } : undefined);
/** 清除 Go AIM 手动指定节点，回到自动评级选点（APP-4 任务3.3） */
export const clearGoAimPinnedNode = () =>
  invoke<void>("clear_go_aim_pinned_node");

// ---- Go Lan ----

export interface WgManualConfig {
  server: string;
  serverPort: number;
  privateKey: string;
  peerPublicKey: string;
  preSharedKey?: string | null;
  localIp: string;
  mtu: number;
}

/** 无公网穿透传输策略（分情况选路控制） */
export type GoLanTransportPolicy = "auto" | "p2p_only" | "relay_only";

/** 实时命中的内网连接路径 */
export type GoLanTransportMode =
  | "direct_lan"
  | "direct_public"
  | "p2p_ipv6"
  | "p2p_udp"
  | "relay_udp"
  | "relay_tcp"
  | "connecting"
  | "idle";

/** 单档案独立的无公网 P2P / 加密中继穿透参数（由控制面下发，本机私钥绝不上传） */
export interface GoLanP2pConfig {
  sessionId?: string;
  clientPrivateKey?: string;
  clientPublicKey?: string;
  clientWgAddress?: string;
  gatewayWgPubkey?: string;
  gatewayDirect?: string;
  gatewayIpv6Addrs?: string[];
  gatewayStunAddr?: string;
  relayUdpServer?: string;
  relayTcpServer?: string;
  relayIp?: string;
  stunTicket?: string;
  relayBindTicket?: string;
  ticketExpiresAt?: number;
  transportPolicy?: GoLanTransportPolicy;
  relayUsedBytes?: number;
  relayQuotaBytes?: number;
  effectiveRateMbps?: number;
  gatewayOnline?: boolean;
  lastSyncedAt?: number;
}

/** 【APP40 任务2】单路内网档案（家里 / 公司 / 工作室……）。 */
export interface GoLanProfile {
  id: string;
  name: string;
  enabled: boolean;
  /** 命中本机同网段时跳过隧道，直接走局域网（默认 false） */
  bypassOnLocalLan: boolean;
  /** 可选：显式指定的 Wi-Fi SSID（留空按网段智能匹配） */
  localWifiSsid: string;
  lanCidrs: string[];
  wgConfig?: WgManualConfig | null;
  nodeUri: string;
  /** 该档案保存的内网检测目标（如 192.168.10.253:8001） */
  probeTarget: string;
  /** 单档案独立模式（"manual" | "managed"）；缺省表示旧版数据 */
  mode?: "manual" | "managed";
  /** 单档案独立的托管服务器地址 */
  managedServer?: string;
  /** 单档案独立的设备识别码 */
  deviceCode?: string;
  /** 单档案独立的托管缓存出站 */
  cachedOutbound?: unknown | null;
  /** 单档案独立的无公网 P2P / 中继穿透配置 */
  p2pConfig?: GoLanP2pConfig | null;
  /** 【APP54 任务1】后端注入的运行时直连状态（不参与保存） */
  isDirect?: boolean;
}

export interface GoLanSettings {
  enabled: boolean;
  bypassOnLocalLan: boolean;
  profiles: GoLanProfile[];
  activeProfileId: string;
  mode: "manual" | "managed";
  nodeUri: string;
  wgConfig?: WgManualConfig | null;
  lanCidrs: string[];
  lanDns?: string | null;
  lanDomains: string[];
  managedServer: string;
  deviceCode: string;
  cachedManagedOutbound?: unknown | null;
  homeName?: string | null;
  /** 【APP56 任务3】档案 id → 本档案自身网段是否命中物理 WiFi（严禁跨档案聚合） */
  goLanProfileDirectMap?: Record<string, boolean>;
  goLanAnyDirect?: boolean;
}

/** 规范化单个档案：字段缺失时给出合法默认值，避免渲染期 undefined 崩溃 */
export const normalizeGoLanProfile = (raw: Partial<GoLanProfile> | null, index: number): GoLanProfile => {
  const p = raw ?? {};
  return {
    id: typeof p.id === "string" && p.id.trim() ? p.id : `profile${index + 1}`,
    name: typeof p.name === "string" && p.name.trim() ? p.name : `内网 ${index + 1}`,
    enabled: p.enabled === true,
    // 【APP45 任务1.1】On-Demand 同网段跳过默认关闭（缺省即 false）
    bypassOnLocalLan: p.bypassOnLocalLan === true,
    localWifiSsid: typeof p.localWifiSsid === "string" ? p.localWifiSsid : "",
    lanCidrs: Array.isArray(p.lanCidrs) ? p.lanCidrs : [],
    wgConfig: p.wgConfig ?? null,
    nodeUri: typeof p.nodeUri === "string" ? p.nodeUri : "",
    probeTarget: typeof p.probeTarget === "string" ? p.probeTarget : "",
    mode:
      p.mode === "managed"
        ? "managed"
        : p.mode === "manual"
          ? "manual"
          : undefined,
    managedServer: typeof p.managedServer === "string" ? p.managedServer : "",
    deviceCode: typeof p.deviceCode === "string" ? p.deviceCode : "",
    cachedOutbound: p.cachedOutbound ?? null,
    p2pConfig: p.p2pConfig && typeof p.p2pConfig === "object" ? p.p2pConfig : null,
    isDirect: p.isDirect === true,
  };
};

/** 【APP24 任务4.1】后端返回字段缺失兜底：wgConfig 可能为 null、
 *  lanCidrs/lanDomains/nodeUri/deviceCode 等可能因旧配置缺失而为
 *  null/undefined，前端一律规范化为合法默认值，杜绝 React 渲染期
 *  对 undefined 调用 .join/.map/.trim 导致 #root 卸载黑屏 */
export const normalizeGoLanSettings = (raw: GoLanSettings | null): GoLanSettings => {
  const r = raw ?? ({} as GoLanSettings);
  return {
    enabled: r.enabled === true,
    // 【APP45 任务1.1】On-Demand 默认关闭，理由同 normalizeGoLanProfile
    bypassOnLocalLan: r.bypassOnLocalLan === true,
    profiles: Array.isArray(r.profiles) ? r.profiles.map((p, i) => normalizeGoLanProfile(p, i)) : [],
    activeProfileId: typeof r.activeProfileId === "string" ? r.activeProfileId : "",
    mode: r.mode === "managed" ? "managed" : "manual",
    nodeUri: typeof r.nodeUri === "string" ? r.nodeUri : "",
    wgConfig: r.wgConfig ?? null,
    lanCidrs: Array.isArray(r.lanCidrs) ? r.lanCidrs : [],
    lanDns: r.lanDns ?? null,
    lanDomains: Array.isArray(r.lanDomains) ? r.lanDomains : [],
    managedServer: typeof r.managedServer === "string" ? r.managedServer : "",
    deviceCode: typeof r.deviceCode === "string" ? r.deviceCode : "",
    cachedManagedOutbound: r.cachedManagedOutbound ?? null,
    homeName: r.homeName ?? null,
    // 【APP56 任务3】保留后端逐档案直连映射（UI 只读本档案 id 对应值）
    goLanProfileDirectMap:
      r.goLanProfileDirectMap && typeof r.goLanProfileDirectMap === "object"
        ? r.goLanProfileDirectMap
        : {},
    goLanAnyDirect: r.goLanAnyDirect === true,
  };
};

/** 【APP40 任务2】内网档案运行状态（On-Demand ⚡直连 / 🔒隧道） */
export interface GoLanProfileStatus {
  tag: string;
  id: string;
  name: string;
  enabled: boolean;
  onDemand: boolean;
  /**【APP54 任务1】运行时直连判定（同网段命中或 35ms 内网探针可达） */
  isDirect?: boolean;
  state: "direct" | "tunnel";
  bypassCidrs: string[];
  tunnelCidrs: string[];
  /** 无公网穿透实时传输路径 */
  transportMode?: GoLanTransportMode;
  peerAddr?: string;
  observedStun?: string;
  gatewayOnline?: boolean;
  relayUsedBytes?: number;
  relayQuotaBytes?: number;
  effectiveRateMbps?: number;
  lastError?: string;
}
export interface GoLanStatus {
  profiles: GoLanProfileStatus[];
  physicalIps: string[];
  /** 【APP52 任务3】任一启用隧道命中本机局域网 → 仪表盘翠绿胶囊 */
  anyOnDemandDirect?: boolean;
  /** 【APP54 任务1】同 anyOnDemandDirect（方案字段名） */
  goLanAnyDirect?: boolean;
  /** 【APP52 任务3】档案 id → direct / tunnel / off */
  profileStates?: Record<string, "direct" | "tunnel" | "off">;
  /** 【APP54 任务1】档案 id → isDirect */
  goLanProfileDirectMap?: Record<string, boolean>;
}
export const getGoLanStatus = async (): Promise<GoLanStatus> => {
  const raw = await invoke<GoLanStatus>("get_go_lan_status");
  return {
    profiles: Array.isArray(raw?.profiles) ? raw.profiles : [],
    physicalIps: Array.isArray(raw?.physicalIps) ? raw.physicalIps : [],
    anyOnDemandDirect: raw?.anyOnDemandDirect === true,
    goLanAnyDirect: raw?.goLanAnyDirect === true || raw?.anyOnDemandDirect === true,
    profileStates: raw?.profileStates ?? {},
    goLanProfileDirectMap: raw?.goLanProfileDirectMap ?? {},
  };
};

export const getGoLanSettings = async (): Promise<GoLanSettings> =>
  normalizeGoLanSettings(await invoke<GoLanSettings>("get_go_lan_settings"));
export const saveGoLanSettings = (settings: GoLanSettings) =>
  invoke<string[]>("save_go_lan_settings", { settings });
export const syncGoLanManaged = async (opts?: {
  profileId?: string;
  managedServer?: string;
  deviceCode?: string;
  transportPolicy?: GoLanTransportPolicy;
}): Promise<GoLanSettings> =>
  normalizeGoLanSettings(
    await invoke<GoLanSettings>("sync_go_lan_managed", {
      profileId: opts?.profileId ?? null,
      managedServer: opts?.managedServer ?? null,
      deviceCode: opts?.deviceCode ?? null,
      transportPolicy: opts?.transportPolicy ?? null,
    }),
  );

/** 【APP-5 任务2 / APP6 任务2】穿过 go-lan-home 隧道检测指定内网 IP 可达性。
 *  targetIp 可省略：后端自动从 WireGuard local_address 推导对端网关
 *  【APP66 任务2.2】profileId / currentCidrs：目标不在已保存网段时后端
 *  自动推导 /24 并入该档案并热更新路由，不再报「不在允许的网段」。 */
export interface GoLanProbeResult {
  reachable: boolean;
  targetIp: string;
  latencyMs: number | null;
  message: string;
  autoCidr?: string | null;
}
export const testGoLanIp = (
  targetIp?: string,
  profileId?: string,
  currentCidrs?: string[],
) =>
  invoke<GoLanProbeResult>("test_go_lan_ip", {
    targetIp: targetIp ?? null,
    profileId: profileId ?? null,
    currentCidrs: currentCidrs ?? null,
  });
export const triggerGoLanHandshakes = () =>
  invoke<void>("trigger_go_lan_handshakes");

/** 【APP6 任务1】全模块环形日志系统 */
export interface AppLogEntry {
  id: number;
  timestamp: string;
  level: "INFO" | "WARN" | "ERROR" | string;
  module: string;
  message: string;
  /** 【APP71 任务5】Go AIM 结构化上下文（其余模块为 undefined） */
  runId?: string;
  nodeName?: string;
  slot?: number;
  service?: string;
  elapsedMs?: number;
}
export interface AppLogsPayload {
  entries: AppLogEntry[];
  totalBytes: number;
}
/** 【APP62 任务4】单个分类桶在 logs 数组中的区间 */
export interface LogBucket {
  module: string;
  start: number;
  end: number;
  count: number;
}
/** 【APP62 任务4】分类聚合日志：一次请求拿全部分类，切标签零请求 */
export interface CategorizedLogsPayload {
  logs: AppLogEntry[];
  buckets: LogBucket[];
  totalBytes: number;
  lastOffset: number;
}
export const getAppLogs = (moduleFilter?: string) =>
  invoke<CategorizedLogsPayload>("get_app_logs", {
    moduleFilter: moduleFilter ?? null,
  });
export const clearAppLogs = () => invoke<void>("clear_app_logs");
export const exportAppLogs = (moduleFilter?: string) =>
  invoke<string>("export_app_logs", { moduleFilter: moduleFilter ?? null });

/** APP 任务5：Go Lan 配置完整性检查（未配置时前端拦截开启操作）
 *  - 多档案（APP40）：任一启用档案网段非空，且 manual 下具备 nodeUri/wgConfig
 *  - 旧版单配置（100% 兼容）：manual 下 lanCidrs 非空且具备 nodeUri/wgConfig；
 *    managed 下 deviceCode + lanCidrs 非空 */
export const isGoLanConfigured = (cfg: GoLanSettings): boolean => {
  // 【APP24 任务4.1】字段缺失兜底：任何字段为 null/undefined 时不抛异常
  const lanCidrs = Array.isArray(cfg?.lanCidrs) ? cfg.lanCidrs : [];
  const profiles = Array.isArray(cfg?.profiles) ? cfg.profiles : [];
  const hasManualLink = (p: GoLanProfile): boolean => {
    const wg = p.wgConfig;
    return (
      (p.nodeUri ?? "").trim().length > 0 ||
      (!!wg &&
        (wg.server ?? "").trim().length > 0 &&
        (wg.privateKey ?? "").trim().length > 0 &&
        (wg.peerPublicKey ?? "").trim().length > 0)
    );
  };
  if (profiles.length > 0) {
    return profiles.some((p) => {
      if (p.enabled !== true) return false;
      const cidrs = Array.isArray(p.lanCidrs) ? p.lanCidrs : [];
      if (cidrs.length === 0) return false;
      const effectiveMode = p.mode ?? cfg.mode;
      if (effectiveMode === "manual") return hasManualLink(p);
      const code = (p.deviceCode ?? "").trim() || (p.mode ? "" : (cfg.deviceCode ?? "").trim());
      const hasP2p = Boolean(p.p2pConfig?.gatewayWgPubkey && p.p2pConfig?.sessionId);
      return code.length > 0 || hasP2p;
    });
  }
  if (cfg.mode === "manual") {
    const hasCidrs = lanCidrs.length > 0;
    const hasUri = (cfg.nodeUri ?? "").trim().length > 0;
    const wg = cfg.wgConfig;
    const hasWg =
      !!wg &&
      (wg.server ?? "").trim().length > 0 &&
      (wg.privateKey ?? "").trim().length > 0 &&
      (wg.peerPublicKey ?? "").trim().length > 0;
    return hasCidrs && (hasUri || hasWg);
  }
  return (cfg.deviceCode ?? "").trim().length > 0 && lanCidrs.length > 0;
};

// ---- Go Cus ----

export interface CusModuleStats {
  rules: number;
  rewrites: number;
  scripts: number;
  mitmHosts: number;
  hosts: number;
}

export interface CusModule {
  id: string;
  name: string;
  desc?: string | null;
  source: string;
  rawContent: string;
  enabled: boolean;
  stats: CusModuleStats;
  updatedAt: number;
  /** v0.4.25：模块累计命中次数（旧后端可能缺失） */
  hits?: number;
}

export interface GoCusHits {
  modules?: Record<string, number>;
  rules?: Record<string, number>;
  total?: number;
}

export interface GoCusSettings {
  enabled: boolean;
  mitmEnabled: boolean;
  dnsOverride?: string | null;
  hostOverrides: Array<[string, string]>;
  modules: CusModule[];
  caInstalled: boolean;
  /** v0.4.25：命中统计（旧后端可能缺失） */
  hits?: GoCusHits;
}

export const getGoCusSettings = () => invoke<GoCusSettings>("get_go_cus_settings");
export const saveGoCusSettings = (settings: GoCusSettings) =>
  invoke<void>("save_go_cus_settings", { settings });
export const importGoCusModule = (source: string, name?: string) =>
  invoke<CusModule>("import_go_cus_module", { source, name: name ?? null });
export const toggleGoCusModule = (id: string, enabled: boolean) =>
  invoke<void>("toggle_go_cus_module", { id, enabled });
export const deleteGoCusModule = (id: string) =>
  invoke<void>("delete_go_cus_module", { id });

export interface GoCusScriptTestRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: string;
}

export interface GoCusScriptTestResponse {
  status?: number;
  headers?: Record<string, string>;
  body?: string;
}

export interface GoCusScriptTestResult {
  ok: boolean;
  request?: GoCusScriptTestRequest;
  response?: GoCusScriptTestResponse;
  done?: unknown;
  log?: string[];
  notifications?: Array<[string, string, string]>;
  durationMs?: number;
  error?: string;
}

/** v0.4.25+：脚本沙盒测试运行（支持请求/响应钩子） */
export const testGoCusScript = (
  script: string,
  request: GoCusScriptTestRequest,
  response?: GoCusScriptTestResponse | null,
) =>
  invoke<GoCusScriptTestResult>("test_go_cus_script", {
    script,
    request,
    response: response ?? null,
  });

/** v0.4.25：清除手动指定节点，恢复自动选点 */
export const resetNodeSelectionToAuto = () =>
  invoke<void>("reset_node_selection_to_auto");

export interface CaInfo {
  exists?: boolean;
  fingerprint: string;
  installUrl: string;
  certUrl?: string;
  notBefore?: string | null;
  notAfter?: string | null;
  created: boolean;
}

export const generateOrGetCaUrl = () => invoke<CaInfo>("generate_or_get_ca_url");
/** 只读查询本机 CA 状态（不存在时返回 null，不触发生成） */
export const getGoCusCaStatus = () =>
  invoke<CaInfo | null>("get_go_cus_ca_status");
/** 重置 Go Cus 运行期命中统计 */
export const resetGoCusHits = () => invoke<void>("reset_go_cus_hits");

// ==================== 路由规则库热更新（GeoIP / GeoSite） ====================

export interface GeoDbFileInfo {
  exists: boolean;
  bytes: number;
  sha256Short: string;
  updatedAt: number;
}

export interface GeoDbStatus {
  format: string;
  source: "bundled" | "online" | string;
  appVersion: string;
  version: string;
  updatedAt: number;
  geoip: GeoDbFileInfo;
  geosite: GeoDbFileInfo;
  autoUpdateDays: number;
  srsReady: boolean;
}

export interface GeoDbUpdateResult {
  updated: boolean;
  geoipChanged: boolean;
  geositeChanged: boolean;
  restarted: boolean;
  status: GeoDbStatus;
}

export const getGeoDbStatus = () => invoke<GeoDbStatus>("get_geo_db_status");
export const updateGeoDatabases = () =>
  invoke<GeoDbUpdateResult>("update_geo_databases");

// ==================== 商业化网络体检与分流命中实时测试 ====================

export interface DiagProbeItem {
  ok: boolean;
  status: "ok" | "slow" | "failed" | "skipped" | string;
  latencyMs?: number | null;
  target: string;
  detail: string;
}

export interface DnsLeakReport {
  protected: boolean;
  status: "protected" | "warning" | "unverified" | string;
  directSampleIp?: string | null;
  dohSampleIp?: string | null;
  detail: string;
}

export interface NetworkDiagnosticsReport {
  checkedAt: number;
  coreRunning: boolean;
  runMode: string;
  outboundMode: string;
  selectedNode?: string | null;
  mixedPort: number;
  cnDirect: DiagProbeItem;
  proxyEgress: DiagProbeItem;
  directDns: DiagProbeItem;
  remoteDns: DiagProbeItem;
  dnsLeak: DnsLeakReport;
  sanitizedSummary: string;
}

export interface RouteMatchResult {
  input: string;
  normalizedTarget: string;
  targetType: "domain" | "ipv4" | "ipv6" | string;
  action: "direct" | "proxy" | "block" | "lan" | string;
  outbound: string;
  ruleSource: string;
  matchedRule: string;
  dnsRoute: string;
  outboundMode: string;
}

export const runNetworkDiagnostics = () =>
  invoke<NetworkDiagnosticsReport>("run_network_diagnostics");
export const testRouteMatch = (target: string) =>
  invoke<RouteMatchResult>("test_route_match", { target });

// ==================== 桌面端应用内静默下载与 SHA-256 校验 ====================

export interface UpdateProgressEvent {
  downloadedBytes: number;
  totalBytes?: number | null;
  percent: number;
  stage: "downloading" | "verifying" | "ready" | "cancelled" | "error" | string;
  fileName: string;
  sha256?: string | null;
}

export interface DownloadedUpdateInfo {
  filePath: string;
  fileName: string;
  bytes: number;
  sha256: string;
  verifiedAgainstExpected: boolean;
  expectedSha256?: string | null;
}

export const downloadDesktopUpdate = (
  url: string,
  version: string,
  expectedSha256?: string | null,
) =>
  invoke<DownloadedUpdateInfo>("download_desktop_update", {
    url,
    version,
    expectedSha256: expectedSha256 ?? null,
  });

export const openDownloadedUpdate = (filePath: string) =>
  invoke<void>("open_downloaded_update", { filePath });

export const cancelDesktopUpdate = () =>
  invoke<void>("cancel_desktop_update");

// ==================== 加密配置备份与迁移（.prismbak） ====================

export interface BackupSections {
  subscriptions: boolean;
  customRules: boolean;
  goLan: boolean;
  goCus: boolean;
  settings: boolean;
}

export interface BackupExportResult {
  fileName: string;
  content: string;
  savedPath?: string | null;
  subscriptionsCount: number;
  customRulesCount: number;
  goLanProfilesCount: number;
  goCusModulesCount: number;
  includesSettings: boolean;
}

export interface BackupInspectResult {
  appVersion: string;
  createdAt: number;
  subscriptionsCount: number;
  customRulesCount: number;
  goLanProfilesCount: number;
  goCusModulesCount: number;
  includesSettings: boolean;
}

export interface BackupImportResult {
  subscriptionsImported: number;
  customRulesImported: number;
  goLanProfilesImported: number;
  goCusModulesImported: number;
  settingsRestored: boolean;
  needsCoreRestart: boolean;
}

export const exportEncryptedBackup = (
  passphrase: string,
  sections: BackupSections,
) => invoke<BackupExportResult>("export_encrypted_backup", { passphrase, sections });

export const inspectEncryptedBackup = (content: string, passphrase: string) =>
  invoke<BackupInspectResult>("inspect_encrypted_backup", { content, passphrase });

export const importEncryptedBackup = (
  content: string,
  passphrase: string,
  mode: "merge" | "replace",
  sections: BackupSections,
) =>
  invoke<BackupImportResult>("import_encrypted_backup", {
    content,
    passphrase,
    mode,
    sections,
  });

// ==================== Pro / 买断云端自动备份与跨设备同步 ====================

export interface CloudBackupMeta {
  revision: number;
  sizeBytes: number;
  appVersion: string;
  deviceName: string;
  platform: string;
  subsCount: number;
  rulesCount: number;
  golanCount: number;
  gocusCount: number;
  updatedAt: string;
}

export interface CloudBackupStatus {
  eligible: boolean;
  plan?: string | null;
  alpha: boolean;
  syncAvailable: boolean;
  policyEnabled: boolean;
  autoSync: boolean;
  lastLocalSyncAt: number;
  exists: boolean;
  cloud?: CloudBackupMeta | null;
}

export interface CloudPushResult {
  unchanged: boolean;
  revision: number;
  sizeBytes: number;
  updatedAt: string;
  subsCount: number;
  rulesCount: number;
  golanCount: number;
  gocusCount: number;
}

export const getCloudBackupStatus = () =>
  invoke<CloudBackupStatus>("get_cloud_backup_status");

export const setCloudBackupAutoSync = (enabled: boolean) =>
  invoke<boolean>("set_cloud_backup_auto_sync", { enabled });

export const pushCloudBackupNow = (sections: BackupSections) =>
  invoke<CloudPushResult>("push_cloud_backup_now", { sections });

export const restoreCloudBackup = (
  mode: "merge" | "replace",
  sections: BackupSections,
) =>
  invoke<BackupImportResult>("restore_cloud_backup", { mode, sections });

export const deleteCloudBackup = () =>
  invoke<void>("delete_cloud_backup");

// ==================== 移动端系统级快捷入口 ====================

export const takePendingQuickAction = () =>
  invoke<string | null>("take_pending_quick_action");
