/** macOS / 桌面端商业界面与工作区词条 */
const zh: Record<string, string> = {
  // ---- 桌面分组导航 ----
  "nav.group.overview": "概览",
  "nav.group.network": "代理网络",
  "nav.group.engines": "Pro 引擎",
  "nav.group.system": "观测与系统",
  "nav.nodes": "节点与策略",
  "nav.connections": "实时连接",
  "nav.rules": "分流规则",
  "nav.logs": "运行日志",
  "nav.systemSettings": "系统设置",

  // ---- macOS TUN 权限服务卡片 ----
  "desktop.tunHelper.title": "macOS TUN 权限服务",
  "desktop.tunHelper.ready": "服务已授权运行",
  "desktop.tunHelper.elevated": "管理员模式运行中",
  "desktop.tunHelper.outdated": "需要更新权限组件",
  "desktop.tunHelper.notInstalled": "尚未授权",
  "desktop.tunHelper.descReady":
    "后台特权守护进程已就绪（v{ver}），日常启停与模式切换无需重复输入密码。",
  "desktop.tunHelper.descNeedAuth":
    "首次启用 TUN 时将弹出一次 macOS 管理员密码或触控 ID 授权，安装轻量级后台服务。",
  "desktop.tunHelper.descOutdated":
    "检测到应用内核版本已更新，请重新授权同步权限服务组件。",
  "desktop.tunHelper.install": "立即授权安装",
  "desktop.tunHelper.repair": "修复重装",
  "desktop.tunHelper.uninstall": "卸载服务",
  "desktop.tunHelper.installedToast": "macOS TUN 权限服务已就绪",
  "desktop.tunHelper.uninstalledToast":
    "已卸载 macOS TUN 权限服务并切回系统代理",

  // ---- 桌面 Bento 仪表盘 ----
  "desktop.dashboard.quickSpeedtest": "一键测速",
  "desktop.dashboard.switchNode": "换节点",
  "desktop.dashboard.inboundCard": "接入与本地入站",
  "desktop.dashboard.sessionCard": "会话与分流",
  "desktop.dashboard.localProxy": "混合入站",
  "desktop.dashboard.lanShare": "局域网共享",
  "desktop.dashboard.activeConns": "活跃连接",
  "desktop.dashboard.openConsole": "进入控制台",
  "desktop.dashboard.manageProfiles": "管理档案",
  "desktop.dashboard.manageModules": "管理模块",
  "desktop.dashboard.handshake": "握手唤醒",
  "desktop.dashboard.handshakeSent": "已触发 Go Lan 隧道握手",
  "desktop.dashboard.unlockedPlatforms": "已验证解锁",
  "desktop.dashboard.noUnlockedYet": "开启 Go Aim 或重测查看 7 大平台解锁",
  "desktop.dashboard.switchToTun": "切至 TUN",
  "desktop.dashboard.switchToSysProxy": "切至系统代理",
  "desktop.dashboard.fixAuth": "前往权限设置",
  "desktop.dashboard.goSub": "前往订阅管理",

  // ---- 桌面 Go Aim 独立控制台 ----
  "desktop.aim.consoleSubtitle":
    "双阶段七平台真隧道解锁探测 · 自动优选并锁定最低延迟解锁节点",
  "desktop.aim.matrixTitle": "七平台实时解锁总览",
  "desktop.aim.verifiedNodes": "{count} 个节点已验证",
  "desktop.aim.eventLogTitle": "实时探测事件流",
  "desktop.aim.noEvents":
    "开启 Go Aim 或点击「立即全量探测」查看实时解锁判定过程",
  "desktop.aim.startProbe": "立即全量探测",
  "desktop.aim.pinnedNode": "当前锁定节点",
  "desktop.aim.clearPin": "解除手动锁定",
  "desktop.aim.autoPicking": "自动择优生效中",
  "desktop.aim.filterAll": "全部平台",
  "desktop.aim.nodeRankTitle": "节点解锁评分榜",
  "desktop.aim.noRatedNodes": "暂无已评级节点，请启动内核后执行一次全量探测",

  // ---- 桌面 Go Lan / 运行日志 / 节点工作区 ----
  "desktop.goLan.pageSubtitle":
    "多路内网档案 · WireGuard 直连与无公网 IP 智能穿透工作区",
  "desktop.logs.pageSubtitle":
    "全模块实时增量日志 · 支持分类过滤、关键词检索与一键诊断导出",
  "desktop.logs.searchPlaceholder": "搜索域名、节点、错误码或关键词…",
  "desktop.proxies.detailEmpty": "点击任意节点查看 7 平台解锁详情与导出报告",
  "desktop.proxies.exportReport": "导出节点报告",
  "desktop.proxies.allProtocols": "全部协议",
  "desktop.proxies.unlockFilter": "解锁筛选",
};

const en: Record<string, string> = {
  // ---- Desktop grouped nav ----
  "nav.group.overview": "Overview",
  "nav.group.network": "Proxy Network",
  "nav.group.engines": "Pro Engines",
  "nav.group.system": "Observability & System",
  "nav.nodes": "Nodes & Policy",
  "nav.connections": "Connections",
  "nav.rules": "Routing Rules",
  "nav.logs": "Runtime Logs",
  "nav.systemSettings": "Settings",

  // ---- macOS TUN privilege service card ----
  "desktop.tunHelper.title": "macOS TUN Privilege Service",
  "desktop.tunHelper.ready": "Authorized & Ready",
  "desktop.tunHelper.elevated": "Running Elevated",
  "desktop.tunHelper.outdated": "Update Required",
  "desktop.tunHelper.notInstalled": "Not Authorized",
  "desktop.tunHelper.descReady":
    "Privileged LaunchDaemon ready (v{ver}). No password prompt needed for daily starts or switches.",
  "desktop.tunHelper.descNeedAuth":
    "First TUN start prompts once for macOS administrator password or Touch ID to install the lightweight helper.",
  "desktop.tunHelper.descOutdated":
    "Bundled kernel changed; re-authorize once to sync the privilege helper.",
  "desktop.tunHelper.install": "Authorize & Install",
  "desktop.tunHelper.repair": "Repair / Reinstall",
  "desktop.tunHelper.uninstall": "Uninstall Service",
  "desktop.tunHelper.installedToast": "macOS TUN privilege service is ready",
  "desktop.tunHelper.uninstalledToast":
    "macOS TUN privilege service removed and reverted to System Proxy",

  // ---- Desktop Bento Dashboard ----
  "desktop.dashboard.quickSpeedtest": "Speedtest",
  "desktop.dashboard.switchNode": "Switch",
  "desktop.dashboard.inboundCard": "Inbound & Local Proxy",
  "desktop.dashboard.sessionCard": "Session & Routing",
  "desktop.dashboard.localProxy": "Mixed Port",
  "desktop.dashboard.lanShare": "LAN Share",
  "desktop.dashboard.activeConns": "Active Conns",
  "desktop.dashboard.openConsole": "Open Console",
  "desktop.dashboard.manageProfiles": "Manage Profiles",
  "desktop.dashboard.manageModules": "Manage Modules",
  "desktop.dashboard.handshake": "Wake Tunnel",
  "desktop.dashboard.handshakeSent": "Go Lan tunnel handshake triggered",
  "desktop.dashboard.unlockedPlatforms": "Verified Unlocks",
  "desktop.dashboard.noUnlockedYet":
    "Enable Go Aim or probe to verify 7 AI & media platforms",
  "desktop.dashboard.switchToTun": "Use TUN",
  "desktop.dashboard.switchToSysProxy": "Use Sys Proxy",
  "desktop.dashboard.fixAuth": "Open Privilege Settings",
  "desktop.dashboard.goSub": "Manage Subscriptions",

  // ---- Desktop Go Aim Console ----
  "desktop.aim.consoleSubtitle":
    "Two-stage real-tunnel 7-platform unlock probing · auto-locks lowest-latency node",
  "desktop.aim.matrixTitle": "7-Platform Unlock Matrix",
  "desktop.aim.verifiedNodes": "{count} verified nodes",
  "desktop.aim.eventLogTitle": "Live Probe Event Stream",
  "desktop.aim.noEvents":
    "Enable Go Aim or click Probe All to inspect real-time unlock verdicts",
  "desktop.aim.startProbe": "Probe All Nodes",
  "desktop.aim.pinnedNode": "Active Locked Node",
  "desktop.aim.clearPin": "Clear Manual Pin",
  "desktop.aim.autoPicking": "Auto-optimization active",
  "desktop.aim.filterAll": "All Platforms",
  "desktop.aim.nodeRankTitle": "Unlocked Node Rankings",
  "desktop.aim.noRatedNodes":
    "No rated nodes yet — start the kernel and run a full probe",

  // ---- Desktop Go Lan / Logs / Proxies workspace ----
  "desktop.goLan.pageSubtitle":
    "Multi-profile intranet · WireGuard & zero-public-IP smart traversal workspace",
  "desktop.logs.pageSubtitle":
    "Live categorized logs · module filters, keyword search & one-click diagnostics export",
  "desktop.logs.searchPlaceholder":
    "Filter by domain, node, error code or keyword…",
  "desktop.proxies.detailEmpty":
    "Select any node to inspect 7-platform unlock verdicts & export report",
  "desktop.proxies.exportReport": "Export Report",
  "desktop.proxies.allProtocols": "All Protocols",
  "desktop.proxies.unlockFilter": "Unlock",
};

export default { zh, en };
