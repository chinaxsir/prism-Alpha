/** 仪表盘词条 */
const zh: Record<string, string> = {
  "dashboard.title": "仪表盘",
  "dashboard.pickerTitle": "选择节点",
  "dashboard.noSelection": "未选择",
  "dashboard.pickerSwitched": "已切换节点：{name}",
  "dashboard.pickerPreselected": "已预选节点：{name}（内核启动后生效）",
  "dashboard.pickerFailed": "切换节点失败：{error}",
  "dashboard.runModeLabel": "运行模式 · {mode}",
  "dashboard.errorTitle": "操作失败",
  "dashboard.vpnPermissionTitle": "需要启用 VPN 配置权限",
  "dashboard.vpnPermissionBody":
    "首次连接需要系统授权添加 VPN 配置。请再次点击「启动」，并在系统弹窗中选择「允许」以开启网络加速。",
  "dashboard.proBannerDesc":
    "激活授权解锁 AI/流媒体智选、回家内网直通与脚本覆写引擎",
  "dashboard.proEngines": "Pro 智联引擎",
  "dashboard.aim.locked": "已锁定: {node} · 已评级解锁 {count} 个节点",
  "dashboard.aim.pinned": "已指定: {node}（手动锁定）",
  "dashboard.aim.restoreAuto": "恢复自动",
  "dashboard.aim.idle": "自动优选解锁 ChatGPT / Claude / Netflix 的最低延迟节点",
  "dashboard.aim.probing": "探测中",
  "dashboard.aim.progress": "🎯 正在检测: {done}/{total} ({percent}%) · 已解锁 {unlocked} 个",
  "dashboard.aim.rated": "已锁定: {node} · 已评级 {rated}/{total} 个节点",
  "dashboard.aim.retest": "重测",
  "dashboard.aim.retestFailed": "重测失败：{error}",
  "dashboard.lan.managed": "智能组网",
  "dashboard.lan.manual": "WireGuard",
  "dashboard.lan.configured": "{mode} · 内网 {cidrs}",
  "dashboard.lan.profiles": "已启用: {profiles}",
  "dashboard.lan.directBadge": "局域网直连",
  "dashboard.lan.unset": "未配置回家网络 · 点击右侧配置",
  "dashboard.cus.enabled": "已启用 {modules} 个模块 · {rewrites} 改写 / {scripts} 脚本",
  "dashboard.cus.unset": "未配置模块 · 点击右侧导入",
  "dashboard.lan.configureFirst":
    "请先配置 Go Lan 回家网络参数并保存后，再启用该功能",
  "dashboard.cus.configureFirst": "请先添加或导入至少一个 Go Cus 模块后再启用",
  // 【v0.4.17】速率表峰值/量程与 Pro 引擎短状态
  "dashboard.peak": "峰值",
  "dashboard.scale": "量程",
  "engine.status.standby": "待机中",
  "engine.status.active": "已启用",
  "engine.status.probing": "探测中 {done}/{total}",
  "engine.status.optimized": "已优选 · {count} 节点",
  "dashboard.aim.probingDetail": "正在检测: {node} · 已完成 {percent}%",
};

const en: Record<string, string> = {
  "dashboard.title": "Dashboard",
  "dashboard.pickerTitle": "Select Node",
  "dashboard.noSelection": "Not selected",
  "dashboard.pickerSwitched": "Switched to {name}",
  "dashboard.pickerPreselected": "Preselected {name} (applies after kernel starts)",
  "dashboard.pickerFailed": "Failed to switch node: {error}",
  "dashboard.runModeLabel": "Mode · {mode}",
  "dashboard.errorTitle": "Operation Failed",
  "dashboard.vpnPermissionTitle": "VPN Configuration Permission Required",
  "dashboard.vpnPermissionBody":
    "System authorization is required to add a VPN configuration on first use. Please tap 'Start' again and select 'Allow' in the system prompt.",
  "dashboard.proBannerDesc":
    "Activate to unlock Go Aim, Go Lan home network and the Go Cus rewrite engine",
  "dashboard.proEngines": "Pro Engines",
  "dashboard.aim.locked": "Locked: {node} · {count} nodes rated & unlocked",
  "dashboard.aim.pinned": "Pinned: {node} (manual lock)",
  "dashboard.aim.restoreAuto": "Auto",
  "dashboard.aim.idle":
    "Auto-picks the lowest-latency node unlocking ChatGPT / Claude / Netflix",
  "dashboard.aim.probing": "Probing",
  "dashboard.aim.progress": "🎯 Probing: {done}/{total} ({percent}%) · {unlocked} unlocked",
  "dashboard.aim.rated": "Locked: {node} · {rated}/{total} nodes rated",
  "dashboard.aim.retest": "Retest",
  "dashboard.aim.retestFailed": "Retest failed: {error}",
  "dashboard.lan.managed": "Smart Mesh",
  "dashboard.lan.manual": "WireGuard",
  "dashboard.lan.configured": "{mode} · LAN {cidrs}",
  "dashboard.lan.profiles": "Enabled: {profiles}",
  "dashboard.lan.directBadge": "LAN direct",
  "dashboard.lan.unset": "Home network not configured · tap Configure",
  "dashboard.cus.enabled": "{modules} modules enabled · {rewrites} rewrites / {scripts} scripts",
  "dashboard.cus.unset": "No modules configured · tap Import",
  "dashboard.lan.configureFirst":
    "Please configure and save Go Lan home network parameters before enabling",
  "dashboard.cus.configureFirst":
    "Add or import at least one Go Cus module before enabling",
  // 【v0.4.17】rate table peak/scale & Pro engine short status
  "dashboard.peak": "Peak",
  "dashboard.scale": "Scale",
  "engine.status.standby": "Standby",
  "engine.status.active": "Enabled",
  "engine.status.probing": "Probing {done}/{total}",
  "engine.status.optimized": "Optimized · {count} nodes",
  "dashboard.aim.probingDetail": "Probing: {node} · {percent}%",
};

export default { zh, en };
