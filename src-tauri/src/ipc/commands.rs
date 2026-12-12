//! Tauri commands，供前端通过 invoke() 调用

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::core::kernel::{
    KernelApi, KernelConfig, KernelHandle, check_config, generate_secret, probe_version,
    sanitize_kernel_error,
};
use crate::core::license::EntitlementStatus;
use crate::core::state::{
    AppState, CoreStatus, OutboundMode, RunMode, UserSettings, pick_api_addr,
    should_auto_select_node,
};

// 【v0.4.25 任务3.1】面向用户的业务错误码：附加在原始中文文案之后
// （保留前端 toast 依赖的原文与 `rate_limited:` 前缀，只追加稳定标识）。
pub const ERR_VPN_PERMISSION_DENIED: &str = "ERR_VPN_PERMISSION_DENIED";
pub const ERR_NO_SUBSCRIPTION: &str = "ERR_NO_SUBSCRIPTION";
pub const ERR_NO_VALID_NODES: &str = "ERR_NO_VALID_NODES";
pub const ERR_KERNEL_START_TRANSIENT: &str = "ERR_KERNEL_START_TRANSIENT";

/// 返回前端前的错误文本统一脱敏（抹除内核商标字样）
fn sanitize_err(msg: &str) -> String {
    sanitize_kernel_error(msg)
}

/// 【v0.4.25 任务3.1】命令失败时把完整（脱敏）详情落入 Kernel 日志。
/// 前端仍只收到 `sanitize_err` 后的简短文案，便于用户排障与服务端诊断。
fn log_cmd_error(context: &str, raw: impl AsRef<str>) {
    let detail = crate::core::logger::sanitize_error_detail(raw.as_ref());
    crate::core::logger::error(
        crate::core::logger::MOD_KERNEL,
        format!("{context}: {detail}"),
    );
}

/// 【v0.4.25 任务3.1】在原始中文文案末尾追加业务错误码（幂等）。
fn with_code(msg: impl Into<String>, code: &str) -> String {
    let mut msg = msg.into();
    if !msg.contains(code) {
        msg.push_str(&format!(" [{code}]"));
    }
    msg
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GoLanRelaySummaryDto {
    pub used_bytes: u64,
    pub quota_bytes: u64,
    pub effective_rate_mbps: f64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreStatusDto {
    pub status: CoreStatus,
    pub mode: RunMode,
    pub uptime_secs: u64,
    /// 连接起始 Unix 毫秒时间戳（IPA-12）：前端亮屏 0ms 差值渲染的时钟基准；
    /// 未运行时为 null（前端回退由 uptimeSecs 推导）
    pub started_at_ms: Option<u64>,
    /// 主选择组（route.final 链上最深的 selector；内核未运行时为 None）
    pub main_selector: Option<String>,
    /// 出站模式（规则/全局/直连；Dashboard/Proxies 快捷切换条数据源）
    pub outbound_mode: OutboundMode,
    /// 【APP47 任务1.2】持久化的选中节点名（settings.selected_node）。
    /// 内核未运行时 Dashboard「当前节点」卡也展示上次选中的真实节点名，
    /// 不再显示「—」死状态。
    pub selected_node: Option<String>,
    /// 【APP54 任务1】是否有任一启用 Go Lan 档案处于「⚡ 局域网直连」状态
    pub go_lan_any_direct: bool,
    /// 【APP54 任务1】档案 id → 是否直连（Dashboard/设置页副标题数据源）
    pub go_lan_profile_direct_map: std::collections::HashMap<String, bool>,
    /// 无公网穿透实时路径映射（档案 id/名称 → direct_lan/direct_public/p2p_ipv6/p2p_udp/relay_udp/relay_tcp/connecting/idle）
    pub go_lan_profile_transport_map: std::collections::HashMap<String, String>,
    /// 聚合后的 Go Lan 密文中继月度配额摘要（存在托管中继档案时非空）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub go_lan_relay_quota: Option<GoLanRelaySummaryDto>,
    /// 【APP54 任务4】全量测速进度
    pub delay_progress: crate::core::state::ProbeProgress,
    /// 【APP54 任务4】Go AIM 探测进度
    pub aim_progress: crate::core::state::ProbeProgress,
}

/// 内核信息（设置页 / 下载向导用）
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelInfoDto {
    pub exists: bool,
    pub path: Option<String>,
    pub version: Option<String>,
}

#[tauri::command]
pub async fn start_core(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    start_core_inner(&app, state.inner()).await
}

/// 启动内核的实际实现（Tauri 命令与「升级后自动重建隧道」共用）
async fn start_core_inner(app: &AppHandle, state: &AppState) -> Result<(), String> {
    // APP 远程管控（APP-4 任务2）：管控优先级最高——被管控的设备禁止启动内核
    if let Some(block) = state.control_block.read().clone() {
        return Err(block.message);
    }
    // 【APP43 任务2.2】重开 APP 场景：系统 VPN 隧道其实仍在运行（状态栏有
    // VPN 图标），用户再点「启动」时绝不重复冷启动报冲突——直接认领并返回成功。
    // 若本会话已由用户正常执行过 stop_core，说明无后台孤儿隧道，直接跳过免去冗余读盘与端口探活。
    let skip_reattach = state
        .clean_stop_in_session
        .swap(false, std::sync::atomic::Ordering::Relaxed);
    if !skip_reattach
        && *state.status.read() == CoreStatus::Stopped
        && crate::core::kernel::sync_or_recover_running_vpn(app, state).await
    {
        // 【APP48 任务3】系统隧道其实仍在运行 → 登记本地代理供授权容灾使用
        crate::core::license::set_local_mixed_port(state.settings.read().mixed_port);
        return Ok(());
    }
    // 【APP33 任务3.1】启动前纠偏 selected_node：若残留「剩余流量」等假
    // 节点，立即替换为真实节点并落盘，避免仪表盘与内核默认节点不一致。
    ensure_valid_selected_node(state);
    // 【APP52 任务4】[节点识别] 阶段一：启动前确认选中节点与主选择组，
    // 后续 [握手阶段]/[连接成功]/[流量开始转发] 均围绕该节点记录。
    {
        let node = state
            .settings
            .read()
            .selected_node
            .clone()
            .unwrap_or_else(|| "自动（等待测速）".into());
        let group = state
            .main_selector
            .read()
            .clone()
            .unwrap_or_else(|| "Proxy".into());
        crate::core::logger::info(
            crate::core::logger::MOD_NODE,
            &format!(
                "{} 选中节点「{node}」，主选择组「{group}」",
                crate::core::logger::PHASE_NODE_IDENT
            ),
        );
    }
    // 幂等：启动含下载内核/构建配置等长耗时步骤，期间重复点击或前端自动
    // 重试会再次进入本函数。只有一个调用完成 Stopped/Error -> Starting，
    // 其余若已在 Starting（启动进行中）或 Running（已启动）直接成功返回，
    // 避免抛出 "invalid state transition: Starting -> Starting"
    if let Err(e) = state.transition(CoreStatus::Starting) {
        let current = *state.status.read();
        if matches!(current, CoreStatus::Starting | CoreStatus::Running) {
            return Ok(());
        }
        log_cmd_error("内核状态切换失败（Starting）", e.to_string());
        return Err(sanitize_err(&e.to_string()));
    }

    // 【APP57 任务2】新会话启动：清零上一会话的全部分析统计并通知前端从 0 展示
    state.reset_analytics_session();
    let _ = app.emit(
        "analytics://reset",
        serde_json::json!({ "reason": "start" }),
    );

    // 启动失败时统一回滚，避免半成品状态（do_start 内部已在精确失败点写入 log_cmd_error，此处不再重复记录同条错误）
    if let Err(e) = do_start(app, state).await {
        let _ = do_stop(state).await;
        let _ = state.transition(CoreStatus::Error);
        return Err(e);
    }

    *state.started_at.write() = Some(std::time::Instant::now());
    state.transition(CoreStatus::Running).map_err(|e| {
        log_cmd_error("内核状态切换失败（Running）", e.to_string());
        sanitize_err(&e.to_string())
    })?;
    sync_mobile_quick_state(state, true);
    // 【APP52 任务4】[连接成功] 阶段三：内核已 Running，开始接管流量
    {
        let node = state
            .settings
            .read()
            .selected_node
            .clone()
            .unwrap_or_else(|| "自动".into());
        crate::core::logger::info(
            crate::core::logger::MOD_NODE,
            &format!(
                "{} 内核已运行，当前节点「{node}」开始接管流量",
                crate::core::logger::PHASE_CONNECTED
            ),
        );
    }
    // 【APP48 任务3】内核运行中：授权请求优先借道本地混合代理穿透阻断
    crate::core::license::set_local_mixed_port(state.settings.read().mixed_port);

    // 启动后的最优节点选择与死节点即刻恢复统一由 apply_prepared →
    // spawn_post_start_node_optimization 调度（全平台单轨，避免重复测速）。
    // 【APP6 任务2】iOS 上 VPN 运行在独立 PrismVPN 扩展进程，此前启动后
    // 从不执行首次内网握手激活；这里无论平台统一在启动成功后对开启的
    // Go Lan 触发一次 WireGuard 握手（发包即握手，wg-easy 立即显示在线）
    {
        crate::core::logger::info(
            crate::core::logger::MOD_KERNEL,
            &format!("VPN 内核启动成功（模式切换至 {:?}）", state.mode.read()),
        );
        let lan = state.go_lan.read().clone();
        if lan.enabled && crate::core::go_lan::is_configured(&lan) {
            crate::core::logger::info(
                crate::core::logger::MOD_GO_LAN,
                "VPN 启动完成，自动触发 go-lan-* 隧道首次握手",
            );
            spawn_go_lan_warmup(
                state.api_addr.read().clone(),
                state.api_secret.read().clone(),
                &lan,
            );
        }
    }
    Ok(())
}

/// 覆盖升级后自动重建隧道（APP-5 任务2，仅 iOS 由 lib.rs setup 调用）。
/// 升级前隧道在使用中且旧扩展已被清理时，用户无需手动点「连接」。
pub async fn auto_start_after_upgrade(app: AppHandle, state: &AppState) -> Result<(), String> {
    start_core_inner(&app, state).await
}

/// 启动准备结果：校验通过但尚未停机/启动（restart 时先产出它再做静态校验）
struct PreparedStart {
    work_dir: std::path::PathBuf,
    api_addr: String,
    api_secret: String,
    built: crate::core::config_builder::BuiltConfig,
    built_mode: OutboundMode,
    binary_path: std::path::PathBuf,
    use_macos_tun_helper: bool,
}

/// 启动前的全部准备与校验（不提权变更、不写内核状态）：
/// 提权预检 → 工作目录 → 订阅 profile → 内核二进制 → 端口预检 → 构建配置
async fn prepare_start(app: &AppHandle, state: &AppState) -> Result<PreparedStart, String> {
    let mode = *state.mode.read();
    let settings = state.settings.read().clone();
    let pro_unlocked = state.is_pro_active();

    // 桌面端 TUN 属于 Pro 专属：必须在提权预检之前完成非 Pro 降级，
    // 否则 Pro 过期/解绑后处于 TUN 模式的普通权限桌面用户会被误拦「需要管理员/root 权限」，
    // 而不是自动降级为系统代理继续正常启动。
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    let (mode, settings) = if !pro_unlocked && mode == RunMode::Tun {
        tracing::info!("未激活 Pro，桌面端运行模式由 Tun 自动降级为 SystemProxy");
        *state.mode.write() = RunMode::SystemProxy;
        let mut downgraded = settings;
        downgraded.mode = RunMode::SystemProxy;
        if let Err(e) = state.save_settings(downgraded.clone()) {
            tracing::warn!("持久化降级后的运行模式失败: {e}");
        }
        (RunMode::SystemProxy, downgraded)
    } else {
        (mode, settings)
    };

    // 提权/授权预检：
    // - 桌面 TUN 模式：非管理员/root 时 tun inbound 必然失败，提前报错
    // - 移动端：系统 VPN 授权（Android VpnService.prepare）。
    //   未授权时返回 false，前端提示用户在系统弹窗中允许后重试
    //   （IPA-12 2.3：ensurePermission 内部经 runOnUiThread 弹窗 + latch
    //   阻塞等待最长 60s，必须放 spawn_blocking，防止卡死 Tokio worker）
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        let granted = tauri::async_runtime::spawn_blocking(crate::platform::ensure_vpn_permission)
            .await
            .map_err(|e| {
                let msg = format!("VPN 授权检查任务异常退出: {e}");
                log_cmd_error("VPN 授权检查任务异常", &msg);
                msg
            })?
            .map_err(|e| {
                log_cmd_error("VPN 授权检查失败", e.to_string());
                sanitize_err(&e.to_string())
            })?;
        if !granted {
            let msg = "需要系统 VPN 授权：请在弹出的系统对话框中点击「允许」，然后再次点击启动";
            log_cmd_error("VPN 授权被拒绝", msg);
            return Err(with_code(msg, ERR_VPN_PERMISSION_DENIED));
        }
    }
    // macOS 桌面端通过一次授权的 root LaunchDaemon 特权助手承载 TUN（在订阅/配置校验后按需拉起），
    // 非 macOS 桌面端仍要求以管理员/root 身份运行。
    #[cfg(not(any(target_os = "ios", target_os = "android", target_os = "macos")))]
    if mode == RunMode::Tun && !crate::platform::has_elevated_privilege() {
        let msg = "TUN 模式需要管理员/root 权限：请完全退出 Prism 后以管理员身份重新运行（Linux 使用 sudo）";
        log_cmd_error("TUN 权限拒绝", msg);
        return Err(with_code(msg, ERR_VPN_PERMISSION_DENIED));
    }

    let work_dir = state.work_dir();
    std::fs::create_dir_all(&work_dir).map_err(|e| {
        let msg = format!("创建内核工作目录失败: {}", e);
        log_cmd_error("创建内核工作目录失败", &msg);
        msg
    })?;

    // 读取全部启用订阅的 profile（多订阅模型；旧版单 profile.yaml 自动兼容）
    let mut profiles = load_enabled_profiles(state);
    if profiles.is_empty() {
        // 空缓存兜底（ipa-8）：启用订阅存在但内容未拉取成功（云同步对账
        // 时网络抖动只建了保底记录）→ 启动前自动补拉一次，避免用户必须
        // 先去订阅页手动更新。仅在非运行态执行：restart_core 期间内核
        // 仍在运行，refresh_subscription 会再次触发重启造成递归
        if *state.status.read() != CoreStatus::Running {
            let records = crate::core::store::load_subscriptions(&state.data_dir);
            let mut fetched_any = false;
            for r in records.iter().filter(|r| r.enabled) {
                let path = crate::core::store::profile_path(&state.data_dir, &r.url);
                if !path.exists() {
                    tracing::info!("启动前自动补拉缺失缓存的订阅：{}", r.url);
                    // Box::pin 打断 prepare_start → refresh_subscription →
                    // restart_core → prepare_start 的静态递归环（运行时已有
                    // status != Running 守卫，实际不会递归执行）
                    match Box::pin(refresh_subscription(app, state, &r.url)).await {
                        Ok(()) => fetched_any = true,
                        Err(e) => tracing::warn!("启动前补拉失败（继续启动流程）：{e}"),
                    }
                }
            }
            if fetched_any {
                profiles = load_enabled_profiles(state);
            }
        }
    }
    if profiles.is_empty() {
        let has_records = !crate::core::store::load_subscriptions(&state.data_dir).is_empty();
        let msg = if has_records {
            "订阅内容缺失（本地缓存不存在）：请在「订阅」页点击更新，成功后再启动内核"
        } else {
            "尚未导入订阅：请先在「订阅」页添加订阅"
        };
        log_cmd_error("启动前置检查失败（无可用订阅）", msg);
        return Err(with_code(msg, ERR_NO_SUBSCRIPTION));
    }

    // 内核必须随安装包分发，任何平台都不运行时联网下载：
    // - 桌面：Tauri sidecar（bundle.externalBin）
    // - iOS/Android：c-archive 静态链接进主程序（ios-kernel，无二进制路径）
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    let binary_path = resolve_kernel_path(&work_dir).map_err(|e| {
        let msg = "内核文件缺失（Prism 不会联网下载内核）：请重新安装 Prism；若被安全软件删除或隔离，请恢复后重试";
        log_cmd_error("解析内核二进制失败", format!("{msg} ({e})"));
        msg
    })?;
    #[cfg(any(target_os = "ios", target_os = "android"))]
    let binary_path = std::path::PathBuf::new();

    // 端口预检，避免与本机其他代理内核冲突。
    // 移动端 mixed 入站由扩展/进程内接管，无需桌面级端口冲突预检；
    // 桌面端热重启（restart_core）期间旧内核尚未停机仍持有原 mixed_port，
    // 若目标端口正是本进程当前运行的 mixed-in 端口则放行，避免自咬报错。
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        let own_running_port: Option<u16> = state
            .kernel_handle
            .read()
            .as_ref()
            .and_then(|h| h.config.runtime_config.get("inbounds"))
            .and_then(|v| v.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|i| i.get("tag").and_then(|t| t.as_str()) == Some("mixed-in"))
            })
            .and_then(|i| i.get("listen_port"))
            .and_then(|p| p.as_u64())
            .map(|p| p as u16);

        if own_running_port != Some(settings.mixed_port) {
            let listen_host = if settings.allow_lan {
                "0.0.0.0"
            } else {
                "127.0.0.1"
            };
            if !crate::core::state::is_port_free(listen_host, settings.mixed_port) {
                let msg = format!(
                    "混合端口 {} 已被占用，请在“设置”中更换端口后重试",
                    settings.mixed_port
                );
                log_cmd_error("混合端口预检失败", &msg);
                return Err(msg);
            }
        }
    }

    // clash_api 动态选址/密钥；仅在本地持有，apply_prepared 时才写入状态
    let api_addr = pick_api_addr();
    let api_secret = generate_secret();

    // 配置构建：自定义规则 + Clash YAML（多订阅合并）→ sing-box runtime JSON
    // Go Lan / Go Cus / 自定义规则仅在授权激活时生效（未激活传入空配置 = 完全关闭）
    let custom_rules = if pro_unlocked {
        crate::core::store::load_custom_rules(&state.data_dir)
    } else {
        Vec::new()
    };
    let (go_lan_cfg, go_cus_cfg) = if pro_unlocked {
        (state.go_lan.read().clone(), state.go_cus.read().clone())
    } else {
        (Default::default(), Default::default())
    };
    // 桌面端：在生成 sing-box 配置前先拉起/对齐无公网穿透本地回环桥，拿到真实绑定端口
    // （失败仅告警，绝不阻断主代理内核启动）
    if pro_unlocked {
        let dev_id = crate::core::license::device_id(&state.data_dir).unwrap_or_default();
        let lic_key = crate::core::license::cached_credentials(&state.data_dir)
            .map(|(lic, _)| lic)
            .unwrap_or_default();
        if let Err(e) =
            crate::core::go_lan_p2p::reconcile_desktop_tunnels(&go_lan_cfg, &dev_id, &lic_key).await
        {
            crate::core::logger::warn(
                crate::core::logger::MOD_GO_LAN,
                &format!("无公网穿透桥接初始化失败（不影响主代理启动）: {e}"),
            );
        }
    } else {
        crate::core::go_lan_p2p::stop_all_tunnels();
    }
    // 启动/重启前若历史缓存已确认默认节点死亡（delay == 0）或缺失，优先以缓存中
    // 确认存活的最优节点作为初始 Proxy.default，避免内核启动瞬间直撞死节点报错。
    let mut build_settings = settings.clone();
    {
        let metrics = state.node_metrics.read();
        if let Some(alive_default) = crate::core::state::pick_initial_alive_default(
            &settings,
            &metrics.delays,
            metrics.aim_best_node.as_deref(),
            pro_unlocked && settings.go_aim_enabled,
        ) {
            tracing::info!(
                "启动预选：原默认节点 {:?} 缺失或历史测速不可用，初始路由切换至缓存存活节点「{alive_default}」",
                settings.selected_node
            );
            build_settings.selected_node = Some(alive_default);
        }
    }
    let built = crate::core::config_builder::build(
        &profiles,
        &custom_rules,
        mode,
        &build_settings,
        &state.data_dir,
        &work_dir,
        &api_addr,
        &api_secret,
        &go_lan_cfg,
        &go_cus_cfg,
    )
    .map_err(|e| {
        log_cmd_error("构建内核配置失败", e.to_string());
        sanitize_err(&e.to_string())
    })?;

    // 【APP43 任务2】构建后校验是否存在至少一个「真实叶子节点」：
    // 排除 direct/reject/block/dns/go-lan-* 内置/系统标签；订阅里全是
    // info/ad 假节点（"剩余流量 100GB"、"节点名称 | 机场"）或机场占位
    // 127.0.0.1 时，内核虽能启动但无节点可连——直接给用户明确友好提示，
    // 不让他看到仪表盘一堆 0ms 或空白。
    {
        let real_count = built
            .config
            .get("outbounds")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter(|o| {
                        let Some(tag) = o.get("tag").and_then(|v| v.as_str()) else {
                            return false;
                        };
                        let Some(otype) = o.get("type").and_then(|v| v.as_str()) else {
                            return false;
                        };
                        if matches!(
                            otype,
                            "direct" | "block" | "dns" | "oracle" | "selector" | "urltest"
                        ) {
                            return false;
                        }
                        if tag.starts_with("go-lan")
                            || tag == crate::core::go_cus::SIDECAR_TAG
                            || tag.starts_with("GO-AIM-PROBE-")
                        {
                            return false;
                        }
                        // 系统 DNS / 内置控制器出站
                        if tag.starts_with("dns-")
                            || tag == "dns-local"
                            || tag == "dns-remote"
                            || tag == "dns-direct"
                            || tag.starts_with("ctrl-")
                        {
                            return false;
                        }
                        true
                    })
                    .count()
            })
            .unwrap_or(0);
        if real_count == 0 {
            let msg = "当前订阅未解析到任何可连接的实际节点：可能是机场面板限流、订阅链接已失效，或返回了机场公告页。请在「订阅」页点击更新，成功后再启动内核。";
            log_cmd_error("配置校验失败（无有效节点）", msg);
            return Err(with_code(msg, ERR_NO_VALID_NODES));
        }
    }
    for warning in &built.warnings {
        tracing::warn!("config builder: {}", warning);
    }

    // macOS 桌面端 TUN 提权服务就绪检查：放在订阅与配置构建全部校验通过之后，
    // 绝不在无订阅/配置错误时误弹系统密码框；已授权且内核指纹一致时毫秒级无感通过。
    #[cfg(target_os = "macos")]
    let use_macos_tun_helper = if mode == RunMode::Tun {
        let bin_for_helper = binary_path.clone();
        let wd_for_helper = work_dir.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            crate::platform::macos_tun_helper::ensure_helper_ready(&bin_for_helper, &wd_for_helper)
        })
        .await
        .map_err(|e| {
            let msg = format!("macOS TUN 权限服务检查任务异常: {e}");
            log_cmd_error("macOS TUN 权限服务检查异常", &msg);
            with_code(
                "启动 macOS TUN 权限服务超时，请重试",
                ERR_VPN_PERMISSION_DENIED,
            )
        })?
        .map_err(|e| {
            log_cmd_error("macOS TUN 权限服务未就绪", e.detail());
            with_code(e.user_message(), ERR_VPN_PERMISSION_DENIED)
        })?;
        outcome == crate::platform::macos_tun_helper::HelperReadyOutcome::ReadyViaHelper
    } else {
        false
    };
    #[cfg(not(target_os = "macos"))]
    let use_macos_tun_helper = false;

    let built_mode = settings.outbound_mode;
    Ok(PreparedStart {
        work_dir,
        api_addr,
        api_secret,
        built,
        built_mode,
        binary_path,
        use_macos_tun_helper,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostStartOptimizationRoute {
    Latency,
    Aim,
}

/// 【APP81 任务2.1】唯一分流规则：Pro 且明确开启 Go AIM 才走深度探测。
fn post_start_optimization_route(
    pro_unlocked: bool,
    go_aim_enabled: bool,
) -> PostStartOptimizationRoute {
    if pro_unlocked && go_aim_enabled {
        PostStartOptimizationRoute::Aim
    } else {
        PostStartOptimizationRoute::Latency
    }
}

/// 启动 / 重启 / 热重载即时健康体检与死节点秒级应急恢复：
/// 先对当前内核主选择组实际激活的节点做一次真实 Clash API 204 测速（主测 Cloudflare，
/// 备测 gstatic）。若该节点已不可用（如节点返回 name error / HTTP 200 / i/o timeout），
/// 无论是否开启 Go AIM、也无论此前是否残留旧节点选择，都立刻在 1–2 秒内分波切换至
/// 真正可用的低延迟节点，避免流量在 Go AIM 深度探测或全量测速完成前持续报错。
async fn fast_recover_if_current_node_dead(
    app_handle: &AppHandle,
    state: &AppState,
    reason: &str,
) -> bool {
    const PRIMARY_URL: &str = "http://cp.cloudflare.com/generate_204";
    const FALLBACK_URL: &str = "http://www.gstatic.com/generate_204";
    const CHECK_TIMEOUT_MS: u32 = 2200;

    let api = state.kernel_api();
    let main_group = state
        .main_selector
        .read()
        .clone()
        .unwrap_or_else(|| "Proxy".to_string());
    let current_now = api.get_proxies().await.ok().and_then(|p| {
        p.get("proxies")
            .and_then(|m| m.get(&main_group))
            .and_then(|g| g.get("now"))
            .and_then(|v| v.as_str().map(String::from))
    });
    let Some(current) = current_now else {
        return false;
    };
    let need_recover = if current.is_empty()
        || current == main_group
        || crate::core::config_builder::is_builtin_non_proxy_tag(&current)
        || crate::core::config_builder::is_info_or_ad_node_name(&current)
    {
        true
    } else {
        // 惰性回落：主测速成功即立刻返回，避免 Option::or 急切求值多打一次备选探测
        let mut alive_delay = api
            .test_delay(&current, PRIMARY_URL, CHECK_TIMEOUT_MS)
            .await
            .filter(|d| *d >= 5);
        if alive_delay.is_none() {
            alive_delay = api
                .test_delay(&current, FALLBACK_URL, CHECK_TIMEOUT_MS)
                .await
                .filter(|d| *d >= 5);
        }
        if let Some(d) = alive_delay {
            state.record_node_delays([(current.clone(), d as u32)]);
            false
        } else {
            state.record_node_delays([(current.clone(), 0)]);
            true
        }
    };
    if !need_recover {
        return false;
    }

    crate::core::logger::warn(
        crate::core::logger::MOD_NODE,
        &format!("[{reason}] 检测到默认节点「{current}」当前不可用，立即自动寻找最优可用节点"),
    );
    match crate::core::kernel::auto_select_best_proxy(&api, &main_group, app_handle.clone()).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!("[{reason}] 死节点应急切优失败: {e:#}");
            false
        }
    }
}

/// 执行启动 / 重启 / 热重载后的统一双轨择优调度（已处于 Running 且内核 API 已响应）。
async fn run_post_ready_node_optimization(app_handle: AppHandle, reason: &'static str) {
    let state = app_handle.state::<AppState>();
    if *state.status.read() != CoreStatus::Running {
        return;
    }
    // 第一步：无论走 Go AIM 还是全量延迟择优，先秒级校验当前默认节点是否存活；
    // 若默认节点不可用立刻切到可用节点，防止启动/重启瞬间在死节点上报错刷屏。
    let _ = fast_recover_if_current_node_dead(&app_handle, &state, reason).await;

    if *state.status.read() != CoreStatus::Running {
        return;
    }
    // 800ms–1200ms 内用户可能关闭开关或授权状态发生变化，以执行时状态为准。
    let route =
        post_start_optimization_route(state.is_pro_active(), state.settings.read().go_aim_enabled);
    match route {
        PostStartOptimizationRoute::Aim => {
            crate::core::go_aim::spawn_monitor(app_handle.clone());
            crate::core::go_aim::start_probe(app_handle.clone());
        }
        PostStartOptimizationRoute::Latency => {
            if let Err(e) = run_all_delays(app_handle.clone(), &state, true).await {
                tracing::warn!("{reason}全量测速择优失败: {e}");
            }
        }
    }
}

/// 【APP82 任务3.2.1 / 启动加速】内核就绪后在后台执行启动/重启择优（不阻塞前端启动返回）：
/// 桌面/Android 留 200ms 缓冲，iOS 留 1000ms 待 utun 路由与 Go Lan 首次握手收敛，
/// 避免在隧道首帧尚未稳定时抢跑 Go AIM 快筛造成全量超时误杀。
fn spawn_post_start_node_optimization(app_handle: AppHandle, _state: &AppState) {
    tauri::async_runtime::spawn(async move {
        #[cfg(target_os = "ios")]
        let settle_ms = 1000u64;
        #[cfg(not(target_os = "ios"))]
        let settle_ms = 200u64;
        tokio::time::sleep(std::time::Duration::from_millis(settle_ms)).await;
        run_post_ready_node_optimization(app_handle, "内核启动/重启").await;
    });
}

/// iOS 配置热重载后的最优节点复检：等待扩展侧 kqueue 完成软重启并恢复 Clash API
/// 响应（最长 5 秒），随后执行与冷启动完全一致的死节点即刻恢复 + 自动择优。
#[cfg(target_os = "ios")]
fn spawn_post_reload_node_optimization(app_handle: AppHandle) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        let state = app_handle.state::<AppState>();
        if *state.status.read() != CoreStatus::Running {
            return;
        }
        let api = state.kernel_api();
        let mut ready = false;
        for _ in 0..25 {
            if *state.status.read() != CoreStatus::Running {
                return;
            }
            if api.get_version().await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        if !ready {
            tracing::warn!("热重载后等待扩展 Clash API 恢复超时，跳过本轮自动选点");
            return;
        }
        run_post_ready_node_optimization(app_handle, "内核热重载").await;
    });
}

/// 应用已校验的启动准备：写 API 状态 → 启动内核 → 主选择组 → 系统代理
fn apply_prepared<'a>(
    prepared: PreparedStart,
    app: &'a AppHandle,
    state: &'a AppState,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
    Box::pin(async move {
    let PreparedStart {
        work_dir,
        api_addr,
        api_secret,
        built,
        built_mode,
        binary_path,
        use_macos_tun_helper,
    } = prepared;

    *state.api_addr.write() = api_addr.clone();
    *state.api_secret.write() = api_secret.clone();
    tracing::info!("clash api listening on {api_addr}");
    // 【v0.4.16 任务2】内核启动/重启入口：清理例行运行日志（保留 ERROR/WARN），
    // 防止移动端长时间运行后内存日志累积导致 OOM。
    crate::core::logger::clear_routine_logs_on_kernel_restart();
    // 【APP52 任务4】[握手阶段] 发起：记录内核进程启动与本地控制接口接管
    crate::core::logger::info(
        crate::core::logger::MOD_NODE,
        &format!(
            "{} 发起内核握手：本地控制接口 {api_addr}",
            crate::core::logger::PHASE_HANDSHAKE
        ),
    );

    let kernel_config = KernelConfig {
        binary_path: binary_path.clone(),
        work_dir: work_dir.clone(),
        api_addr,
        api_secret,
        runtime_config: built.config,
        use_macos_tun_helper,
    };

    let handle = KernelHandle::spawn(kernel_config, app.clone())
        .await
        .map_err(|e| {
            log_cmd_error("内核进程启动失败", e.to_string());
            with_code(
                format!("内核启动失败: {}", sanitize_err(&e.to_string())),
                ERR_KERNEL_START_TRANSIENT,
            )
        })?;

    *state.kernel_handle.write() = Some(Arc::new(handle));
    // 新内核实例启动：清空上一轮 Go AIM 锁定缓存，确保本轮探测后必然向新内核下发 select_proxy
    *state.aim_locked_node.write() = None;

    // 内核启动成功：清空运行时统计（60s 队列 / 活跃连接 / 分析聚合），
    // 今日流量基数不动（事件流随后会重新填充）
    state.reset_runtime_stats();

    // 【APP79 任务3.1】启动关键路径到此为止：内核进程已起、handle 已登记，
    // 立即返回让前端「启动」按钮解除 loading。随后的版本探测、主选择组
    // 解析、模式同步、系统代理写入、边车与 AIM 全部转入后台任务，
    // 不再让用户为 1~3s 的收尾流程空等。
    let bg_app = app.clone();
    let final_group = built.final_group.clone();
    tauri::async_runtime::spawn(async move {
        let st = bg_app.state::<AppState>();
        let state: &AppState = st.inner();
        let handshake_started = std::time::Instant::now();

        // 1. 优先立即接管桌面系统代理与出站模式（不等子进程版本探测，首包零额外延迟）
        if *state.mode.read() == RunMode::SystemProxy && state.settings.read().system_proxy {
            if let Ok(backup) = crate::platform::get_system_proxy() {
                *state.proxy_backup.write() = Some(backup);
            }
            let port = state.settings.read().mixed_port;
            if let Err(e) = crate::platform::set_system_proxy("127.0.0.1", port) {
                tracing::warn!("写入系统代理失败: {}", sanitize_err(&e.to_string()));
            }
        }

        // 出站模式强一致同步（铁律）：比对构建快照 built_mode 与当前用户最新 settings.outbound_mode，
        // 即使在 Starting 期间从全局/直连切回规则（或跨越 TUN CN 排除边界），也能第一时间精准落地，绝不漏切。
        {
            let _mode_guard = state.outbound_mode_lock.lock().await;
            let (current_mode, selected_node) = {
                let s = state.settings.read();
                (s.outbound_mode, s.selected_node.clone())
            };
            if current_mode != built_mode {
                if let Err(e) = apply_running_outbound_mode(
                    &bg_app,
                    state,
                    built_mode,
                    current_mode,
                    selected_node.as_deref(),
                )
                .await
                {
                    tracing::warn!("启动期间出站模式变更同步失败({built_mode:?} -> {current_mode:?}): {e}");
                }
            } else {
                let mode_str = match current_mode {
                    OutboundMode::Rule => "rule",
                    OutboundMode::Global => "global",
                    OutboundMode::Direct => "direct",
                };
                let api = state.kernel_api();
                let need_patch = match api.get_mode().await {
                    Ok(actual) => actual != mode_str,
                    Err(_) => current_mode != OutboundMode::Rule,
                };
                if need_patch && let Err(e) = api.patch_mode(mode_str).await {
                    tracing::warn!("启动后同步出站模式({mode_str})失败: {e}");
                }
            }
        }

        // 2. 解析主选择组：route.final 沿 selector 链走到最深的选择组。
        let api = state.kernel_api();
        let main = resolve_main_selector(&api, &final_group).await;
        if let Some(group) = &main {
            tracing::info!("main selector group: {group} (final: {final_group})");
        } else {
            tracing::warn!("no main selector resolved from final group '{final_group}'");
        }
        *state.main_selector.write() = main.clone();
        // 【APP52 任务4】[握手阶段] RTT 完成：内核 API 已应答并解析出主选择组
        crate::core::logger::info(
            crate::core::logger::MOD_NODE,
            &format!(
                "{} RTT 完成：{}ms，主选择组 {}",
                crate::core::logger::PHASE_HANDSHAKE,
                handshake_started.elapsed().as_millis(),
                main.as_deref().unwrap_or("未解析")
            ),
        );

        // 3. 仅首次缓存内核版本号（避免每次启动重复拉起子进程）
        if state.kernel_version.read().is_none() {
            if let Some(version) = probe_version(&binary_path).await {
                tracing::info!("kernel version: {version}");
                *state.kernel_version.write() = Some(version);
            }
        }

        // Go Cus 边车：授权激活且启用覆写时拉起本地处理服务（进程内单例）
        {
            let pro_unlocked = state.is_pro_active();
            if pro_unlocked && state.go_cus.read().enabled {
                crate::core::go_cus::ensure_sidecar(bg_app.clone());
            }
        }

        // 【APP81 任务2】启动后统一双轨调度：非 Pro / 未开 AIM 走全量
        // 测速与最低延迟择优；Pro + AIM 保留现有两阶段七平台探测。
        spawn_post_start_node_optimization(bg_app.clone(), state);

        // 【v0.4.45】若冷启动时直连官网版本检查尚未成功（例如未连接前官网不可达或离线启动），
        // 在内核就绪后静默补跑一次启动检查（含已签名零 PII 清单兜底），避免等满 5 分钟心跳。
        if crate::core::app_control::last_success_unix() == 0 {
            crate::core::app_control::spawn_startup_check(bg_app.clone());
        }
    });

    Ok(())
    })
}

pub(crate) async fn do_start(app: &AppHandle, state: &AppState) -> Result<(), String> {
    let prepared = prepare_start(app, state).await?;
    apply_prepared(prepared, app, state).await
}

/// 轻量缓存快检（<0.1ms）：避免 load_enabled_profiles 与 config_builder::build 重复执行两遍完整 YAML 反序列化。
/// 订阅保存/刷新时已通过 validate_subscription_text 完整校验，config_builder::build 仍会执行完整解析与真实节点兜底。
fn looks_like_cached_profile(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.len() < 16 {
        return false;
    }
    let head = trimmed
        .chars()
        .take(96)
        .collect::<String>()
        .to_ascii_lowercase();
    if head.starts_with("<!doctype") || head.starts_with("<html") {
        return false;
    }
    if trimmed.starts_with('{') {
        return trimmed.contains("\"outbounds\"");
    }
    trimmed.contains("proxies:") || trimmed.contains("proxy-providers:")
}

/// 收集启用订阅的 profile 内容；无记录时回退旧版 work_dir/profile.yaml（升级兼容）。
/// 元素：(订阅URL, 展示名, profile内容)
fn load_enabled_profiles(state: &AppState) -> Vec<(String, String, String)> {
    let records = crate::core::store::load_subscriptions(&state.data_dir);
    let enabled: Vec<_> = records.iter().filter(|r| r.enabled).cloned().collect();
    let mut profiles = Vec::new();

    // 旧版（单订阅时代）内容落盘位置，仅用于一次性迁移
    let legacy_candidates = [
        state.data_dir.join("profile.yaml"),
        state.work_dir().join("profile.yaml"),
    ];
    let legacy_text: Option<String> = legacy_candidates
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok());

    for (i, record) in enabled.iter().enumerate() {
        let path = crate::core::store::profile_path(&state.data_dir, &record.url);
        // 快速结构预检（不重复做完整 YAML 反序列化）；损坏空壳则回退旧版迁移兜底
        let cached_valid = std::fs::read_to_string(&path)
            .ok()
            .filter(|text| looks_like_cached_profile(text));
        let text = match cached_valid {
            Some(text) => text,
            None => {
                // 新版按 URL 哈希落盘；旧版本内容在 data_dir/profile.yaml 或
                // kernel/profile.yaml——首次升级时迁移到哈希路径，后续逻辑统一
                if let Some(text) = &legacy_text {
                    if let Some(parent) = path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if std::fs::write(&path, text).is_ok() {
                        tracing::info!("migrated legacy profile.yaml -> {}", path.display());
                        text.clone()
                    } else {
                        tracing::warn!(
                            "profile missing and legacy migration failed: {}",
                            path.display()
                        );
                        continue;
                    }
                } else {
                    tracing::warn!("read profile failed for {}: file missing", record.url);
                    continue;
                }
            }
        };
        let name = record
            .name
            .clone()
            .unwrap_or_else(|| format!("订阅{}", i + 1));
        profiles.push((record.url.clone(), name, text));
    }
    // 无任何启用记录时，旧版单 profile.yaml 仍可兜底
    if profiles.is_empty()
        && let Some(text) = legacy_text
    {
        profiles.push((String::new(), "默认".to_string(), text));
    }
    profiles
}

/// 重建配置并重启内核（调用方保证当前为 Running）。
/// 先构建并静态校验新配置，通过后才停旧内核；校验失败则网络不中断。
pub(crate) async fn restart_core(app: &AppHandle, state: &AppState) -> Result<(), String> {
    // APP 远程管控：被管控的设备禁止重启内核（与 start_core 同一优先级）
    if let Some(block) = state.control_block.read().clone() {
        return Err(block.message);
    }
    // 1. 准备新配置（不改变任何状态）
    let prepared = prepare_start(app, state).await.map_err(|e| {
        log_cmd_error("重启内核准备失败", &e);
        e
    })?;

    // 2. sing-box check 静态校验
    let check_path = state.work_dir().join("config.precheck.json");
    let bytes = serde_json::to_vec(&prepared.built.config).map_err(|e| {
        let msg = format!("序列化预检配置失败: {e}");
        log_cmd_error("序列化预检配置失败", &msg);
        msg
    })?;
    std::fs::write(&check_path, bytes).map_err(|e| {
        let msg = format!("写入预检配置失败: {e}");
        log_cmd_error("写入预检配置失败", &msg);
        msg
    })?;
    if let Err(e) = check_config(&prepared.binary_path, &state.work_dir(), &check_path).await {
        let _ = std::fs::remove_file(&check_path);
        log_cmd_error("内核配置静态校验失败", e.to_string());
        return Err(sanitize_err(&e.to_string()));
    }
    let _ = std::fs::remove_file(&check_path);

    // 3. 停止旧内核
    state.transition(CoreStatus::Stopping).map_err(|e| {
        log_cmd_error("内核状态切换失败（Stopping）", e.to_string());
        sanitize_err(&e.to_string())
    })?;
    if let Err(e) = do_stop(state).await {
        log_cmd_error("重启时停止旧内核失败", e.to_string());
        let _ = state.transition(CoreStatus::Error);
        return Err(sanitize_err(&e.to_string()));
    }
    *state.started_at.write() = None;
    state.transition(CoreStatus::Stopped).map_err(|e| {
        log_cmd_error("内核状态切换失败（Stopped）", e.to_string());
        sanitize_err(&e.to_string())
    })?;

    // 【APP57 任务2】重启会话：旧内核已停、统计已清零，通知前端立即重置
    let _ = app.emit(
        "analytics://reset",
        serde_json::json!({ "reason": "restart" }),
    );

    // 4. 应用已校验的配置启动新内核；失败仍转 Error 允许重试
    state.transition(CoreStatus::Starting).map_err(|e| {
        log_cmd_error("内核状态切换失败（Starting/重启）", e.to_string());
        sanitize_err(&e.to_string())
    })?;
    if let Err(e) = apply_prepared(prepared, app, state).await {
        log_cmd_error("重启内核时应用配置失败", &e);
        let _ = do_stop(state).await;
        let _ = state.transition(CoreStatus::Error);
        return Err(e);
    }
    *state.started_at.write() = Some(std::time::Instant::now());
    state.transition(CoreStatus::Running).map_err(|e| {
        log_cmd_error("内核状态切换失败（Running/重启）", e.to_string());
        sanitize_err(&e.to_string())
    })?;
    crate::core::license::set_local_mixed_port(state.settings.read().mixed_port);
    // 重启后的死节点恢复与最优节点选择已由 apply_prepared →
    // spawn_post_start_node_optimization 统一调度，不再重复发起 spawn_auto_select。
    Ok(())
}

/// 从 route.final 沿 selector 链解析「主选择组」：
/// 该组成员为叶子节点（或 urltest 组），用户的选择真实影响出口流量。
async fn resolve_main_selector(api: &KernelApi, final_group: &str) -> Option<String> {
    let proxies = api.get_proxies().await.ok()?;
    let map = proxies.get("proxies")?.as_object()?;

    // 顶层 selector 即主选择组（build 159 用户方案）：不再沿 now 下钻——
    // 订阅顶层组默认选中地区子分组时，旧逻辑会把 main_selector 落到
    // 只含少量节点的子分组，启动后节点列表从 49 个缩成 10 个。
    // config_builder 已把全部真实节点合并进顶层组，这里直接返回 final
    let entry = map.get(final_group)?;
    if entry.get("type")?.as_str()? == "Selector" {
        Some(final_group.to_string())
    } else {
        // final 直指 urltest/叶子：无可手选的 selector
        None
    }
}

/// 【APP43 任务3】是否应执行「自动整组测速选最优节点」：
/// 仅当 Go AIM 未开启、内核未运行中、且当前选中节点可能是废节点（手动纠偏后
/// 会自动触发）——Pro 和非 Pro 均跑，不做「用户是否手动选过节点」的短路；
/// 用户手动选点只是让 selected_node 立即切到目标节点，但后台整组测速依然跑：
/// 一方面更新每个节点的实时延迟，另一方面如果所有节点均不可用则选出相对
/// 最优（哪怕延迟大）自动兜底，避免仪表盘空白。
fn should_auto_select(state: &AppState) -> bool {
    if state.settings.read().go_aim_enabled {
        return false;
    }
    true
}

/// 【APP33 任务3.1】selected_node 自愈：若当前选中节点为「剩余流量」等
/// 假节点或不在有效节点列表中，自动替换为首个真实节点并写回 settings.json，
/// 杜绝仪表盘「当前节点」长期残留假节点名。返回纠偏后的节点名（可能为 None）。
fn ensure_valid_selected_node(state: &AppState) -> Option<String> {
    // 从已启用订阅加载真实节点名集合
    let mut valid: Vec<String> = Vec::new();
    let records = crate::core::store::load_subscriptions(&state.data_dir);
    for r in records {
        if !r.enabled {
            continue;
        }
        let path = crate::core::store::profile_path(&state.data_dir, &r.url);
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        if let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(&text) {
            if let Some(proxies) = value.get("proxies").and_then(|v| v.as_sequence()) {
                for p in proxies {
                    let name = crate::core::uri_parser::fix_utf8_mojibake(
                        p.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    );
                    let server = p.get("server").and_then(|v| v.as_str()).unwrap_or("");
                    let port = p.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
                    if name.is_empty() || server.is_empty() || port <= 1 {
                        continue;
                    }
                    if crate::core::config_builder::is_builtin_non_proxy_tag(&name) {
                        continue;
                    }
                    if crate::core::config_builder::is_info_or_ad_node_name(&name) {
                        continue;
                    }
                    if server.starts_with("127.") || server == "localhost" || server == "0.0.0.0" {
                        continue;
                    }
                    if !valid.contains(&name) {
                        valid.push(name);
                    }
                }
            }
        }
    }

    let cur = state.settings.read().selected_node.clone();
    let needs_correct = match &cur {
        None => true,
        Some(n) => crate::core::config_builder::is_info_or_ad_node_name(n) || !valid.contains(n),
    };
    if needs_correct {
        if let Some(pick) = valid.first() {
            let mut settings = state.settings.read().clone();
            settings.selected_node = Some(pick.clone());
            settings.user_manually_selected_node = false;
            if let Err(e) = state.save_settings(settings) {
                tracing::error!("save corrected selected_node failed: {e}");
            }
            *state.user_manually_selected_node.write() = false;
            tracing::info!("[APP33] selected_node 纠偏：{:?} -> {}", cur, pick);
            return Some(pick.clone());
        }
    }
    cur
}

/// 后台任务：对主选择组整组测速，自动切换到延迟最低的可用叶子节点
fn spawn_auto_select(app: AppHandle, api_addr: String, api_secret: String, group: String) {
    tauri::async_runtime::spawn(async move {
        use tauri::Emitter as _;
        // 【APP82 任务3.2.1】启动成功后延迟 1200ms 再整组测速：给内核
        // Clash API 与代理连接留出就绪时间，测速结果更准确
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        // 等待期间用户手动点选节点或开启了 Go AIM → 尊重用户，不覆盖
        {
            let st = app.state::<AppState>();
            if !should_auto_select(&st) {
                tracing::info!("auto select skipped: Go AIM 已开启或用户已手动选点");
                return;
            }
        }
        let api = KernelApi::new(&api_addr, &api_secret);
        let st = app.state::<AppState>();
        let data_dir = st.data_dir.clone();
        match auto_select_fastest(&api, &group, &data_dir, &st).await {
            Ok(Some(best)) => {
                tracing::info!("auto selected fastest node in [{group}]: {best}");
                // 通知节点页刷新（当前选中项/延迟已变化）
                let _ = app.emit("proxies://changed", ());
            }
            Ok(None) => tracing::info!("auto select: 无可用叶子节点或已保留用户指定节点 [{group}]"),
            Err(e) => tracing::warn!("auto select in [{group}] failed: {e}"),
        }
    });
}

/// 整组测速并选择最优叶子节点；返回被选中的节点名。
/// direct 延迟最低但无法翻墙，嵌套策略组也不可作为目标，均需排除。
///
/// APP34：移动端严禁整组 Clash API 测速（148 节点并发会瞬间撑爆 iOS
/// 扩展进程 50MB Jetsam 红线）——改为主进程 TCP 握手轻量测速。
async fn auto_select_fastest(
    api: &KernelApi,
    group: &str,
    data_dir: &std::path::Path,
    state: &AppState,
) -> anyhow::Result<Option<String>> {
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        let _ = data_dir;
        let proxies = api.get_proxies().await?;
        let empty = serde_json::Map::new();
        let map = proxies
            .get("proxies")
            .and_then(|p| p.as_object())
            .unwrap_or(&empty);
        let members: Vec<String> = map
            .get(group)
            .and_then(|g| g.get("all"))
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| m.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let candidates: Vec<String> = members
            .into_iter()
            .filter(|n| !crate::core::config_builder::is_builtin_non_proxy_tag(n))
            .filter(|n| !crate::core::config_builder::is_info_or_ad_node_name(n))
            .filter(|n| map.get(n).map(|i| i.get("all").is_none()).unwrap_or(true))
            .collect();
        // 使用分波有界真实 Clash API 测速（6 路并发，避免原始 TCP 握手选中坏 WS/TLS 节点）
        let best = crate::core::kernel::test_fastest_bounded(
            api,
            &candidates,
            "http://cp.cloudflare.com/generate_204",
            "http://www.gstatic.com/generate_204",
            2400,
        )
        .await;
        // 【v0.4.25 任务4】手动指定绝对锁：若用户手动指定的节点仍存活，则保留不覆盖；
        // 若已不可用则放行自动切优。
        let keep_manual = if manual_lock_keeps_node(state, &candidates) {
            let cur_selected = state.settings.read().selected_node.clone();
            if let Some(cur) = cur_selected {
                api.test_delay(&cur, "http://cp.cloudflare.com/generate_204", 2200)
                    .await
                    .filter(|d| *d >= 5)
                    .is_some()
            } else {
                false
            }
        } else {
            false
        };
        if keep_manual {
            return Ok(None);
        }
        if let Some((name, delay)) = &best {
            api.select_proxy(group, name).await?;
            let _ = api.select_proxy("GLOBAL", name).await;
            if state.settings.read().close_connections_on_switch {
                let _ = api.close_non_lan_connections().await;
            }
            let mut settings = state.settings.read().clone();
            settings.selected_node = Some(name.clone());
            settings.user_manually_selected_node = false;
            *state.user_manually_selected_node.write() = false;
            let _ = state.save_settings(settings);
            state.record_node_delays([(name.clone(), *delay as u32)]);
        }
        return Ok(best.map(|(name, _)| name));
    }

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        // 桌面端无需回源订阅缓存（Clash API 整组测速即可）
        let _ = data_dir;
        const GROUP_TYPES: [&str; 4] = ["Selector", "URLTest", "Fallback", "LoadBalance"];

        let delays = api.group_url_test(group, None, Some(2000), None).await?;
        let proxies = api.get_proxies().await?;
        let empty = serde_json::Map::new();
        let map = proxies
            .get("proxies")
            .and_then(|p| p.as_object())
            .unwrap_or(&empty);

        let members_all: Vec<String> = map
            .get(group)
            .and_then(|g| g.get("all"))
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| m.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let real_leafs: Vec<String> = members_all
            .into_iter()
            .filter(|n| !crate::core::config_builder::is_builtin_non_proxy_tag(n.as_str()))
            .filter(|n| {
                let kind = map
                    .get(n)
                    .and_then(|e| e.get("type"))
                    .and_then(|t| t.as_str())
                    .unwrap_or_default();
                !GROUP_TYPES.contains(&kind)
            })
            .collect();

        // 全量跑完，按延迟升序；全部 null 时兜底选第一个真实叶子节点，避免仪表盘空白
        let mut ranked: Vec<(String, u64)> = delays
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(name, _)| real_leafs.contains(name))
            .filter_map(|(name, delay)| delay.as_u64().map(|d| (name.clone(), d)))
            .collect();
        ranked.sort_by_key(|(_, d)| *d);

        let best = ranked
            .first()
            .map(|(n, _)| n.clone())
            .or_else(|| real_leafs.first().cloned());

        // 【v0.4.25 任务4】手动指定绝对锁：整组测速完成后，若用户已手动
        // 指定且节点仍存在，绝不切换，只记录保持日志。
        if manual_lock_keeps_node(state, &real_leafs) {
            return Ok(None);
        }
        if let Some(best) = &best {
            api.select_proxy(group, best).await?;
            let _ = api.select_proxy("GLOBAL", best).await;
            if state.settings.read().close_connections_on_switch {
                let _ = api.close_non_lan_connections().await;
            }
            *state.user_manually_selected_node.write() = false;
            let _ = state.update_settings_with(|s| {
                s.selected_node = Some(best.clone());
                s.user_manually_selected_node = false;
            });
        }
        Ok(best)
    }
}

/// 【v0.4.25 任务4】自动测速择优切点前的绝对锁检查：
/// 返回 true 表示必须保持用户指定节点（已写「[节点保持]」日志）。
fn manual_lock_keeps_node(state: &AppState, available: &[String]) -> bool {
    let settings = state.settings.read().clone();
    if should_auto_select_node(&settings, available) {
        return false;
    }
    let current = settings.selected_node.unwrap_or_default();
    crate::core::logger::info(
        crate::core::logger::MOD_NODE,
        &format!("[节点保持] 已保留用户指定节点「{current}」，未自动切换"),
    );
    true
}

/// 解析桌面端内核二进制位置（商业防劫持优先级）：
/// 1. 仅调试模式允许环境变量 PRISM_KERNEL_PATH（发布包彻底禁止环境变量劫持）
/// 2. 主程序签名安装包同级目录 prism-core[.exe]（绝对优先于用户可写目录）
/// 3. 内核工作目录内 prism-core[.exe]
/// 4. 仅调试模式兼容历史遗留 sing-box[.exe]
/// （iOS/Android 内核内嵌于主程序/扩展，无独立外部二进制）
#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub(crate) fn resolve_kernel_path(
    work_dir: &std::path::Path,
) -> anyhow::Result<std::path::PathBuf> {
    let exe_name = if cfg!(windows) {
        "prism-core.exe"
    } else {
        "prism-core"
    };
    #[cfg(debug_assertions)]
    let legacy_name = if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    };

    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    #[cfg(debug_assertions)]
    if let Ok(path) = std::env::var("PRISM_KERNEL_PATH")
        && !path.trim().is_empty()
    {
        candidates.push(path.into());
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join(exe_name));
        #[cfg(debug_assertions)]
        candidates.push(dir.join(legacy_name));
    }
    candidates.push(crate::core::kernel::kernel_binary_path(work_dir));
    #[cfg(debug_assertions)]
    candidates.push(work_dir.join(legacy_name));

    for path in candidates {
        if path.is_file() {
            tracing::info!("using kernel binary: {}", path.display());
            return Ok(path);
        }
    }

    anyhow::bail!("未找到内核组件，请重新安装应用")
}

#[tauri::command]
pub async fn stop_core(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    // 幂等：停止需要等待内核退出（最长 5 秒），期间重复点击/退出清理
    // 会再次进入本函数。transition 内部持写锁，并发下只有一个调用能
    // 完成 Running -> Stopping，其余落入此分支直接忽略
    if let Err(e) = state.transition(CoreStatus::Stopping) {
        let current = *state.status.read();
        if matches!(current, CoreStatus::Stopped | CoreStatus::Stopping) {
            return Ok(());
        }
        return Err(sanitize_err(&e.to_string()));
    }

    if let Err(e) = do_stop(&state).await {
        // 停止失败不能留在 Stopping（没有出边，会永久卡死），转入 Error 允许重试
        let _ = state.transition(CoreStatus::Error);
        return Err(sanitize_err(&e.to_string()));
    }
    *state.started_at.write() = None;

    state
        .transition(CoreStatus::Stopped)
        .map_err(|e| sanitize_err(&e.to_string()))?;
    state
        .clean_stop_in_session
        .store(true, std::sync::atomic::Ordering::Relaxed);
    // 【版本管控优雅退场】若运行期间命中了 graceful 强制更新，在用户主动断开后立即升格为完整升级引导
    crate::core::app_control::promote_pending_block_on_stop(&app, &state);
    // 【APP57 任务2】停止会话：分析统计已随 do_stop 清零，通知前端刷新
    let _ = app.emit("analytics://reset", serde_json::json!({ "reason": "stop" }));
    Ok(())
}

/// 停止/退出时统一调用：回收 TUN 守卫 → 停内核 → 清系统代理
pub(crate) async fn do_stop(state: &AppState) -> anyhow::Result<()> {
    let had_running_resources =
        state.kernel_handle.read().is_some() || state.tun_guard.read().is_some();
    if had_running_resources {
        // 【APP6 任务1】[Kernel] 模块日志：仅在真实持有内核/TUN 句柄时记录停止日志，
        // 避免启动前置校验或拉起失败回滚时产生误导性的「正在停止 VPN 内核...」
        crate::core::logger::info(crate::core::logger::MOD_KERNEL, "正在停止 VPN 内核...");
    }
    // 1. 关闭 TUN 守卫（手动路由/DNS 回滚，通常为 None）
    // 先在独立语句完成 write()，避免临时写守卫跨越 await（parking_lot 守卫 !Send）
    let tun_taken = state.tun_guard.write().take();
    if let Some(mut guard) = tun_taken {
        guard.disable().await?;
    }

    // 2. 停止内核与 Go Lan 桌面端无公网穿透桥接
    crate::core::go_lan_p2p::stop_all_tunnels();
    let handle = state.kernel_handle.write().take();
    if let Some(handle) = handle {
        handle.shutdown().await?;
    }

    // 3. 恢复系统代理到启动前状态（代理独占：停止后归还控制权）
    let backup = state.proxy_backup.write().take();
    match backup {
        Some(backup) if backup.enabled && !backup.server.is_empty() => {
            if let Err(e) = crate::platform::restore_system_proxy(&backup) {
                tracing::warn!("restore system proxy failed: {e}");
                crate::platform::clear_system_proxy()?;
            }
        }
        _ => {
            // 无备份或之前未启用代理，直接清除
            crate::platform::clear_system_proxy()?;
        }
    }

    // 4. 会话归档：把本次会话累计写入今日基数并归零内存运行时统计
    // （内核停止 → 今日流量基数保持，重启后今日流量不丢）
    if let Err(e) = crate::core::store::archive_session(&state.data_dir) {
        tracing::warn!("归档会话流量失败: {e}");
    }
    state.reset_runtime_stats();
    // 【APP57 任务2】内核已停：本次会话分析统计清零（重启后从 0 重新统计）
    state.reset_analytics_session();
    *state.today_bytes_cache.write() = crate::core::store::today_total_bytes(&state.data_dir);
    sync_mobile_quick_state(state, false);
    // 【APP48 任务3】内核已停：授权请求不再借道本地代理，回落到 DoH/直连
    crate::core::license::clear_local_mixed_port();

    Ok(())
}

#[tauri::command]
pub async fn get_core_status(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreStatusDto, String> {
    // 【APP43 任务2.2】状态自检：VPN 在后台运行（状态栏有图标）时重开 APP，
    // 每次状态轮询都尝试自动认领存活隧道，恢复「已连接」与计时器；
    // 内部 3s 节流 + 300ms 探活超时，不会拖慢 IPC。
    if *state.status.read() == CoreStatus::Stopped {
        let _ = crate::core::kernel::sync_or_recover_running_vpn(&app, state.inner()).await;
    }

    let uptime_secs = state
        .started_at
        .read()
        .map(|t| t.elapsed().as_secs())
        .unwrap_or(0);

    // 【APP33 任务3.1】仪表盘每次刷新状态时纠偏 selected_node：
    // 若为「剩余流量：96GB」等假节点或已不存在，自动替换为真实节点并落盘。
    ensure_valid_selected_node(state.inner());

    // 【APP54 任务1】Go Lan 直连状态随状态查询一起下发（Dashboard 副标题 /
    // 设置页徽章无需额外 IPC 往返）。未启用 Go Lan 时零开销直接返回空表。
    let lan = state.go_lan.read().clone();
    let (go_lan_any_direct, go_lan_profile_direct_map, go_lan_profile_transport_map, go_lan_relay_quota) =
        if lan.enabled {
            let lan_for_direct = lan.clone();
            let map = tokio::task::spawn_blocking(move || {
                crate::core::go_lan::lan_direct_state_map(&lan_for_direct)
            })
            .await
            .unwrap_or_default();
            let any = map.values().any(|v| *v);

            let p2p_map = crate::core::go_lan_p2p::get_runtime_status_map(&state.work_dir());
            let mut transport_map = std::collections::HashMap::new();
            let mut relay_summary: Option<GoLanRelaySummaryDto> = None;
            for (tag, prof) in crate::core::go_lan::enabled_profiles(&lan) {
                let is_direct = prof.bypass_on_local_lan
                    && (map.get(&prof.id).copied().unwrap_or(false)
                        || map.get(&prof.name).copied().unwrap_or(false));
                let rt = p2p_map.get(&prof.id).or_else(|| p2p_map.get(&tag));
                let mode_str = if is_direct {
                    "direct_lan".to_string()
                } else if let Some(st) = rt {
                    if !st.transport_mode.trim().is_empty() {
                        st.transport_mode.clone()
                    } else {
                        "connecting".to_string()
                    }
                } else if prof.p2p_config.as_ref().is_some_and(|p| !p.session_id.trim().is_empty()) {
                    "idle".to_string()
                } else {
                    "direct_public".to_string()
                };
                transport_map.insert(prof.id.clone(), mode_str.clone());
                transport_map.insert(prof.name.clone(), mode_str);

                let used = rt
                    .map(|s| s.relay_used_bytes)
                    .filter(|&v| v > 0)
                    .or_else(|| prof.p2p_config.as_ref().map(|p| p.relay_used_bytes))
                    .unwrap_or(0);
                let quota = rt
                    .map(|s| s.relay_quota_bytes)
                    .filter(|&v| v > 0)
                    .or_else(|| prof.p2p_config.as_ref().map(|p| p.relay_quota_bytes))
                    .unwrap_or(0);
                let rate = rt
                    .map(|s| s.effective_rate_mbps)
                    .filter(|&v| v > 0.0)
                    .or_else(|| prof.p2p_config.as_ref().map(|p| p.effective_rate_mbps))
                    .unwrap_or(0.0);
                if quota > 0 {
                    let replace = relay_summary
                        .as_ref()
                        .is_none_or(|cur| used > cur.used_bytes || quota > cur.quota_bytes);
                    if replace {
                        relay_summary = Some(GoLanRelaySummaryDto {
                            used_bytes: used,
                            quota_bytes: quota,
                            effective_rate_mbps: rate,
                        });
                    }
                }
            }
            (any, map, transport_map, relay_summary)
        } else {
            (
                false,
                std::collections::HashMap::new(),
                std::collections::HashMap::new(),
                None,
            )
        };

    let running_now = *state.status.read() == CoreStatus::Running;
    sync_mobile_quick_state(state.inner(), running_now);
    // 运行态低频（>=5s）后台巡检内核实时出站模式，若因扩展自重启等外部因素漂移则自动回对齐
    if running_now {
        static LAST_MODE_AUDIT_SECS: std::sync::atomic::AtomicI64 =
            std::sync::atomic::AtomicI64::new(0);
        let now_secs = crate::core::license::now_unix();
        let prev = LAST_MODE_AUDIT_SECS.load(std::sync::atomic::Ordering::Relaxed);
        if now_secs - prev >= 5
            && LAST_MODE_AUDIT_SECS
                .compare_exchange(
                    prev,
                    now_secs,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
        {
            let lock = state.outbound_mode_lock.clone();
            let api = state.kernel_api();
            let expected = state.settings.read().outbound_mode;
            let expected_str = match expected {
                OutboundMode::Rule => "rule",
                OutboundMode::Global => "global",
                OutboundMode::Direct => "direct",
            };
            tauri::async_runtime::spawn(async move {
                let Ok(_guard) = lock.try_lock() else {
                    return;
                };
                if let Ok(actual) =
                    tokio::time::timeout(std::time::Duration::from_millis(1200), api.get_mode())
                        .await
                        .unwrap_or(Ok(String::new()))
                    && !actual.is_empty()
                    && actual != expected_str
                {
                    tracing::warn!(
                        "[mode-audit] 检测到内核出站模式漂移(actual={actual}, expected={expected_str})，自动回对齐"
                    );
                    if api.patch_mode(expected_str).await.is_ok() {
                        let _ = api.close_non_lan_connections().await;
                    }
                }
            });
        }
    }

    Ok(CoreStatusDto {
        status: *state.status.read(),
        mode: *state.mode.read(),
        uptime_secs,
        started_at_ms: *state.started_at_ms.read(),
        main_selector: state.main_selector.read().clone(),
        outbound_mode: state.settings.read().outbound_mode,
        selected_node: state.settings.read().selected_node.clone(),
        go_lan_any_direct,
        go_lan_profile_direct_map,
        go_lan_profile_transport_map,
        go_lan_relay_quota,
        delay_progress: state.delay_progress.lock().clone(),
        aim_progress: state.aim_progress.lock().clone(),
    })
}

#[tauri::command]
pub fn set_app_foreground(app: AppHandle, foreground: bool, state: State<'_, AppState>) {
    state
        .app_in_foreground
        .store(foreground, std::sync::atomic::Ordering::Relaxed);
    // 【APC 任务4】恢复前台时按 5 分钟窗口补发一次心跳（后台不额外唤醒）
    if foreground {
        crate::core::app_control::schedule_foreground_check(app);
    }
}

/// 【mac 任务1.1】零权限阻碍的窗口控制命令：
/// 前端不直接调 Tauri JS API（ACL 可能拦截），统一走 invoke 转发。
/// action: close / minimize / toggle_maximize / start_dragging
#[tauri::command]
pub fn app_window_control(window: tauri::Window, action: String) -> Result<(), String> {
    match action.as_str() {
        "close" => {
            // macOS 点击关闭按钮 → 隐藏到后台（保持托盘与代理运行），
            // 符合 Surge / ClashX Pro 商业习惯；窗口关闭事件在 lib.rs
            // 已用 CloseRequested prevent_close + hide() 兜底。
            #[cfg(target_os = "macos")]
            {
                let _ = window.hide();
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = window.close();
            }
        }
        "minimize" => {
            #[cfg(desktop)]
            {
                let _ = window.minimize();
            }
        }
        "toggle_maximize" => {
            #[cfg(desktop)]
            {
                if window.is_maximized().unwrap_or(false) {
                    let _ = window.unmaximize();
                } else {
                    let _ = window.maximize();
                }
            }
        }
        "start_dragging" => {
            // 窗口拖拽仅桌面端支持（移动端无此概念）
            #[cfg(desktop)]
            {
                let _ = window.start_dragging();
            }
        }
        _ => {}
    }
    Ok(())
}

/// 同步移动端全屏视口原生底色与系统栏外观（桌面端空操作，不影响 macOS 原生圆角与标题栏）
#[tauri::command]
pub fn sync_mobile_chrome(
    window: tauri::WebviewWindow,
    theme_setting: String,
    resolved: String,
) {
    crate::apply_mobile_chrome_inner(&window, &theme_setting, &resolved);
}

/// 【APP58 任务2.2】原生级跨平台打开外链：
/// iOS WKWebView 会丢弃 `window.open` / `target="_blank"`，必须由 Swift
/// `UIApplication.shared.open` 在系统浏览器打开；其余平台走系统默认浏览器。
#[tauri::command]
pub async fn open_external_url(url: String) -> Result<(), String> {
    let target = url.trim().to_string();
    if !target.starts_with("http://") && !target.starts_with("https://") {
        return Err("Invalid URL".into());
    }
    #[cfg(target_os = "ios")]
    {
        if crate::platform::ios::open_url(&target) {
            return Ok(());
        }
        return Err("open url failed".into());
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(&target).spawn();
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", target.as_str()])
            .spawn();
        return Ok(());
    }
    #[cfg(target_os = "android")]
    {
        if crate::platform::android::open_url(&target) {
            return Ok(());
        }
        return Err("open url failed".into());
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open").arg(&target).spawn();
        return Ok(());
    }
    #[allow(unreachable_code)]
    Ok(())
}

#[tauri::command]
pub async fn set_mode(
    mode: RunMode,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    // iOS 强制 TUN 模式（build 149 方案）：不存在桌面端系统代理，
    // 前端若仍传 SystemProxy 一律归一为 Tun
    #[cfg(target_os = "ios")]
    let mode = {
        let _ = mode;
        RunMode::Tun
    };
    // 商业化门控：桌面端 TUN 虚拟网卡模式为 Pro 专属（移动端 VPN 统一为 TUN）
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    if mode == RunMode::Tun && !state.is_pro_active() {
        return Err("TUN 虚拟网卡模式需要 Prism Pro 授权".into());
    }
    let prev = *state.mode.read();
    if prev == mode {
        return Ok(());
    }
    *state.mode.write() = mode;
    // 【APP54 任务3】规则模块：运行模式切换
    crate::core::logger::info(
        crate::core::logger::MOD_RULE,
        &format!("运行模式切换: {prev:?} → {mode:?}"),
    );

    // 持久化到 settings.json，重启应用后恢复同一模式（仪表盘显示才有权威来源）
    let mut settings = state.settings.read().clone();
    settings.mode = mode;
    if let Err(e) = state.save_settings(settings) {
        *state.mode.write() = prev;
        return Err(format!("保存运行模式失败: {e}"));
    }

    // 内核运行中：模式决定入站结构与系统代理行为，必须重建配置重启才能真实生效，
    // 否则显示的模式与实际代理效果必然不一致；若重启失败（例如桌面端无管理员/sudo 权限
    // 或配置校验失败），必须事务性回滚内存与磁盘中的模式，保持现有连接与界面一致。
    if *state.status.read() == CoreStatus::Running {
        tracing::info!("mode changed {prev:?} -> {mode:?}, restarting core");
        if let Err(e) = restart_core(&app, &state).await {
            tracing::warn!(
                "mode switch {prev:?} -> {mode:?} failed during restart, rolling back: {e}"
            );
            *state.mode.write() = prev;
            let mut rollback = state.settings.read().clone();
            rollback.mode = prev;
            if let Err(save_err) = state.save_settings(rollback) {
                tracing::error!("rollback settings.mode failed: {save_err}");
            }
            return Err(e);
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UrlTestRequest {
    pub group: String,
    pub url: Option<String>,
    pub timeout_ms: Option<u32>,
}

#[tauri::command]
pub async fn url_test(
    req: UrlTestRequest,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    state
        .kernel_api()
        .group_url_test(&req.group, req.url.as_deref(), req.timeout_ms, Some(&app))
        .await
        .map_err(|e| sanitize_err(&e.to_string()))
}

/// 统一将出站模式变更实时应用到运行中的内核（由 `set_outbound_mode` 唯一入口调用）：
/// 1. 桌面端 TUN 与 Android TUN 跨「排除大陆网段」边界（规则/直连 <-> 全局）时，
///    由于 `route_exclude_address`（158 条 CN IPv4 网段）由操作系统路由表在建 TUN 时生效、
///    `PATCH /configs` 无法修改 L3 路由表，必须重载 TUN 配置以保证 100% 真实生效；
/// 2. iOS 由 `prism_outbound_mode.txt` 触发扩展原地热更新 `excludedRoutes`，无需重启内核；
/// 3. 桌面系统代理 / iOS / `规则 <-> 直连` 全程零重启热切换：
///    - 自动解析当前真实活跃节点（含未手动选点时的自动优选节点），同步 `GLOBAL` 与主策略组；
///    - 调用 `PATCH /configs {"mode": ...}` 并回读 `GET /configs` 强校验；若内核未切换成功自动降级重载；
///    - 清理非 `go-lan-*` 的旧长连接（HTTP/2、QUIC、keep-alive），确保浏览器/App 立即按新模式转发，
///      同时保持回家内网隧道连接不断开。
async fn apply_running_outbound_mode(
    app: &AppHandle,
    state: &AppState,
    prev_mode: OutboundMode,
    next_mode: OutboundMode,
    selected_node: Option<&str>,
) -> Result<(), String> {
    let mode_str = match next_mode {
        OutboundMode::Rule => "rule",
        OutboundMode::Global => "global",
        OutboundMode::Direct => "direct",
    };

    // 桌面 TUN / Android TUN 跨 L3 CN 排除路由边界（规则/直连 <-> 全局）→ 重建 TUN 路由表
    let crossed_cn_exclude =
        (prev_mode != OutboundMode::Global) != (next_mode != OutboundMode::Global);
    let is_desktop_or_android_tun = if cfg!(target_os = "android") {
        true
    } else if cfg!(target_os = "ios") {
        false
    } else {
        *state.mode.read() == RunMode::Tun
    };
    if crossed_cn_exclude && is_desktop_or_android_tun {
        tracing::info!(
            "TUN 模式跨 CN 排除路由边界（{prev_mode:?} -> {next_mode:?}），重建内核路由表以确保模式 100% 生效"
        );
        reload_running_core(app, state).await?;
        sync_mobile_quick_state(state, true);
        return Ok(());
    }

    let api = state.kernel_api();
    let main_group = state
        .main_selector
        .read()
        .clone()
        .unwrap_or_else(|| "Proxy".to_string());

    // 切至全局/规则前，对齐 GLOBAL / 主选择组 / Proxy 到同一真实有效节点（含自动优选场景）
    if matches!(next_mode, OutboundMode::Global | OutboundMode::Rule) {
        let mut active_node = selected_node
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        if active_node.is_none()
            && let Ok(proxies_map) = api.get_proxies().await
            && let Some(map) = proxies_map.get("proxies").and_then(|v| v.as_object())
        {
            for cand_group in [main_group.as_str(), "Proxy", "GLOBAL"] {
                if let Some(now) = map
                    .get(cand_group)
                    .and_then(|g| g.get("now"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| {
                        !s.is_empty()
                            && !crate::core::config_builder::is_builtin_non_proxy_tag(s)
                            && !crate::core::config_builder::is_info_or_ad_node_name(s)
                    })
                {
                    active_node = Some(now.to_string());
                    break;
                }
            }
        }
        if let Some(node) = active_node.as_deref() {
            let mut global_synced = api.select_proxy("GLOBAL", node).await.is_ok();
            let _ = api.select_proxy(&main_group, node).await;
            if main_group != "Proxy" {
                let _ = api.select_proxy("Proxy", node).await;
            }
            if !global_synced
                && let Ok(proxies_map) = api.get_proxies().await
                && let Some(live_now) = proxies_map
                    .get("proxies")
                    .and_then(|v| v.get(&main_group))
                    .and_then(|g| g.get("now"))
                    .and_then(|v| v.as_str())
                    .filter(|s| {
                        !s.is_empty()
                            && !crate::core::config_builder::is_builtin_non_proxy_tag(s)
                            && !crate::core::config_builder::is_info_or_ad_node_name(s)
                    })
            {
                global_synced = api.select_proxy("GLOBAL", live_now).await.is_ok();
            }
            let _ = global_synced;
        }
    }

    // iOS 先强制写入 App Group 模式标记文件，让扩展 kqueue 并发热更新 L3 excludedRoutes
    #[cfg(target_os = "ios")]
    sync_mobile_quick_state_inner(state, true, true);

    if let Err(patch_err) = api.patch_mode(mode_str).await {
        tracing::warn!(
            "PATCH /configs mode={mode_str} 未生效（{patch_err}），自动降级重载内核配置"
        );
        crate::core::logger::warn(
            crate::core::logger::MOD_RULE,
            &format!("模式热切换回读不一致，正在重载配置应用「{mode_str}」"),
        );
        reload_running_core(app, state).await?;
    } else {
        // 强制清理非 Go Lan 旧长连接，防止浏览器 HTTP/2 / QUIC 复用旧模式隧道造成「切换无效」错觉
        let _ = api.close_non_lan_connections().await;
    }

    #[cfg(not(target_os = "ios"))]
    sync_mobile_quick_state(state, true);
    Ok(())
}

/// 出站模式切换：立即保存设置并强校验内核生效（系统代理 / iOS / 规则↔直连全程零重启热切；
/// 桌面与 Android TUN 跨 CN 排除路由边界时自动重建 L3 路由表），失败自动回滚。
#[tauri::command]
pub async fn set_outbound_mode(
    mode: OutboundMode,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    // 严格串行化连续切换，杜绝并发 PATCH / reload 乱序覆盖与模式漂移
    let _mode_guard = state.outbound_mode_lock.lock().await;
    let prev_mode = state.settings.read().outbound_mode;
    let snapshot = state
        .update_settings_with(|s| {
            s.outbound_mode = mode;
        })
        .map_err(|e| format!("保存设置失败: {e}"))?;
    let selected_node = snapshot.selected_node.clone();
    // 【APP54 任务3】规则模块：出站模式切换
    let mode_str = match mode {
        OutboundMode::Rule => "rule",
        OutboundMode::Global => "global",
        OutboundMode::Direct => "direct",
    };
    let is_running = *state.status.read() == CoreStatus::Running;
    crate::core::logger::info(
        crate::core::logger::MOD_RULE,
        &format!(
            "出站模式切换: {}（{}）",
            match mode {
                OutboundMode::Rule => "规则",
                OutboundMode::Global => "全局",
                OutboundMode::Direct => "直连",
            },
            if is_running { "实时生效" } else { "已保存" }
        ),
    );

    if is_running
        && let Err(err) = apply_running_outbound_mode(
            &app,
            state.inner(),
            prev_mode,
            mode,
            selected_node.as_deref(),
        )
        .await
    {
        // 切换失败仅原子回滚 outbound_mode 字段，绝不写回过期整包快照覆盖并发修改
        let _ = state.update_settings_with(|s| {
            s.outbound_mode = prev_mode;
        });
        sync_mobile_quick_state_inner(state.inner(), true, true);
        return Err(format!("切换出站模式失败: {}", sanitize_err(&err)));
    }
    if !is_running {
        sync_mobile_quick_state(state.inner(), false);
    }
    // 无论运行态或停止态均广播权威模式与设置，保证仪表盘 / 标题栏 / 节点页 / 系统磁贴实时一致
    use tauri::Emitter;
    let _ = app.emit("outbound-mode://changed", mode_str);
    let _ = app.emit(
        "settings://updated",
        serde_json::to_value(snapshot).unwrap_or_default(),
    );
    Ok(())
}

#[tauri::command]
pub async fn select_proxy(
    app: AppHandle,
    group: String,
    name: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    // 【APP-10 任务2】任何链路都严禁选中内置非代理出站（direct/block/直连 等）
    if crate::core::config_builder::is_builtin_non_proxy_tag(&name) {
        return Err(format!("「{name}」是内置功能出站，不能作为代理节点选中"));
    }
    // 【APP33 任务3.1】严禁选中「剩余流量/到期时间/官网」等信息/广告类假节点
    if crate::core::config_builder::is_info_or_ad_node_name(&name) {
        return Err(format!("「{name}」是信息/广告类假节点，已自动过滤"));
    }
    // 【APP26 任务2.3】记录「用户已手动选点」：此后启动 / 关闭 Go AIM 时的
    // 自动最低延迟优选不再覆盖用户的选择
    *state.user_manually_selected_node.write() = true;
    // 【APP33 任务3.1】持久化选中节点到 settings.json，重启后仪表盘恢复同一节点
    {
        let mut settings = state.settings.read().clone();
        if settings.selected_node.as_deref() != Some(name.as_str())
            || !settings.user_manually_selected_node
        {
            settings.selected_node = Some(name.clone());
            settings.user_manually_selected_node = true;
            if let Err(e) = state.save_settings(settings) {
                log_cmd_error("保存用户选中节点失败", e.to_string());
                tracing::error!("save selected_node failed: {e}");
            }
        }
    }
    // 【v0.4.26 / ACP10 任务4】手动选点持久化后广播权威设置，前端徽标
    // 只跟随后端真值，避免默认首节点 / 自动纠偏被临时误标为已指定。
    let _ = app.emit(
        "settings://updated",
        serde_json::to_value(state.settings.read().clone()).unwrap_or_default(),
    );
    // 【APP37 任务3.2】用户手动切换节点绝不再中止 Go AIM 探测：
    // 探测循环只响应「Go AIM 开关关闭」与「VPN 停止」两个中止条件，
    // 自动选点/手动切点导致的 selected_node 变化不再误触中止锁。
    // 【APP46 任务1.4】全量同步所有顶层 selector 策略组：
    // 用户只在「节点页 Proxy 主组」选点，但 GLOBAL、任何 top-level Selector
    // 组（规则里可能引用）仍然挂着旧节点——一旦规则把流量切到这些组，就会
    // 回到旧代理！彻底修复：枚举所有 Selector 类型组，逐个 PUT 同步到同一
    // 节点，任何一组返回 404（节点刚导入、内核还不认识）→ 自动重新生成
    // config.json + 重启内核（start_core_inner），确保节点 100% 接管。
    // 节点持久化与广播已完成；未运行内核时无需请求本地 Clash API（0ms 返回预选结果）
    let resolved_group = if group.trim().is_empty() {
        state
            .main_selector
            .read()
            .clone()
            .unwrap_or_else(|| "Proxy".to_string())
    } else {
        group.clone()
    };
    let is_running = *state.status.read() == crate::core::state::CoreStatus::Running;
    if is_running {
        let api = state.kernel_api();
        let mut had_404 = false;
        if let Ok(proxies_map) = api.get_proxies().await {
            if let Some(map) = proxies_map.get("proxies").and_then(|m| m.as_object()) {
                let mut all_selectors: Vec<String> = Vec::new();
                for (k, v) in map {
                    let Some(t) = v.get("type").and_then(|t| t.as_str()) else {
                        continue;
                    };
                    if t == "Selector"
                        && !crate::core::config_builder::is_builtin_non_proxy_tag(k)
                        // 已经切过的组（用户指定 group + GLOBAL）不再切两次
                        && k != &resolved_group
                        && k != "GLOBAL"
                    {
                        all_selectors.push(k.clone());
                    }
                }
                // 顺序：用户指定 group → GLOBAL → 其余 Selector。
                // GLOBAL 先于其余组避免被内核默认同步覆盖；用户组最先保证
                // 主选择器立即生效（仪表盘首帧显示选中节点）。
                let try_select = async |sel: &str| -> bool {
                    match api.select_proxy(sel, &name).await {
                        Ok(()) => false,
                        Err(e) => {
                            let msg = e.to_string();
                            tracing::warn!("selector '{sel}' 切节点失败: {msg}");
                            msg.contains("404")
                        }
                    }
                };
                if try_select(&resolved_group).await {
                    had_404 = true;
                }
                if resolved_group != "GLOBAL" && try_select("GLOBAL").await {
                    had_404 = true;
                }
                for sel in &all_selectors {
                    if try_select(sel).await {
                        had_404 = true;
                    }
                }
            }
        }

        // 任何一个 selector 返回 404 → 重载运行中配置以接纳新节点
        // （iOS 走原子热重载不撕毁 NE 会话；桌面/Android 走标准状态机 restart_core，
        // 根治原 do_stop + start_core_inner 在 Running 态直接短路导致内核被停掉却仍显示运行中的 bug）
        if had_404 && *state.status.read() == crate::core::state::CoreStatus::Running {
            tracing::info!("触发内核重载以接纳新节点 '{name}'");
            if let Err(e) = reload_running_core(&app, state.inner()).await {
                log_cmd_error("选点后重载内核失败", &e);
                tracing::error!("vpn reload 失败: {e}");
            }
        }
    }

    // Go AIM 手动指定（APP-4 任务3.3）：用户在节点页手动选中节点时，
    // 若 Go AIM 开启，立即写入 go_aim_pinned_node 并落盘——此后探测评级
    // 照跑，但选点始终尊重该节点（手动指定优先级高于自动评级，绝不覆盖）
    let main_group = state.main_selector.read().clone();
    if state.settings.read().go_aim_enabled
        && (Some(&resolved_group) == main_group.as_ref() || main_group.is_none())
    {
        let mut settings = state.settings.read().clone();
        if settings.go_aim_pinned_node.as_deref() != Some(name.as_str()) {
            settings.go_aim_pinned_node = Some(name.clone());
            if let Err(e) = state.save_settings(settings.clone()) {
                log_cmd_error("保存 Go AIM 手动指定节点失败", e.to_string());
                tracing::error!("save go_aim_pinned_node failed: {e}");
            }
            *state.aim_locked_node.write() = Some(name.clone());
            let _ = app.emit(
                crate::core::go_aim::AIM_EVENT,
                serde_json::json!({ "locked": name }),
            );
        }
    }

    // 「切换策略时关闭连接」：断开后由应用按新节点重建，避免旧连接继续走旧节点
    if is_running && state.settings.read().close_connections_on_switch {
        let _ = state.kernel_api().close_non_lan_connections().await;
    }

    // 仪表盘「当前节点」卡与 Go AIM 卡一致性（APP-4 任务4.1）：
    // 切换节点后广播 proxies://changed，Dashboard 立即重拉主组 now
    let _ = app.emit("proxies://changed", serde_json::json!({ "group": resolved_group }));
    Ok(())
}

/// 【v0.4.25 任务4】解除「用户手动指定节点」绝对锁，回到自动选点模式：
/// - `user_manually_selected_node = false`（允许自动测速/Go AIM 覆盖）；
/// - `go_aim_pinned_node = None`（清除 Go AIM 手动指定）；
/// - `selected_node` 保留，界面继续展示当前节点，由下一次自动择优覆盖落盘。
#[tauri::command]
pub async fn reset_node_selection_to_auto(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let mut settings = state.settings.read().clone();
    settings.user_manually_selected_node = false;
    settings.go_aim_pinned_node = None;
    *state.user_manually_selected_node.write() = false;
    if let Err(e) = state.save_settings(settings) {
        log_cmd_error("重置节点为自动选择失败", e.to_string());
        return Err(format!("保存设置失败: {}", sanitize_err(&e.to_string())));
    }
    crate::core::logger::info(
        crate::core::logger::MOD_NODE,
        "已解除用户指定节点锁，恢复自动选点模式",
    );
    let _ = app.emit("proxies://changed", ());
    Ok(())
}

/// 商业化门控（多订阅，纯磁盘校验函数，便于单测）：
/// - Pro 激活态不限制订阅数；
/// - 免费版允许添加第 1 条远程订阅或刷新已保存的订阅，禁止新增第 2 条独立远程订阅；
/// - 本地手动节点订阅（`local://manual-nodes`，供扫码单节点与手动表单节点落盘）
///   不占用免费版远程订阅配额，确保全平台用户随时可添加/导入自建节点。
fn check_subscription_quota_for_dir(
    data_dir: &std::path::Path,
    pro_active: bool,
    target_url: &str,
) -> Result<(), String> {
    if pro_active {
        return Ok(());
    }
    let normalized = sanitize_subscription_url(target_url);
    if crate::core::subscription::is_local_subscription(&normalized) {
        return Ok(());
    }
    let existing_remote: Vec<_> = crate::core::store::load_subscriptions(data_dir)
        .into_iter()
        .filter(|r| !crate::core::subscription::is_local_subscription(&r.url))
        .collect();
    if existing_remote.is_empty()
        || existing_remote
            .iter()
            .any(|r| sanitize_subscription_url(&r.url) == normalized)
    {
        return Ok(());
    }
    Err("免费版仅支持 1 条订阅，添加多订阅需要 Prism Pro 授权".into())
}

fn ensure_subscription_quota(state: &AppState, target_url: &str) -> Result<(), String> {
    check_subscription_quota_for_dir(&state.data_dir, state.is_pro_active(), target_url)
}

/// 下载订阅并写入 profile.yaml。
/// 兼容两种返回：Clash YAML 明文、base64 包裹的内容。
/// 【APP42 任务2.1】name 为可选的用户自定义备注名。
#[tauri::command]
pub async fn update_subscription(
    url: String,
    name: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    ensure_subscription_quota(&state, &url)?;
    refresh_subscription(&app, &state, &url)
        .await
        .map_err(|e| {
            log_cmd_error("更新订阅失败", &e);
            e
        })?;
    if let Some(n) = name.as_deref() {
        crate::core::store::set_subscription_name(&state.data_dir, &url, Some(n)).map_err(|e| {
            let msg = format!("保存订阅备注名失败: {e}");
            log_cmd_error("保存订阅备注名失败", &msg);
            msg
        })?;
    }
    // Pro/买断：静默上报云端（其他设备下次对账时拉取）
    // 【ACP7 任务1】本地手动节点订阅永不参与云端同步
    if !crate::core::subscription::is_local_subscription(&url) {
        let app2 = app.clone();
        let url2 = url.clone();
        let name2 = name.clone();
        tauri::async_runtime::spawn(async move {
            super::super::core::sync_links::push_link(&app2, &url2, name2).await;
        });
    }
    Ok(())
}

/// 【APP49 任务2.2】「全部更新」按钮：一键拉取全部已启用订阅。
/// 逐条顺序执行（复用 refresh_subscription 的多 UA/代理/DoH 通道），
/// 全部完成后广播 subscriptions://changed 刷新列表；全部失败才报错。
#[tauri::command]
pub async fn update_all_subscriptions(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let urls: Vec<String> = crate::core::store::load_subscriptions(&state.data_dir)
        .into_iter()
        .filter(|r| r.enabled)
        .map(|r| r.url)
        .collect();
    if urls.is_empty() {
        log_cmd_error("批量更新订阅失败（无订阅）", "暂无可更新的订阅");
        return Err(with_code("暂无可更新的订阅", ERR_NO_SUBSCRIPTION));
    }
    let mut ok = 0usize;
    let mut last_err = String::new();
    for url in &urls {
        match refresh_subscription(&app, &state, url).await {
            Ok(()) => ok += 1,
            Err(e) => {
                log_cmd_error(&format!("批量更新订阅失败: {url}"), &e);
                tracing::warn!("[SubUpdateAll] 更新失败 {url}: {e}");
                last_err = e;
            }
        }
    }
    use tauri::Emitter;
    let _ = app.emit("subscriptions://changed", ());
    if ok == 0 {
        log_cmd_error("全部订阅更新失败", &last_err);
        Err(format!("全部更新失败：{last_err}"))
    } else {
        Ok(())
    }
}

/// 【APP42 任务2.1】重命名订阅备注（本地优先：立即落盘 + 广播事件；
/// Pro 用户同时静默上报云端，其他设备下次对账时同步改名）
#[tauri::command]
pub async fn rename_subscription(
    url: String,
    name: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let found = crate::core::store::set_subscription_name(&state.data_dir, &url, Some(&name))
        .map_err(|e| format!("保存订阅备注名失败: {e}"))?;
    if !found {
        return Err("订阅记录不存在".into());
    }
    if !crate::core::subscription::is_local_subscription(&url) {
        let app2 = app.clone();
        let url2 = url.clone();
        let name2 = name.clone();
        tauri::async_runtime::spawn(async move {
            super::super::core::sync_links::push_link(&app2, &url2, Some(name2)).await;
        });
    }
    use tauri::Emitter;
    let _ = app.emit("subscriptions://changed", ());
    Ok(())
}

/// 订阅刷新核心逻辑（IPC 命令与云端同步对账共用）。
/// 下载 → 解析校验 → 落盘 → 记录 → 拉取 providers → 内核运行中则重启生效。
pub(crate) async fn refresh_subscription(
    app: &AppHandle,
    state: &AppState,
    url: &str,
) -> Result<(), String> {
    // 入口即清洗：微信/网页复制的链接常带 \u2060 等零宽字符，
    // 若不清洗会污染 profile 文件哈希、订阅记录与后续所有请求
    let url = sanitize_subscription_url(url);

    // 【ACP7 任务1】本地手动节点订阅：只读磁盘，禁止发起任何 HTTP 请求
    if crate::core::subscription::is_local_subscription(&url) {
        let text = crate::core::subscription::manual_nodes_text(&state.data_dir);
        if subscription_real_node_count(&text) == 0 {
            return Err("本地手动节点为空：请先扫码或手动添加节点".into());
        }
        let profile_path = crate::core::store::profile_path(&state.data_dir, &url);
        if let Some(parent) = profile_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| sanitize_err(&e.to_string()))?;
        }
        crate::core::store::atomic_write(&profile_path, text.as_bytes())
            .map_err(|e| format!("写入本地订阅文件失败: {e}"))?;
        crate::core::store::upsert_subscription(&state.data_dir, &url)
            .map_err(|e| format!("保存订阅记录失败: {e}"))?;
        crate::core::config_builder::warm_node_host_cache(&state.data_dir);
        purge_disabled_or_deleted_subscription_nodes(state);
        if *state.status.read() == CoreStatus::Running {
            #[cfg(target_os = "ios")]
            {
                let _ = hot_reload_mobile_config(app, state).await;
            }
            #[cfg(not(target_os = "ios"))]
            {
                restart_core(app, state).await?;
            }
        }
        return Ok(());
    }

    // 内核运行中时，直连失败的最终兜底是经本地 mixed 入站转发。
    // 移动端 mixed 入站已移除，流量全走 TUN，无需本地代理兜底。
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    let local_proxy =
        (*state.status.read() == CoreStatus::Running).then(|| state.settings.read().mixed_port);
    #[cfg(any(target_os = "ios", target_os = "android"))]
    let local_proxy: Option<u16> = None;
    // 首拉失败时若错误属于「空响应体」，不立即退出，转入下方的 v2rayN / flag=clash /
    // flag=shadowrocket 兼容回退链，最大限度兼容 V2Board / XBoard / SSPanel 各类边缘策略。
    let first_fetch = fetch_remote_text(&url, local_proxy, None).await;
    let (first_outcome, mut quota) = match first_fetch {
        Ok((raw_text, q)) => (prepare_subscription_payload(raw_text), q),
        Err(e) if e.contains("响应体为空") || e.contains("内容为空") => (
            Err("订阅地址返回内容为空（请检查套餐状态或订阅链接是否有效）".to_string()),
            None,
        ),
        Err(e) => return Err(e),
    };

    // base64 包裹 / 六格式解析归一化：
    // 若首拉内容无法识别、返回空响应体或解析出 0 真实节点（且非机场明确提示），依次回退：
    // 1) v2rayN UA 重试；
    // 2) 若链接未显式携带 flag= 参数，依次追加 flag=clash（Clash.Meta UA）与
    //    flag=shadowrocket（Shadowrocket UA）重试（兼容 V2Board / XBoard / SSPanel）。
    let text = match first_outcome {
        Ok(prepared) if subscription_has_usable_content(&prepared) => prepared,
        first_outcome => {
            let first_err_is_notice = matches!(&first_outcome, Err(e) if e.contains("机场提示："));
            if first_err_is_notice {
                return Err(first_outcome.unwrap_err());
            }
            let mut recovered: Option<(String, Option<crate::core::store::SubscriptionQuota>)> =
                None;

            // 回退 1：v2rayN UA
            tracing::warn!("订阅首拉未识别出有效节点，使用 v2rayN UA 重试: {url}");
            if let Ok((retry_raw, retry_q)) =
                fetch_remote_text(&url, local_proxy, Some(SUBSCRIPTION_RETRY_UA)).await
                && let Ok(retry_prepared) = prepare_subscription_payload(retry_raw)
                && subscription_has_usable_content(&retry_prepared)
            {
                tracing::info!(
                    "v2rayN UA 重试成功，节点数 {}",
                    subscription_real_node_count(&retry_prepared)
                );
                recovered = Some((retry_prepared, retry_q));
            }

            // 回退 2：追加 flag=clash 参数 + 纯净 Clash.Meta UA（适配 V2Board/XBoard/SSPanel）
            if recovered.is_none() && !url.to_ascii_lowercase().contains("flag=") {
                let sep = if url.contains('?') { '&' } else { '?' };
                let flag_url = format!("{url}{sep}flag=clash");
                tracing::warn!("订阅重试追加 flag=clash（Clash.Meta UA）: {url}");
                if let Ok((flag_raw, flag_q)) =
                    fetch_remote_text(&flag_url, local_proxy, Some(SUBSCRIPTION_UAS[0])).await
                    && let Ok(flag_prepared) = prepare_subscription_payload(flag_raw)
                    && subscription_has_usable_content(&flag_prepared)
                {
                    tracing::info!(
                        "flag=clash 重试成功，节点数 {}",
                        subscription_real_node_count(&flag_prepared)
                    );
                    recovered = Some((flag_prepared, flag_q));
                }
            }

            // 回退 3：追加 flag=shadowrocket 参数 + Shadowrocket UA（部分机场停用 Clash 模板仅保留 Shadowrocket/V2Ray 订阅）
            if recovered.is_none() && !url.to_ascii_lowercase().contains("flag=") {
                let sep = if url.contains('?') { '&' } else { '?' };
                let flag_url = format!("{url}{sep}flag=shadowrocket");
                tracing::warn!("订阅重试追加 flag=shadowrocket（Shadowrocket UA）: {url}");
                if let Ok((flag_raw, flag_q)) =
                    fetch_remote_text(&flag_url, local_proxy, Some(SUBSCRIPTION_UAS[3])).await
                    && let Ok(flag_prepared) = prepare_subscription_payload(flag_raw)
                    && subscription_has_usable_content(&flag_prepared)
                {
                    tracing::info!(
                        "flag=shadowrocket 重试成功，节点数 {}",
                        subscription_real_node_count(&flag_prepared)
                    );
                    recovered = Some((flag_prepared, flag_q));
                }
            }

            match recovered {
                Some((ok_text, ok_quota)) => {
                    if ok_quota.is_some() {
                        quota = ok_quota;
                    }
                    ok_text
                }
                None => first_outcome?,
            }
        }
    };

    // 落盘前校验：防止机场返回 HTML 错误页/限流提示等空内容覆盖本地可用订阅
    if let Err(e) = crate::core::config_builder::validate_subscription_text(&text) {
        return Err(e);
    }

    // 每条订阅独立 profile 文件（多订阅模型），路径由 URL 哈希派生
    let profile_path = crate::core::store::profile_path(&state.data_dir, &url);
    if let Some(parent) = profile_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| sanitize_err(&e.to_string()))?;
    }
    std::fs::write(&profile_path, &text).map_err(|e| format!("写入订阅文件失败: {}", e))?;
    tracing::info!("subscription saved to {}", profile_path.display());

    // 持久化订阅记录（机场下发了 subscription-userinfo 则同步流量配额）
    crate::core::store::upsert_subscription(&state.data_dir, &url)
        .map_err(|e| format!("保存订阅记录失败: {e}"))?;
    if let Some(quota) = &quota
        && let Err(e) = crate::core::store::set_subscription_quota(&state.data_dir, &url, quota)
    {
        tracing::warn!("保存订阅流量配额失败: {e}");
    }

    // 拉取订阅内声明的 http proxy-providers（失败只告警，不阻断订阅更新）
    refresh_providers(state, &url, &text).await;

    // 【APP80 任务1.1】新节点落盘后立即后台预热 DoH 缓存，
    // 随后的热重载 / 重启内核构建配置时同步 DoH 直接命中，零等待。
    crate::core::config_builder::warm_node_host_cache(&state.data_dir);

    // 【APP51 任务1】订阅刷新后第一时间清理失效节点缓存并中止旧探测任务
    purge_disabled_or_deleted_subscription_nodes(state);

    // 内核运行中：重建配置立即生效。
    // 【APP65 任务3.1】移动端不再「等下次启动」：重建 config 后写入磁盘与
    // iOS App Group 共享目录 prism_config.json，扩展侧 3s 配置监视器检测到
    // mtime 变化即软重启 Go 内核（NEPacketTunnel 会话与 utun 不变），
    // 新订阅节点 3 秒内出现在内核中，用户无需手动关闭再开启 VPN。
    if *state.status.read() == CoreStatus::Running {
        #[cfg(target_os = "ios")]
        {
            match hot_reload_mobile_config(app, state).await {
                Ok(()) => crate::core::logger::info(
                    crate::core::logger::MOD_SUB,
                    "VPN 运行中：订阅已更新，正在热重载内核配置（新节点即刻生效）",
                ),
                Err(e) => {
                    tracing::warn!("mobile hot reload failed: {e}");
                    crate::core::logger::info(
                        crate::core::logger::MOD_SUB,
                        &format!("VPN 运行中：订阅已更新，热重载失败（下次启动生效）：{e}"),
                    );
                }
            }
        }
        #[cfg(not(target_os = "ios"))]
        {
            tracing::info!("subscription updated, restarting core");
            restart_core(app, state).await?;
        }
    }

    Ok(())
}

// ==================== ACP7 任务1：扫码 / 手动节点导入 ====================

/// 导入结果（前端 Toast / 列表刷新用）
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportOutcome {
    /// subscription | nodes
    pub kind: String,
    /// 本次导入/更新的节点数（订阅为拉取到的节点数）
    pub node_count: usize,
    /// 本地手动节点合并后的总数（订阅导入为 0）
    pub total: usize,
    /// 最终使用的展示名
    pub name: String,
}

/// 手动结构化节点入参（前端可视化表单）
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualNodeInput {
    pub name: String,
    /// ss / vmess / vless / trojan / hysteria2 / socks5 / http
    pub protocol: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub alter_id: Option<u32>,
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub ws_host: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: Option<bool>,
}

/// 导入载荷归一化：剥离零宽字符 + 解开 shadowrocket / clash 等深链外壳
fn normalize_import_payload(raw: &str) -> String {
    let mut text = sanitize_subscription_url(raw);
    // shadowrocket://add/sub://<base64> 或 shadowrocket://add/<percent-url>
    for prefix in ["shadowrocket://add/", "clash://install-config?url="] {
        if let Some(rest) = text.strip_prefix(prefix) {
            let decoded = percent_decode(rest);
            let candidate = decoded
                .strip_prefix("sub://")
                .unwrap_or(&decoded)
                .to_string();
            text = if candidate.starts_with("http://") || candidate.starts_with("https://") {
                candidate
            } else if let Some(url) = base64_decode_text(&candidate) {
                url
            } else {
                candidate
            };
            break;
        }
    }
    // sub://<base64>（Quantumult X / Shadowrocket 订阅分享）
    if let Some(rest) = text.strip_prefix("sub://") {
        if let Some(url) = base64_decode_text(rest) {
            text = url;
        }
    }
    text.trim().to_string()
}

/// 宽松百分号解码（仅处理 %XX；非法序列原样保留）
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 宽松 Base64 解码为 UTF-8 文本（兼容标准/URL-safe、有无 padding）
fn base64_decode_text(s: &str) -> Option<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = URL_SAFE_NO_PAD
        .decode(clean.as_bytes())
        .or_else(|_| URL_SAFE.decode(clean.as_bytes()))
        .or_else(|_| STANDARD_NO_PAD.decode(clean.as_bytes()))
        .or_else(|_| STANDARD.decode(clean.as_bytes()));
    let bytes = decoded.ok()?;
    let text = String::from_utf8(bytes).ok()?.trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// http(s) 单条代理节点识别：`http://user:pass@host:port` 或 `https://host:8443`
/// （无路径的裸 host:port），避免被误当成订阅链接去发 HTTP 拉取。
fn parse_http_proxy_node(raw: &str) -> Option<serde_json::Value> {
    let (scheme, rest) = raw.split_once("://")?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (host, port) = hostport.rsplit_once(':')?;
    if host.trim().is_empty() {
        return None;
    }
    let port: u16 = port.trim().parse().ok()?;
    let mut node = serde_json::json!({
        "name": host,
        "type": "http",
        "server": host,
        "port": port,
    });
    if scheme == "https" {
        node["tls"] = serde_json::json!(true);
    }
    if let Some(ui) = userinfo {
        let (user, pass) = ui.split_once(':')?;
        node["username"] = serde_json::json!(percent_decode(user));
        node["password"] = serde_json::json!(percent_decode(pass));
    } else if !path.trim_matches('/').is_empty() {
        // 有路径却没有账号信息 → 更像订阅链接，不按节点处理
        return None;
    }
    Some(node)
}

/// 把任意导入文本解析为 Clash 节点列表（URI / Base64 / YAML / JSON 全格式）
fn parse_import_nodes(text: &str) -> Result<Vec<serde_json::Value>, String> {
    let prepared = crate::core::subscription::auto_decrypt_base64_payload(text);
    let (mut nodes, errors) = crate::core::subscription::parse_subscription_content(&prepared);
    if nodes.is_empty() {
        if let Some(notice) = errors
            .iter()
            .find_map(|e| e.strip_prefix("AIRPORT_NOTICE:"))
        {
            return Err(format!("机场提示：{}", notice.trim()));
        }
        return Err(format!(
            "未能识别出节点：{}",
            errors
                .first()
                .cloned()
                .unwrap_or_else(|| "请检查粘贴内容是否为节点链接 / YAML / Base64".into())
        ));
    }
    // 节点名去重（同名互相覆盖会让用户看不到完整列表）
    let mut seen = std::collections::HashSet::new();
    for node in nodes.iter_mut() {
        let base = crate::core::uri_parser::fix_utf8_mojibake(
            node.get("name")
                .and_then(|n| n.as_str())
                .unwrap_or_default(),
        );
        let base = if base.is_empty() {
            format!(
                "{}:{}",
                node.get("server")
                    .and_then(|s| s.as_str())
                    .unwrap_or("节点"),
                node.get("port").and_then(|p| p.as_u64()).unwrap_or(0)
            )
        } else {
            base
        };
        let mut name = base.clone();
        let mut i = 2;
        while !seen.insert(name.clone()) {
            name = format!("{base} #{i}");
            i += 1;
        }
        node["name"] = serde_json::json!(name);
    }
    Ok(nodes)
}

/// 结构化表单 → Clash 节点对象
fn build_manual_node(input: ManualNodeInput) -> Result<serde_json::Value, String> {
    let protocol = input.protocol.trim().to_ascii_lowercase();
    let server = input.server.trim().to_string();
    if server.is_empty() {
        return Err("服务器地址不能为空".into());
    }
    if input.port == 0 {
        return Err("端口必须为 1-65535".into());
    }
    let name = if input.name.trim().is_empty() {
        format!("{server}:{}", input.port)
    } else {
        input.name.trim().to_string()
    };
    let required = |v: &Option<String>, label: &str| -> Result<String, String> {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .ok_or_else(|| format!("{label}不能为空"))
    };
    let network = input
        .network
        .as_deref()
        .map(|n| n.trim().to_ascii_lowercase())
        .filter(|n| matches!(n.as_str(), "ws" | "grpc" | "tcp"))
        .unwrap_or_else(|| "tcp".into());
    let tls = input.tls.unwrap_or(false);
    let skip_cert_verify = input.skip_cert_verify.unwrap_or(false);
    let sni = input
        .sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut node = serde_json::json!({
        "name": name,
        "type": protocol,
        "server": server,
        "port": input.port,
    });
    match protocol.as_str() {
        "ss" => {
            node["cipher"] = serde_json::json!(
                input
                    .cipher
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("aes-256-gcm")
            );
            node["password"] = serde_json::json!(required(&input.password, "密码")?);
        }
        "vmess" => {
            node["uuid"] = serde_json::json!(required(&input.uuid, "UUID")?);
            node["alterId"] = serde_json::json!(input.alter_id.unwrap_or(0));
            node["cipher"] = serde_json::json!(
                input
                    .cipher
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("auto")
            );
            node["tls"] = serde_json::json!(tls);
        }
        "vless" => {
            node["uuid"] = serde_json::json!(required(&input.uuid, "UUID")?);
            node["tls"] = serde_json::json!(tls);
        }
        "trojan" | "hysteria2" | "hysteria" => {
            node["password"] = serde_json::json!(required(&input.password, "密码")?);
            node["skip-cert-verify"] = serde_json::json!(skip_cert_verify);
            if protocol.starts_with("hysteria") {
                node["type"] = serde_json::json!("hysteria2");
            }
        }
        "socks5" | "socks" => {
            node["type"] = serde_json::json!("socks5");
            if let Some(user) = input
                .password
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                node["password"] = serde_json::json!(user);
            }
        }
        "http" => {
            if let Some(user) = input
                .password
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                node["password"] = serde_json::json!(user);
            }
        }
        "ssh" | "wireguard" | "tuic" | "anytls" => {
            node["password"] = serde_json::json!(input.password.unwrap_or_default());
        }
        other => return Err(format!("暂不支持的协议：{other}")),
    }
    if let Some(sni) = sni {
        match protocol.as_str() {
            "trojan" | "hysteria2" | "hysteria" => node["sni"] = serde_json::json!(sni),
            _ => node["servername"] = serde_json::json!(sni),
        }
    }
    if matches!(protocol.as_str(), "vmess" | "vless" | "trojan") && network != "tcp" {
        node["network"] = serde_json::json!(network);
        if network == "ws" {
            let path = input
                .ws_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/");
            let mut ws = serde_json::json!({ "path": path });
            if let Some(host) = input
                .ws_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                ws["headers"] = serde_json::json!({ "Host": host });
            }
            node["ws-opts"] = ws;
        }
        if network == "grpc" {
            let service = input
                .ws_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("");
            node["grpc-opts"] = serde_json::json!({ "grpc-service-name": service });
        }
    }
    Ok(node)
}

/// 导入收尾：落盘 → 建本地订阅记录 → 预热 → 清理失效缓存 → 热重载 → 广播事件。
/// `local://manual-nodes` 是纯本地订阅，全程不发任何 HTTP 请求。
async fn finalize_manual_import(
    app: &AppHandle,
    state: &AppState,
    nodes: Vec<serde_json::Value>,
    display_name: Option<&str>,
) -> Result<(usize, usize), String> {
    ensure_subscription_quota(state, crate::core::subscription::MANUAL_SUB_URL)?;
    let (touched, total) = crate::core::subscription::merge_manual_nodes(&state.data_dir, nodes)?;
    crate::core::store::upsert_subscription(
        &state.data_dir,
        crate::core::subscription::MANUAL_SUB_URL,
    )
    .map_err(|e| format!("保存本地订阅记录失败: {e}"))?;
    // 未指定备注名时只在记录无自定义名时写默认名，绝不覆盖用户已设置的名称
    if let Some(name) = display_name.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = crate::core::store::set_subscription_name(
            &state.data_dir,
            crate::core::subscription::MANUAL_SUB_URL,
            Some(name),
        );
    } else {
        let has_name = crate::core::store::load_subscriptions(&state.data_dir)
            .into_iter()
            .find(|r| r.url == crate::core::subscription::MANUAL_SUB_URL)
            .and_then(|r| r.name)
            .map(|n| !n.trim().is_empty())
            .unwrap_or(false);
        if !has_name {
            let _ = crate::core::store::set_subscription_name(
                &state.data_dir,
                crate::core::subscription::MANUAL_SUB_URL,
                Some("手动节点"),
            );
        }
    }

    // 新节点落盘后预热 DoH 缓存，随后的热重载构建配置直接命中
    crate::core::config_builder::warm_node_host_cache(&state.data_dir);
    purge_disabled_or_deleted_subscription_nodes(state);

    // 内核运行中：立即重建配置让新节点生效
    if *state.status.read() == CoreStatus::Running {
        #[cfg(target_os = "ios")]
        {
            let _ = hot_reload_mobile_config(app, state).await;
        }
        #[cfg(not(target_os = "ios"))]
        {
            restart_core(app, state).await?;
        }
    }

    // 节点集合已变化：重置 Go AIM 网络签名，触发下一轮重新评级
    *state.last_aim_net_signature.lock() = None;

    let _ = app.emit(
        "subscriptions://updated",
        serde_json::json!({
            "url": crate::core::subscription::MANUAL_SUB_URL,
            "nodeCount": total,
        }),
    );
    let _ = app.emit("subscriptions://changed", ());
    let _ = app.emit(
        "proxies://updated",
        serde_json::json!({ "url": crate::core::subscription::MANUAL_SUB_URL }),
    );
    let _ = app.emit("proxies://changed", ());
    Ok((touched, total))
}

/// 桌面端交互式截屏识别二维码（macOS 调用系统原生 `screencapture -i -x -t png`）：
/// - 用户框选包含二维码的区域后，返回 Base64 编码的 PNG 给前端本地 `jsQR` 解码并立即清理临时文件；
/// - 用户按 Esc 取消截屏时返回 `Ok(None)`（零报错）；
/// - 非 macOS 平台返回 `Ok(None)`，前端自动引导选取图片或 `Ctrl+V` 粘贴截图。
#[tauri::command]
pub async fn capture_screen_qr_png() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        use base64::Engine as _;

        let tmp_path = std::env::temp_dir().join(format!(
            "prism-qr-capture-{}.png",
            uuid::Uuid::new_v4()
        ));
        let status = tokio::process::Command::new("/usr/sbin/screencapture")
            .args(["-i", "-x", "-t", "png"])
            .arg(&tmp_path)
            .status()
            .await
            .map_err(|e| format!("无法拉起 macOS 截屏工具：{e}"))?;

        if !status.success() || !tmp_path.exists() {
            let _ = std::fs::remove_file(&tmp_path);
            return Ok(None);
        }

        let bytes = tokio::fs::read(&tmp_path).await.unwrap_or_default();
        let _ = std::fs::remove_file(&tmp_path);
        if bytes.is_empty() {
            return Ok(None);
        }
        return Ok(Some(
            base64::engine::general_purpose::STANDARD.encode(bytes),
        ));
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}

/// 【ACP7 任务1.1】扫码 / 粘贴导入：智能识别订阅链接、节点 URI、Base64、
/// Clash YAML / JSON；全部落到 `local://manual-nodes` 本地订阅（订阅链接除外）。
#[tauri::command]
pub async fn import_qr_or_text_payload(
    payload: String,
    name: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ImportOutcome, String> {
    let text = normalize_import_payload(&payload);
    if text.is_empty() {
        return Err("导入内容为空".into());
    }
    let display_name = name.as_deref().map(str::trim).filter(|s| !s.is_empty());

    // 单行 http(s)：先判代理节点，再判订阅链接（绝不盲目发 HTTP）
    let single_line = !text.contains('\n') && !text.contains('\r');
    if single_line && (text.starts_with("http://") || text.starts_with("https://")) {
        if let Some(node) = parse_http_proxy_node(&text) {
            let (_, total) = finalize_manual_import(&app, &state, vec![node], display_name).await?;
            return Ok(ImportOutcome {
                kind: "nodes".into(),
                node_count: 1,
                total,
                name: display_name.unwrap_or("手动节点").to_string(),
            });
        }
        let url = text.clone();
        ensure_subscription_quota(&state, &url)?;
        refresh_subscription(&app, &state, &url).await?;
        if let Some(n) = display_name {
            crate::core::store::set_subscription_name(&state.data_dir, &url, Some(n))
                .map_err(|e| format!("保存订阅备注名失败: {e}"))?;
        }
        let app2 = app.clone();
        let url2 = url.clone();
        let name2 = display_name.map(String::from);
        tauri::async_runtime::spawn(async move {
            crate::core::sync_links::push_link(&app2, &url2, name2).await;
        });
        let node_count =
            std::fs::read_to_string(crate::core::store::profile_path(&state.data_dir, &url))
                .map(|t| subscription_real_node_count(&t))
                .unwrap_or(0);
        return Ok(ImportOutcome {
            kind: "subscription".into(),
            node_count,
            total: 0,
            name: display_name.unwrap_or("订阅").to_string(),
        });
    }

    let nodes = parse_import_nodes(&text)?;
    let node_count = nodes.len();
    let (_, total) = finalize_manual_import(&app, &state, nodes, display_name).await?;
    Ok(ImportOutcome {
        kind: "nodes".into(),
        node_count,
        total,
        name: display_name.unwrap_or("手动节点").to_string(),
    })
}

/// 【ACP7 任务1.2】可视化表单自建节点 → 合并进 `local://manual-nodes`
#[tauri::command]
pub async fn add_manual_node_struct(
    node: ManualNodeInput,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ImportOutcome, String> {
    let name = node.name.trim().to_string();
    let value = build_manual_node(node)?;
    let (_, total) = finalize_manual_import(
        &app,
        &state,
        vec![value],
        if name.is_empty() { None } else { Some(&name) },
    )
    .await?;
    Ok(ImportOutcome {
        kind: "nodes".into(),
        node_count: 1,
        total,
        name: if name.is_empty() {
            "手动节点".into()
        } else {
            name
        },
    })
}

/// 【APP65 任务3.1】移动端 VPN 运行中配置热生效（原子写入）：
/// 1. 复用 prepare_start 完整重建 sing-box 配置（多订阅合并 + 规则 + DNS + Go Lan + Go Cus）；
/// 2. Clash API 地址与密钥沿用当前运行值，扩展软重启后主 App 无需重新同步；
/// 3. 原子落盘 work_dir/config.json（诊断留档）与 App Group 共享目录
///    prism_config.json（杜绝 kqueue 监听到半截写入文件导致扩展崩溃）。
#[cfg(target_os = "ios")]
async fn hot_reload_mobile_config(app: &AppHandle, state: &AppState) -> Result<(), String> {
    let mut prepared = prepare_start(app, state).await?;
    if let Some(api) = prepared
        .built
        .config
        .pointer_mut("/experimental/clash_api")
        .and_then(|v| v.as_object_mut())
    {
        api.insert(
            "external_controller".to_string(),
            serde_json::json!(state.api_addr.read().clone()),
        );
        let secret = state.api_secret.read().clone();
        if secret.is_empty() {
            api.remove("secret");
        } else {
            api.insert("secret".to_string(), serde_json::json!(secret));
        }
    }
    let bytes = serde_json::to_vec(&prepared.built.config)
        .map_err(|e| format!("序列化热重载配置失败: {e}"))?;
    let path = prepared.work_dir.join("config.json");
    crate::core::store::atomic_write(&path, &bytes)
        .map_err(|e| format!("写入热重载配置失败: {e}"))?;
    if let Some(group) = crate::platform::ios::app_group_dir() {
        let mode_str = match prepared.built_mode {
            OutboundMode::Rule => "rule",
            OutboundMode::Global => "global",
            OutboundMode::Direct => "direct",
        };
        let mode_file = std::path::Path::new(&group).join("prism_outbound_mode.txt");
        let _ = crate::core::store::atomic_write(&mode_file, mode_str.as_bytes());
        let shared = std::path::Path::new(&group).join("prism_config.json");
        crate::core::store::atomic_write(&shared, &bytes)
            .map_err(|e| format!("写入 App Group 热重载配置失败: {e}"))?;
        tracing::info!(
            "hot reload config atomically written to {}",
            shared.display()
        );
    }
    if !prepared.built.final_group.is_empty() {
        *state.main_selector.write() = Some(prepared.built.final_group);
    }
    // 扩展软重启后会按新配置重建 sing-box，清空旧 Go AIM 锁定缓存并异步重新校验最优节点
    *state.aim_locked_node.write() = None;
    spawn_post_reload_node_optimization(app.clone());
    Ok(())
}

/// 运行中配置重载统一入口：
/// - iOS：走 App Group 原子热重载（保持 NEPacketTunnel 会话与 utun 不断开，避免撕毁重载触发 Code=12 或 Jetsam）；
/// - 桌面 / Android：执行 restart_core 完整预检重启。
pub(crate) async fn reload_running_core(app: &AppHandle, state: &AppState) -> Result<(), String> {
    #[cfg(target_os = "ios")]
    {
        hot_reload_mobile_config(app, state).await
    }
    #[cfg(not(target_os = "ios"))]
    {
        restart_core(app, state).await
    }
}

/// 【APP47 任务3.1】统计订阅内容实际可用项数（节点数 + proxy-providers 数，用于多 UA 择优）。
fn count_nodes_in_text(text: &str) -> usize {
    let Ok(prepared) = prepare_subscription_payload(text.to_string()) else {
        return 0;
    };
    let real = subscription_real_node_count(&prepared);
    if real > 0 {
        return real;
    }
    if subscription_has_proxy_providers(&prepared) {
        return 1;
    }
    if prepared.trim_start().starts_with('{')
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&prepared)
        && let Some(arr) = v.get("outbounds").and_then(|o| o.as_array())
    {
        return arr
            .iter()
            .filter(|o| {
                o.get("server")
                    .and_then(|s| s.as_str())
                    .is_some_and(|s| !s.is_empty() && !s.starts_with("127.") && s != "localhost")
            })
            .count();
    }
    0
}

/// 订阅下载候选 User-Agent：
/// - 首轮只并发 2 个核心 UA（纯净 Clash.Meta + v2rayN），避免单次更新向机场面板
///   同时打 14 个并发连接触发 V2Board / Cloudflare 限流返回 HTML 拦截页；
/// - 移除了首 UA 中的 `sing-box` 混写：V2Board PHP 面板遇到同时含 Clash 与 sing-box
///   的 UA 时可能误命中未配置模板的 sing-box 分支返回空内容；
/// - 首轮未拿到有效节点时再启动次轮冷门 UA（Clash / Shadowrocket / Surge / Loon / sing-box / Karing）。
const SUBSCRIPTION_UAS: [&str; 8] = [
    "Clash.Meta/v1.18.3 mihomo/1.18.3",
    "v2rayN/6.45",
    "Clash/1.18.0",
    "Shadowrocket/2078 CFNetwork/1410.0.3 Darwin/22.6.0",
    "Surge/5.8.0",
    "Loon/800",
    "sing-box/1.11.15",
    "Karing/1.0",
];

/// 【APP62 任务3】订阅链接 `?flag=xxx` 客户端格式提示 → 对应专用 UA。
/// 机场常用该参数强制返回某客户端格式（surge / loon / stash / karing /
/// clash / meta / shadowsocks），命中后只发该 UA，避免格式来回转换。
fn ua_for_subscription_flag(url: &str) -> Option<&'static str> {
    let lower = url.to_ascii_lowercase();
    for flag in [
        "flag=surge",
        "flag=loon",
        "flag=stash",
        "flag=clash",
        "flag=meta",
        "flag=karing",
        "flag=shadowsocks",
    ] {
        if !lower.contains(flag) {
            continue;
        }
        return Some(match flag {
            "flag=surge" => "Surge/5.8.0",
            "flag=loon" => "Loon/800",
            "flag=karing" => "Karing/1.0",
            "flag=shadowsocks" => "Shadowsocks/1.0",
            // stash / clash / meta 统一走 Clash.Meta 组合 UA
            _ => SUBSCRIPTION_UAS[0],
        });
    }
    None
}

/// 首拉解析出 0 个节点时用于二次重试的 UA
const SUBSCRIPTION_RETRY_UA: &str = "v2rayN/6.45";

/// 单次订阅请求总超时。【APP15 任务3.1】12s → 30s：大订阅（数千行 YAML）
/// 在弱网/CDN 回源慢时 12s 经常读到一半就断开，导致尾部截断的畸形 YAML。
const SUBSCRIPTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// 清洗订阅 URL：剔除首尾空白与零宽/不可见控制字符。
/// 从微信、网页复制的链接常带入 \u2060（Word Joiner）、\u200B..\u200F、
/// \uFEFF（BOM）等，直接特征会被 reqwest 判为非法 URL 或触发面板 WAF。
fn sanitize_subscription_url(raw: &str) -> String {
    raw.chars()
        .filter(|c| {
            !matches!(
                *c,
                '\u{200B}'..='\u{200F}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}' | '\u{180E}'
            ) && !c.is_control()
        })
        .collect::<String>()
        .trim()
        .to_string()
}

/// 【APP42 任务1.1】订阅内容归一化：
/// base64 解包 + URI 列表（ss/vmess/vless/trojan/hysteria2/tuic/anytls…）
/// → 统一 Clash YAML，供后续校验与落盘复用。
fn prepare_subscription_payload(text: String) -> Result<String, String> {
    // 【APP62 任务3】多层自适应 Base64 剥壳（机场常见 1~3 层包裹）
    let text = crate::core::subscription::auto_decrypt_base64_payload(&text);

    // 原生 Clash / Meta 订阅：proxy-groups、proxy-providers、rules 等完整结构原样保留，
    // 不能拆成节点后重建（否则分组、规则、策略全丢）。同时兼容只声明 proxy-providers 的订阅。
    if text.contains("proxies:") || text.contains("proxy-providers:") {
        return Ok(text);
    }

    // 显式识别 HTML 页面（机场被墙、Cloudflare/WAF 防刷拦截、套餐失效登录页）
    let trimmed = text.trim();
    let lower_head = trimmed
        .chars()
        .take(512)
        .collect::<String>()
        .to_ascii_lowercase();
    if lower_head.starts_with("<!doctype html")
        || lower_head.starts_with("<html")
        || lower_head.contains("<html")
        || lower_head.contains("<head>")
        || lower_head.contains("<body")
    {
        return Err(
            "订阅地址返回了网页内容而非节点配置（可能触发了面板防刷验证、套餐已到期或订阅链接已失效）"
                .into(),
        );
    }

    // 【APP62 任务3】六格式统一解析：Clash/Meta YAML、Surge/Loon、
    // SIP008、sing-box JSON、Quantumult X、URI 列表
    let (mut nodes, errors) = crate::core::subscription::parse_subscription_content(&text);

    // 机场提示（流量超限 / 到期 / 需要重置接入）优先展示
    if let Some(notice) = errors
        .iter()
        .find_map(|e| e.strip_prefix("AIRPORT_NOTICE:"))
    {
        return Err(format!(
            "机场提示：{}\n\n请至机场面板重置接入记录或续费后重试",
            notice.trim()
        ));
    }

    if !nodes.is_empty() {
        if !errors.is_empty() {
            tracing::warn!("subscription partial parse: {}", errors.join("；"));
        }
        tracing::info!(
            "subscription parsed: {} nodes ({} errors)",
            nodes.len(),
            errors.len()
        );
        // 节点名称去重（同名节点会互相覆盖）
        let mut seen = std::collections::HashSet::new();
        let mut proxies = Vec::new();
        for mut node in nodes.drain(..) {
            // 【APP-4 任务1】还原被 Latin-1 展开的 UTF-8 乱码节点名
            let base = crate::core::uri_parser::fix_utf8_mojibake(
                node["name"].as_str().unwrap_or_default(),
            );
            let base = if base.is_empty() {
                format!(
                    "{}:{}",
                    node["server"].as_str().unwrap_or_default(),
                    node["port"]
                )
            } else {
                base
            };
            let mut name = base.clone();
            let mut i = 2;
            while !seen.insert(name.clone()) {
                name = format!("{base} #{i}");
                i += 1;
            }
            node["name"] = serde_json::json!(name);
            proxies.push(node);
        }
        let names: Vec<&str> = proxies.iter().filter_map(|n| n["name"].as_str()).collect();
        let profile = serde_json::json!({
            "proxies": proxies,
            "proxy-groups": [
                { "name": "节点选择", "type": "select", "proxies": names }
            ],
            "rules": ["MATCH,节点选择"],
        });
        return serde_yaml::to_string(&profile).map_err(|e| format!("订阅转换失败: {e}"));
    }

    // JSON 响应区分：合法内核配置（含 outbounds）透传；面板 JSON 报错（如 V2Board
    // `{"message":"token is error"}`）提取清晰提示而非当作合法内核 JSON。
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if val.get("outbounds").and_then(|v| v.as_array()).is_some() {
                return Ok(text);
            }
            if let Some(msg) = val
                .get("message")
                .or_else(|| val.get("msg"))
                .or_else(|| val.get("error"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Err(format!("订阅服务端返回提示：{}", truncate_for_msg(msg)));
            }
        }
        return Ok(text);
    }

    if trimmed.is_empty() {
        return Err("订阅地址返回内容为空（请检查套餐状态或订阅链接是否有效）".into());
    }

    Err(format!(
        "订阅内容无法识别：{}",
        errors
            .first()
            .cloned()
            .unwrap_or_else(|| "既不是 Clash YAML，也不是内核 JSON".into())
    ))
}

/// 统计 Clash YAML 中的真实节点数（排除机场提示用的 127.x / localhost 占位节点）
fn subscription_real_node_count(text: &str) -> usize {
    let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(text) else {
        return 0;
    };
    value
        .get("proxies")
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter(|p| {
                    let server = p.get("server").and_then(|v| v.as_str()).unwrap_or("");
                    !server.is_empty() && !server.starts_with("127.") && server != "localhost"
                })
                .count()
        })
        .unwrap_or(0)
}

fn subscription_has_proxy_providers(text: &str) -> bool {
    serde_yaml::from_str::<serde_yaml::Value>(text)
        .ok()
        .and_then(|v| {
            v.get("proxy-providers")
                .and_then(|m| m.as_mapping())
                .map(|m| !m.is_empty())
        })
        .unwrap_or(false)
}

fn subscription_has_usable_content(text: &str) -> bool {
    subscription_real_node_count(text) > 0 || subscription_has_proxy_providers(text)
}

/// 下载远程文本（订阅 / proxy-provider 共用）。
/// 三级回退闭环：
/// 1. 多 UA 直连竞速（自动探测 + 强制 IPv4 同时发起）；
/// 2. 内核运行中经本地 mixed 入站转发（受限网络走节点出境）；
/// 3. 全部失败时给出可自助定位的精确原因。
async fn fetch_remote_text(
    url: &str,
    local_proxy: Option<u16>,
    force_ua: Option<&str>,
) -> Result<(String, Option<crate::core::store::SubscriptionQuota>), String> {
    use futures_util::stream::{FuturesUnordered, StreamExt as _};
    use std::time::Instant;

    let url = sanitize_subscription_url(url);
    if url.is_empty() {
        return Err("订阅链接为空（可能只粘贴了不可见字符）".into());
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(format!(
            "订阅链接格式有误：必须以 http:// 或 https:// 开头（当前为「{}」）",
            truncate_for_msg(&url)
        ));
    }

    let fetch_started = Instant::now();
    let mut last_err = String::new();

    // ---- 直连双栈竞速（自动探测 + 强制 IPv4 同时发起）× 多 UA ----
    // 【APP62 任务3】订阅链接带 `?flag=surge/loon/stash/karing/...` 时，
    // 机场会按该参数下发对应客户端格式，这里直接锁定对应 UA。
    let force_ua = force_ua.or_else(|| ua_for_subscription_flag(&url));
    // 原串行实现：第一次请求若撞上 IPv6 黑洞，必须等满 10s 连接超时才
    // 发起第二次，导入体感「非常慢」。竞速后任一栈先成功立即返回，
    // 整体只受实际网络 RTT 约束，不再为黑洞等待。
    // http1_only：CF Worker 类端点 HTTP/2 流关闭顺序异常会触发
    //   error decoding response body（即「读取响应失败」），强制 HTTP/1.1。
    let build_client = |force_v4: bool, ua: &str| -> Result<reqwest::Client, String> {
        let mut builder = reqwest::Client::builder()
            .http1_only()
            .user_agent(ua)
            .timeout(SUBSCRIPTION_TIMEOUT)
            // 连接阶段独立短超时：黑洞地址快速失败
            .connect_timeout(std::time::Duration::from_secs(10))
            // 部分机场使用自签名/过期证书，忽略校验换取可用性
            .danger_accept_invalid_certs(true)
            // 机场面板常有 CDN 多级跳转，最多跟随 5 次
            .redirect(reqwest::redirect::Policy::limited(5))
            .no_proxy();
        if force_v4 {
            builder = builder.local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        }
        builder
            .build()
            .map_err(|e| format!("创建 HTTP 客户端失败: {e}"))
    };

    // 分波直连拉取（避免单次刷新并发 14 个请求打爆 V2Board/Cloudflare 频控返回 HTML 拦截页）：
    // - 指定 force_ua 时只跑该 UA（双栈竞速）；
    // - 默认首波只跑核心双 UA（Clash.Meta + v2rayN），均出结果且存在真实节点即择优返回；
    // - 首波未拿到有效节点时，再发次波补齐 Clash / Shadowrocket / Surge / Loon / sing-box / Karing。
    let no_force = force_ua.is_none();
    let waves: Vec<Vec<&str>> = match force_ua {
        Some(ua) => vec![vec![ua]],
        None => vec![
            SUBSCRIPTION_UAS[..2].to_vec(),
            SUBSCRIPTION_UAS[2..].to_vec(),
        ],
    };
    let uas: Vec<&str> = match force_ua {
        Some(ua) => vec![ua],
        None => SUBSCRIPTION_UAS.to_vec(),
    };

    let mut best: Option<(
        String,
        Option<crate::core::store::SubscriptionQuota>,
        usize,
        String,
    )> = None;

    for (wave_idx, wave_uas) in waves.iter().enumerate() {
        let mut attempts = FuturesUnordered::new();
        for ua in wave_uas {
            for force_v4 in [false, true] {
                let client = build_client(force_v4, ua)?;
                let target = url.clone();
                let ua: String = (*ua).to_string();
                attempts
                    .push(async move { (force_v4, ua, try_fetch_text(&client, &target).await) });
            }
        }
        let mut got_clash = false;
        let mut got_v2ray = false;
        while let Some((force_v4, ua, result)) = attempts.next().await {
            match result {
                Ok((text, quota)) => {
                    tracing::info!(
                        "fetch succeeded (wave={}, ua={}, force_v4={force_v4}) in {}ms",
                        wave_idx + 1,
                        ua.split('/').next().unwrap_or(ua.as_str()),
                        fetch_started.elapsed().as_millis()
                    );
                    let count = count_nodes_in_text(&text);
                    tracing::info!(
                        "fetch ua={} nodes={count}",
                        ua.split('/').next().unwrap_or(ua.as_str())
                    );
                    if ua == SUBSCRIPTION_UAS[0] {
                        got_clash = true;
                    }
                    if ua == SUBSCRIPTION_RETRY_UA {
                        got_v2ray = true;
                    }
                    match &best {
                        Some((best_text, _, best_count, _))
                            if *best_count > count
                                || (*best_count == count
                                    && (*best_count > 0 || !best_text.trim().is_empty())) => {}
                        _ => best = Some((text, quota, count, ua)),
                    }
                    if !no_force && count > 0 {
                        let (text, quota, _, _) = best.unwrap();
                        return Ok((text, quota));
                    }
                    if wave_idx == 0
                        && got_clash
                        && got_v2ray
                        && best.as_ref().is_some_and(|b| b.2 > 0)
                    {
                        break;
                    }
                    if wave_idx > 0 && count > 0 {
                        break;
                    }
                }
                Err(e) => {
                    last_err = e;
                    tracing::warn!(
                        "fetch direct (wave={}, ua={}, force_v4={force_v4}) failed at {}ms: {last_err}",
                        wave_idx + 1,
                        ua.split('/').next().unwrap_or(ua.as_str()),
                        fetch_started.elapsed().as_millis()
                    );
                }
            }
        }
        if best.as_ref().is_some_and(|b| b.2 > 0) {
            break;
        }
    }

    // 仅当直连确实拿到了可用节点（count > 0）时立刻返回；
    // 若直连只拿到 0 节点的 HTML/空响应，先留作兜底，继续尝试本地代理与 DoH 通道。
    if let Some((text, quota, count, ua)) = best.as_ref()
        && *count > 0
    {
        if no_force {
            tracing::info!(
                "fetch pick ua={} nodes={count}",
                ua.split('/').next().unwrap_or(ua.as_str())
            );
        }
        return Ok((text.clone(), quota.clone()));
    }
    let mut zero_fallback = best.map(|(t, q, _, _)| (t, q));

    // ---- HTTP/2 自动协商兜底：部分 CDN / V2Board / Cloudflare 边缘会对强制
    // http1_only 返回 200 空体，直连 HTTP/1.1 全部无有效节点时再试一次自动 ALPN ----
    {
        let h2_uas: Vec<&str> = match force_ua {
            Some(ua) => vec![ua],
            None => vec![SUBSCRIPTION_UAS[0], SUBSCRIPTION_UAS[1]],
        };
        for ua in h2_uas {
            if let Ok(client) = reqwest::Client::builder()
                .user_agent(ua)
                .timeout(SUBSCRIPTION_TIMEOUT)
                .connect_timeout(std::time::Duration::from_secs(10))
                .danger_accept_invalid_certs(true)
                .redirect(reqwest::redirect::Policy::limited(5))
                .no_proxy()
                .build()
            {
                match try_fetch_text(&client, &url).await {
                    Ok((text, quota)) => {
                        let count = count_nodes_in_text(&text);
                        if count > 0 {
                            tracing::info!(
                                "fetch succeeded via HTTP/2 fallback (ua={}) nodes={count}",
                                ua.split('/').next().unwrap_or(ua)
                            );
                            return Ok((text, quota));
                        }
                        if zero_fallback
                            .as_ref()
                            .is_none_or(|(t, _)| t.trim().is_empty())
                        {
                            zero_fallback = Some((text, quota));
                        }
                    }
                    Err(e) => {
                        last_err = e;
                    }
                }
            }
        }
    }

    // ---- 内核运行中：经本地 mixed 入站转发（同样轮询多 UA）----
    if let Some(port) = local_proxy {
        let proxy = reqwest::Proxy::all(&format!("http://127.0.0.1:{port}"))
            .map_err(|e| format!("配置本地代理失败: {e}"))?;
        for ua in &uas {
            let builder = reqwest::Client::builder()
                .http1_only()
                .user_agent(*ua)
                .timeout(SUBSCRIPTION_TIMEOUT)
                .connect_timeout(std::time::Duration::from_secs(10))
                .danger_accept_invalid_certs(true)
                .redirect(reqwest::redirect::Policy::limited(5))
                .proxy(proxy.clone());
            let client = match builder.build() {
                Ok(c) => c,
                Err(e) => {
                    last_err = format!("创建 HTTP 客户端失败: {e}");
                    continue;
                }
            };
            match try_fetch_text(&client, &url).await {
                Ok((text, quota)) => {
                    if count_nodes_in_text(&text) > 0 {
                        tracing::info!("fetch remote text succeeded via local mixed proxy :{port}");
                        return Ok((text, quota));
                    }
                    if zero_fallback.is_none() {
                        zero_fallback = Some((text, quota));
                    }
                }
                Err(e) => {
                    last_err = e;
                    tracing::warn!("fetch remote text via local proxy failed: {last_err}");
                }
            }
        }
    }

    // ---- 【APP49 任务2.1 通道B】DoH 防污染：直连（与本地代理）均失败时，
    // 通过阿里/腾讯/Cloudflare DoH 解析订阅域名真实 IP，`.resolve` 固定解析
    // 直连拉取（绕过运营商 DNS 污染，SNI/证书链不受影响）----
    if let Ok(parsed) = reqwest::Url::parse(&url) {
        if let Some(host) = parsed.host_str() {
            let ips = crate::core::license::doh_resolve_ips(host).await;
            if !ips.is_empty() {
                let port =
                    parsed
                        .port()
                        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
                'doh: for ip in ips.iter().take(3) {
                    for ua in &uas {
                        let client = match reqwest::Client::builder()
                            .http1_only()
                            .user_agent(*ua)
                            .timeout(SUBSCRIPTION_TIMEOUT)
                            .connect_timeout(std::time::Duration::from_secs(8))
                            .danger_accept_invalid_certs(true)
                            .redirect(reqwest::redirect::Policy::limited(5))
                            .no_proxy()
                            .resolve(host, std::net::SocketAddr::new(*ip, port))
                            .build()
                        {
                            Ok(c) => c,
                            Err(e) => {
                                last_err = format!("创建 HTTP 客户端失败: {e}");
                                continue;
                            }
                        };
                        match try_fetch_text(&client, &url).await {
                            Ok((text, quota)) => {
                                if count_nodes_in_text(&text) > 0 {
                                    tracing::info!(
                                        "fetch remote text succeeded via DoH-pinned {host}->{ip}"
                                    );
                                    return Ok((text, quota));
                                }
                                if zero_fallback.is_none() {
                                    zero_fallback = Some((text, quota));
                                }
                            }
                            Err(e) => {
                                last_err = e;
                                tracing::warn!("fetch via DoH-pinned {ip} failed: {last_err}");
                            }
                        }
                    }
                    // 首个 IP 全部 UA 失败再试下一个 IP，最多 3 个
                    if last_err.is_empty() {
                        break 'doh;
                    }
                }
            }
        }
    }

    // 若本地代理与 DoH 均未拿到有效节点，回落已收到的 0 节点响应，由上层
    // prepare_subscription_payload 给出精确诊断（如网页拦截 / JSON 提示 / 机场通知）
    if let Some((text, quota)) = zero_fallback {
        return Ok((text, quota));
    }

    if local_proxy.is_some() {
        Err(format!(
            "下载失败：{last_err}（直连、本地代理转发与 DoH 防污染通道均已尝试，请检查节点可用性后重试）"
        ))
    } else {
        Err(format!(
            "下载失败：{last_err}（已尝试多 UA/IPv4 直连与 DoH 防污染解析；若机器处于受限网络，请先启动内核再更新订阅）"
        ))
    }
}

/// 错误提示里限制 URL 长度，避免超长链接撑爆 Toast
fn truncate_for_msg(s: &str) -> String {
    let chars: Vec<char> = s.chars().take(48).collect();
    let mut out: String = chars.into_iter().collect();
    if s.chars().count() > 48 {
        out.push('…');
    }
    out
}

/// 用给定客户端执行一次 GET 文本下载（状态码 / UTF-8 校验）
async fn try_fetch_text(
    client: &reqwest::Client,
    url: &str,
) -> Result<(String, Option<crate::core::store::SubscriptionQuota>), String> {
    let mut resp = client
        .get(url)
        // 与 Clash 通行 UA 配套：部分面板按 Accept 头判定客户端类型
        .header("Accept", "*/*")
        // 禁用压缩：部分 Worker 端点返回的 Content-Encoding 与实际正文
        // 编码不一致，会触发 reqwest 解压器报错
        .header("Accept-Encoding", "identity")
        .send()
        .await
        .map_err(|e| describe_reqwest_error(&e))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}（订阅链接可能已失效）", resp.status()));
    }
    // 机场流量配额（Clash / SIP008 通用的 subscription-userinfo 响应头）
    let quota = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .and_then(crate::core::store::SubscriptionQuota::parse);
    // 分段流式读取（禁用 resp.text()/bytes 整包等待）：Cloudflare Worker
    // 类端点下发完正文后常不发 TLS close_notify（或 HTTP/2 提前重置流），
    // 整包读取会把已完整收到的数据包装成 error decoding response body
    // 整包丢弃。流末尾报错时只要已读到有效内容（>32 字节）就保留使用
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => buf.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(e) => {
                if buf.len() > 32 {
                    tracing::warn!("订阅流末尾非致命中断，保留已接收的 {} 字节: {e}", buf.len());
                    break;
                }
                return Err(format!("读取响应失败: {e}"));
            }
        }
    }

    // 已请求 Accept-Encoding: identity，但部分面板无视请求头强制返回 gzip 或 zlib/deflate。
    // 此类响应交给 reqwest 解码器会报 error decoding response body；
    // 这里按魔数手动流式解压（gzip: 0x1f 0x8b；zlib: 0x78 0x01/0x5e/0x9c/0xda）。
    if buf.len() >= 2 && buf[0] == 0x1f && buf[1] == 0x8b {
        use std::io::Read as _;
        let mut decoded = Vec::new();
        match flate2::read::GzDecoder::new(&buf[..]).read_to_end(&mut decoded) {
            Ok(_) => {
                tracing::info!(
                    "订阅响应为 gzip 压缩，已手动解压 {} → {} 字节",
                    buf.len(),
                    decoded.len()
                );
                buf = decoded;
            }
            Err(e) => {
                if buf.len() > 32 {
                    tracing::warn!("gzip 解压失败，保留原始字节: {e}");
                } else {
                    return Err(format!("gzip 解压失败: {e}"));
                }
            }
        }
    } else if buf.len() >= 2 && buf[0] == 0x78 && matches!(buf[1], 0x01 | 0x5e | 0x9c | 0xda) {
        use std::io::Read as _;
        let mut decoded = Vec::new();
        if flate2::read::ZlibDecoder::new(&buf[..])
            .read_to_end(&mut decoded)
            .is_ok()
            && !decoded.is_empty()
        {
            tracing::info!(
                "订阅响应为 zlib/deflate 压缩，已手动解压 {} → {} 字节",
                buf.len(),
                decoded.len()
            );
            buf = decoded;
        }
    }

    // 非 UTF-8 字节（面板偶发夹杂控制字符）按 lossy 转换，绝不因编码直接失败
    let text = String::from_utf8_lossy(&buf).into_owned();
    // HTTP 200 空响应体视为本通道失败：避免空字符串污染 best/zero_fallback 覆盖
    // 其他 UA 返回的有效节点或机场公告提示，并促使调用方继续尝试次波 UA / HTTP2 / flag 回退。
    if text.trim().is_empty() {
        return Err("HTTP 200 响应体为空".to_string());
    }
    Ok((text, quota))
}

/// reqwest 顶层 Display 只有 "error sending request"，
/// 链式展开到最底层原因（DNS / 连接超时 / TLS 证书等）便于用户自救
fn describe_reqwest_error(e: &reqwest::Error) -> String {
    let mut msg = e.to_string();
    let mut src: Option<&dyn std::error::Error> = Some(&e);
    while let Some(s) = src.and_then(std::error::Error::source) {
        msg.push_str(&format!("（原因: {s}）"));
        src = Some(s);
    }
    msg
}

/// 解析订阅内的 proxy-providers（仅 http），并发下载落盘
async fn refresh_providers(state: &AppState, sub_url: &str, profile_text: &str) {
    use futures_util::future::FutureExt as _;
    use std::time::Instant;

    let started = Instant::now();
    let view: crate::core::config_builder::ClashProfileView =
        match serde_yaml::from_str(profile_text) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("parse providers from subscription failed: {e}");
                return;
            }
        };

    // 移动端 mixed 入站已移除，流量全走 TUN，无需本地代理兜底。
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    let local_proxy =
        (*state.status.read() == CoreStatus::Running).then(|| state.settings.read().mixed_port);
    #[cfg(any(target_os = "ios", target_os = "android"))]
    let local_proxy: Option<u16> = None;

    // 收集所有可下载任务后并发执行：原 for 循环串行下载，N 个 provider
    // 的耗时是 N 倍 RTT（各带 30s 超时），这是多 provider 订阅导入慢的
    // 另一主因；并发后总耗时约等于最慢的一个。
    let mut tasks = Vec::new();
    for (name, provider) in view.proxy_providers {
        if provider.kind != "http" {
            continue;
        }
        let Some(url) = provider.url.filter(|u| !u.is_empty()) else {
            tracing::warn!("provider '{name}' missing url, skipped");
            continue;
        };

        let data_dir = state.data_dir.clone();
        tasks.push(
            async move {
                match fetch_remote_text(&url, local_proxy, None).await {
                    Ok((text, _)) => {
                        let path = crate::core::store::provider_path(&data_dir, sub_url, &name);
                        if let Some(parent) = path.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        if let Err(e) = std::fs::write(&path, &text) {
                            tracing::warn!("write provider '{name}' failed: {e}");
                        } else {
                            tracing::info!("proxy-provider '{name}' refreshed");
                        }
                    }
                    Err(e) => tracing::warn!("fetch proxy-provider '{name}' failed: {e}"),
                }
            }
            .boxed(),
        );
    }

    if tasks.is_empty() {
        return;
    }
    let count = tasks.len();
    futures_util::future::join_all(tasks).await;
    tracing::info!(
        "{count} proxy-providers refreshed concurrently in {}ms",
        started.elapsed().as_millis()
    );
}

/// 订阅记录（前端展示用）：在存储记录上附加节点数统计
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionDto {
    pub url: String,
    pub updated_at: i64,
    pub name: Option<String>,
    /// 可选订阅分组名
    pub group: Option<String>,
    /// 是否参与配置合并
    pub enabled: bool,
    /// 节点数（解析该订阅自己的 profile 文件统计；文件缺失/解析失败为 None）
    pub node_count: Option<usize>,
    /// 机场流量配额（subscription-userinfo 头，未下发为 None）
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_at: Option<u64>,
}

/// 启动阶段自动同步与每日自动更新的并发互斥锁，防止两者同时下载同一订阅并触发双次内核软重启。
static AUTO_SUB_REFRESH_IN_FLIGHT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

struct AutoSubRefreshGuard;
impl Drop for AutoSubRefreshGuard {
    fn drop(&mut self) {
        AUTO_SUB_REFRESH_IN_FLIGHT.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// 【APP49 任务2.2】启动时自动更新全部已启用订阅：默认开启，每天仅一次
/// （上次成功日期 < 今天才执行），避免多设备订阅同步风暴。
/// 更新完成后广播 subscriptions://changed 让列表页实时刷新。
pub async fn auto_update_subscriptions_daily(app: AppHandle) {
    if AUTO_SUB_REFRESH_IN_FLIGHT
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    let _guard = AutoSubRefreshGuard;
    let state = app.state::<AppState>();
    let (enabled, last_day) = {
        let s = state.settings.read();
        (
            s.auto_update_subs_daily,
            s.last_auto_update_subs_date.clone(),
        )
    };
    if !enabled {
        return;
    }
    // 统一按北京时间自然日 YYYY-MM-DD 判定「每天一次」，同时兼容旧版 UTC 天数格式
    let bj_now = crate::core::logger::beijing_now_string();
    let today_date = bj_now.get(..10).unwrap_or("0000-00-00").to_string();
    let legacy_epoch_day = ((crate::core::license::now_unix().max(0) / 86_400) as u64).to_string();
    if last_day == today_date || last_day == legacy_epoch_day {
        return;
    }
    let urls: Vec<String> = crate::core::store::load_subscriptions(&state.data_dir)
        .into_iter()
        .filter(|r| r.enabled)
        .map(|r| r.url)
        .collect();
    if urls.is_empty() {
        return;
    }
    tracing::info!("[AutoUpdate] 每日自动更新 {} 条订阅", urls.len());
    let mut succeeded = 0usize;
    for url in &urls {
        match refresh_subscription(&app, &state, url).await {
            Ok(_) => succeeded += 1,
            Err(e) => tracing::warn!("[AutoUpdate] 更新失败 {url}: {e}"),
        }
    }
    if succeeded > 0 {
        // 至少有 1 条订阅成功拉取才记录今日已完成，避免冷启动 5s 时网络尚未就绪
        // 导致全员失败却锁定整天不再更新
        let mut settings = state.settings.read().clone();
        settings.last_auto_update_subs_date = today_date.clone();
        if let Err(e) = state.save_settings(settings) {
            tracing::warn!("[AutoUpdate] 记录更新日期失败: {e}");
        }
        crate::core::logger::info(
            crate::core::logger::MOD_SUB,
            format!(
                "每日自动更新订阅完成：成功 {succeeded}/{} 条（日期 {today_date}）",
                urls.len()
            ),
        );
        use tauri::Emitter;
        let _ = app.emit("subscriptions://changed", ());
    } else {
        crate::core::logger::warn(
            crate::core::logger::MOD_SUB,
            format!(
                "每日自动更新订阅暂未成功（0/{} 条），将在网络恢复或下次启动时重试",
                urls.len()
            ),
        );
    }
}

/// 获取已保存的订阅记录（订阅页展示）
#[tauri::command]
pub async fn list_subscriptions(
    state: State<'_, AppState>,
) -> Result<Vec<SubscriptionDto>, String> {
    let records = crate::core::store::load_subscriptions(&state.data_dir);
    Ok(records
        .into_iter()
        .map(|r| {
            let path = crate::core::store::profile_path(&state.data_dir, &r.url);
            let node_count = std::fs::read_to_string(&path)
                .ok()
                .and_then(|text| count_profile_nodes(&text));
            SubscriptionDto {
                url: r.url,
                updated_at: r.updated_at,
                name: r.name,
                group: r.group,
                enabled: r.enabled,
                node_count,
                upload_bytes: r.upload_bytes,
                download_bytes: r.download_bytes,
                total_bytes: r.total_bytes,
                expire_at: r.expire_at,
            }
        })
        .collect())
}

/// 统计 profile 内容的 proxies 条目数；解析失败返回 None
fn count_profile_nodes(text: &str) -> Option<usize> {
    let value: serde_yaml::Value = serde_yaml::from_str(text).ok()?;
    value.get("proxies")?.as_sequence().map(|s| s.len())
}

/// 节点简表（内核未运行时从订阅缓存读取，供节点页预览）
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedProxyDto {
    pub name: String,
    pub kind: String,
    pub server: String,
    pub port: u16,
    /// 来源订阅 URL（用于 UI 分组）
    pub from_subscription: String,
    /// 【APP52 任务1】持久化的最近一次真实延迟：
    /// None = 从未测速；Some(0) = 超时；Some(d>0) = 实测延迟
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay: Option<u32>,
}

/// 内核未运行时从订阅缓存读取节点列表（节点页预览）
/// 内核运行时优先用 get_proxy_groups（含实时延迟）
#[tauri::command]
pub async fn get_cached_proxies(state: State<'_, AppState>) -> Result<Vec<CachedProxyDto>, String> {
    Ok(collect_cached_proxies(&state))
}

/// 【APP44 任务1.3】内核未运行时从订阅缓存读取节点列表（测速复用同一份解析）
pub(crate) fn collect_cached_proxies(state: &AppState) -> Vec<CachedProxyDto> {
    let records = crate::core::store::load_subscriptions(&state.data_dir);
    let mut out: Vec<CachedProxyDto> = Vec::new();
    for r in records {
        if !r.enabled {
            continue;
        }
        let path = crate::core::store::profile_path(&state.data_dir, &r.url);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(_) => continue,
        };
        // 双格式解析：Clash YAML 优先；解析失败或未产出节点时回退
        // base64/URI 列表（正常落盘已归一化为 YAML，此为兜底防漏）
        let before = out.len();
        if let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(&text) {
            if let Some(proxies) = value.get("proxies").and_then(|v| v.as_sequence()) {
                for p in proxies {
                    let name = crate::core::uri_parser::fix_utf8_mojibake(
                        p.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    );
                    let kind = p
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let server = p
                        .get("server")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let port = p.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                    if name.is_empty() || server.is_empty() {
                        continue;
                    }
                    // 【APP-10 任务2】名为 direct/block/直连 的节点绝不进 UI 列表
                    if crate::core::config_builder::is_builtin_non_proxy_tag(&name) {
                        continue;
                    }
                    // 【APP33 任务1.1/3.2】过滤「剩余流量/到期时间/官网」等
                    // 信息/广告类假节点，代理页与仪表盘节点弹窗彻底不显示。
                    if crate::core::config_builder::is_info_or_ad_node_name(&name) {
                        continue;
                    }
                    // 跳过机场提示节点（127.x / localhost）
                    if server.starts_with("127.") || server == "localhost" {
                        continue;
                    }
                    out.push(CachedProxyDto {
                        name,
                        kind,
                        server,
                        port,
                        from_subscription: r.url.clone(),
                        delay: None,
                    });
                }
            }
        }
        if out.len() == before {
            let decoded = crate::core::uri_parser::unwrap_base64(&text);
            let (nodes, errors, _notice) = crate::core::uri_parser::parse_lines(&decoded);
            if !errors.is_empty() {
                tracing::warn!("cached proxies URI fallback: {}", errors.join("；"));
            }
            for node in nodes {
                let name = crate::core::uri_parser::fix_utf8_mojibake(
                    node.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                );
                let kind = node
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let server = node
                    .get("server")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let port = node.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                if name.is_empty() || server.is_empty() {
                    continue;
                }
                // 【APP-10 任务2】名为 direct/block/直连 的节点绝不进 UI 列表
                if crate::core::config_builder::is_builtin_non_proxy_tag(&name) {
                    continue;
                }
                // 【APP33 任务1.1/3.2】过滤信息/广告类假节点
                if crate::core::config_builder::is_info_or_ad_node_name(&name) {
                    continue;
                }
                if server.starts_with("127.") || server == "localhost" {
                    continue;
                }
                out.push(CachedProxyDto {
                    name,
                    kind,
                    server,
                    port,
                    from_subscription: r.url.clone(),
                    delay: None,
                });
            }
        }
    }
    // 【APP52 任务1】注入持久化延迟并全局按延迟升序排列：
    // 实测 >0 升序 → 未测速居中 → 超时(0) 置底。切换页面 / 重启 APP 后顺序不变。
    {
        // 【APP56 任务2】下发前清洗 `< 5 ms` 虚假延迟（回环 SYN-ACK / FakeIP）
        let delays: std::collections::HashMap<String, u32> = state
            .node_metrics
            .read()
            .delays
            .iter()
            .filter(|(_, d)| **d == 0 || **d >= 5)
            .map(|(n, d)| (n.clone(), *d))
            .collect();
        for p in out.iter_mut() {
            p.delay = delays.get(&p.name).copied();
        }
        out.sort_by_key(|p| crate::core::state::node_delay_sort_key(p.delay));
    }
    out
}

/// 【APP51 任务1】选中节点失效回退：仍有效则原样保留，失效/为空取第一个可用节点。
fn fallback_selected_node(selected: Option<&str>, valid_names: &[String]) -> Option<String> {
    if let Some(sel) = selected
        && valid_names.iter().any(|v| v == sel)
    {
        return Some(sel.to_string());
    }
    valid_names.first().cloned()
}

/// 【APP51 任务1】订阅删除 / 停用 / 刷新后的统一清理：
/// 1. aim_generation +1，正在进行的 Go AIM 探测发现代数变化立即中止；
/// 2. 清空已失效节点（不存在于当前启用订阅）的 aim_results 与 aim_locked_node；
/// 3. 选中节点 / 手动指定节点若已失效，重置为当前可用节点中的第一个，并落盘。
/// 必须在订阅变更的第一时间调用（重启内核之前），杜绝旧节点继续被锁定。
pub(crate) fn purge_disabled_or_deleted_subscription_nodes(state: &AppState) {
    use std::sync::atomic::Ordering;
    let valid_names: Vec<String> = collect_cached_proxies(state)
        .into_iter()
        .map(|p| p.name)
        .collect();
    let valid: std::collections::HashSet<&str> = valid_names.iter().map(|s| s.as_str()).collect();
    // 代数自增：旧探测任务立即失效
    state.aim_generation.fetch_add(1, Ordering::AcqRel);
    // 【APP52 任务1】持久化指标缓存同步清理已失效节点（刷新/删除订阅时）
    {
        let valid_owned: std::collections::HashSet<String> = valid_names.iter().cloned().collect();
        state.retain_node_metrics(&valid_owned);
    }

    // 1) 清除失效节点的探测缓存
    {
        let mut results = state.aim_results.write();
        results.retain(|name, _| valid.contains(name.as_str()));
    }
    // 2) 锁定的节点已失效 → 清空，交由后续探测/自动选点重建
    {
        let mut locked = state.aim_locked_node.write();
        if locked.as_deref().is_some_and(|n| !valid.contains(n)) {
            *locked = None;
        }
    }
    // 【v0.4.26 / ACP10 任务4】选中节点 / 手动指定节点若已失效，重置为
    // 当前可用节点中的第一个并落盘。新导入订阅或旧节点不存在时，必须重置
    // user_manually_selected_node=false，避免默认首节点被误标为手动指定。
    let mut settings = state.settings.read().clone();
    let mut changed = false;
    let next_selected = fallback_selected_node(settings.selected_node.as_deref(), &valid_names);
    if next_selected != settings.selected_node {
        settings.selected_node = next_selected;
        changed = true;
        settings.user_manually_selected_node = false;
        *state.user_manually_selected_node.write() = false;
    }
    // 即使名义上仍存在，只要订阅刷新后当前手动指定节点不在新节点集合中，
    // 也必须解除手动锁定（防止订阅换节点后旧标签继续锁定默认首节点）。
    if settings.user_manually_selected_node
        && settings
            .selected_node
            .as_deref()
            .is_some_and(|n| !valid.contains(n))
    {
        settings.user_manually_selected_node = false;
        *state.user_manually_selected_node.write() = false;
        changed = true;
    }
    if let Some(pinned) = settings.go_aim_pinned_node.clone()
        && !valid.contains(pinned.as_str())
    {
        settings.go_aim_pinned_node = None;
        changed = true;
    }
    if changed {
        let _ = state.save_settings(settings);
        let _ = state.app_handle.emit("settings://changed", ());
        let _ = state.app_handle.emit("proxies://changed", ());
    }
}

/// 【APP65 任务3.2 / APP66 任务5】节点域名解析缓存条目：解析时刻 + IPv4 列表。
/// 带 TTL 后既避免每次测速重复打 DNS，也保证机场换 IP 后能及时刷新。
type NodeDnsEntry = (std::time::Instant, Vec<std::net::Ipv4Addr>);

/// 缓存有效期：10 分钟（APP66 由 5 分钟放宽，配合纯异步 UDP DNS 降低查询量）
const NODE_DNS_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// 【APP54 任务2】全局节点域名预解析缓存（异步 UDP DNS + 阿里/腾讯 DoH）。
/// 一次全量测速只解析去重后的服务器域名（20 路并发），失败不缓存。
static NODE_DNS_CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, NodeDnsEntry>>,
> = std::sync::OnceLock::new();

fn node_dns_cache() -> &'static std::sync::Mutex<std::collections::HashMap<String, NodeDnsEntry>> {
    NODE_DNS_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// 解析节点服务器真实 IPv4（异步 UDP DNS 优先，再回退阿里 DoH 223.5.5.5、
/// 腾讯 DoH 1.12.12.12），结果写入 NODE_DNS_CACHE 供后续测速直接命中。
async fn resolve_server_ipv4s(server: &str) -> Vec<std::net::Ipv4Addr> {
    let key = server.trim().to_ascii_lowercase();
    if let Ok(ip) = key.parse::<std::net::Ipv4Addr>() {
        return if is_virtual_speedtest_ip(std::net::IpAddr::V4(ip)) {
            Vec::new()
        } else {
            vec![ip]
        };
    }
    if let Ok(cache) = node_dns_cache().lock()
        && let Some((ts, hit)) = cache.get(&key)
        && ts.elapsed() < NODE_DNS_TTL
        && !hit.is_empty()
    {
        return hit.clone();
    }
    // 1) 【APP66 任务5.1】纯异步 UDP DNS（223.5.5.5 / 119.29.29.29）：
    // 绝不调用阻塞的 getaddrinfo，避免 iOS mDNSResponder 线程池被堵死
    let mut out: Vec<std::net::Ipv4Addr> = resolve_ipv4_via_udp_dns(server).await;
    // 2) DoH 兜底（阿里 / 腾讯），JSON 接口返回 Answer 数组
    if out.is_empty() {
        let client = SPEEDTEST_DOH_CLIENT.get_or_init(|| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_millis(2500))
                .connect_timeout(std::time::Duration::from_millis(1500))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new())
        });
        for endpoint in ["https://223.5.5.5/resolve", "https://1.12.12.12/resolve"] {
            if let Ok(resp) = client
                .get(endpoint)
                .query(&[("name", server), ("type", "A")])
                .send()
                .await
                && let Ok(json) = resp.json::<serde_json::Value>().await
                && let Some(answers) = json.get("Answer").and_then(|a| a.as_array())
            {
                for a in answers {
                    if let Some(ip) = a
                        .get("data")
                        .and_then(|d| d.as_str())
                        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
                        && !is_virtual_speedtest_ip(std::net::IpAddr::V4(ip))
                        && !out.contains(&ip)
                    {
                        out.push(ip);
                    }
                }
            }
            if !out.is_empty() {
                break;
            }
        }
    }
    if !out.is_empty()
        && let Ok(mut cache) = node_dns_cache().lock()
    {
        // 顺带清理过期条目，保证缓存不会无限增长
        cache.retain(|_, (ts, _)| ts.elapsed() < NODE_DNS_TTL);
        cache.insert(key, (std::time::Instant::now(), out.clone()));
    }
    out
}

/// 【APP56 任务2】预览 / Clash API 未命中时的真实公网 TLS 握手测速（重试 1 次）。
/// 任何 `< 5 ms` 结果都会被 `measure_tls_handshake_delay` 拒绝，最终记为超时 0。
async fn measure_tls_fallback(n: &CachedProxyDto, timeout_ms: u64) -> u32 {
    let ips = resolve_server_ipv4s(&n.server).await;
    for _ in 0..2 {
        if let Some(v) = measure_tls_handshake_delay(&ips, n.port, &n.server, timeout_ms).await {
            return v as u32;
        }
    }
    0
}

/// 【APP54 任务2/4】全量测速：100% 覆盖全部节点并升序持久化。
/// - 第一步：去重服务器域名 20 路并发预解析（系统 DNS + 阿里/腾讯 DoH，
///   只保留通过 `is_valid_public_server_ipv4` 校验的真实公网地址）；
/// - 第二步：20 路并发滑动窗口逐节点测速（运行中 Clash API 2500ms，
///   失败/未运行回退「真实公网 IP + TLS ClientHello 握手」3000ms，超时重试 1 次）；
/// - 每节点写入延迟缓存（超时记 0），每 6 个落盘，每 3 个推送增量；
/// - 完成后未手动选点则自动切换到最低延迟节点。
/// 任何情况下都绝不清空已有延迟缓存（切页/启停/重启不丢失）。
fn lowest_latency_node(delays: &[(String, u32)]) -> Option<(String, u32)> {
    delays
        .iter()
        .filter(|(_, delay)| *delay > 0)
        .min_by_key(|(_, delay)| *delay)
        .map(|(name, delay)| (name.clone(), *delay))
}

async fn run_all_delays(
    app: AppHandle,
    state: &AppState,
    startup_optimization: bool,
) -> Result<serde_json::Value, String> {
    let nodes = collect_cached_proxies(state);
    if nodes.is_empty() {
        return Err("节点列表为空，请先刷新订阅".into());
    }
    let running = *state.status.read() == CoreStatus::Running;
    let total = nodes.len();
    // 初始化进度并广播
    {
        let mut p = state.delay_progress.lock();
        p.running = true;
        p.done = 0;
        p.total = total;
        p.unlocked_count = 0;
        p.recompute();
        let snapshot = p.clone();
        drop(p);
        let _ = app.emit("delays://progress", &snapshot);
    }
    crate::core::logger::info(
        crate::core::logger::MOD_NODE,
        &format!(
            "开始全量测速：共 {total} 个节点（{}）",
            if running {
                "内核实测"
            } else {
                "离线 TCP"
            }
        ),
    );

    // 第一步：20 路并发预解析去重域名
    {
        let mut unique: Vec<String> = nodes.iter().map(|n| n.server.clone()).collect();
        unique.sort();
        unique.dedup();
        use futures_util::StreamExt;
        let mut stream = futures_util::stream::iter(unique.into_iter())
            .map(|server| async move { resolve_server_ipv4s(&server).await })
            .buffer_unordered(20);
        while stream.next().await.is_some() {}
    }

    // 第二步：平滑并发滑动窗口测速（iOS 限制 8 路，守住 50MB Jetsam 与 DNS 频控红线；桌面 20 路）
    #[cfg(target_os = "ios")]
    const DELAY_CONCURRENCY: usize = 8;
    #[cfg(not(target_os = "ios"))]
    const DELAY_CONCURRENCY: usize = 20;
    let api = state.kernel_api();
    let mut all: Vec<(String, u32)> = Vec::with_capacity(total);
    let mut batch: Vec<(String, u32)> = Vec::new();
    let mut updates = serde_json::Map::new();
    let mut done = 0usize;
    {
        use futures_util::StreamExt;
        let mut stream = futures_util::stream::iter(nodes.into_iter())
            .map(|n| {
                let api = api.clone();
                async move {
                    let d = if running && startup_optimization {
                        // 【APP81 任务2.1】启动择优与 AIM 快筛同口径：
                        // Cloudflare 主测，失败后 gstatic 补测一次，均为真实隧道 RTT。
                        if let Some(d) = api
                            .test_delay(&n.name, "http://cp.cloudflare.com/generate_204", 3000)
                            .await
                            .filter(|d| *d >= 5)
                        {
                            d as u32
                        } else {
                            api.test_delay(&n.name, "http://www.gstatic.com/generate_204", 3000)
                                .await
                                .filter(|d| *d >= 5)
                                .unwrap_or(0) as u32
                        }
                    } else if running {
                        // 手动测速：先经内核双端点 204 真实代理测速（gstatic + Cloudflare），
                        // 均失败再回落 TLS 握手兜底，避免单一 204 端点受限误杀可用节点。
                        if let Some(d) = api
                            .test_delay(&n.name, "http://www.gstatic.com/generate_204", 2500)
                            .await
                            .filter(|d| *d >= 5)
                        {
                            d as u32
                        } else if let Some(d) = api
                            .test_delay(&n.name, "http://cp.cloudflare.com/generate_204", 2500)
                            .await
                            .filter(|d| *d >= 5)
                        {
                            d as u32
                        } else {
                            measure_tls_fallback(&n, 3000).await
                        }
                    } else {
                        measure_tls_fallback(&n, 3000).await
                    };
                    (n.name, d)
                }
            })
            .buffer_unordered(DELAY_CONCURRENCY);
        while let Some((name, d)) = stream.next().await {
            done += 1;
            all.push((name.clone(), d));
            batch.push((name.clone(), d));
            updates.insert(name, serde_json::json!(d));
            let percent = ((done.min(total) * 100) / total) as u8;
            let _ = app.emit(
                "delays://progress",
                serde_json::json!({
                    "running": true,
                    "done": done,
                    "total": total,
                    "percent": percent,
                    "unlockedCount": 0,
                }),
            );
            if done % 3 == 0 || done == total {
                let _ = app.emit(
                    "delays://updated",
                    serde_json::Value::Object(updates.clone()),
                );
            }
            if batch.len() >= 6 || done == total {
                state.record_node_delays(std::mem::take(&mut batch));
            }
        }
    }

    // 【v0.4.25 任务4】手动指定绝对锁：按本次实测节点列表统一判定；
    // 若启动/重启/热重载后实测表明手动指定节点已失效（0ms），自动解除死锁并切换至最优可用节点。
    let best = lowest_latency_node(&all);
    let available: Vec<String> = all.iter().map(|(n, _)| n.clone()).collect();
    let settings_snapshot = state.settings.read().clone();
    let auto_allowed = should_auto_select_node(&settings_snapshot, &available);
    let dead_manual_override = startup_optimization
        && crate::core::state::should_override_dead_manual_node(&settings_snapshot, &all);
    if let Some((best_name, best_delay)) = best.clone()
        && (auto_allowed || dead_manual_override)
    {
        let prev_node = settings_snapshot.selected_node.clone().unwrap_or_default();
        let mut settings = state.settings.read().clone();
        let selection_changed = settings.selected_node.as_deref() != Some(best_name.as_str())
            || settings.user_manually_selected_node
            || (dead_manual_override && settings.go_aim_pinned_node.is_some());
        settings.selected_node = Some(best_name.clone());
        settings.user_manually_selected_node = false;
        if dead_manual_override {
            settings.go_aim_pinned_node = None;
        }
        *state.user_manually_selected_node.write() = false;
        if selection_changed && let Err(e) = state.save_settings(settings) {
            tracing::warn!("[APP54] 测速自动选点落盘失败: {e}");
        }
        if running {
            let main = state.main_selector.read().clone();
            let mut groups = vec![String::from("Proxy"), String::from("GLOBAL")];
            if let Some(group) = main
                && !groups.contains(&group)
            {
                groups.insert(0, group);
            }
            for group in groups {
                if let Err(e) = api.select_proxy(&group, &best_name).await {
                    tracing::debug!("测速择优同步选择组 {group} 失败: {e}");
                }
            }
            if startup_optimization {
                let _ = api.close_non_lan_connections().await;
            }
        }
        let _ = app.emit("proxies://changed", ());
        let _ = app.emit(
            "settings://updated",
            serde_json::to_value(state.settings.read().clone()).unwrap_or_default(),
        );
        crate::core::logger::info(
            crate::core::logger::MOD_NODE,
            &if dead_manual_override {
                format!(
                    "[自动容灾] 原节点「{prev_node}」启动/重启后不可用，已自动切换至最优节点「{best_name}」（{best_delay}ms）"
                )
            } else if startup_optimization {
                format!(
                    "[自动择优] 全量测速完成，已自动选择最低延迟节点「{best_name}」（{best_delay}ms）"
                )
            } else {
                format!("全量测速完成，自动选择最低延迟节点「{best_name}」({best_delay}ms)")
            },
        );
    } else if !auto_allowed {
        let current = state
            .settings
            .read()
            .selected_node
            .clone()
            .unwrap_or_default();
        crate::core::logger::info(
            crate::core::logger::MOD_NODE,
            &format!(
                "[节点保持] 已保留用户指定节点「{current}」，未自动切换（全量测速完成，共 {total} 个节点）"
            ),
        );
    } else {
        crate::core::logger::info(
            crate::core::logger::MOD_NODE,
            &if best.is_some() {
                format!("全量测速完成，共 {total} 个节点（用户手动锁定，未自动切换）")
            } else {
                format!("全量测速完成，共 {total} 个节点（无可用节点，保持当前选择）")
            },
        );
    }

    // 完成态进度 + 全量落盘
    state.record_node_delays(all.iter().cloned());
    {
        let mut p = state.delay_progress.lock();
        p.running = false;
        p.done = total;
        p.total = total;
        p.percent = 100;
        let snapshot = p.clone();
        drop(p);
        let _ = app.emit("delays://progress", &snapshot);
    }
    let _ = app.emit(
        "delays://updated",
        serde_json::Value::Object(
            all.iter()
                .map(|(n, d)| (n.clone(), serde_json::json!(d)))
                .collect(),
        ),
    );

    Ok(serde_json::Value::Object(
        all.into_iter()
            .map(|(n, d)| (n, serde_json::json!(d)))
            .collect(),
    ))
}

#[tauri::command]
pub async fn test_all_delays(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    run_all_delays(app, &state, false).await
}

/// 域名 → 过滤 FakeIP 与虚拟网段 → 真实 TCP 握手计时。
/// 仅在 VPN 未运行时调用（TUN 开启时握手指向 utun，延迟全是假的）。
#[tauri::command]
pub async fn test_cached_proxies(
    timeout_ms: Option<u32>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let nodes = collect_cached_proxies(&state);
    if nodes.is_empty() {
        return Ok(serde_json::Value::Object(serde_json::Map::new()));
    }
    // 【APP51 任务1】严格 1500ms 超时 + 32 路并发滚动测速（测完全部启用节点）
    let timeout = timeout_ms.unwrap_or(1500).clamp(800, 3000);
    use futures_util::StreamExt;
    const BATCH: usize = 32;
    let mut map = serde_json::Map::new();
    let mut all_delays: Vec<(String, u32)> = Vec::new();
    for batch in nodes.chunks(BATCH) {
        let results: Vec<(String, Option<u64>)> = futures_util::stream::iter(batch.iter().cloned())
            .map(|n| async move {
                let delay = measure_offline_node_delay(&n.server, n.port, timeout).await;
                (n.name, delay)
            })
            .buffer_unordered(BATCH)
            .collect()
            .await;
        for (name, delay) in results {
            // 【APP52 任务1】完整记录成功与超时（0），供节点页排序与持久化
            let d = delay.unwrap_or(0);
            all_delays.push((name.clone(), d as u32));
            if let Some(d) = delay {
                map.insert(name, serde_json::json!(d));
            }
        }
    }
    // 【APP52 任务1】测速结果持久化 + 自动选最低延迟节点（用户未手动指定时）
    state.record_node_delays(all_delays.iter().cloned());
    // 【v0.4.25 任务4】统一走手动指定绝对锁判定
    let available: Vec<String> = all_delays.iter().map(|(n, _)| n.clone()).collect();
    if should_auto_select_node(&state.settings.read().clone(), &available)
        && let Some((best, _)) = all_delays
            .iter()
            .filter(|(_, d)| *d > 0)
            .min_by_key(|(_, d)| *d)
    {
        let mut settings = state.settings.read().clone();
        if settings.selected_node.as_deref() != Some(best.as_str()) {
            settings.selected_node = Some(best.clone());
            settings.user_manually_selected_node = false;
            if let Err(e) = state.save_settings(settings) {
                tracing::warn!("[APP52] 离线测速自动选点落盘失败: {e}");
            }
            let _ = state.app_handle.emit("proxies://changed", ());
        }
    }
    Ok(serde_json::Value::Object(map))
}

/// 【APP56 任务2】严格公网服务器 IPv4 校验：只接受真实公网地址。
/// 排除 loopback / private / link-local / unspecified / broadcast，
/// 以及 FakeIP 198.18.0.0/15、CGNAT 100.64.0.0/10、TUN 172.19.0.0/16。
/// 测速只允许连接通过本校验的地址——本机内存里完成握手的假地址一律拒绝。
fn is_valid_public_server_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
    {
        return false;
    }
    if (o[0] == 198 && (o[1] == 18 || o[1] == 19)) || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) {
        return false;
    }
    if o[0] == 172 && o[1] == 19 {
        return false;
    }
    true
}

/// FakeIP / TUN / WireGuard 虚拟网段判定（测速解析结果必须经此过滤，
/// 否则 198.18.x.x 会给出 2ms 假延迟）
fn is_virtual_speedtest_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => !is_valid_public_server_ipv4(v4),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

// ---------------------------------------------------------------- UDP DNS（APP66 任务5.1）
//
// iOS 的 getaddrinfo 由 mDNSResponder 单线程池服务，Tokio 工作线程批量
// `lookup_host` 会把它堵死成上百层递归等待（Prism-2026-11-11-173006.ips
// Thread 10~15 全部卡在 _mdns_search_ex），触发 dns: exchange failed 风暴。
// 这里改用纯异步 tokio::net::UdpSocket 直接向公共 DNS 发 30 字节标准 A 查询，
// 全程不经过系统解析器；所有解析函数均为**有界迭代**，无任何递归调用。

/// 构造标准 DNS A 记录查询报文（RD=1，QDCOUNT=1），返回 (报文, 事务 ID)。
fn build_dns_a_query(domain: &str) -> Option<(Vec<u8>, u16)> {
    let domain = domain.trim().trim_end_matches('.');
    if domain.is_empty() || domain.len() > 253 {
        return None;
    }
    // 事务 ID：基于域名哈希 + 时间低位，足以避免同 socket 内的错配
    let mut hash: u32 = 2166136261;
    for b in domain.as_bytes() {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let id = ((hash ^ t) & 0xFFFF) as u16;
    let mut buf: Vec<u8> = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some((buf, id))
}

/// 跳过（可能被压缩的）DNS 名称，返回下一个字段的起始偏移。
/// 纯循环实现，步进至少 1 字节并以缓冲区长度封顶，绝无递归/死循环。
fn skip_dns_name(buf: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    while pos < buf.len() {
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        pos += 1 + len as usize;
    }
    None
}

/// 解析 DNS 响应中的 A 记录（校验事务 ID / QR / RCODE，忽略 CNAME 等非 A 记录）。
fn parse_dns_a_response(buf: &[u8], query_id: u16) -> Vec<std::net::Ipv4Addr> {
    let mut out = Vec::new();
    if buf.len() < 12 {
        return out;
    }
    if u16::from_be_bytes([buf[0], buf[1]]) != query_id {
        return out;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 || flags & 0x000F != 0 {
        return out; // 不是响应，或 RCODE != NOERROR
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = match skip_dns_name(buf, pos) {
            Some(p) => p,
            None => return out,
        };
        pos += 4; // QTYPE + QCLASS
        if pos > buf.len() {
            return out;
        }
    }
    for _ in 0..an {
        pos = match skip_dns_name(buf, pos) {
            Some(p) => p,
            None => return out,
        };
        if pos + 10 > buf.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            return out;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = std::net::Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            if !is_virtual_speedtest_ip(std::net::IpAddr::V4(ip)) && !out.contains(&ip) {
                out.push(ip);
            }
        }
        pos += rdlen;
    }
    out
}

/// 【APP66 任务5.1】异步 UDP DNS A 查询：223.5.5.5 → 119.29.29.29 依次兜底，
/// 单服务器超时 800ms；完全不触碰系统 getaddrinfo / mDNSResponder。
async fn resolve_ipv4_via_udp_dns(domain: &str) -> Vec<std::net::Ipv4Addr> {
    for server in ["223.5.5.5:53", "119.29.29.29:53"] {
        let ips = udp_dns_query_ipv4(domain, server).await;
        if !ips.is_empty() {
            return ips;
        }
    }
    Vec::new()
}

/// 【APP84 任务1.1】对单个公共 DNS 服务器做一次 UDP A 查询（超时 800ms）。
/// 供 `go_lan` 的节点域名预解析并发调用（阿里 / 腾讯双通道）。
pub(crate) async fn udp_dns_query_ipv4(domain: &str, server: &str) -> Vec<std::net::Ipv4Addr> {
    let Some((query, id)) = build_dns_a_query(domain) else {
        return Vec::new();
    };
    let Ok(socket) = tokio::net::UdpSocket::bind(("0.0.0.0", 0)).await else {
        return Vec::new();
    };
    if socket.connect(server).await.is_err() {
        return Vec::new();
    }
    if socket.send(&query).await.is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 1500];
    let recv =
        tokio::time::timeout(std::time::Duration::from_millis(800), socket.recv(&mut buf)).await;
    let Ok(Ok(n)) = recv else {
        return Vec::new();
    };
    parse_dns_a_response(&buf[..n], id)
}

static SPEEDTEST_DOH_CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();

/// 解析节点服务器的真实 IPv4：DoH（223.5.5.5）优先，失败回退异步 UDP DNS
/// 【APP66 任务5.1】不再调用系统 getaddrinfo / lookup_host
async fn resolve_real_ipv4s(server: &str, _port: u16, _timeout_ms: u32) -> Vec<std::net::Ipv4Addr> {
    if let Ok(ip) = server.trim().parse::<std::net::Ipv4Addr>() {
        return if is_virtual_speedtest_ip(std::net::IpAddr::V4(ip)) {
            Vec::new()
        } else {
            vec![ip]
        };
    }
    let mut out: Vec<std::net::Ipv4Addr> = doh_alias_ipv4(server).await;
    if out.is_empty() {
        // 【APP66 任务5.1】系统 DNS 兜底 → 纯异步 UDP DNS（不经过 mDNSResponder）
        out = resolve_ipv4_via_udp_dns(server).await;
    }
    out
}

/// 【APP84 任务1.1】阿里 DoH（223.5.5.5:443）一次性 A 记录查询。
/// 供 `go_lan` 的节点域名预解析在 UDP 53 双通道全部失败后兜底。
pub(crate) async fn doh_alias_ipv4(server: &str) -> Vec<std::net::Ipv4Addr> {
    let mut out: Vec<std::net::Ipv4Addr> = Vec::new();
    let client = SPEEDTEST_DOH_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(2500))
            .connect_timeout(std::time::Duration::from_millis(1500))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    });
    if let Ok(resp) = client
        .get("https://223.5.5.5/resolve")
        .query(&[("name", server), ("type", "A")])
        .send()
        .await
        && let Ok(json) = resp.json::<serde_json::Value>().await
        && let Some(answers) = json.get("Answer").and_then(|a| a.as_array())
    {
        for a in answers {
            if let Some(ip) = a
                .get("data")
                .and_then(|d| d.as_str())
                .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
                && !is_virtual_speedtest_ip(std::net::IpAddr::V4(ip))
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out
}

/// 【APP56 任务2】构造最小 TLS 1.2 ClientHello（携带 SNI）。
/// 仅用于向真实公网服务器发起一次真实握手往返，不校验证书。
fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let host = if sni.trim().is_empty() {
        "localhost"
    } else {
        sni.trim()
    };
    let host_bytes = host.as_bytes();
    // SNI extension body: server_name_list
    let mut sni_ext = Vec::with_capacity(host_bytes.len() + 5);
    let list_len = (host_bytes.len() + 3) as u16;
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host_bytes);
    // extension: type 0x0000 (server_name) + len
    let mut extensions = Vec::with_capacity(sni_ext.len() + 4);
    extensions.extend_from_slice(&0u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext);

    let mut body = Vec::with_capacity(64 + extensions.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0x11u8; 32]); // client random（内容无需真实）
    body.push(0x00); // session id length
    let suites: &[u8] = &[
        0xc0, 0x2f, 0xc0, 0x2b, 0xc0, 0x30, 0xc0, 0x2c, 0xcc, 0xa8, 0x13, 0x01, 0x13, 0x02,
    ];
    body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    body.extend_from_slice(suites);
    body.push(0x01); // compression methods length
    body.push(0x00); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::with_capacity(body.len() + 4);
    handshake.push(0x01); // client_hello
    let blen = body.len() as u32;
    handshake.push((blen >> 16) as u8);
    handshake.push((blen >> 8) as u8);
    handshake.push(blen as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(handshake.len() + 5);
    record.push(0x16); // handshake record
    record.extend_from_slice(&[0x03, 0x01]); // record version
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// 【APP56 任务2】真实公网 TCP + TLS 握手往返测速（严禁产生 `< 5 ms` 假值）：
/// 1. 按顺序尝试预解析出的合法公网 IPv4（最多 4 个）；
/// 2. TCP 建连后立即发送 TLS ClientHello，读取服务端返回的首个 TLS 记录字节，
///    确保数据包真正跨越公网到达远端并返回，而非本机网卡伪造的 SYN-ACK；
/// 3. 总耗时 `< 5 ms`（低于物理光纤极限的本机回环真值）一律拒绝并记为超时。
async fn measure_tls_handshake_delay(
    ips: &[std::net::Ipv4Addr],
    port: u16,
    sni: &str,
    timeout_ms: u64,
) -> Option<u64> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let hello = build_tls_client_hello(sni);
    for ip in ips.iter().take(4) {
        let start = std::time::Instant::now();
        let addr = std::net::SocketAddr::from((*ip, port));
        let probe = async {
            let mut stream = tokio::net::TcpStream::connect(addr).await.ok()?;
            stream.write_all(&hello).await.ok()?;
            let mut buf = [0u8; 16];
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 { None } else { Some(()) }
        };
        if let Ok(Some(())) =
            tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), probe).await
        {
            let ms = start.elapsed().as_millis() as u64;
            // 硬性防假校验：低于 5ms 视为本机回环 / FakeIP 干扰，不予采纳
            if ms >= 5 {
                return Some(ms);
            }
        }
    }
    None
}

pub(crate) async fn measure_offline_node_delay(
    server: &str,
    port: u16,
    timeout_ms: u32,
) -> Option<u64> {
    let ips = resolve_real_ipv4s(server, port, timeout_ms).await;
    measure_tls_handshake_delay(&ips, port, server, timeout_ms as u64).await
}

/// 获取自定义规则（规则页编辑器；Clash 行格式，顺序即优先级）
#[tauri::command]
pub async fn get_custom_rules(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(crate::core::store::load_custom_rules(&state.data_dir))
}

/// 保存自定义规则（Pro 专属；内核运行中自动重载生效）
#[tauri::command]
pub async fn save_custom_rules(
    rules: Vec<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !state.is_pro_active() {
        return Err("自定义分流规则需要 Prism Pro 授权".into());
    }
    // 【APP48 任务4】隐身保护：禁止任何针对授权服务域名/隐身 IP 的拦截规则，
    // 防止用户或恶意配置把 prism.sarl 打进 REJECT，导致授权校验永久失败。
    let filtered: Vec<String> = rules
        .into_iter()
        .filter(|rule| {
            let lower = rule.to_ascii_lowercase();
            let target_auth = crate::core::license::is_stealth_protected_host_or_ip(&lower);
            let is_block =
                lower.contains("reject") || lower.contains("block") || lower.contains("drop");
            if target_auth && is_block {
                tracing::warn!("已忽略针对授权服务的拦截规则: {rule}");
                false
            } else {
                true
            }
        })
        .collect();
    // 【APP54 任务3】规则模块：保存后输出真实汇总（按类型计数）
    {
        let mut by_type: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for r in &filtered {
            let kind = r.split(',').next().unwrap_or("UNKNOWN").trim().to_string();
            *by_type.entry(kind).or_insert(0) += 1;
        }
        let summary: Vec<String> = by_type.iter().map(|(k, v)| format!("{k}×{v}")).collect();
        crate::core::logger::info(
            crate::core::logger::MOD_RULE,
            &format!(
                "规则已保存：共 {} 条（{}），出站模式: {:?}",
                filtered.len(),
                if summary.is_empty() {
                    "无".to_string()
                } else {
                    summary.join("、")
                },
                state.settings.read().outbound_mode
            ),
        );
    }
    crate::core::store::save_custom_rules(&state.data_dir, &filtered)
        .map_err(|_| "保存自定义规则失败，请稍后重试".to_string())?;
    crate::core::backup::schedule_auto_backup(app.clone());
    if *state.status.read() == CoreStatus::Running {
        reload_running_core(&app, &state).await?;
        // 【APP55 任务5】规则变更属于 Rule 类别，不能混入内核日志
        crate::core::logger::info(
            crate::core::logger::MOD_RULE,
            "规则变更已热重载内核配置（无需重新启动 VPN）",
        );
    }
    Ok(())
}

/// 当前启用订阅数
fn enabled_subscription_count(state: &AppState) -> usize {
    crate::core::store::load_subscriptions(&state.data_dir)
        .iter()
        .filter(|r| r.enabled)
        .count()
}

/// 内核运行中至少需要一条启用订阅，避免走"重启时 profile 为空"的异常停机路径
fn ensure_not_last_enabled(state: &AppState) -> Result<(), String> {
    if *state.status.read() == CoreStatus::Running && enabled_subscription_count(state) <= 1 {
        return Err("内核运行中至少需要保留一条启用订阅：请先停止内核，再执行该操作".into());
    }
    Ok(())
}

/// 启停单条订阅（多订阅模型；内核运行中自动重启生效）
#[tauri::command]
pub async fn toggle_subscription(
    url: String,
    enabled: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    // 停用最后一条启用订阅前拦截（启用操作无需拦截）
    if !enabled {
        ensure_not_last_enabled(&state)?;
    }

    let found = crate::core::store::set_subscription_enabled(&state.data_dir, &url, enabled)
        .map_err(|e| format!("更新订阅状态失败: {e}"))?;
    if !found {
        return Err("订阅记录不存在".into());
    }
    // 【APP51 任务1】订阅启停第一时间清理失效节点并中止旧探测
    purge_disabled_or_deleted_subscription_nodes(&state);
    if *state.status.read() == CoreStatus::Running {
        reload_running_core(&app, &state).await?;
    }
    Ok(())
}

/// 删除一条订阅记录（同时移除其 profile 文件；内核运行中自动重启生效）
#[tauri::command]
pub async fn delete_subscription(
    url: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    // 目标为启用状态时，删除前校验是否为最后一条
    let target_enabled = crate::core::store::load_subscriptions(&state.data_dir)
        .iter()
        .any(|r| r.url == url && r.enabled);
    if target_enabled {
        ensure_not_last_enabled(&state)?;
    }

    let removed = crate::core::store::delete_subscription(&state.data_dir, &url)
        .map_err(|e| format!("删除订阅失败: {e}"))?;
    if removed {
        std::fs::remove_file(crate::core::store::profile_path(&state.data_dir, &url)).ok();
        // 【APP51 任务1】删除订阅后立即清理其全部节点缓存与失效选中节点
        purge_disabled_or_deleted_subscription_nodes(&state);
        // Pro/买断：静默上报云端删除（其他设备下次对账时同步删除）
        // 【ACP7 任务1】本地手动节点订阅不参与云端同步
        if !crate::core::subscription::is_local_subscription(&url) {
            let app2 = app.clone();
            let url2 = url.clone();
            tauri::async_runtime::spawn(async move {
                super::super::core::sync_links::push_delete(&app2, &url2).await;
            });
        }
        if *state.status.read() == CoreStatus::Running {
            reload_running_core(&app, &state).await?;
        }
    }
    Ok(removed)
}

/// 上次自动全量同步时间戳（Unix 秒）；0 = 从未同步。
/// 启动循环每小时都会触发对账，全量节点刷新以 24h 节流防重复下载。
static LAST_AUTO_SYNC: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// 【APP6 任务3】激活 Pro / 启动校验 Pro 有效后：自动开启云端同步并拉取
/// 云端订阅列表（云端空而本地有则上传备份），拉取完成后立即自动下载并
/// 解析所有启用订阅的最新节点，全程零手动干预。
///
/// 触发时机：
/// A. `activate_pro` 激活成功后立即 spawn；
/// B. APP 启动校验 Pro 有效后（lib.rs 启动循环首轮；内部 24h 节流）；
/// C. `refresh_entitlement`「立即校验」确认有效后。
///
/// 内核运行中时先停机，全部订阅刷新完再一次性重启恢复，避免逐条刷新
/// 反复重启内核。全程写 [Sub] 模块日志。
pub async fn auto_sync_and_refresh_subscriptions(app: AppHandle) {
    use std::sync::atomic::Ordering;
    let log = crate::core::logger::MOD_SUB;
    let state = app.state::<AppState>();

    // 资格自校验：未解锁或服务端未允许云同步时静默返回
    let ent = state.entitlement.read().clone();
    if !ent.is_unlocked() || !ent.sync_available {
        return;
    }
    if crate::core::license::cached_credentials(&state.data_dir).is_none() {
        return;
    }
    // 24h 全量刷新节流（reconcile 本身幂等且轻量，可重复执行）
    let now = crate::core::license::now_unix();
    let last = LAST_AUTO_SYNC.load(Ordering::Relaxed);
    if last > 0 && now - last < 24 * 3600 {
        return;
    }
    if AUTO_SUB_REFRESH_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _guard = AutoSubRefreshGuard;
    LAST_AUTO_SYNC.store(now, Ordering::Relaxed);

    crate::core::logger::info(log, "Pro 授权有效，自动开启云端订阅同步并更新节点...");
    // APP37 任务1.2：VPN 运行期间绝不调用 vpn_stop / vpn_start 重启隧道
    //（任何平台）：重启会打断在网用户且移动端 50MB Jetsam 下重启必崩。
    // 后台同步只更新磁盘/内存中的订阅缓存，正在运行的隧道保持不变，
    // 新节点随下次启动自然生效。
    let before = crate::core::store::load_subscriptions(&state.data_dir);

    // 1. 对账云端订阅链接（云端有 → 拉取合并；云端空而本地有 → 上传备份）
    crate::core::sync_links::reconcile(&app).await;
    let after = crate::core::store::load_subscriptions(&state.data_dir);
    let pulled = after.len().saturating_sub(before.len());
    if pulled > 0 {
        crate::core::logger::info(
            log,
            &format!("已从云端同步 {pulled} 条订阅链接，开始下载最新节点..."),
        );
        let _ = app.emit("subscriptions://changed", ());
    }

    // 2. 立即下载并解析全部启用订阅的最新节点
    let mut ok = 0usize;
    let mut fail = 0usize;
    for r in after.iter().filter(|r| r.enabled) {
        let url = r.url.clone();
        match refresh_subscription(&app, &state, &url).await {
            Ok(()) => {
                ok += 1;
                crate::core::logger::info(
                    log,
                    &format!(
                        "订阅节点更新成功: {}",
                        crate::core::logger::mask_url_for_log(&url)
                    ),
                );
            }
            Err(e) => {
                fail += 1;
                crate::core::logger::warn(
                    log,
                    &format!(
                        "订阅节点更新失败（{}）: {}",
                        crate::core::logger::mask_url_for_log(&url),
                        crate::core::logger::sanitize_error_detail(&e)
                    ),
                );
            }
        }
    }
    crate::core::logger::info(
        log,
        &format!("自动同步完成：{ok} 个订阅成功 / {fail} 个失败"),
    );
    if ok > 0 {
        // 同步记入今日已自动更新日期，防止 5 秒后启动的 auto_update_subscriptions_daily
        // 重复下载同一订阅并再次软重启内核（避免刚启动就双次软重启 + 流量归零）
        let bj_now = crate::core::logger::beijing_now_string();
        let today_date = bj_now.get(..10).unwrap_or("0000-00-00").to_string();
        let mut settings = state.settings.read().clone();
        if settings.last_auto_update_subs_date != today_date {
            settings.last_auto_update_subs_date = today_date;
            let _ = state.save_settings(settings);
        }
        let _ = app.emit("proxies://changed", ());
        // 【APP6 任务3】激活同步完成通知（前端 toast 提示用户节点已更新）
        let _ = app.emit(
            "subscriptions://auto-synced",
            serde_json::json!({ "ok": ok, "fail": fail }),
        );
    }
}

/// 激活码激活（邮箱+授权码；联网校验；服务端签名后本地缓存授权）
#[tauri::command]
pub async fn activate_pro(
    code: String,
    email: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<EntitlementStatus, String> {
    let data_dir = state.data_dir.clone();
    let settings = state.settings.read().clone();
    let next = crate::core::license::activate(&data_dir, &settings, &code, &email)
        .await
        .map_err(|e| sanitize_err(&e.to_string()))?;
    state.apply_entitlement(next.clone());
    // 激活成功：清除历史剥夺原因，前端横幅随 proUnlocked=true 一并消失
    if next.is_unlocked() {
        crate::core::app_control::clear_revoke_reason(&data_dir);
        // 【APP6 任务3】激活成功后立即自动同步云端订阅并刷新全部节点
        crate::core::logger::info(
            crate::core::logger::MOD_PRO,
            "Pro 激活成功，已触发云端订阅自动同步",
        );
        tauri::async_runtime::spawn(async move {
            auto_sync_and_refresh_subscriptions(app).await;
        });
    }
    Ok(next)
}

/// 查询当前授权状态（读内存，不联网）
#[tauri::command]
pub async fn get_entitlement(state: State<'_, AppState>) -> Result<EntitlementStatus, String> {
    Ok(state.entitlement.read().clone())
}

/// 读取最近一次授权剥夺原因（IPA-3 任务2：unbound / expired / null）。
/// 前端启动时调用一次，保证重启后横幅仍是「设备已解绑」而不是「已到期」。
#[tauri::command]
pub async fn get_revoke_reason(state: State<'_, AppState>) -> Result<Option<String>, String> {
    Ok(crate::core::app_control::load_revoke_reason(
        &state.data_dir,
    ))
}

/// 查询当前远程管控阻断态（消除启动阶段 spawn_startup_check 早于前端注册监听的竞态）
#[tauri::command]
pub async fn get_control_block(
    state: State<'_, AppState>,
) -> Result<Option<crate::core::app_control::ControlBlock>, String> {
    Ok(state.control_block.read().clone())
}

/// 查询当前版本生命周期策略（ok / optional / warn / force）
#[tauri::command]
pub async fn get_version_policy(
    state: State<'_, AppState>,
) -> Result<Option<crate::core::app_control::VersionPolicy>, String> {
    Ok(state.version_policy.read().clone())
}

/// 手动立即重新检查管控与版本更新状态（弹窗「重新检查」与设置页「软件版本」共用，跳过 30 分钟目录缓存）
#[tauri::command]
pub async fn recheck_app_control(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<crate::core::app_control::AppControlSnapshot, String> {
    crate::core::app_control::recheck_control_now(&app, &state).await
}

/// 读取本机设备 ID（激活绑定与设置页展示用；首次调用时生成并落盘）
#[tauri::command]
pub async fn get_device_id(state: State<'_, AppState>) -> Result<String, String> {
    crate::core::license::device_id(&state.data_dir).map_err(|e| sanitize_err(&e.to_string()))
}

/// 【ACP7 任务2】只同步席位（used_seats / max_seats）实时值：
/// 授权信息弹窗打开 / 「校验」按钮点击时调用，绝不修改授权有效性。
#[tauri::command]
pub async fn sync_license_seats(state: State<'_, AppState>) -> Result<EntitlementStatus, String> {
    let settings = state.settings.read().clone();
    match crate::core::license::refresh_seats_only(&state.data_dir, &settings).await {
        Some(ent) => {
            state.apply_entitlement(ent.clone());
            Ok(ent)
        }
        // 网络失败 / 未激活：保留内存现有席位，绝不清空
        None => Ok(state.entitlement.read().clone()),
    }
}

/// 主动联网刷新授权（设置页「立即校验」按钮；APP-7：改用权威 runtime 校验，
/// 自动感知解绑/过期/plan 缺失并执行授权级熔断）
#[tauri::command]
pub async fn refresh_entitlement(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<EntitlementStatus, String> {
    let settings = state.settings.read().clone();
    let mut ent = match crate::core::app_control::force_runtime_check(&app, &state).await {
        Ok((ent, _revoke_msg)) => ent,
        Err(err) => {
            // 若已被服务端管控阻断（allowed=false），直接返回阻断提示，禁止走容灾绕过
            if state.control_block.read().is_some() {
                return Err(sanitize_err(&err));
            }
            // 【实时席位容灾】/api/app/check 直连可能因后台心跳占锁或直连超时失败，
            // 改用具备代理/DoH 四级容灾的 /api/license/status 强制校验并返回最新授权与实时席位。
            match crate::core::license::verify_remote_forced(&state.data_dir, &settings).await {
                Ok(fallback_ent) => {
                    state.apply_entitlement(fallback_ent.clone());
                    fallback_ent
                }
                Err(_) => return Err(sanitize_err(&err)),
            }
        }
    };
    // 【ACP7 任务2】校验按钮同时刷新席位实时值（/app/check 不含 used_seats，由 /license/status 补齐）
    if ent.is_unlocked() || (ent.status == "active" && ent.buyout_out_of_scope) {
        // 【APC8 任务2】「立即校验」同时做静默续期（剩余 <6h 才真正请求）
        crate::core::license::ensure_token_fresh(&state.data_dir, &settings).await;
        if let Some(seats) =
            crate::core::license::refresh_seats_only(&state.data_dir, &settings).await
        {
            ent.max_seats = seats.max_seats.or(ent.max_seats);
            ent.used_seats = seats.used_seats.or(ent.used_seats);
            ent.sync_available = seats.sync_available;
            ent.last_verified_at = seats.last_verified_at;
            state.apply_entitlement(ent.clone());
        }
    }
    // 【APP6 任务3】校验确认 Pro 有效：自动同步云端订阅并刷新节点
    //（reconcile 内部自校验同步资格并幂等去重；auto_sync 内部 24h 节流）
    if ent.is_unlocked() {
        let app2 = app.clone();
        tauri::async_runtime::spawn(async move {
            auto_sync_and_refresh_subscriptions(app2).await;
        });
    }
    Ok(ent)
}

/// 移除本机授权：清理本地授权/同步缓存文件，并自动关闭依赖 Pro 授权的开关
/// （Go AIM / Go Lan / Go Cus 落盘保存为关闭），防止移除授权后后台仍残留运行
/// Pro 模块。所有清理均为 best-effort，绝不导致移除失败。
///
/// 【APP28 任务3】零等待：先同步捕获解绑凭据 → 立即删除本地授权文件、关闭
/// Pro 模块并广播状态 → 服务端解绑（POST /api/license/deactivate）放入
/// `tauri::async_runtime::spawn` 后台异步执行，前端 1ms 内即可收到 Ok。
#[tauri::command]
pub async fn deactivate_pro(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<EntitlementStatus, String> {
    // 【APP48 任务6】Alpha 内测 Key 只能绑定 1 台设备，用户端不支持自行解绑
    // （服务端 /license/deactivate 亦返回 403 alpha_unbind_not_allowed）。
    if state.entitlement.read().alpha {
        return Err("内测授权不支持自行解绑，请联系管理员解绑后再更换设备".into());
    }
    // 解绑凭据（license_key / email / device_id）存在 license.dat 内，
    // 必须在下方本地清理前同步捕获，随后交给后台任务异步上报。
    let binding = {
        let settings = state.settings.read().clone();
        crate::core::license::ReleaseBinding::capture(&state.data_dir, &settings)
    };

    // 本地清理（同步、纯磁盘操作）：license.dat / license_cache.json /
    // sync_links.json；runtime_cache.json 一并清除避免残留旧感知数据。
    let next = crate::core::license::deactivate(&state.data_dir);
    let _ = std::fs::remove_file(state.data_dir.join("runtime_cache.json"));
    state.apply_entitlement(next.clone());
    // 用户主动移除授权：不是「被解绑/已到期」，清掉历史原因避免误弹横幅
    crate::core::app_control::clear_revoke_reason(&state.data_dir);

    let had_pro_kernel = {
        let lan_on = state.go_lan.read().enabled;
        let cus_on = state.go_cus.read().enabled;
        let has_rules = !crate::core::store::load_custom_rules(&state.data_dir).is_empty();
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        let desktop_tun = *state.mode.read() == RunMode::Tun;
        #[cfg(any(target_os = "ios", target_os = "android"))]
        let desktop_tun = false;
        lan_on || cus_on || has_rules || desktop_tun
    };

    // Go AIM：落盘关闭 + 清理锁定节点并通知前端
    let mut settings = state.settings.read().clone();
    settings.go_aim_enabled = false;
    let _ = state.save_settings(settings);
    *state.aim_locked_node.write() = None;
    let _ = app.emit(
        crate::core::go_aim::AIM_EVENT,
        serde_json::json!({ "locked": null }),
    );

    // Go Lan / Go Cus：落盘关闭并同步内存状态
    let mut lan = state.go_lan.read().clone();
    if lan.enabled {
        lan.enabled = false;
        let _ = crate::core::go_lan::save(&state.data_dir, &lan);
        *state.go_lan.write() = lan;
    }
    let mut cus = state.go_cus.read().clone();
    if cus.enabled {
        cus.enabled = false;
        let _ = crate::core::go_cus::save(&state.data_dir, &cus);
        *state.go_cus.write() = cus;
    }

    // 若内核运行中且已挂载 Go Lan / Go Cus / 自定义规则 / 桌面 TUN，异步重载剥离 Pro 路由，保持基础 VPN 不断开
    if had_pro_kernel && *state.status.read() == CoreStatus::Running {
        let app_reload = app.clone();
        tauri::async_runtime::spawn(async move {
            let st = app_reload.state::<AppState>();
            if let Err(e) = reload_running_core(&app_reload, &st).await {
                tracing::warn!("反激活后热重载剥离 Pro 配置失败: {e}");
            }
        });
    }

    // 服务端解绑：后台异步执行，不阻塞前端返回（失败静默忽略）
    if let Some(binding) = binding {
        tauri::async_runtime::spawn(async move {
            let _ = binding.notify().await;
        });
    }

    Ok(next)
}

/// 【APC4 任务1.2】解绑本机（反激活）：先调用 `POST /api/license/deactivate-app`
/// 释放服务端席位，成功（200/404）后才清除本地授权；失败保留本地状态。
/// 试用版 / Alpha 内测版由 `license::deactivate_device` 前置拦截。
#[tauri::command]
pub async fn deactivate_license_device(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<EntitlementStatus, String> {
    let settings = state.settings.read().clone();
    let next = crate::core::license::deactivate_device(&state.data_dir, &settings)
        .await
        .map_err(|e| sanitize_err(&e.to_string()))?;

    let had_pro_kernel = {
        let lan_on = state.go_lan.read().enabled;
        let cus_on = state.go_cus.read().enabled;
        let has_rules = !crate::core::store::load_custom_rules(&state.data_dir).is_empty();
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        let desktop_tun = *state.mode.read() == RunMode::Tun;
        #[cfg(any(target_os = "ios", target_os = "android"))]
        let desktop_tun = false;
        lan_on || cus_on || has_rules || desktop_tun
    };

    state.apply_entitlement(next.clone());
    crate::core::app_control::disable_pro_switches(state.inner());
    if had_pro_kernel && *state.status.read() == CoreStatus::Running {
        let app_reload = app.clone();
        tauri::async_runtime::spawn(async move {
            let st = app_reload.state::<AppState>();
            if let Err(e) = reload_running_core(&app_reload, &st).await {
                tracing::warn!("解绑设备后热重载剥离 Pro 配置失败: {e}");
            }
        });
    }
    crate::core::app_control::persist_revoke_reason(
        &state.data_dir,
        crate::core::app_control::REVOKE_DEACTIVATED,
    );
    crate::core::app_control::emit_license_revoked(
        &app,
        crate::core::app_control::REVOKE_DEACTIVATED,
        Some(&next),
    );
    // 重要日志：解绑会释放付费席位，必须留痕
    crate::core::logger::info(
        crate::core::logger::MOD_PRO,
        "[重要] 用户在本机主动解绑授权设备，服务端席位已释放，Pro 开关已全部关闭",
    );
    Ok(next)
}

/// 【APC4 任务1.3】前台 60s / 切回前台的授权在线复核。
/// 本地未激活时直接返回当前状态；网络故障保持现有授权（不降级）。
#[tauri::command]
pub async fn poll_license_status(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<EntitlementStatus, String> {
    if crate::core::license::get_saved_license_key(&state.data_dir).is_none() {
        return Ok(state.entitlement.read().clone());
    }
    let settings = state.settings.read().clone();
    let (ent, reason) = crate::core::license::recheck_online(&state.data_dir, &settings)
        .await
        .map_err(|e| sanitize_err(&e.to_string()))?;
    let had_pro_kernel = {
        let lan_on = state.go_lan.read().enabled;
        let cus_on = state.go_cus.read().enabled;
        let has_rules = !crate::core::store::load_custom_rules(&state.data_dir).is_empty();
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        let desktop_tun = *state.mode.read() == RunMode::Tun;
        #[cfg(any(target_os = "ios", target_os = "android"))]
        let desktop_tun = false;
        lan_on || cus_on || has_rules || desktop_tun
    };
    state.apply_entitlement(ent.clone());
    if let Some(reason) = reason {
        crate::core::app_control::persist_revoke_reason(&state.data_dir, &reason);
        crate::core::app_control::disable_pro_switches(state.inner());
        if had_pro_kernel && *state.status.read() == CoreStatus::Running {
            let app_reload = app.clone();
            tauri::async_runtime::spawn(async move {
                let st = app_reload.state::<AppState>();
                if let Err(e) = reload_running_core(&app_reload, &st).await {
                    tracing::warn!("在线复核剥夺授权后热重载剥离 Pro 配置失败: {e}");
                }
            });
        }
        crate::core::app_control::emit_license_revoked(&app, &reason, Some(&ent));
    }
    Ok(ent)
}

/// 授权到期收口函数：启动加载 / 每 10 秒巡检 / 手动校验任一路径检测到到期后
/// 统一调用——强制关闭全部 Pro 专属功能、清理运行态、按新配置重载内核，
/// 并向前端广播 expired 与专门的 `pro://expired` 通知。
pub(crate) async fn terminate_pro_features_on_expiry(app: &AppHandle, state: &AppState) {
    // 1. 本地缓存同步落盘为 expired（重启后不会被旧缓存复活）
    match crate::core::license::mark_expired(&state.data_dir) {
        Some(next) => state.apply_entitlement(next),
        None => {
            if state.entitlement.read().status != "expired" {
                let mut ent = state.entitlement.read().clone();
                ent.status = "expired".into();
                state.apply_entitlement(ent);
            }
        }
    }

    // 2. 强制关闭 Pro 专属开关并落盘
    let mut settings = state.settings.read().clone();
    settings.go_aim_enabled = false;
    let _ = state.save_settings(settings);

    let mut lan = state.go_lan.read().clone();
    if lan.enabled {
        lan.enabled = false;
        let _ = crate::core::go_lan::save(&state.data_dir, &lan);
        *state.go_lan.write() = lan;
    }
    let mut cus = state.go_cus.read().clone();
    if cus.enabled {
        cus.enabled = false;
        let _ = crate::core::go_cus::save(&state.data_dir, &cus);
        *state.go_cus.write() = cus;
    }

    // 3. 清空 Go AIM 运行态并通知前端
    state.aim_results.write().clear();
    *state.aim_locked_node.write() = None;
    let _ = app.emit(
        crate::core::go_aim::AIM_EVENT,
        serde_json::json!({ "locked": null }),
    );

    // 4. 内核运行中：按关闭 Pro 功能后的配置重载，剥离回家隧道与覆写规则
    if *state.status.read() == CoreStatus::Running
        && let Err(e) = reload_running_core(app, state).await
    {
        tracing::error!("reload after license expiry failed: {e}");
    }

    // 5. 专门的到期通知（前端按 reason 渲染「授权已到期」专属横幅）
    let (zh, en) =
        crate::core::app_control::revoke_message(crate::core::app_control::REVOKE_EXPIRED);
    crate::core::app_control::emit_revoked(
        app,
        crate::core::app_control::REVOKE_EXPIRED,
        zh,
        en,
        None,
    );
    // 兼容旧前端：保留空 payload 的 pro://expired 广播
    let _ = app.emit("pro://expired", serde_json::json!({}));
}

/// 移动端商店收据上报（apple | google），服务端校验后签发授权
#[tauri::command]
pub async fn submit_receipt(
    store: String,
    receipt: serde_json::Value,
    state: State<'_, AppState>,
) -> Result<EntitlementStatus, String> {
    let data_dir = state.data_dir.clone();
    let settings = state.settings.read().clone();
    let next = crate::core::license::submit_store_receipt(&data_dir, &settings, &store, receipt)
        .await
        .map_err(|e| sanitize_err(&e.to_string()))?;
    state.apply_entitlement(next.clone());
    Ok(next)
}

/// 查询内核是否就位（不触发下载）
#[tauri::command]
pub async fn get_kernel_info(state: State<'_, AppState>) -> Result<KernelInfoDto, String> {
    Ok(kernel_info(&state))
}

/// 校验内核完整性（设置页按钮）。内核始终随包分发，本命令只做探测，
/// 缺失时给出明确指引，绝不联网下载
#[tauri::command]
pub async fn ensure_kernel(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<KernelInfoDto, String> {
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        let _ = app;
        // 【APP12 任务2】不再拼 "（内置）" 后缀——前端统一加 v 前缀展示
        *state.kernel_version.write() = Some(crate::core::kernel::EMBEDDED_VERSION.to_string());
        return Ok(kernel_info(&state));
    }
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        let _ = &app;
        let work_dir = state.work_dir();
        let path = resolve_kernel_path(&work_dir).map_err(|_| {
            "内核文件缺失（Prism 不会联网下载内核）：请重新安装 Prism；若被安全软件删除或隔离，请恢复后重试".to_string()
        })?;

        if let Some(version) = probe_version(&path).await {
            *state.kernel_version.write() = Some(version);
        }
        Ok(kernel_info(&state))
    }
}

/// macOS TUN 特权服务状态（供桌面设置页与仪表盘展示；非 macOS 返回 supported=false）
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MacOsTunHelperStatusDto {
    pub supported: bool,
    pub elevated: bool,
    pub installed: bool,
    pub up_to_date: bool,
    pub running_pid: u32,
    pub helper_version: Option<String>,
    pub expected_version: String,
}

#[cfg(target_os = "macos")]
fn collect_macos_tun_helper_status(work_dir: &std::path::Path) -> MacOsTunHelperStatusDto {
    let elevated = crate::platform::has_elevated_privilege();
    let expected_version = crate::platform::macos_tun_helper::HELPER_VERSION.to_string();
    let expected_sha = resolve_kernel_path(work_dir)
        .ok()
        .and_then(|p| crate::platform::macos_tun_helper::sha256_file_hex(&p).ok())
        .unwrap_or_default();

    match crate::platform::macos_tun_helper::probe_helper_status() {
        Ok(st) => {
            let up_to_date = st.is_up_to_date(&expected_sha);
            MacOsTunHelperStatusDto {
                supported: true,
                elevated,
                installed: true,
                up_to_date,
                running_pid: st.running_pid,
                helper_version: Some(st.version),
                expected_version,
            }
        }
        Err(_) => MacOsTunHelperStatusDto {
            supported: true,
            elevated,
            installed: false,
            up_to_date: false,
            running_pid: 0,
            helper_version: None,
            expected_version,
        },
    }
}

/// 查询 macOS TUN 权限服务状态（毫秒级无弹窗探测；非 macOS 恒返回 supported=false）
#[tauri::command]
pub async fn get_macos_tun_helper_status(
    state: State<'_, AppState>,
) -> Result<MacOsTunHelperStatusDto, String> {
    #[cfg(target_os = "macos")]
    {
        let work_dir = state.work_dir();
        tokio::task::spawn_blocking(move || collect_macos_tun_helper_status(&work_dir))
            .await
            .map_err(|e| format!("查询 macOS TUN 权限服务状态失败: {e}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = state;
        Ok(MacOsTunHelperStatusDto {
            supported: false,
            elevated: crate::platform::has_elevated_privilege(),
            installed: false,
            up_to_date: false,
            running_pid: 0,
            helper_version: None,
            expected_version: "1".to_string(),
        })
    }
}

/// 主动授权安装或修复重装 macOS TUN 特权服务（弹出一次系统管理员密码/触控 ID）
#[tauri::command]
pub async fn install_macos_tun_helper(
    state: State<'_, AppState>,
) -> Result<MacOsTunHelperStatusDto, String> {
    #[cfg(target_os = "macos")]
    {
        let work_dir = state.work_dir();
        let binary_path = resolve_kernel_path(&work_dir).map_err(|e| {
            let msg = "内核文件缺失（Prism 不会联网下载内核）：请重新安装 Prism";
            log_cmd_error("安装 macOS TUN 权限服务前解析内核失败", format!("{msg} ({e})"));
            msg.to_string()
        })?;
        let wd = work_dir.clone();
        tokio::task::spawn_blocking(move || {
            crate::platform::macos_tun_helper::install_or_repair_helper(&binary_path, &wd)
        })
        .await
        .map_err(|e| format!("安装 macOS TUN 权限服务任务异常: {e}"))?
        .map_err(|e| {
            log_cmd_error("安装 macOS TUN 权限服务失败", e.detail());
            with_code(e.user_message(), ERR_VPN_PERMISSION_DENIED)
        })?;
        tokio::task::spawn_blocking(move || collect_macos_tun_helper_status(&work_dir))
            .await
            .map_err(|e| format!("刷新 macOS TUN 权限服务状态失败: {e}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = state;
        Err("当前系统无需 macOS TUN 权限服务".into())
    }
}

/// 卸载 macOS TUN 特权服务（若当前处于 TUN 运行态则先停止并切回系统代理）
#[tauri::command]
pub async fn uninstall_macos_tun_helper(
    state: State<'_, AppState>,
) -> Result<MacOsTunHelperStatusDto, String> {
    #[cfg(target_os = "macos")]
    {
        if *state.mode.read() == RunMode::Tun {
            if *state.status.read() == CoreStatus::Running {
                let _ = state.transition(CoreStatus::Stopping);
                let _ = do_stop(&state).await;
                *state.started_at.write() = None;
                let _ = state.transition(CoreStatus::Stopped);
            }
            *state.mode.write() = RunMode::SystemProxy;
            let mut s = state.settings.read().clone();
            s.mode = RunMode::SystemProxy;
            let _ = state.save_settings(s);
        }
        let work_dir = state.work_dir();
        let wd = work_dir.clone();
        tokio::task::spawn_blocking(move || {
            crate::platform::macos_tun_helper::uninstall_helper(&wd)
        })
        .await
        .map_err(|e| format!("卸载 macOS TUN 权限服务任务异常: {e}"))?
        .map_err(|e| {
            log_cmd_error("卸载 macOS TUN 权限服务失败", e.detail());
            with_code(e.user_message(), ERR_VPN_PERMISSION_DENIED)
        })?;
        tokio::task::spawn_blocking(move || collect_macos_tun_helper_status(&work_dir))
            .await
            .map_err(|e| format!("刷新 macOS TUN 权限服务状态失败: {e}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = state;
        Err("当前系统无需 macOS TUN 权限服务".into())
    }
}

fn kernel_info(state: &AppState) -> KernelInfoDto {
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        // 【APP12 任务2】移动端始终返回纯版本号，不再带 "（内置）" 后缀
        let version = state
            .kernel_version
            .read()
            .clone()
            .or_else(|| Some(crate::core::kernel::EMBEDDED_VERSION.to_string()));
        KernelInfoDto {
            exists: true,
            path: None,
            version,
        }
    }
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        match resolve_kernel_path(&state.work_dir()) {
            Ok(path) => KernelInfoDto {
                exists: true,
                path: Some(path.to_string_lossy().to_string()),
                version: state.kernel_version.read().clone(),
            },
            Err(_) => KernelInfoDto {
                exists: false,
                path: None,
                version: None,
            },
        }
    }
}

/// 【APP48 任务4】从 Clash API `/connections` 响应中剥离 prism.sarl 隐身连接：
/// host / destinationIP / rulePayload 任一命中隐身白名单即整条丢弃，
/// 不计入连接列表，也不进入 ip→domain 缓存与聚合统计。
fn strip_stealth_connections(mut value: serde_json::Value) -> serde_json::Value {
    if let Some(arr) = value.get_mut("connections").and_then(|v| v.as_array_mut()) {
        arr.retain(|c| {
            let meta = c.get("metadata");
            let get = |key: &str| {
                meta.and_then(|m| m.get(key))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
            };
            !(crate::core::license::is_stealth_protected_host_or_ip(get("host"))
                || crate::core::license::is_stealth_protected_host_or_ip(get("destinationIP"))
                || crate::core::license::is_stealth_protected_host_or_ip(get("rulePayload")))
        });
    }
    value
}

#[tauri::command]
pub async fn get_connections(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    if !state.is_pro_active() {
        return Err("连接管理与流量分析需要 Prism Pro 授权".to_string());
    }
    state
        .kernel_api()
        .get_connections()
        .await
        .map(strip_stealth_connections)
        .map_err(|e| sanitize_err(&e.to_string()))
}

/// 关闭单条连接（连接页行内按钮）
#[tauri::command]
pub async fn close_connection(id: String, state: State<'_, AppState>) -> Result<(), String> {
    if !state.is_pro_active() {
        return Err("该功能需要有效的 Pro 授权".to_string());
    }
    state
        .kernel_api()
        .close_connection(&id)
        .await
        .map_err(|e| sanitize_err(&e.to_string()))
}

/// 关闭全部连接（连接页头部按钮）
#[tauri::command]
pub async fn close_all_connections(state: State<'_, AppState>) -> Result<(), String> {
    if !state.is_pro_active() {
        return Err("该功能需要有效的 Pro 授权".to_string());
    }
    state
        .kernel_api()
        .close_all_connections()
        .await
        .map_err(|e| sanitize_err(&e.to_string()))
}

/// 【APP49 任务4】清空分析聚合统计（分析页「清空统计」按钮）。
/// 聚合仅存于内存（AppState.analytics，无磁盘缓存），清空后前端经
/// get_runtime_snapshot 轮询自动拿到空数据；保留 last_seen 增量基准，
/// 避免仍活跃的连接被重复计数。
#[tauri::command]
pub async fn reset_analytics_stats(state: State<'_, AppState>) -> Result<(), String> {
    if !state.is_pro_active() {
        return Err("连接管理与流量分析需要 Prism Pro 授权".to_string());
    }
    state.reset_analytics();
    Ok(())
}

#[tauri::command]
pub async fn get_traffic_stats(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    // 实时流量走 WebSocket 事件（traffic://tick），此处返回持久化统计 + 当前连接快照
    let stats = crate::core::store::load_traffic_stats(&state.data_dir);
    let conns = state
        .kernel_api()
        .get_connections()
        .await
        .map(strip_stealth_connections)
        .unwrap_or_default();
    Ok(serde_json::json!({
        "stats": stats,
        "connections": conns,
    }))
}

/// 【APP69 任务4】目标地址是否为内网 / 回环 / FakeIP（这类流量不代表“转发已开始”）
fn is_private_destination(ip: &str) -> bool {
    let Ok(addr) = ip.parse::<std::net::IpAddr>() else {
        return false;
    };
    match addr {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                // CGNAT 100.64.0.0/10
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                // sing-box FakeIP 198.18.0.0/15
                || (o[0] == 198 && (18..=19).contains(&o[1]))
        }
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

/// 【APP69 任务4】[流量开始转发] 只认“真实代理转发”连接：
/// chains 必须存在且不含 direct / dns-direct / go-lan / reject，
/// 目标 IP 不能是内网、回环或 FakeIP。直连与 DNS 流量绝不触发该日志，
/// 杜绝刚启动（尚未真正转发）就误报。
fn is_forwarded_proxy_conn(conn: &serde_json::Value) -> bool {
    let Some(chains) = conn.get("chains").and_then(|v| v.as_array()) else {
        return false;
    };
    if chains.is_empty() {
        return false;
    }
    for chain in chains {
        let name = chain
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if name.contains("go-lan")
            || name == "golan"
            || name == "direct"
            || name.contains("dns-direct")
            || name == "reject"
            || name == "block"
            || name.contains("reject")
        {
            return false;
        }
    }
    let dest = conn
        .get("metadata")
        .and_then(|m| m.get("destinationIP"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    !is_private_destination(dest)
}

/// 【APP52 任务2 / APP58 任务1.2 / APP66 任务3】常驻后台遥测协程：
/// 1000ms 一轮低功耗采样（APP66 由 1500ms 收紧到稳定 1s，仪表盘丝滑插值）；
/// APP 处于后台（锁屏 / 切到其他 App）时**完全跳过 `/connections` 网络请求**，
/// 只复用上次缓存速率广播，让 Rust 主进程在后台保持近乎 0% CPU；
/// 回到前台后下一轮立即恢复真实采样。速率经 EMA(0.65/0.35) 平滑，
/// raw==0 且上次 <1KB/s 时归零，杜绝尾巴抖动与「速率卡死」。
/// 每个 tick 广播 `telemetry://tick`，前端仪表盘零延迟刷新，并在此处记录
/// 「[流量开始转发]」四阶段日志（每个节点会话仅一次）。
pub fn spawn_background_telemetry_worker(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut logged_node: Option<String> = None;
        let mut last_emitted_stopped = false;
        loop {
            let state = app.state::<AppState>();
            let running = *state.status.read() == CoreStatus::Running;
            let foreground = state
                .app_in_foreground
                .load(std::sync::atomic::Ordering::Relaxed);

            // 【低能耗优化】退后台（锁屏/切 App）时彻底停止向挂起的 WebView 发射
            // telemetry://tick，也不发起 /connections 探测；3s 轻量检查一次前台标志即可
            if !foreground {
                drop(state);
                tokio::time::sleep(std::time::Duration::from_millis(3000)).await;
                continue;
            }

            if !running {
                logged_node = None;
                if !last_emitted_stopped {
                    last_emitted_stopped = true;
                    let today = crate::core::store::today_total_bytes(&state.data_dir);
                    *state.today_bytes_cache.write() = today;
                    let selected = state.settings.read().selected_node.clone();
                    let _ = app.emit(
                        "telemetry://tick",
                        serde_json::json!({
                            "down": 0,
                            "up": 0,
                            "today": today,
                            "running": false,
                            "selectedNode": selected,
                        }),
                    );
                }
                drop(state);
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                continue;
            }
            last_emitted_stopped = false;

            let today = crate::core::store::today_total_bytes(&state.data_dir);
            *state.today_bytes_cache.write() = today;
            let selected = state.settings.read().selected_node.clone();
            let ws_fresh = state.has_fresh_ws_traffic(std::time::Duration::from_secs(2));
            let node_for_log = selected.clone().unwrap_or_else(|| "自动".into());
            // WS `/traffic` 健康且本节点已记录过首条转发日志时，直接复用单一权威波形样本，
            // 既避免与 WS 竞态产生锯齿，也省去每秒一次重复的 HTTP `/connections` 请求（更低功耗）
            if ws_fresh && logged_node.as_deref() == Some(node_for_log.as_str()) {
                let (up, down) = state
                    .traffic_history
                    .read()
                    .back()
                    .map(|s| (s.up, s.down))
                    .unwrap_or((0, 0));
                let _ = app.emit(
                    "telemetry://tick",
                    serde_json::json!({
                        "down": down,
                        "up": up,
                        "today": today,
                        "running": true,
                        "selectedNode": selected,
                    }),
                );
                drop(state);
                tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
                continue;
            }

            let api = state.kernel_api();
            let Ok(conn_json) = api.get_connections_with_timeout(1200).await else {
                // 探测失败：沿用上次速率（不做衰减、绝不归零闪断）
                let (down, up) = state
                    .last_traffic_sample
                    .lock()
                    .map(|s| (s.3, s.4))
                    .unwrap_or((0, 0));
                let _ = app.emit(
                    "telemetry://tick",
                    serde_json::json!({
                        "down": down, "up": up, "today": today,
                        "running": true, "selectedNode": selected,
                    }),
                );
                drop(state);
                tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
                continue;
            };

            let total_down = conn_json
                .get("downloadTotal")
                .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)))
                .unwrap_or(0);
            let total_up = conn_json
                .get("uploadTotal")
                .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)))
                .unwrap_or(0);
            // WS `/connections` 重连窗口内同步推进单调今日流量，避免切网瞬间数值停滞
            let _ = crate::core::store::set_current_session(
                &state.data_dir,
                total_down.saturating_add(total_up),
            );
            let today = crate::core::store::today_total_bytes(&state.data_dir);
            *state.today_bytes_cache.write() = today;

            let (down, up) = if ws_fresh {
                let (u, d) = state
                    .traffic_history
                    .read()
                    .back()
                    .map(|s| (s.up, s.down))
                    .unwrap_or((0, 0));
                let now = std::time::Instant::now();
                *state.last_traffic_sample.lock() = Some((now, total_down, total_up, d, u));
                (d, u)
            } else {
                let now = std::time::Instant::now();
                let mut sample = state.last_traffic_sample.lock();
                let (down, up) = match *sample {
                    Some((prev_t, prev_down, prev_up, last_down, last_up)) => {
                        let dt = now.duration_since(prev_t).as_secs_f64();
                        let (down, up) = if dt < 0.25 {
                            // 高频采样（<250ms）：沿用上次平滑值
                            (last_down, last_up)
                        } else {
                            let raw_down = if total_down >= prev_down {
                                (total_down - prev_down) as f64 / dt
                            } else if dt <= 15.0 {
                                // 内核软重启后累计归零：以新累计量按 dt 估算首帧速率，避免强行归零
                                total_down as f64 / dt.max(1.0)
                            } else {
                                0.0
                            };
                            let raw_up = if total_up >= prev_up {
                                (total_up - prev_up) as f64 / dt
                            } else if dt <= 15.0 {
                                total_up as f64 / dt.max(1.0)
                            } else {
                                0.0
                            };
                            // EMA 平滑：0.65 * prev + 0.35 * raw
                            let smooth_down = if raw_down == 0.0 && last_down < 1024 {
                                0.0
                            } else {
                                0.65 * last_down as f64 + 0.35 * raw_down
                            };
                            let smooth_up = if raw_up == 0.0 && last_up < 1024 {
                                0.0
                            } else {
                                0.65 * last_up as f64 + 0.35 * raw_up
                            };
                            (smooth_down as u64, smooth_up as u64)
                        };
                        *sample = Some((now, total_down, total_up, down, up));
                        (down, up)
                    }
                    None => {
                        *sample = Some((now, total_down, total_up, 0, 0));
                        (0, 0)
                    }
                };
                drop(sample);
                // WS `/traffic` 暂未就绪时由后台遥测直接同步写入 60s 波形队列，
                // 避免 get_runtime_snapshot 再去争抢 last_traffic_sample 造成 0 B/s 覆盖。
                let now_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let day = now_secs % 86400;
                let ts = format!("{:02}:{:02}:{:02}", day / 3600, day % 3600 / 60, day % 60);
                let mut hist = state.traffic_history.write();
                hist.push_back(crate::core::state::TrafficSample { time: ts, up, down });
                while hist.len() > 60 {
                    hist.pop_front();
                }
                (down, up)
            };

            // 【APP52 任务4】[流量开始转发]：选中节点会话内首次出现真实
            // download/upload 流量时记录一次（first_host + ip + 速率），
            // 节点切换或内核重启后重置，绝不刷屏。
            if let Some(conns) = conn_json.get("connections").and_then(|v| v.as_array()) {
                let first = conns.iter().find(|c| {
                    let dl = c.get("download").and_then(|v| v.as_u64()).unwrap_or(0);
                    let ul = c.get("upload").and_then(|v| v.as_u64()).unwrap_or(0);
                    (dl > 0 || ul > 0) && is_forwarded_proxy_conn(c)
                });
                if let Some(c) = first {
                    let node_name = selected.clone().unwrap_or_else(|| "自动".into());
                    let meta = c.get("metadata").cloned().unwrap_or_default();
                    let host = meta.get("host").and_then(|v| v.as_str()).unwrap_or("");
                    let dest_ip = meta
                        .get("destinationIP")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    // 【APP62 任务4】隐身保护的域名 / IP 绝不出现在
                    // [流量开始转发] 日志中（prism.sarl 及关联 IP 100% 跳过）
                    let stealth = crate::core::license::is_stealth_protected_host_or_ip(host)
                        || crate::core::license::is_stealth_protected_host_or_ip(dest_ip);
                    if !stealth && logged_node.as_deref() != Some(node_name.as_str()) {
                        crate::core::logger::info(
                            crate::core::logger::MOD_NODE,
                            &format!(
                                "{} 节点「{node_name}」首条流量 host={} ip={} ↓{} ↑{} B/s",
                                crate::core::logger::PHASE_FORWARDING,
                                if host.is_empty() { "-" } else { host },
                                if dest_ip.is_empty() { "-" } else { dest_ip },
                                down,
                                up
                            ),
                        );
                        logged_node = Some(node_name);
                    }
                }
            }

            let _ = app.emit(
                "telemetry://tick",
                serde_json::json!({
                    "down": down,
                    "up": up,
                    "today": today,
                    "running": true,
                    "selectedNode": selected,
                }),
            );
            drop(state);
            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
        }
    });
}

/// 运行时统计快照：今日流量 / 实时速率 / 60s 曲线 / 活跃连接 / 分析聚合。
/// 数据由 events.rs 的内核数据流实时维护在 AppState，前端无需轮询内核。
/// 【APP51 任务2】每次拉快照无条件 GET /connections（1500ms 硬超时）：
/// - HTTP 200 → 内核确实存活，若状态误报 Stopped/Error 立即自愈为 Running；
/// - dt < 0.15s → 直接沿用缓存的上下行速率（严禁 0,0 闪一下）；
/// - 超时/失败 → 保留上次速率的一半衰减，曲线不断档、绝不空白。
#[tauri::command]
pub async fn get_runtime_snapshot(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    // 【APP57 任务3.3 / APP58 任务1.2】遥测请求节流：1 秒内最多拉取一次
    // `/connections`，期间直接复用上次结果；原子开关防止并发重复请求造成
    // 后台流量风暴与手机发热。
    // 【APP66 任务3】采样间隔 1500ms → 1000ms（稳定 1s，仪表盘丝滑插值）
    // 【APP66 任务4.1】分析页独立 450ms 采样：不受 1s 速度节流阻挡，
    // 每次拉取都把活跃连接增量合并进 analytics（proxy/direct/lan + host 排行）。
    static FETCHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static LAST_FETCH_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static LAST_ANALYTICS_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    // WS `/traffic` 与 `/connections` 均新鲜且状态已在 Running 时，直接复用内存快照，
    // 跳过重复的回环 HTTP GET `/connections` 拉取与二次 JSON 反序列化；断流/iOS NE 自动走下方 HTTP 兜底。
    if *state.status.read() == CoreStatus::Running
        && state.has_fresh_ws_traffic(std::time::Duration::from_secs(2))
        && state.has_fresh_ws_connections(std::time::Duration::from_millis(1800))
    {
        return Ok(state.runtime_snapshot());
    }

    let due_speed =
        now_ms.saturating_sub(LAST_FETCH_MS.load(std::sync::atomic::Ordering::Relaxed)) >= 1000;
    let due_analytics =
        now_ms.saturating_sub(LAST_ANALYTICS_MS.load(std::sync::atomic::Ordering::Relaxed)) >= 900;
    let due = (due_speed || due_analytics)
        && FETCHING
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok();

    // 1. 到期才探测：内核 API 可访问即视为运行中（修复「内核未运行」误报）
    let mut conn_json: Option<serde_json::Value> = None;
    if due {
        if due_speed {
            LAST_FETCH_MS.store(now_ms, std::sync::atomic::Ordering::Relaxed);
        }
        if due_analytics {
            LAST_ANALYTICS_MS.store(now_ms, std::sync::atomic::Ordering::Relaxed);
        }
        conn_json = state.kernel_api().get_connections().await.ok();
        FETCHING.store(false, std::sync::atomic::Ordering::Release);
    }
    let telemetry = conn_json.as_ref().and_then(|conn_json| {
        let total_down = conn_json
            .get("downloadTotal")
            .and_then(|v| v.as_u64())
            .or_else(|| {
                conn_json
                    .get("downloadTotal")
                    .and_then(|v| v.as_f64().map(|f| f as u64))
            })?;
        let total_up = conn_json
            .get("uploadTotal")
            .and_then(|v| v.as_u64())
            .or_else(|| {
                conn_json
                    .get("uploadTotal")
                    .and_then(|v| v.as_f64().map(|f| f as u64))
            })?;
        Some((total_down, total_up))
    });

    // 【APP66 任务4.1】把本次 /connections 快照实时合并进分析聚合
    if due_analytics && let Some(json) = conn_json.as_ref() {
        crate::core::events::apply_connections_update(state.inner(), json, true);
    }

    // 仅当处于 Stopped/Error 且内核 API 正常应答时自愈，避免干扰启动/停止中间态；
    // 自愈后若尚无 WS 事件流句柄，立即补挂载 events::spawn_all，避免 WS `/traffic` 永久缺席。
    if telemetry.is_some() {
        let current = *state.status.read();
        if matches!(current, CoreStatus::Stopped | CoreStatus::Error) {
            let _ = state.transition(CoreStatus::Starting);
            let _ = state.transition(CoreStatus::Running);
            if state.kernel_handle.read().is_none() {
                let api_addr = state.api_addr.read().clone();
                let api_secret = state.api_secret.read().clone();
                if !api_addr.is_empty() {
                    let _ = crate::core::events::spawn_all(&api_addr, &api_secret, app.clone());
                }
            }
        }
    }

    let ws_fresh = state.has_fresh_ws_traffic(std::time::Duration::from_secs(2));
    let mut display: Option<(u64, u64)> = None;
    let mut backfill_gap: Option<(usize, u64, u64)> = None;
    let mut should_push_http_history = false;
    if !due_speed {
        // 1 秒内的重复调用：直接复用缓存速率，绝不重复请求、也不做衰减
        display = state
            .last_traffic_sample
            .lock()
            .map(|(_, _, _, speed_down, speed_up)| (speed_down, speed_up));
    } else if let Some((total_down, total_up)) = telemetry {
        let now = std::time::Instant::now();
        let mut sample = state.last_traffic_sample.lock();
        if ws_fresh {
            // WS `/traffic` 正在持续以 1Hz 产出样本：只刷新总量基准（供后续后台挂起恢复时回填），
            // 不再往 traffic_history 叠加第二路 EMA 样本，彻底消除锯齿震荡
            let (ws_up, ws_down) = state
                .traffic_history
                .read()
                .back()
                .map(|s| (s.up, s.down))
                .unwrap_or((0, 0));
            *sample = Some((now, total_down, total_up, ws_down, ws_up));
            drop(sample);
            display = Some((ws_down, ws_up));
        } else {
            let already_sampled_recently = sample
                .as_ref()
                .map(|(prev_t, _, _, _, _)| now.duration_since(*prev_t).as_secs_f64() < 0.85)
                .unwrap_or(false);
            if already_sampled_recently {
                // 后台遥测协程在 850ms 内刚采样并写入了 traffic_history，直接复用不抢占差值也不重复塞点
                display = sample.map(|(_, _, _, last_down, last_up)| (last_down, last_up));
                drop(sample);
            } else {
                should_push_http_history = true;
                let (speed_down, speed_up) = match *sample {
                    Some((prev_t, prev_down, prev_up, last_down, last_up)) => {
                        let dt = now.duration_since(prev_t).as_secs_f64();
                        if dt <= 10.0 && total_down >= prev_down && total_up >= prev_up {
                            // 【APP52 任务2】与后台遥测一致的 EMA(0.65/0.35) 平滑
                            let raw_down = (total_down - prev_down) as f64 / dt;
                            let raw_up = (total_up - prev_up) as f64 / dt;
                            let smooth_down = if raw_down == 0.0 && last_down < 1024 {
                                0.0
                            } else {
                                0.65 * last_down as f64 + 0.35 * raw_down
                            };
                            let smooth_up = if raw_up == 0.0 && last_up < 1024 {
                                0.0
                            } else {
                                0.65 * last_up as f64 + 0.35 * raw_up
                            };
                            (smooth_down as u64, smooth_up as u64)
                        } else if dt > 10.0 && total_down >= prev_down && total_up >= prev_up {
                            // 移动端 App 退后台挂起后恢复：只记录当前瞬时均值单点，
                            // 绝不再往 36s 窗口铺满相同平顶直线（杜绝亮屏后波形左侧出现僵硬水平横杠）
                            let avg_down = ((total_down - prev_down) as f64 / dt) as u64;
                            let avg_up = ((total_up - prev_up) as f64 / dt) as u64;
                            backfill_gap = Some((1, avg_down, avg_up));
                            (avg_down, avg_up)
                        } else if total_down > 0 || total_up > 0 {
                            // 后台期间内核软重启导致累计量小于旧基准（如 en0->pdp_ip0 切网）：
                            // 同样仅补单点自然衔接，不伪造整段平顶高原
                            let window_secs = dt.clamp(1.0, 36.0);
                            let avg_down = (total_down as f64 / window_secs) as u64;
                            let avg_up = (total_up as f64 / window_secs) as u64;
                            if dt > 10.0 {
                                backfill_gap = Some((1, avg_down, avg_up));
                            }
                            (avg_down, avg_up)
                        } else {
                            (0, 0)
                        }
                    }
                    None => (0, 0),
                };
                *sample = Some((now, total_down, total_up, speed_down, speed_up));
                drop(sample);
                display = Some((speed_down, speed_up));
            }
        }
    } else if !ws_fresh {
        // 探测失败：保留上次速率的一半衰减（不归零、不空白）
        let mut sample = state.last_traffic_sample.lock();
        if let Some((t, d, u, last_down, last_up)) = *sample {
            let decay_down = last_down / 2;
            let decay_up = last_up / 2;
            *sample = Some((t, d, u, decay_down, decay_up));
            display = Some((decay_down, decay_up));
            should_push_http_history = true;
        }
    }

    // 2. 仅在 WS `/traffic` 未活跃且本次确由 get_runtime_snapshot 计算新样本时写入 60s 环形队列
    if !ws_fresh && due_speed && should_push_http_history {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Some((_gap_secs, avg_down, avg_up)) = backfill_gap {
            // 挂起恢复后清掉陈旧滞后历史，只写入当前恢复单点，让实时波形从自然基线起波
            let day = now_secs % 86400;
            let ts = format!("{:02}:{:02}:{:02}", day / 3600, day % 3600 / 60, day % 60);
            let mut hist = state.traffic_history.write();
            hist.clear();
            hist.push_back(crate::core::state::TrafficSample {
                time: ts,
                up: avg_up,
                down: avg_down,
            });
        } else if let Some((down, up)) = display {
            let day = now_secs % 86400;
            let ts = format!("{:02}:{:02}:{:02}", day / 3600, day % 3600 / 60, day % 60);
            let mut hist = state.traffic_history.write();
            hist.push_back(crate::core::state::TrafficSample { time: ts, up, down });
            while hist.len() > 60 {
                hist.pop_front();
            }
        }
    }

    Ok(state.runtime_snapshot())
}

#[tauri::command]
pub async fn add_traffic_tick(
    state: State<'_, AppState>,
    up: u64,
    down: u64,
) -> Result<crate::core::store::TrafficStats, String> {
    crate::core::store::add_traffic(&state.data_dir, up, down)
        .map_err(|e| sanitize_err(&e.to_string()))
}

#[tauri::command]
pub async fn get_rules(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let mut result = state
        .kernel_api()
        .get_rules()
        .await
        .map_err(|e| sanitize_err(&e.to_string()))?;
    // 【APP-9 任务2.1c】Go Lan 启用时，在规则列表最顶部附带展示当前生效的
    // Go Lan 回家路由规则（type=IP-CIDR / DOMAIN-SUFFIX，proxy=隧道 tag），
    // 让用户在「代理 -> 规则」页直观看到 Go Lan 与规则系统的联动状态。
    let lan = state.go_lan.read().clone();
    if lan.enabled && !lan.lan_cidrs.is_empty() {
        // 【APP68】tag 与隧道名严格一致（go-lan-{隧道名拼音}），绝不写死
        let tunnel_tag = crate::core::go_lan::primary_tunnel_tag(&lan);
        if let Some(obj) = result.as_object_mut() {
            let mut go_lan_rules: Vec<serde_json::Value> = Vec::new();
            // 域名规则（若有）
            let domains: Vec<&str> = lan
                .lan_domains
                .iter()
                .map(|d| d.trim())
                .filter(|d| !d.is_empty())
                .collect();
            if !domains.is_empty() {
                go_lan_rules.push(serde_json::json!({
                    "type": "DOMAIN-SUFFIX",
                    "payload": format!("{} (Go Lan 回家域名)", domains.join(", ")),
                    "proxy": tunnel_tag.clone(),
                }));
            }
            // 网段规则
            go_lan_rules.push(serde_json::json!({
                "type": "IP-CIDR",
                "payload": format!("{} (Go Lan 回家内网)", lan.lan_cidrs.join(", ")),
                "proxy": tunnel_tag,
            }));
            if let Some(arr) = obj.get_mut("rules").and_then(|r| r.as_array_mut()) {
                let mut new_rules = go_lan_rules;
                new_rules.append(arr);
                *arr = new_rules;
            }
        }
    }
    Ok(result)
}

/// 【APP-9 任务1.3】获取本机局域网 IPv4 地址。
/// 通过 UDP socket connect("223.5.5.5:80") 读取 local_addr().ip()，
/// 无需真实发送数据包即可获取系统默认出口的局域网 IP。
/// 设置页「允许局域网连接」开启后展示给其他设备配置代理使用。
#[tauri::command]
pub async fn get_lan_ip() -> Result<Option<String>, String> {
    // 【APP44 任务6】优先取物理网卡的真实内网 IPv4（iOS 同样经 getifaddrs
    // 枚举 en0/pdp_ip0），避免 VPN 运行中 UDP 探测拿到 utun 的 10.196.0.2
    // 或 fake-ip 198.18.x.x，设置页展示的「局域网地址」才可被其他设备使用。
    if let Some(ip) = crate::core::go_lan::detect_physical_lan_ipv4s()
        .into_iter()
        .next()
    {
        return Ok(Some(ip.to_string()));
    }
    use std::net::UdpSocket;
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    // 连接到一个公网地址（不会真实发包），让系统选择最佳出口网卡
    socket.connect("223.5.5.5:80").map_err(|e| e.to_string())?;
    let addr = socket.local_addr().map_err(|e| e.to_string())?;
    let ip = addr.ip();
    if ip.is_ipv4() && !ip.is_loopback() {
        Ok(Some(ip.to_string()))
    } else {
        Ok(None)
    }
}

#[tauri::command]
pub async fn get_proxy_groups(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let mut resp = state
        .kernel_api()
        .get_proxies()
        .await
        .map_err(|e| sanitize_err(&e.to_string()))?;
    // 【APP52 任务1】后端双重排序（所有用户含非 Pro）：
    // 内核 history 末条延迟优先，缺失时用持久化缓存；
    // 每个策略组 all 数组按「>0 升序 → 未测速 → 0 超时」重排，
    // 并下发 prismDelays 供前端在内核重启后仍能恢复延迟显示。
    let mut effective: std::collections::HashMap<String, u32> =
        state.node_metrics.read().delays.clone();
    if let Some(proxies) = resp.get("proxies").and_then(|v| v.as_object()) {
        for (name, info) in proxies {
            if let Some(d) = info
                .get("history")
                .and_then(|h| h.as_array())
                .and_then(|a| a.last())
                .and_then(|e| e.get("delay"))
                .and_then(|d| d.as_u64())
            {
                effective.insert(name.clone(), d as u32);
            }
        }
    }
    // 【APP56 任务2】下发前清洗 `< 5 ms` 虚假延迟（本机回环 / FakeIP）
    effective.retain(|_, d| *d == 0 || *d >= 5);
    if let Some(proxies) = resp.get_mut("proxies").and_then(|v| v.as_object_mut()) {
        for info in proxies.values_mut() {
            let Some(all) = info.get_mut("all").and_then(|v| v.as_array_mut()) else {
                continue;
            };
            all.sort_by_key(|item| {
                let name = item.as_str().unwrap_or("");
                crate::core::state::node_delay_sort_key(effective.get(name).copied())
            });
        }
    }
    if let Some(obj) = resp.as_object_mut() {
        obj.insert(
            "prismDelays".into(),
            serde_json::to_value(&effective).unwrap_or_default(),
        );
    }
    Ok(resp)
}

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> Result<UserSettings, String> {
    Ok(state.settings.read().clone())
}

#[tauri::command]
pub async fn save_settings(
    mut settings: UserSettings,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !(1024..=65535).contains(&settings.mixed_port) {
        return Err("混合代理端口范围必须为 1024–65535".into());
    }

    let prev = state.settings.read().clone();

    // 运行模式以 set_mode 为唯一入口（设置表单可能携带旧值，直接覆盖防止回退）
    settings.mode = *state.mode.read();
    // 【APP-11 任务3】Go AIM 开关、锁定节点与节点选择状态由专属命令管理：
    // 设置页本地表单可能持有打开页面时的过期快照，必须保留内存权威值，
    // 防止在设置页修改端口/IPv6/QUIC 时把最新自动/手动选中的节点覆盖回旧死节点。
    settings.go_aim_enabled = prev.go_aim_enabled;
    settings.go_aim_pinned_node = prev.go_aim_pinned_node.clone();
    settings.selected_node = prev.selected_node.clone();
    settings.user_manually_selected_node = prev.user_manually_selected_node;
    // 【v0.4.45】出站模式、云端自动同步开关与每日订阅更新日期同样由专属命令/调度器管理，
    // 防止设置页修改其他开关时把旧表单快照覆盖回 settings.json（如标题栏/托盘刚切换完模式）。
    settings.outbound_mode = prev.outbound_mode;
    settings.cloud_backup_auto_sync = prev.cloud_backup_auto_sync;
    settings.last_auto_update_subs_date = prev.last_auto_update_subs_date.clone();

    // 自启动立即生效（仅在变更时调用系统注册表 / LaunchAgent，避免每次改其他项重复写）
    if prev.auto_start != settings.auto_start {
        crate::platform::set_auto_start(settings.auto_start)
            .map_err(|e| sanitize_err(&e.to_string()))?;
    }

    // 落盘 settings.json，重启后恢复
    let next = settings.clone();
    state
        .save_settings(settings)
        .map_err(|e| format!("保存设置失败: {e}"))?;

    let is_running = *state.status.read() == CoreStatus::Running;

    // 桌面端「设置系统代理」开关热生效：mixed-in 始终监听本地端口，无需重启内核，
    // 直接备份/写入或恢复系统代理即可 0ms 无损切换（端口未变时）
    if is_running
        && *state.mode.read() == RunMode::SystemProxy
        && prev.system_proxy != next.system_proxy
        && prev.mixed_port == next.mixed_port
    {
        if next.system_proxy {
            if state.proxy_backup.read().is_none()
                && let Ok(backup) = crate::platform::get_system_proxy()
            {
                *state.proxy_backup.write() = Some(backup);
            }
            crate::platform::set_system_proxy("127.0.0.1", next.mixed_port)
                .map_err(|e| format!("写入系统代理失败: {}", sanitize_err(&e.to_string())))?;
        } else {
            let backup = state.proxy_backup.write().take();
            match backup {
                Some(b) if b.enabled && !b.server.is_empty() => {
                    if crate::platform::restore_system_proxy(&b).is_err() {
                        let _ = crate::platform::clear_system_proxy();
                    }
                }
                _ => {
                    let _ = crate::platform::clear_system_proxy();
                }
            }
        }
    }

    // 影响内核入站/DNS/路由结构的字段变更需要重载内核配置：
    // - iOS 走 App Group 共享配置无感软重载（不销毁 NEPacketTunnel 会话）；
    // - 其余平台执行 restart_core 重建配置并同步本地代理端口。
    let needs_restart = prev.mixed_port != next.mixed_port
        || prev.allow_lan != next.allow_lan
        || prev.ipv6 != next.ipv6
        || prev.block_quic != next.block_quic;
    if needs_restart && is_running {
        #[cfg(target_os = "ios")]
        {
            hot_reload_mobile_config(&app, &state).await?;
            crate::core::license::set_local_mixed_port(next.mixed_port);
        }
        #[cfg(not(target_os = "ios"))]
        {
            restart_core(&app, &state).await?;
        }
    }
    // 注：outbound_mode 已在上方锁定为 prev.outbound_mode，统一由 set_outbound_mode 命令热生效
    // 用户在运行期重新开启「每天自动更新订阅」时，若今日尚未执行则立即后台补跑一次
    if !prev.auto_update_subs_daily && next.auto_update_subs_daily {
        let auto_app = app.clone();
        tauri::async_runtime::spawn(async move {
            auto_update_subscriptions_daily(auto_app).await;
        });
    }
    // 【APP-11 任务3】保存后广播最新设置，前端所有页面（仪表盘/设置）实时同步
    let _ = app.emit(
        "settings://updated",
        serde_json::to_value(state.settings.read().clone()).unwrap_or_default(),
    );
    Ok(())
}

// ============================== Go AIM（Pro） ==============================

/// Go AIM 状态：开关 / 锁定节点 / 探测进度 / 全量评级结果
#[tauri::command]
pub async fn get_go_aim_status(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    Ok(
        serde_json::to_value(crate::core::go_aim::status_dto(&state))
            .map_err(|e| sanitize_err(&e.to_string()))?,
    )
}

/// 开关 Go AIM 自动锁定；开启且内核运行中时立即探测并锁定
///
/// 【APP-9 任务4.2】无论关闭还是重新打开，一律清空 go_aim_pinned_node，
/// 确保「关闭再打开」即刻恢复自动优选模式：
/// - enabled=false：清除锁定节点 + 清空手动指定；
/// - enabled=true：pinned 已清空 → 恢复自动模式；若内存有探测结果立即
///   按「全功能解锁 + 最低延迟」自动选点，否则启动新一轮探测后自动锁定。
#[tauri::command]
pub async fn set_go_aim_enabled(
    enabled: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if enabled && !state.is_pro_active() {
        return Err("Go AIM 是 Pro 专属功能，请先激活授权".into());
    }
    let mut settings = state.settings.read().clone();
    settings.go_aim_enabled = enabled;
    // 关键：无论开关方向，一律清空手动指定节点，恢复自动优选
    settings.go_aim_pinned_node = None;
    // 【APP52 任务1】重开 Go AIM = 回到自动选点模式，允许按最低延迟重新指定
    settings.user_manually_selected_node = false;
    *state.user_manually_selected_node.write() = false;
    state
        .save_settings(settings)
        .map_err(|e| format!("保存设置失败: {e}"))?;
    if enabled && *state.status.read() == CoreStatus::Running {
        // 【APP51 任务1】开启动作 <1ms 返回：耗时探测全部转入后台任务，
        // 前端开关点击后立即变绿/变灰，绝不等待网络探测
        let app2 = app.clone();
        tauri::async_runtime::spawn(async move {
            let state = app2.state::<AppState>();
            if !state.settings.read().go_aim_enabled || *state.status.read() != CoreStatus::Running
            {
                return;
            }
            // 【APP39 任务4·时机A】开启瞬间立即锁定「当前延迟最低」节点
            let _ = crate::core::go_aim::lock_fastest_now(&app2, &state).await;
            // 用户可能在锁定期间关闭开关：再次确认
            if !state.settings.read().go_aim_enabled || *state.status.read() != CoreStatus::Running
            {
                return;
            }
            // 【APP81 任务4】亲手开启开关属于明确人工触发：即使已有缓存，
            // 也立即复用其选点结果，同时后台重新检测，绝不走自动签名守卫。
            if !state.aim_results.read().is_empty() {
                let _ = crate::core::go_aim::apply_selection(&app2, &state).await;
            }
            crate::core::go_aim::spawn_monitor(app2.clone());
            crate::core::go_aim::start_probe_with_mode(app2.clone(), None);
        });
    }
    if !enabled {
        *state.aim_locked_node.write() = None;
        let _ = app.emit(
            crate::core::go_aim::AIM_EVENT,
            serde_json::json!({ "locked": null }),
        );
        // 【APP26 任务2.3 时机3】关闭 Go AIM 且用户未手动点选节点 →
        // 自动回退到实测延迟最低的节点
        if *state.status.read() == CoreStatus::Running
            && should_auto_select(&state)
            && let Some(group) = state.main_selector.read().clone()
        {
            spawn_auto_select(
                app.clone(),
                state.api_addr.read().clone(),
                state.api_secret.read().clone(),
                group,
            );
        }
    }
    // 【APP-11 任务3】广播权威设置，仪表盘/代理页/设置页开关实时同步
    let _ = app.emit(
        "settings://updated",
        serde_json::to_value(state.settings.read().clone()).unwrap_or_default(),
    );
    Ok(())
}

/// 手动触发 FAST / FULL / SELECTED 或默认自动分级探测（需授权激活）。
#[tauri::command]
pub async fn run_go_aim_probe(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: Option<crate::core::go_aim::AimProbeMode>,
) -> Result<bool, String> {
    if !state.is_pro_active() {
        crate::core::go_aim::notify_aim_error(
            &app,
            "NOT_PRO",
            "Go AIM 是 Pro 专属功能，请先激活授权",
        );
        return Err("Go AIM 是 Pro 专属功能，请先激活授权".into());
    }
    // 【APP72 任务1.1】用户点击「AIM检测」即视为明确启用意图：
    // 后端第一行自动把 go_aim_enabled 置 true 并持久化，彻底消除
    // settings.go_aim_enabled 与界面开关不同步导致的
    // 「Go AIM 功能未启用，请先在仪表盘开启」误报中断。
    if !state.settings.read().go_aim_enabled {
        let mut settings = state.settings.read().clone();
        settings.go_aim_enabled = true;
        settings.go_aim_pinned_node = None;
        settings.user_manually_selected_node = false;
        *state.user_manually_selected_node.write() = false;
        state
            .save_settings(settings)
            .map_err(|e| format!("保存设置失败: {e}"))?;
        let _ = app.emit(
            "settings://updated",
            serde_json::to_value(state.settings.read().clone()).unwrap_or_default(),
        );
    }
    // 内核未运行时只做真实离线延迟快筛，不猜测任何解锁能力；
    // 运行时经独立探针验证出口与七个平台，手动指定状态始终保留。
    let already = state.aim_probing.load(std::sync::atomic::Ordering::Acquire);
    if !already {
        crate::core::go_aim::start_probe_with_mode(app, mode);
    }
    Ok(already)
}

/// 【APP71 任务3】Go AIM 全量快照（页面挂载 / 后台唤醒时同步真实状态）。
#[tauri::command]
pub fn get_go_aim_snapshot(state: State<'_, AppState>) -> serde_json::Value {
    crate::core::go_aim::snapshot_dto(&state)
}

/// 清除 Go AIM 手动指定的锁定节点，回到自动评级选点（APP-4 任务3.3）。
/// 内核运行中时立即触发一轮重新探测评级，自动模式即刻生效。
#[tauri::command]
pub async fn clear_go_aim_pinned_node(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !state.is_pro_active() {
        return Err("Go AIM 是 Pro 专属功能，请先激活授权".into());
    }
    let mut settings = state.settings.read().clone();
    settings.go_aim_pinned_node = None;
    settings.user_manually_selected_node = false;
    *state.user_manually_selected_node.write() = false;
    state
        .save_settings(settings)
        .map_err(|e| format!("保存设置失败: {e}"))?;
    // 解除手动指定后立即重新评级选点（运行中才有意义）
    if state.settings.read().go_aim_enabled && *state.status.read() == CoreStatus::Running {
        crate::core::go_aim::spawn_monitor(app.clone());
        crate::core::go_aim::start_probe_with_mode(app, None);
    }
    Ok(())
}

// ============================== Go Lan（Pro） ==============================

/// 读取回家网络配置
#[tauri::command]
pub async fn get_go_lan_settings(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    if !state.is_pro_active() {
        return Err("Go Lan 是 Pro 专属功能，请先激活授权".into());
    }
    let lan = state.go_lan.read().clone();
    // 【APP59 任务1】全隧道事件驱动直连缓存（id + name 双键），不再逐档探测
    let direct_map: std::collections::HashMap<String, bool> = {
        let settings = lan.clone();
        tokio::task::spawn_blocking(move || crate::core::go_lan::lan_direct_state_map(&settings))
            .await
            .unwrap_or_default()
    };
    let mut value = serde_json::to_value(&lan).map_err(|e| sanitize_err(&e.to_string()))?;
    let mut any_direct = false;
    if let Some(profiles) = value.get_mut("profiles").and_then(|v| v.as_array_mut()) {
        for p in profiles.iter_mut() {
            let id = p
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let is_direct = direct_map.get(&id).copied().unwrap_or(false);
            if is_direct {
                any_direct = true;
            }
            if let Some(obj) = p.as_object_mut() {
                obj.insert("isDirect".into(), serde_json::json!(is_direct));
            }
        }
    }
    let direct_map_json: serde_json::Map<String, serde_json::Value> = direct_map
        .into_iter()
        .map(|(k, v)| (k, serde_json::json!(v)))
        .collect();
    if let Some(obj) = value.as_object_mut() {
        obj.insert("goLanAnyDirect".into(), serde_json::json!(any_direct));
        obj.insert(
            "goLanProfileDirectMap".into(),
            serde_json::Value::Object(direct_map_json),
        );
    }
    Ok(value)
}

/// 【APP-11 任务1.3 / APP40 任务2】为每路启用档案推导探测目标网关
/// （取该档案每个 /24 与 WireGuard 虚拟地址的 `.1` 地址），返回 (tag, 网关)。
fn go_lan_gateway_targets(lan: &crate::core::go_lan::GoLanSettings) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (tag, profile) in crate::core::go_lan::enabled_profiles(lan) {
        let mut gateways: Vec<String> = Vec::new();
        let mut push = |ip_str: &str| {
            let parts: Vec<&str> = ip_str.split('.').collect();
            if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
                let gw = format!("{}.{}.{}.1", parts[0], parts[1], parts[2]);
                if !gateways.contains(&gw) {
                    gateways.push(gw);
                }
            }
        };
        for cidr in crate::core::go_lan::profile_route_cidrs(&profile) {
            push(cidr.split('/').next().unwrap_or(""));
        }
        if let Some(wg) = &profile.wg_config {
            push(wg.local_ip.trim().split('/').next().unwrap_or(""));
        }
        if let Some(gw) = gateways.into_iter().next() {
            out.push((tag, gw));
        }
    }
    out
}

/// 【APP-11 任务1.3】主动触发 WireGuard 首次握手。
/// 内核就绪后（延迟 800ms）对每个启用档案的出站各探测一次网关：
/// 哪怕网关不响应 HTTP，探测包也会穿过隧道，立即在家庭路由器上
/// 产生 WireGuard 握手与连接记录。
/// 【APP30 任务3】每路档案只向主网关发起 1 次 Clash API delay
/// （timeout 1500ms），绝不再对多个网关逐个发裸 TCP / SOCKS5 握手——
/// log8.txt 第 78~81 行 4 条 `operation timed out (2m7s)` 就是多目标
/// 裸探测留下的半开连接。
fn spawn_go_lan_warmup(
    api_addr: String,
    api_secret: String,
    lan: &crate::core::go_lan::GoLanSettings,
) {
    let targets = go_lan_gateway_targets(lan);
    if api_addr.is_empty() || targets.is_empty() {
        return;
    }
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        let api = KernelApi::new(&api_addr, &api_secret);
        for (tag, gw) in targets {
            // 探测结果不重要（家庭网关多半不开 HTTP），只要 1 次请求触发握手
            let _ = api.test_delay(&tag, &format!("http://{gw}"), 1500).await;
            crate::core::logger::info(
                crate::core::logger::MOD_GO_LAN,
                &format!("主动握手探测完成，已向 {tag} 网关 {gw} 发送 1 次本地探测请求"),
            );
        }
    });
}

/// 保存回家网络配置；内核运行中时重建配置生效
///
/// 【IPA9 任务2】保存与重启解耦：持久化写入 + state 更新 + 事件广播后
/// 立即返回 Ok，内核/隧道重启（iOS 会同步停止并重载扩展）放入后台
/// `tauri::async_runtime::spawn` 异步执行，避免前端 saveGoLanSettings IPC
/// 卡在等待 iOS 扩展重启上导致弹窗 saving 状态永久卡死。
#[tauri::command]
pub async fn save_go_lan_settings(
    settings: serde_json::Value,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<String>, String> {
    if !state.is_pro_active() {
        return Err("Go Lan 是 Pro 专属功能，请先激活授权".into());
    }
    let mut lan: crate::core::go_lan::GoLanSettings =
        serde_json::from_value(settings).map_err(|e| format!("配置格式错误: {e}"))?;
    // 【APP40 任务2】保存前自动迁移旧版单配置 → 多路档案，并校正档案 id
    crate::core::go_lan::normalize_go_lan_settings(&mut lan);
    // 保留已有无公网穿透档案的本地私钥/签名票据（当仅修改网段或传输策略时不会丢失；清空或更换设备码时不继承）
    {
        let prev_lan = state.go_lan.read().clone();
        for p in lan.profiles.iter_mut() {
            let eff_mode = p.mode.as_deref().unwrap_or(lan.mode.as_str());
            if eff_mode != "managed" || p.device_code.trim().is_empty() {
                continue;
            }
            if let Some(old) = prev_lan.profiles.iter().find(|o| o.id == p.id)
                && old.device_code.trim() == p.device_code.trim()
            {
                if p.cached_outbound.is_none() {
                    p.cached_outbound = old.cached_outbound.clone();
                }
                match (&mut p.p2p_config, &old.p2p_config) {
                    (Some(next), Some(prev)) => {
                        if next.client_private_key.trim().is_empty() {
                            next.client_private_key = prev.client_private_key.clone();
                            next.client_public_key = prev.client_public_key.clone();
                        }
                        if next.session_id.trim().is_empty() {
                            let chosen_policy = next.transport_policy.clone();
                            *next = prev.clone();
                            if !chosen_policy.trim().is_empty() {
                                next.transport_policy = chosen_policy;
                            }
                        }
                    }
                    (None, Some(prev)) if !p.lan_cidrs.is_empty() => {
                        p.p2p_config = Some(prev.clone());
                    }
                    _ => {}
                }
            }
        }
    }
    // 【APP52 任务3】标准 WireGuard 完整性硬校验（逐档案按自身 mode 判定，不误拦无公网穿透档案）：
    // 启用档案若是手动 WG 隧道（无分享链接）但 endpoint/私钥/CIDR 非标准 → 拒绝启用，绝不进入隧道。
    if lan.enabled {
        for (_, profile) in crate::core::go_lan::enabled_profiles(&lan) {
            let eff_mode = profile.mode.as_deref().unwrap_or(lan.mode.as_str());
            if eff_mode == "manual"
                && profile.node_uri.trim().is_empty()
                && let Some(_wg) = profile.wg_config.as_ref()
                && !crate::core::go_lan::is_valid_standard_wg_config(&profile)
            {
                return Err(format!(
                    "内网档案「{}」的 WireGuard 配置不完整或格式非标准（endpoint/端口、IPv4 CIDR、32 字节 Base64 密钥、有效内网网段均为必填）",
                    profile.name
                ));
            }
        }
    }
    // APP 任务5 后端兜底：未配置完整参数时严禁启用
    if lan.enabled && !crate::core::go_lan::is_configured(&lan) {
        return Err("请先填写完整的回家节点参数与内网网段后再启用 Go Lan".into());
    }
    // 【APP52 任务3】保存前后「有效启用隧道」快照比较：完全相等时只写
    // settings.json + 持久化，绝不触发 vpn_reload / 内核重启。
    let prev_tunnel_snapshot =
        crate::core::go_lan::valid_enabled_tunnel_snapshot(&state.go_lan.read());
    let next_tunnel_snapshot = crate::core::go_lan::valid_enabled_tunnel_snapshot(&lan);
    let tunnels_unchanged = prev_tunnel_snapshot == next_tunnel_snapshot;
    crate::core::go_lan::save(&state.data_dir, &lan)?;
    *state.go_lan.write() = lan.clone();
    // 【APP59 任务1】配置变化后立即失效直连缓存，下一次状态查询重算一次
    crate::core::go_lan::invalidate_lan_direct_cache();

    // 【APP30 任务3】保存即预热 Endpoint 域名解析（DoH 60s 缓存）：
    // 下次启动 build_config 直接命中缓存拿到最新 IPv4，避免扩展侧系统
    // getaddrinfo 读到旧 DDNS 记录（log8.txt 第 39~44 行
    // ishow.indevs.in 旧 14.105.65.44 / 新 14.105.65.122）。
    // 【APP40 任务2】逐档案预热（每路内网可能有独立 Endpoint 域名）
    for (_, profile) in crate::core::go_lan::enabled_profiles(&lan) {
        if let Some(server) = profile.wg_config.as_ref().map(|wg| wg.server.clone()) {
            if !server.trim().is_empty() {
                std::thread::spawn(move || {
                    let _ = crate::core::go_lan::resolve_endpoint_host_to_ip(&server);
                });
            }
        }
    }

    let (_, warnings) = crate::core::go_lan::go_lan_route_rules(&lan);

    let _ = app.emit(
        "go-lan://updated",
        serde_json::to_value(&lan).unwrap_or_default(),
    );
    let _ = app.emit(
        "settings://updated",
        serde_json::to_value(state.settings.read().clone()).unwrap_or_default(),
    );

    // 运行中且隧道结构确有变化 → 后台异步重建内核配置生效；
    // 【APP52 任务3】快照相等（如新增空白档案 / 仅改名）只写 settings.json，
    // 严禁 vpn_reload / 重启内核，避免无意义断网。
    if *state.status.read() == CoreStatus::Running && !tunnels_unchanged {
        let app_clone = app.clone();
        let lan_clone = lan.clone();
        tauri::async_runtime::spawn(async move {
            // 在 spawn 内部通过 app.state() 获取 'static 生命周期的 AppState，
            // 避免命令参数 State<'_, AppState> 的非 'static 借用逃逸
            let state_static = app_clone.state::<AppState>();
            if let Err(e) = reload_running_core(&app_clone, &state_static).await {
                tracing::warn!("[go-lan] 保存后后台重载内核失败: {e}");
            }
            // 【APP-11 任务1.3】开启后主动打一个回家探测包
            if lan_clone.enabled {
                spawn_go_lan_warmup(
                    state_static.api_addr.read().clone(),
                    state_static.api_secret.read().clone(),
                    &lan_clone,
                );
            }
        });
    }
    crate::core::backup::schedule_auto_backup(app.clone());
    Ok(warnings)
}

/// 【APP40 任务2】内网档案运行状态（Dashboard / Settings / GoLanModal 徽章数据源）。
/// 返回每个启用档案的 On-Demand 判定结果：
/// - `direct`：本机物理局域网命中该档案网段，已跳过 WG 隧道；
/// - `tunnel`：需要走 WireGuard 隧道；
/// - iOS 侧由扩展实时判定并写入 `golan_bypass.json` 侧车，主程序读取后保持一致。
#[tauri::command]
pub async fn get_go_lan_status(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    if !state.is_pro_active() {
        return Ok(serde_json::json!({
            "profiles": [],
            "physicalIps": [],
            "anyOnDemandDirect": false,
            "goLanAnyDirect": false,
            "profileStates": {},
            "goLanProfileDirectMap": {},
        }));
    }
    let lan = state.go_lan.read().clone();
    let physical = crate::core::go_lan::detect_physical_lan_ipv4s();
    let ios_bypass = read_ios_bypass_sidecar(&state.work_dir());
    // 【APP59 任务1 / APP60 任务2】全隧道事件驱动直连缓存（id + name 双键）+
    // 逐网段 split 全部放进 spawn_blocking：跨子网 TCP 探测（65ms）只在签名
    // 变化时发生，且绝不阻塞 async executor。
    let (direct_map, splits): (
        std::collections::HashMap<String, bool>,
        std::collections::HashMap<String, (Vec<String>, Vec<String>)>,
    ) = {
        let settings = lan.clone();
        let phys = physical.clone();
        tokio::task::spawn_blocking(move || {
            let map = crate::core::go_lan::lan_direct_state_map(&settings);
            let splits = crate::core::go_lan::enabled_profiles(&settings)
                .into_iter()
                .map(|(tag, p)| {
                    let (t, d) = crate::core::go_lan::split_profile_cidrs_for_on_demand(&p, &phys);
                    (tag, (t, d))
                })
                .collect();
            (map, splits)
        })
        .await
        .unwrap_or_default()
    };
    let p2p_runtime_map = crate::core::go_lan_p2p::get_runtime_status_map(&state.work_dir());
    let mut items: Vec<serde_json::Value> = Vec::new();
    let mut any_on_demand_direct = false;
    let mut profile_states = serde_json::Map::new();
    let mut profile_direct_map = serde_json::Map::new();
    for (tag, profile) in crate::core::go_lan::enabled_profiles(&lan) {
        // id / name 双键取值，任意一条隧道均独立判定
        let direct_hit = direct_map.get(&profile.id).copied().unwrap_or(false)
            || direct_map.get(&profile.name).copied().unwrap_or(false);
        let (tunnel, direct) = splits.get(&tag).cloned().unwrap_or_default();
        let mut bypassed = direct.clone();
        if bypassed.is_empty() {
            if let Some(cidrs) = ios_bypass.iter().find(|(t, _)| t == &tag).map(|(_, c)| c) {
                bypassed = cidrs.clone();
            }
        }
        let state_str = if direct_hit || !bypassed.is_empty() {
            "direct"
        } else {
            "tunnel"
        };
        if state_str == "direct" {
            any_on_demand_direct = true;
        }
        profile_states.insert(profile.id.clone(), serde_json::json!(state_str));
        profile_direct_map.insert(profile.id.clone(), serde_json::json!(direct_hit));
        // 【APP57 任务1.3】按名称同样下发，前端名称键查找也能命中
        profile_direct_map.insert(profile.name.clone(), serde_json::json!(direct_hit));

        let p2p_rt = p2p_runtime_map
            .get(&profile.id)
            .or_else(|| p2p_runtime_map.get(&tag));
        let eff_mode = profile.mode.as_deref().unwrap_or(lan.mode.as_str());
        let transport_mode = if state_str == "direct" {
            "direct_lan".to_string()
        } else if eff_mode == "managed" {
            p2p_rt
                .map(|r| r.transport_mode.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if profile.p2p_config.as_ref().is_some_and(|c| c.is_usable()) {
                        "idle".to_string()
                    } else if profile.cached_outbound.is_some() {
                        "direct_public".to_string()
                    } else {
                        "idle".to_string()
                    }
                })
        } else {
            "direct_public".to_string()
        };
        let p2p_cfg = profile.p2p_config.as_ref();
        items.push(serde_json::json!({
            "tag": tag,
            "id": profile.id,
            "name": profile.name,
            "enabled": profile.enabled,
            "onDemand": profile.bypass_on_local_lan,
            "isDirect": direct_hit,
            "state": state_str,
            "bypassCidrs": bypassed,
            "tunnelCidrs": tunnel,
            "transportMode": transport_mode,
            "peerAddr": p2p_rt.map(|r| r.peer_addr.as_str()).unwrap_or(""),
            "observedStun": p2p_rt.map(|r| r.observed_stun.as_str()).unwrap_or(""),
            "gatewayOnline": p2p_rt.map(|r| r.gateway_online).or_else(|| p2p_cfg.map(|c| c.gateway_online)).unwrap_or(false),
            "relayUsedBytes": p2p_rt.map(|r| r.relay_used_bytes).filter(|v| *v > 0).or_else(|| p2p_cfg.map(|c| c.relay_used_bytes)).unwrap_or(0),
            "relayQuotaBytes": p2p_rt.map(|r| r.relay_quota_bytes).filter(|v| *v > 0).or_else(|| p2p_cfg.map(|c| c.relay_quota_bytes)).unwrap_or(0),
            "effectiveRateMbps": p2p_rt.map(|r| r.effective_rate_mbps).filter(|v| *v > 0.0).or_else(|| p2p_cfg.map(|c| c.effective_rate_mbps)).unwrap_or(0.0),
            "lastError": p2p_rt.map(|r| r.last_error.as_str()).unwrap_or(""),
        }));
    }
    for profile in lan.profiles.iter().filter(|p| !p.enabled) {
        profile_states.insert(profile.id.clone(), serde_json::json!("off"));
        profile_direct_map.insert(profile.id.clone(), serde_json::json!(false));
        profile_direct_map.insert(profile.name.clone(), serde_json::json!(false));
    }
    Ok(serde_json::json!({
        "profiles": items,
        "physicalIps": physical.iter().map(|ip| ip.to_string()).collect::<Vec<String>>(),
        "anyOnDemandDirect": any_on_demand_direct,
        "goLanAnyDirect": any_on_demand_direct,
        "profileStates": profile_states,
        "goLanProfileDirectMap": profile_direct_map,
    }))
}

/// iOS 扩展写入的 On-Demand 侧车（`[{"tag": "...", "cidrs": [...]}]`）。
/// 其他平台恒为空，由 Rust 侧 `detect_physical_lan_ipv4s` 直接判定。
fn read_ios_bypass_sidecar(work_dir: &std::path::Path) -> Vec<(String, Vec<String>)> {
    #[cfg(not(target_os = "ios"))]
    {
        let _ = work_dir;
        return Vec::new();
    }
    #[cfg(target_os = "ios")]
    {
        let text = crate::platform::ios::app_group_dir()
            .and_then(|g| {
                std::fs::read_to_string(
                    std::path::Path::new(&g)
                        .join("prism_work")
                        .join("golan_bypass.json"),
                )
                .ok()
            })
            .or_else(|| std::fs::read_to_string(work_dir.join("golan_bypass.json")).ok());
        let Some(text) = text else {
            return Vec::new();
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            return Vec::new();
        };
        value
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        let tag = item.get("tag")?.as_str()?.to_string();
                        let cidrs = item
                            .get("cidrs")?
                            .as_array()?
                            .iter()
                            .filter_map(|c| c.as_str())
                            .map(str::to_string)
                            .collect::<Vec<String>>();
                        Some((tag, cidrs))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Managed / 无公网穿透模式：向控制面拉取指定档案的网关配置与 P2P/中继穿透参数
#[tauri::command]
pub async fn sync_go_lan_managed(
    profile_id: Option<String>,
    managed_server: Option<String>,
    device_code: Option<String>,
    transport_policy: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    if !state.is_pro_active() {
        return Err("Go Lan 回家网络需要有效的 Pro 授权".into());
    }
    let lan = crate::core::go_lan::sync_managed(
        &app,
        profile_id.as_deref(),
        managed_server.as_deref(),
        device_code.as_deref(),
        transport_policy.as_deref(),
    )
    .await?;
    let _ = app.emit(
        "go-lan://updated",
        serde_json::to_value(&lan).unwrap_or_default(),
    );
    // 拉取成功后若内核运行中，异步重建配置并触发首次握手，避免前端长时间阻塞
    if *state.status.read() == CoreStatus::Running {
        let app_clone = app.clone();
        let lan_clone = lan.clone();
        tauri::async_runtime::spawn(async move {
            let state_static = app_clone.state::<AppState>();
            if let Err(e) = reload_running_core(&app_clone, &state_static).await {
                tracing::warn!("[go-lan] 同步无公网网关后重载内核失败: {e}");
            } else if lan_clone.enabled {
                spawn_go_lan_warmup(
                    state_static.api_addr.read().clone(),
                    state_static.api_secret.read().clone(),
                    &lan_clone,
                );
            }
        });
    }
    serde_json::to_value(lan).map_err(|e| sanitize_err(&e.to_string()))
}

/// 【APP-5 任务2】穿过 go-lan-home 隧道检测是否能到达指定内网 IP，
/// 返回真实延迟毫秒数并瞬间触发 wg-easy 连接状态。
///
/// 【APP66 任务2.2】新增 `profile_id` / `current_cidrs`：检测目标不属任何
/// 已保存网段时不再拒绝，而是自动推导 /24 并入当前档案（`auto_cidr`），
/// 持久化后热更新路由，彻底解决多网卡 WG 宿主机内网无法访问的问题。
#[tauri::command]
pub async fn test_go_lan_ip(
    app: AppHandle,
    target_ip: Option<String>,
    profile_id: Option<String>,
    current_cidrs: Option<Vec<String>>,
    state: State<'_, AppState>,
) -> Result<crate::core::go_lan::GoLanProbeResult, String> {
    if !state.is_pro_active() {
        return Err("Go Lan 回家网络需要有效的 Pro 授权".into());
    }
    // 提前 .clone() 取走锁内值，避免 parking_lot::RwLockReadGuard（非 Send）
    // 跨越 await 边界导致 tauri::command Future + Send 要求失败
    let (go_lan_enabled, api_addr, api_secret, lan) = {
        let go_lan_cfg = state.go_lan.read();
        (
            go_lan_cfg.enabled,
            state.api_addr.read().clone(),
            state.api_secret.read().clone(),
            go_lan_cfg.clone(),
        )
    };
    // 【APP6 任务2】iOS 上 VPN 内核运行在独立 PrismVPN 扩展进程，
    // 子进程句柄恒为空，必须结合 NEPacketTunnelFlow 的连接状态判断，
    // 否则 iOS 上启动 VPN 后「检测内网」被误判为未运行
    let is_running = is_vpn_actually_running(&state);
    let empty_cidrs: Vec<String> = Vec::new();
    let result = crate::core::go_lan::probe_intranet_ip(
        target_ip.as_deref(),
        &api_addr,
        &api_secret,
        is_running,
        go_lan_enabled,
        &lan,
        profile_id.as_deref(),
        current_cidrs.as_deref().unwrap_or(&empty_cidrs),
    )
    .await;

    // 【APP66 任务2.2】自动补网段：探测确认目标不受任何已保存网段覆盖时，
    // 把推导出的 /24 并入当前档案并热更新内核路由（无需用户手动改保存）。
    if let Some(cidr) = result.auto_cidr.clone()
        && persist_probe_auto_cidr(&app, &state, profile_id.as_deref(), &cidr).await
    {
        crate::core::logger::info(
            crate::core::logger::MOD_GO_LAN,
            &format!("已自动把网段 {cidr} 并入内网档案并触发路由热更新"),
        );
    }
    Ok(result)
}

/// 【APP66 任务2.2】把检测自动推导的 /24 持久化进目标档案并热更新路由。
/// 返回值表示配置是否真的发生变化（未变化时不重启内核、不断网）。
async fn persist_probe_auto_cidr(
    app: &AppHandle,
    state: &AppState,
    profile_id: Option<&str>,
    cidr: &str,
) -> bool {
    let mut lan = state.go_lan.read().clone();
    let wanted = profile_id.map(str::trim).filter(|s| !s.is_empty());
    let idx = if lan.profiles.is_empty() {
        None
    } else {
        wanted
            .and_then(|id| lan.profiles.iter().position(|p| p.id == id || p.name == id))
            .or_else(|| lan.profiles.iter().position(|p| p.enabled))
            .or(Some(0))
    };
    let slot = match idx {
        Some(i) => &mut lan.profiles[i].lan_cidrs,
        None => &mut lan.lan_cidrs,
    };
    if slot.iter().any(|c| c == cidr) {
        return false;
    }
    slot.push(cidr.to_string());
    crate::core::go_lan::normalize_go_lan_settings(&mut lan);
    if let Err(e) = crate::core::go_lan::save(&state.data_dir, &lan) {
        tracing::warn!("[go-lan] 自动网段持久化失败: {e}");
        return false;
    }
    *state.go_lan.write() = lan.clone();
    crate::core::go_lan::invalidate_lan_direct_cache();
    let _ = app.emit(
        "go-lan://updated",
        serde_json::to_value(&lan).unwrap_or_default(),
    );
    if *state.status.read() == CoreStatus::Running {
        let app_clone = app.clone();
        tauri::async_runtime::spawn(async move {
            let state_static = app_clone.state::<AppState>();
            if let Err(e) = reload_running_core(&app_clone, &state_static).await {
                tracing::warn!("[go-lan] 自动补网段后热更新内核失败: {e}");
            }
        });
    }
    true
}

/// 【APP62 任务1 机制2】主 APP 回到前台时，主动触发全部 `go-lan-*`
/// 隧道握手：iOS 上内核跑在独立扩展进程，主 APP 不在前台时扩展已能
/// 自愈；前台再补一次可保证用户看到 VPN 图标瞬间即在线。
#[tauri::command]
pub async fn trigger_go_lan_handshakes(state: State<'_, AppState>) -> Result<usize, String> {
    if !state.is_pro_active() || !is_vpn_actually_running(&state) {
        return Ok(0);
    }
    let (api_addr, api_secret, lan) = {
        let go_lan_cfg = state.go_lan.read();
        (
            state.api_addr.read().clone(),
            state.api_secret.read().clone(),
            go_lan_cfg.clone(),
        )
    };
    Ok(crate::core::go_lan::trigger_all_handshakes(&lan, &api_addr, &api_secret).await)
}

/// 【APP6 任务2】VPN 是否真实在运行：
/// 桌面端看内核子进程状态；iOS 上内核运行在独立 PrismVPN 扩展进程，
/// `state.is_running()` 恒为 false，必须叠加 `vpn_is_connected()`
/// （NEVPNManager 连接状态）才能准确识别。
pub fn is_vpn_actually_running(state: &AppState) -> bool {
    let core_running = *state.status.read() == CoreStatus::Running;
    #[cfg(target_os = "ios")]
    {
        core_running || crate::platform::ios::vpn_is_connected()
    }
    #[cfg(not(target_os = "ios"))]
    {
        core_running
    }
}

// ============================== Go Cus（Pro） ==============================

fn go_cus_settings_payload(
    cus: &crate::core::go_cus::GoCusSettings,
) -> Result<serde_json::Value, String> {
    let mut value = serde_json::to_value(cus).map_err(|e| sanitize_err(&e.to_string()))?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert("hits".into(), crate::core::go_cus::hits_snapshot());
    }
    Ok(value)
}

fn emit_go_cus_updated(app: &AppHandle, cus: &crate::core::go_cus::GoCusSettings) {
    if let Ok(payload) = go_cus_settings_payload(cus) {
        let _ = app.emit("go-cus://updated", payload);
    }
}

/// 读取覆写引擎配置（附实时命中统计）
#[tauri::command]
pub async fn get_go_cus_settings(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    if !state.is_pro_active() {
        return Err("Go Cus 是 Pro 专属功能，请先激活授权".into());
    }
    let cus = state.go_cus.read().clone();
    go_cus_settings_payload(&cus)
}

/// 保存覆写引擎基础设置（enabled / mitm / dns / hosts / modules）；运行中重建生效
#[tauri::command]
pub async fn save_go_cus_settings(
    settings: serde_json::Value,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !state.is_pro_active() {
        return Err("Go Cus 是 Pro 专属功能，请先激活授权".into());
    }
    let cus: crate::core::go_cus::GoCusSettings =
        serde_json::from_value(settings).map_err(|e| {
            let msg = format!("配置格式错误: {e}");
            log_cmd_error("解析 Go Cus 配置失败", &msg);
            msg
        })?;
    crate::core::go_cus::save(&state.data_dir, &cus).map_err(|e| {
        log_cmd_error("保存 Go Cus 配置失败", &e);
        e
    })?;
    *state.go_cus.write() = cus.clone();
    // 若开启引擎/MitM 或新增改写/脚本规则，立即按需拉起本地边车（无活跃规则时静默跳过）
    crate::core::go_cus::ensure_sidecar(app.clone());
    // 【APP-11 任务3】先广播 Go Cus 最新配置并立即返回，运行中内核热重载异步执行
    // （与 save_go_lan_settings IPA9 解耦一致，防止 iOS 等待扩展重启导致 UI 按钮永久卡死）
    emit_go_cus_updated(&app, &cus);
    if *state.status.read() == CoreStatus::Running {
        let app_clone = app.clone();
        tauri::async_runtime::spawn(async move {
            let state_static = app_clone.state::<AppState>();
            if let Err(e) = reload_running_core(&app_clone, &state_static).await {
                log_cmd_error("Go Cus 配置生效重载内核失败", &e);
            }
        });
    }
    crate::core::backup::schedule_auto_backup(app.clone());
    Ok(())
}

/// 导入模块：http(s) URL 自动下载，否则按本地内容解析
#[tauri::command]
pub async fn import_go_cus_module(
    source: String,
    name: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    if !state.is_pro_active() {
        return Err("Go Cus 是 Pro 专属功能，请先激活授权".into());
    }
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Err("请输入模块链接或粘贴模块内容".into());
    }
    let raw = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        crate::core::go_cus::fetch_module_text(trimmed)
            .await
            .map_err(|e| {
                log_cmd_error("下载 Go Cus 模块失败", &e);
                e
            })?
    } else {
        trimmed.to_string()
    };
    let mut cus = state.go_cus.read().clone();
    let module = crate::core::go_cus::upsert_module(&mut cus, trimmed, &raw, name.as_deref())
        .map_err(|e| {
            log_cmd_error("解析 Go Cus 模块失败", &e);
            e
        })?;
    // 首个模块导入即自动启用引擎
    if !cus.enabled {
        cus.enabled = true;
    }
    crate::core::go_cus::save(&state.data_dir, &cus).map_err(|e| {
        log_cmd_error("保存 Go Cus 模块失败", &e);
        e
    })?;
    *state.go_cus.write() = cus.clone();
    // 【APP6 任务1】[GoCus] 模块日志：模块加载数量
    crate::core::logger::info(
        crate::core::logger::MOD_GO_CUS,
        &format!(
            "Go Cus 模块已导入: {}（当前共 {} 个模块）",
            module.name,
            cus.modules.len()
        ),
    );
    crate::core::go_cus::ensure_sidecar(app.clone());
    emit_go_cus_updated(&app, &cus);
    if *state.status.read() == CoreStatus::Running {
        let app_clone = app.clone();
        tauri::async_runtime::spawn(async move {
            let state_static = app_clone.state::<AppState>();
            if let Err(e) = reload_running_core(&app_clone, &state_static).await {
                log_cmd_error("导入 Go Cus 模块后重载内核失败", &e);
            }
        });
    }
    serde_json::to_value(module).map_err(|e| sanitize_err(&e.to_string()))
}

/// 启停模块；启用状态变化时运行中内核重建生效
#[tauri::command]
pub async fn toggle_go_cus_module(
    id: String,
    enabled: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !state.is_pro_active() {
        return Err("Go Cus 是 Pro 专属功能，请先激活授权".into());
    }
    let mut cus = state.go_cus.read().clone();
    let Some(module) = cus.modules.iter_mut().find(|m| m.id == id) else {
        return Err("模块不存在".into());
    };
    module.enabled = enabled;
    crate::core::go_cus::save(&state.data_dir, &cus).map_err(|e| {
        log_cmd_error("保存 Go Cus 模块开关失败", &e);
        e
    })?;
    *state.go_cus.write() = cus.clone();
    crate::core::go_cus::ensure_sidecar(app.clone());
    emit_go_cus_updated(&app, &cus);
    if *state.status.read() == CoreStatus::Running {
        let app_clone = app.clone();
        tauri::async_runtime::spawn(async move {
            let state_static = app_clone.state::<AppState>();
            if let Err(e) = reload_running_core(&app_clone, &state_static).await {
                log_cmd_error("切换 Go Cus 模块后重载内核失败", &e);
            }
        });
    }
    Ok(())
}

/// 删除模块
#[tauri::command]
pub async fn delete_go_cus_module(
    id: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !state.is_pro_active() {
        return Err("Go Cus 是 Pro 专属功能，请先激活授权".into());
    }
    let mut cus = state.go_cus.read().clone();
    let before = cus.modules.len();
    cus.modules.retain(|m| m.id != id);
    if cus.modules.len() == before {
        return Err("模块不存在".into());
    }
    crate::core::go_cus::save(&state.data_dir, &cus).map_err(|e| {
        log_cmd_error("删除 Go Cus 模块时保存配置失败", &e);
        e
    })?;
    *state.go_cus.write() = cus.clone();
    emit_go_cus_updated(&app, &cus);
    if *state.status.read() == CoreStatus::Running {
        let app_clone = app.clone();
        tauri::async_runtime::spawn(async move {
            let state_static = app_clone.state::<AppState>();
            if let Err(e) = reload_running_core(&app_clone, &state_static).await {
                log_cmd_error("删除 Go Cus 模块后重载内核失败", &e);
            }
        });
    }
    Ok(())
}

/// 测试运行脚本（沙盒内执行一次，返回结构化结果；不污染真实规则的熔断状态）
#[tauri::command]
pub async fn test_go_cus_script(
    script: String,
    request: serde_json::Value,
    response: Option<serde_json::Value>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    if !state.is_pro_active() {
        return Err("Go Cus 是 Pro 专属功能，请先激活授权".into());
    }
    if script.trim().is_empty() {
        return Err("请输入脚本内容".into());
    }
    let data_dir = state.data_dir.clone();
    // 脚本执行是 CPU 密集且无 IO 等待，放到阻塞线程池避免卡住异步运行时
    tauri::async_runtime::spawn_blocking(move || {
        crate::core::go_cus_script::test_script(&data_dir, &script, request, response).map_err(
            |e| {
                log_cmd_error("Go Cus 脚本测试运行失败", &e);
                e
            },
        )
    })
    .await
    .map_err(|e| sanitize_err(&e.to_string()))?
}

/// 生成/读取 Root CA 并确保分发服务运行（返回指纹 + 有效期 + 安装 URL）
#[tauri::command]
pub async fn generate_or_get_ca_url(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    if !state.is_pro_active() {
        return Err("Go Cus 是 Pro 专属功能，请先激活授权".into());
    }
    let info = crate::core::go_cus::generate_or_get_ca(&state, app)?;
    serde_json::to_value(info).map_err(|e| sanitize_err(&e.to_string()))
}

/// 只读查询本机 CA 状态（不存在时返回 null，不触发自动生成）
#[tauri::command]
pub async fn get_go_cus_ca_status(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    if !state.is_pro_active() {
        return Err("Go Cus 是 Pro 专属功能，请先激活授权".into());
    }
    let info = crate::core::go_cus::get_ca_status(&state, app)?;
    serde_json::to_value(info).map_err(|e| sanitize_err(&e.to_string()))
}

/// 重置 Go Cus 运行期命中统计
#[tauri::command]
pub async fn reset_go_cus_hits(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    if !state.is_pro_active() {
        return Err("Go Cus 是 Pro 专属功能，请先激活授权".into());
    }
    crate::core::go_cus::reset_hits();
    let cus = state.go_cus.read().clone();
    emit_go_cus_updated(&app, &cus);
    Ok(())
}

// ============================== 全模块运行日志（APP6 任务1） ==============================

/// 读取全模块运行日志（可选按模块过滤），自动合并内核日志与 iOS 扩展诊断日志
#[tauri::command]
pub async fn get_app_logs(
    module_filter: Option<String>,
    state: State<'_, AppState>,
) -> Result<crate::core::logger::CategorizedLogsPayload, String> {
    // 【APP62 任务4】一次性返回全部 7 个分类 + 桶区间 + 增量游标。
    // 前端切换分类只在本地 logs.slice(start, end)，不再重复请求后端，
    // 即便某次网络抖动也不会出现某个分类列表清空 / 卡在加载中。
    // module_filter 保留参数位以兼容旧前端调用，实际返回全量分类。
    let _ = module_filter;
    Ok(crate::core::logger::get_logs_categorized(&state.data_dir))
}

/// 清空全部日志（内存 + prism_app.log + 内核 kernel.log + iOS 扩展诊断缓存）
#[tauri::command]
pub async fn clear_app_logs(state: State<'_, AppState>) -> Result<(), String> {
    crate::core::logger::clear_logs(&state.data_dir);
    crate::core::logger::info(
        crate::core::logger::MOD_KERNEL,
        "日志已清空（内存与本地文件）",
    );
    Ok(())
}

/// 导出带设备环境头信息的格式化纯文本日志（WireGuard 私钥 / License Key 自动脱敏）
#[tauri::command]
pub async fn export_app_logs(
    module_filter: Option<String>,
    state: State<'_, AppState>,
) -> Result<String, String> {
    Ok(crate::core::logger::export_logs(
        &state.data_dir,
        module_filter.as_deref(),
    ))
}

/// 【APP63 任务2.2】零闪退诊断日志导出：
/// - 汇总全部 7 个分类桶，生成带北京时间头部的标准文本；
/// - iOS：交给 Swift 原生层（剪贴板兜底 + 主线程安全分享）；
/// - 桌面：写入 `Downloads/prism-diagnostic-log.txt`。
/// 同时把全文返回前端，供剪贴板冗余兜底。
#[tauri::command]
pub async fn export_diagnostic_logs(
    state: State<'_, AppState>,
    module: Option<String>,
) -> Result<String, String> {
    let text =
        crate::core::logger::export_diagnostic_text_filtered(&state.data_dir, module.as_deref());

    #[cfg(target_os = "ios")]
    {
        let _ = crate::platform::ios::share_text_file("prism-diagnostic-log.txt", &text);
    }
    #[cfg(not(target_os = "ios"))]
    {
        let dir = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(std::path::PathBuf::from)
            .map(|home| home.join("Downloads"))
            .unwrap_or_else(|| state.data_dir.clone());
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("prism-diagnostic-log.txt");
        std::fs::write(&path, text.as_bytes()).map_err(|e| format!("写入导出日志失败：{e}"))?;
    }
    Ok(text)
}

/// 【APP72 任务1.4】导出单节点 AIM 报告：
/// - iOS：调用 `prism_ios_share_text_file`（剪贴板兜底 + 系统分享面板）；
/// - 桌面：写入 `Downloads/aim-report-<节点>.txt`。
/// 返回最终文件名，供前端 Toast 提示。
#[tauri::command]
pub async fn export_single_node_report(
    state: State<'_, AppState>,
    node_name: String,
    content: String,
) -> Result<String, String> {
    let _ = &state;
    if content.trim().is_empty() {
        return Err("报告内容为空，无法导出".into());
    }
    let safe: String = node_name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe = if safe.trim_matches('_').is_empty() {
        "node".to_string()
    } else {
        safe
    };
    let filename = format!("aim-report-{safe}.txt");

    #[cfg(target_os = "ios")]
    {
        crate::platform::ios::share_text_file(&filename, &content);
    }
    #[cfg(not(target_os = "ios"))]
    {
        let dir = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(std::path::PathBuf::from)
            .map(|home| home.join("Downloads"))
            .unwrap_or_else(|| state.data_dir.clone());
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join(&filename);
        std::fs::write(&path, content.as_bytes())
            .map_err(|e| format!("写入单节点报告失败：{e}"))?;
    }
    Ok(filename)
}

// ============================================================================
//  P0/P1/P2 新增商业化能力：路由库热更新 / 网络诊断与分流测试 /
//  桌面端应用内更新 / 订阅分组 / 加密备份迁移 / 移动端快捷动作队列
// ============================================================================

/// 设置订阅分组（空串/None 表示清除分组归入默认）
#[tauri::command]
pub async fn set_subscription_group(
    url: String,
    group: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let found = crate::core::store::set_subscription_group(
        &state.data_dir,
        &url,
        group.as_deref(),
    )
    .map_err(|_| "保存订阅分组失败，请稍后重试".to_string())?;
    if !found {
        return Err("订阅记录不存在".into());
    }
    use tauri::Emitter;
    let _ = app.emit("subscriptions://changed", ());
    crate::core::backup::schedule_auto_backup(app);
    Ok(())
}

/// 查询当前本地路由规则库状态
#[tauri::command]
pub async fn get_geo_db_status(
    state: State<'_, AppState>,
) -> Result<crate::core::geo_updater::GeoDbStatus, String> {
    let dir = state.data_dir.clone();
    tokio::task::spawn_blocking(move || crate::core::geo_updater::get_status(&dir))
        .await
        .map_err(|_| "读取路由规则库状态失败，请稍后重试".to_string())
}

/// 在线拉取并校验最新路由规则库（GeoIP / GeoSite），变更且内核运行中时自动热重载
#[tauri::command]
pub async fn update_geo_databases(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<crate::core::geo_updater::GeoDbUpdateResult, String> {
    let running = *state.status.read() == CoreStatus::Running;
    let proxy_port = if running {
        Some(state.settings.read().mixed_port)
    } else {
        None
    };
    let (geoip_changed, geosite_changed, status) =
        crate::core::geo_updater::update_online(&state.data_dir, proxy_port)
            .await
            .map_err(|e| e.to_string())?;
    let updated = geoip_changed || geosite_changed;
    let mut restarted = false;
    if updated && running && reload_running_core(&app, state.inner()).await.is_ok() {
        restarted = true;
    }
    Ok(crate::core::geo_updater::GeoDbUpdateResult {
        updated,
        geoip_changed,
        geosite_changed,
        restarted,
        status,
    })
}

/// 一键商业化网络体检（国内直连 / 海外代理 / 国内 DNS / 海外 DoH 与防污染）
#[tauri::command]
pub async fn run_network_diagnostics(
    state: State<'_, AppState>,
) -> Result<crate::core::diagnostics::NetworkDiagnosticsReport, String> {
    let status = *state.status.read();
    let run_mode = *state.mode.read();
    let settings = state.settings.read().clone();
    Ok(crate::core::diagnostics::run_network_diagnostics(
        status,
        run_mode,
        settings.outbound_mode,
        settings.selected_node,
        settings.mixed_port,
    )
    .await)
}

/// 分流命中实时测试：输入任意域名 / URL / IP，按实际生效规则链返回命中规则、出口与 DNS 路由
#[tauri::command]
pub async fn test_route_match(
    target: String,
    state: State<'_, AppState>,
) -> Result<crate::core::diagnostics::RouteMatchResult, String> {
    let settings = state.settings.read().clone();
    let go_lan = state.go_lan.read().clone();
    let go_cus = state.go_cus.read().clone();
    let data_dir = state.data_dir.clone();
    tokio::task::spawn_blocking(move || {
        let custom_rules = crate::core::store::load_custom_rules(&data_dir);
        let subscriptions = crate::core::store::load_subscriptions(&data_dir);
        let ctx = crate::core::diagnostics::RouteEvalContext {
            outbound_mode: settings.outbound_mode,
            selected_node: settings.selected_node,
            custom_rules,
            go_lan,
            go_cus,
            subscriptions,
            data_dir,
        };
        crate::core::diagnostics::evaluate_route_match(&target, &ctx)
    })
    .await
    .map_err(|e| format!("规则测试执行异常: {e}"))?
}

/// 桌面端应用内流式下载安装包并做 SHA-256 完整性校验
#[tauri::command]
pub async fn download_desktop_update(
    url: String,
    version: String,
    expected_sha256: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<crate::core::updater::DownloadedUpdateInfo, String> {
    crate::core::updater::download_and_verify(
        &app,
        &state.data_dir,
        &url,
        &version,
        expected_sha256,
    )
    .await
    .map_err(|e| e.to_string())
}

/// 打开已校验完成的本地桌面安装包（严格限定在更新缓存目录内）
#[tauri::command]
pub fn open_downloaded_update(
    file_path: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    crate::core::updater::open_downloaded_installer(&state.data_dir, &file_path)
        .map_err(|e| e.to_string())
}

/// 取消正在进行的桌面应用内更新下载
#[tauri::command]
pub fn cancel_desktop_update() {
    crate::core::updater::request_cancel();
}

/// 导出本地配置备份文件
#[tauri::command]
pub async fn export_encrypted_backup(
    passphrase: String,
    sections: crate::core::backup::BackupSections,
    state: State<'_, AppState>,
) -> Result<crate::core::backup::BackupExportResult, String> {
    let data_dir = state.data_dir.clone();
    let settings = state.settings.read().clone();
    let go_lan = state.go_lan.read().clone();
    let go_cus = state.go_cus.read().clone();
    tokio::task::spawn_blocking(move || {
        crate::core::backup::export_backup(
            &data_dir,
            &passphrase,
            &sections,
            &settings,
            &go_lan,
            &go_cus,
        )
    })
    .await
    .map_err(|_| "生成备份失败，请稍后重试".to_string())?
    .map_err(|e| e.to_string())
}

/// 校验并预览本地备份文件包含的条目数量（只读，不修改本地配置）
#[tauri::command]
pub async fn inspect_encrypted_backup(
    content: String,
    passphrase: String,
) -> Result<crate::core::backup::BackupInspectResult, String> {
    tokio::task::spawn_blocking(move || crate::core::backup::inspect_backup(&content, &passphrase))
        .await
        .map_err(|_| "校验备份失败，请稍后重试".to_string())?
        .map_err(|e| e.to_string())
}

/// 导入恢复本地配置备份（mode: "merge" | "replace"）
#[tauri::command]
pub async fn import_encrypted_backup(
    content: String,
    passphrase: String,
    mode: String,
    sections: crate::core::backup::BackupSections,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<crate::core::backup::BackupImportResult, String> {
    let data_dir = state.data_dir.clone();
    let pro_active = state.is_pro_active();
    let mut settings = state.settings.read().clone();
    let mut go_lan = state.go_lan.read().clone();
    let mut go_cus = state.go_cus.read().clone();

    let (result, next_settings, next_go_lan, next_go_cus) = tokio::task::spawn_blocking(move || {
        let res = crate::core::backup::apply_backup(
            &data_dir,
            &content,
            &passphrase,
            &mode,
            &sections,
            pro_active,
            &mut settings,
            &mut go_lan,
            &mut go_cus,
        )?;
        Ok::<_, anyhow::Error>((res, settings, go_lan, go_cus))
    })
    .await
    .map_err(|_| "恢复配置失败，请稍后重试".to_string())?
    .map_err(|e| e.to_string())?;

    *state.settings.write() = next_settings.clone();
    *state.go_lan.write() = next_go_lan.clone();
    *state.go_cus.write() = next_go_cus.clone();

    use tauri::Emitter;
    let _ = app.emit("settings://updated", next_settings);
    let _ = app.emit("go-lan://updated", next_go_lan);
    let _ = app.emit("go-cus://updated", next_go_cus);
    let _ = app.emit("subscriptions://changed", ());

    if result.needs_core_restart && *state.status.read() == CoreStatus::Running {
        let _ = reload_running_core(&app, state.inner()).await;
    }

    crate::core::backup::schedule_auto_backup(app);

    crate::core::logger::info(
        crate::core::logger::MOD_RULE,
        format!(
            "已从备份恢复配置：订阅 {} 条，自定义规则 {} 条，Go Lan {} 组，Go Cus {} 个模块",
            result.subscriptions_imported,
            result.custom_rules_imported,
            result.go_lan_profiles_imported,
            result.go_cus_modules_imported,
        ),
    );
    Ok(result)
}

/// 查询当前账号的云端配置自动备份与同步状态（仅 Pro / 买断会员具备同步权益）
#[tauri::command]
pub async fn get_cloud_backup_status(
    state: State<'_, AppState>,
) -> Result<crate::core::backup::CloudBackupStatus, String> {
    crate::core::backup::get_cloud_status(&state)
        .await
        .map_err(|e| e.to_string())
}

/// 切换云端自动备份开关（开启时若具备 Pro/买断权益则触发一次低功耗防抖同步）
#[tauri::command]
pub async fn set_cloud_backup_auto_sync(
    enabled: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    if enabled && crate::core::backup::cloud_sync_credentials(&state).is_none() {
        return Err("云端自动备份与同步为 Pro 及买断会员专属权益".into());
    }
    let next = {
        let mut s = state.settings.write();
        s.cloud_backup_auto_sync = enabled;
        s.clone()
    };
    crate::core::store::save_settings(&state.data_dir, &next)
        .map_err(|_| "保存设置失败，请稍后重试".to_string())?;
    use tauri::Emitter;
    let _ = app.emit("settings://updated", next);
    if enabled {
        crate::core::backup::schedule_auto_backup(app);
    }
    Ok(enabled)
}

/// 立即将当前配置备份至云端（Pro / 买断专属）
#[tauri::command]
pub async fn push_cloud_backup_now(
    sections: crate::core::backup::BackupSections,
    state: State<'_, AppState>,
) -> Result<crate::core::backup::CloudPushResult, String> {
    crate::core::backup::push_cloud_backup(&state, "manual", &sections)
        .await
        .map_err(|e| e.to_string())
}

/// 从云端拉取并同步配置至本机（Pro / 买断专属，支持 merge / replace）
#[tauri::command]
pub async fn restore_cloud_backup(
    mode: String,
    sections: crate::core::backup::BackupSections,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<crate::core::backup::BackupImportResult, String> {
    let result = crate::core::backup::restore_cloud_backup(&app, &state, &mode, &sections)
        .await
        .map_err(|e| e.to_string())?;
    if result.needs_core_restart && *state.status.read() == CoreStatus::Running {
        let _ = reload_running_core(&app, state.inner()).await;
    }
    Ok(result)
}

/// 清除当前账号在云端的配置快照
#[tauri::command]
pub async fn delete_cloud_backup(state: State<'_, AppState>) -> Result<(), String> {
    crate::core::backup::delete_cloud_backup(&state)
        .await
        .map_err(|e| e.to_string())
}

/// 移动端系统快捷入口（Android 通知栏磁贴 / App Shortcuts / iOS 主屏长按 / `prism://` URL）待执行动作槽
static PENDING_QUICK_ACTION: parking_lot::Mutex<Option<String>> = parking_lot::Mutex::new(None);

/// 原生桥接层推入快捷动作：若前端已就绪则立即广播 `prism://quick-action`，同时暂存防冷启动丢失
pub fn dispatch_quick_action(app: Option<&AppHandle>, action: &str) {
    let clean = action.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return;
    }
    *PENDING_QUICK_ACTION.lock() = Some(clean.clone());
    if let Some(handle) = app {
        use tauri::Emitter;
        let _ = handle.emit("prism://quick-action", clean);
    }
}

/// 同步移动端系统级快捷入口状态（按 (running, mode, node) 变更去重，消除高频轮询触发的磁盘/kqueue/Binder 空转唤醒）
pub(crate) fn sync_mobile_quick_state(state: &AppState, running: bool) {
    sync_mobile_quick_state_inner(state, running, false);
}

fn sync_mobile_quick_state_inner(state: &AppState, running: bool, force: bool) {
    static LAST_SYNCED: parking_lot::Mutex<Option<(bool, &'static str, String)>> =
        parking_lot::Mutex::new(None);
    let (mode_str, node_name) = {
        let s = state.settings.read();
        let mode_str = match s.outbound_mode {
            OutboundMode::Rule => "rule",
            OutboundMode::Global => "global",
            OutboundMode::Direct => "direct",
        };
        (mode_str, s.selected_node.clone().unwrap_or_default())
    };
    {
        let mut last = LAST_SYNCED.lock();
        if !force
            && last
                .as_ref()
                .is_some_and(|(r, m, n)| *r == running && *m == mode_str && n == &node_name)
        {
            return;
        }
        *last = Some((running, mode_str, node_name.clone()));
    }
    let node_name = node_name.as_str();
    #[cfg(target_os = "android")]
    crate::platform::android::sync_quick_tile_state(running, mode_str, node_name);
    #[cfg(target_os = "ios")]
    {
        crate::platform::ios::sync_widget_state(running, mode_str, node_name);
        // 同步写入 App Group 模式标记文件：iOS 扩展 kqueue 毫秒级感知并原地热更新
        // L3 excludedRoutes（规则/直连排除 CN 网段，全局清空 CN 排除），全程不重启内核！
        if let Some(group_dir) = crate::platform::ios::app_group_dir() {
            let mode_file = std::path::Path::new(&group_dir).join("prism_outbound_mode.txt");
            let _ = crate::core::store::atomic_write(&mode_file, mode_str.as_bytes());
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let _ = (running, mode_str, node_name);
}

/// 前端启动 / 切回前台时原子取出待处理的系统快捷动作
#[tauri::command]
pub fn take_pending_quick_action() -> Option<String> {
    PENDING_QUICK_ACTION.lock().take()
}

#[cfg(test)]
mod app81_tests {
    use super::{PostStartOptimizationRoute, lowest_latency_node, post_start_optimization_route};

    #[test]
    fn test_post_start_optimization_dual_track() {
        assert_eq!(
            post_start_optimization_route(false, false),
            PostStartOptimizationRoute::Latency
        );
        assert_eq!(
            post_start_optimization_route(false, true),
            PostStartOptimizationRoute::Latency
        );
        assert_eq!(
            post_start_optimization_route(true, false),
            PostStartOptimizationRoute::Latency
        );
        assert_eq!(
            post_start_optimization_route(true, true),
            PostStartOptimizationRoute::Aim
        );
    }

    #[test]
    fn test_startup_optimization_selects_lowest_alive_latency() {
        let delays = vec![
            ("timeout".to_string(), 0),
            ("slow".to_string(), 280),
            ("fast".to_string(), 45),
            ("middle".to_string(), 120),
        ];
        assert_eq!(lowest_latency_node(&delays), Some(("fast".to_string(), 45)));
        assert_eq!(lowest_latency_node(&[("dead".to_string(), 0)]), None);
    }
}

#[cfg(test)]
mod app51_tests {
    use super::fallback_selected_node;

    /// 【APP51 任务1】停用/删除订阅后的选中节点清理：
    /// 节点仍有效 → 保留；节点失效 → 回退到第一个可用节点；无可用节点 → None。
    #[test]
    fn test_fallback_selected_node_after_subscription_change() {
        let valid = vec!["香港01".to_string(), "日本02".to_string()];
        assert_eq!(
            fallback_selected_node(Some("日本02"), &valid).as_deref(),
            Some("日本02")
        );
        // 被停用/删除订阅里的旧节点 → 回退
        assert_eq!(
            fallback_selected_node(Some("已删除节点"), &valid).as_deref(),
            Some("香港01")
        );
        assert_eq!(
            fallback_selected_node(None, &valid).as_deref(),
            Some("香港01")
        );
        assert_eq!(fallback_selected_node(Some("任意"), &[]), None);
    }

    /// 【v0.4.26 / ACP10 任务4】只有 select_proxy 是手动指定 true 的入口。
    /// 源码扫描确保导入订阅 / 默认首节点 / 自动纠偏 / 测速 / Go AIM 路径
    /// 不会再误写 user_manually_selected_node=true。
    #[test]
    fn acp10_only_select_proxy_marks_manual_node() {
        // 测试源码本身也含关键字，必须排除本测试函数，避免自指误报。
        const SRC: &str = include_str!("commands.rs");
        let code_before_test = SRC
            .split("fn acp10_only_select_proxy_marks_manual_node()")
            .next()
            .unwrap_or(SRC);
        let assignments: Vec<&str> = code_before_test
            .lines()
            .filter(|line| {
                line.trim_start()
                    .starts_with("settings.user_manually_selected_node = true")
            })
            .collect();
        assert!(
            assignments
                .iter()
                .all(|line| line.contains("settings.user_manually_selected_node = true")),
            "仅允许 select_proxy 持久化手动指定状态，发现异常写法：{assignments:?}"
        );
        assert_eq!(
            assignments.len(),
            1,
            "手动指定 true 只能有一个后端写入点，发现：{assignments:?}"
        );

        let select_proxy_start = SRC
            .find("pub async fn select_proxy(")
            .expect("select_proxy must exist");
        let select_proxy_end = SRC[select_proxy_start..]
            .find("\n}\n")
            .map(|off| select_proxy_start + off)
            .expect("select_proxy must end");
        let select_proxy = &SRC[select_proxy_start..select_proxy_end];
        assert!(
            select_proxy.contains("settings.user_manually_selected_node = true;"),
            "select_proxy 必须持久化手动指定状态"
        );
    }
}

#[cfg(test)]
mod app56_tests {
    use super::{build_tls_client_hello, is_valid_public_server_ipv4};
    use std::net::Ipv4Addr;

    /// 【APP56 任务2】测速防假：回环 / 私有 / 链路本地 / FakeIP / CGNAT / TUN
    /// 地址一律不得作为测速目标，杜绝本机内存握手产生 `1 ms`。
    #[test]
    fn test_speedtest_rejects_fake_and_loopback_ipv4() {
        for ip in [
            "127.0.0.1",
            "0.0.0.0",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.1.1",
            "198.18.0.1",
            "198.19.0.1",
            "100.64.0.1",
            "172.19.0.1",
            "255.255.255.255",
        ] {
            let addr: Ipv4Addr = ip.parse().unwrap();
            assert!(
                !is_valid_public_server_ipv4(addr),
                "{ip} 必须被判定为不可用于测速"
            );
        }
        for ip in ["1.1.1.1", "223.5.5.5", "8.8.8.8", "104.16.0.1"] {
            let addr: Ipv4Addr = ip.parse().unwrap();
            assert!(is_valid_public_server_ipv4(addr), "{ip} 是合法公网地址");
        }
    }

    /// 【APP56 任务2】ClientHello 结构合法：TLS handshake record + 携带 SNI 主机名。
    #[test]
    fn test_tls_client_hello_contains_sni() {
        let hello = build_tls_client_hello("example.com");
        assert_eq!(hello[0], 0x16, "必须是 TLS handshake record");
        assert_eq!(hello[1], 0x03, "TLS record major version");
        let len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(len, hello.len() - 5, "record length 必须与负载一致");
        assert!(
            hello.windows(11).any(|w| w == b"example.com"),
            "ClientHello 必须携带 SNI 主机名"
        );
    }
}

#[cfg(test)]
mod app66_dns_tests {
    use super::{build_dns_a_query, parse_dns_a_response, skip_dns_name};

    /// 【APP66 任务5.1】UDP DNS 请求报文：标准 12 字节头 + QNAME 标签 + QTYPE/QCLASS
    #[test]
    fn test_build_dns_a_query_layout() {
        let (q, _id) = build_dns_a_query("example.com").expect("合法域名必须能构造查询");
        assert_eq!(q[2], 0x01, "RD 位必须为 1");
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1, "QDCOUNT=1");
        let qname = &q[12..12 + 13];
        assert_eq!(
            qname, b"\x07example\x03com\x00",
            "QNAME 必须是长度前缀标签格式"
        );
        let tail = &q[25..];
        assert_eq!(u16::from_be_bytes([tail[0], tail[1]]), 1, "QTYPE=A");
        assert_eq!(u16::from_be_bytes([tail[2], tail[3]]), 1, "QCLASS=IN");
        // 非法输入必须拒绝，绝不发出畸形查询
        assert!(build_dns_a_query("").is_none());
        assert!(build_dns_a_query("a..b").is_none());
    }

    /// 【APP66 任务5.1】响应解析：压缩指针名称 + A 记录 + 事务 ID / RCODE 校验
    #[test]
    fn test_parse_dns_a_response() {
        let (query, id) = build_dns_a_query("example.com").unwrap();
        let mut resp: Vec<u8> = Vec::new();
        resp.extend_from_slice(&id.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT：CNAME + A
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&query[12..]); // 原样问题段
        // CNAME 记录（类型 5，压缩名称指针 0xC00C）——必须被忽略
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&5u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&2u16.to_be_bytes());
        resp.extend_from_slice(&[0xC0, 0x0C]);
        // A 记录：93.184.216.34
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[93, 184, 216, 34]);
        let ips = parse_dns_a_response(&resp, id);
        assert_eq!(
            ips,
            vec![std::net::Ipv4Addr::new(93, 184, 216, 34)],
            "必须解析出真实 A 记录"
        );
        // 事务 ID 不匹配 → 丢弃（防止错配其他查询的应答）
        assert!(parse_dns_a_response(&resp, id.wrapping_add(1)).is_empty());
        // RCODE != 0（NXDOMAIN=3）→ 丢弃
        let mut bad = resp.clone();
        bad[3] = 0x83;
        assert!(parse_dns_a_response(&bad, id).is_empty());
        // 名称压缩指针步进正确（仅占 2 字节）
        assert_eq!(skip_dns_name(&[0xC0, 0x0C], 0), Some(2));
        assert_eq!(skip_dns_name(b"\x03www\x00", 0), Some(5));
    }

    /// 【APP66 任务5.1】防复发：异步路径严禁调用阻塞的系统解析器
    #[test]
    fn test_no_blocking_getaddrinfo_left() {
        let src = include_str!("commands.rs");
        let code: Vec<&str> = src
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect();
        let code = code.join("\n");
        assert!(
            !code.contains(concat!("lookup", "_host")),
            "APP66 任务5.1：禁止在异步线程调用阻塞的系统解析器"
        );
    }
}

#[cfg(test)]
mod subscription_and_coupling_tests {
    use super::{
        count_nodes_in_text, prepare_subscription_payload, subscription_has_usable_content,
    };

    #[test]
    fn accepts_proxy_providers_only_clash_yaml() {
        let yaml = r#"
proxy-providers:
  main:
    type: http
    url: https://example.com/provider.yaml
proxy-groups:
  - name: Proxy
    type: select
    use:
      - main
rules:
  - MATCH,Proxy
"#;
        let prepared = prepare_subscription_payload(yaml.to_string())
            .expect("proxy-providers 订阅不应被判为无法识别");
        assert!(subscription_has_usable_content(&prepared));
        assert!(count_nodes_in_text(yaml) >= 1);
    }

    #[test]
    fn classifies_html_and_json_api_error_pages_clearly() {
        let html = "<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>Blocked</body></html>";
        let err = prepare_subscription_payload(html.to_string()).unwrap_err();
        assert!(err.contains("网页内容"), "HTML 拦截页应返回清晰提示：{err}");
        assert_eq!(count_nodes_in_text(html), 0);

        let api_err = r#"{"message":"token is error"}"#;
        let err2 = prepare_subscription_payload(api_err.to_string()).unwrap_err();
        assert!(
            err2.contains("token is error"),
            "面板 JSON 错误应透出具体提示：{err2}"
        );
        assert_eq!(count_nodes_in_text(api_err), 0);
    }

    #[test]
    fn preserves_valid_singbox_json_and_counts_nodes() {
        let sb = r#"{
  "outbounds": [
    {"type": "vless", "tag": "HK-1", "server": "1.2.3.4", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111"},
    {"type": "direct", "tag": "direct"}
  ]
}"#;
        let prepared =
            prepare_subscription_payload(sb.to_string()).expect("合法 sing-box JSON 应成功归一化");
        assert!(subscription_has_usable_content(&prepared));
        assert_eq!(count_nodes_in_text(sb), 1);
    }

    #[test]
    fn free_subscription_quota_allows_first_and_refresh_blocks_second() {
        let dir = std::env::temp_dir().join(format!(
            "prism_quota_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);

        // 未激活 Pro：第 1 条订阅放行
        assert!(
            super::check_subscription_quota_for_dir(&dir, false, "https://a.example.com/sub")
                .is_ok()
        );
        crate::core::store::upsert_subscription(&dir, "https://a.example.com/sub").unwrap();
        // 刷新已存在的第 1 条订阅放行
        assert!(
            super::check_subscription_quota_for_dir(&dir, false, "https://a.example.com/sub")
                .is_ok()
        );
        // 新增第 2 条订阅必须拦截
        assert!(
            super::check_subscription_quota_for_dir(&dir, false, "https://b.example.com/sub")
                .is_err(),
            "免费版不得添加第 2 条订阅"
        );
        // 免费版在已有 1 条远程订阅时，仍允许导入本地手动节点（不占用远程订阅配额）
        assert!(
            super::check_subscription_quota_for_dir(
                &dir,
                false,
                crate::core::subscription::MANUAL_SUB_URL,
            )
            .is_ok(),
            "免费版应允许通过扫码或手动表单添加本地手动节点"
        );
        crate::core::store::upsert_subscription(&dir, crate::core::subscription::MANUAL_SUB_URL)
            .unwrap();
        // 即使存在本地手动节点，免费版仍不得新增第 2 条远程订阅
        assert!(
            super::check_subscription_quota_for_dir(&dir, false, "https://b.example.com/sub")
                .is_err(),
            "免费版不得添加第 2 条远程订阅"
        );
        // Pro 激活态放行多订阅
        assert!(
            super::check_subscription_quota_for_dir(&dir, true, "https://b.example.com/sub")
                .is_ok()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
