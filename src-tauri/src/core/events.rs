//! 内核事件流订阅
//!
//! Rust 作为 WebSocket 客户端连接内核的 Clash API 数据流，
//! 将消息原样转为 Tauri 事件推送给前端：
//!
//!   ws://{api}/traffic     → "traffic://tick"     { up, down }
//!   ws://{api}/connections → "connections://tick" { downloadTotal, uploadTotal, connections: [...] }
//!   ws://{api}/memory      → "memory://tick"      { inuse, ... }
//!
//! 除原样转发外，收到消息时还会把实时流量/连接/聚合分析写入 AppState
//! （供 get_runtime_snapshot IPC 使用）——所有更新都在同步段完成，
//! 绝不跨 await 持有 parking_lot 守卫（守卫非 Send）。
//!
//! spawn_all 返回所有订阅任务的 JoinHandle，内核停止时必须 abort，
//! 否则重连循环永不退出，stop/start 后订阅者翻倍导致事件重复。

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures_util::StreamExt;
use tauri::{AppHandle, Emitter, Manager};
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, HeaderValue};

use super::state::{AggStat, AppState, ConnSnapshot, OutboundMode, TrafficSample};

/// 60 秒实时流量环形队列容量
const TRAFFIC_HISTORY_CAP: usize = 60;

/// `/traffic` 轻量零分配反序列化结构体（后台录制波形无需构造 serde_json::Value 树）
#[derive(serde::Deserialize)]
struct RawTrafficTick {
    #[serde(default)]
    up: u64,
    #[serde(default)]
    down: u64,
}

/// 后台 `/connections` 轻量反序列化结构体：仅读取顶层累计字节，跳过整组连接数组零分配。
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawConnectionsTotals {
    #[serde(default)]
    download_total: u64,
    #[serde(default)]
    upload_total: u64,
}

/// 活跃 / 近期连接池容量（超出时优先淘汰最旧的已关闭连接）
const CONN_POOL_CAP: usize = 300;

/// 【APP57 任务3.3】分析聚合表容量上限：hosts / domains / ips / outbounds /
/// rules / protocols 各自最多保留 800 条，超出按累计字节淘汰尾部，
/// 内存占用恒定，后台再长时间运行也不会OOM。
const ANALYTICS_MAP_CAP: usize = 800;

/// 按 (up + down) 累计字节降序保留前 `ANALYTICS_MAP_CAP` 条，其余淘汰。
fn trim_analytics_map(map: &mut std::collections::HashMap<String, AggStat>) {
    if map.len() <= ANALYTICS_MAP_CAP {
        return;
    }
    let mut keys: Vec<(u64, String)> = map
        .iter()
        .map(|(k, v)| (v.up.saturating_add(v.down), k.clone()))
        .collect();
    keys.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    for (_, key) in keys.into_iter().skip(ANALYTICS_MAP_CAP) {
        map.remove(&key);
    }
}

/// 【APP69 任务3】会话重置判定（纯函数，便于单测）：
/// 只有“此前确有流量、当前仍有非零流量、且腰斩”才视为内核重启归零。
/// `cur_total == 0`（隧道首帧空快照）绝不触发，避免一启动就清空统计。
fn should_reset_session(prev_total: u64, cur_total: u64, cooldown_ok: bool) -> bool {
    cooldown_ok && prev_total > 65_536 && cur_total > 0 && cur_total < prev_total / 2
}

/// 启动全部内核事件流订阅，返回任务句柄（调用方在停止内核时 abort）
/// 【APP69 任务3】进程级单实例：每次 spawn_all 先 abort 上一轮订阅，
/// 杜绝 reattach / 热重启后两条 /connections 流并存导致的分析重复统计、
/// 日志双写（日志里 `.145` 与 `.254` 两条相同重置记录即由此产生）。
pub fn spawn_all(api_addr: &str, api_secret: &str, app: AppHandle) -> Vec<JoinHandle<()>> {
    let handles = vec![
        spawn_stream(
            api_addr,
            api_secret,
            "/traffic",
            "traffic://tick",
            app.clone(),
        ),
        spawn_stream(
            api_addr,
            api_secret,
            "/connections",
            "connections://tick",
            app.clone(),
        ),
        spawn_stream(api_addr, api_secret, "/memory", "memory://tick", app),
    ];
    static STREAMS: std::sync::OnceLock<std::sync::Mutex<Vec<tokio::task::AbortHandle>>> =
        std::sync::OnceLock::new();
    let registry = STREAMS.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    if let Ok(mut prev) = registry.lock() {
        for handle in prev.drain(..) {
            handle.abort();
        }
        for handle in &handles {
            prev.push(handle.abort_handle());
        }
    }
    handles
}

fn spawn_stream(
    api_addr: &str,
    api_secret: &str,
    path: &'static str,
    event_name: &'static str,
    app: AppHandle,
) -> JoinHandle<()> {
    let url = format!("ws://{api_addr}{path}");
    let api_secret = api_secret.to_string();

    tokio::spawn(async move {
        // 断线自动重连（快速首轮 500ms -> 1s -> 2s -> 5s，连接成功后重置）：
        // iOS 物理切网 / 配置热重载软重启 sing-box 仅耗时 ~700ms，快速重连让
        // 流量波形在 1 秒内恢复连续绘制，不再长时间停在 0 B/s。
        let mut backoff_ms: u64 = 500;
        loop {
            // 构造带 Bearer 鉴权头的 WS 请求（clash_api 配置了 secret 时必须携带）
            let connect = async {
                let mut request = url.as_str().into_client_request()?;
                if !api_secret.is_empty()
                    && let Ok(value) = HeaderValue::from_str(&format!("Bearer {api_secret}"))
                {
                    request.headers_mut().insert(AUTHORIZATION, value);
                }
                connect_async(request).await
            };

            match connect.await {
                Ok((ws, _)) => {
                    backoff_ms = 500;
                    tracing::info!("subscribed kernel stream: {}", path);
                    let (_, mut read) = ws.split();

                    loop {
                        // `/traffic` 为 1Hz 持续流：若 4 秒无任何帧（iOS 锁屏/软重启后
                        // 半开本地 TCP 连接可能静默卡死），主动断开并快速重连。
                        let next_item = if path == "/traffic" {
                            match tokio::time::timeout(Duration::from_secs(4), read.next()).await {
                                Ok(item) => item,
                                Err(_) => {
                                    tracing::debug!(
                                        "kernel stream {} idle >4s, reconnecting",
                                        path
                                    );
                                    break;
                                }
                            }
                        } else {
                            read.next().await
                        };
                        let Some(Ok(msg)) = next_item else {
                            break;
                        };
                        if let Message::Text(text) = msg {
                            let state = app.state::<AppState>();
                            let foreground = state.app_in_foreground.load(Ordering::Relaxed);
                            // 前后台分级功耗策略：
                            // - /memory：后台完全跳过（零 CPU）；
                            // - /traffic：前后台均以轻量结构体写入 60s 内存环形队列（~200ns/s、0 磁盘 I/O），
                            //   确保切后台期间实时流量波形持续输出不断档；仅前台向 WebView 发射事件，
                            //   避免后台唤醒挂起的 WebView 耗电；
                            // - /connections：后台仅维护单调累计今日流量（15s/256KB 节流落盘），跳过重聚合。
                            if path == "/traffic" {
                                if let Ok(tick) = serde_json::from_str::<RawTrafficTick>(&text) {
                                    apply_traffic_sample(&state, tick.up, tick.down);
                                    if foreground
                                        && app
                                            .emit(
                                                event_name,
                                                serde_json::json!({
                                                    "up": tick.up,
                                                    "down": tick.down,
                                                }),
                                            )
                                            .is_err()
                                    {
                                        tracing::debug!(
                                            "emit {} failed (no listeners)",
                                            event_name
                                        );
                                    }
                                }
                                continue;
                            }
                            if !foreground && path != "/connections" {
                                continue;
                            }
                            if path == "/connections" {
                                if !foreground {
                                    if let Ok(totals) =
                                        serde_json::from_str::<RawConnectionsTotals>(&text)
                                    {
                                        apply_connections_background_totals(
                                            &state,
                                            totals.download_total,
                                            totals.upload_total,
                                        );
                                        state.mark_ws_connections_fresh();
                                    }
                                } else if let Ok(value) =
                                    serde_json::from_str::<serde_json::Value>(&text)
                                {
                                    apply_connections_update(&state, &value, true);
                                    state.mark_ws_connections_fresh();
                                }
                                // 前端统一经节流后的 `get_runtime_snapshot` 拉取封顶快照，
                                // 不再每秒把完整原始 `/connections` 大 JSON 广播进 WebView eval，
                                // 彻底消除高并发转发期的前端 IPC 风暴与滑动掉帧。
                                continue;
                            }
                            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                                apply_metrics(&app, path, &value, foreground);
                                if foreground && app.emit(event_name, value).is_err() {
                                    tracing::debug!("emit {} failed (no listeners)", event_name);
                                }
                            }
                        }
                    }
                    tracing::warn!("kernel stream closed: {}", path);
                }
                Err(e) => {
                    tracing::debug!("subscribe {} failed: {}", path, e);
                }
            }

            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms * 2).min(5_000);
        }
    })
}

/// 按数据流类型更新 AppState 运行时统计（/memory 不做处理）
fn apply_metrics(app: &AppHandle, path: &str, value: &serde_json::Value, foreground: bool) {
    let state = app.state::<AppState>();
    match path {
        "/traffic" => apply_traffic_update(&state, value),
        "/connections" => apply_connections_update(&state, value, foreground),
        _ => {}
    }
}

/// /traffic：把本轮 up/down（字节/秒）推入 60 秒环形队列，并刷新 WS 活跃时间戳
fn apply_traffic_update(state: &AppState, value: &serde_json::Value) {
    let up = value.get("up").and_then(|v| v.as_u64()).unwrap_or(0);
    let down = value.get("down").and_then(|v| v.as_u64()).unwrap_or(0);
    apply_traffic_sample(state, up, down);
}

fn apply_traffic_sample(state: &AppState, up: u64, down: u64) {
    let now = std::time::Instant::now();
    *state.last_ws_traffic_at.lock() = Some(now);
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    state
        .last_ws_traffic_unix_ms
        .store(unix_ms, Ordering::Relaxed);
    {
        let mut hist = state.traffic_history.write();
        while hist.len() >= TRAFFIC_HISTORY_CAP {
            hist.pop_front();
        }
        hist.push_back(TrafficSample {
            time: local_hhmmss(),
            up,
            down,
        });
    }
    // 同步更新速率缓存，WS 短暂断开时 HTTP 兜底平滑衔接不跳变
    let mut sample = state.last_traffic_sample.lock();
    if let Some((_, prev_d, prev_u, _, _)) = *sample {
        *sample = Some((now, prev_d, prev_u, down, up));
    }
}

/// /connections：更新当前会话绝对累计值（落盘）、活跃连接快照、按维度聚合分析
/// 【APP51 任务3】按连接 chains（不是 outbound）判定分流类别：
/// 含 go-lan → 内网；DIRECT / dns-direct → 直连；REJECT / block → 拦截；其余 → 代理。
/// 拦截流量单独统计并排除在三分占比之外（不展示、不污染分母）。
#[derive(Debug, PartialEq)]
enum RouteCategory {
    Proxy,
    Direct,
    Lan,
    Block,
}

fn route_category(chains: &[String]) -> RouteCategory {
    let mut has_direct = false;
    for c in chains {
        let n = c.trim().to_ascii_lowercase();
        if n.contains("go-lan") || n == "golan" {
            return RouteCategory::Lan;
        }
        if n == "reject" || n == "block" || n.contains("reject") {
            return RouteCategory::Block;
        }
        if n == "direct" || n == "dns-direct" || n.contains("dns-direct") {
            has_direct = true;
        }
    }
    if has_direct {
        RouteCategory::Direct
    } else {
        RouteCategory::Proxy
    }
}

/// 【APP51 任务3】未归类差额按路由模式摊入三分：
/// 直连模式全给 direct；全局模式全给 proxy；规则模式按 80% / 20% 分摊。
/// 提取为纯函数便于单测，保证三项之和永远等于内核总量。
fn allocate_untracked(mode: &OutboundMode, untracked: u64) -> (u64, u64) {
    match mode {
        OutboundMode::Direct => (0, untracked),
        OutboundMode::Global => (untracked, 0),
        OutboundMode::Rule => {
            let proxy = untracked.saturating_mul(4) / 5;
            (proxy, untracked.saturating_sub(proxy))
        }
    }
}

/// 【APP54 任务3】规则命中日志去重（进程内单例集合，最多 500 条）。
fn log_rule_hit_dedupe(rule: &str, payload: &str) {
    use std::sync::{Mutex, OnceLock};
    static SEEN: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    let seen = SEEN.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
    let Ok(mut set) = seen.lock() else { return };
    if set.len() >= 500 {
        return;
    }
    let key = format!("{rule}|{payload}");
    if !set.insert(key) {
        return;
    }
    super::logger::info(
        super::logger::MOD_RULE,
        &format!("规则命中: {rule} {payload}"),
    );
}

/// 提取脱敏后的连接发起进程基名（去除目录分隔符、用户名路径与可执行后缀，限制 48 字符）。
fn sanitize_process_name(raw_process: &str, raw_path: &str) -> String {
    let candidate = if !raw_process.trim().is_empty() {
        raw_process.trim()
    } else {
        raw_path.trim()
    };
    if candidate.is_empty() {
        return String::new();
    }
    let base = candidate
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    let stripped = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".EXE"))
        .unwrap_or(base);
    stripped.chars().take(48).collect()
}

/// 后台 `/connections` 零连接数组解析路径：仅单调更新今日累计流量并校准软重启基线。
fn apply_connections_background_totals(state: &AppState, download_total: u64, upload_total: u64) {
    let session_total = download_total.saturating_add(upload_total);
    if let Err(e) = super::store::set_current_session(&state.data_dir, session_total) {
        tracing::debug!("更新当前会话流量失败: {e}");
    }
    *state.today_bytes_cache.write() = super::store::today_total_bytes(&state.data_dir);
    let mut agg = state.analytics.write();
    let prev_total = agg.last_total_down.saturating_add(agg.last_total_up);
    if session_total > 0 && session_total < prev_total / 2 {
        agg.last_total_down = download_total;
        agg.last_total_up = upload_total;
        agg.last_seen.clear();
    } else if session_total >= prev_total {
        agg.last_total_down = download_total;
        agg.last_total_up = upload_total;
    }
}

/// 【APP66 任务4.1】`get_runtime_snapshot` 每 450ms 主动同步一次当前
/// `/connections` 快照，实时刷新分析页的分流占比与 Top 主机流量排行。
pub(crate) fn apply_connections_update(
    state: &AppState,
    value: &serde_json::Value,
    foreground: bool,
) {
    let download_total = value
        .get("downloadTotal")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let upload_total = value
        .get("uploadTotal")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let session_total = download_total.saturating_add(upload_total);

    // 1) 当前会话绝对累计值落盘 + 今日流量缓存刷新（重启后今日流量不丢）
    if let Err(e) = super::store::set_current_session(&state.data_dir, session_total) {
        tracing::debug!("更新当前会话流量失败: {e}");
    }
    *state.today_bytes_cache.write() = super::store::today_total_bytes(&state.data_dir);

    // 2) 后台时跳过重连接解析与排行聚合（零功耗），但同步校准累计基线：
    //    若后台发生物理切网软重启导致内核 downloadTotal 归零，立即校准 last_total，
    //    避免用户切回前台时延迟触发误报「检测到内核累计流量归零」并清空有效分析统计。
    if !foreground {
        let mut agg = state.analytics.write();
        let prev_total = agg.last_total_down.saturating_add(agg.last_total_up);
        let cur_total = download_total.saturating_add(upload_total);
        if cur_total > 0 && cur_total < prev_total / 2 {
            agg.last_total_down = download_total;
            agg.last_total_up = upload_total;
            agg.last_seen.clear();
        } else if cur_total >= prev_total {
            agg.last_total_down = download_total;
            agg.last_total_up = upload_total;
        }
        return;
    }

    // 3) 解析本帧连接快照（id → ConnSnapshot）
    let mut incoming: HashMap<String, ConnSnapshot> = HashMap::new();
    if let Some(arr) = value.get("connections").and_then(|v| v.as_array()) {
        for c in arr {
            let id = c
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if id.is_empty() {
                continue;
            }
            let meta = c.get("metadata");
            let meta_str = |key: &str| {
                meta.and_then(|m| m.get(key))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let destination_ip = meta_str("destinationIP");
            let host = {
                let h = meta_str("host");
                if !h.is_empty() {
                    h
                } else if !destination_ip.is_empty() {
                    destination_ip.clone()
                } else {
                    "未知".to_string()
                }
            };
            let chains: Vec<String> = c
                .get("chains")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            // 【APP48 任务4】隐身过滤：prism.sarl 及其 DoH 解析出的 IP
            // 一律不进连接列表、不进 ip→domain 缓存、不进聚合分析，
            // 防止用户/第三方从「连接」「分析 Top 主机」反推授权服务并恶意阻断。
            if super::license::is_stealth_protected_host_or_ip(&host)
                || super::license::is_stealth_protected_host_or_ip(&destination_ip)
                || super::license::is_stealth_protected_host_or_ip(&meta_str("rulePayload"))
            {
                continue;
            }
            let process = sanitize_process_name(&meta_str("process"), &meta_str("processPath"));
            incoming.insert(
                id.clone(),
                ConnSnapshot {
                    id,
                    host,
                    destination_ip,
                    source_ip: meta_str("sourceIP"),
                    source_port: meta_str("sourcePort"),
                    destination_port: meta_str("destinationPort"),
                    network: meta_str("network"),
                    upload: c.get("upload").and_then(|v| v.as_u64()).unwrap_or(0),
                    download: c.get("download").and_then(|v| v.as_u64()).unwrap_or(0),
                    chains,
                    rule: c
                        .get("rule")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    rule_payload: c
                        .get("rulePayload")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    process,
                    start: c
                        .get("start")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    active: true,
                    seq: 0,
                },
            );
        }
    }

    // 【APP54 任务3】规则命中日志（去重：同一 rule+payload 仅记录一次，
    // 上限 500 条，避免高频连接把环形日志刷满）
    for conn in incoming.values() {
        if conn.rule.is_empty() && conn.rule_payload.is_empty() {
            continue;
        }
        log_rule_hit_dedupe(&conn.rule, &conn.rule_payload);
    }

    // 3) 增量聚合（host / outbound / rule）：与 last_seen 上次值求差累加；
    //    新 id 视为 count+1，随后刷新 last_seen（已消失的从 last_seen 移除）
    {
        let mut agg = state.analytics.write();
        // 【APP69 任务3】会话重置采用严格条件 + 30 秒冷却：
        // 1. 上一帧总量 > 64 KiB（排除刚启动的空窗口）；
        // 2. 当前帧总量 > 0（cur_total == 0 只是隧道首帧空快照，绝不清空）；
        // 3. 当前总量 < 上一帧的一半（确属内核重启归零，而非正常波动）；
        // 4. 距上次重置超过 30 秒（两条 WS 流同时到达也只记一次）。
        let prev_total = agg.last_total_down.saturating_add(agg.last_total_up);
        let cur_total = download_total.saturating_add(upload_total);
        let cooldown_ok = agg
            .last_reset_at
            .map(|t| t.elapsed() >= std::time::Duration::from_secs(30))
            .unwrap_or(true);
        if should_reset_session(prev_total, cur_total, cooldown_ok) {
            agg.hosts.clear();
            agg.domains.clear();
            agg.ips.clear();
            agg.ip_to_domain.clear();
            agg.outbounds.clear();
            agg.rules.clear();
            agg.protocols.clear();
            agg.last_seen.clear();
            agg.proxy_bytes = 0;
            agg.direct_bytes = 0;
            agg.lan_bytes = 0;
            agg.last_total_down = download_total;
            agg.last_total_up = upload_total;
            agg.last_reset_at = Some(std::time::Instant::now());
            crate::core::logger::info(
                crate::core::logger::MOD_KERNEL,
                "检测到内核累计流量归零，分析统计已重置并开始新会话统计",
            );
        }
        // 【APP51 任务3】本帧三分累加量 + 拦截量，用于总量差额兜底
        let mut proxy_inc = 0u64;
        let mut direct_inc = 0u64;
        let mut lan_inc = 0u64;
        let mut blocked_inc = 0u64;
        for (id, conn) in &incoming {
            let prev = agg.last_seen.get(id).copied();
            let (prev_up, prev_down) = prev.unwrap_or((0, 0));
            let inc_up = conn.upload.saturating_sub(prev_up);
            let inc_down = conn.download.saturating_sub(prev_down);
            let is_new = prev.is_none();
            let inc_total = inc_up.saturating_add(inc_down);

            // 【APP51 任务3】按 chains 归类累加三分字节
            match route_category(&conn.chains) {
                RouteCategory::Proxy => proxy_inc += inc_total,
                RouteCategory::Direct => direct_inc += inc_total,
                RouteCategory::Lan => lan_inc += inc_total,
                RouteCategory::Block => blocked_inc += inc_total,
            }

            let host_key = if conn.host.is_empty() {
                "未知".to_string()
            } else {
                conn.host.clone()
            };
            let outbound_key = conn
                .chains
                .first()
                .cloned()
                .unwrap_or_else(|| "DIRECT".to_string());
            let rule_key = {
                let joined = format!("{} {}", conn.rule, conn.rule_payload);
                let trimmed = joined.trim();
                if trimmed.is_empty() {
                    "其他".to_string()
                } else {
                    trimmed.to_string()
                }
            };

            accumulate(&mut agg.hosts, host_key, inc_up, inc_down, is_new);
            accumulate(&mut agg.outbounds, outbound_key, inc_up, inc_down, is_new);
            accumulate(&mut agg.rules, rule_key, inc_up, inc_down, is_new);

            // 【APP49 任务4】按传输协议（metadata.network）分别计数，
            // 归一为大写 TCP / UDP；未知协议不入聚合
            let proto_key = match conn.network.to_ascii_lowercase().as_str() {
                "tcp" => "TCP",
                "udp" => "UDP",
                _ => "",
            };
            if !proto_key.is_empty() {
                accumulate(
                    &mut agg.protocols,
                    proto_key.to_string(),
                    inc_up,
                    inc_down,
                    is_new,
                );
            }

            // 【APP39 任务3】域名 / IP 双聚合 + IP→域名 反向缓存：
            // 1) host 为真实域名时立刻写入缓存，后续同 IP 无域名连接可补齐；
            // 2) ips 严格按目标 IP（纯 IP，绝不混入域名）；
            // 3) domains 只收录能解析出有效域名的条目。
            if !conn.host.is_empty()
                && !is_ip_literal(&conn.host)
                && is_ip_literal(&conn.destination_ip)
            {
                agg.ip_to_domain
                    .insert(conn.destination_ip.clone(), conn.host.clone());
            }
            if !conn.destination_ip.is_empty() && is_ip_literal(&conn.destination_ip) {
                accumulate(
                    &mut agg.ips,
                    conn.destination_ip.clone(),
                    inc_up,
                    inc_down,
                    is_new,
                );
            }
            if let Some(domain) = resolve_domain(
                &conn.host,
                &conn.destination_ip,
                &conn.rule_payload,
                &agg.ip_to_domain,
            ) {
                accumulate(&mut agg.domains, domain, inc_up, inc_down, is_new);
            }
        }
        // 【APP51 任务3】差额兜底：内核总量 - 已归类量 = 未归类（隐身过滤/已关闭连接等），
        // 按当前路由模式补入三分累计，保证占比永远有数据、三项之和接近内核总量。
        let tagged = proxy_inc
            .saturating_add(direct_inc)
            .saturating_add(lan_inc)
            .saturating_add(blocked_inc);
        let total_inc = download_total
            .saturating_sub(agg.last_total_down)
            .saturating_add(upload_total.saturating_sub(agg.last_total_up));
        let untracked = total_inc.saturating_sub(tagged);
        let (to_proxy, to_direct) =
            allocate_untracked(&state.settings.read().outbound_mode, untracked);
        proxy_inc = proxy_inc.saturating_add(to_proxy);
        direct_inc = direct_inc.saturating_add(to_direct);
        agg.proxy_bytes = agg.proxy_bytes.saturating_add(proxy_inc);
        agg.direct_bytes = agg.direct_bytes.saturating_add(direct_inc);
        agg.lan_bytes = agg.lan_bytes.saturating_add(lan_inc);
        agg.last_total_down = download_total;
        agg.last_total_up = upload_total;

        // 【APP57 任务3.3】聚合表容量封顶，杜绝长期运行内存膨胀
        trim_analytics_map(&mut agg.hosts);
        trim_analytics_map(&mut agg.domains);
        trim_analytics_map(&mut agg.ips);
        trim_analytics_map(&mut agg.outbounds);
        trim_analytics_map(&mut agg.rules);
        trim_analytics_map(&mut agg.protocols);
        if agg.ip_to_domain.len() > ANALYTICS_MAP_CAP {
            agg.ip_to_domain.clear();
        }

        agg.last_seen.retain(|id, _| incoming.contains_key(id));
        for (id, conn) in &incoming {
            agg.last_seen
                .insert(id.clone(), (conn.upload, conn.download));
        }
    }

    // 4) 合并进「活跃 / 近期连接池」：本帧仍在的连接更新为活跃；本帧消失的
    //    保留但标记 active=false（近期历史，供连接页展示）；超容量时优先淘汰
    //    最旧的已关闭项
    let live_ids: std::collections::HashSet<String> = incoming.keys().cloned().collect();
    {
        let mut pool = state.connections_live.write();
        for (id, conn) in incoming {
            match pool.get_mut(&id) {
                Some(existing) => {
                    // 保留首次分配的 seq，其余字段刷新为最新帧
                    let seq = existing.seq;
                    *existing = conn;
                    existing.seq = seq;
                    existing.active = true;
                }
                None => {
                    let seq = state.next_conn_seq();
                    let mut snap = conn;
                    snap.seq = seq;
                    pool.insert(id, snap);
                }
            }
        }
        for (id, c) in pool.iter_mut() {
            if !live_ids.contains(id) {
                c.active = false;
            }
        }
        if pool.len() > CONN_POOL_CAP {
            let mut closed: Vec<(u64, String)> = pool
                .iter()
                .filter(|(_, c)| !c.active)
                .map(|(id, c)| (c.seq, id.clone()))
                .collect();
            closed.sort_by_key(|(seq, _)| *seq);
            let mut over = pool.len() - CONN_POOL_CAP;
            for (_, id) in closed {
                if over == 0 {
                    break;
                }
                pool.remove(&id);
                over -= 1;
            }
        }
    }
}

/// 向聚合 map 累加一次增量；新连接（本帧首次出现）额外 count+1
fn accumulate(map: &mut HashMap<String, AggStat>, key: String, up: u64, down: u64, is_new: bool) {
    let entry = map.entry(key).or_default();
    if is_new {
        entry.count = entry.count.saturating_add(1);
    }
    entry.up = entry.up.saturating_add(up);
    entry.down = entry.down.saturating_add(down);
}

// ---------------------------------------------------------------- 【APP39 任务3】

/// 判断字符串是否为纯 IP 字面量（IPv4 或 IPv6）。
/// IPv6 允许携带 `%` 区段后缀（如 `fe80::1%en0`）。
fn is_ip_literal(s: &str) -> bool {
    let core = s.split('%').next().unwrap_or(s);
    core.parse::<std::net::IpAddr>().is_ok()
}

/// 判断规则载荷是否像域名后缀（不含 `/`、含字母、非 IP）。
fn looks_like_domain_suffix(s: &str) -> bool {
    !s.is_empty()
        && !s.contains('/')
        && !is_ip_literal(s)
        && s.chars().any(|c| c.is_ascii_alphabetic())
}

/// 【APP39 任务3】内置常用 IP → 域名映射：没有任何嗅探/规则信息时，
/// 域名视图也能显示可读名字而不是纯 IP。
fn builtin_ip_domain(ip: &str) -> Option<&'static str> {
    match ip {
        "8.8.8.8" | "8.8.4.4" => Some("dns.google"),
        "1.1.1.1" | "1.0.0.1" => Some("one.one.one.one"),
        "223.5.5.5" | "223.6.6.6" => Some("dns.alidns.com"),
        "119.29.29.29" => Some("dns.pub"),
        "192.168.10.253" => Some("fnos-nas.lan"),
        "192.168.10.100" => Some("rdp-pc.lan"),
        _ => None,
    }
}

/// 【APP39 任务3】解析一条连接的有效域名（优先级：
/// 1. metadata.host（嗅探出的真实域名，非 IP 字面量）
/// 2. ip_to_domain 反向缓存
/// 3. rulePayload 域名后缀（如 `youtube.com`）
/// 4. 内置常用 IP 映射表
/// 5. 无 → 返回 None（该连接只进 IP 聚合）
fn resolve_domain(
    host: &str,
    destination_ip: &str,
    rule_payload: &str,
    cache: &HashMap<String, String>,
) -> Option<String> {
    if !host.is_empty() && !is_ip_literal(host) {
        return Some(host.to_string());
    }
    if !destination_ip.is_empty()
        && let Some(d) = cache.get(destination_ip)
    {
        return Some(d.clone());
    }
    if looks_like_domain_suffix(rule_payload) {
        return Some(rule_payload.to_string());
    }
    if !destination_ip.is_empty()
        && let Some(d) = builtin_ip_domain(destination_ip)
    {
        return Some(d.to_string());
    }
    None
}

/// 当前时间 HH:MM:SS（不引入 chrono：以 Unix 秒换算，仅用于曲线刻度）
fn local_hhmmss() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let day = secs % 86400;
    format!("{:02}:{:02}:{:02}", day / 3600, day % 3600 / 60, day % 60)
}

#[cfg(test)]
mod tests {
    use super::{
        OutboundMode, RouteCategory, allocate_untracked, builtin_ip_domain, is_ip_literal,
        looks_like_domain_suffix, resolve_domain, route_category, should_reset_session,
    };
    use std::collections::HashMap;

    /// 【APP69 任务3】cur_total == 0 / 冷却期内 / 未腰斩 均不得重置分析统计
    #[test]
    fn test_should_reset_session_strict() {
        // 内核重启：上一帧 2MB，本帧 1KB → 重置
        assert!(should_reset_session(2_000_000, 1024, true));
        // 隧道首帧空快照：cur_total == 0 → 绝不重置
        assert!(!should_reset_session(2_000_000, 0, true));
        // 30 秒冷却期内：即便腰斩也不重置（防双流重复清空）
        assert!(!should_reset_session(2_000_000, 1024, false));
        // 上一帧流量过小（< 64KiB）→ 视为启动空窗口，不重置
        assert!(!should_reset_session(65_536, 1024, true));
        // 正常增长 / 轻微回落 → 不重置
        assert!(!should_reset_session(2_000_000, 1_800_000, true));
        assert!(!should_reset_session(2_000_000, 2_400_000, true));
    }

    /// 【APP39 任务3】域名解析优先级：嗅探 host > 反向缓存 > 规则后缀 > 内置映射
    #[test]
    fn test_resolve_domain_priority() {
        let mut cache = HashMap::new();
        cache.insert("142.250.199.142".to_string(), "www.youtube.com".to_string());

        // 1. 真实嗅探域名优先
        assert_eq!(
            resolve_domain("chatgpt.com", "1.2.3.4", "", &cache).as_deref(),
            Some("chatgpt.com")
        );
        // 2. host 为 IP（无嗅探结果）时走反向缓存
        assert_eq!(
            resolve_domain("142.250.199.142", "142.250.199.142", "", &cache).as_deref(),
            Some("www.youtube.com")
        );
        // 3. 缓存未命中时用域名后缀规则载荷
        assert_eq!(
            resolve_domain("", "1.2.3.4", "icloud.com", &cache).as_deref(),
            Some("icloud.com")
        );
        // 4. 内置常用 IP 映射
        assert_eq!(
            resolve_domain("", "192.168.10.253", "", &cache).as_deref(),
            Some("fnos-nas.lan")
        );
        // 5. 完全无信息 → None（该连接只进 IP 聚合）
        assert_eq!(resolve_domain("", "203.0.113.9", "", &cache), None);
    }

    #[test]
    fn test_ip_literal_and_domain_suffix() {
        assert!(is_ip_literal("142.250.199.142"));
        assert!(is_ip_literal("::1"));
        assert!(!is_ip_literal("www.youtube.com"));

        assert!(looks_like_domain_suffix("youtube.com"));
        assert!(!looks_like_domain_suffix("10.0.0.0/8"));
        assert!(!looks_like_domain_suffix("142.250.199.142"));
        assert_eq!(builtin_ip_domain("119.29.29.29"), Some("dns.pub"));
    }

    /// 【APP51 任务3】连接 chains 分流分类：go-lan / direct / reject / 其余代理
    #[test]
    fn test_route_category_from_chains() {
        let chains = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            route_category(&chains(&["go-lan-home", "节点选择"])),
            RouteCategory::Lan
        );
        assert_eq!(route_category(&chains(&["DIRECT"])), RouteCategory::Direct);
        assert_eq!(
            route_category(&chains(&["节点", "dns-direct"])),
            RouteCategory::Direct
        );
        assert_eq!(route_category(&chains(&["REJECT"])), RouteCategory::Block);
        // 普通代理链：首个出站即节点名，未命中以上规则 → proxy
        assert_eq!(
            route_category(&chains(&["香港01", "节点选择"])),
            RouteCategory::Proxy
        );
    }

    /// 【APP51 任务3】未归类差额按路由模式摊入：三项之和必须恒等于差额
    #[test]
    fn test_allocate_untracked_by_mode() {
        assert_eq!(allocate_untracked(&OutboundMode::Direct, 1000), (0, 1000));
        assert_eq!(allocate_untracked(&OutboundMode::Global, 1000), (1000, 0));
        let (p, d) = allocate_untracked(&OutboundMode::Rule, 1000);
        assert_eq!(p + d, 1000);
        assert_eq!((p, d), (800, 200));
        // 差额为 0（全部连接已归类）时不产生任何额外分摊
        assert_eq!(allocate_untracked(&OutboundMode::Rule, 0), (0, 0));
    }
}
