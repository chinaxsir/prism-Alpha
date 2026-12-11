//! 本地持久化存储
//!
//! - settings.json：用户设置（端口 / 局域网 / 系统代理 / 开机自启）
//! - subscriptions.json：已导入的订阅记录（当前为单订阅模型，保留数组结构便于扩展）
//!
//! 所有文件损坏或缺失时回退默认值，绝不阻塞应用启动。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::state::UserSettings;

/// 一条订阅记录
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionRecord {
    /// 订阅地址（http/https）或本地文件路径
    pub url: String,
    /// 更新时间（Unix 秒）
    pub updated_at: i64,
    /// 可选备注名
    #[serde(default)]
    pub name: Option<String>,
    /// 可选订阅分组名（如 常用 / 备用 / 自建；旧记录缺省为 None）
    #[serde(default)]
    pub group: Option<String>,
    /// 是否参与配置合并（多订阅模型；旧记录缺省视为启用）
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// 订阅流量配额（机场下发 subscription-userinfo 头才有值）
    #[serde(default)]
    pub upload_bytes: Option<u64>,
    #[serde(default)]
    pub download_bytes: Option<u64>,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    /// 到期时间（Unix 秒）
    #[serde(default)]
    pub expire_at: Option<u64>,
}

/// 机场通过 `subscription-userinfo` 响应头下发的流量配额
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionQuota {
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_at: Option<u64>,
}

impl SubscriptionQuota {
    /// 解析 `upload=1; download=2; total=100; expire=1700000000`
    pub fn parse(raw: &str) -> Option<Self> {
        let mut quota = SubscriptionQuota::default();
        let mut matched = false;
        for part in raw.split(';') {
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            let Ok(num) = value.trim().parse::<u64>() else {
                continue;
            };
            match key.trim() {
                "upload" => quota.upload_bytes = Some(num),
                "download" => quota.download_bytes = Some(num),
                "total" => quota.total_bytes = Some(num),
                "expire" => quota.expire_at = Some(num),
                _ => continue,
            }
            matched = true;
        }
        matched.then_some(quota)
    }
}

fn default_enabled() -> bool {
    true
}

/// 通用原子写入：先写 .tmp 再 rename（调用方负责父目录存在）
pub fn atomic_write(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let tmp = path.with_extension(
        path.extension()
            .map(|e| format!("{}.tmp", e.to_string_lossy()))
            .unwrap_or_else(|| "tmp".into()),
    );
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// 订阅内容落盘路径：data_dir/profiles/{url哈希}.yaml（由 URL 确定性派生）
pub fn profile_path(data_dir: &Path, url: &str) -> PathBuf {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    url.hash(&mut h);
    data_dir
        .join("profiles")
        .join(format!("{:016x}.yaml", h.finish()))
}

/// proxy-provider 节点落盘路径：data_dir/providers/{subURL哈希}_{provider名哈希}.yaml
pub fn provider_path(data_dir: &Path, sub_url: &str, provider_name: &str) -> PathBuf {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    sub_url.hash(&mut h);
    provider_name.hash(&mut h);
    data_dir
        .join("providers")
        .join(format!("{:016x}.yaml", h.finish()))
}

/// 流量统计持久化：日/周/月累计（字节）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficStats {
    /// 今日已用（下载+上传，字节）
    pub today_bytes: u64,
    /// 本周已用（字节）
    pub week_bytes: u64,
    /// 本月已用（字节）
    pub month_bytes: u64,
    /// 上次统计的日期戳（用于判断是否需要重置 today/week/month）
    pub last_date: String,
    /// 上次统计的 ISO 周数（用于判断是否需要重置 week）
    pub last_week: u32,
    /// 上次统计的月份（用于判断是否需要重置 month）
    pub last_month: u32,
    /// 今日日期戳（与 last_date 同款算法，全天一致；用于跨天归零判断）
    #[serde(default)]
    pub today_date: String,
    /// 今日已结束会话累计（字节）
    #[serde(default)]
    pub today_archived_bytes: u64,
    /// 当前会话最新绝对累计值（内核 uploadTotal + downloadTotal）
    #[serde(default)]
    pub current_session_bytes: u64,
    /// 当前会话起始 Unix 毫秒时间戳（APP-5）：强退重开后认领后台隧道时，
    /// 用它恢复「已连接时长」的连续计时（0 = 无有效会话）
    #[serde(default)]
    pub session_started_at_ms: u64,
}

impl Default for TrafficStats {
    fn default() -> Self {
        let now = std::time::SystemTime::now();
        let epoch = now
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let days = (epoch.as_secs() / 86400) as i64;
        // 简化日期计算：用 chrono 太重，这里用 naive 算法
        // 对于统计用途，只需区分日/周/月即可
        Self {
            today_bytes: 0,
            week_bytes: 0,
            month_bytes: 0,
            last_date: format!("day-{}", days),
            last_week: (days / 7) as u32,
            last_month: ((days / 30) as u32) % 12,
            today_date: format!("day-{}", days),
            today_archived_bytes: 0,
            current_session_bytes: 0,
            session_started_at_ms: 0,
        }
    }
}

/// 当前日期戳（与 TrafficStats 的 last_date / today_date 同款算法，保证全天一致）
fn current_day_stamp() -> String {
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("day-{}", (epoch.as_secs() / 86400) as i64)
}

fn traffic_stats_path(data_dir: &Path) -> PathBuf {
    data_dir.join("traffic_stats.json")
}

struct TrafficStatsCache {
    data_dir: PathBuf,
    stats: TrafficStats,
    last_flush_at: std::time::Instant,
    last_flushed_bytes: u64,
    /// 内核透明软重启（如 iOS Wi-Fi ↔ 蜂窝切网重载）确认缓冲：
    /// 记录首次观测到的腰斩值 `(first_low_bytes, count)`，连续两帧确认新会话
    /// 从低位递增后才把上一会话归档至 `today_archived_bytes`，既避免切网时
    /// 今日流量归零闪烁/卡数值，也杜绝旧 WS 尾帧到达造成双倍计费。
    pending_reset: Option<(u64, u8)>,
}

static TRAFFIC_CACHE: std::sync::OnceLock<parking_lot::Mutex<Option<TrafficStatsCache>>> =
    std::sync::OnceLock::new();

fn traffic_cache() -> &'static parking_lot::Mutex<Option<TrafficStatsCache>> {
    TRAFFIC_CACHE.get_or_init(|| parking_lot::Mutex::new(None))
}

/// 磁盘直读流量统计
fn read_traffic_stats_disk(data_dir: &Path) -> TrafficStats {
    match std::fs::read(traffic_stats_path(data_dir)) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => TrafficStats::default(),
    }
}

/// 原子写盘并同步更新内存缓存
fn write_traffic_stats_disk(data_dir: &Path, stats: &TrafficStats) -> anyhow::Result<()> {
    std::fs::create_dir_all(data_dir).ok();
    let path = traffic_stats_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(stats)?;
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// 读取流量统计（命中同 data_dir 内存缓存时零磁盘 I/O）
pub fn load_traffic_stats(data_dir: &Path) -> TrafficStats {
    let mut guard = traffic_cache().lock();
    if let Some(entry) = guard.as_ref()
        && entry.data_dir == data_dir
    {
        return entry.stats.clone();
    }
    let stats = read_traffic_stats_disk(data_dir);
    *guard = Some(TrafficStatsCache {
        data_dir: data_dir.to_path_buf(),
        stats: stats.clone(),
        last_flush_at: std::time::Instant::now(),
        last_flushed_bytes: stats.current_session_bytes,
        pending_reset: None,
    });
    stats
}

/// 写入流量统计（同步落盘并刷新内存缓存）
pub fn save_traffic_stats(data_dir: &Path, stats: &TrafficStats) -> anyhow::Result<()> {
    write_traffic_stats_disk(data_dir, stats)?;
    let mut guard = traffic_cache().lock();
    *guard = Some(TrafficStatsCache {
        data_dir: data_dir.to_path_buf(),
        stats: stats.clone(),
        last_flush_at: std::time::Instant::now(),
        last_flushed_bytes: stats.current_session_bytes,
        pending_reset: None,
    });
    Ok(())
}

/// 追加流量并自动重置过期统计
pub fn add_traffic(data_dir: &Path, up: u64, down: u64) -> anyhow::Result<TrafficStats> {
    let mut stats = load_traffic_stats(data_dir);
    let now = std::time::SystemTime::now();
    let epoch = now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let days = (epoch.as_secs() / 86400) as i64;
    let current_date = format!("day-{}", days);
    let current_week = (days / 7) as u32;
    let current_month = ((days / 30) as u32) % 12;

    // 重置日/周/月统计
    if stats.last_date != current_date {
        stats.today_bytes = 0;
        stats.last_date = current_date;
    }
    if stats.last_week != current_week {
        stats.week_bytes = 0;
        stats.last_week = current_week;
    }
    if stats.last_month != current_month {
        stats.month_bytes = 0;
        stats.last_month = current_month;
    }

    let total = up + down;
    stats.today_bytes += total;
    stats.week_bytes += total;
    stats.month_bytes += total;

    save_traffic_stats(data_dir, &stats)?;
    Ok(stats)
}

/// 读取当前会话绝对累计值；跨天视为 0（上个会话不计入今日）
pub fn session_bytes(data_dir: &Path) -> u64 {
    let stats = load_traffic_stats(data_dir);
    if stats.today_date != current_day_stamp() {
        return 0;
    }
    stats.current_session_bytes
}

/// 写入当前会话绝对累计值（内核 /connections 流上报的 uploadTotal+downloadTotal）。
/// 跨天则把 today_archived_bytes 清零、today_date 重新盖章（上一个会话归属昨日）。
/// 同日内保证严格单调不回退：
/// - 切网瞬间空帧（bytes==0）不覆盖当前累计值，杜绝今日流量闪回 0；
/// - 扩展内核透明软重启（如 iOS Wi-Fi ↔ 蜂窝切网重载）导致计数器归零重算时，
///   经连续 2 帧低位递增确认后自动把上一会话累计归档至 `today_archived_bytes`，
///   彻底消除切网后「今日流量卡数值、一闪一闪」及旧尾帧双倍计费。
/// 【低能耗优化】内存即时更新（今日流量零延迟），磁盘落盘按「跨天 / 归档 /
/// 增量 >= 256 KiB / 间隔 >= 15s」节流，将每秒 2 次闪存读写压缩 ~98%，
/// 停止/归档会话仍由 archive_session 立即落盘，绝不丢数据。
pub fn set_current_session(data_dir: &Path, bytes: u64) -> anyhow::Result<()> {
    const FLUSH_DELTA_BYTES: u64 = 4 * 1024 * 1024;
    const MIN_FLUSH_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(5);
    const FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);
    const MIN_SOFT_RESTART_PREV: u64 = 4096;

    let today = current_day_stamp();
    let to_flush: Option<TrafficStats> = {
        let mut guard = traffic_cache().lock();
        let entry = match guard.as_mut() {
            Some(e) if e.data_dir == data_dir => e,
            _ => {
                let stats = read_traffic_stats_disk(data_dir);
                let flushed = stats.current_session_bytes;
                *guard = Some(TrafficStatsCache {
                    data_dir: data_dir.to_path_buf(),
                    stats,
                    last_flush_at: std::time::Instant::now()
                        .checked_sub(FLUSH_INTERVAL)
                        .unwrap_or_else(std::time::Instant::now),
                    last_flushed_bytes: flushed,
                    pending_reset: None,
                });
                guard.as_mut().expect("cache just initialized")
            }
        };
        let mut force_flush = false;
        if entry.stats.today_date != today {
            entry.stats.today_date = today;
            entry.stats.today_archived_bytes = 0;
            entry.stats.current_session_bytes = bytes;
            entry.pending_reset = None;
            force_flush = true;
        } else {
            let prev = entry.stats.current_session_bytes;
            if bytes == prev {
                entry.pending_reset = None;
                return Ok(());
            } else if bytes > prev {
                entry.pending_reset = None;
                entry.stats.current_session_bytes = bytes;
            } else if bytes == 0 {
                // 切网或内核重启首帧空快照：保持原累计不跌落、不闪烁
                return Ok(());
            } else if prev >= MIN_SOFT_RESTART_PREV && bytes < prev / 2 {
                // 疑似内核透明软重启（Wi-Fi ↔ 蜂窝切网等）：连续 2 帧确认后自动归档旧会话
                match entry.pending_reset {
                    Some((first_low, _)) if bytes >= first_low => {
                        entry.stats.today_archived_bytes =
                            entry.stats.today_archived_bytes.saturating_add(prev);
                        entry.stats.current_session_bytes = bytes;
                        entry.pending_reset = None;
                        force_flush = true;
                    }
                    _ => {
                        entry.pending_reset = Some((bytes, 1));
                        return Ok(());
                    }
                }
            } else {
                // WS 与 HTTP 并发拉取的轻微乱序旧帧：直接忽略，保持单调不回退
                return Ok(());
            }
        }
        let cur = entry.stats.current_session_bytes;
        let delta = cur.abs_diff(entry.last_flushed_bytes);
        let elapsed = entry.last_flush_at.elapsed();
        if force_flush
            || (delta >= FLUSH_DELTA_BYTES && elapsed >= MIN_FLUSH_COOLDOWN)
            || elapsed >= FLUSH_INTERVAL
        {
            entry.last_flush_at = std::time::Instant::now();
            entry.last_flushed_bytes = cur;
            Some(entry.stats.clone())
        } else {
            None
        }
    };
    if let Some(stats) = to_flush {
        write_traffic_stats_disk(data_dir, &stats)?;
    }
    Ok(())
}

/// 记录当前会话起始时间戳（进入 Running 时落盘，供强退重开后恢复计时）
pub fn set_session_started_at(data_dir: &Path, ms: u64) -> anyhow::Result<()> {
    let mut stats = load_traffic_stats(data_dir);
    stats.session_started_at_ms = ms;
    save_traffic_stats(data_dir, &stats)
}

/// 读取当前会话起始时间戳（0 = 无有效会话记录）
pub fn session_started_at(data_dir: &Path) -> u64 {
    load_traffic_stats(data_dir).session_started_at_ms
}

/// 归档当前会话：把 current_session_bytes 累加进 today_archived_bytes 并归零。
/// 跨天则清空 archived 与 legacy today_bytes（新的一天从零重新累计）
pub fn archive_session(data_dir: &Path) -> anyhow::Result<()> {
    let mut stats = load_traffic_stats(data_dir);
    let today = current_day_stamp();
    if stats.today_date != today {
        stats.today_date = today;
        stats.today_archived_bytes = 0;
        stats.today_bytes = 0;
    } else {
        stats.today_archived_bytes = stats
            .today_archived_bytes
            .saturating_add(stats.current_session_bytes);
    }
    stats.current_session_bytes = 0;
    stats.session_started_at_ms = 0;
    save_traffic_stats(data_dir, &stats)
}

/// 今日总流量：today_archived_bytes + current_session_bytes（跨天返回 current_session_bytes）
pub fn today_total_bytes(data_dir: &Path) -> u64 {
    let stats = load_traffic_stats(data_dir);
    if stats.today_date != current_day_stamp() {
        return stats.current_session_bytes;
    }
    stats
        .today_archived_bytes
        .saturating_add(stats.current_session_bytes)
}

fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join("settings.json")
}

fn subscriptions_path(data_dir: &Path) -> PathBuf {
    data_dir.join("subscriptions.json")
}

fn custom_rules_path(data_dir: &Path) -> PathBuf {
    data_dir.join("custom_rules.json")
}

/// 读取自定义规则（Clash 行格式，顺序即优先级）；损坏/缺失回退空列表
pub fn load_custom_rules(data_dir: &Path) -> Vec<String> {
    match std::fs::read(custom_rules_path(data_dir)) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            tracing::warn!("custom_rules.json 解析失败：{e}");
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

/// 原子写入自定义规则
pub fn save_custom_rules(data_dir: &Path, rules: &[String]) -> anyhow::Result<()> {
    std::fs::create_dir_all(data_dir).ok();
    let path = custom_rules_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(rules)?;
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// 读取用户设置；任何错误（不存在/损坏）都回退默认值
pub fn load_settings(data_dir: &Path) -> UserSettings {
    let path = settings_path(data_dir);
    match std::fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<UserSettings>(&bytes) {
            Ok(settings) => settings,
            Err(e) => {
                tracing::warn!("settings.json 解析失败，使用默认设置：{e}");
                UserSettings::default()
            }
        },
        Err(_) => UserSettings::default(),
    }
}

/// 原子写入用户设置（先写临时文件再 rename，避免写一半损坏配置）
pub fn save_settings(data_dir: &Path, settings: &UserSettings) -> anyhow::Result<()> {
    std::fs::create_dir_all(data_dir).ok();
    let path = settings_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(settings)?;
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// 读取订阅记录列表
pub fn load_subscriptions(data_dir: &Path) -> Vec<SubscriptionRecord> {
    match std::fs::read(subscriptions_path(data_dir)) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            tracing::warn!("subscriptions.json 解析失败：{e}");
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

/// 写入完整订阅列表
fn write_subscriptions(data_dir: &Path, records: &[SubscriptionRecord]) -> anyhow::Result<()> {
    std::fs::create_dir_all(data_dir).ok();
    let path = subscriptions_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(records)?;
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// 写入完整订阅列表（云端同步对账时更新备注名等场景）
pub fn save_subscriptions(data_dir: &Path, records: &[SubscriptionRecord]) -> anyhow::Result<()> {
    write_subscriptions(data_dir, records)
}

/// 记录一次订阅更新（同 URL 覆盖时间戳；多订阅模型，保留全部记录）
pub fn upsert_subscription(data_dir: &Path, url: &str) -> anyhow::Result<()> {
    let mut records = load_subscriptions(data_dir);
    let now = unix_now();

    if let Some(existing) = records.iter_mut().find(|r| r.url == url) {
        existing.updated_at = now;
    } else {
        records.push(SubscriptionRecord {
            url: url.to_string(),
            updated_at: now,
            name: None,
            group: None,
            enabled: true,
            upload_bytes: None,
            download_bytes: None,
            total_bytes: None,
            expire_at: None,
        });
    }
    write_subscriptions(data_dir, &records)
}

/// 更新订阅流量配额（机场在 `subscription-userinfo` 响应头下发；
/// 未下发时保留旧值，避免一次无头响应把已展示的配额清空）
pub fn set_subscription_quota(
    data_dir: &Path,
    url: &str,
    quota: &SubscriptionQuota,
) -> anyhow::Result<()> {
    let mut records = load_subscriptions(data_dir);
    let Some(record) = records.iter_mut().find(|r| r.url == url) else {
        return Ok(());
    };
    record.upload_bytes = quota.upload_bytes;
    record.download_bytes = quota.download_bytes;
    record.total_bytes = quota.total_bytes;
    record.expire_at = quota.expire_at;
    write_subscriptions(data_dir, &records)
}

/// 建立「待补内容」的保底记录：updated_at 置 0（前端显示「从未更新」）。
/// 供订阅云同步对账使用——云端拉取下载失败时先落记录，下次手动更新/
/// 对账空壳重拉时补齐内容；不能误用 now，否则用户会误以为内容已就绪
pub fn upsert_subscription_pending(data_dir: &Path, url: &str) -> anyhow::Result<()> {
    let mut records = load_subscriptions(data_dir);

    if let Some(existing) = records.iter_mut().find(|r| r.url == url) {
        existing.updated_at = 0;
    } else {
        records.push(SubscriptionRecord {
            url: url.to_string(),
            updated_at: 0,
            name: None,
            group: None,
            enabled: true,
            upload_bytes: None,
            download_bytes: None,
            total_bytes: None,
            expire_at: None,
        });
    }
    write_subscriptions(data_dir, &records)
}

/// 设置订阅启用状态；返回是否存在该记录
pub fn set_subscription_enabled(data_dir: &Path, url: &str, enabled: bool) -> anyhow::Result<bool> {
    let mut records = load_subscriptions(data_dir);
    let Some(record) = records.iter_mut().find(|r| r.url == url) else {
        return Ok(false);
    };
    record.enabled = enabled;
    write_subscriptions(data_dir, &records)?;
    Ok(true)
}

/// 【APP42 任务2.1】设置订阅备注名（空串/null 视为清除备注）；返回是否存在该记录
pub fn set_subscription_name(
    data_dir: &Path,
    url: &str,
    name: Option<&str>,
) -> anyhow::Result<bool> {
    let mut records = load_subscriptions(data_dir);
    let Some(record) = records.iter_mut().find(|r| r.url == url) else {
        return Ok(false);
    };
    record.name = name
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(|n| n.chars().take(100).collect());
    write_subscriptions(data_dir, &records)?;
    Ok(true)
}

/// 设置订阅分组名（空串/null 视为归入默认未分组）；返回是否存在该记录
pub fn set_subscription_group(
    data_dir: &Path,
    url: &str,
    group: Option<&str>,
) -> anyhow::Result<bool> {
    let mut records = load_subscriptions(data_dir);
    let Some(record) = records.iter_mut().find(|r| r.url == url) else {
        return Ok(false);
    };
    record.group = group
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .map(|g| g.chars().take(48).collect());
    write_subscriptions(data_dir, &records)?;
    Ok(true)
}

/// 删除一条订阅记录（按 URL 匹配），返回是否有记录被移除
pub fn delete_subscription(data_dir: &Path, url: &str) -> anyhow::Result<bool> {
    let mut records = load_subscriptions(data_dir);
    let before = records.len();
    records.retain(|r| r.url != url);
    if records.len() == before {
        return Ok(false);
    }
    write_subscriptions(data_dir, &records)?;
    Ok(true)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wi-Fi ↔ 蜂窝切网时扩展内核透明软重启：
    /// 1) 切网瞬间空帧（0）与旧流轻微乱序帧绝不让今日流量回退或闪烁；
    /// 2) 连续两帧低位递增确认软重启后自动归档旧会话，今日流量连续单调累加；
    /// 3) 单次低位帧后若旧流尾帧仍到达，不发生双倍计费。
    #[test]
    fn today_traffic_stays_monotonic_across_network_switch_soft_restart() {
        let dir =
            std::env::temp_dir().join(format!("prism-store-soft-restart-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");

        // Wi-Fi 阶段累计 31.6 MB
        let wifi_bytes: u64 = 31_600_000;
        set_current_session(&dir, wifi_bytes).unwrap();
        assert_eq!(today_total_bytes(&dir), wifi_bytes);

        // 轻微乱序旧帧（HTTP 晚于 WS 返回）不回退
        set_current_session(&dir, wifi_bytes - 8_192).unwrap();
        assert_eq!(today_total_bytes(&dir), wifi_bytes);

        // 切网瞬间内核首帧空快照（0）不闪烁归零
        set_current_session(&dir, 0).unwrap();
        assert_eq!(today_total_bytes(&dir), wifi_bytes);

        // 假警报：1 帧低值后旧流尾帧又到 → 不双倍归档
        set_current_session(&dir, 12_000).unwrap();
        assert_eq!(today_total_bytes(&dir), wifi_bytes);
        set_current_session(&dir, wifi_bytes + 50_000).unwrap();
        assert_eq!(today_total_bytes(&dir), wifi_bytes + 50_000);

        // 真实切网软重启：连续两帧新会话低位递增 → 自动归档上一会话并无缝累加
        let before_switch = wifi_bytes + 50_000;
        set_current_session(&dir, 20_000).unwrap();
        assert_eq!(today_total_bytes(&dir), before_switch);
        set_current_session(&dir, 80_000).unwrap();
        assert_eq!(today_total_bytes(&dir), before_switch + 80_000);
        set_current_session(&dir, 250_000).unwrap();
        assert_eq!(today_total_bytes(&dir), before_switch + 250_000);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
