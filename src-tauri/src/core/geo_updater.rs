//! 路由规则数据库（GeoIP / GeoSite）版本管理与安全热更新
//!
//! 设计原则：
//! 1. 随包分发优先：启动期绝不阻塞联网下载，断网环境 100% 离线可用；
//! 2. 覆盖升级自刷新：应用升级携带更新的内置库时，自动替换工作目录旧版 bundled 副本；
//! 3. 按需 / 定期安全热更新：下载前支持走本机代理或镜像回落，落盘前严格校验
//!    文件体积与二进制头部（GeoIP 必含 MaxMind MMDB 魔数，拒绝 HTML 错误页），
//!    原子替换并持久化 `geo-meta.json` 元数据（预留 `.srs` 规则集格式字段）；
//! 4. 商业日志隐身（铁律 4）：所有面向用户的状态与日志统一呈现为「路由规则库」。

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{logger, store};

/// MaxMind DB 元数据魔数（`geoip.db` 必含此 14 字节标记）
const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

/// GeoIP / GeoSite 最小合法体积（防 CDN 劫持返回空包或 HTML 拦截页）
const MIN_GEOIP_BYTES: usize = 256 * 1024;
const MIN_GEOSITE_BYTES: usize = 256 * 1024;
/// 单个数据库最大体积保护上限（防恶意超大响应耗尽内存）
const MAX_GEO_DB_BYTES: usize = 48 * 1024 * 1024;

/// 默认自动巡检周期（天）
pub const AUTO_UPDATE_INTERVAL_DAYS: u32 = 7;

const META_FILE_NAME: &str = "geo-meta.json";
const OVERRIDES_FILE_NAME: &str = "geo-overrides.json";
const MAX_REMOTE_OVERRIDES: usize = 2000;

/// 运营手动录入热补丁分流规则（经服务端严格签名校验后落盘于工作目录）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteRoutingOverride {
    /// "domain_suffix" | "domain" | "domain_keyword" | "ip_cidr"
    pub t: String,
    /// 匹配值（小写域名 / 关键词 / 合法公网 CIDR）
    pub v: String,
    /// "direct" | "proxy" | "reject"
    pub a: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RemoteOverridesCache {
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    updated_at: i64,
    #[serde(default)]
    rules: Vec<RemoteRoutingOverride>,
}

/// 二次客户端防御性过滤：确保即使本地缓存损坏也绝不注入私网/FakeIP/核心 DNS/超宽网段
fn is_safe_remote_override(r: &RemoteRoutingOverride) -> bool {
    let t = r.t.as_str();
    let a = r.a.as_str();
    let v = r.v.trim();
    if !matches!(a, "direct" | "proxy" | "reject") {
        return false;
    }
    if v.is_empty() || v.len() > 253 || v.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    match t {
        "domain" | "domain_suffix" => {
            let low = v.to_ascii_lowercase();
            if !low.contains('.')
                || low == "localhost"
                || low == "prism.sarl"
                || low.ends_with(".prism.sarl")
            {
                return false;
            }
            low.split('.')
                .all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        }
        "domain_keyword" => {
            v.len() >= 2
                && v.len() <= 64
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        }
        "ip_cidr" => {
            let Some((ip_s, pfx_s)) = v.split_once('/') else {
                return false;
            };
            let Ok(pfx) = pfx_s.parse::<u8>() else {
                return false;
            };
            if let Ok(ip) = ip_s.parse::<std::net::Ipv4Addr>() {
                if pfx < 10 || pfx > 32 {
                    return false;
                }
                let o = ip.octets();
                if o[0] == 0
                    || o[0] == 10
                    || o[0] == 127
                    || (o[0] == 100 && (64..=127).contains(&o[1]))
                    || (o[0] == 169 && o[1] == 254)
                    || (o[0] == 172 && (16..=31).contains(&o[1]))
                    || (o[0] == 192 && o[1] == 168)
                    || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                    || o[0] >= 224
                {
                    return false;
                }
                !matches!(
                    ip_s,
                    "223.5.5.5" | "223.6.6.6" | "119.29.29.29" | "8.8.8.8" | "8.8.4.4" | "1.1.1.1"
                )
            } else if let Ok(ip6) = ip_s.parse::<std::net::Ipv6Addr>() {
                (16..=128).contains(&pfx) && !ip6.is_loopback() && !ip6.is_unspecified()
            } else {
                false
            }
        }
        _ => false,
    }
}

/// 零开销加载本地已签名的运营热补丁规则（文件不存在时立即返回空 Vec）
pub fn load_remote_overrides(work_dir: &Path) -> Vec<RemoteRoutingOverride> {
    let path = work_dir.join(OVERRIDES_FILE_NAME);
    let Ok(raw) = std::fs::read(&path) else {
        return Vec::new();
    };
    let Ok(cache) = serde_json::from_slice::<RemoteOverridesCache>(&raw) else {
        return Vec::new();
    };
    cache
        .rules
        .into_iter()
        .filter(is_safe_remote_override)
        .take(MAX_REMOTE_OVERRIDES)
        .collect()
}

fn build_http_client(proxy_port: Option<u16>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(12))
        .user_agent(format!("Prism/{}", env!("CARGO_PKG_VERSION")));
    builder = if let Some(port) = proxy_port {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
            .map_err(|_| anyhow!("代理配置无效"))?;
        builder.proxy(proxy)
    } else {
        builder.no_proxy()
    };
    builder
        .build()
        .map_err(|_| anyhow!("初始化网络客户端失败"))
}

/// 同步拉取并严格验签官网手动录入分流热补丁规则；失败不影响主规则库更新
async fn sync_remote_overrides(work_dir: &Path, proxy_port: Option<u16>) -> bool {
    let url = crate::obf!("https://prism.sarl/api/geo/rules");
    let mut use_proxies: Vec<Option<u16>> = vec![None];
    if let Some(p) = proxy_port {
        use_proxies.push(Some(p));
    }

    for p in use_proxies {
        let Ok(client) = build_http_client(p) else {
            continue;
        };
        let Ok(resp) = client
            .get(&url)
            .header("X-Request-Source", crate::obf!("prism-app"))
            .timeout(Duration::from_secs(12))
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.json::<serde_json::Value>().await else {
            continue;
        };
        let Some(signed_val) = body.get("signed_envelope") else {
            continue;
        };
        if signed_val.is_null() {
            continue;
        }
        let Ok(env) =
            serde_json::from_value::<super::ed25519_verify::SignedEnvelope>(signed_val.clone())
        else {
            continue;
        };
        let now = super::ed25519_verify::unix_now();
        let Ok(claims) =
            super::ed25519_verify::verify(&env, "", "", None, Some("geo_rules"), now)
        else {
            tracing::warn!("remote routing overrides signature rejected");
            return false;
        };

        let revision = claims
            .extra
            .get("revision")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let raw_rules: Vec<RemoteRoutingOverride> = claims
            .extra
            .get("rules")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let safe_rules: Vec<RemoteRoutingOverride> = raw_rules
            .into_iter()
            .filter(is_safe_remote_override)
            .take(MAX_REMOTE_OVERRIDES)
            .collect();

        let prev = std::fs::read(work_dir.join(OVERRIDES_FILE_NAME))
            .ok()
            .and_then(|b| serde_json::from_slice::<RemoteOverridesCache>(&b).ok());
        let changed = prev
            .as_ref()
            .map(|p| p.revision != revision || p.rules != safe_rules)
            .unwrap_or(!safe_rules.is_empty());

        if changed || prev.is_none() {
            let cache = RemoteOverridesCache {
                revision,
                updated_at: now_unix(),
                rules: safe_rules,
            };
            if let Ok(bytes) = serde_json::to_vec(&cache) {
                let _ = store::atomic_write(&work_dir.join(OVERRIDES_FILE_NAME), &bytes);
            }
        }
        return changed;
    }
    false
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GeoDbMeta {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// 当前数据库格式（"db"；后续升级 1.12+ 规则集时平滑切为 "srs"）
    #[serde(default = "default_format")]
    pub format: String,
    /// "bundled"（随包内置）| "online"（在线热更新）
    #[serde(default = "default_source")]
    pub source: String,
    /// 写入该元数据时的应用版本号
    #[serde(default)]
    pub app_version: String,
    /// 规则库版本标签（如 2026.12.07 或内置版本号）
    #[serde(default)]
    pub version: String,
    /// 最后更新 Unix 秒时间戳
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub geoip_sha256: String,
    #[serde(default)]
    pub geosite_sha256: String,
}

fn default_schema_version() -> u32 {
    1
}

fn default_format() -> String {
    "db".to_string()
}

fn default_source() -> String {
    "bundled".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoDbFileInfo {
    pub exists: bool,
    pub bytes: u64,
    pub sha256_short: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoDbStatus {
    pub format: String,
    pub source: String,
    pub app_version: String,
    pub version: String,
    pub updated_at: i64,
    pub geoip: GeoDbFileInfo,
    pub geosite: GeoDbFileInfo,
    pub auto_update_days: u32,
    pub srs_ready: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoDbUpdateResult {
    pub updated: bool,
    pub geoip_changed: bool,
    pub geosite_changed: bool,
    pub restarted: bool,
    pub status: GeoDbStatus,
}

pub fn kernel_work_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("kernel")
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn file_mtime_unix(path: &Path) -> i64 {
    std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn short_hash(full: &str) -> String {
    full.chars().take(12).collect()
}

fn read_meta(work_dir: &Path) -> Option<GeoDbMeta> {
    let raw = std::fs::read(work_dir.join(META_FILE_NAME)).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn write_meta(work_dir: &Path, meta: &GeoDbMeta) -> Result<()> {
    std::fs::create_dir_all(work_dir).ok();
    let bytes = serde_json::to_vec_pretty(meta)?;
    store::atomic_write(&work_dir.join(META_FILE_NAME), &bytes)
}

/// 判定工作目录中已有的某数据库是否应随新版应用刷新：
/// - 文件缺失或为空 → 必刷新；
/// - 元数据为 `online` 且文件完好 → 保留用户热更新的较新副本，不回退；
/// - 元数据缺失或 `source == "bundled"` 且应用版本号变化 → 随新版应用同步刷新。
pub fn should_refresh_bundled_db(work_dir: &Path, db_name: &str, current_app_version: &str) -> bool {
    let dest = work_dir.join(db_name);
    let Ok(meta_fs) = std::fs::metadata(&dest) else {
        return true;
    };
    if !meta_fs.is_file() || meta_fs.len() == 0 {
        return true;
    }
    match read_meta(work_dir) {
        Some(meta) if meta.source == "online" => false,
        Some(meta) if meta.app_version == current_app_version => false,
        _ => true,
    }
}

/// 在随包初始化/刷新完成后写入 `bundled` 元数据标记
pub fn record_bundled_provision(work_dir: &Path, current_app_version: &str) {
    let existing = read_meta(work_dir);
    if existing
        .as_ref()
        .is_some_and(|m| m.source == "online" && work_dir.join("geoip.db").is_file() && work_dir.join("geosite.db").is_file())
    {
        return;
    }
    let geoip_hash = std::fs::read(work_dir.join("geoip.db"))
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();
    let geosite_hash = std::fs::read(work_dir.join("geosite.db"))
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();
    let updated_at = file_mtime_unix(&work_dir.join("geoip.db"))
        .max(file_mtime_unix(&work_dir.join("geosite.db")))
        .max(now_unix());
    let meta = GeoDbMeta {
        schema_version: 1,
        format: "db".to_string(),
        source: "bundled".to_string(),
        app_version: current_app_version.to_string(),
        version: format!("v{current_app_version}"),
        updated_at,
        geoip_sha256: geoip_hash,
        geosite_sha256: geosite_hash,
    };
    let _ = write_meta(work_dir, &meta);
}

/// 校验下载的 `geoip.db` 完整性（拒绝空包、超大包、HTML 网页错误、缺 MMDB 标记的损坏包）
pub fn validate_geoip_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.len() < MIN_GEOIP_BYTES || bytes.len() > MAX_GEO_DB_BYTES {
        return Err(anyhow!("规则库校验未通过，已保持当前版本"));
    }
    let head = std::str::from_utf8(&bytes[..bytes.len().min(32)])
        .unwrap_or("")
        .trim_start();
    if head.starts_with('<') || head.starts_with('{') {
        return Err(anyhow!("规则库更新源返回异常，请稍后重试"));
    }
    let has_marker = bytes
        .windows(MMDB_METADATA_MARKER.len())
        .any(|w| w == MMDB_METADATA_MARKER);
    if !has_marker {
        return Err(anyhow!("规则库完整性校验未通过，已保持当前版本"));
    }
    Ok(())
}

/// 校验下载的 `geosite.db` 完整性（拒绝空包、超大包、HTML/JSON 错误页）
pub fn validate_geosite_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.len() < MIN_GEOSITE_BYTES || bytes.len() > MAX_GEO_DB_BYTES {
        return Err(anyhow!("规则库校验未通过，已保持当前版本"));
    }
    let head = std::str::from_utf8(&bytes[..bytes.len().min(32)])
        .unwrap_or("")
        .trim_start();
    if head.starts_with('<') || head.starts_with('{') {
        return Err(anyhow!("规则库更新源返回异常，请稍后重试"));
    }
    Ok(())
}

fn inspect_file(path: &Path, cached_hash: &str) -> GeoDbFileInfo {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => {
            let hash = if !cached_hash.is_empty() {
                short_hash(cached_hash)
            } else {
                std::fs::read(path)
                    .map(|b| short_hash(&sha256_hex(&b)))
                    .unwrap_or_default()
            };
            GeoDbFileInfo {
                exists: true,
                bytes: m.len(),
                sha256_short: hash,
                updated_at: file_mtime_unix(path),
            }
        }
        _ => GeoDbFileInfo {
            exists: false,
            bytes: 0,
            sha256_short: String::new(),
            updated_at: 0,
        },
    }
}

/// 读取当前路由规则数据库状态（纯本地只读，零网络请求）
pub fn get_status(data_dir: &Path) -> GeoDbStatus {
    let work_dir = kernel_work_dir(data_dir);
    let meta = read_meta(&work_dir).unwrap_or_else(|| GeoDbMeta {
        schema_version: 1,
        format: "db".to_string(),
        source: "bundled".to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        version: format!("v{}", env!("CARGO_PKG_VERSION")),
        updated_at: 0,
        geoip_sha256: String::new(),
        geosite_sha256: String::new(),
    });
    let geoip = inspect_file(&work_dir.join("geoip.db"), &meta.geoip_sha256);
    let geosite = inspect_file(&work_dir.join("geosite.db"), &meta.geosite_sha256);
    let updated_at = if meta.updated_at > 0 {
        meta.updated_at
    } else {
        geoip.updated_at.max(geosite.updated_at)
    };
    let app_ver = if meta.app_version.is_empty() {
        env!("CARGO_PKG_VERSION").to_string()
    } else {
        meta.app_version
    };
    let version = if !meta.version.is_empty() {
        meta.version
    } else {
        format!("v{app_ver}")
    };
    GeoDbStatus {
        format: meta.format,
        source: meta.source,
        app_version: app_ver,
        version,
        updated_at,
        geoip,
        geosite,
        auto_update_days: AUTO_UPDATE_INTERVAL_DAYS,
        srs_ready: true,
    }
}

/// 判断是否超过自动巡检周期（用于后台静默定期更新，不阻塞启动）
pub fn is_auto_update_due(data_dir: &Path) -> bool {
    let st = get_status(data_dir);
    if !st.geoip.exists || !st.geosite.exists {
        return false;
    }
    if st.updated_at <= 0 {
        return true;
    }
    let age_secs = now_unix().saturating_sub(st.updated_at);
    age_secs >= i64::from(AUTO_UPDATE_INTERVAL_DAYS) * 86_400
}

fn candidate_geo_urls(primary_edge: &str, upstream: &str) -> Vec<String> {
    vec![
        primary_edge.to_string(),
        upstream.to_string(),
        format!("https://ghfast.top/{upstream}"),
        format!("https://gh-proxy.com/{upstream}"),
    ]
}

async fn fetch_validated_db(
    primary_edge_url: &str,
    upstream_url: &str,
    proxy_port: Option<u16>,
    validator: fn(&[u8]) -> Result<()>,
) -> Result<(Vec<u8>, Option<String>)> {
    let urls = candidate_geo_urls(primary_edge_url, upstream_url);
    let mut clients: Vec<(bool, reqwest::Client)> = Vec::new();

    // 优先直连 Prism 官网边缘（国内三网免代理秒下），代理运行时补充代理通道兜底
    if let Ok(c) = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(35))
        .user_agent(format!("Prism/{}", env!("CARGO_PKG_VERSION")))
        .build()
    {
        clients.push((false, c));
    }
    if let Some(port) = proxy_port {
        if let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) {
            if let Ok(c) = reqwest::Client::builder()
                .proxy(proxy)
                .connect_timeout(Duration::from_secs(8))
                .timeout(Duration::from_secs(35))
                .user_agent(format!("Prism/{}", env!("CARGO_PKG_VERSION")))
                .build()
            {
                clients.push((true, c));
            }
        }
    }

    let mut last_err: Option<anyhow::Error> = None;
    for (via_proxy, client) in &clients {
        // 直连优先试官网自建边缘 + 镜像；代理优先试官网边缘 + 官方上游
        let iter_urls: Vec<&String> = if *via_proxy {
            urls.iter().take(2).collect()
        } else {
            urls.iter().collect()
        };
        for url in iter_urls {
            match client.get(url.as_str()).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let remote_ver = resp
                        .headers()
                        .get("x-prism-geo-version")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    match resp.bytes().await {
                        Ok(bytes) => {
                            if let Err(e) = validator(&bytes) {
                                last_err = Some(e);
                                continue;
                            }
                            return Ok((bytes.to_vec(), remote_ver));
                        }
                        Err(_) => last_err = Some(anyhow!("规则库下载中断，请稍后重试")),
                    }
                }
                Ok(_) => {
                    last_err = Some(anyhow!("规则库更新服务暂时不可用，请稍后重试"));
                }
                Err(_) => {
                    last_err = Some(anyhow!("无法连接规则库更新服务，请检查网络后重试"));
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("路由规则库更新源暂不可达，请稍后重试")))
}

/// 在线拉取最新路由规则数据库并原子替换（优先 Prism 官网边缘分发，上游自动兜底）
pub async fn update_online(
    data_dir: &Path,
    proxy_port: Option<u16>,
) -> Result<(bool, bool, GeoDbStatus)> {
    let work_dir = kernel_work_dir(data_dir);
    std::fs::create_dir_all(&work_dir).map_err(|_| anyhow!("规则库目录不可写，请检查权限"))?;

    let edge_geoip = crate::obf!("https://prism.sarl/api/geo/geoip.db");
    let edge_geosite = crate::obf!("https://prism.sarl/api/geo/geosite.db");
    let up_geoip = crate::obf!(
        "https://github.com/SagerNet/sing-geoip/releases/latest/download/geoip.db"
    );
    let up_geosite = crate::obf!(
        "https://github.com/SagerNet/sing-geosite/releases/latest/download/geosite.db"
    );

    logger::info(logger::MOD_RULE, "开始检查并同步最新路由规则库");

    let (geoip_res, geosite_res, overrides_changed) = tokio::join!(
        fetch_validated_db(&edge_geoip, &up_geoip, proxy_port, validate_geoip_bytes),
        fetch_validated_db(&edge_geosite, &up_geosite, proxy_port, validate_geosite_bytes),
        sync_remote_overrides(&work_dir, proxy_port),
    );
    let (geoip_bytes, geoip_ver) = geoip_res?;
    let (geosite_bytes, geosite_ver) = geosite_res?;

    let new_geoip_hash = sha256_hex(&geoip_bytes);
    let new_geosite_hash = sha256_hex(&geosite_bytes);

    let old_geoip_hash = std::fs::read(work_dir.join("geoip.db"))
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();
    let old_geosite_hash = std::fs::read(work_dir.join("geosite.db"))
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();

    let geoip_changed = old_geoip_hash != new_geoip_hash;
    let geosite_changed = old_geosite_hash != new_geosite_hash || overrides_changed;

    if geoip_changed {
        store::atomic_write(&work_dir.join("geoip.db"), &geoip_bytes)
            .map_err(|_| anyhow!("更新规则库失败，请稍后重试"))?;
    }
    if geosite_changed {
        store::atomic_write(&work_dir.join("geosite.db"), &geosite_bytes)
            .map_err(|_| anyhow!("更新规则库失败，请稍后重试"))?;
    }

    let now = now_unix();
    let version_tag = geoip_ver
        .or(geosite_ver)
        .unwrap_or_else(|| format_utc_date_dot(now));
    let meta = GeoDbMeta {
        schema_version: 1,
        format: "db".to_string(),
        source: "online".to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        version: version_tag,
        updated_at: now,
        geoip_sha256: new_geoip_hash,
        geosite_sha256: new_geosite_hash,
    };
    write_meta(&work_dir, &meta).map_err(|_| anyhow!("保存规则库状态失败"))?;

    let status = get_status(data_dir);
    logger::info(
        logger::MOD_RULE,
        format!(
            "路由规则库校验完成：{}（版本 {}）",
            if geoip_changed || geosite_changed {
                "已更新至最新"
            } else {
                "已是最新"
            },
            status.version,
        ),
    );

    Ok((geoip_changed, geosite_changed, status))
}

fn format_utc_date_dot(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}.{m:02}.{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_geoip_rejects_html_and_accepts_mmdb_marker() {
        let html = vec![b'<'; MIN_GEOIP_BYTES + 16];
        assert!(validate_geoip_bytes(&html).is_err());

        let no_marker = vec![0x42u8; MIN_GEOIP_BYTES + 16];
        assert!(validate_geoip_bytes(&no_marker).is_err());

        let mut valid = vec![0x01u8; MIN_GEOIP_BYTES + 64];
        let pos = valid.len() - MMDB_METADATA_MARKER.len() - 8;
        valid[pos..pos + MMDB_METADATA_MARKER.len()].copy_from_slice(MMDB_METADATA_MARKER);
        assert!(validate_geoip_bytes(&valid).is_ok());
    }

    #[test]
    fn validate_geosite_rejects_html_and_small_files() {
        assert!(validate_geosite_bytes(b"tiny").is_err());
        let json_err = vec![b'{'; MIN_GEOSITE_BYTES + 8];
        assert!(validate_geosite_bytes(&json_err).is_err());
        let valid = vec![0x0a; MIN_GEOSITE_BYTES + 8];
        assert!(validate_geosite_bytes(&valid).is_ok());
    }

    #[test]
    fn remote_override_filter_blocks_redline_targets() {
        let dir = std::env::temp_dir().join(format!(
            "prism_geo_ov_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cache = RemoteOverridesCache {
            revision: 3,
            updated_at: 1_700_000_000,
            rules: vec![
                RemoteRoutingOverride {
                    t: "domain_suffix".into(),
                    v: "deepseek.com".into(),
                    a: "direct".into(),
                },
                RemoteRoutingOverride {
                    t: "domain_suffix".into(),
                    v: "prism.sarl".into(),
                    a: "reject".into(),
                },
                RemoteRoutingOverride {
                    t: "ip_cidr".into(),
                    v: "192.168.1.0/24".into(),
                    a: "proxy".into(),
                },
                RemoteRoutingOverride {
                    t: "ip_cidr".into(),
                    v: "223.5.5.5/32".into(),
                    a: "proxy".into(),
                },
                RemoteRoutingOverride {
                    t: "ip_cidr".into(),
                    v: "110.0.0.0/7".into(),
                    a: "direct".into(),
                },
                RemoteRoutingOverride {
                    t: "ip_cidr".into(),
                    v: "203.0.113.0/24".into(),
                    a: "direct".into(),
                },
            ],
        };
        std::fs::write(
            dir.join(OVERRIDES_FILE_NAME),
            serde_json::to_vec(&cache).unwrap(),
        )
        .unwrap();
        let loaded = load_remote_overrides(&dir);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].v, "deepseek.com");
        assert_eq!(loaded[1].v, "203.0.113.0/24");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upgrade_refresh_updates_bundled_but_preserves_online() {
        let dir = std::env::temp_dir().join(format!(
            "prism-geo-updater-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // 缺失文件时必须刷新
        assert!(should_refresh_bundled_db(&dir, "geoip.db", "0.4.43"));

        // 模拟旧版 bundled 文件存在
        std::fs::write(dir.join("geoip.db"), vec![1u8; 64]).unwrap();
        std::fs::write(dir.join("geosite.db"), vec![2u8; 64]).unwrap();
        record_bundled_provision(&dir, "0.4.42");
        assert!(!should_refresh_bundled_db(&dir, "geoip.db", "0.4.42"));
        assert!(should_refresh_bundled_db(&dir, "geoip.db", "0.4.43"));

        // 用户已在线热更新 → 升级应用不回退
        let online_meta = GeoDbMeta {
            schema_version: 1,
            format: "db".into(),
            source: "online".into(),
            app_version: "0.4.42".into(),
            version: "2026.12.07".into(),
            updated_at: now_unix(),
            geoip_sha256: "abc".into(),
            geosite_sha256: "def".into(),
        };
        write_meta(&dir, &online_meta).unwrap();
        assert!(!should_refresh_bundled_db(&dir, "geoip.db", "0.4.43"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
