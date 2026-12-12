//! Pro 授权客户端：设备标识、HTTP 激活与状态查询、加密本地缓存、每日同步。
//!
//! 协议（无 token 鉴权；服务端部署于 Cloudflare 后，所有请求带 `X-Request-Source: prism-app` 头）：
//! - 激活：POST /api/license/activate，body {license_key, email, device_id, device_name}
//!   200 → {ok, device_id, plan: "free"|"pro"|"team", max_seats, expires_at}；
//!   400 invalid_input；403 activation_failed；409 seat_limit_reached；429 → {retry_after: 秒}；5xx server_error
//! - 状态：GET /api/license/status?license_key=...
//!   200 → {valid, plan, status, expires_at(ISO8601|null), max_seats, used_seats}
//!
//! 授权有效性策略：每天首次启动 APP 时自动与服务器同步一次并更新本地加密
//! 缓存；当天内授权信息只从该文件读取，不再联网。断网/服务不可达时不锁定：
//! 授权信息从本地加密文件读取（active 且未过期则继续可用，缓存有效期已过
//! 才降级为 expired），恢复联网后自动重试并以服务端结果修正。
//!
//! 本地缓存整体 AES-256-GCM 加密落盘（license.dat），密钥由设备 ID 派生：
//! 拷走文件读不出 Key/邮箱/有效期，篡改密文解密即失败，防逆向与破解。

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{LazyLock, RwLock};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::core::state::UserSettings;

/// 编译期固定授权服务地址（构建时可用 PRISM_LICENSE_URL 覆盖；App 内置，用户无需输入）。
/// 默认地址经 `obf!` 编译期加密，发布包二进制中不含明文域名。
fn default_server() -> String {
    match option_env!("PRISM_LICENSE_URL") {
        Some(v) => v.to_string(),
        None => crate::obf!("https://prism.sarl"),
    }
}

/// 新协议要求的请求来源标识头
pub(crate) const REQUEST_SOURCE: &str = "prism-app";

// ---------------- 对外类型 ----------------

/// 授权状态快照（前端 gating 直接消费；字段名 camelCase）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitlementStatus {
    /// inactive | active | offline | expired | revoked
    pub status: String,
    /// lifetime | subscription
    pub kind: Option<String>,
    pub expires_at: Option<i64>,
    /// code | apple | google
    pub source: Option<String>,
    pub last_verified_at: i64,
    /// 服务端方案：free（试用）| pro（月付订阅）| team（买断版）
    pub plan: Option<String>,
    /// 授权席位上限（服务端返回时透传）
    pub max_seats: Option<u32>,
    /// 已用席位数（服务端返回时透传，与管理后台实时一致）
    pub used_seats: Option<u32>,
    /// 服务端允许订阅云端同步（Pro/买断且未被管控）；
    /// 旧版缓存缺失该字段时默认 false（每日同步后自动修正）
    #[serde(default)]
    pub sync_available: bool,
    /// 【APP48】Alpha 内测授权标记：true 时 UI 显示「Alpha 内测版 · 到期时间」，
    /// 按 Pro 能力放行但强制关闭云端链接同步；正式授权恒为 false
    #[serde(default)]
    pub alpha: bool,
    /// 买断锁定的大版本号（plan=team 时有效；其余为 None）
    #[serde(default)]
    pub included_major: Option<u32>,
    /// 买断购买当时的稳定版本号快照（仅作界面展示，plan=team 时有效）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purchased_version: Option<String>,
    /// 服务端判定的当前 APP 主版本是否在买断覆盖范围内
    #[serde(default)]
    pub version_in_scope: Option<bool>,
    /// 买断版本超出范围标记：true 时基础 VPN 继续可用但 Pro 功能受限，不清除本地授权
    #[serde(default)]
    pub buyout_out_of_scope: bool,
}

impl EntitlementStatus {
    pub fn inactive() -> Self {
        Self {
            status: "inactive".into(),
            kind: None,
            expires_at: None,
            source: None,
            last_verified_at: 0,
            plan: None,
            max_seats: None,
            used_seats: None,
            sync_available: false,
            alpha: false,
            included_major: None,
            purchased_version: None,
            version_in_scope: None,
            buyout_out_of_scope: false,
        }
    }

    /// 方案维度二次校验（对齐 api-license-activate.md & client-buyout-version-management.md）：
    /// - pro / team（买断）/ Alpha 内测：允许 Pro；
    /// - free（试用版）：仅在携带有效试用到期时间（expires_at = Some）时在试用期内解锁；
    ///   无到期时间的裸 free / basic / none / 空串一律不解锁；
    /// - plan 缺失（旧缓存）按 status 兼容，避免老用户被误锁。
    pub fn plan_allows_pro(&self) -> bool {
        match self.plan.as_deref() {
            None => true,
            Some(plan) => match plan.trim().to_ascii_lowercase().as_str() {
                "free" => self.expires_at.is_some(),
                "basic" | "none" | "" => false,
                _ => true,
            },
        }
    }

    /// 是否可使用 Pro：联网校验有效（status=active）、未超出买断版本范围且方案允许。
    /// offline（断网超宽限）/ expired / revoked / inactive / 买断超版本 / 无效 free 一律锁定。
    pub fn is_unlocked(&self) -> bool {
        self.status == "active" && !self.buyout_out_of_scope && self.plan_allows_pro()
    }
}

pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 当前 Unix 秒（供 state / 巡检协程复用）
pub fn now_unix() -> i64 {
    now_secs()
}

/// 系统时间回拨容忍阈值（秒）：超过 5 分钟视为人为改时间作弊。
/// 【APC8 任务6】与 `ed25519_verify::check_clock_rollback`（110.txt 规定 5 分钟）
/// 及 10s 授权巡检统一为同一阈值，避免缓存 180s / 启动 300s 两套规则互相打脸。
pub const CLOCK_ROLLBACK_TOLERANCE: i64 = 300;

/// 统一到期判定：买断版（plan=team）永久有效；其余存在 expires_at 时，
/// 只要 `now >= expires_at` 即视为已过期（与是否联网、当天是否已校验无关）。
pub fn is_expired(ent: &EntitlementStatus, now: i64) -> bool {
    if ent.plan.as_deref() == Some("team") {
        return false;
    }
    ent.expires_at.map(|exp| now >= exp).unwrap_or(false)
}

/// 强制到期熔断：已过期则把 status 置为 expired，返回是否发生变更。
/// 每次读取缓存 / 刷新内存授权 / 判断 Pro 可用性前都必须调用。
pub fn enforce_expiry(ent: &mut EntitlementStatus, now: i64) -> bool {
    if ent.status != "expired" && is_expired(ent, now) {
        ent.status = "expired".into();
        true
    } else {
        false
    }
}

/// 本地缓存的运行期规范化：先做时钟回拨检测，再强制到期熔断。
/// 返回 true 表示内容有变更（调用方负责写回 license.dat）。
fn normalize_cache(cache: &mut CachedLicense) -> bool {
    let now = now_secs();
    let mut changed = false;

    if cache.max_seen_unix > 0 && now + CLOCK_ROLLBACK_TOLERANCE < cache.max_seen_unix {
        // 系统时间被调回（例如到期后改回到期前）：离线授权立即失效
        if cache.entitlement.status != "expired" {
            cache.entitlement.status = "expired".into();
            changed = true;
        }
        // 高水位线绝不回退：保留观测到的最大时间
    } else if now > cache.max_seen_unix {
        cache.max_seen_unix = now;
        changed = true;
    }

    // 核心：无论是否联网，到达 expires_at 立即熔断
    if enforce_expiry(&mut cache.entitlement, now) {
        changed = true;
    }
    changed
}

/// 当前 UTC 日期（YYYY-MM-DD），用于「每天首次启动同步」节流。
/// 同步节流以 UTC 日期为准（与服务器时间基准一致，不受设备本地时区影响）。
fn today_utc() -> String {
    let days = now_secs().div_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Howard Hinnant 的 civil_from_days 算法：距 1970-01-01 的天数 → 公历日期
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------------- 设备标识 ----------------

/// 读取/首次生成设备 ID（每安装实例唯一，落盘 device.json）。
///
/// 【APC4 任务1.1】身份生成策略：
/// - **向后兼容铁律**：如果 device.json 已存在且含 `id` 字段，
///   **无论它是旧版 UUID v4 还是旧版 SHA-256 硬件指纹**，直接返回；
///   绝不重新生成——老用户在服务端 devices 表里绑定的就是这枚 ID。
/// - **首次安装（device.json 不存在）**：按平台采集系统级特征源
///   （Windows `MachineGuid` / macOS `IOPlatformUUID` / Linux `/etc/machine-id`；
///   iOS / Android 无系统级稳定源，使用首次启动随机 UUID 持久化兜底），
///   做 SHA-256 取 64 位小写 hex 落盘。只上报哈希，绝不泄露原始标识。
/// - **全 APP 统一铁律**：activate / check / heartbeat / 订阅同步 /
///   设置页「设备 ID」展示，必须 100% 调用同一个 `device_id(data_dir)`。
///   任何绕过本函数直接生成 UUID 的路径都是 bug。
pub fn device_id(data_dir: &Path) -> Result<String> {
    let path = data_dir.join("device.json");
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(v) = serde_json::from_str::<Value>(&raw)
        && let Some(id) = v.get("id").and_then(|i| i.as_str())
        && !id.trim().is_empty()
    {
        return Ok(id.to_string());
    }

    // iOS 首次/卸载重装优先读取 Swift Keychain（kSecAttrSynchronizable = false），
    // 确保同一台 iPhone/iPad 重装 App 后 device_id 稳定不变，不重复占用席位。
    #[cfg(target_os = "ios")]
    if let Some(kc_id) = crate::platform::ios::get_device_id() {
        let trimmed = kc_id.trim().to_string();
        if !trimmed.is_empty() {
            let _ = std::fs::write(
                &path,
                serde_json::to_vec(&serde_json::json!({
                    "id": trimmed,
                    "source": "ios-keychain",
                    "created_at": now_secs(),
                }))?,
            );
            return Ok(trimmed);
        }
    }

    let (seed, source) = match hardware_seed() {
        Some(raw) => (raw, "hardware-sha256"),
        None => (uuid::Uuid::new_v4().to_string(), "random-uuid-v4"),
    };
    let hex = hex_lower(&Sha256::digest(seed.as_bytes()));
    std::fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({
            "id": hex,
            "source": source,
            "created_at": now_secs(),
        }))?,
    )?;
    Ok(hex)
}

/// 平台系统级稳定标识原始值（仅本机读取并立即 SHA-256，绝不直接上报）。
/// - Windows：`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`
/// - macOS：`IOPlatformUUID`
/// - Linux：`/etc/machine-id` / `/var/lib/dbus/machine-id` / `/sys/class/dmi/id/product_uuid`
/// - Android：`Settings.Secure.ANDROID_ID`（经 JNI PrismVpnBridge，同签名重装不变）
/// - iOS：由上方 `platform::ios::get_device_id()`（Keychain）直接处理
fn hardware_seed() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Cryptography",
                "/v",
                "MachineGuid",
            ])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        return parse_reg_value(&text, "MachineGuid");
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        return text
            .lines()
            .find(|l| l.contains("IOPlatformUUID"))
            .and_then(|l| l.split('=').nth(1))
            .map(|v| v.trim().trim_matches('"').to_string())
            .filter(|v| !v.is_empty());
    }
    #[cfg(target_os = "linux")]
    {
        for p in [
            "/etc/machine-id",
            "/var/lib/dbus/machine-id",
            "/sys/class/dmi/id/product_uuid",
        ] {
            if let Ok(raw) = std::fs::read_to_string(p) {
                let v = raw.trim().to_string();
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
        return None;
    }
    #[cfg(target_os = "android")]
    {
        crate::platform::android::get_stable_device_seed()
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        None
    }
}

/// 解析 `reg query` 输出中的 `名称    REG_SZ    值` 行
#[cfg(target_os = "windows")]
fn parse_reg_value(text: &str, name: &str) -> Option<String> {
    text.lines()
        .find(|l| l.contains(name))
        .and_then(|l| l.split_whitespace().last())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// 授权接口平台枚举（api-license-activate.md §7）：
/// `macos` / `ios` / `android` / `windows` / `linux`。
fn license_platform() -> &'static str {
    #[cfg(target_os = "ios")]
    {
        "ios"
    }
    #[cfg(target_os = "android")]
    {
        "android"
    }
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(target_os = "windows")]
    {
        "windows"
    }
    #[cfg(target_os = "linux")]
    {
        "linux"
    }
    #[cfg(not(any(
        target_os = "ios",
        target_os = "android",
        target_os = "macos",
        target_os = "windows",
        target_os = "linux"
    )))]
    {
        "web"
    }
}

/// 系统版本展示串（≤40 字符），与 platform 一起在管理后台展示为「macOS · 14.5」「iOS 18.1」「Android 15」。
fn os_version_string() -> String {
    let (_, os_ver) = super::app_control::platform_device_info();
    let trimmed = os_ver.trim();
    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("unknown") {
        return trimmed.chars().take(40).collect();
    }
    std::env::consts::OS.to_string()
}

/// 跨进程唯一安装 ID（36 字符标准 UUID v4）——首次启动时生成并落盘
/// data_dir/install_id.txt，后续直接读取。与 device_id 的区别：
/// device_id 绑定硬件（卸载重装同机一致），install_id 绑定当前安装
/// 实例（卸载即消失）。服务端用它做「同设备多 App 实例」去重。
pub fn get_or_create_install_id(data_dir: &Path) -> Result<String> {
    let path = data_dir.join("install_id.txt");
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(id) = uuid::Uuid::parse_str(raw.trim())
    {
        return Ok(id.to_string());
    }
    let fresh = uuid::Uuid::new_v4().to_string();
    std::fs::write(&path, fresh.as_bytes())?;
    Ok(fresh)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// 令牌 licenseRef = sha256(license_key.trim()) 前 8 字节的 16 位小写 hex。
/// 哈希输入必须与请求体 `license_key` 完全一致：只允许 trim()，
/// 严禁任何大小写转换（该字段用于确认令牌对应的正是用户输入的那个 Key）。
pub(crate) fn license_ref(key: &str) -> String {
    let mut h = Sha256::new();
    h.update(key.trim().as_bytes());
    hex_lower(&h.finalize()[..8])
}

/// 设备名（≤100 字符）：桌面优先主机名，移动端/缺失时使用真实机型标识（如 iPhone16,2 / Google Pixel 8）
fn device_name() -> String {
    let env_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("localhost"));
    if let Some(name) = env_name {
        return name.chars().take(100).collect();
    }
    let (model, _) = super::app_control::platform_device_info();
    let model = model.trim();
    if !model.is_empty() && !model.eq_ignore_ascii_case("unknown") {
        return model.chars().take(100).collect();
    }
    "Prism Client".into()
}

// ---------------- 本地加密缓存 ----------------

/// 缓存明文结构（整体加密后落盘）
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CachedLicense {
    license: String,
    /// 激活时绑定的邮箱（同步/查询凭据对）
    #[serde(default)]
    email: String,
    /// 最近一次与服务器同步成功的日期（UTC YYYY-MM-DD）
    #[serde(default)]
    synced_on: String,
    /// 运行期观测到的最大系统时间（Unix 秒）：防时钟回拨作弊的高水位线。
    /// 旧版缓存缺失时默认 0，首次读取自动补写为当前时间。
    #[serde(default)]
    max_seen_unix: i64,
    /// 本地激活令牌签发时间（Unix 秒）。
    /// 【APC6 任务1.1】激活响应无 issuedAt 时，一律对齐为
    /// max(status.server_time, status.revoked_before)，避免老 revoke 记录误杀新激活。
    #[serde(default)]
    token_issued_at: i64,
    /// 本地激活令牌过期时间（Unix 秒；0 = 服务端未下发令牌，视为无令牌）
    #[serde(default)]
    token_expires_at: i64,
    /// 【APC6 任务1.1】激活时刻服务端已有的历史吊销基线（revoked_before）。
    /// 仅当服务端返回的 revoked_before **严格大于** 此基线（且晚于 issued_at + 5s）
    /// 时，才视为「新发生的吊销事件」。旧版缓存缺失时默认 0。
    #[serde(default)]
    baseline_revoked_before: i64,
    /// 【APC6 任务1.2】本机刚刚成功激活的 Unix 秒时间戳（15 秒保护期内
    /// 后台轮询一律禁止清除本地授权，避开主从复制延迟的旧状态）。
    #[serde(default)]
    activated_at: i64,
    entitlement: EntitlementStatus,
}

/// 旧版明文缓存（license_cache.json），仅用于一次性迁移
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyCache {
    license: String,
    entitlement: EntitlementStatus,
}

/// 加密容器魔数 + 版本（换密钥/格式时递增）
const CACHE_MAGIC: &[u8; 6] = b"PRLIC1";
/// GCM nonce 长度
const NONCE_LEN: usize = 12;

fn cache_path(data_dir: &Path) -> PathBuf {
    data_dir.join(crate::obf!("license.dat"))
}

fn legacy_cache_path(data_dir: &Path) -> PathBuf {
    data_dir.join("license_cache.json")
}

/// 缓存加密密钥：SHA-256(固定盐 || 设备 ID)。
/// 绑定本机设备标识——文件被拷到其他机器/环境无法解密。
fn cache_key(data_dir: &Path) -> [u8; 32] {
    let device = device_id(data_dir).unwrap_or_else(|_| "prism-unknown-device".into());
    let digest = Sha256::digest(format!("prism-license-v1:{device}").as_bytes());
    digest.into()
}

/// AES-256-GCM 加密：输出 PRLIC1 || nonce(12B) || ciphertext(+tag)
fn encrypt_cache(key: &[u8; 32], cache: &CachedLicense) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| anyhow::anyhow!("license cache key error: {e}"))?;
    // uuid v4 内部使用系统 CSPRNG：取 16 字节随机数截 12 字节作 nonce
    let uuid_bytes = *uuid::Uuid::new_v4().as_bytes();
    let nonce = Nonce::from_slice(&uuid_bytes[..NONCE_LEN]);
    let ciphertext = cipher
        .encrypt(nonce, serde_json::to_vec(cache)?.as_slice())
        .map_err(|e| anyhow::anyhow!("license cache encrypt error: {e}"))?;

    let mut out = Vec::with_capacity(CACHE_MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(CACHE_MAGIC);
    out.extend_from_slice(&uuid_bytes[..NONCE_LEN]);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// 解密并反序列化；密文损坏/被篡改/密钥不匹配均返回 None
fn decrypt_cache(key: &[u8; 32], raw: &[u8]) -> Option<CachedLicense> {
    if raw.len() < CACHE_MAGIC.len() + NONCE_LEN + 16 {
        return None;
    }
    if &raw[..CACHE_MAGIC.len()] != CACHE_MAGIC {
        return None;
    }
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let nonce = Nonce::from_slice(&raw[CACHE_MAGIC.len()..CACHE_MAGIC.len() + NONCE_LEN]);
    let plaintext = cipher
        .decrypt(nonce, &raw[CACHE_MAGIC.len() + NONCE_LEN..])
        .ok()?;
    serde_json::from_slice(&plaintext).ok()
}

fn load_cache(data_dir: &Path) -> Option<CachedLicense> {
    let key = cache_key(data_dir);

    if let Ok(raw) = std::fs::read(cache_path(data_dir))
        && let Some(mut cache) = decrypt_cache(&key, &raw)
    {
        // 每次读取都执行「时钟回拨检测 + 到期熔断」，变更即时写回
        if normalize_cache(&mut cache) {
            let _ = save_cache(data_dir, &cache);
        }
        return Some(cache);
    }

    // 旧版明文缓存一次性迁移为加密格式（随后删除明文文件）
    if let Ok(text) = std::fs::read_to_string(legacy_cache_path(data_dir))
        && let Ok(legacy) = serde_json::from_str::<LegacyCache>(&text)
    {
        let mut migrated = CachedLicense {
            license: legacy.license,
            email: String::new(),
            synced_on: String::new(),
            max_seen_unix: 0,
            token_issued_at: 0,
            token_expires_at: 0,
            baseline_revoked_before: 0,
            activated_at: 0,
            entitlement: legacy.entitlement,
        };
        normalize_cache(&mut migrated);
        if save_cache(data_dir, &migrated).is_ok() {
            std::fs::remove_file(legacy_cache_path(data_dir)).ok();
        }
        return Some(migrated);
    }

    None
}

fn save_cache(data_dir: &Path, cache: &CachedLicense) -> Result<()> {
    let key = cache_key(data_dir);
    super::store::atomic_write(&cache_path(data_dir), &encrypt_cache(&key, cache)?)?;
    Ok(())
}

pub fn clear_cache(data_dir: &Path) {
    std::fs::remove_file(cache_path(data_dir)).ok();
    std::fs::remove_file(legacy_cache_path(data_dir)).ok();
}

/// 启动期从缓存恢复（不联网；当天有效性以后台每日同步为准）。
/// 旧版缓存可能存有 grace（离线宽限）/offline 状态：统一按当前策略映射——
/// 未过期视为 active（离线可用），已过期则锁定为 expired。
pub fn cached_entitlement(data_dir: &Path) -> EntitlementStatus {
    cached_entitlement_opt(data_dir).unwrap_or_else(EntitlementStatus::inactive)
}

/// 同 cached_entitlement，但本地无缓存（未激活）时返回 None，
/// 供后台周期任务区分「无缓存」与「缓存状态」，避免无意义的状态广播。
pub fn cached_entitlement_opt(data_dir: &Path) -> Option<EntitlementStatus> {
    load_cache(data_dir).map(|mut c| {
        if matches!(c.entitlement.status.as_str(), "grace" | "offline") {
            c.entitlement = offline_status(&c);
        }
        c.entitlement
    })
}

/// 到期熔断落盘：把本地缓存中的授权状态强制写为 expired。
/// 无缓存（未激活）时返回 None；返回 Some 供调用方同步内存态。
pub fn mark_expired(data_dir: &Path) -> Option<EntitlementStatus> {
    let mut cache = load_cache(data_dir)?;
    if cache.entitlement.status != "expired" {
        cache.entitlement.status = "expired".into();
        save_cache(data_dir, &cache).ok();
    }
    Some(cache.entitlement)
}

// ---------------- 服务端通信 ----------------

fn server_base(_settings: &UserSettings) -> String {
    default_server().trim_end_matches('/').to_string()
}

/// 授权/同步 API 共用基地址（订阅云端同步与授权同域）
pub(crate) fn api_base(_settings: &UserSettings) -> String {
    default_server().trim_end_matches('/').to_string()
}

/// 【APP23 任务2.1】错误脱敏：reqwest 的 `Error::to_string()` 固定携带
/// `error sending request for url (https://.../api/license/activate)`，
/// 断网/离线激活时若直接透传，会把后端完整验证接口地址暴露到界面上。
/// 本函数把所有网络层错误统一转为用户可读文案，并强制剥离任何
/// `http(s)://` URL 以及 `for url (...)` 片段。
/// 授权、云端同步、后台巡检全部必须经过本函数。
pub fn sanitize_license_error(raw: &str) -> String {
    let lower = raw.to_lowercase();
    if lower.contains("error sending request")
        || lower.contains("connection refused")
        || lower.contains("network is unreachable")
        || lower.contains("failed to lookup address")
        || lower.contains("dns error")
        || lower.contains("no route to host")
        || lower.contains("software caused connection abort")
    {
        return "网络连接失败，请检查网络设置后重试".to_string();
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        return "连接服务器超时，请检查网络后重试".to_string();
    }
    // 强制剥离任何 http:// 或 https:// URL 以及 "for url (...)" 片段，
    // 严禁暴露任何后端接口地址
    let mut cleaned = raw.to_string();
    while let Some(start) = cleaned.find("http://").or_else(|| cleaned.find("https://")) {
        let rest = &cleaned[start..];
        let end = rest
            .find(|c: char| c.is_whitespace() || c == ')' || c == '"' || c == '\'' || c == '>')
            .unwrap_or(rest.len());
        cleaned.replace_range(start..start + end, "");
    }
    cleaned = cleaned
        .replace("for url ()", "")
        .replace("for url ( )", "")
        .trim()
        .to_string();
    if cleaned.is_empty() {
        "请求失败，请检查网络连接后重试".to_string()
    } else {
        cleaned
    }
}

pub(crate) fn http_builder() -> Result<reqwest::ClientBuilder> {
    Ok(reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        // 连接阶段短超时：黑洞地址快速失败，尽快进入 IPv4 重试
        .connect_timeout(std::time::Duration::from_secs(8))
        // 不走系统代理：内核运行时系统代理指向本机，走代理会自回环；
        // 授权服务为公网 HTTPS，直连即可
        .no_proxy()
        // 【ACP7 任务3】只允许 HTTPS：任何 HTTP 明文降级请求直接拒绝
        .https_only(true))
}

/// 授权服务固定域名（编译期 obf，运行时判断隐身白名单时使用明文常量）
pub const PRISM_HOST: &str = "prism.sarl";

/// 本地混合代理端口（内核运行中才非 0）：授权请求优先借道代理穿透。
/// 【APP48 任务3】由 commands 在内核启动/停止时写入，避免授权层反向依赖 AppState。
static LOCAL_MIXED_PORT: AtomicU16 = AtomicU16::new(0);

/// prism.sarl 经 DoH 解析出的真实公网 IP 集合（隐身白名单，任务 4 复用）
static STEALTH_IPS: LazyLock<RwLock<HashSet<String>>> =
    LazyLock::new(|| RwLock::new(HashSet::new()));

/// 内核启动成功后登记本地混合代理端口（0 = 未运行/不可用）
pub fn set_local_mixed_port(port: u16) {
    LOCAL_MIXED_PORT.store(port, Ordering::Relaxed);
}

/// 内核停止时清空端口，确保后续授权请求不再走已失效的本地代理
pub fn clear_local_mixed_port() {
    LOCAL_MIXED_PORT.store(0, Ordering::Relaxed);
}

fn local_mixed_port() -> Option<u16> {
    let p = LOCAL_MIXED_PORT.load(Ordering::Relaxed);
    (p > 0).then_some(p)
}

/// 记住 prism.sarl 解析出的 IP（任务 4 隐身过滤 + 后续直接命中）
pub fn remember_stealth_ip(ip: &str) {
    if let Ok(addr) = ip.trim().parse::<IpAddr>() {
        STEALTH_IPS
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(addr.to_string());
    }
}

/// 当前隐身 IP 快照（测试与前端过滤复用）
pub fn stealth_ips_snapshot() -> Vec<String> {
    STEALTH_IPS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect()
}

/// 【APP48 任务4】隐身判断：命中 prism.sarl 域名或其 DoH 解析出的任意 IP。
/// 连接采集 / 分析统计 / 规则选择器在返回前端前必须用它过滤。
pub fn is_stealth_protected_host_or_ip(val: &str) -> bool {
    let s = val.trim().to_ascii_lowercase();
    if s.is_empty() {
        return false;
    }
    if s.contains(PRISM_HOST) {
        return true;
    }
    let ips = STEALTH_IPS.read().unwrap_or_else(|e| e.into_inner());
    ips.iter().any(|ip| s == *ip || s.contains(ip.as_str()))
}

/// 从任意 DNS 响应 JSON 中递归提取 IPv4 字面量（兼容 Cloudflare DNS-JSON
/// `Answer[].data` 与 AdGuard/ AliDNS `data[]` 两种结构）。
fn collect_ipv4_from_json(v: &Value, out: &mut Vec<IpAddr>) {
    match v {
        Value::String(s) => {
            if let Ok(addr) = s.trim().parse::<IpAddr>()
                && addr.is_ipv4()
            {
                out.push(addr);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_ipv4_from_json(item, out);
            }
        }
        Value::Object(map) => {
            // DNS-JSON 的 Answer[].type == 1 才是 A 记录；其余字段递归即可
            for item in map.values() {
                collect_ipv4_from_json(item, out);
            }
        }
        _ => {}
    }
}

/// 【APP48 任务3 通道2】通过加密 DoH（阿里 / 腾讯 / Cloudflare）解析
/// prism.sarl 的真实公网 IP。客户端用 `.resolve(host, IP)` 固定解析结果，
/// 既能绕过运营商 DNS 污染，又不破坏 HTTPS 证书链（SNI 仍为 DoH 主机名）。
pub async fn doh_resolve_prism_ips() -> Vec<IpAddr> {
    let ips = doh_resolve_ips(PRISM_HOST).await;
    for addr in &ips {
        remember_stealth_ip(&addr.to_string());
    }
    ips
}

/// 【APP49 任务2.1 通道B】通用 DoH 解析：对任意主机名经阿里/腾讯/
/// Cloudflare 三家 DoH 取真实 IPv4（供订阅下载等场景绕过 DNS 污染）。
pub async fn doh_resolve_ips(target_host: &str) -> Vec<IpAddr> {
    // (DoH 主机名, 其公网 IP, 路径)
    // 【APP59 任务3.1】四家 DoH（阿里 / 腾讯 / Google / Cloudflare）轮询取源，
    // 全部为公共 DoH 端点，绝不依赖任何特定 CDN 厂商的响应头做校验
    const PROVIDERS: [(&str, &str, &str); 4] = [
        ("dns.alidns.com", "223.5.5.5", "/resolve"),
        ("doh.pub", "119.29.29.29", "/dns-query"),
        ("dns.google", "8.8.8.8", "/resolve"),
        ("cloudflare-dns.com", "1.1.1.1", "/dns-query"),
    ];
    let mut found: Vec<IpAddr> = Vec::new();
    for (host, ip, path) in PROVIDERS {
        let Ok(addr) = ip.parse::<IpAddr>() else {
            continue;
        };
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .https_only(true)
            .resolve(host, SocketAddr::new(addr, 443))
            .build()
        {
            Ok(c) => c,
            Err(_) => continue,
        };
        let url = format!("https://{host}{path}?name={target_host}&type=A");
        let resp = client
            .get(&url)
            .header("accept", "application/dns-json")
            .send()
            .await;
        let Ok(resp) = resp else { continue };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.json::<Value>().await else {
            continue;
        };
        let mut ips = Vec::new();
        collect_ipv4_from_json(&body, &mut ips);
        for addr in ips {
            if !found.contains(&addr) {
                found.push(addr);
            }
        }
        if !found.is_empty() {
            break;
        }
    }
    found
}

/// 【APP48 任务3】四级容灾授权请求引擎：
/// 1. 本地代理隧道（内核运行中 127.0.0.1:{mixed_port}）穿透网络阻断；
/// 2. DoH 解析真实 IP 后 `resolve` 固定解析直连（免疫 DNS 污染）；
/// 3. 系统默认网络栈直连（含 IPv4 源强制重试）；
/// 4. 全部失败由上层 `offline_status` 保留本地有效授权（不掉 Pro）。
pub(crate) async fn send_with_v4_fallback(
    make: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
) -> Result<reqwest::Response> {
    let mut last: Option<String> = None;

    // ---- 通道 1：本地代理隧道 ----
    if let Some(port) = local_mixed_port()
        && let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
    {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(3))
            .no_proxy()
            .https_only(true)
            .proxy(proxy)
            .build();
        if let Ok(client) = client {
            match make(&client).send().await {
                Ok(resp) => {
                    tracing::info!("license request via local proxy 127.0.0.1:{port} ok");
                    return Ok(resp);
                }
                Err(e) => {
                    let clean = sanitize_license_error(&e.to_string());
                    tracing::warn!("license via local proxy failed: {clean}");
                    last = Some(clean);
                }
            }
        }
    }

    // ---- 通道 2：DoH 解析真实 IP + 固定解析直连 ----
    let resolved = doh_resolve_prism_ips().await;
    for addr in resolved {
        let mut builder = http_builder()?;
        builder = builder
            .timeout(Duration::from_secs(5))
            .resolve(PRISM_HOST, SocketAddr::new(addr, 443));
        let Ok(client) = builder.build() else {
            continue;
        };
        match make(&client).send().await {
            Ok(resp) => {
                tracing::info!("license request via DoH-pinned {addr} ok");
                return Ok(resp);
            }
            Err(e) => {
                let clean = sanitize_license_error(&e.to_string());
                tracing::warn!("license via DoH-pinned {addr} failed: {clean}");
                last = Some(clean);
            }
        }
    }

    // ---- 通道 3：标准直连（IPv4 源强制重试） ----
    for force_v4 in [false, true] {
        let mut b = http_builder()?;
        if force_v4 {
            b = b.local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        }
        match make(&b.build()?).send().await {
            Ok(resp) => return Ok(resp),
            Err(e) => {
                // 【APP23 任务2.1】日志与界面均只写脱敏文案，严禁打印
                // "error sending request for url (https://...)" 原始报错
                let clean = sanitize_license_error(&e.to_string());
                tracing::warn!("license request (force_v4={force_v4}) failed: {clean}");
                last = Some(clean);
            }
        }
    }
    bail!(
        "{}",
        last.unwrap_or_else(|| "网络连接失败，请检查网络设置后重试".to_string())
    )
}

/// POST JSON 带兜底重试
pub(crate) async fn post_with_fallback(url: &str, body: &Value) -> Result<reqwest::Response> {
    send_with_v4_fallback(|c| {
        c.post(url)
            .header("X-Request-Source", REQUEST_SOURCE)
            .json(body)
    })
    .await
}

/// GET 带兜底重试（query: license_key + 可选 device_id；禁用缓存确保席位实时同步）
async fn get_with_fallback(
    url: &str,
    license_key: &str,
    device_id: Option<&str>,
) -> Result<reqwest::Response> {
    send_with_v4_fallback(|c| {
        let mut req = c
            .get(url)
            .query(&[("license_key", license_key)])
            .header("X-Request-Source", REQUEST_SOURCE)
            .header("Cache-Control", "no-cache")
            .header("Pragma", "no-cache");
        if let Some(id) = device_id.filter(|s| !s.trim().is_empty()) {
            req = req.query(&[("device_id", id)]);
        }
        req
    })
    .await
}

// ---------------- 协议响应体 ----------------

/// POST /api/license/activate 成功响应（device_id 回显不消费，忽略）
#[derive(Deserialize)]
struct ActivateResponse {
    ok: bool,
    #[serde(default)]
    plan: String,
    #[serde(default)]
    max_seats: Option<u32>,
    #[serde(default)]
    used_seats: Option<u32>,
    /// 到期时间（ISO8601）：试用 = 到期时间；Pro = 当前计费周期结束；买断 = null
    #[serde(default)]
    expires_at: Option<String>,
    /// 买断锁定的大版本号（月付/试用为默认值或 null，仅 plan=team 时参与买断版本判断）
    #[serde(default)]
    included_major: Option<u32>,
    /// Pro/买断且未被管控 → 允许订阅云端同步
    #[serde(default)]
    sync_available: bool,
    /// 【APP48】Alpha 内测授权（plan 仍为 pro，但 UI 显示「内测版」且无云端同步）
    #[serde(default)]
    alpha: bool,
    /// 【110.txt】服务端签名令牌；服务端切换到新协议后返回，旧返回体兼容保留
    #[serde(default)]
    token: Option<crate::core::ed25519_verify::SignedEnvelope>,
}

/// 兼容服务端显式返回 JSON `null` 的字符串字段（`#[serde(default)]` 仅覆盖缺省键，不覆盖显式 `null`）
fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// GET /api/license/status 响应
#[derive(Deserialize)]
struct StatusResponse {
    valid: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    plan: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    status: String,
    expires_at: Option<String>,
    /// 验签通过的 signed.payload 中的 expiresAt（Unix 秒），优先于未签名顶层字段
    #[serde(skip)]
    expires_at_unix: Option<i64>,
    #[serde(default)]
    max_seats: Option<u32>,
    #[serde(default)]
    used_seats: Option<u32>,
    #[serde(default)]
    sync_available: bool,
    /// 买断锁定的大版本号（非买断为 null）
    #[serde(default)]
    included_major: Option<u32>,
    /// 买断购买当时的稳定版本号快照（非买断为 null）
    #[serde(default)]
    purchased_version: Option<String>,
    /// 该时间之前签发的令牌全部作废（Unix 秒；0 = 从未吊销）
    #[serde(default)]
    revoked_before: Option<i64>,
    /// 仅当请求带 device_id 时返回；false = 本机已被解绑
    #[serde(default)]
    device_bound: Option<bool>,
    /// 服务端当前 Unix 秒，用于校正客户端时钟偏差
    #[serde(default)]
    server_time: Option<i64>,
    /// 【APP48】Alpha 内测授权标记（/license/status 同步返回）
    #[serde(default)]
    alpha: bool,
    /// 【110.txt】服务端签名信封；存在时强制 Ed25519 验签并以签名 claims 为权威
    #[serde(default)]
    signed: Option<serde_json::Value>,
}

impl StatusResponse {
    fn resolved_expires_at(&self) -> Option<i64> {
        self.expires_at_unix
            .or_else(|| self.expires_at.as_deref().and_then(parse_expires_at))
    }
}

/// 状态查询失败分类：决定走「清除缓存」还是「离线锁定」
#[derive(Debug)]
enum StatusError {
    /// 429：携带服务端要求的重试等待秒数（透传给前端）
    RateLimited(i64),
    /// 服务端明确判定凭证无效（4xx）：应清除本地缓存
    Rejected(u16, String),
    /// 瞬态故障（网络不可达、5xx、响应解析失败）：可走离线宽限
    Transient(String),
}

/// 提取服务端错误体的官方文案与机器可读码，组装为
/// 「{官方 message}（错误码 {error} / HTTP {status}）」格式——
/// 用户可拿错误码到官网帮助中心查询具体原因。
/// 兼容 {message, error:"code"} 与 {error:{message}} 两种错误体。
async fn error_message(resp: reqwest::Response) -> String {
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);

    let code = parsed.get("error").and_then(|e| e.as_str());
    let message = parsed
        .get("message")
        .and_then(|m| m.as_str())
        .or_else(|| {
            parsed
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
        })
        .filter(|m| !m.is_empty())
        .unwrap_or(text.trim());

    match (code, message.is_empty()) {
        (Some(c), false) => format!("{message}（错误码 {c} / HTTP {status}）"),
        (Some(c), true) => format!("授权服务返回错误（错误码 {c} / HTTP {status}）"),
        (None, false) => format!("{message}（HTTP {status}）"),
        (None, true) => format!("授权服务返回错误（HTTP {status}）"),
    }
}

/// 从非 200 响应提取 (机器错误码, 服务端具体描述)（APK-3 任务2 / APP6 任务4）。
/// 机器码优先取 JSON 的 "error" 字符串字段；解析失败按 HTTP 状态码映射：
/// 400→invalid_input、403→activation_failed、409→seat_limit_reached、
/// 429→activation_throttled、5xx→server_error。
/// 描述依次尝试 JSON 的 message / reason / detail / error 字段，
/// 用于「激活未通过 (HTTP xxx): {服务端原文}」的精准透传。
async fn extract_error_detail(http: u16, resp: reqwest::Response) -> (String, String) {
    let text = resp.text().await.unwrap_or_default();
    let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let machine = parsed
        .get("error")
        .and_then(|e| e.as_str())
        .filter(|c| !c.is_empty())
        .map(String::from)
        .unwrap_or_else(|| {
            match http {
                400 => "invalid_input",
                403 => "activation_failed",
                409 => "seat_limit_reached",
                429 => "activation_throttled",
                s if s >= 500 => "server_error",
                _ => "activation_failed",
            }
            .to_string()
        });
    let server_msg = ["message", "reason", "detail"]
        .iter()
        .find_map(|k| {
            parsed
                .get(k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .or_else(|| {
            // 兼容 {error:{message}} 结构
            parsed
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .unwrap_or_default();
    (machine, server_msg)
}

/// 【APP6 任务4】把服务端机器码 / HTTP 状态映射为前端精准中文文案的
/// 标准错误码（前端 LICENSE_ERROR_MAP 1:1 渲染）。返回 None 表示
/// 无法归入已知类别——调用方应透传服务端原文（err_raw）。
fn map_activation_error(http: u16, machine: &str, server_msg: &str) -> Option<&'static str> {
    // 综合机器码与服务端原文关键词做归类（大小写不敏感）
    let hay = format!("{machine} {server_msg}").to_lowercase();
    let hit = |words: &[&str]| words.iter().any(|w| hay.contains(w));
    if hit(&["not_found", "invalid_key", "invalid_license", "no_such"]) || http == 404 {
        Some("invalid_key")
    } else if hit(&["activation_locked", "新设备激活锁"]) {
        Some("activation_locked")
    } else if hit(&["alpha_device_bound", "alpha_unbind", "内测授权已绑定"]) {
        // 【APP48】内测 Key 只能绑 1 台设备；提示联系管理员解绑，绝不重复重试
        Some("alpha_device_bound")
    } else if hit(&["email", "mismatch", "account"]) {
        Some("email_mismatch")
    } else if hit(&["rate", "too_many", "throttl"]) {
        // rate/too_many 优先于 seat 判定，避免 "rate limit" 误归为席位限制
        Some("activation_throttled")
    } else if hit(&["seat", "limit", "max_devices", "full"]) || http == 409 {
        Some("seat_limit_reached")
    } else if hit(&["expired"]) {
        Some("license_expired")
    } else if hit(&["blocked", "disabled", "banned", "revoked", "suspended"]) {
        Some("license_blocked")
    } else {
        None
    }
}

/// 从 429 响应体提取 retry_after（秒）；缺失/非法时回退 30
async fn retry_after_secs(resp: reqwest::Response) -> i64 {
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    body.get("retry_after")
        .and_then(|v| v.as_i64())
        .unwrap_or(30)
        .max(1)
}

/// 【APC6 任务1.2】15 秒新激活保护窗口：避开服务端主从复制延迟的旧状态，
/// 重新激活后 15 秒内后台轮询一律禁止清除本地授权。
pub const NEW_ACTIVATION_GRACE_SECS: i64 = 15;

/// 【APC6 任务1.2】判断本地是否处于新激活保护窗口：
/// 缓存缺失或 activated_at == 0 一律返回 false（非激活态 / 旧缓存无该字段）。
fn in_new_activation_grace(cache: &CachedLicense) -> bool {
    cache.activated_at > 0 && now_secs() - cache.activated_at < NEW_ACTIVATION_GRACE_SECS
}

/// 【APC6 任务1.1】规范化签发时间字段：兼容多种命名
/// （issuedAt / issued_at / iat），并自动把毫秒时间戳（>10_000_000_000）
/// 换算为 Unix 秒。输入为 None / 0 / 毫秒值 > 1e10 / 秒值直接返回。
pub fn normalize_ts_millis_to_sec(v: Option<i64>) -> Option<i64> {
    match v {
        Some(n) if n <= 0 => None,
        Some(n) if n > 10_000_000_000 => Some(n / 1000),
        other => other,
    }
}

/// 【APC6 任务1.1】令牌吊销条件（取代 is_token_usable 的 issued_at < revoked_before 直接比较）：
/// 只有当服务端返回的 **最新** revoked_before 严格大于本地基线 `baseline_revoked_before`，
/// 且大于 `issued_at + 5`（5 秒时钟偏差保护窗口）时，才判定为
/// 「激活之后发生了新的吊销事件」。返回值 true 表示「发生了新吊销」。
pub fn is_new_revocation(
    status_revoked_before: Option<i64>,
    baseline_revoked_before: i64,
    issued_at: i64,
) -> bool {
    let Some(srv_rb) = status_revoked_before else {
        return false; // 服务端未返回任何吊销基线（旧版服务端 / 未带 device_id），绝不主动判定吊销
    };
    if srv_rb <= baseline_revoked_before {
        return false; // 未超过本地激活时刻已有的基线，不是新吊销
    }
    if issued_at <= 0 {
        return true; // 旧缓存缺失 issued_at，但基线差距已扩大 → 视为新吊销
    }
    // 服务端新 revoked_before 必须严格晚于 issued_at + 5s 才是真吊销；
    // 刚好命中 issued_at 的老基线（比如 reactivation 对齐后）不算新吊销。
    srv_rb > issued_at + 5
}

/// 本地是否处于新激活 15 秒保护窗口（供 app_control 复用，防止重激活瞬间被旧状态误清）
pub(crate) fn is_in_new_activation_grace(data_dir: &Path) -> bool {
    load_cache(data_dir)
        .map(|c| in_new_activation_grace(&c))
        .unwrap_or(false)
}

/// 令牌可用性四重判定（严格对齐 api-license-activate.md §2.1 & api-reference.md §7.1.1）：
/// 1. `valid == true`
/// 2. `device_bound != Some(false)`
/// 3. `revoked_before` 存在且 > 0 且 `issued_at > 0` 时要求 `issued_at >= revoked_before`
/// 4. `token_expires_at > 0` 时要求 `server_time.unwrap_or(now) < token_expires_at`
pub fn is_token_usable(
    valid: bool,
    device_bound: Option<bool>,
    revoked_before: Option<i64>,
    issued_at: i64,
    token_expires_at: i64,
    server_time: Option<i64>,
) -> bool {
    if !valid {
        return false;
    }
    if device_bound == Some(false) {
        return false;
    }
    if let Some(rb) = revoked_before
        && rb > 0
        && issued_at > 0
        && issued_at < rb
    {
        return false;
    }
    if token_expires_at <= 0 {
        return true;
    }
    server_time.unwrap_or_else(now_secs) < token_expires_at
}

/// GET /api/license/status：200 返回状态体，其余按 StatusError 分类
async fn fetch_status(
    base: &str,
    license_key: &str,
    data_dir: &Path,
) -> std::result::Result<StatusResponse, StatusError> {
    // 【APC4 任务1.3】必须携带 device_id，服务端才会返回 device_bound
    let device = device_id(data_dir).ok();
    let resp = get_with_fallback(
        &format!("{base}{}", crate::obf!("/api/license/status")),
        license_key,
        device.as_deref(),
    )
    .await
    .map_err(|e| StatusError::Transient(sanitize_license_error(&e.to_string())))?;
    let code = resp.status().as_u16();
    if code == 429 {
        return Err(StatusError::RateLimited(retry_after_secs(resp).await));
    }
    if code >= 500 {
        return Err(StatusError::Transient(format!("HTTP {code}")));
    }
    if !resp.status().is_success() {
        return Err(StatusError::Rejected(code, error_message(resp).await));
    }
    let root: Value = resp
        .json()
        .await
        .map_err(|e| StatusError::Transient(sanitize_license_error(&e.to_string())))?;
    let mut status: StatusResponse = serde_json::from_value(root.clone())
        .map_err(|e| StatusError::Transient(sanitize_license_error(&e.to_string())))?;
    // 生产服务端返回 signed（kind="status"）时必须严格 Ed25519 验签，
    // 验签通过后优先采信签名 payload 内的权威字段，防止未签名顶层 JSON 被中间人篡改。
    if let Some(signed) = status.signed.as_ref() {
        let env: crate::core::ed25519_verify::SignedEnvelope =
            serde_json::from_value(signed.clone())
                .map_err(|e| StatusError::Transient(format!("signed envelope json: {e}")))?;
        let device_id_str =
            device_id(data_dir).map_err(|e| StatusError::Transient(format!("device_id: {e}")))?;
        let install_id_str = get_or_create_install_id(data_dir).unwrap_or_default();
        let now = crate::core::ed25519_verify::unix_now();
        let claims = crate::core::ed25519_verify::verify(
            &env,
            &device_id_str,
            &install_id_str,
            Some(&license_ref(license_key)),
            Some("status"),
            now,
        )
        .map_err(|e| {
            tracing::warn!("license status signature verify failed: {e}");
            crate::core::logger::warn(
                crate::core::logger::MOD_PRO,
                "授权状态完整性校验未通过，已拒绝采信本次响应",
            );
            StatusError::Rejected(401, format!("signature_invalid: {e}"))
        })?;
        if let Some(v) = claims.valid {
            status.valid = v;
        }
        if let Some(p) = claims.plan {
            status.plan = p;
        }
        if let Some(st) = claims.status {
            status.status = st;
        }
        if let Some(exp) = claims.expires_at {
            status.expires_at_unix = Some(exp);
        }
        if let Some(sa) = claims.sync_available {
            status.sync_available = sa;
        }
        if let Some(inc) = claims.included_major {
            status.included_major = Some(inc);
        }
        if let Some(rb) = claims.revoked_before {
            status.revoked_before = Some(rb);
        }
        if let Some(db) = claims.device_bound {
            status.device_bound = Some(db);
        }
        if let Some(st) = claims.server_time {
            status.server_time = Some(st);
        }
        if let Some(a) = claims.alpha {
            status.alpha = a;
        }
        let (p_max, p_used) = extract_seat_counts(&claims.extra);
        status.max_seats = claims.max_seats.or(p_max).or(status.max_seats);
        status.used_seats = claims.used_seats.or(p_used).or(status.used_seats);
    } else {
        crate::core::logger::info(crate::core::logger::MOD_PRO, "已同步授权状态快照");
    }
    // 顶层与嵌套对象多别名 + devices 数组计数兜底（若签名 payload 未携带 used_seats 则补齐）
    let (r_max, r_used) = extract_seat_counts(&root);
    status.max_seats = status.max_seats.or(r_max);
    status.used_seats = status.used_seats.or(r_used);
    Ok(status)
}

/// 席位字段别名（各版本服务端字段命名不完全一致，按优先级依次尝试）
const MAX_SEAT_KEYS: &[&str] = &[
    "max_seats",
    "maxSeats",
    "seats",
    "seat_limit",
    "seatLimit",
    "max_devices",
    "maxDevices",
    "device_limit",
    "deviceLimit",
    "seats_limit",
    "seatsLimit",
    "quota",
    "max",
];
const USED_SEAT_KEYS: &[&str] = &[
    "used_seats",
    "usedSeats",
    "active_seats",
    "activeSeats",
    "active_devices",
    "activeDevices",
    "activated_devices",
    "activatedDevices",
    "bound_devices",
    "boundDevices",
    "device_count",
    "deviceCount",
    "devices_count",
    "devicesCount",
    "used_devices",
    "usedDevices",
    "seats_used",
    "seatsUsed",
    "bound_seats",
    "boundSeats",
    "bound_count",
    "boundCount",
    "current_seats",
    "currentSeats",
    "active_device_count",
    "activeDeviceCount",
    "used",
];
/// 设备数组别名：部分服务端接口直接返回已绑定设备列表而不单独给整数字段
const DEVICE_LIST_KEYS: &[&str] = &[
    "devices",
    "active_devices",
    "activeDevices",
    "bound_devices",
    "boundDevices",
    "activations",
];
/// 嵌套席位容器键名（兼容 `{ data: { ... } }` / `{ seats: { used, max } }` 等包装结构）
const SEAT_CONTAINER_KEYS: &[&str] = &[
    "data",
    "license",
    "seats",
    "seat",
    "quota",
    "runtime",
    "summary",
    "entitlement",
];

/// 从 JSON 对象中按别名列表提取非负整数（兼容 number / 数字字符串）
fn extract_seat(value: &Value, keys: &[&str]) -> Option<u32> {
    let obj = value.as_object()?;
    for key in keys {
        let Some(v) = obj.get(*key) else { continue };
        let parsed = v
            .as_u64()
            .or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok()))
            .or_else(|| v.as_f64().map(|f| f.max(0.0) as u64))
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()));
        if let Some(n) = parsed {
            return Some(n.min(u32::MAX as u64) as u32);
        }
    }
    None
}

/// 若对象包含设备数组（`devices` / `active_devices` 等），统计处于激活/绑定状态的设备数
fn extract_active_device_list_len(value: &Value) -> Option<u32> {
    let obj = value.as_object()?;
    for key in DEVICE_LIST_KEYS {
        let Some(arr) = obj.get(*key).and_then(|v| v.as_array()) else {
            continue;
        };
        let count = arr
            .iter()
            .filter(|item| {
                let Some(m) = item.as_object() else {
                    return true;
                };
                if m.get("bound").and_then(|v| v.as_bool()) == Some(false)
                    || m.get("active").and_then(|v| v.as_bool()) == Some(false)
                    || m.get("revoked").and_then(|v| v.as_bool()) == Some(true)
                {
                    return false;
                }
                if let Some(st) = m.get("status").and_then(|v| v.as_str()) {
                    let s = st.trim().to_ascii_lowercase();
                    if matches!(
                        s.as_str(),
                        "unbound" | "revoked" | "inactive" | "deleted" | "disabled"
                    ) {
                        return false;
                    }
                }
                true
            })
            .count();
        return Some(count.min(u32::MAX as usize) as u32);
    }
    None
}

/// 统一提取 `(max_seats, used_seats)`：顶层整数字段 → 顶层设备列表长度 → 嵌套容器递归兜底
pub(crate) fn extract_seat_counts(value: &Value) -> (Option<u32>, Option<u32>) {
    let mut max = extract_seat(value, MAX_SEAT_KEYS);
    let mut used =
        extract_seat(value, USED_SEAT_KEYS).or_else(|| extract_active_device_list_len(value));
    if (max.is_none() || used.is_none())
        && let Some(obj) = value.as_object()
    {
        for key in SEAT_CONTAINER_KEYS {
            if let Some(child) = obj.get(*key)
                && child.is_object()
            {
                if max.is_none() {
                    max = extract_seat(child, MAX_SEAT_KEYS);
                }
                if used.is_none() {
                    used = extract_seat(child, USED_SEAT_KEYS)
                        .or_else(|| extract_active_device_list_len(child));
                }
                if max.is_some() && used.is_some() {
                    break;
                }
            }
        }
    }
    (max, used)
}

// ---------------- 状态映射 ----------------

/// 将新协议响应映射为本地授权状态（沿用现有枚举语义，不新增枚举值）。
///
/// 调用方均已在「服务端认定凭证有效」的前提下调用本函数
/// （activate 已校验 `ok=true`；status 已校验 `valid=true`）：
/// - `free`（试用版）：仅在携带有效未过期 `expires_at` 时映射 `active`（试用期内解锁 Pro，
///   严禁云端同步与自助解绑）；缺失到期时间的裸 `free` 映射 `inactive`；
/// - 服务端 status=expired / revoked 或 expires_at 已过 → expired / revoked；
/// - plan 为 team（非 Alpha）→ lifetime（永久），其余 → subscription；
/// - 席位数原样透传服务端返回的 `used_seats` / `max_seats`，与管理后台保持 1:1 一致。
#[allow(clippy::too_many_arguments)]
fn map_entitlement(
    plan: &str,
    server_status: &str,
    expires_at: Option<i64>,
    max_seats: Option<u32>,
    used_seats: Option<u32>,
    sync_available: bool,
    alpha: bool,
    included_major: Option<u32>,
) -> EntitlementStatus {
    let is_team = plan.trim().eq_ignore_ascii_case("team") && !alpha;
    let is_free = plan.trim().eq_ignore_ascii_case("free");
    let expired = !is_team
        && (server_status.eq_ignore_ascii_case("expired")
            || expires_at.map(|exp| exp <= now_secs()).unwrap_or(false));
    let revoked = server_status.eq_ignore_ascii_case("revoked");
    let status = if revoked {
        "revoked"
    } else if expired {
        "expired"
    } else if is_free && expires_at.is_none() {
        // 无试用到期时间的裸 free 不解锁 Pro
        "inactive"
    } else {
        "active"
    };
    let (max_seats, used_seats) = if alpha {
        (max_seats.or(Some(1)), used_seats.or(Some(1)))
    } else {
        let max = max_seats.or(Some(1));
        let used = used_seats.or(Some(1));
        (max, used)
    };
    EntitlementStatus {
        status: status.into(),
        // 【APP48】Alpha 内测授权虽是 plan=pro，但绝不能被渲染成「买断/永久」；
        // 统一按 subscription + 到期时间展示。
        kind: Some(if is_team { "lifetime" } else { "subscription" }.into()),
        expires_at,
        source: Some("code".into()),
        last_verified_at: now_secs(),
        plan: (!plan.is_empty()).then(|| plan.to_string()),
        max_seats,
        used_seats,
        // Alpha 内测与试用版均不包含云端链接同步（服务端返回 403 sync_unavailable_for_alpha / subscription_required）
        sync_available: sync_available && !alpha && !is_free,
        alpha,
        included_major: if is_team { included_major } else { None },
        purchased_version: None,
        version_in_scope: None,
        buyout_out_of_scope: false,
    }
}

/// 解析服务端返回的 ISO8601/RFC3339 时间戳为 Unix 秒。
/// 支持 "YYYY-MM-DDTHH:MM:SS(.fff)?(Z|±HH[:MM])?"（空格分隔日期也兼容）；失败返回 None。
/// 公开（pub）供 app_control.rs 运行时授权感知直接调用。
pub fn parse_expires_at(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, rest) = s.split_once(['T', 't', ' '])?;
    let mut dp = date.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let month: i64 = dp.next()?.parse().ok()?;
    let day: i64 = dp.next()?.parse().ok()?;

    // 拆出时间与时区偏移
    let (time, offset_secs): (&str, i64) = if let Some(z) = rest.find(['Z', 'z']) {
        (&rest[..z], 0)
    } else if let Some(p) = rest.find(['+', '-']) {
        let sign: i64 = if rest.as_bytes()[p] == b'+' { 1 } else { -1 };
        let mut op = rest[p + 1..].split(':');
        let oh: i64 = op.next().unwrap_or("0").parse().ok()?;
        let om: i64 = op.next().unwrap_or("0").parse().ok()?;
        (&rest[..p], sign * (oh * 3600 + om * 60))
    } else {
        (rest, 0)
    };

    let mut tp = time.split(':');
    let hh: i64 = tp.next()?.parse().ok()?;
    let mm: i64 = tp.next()?.parse().ok()?;
    let ss_raw = tp.next().unwrap_or("0");
    let ss: i64 = ss_raw.split('.').next().unwrap_or("0").parse().ok()?;

    Some(days_from_civil(year, month, day) * 86400 + hh * 3600 + mm * 60 + ss - offset_secs)
}

/// Howard Hinnant 的 days_from_civil 算法：公历日期 → 距 1970-01-01 的天数
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

// ---------------- 业务操作 ----------------

/// 邮箱格式校验（与服务端规则一致）
fn valid_email(e: &str) -> bool {
    let Some((local, domain)) = e.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
        && e.len() <= 254
}

/// 激活码激活（邮箱+授权码模式：首次激活绑定邮箱，之后必须一致）
pub async fn activate(
    data_dir: &Path,
    settings: &UserSettings,
    code: &str,
    email: &str,
) -> Result<EntitlementStatus> {
    // 输入预处理：Key 去首尾空格并统一大写，邮箱去首尾空格并统一小写
    // （与服务端 Key+邮箱联合校验的口径一致，避免大小写/空格导致 403）。
    let email = email.trim().to_lowercase();
    let license_key = code.trim().to_uppercase();

    // 本地必填校验：License Key 与注册邮箱缺一不可。绝不在缺项时向服务端发请求——
    // 服务端对「邮箱不匹配」的失败同样计数，连续 3 次将触发 60 秒指数级临时锁定。
    if license_key.is_empty() || email.is_empty() || !email.contains('@') {
        bail!("请输入完整的 License Key 和注册账号邮箱（两者均为必填项）");
    }
    if !valid_email(&email) {
        bail!("请输入有效的邮箱地址（格式如 you@example.com）");
    }
    let base = server_base(settings);
    let device_id_str = device_id(data_dir)?;

    // 【APP48 任务6】Alpha 内测 Key（A- 开头）无需额外字段：
    // 依据 api-license-activate.md，正式 Key 与内测 Key 共用同一套接口，
    // 客户端不区分类型，直接放入 license_key，按响应中的 alpha 做 UI 区分。
    let body = serde_json::json!({
        "license_key": license_key.clone(),
        "email": email,
        "device_id": device_id_str,
        "device_name": device_name(),
        // 【APC4 任务1.1】显式上报平台与系统版本（面板设备类型展示的可靠来源）
        "platform": license_platform(),
        "os_version": os_version_string(),
    });
    let resp = post_with_fallback(
        &format!("{base}{}", crate::obf!("/api/license/activate")),
        &body,
    )
    .await?;

    // 429 频率限制：把 retry_after 与标准错误码编进错误文本透传给前端。
    // 前端解析约定："rate_limited:{secs}:activation_throttled"，
    // 例如 "rate_limited:30:activation_throttled" 表示 30 秒后可重试。
    if resp.status().as_u16() == 429 {
        let secs = retry_after_secs(resp).await;
        bail!("rate_limited:{secs}:activation_throttled");
    }
    // 非 200：【APP6 任务4】废除笼统报错——提取机器码 + 服务端具体描述，
    // 按精准规则映射中文文案（"err_code:{code}" 前端 1:1 渲染）；
    // 无法归入已知类别时透传服务端原文（"err_raw:{描述}"）。全程写 [Pro] 日志。
    if !resp.status().is_success() {
        let http = resp.status().as_u16();
        let (machine, server_msg) = extract_error_detail(http, resp).await;
        crate::core::logger::warn(
            crate::core::logger::MOD_PRO,
            &format!(
                "激活请求被拒绝：HTTP {http}，错误码 {machine}{}",
                if server_msg.is_empty() {
                    String::new()
                } else {
                    format!("，服务端描述：{server_msg}")
                }
            ),
        );
        if let Some(mapped) = map_activation_error(http, &machine, &server_msg) {
            bail!("err_code:{mapped}");
        }
        if !server_msg.is_empty() {
            bail!("err_raw:激活未通过 (HTTP {http}): {server_msg}");
        }
        bail!("err_code:{}", machine);
    }
    let raw_body: Value = resp.json().await?;
    let data: ActivateResponse = serde_json::from_value(raw_body.clone())?;
    if !data.ok {
        bail!("激活失败：服务端未确认（ok=false）");
    }
    let (body_max_seats, body_used_seats) = extract_seat_counts(&raw_body);

    // 【110.txt】激活响应签名信封验签（服务端新旧协议兼容：无 token 时记录 warn 继续）
    // 【APC4 任务1.3】验签通过后持久化令牌 issuedAt / tokenExpiresAt，
    // 供 60s 在线复核的 isTokenUsable 与 revoked_before 对比。
    // 【APC8 任务2】旧协议未返回签名令牌时严禁伪造 24h 本地有效期：
    // token_expires_at = 0 表示「无令牌」，is_token_usable 直接放行，
    // 避免激活满一天后被本地编造的到期时间误清有效授权。
    let mut token_issued_at = now_secs();
    let mut token_expires_at = 0;
    let mut token_max_seats: Option<u32> = None;
    let mut token_used_seats: Option<u32> = None;
    if let Some(env) = data.token.as_ref() {
        let now = crate::core::ed25519_verify::unix_now();
        let install_id_str = get_or_create_install_id(data_dir).unwrap_or_default();
        match crate::core::ed25519_verify::verify(
            env,
            &device_id_str,
            &install_id_str,
            Some(&license_ref(&license_key)),
            Some("activation"),
            now,
        ) {
            Ok(claims) => {
                if let Some(iat) = claims.issued_at {
                    token_issued_at = iat;
                }
                token_expires_at = claims.token_expires_at.unwrap_or(env.token_expires_at);
                let (t_max, t_used) = extract_seat_counts(&claims.extra);
                token_max_seats = claims.max_seats.or(t_max);
                token_used_seats = t_used;
            }
            Err(e) => {
                crate::core::logger::warn(
                    crate::core::logger::MOD_PRO,
                    &format!("激活响应验签失败：{e}"),
                );
                bail!("err_code:signature_invalid");
            }
        }
    } else {
        crate::core::logger::warn(
            crate::core::logger::MOD_PRO,
            "激活响应缺少签名信封，将继续但服务端需尽快升级到 110.txt 协议",
        );
    }

    // 优先用激活响应自带的 expires_at 与席位数；紧接着拉一次 /api/license/status
    // 补全实时 used_seats 与 revoked_before 基线（/activate 响应本身不含 used_seats）。
    let initial_max_seats = data.max_seats.or(token_max_seats).or(body_max_seats);
    let initial_used_seats = data.used_seats.or(token_used_seats).or(body_used_seats);
    let mut ent = map_entitlement(
        &data.plan,
        "",
        data.expires_at.as_deref().and_then(parse_expires_at),
        initial_max_seats,
        initial_used_seats,
        data.sync_available,
        data.alpha,
        data.included_major,
    );
    let now = now_secs();
    let mut baseline_revoked_before: i64 = 0;
    let mut final_issued_at = token_issued_at;
    match fetch_status(&base, &license_key, data_dir).await {
        Ok(s) if s.valid => {
            ent = map_entitlement(
                &s.plan,
                &s.status,
                s.resolved_expires_at(),
                s.max_seats.or(initial_max_seats),
                s.used_seats.or(initial_used_seats),
                s.sync_available,
                s.alpha,
                s.included_major.or(data.included_major),
            );
            ent.purchased_version = if ent.plan.as_deref() == Some("team") && !ent.alpha {
                s.purchased_version.clone().filter(|v| !v.trim().is_empty())
            } else {
                None
            };
            // 【APC6 任务1.1】关键对齐：把 issued_at 对齐为 max(server_time, revoked_before)，
            // 再把 status.revoked_before 记为本机的 baseline_revoked_before。
            // 这样下次 is_new_revocation 只有在 revoked_before 严格大于基线时
            // 才会判定为真吊销——彻底根治「重激活后立即掉授权」。
            if let Some(new_rb) = s.revoked_before {
                baseline_revoked_before = new_rb;
                let align_from = s.server_time.unwrap_or(now).max(new_rb + 1);
                if final_issued_at <= 0 || final_issued_at < align_from {
                    final_issued_at = align_from;
                }
            } else if let Some(st) = s.server_time
                && final_issued_at <= 0
            {
                final_issued_at = st;
            }
        }
        Ok(_) => {}
        Err(StatusError::RateLimited(secs)) => {
            tracing::warn!("post-activate status query rate limited (retry after {secs}s)");
        }
        Err(e) => tracing::warn!("post-activate status query failed: {e:?}"),
    }

    // 首次激活：授权中心信息（Key、邮箱、有效期）加密落盘并记为当天已同步
    // 【APC6 任务1.2】新增 activated_at：15s 新激活保护期
    save_cache(
        data_dir,
        &CachedLicense {
            license: license_key.to_string(),
            email,
            synced_on: today_utc(),
            max_seen_unix: now,
            token_issued_at: final_issued_at,
            token_expires_at,
            baseline_revoked_before,
            activated_at: now,
            entitlement: ent.clone(),
        },
    )?;
    Ok(ent)
}

/// 联网校验授权并更新本地加密缓存（成功后记为当天已同步）。
///
/// - `force == false`（App 启动/后台定时器的每日自动同步路径）：同一 UTC 日内
///   已同步且状态非 offline 时短路——只读本地 `license.dat`，不发网络请求；
/// - `force == true`（设置页「立即校验」）：无视当日缓存短路，强制实时请求
///   `GET {server}/api/license/status`，成功后用服务端最新 plan/expires_at/
///   seats/sync_available 与当前时间戳重新加密写入 `license.dat`。
pub async fn verify_remote(
    data_dir: &Path,
    settings: &UserSettings,
    force: bool,
) -> Result<EntitlementStatus> {
    let Some(mut cache) = load_cache(data_dir) else {
        return Ok(EntitlementStatus::inactive());
    };

    // 每日自动同步路径：当天已同步则只读本地缓存（ipa-8：手动校验走 force=true 不短路）。
    // 短路也必须强制执行到期熔断——当天校验过不代表这一天内不会到期。
    if !force && cache.synced_on == today_utc() && cache.entitlement.status != "offline" {
        let mut ent = cache.entitlement.clone();
        if enforce_expiry(&mut ent, now_secs()) {
            save_cache(
                data_dir,
                &CachedLicense {
                    license: cache.license,
                    email: cache.email,
                    synced_on: cache.synced_on,
                    max_seen_unix: cache.max_seen_unix,
                    token_issued_at: cache.token_issued_at,
                    token_expires_at: cache.token_expires_at,
                    baseline_revoked_before: cache.baseline_revoked_before,
                    activated_at: cache.activated_at,
                    entitlement: ent.clone(),
                },
            )?;
        }
        return Ok(ent);
    }

    let base = server_base(settings);

    match fetch_status(&base, &cache.license, data_dir).await {
        Ok(s) => {
            // 服务端明确判定凭证无效（停用/删除/到期）→ 清除缓存
            if !s.valid {
                tracing::warn!("license invalid per server (status={})", s.status);
                clear_cache(data_dir);
                return Ok(EntitlementStatus::inactive());
            }
            // 本机已被明确解绑（device_bound=false）→ 不在 15s 激活保护期即立即清缓存
            let grace = in_new_activation_grace(&cache);
            if !grace && s.device_bound == Some(false) {
                tracing::warn!(
                    "license unbound per server (device_bound={:?}, revoked_before={:?})",
                    s.device_bound,
                    s.revoked_before,
                );
                clear_cache(data_dir);
                return Ok(EntitlementStatus::inactive());
            }
            // 同授权另一台设备解绑或管理员改档也会推进全授权 revoked_before（token_epoch）：
            // 本机仍绑定（valid=true 且 device_bound!=false）时，先立即强制调用 /api/license/refresh
            // 换取新签发令牌；服务端已删除本机记录或收回授权时 /refresh 会立即 401/403 拒绝。
            let new_revoke = !grace
                && is_new_revocation(
                    s.revoked_before,
                    cache.baseline_revoked_before,
                    cache.token_issued_at.max(1),
                );
            let token_expired = !is_token_usable(
                true,
                s.device_bound,
                None,
                cache.token_issued_at,
                cache.token_expires_at,
                s.server_time,
            );
            let mut refreshed_after_revoke = false;
            if new_revoke || token_expired {
                match refresh_token(data_dir, settings, true).await {
                    Ok(_) => {
                        refreshed_after_revoke = true;
                        if let Some(fresh) = load_cache(data_dir) {
                            cache = fresh;
                        }
                    }
                    Err(RefreshError::Rejected(code, msg)) => {
                        tracing::warn!("license refresh rejected (HTTP {code}): {msg}");
                        clear_cache(data_dir);
                        return Ok(EntitlementStatus::inactive());
                    }
                    Err(e) => {
                        tracing::warn!("license token refresh failed: {e}");
                        if new_revoke {
                            // 旧令牌已被服务端吊销且暂未能换新，绝不继续按有效放行
                            return Ok(offline_status(&cache));
                        }
                    }
                }
            }
            let mut ent = map_entitlement(
                &s.plan,
                &s.status,
                s.resolved_expires_at(),
                s.max_seats.or(cache.entitlement.max_seats),
                s.used_seats.or(cache.entitlement.used_seats),
                s.sync_available,
                s.alpha,
                s.included_major.or(cache.entitlement.included_major),
            );
            // 保留 app_control 下发的买断版本范围判定，避免 /license/status 覆盖清空
            ent.purchased_version = if ent.plan.as_deref() == Some("team") && !ent.alpha {
                s.purchased_version
                    .clone()
                    .filter(|v| !v.trim().is_empty())
                    .or_else(|| cache.entitlement.purchased_version.clone())
            } else {
                None
            };
            ent.version_in_scope = cache.entitlement.version_in_scope;
            ent.buyout_out_of_scope = cache.entitlement.buyout_out_of_scope;
            let mut new_baseline = cache.baseline_revoked_before;
            if (!new_revoke || refreshed_after_revoke)
                && let Some(rb) = s
                    .revoked_before
                    .filter(|&rb| rb > cache.baseline_revoked_before)
            {
                new_baseline = rb;
            }
            // activated_at 不更新（仅 activate 时写入）
            save_cache(
                data_dir,
                &CachedLicense {
                    license: cache.license,
                    email: cache.email,
                    synced_on: today_utc(),
                    max_seen_unix: now_secs(),
                    token_issued_at: cache.token_issued_at,
                    token_expires_at: cache.token_expires_at,
                    baseline_revoked_before: new_baseline,
                    activated_at: cache.activated_at,
                    entitlement: ent.clone(),
                },
            )?;
            Ok(ent)
        }
        Err(StatusError::RateLimited(secs)) => {
            // 429 同样透传给前端（refresh_entitlement 按钮会展示）；
            // 前端解析约定同 activate："rate_limited:N:activation_throttled"
            tracing::warn!("license status rate limited (retry after {secs}s)");
            bail!("rate_limited:{secs}:activation_throttled");
        }
        Err(StatusError::Rejected(code, message)) => {
            tracing::warn!("license rejected by server (HTTP {code}): {message}");
            // 【APC6 任务1.2】Fail-Open 保护：旧缓存有 valid 授权时，Rejected
            // （4xx）可能是服务端临时风控（例如短时间内请求过多）；只要
            // 不是明确吊销/过期，保留本地授权让用户继续使用。
            // 但若是 404/410/403 明确凭证无效（非限流），仍按原逻辑清除。
            if matches!(code, 403 | 404 | 410) {
                clear_cache(data_dir);
                Ok(EntitlementStatus::inactive())
            } else {
                tracing::warn!("license Rejected HTTP {code}, fail-open keep local entitlement");
                Ok(offline_status(&cache))
            }
        }
        Err(StatusError::Transient(e)) => {
            tracing::debug!("license status transient, fail-open keep local: {e}");
            Ok(offline_status(&cache))
        }
    }
}

/// 手动强制立即校验（设置页「立即校验」按钮）：无视当日缓存短路，
/// 实时向服务端发起状态查询并用结果重写本地加密缓存
pub async fn verify_remote_forced(
    data_dir: &Path,
    settings: &UserSettings,
) -> Result<EntitlementStatus> {
    verify_remote(data_dir, settings, true).await
}

// ---------------- 【APC8 任务2】静默令牌续期 ----------------

/// 令牌续期窗口：剩余有效期不足 6 小时即续期（110.txt 协议）。
pub(crate) const TOKEN_REFRESH_WINDOW_SECS: i64 = 6 * 3600;

/// `POST /api/license/refresh` 请求体（携带 email 与 platform/os_version 以便历史设备自动补齐面板信息）
#[derive(Serialize)]
struct RefreshRequest<'a> {
    license_key: &'a str,
    device_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
    platform: &'a str,
    os_version: String,
    device_name: String,
}

/// `POST /api/license/refresh` 成功响应（与 activate 同构，token 必返回）
#[derive(Deserialize)]
struct RefreshResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    plan: String,
    #[serde(default)]
    max_seats: Option<u32>,
    #[serde(default)]
    used_seats: Option<u32>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    included_major: Option<u32>,
    #[serde(default)]
    sync_available: bool,
    #[serde(default)]
    alpha: bool,
    #[serde(default)]
    token: Option<crate::core::ed25519_verify::SignedEnvelope>,
}

/// 续期失败分类：决定调用方「清授权」还是「保留现状」
#[derive(Debug)]
pub enum RefreshError {
    /// 服务端明确拒绝续期（401/403/404/410）：调用方应清除本地授权
    Rejected(u16, String),
    /// 429 限流：保留现状，下一轮再试
    RateLimited(i64),
    /// 网络不可达 / 5xx / 响应解析失败：保留现状
    Transient(String),
}

impl std::fmt::Display for RefreshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RefreshError::Rejected(code, msg) => {
                write!(f, "refresh rejected (HTTP {code}): {msg}")
            }
            RefreshError::RateLimited(secs) => write!(f, "refresh rate limited ({secs}s)"),
            RefreshError::Transient(msg) => write!(f, "refresh transient: {msg}"),
        }
    }
}

/// 按 license_ref 隔离的单飞集合：同一授权绝不并发续期
static REFRESH_IN_FLIGHT: std::sync::Mutex<Option<std::collections::HashSet<String>>> =
    std::sync::Mutex::new(None);

struct RefreshFlightGuard(String);

impl Drop for RefreshFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = REFRESH_IN_FLIGHT.lock() {
            if let Some(set) = guard.as_mut() {
                set.remove(&self.0);
            }
        }
    }
}

/// 占用续期名额；同 license_ref 已有在途请求时返回 None（调用方直接跳过）。
fn begin_refresh_flight(license_ref: &str) -> Option<RefreshFlightGuard> {
    let mut guard = REFRESH_IN_FLIGHT.lock().ok()?;
    let set = guard.get_or_insert_with(std::collections::HashSet::new);
    if !set.insert(license_ref.to_string()) {
        return None;
    }
    Some(RefreshFlightGuard(license_ref.to_string()))
}

/// 令牌是否需要续期：0 表示无令牌（不续期），仅剩余不足窗口才需要。
pub(crate) fn token_needs_refresh(token_expires_at: i64, now: i64) -> bool {
    token_expires_at > 0 && token_expires_at - now < TOKEN_REFRESH_WINDOW_SECS
}

/// 【APC8 任务2】静默续期签名令牌。
///
/// - `force == false`：仅当剩余有效期 < 6 小时才请求（启动 / 心跳 / 校验共用）；
/// - `force == true`：本地令牌已过期或自检失败时立即请求；
/// - 严格验签（deviceId / installId / licenseRef / kind / 时间窗）全部通过后
///   才原子替换缓存；网络失败、限流、5xx 一律保留现状。
pub async fn refresh_token(
    data_dir: &Path,
    settings: &UserSettings,
    force: bool,
) -> std::result::Result<Option<EntitlementStatus>, RefreshError> {
    let Some(cache) = load_cache(data_dir) else {
        return Ok(None);
    };
    if cache.license.trim().is_empty() {
        return Ok(None);
    }
    let now = now_secs();
    if !force && !token_needs_refresh(cache.token_expires_at, now) {
        return Ok(None);
    }
    // 单飞：本次占用不到名额说明已有并发续期，直接跳过（避免重复消耗限流配额）
    let Some(_flight) = begin_refresh_flight(&license_ref(&cache.license)) else {
        return Ok(None);
    };

    let device_id_str = device_id(data_dir).map_err(|e| RefreshError::Transient(e.to_string()))?;
    let install_id =
        get_or_create_install_id(data_dir).map_err(|e| RefreshError::Transient(e.to_string()))?;
    let email_opt = (!cache.email.trim().is_empty()).then_some(cache.email.trim());
    let body = serde_json::to_value(RefreshRequest {
        license_key: &cache.license,
        device_id: &device_id_str,
        email: email_opt,
        platform: license_platform(),
        os_version: os_version_string(),
        device_name: device_name(),
    })
    .map_err(|e| RefreshError::Transient(e.to_string()))?;

    let resp = post_with_fallback(
        &format!(
            "{}{}",
            api_base(settings),
            crate::obf!("/api/license/refresh")
        ),
        &body,
    )
    .await
    .map_err(|e| RefreshError::Transient(sanitize_license_error(&e.to_string())))?;

    let code = resp.status().as_u16();
    if code == 429 {
        return Err(RefreshError::RateLimited(retry_after_secs(resp).await));
    }
    if !resp.status().is_success() {
        let msg = error_message(resp).await;
        if matches!(code, 401 | 403 | 404 | 410) {
            return Err(RefreshError::Rejected(code, msg));
        }
        return Err(RefreshError::Transient(format!("HTTP {code}: {msg}")));
    }

    let raw_body: Value = resp
        .json()
        .await
        .map_err(|e| RefreshError::Transient(sanitize_license_error(&e.to_string())))?;
    let data: RefreshResponse = serde_json::from_value(raw_body.clone())
        .map_err(|e| RefreshError::Transient(sanitize_license_error(&e.to_string())))?;
    if !data.ok {
        return Err(RefreshError::Transient(
            "服务端未确认续期（ok=false）".into(),
        ));
    }
    let (body_max_seats, body_used_seats) = extract_seat_counts(&raw_body);
    let Some(env) = data.token.as_ref() else {
        // 缺令牌说明服务端仍是旧协议：保持现状，绝不清除本地授权
        return Err(RefreshError::Transient("续期响应缺少签名令牌".into()));
    };

    // 严格验签：kind 属于令牌族，deviceId / installId / licenseRef 全部强制一致
    let claim_ref = license_ref(&cache.license);
    let claims = match crate::core::ed25519_verify::verify(
        env,
        &device_id_str,
        &install_id,
        Some(&claim_ref),
        Some("activation"),
        now,
    ) {
        Ok(c) => c,
        Err(_) => crate::core::ed25519_verify::verify(
            env,
            &device_id_str,
            &install_id,
            Some(&claim_ref),
            Some("refresh"),
            now,
        )
        .map_err(|e| RefreshError::Rejected(403, format!("signature_invalid: {e}")))?,
    };

    let issued_at = claims.issued_at.unwrap_or(now);
    let token_expires_at = claims.token_expires_at.unwrap_or(env.token_expires_at);
    let (token_max_seats, token_used_seats) = extract_seat_counts(&claims.extra);

    // 只更新令牌与（有则更新）权益，不改 plan 为空的旧缓存态；
    // 响应未携带席位字段时保留既有缓存，严禁被重置为 1。
    let ent = if data.plan.trim().is_empty() {
        cache.entitlement.clone()
    } else {
        let mut mapped = map_entitlement(
            &data.plan,
            "",
            claims
                .expires_at
                .or_else(|| data.expires_at.as_deref().and_then(parse_expires_at)),
            data.max_seats
                .or(claims.max_seats)
                .or(token_max_seats)
                .or(body_max_seats)
                .or(cache.entitlement.max_seats),
            data.used_seats
                .or(claims.used_seats)
                .or(token_used_seats)
                .or(body_used_seats)
                .or(cache.entitlement.used_seats),
            claims.sync_available.unwrap_or(data.sync_available),
            claims.alpha.unwrap_or(data.alpha),
            claims
                .included_major
                .or(data.included_major)
                .or(cache.entitlement.included_major),
        );
        mapped.purchased_version = if mapped.plan.as_deref() == Some("team") && !mapped.alpha {
            cache.entitlement.purchased_version.clone()
        } else {
            None
        };
        mapped.version_in_scope = cache.entitlement.version_in_scope;
        mapped.buyout_out_of_scope = cache.entitlement.buyout_out_of_scope;
        mapped
    };

    save_cache(
        data_dir,
        &CachedLicense {
            license: cache.license,
            email: cache.email,
            // 续期不代表完成当日状态同步，保留 synced_on 让 daily_sync 照常执行
            synced_on: cache.synced_on,
            max_seen_unix: now,
            token_issued_at: issued_at,
            token_expires_at,
            baseline_revoked_before: cache.baseline_revoked_before,
            activated_at: cache.activated_at,
            entitlement: ent.clone(),
        },
    )
    .map_err(|e| RefreshError::Transient(e.to_string()))?;

    tracing::info!(
        "license token refreshed (issued_at={issued_at}, token_expires_at={token_expires_at})"
    );
    Ok(Some(ent))
}

/// 非强制续期入口：仅在剩余 < 6h 时请求，任何失败只记日志、不影响既有授权。
pub async fn ensure_token_fresh(data_dir: &Path, settings: &UserSettings) {
    match refresh_token(data_dir, settings, false).await {
        Ok(Some(_)) => {}
        Ok(None) => {}
        Err(e) => tracing::debug!("license token refresh skipped: {e}"),
    }
}

/// 【ACP7 任务2】轻量同步席位与核心权益展示字段（used_seats / max_seats / expires_at / plan / sync_available）：
/// 拉取 `GET /api/license/status` 并严格 Ed25519 验签，成功时同步最新席位与管理后台变更，
/// 瞬态失败或未激活返回 None——绝不因网络波动误删本地有效授权。
pub async fn refresh_seats_only(
    data_dir: &Path,
    settings: &UserSettings,
) -> Option<EntitlementStatus> {
    let mut cache = load_cache(data_dir)?;
    let base = api_base(settings);
    let s = match fetch_status(&base, &cache.license, data_dir).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!("refresh_seats_only fetch_status failed: {e:?}");
            return None;
        }
    };
    if !s.valid || s.device_bound == Some(false) {
        return None;
    }
    let mut ent = cache.entitlement.clone();
    let is_alpha = s.alpha || ent.alpha;
    if is_alpha {
        ent.max_seats = s.max_seats.or(Some(1));
        ent.used_seats = s.used_seats.or(Some(1));
    } else {
        if let Some(v) = s.max_seats {
            ent.max_seats = Some(v);
        }
        if let Some(v) = s.used_seats {
            ent.used_seats = Some(v);
        } else if ent.max_seats.is_some() && ent.used_seats.is_none() {
            ent.used_seats = Some(1);
        }
    }
    if !s.plan.trim().is_empty() {
        ent.plan = Some(s.plan.clone());
        let is_team = s.plan.trim().eq_ignore_ascii_case("team") && !is_alpha;
        let is_free = s.plan.trim().eq_ignore_ascii_case("free");
        ent.kind = Some(if is_team { "lifetime" } else { "subscription" }.into());
        ent.sync_available = s.sync_available && !is_alpha && !is_free;
        if is_team {
            ent.included_major = s.included_major.or(ent.included_major);
            ent.purchased_version = s
                .purchased_version
                .clone()
                .filter(|v| !v.trim().is_empty())
                .or(ent.purchased_version);
            ent.expires_at = None;
        } else if let Some(exp) = s.resolved_expires_at() {
            ent.expires_at = Some(exp);
        }
    } else if let Some(exp) = s.resolved_expires_at() {
        ent.expires_at = Some(exp);
    }
    ent.alpha = is_alpha;
    ent.last_verified_at = now_secs();
    cache.entitlement = ent.clone();
    cache.max_seen_unix = cache.max_seen_unix.max(ent.last_verified_at);
    let _ = save_cache(data_dir, &cache);
    Some(ent)
}

/// 将 app_control 权威 runtime 同步出的权益变更持久化回 license.dat，
/// 避免重启或下一次缓存读取回退到旧 plan / expires_at / buyout_out_of_scope。
pub(crate) fn sync_cache_from_runtime(data_dir: &Path, ent: &EntitlementStatus) {
    let Some(mut cache) = load_cache(data_dir) else {
        return;
    };
    cache.entitlement.plan = ent.plan.clone();
    cache.entitlement.kind = ent.kind.clone();
    cache.entitlement.status = ent.status.clone();
    cache.entitlement.expires_at = ent.expires_at;
    cache.entitlement.max_seats = ent.max_seats.or(cache.entitlement.max_seats);
    cache.entitlement.used_seats = ent.used_seats.or(cache.entitlement.used_seats);
    cache.entitlement.sync_available = ent.sync_available;
    cache.entitlement.alpha = ent.alpha;
    cache.entitlement.included_major = ent.included_major;
    cache.entitlement.purchased_version = ent.purchased_version.clone();
    cache.entitlement.version_in_scope = ent.version_in_scope;
    cache.entitlement.buyout_out_of_scope = ent.buyout_out_of_scope;
    cache.entitlement.last_verified_at = ent.last_verified_at;
    cache.max_seen_unix = cache.max_seen_unix.max(now_secs());
    let _ = save_cache(data_dir, &cache);
}

/// 每天首次启动时与服务器同步授权；当天内已同步则只读本地加密缓存，不再联网。
/// 返回 Some(状态) 表示需要应用到内存并广播（None = 无需变更）。
///
/// 判定规则：
/// - 本地无缓存（未激活）→ 无需同步
/// - 缓存 synced_on == 今天 且状态非 offline → 当天已同步，只读文件
/// - 否则（跨天 / 上次同步失败留有 offline）→ 联网校验：
///   成功 → 更新缓存并应用新状态；失败 → 应用 offline 锁定（不更新 synced_on，
///   恢复联网后下一轮自动重试）
pub async fn daily_sync(data_dir: &Path, settings: &UserSettings) -> Option<EntitlementStatus> {
    let cache = load_cache(data_dir)?;
    let today = today_utc();

    if cache.synced_on == today && cache.entitlement.status != "offline" {
        return None;
    }

    match verify_remote(data_dir, settings, false).await {
        Ok(next) => Some(next),
        Err(e) => {
            // 429 限流等：保持缓存状态不变，等下一轮重试
            tracing::warn!("daily license sync failed: {e}");
            None
        }
    }
}

/// 断网/服务不可达时的授权状态：从本地加密文件读取并施加离线宽限——
/// 最近一次成功联网校验起 2 小时内保持 active（Pro 可用），
/// 超出宽限仅保留免费功能（status=offline，Pro 锁定）；
/// 缓存有效期已过则锁定为 expired。恢复联网后每日同步自动以服务端结果修正。
///
/// 【APC8 任务3】旧实现把 offline 一律映射回 active，导致断网可长期使用 Pro。
pub(crate) const OFFLINE_GRACE_SECS: i64 = 2 * 3600;

fn offline_status(cache: &CachedLicense) -> EntitlementStatus {
    let now = now_secs();
    let mut next = cache.entitlement.clone();
    if is_expired(&next, now) {
        next.status = "expired".into();
        return next;
    }
    // max_seen_unix = 最近一次成功联网校验时间；0 视为未知，按已超宽限处理
    let offline_for = if cache.max_seen_unix > 0 {
        now - cache.max_seen_unix
    } else {
        i64::MAX
    };
    next.status = if offline_for <= OFFLINE_GRACE_SECS {
        "active".into()
    } else {
        "offline".into()
    };
    next
}

/// 移动端商店收据上报（购买/恢复购买后调用）。
/// 新协议（prism.sarl HTTP API）未提供商店收据端点，暂不支持；
/// 保留函数与签名以兼容 ipc/commands.rs 调用点，前端收到明确错误提示。
pub async fn submit_store_receipt(
    data_dir: &Path,
    settings: &UserSettings,
    store: &str,
    receipt: Value,
) -> Result<EntitlementStatus> {
    let _ = (data_dir, settings, store, receipt);
    bail!("商店内购激活暂未开放，请使用授权码 + 邮箱激活");
}

/// 【APP28 任务3】解绑所需的服务端凭据快照。
/// 必须在删除本地缓存 **之前** 捕获（凭据存在 license.dat 内），之后交给
/// 后台任务异步 POST，前端无需等待网络返回。
pub struct ReleaseBinding {
    base: String,
    license_key: String,
    email: String,
    device_id: String,
}

impl ReleaseBinding {
    /// 从本地缓存捕获解绑凭据；未激活 / 缺邮箱 / 取不到设备 ID 时返回 None
    pub fn capture(data_dir: &Path, settings: &UserSettings) -> Option<Self> {
        let (license_key, email) = cached_credentials(data_dir)?;
        let device_id = device_id(data_dir).ok()?;
        Some(Self {
            base: server_base(settings),
            license_key,
            email,
            device_id,
        })
    }

    /// POST /api/license/deactivate-app：best-effort，断网/404 静默返回 false
    pub async fn notify(&self) -> bool {
        let result = post_with_fallback(
            &format!(
                "{}{}",
                self.base,
                crate::obf!("/api/license/deactivate-app")
            ),
            &serde_json::json!({
                "license_key": self.license_key,
                "email": self.email,
                "device_id": self.device_id,
            }),
        )
        .await;
        match result {
            Ok(resp) => {
                let ok = resp.status().is_success();
                tracing::info!(
                    "license deactivate notify: http={} ok={ok}",
                    resp.status().as_u16()
                );
                ok
            }
            Err(e) => {
                tracing::warn!("license deactivate notify failed (ignored): {e}");
                false
            }
        }
    }
}

/// 移除本机授权（切换账号/退款后）：删除本地所有授权与同步缓存文件——
/// 加密缓存 license.dat、旧版 license_cache.json 与订阅同步基线 sync_links.json。
/// 文件不存在均忽略；本函数纯本地操作，绝不因远端接口 404 或断网而失败，
/// 确保本地移除授权 100% 成功（重新激活后由 reconcile 重建同步基线）。
pub fn deactivate(data_dir: &Path) -> EntitlementStatus {
    clear_cache(data_dir);
    let _ = std::fs::remove_file(data_dir.join("sync_links.json"));
    EntitlementStatus::inactive()
}

/// 【APC4 任务1.2】反激活前置规则（纯函数，可单测）：None 表示允许自助解绑。
/// 试用版（`plan=free`）与 Alpha 内测版一律禁止（api-license-activate.md §1.1）。
pub fn unbind_blocked_reason(plan: Option<&str>, alpha: bool) -> Option<&'static str> {
    if alpha {
        Some("Alpha 内测授权不支持自行解绑，请提交工单联系管理员解绑")
    } else if plan == Some("free") {
        Some("试用版授权不支持自行解绑设备，如需处理请联系管理员")
    } else {
        None
    }
}

/// 【APC4 任务1.2】终端自助反向激活 `POST /api/license/deactivate-app`。
///
/// 与旧 `deactivate()` 的区别：先联网确认服务端解绑成功（200 或 404 幂等），
/// 再清除本地令牌/授权缓存；网络失败或 403 一律保留本地授权，绝不误清。
/// 错误文本约定：
/// - 前置拦截 / 403：直接返回中文文案；
/// - 429：`rate_limited:{secs}:activation_throttled`（前端倒计时禁用按钮）。
pub async fn deactivate_device(
    data_dir: &Path,
    settings: &UserSettings,
) -> Result<EntitlementStatus> {
    let cache =
        load_cache(data_dir).ok_or_else(|| anyhow::anyhow!("本机尚未激活授权，无需解绑设备"))?;
    if let Some(msg) =
        unbind_blocked_reason(cache.entitlement.plan.as_deref(), cache.entitlement.alpha)
    {
        bail!("{msg}");
    }
    let license_key = cache.license.trim().to_string();
    let email = cache.email.trim().to_lowercase();
    if license_key.is_empty() || email.is_empty() {
        bail!("本地授权信息不完整，请重新激活后再试");
    }
    let device_id_str = device_id(data_dir)?;

    let resp = post_with_fallback(
        &format!(
            "{}{}",
            server_base(settings),
            crate::obf!("/api/license/deactivate-app")
        ),
        &serde_json::json!({
            "license_key": license_key,
            "email": email,
            "device_id": device_id_str,
        }),
    )
    .await
    .map_err(|e| anyhow::anyhow!("{}", sanitize_license_error(&e.to_string())))?;

    let http = resp.status().as_u16();
    match http {
        // 200 解绑成功；404 device_not_found 视为已解绑（幂等）
        200 | 404 => {}
        429 => {
            let secs = retry_after_secs(resp).await;
            bail!("rate_limited:{secs}:activation_throttled");
        }
        403 => {
            let (machine, _) = extract_error_detail(http, resp).await;
            let msg = match machine.as_str() {
                "trial_unbind_not_allowed" => {
                    "试用授权不允许自行解绑（防止换机绕过限制），请联系管理员处理"
                }
                "alpha_unbind_not_allowed" => {
                    "Alpha 内测授权不支持自助解绑，请提交工单联系管理员解绑"
                }
                "unbind_not_allowed" => "该授权已过期、已停用或已回收，无法自助解绑",
                _ => "当前授权不支持自助解绑，请联系管理员处理",
            };
            bail!("{msg}");
        }
        _ => {
            let (_, server_msg) = extract_error_detail(http, resp).await;
            bail!(
                "解绑失败（HTTP {http}）{}",
                if server_msg.is_empty() {
                    String::new()
                } else {
                    format!("：{server_msg}")
                }
            );
        }
    }

    // 服务端席位已释放：立即清除本地令牌 / 授权缓存 / 订阅同步基线
    let next = deactivate(data_dir);
    let _ = std::fs::remove_file(data_dir.join("runtime_cache.json"));
    Ok(next)
}

/// 【APC4 任务1.3】前台 60s / 切回前台的在线复核入口：
/// 返回 `(授权状态, 剥夺原因)`；原因非 None 时调用方必须清理 Pro 功能并
/// 广播 `license://revoked`。与 `verify_remote` 的区别：显式区分「解绑 /
/// Alpha 解绑 / 到期」，且不做当日缓存短路（60s 轮询必须实时联网）。
/// 进程级单飞 + 10 秒热缓存：防止前端多事件唤醒或并发轮询在毫秒级内重复发出
/// 3~4 次完全相同的 `GET /api/license/status` 与 Ed25519 验签。
pub async fn recheck_online(
    data_dir: &Path,
    settings: &UserSettings,
) -> Result<(EntitlementStatus, Option<String>)> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static IN_FLIGHT: AtomicBool = AtomicBool::new(false);
    static LAST_OK: std::sync::OnceLock<std::sync::Mutex<Option<(i64, EntitlementStatus)>>> =
        std::sync::OnceLock::new();
    let cache_slot = LAST_OK.get_or_init(|| std::sync::Mutex::new(None));
    let now = now_secs();
    if let Ok(guard) = cache_slot.lock()
        && let Some((at, ent)) = guard.as_ref()
        && now.saturating_sub(*at) < 10
    {
        return Ok((ent.clone(), None));
    }
    if IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        if let Some(c) = load_cache(data_dir) {
            return Ok((c.entitlement, None));
        }
        return Ok((EntitlementStatus::inactive(), None));
    }
    struct FlightGuard;
    impl Drop for FlightGuard {
        fn drop(&mut self) {
            IN_FLIGHT.store(false, Ordering::Release);
        }
    }
    let _flight = FlightGuard;
    let res = recheck_online_inner(data_dir, settings).await;
    if let Ok((ref ent, None)) = res
        && ent.is_unlocked()
        && let Ok(mut guard) = cache_slot.lock()
    {
        *guard = Some((now_secs(), ent.clone()));
    } else if matches!(res, Ok((_, Some(_))))
        && let Ok(mut guard) = cache_slot.lock()
    {
        *guard = None;
    }
    res
}

async fn recheck_online_inner(
    data_dir: &Path,
    settings: &UserSettings,
) -> Result<(EntitlementStatus, Option<String>)> {
    let Some(mut cache) = load_cache(data_dir) else {
        return Ok((EntitlementStatus::inactive(), None));
    };
    let base = server_base(settings);
    let s = match fetch_status(&base, &cache.license, data_dir).await {
        Ok(s) => s,
        // 429 透传（前端不展示，静默等待下一轮）；瞬态故障保持现有本地授权
        Err(StatusError::RateLimited(secs)) => {
            bail!("rate_limited:{secs}:activation_throttled")
        }
        Err(e @ StatusError::Transient(_)) => {
            tracing::debug!("license recheck transient fail-open: {e:?}");
            return Ok((cache.entitlement.clone(), None));
        }
        Err(StatusError::Rejected(code, msg)) => {
            // 【APC6 任务1.2】Fail-Open：非 403/404/410 的 4xx 一律保留本地授权
            if matches!(code, 403 | 404 | 410) {
                tracing::warn!("license recheck rejected (HTTP {code}): {msg}");
                let was_alpha = cache.entitlement.alpha;
                clear_cache(data_dir);
                let reason = if was_alpha {
                    "alpha_expired"
                } else {
                    "expired"
                };
                return Ok((EntitlementStatus::inactive(), Some(reason.into())));
            }
            tracing::debug!("license recheck Rejected HTTP {code}, fail-open keep local");
            return Ok((cache.entitlement.clone(), None));
        }
    };

    let alpha = s.alpha || cache.entitlement.alpha;

    if !s.valid {
        clear_cache(data_dir);
        let reason = if s.device_bound == Some(false) {
            if alpha { "alpha_unbound" } else { "unbound" }
        } else if alpha {
            "alpha_expired"
        } else {
            "expired"
        };
        return Ok((EntitlementStatus::inactive(), Some(reason.into())));
    }

    // 15 秒新激活保护窗口外，若服务端明确回报 device_bound=false → 本机已被解绑，立即清除
    let grace = in_new_activation_grace(&cache);
    if !grace && s.device_bound == Some(false) {
        clear_cache(data_dir);
        let reason = if alpha { "alpha_unbound" } else { "unbound" };
        return Ok((EntitlementStatus::inactive(), Some(reason.into())));
    }

    // 同授权其他设备解绑或管理员调整档位也会推进 revoked_before：
    // 本机仍绑定（valid=true 且 device_bound!=false）时立即强制 /api/license/refresh 换新令牌；
    // 若服务端已撤销/解绑则 /refresh 立即拒绝（401/403/404）并清除本机授权。
    let new_revoke = !grace
        && is_new_revocation(
            s.revoked_before,
            cache.baseline_revoked_before,
            cache.token_issued_at.max(1),
        );
    let token_expired = !is_token_usable(
        true,
        s.device_bound,
        None,
        cache.token_issued_at,
        cache.token_expires_at,
        s.server_time,
    );
    let mut refreshed_after_revoke = false;
    if new_revoke || token_expired {
        match refresh_token(data_dir, settings, true).await {
            Ok(_) => {
                refreshed_after_revoke = true;
                if let Some(fresh) = load_cache(data_dir) {
                    cache = fresh;
                }
            }
            Err(RefreshError::Rejected(code, msg)) => {
                tracing::warn!("license recheck refresh rejected (HTTP {code}): {msg}");
                clear_cache(data_dir);
                let reason = if s.status.eq_ignore_ascii_case("expired") {
                    if alpha { "alpha_expired" } else { "expired" }
                } else if alpha {
                    "alpha_unbound"
                } else {
                    "unbound"
                };
                return Ok((EntitlementStatus::inactive(), Some(reason.into())));
            }
            Err(e) => {
                tracing::warn!("license recheck refresh transient error: {e}");
                if new_revoke {
                    return Ok((offline_status(&cache), None));
                }
            }
        }
    } else if token_needs_refresh(
        cache.token_expires_at,
        s.server_time.unwrap_or_else(now_secs),
    ) {
        // 令牌剩余不足 6 小时：顺带静默续期，保持离线验签连续有效
        if refresh_token(data_dir, settings, false).await.is_ok()
            && let Some(fresh) = load_cache(data_dir)
        {
            cache = fresh;
        }
    }

    let mut ent = map_entitlement(
        &s.plan,
        &s.status,
        s.resolved_expires_at(),
        s.max_seats.or(cache.entitlement.max_seats),
        s.used_seats.or(cache.entitlement.used_seats),
        s.sync_available,
        s.alpha,
        s.included_major.or(cache.entitlement.included_major),
    );
    ent.purchased_version = if ent.plan.as_deref() == Some("team") && !ent.alpha {
        s.purchased_version
            .clone()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| cache.entitlement.purchased_version.clone())
    } else {
        None
    };
    ent.version_in_scope = cache.entitlement.version_in_scope;
    ent.buyout_out_of_scope = cache.entitlement.buyout_out_of_scope;
    let mut new_baseline = cache.baseline_revoked_before;
    if (!new_revoke || refreshed_after_revoke)
        && let Some(rb) = s
            .revoked_before
            .filter(|&rb| rb > cache.baseline_revoked_before)
    {
        new_baseline = rb;
    }
    save_cache(
        data_dir,
        &CachedLicense {
            license: cache.license,
            email: cache.email,
            synced_on: today_utc(),
            max_seen_unix: now_secs(),
            token_issued_at: cache.token_issued_at,
            token_expires_at: cache.token_expires_at,
            baseline_revoked_before: new_baseline,
            activated_at: cache.activated_at,
            entitlement: ent.clone(),
        },
    )?;
    Ok((ent, None))
}

/// 本地已激活的 License Key（app-control 心跳上报用；未激活返回 None）
pub fn get_saved_license_key(data_dir: &Path) -> Option<String> {
    load_cache(data_dir)
        .map(|c| c.license)
        .filter(|k| !k.trim().is_empty())
}

/// 从加密缓存读取同步凭据对 (license_key, email)；
/// 未激活或邮箱缺失（旧版迁移缓存）时返回 None —— 云端同步不可用。
pub fn cached_credentials(data_dir: &Path) -> Option<(String, String)> {
    load_cache(data_dir).and_then(|c| {
        let email = c.email.trim().to_lowercase();
        (!c.license.is_empty() && !email.is_empty()).then(|| (c.license, email))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 截图场景：试用版 2026-10-21 18:43 到期，系统时间 18:48 仍显示已激活
    fn trial(expires_at: i64) -> EntitlementStatus {
        EntitlementStatus {
            status: "active".into(),
            kind: Some("subscription".into()),
            expires_at: Some(expires_at),
            source: Some("code".into()),
            last_verified_at: 0,
            plan: Some("pro".into()),
            max_seats: Some(1),
            used_seats: Some(1),
            sync_available: false,
            alpha: false,
            included_major: None,
            purchased_version: None,
            version_in_scope: None,
            buyout_out_of_scope: false,
        }
    }

    /// 【APC8 任务2】续期窗口：剩余 < 6h 才触发，无令牌（0）永不触发
    #[test]
    fn token_refresh_window_is_six_hours_and_ignores_missing_token() {
        let now = 1_800_000_000;
        // 剩余 6h 整：边界外（不续期）
        assert!(!token_needs_refresh(now + TOKEN_REFRESH_WINDOW_SECS, now));
        // 剩余 6h - 1s：进入窗口
        assert!(token_needs_refresh(
            now + TOKEN_REFRESH_WINDOW_SECS - 1,
            now
        ));
        // 已过期仍需要续期尝试
        assert!(token_needs_refresh(now - 1, now));
        // 旧协议无令牌：绝不续期、也绝不清授权
        assert!(!token_needs_refresh(0, now));
        assert!(is_token_usable(true, None, None, now, 0, None));
    }

    /// 【APC8 任务3】离线宽限：2 小时内保持 Pro，超出仅免费功能
    #[test]
    fn offline_grace_locks_pro_after_two_hours() {
        let now = now_secs();
        let mut cache = CachedLicense {
            license: "PRISM-TEST".into(),
            email: "a@b.c".into(),
            synced_on: String::new(),
            max_seen_unix: now - 60,
            token_issued_at: now - 60,
            token_expires_at: 0,
            baseline_revoked_before: 0,
            activated_at: now - 60,
            entitlement: trial(now + 86_400),
        };
        assert_eq!(offline_status(&cache).status, "active");
        // 宽限边界内仍放行
        cache.max_seen_unix = now - OFFLINE_GRACE_SECS;
        assert_eq!(offline_status(&cache).status, "active");
        // 超出 1s：Pro 锁定，仅免费功能
        cache.max_seen_unix = now - OFFLINE_GRACE_SECS - 1;
        assert_eq!(offline_status(&cache).status, "offline");
        // 订阅本身到期优先于宽限
        cache.max_seen_unix = now - 60;
        cache.entitlement = trial(now - 1);
        assert_eq!(offline_status(&cache).status, "expired");
    }

    /// 试用版（free + 有效 expires_at）在试用期内解锁但禁用云端同步；
    /// 缺失到期时间的裸 free / basic / 超出买断版本范围一律不解锁 Pro
    #[test]
    fn free_plan_trial_vs_bare_free_and_buyout_scope() {
        let future = now_secs() + 3600;
        // 裸 free（无试用到期时间）：绝不解锁 Pro
        let mut bare_free = trial(future);
        bare_free.status = "active".into();
        bare_free.plan = Some("free".into());
        bare_free.expires_at = None;
        assert!(!bare_free.plan_allows_pro());
        assert!(!bare_free.is_unlocked());

        // 有效试用版（free + 未来 expires_at）：试用期内允许 Pro，但禁用云同步
        let active_trial = map_entitlement(
            "free",
            "active",
            Some(future),
            Some(1),
            Some(1),
            true,
            false,
            None,
        );
        assert_eq!(active_trial.status, "active");
        assert!(active_trial.is_unlocked());
        assert!(!active_trial.sync_available, "试用版不得开启云端同步");

        // 买断超版本范围：即使 status=active 也必须锁定 Pro
        let mut buyout = map_entitlement(
            "team",
            "active",
            None,
            Some(3),
            Some(2),
            true,
            false,
            Some(1),
        );
        assert!(buyout.is_unlocked());
        buyout.buyout_out_of_scope = true;
        assert!(!buyout.is_unlocked(), "买断超出版本范围必须锁定 Pro 功能");
    }

    #[test]
    fn expired_trial_immediately_flips_to_expired_offline() {
        let exp = parse_expires_at("2026-10-21 18:43").expect("parse expires_at");
        let now = exp + 5 * 60; // 18:48

        // 到期前：保持 active
        let mut fresh = trial(exp);
        assert!(!is_expired(&fresh, now - 600));
        assert!(!enforce_expiry(&mut fresh, now - 600));
        assert_eq!(fresh.status, "active");
        assert!(fresh.is_unlocked());

        // 到期后（离线、当天已校验过）：立即熔断
        let mut ent = trial(exp);
        assert!(is_expired(&ent, now));
        assert!(enforce_expiry(&mut ent, now));
        assert_eq!(ent.status, "expired");
        assert!(!ent.is_unlocked());
    }

    /// 【APP23 任务2.2】断网激活：reqwest 原始报错含完整验证接口 URL，
    /// 脱敏后必须是纯中文提示，绝不能出现 http 或 prism.sarl
    #[test]
    fn test_sanitize_license_error_strips_urls() {
        let raw = "error sending request for url (https://prism.sarl/api/license/activate): client error (Connect)";
        let out = sanitize_license_error(raw);
        assert_eq!(out, "网络连接失败，请检查网络设置后重试");
        assert!(!out.contains("http"));
        assert!(!out.contains("prism.sarl"));

        // 非网络类错误：仅剥离 URL 片段，保留其余可读信息
        let raw2 = "激活未通过 for url (https://prism.sarl/api/license/activate) HTTP 403";
        let out2 = sanitize_license_error(raw2);
        assert!(!out2.contains("http"));
        assert!(!out2.contains("prism.sarl"));

        // 超时走统一文案
        let out3 = sanitize_license_error("operation timed out");
        assert_eq!(out3, "连接服务器超时，请检查网络后重试");
    }

    #[test]
    fn lifetime_plan_never_expires() {
        let exp = parse_expires_at("2026-10-21 18:43").unwrap();
        let mut ent = trial(exp);
        ent.plan = Some("team".into());
        ent.kind = Some("lifetime".into());
        assert!(!is_expired(&ent, exp + 86_400));
        assert!(!enforce_expiry(&mut ent, exp + 86_400));
        assert_eq!(ent.status, "active");
    }

    #[test]
    fn clock_rollback_locks_cache() {
        let exp = parse_expires_at("2026-10-21 18:43").unwrap();
        let now = now_secs();
        let mut cache = CachedLicense {
            license: "KEY".into(),
            email: "a@b.com".into(),
            synced_on: String::new(),
            // 高水位线远超前于当前系统时间 → 判定为人为回拨
            max_seen_unix: now + CLOCK_ROLLBACK_TOLERANCE + 60,
            token_issued_at: now,
            token_expires_at: now + 86_400,
            baseline_revoked_before: 0,
            activated_at: 0,
            entitlement: trial(exp),
        };
        normalize_cache(&mut cache);
        assert_eq!(cache.entitlement.status, "expired");
        // 高水位线绝不回退
        assert!(cache.max_seen_unix >= now + CLOCK_ROLLBACK_TOLERANCE + 60);
    }

    /// 【APP48 任务6】Alpha 内测授权：plan 虽是 pro，但必须按订阅+到期展示，
    /// 绝不能被渲染成「买断/永久」，且云端同步恒不可用。
    #[test]
    fn alpha_license_not_lifetime_and_sync_off() {
        let exp = parse_expires_at("2026-12-31 23:59").unwrap();
        let ent = map_entitlement(
            "pro",
            "active",
            Some(exp),
            Some(1),
            Some(1),
            true, // 服务端即便返回可同步，Alpha 也必须关闭
            true,
            None,
        );
        assert_eq!(ent.kind.as_deref(), Some("subscription"));
        assert!(ent.alpha, "alpha 标记必须保真传给前端");
        assert!(!ent.sync_available, "Alpha 内测授权不允许云端同步");
        assert_eq!(ent.status, "active");
        assert!(exp > now_secs(), "内测授权按到期时间正常失效");
    }

    /// 【APP48 任务4】隐身白名单：prism.sarl 与其 DoH 解析 IP 必须命中。
    #[test]
    fn stealth_guard_hides_domain_and_ip() {
        remember_stealth_ip("203.0.113.9");
        assert!(is_stealth_protected_host_or_ip("prism.sarl"));
        assert!(is_stealth_protected_host_or_ip("203.0.113.9"));
        assert!(is_stealth_protected_host_or_ip("https://prism.sarl/api/x"));
        assert!(!is_stealth_protected_host_or_ip("example.com"));
        assert!(!is_stealth_protected_host_or_ip("8.8.8.8"));
        assert!(stealth_ips_snapshot().iter().any(|ip| ip == "203.0.113.9"));
    }

    /// 服务端真实令牌中的 licenseRef 固定向量（已核对一致）
    #[test]
    fn license_ref_matches_server_fixed_vector() {
        assert_eq!(license_ref("ASKC-LDP2-M4VT-ZSBU"), "02d716abf16c817c");
    }

    /// 只允许 trim，严禁大小写转换：哈希输入必须与请求体 license_key 完全一致
    #[test]
    fn license_ref_trims_but_preserves_case() {
        assert_eq!(license_ref("  ASKC-LDP2-M4VT-ZSBU  "), "02d716abf16c817c");
        assert_ne!(license_ref("askc-ldp2-m4vt-zsbu"), "02d716abf16c817c");
    }

    /// 【APC4 任务1.1】首次安装按平台采集硬件/系统级特征源并 SHA-256；
    /// 落盘仅保存哈希与来源，绝不保存原始硬件标识；二次读取必须复用同一 ID。
    #[test]
    fn apc4_device_id_is_stable_and_hashed() {
        let dir =
            std::env::temp_dir().join(format!("prism-device-id-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let first = device_id(&dir).expect("device id");
        assert_eq!(first.len(), 64, "必须是 64 位 hex");
        assert!(
            first
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        let second = device_id(&dir).expect("device id again");
        assert_eq!(first, second, "已存在的 device.json 必须复用，绝不重新生成");

        let raw = std::fs::read_to_string(dir.join("device.json")).expect("device.json");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("json");
        let source = v
            .get("source")
            .and_then(|s| s.as_str())
            .expect("source 字段");
        assert!(
            matches!(source, "hardware-sha256" | "random-uuid-v4"),
            "来源只能是硬件哈希或持久化随机兜底"
        );
        // 原始硬件标识绝不落盘（只允许 64 位哈希）
        let lower = raw.to_lowercase();
        for banned in [
            "machineguid",
            "ioplatformuuid",
            "serialnumber",
            "android_id",
        ] {
            assert!(!lower.contains(banned), "严禁落盘原始硬件标识：{banned}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 【APC4 任务1.3】isTokenUsable 四重判定：valid / device_bound /
    /// revoked_before / tokenExpiresAt 任一不满足都必须判为不可用。
    #[test]
    fn apc4_is_token_usable_four_way_check() {
        let issued = 1_000_000_i64;
        let exp = issued + 86_400;
        // 基线：全部满足
        assert!(is_token_usable(
            true,
            Some(true),
            Some(0),
            issued,
            exp,
            Some(issued + 60)
        ));
        // 1) valid=false
        assert!(!is_token_usable(
            false,
            Some(true),
            Some(0),
            issued,
            exp,
            None
        ));
        // 2) device_bound=false（管理后台解绑）
        assert!(!is_token_usable(
            true,
            Some(false),
            Some(0),
            issued,
            exp,
            None
        ));
        // 3) 令牌早于吊销时间（用未来的 server_time 验证确实由 revoked_before 触发而非过期触发）
        assert!(!is_token_usable(
            true,
            Some(true),
            Some(issued + 1),
            issued,
            exp,
            Some(issued + 60)
        ));
        // 4) 令牌自身过期（以服务端时间校正）
        assert!(!is_token_usable(
            true,
            Some(true),
            Some(0),
            issued,
            exp,
            Some(exp)
        ));
        // 旧缓存无令牌元数据：只做前三重判定
        assert!(is_token_usable(true, None, None, 0, 0, Some(exp + 1)));
    }

    /// 【APC4 任务1.2】试用版与 Alpha 内测版必须在本地前置拦截，
    /// 只有正式 Pro / 买断允许自助反激活。
    #[test]
    fn apc4_unbind_blocked_for_trial_and_alpha() {
        assert!(unbind_blocked_reason(Some("free"), false).is_some());
        assert!(unbind_blocked_reason(Some("pro"), true).is_some());
        assert!(unbind_blocked_reason(Some("team"), false).is_none());
        assert!(unbind_blocked_reason(Some("pro"), false).is_none());
    }

    // ---------- APC6 任务1.1 重激活防掉授权 回归测试 ----------

    /// 【APC6 任务1.1】重激活后，服务端返回的 revoked_before 若**等于**
    /// baseline（激活时刻已有），不得被判定为新吊销。
    #[test]
    fn apc6_reactivation_not_mistaken_as_new_revocation() {
        // baseline 和服务端返回一样 → 老基线，不是新吊销
        assert!(!is_new_revocation(Some(5000), 5000, 5000));
        // baseline 大于服务端返回 → 服务端回退了，不是新吊销
        assert!(!is_new_revocation(Some(3000), 5000, 5000));
        // 服务端新 revoked_before 早于 issued_at+5s 窗口 → 不是本次激活之后的事件
        assert!(!is_new_revocation(Some(4999), 0, 5000));
        assert!(!is_new_revocation(Some(5004), 0, 5000));
        // 服务端新 revoked_before 晚于 issued_at+5s → 真新吊销
        assert!(is_new_revocation(Some(5006), 0, 5000));
        // issued_at+5s 等于 server revoked_before → 仍在保护窗口内，不算新吊销
        assert!(!is_new_revocation(Some(5005), 0, 5000));
        // 无服务端返回 → 绝不主动判定吊销
        assert!(!is_new_revocation(None, 5000, 5000));
    }

    /// 【APC6 任务1.1】issued_at 为 0 时无法对比，且服务端有新基线 → 视为吊销
    #[test]
    fn apc6_zero_issued_at_with_growing_baseline_is_revocation() {
        assert!(is_new_revocation(Some(3000), 1000, 0));
        assert!(!is_new_revocation(Some(1000), 1000, 0));
    }

    /// 【APC6 任务1.2】15 秒激活保护窗口
    #[test]
    fn apc6_new_activation_grace_window() {
        // 模拟 CachedLicense.activated_at 刚刚写入
        let mut cache = CachedLicense {
            license: "k".into(),
            email: String::new(),
            synced_on: String::new(),
            max_seen_unix: 0,
            token_issued_at: 0,
            token_expires_at: 0,
            baseline_revoked_before: 0,
            activated_at: now_secs(),
            entitlement: EntitlementStatus::inactive(),
        };
        assert!(in_new_activation_grace(&cache));
        // activated_at = 0（旧缓存 / 未激活）→ 不在保护期
        cache.activated_at = 0;
        assert!(!in_new_activation_grace(&cache));
        // 老激活（60 秒前）→ 保护期已过
        cache.activated_at = now_secs() - 60;
        assert!(!in_new_activation_grace(&cache));
    }

    /// 【APC6 任务1.1】时间戳规范化：毫秒自动转换为秒
    #[test]
    fn apc6_normalize_ts_handles_millis() {
        assert_eq!(
            normalize_ts_millis_to_sec(Some(1_700_000_000_000)),
            Some(1_700_000_000)
        );
        assert_eq!(
            normalize_ts_millis_to_sec(Some(1_700_000_000)),
            Some(1_700_000_000)
        );
        assert_eq!(normalize_ts_millis_to_sec(Some(0)), None);
        assert_eq!(normalize_ts_millis_to_sec(None), None);
    }

    /// 【ACP7 任务2】used_seats=2 / max_seats=3：
    /// 顶层与 signed.payload 双源多别名都能解析，且 /api/app/check
    /// 的 runtime 合并绝不能把 used_seats 覆盖/清空。
    #[test]
    fn acp7_seat_parse_and_app_check_never_resets_used_seats() {
        let root = serde_json::json!({ "used_seats": 2, "max_seats": 3 });
        assert_eq!(extract_seat(&root, USED_SEAT_KEYS), Some(2));
        assert_eq!(extract_seat(&root, MAX_SEAT_KEYS), Some(3));
        // 别名 + 字符串数字（服务端不同版本）
        let alias = serde_json::json!({
            "usedSeats": "2",
            "active_seats": 2,
            "bound_devices": 2,
            "maxSeats": 3,
            "seat_limit": 3,
        });
        assert_eq!(extract_seat(&alias, USED_SEAT_KEYS), Some(2));
        assert_eq!(extract_seat(&alias, MAX_SEAT_KEYS), Some(3));

        let mut ent = map_entitlement("pro", "active", None, Some(3), Some(2), true, false, None);
        assert_eq!(ent.max_seats, Some(3));
        assert_eq!(ent.used_seats, Some(2));

        // app/check 不携带席位 → 必须原样保留 2/3
        crate::core::app_control::merge_runtime_seats(&mut ent, None);
        assert_eq!((ent.max_seats, ent.used_seats), (Some(3), Some(2)));
        // runtime 明确返回 max=5 时只更新 max，used 保持不变
        crate::core::app_control::merge_runtime_seats(&mut ent, Some(5));
        assert_eq!((ent.max_seats, ent.used_seats), (Some(5), Some(2)));

        // Alpha 内测恒为 1/1
        let mut alpha = map_entitlement("pro", "active", None, Some(1), Some(1), false, true, None);
        crate::core::app_control::merge_runtime_seats(&mut alpha, None);
        assert_eq!((alpha.max_seats, alpha.used_seats), (Some(1), Some(1)));
    }

    #[test]
    fn seat_counts_support_nested_containers_and_device_arrays() {
        let nested = serde_json::json!({
            "valid": true,
            "data": {
                "seat_limit": 3,
                "devices": [
                    { "device_id": "a", "status": "active" },
                    { "device_id": "b", "bound": true },
                    { "device_id": "c", "status": "unbound" }
                ]
            }
        });
        assert_eq!(extract_seat_counts(&nested), (Some(3), Some(2)));

        let active_alias = serde_json::json!({
            "max_devices": "5",
            "active_devices": 2
        });
        assert_eq!(extract_seat_counts(&active_alias), (Some(5), Some(2)));

        let mut ent = map_entitlement("pro", "active", None, Some(3), Some(1), true, false, None);
        crate::core::app_control::merge_runtime_seats_full(&mut ent, Some(3), Some(2));
        assert_eq!((ent.max_seats, ent.used_seats), (Some(3), Some(2)));
        // 解绑后服务端同步回 1/3，必须实时回落
        crate::core::app_control::merge_runtime_seats_full(&mut ent, Some(3), Some(1));
        assert_eq!((ent.max_seats, ent.used_seats), (Some(3), Some(1)));
    }
}
