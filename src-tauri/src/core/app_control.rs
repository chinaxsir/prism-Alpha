//! APP 远程管控 + 设备解绑实时感知（app-control-api.md + client-runtime-perception.md）。
//!
//! 每次 `/api/app/check`（启动单次）或 `/api/app/heartbeat`（每 5 分钟一次）请求：
//!   1. 携带 `device_id`（64 位 hex）+ `install_id`（36 位 UUID）+ license_key
//!   2. 服务端在请求体 `device_id` 存在时返回 `runtime` 对象：
//!      - `device_bound=true`：设备仍在绑定表；`false` = 已被官网解绑；
//!      - `subscription_active=false`：订阅已过期；
//!      - `plan`（free/pro/team）+ `expires_at` + `max_seats`。
//!      请求体缺 device_id → `runtime.device_bound=null` → 旧版兼容路径，
//!      客户端此时不做任何降级（APP-7 任务2.2）。
//!   3. 客户端按 `runtime` 执行授权级熔断（解绑删缓存，过期只改状态）。
//!   4. allowed=false 是管控级阻断（版本封锁/用户封锁），与 runtime 独立处理。
//!
//! 请求体仅携带非敏感元数据，绝不包含任何用户流量内容或地址信息。

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use tauri::{AppHandle, Emitter, Manager};
use tracing::warn;

use super::license;
use super::license::EntitlementStatus;
use super::state::{AppState, CoreStatus};

// ---------------- 请求/响应结构 ----------------

/// `/api/app/check` / `/api/app/heartbeat` 请求体（APP-7 任务2.2）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppCheckRequest {
    pub platform: String,
    /// 可选架构标识（arm64 / x64），供 Stage 2 精准匹配 macos-arm64 / macos-x64 安装包；旧服务端自动忽略
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    pub device_model: String,
    pub os_version: String,
    pub app_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_key: Option<String>,
    /// Alpha 内测 Key 显式声明（app-control-api.md §1；同时保留在 license_key 兼容）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpha_license_key: Option<String>,
    /// 36 字符 UUID v4（首次安装生成；卸载重装变新值）
    pub install_id: String,
    /// 64 位小写 hex SHA-256 硬件指纹（同机重装不变，跨安装一致）
    pub device_id: String,
}

/// 权威 runtime 感知对象（client-buyout-version-management.md §2）
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuntimePerception {
    #[serde(default)]
    pub plan: Option<String>,
    /// 【APC 任务3】订阅是否有效。三态：Some(true)=有效、Some(false)=已过期、
    /// None=字段缺失（旧版/服务端未下发）。**缺失时严禁判定为过期**。
    #[serde(default)]
    pub subscription_active: Option<bool>,
    pub expires_at: Option<String>,
    /// 验签通过的 signed.payload 中的 expiresAt（Unix 秒），优先于未签名字符串
    #[serde(skip)]
    pub expires_at_unix: Option<i64>,
    #[serde(default)]
    pub max_seats: Option<u32>,
    /// 已用席位数（若服务端 /api/app/check 或 /heartbeat 下发则直接实时同步）
    #[serde(default)]
    pub used_seats: Option<u32>,
    /// true=已绑定, false=已被官网解绑, null=请求未传 device_id（旧版）
    pub device_bound: Option<bool>,

    // ---------- 买断版本范围（client-buyout-version-management.md §2.2）----------
    /// 官网授权可覆盖的最新主版本号（如 4 表示买断 1~4 都有效）
    #[serde(default)]
    pub included_major: Option<u32>,
    /// 买断购买当时的稳定版本号快照（仅作界面展示，不参与授权放行判定）
    #[serde(default)]
    pub purchased_version: Option<String>,
    /// 服务端当前最新大版本号
    #[serde(default)]
    pub current_major: Option<u32>,
    /// 当前 APP 是否在买断版本范围内：
    /// - true 或 None → 正常；
    /// - false → 超出买断范围，Pro 功能受限 + 弹升级引导，但 APP 继续可用。
    #[serde(default)]
    pub version_in_scope: Option<bool>,

    /// 【APP48 任务6】Alpha 内测授权：true 时按 Pro 放行，但云端同步不可用。
    #[serde(default)]
    pub alpha: bool,

    /// 捕获服务端可能下发的扩展别名字段（如 active_devices / bound_devices / devices 等）
    #[serde(flatten, default)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl RuntimePerception {
    /// 提取 `(max_seats, used_seats)`：显式字段优先，其余走通用别名与设备列表计数兜底
    pub(crate) fn extracted_seats(&self) -> (Option<u32>, Option<u32>) {
        if self.max_seats.is_some() && self.used_seats.is_some() {
            return (self.max_seats, self.used_seats);
        }
        let extra_val = serde_json::Value::Object(self.extra.clone());
        let (e_max, e_used) = license::extract_seat_counts(&extra_val);
        (self.max_seats.or(e_max), self.used_seats.or(e_used))
    }

    pub(crate) fn resolved_expires_at(&self) -> Option<i64> {
        self.expires_at_unix.or_else(|| {
            self.expires_at
                .as_deref()
                .and_then(license::parse_expires_at)
        })
    }
}

fn default_policy_status() -> String {
    "ok".to_string()
}

fn default_enforce_mode() -> String {
    "graceful".to_string()
}

fn default_channel() -> String {
    "stable".to_string()
}

/// 商业化四级版本生命周期策略（与 /api/app/check & /api/app/heartbeat 响应对齐；
/// 服务端未部署 Stage 2 时由 /api/downloads + /api/changelog 自动富化兜底）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VersionPolicy {
    /// "ok" | "optional" | "warn" | "force"
    #[serde(default = "default_policy_status")]
    pub status: String,
    /// "graceful"（不强杀在途连接，断开/下次启动拦截）| "immediate"（立即停内核）
    #[serde(default = "default_enforce_mode", alias = "enforce_mode")]
    pub enforce_mode: String,
    /// "stable" | "alpha"
    #[serde(default = "default_channel")]
    pub channel: String,
    /// 本机当前 APP 版本号（如 "0.4.38"）
    #[serde(default, alias = "current_version")]
    pub current_version: String,
    /// 目标最新版本号（如 "0.4.39"）
    #[serde(default, alias = "latest_version")]
    pub latest_version: Option<String>,
    /// 最低允许版本号（如 "0.4.38"）
    #[serde(default, alias = "min_version")]
    pub min_version: Option<String>,
    /// 宽限期截止时间（ISO 8601 UTC，warn 阶段用于倒计时，超时自动升格为 force）
    #[serde(default, alias = "deadline_at")]
    pub deadline_at: Option<String>,
    /// 标题（可选，空时前端使用双语商业默认标题）
    #[serde(default)]
    pub title: Option<String>,
    /// 中文摘要（可选）
    #[serde(default)]
    pub summary: Option<String>,
    /// 英文摘要（可选）
    #[serde(default, alias = "summary_en")]
    pub summary_en: Option<String>,
    /// 更新亮点（中文，最多 4 条）
    #[serde(default)]
    pub highlights: Vec<String>,
    /// 更新亮点（英文，最多 4 条）
    #[serde(default, alias = "highlights_en")]
    pub highlights_en: Vec<String>,
    /// 平台精准下载入口（稳定版直链或下载页；Alpha 统一指向 /alpha 避免未登录直链 401）
    #[serde(default, alias = "download_url")]
    pub download_url: Option<String>,
    /// 兜底网页地址（始终可点击或复制）
    #[serde(default, alias = "web_url")]
    pub web_url: Option<String>,
    /// 更新日志页面链接
    #[serde(default, alias = "release_notes_url")]
    pub release_notes_url: Option<String>,
    /// 安装包 SHA-256 校验值（64 位 hex，桌面端应用内下载自动校验；旧服务端缺省为 None）
    #[serde(default, alias = "checksum", alias = "file_sha256")]
    pub sha256: Option<String>,
    /// 安装包预期字节大小（用于下载进度估算）
    #[serde(default, alias = "file_size", alias = "size")]
    pub file_size: Option<u64>,
    /// 买断跨大版本提示（仅当主线存在高于 included_major 的大版本时由服务端下发；
    /// 此时 latest_version / download_url 已自动封顶在授权覆盖范围内）
    #[serde(default, alias = "buyout_upgrade", skip_serializing_if = "Option::is_none")]
    pub buyout_upgrade: Option<BuyoutUpgradeNotice>,
}

/// 买断版跨大版本可选升级与授权内兜底下载元数据
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BuyoutUpgradeNotice {
    #[serde(default)]
    pub available: bool,
    #[serde(default, alias = "included_major")]
    pub included_major: u32,
    #[serde(default, alias = "latest_major")]
    pub latest_major: u32,
    #[serde(default, alias = "latest_version")]
    pub latest_version: String,
    #[serde(default, alias = "in_scope_latest_version")]
    pub in_scope_latest_version: Option<String>,
    #[serde(default, alias = "in_scope_download_url")]
    pub in_scope_download_url: Option<String>,
    #[serde(default, alias = "upgrade_url")]
    pub upgrade_url: String,
}

/// check/heartbeat 响应
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ControlResponse {
    pub allowed: bool,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub message: String,
    /// Stage 2 结构化版本策略（旧服务端缺省时自动走 /api/downloads + /api/changelog 兜底富化）
    #[serde(default, alias = "versionPolicy")]
    pub version_policy: Option<VersionPolicy>,
    /// APP-7 新增：权威授权态感知（缺字段时旧版兼容不降级）
    #[serde(default)]
    pub runtime: Option<RuntimePerception>,
    /// 【APC8 任务5】app_policy 签名信封：存在时 runtime 只认验签后的 payload，
    /// 未签名的同名字段一律不采信（防止中间人改写解绑/版本范围）。
    #[serde(default)]
    pub signed: Option<crate::core::ed25519_verify::SignedEnvelope>,
}

/// 【APC8 任务5 / 生产对齐】把 app_policy 签名 payload 收敛为权威 runtime。
///
/// 规则：
/// - 全部权威字段直接从验签通过的 `TokenPayload` 读取（已兼容生产 camelCase 与 snake_case）；
/// - `expires_at_unix` 直接承接签名 payload 中已解析的 Unix 秒，不依赖未签名顶层字段；
/// - `device_bound` / `version_in_scope` / `alpha` / `used_seats` 严格仅认签名 payload。
fn policy_runtime(
    payload: &crate::core::ed25519_verify::TokenPayload,
    unsigned: Option<&RuntimePerception>,
) -> RuntimePerception {
    let extra = &payload.extra;
    let expires_at = match payload.expires_at {
        Some(signed_exp) => unsigned
            .and_then(|u| u.expires_at.clone())
            .filter(|s| crate::core::license::parse_expires_at(s) == Some(signed_exp)),
        None => None,
    };
    let (p_max, p_used) = license::extract_seat_counts(extra);
    RuntimePerception {
        plan: payload.plan.clone(),
        subscription_active: payload.subscription_active,
        expires_at,
        expires_at_unix: payload.expires_at,
        max_seats: payload.max_seats.or(p_max),
        used_seats: payload.used_seats.or(p_used),
        device_bound: payload.device_bound,
        included_major: payload.included_major,
        purchased_version: unsigned
            .and_then(|u| u.purchased_version.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from),
        current_major: payload.current_major,
        version_in_scope: payload.version_in_scope,
        alpha: payload.alpha.unwrap_or(false),
        extra: serde_json::Map::new(),
    }
}

/// 当前阻断状态（存于 AppState.control_block）
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ControlBlock {
    pub reason: String,
    pub message: String,
    /// 优雅退场标记：true 表示内核正在运行，不强断当前连接，前端展示顶部横幅，
    /// 用户断开或重启 APP 后再进入全屏升级引导卡。
    #[serde(default)]
    pub pending_disconnect: bool,
    /// 关联版本生命周期策略（version_blocked 场景下包含版本对比/更新要点/下载地址）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_policy: Option<VersionPolicy>,
    /// 终端短标识（device_blocked / user_blocked 时展示前 8 位大写短码，便于提交工单排查）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_short_id: Option<String>,
}

/// 手动重检返回的完整管控与版本策略快照
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppControlSnapshot {
    pub control_block: Option<ControlBlock>,
    pub version_policy: Option<VersionPolicy>,
}

/// 【APC 任务4】管控原因完整集合（与 app-control-api.md §3 判定优先级一致）。
/// 服务端返回的原始 reason 必须原样保留，严禁把未知原因静默伪装成 version_blocked。
const REASON_DEVICE: &str = "device_blocked";
const REASON_USER: &str = "user_blocked";
const REASON_VERSION: &str = "version_blocked";
/// 服务端 reason 为空/未知时的通用兜底标识（仅用于 UI 通用文案）
const REASON_GENERIC: &str = "blocked";

/// reason 归一化：只做 trim 与空值兜底，绝不改写服务端已给出的原始原因
fn normalize_block_reason(raw: &str) -> String {
    let r = raw.trim();
    if r.is_empty() {
        REASON_GENERIC.to_string()
    } else {
        r.to_string()
    }
}

fn default_message(reason: &str) -> String {
    match reason {
        REASON_DEVICE => "当前终端已被限制使用，如有疑问请联系客服工单。".to_string(),
        REASON_USER => "当前授权账号已被限制使用，如有疑问请联系客服工单。".to_string(),
        REASON_VERSION => {
            "当前 APP 版本已停止支持，请前往 https://prism.sarl 下载更新最新版本后继续使用。"
                .to_string()
        }
        _ => {
            "当前 APP 已被限制使用，请前往 https://prism.sarl 查看详细信息或联系客服。".to_string()
        }
    }
}

// ---------------- 离线 runtime 缓存 ----------------

fn runtime_cache_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("runtime_cache.json")
}

/// 把最新 runtime 落到本地（供断网离线兜底：启动时读一次再做降级判断）
pub fn persist_runtime(data_dir: &std::path::Path, runtime: &RuntimePerception) {
    let Ok(raw) = serde_json::to_string(&serde_json::json!({
        "runtime": runtime,
        "saved_at": license::now_secs(),
    })) else {
        return;
    };
    let _ = super::store::atomic_write(&runtime_cache_path(data_dir), raw.as_bytes());
}

/// 读取离线 runtime 缓存（返回 (runtime, saved_at_unix_secs)；无缓存时返回 None）
pub fn load_runtime_cache(data_dir: &std::path::Path) -> Option<(RuntimePerception, i64)> {
    let raw = std::fs::read_to_string(runtime_cache_path(data_dir)).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let runtime: RuntimePerception = serde_json::from_value(v.get("runtime")?.clone()).ok()?;
    let saved_at = v.get("saved_at").and_then(|v| v.as_i64()).unwrap_or(0);
    Some((runtime, saved_at))
}

// ---------------- 授权剥夺原因持久化（IPA-3 任务2）----------------
//
// 解绑时 license.dat 会被删除，授权到期时 status 只有 expired 一个值，
// 两种情况的「原因」都无法从授权文件里还原。若不落盘，用户重启 App 后
// 横幅就消失了，无法引导他去官网重新激活。这里用独立的 revoke_state.json
// 记录最近一次剥夺原因，激活成功 / 恢复有效授权时清除。

fn revoke_state_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("revoke_state.json")
}

pub fn persist_revoke_reason(data_dir: &std::path::Path, reason: &str) {
    let Ok(raw) = serde_json::to_string(&serde_json::json!({
        "reason": reason,
        "saved_at": license::now_secs(),
    })) else {
        return;
    };
    let _ = super::store::atomic_write(&revoke_state_path(data_dir), raw.as_bytes());
}

pub fn load_revoke_reason(data_dir: &std::path::Path) -> Option<String> {
    let raw = std::fs::read_to_string(revoke_state_path(data_dir)).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let reason = v.get("reason")?.as_str()?.to_string();
    if matches!(
        reason.as_str(),
        REVOKE_UNBOUND
            | REVOKE_EXPIRED
            | REVOKE_ALPHA_UNBOUND
            | REVOKE_ALPHA_EXPIRED
            | REVOKE_DEACTIVATED
    ) {
        Some(reason)
    } else {
        None
    }
}

pub fn clear_revoke_reason(data_dir: &std::path::Path) {
    let _ = std::fs::remove_file(revoke_state_path(data_dir));
}

// ---------------- apply_runtime：授权级熔断 ----------------

/// 【APC 任务5】runtime → revoke 原因的纯函数（无副作用，便于单测）。
/// 返回 None 表示授权有效（含 Free、Team 买断、未激活，以及订阅字段缺失的旧版响应）。
///
/// 判定优先级（app-control-api.md §3 / APC 第五阶段）：
/// 1. `device_bound === false` → 设备解绑（Alpha 用独立文案），只降级 Pro，不封禁 APP；
/// 2. 仅当服务端**明确**返回 `subscription_active === false` 且方案为 Pro 时才判定到期；
/// 3. Team 买断恒有效；Free 是正常基础态；`plan === null` 是未激活（Free），
///    均绝不按「授权到期」处理（字段缺失/为 null 不能当成 false）。
fn decide_revoke(runtime: &RuntimePerception) -> Option<&'static str> {
    let plan = runtime.plan.as_deref();
    if runtime.device_bound == Some(false) {
        return Some(if runtime.alpha {
            REVOKE_ALPHA_UNBOUND
        } else {
            REVOKE_UNBOUND
        });
    }
    if matches!(runtime.subscription_active, Some(false)) {
        match plan {
            Some("pro") => {
                return Some(if runtime.alpha {
                    REVOKE_ALPHA_EXPIRED
                } else {
                    REVOKE_EXPIRED
                });
            }
            // Alpha 到期后服务端退回未激活态（plan=null），按内测到期处理
            None if runtime.alpha => return Some(REVOKE_ALPHA_EXPIRED),
            // team（永久买断）/ free（基础态）/ 未知方案：不剥夺
            _ => {}
        }
    }
    None
}

/// 【APC4 任务4 / 对齐 client-buyout-version-management.md】买断版本范围判定（纯函数）：
/// 仅买断方案（buyout/team）有意义；`version_in_scope` 显式给出时直接采信，
/// 缺失时用**本机安装版本主版本号**对比 `included_major`（绝不用服务端最新大版本误锁旧版用户）。
fn buyout_out_of_scope(runtime: &RuntimePerception) -> bool {
    buyout_out_of_scope_for_major(runtime, app_major())
}

fn buyout_out_of_scope_for_major(
    runtime: &RuntimePerception,
    installed_major: Option<u32>,
) -> bool {
    if !matches!(runtime.plan.as_deref(), Some("buyout") | Some("team")) || runtime.alpha {
        return false;
    }
    if let Some(v) = runtime.version_in_scope {
        return !v;
    }
    match (installed_major, runtime.included_major) {
        (Some(cur), Some(inc)) => cur > inc,
        _ => false,
    }
}

/// 编译期 APP 主版本号（Cargo.toml version）
fn app_major() -> Option<u32> {
    env!("CARGO_PKG_VERSION").split('.').next()?.parse().ok()
}

/// 根据权威 runtime 执行授权级熔断 + 买断版本范围降级
/// （client-runtime-perception.md §3 与 client-buyout-version-management.md §4 合并入口）。
/// 返回 Some((revoked, message)) 表示发生了授权级动作；买断超出范围（不剥夺授权，
/// 只锁定 Pro 并弹升级引导）写入 `ent.buyout_out_of_scope = true` 并走独立的 `buyout://upgrade`。
pub fn apply_runtime(
    app: &AppHandle,
    state: &AppState,
    data_dir: &std::path::Path,
    runtime: &RuntimePerception,
) -> Option<(bool, String)> {
    persist_runtime(data_dir, runtime);

    let is_unbound = runtime.device_bound == Some(false);
    let in_grace = license::is_in_new_activation_grace(data_dir);

    // ---------- 买断超出版本范围（不剥夺授权，锁定 Pro + 弹升级引导）----------
    let buyout_upgrade_hint = buyout_out_of_scope(runtime);

    if buyout_upgrade_hint {
        // 买断超出版本范围：基础功能与 VPN 继续可用，
        // 但 Pro 高级功能受限（关闭 Pro 专属开关 + entitlement.buyout_out_of_scope=true），
        // 并按主版本一次性弹升级引导；绝不剥夺授权，也不停止内核。
        let had_pro_kernel = has_active_pro_kernel_features(state);
        disable_pro_switches(state);
        spawn_reload_to_strip_pro_if_needed(app, state, had_pro_kernel);
        emit_buyout_upgrade(app, runtime);
    }

    let (was_active, was_alpha, was_free_trial) = {
        let ent = state.entitlement.read();
        (
            ent.status.eq_ignore_ascii_case("active"),
            ent.alpha,
            ent.plan.as_deref() == Some("free") && ent.expires_at.is_some(),
        )
    };

    // 15 秒新激活保护窗口内禁止因服务端旧态误杀刚激活的本机授权
    let revoke_reason = if in_grace {
        None
    } else if let Some(r) = decide_revoke(runtime) {
        Some(r)
    } else if was_active && runtime.plan.is_none() {
        // 本机原为激活态（例如 Alpha 内测到期后服务端退回 plan=null 未激活态）
        Some(if was_alpha {
            REVOKE_ALPHA_EXPIRED
        } else {
            REVOKE_EXPIRED
        })
    } else if was_free_trial
        && runtime.plan.as_deref() == Some("free")
        && runtime.subscription_active == Some(false)
    {
        // 试用版到期（client-buyout-version-management.md §0）
        Some(REVOKE_EXPIRED)
    } else {
        None
    };

    let Some(reason) = revoke_reason else {
        clear_revoke_reason(data_dir);
        sync_entitlement_from_runtime(state, data_dir, runtime, buyout_upgrade_hint);
        return None;
    };

    let (zh, en) = revoke_message(reason);
    persist_revoke_reason(data_dir, reason);

    if !was_active {
        emit_revoked(app, reason, zh, en, None);
        return Some((true, zh.to_string()));
    }

    let entitlement = if is_unbound || (was_alpha && runtime.plan.is_none()) {
        license::deactivate(data_dir)
    } else {
        license::mark_expired(data_dir).unwrap_or_else(EntitlementStatus::inactive)
    };

    let had_pro_kernel = has_active_pro_kernel_features(state);
    state.apply_entitlement(entitlement.clone());
    disable_pro_switches(state);
    spawn_reload_to_strip_pro_if_needed(app, state, had_pro_kernel);
    emit_revoked(app, reason, zh, en, Some(&entitlement));

    if *state.status.read() == CoreStatus::Running {
        tracing::info!(
            "[runtime] Pro 授权被剥夺（reason={reason}），关闭所有 Pro 开关，保留基础 VPN"
        );
    }

    Some((true, zh.to_string()))
}

/// 已提示过的目标主版本（`upgrade_shown_for_v{major}` 的内存版）：
/// 5 分钟心跳会反复带回同一 runtime，必须去重，禁止每次心跳都弹。
static BUYOUT_UPGRADE_SHOWN: std::sync::Mutex<Option<u32>> = std::sync::Mutex::new(None);

/// 广播 `buyout://upgrade`：买断用户超出版本范围时提示一次；
/// 与 revoked 互斥（版本超出不等于授权剥夺），基础 VPN 继续可用、Pro 受限。
pub fn emit_buyout_upgrade(app: &AppHandle, runtime: &RuntimePerception) {
    let major = app_major().or(runtime.current_major).unwrap_or(0);
    let latest_major = runtime.current_major.unwrap_or(major);
    // 同一目标主版本只提示一次（跨重启不去重，但绝不按心跳频率重复）
    {
        let Ok(mut shown) = BUYOUT_UPGRADE_SHOWN.lock() else {
            return;
        };
        if *shown == Some(major) {
            return;
        }
        *shown = Some(major);
    }
    let included = runtime.included_major.unwrap_or(0);
    let zh = format!(
        "您的 Prism 买断授权可覆盖至主版本 v{included}，当前 APP 已升级到 v{major}。Pro 高级功能受限，基础功能继续可用；如需使用后续新版高级特性请前往官网续费。"
    );
    let en = format!(
        "Your buyout covers up to v{included}. You are running v{major}. Pro features are limited while core features stay available. Visit our site to unlock future major versions."
    );
    let _ = app.emit(
        "buyout://upgrade",
        &serde_json::json!({
            "current_major": major,
            "latest_major": latest_major,
            "included_major": included,
            "version_in_scope": runtime.version_in_scope,
            "zh": zh,
            "en": en,
        }),
    );
}

// ---------------- 授权剥夺原因（IPA-3 任务2）----------------

/// 设备被官网解绑（`runtime.device_bound === false`）
pub const REVOKE_UNBOUND: &str = "unbound";
/// 授权时间到期（`runtime.subscription_active === false` 且非买断）
pub const REVOKE_EXPIRED: &str = "expired";
/// 【APC 任务5】Alpha 内测设备绑定失效（`alpha=true` 且 `device_bound=false`）
pub const REVOKE_ALPHA_UNBOUND: &str = "alpha_unbound";
/// 【APC 任务5】Alpha 内测授权到期
pub const REVOKE_ALPHA_EXPIRED: &str = "alpha_expired";
/// 【APC4 任务1.2】用户在本机主动解绑设备（反激活）
pub const REVOKE_DEACTIVATED: &str = "deactivated";

/// 原因 → (中文, 英文) 提示文案。前端按 reason 精准渲染，禁止复用同一句。
pub fn revoke_message(reason: &str) -> (&'static str, &'static str) {
    if reason == REVOKE_ALPHA_UNBOUND {
        (
            "Alpha 内测设备绑定已失效，Pro 功能已自动停止。请前往官网控制台确认绑定，或联系内测负责人重新绑定。",
            "Your Alpha test device binding is no longer valid. Pro features have been stopped. Please check the console or contact the Alpha coordinator to re-bind.",
        )
    } else if reason == REVOKE_ALPHA_EXPIRED {
        (
            "Alpha 内测授权已到期，Go AIM / Go Lan / Go Cus 与连接监控等 Pro 功能已自动停止。请联系内测负责人续期。",
            "Your Alpha test license has expired. Pro features (Go AIM / Go Lan / Go Cus / Connections) have been stopped. Please contact the Alpha coordinator to renew.",
        )
    } else if reason == REVOKE_UNBOUND {
        (
            "当前设备已在官网控制台解除绑定，Go AIM / Go Lan / Go Cus 与连接监控等 Pro 功能已自动停止。请前往「设置 → Prism Pro」重新激活。",
            "This device has been unbound from your account. Pro features (Go AIM / Go Lan / Go Cus / Connections) have been stopped. Please re-activate in Settings → Prism Pro.",
        )
    } else if reason == REVOKE_DEACTIVATED {
        (
            "本机授权已解绑，席位已释放，Pro 功能已自动停止。可在其他设备登录使用，或在本机重新激活。",
            "This device has been deactivated and its seat released. Pro features have been stopped. You can activate on another device or re-activate here.",
        )
    } else {
        (
            "授权已到期，Go AIM / Go Lan / Go Cus 与连接监控等 Pro 功能已自动停止。请前往「设置 → Prism Pro」续期后恢复。",
            "Your license has expired. Pro features (Go AIM / Go Lan / Go Cus / Connections) have been stopped. Please renew in Settings → Prism Pro.",
        )
    }
}

/// 广播 `pro://revoked`：payload 携带 reason + zh/en 双语文案，
/// 前端按 reason 渲染对应横幅，绝不再把解绑显示成「授权已到期」。
pub fn emit_revoked(
    app: &AppHandle,
    reason: &str,
    zh: &str,
    en: &str,
    entitlement: Option<&EntitlementStatus>,
) {
    let _ = app.emit(
        "pro://revoked",
        &serde_json::json!({
            "reason": reason,
            "zh": zh,
            "en": en,
            "unbound": reason == REVOKE_UNBOUND,
            "expired": reason == REVOKE_EXPIRED,
            "entitlement": entitlement,
        }),
    );
}

fn sync_entitlement_from_runtime(
    state: &AppState,
    data_dir: &std::path::Path,
    runtime: &RuntimePerception,
    buyout_out_of_scope: bool,
) {
    let mut ent = state.entitlement.read().clone();
    // 【APP48 任务6】runtime.alpha 需保真：内测授权 plan 可能也是 pro/team，
    // 但绝不能渲染成买断/永久，且必须关闭云端同步。
    ent.alpha = runtime.alpha;
    if ent.alpha {
        ent.sync_available = false;
    }
    let Some(plan) = runtime.plan.clone() else {
        // 【APC 任务5】plan=null = 未激活/Free 基线：只做静默降级，
        // 绝不显示成「授权到期」（服务端未提供方案 ≠ 服务端明确判定失效）。
        ent.plan = None;
        ent.kind = None;
        ent.status = "inactive".into();
        ent.sync_available = false;
        ent.included_major = None;
        ent.purchased_version = None;
        ent.version_in_scope = None;
        ent.buyout_out_of_scope = false;
        ent.last_verified_at = license::now_secs();
        state.apply_entitlement(ent);
        return;
    };
    let is_team = plan.eq_ignore_ascii_case("team") && !ent.alpha;
    let is_free = plan.eq_ignore_ascii_case("free");
    ent.plan = Some(plan.clone());
    ent.kind = Some(if is_team { "lifetime" } else { "subscription" }.into());
    ent.included_major = if is_team {
        runtime.included_major.or(ent.included_major)
    } else {
        None
    };
    ent.purchased_version = if is_team {
        runtime
            .purchased_version
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or(ent.purchased_version)
    } else {
        None
    };
    ent.version_in_scope = runtime.version_in_scope;
    ent.buyout_out_of_scope = buyout_out_of_scope;
    // 【ACP7 任务2】runtime 明确返回 max_seats / used_seats 时立即实时更新；
    // 缺失时保留 /api/license/status 同步下来的实时值，严禁被清空成 None。
    let (rt_max, rt_used) = runtime.extracted_seats();
    merge_runtime_seats_full(&mut ent, rt_max, rt_used);
    if is_team {
        ent.expires_at = None;
    } else if let Some(exp) = runtime.resolved_expires_at() {
        ent.expires_at = Some(exp);
    }
    if is_free {
        // 试用版（plan=free）：不含云端同步权益；仅在持有有效未过期试用到期时间且
        // subscription_active != Some(false) 时保持 active，否则回落 inactive 并关闭 Pro 开关。
        ent.sync_available = false;
        let active_trial = runtime.subscription_active != Some(false)
            && ent
                .expires_at
                .map(|exp| exp > license::now_secs())
                .unwrap_or(false);
        if active_trial {
            ent.status = "active".into();
        } else {
            ent.status = "inactive".into();
            disable_pro_switches(state);
        }
    } else if !ent.status.eq_ignore_ascii_case("active") {
        ent.status = "active".into();
    }
    ent.last_verified_at = license::now_secs();
    license::sync_cache_from_runtime(data_dir, &ent);
    state.apply_entitlement(ent);
}

/// 【ACP7 任务2】/api/app/check 席位合并规则（纯函数，便于单测）：
/// - runtime 只在明确返回 max_seats / used_seats 时才覆盖，None 绝不能清空 status 同步值；
/// - Alpha 内测恒为 1/1；正式授权 max 缺失按 1、used 缺失按 1。
#[cfg(test)]
pub(crate) fn merge_runtime_seats(
    ent: &mut crate::core::license::EntitlementStatus,
    runtime_max_seats: Option<u32>,
) {
    merge_runtime_seats_full(ent, runtime_max_seats, None);
}

pub(crate) fn merge_runtime_seats_full(
    ent: &mut crate::core::license::EntitlementStatus,
    runtime_max_seats: Option<u32>,
    runtime_used_seats: Option<u32>,
) {
    if let Some(max) = runtime_max_seats {
        ent.max_seats = Some(max);
    }
    if ent.alpha {
        ent.max_seats = runtime_max_seats.or(Some(1));
        ent.used_seats = runtime_used_seats.or(Some(1));
    } else {
        if ent.max_seats.is_none() {
            ent.max_seats = Some(1);
        }
        if let Some(used) = runtime_used_seats {
            ent.used_seats = Some(used);
        } else if ent.used_seats.is_none() {
            ent.used_seats = Some(1);
        }
    }
}

/// 检测当前运行中的内核是否已挂载 Pro 专属路由/隧道/桌面 TUN。
fn has_active_pro_kernel_features(state: &AppState) -> bool {
    let lan_on = state.go_lan.read().enabled;
    let cus_on = state.go_cus.read().enabled;
    let has_rules = !super::store::load_custom_rules(&state.data_dir).is_empty();
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    let desktop_tun = *state.mode.read() == super::state::RunMode::Tun;
    #[cfg(any(target_os = "ios", target_os = "android"))]
    let desktop_tun = false;
    lan_on || cus_on || has_rules || desktop_tun
}

/// 若内核运行中且已挂载 Pro 专属功能，异步重载剥离 Pro 路由/隧道，保留基础免费 VPN。
fn spawn_reload_to_strip_pro_if_needed(app: &AppHandle, state: &AppState, had_pro_kernel: bool) {
    if had_pro_kernel && *state.status.read() == CoreStatus::Running {
        let app_reload = app.clone();
        tauri::async_runtime::spawn(async move {
            let st = app_reload.state::<AppState>();
            if let Err(e) = crate::ipc::commands::reload_running_core(&app_reload, &st).await {
                warn!("[runtime] 授权降级后热重载剥离 Pro 配置失败: {e}");
            }
        });
    }
}

/// 关闭所有 Pro 专属开关（Go AIM / Go Lan / Go Cus）并持久化，
/// 保证解绑/到期后重启不会被磁盘上的旧开关重新打开。
pub(crate) fn disable_pro_switches(state: &AppState) {
    // 幂等：仅在确有开关处于开启状态时写盘。
    // Free 方案每次心跳都会走到这里，无条件写盘会造成配置抖动与无谓 IO。
    let aim_on = state.settings.read().go_aim_enabled;
    if aim_on {
        let mut settings = state.settings.read().clone();
        settings.go_aim_enabled = false;
        let _ = state.save_settings(settings);
    }

    let lan_on = state.go_lan.read().enabled;
    if lan_on {
        let mut lan = state.go_lan.read().clone();
        lan.enabled = false;
        let _ = crate::core::go_lan::save(&state.data_dir, &lan);
        *state.go_lan.write() = lan;
    }

    let cus_on = state.go_cus.read().enabled;
    if cus_on {
        let mut cus = state.go_cus.read().clone();
        cus.enabled = false;
        let _ = crate::core::go_cus::save(&state.data_dir, &cus);
        *state.go_cus.write() = cus;
    }

    *state.aim_locked_node.write() = None;
}

/// 【APC4 任务1.3】广播 `license://revoked`（新事件）并兼容旧 `pro://revoked`。
/// 60s 在线复核 / activate 后状态变化统一走这里。
pub(crate) fn emit_license_revoked(
    app: &AppHandle,
    reason: &str,
    entitlement: Option<&EntitlementStatus>,
) {
    let (zh, en) = revoke_message(reason);
    let _ = app.emit(
        "license://revoked",
        &serde_json::json!({
            "reason": reason,
            "zh": zh,
            "en": en,
            "entitlement": entitlement,
        }),
    );
    emit_revoked(app, reason, zh, en, entitlement);
}

/// 【APC8 任务3】控制接口返回 401/403：服务端已判定授权失效。
/// 清除本地授权、关闭 Pro 依赖开关并广播撤销；保留免费功能与内核运行
/// （管控级阻断仍只由 `allowed=false` 触发，二者不可混用）。
async fn revoke_on_control_denied(app: &AppHandle, state: &AppState) {
    tracing::warn!("app-control denied (401/403): clearing local license");
    let had_pro_kernel = has_active_pro_kernel_features(state);
    license::clear_cache(&state.data_dir);
    let ent = EntitlementStatus::inactive();
    state.apply_entitlement(ent.clone());
    disable_pro_switches(state);
    spawn_reload_to_strip_pro_if_needed(app, state, had_pro_kernel);
    emit_license_revoked(app, "unauthorized", Some(&ent));
}

// ---------------------------------------------------------------- 设备信息

/// 平台标识（与 app-control-api.md 枚举对齐；Linux 桌面按 windows 兜底）
fn platform_name() -> &'static str {
    #[cfg(target_os = "ios")]
    {
        "ios"
    }
    #[cfg(target_os = "android")]
    {
        "android"
    }
    #[cfg(target_os = "tvos")]
    {
        "tvos"
    }
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        "windows"
    }
}

/// CPU 架构标识（arm64 / x64），供 Stage 2 后端与 /api/downloads 精准区分 macos-arm64 / macos-x64
fn platform_arch() -> Option<&'static str> {
    #[cfg(target_arch = "aarch64")]
    {
        Some("arm64")
    }
    #[cfg(target_arch = "x86_64")]
    {
        Some("x64")
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        None
    }
}

// ---------------- 商业化版本生命周期策略与 /api/downloads + /api/changelog 兜底富化 ----------------

/// 仅接受安全 HTTPS 链接，拒绝 javascript:/file:/http: 等非法跳转协议
fn is_safe_https_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with("https://") && trimmed.len() > "https://".len() && !trimmed.contains(' ')
}

/// 将服务端返回的绝对 URL 或站内相对路径（如 `/download/prism-proxy/ios`）解析为安全 HTTPS URL
fn resolve_prism_url(base: &str, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let resolved = if trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.starts_with('/') {
        format!("{}{}", base.trim_end_matches('/'), trimmed)
    } else {
        return None;
    };
    is_safe_https_url(&resolved).then_some(resolved)
}

/// 语义版本号比较（如 `0.4.35` < `0.4.38`，`v0.4.9` < `0.4.10`）；任一无法解析返回 None
pub(crate) fn compare_semver(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let parse = |s: &str| -> Option<Vec<u32>> {
        let trimmed = s.trim().trim_start_matches(['v', 'V']);
        let core = trimmed.split(['-', '+']).next()?;
        if core.is_empty() {
            return None;
        }
        let nums: Option<Vec<u32>> = core.split('.').map(|p| p.parse::<u32>().ok()).collect();
        nums.filter(|v| !v.is_empty())
    };
    let pa = parse(a)?;
    let pb = parse(b)?;
    let max_len = pa.len().max(pb.len());
    for i in 0..max_len {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => continue,
            ord => return Some(ord),
        }
    }
    Some(std::cmp::Ordering::Equal)
}

/// 将 /api/changelog 的正文拆分为 1~4 条简洁更新要点（支持中英文分号、换行、序号前缀）
pub(crate) fn split_changelog_highlights(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in body.split(['；', ';', '\n']) {
        let cleaned = part
            .trim()
            .trim_start_matches(|c: char| matches!(c, '-' | '•' | '*' | '·'))
            .trim();
        let cleaned = cleaned
            .strip_prefix("1、")
            .or_else(|| cleaned.strip_prefix("2、"))
            .or_else(|| cleaned.strip_prefix("3、"))
            .or_else(|| cleaned.strip_prefix("4、"))
            .or_else(|| cleaned.strip_prefix("1."))
            .or_else(|| cleaned.strip_prefix("2."))
            .or_else(|| cleaned.strip_prefix("3."))
            .or_else(|| cleaned.strip_prefix("4."))
            .unwrap_or(cleaned)
            .trim()
            .trim_end_matches(['。', '.', '；', ';']);
        if cleaned.chars().count() < 2 {
            continue;
        }
        let item: String = cleaned.chars().take(90).collect();
        if !out.contains(&item) {
            out.push(item);
        }
        if out.len() >= 4 {
            break;
        }
    }
    out
}

/// 将 (platform, arch) 映射为官网 /api/downloads 使用的平台标识
pub(crate) fn download_platform_key(platform: &str, arch: Option<&str>) -> &'static str {
    match platform {
        "ios" => "ios",
        "android" => "android",
        "windows" => match arch {
            Some("arm64") => "windows-arm64",
            _ => "windows-x64",
        },
        "macos" => match arch {
            Some("x64") => "macos-x64",
            _ => "macos-arm64",
        },
        _ => "macos-arm64",
    }
}

/// 生成供客服工单定位的 8 位大写短码（不暴露完整硬件指纹）
fn device_short_code(device_id: &str) -> Option<String> {
    let clean: String = device_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    if clean.len() < 4 {
        None
    } else {
        Some(clean.to_ascii_uppercase())
    }
}

/// 是否应启用优雅退场：仅版本强制升级 + enforce_mode != immediate + 内核正在运行时延后强断；
/// 安全风控封禁（device_blocked / user_blocked）与紧急熔断（immediate）恒立即停止内核。
pub(crate) fn should_gracefully_defer_block(
    reason: &str,
    enforce_mode: &str,
    core_running: bool,
) -> bool {
    reason == REASON_VERSION
        && !enforce_mode.eq_ignore_ascii_case("immediate")
        && core_running
}

#[derive(Debug, Clone, Default)]
struct SignedVersionClaims {
    status: Option<String>,
    min_version: Option<String>,
    latest_version: Option<String>,
    deadline_at: Option<String>,
    enforce_mode: Option<String>,
    title: Option<String>,
    summary: Option<String>,
    summary_en: Option<String>,
    download_url: Option<String>,
}

fn extract_signed_version_claims(
    payload: &crate::core::ed25519_verify::TokenPayload,
) -> SignedVersionClaims {
    let pick = |keys: &[&str]| -> Option<String> {
        keys.iter().find_map(|k| {
            payload
                .extra
                .get(*k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
    };
    SignedVersionClaims {
        status: pick(&["versionPolicyStatus", "version_policy_status"]),
        min_version: pick(&["versionPolicyMinVersion", "version_policy_min_version"]),
        latest_version: pick(&["versionPolicyLatestVersion", "version_policy_latest_version"]),
        deadline_at: pick(&["versionPolicyDeadlineAt", "version_policy_deadline_at"]),
        enforce_mode: pick(&["versionPolicyEnforceMode", "version_policy_enforce_mode"]),
        title: pick(&["versionPolicyTitle", "version_policy_title"]),
        summary: pick(&["versionPolicySummary", "version_policy_summary"]),
        summary_en: pick(&["versionPolicySummaryEn", "version_policy_summary_en"]),
        download_url: pick(&["versionPolicyDownloadUrl", "version_policy_download_url"]),
    }
}

// ---------------- 离线抗屏蔽持久化策略缓存 + 签名公开清单求值 ----------------

const POLICY_CACHE_FILE: &str = "app_policy_cache.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CachedSignedPolicy {
    envelope: crate::core::ed25519_verify::SignedEnvelope,
    cached_app_version: String,
    #[serde(default)]
    fallback_policy: Option<VersionPolicy>,
    #[serde(default)]
    max_seen_issued_at: i64,
    #[serde(default)]
    max_seen_unix: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct ManifestMinRule {
    platform: String,
    #[serde(default)]
    min_version: String,
    #[serde(default)]
    recommended_version: Option<String>,
    #[serde(default)]
    warn_below_version: Option<String>,
    #[serde(default)]
    deadline_at: Option<String>,
    #[serde(default)]
    enforce_mode: Option<String>,
    #[serde(default)]
    major_line: Option<u32>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    summary_en: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ManifestBlockedVersion {
    platform: String,
    version: String,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ManifestDownloadEntry {
    #[serde(default)]
    version: String,
    #[serde(default)]
    url: String,
}

#[derive(Debug, Clone, Deserialize)]
struct PublicPolicyManifestResp {
    #[serde(default)]
    signed: Option<crate::core::ed25519_verify::SignedEnvelope>,
}

fn parse_major_u32(ver: &str) -> Option<u32> {
    let trimmed = ver.trim().trim_start_matches(['v', 'V']);
    trimmed.split('.').next()?.parse::<u32>().ok()
}

fn is_nonzero_semver(v: Option<&str>) -> Option<&str> {
    let s = v?.trim();
    if s.is_empty() {
        return None;
    }
    if compare_semver(s, "0.0.0") == Some(std::cmp::Ordering::Equal) {
        return None;
    }
    Some(s)
}

fn max_semver_opt(a: Option<&str>, b: Option<&str>) -> Option<String> {
    let va = is_nonzero_semver(a);
    let vb = is_nonzero_semver(b);
    match (va, vb) {
        (None, None) => None,
        (Some(x), None) => Some(x.to_string()),
        (None, Some(y)) => Some(y.to_string()),
        (Some(x), Some(y)) => match compare_semver(x, y) {
            Some(std::cmp::Ordering::Less) => Some(y.to_string()),
            _ => Some(x.to_string()),
        },
    }
}

/// 有效防回拨单调时钟：即使系统时间被人为调回过去，也不允许压低历史观测高水位线，
/// 彻底防止通过改系统日期绕过 7 天日落宽限期。
pub(crate) fn effective_monotonic_now(system_now: i64, max_seen_unix: i64) -> i64 {
    system_now.max(max_seen_unix)
}

/// 本地严格求值已通过 Ed25519 验签的 `version_manifest` 载荷，产出与服务端完全一致的四级版本策略
/// （仅推荐更新 optional / 7 天日落宽限期 warn / 优雅强制升级 force+graceful / 紧急立即强断 force+immediate）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_version_manifest_claims(
    claims: &crate::core::ed25519_verify::TokenPayload,
    base: &str,
    platform: &str,
    arch: Option<&str>,
    current_version: &str,
    is_alpha: bool,
    buyout_included_major: Option<u32>,
    effective_now: i64,
) -> Option<VersionPolicy> {
    let base_clean = base.trim_end_matches('/');
    let channel = if is_alpha { "alpha" } else { "stable" }.to_string();
    let web_url = if is_alpha {
        format!("{base_clean}/alpha")
    } else {
        format!("{base_clean}/downloads")
    };
    let notes_url = format!("{base_clean}/changelog");

    let min_rules: Vec<ManifestMinRule> = claims
        .extra
        .get("minRules")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let blocked_versions: Vec<ManifestBlockedVersion> = claims
        .extra
        .get("blockedVersions")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let latest_downloads: std::collections::HashMap<String, ManifestDownloadEntry> = claims
        .extra
        .get("latestDownloads")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();

    let want_key = download_platform_key(platform, arch);
    let dl_entry = if is_alpha {
        latest_downloads
            .get(&format!("alpha:{want_key}"))
            .or_else(|| latest_downloads.get(&format!("alpha:{platform}")))
    } else {
        latest_downloads
            .get(want_key)
            .or_else(|| latest_downloads.get(platform))
    };
    let dl_latest = dl_entry
        .map(|d| d.version.trim())
        .filter(|s| !s.is_empty());
    let dl_url = if is_alpha {
        Some(web_url.clone())
    } else {
        dl_entry
            .and_then(|d| resolve_prism_url(base_clean, &d.url))
            .or_else(|| Some(web_url.clone()))
    };

    // 1) 精确版本封禁规则优先（平台精确优先，all 兜底）
    let matched_blocked = blocked_versions
        .iter()
        .find(|b| {
            b.platform.eq_ignore_ascii_case(platform)
                && compare_semver(&b.version, current_version) == Some(std::cmp::Ordering::Equal)
        })
        .or_else(|| {
            blocked_versions.iter().find(|b| {
                b.platform.eq_ignore_ascii_case("all")
                    && compare_semver(&b.version, current_version)
                        == Some(std::cmp::Ordering::Equal)
            })
        });
    if let Some(blk) = matched_blocked {
        return Some(VersionPolicy {
            status: "force".into(),
            enforce_mode: "graceful".into(),
            channel,
            current_version: current_version.into(),
            latest_version: dl_latest.map(String::from),
            min_version: None,
            deadline_at: None,
            title: None,
            summary: blk.note.clone(),
            summary_en: None,
            highlights: Vec::new(),
            highlights_en: Vec::new(),
            download_url: dl_url,
            web_url: Some(web_url),
            release_notes_url: Some(notes_url),
            sha256: None,
            file_size: None,
            buyout_upgrade: None,
        });
    }

    // 2) 分平台四级生命周期策略（平台精确优先，all 兜底）
    let min_rule = min_rules
        .iter()
        .find(|r| r.platform.eq_ignore_ascii_case(platform))
        .or_else(|| min_rules.iter().find(|r| r.platform.eq_ignore_ascii_case("all")));

    let mut min_rule_applies = min_rule.is_some();
    if let (Some(rule), Some(inc_major), Some(cli_major)) = (
        min_rule,
        buyout_included_major,
        parse_major_u32(current_version),
    ) && cli_major <= inc_major
    {
        if let Some(line) = rule.major_line {
            if line != inc_major {
                min_rule_applies = false;
            }
        } else if let Some(min_v) = is_nonzero_semver(Some(&rule.min_version))
            && let Some(min_maj) = parse_major_u32(min_v)
            && min_maj > inc_major
        {
            min_rule_applies = false;
        }
    }

    let enforce_mode = min_rule
        .and_then(|r| r.enforce_mode.as_deref())
        .filter(|m| m.eq_ignore_ascii_case("immediate"))
        .map(|_| "immediate".to_string())
        .unwrap_or_else(|| "graceful".to_string());

    let mut status = "ok".to_string();
    let mut active_deadline: Option<String> = None;

    if min_rule_applies && let Some(rule) = min_rule {
        if let Some(min_v) = is_nonzero_semver(Some(&rule.min_version))
            && compare_semver(current_version, min_v) == Some(std::cmp::Ordering::Less)
        {
            status = "force".into();
        } else if let Some(warn_v) = is_nonzero_semver(rule.warn_below_version.as_deref())
            && compare_semver(current_version, warn_v) == Some(std::cmp::Ordering::Less)
        {
            let expired = rule
                .deadline_at
                .as_deref()
                .and_then(license::parse_expires_at)
                .is_some_and(|dl| effective_now >= dl);
            if expired {
                status = "force".into();
            } else {
                status = "warn".into();
                active_deadline = rule.deadline_at.clone();
            }
        }
    }

    let latest_version = max_semver_opt(
        if min_rule_applies {
            min_rule.and_then(|r| r.recommended_version.as_deref())
        } else {
            None
        },
        max_semver_opt(
            dl_latest,
            if min_rule_applies {
                min_rule.map(|r| r.min_version.as_str())
            } else {
                None
            },
        )
        .as_deref(),
    );

    if status == "ok"
        && let Some(lv) = latest_version.as_deref()
        && compare_semver(current_version, lv) == Some(std::cmp::Ordering::Less)
    {
        status = "optional".into();
    }

    Some(VersionPolicy {
        status,
        enforce_mode,
        channel,
        current_version: current_version.into(),
        latest_version,
        min_version: if min_rule_applies {
            min_rule
                .and_then(|r| is_nonzero_semver(Some(&r.min_version)))
                .map(String::from)
        } else {
            None
        },
        deadline_at: active_deadline,
        title: if min_rule_applies {
            min_rule.and_then(|r| r.title.clone())
        } else {
            None
        },
        summary: if min_rule_applies {
            min_rule.and_then(|r| r.summary.clone())
        } else {
            None
        },
        summary_en: if min_rule_applies {
            min_rule.and_then(|r| r.summary_en.clone())
        } else {
            None
        },
        highlights: Vec::new(),
        highlights_en: Vec::new(),
        download_url: dl_url,
        web_url: Some(web_url),
        release_notes_url: Some(notes_url),
        sha256: None,
        file_size: None,
        buyout_upgrade: None,
    })
}

/// 可选编译期日落熔断（仅在 CI 显式注入 `PRISM_BUILD_SUNSET_DAYS` 时生效，如 Alpha 内测包 / 紧急过渡版；
/// 正式稳定版默认不启用，确保离线基础体验不受影响）。
pub(crate) fn evaluate_build_sunset_policy(
    base: &str,
    current_version: &str,
    is_alpha: bool,
    build_unix: i64,
    sunset_days: Option<i64>,
    effective_now: i64,
) -> Option<VersionPolicy> {
    let days = sunset_days.filter(|&d| d > 0)?;
    if build_unix <= 0 {
        return None;
    }
    let sunset_at = build_unix.saturating_add(days.saturating_mul(86_400));
    let warn_window = 7 * 86_400;
    if effective_now < sunset_at.saturating_sub(warn_window) {
        return None;
    }
    let base_clean = base.trim_end_matches('/');
    let web_url = if is_alpha {
        format!("{base_clean}/alpha")
    } else {
        format!("{base_clean}/downloads")
    };
    let status = if effective_now >= sunset_at {
        "force"
    } else {
        "warn"
    };
    Some(VersionPolicy {
        status: status.into(),
        enforce_mode: "graceful".into(),
        channel: if is_alpha { "alpha" } else { "stable" }.into(),
        current_version: current_version.into(),
        latest_version: None,
        min_version: None,
        deadline_at: Some(sunset_at.to_string()),
        title: None,
        summary: Some(if status == "force" {
            "当前测试版本已到达生命周期截止日期，请升级至最新版本继续使用".into()
        } else {
            "当前测试版本即将到期，请尽快升级至最新版本".into()
        }),
        summary_en: Some(if status == "force" {
            "This build has reached its end-of-life date. Please upgrade to the latest version."
                .into()
        } else {
            "This build is approaching its end-of-life date. Please upgrade soon.".into()
        }),
        highlights: Vec::new(),
        highlights_en: Vec::new(),
        download_url: Some(web_url.clone()),
        web_url: Some(web_url),
        release_notes_url: Some(format!("{base_clean}/changelog")),
        sha256: None,
        file_size: None,
        buyout_upgrade: None,
    })
}

fn load_policy_cache(data_dir: &std::path::Path) -> Option<CachedSignedPolicy> {
    let bytes = std::fs::read(data_dir.join(POLICY_CACHE_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// 持久化已验签的版本管控策略（单调防回滚：拒绝旧 `issued_at` 覆盖新策略，记录时钟高水位线）。
fn persist_signed_policy_cache(
    data_dir: &std::path::Path,
    envelope: &crate::core::ed25519_verify::SignedEnvelope,
    issued_at: i64,
    fallback_policy: Option<VersionPolicy>,
) {
    let now = license::now_secs();
    let current_ver = env!("CARGO_PKG_VERSION").to_string();
    let existing = load_policy_cache(data_dir);
    if let Some(ref prev) = existing
        && prev.cached_app_version == current_ver
        && issued_at > 0
        && prev.max_seen_issued_at > issued_at
    {
        return;
    }
    let next = CachedSignedPolicy {
        envelope: envelope.clone(),
        cached_app_version: current_ver,
        fallback_policy,
        max_seen_issued_at: existing
            .as_ref()
            .map(|p| p.max_seen_issued_at.max(issued_at))
            .unwrap_or(issued_at),
        max_seen_unix: existing
            .as_ref()
            .map(|p| p.max_seen_unix.max(now))
            .unwrap_or(now),
    };
    if let Ok(bytes) = serde_json::to_vec(&next) {
        let _ = super::store::atomic_write(&data_dir.join(POLICY_CACHE_FILE), &bytes);
    }
}

/// 离线重算已持久化的 Ed25519 签名策略（含时钟防回拨 + 宽限期离线自动升格 `warn -> force` + 升级自愈）。
fn evaluate_persisted_policy_offline(
    data_dir: &std::path::Path,
    base: &str,
    platform: &str,
    arch: Option<&str>,
    current_version: &str,
    is_alpha: bool,
    device_id: &str,
    install_id: &str,
    buyout_included_major: Option<u32>,
) -> Option<(VersionPolicy, Option<(String, String)>)> {
    let now = license::now_secs();
    let mut cache = load_policy_cache(data_dir)?;
    let effective_now = effective_monotonic_now(now, cache.max_seen_unix);
    if now > cache.max_seen_unix {
        cache.max_seen_unix = now;
        if let Ok(bytes) = serde_json::to_vec(&cache) {
            let _ = super::store::atomic_write(&data_dir.join(POLICY_CACHE_FILE), &bytes);
        }
    }

    let kind = cache.envelope.kind.as_deref().unwrap_or("app_policy");
    if kind == "version_manifest" {
        let claims = crate::core::ed25519_verify::verify_signed_policy_offline(
            &cache.envelope,
            "",
            "",
            "version_manifest",
        )
        .ok()?;
        let policy = evaluate_version_manifest_claims(
            &claims,
            base,
            platform,
            arch,
            current_version,
            is_alpha,
            buyout_included_major,
            effective_now,
        )?;
        let block = if policy.status == "force" {
            let msg = policy
                .summary
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| default_message(REASON_VERSION));
            Some((REASON_VERSION.to_string(), msg))
        } else {
            None
        };
        return Some((policy, block));
    }

    // app_policy 签名信封离线校验
    let claims = crate::core::ed25519_verify::verify_signed_policy_offline(
        &cache.envelope,
        device_id,
        install_id,
        "app_policy",
    )
    .ok()?;
    let signed_vc = extract_signed_version_claims(&claims);

    // 若用户已安装升级后的新版 APP：若新版本满足 min_version 且无设备/账号封禁，自动解除历史版本阻断
    let app_upgraded = cache.cached_app_version != current_version;
    let claims_reason = claims.reason.as_deref().unwrap_or("");
    let norm_reason = normalize_block_reason(claims_reason);
    let claims_allowed = claims.allowed.unwrap_or(true);
    let claims_msg = claims
        .extra
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if app_upgraded && norm_reason == REASON_VERSION {
        let still_below_min = signed_vc
            .min_version
            .as_deref()
            .and_then(|m| is_nonzero_semver(Some(m)))
            .is_some_and(|m| compare_semver(current_version, m) == Some(std::cmp::Ordering::Less));
        if !still_below_min {
            let _ = std::fs::remove_file(data_dir.join(POLICY_CACHE_FILE));
            return None;
        }
    }

    let mut base_policy = cache.fallback_policy.clone();
    if let Some(ref mut p) = base_policy {
        p.current_version = current_version.to_string();
        if let Some(ref lv) = signed_vc.latest_version {
            p.latest_version = Some(lv.clone());
        }
        if let Some(ref ti) = signed_vc.title {
            p.title = Some(ti.clone());
        }
        if let Some(ref sm) = signed_vc.summary {
            p.summary = Some(sm.clone());
        }
        if let Some(ref se) = signed_vc.summary_en {
            p.summary_en = Some(se.clone());
        }
        if let Some(ref du) = signed_vc.download_url {
            p.download_url = resolve_prism_url(base.trim_end_matches('/'), du);
        }
    }

    let policy = resolve_effective_version_policy(
        base,
        platform,
        arch,
        current_version,
        is_alpha,
        claims_allowed,
        &norm_reason,
        claims_msg,
        base_policy,
        Some(&signed_vc),
        None,
        effective_now,
    );

    if !claims_allowed {
        return Some((
            policy,
            Some((
                if norm_reason.is_empty() {
                    REASON_VERSION.to_string()
                } else {
                    norm_reason
                },
                claims_msg.to_string(),
            )),
        ));
    }
    if policy.status == "force" {
        let msg = policy
            .summary
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| default_message(REASON_VERSION));
        return Some((policy, Some((REASON_VERSION.to_string(), msg))));
    }
    Some((policy, None))
}

/// 启动期 / 离线态立即加载并重算本地已签名版本策略与可选编译期日落熔断。
async fn apply_offline_cached_policy(app: &AppHandle, state: &AppState) {
    let settings = state.settings.read().clone();
    let base = super::license::api_base(&settings);
    let platform = platform_name();
    let arch = platform_arch();
    let current_version = env!("CARGO_PKG_VERSION");
    let ent = state.entitlement.read().clone();
    let is_alpha = ent.alpha;
    let buyout_major = if ent.plan.as_deref() == Some("team") && !ent.alpha {
        ent.included_major
    } else {
        None
    };
    let device_id = license::device_id(&state.data_dir).unwrap_or_default();
    let install_id = license::get_or_create_install_id(&state.data_dir).unwrap_or_default();

    if let Some((policy, block_opt)) = evaluate_persisted_policy_offline(
        &state.data_dir,
        &base,
        platform,
        arch,
        current_version,
        is_alpha,
        &device_id,
        &install_id,
        buyout_major,
    ) {
        publish_version_policy(app, state, policy.clone());
        if let Some((reason, message)) = block_opt {
            let block_policy = (reason == REASON_VERSION).then_some(policy);
            let _ =
                enforce_control_block(app, state, &reason, &message, block_policy, &device_id)
                    .await;
            return;
        }
    }

    // 可选编译期日落保险丝（仅 CI 注入 PRISM_BUILD_SUNSET_DAYS 时生效）
    let build_unix = option_env!("PRISM_BUILD_UNIX")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let sunset_days = option_env!("PRISM_BUILD_SUNSET_DAYS").and_then(|s| s.parse::<i64>().ok());
    let now = license::now_secs();
    if let Some(sunset_policy) =
        evaluate_build_sunset_policy(&base, current_version, is_alpha, build_unix, sunset_days, now)
    {
        publish_version_policy(app, state, sunset_policy.clone());
        if sunset_policy.status == "force" {
            let msg = sunset_policy
                .summary
                .clone()
                .unwrap_or_else(|| default_message(REASON_VERSION));
            let _ = enforce_control_block(
                app,
                state,
                REASON_VERSION,
                &msg,
                Some(sunset_policy),
                &device_id,
            )
            .await;
        }
    }
}

/// 抗屏蔽只读签名清单兜底（仅当直连 `/api/app/check` 与 `/heartbeat` 全部不可达时触发）：
/// - 全程零用户敏感信息（仅 GET 公开版本策略清单，绝不上传 device_id / license_key）；
/// - 先尝试编译期静态镜像（直连），再在内核已运行时经本机代理拉取 `/api/app/policy-manifest`；
/// - 必须通过 `prism-1` Ed25519 严格验签方才采信并持久化，杜绝中间人/恶意代理伪造策略。
async fn fetch_and_apply_signed_manifest_fallback(
    app: &AppHandle,
    state: &AppState,
    base: &str,
    platform: &str,
    arch: Option<&str>,
    is_alpha: bool,
    device_id: &str,
) -> bool {
    let mut candidates: Vec<(String, Option<u16>)> = Vec::new();
    if let Some(mirror) = option_env!("PRISM_POLICY_MIRROR_URL")
        .map(str::trim)
        .filter(|s| s.starts_with("https://"))
    {
        candidates.push((mirror.to_string(), None));
    }
    if *state.status.read() == CoreStatus::Running {
        let mixed_port = state.settings.read().mixed_port;
        if mixed_port > 0 {
            let manifest_url = format!(
                "{}{}",
                base.trim_end_matches('/'),
                crate::obf!("/api/app/policy-manifest")
            );
            candidates.push((manifest_url, Some(mixed_port)));
        }
    }
    if candidates.is_empty() {
        return false;
    }

    let ent = state.entitlement.read().clone();
    let buyout_major = if ent.plan.as_deref() == Some("team") && !ent.alpha {
        ent.included_major
    } else {
        None
    };

    for (url, proxy_port) in candidates {
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .connect_timeout(REPORT_CONNECT_TIMEOUT)
            .timeout(REPORT_TIMEOUT);
        builder = if let Some(port) = proxy_port {
            let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) else {
                continue;
            };
            builder.proxy(proxy)
        } else {
            builder.no_proxy()
        };
        let Ok(client) = builder.build() else {
            continue;
        };
        let Ok(resp) = client
            .get(&url)
            .header("X-Request-Source", super::license::REQUEST_SOURCE)
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(parsed) = resp.json::<PublicPolicyManifestResp>().await else {
            continue;
        };
        let Some(env) = parsed.signed else {
            continue;
        };
        let now = license::now_secs();
        let Ok(claims) = crate::core::ed25519_verify::verify(
            &env,
            "",
            "",
            None,
            Some("version_manifest"),
            now,
        ) else {
            warn!("app-control: signed policy manifest verification rejected");
            continue;
        };
        let effective_now = load_policy_cache(&state.data_dir)
            .map(|c| effective_monotonic_now(now, c.max_seen_unix))
            .unwrap_or(now);
        let Some(policy) = evaluate_version_manifest_claims(
            &claims,
            base,
            platform,
            arch,
            env!("CARGO_PKG_VERSION"),
            is_alpha,
            buyout_major,
            effective_now,
        ) else {
            continue;
        };

        persist_signed_policy_cache(
            &state.data_dir,
            &env,
            claims.issued_at.unwrap_or(now),
            Some(policy.clone()),
        );
        LAST_SUCCESS_UNIX.store(now, Ordering::Release);
        publish_version_policy(app, state, policy.clone());
        if policy.status == "force" {
            let msg = policy
                .summary
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| default_message(REASON_VERSION));
            let _ = enforce_control_block(
                app,
                state,
                REASON_VERSION,
                &msg,
                Some(policy),
                device_id,
            )
            .await;
        } else if state
            .control_block
            .read()
            .as_ref()
            .is_some_and(|b| b.reason == REASON_VERSION)
        {
            clear_control_block(app, state, "", "");
        }
        return true;
    }
    false
}

fn deserialize_null_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Deserialize)]
struct DownloadItemDto {
    platform: String,
    #[serde(default, deserialize_with = "deserialize_null_string")]
    version: String,
    #[serde(default, deserialize_with = "deserialize_null_string")]
    url: String,
    #[serde(default)]
    has_file: bool,
    #[serde(default, alias = "checksum", alias = "file_sha256")]
    sha256: Option<String>,
    #[serde(default, alias = "file_size", alias = "size")]
    file_size: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct DownloadAppDto {
    id: String,
    #[serde(default)]
    requires_alpha_invite: bool,
    #[serde(default)]
    downloads: Vec<DownloadItemDto>,
}

#[derive(Debug, Clone, Deserialize)]
struct DownloadsApiResp {
    #[serde(default)]
    apps: Vec<DownloadAppDto>,
}

#[derive(Debug, Clone, Deserialize)]
struct ChangelogEntryDto {
    #[serde(default)]
    app_id: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    body_en: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ChangelogApiResp {
    #[serde(default)]
    entries: Vec<ChangelogEntryDto>,
}

#[derive(Debug, Clone, Default)]
struct ReleaseCatalog {
    apps: Vec<DownloadAppDto>,
    entries: Vec<ChangelogEntryDto>,
}

/// 公开下载目录与更新日志缓存（30 分钟 TTL）：仅在服务端尚未下发 Stage 2 `version_policy` 时使用，
/// 配合官网服务端 60 秒内存缓存，避免对 VPS 造成额外数据库查询。
const RELEASE_CATALOG_TTL_SECS: i64 = 30 * 60;
static RELEASE_CATALOG_CACHE: std::sync::Mutex<Option<(i64, ReleaseCatalog)>> =
    std::sync::Mutex::new(None);

async fn fetch_release_catalog_cached(base: &str, force_refresh: bool) -> Option<ReleaseCatalog> {
    let now = license::now_secs();
    if !force_refresh
        && let Ok(guard) = RELEASE_CATALOG_CACHE.lock()
        && let Some((ts, cached)) = guard.as_ref()
        && now - *ts < RELEASE_CATALOG_TTL_SECS
    {
        return Some(cached.clone());
    }

    let dl_url = format!("{}{}", base.trim_end_matches('/'), crate::obf!("/api/downloads"));
    let cl_url = format!("{}{}", base.trim_end_matches('/'), crate::obf!("/api/changelog"));

    let (dl_res, cl_res) = tokio::join!(
        get_control_resilient(&dl_url),
        get_control_resilient(&cl_url),
    );

    let apps = match dl_res {
        Ok(r) if r.status().is_success() => r
            .json::<DownloadsApiResp>()
            .await
            .map(|d| d.apps)
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let entries = match cl_res {
        Ok(r) if r.status().is_success() => r
            .json::<ChangelogApiResp>()
            .await
            .map(|c| c.entries)
            .unwrap_or_default(),
        _ => Vec::new(),
    };

    if apps.is_empty() && entries.is_empty() {
        return RELEASE_CATALOG_CACHE
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|(_, c)| c.clone()));
    }

    let catalog = ReleaseCatalog { apps, entries };
    if let Ok(mut guard) = RELEASE_CATALOG_CACHE.lock() {
        *guard = Some((now, catalog.clone()));
    }
    Some(catalog)
}

/// 合并 Stage 2 `version_policy`、验签 `app_policy` 声明、宽限期自动升格，以及现网 `/api/downloads` + `/api/changelog` 兜底富化。
#[allow(clippy::too_many_arguments)]
fn resolve_effective_version_policy(
    base: &str,
    platform: &str,
    arch: Option<&str>,
    current_version: &str,
    is_alpha: bool,
    resp_allowed: bool,
    resp_reason: &str,
    resp_message: &str,
    server_policy: Option<VersionPolicy>,
    signed_claims: Option<&SignedVersionClaims>,
    catalog: Option<&ReleaseCatalog>,
    now_secs: i64,
) -> VersionPolicy {
    let base_clean = base.trim_end_matches('/');
    let default_channel = if is_alpha { "alpha" } else { "stable" }.to_string();
    let default_web = if is_alpha {
        format!("{base_clean}/alpha")
    } else {
        format!("{base_clean}/downloads")
    };
    let default_notes = format!("{base_clean}/changelog");

    // 1. 先按现网目录构造兜底（获取最新版本号、平台直链、SHA-256 校验值与双语更新亮点）
    let mut fallback_latest: Option<String> = None;
    let mut fallback_download: Option<String> = None;
    let mut fallback_sha256: Option<String> = None;
    let mut fallback_file_size: Option<u64> = None;
    let mut fallback_highlights: Vec<String> = Vec::new();
    let mut fallback_highlights_en: Vec<String> = Vec::new();
    if let Some(cat) = catalog {
        let app_entry = cat
            .apps
            .iter()
            .find(|a| a.requires_alpha_invite == is_alpha)
            .or_else(|| cat.apps.first());
        if let Some(app_entry) = app_entry {
            let want_key = download_platform_key(platform, arch);
            let dl = app_entry
                .downloads
                .iter()
                .find(|d| d.platform.eq_ignore_ascii_case(want_key) && d.has_file)
                .or_else(|| {
                    app_entry
                        .downloads
                        .iter()
                        .find(|d| d.platform.eq_ignore_ascii_case(platform) && d.has_file)
                })
                .or_else(|| app_entry.downloads.iter().find(|d| d.has_file));
            if let Some(dl) = dl {
                if !dl.version.trim().is_empty() {
                    fallback_latest = Some(dl.version.trim().to_string());
                }
                fallback_sha256 = dl
                    .sha256
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
                    .map(|s| s.to_ascii_lowercase());
                fallback_file_size = dl.file_size.filter(|&n| n > 0);
                // Alpha 安装包直链 /download/prism-test/* 需要浏览器登录 Cookie（未登录返 401），
                // 因此 Alpha 通道统一导向 /alpha 内测页完成鉴权下载；正式版直连公开 R2 流式包。
                fallback_download = if is_alpha || app_entry.requires_alpha_invite {
                    Some(format!("{base_clean}/alpha"))
                } else {
                    resolve_prism_url(base_clean, &dl.url)
                };
            }
            let cl = cat
                .entries
                .iter()
                .find(|e| {
                    e.app_id == app_entry.id
                        && fallback_latest
                            .as_deref()
                            .is_some_and(|lv| compare_semver(&e.version, lv) == Some(std::cmp::Ordering::Equal))
                })
                .or_else(|| cat.entries.iter().find(|e| e.app_id == app_entry.id));
            if let Some(cl) = cl {
                fallback_highlights = split_changelog_highlights(&cl.body);
                if let Some(en_body) = cl.body_en.as_deref() {
                    fallback_highlights_en = split_changelog_highlights(en_body);
                }
            }
        }
    }

    // 2. 以服务端 Stage 2 `version_policy` 为主，缺省时用兜底组装
    let mut policy = if let Some(mut srv) = server_policy {
        if srv.current_version.trim().is_empty() {
            srv.current_version = current_version.to_string();
        }
        if srv.channel.trim().is_empty() {
            srv.channel = default_channel.clone();
        }
        if srv.latest_version.as_deref().is_none_or(|s| s.trim().is_empty()) {
            srv.latest_version = fallback_latest.clone();
        }
        if srv.highlights.is_empty() {
            srv.highlights = fallback_highlights.clone();
        }
        if srv.highlights_en.is_empty() {
            srv.highlights_en = fallback_highlights_en.clone();
        }
        srv.download_url = srv
            .download_url
            .as_deref()
            .and_then(|u| resolve_prism_url(base_clean, u))
            .or(fallback_download.clone())
            .or_else(|| Some(default_web.clone()));
        srv.web_url = srv
            .web_url
            .as_deref()
            .and_then(|u| resolve_prism_url(base_clean, u))
            .or_else(|| Some(default_web.clone()));
        srv.release_notes_url = srv
            .release_notes_url
            .as_deref()
            .and_then(|u| resolve_prism_url(base_clean, u))
            .or_else(|| Some(default_notes.clone()));
        if srv.sha256.as_deref().is_none_or(|s| s.trim().is_empty()) {
            srv.sha256 = fallback_sha256.clone();
        }
        if let Some(ref mut notice) = srv.buyout_upgrade {
            notice.in_scope_download_url = notice
                .in_scope_download_url
                .as_deref()
                .and_then(|u| resolve_prism_url(base_clean, u));
            notice.upgrade_url = resolve_prism_url(base_clean, &notice.upgrade_url)
                .unwrap_or_else(|| format!("{base_clean}/dashboard/subscribe?upgrade=major"));
        }
        if srv.file_size.is_none() {
            srv.file_size = fallback_file_size;
        }
        srv
    } else {
        let inferred_status = if !resp_allowed && resp_reason == REASON_VERSION {
            "force"
        } else if fallback_latest
            .as_deref()
            .and_then(|lv| compare_semver(current_version, lv))
            == Some(std::cmp::Ordering::Less)
        {
            "optional"
        } else {
            "ok"
        };
        let summary = if !resp_allowed && resp_reason == REASON_VERSION && !resp_message.trim().is_empty() {
            Some(resp_message.trim().to_string())
        } else {
            None
        };
        VersionPolicy {
            status: inferred_status.to_string(),
            enforce_mode: "graceful".to_string(),
            channel: default_channel,
            current_version: current_version.to_string(),
            latest_version: fallback_latest,
            min_version: None,
            deadline_at: None,
            title: None,
            summary,
            summary_en: None,
            highlights: fallback_highlights,
            highlights_en: fallback_highlights_en,
            download_url: fallback_download.or_else(|| Some(default_web.clone())),
            web_url: Some(default_web),
            release_notes_url: Some(default_notes),
            sha256: fallback_sha256,
            file_size: fallback_file_size,
            buyout_upgrade: None,
        }
    };

    // 3. 验签通过的 app_policy 签名字段优先级最高（防止中间人篡改降级强制策略）
    if let Some(claims) = signed_claims {
        if let Some(st) = claims.status.as_deref()
            && matches!(st, "ok" | "optional" | "warn" | "force")
        {
            policy.status = st.to_string();
        }
        if claims.min_version.is_some() {
            policy.min_version = claims.min_version.clone();
        }
        if claims.deadline_at.is_some() {
            policy.deadline_at = claims.deadline_at.clone();
        }
        if let Some(em) = claims.enforce_mode.as_deref()
            && matches!(em, "graceful" | "immediate")
        {
            policy.enforce_mode = em.to_string();
        }
    }

    // 4. 若处于 warn 宽限期但 deadline_at 已过期，自动升格为 force；
    //    若服务端已返回 allowed=false + version_blocked，则 status 必为 force。
    if !resp_allowed && resp_reason == REASON_VERSION {
        policy.status = "force".to_string();
    } else if policy.status == "warn"
        && let Some(deadline_str) = policy.deadline_at.as_deref()
        && let Some(deadline_unix) = license::parse_expires_at(deadline_str)
        && now_secs >= deadline_unix
    {
        policy.status = "force".to_string();
    }

    // 归一化 status 与 enforce_mode
    if !matches!(policy.status.as_str(), "ok" | "optional" | "warn" | "force") {
        policy.status = "ok".to_string();
    }
    if !matches!(policy.enforce_mode.as_str(), "graceful" | "immediate") {
        policy.enforce_mode = "graceful".to_string();
    }

    policy
}

fn publish_version_policy(app: &AppHandle, state: &AppState, policy: VersionPolicy) {
    let changed = state.version_policy.read().as_ref() != Some(&policy);
    *state.version_policy.write() = Some(policy.clone());
    if changed {
        let _ = app.emit("app://version-policy", &policy);
    }
}

/// 优雅退场升格：用户在运行中命中 graceful 强制更新后，点击「停止」断开连接瞬间，
/// 自动将顶部提示条升格为完整商业升级引导卡，彻底防止再启动旧版本。
pub fn promote_pending_block_on_stop(app: &AppHandle, state: &AppState) {
    let promoted = {
        let mut guard = state.control_block.write();
        if let Some(block) = guard.as_mut()
            && block.pending_disconnect
        {
            block.pending_disconnect = false;
            Some(block.clone())
        } else {
            None
        }
    };
    if let Some(block) = promoted {
        let _ = app.emit(
            "app://control",
            &serde_json::json!({
                "allowed": false,
                "reason": block.reason,
                "message": block.message,
                "pendingDisconnect": false,
                "versionPolicy": block.version_policy,
                "deviceShortId": block.device_short_id,
            }),
        );
    }
}

/// (device_model, os_version)——仅系统/机型名称，非设备唯一标识（供 app_control 与 license 复用）
pub(crate) fn platform_device_info() -> (String, String) {
    device_info()
}

/// (device_model, os_version)——仅系统/机型名称，非设备唯一标识
fn device_info() -> (String, String) {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        apple_device_info()
    }
    #[cfg(target_os = "android")]
    {
        android_device_info()
    }
    #[cfg(target_os = "windows")]
    {
        (windows_device_model(), windows_os_version())
    }
    #[cfg(target_os = "linux")]
    {
        ("Linux PC".to_string(), linux_os_version())
    }
}

/// Apple 平台：
/// - iOS：sysctl `hw.machine`（如 `iPhone16,2`）+ `iOS <kern.osproductversion>`
/// - macOS：sysctl `hw.model`（如 `Mac14,10`，避免 `hw.machine` 在 Apple Silicon 上只返 `arm64`）
///   + `macOS <kern.osproductversion>`（对齐 app-control-api.md §5）
#[cfg(any(target_os = "ios", target_os = "macos"))]
fn apple_device_info() -> (String, String) {
    unsafe {
        #[cfg(target_os = "macos")]
        let model = sysctl_string(b"hw.model")
            .or_else(|| sysctl_string(b"hw.machine"))
            .unwrap_or_else(|| "Mac".into());
        #[cfg(target_os = "ios")]
        let model = sysctl_string(b"hw.machine").unwrap_or_else(|| "iPhone".into());
        let version = sysctl_string(b"kern.osproductversion").unwrap_or_else(|| "unknown".into());
        let prefix = if cfg!(target_os = "ios") {
            "iOS "
        } else {
            "macOS "
        };
        (model, format!("{prefix}{version}"))
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
unsafe fn sysctl_string(name: &[u8]) -> Option<String> {
    let mut size: libc::size_t = 0;
    let cname = std::ffi::CString::new(name).ok()?;
    // APP27：edition 2024 下 unsafe fn 内的 unsafe 调用也必须显式加 unsafe 块
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let mut buf = vec![0u8; size];
    let rc2 = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc2 != 0 {
        return None;
    }
    buf.truncate(size.saturating_sub(1)); // 去掉结尾 NUL
    String::from_utf8(buf).ok()
}

/// Android：__system_property_get 读取系统属性（厂商 + 机型，如 `Google Pixel 8`；系统 `Android 15`）
#[cfg(target_os = "android")]
fn android_device_info() -> (String, String) {
    use std::ffi::CStr;
    unsafe {
        let prop = |key: &[u8]| -> String {
            // __system_property_get 缓冲区按 libc::c_char 对齐，92 字节为
            // PROP_VALUE_MAX 的安全冗余。注意 c_char 在 i686/x86_64 Android
            // 目标上为 i8，若写死 [u8; 92] 会在 32 位 x86 端 E0308 编译失败。
            let mut buf = [0 as libc::c_char; 92];
            let cname = match std::ffi::CString::new(key) {
                Ok(c) => c,
                Err(_) => return String::new(),
            };
            if libc::__system_property_get(cname.as_ptr(), buf.as_mut_ptr()) == 0 {
                return String::new();
            }
            CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned()
        };
        let release = prop(b"ro.build.version.release").trim().to_string();
        let manufacturer = prop(b"ro.product.manufacturer").trim().to_string();
        let model = prop(b"ro.product.model").trim().to_string();
        let full_model = match (manufacturer.is_empty(), model.is_empty()) {
            (true, true) => "Android".to_string(),
            (false, true) => manufacturer,
            (true, false) => model,
            (false, false) => {
                if model
                    .to_ascii_lowercase()
                    .starts_with(&manufacturer.to_ascii_lowercase())
                {
                    model
                } else {
                    format!("{manufacturer} {model}")
                }
            }
        };
        (
            full_model,
            if release.is_empty() {
                "Android".into()
            } else {
                format!("Android {release}")
            },
        )
    }
}

/// Linux：读取 /etc/os-release PRETTY_NAME
#[cfg(target_os = "linux")]
fn linux_os_version() -> String {
    if let Ok(raw) = std::fs::read_to_string("/etc/os-release")
        && let Some(v) = raw
            .lines()
            .find(|l| l.starts_with("PRETTY_NAME="))
            .map(|l| l.trim_start_matches("PRETTY_NAME=").trim_matches('"'))
        && !v.trim().is_empty()
    {
        return v.trim().to_string();
    }
    "Linux".into()
}

/// Windows：读取注册表 BIOS SystemProductName（如 Precision 5680），缺失时兜底 Windows PC
#[cfg(target_os = "windows")]
fn windows_device_model() -> String {
    if let Ok(out) = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\HARDWARE\DESCRIPTION\System\BIOS",
            "/v",
            "SystemProductName",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = text.lines().find(|l| l.contains("SystemProductName"))
            && let Some((_, rest)) = line.split_once("REG_SZ")
        {
            let val = rest.trim();
            if !val.is_empty()
                && !val.eq_ignore_ascii_case("System Product Name")
                && !val.eq_ignore_ascii_case("To Be Filled By O.E.M.")
            {
                return val.chars().take(64).collect();
            }
        }
    }
    "Windows PC".into()
}

/// Windows：RtlGetVersion 判别 Win10 / Win11 并附带 DisplayVersion（如 Windows 11 23H2）
#[cfg(target_os = "windows")]
fn windows_os_version() -> String {
    #[repr(C)]
    struct OsVersionInfoW {
        dw_os_version_info_size: u32,
        dw_major_version: u32,
        dw_minor_version: u32,
        dw_build_number: u32,
        dw_platform_id: u32,
        sz_csd_version: [u16; 128],
    }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn RtlGetVersion(info: *mut OsVersionInfoW) -> i32;
    }
    let mut info = OsVersionInfoW {
        dw_os_version_info_size: std::mem::size_of::<OsVersionInfoW>() as u32,
        dw_major_version: 0,
        dw_minor_version: 0,
        dw_build_number: 0,
        dw_platform_id: 0,
        sz_csd_version: [0; 128],
    };
    // SAFETY: 结构体按文档初始化并传指针
    let ok = unsafe { RtlGetVersion(&mut info) } == 0;
    let base = if ok && info.dw_build_number >= 22000 {
        "Windows 11"
    } else if ok {
        "Windows 10"
    } else {
        "Windows"
    };
    if let Ok(out) = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "/v",
            "DisplayVersion",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = text.lines().find(|l| l.contains("DisplayVersion"))
            && let Some(ver) = line.split_whitespace().last()
            && !ver.trim().is_empty()
        {
            return format!("{base} {}", ver.trim());
        }
    }
    base.into()
}

// ---------------------------------------------------------------- 上报逻辑

/// 上报类型：启动单次 `/api/app/check`，周期 5 分钟 `/api/app/heartbeat`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReportKind {
    Check,
    Heartbeat,
}

impl ReportKind {
    fn url(self, base: &str) -> String {
        match self {
            ReportKind::Check => format!("{base}{}", crate::obf!("/api/app/check")),
            ReportKind::Heartbeat => format!("{base}{}", crate::obf!("/api/app/heartbeat")),
        }
    }
}

/// 【APC 任务2/3】控制协议超时：5s（连接 3s），配合独立直连容灾（常规直连 → IPv4 强制直连 →
/// DoH 固定 IP 直连，始终保持 no_proxy 与用户代理完全隔离），在 IPv6 黑洞与 DNS 污染下依然稳定。
const REPORT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const REPORT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// 管控/版本接口独立直连容灾传输（全程 no_proxy + https_only，绝不走用户代理节点）：
/// 1) 常规直连（低延迟快路径）；
/// 2) 强制 IPv4 直连（绕过移动端/宽带 IPv6 黑洞）；
/// 3) DoH 解析真实 IP 固定直连（绕过本地 DNS 污染）。
async fn send_control_direct_resilient(
    make: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
) -> Result<reqwest::Response, String> {
    let mut last_err: Option<String> = None;

    for force_v4 in [false, true] {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .connect_timeout(REPORT_CONNECT_TIMEOUT)
            .timeout(REPORT_TIMEOUT);
        if force_v4 {
            builder = builder.local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        }
        if let Ok(client) = builder.build() {
            match make(&client).send().await {
                Ok(resp) => return Ok(resp),
                Err(e) => last_err = Some(sanitize(&e.to_string())),
            }
        }
    }

    let resolved = super::license::doh_resolve_prism_ips().await;
    for addr in resolved.into_iter().take(2) {
        if let Ok(client) = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .connect_timeout(REPORT_CONNECT_TIMEOUT)
            .timeout(REPORT_TIMEOUT)
            .resolve(
                super::license::PRISM_HOST,
                std::net::SocketAddr::new(addr, 443),
            )
            .build()
        {
            match make(&client).send().await {
                Ok(resp) => return Ok(resp),
                Err(e) => last_err = Some(sanitize(&e.to_string())),
            }
        }
    }

    Err(last_err.unwrap_or_else(|| "网络连接失败，请稍后重试".to_string()))
}

/// 管控/版本接口弹性 POST（独立直连容灾）
async fn post_control_resilient(
    url: &str,
    payload: &AppCheckRequest,
) -> Result<reqwest::Response, String> {
    send_control_direct_resilient(|c| {
        c.post(url)
            .header("X-Request-Source", super::license::REQUEST_SOURCE)
            .json(payload)
    })
    .await
}

/// 公开目录接口弹性 GET（/api/downloads、/api/changelog，独立直连容灾）
async fn get_control_resilient(url: &str) -> Result<reqwest::Response, String> {
    send_control_direct_resilient(|c| {
        c.get(url)
            .header("X-Request-Source", super::license::REQUEST_SOURCE)
    })
    .await
}

/// 【APC 任务2】单飞锁：check 与 heartbeat 共用，同一时刻只允许一个在途上报。
static REPORT_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
/// 【APC 任务4】最近一次成功上报时间点（Unix 秒），前台唤醒去重使用。
static LAST_SUCCESS_UNIX: AtomicI64 = AtomicI64::new(0);

/// RAII：无论成功/失败/提前 return，都释放单飞锁。
struct ReportFlightGuard;

impl Drop for ReportFlightGuard {
    fn drop(&mut self) {
        REPORT_IN_FLIGHT.store(false, Ordering::Release);
    }
}

/// 最近一次成功上报的 Unix 秒（0 = 从未成功）
pub fn last_success_unix() -> i64 {
    LAST_SUCCESS_UNIX.load(Ordering::Acquire)
}

/// 执行一次 check/心跳上报并应用结果（fail-open：仅 allowed=false 才有管控动作）。
/// APP-7 新增：runtime 授权级熔断（解绑/过期/plan 缺失）。
pub(crate) async fn report_once(app: &AppHandle, state: &AppState, kind: ReportKind) {
    // 【APC 任务2】单飞：已有在途请求时直接返回，绝不并发打控制接口
    if REPORT_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _flight = ReportFlightGuard;

    let settings = state.settings.read().clone();
    let base = super::license::api_base(&settings);
    let url = kind.url(&base);
    let (device_model, os_version) = device_info();

    let device_id_str = match license::device_id(&state.data_dir) {
        Ok(id) => id,
        Err(e) => {
            warn!("app-control: device_id unavailable: {e}");
            return;
        }
    };
    let install_id = match license::get_or_create_install_id(&state.data_dir) {
        Ok(id) => id,
        Err(e) => {
            warn!("app-control: install_id unavailable: {e}");
            return;
        }
    };

    let saved_key = super::license::get_saved_license_key(&state.data_dir);
    let alpha_key = saved_key
        .as_ref()
        .filter(|k| k.trim().starts_with("A-") || k.trim().starts_with("a-"))
        .cloned();
    let has_alpha_key = alpha_key.is_some();
    let expected_license_ref = saved_key.as_deref().map(license::license_ref);
    let platform = platform_name();
    let arch = platform_arch();
    let payload = AppCheckRequest {
        platform: platform.into(),
        arch: arch.map(String::from),
        device_model,
        os_version,
        app_version: env!("CARGO_PKG_VERSION").into(),
        license_key: saved_key,
        alpha_license_key: alpha_key,
        install_id: install_id.clone(),
        device_id: device_id_str.clone(),
    };

    // 弹性上报：优先最短直连，失败自动回落本地代理 / DoH 固定 IP / IPv4
    let resp = post_control_resilient(&url, &payload).await;
    let parsed: Option<ControlResponse> = match resp {
        Ok(r) if r.status().is_success() => r.json().await.ok(),
        Ok(r) => {
            let code = r.status().as_u16();
            warn!("app-control: {:?} returned HTTP {}", kind, code);
            // 【APC8 任务3】401/403 = 服务端明确撤销授权：清本地授权 + 关闭 Pro 开关。
            // 不影响免费功能，也不停止内核运行（管控级阻断仍只由 allowed=false 触发）。
            if matches!(code, 401 | 403) {
                revoke_on_control_denied(app, state).await;
            }
            return;
        }
        Err(e) => {
            warn!("app-control: {:?} direct failed, trying offline/manifest fallback: {}", kind, e);
            let is_alpha = has_alpha_key || state.entitlement.read().alpha;
            if !fetch_and_apply_signed_manifest_fallback(
                app,
                state,
                &base,
                platform,
                arch,
                is_alpha,
                &device_id_str,
            )
            .await
            {
                apply_offline_cached_policy(app, state).await;
            }
            return;
        }
    };
    let Some(resp) = parsed else {
        return;
    };
    // 成功拿到可解析响应（无论 allowed 与否）才刷新成功时间
    LAST_SUCCESS_UNIX.store(license::now_secs(), Ordering::Release);

    // 【APC8 任务2】网络恢复/定时心跳顺带做一次静默续期（内部按 <6h 与单飞节流）
    license::ensure_token_fresh(&state.data_dir, &settings).await;

    // 1. 授权级熔断：优先使用 app_policy 签名 payload（【APC8 任务5】）。
    //    有 signed 但验签失败时**绝不回落到未签名字段**，本轮 runtime 直接忽略。
    let mut verified_policy_issued_at: Option<i64> = None;
    let (effective_runtime, signed_version_claims): (
        Option<RuntimePerception>,
        Option<SignedVersionClaims>,
    ) = match resp.signed.as_ref() {
        Some(env) => match crate::core::ed25519_verify::verify(
            env,
            &device_id_str,
            &install_id,
            expected_license_ref.as_deref(),
            Some("app_policy"),
            license::now_secs(),
        ) {
            Ok(claims) => {
                verified_policy_issued_at = claims.issued_at;
                let vc = extract_signed_version_claims(&claims);
                (Some(policy_runtime(&claims, resp.runtime.as_ref())), Some(vc))
            }
            Err(e) => {
                let msg = format!("app_policy 验签失败，忽略本次 runtime（不采信未签名字段）: {e}");
                warn!("{msg}");
                crate::core::logger::warn(crate::core::logger::MOD_PRO, &msg);
                (None, None)
            }
        },
        // 旧服务端未下发签名信封：保留按未签名 runtime 的兼容行为
        None => (resp.runtime.clone(), None),
    };
    // 1. 先落地版本生命周期策略与管控级阻断；allowed=false 时服务端下发占位空 runtime，
    //    严禁先调 apply_runtime 把付费 Pro/买断授权或 Alpha 凭证误标为过期/撤销（与 force_runtime_check 对齐）。
    let is_alpha = has_alpha_key
        || effective_runtime.as_ref().is_some_and(|r| r.alpha)
        || state.entitlement.read().alpha;
    let control_blocked = apply_control_and_version_policy(
        app,
        state,
        &base,
        platform,
        arch,
        is_alpha,
        &device_id_str,
        &resp,
        signed_version_claims.as_ref(),
        false,
    )
    .await;

    // 2. 仅在未被管控阻断时同步 runtime 授权态与席位
    if control_blocked.is_none()
        && let Some(runtime) = effective_runtime.as_ref()
    {
        apply_runtime(app, state, &state.data_dir, runtime);
        // /api/app/check 与 /heartbeat 生产响应不含 used_seats，
        // 顺带同步一次 /api/license/status，保证管理后台解绑/新增设备后席位实时一致
        let (_, rt_used) = runtime.extracted_seats();
        let has_active_license = {
            let cur = state.entitlement.read();
            cur.is_unlocked() || (cur.status == "active" && cur.buyout_out_of_scope)
        };
        if rt_used.is_none()
            && !runtime.alpha
            && has_active_license
            && let Some(seats) = license::refresh_seats_only(&state.data_dir, &settings).await
        {
            let mut cur = state.entitlement.read().clone();
            cur.max_seats = seats.max_seats.or(cur.max_seats);
            cur.used_seats = seats.used_seats.or(cur.used_seats);
            cur.sync_available = seats.sync_available;
            state.apply_entitlement(cur);
        }
    }

    // 3. 持久化已验签的管控信封（含 warn 宽限期与 force 强制升级），防断网/屏蔽官网绕过
    if let (Some(env), Some(iat)) = (resp.signed.as_ref(), verified_policy_issued_at) {
        let effective_policy = state.version_policy.read().clone();
        persist_signed_policy_cache(&state.data_dir, env, iat, effective_policy);
    }
}

/// 统一落地版本生命周期策略与管控级阻断（report_once / force_runtime_check / recheck_control_now 共用）
#[allow(clippy::too_many_arguments)]
async fn apply_control_and_version_policy(
    app: &AppHandle,
    state: &AppState,
    base: &str,
    platform: &str,
    arch: Option<&str>,
    is_alpha: bool,
    device_id: &str,
    resp: &ControlResponse,
    signed_claims: Option<&SignedVersionClaims>,
    force_refresh_catalog: bool,
) -> Option<(String, String)> {
    let norm_reason = normalize_block_reason(&resp.reason);
    let need_catalog = force_refresh_catalog
        || resp.version_policy.is_none()
        || (!resp.allowed && norm_reason == REASON_VERSION);
    let catalog = if need_catalog {
        fetch_release_catalog_cached(base, force_refresh_catalog).await
    } else {
        None
    };

    let policy = resolve_effective_version_policy(
        base,
        platform,
        arch,
        env!("CARGO_PKG_VERSION"),
        is_alpha,
        resp.allowed,
        &norm_reason,
        &resp.message,
        resp.version_policy.clone(),
        signed_claims,
        catalog.as_ref(),
        license::now_secs(),
    );
    publish_version_policy(app, state, policy.clone());

    if !resp.allowed {
        let block_policy = (norm_reason == REASON_VERSION).then_some(policy);
        let res = enforce_control_block(
            app,
            state,
            &resp.reason,
            &resp.message,
            block_policy,
            device_id,
        )
        .await;
        return Some(res);
    }

    if policy.status == "force" {
        let msg = policy
            .summary
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&resp.message)
            .to_string();
        let res =
            enforce_control_block(app, state, REASON_VERSION, &msg, Some(policy), device_id).await;
        return Some(res);
    }

    clear_control_block(app, state, &resp.reason, &resp.message);
    None
}

/// 解除管控：清除 control_block 并广播 allowed=true（仅在确有阻断时广播）
fn clear_control_block(app: &AppHandle, state: &AppState, reason: &str, message: &str) {
    if state.control_block.read().is_some() {
        *state.control_block.write() = None;
        let _ = app.emit(
            "app://control",
            &serde_json::json!({
                "allowed": true,
                "reason": reason,
                "message": message,
            }),
        );
    }
}

/// 【APC 任务4 + 商业化版本管控】应用管控级阻断（allowed=false 或 force 策略到期）：
/// - 保留服务端原始 reason（device_blocked / user_blocked / version_blocked / 未知）；
/// - message 非空时优先展示，空才用默认文案；
/// - 版本升级且 enforce_mode="graceful" 时，若内核正在运行则不暴力掐断当前会话
///   （标记 pending_disconnect=true，阻止再次启动，断开或重启后自动升格全屏引导）；
/// - 安全风控封禁（device_blocked / user_blocked）与 immediate 紧急熔断恒立刻停止内核；
/// - 阻断内容未变化时跳过重复广播（心跳每 5 分钟一次）。
/// 返回最终 (reason, message)。
async fn enforce_control_block(
    app: &AppHandle,
    state: &AppState,
    raw_reason: &str,
    raw_message: &str,
    version_policy: Option<VersionPolicy>,
    device_id: &str,
) -> (String, String) {
    let reason = normalize_block_reason(raw_reason);
    if !matches!(
        reason.as_str(),
        REASON_DEVICE | REASON_USER | REASON_VERSION
    ) {
        // 未知原因保留原始值（脱敏后）仅记录日志，前端走通用封禁 UI
        warn!("app-control: 服务端返回未识别的管控原因: {reason}");
    }
    let message = if raw_message.trim().is_empty() {
        default_message(&reason)
    } else {
        raw_message.to_string()
    };

    let enforce_mode = version_policy
        .as_ref()
        .map(|p| p.enforce_mode.as_str())
        .unwrap_or("graceful");
    let core_running = *state.status.read() == CoreStatus::Running;
    let pending_disconnect = should_gracefully_defer_block(&reason, enforce_mode, core_running);

    if !pending_disconnect && core_running {
        // 安全封禁或 immediate 紧急熔断：立即停止运行中的内核并同步状态机
        let _ = state.transition(CoreStatus::Stopping);
        if let Err(e) = crate::ipc::commands::do_stop(state).await {
            warn!("app-control: stop kernel failed: {e}");
        }
        *state.started_at.write() = None;
        let _ = state.transition(CoreStatus::Stopped);
    }

    let device_short_id = if matches!(reason.as_str(), REASON_DEVICE | REASON_USER | REASON_GENERIC) {
        device_short_code(device_id)
    } else {
        None
    };

    let next_block = ControlBlock {
        reason: reason.clone(),
        message: message.clone(),
        pending_disconnect,
        version_policy,
        device_short_id,
    };

    let changed = state.control_block.read().as_ref() != Some(&next_block);
    *state.control_block.write() = Some(next_block.clone());

    if changed {
        let _ = app.emit(
            "app://control",
            &serde_json::json!({
                "allowed": false,
                "reason": next_block.reason,
                "message": next_block.message,
                "pendingDisconnect": next_block.pending_disconnect,
                "versionPolicy": next_block.version_policy,
                "deviceShortId": next_block.device_short_id,
            }),
        );
    }
    (reason, message)
}

/// 启动单次上报：先离线秒级恢复本地已签名管控缓存（防断网/屏蔽官网绕过），再发起联网检查
pub fn spawn_startup_check(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        apply_offline_cached_policy(&app, &state).await;
        report_once(&app, &state, ReportKind::Check).await;
    });
}

/// 心跳循环：启动上报完成后每 5 分钟（300 秒，服务端约定的最小间隔）一次
pub fn spawn_heartbeat(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(300)).await;
            let state = app.state::<AppState>();
            report_once(&app, &state, ReportKind::Heartbeat).await;
        }
    });
}

// ---------------- 权威强制校验 + 前台唤醒 ----------------

/// 暴露给 commands.rs（refresh_entitlement）：直接用权威 runtime 做一次强制校验。
/// 返回 (EntitlementStatus, Option<revoke_msg>)；Err 表示网络失败或管控阻断。
pub async fn force_runtime_check(
    app: &AppHandle,
    state: &AppState,
) -> Result<(EntitlementStatus, Option<String>), String> {
    let settings = state.settings.read().clone();
    let base = super::license::api_base(&settings);
    let url = format!("{base}{}", crate::obf!("/api/app/check"));
    let (device_model, os_version) = device_info();

    let device_id_str =
        license::device_id(&state.data_dir).map_err(|e| sanitize(&e.to_string()))?;
    let install_id =
        license::get_or_create_install_id(&state.data_dir).map_err(|e| sanitize(&e.to_string()))?;

    let saved_key = super::license::get_saved_license_key(&state.data_dir);
    let alpha_key = saved_key
        .as_ref()
        .filter(|k| k.trim().starts_with("A-") || k.trim().starts_with("a-"))
        .cloned();
    let has_alpha_key = alpha_key.is_some();
    let expected_license_ref = saved_key.as_deref().map(license::license_ref);
    let platform = platform_name();
    let arch = platform_arch();
    let payload = AppCheckRequest {
        platform: platform.into(),
        arch: arch.map(String::from),
        device_model,
        os_version,
        app_version: env!("CARGO_PKG_VERSION").into(),
        license_key: saved_key,
        alpha_license_key: alpha_key,
        install_id,
        device_id: device_id_str,
    };

    // 【APC 任务3】与后台 check/heartbeat 共用同一把单飞锁 + 独立直连客户端：
    // 不走授权模块的本地代理/DoH 容灾链路（管控请求必须是最短直连路径），
    // 且同一时刻只允许一个管控请求在途。
    if REPORT_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("授权状态同步中，请稍后重试".to_string());
    }
    let _flight = ReportFlightGuard;

    let resp = post_control_resilient(&url, &payload).await?;

    if !resp.status().is_success() {
        return Err(format!(
            "授权服务返回 HTTP {}，无法完成权威校验",
            resp.status()
        ));
    }
    let parsed: ControlResponse = resp.json().await.map_err(|e| sanitize(&e.to_string()))?;
    LAST_SUCCESS_UNIX.store(license::now_secs(), Ordering::Release);

    // 授权级熔断：与心跳走完全相同的 app_policy 验签 + apply_runtime（含 pro://revoked 广播），
    // 避免「立即校验」与后台心跳出现两套不一致的解绑/到期判定。
    let (effective_runtime, signed_version_claims): (
        Option<RuntimePerception>,
        Option<SignedVersionClaims>,
    ) = match parsed.signed.as_ref() {
        Some(env) => match crate::core::ed25519_verify::verify(
            env,
            &payload.device_id,
            &payload.install_id,
            expected_license_ref.as_deref(),
            Some("app_policy"),
            license::now_secs(),
        ) {
            Ok(claims) => {
                let vc = extract_signed_version_claims(&claims);
                (Some(policy_runtime(&claims, parsed.runtime.as_ref())), Some(vc))
            }
            Err(e) => {
                let msg =
                    format!("force_runtime_check app_policy 验签失败，忽略未签名 runtime: {e}");
                warn!("{msg}");
                crate::core::logger::warn(crate::core::logger::MOD_PRO, &msg);
                (None, None)
            }
        },
        None => (parsed.runtime.clone(), None),
    };

    let is_alpha = has_alpha_key
        || effective_runtime.as_ref().is_some_and(|r| r.alpha)
        || state.entitlement.read().alpha;

    // 管控级阻断与版本策略统一落地
    if let Some((reason, message)) = apply_control_and_version_policy(
        app,
        state,
        &base,
        platform,
        arch,
        is_alpha,
        &payload.device_id,
        &parsed,
        signed_version_claims.as_ref(),
        false,
    )
    .await
    {
        return Err(sanitize(&format!(
            "授权服务管控阻断（{reason}）：{message}"
        )));
    }

    let mut revoke_reason: Option<String> = None;
    if let Some(runtime) = effective_runtime.as_ref() {
        let reason = decide_revoke(runtime);
        if apply_runtime(app, state, &state.data_dir, runtime).is_some() {
            revoke_reason = reason.map(str::to_string);
        }
    } else {
        // 服务端 runtime 缺失 → 回落到旧的 GET /api/license/status 兼容路径
        match license::verify_remote_forced(&state.data_dir, &settings).await {
            Ok(ent) => state.apply_entitlement(ent),
            Err(e) => return Err(sanitize(&e.to_string())),
        }
    }

    let ent = state.entitlement.read().clone();
    Ok((ent, revoke_reason))
}

/// 前端手动重新检查管控与版本状态（升级弹窗「重新检查」与设置页「软件版本」共用）：
/// 始终强制刷新 /api/downloads 与 /api/changelog 目录缓存，管理员放宽规则或上传新包后秒级可见。
pub async fn recheck_control_now(
    app: &AppHandle,
    state: &AppState,
) -> Result<AppControlSnapshot, String> {
    let settings = state.settings.read().clone();
    let base = super::license::api_base(&settings);
    let url = format!("{base}{}", crate::obf!("/api/app/check"));
    let (device_model, os_version) = device_info();

    let device_id_str = license::device_id(&state.data_dir).map_err(|e| {
        warn!("app-control: manual recheck device_id failed: {}", sanitize(&e.to_string()));
        "update_service_unavailable".to_string()
    })?;
    let install_id = license::get_or_create_install_id(&state.data_dir).map_err(|e| {
        warn!("app-control: manual recheck install_id failed: {}", sanitize(&e.to_string()));
        "update_service_unavailable".to_string()
    })?;

    let saved_key = super::license::get_saved_license_key(&state.data_dir);
    let alpha_key = saved_key
        .as_ref()
        .filter(|k| k.trim().starts_with("A-") || k.trim().starts_with("a-"))
        .cloned();
    let has_alpha_key = alpha_key.is_some();
    let expected_license_ref = saved_key.as_deref().map(license::license_ref);
    let platform = platform_name();
    let arch = platform_arch();
    let payload = AppCheckRequest {
        platform: platform.into(),
        arch: arch.map(String::from),
        device_model,
        os_version,
        app_version: env!("CARGO_PKG_VERSION").into(),
        license_key: saved_key,
        alpha_license_key: alpha_key,
        install_id,
        device_id: device_id_str,
    };

    // 若启动/心跳检查正在途，最多等待 5 秒汇合结果，避免误返回空快照导致前端误报「已是最新」
    let prev_success = LAST_SUCCESS_UNIX.load(Ordering::Acquire);
    let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut waited_in_flight = false;
    let mut acquired = false;
    loop {
        if REPORT_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            acquired = true;
            break;
        }
        waited_in_flight = true;
        if tokio::time::Instant::now() >= wait_deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    }
    if !acquired {
        let cb = state.control_block.read().clone();
        let vp = state.version_policy.read().clone();
        if LAST_SUCCESS_UNIX.load(Ordering::Acquire) > prev_success && (vp.is_some() || cb.is_some()) {
            return Ok(AppControlSnapshot {
                control_block: cb,
                version_policy: vp,
            });
        }
        return Err("update_network_unavailable".to_string());
    }
    let _flight = ReportFlightGuard;

    if waited_in_flight
        && LAST_SUCCESS_UNIX.load(Ordering::Acquire) > prev_success
        && (state.version_policy.read().is_some() || state.control_block.read().is_some())
    {
        return Ok(AppControlSnapshot {
            control_block: state.control_block.read().clone(),
            version_policy: state.version_policy.read().clone(),
        });
    }

    let resp = match post_control_resilient(&url, &payload).await {
        Ok(r) => r,
        Err(e) => {
            warn!("app-control: manual recheck direct failed, trying manifest fallback: {e}");
            let is_alpha = has_alpha_key || state.entitlement.read().alpha;
            if fetch_and_apply_signed_manifest_fallback(
                app,
                state,
                &base,
                platform,
                arch,
                is_alpha,
                &payload.device_id,
            )
            .await
            {
                return Ok(AppControlSnapshot {
                    control_block: state.control_block.read().clone(),
                    version_policy: state.version_policy.read().clone(),
                });
            }
            apply_offline_cached_policy(app, state).await;
            return Err("update_network_unavailable".to_string());
        }
    };

    if !resp.status().is_success() {
        warn!(
            "app-control: manual recheck returned HTTP {}",
            resp.status().as_u16()
        );
        return Err("update_service_unavailable".to_string());
    }
    let parsed: ControlResponse = resp.json().await.map_err(|e| {
        warn!("app-control: manual recheck invalid json: {}", sanitize(&e.to_string()));
        "update_service_unavailable".to_string()
    })?;
    LAST_SUCCESS_UNIX.store(license::now_secs(), Ordering::Release);

    let mut verified_policy_issued_at: Option<i64> = None;
    let (effective_runtime, signed_version_claims): (
        Option<RuntimePerception>,
        Option<SignedVersionClaims>,
    ) = match parsed.signed.as_ref() {
        Some(env) => match crate::core::ed25519_verify::verify(
            env,
            &payload.device_id,
            &payload.install_id,
            expected_license_ref.as_deref(),
            Some("app_policy"),
            license::now_secs(),
        ) {
            Ok(claims) => {
                verified_policy_issued_at = claims.issued_at;
                let vc = extract_signed_version_claims(&claims);
                (Some(policy_runtime(&claims, parsed.runtime.as_ref())), Some(vc))
            }
            Err(_) => (None, None),
        },
        None => (parsed.runtime.clone(), None),
    };
    let is_alpha = has_alpha_key
        || effective_runtime.as_ref().is_some_and(|r| r.alpha)
        || state.entitlement.read().alpha;

    let control_blocked = apply_control_and_version_policy(
        app,
        state,
        &base,
        platform,
        arch,
        is_alpha,
        &payload.device_id,
        &parsed,
        signed_version_claims.as_ref(),
        true,
    )
    .await;

    if control_blocked.is_none()
        && let Some(runtime) = effective_runtime.as_ref()
    {
        apply_runtime(app, state, &state.data_dir, runtime);
    }

    if let (Some(env), Some(iat)) = (parsed.signed.as_ref(), verified_policy_issued_at) {
        let effective_policy = state.version_policy.read().clone();
        persist_signed_policy_cache(&state.data_dir, env, iat, effective_policy);
    }

    Ok(AppControlSnapshot {
        control_block: state.control_block.read().clone(),
        version_policy: state.version_policy.read().clone(),
    })
}

/// 【APP23 任务2.1】巡检/云同步错误脱敏：先经授权模块统一剥离
/// http(s) URL 与网络错误原始报错，再截断到 200 字符，
/// 严禁把 /api/app/check 等后端接口地址暴露到界面或日志。
fn sanitize(s: &str) -> String {
    let clean = super::license::sanitize_license_error(s);
    if clean.len() > 200 {
        clean.chars().take(200).collect()
    } else {
        clean
    }
}

// ---------------- 前台唤醒自动感知 ----------------

/// 【APC 任务4】最近一次前台补发尝试时间（失败也记录，避免切前台反复重试）
static FOREGROUND_LAST_ATTEMPT: AtomicI64 = AtomicI64::new(0);

/// App 从后台回前台（visibility changed visible）触发一次 heartbeat 校验。
/// 【APC 任务4】去重窗口 5 分钟（与心跳周期一致）：
/// - 距上次成功上报或上次尝试不足 5 分钟 → 不重复发送；
/// - 达到 5 分钟 → 立即补发一次 heartbeat；
/// - 失败不无限重试（尝试时间同样计入窗口），网络恢复后按时间规则补发。
pub fn schedule_foreground_check(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let now = license::now_secs();
        let last = FOREGROUND_LAST_ATTEMPT
            .load(Ordering::Acquire)
            .max(last_success_unix());
        if last > 0 && now - last < 300 {
            return;
        }
        FOREGROUND_LAST_ATTEMPT.store(now, Ordering::Release);
        let state = app.state::<AppState>();
        report_once(&app, &state, ReportKind::Heartbeat).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(
        plan: Option<&str>,
        subscription_active: Option<bool>,
        device_bound: Option<bool>,
        alpha: bool,
    ) -> RuntimePerception {
        RuntimePerception {
            plan: plan.map(|p| p.to_string()),
            subscription_active,
            device_bound,
            alpha,
            ..Default::default()
        }
    }

    /// 【APC 任务3】订阅字段缺失绝不能被当成 false，否则旧服务端会把所有人踢下线
    #[test]
    fn appc_missing_subscription_is_not_expired() {
        assert_eq!(
            decide_revoke(&rt(Some("pro"), None, Some(true), false)),
            None
        );
        assert_eq!(
            decide_revoke(&rt(Some("pro"), Some(true), Some(true), false)),
            None
        );
        assert_eq!(
            decide_revoke(&rt(Some("pro"), Some(false), Some(true), false)),
            Some(REVOKE_EXPIRED)
        );
    }

    /// 【APC 任务3】Free 与买断不得触发 revoke
    #[test]
    fn appc_free_and_team_are_not_revoked() {
        assert_eq!(
            decide_revoke(&rt(Some("free"), Some(false), Some(true), false)),
            None
        );
        assert_eq!(
            decide_revoke(&rt(Some("team"), Some(false), Some(true), false)),
            None
        );
        assert_eq!(
            decide_revoke(&rt(Some("buyout"), Some(false), Some(true), false)),
            None
        );
        // 订阅字段缺失 + team（永久）
        assert_eq!(
            decide_revoke(&rt(Some("team"), None, Some(true), false)),
            None
        );
    }

    /// 【APC 任务5】plan=null 是未激活/Free 基线，不得按「授权到期」剥夺；
    /// 但 Alpha 内测到期后服务端同样退回未激活态，此时必须识别为内测到期。
    #[test]
    fn appc_null_plan_is_free_not_expired() {
        assert_eq!(
            decide_revoke(&rt(None, Some(false), Some(true), false)),
            None
        );
        assert_eq!(decide_revoke(&rt(None, None, Some(true), false)), None);
        assert_eq!(
            decide_revoke(&rt(None, Some(false), Some(true), true)),
            Some(REVOKE_ALPHA_EXPIRED)
        );
    }

    /// 【APC 任务4】封禁原因必须原样保留，未知/空原因不得伪装成 version_blocked
    #[test]
    fn appc_block_reason_preserved() {
        assert_eq!(normalize_block_reason("device_blocked"), REASON_DEVICE);
        assert_eq!(normalize_block_reason("user_blocked"), REASON_USER);
        assert_eq!(normalize_block_reason("version_blocked"), REASON_VERSION);
        assert_eq!(
            normalize_block_reason("custom_future_reason"),
            "custom_future_reason"
        );
        assert_eq!(normalize_block_reason("  "), REASON_GENERIC);
        assert_ne!(
            normalize_block_reason("custom_future_reason"),
            REASON_VERSION
        );
        // 三类已知原因必须有各自独立的默认文案
        assert!(default_message(REASON_DEVICE).contains("终端"));
        assert!(default_message(REASON_USER).contains("账号"));
        assert!(default_message(REASON_VERSION).contains("版本"));
    }

    /// 【APC 任务3】管控客户端必须独立直连（no_proxy）+ 5 秒超时 + 单飞
    #[test]
    fn appc_control_client_is_isolated() {
        assert_eq!(REPORT_TIMEOUT, std::time::Duration::from_secs(5));
        assert_eq!(REPORT_CONNECT_TIMEOUT, std::time::Duration::from_secs(3));
        let src = include_str!("app_control.rs");
        assert!(src.contains(".no_proxy()"));
        // 手动强制校验不得再走授权模块的代理容灾链路
        assert!(!src.contains(concat!("post_", "with_fallback")));
    }

    /// 【APC 任务5】Alpha 解绑/到期必须与正式授权区分
    #[test]
    fn appc_alpha_revoke_reasons() {
        assert_eq!(
            decide_revoke(&rt(Some("pro"), Some(true), Some(false), true)),
            Some(REVOKE_ALPHA_UNBOUND)
        );
        assert_eq!(
            decide_revoke(&rt(Some("pro"), Some(false), Some(true), true)),
            Some(REVOKE_ALPHA_EXPIRED)
        );
        assert_eq!(
            decide_revoke(&rt(Some("pro"), Some(true), Some(false), false)),
            Some(REVOKE_UNBOUND)
        );
        let (zh, _) = revoke_message(REVOKE_ALPHA_UNBOUND);
        assert!(zh.contains("Alpha"), "Alpha 解绑必须使用内测专用文案");
    }

    /// 【APC4 任务4 / 对齐 client-buyout-version-management.md】买断版本范围三态：
    /// 显式 true/false 优先；缺失时用**本机主版本**对比 included_major，
    /// 绝不因服务端发布 v2.0 误锁仍在运行 v1.5 的老买断用户。
    #[test]
    fn apc4_buyout_scope_three_states() {
        let mk = |scope, srv_latest, inc| RuntimePerception {
            plan: Some("team".into()),
            version_in_scope: scope,
            current_major: srv_latest,
            included_major: inc,
            ..Default::default()
        };
        // 服务端显式判定优先
        assert!(!buyout_out_of_scope_for_major(
            &mk(Some(true), Some(99), Some(4)),
            Some(5)
        ));
        assert!(buyout_out_of_scope_for_major(
            &mk(Some(false), Some(2), Some(1)),
            Some(2)
        ));
        // 服务端缺失 version_in_scope 时按本机安装主版本兜底比对：
        // 买断 v1，服务端已发 v2，但用户仍在用 v1 → 在范围内（允许继续使用）
        assert!(!buyout_out_of_scope_for_major(
            &mk(None, Some(2), Some(1)),
            Some(1)
        ));
        // 买断 v1，用户升级到 v2 → 超出范围
        assert!(buyout_out_of_scope_for_major(
            &mk(None, Some(2), Some(1)),
            Some(2)
        ));
        assert!(!buyout_out_of_scope_for_major(
            &mk(None, Some(4), Some(4)),
            Some(4)
        ));
        assert!(!buyout_out_of_scope_for_major(
            &mk(None, None, None),
            Some(2)
        ));
        // 非买断方案永不触发升级引导
        let mut pro = mk(Some(false), Some(9), Some(1));
        pro.plan = Some("pro".into());
        assert!(!buyout_out_of_scope_for_major(&pro, Some(9)));
    }

    /// 生产 app_policy 签名 payload 为 camelCase（deviceBound/versionInScope/expiresAt ISO）：
    /// policy_runtime 必须完整承接，绝不因 snake_case 错配丢失解绑或买断版本判定。
    #[test]
    fn policy_runtime_reads_production_camelcase_fields() {
        let payload: crate::core::ed25519_verify::TokenPayload =
            serde_json::from_value(serde_json::json!({
                "kind": "app_policy",
                "plan": "team",
                "subscriptionActive": true,
                "expiresAt": "2026-12-16T10:12:00.000Z",
                "maxSeats": 3,
                "usedSeats": 2,
                "deviceBound": false,
                "includedMajor": 1,
                "currentMajor": 2,
                "versionInScope": false,
                "alpha": false,
            }))
            .expect("deserialize TokenPayload");
        let rt = policy_runtime(&payload, None);
        assert_eq!(rt.plan.as_deref(), Some("team"));
        assert_eq!(rt.subscription_active, Some(true));
        assert_eq!(rt.device_bound, Some(false));
        assert_eq!(rt.version_in_scope, Some(false));
        assert_eq!(rt.included_major, Some(1));
        assert_eq!(rt.current_major, Some(2));
        assert_eq!(rt.max_seats, Some(3));
        assert_eq!(rt.used_seats, Some(2));
        assert!(rt.resolved_expires_at().is_some());
        assert_eq!(decide_revoke(&rt), Some(REVOKE_UNBOUND));
    }

    /// 【APC 任务2】check 与 heartbeat 必须命中不同接口
    #[test]
    fn appc_report_kind_routes() {
        let base = "https://example.invalid";
        assert!(ReportKind::Check.url(base).ends_with("/api/app/check"));
        assert!(
            ReportKind::Heartbeat
                .url(base)
                .ends_with("/api/app/heartbeat")
        );
    }

    /// 【APC 任务3】同步授权字段：Free 不解锁，有效 Pro 会把 expired 修正为 active
    #[test]
    fn appc_free_plan_does_not_unlock() {
        // 纯逻辑校验：free 分支写 inactive，非 free 分支写 active
        let src = include_str!("app_control.rs");
        assert!(src.contains("ent.status = \"inactive\".into();"));
        assert!(src.contains("ent.status = \"active\".into();"));
    }

    #[test]
    fn version_policy_semver_and_highlights_parsing() {
        use std::cmp::Ordering;
        assert_eq!(compare_semver("0.4.35", "0.4.38"), Some(Ordering::Less));
        assert_eq!(compare_semver("v0.4.9", "0.4.10"), Some(Ordering::Less));
        assert_eq!(compare_semver("0.4.38", "v0.4.38"), Some(Ordering::Equal));
        assert_eq!(compare_semver("1.0.0", "0.9.99"), Some(Ordering::Greater));
        assert_eq!(compare_semver("invalid", "0.4.38"), None);

        let bullets = split_changelog_highlights(
            "1、修复 macOS TUN 切换报错；2、优化 iOS 流量波形图；3、提升 P2P 直连速度；4、优化日志；5、多余截断。",
        );
        assert_eq!(bullets.len(), 4);
        assert_eq!(bullets[0], "修复 macOS TUN 切换报错");
        assert_eq!(bullets[1], "优化 iOS 流量波形图");

        assert_eq!(download_platform_key("ios", None), "ios");
        assert_eq!(download_platform_key("android", None), "android");
        assert_eq!(download_platform_key("macos", Some("arm64")), "macos-arm64");
        assert_eq!(download_platform_key("macos", Some("x64")), "macos-x64");
    }

    #[test]
    fn version_policy_graceful_defer_never_applies_to_security_blocks() {
        // 普通版本升级运行中应优雅退场，不掐断当前会话
        assert!(should_gracefully_defer_block(REASON_VERSION, "graceful", true));
        // 内核未运行时直接展示全屏升级引导
        assert!(!should_gracefully_defer_block(REASON_VERSION, "graceful", false));
        // immediate 紧急安全更新立即停内核
        assert!(!should_gracefully_defer_block(REASON_VERSION, "immediate", true));
        // 终端/用户安全封禁永不延后
        assert!(!should_gracefully_defer_block(REASON_DEVICE, "graceful", true));
        assert!(!should_gracefully_defer_block(REASON_USER, "graceful", true));
    }

    #[test]
    fn version_policy_fallback_enrichment_alpha_and_deadline_escalation() {
        let catalog = ReleaseCatalog {
            apps: vec![
                DownloadAppDto {
                    id: "stable-id".into(),
                    requires_alpha_invite: false,
                    downloads: vec![DownloadItemDto {
                        platform: "ios".into(),
                        version: "0.4.39".into(),
                        url: "/download/prism-proxy/ios".into(),
                        has_file: true,
                        sha256: None,
                        file_size: None,
                    }],
                },
                DownloadAppDto {
                    id: "alpha-id".into(),
                    requires_alpha_invite: true,
                    downloads: vec![DownloadItemDto {
                        platform: "macos-arm64".into(),
                        version: "0.4.39".into(),
                        url: "/download/prism-test/macos-arm64".into(),
                        has_file: true,
                        sha256: None,
                        file_size: None,
                    }],
                },
            ],
            entries: vec![ChangelogEntryDto {
                app_id: "alpha-id".into(),
                version: "0.4.39".into(),
                body: "修复 macOS TUN 切换；升级商业化版本更新引导。".into(),
                body_en: Some("Fixed macOS TUN switch; upgraded version lifecycle UI.".into()),
            }],
        };

        // 1. 现网旧 API（无 version_policy）下，稳定版放行但有新版 → optional + 公开 R2 直链
        let opt = resolve_effective_version_policy(
            "https://prism.sarl",
            "ios",
            None,
            "0.4.35",
            false,
            true,
            "",
            "",
            None,
            None,
            Some(&catalog),
            1_700_000_000,
        );
        assert_eq!(opt.status, "optional");
        assert_eq!(opt.latest_version.as_deref(), Some("0.4.39"));
        assert_eq!(
            opt.download_url.as_deref(),
            Some("https://prism.sarl/download/prism-proxy/ios")
        );

        // 2. Alpha 通道触发 version_blocked → force + 统一导向 /alpha（避免未登录直链 401）+ 携带更新要点
        let alpha_force = resolve_effective_version_policy(
            "https://prism.sarl",
            "macos",
            Some("arm64"),
            "0.4.35",
            true,
            false,
            REASON_VERSION,
            "请升级到最新版本",
            None,
            None,
            Some(&catalog),
            1_700_000_000,
        );
        assert_eq!(alpha_force.status, "force");
        assert_eq!(alpha_force.channel, "alpha");
        assert_eq!(alpha_force.download_url.as_deref(), Some("https://prism.sarl/alpha"));
        assert_eq!(alpha_force.highlights.len(), 2);

        // 3. Stage 2 下发 warn + 已过 deadline_at → 自动升格为 force；且验签字段覆盖未签名篡改
        let srv_warn = VersionPolicy {
            status: "warn".into(),
            enforce_mode: "graceful".into(),
            channel: "stable".into(),
            current_version: "0.4.35".into(),
            latest_version: Some("0.4.39".into()),
            min_version: Some("0.4.38".into()),
            deadline_at: Some("2026-12-01T00:00:00.000Z".into()),
            title: None,
            summary: None,
            summary_en: None,
            highlights: vec![],
            highlights_en: vec![],
            download_url: Some("javascript:alert(1)".into()),
            web_url: None,
            release_notes_url: None,
            sha256: None,
            file_size: None,
            buyout_upgrade: None,
        };
        let escalated = resolve_effective_version_policy(
            "https://prism.sarl",
            "ios",
            None,
            "0.4.35",
            false,
            true,
            "",
            "",
            Some(srv_warn),
            Some(&SignedVersionClaims {
                status: Some("warn".into()),
                min_version: Some("0.4.38".into()),
                deadline_at: Some("2026-12-01T00:00:00.000Z".into()),
                enforce_mode: Some("immediate".into()),
                ..Default::default()
            }),
            Some(&catalog),
            1_800_000_000,
        );
        assert_eq!(escalated.status, "force");
        assert_eq!(escalated.enforce_mode, "immediate");
        // 非法 javascript: 协议必须被拒绝并回落安全 HTTPS 链接
        assert_eq!(
            escalated.download_url.as_deref(),
            Some("https://prism.sarl/download/prism-proxy/ios")
        );
    }

    /// 离线抗屏蔽签名策略清单：覆盖四级版本控制（推荐 / 7天宽限 / 宽限到期离线升格强断 / 紧急强断 / 精准版本黑名单 / 买断保护）
    #[test]
    fn offline_manifest_evaluates_all_four_tiers_and_escalates_deadline() {
        let claims: crate::core::ed25519_verify::TokenPayload =
            serde_json::from_value(serde_json::json!({
                "kind": "version_manifest",
                "keyId": "prism-1",
                "issuedAt": 1_765_000_000i64,
                "tokenExpiresAt": 1_765_604_800i64,
                "minRules": [
                    {
                        "platform": "ios",
                        "min_version": "0.4.38",
                        "recommended_version": "0.4.45",
                        "warn_below_version": "0.4.43",
                        "deadline_at": "2026-12-15T00:00:00.000Z",
                        "enforce_mode": "immediate",
                        "title": "安全升级提醒",
                        "summary": "请升级至最新稳定版"
                    }
                ],
                "blockedVersions": [
                    { "platform": "all", "version": "0.4.40", "note": "该版本存在已知漏洞" }
                ],
                "latestDownloads": {
                    "ios": { "version": "0.4.45", "url": "https://prism.sarl/download/prism-proxy/ios" }
                }
            }))
            .unwrap();

        let before_deadline = license::parse_expires_at("2026-12-10T00:00:00.000Z").unwrap();
        let after_deadline = license::parse_expires_at("2026-12-16T00:00:00.000Z").unwrap();

        // 1) 仅推荐更新（0.4.43 < 0.4.45）
        let p_opt = evaluate_version_manifest_claims(
            &claims,
            "https://prism.sarl",
            "ios",
            None,
            "0.4.43",
            false,
            None,
            before_deadline,
        )
        .unwrap();
        assert_eq!(p_opt.status, "optional");
        assert_eq!(p_opt.latest_version.as_deref(), Some("0.4.45"));

        // 2) 7 天日落宽限期内（0.4.42 < warn_below 0.4.43，且未到期）
        let p_warn = evaluate_version_manifest_claims(
            &claims,
            "https://prism.sarl",
            "ios",
            None,
            "0.4.42",
            false,
            None,
            before_deadline,
        )
        .unwrap();
        assert_eq!(p_warn.status, "warn");
        assert_eq!(p_warn.deadline_at.as_deref(), Some("2026-12-15T00:00:00.000Z"));

        // 3) 断网超时自动升格（即使彻底断开官网，超过 deadline_at 自动升格 force + immediate）
        let p_escalated = evaluate_version_manifest_claims(
            &claims,
            "https://prism.sarl",
            "ios",
            None,
            "0.4.42",
            false,
            None,
            after_deadline,
        )
        .unwrap();
        assert_eq!(p_escalated.status, "force");
        assert_eq!(p_escalated.enforce_mode, "immediate");

        // 4) 精准封禁某问题版本（0.4.40）
        let p_blk = evaluate_version_manifest_claims(
            &claims,
            "https://prism.sarl",
            "ios",
            None,
            "0.4.40",
            false,
            None,
            before_deadline,
        )
        .unwrap();
        assert_eq!(p_blk.status, "force");
        assert_eq!(p_blk.summary.as_deref(), Some("该版本存在已知漏洞"));

        // 5) 低于最低版本直接 force + immediate
        let p_min = evaluate_version_manifest_claims(
            &claims,
            "https://prism.sarl",
            "ios",
            None,
            "0.4.35",
            false,
            None,
            before_deadline,
        )
        .unwrap();
        assert_eq!(p_min.status, "force");
        assert_eq!(p_min.enforce_mode, "immediate");
    }

    /// 时钟回拨免疫 + 编译期日落保险丝测试
    #[test]
    fn offline_policy_clock_rollback_and_build_sunset() {
        let high_water = 1_800_000_000i64;
        let rolled_back = 1_700_000_000i64;
        assert_eq!(effective_monotonic_now(rolled_back, high_water), high_water);

        let build_ts = 1_700_000_000i64;
        // 正常 60 天日落：第 10 天不触发；第 55 天触发 warn；第 61 天触发 force
        assert!(
            evaluate_build_sunset_policy(
                "https://prism.sarl",
                "0.4.43",
                true,
                build_ts,
                Some(60),
                build_ts + 10 * 86_400
            )
            .is_none()
        );
        let warn = evaluate_build_sunset_policy(
            "https://prism.sarl",
            "0.4.43",
            true,
            build_ts,
            Some(60),
            build_ts + 55 * 86_400,
        )
        .unwrap();
        assert_eq!(warn.status, "warn");
        let force = evaluate_build_sunset_policy(
            "https://prism.sarl",
            "0.4.43",
            true,
            build_ts,
            Some(60),
            build_ts + 61 * 86_400,
        )
        .unwrap();
        assert_eq!(force.status, "force");
    }
}
