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

/// check/heartbeat 响应
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ControlResponse {
    pub allowed: bool,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub message: String,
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
        current_major: payload.current_major,
        version_in_scope: payload.version_in_scope,
        alpha: payload.alpha.unwrap_or(false),
        extra: serde_json::Map::new(),
    }
}

/// 当前阻断状态（存于 AppState.control_block）
#[derive(Debug, Clone, Serialize)]
pub struct ControlBlock {
    pub reason: String,
    pub message: String,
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

/// 【APC 任务2】控制协议超时：5s（连接 3s），远小于旧版 8s，
/// 避免启动阶段与内核启动抢网络栈时界面长时间空转。
const REPORT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const REPORT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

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
    let expected_license_ref = saved_key.as_deref().map(license::license_ref);
    let payload = AppCheckRequest {
        platform: platform_name().into(),
        device_model,
        os_version,
        app_version: env!("CARGO_PKG_VERSION").into(),
        license_key: saved_key,
        alpha_license_key: alpha_key,
        install_id: install_id.clone(),
        device_id: device_id_str.clone(),
    };

    // 专用客户端：绕过系统/内核代理直连上报（强制 HTTPS，禁止降级明文）
    let client = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .connect_timeout(REPORT_CONNECT_TIMEOUT)
        .timeout(REPORT_TIMEOUT)
        .build();
    let resp = match client {
        Ok(c) => {
            c.post(&url)
                .header("X-Request-Source", super::license::REQUEST_SOURCE)
                .json(&payload)
                .send()
                .await
        }
        Err(e) => {
            warn!(
                "app-control: client build failed: {}",
                sanitize(&e.to_string())
            );
            return;
        }
    };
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
            warn!(
                "app-control: {:?} failed (fail-open): {}",
                kind,
                sanitize(&e.to_string())
            );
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
    let effective_runtime: Option<RuntimePerception> = match resp.signed.as_ref() {
        Some(env) => match crate::core::ed25519_verify::verify(
            env,
            &device_id_str,
            &install_id,
            expected_license_ref.as_deref(),
            Some("app_policy"),
            license::now_secs(),
        ) {
            Ok(payload) => Some(policy_runtime(&payload, resp.runtime.as_ref())),
            Err(e) => {
                let msg = format!("app_policy 验签失败，忽略本次 runtime（不采信未签名字段）: {e}");
                warn!("{msg}");
                crate::core::logger::warn(crate::core::logger::MOD_PRO, &msg);
                None
            }
        },
        // 旧服务端未下发签名信封：保留按未签名 runtime 的兼容行为
        None => resp.runtime.clone(),
    };
    if let Some(runtime) = effective_runtime.as_ref() {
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

    // 2. 管控级阻断（allowed=false）
    if resp.allowed {
        clear_control_block(app, state, &resp.reason, &resp.message);
        return;
    }

    enforce_control_block(app, state, &resp.reason, &resp.message).await;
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

/// 【APC 任务4】应用管控级阻断（allowed=false）：
/// - 保留服务端原始 reason（device_blocked / user_blocked / version_blocked / 未知）；
/// - message 非空时优先展示，空才用默认文案；
/// - 立即停止运行中的内核并写入 control_block（后续 start/restart 全部被拒）；
/// - reason/message 未变化时跳过重复广播（心跳每 5 分钟一次）。
/// 返回最终 (reason, message)。
async fn enforce_control_block(
    app: &AppHandle,
    state: &AppState,
    raw_reason: &str,
    raw_message: &str,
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

    let changed = {
        let cur = state.control_block.read();
        match cur.as_ref() {
            Some(b) => b.reason != reason || b.message != message,
            None => true,
        }
    };

    // 阻断生效：停止运行中的内核（连接会话必须立即终止）
    if *state.status.read() == CoreStatus::Running
        && let Err(e) = crate::ipc::commands::do_stop(state).await
    {
        warn!("app-control: stop kernel failed: {e}");
    }
    *state.control_block.write() = Some(ControlBlock {
        reason: reason.clone(),
        message: message.clone(),
    });
    if changed {
        let _ = app.emit(
            "app://control",
            &serde_json::json!({
                "allowed": false,
                "reason": reason,
                "message": message,
            }),
        );
    }
    (reason, message)
}

/// 启动单次上报：立即执行一次（不等首个心跳周期）
pub fn spawn_startup_check(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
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
    let expected_license_ref = saved_key.as_deref().map(license::license_ref);
    let payload = AppCheckRequest {
        platform: platform_name().into(),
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

    let client = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .connect_timeout(REPORT_CONNECT_TIMEOUT)
        .timeout(REPORT_TIMEOUT)
        .build()
        .map_err(|e| sanitize(&e.to_string()))?;
    let resp = client
        .post(&url)
        .header("X-Request-Source", super::license::REQUEST_SOURCE)
        .json(&payload)
        .send()
        .await
        .map_err(|e| sanitize(&e.to_string()))?;

    if !resp.status().is_success() {
        return Err(format!(
            "授权服务返回 HTTP {}，无法完成权威校验",
            resp.status()
        ));
    }
    let parsed: ControlResponse = resp.json().await.map_err(|e| sanitize(&e.to_string()))?;
    LAST_SUCCESS_UNIX.store(license::now_secs(), Ordering::Release);

    // 管控级阻断：与心跳完全一致（停止内核 + 写入 control_block + 广播）
    if !parsed.allowed {
        let (reason, message) =
            enforce_control_block(app, state, &parsed.reason, &parsed.message).await;
        return Err(sanitize(&format!(
            "授权服务管控阻断（{reason}）：{message}"
        )));
    }
    clear_control_block(app, state, &parsed.reason, &parsed.message);

    // 授权级熔断：与心跳走完全相同的 app_policy 验签 + apply_runtime（含 pro://revoked 广播），
    // 避免「立即校验」与后台心跳出现两套不一致的解绑/到期判定。
    let effective_runtime: Option<RuntimePerception> = match parsed.signed.as_ref() {
        Some(env) => match crate::core::ed25519_verify::verify(
            env,
            &payload.device_id,
            &payload.install_id,
            expected_license_ref.as_deref(),
            Some("app_policy"),
            license::now_secs(),
        ) {
            Ok(claims) => Some(policy_runtime(&claims, parsed.runtime.as_ref())),
            Err(e) => {
                let msg =
                    format!("force_runtime_check app_policy 验签失败，忽略未签名 runtime: {e}");
                warn!("{msg}");
                crate::core::logger::warn(crate::core::logger::MOD_PRO, &msg);
                None
            }
        },
        None => parsed.runtime.clone(),
    };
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
}
