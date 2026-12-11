//! 【110.txt / 生产对齐】Ed25519 严格验签 + 时钟回拨检测
//!
//! 验签固定 7 步，绝不做任何 JSON 重新序列化：
//!   1. base64url 无 padding 解码 token.payload → payloadBytes（原始 JSON 字节，
//!      不做任何 parse 成对象再 stringify 的动作）
//!   2. base64url 无 padding 解码 token.signature → sig（必须正好 64 字节）
//!   3. 内置公钥 prism-1 = 32 字节 raw，经 `crate::obf!` 运行期还原
//!   4. Ed25519-Verifier.verify_strict(sig, payloadBytes) == true 才继续
//!   5. 验签通过后才 serde_json::from_slice(payloadBytes) 读 claims
//!   6. 防 DoS 长度边界校验（32..=4096；sync_links 32..=16384），sig 必须 64 字节，公钥必须 32 字节
//!   7. 单元测试覆盖生产真实签名信封、固定向量与篡改拒绝

use std::path::Path;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------- 内置公钥
// 生产公钥 prism-1（固定向量，不得变更）
//   base64url (无 padding): UzKKqVLOFJuozWM2UGbkKDezvzMpn7crq019eMs0F_k
//   hex:                    53328aa952ce149ba8cd63365066e42837b3bf33299fb72bab4d7d78cb3417f9
//   raw bytes (32):         由 hex 运行期解码
//
// 【ACP7 任务3】公钥常量经 `crate::obf!` 编译期混淆：发布包二进制中
// 不再出现可被 `strings` / IDA 直接检索的 hex 明文。
/// 运行期还原生产公钥（32 字节 raw）。任何解码异常返回 None → 验签失败。
fn pubkey_prism_1() -> Option<[u8; 32]> {
    let hex = crate::obf!("53328aa952ce149ba8cd63365066e42837b3bf33299fb72bab4d7d78cb3417f9");
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub const PRISM_KEY_ID: &str = "prism-1";

/// 运行期单例：[keyId -> Ed25519 VerifyingKey]。当前只有 prism-1；
/// 未来轮换时只需在本文件新增 PUBKEY_xxx 数组并补进 `init_key_map`。
pub fn init_key_map() -> &'static std::collections::HashMap<&'static str, VerifyingKey> {
    use std::collections::HashMap;
    static MAP: OnceLock<HashMap<&'static str, VerifyingKey>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut m = HashMap::new();
        if let Some(bytes) = pubkey_prism_1()
            && let Ok(k) = VerifyingKey::from_bytes(&bytes)
        {
            m.insert(PRISM_KEY_ID, k);
        }
        m
    })
}

// ---------------------------------------------------------------- SPKI pinning
pub const PINNED_SPKI_SHA256: [&str; 1] = [
    // prism.sarl 服务端证书 SPKI SHA-256（运维注入后替换）
    "0000000000000000000000000000000000000000000000000000000000000000",
];

/// SPKI 证书 pinning：SHA-256(der) 在 PINNED_SPKI_SHA256 中才返回 true。
pub fn verify_spki(der: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(der);
    let digest = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{:02x}", b));
    }
    PINNED_SPKI_SHA256.contains(&hex.as_str())
}

// ---------------------------------------------------------------- 信封与验签结果

/// 服务端下发的签名信封（激活令牌 / 状态 / 运行策略 / 订阅链接通用；
/// payload 必须是原始 JSON 的 base64url 无 padding，signature 是 Ed25519 签名的
/// base64url 无 padding）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedEnvelope {
    pub algorithm: String,
    pub key_id: String,
    /// 生产服务端在外层信封也会附带 kind（activation / status / app_policy / sync_links）
    #[serde(default)]
    pub kind: Option<String>,
    /// 原始 JSON payload 的 base64url（无 padding）
    pub payload: String,
    pub signature: String,
    /// 签名过期时间（Unix 秒）；payload 内会有同字段
    pub token_expires_at: i64,
}

/// 兼容服务端时间戳多种编码：null / Unix 秒 / Unix 毫秒 / ISO 8601 UTC 字符串
fn deserialize_opt_timestamp<'de, D>(deserializer: D) -> std::result::Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    let Some(v) = val else {
        return Ok(None);
    };
    match v {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(n) => {
            let raw = n.as_i64().or_else(|| n.as_u64().map(|u| u as i64));
            Ok(crate::core::license::normalize_ts_millis_to_sec(raw))
        }
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return Ok(None);
            }
            if let Ok(n) = t.parse::<i64>() {
                return Ok(crate::core::license::normalize_ts_millis_to_sec(Some(n)));
            }
            Ok(crate::core::license::parse_expires_at(t))
        }
        _ => Ok(None),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenPayload {
    #[serde(default, alias = "key_id")]
    pub key_id: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default, alias = "device_id")]
    pub device_id: Option<String>,
    #[serde(default, alias = "install_id")]
    pub install_id: Option<String>,
    #[serde(default, alias = "license_ref")]
    pub license_ref: Option<String>,
    #[serde(
        default,
        alias = "issued_at",
        alias = "iat",
        deserialize_with = "deserialize_opt_timestamp"
    )]
    pub issued_at: Option<i64>,
    #[serde(
        default,
        alias = "expires_at",
        deserialize_with = "deserialize_opt_timestamp"
    )]
    pub expires_at: Option<i64>,
    #[serde(
        default,
        alias = "token_expires_at",
        deserialize_with = "deserialize_opt_timestamp"
    )]
    pub token_expires_at: Option<i64>,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default, alias = "subscription_active")]
    pub subscription_active: Option<bool>,
    #[serde(default, alias = "included_major")]
    pub included_major: Option<u32>,
    #[serde(default, alias = "current_major")]
    pub current_major: Option<u32>,
    #[serde(default, alias = "max_seats", alias = "seats")]
    pub max_seats: Option<u32>,
    #[serde(default, alias = "used_seats")]
    pub used_seats: Option<u32>,
    #[serde(default, alias = "device_bound")]
    pub device_bound: Option<bool>,
    #[serde(default, alias = "version_in_scope")]
    pub version_in_scope: Option<bool>,
    #[serde(default)]
    pub alpha: Option<bool>,
    #[serde(default)]
    pub valid: Option<bool>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default, alias = "sync_available")]
    pub sync_available: Option<bool>,
    #[serde(
        default,
        alias = "revoked_before",
        deserialize_with = "deserialize_opt_timestamp"
    )]
    pub revoked_before: Option<i64>,
    #[serde(
        default,
        alias = "server_time",
        deserialize_with = "deserialize_opt_timestamp"
    )]
    pub server_time: Option<i64>,
    #[serde(default)]
    pub allowed: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Value,
}

/// 最小/最大 payload 长度（防 DoS 与空包；兼容 app_policy/status、16KB sync_links 与最多 2000 条 geo_rules 覆写）
const MIN_PAYLOAD_BYTES: usize = 32;
const MAX_PAYLOAD_BYTES_DEFAULT: usize = 4_096;
const MAX_PAYLOAD_BYTES_SYNC: usize = 16_384;
const MAX_PAYLOAD_BYTES_GEO_RULES: usize = 131_072;

#[derive(Debug, Clone, thiserror::Error)]
pub enum VerifyError {
    #[error("keyId 未知：{0}")]
    UnknownKeyId(String),
    #[error("信封与 payload keyId 不一致：payload={0} != envelope={1}")]
    KeyIdMismatch(String, String),
    #[error("信封 algorithm 必须是 Ed25519，实际 {0}")]
    WrongAlgorithm(String),
    #[error("公钥长度异常：{0}（必须 32 字节）")]
    PubKeyLength(usize),
    #[error("payload base64url 解码失败：{0}")]
    PayloadB64(String),
    #[error("payload 长度异常：{0}（超出允许区间）")]
    PayloadLength(usize),
    #[error("signature base64url 解码失败：{0}")]
    SigB64(String),
    #[error("signature 长度异常：{0}（必须 64 字节）")]
    SigLength(usize),
    #[error("Ed25519 签名校验失败（payload 字节被篡改或公钥/签名不匹配）")]
    SignatureMismatch,
    #[error("payload JSON 无法解析（验签虽通过，但结构不符合预期）：{0}")]
    PayloadJson(String),
    #[error("令牌已过期（tokenExpiresAt={0}，now={1}）")]
    TokenExpired(i64, i64),
    #[error("令牌尚未生效（issuedAt={0}，now={1}，时钟宽容 5 分钟）")]
    TokenNotYetValid(i64, i64),
    #[error("deviceId 不匹配：令牌 {0} != 本机 {1}")]
    DeviceIdMismatch(String, String),
    #[error("installId 不匹配：令牌 {0} != 本机 {1}")]
    InstallIdMismatch(String, String),
    #[error("licenseRef 不匹配：令牌 {0} != 本地 {1}")]
    LicenseRefMismatch(String, String),
    #[error("kind 不匹配：payload.kind={0}，期望 {1}")]
    KindMismatch(String, String),
}

/// 【方案 1-7】严格验签：绝不做任何 JSON 重新序列化。
/// 输入 SignedEnvelope + 本机指纹 + 期望 kind + now(Unix 秒)。
/// 成功返回解析后的 TokenPayload；失败返回 VerifyError（调用方必须按「未授权」处理）。
pub fn verify(
    envelope: &SignedEnvelope,
    device_id: &str,
    install_id: &str,
    license_ref: Option<&str>,
    expected_kind: Option<&str>,
    now: i64,
) -> std::result::Result<TokenPayload, VerifyError> {
    // 方案 3 前置：公钥解码兜底（obf 还原异常直接拒绝，绝不静默放行）
    let Some(pubkey) = pubkey_prism_1() else {
        return Err(VerifyError::PubKeyLength(0));
    };
    if pubkey.len() != 32 {
        return Err(VerifyError::PubKeyLength(pubkey.len()));
    }
    let key_map = init_key_map();

    // 方案 3 续：keyId 命中
    let Some(key) = key_map.get(envelope.key_id.as_str()) else {
        return Err(VerifyError::UnknownKeyId(envelope.key_id.clone()));
    };

    verify_with_key(
        key,
        envelope,
        device_id,
        install_id,
        license_ref,
        expected_kind,
        now,
    )
}

/// 离线持久化版本策略验签：执行与 `verify` 完全相同的严格 Ed25519 密码学验签
/// 与身份绑定校验，但**不因 `token_expires_at` 过期而撤销已生效的版本阻断/日落宽限期**。
/// （授予 Pro 权益必须严格卡 `token_expires_at`；但版本封禁/7 天日落一旦由官方私钥签发，
/// 用户断网或用防火墙屏蔽官网绝不能借此绕过。）
pub fn verify_signed_policy_offline(
    envelope: &SignedEnvelope,
    device_id: &str,
    install_id: &str,
    expected_kind: &str,
) -> std::result::Result<TokenPayload, VerifyError> {
    let Some(pubkey) = pubkey_prism_1() else {
        return Err(VerifyError::PubKeyLength(0));
    };
    if pubkey.len() != 32 {
        return Err(VerifyError::PubKeyLength(pubkey.len()));
    }
    let key_map = init_key_map();
    let Some(key) = key_map.get(envelope.key_id.as_str()) else {
        return Err(VerifyError::UnknownKeyId(envelope.key_id.clone()));
    };
    verify_with_key_opts(
        key,
        envelope,
        device_id,
        install_id,
        None,
        Some(expected_kind),
        0,
        false,
    )
}

fn verify_with_key(
    key: &VerifyingKey,
    envelope: &SignedEnvelope,
    device_id: &str,
    install_id: &str,
    license_ref: Option<&str>,
    expected_kind: Option<&str>,
    now: i64,
) -> std::result::Result<TokenPayload, VerifyError> {
    verify_with_key_opts(
        key,
        envelope,
        device_id,
        install_id,
        license_ref,
        expected_kind,
        now,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_with_key_opts(
    key: &VerifyingKey,
    envelope: &SignedEnvelope,
    device_id: &str,
    install_id: &str,
    license_ref: Option<&str>,
    expected_kind: Option<&str>,
    now: i64,
    check_time: bool,
) -> std::result::Result<TokenPayload, VerifyError> {
    // 方案 4 前置：algorithm 严格等于 "Ed25519"
    if envelope.algorithm != "Ed25519" {
        return Err(VerifyError::WrongAlgorithm(envelope.algorithm.clone()));
    }

    // 方案 1：base64url 无 padding 解码 payload → payloadBytes（原始 JSON 字节，
    // 不做任何 parse 成对象再 stringify 的动作）
    let payload_bytes =
        base64url_no_pad_decode(&envelope.payload).map_err(VerifyError::PayloadB64)?;

    // 方案 6：防 DoS 长度边界校验（兼容 4KB 默认包、16KB sync_links/version_manifest 与 128KB geo_rules）
    let is_geo_rules = |k: Option<&str>| matches!(k, Some("geo_rules"));
    let is_large_kind = |k: Option<&str>| matches!(k, Some("sync_links" | "version_manifest"));
    let max_len = if is_geo_rules(expected_kind) || is_geo_rules(envelope.kind.as_deref()) {
        MAX_PAYLOAD_BYTES_GEO_RULES
    } else if is_large_kind(expected_kind) || is_large_kind(envelope.kind.as_deref()) {
        MAX_PAYLOAD_BYTES_SYNC
    } else {
        MAX_PAYLOAD_BYTES_DEFAULT
    };
    if !(MIN_PAYLOAD_BYTES..=max_len).contains(&payload_bytes.len()) {
        return Err(VerifyError::PayloadLength(payload_bytes.len()));
    }

    // 方案 2：base64url 无 padding 解码 signature → sig_bytes（必须正好 64 字节）
    let sig_bytes = base64url_no_pad_decode(&envelope.signature).map_err(VerifyError::SigB64)?;
    if sig_bytes.len() != 64 {
        return Err(VerifyError::SigLength(sig_bytes.len()));
    }

    // 方案 4：Ed25519-Verifier.verify_strict(sig, payloadBytes) == true 才继续
    // 【ACP7 任务3】使用 verify_strict：拒绝「小阶点 / 非规范编码」签名，
    // 防签名可塑性攻击；任何篡改 payload 字节都会直接失败。
    let sig = Signature::from_slice(&sig_bytes).map_err(|e| VerifyError::SigB64(e.to_string()))?;
    key.verify_strict(&payload_bytes, &sig)
        .map_err(|_| VerifyError::SignatureMismatch)?;

    // 方案 5：验签通过后才把 payloadBytes 解析成 JSON 读取 claims
    let claims: TokenPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| VerifyError::PayloadJson(e.to_string()))?;

    // 防外层信封字段替换：payload 内存在 keyId / kind 时必须与外层一致
    if let Some(ref inner_kid) = claims.key_id
        && inner_kid != &envelope.key_id
    {
        return Err(VerifyError::KeyIdMismatch(
            inner_kid.clone(),
            envelope.key_id.clone(),
        ));
    }
    if let (Some(env_kind), Some(inner_kind)) = (&envelope.kind, &claims.kind)
        && env_kind != inner_kind
    {
        return Err(VerifyError::KindMismatch(
            inner_kind.clone(),
            env_kind.clone(),
        ));
    }

    // 后续 claims 校验：只用于业务判断，不参与验签
    let exp = claims.token_expires_at.unwrap_or(envelope.token_expires_at);
    if check_time {
        if now >= exp {
            return Err(VerifyError::TokenExpired(exp, now));
        }
        if let Some(iat) = claims.issued_at
            && now + 300 < iat
        {
            return Err(VerifyError::TokenNotYetValid(iat, now));
        }
    }
    if let Some(d) = &claims.device_id
        && !device_id.is_empty()
        && !d.eq_ignore_ascii_case(device_id)
    {
        return Err(VerifyError::DeviceIdMismatch(d.clone(), device_id.into()));
    }
    if let Some(i) = &claims.install_id
        && !install_id.is_empty()
        && !i.eq_ignore_ascii_case(install_id)
    {
        return Err(VerifyError::InstallIdMismatch(i.clone(), install_id.into()));
    }
    if let Some(ref_key) = license_ref
        && let Some(lr) = &claims.license_ref
        && !lr.eq_ignore_ascii_case(ref_key)
    {
        return Err(VerifyError::LicenseRefMismatch(lr.clone(), ref_key.into()));
    }
    if let Some(expected) = expected_kind {
        let actual = claims
            .kind
            .as_deref()
            .or(envelope.kind.as_deref())
            .unwrap_or("");
        if actual != expected {
            return Err(VerifyError::KindMismatch(actual.into(), expected.into()));
        }
        // 【APC8 任务5】按 kind 强制身份字段必须存在：
        // 防止下发方签一个「不带 installId / licenseRef / deviceId」的通用包，
        // 被跨设备复用。缺失即视为不合格，而不是「有才比」。
        match expected {
            "app_policy" if claims.install_id.is_none() => {
                return Err(VerifyError::InstallIdMismatch(
                    "<missing>".into(),
                    install_id.into(),
                ));
            }
            "sync_links" | "sync_config" if claims.license_ref.is_none() => {
                return Err(VerifyError::LicenseRefMismatch(
                    "<missing>".into(),
                    license_ref.unwrap_or("").into(),
                ));
            }
            "activation" | "refresh" => {
                if claims.device_id.is_none() {
                    return Err(VerifyError::DeviceIdMismatch(
                        "<missing>".into(),
                        device_id.into(),
                    ));
                }
                if license_ref.is_some() && claims.license_ref.is_none() {
                    return Err(VerifyError::LicenseRefMismatch(
                        "<missing>".into(),
                        license_ref.unwrap_or("").into(),
                    ));
                }
            }
            "status" => {
                if license_ref.is_some()
                    && claims.valid != Some(false)
                    && claims.license_ref.is_none()
                {
                    return Err(VerifyError::LicenseRefMismatch(
                        "<missing>".into(),
                        license_ref.unwrap_or("").into(),
                    ));
                }
            }
            _ => {}
        }
    }

    let kind_str = claims.kind.as_deref().unwrap_or("-");
    // 商业安全铁律：内部验签算法、keyId、令牌类型与到期时间戳仅限调试 tracing 输出，
    // 绝不写入用户可见运行日志与导出诊断文本，防止逆向分析授权校验链路。
    tracing::debug!(
        "Ed25519 验签通过：keyId={} kind={} expiresAt={}",
        envelope.key_id,
        kind_str,
        exp
    );
    if should_log_ed25519_pass(&envelope.key_id, kind_str, now) {
        tracing::info!(
            "token signature verified: keyId={} kind={} expiresAt={}",
            envelope.key_id,
            kind_str,
            exp
        );
    }
    Ok(claims)
}

/// 例行验签通过日志按 `(keyId, kind)` 30 分钟节流，防止 60s 轮询刷满 512KB 环形诊断日志；
/// 验签失败仍 100% 立即记录 WARN/ERROR，且 `tracing::debug!` 仍完整保留每次验签轨迹。
const ED25519_PASS_LOG_COOLDOWN_SECS: i64 = 1800;

fn should_log_ed25519_pass(key_id: &str, kind: &str, now: i64) -> bool {
    use std::collections::HashMap;
    use std::sync::Mutex;
    static LAST_LOGGED: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    let map = LAST_LOGGED.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut guard) = map.lock() else {
        return true;
    };
    let k = format!("{key_id}|{kind}");
    if let Some(&prev) = guard.get(&k)
        && now.saturating_sub(prev) < ED25519_PASS_LOG_COOLDOWN_SECS
    {
        return false;
    }
    guard.insert(k, now);
    true
}

/// base64url (RFC 4648 §5) 无 padding 解码：
/// 只接受 `-` `_` 字符，拒绝 `+` `/` `=`；和 JWS / COSE 严格一致。
pub fn base64url_no_pad_decode(s: &str) -> std::result::Result<Vec<u8>, String> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------- 时钟回拨检测

const CLOCK_CHECK_FILE: &str = ".prism_clock_last_check";

pub fn check_clock_rollback(data_dir: &Path) -> bool {
    let now = unix_now();
    let file = data_dir.join(CLOCK_CHECK_FILE);
    let rolled = if let Ok(text) = std::fs::read_to_string(&file) {
        text.trim()
            .parse::<i64>()
            .map(|stored| now < stored - 300) // 回拨 > 5 分钟才触发
            .unwrap_or(false)
    } else {
        false
    };
    let _ = std::fs::write(&file, now.to_string());
    rolled
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------- 单元测试（用用户给定的固定向量）

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey, Verifier};

    /// 固定向量：用户指定的生产公钥 base64url / hex / raw bytes 三者必须一一对应
    const PUBKEY_B64URL: &str = "UzKKqVLOFJuozWM2UGbkKDezvzMpn7crq019eMs0F_k";
    const PUBKEY_HEX: &str = "53328aa952ce149ba8cd63365066e42837b3bf33299fb72bab4d7d78cb3417f9";

    #[test]
    fn test_pubkey_fixed_vector_decodes_to_32_bytes() {
        let bytes = base64url_no_pad_decode(PUBKEY_B64URL).expect("base64url 解码应成功");
        assert_eq!(bytes.len(), 32, "公钥必须正好 32 字节");
        assert_eq!(
            hex_encode(&bytes).to_ascii_lowercase(),
            PUBKEY_HEX.to_ascii_lowercase(),
            "base64url 解码出的字节必须等于用户给定的 hex"
        );
    }

    #[test]
    fn test_hardcoded_pubkey_matches_fixed_vector() {
        // obf 还原出的公钥必须等于用户给定的 hex → 防止混淆还原出错
        let bytes = pubkey_prism_1().expect("obf 公钥必须可还原");
        assert_eq!(
            hex_encode(&bytes).to_ascii_lowercase(),
            PUBKEY_HEX.to_ascii_lowercase(),
            "obf 还原公钥必须精确匹配用户给定的 hex 固定向量"
        );
        // 硬编码公钥必须等于 base64url 解码结果
        let from_b64 = base64url_no_pad_decode(PUBKEY_B64URL).unwrap();
        assert_eq!(from_b64.as_slice(), bytes);
    }

    #[test]
    fn test_verify_key_map_constructs_successfully() {
        // 确保 init_key_map 能构造 VerifyingKey（dalek 的 Curve25519 合法性检查会拒绝
        // 一些特殊形式，但生产公钥是标准 Ed25519 公钥，必须通过）
        let map = init_key_map();
        assert!(
            map.contains_key(PRISM_KEY_ID),
            "keyId prism-1 必须在 map 中"
        );
    }

    #[test]
    fn test_verify_rejects_wrong_algorithm() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let vk = sk.verifying_key();
        let payload = r#"{"kind":"activation","deviceId":"x","tokenExpiresAt":9999999999}"#;
        let sig = sk.sign(payload.as_bytes());
        let env = SignedEnvelope {
            algorithm: "RS256".into(), // 必须是 Ed25519
            key_id: PRISM_KEY_ID.into(),
            kind: Some("activation".into()),
            payload: base64url_encode(payload.as_bytes()),
            signature: base64url_encode(&sig.to_bytes()),
            token_expires_at: 9999999999,
        };
        let r = verify(&env, "x", "", None, Some("activation"), 0);
        assert!(matches!(r, Err(VerifyError::WrongAlgorithm(_))));
        let _ = vk; // 抑制未使用告警
    }

    #[test]
    fn test_verify_accepts_valid_signed_envelope_roundtrip() {
        // 全链路自签验证：临时密钥对自签 payload → 临时 VerifyingKey 验签 == true
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let vk = sk.verifying_key();
        let payload_bytes = br#"{"kind":"activation","deviceId":"dev-123","installId":"inst-abc","licenseRef":"LIC-001","issuedAt":1700000000,"tokenExpiresAt":9999999999,"plan":"pro","subscriptionActive":true}"#;
        let sig = sk.sign(payload_bytes);
        assert_eq!(sig.to_bytes().len(), 64, "签名必须正好 64 字节");
        assert!(
            vk.verify(payload_bytes, &sig).is_ok(),
            "Ed25519 自签信封必须能被同一密钥对的 VerifyingKey 验签通过"
        );
        let env = SignedEnvelope {
            algorithm: "Ed25519".into(),
            key_id: PRISM_KEY_ID.into(),
            kind: Some("activation".into()),
            payload: base64url_encode(payload_bytes),
            signature: base64url_encode(&sig.to_bytes()),
            token_expires_at: 9999999999,
        };
        let claims = verify_with_key(
            &vk,
            &env,
            "dev-123",
            "inst-abc",
            Some("LIC-001"),
            Some("activation"),
            1700000010,
        )
        .expect("完整验签链路必须通过");
        assert_eq!(claims.plan.as_deref(), Some("pro"));
        assert_eq!(claims.subscription_active, Some(true));
    }

    /// 生产实测回归：直接用内置生产公钥 prism-1 验签来自 https://prism.sarl/api/app/heartbeat
    /// 的真实 404 字节 app_policy 签名信封，杜绝 payload 长度或字段命名不兼容导致全量验签失败。
    #[test]
    fn test_verify_live_production_app_policy_envelope() {
        let env = SignedEnvelope {
            algorithm: "Ed25519".into(),
            key_id: "prism-1".into(),
            kind: Some("app_policy".into()),
            payload: "eyJpbnN0YWxsSWQiOiIwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDAiLCJkZXZpY2VJZCI6IjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiLCJsaWNlbnNlUmVmIjpudWxsLCJwbGFuIjpudWxsLCJzdWJzY3JpcHRpb25BY3RpdmUiOmZhbHNlLCJleHBpcmVzQXQiOm51bGwsIm1heFNlYXRzIjoxLCJkZXZpY2VCb3VuZCI6bnVsbCwiaW5jbHVkZWRNYWpvciI6bnVsbCwiY3VycmVudE1ham9yIjoxLCJ2ZXJzaW9uSW5TY29wZSI6bnVsbCwiYWxwaGEiOmZhbHNlLCJ2IjoxLCJrZXlJZCI6InByaXNtLTEiLCJraW5kIjoiYXBwX3BvbGljeSIsImlzc3VlZEF0IjoxNzk2MDM5NjAwLCJ0b2tlbkV4cGlyZXNBdCI6MTc5NjA0MDUwMH0".into(),
            signature: "F0UHC2gZzkLD23shmga1MkamOEu2iEfhfsMqnj_sAYAFvLqRh8gLwMibn-JH4ZRwEXCeVc4ZLlO8sgyXfxX4Dw".into(),
            token_expires_at: 1796040500,
        };
        let claims = verify(
            &env,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "00000000-0000-4000-8000-000000000000",
            None,
            Some("app_policy"),
            1796039605,
        )
        .expect("生产真实 404 字节 app_policy 签名信封必须验签通过");
        assert_eq!(claims.kind.as_deref(), Some("app_policy"));
        assert_eq!(claims.key_id.as_deref(), Some("prism-1"));
        assert_eq!(claims.max_seats, Some(1));
        assert_eq!(claims.current_major, Some(1));
        assert_eq!(claims.alpha, Some(false));
        assert_eq!(claims.subscription_active, Some(false));
    }

    /// 生产 status 信封回归：>350 字节 + ISO8601 字符串 expiresAt + camelCase usedSeats/deviceBound
    #[test]
    fn test_verify_status_envelope_with_iso_expires_and_used_seats() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let vk = sk.verifying_key();
        let dev = "91209f2afdf3b7e2cfb8325f427bc79be1234567890abcdef1234567890abcde";
        let lref = "02d716abf16c817c";
        let payload = format!(
            r#"{{"kind":"status","keyId":"prism-1","licenseRef":"{lref}","deviceId":"{dev}","valid":true,"plan":"pro","status":"active","expiresAt":"2026-12-16T10:12:00.000Z","maxSeats":3,"usedSeats":2,"includedMajor":1,"syncAvailable":true,"revokedBefore":0,"deviceBound":true,"serverTime":1796039600,"issuedAt":1796039600,"tokenExpiresAt":1796040500}}"#
        );
        assert!(payload.len() > 300, "真实 status payload 超过 300 字节");
        let sig = sk.sign(payload.as_bytes());
        let env = SignedEnvelope {
            algorithm: "Ed25519".into(),
            key_id: PRISM_KEY_ID.into(),
            kind: Some("status".into()),
            payload: base64url_encode(payload.as_bytes()),
            signature: base64url_encode(&sig.to_bytes()),
            token_expires_at: 1796040500,
        };
        let claims = verify_with_key(
            &vk,
            &env,
            dev,
            "inst-1",
            Some(lref),
            Some("status"),
            1796039610,
        )
        .expect("status 签名信封必须验签通过并正确解析 ISO expiresAt 与 usedSeats");
        assert_eq!(claims.valid, Some(true));
        assert_eq!(claims.used_seats, Some(2));
        assert_eq!(claims.max_seats, Some(3));
        assert_eq!(claims.device_bound, Some(true));
        assert_eq!(claims.sync_available, Some(true));
        assert!(
            claims.expires_at.is_some(),
            "ISO 8601 expiresAt 必须成功解析为 Unix 秒"
        );
    }

    #[test]
    fn test_verify_sync_links_large_payload() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let vk = sk.verifying_key();
        let lref = "02d716abf16c817c";
        let long_url = format!(
            "https://sub.example.com/api/v1/client/subscribe?token={}",
            "a".repeat(240)
        );
        let payload = serde_json::json!({
            "kind": "sync_links",
            "keyId": "prism-1",
            "licenseRef": lref,
            "links": [
                { "url": long_url, "name": "Sub 1" },
                { "url": format!("{long_url}&n=2"), "name": "Sub 2" },
                { "url": format!("{long_url}&n=3"), "name": "Sub 3" },
            ],
            "issuedAt": 1796039600,
            "tokenExpiresAt": 1796040500
        })
        .to_string();
        assert!(payload.len() > 800);
        let sig = sk.sign(payload.as_bytes());
        let env = SignedEnvelope {
            algorithm: "Ed25519".into(),
            key_id: PRISM_KEY_ID.into(),
            kind: Some("sync_links".into()),
            payload: base64url_encode(payload.as_bytes()),
            signature: base64url_encode(&sig.to_bytes()),
            token_expires_at: 1796040500,
        };
        let claims = verify_with_key(
            &vk,
            &env,
            "dev",
            "inst",
            Some(lref),
            Some("sync_links"),
            1796039610,
        )
        .expect("大尺寸 sync_links 签名信封必须验签通过");
        assert_eq!(claims.kind.as_deref(), Some("sync_links"));
    }

    #[test]
    fn test_payload_length_out_of_range_rejected() {
        // payload 小于 32 字节或大于上限必须被拒（防 DoS 长度边界检查优先于验签）
        let short = b"{\"kind\":\"a\"}";
        assert!(short.len() < MIN_PAYLOAD_BYTES);
        let env = SignedEnvelope {
            algorithm: "Ed25519".into(),
            key_id: PRISM_KEY_ID.into(),
            kind: Some("activation".into()),
            payload: base64url_encode(short),
            signature: base64url_encode(&[0u8; 64]),
            token_expires_at: 9999999999,
        };
        let r = verify(&env, "x", "", None, Some("activation"), 0);
        assert!(matches!(r, Err(VerifyError::PayloadLength(_))));

        let huge = vec![b'a'; MAX_PAYLOAD_BYTES_DEFAULT + 1];
        let env_huge = SignedEnvelope {
            algorithm: "Ed25519".into(),
            key_id: PRISM_KEY_ID.into(),
            kind: Some("activation".into()),
            payload: base64url_encode(&huge),
            signature: base64url_encode(&[0u8; 64]),
            token_expires_at: 9999999999,
        };
        let r2 = verify(&env_huge, "x", "", None, Some("activation"), 0);
        assert!(matches!(r2, Err(VerifyError::PayloadLength(_))));
    }

    #[test]
    fn test_sig_length_not_64_rejected() {
        // signature 长度不是 64 字节必须被拒
        let payload = r#"{"kind":"activation","deviceId":"device-abcdefghijklmnop","installId":"inst-abcdefghij","licenseRef":"LIC-001-ABCDEF","issuedAt":1700000000,"tokenExpiresAt":9999999999,"plan":"pro","subscriptionActive":true}"#;
        let sig_b64 = base64url_encode(&[0u8; 32]); // 32 ≠ 64
        assert_eq!(sig_b64.len(), 43); // 32 字节 → 43 base64url 字符
        let env = SignedEnvelope {
            algorithm: "Ed25519".into(),
            key_id: PRISM_KEY_ID.into(),
            kind: Some("activation".into()),
            payload: base64url_encode(payload.as_bytes()),
            signature: sig_b64,
            token_expires_at: 9999999999,
        };
        let r = verify(&env, "x", "", None, Some("activation"), 0);
        assert!(matches!(r, Err(VerifyError::SigLength(_))));
    }

    #[test]
    fn test_tampered_payload_rejected() {
        // payload 被篡改 → 签名不匹配
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let good = br#"{"kind":"activation","deviceId":"x","installId":"inst","licenseRef":"LIC","issuedAt":1700000000,"tokenExpiresAt":9999999999,"plan":"pro"}"#;
        let bad = br#"{"kind":"activation","deviceId":"TAMPERED","installId":"inst","licenseRef":"LIC","issuedAt":1700000000,"tokenExpiresAt":9999999999,"plan":"pro"}"#;
        let sig = sk.sign(good);
        let vk = sk.verifying_key();
        // 临时公钥验签（不影响全局）
        assert!(vk.verify(bad, &sig).is_err(), "篡改后必须验签失败");
        let _ = vk;
    }

    #[test]
    fn test_ed25519_pass_log_throttled_per_key_and_kind() {
        assert!(should_log_ed25519_pass("test-key-throttle", "status", 10_000));
        assert!(!should_log_ed25519_pass("test-key-throttle", "status", 10_060));
        assert!(should_log_ed25519_pass("test-key-throttle", "sync_links", 10_060));
        assert!(should_log_ed25519_pass("test-key-throttle", "status", 11_800));
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    fn base64url_encode(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }
}
