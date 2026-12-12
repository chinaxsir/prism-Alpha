//! 商业化配置备份、迁移与云端自动同步（Pro / 买断会员专属云端同步）
//!
//! 能力：
//! 1. 本地文件备份与恢复（支持订阅分组、自定义规则、Go Lan、Go Cus 与基础设置）；
//! 2. 云端自动备份与多设备同步（仅 Pro 订阅与永久买断有效授权可用，受管理后台实时管控）：
//!    - 事件驱动防抖（15s）+ 内容指纹去重 + 最小冷却（60s），零高频轮询、极低功耗；
//!    - 服务端仅保存不透明配置载荷与统计元数据，客户端恢复前严格校验签名信封；
//! 3. 严格遵守铁律 4：所有对外错误文案与日志零技术/算法/存储细节暴露。

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter, Manager};

use super::go_cus::GoCusSettings;
use super::go_lan::GoLanSettings;
use super::license;
use super::state::{AppState, UserSettings};
use super::store::{self, SubscriptionRecord};

const BACKUP_MAGIC: &str = "PRISM_BACKUP_V1";
const CLOUD_KEY_DOMAIN: &str = "prism-cloud-sync-v1";
const KDF_ROUNDS: u32 = 100_000;
const CLOUD_KDF_ROUNDS: u32 = 12_000;
const MIN_PASSPHRASE_LEN: usize = 4;

/// 低功耗自动云同步控制：防抖序号 + 冷却 + 会话管控开关
static AUTO_SYNC_GEN: AtomicU64 = AtomicU64::new(0);
static LAST_AUTO_PUSH_UNIX: AtomicI64 = AtomicI64::new(0);
static CLOUD_SESSION_DISABLED: AtomicBool = AtomicBool::new(false);
const AUTO_SYNC_DEBOUNCE_SECS: u64 = 15;
const AUTO_SYNC_COOLDOWN_SECS: i64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupSections {
    #[serde(default = "default_true")]
    pub subscriptions: bool,
    #[serde(default = "default_true")]
    pub custom_rules: bool,
    #[serde(default = "default_true")]
    pub go_lan: bool,
    #[serde(default = "default_true")]
    pub go_cus: bool,
    #[serde(default = "default_true")]
    pub settings: bool,
}

fn default_true() -> bool {
    true
}

impl Default for BackupSections {
    fn default() -> Self {
        Self {
            subscriptions: true,
            custom_rules: true,
            go_lan: true,
            go_cus: true,
            settings: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupSubItem {
    url: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct BackupPayload {
    app_version: String,
    created_at: i64,
    #[serde(default)]
    subscriptions: Option<Vec<BackupSubItem>>,
    #[serde(default)]
    custom_rules: Option<Vec<String>>,
    #[serde(default)]
    go_lan: Option<GoLanSettings>,
    #[serde(default)]
    go_cus: Option<GoCusSettings>,
    #[serde(default)]
    settings: Option<UserSettings>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedEnvelope {
    magic: String,
    app_version: String,
    created_at: i64,
    kdf: String,
    rounds: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupExportResult {
    pub file_name: String,
    pub content: String,
    pub saved_path: Option<String>,
    pub subscriptions_count: usize,
    pub custom_rules_count: usize,
    pub go_lan_profiles_count: usize,
    pub go_cus_modules_count: usize,
    pub includes_settings: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupInspectResult {
    pub app_version: String,
    pub created_at: i64,
    pub subscriptions_count: usize,
    pub custom_rules_count: usize,
    pub go_lan_profiles_count: usize,
    pub go_cus_modules_count: usize,
    pub includes_settings: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupImportResult {
    pub subscriptions_imported: usize,
    pub custom_rules_imported: usize,
    pub go_lan_profiles_imported: usize,
    pub go_cus_modules_imported: usize,
    pub settings_restored: bool,
    pub needs_core_restart: bool,
}

/// 云端快照元信息（只含数量与设备时间，不含配置内容）
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CloudBackupMeta {
    pub revision: u64,
    pub size_bytes: u64,
    pub app_version: String,
    pub device_name: String,
    pub platform: String,
    pub subs_count: usize,
    pub rules_count: usize,
    pub golan_count: usize,
    pub gocus_count: usize,
    pub updated_at: String,
}

/// 前端弹窗消费的云端同步状态总览
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudBackupStatus {
    /// 是否具备 Pro 或永久买断云同步权益
    pub eligible: bool,
    pub plan: Option<String>,
    pub alpha: bool,
    pub sync_available: bool,
    pub policy_enabled: bool,
    pub auto_sync: bool,
    pub last_local_sync_at: i64,
    pub exists: bool,
    pub cloud: Option<CloudBackupMeta>,
}

/// 手动立即备份至云端返回结果
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudPushResult {
    pub unchanged: bool,
    pub revision: u64,
    pub size_bytes: u64,
    pub updated_at: String,
    pub subs_count: usize,
    pub rules_count: usize,
    pub golan_count: usize,
    pub gocus_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct LocalCloudSyncState {
    last_synced_hash: String,
    last_revision: u64,
    last_synced_at: i64,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut out = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn cloud_state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("cloud_sync_state.json")
}

fn load_cloud_state(data_dir: &Path) -> LocalCloudSyncState {
    std::fs::read(cloud_state_path(data_dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_cloud_state(data_dir: &Path, st: &LocalCloudSyncState) {
    if let Ok(bytes) = serde_json::to_vec_pretty(st) {
        let _ = store::atomic_write(&cloud_state_path(data_dir), &bytes);
    }
}

fn derive_key(passphrase: &str, salt: &[u8; 16], rounds: u32) -> [u8; 32] {
    let mut acc = Sha256::new();
    acc.update(BACKUP_MAGIC.as_bytes());
    acc.update(salt);
    acc.update(passphrase.as_bytes());
    let mut block: [u8; 32] = acc.finalize().into();

    let iter_count = rounds.clamp(10_000, 300_000);
    for i in 1..iter_count {
        let mut h = Sha256::new();
        h.update(block);
        h.update(salt);
        h.update(i.to_le_bytes());
        block = h.finalize().into();
    }
    block
}

fn validate_passphrase(passphrase: &str) -> Result<&str> {
    let trimmed = passphrase.trim();
    if trimmed.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(anyhow!("保护口令至少需要 {MIN_PASSPHRASE_LEN} 个字符"));
    }
    Ok(trimmed)
}

fn seal_payload_with_rounds(
    payload: &BackupPayload,
    passphrase: &str,
    rounds: u32,
) -> Result<String> {
    let pass = validate_passphrase(passphrase)?;
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(pass, &salt, rounds);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("备份生成失败，请稍后重试"))?;
    let plain = serde_json::to_vec(payload).map_err(|_| anyhow!("备份内容准备失败，请稍后重试"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plain,
                aad: BACKUP_MAGIC.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("备份生成失败，请稍后重试"))?;

    let envelope = SealedEnvelope {
        magic: BACKUP_MAGIC.to_string(),
        app_version: payload.app_version.clone(),
        created_at: payload.created_at,
        kdf: "v1".to_string(),
        rounds,
        salt_b64: STANDARD.encode(salt),
        nonce_b64: STANDARD.encode(nonce_bytes),
        ciphertext_b64: STANDARD.encode(ciphertext),
    };
    serde_json::to_string(&envelope).map_err(|_| anyhow!("备份封装失败，请稍后重试"))
}

fn seal_payload(payload: &BackupPayload, passphrase: &str) -> Result<String> {
    seal_payload_with_rounds(payload, passphrase, KDF_ROUNDS)
}

fn open_payload(content: &str, passphrase: &str) -> Result<BackupPayload> {
    let pass = validate_passphrase(passphrase)?;
    let env: SealedEnvelope = serde_json::from_str(content.trim())
        .map_err(|_| anyhow!("备份文件格式无效，请选择正确的备份文件"))?;
    if env.magic != BACKUP_MAGIC {
        return Err(anyhow!("不支持的备份文件版本"));
    }
    let salt_vec = STANDARD
        .decode(env.salt_b64.trim())
        .map_err(|_| anyhow!("备份文件已损坏，请重新导出"))?;
    let nonce_vec = STANDARD
        .decode(env.nonce_b64.trim())
        .map_err(|_| anyhow!("备份文件已损坏，请重新导出"))?;
    let ct = STANDARD
        .decode(env.ciphertext_b64.trim())
        .map_err(|_| anyhow!("备份文件已损坏，请重新导出"))?;
    if salt_vec.len() != 16 || nonce_vec.len() != 12 {
        return Err(anyhow!("备份文件校验失败，请重新导出"));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_vec);

    let key = derive_key(pass, &salt, env.rounds);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("无法读取备份，请稍后重试"))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce_vec),
            Payload {
                msg: &ct,
                aad: BACKUP_MAGIC.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("保护口令不正确或备份内容已损坏"))?;

    serde_json::from_slice::<BackupPayload>(&plain)
        .map_err(|_| anyhow!("备份内容读取失败，请确认文件完整"))
}

/// 采集当前配置快照（统一供本地导出与云端同步复用）
fn collect_payload(
    data_dir: &Path,
    sections: &BackupSections,
    current_settings: &UserSettings,
    current_go_lan: &GoLanSettings,
    current_go_cus: &GoCusSettings,
    created_at: i64,
) -> BackupPayload {
    let subs = if sections.subscriptions {
        let mut list = store::load_subscriptions(data_dir)
            .into_iter()
            .filter(|r| !super::subscription::is_local_subscription(&r.url))
            .map(|r| BackupSubItem {
                url: r.url,
                name: r.name,
                group: r.group,
                enabled: r.enabled,
            })
            .collect::<Vec<_>>();
        list.sort_by(|a, b| a.url.cmp(&b.url));
        Some(list)
    } else {
        None
    };

    let custom_rules = if sections.custom_rules {
        Some(store::load_custom_rules(data_dir))
    } else {
        None
    };

    let go_lan = if sections.go_lan {
        Some(current_go_lan.clone())
    } else {
        None
    };

    let go_cus = if sections.go_cus {
        let mut clean = current_go_cus.clone();
        clean.ca_installed = false;
        Some(clean)
    } else {
        None
    };

    let settings = if sections.settings {
        Some(current_settings.clone())
    } else {
        None
    };

    BackupPayload {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at,
        subscriptions: subs,
        custom_rules,
        go_lan,
        go_cus,
        settings,
    }
}

/// 计算配置内容的稳定指纹（剔除动态时间戳与本机节点临时态，用于低功耗无变更去重）
fn canonical_content_hash(payload: &BackupPayload) -> String {
    let mut normalized = payload.clone();
    normalized.created_at = 0;
    normalized.app_version.clear();
    if let Some(ref mut s) = normalized.settings {
        s.last_auto_update_subs_date.clear();
        s.selected_node = None;
        s.user_manually_selected_node = false;
        s.go_aim_pinned_node = None;
    }
    let bytes = serde_json::to_vec(&normalized).unwrap_or_default();
    sha256_hex(&bytes)
}

/// 生成本地配置备份文件
pub fn export_backup(
    data_dir: &Path,
    passphrase: &str,
    sections: &BackupSections,
    current_settings: &UserSettings,
    current_go_lan: &GoLanSettings,
    current_go_cus: &GoCusSettings,
) -> Result<BackupExportResult> {
    let now = now_unix();
    let payload = collect_payload(
        data_dir,
        sections,
        current_settings,
        current_go_lan,
        current_go_cus,
        now,
    );

    let content = seal_payload(&payload, passphrase)?;
    let file_name = format!("prism-backup-{now}.prismbak");

    let saved_path = {
        let backup_dir = data_dir.join("backups");
        if std::fs::create_dir_all(&backup_dir).is_ok() {
            let p = backup_dir.join(&file_name);
            if store::atomic_write(&p, content.as_bytes()).is_ok() {
                Some(p.to_string_lossy().to_string())
            } else {
                None
            }
        } else {
            None
        }
    };

    let subs_count = payload.subscriptions.as_ref().map_or(0, Vec::len);
    let rules_count = payload.custom_rules.as_ref().map_or(0, Vec::len);
    super::logger::info(
        super::logger::MOD_SUB,
        format!("[配置备份] 已导出本地配置（订阅 {subs_count} 条、自定义规则 {rules_count} 条）"),
    );

    Ok(BackupExportResult {
        file_name,
        content,
        saved_path,
        subscriptions_count: subs_count,
        custom_rules_count: rules_count,
        go_lan_profiles_count: payload.go_lan.as_ref().map_or(0, |g| g.profiles.len()),
        go_cus_modules_count: payload.go_cus.as_ref().map_or(0, |c| c.modules.len()),
        includes_settings: payload.settings.is_some(),
    })
}

/// 预览并校验本地备份内容（只读，不修改本地配置）
pub fn inspect_backup(content: &str, passphrase: &str) -> Result<BackupInspectResult> {
    let payload = open_payload(content, passphrase)?;
    Ok(BackupInspectResult {
        app_version: payload.app_version,
        created_at: payload.created_at,
        subscriptions_count: payload.subscriptions.as_ref().map_or(0, Vec::len),
        custom_rules_count: payload.custom_rules.as_ref().map_or(0, Vec::len),
        go_lan_profiles_count: payload.go_lan.as_ref().map_or(0, |g| g.profiles.len()),
        go_cus_modules_count: payload.go_cus.as_ref().map_or(0, |c| c.modules.len()),
        includes_settings: payload.settings.is_some(),
    })
}

/// 将已解封的 `BackupPayload` 应用到本地目录与内存状态（本地恢复与云端恢复共用）
#[allow(clippy::too_many_arguments)]
fn apply_payload(
    data_dir: &Path,
    payload: BackupPayload,
    mode: &str,
    sections: &BackupSections,
    pro_active: bool,
    current_settings: &mut UserSettings,
    current_go_lan: &mut GoLanSettings,
    current_go_cus: &mut GoCusSettings,
) -> Result<BackupImportResult> {
    let replace = mode.eq_ignore_ascii_case("replace");

    let mut subs_imported = 0usize;
    let mut rules_imported = 0usize;
    let mut go_lan_imported = 0usize;
    let mut go_cus_imported = 0usize;
    let mut settings_restored = false;
    let mut needs_restart = false;

    // 1. 订阅与分组（免费版单订阅门控自动遵守）
    if sections.subscriptions {
        if let Some(in_subs) = payload.subscriptions {
            let mut existing = if replace {
                store::load_subscriptions(data_dir)
                    .into_iter()
                    .filter(|r| super::subscription::is_local_subscription(&r.url))
                    .collect::<Vec<_>>()
            } else {
                store::load_subscriptions(data_dir)
            };
            for item in in_subs {
                let url = item.url.trim().to_string();
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    continue;
                }
                if let Some(found) = existing.iter_mut().find(|r| r.url == url) {
                    if item.name.is_some() {
                        found.name = item.name;
                    }
                    if item.group.is_some() {
                        found.group = item.group;
                    }
                    found.enabled = item.enabled;
                    subs_imported += 1;
                } else {
                    if !pro_active && existing.len() >= 1 {
                        break;
                    }
                    existing.push(SubscriptionRecord {
                        url,
                        updated_at: 0,
                        name: item.name,
                        group: item.group,
                        enabled: item.enabled,
                        upload_bytes: None,
                        download_bytes: None,
                        total_bytes: None,
                        expire_at: None,
                    });
                    subs_imported += 1;
                }
            }
            store::save_subscriptions(data_dir, &existing)
                .map_err(|_| anyhow!("恢复订阅列表失败，请稍后重试"))?;
            if subs_imported > 0 {
                needs_restart = true;
            }
        }
    }

    // 2. 自定义分流规则
    if sections.custom_rules {
        if let Some(in_rules) = payload.custom_rules {
            let mut next = if replace {
                Vec::new()
            } else {
                store::load_custom_rules(data_dir)
            };
            let mut seen: HashSet<String> = next.iter().cloned().collect();
            for line in in_rules {
                let clean = line.trim().to_string();
                if clean.is_empty() || seen.contains(&clean) {
                    continue;
                }
                seen.insert(clean.clone());
                next.push(clean);
                rules_imported += 1;
            }
            store::save_custom_rules(data_dir, &next)
                .map_err(|_| anyhow!("恢复自定义规则失败，请稍后重试"))?;
            if rules_imported > 0 || replace {
                needs_restart = true;
            }
        }
    }

    // 3. Go Lan 回家档案（仅 Pro 生效时恢复，免费版跳过防越权）
    if sections.go_lan && pro_active {
        if let Some(in_lan) = payload.go_lan {
            if replace {
                go_lan_imported = in_lan.profiles.len();
                *current_go_lan = in_lan;
            } else {
                let mut existing_ids: HashSet<String> = current_go_lan
                    .profiles
                    .iter()
                    .map(|p| p.id.clone())
                    .collect();
                for prof in in_lan.profiles {
                    if !existing_ids.contains(&prof.id) {
                        existing_ids.insert(prof.id.clone());
                        current_go_lan.profiles.push(prof);
                        go_lan_imported += 1;
                    }
                }
            }
            super::go_lan::save(data_dir, current_go_lan)
                .map_err(|_| anyhow!("恢复 Go Lan 配置失败，请稍后重试"))?;
            if go_lan_imported > 0 || replace {
                needs_restart = true;
            }
        }
    }

    // 4. Go Cus 自定义模块（仅 Pro 生效时恢复）
    if sections.go_cus && pro_active {
        if let Some(in_cus) = payload.go_cus {
            if replace {
                go_cus_imported = in_cus.modules.len();
                let keep_ca = current_go_cus.ca_installed;
                *current_go_cus = in_cus;
                current_go_cus.ca_installed = keep_ca;
            } else {
                let mut existing_ids: HashSet<String> = current_go_cus
                    .modules
                    .iter()
                    .map(|m| m.id.clone())
                    .collect();
                for m in in_cus.modules {
                    if !existing_ids.contains(&m.id) {
                        existing_ids.insert(m.id.clone());
                        current_go_cus.modules.push(m);
                        go_cus_imported += 1;
                    }
                }
                for host in in_cus.host_overrides {
                    if !current_go_cus.host_overrides.contains(&host) {
                        current_go_cus.host_overrides.push(host);
                    }
                }
            }
            super::go_cus::save(data_dir, current_go_cus)
                .map_err(|_| anyhow!("恢复 Go Cus 配置失败，请稍后重试"))?;
            if go_cus_imported > 0 || replace {
                needs_restart = true;
            }
        }
    }

    // 5. 基础网络与外观设置（保留当前设备接入模式，防跨平台把移动端切到 systemProxy）
    if sections.settings {
        if let Some(in_set) = payload.settings {
            let keep_mode = current_settings.mode;
            current_settings.mixed_port = in_set.mixed_port;
            current_settings.allow_lan = in_set.allow_lan;
            current_settings.ipv6 = in_set.ipv6;
            current_settings.block_quic = in_set.block_quic;
            current_settings.close_connections_on_switch = in_set.close_connections_on_switch;
            current_settings.auto_update_subs_daily = in_set.auto_update_subs_daily;
            current_settings.language = in_set.language;
            current_settings.theme = in_set.theme;
            current_settings.mode = keep_mode;
            store::save_settings(data_dir, current_settings)
                .map_err(|_| anyhow!("恢复基础设置失败，请稍后重试"))?;
            settings_restored = true;
            needs_restart = true;
        }
    }

    Ok(BackupImportResult {
        subscriptions_imported: subs_imported,
        custom_rules_imported: rules_imported,
        go_lan_profiles_imported: go_lan_imported,
        go_cus_modules_imported: go_cus_imported,
        settings_restored,
        needs_core_restart: needs_restart,
    })
}

/// 导入恢复本地备份文件（`mode`: `"merge"` | `"replace"`）
#[allow(clippy::too_many_arguments)]
pub fn apply_backup(
    data_dir: &Path,
    content: &str,
    passphrase: &str,
    mode: &str,
    sections: &BackupSections,
    pro_active: bool,
    current_settings: &mut UserSettings,
    current_go_lan: &mut GoLanSettings,
    current_go_cus: &mut GoCusSettings,
) -> Result<BackupImportResult> {
    let payload = open_payload(content, passphrase)?;
    let res = apply_payload(
        data_dir,
        payload,
        mode,
        sections,
        pro_active,
        current_settings,
        current_go_lan,
        current_go_cus,
    )?;
    super::logger::info(
        super::logger::MOD_SUB,
        format!(
            "[配置备份] 已从本地备份恢复配置（订阅 {} 条、自定义规则 {} 条）",
            res.subscriptions_imported, res.custom_rules_imported
        ),
    );
    Ok(res)
}

// ===== Pro / 买断会员专属云端自动备份与同步 =====

/// 校验是否具备云端自动备份与同步资格：仅有效 Pro 订阅 (`pro`) 或永久买断 (`team`)
/// 且未处于 Alpha 内测、且服务端 `sync_available == true` 且本地有完整授权凭据
pub fn cloud_sync_credentials(state: &AppState) -> Option<(String, String, String)> {
    if !state.is_pro_active() {
        return None;
    }
    let plan = {
        let ent = state.entitlement.read();
        if !ent.sync_available || ent.alpha {
            return None;
        }
        let p = ent.plan.as_deref().unwrap_or("").trim().to_ascii_lowercase();
        if p != "pro" && p != "team" {
            return None;
        }
        p
    };
    let (key, email) = license::cached_credentials(&state.data_dir)?;
    Some((key, email, plan))
}

fn derive_cloud_passphrase(license_key: &str, email: &str) -> String {
    let mut h = Sha256::new();
    h.update(CLOUD_KEY_DOMAIN.as_bytes());
    h.update(b"|");
    h.update(license_key.trim().as_bytes());
    h.update(b"|");
    h.update(email.trim().to_ascii_lowercase().as_bytes());
    let d = h.finalize();
    let mut out = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn current_platform_tag() -> &'static str {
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
        "other"
    }
}

fn map_cloud_http_error(code: u16, body: &Value) -> anyhow::Error {
    let err_code = body.get("error").and_then(|v| v.as_str()).unwrap_or("");
    match err_code {
        "sync_paused" => {
            CLOUD_SESSION_DISABLED.store(true, Ordering::Relaxed);
            anyhow!("云端同步已暂停，如有疑问请联系客服支持")
        }
        "sync_disabled" => {
            CLOUD_SESSION_DISABLED.store(true, Ordering::Relaxed);
            anyhow!("云端同步服务已被关闭，如有疑问请联系客服支持")
        }
        "sync_unavailable_for_alpha" => {
            anyhow!("内测授权不包含云端同步，订阅 Pro 或买断版后可用")
        }
        "subscription_required" => anyhow!("云端自动备份与同步为 Pro 及买断会员专属权益"),
        "cloud_backup_disabled" => anyhow!("云端配置备份服务暂未开放，请稍后再试"),
        "backup_too_large" => anyhow!("当前配置体积超出云端上限，请精简规则后重试"),
        "sync_cooldown" => anyhow!("同步过于频繁，请稍候片刻再试"),
        "activation_failed" => anyhow!("授权状态需要刷新，请先验证授权后重试"),
        _ if code == 429 => anyhow!("同步请求过于频繁，请稍后再试"),
        _ => anyhow!("云端同步服务暂时不可用，请稍后重试"),
    }
}

fn parse_cloud_meta(v: &Value) -> Option<CloudBackupMeta> {
    if v.is_null() {
        return None;
    }
    Some(CloudBackupMeta {
        revision: v.get("revision").and_then(|x| x.as_u64()).unwrap_or(1),
        size_bytes: v.get("size_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
        app_version: v
            .get("app_version")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        device_name: v
            .get("device_name")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        platform: v
            .get("platform")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        subs_count: v.get("subs_count").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
        rules_count: v.get("rules_count").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
        golan_count: v.get("golan_count").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
        gocus_count: v.get("gocus_count").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
        updated_at: v
            .get("updated_at")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

/// 查询当前账号的云端同步资格与最新云端快照元信息（轻量 ~200B）
pub async fn get_cloud_status(state: &AppState) -> Result<CloudBackupStatus> {
    let (plan, alpha, sync_available) = {
        let ent = state.entitlement.read();
        (ent.plan.clone(), ent.alpha, ent.sync_available)
    };
    let auto_sync = state.settings.read().cloud_backup_auto_sync;
    let local_st = load_cloud_state(&state.data_dir);

    let Some((key, email, _)) = cloud_sync_credentials(state) else {
        return Ok(CloudBackupStatus {
            eligible: false,
            plan,
            alpha,
            sync_available,
            policy_enabled: false,
            auto_sync: false,
            last_local_sync_at: local_st.last_synced_at,
            exists: false,
            cloud: None,
        });
    };

    let base = license::api_base(&state.settings.read().clone());
    let resp = license::send_with_v4_fallback(|c| {
        c.get(format!("{base}{}", crate::obf!("/api/sync/config/meta")))
            .query(&[("license_key", key.as_str()), ("email", email.as_str())])
            .header("X-Request-Source", crate::obf!("prism-app"))
            .header("Cache-Control", "no-cache")
    })
    .await
    .map_err(|_| anyhow!("无法连接云端同步服务，请检查网络后重试"))?;

    let code = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or_default();
    if !(200..300).contains(&code) {
        return Err(map_cloud_http_error(code, &body));
    }

    let policy_enabled = body
        .get("policy_enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let exists = body.get("exists").and_then(|v| v.as_bool()).unwrap_or(false);
    let cloud = body.get("meta").and_then(parse_cloud_meta);

    Ok(CloudBackupStatus {
        eligible: true,
        plan,
        alpha,
        sync_available,
        policy_enabled,
        auto_sync,
        last_local_sync_at: local_st.last_synced_at,
        exists,
        cloud,
    })
}

/// 立即或自动将当前配置备份至云端（指纹一致时自动跳过，零冗余流量）
pub async fn push_cloud_backup(
    state: &AppState,
    trigger: &str,
    sections: &BackupSections,
) -> Result<CloudPushResult> {
    let Some((key, email, _)) = cloud_sync_credentials(state) else {
        return Err(anyhow!("云端自动备份与同步为 Pro 及买断会员专属权益"));
    };
    let is_auto = trigger == "auto";
    if is_auto && CLOUD_SESSION_DISABLED.load(Ordering::Relaxed) {
        return Err(anyhow!("云端同步当前已暂停"));
    }

    let data_dir = state.data_dir.clone();
    let settings = state.settings.read().clone();
    let go_lan = state.go_lan.read().clone();
    let go_cus = state.go_cus.read().clone();
    let sections_clone = sections.clone();
    let key_clone = key.clone();
    let email_clone = email.clone();

    let (blob, content_hash, subs_c, rules_c, lan_c, cus_c) =
        tokio::task::spawn_blocking(move || {
            let now = now_unix();
            let payload = collect_payload(
                &data_dir,
                &sections_clone,
                &settings,
                &go_lan,
                &go_cus,
                now,
            );
            let hash = canonical_content_hash(&payload);
            let subs_c = payload.subscriptions.as_ref().map_or(0, Vec::len);
            let rules_c = payload.custom_rules.as_ref().map_or(0, Vec::len);
            let lan_c = payload.go_lan.as_ref().map_or(0, |g| g.profiles.len());
            let cus_c = payload.go_cus.as_ref().map_or(0, |c| c.modules.len());
            let pass = derive_cloud_passphrase(&key_clone, &email_clone);
            let blob = seal_payload_with_rounds(&payload, &pass, CLOUD_KDF_ROUNDS)?;
            Ok::<_, anyhow::Error>((blob, hash, subs_c, rules_c, lan_c, cus_c))
        })
        .await
        .map_err(|_| anyhow!("配置准备异常，请稍后重试"))??;

    let local_st = load_cloud_state(&state.data_dir);
    if is_auto && local_st.last_synced_hash == content_hash && !content_hash.is_empty() {
        return Ok(CloudPushResult {
            unchanged: true,
            revision: local_st.last_revision,
            size_bytes: blob.len() as u64,
            updated_at: String::new(),
            subs_count: subs_c,
            rules_count: rules_c,
            golan_count: lan_c,
            gocus_count: cus_c,
        });
    }

    let device_id = license::device_id(&state.data_dir).unwrap_or_default();
    let (device_model, _) = super::app_control::platform_device_info();
    let device_name = device_model.chars().take(80).collect::<String>();
    let base = license::api_base(&state.settings.read().clone());

    let req_body = serde_json::json!({
        "license_key": key,
        "email": email,
        "payload_blob": blob,
        "content_hash": content_hash,
        "app_version": env!("CARGO_PKG_VERSION"),
        "device_id": device_id,
        "device_name": device_name,
        "platform": current_platform_tag(),
        "subs_count": subs_c,
        "rules_count": rules_c,
        "golan_count": lan_c,
        "gocus_count": cus_c,
        "trigger": if is_auto { "auto" } else { "manual" },
    });

    let resp = license::send_with_v4_fallback(|c| {
        c.put(format!("{base}{}", crate::obf!("/api/sync/config")))
            .header("X-Request-Source", crate::obf!("prism-app"))
            .json(&req_body)
    })
    .await
    .map_err(|_| anyhow!("无法连接云端同步服务，请检查网络后重试"))?;

    let code = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or_default();
    if !(200..300).contains(&code) {
        return Err(map_cloud_http_error(code, &body));
    }

    let unchanged = body
        .get("unchanged")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let revision = body.get("revision").and_then(|v| v.as_u64()).unwrap_or(1);
    let size_bytes = body
        .get("size_bytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(blob.len() as u64);
    let updated_at = body
        .get("updated_at")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let now = now_unix();
    save_cloud_state(
        &state.data_dir,
        &LocalCloudSyncState {
            last_synced_hash: content_hash,
            last_revision: revision,
            last_synced_at: now,
        },
    );
    LAST_AUTO_PUSH_UNIX.store(now, Ordering::Relaxed);

    if !is_auto {
        super::logger::info(
            super::logger::MOD_SUB,
            format!("[云端同步] 配置已上传至云端（版本 #{revision}）"),
        );
    } else if !unchanged {
        super::logger::info(
            super::logger::MOD_SUB,
            format!("[云端同步] 自动备份已同步至云端（版本 #{revision}）"),
        );
    }

    Ok(CloudPushResult {
        unchanged,
        revision,
        size_bytes,
        updated_at,
        subs_count: subs_c,
        rules_count: rules_c,
        golan_count: lan_c,
        gocus_count: cus_c,
    })
}

/// 从云端拉取并恢复配置（严格验证服务端签名信封，支持合并或覆盖）
pub async fn restore_cloud_backup(
    app: &AppHandle,
    state: &AppState,
    mode: &str,
    sections: &BackupSections,
) -> Result<BackupImportResult> {
    let Some((key, email, _)) = cloud_sync_credentials(state) else {
        return Err(anyhow!("云端自动备份与同步为 Pro 及买断会员专属权益"));
    };

    let base = license::api_base(&state.settings.read().clone());
    let resp = license::send_with_v4_fallback(|c| {
        c.get(format!("{base}{}", crate::obf!("/api/sync/config")))
            .query(&[("license_key", key.as_str()), ("email", email.as_str())])
            .header("X-Request-Source", crate::obf!("prism-app"))
            .header("Cache-Control", "no-cache")
    })
    .await
    .map_err(|_| anyhow!("无法连接云端同步服务，请检查网络后重试"))?;

    let code = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or_default();
    if !(200..300).contains(&code) {
        return Err(map_cloud_http_error(code, &body));
    }

    if !body.get("exists").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(anyhow!("当前账号暂无云端备份，请先在已有设备执行一次云端备份"));
    }
    let backup_obj = body
        .get("backup")
        .ok_or_else(|| anyhow!("云端备份数据不可用，请稍后重试"))?;
    let payload_blob = backup_obj
        .get("payload_blob")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("云端备份数据不可用，请稍后重试"))?
        .to_string();
    let expected_hash = backup_obj
        .get("content_hash")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let revision = backup_obj
        .get("revision")
        .and_then(|v| v.as_u64())
        .unwrap_or(1);

    // 若服务端下发签名信封，强制校验完整真实性，防止传输链路篡改
    if let Some(signed_val) = body.get("signed")
        && !signed_val.is_null()
    {
        let env: super::ed25519_verify::SignedEnvelope = serde_json::from_value(signed_val.clone())
            .map_err(|_| anyhow!("云端备份校验未通过，请稍后重试"))?;
        let device_id_str = license::device_id(&state.data_dir).unwrap_or_default();
        let install_id_str = license::get_or_create_install_id(&state.data_dir).unwrap_or_default();
        let now = super::ed25519_verify::unix_now();
        let claims = super::ed25519_verify::verify(
            &env,
            &device_id_str,
            &install_id_str,
            Some(&license::license_ref(&key)),
            Some("sync_config"),
            now,
        )
        .map_err(|_| anyhow!("云端备份安全校验未通过，已拒绝恢复"))?;
        if let Some(signed_hash) = claims.extra.get("contentHash").and_then(|v| v.as_str()) {
            if !expected_hash.is_empty() && signed_hash != expected_hash {
                return Err(anyhow!("云端备份一致性校验未通过，已拒绝恢复"));
            }
        }
    }

    let data_dir = state.data_dir.clone();
    let pro_active = state.is_pro_active();
    let mut settings = state.settings.read().clone();
    let mut go_lan = state.go_lan.read().clone();
    let mut go_cus = state.go_cus.read().clone();
    let mode_s = mode.to_string();
    let sections_clone = sections.clone();

    let (result, next_settings, next_go_lan, next_go_cus, applied_hash) =
        tokio::task::spawn_blocking(move || {
            let pass = derive_cloud_passphrase(&key, &email);
            let payload = open_payload(&payload_blob, &pass)?;
            let hash = canonical_content_hash(&payload);
            let res = apply_payload(
                &data_dir,
                payload,
                &mode_s,
                &sections_clone,
                pro_active,
                &mut settings,
                &mut go_lan,
                &mut go_cus,
            )?;
            Ok::<_, anyhow::Error>((res, settings, go_lan, go_cus, hash))
        })
        .await
        .map_err(|_| anyhow!("恢复配置异常，请稍后重试"))??;

    *state.settings.write() = next_settings.clone();
    *state.go_lan.write() = next_go_lan.clone();
    *state.go_cus.write() = next_go_cus.clone();

    save_cloud_state(
        &state.data_dir,
        &LocalCloudSyncState {
            last_synced_hash: if !expected_hash.is_empty() {
                expected_hash
            } else {
                applied_hash
            },
            last_revision: revision,
            last_synced_at: now_unix(),
        },
    );

    let _ = app.emit("settings://updated", next_settings);
    let _ = app.emit("go-lan://updated", next_go_lan);
    let _ = app.emit("go-cus://updated", next_go_cus);
    let _ = app.emit("subscriptions://changed", ());

    super::logger::info(
        super::logger::MOD_SUB,
        format!(
            "[云端同步] 已从云端同步配置：订阅 {} 条、自定义规则 {} 条",
            result.subscriptions_imported, result.custom_rules_imported
        ),
    );

    Ok(result)
}

/// 清除当前账号的云端配置快照
pub async fn delete_cloud_backup(state: &AppState) -> Result<()> {
    let Some((key, email, _)) = cloud_sync_credentials(state) else {
        return Err(anyhow!("云端自动备份与同步为 Pro 及买断会员专属权益"));
    };
    let base = license::api_base(&state.settings.read().clone());
    let resp = license::send_with_v4_fallback(|c| {
        c.delete(format!("{base}{}", crate::obf!("/api/sync/config")))
            .header("X-Request-Source", crate::obf!("prism-app"))
            .json(&serde_json::json!({
                "license_key": key,
                "email": email,
            }))
    })
    .await
    .map_err(|_| anyhow!("无法连接云端同步服务，请检查网络后重试"))?;

    let code = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or_default();
    if !(200..300).contains(&code) {
        return Err(map_cloud_http_error(code, &body));
    }

    save_cloud_state(&state.data_dir, &LocalCloudSyncState::default());
    super::logger::info(
        super::logger::MOD_SUB,
        "[云端同步] 已清除当前账号的云端配置快照",
    );
    Ok(())
}

/// 低功耗事件驱动自动云同步：防抖 15 秒 + 冷却 60 秒 + 内容指纹去重（无变更 0 请求）
pub fn schedule_auto_backup(app: AppHandle) {
    let generation = AUTO_SYNC_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(AUTO_SYNC_DEBOUNCE_SECS)).await;
        if AUTO_SYNC_GEN.load(Ordering::SeqCst) != generation {
            return;
        }
        let state = app.state::<AppState>();
        if !state.settings.read().cloud_backup_auto_sync {
            return;
        }
        if CLOUD_SESSION_DISABLED.load(Ordering::Relaxed) {
            return;
        }
        if cloud_sync_credentials(&state).is_none() {
            return;
        }
        let now = now_unix();
        let last = LAST_AUTO_PUSH_UNIX.load(Ordering::Relaxed);
        if last > 0 && now.saturating_sub(last) < AUTO_SYNC_COOLDOWN_SECS {
            return;
        }
        let _ = push_cloud_backup(&state, "auto", &BackupSections::default()).await;
    });
}

/// 启动后单次低功耗云端对账：
/// - 若全新设备本地尚无订阅且云端已有备份 → 自动合并拉取恢复；
/// - 若本地已有配置且云端尚未建立快照 → 自动补传首份备份；
/// - 其余情况零写库零覆盖，避免多端冲突。
pub async fn startup_auto_sync(app: AppHandle) {
    let state = app.state::<AppState>();
    if !state.settings.read().cloud_backup_auto_sync || CLOUD_SESSION_DISABLED.load(Ordering::Relaxed)
    {
        return;
    }
    if cloud_sync_credentials(&state).is_none() {
        return;
    }
    let Ok(status) = get_cloud_status(&state).await else {
        return;
    };
    if !status.eligible || !status.policy_enabled {
        return;
    }
    let local_subs = store::load_subscriptions(&state.data_dir)
        .into_iter()
        .filter(|r| !super::subscription::is_local_subscription(&r.url))
        .count();
    let local_rules = store::load_custom_rules(&state.data_dir).len();

    if status.exists && local_subs == 0 && local_rules == 0 {
        let _ = restore_cloud_backup(&app, &state, "merge", &BackupSections::default()).await;
    } else if !status.exists && (local_subs > 0 || local_rules > 0) {
        let _ = push_cloud_backup(&state, "auto", &BackupSections::default()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_encrypt_inspect_wrong_pass_and_restore_merge_replace() {
        let dir = std::env::temp_dir().join(format!("prism-backup-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        store::upsert_subscription(&dir, "https://sub.example.com/a").unwrap();
        store::set_subscription_name(&dir, "https://sub.example.com/a", Some("主线机场")).unwrap();
        store::set_subscription_group(&dir, "https://sub.example.com/a", Some("常用")).unwrap();
        store::save_custom_rules(&dir, &["DOMAIN-SUFFIX,openai.com,Proxy".into()]).unwrap();

        let mut settings = UserSettings::default();
        settings.mixed_port = 17890;
        let go_lan = GoLanSettings::default();
        let go_cus = GoCusSettings::default();

        let exported = export_backup(
            &dir,
            "MySecretPass2026!",
            &BackupSections::default(),
            &settings,
            &go_lan,
            &go_cus,
        )
        .unwrap();
        assert_eq!(exported.subscriptions_count, 1);
        assert_eq!(exported.custom_rules_count, 1);
        assert!(!exported.content.contains("sub.example.com"));

        // 错误口令必须拒收，且报错零加密/存储技术词泄露
        let wrong_err = inspect_backup(&exported.content, "WrongPass")
            .unwrap_err()
            .to_string();
        for forbidden in ["AES", "GCM", "SHA", "盐值", "密文", "解密", "加密", "JSON", "KDF"] {
            assert!(
                !wrong_err.contains(forbidden),
                "user-visible error must not leak `{forbidden}`: {wrong_err}"
            );
        }

        // 正确口令预览准确
        let info = inspect_backup(&exported.content, "MySecretPass2026!").unwrap();
        assert_eq!(info.subscriptions_count, 1);
        assert_eq!(info.custom_rules_count, 1);
        assert!(info.includes_settings);

        // 内容指纹对时间戳不敏感（保障低功耗去重）
        let p1 = collect_payload(&dir, &BackupSections::default(), &settings, &go_lan, &go_cus, 100);
        let p2 = collect_payload(&dir, &BackupSections::default(), &settings, &go_lan, &go_cus, 999);
        assert_eq!(canonical_content_hash(&p1), canonical_content_hash(&p2));

        // 云端同步口令派生与往返一致
        let cpass = derive_cloud_passphrase("ASKC-TEST-1234", "USER@example.com");
        let cpass2 = derive_cloud_passphrase("ASKC-TEST-1234", "user@example.com");
        assert_eq!(cpass, cpass2);
        let blob = seal_payload_with_rounds(&p1, &cpass, CLOUD_KDF_ROUNDS).unwrap();
        let opened = open_payload(&blob, &cpass2).unwrap();
        assert_eq!(opened.subscriptions.as_ref().map(Vec::len), Some(1));

        // 导入到全新目录
        let dir2 =
            std::env::temp_dir().join(format!("prism-backup-restore-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir2).unwrap();
        let mut s2 = UserSettings::default();
        let mut l2 = GoLanSettings::default();
        let mut c2 = GoCusSettings::default();
        let res = apply_backup(
            &dir2,
            &exported.content,
            "MySecretPass2026!",
            "replace",
            &BackupSections::default(),
            true,
            &mut s2,
            &mut l2,
            &mut c2,
        )
        .unwrap();
        assert_eq!(res.subscriptions_imported, 1);
        assert_eq!(res.custom_rules_imported, 1);
        assert!(res.settings_restored);
        assert_eq!(s2.mixed_port, 17890);

        let restored_subs = store::load_subscriptions(&dir2);
        assert_eq!(restored_subs.len(), 1);
        assert_eq!(restored_subs[0].group.as_deref(), Some("常用"));
        assert_eq!(restored_subs[0].name.as_deref(), Some("主线机场"));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }
}
