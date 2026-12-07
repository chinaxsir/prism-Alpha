//! 商业化配置加密备份与迁移（`.prismbak`）
//!
//! 支持用户换机或重装时一键安全导出/导入：
//! - 订阅列表与分组（URL / 备注名 / 分组 / 启用状态）
//! - 自定义分流规则（保持顺序与优先级）
//! - Go Lan 回家档案（多档案 / CIDR / 穿透配置）
//! - Go Cus 自定义模块与覆写（不含本机 CA 私钥）
//! - 基础网络与外观设置
//!
//! 加密规范（零新增第三方依赖）：
//! - 口令密钥派生：100,000 轮迭代加盐 SHA-256（16 字节随机盐）
//! - 认证加密：AES-256-GCM（12 字节随机 Nonce + AAD 绑定版本头）
//! - 任何口令错误或字节篡改均由 AEAD Tag 立即拒收，绝不覆盖现有配置。

use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::go_cus::GoCusSettings;
use super::go_lan::GoLanSettings;
use super::state::UserSettings;
use super::store::{self, SubscriptionRecord};

const BACKUP_MAGIC: &str = "PRISM_BACKUP_V1";
const KDF_ROUNDS: u32 = 100_000;
const MIN_PASSPHRASE_LEN: usize = 4;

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
struct EncryptedBackupEnvelope {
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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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
        return Err(anyhow!("备份加密口令至少需要 {MIN_PASSPHRASE_LEN} 个字符"));
    }
    Ok(trimmed)
}

fn seal_payload(payload: &BackupPayload, passphrase: &str) -> Result<String> {
    let pass = validate_passphrase(passphrase)?;
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(pass, &salt, KDF_ROUNDS);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("加密器初始化失败"))?;
    let plain = serde_json::to_vec(payload).context("序列化备份内容失败")?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plain,
                aad: BACKUP_MAGIC.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("备份加密失败"))?;

    let envelope = EncryptedBackupEnvelope {
        magic: BACKUP_MAGIC.to_string(),
        app_version: payload.app_version.clone(),
        created_at: payload.created_at,
        kdf: "sha256-iter".to_string(),
        rounds: KDF_ROUNDS,
        salt_b64: STANDARD.encode(salt),
        nonce_b64: STANDARD.encode(nonce_bytes),
        ciphertext_b64: STANDARD.encode(ciphertext),
    };
    serde_json::to_string_pretty(&envelope).context("封装备份信封失败")
}

fn open_payload(content: &str, passphrase: &str) -> Result<BackupPayload> {
    let pass = validate_passphrase(passphrase)?;
    let env: EncryptedBackupEnvelope = serde_json::from_str(content.trim())
        .map_err(|_| anyhow!("备份文件格式无效，请选择合法的 .prismbak 备份文件"))?;
    if env.magic != BACKUP_MAGIC {
        return Err(anyhow!("不支持的备份格式版本"));
    }
    let salt_vec = STANDARD
        .decode(env.salt_b64.trim())
        .map_err(|_| anyhow!("备份盐值已损坏"))?;
    let nonce_vec = STANDARD
        .decode(env.nonce_b64.trim())
        .map_err(|_| anyhow!("备份随机向量已损坏"))?;
    let ct = STANDARD
        .decode(env.ciphertext_b64.trim())
        .map_err(|_| anyhow!("备份密文已损坏"))?;
    if salt_vec.len() != 16 || nonce_vec.len() != 12 {
        return Err(anyhow!("备份头长度校验失败"));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_vec);

    let key = derive_key(pass, &salt, env.rounds);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("解密器初始化失败"))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce_vec),
            Payload {
                msg: &ct,
                aad: BACKUP_MAGIC.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("备份解密失败：加密口令不正确或备份内容已被篡改"))?;

    serde_json::from_slice::<BackupPayload>(&plain)
        .map_err(|_| anyhow!("备份数据结构解析失败"))
}

/// 生成加密配置备份（返回完整 JSON 文本，桌面端同时落地副本到备份目录供下载）
pub fn export_backup(
    data_dir: &Path,
    passphrase: &str,
    sections: &BackupSections,
    current_settings: &UserSettings,
    current_go_lan: &GoLanSettings,
    current_go_cus: &GoCusSettings,
) -> Result<BackupExportResult> {
    let subs = if sections.subscriptions {
        let list = store::load_subscriptions(data_dir)
            .into_iter()
            .filter(|r| !super::subscription::is_local_subscription(&r.url))
            .map(|r| BackupSubItem {
                url: r.url,
                name: r.name,
                group: r.group,
                enabled: r.enabled,
            })
            .collect::<Vec<_>>();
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

    let now = now_unix();
    let payload = BackupPayload {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: now,
        subscriptions: subs,
        custom_rules,
        go_lan,
        go_cus,
        settings,
    };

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

    Ok(BackupExportResult {
        file_name,
        content,
        saved_path,
        subscriptions_count: payload.subscriptions.as_ref().map_or(0, Vec::len),
        custom_rules_count: payload.custom_rules.as_ref().map_or(0, Vec::len),
        go_lan_profiles_count: payload
            .go_lan
            .as_ref()
            .map_or(0, |g| g.profiles.len()),
        go_cus_modules_count: payload
            .go_cus
            .as_ref()
            .map_or(0, |c| c.modules.len()),
        includes_settings: payload.settings.is_some(),
    })
}

/// 预览并验证加密备份内容（只解密检验，不修改任何本地数据）
pub fn inspect_backup(content: &str, passphrase: &str) -> Result<BackupInspectResult> {
    let payload = open_payload(content, passphrase)?;
    Ok(BackupInspectResult {
        app_version: payload.app_version,
        created_at: payload.created_at,
        subscriptions_count: payload.subscriptions.as_ref().map_or(0, Vec::len),
        custom_rules_count: payload.custom_rules.as_ref().map_or(0, Vec::len),
        go_lan_profiles_count: payload
            .go_lan
            .as_ref()
            .map_or(0, |g| g.profiles.len()),
        go_cus_modules_count: payload
            .go_cus
            .as_ref()
            .map_or(0, |c| c.modules.len()),
        includes_settings: payload.settings.is_some(),
    })
}

/// 导入恢复加密配置备份（`mode`: `"merge"` 合并去重 | `"replace"` 覆盖所选板块）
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
            store::save_subscriptions(data_dir, &existing).context("写入恢复的订阅记录失败")?;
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
            store::save_custom_rules(data_dir, &next).context("写入恢复的自定义规则失败")?;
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
                .map_err(|e| anyhow!("写入恢复的 Go Lan 配置失败: {e}"))?;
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
                .map_err(|e| anyhow!("写入恢复的 Go Cus 配置失败: {e}"))?;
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
            store::save_settings(data_dir, current_settings).context("写入恢复的基础设置失败")?;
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

        // 错误口令必须拒收
        assert!(inspect_backup(&exported.content, "WrongPass").is_err());

        // 正确口令预览准确
        let info = inspect_backup(&exported.content, "MySecretPass2026!").unwrap();
        assert_eq!(info.subscriptions_count, 1);
        assert_eq!(info.custom_rules_count, 1);
        assert!(info.includes_settings);

        // 导入到全新目录
        let dir2 = std::env::temp_dir().join(format!("prism-backup-restore-{}", uuid::Uuid::new_v4()));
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
