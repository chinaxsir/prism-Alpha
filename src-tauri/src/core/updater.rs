//! 桌面端（macOS / Windows）应用内更新下载、SHA-256 完整性校验与安装器拉起
//!
//! 安全边界：
//! 1. 仅允许 HTTPS 官方可信分发域（`prism.sarl` / `*.prism.sarl` / 官方 R2 / GitHub Releases），
//!    拒绝任何非 HTTPS、内网地址或第三方未授权主机；
//! 2. 流式落盘至 `{data_dir}/updates/*.part`，实时推送 `updater://progress` 进度事件；
//! 3. 边写边计算 SHA-256：若服务端策略或响应头提供期望哈希，则做常时间比对，不一致立即删包拒用；
//! 4. 校验安装包头部魔数（拒绝 401/403/502 HTML/JSON 网页被伪装成安装包）；
//! 5. 拉起安装器前严格校验目标路径归属 `{data_dir}/updates/`，彻底阻断路径穿越。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(desktop)]
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
#[cfg(desktop)]
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
#[cfg(desktop)]
use sha2::{Digest, Sha256};
use tauri::AppHandle;
#[cfg(desktop)]
use tauri::Emitter;
#[cfg(desktop)]
use tokio::io::AsyncWriteExt;

#[cfg(desktop)]
use super::logger;

/// 全局下载取消标记（由 `cancel_desktop_update` 置位）
static CANCEL_FLAG: AtomicBool = AtomicBool::new(false);
/// 单飞保护，防重复并发下载同一安装包
#[cfg(desktop)]
static DOWNLOAD_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

const MIN_INSTALLER_BYTES: u64 = 512 * 1024;
const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgressEvent {
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: u8,
    /// "downloading" | "verifying" | "ready" | "cancelled" | "error"
    pub stage: String,
    pub file_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadedUpdateInfo {
    pub file_path: String,
    pub file_name: String,
    pub bytes: u64,
    pub sha256: String,
    pub verified_against_expected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
}

pub fn updates_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("updates")
}

/// 取消正在进行的应用内下载
pub fn request_cancel() {
    CANCEL_FLAG.store(true, Ordering::SeqCst);
}

/// 校验下载源是否为官方允许的 HTTPS 主机
pub fn is_allowed_update_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed.starts_with("https://") || trimmed.contains(' ') {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    let Some(host) = parsed.host_str().map(str::to_ascii_lowercase) else {
        return false;
    };
    if host == "prism.sarl" || host.ends_with(".prism.sarl") {
        return true;
    }
    if host.ends_with(".r2.cloudflarestorage.com")
        || host == "objects.githubusercontent.com"
        || host == "release-assets.githubusercontent.com"
    {
        return true;
    }
    if host == "github.com" {
        let path = parsed.path().to_ascii_lowercase();
        return path.starts_with("/chinaxsir/prism");
    }
    false
}

/// 校验下载文件头与最小体积：拒绝 HTML/JSON 网页错误与截断残包
pub fn validate_installer_head(head: &[u8], total_bytes: u64, ext: &str) -> Result<()> {
    if total_bytes < MIN_INSTALLER_BYTES {
        return Err(anyhow!("安装包体积过小，疑似下载未完整或需前往官网登录下载"));
    }
    if total_bytes > MAX_INSTALLER_BYTES {
        return Err(anyhow!("安装包超出安全体积上限"));
    }
    let text_prefix = std::str::from_utf8(&head[..head.len().min(64)])
        .unwrap_or("")
        .trim_start();
    if text_prefix.starts_with("<!")
        || text_prefix.starts_with("<html")
        || text_prefix.starts_with("<HTML")
        || text_prefix.starts_with('{')
    {
        return Err(anyhow!("该下载链接返回网页内容（可能需要登录鉴权），请点击浏览器打开官网下载"));
    }
    let ext_low = ext.to_ascii_lowercase();
    if (ext_low == "exe" && head.len() >= 2 && &head[..2] != b"MZ")
        || (ext_low == "msi"
            && head.len() >= 8
            && &head[..8] != b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")
        || (ext_low == "zip" && head.len() >= 2 && &head[..2] != b"PK")
    {
        return Err(anyhow!("安装包文件格式校验失败，已自动清理临时文件"));
    }
    Ok(())
}

/// 常量时间 SHA-256 十六进制比对（防时序侧信道并忽略大小写）
pub fn verify_sha256_hex(actual_hex: &str, expected_hex: &str) -> bool {
    let a = actual_hex.trim().to_ascii_lowercase();
    let e = expected_hex.trim().to_ascii_lowercase();
    if a.len() != 64 || e.len() != 64 {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.bytes().zip(e.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(desktop)]
fn sanitize_filename(raw: &str, version: &str) -> String {
    let safe_ver: String = version
        .trim()
        .trim_start_matches(['v', 'V'])
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .take(32)
        .collect();
    let default_ext = if cfg!(target_os = "macos") {
        "dmg"
    } else if cfg!(target_os = "windows") {
        "msi"
    } else {
        "bin"
    };
    let candidate = raw
        .rsplit('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .trim_matches('"')
        .trim();
    let cleaned: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '.' | '-' | '_'))
        .take(96)
        .collect();
    if cleaned.contains('.') && !cleaned.starts_with('.') {
        cleaned
    } else if !safe_ver.is_empty() {
        format!("Prism-{safe_ver}.{default_ext}")
    } else {
        format!("Prism-update.{default_ext}")
    }
}

#[cfg(desktop)]
fn extract_filename_from_disposition(header_val: &str) -> Option<String> {
    for part in header_val.split(';') {
        let p = part.trim();
        if let Some(rest) = p
            .strip_prefix("filename=")
            .or_else(|| p.strip_prefix("filename*=UTF-8''"))
            .or_else(|| p.strip_prefix("filename*=utf-8''"))
        {
            let v = rest.trim().trim_matches('"');
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[cfg(desktop)]
fn normalize_sha256_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|s| s.to_ascii_lowercase())
}

/// 桌面端流式下载安装包 + SHA-256 完整性校验
pub async fn download_and_verify(
    app: &AppHandle,
    data_dir: &Path,
    url: &str,
    version: &str,
    expected_sha256: Option<String>,
) -> Result<DownloadedUpdateInfo> {
    #[cfg(not(desktop))]
    {
        let _ = (app, data_dir, url, version, expected_sha256);
        return Err(anyhow!("当前平台请通过官方页面下载更新"));
    }

    #[cfg(desktop)]
    {
        if !is_allowed_update_url(url) {
            return Err(anyhow!("下载地址不在官方可信域白名单内，已拦截"));
        }
        if DOWNLOAD_IN_FLIGHT.swap(true, Ordering::SeqCst) {
            return Err(anyhow!("更新包正在下载中，请稍候"));
        }
        CANCEL_FLAG.store(false, Ordering::SeqCst);

        struct FlightGuard;
        impl Drop for FlightGuard {
            fn drop(&mut self) {
                DOWNLOAD_IN_FLIGHT.store(false, Ordering::SeqCst);
            }
        }
        let _guard = FlightGuard;

        let dir = updates_dir(data_dir);
        std::fs::create_dir_all(&dir).context("创建更新缓存目录失败")?;

        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(12))
            .timeout(Duration::from_secs(600))
            .user_agent(format!("Prism/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .context("初始化下载客户端失败")?;

        logger::info(logger::MOD_KERNEL, format!("开始下载桌面端更新包 v{}", version.trim()));

        let resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| anyhow!("连接更新服务器失败: {e}"))?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "更新包拉取失败（HTTP {}），请前往官网下载页获取",
                resp.status().as_u16()
            ));
        }
        // 防止重定向跳出官方白名单或跳向登录 HTML 页面
        if !is_allowed_update_url(resp.url().as_str()) {
            return Err(anyhow!("更新重定向地址不在官方可信域内，已中止"));
        }
        if let Some(ct) = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
        {
            if ct.to_ascii_lowercase().contains("text/html") {
                return Err(anyhow!("该通道需要浏览器登录官网后下载，请点击「前往官网下载」"));
            }
        }

        let header_sha = resp
            .headers()
            .get("x-checksum-sha256")
            .or_else(|| resp.headers().get("x-amz-meta-sha256"))
            .and_then(|v| v.to_str().ok());
        let expected_clean =
            normalize_sha256_opt(expected_sha256.as_deref()).or_else(|| normalize_sha256_opt(header_sha));

        let cd_name = resp
            .headers()
            .get(reqwest::header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .and_then(extract_filename_from_disposition);
        let file_name = sanitize_filename(
            cd_name.as_deref().unwrap_or(resp.url().as_str()),
            version,
        );
        let final_path = dir.join(&file_name);
        let part_path = dir.join(format!("{file_name}.part"));
        let total_bytes = resp.content_length();

        let mut file = tokio::fs::File::create(&part_path)
            .await
            .context("创建临时更新文件失败")?;
        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;
        let mut head_buf: Vec<u8> = Vec::with_capacity(64);
        let mut last_emit = Instant::now();
        let mut stream = resp.bytes_stream();

        while let Some(chunk_res) = stream.next().await {
            if CANCEL_FLAG.load(Ordering::SeqCst) {
                drop(file);
                let _ = std::fs::remove_file(&part_path);
                let _ = app.emit(
                    "updater://progress",
                    UpdateProgressEvent {
                        downloaded_bytes: downloaded,
                        total_bytes,
                        percent: 0,
                        stage: "cancelled".into(),
                        file_name: file_name.clone(),
                        sha256: None,
                    },
                );
                return Err(anyhow!("已取消下载"));
            }
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(e) => {
                    drop(file);
                    let _ = std::fs::remove_file(&part_path);
                    return Err(anyhow!("下载过程网络中断: {e}"));
                }
            };
            if head_buf.len() < 64 {
                let take = (64 - head_buf.len()).min(chunk.len());
                head_buf.extend_from_slice(&chunk[..take]);
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await.context("写入更新文件失败")?;
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            if downloaded > MAX_INSTALLER_BYTES {
                drop(file);
                let _ = std::fs::remove_file(&part_path);
                return Err(anyhow!("安装包超过最大体积限制，已中止"));
            }
            if last_emit.elapsed() >= Duration::from_millis(140) {
                last_emit = Instant::now();
                let pct = total_bytes
                    .filter(|&t| t > 0)
                    .map(|t| ((downloaded.saturating_mul(100)) / t).min(99) as u8)
                    .unwrap_or(0);
                let _ = app.emit(
                    "updater://progress",
                    UpdateProgressEvent {
                        downloaded_bytes: downloaded,
                        total_bytes,
                        percent: pct,
                        stage: "downloading".into(),
                        file_name: file_name.clone(),
                        sha256: None,
                    },
                );
            }
        }
        file.flush().await.ok();
        drop(file);

        let _ = app.emit(
            "updater://progress",
            UpdateProgressEvent {
                downloaded_bytes: downloaded,
                total_bytes: total_bytes.or(Some(downloaded)),
                percent: 99,
                stage: "verifying".into(),
                file_name: file_name.clone(),
                sha256: None,
            },
        );

        let ext = final_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        if let Err(e) = validate_installer_head(&head_buf, downloaded, ext) {
            let _ = std::fs::remove_file(&part_path);
            return Err(e);
        }

        let digest = hasher.finalize();
        let mut actual_sha = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut actual_sha, "{b:02x}");
        }

        let verified_against_expected = if let Some(exp) = expected_clean.as_deref() {
            if !verify_sha256_hex(&actual_sha, exp) {
                let _ = std::fs::remove_file(&part_path);
                logger::error(
                    logger::MOD_KERNEL,
                    "桌面更新包 SHA-256 完整性校验不匹配，已自动删除",
                );
                return Err(anyhow!("安装包 SHA-256 完整性校验不通过，已中止安装并清理缓存"));
            }
            true
        } else {
            false
        };

        std::fs::rename(&part_path, &final_path).context("落地更新安装包失败")?;
        let _ = app.emit(
            "updater://progress",
            UpdateProgressEvent {
                downloaded_bytes: downloaded,
                total_bytes: Some(downloaded),
                percent: 100,
                stage: "ready".into(),
                file_name: file_name.clone(),
                sha256: Some(actual_sha.clone()),
            },
        );

        logger::info(
            logger::MOD_KERNEL,
            format!(
                "桌面更新包就绪：{}（{} MB，SHA-256={}…）",
                file_name,
                downloaded / (1024 * 1024),
                &actual_sha[..12]
            ),
        );

        Ok(DownloadedUpdateInfo {
            file_path: final_path.to_string_lossy().to_string(),
            file_name,
            bytes: downloaded,
            sha256: actual_sha,
            verified_against_expected,
            expected_sha256: expected_clean,
        })
    }
}

/// 校验路径位于 `{data_dir}/updates/` 内并调用系统原生安装器打开
pub fn open_downloaded_installer(data_dir: &Path, raw_path: &str) -> Result<()> {
    let base = updates_dir(data_dir)
        .canonicalize()
        .context("更新缓存目录不存在")?;
    let target = PathBuf::from(raw_path.trim())
        .canonicalize()
        .context("安装包文件不存在，请重新下载")?;
    if !target.starts_with(&base) || !target.is_file() {
        return Err(anyhow!("非法安装文件路径，已拦截"));
    }

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&target)
            .spawn()
            .context("无法拉起 macOS 安装镜像")?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("cmd")
            .args(["/C", "start", "", &target.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .context("无法拉起 Windows 安装程序")?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Err(anyhow!("当前平台不支持直接拉起桌面安装器"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_accepts_official_and_blocks_untrusted_urls() {
        assert!(is_allowed_update_url("https://prism.sarl/download/prism-proxy/macos-arm64"));
        assert!(is_allowed_update_url("https://dl.prism.sarl/v0.4.43/Prism.dmg"));
        assert!(is_allowed_update_url("https://github.com/chinaxsir/Prism/releases/download/v0.4.43/Prism.msi"));
        assert!(is_allowed_update_url("https://objects.githubusercontent.com/github-production-release-asset/123"));
        assert!(!is_allowed_update_url("http://prism.sarl/Prism.dmg"));
        assert!(!is_allowed_update_url("https://evil.example.com/Prism.dmg"));
        assert!(!is_allowed_update_url("javascript:alert(1)"));
    }

    #[test]
    fn sha256_and_magic_validation_work() {
        let a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let b = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        let c = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        assert!(verify_sha256_hex(a, b));
        assert!(!verify_sha256_hex(a, c));
        assert!(!verify_sha256_hex("short", a));

        assert!(validate_installer_head(b"<!DOCTYPE html><html>", 2_000_000, "dmg").is_err());
        assert!(validate_installer_head(b"{\"error\":\"unauthorized\"}", 2_000_000, "dmg").is_err());
        assert!(validate_installer_head(b"MZ\x90\x00", 2_000_000, "exe").is_ok());
        assert!(validate_installer_head(b"NOTMZ", 2_000_000, "exe").is_err());
        assert!(validate_installer_head(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 2_000_000, "msi").is_ok());
    }
}
