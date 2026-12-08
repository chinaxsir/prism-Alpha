//! macOS TUN 特权助手客户端（商业级一次授权方案）
//!
//! 工作流（对标 Surge / Clash Verge Rev / Tailscale）：
//! 1. 正常以普通用户运行 Prism.app，不要求用户 `sudo` 启动 GUI；
//! 2. 首次启动 macOS TUN 模式（或 sing-box/助手版本升级）时，弹出一次 macOS 原生管理员
//!    密码/触控 ID 授权框（`osascript ... with administrator privileges`），安装零依赖
//!    root LaunchDaemon（`com.prism.proxy.helper`）与 root 所有的 `sing-box` 副本；
//! 3. 授权完成后，所有 TUN 启停与切换均经本地 Unix Socket（`getpeereid` UID 校验 +
//!    256-bit `auth.token` 鉴权）与特权助手通信，0 弹窗、0 EPERM、崩溃自动看门狗回收。

use std::fmt::Write as _;
use std::path::Path;

#[cfg(target_os = "macos")]
use std::io::{BufRead, BufReader, Write as _};
#[cfg(target_os = "macos")]
use std::os::unix::net::UnixStream;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::sync::{Mutex, OnceLock};
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// 必须与 `src-tauri/macos-helper/src/main.rs` 中的 `HELPER_VERSION` 保持一致
pub const HELPER_VERSION: &str = "2";
pub const HELPER_LABEL: &str = "com.prism.proxy.helper";
pub const HELPER_DIR: &str = "/Library/Application Support/com.prism.proxy/helper";
pub const HELPER_BIN_PATH: &str = "/Library/Application Support/com.prism.proxy/helper/prism-tun-helper";
pub const HELPER_PLIST_PATH: &str = "/Library/LaunchDaemons/com.prism.proxy.helper.plist";
pub const HELPER_TOKEN_PATH: &str = "/Library/Application Support/com.prism.proxy/helper/auth.token";
pub const HELPER_SOCKET_PATH: &str = "/var/run/com.prism.proxy.helper.sock";
pub const HELPER_LOG_PATH: &str = "/Library/Application Support/com.prism.proxy/helper/helper.log";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperStatus {
    pub version: String,
    pub singbox_sha256: String,
    pub running_pid: u32,
    pub owner_pid: u32,
}

impl HelperStatus {
    /// 助手版本与 root 副本 sing-box 指纹均匹配当前安装包时无需重新弹窗授权
    pub fn is_up_to_date(&self, expected_singbox_sha256: &str) -> bool {
        self.version == HELPER_VERSION
            && !expected_singbox_sha256.is_empty()
            && self.singbox_sha256.eq_ignore_ascii_case(expected_singbox_sha256)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperError {
    /// 用户在 macOS 管理员密码弹窗中主动点击了「取消」
    UserCancelled,
    /// 应用包内缺少 prism-tun-helper 组件
    HelperBinaryMissing,
    /// 安装或通信失败（含详细技术原因，供日志落盘）
    OperationFailed(String),
}

impl HelperError {
    /// 返回给前端展示的干净商业中文文案（绝不泄露底层 osascript/shell 细节）
    pub fn user_message(&self) -> String {
        match self {
            Self::UserCancelled => "已取消 macOS 管理员授权，未启用 TUN 模式".into(),
            Self::HelperBinaryMissing => "未找到 macOS TUN 权限服务组件，请重新安装 Prism".into(),
            Self::OperationFailed(reason) if reason.contains("timeout") => {
                "启动 macOS TUN 权限服务超时，请重试".into()
            }
            Self::OperationFailed(_) => {
                "安装或连接 macOS TUN 权限服务失败，请确认当前账户具有管理员权限后重试".into()
            }
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Self::UserCancelled => "user canceled macOS administrator authorization".into(),
            Self::HelperBinaryMissing => "prism-tun-helper binary missing in app bundle".into(),
            Self::OperationFailed(msg) => msg.clone(),
        }
    }
}

/// 十六进制编码 UTF-8 字符串（供行协议安全传输任意路径，杜绝空格/引号/换行歧义）
pub fn hex_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// 构造协议请求行
pub fn format_status_request(token: &str) -> String {
    format!("STATUS {token}\n")
}

pub fn format_stop_request(token: &str) -> String {
    format!("STOP {token}\n")
}

pub fn format_start_request(
    token: &str,
    owner_pid: u32,
    config_path: &Path,
    work_dir: &Path,
) -> String {
    format!(
        "START {} {} {} {}\n",
        token,
        owner_pid,
        hex_encode(&config_path.to_string_lossy()),
        hex_encode(&work_dir.to_string_lossy()),
    )
}

/// 解析 `OK status version=... singbox_sha256=... running_pid=... owner_pid=...`
pub fn parse_status_response(line: &str) -> Result<HelperStatus, String> {
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix("OK status ")
        .ok_or_else(|| format!("unexpected status response: {trimmed}"))?;
    let mut version = String::new();
    let mut singbox_sha256 = String::new();
    let mut running_pid = 0u32;
    let mut owner_pid = 0u32;

    for pair in rest.split_whitespace() {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "version" => version = v.to_string(),
                "singbox_sha256" => singbox_sha256 = v.to_string(),
                "running_pid" => running_pid = v.parse().unwrap_or(0),
                "owner_pid" => owner_pid = v.parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    if version.is_empty() {
        return Err(format!("missing version in status response: {trimmed}"));
    }
    Ok(HelperStatus {
        version,
        singbox_sha256,
        running_pid,
        owner_pid,
    })
}

/// 解析 `OK started pid=<u32>`
pub fn parse_started_response(line: &str) -> Result<u32, String> {
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix("OK started ")
        .ok_or_else(|| format!("unexpected start response: {trimmed}"))?;
    for pair in rest.split_whitespace() {
        if let Some(("pid", v)) = pair.split_once('=')
            && let Ok(pid) = v.parse::<u32>()
            && pid > 0
        {
            return Ok(pid);
        }
    }
    Err(format!("missing valid pid in start response: {trimmed}"))
}

/// POSIX sh 严格单引号转义：把内部 `'` 替换为 `'\''`，彻底免疫路径空格/元字符注入
pub fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// 识别 `osascript` 用户取消授权弹窗的错误文本（AppleScript 错误码 -128）
pub fn is_osascript_user_cancelled(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("(-128)")
        || lower.contains("user canceled")
        || lower.contains("user cancelled")
        || stderr.contains("用户已取消")
}

/// 生成 macOS LaunchDaemon plist（root:wheel, 0644）
pub fn build_launch_daemon_plist() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{HELPER_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{HELPER_BIN_PATH}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardErrorPath</key>
  <string>{HELPER_LOG_PATH}</string>
</dict>
</plist>
"#
    )
}

/// 生成一次性提权安装的 POSIX sh 脚本（经 `osascript ... with administrator privileges` 执行）。
///
/// 关键安全与稳定性保障：
/// - 原子复制（`.new` → `mv -f`）创建全新 inode，避免 Apple Silicon AMFI vnode 代码签名缓存失效触发 SIGKILL；
/// - 清除 `com.apple.quarantine` 扩展属性，即便用户直接从 DMG 挂载运行也能安装成功；
/// - 256-bit 随机 `auth.token` 归属安装用户（`chmod 0600`），配合 `getpeereid` 实现双重鉴权；
/// - `launchctl bootout` 后短暂等待并重试 `bootstrap`，规避 macOS Sonoma/Sequoia 竞态报 error 5。
pub fn build_install_script(
    src_helper: &Path,
    src_singbox: &Path,
    owner_uid: u32,
    owner_gid: u32,
) -> String {
    let q_dir = shell_quote(HELPER_DIR);
    let q_plist = shell_quote(HELPER_PLIST_PATH);
    let q_sock = shell_quote(HELPER_SOCKET_PATH);
    let q_src_helper = shell_quote(&src_helper.to_string_lossy());
    let q_src_singbox = shell_quote(&src_singbox.to_string_lossy());
    let plist_xml = build_launch_daemon_plist();

    format!(
        r#"#!/bin/sh
set -eu

HELPER_DIR={q_dir}
PLIST={q_plist}
SOCK={q_sock}
SRC_HELPER={q_src_helper}
SRC_SINGBOX={q_src_singbox}
OWNER_UID={owner_uid}
OWNER_GID={owner_gid}

/bin/mkdir -p "$HELPER_DIR"
/usr/sbin/chown root:wheel "$HELPER_DIR"
/bin/chmod 0755 "$HELPER_DIR"

/bin/launchctl bootout system/{HELPER_LABEL} >/dev/null 2>&1 || true
/bin/launchctl unload -w "$PLIST" >/dev/null 2>&1 || true
/bin/sleep 0.3

/bin/cp -f "$SRC_HELPER" "$HELPER_DIR/prism-tun-helper.new"
/usr/sbin/chown root:wheel "$HELPER_DIR/prism-tun-helper.new"
/bin/chmod 0755 "$HELPER_DIR/prism-tun-helper.new"
/usr/bin/xattr -cr "$HELPER_DIR/prism-tun-helper.new" >/dev/null 2>&1 || true
/usr/bin/codesign --verify "$HELPER_DIR/prism-tun-helper.new" >/dev/null 2>&1 || /usr/bin/codesign --force --sign - "$HELPER_DIR/prism-tun-helper.new" >/dev/null 2>&1 || true
/bin/mv -f "$HELPER_DIR/prism-tun-helper.new" "$HELPER_DIR/prism-tun-helper"

/bin/cp -f "$SRC_SINGBOX" "$HELPER_DIR/prism-core.new"
/usr/sbin/chown root:wheel "$HELPER_DIR/prism-core.new"
/bin/chmod 0755 "$HELPER_DIR/prism-core.new"
/usr/bin/xattr -cr "$HELPER_DIR/prism-core.new" >/dev/null 2>&1 || true
/usr/bin/codesign --verify "$HELPER_DIR/prism-core.new" >/dev/null 2>&1 || /usr/bin/codesign --force --sign - "$HELPER_DIR/prism-core.new" >/dev/null 2>&1 || true
/bin/mv -f "$HELPER_DIR/prism-core.new" "$HELPER_DIR/prism-core"
/bin/rm -f "$HELPER_DIR/sing-box" "$HELPER_DIR/sing-box.new"

TOKEN=$(/usr/bin/od -An -tx1 -N32 /dev/urandom | /usr/bin/tr -d ' \t\r\n')
printf '%s\n' "$TOKEN" > "$HELPER_DIR/auth.token.new"
/usr/sbin/chown "${{OWNER_UID}}:${{OWNER_GID}}" "$HELPER_DIR/auth.token.new"
/bin/chmod 0600 "$HELPER_DIR/auth.token.new"
/bin/mv -f "$HELPER_DIR/auth.token.new" "$HELPER_DIR/auth.token"

/bin/cat > "${{PLIST}}.new" <<'PRISM_PLIST_EOF'
{plist_xml}PRISM_PLIST_EOF
/usr/sbin/chown root:wheel "${{PLIST}}.new"
/bin/chmod 0644 "${{PLIST}}.new"
/bin/mv -f "${{PLIST}}.new" "$PLIST"

/bin/rm -f "$SOCK"
/bin/launchctl enable system/{HELPER_LABEL} >/dev/null 2>&1 || true

BOOT_OK=0
for attempt in 1 2 3; do
  if /bin/launchctl bootstrap system "$PLIST" >/dev/null 2>&1; then
    BOOT_OK=1
    break
  fi
  /bin/sleep 0.4
done
if [ "$BOOT_OK" -ne 1 ]; then
  /bin/launchctl load -w "$PLIST"
fi
/bin/launchctl kickstart -k system/{HELPER_LABEL} >/dev/null 2>&1 || true
"#
    )
}

/// 生成 macOS TUN 特权服务卸载脚本（彻底清理 LaunchDaemon plist、root 副本目录与 Socket）
pub fn build_uninstall_script() -> String {
    let q_dir = shell_quote(HELPER_DIR);
    let q_plist = shell_quote(HELPER_PLIST_PATH);
    let q_sock = shell_quote(HELPER_SOCKET_PATH);

    format!(
        r#"#!/bin/sh
set -eu

HELPER_DIR={q_dir}
PLIST={q_plist}
SOCK={q_sock}

/bin/launchctl bootout system/{HELPER_LABEL} >/dev/null 2>&1 || true
/bin/launchctl unload -w "$PLIST" >/dev/null 2>&1 || true
/bin/rm -f "$PLIST" "$SOCK"
/bin/rm -rf "$HELPER_DIR"
"#
    )
}

/// 计算磁盘文件 SHA-256 十六进制指纹（供校验已安装 root `sing-box` 是否与当前 App 版本一致）
pub fn sha256_file_hex(path: &Path) -> std::io::Result<String> {
    use std::collections::HashMap;
    use std::io::Read as _;
    use std::path::PathBuf as LocalPathBuf;
    use std::sync::{Mutex, OnceLock};
    use std::time::UNIX_EPOCH;

    static HASH_CACHE: OnceLock<Mutex<HashMap<LocalPathBuf, (u64, u128, String)>>> = OnceLock::new();
    let meta = std::fs::metadata(path)?;
    let len = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let cache = HASH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some((c_len, c_mtime, c_hex)) = guard.get(path)
        && *c_len == len
        && *c_mtime == mtime_ns
    {
        return Ok(c_hex.clone());
    }

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    if let Ok(mut guard) = cache.lock() {
        guard.insert(path.to_path_buf(), (len, mtime_ns, out.clone()));
    }
    Ok(out)
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperReadyOutcome {
    /// 用户本身已以 root/sudo 运行
    AlreadyElevated,
    /// 特权 LaunchDaemon 已就绪（0 弹窗复用或首次授权安装完成）
    ReadyViaHelper,
}

#[cfg(target_os = "macos")]
static HELPER_ACTIVE: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "macos")]
static INSTALL_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[cfg(target_os = "macos")]
pub fn set_helper_session_active(active: bool) {
    HELPER_ACTIVE.store(active, Ordering::SeqCst);
}

#[cfg(target_os = "macos")]
pub fn is_helper_session_active() -> bool {
    HELPER_ACTIVE.load(Ordering::SeqCst)
}

#[cfg(target_os = "macos")]
fn read_auth_token() -> Result<String, String> {
    let raw = std::fs::read_to_string(HELPER_TOKEN_PATH)
        .map_err(|e| format!("read helper auth token failed: {e}"))?;
    let tok = raw.trim().to_string();
    if tok.len() < 32 {
        return Err("helper auth token is invalid".into());
    }
    Ok(tok)
}

#[cfg(target_os = "macos")]
fn send_command(req: &str, timeout: Duration) -> Result<String, String> {
    let mut stream = UnixStream::connect(HELPER_SOCKET_PATH)
        .map_err(|e| format!("connect helper socket failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write helper request failed: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("flush helper request failed: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    let n = reader
        .read_line(&mut resp)
        .map_err(|e| format!("read helper response failed: {e}"))?;
    if n == 0 {
        return Err("helper closed connection unexpectedly".into());
    }
    let trimmed = resp.trim().to_string();
    if trimmed.starts_with("ERR ") {
        return Err(trimmed);
    }
    Ok(trimmed)
}

/// 轻量探测已安装的 macOS TUN 助手状态（不弹任何系统密码框）
#[cfg(target_os = "macos")]
pub fn probe_helper_status() -> Result<HelperStatus, String> {
    let token = read_auth_token()?;
    let resp = send_command(&format_status_request(&token), Duration::from_millis(800))?;
    parse_status_response(&resp)
}

/// 查找随 Prism.app 分发的 `prism-tun-helper` 源二进制，缺失时从编译期内嵌字节释放兜底。
/// 返回 `(可用路径, 可选的临时释放路径用于安装结束后自动清理)`。
#[cfg(target_os = "macos")]
fn resolve_or_stage_helper_source(
    bundled_singbox: &Path,
    work_dir: &Path,
) -> Result<(PathBuf, Option<PathBuf>), HelperError> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("prism-tun-helper"));
        }
        if let Ok(canon) = std::fs::canonicalize(&exe)
            && let Some(dir) = canon.parent()
        {
            candidates.push(dir.join("prism-tun-helper"));
        }
    }
    if let Some(dir) = bundled_singbox.parent() {
        candidates.push(dir.join("prism-tun-helper"));
    }
    // 本地开发兜底路径
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    candidates.push(
        manifest_dir
            .join("macos-helper")
            .join("target")
            .join("release")
            .join("prism-tun-helper"),
    );
    candidates.push(
        manifest_dir
            .join("macos-helper")
            .join("target")
            .join("debug")
            .join("prism-tun-helper"),
    );

    if let Some(found) = candidates.into_iter().find(|p| p.is_file()) {
        return Ok((found, None));
    }

    #[cfg(prism_embedded_macos_helper)]
    {
        const EMBEDDED_HELPER: &[u8] = include_bytes!(env!("PRISM_EMBEDDED_MACOS_HELPER"));
        std::fs::create_dir_all(work_dir)
            .map_err(|e| HelperError::OperationFailed(format!("create work_dir failed: {e}")))?;
        let staged = work_dir.join("prism-tun-helper.staged");
        std::fs::write(&staged, EMBEDDED_HELPER).map_err(|e| {
            HelperError::OperationFailed(format!("extract embedded helper failed: {e}"))
        })?;
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755));
        }
        let _ = std::process::Command::new("/usr/bin/xattr")
            .args(["-cr"])
            .arg(&staged)
            .output();
        let _ = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&staged)
            .output();
        tracing::info!(
            "extracted embedded prism-tun-helper ({} bytes) -> {}",
            EMBEDDED_HELPER.len(),
            staged.display()
        );
        return Ok((staged.clone(), Some(staged)));
    }

    #[cfg(not(prism_embedded_macos_helper))]
    let _ = work_dir;

    #[allow(unreachable_code)]
    Err(HelperError::HelperBinaryMissing)
}

/// 确保 macOS TUN 特权助手已安装且版本/内核指纹匹配。
///
/// - 已通过 `sudo` 提权：直接返回 `AlreadyElevated`；
/// - 助手已安装且版本与 `sing-box` SHA-256 匹配：毫秒级返回 `ReadyViaHelper`（零弹窗）；
/// - 首次使用或 `sing-box`/助手升级：弹出一次 macOS 原生密码/触控 ID 授权框完成安装。
#[cfg(target_os = "macos")]
pub fn ensure_helper_ready(
    bundled_singbox: &Path,
    work_dir: &Path,
) -> Result<HelperReadyOutcome, HelperError> {
    ensure_helper_ready_inner(bundled_singbox, work_dir, false)
}

/// 强制重新授权并修复/重装 macOS TUN 特权助手（设置页「修复重装 / 立即授权」入口）
#[cfg(target_os = "macos")]
pub fn install_or_repair_helper(
    bundled_singbox: &Path,
    work_dir: &Path,
) -> Result<HelperReadyOutcome, HelperError> {
    ensure_helper_ready_inner(bundled_singbox, work_dir, true)
}

#[cfg(target_os = "macos")]
fn ensure_helper_ready_inner(
    bundled_singbox: &Path,
    work_dir: &Path,
    force_reinstall: bool,
) -> Result<HelperReadyOutcome, HelperError> {
    if super::has_elevated_privilege() && !force_reinstall {
        return Ok(HelperReadyOutcome::AlreadyElevated);
    }

    let _guard = INSTALL_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let expected_sha = sha256_file_hex(bundled_singbox)
        .map_err(|e| HelperError::OperationFailed(format!("hash bundled sing-box failed: {e}")))?;

    if !force_reinstall
        && let Ok(status) = probe_helper_status()
        && status.is_up_to_date(&expected_sha)
    {
        return Ok(HelperReadyOutcome::ReadyViaHelper);
    }

    let (src_helper, staged_cleanup) = resolve_or_stage_helper_source(bundled_singbox, work_dir)?;
    std::fs::create_dir_all(work_dir)
        .map_err(|e| HelperError::OperationFailed(format!("create work_dir failed: {e}")))?;

    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let script = build_install_script(&src_helper, bundled_singbox, uid, gid);
    let script_path = work_dir.join("install-tun-helper.sh");

    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(&script_path, script.as_bytes()).map_err(|e| {
            HelperError::OperationFailed(format!("write helper install script failed: {e}"))
        })?;
        let _ = std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700));
    }

    // 无论安装成功、取消或报错，退出作用域立即删除临时安装脚本与释放的临时二进制
    struct RemoveFilesOnDrop(Vec<PathBuf>);
    impl Drop for RemoveFilesOnDrop {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    let mut to_clean = vec![script_path.clone()];
    if let Some(staged) = staged_cleanup {
        to_clean.push(staged);
    }
    let _cleanup = RemoveFilesOnDrop(to_clean);

    let prompt = "Prism 需要 macOS 管理员权限以配置一次 TUN 虚拟网卡权限服务（完成后日常启动与切换无需重复输入密码）。";
    tracing::info!(
        "requesting macOS administrator authorization to install/upgrade TUN helper service"
    );

    let output = std::process::Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg("on run argv")
        .arg("-e")
        .arg(
            "do shell script \"/bin/sh \" & quoted form of (item 1 of argv) with prompt (item 2 of argv) with administrator privileges",
        )
        .arg("-e")
        .arg("end run")
        .arg("--")
        .arg(&script_path)
        .arg(prompt)
        .output()
        .map_err(|e| HelperError::OperationFailed(format!("invoke osascript failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if is_osascript_user_cancelled(&stderr) {
            tracing::info!("macOS TUN helper authorization canceled by user");
            return Err(HelperError::UserCancelled);
        }
        return Err(HelperError::OperationFailed(format!(
            "osascript install failed ({}): {}",
            output.status, stderr
        )));
    }

    // 等待 LaunchDaemon 完成冷启动并建立 Unix Socket（最长 5 秒）
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut last_err = String::from("timeout waiting for helper socket");
    while Instant::now() < deadline {
        match probe_helper_status() {
            Ok(status) if status.is_up_to_date(&expected_sha) => {
                tracing::info!(
                    "macOS TUN helper service ready (version={}, sha256={}..)",
                    status.version,
                    &status.singbox_sha256[..status.singbox_sha256.len().min(12)]
                );
                return Ok(HelperReadyOutcome::ReadyViaHelper);
            }
            Ok(status) => {
                last_err = format!(
                    "helper version/hash mismatch after install (got v{} sha={})",
                    status.version, status.singbox_sha256
                );
            }
            Err(e) => {
                last_err = e;
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    Err(HelperError::OperationFailed(format!(
        "helper timeout after install: {last_err}"
    )))
}

/// 经特权助手以 root 权限启动 sing-box（返回 root 内核 PID）
#[cfg(target_os = "macos")]
pub fn start_kernel_via_helper(config_path: &Path, work_dir: &Path) -> anyhow::Result<u32> {
    let token = read_auth_token().map_err(|e| anyhow::anyhow!("{e}"))?;
    let req = format_start_request(&token, std::process::id(), config_path, work_dir);
    let resp = send_command(&req, Duration::from_secs(5)).map_err(|e| anyhow::anyhow!("{e}"))?;
    let pid = parse_started_response(&resp).map_err(|e| anyhow::anyhow!("{e}"))?;
    set_helper_session_active(true);
    Ok(pid)
}

/// 通知特权助手优雅停止当前托管的 root sing-box（SIGTERM → 等待 → SIGKILL）
#[cfg(target_os = "macos")]
pub fn stop_kernel_via_helper() -> anyhow::Result<()> {
    let token = match read_auth_token() {
        Ok(t) => t,
        Err(_) => {
            set_helper_session_active(false);
            return Ok(());
        }
    };
    let res = send_command(&format_stop_request(&token), Duration::from_secs(4));
    set_helper_session_active(false);
    match res {
        Ok(_) => Ok(()),
        Err(e) => Err(anyhow::anyhow!("{e}")),
    }
}

/// 卸载 macOS TUN 特权服务（弹出一次管理员授权，彻底移除 LaunchDaemon 与文件）
#[cfg(target_os = "macos")]
pub fn uninstall_helper(work_dir: &Path) -> Result<(), HelperError> {
    let _guard = INSTALL_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let _ = stop_kernel_via_helper();
    std::fs::create_dir_all(work_dir)
        .map_err(|e| HelperError::OperationFailed(format!("create work_dir failed: {e}")))?;
    let script = build_uninstall_script();
    let script_path = work_dir.join("uninstall-tun-helper.sh");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(&script_path, script.as_bytes()).map_err(|e| {
            HelperError::OperationFailed(format!("write helper uninstall script failed: {e}"))
        })?;
        let _ = std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700));
    }
    struct RemoveOnDrop(PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _cleanup = RemoveOnDrop(script_path.clone());

    let prompt = "Prism 需要 macOS 管理员权限以卸载 TUN 虚拟网卡权限服务并清理系统守护配置。";
    let output = std::process::Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg("on run argv")
        .arg("-e")
        .arg(
            "do shell script \"/bin/sh \" & quoted form of (item 1 of argv) with prompt (item 2 of argv) with administrator privileges",
        )
        .arg("-e")
        .arg("end run")
        .arg("--")
        .arg(&script_path)
        .arg(prompt)
        .output()
        .map_err(|e| HelperError::OperationFailed(format!("invoke osascript failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if is_osascript_user_cancelled(&stderr) {
            return Err(HelperError::UserCancelled);
        }
        return Err(HelperError::OperationFailed(format!(
            "osascript uninstall failed ({}): {}",
            output.status, stderr
        )));
    }
    set_helper_session_active(false);
    Ok(())
}

/// panic hook 兜底停止：同步尽力通知助手回收 root 内核，绝不二次 panic
#[cfg(target_os = "macos")]
pub fn stop_kernel_via_helper_best_effort() {
    if !is_helper_session_active() {
        return;
    }
    let _ = stop_kernel_via_helper();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quote_escapes_spaces_and_single_quotes() {
        assert_eq!(
            shell_quote("/Applications/Prism.app/Contents/MacOS/prism-core"),
            "'/Applications/Prism.app/Contents/MacOS/prism-core'"
        );
        assert_eq!(
            shell_quote("/Users/O'Connor/Application Support/test; rm -rf /"),
            "'/Users/O'\\''Connor/Application Support/test; rm -rf /'"
        );
    }

    #[test]
    fn install_script_contains_atomic_install_and_security_controls() {
        let script = build_install_script(
            Path::new("/Volumes/Prism 1.0/Prism.app/Contents/MacOS/prism-tun-helper"),
            Path::new("/Volumes/Prism 1.0/Prism.app/Contents/MacOS/prism-core"),
            501,
            20,
        );
        assert!(script.contains("SRC_HELPER='/Volumes/Prism 1.0/Prism.app/Contents/MacOS/prism-tun-helper'"));
        assert!(script.contains("OWNER_UID=501"));
        assert!(script.contains("OWNER_GID=20"));
        assert!(script.contains("prism-tun-helper.new"));
        assert!(script.contains("prism-core.new"));
        assert!(script.contains("chmod 0600 \"$HELPER_DIR/auth.token.new\""));
        assert!(script.contains("chown \"${OWNER_UID}:${OWNER_GID}\""));
        assert!(script.contains("xattr -cr"));
        assert!(script.contains("codesign --force --sign -"));
        assert!(script.contains("launchctl bootstrap system \"$PLIST\""));
        assert!(script.contains("<string>com.prism.proxy.helper</string>"));

        let uninstall = build_uninstall_script();
        assert!(uninstall.contains("launchctl bootout system/com.prism.proxy.helper"));
        assert!(uninstall.contains("rm -rf \"$HELPER_DIR\""));
    }

    #[test]
    fn protocol_parse_roundtrips() {
        let status = parse_status_response(
            "OK status version=2 singbox_sha256=abcdef0123456789 running_pid=1234 owner_pid=5678\n",
        )
        .unwrap();
        assert_eq!(status.version, "2");
        assert_eq!(status.singbox_sha256, "abcdef0123456789");
        assert_eq!(status.running_pid, 1234);
        assert_eq!(status.owner_pid, 5678);
        assert!(status.is_up_to_date("ABCDEF0123456789"));
        assert!(!status.is_up_to_date("0000"));

        assert_eq!(parse_started_response("OK started pid=9988\n").unwrap(), 9988);
        assert!(parse_started_response("OK started pid=0\n").is_err());
        assert!(parse_started_response("ERR ESTART boom\n").is_err());
    }

    #[test]
    fn detect_osascript_cancel_variants() {
        assert!(is_osascript_user_cancelled(
            "execution error: User canceled. (-128)"
        ));
        assert!(is_osascript_user_cancelled("execution error: 用户已取消。 (-128)"));
        assert!(!is_osascript_user_cancelled("execution error: permission error (1)"));
    }

    #[test]
    fn format_start_request_encodes_spaces_and_unicode() {
        let req = format_start_request(
            "tok123",
            4321,
            Path::new("/Users/测试/Application Support/kernel/config.json"),
            Path::new("/Users/测试/Application Support/kernel"),
        );
        assert!(req.starts_with("START tok123 4321 "));
        assert!(req.ends_with('\n'));
        // 整行严格 5 个空格分隔段，绝不会因路径空格裂开
        assert_eq!(req.trim_end().split(' ').count(), 5);
    }
}
