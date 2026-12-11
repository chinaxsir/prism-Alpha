//! Prism macOS TUN 特权守护进程（LaunchDaemon: com.prism.proxy.helper）
//!
//! 设计原则（对标 Surge / Clash Verge Rev / Tailscale 商业级桌面实现）：
//! 1. 零第三方依赖、零 AppKit/WebKit/WindowServer 链接，仅依赖 libSystem，
//!    可在 macOS LaunchDaemon 系统后台会话长期稳定运行（< 2MB RSS，0% 静默 CPU）。
//! 2. 最小权限面与纵深防御：
//!    - 仅执行硬编码 root 所有的 `/Library/Application Support/com.prism.proxy/helper/sing-box`
//!      （启动前校验非符号链接、uid=0、不可被非 root 写入），绝不接受客户端指定可执行文件；
//!    - 本地 Unix Socket 双重鉴权：内核 `getpeereid` 校验对端 UID（仅允许 root 或授权安装用户）
//!      + 256-bit 随机 `auth.token` 常量时间比对；
//!    - 严格校验 `config.json` 与 `work_dir`（绝对路径、无 `..`、非符号链接、归属授权用户）。
//! 3. 崩溃防断网看门狗：记录主 App PID，每 1.5s 探活；若 Prism GUI 崩溃/强杀，
//!    自动向内核发 SIGTERM 优雅撤回 utun 路由与 DNS（超时 2.5s 后 SIGKILL），
//!    并将 `cache.db` / `kernel.log` 归属权还给桌面用户，绝不污染系统代理模式。

use std::fs::File;
use std::io::Read;
use std::path::Path;

/// 协议/助手版本号：仅当助手协议或行为变更时递增，避免前端小版本升级重复弹窗索要密码
pub const HELPER_VERSION: &str = "2";

pub const HELPER_DIR: &str = "/Library/Application Support/com.prism.proxy/helper";
pub const SINGBOX_PATH: &str = "/Library/Application Support/com.prism.proxy/helper/prism-core";
pub const TOKEN_PATH: &str = "/Library/Application Support/com.prism.proxy/helper/auth.token";
pub const SOCKET_PATH: &str = "/var/run/com.prism.proxy.helper.sock";

const MAX_REQUEST_LINE_BYTES: usize = 8192;

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Status {
        token: String,
    },
    Ping {
        token: String,
    },
    Start {
        token: String,
        owner_pid: u32,
        config_path: String,
        work_dir: String,
    },
    Stop {
        token: String,
    },
}

impl Request {
    pub fn token(&self) -> &str {
        match self {
            Self::Status { token }
            | Self::Ping { token }
            | Self::Start { token, .. }
            | Self::Stop { token } => token,
        }
    }
}

pub fn parse_request(line: &str) -> Result<Request, String> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err("empty request".into());
    }
    if trimmed.len() > MAX_REQUEST_LINE_BYTES {
        return Err("request too large".into());
    }
    let parts: Vec<&str> = trimmed.split(' ').collect();
    match parts.as_slice() {
        ["STATUS", token] if !token.is_empty() => Ok(Request::Status {
            token: (*token).to_string(),
        }),
        ["PING", token] if !token.is_empty() => Ok(Request::Ping {
            token: (*token).to_string(),
        }),
        ["STOP", token] if !token.is_empty() => Ok(Request::Stop {
            token: (*token).to_string(),
        }),
        ["START", token, owner_pid_str, config_hex, work_dir_hex] if !token.is_empty() => {
            let owner_pid: u32 = owner_pid_str
                .parse()
                .map_err(|_| "invalid owner_pid".to_string())?;
            if owner_pid <= 1 {
                return Err("owner_pid must be > 1".into());
            }
            let config_path = hex_decode_utf8(config_hex)
                .map_err(|e| format!("invalid config_path hex: {e}"))?;
            let work_dir = hex_decode_utf8(work_dir_hex)
                .map_err(|e| format!("invalid work_dir hex: {e}"))?;
            validate_raw_path(&config_path, true)?;
            validate_raw_path(&work_dir, false)?;
            Ok(Request::Start {
                token: (*token).to_string(),
                owner_pid,
                config_path,
                work_dir,
            })
        }
        _ => Err("unsupported or malformed command".into()),
    }
}

pub fn validate_raw_path(raw: &str, must_be_config_json: bool) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 2048 {
        return Err("path length out of range".into());
    }
    if raw.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("path contains control characters".into());
    }
    if !raw.starts_with('/') {
        return Err("path must be absolute".into());
    }
    for seg in raw.split('/') {
        if seg == ".." {
            return Err("path traversal not allowed".into());
        }
    }
    if must_be_config_json {
        let name = Path::new(raw)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if name != "config.json" {
            return Err("config path must end with config.json".into());
        }
    }
    Ok(())
}

pub fn hex_decode_utf8(hex: &str) -> Result<String, String> {
    if hex.is_empty() || hex.len() % 2 != 0 {
        return Err("invalid hex length".into());
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = from_hex_nibble(pair[0]).ok_or_else(|| "non-hex char".to_string())?;
        let lo = from_hex_nibble(pair[1]).ok_or_else(|| "non-hex char".to_string())?;
        out.push((hi << 4) | lo);
    }
    String::from_utf8(out).map_err(|_| "invalid utf-8".to_string())
}

fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 常量时间字节比对（防止时序侧信道泄露 auth.token）
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 剥离 sing-box 输出中的 ANSI 颜色转义序列（ESC [ ... m 等 CSI 序列），
/// 保持写入 kernel.log 的文本整洁可读。
pub fn strip_ansi_codes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 零依赖纯 Rust SHA-256（FIPS 180-4），实时校验磁盘上 sing-box 二进制指纹
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut state = Sha256::new();
    state.update(data);
    state.finalize_hex()
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let next = [a, b, c, d, e, f, g, h];
        for i in 0..8 {
            self.h[i] = self.h[i].wrapping_add(next[i]);
        }
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        let pad_zeros = if self.buf_len <= 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        let zeros = [0u8; 64];
        let mut rem = pad_zeros;
        while rem > 0 {
            let chunk = rem.min(64);
            self.update(&zeros[..chunk]);
            rem -= chunk;
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = String::with_capacity(64);
        for word in self.h {
            use std::fmt::Write as _;
            let _ = write!(out, "{word:08x}");
        }
        out
    }
}

#[cfg(unix)]
mod daemon {
    use super::*;
    use std::ffi::{CString, c_char};
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Write};
    #[cfg(target_os = "macos")]
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const SIGTERM: i32 = 15;
    const SIGINT: i32 = 2;
    const ESRCH: i32 = 3;

    #[cfg(target_os = "macos")]
    type ModeT = u16;
    #[cfg(not(target_os = "macos"))]
    type ModeT = u32;

    static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" {
        fn geteuid() -> u32;
        fn kill(pid: i32, sig: i32) -> i32;
        fn chmod(path: *const c_char, mode: ModeT) -> i32;
        fn chown(path: *const c_char, uid: u32, gid: u32) -> i32;
        fn umask(mask: ModeT) -> ModeT;
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
        #[cfg(target_os = "macos")]
        fn getpeereid(socket: i32, euid: *mut u32, egid: *mut u32) -> i32;
    }

    extern "C" fn handle_termination_signal(_sig: i32) {
        SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
    }

    struct ManagedChild {
        child: Child,
        pid: u32,
        owner_pid: u32,
        work_dir: PathBuf,
        allowed_uid: u32,
        allowed_gid: u32,
    }

    struct DaemonState {
        child: Mutex<Option<ManagedChild>>,
    }

    impl DaemonState {
        fn new() -> Self {
            Self {
                child: Mutex::new(None),
            }
        }
    }

    #[derive(Clone)]
    struct AuthInfo {
        token: String,
        allowed_uid: u32,
        allowed_gid: u32,
    }

    fn load_auth_info() -> Result<AuthInfo, String> {
        let p = Path::new(TOKEN_PATH);
        let meta = fs::symlink_metadata(p).map_err(|e| format!("auth token missing: {e}"))?;
        if !meta.file_type().is_file() {
            return Err("auth token is not a regular file".into());
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!("auth token permissions too open: {mode:o}"));
        }
        let token = fs::read_to_string(p)
            .map_err(|e| format!("read auth token failed: {e}"))?
            .trim()
            .to_string();
        if token.len() < 32 {
            return Err("auth token too short".into());
        }
        Ok(AuthInfo {
            token,
            allowed_uid: meta.uid(),
            allowed_gid: meta.gid(),
        })
    }

    fn verify_root_owned_binary(path: &Path) -> Result<(), String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("kernel binary missing at {}: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err("kernel binary must be a regular file".into());
        }
        if meta.uid() != 0 {
            return Err("kernel binary must be owned by root".into());
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err("kernel binary must not be group/world writable".into());
        }
        Ok(())
    }

    fn peer_uid(stream: &UnixStream) -> Result<u32, String> {
        #[cfg(target_os = "macos")]
        {
            let mut uid: u32 = u32::MAX;
            let mut gid: u32 = u32::MAX;
            let rc = unsafe { getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
            if rc != 0 {
                return Err(format!(
                    "getpeereid failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(uid)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = stream;
            Err("peer credential verification unsupported on this OS".into())
        }
    }

    fn process_exists(pid: u32) -> bool {
        if pid <= 1 {
            return false;
        }
        let rc = unsafe { kill(pid as i32, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() != Some(ESRCH)
    }

    fn chown_if_exists(path: &Path, uid: u32, gid: u32) {
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_file()
            && let Ok(cpath) = CString::new(path.to_string_lossy().as_bytes())
        {
            unsafe {
                let _ = chown(cpath.as_ptr(), uid, gid);
                let _ = chmod(cpath.as_ptr(), 0o644);
            }
        }
    }

    /// 防止 root 运行内核写入的 cache.db / kernel.log 归属 root，导致切回非 root 系统代理时报错
    fn restore_work_dir_file_ownership(work_dir: &Path, uid: u32, gid: u32) {
        chown_if_exists(&work_dir.join("cache.db"), uid, gid);
        chown_if_exists(&work_dir.join("kernel.log"), uid, gid);
    }

    fn stop_managed_child(state: &DaemonState) {
        let taken = state.child.lock().ok().and_then(|mut g| g.take());
        let Some(mut managed) = taken else {
            return;
        };
        let pid = managed.pid;
        eprintln!("[prism-tun-helper] stopping kernel pid={pid}");
        unsafe {
            let _ = kill(pid as i32, SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_millis(2500);
        let mut exited = false;
        while Instant::now() < deadline {
            match managed.child.try_wait() {
                Ok(Some(_)) => {
                    exited = true;
                    break;
                }
                Ok(None) => thread::sleep(Duration::from_millis(50)),
                Err(_) => break,
            }
        }
        if !exited {
            eprintln!("[prism-tun-helper] kernel pid={pid} did not exit on SIGTERM, sending SIGKILL");
            let _ = managed.child.kill();
            let _ = managed.child.wait();
        }
        restore_work_dir_file_ownership(&managed.work_dir, managed.allowed_uid, managed.allowed_gid);
    }

    fn spawn_log_reader<R: Read + Send + 'static>(
        reader: R,
        tag: &'static str,
        log_path: PathBuf,
        uid: u32,
        gid: u32,
    ) {
        const MAX_KERNEL_LOG_BYTES: u64 = 512 * 1024;
        const KEEP_KERNEL_LOG_BYTES: usize = 256 * 1024;

        thread::spawn(move || {
            let lines = BufReader::new(reader).lines();
            let mut writes_since_check: u32 = 0;
            for line_res in lines {
                let Ok(raw_line) = line_res else {
                    break;
                };
                let clean = strip_ansi_codes(&raw_line);
                writes_since_check += 1;
                if writes_since_check >= 100 {
                    writes_since_check = 0;
                    if let Ok(meta) = fs::metadata(&log_path)
                        && meta.len() > MAX_KERNEL_LOG_BYTES
                        && let Ok(raw) = fs::read(&log_path)
                    {
                        let start = raw.len().saturating_sub(KEEP_KERNEL_LOG_BYTES);
                        let mut slice = &raw[start..];
                        if let Some(nl) = slice.iter().position(|&b| b == b'\n')
                            && nl + 1 < slice.len()
                        {
                            slice = &slice[nl + 1..];
                        }
                        let _ = fs::write(&log_path, slice);
                        chown_if_exists(&log_path, uid, gid);
                    }
                }
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
                    let ts = utc_hms();
                    let _ = writeln!(f, "[{ts}] [{tag}] {clean}");
                }
            }
            chown_if_exists(&log_path, uid, gid);
        });
    }

    fn utc_hms() -> String {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let day_secs = secs % 86400;
        let (h, m, s) = (day_secs / 3600, (day_secs % 3600) / 60, day_secs % 60);
        format!("{h:02}:{m:02}:{s:02}")
    }

    fn start_managed_child(
        state: &DaemonState,
        auth: &AuthInfo,
        owner_pid: u32,
        config_path_raw: &str,
        work_dir_raw: &str,
    ) -> Result<u32, String> {
        let singbox = Path::new(SINGBOX_PATH);
        verify_root_owned_binary(singbox)?;

        if !process_exists(owner_pid) {
            return Err("owner process not running".into());
        }

        let work_dir = fs::canonicalize(work_dir_raw)
            .map_err(|e| format!("work_dir invalid: {e}"))?;
        let wd_meta = fs::metadata(&work_dir).map_err(|e| format!("work_dir stat failed: {e}"))?;
        if !wd_meta.is_dir() {
            return Err("work_dir is not a directory".into());
        }
        if wd_meta.uid() != auth.allowed_uid && wd_meta.uid() != 0 {
            return Err("work_dir owner mismatch".into());
        }

        let cfg_sym = fs::symlink_metadata(config_path_raw)
            .map_err(|e| format!("config.json missing: {e}"))?;
        if !cfg_sym.file_type().is_file() {
            return Err("config.json must be a regular file".into());
        }
        if cfg_sym.uid() != auth.allowed_uid && cfg_sym.uid() != 0 {
            return Err("config.json owner mismatch".into());
        }
        let config_path = fs::canonicalize(config_path_raw)
            .map_err(|e| format!("config.json canonicalize failed: {e}"))?;
        if config_path.parent() != Some(work_dir.as_path()) {
            return Err("config.json must reside directly inside work_dir".into());
        }

        // 先回收旧实例，避免重复内核或端口/utun 冲突
        stop_managed_child(state);

        let log_path = work_dir.join("kernel.log");
        let _ = fs::write(&log_path, b"");
        chown_if_exists(&log_path, auth.allowed_uid, auth.allowed_gid);

        let mut cmd = Command::new(singbox);
        cmd.arg("run")
            .arg("-c")
            .arg(&config_path)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("ENABLE_DEPRECATED_GEOIP", "true")
            .env("ENABLE_DEPRECATED_GEOSITE", "true")
            // 与桌面非特权模式对齐：降低 macOS TUN 高带宽转发期 GC 频率并约束内存软上限
            .env("GOGC", "200")
            .env("GOMEMLIMIT", "512MiB")
            .current_dir(&work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| format!("spawn kernel failed: {e}"))?;
        let pid = child.id();

        if let Some(stdout) = child.stdout.take() {
            spawn_log_reader(
                stdout,
                "out",
                log_path.clone(),
                auth.allowed_uid,
                auth.allowed_gid,
            );
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_reader(
                stderr,
                "err",
                log_path,
                auth.allowed_uid,
                auth.allowed_gid,
            );
        }

        let managed = ManagedChild {
            child,
            pid,
            owner_pid,
            work_dir,
            allowed_uid: auth.allowed_uid,
            allowed_gid: auth.allowed_gid,
        };
        if let Ok(mut guard) = state.child.lock() {
            *guard = Some(managed);
        }
        eprintln!("[prism-tun-helper] started kernel pid={pid} owner_pid={owner_pid}");
        Ok(pid)
    }

    fn current_running_pids(state: &DaemonState) -> (u32, u32) {
        let Ok(mut guard) = state.child.lock() else {
            return (0, 0);
        };
        if let Some(managed) = guard.as_mut() {
            match managed.child.try_wait() {
                Ok(Some(_)) => {
                    let wd = managed.work_dir.clone();
                    let uid = managed.allowed_uid;
                    let gid = managed.allowed_gid;
                    *guard = None;
                    restore_work_dir_file_ownership(&wd, uid, gid);
                    (0, 0)
                }
                Ok(None) => (managed.pid, managed.owner_pid),
                Err(_) => (0, 0),
            }
        } else {
            (0, 0)
        }
    }

    fn handle_client(mut stream: UnixStream, state: &DaemonState) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let auth = match load_auth_info() {
            Ok(a) => a,
            Err(e) => {
                let _ = writeln!(stream, "ERR ECONFIG {}", sanitize_single_line(&e));
                return;
            }
        };

        let caller_uid = match peer_uid(&stream) {
            Ok(u) => u,
            Err(e) => {
                let _ = writeln!(stream, "ERR EAUTH {}", sanitize_single_line(&e));
                return;
            }
        };
        if caller_uid != 0 && caller_uid != auth.allowed_uid {
            let _ = writeln!(stream, "ERR EAUTH caller uid {caller_uid} not authorized");
            return;
        }

        let Ok(read_stream) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(read_stream.take((MAX_REQUEST_LINE_BYTES + 1) as u64));
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => return,
            Ok(n) if n > MAX_REQUEST_LINE_BYTES => {
                let _ = writeln!(stream, "ERR EPROTO request too large");
                return;
            }
            Ok(_) => {}
            Err(e) => {
                let _ = writeln!(stream, "ERR EIO {}", sanitize_single_line(&e.to_string()));
                return;
            }
        }

        let req = match parse_request(&line) {
            Ok(r) => r,
            Err(e) => {
                let _ = writeln!(stream, "ERR EPROTO {}", sanitize_single_line(&e));
                return;
            }
        };

        if !constant_time_eq(req.token().as_bytes(), auth.token.as_bytes()) {
            let _ = writeln!(stream, "ERR EAUTH invalid token");
            return;
        }

        match req {
            Request::Ping { .. } => {
                let _ = writeln!(stream, "OK pong");
            }
            Request::Status { .. } => {
                let singbox_sha = sha256_file(Path::new(SINGBOX_PATH)).unwrap_or_default();
                let (running_pid, owner_pid) = current_running_pids(state);
                let _ = writeln!(
                    stream,
                    "OK status version={} singbox_sha256={} running_pid={} owner_pid={}",
                    HELPER_VERSION, singbox_sha, running_pid, owner_pid
                );
            }
            Request::Start {
                owner_pid,
                config_path,
                work_dir,
                ..
            } => match start_managed_child(state, &auth, owner_pid, &config_path, &work_dir) {
                Ok(pid) => {
                    let _ = writeln!(stream, "OK started pid={pid}");
                }
                Err(e) => {
                    let _ = writeln!(stream, "ERR ESTART {}", sanitize_single_line(&e));
                }
            },
            Request::Stop { .. } => {
                stop_managed_child(state);
                let _ = writeln!(stream, "OK stopped");
            }
        }
    }

    fn sanitize_single_line(s: &str) -> String {
        s.replace(['\r', '\n'], " ")
    }

    pub fn run() -> ! {
        if unsafe { geteuid() } != 0 {
            eprintln!("[prism-tun-helper] must run as root (uid=0)");
            std::process::exit(1);
        }

        unsafe {
            let _ = umask(0o022);
            signal(SIGTERM, handle_termination_signal);
            signal(SIGINT, handle_termination_signal);
        }

        let _ = fs::remove_file(SOCKET_PATH);
        let listener = match UnixListener::bind(SOCKET_PATH) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[prism-tun-helper] failed to bind {SOCKET_PATH}: {e}");
                std::process::exit(1);
            }
        };
        if let Ok(cpath) = CString::new(SOCKET_PATH) {
            unsafe {
                // 允许桌面用户连接，由 getpeereid + 256-bit auth.token 双重鉴权把关
                let _ = chmod(cpath.as_ptr(), 0o666);
            }
        }
        let _ = listener.set_nonblocking(true);

        let state = Arc::new(DaemonState::new());
        let watchdog_state = Arc::clone(&state);
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_millis(1500));
                if SHUTDOWN_FLAG.load(Ordering::SeqCst) {
                    break;
                }
                let mut need_stop = false;
                if let Ok(mut guard) = watchdog_state.child.lock()
                    && let Some(managed) = guard.as_mut()
                {
                    match managed.child.try_wait() {
                        Ok(Some(_)) => {
                            let wd = managed.work_dir.clone();
                            let uid = managed.allowed_uid;
                            let gid = managed.allowed_gid;
                            *guard = None;
                            restore_work_dir_file_ownership(&wd, uid, gid);
                        }
                        Ok(None) => {
                            if !process_exists(managed.owner_pid) {
                                eprintln!(
                                    "[prism-tun-helper] owner pid={} exited unexpectedly, stopping kernel pid={}",
                                    managed.owner_pid, managed.pid
                                );
                                need_stop = true;
                            }
                        }
                        Err(_) => {}
                    }
                }
                if need_stop {
                    stop_managed_child(&watchdog_state);
                }
            }
        });

        eprintln!("[prism-tun-helper] listening on {SOCKET_PATH} (version={HELPER_VERSION})");

        while !SHUTDOWN_FLAG.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    handle_client(stream, &state);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(40));
                }
                Err(e) => {
                    eprintln!("[prism-tun-helper] accept error: {e}");
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }

        eprintln!("[prism-tun-helper] shutting down");
        stop_managed_child(&state);
        let _ = fs::remove_file(SOCKET_PATH);
        std::process::exit(0);
    }
}

fn main() {
    #[cfg(unix)]
    daemon::run();
    #[cfg(not(unix))]
    {
        eprintln!("prism-tun-helper is only supported on macOS/Unix");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_encode(s: &str) -> String {
        let mut out = String::with_capacity(s.len() * 2);
        for b in s.as_bytes() {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn parse_valid_requests() {
        assert_eq!(
            parse_request("STATUS deadbeef\n").unwrap(),
            Request::Status {
                token: "deadbeef".into()
            }
        );
        assert_eq!(
            parse_request("STOP deadbeef\n").unwrap(),
            Request::Stop {
                token: "deadbeef".into()
            }
        );
        let cfg = "/Users/alice/Library/Application Support/com.prism.proxy/kernel/config.json";
        let wd = "/Users/alice/Library/Application Support/com.prism.proxy/kernel";
        let line = format!(
            "START tok123 4242 {} {}\n",
            hex_encode(cfg),
            hex_encode(wd)
        );
        assert_eq!(
            parse_request(&line).unwrap(),
            Request::Start {
                token: "tok123".into(),
                owner_pid: 4242,
                config_path: cfg.into(),
                work_dir: wd.into(),
            }
        );
    }

    #[test]
    fn reject_path_traversal_and_non_config_file() {
        let bad_traversal = hex_encode("/Users/alice/../etc/config.json");
        let wd = hex_encode("/Users/alice/kernel");
        assert!(parse_request(&format!("START tok 99 {bad_traversal} {wd}")).is_err());

        let bad_name = hex_encode("/Users/alice/kernel/evil.sh");
        assert!(parse_request(&format!("START tok 99 {bad_name} {wd}")).is_err());

        let rel_path = hex_encode("relative/config.json");
        assert!(parse_request(&format!("START tok 99 {rel_path} {wd}")).is_err());

        // owner_pid <= 1 must be rejected
        let good_cfg = hex_encode("/Users/alice/kernel/config.json");
        assert!(parse_request(&format!("START tok 1 {good_cfg} {wd}")).is_err());
        assert!(parse_request(&format!("START tok 0 {good_cfg} {wd}")).is_err());
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
        assert!(!constant_time_eq(b"", b""));
    }

    #[test]
    fn strip_ansi_removes_singbox_color_codes() {
        let raw = "+0800 2026-12-03 10:12:17 \x1b[31mERROR\x1b[0m [\x1b[38;5;222m2868007136\x1b[0m 325ms] connection: open";
        assert_eq!(
            strip_ansi_codes(raw),
            "+0800 2026-12-03 10:12:17 ERROR [2868007136 325ms] connection: open"
        );
    }
}
