//! Go Lan —— 家庭局域网隧穿（回家网络，Pro 专属）
//!
//! 三种配置模式：
//! 1. Manual WireGuard：直接填写家庭 WG 服务器的私钥/对端公钥等；
//! 2. Manual 分享链接：粘贴家庭节点分享链接（vless/vmess/ss/trojan/hy2/tuic 等）；
//! 3. Managed（远端拉取）：设备上报 device_code，由授权服务器下发回家节点。
//!
//! 【APP68】出站 tag 命名铁律：`go-lan-{隧道名}`，与用户在界面上看到的
//! 隧道名字 100% 一致（中文按汉语拼音转写、ASCII 一律小写），例如
//! 「Nidec」→ `go-lan-nidec`、「Home」→ `go-lan-home`、「家里」→ `go-lan-jiali`，
//! 无论启用多少路隧道都遵循同一规则，便于用户与开发者一一对应。
//!
//! 生成的 `go-lan-*` 出站会在 config_builder 中合成最高优先级路由规则：
//! - `lan_domains`（域名后缀）→ 第一个启用隧道的 tag
//! - `lan_cidrs`（网段）→ 对应档案的 tag
//! 规则必须位于 `geosite: private` 与 `ip_is_private: true -> direct` 之前，
//! 否则会被内置"私网直连"规则抢先命中。
//! iOS 端 PacketTunnelProvider 会做"智能同网段防环回"：本机 Wi-Fi IP 落在
//! lan_cidrs 内时自动把这些规则的出站改为直连。

use base64::{Engine as _, engine::general_purpose::STANDARD};
use pinyin::ToPinyin;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tauri::AppHandle;
use tauri::Manager;

use crate::core::config_builder::{ClashNode, node_to_outbound};
use crate::core::license;
use crate::core::state::AppState;
use crate::core::uri_parser;

/// 【APP68】Go Lan 隧道出站 tag 前缀（铁律：`go-lan-{隧道名}`）。
pub const GO_LAN_TAG_PREFIX: &str = "go-lan-";
/// 隧道名完全不可转写时的兜底片段（`go-lan-home`）。
pub const GO_LAN_TAG_FALLBACK_SLUG: &str = "home";
/// 兜底 tag（历史实现固定使用该值，仅在隧道名不可转写时启用）。
pub const GO_LAN_TAG: &str = "go-lan-home";
pub const GO_LAN_DNS_TAG: &str = "dns-home";

fn default_mode() -> String {
    "manual".into()
}

fn default_managed_server() -> String {
    crate::obf!("https://prism.sarl")
}

fn default_mtu() -> u32 {
    1420
}

/// 【APP30 任务2 / APP48 任务1.2】go-lan-home 运行时隧道 MTU = 1380
/// （不修改用户保存的 `settings.go_lan.wg_config.mtu`，前端仍显示导入值；
/// 仅写入内核 JSON）。
/// 1280（MSS 1240）虽然兼容性最好，但内网 SMB/WebDAV/飞牛影视大流量下
/// 每 1240 字节就切一次包，实测吞吐被锁在 500–600KB/s；1380 → MSS 1340，
/// 扣除 60 字节 WG 头后仍低于 PPPoE(1492) / 蜂窝典型 MTU(1420/1500)，
/// 内网大包一次通过，兼容性与吞吐兼顾。
pub const GO_LAN_RUNTIME_MTU: u32 = 1380;

/// 历史常量：用户配置 MTU 的展示默认值（不再直接写入内核 JSON）
pub const GO_LAN_MTU_FLOOR: u32 = 1280;

/// 历史常量：用户配置 MTU 的展示默认值（对齐家庭 WG 服务端 1420）
pub const GO_LAN_MTU_DEFAULT: u32 = 1420;

// ---------------------------------------------------------------- 数据模型

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct WgManualConfig {
    /// 家庭 WG 服务器地址（公网 DDNS/IP）
    pub server: String,
    pub server_port: u16,
    /// 本端私钥
    pub private_key: String,
    /// 服务器对端公钥
    pub peer_public_key: String,
    #[serde(default)]
    pub pre_shared_key: Option<String>,
    /// 隧道内地址，如 10.0.0.2/32
    pub local_ip: String,
    #[serde(default = "default_mtu")]
    pub mtu: u32,
}

/// 无公网内网穿透配置（单档案独立保存，与手动 WG 严格隔离）。
/// 支持 5 级自适应选路：同局域网直连 → 公网直连 → IPv6 P2P → STUN/UDP 打洞 → VPS UDP/TLS 1.3 加密盲中继。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GoLanP2pConfig {
    /// 服务端分配的会话 ID（16 位 hex = 8 字节）
    #[serde(default)]
    pub session_id: String,
    /// 本机为该档案独立生成的 Curve25519 私钥（Base64 44 位，永不离开本机）
    #[serde(default)]
    pub client_private_key: String,
    /// 对应的 Curve25519 公钥（同步给内网 Agent 授权本机 peer）
    #[serde(default)]
    pub client_public_key: String,
    /// 服务端分配的客户端 WireGuard 隧道虚拟地址（如 100.118.x.y/32）
    #[serde(default)]
    pub client_wg_address: String,
    /// 内网 Agent 的 WireGuard 公钥
    #[serde(default)]
    pub gateway_wg_pubkey: String,
    /// 情况 2：可选公网直连地址（host:port，有公网/DDNS 时优先直连）
    #[serde(default)]
    pub gateway_direct: String,
    /// 情况 3：内网 Agent 公网 IPv6 候选地址列表
    #[serde(default)]
    pub gateway_ipv6_addrs: Vec<String>,
    /// 情况 4：内网 Agent STUN 映射公网 IPv4:Port
    #[serde(default)]
    pub gateway_stun_addr: String,
    /// STUN / UDP 中继服务器（如 ptp.prism.sarl:34780）
    #[serde(default)]
    pub relay_udp_server: String,
    /// TCP TLS 1.3 中继服务器（如 ptp.prism.sarl:34781）
    #[serde(default)]
    pub relay_tcp_server: String,
    /// 中继服务器冗余 IP（防 DNS 抖动）
    #[serde(default)]
    pub relay_ip: String,
    /// 签名 STUN 探测票据（Base64URL 44 字节）
    #[serde(default)]
    pub stun_ticket: String,
    /// 签名客户端中继绑定票据（Base64URL 37 字节）
    #[serde(default)]
    pub relay_bind_ticket: String,
    /// 票据过期时间戳（Unix 秒）
    #[serde(default)]
    pub ticket_expires_at: i64,
    /// 传输策略：auto（默认智能选路）| p2p_only（仅直连/P2P，0 中继流量）| relay_only（直接加密中继）
    #[serde(default)]
    pub transport_policy: String,
    /// 最近同步到的本月已用中继字节数
    #[serde(default)]
    pub relay_used_bytes: u64,
    /// 最近同步到的本月单户中继配额字节数
    #[serde(default)]
    pub relay_quota_bytes: u64,
    /// 当前生效中继限速（Mbps）
    #[serde(default)]
    pub effective_rate_mbps: f64,
    /// 内网 Agent 当前是否在线
    #[serde(default)]
    pub gateway_online: bool,
    /// 最近一次成功同步时间戳（Unix 秒）
    #[serde(default)]
    pub last_synced_at: i64,
}

impl GoLanP2pConfig {
    /// 是否具备启动无公网穿透桥接所需的最小完整参数
    pub fn is_usable(&self) -> bool {
        let has_keys = normalize_wg_key(&self.client_private_key).is_some()
            && normalize_wg_key(&self.gateway_wg_pubkey).is_some();
        let has_sid = crate::core::go_lan_p2p::decode_session_id(&self.session_id).is_some();
        let has_ep = !self.gateway_direct.trim().is_empty()
            || !self.gateway_ipv6_addrs.is_empty()
            || !self.gateway_stun_addr.trim().is_empty()
            || !self.relay_udp_server.trim().is_empty()
            || !self.relay_tcp_server.trim().is_empty();
        has_keys && has_sid && has_ep
    }
}

/// 【APP40 任务2】单路内网档案（家里 / 公司 / 工作室……）。
/// 每个 `enabled == true` 的档案在内核中生成独立的 `go-lan-{tag}` 出站。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoLanProfile {
    /// 唯一标识，如 "home" / "office" / "studio"
    #[serde(default)]
    pub id: String,
    /// 档案名称（展示用）
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    /// 本机连上该内网对应的局域网 Wi-Fi（物理 IP 落在 lan_cidrs 内）时，
    /// 自动跳过该网段的 WireGuard 隧道，直接走本地局域网。
    /// 【APP45 任务1.1】默认关闭：常见回家网段（192.168.10.0/24 等）极易与
    /// 外部 Wi-Fi 网段重合，默认开启会把回家隧道误判为本地直连（0ms/1ms 假象）。
    #[serde(default)]
    pub bypass_on_local_lan: bool,
    /// 可选：显式指定的 Wi-Fi SSID（留空则按 lan_cidrs 同网段智能匹配）
    #[serde(default)]
    pub local_wifi_ssid: String,
    #[serde(default)]
    pub lan_cidrs: Vec<String>,
    #[serde(default)]
    pub wg_config: Option<WgManualConfig>,
    #[serde(default)]
    pub node_uri: String,
    /// 该档案保存的内网检测目标（如 "192.168.10.253:8001"）
    #[serde(default)]
    pub probe_target: String,
    /// 单档案独立模式（"manual" | "managed"）；缺省 None 表示兼容旧版 JSON，
    /// 新建空白档案显式写入 Some("manual")，严禁继承其他档案的 mode / managed 参数。
    #[serde(default)]
    pub mode: Option<String>,
    /// 单档案独立的托管服务器地址（Managed / 无公网穿透模式）
    #[serde(default)]
    pub managed_server: String,
    /// 单档案独立的设备识别码（Managed / 无公网穿透模式）
    #[serde(default)]
    pub device_code: String,
    /// 单档案独立的托管缓存出站（情况 2：公网直连出站缓存，杜绝跨档案串染）
    #[serde(default)]
    pub cached_outbound: Option<Value>,
    /// 单档案独立的无公网 P2P / 加密中继配置（情况 3/4/5）
    #[serde(default)]
    pub p2p_config: Option<GoLanP2pConfig>,
}

impl Default for GoLanProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: false,
            bypass_on_local_lan: false,
            local_wifi_ssid: String::new(),
            lan_cidrs: Vec::new(),
            wg_config: None,
            node_uri: String::new(),
            probe_target: String::new(),
            mode: None,
            managed_server: String::new(),
            device_code: String::new(),
            cached_outbound: None,
            p2p_config: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoLanSettings {
    #[serde(default)]
    pub enabled: bool,
    /// 顶层 On-Demand 开关（旧版兼容；新档案以 profile.bypass_on_local_lan 为准）
    /// 【APP45 任务1.1】默认关闭，理由同 GoLanProfile.bypass_on_local_lan。
    #[serde(default)]
    pub bypass_on_local_lan: bool,
    /// 多路内网档案（APP40）。为空时由 normalize_go_lan_settings 从旧字段迁移。
    #[serde(default)]
    pub profiles: Vec<GoLanProfile>,
    /// 当前前端正在查看的档案 id（仅 UI 状态）
    #[serde(default)]
    pub active_profile_id: String,
    /// manual | managed
    #[serde(default = "default_mode")]
    pub mode: String,
    /// 手动模式：回家节点分享链接
    #[serde(default)]
    pub node_uri: String,
    /// 手动模式：WireGuard 完整参数
    #[serde(default)]
    pub wg_config: Option<WgManualConfig>,
    /// 需要回家路由的网段（如 192.168.1.0/24）
    #[serde(default)]
    pub lan_cidrs: Vec<String>,
    /// 家庭局域网 DNS（如 192.168.1.1），可选
    #[serde(default)]
    pub lan_dns: Option<String>,
    /// 内网域名后缀（如 nas.home），可选
    #[serde(default)]
    pub lan_domains: Vec<String>,
    /// Managed 模式：授权服务器地址
    #[serde(default = "default_managed_server")]
    pub managed_server: String,
    /// Managed 模式：设备识别码
    #[serde(default)]
    pub device_code: String,
    /// Managed 模式：缓存的出站配置（加密缓存见 CHANGELOG；Alpha 明文存储）
    #[serde(default)]
    pub cached_managed_outbound: Option<Value>,
    /// Managed 模式：家庭节点名称（展示用）
    #[serde(default)]
    pub home_name: Option<String>,
}

impl Default for GoLanSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            bypass_on_local_lan: false,
            profiles: Vec::new(),
            active_profile_id: String::new(),
            mode: default_mode(),
            node_uri: String::new(),
            wg_config: None,
            lan_cidrs: Vec::new(),
            lan_dns: None,
            lan_domains: Vec::new(),
            managed_server: default_managed_server(),
            device_code: String::new(),
            cached_managed_outbound: None,
            home_name: None,
        }
    }
}

impl GoLanSettings {
    pub fn is_empty(&self) -> bool {
        self.node_uri.is_empty()
            && self.wg_config.is_none()
            && self.cached_managed_outbound.is_none()
            && self.lan_cidrs.is_empty()
            && self.lan_domains.is_empty()
            && self.profiles.iter().all(|p| p.is_empty())
    }

    /// 当前所有「启用」的档案（保持声明顺序）。
    pub fn enabled_profiles(&self) -> Vec<(String, GoLanProfile)> {
        enabled_profiles(self)
    }
}

impl GoLanProfile {
    pub fn is_empty(&self) -> bool {
        let wg_empty = self
            .wg_config
            .as_ref()
            .map(|wg| {
                wg.server.trim().is_empty()
                    && wg.private_key.trim().is_empty()
                    && wg.peer_public_key.trim().is_empty()
                    && wg.local_ip.trim().is_empty()
            })
            .unwrap_or(true);
        self.node_uri.trim().is_empty()
            && wg_empty
            && self.lan_cidrs.is_empty()
            && self.device_code.trim().is_empty()
            && self.cached_outbound.is_none()
            && self.p2p_config.is_none()
    }

    /// 单路档案是否配置完整（与前端 isGoLanConfigured 对齐）。
    pub fn is_configured(&self, fallback_mode: &str, fallback_device_code: &str) -> bool {
        let effective_mode = self.mode.as_deref().unwrap_or(fallback_mode);
        if effective_mode == "managed" {
            let code = if !self.device_code.trim().is_empty() {
                self.device_code.trim()
            } else if self.mode.is_none() {
                fallback_device_code.trim()
            } else {
                ""
            };
            let has_p2p = self.p2p_config.as_ref().is_some_and(|p| p.is_usable());
            return (!code.is_empty() || has_p2p) && !self.lan_cidrs.is_empty();
        }
        let has_cidrs = !self.lan_cidrs.is_empty();
        let has_uri = !self.node_uri.trim().is_empty();
        let has_wg = self
            .wg_config
            .as_ref()
            .map(|wg| {
                !wg.server.trim().is_empty()
                    && !wg.private_key.trim().is_empty()
                    && !wg.peer_public_key.trim().is_empty()
            })
            .unwrap_or(false);
        has_cidrs && (has_uri || has_wg)
    }
}

/// 【APP52 任务3】标准 WireGuard 配置完整性校验：
/// - endpoint host 非空（域名或 IPv4）+ 端口非 0；
/// - local_address 必须是合法 IPv4 CIDR（如 10.0.0.2/32）；
/// - private_key / peer_public_key Base64 解码后必须为 32 字节；
/// - 可选 pre_shared_key 若非空，解码后也必须为 32 字节；
/// - lan_cidrs 至少包含一个合法 IPv4 网段。
/// 任一不满足即视为非标准配置：绝不进入隧道、绝不重启内核。
pub fn is_valid_standard_wg_config(profile: &GoLanProfile) -> bool {
    let Some(wg) = profile.wg_config.as_ref() else {
        return false;
    };
    if wg.server.trim().is_empty() || wg.server_port == 0 {
        return false;
    }
    if !is_valid_ipv4_cidr(&wg.local_ip) {
        return false;
    }
    if !is_base64_key_32(&wg.private_key) || !is_base64_key_32(&wg.peer_public_key) {
        return false;
    }
    if let Some(psk) = wg.pre_shared_key.as_deref()
        && !psk.trim().is_empty()
        && !is_base64_key_32(psk)
    {
        return false;
    }
    profile.lan_cidrs.iter().any(|c| is_valid_ipv4_cidr(c))
}

/// 合法 IPv4 地址（四段 0-255）
fn is_valid_ipv4(s: &str) -> bool {
    s.trim().parse::<std::net::Ipv4Addr>().is_ok()
}

/// 合法 IPv4 CIDR（base 必须是 IPv4，prefix 0..=32）
fn is_valid_ipv4_cidr(s: &str) -> bool {
    let s = s.trim();
    let Some((base, prefix)) = s.split_once('/') else {
        return false;
    };
    if !is_valid_ipv4(base) {
        return false;
    }
    prefix.parse::<u8>().map(|p| p <= 32).unwrap_or(false)
}

/// Base64 解码后是否正好 32 字节（WireGuard 密钥标准长度）
fn is_base64_key_32(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() {
        return false;
    }
    STANDARD
        .decode(s)
        .map(|bytes| bytes.len() == 32)
        .unwrap_or(false)
}

/// 【APP52 任务3】「有效启用隧道」快照：仅包含 enabled 且配置真正可用的档案。
/// 保存前后快照相等 → 本次保存不改变实际隧道结构，只写 settings.json，
/// 严禁 vpn_reload / 内核重启。
pub fn valid_enabled_tunnel_snapshot(settings: &GoLanSettings) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let top_enabled = settings.enabled;
    for (idx, (tag, p)) in enabled_profiles(settings).into_iter().enumerate() {
        if !p.enabled {
            continue;
        }
        let effective_mode = p.mode.as_deref().unwrap_or(settings.mode.as_str());
        let has_uri = !p.node_uri.trim().is_empty();
        let has_valid_wg = is_valid_standard_wg_config(&p);
        let has_valid_p2p = effective_mode == "managed"
            && p.p2p_config.as_ref().is_some_and(|c| c.is_usable())
            && !p.lan_cidrs.is_empty();
        let has_cached_managed = effective_mode == "managed"
            && (p.cached_outbound.is_some()
                || (idx == 0 && settings.cached_managed_outbound.is_some()))
            && !p.lan_cidrs.is_empty();
        if !has_uri && !has_valid_wg && !has_valid_p2p && !has_cached_managed {
            continue;
        }
        let wg = p
            .wg_config
            .as_ref()
            .map(|w| {
                format!(
                    "{}:{}|{}|{}|{}|{}|{}",
                    w.server,
                    w.server_port,
                    w.local_ip,
                    w.private_key,
                    w.peer_public_key,
                    w.pre_shared_key.clone().unwrap_or_default(),
                    w.mtu
                )
            })
            .unwrap_or_default();
        let managed_sig = if has_valid_p2p {
            p.p2p_config
                .as_ref()
                .map(|c| {
                    format!(
                        "p2p|{}|{}|{}|{}|{}|{}|{}",
                        p.device_code.trim(),
                        c.session_id,
                        c.gateway_wg_pubkey,
                        c.client_wg_address,
                        c.gateway_direct,
                        c.relay_udp_server,
                        crate::core::go_lan_p2p::normalize_transport_policy(&c.transport_policy)
                    )
                })
                .unwrap_or_default()
        } else if has_cached_managed {
            format!(
                "managed|{}|{}",
                p.device_code.trim(),
                p.cached_outbound
                    .as_ref()
                    .or(settings.cached_managed_outbound.as_ref())
                    .map(|v| v.to_string())
                    .unwrap_or_default()
            )
        } else {
            String::new()
        };
        let transport_sig = if has_valid_p2p || has_cached_managed {
            managed_sig.as_str()
        } else if has_uri {
            p.node_uri.trim()
        } else {
            wg.as_str()
        };
        out.push(format!(
            "{top_enabled}|{tag}|{}|{}|{}|{}|{}|{}",
            p.id,
            p.bypass_on_local_lan,
            profile_route_cidrs(&p).join(","),
            p.local_wifi_ssid,
            p.probe_target,
            transport_sig
        ));
    }
    out.sort();
    out
}

/// 【APP40 任务2】档案 id 净化（仅保留 ASCII 字母数字 / - / _）
fn sanitize_profile_id(id: &str) -> String {
    id.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect::<String>()
        .to_lowercase()
}

/// 【APP68】隧道名 → tag 片段：与界面显示名严格一一对应。
/// - ASCII 字母/数字转小写，连字符/下划线/空白折叠为单个 `-`；
/// - 中文按汉语拼音（无声调）转写，如「家里」→ `jiali`、「公司内网」→ `gongsiwang`；
/// - 其余符号一律丢弃；结果为空时回退 `home`（历史兜底值）。
pub fn profile_tag_slug(name: &str) -> String {
    let mut raw = String::new();
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            raw.push(ch.to_ascii_lowercase());
        } else if let Some(py) = ch.to_pinyin() {
            raw.push_str(py.plain());
        } else {
            raw.push('-');
        }
    }
    let slug = raw
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if slug.is_empty() {
        GO_LAN_TAG_FALLBACK_SLUG.to_string()
    } else {
        slug
    }
}

/// 【APP68】单路档案的内核出站 tag：`go-lan-{隧道名拼音}`。
/// 名称为空时退化为 id，二者都不可用才落到 `go-lan-home`。
pub fn profile_tunnel_tag(profile: &GoLanProfile) -> String {
    let name = profile.name.trim();
    let base = if !name.is_empty() {
        profile_tag_slug(name)
    } else {
        let id = sanitize_profile_id(&profile.id);
        if id.is_empty() {
            GO_LAN_TAG_FALLBACK_SLUG.to_string()
        } else {
            id
        }
    };
    format!("{GO_LAN_TAG_PREFIX}{base}")
}

/// 【APP40 任务2 / APP68】旧版单配置（无 profiles）等价档案：
/// 界面显示名优先取 `home_name`，缺省「家里」。
fn legacy_profile(lan: &GoLanSettings) -> GoLanProfile {
    GoLanProfile {
        id: "home".into(),
        name: lan
            .home_name
            .clone()
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| "家里".into()),
        enabled: true,
        bypass_on_local_lan: lan.bypass_on_local_lan,
        local_wifi_ssid: String::new(),
        lan_cidrs: lan.lan_cidrs.clone(),
        wg_config: lan.wg_config.clone(),
        node_uri: lan.node_uri.clone(),
        probe_target: String::new(),
        mode: Some(lan.mode.clone()),
        managed_server: lan.managed_server.clone(),
        device_code: lan.device_code.clone(),
        cached_outbound: lan.cached_managed_outbound.clone(),
        p2p_config: None,
    }
}

/// 【APP68】首选隧道 tag（lan_domains 与家庭 DNS detour 统一走第一路启用隧道；
/// 无 profiles 时回退旧版单配置的 tag）。
pub fn primary_tunnel_tag(lan: &GoLanSettings) -> String {
    enabled_profiles(lan)
        .first()
        .map(|(tag, _)| tag.clone())
        .unwrap_or_else(|| profile_tunnel_tag(&legacy_profile(lan)))
}

/// 【APP40 任务2 / APP68】为每个启用档案分配内核出站 tag：
/// **铁律** tag = `go-lan-{隧道名}`（中文转拼音、ASCII 小写），与界面显示名
/// 一一对应，无论启用多少路隧道都遵守；同名档案自动追加 `-2`/`-3` 保证唯一。
pub fn enabled_profiles(settings: &GoLanSettings) -> Vec<(String, GoLanProfile)> {
    let mut out: Vec<(String, GoLanProfile)> = Vec::new();
    if !settings.enabled {
        return out;
    }
    let mut used: Vec<String> = Vec::new();
    for profile in settings.profiles.iter().filter(|p| p.enabled) {
        let base_tag = profile_tunnel_tag(profile);
        let mut candidate = base_tag.clone();
        let mut n = 2;
        while used.contains(&candidate) {
            candidate = format!("{base_tag}-{n}");
            n += 1;
        }
        used.push(candidate.clone());
        out.push((candidate, profile.clone()));
    }
    out
}

/// 【APP62 任务1 机制2】由内网地址 / CIDR 推导家庭网关（末段置 1）
fn derive_gateway_from_cidr(cidr: &str) -> Option<String> {
    let ip = cidr.split('/').next()?.trim();
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 || parts.iter().any(|p| p.parse::<u8>().is_err()) {
        return None;
    }
    Some(format!("{}.{}.{}.1", parts[0], parts[1], parts[2]))
}

/// 【APP62 任务1 机制2】主 APP 回到前台时，主动触发全部 `go-lan-*` 隧道
/// 各发一个轻量探测包（穿过隧道即触发 WireGuard Handshake）。
/// 返回实际发起的探测数量；结果（延迟）不重要，发包即可。
pub async fn trigger_all_handshakes(
    settings: &GoLanSettings,
    api_addr: &str,
    api_secret: &str,
) -> usize {
    if api_addr.is_empty() {
        return 0;
    }
    let profiles = enabled_profiles(settings);
    if profiles.is_empty() {
        return 0;
    }
    let mut jobs: Vec<(String, String)> = Vec::new();
    for (tag, profile) in profiles {
        let gateway = profile
            .wg_config
            .as_ref()
            .and_then(|wg| derive_gateway_from_cidr(&wg.local_ip))
            .or_else(|| {
                profile
                    .lan_cidrs
                    .iter()
                    .find_map(|c| derive_gateway_from_cidr(c))
            });
        let Some(gw) = gateway else { continue };
        jobs.push((tag, gw));
    }
    let count = jobs.len();
    if count > 0 {
        // 并发发包，避免多档案串行等待各自的探测超时。
        // 每个 future 独占自己的 tag/gateway，避免借用局部变量跨 await。
        let api_addr = api_addr.to_string();
        let api_secret = api_secret.to_string();
        let tasks = jobs.into_iter().map(move |(tag, gw)| {
            let api_addr = api_addr.clone();
            let api_secret = api_secret.clone();
            async move {
                probe_clash_delay_for_tag(&tag, &gw, 80, "http", "/", &api_addr, &api_secret, 1500)
                    .await
            }
        });
        let _ = futures_util::future::join_all(tasks).await;
    }
    count
}

/// 【APP40 任务2】自动无损迁移旧版单配置 + 校正档案字段。
/// 当 profiles 为空且顶层存在旧版 wg_config / node_uri / lan_cidrs 时，
/// 自动生成默认档案「家里」（id = home）。
pub fn normalize_go_lan_settings(settings: &mut GoLanSettings) {
    if settings.profiles.is_empty()
        && (settings.wg_config.is_some()
            || !settings.node_uri.trim().is_empty()
            || !settings.lan_cidrs.is_empty()
            || settings.cached_managed_outbound.is_some())
    {
        settings.profiles.push(GoLanProfile {
            id: "home".into(),
            name: "家里".into(),
            enabled: settings.enabled,
            bypass_on_local_lan: settings.bypass_on_local_lan,
            local_wifi_ssid: String::new(),
            lan_cidrs: settings.lan_cidrs.clone(),
            wg_config: settings.wg_config.clone(),
            node_uri: settings.node_uri.clone(),
            probe_target: String::new(),
            mode: Some(settings.mode.clone()),
            managed_server: settings.managed_server.clone(),
            device_code: settings.device_code.clone(),
            cached_outbound: settings.cached_managed_outbound.clone(),
            p2p_config: None,
        });
    }
    // 档案 id 去重 / 补齐（前端旧数据或手改 JSON 的兜底）
    let mut seen: Vec<String> = Vec::new();
    for (i, p) in settings.profiles.iter_mut().enumerate() {
        if p.name.trim().is_empty() {
            p.name = if p.id.trim().is_empty() {
                format!("内网 {}", i + 1)
            } else {
                p.id.clone()
            };
        }
        let mut id = sanitize_profile_id(&p.id);
        if id.is_empty() || seen.contains(&id) {
            id = format!("profile{}", i + 1);
        }
        while seen.contains(&id) {
            id.push('x');
        }
        p.id = id.clone();
        seen.push(id);
    }
    if settings.active_profile_id.trim().is_empty() {
        if let Some(first) = settings.profiles.first() {
            settings.active_profile_id = first.id.clone();
        }
    } else if !settings
        .profiles
        .iter()
        .any(|p| p.id == settings.active_profile_id)
    {
        settings.active_profile_id = settings
            .profiles
            .first()
            .map(|p| p.id.clone())
            .unwrap_or_default();
    }
    // 【APP45 任务1.2】profiles 非空时，顶层旧版字段 100% 镜像「第 1 个启用档案」
    // 的自身状态（供 resolve_probe_target 等旧代码路径读取）；没有任何启用档案
    // 或档案已清空时，顶层同步置 None / [] / ""。严禁反向回填——用户在前端
    // 「清空配置」后，绝不允许把顶层残留的旧 wg_config 再复制回档案。
    if !settings.profiles.is_empty() {
        if let Some(first_enabled) = settings.profiles.iter().find(|p| p.enabled) {
            settings.wg_config = first_enabled.wg_config.clone();
            settings.node_uri = first_enabled.node_uri.clone();
            settings.lan_cidrs = first_enabled.lan_cidrs.clone();
            settings.bypass_on_local_lan = first_enabled.bypass_on_local_lan;
        } else {
            settings.wg_config = None;
            settings.node_uri = String::new();
            settings.lan_cidrs = Vec::new();
            settings.bypass_on_local_lan = false;
        }
    }
}

/// 【APP40 任务2】档案路由网段（含 WG 虚拟子网/多 Local Address 推导出的 /24）。
pub fn profile_route_cidrs(profile: &GoLanProfile) -> Vec<String> {
    let local_addr = profile
        .wg_config
        .as_ref()
        .map(|wg| wg.local_ip.as_str())
        .unwrap_or("");
    normalize_cidr_list(&profile.lan_cidrs, local_addr)
}

/// 【APP40 任务2】WireGuard 自身虚拟隧道互联网段（永不参与 On-Demand 直连判定）
fn profile_virtual_cidrs(profile: &GoLanProfile) -> Vec<String> {
    let local_addr = profile
        .wg_config
        .as_ref()
        .map(|wg| wg.local_ip.as_str())
        .unwrap_or("");
    let (_primary, mut cidrs) = parse_wg_local_addresses(local_addr);
    if let Some(v) = extract_virtual_subnet(local_addr) {
        if !cidrs.contains(&v) {
            cidrs.push(v);
        }
    }
    cidrs
}

/// 【APP40 任务2 / APP66 任务2.2】On-Demand 分网段：
/// 返回 (走隧道的网段, 命中本地局域网可直连的网段)。
///
/// 【APP66 任务2.2 缺陷修复 A】第一个返回值**必须 100% 保留档案全部网段**
/// （业务网段 + WG 虚拟网段）：直连只是临时插入在其上方的例外规则，
/// 绝不能把业务网段从 go-lan-* 规则里删掉——否则手机曾在局域网触发一次
/// On-Demand 直连后，切回蜂窝/异地 Wi-Fi 时多网卡宿主机内网全部失联。
pub fn split_profile_cidrs_for_on_demand(
    profile: &GoLanProfile,
    physical_ips: &[std::net::Ipv4Addr],
) -> (Vec<String>, Vec<String>) {
    let cidrs = profile_route_cidrs(profile);
    if !profile.bypass_on_local_lan {
        return (cidrs, Vec::new());
    }
    let virtual_cidrs = profile_virtual_cidrs(profile);
    let mut direct: Vec<String> = Vec::new();
    for cidr in &cidrs {
        if virtual_cidrs.contains(cidr) {
            continue;
        }
        // 【APP60 任务2.1】逐网段独立判定：同子网位运算 OR 跨子网 TCP 短探测
        // （65ms，绑定物理源 IP，结果签名缓存，非轮询）
        if is_cidr_direct(profile, cidr, physical_ips) {
            direct.push(cidr.clone());
        }
    }
    (cidrs, direct)
}

/// 【APP58 任务1.1】物理网卡枚举结果 5 秒内存缓存：
/// `getifaddrs` 在 iOS 上会持续唤醒 Wi-Fi 芯片，状态查询每秒多次枚举会直接
/// 导致手机发热；5 秒内重复调用一律直接返回缓存数组，零系统调用。
fn physical_lan_cache()
-> &'static std::sync::Mutex<Option<(std::time::Instant, Vec<std::net::Ipv4Addr>)>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<Option<(std::time::Instant, Vec<std::net::Ipv4Addr>)>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

/// 【APP40 任务2】跨平台枚举本机物理网卡的真实局域网 IPv4（5 秒缓存）。
pub fn detect_physical_lan_ipv4s() -> Vec<std::net::Ipv4Addr> {
    if let Ok(mut cache) = physical_lan_cache().lock() {
        if let Some((at, ips)) = cache.as_ref()
            && at.elapsed() < std::time::Duration::from_secs(5)
        {
            return ips.clone();
        }
        let ips = detect_physical_lan_ipv4s_uncached();
        *cache = Some((std::time::Instant::now(), ips.clone()));
        return ips;
    }
    detect_physical_lan_ipv4s_uncached()
}

/// 物理网卡真实枚举（无缓存）：过滤 utun / tun / ppp / wg / loopback /
/// 172.19.0.x / 169.254.x.x / WireGuard 虚拟地址 10.196.0.2 与 fake-ip 198.18/15。
/// 【APP44 任务6】iOS 主程序同样经 getifaddrs 枚举（Wi-Fi 优先）。
fn detect_physical_lan_ipv4s_uncached() -> Vec<std::net::Ipv4Addr> {
    // 【APP44 任务6】iOS 主程序不再恒返回空：getifaddrs 枚举 en0（Wi-Fi）/
    // pdp_ip0（蜂窝），保证设置页「局域网地址」展示真实内网 IP，而不是
    // 198.18.x.x 的 fake-ip 或 utun 的 10.196.0.2。按 Wi-Fi > 有线 > 蜂窝排序。
    #[cfg(unix)]
    {
        use std::net::Ipv4Addr;
        let mut found: Vec<(u8, Ipv4Addr)> = Vec::new();
        unsafe {
            let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
            if libc::getifaddrs(&mut head) == 0 {
                let mut cur = head;
                while !cur.is_null() {
                    let ifa = &*cur;
                    if !ifa.ifa_addr.is_null()
                        && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET as i32
                    {
                        let name = std::ffi::CStr::from_ptr(ifa.ifa_name)
                            .to_string_lossy()
                            .into_owned();
                        let sin = ifa.ifa_addr as *const libc::sockaddr_in;
                        let ip = Ipv4Addr::from(u32::from_be((*sin).sin_addr.s_addr));
                        if is_virtual_iface_name(&name) {
                            cur = ifa.ifa_next;
                            continue;
                        }
                        let rank = if name == "en0" || name == "wlan0" || name == "eth0" {
                            0
                        } else if name.starts_with("en")
                            || name.starts_with("eth")
                            || name.starts_with("wlan")
                            || name.starts_with("wl")
                        {
                            1
                        } else {
                            3
                        };
                        found.push((rank, ip));
                    }
                    cur = ifa.ifa_next;
                }
                libc::freeifaddrs(head);
            }
        }
        found.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.octets().cmp(&b.1.octets())));
        let mut out: Vec<Ipv4Addr> = Vec::new();
        for (_, ip) in found {
            if !is_usable_lan_ip(ip) {
                continue;
            }
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        return out;
    }
    #[cfg(not(unix))]
    {
        let mut candidates: Vec<std::net::Ipv4Addr> = Vec::new();
        #[cfg(target_os = "windows")]
        {
            if let Ok(out) = std::process::Command::new("ipconfig").output() {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut in_virtual_adapter = false;
                for raw in text.lines() {
                    let line = raw.trim_end_matches('\r');
                    let trimmed = line.trim();
                    // 适配器标题行（无缩进、以 ':' 结尾）
                    if !line.starts_with(char::is_whitespace) && trimmed.ends_with(':') {
                        let lower = trimmed.to_lowercase();
                        in_virtual_adapter = [
                            "wireguard",
                            "tap",
                            "tun",
                            "utun",
                            "ppp",
                            "wg",
                            "loopback",
                            "vethernet",
                            "hyper-v",
                            "wsl",
                            "vmware",
                            "virtualbox",
                            "virtual",
                            "bluetooth",
                            "蓝牙",
                        ]
                        .iter()
                        .any(|k| lower.contains(k));
                        continue;
                    }
                    if in_virtual_adapter {
                        continue;
                    }
                    if let Some(idx) = line.rfind(':') {
                        let val = line[idx + 1..].trim();
                        if let Ok(ip) = val.parse::<std::net::Ipv4Addr>() {
                            candidates.push(ip);
                        }
                    }
                }
            }
        }
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
        {
            let output = std::process::Command::new("ifconfig")
                .output()
                .or_else(|_| {
                    std::process::Command::new("ip")
                        .arg("-4")
                        .arg("addr")
                        .output()
                });
            if let Ok(out) = output {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut current_virtual = false;
                for raw in text.lines() {
                    let line = raw.trim_end_matches('\r');
                    if !line.starts_with(char::is_whitespace) {
                        let name = line.split(':').next().unwrap_or("").trim();
                        current_virtual = ["utun", "tun", "ppp", "wg", "llw", "awdl", "lo"]
                            .iter()
                            .any(|k| name.starts_with(k));
                    }
                    if current_virtual {
                        continue;
                    }
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("inet ") {
                        let ip_s = rest.split_whitespace().next().unwrap_or("");
                        if let Ok(ip) = ip_s.parse::<std::net::Ipv4Addr>() {
                            candidates.push(ip);
                        }
                    } else if trimmed.starts_with("inet ") {
                        // `ip -4 addr` 输出：inet 192.168.10.88/24 brd ...
                        let ip_s = trimmed
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("")
                            .split('/')
                            .next()
                            .unwrap_or("");
                        if let Ok(ip) = ip_s.parse::<std::net::Ipv4Addr>() {
                            candidates.push(ip);
                        }
                    }
                }
            }
        }
        let mut out: Vec<std::net::Ipv4Addr> = Vec::new();
        for ip in candidates {
            if !is_usable_lan_ip(ip) {
                continue;
            }
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }
}

/// 【APP54 任务1】物理网卡名过滤：剔除 VPN 隧道 / 回环 / 蜂窝 / 容器等虚拟接口。
/// VPN TUN 开启后 getifaddrs 会同时列出 utun（10.196.x.x）与物理 en0，
/// 不过滤会把隧道地址误判为局域网地址，导致 Go Lan 永远命中不到真实网段。
#[cfg(unix)]
fn is_virtual_iface_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "utun",
        "tun",
        "tap",
        "ppp",
        "wg",
        "lo",
        "pdp_ip",
        "rmnet",
        "clat",
        "llw",
        "awdl",
        "anpi",
        "bridge",
        "veth",
        "docker",
        "vmnet",
        "vboxnet",
        "tailscale",
        "zt",
    ]
    .iter()
    .any(|k| n.starts_with(k))
}

/// 【APP57 任务1.2】复合网段拆分：`lan_cidrs` 每项可能是一整段以换行 / 逗号 /
/// 分号 / 空格分隔的复合文本（企业网 Wi-Fi 常同时下发多个 VLAN 网段）；
/// 裸 IPv4（未带 `/mask`）自动补齐 `/24`，并剔除与本隧道 WG 虚拟 IP
/// 同处 `/24` 的纯握手虚拟网段，只保留真实业务内网网段。
fn profile_business_cidrs(
    profile: &GoLanProfile,
    wg_virtual_ip: Option<std::net::Ipv4Addr>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in &profile.lan_cidrs {
        for piece in
            raw.split(|c: char| c == '\n' || c == '\r' || c == ',' || c == ';' || c.is_whitespace())
        {
            let s = piece.trim();
            if s.is_empty() {
                continue;
            }
            let cidr = if s.parse::<std::net::Ipv4Addr>().is_ok() {
                format!("{s}/24")
            } else {
                s.to_string()
            };
            // 仅排除与 WG 虚拟接口 IP 同 /24 的虚拟握手网段
            if let Some(vip) = wg_virtual_ip
                && ipv4_in_any_cidr(vip, std::slice::from_ref(&cidr))
                && cidr
                    .split('/')
                    .nth(1)
                    .and_then(|p| p.parse::<u8>().ok())
                    .is_some_and(|prefix| prefix <= 24)
            {
                continue;
            }
            if !out.contains(&cidr) {
                out.push(cidr);
            }
        }
    }
    out
}

/// 【APP56 任务3 / APP57 任务1 / APP58 任务1.1】100% 精确、无交叉污染的
/// 单隧道直连判定（对每一条档案使用完全相同的规则）：
/// - 纯内存 IPv4 CIDR 掩码位运算：本机物理 Wi-Fi IP 落在该隧道自身业务网段内
///   → 直连（耗时 < 0.001ms）；
/// - **严禁任何网络 Socket / TCP 探测**：APP57 的网关连接探测会在每次
///   `get_status` 时发起网络 I/O，持续唤醒 CPU 与 Wi-Fi/基带芯片，是手机
///   发烫与高耗电的根因，已彻底移除；
/// - `lan_cidrs` 支持换行 / 逗号 / 分号 / 空格拆分的复合文本，并剔除与
///   该隧道 WG 虚拟接口 IP 同 /24 的虚拟握手网段（`/32` 虚拟地址不参与）。
pub fn is_profile_lan_direct_active(
    profile: &GoLanProfile,
    physical_wifi_ips: &[std::net::Ipv4Addr],
) -> bool {
    // 1. 该隧道自身已启用且自身开启 On-Demand 局域网直连
    if !profile.enabled || !profile.bypass_on_local_lan {
        return false;
    }
    // 2. 本机必须真的连接在物理 Wi-Fi / 以太网（蜂窝数据下为空）
    if physical_wifi_ips.is_empty() {
        return false;
    }
    // 该隧道自身的 WG 虚拟接口 IP（10.196.0.x 之类），用于跳过虚拟握手网段
    let wg_virtual_ip: Option<std::net::Ipv4Addr> = profile
        .wg_config
        .as_ref()
        .and_then(|wg| wg.local_ip.split(',').next())
        .and_then(|s| s.trim().split('/').next())
        .and_then(|ip_str| ip_str.trim().parse::<std::net::Ipv4Addr>().ok());

    let business_cidrs = profile_business_cidrs(profile, wg_virtual_ip);

    // 纯位运算：物理 Wi-Fi IP 直接落在该隧道业务网段内 → 直连
    for cidr in &business_cidrs {
        for &wifi_ip in physical_wifi_ips {
            if ipv4_in_any_cidr(wifi_ip, std::slice::from_ref(cidr)) {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------- APP60 任务2
// 逐网段独立直连判定：同子网位运算 + 绑定物理网卡源 IP 的 65ms TCP 短探测

/// 【APP60 任务2.1】逐网段直连判定结果缓存：key = 物理IP集合+网段+probe_target。
/// 网络环境或配置不变时 0 I/O；环境变化自动产生新 key（容量超限整体清空兜底）。
fn cidr_direct_cache() -> &'static std::sync::Mutex<std::collections::HashMap<String, bool>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, bool>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// VPN 隧道当前是否处于运行态：
/// 当系统级 TUN/VPN 已接管路由时，主进程通过 `bind(src_ip)` 发起跨子网 TCP 探测
/// 在 iOS/macOS/Windows 上仍会命中 TUN 路由表并穿透 WG 隧道返回 Connected/Refused，
/// 导致远端内网（如公司/家里）被误判为「⚡ 同局域网直连」，同时阻塞 IPC 超时。
/// 因此 VPN 运行期间与 iOS 主进程严格只走零 I/O 同子网位运算快路径（iOS 侧由扩展
/// 写入权威 `golan_bypass.json` 侧车）。
static VPN_ACTIVE_FOR_ON_DEMAND: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn set_vpn_active_for_on_demand(active: bool) {
    let prev = VPN_ACTIVE_FOR_ON_DEMAND.swap(active, std::sync::atomic::Ordering::Relaxed);
    if prev != active {
        invalidate_lan_direct_cache();
    }
}

/// 【APP60 任务2.1】单网段直连判定（任一条件命中即该网段直连）：
/// - 方式 A：本机物理网卡 IPv4 与该网段位运算同子网（零 I/O 快路径）；
/// - 方式 B：仅在非 iOS 且 VPN 未运行时，跨子网强制绑定物理网卡源 IP 做 65ms TCP 短探测，
///   彻底杜绝探测包穿透活跃 VPN 隧道造成「远程内网误判同局域网直连」与 IPC 阻塞假死。
fn is_cidr_direct(profile: &GoLanProfile, cidr: &str, physical: &[std::net::Ipv4Addr]) -> bool {
    if physical.is_empty() {
        return false;
    }
    // 方式 A：同子网位运算快路径（全平台、零 I/O、零误判）
    if physical
        .iter()
        .any(|ip| ipv4_in_any_cidr(*ip, std::slice::from_ref(&cidr.to_string())))
    {
        return true;
    }
    // iOS 主进程无法绕过系统 utun（由扩展侧写入权威 golan_bypass.json），
    // 且任意平台 VPN 运行中时跨子网 TCP 探测会误走隧道并阻塞配置弹窗 IPC，直接跳过。
    if cfg!(target_os = "ios") || VPN_ACTIVE_FOR_ON_DEMAND.load(std::sync::atomic::Ordering::Relaxed)
    {
        return false;
    }
    // 方式 B：跨子网 TCP 探测（签名缓存，非轮询）
    let mut sorted: Vec<std::net::Ipv4Addr> = physical.to_vec();
    sorted.sort();
    let phys_key = sorted
        .iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let key = format!("{phys_key}|{}|{cidr}", profile.probe_target.trim());
    if let Ok(cache) = cidr_direct_cache().lock() {
        if let Some(hit) = cache.get(&key) {
            return *hit;
        }
    }
    let hit = probe_cidr_direct(profile, cidr, physical);
    if let Ok(mut cache) = cidr_direct_cache().lock() {
        if cache.len() > 256 {
            cache.clear();
        }
        cache.insert(key, hit);
    }
    hit
}

/// 【APP60 任务2.1】跨子网 TCP 探测实现（仅由 is_cidr_direct 调用）。
fn probe_cidr_direct(profile: &GoLanProfile, cidr: &str, physical: &[std::net::Ipv4Addr]) -> bool {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    let Some((base, prefix_s)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_s.parse::<u8>() else {
        return false;
    };
    let Ok(base_ip) = base.parse::<Ipv4Addr>() else {
        return false;
    };
    if prefix > 30 {
        return false;
    }
    // 代表性探测 IP（最多 2 个）：优先属于本网段的 probe_target，其次
    // .1 / .254 网关
    let mut candidates: Vec<(Ipv4Addr, Option<u16>)> = Vec::new();
    if let Some(sock) = parse_lan_probe_socket(&profile.probe_target) {
        if let IpAddr::V4(ip) = sock.ip() {
            if ipv4_in_any_cidr(ip, std::slice::from_ref(&cidr.to_string())) {
                candidates.push((ip, Some(sock.port())));
            }
        }
    }
    let o = base_ip.octets();
    for host in [1u8, 254u8] {
        if candidates.len() >= 2 {
            break;
        }
        let gw = Ipv4Addr::new(o[0], o[1], o[2], host);
        if !candidates.iter().any(|(ip, _)| *ip == gw) {
            candidates.push((gw, None));
        }
    }
    // 端口顺序：probe_target 自带端口优先，随后 80 / 445 / 443 / 22
    const FALLBACK_PORTS: [u16; 4] = [80, 445, 443, 22];
    for (ip, probe_port) in candidates {
        let mut ports: Vec<u16> = Vec::new();
        if let Some(p) = probe_port {
            ports.push(p);
        }
        for p in FALLBACK_PORTS {
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
        for port in ports {
            let dst = SocketAddr::from((ip, port));
            let reachable = physical.iter().any(|src| {
                tcp_reachable_from_source(*src, dst, std::time::Duration::from_millis(65))
            });
            if reachable {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------- APP59 任务1
// 全隧道直连状态：事件驱动缓存（网络 / 配置签名变化时才评估一次）

type LanDirectMap = std::collections::HashMap<String, bool>;

/// `(签名, 各隧道直连状态)`；签名 = 物理 Wi-Fi IP 集合 + 全部隧道直连相关配置。
/// 只有签名变化（切 Wi-Fi / 改 Go Lan 配置）才会重新评估，日常读取为纯内存
/// HashMap 克隆，0 网络 I/O、0 系统调用，不产生任何额外发热。
static LAN_DIRECT_CACHE: std::sync::OnceLock<std::sync::Mutex<Option<(String, LanDirectMap)>>> =
    std::sync::OnceLock::new();

fn lan_direct_cache() -> &'static std::sync::Mutex<Option<(String, LanDirectMap)>> {
    LAN_DIRECT_CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

/// 直连状态签名：任意一条变化即视为「网络环境或配置已变」，需重算一次。
fn lan_direct_signature(settings: &GoLanSettings, physical: &[std::net::Ipv4Addr]) -> String {
    let mut sig = String::with_capacity(128);
    for ip in physical {
        sig.push_str(&ip.to_string());
        sig.push(',');
    }
    sig.push('|');
    for (tag, p) in enabled_profiles(settings) {
        sig.push_str(&tag);
        sig.push(':');
        sig.push_str(&p.id);
        sig.push('/');
        sig.push_str(&p.name);
        sig.push('|');
        sig.push_str(if p.enabled { "1" } else { "0" });
        sig.push_str(if p.bypass_on_local_lan { "1" } else { "0" });
        sig.push('|');
        sig.push_str(&profile_route_cidrs(&p).join(","));
        sig.push('|');
        sig.push_str(&p.probe_target);
        sig.push('|');
        sig.push_str(
            p.wg_config
                .as_ref()
                .map(|w| w.local_ip.as_str())
                .unwrap_or(""),
        );
        sig.push(';');
    }
    sig
}

/// 【APP59 任务1 / APP60 任务2】全隧道无差别的真实直连状态表（`profile.id` 与
/// `profile.name` 双键写入）。
///
/// 判定（APP60 起改为逐网段独立判定，任一 cidr 命中即该档案直连）：
/// - 方式 A：物理 Wi-Fi IP 落在该网段内（纯位运算，0 开销）；
/// - 方式 B：跨子网时**仅在签名变化的那一次**绑定物理 Wi-Fi 源 IP，对该网段
///   代表性 IP（probe_target / .1 / .254）的 80/445/443/22 端口做 65ms TCP
///   连通性校验，`Connected` 或 `ConnectionRefused` 均判直连；
/// - 配置侧由 `config_builder` 把命中网段置顶为 `direct` 出站，与这里的布尔值
///   严格一致（同一套 is_cidr_direct 判定）。
pub fn lan_direct_state_map(settings: &GoLanSettings) -> LanDirectMap {
    let physical = detect_physical_lan_ipv4s();
    let sig = lan_direct_signature(settings, &physical);
    if let Ok(cache) = lan_direct_cache().lock()
        && let Some((cached_sig, map)) = cache.as_ref()
        && *cached_sig == sig
    {
        return map.clone();
    }

    let mut map: LanDirectMap = LanDirectMap::new();
    for (_, p) in enabled_profiles(settings) {
        let direct = if !p.enabled || !p.bypass_on_local_lan || physical.is_empty() {
            false
        } else {
            let wg_virtual_ip = p
                .wg_config
                .as_ref()
                .and_then(|wg| wg.local_ip.split(',').next())
                .and_then(|s| s.trim().split('/').next())
                .and_then(|ip| ip.trim().parse::<std::net::Ipv4Addr>().ok());
            profile_business_cidrs(&p, wg_virtual_ip)
                .iter()
                .any(|cidr| is_cidr_direct(&p, cidr, &physical))
        };
        if !p.id.is_empty() {
            map.insert(p.id.clone(), direct);
        }
        if !p.name.is_empty() {
            map.insert(p.name.clone(), direct);
        }
    }
    if let Ok(mut cache) = lan_direct_cache().lock() {
        *cache = Some((sig, map.clone()));
    }
    map
}

/// 强制失效（保存 Go Lan 配置 / 启停 VPN 后调用），下次读取立即重算一次。
pub fn invalidate_lan_direct_cache() {
    if let Ok(mut cache) = lan_direct_cache().lock() {
        *cache = None;
    }
}

/// 条件 2 旧实现（APP59，档案级单次探测）：APP60 起被逐网段 is_cidr_direct
/// 取代，仅保留供单元测试与排查参考。
#[allow(dead_code)]
fn probe_cross_vlan_direct(profile: &GoLanProfile, physical: &[std::net::Ipv4Addr]) -> bool {
    if physical.is_empty() {
        return false;
    }
    let targets = cross_vlan_probe_targets(profile);
    for src in physical {
        for dst in &targets {
            if tcp_reachable_from_source(*src, *dst, std::time::Duration::from_millis(150)) {
                return true;
            }
        }
    }
    false
}

/// 探测目标：优先显式 `probe_target`（host:port），否则取业务网段的
/// `.1` / `.254` 网关 + 常用内网端口；总数上限 6 个，保证单次评估 < 1s。
#[allow(dead_code)]
fn cross_vlan_probe_targets(profile: &GoLanProfile) -> Vec<std::net::SocketAddr> {
    use std::net::{Ipv4Addr, SocketAddr};
    let mut out: Vec<SocketAddr> = Vec::new();
    if let Some(addr) = parse_lan_probe_socket(&profile.probe_target) {
        out.push(addr);
    }
    const PORTS: [u16; 3] = [443, 80, 445];
    let wg_virtual_ip = profile
        .wg_config
        .as_ref()
        .and_then(|wg| wg.local_ip.split(',').next())
        .and_then(|s| s.trim().split('/').next())
        .and_then(|ip| ip.trim().parse::<Ipv4Addr>().ok());
    for cidr in profile_business_cidrs(profile, wg_virtual_ip)
        .into_iter()
        .take(2)
    {
        let Some((base, prefix)) = cidr.split_once('/') else {
            continue;
        };
        let Ok(prefix) = prefix.parse::<u8>() else {
            continue;
        };
        if prefix > 30 {
            continue;
        }
        let Ok(base_ip) = base.parse::<Ipv4Addr>() else {
            continue;
        };
        let o = base_ip.octets();
        for host in [1u8, 254u8] {
            let gw = Ipv4Addr::new(o[0], o[1], o[2], host);
            for port in PORTS {
                let addr = SocketAddr::from((gw, port));
                if !out.contains(&addr) {
                    out.push(addr);
                }
                if out.len() >= 6 {
                    return out;
                }
            }
        }
    }
    out
}

/// `192.168.10.253:8001` / `[fd00::1]:443` / 裸 `192.168.10.1` → SocketAddr
fn parse_lan_probe_socket(raw: &str) -> Option<std::net::SocketAddr> {
    use std::net::SocketAddr;
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Some((host, port)) = s.rsplit_once(':')
        && let (Ok(ip), Ok(port)) = (
            host.trim().parse::<std::net::Ipv4Addr>(),
            port.trim().parse::<u16>(),
        )
    {
        return Some(SocketAddr::from((ip, port)));
    }
    s.parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|ip| SocketAddr::from((ip, 443)))
}

/// 绑定物理源 IP 的 TCP 连通性测试：`Ok` 或 `ConnectionRefused` 均视为
/// 「目标就在当前物理局域网内」（后者说明主机可达但端口未监听）。
fn tcp_reachable_from_source(
    src: std::net::Ipv4Addr,
    dst: std::net::SocketAddr,
    timeout: std::time::Duration,
) -> bool {
    use socket2::{Domain, Protocol, Socket, Type};
    let Ok(socket) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) else {
        return false;
    };
    if socket
        .bind(&std::net::SocketAddr::from((src, 0)).into())
        .is_err()
    {
        return false;
    }
    match socket.connect_timeout(&dst.into(), timeout) {
        Ok(()) => true,
        Err(err) => err.kind() == std::io::ErrorKind::ConnectionRefused,
    }
}

/// 【APP44 任务6】判定是否可作为「本机局域网地址」展示 / 用于 On-Demand 判定：
/// - 排除 loopback / 未指定 / 169.254 链路本地；
/// - 排除 TUN fake-ip 段 198.18.0.0/15 与容器段 172.19.0.0/16、WG 虚拟地址；
/// - 只接受私网（10/8、172.16/12、192.168/16）与 CGNAT 100.64/10。
fn is_usable_lan_ip(ip: std::net::Ipv4Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() {
        return false;
    }
    let o = ip.octets();
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    if o[0] == 172 && o[1] == 19 {
        return false;
    }
    if ip.to_string() == "10.196.0.2" {
        return false;
    }
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

/// 【APP40 任务2】每个启用档案的运行时元数据（供 iOS 扩展侧 On-Demand 判定 /
/// 侧车 golan_profiles.json 使用，不写入内核 JSON，避免 unknown field）。
pub fn profiles_metadata(settings: &GoLanSettings) -> Vec<Value> {
    enabled_profiles(settings)
        .into_iter()
        .map(|(tag, profile)| {
            json!({
                "tag": tag,
                "name": profile.name,
                "cidrs": profile_route_cidrs(&profile),
                "bypassOnLocalLan": profile.bypass_on_local_lan,
                // 【APP60 任务2.2】iOS 扩展跨子网 TCP 探测需要知道档案的探测主机
                "probeTarget": profile.probe_target,
            })
        })
        .collect()
}

/// APP 任务5：Go Lan 配置完整性检查（未配置时后端兜底拦截启用）。
/// 与前端 ipc.ts `isGoLanConfigured` 逻辑保持一致：
/// - manual：lan_cidrs 非空，且（node_uri 非空，或 wg_config 的
///   server/private_key/peer_public_key 均非空）
/// - managed：device_code 非空且 lan_cidrs 非空（已成功拉取过配置）
pub fn is_configured(lan: &GoLanSettings) -> bool {
    // 【APP40 任务2】多路档案模式：只要任意「启用」档案配置完整即视为已配置
    if !lan.profiles.is_empty() {
        return lan
            .profiles
            .iter()
            .filter(|p| p.enabled)
            .any(|p| p.is_configured(&lan.mode, &lan.device_code));
    }
    if lan.mode == "manual" {
        let has_cidrs = !lan.lan_cidrs.is_empty();
        let has_uri = !lan.node_uri.trim().is_empty();
        let has_wg = lan
            .wg_config
            .as_ref()
            .map(|wg| {
                !wg.server.trim().is_empty()
                    && !wg.private_key.trim().is_empty()
                    && !wg.peer_public_key.trim().is_empty()
            })
            .unwrap_or(false);
        has_cidrs && (has_uri || has_wg)
    } else {
        !lan.device_code.trim().is_empty() && !lan.lan_cidrs.is_empty()
    }
}

// ---------------------------------------------------------------- WireGuard 密钥规范化（APP-6 任务1）

/// WireGuard 密钥规范化：清洗 → 解码 → 校验 32 字节 → 重编码标准 Base64。
///
/// 背景：开启 Go Lan 后内核报 `decode pre shared key for peer 0: illegal
/// base64 data at input byte 43`。标准 WG 密钥为 32 字节 = 44 位 Base64
/// （第 44 字符固定 `=`）。`wireguard://` 导入时末尾 `=` 常被 URL 编码成
/// `%3D`（byte 43 变成 `%`），或 .conf 解析时引入引号/换行/URL-safe 字符，
/// 内核 `base64.StdEncoding` 解析失败直接拒绝启动。
///
/// 处理步骤：
/// 1. URL 百分号解码（%3D/=、%2B/+、%2F//、%20/空格）；
/// 2. 剥离首尾空白、`\r`/`\n`、单双引号，截断行内注释 `#`；
/// 3. 兼容 URL-safe Base64（`-`→`+`、`_`→`/`）与 64 位 Hex 直通；
/// 4. 只保留合法 Base64 数据字符，32 字节密钥有效数据位固定 43 字符；
/// 5. 解码校验 32 字节（且不全为 0）后用标准 Base64 重编码返回。
///
/// 返回 None 表示输入不是合法密钥：必填密钥（private_key /
/// peer_public_key）应跳过注入，可选 pre_shared_key 应忽略。
pub fn normalize_wg_key(raw: &str) -> Option<String> {
    use base64::Engine as _;
    use base64::engine::GeneralPurpose;
    use base64::engine::GeneralPurposeConfig;
    // 宽松解码引擎：允许非规范尾位（与 Go base64.StdEncoding 行为一致），
    // 但输出统一走标准重编码，保证内核拿到的一定是规范 44 位
    let lenient = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    // 1. URL 百分号解码
    let mut s = raw
        .replace("%3D", "=")
        .replace("%3d", "=")
        .replace("%2B", "+")
        .replace("%2b", "+")
        .replace("%2F", "/")
        .replace("%2f", "/")
        .replace("%20", " ");
    // 2. 剥离空白、引号、行内注释
    s = s.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
    if let Some(idx) = s.find('#') {
        s.truncate(idx);
    }
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    // 3a. Hex 直通：64 位纯十六进制即 32 字节原始密钥
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        let bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap_or(0))
            .collect();
        return valid_wg_bytes(&lenient, &bytes);
    }
    // 3b. URL-safe Base64 → 标准字符
    let replaced = s.replace('-', "+").replace('_', "/");
    // 4. 只保留合法 Base64 数据字符（空白/引号/换行残留一并剔除）；
    //    32 字节 → 43 个数据字符 + 1 个 `=` 填充
    let cleaned: String = replaced
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/')
        .collect();
    if cleaned.len() != 43 {
        return None;
    }
    let bytes = lenient.decode(format!("{cleaned}=").as_bytes()).ok()?;
    // 5. 校验 32 字节后重编码为标准 44 位 Base64
    valid_wg_bytes(&lenient, &bytes)
}

fn valid_wg_bytes(engine: &impl base64::Engine, bytes: &[u8]) -> Option<String> {
    if bytes.len() != 32 || bytes.iter().all(|b| *b == 0) {
        return None;
    }
    Some(engine.encode(bytes))
}

/// 手写百分号解码（%XX），用于 wireguard:// 链接的密钥/地址参数。
/// 不把裸 `+` 转空格——Base64 的 `+` 必须保留（残余非法字符会在
/// normalize_wg_key 的清洗步骤剔除，不影响结果）。
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz");
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 解析 endpoint（host:port / [IPv6]:port），无端口默认 51820
fn split_endpoint(hostport: &str) -> Result<(String, u16), String> {
    let hostport = hostport.trim().trim_end_matches('/');
    if let Some(stripped) = hostport.strip_prefix('[') {
        let (host, rest) = stripped.split_once(']').ok_or("IPv6 endpoint 缺少 ']'")?;
        let port = rest
            .trim_start_matches(':')
            .parse::<u16>()
            .map_err(|_| "endpoint 端口无效")?;
        return Ok((host.to_string(), port));
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) => {
            let port = p.parse::<u16>().map_err(|_| "endpoint 端口无效")?;
            Ok((h.to_string(), port))
        }
        None => Ok((hostport.to_string(), 51820)),
    }
}

/// 【APP30 任务3】WireGuard Endpoint 域名 → IPv4（同步，60s 短缓存 + DoH 优先）。
///
/// log8.txt 实证：首次启动内存缓存为空时直接跳过解析，域名 `ishow.indevs.in`
/// 原样留在配置里，扩展侧系统 `getaddrinfo` 读到旧缓存 `14.105.65.44`；
/// 第二次启动才连到正确的新 IP `14.105.65.122`。
///
/// 解析顺序：
/// 1. 已是合法 IP 字面量 → 原样返回；
/// 2. 60s 内缓存命中 → 0ms 返回（超过 60s 自动重解析，适配家庭 DDNS）；
/// 3. 同步 DoH（阿里 223.5.5.5 → 腾讯 1.12.12.12，`.no_proxy()` 直连，
///    1500ms 上限），取 `type == 1` 的最新 IPv4 记录；
/// 4. DoH 失败才回退系统 `ToSocketAddrs`（800ms）；
/// 5. 全部超时 → 后台线程继续解析并回填缓存，本次原样返回域名。
/// 拒绝 FakeIP (198.18.0.0/15)、Prism TUN (172.19.0.0/16)、回环/链路本地/未指定 IP，
/// 防止本机开启 FakeIP 代理时把 WireGuard DDNS 服务端解析污染成假 IP。
fn is_routable_endpoint_ipv4(ip: &str) -> bool {
    let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let [b0, b1, ..] = v4.octets();
    if v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() {
        return false;
    }
    if b0 == 172 && b1 == 19 {
        return false;
    }
    if b0 == 198 && (b1 == 18 || b1 == 19) {
        return false;
    }
    true
}

pub fn resolve_endpoint_host_to_ip(host: &str) -> String {
    let host = host.trim().trim_end_matches('/');
    if host.is_empty() {
        return host.to_string();
    }
    // 1. 已是 IP 字面量
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    // 单元测试环境跳过外部网络解析，避免本机代理/FakeIP 污染结果
    if cfg!(test) {
        return host.to_string();
    }
    let key = host.to_ascii_lowercase();
    if let Some(ip) = endpoint_cache_get(&key)
        && is_routable_endpoint_ipv4(&ip)
    {
        return ip;
    }
    // 2. 同步 DoH（国内 223.5.5.5 / 1.12.12.12，1500ms）
    if let Some(ip) = doh_resolve_ipv4(host).filter(|ip| is_routable_endpoint_ipv4(ip)) {
        endpoint_cache_put(&key, &ip);
        return ip;
    }
    // 3. DoH 失败：回退系统原生解析（800ms 硬性限时），严格过滤 FakeIP / TUN
    if let Some(ip) = resolve_with_deadline(host, 800).filter(|ip| is_routable_endpoint_ipv4(ip)) {
        endpoint_cache_put(&key, &ip);
        return ip;
    }
    // 4. 超时：后台继续解析并回填缓存，本次先原样返回域名
    let host_owned = host.to_string();
    std::thread::spawn(move || {
        if let Some(ip) = doh_resolve_ipv4(&host_owned)
            .filter(|ip| is_routable_endpoint_ipv4(ip))
            .or_else(|| {
                resolve_with_deadline(&host_owned, 5000).filter(|ip| is_routable_endpoint_ipv4(ip))
            })
        {
            endpoint_cache_put(&host_owned.to_ascii_lowercase(), &ip);
        }
    });
    host.to_string()
}

/// 【APP30 任务3】Endpoint 解析缓存有效期：60 秒。家庭宽带 DDNS 随时变 IP，
/// 过长缓存会把第一次启动的旧 IP 一直带到后续会话。
const ENDPOINT_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// 【APP30 任务3】WireGuard Endpoint 域名 → IPv4 的进程内缓存（含时间戳）。
fn endpoint_ip_cache()
-> &'static std::sync::Mutex<std::collections::HashMap<String, (String, std::time::Instant)>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, (String, std::time::Instant)>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn endpoint_cache_get(key: &str) -> Option<String> {
    let mut cache = endpoint_ip_cache().lock().ok()?;
    if let Some((ip, at)) = cache.get(key) {
        if at.elapsed() < ENDPOINT_CACHE_TTL {
            return Some(ip.clone());
        }
        cache.remove(key);
    }
    None
}

fn endpoint_cache_put(key: &str, ip: &str) {
    if let Ok(mut c) = endpoint_ip_cache().lock() {
        c.insert(key.to_string(), (ip.to_string(), std::time::Instant::now()));
    }
}

/// 【APP30 任务3】同步 DoH 解析：工作线程内建独立 current-thread runtime，
/// 调用方最多阻塞 1500ms，绝不影响主 async runtime（在 tokio 运行中直接
/// block_on 会 panic）。
fn doh_resolve_ipv4(host: &str) -> Option<String> {
    let host_owned = host.to_string();
    let (tx, rx) = std::sync::mpsc::channel::<Option<String>>();
    std::thread::spawn(move || {
        let result = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt.block_on(doh_query_ipv4(&host_owned)),
            Err(_) => None,
        };
        let _ = tx.send(result);
    });
    rx.recv_timeout(std::time::Duration::from_millis(1500))
        .ok()
        .flatten()
}

/// 阿里云 DoH（223.5.5.5）与腾讯 DoH（1.12.12.12）并发不可用时的顺序请求。
async fn doh_query_ipv4(host: &str) -> Option<String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(std::time::Duration::from_millis(800))
        .timeout(std::time::Duration::from_millis(1500))
        .build()
        .ok()?;
    let urls = [
        format!("https://223.5.5.5/resolve?name={host}&type=A"),
        format!("https://1.12.12.12/dns-query?name={host}&type=A"),
    ];
    for url in urls {
        let Ok(resp) = client.get(&url).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.json::<Value>().await else {
            continue;
        };
        if let Some(ip) = pick_ipv4_a_record(&body) {
            return Some(ip);
        }
    }
    None
}

// ---------------- 【APP45 任务2.2】代理节点域名批量预解析 ----------------
// 【APP50 任务2】config_builder 重新启用：log11 实证 iOS 扩展内节点域名
// UDP DNS 被 utun 自拦截失败（0ms 超时），主进程构建期 DoH 预解析为
// 公网 IPv4 写入 server（SNI/Host 保留原域名），内核 dns-direct 兜底。
/// 【APP81 任务1.1】节点域名解析结果缓存 3600s。
/// 节点服务器 IP 极少变动，延长缓存避免设置调整后的重复启动再次同步等待。
const NODE_HOST_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(3600);
/// 【APP84 任务1.1】配置构建期同步预解析的硬上限 1200ms：
/// 未命中缓存的域名并发走 UDP 53（223.5.5.5 / 119.29.29.29，单次 800ms）
/// + 阿里 DoH 兜底，超时即放弃（保留原域名交给内核 dns-direct），
/// 既不重演 v0.4.13「18 个长域名节点全部裸域名下发」的全挂，
/// 也不重演更早版本 5.7s 的启动阻塞。
/// 【v0.4.16 任务2】节点主机预解析最长等待：原 1200ms 在移动端叠加到启动路径
/// 会导致 >12s 拉起；收窄到 600ms（国内 DoH 通常 100~300ms 内返回）。
/// 【APC4 任务1.5】进一步收窄到 350ms：未命中持久化缓存的域名最多阻塞
/// 350ms，其余交给内核 dns-direct 兜底（cache 文件已覆盖绝大多数启动）。
const NODE_HOST_BUILD_WAIT: std::time::Duration = std::time::Duration::from_millis(350);
/// 后台预热不参与启动关键路径，可等待更完整的解析结果以提高缓存命中率。
const NODE_HOST_WARMUP_WAIT: std::time::Duration = std::time::Duration::from_millis(2600);

/// 【APC4 任务1.5】节点域名解析缓存持久化：`data_dir/node_dns_cache.json`
/// （Unix 秒时间戳），App 启动时载入，跨重启 0ms 命中，TTL 仍为 3600s。
static NODE_DNS_CACHE_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

fn node_dns_cache_path() -> Option<std::path::PathBuf> {
    NODE_DNS_CACHE_DIR
        .get()
        .map(|dir| dir.join("node_dns_cache.json"))
}

fn node_host_cache() -> &'static std::sync::Mutex<std::collections::HashMap<String, (String, i64)>>
{
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, (String, i64)>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// App 启动时调用一次：登记 data_dir 并把磁盘缓存载入内存。
pub(crate) fn init_node_dns_cache(data_dir: &std::path::Path) {
    let _ = NODE_DNS_CACHE_DIR.set(data_dir.to_path_buf());
    let Some(path) = node_dns_cache_path() else {
        return;
    };
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    let Some(map) = v.get("entries").and_then(|e| e.as_object()) else {
        return;
    };
    let Ok(mut cache) = node_host_cache().lock() else {
        return;
    };
    let now = crate::core::license::now_secs();
    for (host, entry) in map {
        let Some(ip) = entry.get("ip").and_then(|i| i.as_str()) else {
            continue;
        };
        let at = entry.get("at").and_then(|t| t.as_i64()).unwrap_or(0);
        // 已过期或时间戳异常（时钟回拨）的直接丢弃
        if at > 0 && at <= now && now - at < NODE_HOST_CACHE_TTL.as_secs() as i64 {
            cache.insert(host.clone(), (ip.to_string(), at));
        }
    }
}

/// 把内存缓存整体落盘（best-effort，失败不影响解析）。
fn persist_node_dns_cache() {
    let Some(path) = node_dns_cache_path() else {
        return;
    };
    let Ok(cache) = node_host_cache().lock() else {
        return;
    };
    let entries: serde_json::Map<String, serde_json::Value> = cache
        .iter()
        .map(|(host, (ip, at))| (host.clone(), serde_json::json!({ "ip": ip, "at": at })))
        .collect();
    let body = serde_json::json!({
        "entries": entries,
        "saved_at": crate::core::license::now_secs(),
    });
    if let Ok(raw) = serde_json::to_vec(&body) {
        let _ = crate::core::store::atomic_write(&path, &raw);
    }
}

/// 【APP79 任务3.1】后台预热节点域名 DoH 缓存（不阻塞调用方）。
/// 【APP81 任务1.1】App 启动 / 订阅更新落盘后立即调用，让随后构建配置时
/// 的同步 DoH 命中 3600s 缓存；预热不在启动关键路径，保留 2.6s 完整等待。
pub(crate) fn spawn_node_host_dns_warmup(hosts: Vec<String>) {
    spawn_background_resolve_node_hosts(hosts);
}

/// 【APP83 任务3.1】后台静默解析并写入 3600s 缓存，绝不阻塞配置构建。
pub(crate) fn spawn_background_resolve_node_hosts(hosts: Vec<String>) {
    if hosts.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let _ = doh_resolve_node_hosts_ipv4_with_wait(&hosts, NODE_HOST_WARMUP_WAIT);
    });
}

/// 【APP83 任务3.1】纯内存缓存读取（0ms）：只返回 3600s 内命中的公网 IPv4，
/// 未命中的域名不等待、不发起任何网络请求，由调用方交给内核 dns-direct。
pub(crate) fn get_cached_node_hosts_ipv4(
    hosts: &[String],
) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let Ok(mut cache) = node_host_cache().lock() else {
        return out;
    };
    let now = crate::core::license::now_secs();
    for host in hosts {
        let key = host.trim().to_ascii_lowercase();
        if key.is_empty() || key.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        if let Some((ip, at)) = cache.get(&key) {
            let fresh = *at > 0 && *at <= now && now - *at < NODE_HOST_CACHE_TTL.as_secs() as i64;
            if fresh {
                out.insert(key, ip.clone());
                continue;
            }
            cache.remove(&key);
        }
    }
    out
}

/// 【APP84 任务1.1】配置构建期同步批量解析（命中缓存 0ms）：
/// `config_builder::build()` 直接调用本函数，保证「节点3」等长域名节点
/// 在写入 `prism_config.json` 前就被替换为真实公网 IPv4（SNI/Host 保留
/// 原域名）。总阻塞上限 1200ms。
pub(crate) fn doh_resolve_node_hosts_ipv4(
    hosts: &[String],
) -> std::collections::HashMap<String, String> {
    doh_resolve_node_hosts_ipv4_with_wait(hosts, NODE_HOST_BUILD_WAIT)
}

/// 【APP45 任务2.2】并发批量解析代理节点域名 → 真实公网 IPv4。
///
/// 背景：`hk1.xxx.the-best-airport.com` 等多级动态域名在 iOS
/// NEPacketTunnelProvider 扩展内经系统 DNS 解析会被 utun 自拦截超时；
/// 主进程（有正常网络权限）在构建配置前并发解析并把节点 server
/// 替换为真实 IPv4（TLS server_name 已独立保存 SNI，不受影响），内核
/// 0ms 直接 TCP+TLS 握手。解析失败/超时的域名不在返回表内，调用方保留
/// 原域名，由内核 dns-direct（UDP 223.5.5.5）兜底解析（保险 2）。
///
/// 【APP84 任务1.1】解析通道改为「阿里/腾讯 UDP 53 并发 + 阿里 DoH 兜底」：
/// 纯 HTTP DoH 在部分机场节点封禁 HTTPS 出站时会全灭，UDP 53 是节点
/// 域名解析的最后一公里。整体在独立工作线程 + current_thread runtime 内
/// 逐域名流式回传（先完成的先写入缓存，超时不影响其它域名）。
/// 拒绝返回环回/未指定/私网/fake-ip（198.18/15）等非法解析结果。
fn doh_resolve_node_hosts_ipv4_with_wait(
    hosts: &[String],
    max_wait: std::time::Duration,
) -> std::collections::HashMap<String, String> {
    // 3600s 缓存命中直接返回（热路径 0ms）
    let mut out = get_cached_node_hosts_ipv4(hosts);
    // 单元测试环境跳过外部网络解析，避免本机代理/FakeIP 劫持 UDP 53 导致测试结果漂移
    if cfg!(test) {
        return out;
    }
    let mut todo: Vec<String> = Vec::new();
    for h in hosts {
        let key = h.trim().to_ascii_lowercase();
        if key.is_empty() || key.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        if out.contains_key(&key) {
            continue;
        }
        if !todo.contains(&key) {
            todo.push(key);
        }
    }
    if todo.is_empty() {
        return out;
    }
    let (tx, rx) = std::sync::mpsc::channel::<(String, Option<String>)>();
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        rt.block_on(async move {
            let mut set: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
            for host in todo {
                let tx = tx.clone();
                set.spawn(async move {
                    let ip = resolve_host_ipv4(&host).await;
                    // 逐域名回传：慢域名不拖累已完成的结果
                    let _ = tx.send((host, ip));
                });
            }
            while set.join_next().await.is_some() {}
        });
    });
    let deadline = std::time::Instant::now() + max_wait;
    let mut resolved_any = false;
    loop {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        let Ok((host, maybe_ip)) = rx.recv_timeout(remaining) else {
            break;
        };
        let Some(ip) = maybe_ip else { continue };
        // 只接受真实公网 IPv4：拒绝环回/0.0.0.0/私网/fake-ip 等污染结果
        let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        if v4.is_loopback()
            || v4.is_unspecified()
            || v4.is_private()
            || v4.is_link_local()
            || v4.octets()[0] == 198 && (v4.octets()[1] == 18 || v4.octets()[1] == 19)
        {
            continue;
        }
        if let Ok(mut c) = node_host_cache().lock() {
            c.insert(host.clone(), (ip.clone(), crate::core::license::now_secs()));
        }
        resolved_any = true;
        out.insert(host, ip);
    }
    if resolved_any {
        persist_node_dns_cache();
    }
    out
}

/// 【APP84 任务1.1】单域名解析总编排：UDP 53（阿里 + 腾讯并发）优先，
/// 两者都失败再走阿里 DoH（HTTPS 443）兜底。
/// 复用 `ipc::commands` 中 APP66 已落地的纯异步 UDP/DoH 实现，避免重复
/// 维护两套 DNS 报文编解码。
async fn resolve_host_ipv4(host: &str) -> Option<String> {
    let ali = crate::ipc::commands::udp_dns_query_ipv4(host, "223.5.5.5:53");
    let tencent = crate::ipc::commands::udp_dns_query_ipv4(host, "119.29.29.29:53");
    let (a, b) = tokio::join!(ali, tencent);
    if let Some(ip) = a.into_iter().next().or_else(|| b.into_iter().next()) {
        return Some(ip.to_string());
    }
    crate::ipc::commands::doh_alias_ipv4(host)
        .await
        .into_iter()
        .next()
        .map(|ip| ip.to_string())
}

/// 从 DoH JSON 的 Answer 数组取第一条 `type == 1` 的合法 IPv4 记录。
fn pick_ipv4_a_record(body: &Value) -> Option<String> {
    let answers = body
        .get("Answer")
        .or_else(|| body.get("answer"))
        .and_then(Value::as_array)?;
    for item in answers {
        if item.get("type").and_then(Value::as_u64) != Some(1) {
            continue;
        }
        let Some(data) = item.get("data").and_then(Value::as_str) else {
            continue;
        };
        if data.parse::<std::net::Ipv4Addr>().is_ok() {
            return Some(data.to_string());
        }
    }
    None
}

/// 限时域名解析：工作线程解析 + 通道超时，绝不阻塞调用方。
fn resolve_with_deadline(host: &str, timeout_ms: u64) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::channel::<Option<String>>();
    let host_owned = host.to_string();
    std::thread::spawn(move || {
        let mut result: Option<String> = None;
        if let Ok(mut addrs) =
            std::net::ToSocketAddrs::to_socket_addrs(&(host_owned.as_str(), 51820u16))
        {
            let mut v6: Option<String> = None;
            for a in addrs.by_ref() {
                match a {
                    std::net::SocketAddr::V4(v4) => {
                        result = Some(v4.ip().to_string());
                        break;
                    }
                    std::net::SocketAddr::V6(v6a) => {
                        if v6.is_none() {
                            v6 = Some(v6a.ip().to_string());
                        }
                    }
                }
            }
            if result.is_none() {
                result = v6;
            }
        }
        let _ = tx.send(result);
    });
    rx.recv_timeout(std::time::Duration::from_millis(timeout_ms))
        .ok()
        .flatten()
}

/// 解析 `wireguard://`（含 `wg://`）分享链接 → WgManualConfig。
///
/// 格式：`wireguard://<私钥>@<host>:<port>/?address=10.0.0.2/32&publickey=...&presharedkey=...&mtu=...`
/// 密钥参数先 percent_decode 再 normalize_wg_key；可选 presharedkey/psk
/// 无效时置 None（忽略，不阻断连接）。
pub fn parse_wireguard_uri(uri: &str) -> Result<WgManualConfig, String> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("wireguard://")
        .or_else(|| trimmed.strip_prefix("wg://"))
        .ok_or("不是 wireguard:// 链接")?;
    let (userinfo, rest2) = rest.split_once('@').ok_or("缺少 '@'（私钥段）")?;
    let (hostport, query) = match rest2.split_once('?') {
        Some((h, q)) => (h, q),
        None => (rest2, ""),
    };
    let private_key = normalize_wg_key(&percent_decode(userinfo))
        .ok_or("私钥不是合法的 32 字节 WireGuard 密钥")?;
    let (server, server_port) = split_endpoint(hostport)?;
    let mut peer_public_key: Option<String> = None;
    let mut pre_shared_key: Option<String> = None;
    let mut local_ip = String::new();
    let mut mtu = default_mtu();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v);
        match k.trim().to_ascii_lowercase().as_str() {
            "publickey" | "peerpublickey" | "peer_public_key" => {
                peer_public_key = normalize_wg_key(&val);
            }
            // 可选字段：无效 PSK 直接忽略
            "presharedkey" | "psk" | "preshared_key" | "pre_shared_key" => {
                pre_shared_key = normalize_wg_key(&val);
            }
            "address" | "ip" | "localaddress" | "local_address" => {
                if local_ip.is_empty() {
                    local_ip = val;
                }
            }
            "mtu" => mtu = val.trim().parse().unwrap_or(default_mtu()),
            _ => {}
        }
    }
    let peer_public_key = peer_public_key.ok_or("publickey 缺失或不是合法的 32 字节密钥")?;
    if local_ip.is_empty() {
        local_ip = "10.0.0.2/32".into();
    }
    Ok(WgManualConfig {
        server,
        server_port,
        private_key,
        peer_public_key,
        pre_shared_key,
        local_ip,
        mtu,
    })
}

/// 解析 wg-quick 风格 `.conf` 文本 → WgManualConfig。
///
/// 铁律：键值必须用 `split_once('=')` 切割——`split('=').nth(1)` 会把
/// 密钥末尾的填充 `=` 吃掉，正是 byte 43 报错的来源之一。
/// 可选 PresharedKey 无效时置 None。
///
/// 【APP-4 任务4】折行合并解析（与前端 GoLanModal.parseWgConf 同一算法）：
/// 只有以已知 WG 关键字开头的行才开启新字段，无 `=` 的非注释/非节名行
/// 自动拼接到上一字段末尾——兼容微信/IM 把 44 位 Base64 密钥折成两行的场景。
pub fn parse_wireguard_conf(text: &str) -> Result<WgManualConfig, String> {
    const KNOWN_KEYS: [&str; 11] = [
        "privatekey",
        "address",
        "dns",
        "mtu",
        "listenport",
        "table",
        "publickey",
        "presharedkey",
        "allowedips",
        "endpoint",
        "persistentkeepalive",
    ];
    // (是否 [Peer] 段, 键, 值)
    let mut entries: Vec<(bool, String, String)> = Vec::new();
    let mut in_peer = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") {
            in_peer = false;
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") {
            in_peer = true;
            continue;
        }
        if let Some(eq) = line.find('=') {
            let key = line[..eq].trim().to_ascii_lowercase();
            if KNOWN_KEYS.contains(&key.as_str()) {
                // 行内注释剔除（# 之后的内容）
                let value = line[eq + 1..]
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                entries.push((in_peer, key, value));
                continue;
            }
            // 含 '=' 但不是已知键 → 视为折行续行（Base64 密钥末尾的 = 填充），
            // 落入下方续行拼接；与前端 GoLanModal 的 KNOWN_KEYS 正则算法一致。
        }
        // 续行：无缝拼接到上一字段末尾（微信折行 / Base64 尾位 = 片段）
        if let Some(last) = entries.last_mut() {
            last.2
                .push_str(&line.split_whitespace().collect::<String>());
        }
    }
    let get = |peer: bool, key: &str| {
        entries
            .iter()
            .find(|(p, k, _)| *p == peer && k == key)
            .map(|(_, _, v)| v.clone())
    };
    let private_key = normalize_wg_key(&get(false, "privatekey").ok_or("缺少 PrivateKey")?)
        .ok_or("PrivateKey 不是合法的 32 字节密钥")?;
    let peer_public_key = normalize_wg_key(&get(true, "publickey").ok_or("缺少 Peer PublicKey")?)
        .ok_or("Peer PublicKey 不是合法的 32 字节密钥")?;
    let pre_shared_key = get(true, "presharedkey").and_then(|k| normalize_wg_key(&k));
    let local_ip = get(false, "address")
        .map(|v| v.split(',').next().unwrap_or("").trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "10.0.0.2/32".into());
    let mtu = get(false, "mtu")
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(default_mtu);
    let endpoint = get(true, "endpoint").ok_or("缺少 Endpoint")?;
    let (server, server_port) = split_endpoint(&endpoint)?;
    Ok(WgManualConfig {
        server,
        server_port,
        private_key,
        peer_public_key,
        pre_shared_key,
        local_ip,
        mtu,
    })
}

// ---------------------------------------------------------------- 持久化

pub fn load(data_dir: &std::path::Path) -> GoLanSettings {
    let path = data_dir.join("go_lan.json");
    let mut settings = match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str::<GoLanSettings>(&text).unwrap_or_default(),
        Err(_) => GoLanSettings::default(),
    };
    // 【APP40 任务2】旧版单配置自动无损迁移为默认档案「家里」
    normalize_go_lan_settings(&mut settings);
    settings
}

pub fn save(data_dir: &std::path::Path, settings: &GoLanSettings) -> Result<(), String> {
    let path = data_dir.join("go_lan.json");
    let text = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    std::fs::write(&path, text).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------- 内网 IP 连通性检测（APP-5 任务2）

/// 内网 IP 连通性检测结果
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoLanProbeResult {
    pub reachable: bool,
    pub target_ip: String,
    pub latency_ms: Option<u64>,
    pub message: String,
    /// 【APP66 任务2.1】目标不在任何档案网段时自动推导出的 /24，
    /// 由 IPC 层持久化进档案 lan_cidrs，实现「检测即可自动补网段」。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_cidr: Option<String>,
}

/// 【APP66 任务2.1】按目标 IPv4 推导所在 /24 网段字符串。
fn derive_slash24(ip: std::net::Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.0/24", o[0], o[1], o[2])
}

/// 【APP66 任务2.2】内网检测的档案归属结果。
struct ProbeOwner {
    tag: String,
    profile: GoLanProfile,
    tunnel: Vec<String>,
    direct: Vec<String>,
    bypassed: bool,
    /// 目标不在档案网段时自动推导的 /24（由 IPC 层持久化并热更新）
    auto_cidr: Option<String>,
}

/// 【APP66 任务2.2】解决「多网卡 WG 宿主机」检测目标不属于任何已保存网段
/// 时被硬拦截的问题：
/// - 显式 `profile_id`（弹窗当前编辑档案）优先；
/// - 其次按目标网段匹配已启用档案（含前端正在编辑、尚未保存的网段）；
/// - 最后归属第一个启用档案，并自动推导目标所在 /24 作为待补充网段。
fn resolve_probe_owner(
    profiles: &[(String, GoLanProfile)],
    target: std::net::Ipv4Addr,
    profile_id: Option<&str>,
    current_cidrs: &[String],
    physical_ips: &[std::net::Ipv4Addr],
) -> Option<ProbeOwner> {
    let editing_cidrs: Vec<String> = current_cidrs
        .iter()
        .filter_map(|c| sanitize_ip_prefix(c, 24))
        .collect();
    let explicit = profile_id
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .and_then(|id| {
            profiles
                .iter()
                .find(|(tag, p)| p.id == id || tag == id || p.name == id)
                .cloned()
        });
    let (tag, profile) = explicit
        .or_else(|| {
            profiles
                .iter()
                .find(|(_, p)| {
                    ipv4_in_any_cidr(target, &profile_route_cidrs(p))
                        || ipv4_in_any_cidr(target, &editing_cidrs)
                })
                .cloned()
        })
        .or_else(|| profiles.first().cloned())?;
    let covered = ipv4_in_any_cidr(target, &profile_route_cidrs(&profile))
        || ipv4_in_any_cidr(target, &editing_cidrs);
    let auto_cidr = (!covered).then(|| derive_slash24(target));
    let (tunnel, direct) = split_profile_cidrs_for_on_demand(&profile, physical_ips);
    let bypassed = direct
        .iter()
        .any(|c| ipv4_in_any_cidr(target, std::slice::from_ref(c)));
    Some(ProbeOwner {
        tag,
        profile,
        tunnel,
        direct,
        bypassed,
        auto_cidr,
    })
}

/// 【APP6 任务2】从 WireGuard local_address（如 "10.1.8.2/24"）推导对端
/// 网关 IP（同网段 .1）。无 /24 掩码时按 normalize_local_address 的 /24
/// 扩展逻辑推导；返回 None 表示无法推导。
pub fn derive_gateway_from_local_address(local_addr: &str) -> Option<String> {
    // 【APP15 任务1.1】先按逗号/分号/空白拆分并只取第 1 个主隧道地址，
    // 否则整串（"10.196.0.2/32,192.168.10.222/24"）解析失败导致推导不出网关。
    let (primary, _extras) = parse_wg_local_addresses(local_addr);
    let (ip_s, mask_s) = primary.split_once('/')?;
    let ip: std::net::Ipv4Addr = ip_s.parse().ok()?;
    let mask: u8 = mask_s.parse().ok()?;
    if mask == 0 {
        return None;
    }
    // 掩码不足 /24 按 /24 网段找 .1；更宽同理取该网段首个可用主机
    let eff_mask = mask.min(24);
    let bits = u32::from(ip);
    let net_mask: u32 = u32::MAX << (32 - eff_mask);
    let net = bits & net_mask;
    Some(std::net::Ipv4Addr::from(net + 1).to_string())
}

/// 【APP6 任务2】推导探测目标：显式传入的 target_ip 优先；
/// 未传时自动从 local_address 推导家庭网关（10.1.8.2/24 → 10.1.8.1）。
pub fn resolve_probe_target(target_ip_raw: Option<&str>, lan: &GoLanSettings) -> Option<String> {
    let explicit = target_ip_raw
        .map(strip_invisible_and_non_ascii)
        .map(|s| s.replace(|c: char| c.is_whitespace(), ""))
        .map(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("")
                .split('/')
                .next()
                .unwrap_or("")
                .to_string()
        })
        .filter(|s| !s.is_empty());
    if let Some(t) = explicit {
        return Some(t);
    }
    let local = lan
        .wg_config
        .as_ref()
        .map(|wg| wg.local_ip.as_str())
        .unwrap_or("");
    derive_gateway_from_local_address(local)
}

/// 【APP40 任务1】单端口探测命中结果（协议 + 延迟）。
struct PortProbeHit {
    scheme: String,
    latency_ms: u64,
}

/// 单端口 HTTP/HTTPS 探测窗口（Clash API 与直连均 1000ms）。
/// 【APP66 任务2.1】探测整体硬超时 2200ms：Clash API（1000ms）+ 应用层直连
/// （1000ms）必须都能在超时前跑完；可达内网目标的真实延迟通常 <300ms，
/// 1000ms 窗口不会造成误判，却能保证 2.2 秒内必定返回结果。
const PROBE_PORT_WINDOW_MS: u64 = 1000;

/// 【APP40 任务1】经 Clash API 对指定 `go-lan-*` 出站做单协议延迟测试。
/// 请求由 sing-box 内核 ctx 承载，`timeout` 到期立即由内核 Close() 销毁
/// 底层连接，绝不会残留半开连接（log7/log8 中 2m7s 超时的根因）。
async fn probe_clash_delay_for_tag(
    tag: &str,
    ip: &str,
    port: u16,
    scheme: &str,
    path: &str,
    api_addr: &str,
    api_secret: &str,
    timeout_ms: u64,
) -> Result<u64, String> {
    if api_addr.is_empty() {
        return Err("Clash API 未就绪".to_string());
    }
    let base = api_addr
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_string();
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(std::time::Duration::from_millis(800))
        .timeout(std::time::Duration::from_millis(timeout_ms + 300))
        .build()
        .map_err(|e| format!("Clash 探测客户端构建失败: {e}"))?;
    let target = format!("{scheme}://{ip}:{port}{path}");
    let mut req = client
        .get(format!("http://{base}/proxies/{tag}/delay"))
        .query(&[
            ("url", target.as_str()),
            ("timeout", &timeout_ms.to_string()),
        ]);
    if !api_secret.is_empty() {
        req = req.bearer_auth(api_secret);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Clash API 请求失败: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    if status == 200 {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
            // 严格校验：必须无 message 错误字段且 delay > 0，
            // 否则内核错误响应会被误判为成功延迟。
            if v.get("message").is_none() {
                if let Some(d) = v.get("delay").and_then(|d| d.as_u64()) {
                    if d > 0 {
                        return Ok(d);
                    }
                }
            }
        }
    }
    Err(format!("Clash API HTTP {status}"))
}

/// 【APP40 任务1】应用层直连探测：开启 `danger_accept_invalid_certs`
/// （忽略内网自签名证书）、禁止重定向、2500ms 超时。
/// 返回 (状态码, 毫秒)。
async fn probe_app_layer(
    ip: &str,
    port: u16,
    scheme: &str,
    path: &str,
) -> Result<(u16, u64), String> {
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(std::time::Duration::from_millis(PROBE_PORT_WINDOW_MS))
        .timeout(std::time::Duration::from_millis(PROBE_PORT_WINDOW_MS))
        .build()
        .map_err(|e| format!("探测客户端构建失败: {e}"))?;
    let url = format!("{scheme}://{ip}:{port}{path}");
    let start = std::time::Instant::now();
    let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let ms = start.elapsed().as_millis() as u64;
    // 本地混合代理的 502/504 不算目标真实应答
    if status == 502 || status == 504 {
        return Err(format!("代理返回 HTTP {status}"));
    }
    Ok((status, ms))
}

/// 【APP40 任务1】仅对用户指定的唯一端口做一次 TCP 握手兜底
/// （非 Web 端口如 3389 / 22 / 445），绝不触碰任何其他端口。
async fn probe_single_port_tcp(ip: &str, port: u16) -> Result<u64, String> {
    let start = std::time::Instant::now();
    let fut = tokio::net::TcpStream::connect((ip, port));
    match tokio::time::timeout(std::time::Duration::from_millis(PROBE_PORT_WINDOW_MS), fut).await {
        Ok(Ok(_stream)) => Ok(start.elapsed().as_millis() as u64),
        Ok(Err(e)) => Err(format!("TCP 连接失败: {e}")),
        Err(_) => Err("TCP 握手超时".to_string()),
    }
}

/// 【APP40 任务1】只在用户指定的唯一 `IP:端口` 上并发探测 HTTPS / HTTP，
/// 返回识别出的协议与延迟。显式协议优先；裸 `IP:端口` 时 HTTP 有效
/// 状态码优先（避免向 HTTP 端口发 HTTPS 得到 400 被误判为 HTTPS）。
async fn probe_web_protocols(
    ip: &str,
    port: u16,
    scheme_hint: Option<&str>,
    path: &str,
    api_addr: &str,
    api_secret: &str,
    tag: &str,
) -> Result<PortProbeHit, String> {
    let schemes: Vec<&str> = match scheme_hint {
        Some(s) => vec![s],
        None => vec!["http", "https"],
    };
    // 第 1 步：Clash API（经对应 go-lan-* 隧道，内核级超时）
    let mut tasks: tokio::task::JoinSet<(String, Result<u64, String>)> =
        tokio::task::JoinSet::new();
    for scheme in &schemes {
        let (ip_o, path_o, api_o, secret_o, tag_o) = (
            ip.to_string(),
            path.to_string(),
            api_addr.to_string(),
            api_secret.to_string(),
            tag.to_string(),
        );
        let scheme_o = scheme.to_string();
        tasks.spawn(async move {
            let res = probe_clash_delay_for_tag(
                &tag_o,
                &ip_o,
                port,
                &scheme_o,
                &path_o,
                &api_o,
                &secret_o,
                PROBE_PORT_WINDOW_MS,
            )
            .await;
            (scheme_o, res)
        });
    }
    let mut last_err = String::from("Clash API 探测超时");
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((scheme, Ok(ms))) => {
                return Ok(PortProbeHit {
                    scheme: scheme.to_uppercase(),
                    latency_ms: ms,
                });
            }
            Ok((_, Err(e))) => last_err = e,
            Err(_) => continue,
        }
    }
    // 第 2 步：应用层直连智能识别（忽略自签名证书 / 不跟随重定向）
    let mut direct_tasks: tokio::task::JoinSet<(String, Result<(u16, u64), String>)> =
        tokio::task::JoinSet::new();
    for scheme in &schemes {
        let (ip_o, path_o) = (ip.to_string(), path.to_string());
        let scheme_o = scheme.to_string();
        direct_tasks.spawn(async move {
            let res = probe_app_layer(&ip_o, port, &scheme_o, &path_o).await;
            (scheme_o, res)
        });
    }
    let mut http_hit: Option<(u64, u16)> = None;
    let mut https_hit: Option<(u64, u16)> = None;
    while let Some(joined) = direct_tasks.join_next().await {
        match joined {
            Ok((scheme, Ok((status, ms)))) => {
                // 400 多半是「HTTP 服务收到 HTTPS 请求」，不采纳为 HTTPS
                if scheme == "https" && status != 400 {
                    https_hit = Some((ms, status));
                } else if scheme == "http" {
                    http_hit = Some((ms, status));
                }
            }
            Ok((_, Err(e))) => last_err = e,
            Err(_) => continue,
        }
    }
    if scheme_hint.is_none() {
        // 裸 IP:端口：HTTP 有有效应答优先（兼容 HTTP 端口误发 TLS 的场景）
        if let Some((ms, _)) = http_hit {
            return Ok(PortProbeHit {
                scheme: "HTTP".into(),
                latency_ms: ms,
            });
        }
    }
    if let Some((ms, _)) = https_hit.or(http_hit) {
        return Ok(PortProbeHit {
            scheme: if https_hit.is_some() { "HTTPS" } else { "HTTP" }.into(),
            latency_ms: ms,
        });
    }
    Err(last_err)
}

/// 【APP40 任务1】精准检测输入解析结果。
struct ProbeInput {
    ip: String,
    port: u16,
    /// 显式协议（http / https）；裸 `IP:端口` 为 None
    scheme: Option<String>,
    path: String,
}

/// 未输入端口时的友好提示（中文 / 英文）。
const PROBE_MISSING_PORT_MSG: &str =
    "⚠️ 请输入「IP:端口」格式进行精准检测（例如 192.168.10.253:8001）";

/// 【APP40 任务1】严格解析 `IP:端口` / `http(s)://IP:端口/path`：
/// - 显式 `http://` 未写端口 → 默认 80；显式 `https://` 未写端口 → 443；
/// - 【APP50 任务3】纯 IP（无端口且无协议头）→ 端口哨兵 0，探测阶段仅
///   依次尝试 http:80 → https:443（最多 2 次 Clash API 延迟测试），
///   绝不盲目扫描其他端口。
fn parse_probe_input(raw: &str) -> Result<ProbeInput, String> {
    let no_invisible = strip_invisible_and_non_ascii(raw);
    let first = no_invisible.split(';').next().unwrap_or("").trim();
    let (scheme, rest) = if let Some(r) = first.strip_prefix("https://") {
        (Some("https"), r)
    } else if let Some(r) = first.strip_prefix("http://") {
        (Some("http"), r)
    } else {
        (None, first.trim_start_matches("//"))
    };
    // 剥离路径与 CIDR 掩码
    let host_port = rest.split('/').next().unwrap_or("");
    let (host, port, path) = {
        let p = match rest.split_once('/') {
            Some((_, tail)) => format!("/{}", tail.trim_start_matches('/')),
            None => "/".to_string(),
        };
        // IPv6 字面量（[::1]:port）本项目不处理
        if host_port.contains('[') {
            return Err("暂不支持 IPv6 目标，请输入 IPv4:端口（如 192.168.10.253:8001）".into());
        }
        match host_port.rsplit_once(':') {
            Some((h, port_s)) if !h.is_empty() => {
                let parsed = port_s.parse::<u16>().ok().filter(|p| *p > 0);
                match parsed {
                    Some(port_num) => (h.to_string(), port_num, p.clone()),
                    None => {
                        if let Some(default) = p_scheme_default(scheme) {
                            (host_port.to_string(), default, p.clone())
                        } else {
                            return Err(PROBE_MISSING_PORT_MSG.into());
                        }
                    }
                }
            }
            _ => match p_scheme_default(scheme) {
                Some(default) => (host_port.to_string(), default, p.clone()),
                // 【APP50 任务3】纯 IP → 端口哨兵 0（默认探测 80/443）
                None => (host_port.to_string(), 0, p.clone()),
            },
        }
    };
    if host.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(format!("IP 地址格式无效: {host}"));
    }
    Ok(ProbeInput {
        ip: host,
        port,
        scheme: scheme.map(str::to_string),
        path,
    })
}

fn p_scheme_default(scheme: Option<&str>) -> Option<u16> {
    match scheme {
        Some("http") => Some(80),
        Some("https") => Some(443),
        _ => None,
    }
}

/// 【APP15 任务2】兼容旧调用：返回 (ip, 显式端口)。
/// 【APP50 任务3】纯 IP 的端口哨兵 0 在此映射回 None（语义：未指定端口）。
pub fn parse_probe_target(raw: &str) -> (String, Option<u16>) {
    match parse_probe_input(raw) {
        Ok(t) => (t.ip, if t.port == 0 { None } else { Some(t.port) }),
        Err(_) => {
            let no_invisible = strip_invisible_and_non_ascii(raw);
            let host = no_invisible
                .split(';')
                .next()
                .unwrap_or("")
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("")
                .to_string();
            (host, None)
        }
    }
}

/// 【APP11 任务2】判断 IPv4 是否落在任一 CIDR 网段内（按掩码位运算）。
fn ipv4_in_any_cidr(ip: std::net::Ipv4Addr, cidrs: &[String]) -> bool {
    let ipu = u32::from(ip);
    for c in cidrs {
        let Some((net_s, mask_s)) = c.split_once('/') else {
            continue;
        };
        if let (Ok(net), Ok(mask)) = (net_s.parse::<std::net::Ipv4Addr>(), mask_s.parse::<u8>()) {
            if mask > 32 {
                continue;
            }
            let m: u32 = if mask == 0 {
                0
            } else {
                u32::MAX << (32 - mask)
            };
            if (ipu & m) == (u32::from(net) & m) {
                return true;
            }
        }
    }
    false
}

/// 【APP40 任务1/3 / APP66 任务2】精准 `IP:端口` 智能检测：
///
/// - 强制 `IP:端口`（或 `http(s)://IP[:端口]`）：纯 IP 不发起任何扫描，
///   直接返回友好提示；
/// - 【APP66 任务2.2】**彻底删除**「目标不在已配置内网网段 → 拒绝检测」的
///   硬拦截：显式 profileId 优先，其次按网段匹配，最后归属第一个启用档案；
///   目标不在档案网段时自动推导 /24（`auto_cidr`）交由 IPC 层并入档案；
/// - 拒绝检测本机自身的 WireGuard 虚拟 IP；
/// - 仅对用户指定的**唯一端口**并发 HTTPS（忽略自签名证书）/ HTTP 探测，
///   必要时再做一次单端口 TCP 握手兜底，绝不触碰任何其他端口；
/// - On-Demand 命中本地同网段时，直接走物理网络并返回 ⚡ 提示；
/// - 【APP66 任务2.1】原子单飞 + 2200ms 硬超时：连续点击绝不堆积并发，
///   任何网络异常都必定在 2.2 秒内返回，100% 不挂起 IPC 通道。
pub async fn probe_intranet_ip(
    target_ip_raw: Option<&str>,
    api_addr: &str,
    api_secret: &str,
    is_running: bool,
    go_lan_enabled: bool,
    lan: &GoLanSettings,
    profile_id: Option<&str>,
    current_cidrs: &[String],
) -> GoLanProbeResult {
    use std::sync::atomic::{AtomicBool, Ordering};
    // 【APP66 任务2.1】原子单飞：上一次检测未结束时立即快速返回，
    // 防止连续点击把并发探测堆满 Tokio 工作线程（.ips 卡死根因之一）。
    static PROBE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
    struct InFlightGuard;
    impl Drop for InFlightGuard {
        fn drop(&mut self) {
            PROBE_IN_FLIGHT.store(false, Ordering::Release);
        }
    }
    if PROBE_IN_FLIGHT.swap(true, Ordering::AcqRel) {
        return GoLanProbeResult {
            reachable: false,
            target_ip: target_ip_raw.unwrap_or("").to_string(),
            latency_ms: None,
            message: "上一次内网检测尚未结束（最长 2.2 秒），请稍候再试".into(),
            auto_cidr: None,
        };
    }
    let _guard = InFlightGuard;
    // 【APP66 任务2.1】硬超时上限 2200ms：无论网络如何异常都必须返回
    match tokio::time::timeout(
        std::time::Duration::from_millis(2200),
        probe_intranet_ip_inner(
            target_ip_raw,
            api_addr,
            api_secret,
            is_running,
            go_lan_enabled,
            lan,
            profile_id,
            current_cidrs,
        ),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            let msg =
                "⚠️ 检测超时（2.2 秒）：目标无响应，请确认内网端口已开放或稍后重试".to_string();
            crate::core::logger::warn(crate::core::logger::MOD_GO_LAN, &msg);
            GoLanProbeResult {
                reachable: false,
                target_ip: target_ip_raw.unwrap_or("").to_string(),
                latency_ms: None,
                message: msg,
                auto_cidr: None,
            }
        }
    }
}

/// 内网检测的实际逻辑（由 `probe_intranet_ip` 以单飞 + 2.2s 超时包裹）。
async fn probe_intranet_ip_inner(
    target_ip_raw: Option<&str>,
    api_addr: &str,
    api_secret: &str,
    is_running: bool,
    go_lan_enabled: bool,
    lan: &GoLanSettings,
    profile_id: Option<&str>,
    current_cidrs: &[String],
) -> GoLanProbeResult {
    let log = crate::core::logger::MOD_GO_LAN;
    // 1. 严格解析输入（未带端口 → 直接提示，绝不扫描）
    let input = match target_ip_raw.map(parse_probe_input) {
        Some(Ok(input)) => input,
        Some(Err(msg)) => {
            crate::core::logger::info(log, &msg);
            return GoLanProbeResult {
                reachable: false,
                target_ip: target_ip_raw.unwrap_or("").to_string(),
                latency_ms: None,
                message: msg,
                auto_cidr: None,
            };
        }
        None => {
            return GoLanProbeResult {
                reachable: false,
                target_ip: String::new(),
                latency_ms: None,
                message: PROBE_MISSING_PORT_MSG.into(),
                auto_cidr: None,
            };
        }
    };
    let target_ip = input.ip.clone();
    let target_v4: std::net::Ipv4Addr = match target_ip.parse() {
        Ok(v4) => v4,
        Err(_) => {
            let message = format!("IP 地址格式无效: {target_ip}");
            crate::core::logger::warn(log, &message);
            return GoLanProbeResult {
                reachable: false,
                target_ip,
                latency_ms: None,
                message,
                auto_cidr: None,
            };
        }
    };

    // 2. 运行前置
    if !is_running {
        crate::core::logger::warn(log, "VPN 尚未启动，跳过内网检测");
        return GoLanProbeResult {
            reachable: false,
            target_ip: target_ip.clone(),
            latency_ms: None,
            message: "VPN 尚未启动，请先在仪表盘启动代理后再检测".into(),
            auto_cidr: None,
        };
    }
    if !go_lan_enabled {
        crate::core::logger::warn(log, "Go Lan 尚未开启，跳过内网检测");
        return GoLanProbeResult {
            reachable: false,
            target_ip: target_ip.clone(),
            latency_ms: None,
            message: "Go Lan 尚未开启，请先打开 Go Lan 开关".into(),
            auto_cidr: None,
        };
    }
    let mut profiles = enabled_profiles(lan);
    if profiles.is_empty()
        && lan.enabled
        && (lan.wg_config.is_some() || !lan.node_uri.trim().is_empty() || !lan.lan_cidrs.is_empty())
    {
        // 旧版单配置兜底（尚未执行 normalize_go_lan_settings 的调用方）
        let fallback = legacy_profile(lan);
        profiles.push((profile_tunnel_tag(&fallback), fallback));
    }
    if profiles.is_empty() {
        crate::core::logger::warn(log, "没有任何已启用的内网档案，跳过内网检测");
        return GoLanProbeResult {
            reachable: false,
            target_ip: target_ip.clone(),
            latency_ms: None,
            message: "没有已启用的内网档案，请先在 Go Lan 中启用一路内网".into(),
            auto_cidr: None,
        };
    }

    // 3. 本机虚拟 IP 不得作为检测目标
    let self_ips: Vec<String> = profiles
        .iter()
        .flat_map(|(_, p)| {
            let mut ips: Vec<String> = Vec::new();
            let local_addr = p
                .wg_config
                .as_ref()
                .map(|wg| wg.local_ip.as_str())
                .unwrap_or("");
            ips.extend(
                parse_all_wg_local_addresses(local_addr)
                    .0
                    .into_iter()
                    .map(|a| a.split('/').next().unwrap_or("").to_string()),
            );
            if let Some(p2p) = p.p2p_config.as_ref() {
                let p2p_ip = p2p
                    .client_wg_address
                    .trim()
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .to_string();
                if !p2p_ip.is_empty() {
                    ips.push(p2p_ip);
                }
            }
            ips
        })
        .filter(|s| !s.is_empty())
        .collect();
    if self_ips.iter().any(|s| s == &target_ip) {
        let msg = format!(
            "不能检测本机自身的虚拟 IP ({target_ip})，请输入内网设备 IP（如 192.168.10.253:8001）"
        );
        crate::core::logger::warn(log, &msg);
        return GoLanProbeResult {
            reachable: false,
            target_ip,
            latency_ms: None,
            message: msg,
            auto_cidr: None,
        };
    }

    // 4. 归属档案 + 是否触发 On-Demand 同局域网直连
    // 【APP66 任务2.2】彻底删除「目标不在已配置网段 → 拒绝检测」的硬拦截：
    // 用户在多网卡 WG 宿主机上检测另一张网卡的 IP 时，绝不能报
    // 「检测 IP 不在允许的网段」。归属顺序：显式 profileId > 网段匹配 >
    // 第一个启用档案；未覆盖时自动推导 /24 交 IPC 层并入档案并热更新。
    let physical_ips = detect_physical_lan_ipv4s();
    let Some(owner) = resolve_probe_owner(
        &profiles,
        target_v4,
        profile_id,
        current_cidrs,
        &physical_ips,
    ) else {
        let msg = "没有已启用的内网档案，请先在 Go Lan 中启用一路内网".to_string();
        crate::core::logger::warn(log, &msg);
        return GoLanProbeResult {
            reachable: false,
            target_ip,
            latency_ms: None,
            message: msg,
            auto_cidr: None,
        };
    };
    let ProbeOwner {
        tag,
        profile,
        tunnel,
        direct,
        bypassed,
        auto_cidr,
    } = owner;
    if let Some(cidr) = auto_cidr.as_deref() {
        crate::core::logger::info(
            log,
            &format!(
                "目标 IP {target_ip} 不在档案「{}」已配置网段内，自动识别为 {cidr} 并加入路由",
                profile.name
            ),
        );
    }
    if bypassed {
        crate::core::logger::info(
            log,
            &format!(
                "⚡ On-Demand 智能直连已触发：档案「{}」命中本机局域网 {:?}，跳过 WG 隧道（网段 {:?}，其余隧道 {:?}）",
                profile.name, physical_ips, direct, tunnel
            ),
        );
    }

    let scheme_hint = input.scheme.as_deref();
    // 【APP50 任务3】端口哨兵 0（纯 IP）→ 展示 80/443
    let port_desc = if input.port == 0 {
        "80/443".to_string()
    } else {
        input.port.to_string()
    };
    crate::core::logger::info(
        log,
        &format!(
            "正在检测内网目标: {target_ip}:{port_desc}{}（出站 {tag}）...",
            scheme_hint.map(|s| format!(" [{s}]")).unwrap_or_default()
        ),
    );

    // 5. 探测：On-Demand 直连 → 仅直连；否则 Clash API → 直连 → 单端口 TCP
    // 【APP50 任务3】纯 IP（端口哨兵 0）：仅依次探测 http:80 → https:443
    // （最多 2 次 Clash API 延迟测试，绝不盲目扫描其他端口），首次成功即返回
    // 【APP66 任务2.1】单端口探测与 Web 探测**并发**：2.2 秒硬超时内仍能
    // 完成非 Web 端口（3389/22/445…）的 TCP 握手判定，绝不因串行等待超时。
    let mut result: Result<PortProbeHit, String> = if input.port == 0 {
        let mut r = Err("未发起探测".to_string());
        for (scheme, port) in [("http", 80u16), ("https", 443u16)] {
            r = if bypassed {
                probe_web_protocols_direct_only(&target_ip, port, Some(scheme), &input.path).await
            } else {
                probe_web_protocols(
                    &target_ip,
                    port,
                    Some(scheme),
                    &input.path,
                    api_addr,
                    api_secret,
                    &tag,
                )
                .await
            };
            if r.is_ok() {
                break;
            }
        }
        r
    } else if bypassed {
        probe_web_protocols_direct_only(&target_ip, input.port, scheme_hint, &input.path).await
    } else {
        let (web, tcp) = tokio::join!(
            probe_web_protocols(
                &target_ip,
                input.port,
                scheme_hint,
                &input.path,
                api_addr,
                api_secret,
                &tag,
            ),
            probe_single_port_tcp(&target_ip, input.port)
        );
        // 非 Web 端口（3389 / 22 / 445…）握手成功同样视为可达，绝不扫描其他端口
        web.or_else(|_| {
            tcp.map(|ms| PortProbeHit {
                scheme: "TCP".into(),
                latency_ms: ms,
            })
        })
    };
    if result.is_err() && !bypassed && input.port != 0 {
        // 非 Web 端口（3389 / 22 / 445…）单端口握手兜底，绝不扫描其他端口
        if let Ok(ms) = probe_single_port_tcp(&target_ip, input.port).await {
            result = Ok(PortProbeHit {
                scheme: "TCP".into(),
                latency_ms: ms,
            });
        }
    }
    match result {
        Ok(hit) => {
            // 【APP50 任务3】彻底删除「延迟 ≤1ms 误判拦截」：真实内网或高速隧道
            // 完全可能是 1~5ms；超时的真实特征是 Clash API HTTP 非 200 /
            // delay 字段缺失或为 0（probe_clash_delay_for_tag 已严格拦截，
            // 只有 HTTP 200 且 delay > 0 才会走到这里）。
            let shown_port = if input.port == 0 {
                if hit.scheme.eq_ignore_ascii_case("https") {
                    443
                } else {
                    80
                }
            } else {
                input.port
            };
            let od_note = if bypassed {
                "（⚡ On-Demand 同局域网直连，已自动跳过隧道）"
            } else {
                ""
            };
            let auto_note = auto_cidr
                .as_deref()
                .map(|c| format!("（已自动识别网段 {c} 并持久化）"))
                .unwrap_or_default();
            let msg = format!(
                "✅ 已通过「{}」隧道连通 {}://{target_ip}:{shown_port}{od_note} · 延迟 {} ms{auto_note}",
                profile.name, hit.scheme, hit.latency_ms
            );
            crate::core::logger::info(log, &msg);
            GoLanProbeResult {
                reachable: true,
                target_ip,
                latency_ms: Some(hit.latency_ms),
                message: msg,
                auto_cidr,
            }
        }
        Err(_) => {
            // 【APP50 任务3】明确失败文案：含档案名；纯 IP 时不带端口号
            let target_desc = if input.port == 0 {
                target_ip.clone()
            } else {
                format!("{target_ip}:{}", input.port)
            };
            let msg = format!(
                "❌ 未能通过「{}」隧道连通 {target_desc}（握手或目标端口响应超时，请确认 WG 配置及目标端口已开放）",
                profile.name
            );
            crate::core::logger::warn(log, &msg);
            GoLanProbeResult {
                reachable: false,
                target_ip,
                latency_ms: None,
                message: msg,
                auto_cidr,
            }
        }
    }
}

/// 【APP40 任务3】On-Demand 直连模式下只走物理网络的应用层探测
/// （目标网段已进入 iOS excludedRoutes，不经过 utun）。
async fn probe_web_protocols_direct_only(
    ip: &str,
    port: u16,
    scheme_hint: Option<&str>,
    path: &str,
) -> Result<PortProbeHit, String> {
    let schemes: Vec<&str> = match scheme_hint {
        Some(s) => vec![s],
        None => vec!["http", "https"],
    };
    let mut tasks: tokio::task::JoinSet<(String, Result<(u16, u64), String>)> =
        tokio::task::JoinSet::new();
    for scheme in &schemes {
        let (ip_o, path_o) = (ip.to_string(), path.to_string());
        let scheme_o = scheme.to_string();
        tasks.spawn(async move {
            let res = probe_app_layer(&ip_o, port, &scheme_o, &path_o).await;
            (scheme_o, res)
        });
    }
    let mut http_hit: Option<u64> = None;
    let mut https_hit: Option<u64> = None;
    let mut last_err = String::from("直连探测超时");
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((scheme, Ok((status, ms)))) => {
                if scheme == "https" && status != 400 {
                    https_hit = Some(ms);
                } else if scheme == "http" {
                    http_hit = Some(ms);
                }
            }
            Ok((_, Err(e))) => last_err = e,
            Err(_) => continue,
        }
    }
    if scheme_hint.is_none() {
        if let Some(ms) = http_hit {
            return Ok(PortProbeHit {
                scheme: "HTTP".into(),
                latency_ms: ms,
            });
        }
    }
    if let Some(ms) = https_hit.or(http_hit) {
        return Ok(PortProbeHit {
            scheme: if https_hit.is_some() { "HTTPS" } else { "HTTP" }.into(),
            latency_ms: ms,
        });
    }
    Err(last_err)
}

// ---------------------------------------------------------------- 出站构建

/// 将 WgManualConfig 构建为 sing-box WireGuard 出站（APP-6 任务2）。
/// 私钥/对端公钥必须通过 normalize_wg_key 校验（32 字节标准重编码），
/// 否则返回 None——**严禁**把空串、未解码的 `%3D` 或长度不对的密钥写入
/// 生成的 prism_config.json，防止内核 decode base64 失败导致启动崩溃。
/// 可选 pre_shared_key 仅在通过校验时写入；无效 PSK 忽略并给出警告。
///
/// 【APP6 任务2】统一改回 sing-box v1.11.3 **顶层单节点模式**（connect=true）：
/// - 顶层直接写 `server` / `server_port` / `peer_public_key` / `pre_shared_key`，
///   **严禁 `peers` 数组**——peers 模式走 ListenPacket("udp","") 双栈非连接
///   Socket，在 iOS 扩展沙盒被 NECP 拦截报
///   `listen outbound packet connection: operation not permitted`；
/// - 顶层单节点走 DialContext("udp4", server:port) 连接型 Socket，可穿透；
/// - **严禁 `allowed_ips` / `persistent_keepalive_interval`**——顶层
///   LegacyWireGuardOutbound 与 peers 元素均不支持这些字段，写入直接
///   `json: unknown field` 拒绝启动；
/// - 【IPA9 任务4.3】移除 `inet4_bind_address`：5G 蜂窝网络下写入物理
///   网卡 IP（如 10.66.92.229）会导致 `dial tcp 10.66.92.229:0->8.8.4.4:853:
///   i/o timeout`；改用 `domain_strategy: ipv4_only` + 扩展侧
///   prism_protect_socket 绑定物理网卡即可保证纯 IPv4 Socket 不被 EPERM。
fn wg_outbound_value(wg: &WgManualConfig, warnings: &mut Vec<String>, tag: &str) -> Option<Value> {
    let private_key = normalize_wg_key(&wg.private_key)?;
    let peer_public_key = normalize_wg_key(&wg.peer_public_key)?;
    // APP-8 任务2：预解析 WireGuard 对端域名为 IP——内核 post-start 阶段
    // 对 wireguard 出站必须同步解析 server 域名，若 dns-direct(-bak) 解析
    // 被 RST 会中断整个 VPN 启动。提前把 server 换成 IP，post-start 零 DNS
    // 请求、瞬时启动；解析失败则原样保留域名（扩展侧还有兜底重试）。
    // 【APP-11B】先剔除 \u2060 等隐形字符再解析
    let server = resolve_endpoint_host_to_ip(&strip_invisible_and_non_ascii(&wg.server));
    // 【APP21 任务3.1】local_address 完整保留全部合法地址（严禁只取第 1 个）：
    // 服务端专门分配的第 2 个地址（如 192.168.10.222/24）是访问同网段内网
    // （飞牛 NAS 192.168.10.253）时必须使用的同网段源 IP——丢弃后只能用
    // 跨网段的 10.196.0.2 做源 IP，NAS 回包受阻。内核按最长前缀匹配自动
    // 选源 IP，与官方 WireGuard 客户端 100% 一致。
    let (local_addrs, _extra_lan_cidrs) = parse_all_wg_local_addresses(&wg.local_ip);
    let local_addrs = if local_addrs.is_empty() {
        vec!["10.0.0.2/24".to_string()]
    } else {
        local_addrs
    };
    let local_addrs_log = local_addrs.join(", ");
    let mut outbound = json!({
        "type": "wireguard",
        "tag": tag,
        "server": server,
        "server_port": wg.server_port,
        "peer_public_key": peer_public_key,
        "private_key": private_key,
        "local_address": local_addrs,
        // iOS 关闭 IPv6 时双栈 Socket 绑定 IPv4 网卡会被 EPERM 拒绝，
        // 强制 ipv4_only 保证 UDP（WireGuard）可正常发握手包；
        // 物理网卡绑定由扩展侧 prism_protect_socket 动态完成，
        // 不再写死 inet4_bind_address（5G 蜂窝下会引发 i/o timeout）。
        "domain_strategy": "ipv4_only",
    });
    if let Some(psk) = &wg.pre_shared_key {
        match normalize_wg_key(psk) {
            Some(valid) => outbound["pre_shared_key"] = Value::String(valid),
            None if !psk.trim().is_empty() => {
                warnings.push("预共享密钥格式无效，已忽略（不影响连接）".into());
            }
            None => {}
        }
    }
    // 【APP48 任务1.2】内核 JSON 的 go-lan-home MTU 无条件锁死 1380（用户
    // 保存的 wg_config.mtu 保持不变），并附加 connect_timeout 5s。
    let mtu = GO_LAN_RUNTIME_MTU;
    outbound["mtu"] = json!(mtu);
    outbound["connect_timeout"] = json!("5s");
    // 【APP60 任务3.4】workers 4：WireGuard 加解密分散到 4 个 worker，
    // 多核并行，大文件传输吞吐不再被单核软中断打满
    outbound["workers"] = json!(4);
    crate::core::logger::info(
        crate::core::logger::MOD_GO_LAN,
        &format!(
            "已构建 {tag} 顶层单节点出站: {}:{}（隧道地址 {local_addrs_log}，运行时 MTU 1380 / MSS 1340）",
            outbound["server"].as_str().unwrap_or("?"),
            wg.server_port
        ),
    );
    Some(outbound)
}

/// 【APP6 任务2】把历史 peers 数组结构的 wireguard 出站归一化为顶层单节点：
/// 将 peers[0] 的 server / server_port / public_key(→peer_public_key) /
/// pre_shared_key 提升到顶层，删除 peers / allowed_ips /
/// persistent_keepalive_interval。用于 Managed 远端缓存等历史数据兜底。
fn normalize_wg_outbound_to_single_node(outbound: &mut Value) {
    let is_wg = outbound.get("type").and_then(Value::as_str) == Some("wireguard");
    if !is_wg {
        return;
    }
    let peer = outbound
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first().cloned());
    if let Some(peer) = peer {
        let obj = outbound.as_object_mut().expect("wg outbound is object");
        if !obj.contains_key("server") {
            if let Some(s) = peer.get("server") {
                obj.insert("server".into(), s.clone());
            }
        }
        if !obj.contains_key("server_port") {
            if let Some(p) = peer.get("server_port") {
                obj.insert("server_port".into(), p.clone());
            }
        }
        if !obj.contains_key("peer_public_key") {
            if let Some(pk) = peer.get("public_key") {
                obj.insert("peer_public_key".into(), pk.clone());
            }
        }
        if !obj.contains_key("pre_shared_key") {
            if let Some(psk) = peer.get("pre_shared_key") {
                obj.insert("pre_shared_key".into(), psk.clone());
            }
        }
        obj.remove("peers");
    }
    if let Some(obj) = outbound.as_object_mut() {
        obj.remove("allowed_ips");
        obj.remove("persistent_keepalive_interval");
    }
}

/// 为无公网穿透档案构造 sing-box 顶层单节点 WireGuard 出站：
/// - 桌面端：指向本机回环 P2P/中继桥 `127.0.0.1:<local_mux_port>`（由 `go_lan_p2p` 承载 5 级自适应通道）；
///   未启动运行时桥时（如纯配置单测），若配置了公网直连地址且策略非 `relay_only` 则使用公网直连，否则使用占位端口。
/// - 移动端（iOS / Android）：输出 `127.0.0.1:<placeholder_port>`，由 VPN 进程内 Go `golan_p2p.go`
///   在 `PrismVPNStart` 时动态绑定真实端口并原地重写，保证 iOS 锁屏挂起主 App 后隧道仍常驻不断流。
fn p2p_outbound_value(
    p2p: &GoLanP2pConfig,
    tag: &str,
    idx: usize,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    if !p2p.is_usable() {
        warnings.push(format!("无公网穿透档案 {tag} 参数不完整，请重新拉取配置"));
        return None;
    }
    let private_key = normalize_wg_key(&p2p.client_private_key)?;
    let peer_public_key = normalize_wg_key(&p2p.gateway_wg_pubkey)?;
    let policy = crate::core::go_lan_p2p::normalize_transport_policy(&p2p.transport_policy);
    let placeholder_port = 51890 + (idx as u16 % 100);

    #[cfg(any(target_os = "ios", target_os = "android"))]
    let (server, server_port) = ("127.0.0.1".to_string(), placeholder_port);

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    let (server, server_port) = if let Some(port) = crate::core::go_lan_p2p::get_local_mux_port(tag)
    {
        ("127.0.0.1".to_string(), port)
    } else if policy != crate::core::go_lan_p2p::POLICY_RELAY_ONLY
        && let Some((host, port)) = crate::core::go_lan_p2p::split_host_port(&p2p.gateway_direct)
    {
        (resolve_endpoint_host_to_ip(&host), port)
    } else {
        ("127.0.0.1".to_string(), placeholder_port)
    };

    let (local_addrs, _) = parse_all_wg_local_addresses(&p2p.client_wg_address);
    let local_addrs = if local_addrs.is_empty() {
        vec!["100.118.1.2/24".to_string()]
    } else {
        local_addrs
    };

    let outbound = json!({
        "type": "wireguard",
        "tag": tag,
        "server": server,
        "server_port": server_port,
        "peer_public_key": peer_public_key,
        "private_key": private_key,
        "local_address": local_addrs,
        "domain_strategy": "ipv4_only",
        "mtu": GO_LAN_RUNTIME_MTU,
        "connect_timeout": "5s",
        "workers": 4,
    });
    crate::core::logger::info(
        crate::core::logger::MOD_GO_LAN,
        &format!(
            "已构建无公网穿透出站 {tag} → {}:{}（策略={policy}，运行时 MTU 1380）",
            outbound["server"].as_str().unwrap_or("?"),
            server_port
        ),
    );
    Some(outbound)
}

/// 【APP40 任务2】构建全部启用档案的出站（每个档案一个独立出站，手动与无公网穿透严格按档案隔离）。
pub fn build_outbounds(lan: &GoLanSettings) -> (Vec<Value>, Vec<String>) {
    let mut outbounds: Vec<Value> = Vec::new();
    let mut warnings = Vec::new();
    if !lan.enabled {
        return (outbounds, warnings);
    }
    let profiles = enabled_profiles(lan);
    if profiles.is_empty() {
        // 旧版兜底（尚未 normalize 的单配置）
        let mut legacy = lan.clone();
        legacy.enabled = true;
        let tag = profile_tunnel_tag(&legacy_profile(lan));
        let (ob, mut w) = build_outbound_with_tag(&legacy, &tag);
        warnings.append(&mut w);
        if let Some(ob) = ob {
            outbounds.push(ob);
        }
        return (outbounds, warnings);
    }
    for (i, (tag, profile)) in profiles.iter().enumerate() {
        let effective_mode = profile.mode.as_deref().unwrap_or(lan.mode.as_str());
        if effective_mode == "managed"
            && let Some(p2p) = profile.p2p_config.as_ref()
            && p2p.is_usable()
        {
            if let Some(ob) = p2p_outbound_value(p2p, tag, i, &mut warnings) {
                outbounds.push(ob);
                continue;
            }
        }
        let temp = GoLanSettings {
            enabled: true,
            node_uri: if effective_mode == "managed" {
                profile.node_uri.clone()
            } else {
                profile.node_uri.clone()
            },
            wg_config: if effective_mode == "managed" {
                None
            } else {
                profile.wg_config.clone()
            },
            lan_cidrs: profile.lan_cidrs.clone(),
            // 优先使用本档案独立缓存出站；仅当旧版未迁移档案（mode=None 或首项 managed）时兜底顶层缓存
            cached_managed_outbound: profile.cached_outbound.clone().or_else(|| {
                if effective_mode == "managed" && i == 0 {
                    lan.cached_managed_outbound.clone()
                } else {
                    None
                }
            }),
            ..Default::default()
        };
        let (ob, mut w) = build_outbound_with_tag(&temp, tag);
        warnings.append(&mut w);
        if let Some(ob) = ob {
            outbounds.push(ob);
        }
    }
    (outbounds, warnings)
}

/// 兼容旧接口：返回第一个启用档案的出站。
pub fn build_outbound(lan: &GoLanSettings) -> (Option<Value>, Vec<String>) {
    let (mut outbounds, warnings) = build_outbounds(lan);
    (outbounds.drain(..).next(), warnings)
}

/// 构建单个回家出站（指定 tag）；配置无效返回 (None, 警告)
pub fn build_outbound_with_tag(lan: &GoLanSettings, tag: &str) -> (Option<Value>, Vec<String>) {
    let mut warnings = Vec::new();
    if !lan.enabled {
        return (None, warnings);
    }
    // 1. 手动 WireGuard：密钥一律先规范化校验，无效必填密钥 → 不注入
    if let Some(wg) = &lan.wg_config {
        if !wg.server.trim().is_empty() {
            if let Some(outbound) = wg_outbound_value(wg, &mut warnings, tag) {
                return (Some(outbound), warnings);
            }
            if normalize_wg_key(&wg.private_key).is_none()
                || normalize_wg_key(&wg.peer_public_key).is_none()
            {
                warnings.push(
                    "WireGuard 私钥/对端公钥不是合法的 32 字节密钥，已忽略（请检查是否带引号或未解码）"
                        .into(),
                );
            }
        }
        warnings.push("WireGuard 配置不完整（服务器/私钥/对端公钥缺失），已忽略".into());
    }
    // 2. 手动分享链接：wireguard:// / wg:// / wg-quick .conf 走专用解析器
    //    （密钥先 URL 解码 + normalize_wg_key 规范化），其余协议交给通用 uri_parser
    //    【APP-11B】先剔除 \u2060 等隐形字符再解析
    let cleaned_uri = strip_invisible_and_non_ascii(&lan.node_uri);
    if !cleaned_uri.is_empty() {
        let uri = cleaned_uri.as_str();
        if uri.starts_with("wireguard://") || uri.starts_with("wg://") {
            match parse_wireguard_uri(uri) {
                Ok(wg) => {
                    if let Some(outbound) = wg_outbound_value(&wg, &mut warnings, tag) {
                        return (Some(outbound), warnings);
                    }
                }
                Err(e) => warnings.push(format!("wireguard:// 链接解析失败: {e}")),
            }
        } else if uri.contains("[Interface]") {
            match parse_wireguard_conf(uri) {
                Ok(wg) => {
                    if let Some(outbound) = wg_outbound_value(&wg, &mut warnings, tag) {
                        return (Some(outbound), warnings);
                    }
                }
                Err(e) => warnings.push(format!(".conf 解析失败: {e}")),
            }
        } else {
            match uri_parser::parse_line(&cleaned_uri) {
                Ok(Some(node_value)) => match serde_json::from_value::<ClashNode>(node_value) {
                    Ok(node) => match node_to_outbound(&node) {
                        Some((mut outbound, warn)) => {
                            if let Some(w) = warn {
                                warnings.push(w);
                            }
                            outbound["tag"] = json!(tag);
                            return (Some(outbound), warnings);
                        }
                        None => warnings.push("回家链接节点类型不受支持或密钥无效，已忽略".into()),
                    },
                    Err(e) => warnings.push(format!("回家链接解析失败: {e}")),
                },
                Ok(None) => warnings.push("回家链接为空或不支持的协议".into()),
                Err(e) => warnings.push(format!("回家链接解析失败: {e}")),
            }
        }
    }
    // 3. Managed 缓存的出站（历史缓存可能带 URL 编码密钥，同样兜底规范化；
    // 【APP6 任务2】历史 peers 结构统一归一化为顶层单节点）
    if let Some(cached) = &lan.cached_managed_outbound {
        let mut outbound = cached.clone();
        if let Some(t) = outbound.get("type").and_then(Value::as_str) {
            if t == "wireguard" {
                normalize_wg_outbound_to_single_node(&mut outbound);
                for key in ["private_key", "peer_public_key"] {
                    if let Some(raw) = outbound.get(key).and_then(Value::as_str) {
                        if let Some(valid) = normalize_wg_key(raw) {
                            outbound[key] = json!(valid);
                        }
                    }
                }
                if let Some(psk) = outbound.get("pre_shared_key").cloned() {
                    match psk.as_str().and_then(normalize_wg_key) {
                        Some(valid) => outbound["pre_shared_key"] = json!(valid),
                        // 损坏/未解码的 PSK 直接移除，绝不写入非法值
                        None => {
                            if let Some(obj) = outbound.as_object_mut() {
                                obj.remove("pre_shared_key");
                            }
                        }
                    }
                }
            }
            outbound["tag"] = json!(tag);
            return (Some(outbound), warnings);
        }
    }
    (None, warnings)
}

// ---------------------------------------------------------------- 规则合成

/// 【APP-11B 任务1.1】通用可见 ASCII 提纯：仅保留 0x21..=0x7E 可见字符，
/// 物理剔除空格、`\u2060` Word Joiner、`\u200B..\u200F` 零宽字符、`\uFEFF`
/// BOM、换行符及一切非 ASCII 字符。从微信/网页长按复制配置时 iOS 剪贴板
/// 常塞入零宽字符，`.trim()` 只清理 Whitespace 无法去除它们。
pub fn strip_invisible_and_non_ascii(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii() && (*c as u8) >= 0x21 && (*c as u8) <= 0x7E)
        .collect()
}

/// 【APP-11B 任务1.1】IP/CIDR 前缀提纯与严格校验。
///
/// 第一步仅保留合法 IP 字符（hex + `.` `:` `/`），100% 物理剥离 `\u2060`
/// 等隐藏符号——`"10.195.0.2/32\u{2060}"` → `"10.195.0.2/32"`；
/// 第二步不含 `/` 时自动补默认前缀（IPv6 恒 /64）；
/// 第三步用 `IpAddr` + 位数范围（v4 0..=32 / v6 0..=128）严格解析后
/// 重新格式化返回标准字符串。解析失败返回 None（调用方应忽略并告警）。
pub fn sanitize_ip_prefix(raw: &str, default_prefix_v4: u8) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit() || *c == '.' || *c == ':' || *c == '/')
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let (addr_s, bits) = match cleaned.split_once('/') {
        Some((a, b)) => (a.to_string(), b.parse::<u8>().ok()?),
        None => {
            if cleaned.contains(':') {
                (cleaned.clone(), 64u8)
            } else {
                (cleaned.clone(), default_prefix_v4.min(32))
            }
        }
    };
    let addr = addr_s.parse::<std::net::IpAddr>().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if bits > max {
        return None;
    }
    Some(format!("{addr}/{bits}"))
}

/// 【APP21 任务3.1】完整解析 WireGuard Local Address 的全部地址，支持
/// 逗号/分号/中文标点/换行/空白分隔（如 `"10.196.0.2/32, 192.168.10.222/24"`）。
///
/// 规则：
/// - 逐项清除零宽字符后保留其主机 IP 与前缀位数（掩码缺失补 `/24`；
///   输入框截断写成的 `/2` 等 `< 8` 的掩码自动修正还原为 `/24`）；
/// - **只有 1 个地址**时（如 `"10.196.0.2/32"`）统一转为 `/24`
///   （协议栈需同子网前缀识别链路内邻居）；
/// - **多个地址**时完整保留所有合法项的原前缀
///   （`vec!["10.196.0.2/32", "192.168.10.222/24"]`）——第 2 个地址是
///   服务端分配的同网段源 IP，访问 `192.168.10.253` 时内核按最长前缀
///   匹配自动选用 `192.168.10.222`，与官方 WireGuard 客户端一致；
///
/// 返回：
/// - 第 1 个：全部合法 IPv4 CIDR 地址（可能为空，调用方兜底）；
/// - 第 2 个：每个地址对应的 `/24` 网段（去重），并入回家路由 `ip_cidr`。
pub fn parse_all_wg_local_addresses(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut addrs: Vec<String> = Vec::new();
    let mut lan_cidrs: Vec<String> = Vec::new();
    // 先按分隔符切分，再逐项提纯 —— 不能先 strip 空白，否则
    // "10.0.0.2/32 192.168.10.222/24" 会被粘成一个串。
    for token in raw.split(|c: char| {
        c == ',' || c == ';' || c == '\u{FF0C}' || c == '\u{FF1B}' || c.is_whitespace()
    }) {
        let Some(clean) = sanitize_ip_prefix(token, 24) else {
            continue;
        };
        let (ip_s, bits_s) = clean.split_once('/').unwrap_or((clean.as_str(), "24"));
        let Ok(ip) = ip_s.parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        let mut bits: u8 = bits_s.parse().unwrap_or(24);
        // 输入框截断（如 192.168.10.222/2）产生 < 8 的掩码无意义，还原 /24
        if bits < 8 {
            bits = 24;
        }
        let cidr = format!("{ip_s}/{bits}");
        if !addrs.contains(&cidr) {
            addrs.push(cidr);
        }
        let net = network_of_v4(ip, 24);
        if !lan_cidrs.contains(&net) {
            lan_cidrs.push(net);
        }
    }
    // 只有 1 个地址时统一 /24（gVisor/system 栈识别同子网邻居需要）
    if addrs.len() == 1 {
        let ip_s = addrs[0].split('/').next().unwrap_or("").to_string();
        addrs[0] = format!("{ip_s}/24");
    }
    (addrs, lan_cidrs)
}

/// 【APP15 任务1.1 / APP21 任务3.1】解析 WireGuard Local Address。
///
/// 返回：
/// - 第 1 个：主隧道地址（第 1 个地址，**统一 `/24`**）；
/// - 第 2 个：所有地址对应的 `/24` 回家网段（去重）。
///
/// 解析失败（无任何合法 IPv4）时主地址兜底 `10.0.0.2/24`。
pub fn parse_wg_local_addresses(raw: &str) -> (String, Vec<String>) {
    let (addrs, lan_cidrs) = parse_all_wg_local_addresses(raw);
    let primary = addrs
        .first()
        .map(|a| {
            let ip_s = a.split('/').next().unwrap_or("");
            format!("{ip_s}/24")
        })
        .unwrap_or_else(|| "10.0.0.2/24".to_string());
    (primary, lan_cidrs)
}

/// 【APP-11 任务1.1】规范化回家内网网段列表。
///
/// 用户常见填法是不带掩码的单个 IP（`192.168.1.1`）或主机位非零的 CIDR
/// （`192.168.1.1/24`）。前者交给内核会解析失败/匹配不到网段，后者会被
/// `netip.Prefix` 规范化成 `192.168.1.0/24` 但仍需保留精确主机路由。
/// 处理策略：
/// - 纯 IP（无 `/`）→ 同时产出 `/32` 精确路由与对应 `/24` 网段；
/// - CIDR 主机位非零 → 保留原精确 `/32` + 归一化后的网络前缀；
/// - 已规范的 CIDR → 原样保留；
/// - 最后自动并入 WireGuard 虚拟子网（local_address 推导）。
pub(crate) fn normalize_cidr_list(cidrs: &[String], local_addr: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |v: String| {
        if !v.is_empty() && !out.contains(&v) {
            out.push(v);
        }
    };
    for raw in cidrs {
        // 【APP-11B 任务1.1】先经 sanitize_ip_prefix 剔除 \u2060 等隐形字符、
        // 无掩码自动补 /24、严格校验；清洗后无法解析的条目直接丢弃
        let Some(clean) = sanitize_ip_prefix(raw, 24) else {
            continue;
        };
        let (ip_s, mask_s) = clean.split_once('/').unwrap_or((clean.as_str(), ""));
        if let (Ok(ip), Ok(mask)) = (ip_s.parse::<std::net::Ipv4Addr>(), mask_s.parse::<u8>()) {
            if mask >= 32 {
                // 精确主机路由原样保留
                push(clean.clone());
            } else {
                // 主机位非零：保留精确 /32 并归一化为网络前缀
                let net = network_of_v4(ip, mask);
                if net != format!("{ip}/{mask}") {
                    push(format!("{ip}/32"));
                }
                push(net);
            }
        } else {
            // IPv6 或其他已校验格式原样保留
            push(clean);
        }
    }
    // 【APP15 任务1.1】local_address 可能是逗号分隔的多个地址，其中每个
    // 地址对应的 /24 网段都必须并入回家网段，否则第 2 个地址所在内网
    // （如 192.168.10.0/24）永远不会走隧道。
    let (_primary, extra_cidrs) = parse_wg_local_addresses(local_addr);
    for c in extra_cidrs {
        push(c);
    }
    if let Some(virtual_cidr) = extract_virtual_subnet(local_addr) {
        push(virtual_cidr);
    }
    out
}

/// 计算 IPv4 网络前缀（掩码 0..=32），如 192.168.1.1/24 → 192.168.1.0/24
fn network_of_v4(ip: std::net::Ipv4Addr, mask: u8) -> String {
    let mask = mask.min(32);
    let bits = u32::from(ip);
    let net_mask: u32 = if mask == 0 {
        0
    } else {
        u32::MAX << (32 - mask)
    };
    format!("{}/{mask}", std::net::Ipv4Addr::from(bits & net_mask))
}

/// 【APP40 任务2】合成全部启用档案的回家路由规则：
/// - 最顶部先插入 On-Demand 命中本机局域网的 `direct` 规则；
/// - 随后每个启用档案一条 `ip_cidr → go-lan-{tag}`（按档案顺序）。
/// 这些规则必须插在 `geosite: private` / `ip_is_private -> direct` 之前。
pub(crate) fn go_lan_route_rules(lan: &GoLanSettings) -> (Vec<Value>, Vec<String>) {
    let mut rules = Vec::new();
    let mut warnings = Vec::new();
    if !lan.enabled {
        return (rules, warnings);
    }
    let profiles = enabled_profiles(lan);
    if profiles.is_empty() {
        // 旧版兜底（尚未 normalize 的单配置）
        let legacy_profile = legacy_profile(lan);
        let legacy_tag = profile_tunnel_tag(&legacy_profile);
        let (tunnel, direct) =
            split_profile_cidrs_for_on_demand(&legacy_profile, &detect_physical_lan_ipv4s());
        if !direct.is_empty() {
            rules.push(json!({ "ip_cidr": direct, "outbound": "direct" }));
        }
        if !tunnel.is_empty() {
            rules.push(json!({ "ip_cidr": tunnel, "outbound": legacy_tag }));
        }
        for raw in &lan.lan_cidrs {
            if sanitize_ip_prefix(raw, 24).is_none()
                && !strip_invisible_and_non_ascii(raw).is_empty()
            {
                warnings.push(format!("无效网段「{}」已忽略", raw.trim()));
            }
        }
        let domains = cleaned_lan_domains(lan);
        if !domains.is_empty() {
            rules.push(json!({ "domain_suffix": domains, "outbound": legacy_tag }));
        }
        return (rules, warnings);
    }

    let physical_ips = detect_physical_lan_ipv4s();
    let mut bypassed: Vec<String> = Vec::new();
    let mut per_tunnel: Vec<(String, Vec<String>)> = Vec::new();
    for (tag, profile) in &profiles {
        for raw in &profile.lan_cidrs {
            if sanitize_ip_prefix(raw, 24).is_none()
                && !strip_invisible_and_non_ascii(raw).is_empty()
            {
                warnings.push(format!(
                    "档案「{}」无效网段「{}」已忽略",
                    profile.name,
                    raw.trim()
                ));
            }
        }
        let (tunnel, direct) = split_profile_cidrs_for_on_demand(profile, &physical_ips);
        if !direct.is_empty() {
            if !physical_ips.is_empty() {
                crate::core::logger::info(
                    crate::core::logger::MOD_GO_LAN,
                    &format!(
                        "⚡ On-Demand 智能直连已触发：检测到本机处于局域网 {:?}，档案「{}」已自动跳过 WG 隧道改走局域网直连（网段: {:?}）",
                        physical_ips, profile.name, direct
                    ),
                );
            }
            for c in direct {
                if !bypassed.contains(&c) {
                    bypassed.push(c);
                }
            }
        }
        if !tunnel.is_empty() {
            per_tunnel.push((tag.clone(), tunnel));
        }
    }
    // ① On-Demand 直连规则严格第一（先于所有 go-lan 隧道与代理规则）
    if !bypassed.is_empty() {
        rules.push(json!({ "ip_cidr": bypassed, "outbound": "direct" }));
    }
    // ② 每路内网隧道：独立 ip_cidr → go-lan-{tag}
    for (tag, cidrs) in per_tunnel {
        rules.push(json!({ "ip_cidr": cidrs, "outbound": tag }));
    }
    // ③ 内网域名后缀统一走第一个启用档案（其 tag 与隧道名一一对应）
    let domains = cleaned_lan_domains(lan);
    if !domains.is_empty() {
        rules.push(json!({ "domain_suffix": domains, "outbound": profiles[0].0 }));
    }
    (rules, warnings)
}

/// 【APP40 任务2】清洗全局内网域名后缀
fn cleaned_lan_domains(lan: &GoLanSettings) -> Vec<String> {
    lan.lan_domains
        .iter()
        .map(|d| {
            strip_invisible_and_non_ascii(d)
                .trim_start_matches("*.")
                .to_lowercase()
        })
        .filter(|d| !d.is_empty())
        .collect()
}

/// 从 WireGuard local_ip（如 "10.8.0.2/24" 或 "10.0.0.2/32"）提取虚拟子网 /24。
/// 仅处理 IPv4；返回 None 表示无法提取。
fn extract_virtual_subnet(local_ip: &str) -> Option<String> {
    let ip_str = local_ip.trim().split('/').next()?;
    let parts: Vec<&str> = ip_str.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        Some(format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2]))
    } else {
        None
    }
}

/// 合成家庭 DNS 服务器与域名解析规则（lan_dns + lan_domains）。
/// 返回 (dns 服务器配置, dns 规则)；二者需并入内核 dns 配置。
pub(crate) fn go_lan_dns(lan: &GoLanSettings) -> (Option<Value>, Option<Value>) {
    if !lan.enabled {
        return (None, None);
    }
    // 【APP-11B】剔除 \u2060 等隐形字符
    let cleaned_dns = lan
        .lan_dns
        .as_deref()
        .map(strip_invisible_and_non_ascii)
        .filter(|s| !s.is_empty());
    let Some(dns) = cleaned_dns.as_deref() else {
        return (None, None);
    };
    let domains: Vec<String> = lan
        .lan_domains
        .iter()
        // 【APP-11B】剔除 \u2060 等隐形字符
        .map(|d| {
            strip_invisible_and_non_ascii(d)
                .trim_start_matches("*.")
                .to_lowercase()
        })
        .filter(|d| !d.is_empty())
        .collect();
    if domains.is_empty() {
        return (None, None);
    }
    let server = json!({
        "tag": GO_LAN_DNS_TAG,
        "address": dns,
        "detour": primary_tunnel_tag(lan),
    });
    let rule = json!({ "domain_suffix": domains, "server": GO_LAN_DNS_TAG });
    (Some(server), Some(rule))
}

// ---------------------------------------------------------------- Managed / 无公网穿透远端拉取

/// Managed / 无公网穿透模式：向控制面拉取网关配置与 P2P/中继穿透参数。
/// POST {server}/api/golan/fetch-config
/// 请求头：Content-Type: application/json、X-Request-Source: prism-app
/// 携带：device_code、device_id、license_key、client_wg_public_key、client_ipv6_addrs
///
/// 严格按档案隔离：仅更新 `profile_id`（或 `active_profile_id`）对应的单条档案，
/// 绝不覆写其他已有内网档案的任何字段。
pub async fn sync_managed(
    app: &AppHandle,
    profile_id: Option<&str>,
    managed_server_override: Option<&str>,
    device_code_override: Option<&str>,
    transport_policy_override: Option<&str>,
) -> Result<GoLanSettings, String> {
    let state = app.state::<AppState>();
    // Pro 门控
    if !state.is_pro_active() {
        return Err("Go Lan 是 Pro 专属功能，请先激活授权".into());
    }
    let data_dir = state.data_dir.clone();
    let (mut lan, creds) = {
        let lan = state.go_lan.read().clone();
        let creds = license::cached_credentials(&data_dir).map(|(lic, _email)| lic);
        (lan, creds)
    };
    let license_key = creds.ok_or("尚未激活授权，无法拉取回家配置")?;

    // 定位目标档案（显式 profile_id > active_profile_id > 首个档案；若 profiles 为空则创建目标档案）
    let target_id = profile_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let aid = lan.active_profile_id.trim();
            (!aid.is_empty()).then(|| aid.to_string())
        })
        .or_else(|| lan.profiles.first().map(|p| p.id.clone()))
        .unwrap_or_else(|| "home".to_string());

    let existing_idx = lan.profiles.iter().position(|p| p.id == target_id);
    let existing_prof = existing_idx.map(|i| &lan.profiles[i]);

    let device_code = device_code_override
        .map(strip_invisible_and_non_ascii)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            existing_prof
                .map(|p| strip_invisible_and_non_ascii(&p.device_code))
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            let top = strip_invisible_and_non_ascii(&lan.device_code);
            (!top.is_empty() && existing_prof.and_then(|p| p.mode.as_deref()).is_none())
                .then_some(top)
        })
        .unwrap_or_default();
    if device_code.is_empty() {
        return Err("请先填写设备识别码".into());
    }

    let server = managed_server_override
        .map(strip_invisible_and_non_ascii)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            existing_prof
                .map(|p| strip_invisible_and_non_ascii(&p.managed_server))
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            let top = strip_invisible_and_non_ascii(&lan.managed_server);
            (!top.is_empty()).then_some(top)
        })
        .unwrap_or_else(default_managed_server)
        .trim_end_matches('/')
        .to_string();
    if server.is_empty() {
        return Err("请先填写托管服务器地址".into());
    }

    let device_id = license::device_id(&data_dir).map_err(|e| format!("设备 ID 生成失败: {e}"))?;

    // 为该档案复用或生成本地 Curve25519 密钥对（私钥永不离开设备，仅上传公钥给 Agent 授权 peer）
    let (client_priv, client_pub) = existing_prof
        .and_then(|p| p.p2p_config.as_ref())
        .and_then(|c| {
            let priv_k = normalize_wg_key(&c.client_private_key)?;
            let pub_k = crate::core::go_lan_p2p::derive_wg_public_key(&priv_k)?;
            Some((priv_k, pub_k))
        })
        .unwrap_or_else(crate::core::go_lan_p2p::generate_wg_keypair);

    let effective_policy = transport_policy_override
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            existing_prof
                .and_then(|p| p.p2p_config.as_ref())
                .map(|c| c.transport_policy.as_str())
                .filter(|s| !s.trim().is_empty())
        })
        .map(crate::core::go_lan_p2p::normalize_transport_policy)
        .unwrap_or(crate::core::go_lan_p2p::POLICY_AUTO)
        .to_string();

    let client = reqwest::Client::builder()
        .no_proxy()
        .user_agent("PrismApp/GoLan")
        .connect_timeout(std::time::Duration::from_secs(6))
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(format!("{server}/api/golan/fetch-config"))
        .header("Content-Type", "application/json")
        .header("X-Request-Source", "prism-app")
        .json(&serde_json::json!({
            "device_code": device_code,
            "device_id": device_id,
            "license_key": license_key,
            "client_wg_public_key": client_pub,
        }))
        .send()
        .await
        .map_err(|e| format!("拉取无公网穿透配置失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("托管服务器返回 HTTP {}", resp.status()));
    }
    let payload: Value = resp
        .json()
        .await
        .map_err(|e| format!("响应解析失败: {e}"))?;
    if payload.get("valid").and_then(Value::as_bool) != Some(true) {
        let msg = payload
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("设备识别码未在服务器注册或无访问权限");
        return Err(msg.to_string());
    }

    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    // 解析服务器返回的 p2p 穿透参数（无公网核心载荷）
    let parsed_p2p: Option<GoLanP2pConfig> =
        payload.get("p2p").and_then(Value::as_object).map(|p| {
            let str_field = |k: &str| {
                p.get(k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("")
                    .to_string()
            };
            let ipv6_addrs = p
                .get("gateway_ipv6_addrs")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            GoLanP2pConfig {
                session_id: str_field("session_id"),
                client_private_key: client_priv.clone(),
                client_public_key: client_pub.clone(),
                client_wg_address: {
                    let a = str_field("client_wg_address");
                    if a.is_empty() {
                        "100.118.1.2/32".to_string()
                    } else {
                        a
                    }
                },
                gateway_wg_pubkey: str_field("gateway_wg_pubkey"),
                gateway_direct: str_field("gateway_direct"),
                gateway_ipv6_addrs: ipv6_addrs,
                gateway_stun_addr: str_field("gateway_stun_addr"),
                relay_udp_server: {
                    let r = str_field("relay_udp_server");
                    if r.is_empty() {
                        str_field("stun_server")
                    } else {
                        r
                    }
                },
                relay_tcp_server: str_field("relay_tcp_server"),
                relay_ip: str_field("relay_ip"),
                stun_ticket: str_field("stun_ticket"),
                relay_bind_ticket: str_field("relay_bind_ticket"),
                ticket_expires_at: p
                    .get("ticket_expires_at")
                    .and_then(Value::as_i64)
                    .unwrap_or(now_ts + 900),
                transport_policy: effective_policy.clone(),
                relay_used_bytes: p
                    .get("relay_used_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                relay_quota_bytes: p
                    .get("relay_quota_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                effective_rate_mbps: p
                    .get("effective_rate_mbps")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
                gateway_online: payload
                    .get("gateway_online")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                last_synced_at: now_ts,
            }
        });

    let remote_name = payload
        .get("home_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let remote_uri = payload
        .get("node_uri")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut remote_outbound = payload.get("outbound").cloned().filter(|v| v.is_object());
    // 若服务端下发了直连 wireguard outbound 但未填客户端私钥，自动补齐本机私钥
    if let Some(ob) = remote_outbound.as_mut()
        && ob.get("type").and_then(Value::as_str) == Some("wireguard")
        && ob
            .get("private_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        ob["private_key"] = json!(client_priv);
    }
    let remote_cidrs: Vec<String> = payload
        .get("lan_cidrs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let remote_domains: Vec<String> = payload
        .get("lan_domains")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let remote_dns = payload
        .get("lan_dns")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // 校验网关至少已上报有效 WG 公钥、直连 outbound 或分享链接（若 Agent 尚未启动则给出明确引导）
    let p2p_usable = parsed_p2p.as_ref().is_some_and(|c| c.is_usable());
    if !p2p_usable && remote_outbound.is_none() && remote_uri.is_none() {
        return Err(
            "网关尚未上线（内网未检测到运行中的 prism-lan-agent 或尚未上报公钥），请先在内网设备启动连接器后再同步"
                .into(),
        );
    }

    // 仅更新目标档案（绝不污染其他内网档案）
    let target_idx = match existing_idx {
        Some(i) => i,
        None => {
            lan.profiles.push(GoLanProfile {
                id: target_id.clone(),
                name: remote_name.clone().unwrap_or_else(|| "内网穿透".into()),
                ..Default::default()
            });
            lan.profiles.len() - 1
        }
    };
    {
        let prof = &mut lan.profiles[target_idx];
        prof.mode = Some("managed".to_string());
        prof.managed_server = server.clone();
        prof.device_code = device_code.clone();
        prof.enabled = true;
        if let Some(rn) = remote_name.as_ref()
            && (prof.name.trim().is_empty()
                || prof.name.starts_with("内网 ")
                || prof.name.starts_with("LAN "))
        {
            prof.name = rn.clone();
        }
        if !remote_cidrs.is_empty() {
            prof.lan_cidrs = remote_cidrs.clone();
        }
        if let Some(uri) = remote_uri.as_ref() {
            prof.node_uri = uri.clone();
        }
        prof.cached_outbound = remote_outbound.clone();
        prof.p2p_config = parsed_p2p.clone();
    }

    // 合并全局域名与 DNS（保留已有，追加新项）
    for d in remote_domains {
        if !lan.lan_domains.iter().any(|x| x.eq_ignore_ascii_case(&d)) {
            lan.lan_domains.push(d);
        }
    }
    if lan.lan_dns.as_deref().unwrap_or("").trim().is_empty()
        && let Some(d) = remote_dns
    {
        lan.lan_dns = Some(d);
    }
    if let Some(rn) = remote_name {
        lan.home_name = Some(rn);
    }
    lan.enabled = true;
    lan.active_profile_id = lan.profiles[target_idx].id.clone();
    if lan.profiles.len() == 1 {
        lan.mode = "managed".to_string();
        lan.managed_server = server;
        lan.device_code = device_code;
        lan.cached_managed_outbound = remote_outbound;
    }

    normalize_go_lan_settings(&mut lan);
    save(&data_dir, &lan)?;
    *state.go_lan.write() = lan.clone();
    invalidate_lan_direct_cache();

    let gw_online = parsed_p2p
        .as_ref()
        .map(|c| c.gateway_online)
        .unwrap_or(true);
    crate::core::logger::info(
        crate::core::logger::MOD_GO_LAN,
        &format!(
            "已同步无公网网关「{}」（识别码 {}，Agent {}，网段 {:?}，策略 {}）",
            lan.profiles[target_idx].name,
            lan.profiles[target_idx].device_code,
            if gw_online { "在线" } else { "离线" },
            lan.profiles[target_idx].lan_cidrs,
            effective_policy
        ),
    );
    Ok(lan)
}

// ---------------------------------------------------------------- 测试

#[cfg(test)]
mod tests {
    use super::*;

    /// 生成确定性的合法 32 字节 WireGuard 密钥（标准 44 位 Base64）
    fn test_key(seed: u8) -> String {
        let bytes: Vec<u8> = (0..32u8)
            .map(|i| i.wrapping_mul(31).wrapping_add(seed) | 1)
            .collect();
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// 【APP66 任务2.2】网段外 IP 不再被硬拦截：自动归属第一个启用档案并
    /// 推导所属 /24（多网卡 WG 宿主机修复），绝不再提示「不在允许的网段」。
    #[test]
    fn test_probe_owner_auto_cidr_for_outside_ip() {
        let profile = sample_profile(
            "home",
            "家里",
            &["10.1.8.0/24", "192.168.10.0/24"],
            "10.1.8.2/24",
            68,
        );
        let profiles = vec![("go-lan-jiali".to_string(), profile)];
        let owner = resolve_probe_owner(&profiles, "192.168.0.1".parse().unwrap(), None, &[], &[])
            .expect("必须归属第一个启用档案，而不是拒绝检测");
        assert_eq!(owner.auto_cidr.as_deref(), Some("192.168.0.0/24"));
        // 已覆盖的网段不再重复补网段
        let covered =
            resolve_probe_owner(&profiles, "192.168.10.253".parse().unwrap(), None, &[], &[])
                .expect("网段内目标");
        assert!(covered.auto_cidr.is_none());
        // 前端正在编辑、尚未保存的网段同样视为已覆盖
        let editing = resolve_probe_owner(
            &profiles,
            "192.168.0.1".parse().unwrap(),
            None,
            &["192.168.0.0/24".to_string()],
            &[],
        )
        .expect("编辑中网段");
        assert!(editing.auto_cidr.is_none());
    }

    /// 【APP66 任务2.2】多网卡宿主机网段必须 100% 完整保留在隧道路由中
    /// （直连只是上方例外规则，绝不从 config.json 的 go-lan-* 规则剔除）
    #[test]
    fn test_multi_nic_cidrs_fully_retained_in_route_rules() {
        let mut lan = GoLanSettings {
            enabled: true,
            ..Default::default()
        };
        let mut home = sample_profile(
            "home",
            "家里",
            &["10.37.0.0/24", "10.10.10.0/24", "192.168.10.0/24"],
            "10.37.0.2/32",
            69,
        );
        home.bypass_on_local_lan = true;
        lan.profiles = vec![home];
        let (rules, _) = go_lan_route_rules(&lan);
        let all: Vec<String> = rules
            .iter()
            .filter(|r| r.get("outbound").and_then(|o| o.as_str()) == Some("go-lan-jiali"))
            .filter_map(|r| r.get("ip_cidr")?.as_array().cloned())
            .flatten()
            .filter_map(|c| c.as_str().map(str::to_string))
            .collect();
        for cidr in ["10.37.0.0/24", "10.10.10.0/24", "192.168.10.0/24"] {
            assert!(
                all.contains(&cidr.to_string()),
                "隧道规则必须保留 {cidr}: {all:?}"
            );
        }
    }

    /// 【APP11 任务2 铁律1】本机自身 WireGuard 虚拟 IP 必须拒绝
    #[tokio::test]
    async fn test_probe_rejects_self_virtual_ip() {
        let lan = GoLanSettings {
            enabled: true,
            lan_cidrs: vec!["10.1.8.0/24".into(), "192.168.10.0/24".into()],
            wg_config: Some(WgManualConfig {
                server: "home.example.com".into(),
                server_port: 51820,
                private_key: test_key(3),
                peer_public_key: test_key(4),
                pre_shared_key: None,
                local_ip: "10.1.8.2/24".into(),
                mtu: 1420,
            }),
            ..Default::default()
        };
        let r = probe_after_guard_free(Some("10.1.8.2:8001"), true, true, &lan).await;
        assert!(!r.reachable, "本机虚拟 IP 必须拒绝: {r:?}");
        assert!(
            r.message.contains("本机自身"),
            "错误消息应提示本机虚拟 IP: {}",
            r.message
        );
    }

    /// 【APP11 任务2 铁律1】CIDR 归属位运算校验
    #[test]
    fn test_ipv4_in_any_cidr() {
        let cidrs = vec!["10.1.8.0/24".to_string(), "192.168.10.0/24".to_string()];
        assert!(ipv4_in_any_cidr("10.1.8.1".parse().unwrap(), &cidrs));
        assert!(ipv4_in_any_cidr("10.1.8.253".parse().unwrap(), &cidrs));
        assert!(ipv4_in_any_cidr("192.168.10.253".parse().unwrap(), &cidrs));
        assert!(!ipv4_in_any_cidr("192.168.0.1".parse().unwrap(), &cidrs));
        assert!(!ipv4_in_any_cidr("8.8.8.8".parse().unwrap(), &cidrs));
        assert!(!ipv4_in_any_cidr("192.168.11.1".parse().unwrap(), &cidrs));
    }

    /// 【APP44 任务6】局域网地址白名单：FakeIP / TUN / 容器段 / 公网必须拒绝，
    /// 只保留私网与 CGNAT（否则设置页会展示 198.18.x.x 这类假地址）
    #[test]
    fn test_lan_ip_filter() {
        assert!(!is_usable_lan_ip("198.18.0.1".parse().unwrap()));
        assert!(!is_usable_lan_ip("198.19.255.1".parse().unwrap()));
        assert!(!is_usable_lan_ip("172.19.0.1".parse().unwrap()));
        assert!(!is_usable_lan_ip("10.196.0.2".parse().unwrap()));
        assert!(!is_usable_lan_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_usable_lan_ip("169.254.1.1".parse().unwrap()));
        assert!(!is_usable_lan_ip("8.8.8.8".parse().unwrap()));
        assert!(is_usable_lan_ip("192.168.10.5".parse().unwrap()));
        assert!(is_usable_lan_ip("10.1.8.23".parse().unwrap()));
        assert!(is_usable_lan_ip("172.20.0.7".parse().unwrap()));
        assert!(is_usable_lan_ip("100.64.0.8".parse().unwrap()));
    }

    /// 【APP40 任务1】检测目标严格支持 `IP:端口`；协议头缺省端口按 80/443。
    #[test]
    fn test_parse_probe_target() {
        // 纯 IP（无端口）→ 不再隐式扫描，交由 parse_probe_input 返回友好提示，
        // 兼容接口 parse_probe_target 只回传 IP、端口 None
        assert_eq!(
            parse_probe_target("10.1.8.1"),
            ("10.1.8.1".to_string(), None)
        );
        assert_eq!(
            parse_probe_target("192.168.10.100:5000"),
            ("192.168.10.100".to_string(), Some(5000))
        );
        // 带不可见字符 / 前后空白时仍能正确解析
        assert_eq!(
            parse_probe_target(" 192.168.10.253:8001\u{200b} "),
            ("192.168.10.253".to_string(), Some(8001))
        );
        // 端口非法时降级为纯 IP 检测（兼容旧接口行为）
        assert_eq!(
            parse_probe_target("10.1.8.1:abc"),
            ("10.1.8.1".to_string(), None)
        );
        // 【APP15 任务2/APP40】支持 https:// / http:// 完整 URL 输入
        assert_eq!(
            parse_probe_target("https://192.168.10.253:8001/"),
            ("192.168.10.253".to_string(), Some(8001))
        );
        assert_eq!(
            parse_probe_target("http://192.168.10.253:8000/webman"),
            ("192.168.10.253".to_string(), Some(8000))
        );
        // 协议头未写端口 → https 默认 443、http 默认 80
        assert_eq!(
            parse_probe_target("https://192.168.10.253"),
            ("192.168.10.253".to_string(), Some(443))
        );
        assert_eq!(
            parse_probe_target("http://192.168.10.253"),
            ("192.168.10.253".to_string(), Some(80))
        );
    }

    /// 【APP79】`probe_intranet_ip` 内的 PROBE_IN_FLIGHT 是进程级单飞锁，
    /// 并行测试同时发起探测时后到者会拿到「上一次检测尚未结束」的快速返回。
    /// 测试里等待锁释放后重试，保证断言针对真实探测结果而非互斥提示。
    async fn probe_after_guard_free(
        target: Option<&str>,
        is_running: bool,
        go_lan_enabled: bool,
        lan: &GoLanSettings,
    ) -> GoLanProbeResult {
        for _ in 0..40 {
            let r =
                probe_intranet_ip(target, "", "", is_running, go_lan_enabled, lan, None, &[]).await;
            if !r.message.contains("尚未结束") {
                return r;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("内网探测单飞锁长期被占用，测试无法继续");
    }

    /// 【APP40 任务1 / APP50 任务3】未输入目标必须返回友好提示；
    /// 纯 IP 现在合法——默认探测 http:80 / https:443（最多 2 次延迟测试，
    /// 绝不盲目扫描其他端口），目标不可达时返回「未能通过」失败文案。
    #[tokio::test]
    async fn test_probe_requires_explicit_port() {
        let lan = GoLanSettings {
            enabled: true,
            lan_cidrs: vec!["192.168.10.0/24".into()],
            wg_config: Some(WgManualConfig {
                server: "home.example.com".into(),
                server_port: 51820,
                private_key: test_key(30),
                peer_public_key: test_key(31),
                pre_shared_key: None,
                local_ip: "10.9.0.2/32".into(),
                mtu: 1420,
            }),
            ..Default::default()
        };
        // 未输入目标 → 友好提示
        let r = probe_after_guard_free(None, true, true, &lan).await;
        assert!(!r.reachable, "无输入必须直接提示: {r:?}");
        assert!(
            r.message.contains("IP:端口"),
            "必须提示用户输入 IP:端口: {}",
            r.message
        );
        // 【APP50 任务3】纯 IP 不再被拦截：进入默认 80/443 探测流程。
        // 可达性取决于测试环境（本机恰在同网段且目标在线时会真实连通成功），
        // 因此只断言文案结构：含目标 IP、绝无「请输入端口」拦截、
        // 绝无「延迟仅 1 ms」式误报
        let r = probe_after_guard_free(Some("192.168.10.253"), true, true, &lan).await;
        assert!(r.message.contains("192.168.10.253"), "{}", r.message);
        assert!(
            !r.message.contains("请输入"),
            "纯 IP 不得再被端口拦截: {}",
            r.message
        );
        assert!(
            !r.message.contains("延迟仅"),
            "超时不得误报为低延迟: {}",
            r.message
        );
        // 显式 IP:端口 且内核未运行 → 提示启动
        let r = probe_after_guard_free(Some("192.168.10.253:8001"), false, true, &lan).await;
        assert!(r.message.contains("VPN 尚未启动"), "{}", r.message);
    }

    /// 【APP50 任务3】「清空当前配置」后的空档案必须可保存：
    /// enabled=false 的空档案（无 WG 私钥/服务端/网段）不得触发
    /// save_go_lan_settings 的「请先填写完整的回家节点参数」校验拦截，
    /// 且顶层旧字段不得被反向回填。
    #[test]
    fn empty_disabled_profile_is_saveable() {
        let mut s = GoLanSettings {
            // 模拟清空前顶层残留的旧配置
            wg_config: Some(WgManualConfig {
                server: "old.example.com".into(),
                server_port: 51820,
                private_key: test_key(40),
                peer_public_key: test_key(41),
                pre_shared_key: None,
                local_ip: "10.0.0.2/32".into(),
                mtu: 1420,
            }),
            lan_cidrs: vec!["192.168.10.0/24".into()],
            ..Default::default()
        };
        s.profiles.push(GoLanProfile {
            id: "home".into(),
            name: "家里".into(),
            enabled: false, // 清空后的空档案
            ..Default::default()
        });
        normalize_go_lan_settings(&mut s);
        // save_go_lan_settings 的拒绝条件为 enabled && !is_configured(&lan)
        assert!(
            !(s.enabled && !is_configured(&s)),
            "空档案（enabled=false）保存不得被校验拦截"
        );
        // 无启用档案时顶层字段必须同步清空（严禁反向回填旧配置）
        assert!(s.wg_config.is_none(), "顶层 wg_config 必须清空");
        assert!(s.lan_cidrs.is_empty(), "顶层 lan_cidrs 必须清空");
    }

    #[test]
    fn test_build_wg_outbound() {
        let lan = GoLanSettings {
            enabled: true,
            wg_config: Some(WgManualConfig {
                server: "home.example.com".into(),
                server_port: 51820,
                private_key: test_key(1),
                peer_public_key: test_key(2),
                pre_shared_key: None,
                local_ip: "10.0.0.2/32".into(),
                mtu: 1420,
            }),
            ..Default::default()
        };
        let (outbound, _) = build_outbound(&lan);
        let ob = outbound.expect("应构建出 WireGuard 出站");
        assert_eq!(ob["type"], "wireguard");
        assert_eq!(ob["tag"], "go-lan-jiali");
        // 【APP6 任务2】顶层单节点模式（connect=true）：server/server_port/
        // peer_public_key 全部在顶层，严禁 peers / allowed_ips /
        // persistent_keepalive_interval（peers 数组在 iOS 走 ListenPacket
        // 双栈非连接 Socket 被 NECP 拦截，顶层单节点走 DialContext("udp4")）
        assert_eq!(ob["server_port"], 51820);
        assert!(ob.get("peers").is_none(), "顶层单节点模式严禁 peers 数组");
        assert!(ob.get("allowed_ips").is_none(), "顶层严禁出现 allowed_ips");
        assert!(
            ob.get("persistent_keepalive_interval").is_none(),
            "严禁 persistent_keepalive_interval（sing-box v1.11.3 不支持）"
        );
        assert_eq!(ob["peer_public_key"].as_str(), Some(test_key(2).as_str()));
        // 【IPA9 任务4.3】不再写死 inet4_bind_address（5G 蜂窝下引发 i/o
        // timeout），改由扩展侧 prism_protect_socket 动态绑定物理网卡
        assert!(
            ob.get("inet4_bind_address").is_none(),
            "严禁 inet4_bind_address（5G 蜂窝下导致 i/o timeout）"
        );
        assert_eq!(ob["domain_strategy"], "ipv4_only");
        // 【APP17 任务5.1】local_address 只写第 1 个主隧道地址，并保持 /24
        // 前缀（gVisor 需同子网前缀识别邻居；其余地址转 /24 进 ip_cidr）
        assert_eq!(ob["local_address"][0], "10.0.0.2/24");
        // 密钥必须是重编码后的标准 44 位 Base64
        assert_eq!(ob["private_key"].as_str(), Some(test_key(1).as_str()));
        assert_eq!(
            ob["private_key"].as_str().unwrap().len(),
            44,
            "输出必须是标准 44 位 Base64"
        );
        // 【APP48 任务1.2】内核 JSON 的 MTU 无条件锁死 GO_LAN_RUNTIME_MTU（1380）
        assert_eq!(
            ob["mtu"].as_u64(),
            Some(GO_LAN_RUNTIME_MTU as u64),
            "go-lan-home 写入内核的 MTU 必须为 1380"
        );
        assert_eq!(
            ob["connect_timeout"].as_str(),
            Some("5s"),
            "go-lan-home 必须设置 connect_timeout 5s，避免半开连接挂起 2m7s"
        );
    }

    /// 【APP48 任务1.2】无论用户配置多少（1280 / 1400 / 1500 / 9000），
    /// 写入内核 JSON 的 go-lan-home MTU 一律统一为 1380（MSS 1340）。
    #[test]
    fn test_wg_runtime_mtu_unified() {
        let make = |mtu: u32| GoLanSettings {
            enabled: true,
            wg_config: Some(WgManualConfig {
                server: "home.example.com".into(),
                server_port: 51820,
                private_key: test_key(10),
                peer_public_key: test_key(11),
                pre_shared_key: None,
                local_ip: "10.0.0.2/32".into(),
                mtu,
            }),
            ..Default::default()
        };
        for mtu in [0_u32, 1000, 1280, 1400, 1420, 1500, 9000] {
            let (outbound, _) = build_outbound(&make(mtu));
            let ob = outbound.expect("合法配置应构建出站");
            assert_eq!(
                ob["mtu"].as_u64(),
                Some(GO_LAN_RUNTIME_MTU as u64),
                "用户配置 MTU {mtu} 必须统一改写为 1380"
            );
        }
    }

    /// 【APP21 任务3.1】逗号分隔的多虚拟地址必须完整保留全部地址
    /// （含原前缀），严禁只取第 1 个丢弃其余地址。
    #[test]
    fn test_parse_all_wg_local_addresses() {
        // 方案指定用例：多地址保留全部原前缀
        let (addrs, cidrs) = parse_all_wg_local_addresses("10.196.0.2/32,192.168.10.222/24");
        assert_eq!(addrs, vec!["10.196.0.2/32", "192.168.10.222/24"]);
        assert_eq!(cidrs, vec!["10.196.0.0/24", "192.168.10.0/24"]);

        // 分号 / 中文标点 / 换行 / 空白分隔同样支持
        for raw in [
            "10.196.0.2/32;192.168.10.222/24",
            "10.196.0.2/32，192.168.10.222/24",
            "10.196.0.2/32\n192.168.10.222/24",
            "10.196.0.2/32 192.168.10.222/24",
            "10.196.0.2/32, 192.168.10.222/24",
        ] {
            let (a, c) = parse_all_wg_local_addresses(raw);
            assert_eq!(
                a,
                vec!["10.196.0.2/32", "192.168.10.222/24"],
                "分隔符 {raw:?} 解析失败"
            );
            assert_eq!(c, vec!["10.196.0.0/24", "192.168.10.0/24"]);
        }

        // 输入框截断的 /2 小掩码自动还原为 /24
        let (a2, _) = parse_all_wg_local_addresses("10.196.0.2/32, 192.168.10.222/2");
        assert_eq!(a2, vec!["10.196.0.2/32", "192.168.10.222/24"]);

        // 只有 1 个地址时统一 /24（协议栈需同子网前缀识别邻居）
        let (a3, _) = parse_all_wg_local_addresses("10.196.0.2/32");
        assert_eq!(a3, vec!["10.196.0.2/24"]);

        // 无掩码自动补 /24；无有效 IPv4 返回空数组（调用方兜底）
        let (a4, _) = parse_all_wg_local_addresses("10.8.0.2");
        assert_eq!(a4, vec!["10.8.0.2/24"]);
        let (a5, _) = parse_all_wg_local_addresses("");
        assert!(a5.is_empty());
    }

    /// 【APP15 任务1.1 / APP17 任务5.1】逗号分隔的 Local Address 必须正确
    /// 拆分为主隧道地址（统一 /24）+ 各地址对应的 /24 回家网段，
    /// 绝不能再回退硬编码 10.0.0.2/24 丢地址。
    #[test]
    fn test_parse_wg_local_addresses() {
        let (primary, extras) = parse_wg_local_addresses("10.196.0.2/32,192.168.10.222/24");
        assert_eq!(
            primary, "10.196.0.2/24",
            "主隧道地址必须取第 1 个并统一 /24"
        );
        assert_eq!(extras, vec!["10.196.0.0/24", "192.168.10.0/24"]);

        // 分号 / 中文标点 / 换行 / 空白分隔同样支持
        for raw in [
            "10.196.0.2/32;192.168.10.222/24",
            "10.196.0.2/32，192.168.10.222/24",
            "10.196.0.2/32\n192.168.10.222/24",
            "10.196.0.2/32 192.168.10.222/24",
        ] {
            let (p, e) = parse_wg_local_addresses(raw);
            assert_eq!(p, "10.196.0.2/24", "分隔符 {raw:?} 解析失败");
            assert_eq!(e, vec!["10.196.0.0/24", "192.168.10.0/24"]);
        }

        // 单个 /24 地址保持 /24
        assert_eq!(parse_wg_local_addresses("10.8.0.2/24").0, "10.8.0.2/24");
        // 无有效 IPv4 → 兜底安全默认
        assert_eq!(parse_wg_local_addresses("").0, "10.0.0.2/24");
    }

    /// 【APP15 任务1.1】逗号地址时，第 2 个地址所在网段必须自动并入回家路由
    #[test]
    fn test_go_lan_route_rules_merges_extra_lan_cidrs() {
        let lan = GoLanSettings {
            enabled: true,
            bypass_on_local_lan: false,
            lan_cidrs: vec![],
            wg_config: Some(WgManualConfig {
                server: "home.example.com".into(),
                server_port: 51820,
                private_key: test_key(12),
                peer_public_key: test_key(13),
                pre_shared_key: None,
                local_ip: "10.196.0.2/32,192.168.10.222/24".into(),
                mtu: 1420,
            }),
            ..Default::default()
        };
        let (rules, _) = go_lan_route_rules(&lan);
        let cidrs: Vec<String> = rules
            .iter()
            .filter_map(|r| r.get("ip_cidr").and_then(Value::as_array))
            .flatten()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        assert!(
            cidrs.contains(&"10.196.0.0/24".to_string()),
            "主隧道地址 /24 必须并入: {cidrs:?}"
        );
        assert!(
            cidrs.contains(&"192.168.10.0/24".to_string()),
            "第 2 个地址 /24 必须并入: {cidrs:?}"
        );
    }

    #[test]
    fn test_normalize_url_encoded_psk() {
        // 崩溃场景还原：末尾 '=' 被 URL 编码成 %3D，byte 43 变成 '%'
        let std_b64 = test_key(3);
        let url_encoded = std_b64.replace('=', "%3D");
        assert_eq!(
            normalize_wg_key(&url_encoded).as_deref(),
            Some(std_b64.as_str()),
            "%3D 必须还原为 '=' 并输出标准 44 位 Base64"
        );
    }

    #[test]
    fn test_normalize_variants() {
        let std_b64 = test_key(4);
        // 引号 + 换行 + \r
        let quoted = format!("\"{}\"\r\n", std_b64.trim_end_matches('='));
        assert_eq!(normalize_wg_key(&quoted).as_deref(), Some(std_b64.as_str()));
        // URL-safe（-/ _）且缺末尾填充
        let urlsafe = std_b64
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_");
        assert_eq!(
            normalize_wg_key(&urlsafe).as_deref(),
            Some(std_b64.as_str())
        );
        // 43 位缺末尾 '='
        assert_eq!(
            normalize_wg_key(std_b64.trim_end_matches('=')).as_deref(),
            Some(std_b64.as_str())
        );
        // Hex 64 位直通
        let hex: String = (0..32u8).map(|i| format!("{:02x}", i ^ 0x3C)).collect();
        assert!(normalize_wg_key(&hex).is_some(), "64 位 Hex 应可解码");
        // 非法输入一律 None
        assert!(normalize_wg_key("").is_none());
        assert!(normalize_wg_key("   ").is_none());
        assert!(normalize_wg_key(&"A".repeat(43)).is_none(), "全 0 密钥拒绝");
        assert!(normalize_wg_key(&"A".repeat(42)).is_none(), "长度不对拒绝");
        assert!(normalize_wg_key("short-broken").is_none());
    }

    #[test]
    fn test_broken_psk_dropped() {
        let lan = GoLanSettings {
            enabled: true,
            wg_config: Some(WgManualConfig {
                server: "home.example.com".into(),
                server_port: 51820,
                private_key: test_key(5),
                peer_public_key: test_key(6),
                // 模拟 %3D 未解码且长度损坏的 PSK
                pre_shared_key: Some("short-broken%3D".into()),
                local_ip: "10.0.0.2/32".into(),
                mtu: 1420,
            }),
            ..Default::default()
        };
        let (outbound, warnings) = build_outbound(&lan);
        let ob = outbound.expect("合法私钥/公钥仍应构建出站");
        assert!(
            ob.get("pre_shared_key").is_none(),
            "损坏的 PSK 不得写入配置"
        );
        assert!(!warnings.is_empty(), "PSK 被忽略时应有警告");
    }

    #[test]
    fn test_invalid_required_keys_skip_outbound() {
        let lan = GoLanSettings {
            enabled: true,
            wg_config: Some(WgManualConfig {
                server: "home.example.com".into(),
                server_port: 51820,
                private_key: "PRIV".into(),
                peer_public_key: "PUB".into(),
                pre_shared_key: None,
                local_ip: "10.0.0.2/32".into(),
                mtu: 1420,
            }),
            ..Default::default()
        };
        let (outbound, warnings) = build_outbound(&lan);
        assert!(outbound.is_none(), "无效必填密钥不得注入出站");
        assert!(warnings.iter().any(|w| w.contains("32 字节")));
    }

    #[test]
    fn test_wireguard_uri_with_encoded_keys() {
        let priv_key = test_key(7);
        let peer = test_key(8);
        let psk = test_key(9);
        let uri = format!(
            "wireguard://{priv_key}%3D@home.example.com:51820/?address=10.0.0.2%2F32&publickey={peer}&presharedkey={psk_trimmed}%3D&mtu=1420",
            psk_trimmed = psk.trim_end_matches('='),
        );
        let wg = parse_wireguard_uri(&uri).expect("wireguard:// 解析成功");
        assert_eq!(wg.private_key, priv_key);
        assert_eq!(wg.peer_public_key, peer);
        assert_eq!(wg.pre_shared_key.as_deref(), Some(psk.as_str()));
        assert_eq!(wg.local_ip, "10.0.0.2/32");
        assert_eq!(wg.mtu, 1420);
        assert_eq!(wg.server, "home.example.com");
        assert_eq!(wg.server_port, 51820);
    }

    #[test]
    fn test_wireguard_uri_invalid_key_rejected() {
        let uri = format!(
            "wireguard://{}@home.example.com:51820/?publickey={}",
            "not-a-valid-key",
            test_key(10)
        );
        assert!(parse_wireguard_uri(&uri).is_err());
    }

    #[test]
    fn test_wireguard_conf_split_once() {
        // 回归：PresharedKey 末尾的 '=' 必须保留——split_once('=') 铁律
        let priv_key = test_key(11);
        let peer = test_key(12);
        let psk = test_key(13);
        let conf = format!(
            "[Interface]\r\nPrivateKey = {priv_key}\r\nAddress = 10.0.0.2/32\r\nMTU = 1400\r\n\r\n[Peer]\r\nPublicKey = {peer}\r\nPresharedKey = {psk}\r\nEndpoint = home.example.com:51820\r\nAllowedIPs = 192.168.0.0/16\r\n"
        );
        let wg = parse_wireguard_conf(&conf).expect(".conf 解析成功");
        assert_eq!(wg.private_key, priv_key);
        assert_eq!(wg.peer_public_key, peer);
        assert_eq!(wg.pre_shared_key.as_deref(), Some(psk.as_str()));
        assert_eq!(wg.local_ip, "10.0.0.2/32");
        assert_eq!(wg.mtu, 1400);
    }

    /// 【APP-4 任务4】微信折行 .conf：44 位 Base64 密钥被折成两行
    /// （PrivateKey =\nxxxx \nyyyy=），折行合并后必须还原完整密钥
    #[test]
    fn test_parse_conf_with_wrapped_lines() {
        let priv_key = test_key(21);
        let peer = test_key(22);
        // 把密钥从中间折断成两行（模拟微信自动换行）
        let (pk_a, pk_b) = priv_key.split_at(20);
        let (pub_a, pub_b) = peer.split_at(30);
        let conf = format!(
            "[Interface]\nPrivateKey =\n{pk_a}\n{pk_b}\nAddress = 10.1.8.2/24\n\n[Peer]\nPublicKey = {pub_a}\n{pub_b}\nEndpoint = ishow.indevs.in:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let wg = parse_wireguard_conf(&conf).expect("折行 .conf 必须解析成功");
        assert_eq!(wg.private_key, priv_key, "折行私钥必须完整还原");
        assert_eq!(wg.peer_public_key, peer, "折行公钥必须完整还原");
        assert_eq!(wg.server, "ishow.indevs.in");
        assert_eq!(wg.server_port, 51820);
        assert_eq!(wg.local_ip, "10.1.8.2/24");
    }

    #[test]
    fn test_build_outbound_via_wireguard_uri() {
        let priv_key = test_key(14);
        let peer = test_key(15);
        let lan = GoLanSettings {
            enabled: true,
            node_uri: format!(
                "wireguard://{priv_key}@10.1.2.3:51820/?publickey={peer}&address=10.0.0.5/32"
            ),
            lan_cidrs: vec!["192.168.1.0/24".into()],
            ..Default::default()
        };
        let (outbound, _) = build_outbound(&lan);
        let ob = outbound.expect("wireguard:// 链接应构建出出站");
        assert_eq!(ob["tag"], "go-lan-jiali");
        assert_eq!(ob["private_key"].as_str(), Some(priv_key.as_str()));
        // 【APP6 任务2】顶层单节点结构：public_key → 顶层 peer_public_key
        assert_eq!(ob["peer_public_key"].as_str(), Some(peer.as_str()));
        assert_eq!(ob["server"], "10.1.2.3");
        assert!(ob.get("peers").is_none(), "顶层单节点模式严禁 peers 数组");
        assert!(
            ob.get("persistent_keepalive_interval").is_none(),
            "严禁 persistent_keepalive_interval"
        );
    }

    #[test]
    fn test_route_rules_order_safety() {
        // 规则只含 ip_cidr / domain_suffix，且出站为 go-lan-home；
        // config_builder 负责将其插在 geosite: private 之前（见 config_builder 测试）。
        let lan = GoLanSettings {
            enabled: true,
            bypass_on_local_lan: false,
            lan_cidrs: vec!["192.168.1.0/24".into()],
            lan_domains: vec!["*.nas.home".into()],
            ..Default::default()
        };
        let (rules, _) = go_lan_route_rules(&lan);
        assert_eq!(rules.len(), 2);
        // 【APP30 任务2】ip_cidr 规则严格第一，域名规则紧随其后
        assert_eq!(rules[0]["ip_cidr"][0], "192.168.1.0/24");
        assert_eq!(rules[0]["outbound"], "go-lan-jiali");
        assert_eq!(rules[1]["domain_suffix"][0], "nas.home");
    }

    #[test]
    fn test_invalid_cidr_filtered() {
        let lan = GoLanSettings {
            enabled: true,
            bypass_on_local_lan: false,
            lan_cidrs: vec![
                "10.77.0.0/24".into(),
                "bad-cidr".into(),
                "10.0.0.0/33".into(),
            ],
            ..Default::default()
        };
        let (rules, warnings) = go_lan_route_rules(&lan);
        let tunnel_rules = rules
            .iter()
            .filter(|r| r["outbound"] == "go-lan-jiali")
            .count();
        assert_eq!(tunnel_rules, 1);
        assert_eq!(warnings.len(), 2);
    }

    /// 【IPA9 任务4.1】多行内网网段解析回归：用户分两行输入
    /// `10.1.8.0/24` 与 `192.168.10.0/24`，前端按 `/[\r\n,;，；\s]+/`
    /// 拆分后传入后端。normalize_cidr_list 必须完整保留两个网段，
    /// 绝不能因隐形字符清洗把换行吞掉拼成 `10.1.8.0/24192.168.10.0/24`。
    #[test]
    fn test_multi_line_cidrs_preserved() {
        let cidrs = vec!["10.1.8.0/24".to_string(), "192.168.10.0/24".to_string()];
        let normalized = normalize_cidr_list(&cidrs, "");
        assert!(
            normalized.contains(&"10.1.8.0/24".to_string()),
            "第一行网段 10.1.8.0/24 必须保留: {normalized:?}"
        );
        assert!(
            normalized.contains(&"192.168.10.0/24".to_string()),
            "第二行网段 192.168.10.0/24 必须保留: {normalized:?}"
        );
    }

    /// 【IPA9 任务4.1】主机位非零的 CIDR（如 192.168.10.253/24）必须按掩码
    /// 与运算规范化为网络前缀 192.168.10.0/24，避免内核路由匹配失败。
    #[test]
    fn test_host_bits_normalized_to_network() {
        let cidrs = vec!["192.168.10.253/24".to_string()];
        let normalized = normalize_cidr_list(&cidrs, "");
        assert!(
            normalized.contains(&"192.168.10.0/24".to_string()),
            "主机位非零必须归一化为网络前缀: {normalized:?}"
        );
    }

    /// 【APP83 任务3.1】配置构建只读缓存：必须 0ms 返回，且不把 IP 字面量
    /// 或空域名写进结果（它们由内核直接使用）。
    #[test]
    fn test_app83_cached_node_hosts_is_non_blocking() {
        let hosts = vec!["1.1.1.1".to_string(), String::new(), "  ".to_string()];
        let started = std::time::Instant::now();
        let out = get_cached_node_hosts_ipv4(&hosts);
        assert!(
            started.elapsed() < std::time::Duration::from_millis(50),
            "缓存读取必须瞬时完成"
        );
        assert!(out.is_empty(), "IP 字面量与空域名不得走 DoH 缓存");
    }

    /// 【APP84 任务1.1】【v0.4.16 任务2】构建期同步预解析必须存在且总预算 ≤600ms；
    /// UDP 53 双通道并发 + 阿里 DoH 兜底，且不得回退到 getaddrinfo。
    #[test]
    fn test_app84_build_time_resolve_budget() {
        let src = include_str!("go_lan.rs");
        assert!(
            src.contains(
                "NODE_HOST_BUILD_WAIT: std::time::Duration = std::time::Duration::from_millis(350)"
            ),
            "构建期解析阻塞上限必须锁定 350ms（APC4 启动收窄）"
        );
        assert!(
            src.contains("node_dns_cache.json"),
            "节点域名解析缓存必须持久化到 data_dir/node_dns_cache.json"
        );
        assert!(
            src.contains("pub(crate) fn doh_resolve_node_hosts_ipv4("),
            "build() 依赖的公开同步解析入口必须存在"
        );
        assert!(src.contains("udp_dns_query_ipv4(host, \"223.5.5.5:53\")"));
        assert!(src.contains("udp_dns_query_ipv4(host, \"119.29.29.29:53\")"));
        assert!(
            src.contains("crate::ipc::commands::doh_alias_ipv4(host)"),
            "UDP 双通道失败后必须有 DoH 兜底"
        );
        // 用 concat! 拆开字面量，避免 include_str! 命中本测试自身的源码文本
        let system_lookup = concat!(".lookup", "_host(");
        assert!(
            !src.contains(system_lookup),
            "节点域名解析严禁回退到系统解析器（iOS mDNSResponder 单线程会堵死）"
        );
    }

    #[test]
    fn test_dns_synthesis() {
        let lan = GoLanSettings {
            enabled: true,
            lan_dns: Some("192.168.1.1".into()),
            lan_domains: vec!["nas.home".into()],
            ..Default::default()
        };
        let (server, rule) = go_lan_dns(&lan);
        assert_eq!(server.unwrap()["tag"], GO_LAN_DNS_TAG);
        assert_eq!(rule.unwrap()["server"], GO_LAN_DNS_TAG);
    }

    #[test]
    fn test_disabled_produces_nothing() {
        let lan = GoLanSettings::default();
        let (outbound, _) = build_outbound(&lan);
        assert!(outbound.is_none());
        let (rules, _) = go_lan_route_rules(&lan);
        assert!(rules.is_empty());
    }

    // ----------------------------------------------------------------
    // APP-11B 任务1.4：\u2060（U+2060 Word Joiner）等隐形字符清洗回归测试
    //
    // 真机日志（erro-2.txt Build 211）：
    //   decode config: outbounds[3].local_address:
    //   netip.ParsePrefix("10.195.0.2/32\u2060"): bad bits after slash
    // iOS 剪贴板从微信/网页长按复制时自动塞入 \u2060，`.trim()` /
    // `.trimmingCharacters(.whitespacesAndNewlines)` 均无法去除
    // （U+2060 不属于 Unicode Whitespace）。必须物理剔除所有
    // 非可见 ASCII 字符。
    // ----------------------------------------------------------------

    #[test]
    fn test_strip_invisible_removes_word_joiner() {
        // U+2060 Word Joiner（真机报错元凶）
        let s = "10.195.0.2/32\u{2060}";
        assert_eq!(strip_invisible_and_non_ascii(s), "10.195.0.2/32");
    }

    #[test]
    fn test_strip_invisible_removes_zero_width_family() {
        // U+200B Zero Width Space / U+200C ZWNJ / U+200D ZWJ / U+FEFF BOM
        assert_eq!(strip_invisible_and_non_ascii("abc\u{200B}def"), "abcdef");
        assert_eq!(strip_invisible_and_non_ascii("abc\u{200C}def"), "abcdef");
        assert_eq!(strip_invisible_and_non_ascii("abc\u{200D}def"), "abcdef");
        assert_eq!(
            strip_invisible_and_non_ascii("\u{FEFF}10.0.0.1"),
            "10.0.0.1"
        );
    }

    #[test]
    fn test_strip_invisible_removes_whitespace_and_non_ascii() {
        // 空格、Tab、换行、中文全被剔除
        assert_eq!(strip_invisible_and_non_ascii(" 10.0.0.1 "), "10.0.0.1");
        assert_eq!(strip_invisible_and_non_ascii("10.0.0.1\n"), "10.0.0.1");
        assert_eq!(strip_invisible_and_non_ascii("10.0.0.1中"), "10.0.0.1");
    }

    #[test]
    fn test_strip_invisible_preserves_visible_ascii() {
        // 所有可见 ASCII 原样保留
        assert_eq!(strip_invisible_and_non_ascii("abc123!@#"), "abc123!@#");
        assert_eq!(
            strip_invisible_and_non_ascii("example.com:51820"),
            "example.com:51820"
        );
    }

    #[test]
    fn test_sanitize_ip_prefix_word_joiner_real_world() {
        // 真机日志原文："10.195.0.2/32\u{2060}"
        let raw = "10.195.0.2/32\u{2060}";
        assert_eq!(
            sanitize_ip_prefix(raw, 32),
            Some("10.195.0.2/32".to_string())
        );
    }

    #[test]
    fn test_sanitize_ip_prefix_no_slash_appends_default() {
        // 无斜杠时补默认前缀
        assert_eq!(
            sanitize_ip_prefix("10.195.0.2", 32),
            Some("10.195.0.2/32".to_string())
        );
        assert_eq!(
            sanitize_ip_prefix("192.168.1.0", 24),
            Some("192.168.1.0/24".to_string())
        );
    }

    #[test]
    fn test_sanitize_ip_prefix_strips_quotes_and_spaces() {
        // 复制粘贴常带引号、空格
        assert_eq!(
            sanitize_ip_prefix("\"10.0.0.1/32\"", 32),
            Some("10.0.0.1/32".to_string())
        );
        assert_eq!(
            sanitize_ip_prefix("  10.0.0.1/32  ", 32),
            Some("10.0.0.1/32".to_string())
        );
    }

    #[test]
    fn test_sanitize_ip_prefix_invalid_falls_back_to_none() {
        // 完全非法的输入返回 None（由调用方决定 fallback）
        assert_eq!(sanitize_ip_prefix("not-an-ip", 32), None);
        assert_eq!(sanitize_ip_prefix("", 32), None);
    }

    // ----------------------------------------------------------------
    // APP40 任务2：多路内网档案（Profiles）回归测试
    // --------------------------------------------------------------

    fn sample_wg(seed: u8, local_ip: &str) -> WgManualConfig {
        WgManualConfig {
            server: "home.example.com".into(),
            server_port: 51820,
            private_key: test_key(seed),
            peer_public_key: test_key(seed.wrapping_add(1)),
            pre_shared_key: None,
            local_ip: local_ip.into(),
            mtu: 1420,
        }
    }

    fn sample_profile(
        id: &str,
        name: &str,
        cidrs: &[&str],
        local_ip: &str,
        seed: u8,
    ) -> GoLanProfile {
        GoLanProfile {
            id: id.into(),
            name: name.into(),
            enabled: true,
            bypass_on_local_lan: true,
            local_wifi_ssid: String::new(),
            lan_cidrs: cidrs.iter().map(|c| c.to_string()).collect(),
            wg_config: Some(sample_wg(seed, local_ip)),
            node_uri: String::new(),
            probe_target: String::new(),
            ..Default::default()
        }
    }

    /// 旧版单配置加载后必须自动生成「家里」档案，且不丢任何字段。
    #[test]
    fn test_normalize_migrates_legacy_settings() {
        let mut lan = GoLanSettings {
            enabled: true,
            mode: "manual".into(),
            node_uri: String::new(),
            wg_config: Some(sample_wg(20, "10.196.0.2/32")),
            lan_cidrs: vec!["192.168.10.0/24".into()],
            ..Default::default()
        };
        normalize_go_lan_settings(&mut lan);
        assert_eq!(lan.profiles.len(), 1);
        let p = &lan.profiles[0];
        assert_eq!(p.id, "home");
        assert_eq!(p.name, "家里");
        assert!(p.enabled);
        // 【APP45 任务1.1】On-Demand 默认关闭（避免回家网段被误判本地直连）
        assert!(!p.bypass_on_local_lan);
        assert_eq!(p.lan_cidrs, vec!["192.168.10.0/24".to_string()]);
        assert_eq!(
            p.wg_config.as_ref().map(|w| w.server.as_str()),
            Some("home.example.com")
        );
        assert_eq!(lan.active_profile_id, "home");

        // 再次归一化必须幂等（不重复生成档案）
        normalize_go_lan_settings(&mut lan);
        assert_eq!(lan.profiles.len(), 1);

        // 空配置不生成任何档案
        let mut empty = GoLanSettings::default();
        normalize_go_lan_settings(&mut empty);
        assert!(empty.profiles.is_empty());
    }

    /// 档案 id 冲突 / 缺失时必须自动补齐为唯一 id。
    #[test]
    fn test_normalize_dedupes_profile_ids() {
        let mut lan = GoLanSettings {
            enabled: true,
            profiles: vec![
                sample_profile("", "", &["10.1.0.0/24"], "10.9.0.2/32", 40),
                sample_profile("office", "", &["10.2.0.0/24"], "10.10.0.2/32", 42),
                sample_profile("office", "公司2", &["10.3.0.0/24"], "10.11.0.2/32", 44),
            ],
            ..Default::default()
        };
        normalize_go_lan_settings(&mut lan);
        let ids: Vec<String> = lan.profiles.iter().map(|p| p.id.clone()).collect();
        assert_eq!(ids, vec!["profile1", "office", "profile3"]);
        assert!(!lan.profiles[0].name.trim().is_empty());
        assert_eq!(lan.active_profile_id, "profile1");
    }

    /// 【APP68】铁律：内核出站 tag 必须与界面隧道名一一对应
    /// （ASCII 小写 / 中文转汉语拼音），无论多少路隧道都不得再用随机 id
    /// 或固定 go-lan-home 掩盖真实名称；同名隧道自动追加 -2/-3。
    #[test]
    fn test_profile_tag_matches_display_name() {
        assert_eq!(profile_tag_slug("Nidec"), "nidec");
        assert_eq!(profile_tag_slug("Home"), "home");
        assert_eq!(profile_tag_slug("家里"), "jiali");
        assert_eq!(profile_tag_slug("公司内网"), "gongsineiwang");
        assert_eq!(profile_tag_slug("My NAS"), "my-nas");
        assert_eq!(profile_tag_slug("   "), "home");

        let lan = GoLanSettings {
            enabled: true,
            profiles: vec![
                sample_profile("pabc123", "Nidec", &["192.168.1.0/24"], "10.0.0.2/32", 30),
                sample_profile("pmw3cn11b", "Home", &["192.168.2.0/24"], "10.0.1.2/32", 31),
                sample_profile("pdup", "Home", &["192.168.3.0/24"], "10.0.2.2/32", 32),
            ],
            ..Default::default()
        };
        let tags: Vec<String> = enabled_profiles(&lan).into_iter().map(|(t, _)| t).collect();
        assert_eq!(
            tags,
            vec![
                "go-lan-nidec".to_string(),
                "go-lan-home".to_string(),
                "go-lan-home-2".to_string()
            ],
            "tag 必须严格由隧道名转写而来"
        );
        let (outbounds, _) = build_outbounds(&lan);
        assert_eq!(outbounds[0]["tag"], "go-lan-nidec");
        assert_eq!(outbounds[1]["tag"], "go-lan-home");
        let (rules, _) = go_lan_route_rules(&lan);
        assert!(
            rules
                .iter()
                .any(|r| r["outbound"] == "go-lan-home-2" && r.get("ip_cidr").is_some()),
            "第三路隧道路由必须指向 go-lan-home-2: {rules:?}"
        );
    }

    /// 多档案启用：【APP68】tag 与隧道名一一对应（中文转拼音）。
    #[test]
    fn test_multi_profiles_outbounds_and_rules() {
        let lan = GoLanSettings {
            enabled: true,
            profiles: vec![
                GoLanProfile {
                    bypass_on_local_lan: false,
                    ..sample_profile("home", "家里", &["192.168.10.0/24"], "10.196.0.2/32", 50)
                },
                GoLanProfile {
                    bypass_on_local_lan: false,
                    ..sample_profile("office", "公司", &["10.8.0.0/24"], "10.197.0.2/32", 52)
                },
                // 未启用档案绝不生成出站/规则
                GoLanProfile {
                    enabled: false,
                    ..sample_profile("studio", "工作室", &["10.20.0.0/24"], "10.198.0.2/32", 54)
                },
            ],
            lan_domains: vec!["*.nas.home".into()],
            ..Default::default()
        };
        let (outbounds, warnings) = build_outbounds(&lan);
        assert!(warnings.is_empty(), "合法多档案不应产生警告: {warnings:?}");
        assert_eq!(outbounds.len(), 2);
        assert_eq!(outbounds[0]["tag"], "go-lan-jiali");
        assert_eq!(outbounds[1]["tag"], "go-lan-gongsi");
        for ob in &outbounds {
            assert_eq!(ob["type"], "wireguard");
            assert_eq!(ob["mtu"].as_u64(), Some(GO_LAN_RUNTIME_MTU as u64));
            // 【APP40 任务2】多 Local Address 必须完整保留
            assert!(
                ob["local_address"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty()),
                "local_address 不得为空"
            );
        }
        let tags: Vec<String> = enabled_profiles(&lan).into_iter().map(|(t, _)| t).collect();
        assert_eq!(
            tags,
            vec!["go-lan-jiali".to_string(), "go-lan-gongsi".to_string()]
        );

        // 规则：每个启用档案一条 ip_cidr → 对应 tag
        let (rules, _) = go_lan_route_rules(&lan);
        let tunnel: Vec<(String, String)> = rules
            .iter()
            .filter_map(|r| {
                let out = r.get("outbound")?.as_str()?.to_string();
                let first = r.get("ip_cidr")?.as_array()?.first()?.as_str()?.to_string();
                Some((out, first))
            })
            .collect();
        assert!(tunnel.contains(&("go-lan-jiali".to_string(), "192.168.10.0/24".to_string())));
        assert!(tunnel.contains(&("go-lan-gongsi".to_string(), "10.8.0.0/24".to_string())));
        assert!(
            !tunnel.iter().any(|(t, _)| t == "go-lan-gongzuoshi"),
            "未启用档案不得生成规则: {tunnel:?}"
        );
    }

    /// On-Demand：本机物理 IP 落在「家里」网段时直连，公司网段仍走隧道。
    #[test]
    fn test_split_profile_cidrs_on_demand() {
        let home = sample_profile("home", "家里", &["192.168.10.0/24"], "10.196.0.2/32", 60);
        let office = sample_profile("office", "公司", &["10.8.0.0/24"], "10.197.0.2/32", 62);
        let physical: Vec<std::net::Ipv4Addr> = vec!["192.168.10.88".parse().unwrap()];

        // 家里：命中同网段 → 直连例外，隧道规则仍完整保留全部网段
        let (tunnel, direct) = split_profile_cidrs_for_on_demand(&home, &physical);
        assert!(
            direct.contains(&"192.168.10.0/24".to_string()),
            "{direct:?}"
        );
        assert!(
            tunnel.contains(&"192.168.10.0/24".to_string()),
            "【APP66】隧道规则必须完整保留业务网段: {tunnel:?}"
        );
        assert!(tunnel.contains(&"10.196.0.0/24".to_string()), "{tunnel:?}");
        assert!(
            !direct.contains(&"10.196.0.0/24".to_string()),
            "WG 虚拟子网永不直连: {direct:?}"
        );

        // 公司：不在本机局域网 → 全部走隧道
        let (tunnel, direct) = split_profile_cidrs_for_on_demand(&office, &physical);
        assert!(direct.is_empty());
        assert!(tunnel.contains(&"10.8.0.0/24".to_string()));

        // 蜂窝网络（无物理局域网 IP）→ 恢复全部走隧道
        let (tunnel, direct) = split_profile_cidrs_for_on_demand(&home, &[]);
        assert!(direct.is_empty());
        assert!(tunnel.contains(&"192.168.10.0/24".to_string()));

        // 关闭 On-Demand 时即使命中同网段也必须走隧道
        let mut disabled = home.clone();
        disabled.bypass_on_local_lan = false;
        let (tunnel, direct) = split_profile_cidrs_for_on_demand(&disabled, &physical);
        assert!(direct.is_empty());
        assert!(tunnel.contains(&"192.168.10.0/24".to_string()));
    }

    /// 【APP60 任务2.1】多网段档案：任一业务网段命中本机局域网即判直连，
    /// 其余网段仍独立走隧道
    #[test]
    fn test_multi_cidr_any_hit_direct() {
        let prof = sample_profile(
            "multi",
            "多网段",
            &["192.168.10.0/24", "10.8.0.0/24"],
            "10.196.0.2/32",
            65,
        );
        let physical: Vec<std::net::Ipv4Addr> = vec!["192.168.10.88".parse().unwrap()];
        let (tunnel, direct) = split_profile_cidrs_for_on_demand(&prof, &physical);
        assert!(
            direct.contains(&"192.168.10.0/24".to_string()),
            "命中本机局域网的网段必须直连: {direct:?}"
        );
        assert!(
            tunnel.contains(&"10.8.0.0/24".to_string()),
            "未命中网段必须仍走隧道: {tunnel:?}"
        );
        // 【APP66】命中直连的网段也不得从隧道规则中消失（多网卡宿主机修复）
        assert!(
            tunnel.contains(&"192.168.10.0/24".to_string()),
            "隧道规则必须完整保留全部业务网段: {tunnel:?}"
        );
    }

    /// 【APP60 任务2.1】跨子网网段进入 65ms TCP 探测路径，且结果按
    /// (物理IP集合, 网段, probe_target) 签名缓存——重复调用零 I/O、结果一致
    #[test]
    fn test_cross_subnet_probe_result_cached() {
        let prof = sample_profile("office", "公司", &["10.8.0.0/24"], "10.197.0.2/32", 66);
        let physical: Vec<std::net::Ipv4Addr> = vec!["192.168.10.88".parse().unwrap()];
        let first = is_cidr_direct(&prof, "10.8.0.0/24", &physical);
        let second = is_cidr_direct(&prof, "10.8.0.0/24", &physical);
        assert_eq!(first, second, "探测结果必须缓存且确定");
    }

    /// 【APP60 任务2.1】同子网命中是零 I/O 快路径：无论 probe_target 如何
    /// 配置都直接判直连
    #[test]
    fn test_same_subnet_short_circuits_probe() {
        let mut prof = sample_profile("home", "家里", &["192.168.10.0/24"], "10.196.0.2/32", 67);
        prof.probe_target = "192.168.10.253:8001".into();
        let physical: Vec<std::net::Ipv4Addr> = vec!["192.168.10.88".parse().unwrap()];
        assert!(is_cidr_direct(&prof, "192.168.10.0/24", &physical));
    }

    /// VPN 运行期间跨子网禁止发 TCP 探测（防穿透 WG 隧道误判同局域网直连及阻塞 IPC），
    /// 同时同子网位运算直连仍保持 0ms 生效。
    #[test]
    fn test_vpn_active_skips_cross_subnet_probe_keeps_same_subnet() {
        let prof = sample_profile("nidec", "Nidec Lan", &["10.31.2.0/23", "192.168.10.0/24"], "100.118.216.15/24", 68);
        set_vpn_active_for_on_demand(true);
        let physical: Vec<std::net::Ipv4Addr> = vec!["192.168.10.94".parse().unwrap()];
        assert!(!is_cidr_direct(&prof, "10.31.2.0/23", &physical));
        assert!(is_cidr_direct(&prof, "192.168.10.0/24", &physical));
        set_vpn_active_for_on_demand(false);
    }

    /// 【APP52 任务3】第二条启用隧道命中本机局域网时也必须全局直连
    #[test]
    fn test_second_enabled_tunnel_triggers_on_demand_direct() {
        let home = sample_profile("home", "家里", &["192.168.10.0/24"], "10.196.0.2/32", 60);
        let office = sample_profile("office", "公司", &["10.8.0.0/24"], "10.197.0.2/32", 62);
        let physical: Vec<std::net::Ipv4Addr> = vec!["10.8.0.20".parse().unwrap()];
        // 第一条不命中 → 走隧道；第二条命中 → 直连
        let (t_home, d_home) = split_profile_cidrs_for_on_demand(&home, &physical);
        assert!(d_home.is_empty());
        assert!(t_home.contains(&"192.168.10.0/24".to_string()));
        let (t_office, d_office) = split_profile_cidrs_for_on_demand(&office, &physical);
        assert!(
            d_office.contains(&"10.8.0.0/24".to_string()),
            "direct={d_office:?} tunnel={t_office:?}"
        );
        // 【APP66】直连只是上方例外，隧道规则仍保留 10.8.0.0/24
        assert!(t_office.contains(&"10.8.0.0/24".to_string()));
        let any_direct = !d_home.is_empty() || !d_office.is_empty();
        assert!(any_direct, "任一启用隧道命中即 any_on_demand_direct=true");
    }

    /// 【APP57 任务1.2】复合网段文本（换行 / 逗号 / 分号分隔）必须逐条拆分命中
    #[test]
    fn test_compound_cidrs_direct_active() {
        let office = sample_profile(
            "office",
            "公司",
            &["10.0.0.0/24\n172.16.5.0/24,192.168.60.0/24;10.20.30.0/24"],
            "10.196.0.2/32",
            64,
        );
        let hit: Vec<std::net::Ipv4Addr> = vec!["172.16.5.30".parse().unwrap()];
        assert!(is_profile_lan_direct_active(&office, &hit));
        let hit2: Vec<std::net::Ipv4Addr> = vec!["192.168.60.10".parse().unwrap()];
        assert!(is_profile_lan_direct_active(&office, &hit2));
        let miss: Vec<std::net::Ipv4Addr> = vec!["192.168.99.5".parse().unwrap()];
        assert!(!is_profile_lan_direct_active(&office, &miss));
    }

    /// 【APP59 任务1】探测目标解析：显式 host:port / 裸 IP / 非法值
    #[test]
    fn test_parse_lan_probe_socket_formats() {
        assert_eq!(
            parse_lan_probe_socket("192.168.10.253:8001"),
            Some("192.168.10.253:8001".parse().unwrap())
        );
        assert_eq!(
            parse_lan_probe_socket("192.168.10.1"),
            Some("192.168.10.1:443".parse().unwrap())
        );
        assert_eq!(parse_lan_probe_socket(""), None);
        assert_eq!(parse_lan_probe_socket("not-a-host"), None);
    }

    /// 【APP59 任务1】跨 VLAN 探测目标：显式目标优先，其次网段 .1/.254 网关
    #[test]
    fn test_cross_vlan_probe_targets_prefers_explicit_and_gateways() {
        let mut nidec = sample_profile("nidec", "Nidec", &["10.31.2.0/23"], "10.196.0.3/32", 71);
        nidec.probe_target = "10.31.2.253:8001".into();
        let targets = cross_vlan_probe_targets(&nidec);
        assert_eq!(targets.first().unwrap().to_string(), "10.31.2.253:8001");
        assert!(targets.iter().any(|t| t.to_string() == "10.31.2.1:443"));
        assert!(targets.iter().any(|t| t.to_string() == "10.31.2.254:80"));
        assert!(
            targets.len() <= 6,
            "候选目标必须有上限，避免网络切换瞬间放大探测开销"
        );
    }

    /// 【APP59 任务1】直连状态签名：仅在网络 / 配置变化时才失效重算
    #[test]
    fn test_lan_direct_signature_stable_until_config_changes() {
        let home = sample_profile("home", "家里", &["10.10.10.0/24"], "10.196.0.2/32", 70);
        let mut settings = GoLanSettings::default();
        settings.enabled = true;
        settings.profiles = vec![home];
        let physical: Vec<std::net::Ipv4Addr> = vec!["10.10.10.20".parse().unwrap()];
        let sig1 = lan_direct_signature(&settings, &physical);
        assert_eq!(sig1, lan_direct_signature(&settings, &physical));
        // 业务网段变化 → 签名必须变化
        let mut changed = settings.clone();
        changed.profiles[0].lan_cidrs = vec!["10.20.20.0/24".into()];
        assert_ne!(sig1, lan_direct_signature(&changed, &physical));
        // 物理 Wi-Fi 变化 → 签名必须变化
        let other: Vec<std::net::Ipv4Addr> = vec!["192.168.1.8".parse().unwrap()];
        assert_ne!(sig1, lan_direct_signature(&settings, &other));
    }

    /// 【APP54 任务1】条件 A：物理局域网地址命中档案网段 → 必须直连
    #[test]
    fn test_is_profile_lan_direct_active_matches_same_subnet() {
        let home = sample_profile("home", "家里", &["192.168.10.0/24"], "10.196.0.2/32", 64);
        let physical: Vec<std::net::Ipv4Addr> = vec!["192.168.10.20".parse().unwrap()];
        assert!(is_profile_lan_direct_active(&home, &physical));
        // 关闭 On-Demand / 关闭档案时一律不直连
        let mut off = home.clone();
        off.bypass_on_local_lan = false;
        assert!(!is_profile_lan_direct_active(&off, &physical));
        let mut disabled = home.clone();
        disabled.enabled = false;
        assert!(!is_profile_lan_direct_active(&disabled, &physical));
    }

    /// 【APP55 任务3】多隧道精准判定：同一物理局域网下，只有网段命中的
    /// 隧道显示直连，其余隧道必须保持隧道状态（Home 直连 / Nidec 隧道）
    #[test]
    fn test_is_profile_lan_direct_active_is_per_tunnel() {
        let home = sample_profile("home", "家里", &["10.10.10.0/24"], "10.196.0.2/32", 70);
        let nidec = sample_profile("nidec", "Nidec", &["10.31.2.0/23"], "10.196.0.3/32", 71);
        // 本机处于家里局域网 10.10.10.0/24
        let physical: Vec<std::net::Ipv4Addr> = vec!["10.10.10.20".parse().unwrap()];
        assert!(
            is_profile_lan_direct_active(&home, &physical),
            "命中家里网段的隧道必须直连"
        );
        assert!(
            !is_profile_lan_direct_active(&nidec, &physical),
            "未命中的 Nidec 隧道绝不能因别的隧道直连而误显示直连"
        );
        // 反之处在 Nidec 局域网
        let physical: Vec<std::net::Ipv4Addr> = vec!["10.31.2.55".parse().unwrap()];
        assert!(is_profile_lan_direct_active(&nidec, &physical));
        assert!(!is_profile_lan_direct_active(&home, &physical));
    }

    /// 【APP54 任务1】条件 B 防御：公网探针目标绝不允许触发直连；
    /// 无物理局域网地址（仅有 TUN 地址）时同样不得直连
    #[test]
    fn test_is_profile_lan_direct_active_rejects_public_or_no_physical() {
        let mut home = sample_profile("home", "家里", &["10.255.0.0/24"], "10.196.0.2/32", 65);
        home.probe_target = "8.8.8.8:5000".into();
        let physical: Vec<std::net::Ipv4Addr> = vec!["192.168.1.20".parse().unwrap()];
        assert!(
            !is_profile_lan_direct_active(&home, &physical),
            "公网探针目标必须被过滤"
        );
        let same = sample_profile("home2", "家里", &["192.168.10.0/24"], "10.196.0.2/32", 66);
        assert!(!is_profile_lan_direct_active(&same, &[]));
    }

    /// 【APP54 任务1】虚拟网卡（VPN/回环/蜂窝）必须全部剔除，避免把
    /// utun 的 10.196.x.x 误判为局域网地址
    #[cfg(unix)]
    #[test]
    fn test_virtual_iface_names_filtered() {
        for name in [
            "utun3", "tun0", "tap1", "ppp0", "wg0", "lo0", "pdp_ip0", "rmnet0", "clat4",
        ] {
            assert!(is_virtual_iface_name(name), "{name} 应被剔除");
        }
        for name in ["en0", "en1", "wlan0", "eth0"] {
            assert!(!is_virtual_iface_name(name), "{name} 是物理网卡");
        }
    }

    /// 【APP52 任务3】空白 / 非标准 WireGuard 配置必须判为无效
    #[test]
    fn test_is_valid_standard_wg_config_rejects_blank_and_nonstandard() {
        // 完全空白档案（新增空白档案默认 enabled=false）
        let blank = GoLanProfile {
            id: "blank".into(),
            name: String::new(),
            enabled: false,
            bypass_on_local_lan: false,
            local_wifi_ssid: String::new(),
            lan_cidrs: Vec::new(),
            wg_config: None,
            node_uri: String::new(),
            probe_target: String::new(),
            ..Default::default()
        };
        assert!(!is_valid_standard_wg_config(&blank));

        // endpoint 为空 / 端口为 0
        let mut p = sample_profile("home", "家里", &["192.168.10.0/24"], "10.196.0.2/32", 60);
        assert!(is_valid_standard_wg_config(&p), "样例档案本身应合法");
        let mut wg = p.wg_config.clone().unwrap();
        wg.server = String::new();
        p.wg_config = Some(wg.clone());
        assert!(!is_valid_standard_wg_config(&p));
        wg.server = "home.example.com".into();
        wg.server_port = 0;
        p.wg_config = Some(wg.clone());
        assert!(!is_valid_standard_wg_config(&p));

        // local_ip 不是 IPv4 CIDR
        wg.server_port = 51820;
        wg.local_ip = "10.196.0.2".into();
        p.wg_config = Some(wg.clone());
        assert!(!is_valid_standard_wg_config(&p));

        // 私钥不是 32 字节 Base64
        wg.local_ip = "10.196.0.2/32".into();
        wg.private_key = "not-a-key".into();
        p.wg_config = Some(wg.clone());
        assert!(!is_valid_standard_wg_config(&p));

        // psk 非空但长度不对
        wg.private_key = test_key(60);
        wg.pre_shared_key = Some("short".into());
        p.wg_config = Some(wg.clone());
        assert!(!is_valid_standard_wg_config(&p));

        // 内网网段全部非法
        wg.pre_shared_key = None;
        p.wg_config = Some(wg);
        p.lan_cidrs = vec!["not-a-cidr".into()];
        assert!(!is_valid_standard_wg_config(&p));
    }

    /// 【APP52 任务3】新增空白档案前后快照相等 → 保存只写 settings.json，
    /// 不得触发 vpn_reload / 内核重启（此处验证快照比较为 true）。
    #[test]
    fn test_blank_profile_keeps_tunnel_snapshot_unchanged() {
        let mut lan = GoLanSettings {
            enabled: true,
            profiles: vec![sample_profile(
                "home",
                "家里",
                &["192.168.10.0/24"],
                "10.196.0.2/32",
                60,
            )],
            ..Default::default()
        };
        lan.active_profile_id = "home".into();
        let before = valid_enabled_tunnel_snapshot(&lan);
        lan.profiles.push(GoLanProfile {
            id: "blank".into(),
            name: "新档案".into(),
            enabled: false,
            bypass_on_local_lan: false,
            local_wifi_ssid: String::new(),
            lan_cidrs: Vec::new(),
            wg_config: None,
            node_uri: String::new(),
            probe_target: String::new(),
            ..Default::default()
        });
        let after = valid_enabled_tunnel_snapshot(&lan);
        assert_eq!(before, after, "空白档案不得改变有效启用隧道快照");
        assert!(!before.is_empty());
    }

    #[test]
    fn test_profiles_metadata() {
        let lan = GoLanSettings {
            enabled: true,
            profiles: vec![
                GoLanProfile {
                    local_wifi_ssid: "Home-5G".into(),
                    ..sample_profile("home", "家里", &["192.168.10.0/24"], "10.196.0.2/32", 70)
                },
                GoLanProfile {
                    bypass_on_local_lan: false,
                    ..sample_profile("office", "公司", &["10.8.0.0/24"], "10.197.0.2/32", 72)
                },
            ],
            ..Default::default()
        };
        let meta = profiles_metadata(&lan);
        assert_eq!(meta.len(), 2);
        assert_eq!(meta[0]["tag"], "go-lan-jiali");
        assert_eq!(meta[0]["name"], "家里");
        assert_eq!(meta[0]["bypassOnLocalLan"], true);
        assert!(
            meta[0]["cidrs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c.as_str() == Some("192.168.10.0/24")),
            "cidrs 必须包含 lan 网段: {meta:?}"
        );
        assert_eq!(meta[1]["tag"], "go-lan-gongsi");
        assert_eq!(meta[1]["bypassOnLocalLan"], false);

        // 未启用时不产生任何元数据
        let mut off = lan.clone();
        off.enabled = false;
        assert!(profiles_metadata(&off).is_empty());
    }

    /// 【APP45 任务1.2】profiles 非空时顶层镜像第 1 个启用档案；
    /// 用户清空档案后严禁把顶层残留 wg_config 回填回来。
    #[test]
    fn test_normalize_mirrors_first_enabled_and_never_refills() {
        let mut lan = GoLanSettings {
            enabled: true,
            profiles: vec![
                sample_profile("home", "家里", &["192.168.10.0/24"], "10.196.0.2/32", 80),
                sample_profile("office", "公司", &["10.8.0.0/24"], "10.197.0.2/32", 82),
            ],
            ..Default::default()
        };
        normalize_go_lan_settings(&mut lan);
        // 顶层镜像第 1 个启用档案（家里）
        assert_eq!(lan.lan_cidrs, vec!["192.168.10.0/24".to_string()]);
        assert!(lan.wg_config.is_some(), "顶层应镜像家里 wg_config");

        // 用户清空「家里」档案（wg_config/lan_cidrs/node_uri 全空）
        lan.profiles[0].wg_config = None;
        lan.profiles[0].lan_cidrs = Vec::new();
        lan.profiles[0].node_uri = String::new();
        normalize_go_lan_settings(&mut lan);
        // 档案保持空（严禁回填），顶层同步镜像空状态
        assert!(lan.profiles[0].wg_config.is_none(), "清空后严禁回填");
        assert!(lan.profiles[0].lan_cidrs.is_empty(), "清空后严禁回填网段");
        assert!(lan.wg_config.is_none(), "档案已空时顶层同步置 None");
        assert!(lan.lan_cidrs.is_empty(), "档案已空时顶层同步置 []");

        // 再次 normalize 幂等：依旧不回填
        normalize_go_lan_settings(&mut lan);
        assert!(lan.profiles[0].wg_config.is_none());

        // 全部档案禁用 → 顶层同步清空
        for p in &mut lan.profiles {
            p.enabled = false;
        }
        normalize_go_lan_settings(&mut lan);
        assert!(lan.wg_config.is_none());
        assert!(lan.lan_cidrs.is_empty());
        assert!(!lan.bypass_on_local_lan);
    }

    /// 【APP51 任务4】新增内网档案为空：wgConfig 是「完整空对象」时，
    /// normalize 绝不能用顶层旧配置回填任何字段。
    #[test]
    fn test_blank_profile_never_refilled_from_legacy_top_level() {
        let mut settings = GoLanSettings {
            enabled: false,
            wg_config: Some(WgManualConfig {
                server: "old.example.com".into(),
                server_port: 51820,
                private_key: "OLD_PRIVATE".into(),
                peer_public_key: "OLD_PEER".into(),
                pre_shared_key: None,
                local_ip: "10.0.0.2/32".into(),
                mtu: 1420,
            }),
            node_uri: "old-uri".into(),
            lan_cidrs: vec!["192.168.10.0/24".into()],
            profiles: vec![GoLanProfile {
                id: "p1".into(),
                name: "内网 1".into(),
                enabled: false,
                bypass_on_local_lan: false,
                local_wifi_ssid: String::new(),
                lan_cidrs: Vec::new(),
                wg_config: Some(WgManualConfig {
                    server: String::new(),
                    server_port: 51820,
                    private_key: String::new(),
                    peer_public_key: String::new(),
                    pre_shared_key: None,
                    local_ip: String::new(),
                    mtu: 1380,
                }),
                node_uri: String::new(),
                probe_target: String::new(),
                ..Default::default()
            }],
            active_profile_id: "p1".into(),
            ..Default::default()
        };
        normalize_go_lan_settings(&mut settings);
        let p = &settings.profiles[0];
        let wg = p.wg_config.as_ref().expect("空档案仍应是完整空对象");
        assert_eq!(wg.server, "", "严禁回填顶层旧 server");
        assert_eq!(wg.private_key, "", "严禁回填顶层旧私钥");
        assert_eq!(wg.peer_public_key, "", "严禁回填顶层旧公钥");
        assert_eq!(wg.local_ip, "", "严禁回填 10.0.0.2/32");
        assert_eq!(wg.mtu, 1380, "新档案展示 MTU 1380");
        assert!(p.lan_cidrs.is_empty(), "严禁回填顶层旧内网网段");
        // 无启用档案 → 顶层旧字段同步清空，不会反向污染新档案
        assert!(settings.wg_config.is_none());
        assert!(settings.lan_cidrs.is_empty());
    }

    /// 【APP45 任务1.1】On-Demand 默认关闭（serde 缺省 + Default 均为 false）。
    #[test]
    fn test_bypass_on_local_lan_defaults_false() {
        assert!(!GoLanProfile::default().bypass_on_local_lan);
        assert!(!GoLanSettings::default().bypass_on_local_lan);
        // serde 缺省（旧 JSON 无此字段）→ false
        let p: GoLanProfile = serde_json::from_str("{}").unwrap();
        assert!(!p.bypass_on_local_lan);
        let s: GoLanSettings = serde_json::from_str("{}").unwrap();
        assert!(!s.bypass_on_local_lan);
    }

    /// 已有完整配置 A（含手动 WG 与托管参数），新建空白配置 B 时，
    /// B 的全部配置字段（含 mode/wg/lan_cidrs/probe_target/managed_server/device_code）
    /// 在规范化与序列化往返后必须始终保持空白，绝不复制 A。
    #[test]
    fn test_new_profile_b_stays_blank_alongside_active_profile_a() {
        let mut profile_a =
            sample_profile("home", "内网 A", &["192.168.10.0/24"], "10.196.0.2/32", 88);
        profile_a.probe_target = "192.168.10.1:80".into();
        profile_a.mode = Some("managed".into());
        profile_a.managed_server = "https://lan-a.example.com".into();
        profile_a.device_code = "DEV-AAA-111".into();

        let profile_b = GoLanProfile {
            id: "p_new_b".into(),
            name: "内网 2".into(),
            enabled: false,
            bypass_on_local_lan: false,
            local_wifi_ssid: String::new(),
            lan_cidrs: Vec::new(),
            wg_config: Some(WgManualConfig {
                server: String::new(),
                server_port: 0,
                private_key: String::new(),
                peer_public_key: String::new(),
                pre_shared_key: None,
                local_ip: String::new(),
                mtu: 0,
            }),
            node_uri: String::new(),
            probe_target: String::new(),
            mode: Some("manual".into()),
            managed_server: String::new(),
            device_code: String::new(),
            cached_outbound: None,
            p2p_config: None,
        };

        let mut settings = GoLanSettings {
            enabled: true,
            mode: "managed".into(),
            managed_server: "https://lan-a.example.com".into(),
            device_code: "DEV-AAA-111".into(),
            profiles: vec![profile_a, profile_b],
            active_profile_id: "p_new_b".into(),
            ..Default::default()
        };
        normalize_go_lan_settings(&mut settings);
        let json = serde_json::to_string(&settings).unwrap();
        let roundtrip: GoLanSettings = serde_json::from_str(&json).unwrap();

        assert_eq!(roundtrip.profiles.len(), 2);
        let b = &roundtrip.profiles[1];
        assert_eq!(b.id, "p_new_b");
        assert!(!b.enabled);
        assert!(!b.bypass_on_local_lan);
        assert!(b.lan_cidrs.is_empty());
        assert!(b.node_uri.is_empty());
        assert!(b.probe_target.is_empty());
        assert_eq!(b.mode.as_deref(), Some("manual"));
        assert!(b.managed_server.is_empty());
        assert!(b.device_code.is_empty());
        let wg_b = b.wg_config.as_ref().unwrap();
        assert_eq!(wg_b.server, "");
        assert_eq!(wg_b.server_port, 0);
        assert_eq!(wg_b.private_key, "");
        assert_eq!(wg_b.peer_public_key, "");
        assert_eq!(wg_b.local_ip, "");
        assert_eq!(wg_b.mtu, 0);
        assert!(!b.is_configured(&roundtrip.mode, &roundtrip.device_code));
        assert!(b.is_empty());
    }

    #[test]
    fn test_multi_profile_manual_and_no_public_ip_p2p_isolation() {
        let (cli_priv, cli_pub) = crate::core::go_lan_p2p::generate_wg_keypair();
        let (_gw_priv, gw_pub) = crate::core::go_lan_p2p::generate_wg_keypair();

        // 档案 A：传统公网手动 WireGuard（家里）
        let mut profile_a =
            sample_profile("home", "家里", &["192.168.10.0/24"], "10.196.0.2/32", 88);
        profile_a.mode = Some("manual".into());

        // 档案 B：无公网内网穿透（公司）
        let profile_b = GoLanProfile {
            id: "office".into(),
            name: "公司".into(),
            enabled: true,
            mode: Some("managed".into()),
            managed_server: "https://prism.sarl".into(),
            device_code: "PRISM-ABCD-1234".into(),
            lan_cidrs: vec!["10.20.0.0/24".into()],
            p2p_config: Some(GoLanP2pConfig {
                session_id: "0123456789abcdef".into(),
                client_private_key: cli_priv,
                client_public_key: cli_pub,
                client_wg_address: "100.118.2.5/32".into(),
                gateway_wg_pubkey: gw_pub,
                gateway_direct: String::new(),
                gateway_ipv6_addrs: vec!["[240e:1234::1]:42000".into()],
                gateway_stun_addr: "203.0.113.8:42000".into(),
                relay_udp_server: "ptp.prism.sarl:34780".into(),
                relay_tcp_server: "ptp.prism.sarl:34781".into(),
                relay_ip: "192.129.143.249".into(),
                stun_ticket: "dummy".into(),
                relay_bind_ticket: "dummy".into(),
                ticket_expires_at: 9999999999,
                transport_policy: "auto".into(),
                gateway_online: true,
                ..Default::default()
            }),
            ..Default::default()
        };

        // 档案 C：新建空白档案（不得污染也不得触发隧道变化）
        let profile_c = GoLanProfile {
            id: "blank_c".into(),
            name: "内网 3".into(),
            mode: Some("manual".into()),
            ..Default::default()
        };

        let settings_ab = GoLanSettings {
            enabled: true,
            mode: "manual".into(),
            profiles: vec![profile_a.clone(), profile_b.clone()],
            active_profile_id: "office".into(),
            ..Default::default()
        };
        let settings_abc = GoLanSettings {
            profiles: vec![profile_a, profile_b.clone(), profile_c],
            ..settings_ab.clone()
        };

        // 1. 两个有效档案各自产出独立 go-lan-* 出站且互不干扰
        let (outbounds, warnings) = build_outbounds(&settings_abc);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(outbounds.len(), 2);
        assert_eq!(outbounds[0]["tag"], "go-lan-jiali");
        assert_eq!(outbounds[0]["server"], "home.example.com");
        assert_eq!(outbounds[1]["tag"], "go-lan-gongsi");
        assert_eq!(outbounds[1]["type"], "wireguard");
        assert_eq!(outbounds[1]["server"], "127.0.0.1");
        assert_eq!(outbounds[1]["mtu"], GO_LAN_RUNTIME_MTU);

        // 2. 路由规则包含两路独立网段
        let (rules, _) = go_lan_route_rules(&settings_abc);
        assert!(rules.iter().any(|r| r["outbound"] == "go-lan-jiali"));
        assert!(rules.iter().any(|r| r["outbound"] == "go-lan-gongsi"));

        // 3. 中继服务器域名与 IP 进入直连豁免表，绝不绕道海外代理
        let (bypass_ips, bypass_domains) =
            crate::core::go_lan_p2p::collect_p2p_bypass_targets(&settings_abc);
        assert!(bypass_ips.contains(&"192.129.143.249".to_string()));
        assert!(bypass_domains.contains(&"ptp.prism.sarl".to_string()));

        // 4. 新增空白档案 C 不改变有效启用隧道快照（严禁触发无意义内核重启）
        assert_eq!(
            valid_enabled_tunnel_snapshot(&settings_ab),
            valid_enabled_tunnel_snapshot(&settings_abc)
        );

        // 5. 修改档案 B 的传输策略（auto → relay_only）必须被快照感知
        let mut settings_relay = settings_ab.clone();
        settings_relay.profiles[1]
            .p2p_config
            .as_mut()
            .unwrap()
            .transport_policy = "relay_only".into();
        assert_ne!(
            valid_enabled_tunnel_snapshot(&settings_ab),
            valid_enabled_tunnel_snapshot(&settings_relay)
        );

        // 6. 情况 2：Agent 上报公网直连地址且策略为 auto（未启动 mux）→ 可直连；策略改 relay_only → 强制走回环中继桥
        let mut settings_pub = settings_ab;
        settings_pub.profiles[1]
            .p2p_config
            .as_mut()
            .unwrap()
            .gateway_direct = "203.0.113.9:51820".into();
        let (obs_auto, _) = build_outbounds(&settings_pub);
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        assert_eq!(obs_auto[1]["server"], "203.0.113.9");

        settings_pub.profiles[1]
            .p2p_config
            .as_mut()
            .unwrap()
            .transport_policy = "relay_only".into();
        let (obs_rel, _) = build_outbounds(&settings_pub);
        assert_eq!(obs_rel[1]["server"], "127.0.0.1");
    }
}
