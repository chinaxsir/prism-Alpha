//! Go Lan 无公网内网穿透客户端引擎（P2P + 加密盲中继）
//!
//! 严格按 5 级场景自适应选路，零侵入现有手动 WireGuard / 分享链接模式：
//! - 情况 1（同局域网 On-Demand）：由路由层直接旁路为 `direct`（0ms、0 VPS 流量）
//! - 情况 2（Agent 具备公网 IPv4 / DDNS）：`direct_public` 优先直连（0 VPS 流量）
//! - 情况 3（双端具备公网 IPv6）：`p2p_ipv6` 通过 IPv6 UDP 打洞直连（满速、0 VPS 流量）
//! - 情况 4（无公网、锥形 NAT）：`p2p_udp` 通过 STUN + 信令交换候选地址 + 双向 UDP 打洞直连（0 VPS 流量）
//! - 情况 5a（对称 NAT / 打洞受阻）：`relay_udp` 回落至 VPS UDP 加密盲中继（内层仍为端到端 WireGuard 密文）
//! - 情况 5b（企业防火墙封禁 UDP）：`relay_tcp` 3 秒无回包自动降级至 VPS TCP TLS 1.3 加密盲中继
//!
//! 本模块为每路启用的无公网档案启动独立的本地回环 UDP Mux 桥（`127.0.0.1:<port>`），
//! 让 sing-box 原生 `wireguard` 出站（`go-lan-{slug}`）像连接标准 WG 服务端一样透明运行，
//! 传输路径切换（如中继无感升级为 P2P 直连）时无需重启内核、不断开内网连接。

#![cfg_attr(
    any(target_os = "ios", target_os = "android"),
    allow(dead_code, unused_imports)
)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use parking_lot::RwLock;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::core::go_lan::{GoLanP2pConfig, GoLanSettings, enabled_profiles};

// ---------------------------------------------------------------- 协议常量（与 prism-lan-hub / agent 逐字节对齐）

pub const PROTO_MAGIC: [u8; 3] = [b'P', b'L', 0x01];
pub const PKT_STUN_REQ: u8 = 0x01;
pub const PKT_STUN_RESP: u8 = 0x02;
pub const PKT_RELAY_BIND: u8 = 0x03;
pub const PKT_RELAY_BOUND: u8 = 0x04;
pub const PKT_RELAY_DATA: u8 = 0x05;
pub const PKT_RELAY_PING: u8 = 0x06;
pub const PKT_RELAY_PONG: u8 = 0x07;
pub const PKT_P2P_PUNCH: u8 = 0x10;
pub const PKT_P2P_PUNCH_OK: u8 = 0x11;

pub const MAX_RELAY_PACKET: usize = 2048;

/// 传输策略常量
pub const POLICY_AUTO: &str = "auto";
pub const POLICY_P2P_ONLY: &str = "p2p_only";
pub const POLICY_RELAY_ONLY: &str = "relay_only";

/// 规范化传输策略（非法值回落 auto）
pub fn normalize_transport_policy(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "p2p_only" | "p2p" => POLICY_P2P_ONLY,
        "relay_only" | "relay" => POLICY_RELAY_ONLY,
        _ => POLICY_AUTO,
    }
}

// ---------------------------------------------------------------- 纯 Rust RFC 7748 X25519 密钥对（零新增外部依赖）

type Gf = [i64; 16];

fn gf_car(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += (c - 1) * 38;
        }
        o[i] -= c << 16;
    }
}

fn gf_sel(p: &mut Gf, q: &mut Gf, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn gf_unpack(n: &[u8; 32]) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn gf_pack(n: &Gf) -> [u8; 32] {
    let mut m = *n;
    gf_car(&mut m);
    gf_car(&mut m);
    gf_car(&mut m);
    let mut t = [0i64; 16];
    for _ in 0..2 {
        t[0] = m[0] - 0xffed;
        for i in 1..15 {
            t[i] = m[i] - 0xffff - ((t[i - 1] >> 16) & 1);
            t[i - 1] &= 0xffff;
        }
        t[15] = m[15] - 0x7fff - ((t[14] >> 16) & 1);
        let b = (t[15] >> 16) & 1;
        t[14] &= 0xffff;
        gf_sel(&mut m, &mut t, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (m[i] & 0xff) as u8;
        o[2 * i + 1] = ((m[i] >> 8) & 0xff) as u8;
    }
    o
}

fn gf_add(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn gf_sub(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn gf_mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    gf_car(&mut o);
    gf_car(&mut o);
    o
}

fn gf_sq(a: &Gf) -> Gf {
    gf_mul(a, a)
}

fn gf_inv(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = gf_sq(&c);
        if a != 2 && a != 4 {
            c = gf_mul(&c, i);
        }
    }
    c
}

/// RFC 7748 X25519 标量乘法（常时间实现，用于生成标准 WireGuard Curve25519 公钥）。
pub fn x25519_scalar_mult(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    let x = gf_unpack(point);
    let mut a: Gf = [0; 16];
    let mut b: Gf = x;
    let mut c: Gf = [0; 16];
    let mut d: Gf = [0; 16];
    a[0] = 1;
    d[0] = 1;

    let mut a121665: Gf = [0; 16];
    a121665[0] = 0xdb41;
    a121665[1] = 1;

    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        gf_sel(&mut a, &mut b, r);
        gf_sel(&mut c, &mut d, r);
        let e = gf_add(&a, &c);
        a = gf_sub(&a, &c);
        c = gf_add(&b, &d);
        b = gf_sub(&b, &d);
        d = gf_sq(&e);
        let f = gf_sq(&a);
        a = gf_mul(&c, &a);
        c = gf_mul(&b, &e);
        let e2 = gf_add(&a, &c);
        a = gf_sub(&a, &c);
        b = gf_sq(&a);
        c = gf_sub(&d, &f);
        a = gf_mul(&c, &a121665);
        a = gf_add(&a, &d);
        c = gf_mul(&c, &a);
        a = gf_mul(&d, &f);
        d = gf_mul(&b, &x);
        b = gf_sq(&e2);
        gf_sel(&mut a, &mut b, r);
        gf_sel(&mut c, &mut d, r);
    }

    let inv_c = gf_inv(&c);
    let res = gf_mul(&a, &inv_c);
    gf_pack(&res)
}

/// 生成标准 WireGuard Curve25519 密钥对，返回 `(private_key_base64, public_key_base64)`。
/// 私钥仅持久保存于本机 `go_lan.json`，绝不上传至服务器。
pub fn generate_wg_keypair() -> (String, String) {
    let mut priv_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut priv_bytes);
    priv_bytes[0] &= 248;
    priv_bytes[31] &= 127;
    priv_bytes[31] |= 64;

    let mut basepoint = [0u8; 32];
    basepoint[0] = 9;
    let pub_bytes = x25519_scalar_mult(&priv_bytes, &basepoint);

    (STANDARD.encode(priv_bytes), STANDARD.encode(pub_bytes))
}

/// 由合法 44 位 Base64 私钥推导对应 44 位 Base64 公钥。
pub fn derive_wg_public_key(priv_b64: &str) -> Option<String> {
    let raw = STANDARD.decode(priv_b64.trim()).ok()?;
    if raw.len() != 32 {
        return None;
    }
    let mut priv_bytes = [0u8; 32];
    priv_bytes.copy_from_slice(&raw);
    let mut basepoint = [0u8; 32];
    basepoint[0] = 9;
    let pub_bytes = x25519_scalar_mult(&priv_bytes, &basepoint);
    Some(STANDARD.encode(pub_bytes))
}

// ---------------------------------------------------------------- 协议编解码辅助

pub fn decode_session_id(hex_str: &str) -> Option<[u8; 8]> {
    let s = hex_str.trim();
    if s.len() != 16 {
        return None;
    }
    let mut out = [0u8; 8];
    for i in 0..8 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn decode_ticket_b64url(raw: &str, expected_len: usize) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(raw.trim()).ok()?;
    if bytes.len() == expected_len {
        Some(bytes)
    } else {
        None
    }
}

pub fn build_punch_frame(pkt_type: u8, sid: &[u8; 8]) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0..3].copy_from_slice(&PROTO_MAGIC);
    buf[3] = pkt_type;
    buf[4..12].copy_from_slice(sid);
    buf
}

pub fn build_relay_ping(sid: &[u8; 8]) -> [u8; 12] {
    build_punch_frame(PKT_RELAY_PING, sid)
}

pub fn build_relay_data(sid: &[u8; 8], wg_payload: &[u8]) -> Option<Vec<u8>> {
    let total = 12 + wg_payload.len();
    if total > MAX_RELAY_PACKET || wg_payload.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&PROTO_MAGIC);
    out.push(PKT_RELAY_DATA);
    out.extend_from_slice(sid);
    out.extend_from_slice(wg_payload);
    Some(out)
}

pub fn parse_stun_response(pkt: &[u8]) -> Option<SocketAddr> {
    if pkt.len() < 15 || pkt[0..3] != PROTO_MAGIC || pkt[3] != PKT_STUN_RESP {
        return None;
    }
    let ip_len = pkt[12] as usize;
    if (ip_len != 4 && ip_len != 16) || pkt.len() < 13 + ip_len + 2 {
        return None;
    }
    let port = u16::from_be_bytes([pkt[13 + ip_len], pkt[14 + ip_len]]);
    if port == 0 {
        return None;
    }
    let ip = if ip_len == 4 {
        IpAddr::V4(Ipv4Addr::new(pkt[13], pkt[14], pkt[15], pkt[16]))
    } else {
        let mut octs = [0u8; 16];
        octs.copy_from_slice(&pkt[13..29]);
        IpAddr::V6(Ipv6Addr::from(octs))
    };
    Some(SocketAddr::new(ip, port))
}

pub fn parse_relay_bound(pkt: &[u8]) -> Option<(u8, [u8; 8])> {
    if pkt.len() < 13 || pkt[0..3] != PROTO_MAGIC || pkt[3] != PKT_RELAY_BOUND {
        return None;
    }
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&pkt[5..13]);
    Some((pkt[4], sid))
}

pub fn parse_relay_data<'a>(pkt: &'a [u8], expected_sid: &[u8; 8]) -> Option<&'a [u8]> {
    if pkt.len() <= 12 || pkt[0..3] != PROTO_MAGIC || pkt[3] != PKT_RELAY_DATA {
        return None;
    }
    if &pkt[4..12] != expected_sid {
        return None;
    }
    Some(&pkt[12..])
}

/// 检查 IPv6 是否为公网可路由单播地址（2000::/3，排除回环、链路本地、私网 ULA 与 IPv4 映射）。
pub fn is_global_unicast_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let seg0 = ip.segments()[0];
    (seg0 & 0xe000) == 0x2000
}

/// 跨平台发现本机出网公网 IPv6 地址（纯路由表查询，不发出任何实际 UDP 包）。
pub fn discover_global_ipv6_addrs(port: u16) -> Vec<String> {
    if port == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let probes = ["[2400:3200::1]:53", "[2606:4700:4700::1111]:53"];
    for target in probes {
        if let Ok(sock) = std::net::UdpSocket::bind("[::]:0")
            && sock.connect(target).is_ok()
            && let Ok(SocketAddr::V6(local)) = sock.local_addr()
        {
            let ip = *local.ip();
            if is_global_unicast_ipv6(ip) {
                let formatted = SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)).to_string();
                if !out.contains(&formatted) {
                    out.push(formatted);
                }
            }
        }
    }
    out
}

/// 拆分 `host:port`（兼容 IPv4、域名、`[IPv6]:port`），返回 `(host, port)`。
pub fn split_host_port(raw: &str) -> Option<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?.parse::<u16>().ok()?;
        return (port > 0).then(|| (host.to_string(), port));
    }
    let (host, port_s) = s.rsplit_once(':')?;
    let port = port_s.parse::<u16>().ok()?;
    (!host.is_empty() && port > 0).then(|| (host.to_string(), port))
}

// ---------------------------------------------------------------- 运行时状态与移动端侧车

/// 单路无公网穿透隧道实时状态（供前端 UI 展示具体命中的连接路径）
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GoLanP2pRuntimeStatus {
    /// "direct_public" | "p2p_ipv6" | "p2p_udp" | "relay_udp" | "relay_tcp" | "connecting" | "idle"
    pub transport_mode: String,
    pub peer_addr: String,
    pub observed_stun: String,
    pub local_mux_port: u16,
    pub gateway_online: bool,
    pub relay_used_bytes: u64,
    pub relay_quota_bytes: u64,
    pub effective_rate_mbps: f64,
    pub last_activity_unix: i64,
    pub last_error: String,
}

/// 写入移动端 `golan_p2p.json` 侧车的隧道规格（绝不进入 sing-box JSON）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileP2pTunnelSpec {
    pub tag: String,
    pub profile_id: String,
    pub profile_name: String,
    pub managed_server: String,
    pub device_code: String,
    pub device_id: String,
    pub license_key: String,
    pub session_id: String,
    pub client_wg_public_key: String,
    pub gateway_direct: String,
    pub gateway_ipv6_addrs: Vec<String>,
    pub gateway_stun_addr: String,
    pub relay_udp_server: String,
    pub relay_tcp_server: String,
    pub relay_ip: String,
    pub stun_ticket: String,
    pub relay_bind_ticket: String,
    pub ticket_expires_at: i64,
    pub transport_policy: String,
    pub placeholder_port: u16,
}

/// 从 `GoLanSettings` 提取全部启用且处于无公网 P2P/中继模式的档案规格，
/// 同时供移动端写 `golan_p2p.json` 与 `config_builder` 收集直连豁免 IP/域名。
pub fn collect_active_p2p_specs(
    lan: &GoLanSettings,
    device_id: &str,
    license_key: &str,
) -> Vec<MobileP2pTunnelSpec> {
    let mut out = Vec::new();
    for (idx, (tag, profile)) in enabled_profiles(lan).into_iter().enumerate() {
        let effective_mode = profile.mode.as_deref().unwrap_or(lan.mode.as_str());
        if effective_mode != "managed" {
            continue;
        }
        let Some(p2p) = profile.p2p_config.as_ref() else {
            continue;
        };
        if !p2p.is_usable() {
            continue;
        }
        let managed_server = if !profile.managed_server.trim().is_empty() {
            profile.managed_server.trim().to_string()
        } else if !lan.managed_server.trim().is_empty() {
            lan.managed_server.trim().to_string()
        } else {
            crate::obf!("https://prism.sarl")
        };
        let device_code = if !profile.device_code.trim().is_empty() {
            profile.device_code.trim().to_string()
        } else {
            lan.device_code.trim().to_string()
        };
        out.push(MobileP2pTunnelSpec {
            tag,
            profile_id: profile.id.clone(),
            profile_name: profile.name.clone(),
            managed_server,
            device_code,
            device_id: device_id.to_string(),
            license_key: license_key.to_string(),
            session_id: p2p.session_id.clone(),
            client_wg_public_key: p2p.client_public_key.clone(),
            gateway_direct: p2p.gateway_direct.clone(),
            gateway_ipv6_addrs: p2p.gateway_ipv6_addrs.clone(),
            gateway_stun_addr: p2p.gateway_stun_addr.clone(),
            relay_udp_server: p2p.relay_udp_server.clone(),
            relay_tcp_server: p2p.relay_tcp_server.clone(),
            relay_ip: p2p.relay_ip.clone(),
            stun_ticket: p2p.stun_ticket.clone(),
            relay_bind_ticket: p2p.relay_bind_ticket.clone(),
            ticket_expires_at: p2p.ticket_expires_at,
            transport_policy: normalize_transport_policy(&p2p.transport_policy).to_string(),
            placeholder_port: 51890 + (idx as u16 % 100),
        });
    }
    out
}

/// 收集全部活跃 P2P 档案涉及的外层直连目标（中继服务器 IP/域名、公网直连 IP/域名），
/// 注入 `wg_server_ips` / `wg_server_domains` 确保穿透外层包绝不绕道代理节点或回环 TUN。
pub fn collect_p2p_bypass_targets(lan: &GoLanSettings) -> (Vec<String>, Vec<String>) {
    let mut ips: Vec<String> = Vec::new();
    let mut domains: Vec<String> = Vec::new();
    let mut push_host = |raw: &str| {
        let host = raw.trim().trim_matches(|c| c == '[' || c == ']');
        if host.is_empty() || host.starts_with("127.") || host == "::1" || host == "localhost" {
            return;
        }
        if host.parse::<Ipv4Addr>().is_ok() {
            if !ips.iter().any(|x| x == host) {
                ips.push(host.to_string());
            }
        } else if host.parse::<IpAddr>().is_err() && !domains.iter().any(|x| x == host) {
            domains.push(host.to_string());
        }
    };
    for (_, profile) in enabled_profiles(lan) {
        let effective_mode = profile.mode.as_deref().unwrap_or(lan.mode.as_str());
        if effective_mode != "managed" {
            continue;
        }
        let Some(p2p) = profile.p2p_config.as_ref() else {
            continue;
        };
        if !p2p.relay_ip.trim().is_empty() {
            push_host(&p2p.relay_ip);
        }
        for ep in [
            &p2p.relay_udp_server,
            &p2p.relay_tcp_server,
            &p2p.gateway_direct,
        ] {
            if let Some((h, _)) = split_host_port(ep) {
                push_host(&h);
            }
        }
    }
    (ips, domains)
}

// ---------------------------------------------------------------- 全局桌面运行时管理器

struct RunningTunnel {
    signature: String,
    local_port: u16,
    profile_id: String,
    stop: Arc<Notify>,
    state: Arc<RwLock<TunnelLiveState>>,
}

struct TunnelLiveState {
    transport_mode: String,
    peer_addr: String,
    observed_stun: String,
    direct_v4: Option<SocketAddr>,
    direct_v6: Option<SocketAddr>,
    last_direct_v4_rx: Option<Instant>,
    last_direct_v6_rx: Option<Instant>,
    direct_is_public: bool,
    udp_relay_bound: bool,
    relay_udp_addr: Option<SocketAddr>,
    relay_bind_ticket: Vec<u8>,
    stun_ticket: Vec<u8>,
    ticket_expires_at: i64,
    gateway_direct_addr: Option<SocketAddr>,
    gateway_ipv6_addrs: Vec<SocketAddr>,
    gateway_stun_addr: Option<SocketAddr>,
    gateway_online: bool,
    relay_used_bytes: u64,
    relay_quota_bytes: u64,
    effective_rate_mbps: f64,
    tcp_tx: Option<mpsc::Sender<Vec<u8>>>,
    tcp_connecting: bool,
    wg_client_addr: Option<SocketAddr>,
    last_activity_unix: i64,
    last_error: String,
}

fn manager() -> &'static RwLock<HashMap<String, RunningTunnel>> {
    static MGR: OnceLock<RwLock<HashMap<String, RunningTunnel>>> = OnceLock::new();
    MGR.get_or_init(|| RwLock::new(HashMap::new()))
}

/// 查询当前已绑定的桌面回环 Mux 端口（`config_builder` 构建 sing-box wireguard 出站时读取）
pub fn get_local_mux_port(tag: &str) -> Option<u16> {
    manager().read().get(tag).map(|t| t.local_port)
}

/// 查询全部活跃无公网穿透隧道的实时路径状态（key 为 `profile.id` 与 `tag` 双键）
pub fn get_runtime_status_map(
    work_dir: &std::path::Path,
) -> HashMap<String, GoLanP2pRuntimeStatus> {
    let mut out = HashMap::new();
    // 1. 桌面端：直接读内存状态表
    {
        let mgr = manager().read();
        for (tag, rt) in mgr.iter() {
            let st = rt.state.read();
            let snapshot = GoLanP2pRuntimeStatus {
                transport_mode: st.transport_mode.clone(),
                peer_addr: st.peer_addr.clone(),
                observed_stun: st.observed_stun.clone(),
                local_mux_port: rt.local_port,
                gateway_online: st.gateway_online,
                relay_used_bytes: st.relay_used_bytes,
                relay_quota_bytes: st.relay_quota_bytes,
                effective_rate_mbps: st.effective_rate_mbps,
                last_activity_unix: st.last_activity_unix,
                last_error: st.last_error.clone(),
            };
            out.insert(tag.clone(), snapshot.clone());
            if !rt.profile_id.is_empty() {
                out.insert(rt.profile_id.clone(), snapshot);
            }
        }
    }
    // 2. 移动端（iOS 扩展 / Android VpnService）：读取 Go 内核写入的 golan_p2p_status.json 侧车
    if out.is_empty()
        && let Some(mobile_map) = read_mobile_p2p_status_sidecar(work_dir)
    {
        out.extend(mobile_map);
    }
    out
}

fn read_mobile_p2p_status_sidecar(
    work_dir: &std::path::Path,
) -> Option<HashMap<String, GoLanP2pRuntimeStatus>> {
    #[cfg(target_os = "ios")]
    let raw = crate::platform::ios::app_group_dir()
        .and_then(|g| {
            std::fs::read_to_string(
                std::path::Path::new(&g)
                    .join("prism_work")
                    .join("golan_p2p_status.json"),
            )
            .ok()
        })
        .or_else(|| std::fs::read_to_string(work_dir.join("golan_p2p_status.json")).ok())?;
    #[cfg(not(target_os = "ios"))]
    let raw = std::fs::read_to_string(work_dir.join("golan_p2p_status.json")).ok()?;
    serde_json::from_str::<HashMap<String, GoLanP2pRuntimeStatus>>(&raw).ok()
}

/// 停止全部运行中的桌面端无公网穿透 Mux 隧道（在 `do_stop` 时调用）
pub fn stop_all_tunnels() {
    let mut mgr = manager().write();
    let count = mgr.len();
    for (_, rt) in mgr.drain() {
        rt.stop.notify_waiters();
    }
    if count > 0 {
        crate::core::logger::info(
            crate::core::logger::MOD_GO_LAN,
            &format!("已停止 {count} 路 Go Lan 无公网穿透本地桥接隧道"),
        );
    }
}

fn spec_signature(spec: &MobileP2pTunnelSpec) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        spec.profile_id,
        spec.device_code,
        spec.session_id,
        spec.client_wg_public_key,
        spec.gateway_direct,
        spec.gateway_stun_addr,
        spec.relay_udp_server,
        spec.relay_tcp_server,
        spec.transport_policy
    )
}

/// 桌面端启动 / 重载前对齐活跃无公网穿透隧道：
/// - 配置未变的运行中隧道原地复用（端口不变、不断流）；
/// - 已停用或参数变更的隧道先停再建；
/// - 移动端由 Go `ios-kernel/golan_p2p.go` 在 VPN 进程内直接承载（避免 iOS 锁屏挂起主进程）。
pub async fn reconcile_desktop_tunnels(
    lan: &GoLanSettings,
    device_id: &str,
    license_key: &str,
) -> Result<(), String> {
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        let _ = (lan, device_id, license_key);
        return Ok(());
    }
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        let specs = collect_active_p2p_specs(lan, device_id, license_key);
        let desired_tags: std::collections::HashSet<String> =
            specs.iter().map(|s| s.tag.clone()).collect();

        // 1. 回收不再启用或配置已变更的隧道
        {
            let mut mgr = manager().write();
            let to_remove: Vec<String> = mgr
                .iter()
                .filter(|(tag, rt)| {
                    !desired_tags.contains(*tag)
                        || specs
                            .iter()
                            .find(|s| &s.tag == *tag)
                            .map(|s| spec_signature(s) != rt.signature)
                            .unwrap_or(true)
                })
                .map(|(tag, _)| tag.clone())
                .collect();
            for tag in to_remove {
                if let Some(old) = mgr.remove(&tag) {
                    old.stop.notify_waiters();
                }
            }
        }

        // 2. 启动缺失的新隧道
        for spec in specs {
            if manager().read().contains_key(&spec.tag) {
                continue;
            }
            let p2p_meta = enabled_profiles(lan)
                .into_iter()
                .find(|(t, _)| t == &spec.tag)
                .and_then(|(_, p)| p.p2p_config);
            let running = spawn_p2p_tunnel(spec.clone(), p2p_meta.as_ref()).await?;
            crate::core::logger::info(
                crate::core::logger::MOD_GO_LAN,
                &format!(
                    "无公网穿透桥接已就绪: {} ({}) → 127.0.0.1:{} [策略={}]",
                    spec.profile_name, spec.tag, running.local_port, spec.transport_policy
                ),
            );
            manager().write().insert(spec.tag.clone(), running);
        }
        Ok(())
    }
}

/// 绑定纯 IPv6 (`IPV6_V6ONLY = true`) UDP 套接字；无 IPv6 协议栈时安全返回 None。
fn bind_ipv6_only_udp() -> Option<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    let _ = sock.set_only_v6(true);
    sock.set_nonblocking(true).ok()?;
    let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0);
    sock.bind(&addr.into()).ok()?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock).ok()
}

async fn resolve_udp_target(
    primary: &str,
    fallback_ip: &str,
    default_port: u16,
) -> Option<SocketAddr> {
    if !primary.trim().is_empty()
        && let Ok(mut addrs) = tokio::net::lookup_host(primary.trim()).await
    {
        if let Some(v4) = addrs.find(|a| a.is_ipv4()) {
            return Some(v4);
        }
    }
    if !fallback_ip.trim().is_empty() {
        let candidate = if fallback_ip.contains(':') {
            fallback_ip.trim().to_string()
        } else {
            format!("{}:{default_port}", fallback_ip.trim())
        };
        if let Ok(addr) = candidate.parse::<SocketAddr>() {
            return Some(addr);
        }
    }
    None
}

async fn resolve_any_udp(raw: &str) -> Option<SocketAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Some(addr);
    }
    tokio::net::lookup_host(s).await.ok()?.next()
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 启动单路无公网穿透本地 UDP Mux 桥（`127.0.0.1:0` ↔ 5 级自适应通道）。
async fn spawn_p2p_tunnel(
    spec: MobileP2pTunnelSpec,
    p2p_meta: Option<&GoLanP2pConfig>,
) -> Result<RunningTunnel, String> {
    let sid = decode_session_id(&spec.session_id)
        .ok_or_else(|| "无公网会话 ID 格式无效，请重新拉取配置".to_string())?;
    let local_wg = Arc::new(
        UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .map_err(|e| format!("绑定本地回环端口失败: {e}"))?,
    );
    let local_port = local_wg.local_addr().map_err(|e| e.to_string())?.port();

    let ext_v4 = Arc::new(
        UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
            .await
            .map_err(|e| format!("绑定外网 IPv4 UDP 失败: {e}"))?,
    );
    let ext_v6 = bind_ipv6_only_udp().map(Arc::new);

    let relay_udp_port = split_host_port(&spec.relay_udp_server)
        .map(|(_, p)| p)
        .unwrap_or(34780);
    let relay_udp_addr =
        resolve_udp_target(&spec.relay_udp_server, &spec.relay_ip, relay_udp_port).await;
    let gw_direct_addr = resolve_any_udp(&spec.gateway_direct).await;
    let gw_stun_addr = resolve_any_udp(&spec.gateway_stun_addr).await;
    let mut gw_v6_addrs = Vec::new();
    for raw in &spec.gateway_ipv6_addrs {
        if let Ok(a) = raw.trim().parse::<SocketAddr>()
            && a.is_ipv6()
        {
            gw_v6_addrs.push(a);
        }
    }

    let relay_ticket = decode_ticket_b64url(&spec.relay_bind_ticket, 37).unwrap_or_default();
    let stun_ticket = decode_ticket_b64url(&spec.stun_ticket, 44).unwrap_or_default();

    let state = Arc::new(RwLock::new(TunnelLiveState {
        transport_mode: "connecting".to_string(),
        peer_addr: String::new(),
        observed_stun: String::new(),
        direct_v4: None,
        direct_v6: None,
        last_direct_v4_rx: None,
        last_direct_v6_rx: None,
        direct_is_public: false,
        udp_relay_bound: false,
        relay_udp_addr,
        relay_bind_ticket: relay_ticket,
        stun_ticket,
        ticket_expires_at: spec.ticket_expires_at,
        gateway_direct_addr: gw_direct_addr,
        gateway_ipv6_addrs: gw_v6_addrs,
        gateway_stun_addr: gw_stun_addr,
        gateway_online: p2p_meta.map(|m| m.gateway_online).unwrap_or(true),
        relay_used_bytes: p2p_meta.map(|m| m.relay_used_bytes).unwrap_or(0),
        relay_quota_bytes: p2p_meta.map(|m| m.relay_quota_bytes).unwrap_or(0),
        effective_rate_mbps: p2p_meta.map(|m| m.effective_rate_mbps).unwrap_or(0.0),
        tcp_tx: None,
        tcp_connecting: false,
        wg_client_addr: None,
        last_activity_unix: now_unix(),
        last_error: String::new(),
    }));

    let stop = Arc::new(Notify::new());
    let policy = normalize_transport_policy(&spec.transport_policy).to_string();

    // 1. 下行：本地 sing-box WireGuard → 外网（按 5 级优先级选路）
    {
        let local_wg = local_wg.clone();
        let ext_v4 = ext_v4.clone();
        let ext_v6 = ext_v6.clone();
        let state = state.clone();
        let stop = stop.clone();
        let policy = policy.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_RELAY_PACKET];
            loop {
                tokio::select! {
                    _ = stop.notified() => break,
                    res = local_wg.recv_from(&mut buf) => {
                        let Ok((n, src)) = res else { continue };
                        if n == 0 { continue; }
                        let payload = &buf[..n];

                        let (direct_v6, direct_v4, direct_public_fallback, relay_udp, tcp_tx) = {
                            let mut st = state.write();
                            st.wg_client_addr = Some(src);
                            st.last_activity_unix = now_unix();
                            let v6_fresh = st.direct_v6.filter(|_| {
                                st.last_direct_v6_rx.is_some_and(|t| t.elapsed() < Duration::from_secs(30))
                            });
                            let v4_fresh = st.direct_v4.filter(|_| {
                                st.last_direct_v4_rx.is_some_and(|t| t.elapsed() < Duration::from_secs(30))
                            });
                            let pub_ep = if policy != POLICY_RELAY_ONLY {
                                st.gateway_direct_addr
                            } else {
                                None
                            };
                            (v6_fresh, v4_fresh, pub_ep, st.relay_udp_addr, st.tcp_tx.clone())
                        };

                        // 情况 3：IPv6 P2P 直连（0 VPS 流量）
                        if policy != POLICY_RELAY_ONLY
                            && let (Some(addr), Some(v6_sock)) = (direct_v6, ext_v6.as_ref())
                        {
                            let _ = v6_sock.send_to(payload, addr).await;
                            continue;
                        }
                        // 情况 2 / 4：公网直连或 IPv4 UDP 打洞 P2P 直连（0 VPS 流量）
                        if policy != POLICY_RELAY_ONLY
                            && let Some(addr) = direct_v4
                        {
                            let _ = ext_v4.send_to(payload, addr).await;
                            continue;
                        }
                        // 情况 2 冷启动首包：若 Agent 配置了公网直连地址，先直接尝试原包直发
                        if policy != POLICY_RELAY_ONLY
                            && let Some(pub_addr) = direct_public_fallback
                        {
                            if pub_addr.is_ipv4() {
                                let _ = ext_v4.send_to(payload, pub_addr).await;
                            } else if let Some(v6_sock) = ext_v6.as_ref() {
                                let _ = v6_sock.send_to(payload, pub_addr).await;
                            }
                            if policy == POLICY_P2P_ONLY {
                                continue;
                            }
                        }

                        if policy == POLICY_P2P_ONLY {
                            continue;
                        }

                        // 情况 5a / 5b：VPS 加密盲中继（内层仍为端到端 WireGuard 密文）
                        if let Some(frame) = build_relay_data(&sid, payload) {
                            if let Some(tx) = tcp_tx {
                                let _ = tx.try_send(frame);
                            } else if let Some(r_addr) = relay_udp {
                                let _ = ext_v4.send_to(&frame, r_addr).await;
                            }
                        }
                    }
                }
            }
        });
    }

    // 2. 上行 IPv4：接收 STUN 回包 / Relay Bound / P2P 打洞 / 中继数据 / 直连 WG 包
    {
        let local_wg = local_wg.clone();
        let ext_v4 = ext_v4.clone();
        let state = state.clone();
        let stop = stop.clone();
        let tag = spec.tag.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_RELAY_PACKET + 64];
            loop {
                tokio::select! {
                    _ = stop.notified() => break,
                    res = ext_v4.recv_from(&mut buf) => {
                        let Ok((n, src)) = res else { continue };
                        handle_external_udp_packet(
                            &buf[..n],
                            src,
                            false,
                            &sid,
                            &tag,
                            &ext_v4,
                            &local_wg,
                            &state,
                        ).await;
                    }
                }
            }
        });
    }

    // 3. 上行 IPv6（情况 3：IPv6 P2P 直连通道）
    if let Some(v6_sock) = ext_v6.clone() {
        let local_wg = local_wg.clone();
        let state = state.clone();
        let stop = stop.clone();
        let tag = spec.tag.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_RELAY_PACKET + 64];
            loop {
                tokio::select! {
                    _ = stop.notified() => break,
                    res = v6_sock.recv_from(&mut buf) => {
                        let Ok((n, src)) = res else { continue };
                        handle_external_udp_packet(
                            &buf[..n],
                            src,
                            true,
                            &sid,
                            &tag,
                            &v6_sock,
                            &local_wg,
                            &state,
                        ).await;
                    }
                }
            }
        });
    }

    // 4. 控制面协调器：STUN 发现 → 信令交换 → 并发 P2P 打洞 → UDP 暖中继 → 3s 封 UDP 降级 TLS 1.3 → 周期续签与直连升级
    {
        let ext_v4 = ext_v4.clone();
        let ext_v6 = ext_v6.clone();
        let local_wg = local_wg.clone();
        let state = state.clone();
        let stop = stop.clone();
        let spec_ctrl = spec.clone();
        let policy_ctrl = policy.clone();
        tokio::spawn(async move {
            run_p2p_control_loop(
                spec_ctrl,
                sid,
                policy_ctrl,
                ext_v4,
                ext_v6,
                local_wg,
                state,
                stop,
            )
            .await;
        });
    }

    Ok(RunningTunnel {
        signature: spec_signature(&spec),
        local_port,
        profile_id: spec.profile_id,
        stop,
        state,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_external_udp_packet(
    pkt: &[u8],
    src: SocketAddr,
    is_v6: bool,
    sid: &[u8; 8],
    tag: &str,
    reply_sock: &UdpSocket,
    local_wg: &UdpSocket,
    state: &Arc<RwLock<TunnelLiveState>>,
) {
    if pkt.len() >= 4 && pkt[0..3] == PROTO_MAGIC {
        match pkt[3] {
            PKT_STUN_RESP => {
                if let Some(obs) = parse_stun_response(pkt) {
                    let obs_str = obs.to_string();
                    let changed = {
                        let mut st = state.write();
                        let ch = st.observed_stun != obs_str;
                        st.observed_stun = obs_str.clone();
                        ch
                    };
                    if changed {
                        crate::core::logger::info(
                            crate::core::logger::MOD_GO_LAN,
                            &format!("[{tag}] STUN 公网映射地址: {obs_str}"),
                        );
                    }
                }
            }
            PKT_RELAY_BOUND => {
                if let Some((_, bound_sid)) = parse_relay_bound(pkt)
                    && &bound_sid == sid
                {
                    let mut st = state.write();
                    st.udp_relay_bound = true;
                    st.last_activity_unix = now_unix();
                    if st.transport_mode == "connecting" || st.transport_mode == "idle" {
                        st.transport_mode = "relay_udp".to_string();
                        st.peer_addr = st.relay_udp_addr.map(|a| a.to_string()).unwrap_or_default();
                    }
                }
            }
            PKT_P2P_PUNCH => {
                if pkt.len() >= 12 && &pkt[4..12] == sid {
                    let ack = build_punch_frame(PKT_P2P_PUNCH_OK, sid);
                    let _ = reply_sock.send_to(&ack, src).await;
                    record_direct_hit(state, src, is_v6, tag);
                }
            }
            PKT_P2P_PUNCH_OK => {
                if pkt.len() >= 12 && &pkt[4..12] == sid {
                    record_direct_hit(state, src, is_v6, tag);
                }
            }
            PKT_RELAY_DATA => {
                if let Some(wg_payload) = parse_relay_data(pkt, sid) {
                    let wg_dst = {
                        let mut st = state.write();
                        st.last_activity_unix = now_unix();
                        let direct_alive = st
                            .last_direct_v6_rx
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(30))
                            || st
                                .last_direct_v4_rx
                                .is_some_and(|t| t.elapsed() < Duration::from_secs(30));
                        if !direct_alive {
                            st.transport_mode = "relay_udp".to_string();
                            st.peer_addr = src.to_string();
                        }
                        st.wg_client_addr
                    };
                    if let Some(dst) = wg_dst {
                        let _ = local_wg.send_to(wg_payload, dst).await;
                    }
                }
            }
            PKT_RELAY_PONG => {
                state.write().last_activity_unix = now_unix();
            }
            _ => {}
        }
        return;
    }

    // 原生直连 WireGuard 密文包（情况 2 公网直连 / 情况 3 IPv6 P2P / 情况 4 UDP 打洞 P2P）
    if pkt.len() >= 16 {
        record_direct_hit(state, src, is_v6, tag);
        let wg_dst = state.read().wg_client_addr;
        if let Some(dst) = wg_dst {
            let _ = local_wg.send_to(pkt, dst).await;
        }
    }
}

fn record_direct_hit(
    state: &Arc<RwLock<TunnelLiveState>>,
    src: SocketAddr,
    is_v6: bool,
    tag: &str,
) {
    let prev_mode: Option<String> = {
        let mut st = state.write();
        st.last_activity_unix = now_unix();
        let is_pub = st.gateway_direct_addr == Some(src);
        let next_mode = if is_pub {
            st.direct_is_public = true;
            "direct_public"
        } else if is_v6 {
            "p2p_ipv6"
        } else {
            "p2p_udp"
        };
        if is_v6 {
            st.direct_v6 = Some(src);
            st.last_direct_v6_rx = Some(Instant::now());
        } else {
            st.direct_v4 = Some(src);
            st.last_direct_v4_rx = Some(Instant::now());
        }
        let changed = st.transport_mode != next_mode;
        let old = st.transport_mode.clone();
        st.transport_mode = next_mode.to_string();
        st.peer_addr = src.to_string();
        changed.then_some(old)
    };
    if let Some(old) = prev_mode {
        let mode_now = state.read().transport_mode.clone();
        crate::core::logger::info(
            crate::core::logger::MOD_GO_LAN,
            &format!("[{tag}] 无公网穿透通道已切换: {old} → {mode_now} ({src})，零 VPS 中继流量"),
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_p2p_control_loop(
    spec: MobileP2pTunnelSpec,
    sid: [u8; 8],
    policy: String,
    ext_v4: Arc<UdpSocket>,
    ext_v6: Option<Arc<UdpSocket>>,
    local_wg: Arc<UdpSocket>,
    state: Arc<RwLock<TunnelLiveState>>,
    stop: Arc<Notify>,
) {
    let punch = build_punch_frame(PKT_P2P_PUNCH, &sid);
    let ping = build_relay_ping(&sid);

    // 阶段 A：若策略允许 P2P/直连，立即发出 STUN 探测 + 公网直连/IPv6/UDP 初始打洞
    if policy != POLICY_RELAY_ONLY {
        send_stun_and_punches(&ext_v4, ext_v6.as_deref(), &state, &punch).await;
        // 给 STUN 回包 450ms，随后主动发一次 /api/golan/signal 把本机公网候选地址推送给内网 Agent
        tokio::select! {
            _ = stop.notified() => return,
            _ = tokio::time::sleep(Duration::from_millis(450)) => {}
        }
        let v6_port = ext_v6
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0);
        let _ = exchange_signal_with_hub(&spec, v6_port, &state).await;
        // 二次打洞脉冲（含最新候选地址）
        for _ in 0..3 {
            send_punches_only(&ext_v4, ext_v6.as_deref(), &state, &punch).await;
            tokio::select! {
                _ = stop.notified() => return,
                _ = tokio::time::sleep(Duration::from_millis(120)) => {}
            }
        }
    }

    // 阶段 B：若策略允许中继，发送 UDP 中继暖绑定；若 3 秒内既无 P2P 又无 UDP 绑定确认，自动切 TLS 1.3
    if policy != POLICY_P2P_ONLY {
        send_udp_relay_bind(&ext_v4, &state).await;
        let state_tcp = state.clone();
        let local_wg_tcp = local_wg.clone();
        let stop_tcp = stop.clone();
        let relay_tcp_server = spec.relay_tcp_server.clone();
        let tag_tcp = spec.tag.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = stop_tcp.notified() => return,
                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
            }
            maybe_start_tcp_tls_fallback(
                relay_tcp_server,
                sid,
                tag_tcp,
                local_wg_tcp,
                state_tcp,
                stop_tcp,
            )
            .await;
        });
    }

    // 阶段 C：常驻维护循环（25 秒周期：保活中继、提前续签 Ticket、网络恢复时自动升回 P2P 直连）
    let mut ticker = tokio::time::interval(Duration::from_secs(25));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await; // 跳过首次立即触发

    loop {
        tokio::select! {
            _ = stop.notified() => break,
            _ = ticker.tick() => {
                let (direct_alive, need_renew, use_tcp, relay_udp) = {
                    let st = state.read();
                    let v6_ok = st.last_direct_v6_rx.is_some_and(|t| t.elapsed() < Duration::from_secs(30));
                    let v4_ok = st.last_direct_v4_rx.is_some_and(|t| t.elapsed() < Duration::from_secs(30));
                    let renew = now_unix() + 180 >= st.ticket_expires_at;
                    (v6_ok || v4_ok, renew, st.tcp_tx.is_some(), st.relay_udp_addr)
                };

                // 1. 直连保活（无 VPS 流量）
                if direct_alive && policy != POLICY_RELAY_ONLY {
                    let (v6, v4) = {
                        let st = state.read();
                        (st.direct_v6, st.direct_v4)
                    };
                    if let (Some(a), Some(s)) = (v6, ext_v6.as_deref()) {
                        let _ = s.send_to(&punch, a).await;
                    }
                    if let Some(a) = v4 {
                        let _ = ext_v4.send_to(&punch, a).await;
                    }
                }

                // 2. 票据临期或当前仍在中继/连接中 → 重新 STUN + 调 /api/golan/signal 续签并尝试升级 P2P
                if need_renew || (!direct_alive && policy != POLICY_RELAY_ONLY) {
                    if policy != POLICY_RELAY_ONLY {
                        send_stun_and_punches(&ext_v4, ext_v6.as_deref(), &state, &punch).await;
                    }
                    let v6_port = ext_v6
                        .as_ref()
                        .and_then(|s| s.local_addr().ok())
                        .map(|a| a.port())
                        .unwrap_or(0);
                    let _ = exchange_signal_with_hub(&spec, v6_port, &state).await;
                    if policy != POLICY_RELAY_ONLY {
                        send_punches_only(&ext_v4, ext_v6.as_deref(), &state, &punch).await;
                    }
                }

                // 3. 非直连且允许中继时维护中继会话活性（直连状态下不发中继心跳，零 VPS 开销）
                if !direct_alive && policy != POLICY_P2P_ONLY {
                    if use_tcp {
                        let tx_opt = state.read().tcp_tx.clone();
                        if let Some(tx) = tx_opt {
                            let _ = tx.try_send(ping.to_vec());
                        }
                    } else {
                        send_udp_relay_bind(&ext_v4, &state).await;
                        if let Some(r_addr) = relay_udp {
                            let _ = ext_v4.send_to(&ping, r_addr).await;
                        }
                        if !state.read().udp_relay_bound {
                            let state_tcp = state.clone();
                            let local_wg_tcp = local_wg.clone();
                            let stop_tcp = stop.clone();
                            let relay_tcp_server = spec.relay_tcp_server.clone();
                            let tag_tcp = spec.tag.clone();
                            tokio::spawn(async move {
                                maybe_start_tcp_tls_fallback(
                                    relay_tcp_server,
                                    sid,
                                    tag_tcp,
                                    local_wg_tcp,
                                    state_tcp,
                                    stop_tcp,
                                )
                                .await;
                            });
                        }
                    }
                }
            }
        }
    }
}

async fn send_stun_and_punches(
    ext_v4: &UdpSocket,
    ext_v6: Option<&UdpSocket>,
    state: &Arc<RwLock<TunnelLiveState>>,
    punch: &[u8; 12],
) {
    let (relay_udp, stun_pkt) = {
        let st = state.read();
        (st.relay_udp_addr, st.stun_ticket.clone())
    };
    if let Some(addr) = relay_udp
        && stun_pkt.len() == 44
    {
        let _ = ext_v4.send_to(&stun_pkt, addr).await;
    }
    send_punches_only(ext_v4, ext_v6, state, punch).await;
}

async fn send_punches_only(
    ext_v4: &UdpSocket,
    ext_v6: Option<&UdpSocket>,
    state: &Arc<RwLock<TunnelLiveState>>,
    punch: &[u8; 12],
) {
    let (pub_ep, v6_list, stun_ep) = {
        let st = state.read();
        (
            st.gateway_direct_addr,
            st.gateway_ipv6_addrs.clone(),
            st.gateway_stun_addr,
        )
    };
    if let Some(ep) = pub_ep {
        if ep.is_ipv4() {
            let _ = ext_v4.send_to(punch, ep).await;
        } else if let Some(s6) = ext_v6 {
            let _ = s6.send_to(punch, ep).await;
        }
    }
    if let Some(s6) = ext_v6 {
        for ep in v6_list {
            let _ = s6.send_to(punch, ep).await;
        }
    }
    if let Some(ep) = stun_ep {
        let _ = ext_v4.send_to(punch, ep).await;
    }
}

async fn send_udp_relay_bind(ext_v4: &UdpSocket, state: &Arc<RwLock<TunnelLiveState>>) {
    let (relay_udp, ticket) = {
        let st = state.read();
        (st.relay_udp_addr, st.relay_bind_ticket.clone())
    };
    if let Some(addr) = relay_udp
        && ticket.len() == 37
    {
        let _ = ext_v4.send_to(&ticket, addr).await;
    }
}

/// 调用 `POST /api/golan/signal` 刷新候选地址（STUN / IPv6）与短有效期签名中继票据。
async fn exchange_signal_with_hub(
    spec: &MobileP2pTunnelSpec,
    v6_port: u16,
    state: &Arc<RwLock<TunnelLiveState>>,
) -> Result<(), String> {
    let server = spec.managed_server.trim().trim_end_matches('/');
    if server.is_empty() || spec.device_code.trim().is_empty() || spec.license_key.trim().is_empty()
    {
        return Ok(());
    }
    let observed_stun = state.read().observed_stun.clone();
    let v6_addrs = discover_global_ipv6_addrs(v6_port);
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(format!("{server}/api/golan/signal"))
        .header("X-Request-Source", "prism-app")
        .json(&serde_json::json!({
            "device_code": spec.device_code,
            "device_id": spec.device_id,
            "license_key": spec.license_key,
            "client_wg_public_key": spec.client_wg_public_key,
            "client_ipv6_addrs": v6_addrs,
            "client_stun_addr": observed_stun,
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("signal HTTP {}", resp.status()));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let mut st = state.write();
    if let Some(online) = body.get("gateway_online").and_then(|v| v.as_bool()) {
        st.gateway_online = online;
    }
    if let Some(arr) = body.get("gateway_ipv6_addrs").and_then(|v| v.as_array()) {
        st.gateway_ipv6_addrs = arr
            .iter()
            .filter_map(|v| v.as_str())
            .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
            .filter(|a| a.is_ipv6())
            .collect();
    }
    if let Some(s) = body.get("gateway_stun_addr").and_then(|v| v.as_str())
        && let Ok(a) = s.trim().parse::<SocketAddr>()
    {
        st.gateway_stun_addr = Some(a);
    }
    if let Some(t) = body.get("relay_bind_ticket").and_then(|v| v.as_str())
        && let Some(raw) = decode_ticket_b64url(t, 37)
    {
        st.relay_bind_ticket = raw;
    }
    if let Some(exp) = body.get("ticket_expires_at").and_then(|v| v.as_i64()) {
        st.ticket_expires_at = exp;
    }
    Ok(())
}

/// 情况 5b：企业防火墙彻底封禁外网 UDP 时，自动回落至 `ptp.prism.sarl:34781` TCP TLS 1.3 加密盲中继。
async fn maybe_start_tcp_tls_fallback(
    tcp_server: String,
    sid: [u8; 8],
    tag: String,
    local_wg: Arc<UdpSocket>,
    state: Arc<RwLock<TunnelLiveState>>,
    stop: Arc<Notify>,
) {
    let ticket = {
        let mut st = state.write();
        let direct_alive = st
            .last_direct_v6_rx
            .is_some_and(|t| t.elapsed() < Duration::from_secs(30))
            || st
                .last_direct_v4_rx
                .is_some_and(|t| t.elapsed() < Duration::from_secs(30));
        if direct_alive || st.udp_relay_bound || st.tcp_tx.is_some() || st.tcp_connecting {
            return;
        }
        if st.relay_bind_ticket.len() != 37 || tcp_server.trim().is_empty() {
            return;
        }
        st.tcp_connecting = true;
        st.relay_bind_ticket.clone()
    };

    let Some((host, _port)) = split_host_port(&tcp_server) else {
        state.write().tcp_connecting = false;
        return;
    };

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let Ok(server_name) = ServerName::try_from(host.clone()) else {
        state.write().tcp_connecting = false;
        return;
    };

    let tcp =
        match tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(&tcp_server)).await {
            Ok(Ok(s)) => s,
            _ => {
                let mut st = state.write();
                st.tcp_connecting = false;
                st.last_error = "TCP TLS 中继连接超时".to_string();
                return;
            }
        };
    let _ = tcp.set_nodelay(true);

    let mut tls_stream =
        match tokio::time::timeout(Duration::from_secs(6), connector.connect(server_name, tcp))
            .await
        {
            Ok(Ok(s)) => s,
            _ => {
                let mut st = state.write();
                st.tcp_connecting = false;
                st.last_error = "TCP TLS 1.3 握手失败".to_string();
                return;
            }
        };

    // 发送 [2-byte BE len][37-byte relay_bind_ticket]
    let hdr = (ticket.len() as u16).to_be_bytes();
    if tls_stream.write_all(&hdr).await.is_err() || tls_stream.write_all(&ticket).await.is_err() {
        state.write().tcp_connecting = false;
        return;
    }

    // 读取 13 字节 RELAY_BOUND 确认
    let mut ack_hdr = [0u8; 2];
    if tokio::time::timeout(Duration::from_secs(5), tls_stream.read_exact(&mut ack_hdr))
        .await
        .is_err()
    {
        state.write().tcp_connecting = false;
        return;
    }
    let ack_len = u16::from_be_bytes(ack_hdr) as usize;
    if !(12..=MAX_RELAY_PACKET).contains(&ack_len) {
        state.write().tcp_connecting = false;
        return;
    }
    let mut ack_buf = vec![0u8; ack_len];
    if tokio::time::timeout(Duration::from_secs(5), tls_stream.read_exact(&mut ack_buf))
        .await
        .is_err()
        || parse_relay_bound(&ack_buf).is_none()
    {
        state.write().tcp_connecting = false;
        return;
    }

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    {
        let mut st = state.write();
        st.tcp_connecting = false;
        st.tcp_tx = Some(tx);
        st.transport_mode = "relay_tcp".to_string();
        st.peer_addr = tcp_server.clone();
        st.last_activity_unix = now_unix();
        st.last_error.clear();
    }
    crate::core::logger::info(
        crate::core::logger::MOD_GO_LAN,
        &format!("[{tag}] 检测到 UDP 受限，已自动切换至 TCP TLS 1.3 加密盲中继 ({tcp_server})"),
    );

    let (mut reader, mut writer) = tokio::io::split(tls_stream);
    let stop_w = stop.clone();
    let write_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_w.notified() => break,
                maybe = rx.recv() => {
                    let Some(frame) = maybe else { break };
                    if frame.len() > MAX_RELAY_PACKET { continue; }
                    let hdr = (frame.len() as u16).to_be_bytes();
                    if writer.write_all(&hdr).await.is_err() || writer.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut frame_hdr = [0u8; 2];
    let mut frame_buf = vec![0u8; MAX_RELAY_PACKET];
    loop {
        tokio::select! {
            _ = stop.notified() => break,
            res = tokio::time::timeout(Duration::from_secs(90), reader.read_exact(&mut frame_hdr)) => {
                if !matches!(res, Ok(Ok(_))) { break; }
                let len = u16::from_be_bytes(frame_hdr) as usize;
                if !(12..=MAX_RELAY_PACKET).contains(&len) { break; }
                if !matches!(
                    tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut frame_buf[..len])).await,
                    Ok(Ok(_))
                ) {
                    break;
                }
                if let Some(wg_payload) = parse_relay_data(&frame_buf[..len], &sid) {
                    let wg_dst = {
                        let mut st = state.write();
                        st.last_activity_unix = now_unix();
                        st.wg_client_addr
                    };
                    if let Some(dst) = wg_dst {
                        let _ = local_wg.send_to(wg_payload, dst).await;
                    }
                }
            }
        }
    }

    write_task.abort();
    let mut st = state.write();
    st.tcp_tx = None;
    if st.transport_mode == "relay_tcp" {
        st.transport_mode = "connecting".to_string();
    }
}

// ---------------------------------------------------------------- 单元测试 & 本地环回端到端场景测试

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode_32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn test_rfc7748_x25519_test_vectors() {
        // RFC 7748 Section 5.2 Test Vector 1
        let scalar =
            hex_decode_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = hex_decode_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let expected =
            hex_decode_32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(x25519_scalar_mult(&scalar, &u), expected);

        // RFC 7748 Section 6.1 Alice/Bob Diffie-Hellman key agreement
        let alice_priv =
            hex_decode_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub_expected =
            hex_decode_32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_priv =
            hex_decode_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub_expected =
            hex_decode_32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_expected =
            hex_decode_32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        let mut base = [0u8; 32];
        base[0] = 9;
        let alice_pub = x25519_scalar_mult(&alice_priv, &base);
        let bob_pub = x25519_scalar_mult(&bob_priv, &base);
        assert_eq!(alice_pub, alice_pub_expected);
        assert_eq!(bob_pub, bob_pub_expected);
        assert_eq!(x25519_scalar_mult(&alice_priv, &bob_pub), shared_expected);
        assert_eq!(x25519_scalar_mult(&bob_priv, &alice_pub), shared_expected);
    }

    #[test]
    fn test_generate_and_derive_wg_keypair() {
        let (priv_b64, pub_b64) = generate_wg_keypair();
        assert_eq!(STANDARD.decode(&priv_b64).unwrap().len(), 32);
        assert_eq!(STANDARD.decode(&pub_b64).unwrap().len(), 32);
        assert_eq!(
            derive_wg_public_key(&priv_b64).as_deref(),
            Some(pub_b64.as_str())
        );
    }

    #[test]
    fn test_protocol_codec_roundtrip() {
        let sid = decode_session_id("0123456789abcdef").unwrap();
        let punch = build_punch_frame(PKT_P2P_PUNCH, &sid);
        assert_eq!(&punch[0..4], &[b'P', b'L', 0x01, PKT_P2P_PUNCH]);
        assert_eq!(&punch[4..12], &sid);

        let wg_sample = b"wireguard-ciphertext-payload-32b";
        let frame = build_relay_data(&sid, wg_sample).unwrap();
        assert_eq!(parse_relay_data(&frame, &sid), Some(&wg_sample[..]));
        let wrong_sid = [9u8; 8];
        assert_eq!(parse_relay_data(&frame, &wrong_sid), None);

        // STUN IPv4 response parse
        let mut stun = vec![b'P', b'L', 0x01, PKT_STUN_RESP];
        stun.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // nonce
        stun.push(4); // ipv4 len
        stun.extend_from_slice(&[203, 0, 113, 42]);
        stun.extend_from_slice(&54321u16.to_be_bytes());
        assert_eq!(
            parse_stun_response(&stun),
            Some("203.0.113.42:54321".parse().unwrap())
        );

        // STUN IPv6 response parse
        let mut stun6 = vec![b'P', b'L', 0x01, PKT_STUN_RESP];
        stun6.extend_from_slice(&[0u8; 8]);
        stun6.push(16);
        let v6: Ipv6Addr = "240e:1234::5678".parse().unwrap();
        stun6.extend_from_slice(&v6.octets());
        stun6.extend_from_slice(&41234u16.to_be_bytes());
        assert_eq!(
            parse_stun_response(&stun6),
            Some("[240e:1234::5678]:41234".parse().unwrap())
        );

        // Global IPv6 filter
        assert!(is_global_unicast_ipv6("240e:1234::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("fe80::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("fd12:3456::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn test_p2p_udp_punch_direct_end_to_end() {
        // 模拟场景 4：锥形 NAT 下双向 P2P 打洞成功 → 直接透传原生 WireGuard 密文，零中继包
        let mock_agent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let agent_addr = mock_agent.local_addr().unwrap();
        let sid_hex = "aabbccddeeff0011";
        let sid = decode_session_id(sid_hex).unwrap();

        let agent_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut saw_punch = false;
            loop {
                let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_secs(3), mock_agent.recv_from(&mut buf))
                        .await
                else {
                    break;
                };
                if n >= 12 && buf[0..3] == PROTO_MAGIC && buf[3] == PKT_P2P_PUNCH {
                    saw_punch = true;
                    let ack = build_punch_frame(PKT_P2P_PUNCH_OK, &sid);
                    let _ = mock_agent.send_to(&ack, src).await;
                } else if n >= 16 {
                    // 回显原生 WireGuard 密文包
                    let mut reply = b"WG-ECHO:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = mock_agent.send_to(&reply, src).await;
                    break;
                }
            }
            saw_punch
        });

        let spec = MobileP2pTunnelSpec {
            tag: "go-lan-p2p-test".into(),
            profile_id: "p2p1".into(),
            profile_name: "公司内网".into(),
            managed_server: String::new(),
            device_code: "PRISM-TEST-0001".into(),
            device_id: "dev1".into(),
            license_key: String::new(),
            session_id: sid_hex.into(),
            client_wg_public_key: "pub".into(),
            gateway_direct: String::new(),
            gateway_ipv6_addrs: Vec::new(),
            gateway_stun_addr: agent_addr.to_string(),
            relay_udp_server: String::new(),
            relay_tcp_server: String::new(),
            relay_ip: String::new(),
            stun_ticket: String::new(),
            relay_bind_ticket: String::new(),
            ticket_expires_at: now_unix() + 900,
            transport_policy: POLICY_P2P_ONLY.into(),
            placeholder_port: 51890,
        };

        let rt = spawn_p2p_tunnel(spec, None).await.unwrap();
        // 等待打洞确认完成
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(rt.state.read().transport_mode, "p2p_udp");

        // 模拟本地 sing-box WireGuard 出站向 127.0.0.1:local_port 发送密文包
        let wg_sim = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"0123456789abcdef-wg-init-packet";
        wg_sim
            .send_to(payload, SocketAddr::from(([127, 0, 0, 1], rt.local_port)))
            .await
            .unwrap();

        let mut rx = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), wg_sim.recv_from(&mut rx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx[..n], &[&b"WG-ECHO:"[..], &payload[..]].concat()[..]);
        assert!(agent_task.await.unwrap());
        rt.stop.notify_waiters();
    }

    #[tokio::test]
    async fn test_relay_udp_fallback_end_to_end() {
        // 模拟场景 5a：对称 NAT 无法打洞 → 自动走 VPS UDP 加密盲中继（PL\x01\x03 绑定 + PL\x01\x05 转发）
        let mock_hub = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = mock_hub.local_addr().unwrap();
        let sid_hex = "1122334455667788";
        let sid = decode_session_id(sid_hex).unwrap();

        let mut fake_ticket = vec![b'P', b'L', 0x01, PKT_RELAY_BIND, 0x01];
        fake_ticket.extend_from_slice(&sid);
        fake_ticket.extend_from_slice(&(now_unix() + 900).to_be_bytes());
        fake_ticket.extend_from_slice(&[0xAA; 16]);
        let ticket_b64 = URL_SAFE_NO_PAD.encode(&fake_ticket);

        let hub_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut bound = false;
            loop {
                let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_secs(3), mock_hub.recv_from(&mut buf))
                        .await
                else {
                    break;
                };
                if n == 37 && buf[0..3] == PROTO_MAGIC && buf[3] == PKT_RELAY_BIND {
                    bound = true;
                    let mut ack = [0u8; 13];
                    ack[0..3].copy_from_slice(&PROTO_MAGIC);
                    ack[3] = PKT_RELAY_BOUND;
                    ack[4] = 0x01;
                    ack[5..13].copy_from_slice(&sid);
                    let _ = mock_hub.send_to(&ack, src).await;
                } else if let Some(inner) = parse_relay_data(&buf[..n], &sid) {
                    let mut reply_inner = b"RELAY-OK:".to_vec();
                    reply_inner.extend_from_slice(inner);
                    let frame = build_relay_data(&sid, &reply_inner).unwrap();
                    let _ = mock_hub.send_to(&frame, src).await;
                    break;
                }
            }
            bound
        });

        let spec = MobileP2pTunnelSpec {
            tag: "go-lan-relay-test".into(),
            profile_id: "rel1".into(),
            profile_name: "家里 NAS".into(),
            managed_server: String::new(),
            device_code: "PRISM-TEST-0002".into(),
            device_id: "dev2".into(),
            license_key: String::new(),
            session_id: sid_hex.into(),
            client_wg_public_key: "pub".into(),
            gateway_direct: String::new(),
            gateway_ipv6_addrs: Vec::new(),
            gateway_stun_addr: String::new(),
            relay_udp_server: hub_addr.to_string(),
            relay_tcp_server: String::new(),
            relay_ip: "127.0.0.1".into(),
            stun_ticket: String::new(),
            relay_bind_ticket: ticket_b64,
            ticket_expires_at: now_unix() + 900,
            transport_policy: POLICY_RELAY_ONLY.into(),
            placeholder_port: 51891,
        };

        let rt = spawn_p2p_tunnel(spec, None).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(rt.state.read().transport_mode, "relay_udp");

        let wg_sim = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"encrypted-wireguard-handshake-data";
        wg_sim
            .send_to(payload, SocketAddr::from(([127, 0, 0, 1], rt.local_port)))
            .await
            .unwrap();

        let mut rx = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), wg_sim.recv_from(&mut rx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx[..n], &[&b"RELAY-OK:"[..], &payload[..]].concat()[..]);
        assert!(hub_task.await.unwrap());
        rt.stop.notify_waiters();
    }
}
