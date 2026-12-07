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
/// 带内 P2P 候选地址交换帧（承载于 `PKT_RELAY_DATA` 内部，零 DNS/HTTP，不与 WireGuard 头碰撞）
pub const PKT_P2P_DISCO: u8 = 0x12;
/// 打洞帧发送方角色标记（第 13 字节，向后兼容既有 `>= 12` 解析，物理杜绝同机/NAT 回环自打洞）
pub const PUNCH_ROLE_CLIENT: u8 = 0x01;

pub const NAT_CONE: &str = "cone";
pub const NAT_SYMMETRIC_SEQ: &str = "symmetric_seq";
pub const NAT_SYMMETRIC: &str = "symmetric";

const BIRTHDAY_DESKTOP_SOCKETS: usize = 128;
const BIRTHDAY_SPRAY_PER_WAVE: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiscoMsg {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stun: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stun2: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nat: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lan: Vec<String>,
    #[serde(default)]
    pub reply: bool,
}

pub fn build_disco_payload(msg: &DiscoMsg) -> Option<Vec<u8>> {
    let body = serde_json::to_vec(msg).ok()?;
    if body.len() > 740 {
        return None;
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&PROTO_MAGIC);
    out.push(PKT_P2P_DISCO);
    out.extend_from_slice(&body);
    Some(out)
}

/// 对比双端口 STUN（`:34780` 与 `:34782`）映射结果，识别 Cone / Sequential-Symmetric / Hard-Symmetric NAT。
pub fn classify_nat(stun1: &str, stun2: &str) -> &'static str {
    let (Some((h1, p1)), Some((h2, p2))) = (split_host_port(stun1), split_host_port(stun2)) else {
        return "";
    };
    if h1 == h2 && p1 == p2 {
        return NAT_CONE;
    }
    let diff = (p1 as i32 - p2 as i32).abs();
    if h1 == h2 && diff <= 16 {
        return NAT_SYMMETRIC_SEQ;
    }
    NAT_SYMMETRIC
}

fn is_symmetric_nat(nat: &str) -> bool {
    nat == NAT_SYMMETRIC || nat == NAT_SYMMETRIC_SEQ
}

fn random_unique_ports(count: usize, exclude: u16) -> Vec<u16> {
    use std::collections::HashSet;
    let mut seen = HashSet::with_capacity(count + 1);
    if exclude > 0 {
        seen.insert(exclude);
    }
    let mut out = Vec::with_capacity(count);
    let mut rb = [0u8; 512];
    while out.len() < count {
        rand::rngs::OsRng.fill_bytes(&mut rb);
        for chunk in rb.chunks_exact(2) {
            if out.len() >= count {
                break;
            }
            let raw = u16::from_be_bytes([chunk[0], chunk[1]]) as usize;
            let port = (1025 + (raw % (65535 - 1025 + 1))) as u16;
            if seen.insert(port) {
                out.push(port);
            }
        }
    }
    out
}

pub fn parse_disco_payload(inner: &[u8]) -> Option<DiscoMsg> {
    if inner.len() < 6 || inner[0..3] != PROTO_MAGIC || inner[3] != PKT_P2P_DISCO {
        return None;
    }
    serde_json::from_slice(&inner[4..]).ok()
}

fn is_private_lan_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 10 {
        return true;
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) && !(o[0] == 172 && o[1] == 19) {
        return true;
    }
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) && o[1] != 118 {
        return true;
    }
    false
}

fn is_likely_wireguard_packet(b: &[u8]) -> bool {
    b.len() >= 32 && (1..=4).contains(&b[0]) && b[1] == 0 && b[2] == 0 && b[3] == 0
}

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

/// 客户端侧 P2P 打洞帧（13 字节，末字节携带 `PUNCH_ROLE_CLIENT` 角色标记，
/// 与旧版 12 字节网关完全兼容，同时彻底杜绝回环/NAT Hairpinning 自发自收误判直连）。
pub fn build_client_punch_frame(pkt_type: u8, sid: &[u8; 8]) -> [u8; 13] {
    let mut buf = [0u8; 13];
    buf[0..3].copy_from_slice(&PROTO_MAGIC);
    buf[3] = pkt_type;
    buf[4..12].copy_from_slice(sid);
    buf[12] = PUNCH_ROLE_CLIENT;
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
            &p2p.gateway_stun_addr,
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
    observed_stun2: String,
    nat_type: String,
    peer_nat: String,
    direct_v4: Option<SocketAddr>,
    direct_v6: Option<SocketAddr>,
    birthday_sock: Option<Arc<UdpSocket>>,
    direct_via_bday: bool,
    last_direct_v4_rx: Option<Instant>,
    last_direct_v6_rx: Option<Instant>,
    direct_is_public: bool,
    udp_relay_bound: bool,
    last_udp_ping: Option<Instant>,
    last_udp_pong: Option<Instant>,
    missed_udp_pongs: u32,
    relay_udp_addr: Option<SocketAddr>,
    stun2_udp_addr: Option<SocketAddr>,
    relay_bind_ticket: Vec<u8>,
    stun_ticket: Vec<u8>,
    ticket_expires_at: i64,
    gateway_direct_addr: Option<SocketAddr>,
    gateway_ipv6_addrs: Vec<SocketAddr>,
    gateway_lan_addrs: Vec<SocketAddr>,
    gateway_stun_addr: Option<SocketAddr>,
    last_punch_sent: Option<Instant>,
    last_disco_sent: Option<Instant>,
    last_birthday_at: Option<Instant>,
    birthday_running: bool,
    hard_sym_logged: bool,
    punching: bool,
    policy: String,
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

/// 绑定带大缓冲区的 IPv4 UDP 套接字（防止高 BDP / 突发中继包丢包）。
fn bind_ipv4_udp_tuned(addr: SocketAddrV4, buf_bytes: usize) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    if buf_bytes > 0 {
        let _ = sock.set_recv_buffer_size(buf_bytes);
        let _ = sock.set_send_buffer_size(buf_bytes);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

/// 绑定纯 IPv6 (`IPV6_V6ONLY = true`) UDP 套接字；无 IPv6 协议栈时安全返回 None。
fn bind_ipv6_only_udp() -> Option<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    let _ = sock.set_only_v6(true);
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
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
    let trimmed = primary.trim();
    if !trimmed.is_empty() {
        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            return Some(addr);
        }
        if let Ok(Ok(mut addrs)) =
            tokio::time::timeout(Duration::from_millis(800), tokio::net::lookup_host(trimmed)).await
            && let Some(v4) = addrs.find(|a| a.is_ipv4())
        {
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
    tokio::time::timeout(Duration::from_millis(800), tokio::net::lookup_host(s))
        .await
        .ok()?
        .ok()?
        .next()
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
        bind_ipv4_udp_tuned(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 4 * 1024 * 1024)
            .map_err(|e| format!("绑定本地回环端口失败: {e}"))?,
    );
    let local_port = local_wg.local_addr().map_err(|e| e.to_string())?.port();

    let ext_v4 = Arc::new(
        bind_ipv4_udp_tuned(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), 4 * 1024 * 1024)
            .map_err(|e| format!("绑定外网 IPv4 UDP 失败: {e}"))?,
    );
    let ext_v6 = bind_ipv6_only_udp().map(Arc::new);

    let relay_udp_port = split_host_port(&spec.relay_udp_server)
        .map(|(_, p)| p)
        .unwrap_or(34780);
    let relay_udp_addr =
        resolve_udp_target(&spec.relay_udp_server, &spec.relay_ip, relay_udp_port).await;
    let stun2_udp_addr = relay_udp_addr.and_then(|a| {
        let p2 = a.port().checked_add(2)?;
        Some(SocketAddr::new(a.ip(), p2))
    });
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

    let policy = normalize_transport_policy(&spec.transport_policy).to_string();

    let state = Arc::new(RwLock::new(TunnelLiveState {
        transport_mode: "connecting".to_string(),
        peer_addr: String::new(),
        observed_stun: String::new(),
        observed_stun2: String::new(),
        nat_type: String::new(),
        peer_nat: String::new(),
        direct_v4: None,
        direct_v6: None,
        birthday_sock: None,
        direct_via_bday: false,
        last_direct_v4_rx: None,
        last_direct_v6_rx: None,
        direct_is_public: false,
        udp_relay_bound: false,
        last_udp_ping: None,
        last_udp_pong: None,
        missed_udp_pongs: 0,
        relay_udp_addr,
        stun2_udp_addr,
        relay_bind_ticket: relay_ticket,
        stun_ticket,
        ticket_expires_at: spec.ticket_expires_at,
        gateway_direct_addr: gw_direct_addr,
        gateway_ipv6_addrs: gw_v6_addrs,
        gateway_lan_addrs: Vec::new(),
        gateway_stun_addr: gw_stun_addr,
        last_punch_sent: None,
        last_disco_sent: None,
        last_birthday_at: None,
        birthday_running: false,
        hard_sym_logged: false,
        punching: false,
        policy: policy.clone(),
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

    // 1. 下行：本地 sing-box WireGuard → 外网（按 5 级优先级选路，支持 Birthday 胜出 socket）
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

                        let (direct_v6, direct_v4, bday_sock, direct_public_fallback, relay_udp, tcp_tx) = {
                            let mut st = state.write();
                            st.wg_client_addr = Some(src);
                            st.last_activity_unix = now_unix();
                            let v6_fresh = st.direct_v6.filter(|_| {
                                st.last_direct_v6_rx.is_some_and(|t| t.elapsed() < Duration::from_secs(22))
                            });
                            let v4_fresh = st.direct_v4.filter(|_| {
                                st.last_direct_v4_rx.is_some_and(|t| t.elapsed() < Duration::from_secs(22))
                            });
                            let bday = if st.direct_via_bday { st.birthday_sock.clone() } else { None };
                            let pub_ep = if policy != POLICY_RELAY_ONLY {
                                st.gateway_direct_addr
                            } else {
                                None
                            };
                            (v6_fresh, v4_fresh, bday, pub_ep, st.relay_udp_addr, st.tcp_tx.clone())
                        };

                        // 情况 1b：同局域网私有 IPv4 直连优先（<1ms，0 VPS 流量）
                        if policy != POLICY_RELAY_ONLY
                            && let Some(SocketAddr::V4(v4_addr)) = direct_v4
                            && is_private_lan_v4(*v4_addr.ip())
                        {
                            let sock = bday_sock.as_deref().unwrap_or(&ext_v4);
                            let _ = sock.send_to(payload, SocketAddr::V4(v4_addr)).await;
                            continue;
                        }
                        // 情况 3：IPv6 P2P 直连（0 VPS 流量）
                        if policy != POLICY_RELAY_ONLY
                            && let (Some(addr), Some(v6_sock)) = (direct_v6, ext_v6.as_ref())
                        {
                            let _ = v6_sock.send_to(payload, addr).await;
                            continue;
                        }
                        // 情况 2 / 4：公网直连或 IPv4 UDP/Birthday 打洞 P2P 直连（0 VPS 流量）
                        if policy != POLICY_RELAY_ONLY
                            && let Some(addr) = direct_v4
                        {
                            let sock = bday_sock.as_deref().unwrap_or(&ext_v4);
                            let _ = sock.send_to(payload, addr).await;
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
        let ext_v6_ref = ext_v6.clone();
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
                            ext_v6_ref.as_ref(),
                            &ext_v4,
                            &local_wg,
                            &state,
                            &stop,
                        ).await;
                    }
                }
            }
        });
    }

    // 3. 上行 IPv6（情况 3：IPv6 P2P 直连通道）
    if let Some(v6_sock) = ext_v6.clone() {
        let local_wg = local_wg.clone();
        let ext_v4_ref = ext_v4.clone();
        let ext_v6_ref = ext_v6.clone();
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
                            &ext_v4_ref,
                            ext_v6_ref.as_ref(),
                            &v6_sock,
                            &local_wg,
                            &state,
                            &stop,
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

fn discover_local_lan_v4_addrs(port: u16) -> Vec<String> {
    if port == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for ip in crate::core::go_lan::detect_physical_lan_ipv4s() {
        if is_private_lan_v4(ip) {
            let s = SocketAddr::V4(SocketAddrV4::new(ip, port)).to_string();
            if !out.contains(&s) {
                out.push(s);
            }
            if out.len() >= 4 {
                break;
            }
        }
    }
    out
}

async fn send_disco_over_relay(
    sid: &[u8; 8],
    ext_v4: &Arc<UdpSocket>,
    ext_v6: Option<&Arc<UdpSocket>>,
    state: &Arc<RwLock<TunnelLiveState>>,
    request_reply: bool,
) {
    let (obs_stun, obs_stun2, nat_type, relay_udp, tcp_tx, skip) = {
        let mut st = state.write();
        if st.policy == POLICY_RELAY_ONLY || st.policy == POLICY_P2P_ONLY {
            return;
        }
        if request_reply
            && st
                .last_disco_sent
                .is_some_and(|t| t.elapsed() < Duration::from_secs(2))
        {
            (String::new(), String::new(), String::new(), None, None, true)
        } else {
            st.last_disco_sent = Some(Instant::now());
            (
                st.observed_stun.clone(),
                st.observed_stun2.clone(),
                st.nat_type.clone(),
                st.relay_udp_addr,
                st.tcp_tx.clone(),
                false,
            )
        }
    };
    if skip {
        return;
    }
    let v4_port = ext_v4.local_addr().map(|a| a.port()).unwrap_or(0);
    let v6_port = ext_v6
        .and_then(|s| s.local_addr().ok())
        .map(|a| a.port())
        .unwrap_or(0);
    let msg = DiscoMsg {
        stun: obs_stun,
        stun2: obs_stun2,
        nat: nat_type,
        ipv6: discover_global_ipv6_addrs(v6_port),
        lan: discover_local_lan_v4_addrs(v4_port),
        reply: request_reply,
    };
    let Some(inner) = build_disco_payload(&msg) else {
        return;
    };
    let Some(frame) = build_relay_data(sid, &inner) else {
        return;
    };
    if let Some(tx) = tcp_tx {
        let _ = tx.try_send(frame);
    } else if let Some(addr) = relay_udp {
        let _ = ext_v4.send_to(&frame, addr).await;
    }
}

fn spawn_punch_burst(
    sid: [u8; 8],
    ext_v4: Arc<UdpSocket>,
    ext_v6: Option<Arc<UdpSocket>>,
    state: Arc<RwLock<TunnelLiveState>>,
    stop: Arc<Notify>,
) {
    {
        let mut st = state.write();
        if st.policy == POLICY_RELAY_ONLY || st.punching {
            return;
        }
        st.punching = true;
    }
    tokio::spawn(async move {
        let punch = build_client_punch_frame(PKT_P2P_PUNCH, &sid);
        for round in 0..6 {
            let already_direct = {
                let st = state.read();
                st.last_direct_v6_rx
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
                    || st
                        .last_direct_v4_rx
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
            };
            if already_direct && round >= 2 {
                break;
            }
            send_punches_only(&ext_v4, ext_v6.as_deref(), &state, &punch, true).await;
            tokio::select! {
                _ = stop.notified() => break,
                _ = tokio::time::sleep(Duration::from_millis(150)) => {}
            }
        }
        state.write().punching = false;
    });
}

/// 生日悖论随机打洞（Cone 侧）：向对称 NAT 对端 IP 发送 2 波 × 256 个随机高端口探针（节流发送）。
fn spawn_birthday_spray(
    sid: [u8; 8],
    tag: String,
    peer_ip: Ipv4Addr,
    peer_stun_port: u16,
    seq_hint: bool,
    ext_v4: Arc<UdpSocket>,
    state: Arc<RwLock<TunnelLiveState>>,
    stop: Arc<Notify>,
) {
    {
        let mut st = state.write();
        if st.policy == POLICY_RELAY_ONLY || st.birthday_running {
            return;
        }
        if st
            .last_birthday_at
            .is_some_and(|t| t.elapsed() < Duration::from_secs(25))
        {
            return;
        }
        if st
            .last_direct_v6_rx
            .is_some_and(|t| t.elapsed() < Duration::from_secs(12))
            || st
                .last_direct_v4_rx
                .is_some_and(|t| t.elapsed() < Duration::from_secs(12))
        {
            return;
        }
        st.birthday_running = true;
        st.last_birthday_at = Some(Instant::now());
    }
    tokio::spawn(async move {
        let punch = build_client_punch_frame(PKT_P2P_PUNCH, &sid);
        let exclude = if peer_ip.is_loopback() {
            ext_v4.local_addr().map(|a| a.port()).unwrap_or(0)
        } else {
            0
        };
        crate::core::logger::info(
            crate::core::logger::MOD_GO_LAN,
            &format!("[{tag}] 启动生日悖论随机打洞 (Cone→Symmetric) 目标={peer_ip} seq={seq_hint}"),
        );

        if seq_hint && peer_stun_port > 1024 && !peer_ip.is_loopback() {
            for delta in -16i32..=48 {
                let p = peer_stun_port as i32 + delta;
                if (1025..=65535).contains(&p) {
                    let _ = ext_v4
                        .send_to(&punch, SocketAddr::V4(SocketAddrV4::new(peer_ip, p as u16)))
                        .await;
                }
            }
        }

        'waves: for _wave in 0..2 {
            let ports = random_unique_ports(BIRTHDAY_SPRAY_PER_WAVE, exclude);
            for (idx, port) in ports.into_iter().enumerate() {
                if idx % 16 == 0 {
                    let already_direct = {
                        let st = state.read();
                        st.last_direct_v6_rx
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
                            || st
                                .last_direct_v4_rx
                                .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
                    };
                    if already_direct {
                        break 'waves;
                    }
                    tokio::select! {
                        _ = stop.notified() => break 'waves,
                        _ = tokio::time::sleep(Duration::from_millis(8)) => {}
                    }
                }
                let _ = ext_v4
                    .send_to(&punch, SocketAddr::V4(SocketAddrV4::new(peer_ip, port)))
                    .await;
            }
            tokio::select! {
                _ = stop.notified() => break 'waves,
                _ = tokio::time::sleep(Duration::from_millis(350)) => {}
            }
        }
        state.write().birthday_running = false;
    });
}

/// 生日悖论随机打洞（Symmetric 侧）：同时打开 128 个临时 UDP socket 向 Cone 对端打洞，
/// 首个命中双向回包的 socket 立即晋升为直连 WG 载体，其余 127 个立即释放。
#[allow(clippy::too_many_arguments)]
fn spawn_birthday_sockets(
    sid: [u8; 8],
    tag: String,
    peer_cone: SocketAddrV4,
    local_wg: Arc<UdpSocket>,
    state: Arc<RwLock<TunnelLiveState>>,
    stop: Arc<Notify>,
) {
    {
        let mut st = state.write();
        if st.policy == POLICY_RELAY_ONLY || st.birthday_running {
            return;
        }
        if st
            .last_birthday_at
            .is_some_and(|t| t.elapsed() < Duration::from_secs(25))
        {
            return;
        }
        if st
            .last_direct_v6_rx
            .is_some_and(|t| t.elapsed() < Duration::from_secs(12))
            || st
                .last_direct_v4_rx
                .is_some_and(|t| t.elapsed() < Duration::from_secs(12))
        {
            return;
        }
        st.birthday_running = true;
        st.last_birthday_at = Some(Instant::now());
    }
    tokio::spawn(async move {
        let bind_ip = if peer_cone.ip().is_loopback() {
            Ipv4Addr::LOCALHOST
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        let mut socks = Vec::with_capacity(BIRTHDAY_DESKTOP_SOCKETS);
        for _ in 0..BIRTHDAY_DESKTOP_SOCKETS {
            match bind_ipv4_udp_tuned(SocketAddrV4::new(bind_ip, 0), 64 * 1024) {
                Ok(s) => socks.push(Arc::new(s)),
                Err(_) => break,
            }
        }
        if socks.is_empty() {
            state.write().birthday_running = false;
            return;
        }
        crate::core::logger::info(
            crate::core::logger::MOD_GO_LAN,
            &format!(
                "[{tag}] 启动生日悖论多端口打洞 (Symmetric→Cone): 打开 {} 路临时 socket → {}",
                socks.len(),
                peer_cone
            ),
        );

        let (win_tx, mut win_rx) = mpsc::channel::<(Arc<UdpSocket>, SocketAddr, u8)>(1);
        let probe_cancel = Arc::new(Notify::new());
        let punch = build_client_punch_frame(PKT_P2P_PUNCH, &sid);
        let peer_ip = IpAddr::V4(*peer_cone.ip());
        let mut handles = Vec::with_capacity(socks.len());

        for sock in &socks {
            let s = sock.clone();
            let tx = win_tx.clone();
            let cancel = probe_cancel.clone();
            let stop_c = stop.clone();
            handles.push(tokio::spawn(async move {
                let mut buf = [0u8; 256];
                let deadline = tokio::time::Instant::now() + Duration::from_millis(3500);
                loop {
                    tokio::select! {
                        _ = cancel.notified() => break,
                        _ = stop_c.notified() => break,
                        res = tokio::time::timeout_at(deadline, s.recv_from(&mut buf)) => {
                            let Ok(Ok((n, src))) = res else { break };
                            if src.ip() != peer_ip {
                                continue;
                            }
                            if n >= 12
                                && buf[0..3] == PROTO_MAGIC
                                && (buf[3] == PKT_P2P_PUNCH || buf[3] == PKT_P2P_PUNCH_OK)
                                && buf[4..12] == sid
                            {
                                if n >= 13 && buf[12] == PUNCH_ROLE_CLIENT {
                                    continue;
                                }
                                let _ = tx.try_send((s, src, buf[3]));
                                break;
                            }
                        }
                    }
                }
            }));
        }
        drop(win_tx);

        let target = SocketAddr::V4(peer_cone);
        let mut winner: Option<(Arc<UdpSocket>, SocketAddr, u8)> = None;
        'waves: for _wave in 0..2 {
            for (idx, sock) in socks.iter().enumerate() {
                if let Ok(w) = win_rx.try_recv() {
                    winner = Some(w);
                    break 'waves;
                }
                let _ = sock.send_to(&punch, target).await;
                if idx % 32 == 31 {
                    tokio::select! {
                        _ = stop.notified() => break 'waves,
                        w = win_rx.recv() => {
                            winner = w;
                            break 'waves;
                        }
                        _ = tokio::time::sleep(Duration::from_millis(4)) => {}
                    }
                }
            }
            tokio::select! {
                _ = stop.notified() => break 'waves,
                w = win_rx.recv() => {
                    winner = w;
                    break 'waves;
                }
                _ = tokio::time::sleep(Duration::from_millis(300)) => {}
            }
        }

        if winner.is_none() {
            tokio::select! {
                _ = stop.notified() => {}
                w = win_rx.recv() => { winner = w; }
                _ = tokio::time::sleep(Duration::from_millis(3200)) => {}
            }
        }

        // 立即关闭并回收全部未中标探针任务与 socket
        probe_cancel.notify_waiters();
        for h in handles {
            h.abort();
        }
        drop(socks);

        if let Some((win_sock, src, pkt_type)) = winner {
            let ack = build_client_punch_frame(PKT_P2P_PUNCH_OK, &sid);
            let _ = win_sock.send_to(&ack, src).await;
            if pkt_type == PKT_P2P_PUNCH {
                let rev = build_client_punch_frame(PKT_P2P_PUNCH, &sid);
                let _ = win_sock.send_to(&rev, src).await;
            }
            record_direct_hit_with_sock(&state, src, false, Some(win_sock.clone()), &tag);
            tokio::spawn(birthday_recv_loop(
                win_sock,
                sid,
                tag,
                local_wg,
                state.clone(),
                stop.clone(),
            ));
        }

        state.write().birthday_running = false;
    });
}

async fn birthday_recv_loop(
    sock: Arc<UdpSocket>,
    sid: [u8; 8],
    tag: String,
    local_wg: Arc<UdpSocket>,
    state: Arc<RwLock<TunnelLiveState>>,
    stop: Arc<Notify>,
) {
    let mut buf = vec![0u8; MAX_RELAY_PACKET + 64];
    loop {
        let still_active = {
            let st = state.read();
            st.birthday_sock
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, &sock))
        };
        if !still_active {
            break;
        }
        tokio::select! {
            _ = stop.notified() => break,
            res = tokio::time::timeout(Duration::from_secs(30), sock.recv_from(&mut buf)) => {
                let Ok(Ok((n, src))) = res else { continue };
                let pkt = &buf[..n];
                if pkt.len() >= 4 && pkt[0..3] == PROTO_MAGIC {
                    match pkt[3] {
                        PKT_P2P_PUNCH if pkt.len() >= 12 && pkt[4..12] == sid => {
                            if pkt.len() >= 13 && pkt[12] == PUNCH_ROLE_CLIENT {
                                continue;
                            }
                            let ack = build_client_punch_frame(PKT_P2P_PUNCH_OK, &sid);
                            let _ = sock.send_to(&ack, src).await;
                            let mut st = state.write();
                            if st.birthday_sock.as_ref().is_some_and(|c| Arc::ptr_eq(c, &sock)) {
                                st.direct_v4 = Some(src);
                                st.last_direct_v4_rx = Some(Instant::now());
                            }
                        }
                        PKT_P2P_PUNCH_OK if pkt.len() >= 12 && pkt[4..12] == sid => {
                            if pkt.len() >= 13 && pkt[12] == PUNCH_ROLE_CLIENT {
                                continue;
                            }
                            record_direct_hit_with_sock(&state, src, false, Some(sock.clone()), &tag);
                        }
                        _ => {}
                    }
                    continue;
                }
                if is_likely_wireguard_packet(pkt) || pkt.len() >= 16 {
                    record_direct_hit_with_sock(&state, src, false, Some(sock.clone()), &tag);
                    let wg_dst = state.read().wg_client_addr;
                    if let Some(dst) = wg_dst {
                        let _ = local_wg.send_to(pkt, dst).await;
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_disco_msg(
    msg: DiscoMsg,
    sid: &[u8; 8],
    tag: &str,
    ext_v4: &Arc<UdpSocket>,
    ext_v6: Option<&Arc<UdpSocket>>,
    local_wg: &Arc<UdpSocket>,
    state: &Arc<RwLock<TunnelLiveState>>,
    stop: &Arc<Notify>,
) {
    if state.read().policy == POLICY_RELAY_ONLY {
        return;
    }
    let peer_nat = if !msg.nat.trim().is_empty() {
        msg.nat.trim().to_string()
    } else if !msg.stun.trim().is_empty() && !msg.stun2.trim().is_empty() {
        classify_nat(&msg.stun, &msg.stun2).to_string()
    } else {
        String::new()
    };

    let (self_nat, peer_v4, log_hard_sym) = {
        let mut st = state.write();
        if !peer_nat.is_empty() {
            st.peer_nat = peer_nat.clone();
        }
        let mut parsed_v4 = None;
        if !msg.stun.trim().is_empty()
            && let Ok(a) = msg.stun.trim().parse::<SocketAddr>()
        {
            st.gateway_stun_addr = Some(a);
            if let SocketAddr::V4(v4) = a {
                parsed_v4 = Some(v4);
            }
        }
        if !msg.ipv6.is_empty() {
            st.gateway_ipv6_addrs = msg
                .ipv6
                .iter()
                .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
                .filter(|a| a.is_ipv6())
                .collect();
        }
        if !msg.lan.is_empty() {
            st.gateway_lan_addrs = msg
                .lan
                .iter()
                .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
                .filter(|a| a.is_ipv4())
                .collect();
        }
        let should_log = st.nat_type == NAT_SYMMETRIC
            && peer_nat == NAT_SYMMETRIC
            && !st.hard_sym_logged;
        if should_log {
            st.hard_sym_logged = true;
        }
        (st.nat_type.clone(), parsed_v4, should_log)
    };

    crate::core::logger::info(
        crate::core::logger::MOD_GO_LAN,
        &format!(
            "[{tag}] 收到带内 P2P Disco 候选地址: stun={} nat={peer_nat}(self={self_nat}) ipv6={} lan={} reply={}",
            msg.stun,
            msg.ipv6.len(),
            msg.lan.len(),
            msg.reply
        ),
    );
    if msg.reply {
        send_disco_over_relay(sid, ext_v4, ext_v6, state, false).await;
    }
    // 1. 标准双栈并行打洞（V4↔V4 与 V6↔V6 并发）
    spawn_punch_burst(*sid, ext_v4.clone(), ext_v6.cloned(), state.clone(), stop.clone());

    // 2. 生日悖论随机打洞（攻克单侧企业对称 NAT）
    if let Some(v4) = peer_v4 {
        if self_nat == NAT_CONE && is_symmetric_nat(&peer_nat) {
            spawn_birthday_spray(
                *sid,
                tag.to_string(),
                *v4.ip(),
                v4.port(),
                peer_nat == NAT_SYMMETRIC_SEQ,
                ext_v4.clone(),
                state.clone(),
                stop.clone(),
            );
        } else if is_symmetric_nat(&self_nat) && peer_nat == NAT_CONE {
            spawn_birthday_sockets(
                *sid,
                tag.to_string(),
                v4,
                local_wg.clone(),
                state.clone(),
                stop.clone(),
            );
        } else if log_hard_sym {
            crate::core::logger::info(
                crate::core::logger::MOD_GO_LAN,
                &format!("[{tag}] 双端均处于硬对称 NAT，跳过无效 IPv4 洪泛，优先走 IPv6 直连或 TCP-TLS 1.3 BBR 高速中继"),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_external_udp_packet(
    pkt: &[u8],
    src: SocketAddr,
    is_v6: bool,
    sid: &[u8; 8],
    tag: &str,
    ext_v4: &Arc<UdpSocket>,
    ext_v6: Option<&Arc<UdpSocket>>,
    reply_sock: &UdpSocket,
    local_wg: &Arc<UdpSocket>,
    state: &Arc<RwLock<TunnelLiveState>>,
    stop: &Arc<Notify>,
) {
    // 物理防自环：丢弃来自本 socket 回环端口或自身 STUN 公网映射（NAT Hairpinning）的反射包
    let self_port = reply_sock.local_addr().map(|a| a.port()).unwrap_or(0);
    if (src.ip().is_loopback() && src.port() == self_port) || {
        let obs = &state.read().observed_stun;
        !obs.is_empty() && obs == &src.to_string()
    } {
        return;
    }

    if pkt.len() >= 4 && pkt[0..3] == PROTO_MAGIC {
        match pkt[3] {
            PKT_STUN_RESP => {
                if !is_v6
                    && let Some(obs) = parse_stun_response(pkt)
                {
                    let obs_str = obs.to_string();
                    let (changed1, nat_log, should_disco) = {
                        let mut st = state.write();
                        let is_stun2 = st.stun2_udp_addr == Some(src);
                        let ch1 = if is_stun2 {
                            st.observed_stun2 = obs_str.clone();
                            false
                        } else {
                            let c = st.observed_stun != obs_str;
                            st.observed_stun = obs_str.clone();
                            c
                        };
                        let prev_nat = st.nat_type.clone();
                        if !st.observed_stun.is_empty() && !st.observed_stun2.is_empty() {
                            st.nat_type =
                                classify_nat(&st.observed_stun, &st.observed_stun2).to_string();
                        }
                        let nat_changed = !st.nat_type.is_empty() && st.nat_type != prev_nat;
                        let nlog = nat_changed.then(|| {
                            (
                                st.nat_type.clone(),
                                st.observed_stun.clone(),
                                st.observed_stun2.clone(),
                            )
                        });
                        let direct_alive = st
                            .last_direct_v6_rx
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(22))
                            || st
                                .last_direct_v4_rx
                                .is_some_and(|t| t.elapsed() < Duration::from_secs(22));
                        let bound = st.udp_relay_bound || st.tcp_tx.is_some();
                        (
                            ch1,
                            nlog,
                            (ch1 || nat_changed)
                                && bound
                                && !direct_alive
                                && st.policy != POLICY_RELAY_ONLY,
                        )
                    };
                    if changed1 {
                        crate::core::logger::info(
                            crate::core::logger::MOD_GO_LAN,
                            &format!("[{tag}] STUN 公网映射地址: {obs_str}"),
                        );
                    }
                    if let Some((nat, s1, s2)) = nat_log {
                        crate::core::logger::info(
                            crate::core::logger::MOD_GO_LAN,
                            &format!("[{tag}] 双端口 NAT 类型识别: {nat} (stun1={s1}, stun2={s2})"),
                        );
                    }
                    if should_disco {
                        send_disco_over_relay(sid, ext_v4, ext_v6, state, true).await;
                    }
                }
            }
            PKT_RELAY_BOUND => {
                if let Some((_, bound_sid)) = parse_relay_bound(pkt)
                    && &bound_sid == sid
                {
                    let trigger_disco = {
                        let mut st = state.write();
                        let was_bound = st.udp_relay_bound;
                        st.udp_relay_bound = true;
                        st.last_udp_pong = Some(Instant::now());
                        st.missed_udp_pongs = 0;
                        st.last_activity_unix = now_unix();
                        if st.transport_mode == "connecting" || st.transport_mode == "idle" {
                            st.transport_mode = "relay_udp".to_string();
                            st.peer_addr =
                                st.relay_udp_addr.map(|a| a.to_string()).unwrap_or_default();
                        }
                        let direct_alive = st
                            .last_direct_v6_rx
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(22))
                            || st
                                .last_direct_v4_rx
                                .is_some_and(|t| t.elapsed() < Duration::from_secs(22));
                        !was_bound && !direct_alive && st.policy != POLICY_RELAY_ONLY
                    };
                    if trigger_disco {
                        let sid_c = *sid;
                        let ext_v4_c = ext_v4.clone();
                        let ext_v6_c = ext_v6.cloned();
                        let state_c = state.clone();
                        let stop_c = stop.clone();
                        tokio::spawn(async move {
                            tokio::select! {
                                _ = stop_c.notified() => return,
                                _ = tokio::time::sleep(Duration::from_millis(180)) => {}
                            }
                            send_disco_over_relay(&sid_c, &ext_v4_c, ext_v6_c.as_ref(), &state_c, true).await;
                        });
                    }
                }
            }
            PKT_P2P_PUNCH => {
                if pkt.len() >= 12 && &pkt[4..12] == sid {
                    // 忽略客户端自身发出被 NAT Hairpin / 回环反射回来的打洞包
                    if pkt.len() >= 13 && pkt[12] == PUNCH_ROLE_CLIENT {
                        return;
                    }
                    let ack = build_client_punch_frame(PKT_P2P_PUNCH_OK, sid);
                    let _ = reply_sock.send_to(&ack, src).await;
                    let need_rev = {
                        let mut st = state.write();
                        let same = if is_v6 {
                            st.direct_v6 == Some(src)
                        } else {
                            st.direct_v4 == Some(src) && !st.direct_via_bday
                        };
                        if same {
                            if is_v6 {
                                st.last_direct_v6_rx = Some(Instant::now());
                            } else {
                                st.last_direct_v4_rx = Some(Instant::now());
                            }
                        }
                        let rev = !same
                            || st
                                .last_punch_sent
                                .is_none_or(|t| t.elapsed() > Duration::from_secs(2));
                        if rev {
                            st.last_punch_sent = Some(Instant::now());
                        }
                        rev
                    };
                    if need_rev {
                        let rev_pkt = build_client_punch_frame(PKT_P2P_PUNCH, sid);
                        let _ = reply_sock.send_to(&rev_pkt, src).await;
                    }
                }
            }
            PKT_P2P_PUNCH_OK => {
                if pkt.len() >= 12 && &pkt[4..12] == sid {
                    if pkt.len() >= 13 && pkt[12] == PUNCH_ROLE_CLIENT {
                        return;
                    }
                    record_direct_hit(state, src, is_v6, tag);
                }
            }
            PKT_RELAY_DATA => {
                if let Some(inner) = parse_relay_data(pkt, sid) {
                    if let Some(disco) = parse_disco_payload(inner) {
                        handle_disco_msg(disco, sid, tag, ext_v4, ext_v6, local_wg, state, stop).await;
                        return;
                    }
                    let wg_dst = {
                        let mut st = state.write();
                        st.last_activity_unix = now_unix();
                        let direct_alive = st
                            .last_direct_v6_rx
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(22))
                            || st
                                .last_direct_v4_rx
                                .is_some_and(|t| t.elapsed() < Duration::from_secs(22));
                        if !direct_alive {
                            st.transport_mode = "relay_udp".to_string();
                            st.peer_addr = src.to_string();
                        }
                        st.wg_client_addr
                    };
                    if let Some(dst) = wg_dst {
                        let _ = local_wg.send_to(inner, dst).await;
                    }
                }
            }
            PKT_RELAY_PONG => {
                let mut st = state.write();
                st.last_udp_pong = Some(Instant::now());
                st.missed_udp_pongs = 0;
                st.last_activity_unix = now_unix();
            }
            _ => {}
        }
        return;
    }

    // 原生直连 WireGuard 密文包（情况 2 公网直连 / 情况 3 IPv6 P2P / 情况 4 UDP 打洞 P2P）
    let known_peer = {
        let st = state.read();
        st.direct_v4 == Some(src)
            || st.direct_v6 == Some(src)
            || st.gateway_direct_addr == Some(src)
            || st.gateway_stun_addr == Some(src)
    };
    if is_likely_wireguard_packet(pkt) || (pkt.len() >= 16 && known_peer) {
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
    record_direct_hit_with_sock(state, src, is_v6, None, tag);
}

fn record_direct_hit_with_sock(
    state: &Arc<RwLock<TunnelLiveState>>,
    src: SocketAddr,
    is_v6: bool,
    bday_sock: Option<Arc<UdpSocket>>,
    tag: &str,
) {
    let prev_mode: Option<String> = {
        let mut st = state.write();
        st.last_activity_unix = now_unix();
        let is_lan = matches!(src, SocketAddr::V4(v4) if is_private_lan_v4(*v4.ip()));
        let is_pub = st.gateway_direct_addr == Some(src);
        let next_mode = if is_lan {
            "direct_lan"
        } else if is_pub {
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
            st.birthday_sock = None;
            st.direct_via_bday = false;
        } else {
            let keep_existing_lan = matches!(st.direct_v4, Some(SocketAddr::V4(v4)) if is_private_lan_v4(*v4.ip()))
                && st
                    .last_direct_v4_rx
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(22))
                && !is_lan;
            if !keep_existing_lan {
                st.direct_v4 = Some(src);
                st.last_direct_v4_rx = Some(Instant::now());
                if let Some(bs) = bday_sock {
                    st.birthday_sock = Some(bs);
                    st.direct_via_bday = true;
                } else {
                    st.birthday_sock = None;
                    st.direct_via_bday = false;
                }
            }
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
            &format!("[{tag}] 无公网穿透通道已升级: {old} → {mode_now} ({src})，零 VPS 中继流量"),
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
    let punch = build_client_punch_frame(PKT_P2P_PUNCH, &sid);
    let ping = build_relay_ping(&sid);

    // 阶段 A：立即暖绑定 UDP 中继（先通再快，~150ms 建连），同时并行发起 STUN + 初始打洞
    if policy != POLICY_P2P_ONLY {
        send_udp_relay_bind(&ext_v4, &state).await;
        let state_tcp = state.clone();
        let local_wg_tcp = local_wg.clone();
        let ext_v4_tcp = ext_v4.clone();
        let ext_v6_tcp = ext_v6.clone();
        let stop_tcp = stop.clone();
        let relay_tcp_server = spec.relay_tcp_server.clone();
        let relay_ip = spec.relay_ip.clone();
        let tag_tcp = spec.tag.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = stop_tcp.notified() => return,
                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
            }
            maybe_start_tcp_tls_fallback(
                relay_tcp_server,
                relay_ip,
                false,
                "UDP 受限",
                sid,
                tag_tcp,
                ext_v4_tcp,
                ext_v6_tcp,
                local_wg_tcp,
                state_tcp,
                stop_tcp,
            )
            .await;
        });
    }

    if policy != POLICY_RELAY_ONLY {
        send_stun_and_punches(&ext_v4, ext_v6.as_deref(), &state, &punch).await;
        tokio::select! {
            _ = stop.notified() => return,
            _ = tokio::time::sleep(Duration::from_millis(350)) => {}
        }
        if policy != POLICY_P2P_ONLY {
            send_disco_over_relay(&sid, &ext_v4, ext_v6.as_ref(), &state, true).await;
        }
        let v6_port = ext_v6
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0);
        let _ = exchange_signal_with_hub(&spec, v6_port, &state).await;
        spawn_punch_burst(sid, ext_v4.clone(), ext_v6.clone(), state.clone(), stop.clone());
    }

    // 阶段 C：10 秒维护循环（直连 10s 保活防 30s 运营商 NAT 超时；UDP 中继高丢包自动切换 TCP-TLS 1.3 BBR；每 20s 带内 Disco 自动升级 P2P）
    let mut ticker = tokio::time::interval(Duration::from_secs(10));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut tick_count: u64 = 0;

    loop {
        tokio::select! {
            _ = stop.notified() => break,
            _ = ticker.tick() => {
                tick_count += 1;
                let (direct_alive, need_renew, use_tcp, udp_bound, relay_udp) = {
                    let st = state.read();
                    let v6_ok = st.last_direct_v6_rx.is_some_and(|t| t.elapsed() < Duration::from_secs(22));
                    let v4_ok = st.last_direct_v4_rx.is_some_and(|t| t.elapsed() < Duration::from_secs(22));
                    let renew = now_unix() + 180 >= st.ticket_expires_at;
                    (v6_ok || v4_ok, renew, st.tcp_tx.is_some(), st.udp_relay_bound, st.relay_udp_addr)
                };

                // 1. 直连 10s 保活（无 VPS 流量，含 Birthday 胜出 socket）
                if direct_alive && policy != POLICY_RELAY_ONLY {
                    let (v6, v4, bday) = {
                        let st = state.read();
                        let b = if st.direct_via_bday { st.birthday_sock.clone() } else { None };
                        (st.direct_v6, st.direct_v4, b)
                    };
                    if let (Some(a), Some(s)) = (v6, ext_v6.as_deref()) {
                        let _ = s.send_to(&punch, a).await;
                    }
                    if let Some(a) = v4 {
                        let sock = bday.as_deref().unwrap_or(&ext_v4);
                        let _ = sock.send_to(&punch, a).await;
                    }
                }

                // 2. 票据临期或当前仍在中继/连接中 → 每 20s 重新双端口 STUN + 带内 Disco + 信令续签并尝试升级 P2P
                if need_renew || (!direct_alive && policy != POLICY_RELAY_ONLY && tick_count % 2 == 0) {
                    if policy != POLICY_RELAY_ONLY {
                        send_stun_and_punches(&ext_v4, ext_v6.as_deref(), &state, &punch).await;
                        if policy != POLICY_P2P_ONLY {
                            send_disco_over_relay(&sid, &ext_v4, ext_v6.as_ref(), &state, true).await;
                        }
                    }
                    let v6_port = ext_v6
                        .as_ref()
                        .and_then(|s| s.local_addr().ok())
                        .map(|a| a.port())
                        .unwrap_or(0);
                    let _ = exchange_signal_with_hub(&spec, v6_port, &state).await;
                }

                // 3. 非直连且允许中继：10s 探测 UDP 中继丢包（连续 2 次丢 Pong 自动升至 TCP-TLS 1.3 BBR）
                if !direct_alive && policy != POLICY_P2P_ONLY {
                    if use_tcp {
                        if tick_count % 2 == 0 {
                            let tx_opt = state.read().tcp_tx.clone();
                            if let Some(tx) = tx_opt {
                                let _ = tx.try_send(ping.to_vec());
                            }
                        }
                    } else {
                        let mut trigger_loss_tcp = false;
                        if udp_bound && let Some(r_addr) = relay_udp {
                            {
                                let mut st = state.write();
                                if let Some(lp) = st.last_udp_ping
                                    && lp.elapsed() >= Duration::from_secs(9)
                                    && st.last_udp_pong.is_none_or(|pong| pong < lp)
                                {
                                    st.missed_udp_pongs = st.missed_udp_pongs.saturating_add(1);
                                    if st.missed_udp_pongs >= 2 {
                                        trigger_loss_tcp = true;
                                    }
                                }
                                st.last_udp_ping = Some(Instant::now());
                            }
                            let _ = ext_v4.send_to(&ping, r_addr).await;
                        }
                        if tick_count % 2 == 0 {
                            send_udp_relay_bind(&ext_v4, &state).await;
                        }
                        if trigger_loss_tcp || (!udp_bound && tick_count % 2 == 0) {
                            let state_tcp = state.clone();
                            let local_wg_tcp = local_wg.clone();
                            let ext_v4_tcp = ext_v4.clone();
                            let ext_v6_tcp = ext_v6.clone();
                            let stop_tcp = stop.clone();
                            let relay_tcp_server = spec.relay_tcp_server.clone();
                            let relay_ip = spec.relay_ip.clone();
                            let tag_tcp = spec.tag.clone();
                            let reason = if trigger_loss_tcp {
                                "UDP 中继高丢包，自动升级 TCP-TLS 1.3 BBR"
                            } else {
                                "UDP 受限"
                            };
                            tokio::spawn(async move {
                                maybe_start_tcp_tls_fallback(
                                    relay_tcp_server,
                                    relay_ip,
                                    trigger_loss_tcp,
                                    reason,
                                    sid,
                                    tag_tcp,
                                    ext_v4_tcp,
                                    ext_v6_tcp,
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
    punch: &[u8],
) {
    let (relay_udp, stun2_udp, stun_pkt) = {
        let st = state.read();
        (st.relay_udp_addr, st.stun2_udp_addr, st.stun_ticket.clone())
    };
    if stun_pkt.len() == 44 {
        if let Some(addr) = relay_udp {
            let _ = ext_v4.send_to(&stun_pkt, addr).await;
        }
        if let Some(addr2) = stun2_udp {
            let _ = ext_v4.send_to(&stun_pkt, addr2).await;
        }
    }
    send_punches_only(ext_v4, ext_v6, state, punch, false).await;
}

async fn send_punches_only(
    ext_v4: &UdpSocket,
    ext_v6: Option<&UdpSocket>,
    state: &Arc<RwLock<TunnelLiveState>>,
    punch: &[u8],
    spray_adjacent: bool,
) {
    let (pub_ep, v6_list, lan_list, stun_ep, obs_stun) = {
        let st = state.read();
        (
            st.gateway_direct_addr,
            st.gateway_ipv6_addrs.clone(),
            st.gateway_lan_addrs.clone(),
            st.gateway_stun_addr,
            st.observed_stun.clone(),
        )
    };
    let self_v4_port = ext_v4.local_addr().map(|a| a.port()).unwrap_or(0);
    for ep in lan_list {
        if !(ep.ip().is_loopback() && ep.port() == self_v4_port) {
            let _ = ext_v4.send_to(punch, ep).await;
        }
    }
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
        if obs_stun.is_empty() || ep.to_string() != obs_stun {
            let _ = ext_v4.send_to(punch, ep).await;
        }
        if spray_adjacent
            && let SocketAddr::V4(v4) = ep
            && !v4.ip().is_loopback()
            && v4.port() > 1024
        {
            for delta in [-2i32, -1, 1, 2, 3, 4] {
                let candidate = v4.port() as i32 + delta;
                if (1025..=65535).contains(&candidate) {
                    let target = SocketAddr::V4(SocketAddrV4::new(*v4.ip(), candidate as u16));
                    if obs_stun.is_empty() || target.to_string() != obs_stun {
                        let _ = ext_v4.send_to(punch, target).await;
                    }
                }
            }
        }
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

/// 情况 5b：企业防火墙彻底封禁外网 UDP 或 UDP 中继持续高丢包时，自动回落至 `ptp.prism.sarl:34781` TCP TLS 1.3 (BBR) 加密盲中继。
#[allow(clippy::too_many_arguments)]
async fn maybe_start_tcp_tls_fallback(
    tcp_server: String,
    relay_ip: String,
    force_on_loss: bool,
    reason: &str,
    sid: [u8; 8],
    tag: String,
    ext_v4: Arc<UdpSocket>,
    ext_v6: Option<Arc<UdpSocket>>,
    local_wg: Arc<UdpSocket>,
    state: Arc<RwLock<TunnelLiveState>>,
    stop: Arc<Notify>,
) {
    let ticket = {
        let mut st = state.write();
        let direct_alive = st
            .last_direct_v6_rx
            .is_some_and(|t| t.elapsed() < Duration::from_secs(22))
            || st
                .last_direct_v4_rx
                .is_some_and(|t| t.elapsed() < Duration::from_secs(22));
        if direct_alive
            || (!force_on_loss && st.udp_relay_bound)
            || st.tcp_tx.is_some()
            || st.tcp_connecting
        {
            return;
        }
        if st.relay_bind_ticket.len() != 37 || tcp_server.trim().is_empty() {
            return;
        }
        st.tcp_connecting = true;
        st.relay_bind_ticket.clone()
    };

    let Some((host, port)) = split_host_port(&tcp_server) else {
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

    let mut dial_targets = vec![tcp_server.clone()];
    let ip_trim = relay_ip.trim();
    if !ip_trim.is_empty() && ip_trim != host {
        dial_targets.push(format!("{ip_trim}:{port}"));
    }

    let mut connected_tcp = None;
    for target in &dial_targets {
        if let Ok(Ok(s)) =
            tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(target)).await
        {
            connected_tcp = Some(s);
            break;
        }
    }
    let Some(tcp) = connected_tcp else {
        let mut st = state.write();
        st.tcp_connecting = false;
        st.last_error = "TCP TLS 中继连接超时".to_string();
        return;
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

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(512);
    {
        let mut st = state.write();
        st.tcp_connecting = false;
        st.tcp_tx = Some(tx);
        st.missed_udp_pongs = 0;
        st.transport_mode = "relay_tcp".to_string();
        st.peer_addr = tcp_server.clone();
        st.last_activity_unix = now_unix();
        st.last_error.clear();
    }
    crate::core::logger::info(
        crate::core::logger::MOD_GO_LAN,
        &format!("[{tag}] 已切换至 TCP TLS 1.3 (BBR) 加密盲中继 ({tcp_server}，原因={reason})"),
    );
    send_disco_over_relay(&sid, &ext_v4, ext_v6.as_ref(), &state, true).await;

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
                if let Some(inner) = parse_relay_data(&frame_buf[..len], &sid) {
                    if let Some(disco) = parse_disco_payload(inner) {
                        handle_disco_msg(disco, &sid, &tag, &ext_v4, ext_v6.as_ref(), &local_wg, &state, &stop).await;
                        continue;
                    }
                    let wg_dst = {
                        let mut st = state.write();
                        st.last_activity_unix = now_unix();
                        st.wg_client_addr
                    };
                    if let Some(dst) = wg_dst {
                        let _ = local_wg.send_to(inner, dst).await;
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

    #[tokio::test]
    async fn test_relay_bootstrap_automatic_p2p_upgrade() {
        // 初始仅配置中继（无任何 gateway_stun_addr / gateway_direct），验证中继连接后
        // 自动通过带内 Disco（PL\x01\x12）交换地址 → 双向打洞确认 → 无感升回 p2p_udp 直连
        let mock_hub = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = mock_hub.local_addr().unwrap();
        let mock_agent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let agent_addr = mock_agent.local_addr().unwrap();

        let sid_hex = "feedface01020304";
        let sid = decode_session_id(sid_hex).unwrap();

        let mut fake_ticket = vec![b'P', b'L', 0x01, PKT_RELAY_BIND, 0x01];
        fake_ticket.extend_from_slice(&sid);
        fake_ticket.extend_from_slice(&(now_unix() + 900).to_be_bytes());
        fake_ticket.extend_from_slice(&[0xBB; 16]);
        let ticket_b64 = URL_SAFE_NO_PAD.encode(&fake_ticket);

        let agent_addr_str = agent_addr.to_string();
        let hub_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut saw_disco = false;
            loop {
                let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_secs(3), mock_hub.recv_from(&mut buf))
                        .await
                else {
                    break;
                };
                if n == 37 && buf[0..3] == PROTO_MAGIC && buf[3] == PKT_RELAY_BIND {
                    let mut ack = [0u8; 13];
                    ack[0..3].copy_from_slice(&PROTO_MAGIC);
                    ack[3] = PKT_RELAY_BOUND;
                    ack[4] = 0x01;
                    ack[5..13].copy_from_slice(&sid);
                    let _ = mock_hub.send_to(&ack, src).await;
                } else if let Some(inner) = parse_relay_data(&buf[..n], &sid)
                    && let Some(disco) = parse_disco_payload(inner)
                    && disco.reply
                {
                    saw_disco = true;
                    let reply_inner = build_disco_payload(&DiscoMsg {
                        stun: agent_addr_str.clone(),
                        reply: false,
                        ..Default::default()
                    })
                    .unwrap();
                    let frame = build_relay_data(&sid, &reply_inner).unwrap();
                    let _ = mock_hub.send_to(&frame, src).await;
                    break;
                }
            }
            saw_disco
        });

        let agent_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_secs(3), mock_agent.recv_from(&mut buf))
                        .await
                else {
                    return false;
                };
                if n >= 12 && buf[0..3] == PROTO_MAGIC && buf[3] == PKT_P2P_PUNCH {
                    let ack = build_punch_frame(PKT_P2P_PUNCH_OK, &sid);
                    let _ = mock_agent.send_to(&ack, src).await;
                } else if is_likely_wireguard_packet(&buf[..n]) {
                    let _ = mock_agent.send_to(&buf[..n], src).await;
                    return true;
                }
            }
        });

        let spec = MobileP2pTunnelSpec {
            tag: "go-lan-auto-upgrade-test".into(),
            profile_id: "auto1".into(),
            profile_name: "公司内网".into(),
            managed_server: String::new(),
            device_code: "GL-TEST-AUTO".into(),
            device_id: "dev3".into(),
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
            transport_policy: POLICY_AUTO.into(),
            placeholder_port: 51892,
        };

        let rt = spawn_p2p_tunnel(spec, None).await.unwrap();
        let mut upgraded = false;
        for _ in 0..40 {
            if rt.state.read().transport_mode == "p2p_udp" {
                upgraded = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(upgraded, "expected automatic Relay -> p2p_udp upgrade");

        let wg_sim = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut wg_pkt = vec![0u8; 48];
        wg_pkt[0] = 0x04;
        wg_pkt[16..32].copy_from_slice(b"DIRECT_UPGRADED!");
        wg_sim
            .send_to(&wg_pkt, SocketAddr::from(([127, 0, 0, 1], rt.local_port)))
            .await
            .unwrap();

        let mut rx = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), wg_sim.recv_from(&mut rx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx[..n], &wg_pkt[..]);
        assert!(hub_task.await.unwrap());
        assert!(agent_task.await.unwrap());
        rt.stop.notify_waiters();
    }

    #[tokio::test]
    async fn test_dual_port_stun_and_birthday_paradox_p2p() {
        assert_eq!(classify_nat("183.67.39.93:34933", "183.67.39.93:34933"), NAT_CONE);
        assert_eq!(
            classify_nat("106.80.7.97:36183", "106.80.7.97:36186"),
            NAT_SYMMETRIC_SEQ
        );
        assert_eq!(
            classify_nat("183.67.39.93:34933", "183.67.39.93:59123"),
            NAT_SYMMETRIC
        );

        // 模拟桌面端经由双端口 STUN 识别为硬对称 NAT，并在收到 Cone 网关 Disco 后，
        // 通过生日悖论临时 socket 命中打洞并晋升为直连 WG 载体。
        let mock_hub = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = mock_hub.local_addr().unwrap();
        let cone_gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cone_gw_addr = cone_gw.local_addr().unwrap();

        let sid_hex = "cafebabe11223344";
        let sid = decode_session_id(sid_hex).unwrap();
        let mut fake_ticket = vec![b'P', b'L', 0x01, PKT_RELAY_BIND, 0x01];
        fake_ticket.extend_from_slice(&sid);
        fake_ticket.extend_from_slice(&(now_unix() + 900).to_be_bytes());
        fake_ticket.extend_from_slice(&[0xCC; 16]);
        let ticket_b64 = URL_SAFE_NO_PAD.encode(&fake_ticket);

        let cone_str = cone_gw_addr.to_string();
        let hub_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut client_ext_port = 0u16;
            loop {
                let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_secs(3), mock_hub.recv_from(&mut buf))
                        .await
                else {
                    break;
                };
                if n == 37 && buf[0..3] == PROTO_MAGIC && buf[3] == PKT_RELAY_BIND {
                    client_ext_port = src.port();
                    let mut ack = [0u8; 13];
                    ack[0..3].copy_from_slice(&PROTO_MAGIC);
                    ack[3] = PKT_RELAY_BOUND;
                    ack[4] = 0x01;
                    ack[5..13].copy_from_slice(&sid);
                    let _ = mock_hub.send_to(&ack, src).await;
                } else if let Some(inner) = parse_relay_data(&buf[..n], &sid)
                    && let Some(disco) = parse_disco_payload(inner)
                    && disco.reply
                {
                    let reply_inner = build_disco_payload(&DiscoMsg {
                        stun: cone_str.clone(),
                        stun2: cone_str.clone(),
                        nat: NAT_CONE.to_string(),
                        reply: false,
                        ..Default::default()
                    })
                    .unwrap();
                    let frame = build_relay_data(&sid, &reply_inner).unwrap();
                    let _ = mock_hub.send_to(&frame, src).await;
                    break;
                }
            }
            client_ext_port
        });

        let spec = MobileP2pTunnelSpec {
            tag: "go-lan-bday-test".into(),
            profile_id: "bday1".into(),
            profile_name: "企业内网".into(),
            managed_server: String::new(),
            device_code: "GL-TEST-BDAY".into(),
            device_id: "dev_bday".into(),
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
            transport_policy: POLICY_AUTO.into(),
            placeholder_port: 51893,
        };

        let rt = spawn_p2p_tunnel(spec, None).await.unwrap();
        // 预设客户端本机双端口 STUN 已识别为 Hard Symmetric NAT
        {
            let mut st = rt.state.write();
            st.observed_stun = "198.51.100.8:35000".to_string();
            st.observed_stun2 = "198.51.100.8:54321".to_string();
            st.nat_type = NAT_SYMMETRIC.to_string();
        }

        let primary_ext_port = hub_task.await.unwrap();
        assert!(primary_ext_port > 0);

        // Mock Cone 网关：故意丢弃来自客户端主 ext_v4 端口的打洞包（模拟对称 NAT 阻断），
        // 仅回复来自生日悖论临时 socket 的打洞包并回显直连 WG 数据！
        let gw_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut win_port = 0u16;
            loop {
                let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_secs(4), cone_gw.recv_from(&mut buf)).await
                else {
                    return false;
                };
                if src.port() == primary_ext_port {
                    continue;
                }
                if n >= 12 && buf[0..3] == PROTO_MAGIC && buf[3] == PKT_P2P_PUNCH {
                    if win_port == 0 {
                        win_port = src.port();
                        let ack = build_punch_frame(PKT_P2P_PUNCH_OK, &sid);
                        let _ = cone_gw.send_to(&ack, src).await;
                    }
                } else if is_likely_wireguard_packet(&buf[..n]) && src.port() == win_port {
                    let _ = cone_gw.send_to(&buf[..n], src).await;
                    return true;
                }
            }
        });

        let mut promoted = false;
        for _ in 0..60 {
            {
                let st = rt.state.read();
                if st.direct_via_bday && st.birthday_sock.is_some() && st.transport_mode == "p2p_udp"
                {
                    promoted = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(promoted, "expected desktop Birthday Paradox winning socket promotion");

        let wg_sim = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut wg_pkt = vec![0u8; 48];
        wg_pkt[0] = 0x04;
        wg_pkt[16..32].copy_from_slice(b"DESKTOP_BDAY_OK!");
        wg_sim
            .send_to(&wg_pkt, SocketAddr::from(([127, 0, 0, 1], rt.local_port)))
            .await
            .unwrap();

        let mut rx = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), wg_sim.recv_from(&mut rx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx[..n], &wg_pkt[..]);
        assert!(gw_task.await.unwrap());
        rt.stop.notify_waiters();
    }
}
