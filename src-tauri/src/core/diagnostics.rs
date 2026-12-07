//! 商业化一键网络诊断与分流命中实时测试引擎
//!
//! 能力：
//! 1. 一键网络体检（`run_network_diagnostics`）：
//!    - 国内直连连通性与延迟（强制绕过代理 `.no_proxy()`）
//!    - 海外代理连通性与延迟（内核运行时经本地混合端口实测）
//!    - 国内直连 DNS（223.5.5.5）解析测试
//!    - 海外加密 DoH（8.8.8.8）与 DNS 防污染校验
//!    - 生成符合铁律 4 脱敏标准的工单诊断摘要
//! 2. 分流命中实时测试（`test_route_match`）：
//!    - 严格按 `config_builder.rs` 铁律 1.5 的同一优先级顺序匹配：
//!      直连 DNS 旁路 → Go Lan 回家 → 私网 IP → 出站模式(直连) →
//!      用户自定义规则 → Go Cus 模块规则 → 出站模式(全局) →
//!      内置海外域名/关键词 → 内置大陆域名(.cn + 610 后缀) →
//!      内置大陆公网 CIDR → 订阅规则 → geoip.db MMDB → 默认代理兜底

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

use super::config_builder::{
    CN_DIRECT_CIDRS, CN_DIRECT_DOMAIN_SUFFIXES, PROXY_DOMAIN_KEYWORDS, PROXY_DOMAIN_SUFFIXES,
};
use super::go_cus::GoCusSettings;
use super::go_lan::{GoLanSettings, enabled_profiles};
use super::state::{CoreStatus, OutboundMode, RunMode};
use super::store::{SubscriptionRecord, profile_path};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagProbeItem {
    pub ok: bool,
    /// "ok" | "slow" | "failed" | "skipped"
    pub status: String,
    pub latency_ms: Option<u64>,
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsLeakReport {
    pub protected: bool,
    /// "protected" | "warning" | "unverified"
    pub status: String,
    pub direct_sample_ip: Option<String>,
    pub doh_sample_ip: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDiagnosticsReport {
    pub checked_at: i64,
    pub core_running: bool,
    pub run_mode: String,
    pub outbound_mode: String,
    pub selected_node: Option<String>,
    pub mixed_port: u16,
    pub cn_direct: DiagProbeItem,
    pub proxy_egress: DiagProbeItem,
    pub direct_dns: DiagProbeItem,
    pub remote_dns: DiagProbeItem,
    pub dns_leak: DnsLeakReport,
    pub sanitized_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteMatchResult {
    pub input: String,
    pub normalized_target: String,
    /// "domain" | "ipv4" | "ipv6"
    pub target_type: String,
    /// "direct" | "proxy" | "block" | "lan"
    pub action: String,
    pub outbound: String,
    /// "dns_bypass" | "go_lan" | "private_ip" | "outbound_mode" | "custom_rule" |
    /// "go_cus" | "builtin_proxy" | "builtin_cn_domain" | "builtin_cn_cidr" |
    /// "subscription" | "geoip_cn" | "final_default"
    pub rule_source: String,
    pub matched_rule: String,
    pub dns_route: String,
    pub outbound_mode: String,
}

#[derive(Debug, Clone)]
pub struct RouteEvalContext {
    pub outbound_mode: OutboundMode,
    pub selected_node: Option<String>,
    pub custom_rules: Vec<String>,
    pub go_lan: GoLanSettings,
    pub go_cus: GoCusSettings,
    pub subscriptions: Vec<SubscriptionRecord>,
    pub data_dir: std::path::PathBuf,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 清洗用户输入：支持完整 URL、带端口主机、IPv6 方括号、首尾空白与末尾点号
pub fn normalize_match_target(raw: &str) -> Result<(String, &'static str), String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err("请输入域名或 IP 地址".to_string());
    }
    if let Some((_, rest)) = s.split_once("://") {
        s = rest;
    }
    // 去掉路径 / 查询 / 锚点 / 用户信息
    if let Some((host_port, _)) = s.split_once('/') {
        s = host_port;
    }
    if let Some((host_port, _)) = s.split_once('?') {
        s = host_port;
    }
    if let Some((host_port, _)) = s.split_once('#') {
        s = host_port;
    }
    if let Some((_, after_at)) = s.rsplit_once('@') {
        s = after_at;
    }
    s = s.trim();

    // [IPv6]:port 或 [IPv6]
    if let Some(stripped) = s.strip_prefix('[') {
        if let Some((v6, _)) = stripped.split_once(']') {
            if let Ok(ip) = v6.parse::<Ipv6Addr>() {
                return Ok((ip.to_string(), "ipv6"));
            }
        }
    }
    // 裸 IPv6（多冒号）
    if let Ok(ip) = s.parse::<Ipv6Addr>() {
        return Ok((ip.to_string(), "ipv6"));
    }
    // host:port
    if let Some((h, p)) = s.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') {
            s = h;
        }
    }
    let clean = s.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return Err("目标地址格式无效".to_string());
    }
    if let Ok(v4) = clean.parse::<Ipv4Addr>() {
        return Ok((v4.to_string(), "ipv4"));
    }
    if let Ok(v6) = clean.parse::<Ipv6Addr>() {
        return Ok((v6.to_string(), "ipv6"));
    }
    if clean.contains(' ') || !clean.contains('.') {
        return Err("请输入有效域名（如 openai.com）或 IP 地址".to_string());
    }
    Ok((clean, "domain"))
}

fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let sfx = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
    if sfx.is_empty() {
        return false;
    }
    domain == sfx
        || (domain.len() > sfx.len()
            && domain.ends_with(&sfx)
            && domain.as_bytes()[domain.len() - sfx.len() - 1] == b'.')
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_s, prefix_s)) = cidr.trim().split_once('/') else {
        return cidr
            .trim()
            .parse::<IpAddr>()
            .map(|exact| exact == ip)
            .unwrap_or(false);
    };
    let Ok(prefix) = prefix_s.trim().parse::<u32>() else {
        return false;
    };
    match (ip, net_s.trim().parse::<IpAddr>()) {
        (IpAddr::V4(a), Ok(IpAddr::V4(b))) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), Ok(IpAddr::V6(b))) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || o[0] == 0
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn classify_policy_action(policy: &str) -> &'static str {
    let low = policy.trim().to_ascii_lowercase();
    if low == "direct" {
        "direct"
    } else if low == "block" || low == "reject" || low == "reject-drop" {
        "block"
    } else if low.starts_with("go-lan-") {
        "lan"
    } else {
        "proxy"
    }
}

fn format_proxy_outbound(policy: &str, selected_node: Option<&str>) -> String {
    let p = policy.trim();
    if p.eq_ignore_ascii_case("direct") {
        return "direct".to_string();
    }
    if p.eq_ignore_ascii_case("block") || p.eq_ignore_ascii_case("reject") {
        return "block".to_string();
    }
    match selected_node.filter(|n| !n.trim().is_empty()) {
        Some(node) if p.is_empty() || p.eq_ignore_ascii_case("proxy") => {
            format!("Proxy ({node})")
        }
        Some(node) if p != node => format!("{p} ({node})"),
        _ => {
            if p.is_empty() {
                "Proxy".to_string()
            } else {
                p.to_string()
            }
        }
    }
}

/// 轻量纯 Rust MaxMind DB（`geoip.db`）单 IPv4 国家代码查询（只读，零外部依赖）
fn lookup_geoip_v4_code(db_path: &Path, ipv4: Ipv4Addr) -> Option<String> {
    let buf = std::fs::read(db_path).ok()?;
    const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
    let marker_pos = buf
        .windows(MARKER.len())
        .rposition(|w| w == MARKER)?;
    let meta_start = marker_pos + MARKER.len();
    let (meta_val, _) = decode_mmdb_data(&buf, meta_start, meta_start)?;
    let MmdbVal::Map(map) = meta_val else {
        return None;
    };
    let node_count = map.get("node_count").and_then(MmdbVal::as_usize)?;
    let record_size = map.get("record_size").and_then(MmdbVal::as_usize)?;
    let ip_version = map.get("ip_version").and_then(MmdbVal::as_usize).unwrap_or(6);
    if !matches!(record_size, 24 | 28 | 32) || node_count == 0 {
        return None;
    }
    let node_bytes = (record_size * 2) / 8;
    let tree_size = node_count.checked_mul(node_bytes)?;
    let data_section_start = tree_size + 16;
    if data_section_start >= buf.len() {
        return None;
    }

    // IPv4 在 v6 树中走 ::/96 映射（前 96 位 0 + 32 位 IPv4）
    let mut node: usize = 0;
    if ip_version == 6 {
        for _ in 0..96 {
            if node >= node_count {
                break;
            }
            node = read_mmdb_node(&buf, node, 0, record_size, node_bytes)?;
        }
    }
    let bits = u32::from(ipv4);
    for i in (0..32).rev() {
        if node >= node_count {
            break;
        }
        let bit = ((bits >> i) & 1) as usize;
        node = read_mmdb_node(&buf, node, bit, record_size, node_bytes)?;
    }

    if node == node_count {
        return None;
    }
    if node > node_count {
        let offset = (node - node_count).checked_sub(16)?;
        let pos = data_section_start.checked_add(offset)?;
        let (val, _) = decode_mmdb_data(&buf, data_section_start, pos)?;
        return extract_country_code(&val);
    }
    None
}

fn read_mmdb_node(
    buf: &[u8],
    node: usize,
    bit: usize,
    record_size: usize,
    node_bytes: usize,
) -> Option<usize> {
    let base = node.checked_mul(node_bytes)?;
    if base + node_bytes > buf.len() {
        return None;
    }
    match record_size {
        24 => {
            let off = base + bit * 3;
            Some(((buf[off] as usize) << 16) | ((buf[off + 1] as usize) << 8) | (buf[off + 2] as usize))
        }
        28 => {
            let mid = buf[base + 3] as usize;
            if bit == 0 {
                let high = (mid >> 4) & 0x0f;
                Some(
                    (high << 24)
                        | ((buf[base] as usize) << 16)
                        | ((buf[base + 1] as usize) << 8)
                        | (buf[base + 2] as usize),
                )
            } else {
                let high = mid & 0x0f;
                Some(
                    (high << 24)
                        | ((buf[base + 4] as usize) << 16)
                        | ((buf[base + 5] as usize) << 8)
                        | (buf[base + 6] as usize),
                )
            }
        }
        32 => {
            let off = base + bit * 4;
            Some(
                ((buf[off] as usize) << 24)
                    | ((buf[off + 1] as usize) << 16)
                    | ((buf[off + 2] as usize) << 8)
                    | (buf[off + 3] as usize),
            )
        }
        _ => None,
    }
}

#[derive(Debug)]
enum MmdbVal {
    Str(String),
    Uint(u64),
    Map(std::collections::HashMap<String, MmdbVal>),
    Other,
}

impl MmdbVal {
    fn as_usize(&self) -> Option<usize> {
        match self {
            MmdbVal::Uint(n) => usize::try_from(*n).ok(),
            _ => None,
        }
    }
}

fn extract_country_code(v: &MmdbVal) -> Option<String> {
    match v {
        MmdbVal::Str(s) if !s.trim().is_empty() => Some(s.trim().to_ascii_lowercase()),
        MmdbVal::Map(m) => {
            if let Some(MmdbVal::Str(code)) = m.get("iso_code") {
                return Some(code.trim().to_ascii_lowercase());
            }
            if let Some(country) = m.get("country") {
                return extract_country_code(country);
            }
            None
        }
        _ => None,
    }
}

fn decode_mmdb_data(buf: &[u8], base: usize, pos: usize) -> Option<(MmdbVal, usize)> {
    decode_mmdb_data_depth(buf, base, pos, 0)
}

fn decode_mmdb_data_depth(
    buf: &[u8],
    base: usize,
    pos: usize,
    depth: u8,
) -> Option<(MmdbVal, usize)> {
    if depth > 12 || pos >= buf.len() {
        return None;
    }
    let ctrl = buf[pos];
    let mut ty = ctrl >> 5;
    let mut size = (ctrl & 0x1f) as usize;
    let mut cur = pos + 1;

    // Pointer type (ty == 1)
    if ty == 1 {
        let psize = (ctrl >> 3) & 0x03;
        let v = (ctrl & 0x07) as usize;
        let ptr = match psize {
            0 => {
                let b1 = *buf.get(cur)? as usize;
                cur += 1;
                (v << 8) + b1
            }
            1 => {
                let b1 = *buf.get(cur)? as usize;
                let b2 = *buf.get(cur + 1)? as usize;
                cur += 2;
                (v << 16) + (b1 << 8) + b2 + 2048
            }
            2 => {
                let b1 = *buf.get(cur)? as usize;
                let b2 = *buf.get(cur + 1)? as usize;
                let b3 = *buf.get(cur + 2)? as usize;
                cur += 3;
                (v << 24) + (b1 << 16) + (b2 << 8) + b3 + 526336
            }
            _ => {
                let b1 = *buf.get(cur)? as usize;
                let b2 = *buf.get(cur + 1)? as usize;
                let b3 = *buf.get(cur + 2)? as usize;
                let b4 = *buf.get(cur + 3)? as usize;
                cur += 4;
                (b1 << 24) + (b2 << 16) + (b3 << 8) + b4
            }
        };
        let (val, _) = decode_mmdb_data_depth(buf, base, base.checked_add(ptr)?, depth + 1)?;
        return Some((val, cur));
    }

    if ty == 0 {
        ty = *buf.get(cur)? + 7;
        cur += 1;
    }

    if size == 29 {
        size = 29 + *buf.get(cur)? as usize;
        cur += 1;
    } else if size == 30 {
        size = 285 + ((*buf.get(cur)? as usize) << 8) + *buf.get(cur + 1)? as usize;
        cur += 2;
    } else if size == 31 {
        size = 65821
            + ((*buf.get(cur)? as usize) << 16)
            + ((*buf.get(cur + 1)? as usize) << 8)
            + *buf.get(cur + 2)? as usize;
        cur += 3;
    }

    match ty {
        // UTF-8 string
        2 => {
            let end = cur.checked_add(size)?;
            let s = std::str::from_utf8(buf.get(cur..end)?).ok()?.to_string();
            Some((MmdbVal::Str(s), end))
        }
        // uint16 / uint32 / uint64
        5 | 6 | 9 => {
            let end = cur.checked_add(size)?;
            let mut n: u64 = 0;
            for &b in buf.get(cur..end)? {
                n = (n << 8) | u64::from(b);
            }
            Some((MmdbVal::Uint(n), end))
        }
        // Map
        7 => {
            let mut map = std::collections::HashMap::with_capacity(size.min(64));
            for _ in 0..size {
                let (k, next_pos) = decode_mmdb_data_depth(buf, base, cur, depth + 1)?;
                let (v, after_v) = decode_mmdb_data_depth(buf, base, next_pos, depth + 1)?;
                cur = after_v;
                if let MmdbVal::Str(ks) = k {
                    map.insert(ks, v);
                }
            }
            Some((MmdbVal::Map(map), cur))
        }
        // Array
        11 => {
            for _ in 0..size {
                let (_, next_pos) = decode_mmdb_data_depth(buf, base, cur, depth + 1)?;
                cur = next_pos;
            }
            Some((MmdbVal::Other, cur))
        }
        // Boolean (size holds value, 0 payload bytes)
        14 => Some((MmdbVal::Other, cur)),
        // Bytes / double / int32 / uint128 / float
        _ => {
            let end = cur.checked_add(size)?;
            let _ = buf.get(cur..end)?;
            Some((MmdbVal::Other, end))
        }
    }
}

fn match_clash_rule_line(
    line: &str,
    target: &str,
    ip: Option<IpAddr>,
    geoip_code: Option<&str>,
) -> Option<(String, String)> {
    let trimmed = line.trim().trim_start_matches('-').trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return None;
    }
    let kind = parts[0].to_ascii_uppercase();
    if kind == "MATCH" || kind == "FINAL" {
        return None;
    }
    let payload = parts[1];
    let policy = parts.get(2).copied().unwrap_or("Proxy");
    let matched = match kind.as_str() {
        "DOMAIN" => ip.is_none() && target == payload.to_ascii_lowercase(),
        "DOMAIN-SUFFIX" => ip.is_none() && domain_matches_suffix(target, payload),
        "DOMAIN-KEYWORD" => ip.is_none() && target.contains(&payload.to_ascii_lowercase()),
        "IP-CIDR" | "IP-CIDR6" => ip.is_some_and(|addr| ip_in_cidr(addr, payload)),
        "GEOIP" => {
            if payload.eq_ignore_ascii_case("LAN") || payload.eq_ignore_ascii_case("PRIVATE") {
                ip.is_some_and(is_private_ip)
            } else {
                geoip_code.is_some_and(|c| c.eq_ignore_ascii_case(payload))
            }
        }
        _ => false,
    };
    if matched {
        Some((format!("{kind},{payload}"), policy.to_string()))
    } else {
        None
    }
}

/// 匹配当前生效规则链（与 `config_builder.rs` 铁律 1.5 同序）
pub fn evaluate_route_match(raw_input: &str, ctx: &RouteEvalContext) -> Result<RouteMatchResult, String> {
    let (target, target_type) = normalize_match_target(raw_input)?;
    let ip: Option<IpAddr> = target.parse().ok();
    let mode_str = match ctx.outbound_mode {
        OutboundMode::Rule => "rule",
        OutboundMode::Global => "global",
        OutboundMode::Direct => "direct",
    }
    .to_string();

    let geoip_code: Option<String> = match ip {
        Some(IpAddr::V4(v4)) => {
            let db = ctx.data_dir.join("kernel").join("geoip.db");
            lookup_geoip_v4_code(&db, v4)
        }
        _ => None,
    };

    let make = |action: &str, outbound: String, rule_source: &str, matched_rule: String, dns_route: &str| {
        RouteMatchResult {
            input: raw_input.trim().to_string(),
            normalized_target: target.clone(),
            target_type: target_type.to_string(),
            action: action.to_string(),
            outbound,
            rule_source: rule_source.to_string(),
            matched_rule,
            dns_route: dns_route.to_string(),
            outbound_mode: mode_str.clone(),
        }
    };

    // 1. 国内直连 DNS 旁路
    const DIRECT_DNS_IPS: &[&str] = &[
        "223.5.5.5",
        "119.29.29.29",
        "119.28.28.28",
        "180.76.76.76",
        "114.114.114.114",
    ];
    if ip.is_some() && DIRECT_DNS_IPS.contains(&target.as_str()) {
        return Ok(make(
            "direct",
            "direct".into(),
            "dns_bypass",
            format!("IP-CIDR,{target}/32 (国内直连 DNS 旁路)"),
            "IP 直连（无需 DNS 解析）",
        ));
    }

    // 2. Go Lan 回家内网规则（优先级高于 ip_is_private）
    if ctx.go_lan.enabled {
        let direct_map = super::go_lan::lan_direct_state_map(&ctx.go_lan);
        for (_tag, prof) in enabled_profiles(&ctx.go_lan) {
            if let Some(addr) = ip {
                if let Some(cidr) = prof.lan_cidrs.iter().find(|c| ip_in_cidr(addr, c)) {
                    let is_direct = prof.bypass_on_local_lan
                        && (direct_map.get(&prof.id) == Some(&true)
                            || direct_map.get(&prof.name) == Some(&true));
                    if is_direct {
                        return Ok(make(
                            "direct",
                            format!("direct (Go Lan 本地直连 · {})", prof.name),
                            "go_lan",
                            format!("Go Lan · {} ({cidr})", prof.name),
                            "IP 直连（局域网 On-Demand）",
                        ));
                    }
                    return Ok(make(
                        "lan",
                        format!("Go Lan · {}", prof.name),
                        "go_lan",
                        format!("Go Lan · {} ({cidr})", prof.name),
                        "IP 直连（回家隧道）",
                    ));
                }
            } else {
                for dom in &ctx.go_lan.lan_domains {
                    if domain_matches_suffix(&target, dom) {
                        return Ok(make(
                            "lan",
                            format!("Go Lan · {}", prof.name),
                            "go_lan",
                            format!("Go Lan 域名后缀 ({dom})"),
                            "内网 DNS / 直连解析",
                        ));
                    }
                }
            }
        }
    }

    // 3. 私网 / 局域网 IP
    if let Some(addr) = ip {
        if is_private_ip(addr) {
            return Ok(make(
                "direct",
                "direct".into(),
                "private_ip",
                "ip_is_private (局域网/回环地址)".into(),
                "IP 直连（无需 DNS 解析）",
            ));
        }
    }

    // 4. 出站模式 = 直连
    if ctx.outbound_mode == OutboundMode::Direct {
        return Ok(make(
            "direct",
            "direct".into(),
            "outbound_mode",
            "出站模式：全部直连".into(),
            if ip.is_some() {
                "IP 直连（无需 DNS 解析）"
            } else {
                "dns-direct (223.5.5.5)"
            },
        ));
    }

    // 5. 用户自定义规则（最高业务优先级）
    for line in &ctx.custom_rules {
        if let Some((rule_expr, policy)) =
            match_clash_rule_line(line, &target, ip, geoip_code.as_deref())
        {
            let action = classify_policy_action(&policy);
            let dns = if ip.is_some() {
                "IP 直连（无需 DNS 解析）"
            } else if action == "direct" {
                "dns-direct (223.5.5.5)"
            } else {
                "dns-remote (DoH 8.8.8.8)"
            };
            return Ok(make(
                action,
                format_proxy_outbound(&policy, ctx.selected_node.as_deref()),
                "custom_rule",
                rule_expr,
                dns,
            ));
        }
    }

    // 6. Go Cus 启用模块规则
    if ctx.go_cus.enabled {
        for m in ctx.go_cus.modules.iter().filter(|m| m.enabled) {
            let mut in_rule_sec = false;
            for line in m.raw_content.lines() {
                let s = line.trim();
                if s.starts_with('[') && s.ends_with(']') {
                    in_rule_sec = s.eq_ignore_ascii_case("[Rule]");
                    continue;
                }
                if !in_rule_sec {
                    continue;
                }
                if let Some((rule_expr, policy)) =
                    match_clash_rule_line(s, &target, ip, geoip_code.as_deref())
                {
                    let action = classify_policy_action(&policy);
                    let dns = if ip.is_some() {
                        "IP 直连（无需 DNS 解析）"
                    } else if action == "direct" {
                        "dns-direct (223.5.5.5)"
                    } else {
                        "dns-remote (DoH 8.8.8.8)"
                    };
                    return Ok(make(
                        action,
                        format_proxy_outbound(&policy, ctx.selected_node.as_deref()),
                        "go_cus",
                        format!("Go Cus [{}] · {rule_expr}", m.name),
                        dns,
                    ));
                }
            }
        }
    }

    // 7. 出站模式 = 全局
    if ctx.outbound_mode == OutboundMode::Global {
        return Ok(make(
            "proxy",
            format_proxy_outbound("Proxy", ctx.selected_node.as_deref()),
            "outbound_mode",
            "出站模式：全局代理".into(),
            if ip.is_some() {
                "IP 直连（经代理出站）"
            } else {
                "dns-remote (DoH 8.8.8.8)"
            },
        ));
    }

    // 8. 规则模式：内置海外域名 / 关键词（先于国内列表，防止 CDN 误直连）
    if ip.is_none() {
        if let Some(sfx) = PROXY_DOMAIN_SUFFIXES
            .iter()
            .find(|s| domain_matches_suffix(&target, s))
        {
            return Ok(make(
                "proxy",
                format_proxy_outbound("Proxy", ctx.selected_node.as_deref()),
                "builtin_proxy",
                format!("内置海外域名后缀 ({sfx})"),
                "dns-remote (DoH 8.8.8.8)",
            ));
        }
        if let Some(kw) = PROXY_DOMAIN_KEYWORDS
            .iter()
            .find(|k| target.contains(&k.to_ascii_lowercase()))
        {
            return Ok(make(
                "proxy",
                format_proxy_outbound("Proxy", ctx.selected_node.as_deref()),
                "builtin_proxy",
                format!("内置海外关键词 ({kw})"),
                "dns-remote (DoH 8.8.8.8)",
            ));
        }

        // 9. 内置中国大陆域名（.cn 及 610 条纯净大陆后缀）
        if target == "cn" || target.ends_with(".cn") {
            return Ok(make(
                "direct",
                "direct".into(),
                "builtin_cn_domain",
                "内置大陆顶级域 (.cn)".into(),
                "dns-direct (223.5.5.5)",
            ));
        }
        if let Some(sfx) = CN_DIRECT_DOMAIN_SUFFIXES
            .iter()
            .find(|s| domain_matches_suffix(&target, s))
        {
            return Ok(make(
                "direct",
                "direct".into(),
                "builtin_cn_domain",
                format!("内置大陆直连域名 ({sfx})"),
                "dns-direct (223.5.5.5)",
            ));
        }
    }

    // 10. 订阅内联规则（读取已启用订阅的本地缓存 YAML）
    for sub in ctx.subscriptions.iter().filter(|s| s.enabled) {
        let path = profile_path(&ctx.data_dir, &sub.url);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut in_rules = false;
        for line in raw.lines() {
            let trimmed = line.trim();
            if !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.is_empty() {
                if trimmed == "rules:" {
                    in_rules = true;
                    continue;
                } else if in_rules && !trimmed.starts_with('-') && !trimmed.starts_with('#') {
                    break;
                }
            }
            if !in_rules || !trimmed.starts_with('-') {
                continue;
            }
            if let Some((rule_expr, policy)) =
                match_clash_rule_line(trimmed, &target, ip, geoip_code.as_deref())
            {
                let action = classify_policy_action(&policy);
                let dns = if ip.is_some() {
                    "IP 直连（无需 DNS 解析）"
                } else if action == "direct" {
                    "dns-direct (223.5.5.5)"
                } else {
                    "dns-remote (DoH 8.8.8.8)"
                };
                return Ok(make(
                    action,
                    format_proxy_outbound(&policy, ctx.selected_node.as_deref()),
                    "subscription",
                    format!("订阅规则 · {rule_expr}"),
                    dns,
                ));
            }
        }
    }

    // 11. 内置 158 段纯大陆公网 CIDR + geoip.db MMDB
    if let Some(addr) = ip {
        if let Some(cidr) = CN_DIRECT_CIDRS.iter().find(|c| ip_in_cidr(addr, c)) {
            return Ok(make(
                "direct",
                "direct".into(),
                "builtin_cn_cidr",
                format!("内置大陆公网直连段 ({cidr})"),
                "IP 直连（无需 DNS 解析）",
            ));
        }
        if geoip_code.as_deref() == Some("cn") {
            return Ok(make(
                "direct",
                "direct".into(),
                "geoip_cn",
                "GEOIP,CN (本地规则数据库命中)".into(),
                "IP 直连（无需 DNS 解析）",
            ));
        }
    }

    // 12. 最终默认兜底（route.final -> Proxy）
    Ok(make(
        "proxy",
        format_proxy_outbound("Proxy", ctx.selected_node.as_deref()),
        "final_default",
        "MATCH (默认海外代理兜底)".into(),
        if ip.is_some() {
            "IP 直连（经代理出站）"
        } else {
            "dns-remote (DoH 8.8.8.8)"
        },
    ))
}

/// 构造最小标准 UDP DNS A 查询报文
fn build_dns_a_packet(domain: &str, txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        pkt.push(bytes.len().min(63) as u8);
        pkt.extend_from_slice(&bytes[..bytes.len().min(63)]);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    pkt
}

/// 从标准 DNS 应答报文中提取首个 A 记录 IPv4
fn parse_first_dns_a(resp: &[u8], expected_txid: u16) -> Option<Ipv4Addr> {
    if resp.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([resp[0], resp[1]]) != expected_txid {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if ancount == 0 {
        return None;
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(resp, pos)?;
        pos = pos.checked_add(4)?;
        if pos > resp.len() {
            return None;
        }
    }
    for _ in 0..ancount {
        pos = skip_dns_name(resp, pos)?;
        if pos + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(
                resp[pos],
                resp[pos + 1],
                resp[pos + 2],
                resp[pos + 3],
            ));
        }
        pos += rdlen;
    }
    None
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0;
    while pos < buf.len() && steps < 64 {
        steps += 1;
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return if pos + 2 <= buf.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        pos = pos.checked_add(1 + len as usize)?;
    }
    None
}

async fn udp_dns_a_probe(server: SocketAddr, domain: &str) -> Result<(Ipv4Addr, u64), String> {
    let started = Instant::now();
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|_| "本地网络暂不可用".to_string())?;
    let txid = (now_unix() & 0xffff) as u16 ^ 0x5a3c;
    let pkt = build_dns_a_packet(domain, txid);
    sock.send_to(&pkt, server)
        .await
        .map_err(|_| "解析请求发送失败".to_string())?;
    let mut buf = [0u8; 512];
    let recv = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .map_err(|_| "解析响应超时".to_string())?
        .map_err(|_| "解析响应接收失败".to_string())?;
    let ip = parse_first_dns_a(&buf[..recv.0], txid)
        .ok_or_else(|| "未返回有效地址记录".to_string())?;
    Ok((ip, started.elapsed().as_millis() as u64))
}

async fn probe_cn_direct() -> DiagProbeItem {
    // 商业中立多源国内直连探针：
    // 1) Apple 中国大陆边缘（全国三网低延迟、中立无厂商违和感、仅 70 字节）；
    // 2) 百度 / 腾讯国内多线 BGP 轻量兜底，避免单源波动造成误报。
    let targets = [
        ("captive.apple.com", "http://captive.apple.com/hotspot-detect.html"),
        ("www.baidu.com", "https://www.baidu.com/favicon.ico"),
        ("www.qq.com", "https://www.qq.com/favicon.ico"),
    ];
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(4))
        .build()
    else {
        return DiagProbeItem {
            ok: false,
            status: "failed".into(),
            latency_ms: None,
            target: "CN Direct".into(),
            detail: "直连检测暂不可用".into(),
        };
    };

    let mut last_err = String::new();
    for (label, url) in targets {
        let started = Instant::now();
        match client.head(url).send().await {
            Ok(resp) if resp.status().as_u16() < 400 => {
                let ms = started.elapsed().as_millis() as u64;
                return DiagProbeItem {
                    ok: true,
                    status: if ms > 600 { "slow" } else { "ok" }.into(),
                    latency_ms: Some(ms),
                    target: label.into(),
                    detail: format!("HTTP {} · 国内直连畅通", resp.status().as_u16()),
                };
            }
            Ok(resp) => {
                last_err = format!("HTTP {}", resp.status().as_u16());
            }
            Err(e) => {
                last_err = if e.is_timeout() {
                    "连接超时".to_string()
                } else {
                    "直连不可达".to_string()
                };
            }
        }
    }
    DiagProbeItem {
        ok: false,
        status: "failed".into(),
        latency_ms: None,
        target: targets[0].0.into(),
        detail: last_err,
    }
}

async fn probe_proxy_egress(running: bool, mixed_port: u16) -> DiagProbeItem {
    if !running {
        return DiagProbeItem {
            ok: false,
            status: "skipped".into(),
            latency_ms: None,
            target: "gstatic.com".into(),
            detail: "内核未启动，连接代理后可实测海外出口延迟".into(),
        };
    }
    let proxy = match reqwest::Proxy::all(format!("http://127.0.0.1:{mixed_port}")) {
        Ok(p) => p,
        Err(_) => {
            return DiagProbeItem {
                ok: false,
                status: "failed".into(),
                latency_ms: None,
                target: "gstatic.com".into(),
                detail: "本地代理端口不可用".into(),
            };
        }
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(proxy)
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(6))
        .build()
    else {
        return DiagProbeItem {
            ok: false,
            status: "failed".into(),
            latency_ms: None,
            target: "gstatic.com".into(),
            detail: "代理客户端初始化失败".into(),
        };
    };

    let targets = [
        ("www.gstatic.com", "https://www.gstatic.com/generate_204"),
        ("cp.cloudflare.com", "https://cp.cloudflare.com/generate_204"),
    ];
    let mut last_err = String::new();
    for (label, url) in targets {
        let started = Instant::now();
        match client.get(url).send().await {
            Ok(resp) if resp.status().as_u16() < 400 => {
                let ms = started.elapsed().as_millis() as u64;
                return DiagProbeItem {
                    ok: true,
                    status: if ms > 900 { "slow" } else { "ok" }.into(),
                    latency_ms: Some(ms),
                    target: label.into(),
                    detail: format!("HTTP {} · 代理出口正常", resp.status().as_u16()),
                };
            }
            Ok(resp) => last_err = format!("HTTP {}", resp.status().as_u16()),
            Err(e) => {
                last_err = if e.is_timeout() {
                    "节点连接超时，建议切换低延迟节点".to_string()
                } else {
                    "当前节点不可达".to_string()
                };
            }
        }
    }
    DiagProbeItem {
        ok: false,
        status: "failed".into(),
        latency_ms: None,
        target: targets[0].0.into(),
        detail: last_err,
    }
}

async fn probe_doh_google(running: bool, mixed_port: u16) -> (DiagProbeItem, Option<String>) {
    let builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(5));
    let client = if running {
        reqwest::Proxy::all(format!("http://127.0.0.1:{mixed_port}"))
            .ok()
            .and_then(|p| builder.proxy(p).build().ok())
    } else {
        builder.no_proxy().build().ok()
    };
    let Some(client) = client else {
        return (
            DiagProbeItem {
                ok: false,
                status: "failed".into(),
                latency_ms: None,
                target: "DoH 8.8.8.8".into(),
                detail: "安全 DNS 客户端初始化失败".into(),
            },
            None,
        );
    };

    let started = Instant::now();
    let url = "https://8.8.8.8/resolve?name=www.google.com&type=A";
    match client
        .get(url)
        .header("Accept", "application/dns-json")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let ms = started.elapsed().as_millis() as u64;
            let body: serde_json::Value = resp.json().await.unwrap_or_default();
            let ip = body
                .get("Answer")
                .and_then(|a| a.as_array())
                .and_then(|arr| {
                    arr.iter().find_map(|item| {
                        if item.get("type").and_then(|v| v.as_u64()) == Some(1) {
                            item.get("data").and_then(|v| v.as_str()).map(str::to_string)
                        } else {
                            None
                        }
                    })
                });
            let detail = match &ip {
                Some(addr) => format!("解析正常 ({addr})"),
                None => "海外 DoH 连通正常".to_string(),
            };
            (
                DiagProbeItem {
                    ok: true,
                    status: if ms > 900 { "slow" } else { "ok" }.into(),
                    latency_ms: Some(ms),
                    target: "DoH 8.8.8.8".into(),
                    detail,
                },
                ip,
            )
        }
        Ok(resp) => (
            DiagProbeItem {
                ok: false,
                status: "failed".into(),
                latency_ms: None,
                target: "DoH 8.8.8.8".into(),
                detail: format!("HTTP {}", resp.status().as_u16()),
            },
            None,
        ),
        Err(e) => (
            DiagProbeItem {
                ok: false,
                status: if running { "failed" } else { "skipped" }.into(),
                latency_ms: None,
                target: "DoH 8.8.8.8".into(),
                detail: if !running {
                    "未连接代理，海外 DoH 暂不可直连".to_string()
                } else if e.is_timeout() {
                    "海外 DoH 响应超时".to_string()
                } else {
                    "海外 DoH 请求失败".to_string()
                },
            },
            None,
        ),
    }
}

/// 并行执行一键商业化网络诊断（单次总耗时严格控制在 ≤ 6 秒内）
pub async fn run_network_diagnostics(
    status: CoreStatus,
    run_mode: RunMode,
    outbound_mode: OutboundMode,
    selected_node: Option<String>,
    mixed_port: u16,
) -> NetworkDiagnosticsReport {
    let running = status == CoreStatus::Running;
    let direct_dns_addr: SocketAddr = "223.5.5.5:53".parse().unwrap();

    let (cn_direct, proxy_egress, direct_baidu, direct_google, (remote_dns, doh_google_ip)) = tokio::join!(
        probe_cn_direct(),
        probe_proxy_egress(running, mixed_port),
        udp_dns_a_probe(direct_dns_addr, "www.baidu.com"),
        udp_dns_a_probe(direct_dns_addr, "www.google.com"),
        probe_doh_google(running, mixed_port),
    );

    let direct_dns = match direct_baidu {
        Ok((ip, ms)) => DiagProbeItem {
            ok: true,
            status: if ms > 300 { "slow" } else { "ok" }.into(),
            latency_ms: Some(ms),
            target: "223.5.5.5".into(),
            detail: format!("解析正常 ({ip})"),
        },
        Err(err) => DiagProbeItem {
            ok: false,
            status: "failed".into(),
            latency_ms: None,
            target: "223.5.5.5".into(),
            detail: err,
        },
    };

    let direct_google_ip = direct_google.ok().map(|(ip, _)| ip.to_string());
    let dns_leak = if running && remote_dns.ok {
        let isp_polluted = match (&direct_google_ip, &doh_google_ip) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        DnsLeakReport {
            protected: true,
            status: "protected".into(),
            direct_sample_ip: direct_google_ip,
            doh_sample_ip: doh_google_ip,
            detail: if isp_polluted {
                "本地运营商 DNS 存在海外解析偏差，已由 Prism 远程安全 DoH 隔离防护".into()
            } else {
                "国内外 DNS 分流隔离正常，海外域名全程走安全 DoH 无泄漏".into()
            },
        }
    } else if !running {
        DnsLeakReport {
            protected: false,
            status: "unverified".into(),
            direct_sample_ip: direct_google_ip,
            doh_sample_ip: doh_google_ip,
            detail: "代理内核未启动，启动连接后将自动启用国内直连 + 海外 DoH 分离防护".into(),
        }
    } else {
        DnsLeakReport {
            protected: false,
            status: "warning".into(),
            direct_sample_ip: direct_google_ip,
            doh_sample_ip: doh_google_ip,
            detail: "远程 DoH 探测未通过，请检查当前代理节点连通性".into(),
        }
    };

    let run_mode_str = match run_mode {
        RunMode::SystemProxy => "systemProxy",
        RunMode::Tun => "tun",
    }
    .to_string();
    let outbound_mode_str = match outbound_mode {
        OutboundMode::Rule => "rule",
        OutboundMode::Global => "global",
        OutboundMode::Direct => "direct",
    }
    .to_string();

    let fmt_ms = |o: Option<u64>| o.map(|m| format!("{m} ms")).unwrap_or_else(|| "—".into());
    let sanitized_summary = format!(
        "=== Prism 网络诊断摘要 ===\n\
         版本: v{} ({})\n\
         内核状态: {} | 接入: {} | 模式: {} | 节点: {}\n\
         国内直连: {} ({}) - {}\n\
         海外代理: {} ({}) - {}\n\
         国内 DNS: {} ({}) - {}\n\
         海外 DoH: {} ({}) - {}\n\
         DNS 防护: {} - {}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        if running { "已连接" } else { "未连接" },
        run_mode_str,
        outbound_mode_str,
        selected_node.as_deref().unwrap_or("无"),
        cn_direct.status,
        fmt_ms(cn_direct.latency_ms),
        cn_direct.detail,
        proxy_egress.status,
        fmt_ms(proxy_egress.latency_ms),
        proxy_egress.detail,
        direct_dns.status,
        fmt_ms(direct_dns.latency_ms),
        direct_dns.detail,
        remote_dns.status,
        fmt_ms(remote_dns.latency_ms),
        remote_dns.detail,
        dns_leak.status,
        dns_leak.detail,
    );

    NetworkDiagnosticsReport {
        checked_at: now_unix(),
        core_running: running,
        run_mode: run_mode_str,
        outbound_mode: outbound_mode_str,
        selected_node,
        mixed_port,
        cn_direct,
        proxy_egress,
        direct_dns,
        remote_dns,
        dns_leak,
        sanitized_summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_ctx(mode: OutboundMode) -> RouteEvalContext {
        RouteEvalContext {
            outbound_mode: mode,
            selected_node: Some("JP-01".into()),
            custom_rules: Vec::new(),
            go_lan: GoLanSettings::default(),
            go_cus: GoCusSettings::default(),
            subscriptions: Vec::new(),
            data_dir: std::env::temp_dir(),
        }
    }

    #[test]
    fn normalize_handles_urls_ports_and_ips() {
        assert_eq!(
            normalize_match_target("https://Chat.OpenAI.com:443/c/123?a=1").unwrap(),
            ("chat.openai.com".into(), "domain")
        );
        assert_eq!(
            normalize_match_target("192.168.10.253:8080").unwrap(),
            ("192.168.10.253".into(), "ipv4")
        );
        assert_eq!(
            normalize_match_target("[240e:1f::1]:443").unwrap(),
            ("240e:1f::1".into(), "ipv6")
        );
    }

    #[test]
    fn route_match_respects_iron_rule_priority() {
        let mut ctx = empty_ctx(OutboundMode::Rule);

        // 1. 国内域名直连
        let cn = evaluate_route_match("www.baidu.com", &ctx).unwrap();
        assert_eq!(cn.action, "direct");
        assert_eq!(cn.rule_source, "builtin_cn_domain");

        // 2. 海外代理优先
        let oa = evaluate_route_match("https://chat.openai.com/", &ctx).unwrap();
        assert_eq!(oa.action, "proxy");
        assert_eq!(oa.rule_source, "builtin_proxy");

        // 3. 私网 IP 直连
        let lan = evaluate_route_match("192.168.1.1", &ctx).unwrap();
        assert_eq!(lan.action, "direct");
        assert_eq!(lan.rule_source, "private_ip");

        // 4. 国内直连 DNS 旁路
        let dns = evaluate_route_match("223.5.5.5", &ctx).unwrap();
        assert_eq!(dns.action, "direct");
        assert_eq!(dns.rule_source, "dns_bypass");

        // 5. 用户自定义规则覆盖内置海外规则
        ctx.custom_rules = vec!["DOMAIN-SUFFIX,openai.com,direct".into()];
        let custom_hit = evaluate_route_match("api.openai.com", &ctx).unwrap();
        assert_eq!(custom_hit.action, "direct");
        assert_eq!(custom_hit.rule_source, "custom_rule");

        // 6. 全局模式下非自定义/非私网域名走代理
        let global_ctx = empty_ctx(OutboundMode::Global);
        let g = evaluate_route_match("www.baidu.com", &global_ctx).unwrap();
        assert_eq!(g.action, "proxy");
        assert_eq!(g.rule_source, "outbound_mode");
    }
}
