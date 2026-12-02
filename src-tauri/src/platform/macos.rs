//! macOS 系统集成
//!
//! 通过 networksetup 对所有活跃网络服务设置/清除代理；
//! 自启动通过 ~/Library/LaunchAgents 下的 LaunchAgent plist 实现。

use std::io;
use std::process::Command;

use super::ProxyBackup;

/// 解析 `networksetup -listallnetworkservices` 输出，跳过首行说明与 `*` 开头已禁用服务
fn parse_network_services(text: &str) -> Vec<String> {
    text.lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('*'))
        .map(str::to_string)
        .collect()
}

/// 获取所有已启用的网络服务名称（如 Wi-Fi、Ethernet），自动过滤已禁用服务
fn network_services() -> Vec<String> {
    let Ok(output) = Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
    else {
        return vec![];
    };
    parse_network_services(&String::from_utf8_lossy(&output.stdout))
}

/// 仅绕行本机回环与 mDNS，绝不绕行私有内网段，确保 Go Lan 内网穿透正常走代理内核
const BYPASS_DOMAINS: [&str; 4] = ["127.0.0.1", "localhost", "::1", "*.local"];

fn run_networksetup(args: &[&str]) -> io::Result<()> {
    let status = Command::new("networksetup").args(args).status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "networksetup {:?} failed: {}",
            args, status
        )));
    }
    Ok(())
}

/// 读取某服务的 web 代理状态：返回 (是否启用, server, port)
fn get_webproxy(service: &str) -> io::Result<(bool, String, String)> {
    let output = Command::new("networksetup")
        .args(["-getwebproxy", service])
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let enabled = text.contains("Enabled: Yes");
    let server = text
        .lines()
        .find(|l| l.contains("Server:"))
        .and_then(|l| l.split(':').nth(1))
        .unwrap_or("")
        .trim()
        .to_string();
    let port = text
        .lines()
        .find(|l| l.contains("Port:"))
        .and_then(|l| l.split(':').nth(1))
        .unwrap_or("")
        .trim()
        .to_string();
    Ok((enabled, server, port))
}

/// 读取当前系统代理设置（用于备份）——检测任一活跃服务是否已启用代理
pub fn get_system_proxy() -> io::Result<ProxyBackup> {
    for service in network_services() {
        if let Ok((enabled, server, port)) = get_webproxy(&service) {
            if enabled && !server.is_empty() {
                return Ok(ProxyBackup {
                    enabled: true,
                    server: format!("{}:{}", server, port),
                });
            }
        }
    }
    Ok(ProxyBackup::default())
}

pub fn set_system_proxy(host: &str, port: u16) -> io::Result<()> {
    let port = port.to_string();
    let services = network_services();
    let mut succeeded = 0usize;
    let mut last_err: Option<io::Error> = None;

    for service in services {
        let r1 = run_networksetup(&["-setwebproxy", &service, host, &port]);
        let r2 = run_networksetup(&["-setsecurewebproxy", &service, host, &port]);
        let r3 = run_networksetup(&["-setsocksfirewallproxy", &service, host, &port]);
        let mut bypass_args = vec!["-setproxybypassdomains", service.as_str()];
        bypass_args.extend_from_slice(&BYPASS_DOMAINS);
        let _ = run_networksetup(&bypass_args);
        match r1.and(r2).and(r3) {
            Ok(()) => succeeded += 1,
            Err(e) => {
                tracing::warn!("macOS set_system_proxy skipped service '{service}': {e}");
                last_err = Some(e);
            }
        }
    }
    if succeeded == 0 {
        if let Some(e) = last_err {
            return Err(e);
        }
    }
    Ok(())
}

pub fn clear_system_proxy() -> io::Result<()> {
    // 逐个清理全部启用网卡，绝不因某个虚拟网卡失败中断 Wi-Fi/Ethernet 清理（防退出后断网）
    for service in network_services() {
        let _ = run_networksetup(&["-setwebproxystate", &service, "off"]);
        let _ = run_networksetup(&["-setsecurewebproxystate", &service, "off"]);
        let _ = run_networksetup(&["-setsocksfirewallproxystate", &service, "off"]);
    }
    Ok(())
}

/// 恢复系统代理到备份状态
pub fn restore_system_proxy(backup: &ProxyBackup) -> io::Result<()> {
    if backup.enabled && !backup.server.is_empty() {
        let parts: Vec<&str> = backup.server.split(':').collect();
        let host = parts.first().copied().unwrap_or("127.0.0.1");
        let port = parts.get(1).copied().unwrap_or("7890");
        for service in network_services() {
            let _ = run_networksetup(&["-setwebproxy", &service, host, port]);
            let _ = run_networksetup(&["-setsecurewebproxy", &service, host, port]);
            let _ = run_networksetup(&["-setsocksfirewallproxy", &service, host, port]);
        }
    } else {
        clear_system_proxy()?;
    }
    Ok(())
}

/// 开机自启动：LaunchAgent plist
pub fn set_auto_start(enabled: bool) -> io::Result<()> {
    let home = std::env::var("HOME").map_err(|_| io::Error::other("no HOME"))?;
    let dir = format!("{}/Library/LaunchAgents", home);
    let plist_path = format!("{}/com.prism.proxy.plist", dir);

    if enabled {
        std::fs::create_dir_all(&dir)?;
        let exe = std::env::current_exe()?;
        let escaped_exe = exe
            .to_string_lossy()
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.prism.proxy</string>
    <key>AssociatedBundleIdentifiers</key>
    <array><string>com.prism.proxy</string></array>
    <key>ProgramArguments</key>
    <array><string>{}</string></array>
    <key>RunAtLoad</key><true/>
</dict>
</plist>
"#,
            escaped_exe
        );
        std::fs::write(&plist_path, plist)?;
    } else if std::path::Path::new(&plist_path).exists() {
        std::fs::remove_file(&plist_path)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_network_services;

    #[test]
    fn test_parse_network_services_skips_header_and_disabled() {
        let sample = "An asterisk (*) denotes that a network service is disabled.\n\
                      Wi-Fi\n\
                      *Thunderbolt Bridge\n\
                      USB 10/100/1000 LAN\n\
                      *iPhone USB\n";
        assert_eq!(
            parse_network_services(sample),
            vec!["Wi-Fi".to_string(), "USB 10/100/1000 LAN".to_string()]
        );
    }
}
