pub mod core;
pub mod ipc;
pub mod platform;
pub mod plugins;
#[cfg(desktop)]
pub mod tray;

#[cfg(desktop)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(desktop)]
use tauri::{AppHandle, RunEvent, WindowEvent};
use tauri::Manager;
use tracing_subscriber::EnvFilter;

/// 移动端全屏边缘到边缘视口与原生底色/外观同步（桌面端空操作，零影响 macOS 原生圆角与标题栏）。
/// iOS 侧通过 Tauri 公开 `with_webview` 句柄关闭 `WKWebView.scrollView` 自动安全区缩进
/// （`UIScrollViewContentInsetAdjustmentBehaviorNever = 2`），同步 `scrollView` / `UIWindow` 底色与
/// `overrideUserInterfaceStyle`（不遍历任何子视图树、不设 `underPageBackgroundColor`、不改 `isOpaque`）。
pub(crate) fn apply_mobile_chrome_inner(
    win: &tauri::WebviewWindow,
    theme_setting: &str,
    resolved: &str,
) {
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        let is_dark = resolved == "dark";
        let (r_u8, g_u8, b_u8) = if is_dark { (0u8, 0u8, 0u8) } else { (242u8, 242u8, 247u8) };
        let _ = win.set_background_color(Some(tauri::window::Color(r_u8, g_u8, b_u8, 255)));

        #[cfg(target_os = "android")]
        {
            let _ = theme_setting;
            crate::platform::android::apply_system_bars(is_dark);
        }

        #[cfg(target_os = "ios")]
        {
            let style: isize = match theme_setting {
                "dark" => 2,  // UIUserInterfaceStyleDark
                "light" => 1, // UIUserInterfaceStyleLight
                _ => 0,       // UIUserInterfaceStyleUnspecified（保留跟随系统）
            };
            let (r, g, b) = (r_u8 as f64 / 255.0, g_u8 as f64 / 255.0, b_u8 as f64 / 255.0);
            let _ = win.with_webview(move |wv| {
                use objc2::runtime::{AnyObject, Bool};
                use objc2::{class, msg_send};
                #[cfg(target_pointer_width = "64")]
                #[repr(C)]
                #[derive(Copy, Clone)]
                struct IosPoint {
                    x: f64,
                    y: f64,
                }
                #[cfg(target_pointer_width = "64")]
                #[repr(C)]
                #[derive(Copy, Clone)]
                struct IosSize {
                    w: f64,
                    h: f64,
                }
                #[cfg(target_pointer_width = "64")]
                #[repr(C)]
                #[derive(Copy, Clone)]
                struct IosRect {
                    origin: IosPoint,
                    size: IosSize,
                }
                #[cfg(target_pointer_width = "64")]
                unsafe impl objc2::encode::Encode for IosPoint {
                    const ENCODING: objc2::encode::Encoding =
                        objc2::encode::Encoding::Struct("CGPoint", &[f64::ENCODING, f64::ENCODING]);
                }
                #[cfg(target_pointer_width = "64")]
                unsafe impl objc2::encode::Encode for IosSize {
                    const ENCODING: objc2::encode::Encoding =
                        objc2::encode::Encoding::Struct("CGSize", &[f64::ENCODING, f64::ENCODING]);
                }
                #[cfg(target_pointer_width = "64")]
                unsafe impl objc2::encode::Encode for IosRect {
                    const ENCODING: objc2::encode::Encoding = objc2::encode::Encoding::Struct(
                        "CGRect",
                        &[IosPoint::ENCODING, IosSize::ENCODING],
                    );
                }
                unsafe {
                    let wk = wv.inner().cast::<AnyObject>();
                    if wk.is_null() {
                        return;
                    }
                    let ui_color: *mut AnyObject = msg_send![
                        class!(UIColor),
                        colorWithRed: r,
                        green: g,
                        blue: b,
                        alpha: 1.0_f64
                    ];
                    let scroll_view: *mut AnyObject = msg_send![wk, scrollView];
                    if !scroll_view.is_null() {
                        // UIScrollViewContentInsetAdjustmentBehavior::Never = 2
                        let _: () = msg_send![scroll_view, setContentInsetAdjustmentBehavior: 2isize];
                        let _: () = msg_send![scroll_view, setAutomaticallyAdjustsScrollIndicatorInsets: Bool::NO];
                        if !ui_color.is_null() {
                            let _: () = msg_send![scroll_view, setBackgroundColor: ui_color];
                        }
                    }
                    #[cfg(target_pointer_width = "64")]
                    {
                        let superview: *mut AnyObject = msg_send![wk, superview];
                        if !superview.is_null() {
                            let bounds: IosRect = msg_send![superview, bounds];
                            if bounds.size.w > 0.0 && bounds.size.h > 0.0 {
                                let _: () = msg_send![wk, setFrame: bounds];
                            }
                        }
                    }
                    let vc = wv.view_controller().cast::<AnyObject>();
                    if !vc.is_null() {
                        // UIRectEdgeAll = 15
                        let _: () = msg_send![vc, setEdgesForExtendedLayout: 15usize];
                        let _: () = msg_send![vc, setExtendedLayoutIncludesOpaqueBars: Bool::YES];
                    }
                    let ui_window: *mut AnyObject = msg_send![wk, window];
                    if !ui_window.is_null() {
                        if !ui_color.is_null() {
                            let _: () = msg_send![ui_window, setBackgroundColor: ui_color];
                        }
                        let _: () = msg_send![ui_window, setOverrideUserInterfaceStyle: style];
                    }
                }
            });
        }
    }
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    let _ = (win, theme_setting, resolved);
}

/// 桌面端退出状态守卫（防止 `app.exit(0)` 再次触发 `RunEvent::ExitRequested` 导致死循环无法退出）
#[cfg(desktop)]
static EXIT_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
#[cfg(desktop)]
static EXIT_CLEANUP_DONE: AtomicBool = AtomicBool::new(false);

/// 显示并聚焦主窗口（托盘左键 / 菜单“显示主窗口” / macOS Dock 图标 Reopen）
#[cfg(desktop)]
pub(crate) fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// 桌面端真正退出：防重入 + 最长 4 秒回收内核/TUN/系统代理，完成后放行进程退出
#[cfg(desktop)]
pub(crate) fn quit_app(app: &AppHandle) {
    if EXIT_IN_PROGRESS.swap(true, Ordering::SeqCst) {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        if let Some(state) = app.try_state::<core::state::AppState>() {
            match tokio::time::timeout(
                std::time::Duration::from_secs(4),
                ipc::commands::do_stop(&state),
            )
            .await
            {
                Ok(Err(e)) => tracing::error!("exit cleanup failed: {e}"),
                Err(_) => tracing::warn!("exit cleanup timed out after 4s, forcing process exit"),
                Ok(Ok(())) => {}
            }
        }
        EXIT_CLEANUP_DONE.store(true, Ordering::SeqCst);
        app.exit(0);
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // RUST_LOG 未设置时默认 info（静音高频网络库日志）
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,want=off,mio=off,polling=off"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    // 【APP57 任务3.2】全局 PANIC 兜底：任何线程 panic 都写入「内核」分类
    // 日志（含文件与位置），后台崩溃不再静默消失，便于导出日志定位。
    let default_panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-string panic payload".to_string());
        core::logger::error(
            core::logger::MOD_KERNEL,
            format!(
                "应用 PANIC @ {location}: {}",
                core::logger::safe_truncate_str(&payload, 500)
            ),
        );
        default_panic_hook(info);
    }));

    // 运行时安全自检（仅 Release 生效）：iOS 反调试附加、Android TracerPid 检测
    core::security::init_runtime_guard();

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_http::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_process::init());
    // 移动端 IAP（StoreKit2 / Google Play Billing），桌面不编译
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let builder = builder.plugin(tauri_plugin_iap::init());

    let app = builder
        // 注意：日志统一走 tracing-subscriber（见 run() 开头），
        // 它已注册全局 log facade，再注册 tauri-plugin-log 会导致
        // “attempted to set a logger after the logging system was already initialized” panic
        .setup(|app| {
            // 数据目录：settings.json / subscriptions.json / kernel/（config.json 等）
            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir).ok();
            app.manage(core::state::AppState::new(
                data_dir.clone(),
                app.handle().clone(),
            ));
            // APP6 任务1：全模块环形日志系统（内存 800 条 + 512KB 磁盘轮转）
            core::logger::init(&data_dir);
            core::logger::info(
                core::logger::MOD_KERNEL,
                &format!(
                    "Prism 启动，版本 {}（{}）",
                    env!("CARGO_PKG_VERSION"),
                    std::env::consts::OS
                ),
            );
            // 【110.txt】时钟回拨检测：系统时间 < 上次记录 - 5 分钟 → 清授权
            if core::ed25519_verify::check_clock_rollback(&data_dir) {
                core::logger::warn(
                    core::logger::MOD_PRO,
                    "检测到系统时钟回拨超过 5 分钟，本地授权缓存已清除，请重启 APP 后重新激活",
                );
                core::license::clear_cache(&data_dir);
            }

            // 【APC4 任务1.5】先载入持久化节点域名解析缓存（跨重启 0ms 命中），
            // 再对缓存未命中的域名发起低功耗后台预热，确保首次点击「启动」即刻命中缓存。
            core::go_lan::init_node_dns_cache(&data_dir);
            core::config_builder::warm_node_host_cache(&data_dir);
            // 后台预热路由规则库落盘，避免首次点击启动时同步拷贝大文件阻塞数秒
            {
                let prewarm_handle = app.handle().clone();
                let prewarm_work_dir = data_dir.join("kernel");
                tauri::async_runtime::spawn_blocking(move || {
                    core::kernel::prewarm_geo_databases(&prewarm_work_dir, &prewarm_handle);
                });
            }

            // 【APP52 任务2】常驻后台遥测：600ms 采样 + telemetry://tick，
            // 切换页面/系统后台/停启 VPN 都不中断（仅运行中真实探测）。
            ipc::commands::spawn_background_telemetry_worker(app.handle().clone());

            // 移动端平台初始化：Android 注册 libbox/JNI VPN 回调
            #[cfg(any(target_os = "android", target_os = "ios"))]
            if let Err(e) = platform::mobile_init(app.handle()) {
                tracing::error!("mobile platform init failed: {e:#}");
            }

            // 每日授权同步：每天首次启动 APP 时与服务器同步一次授权信息并
            // 更新本地加密缓存；当天内授权只从缓存文件读取，不再联网。
            // 断网/服务不可达时授权从本地加密文件读取（未过期继续可用），
            // 每小时重试一次，恢复联网即以服务端结果修正。
            // Pro/买断（sync_available）：每轮循环顺带做一次订阅云端对账，
            // 换设备登录后自动双向合并（静默）。
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let state = handle.state::<core::state::AppState>();
                loop {
                    let settings = state.settings.read().clone();
                    if let Some(next) = core::license::daily_sync(&data_dir, &settings).await {
                        tracing::info!("license synced: {}", next.status);
                        state.apply_entitlement(next);
                    } else if let Some(cache) = core::license::cached_entitlement_opt(&data_dir) {
                        // 同步未产生变更（当天已同步或失败）：失败场景下缓存
                        // 状态可能随时间跨过有效期，按文件内容刷新内存态
                        state.apply_entitlement(cache);
                    }
                    // 【APC8 任务2】启动即静默续期：令牌剩余 < 6h 时换新，
                    // 避免「订阅仍有效但本地令牌过期」误清授权。
                    core::license::ensure_token_fresh(&data_dir, &settings).await;
                    core::sync_links::reconcile(&handle).await;
                    // 【APP6 任务3】启动校验 Pro 有效后：本地订阅为空或距上次
                    // 全量同步超过 24h 时，自动拉取云端订阅并刷新全部节点
                    //（auto_sync 内部自校验资格并 24h 节流，此处每轮触发即可）
                    ipc::commands::auto_sync_and_refresh_subscriptions(handle.clone()).await;
                    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                }
            });

            // 【APP49 任务2.2】启动时自动更新全部订阅（默认开启，每天仅一次）。
            // 启动后延迟 5s 等网络就绪；当天已更新则直接跳过。
            let auto_update_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                ipc::commands::auto_update_subscriptions_daily(auto_update_handle).await;
            });

            // 路由规则数据库（GeoIP / GeoSite）定期静默保鲜（每 7 天一次）：
            // 启动后延迟 45 秒待网络与隧道稳定后再检查，绝不阻塞冷启动，也不打断在途连接。
            let geo_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(45)).await;
                let state = geo_handle.state::<core::state::AppState>();
                if !core::geo_updater::is_auto_update_due(&state.data_dir) {
                    return;
                }
                let running = *state.status.read() == core::state::CoreStatus::Running;
                let proxy_port = if running {
                    Some(state.settings.read().mixed_port)
                } else {
                    None
                };
                if let Err(e) = core::geo_updater::update_online(&state.data_dir, proxy_port).await {
                    tracing::debug!("background geo db refresh skipped: {e}");
                }
            });

            // Pro / 买断云端配置单次低功耗启动对账（延迟 25 秒待授权校验就绪，无定时轮询）
            let cloud_sync_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(25)).await;
                core::backup::startup_auto_sync(cloud_sync_handle).await;
            });

            // 授权到期实时巡检（每 10 秒一次纯内存整数比较）+ 运行期反调试完整性复核（前台每 30 秒）：
            // 无论是否联网，跨过 expires_at、时钟回拨或运行时被附加调试/注入，立即终止全部 Pro 功能并通知前端。
            let expiry_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut high_water = core::license::now_unix();
                let mut tick: u32 = 0;
                loop {
                    let now = core::license::now_unix();
                    let state = expiry_handle.state::<core::state::AppState>();
                    let fg = state
                        .app_in_foreground
                        .load(std::sync::atomic::Ordering::Relaxed);
                    tick = tick.wrapping_add(1);
                    let compromised = if fg && tick % 3 == 0 {
                        core::security::periodic_integrity_check()
                    } else {
                        core::security::is_compromised()
                    };
                    let expired = {
                        let ent = state.entitlement.read();
                        // 仅 active 态触发一次收口，避免已锁定后每轮重复重启内核
                        ent.status == "active"
                            && (compromised
                                || core::license::is_expired(&ent, now)
                                || now + core::license::CLOCK_ROLLBACK_TOLERANCE < high_water)
                    };
                    if expired {
                        ipc::commands::terminate_pro_features_on_expiry(&expiry_handle, &state)
                            .await;
                    }
                    high_water = high_water.max(now);
                    drop(state);
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                }
            });

            // APP 远程管控（APP-4 任务2）：启动单次上报 + 每 5 分钟心跳。
            // fail-open——服务不可达/断网完全不影响使用；仅服务端明确
            // allowed=false 时停止内核并阻止启动（管控优先级最高）。
            let control_handle = app.handle().clone();
            core::app_control::spawn_startup_check(control_handle.clone());
            core::app_control::spawn_heartbeat(control_handle);

            // APP-5 任务2：iOS 覆盖升级启动自愈。指纹（版本号|build|二进制
            // mtime）变化即清理驻留的旧版扩展进程——不清理则系统里运行的是
            // 旧 appex，UI 显示未连接而实际仍在代理。
            #[cfg(target_os = "ios")]
            let ios_upgraded = {
                let changed = platform::ios::upgrade_selfheal();
                if changed {
                    tracing::info!("[upgrade] 检测到覆盖升级，已调度清理驻留的旧版扩展进程");
                }
                changed
            };
            #[cfg(not(target_os = "ios"))]
            let ios_upgraded = false;

            // APP-5 任务3：强退重开自动认领后台仍在运行的隧道。
            // 覆盖升级首启时跳过认领，避免在异步 killext 尚未清理完旧版扩展前
            // 误认领即将销毁的旧版本会话（改由下方 upgrade_handle 统一重建）。
            if !ios_upgraded {
                let reattach_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    let state = reattach_handle.state::<core::state::AppState>();
                    if state
                        .reattach_attempted
                        .swap(true, std::sync::atomic::Ordering::AcqRel)
                    {
                        return;
                    }
                    if core::kernel::try_reattach_running_kernel(&reattach_handle, state.inner())
                        .await
                    {
                        tracing::info!("[reattach] 后台隧道已认领，状态恢复为运行中");
                    }
                });
            }

            // APP-5 任务2：升级前隧道在使用中 → 清理完成后自动重建隧道，
            // 避免用户升级后看到「未连接」而误以为配置/订阅丢失
            #[cfg(target_os = "ios")]
            {
                let upgrade_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    if !platform::ios::take_pending_restart() {
                        return;
                    }
                    // 等待 350ms 延迟异步 killext 与系统进程回收完全落定
                    tokio::time::sleep(std::time::Duration::from_millis(1800)).await;
                    let state = upgrade_handle.state::<core::state::AppState>();
                    // 已被用户手动启动或认领则不再重复重建
                    if *state.status.read() != core::state::CoreStatus::Stopped {
                        return;
                    }
                    // 旧扩展可能仍处于 connecting/connected：先同步停掉，
                    // 否则 startVPNTunnel 会因会话被占用而失败
                    if platform::ios::vpn_is_connected() {
                        platform::ios::stop_tunnel();
                        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
                    }
                    tracing::info!("[upgrade] 升级前隧道在使用中，自动重建隧道");
                    if let Err(e) = ipc::commands::auto_start_after_upgrade(
                        upgrade_handle.clone(),
                        state.inner(),
                    )
                    .await
                    {
                        tracing::warn!("[upgrade] 自动重建隧道失败: {e}");
                    }
                });
            }

            // iOS 首帧即关闭 WKWebView.scrollView 自动安全区缩进并对齐冷启动底色，彻底消除底部留白
            #[cfg(target_os = "ios")]
            if let Some(win) = app.get_webview_window("main") {
                let theme_pref = app
                    .state::<core::state::AppState>()
                    .settings
                    .read()
                    .theme
                    .clone();
                let initial_resolved = if theme_pref == "light" { "light" } else { "dark" };
                apply_mobile_chrome_inner(&win, &theme_pref, initial_resolved);
            }

            // 系统托盘与开机自启动路径自愈（仅桌面端；menu/tray API 在移动端被 cfg 移除）：
            // macOS 顶部状态栏：实时网速 + 快捷切换节点/模式/Pro 引擎菜单；
            // 若用户开启了开机自启动，启动时静默刷新一次可执行文件路径，防止覆盖安装或移动目录后失效。
            #[cfg(desktop)]
            {
                // macOS 通过 tauri.conf.json 启用 decorations + titleBarStyle=Overlay，
                // 直接获得系统原生连续圆角、阴影、缩放边缘与 App Store 兼容的交通灯按钮；
                // 其他桌面端仍关闭系统边框，交由自定义 TitleBar 绘制窗口控制按钮。
                #[cfg(not(target_os = "macos"))]
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.set_decorations(false);
                }
                let auto_start_enabled = app
                    .state::<core::state::AppState>()
                    .settings
                    .read()
                    .auto_start;
                if auto_start_enabled && let Err(e) = crate::platform::set_auto_start(true) {
                    tracing::warn!("refresh auto_start on launch failed: {e}");
                }
                crate::tray::init_tray(app.handle())?;
            }
            Ok(())
        })
        .on_window_event(|_window, event| {
            // 点关闭按钮 → 隐藏到托盘常驻；真正退出走托盘菜单“退出”。
            // hide() 仅桌面端可用；移动端无关闭窗口语义
            #[cfg(desktop)]
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = _window.hide();
            }
            let _ = event;
        })
        .invoke_handler(tauri::generate_handler![
            ipc::commands::start_core,
            ipc::commands::stop_core,
            ipc::commands::get_core_status,
            ipc::commands::set_app_foreground,
            ipc::commands::app_window_control,
            ipc::commands::sync_mobile_chrome,
            ipc::commands::open_external_url,
            ipc::commands::set_mode,
            ipc::commands::url_test,
            ipc::commands::set_outbound_mode,
            ipc::commands::select_proxy,
            ipc::commands::reset_node_selection_to_auto,
            ipc::commands::update_subscription,
            ipc::commands::update_all_subscriptions,
            ipc::commands::capture_screen_qr_png,
            ipc::commands::import_qr_or_text_payload,
            ipc::commands::add_manual_node_struct,
            ipc::commands::rename_subscription,
            ipc::commands::set_subscription_group,
            ipc::commands::list_subscriptions,
            ipc::commands::get_cached_proxies,
            ipc::commands::test_cached_proxies,
            ipc::commands::test_all_delays,
            ipc::commands::toggle_subscription,
            ipc::commands::delete_subscription,
            ipc::commands::get_custom_rules,
            ipc::commands::save_custom_rules,
            ipc::commands::activate_pro,
            ipc::commands::get_entitlement,
            ipc::commands::get_revoke_reason,
            ipc::commands::get_control_block,
            ipc::commands::get_version_policy,
            ipc::commands::recheck_app_control,
            ipc::commands::get_device_id,
            ipc::commands::refresh_entitlement,
            ipc::commands::sync_license_seats,
            ipc::commands::deactivate_pro,
            ipc::commands::deactivate_license_device,
            ipc::commands::poll_license_status,
            ipc::commands::submit_receipt,
            ipc::commands::get_connections,
            ipc::commands::close_connection,
            ipc::commands::close_all_connections,
            ipc::commands::reset_analytics_stats,
            ipc::commands::get_traffic_stats,
            ipc::commands::get_runtime_snapshot,
            ipc::commands::add_traffic_tick,
            ipc::commands::get_rules,
            ipc::commands::get_proxy_groups,
            ipc::commands::get_settings,
            ipc::commands::get_lan_ip,
            ipc::commands::save_settings,
            ipc::commands::get_go_aim_status,
            ipc::commands::set_go_aim_enabled,
            ipc::commands::run_go_aim_probe,
            ipc::commands::get_go_aim_snapshot,
            ipc::commands::clear_go_aim_pinned_node,
            ipc::commands::get_go_lan_settings,
            ipc::commands::get_go_lan_status,
            ipc::commands::save_go_lan_settings,
            ipc::commands::sync_go_lan_managed,
            ipc::commands::test_go_lan_ip,
            ipc::commands::trigger_go_lan_handshakes,
            ipc::commands::get_go_cus_settings,
            ipc::commands::save_go_cus_settings,
            ipc::commands::import_go_cus_module,
            ipc::commands::toggle_go_cus_module,
            ipc::commands::delete_go_cus_module,
            ipc::commands::test_go_cus_script,
            ipc::commands::generate_or_get_ca_url,
            ipc::commands::get_go_cus_ca_status,
            ipc::commands::reset_go_cus_hits,
            ipc::commands::get_kernel_info,
            ipc::commands::ensure_kernel,
            ipc::commands::get_macos_tun_helper_status,
            ipc::commands::install_macos_tun_helper,
            ipc::commands::uninstall_macos_tun_helper,
            ipc::commands::get_app_logs,
            ipc::commands::clear_app_logs,
            ipc::commands::export_app_logs,
            ipc::commands::export_diagnostic_logs,
            ipc::commands::export_single_node_report,
            ipc::commands::get_geo_db_status,
            ipc::commands::update_geo_databases,
            ipc::commands::run_network_diagnostics,
            ipc::commands::test_route_match,
            ipc::commands::download_desktop_update,
            ipc::commands::open_downloaded_update,
            ipc::commands::cancel_desktop_update,
            ipc::commands::export_encrypted_backup,
            ipc::commands::inspect_encrypted_backup,
            ipc::commands::import_encrypted_backup,
            ipc::commands::get_cloud_backup_status,
            ipc::commands::set_cloud_backup_auto_sync,
            ipc::commands::push_cloud_backup_now,
            ipc::commands::restore_cloud_backup,
            ipc::commands::delete_cloud_backup,
            ipc::commands::take_pending_quick_action,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|app_handle, event| {
        #[cfg(desktop)]
        match event {
            // 退出兜底：首次收到退出请求时先回收系统代理与 sing-box 子进程；
            // 清理完成后 EXIT_CLEANUP_DONE=true，再次触发 ExitRequested 时直接放行退出，彻底杜绝死循环。
            RunEvent::ExitRequested { api, .. } => {
                if !EXIT_CLEANUP_DONE.load(Ordering::SeqCst) {
                    api.prevent_exit();
                    quit_app(app_handle);
                }
            }
            // macOS 关闭主窗口隐藏到托盘后，点击程序坞（Dock）图标自动唤回主窗口
            #[cfg(target_os = "macos")]
            RunEvent::Reopen {
                has_visible_windows,
                ..
            } => {
                if !has_visible_windows {
                    show_main_window(app_handle);
                }
            }
            _ => {}
        }
        #[cfg(not(desktop))]
        let _ = (app_handle, event);
    });
}
