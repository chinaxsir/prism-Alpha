package com.prism.proxy

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ShortcutInfo
import android.content.pm.ShortcutManager
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.drawable.Icon
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Looper
import android.provider.Settings
import android.service.quicksettings.TileService
import android.util.Log
import android.view.View
import android.view.ViewGroup
import android.webkit.WebView
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

// Prism VPN 桥：Rust（JNI）唯一入口。
//
// 生命周期顺序（Rust 侧保证）：
//   ensurePermission() → startServiceAndWait() → [libbox openTun/protect] → stopService()
//
// Release 构建已关闭 R8 压缩混淆（isMinifyEnabled=false），JNI 反射调用的
// 方法不会被裁剪/改名，无需 @Keep 注解（避免引入 androidx.annotation 依赖）
object PrismVpnBridge {
    private const val TAG = "PrismVpn"
    /// 已处理的安装指纹（APP-5 任务2）
    private const val PREF_UPGRADE_FP = "prism_android_install_fingerprint"
    private const val PREF_QUICK_STATE = "prism_quick_state"
    const val ACTION_QUICK_TRIGGER = "com.prism.proxy.QUICK_TRIGGER"
    const val EXTRA_QUICK_ACTION = "prism_quick_action"

    data class QuickStateSnapshot(
        val running: Boolean,
        val outboundMode: String,
        val nodeName: String,
    )

    @Volatile
    private var nativeReady = false

    @Volatile
    private var activity: ComponentActivity? = null
    private var consentLauncher: ActivityResultLauncher<Intent>? = null
    @Volatile
    private var consentInFlight = false
    @Volatile
    private var consentLatch: CountDownLatch? = null
    @Volatile
    private var consentGranted = false

    @Volatile
    private var service: PrismVpnService? = null
    @Volatile
    private var ready = CountDownLatch(1)

    @JvmStatic
    external fun nativeVpnRevoked()

    @JvmStatic
    external fun nativeQuickAction(action: String)

    // Rust 侧初始化入口：在「携带应用 ClassLoader 的主线程」里解析
    // com/prism/proxy/PrismVpnBridge 并缓存为 JNI GlobalRef。
    // 由 attach() 调用，彻底规避 Rust 后台线程 FindClass 走系统 ClassLoader
    // 导致的 ClassNotFoundException。
    @JvmStatic
    external fun initNative()

    // 由 MainActivity 的 init 块调用（必须早于 Activity STARTED，
    // 因为 registerForActivityResult 要求注册在启动之前）
    @JvmStatic
    fun attach(activity: ComponentActivity) {
        this.activity = activity

        // APP-5 任务2：覆盖升级检测（必须在任何 VPN 服务交互前执行）。
        // 升级会杀掉旧进程，系统侧残留的前台服务/TUN fd/静态引用全部失效，
        // 不做清理会出现「设置里显示 VPN 已连接但实际无内核」的假连接状态。
        handleUpgradeIfNeeded(activity)

        // 主线程主动触发 Rust 初始化：先确保 so 已加载，再回调 initNative()
        try {
            System.loadLibrary("prism_proxy_lib")
            initNative()
            nativeReady = true
        } catch (t: Throwable) {
            Log.e(TAG, "load native lib / initNative failed", t)
        }

        try {
            this.consentLauncher = activity.registerForActivityResult(
                ActivityResultContracts.StartActivityForResult()
            ) { result ->
                consentGranted = (result.resultCode == Activity.RESULT_OK)
                consentInFlight = false
                consentLatch?.countDown()
                Log.i(TAG, "vpn consent result=${result.resultCode}, granted=$consentGranted")
            }
        } catch (t: Throwable) {
            Log.e(TAG, "registerForActivityResult failed", t)
        }
    }

    @Volatile
    private var lastSafeTopDp = -1
    @Volatile
    private var lastSafeBottomDp = -1

    // 由 MainActivity.onCreate（super.onCreate 之后）调用：此时 Context 与 Intent 均已就绪，
    // 配置全面屏透明 Edge-to-Edge 系统栏、注入旧版 WebView 安全区 CSS 变量兜底，
    // 并注册桌面动态快捷方式及处理冷启动携带的磁贴/深度链接动作。
    @JvmStatic
    fun onActivityCreated(activity: ComponentActivity) {
        this.activity = activity
        val nightMask = activity.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
        applyEdgeToEdgeWindow(activity, nightMask == Configuration.UI_MODE_NIGHT_YES)
        installSafeAreaInsetsBridge(activity)
        registerDynamicShortcuts(activity)
        handleNewIntent(activity.intent)
    }

    // 供 Rust sync_mobile_chrome 经 JNI 在主题解析/切换后实时更新系统栏底色与图标明暗
    @JvmStatic
    fun applySystemBars(isDark: Boolean) {
        val act = this.activity ?: return
        act.runOnUiThread {
            applyEdgeToEdgeWindow(act, isDark)
            pushSafeAreaVars(act)
        }
    }

    private fun applyEdgeToEdgeWindow(act: ComponentActivity, isDark: Boolean) {
        try {
            val window = act.window ?: return
            WindowCompat.setDecorFitsSystemWindows(window, false)
            val bgColor = if (isDark) Color.BLACK else Color.rgb(242, 242, 247)
            window.decorView.setBackgroundColor(bgColor)
            @Suppress("DEPRECATION")
            window.statusBarColor = Color.TRANSPARENT
            @Suppress("DEPRECATION")
            window.navigationBarColor = Color.TRANSPARENT
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                window.isStatusBarContrastEnforced = false
                window.isNavigationBarContrastEnforced = false
            }
            val controller = WindowInsetsControllerCompat(window, window.decorView)
            controller.isAppearanceLightStatusBars = !isDark
            controller.isAppearanceLightNavigationBars = !isDark
        } catch (t: Throwable) {
            Log.w(TAG, "applyEdgeToEdgeWindow failed", t)
        }
    }

    private fun installSafeAreaInsetsBridge(act: ComponentActivity) {
        try {
            val decor = act.window?.decorView ?: return
            ViewCompat.setOnApplyWindowInsetsListener(decor) { _, insets ->
                val bars = insets.getInsets(
                    WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
                )
                val density = act.resources.displayMetrics.density.coerceAtLeast(1f)
                val topDp = (bars.top / density + 0.5f).toInt().coerceAtLeast(0)
                val bottomDp = (bars.bottom / density + 0.5f).toInt().coerceAtLeast(0)
                if (topDp != lastSafeTopDp || bottomDp != lastSafeBottomDp) {
                    lastSafeTopDp = topDp
                    lastSafeBottomDp = bottomDp
                    pushSafeAreaVars(act)
                }
                insets
            }
            ViewCompat.requestApplyInsets(decor)
        } catch (t: Throwable) {
            Log.w(TAG, "installSafeAreaInsetsBridge failed", t)
        }
    }

    private fun pushSafeAreaVars(act: ComponentActivity) {
        if (lastSafeTopDp < 0 && lastSafeBottomDp < 0) return
        val top = lastSafeTopDp.coerceAtLeast(0)
        val bottom = lastSafeBottomDp.coerceAtLeast(0)
        val webView = findWebView(act.window?.decorView) ?: return
        val js = "document.documentElement.style.setProperty('--prism-safe-top','${top}px');" +
            "document.documentElement.style.setProperty('--prism-safe-bottom','${bottom}px');"
        webView.evaluateJavascript(js, null)
    }

    private fun findWebView(root: View?): WebView? {
        if (root == null) return null
        if (root is WebView) return root
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                val found = findWebView(root.getChildAt(i))
                if (found != null) return found
            }
        }
        return null
    }

    // 系统 VPN 授权检查：
    //   true  —— 已授权（或弹窗后用户点击“确定”完成授权）
    //   false —— 用户拒绝授权或当前无法拉起弹窗
    @JvmStatic
    fun ensurePermission(): Boolean {
        return try {
            val act = this.activity ?: return false
            val intent = VpnService.prepare(act) ?: return true

            // 若已在主线程，不能阻塞等待，直接拉起弹窗并返回 false
            if (Looper.myLooper() == Looper.getMainLooper()) {
                if (!consentInFlight) {
                    consentInFlight = true
                    try {
                        consentLauncher?.launch(intent)
                    } catch (t: Throwable) {
                        Log.e(TAG, "launch consent on main thread failed", t)
                        consentInFlight = false
                    }
                }
                return false
            }

            // 在 Rust 工作线程中：切到主线程拉起系统 VPN 授权弹窗，并阻塞等待用户点击结果
            val latch = if (consentInFlight && consentLatch != null) {
                consentLatch!!
            } else {
                CountDownLatch(1).also {
                    consentLatch = it
                    consentGranted = false
                    consentInFlight = true
                    act.runOnUiThread {
                        try {
                            val launcher = consentLauncher
                            if (launcher != null) {
                                launcher.launch(intent)
                            } else {
                                @Suppress("DEPRECATION")
                                act.startActivityForResult(intent, 0x5052)
                                consentInFlight = false
                                it.countDown()
                            }
                        } catch (t: Throwable) {
                            Log.e(TAG, "launch consent failed", t)
                            consentInFlight = false
                            it.countDown()
                        }
                    }
                }
            }

            latch.await(60, TimeUnit.SECONDS)
            consentGranted || VpnService.prepare(act) == null
        } catch (t: Throwable) {
            Log.e(TAG, "ensurePermission error", t)
            consentInFlight = false
            false
        }
    }

    // 启动前台 VPN 服务并阻塞等待其就绪（Go 索要 TUN fd 前服务必须已前台化）
    @JvmStatic
    fun startServiceAndWait(): Boolean {
        return try {
            val act = this.activity ?: return false
            ready = CountDownLatch(1)
            service = null
            val intent = Intent().apply {
                component = ComponentName(act, PrismVpnService::class.java)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                act.applicationContext.startForegroundService(intent)
            } else {
                act.applicationContext.startService(intent)
            }
            ready.await(8, TimeUnit.SECONDS)
            service != null
        } catch (t: Throwable) {
            Log.e(TAG, "start vpn service failed", t)
            false
        }
    }

    fun onServiceReady(service: PrismVpnService) {
        this.service = service
        ready.countDown()
    }

    // APP-5 任务2：覆盖升级检测。
    // 指纹 = versionCode|lastUpdateTime：版本号相同但被重装/重签时
    // lastUpdateTime 也会变化，比单纯 versionCode 更可靠。
    private fun installFingerprint(activity: Activity): String {
        return try {
            val pm = activity.packageManager
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(activity.packageName, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(activity.packageName, 0)
            }
            "${info.longVersionCode}|${info.lastUpdateTime}"
        } catch (t: Throwable) {
            Log.w(TAG, "read install fingerprint failed", t)
            ""
        }
    }

    private fun handleUpgradeIfNeeded(activity: Activity) {
        val fingerprint = installFingerprint(activity)
        if (fingerprint.isEmpty()) return
        val prefs = activity.getSharedPreferences("prism_state", Context.MODE_PRIVATE)
        val last = prefs.getString(PREF_UPGRADE_FP, null)
        if (last == fingerprint) return
        prefs.edit().putString(PREF_UPGRADE_FP, fingerprint).apply()
        Log.i(TAG, "检测到覆盖安装 $last -> $fingerprint，清理陈旧 VPN 状态")
        // 旧服务的 TUN fd 与前台通知随旧进程销毁已失效，这里只清引用并
        // 尽力停掉可能残留的服务，避免下次启动复用无效 fd
        try {
            stopService()
        } catch (t: Throwable) {
            Log.w(TAG, "cleanup stale vpn service failed", t)
        }
    }

    // 停止并销毁前台 VPN 服务
    @JvmStatic
    fun stopService() {
        val act = this.activity
        try {
            service?.shutdown()
        } catch (t: Throwable) {
            Log.w(TAG, "service shutdown error", t)
        }
        if (act != null) {
            val intent = Intent().apply {
                component = ComponentName(act, PrismVpnService::class.java)
            }
            try {
                act.applicationContext.stopService(intent)
            } catch (_: Throwable) {
            }
        }
        service = null
    }

    @JvmStatic
    fun openTun(optionsJson: String): Int {
        val svc = this.service ?: run {
            Log.e(TAG, "openTun: service not ready")
            return -1
        }
        return try {
            svc.openTun(optionsJson)
        } catch (t: Throwable) {
            Log.e(TAG, "openTun failed", t)
            -1
        }
    }

    @JvmStatic
    fun protectSocket(fd: Int): Boolean {
        val svc = this.service ?: return false
        return try {
            svc.protect(fd)
        } catch (t: Throwable) {
            Log.e(TAG, "protect($fd) failed", t)
            false
        }
    }

    // 稳定设备标识种子（api-license-activate.md §4.3）：
    // Settings.Secure.ANDROID_ID（Android 8+ 绑定应用签名，同签名重装不变）
    // 与 SharedPreferences 互备；返回给 Rust 本地 SHA-256 哈希，绝不直接上报原始值。
    @JvmStatic
    fun getStableDeviceSeed(): String {
        return try {
            val ctx = this.activity?.applicationContext ?: this.service?.applicationContext ?: return ""
            val prefs = ctx.getSharedPreferences("prism_state", Context.MODE_PRIVATE)
            val cached = prefs.getString("prism_stable_device_seed", null)?.trim()
            if (!cached.isNullOrEmpty()) {
                return cached
            }
            val androidId = Settings.Secure.getString(
                ctx.contentResolver,
                Settings.Secure.ANDROID_ID
            )?.trim()
            if (!androidId.isNullOrEmpty() && androidId != "9774d56d682e549c") {
                prefs.edit().putString("prism_stable_device_seed", androidId).apply()
                return androidId
            }
            ""
        } catch (t: Throwable) {
            Log.w(TAG, "getStableDeviceSeed failed", t)
            ""
        }
    }

    // 原生打开外部网页/频道链接（设置页「关于与支持」、下载更新、提交工单等）：
    // 普通 Android 应用受 SELinux 策略限制严禁执行 `am start`，必须通过
    // Activity/Context 发起标准 ACTION_VIEW Intent 交由系统浏览器或对应 App 打开。
    @JvmStatic
    fun openExternalUrl(url: String): Boolean {
        val trimmed = url.trim()
        if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
            return false
        }
        val uri = try {
            Uri.parse(trimmed)
        } catch (t: Throwable) {
            Log.w(TAG, "openExternalUrl invalid uri: $trimmed", t)
            return false
        }
        val ctx: Context = this.activity ?: this.service?.applicationContext ?: return false
        val browsable = Intent(Intent.ACTION_VIEW, uri).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        try {
            ctx.startActivity(browsable)
            return true
        } catch (_: ActivityNotFoundException) {
            // 部分定制 ROM 浏览器或深度链接处理组件未声明 CATEGORY_BROWSABLE，去掉分类再试一次
            val fallback = Intent(Intent.ACTION_VIEW, uri).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            return try {
                ctx.startActivity(fallback)
                true
            } catch (t: Throwable) {
                Log.e(TAG, "openExternalUrl fallback failed: $trimmed", t)
                false
            }
        } catch (t: Throwable) {
            Log.e(TAG, "openExternalUrl failed: $trimmed", t)
            return false
        }
    }

    // ==================== 快捷磁贴与桌面长按快捷方式 ====================

    fun readQuickState(ctx: Context): QuickStateSnapshot {
        val prefs = ctx.applicationContext.getSharedPreferences(PREF_QUICK_STATE, Context.MODE_PRIVATE)
        return QuickStateSnapshot(
            running = prefs.getBoolean("running", false),
            outboundMode = prefs.getString("outboundMode", "rule") ?: "rule",
            nodeName = prefs.getString("nodeName", "") ?: "",
        )
    }

    fun saveQuickStateLocal(ctx: Context, running: Boolean, outboundMode: String, nodeName: String) {
        ctx.applicationContext
            .getSharedPreferences(PREF_QUICK_STATE, Context.MODE_PRIVATE)
            .edit()
            .putBoolean("running", running)
            .putString("outboundMode", outboundMode)
            .putString("nodeName", nodeName)
            .apply()
    }

    @JvmStatic
    fun syncQuickTileState(running: Boolean, outboundMode: String, nodeName: String) {
        val ctx = this.activity?.applicationContext ?: this.service?.applicationContext ?: return
        saveQuickStateLocal(ctx, running, outboundMode, nodeName)
        try {
            TileService.requestListeningState(
                ctx,
                ComponentName(ctx, PrismQuickTileService::class.java),
            )
        } catch (t: Throwable) {
            Log.w(TAG, "requestListeningState failed", t)
        }
    }

    fun tryDispatchQuickActionDirectly(ctx: Context, action: String): Boolean {
        if (!nativeReady) return false
        if ((action == "start" || action == "toggle") && !readQuickState(ctx).running) {
            if (VpnService.prepare(ctx) != null) {
                return false
            }
        }
        return try {
            nativeQuickAction(action)
            true
        } catch (t: Throwable) {
            Log.w(TAG, "nativeQuickAction($action) failed", t)
            false
        }
    }

    @JvmStatic
    fun handleNewIntent(intent: Intent?) {
        if (intent == null) return
        val extra = intent.getStringExtra(EXTRA_QUICK_ACTION)?.trim()
        val parsed = when {
            !extra.isNullOrEmpty() -> extra
            intent.data?.scheme.equals("prism", ignoreCase = true) -> {
                val host = intent.data?.host?.lowercase() ?: ""
                val seg = intent.data?.pathSegments?.firstOrNull()?.lowercase() ?: ""
                when {
                    host == "toggle" || host == "start" || host == "stop" -> host
                    host == "mode" && seg in listOf("rule", "global", "direct") -> "mode:$seg"
                    else -> ""
                }
            }
            else -> ""
        }
        if (parsed.isNotEmpty() && nativeReady) {
            try {
                nativeQuickAction(parsed)
            } catch (t: Throwable) {
                Log.w(TAG, "handleNewIntent nativeQuickAction($parsed) failed", t)
            }
        }
    }

    private fun registerDynamicShortcuts(ctx: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N_MR1) return
        try {
            val sm = ctx.getSystemService(ShortcutManager::class.java) ?: return
            val icon = Icon.createWithResource(ctx, R.mipmap.ic_launcher_foreground)
            fun make(id: String, shortLabel: String, action: String): ShortcutInfo {
                val intent = Intent(ctx, MainActivity::class.java).apply {
                    this.action = ACTION_QUICK_TRIGGER
                    putExtra(EXTRA_QUICK_ACTION, action)
                    addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                }
                return ShortcutInfo.Builder(ctx, id)
                    .setShortLabel(shortLabel)
                    .setLongLabel(shortLabel)
                    .setIcon(icon)
                    .setIntent(intent)
                    .build()
            }
            sm.dynamicShortcuts = listOf(
                make("prism_toggle", "切换连接", "toggle"),
                make("prism_mode_rule", "规则模式", "mode:rule"),
                make("prism_mode_global", "全局模式", "mode:global"),
                make("prism_mode_direct", "直连模式", "mode:direct"),
            )
        } catch (t: Throwable) {
            Log.w(TAG, "registerDynamicShortcuts failed", t)
        }
    }
}
