#!/usr/bin/env node
/**
 * 将移动端 VPN 原生代码注入 `tauri android init` 生成的工程。
 *
 * gen/android 由 CLI 在 CI/本地现生成（不入库），因此所有定制必须
 * 在 init 之后经本脚本幂等注入：
 *   1. 拷贝 mobile-src/android（PrismVpnBridge / PrismVpnService）
 *   2. MainActivity.kt 增加 PrismVpnBridge.attach(this)
 *   3. AndroidManifest.xml 增加 BIND_VPN_SERVICE/前台服务权限与 VPN Service
 *   4. build.gradle.kts 关闭 Release R8 压缩混淆（APK-3 任务1）：
 *      isMinifyEnabled / isShrinkResources / optimization.enable → false
 *   5. proguard-rules.pro 以无 BOM 纯 UTF-8 整体重写（APK-3 任务1）
 */
const fs = require('fs')
const path = require('path')

const ROOT = path.resolve(__dirname, '..')
const GEN = path.join(ROOT, 'src-tauri', 'gen', 'android')
const SRC = path.join(ROOT, 'src-tauri', 'mobile-src', 'android')

if (!fs.existsSync(GEN)) {
  console.error(`[inject-android-vpn] ${GEN} 不存在，请先执行 npx tauri android init`)
  process.exit(1)
}

function copyDir(from, to) {
  fs.mkdirSync(to, { recursive: true })
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const s = path.join(from, entry.name)
    const d = path.join(to, entry.name)
    if (entry.isDirectory()) copyDir(s, d)
    else fs.copyFileSync(s, d)
  }
}

// 1. 拷贝 Kotlin 源
copyDir(SRC, GEN)
console.log('[inject-android-vpn] copied mobile-src/android -> gen/android')

// 2. MainActivity 注入 attach
// （APK-3：不再注入 @Keep——Release 已关闭 R8，混淆裁剪不存在；
//   且 @Keep 需要 androidx.annotation 依赖，缺失时直接编译失败）
function patchMainActivity() {
  const rel = path.join('app', 'src', 'main', 'java', 'com', 'prism', 'proxy', 'MainActivity.kt')
  const file = path.join(GEN, rel)
  if (!fs.existsSync(file)) {
    console.error(`[inject-android-vpn] MainActivity 未找到：${rel}`)
    process.exit(1)
  }
  let text = fs.readFileSync(file, 'utf8')
  let touched = false
  // 铁律：Android 强制全透明 Edge-to-Edge 系统栏（消除浅色系统下 90% 不透明白色导航遮罩条）
  if (/\benableEdgeToEdge\(\s*\)/.test(text)) {
    if (!text.includes('import android.graphics.Color')) {
      text = text.replace(/^(package\s+[^\r\n]+)/m, '$1\nimport android.graphics.Color')
    }
    if (!text.includes('import androidx.activity.SystemBarStyle')) {
      text = text.replace(/^(package\s+[^\r\n]+)/m, '$1\nimport androidx.activity.SystemBarStyle')
    }
    text = text.replace(
      /\benableEdgeToEdge\(\s*\)/,
      'enableEdgeToEdge(\n      statusBarStyle = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT),\n      navigationBarStyle = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT),\n    )',
    )
    touched = true
  }
  if (!text.includes('PrismVpnBridge.attach')) {
    const initBlock = '    init { PrismVpnBridge.attach(this) }'
    const brace = text.indexOf('{')
    if (brace >= 0) {
      text = text.slice(0, brace + 1) + '\n' + initBlock + text.slice(brace + 1)
    } else {
      // class MainActivity : TauriActivity() —— 无类体
      text = text.replace(/(class\s+MainActivity[^\n]*)/, `$1 {\n${initBlock}\n}`)
    }
    touched = true
  }
  if (!text.includes('PrismVpnBridge.onActivityCreated')) {
    if (/super\.onCreate\([^\n]*\)/.test(text)) {
      text = text.replace(
        /(super\.onCreate\([^\n]*\))/,
        '$1\n    PrismVpnBridge.onActivityCreated(this)',
      )
      touched = true
    } else {
      const onCreateBlock =
        '    override fun onCreate(savedInstanceState: android.os.Bundle?) {\n' +
        '        super.onCreate(savedInstanceState)\n' +
        '        PrismVpnBridge.onActivityCreated(this)\n' +
        '    }'
      const lastBrace = text.lastIndexOf('}')
      if (lastBrace >= 0) {
        text = text.slice(0, lastBrace) + '\n' + onCreateBlock + '\n' + text.slice(lastBrace)
        touched = true
      }
    }
  }
  if (!text.includes('PrismVpnBridge.handleNewIntent')) {
    const newIntentOverride =
      '    override fun onNewIntent(intent: android.content.Intent) {\n' +
      '        super.onNewIntent(intent)\n' +
      '        setIntent(intent)\n' +
      '        PrismVpnBridge.handleNewIntent(intent)\n' +
      '    }'
    const lastBrace = text.lastIndexOf('}')
    if (lastBrace >= 0) {
      text = text.slice(0, lastBrace) + '\n' + newIntentOverride + '\n' + text.slice(lastBrace)
      touched = true
    }
  }
  if (touched) {
    fs.writeFileSync(file, text)
    console.log('[inject-android-vpn] MainActivity patched')
  } else {
    console.log('[inject-android-vpn] MainActivity already patched')
  }
}
patchMainActivity()

// 3. AndroidManifest 注入权限、硬件特性、包可见性查询与 VPN Service
// 全量权限清单（幂等注入，CI 每次执行 tauri android init 后重新生成工程）：
//   - INTERNET / ACCESS_NETWORK_STATE / ACCESS_WIFI_STATE / CHANGE_NETWORK_STATE：网络、Go Lan 局域网检测与底层切换
//   - CAMERA + hardware.camera(required=false) + autofocus(required=false)：移动端扫码导入订阅/节点二维码
//   - POST_NOTIFICATIONS：Android 13+ (API 33+) 前台 VPN 状态栏通知与系统提示权限
//   - FOREGROUND_SERVICE / SYSTEM_EXEMPTED / SPECIAL_USE：VPN 前台保活服务（兼容 Android 14+ 与国产定制 ROM）
//   - WAKE_LOCK：隧道与 Go Lan 心跳短时唤醒保活
//   - <queries>：Android 11+ (API 30+) 包可见性（外部浏览器打开官网下载页、系统拍照/文件选择）
function patchManifest() {
  const file = path.join(GEN, 'app', 'src', 'main', 'AndroidManifest.xml')
  let text = fs.readFileSync(file, 'utf8')
  if (!text.includes('</application>') || !text.includes('</manifest>')) {
    console.error('[inject-android-vpn] AndroidManifest 结构异常')
    process.exit(1)
  }

  let changed = false

  if (!text.includes('PrismVpnService')) {
    const service = `
        <service
            android:name=".PrismVpnService"
            android:exported="false"
            android:foregroundServiceType="systemExempted"
            android:permission="android.permission.BIND_VPN_SERVICE">
            <intent-filter>
                <action android:name="android.net.VpnService"/>
            </intent-filter>
        </service>`
    text = text.replace('</application>', `${service}\n        </application>`)
    changed = true
    console.log('[inject-android-vpn] PrismVpnService injected')
  }

  // Android 通知栏快速设置磁贴（Quick Settings Tile）
  if (!text.includes('PrismQuickTileService')) {
    const tileService = `
        <service
            android:name=".PrismQuickTileService"
            android:exported="true"
            android:icon="@mipmap/ic_launcher_foreground"
            android:label="Prism"
            android:permission="android.permission.BIND_QUICK_SETTINGS_TILE">
            <intent-filter>
                <action android:name="android.service.quicksettings.action.QS_TILE" />
            </intent-filter>
            <meta-data
                android:name="android.service.quicksettings.ACTIVE_TILE"
                android:value="true" />
        </service>`
    text = text.replace('</application>', `${tileService}\n        </application>`)
    changed = true
    console.log('[inject-android-vpn] PrismQuickTileService injected')
  }

  // prism:// 深度链接 Intent Filter（快捷方式 / 外部自动化一键启停与切模式）
  if (!text.includes('android:scheme="prism"')) {
    const deepLink = `
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="prism" />
            </intent-filter>`
    const mainActClose = /(<activity\b[^>]*android:name="[^"]*MainActivity"[^>]*>[\s\S]*?)(<\/activity>)/m
    if (mainActClose.test(text)) {
      text = text.replace(mainActClose, `$1${deepLink}\n        $2`)
      changed = true
      console.log('[inject-android-vpn] prism:// deep link intent-filter injected')
    }
  }

  // 软键盘弹出采用 adjustResize，收起后不残留底部空白带
  const mainActTag = /<activity\b[^>]*android:name="[^"]*MainActivity"[^>]*>/m
  const mainActMatch = text.match(mainActTag)
  if (mainActMatch && !mainActMatch[0].includes('android:windowSoftInputMode')) {
    const updatedTag = mainActMatch[0].replace(/>$/, '\n            android:windowSoftInputMode="adjustResize">')
    text = text.replace(mainActMatch[0], updatedTag)
    changed = true
    console.log('[inject-android-vpn] MainActivity windowSoftInputMode=adjustResize injected')
  }

  const requiredPermissions = [
    'android.permission.INTERNET',
    'android.permission.ACCESS_NETWORK_STATE',
    'android.permission.ACCESS_WIFI_STATE',
    'android.permission.CHANGE_NETWORK_STATE',
    'android.permission.CAMERA',
    'android.permission.POST_NOTIFICATIONS',
    'android.permission.FOREGROUND_SERVICE',
    'android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED',
    'android.permission.FOREGROUND_SERVICE_SPECIAL_USE',
    'android.permission.WAKE_LOCK',
  ]
  const missingPerms = requiredPermissions.filter(
    (perm) => !text.includes(`android:name="${perm}"`),
  )
  if (missingPerms.length > 0) {
    const block = missingPerms
      .map((perm) => `    <uses-permission android:name="${perm}" />`)
      .join('\n')
    text = text.replace('</manifest>', `${block}\n</manifest>`)
    changed = true
    console.log(`[inject-android-vpn] permissions added: ${missingPerms.join(', ')}`)
  }

  // 相机硬件标记为非必需（android:required="false"），避免平板/无摄像头设备被应用商店过滤
  const optionalFeatures = [
    'android.hardware.camera',
    'android.hardware.camera.autofocus',
  ]
  const missingFeatures = optionalFeatures.filter(
    (feat) => !text.includes(`android:name="${feat}"`),
  )
  if (missingFeatures.length > 0) {
    const block = missingFeatures
      .map((feat) => `    <uses-feature android:name="${feat}" android:required="false" />`)
      .join('\n')
    text = text.replace('</manifest>', `${block}\n</manifest>`)
    changed = true
    console.log(`[inject-android-vpn] features added: ${missingFeatures.join(', ')}`)
  }

  // Android 11+ (API 30+) 包可见性：允许查询 HTTPS/HTTP 浏览器与系统相机 Intent
  if (!text.includes('<queries>')) {
    const queries = `    <queries>
        <intent>
            <action android:name="android.intent.action.VIEW" />
            <category android:name="android.intent.category.BROWSABLE" />
            <data android:scheme="https" />
        </intent>
        <intent>
            <action android:name="android.intent.action.VIEW" />
            <category android:name="android.intent.category.BROWSABLE" />
            <data android:scheme="http" />
        </intent>
        <intent>
            <action android:name="android.media.action.IMAGE_CAPTURE" />
        </intent>
    </queries>`
    text = text.replace('</manifest>', `${queries}\n</manifest>`)
    changed = true
    console.log('[inject-android-vpn] <queries> package visibility block added')
  } else if (!text.includes('android:scheme="http"')) {
    text = text.replace(
      '</queries>',
      `        <intent>\n            <action android:name="android.intent.action.VIEW" />\n            <category android:name="android.intent.category.BROWSABLE" />\n            <data android:scheme="http" />\n        </intent>\n    </queries>`,
    )
    changed = true
    console.log('[inject-android-vpn] <queries> http browser intent added')
  }

  // 禁止 adb backup 导出应用私有目录（防止 license.dat / device.json 被离线提取）
  if (!text.includes('android:allowBackup=')) {
    text = text.replace(/<application\b/, '<application android:allowBackup="false"')
    changed = true
    console.log('[inject-android-vpn] android:allowBackup="false" enforced')
  } else if (/android:allowBackup\s*=\s*"true"/.test(text)) {
    text = text.replace(/android:allowBackup\s*=\s*"true"/, 'android:allowBackup="false"')
    changed = true
    console.log('[inject-android-vpn] android:allowBackup switched to false')
  }

  if (changed) {
    fs.writeFileSync(file, text)
    console.log('[inject-android-vpn] AndroidManifest patched')
  } else {
    console.log('[inject-android-vpn] AndroidManifest already up to date')
  }
}
patchManifest()

// 3.1 强制竖屏（IPA-3 任务1）
//
// Tauri 生成的 MainActivity 默认不限制方向，随设备传感器旋转；移动端布局
// 只适配竖屏，转横屏会挤压卡片与底部导航。给 activity 加
// android:screenOrientation="portrait" 即可由系统层面锁死（无需改 Kotlin）。
// 幂等：已存在 portrait 时不动；存在其他方向值时改写为 portrait。
function patchManifestOrientation() {
  const file = path.join(GEN, 'app', 'src', 'main', 'AndroidManifest.xml')
  let text = fs.readFileSync(file, 'utf8')
  const re = /<activity\b[^>]*android:name="[^"]*MainActivity"[^>]*>/m
  const m = text.match(re)
  if (!m) {
    console.warn('[inject-android-vpn] MainActivity activity 未找到，跳过竖屏锁定')
    return
  }
  const tag = m[0]
  if (/android:screenOrientation\s*=\s*"portrait"/.test(tag)) {
    console.log('[inject-android-vpn] Android orientation already portrait')
    return
  }
  // 先删掉可能存在的旧方向值，再在标签尾插入 portrait
  let next = tag.replace(/\s*android:screenOrientation\s*=\s*"[^"]*"/, '')
  next = next.replace(/\/?>$/, (end) => ` android:screenOrientation="portrait"${end}`)
  text = text.replace(tag, next)
  fs.writeFileSync(file, text)
  console.log('[inject-android-vpn] Android orientation locked to portrait')
}
patchManifestOrientation()

// 4. 关闭 Release 构建的 R8 压缩混淆（APK-3 任务1）
//
// 根因：R8 在 :app:minifyUniversalReleaseWithR8 阶段即可能因 proguard 配置
// 编码问题（PowerShell 写入的 UTF-8 BOM）或严格检查直接编译失败；即便构建
// 通过，R8 也会把仅由 Rust 经 JNI 反射调用的 Kotlin 方法（ensurePermission /
// startServiceAndWait / openTun / protectSocket）当成无用代码裁剪或改名，
// 真机首次启动即抛 NoSuchMethodError（"call ensurePermission: Java exception
// was thrown"）。彻底根治：关闭 minify/shrinkResources，直接跳过 R8 任务。
// 幂等：重复执行结果不变。
function patchBuildGradle() {
  const file = path.join(GEN, 'app', 'build.gradle.kts')
  if (!fs.existsSync(file)) {
    console.error('[inject-android-vpn] build.gradle.kts 未找到')
    process.exit(1)
  }
  let text = fs.readFileSync(file, 'utf8')
  const before = text
  // 经典 DSL（AGP ≤ 8 模板）与 AGP 9 的 optimization DSL 两种写法都覆盖
  text = text
    .replace(/isMinifyEnabled\s*=\s*true/g, 'isMinifyEnabled = false')
    .replace(/isShrinkResources\s*=\s*true/g, 'isShrinkResources = false')
    .replace(
      /(optimization\s*\{[^}]*?)enable\s*=\s*true/g,
      '$1enable = false',
    )
  if (text !== before) {
    fs.writeFileSync(file, text)
    console.log('[inject-android-vpn] build.gradle.kts: R8 minify/shrink disabled')
  } else {
    console.log('[inject-android-vpn] build.gradle.kts: R8 already disabled')
  }
}
patchBuildGradle()

// 5. proguard-rules.pro 以无 BOM 纯 UTF-8 整体重写（APK-3 任务1）
//
// R8 已关闭，本文件实际不再参与构建；保留一份简洁规则仅作防御（若未来
// 重新开启混淆时 JNI 入口仍受保护）。严禁 PowerShell Set-Content 写入
// （PS 5.1 默认带 0xEF 0xBB 0xBF BOM 头，R8/Gradle 解析器直接报错）——
// Node fs.writeFileSync 默认输出无 BOM 的 UTF-8。
function patchProguard() {
  const file = path.join(GEN, 'app', 'proguard-rules.pro')
  const rules = `-dontwarn **
-dontoptimize
-dontobfuscate
-keep class com.prism.proxy.** { *; }
-keep class app.tauri.** { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}
`
  fs.writeFileSync(file, rules, 'utf8')
  // 校验首字节不是 BOM（防御性自检，失败即中断注入）
  const first = fs.readFileSync(file)[0]
  if (first === 0xef) {
    console.error('[inject-android-vpn] proguard-rules.pro 检测到 BOM 头，写入失败')
    process.exit(1)
  }
  console.log('[inject-android-vpn] proguard-rules.pro rewritten (no BOM)')
}
patchProguard()

// 6. settings.gradle 安全加载 tauri.settings.gradle（APP-4 任务1）
//
// 根因：tauri android init 模板里 settings.gradle 末尾硬编码
//   apply from: 'tauri.settings.gradle'
// 该文件由 tauri CLI 在 Gradle 配置阶段前生成。任何先于它出现的 Gradle
// 调用（IDE 打开工程、CI 检查 gradle 文件、tauri CLI 时序边界）都会在
// settings 评估期直接失败：
//   Could not read script '.../tauri.settings.gradle' as it does not exist
// 改为容错加载：文件存在才 apply，缺失时仅警告不中断；并顺手补一个空
// tauri.settings.gradle 兜底（幂等，重复执行结果不变）。
function patchSettingsGradle() {
  const file = path.join(GEN, 'settings.gradle')
  if (!fs.existsSync(file)) {
    console.error('[inject-android-vpn] settings.gradle 未找到')
    process.exit(1)
  }
  let text = fs.readFileSync(file, 'utf8')
  const safe = [
    "// APP-4 任务1：tauri.settings.gradle 由 tauri CLI 生成，可能晚于首次\n" +
      "// Gradle 配置。存在才加载，避免 settings 评估期 'as it does not exist' 失败。",
    "def tauriSettings = new File(rootDir, 'tauri.settings.gradle')",
    "if (tauriSettings.exists()) {",
    "    apply from: tauriSettings",
    "} else {",
    "    logger.warn('[prism] tauri.settings.gradle not found yet, skipped (tauri CLI will generate it)')",
    "}",
    '',
  ].join('\n')
  if (!text.includes('tauri.settings.gradle not found yet')) {
    text =
      text.replace(/apply from: ['"]tauri\.settings\.gradle['"]\s*\n?/, '') + safe
    fs.writeFileSync(file, text, 'utf8')
    console.log('[inject-android-vpn] settings.gradle: tauri.settings.gradle safe-load patched')
  } else {
    console.log('[inject-android-vpn] settings.gradle: safe-load already patched')
  }
  // 兜底：确保空 tauri.settings.gradle 存在（tauri CLI 随后会覆盖为真实内容）
  const tsg = path.join(GEN, 'tauri.settings.gradle')
  if (!fs.existsSync(tsg)) {
    fs.writeFileSync(tsg, '// placeholder: generated by tauri CLI\n', 'utf8')
    console.log('[inject-android-vpn] tauri.settings.gradle placeholder created')
  }
}
patchSettingsGradle()

// 7. 注入日夜 Edge-to-Edge 主题（冷启动零白闪、状态栏/导航栏全透明、刘海区 shortEdges 铺满）
function patchEdgeToEdgeThemes() {
  const resDir = path.join(GEN, 'app', 'src', 'main', 'res')
  const lightFile = path.join(resDir, 'values', 'themes.xml')
  const nightDir = path.join(resDir, 'values-night')
  const nightFile = path.join(nightDir, 'themes.xml')
  let styleName = 'Theme.prism_proxy'
  if (fs.existsSync(lightFile)) {
    const m = fs.readFileSync(lightFile, 'utf8').match(/<style\s+name="([^"]+)"/)
    if (m && m[1]) styleName = m[1]
  }
  const makeTheme = (bgHex, lightBars) => `<resources xmlns:tools="http://schemas.android.com/tools">
    <style name="${styleName}" parent="Theme.Material3.DayNight.NoActionBar">
        <item name="android:windowBackground">${bgHex}</item>
        <item name="android:statusBarColor">@android:color/transparent</item>
        <item name="android:navigationBarColor">@android:color/transparent</item>
        <item name="android:windowLightStatusBar" tools:targetApi="m">${lightBars}</item>
        <item name="android:windowLightNavigationBar" tools:targetApi="o_mr1">${lightBars}</item>
        <item name="android:windowLayoutInDisplayCutoutMode" tools:targetApi="p">shortEdges</item>
        <item name="android:enforceStatusBarContrast" tools:targetApi="q">false</item>
        <item name="android:enforceNavigationBarContrast" tools:targetApi="q">false</item>
    </style>
</resources>
`
  fs.mkdirSync(path.join(resDir, 'values'), { recursive: true })
  fs.mkdirSync(nightDir, { recursive: true })
  fs.writeFileSync(lightFile, makeTheme('#F2F2F7', 'true'), 'utf8')
  fs.writeFileSync(nightFile, makeTheme('#000000', 'false'), 'utf8')
  console.log(`[inject-android-vpn] edge-to-edge themes.xml patched (${styleName})`)
}
patchEdgeToEdgeThemes()

console.log('[inject-android-vpn] done')
