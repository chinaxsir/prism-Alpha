# Prism 商业化版本生命周期管控 — 阶段 2 服务端与管理后台落地包

> **适用仓库**：`askcn`（官网 + Hono API + 管理后台 SPA，部署于 `https://prism.sarl` / `/opt/prism` + `/var/www/prism`）  
> **目标平台**：`ios`、`android`、`macos`（`macos-arm64` / `macos-x64`），不含 Windows 桌面端；全平台统一走移动端风格下载引导（外部浏览器打开官方下载页/直链 + 复制链接 + 重新检查）。  
> **向后兼容**：老客户端（`<= v0.4.38`）继续消费 `allowed / reason / message / runtime / signed`；新客户端（本轮 APP 阶段 1 已落地）自动优先消费 `version_policy` 与签名扩展字段。

---

## 一、数据库迁移：`migrations/0032_version_lifecycle.sql`

扩展既有 `app_min_version_rules`（见 `0022_app_min_version.sql`），保持原列不变，新列均带安全默认值：

```sql
-- 0032: 商业化四级版本生命周期策略（ok / optional / warn / force）
-- 在 app_min_version_rules 基础上扩展：推荐版本、宽限期阈值与截止时间、优雅退场模式、买断主版本保护。

ALTER TABLE app_min_version_rules ADD COLUMN recommended_version TEXT NULL;
ALTER TABLE app_min_version_rules ADD COLUMN warn_below_version TEXT NULL;
ALTER TABLE app_min_version_rules ADD COLUMN deadline_at TEXT NULL;            -- ISO 8601 UTC，到期自动从 warn 升格为 force
ALTER TABLE app_min_version_rules ADD COLUMN enforce_mode TEXT NOT NULL DEFAULT 'graceful'; -- 'graceful' | 'immediate'
ALTER TABLE app_min_version_rules ADD COLUMN major_line INTEGER NULL;        -- 可选：限定生效主版本线，保护买断旧大版本用户
ALTER TABLE app_min_version_rules ADD COLUMN title TEXT NULL;                -- 可选：自定义升级弹窗标题
ALTER TABLE app_min_version_rules ADD COLUMN summary_en TEXT NULL;           -- 可选：英文摘要
```

---

## 二、客户端管控接口扩展：`worker/routes/appcontrol.ts`

### 1. `normalize(body)` 增加可选 `arch` 字段

```ts
const rawArch = typeof body?.arch === "string" ? body.arch.trim().toLowerCase() : "";
const arch = rawArch === "arm64" || rawArch === "x64" ? rawArch : null;
// 返回对象附带 arch，兼容老客户端未传时为 null
```

### 2. 进程内 60 秒缓存读取发布目录与更新日志（零额外 DB 压力）

复用现有 `/api/downloads` 与 `/api/changelog` 的 60s 内存缓存（后台写操作自动失效），按 `(channel, platform, arch)` 生成 `version_policy`：

```ts
export interface VersionPolicyDto {
  status: "ok" | "optional" | "warn" | "force";
  enforce_mode: "graceful" | "immediate";
  channel: "stable" | "alpha";
  current_version: string;
  latest_version: string | null;
  min_version: string | null;
  deadline_at: string | null;
  title: string | null;
  summary: string | null;
  summary_en: string | null;
  highlights: string[];
  highlights_en: string[];
  download_url: string;
  web_url: string;
  release_notes_url: string;
}

function downloadPlatformKey(platform: string, arch: string | null): string {
  if (platform === "macos") return arch === "x64" ? "macos-x64" : "macos-arm64";
  return platform; // ios / android
}

function splitHighlights(body: string | null | undefined): string[] {
  if (!body) return [];
  return body
    .split(/[；;\n]+/)
    .map((s) => s.trim().replace(/^([1-4][、.]|[-•*·])\s*/, "").replace(/[。.;；]+$/, "").trim())
    .filter((s) => s.length >= 2)
    .slice(0, 4);
}
```

### 3. 四级策略判定逻辑（嵌入 `evaluatePolicy`）

判定优先级严格保持不变：
1. `device_blocked` → `allowed: false`（立即阻断，不下发 `version_policy` 覆盖）
2. `user_blocked` → `allowed: false`（立即阻断）
3. **版本策略判定**：
   - 先查 `app_version_rules`（精确版本封禁）→ 若 `allowed=0`，`status = "force"`；
   - 再查 `app_min_version_rules`（按平台精确优先，`all` 兜底）：
     - **买断用户保护**：若 `runtime.plan === "team"` 且 `!runtime.alpha` 且 `runtime.included_major != null`，当规则 `min_version` 的主版本号 `> runtime.included_major` 且规则未限定匹配 `major_line === runtime.included_major` 时，**不按跨大版本强制封锁**（交由 `runtime.version_in_scope` 正常处理）；
     - 若 `compareVersions(appVersion, minRule.min_version) < 0` → `status = "force"`；
     - 否则若 `minRule.warn_below_version` 存在且 `compareVersions(appVersion, minRule.warn_below_version) < 0`：
       - 若 `minRule.deadline_at` 已过期（`Date.now() >= Date.parse(minRule.deadline_at)`）→ 自动升格 `status = "force"`；
       - 否则 → `status = "warn"`（`allowed: true`，不拦截、不断网）；
     - 否则若 `minRule.recommended_version`（或 `/api/downloads` 中对应通道平台最新版本 `latestVersion`）高于 `appVersion` → `status = "optional"`（`allowed: true`）；
     - 否则 → `status = "ok"`。
   - 若为 Alpha 内测 Key 且命中 `alpha_invites` 的 `min_app_version` / `max_app_version` 越界 → `status = "force"`, `channel = "alpha"`, `summary = v.note`。
4. **下载入口路由铁律**：
   - `channel === "alpha"`（含 `requires_alpha_invite === true`）：`download_url = "https://prism.sarl/alpha"`，`web_url = "https://prism.sarl/alpha"`（防止移动端 Safari 直接打开 `/download/prism-test/*` 无 Cookie 报 401）；
   - `channel === "stable"`：`download_url = "https://prism.sarl/download/prism-proxy/" + downloadPlatformKey(platform, arch)`，`web_url = "https://prism.sarl/downloads"`。
5. **与顶层 `allowed` 及 Ed25519 签名信封对齐**：
   - `status === "force"` → `allowed: false`, `reason: "version_blocked"`, `message: policy.summary ?? minRule?.note ?? defaultMsg`；
   - `status === "ok" | "optional" | "warn"` → `allowed: true`；
   - 在 `signPolicy(...)` 的 `app_policy` payload 中追加以下 4 个字段（APP 端 `app_control.rs` 已完成验签读取与防篡改覆盖）：
     ```ts
     versionPolicyStatus: versionPolicy.status,
     versionPolicyMinVersion: versionPolicy.min_version,
     versionPolicyDeadlineAt: versionPolicy.deadline_at,
     versionPolicyEnforceMode: versionPolicy.enforce_mode,
     ```

---

## 三、管理后台接口扩展：`worker/routes/admin.ts`

### 1. 扩展 `GET /admin/app/min-versions` 与 `POST /admin/app/min-versions`

- `platform` 校验收口为：`ios` / `android` / `macos` / `all`（兼容历史 `tvos`/`windows` 记录展示，不再引导新增 Windows 策略）；
- `POST /admin/app/min-versions` 接收：
  ```json
  {
    "platform": "macos",
    "min_version": "0.4.38",
    "warn_below_version": "0.4.39",
    "recommended_version": "0.4.39",
    "deadline_at": "2026-12-10T00:00:00.000Z",
    "enforce_mode": "graceful",
    "title": "发现重要版本更新",
    "note": "修复 macOS TUN 切换与内网穿透稳定性问题",
    "summary_en": "Fixes macOS TUN switching and Go Lan stability",
    "skip_package_check": false
  }
  ```
- **发布防呆校验（强烈建议开启，默认 `skip_package_check=false`）**：
  - 写入前检查 `app_downloads` 表：针对目标 `platform`（`macos` 检查 `macos-arm64` 与 `macos-x64`；`all` 检查 `ios`、`android`、`macos-arm64`、`macos-x64`），必须至少存在一条 `has_file = 1` 且 `compareVersions(dl.version, min_version) >= 0` 的安装包记录；
  - 若缺失则拒绝返回 `400 package_not_ready`（提示「尚未上传 `macos-arm64` ≥ `0.4.38` 的安装包，请先在「应用与安装包」上传后再抬高最低版本线」），避免封杀旧版却无新包可下。

### 2. 新增影响面预览接口 `GET /admin/app/version-stats`

直接基于现有 `app_device_reports` 表聚合（利用 `idx_app_device_reports_platform` 与 `idx_app_device_reports_seen` 索引，毫秒级响应）：

```ts
admin.get("/app/version-stats", async (c) => {
  const platform = c.req.query("platform")?.trim().toLowerCase() || "";
  const onlineCutoff = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  const where = platform && platform !== "all" ? "WHERE platform = ?1" : "";
  const sql = `
    SELECT
      platform,
      app_version,
      COUNT(*) AS total_count,
      SUM(CASE WHEN last_seen_at >= ?2 THEN 1 ELSE 0 END) AS online_count
    FROM app_device_reports
    ${where}
    GROUP BY platform, app_version
    ORDER BY platform, total_count DESC
  `;
  const stmt = c.env.DB.prepare(sql);
  const { results } = where
    ? await stmt.bind(platform, onlineCutoff).all()
    : await stmt.bind(onlineCutoff).all();
  return c.json({ stats: results, online_cutoff: onlineCutoff });
});
```

---

## 四、管理后台页面改造：`src/pages/AdminAppControlPage.tsx`

1. **分平台版本生命周期策略表**（聚焦 `iOS`、`Android`、`macOS`、`全平台兜底`）：
   - 每行清晰展示：**平台** | **推荐版本 (`optional`)** | **宽限期门槛 (`warn` + 截止时间)** | **强制最低版 (`force`)** | **退场模式 (`优雅退场` / `立即强断`)** | **说明文案**。
   - 提供三档快捷按钮：
     - `仅推荐更新`（只写 `recommended_version`，不设强封）
     - `7 天日落宽限期`（写 `warn_below_version` + `deadline_at = now + 7d`，到期自动强升）
     - `立即强制升级`（写 `min_version`，默认 `enforce_mode = "graceful"`，仅紧急安全漏洞勾选 `immediate`）
2. **保存前影响面二次确认弹窗（Blast Radius Preview）**：
   - 点击保存前先调 `GET /admin/app/version-stats?platform=...`，本地按 `compareVersions` 统计受影响终端：
     > 「将 `macos` 最低版本设为 `0.4.38`（优雅退场）：预计影响 **42 台终端**（其中 **11 台当前在线**），当前在线会话不断网，断开或重启后需升级。确认发布？」
3. **与「应用与安装包 / 更新日志」联动**：
   - 在 `AdminAppsPage` 上传完安装包并发布更新日志后，放一个快捷跳转链接「前往版本策略设置推荐/淘汰线」，免手工重复输入版本号。

---

## 五、VPS 零停机部署与回归验证清单

1. 先备份线上数据库：`cp /var/lib/prism/prism.db /root/backups/prism.db.pre-0032.$(date +%s)`
2. 执行幂等迁移：`sqlite3 /var/lib/prism/prism.db < migrations/0032_version_lifecycle.sql`
3. 在 `askcn` 仓库执行 `npm run build && npm run build:node`，同步 `dist/server.js` 至 `/opt/prism/dist/`、前端构建产物至 `/var/www/prism/`
4. 优雅重载 API：`sudo -u prism-app pm2 reload prism-api`
5. 线上回归验证：
   - 用 `curl -X POST https://prism.sarl/api/app/check` 模拟旧版 `0.4.35`（`ios` / `macos + arch=arm64` / Alpha Key）：
     - 确认返回 `version_policy` 结构完整；
     - 确认 Alpha 通道 `download_url === "https://prism.sarl/alpha"`；
     - 确认 `warn` 阶段 `allowed === true`；
     - 确认过期 `deadline_at` 自动返 `allowed === false` + `version_policy.status === "force"`；
     - 确认旧客户端只读 `allowed / reason / message` 100% 兼容无异常。
