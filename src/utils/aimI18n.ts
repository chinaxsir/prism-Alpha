import type { ResolvedLang } from "@/i18n";

const VERDICT_LABELS: Record<ResolvedLang, Record<string, string>> = {
  zh: {
    VERIFIED: "已验证",
    ACCESSIBLE: "可访问",
    PARTIAL: "部分支持",
    BLOCKED: "已封锁",
    UNKNOWN: "未知",
  },
  en: {
    VERIFIED: "Verified",
    ACCESSIBLE: "Accessible",
    PARTIAL: "Partial",
    BLOCKED: "Blocked",
    UNKNOWN: "Unknown",
  },
};

const OVERALL_STATUS_LABELS: Record<ResolvedLang, Record<string, string>> = {
  zh: {
    VERIFIED: "已解锁",
    MIXED: "部分解锁",
    ACCESSIBLE: "可访问",
    BLOCKED: "受限",
    PROXY_FAILED: "代理不可用",
    UNKNOWN: "未知",
  },
  en: {
    VERIFIED: "Unlocked",
    MIXED: "Partial",
    ACCESSIBLE: "Accessible",
    BLOCKED: "Restricted",
    PROXY_FAILED: "Proxy Unavailable",
    UNKNOWN: "Unknown",
  },
};

/** 平台判定结果枚举（VERIFIED / ACCESSIBLE / PARTIAL / BLOCKED / UNKNOWN）本地化文案 */
export function formatAimVerdict(
  verdict: string | null | undefined,
  lang: ResolvedLang,
): string {
  const key = (verdict ?? "UNKNOWN").toUpperCase();
  return VERDICT_LABELS[lang][key] ?? verdict ?? (lang === "en" ? "Unknown" : "未知");
}

/** 节点总体 AIM 状态本地化文案 */
export function formatAimOverallStatus(
  status: string | null | undefined,
  lang: ResolvedLang,
): string {
  const key = (status ?? "UNKNOWN").toUpperCase();
  return (
    OVERALL_STATUS_LABELS[lang][key] ??
    status ??
    (lang === "en" ? "Unknown" : "未知")
  );
}

/**
 * 固定词条精确替换表（按从长到短/从具体到通用排序），
 * 覆盖 src-tauri/src/core/go_aim.rs 全部 7 平台探测依据、失败原因、
 * 看门狗超时、代理门槛以及双阶段看板错误文案。
 */
const EXACT_AIM_ZH_TO_EN: Array<[string, string]> = [
  // ---- GPT ----
  [
    "server_status=normal + chatgpt.com 品牌正特征",
    "server_status=normal + chatgpt.com brand signature",
  ],
  [
    "server_status=normal + 品牌正特征（非 200）",
    "server_status=normal + brand signature (non-200)",
  ],
  [
    "入口/登录页正常，缺少完整业务正特征",
    "Entry/login page reachable, missing full service signature",
  ],
  [
    "入口连通但缺少品牌正特征",
    "Entry reachable, missing brand signature",
  ],
  [
    "server_status 含明确地区限制特征",
    "server_status contains explicit region restriction",
  ],
  [
    "server_status 返回 403（无明确地区证据）",
    "server_status returned 403 (no explicit region evidence)",
  ],
  [
    "server_status 返回 429，稍后重测",
    "server_status returned 429, retry later",
  ],
  [
    "chatgpt.com 403 含明确地区限制证据",
    "chatgpt.com returned 403 with explicit region restriction",
  ],
  [
    "chatgpt.com 返回普通 403（无明确地区证据）",
    "chatgpt.com returned 403 (no explicit region evidence)",
  ],
  [
    "chatgpt.com 含明确地区限制证据",
    "chatgpt.com contains explicit region restriction",
  ],

  // ---- Claude ----
  [
    "Claude 登录与工作区入口验证通过 (HTTP 200)",
    "Claude login & workspace entry verified (HTTP 200)",
  ],
  [
    "claude.ai 返回 200 但缺少品牌正特征",
    "claude.ai returned 200 without brand signature",
  ],
  [
    "已通过 Claude 地区准入校验（触发常规真人检测，账号可正常使用）",
    "Passed Claude region check (standard human verification; usable with account)",
  ],
  [
    "claude.ai 403 但缺少 Cloudflare 真人检测特征",
    "claude.ai returned 403 without Cloudflare human verification signature",
  ],
  [
    "Claude 明确地区不可用 / Error 1020 硬封禁证据",
    "Claude unavailable in region / Error 1020 hard block",
  ],
  [
    "重定向离开 claude 域，未验证业务正特征",
    "Redirected away from claude domain; service unverified",
  ],
  [
    "claude.ai 重定向链超过最大跳数",
    "claude.ai redirect chain exceeded max hops",
  ],

  // ---- Gemini ----
  [
    "Gemini 工作区应用入口客观验证通过 (HTTP 200)",
    "Gemini workspace entry verified (HTTP 200)",
  ],
  [
    "已通过 Gemini 准入并到达 Google 登录页 (HTTP 200)",
    "Passed Gemini region check and reached Google sign-in (HTTP 200)",
  ],
  [
    "已通过 Gemini 准入并进入 Google 账号认证流",
    "Passed Gemini region check and entered Google sign-in flow",
  ],
  [
    "已通过 Gemini 地区准入（触发 Google 真人验证，账号可正常使用）",
    "Passed Gemini region check (Google human verification; usable with account)",
  ],
  [
    "已通过 Gemini 地区准入（触发常规真人检测，账号可正常使用）",
    "Passed Gemini region check (standard human verification; usable with account)",
  ],
  [
    "页面明确提示当前节点所在地区不支持 Gemini",
    "Page states Gemini is not supported in this node's region",
  ],
  [
    "页面可打开但缺少 Gemini 工作区正特征",
    "Page reachable, missing Gemini workspace signature",
  ],
  [
    "Gemini 重定向缺少 Location 头",
    "Gemini redirect missing Location header",
  ],
  [
    "Gemini 重定向链出现自环",
    "Gemini redirect loop detected",
  ],
  [
    "Gemini 重定向链超过 5 跳仍未落地",
    "Gemini redirect chain exceeded 5 hops without landing",
  ],

  // ---- Netflix ----
  [
    "非自制剧片源页可访问（81280792 + 品牌正特征）",
    "Non-original title accessible (81280792 + brand signature)",
  ],
  [
    "片源页含不可用提示（可能仅自制剧目录）",
    "Title unavailable notice (possibly Originals-only catalog)",
  ],
  [
    "非自制剧片源不可用，仅自制剧可访问",
    "Non-original title unavailable; Originals-only accessible",
  ],
  [
    "非自制剧与自制剧片源均不可用",
    "Both non-original and Originals titles unavailable",
  ],
  [
    "netflix 返回明确地区拒绝页",
    "Netflix returned explicit region-blocked page",
  ],
  [
    "官网/目录可访问，未命中目标片源",
    "Site/catalog reachable; target title not matched",
  ],

  // ---- YouTube ----
  [
    "youtube premium + ytInitialData 正特征",
    "YouTube Premium + ytInitialData signature verified",
  ],
  [
    "首页/元数据可访问，未命中 Premium 业务特征",
    "Homepage/metadata reachable; Premium feature not matched",
  ],
  [
    "200 但缺少播放器初始化正特征",
    "HTTP 200 but missing player initialization signature",
  ],
  [
    "youtube 返回明确地区限制页",
    "YouTube returned explicit region-restricted page",
  ],

  // ---- Disney+ ----
  [
    "disneyplus.com/ 返回 200 + 品牌正特征（根路径或地区路径均有效）",
    "disneyplus.com/ returned 200 + brand signature (root or regional path valid)",
  ],
  [
    "disney+ 返回 403（地区封锁标准响应）",
    "Disney+ returned 403 (standard region-block response)",
  ],
  [
    "disney+ 返回 451 + 明确地区不可用",
    "Disney+ returned 451 + explicit region unavailable",
  ],
  [
    "disney+ 响应正文含明确地区不可用提示",
    "Disney+ body contains explicit region-unavailable notice",
  ],
  [
    "disney+ 正文含明确地区不可用",
    "Disney+ body indicates region unavailable",
  ],

  // ---- TikTok ----
  [
    "tiktok.com/explore 返回 200 + Web 应用数据容器 + 正常业务数据",
    "tiktok.com/explore returned 200 + web data container + feed data",
  ],
  [
    "有 Web 应用数据容器但缺少完整业务数据特征",
    "Web data container present, missing full feed data",
  ],
  [
    "首页/登录页正常可访问（无 Web 应用数据容器）",
    "Homepage/login reachable (no web data container)",
  ],
  [
    "tiktok 无 Web 应用数据容器 + 403/451/停服文本",
    "TikTok missing web data container + 403/451/shutdown notice",
  ],
  [
    "tiktok 响应正文含明确停服/拒绝提示",
    "TikTok body contains shutdown/denial notice",
  ],
  [
    "tiktok 返回 Cloudflare/WAF 质询页",
    "TikTok returned Cloudflare/WAF challenge",
  ],

  // ---- 通用 / 超时 / 代理门槛 / 看板错误 ----
  [
    "TASK_TIMEOUT: 节点级 15s 看门狗中断，平台未返回结果",
    "TASK_TIMEOUT: Aborted by 15s node watchdog before response",
  ],
  [
    "TASK_TIMEOUT: 节点深度探测超过 15s，平台未完成",
    "TASK_TIMEOUT: Node deep probe exceeded 15s; platform incomplete",
  ],
  [
    "TASK_TIMEOUT: 超过平台级硬超时上限",
    "TASK_TIMEOUT: Exceeded platform hard timeout",
  ],
  [
    "TASK_TIMEOUT: 读取响应正文超时",
    "TASK_TIMEOUT: Timed out reading response body",
  ],
  [
    "TASK_TIMEOUT: 选择器切换与 now 核验超过 2000ms",
    "TASK_TIMEOUT: Selector switch & verification exceeded 2000ms",
  ],
  [
    "PROXY_FAILED: 3 目标 HTTPS 基础代理门槛未通过",
    "PROXY_FAILED: Failed 3-target basic HTTPS proxy health check",
  ],
  [
    "出口预检失败/未知/漏直连，未执行平台探测",
    "Egress pre-check failed/unknown/direct-leak; platform probes skipped",
  ],
  [
    "基础 HTTPS 代理不可用且出口不可达: ",
    "Basic HTTPS proxy unavailable & egress unreachable: ",
  ],
  ["基础 HTTPS 代理不可用", "Basic HTTPS proxy unavailable"],
  ["连通但缺少品牌正特征", "Reachable, missing brand signature"],
  ["HTTP 200 + 正文业务证据", "HTTP 200 + response service evidence"],
  ["首跳正常重定向", "Normal first-hop redirect"],
  [
    "Go AIM 功能未启用，请先在仪表盘开启",
    "Go Aim is disabled. Please enable it on the Dashboard first.",
  ],
  [
    "已有 Go AIM 检测任务在运行，请稍候",
    "A Go Aim probe is already running, please wait",
  ],
  [
    "本轮 0 个节点存活，探测结束（可能节点全部失效或网络不可用）",
    "0 alive nodes found in this round (nodes may be unreachable or network offline)",
  ],
  [
    "探测中止（Go AIM 已关闭、VPN 已停止或订阅已变更）",
    "Probe cancelled (Go Aim disabled, VPN stopped, or subscription changed)",
  ],
  ["阶段1 快筛后无存活节点", "No alive nodes after Stage 1 screening"],
  ["节点列表为空，请先刷新订阅", "Node list is empty; please refresh subscriptions first"],
  ["节点列表为空，无可探测节点", "Node list is empty; no nodes to probe"],
  ["全部探针客户端构建失败", "Failed to initialize probe clients"],
  ["Go AIM 检测已中止", "Go Aim probe cancelled"],
  ["Go AIM 检测已启动", "Go Aim probe started"],
  ["当前未连接 VPN，仅完成真实延迟测速；AI / 流媒体解锁需经隧道验证，请先启动代理后重新检测", "VPN not connected — only latency tested. Start VPN and re-probe to verify AI & streaming unlock."],
  ["无明确证据", "No clear evidence"],
  ["代理不可用", "Proxy Unavailable"],
];

/** 动态模板正则替换表（含域名/状态码/跳数/耗时/节点名等插值） */
const REGEX_AIM_ZH_TO_EN: Array<
  [RegExp, string | ((substring: string, ...args: string[]) => string)]
> = [
  // 实时并发槽位行
  [
    /(#\d+:\s*.+?)\s*·\s*7\s*平台并发\s*\[HTTPS_REQUEST\]/g,
    "$1 · 7-platform probe [HTTPS_REQUEST]",
  ],
  // 重定向类
  [
    /首跳重定向指向地区不可用页 \(app-unavailable-in-region\):\s*/g,
    "Redirected to region-unavailable page (app-unavailable-in-region): ",
  ],
  [
    /重定向指向 Gemini 地区不支持页面 \(\/faq\):\s*/g,
    "Redirected to Gemini unsupported-region page (/faq): ",
  ],
  [
    /disney\+ 跳转不可用\/预览页:\s*/g,
    "Disney+ redirected to unavailable/preview page: ",
  ],
  // 请求失败 / 跳数失败 / 重试失败
  [
    /claude\.ai\/login 请求失败（含 300ms 重试）:\s*/g,
    "claude.ai/login request failed (with 300ms retry): ",
  ],
  [
    /gemini\.google\.com 请求失败（300ms 重试后仍失败）:\s*/g,
    "gemini.google.com request failed (failed after 300ms retry): ",
  ],
  [
    /gemini\.google\.com 第 (\d+) 跳请求失败:\s*/g,
    "gemini.google.com hop $1 request failed: ",
  ],
  [
    /gemini\.google\.com 返回 (\d+)（无真人检测特征）/g,
    "gemini.google.com returned $1 (no human verification signature)",
  ],
  [
    /tiktok 普通 (\d+)（有数据容器但未收到 200）/g,
    "TikTok HTTP $1 (data container present, non-200)",
  ],
  [
    /([a-z0-9.+-]+)\s*返回 429 频率限制/gi,
    "$1 returned 429 rate limit",
  ],
  [
    /([a-z0-9.+-]+)\s*返回 Cloudflare(?:\/WAF)? 质询页/gi,
    "$1 returned Cloudflare challenge",
  ],
  [
    /([a-z0-9.+-]+)\s*响应正文过短\/为空/gi,
    "$1 response body too short or empty",
  ],
  [
    /([a-z0-9.+-]+)\s*请求失败:\s*/gi,
    "$1 request failed: ",
  ],
  [
    /([a-z0-9.+-]+)\s*返回 (\d+)/gi,
    "$1 returned HTTP $2",
  ],
  [/响应正文读取失败:\s*/g, "Failed to read response body: "],
  [/首跳重试仍失败:\s*/g, "First hop failed after retry: "],
  [/平台探测硬超时\((\d+)ms\)/g, "Platform probe hard timeout ($1ms)"],
  [/单次请求超过 (\d+)ms 超时上限/g, "Single request exceeded $1ms timeout"],
  [
    /PROXY_ERROR:\s*探针选择器实际指向\s*([^，,]+)[，,]选择未生效/g,
    "PROXY_ERROR: Probe selector pointed to $1; switch ineffective",
  ],
  [
    /探针端口 (\d+)\.\.(\d+) 均不可达，请重启内核后重试/g,
    "Probe ports $1..$2 unreachable; please restart core and retry",
  ],
  [/探测未完整完成[：:]\s*(\d+)\/(\d+)/g, "Probe incomplete: $1/$2"],
  [/读取节点列表失败:\s*/g, "Failed to read node list: "],
  [/探测任务失败:\s*/g, "Probe task failed: "],
  // 阶段一/二进度与总结
  [
    /阶段一极速存活快筛开始[，,]共 (\d+) 个节点/g,
    "Stage 1 fast screening started ($1 nodes)",
  ],
  [
    /阶段一快筛 (\d+)\/(\d+)[，,]存活 (\d+)/g,
    "Stage 1 screening $1/$2, $3 alive",
  ],
  [
    /阶段二深度探测开始[，,]存活节点 (\d+) 个[，,]并发槽位 (\d+)/g,
    "Stage 2 deep probe started · $1 alive nodes · $2 slots",
  ],
  [
    /节点「([^」]+)」完成检测[：:]\s*([A-Z_]+)/g,
    (_, node: string, st: string) =>
      `Node "${node}" probed: ${formatAimOverallStatus(st, "en")}`,
  ],
  [
    /首批秒级锁定 AI 解锁节点「([^」]+)」[（(]延迟 (\d+)ms[）)]/g,
    'Locked fast AI-unlocked node "$1" ($2ms)',
  ],
  [
    /检测完成[，,]共 (\d+) 个节点参与评级[；;]最优节点「([^」]+)」(\d+)ms/g,
    'Probe finished ($1 nodes rated); best node "$2" ($3ms)',
  ],
  [
    /检测完成[，,]共 (\d+) 个节点参与评级/g,
    "Probe finished ($1 nodes rated)",
  ],
  [
    /AIM 全量探测完成[，,]共 (\d+) 个节点参与评级[，,]最优节点:\s*/g,
    "AIM probe completed ($1 nodes rated); best node: ",
  ],
  [/锁定节点选择失败:\s*/g, "Failed to lock node: "],
  // Rust probe_with_retry_budget 生成的 "{verdict.label()}：{reason}" 冒号归一化
  [/^(VERIFIED|ACCESSIBLE|PARTIAL|BLOCKED|UNKNOWN)：/g, "$1: "],
];

/**
 * 翻译 Go AIM 探测结果中的后端中文描述（判定依据 / 失败原因 / 实时槽位 / 看板报错）。
 * - `zh`：保留完整中文原文（并把英文前缀如 `UNKNOWN：` 优化为可读中文前缀）
 * - `en`：完整翻译为自然英文，确保切换英文后详情页与导出报告零中文残留
 */
export function translateAimText(
  raw: string | null | undefined,
  lang: ResolvedLang,
): string {
  const input = (raw ?? "").trim();
  if (!input) return "";
  if (lang === "zh") {
    return input
      .replace(/^VERIFIED[：:]\s*/i, "已验证：")
      .replace(/^ACCESSIBLE[：:]\s*/i, "可访问：")
      .replace(/^PARTIAL[：:]\s*/i, "部分支持：")
      .replace(/^BLOCKED[：:]\s*/i, "已封锁：")
      .replace(/^UNKNOWN[：:]\s*/i, "未知：")
      .replace(
        /^(节点「[^」]+」完成检测[：:]\s*)([A-Z_]+)$/,
        (_, prefix: string, st: string) =>
          `${prefix}${formatAimOverallStatus(st, "zh")}`,
      )
      .replace(/\bGo AIM\b/g, "Go Aim");
  }

  let out = input;
  for (const [zh, en] of EXACT_AIM_ZH_TO_EN) {
    if (out.includes(zh)) {
      out = out.split(zh).join(en);
    }
  }
  for (const [re, en] of REGEX_AIM_ZH_TO_EN) {
    out = typeof en === "function" ? out.replace(re, en) : out.replace(re, en);
  }
  // 中文全角标点收尾（若有漏网的中文分隔符）
  out = out.replace(/：/g, ": ").replace(/，/g, ", ");
  return out;
}
