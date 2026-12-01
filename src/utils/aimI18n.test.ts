import { describe, expect, it } from "vitest";

import {
  formatAimOverallStatus,
  formatAimVerdict,
  translateAimText,
} from "./aimI18n";

const CJK_RE = /[\u4e00-\u9fff]/;

describe("aimI18n", () => {
  it("按当前语言本地化五级判定与总体状态", () => {
    expect(formatAimVerdict("VERIFIED", "zh")).toBe("已验证");
    expect(formatAimVerdict("VERIFIED", "en")).toBe("Verified");
    expect(formatAimVerdict("ACCESSIBLE", "zh")).toBe("可访问");
    expect(formatAimVerdict("ACCESSIBLE", "en")).toBe("Accessible");
    expect(formatAimVerdict("PARTIAL", "zh")).toBe("部分支持");
    expect(formatAimVerdict("PARTIAL", "en")).toBe("Partial");
    expect(formatAimVerdict("BLOCKED", "zh")).toBe("已封锁");
    expect(formatAimVerdict("BLOCKED", "en")).toBe("Blocked");
    expect(formatAimVerdict("UNKNOWN", "zh")).toBe("未知");
    expect(formatAimVerdict("UNKNOWN", "en")).toBe("Unknown");

    expect(formatAimOverallStatus("PROXY_FAILED", "zh")).toBe("代理不可用");
    expect(formatAimOverallStatus("PROXY_FAILED", "en")).toBe("Proxy Unavailable");
  });

  it("英文模式下完整翻译全部 7 平台后端中文判定依据与报错且不残留汉字", () => {
    const samples = [
      "server_status=normal + chatgpt.com 品牌正特征",
      "入口/登录页正常，缺少完整业务正特征",
      "chatgpt.com 返回 429 频率限制",
      "chatgpt.com 返回 Cloudflare 质询页",
      "Claude 登录与工作区入口验证通过 (HTTP 200)",
      "已通过 Claude 地区准入校验（触发常规真人检测，账号可正常使用）",
      "首跳重定向指向地区不可用页 (app-unavailable-in-region): https://claude.ai/unavailable",
      "claude.ai/login 请求失败（含 300ms 重试）: connection reset",
      "Gemini 工作区应用入口客观验证通过 (HTTP 200)",
      "页面明确提示当前节点所在地区不支持 Gemini",
      "gemini.google.com 第 2 跳请求失败: timed out",
      "非自制剧片源页可访问（81280792 + 品牌正特征）",
      "非自制剧片源不可用，仅自制剧可访问",
      "youtube premium + ytInitialData 正特征",
      "disneyplus.com/ 返回 200 + 品牌正特征（根路径或地区路径均有效）",
      "disney+ 返回 403（地区封锁标准响应）",
      "tiktok.com/explore 返回 200 + Web 应用数据容器 + 正常业务数据",
      "有 Web 应用数据容器但缺少完整业务数据特征",
      "TASK_TIMEOUT: 节点级 15s 看门狗中断，平台未返回结果",
      "PROXY_FAILED: 3 目标 HTTPS 基础代理门槛未通过",
      "UNKNOWN：平台探测硬超时(5500ms)",
      "UNKNOWN：单次请求超过 2800ms 超时上限",
      "PROXY_ERROR: 探针选择器实际指向 Node-A，选择未生效",
      "#0: JP-1 · 7 平台并发 [HTTPS_REQUEST]",
      "Go AIM 功能未启用，请先在仪表盘开启",
      "探测中止（Go AIM 已关闭、VPN 已停止或订阅已变更）",
      "探针端口 2083..2086 均不可达，请重启内核后重试",
      "阶段一极速存活快筛开始，共 47 个节点",
      "阶段一快筛 20/47，存活 18",
      "阶段二深度探测开始，存活节点 18 个，并发槽位 4",
      "节点「JP-1」完成检测：VERIFIED",
      "首批秒级锁定 AI 解锁节点「JP-1」（延迟 65ms）",
      "检测完成，共 18 个节点参与评级；最优节点「JP-1」65ms",
      "检测完成，共 18 个节点参与评级",
    ];

    for (const s of samples) {
      const en = translateAimText(s, "en");
      expect(CJK_RE.test(en), `英文输出残留中文: ${s} => ${en}`).toBe(false);
      expect(en.length).toBeGreaterThan(0);
    }
  });

  it("中文模式下保留中文原文并将英文 verdict/status 本地化", () => {
    expect(
      translateAimText("UNKNOWN：平台探测硬超时(5500ms)", "zh"),
    ).toBe("未知：平台探测硬超时(5500ms)");
    expect(
      translateAimText("节点「日本-1」完成检测：UNKNOWN", "zh"),
    ).toBe("节点「日本-1」完成检测：未知");
    expect(
      translateAimText("Claude 登录与工作区入口验证通过 (HTTP 200)", "zh"),
    ).toBe("Claude 登录与工作区入口验证通过 (HTTP 200)");
  });
});
