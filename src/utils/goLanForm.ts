import type {
  GoLanP2pConfig,
  GoLanProfile,
  GoLanSettings,
  GoLanTransportPolicy,
  WgManualConfig,
} from "@/api/ipc";

export type GoLanMethod = "wg" | "uri";

export interface GoLanForm {
  /** 【APP40 任务2】档案标识 / 名称 / 本档案启用状态 */
  id: string;
  name: string;
  enabled: boolean;
  bypassOnLocalLan: boolean;
  probeTarget: string;
  mode: "manual" | "managed";
  method: GoLanMethod;
  nodeUri: string;
  wgServer: string;
  wgServerPort: number;
  wgPrivateKey: string;
  wgPeerPublicKey: string;
  wgPreSharedKey: string;
  wgLocalIp: string;
  wgMtu: number;
  lanCidrs: string;
  lanDns: string;
  lanDomains: string;
  managedServer: string;
  deviceCode: string;
  /** 无公网穿透传输策略：auto | p2p_only | relay_only */
  transportPolicy: GoLanTransportPolicy;
  /** 本档案最近一次同步到的无公网 P2P / 中继只读摘要 */
  p2pConfig: GoLanP2pConfig | null;
}

export const WG_DEFAULT_PORT = 51820;
export const WG_DEFAULT_MTU = 1380;
export const MANAGED_SERVER_DEFAULT = "https://prism.sarl";

export function normalizeTransportPolicy(raw?: string | null): GoLanTransportPolicy {
  const s = (raw ?? "").trim().toLowerCase();
  if (s === "p2p_only" || s === "p2p") return "p2p_only";
  if (s === "relay_only" || s === "relay") return "relay_only";
  return "auto";
}

/** 零宽隐形字符 + 空白（防 iOS 微信/网页粘贴带入 \u2060 导致内核解析失败） */
const INVISIBLE_CHARS = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\s]/g;
export const cleanGoLanInput = (s: string): string => s.replace(INVISIBLE_CHARS, "");

export const splitCidrsText = (raw: string): string[] =>
  raw
    .split(/[\r\n,;，；\s]+/)
    .map((l) => cleanGoLanInput(l))
    .filter(Boolean);

export function deriveGateway(localIp: string): string {
  const first = localIp.trim().split(/[\r\n,;，；\s]+/)[0] ?? "";
  const m = first.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?:\/\d{1,2})?$/);
  if (!m) return "";
  const parts = m[1].split(".");
  parts[3] = "1";
  return parts.join(".");
}

export function splitLocalAddresses(raw: string): { addresses: string[]; cidrs: string[] } {
  const addresses: string[] = [];
  const cidrs: string[] = [];
  for (const token of raw.split(/[\r\n,;，；\s]+/)) {
    const tok = cleanGoLanInput(token);
    if (!tok) continue;
    const m = tok.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/);
    if (!m) continue;
    let prefix = m[2] ? parseInt(m[2], 10) : 24;
    if (Number.isNaN(prefix) || prefix < 8 || prefix > 32) prefix = 24;
    const addr = `${m[1]}/${prefix}`;
    if (!addresses.includes(addr)) addresses.push(addr);
    const parts = m[1].split(".");
    const net = `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
    if (!cidrs.includes(net)) cidrs.push(net);
  }
  return { addresses, cidrs };
}

/** 100% 空白的 Go Lan 档案对象（严禁从已有档案或全局配置复制任何字段） */
export function createBlankGoLanProfile(id: string, name: string): GoLanProfile {
  return {
    id,
    name,
    enabled: false,
    bypassOnLocalLan: false,
    localWifiSsid: "",
    lanCidrs: [],
    nodeUri: "",
    probeTarget: "",
    mode: "manual",
    managedServer: "",
    deviceCode: "",
    cachedOutbound: null,
    p2pConfig: null,
    wgConfig: {
      server: "",
      serverPort: 0,
      privateKey: "",
      peerPublicKey: "",
      preSharedKey: null,
      localIp: "",
      mtu: 0,
    },
  };
}

/** 100% 空白的 Go Lan 表单对象（端口/MTU 为 0 以呈现空输入框 + placeholder） */
export function createBlankGoLanForm(id = "home", name = ""): GoLanForm {
  return {
    id,
    name,
    enabled: false,
    bypassOnLocalLan: false,
    probeTarget: "",
    mode: "manual",
    method: "wg",
    nodeUri: "",
    wgServer: "",
    wgServerPort: 0,
    wgPrivateKey: "",
    wgPeerPublicKey: "",
    wgPreSharedKey: "",
    wgLocalIp: "",
    wgMtu: 0,
    lanCidrs: "",
    lanDns: "",
    lanDomains: "",
    managedServer: "",
    deviceCode: "",
    transportPolicy: "auto",
    p2pConfig: null,
  };
}

/** 判断某档案是否仍处于未填写任何配置信息的空白状态 */
export function isProfileBlank(p: GoLanProfile): boolean {
  const wg = p.wgConfig;
  const hasWg = Boolean(
    wg &&
      ((wg.server ?? "").trim() ||
        (wg.privateKey ?? "").trim() ||
        (wg.peerPublicKey ?? "").trim() ||
        (wg.preSharedKey ?? "").trim() ||
        (wg.localIp ?? "").trim()),
  );
  const hasUri = Boolean((p.nodeUri ?? "").trim());
  const hasCidrs = Array.isArray(p.lanCidrs) && p.lanCidrs.length > 0;
  const hasManaged = Boolean(
    (p.deviceCode ?? "").trim() ||
      (p.managedServer ?? "").trim() ||
      p.p2pConfig?.sessionId ||
      p.cachedOutbound,
  );
  const hasProbe = Boolean((p.probeTarget ?? "").trim());
  return !hasWg && !hasUri && !hasCidrs && !hasManaged && !hasProbe;
}

/** 将单路档案映射到编辑表单：严格按本档案字段填充，绝不从已有档案 A 或顶层字段串染到新建空白档案 B */
export function applyProfileToForm(p: GoLanProfile, s?: GoLanSettings | null): GoLanForm {
  const wg = p.wgConfig ?? null;
  const hasWgContent = Boolean(
    wg &&
      ((wg.server ?? "").trim() ||
        (wg.privateKey ?? "").trim() ||
        (wg.peerPublicKey ?? "").trim() ||
        (wg.preSharedKey ?? "").trim() ||
        (wg.localIp ?? "").trim()),
  );
  const method: GoLanMethod =
    wg && wg.server ? "wg" : (p.nodeUri ?? "").trim() ? "uri" : "wg";

  // 仅当旧版历史档案未写入 p.mode 且自身非空白时，才兼容回落到顶层 s.mode / s.managedServer / s.deviceCode；
  // 新建空白档案（p.mode 已显式写入 "manual" 或档案本身空白）一律保持完全空白。
  const isLegacyUnmigrated =
    p.mode === undefined && !isProfileBlank(p) && Boolean(s);
  const mode: "manual" | "managed" =
    p.mode === "managed"
      ? "managed"
      : p.mode === "manual"
        ? "manual"
        : isLegacyUnmigrated && s?.mode === "managed"
          ? "managed"
          : "manual";

  const managedServer =
    (p.managedServer ?? "").trim() ||
    (isLegacyUnmigrated && mode === "managed" ? (s?.managedServer ?? "") : "") ||
    (mode === "managed" ? MANAGED_SERVER_DEFAULT : "");
  const deviceCode =
    (p.deviceCode ?? "").trim() ||
    (isLegacyUnmigrated && mode === "managed" ? (s?.deviceCode ?? "") : "");

  return {
    id: p.id,
    name: p.name,
    enabled: p.enabled === true,
    bypassOnLocalLan: p.bypassOnLocalLan === true,
    probeTarget: p.probeTarget || (hasWgContent ? deriveGateway(wg?.localIp ?? "") : ""),
    mode,
    method,
    nodeUri: p.nodeUri ?? "",
    wgServer: wg?.server ?? "",
    // 空白档案端口保持 0（输入框留空显示 placeholder），已配置档案保留真实端口
    wgServerPort: hasWgContent
      ? wg?.serverPort || WG_DEFAULT_PORT
      : wg?.serverPort && wg.serverPort !== WG_DEFAULT_PORT
        ? wg.serverPort
        : 0,
    wgPrivateKey: wg?.privateKey ?? "",
    wgPeerPublicKey: wg?.peerPublicKey ?? "",
    wgPreSharedKey: wg?.preSharedKey ?? "",
    wgLocalIp: wg?.localIp ?? "",
    // 空白档案 MTU 保持 0（输入框留空显示 placeholder），已配置档案保留真实 MTU
    wgMtu: hasWgContent
      ? wg?.mtu || WG_DEFAULT_MTU
      : wg?.mtu && wg.mtu !== WG_DEFAULT_MTU && wg.mtu !== 1420
        ? wg.mtu
        : 0,
    lanCidrs: (p.lanCidrs ?? []).join("\n"),
    lanDns: isProfileBlank(p) ? "" : (s?.lanDns ?? ""),
    lanDomains: isProfileBlank(p) ? "" : (s?.lanDomains ?? []).join("\n"),
    managedServer,
    deviceCode,
    transportPolicy: normalizeTransportPolicy(p.p2pConfig?.transportPolicy),
    p2pConfig: p.p2pConfig ?? null,
  };
}

/** 后端设置 → 编辑表单（若已有 profiles，选中 activeProfileId 或首项；旧版无 profiles 时使用顶层字段） */
export function applyGoLanLoaded(s: GoLanSettings, defaultHomeName = "家里"): GoLanForm {
  if (s.profiles.length > 0) {
    const active = s.profiles.find((p) => p.id === s.activeProfileId) ?? s.profiles[0];
    return applyProfileToForm(active, s);
  }
  const wg = s.wgConfig ?? null;
  const hasWg = Boolean(
    wg &&
      ((wg.server ?? "").trim() ||
        (wg.privateKey ?? "").trim() ||
        (wg.peerPublicKey ?? "").trim() ||
        (wg.localIp ?? "").trim()),
  );
  return {
    ...createBlankGoLanForm("home", s.homeName || defaultHomeName),
    enabled: s.enabled,
    bypassOnLocalLan: s.bypassOnLocalLan,
    mode: s.mode,
    method: wg && wg.server ? "wg" : s.nodeUri ? "uri" : "wg",
    nodeUri: s.nodeUri ?? "",
    wgServer: wg?.server ?? "",
    wgServerPort: hasWg ? wg?.serverPort || WG_DEFAULT_PORT : 0,
    wgPrivateKey: wg?.privateKey ?? "",
    wgPeerPublicKey: wg?.peerPublicKey ?? "",
    wgPreSharedKey: wg?.preSharedKey ?? "",
    wgLocalIp: wg?.localIp ?? "",
    wgMtu: hasWg ? wg?.mtu || WG_DEFAULT_MTU : 0,
    lanCidrs: (s.lanCidrs ?? []).join("\n"),
    lanDns: s.lanDns ?? "",
    lanDomains: (s.lanDomains ?? []).join("\n"),
    managedServer: s.mode === "managed" ? (s.managedServer || MANAGED_SERVER_DEFAULT) : "",
    deviceCode: s.mode === "managed" ? (s.deviceCode ?? "") : "",
    transportPolicy: "auto",
    p2pConfig: null,
  };
}

/** 编辑表单 → 单路档案：空白档案保留全空字段（端口 0 / MTU 0），绝不回填旧配置 */
export function formToProfile(
  f: GoLanForm,
  prev?: GoLanProfile,
  fallbackName = "内网",
): GoLanProfile {
  const localAddr = splitLocalAddresses(f.wgLocalIp);
  const server = cleanGoLanInput(f.wgServer);
  const privateKey = cleanGoLanInput(f.wgPrivateKey);
  const peerPublicKey = cleanGoLanInput(f.wgPeerPublicKey);
  const preSharedKey = cleanGoLanInput(f.wgPreSharedKey) || null;
  const localIp = localAddr.addresses.join(", ");
  const hasAnyWgInput = Boolean(
    server || privateKey || peerPublicKey || preSharedKey || localIp,
  );
  const wgConfig: WgManualConfig | null =
    f.mode === "manual" && f.method === "wg"
      ? {
          server,
          serverPort: f.wgServerPort > 0 ? f.wgServerPort : hasAnyWgInput ? WG_DEFAULT_PORT : 0,
          privateKey,
          peerPublicKey,
          preSharedKey,
          localIp,
          mtu: f.wgMtu > 0 ? f.wgMtu : hasAnyWgInput ? WG_DEFAULT_MTU : 0,
        }
      : null;

  const cleanedCode = cleanGoLanInput(f.deviceCode);
  const keepManagedCache =
    f.mode === "managed" &&
    Boolean(cleanedCode) &&
    Boolean(prev) &&
    cleanGoLanInput(prev?.deviceCode ?? "") === cleanedCode;
  const baseP2p =
    f.mode === "managed" && Boolean(cleanedCode)
      ? (f.p2pConfig ?? (keepManagedCache ? (prev?.p2pConfig ?? null) : null))
      : null;
  const p2pConfig: GoLanP2pConfig | null = baseP2p
    ? {
        ...baseP2p,
        transportPolicy: normalizeTransportPolicy(f.transportPolicy),
      }
    : null;

  return {
    id: f.id,
    name: f.name.trim() || fallbackName,
    enabled: f.enabled,
    bypassOnLocalLan: f.bypassOnLocalLan,
    localWifiSsid: prev?.localWifiSsid ?? "",
    lanCidrs: Array.from(
      new Set([...splitCidrsText(f.lanCidrs), ...localAddr.cidrs]),
    ),
    wgConfig,
    nodeUri: cleanGoLanInput(f.nodeUri),
    probeTarget: f.probeTarget.trim(),
    mode: f.mode,
    managedServer:
      f.mode === "managed"
        ? cleanGoLanInput(f.managedServer) || MANAGED_SERVER_DEFAULT
        : cleanGoLanInput(f.managedServer),
    deviceCode: cleanedCode,
    cachedOutbound: keepManagedCache ? (prev?.cachedOutbound ?? null) : null,
    p2pConfig,
  };
}
