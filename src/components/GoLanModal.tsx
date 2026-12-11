import { memo, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { CheckCircle2, ClipboardPaste, Home, Plus, RotateCcw, Trash2, X, XCircle } from "lucide-react";
import { toast } from "@/components/ui/Toast";
import Switch from "@/components/ui/Switch";
import { useCoreStore } from "@/stores/core";
import { useTranslation } from "@/i18n";
import clsx from "clsx";
import {
  getGoLanSettings,
  getGoLanStatus,
  normalizeGoLanProfile,
  saveGoLanSettings,
  syncGoLanManaged,
  testGoLanIp,
  type GoLanProbeResult,
  type GoLanProfile,
  type GoLanProfileStatus,
  type GoLanSettings,
  type GoLanStatus,
  type GoLanTransportPolicy,
} from "@/api/ipc";
import {
  MANAGED_SERVER_DEFAULT,
  WG_DEFAULT_PORT,
  applyGoLanLoaded,
  applyProfileToForm,
  cleanGoLanInput as cleanInput,
  createBlankGoLanForm,
  createBlankGoLanProfile,
  formToProfile,
  splitCidrsText,
  splitLocalAddresses,
  type GoLanForm,
} from "@/utils/goLanForm";

/** 【APP-12 任务2.1】Go Lan 独立配置弹窗
 *
 * 替代 Settings.tsx 内嵌大表单，提供：
 * - 一键粘贴 WireGuard .conf 自动识别填充所有字段
 * - 手动 WG / 托管 Managed 双模式（逐档案严格隔离，新建档案 100% 空白）
 * - 统一净化 \u2060 等零宽隐形字符
 * - 保存后立即热重载（内核运行中时由后端 restart_core 处理）
 */

// 【APP14 任务1】MTU 默认值（WireGuard 标准值 1420，解析 .conf 缺省时使用）
const WG_DEFAULTS = { mtu: 1420 };

/** 【APP63 任务3.2】所有 Go Lan IPC 统一 2500ms 超时。
 *
 * iOS 长时间后台后 WebView 的 Promise 永不 resolve/reject，导致
 * busy / probing / syncing 永久卡住 → 弹窗假死。统一 race 一层超时，
 * 让 UI 状态必定在 2.5s 内释放。
 */
const IPC_TIMEOUT_MS = 2500;
/** 远端拉取无公网网关配置（HTTPS 往返）允许最长 15s，避免移动网络下误报超时 */
const SYNC_IPC_TIMEOUT_MS = 15000;
function invokeWithTimeout<T>(
  task: () => Promise<T>,
  label: string,
  timeoutMs = IPC_TIMEOUT_MS,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    task(),
    new Promise<never>((_, reject) => {
      timer = setTimeout(
        () => reject(new Error(`${label} timeout (${timeoutMs}ms)`)),
        timeoutMs,
      );
    }),
  ]).finally(() => {
    if (timer !== undefined) clearTimeout(timer);
  });
}

function fmtQuotaBytes(bytes: number): string {
  const n = Math.max(0, Number(bytes || 0));
  if (n >= 1024 * 1024 * 1024) return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${n} B`;
}

/** 【APP52 任务3】合法 IPv4 CIDR（前端与后端 is_valid_standard_wg_config 对齐） */
const IPV4_CIDR_RE = /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/;
/** Base64 解码后是否严格 32 字节（WireGuard Curve25519 密钥） */
function isBase64Key32(v: string): boolean {
  const s = v.trim();
  if (!s) return false;
  try {
    return atob(s).length === 32;
  } catch {
    return false;
  }
}

/** 【APP52 任务3】标准 WireGuard 表单完整性校验：任一项不满足 → 禁止启用，
 *  绝不允许自动重启底层内核（后端快照比对 + 前端前置拦截双保险）。 */
function isStandardWgForm(f: GoLanForm): boolean {
  if (!f.wgServer.trim() || (f.wgServerPort || WG_DEFAULT_PORT) <= 0) return false;
  if (!IPV4_CIDR_RE.test(f.wgLocalIp.trim())) return false;
  if (!isBase64Key32(f.wgPrivateKey) || !isBase64Key32(f.wgPeerPublicKey))
    return false;
  if (f.wgPreSharedKey.trim() && !isBase64Key32(f.wgPreSharedKey)) return false;
  return splitCidrsText(f.lanCidrs).some((c) => IPV4_CIDR_RE.test(c));
}

/** 零宽隐形字符（保留空白与换行，供逐行解析使用） */
const INVISIBLE_ONLY = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

/** 中文字符检测：后端 message 为中文时，英文界面改用结构化字段拼英文 */
const CJK_RE = /[\u4e00-\u9fff]/;

const WG_KNOWN_KEYS =
  /^(PrivateKey|Address|DNS|MTU|ListenPort|Table|PublicKey|PresharedKey|PreSharedKey|AllowedIPs|Endpoint|PersistentKeepalive)\s*=/i;

/** 【APP-4 任务4】解析 WireGuard .conf 全文为 GoLanForm 片段
 *
 * 折行合并解析算法：同时兼容 wg-easy 标准配置与微信跨行折行配置——
 * 只有以标准 WG 关键字开头的行才开启新字段，其余非注释/非节名行自动
 * 拼接到上一字段末尾（PrivateKey =\noJms...\nkJj...= 场景）。
 *
 * 自动提取：
 * - [Interface] PrivateKey/Address/MTU（MTU 原样保留，缺省 1420）
 * - [Peer] PublicKey/PresharedKey/Endpoint（按最后一个 : 拆分 host/port）
 * - 从 Address 推导 /24 内网网段（10.1.8.2/24 → 10.1.8.0/24）+
 *   AllowedIPs 中非默认网段，一并填入「回家内网网段」
 * - 识别成功后自动开启「启用 Go Lan」开关
 */
function parseWgConf(text: string): Partial<GoLanForm> | null {
  const cleaned = text.replace(INVISIBLE_ONLY, "");
  if (!/\[interface\]/i.test(cleaned)) return null;

  // 【APP14 任务1】只有 Base64 密钥字段才允许跨行续接（微信/网页复制常折行）；
  // Address / DNS / MTU / ListenPort / Table / PersistentKeepalive / Endpoint /
  // AllowedIPs 等字段绝不拼接后续未知行，否则会把下一行内容粘到 MTU 后面。
  const BASE64_KEY = /^(privatekey|publickey|presharedkey)$/;

  const entries: { section: string; key: string; value: string }[] = [];
  let section = "";
  for (const rawLine of cleaned.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    if (/^\[interface\]$/i.test(line)) {
      // 两段 [Interface]（服务端+客户端拼接）且尚无 [Peer] 时重置之前的字段
      if (!entries.some((e) => e.section === "peer")) entries.length = 0;
      section = "interface";
      continue;
    }
    if (/^\[peer\]$/i.test(line)) {
      section = "peer";
      continue;
    }
    if (WG_KNOWN_KEYS.test(line)) {
      const eq = line.indexOf("=");
      const key = line.slice(0, eq).trim().toLowerCase();
      const value = line
        .slice(eq + 1)
        .replace(/#.*$/, "")
        .trim();
      entries.push({ section, key, value });
    } else if (entries.length > 0) {
      const last = entries[entries.length - 1];
      // 仅裸 Base64 续行（无 = 号）且当前字段是密钥字段时才拼接
      const isBase64Chunk = /^[A-Za-z0-9+/=_-]+$/.test(line);
      if (last && BASE64_KEY.test(last.key) && last.value.length < 44 && isBase64Chunk) {
        last.value += line;
      }
    }
  }

  const get = (sec: string, key: string) =>
    entries.find((e) => e.section === sec && e.key === key)?.value;

  const out: Partial<GoLanForm> = {};
  const priv = get("interface", "privatekey");
  if (priv) out.wgPrivateKey = priv;
  const addr = get("interface", "address");
  // 【APP21 任务3.1】Address 可能是逗号分隔的多个地址（如
  // "10.196.0.2/32,192.168.10.222/24"）：**完整保留全部地址**写回
  // 「本机虚拟地址」输入框（英文逗号连接），严禁只取第 1 个删掉其余；
  // 同时把每个地址对应的 /24 网段并入「回家内网网段」。
  let addrCidrs: string[] = [];
  if (addr) {
    const parsed = splitLocalAddresses(addr);
    if (parsed.addresses.length > 0) out.wgLocalIp = parsed.addresses.join(", ");
    addrCidrs = parsed.cidrs;
  }
  const mtuRaw = get("interface", "mtu");
  if (mtuRaw) {
    // 【APP14 任务1】只提取纯数字部分，576..9000 范围内 100% 原样保留
    // （如配置文件写 1420 就填 1420），严禁再改成 1280 / 1380。
    const m = mtuRaw.match(/\d+/);
    const n = m ? parseInt(m[0], 10) : 0;
    out.wgMtu = n >= 576 && n <= 9000 ? n : WG_DEFAULTS.mtu;
  }
  const pub = get("peer", "publickey");
  if (pub) out.wgPeerPublicKey = pub;
  const psk = get("peer", "presharedkey");
  if (psk) out.wgPreSharedKey = psk;
  const ep = get("peer", "endpoint");
  if (ep) {
    const idx = ep.lastIndexOf(":");
    if (idx > 0) {
      out.wgServer = ep.slice(0, idx).replace(/^\[|\]$/g, "").trim();
      out.wgServerPort = parseInt(ep.slice(idx + 1), 10) || 51820;
    } else {
      out.wgServer = ep.trim();
      out.wgServerPort = 51820;
    }
  }
  // 回家内网网段：Address 拆分出的全部 /24 + AllowedIPs 非默认网段
  const cidrs = new Set<string>();
  for (const c of addrCidrs) cidrs.add(c);
  const allowed = get("peer", "allowedips");
  if (allowed) {
    for (const c of allowed.split(",")) {
      const seg = c.trim();
      if (seg && seg !== "0.0.0.0/0" && seg !== "::/0") cidrs.add(seg);
    }
  }
  if (cidrs.size > 0) out.lanCidrs = Array.from(cidrs).join("\n");
  // 识别成功自动开启「启用 Go Lan」
  out.enabled = true;
  return out;
}

interface Props {
  open: boolean;
  onClose: () => void;
  /** 桌面端内嵌工作区模式（/go-lan 一级页面）：无遮罩、无 Portal、保存后停留在页内 */
  inline?: boolean;
}

function GoLanModal({ open, onClose, inline = false }: Props) {
  const { t, resolved } = useTranslation();
  const goLanCached = useCoreStore((s) => s.goLanSettings);
  const setGoLanSettings = useCoreStore((s) => s.setGoLanSettings);
  const [form, setForm] = useState<GoLanForm>(() =>
    goLanCached
      ? applyGoLanLoaded(goLanCached, t("goLan.defaultHomeName"))
      : createBlankGoLanForm("home", t("goLan.defaultHomeName")),
  );
  const [loaded, setLoaded] = useState<GoLanSettings | null>(goLanCached);
  // 【APP40 任务2】多路内网档案：profiles 为全部档案，activeId 为当前编辑档案
  const [profiles, setProfiles] = useState<GoLanProfile[]>(
    () => goLanCached?.profiles ?? [],
  );
  const [activeId, setActiveId] = useState(() => form.id);
  const [status, setStatus] = useState<GoLanStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncFeedback, setSyncFeedback] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);
  const [pasteBuf, setPasteBuf] = useState("");
  // 【APP-4 任务4】内联黄色提示（替代遮挡状态栏的顶部 Toast 报错）
  const [pasteHint, setPasteHint] = useState("");
  const [probing, setProbing] = useState(false);
  const [probeMsg, setProbeMsg] = useState("");
  const [probeOk, setProbeOk] = useState<boolean | null>(null);
  // 【APP51 任务4】清空 / 删除取消一切二次确认：单击立即执行并落盘
  // 【APP14 任务1】客户端私钥明文/密文切换，方便核对一键识别是否完整
  const [showPrivKey, setShowPrivKey] = useState(false);
  /** 【APP52 任务3】非标准 WG 配置的内联红色提示（尝试启用/保存时点亮） */
  const [wgHint, setWgHint] = useState(false);
  /** 【APP63 任务3.3】弹窗打开瞬间只初始化一次，打开期间忽略外部
   *  goLanSettings store 轮询回写造成的表单漂移 / 假死。 */
  const prevIsOpenRef = useRef(false);
  /** 用户在本次弹窗打开期间已主动操作（新建/切换/编辑/清空/删除）时置 true，
   *  防止初始 getGoLanSettings() 晚到回包把新建空白档案 B 覆盖成已有档案 A。 */
  const userMutatedRef = useRef(false);
  const probeSeqRef = useRef(0);

  /** 切换 / 新建 / 清空 / 删除档案时彻底复位瞬态 UI 与输入焦点，
   *  防止移动端 WebView 输入法/自动填充残留把档案 A 的内容带入档案 B。 */
  const resetTransientUiState = () => {
    (document.activeElement as HTMLElement | null)?.blur();
    probeSeqRef.current += 1;
    setProbing(false);
    setSyncFeedback(null);
    setPasteBuf("");
    setPasteHint("");
    setProbeMsg("");
    setProbeOk(null);
    setShowPrivKey(false);
    setWgHint(false);
  };

  /** 把当前表单回写进 profiles（切换标签/保存前调用） */
  const mergeActiveForm = (list: GoLanProfile[]): GoLanProfile[] => {
    if (list.length === 0) {
      return [formToProfile(form, undefined, t("goLan.defaultHomeName"))];
    }
    return list.map((p) =>
      p.id === form.id ? formToProfile(form, p, t("goLan.defaultHomeName")) : p,
    );
  };

  const switchProfile = (id: string) => {
    if (id === form.id && id === activeId) return;
    userMutatedRef.current = true;
    const merged = mergeActiveForm(profiles);
    setProfiles(merged);
    const target = merged.find((p) => p.id === id);
    if (!target) return;
    setActiveId(id);
    setForm(applyProfileToForm(target, loaded));
    resetTransientUiState();
  };

  /** 【APP51 任务4】统一落盘：档案列表 + 全局字段一起保存并回读，
   *  供新增/删除/清空/开关即时持久化复用（不校验表单，允许空白档案）。 */
  const persistProfiles = async (
    list: GoLanProfile[],
    f: GoLanForm,
    opts?: { silent?: boolean; successMsg?: string },
  ) => {
    const base: GoLanSettings = loaded ?? ({} as GoLanSettings);
    const active = list.find((p) => p.id === f.id) ?? list[0];
    const hasCustomManaged =
      f.mode === "managed" &&
      (Boolean(cleanInput(f.managedServer)) || Boolean(cleanInput(f.deviceCode)));
    const payload: GoLanSettings = {
      ...base,
      enabled: list.some((p) => p.enabled),
      bypassOnLocalLan: f.bypassOnLocalLan,
      profiles: list,
      activeProfileId: active?.id ?? "",
      mode: hasCustomManaged ? "managed" : (base.mode ?? "manual"),
      nodeUri: active?.nodeUri ?? "",
      wgConfig: active?.wgConfig ?? null,
      lanCidrs: active?.lanCidrs ?? [],
      lanDns: cleanInput(f.lanDns) || base.lanDns || null,
      lanDomains:
        splitCidrsText(f.lanDomains).length > 0
          ? splitCidrsText(f.lanDomains)
          : (base.lanDomains ?? []),
      managedServer: hasCustomManaged
        ? cleanInput(f.managedServer) || MANAGED_SERVER_DEFAULT
        : base.managedServer || MANAGED_SERVER_DEFAULT,
      deviceCode: hasCustomManaged
        ? cleanInput(f.deviceCode)
        : (base.deviceCode ?? ""),
    };
    try {
      await invokeWithTimeout(() => saveGoLanSettings(payload), "saveGoLanSettings");
      const fresh = await invokeWithTimeout(() => getGoLanSettings(), "getGoLanSettings");
      setLoaded(fresh);
      setGoLanSettings(fresh);
      setStatus(
        await invokeWithTimeout(() => getGoLanStatus(), "getGoLanStatus").catch(
          () => null,
        ),
      );
      if (!opts?.silent) toast.success(opts?.successMsg ?? t("goLan.saved"));
    } catch (e) {
      if (!opts?.silent) toast.error(String(e));
    }
  };

  const addProfile = async () => {
    userMutatedRef.current = true;
    const merged = mergeActiveForm(profiles);
    const id = `p${Date.now().toString(36)}`;
    // 新建内网配置 B 必须 100% 空白，严禁复制已有配置 A 或全局配置中的任何字段
    const created = createBlankGoLanProfile(
      id,
      t("goLan.defaultProfileName", { n: merged.length + 1 }),
    );
    const next = [...merged, created];
    // 显式传 null：物理杜绝从 loaded / A 继承任何字段
    const nextForm = applyProfileToForm(created, null);
    setProfiles(next);
    setActiveId(id);
    setForm(nextForm);
    resetTransientUiState();
    await persistProfiles(next, nextForm, { silent: true });
  };

  /** 【APP51 任务4】清空当前配置：单击立即执行并落盘（无二次确认）。 */
  const clearCurrentProfile = async () => {
    userMutatedRef.current = true;
    const clearedForm: GoLanForm = createBlankGoLanForm(form.id, form.name);
    const prev = profiles.find((p) => p.id === form.id);
    const clearedProfile = formToProfile(
      clearedForm,
      prev,
      t("goLan.defaultHomeName"),
    );
    const nextProfiles =
      profiles.length > 0
        ? profiles.map((p) => (p.id === form.id ? clearedProfile : p))
        : [clearedProfile];
    setForm(clearedForm);
    setProfiles(nextProfiles);
    resetTransientUiState();
    await persistProfiles(nextProfiles, clearedForm, {
      successMsg: t("goLan.cleared"),
    });
  };

  /** 【APP51 任务4】删除内网：单击立即删除并落盘；删光后自动生成一个空白默认档案 */
  const deleteProfile = async () => {
    userMutatedRef.current = true;
    let next = profiles.filter((p) => p.id !== form.id);
    if (next.length === 0) {
      const fallback = createBlankGoLanProfile("home", t("goLan.defaultHomeName"));
      next = [fallback];
    }
    const target = next[0];
    const nextForm = applyProfileToForm(target, loaded);
    setProfiles(next);
    setActiveId(target.id);
    setForm(nextForm);
    resetTransientUiState();
    await persistProfiles(next, nextForm, { successMsg: t("goLan.saved") });
  };

  /** 【APP51 任务4】开关 0ms 乐观切换 + 自动落盘（启用 / On-Demand 共用） */
  const patchAndSave = (p: Partial<GoLanForm>) => {
    userMutatedRef.current = true;
    const nextForm = { ...form, ...p };
    // 【APP52 任务3】非标准 WG 配置严禁启用，绝不触发后端内核重启
    if (
      p.enabled === true &&
      nextForm.mode === "manual" &&
      nextForm.method === "wg" &&
      !isStandardWgForm(nextForm)
    ) {
      setWgHint(true);
      toast.error(t("goLan.errNotStandardWg"));
      return;
    }
    if (p.enabled === true && nextForm.mode === "managed") {
      const code = cleanInput(nextForm.deviceCode);
      if (!code) {
        toast.error(t("goLan.errDeviceCodeRequired"));
        return;
      }
      const existingProf = profiles.find((pr) => pr.id === form.id);
      const hasSynced = Boolean(
        nextForm.p2pConfig?.gatewayWgPubkey ||
          existingProf?.cachedOutbound ||
          cleanInput(nextForm.nodeUri),
      );
      if (!hasSynced) {
        toast.error(t("goLan.errManagedSyncFirst"));
        return;
      }
    }
    setForm(nextForm);
    const nextProfiles =
      profiles.length > 0
        ? profiles.map((pr) =>
            pr.id === form.id
              ? formToProfile(nextForm, pr, t("goLan.defaultHomeName"))
              : pr,
          )
        : [formToProfile(nextForm, undefined, t("goLan.defaultHomeName"))];
    setProfiles(nextProfiles);
    void persistProfiles(nextProfiles, nextForm, { silent: true });
  };

  // 每次打开都从后端拉取最新配置（防止 Settings 页与 Dashboard 双入口数据漂移）
  // 【APP63 任务3.3】用 prevIsOpenRef 保证「打开瞬间只初始化一次」，
  // 同时用 userMutatedRef 防止用户已点击「新增内网」后旧回包覆盖空白档案 B。
  useEffect(() => {
    if (!open) {
      prevIsOpenRef.current = false;
      userMutatedRef.current = false;
      setSyncFeedback(null);
      return;
    }
    if (prevIsOpenRef.current) return;
    prevIsOpenRef.current = true;
    userMutatedRef.current = false;
    let cancelled = false;
    invokeWithTimeout(() => getGoLanSettings(), "getGoLanSettings")
      .then((s) => {
        if (cancelled || userMutatedRef.current) return;
        setLoaded(s);
        let list = s.profiles;
        if (list.length === 0) {
          // 旧版单配置兼容：首次进入时合成为一个「家里」档案
          let legacyProbe = "";
          try {
            legacyProbe = localStorage.getItem("prism.golan.probe_ip") ?? "";
          } catch {
            legacyProbe = "";
          }
          list = [
            normalizeGoLanProfile(
              {
                id: "home",
                name: s.homeName || t("goLan.defaultHomeName"),
                enabled: s.enabled,
                bypassOnLocalLan: s.bypassOnLocalLan,
                lanCidrs: s.lanCidrs,
                wgConfig: s.wgConfig ?? null,
                nodeUri: s.nodeUri,
                probeTarget: legacyProbe,
                mode: s.mode,
                managedServer: s.mode === "managed" ? s.managedServer : "",
                deviceCode: s.mode === "managed" ? s.deviceCode : "",
              },
              0,
            ),
          ];
        }
        const target =
          list.find((p) => p.id === s.activeProfileId) ?? list[0];
        setProfiles(list);
        setActiveId(target.id);
        setForm(applyProfileToForm(target, s));
        setGoLanSettings(s);
        invokeWithTimeout(() => getGoLanStatus(), "getGoLanStatus")
          .then((v) => {
            if (!cancelled) setStatus(v);
          })
          .catch(() => {
            if (!cancelled) setStatus(null);
          });
      })
      .catch((e) => console.error("load go lan failed:", e));
    return () => {
      cancelled = true;
    };
  }, [open, setGoLanSettings, t]);

  const openRef = useRef(open);
  openRef.current = open;

  // 【IPA9 任务2】锁屏唤醒 / 切后台回来时复位视口并重置 saving 状态，
  // 修复 iOS 锁屏解锁后键盘收起导致 WKWebView 视口触摸坐标偏移、
  // 以及 IPC 挂起导致 saving 卡死的问题。
  // 【APP63 任务3.4】唤醒自愈：后台挂起后所有 IPC 的 Promise 可能永不
  // 返回，必须无条件复位 busy / probing / syncing，并强制回滚视口，
  // 同时监听 pageshow（bfcache 恢复）杜绝切回后整个弹窗触摸假死。
  useEffect(() => {
    const handleWake = () => {
      if (!openRef.current) return;
      window.scrollTo(0, 0);
      document.documentElement.scrollTop = 0;
      document.body.scrollTop = 0;
      setBusy(false);
      setProbing(false);
      setSyncing(false);
    };
    document.addEventListener("visibilitychange", handleWake);
    window.addEventListener("focus", handleWake);
    window.addEventListener("pageshow", handleWake);
    return () => {
      document.removeEventListener("visibilitychange", handleWake);
      window.removeEventListener("focus", handleWake);
      window.removeEventListener("pageshow", handleWake);
    };
  }, []);

  const patch = (p: Partial<GoLanForm>) => {
    userMutatedRef.current = true;
    if (
      p.managedServer !== undefined ||
      p.deviceCode !== undefined ||
      p.mode !== undefined
    ) {
      setSyncFeedback(null);
    }
    setForm((f) => ({ ...f, ...p }));
  };

  /** 关闭弹窗：主动失焦，避免 iOS 保留输入框撤销栈 */
  const closeModal = () => {
    (document.activeElement as HTMLElement | null)?.blur();
    onClose();
  };

  /** 【APP63 任务3.1】× / 取消 / 遮罩点击：无条件同步关闭。
   *  绝不等待任何 IPC，先强制释放所有锁死状态再立即 onClose。 */
  const handleForceClose = () => {
    setBusy(false);
    setProbing(false);
    setSyncing(false);
    closeModal();
  };

  /** 后端检测结果 message 为中文时，英文界面用结构化字段拼英文展示 */
  const probeText = (r: GoLanProbeResult): string => {
    const fallback = r.reachable
      ? t("goLan.probeReachable", {
          target: r.targetIp,
          latency: r.latencyMs ?? 0,
        })
      : t("goLan.probeUnreachable", { target: r.targetIp });
    if (resolved === "en" && CJK_RE.test(r.message ?? "")) return fallback;
    return r.message || fallback;
  };

  /** 【APP-4 任务4】统一识别入口：严格非空校验——确实解析出
   *  privateKey / peerPublicKey / server 之一才算成功，严禁假阳性提示 */
  const recognizeFromText = (
    text: string,
    opts?: { silent?: boolean },
  ): boolean => {
    const parsed = parseWgConf(text);
    if (
      parsed &&
      (parsed.wgPrivateKey || parsed.wgPeerPublicKey || parsed.wgServer)
    ) {
      patch(parsed);
      setPasteHint("");
      // 【APP14 任务1】识别成功但缺 PrivateKey 时给出明确内联提示，
      // 而不是让用户面对「只填了 IP 和 Port」的空白表单不知所措。
      if (!parsed.wgPrivateKey) {
        setPasteHint(t("goLan.hintMissingPrivateKey"));
      }
      if (!opts?.silent) {
        toast.success(t("goLan.recognizedToast"));
      }
      return true;
    }
    return false;
  };

  /** 一键识别按钮：粘贴框优先，为空再读系统剪贴板；都为空给内联黄色提示 */
  const handlePasteRecognize = async () => {
    let text = pasteBuf;
    if (!text.trim()) {
      try {
        text = await navigator.clipboard.readText();
      } catch {
        text = "";
      }
      if (text) setPasteBuf(text);
    }
    if (!text.trim()) {
      setPasteHint(t("goLan.hintEmptyPaste"));
      return;
    }
    if (!recognizeFromText(text)) {
      setPasteHint(t("goLan.hintInvalidConfig"));
    }
  };

  const handleSyncManaged = async () => {
    const code = cleanInput(form.deviceCode);
    if (!code) {
      const msg = t("goLan.errDeviceCodeRequired");
      setSyncFeedback({ ok: false, message: msg });
      toast.error(msg);
      return;
    }
    userMutatedRef.current = true;
    const server = cleanInput(form.managedServer) || MANAGED_SERVER_DEFAULT;
    setSyncFeedback(null);
    setSyncing(true);
    try {
      const s = await invokeWithTimeout(
        () =>
          syncGoLanManaged({
            profileId: form.id,
            managedServer: server,
            deviceCode: code,
            transportPolicy: form.transportPolicy,
          }),
        "syncGoLanManaged",
        SYNC_IPC_TIMEOUT_MS,
      );
      setLoaded(s);
      const list = s.profiles;
      const synced =
        list.find((p) => p.id === form.id) ??
        list.find((p) => p.id === s.activeProfileId) ??
        list[0];
      if (list.length > 0 && synced) {
        setProfiles(list);
        setActiveId(synced.id);
        setForm(applyProfileToForm(synced, s));
      } else {
        setForm(applyGoLanLoaded(s, t("goLan.defaultHomeName")));
      }
      setGoLanSettings(s);
      setStatus(
        await invokeWithTimeout(() => getGoLanStatus(), "getGoLanStatus").catch(
          () => null,
        ),
      );
      const okMsg = t("goLan.syncSuccess");
      setSyncFeedback({ ok: true, message: okMsg });
      toast.success(okMsg);
    } catch (e) {
      const errMsg = String(e).replace(/^Error:\s*/i, "").trim() || String(e);
      setSyncFeedback({ ok: false, message: errMsg });
      toast.error(errMsg);
    } finally {
      setSyncing(false);
    }
  };

  // 【APP50 任务3】内网目标探测：支持纯 IP（默认测 http:80 / https:443）、
  // IP:端口、域名:端口与 http(s):// 完整 URL，后端逐个尝试常用 Web 端口。
  // 【APP66 任务2.1】请求计数 ID：只有最新一次检测的结果才允许回写 UI，
  // 连续点击不会互相覆盖；probing 仅影响「检测内网」按钮，绝不禁用其它控件。
  const handleProbe = async () => {
    const target = form.probeTarget.trim();
    if (!target) return;
    // 【APP50 任务3】支持纯 IP（后端默认探测该 IP 的 http:80 / https:443）
    // 与 IP:端口 / 域名:端口；不再前端强制要求端口号
    const seq = ++probeSeqRef.current;
    setProbing(true);
    setProbeOk(null);
    setProbeMsg(t("logs.probeRunning"));
    try {
      // 【APP66 任务2.2】带上当前档案 id 与输入框中尚未保存的网段：
      // 目标不在任何已保存网段时后端自动推导 /24 并入档案并热更新路由。
      const r = await invokeWithTimeout(
        () =>
          testGoLanIp(target, form.id, splitCidrsText(form.lanCidrs)),
        "testGoLanIp",
      );
      if (seq !== probeSeqRef.current) return;
      setProbeOk(r.reachable);
      const text = probeText(r);
      setProbeMsg(text);
      if (r.reachable) toast.success(text);
    } catch (e) {
      if (seq !== probeSeqRef.current) return;
      setProbeOk(false);
      setProbeMsg(String(e));
    } finally {
      if (seq === probeSeqRef.current) setProbing(false);
    }
  };

  const handleSave = async () => {
    const current = formToProfile(
      form,
      profiles.find((p) => p.id === form.id),
      t("goLan.defaultHomeName"),
    );
    // 「一键清空」后无档案：仅在用户重新填写内容时才合成新档案
    const list =
      profiles.length > 0
        ? profiles.map((p) => (p.id === form.id ? current : p))
        : form.enabled || form.lanCidrs.trim()
          ? [current]
          : [];
    // 必填校验（仅校验当前档案）
    if (list.length > 0) {
      // 【APP52 任务3】已启用且为标准 WG 模式时，配置必须完整合法
      if (
        current.enabled &&
        form.mode === "manual" &&
        form.method === "wg" &&
        !isStandardWgForm(form)
      ) {
        setWgHint(true);
        return toast.error(t("goLan.errNotStandardWg"));
      }
      if (form.mode === "manual" && form.method === "wg") {
        if (!form.wgServer.trim()) return toast.error(t("goLan.errServerRequired"));
        if (!form.wgPrivateKey.trim())
          return toast.error(t("goLan.errPrivateKeyRequired"));
        if (!form.wgPeerPublicKey.trim())
          return toast.error(t("goLan.errPeerKeyRequired"));
      }
      if (form.mode === "manual" && form.method === "uri") {
        if (!form.nodeUri.trim()) return toast.error(t("goLan.errNodeUriRequired"));
      }
      if (form.mode === "managed") {
        if (!cleanInput(form.deviceCode)) {
          return toast.error(t("goLan.errDeviceCodeRequired"));
        }
        if (
          current.enabled &&
          !current.p2pConfig?.gatewayWgPubkey &&
          !current.cachedOutbound &&
          !current.nodeUri.trim()
        ) {
          return toast.error(t("goLan.errManagedSyncFirst"));
        }
      }
      if (current.enabled && !form.lanCidrs.trim())
        return toast.error(t("goLan.errLanCidrsRequired"));
    }
    setBusy(true);
    try {
      const base: GoLanSettings = loaded ?? ({} as GoLanSettings);
      const hasCustomManaged =
        form.mode === "managed" &&
        (Boolean(cleanInput(form.managedServer)) || Boolean(cleanInput(form.deviceCode)));
      const payload: GoLanSettings = {
        ...base,
        // 顶层旧字段与首个档案保持一致（100% 向下兼容旧版读取方）
        enabled: list.some((p) => p.enabled),
        bypassOnLocalLan: form.bypassOnLocalLan,
        profiles: list,
        activeProfileId: form.id,
        mode: hasCustomManaged ? "managed" : form.mode,
        nodeUri: current.nodeUri,
        wgConfig: current.wgConfig ?? null,
        lanCidrs: current.lanCidrs,
        lanDns: cleanInput(form.lanDns) || base.lanDns || null,
        lanDomains:
          splitCidrsText(form.lanDomains).length > 0
            ? splitCidrsText(form.lanDomains)
            : (base.lanDomains ?? []),
        managedServer: hasCustomManaged
          ? cleanInput(form.managedServer) || MANAGED_SERVER_DEFAULT
          : base.managedServer || MANAGED_SERVER_DEFAULT,
        deviceCode: hasCustomManaged
          ? cleanInput(form.deviceCode)
          : (base.deviceCode ?? ""),
      };
      // 【APP63 任务3.2】统一 2500ms IPC 超时，saving 状态最多 2.5s 释放
      const warnings = await invokeWithTimeout(
        () => saveGoLanSettings(payload),
        "saveGoLanSettings",
      );
      try {
        if (form.probeTarget) localStorage.setItem("prism.golan.probe_ip", form.probeTarget);
      } catch {
        /* localStorage 不可用时静默忽略 */
      }
      // 乐观更新全局 store 并立即关闭弹窗；后端回读与状态刷新异步执行，
      // 绝不因 getGoLanStatus 耗时导致已保存的弹窗卡死或误报保存失败。
      setLoaded(payload);
      setGoLanSettings(payload);
      if (warnings && warnings.length > 0) {
        toast.error(warnings[0]);
      } else {
        toast.success(t("goLan.saved"));
      }
      if (!inline) {
        closeModal();
      }
      void invokeWithTimeout(() => getGoLanSettings(), "getGoLanSettings")
        .then((fresh) => {
          setGoLanSettings(fresh);
        })
        .catch(() => undefined);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  };

  if (!open) return null;

  const panelNode = (
      <div
        className={clsx(
          "flex flex-col overflow-hidden rounded-2xl border border-border bg-surface",
          inline ? "w-full flex-1 min-h-0" : "animate-modal-in max-h-[min(84dvh,100%)] w-full max-w-md shadow-2xl",
        )}
        onClick={(e) => e.stopPropagation()}
      >
        {/* 标题栏（固定） */}
        {!inline && (
          <div className="flex shrink-0 items-center justify-between border-b border-border px-4 py-3">
            <div className="flex items-center gap-2">
              <Home size={16} className="text-accent" />
              <h3 className="text-sm font-semibold">{t("goLan.modalTitle")}</h3>
            </div>
            {/* 【APP63 任务3.1】× 关闭按钮：无条件同步关闭，绝不等待 IPC */}
            <button
              type="button"
              onClick={handleForceClose}
              className="rounded p-1 text-gray-400 hover:bg-surface-hover hover:text-gray-200"
              aria-label={t("common.close")}
            >
              <X size={16} />
            </button>
          </div>
        )}

        {/* 可滚动表单区（Portal 脱离 <main overflow-y-auto>，overscroll-contain + touch-pan-y 杜绝 iOS WKWebView 触摸层假死） */}
        <div className="min-h-0 flex-1 space-y-2.5 overflow-y-auto overscroll-contain touch-pan-y px-4 py-3">

        {/* 【APP40 任务2】内网档案 Tabs（家里 / 公司 / 工作室……） */}
        <div className="rounded-xl border border-border bg-surface-hover/40 p-2">
          <div className="mb-2 flex items-center justify-between gap-2">
            <span className="text-[13px] font-bold tracking-tight text-text-muted">
              {t("goLan.profiles")}
            </span>
            {/* 【APP52 任务3】胶囊按钮（对齐 Surge 视觉规范）：单击即清空并落盘 */}
            <button
              type="button"
              onClick={() => void clearCurrentProfile()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-red-500/20 bg-red-500/10 px-3 py-1 text-[12px] font-bold text-red-600 transition-all hover:bg-red-500/15 active:opacity-75 dark:text-red-400"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>{t("goLan.clearCurrent")}</span>
            </button>
          </div>
          <div className="no-scrollbar flex items-center gap-1.5 overflow-x-auto pb-0.5">
            {profiles.map((p) => {
              // 【APP55 任务3 / APP57 任务1.3】多隧道精准直连：只读本档案
              // 自身的直连结果，兼容 id / 名称双键，禁止全局状态串染
              const direct = Boolean(
                p.enabled &&
                  p.bypassOnLocalLan &&
                  (status?.goLanProfileDirectMap?.[p.id] === true ||
                    status?.goLanProfileDirectMap?.[p.name] === true),
              );
              const profSt: GoLanProfileStatus | undefined = status?.profiles?.find(
                (ps) => ps.id === p.id || ps.name === p.name,
              );
              const tMode = profSt?.transportMode;
              const on = p.id === form.id ? form.enabled : p.enabled;
              return (
                <button
                  key={p.id}
                  onClick={() => switchProfile(p.id)}
                  className={clsx(
                    "pressable flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] transition-colors",
                    p.id === activeId
                      ? "border-accent/60 bg-accent/15 text-accent"
                      : "border-border bg-surface text-gray-400 hover:text-gray-200",
                  )}
                >
                  <span
                    className={clsx(
                      "h-1.5 w-1.5 shrink-0 rounded-full",
                      on ? "bg-emerald-400" : "bg-gray-600",
                    )}
                  />
                  <span className="max-w-[82px] truncate">{p.name}</span>
                  {on && direct && (
                    <span className="whitespace-nowrap text-amber-300">
                      {t("goLan.statusDirect")}
                    </span>
                  )}
                  {on && !direct && status && (
                    <span
                      className={clsx(
                        "whitespace-nowrap",
                        tMode === "p2p_ipv6" || tMode === "p2p_udp"
                          ? "text-emerald-400"
                          : tMode === "relay_udp" || tMode === "relay_tcp"
                            ? "text-amber-300"
                            : "text-sky-300",
                      )}
                    >
                      {tMode && tMode !== "direct_public" && tMode !== "idle"
                        ? t(`goLan.path.${tMode}`)
                        : t("goLan.statusTunnel")}
                    </span>
                  )}
                </button>
              );
            })}
            <button
              onClick={addProfile}
              className="flex shrink-0 items-center gap-1 rounded-full border border-dashed border-accent/50 px-2.5 py-1 text-[11px] text-accent transition-colors hover:bg-accent/10"
            >
              <Plus size={12} />
              {t("goLan.addProfile")}
            </button>
          </div>
          {profiles.length === 0 && (
            <p className="mt-1.5 px-1 text-[11px] text-gray-500">
              {t("goLan.profilesEmpty")}
            </p>
          )}
        </div>

        {/* 逐档案独立编辑区：key={activeId} 强制切换/新建档案时卸载重建全部 DOM 输入控件，
            物理杜绝移动端 WebView 输入法或自动填充把档案 A 的值串染到新建空白档案 B */}
        <div key={activeId} className="space-y-2.5">
        {/* 档案名称 + 删除该档案 */}
        {profiles.length > 0 && (
          <div className="flex gap-2">
            <input
              value={form.name}
              onChange={(e) => patch({ name: e.target.value })}
              placeholder={t("goLan.profileNamePlaceholder")}
              className="min-w-0 flex-1 rounded-md border border-border bg-surface px-2 py-1.5 text-xs text-gray-200 placeholder-gray-600 focus:border-accent focus:outline-none"
            />
            {/* 【APP51 任务4】单击即删除并落盘，无二次确认 */}
            <button
              onClick={() => void deleteProfile()}
              title={t("goLan.deleteProfile")}
              className="flex shrink-0 items-center justify-center rounded-md border border-red-500/30 bg-red-500/10 px-2.5 text-red-400 transition-colors hover:bg-red-500/20"
            >
              <Trash2 size={14} />
            </button>
          </div>
        )}

        {/* 模式切换 */}
        <div className="flex gap-2 rounded-lg bg-surface-hover p-1 text-xs">
          {(["manual", "managed"] as const).map((m) => (
            <button
              key={m}
              onClick={() =>
                patch({
                  mode: m,
                  ...(m === "managed" && !form.managedServer.trim()
                    ? { managedServer: MANAGED_SERVER_DEFAULT }
                    : m === "manual" &&
                        !form.deviceCode.trim() &&
                        form.managedServer.trim() === MANAGED_SERVER_DEFAULT
                      ? { managedServer: "" }
                      : {}),
                })
              }
              className={clsx(
                "flex-1 rounded py-1.5 font-medium transition-colors",
                form.mode === m
                  ? "bg-accent text-white"
                  : "text-gray-400 hover:text-gray-200",
              )}
            >
              {m === "manual" ? t("goLan.mode.manual") : t("goLan.mode.managed")}
            </button>
          ))}
        </div>

        {form.mode === "manual" ? (
          <>
            {/* 一键粘贴识别 */}
            <div className="rounded-lg border border-accent/30 bg-accent/5 p-3">
              <button
                onClick={handlePasteRecognize}
                className="flex w-full items-center justify-center gap-2 rounded-md bg-accent/20 px-3 py-2 text-xs font-medium text-accent transition-colors hover:bg-accent/30"
              >
                <ClipboardPaste size={14} />
                {t("goLan.pasteRecognize")}
              </button>
              <textarea
                value={pasteBuf}
                onPaste={(e) => {
                  // 【APP-4 任务4】粘贴瞬间立即解析填入，无需再点按钮
                  const txt = e.clipboardData.getData("text");
                  if (!txt) return;
                  e.preventDefault();
                  setPasteBuf(txt);
                  recognizeFromText(txt);
                }}
                onChange={(e) => {
                  const v = e.target.value;
                  setPasteBuf(v);
                  setPasteHint("");
                  // 兜底：部分 WebView onPaste 不触发时，onChange 静默即时解析
                  if (/\[interface\]/i.test(v)) {
                    recognizeFromText(v, { silent: true });
                  }
                }}
                placeholder={t("goLan.pastePlaceholder")}
                rows={3}
                className="mt-2 w-full resize-none rounded-md border border-border bg-surface px-2 py-1.5 font-mono text-[11px] text-gray-300 placeholder-gray-600 focus:border-accent focus:outline-none"
              />
              {pasteHint && (
                <p className="mt-1.5 text-[11px] leading-snug text-yellow-400">
                  {pasteHint}
                </p>
              )}
            </div>

            {/* 回家网段 */}
            <label className="block">
              <span className="mb-1 block text-xs text-gray-400">
                {t("goLan.lanCidrs")}
              </span>
              <textarea
                value={form.lanCidrs}
                onChange={(e) => patch({ lanCidrs: e.target.value })}
                placeholder={t("goLan.lanCidrsPlaceholder")}
                rows={2}
                className="w-full resize-none rounded-md border border-border bg-surface px-2 py-1.5 font-mono text-xs text-gray-200 placeholder-gray-600 focus:border-accent focus:outline-none"
              />
            </label>

            {/* 服务器地址 + 端口 */}
            <div className="grid grid-cols-4 gap-2">
              <label className="col-span-3 block">
                <span className="mb-1 block text-xs text-gray-400">
                  {t("goLan.endpointHost")}
                </span>
                <input
                  value={form.wgServer}
                  onChange={(e) => patch({ wgServer: e.target.value })}
                  placeholder="ishow.indevs.in"
                  className="w-full rounded-md border border-border bg-surface px-2 py-1.5 text-xs text-gray-200 placeholder-gray-600 focus:border-accent focus:outline-none"
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-xs text-gray-400">
                  {t("goLan.port")}
                </span>
                <input
                  type="number"
                  value={form.wgServerPort || ""}
                  onChange={(e) =>
                    patch({ wgServerPort: parseInt(e.target.value, 10) || 0 })
                  }
                  placeholder="51820"
                  className="w-full rounded-md border border-border bg-surface px-2 py-1.5 text-xs text-gray-200 placeholder-gray-600 focus:border-accent focus:outline-none"
                />
              </label>
            </div>

            {/* 本机虚拟地址 + MTU */}
            <div className="grid grid-cols-4 gap-2">
              <label className="col-span-3 block">
                <span className="mb-1 block text-xs text-gray-400">
                  {t("goLan.localIp")}
                </span>
                <input
                  value={form.wgLocalIp}
                  onChange={(e) => patch({ wgLocalIp: e.target.value })}
                  placeholder="10.195.0.2/32"
                  className="w-full rounded-md border border-border bg-surface px-2 py-1.5 font-mono text-xs text-gray-200 placeholder-gray-600 focus:border-accent focus:outline-none"
                />
                <span className="mt-1 block text-[11px] leading-4 text-gray-500">
                  {t("goLan.localIpHint")}
                </span>
              </label>
              <label className="block">
                <span className="mb-1 block text-xs text-gray-400">
                  {t("goLan.mtu")}
                </span>
                <input
                  type="number"
                  value={form.wgMtu || ""}
                  onChange={(e) =>
                    patch({ wgMtu: parseInt(e.target.value, 10) || 0 })
                  }
                  placeholder="1420"
                  className="w-full rounded-md border border-border bg-surface px-2 py-1.5 text-xs text-gray-200 placeholder-gray-600 focus:border-accent focus:outline-none"
                />
              </label>
            </div>

            {/* 私钥 / 公钥 / PSK */}
            <label className="block">
              <span className="mb-1 flex items-center justify-between text-xs text-gray-400">
                {t("goLan.privateKey")}
                <button
                  type="button"
                  onClick={() => setShowPrivKey((v) => !v)}
                  className="rounded px-1 text-[11px] text-accent hover:underline"
                >
                  {showPrivKey ? t("goLan.hide") : t("goLan.show")}
                </button>
              </span>
              <input
                type={showPrivKey ? "text" : "password"}
                value={form.wgPrivateKey}
                onChange={(e) => patch({ wgPrivateKey: e.target.value })}
                className="w-full rounded-md border border-border bg-surface px-2 py-1.5 font-mono text-xs text-gray-200 focus:border-accent focus:outline-none"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs text-gray-400">
                {t("goLan.peerPublicKey")}
              </span>
              <input
                value={form.wgPeerPublicKey}
                onChange={(e) => patch({ wgPeerPublicKey: e.target.value })}
                className="w-full rounded-md border border-border bg-surface px-2 py-1.5 font-mono text-xs text-gray-200 focus:border-accent focus:outline-none"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs text-gray-400">
                {t("goLan.psk")}
              </span>
              <input
                value={form.wgPreSharedKey}
                onChange={(e) => patch({ wgPreSharedKey: e.target.value })}
                className="w-full rounded-md border border-border bg-surface px-2 py-1.5 font-mono text-xs text-gray-200 focus:border-accent focus:outline-none"
              />
            </label>
          </>
        ) : (
          <>
            {/* 无公网穿透（分场景选路：同局域网直连 → 公网/IPv6 → UDP 打洞 P2P → UDP/TLS 1.3 加密中继） */}
            <div className="rounded-lg border border-accent/25 bg-accent/5 px-3 py-2 text-[11px] leading-relaxed text-gray-300">
              {t("goLan.p2pIntro")}
            </div>

            {(() => {
              const liveSt = status?.profiles?.find(
                (ps) => ps.id === form.id || ps.name === form.name,
              );
              const p2p = form.p2pConfig;
              if (!p2p?.sessionId) return null;
              const online = liveSt?.gatewayOnline ?? p2p.gatewayOnline ?? false;
              const modeKey = liveSt?.transportMode ?? "idle";
              const usedBytes = liveSt?.relayUsedBytes ?? p2p.relayUsedBytes ?? 0;
              const quotaBytes = liveSt?.relayQuotaBytes ?? p2p.relayQuotaBytes ?? 0;
              const rateMbps = liveSt?.effectiveRateMbps ?? p2p.effectiveRateMbps ?? 0;
              const quotaPct = quotaBytes > 0 ? Math.min(100, (usedBytes / quotaBytes) * 100) : 0;
              const activeTier =
                modeKey === "direct_lan"
                  ? 0
                  : modeKey === "direct_public" || modeKey === "p2p_ipv6"
                    ? 1
                    : modeKey === "p2p_udp"
                      ? 2
                      : modeKey === "relay_udp" || modeKey === "relay_tcp"
                        ? 3
                        : -1;
              const tiers = [
                { idx: 0, label: t("goLan.tier.local") },
                { idx: 1, label: t("goLan.tier.ipv6") },
                { idx: 2, label: t("goLan.tier.p2p") },
                { idx: 3, label: t("goLan.tier.relay") },
              ];
              return (
                <div className="space-y-2 rounded-xl border border-border bg-surface-hover/40 px-3 py-2.5 text-[11px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 font-medium text-gray-200">
                      <span
                        className={clsx(
                          "h-2 w-2 rounded-full",
                          online ? "bg-emerald-400" : "bg-amber-400",
                        )}
                      />
                      {online ? t("goLan.gatewayOnline") : t("goLan.gatewayOffline")}
                    </span>
                    <span
                      className={clsx(
                        "rounded-full px-2 py-0.5 font-medium",
                        modeKey === "p2p_ipv6" || modeKey === "p2p_udp" || modeKey === "direct_lan" || modeKey === "direct_public"
                          ? "bg-emerald-500/15 text-emerald-400"
                          : modeKey === "relay_udp" || modeKey === "relay_tcp"
                            ? "bg-amber-500/15 text-amber-300"
                            : "bg-sky-500/15 text-sky-300",
                      )}
                    >
                      {t(`goLan.path.${modeKey}`)}
                    </span>
                  </div>

                  {/* 四层自适应穿透路径指示器（本地直连 → IPv6 直连 → UDP P2P → 加密中继） */}
                  <div className="grid grid-cols-4 gap-1">
                    {tiers.map((tier) => (
                      <div
                        key={tier.idx}
                        className={clsx(
                          "rounded-md border px-1.5 py-1 text-center text-[10px] font-medium truncate transition-colors",
                          activeTier === tier.idx
                            ? tier.idx === 3
                              ? "border-amber-400/50 bg-amber-500/15 text-amber-300"
                              : "border-emerald-400/50 bg-emerald-500/15 text-emerald-400"
                            : "border-border/60 bg-surface/50 text-text-muted/70",
                        )}
                      >
                        {tier.label}
                      </div>
                    ))}
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-gray-400">
                    {p2p.gatewayDirect && (
                      <span className="rounded bg-surface px-1.5 py-0.5 font-mono">
                        Public
                      </span>
                    )}
                    {(p2p.gatewayIpv6Addrs?.length ?? 0) > 0 && (
                      <span className="rounded bg-surface px-1.5 py-0.5 font-mono">
                        IPv6
                      </span>
                    )}
                    {p2p.gatewayStunAddr && (
                      <span className="rounded bg-surface px-1.5 py-0.5 font-mono">
                        STUN
                      </span>
                    )}
                    {p2p.relayUdpServer && (
                      <span className="rounded bg-surface px-1.5 py-0.5 font-mono">
                        UDP/TLS Relay
                      </span>
                    )}
                    {rateMbps > 0 && (
                      <span className="ml-auto rounded bg-surface px-1.5 py-0.5 font-mono text-text-muted">
                        {t("goLan.relayRateCap", { mbps: rateMbps.toFixed(0) })}
                      </span>
                    )}
                  </div>
                  {quotaBytes > 0 && (
                    <div className="space-y-1 pt-0.5">
                      <div className="flex items-center justify-between text-[10px] text-gray-400">
                        <span>
                          {t("goLan.quotaText", {
                            used: fmtQuotaBytes(usedBytes),
                            total: fmtQuotaBytes(quotaBytes),
                          })}
                        </span>
                        <span className="font-mono tabular-nums">{quotaPct.toFixed(0)}%</span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-border/80">
                        <div
                          className={clsx(
                            "h-full rounded-full transition-all",
                            quotaPct >= 90
                              ? "bg-red-400"
                              : quotaPct >= 70
                                ? "bg-amber-400"
                                : "bg-emerald-400",
                          )}
                          style={{ width: `${Math.max(quotaPct > 0 ? 3 : 0, quotaPct)}%` }}
                        />
                      </div>
                    </div>
                  )}
                </div>
              );
            })()}

            <label className="block">
              <span className="mb-1 block text-xs text-gray-400">
                {t("goLan.managedServer")}
              </span>
              <input
                value={form.managedServer}
                onChange={(e) => patch({ managedServer: e.target.value })}
                placeholder={MANAGED_SERVER_DEFAULT}
                className="w-full rounded-md border border-border bg-surface px-2 py-1.5 text-xs text-gray-200 placeholder-gray-600 focus:border-accent focus:outline-none"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs text-gray-400">
                {t("goLan.deviceCode")}
              </span>
              <input
                value={form.deviceCode}
                onChange={(e) => patch({ deviceCode: e.target.value })}
                placeholder={t("goLan.deviceCodePlaceholder")}
                className="w-full rounded-md border border-border bg-surface px-2 py-1.5 font-mono text-xs text-gray-200 placeholder-gray-600 focus:border-accent focus:outline-none"
              />
            </label>

            {/* 分场景穿透选路策略 */}
            <div className="space-y-1.5">
              <span className="block text-xs text-gray-400">
                {t("goLan.policyLabel")}
              </span>
              <div className="grid grid-cols-3 gap-1 rounded-lg bg-surface-hover p-1 text-[11px]">
                {(
                  [
                    ["auto", "goLan.policy.auto"],
                    ["p2p_only", "goLan.policy.p2pOnly"],
                    ["relay_only", "goLan.policy.relayOnly"],
                  ] as [GoLanTransportPolicy, string][]
                ).map(([val, key]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => patch({ transportPolicy: val })}
                    className={clsx(
                      "rounded py-1.5 font-medium transition-colors",
                      form.transportPolicy === val
                        ? "bg-accent text-white"
                        : "text-gray-400 hover:text-gray-200",
                    )}
                  >
                    {t(key)}
                  </button>
                ))}
              </div>
              <p className="text-[11px] leading-snug text-gray-500">
                {form.transportPolicy === "p2p_only"
                  ? t("goLan.policyHint.p2pOnly")
                  : form.transportPolicy === "relay_only"
                    ? t("goLan.policyHint.relayOnly")
                    : t("goLan.policyHint.auto")}
              </p>
            </div>

            <label className="block">
              <span className="mb-1 block text-xs text-gray-400">
                {t("goLan.lanCidrs")}
              </span>
              <textarea
                value={form.lanCidrs}
                onChange={(e) => patch({ lanCidrs: e.target.value })}
                placeholder={t("goLan.lanCidrsPlaceholder")}
                rows={2}
                className="w-full resize-none rounded-md border border-border bg-surface px-2 py-1.5 font-mono text-xs text-gray-200 placeholder-gray-600 focus:border-accent focus:outline-none"
              />
            </label>
            <button
              type="button"
              onClick={handleSyncManaged}
              disabled={syncing}
              className="w-full rounded-md border border-accent/40 bg-accent/10 px-3 py-2 text-xs font-medium text-accent transition-colors hover:bg-accent/20 disabled:opacity-50"
            >
              {syncing ? t("goLan.syncing") : t("goLan.syncNow")}
            </button>
            {syncFeedback && (
              <div
                role="status"
                aria-live="polite"
                className={clsx(
                  "flex items-start gap-1.5 rounded-md border px-2.5 py-2 text-[11px] leading-relaxed break-words",
                  syncFeedback.ok
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                    : "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400",
                )}
              >
                {syncFeedback.ok ? (
                  <CheckCircle2 size={14} className="mt-0.5 shrink-0" />
                ) : (
                  <XCircle size={14} className="mt-0.5 shrink-0" />
                )}
                <span className="min-w-0 flex-1 whitespace-pre-wrap">
                  {syncFeedback.message}
                </span>
              </div>
            )}
          </>
        )}

        {/* 启用开关 */}
        <div className="flex items-center justify-between rounded-lg border border-border bg-surface px-3 py-2">
          <span className="text-xs text-gray-300">{t("goLan.enable")}</span>
          <Switch
            checked={form.enabled}
            onChange={(v) => patchAndSave({ enabled: v })}
          />
        </div>
        {/* 【APP52 任务3】非标准 WireGuard 配置内联红色提示 */}
        {wgHint && form.mode === "manual" && form.method === "wg" && !isStandardWgForm(form) && (
          <p className="px-1 text-[11px] font-medium leading-relaxed text-red-500 dark:text-red-400">
            {t("goLan.errNotStandardWg")}
          </p>
        )}

        {/* 【APP50 任务2】On-Demand 局域网直连：自适应高度两行卡片，
            标题与开关一行、完整说明文字独占一行，杜绝边框压住文字 */}
        <div className="rounded-xl border border-border bg-surface-elevated p-3.5">
          <div className="flex items-center justify-between gap-3">
            <span className="text-[13px] font-semibold text-gray-200">
              {t("goLan.bypassTitle")}
            </span>
            <Switch
              checked={form.bypassOnLocalLan}
              onChange={(v) => patchAndSave({ bypassOnLocalLan: v })}
            />
          </div>
          <p className="mt-2 text-[11px] leading-relaxed text-gray-500">
            {t("goLan.bypassHint")}
          </p>
        </div>

        {/* 【APP40 任务1】内网服务连通性检测：强制 IP:端口，前端先校验格式 */}
        <div className="rounded-lg border border-border bg-surface px-3 py-2">
          <span className="mb-1.5 block text-xs text-gray-400">
            {t("goLan.testTitle")}
          </span>
          <div className="flex gap-2">
            <input
              value={form.probeTarget}
              onChange={(e) => patch({ probeTarget: e.target.value })}
              placeholder={t("goLan.testPlaceholder")}
              className="min-w-0 flex-1 rounded-md border border-border bg-surface px-2 py-1.5 font-mono text-xs text-gray-200 focus:border-accent focus:outline-none"
            />
            <button
              onClick={handleProbe}
              disabled={probing || !form.probeTarget.trim()}
              className="shrink-0 rounded-md border border-accent/40 bg-accent/10 px-3 py-1.5 text-xs font-medium text-accent transition-colors hover:bg-accent/20 disabled:opacity-50"
            >
              {probing ? t("logs.probing") : t("logs.probe")}
            </button>
          </div>
          {probeMsg && (
            <div
              className={clsx(
                "mt-1.5 text-[11px]",
                probeOk === true
                  ? "text-emerald-400"
                  : probeOk === false
                    ? "text-red-400"
                    : "text-gray-400",
              )}
            >
              {probeMsg}
            </div>
          )}
        </div>
        </div>
        </div>

        {/* 底部操作栏（固定，永不被屏幕底部截断） */}
        <div className="flex shrink-0 gap-2 border-t border-border bg-surface px-4 py-3">
          {/* 【APP63 任务3.1】取消按钮：无条件同步关闭，即使 saving 卡死也能退出 */}
          {!inline && (
            <button
              type="button"
              onClick={handleForceClose}
              className="pressable flex-1 rounded-md border border-border bg-surface px-3 py-2 text-xs font-medium text-gray-300 transition-colors hover:bg-surface-hover"
            >
              {t("common.cancel")}
            </button>
          )}
          <button
            type="button"
            onClick={handleSave}
            disabled={busy}
            className={clsx(
              "pressable rounded-md bg-accent px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-accent-hover disabled:opacity-50",
              inline ? "ml-auto min-w-[140px]" : "flex-1",
            )}
          >
            {busy ? t("goLan.saving") : t("goLan.saveConfig")}
          </button>
        </div>
      </div>
  );

  if (inline) {
    return panelNode;
  }

  const modalNode = (
    <div
      className="modal-overlay pointer-events-auto fixed inset-0 z-[999] flex touch-manipulation items-center justify-center bg-black/60 backdrop-blur-sm"
      onClick={handleForceClose}
    >
      {panelNode}
    </div>
  );

  return typeof document !== "undefined"
    ? createPortal(modalNode, document.body)
    : modalNode;
}

export default memo(GoLanModal);
