import { create } from "zustand";

import { useCoreStore } from "@/stores/core";
import {
  activatePro,
  deactivateLicenseDevice,
  getEntitlement,
  getRevokeReason,
  pollLicenseStatus,
  refreshEntitlement,
  syncLicenseSeats,
  type Entitlement,
} from "@/api/ipc";

/** 授权被剥夺的原因：unbound=设备被官网解绑，expired=授权到期；
 *  alpha_unbound / alpha_expired = Alpha 内测设备失效 / 内测到期（APC 任务5） */
export type RevokeReason =
  | "unbound"
  | "expired"
  | "alpha_unbound"
  | "alpha_expired"
  | "deactivated"
  | null;

const INACTIVE: Entitlement = {
  status: "inactive",
  kind: null,
  expiresAt: null,
  source: null,
  lastVerifiedAt: 0,
  plan: null,
  maxSeats: null,
  usedSeats: null,
  syncAvailable: false,
  alpha: false,
  includedMajor: null,
  versionInScope: null,
  buyoutOutOfScope: false,
};

/** 可使用 Pro：与后端 EntitlementStatus::is_unlocked 严格同源：
 *  status=active、未超出买断版本范围且方案允许（试用版必须持有未过期 expiresAt）。 */
const unlockedOf = (e: Entitlement) => {
  if (e.status !== "active") return false;
  if (e.buyoutOutOfScope) return false;
  const plan = (e.plan ?? "").trim().toLowerCase();
  if (plan === "basic" || plan === "none") return false;
  if (plan === "free") {
    return typeof e.expiresAt === "number" && Date.now() < e.expiresAt * 1000;
  }
  return true;
};

/* 【APP43 任务1.3】Pro 激活态的本地镜像：
   任何 IPC 超时 / 轮询异常 / 切页都绝不允许把已激活的 proUnlocked 重置为 false。
   只有「用户主动反向激活」或后端明确返回 expired/inactive 才落盘为 false。 */
const PRO_CACHE_KEY = "prism_pro_active_cache";

function readProCache(): boolean {
  try {
    const raw = localStorage.getItem(PRO_CACHE_KEY);
    if (!raw) return false;
    if (raw === "1") return true;
    const parsed = JSON.parse(raw) as { ok?: number; exp?: number | null };
    if (parsed.ok !== 1) return false;
    if (typeof parsed.exp === "number" && Date.now() >= parsed.exp * 1000) {
      localStorage.removeItem(PRO_CACHE_KEY);
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function writeProCache(unlocked: boolean, expiresAt?: number | null) {
  try {
    if (unlocked) {
      localStorage.setItem(
        PRO_CACHE_KEY,
        JSON.stringify({ ok: 1, exp: expiresAt ?? null }),
      );
    } else {
      localStorage.removeItem(PRO_CACHE_KEY);
    }
  } catch {
    /* 隐私模式/配额写满：忽略，不影响主流程 */
  }
}

/** 前端本地到期巡检定时器（15 秒，后台跳过）；后端另有 10 秒巡检做最终收口 */
let expiryTimer: ReturnType<typeof setInterval> | null = null;
/** 在线复核单飞锁 + 15 秒最小冷却间隔，杜绝 visibilitychange / focus / 定时器并发打出多次 /api/license/status */
let pollStatusInFlight: Promise<void> | null = null;
let lastPollStatusAtMs = 0;
const POLL_STATUS_COOLDOWN_MS = 15_000;

interface ProState {
  entitlement: Entitlement;
  /** 首次状态拉取完成（避免启动瞬间误弹 Pro 窗） */
  ready: boolean;
  unlocked: boolean;
  busy: boolean;
  error: string | null;
  /** 授权被剥夺的原因（unbound/expired）；重新激活成功后自动清空 */
  revokeReason: RevokeReason;

  init: () => Promise<void>;
  setEntitlement: (e: Entitlement) => void;
  setRevokeReason: (r: RevokeReason) => void;
  /** email 必填：服务端强制 License Key + 注册邮箱联合校验 */
  activate: (licenseKey: string, email?: string) => Promise<boolean>;
  refresh: () => Promise<void>;
  /** 【ACP7 任务2】只同步席位实时值（打开授权信息弹窗时调用），绝不影响解锁态 */
  syncSeats: () => Promise<void>;
  /** 【APC4】解绑本机（反激活）：失败时保留本地授权，绝不乐观清空 */
  deactivateDevice: () => Promise<void>;
  /** 【APC4】前台 60s 在线复核；断网/429 静默保持当前授权 */
  pollStatus: () => Promise<void>;
  /** 本地到期检查：到点立即锁定 UI 并同步后端终止 Pro 功能 */
  checkExpiry: () => Promise<void>;
}

export const useProStore = create<ProState>((set, get) => ({
  entitlement: INACTIVE,
  ready: false,
  // 启动瞬间先读本地镜像：即便后端 IPC 因锁竞争/超时报错，也不会误判掉授权
  unlocked: readProCache(),
  busy: false,
  error: null,
  revokeReason: null,

  init: async () => {
    try {
      const e = await getEntitlement();
      const unlocked = unlockedOf(e);
      writeProCache(unlocked, e.expiresAt);
      set({ entitlement: e, unlocked, ready: true });
      // 重启后按落盘原因还原横幅：解绑 ≠ 到期，严禁统一显示成「已到期」
      if (!unlocked) {
        try {
          const reason = await getRevokeReason();
          if (reason) set({ revokeReason: reason });
        } catch {
          /* 读取失败按无横幅处理，不影响主流程 */
        }
      }
    } catch (err) {
      console.error("get entitlement failed:", err);
      // 【APP43】异常兜底：保持原有（含本地镜像）授权态，绝不置 false
      set({ ready: true });
    }
    // 前端本地双重定时器：前台每 15 秒比对一次到期时间（后台跳过；后端另有 10 秒巡检收口）
    if (!expiryTimer) {
      expiryTimer = setInterval(() => {
        if (document.visibilityState !== "visible") return;
        void useProStore.getState().checkExpiry();
      }, 15000);
    }
  },

  checkExpiry: async () => {
    const { entitlement, unlocked, ready } = get();
    if (!ready || !unlocked) return;
    const exp = entitlement.expiresAt;
    // 买断版 expiresAt 为 null，永久有效
    if (!exp || Date.now() < exp * 1000) return;

    // 到点：本地立即锁定，再同步后端（后端会把 license.dat 落盘为 expired
    // 并终止 Go AIM / Go Lan / Go Cus 与内核 Pro 路由）
    writeProCache(false);
    set({
      entitlement: { ...entitlement, status: "expired" },
      unlocked: false,
      revokeReason: "expired",
    });
    try {
      const e = await refreshEntitlement();
      set({ entitlement: e, unlocked: unlockedOf(e) });
    } catch {
      // 离线时后端已按本地到期判定锁定，网络错误忽略
    }
  },

  setEntitlement: (e) => {
    const unlocked = unlockedOf(e);
    writeProCache(unlocked, e.expiresAt);
    set({
      entitlement: e,
      unlocked,
      error: null,
      // 重新激活成功（unlocked）→ 立即清除解绑/到期横幅；
      // 状态为 expired 时归因到「授权到期」；其余（含解绑后的 inactive）
      // 保留后端 pro://revoked 已写入的原因，避免横幅被误清。
      revokeReason: unlocked
        ? null
        : e.status === "expired"
          ? "expired"
          : get().revokeReason,
    });
  },

  setRevokeReason: (r) => set({ revokeReason: r }),

  activate: async (licenseKey, email) => {
    set({ busy: true, error: null });
    try {
      // 服务端要求「License Key + 注册邮箱」联合校验（两者必填）；
      // 缺项时后端会在本地拦截并返回明确错误，不会发起无效请求。
      const e = await activatePro(licenseKey, email ?? "");
      writeProCache(unlockedOf(e), e.expiresAt);
      set({ entitlement: e, unlocked: unlockedOf(e), busy: false });
      return unlockedOf(e);
    } catch (err) {
      // 保留完整错误文本（429 限流时含 retry_after，UI 需解析）
      const message =
        typeof err === "string"
          ? err
          : err instanceof Error
            ? err.message
            : String(err);
      set({ busy: false, error: message || "激活失败" });
      return false;
    }
  },

  refresh: async () => {
    set({ busy: true, error: null });
    try {
      const e = await refreshEntitlement();
      writeProCache(unlockedOf(e), e.expiresAt);
      set({ entitlement: e, unlocked: unlockedOf(e), busy: false });
    } catch (err) {
      // 【APP43】刷新失败（超时/断网）：保留当前授权态，绝不清除 Pro
      set({ busy: false, error: String(err) });
    }
  },

  syncSeats: async () => {
    // 【ACP7 任务2】打开授权信息弹窗与前台轮询时拉取最新 used/max 与管理后台同步字段；
    // 仅合并展示与同步字段，瞬态失败绝不影响现有解锁态。
    try {
      const e = await syncLicenseSeats();
      const cur = get().entitlement;
      set({
        entitlement: {
          ...cur,
          plan: e.plan ?? cur.plan,
          kind: e.kind ?? cur.kind,
          expiresAt: e.expiresAt !== undefined ? e.expiresAt : cur.expiresAt,
          maxSeats: e.maxSeats ?? cur.maxSeats,
          usedSeats: e.usedSeats ?? cur.usedSeats,
          syncAvailable: e.syncAvailable,
          alpha: e.alpha,
          includedMajor: e.includedMajor ?? cur.includedMajor,
          purchasedVersion: e.purchasedVersion ?? cur.purchasedVersion,
          lastVerifiedAt: e.lastVerifiedAt || cur.lastVerifiedAt,
        },
      });
    } catch {
      /* 断网/未激活：静默保留现有席位 */
    }
  },

  deactivateDevice: async () => {
    // 【APC4】必须先服务端解绑成功（200/404）才允许清本地授权；
    // 网络失败 / 403 / 429 直接抛出，保留 Pro 与 Pro 开关，避免误清。
    const e = await deactivateLicenseDevice();
    const core = useCoreStore.getState();
    if (core.goAimStatus) {
      core.setGoAimStatus({
        ...core.goAimStatus,
        enabled: false,
        lockedNode: null,
      });
    }
    if (core.goLanSettings) {
      core.setGoLanSettings({ ...core.goLanSettings, enabled: false });
    }
    if (core.goCusSettings) {
      core.setGoCusSettings({ ...core.goCusSettings, enabled: false });
    }
    writeProCache(unlockedOf(e));
    set({
      entitlement: e,
      unlocked: unlockedOf(e),
      revokeReason: "deactivated",
      error: null,
    });
  },

  pollStatus: async () => {
    // 【APC4】60s 在线复核：单飞 + 15s 冷却去重，杜绝唤醒瞬间并发 3~4 次重复验签；
    // 只有后端确认剥夺（解绑/到期）才落锁定；异常（断网 / 429）静默忽略。
    if (pollStatusInFlight) return pollStatusInFlight;
    const now = Date.now();
    if (now - lastPollStatusAtMs < POLL_STATUS_COOLDOWN_MS) return;
    lastPollStatusAtMs = now;
    pollStatusInFlight = (async () => {
      try {
        const before = get().unlocked;
        const e = await pollLicenseStatus();
        const unlocked = unlockedOf(e);
        if (before && !unlocked) {
          const reason = (await getRevokeReason()) ?? "expired";
          writeProCache(false);
          set({ entitlement: e, unlocked: false, revokeReason: reason });
        } else {
          writeProCache(unlocked, e.expiresAt);
          set({ entitlement: e, unlocked });
        }
      } catch {
        /* 静默：下一轮 60s 再试 */
      } finally {
        pollStatusInFlight = null;
      }
    })();
    return pollStatusInFlight;
  },
}));
