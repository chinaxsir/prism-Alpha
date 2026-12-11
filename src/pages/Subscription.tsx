import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent } from "react";
import { listen } from "@tauri-apps/api/event";
import { RefreshCw, Rss, Trash2, Pencil, Check, X, ScanLine, Plus, Folder } from "lucide-react";

import {
  deleteSubscription,
  importQrOrTextPayload,
  listSubscriptions,
  renameSubscription,
  setSubscriptionGroup,
  toggleSubscription,
  updateAllSubscriptions,
  updateSubscription,
  type ImportOutcome,
  type SubscriptionRecord,
} from "@/api/ipc";
import ManualNodeModal from "@/components/ManualNodeModal";
import QrScannerModal, { decodeQrFromBlob } from "@/components/QrScannerModal";
import EmptyState from "@/components/ui/EmptyState";
import Spinner from "@/components/ui/Spinner";
import Switch from "@/components/ui/Switch";
import { toast } from "@/components/ui/Toast";
import { useTranslation } from "@/i18n";
import { useProStore } from "@/stores/pro";
import { useCoreStore } from "@/stores/core";
import { isDesktop } from "@/pro/gating";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";
import { formatRelativeTime } from "@/utils/time";
import { formatBytes } from "@/utils/format";

function displayName(record: SubscriptionRecord): string {
  if (record.name) return record.name;
  try {
    return new URL(record.url).hostname;
  } catch {
    return record.url;
  }
}

export default function Subscription() {
  const { t, resolved: lang } = useTranslation();
  // 【APP-10 任务4】首帧直出全局 store 缓存（App 启动已水合），
  // 消除订阅启用开关切页闪烁；无缓存时回落空列表走原加载路径
  const [subs, setSubs] = useState<SubscriptionRecord[]>(
    () => useCoreStore.getState().subscriptions ?? [],
  );
  const [loading, setLoading] = useState(
    () => useCoreStore.getState().subscriptions == null,
  );
  const [url, setUrl] = useState("");
  // 【APP42 任务2.1】可选的订阅备注名（留空则展示机场域名）
  const [name, setName] = useState("");
  const [adding, setAdding] = useState(false);
  const [updatingUrl, setUpdatingUrl] = useState<string | null>(null);
  /// 【APP49 任务2.2】「全部更新」进行中标记
  const [updatingAll, setUpdatingAll] = useState(false);
  // 【APP47 任务2.2】订阅操作错误：文档流内联高对比横幅（不再用悬浮 Toast
  // 遮挡下方「添加并更新」按钮，且浅色外观下为深红字/浅红底，绝不白底白字）
  const [actionError, setActionError] = useState<string | null>(null);
  const [confirmUrl, setConfirmUrl] = useState<string | null>(null);
  // 行内重命名：正在编辑的 URL 与草稿值
  const [editingUrl, setEditingUrl] = useState<string | null>(null);
  const [draftName, setDraftName] = useState("");
  // 订阅分组：当前筛选分组与行内分组编辑态
  const [activeGroup, setActiveGroup] = useState<string>("__all__");
  const [editingGroupUrl, setEditingGroupUrl] = useState<string | null>(null);
  const [draftGroup, setDraftGroup] = useState("");
  // 【ACP7 任务1】扫码 / 手动节点双入口
  const [scanOpen, setScanOpen] = useState(false);
  const [manualOpen, setManualOpen] = useState(false);
  const [decodingQr, setDecodingQr] = useState(false);
  const desktopQrFileRef = useRef<HTMLInputElement | null>(null);
  const unlocked = useProStore((s) => s.unlocked);
  const desktop = isDesktop();

  const load = useCallback(async () => {
    try {
      const records = await listSubscriptions();
      setSubs(records ?? []);
      // 回写全局 store，保持后续切页首帧为最新值
      useCoreStore.getState().setSubscriptions(records ?? []);
    } catch (e) {
      console.error("load subscriptions failed:", e);
      toast.error(t("sub.loadFailed", { error: sanitizeUiErrorText(e, lang) }));
    } finally {
      setLoading(false);
    }
  }, [lang, t]);

  useEffect(() => {
    load();
    // 订阅云同步对账（新增/删除/空壳补拉）后端完成时静默刷新列表，
    // 无需用户手动下拉
    const unSubs = listen("subscriptions://changed", () => load());
    return () => {
      unSubs.then((f) => f());
    };
  }, [load]);

  const MANUAL_SUB_URL = "local://manual-nodes";

  const handleAdd = async () => {
    const trimmed = url.trim();
    if (!/^https?:\/\/.+/.test(trimmed)) {
      setActionError(t("sub.invalidUrl"));
      return;
    }
    // 免费版仅支持 1 条远程订阅（本地手动节点不占配额），超出时明确展示内联提示，绝不静默假死
    const remoteSubs = subs.filter((r) => r.url !== MANUAL_SUB_URL);
    const alreadyExists = remoteSubs.some((r) => r.url === trimmed);
    if (!unlocked && remoteSubs.length >= 1 && !alreadyExists) {
      setActionError(t("sub.freeSingleSubLimit"));
      return;
    }
    setAdding(true);
    setActionError(null);
    try {
      await updateSubscription(trimmed, name.trim() || null);
      toast.success(t("sub.added"));
      setUrl("");
      setName("");
      await load();
    } catch (e) {
      console.error("add subscription failed:", e);
      setActionError(sanitizeUiErrorText(e, lang));
    } finally {
      setAdding(false);
    }
  };

  /// 【ACP7 任务1】扫码 / 手动节点入口：
  /// - 桌面端「识别二维码」：在用户点击手势内同步触发系统原生图片选择器（兼容 macOS WKWebView），
  ///   选中二维码图片后直接离线解码并导入；
  /// - 移动端「扫码导入」：打开实时摄像头 + 相册识别弹窗；
  /// - 全平台「手动节点」：统一打开 ManualNodeModal（表单 + 粘贴），本地节点不占用免费版远程订阅配额。
  const openImport = (which: "scan" | "manual") => {
    setActionError(null);
    if (which === "scan") {
      if (desktop) {
        if (!decodingQr) {
          desktopQrFileRef.current?.click();
        }
      } else {
        setScanOpen(true);
      }
    } else {
      setManualOpen(true);
    }
  };

  /// 桌面端选图识别二维码并导入
  const handleDesktopQrFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || decodingQr) return;
    setDecodingQr(true);
    setActionError(null);
    try {
      const decoded = await decodeQrFromBlob(file);
      if (!decoded) {
        const msg = t("sub.scanNoCode");
        setActionError(msg);
        toast.error(msg);
        return;
      }
      const outcome = await importQrOrTextPayload(decoded, name.trim() || null);
      if (outcome.kind === "subscription") {
        toast.success(
          t("sub.importSubscriptionSuccess", { count: outcome.nodeCount }),
        );
      } else {
        toast.success(
          t("sub.importSuccess", {
            count: outcome.nodeCount,
            total: outcome.total,
          }),
        );
      }
      setName("");
      await load();
    } catch (err) {
      console.error("desktop qr image import failed:", err);
      const msg = sanitizeUiErrorText(err, lang);
      setActionError(msg);
      toast.error(t("sub.importFailed", { error: msg }));
    } finally {
      setDecodingQr(false);
    }
  };

  /// 导入成功后刷新订阅列表（全局 store 同步，切页首帧即最新）
  const handleImported = useCallback(
    async (_outcome: ImportOutcome) => {
      await load();
    },
    [load],
  );

  /// 【APP42 任务2.1】行内重命名：本地立即生效，Pro 用户静默上行云端
  const handleRename = async (record: SubscriptionRecord) => {
    const next = draftName.trim();
    setEditingUrl(null);
    const prev = (record.name ?? "").trim();
    if (next === prev) return;
    try {
      await renameSubscription(record.url, next);
      toast.success(t("sub.renamed"));
      await load();
    } catch (e) {
      console.error("rename subscription failed:", e);
      toast.error(sanitizeUiErrorText(e, lang));
    }
  };

  /// 设置订阅分组（空串表示清除分组）
  const handleSaveGroup = async (record: SubscriptionRecord, nextRaw?: string) => {
    const next = (nextRaw ?? draftGroup).trim();
    setEditingGroupUrl(null);
    const prev = (record.group ?? "").trim();
    if (next === prev) return;
    try {
      await setSubscriptionGroup(record.url, next || null);
      toast.success(t("sub.groupSaved"));
      await load();
    } catch (e) {
      toast.error(sanitizeUiErrorText(e, lang));
    }
  };

  const groupNames = useMemo(() => {
    const set = new Set<string>();
    for (const s of subs) {
      const g = (s.group ?? "").trim();
      if (g) set.add(g);
    }
    return Array.from(set);
  }, [subs]);

  const visibleSubs = useMemo(() => {
    if (activeGroup === "__all__") return subs;
    if (activeGroup === "__ungrouped__") return subs.filter((s) => !(s.group ?? "").trim());
    return subs.filter((s) => (s.group ?? "").trim() === activeGroup);
  }, [subs, activeGroup]);

  /// 【APP49 任务2.2】一键更新全部已启用订阅
  const handleUpdateAll = async () => {
    if (updatingAll) return;
    setUpdatingAll(true);
    setActionError(null);
    try {
      await updateAllSubscriptions();
      toast.success(t("sub.allUpdated"));
      await load();
    } catch (e) {
      console.error("update all subscriptions failed:", e);
      setActionError(sanitizeUiErrorText(e, lang));
    } finally {
      setUpdatingAll(false);
    }
  };

  const handleUpdate = async (record: SubscriptionRecord) => {
    if (updatingUrl) return;
    setUpdatingUrl(record.url);
    setActionError(null);
    try {
      await updateSubscription(record.url);
      toast.success(t("sub.updated"));
      await load();
    } catch (e) {
      console.error("update subscription failed:", e);
      setActionError(sanitizeUiErrorText(e, lang));
    } finally {
      setUpdatingUrl(null);
    }
  };

  const handleToggle = async (record: SubscriptionRecord) => {
    // 【APP51 任务1.3】0ms 乐观 UI：先本地翻转开关，再异步落盘
    const next = !record.enabled;
    const optimistic = subs.map((r) =>
      r.url === record.url ? { ...r, enabled: next } : r,
    );
    setSubs(optimistic);
    useCoreStore.getState().setSubscriptions(optimistic);
    try {
      await toggleSubscription(record.url, next);
      toast.success(t(record.enabled ? "sub.disabled" : "sub.enabled"));
      await load();
    } catch (e) {
      console.error("toggle subscription failed:", e);
      toast.error(sanitizeUiErrorText(e, lang));
      await load();
    }
  };

  const handleDelete = async (record: SubscriptionRecord) => {
    try {
      await deleteSubscription(record.url);
      toast.success(t("sub.deleted"));
      setConfirmUrl(null);
      await load();
    } catch (e) {
      console.error("delete subscription failed:", e);
      toast.error(sanitizeUiErrorText(e, lang));
    }
  };

  return (
    <div className="space-y-3.5">
      <h1 className="text-[20px] md:text-[22px] leading-tight font-bold tracking-tight">{t("sub.title")}</h1>

      {/* 【APP47 任务2.2】错误横幅：标准文档流、位于「添加订阅」卡片上方，
          浅色 深红字 #B91C1C + 浅红底 #FEF2F2 + 红框 #F87171；
          深色 亮红字 #FCA5A5 + 暗红底 #3B1219 + 红框 #EF4444 */}
      {actionError && (
        <div className="mb-3 flex items-start gap-2 rounded-xl border px-4 py-3 bg-[#FEF2F2] border-[#F87171] text-[#B91C1C] dark:bg-[#3B1219] dark:border-[#EF4444] dark:text-[#FCA5A5]">
          <span className="flex-1 text-[14px] font-semibold break-all">
            {actionError}
          </span>
          <button
            onClick={() => setActionError(null)}
            className="shrink-0 rounded p-1 text-[#B91C1C] dark:text-[#FCA5A5] hover:opacity-70"
            title={t("common.cancel")}
          >
            <X size={14} />
          </button>
        </div>
      )}

      {/* 添加订阅 */}
      <div className="prism-card card-sheen rounded-2xl p-3.5 sm:p-4">
        <h2 className="text-[15px] sm:text-[16px] font-bold text-text mb-2.5">{t("sub.addTitle")}</h2>
        {/* 双入口：全端并排双列展示，释放移动端首屏纵向高度 */}
        {desktop && (
          <input
            ref={desktopQrFileRef}
            type="file"
            accept="image/*"
            className="hidden"
            onChange={(e) => void handleDesktopQrFileChange(e)}
          />
        )}
        <div className="mb-2.5 grid grid-cols-2 gap-2">
          <button
            type="button"
            disabled={decodingQr}
            onClick={() => openImport("scan")}
            className="pressable flex min-w-0 items-center justify-center gap-1.5 rounded-xl border border-border bg-surface-elevated/80 px-3 py-2 text-[13px] font-semibold text-text transition-colors hover:border-accent/50 hover:bg-surface-hover hover:text-accent disabled:opacity-60"
          >
            {decodingQr ? <Spinner size={14} /> : <ScanLine size={15} className="shrink-0" />}
            <span className="truncate">
              {decodingQr
                ? t("sub.scanningImage")
                : desktop
                  ? t("sub.scanQrDesktop")
                  : t("sub.scanQr")}
            </span>
          </button>
          <button
            type="button"
            onClick={() => openImport("manual")}
            className="pressable flex min-w-0 items-center justify-center gap-1.5 rounded-xl border border-border bg-surface-elevated/80 px-3 py-2 text-[13px] font-semibold text-text transition-colors hover:border-accent/50 hover:bg-surface-hover hover:text-accent"
          >
            <Plus size={15} className="shrink-0" />
            <span className="truncate">{t("sub.manualNode")}</span>
          </button>
        </div>
        <div className="flex flex-col gap-2 md:flex-row">
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t("sub.namePlaceholder")}
            maxLength={40}
            className="w-full md:w-48 h-10 px-3.5 rounded-xl bg-surface-elevated/80 border border-border focus:border-accent outline-none text-sm transition-colors"
          />
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder={t("sub.urlPlaceholder")}
            className="flex-1 h-10 px-3.5 rounded-xl bg-surface-elevated/80 border border-border focus:border-accent outline-none text-sm transition-colors"
          />
          {/* 【APP47 任务2.2】实心高亮皇家蓝主按钮（杜绝发灰浅蓝底配暗字） */}
          <button
            onClick={handleAdd}
            disabled={adding || !url.trim()}
            className="pressable flex h-10 shrink-0 whitespace-nowrap items-center justify-center gap-2 px-5 rounded-xl bg-accent hover:bg-accent-hover transition-colors text-[14px] font-semibold text-white shadow-sm disabled:opacity-45"
          >
            {adding && <Spinner size={14} className="text-white" />}
            {adding ? t("sub.adding") : t("sub.addAndUpdate")}
          </button>
        </div>
      </div>

      {/* 订阅列表 */}
      <div className="prism-card rounded-2xl p-3.5 sm:p-4">
        <div className="mb-2.5 flex items-center justify-between gap-3">
          <h2 className="text-[15px] sm:text-[16px] font-bold text-text">
            {t("sub.myList", { count: subs.length })}
          </h2>
          {/* 【APP49 任务2.2】一键更新全部已启用订阅（多 UA + 本地代理/DoH 通道） */}
          {subs.length > 0 && (
            <button
              onClick={handleUpdateAll}
              disabled={updatingAll}
              className="pressable flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-xl bg-surface-elevated px-3 py-1.5 text-xs font-semibold text-text transition-colors hover:bg-accent/12 hover:text-accent disabled:opacity-50"
            >
              {updatingAll ? (
                <Spinner size={12} />
              ) : (
                <RefreshCw size={13} />
              )}
              {updatingAll ? t("sub.updatingAll") : t("sub.updateAll")}
            </button>
          )}
        </div>

        {/* 订阅分组筛选条：存在分组或多订阅时显示，单订阅零干扰 */}
        {!loading && subs.length > 0 && (groupNames.length > 0 || subs.length >= 2) && (
          <div className="mb-3.5 flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setActiveGroup("__all__")}
              className={`rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                activeGroup === "__all__"
                  ? "bg-accent text-white"
                  : "bg-surface-hover text-text-muted hover:text-text"
              }`}
            >
              {t("common.all")} ({subs.length})
            </button>
            {groupNames.map((g) => (
              <button
                key={g}
                type="button"
                onClick={() => setActiveGroup(g)}
                className={`rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                  activeGroup === g
                    ? "bg-accent text-white"
                    : "bg-surface-hover text-text-muted hover:text-text"
                }`}
              >
                {g} ({subs.filter((s) => (s.group ?? "").trim() === g).length})
              </button>
            ))}
            {groupNames.length > 0 && subs.some((s) => !(s.group ?? "").trim()) && (
              <button
                type="button"
                onClick={() => setActiveGroup("__ungrouped__")}
                className={`rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                  activeGroup === "__ungrouped__"
                    ? "bg-accent text-white"
                    : "bg-surface-hover text-text-muted hover:text-text"
                }`}
              >
                {t("sub.groupDefault")}
              </button>
            )}
          </div>
        )}

        {loading ? (
          <div className="flex justify-center py-10">
            <Spinner />
          </div>
        ) : subs.length === 0 ? (
          <EmptyState
            icon={<Rss size={32} />}
            title={t("sub.emptyTitle")}
            description={t("sub.emptyDesc")}
          />
        ) : (
          <div className="space-y-3">
            {visibleSubs.map((record) => (
              <div
                key={record.url}
                className="flex flex-col gap-2.5 rounded-xl border border-border bg-surface-elevated/60 p-3.5 transition-colors hover:border-accent/35 md:flex-row md:items-center"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    {editingUrl === record.url ? (
                      <div className="flex items-center gap-1.5">
                        <input
                          autoFocus
                          value={draftName}
                          onChange={(e) => setDraftName(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") handleRename(record);
                            if (e.key === "Escape") setEditingUrl(null);
                          }}
                          placeholder={t("sub.namePlaceholder")}
                          maxLength={40}
                          className="w-40 rounded-md border border-accent bg-background px-2 py-1 text-sm outline-none"
                        />
                        <button
                          onClick={() => handleRename(record)}
                          className="rounded p-1 text-latency-good hover:bg-surface-card"
                          title={t("common.save")}
                        >
                          <Check size={13} />
                        </button>
                        <button
                          onClick={() => setEditingUrl(null)}
                          className="rounded p-1 text-gray-400 hover:bg-surface-card"
                          title={t("common.cancel")}
                        >
                          <X size={13} />
                        </button>
                      </div>
                    ) : (
                      <>
                        <span className="min-w-0 flex-1 truncate text-[16px] font-bold text-text">
                          {displayName(record)}
                        </span>
                        <button
                          onClick={() => {
                            setEditingUrl(record.url);
                            setDraftName(record.name ?? "");
                          }}
                          className="shrink-0 rounded p-1 text-gray-500 hover:bg-surface-card hover:text-accent"
                          title={t("sub.rename")}
                        >
                          <Pencil size={12} />
                        </button>
                      </>
                    )}
                    {record.enabled && (
                      <span className="shrink-0 rounded-full bg-emerald-500/12 px-2 py-0.5 text-[10.5px] font-semibold text-emerald-600 dark:text-emerald-400">
                        {t("sub.badgeEnabled")}
                      </span>
                    )}
                    {editingGroupUrl === record.url ? (
                      <div className="flex items-center gap-1 shrink-0">
                        <input
                          autoFocus
                          value={draftGroup}
                          onChange={(e) => setDraftGroup(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") void handleSaveGroup(record);
                            if (e.key === "Escape") setEditingGroupUrl(null);
                          }}
                          placeholder={t("sub.groupPlaceholder")}
                          maxLength={24}
                          className="w-24 rounded-md border border-accent bg-background px-1.5 py-0.5 text-[11px] outline-none"
                        />
                        <button
                          type="button"
                          onClick={() => void handleSaveGroup(record)}
                          className="rounded p-0.5 text-latency-good hover:bg-surface-card"
                          title={t("common.save")}
                        >
                          <Check size={12} />
                        </button>
                        <button
                          type="button"
                          onClick={() => setEditingGroupUrl(null)}
                          className="rounded p-0.5 text-gray-400 hover:bg-surface-card"
                          title={t("common.cancel")}
                        >
                          <X size={12} />
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => {
                          setEditingGroupUrl(record.url);
                          setDraftGroup(record.group ?? "");
                        }}
                        title={t("sub.groupEdit")}
                        className="inline-flex shrink-0 items-center gap-1 rounded-md border border-border bg-surface px-1.5 py-0.5 text-[10px] text-text-muted hover:border-accent/50 hover:text-accent transition-colors"
                      >
                        <Folder size={10} />
                        <span>{record.group?.trim() || t("sub.groupSet")}</span>
                      </button>
                    )}
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-gray-500">
                    {record.url}
                  </div>
                  <div className="mt-1 text-[11px] text-gray-500">
                    {t("sub.updatedAt", { time: formatRelativeTime(record.updatedAt) })}
                    {record.nodeCount != null && (
                      <span className="ml-2">
                        {t("sub.nodes", { count: record.nodeCount })}
                      </span>
                    )}
                  </div>
                  {/* 机场流量配额进度条（subscription-userinfo 下发才有） */}
                  {record.totalBytes != null && record.totalBytes > 0 && (() => {
                    const used =
                      (record.uploadBytes ?? 0) + (record.downloadBytes ?? 0);
                    const pct = Math.min(100, (used / record.totalBytes!) * 100);
                    const expired =
                      record.expireAt != null && record.expireAt * 1000 < Date.now();
                    const barColor =
                      expired || pct >= 90
                        ? "bg-latency-bad"
                        : pct >= 70
                          ? "bg-latency-medium"
                          : "bg-accent";
                    return (
                      <div className="mt-2 max-w-md">
                        <div className="flex items-center justify-between text-[11px] text-gray-400">
                          <span>
                            {t("sub.traffic", {
                              used: formatBytes(used),
                              total: formatBytes(record.totalBytes!),
                            })}
                          </span>
                          <span className="font-mono tabular-nums">
                            {pct.toFixed(0)}%
                          </span>
                        </div>
                        <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-border">
                          <div
                            className={`h-full rounded-full transition-all ${barColor}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                        {record.expireAt != null && (
                          <div className="mt-1 text-[11px] text-gray-500">
                            {expired
                              ? t("sub.expired")
                              : t("sub.expireAt", {
                                  date: new Date(
                                    record.expireAt * 1000
                                  ).toLocaleDateString(),
                                })}
                          </div>
                        )}
                      </div>
                    );
                  })()}
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  {/* 启停开关：停用后该订阅不参与配置合并 */}
                  <Switch
                    checked={record.enabled}
                    onChange={() => handleToggle(record)}
                    title={t(record.enabled ? "sub.toggleDisable" : "sub.toggleEnable")}
                  />
                  {record.url !== MANUAL_SUB_URL && (
                    <button
                      onClick={() => handleUpdate(record)}
                      disabled={updatingUrl === record.url}
                      className="flex items-center gap-1.5 rounded-lg bg-[#EEEEF0] dark:bg-[#2C2C2E] px-4 py-1.5 text-[14px] font-bold text-[#000000] dark:text-[#FFFFFF] active:opacity-70 transition-opacity disabled:opacity-50"
                    >
                      {updatingUrl === record.url ? (
                        <Spinner size={12} />
                      ) : (
                        <RefreshCw size={12} />
                      )}
                      {t("sub.update")}
                    </button>
                  )}

                  {confirmUrl === record.url ? (
                    <>
                      <button
                        onClick={() => handleDelete(record)}
                        className="rounded-lg bg-latency-bad/20 px-4 py-1.5 text-[14px] font-bold text-latency-bad hover:bg-latency-bad/30"
                      >
                        {t("sub.confirmDelete")}
                      </button>
                      <button
                        onClick={() => setConfirmUrl(null)}
                        className="rounded-lg bg-[#EEEEF0] dark:bg-[#2C2C2E] px-4 py-1.5 text-[14px] font-bold text-[#000000] dark:text-[#FFFFFF] active:opacity-70 transition-opacity"
                      >
                        {t("common.cancel")}
                      </button>
                    </>
                  ) : (
                    <button
                      onClick={() => setConfirmUrl(record.url)}
                      className="flex items-center gap-1.5 rounded-lg bg-[#EEEEF0] dark:bg-[#2C2C2E] px-4 py-1.5 text-[14px] font-bold text-[#000000] dark:text-[#FFFFFF] active:opacity-70 transition-opacity hover:text-latency-bad"
                    >
                      <Trash2 size={12} />
                      {t("common.delete")}
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 【ACP7 任务1】扫码 / 手动节点弹窗 */}
      <QrScannerModal
        open={scanOpen}
        onClose={() => setScanOpen(false)}
        onImported={handleImported}
      />
      <ManualNodeModal
        open={manualOpen}
        onClose={() => setManualOpen(false)}
        onImported={handleImported}
      />
    </div>
  );
}
