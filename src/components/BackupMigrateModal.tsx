import { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  Check,
  CheckCircle2,
  Cloud,
  CloudDownload,
  CloudUpload,
  Copy,
  Download,
  Lock,
  RefreshCw,
  Sparkles,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import clsx from "clsx";

import {
  deleteCloudBackup,
  exportEncryptedBackup,
  getCloudBackupStatus,
  importEncryptedBackup,
  inspectEncryptedBackup,
  pushCloudBackupNow,
  restoreCloudBackup,
  setCloudBackupAutoSync,
  type BackupExportResult,
  type BackupInspectResult,
  type BackupSections,
  type CloudBackupStatus,
} from "@/api/ipc";
import Switch from "@/components/ui/Switch";
import { toast } from "@/components/ui/Toast";
import { useTranslation } from "@/i18n";
import { useProStore } from "@/stores/pro";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";

interface Props {
  open: boolean;
  onClose: () => void;
  onOpenActivate?: () => void;
}

const DEFAULT_SECTIONS: BackupSections = {
  subscriptions: true,
  customRules: true,
  goLan: true,
  goCus: true,
  settings: true,
};

function triggerBrowserDownload(fileName: string, content: string) {
  try {
    const blob = new Blob([content], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    // 移动端 WebView 不支持 blob 下载时回退剪贴板与本地副本
  }
}

function formatSyncTime(isoOrUnix: string | number | null | undefined): string {
  if (!isoOrUnix) return "—";
  const d =
    typeof isoOrUnix === "number"
      ? new Date(isoOrUnix * 1000)
      : new Date(isoOrUnix);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString();
}

export default function BackupMigrateModal({ open, onClose, onOpenActivate }: Props) {
  const { t, resolved: lang } = useTranslation();
  const entitlement = useProStore((s) => s.entitlement);
  const proUnlocked = useProStore((s) => s.unlocked);

  const [tab, setTab] = useState<"cloud" | "export" | "import">("cloud");
  const [sections, setSections] = useState<BackupSections>({ ...DEFAULT_SECTIONS });

  // Cloud Sync state (Pro / Lifetime only)
  const [cloudLoading, setCloudLoading] = useState(false);
  const [cloudStatus, setCloudStatus] = useState<CloudBackupStatus | null>(null);
  const [cloudMode, setCloudMode] = useState<"merge" | "replace">("merge");
  const [cloudPushing, setCloudPushing] = useState(false);
  const [cloudPulling, setCloudPulling] = useState(false);
  const [cloudToggling, setCloudToggling] = useState(false);
  const [cloudClearArmed, setCloudClearArmed] = useState(false);
  const [cloudClearing, setCloudClearing] = useState(false);

  // Local Export state
  const [expPass, setExpPass] = useState("");
  const [expConfirm, setExpConfirm] = useState("");
  const [exporting, setExporting] = useState(false);
  const [exported, setExported] = useState<BackupExportResult | null>(null);
  const [copiedExp, setCopiedExp] = useState(false);

  // Local Import state
  const [impContent, setImpContent] = useState("");
  const [impFileName, setImpFileName] = useState("");
  const [impPass, setImpPass] = useState("");
  const [impMode, setImpMode] = useState<"merge" | "replace">("merge");
  const [inspecting, setInspecting] = useState(false);
  const [preview, setPreview] = useState<BackupInspectResult | null>(null);
  const [importing, setImporting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const refreshCloud = useCallback(async () => {
    setCloudLoading(true);
    setErrorMsg(null);
    try {
      const st = await getCloudBackupStatus();
      setCloudStatus(st);
    } catch (e) {
      setErrorMsg(sanitizeUiErrorText(e, lang));
    } finally {
      setCloudLoading(false);
    }
  }, [lang]);

  useEffect(() => {
    if (!open) return;
    setErrorMsg(null);
    setCloudClearArmed(false);
    void refreshCloud();
  }, [open, refreshCloud]);

  if (!open) return null;

  const isCloudEligible =
    cloudStatus?.eligible ??
    Boolean(
      proUnlocked &&
        entitlement.syncAvailable &&
        !entitlement.alpha &&
        (entitlement.plan === "pro" || entitlement.plan === "team"),
    );

  const toggleSection = (key: keyof BackupSections) => {
    setSections((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const anySectionSelected = Object.values(sections).some(Boolean);

  const handleToggleAutoSync = async (next: boolean) => {
    if (cloudToggling) return;
    setCloudToggling(true);
    setErrorMsg(null);
    try {
      const saved = await setCloudBackupAutoSync(next);
      setCloudStatus((prev) => (prev ? { ...prev, autoSync: saved } : prev));
      toast.success(t("settings.autoSaved"));
    } catch (e) {
      setErrorMsg(sanitizeUiErrorText(e, lang));
    } finally {
      setCloudToggling(false);
    }
  };

  const handleCloudPush = async () => {
    if (cloudPushing || !anySectionSelected) {
      if (!anySectionSelected) setErrorMsg(t("backup.errNoSection"));
      return;
    }
    setCloudPushing(true);
    setErrorMsg(null);
    try {
      const res = await pushCloudBackupNow(sections);
      toast.success(
        res.unchanged
          ? t("backup.cloudPushUnchanged")
          : t("backup.cloudPushOk", { rev: res.revision }),
      );
      await refreshCloud();
    } catch (e) {
      setErrorMsg(sanitizeUiErrorText(e, lang));
    } finally {
      setCloudPushing(false);
    }
  };

  const handleCloudPull = async () => {
    if (cloudPulling || !anySectionSelected) {
      if (!anySectionSelected) setErrorMsg(t("backup.errNoSection"));
      return;
    }
    setCloudPulling(true);
    setErrorMsg(null);
    try {
      const res = await restoreCloudBackup(cloudMode, sections);
      toast.success(
        t("backup.cloudPullOk", {
          subs: res.subscriptionsImported,
          rules: res.customRulesImported,
        }),
      );
      onClose();
    } catch (e) {
      setErrorMsg(sanitizeUiErrorText(e, lang));
    } finally {
      setCloudPulling(false);
    }
  };

  const handleCloudClear = async () => {
    if (!cloudClearArmed) {
      setCloudClearArmed(true);
      window.setTimeout(() => setCloudClearArmed(false), 4000);
      return;
    }
    setCloudClearing(true);
    setErrorMsg(null);
    try {
      await deleteCloudBackup();
      setCloudClearArmed(false);
      toast.success(t("backup.cloudCleared"));
      await refreshCloud();
    } catch (e) {
      setErrorMsg(sanitizeUiErrorText(e, lang));
    } finally {
      setCloudClearing(false);
    }
  };

  const handleExport = async () => {
    setErrorMsg(null);
    if (!anySectionSelected) {
      setErrorMsg(t("backup.errNoSection"));
      return;
    }
    if (expPass.trim().length < 4) {
      setErrorMsg(t("backup.errShortPass"));
      return;
    }
    if (expPass !== expConfirm) {
      setErrorMsg(t("backup.errPassMismatch"));
      return;
    }
    setExporting(true);
    try {
      const res = await exportEncryptedBackup(expPass, sections);
      setExported(res);
      triggerBrowserDownload(res.fileName, res.content);
      toast.success(t("backup.exportSuccess"));
    } catch (e) {
      setErrorMsg(sanitizeUiErrorText(e, lang));
    } finally {
      setExporting(false);
    }
  };

  const handleCopyBackup = async () => {
    if (!exported?.content) return;
    try {
      await navigator.clipboard.writeText(exported.content);
      setCopiedExp(true);
      toast.success(t("backup.copiedContent"));
      window.setTimeout(() => setCopiedExp(false), 1800);
    } catch {
      toast.error(t("common.copyFailed"));
    }
  };

  const handlePickFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setImpFileName(file.name);
    setPreview(null);
    setErrorMsg(null);
    const reader = new FileReader();
    reader.onload = () => {
      setImpContent(typeof reader.result === "string" ? reader.result : "");
    };
    reader.readAsText(file);
    e.target.value = "";
  };

  const handleInspect = async () => {
    setErrorMsg(null);
    if (!impContent.trim()) {
      setErrorMsg(t("backup.errEmptyContent"));
      return;
    }
    if (impPass.trim().length < 4) {
      setErrorMsg(t("backup.errShortPass"));
      return;
    }
    setInspecting(true);
    try {
      const res = await inspectEncryptedBackup(impContent, impPass);
      setPreview(res);
    } catch (e) {
      setPreview(null);
      setErrorMsg(sanitizeUiErrorText(e, lang));
    } finally {
      setInspecting(false);
    }
  };

  const handleImport = async () => {
    if (!preview) return;
    setErrorMsg(null);
    setImporting(true);
    try {
      const res = await importEncryptedBackup(impContent, impPass, impMode, sections);
      toast.success(
        t("backup.importSuccess", {
          subs: res.subscriptionsImported,
          rules: res.customRulesImported,
        }),
      );
      onClose();
    } catch (e) {
      setErrorMsg(sanitizeUiErrorText(e, lang));
    } finally {
      setImporting(false);
    }
  };

  const sectionItems: Array<{ key: keyof BackupSections; label: string; pro?: boolean }> = [
    { key: "subscriptions", label: t("backup.secSubs") },
    { key: "customRules", label: t("backup.secRules") },
    { key: "goLan", label: t("backup.secGoLan"), pro: true },
    { key: "goCus", label: t("backup.secGoCus"), pro: true },
    { key: "settings", label: t("backup.secSettings") },
  ];

  const showSectionPicker = tab !== "cloud" || isCloudEligible;

  const modal = (
    <div
      className="fixed inset-0 z-[95] flex items-center justify-center bg-black/60 backdrop-blur-sm p-4 pb-[calc(env(safe-area-inset-bottom,16px)+16px)]"
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="flex max-h-[86vh] w-full max-w-lg flex-col overflow-hidden rounded-2xl border border-border bg-surface-card shadow-2xl"
      >
        {/* 顶栏 */}
        <div className="flex items-center justify-between gap-3 border-b border-border px-5 py-3.5 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0 flex-1">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-accent/12 text-accent">
              <Cloud size={16} />
            </span>
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-text truncate">{t("backup.title")}</h3>
              <p className="text-[11px] text-text-muted truncate">{t("backup.subtitle")}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t("common.close")}
            className="shrink-0 rounded-lg p-1.5 text-text-muted hover:bg-surface-hover hover:text-text transition-colors"
          >
            <X size={16} />
          </button>
        </div>

        {/* 三态 Tab：云端同步 / 导出文件 / 导入恢复 */}
        <div className="px-5 pt-3.5 shrink-0">
          <div className="grid grid-cols-3 gap-1 rounded-xl bg-surface-hover p-1 text-xs">
            {(
              [
                { id: "cloud", label: t("backup.tabCloud"), icon: <Cloud size={13} /> },
                { id: "export", label: t("backup.tabExport"), icon: <Download size={13} /> },
                { id: "import", label: t("backup.tabImport"), icon: <Upload size={13} /> },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setTab(item.id);
                  setErrorMsg(null);
                }}
                className={clsx(
                  "flex items-center justify-center gap-1.5 rounded-lg py-1.5 font-medium transition-colors",
                  tab === item.id
                    ? "bg-accent text-white shadow-sm"
                    : "text-text-muted hover:text-text",
                )}
              >
                {item.icon}
                <span className="truncate">{item.label}</span>
              </button>
            ))}
          </div>
        </div>

        <div className="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-3.5">
          {errorMsg && (
            <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-500 break-words">
              {errorMsg}
            </div>
          )}

          {/* Tab 1：云端自动备份与同步（仅 Pro / 买断） */}
          {tab === "cloud" && (
            <>
              {!isCloudEligible ? (
                <div className="rounded-2xl border border-accent/25 bg-accent/6 p-4 space-y-3">
                  <div className="flex items-start gap-3">
                    <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-surge-amber/15 text-surge-amber">
                      <Sparkles size={17} />
                    </span>
                    <div className="min-w-0 space-y-1">
                      <div className="text-sm font-semibold text-text">
                        {t("backup.cloudProTitle")}
                      </div>
                      <p className="text-xs leading-relaxed text-text-muted">
                        {entitlement.alpha
                          ? t("backup.cloudAlphaDesc")
                          : t("backup.cloudProDesc")}
                      </p>
                    </div>
                  </div>
                  {!entitlement.alpha && onOpenActivate && (
                    <button
                      type="button"
                      onClick={() => {
                        onClose();
                        onOpenActivate();
                      }}
                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl bg-accent py-2.5 text-xs font-semibold text-white hover:bg-accent-hover transition-colors"
                    >
                      <Sparkles size={13} />
                      <span>{t("backup.cloudUpgradeBtn")}</span>
                    </button>
                  )}
                </div>
              ) : (
                <>
                  {/* 自动同步总开关 */}
                  <div className="flex items-center justify-between gap-3 rounded-xl border border-border bg-surface/60 px-3.5 py-3">
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-text">
                        {t("backup.cloudAutoTitle")}
                      </div>
                      <div className="mt-0.5 text-[11px] text-text-muted leading-relaxed">
                        {t("backup.cloudAutoDesc")}
                      </div>
                    </div>
                    <Switch
                      checked={Boolean(cloudStatus?.autoSync)}
                      disabled={cloudToggling || cloudStatus?.policyEnabled === false}
                      onChange={(v) => void handleToggleAutoSync(v)}
                    />
                  </div>

                  {/* 云端快照状态卡 */}
                  <div className="rounded-xl border border-border bg-surface/50 p-3.5 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className={clsx(
                            "h-2 w-2 rounded-full shrink-0",
                            cloudStatus?.policyEnabled === false
                              ? "bg-amber-500"
                              : cloudStatus?.exists
                                ? "bg-emerald-500"
                                : "bg-gray-400",
                          )}
                        />
                        <span className="font-semibold text-text truncate">
                          {cloudStatus?.policyEnabled === false
                            ? t("backup.cloudPolicyOff")
                            : cloudStatus?.exists
                              ? t("backup.cloudStatusReady")
                              : t("backup.cloudStatusEmpty")}
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {cloudStatus?.cloud && (
                          <span className="rounded-md bg-accent/12 px-1.5 py-0.5 font-mono text-[10px] text-accent">
                            {t("backup.cloudRev", { rev: cloudStatus.cloud.revision })}
                          </span>
                        )}
                        <button
                          type="button"
                          disabled={cloudLoading}
                          onClick={() => void refreshCloud()}
                          aria-label={t("common.refresh")}
                          className="rounded-md p-1 text-text-muted hover:bg-surface-hover hover:text-text disabled:opacity-50"
                        >
                          <RefreshCw size={12} className={cloudLoading ? "animate-spin" : ""} />
                        </button>
                      </div>
                    </div>

                    {cloudStatus?.exists && cloudStatus.cloud && (
                      <div className="space-y-1 pt-1 text-[11px] text-text-muted">
                        <div>
                          {t("backup.exportSummary", {
                            subs: cloudStatus.cloud.subsCount,
                            rules: cloudStatus.cloud.rulesCount,
                            lan: cloudStatus.cloud.golanCount,
                            cus: cloudStatus.cloud.gocusCount,
                          })}
                        </div>
                        {cloudStatus.cloud.deviceName && (
                          <div className="truncate">
                            {t("backup.cloudFromDevice", {
                              device: `${cloudStatus.cloud.deviceName}${
                                cloudStatus.cloud.platform ? ` (${cloudStatus.cloud.platform})` : ""
                              }`,
                            })}
                          </div>
                        )}
                        <div>
                          {t("backup.cloudUpdatedAt", {
                            time: formatSyncTime(cloudStatus.cloud.updatedAt),
                          })}
                        </div>
                      </div>
                    )}
                  </div>

                  {/* 恢复模式选择（存在云端备份时展示） */}
                  {cloudStatus?.exists && (
                    <div className="grid grid-cols-2 gap-1.5">
                      {(["merge", "replace"] as const).map((m) => (
                        <button
                          key={m}
                          type="button"
                          onClick={() => setCloudMode(m)}
                          className={clsx(
                            "rounded-lg border py-1.5 text-[11px] font-medium transition-colors",
                            cloudMode === m
                              ? "border-accent bg-accent text-white"
                              : "border-border bg-surface text-text-muted hover:text-text",
                          )}
                        >
                          {m === "merge" ? t("backup.modeMerge") : t("backup.modeReplace")}
                        </button>
                      ))}
                    </div>
                  )}
                </>
              )}
            </>
          )}

          {/* 板块选择（云端同步具备资格时、或导出/导入时显示） */}
          {showSectionPicker && (
            <div className="space-y-1.5">
              <div className="text-[11px] font-medium text-text-muted">
                {t("backup.selectSections")}
              </div>
              <div className="grid grid-cols-2 gap-2">
                {sectionItems.map((item) => (
                  <label
                    key={item.key}
                    className={clsx(
                      "flex cursor-pointer items-center gap-2 rounded-xl border px-3 py-2 text-xs transition-colors",
                      sections[item.key]
                        ? "border-accent/40 bg-accent/8 text-text"
                        : "border-border bg-surface text-text-muted",
                    )}
                  >
                    <input
                      type="checkbox"
                      checked={sections[item.key]}
                      onChange={() => toggleSection(item.key)}
                      className="accent-accent rounded"
                    />
                    <span className="truncate">{item.label}</span>
                    {item.pro && !proUnlocked && (
                      <Lock size={10} className="ml-auto shrink-0 text-text-muted" />
                    )}
                  </label>
                ))}
              </div>
            </div>
          )}

          {/* Tab 2：导出文件 */}
          {tab === "export" && (
            <>
              <div className="space-y-2">
                <input
                  type="password"
                  value={expPass}
                  onChange={(e) => setExpPass(e.target.value)}
                  placeholder={t("backup.passPlaceholder")}
                  className="w-full rounded-xl border border-border bg-surface px-3 py-2 text-xs text-text focus:border-accent focus:outline-none"
                />
                <input
                  type="password"
                  value={expConfirm}
                  onChange={(e) => setExpConfirm(e.target.value)}
                  placeholder={t("backup.passConfirmPlaceholder")}
                  className="w-full rounded-xl border border-border bg-surface px-3 py-2 text-xs text-text focus:border-accent focus:outline-none"
                />
                <p className="text-[11px] text-text-muted leading-relaxed">
                  {t("backup.aesHint")}
                </p>
              </div>

              {exported && (
                <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/8 p-3.5 space-y-2 text-xs">
                  <div className="flex items-center gap-2 font-semibold text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2 size={15} />
                    <span className="truncate">
                      {t("backup.exportReady", { file: exported.fileName })}
                    </span>
                  </div>
                  <div className="text-[11px] text-text-muted">
                    {t("backup.exportSummary", {
                      subs: exported.subscriptionsCount,
                      rules: exported.customRulesCount,
                      lan: exported.goLanProfilesCount,
                      cus: exported.goCusModulesCount,
                    })}
                  </div>
                  <div className="flex items-center gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => triggerBrowserDownload(exported.fileName, exported.content)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface px-3 py-1.5 text-[11px] font-medium text-text hover:bg-surface-hover"
                    >
                      <Download size={12} />
                      <span>{t("backup.downloadAgain")}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleCopyBackup()}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface px-3 py-1.5 text-[11px] font-medium text-text hover:bg-surface-hover"
                    >
                      {copiedExp ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                      <span>{t("backup.copyEncrypted")}</span>
                    </button>
                  </div>
                </div>
              )}
            </>
          )}

          {/* Tab 3：导入恢复 */}
          {tab === "import" && (
            <div className="space-y-2.5">
              <input
                ref={fileRef}
                type="file"
                accept=".prismbak,text/plain,application/octet-stream"
                onChange={handlePickFile}
                className="hidden"
              />
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => fileRef.current?.click()}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-accent/40 bg-accent/10 px-3.5 py-2 text-xs font-medium text-accent hover:bg-accent/20 transition-colors"
                >
                  <Upload size={13} />
                  <span>{t("backup.pickFile")}</span>
                </button>
                <span className="truncate text-[11px] text-text-muted">
                  {impFileName || t("backup.orPasteHint")}
                </span>
              </div>

              <textarea
                value={impContent}
                onChange={(e) => {
                  setImpContent(e.target.value);
                  setPreview(null);
                }}
                rows={3}
                placeholder={t("backup.pastePlaceholder")}
                className="w-full resize-none rounded-xl border border-border bg-surface p-2.5 font-mono text-[11px] text-text placeholder:text-text-muted/70 focus:border-accent focus:outline-none"
              />

              <div className="flex gap-2">
                <input
                  type="password"
                  value={impPass}
                  onChange={(e) => {
                    setImpPass(e.target.value);
                    setPreview(null);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void handleInspect();
                  }}
                  placeholder={t("backup.decryptPassPlaceholder")}
                  className="min-w-0 flex-1 rounded-xl border border-border bg-surface px-3 py-2 text-xs text-text focus:border-accent focus:outline-none"
                />
                <button
                  type="button"
                  disabled={inspecting || !impContent.trim() || impPass.trim().length < 4}
                  onClick={() => void handleInspect()}
                  className="shrink-0 rounded-xl border border-border bg-surface px-3.5 py-2 text-xs font-medium text-text hover:bg-surface-hover disabled:opacity-45"
                >
                  {inspecting ? t("backup.verifying") : t("backup.verifyBtn")}
                </button>
              </div>

              {preview && (
                <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/8 p-3.5 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                      {t("backup.verifiedTitle")}
                    </span>
                    <span className="font-mono text-[11px] text-text-muted">
                      v{preview.appVersion}
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-1.5 text-[11px] text-text-muted">
                    <span>{t("backup.secSubs")}: {preview.subscriptionsCount}</span>
                    <span>{t("backup.secRules")}: {preview.customRulesCount}</span>
                    <span>{t("backup.secGoLan")}: {preview.goLanProfilesCount}</span>
                    <span>{t("backup.secGoCus")}: {preview.goCusModulesCount}</span>
                  </div>
                  <div className="grid grid-cols-2 gap-1.5 pt-1">
                    {(["merge", "replace"] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() => setImpMode(m)}
                        className={clsx(
                          "rounded-lg border py-1.5 text-[11px] font-medium transition-colors",
                          impMode === m
                            ? "border-accent bg-accent text-white"
                            : "border-border bg-surface text-text-muted hover:text-text",
                        )}
                      >
                        {m === "merge" ? t("backup.modeMerge") : t("backup.modeReplace")}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* 底栏 */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border bg-surface/40 px-5 py-3 shrink-0">
          {tab === "cloud" && isCloudEligible && cloudStatus?.exists ? (
            <button
              type="button"
              disabled={cloudClearing}
              onClick={() => void handleCloudClear()}
              className={clsx(
                "inline-flex shrink-0 whitespace-nowrap items-center gap-1 rounded-xl px-2.5 py-2 text-[11px] font-medium transition-colors disabled:opacity-50",
                cloudClearArmed
                  ? "bg-red-500 text-white"
                  : "text-text-muted hover:text-red-500",
              )}
            >
              <Trash2 size={12} className="shrink-0" />
              <span>
                {cloudClearArmed ? t("backup.cloudClearConfirm") : t("backup.cloudClearBtn")}
              </span>
            </button>
          ) : (
            <div />
          )}

          <div className="flex items-center justify-end gap-2 ml-auto">
            {tab === "cloud" ? (
              isCloudEligible ? (
                <>
                  {cloudStatus?.exists && (
                    <button
                      type="button"
                      disabled={
                        cloudPulling ||
                        cloudPushing ||
                        !anySectionSelected ||
                        cloudStatus.policyEnabled === false
                      }
                      onClick={() => void handleCloudPull()}
                      className="inline-flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-xl border border-border bg-surface px-3 py-2 text-xs font-medium text-text hover:bg-surface-hover disabled:opacity-50 transition-colors"
                    >
                      <CloudDownload size={13} className="shrink-0" />
                      <span>
                        {cloudPulling ? t("backup.cloudPulling") : t("backup.cloudPullBtn")}
                      </span>
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={
                      cloudPushing ||
                      cloudPulling ||
                      !anySectionSelected ||
                      cloudStatus?.policyEnabled === false
                    }
                    onClick={() => void handleCloudPush()}
                    className="inline-flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-xl bg-accent px-3.5 py-2 text-xs font-medium text-white hover:bg-accent-hover disabled:opacity-50 transition-colors"
                  >
                    <CloudUpload size={13} className="shrink-0" />
                    <span>
                      {cloudPushing ? t("backup.cloudPushing") : t("backup.cloudPushBtn")}
                    </span>
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  onClick={onClose}
                  className="shrink-0 whitespace-nowrap rounded-xl border border-border bg-surface px-4 py-2 text-xs font-medium text-text-muted hover:bg-surface-hover hover:text-text transition-colors"
                >
                  {t("common.close")}
                </button>
              )
            ) : tab === "export" ? (
              <>
                <button
                  type="button"
                  onClick={onClose}
                  className="shrink-0 whitespace-nowrap rounded-xl border border-border bg-surface px-4 py-2 text-xs font-medium text-text-muted hover:bg-surface-hover hover:text-text transition-colors"
                >
                  {t("common.cancel")}
                </button>
                <button
                  type="button"
                  disabled={exporting || !anySectionSelected}
                  onClick={() => void handleExport()}
                  className="inline-flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-xl bg-accent px-4 py-2 text-xs font-medium text-white hover:bg-accent-hover disabled:opacity-50 transition-colors"
                >
                  <Download size={13} className="shrink-0" />
                  <span>{exporting ? t("backup.exporting") : t("backup.exportBtn")}</span>
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  onClick={onClose}
                  className="shrink-0 whitespace-nowrap rounded-xl border border-border bg-surface px-4 py-2 text-xs font-medium text-text-muted hover:bg-surface-hover hover:text-text transition-colors"
                >
                  {t("common.cancel")}
                </button>
                <button
                  type="button"
                  disabled={!preview || importing || !anySectionSelected}
                  onClick={() => void handleImport()}
                  className="inline-flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-xl bg-accent px-4 py-2 text-xs font-medium text-white hover:bg-accent-hover disabled:opacity-50 transition-colors"
                >
                  <Upload size={13} className="shrink-0" />
                  <span>{importing ? t("backup.importing") : t("backup.importBtn")}</span>
                </button>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );

  return typeof document !== "undefined" ? createPortal(modal, document.body) : modal;
}
