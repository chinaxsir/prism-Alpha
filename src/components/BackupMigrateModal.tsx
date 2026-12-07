import { useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  Check,
  CheckCircle2,
  Cloud,
  Copy,
  Download,
  FileKey2,
  Lock,
  Upload,
  X,
} from "lucide-react";
import clsx from "clsx";

import {
  exportEncryptedBackup,
  importEncryptedBackup,
  inspectEncryptedBackup,
  type BackupExportResult,
  type BackupInspectResult,
  type BackupSections,
} from "@/api/ipc";
import { toast } from "@/components/ui/Toast";
import { useTranslation } from "@/i18n";
import { useProStore } from "@/stores/pro";

interface Props {
  open: boolean;
  onClose: () => void;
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
    const blob = new Blob([content], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    // 移动端 WebView 不支持 blob 下载时回退剪贴板与本地落盘路径
  }
}

export default function BackupMigrateModal({ open, onClose }: Props) {
  const { t } = useTranslation();
  const entitlement = useProStore((s) => s.entitlement);
  const proUnlocked = useProStore((s) => s.unlocked);

  const [tab, setTab] = useState<"export" | "import">("export");
  const [sections, setSections] = useState<BackupSections>({ ...DEFAULT_SECTIONS });

  // Export state
  const [expPass, setExpPass] = useState("");
  const [expConfirm, setExpConfirm] = useState("");
  const [exporting, setExporting] = useState(false);
  const [exported, setExported] = useState<BackupExportResult | null>(null);
  const [copiedExp, setCopiedExp] = useState(false);

  // Import state
  const [impContent, setImpContent] = useState("");
  const [impFileName, setImpFileName] = useState("");
  const [impPass, setImpPass] = useState("");
  const [impMode, setImpMode] = useState<"merge" | "replace">("merge");
  const [inspecting, setInspecting] = useState(false);
  const [preview, setPreview] = useState<BackupInspectResult | null>(null);
  const [importing, setImporting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  if (!open) return null;

  const toggleSection = (key: keyof BackupSections) => {
    setSections((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const anySectionSelected = Object.values(sections).some(Boolean);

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
      setErrorMsg(String(e));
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
      setErrorMsg(String(e));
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
      setErrorMsg(String(e));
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
        <div className="flex items-center justify-between border-b border-border px-5 py-3.5 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-accent/12 text-accent">
              <FileKey2 size={16} />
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
            className="rounded-lg p-1.5 text-text-muted hover:bg-surface-hover hover:text-text transition-colors"
          >
            <X size={16} />
          </button>
        </div>

        {/* 导出 / 导入 Tab */}
        <div className="px-5 pt-3.5 shrink-0">
          <div className="grid grid-cols-2 gap-1 rounded-xl bg-surface-hover p-1 text-xs">
            <button
              type="button"
              onClick={() => {
                setTab("export");
                setErrorMsg(null);
              }}
              className={clsx(
                "flex items-center justify-center gap-1.5 rounded-lg py-1.5 font-medium transition-colors",
                tab === "export"
                  ? "bg-accent text-white shadow-sm"
                  : "text-text-muted hover:text-text",
              )}
            >
              <Download size={13} />
              <span>{t("backup.tabExport")}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setTab("import");
                setErrorMsg(null);
              }}
              className={clsx(
                "flex items-center justify-center gap-1.5 rounded-lg py-1.5 font-medium transition-colors",
                tab === "import"
                  ? "bg-accent text-white shadow-sm"
                  : "text-text-muted hover:text-text",
              )}
            >
              <Upload size={13} />
              <span>{t("backup.tabImport")}</span>
            </button>
          </div>
        </div>

        <div className="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-3.5">
          {/* Pro 云同步状态条 */}
          {proUnlocked && entitlement.syncAvailable && (
            <div className="flex items-center gap-2 rounded-xl border border-emerald-500/25 bg-emerald-500/8 px-3 py-2 text-[11px] text-emerald-600 dark:text-emerald-400">
              <Cloud size={14} className="shrink-0" />
              <span>{t("backup.cloudSyncActive")}</span>
            </div>
          )}

          {/* 板块选择 */}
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

          {errorMsg && (
            <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-500 break-words">
              {errorMsg}
            </div>
          )}

          {tab === "export" ? (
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
                    <span>{t("backup.exportReady", { file: exported.fileName })}</span>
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
          ) : (
            <>
              <div className="space-y-2.5">
                <input
                  ref={fileRef}
                  type="file"
                  accept=".prismbak,.json,application/json,text/plain"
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
            </>
          )}
        </div>

        {/* 底栏 */}
        <div className="flex items-center justify-end gap-2 border-t border-border bg-surface/40 px-5 py-3 shrink-0">
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl border border-border bg-surface px-4 py-2 text-xs font-medium text-text-muted hover:bg-surface-hover hover:text-text"
          >
            {t("common.cancel")}
          </button>
          {tab === "export" ? (
            <button
              type="button"
              disabled={exporting || !anySectionSelected}
              onClick={() => void handleExport()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-accent px-4 py-2 text-xs font-medium text-white hover:bg-accent-hover disabled:opacity-50"
            >
              <Lock size={13} />
              <span>{exporting ? t("backup.exporting") : t("backup.exportBtn")}</span>
            </button>
          ) : (
            <button
              type="button"
              disabled={!preview || importing || !anySectionSelected}
              onClick={() => void handleImport()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-accent px-4 py-2 text-xs font-medium text-white hover:bg-accent-hover disabled:opacity-50"
            >
              <Upload size={13} />
              <span>{importing ? t("backup.importing") : t("backup.importBtn")}</span>
            </button>
          )}
        </div>
      </div>
    </div>
  );

  return typeof document !== "undefined" ? createPortal(modal, document.body) : modal;
}
