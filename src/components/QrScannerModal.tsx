import { useCallback, useEffect, useRef, useState, type DragEvent } from "react";
import { createPortal } from "react-dom";
import jsQR from "jsqr";
import { Camera, ImagePlus, QrCode, ScanLine, Upload, X } from "lucide-react";

import {
  captureScreenQrPng,
  importQrOrTextPayload,
  type ImportOutcome,
} from "@/api/ipc";
import Spinner from "@/components/ui/Spinner";
import { toast } from "@/components/ui/Toast";
import { useTranslation } from "@/i18n";
import { isDesktop, isMacOS } from "@/pro/gating";
import { sanitizeUiErrorText } from "@/utils/errorSanitizer";

interface Props {
  open: boolean;
  onClose: () => void;
  onImported: (outcome: ImportOutcome) => void;
}

/** 实时视频帧最大解码尺寸：移动端 1080p 缩到 640 足够流畅识别 */
const MAX_VIDEO_DECODE_EDGE = 640;

/** 静态图片/截屏多尺度解码阶梯（高密度订阅二维码先看高分辨率，再逐级降采样提升容错） */
const IMAGE_DECODE_EDGES = [2200, 1280, 720];

/** 【APC8 任务1】四类可区分相机失败：决定文案与是否可重试 */
export type CameraFailure =
  | "permission_denied"
  | "no_camera"
  | "insecure_context"
  | "start_failed";

/** 把 getUserMedia 的 DOMException 归一化为四类，避免只显示一串英文错误 */
function classifyCameraFailure(e: unknown): CameraFailure {
  const name = (e as { name?: string } | null)?.name ?? "";
  if (
    name === "NotAllowedError" ||
    name === "SecurityError" ||
    name === "PermissionDeniedError"
  ) {
    return "permission_denied";
  }
  if (
    name === "NotFoundError" ||
    name === "DevicesNotFoundError" ||
    name === "OverconstrainedError"
  ) {
    return "no_camera";
  }
  return "start_failed";
}

interface LoadedImageSource {
  source: CanvasImageSource;
  width: number;
  height: number;
  cleanup: () => void;
}

/** 兼容 WebView / Safari / 桌面端的图片解码加载（createImageBitmap 优先，失败自动回退 <img>） */
async function loadImageSource(blob: Blob): Promise<LoadedImageSource> {
  if (typeof createImageBitmap === "function") {
    try {
      const bitmap = await createImageBitmap(blob);
      return {
        source: bitmap,
        width: bitmap.width,
        height: bitmap.height,
        cleanup: () => bitmap.close?.(),
      };
    } catch {
      // 回落到 HTMLImageElement
    }
  }

  const url = URL.createObjectURL(blob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("image decode failed"));
      el.src = url;
    });
    return {
      source: img,
      width: img.naturalWidth || img.width,
      height: img.naturalHeight || img.height,
      cleanup: () => URL.revokeObjectURL(url),
    };
  } catch (err) {
    URL.revokeObjectURL(url);
    throw err;
  }
}

/** 多引擎图片二维码识别：
 *  1) 优先调用浏览器原生 BarcodeDetector（硬件加速，对倾斜/低对比二维码极稳）；
 *  2) 回退到多尺度 jsQR（2200 -> 1280 -> 720，同时尝试常规与反色模式）。 */
export async function decodeQrFromBlob(blob: Blob): Promise<string | null> {
  const loaded = await loadImageSource(blob);
  try {
    const { source, width, height } = loaded;
    if (width <= 0 || height <= 0) return null;

    // 1) 原生 BarcodeDetector（Android Chromium WebView / 新版 Safari / Chrome 支持）
    const DetectorCtor = (
      window as unknown as {
        BarcodeDetector?: new (opts?: { formats?: string[] }) => {
          detect(img: CanvasImageSource): Promise<Array<{ rawValue?: string }>>;
        };
      }
    ).BarcodeDetector;
    if (DetectorCtor) {
      try {
        const detector = new DetectorCtor({ formats: ["qr_code"] });
        const found = await detector.detect(source);
        const val = found.find((f) => f.rawValue?.trim())?.rawValue?.trim();
        if (val) return val;
      } catch {
        // 某些 WebView 构造或调用不支持 qr_code 时静默回退到 jsQR
      }
    }

    // 2) 多尺度 jsQR 扫描
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) throw new Error("canvas unavailable");

    const maxOrig = Math.max(width, height);
    const tried = new Set<string>();
    for (const edge of IMAGE_DECODE_EDGES) {
      const scale = Math.min(1, edge / maxOrig);
      const w = Math.max(1, Math.round(width * scale));
      const h = Math.max(1, Math.round(height * scale));
      const key = `${w}x${h}`;
      if (tried.has(key)) continue;
      tried.add(key);

      canvas.width = w;
      canvas.height = h;
      ctx.clearRect(0, 0, w, h);
      // 铺白底防止透明 PNG 二维码在黑色/透明像素上识别失败
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, w, h);
      ctx.drawImage(source, 0, 0, w, h);
      const image = ctx.getImageData(0, 0, w, h);
      const code = jsQR(image.data, w, h, { inversionAttempts: "attemptBoth" });
      if (code?.data?.trim()) {
        return code.data.trim();
      }
    }
    return null;
  } finally {
    loaded.cleanup();
  }
}

function base64PngToBlob(b64: string): Blob {
  const binary = atob(b64);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new Blob([bytes], { type: "image/png" });
}

/** 移动端摄像头逐级约束回落，兼容部分 Android 机型对 facingMode ideal/exact 抛 OverconstrainedError */
async function openMobileCameraStream(): Promise<MediaStream> {
  const media = navigator.mediaDevices;
  const attempts: MediaStreamConstraints[] = [
    { audio: false, video: { facingMode: { ideal: "environment" } } },
    { audio: false, video: { facingMode: "environment" } },
    { audio: false, video: true },
  ];
  let lastErr: unknown;
  for (const constraints of attempts) {
    try {
      return await media.getUserMedia(constraints);
    } catch (e) {
      lastErr = e;
      const name = (e as { name?: string } | null)?.name ?? "";
      // 权限明确被拒时立刻停止尝试，避免连弹多次系统框
      if (
        name === "NotAllowedError" ||
        name === "SecurityError" ||
        name === "PermissionDeniedError"
      ) {
        throw e;
      }
    }
  }
  throw lastErr ?? new Error("camera unavailable");
}

/**
 * 【ACP7 任务1】二维码导入弹窗：
 * - 移动端（iPhone / iPadOS / Android）：后置摄像头实时扫描 + 相册图片识别；
 * - 桌面端（macOS / Windows / Linux）：不调用摄像头，提供截屏框选二维码（macOS）、
 *   选取本地图片、拖拽图片以及 ⌘V / Ctrl+V 剪贴板截图直接识别。
 *
 * 识别成功后统一交给后端 `import_qr_or_text_payload` 智能解析导入。
 */
export default function QrScannerModal({ open, onClose, onImported }: Props) {
  const { t, resolved: lang } = useTranslation();
  const desktop = isDesktop();
  const mac = isMacOS();

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);
  const handledRef = useRef(false);
  const fileRef = useRef<HTMLInputElement | null>(null);
  const startingRef = useRef(false);
  const restartRef = useRef<(() => void) | null>(null);
  const cameraErrorRef = useRef<CameraFailure | null>(null);

  const [cameraError, setCameraError] = useState<CameraFailure | null>(null);
  const [cameraErrorDetail, setCameraErrorDetail] = useState("");
  const [starting, setStarting] = useState(!desktop);
  const [importing, setImporting] = useState(false);
  const [capturing, setCapturing] = useState(false);
  const [dragActive, setDragActive] = useState(false);

  const updateCameraError = useCallback((next: CameraFailure | null) => {
    cameraErrorRef.current = next;
    setCameraError(next);
  }, []);

  const stopCamera = useCallback(() => {
    if (rafRef.current != null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    streamRef.current?.getTracks().forEach((track) => track.stop());
    streamRef.current = null;
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
  }, []);

  /** 识别到内容 → 交给后端智能导入（一次性） */
  const handleDetected = useCallback(
    async (payload: string) => {
      const text = payload.trim();
      if (!text || handledRef.current) return;
      handledRef.current = true;
      stopCamera();
      setImporting(true);
      try {
        const outcome = await importQrOrTextPayload(text, null);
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
        onImported(outcome);
        onClose();
      } catch (e) {
        console.error("qr import failed:", e);
        toast.error(t("sub.importFailed", { error: sanitizeUiErrorText(e, lang) }));
        handledRef.current = false;
        onClose();
      } finally {
        setImporting(false);
      }
    },
    [lang, onClose, onImported, stopCamera, t],
  );

  /** 摄像头逐帧扫描（仅移动端） */
  const scanFrame = useCallback(() => {
    const video = videoRef.current;
    const canvas = canvasRef.current;
    if (!video || !canvas) return;
    if (video.readyState >= 2 && video.videoWidth > 0 && video.videoHeight > 0) {
      const scale = Math.min(
        1,
        MAX_VIDEO_DECODE_EDGE / Math.max(video.videoWidth, video.videoHeight),
      );
      const w = Math.max(1, Math.round(video.videoWidth * scale));
      const h = Math.max(1, Math.round(video.videoHeight * scale));
      if (canvas.width !== w) canvas.width = w;
      if (canvas.height !== h) canvas.height = h;
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      if (ctx) {
        ctx.drawImage(video, 0, 0, w, h);
        const image = ctx.getImageData(0, 0, w, h);
        const code = jsQR(image.data, w, h, { inversionAttempts: "dontInvert" });
        if (code?.data) {
          void handleDetected(code.data);
          return;
        }
      }
    }
    rafRef.current = requestAnimationFrame(scanFrame);
  }, [handleDetected]);

  // 仅移动端开启摄像头；桌面端绝不申请摄像头权限
  useEffect(() => {
    if (!open) return;
    handledRef.current = false;
    setImporting(false);
    setCapturing(false);
    setDragActive(false);
    updateCameraError(null);
    setCameraErrorDetail("");

    if (desktop) {
      setStarting(false);
      return;
    }

    setStarting(true);
    let cancelled = false;
    const start = async () => {
      if (cancelled || startingRef.current) return;
      startingRef.current = true;
      setStarting(true);
      updateCameraError(null);
      setCameraErrorDetail("");
      try {
        if (!window.isSecureContext) {
          updateCameraError("insecure_context");
          setStarting(false);
          return;
        }
        if (!navigator.mediaDevices?.getUserMedia) {
          updateCameraError("no_camera");
          setStarting(false);
          return;
        }
        const stream = await openMobileCameraStream();
        if (cancelled) {
          stream.getTracks().forEach((track) => track.stop());
          return;
        }
        streamRef.current = stream;
        const video = videoRef.current;
        if (video) {
          video.srcObject = stream;
          await video.play().catch(() => undefined);
        }
        setStarting(false);
        rafRef.current = requestAnimationFrame(scanFrame);
      } catch (e) {
        if (cancelled) return;
        const kind = classifyCameraFailure(e);
        updateCameraError(kind);
        setCameraErrorDetail(kind === "start_failed" ? String(e) : "");
        setStarting(false);
      } finally {
        startingRef.current = false;
      }
    };
    restartRef.current = () => {
      void start();
    };
    void start();

    return () => {
      cancelled = true;
      restartRef.current = null;
      startingRef.current = false;
      stopCamera();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, desktop]);

  // 移动端：仅当用户前往系统设置开启权限后切回 App（visibilitychange -> visible）时自动重试，
  // 不监听 window.focus，避免与系统权限弹窗/相册选择器关闭时的焦点切换发生并发竞态
  useEffect(() => {
    if (!open || desktop) return;
    const resume = () => {
      if (document.visibilityState !== "visible") return;
      if (handledRef.current || streamRef.current || importing) return;
      if (cameraErrorRef.current !== "permission_denied") return;
      restartRef.current?.();
    };
    document.addEventListener("visibilitychange", resume);
    return () => {
      document.removeEventListener("visibilitychange", resume);
    };
  }, [open, desktop, importing]);

  /** 统一图片/截图解码引擎（移动端选图 + 桌面端选图/拖拽/粘贴/截屏共用） */
  const handleDecodeBlob = useCallback(
    async (blob: Blob) => {
      setImporting(true);
      try {
        const data = await decodeQrFromBlob(blob);
        if (!data) {
          setImporting(false);
          toast.error(t("sub.scanNoCode"));
          return;
        }
        await handleDetected(data);
      } catch (e) {
        console.error("qr image decode failed:", e);
        setImporting(false);
        toast.error(t("sub.scanInvalidImage"));
      }
    },
    [handleDetected, t],
  );

  // 桌面端：弹窗打开时支持直接 ⌘V / Ctrl+V 粘贴剪贴板二维码图片
  useEffect(() => {
    if (!open || !desktop) return;
    const onPaste = (e: ClipboardEvent) => {
      if (importing || capturing) return;
      const items = e.clipboardData?.items;
      if (!items) return;
      for (const item of Array.from(items)) {
        if (item.type.startsWith("image/")) {
          const blob = item.getAsFile();
          if (blob) {
            e.preventDefault();
            void handleDecodeBlob(blob);
            return;
          }
        }
      }
    };
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, [open, desktop, importing, capturing, handleDecodeBlob]);

  /** macOS 桌面端：交互式框选屏幕二维码识别 */
  const handleCaptureScreen = useCallback(async () => {
    if (capturing || importing) return;
    setCapturing(true);
    try {
      const b64 = await captureScreenQrPng();
      if (!b64) {
        // 用户按 Esc 取消框选，静默返回
        return;
      }
      await handleDecodeBlob(base64PngToBlob(b64));
    } catch (e) {
      console.error("screen qr capture failed:", e);
      toast.error(t("sub.scanCaptureFailed"));
    } finally {
      setCapturing(false);
    }
  }, [capturing, importing, handleDecodeBlob, t]);

  const handleDrop = useCallback(
    (e: DragEvent<HTMLDivElement>) => {
      e.preventDefault();
      e.stopPropagation();
      setDragActive(false);
      if (importing || capturing) return;
      const file = Array.from(e.dataTransfer.files).find(
        (f) => f.type.startsWith("image/") || /\.(png|jpe?g|webp|bmp|gif)$/i.test(f.name),
      );
      if (file) {
        void handleDecodeBlob(file);
      }
    },
    [importing, capturing, handleDecodeBlob],
  );

  if (!open) return null;

  const modal = (
    <div
      className="modal-overlay pointer-events-auto fixed inset-0 z-[999] flex touch-manipulation items-center justify-center bg-black/60 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="animate-modal-in flex max-h-[min(86dvh,100%)] w-full max-w-md flex-col overflow-hidden rounded-2xl border border-border bg-surface shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex shrink-0 items-center justify-between border-b border-border px-4 py-3">
          <div className="flex items-center gap-2">
            {desktop ? (
              <QrCode size={16} className="text-accent" />
            ) : (
              <Camera size={16} className="text-accent" />
            )}
            <h3 className="text-sm font-semibold">
              {desktop ? t("sub.scanDesktopTitle") : t("sub.scanTitle")}
            </h3>
          </div>
          <button
            onClick={onClose}
            className="rounded p-1 text-gray-400 hover:bg-surface-hover hover:text-gray-200"
            aria-label={t("common.close")}
          >
            <X size={16} />
          </button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto p-4">
          <p className="mb-3 text-[12px] text-text-secondary">
            {desktop ? t("sub.scanDesktopDesc") : t("sub.scanDesc")}
          </p>

          {desktop ? (
            /* 桌面端：不调用摄像头，采用商业化「拖拽/选图 + 粘贴截图 + macOS 截屏识别」交互 */
            <div className="space-y-3">
              <div
                role="button"
                tabIndex={0}
                onClick={() => !importing && !capturing && fileRef.current?.click()}
                onKeyDown={(e) => {
                  if ((e.key === "Enter" || e.key === " ") && !importing && !capturing) {
                    e.preventDefault();
                    fileRef.current?.click();
                  }
                }}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragActive(true);
                }}
                onDragLeave={() => setDragActive(false)}
                onDrop={handleDrop}
                className={`relative flex flex-col items-center justify-center gap-3 rounded-xl border-2 border-dashed px-5 py-10 text-center transition-colors cursor-pointer ${
                  dragActive
                    ? "border-accent bg-accent/10"
                    : "border-border bg-surface-card hover:border-accent/60 hover:bg-surface-hover/60"
                }`}
              >
                {importing || capturing ? (
                  <>
                    <Spinner size={22} className="text-accent" />
                    <span className="text-xs font-medium text-text">
                      {capturing
                        ? t("sub.scanCapturingScreen")
                        : t("sub.scanDetected")}
                    </span>
                  </>
                ) : (
                  <>
                    <span className="flex h-12 w-12 items-center justify-center rounded-2xl bg-accent/12 text-accent">
                      <Upload size={22} />
                    </span>
                    <div className="space-y-1">
                      <div className="text-[13px] font-semibold text-text">
                        {t("sub.scanDropHint")}
                      </div>
                      <div className="text-[11px] text-text-secondary">
                        {t("sub.scanPasteHint")}
                      </div>
                    </div>
                  </>
                )}
              </div>
            </div>
          ) : (
            /* 移动端：后置摄像头实时取景 + 权限兜底 */
            <div className="relative aspect-square w-full overflow-hidden rounded-xl border border-border bg-black">
              <video
                ref={videoRef}
                playsInline
                muted
                autoPlay
                className="h-full w-full object-cover"
              />
              <canvas ref={canvasRef} className="hidden" />
              {starting && (
                <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 bg-black/70 text-[12px] text-white">
                  <Spinner size={18} className="text-white" />
                  {t("sub.scanCameraStarting")}
                </div>
              )}
              {cameraError && (
                <div className="absolute inset-0 flex flex-col items-center justify-center gap-3 bg-black/80 p-6 text-center text-[12px] leading-relaxed text-white/90">
                  <span>
                    {cameraError === "permission_denied" && t("sub.scanCameraDenied")}
                    {cameraError === "no_camera" && t("sub.scanNoCamera")}
                    {cameraError === "insecure_context" && t("sub.scanInsecure")}
                    {cameraError === "start_failed" &&
                      t("sub.scanCameraFailed", { error: cameraErrorDetail })}
                  </span>
                  {cameraError !== "insecure_context" && (
                    <button
                      onClick={() => restartRef.current?.()}
                      className="rounded-lg bg-white/15 px-3 py-1.5 text-[12px] font-semibold text-white transition-colors hover:bg-white/25"
                    >
                      {t("sub.scanRetry")}
                    </button>
                  )}
                </div>
              )}
              {importing && (
                <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 bg-black/70 text-[12px] text-white">
                  <Spinner size={18} className="text-white" />
                  {t("sub.scanDetected")}
                </div>
              )}
              {!importing && !starting && !cameraError && (
                <div className="pointer-events-none absolute inset-8 rounded-lg border-2 border-white/70" />
              )}
            </div>
          )}

          <p className="mt-3 text-[11px] leading-relaxed text-text-secondary/70">
            {t("sub.scanTip")}
          </p>
        </div>

        <div className="shrink-0 space-y-2 border-t border-border p-4">
          <input
            ref={fileRef}
            type="file"
            accept="image/*"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              e.target.value = "";
              if (file) void handleDecodeBlob(file);
            }}
          />
          {desktop && mac && (
            <button
              type="button"
              onClick={() => void handleCaptureScreen()}
              disabled={importing || capturing}
              className="flex w-full items-center justify-center gap-2 whitespace-nowrap rounded-xl bg-accent px-4 py-2.5 text-[13px] font-bold text-white transition-colors hover:bg-accent-hover disabled:opacity-50"
            >
              <ScanLine size={15} />
              {capturing ? t("sub.scanCapturingScreen") : t("sub.scanCaptureScreen")}
            </button>
          )}
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            disabled={importing || capturing}
            className={
              desktop && mac
                ? "flex w-full items-center justify-center gap-2 whitespace-nowrap rounded-xl border border-border bg-surface-card px-4 py-2.5 text-[13px] font-semibold text-text transition-colors hover:bg-surface-hover disabled:opacity-50"
                : "flex w-full items-center justify-center gap-2 whitespace-nowrap rounded-xl bg-accent px-4 py-3 text-[14px] font-bold text-white transition-colors hover:bg-accent-hover disabled:opacity-50"
            }
          >
            <ImagePlus size={16} />
            {t("sub.scanPickImage")}
          </button>
        </div>
      </div>
    </div>
  );

  return typeof document !== "undefined" ? createPortal(modal, document.body) : modal;
}
