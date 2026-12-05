import { create } from "zustand";
import type { ControlBlock, VersionPolicy } from "@/api/ipc";

export type UpdateSheetMode = "update" | "status";

interface AppControlState {
  controlBlock: ControlBlock | null;
  versionPolicy: VersionPolicy | null;
  updateSheetOpen: boolean;
  /** "update" = 有新版本/宽限期触发的更新卡；"status" = 设置页点击版本号打开的商业化版本状态中心 */
  updateSheetMode: UpdateSheetMode;
  rechecking: boolean;
  recheckError: string | null;
  lastCheckedAt: number | null;
  /** 点击「今日忽略」后自增，驱动横幅立即重算隐藏 */
  warnDismissTick: number;
  setControlBlock: (block: ControlBlock | null) => void;
  setVersionPolicy: (policy: VersionPolicy | null) => void;
  setUpdateSheetOpen: (open: boolean, mode?: UpdateSheetMode) => void;
  setRechecking: (busy: boolean) => void;
  setRecheckError: (err: string | null) => void;
  setLastCheckedAt: (ts: number | null) => void;
  bumpWarnDismiss: () => void;
}

export const useAppControlStore = create<AppControlState>((set) => ({
  controlBlock: null,
  versionPolicy: null,
  updateSheetOpen: false,
  updateSheetMode: "update",
  rechecking: false,
  recheckError: null,
  lastCheckedAt: null,
  warnDismissTick: 0,
  setControlBlock: (controlBlock) => set({ controlBlock }),
  setVersionPolicy: (versionPolicy) => set({ versionPolicy }),
  setUpdateSheetOpen: (updateSheetOpen, mode) =>
    set((s) => ({
      updateSheetOpen,
      updateSheetMode: mode ?? (updateSheetOpen ? s.updateSheetMode : "update"),
      recheckError: updateSheetOpen ? s.recheckError : null,
    })),
  setRechecking: (rechecking) => set({ rechecking }),
  setRecheckError: (recheckError) => set({ recheckError }),
  setLastCheckedAt: (lastCheckedAt) => set({ lastCheckedAt }),
  bumpWarnDismiss: () => set((s) => ({ warnDismissTick: s.warnDismissTick + 1 })),
}));
