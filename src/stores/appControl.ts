import { create } from "zustand";
import type { ControlBlock, VersionPolicy } from "@/api/ipc";

interface AppControlState {
  controlBlock: ControlBlock | null;
  versionPolicy: VersionPolicy | null;
  updateSheetOpen: boolean;
  rechecking: boolean;
  /** 点击「今日忽略」后自增，驱动横幅立即重算隐藏 */
  warnDismissTick: number;
  setControlBlock: (block: ControlBlock | null) => void;
  setVersionPolicy: (policy: VersionPolicy | null) => void;
  setUpdateSheetOpen: (open: boolean) => void;
  setRechecking: (busy: boolean) => void;
  bumpWarnDismiss: () => void;
}

export const useAppControlStore = create<AppControlState>((set) => ({
  controlBlock: null,
  versionPolicy: null,
  updateSheetOpen: false,
  rechecking: false,
  warnDismissTick: 0,
  setControlBlock: (controlBlock) => set({ controlBlock }),
  setVersionPolicy: (versionPolicy) => set({ versionPolicy }),
  setUpdateSheetOpen: (updateSheetOpen) => set({ updateSheetOpen }),
  setRechecking: (rechecking) => set({ rechecking }),
  bumpWarnDismiss: () => set((s) => ({ warnDismissTick: s.warnDismissTick + 1 })),
}));
