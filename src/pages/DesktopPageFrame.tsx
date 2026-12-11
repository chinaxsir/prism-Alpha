import type { ReactNode } from "react";

import { useTranslation } from "@/i18n";

interface DesktopPageFrameProps {
  titleKey: string;
  children: ReactNode;
}

/** 桌面端一级路由页面统一头部框架（用于 /connections、/rules、/go-cus） */
export default function DesktopPageFrame({ titleKey, children }: DesktopPageFrameProps) {
  const { t } = useTranslation();
  return (
    <div className="min-w-0 max-w-full space-y-4">
      <h1 className="text-xl font-bold tracking-tight text-text">{t(titleKey)}</h1>
      {children}
    </div>
  );
}
