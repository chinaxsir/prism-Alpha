import { NavLink } from "react-router-dom";
import clsx from "clsx";

import { navItems } from "./Sidebar";
import { useTranslation } from "@/i18n";
import { useAppControlStore } from "@/stores/appControl";
import { hasUpdateBadge } from "@/utils/versionPolicy";

/** 【APP54 任务6】底部导航英文短名（多语言键 navShort.*），
 *  配合 truncate 保证 5 个标签在窄屏不换行、不超出容器 */
const SHORT_LABELS: Record<string, string> = {
  "/dashboard": "navShort.dashboard",
  "/proxies": "navShort.proxies",
  "/subscription": "navShort.subscription",
  "/analytics": "navShort.analytics",
  "/settings": "navShort.settings",
};

/// 移动端底部标签栏（桌面端隐藏，由 Sidebar 承担导航）
export default function BottomNav() {
  const { t } = useTranslation();
  const versionPolicy = useAppControlStore((s) => s.versionPolicy);
  const showUpdateDot = hasUpdateBadge(versionPolicy);
  return (
    <nav className="relative z-40 w-full shrink-0 md:hidden bg-tabbar border-t border-border pb-[max(env(safe-area-inset-bottom,0px),var(--prism-safe-bottom,0px))]">
      <div className="flex">
        {navItems.map(({ to, icon: Icon, labelKey }) => (
          <NavLink
            key={to}
            to={to}
            className={({ isActive }) =>
              clsx(
                "relative flex min-w-0 flex-1 flex-col items-center gap-0.5 py-1.5 text-[11px] transition-colors",
                isActive ? "text-accent" : "text-gray-500"
              )
            }
          >
            {({ isActive }) => (
              <>
                {/* 【APP44 任务2】当前标签顶部指示条：移动端一眼可辨当前所在页 */}
                <span
                  className={clsx(
                    "absolute top-0 h-0.5 w-6 rounded-full transition-opacity",
                    isActive ? "bg-accent opacity-100" : "opacity-0"
                  )}
                />
                <span className="relative inline-flex">
                  <Icon size={20} strokeWidth={isActive ? 2.2 : 1.8} />
                  {to === "/settings" && showUpdateDot && (
                    <span
                      aria-hidden="true"
                      className="absolute -top-0.5 -right-1 w-2 h-2 rounded-full bg-accent ring-2 ring-tabbar"
                    />
                  )}
                </span>
                <span className="max-w-full truncate font-semibold">
                  {t(SHORT_LABELS[to] ?? labelKey)}
                </span>
              </>
            )}
          </NavLink>
        ))}
      </div>
    </nav>
  );
}
