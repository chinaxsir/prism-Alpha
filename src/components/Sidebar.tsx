import { NavLink } from "react-router-dom";
import {
  LayoutDashboard,
  Globe,
  Rss,
  BarChart3,
  Settings as SettingsIcon,
} from "lucide-react";
import clsx from "clsx";

import { useTranslation } from "@/i18n";
import { useCoreStore } from "@/stores/core";

export const navItems = [
  { to: "/dashboard", icon: LayoutDashboard, labelKey: "nav.dashboard" },
  { to: "/proxies", icon: Globe, labelKey: "nav.proxies" },
  { to: "/subscription", icon: Rss, labelKey: "nav.subscription" },
  { to: "/analytics", icon: BarChart3, labelKey: "nav.analytics" },
  { to: "/settings", icon: SettingsIcon, labelKey: "nav.settings" },
];

export default function Sidebar() {
  const { t } = useTranslation();
  const status = useCoreStore((s) => s.status);
  const running = status === "running";

  return (
    <aside className="hidden md:flex w-56 bg-surface-card border-r border-border flex-col p-4 gap-1">
      {/* App 图标 + 内核运行状态呼吸点（桌面窗口控制统一由顶部 TitleBar 承载） */}
      <div className="flex items-center gap-3 px-1 pt-1 pb-4 select-none">
        <div className="relative group">
          <img
            src="/icon.png"
            alt="Prism"
            className="w-11 h-11 rounded-[12px] object-cover shadow-md ring-1 ring-black/10 dark:ring-white/15 transition-transform duration-200 group-hover:scale-105"
          />
          <span
            className={clsx(
              "absolute -bottom-0.5 -right-0.5 w-3 h-3 rounded-full ring-2 ring-surface-card",
              running ? "bg-emerald-500 animate-pulse" : "bg-gray-400"
            )}
          />
        </div>
      </div>

      {navItems.map(({ to, icon: Icon, labelKey }) => (
        <NavLink
          key={to}
          to={to}
          className={({ isActive }) =>
            clsx(
              "flex items-center gap-3 px-3 py-2 rounded-lg transition-colors",
              isActive
                ? "bg-accent/20 text-accent"
                : "text-gray-400 hover:bg-surface-hover hover:text-gray-200"
            )
          }
        >
          <Icon size={18} />
          <span>{t(labelKey)}</span>
        </NavLink>
      ))}
    </aside>
  );
}
