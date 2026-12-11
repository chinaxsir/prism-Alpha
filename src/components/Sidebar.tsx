import { NavLink, useNavigate } from "react-router-dom";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  BarChart3,
  Crown,
  FileText,
  Globe,
  Home,
  LayoutDashboard,
  ListFilter,
  Lock,
  Rss,
  Settings as SettingsIcon,
  Target,
  Wand2,
} from "lucide-react";
import clsx from "clsx";

import { useTranslation } from "@/i18n";
import { isDesktop } from "@/pro/gating";
import { useAppControlStore } from "@/stores/appControl";
import { useCoreStore } from "@/stores/core";
import { useProStore } from "@/stores/pro";
import { formatBytes, formatSpeed } from "@/utils/format";
import { hasUpdateBadge } from "@/utils/versionPolicy";

export const navItems = [
  { to: "/dashboard", icon: LayoutDashboard, labelKey: "nav.dashboard" },
  { to: "/proxies", icon: Globe, labelKey: "nav.proxies" },
  { to: "/subscription", icon: Rss, labelKey: "nav.subscription" },
  { to: "/analytics", icon: BarChart3, labelKey: "nav.analytics" },
  { to: "/settings", icon: SettingsIcon, labelKey: "nav.settings" },
];

interface DesktopNavItem {
  to: string;
  icon: typeof LayoutDashboard;
  labelKey: string;
  pro?: boolean;
  shortcut?: string;
}

const DESKTOP_GROUPS: Array<{ titleKey: string; items: DesktopNavItem[] }> = [
  {
    titleKey: "nav.group.overview",
    items: [
      { to: "/dashboard", icon: LayoutDashboard, labelKey: "nav.dashboard", shortcut: "⌘1" },
    ],
  },
  {
    titleKey: "nav.group.network",
    items: [
      { to: "/proxies", icon: Globe, labelKey: "nav.nodes", shortcut: "⌘2" },
      { to: "/connections", icon: Activity, labelKey: "nav.connections", pro: true, shortcut: "⌘3" },
      { to: "/rules", icon: ListFilter, labelKey: "nav.rules", pro: true, shortcut: "⌘4" },
      { to: "/subscription", icon: Rss, labelKey: "nav.subscription", shortcut: "⌘5" },
    ],
  },
  {
    titleKey: "nav.group.engines",
    items: [
      { to: "/go-aim", icon: Target, labelKey: "engine.goAim", pro: true, shortcut: "⌘6" },
      { to: "/go-lan", icon: Home, labelKey: "engine.goLan", pro: true, shortcut: "⌘7" },
      { to: "/go-cus", icon: Wand2, labelKey: "engine.goCus", pro: true, shortcut: "⌘8" },
    ],
  },
  {
    titleKey: "nav.group.system",
    items: [
      { to: "/analytics", icon: BarChart3, labelKey: "nav.analytics", shortcut: "⌘9" },
      { to: "/logs", icon: FileText, labelKey: "nav.logs" },
      { to: "/settings", icon: SettingsIcon, labelKey: "nav.systemSettings", shortcut: "⌘," },
    ],
  },
];

export default function Sidebar() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const desktop = isDesktop();

  const status = useCoreStore((s) => s.status);
  const running = status === "running";
  const downSpeed = useCoreStore((s) => s.downSpeed);
  const upSpeed = useCoreStore((s) => s.upSpeed);
  const memoryBytes = useCoreStore((s) => s.memoryUsage);
  const selectedNode = useCoreStore((s) => s.settings.selectedNode ?? s.goAimStatus?.lockedNode ?? null);
  const rawActiveConnCount = useCoreStore((s) =>
    s.connections.reduce((n, c) => n + (c.active ? 1 : 0), 0),
  );
  const goAimEnabled = useCoreStore((s) => Boolean(s.goAimStatus?.enabled));
  const goLanEnabled = useCoreStore((s) => Boolean(s.goLanSettings?.enabled));
  const goCusEnabled = useCoreStore((s) => Boolean(s.goCusSettings?.enabled));

  const proUnlocked = useProStore((s) => s.unlocked);
  const plan = useProStore((s) => s.entitlement.plan);
  const isAlpha = Boolean(useProStore((s) => s.entitlement.alpha));
  const versionPolicy = useAppControlStore((s) => s.versionPolicy);
  const showUpdateDot = hasUpdateBadge(versionPolicy);

  // 移动端 / iPadOS 保持经典 5 项侧栏，零回归
  if (!desktop) {
    return (
      <aside className="hidden md:flex w-56 bg-surface-card border-r border-border flex-col p-4 gap-1">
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
                running ? "bg-emerald-500 animate-pulse" : "bg-gray-400",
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
                  : "text-gray-400 hover:bg-surface-hover hover:text-gray-200",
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

  const activeConnCount = running ? rawActiveConnCount : 0;
  const tierLabel = isAlpha
    ? "Alpha"
    : proUnlocked
      ? plan === "team"
        ? "Lifetime"
        : "Pro"
      : "Free";

  const engineDot = (to: string): boolean => {
    if (!proUnlocked) return false;
    if (to === "/go-aim") return goAimEnabled;
    if (to === "/go-lan") return goLanEnabled;
    if (to === "/go-cus") return goCusEnabled;
    return false;
  };

  return (
    <aside className="hidden md:flex w-[224px] shrink-0 bg-surface-card/90 border-r border-border flex-col select-none">
      {/* 品牌头 + Pro 档位胶囊 */}
      <div className="flex items-center justify-between px-4 pt-3.5 pb-3 border-b border-border/60">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="relative shrink-0">
            <img
              src="/icon.png"
              alt="Prism"
              className="w-9 h-9 rounded-[10px] object-cover shadow-sm ring-1 ring-black/10 dark:ring-white/15"
            />
            <span
              className={clsx(
                "absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full ring-2 ring-surface-card",
                running ? "bg-emerald-500" : "bg-gray-400",
              )}
            />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold leading-tight text-text tracking-tight">Prism</div>
            <div className="text-[11px] text-text-muted leading-tight mt-0.5">
              {running ? t("status.connected") : t("status.disconnected")}
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => navigate("/settings?focus=pro")}
          className={clsx(
            "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold border transition-colors",
            proUnlocked
              ? "border-accent/30 bg-accent/10 text-accent hover:bg-accent/15"
              : "border-border bg-surface-hover text-text-muted hover:text-text",
          )}
        >
          {proUnlocked && <Crown size={10} />}
          <span>{tierLabel}</span>
        </button>
      </div>

      {/* 4 组一级导航 */}
      <nav className="scroll-touch flex-1 min-h-0 overflow-y-auto px-2.5 py-2.5 space-y-3.5">
        {DESKTOP_GROUPS.map((group) => (
          <div key={group.titleKey} className="space-y-0.5">
            <div className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-text-muted/80">
              {t(group.titleKey)}
            </div>
            {group.items.map(({ to, icon: Icon, labelKey, pro }) => {
              const locked = !!pro && !proUnlocked;
              const isEngineOn = engineDot(to);
              return (
                <NavLink
                  key={to}
                  to={to}
                  className={({ isActive }) =>
                    clsx(
                      "group flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl text-[13px] font-medium transition-all",
                      isActive
                        ? "bg-accent/14 text-accent font-semibold"
                        : "text-text-muted hover:bg-surface-hover/80 hover:text-text",
                    )
                  }
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <Icon size={15} className="shrink-0" />
                    <span className="truncate">{t(labelKey)}</span>
                  </span>
                  <span className="flex items-center gap-1.5 shrink-0">
                    {to === "/connections" && activeConnCount > 0 && proUnlocked && (
                      <span className="rounded-full bg-accent/15 px-1.5 py-0.2 text-[10px] font-semibold text-accent tabular-nums">
                        {activeConnCount}
                      </span>
                    )}
                    {isEngineOn && (
                      <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                    )}
                    {to === "/settings" && showUpdateDot && (
                      <span className="w-2 h-2 rounded-full bg-accent" />
                    )}
                    {locked && <Lock size={11} className="text-text-muted/60" />}
                  </span>
                </NavLink>
              );
            })}
          </div>
        ))}
      </nav>

      {/* 底部常驻实时状态坞（速率 + 当前节点 + 内存） */}
      <div className="shrink-0 border-t border-border/80 bg-surface/50 px-3 py-2.5 space-y-2">
        <div className="grid grid-cols-2 gap-1.5 text-[11px] tabular-nums">
          <div className="flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-semibold font-mono truncate">
            <ArrowDown size={11} className="shrink-0" />
            <span className="truncate">{formatSpeed(running ? downSpeed : 0)}</span>
          </div>
          <div className="flex items-center gap-1 text-accent font-semibold font-mono truncate justify-end">
            <ArrowUp size={11} className="shrink-0" />
            <span className="truncate">{formatSpeed(running ? upSpeed : 0)}</span>
          </div>
        </div>
        <button
          type="button"
          onClick={() => navigate("/proxies")}
          className="pressable w-full flex items-center justify-between gap-2 rounded-xl bg-surface-card border border-border/80 px-2.5 py-1.5 text-left shadow-sm hover:border-accent/40 transition-colors"
        >
          <span className="text-[11px] text-text font-medium truncate">
            {selectedNode || t("dashboard.noSelection")}
          </span>
          {running && memoryBytes > 0 && (
            <span className="text-[10px] text-text-muted shrink-0 tabular-nums">
              {formatBytes(memoryBytes)}
            </span>
          )}
        </button>
      </div>
    </aside>
  );
}
