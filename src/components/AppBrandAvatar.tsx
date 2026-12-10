import clsx from "clsx";
import {
  Cloud,
  Code2,
  Compass,
  Gamepad2,
  Globe,
  HardDrive,
  Mail,
  MapPin,
  MessageCircle,
  Music2,
  Network,
  Play,
  Search,
  Server,
  ShoppingBag,
  Sparkles,
  Terminal,
  Tv,
  Users,
} from "lucide-react";

import type { AppBrandInfo, BrandGlyph, ConnectionState } from "@/utils/appBrand";

const SIZE_MAP = {
  xs: { box: "h-6 w-6 rounded-lg", icon: 13, text: "text-[9px]", dot: "h-2 w-2 -right-0.5 -bottom-0.5" },
  sm: { box: "h-8 w-8 rounded-[10px]", icon: 16, text: "text-[11px]", dot: "h-2.5 w-2.5 -right-0.5 -bottom-0.5" },
  md: { box: "h-10 w-10 rounded-[12px]", icon: 19, text: "text-xs", dot: "h-3 w-3 -right-0.5 -bottom-0.5" },
} as const;

const STATE_DOT_CLASS: Record<ConnectionState, string> = {
  active: "bg-emerald-500",
  connecting: "bg-amber-400 animate-pulse",
  rejected: "bg-rose-500",
  closed: "bg-zinc-400 dark:bg-zinc-500",
};

function renderGlyph(glyph: BrandGlyph, size: number, monogram?: string, textClass?: string) {
  const svgProps = {
    width: size,
    height: size,
    viewBox: "0 0 24 24",
    fill: "currentColor",
    className: "shrink-0 drop-shadow-[0_1px_1px_rgba(0,0,0,0.18)]",
    "aria-hidden": true as const,
  };

  switch (glyph) {
    case "telegram":
      return (
        <svg {...svgProps}>
          <path d="M21.4 4.3 2.9 11.4c-1.2.5-1.2 1.2-.2 1.5l4.7 1.5 11-6.9c.5-.3 1-.1.6.2l-8.9 8-.3 4.9c.5 0 .7-.2 1-.5l2.3-2.3 4.8 3.5c.9.5 1.5.2 1.7-.8l3.1-14.6c.3-1.3-.5-1.9-1.6-1.6Z" />
        </svg>
      );
    case "youtube":
      return (
        <svg {...svgProps}>
          <path d="M21.8 8s-.2-1.4-.8-2c-.8-.8-1.6-.8-2-.9C16.2 4.9 12 4.9 12 4.9h0s-4.2 0-7 .2c-.4.1-1.2.1-2 .9-.6.6-.8 2-.8 2S2 9.6 2 11.2v1.5c0 1.6.2 3.2.2 3.2s.2 1.4.8 2c.8.8 1.8.8 2.2.9 1.6.2 6.8.2 6.8.2s4.2 0 7-.2c.4-.1 1.2-.1 2-.9.6-.6.8-2 .8-2s.2-1.6.2-3.2v-1.5C22 9.6 21.8 8 21.8 8ZM9.9 14.9V9.1l5.4 2.9-5.4 2.9Z" />
        </svg>
      );
    case "github":
      return (
        <svg {...svgProps}>
          <path d="M12 2.2a9.8 9.8 0 0 0-3.1 19.1c.5.1.7-.2.7-.5v-1.8c-2.8.6-3.4-1.2-3.4-1.2-.5-1.1-1.1-1.4-1.1-1.4-.9-.6.1-.6.1-.6 1 .1 1.5 1 1.5 1 .9 1.5 2.3 1.1 2.9.8.1-.6.3-1.1.6-1.3-2.2-.3-4.6-1.1-4.6-5a3.9 3.9 0 0 1 1-2.7 3.6 3.6 0 0 1 .1-2.7s.8-.3 2.7 1a9.4 9.4 0 0 1 5 0c1.9-1.3 2.7-1 2.7-1a3.6 3.6 0 0 1 .1 2.7 3.9 3.9 0 0 1 1 2.7c0 3.9-2.4 4.7-4.6 5 .4.3.7.9.7 1.9v2.7c0 .3.2.6.7.5A9.8 9.8 0 0 0 12 2.2Z" />
        </svg>
      );
    case "x":
      return (
        <svg {...svgProps}>
          <path d="M18.2 3h3l-6.6 7.5L22.3 21h-6l-4.7-6.2L6.2 21h-3l7-8L2.7 3h6.2l4.3 5.6L18.2 3Zm-1 16.2h1.7L7.9 4.7H6.1l11.1 14.5Z" />
        </svg>
      );
    case "discord":
      return (
        <svg {...svgProps}>
          <path d="M19.5 6.3A15.6 15.6 0 0 0 15.6 5c-.2.3-.4.7-.5 1a14.4 14.4 0 0 0-4.2 0c-.1-.3-.3-.7-.5-1a15.6 15.6 0 0 0-3.9 1.3C4 10 3.3 13.7 3.6 17.3a15.8 15.8 0 0 0 4.8 2.4c.4-.5.7-1.1 1-1.7-.6-.2-1.1-.5-1.6-.8l.4-.3c3.1 1.4 6.5 1.4 9.6 0l.4.3c-.5.3-1 .6-1.6.8.3.6.6 1.2 1 1.7a15.8 15.8 0 0 0 4.8-2.4c.4-4.2-.7-7.8-2.9-11ZM9.5 15.1c-.9 0-1.6-.8-1.6-1.8s.7-1.9 1.6-1.9 1.6.8 1.6 1.9-.7 1.8-1.6 1.8Zm5 0c-.9 0-1.6-.8-1.6-1.8s.7-1.9 1.6-1.9 1.6.8 1.6 1.9-.7 1.8-1.6 1.8Z" />
        </svg>
      );
    case "apple":
      return (
        <svg {...svgProps}>
          <path d="M16.5 12.6c0-2 1.6-3 1.7-3.1-.9-1.4-2.4-1.6-2.9-1.6-1.2-.1-2.4.7-3 .7-.6 0-1.6-.7-2.6-.7-1.3 0-2.6.8-3.3 2-1.4 2.4-.4 6 1 8 .7 1 1.5 2 2.5 2 1 0 1.4-.6 2.6-.6 1.2 0 1.5.6 2.6.6 1.1 0 1.8-1 2.4-2 .8-1.1 1.1-2.2 1.1-2.2 0 0-2.1-.8-2.1-3.1Zm-2-6c.5-.7.9-1.6.8-2.6-.8 0-1.8.5-2.3 1.2-.5.6-.9 1.5-.8 2.5.9.1 1.8-.4 2.3-1.1Z" />
        </svg>
      );
    case "spotify":
      return (
        <svg {...svgProps} fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round">
          <path d="M5.5 9.5c4.2-1.3 9.2-1 13 .9" />
          <path d="M6.8 13.1c3.5-1 7.6-.8 10.6.8" />
          <path d="M8.1 16.5c2.7-.7 5.8-.5 8.1.7" />
        </svg>
      );
    case "netflix":
      return (
        <svg {...svgProps}>
          <path d="M6.5 3.5h3.2l4.6 11.4V3.5h3.2v17h-3.1L9.7 9v11.5H6.5v-17Z" />
        </svg>
      );
    case "openai":
      return (
        <svg {...svgProps} fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="3.2" />
          <path d="M12 3.5a3.8 3.8 0 0 1 3.4 2.1l3 5.2" />
          <path d="M19.4 7.8a3.8 3.8 0 0 1-.2 4l-3 5.2" />
          <path d="M19.4 16.2a3.8 3.8 0 0 1-3.5 1.9H9.9" />
          <path d="M12 20.5a3.8 3.8 0 0 1-3.4-2.1l-3-5.2" />
          <path d="M4.6 16.2a3.8 3.8 0 0 1 .2-4l3-5.2" />
          <path d="M4.6 7.8a3.8 3.8 0 0 1 3.5-1.9h6" />
        </svg>
      );
    case "claude":
    case "gemini":
    case "perplexity":
      return <Sparkles size={size} strokeWidth={2.2} className="shrink-0" />;
    case "vercel":
      return (
        <svg {...svgProps}>
          <path d="m12 4.5 8.6 15H3.4l8.6-15Z" />
        </svg>
      );
    case "google":
      return (
        <svg {...svgProps}>
          <path d="M20.6 12.2c0-.6-.1-1.3-.2-1.8H12v3.5h4.8c-.2 1.1-.9 2.1-1.8 2.7v2.3h2.9c1.7-1.6 2.7-3.9 2.7-6.7Z" />
          <path d="M12 21c2.4 0 4.5-.8 6-2.1l-2.9-2.3c-.8.5-1.8.9-3.1.9-2.4 0-4.4-1.6-5.1-3.8H3.9v2.4A9 9 0 0 0 12 21Z" opacity=".9" />
          <path d="M6.9 13.7A5.4 5.4 0 0 1 6.6 12c0-.6.1-1.2.3-1.7V7.9H3.9A9 9 0 0 0 3 12c0 1.4.3 2.8.9 4.1l3-2.4Z" opacity=".82" />
          <path d="M12 6.5c1.3 0 2.5.5 3.4 1.3l2.6-2.6A9 9 0 0 0 3.9 7.9l3 2.4c.7-2.2 2.7-3.8 5.1-3.8Z" opacity=".94" />
        </svg>
      );
    case "microsoft":
      return (
        <svg {...svgProps}>
          <rect x="4" y="4" width="7.2" height="7.2" rx="1" />
          <rect x="12.8" y="4" width="7.2" height="7.2" rx="1" opacity=".88" />
          <rect x="4" y="12.8" width="7.2" height="7.2" rx="1" opacity=".88" />
          <rect x="12.8" y="12.8" width="7.2" height="7.2" rx="1" opacity=".76" />
        </svg>
      );
    case "bilibili":
      return <Tv size={size} strokeWidth={2.2} className="shrink-0" />;
    case "tiktok":
      return (
        <svg {...svgProps}>
          <path d="M15.8 4c.5 1.8 1.9 3.1 3.7 3.4v2.8c-1.4 0-2.7-.5-3.7-1.2v5.4a5.4 5.4 0 1 1-4.6-5.3v2.9a2.6 2.6 0 1 0 1.8 2.4V4h2.8Z" />
        </svg>
      );
    case "wechat":
    case "whatsapp":
    case "qq":
    case "slack":
    case "chat":
      return <MessageCircle size={size} strokeWidth={2.2} className="shrink-0" />;
    case "cloudflare":
    case "icloud":
    case "cloud":
      return <Cloud size={size} strokeWidth={2.1} className="shrink-0" />;
    case "chrome":
    case "safari":
    case "firefox":
    case "edge":
    case "brave":
    case "arc":
    case "browser":
      return <Compass size={size} strokeWidth={2.1} className="shrink-0" />;
    case "cursor":
    case "vscode":
    case "gitlab":
    case "docker":
    case "code":
      return <Code2 size={size} strokeWidth={2.2} className="shrink-0" />;
    case "terminal":
      return <Terminal size={size} strokeWidth={2.2} className="shrink-0" />;
    case "steam":
    case "game":
      return <Gamepad2 size={size} strokeWidth={2.1} className="shrink-0" />;
    case "video":
    case "twitch":
    case "disney":
      return <Play size={size} fill="currentColor" strokeWidth={1.8} className="shrink-0 translate-x-[0.5px]" />;
    case "music":
      return <Music2 size={size} strokeWidth={2.2} className="shrink-0" />;
    case "gmail":
    case "mail":
      return <Mail size={size} strokeWidth={2.1} className="shrink-0" />;
    case "amazon":
    case "appstore":
    case "stripe":
    case "paypal":
    case "shop":
      return <ShoppingBag size={size} strokeWidth={2.1} className="shrink-0" />;
    case "map":
      return <MapPin size={size} strokeWidth={2.2} className="shrink-0" />;
    case "search":
      return <Search size={size} strokeWidth={2.3} className="shrink-0" />;
    case "reddit":
    case "instagram":
    case "meta":
    case "social":
      return <Users size={size} strokeWidth={2.1} className="shrink-0" />;
    case "dns":
      return <Server size={size} strokeWidth={2.1} className="shrink-0" />;
    case "lan":
      return <Network size={size} strokeWidth={2.1} className="shrink-0" />;
    case "ip":
      return <HardDrive size={size} strokeWidth={2.1} className="shrink-0" />;
    case "deepseek":
      return <span className={clsx("font-bold tracking-tighter leading-none", textClass)}>DS</span>;
    case "grok":
      return <span className={clsx("font-bold tracking-tight leading-none", textClass)}>G</span>;
    case "figma":
      return <span className={clsx("font-bold tracking-tight leading-none", textClass)}>Fg</span>;
    case "notion":
      return <span className={clsx("font-serif font-bold leading-none", textClass)}>N</span>;
    case "obsidian":
      return <span className={clsx("font-bold leading-none", textClass)}>Ob</span>;
    case "monogram":
      return (
        <span className={clsx("font-semibold tracking-tight leading-none select-none", textClass)}>
          {monogram || "•"}
        </span>
      );
    default:
      return <Globe size={size} strokeWidth={2} className="shrink-0" />;
  }
}

export default function AppBrandAvatar({
  brand,
  size = "md",
  status,
  dimmed = false,
  className,
}: {
  brand: AppBrandInfo;
  size?: "xs" | "sm" | "md";
  status?: ConnectionState;
  dimmed?: boolean;
  className?: string;
}) {
  const spec = SIZE_MAP[size];
  return (
    <div
      className={clsx(
        "relative flex shrink-0 items-center justify-center bg-gradient-to-br text-white shadow-sm ring-1 ring-inset ring-white/20",
        spec.box,
        brand.gradient,
        dimmed && "opacity-60 saturate-50",
        className,
      )}
      aria-hidden="true"
    >
      {renderGlyph(brand.glyph, spec.icon, brand.monogram, spec.text)}
      {status && (
        <span
          className={clsx(
            "absolute rounded-full ring-2 ring-surface-card",
            spec.dot,
            STATE_DOT_CLASS[status],
          )}
        />
      )}
    </div>
  );
}
