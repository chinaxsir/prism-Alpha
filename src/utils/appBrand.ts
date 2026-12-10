import type { ConnItem } from "@/stores/core";
import { extractRootDomain } from "@/utils/domain";

export type ConnectionState = "active" | "connecting" | "rejected" | "closed";

export type BrandGlyph =
  | "openai"
  | "claude"
  | "gemini"
  | "deepseek"
  | "grok"
  | "perplexity"
  | "cursor"
  | "telegram"
  | "discord"
  | "whatsapp"
  | "wechat"
  | "qq"
  | "x"
  | "instagram"
  | "meta"
  | "reddit"
  | "slack"
  | "youtube"
  | "netflix"
  | "spotify"
  | "tiktok"
  | "bilibili"
  | "twitch"
  | "disney"
  | "github"
  | "gitlab"
  | "cloudflare"
  | "docker"
  | "vercel"
  | "vscode"
  | "figma"
  | "notion"
  | "obsidian"
  | "apple"
  | "icloud"
  | "appstore"
  | "google"
  | "gmail"
  | "microsoft"
  | "amazon"
  | "steam"
  | "stripe"
  | "paypal"
  | "chrome"
  | "safari"
  | "firefox"
  | "edge"
  | "brave"
  | "arc"
  | "video"
  | "music"
  | "chat"
  | "social"
  | "code"
  | "terminal"
  | "cloud"
  | "game"
  | "shop"
  | "map"
  | "search"
  | "mail"
  | "browser"
  | "dns"
  | "lan"
  | "ip"
  | "globe"
  | "monogram";

export interface AppBrandInfo {
  id: string;
  nameZh: string;
  nameEn: string;
  categoryZh: string;
  categoryEn: string;
  glyph: BrandGlyph;
  /** Tailwind multi-stop gradient classes (white foreground for contrast in light & dark modes) */
  gradient: string;
  /** Short 1-2 char label shown when glyph === "monogram" */
  monogram?: string;
  /** Whether matched from a known service/app rule rather than generic fallback */
  recognized: boolean;
}

interface BrandRule {
  id: string;
  nameZh: string;
  nameEn: string;
  categoryZh: string;
  categoryEn: string;
  glyph: BrandGlyph;
  gradient: string;
  processes?: string[];
  domains?: string[];
}

const BRAND_RULES: BrandRule[] = [
  // ---- AI ----
  {
    id: "openai",
    nameZh: "ChatGPT",
    nameEn: "ChatGPT",
    categoryZh: "AI 助手",
    categoryEn: "AI",
    glyph: "openai",
    gradient: "from-emerald-500 to-teal-700",
    processes: ["chatgpt"],
    domains: ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"],
  },
  {
    id: "claude",
    nameZh: "Claude",
    nameEn: "Claude",
    categoryZh: "AI 助手",
    categoryEn: "AI",
    glyph: "claude",
    gradient: "from-amber-500 to-orange-700",
    processes: ["claude"],
    domains: ["claude.ai", "anthropic.com", "claudeusercontent.com"],
  },
  {
    id: "gemini",
    nameZh: "Gemini",
    nameEn: "Gemini",
    categoryZh: "AI 助手",
    categoryEn: "AI",
    glyph: "gemini",
    gradient: "from-blue-500 via-indigo-500 to-violet-600",
    domains: ["gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "deepmind.google", "deepmind.com"],
  },
  {
    id: "deepseek",
    nameZh: "DeepSeek",
    nameEn: "DeepSeek",
    categoryZh: "AI 助手",
    categoryEn: "AI",
    glyph: "deepseek",
    gradient: "from-blue-500 to-indigo-700",
    processes: ["deepseek"],
    domains: ["deepseek.com"],
  },
  {
    id: "grok",
    nameZh: "Grok",
    nameEn: "Grok",
    categoryZh: "AI 助手",
    categoryEn: "AI",
    glyph: "grok",
    gradient: "from-zinc-700 to-zinc-950",
    processes: ["grok"],
    domains: ["grok.com", "x.ai"],
  },
  {
    id: "perplexity",
    nameZh: "Perplexity",
    nameEn: "Perplexity",
    categoryZh: "AI 搜索",
    categoryEn: "AI Search",
    glyph: "perplexity",
    gradient: "from-cyan-500 to-teal-700",
    processes: ["perplexity"],
    domains: ["perplexity.ai", "pplx.ai"],
  },
  {
    id: "cursor",
    nameZh: "Cursor",
    nameEn: "Cursor",
    categoryZh: "开发工具",
    categoryEn: "Dev",
    glyph: "cursor",
    gradient: "from-slate-700 to-slate-950",
    processes: ["cursor"],
    domains: ["cursor.sh", "cursor.com", "anysphere.co"],
  },
  {
    id: "huggingface",
    nameZh: "Hugging Face",
    nameEn: "Hugging Face",
    categoryZh: "AI 平台",
    categoryEn: "AI",
    glyph: "code",
    gradient: "from-yellow-400 to-amber-600",
    domains: ["huggingface.co", "hf.co"],
  },

  // ---- Messaging & Social ----
  {
    id: "telegram",
    nameZh: "Telegram",
    nameEn: "Telegram",
    categoryZh: "即时通讯",
    categoryEn: "Messaging",
    glyph: "telegram",
    gradient: "from-sky-400 to-blue-600",
    processes: ["telegram", "tdesktop", "unigram", "ayugram", "kotatogram"],
    domains: ["telegram.org", "t.me", "telegram.me", "tdesktop.com", "telesco.pe", "cdn-telegram.org"],
  },
  {
    id: "wechat",
    nameZh: "微信",
    nameEn: "WeChat",
    categoryZh: "即时通讯",
    categoryEn: "Messaging",
    glyph: "wechat",
    gradient: "from-emerald-400 to-green-600",
    processes: ["wechat", "weixin", "wechatappex"],
    domains: ["wechat.com", "weixin.qq.com", "qpic.cn", "wx.qq.com", "servicewechat.com"],
  },
  {
    id: "qq",
    nameZh: "QQ",
    nameEn: "QQ",
    categoryZh: "即时通讯",
    categoryEn: "Messaging",
    glyph: "qq",
    gradient: "from-sky-500 to-indigo-600",
    processes: ["qq", "ntqq", "tim"],
    domains: ["qq.com", "qlogo.cn", "gtimg.cn"],
  },
  {
    id: "whatsapp",
    nameZh: "WhatsApp",
    nameEn: "WhatsApp",
    categoryZh: "即时通讯",
    categoryEn: "Messaging",
    glyph: "whatsapp",
    gradient: "from-green-400 to-emerald-600",
    processes: ["whatsapp"],
    domains: ["whatsapp.com", "whatsapp.net", "wa.me"],
  },
  {
    id: "discord",
    nameZh: "Discord",
    nameEn: "Discord",
    categoryZh: "社群语音",
    categoryEn: "Community",
    glyph: "discord",
    gradient: "from-indigo-500 to-violet-700",
    processes: ["discord"],
    domains: ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"],
  },
  {
    id: "slack",
    nameZh: "Slack",
    nameEn: "Slack",
    categoryZh: "团队协作",
    categoryEn: "Workspace",
    glyph: "slack",
    gradient: "from-fuchsia-600 to-purple-800",
    processes: ["slack"],
    domains: ["slack.com", "slack-edge.com", "slack-imgs.com"],
  },
  {
    id: "feishu",
    nameZh: "飞书",
    nameEn: "Feishu / Lark",
    categoryZh: "团队协作",
    categoryEn: "Workspace",
    glyph: "chat",
    gradient: "from-teal-400 to-blue-600",
    processes: ["feishu", "lark"],
    domains: ["feishu.cn", "larksuite.com", "larkoffice.com", "bytescm.com"],
  },
  {
    id: "dingtalk",
    nameZh: "钉钉",
    nameEn: "DingTalk",
    categoryZh: "团队协作",
    categoryEn: "Workspace",
    glyph: "chat",
    gradient: "from-blue-500 to-sky-600",
    processes: ["dingtalk"],
    domains: ["dingtalk.com", "alicdn.com"],
  },
  {
    id: "line",
    nameZh: "LINE",
    nameEn: "LINE",
    categoryZh: "即时通讯",
    categoryEn: "Messaging",
    glyph: "chat",
    gradient: "from-green-500 to-emerald-600",
    processes: ["line"],
    domains: ["line.me", "line-scdn.net", "line-apps.com", "naver.jp"],
  },
  {
    id: "signal",
    nameZh: "Signal",
    nameEn: "Signal",
    categoryZh: "即时通讯",
    categoryEn: "Messaging",
    glyph: "chat",
    gradient: "from-blue-500 to-blue-700",
    processes: ["signal"],
    domains: ["signal.org"],
  },
  {
    id: "x",
    nameZh: "X",
    nameEn: "X",
    categoryZh: "社交媒体",
    categoryEn: "Social",
    glyph: "x",
    gradient: "from-neutral-700 to-neutral-950",
    processes: ["twitter"],
    domains: ["x.com", "twitter.com", "twimg.com", "t.co"],
  },
  {
    id: "instagram",
    nameZh: "Instagram",
    nameEn: "Instagram",
    categoryZh: "社交媒体",
    categoryEn: "Social",
    glyph: "instagram",
    gradient: "from-pink-500 via-rose-500 to-amber-500",
    domains: ["instagram.com", "cdninstagram.com"],
  },
  {
    id: "threads",
    nameZh: "Threads",
    nameEn: "Threads",
    categoryZh: "社交媒体",
    categoryEn: "Social",
    glyph: "social",
    gradient: "from-zinc-700 to-black",
    domains: ["threads.net", "threads.com"],
  },
  {
    id: "meta",
    nameZh: "Facebook",
    nameEn: "Facebook",
    categoryZh: "社交媒体",
    categoryEn: "Social",
    glyph: "meta",
    gradient: "from-blue-500 to-blue-700",
    domains: ["facebook.com", "fbcdn.net", "fb.com", "messenger.com", "meta.com"],
  },
  {
    id: "reddit",
    nameZh: "Reddit",
    nameEn: "Reddit",
    categoryZh: "社区论坛",
    categoryEn: "Community",
    glyph: "reddit",
    gradient: "from-orange-500 to-red-600",
    domains: ["reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"],
  },
  {
    id: "linkedin",
    nameZh: "LinkedIn",
    nameEn: "LinkedIn",
    categoryZh: "职场社交",
    categoryEn: "Social",
    glyph: "social",
    gradient: "from-sky-600 to-blue-800",
    domains: ["linkedin.com", "licdn.com"],
  },
  {
    id: "xiaohongshu",
    nameZh: "小红书",
    nameEn: "RedNote",
    categoryZh: "生活方式",
    categoryEn: "Social",
    glyph: "social",
    gradient: "from-rose-500 to-red-600",
    processes: ["discover", "xiaohongshu", "xhs"],
    domains: ["xiaohongshu.com", "xhscdn.com", "xhslink.com"],
  },
  {
    id: "weibo",
    nameZh: "微博",
    nameEn: "Weibo",
    categoryZh: "社交媒体",
    categoryEn: "Social",
    glyph: "social",
    gradient: "from-red-500 to-orange-500",
    processes: ["weibo"],
    domains: ["weibo.com", "weibo.cn", "sinaimg.cn", "sina.com.cn"],
  },
  {
    id: "zhihu",
    nameZh: "知乎",
    nameEn: "Zhihu",
    categoryZh: "问答社区",
    categoryEn: "Community",
    glyph: "social",
    gradient: "from-blue-500 to-sky-700",
    processes: ["zhihu"],
    domains: ["zhihu.com", "zhimg.com"],
  },

  // ---- Video, Audio & Streaming ----
  {
    id: "youtube",
    nameZh: "YouTube",
    nameEn: "YouTube",
    categoryZh: "视频流媒体",
    categoryEn: "Video",
    glyph: "youtube",
    gradient: "from-red-500 to-rose-700",
    processes: ["youtube"],
    domains: ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com"],
  },
  {
    id: "netflix",
    nameZh: "Netflix",
    nameEn: "Netflix",
    categoryZh: "影视流媒体",
    categoryEn: "Streaming",
    glyph: "netflix",
    gradient: "from-red-600 to-neutral-950",
    processes: ["netflix"],
    domains: ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net", "nflxext.com"],
  },
  {
    id: "spotify",
    nameZh: "Spotify",
    nameEn: "Spotify",
    categoryZh: "音乐播客",
    categoryEn: "Music",
    glyph: "spotify",
    gradient: "from-emerald-400 to-green-700",
    processes: ["spotify"],
    domains: ["spotify.com", "scdn.co", "spotifycdn.com", "pscdn.co"],
  },
  {
    id: "disney",
    nameZh: "Disney+",
    nameEn: "Disney+",
    categoryZh: "影视流媒体",
    categoryEn: "Streaming",
    glyph: "disney",
    gradient: "from-blue-700 to-indigo-950",
    domains: ["disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com"],
  },
  {
    id: "twitch",
    nameZh: "Twitch",
    nameEn: "Twitch",
    categoryZh: "直播平台",
    categoryEn: "Live",
    glyph: "twitch",
    gradient: "from-purple-500 to-violet-700",
    processes: ["twitch"],
    domains: ["twitch.tv", "ttvnw.net", "jtvnw.net"],
  },
  {
    id: "tiktok",
    nameZh: "TikTok",
    nameEn: "TikTok",
    categoryZh: "短视频",
    categoryEn: "Video",
    glyph: "tiktok",
    gradient: "from-zinc-800 via-rose-600 to-cyan-500",
    processes: ["tiktok"],
    domains: ["tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly"],
  },
  {
    id: "douyin",
    nameZh: "抖音",
    nameEn: "Douyin",
    categoryZh: "短视频",
    categoryEn: "Video",
    glyph: "tiktok",
    gradient: "from-zinc-900 to-rose-700",
    processes: ["douyin", "aweme"],
    domains: ["douyin.com", "douyinpic.com", "douyinvod.com", "douyincdn.com", "iesdouyin.com", "bytedance.com", "byteimg.com"],
  },
  {
    id: "bilibili",
    nameZh: "哔哩哔哩",
    nameEn: "Bilibili",
    categoryZh: "视频社区",
    categoryEn: "Video",
    glyph: "bilibili",
    gradient: "from-pink-400 to-rose-500",
    processes: ["bilibili", "biliuniversal"],
    domains: ["bilibili.com", "b23.tv", "bilivideo.com", "bilivideo.cn", "hdslb.com", "biliapi.net", "biliapi.com"],
  },
  {
    id: "iqiyi",
    nameZh: "爱奇艺",
    nameEn: "iQIYI",
    categoryZh: "影视流媒体",
    categoryEn: "Video",
    glyph: "video",
    gradient: "from-emerald-500 to-green-600",
    processes: ["iqiyi"],
    domains: ["iqiyi.com", "iqiyipic.com", "qy.net", "qiyi.com"],
  },
  {
    id: "youku",
    nameZh: "优酷",
    nameEn: "Youku",
    categoryZh: "影视流媒体",
    categoryEn: "Video",
    glyph: "video",
    gradient: "from-sky-400 to-blue-600",
    processes: ["youku"],
    domains: ["youku.com", "ykimg.com"],
  },
  {
    id: "neteasemusic",
    nameZh: "网易云音乐",
    nameEn: "NetEase Music",
    categoryZh: "音乐播客",
    categoryEn: "Music",
    glyph: "music",
    gradient: "from-red-500 to-red-700",
    processes: ["neteasemusic", "cloudmusic"],
    domains: ["music.163.com", "music.126.net"],
  },
  {
    id: "hbo",
    nameZh: "Max",
    nameEn: "Max",
    categoryZh: "影视流媒体",
    categoryEn: "Streaming",
    glyph: "video",
    gradient: "from-blue-600 to-indigo-900",
    domains: ["max.com", "hbomax.com", "hbo.com"],
  },

  // ---- Developer, Productivity & Cloud ----
  {
    id: "github",
    nameZh: "GitHub",
    nameEn: "GitHub",
    categoryZh: "代码托管",
    categoryEn: "Dev",
    glyph: "github",
    gradient: "from-slate-700 to-zinc-900",
    processes: ["github desktop"],
    domains: ["github.com", "githubusercontent.com", "githubassets.com", "github.io", "githubcopilot.com", "ghcr.io"],
  },
  {
    id: "gitlab",
    nameZh: "GitLab",
    nameEn: "GitLab",
    categoryZh: "代码托管",
    categoryEn: "Dev",
    glyph: "gitlab",
    gradient: "from-orange-500 to-amber-700",
    domains: ["gitlab.com", "gitlab.io"],
  },
  {
    id: "cloudflare",
    nameZh: "Cloudflare",
    nameEn: "Cloudflare",
    categoryZh: "网络加速",
    categoryEn: "Cloud",
    glyph: "cloudflare",
    gradient: "from-orange-400 to-orange-600",
    domains: ["cloudflare.com", "cloudflare-dns.com", "cloudflareinsights.com", "cf-ipfs.com", "workers.dev", "pages.dev", "r2.dev"],
  },
  {
    id: "vercel",
    nameZh: "Vercel",
    nameEn: "Vercel",
    categoryZh: "云平台",
    categoryEn: "Cloud",
    glyph: "vercel",
    gradient: "from-zinc-700 to-black",
    domains: ["vercel.com", "vercel.app", "vercel-insights.com", "nextjs.org"],
  },
  {
    id: "docker",
    nameZh: "Docker",
    nameEn: "Docker",
    categoryZh: "容器服务",
    categoryEn: "Dev",
    glyph: "docker",
    gradient: "from-sky-500 to-blue-700",
    processes: ["docker", "orbstack", "com.docker"],
    domains: ["docker.com", "docker.io"],
  },
  {
    id: "vscode",
    nameZh: "VS Code",
    nameEn: "VS Code",
    categoryZh: "开发工具",
    categoryEn: "Dev",
    glyph: "vscode",
    gradient: "from-sky-500 to-blue-600",
    processes: ["code", "electron"],
    domains: ["vscode.dev", "visualstudio.com"],
  },
  {
    id: "figma",
    nameZh: "Figma",
    nameEn: "Figma",
    categoryZh: "设计协作",
    categoryEn: "Design",
    glyph: "figma",
    gradient: "from-violet-500 via-fuchsia-500 to-orange-400",
    processes: ["figma"],
    domains: ["figma.com"],
  },
  {
    id: "notion",
    nameZh: "Notion",
    nameEn: "Notion",
    categoryZh: "笔记文档",
    categoryEn: "Docs",
    glyph: "notion",
    gradient: "from-zinc-700 to-zinc-900",
    processes: ["notion"],
    domains: ["notion.so", "notion.site", "notion-static.com"],
  },
  {
    id: "obsidian",
    nameZh: "Obsidian",
    nameEn: "Obsidian",
    categoryZh: "知识库",
    categoryEn: "Docs",
    glyph: "obsidian",
    gradient: "from-purple-500 to-indigo-800",
    processes: ["obsidian"],
    domains: ["obsidian.md"],
  },
  {
    id: "aws",
    nameZh: "AWS",
    nameEn: "AWS",
    categoryZh: "云服务",
    categoryEn: "Cloud",
    glyph: "cloud",
    gradient: "from-amber-500 to-slate-800",
    domains: ["amazonaws.com", "aws.amazon.com", "cloudfront.net"],
  },
  {
    id: "npm",
    nameZh: "npm",
    nameEn: "npm",
    categoryZh: "包管理",
    categoryEn: "Dev",
    glyph: "code",
    gradient: "from-red-500 to-rose-700",
    processes: ["npm", "pnpm", "yarn", "bun", "node"],
    domains: ["npmjs.org", "npmjs.com", "yarnpkg.com"],
  },
  {
    id: "xcode",
    nameZh: "Xcode",
    nameEn: "Xcode",
    categoryZh: "开发工具",
    categoryEn: "Dev",
    glyph: "code",
    gradient: "from-blue-400 to-blue-600",
    processes: ["xcode", "swift", "xcodebuild"],
  },
  {
    id: "terminal",
    nameZh: "终端",
    nameEn: "Terminal",
    categoryZh: "命令行",
    categoryEn: "CLI",
    glyph: "terminal",
    gradient: "from-zinc-700 to-slate-900",
    processes: ["terminal", "iterm2", "warp", "alacritty", "kitty", "wezterm", "ghostty", "curl", "wget", "git", "ssh", "cargo", "rustc", "go", "python3", "python"],
  },
  {
    id: "dropbox",
    nameZh: "Dropbox",
    nameEn: "Dropbox",
    categoryZh: "云盘存储",
    categoryEn: "Storage",
    glyph: "cloud",
    gradient: "from-blue-500 to-indigo-600",
    processes: ["dropbox"],
    domains: ["dropbox.com", "dropboxapi.com", "dropboxusercontent.com"],
  },

  // ---- Apple / Google / Microsoft ----
  {
    id: "icloud",
    nameZh: "iCloud",
    nameEn: "iCloud",
    categoryZh: "云同步",
    categoryEn: "Cloud",
    glyph: "icloud",
    gradient: "from-sky-400 to-blue-500",
    processes: ["cloudd", "bird", "nsurlsessiond"],
    domains: ["icloud.com", "icloud-content.com", "me.com"],
  },
  {
    id: "appstore",
    nameZh: "App Store",
    nameEn: "App Store",
    categoryZh: "应用商店",
    categoryEn: "Store",
    glyph: "appstore",
    gradient: "from-sky-500 to-blue-700",
    processes: ["appstored", "appstore"],
    domains: ["apps.apple.com", "itunes.apple.com", "mzstatic.com", "amp-api.apps.apple.com"],
  },
  {
    id: "apple",
    nameZh: "Apple",
    nameEn: "Apple",
    categoryZh: "系统服务",
    categoryEn: "System",
    glyph: "apple",
    gradient: "from-slate-500 to-slate-700",
    processes: ["apsd", "trustd", "softwareupdated", "mobileassetd", "weatherd", "parsecd", "findmydeviced"],
    domains: ["apple.com", "cdn-apple.com", "aaplimg.com", "apple-dns.net", "push.apple.com"],
  },
  {
    id: "gmail",
    nameZh: "Gmail",
    nameEn: "Gmail",
    categoryZh: "电子邮箱",
    categoryEn: "Mail",
    glyph: "gmail",
    gradient: "from-red-500 to-amber-500",
    domains: ["mail.google.com", "gmail.com"],
  },
  {
    id: "google",
    nameZh: "Google",
    nameEn: "Google",
    categoryZh: "搜索与服务",
    categoryEn: "Google",
    glyph: "google",
    gradient: "from-blue-500 via-emerald-500 to-amber-500",
    domains: ["google.com", "google.com.hk", "googleapis.com", "gstatic.com", "googleusercontent.com", "ggpht.com", "gvt1.com", "gvt2.com", "android.com", "chromium.org", "firebaseio.com", "doubleclick.net"],
  },
  {
    id: "outlook",
    nameZh: "Outlook",
    nameEn: "Outlook",
    categoryZh: "电子邮箱",
    categoryEn: "Mail",
    glyph: "mail",
    gradient: "from-sky-500 to-blue-700",
    processes: ["microsoft outlook"],
    domains: ["outlook.com", "outlook.live.com", "office365.com", "hotmail.com"],
  },
  {
    id: "microsoft",
    nameZh: "Microsoft",
    nameEn: "Microsoft",
    categoryZh: "云与办公",
    categoryEn: "Microsoft",
    glyph: "microsoft",
    gradient: "from-sky-500 via-blue-600 to-indigo-600",
    processes: ["onedrive", "microsoft teams", "msteams"],
    domains: ["microsoft.com", "msn.com", "live.com", "office.com", "bing.com", "azure.com", "msftconnecttest.com", "msedge.net", "windows.net", "sharepoint.com", "onedrive.com"],
  },

  // ---- Gaming ----
  {
    id: "steam",
    nameZh: "Steam",
    nameEn: "Steam",
    categoryZh: "游戏平台",
    categoryEn: "Gaming",
    glyph: "steam",
    gradient: "from-slate-700 via-blue-900 to-slate-950",
    processes: ["steam", "steam_osx"],
    domains: ["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steamserver.net"],
  },
  {
    id: "mihoyo",
    nameZh: "米哈游",
    nameEn: "HoYoverse",
    categoryZh: "游戏服务",
    categoryEn: "Gaming",
    glyph: "game",
    gradient: "from-indigo-500 to-sky-500",
    domains: ["mihoyo.com", "hoyoverse.com", "hoyolab.com", "yuanshen.com", "bhsr.com"],
  },
  {
    id: "epic",
    nameZh: "Epic Games",
    nameEn: "Epic Games",
    categoryZh: "游戏平台",
    categoryEn: "Gaming",
    glyph: "game",
    gradient: "from-zinc-700 to-zinc-950",
    processes: ["epicgameslauncher"],
    domains: ["epicgames.com", "unrealengine.com"],
  },
  {
    id: "playstation",
    nameZh: "PlayStation",
    nameEn: "PlayStation",
    categoryZh: "游戏服务",
    categoryEn: "Gaming",
    glyph: "game",
    gradient: "from-blue-600 to-indigo-800",
    domains: ["playstation.com", "playstation.net", "sonyentertainmentnetwork.com"],
  },
  {
    id: "nintendo",
    nameZh: "Nintendo",
    nameEn: "Nintendo",
    categoryZh: "游戏服务",
    categoryEn: "Gaming",
    glyph: "game",
    gradient: "from-red-500 to-red-700",
    domains: ["nintendo.com", "nintendo.net", "nintendo.co.jp"],
  },

  // ---- Commerce, Pay & Domestic Services ----
  {
    id: "amazon",
    nameZh: "Amazon",
    nameEn: "Amazon",
    categoryZh: "电商购物",
    categoryEn: "Shopping",
    glyph: "amazon",
    gradient: "from-amber-400 to-orange-600",
    domains: ["amazon.com", "amazon.co.jp", "amazon.co.uk", "media-amazon.com", "ssl-images-amazon.com", "primevideo.com"],
  },
  {
    id: "taobao",
    nameZh: "淘宝",
    nameEn: "Taobao",
    categoryZh: "电商购物",
    categoryEn: "Shopping",
    glyph: "shop",
    gradient: "from-orange-500 to-red-500",
    domains: ["taobao.com", "tmall.com", "tbcdn.cn", "mmstat.com"],
  },
  {
    id: "jd",
    nameZh: "京东",
    nameEn: "JD.com",
    categoryZh: "电商购物",
    categoryEn: "Shopping",
    glyph: "shop",
    gradient: "from-red-500 to-rose-700",
    domains: ["jd.com", "360buyimg.com", "jd.hk"],
  },
  {
    id: "alipay",
    nameZh: "支付宝",
    nameEn: "Alipay",
    categoryZh: "支付金融",
    categoryEn: "Finance",
    glyph: "shop",
    gradient: "from-sky-500 to-blue-600",
    domains: ["alipay.com", "alipayobjects.com"],
  },
  {
    id: "stripe",
    nameZh: "Stripe",
    nameEn: "Stripe",
    categoryZh: "支付金融",
    categoryEn: "Finance",
    glyph: "stripe",
    gradient: "from-indigo-500 to-violet-600",
    domains: ["stripe.com", "stripe.network"],
  },
  {
    id: "paypal",
    nameZh: "PayPal",
    nameEn: "PayPal",
    categoryZh: "支付金融",
    categoryEn: "Finance",
    glyph: "paypal",
    gradient: "from-blue-600 to-sky-500",
    domains: ["paypal.com", "paypalobjects.com"],
  },
  {
    id: "meituan",
    nameZh: "美团",
    nameEn: "Meituan",
    categoryZh: "本地生活",
    categoryEn: "Life",
    glyph: "map",
    gradient: "from-yellow-400 to-amber-500",
    domains: ["meituan.com", "meituan.net", "dianping.com", "dpfile.com"],
  },
  {
    id: "amap",
    nameZh: "高德地图",
    nameEn: "Amap",
    categoryZh: "出行导航",
    categoryEn: "Maps",
    glyph: "map",
    gradient: "from-sky-500 to-cyan-600",
    domains: ["amap.com", "autonavi.com"],
  },
  {
    id: "baidu",
    nameZh: "百度",
    nameEn: "Baidu",
    categoryZh: "搜索服务",
    categoryEn: "Search",
    glyph: "search",
    gradient: "from-blue-500 to-indigo-600",
    domains: ["baidu.com", "bdstatic.com", "bdimg.com", "bcebos.com"],
  },
  {
    id: "wikipedia",
    nameZh: "Wikipedia",
    nameEn: "Wikipedia",
    categoryZh: "百科资料",
    categoryEn: "Reference",
    glyph: "globe",
    gradient: "from-slate-500 to-zinc-700",
    domains: ["wikipedia.org", "wikimedia.org", "wiktionary.org"],
  },
  {
    id: "speedtest",
    nameZh: "Speedtest",
    nameEn: "Speedtest",
    categoryZh: "网络测速",
    categoryEn: "Utility",
    glyph: "globe",
    gradient: "from-cyan-500 to-blue-700",
    processes: ["speedtest"],
    domains: ["speedtest.net", "ooklaserver.net", "fast.com"],
  },

  // ---- Browsers (matched AFTER specific web destination so Chrome -> YouTube shows YouTube!) ----
  {
    id: "safari",
    nameZh: "Safari",
    nameEn: "Safari",
    categoryZh: "浏览器",
    categoryEn: "Browser",
    glyph: "safari",
    gradient: "from-sky-400 to-blue-600",
    processes: ["safari", "com.apple.webkit"],
  },
  {
    id: "chrome",
    nameZh: "Chrome",
    nameEn: "Chrome",
    categoryZh: "浏览器",
    categoryEn: "Browser",
    glyph: "chrome",
    gradient: "from-blue-500 via-emerald-500 to-yellow-500",
    processes: ["google chrome", "chrome", "chromium"],
  },
  {
    id: "arc",
    nameZh: "Arc",
    nameEn: "Arc",
    categoryZh: "浏览器",
    categoryEn: "Browser",
    glyph: "arc",
    gradient: "from-indigo-500 via-purple-500 to-pink-500",
    processes: ["arc"],
  },
  {
    id: "firefox",
    nameZh: "Firefox",
    nameEn: "Firefox",
    categoryZh: "浏览器",
    categoryEn: "Browser",
    glyph: "firefox",
    gradient: "from-orange-500 via-rose-500 to-purple-600",
    processes: ["firefox", "zen"],
  },
  {
    id: "edge",
    nameZh: "Edge",
    nameEn: "Edge",
    categoryZh: "浏览器",
    categoryEn: "Browser",
    glyph: "edge",
    gradient: "from-cyan-400 to-blue-700",
    processes: ["microsoft edge", "msedge"],
  },
  {
    id: "brave",
    nameZh: "Brave",
    nameEn: "Brave",
    categoryZh: "浏览器",
    categoryEn: "Browser",
    glyph: "brave",
    gradient: "from-orange-500 to-red-600",
    processes: ["brave browser", "brave"],
  },
];

const BROWSER_IDS = new Set(["safari", "chrome", "arc", "firefox", "edge", "brave"]);

const FALLBACK_GRADIENTS = [
  "from-blue-500 to-indigo-600",
  "from-emerald-500 to-teal-600",
  "from-violet-500 to-purple-600",
  "from-amber-500 to-orange-600",
  "from-rose-500 to-pink-600",
  "from-cyan-500 to-sky-600",
  "from-fuchsia-500 to-purple-700",
  "from-teal-500 to-cyan-700",
];

const DNS_IPS = new Set([
  "1.1.1.1",
  "1.0.0.1",
  "8.8.8.8",
  "8.8.4.4",
  "9.9.9.9",
  "223.5.5.5",
  "223.6.6.6",
  "119.29.29.29",
  "114.114.114.114",
  "2606:4700:4700::1111",
  "2001:4860:4860::8888",
]);

const REJECT_PATTERN = /(^|[^a-z])(reject|block|drop|blackhole|deny)([^a-z]|$)/i;

function isIpLiteral(value: string): boolean {
  if (!value) return false;
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(value) || value.includes(":");
}

function isPrivateIp(ip: string): boolean {
  if (!ip) return false;
  if (
    ip === "127.0.0.1" ||
    ip === "::1" ||
    ip.startsWith("10.") ||
    ip.startsWith("192.168.") ||
    ip.startsWith("169.254.") ||
    ip.startsWith("fc") ||
    ip.startsWith("fd") ||
    ip.startsWith("fe80:")
  ) {
    return true;
  }
  const m = ip.match(/^172\.(\d{1,3})\./);
  if (m) {
    const second = Number(m[1]);
    return second >= 16 && second <= 31;
  }
  return false;
}

function hashText(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function toBrandInfo(rule: BrandRule): AppBrandInfo {
  return {
    id: rule.id,
    nameZh: rule.nameZh,
    nameEn: rule.nameEn,
    categoryZh: rule.categoryZh,
    categoryEn: rule.categoryEn,
    glyph: rule.glyph,
    gradient: rule.gradient,
    recognized: true,
  };
}

function matchDomainRule(host: string): BrandRule | null {
  const clean = host.trim().toLowerCase().replace(/\.$/, "");
  if (!clean || isIpLiteral(clean)) return null;
  for (const rule of BRAND_RULES) {
    if (!rule.domains) continue;
    for (const d of rule.domains) {
      if (clean === d || clean.endsWith(`.${d}`)) {
        return rule;
      }
    }
  }
  return null;
}

function matchProcessRule(process?: string, includeBrowsers = true): BrandRule | null {
  const clean = (process ?? "").trim().toLowerCase();
  if (!clean) return null;
  for (const rule of BRAND_RULES) {
    if (!rule.processes) continue;
    if (!includeBrowsers && BROWSER_IDS.has(rule.id)) continue;
    for (const p of rule.processes) {
      if (
        clean === p ||
        clean.startsWith(`${p} `) ||
        clean.startsWith(`${p}.`) ||
        clean.startsWith(`${p}-`) ||
        clean.startsWith(`${p}_`)
      ) {
        return rule;
      }
    }
  }
  return null;
}

/** 清理 macOS Helper 后缀，生成适合气泡显示的短进程名 */
export function formatProcessLabel(raw?: string): string {
  const s = (raw ?? "").trim();
  if (!s) return "";
  return s
    .replace(/\s+Helper(\s*\([^)]*\))?$/i, "")
    .replace(/\.(app|exe)$/i, "")
    .trim();
}

/**
 * 纯本地解析连接/规则对应的应用或网站品牌图标（绝不发起任何外部请求）。
 * 优先级：非浏览器原生进程 > 目标域名 > 浏览器进程 > DNS/局域网/IP > 根域字母徽章。
 */
export function resolveAppBrand(input: {
  process?: string;
  host?: string;
  destinationIP?: string;
  destinationPort?: string;
  rulePayload?: string;
}): AppBrandInfo {
  const host = (input.host ?? "").trim().replace(/^https?:\/\//i, "").split("/")[0].replace(/:\d+$/, "");
  const destIp = (input.destinationIP ?? "").trim();
  const port = (input.destinationPort ?? "").trim();
  const procLabel = formatProcessLabel(input.process);

  // 1) 优先识别非浏览器原生应用（如 Telegram / WeChat / Cursor / Spotify）
  const nativeProc = matchProcessRule(procLabel, false);
  if (nativeProc) return toBrandInfo(nativeProc);

  // 2) 目标域名精准匹配（如浏览器访问 YouTube / GitHub / ChatGPT 时展示网站品牌）
  const domainMatch = matchDomainRule(host) ?? matchDomainRule(input.rulePayload ?? "");
  if (domainMatch) return toBrandInfo(domainMatch);

  // 3) 浏览器进程兜底（访问未知小众站或裸 IP 时展示浏览器图标）
  const browserProc = matchProcessRule(procLabel, true);
  if (browserProc && (!host || isIpLiteral(host))) {
    return toBrandInfo(browserProc);
  }

  // 4) DNS / 局域网 / 公网直连 IP
  const candidateIp = isIpLiteral(host) ? host : !host && isIpLiteral(destIp) ? destIp : "";
  if (candidateIp) {
    if (DNS_IPS.has(candidateIp) || port === "53" || port === "853") {
      return {
        id: "dns",
        nameZh: "DNS 解析",
        nameEn: "DNS Lookup",
        categoryZh: "域名服务",
        categoryEn: "DNS",
        glyph: "dns",
        gradient: "from-cyan-500 to-teal-600",
        recognized: true,
      };
    }
    if (isPrivateIp(candidateIp)) {
      return {
        id: "lan",
        nameZh: "局域网设备",
        nameEn: "Local Network",
        categoryZh: "内网直连",
        categoryEn: "LAN",
        glyph: "lan",
        gradient: "from-amber-500 to-orange-600",
        recognized: true,
      };
    }
    return {
      id: "direct-ip",
      nameZh: candidateIp,
      nameEn: candidateIp,
      categoryZh: "IP 连接",
      categoryEn: "IP Endpoint",
      glyph: "ip",
      gradient: "from-slate-500 to-slate-700",
      recognized: false,
    };
  }

  // 5) 未知域名：提取根域名生成首字母质感徽章
  if (host) {
    const root = extractRootDomain(host);
    const labelBase = root.split(".")[0] || host;
    const pretty = labelBase.length <= 3
      ? labelBase.toUpperCase()
      : labelBase.charAt(0).toUpperCase() + labelBase.slice(1);
    const alnum = labelBase.replace(/[^a-zA-Z0-9\u4e00-\u9fa5]/g, "");
    const monogram = (alnum.slice(0, 2) || "•").toUpperCase();
    return {
      id: `domain:${root}`,
      nameZh: pretty,
      nameEn: pretty,
      categoryZh: browserProc ? browserProc.nameZh : "网页服务",
      categoryEn: browserProc ? browserProc.nameEn : "Web",
      glyph: "monogram",
      gradient: FALLBACK_GRADIENTS[hashText(root) % FALLBACK_GRADIENTS.length],
      monogram,
      recognized: false,
    };
  }

  // 6) 兜底未知进程或未知端点
  if (procLabel) {
    const monogram = procLabel.replace(/[^a-zA-Z0-9\u4e00-\u9fa5]/g, "").slice(0, 2).toUpperCase() || "A";
    return {
      id: `proc:${procLabel.toLowerCase()}`,
      nameZh: procLabel,
      nameEn: procLabel,
      categoryZh: "应用程序",
      categoryEn: "App",
      glyph: "monogram",
      gradient: FALLBACK_GRADIENTS[hashText(procLabel) % FALLBACK_GRADIENTS.length],
      monogram,
      recognized: false,
    };
  }

  return {
    id: "unknown",
    nameZh: "网络连接",
    nameEn: "Network",
    categoryZh: "未知",
    categoryEn: "Unknown",
    glyph: "globe",
    gradient: "from-slate-500 to-zinc-600",
    recognized: false,
  };
}

/** 统一归类连接四态：已拒绝 / 已终止 / 连接中 / 活跃中 */
export function classifyConnectionState(
  conn: Pick<ConnItem, "active" | "upload" | "download" | "chains" | "rule">,
  forceTerminated = false,
): ConnectionState {
  const chains = conn.chains ?? [];
  const rejectedByChain = chains.some((c) => REJECT_PATTERN.test(c));
  const rejectedByRule = REJECT_PATTERN.test(conn.rule ?? "");
  if (rejectedByChain || rejectedByRule) {
    return "rejected";
  }
  if (forceTerminated || !conn.active) {
    return "closed";
  }
  if ((conn.upload || 0) === 0 && (conn.download || 0) === 0) {
    return "connecting";
  }
  return "active";
}
