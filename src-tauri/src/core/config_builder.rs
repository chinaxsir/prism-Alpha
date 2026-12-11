//! 配置构建器：Clash YAML 订阅 → sing-box runtime JSON
//!
//! 输入支持：
//! 1. Clash/Mihomo 格式 YAML（最常见的订阅格式）
//! 2. 已是 sing-box JSON 的配置（原样透传）
//!
//! 输出 sing-box 配置包含：mixed 入站、可选 tun 入站、内置出站、
//! 节点出站、策略组、DNS、路由规则、clash_api 实验功能。
//!
//! 无法无损转换的项会写入 warnings，调用方应记录日志而不是直接失败。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use super::state::{OutboundMode, RunMode, UserSettings};

const DEFAULT_TEST_URL: &str = "http://cp.cloudflare.com/generate_204";
const TUN_TAG: &str = "tun-in";
const MIXED_TAG: &str = "mixed-in";

/// APP-10 任务2：判断 tag 是否为内置非代理出站（direct/block/dns-out 等）。
///
/// 这些 tag 是 sing-box 内置或框架生成的功能性出站，绝不可作为"代理节点"
/// 出现在：主选择器候选、节点列表 UI、自动测速选点、Go AIM 选点池中。
/// 匹配大小写不敏感，并兼容中文"直连"与 urltest 遗留 tag。
pub fn is_builtin_non_proxy_tag(tag: &str) -> bool {
    let t = tag.trim();
    if t.is_empty() {
        return true;
    }
    if t == "直连" {
        return true;
    }
    matches!(
        t.to_ascii_uppercase().as_str(),
        "DIRECT"
            | "BLOCK"
            | "REJECT"
            | "REJECT-DROP"
            | "PASS"
            | "COMPATIBLE"
            | "DNS-OUT"
            | "GLOBAL"
            | "AUTO"
            | "URLTEST"
            | "FALLBACK"
            | "LOADBALANCE"
            | "SELECTOR"
            // 【APP11 任务3】go-lan-home 是回家专用出站，绝不允许进入任何
            // 节点选择器 / GLOBAL 组 / urltest 自动测速组 / 默认兜底路由
            | "GO-LAN-HOME"
    ) || t.to_ascii_uppercase().starts_with("GO-AIM-PROBE")
        // 【APP40 任务2】多路内网档案：所有 go-lan-* 出站均为内置功能性出站
        || t.to_ascii_uppercase().starts_with("GO-LAN-")
}

/// 【APP33 任务1.1】信息展示/广告类假节点名称识别。
/// 只拦截"剩余流量/到期时间/官网公告"等信息类名称，绝不包含
/// "下载/高速/专线/倍率/流媒体"等真实节点常用词，防止误杀
/// 「美国凤凰城|高速下载」这类真实节点。
pub(crate) fn is_info_or_ad_node_name(name: &str) -> bool {
    let n = name.trim().to_lowercase();
    if n.is_empty() {
        return true;
    }
    const KEYWORDS: &[&str] = &[
        "剩余",
        "流量",
        "到期",
        "过期",
        "重置",
        "套餐",
        "有效期",
        "官网",
        "网址",
        "发布页",
        "地址发布",
        "最新地址",
        "备用地址",
        "防失联",
        "群组",
        "官方群",
        "电报群",
        "tg群",
        "频道",
        "客服",
        "工单",
        "公告",
        "通知",
        "使用说明",
        "使用必读",
        "教程",
        "必看",
        "优惠",
        "折扣",
        "续费",
        "购买",
        "邀请好友",
        "返利",
        "推广",
        "请更新",
        "更新订阅",
        "节点故障",
        "维护中",
        "http://",
        "https://",
        "t.me/",
    ];
    KEYWORDS.iter().any(|k| n.contains(k))
}

/// 【APP33 任务1.1】节点合法性校验（放宽版，严禁误杀真实节点）。
/// 仅在三种明确无效的情况下返回 false：
/// 1. 名称命中信息/广告黑名单（如「剩余流量：96GB」）；
/// 2. server 为空或为环回/占位地址（127.0.0.1 / 0.0.0.0 / localhost / ::1）；
/// 3. port <= 1（端口 0/1）。
/// UUID 长度/格式与 SS cipher 不再硬性拒绝——改由 node_to_outbound
/// 做兼容映射（chacha20-poly1305→chacha20-ietf-poly1305，dummy/空→none），
/// 杜绝误杀「美国凤凰城|高速下载」等真实节点导致策略组悬空引用崩溃。
pub(crate) fn is_valid_usable_proxy_node(node: &ClashNode) -> bool {
    if is_info_or_ad_node_name(&node.name) {
        return false;
    }
    let server = node.server.trim();
    if server.is_empty() || matches!(server, "127.0.0.1" | "0.0.0.0" | "localhost" | "::1") {
        return false;
    }
    if node.port <= 1 {
        return false;
    }
    true
}

/// 【APP50 任务2】auto_detect_interface 仅桌面端启用。
/// iOS NetworkExtension 沙盒内 sing-box DefaultInterfaceMonitor 无平台回调
/// 恒返回 nil 接口 → 全部 DNS 查询与出站连接 0ms 报 no available network
/// interface（log11 图1 全部节点超时根因）；Android 11+ SELinux 拦截
/// netlink 枚举。移动端由扩展层接管：iOS 扩展 sanitize 强制
/// route.default_interface = 物理网卡，Android 由 protect 回调保护 socket。
pub(crate) fn auto_detect_interface_enabled() -> bool {
    !cfg!(any(target_os = "android", target_os = "ios"))
}

/// 平台 TUN 网卡名策略：
/// - Android：TUN fd 由 VpnService.Builder 提供，严禁内核枚举/创建网卡；
/// - macOS：Darwin utun 驱动强制要求 `utun[0-9]*`（或省略由 sing-tun 自动分配
///   空闲 utunN），写入非 utun 名称（如 `prism-tun`）会导致 macOS TUN 启动必败；
/// - Windows/Linux/iOS：保持既有 `prism-tun`（iOS 扩展层独立处理，零影响移动端）。
pub(crate) fn tun_interface_name_for_target(target_os: &str) -> Option<&'static str> {
    match target_os {
        "android" | "macos" => None,
        _ => Some("prism-tun"),
    }
}

/// 【APP70 任务2.2】内置中国大陆核心域名后缀（不依赖 geosite.db）。
///
/// iOS 网络扩展为控制内存剥离了订阅内联规则与部分 geosite 规则后，
/// 国内域名必须仍能在 `dns.rules` / `route.rules` 命中 dns-direct / direct，
/// 否则会掉进 dns-remote（tcp://8.8.8.8 经海外节点）导致
/// `gw.alicdn.com -> dial tcp 172.64.229.88:443: network is unreachable`。
/// 该清单在 Rust 与 PacketTunnelProvider.swift 中必须保持 100% 同步。
pub(crate) const CN_DIRECT_DOMAIN_SUFFIXES: &[&str] = &[
    "cn",
    "xn--fiqs8s",
    "xn--55qx5d",
    "xn--io0a7i",
    "baidu.com",
    "bdstatic.com",
    "baidupcs.com",
    "qq.com",
    "weixin.qq.com",
    "weixinbridge.com",
    "wechat.com",
    "tenpay.com",
    "gtimg.cn",
    "gtimg.com",
    "qpic.cn",
    "qlogo.cn",
    "myqcloud.com",
    "tencent.com",
    "tencent-cloud.net",
    "taobao.com",
    "tmall.com",
    "alicdn.com",
    "aliyun.com",
    "aliyuncs.com",
    "alipay.com",
    "alipayobjects.com",
    "alibaba.com",
    "alibaba-inc.com",
    "dingtalk.com",
    "goofish.com",
    "tbcache.com",
    "mmstat.com",
    "youku.com",
    "ucweb.com",
    "amap.com",
    "jd.com",
    "360buyimg.com",
    "jdcloud.com",
    "bilibili.com",
    "hdslb.com",
    "biliapi.net",
    "biliapi.com",
    "bilivideo.com",
    "douyin.com",
    "douyincdn.com",
    "byteimg.com",
    "bytedance.com",
    "toutiao.com",
    "snssdk.com",
    "pstatp.com",
    "volces.com",
    "feishu.cn",
    "xiaohongshu.com",
    "xhscdn.com",
    "kuaishou.com",
    "yximgs.com",
    "163.com",
    "126.com",
    "126.net",
    "127.net",
    "netease.com",
    "sina.com.cn",
    "weibo.com",
    "weibocdn.com",
    "sinaimg.cn",
    "meituan.com",
    "meituan.net",
    "dianping.com",
    "dpfile.com",
    "pinduoduo.com",
    "yangkeduo.com",
    "pddugc.com",
    "xiaomi.com",
    "mi.com",
    "miui.com",
    "huawei.com",
    "vmall.com",
    "hicloud.com",
    "dbankcdn.com",
    "zhihu.com",
    "zhimg.com",
    "csdn.net",
    "juejin.cn",
    "gitee.com",
    "oschina.net",
    "ctrip.com",
    "12306.cn",
    "didiglobal.com",
    "didichuxing.com",
    "apple.com",
    "icloud.com",
    "icloud.com.cn",
    "icloud-content.com",
    "mzstatic.com",
    "cdn-apple.com",
    "aaplimg.com",
    // 【APP71 任务7】扩充：主流非 .cn 后缀的大陆服务 / CDN / 云厂商域名。
    // iOS 扩展剥离 geosite.db 后，未命中该名单的大陆站点会掉进策略组，
    // 经海外节点回源导致首包数秒延迟；补齐后域名级直接判定 → direct，
    // 零额外解析、零额外探测。本清单与 PacketTunnelProvider.swift 中
    // cnDirectDomainSuffixes 必须保持 100% 同步（顺序也需一致）。
    // 百度生态
    "baiducontent.com",
    "bdimg.com",
    "bdurl.net",
    "baidustatic.com",
    "bcebos.com",
    "yunjiasu-cdn.net",
    "baifubao.com",
    // 腾讯生态扩展
    "weixin.com",
    "foxmail.com",
    "tencent.cn",
    "tencent-cloud.com",
    "qcloud.com",
    "qcloudimg.com",
    "tencentcloudapi.com",
    "tencentmusic.com",
    "qqmusic.com",
    "kugou.com",
    "kuwo.cn",
    "weiyun.com",
    "dnspod.cn",
    "dnspod.com",
    // 阿里生态扩展
    "alibabacloud.com",
    "aliyuncdn.com",
    "aliuser.com",
    "cnzz.com",
    "umeng.com",
    "alipay-eco.com",
    // 字节生态扩展
    "ixigua.com",
    "douyinvod.com",
    "douyinstatic.com",
    "amemv.com",
    "feishucdn.com",
    // 网易生态扩展
    "netease.im",
    "youdao.com",
    "163yun.com",
    "neteasegames.com",
    "lofter.com",
    // 门户 / 视频 / 音乐
    "sina.cn",
    "sina.com",
    "sohu.com",
    "ifeng.com",
    "iqiyi.com",
    "qiyi.com",
    "qy.net",
    "mgtv.com",
    "pptv.com",
    "letv.com",
    "le.com",
    // 社区 / 生活 / 出行 / 招聘 / 电商扩展
    "douban.com",
    "doubanio.com",
    "58.com",
    "anjuke.com",
    "lianjia.com",
    "ke.com",
    "zhaopin.com",
    "51job.com",
    "zhipin.com",
    "bosszhipin.com",
    "lagou.com",
    "ele.me",
    "elemecdn.com",
    "smzdm.com",
    "hupu.com",
    "qunar.com",
    "ly.com",
    "tuniu.com",
    "autonavi.com",
    "sf-express.com",
    "unionpay.com",
    "unionpaysecure.com",
    "21cn.com",
    // 对象存储 / 云 CDN
    "qiniu.com",
    "qiniucdn.com",
    "qnssl.com",
    "clouddn.com",
    "upyun.com",
    // 开发 / 工具
    "cnblogs.com",
    "51cto.com",
    "chinaz.com",
    "runoob.com",
    // 【APP72 任务3.2】补齐：微信生态 / 电商 / 短视频 / 手机厂商 /
    // 金融 / 内容社区等高频大陆域名（仍不含任何海外通用后缀）。
    "1688.com",
    "servicewechat.com",
    "douyinpic.com",
    "volcengine.com",
    "zjcdn.com",
    "gifshow.com",
    "jcloudcs.com",
    "jdpay.com",
    "pddpic.com",
    "sankuai.com",
    "xiaomi.net",
    "honor.com",
    "oppo.com",
    "vivo.com",
    "coloros.com",
    "acgvideo.com",
    "bilivideo.cn",
    "71.am",
    "cainiao.com",
    "fliggy.com",
    "nga.cn",
    "music.163.com",
    "ydstatic.com",
    "ccb.com",
    "abchina.com",
    "cmbchina.com",
    "bankcomm.com",
    "psbc.com",
    "95516.com",
    "apple-cloudkit.com",
    // 【APP79 任务3.3】补齐政务 / 教育 / 民生 / 银行高频后缀。
    // com.cn / net.cn / org.cn / gov.cn / edu.cn / ac.cn 为大陆专属二阶域，
    // 命中即大陆目标；金融类逐条列出避免误伤境外同名域名。
    "gov.cn",
    "edu.cn",
    "org.cn",
    "net.cn",
    "com.cn",
    "ac.cn",
    "icbc.com.cn",
    "bankofchina.com",
    "boc.cn",
    "cebbank.com",
    "citicbank.com",
    "pingan.com",
    "pingan.com.cn",
    "spdb.com.cn",
    "cib.com.cn",
    "cmbc.com.cn",
    "hxbank.com.cn",
    "gf.com.cn",
    "eastmoney.com",
    "10jqka.com.cn",
    "snowballfinance.com",
    "xueqiu.com",
    // 音视频 / 直播 / 音乐 / 阅读
    "douyu.com",
    "douyucdn.cn",
    "huya.com",
    "msstatic.com",
    "yy.com",
    "miguvideo.com",
    "migu.cn",
    "ximalaya.com",
    "xmcdn.com",
    "acfun.cn",
    "aixifan.com",
    "jjwxc.net",
    "qidian.com",
    "yuewen.com",
    "zongheng.com",
    // 电商 / 快递 / 出行 / 本地生活
    "dewu.com",
    "poizon.com",
    "shizhuang-inc.com",
    "vip.com",
    "appsimg.com",
    "suning.com",
    "suning.cn",
    "dangdang.com",
    "freshippo.com",
    "luckincoffee.com",
    "heytea.com",
    "sto.cn",
    "yto.net.cn",
    "zto.com",
    "jtexpress.com.cn",
    "hellobike.com",
    "t3go.cn",
    "caocaokeji.cn",
    "12306.com",
    "umetrip.com",
    "variflight.com",
    // 办公 / 协同 / 游戏 / 手机生态 / CDN
    "wps.cn",
    "wps.com",
    "kdocs.cn",
    "kingsoft.com",
    "ksyun.com",
    "ksyungslb.com",
    "wemeet.tencent.com",
    "voovmeeting.com",
    "yuque.com",
    "nlark.com",
    "dingtalkapps.com",
    "mihoyo.com",
    "hoyoverse.com",
    "hypergryph.com",
    "tapimg.com",
    "taptap.cn",
    "meizu.com",
    "flyme.cn",
    "oneplus.com",
    "realme.com",
    "lenovo.com.cn",
    "chinacache.com",
    "chinacache.net",
    "wangsu.com",
    "wsglb0.com",
    // 【APP80 任务2.3】导航 / 打车 / 航班 / 音乐长尾域名补全
    "gaode.com",
    "amapauto.com",
    "a-map.cn",
    "baidumap.com",
    "daohang.qq.com",
    "navinfo.com",
    "careland.com.cn",
    "ovital.com",
    "udache.com",
    "xiaojukeji.com",
    "huaxiaozhu.com",
    "didapinche.com",
    "saicmobility.com",
    "122.gov.cn",
    "y.qq.com",
    "music.qq.com",
    "kugou.net",
    "kgimg.com",
    "koowo.com",
    "wesingapp.com",
    "music.126.net",
    "qishui.com",
    "sodamusic.com",
    "douyinmusic.com",
    "bodianmusic.com",
    "taihe.com",
    "91q.com",
    "qianqian.com",
    "qingting.fm",
    "qtfm.cn",
    "lizhi.fm",
    "lizhicdn.com",
    "missevan.com",
    "maoer.com",
    "lrts.me",
    "changba.com",
    // 高频大陆 App / CDN / 国产 AI 与生活服务补全（与 Swift cnDirectDomainSuffixes 100% 同步）
    "qcloudcdn.com",
    "myapp.com",
    "sogou.com",
    "bytedns.com",
    "bytetos.com",
    "bytegoofy.com",
    "zijieapi.com",
    "toutiaocdn.com",
    "toutiaoimg.com",
    "iesdouyin.com",
    "douyinliving.com",
    "taobaocdn.com",
    "alicloud.com",
    "360buy.com",
    "jcloudimg.com",
    "xhscdn.net",
    "kuaishouzt.com",
    "kwimgs.com",
    "ksapisrv.com",
    "biligame.com",
    "biliimg.com",
    "deepseek.com",
    "doubao.com",
    "baichuan-ai.com",
    "kuaidi100.com",
    "yundaex.com",
    "chaoxing.com",
    "miyoushe.com",
    // 【v0.4.42】增强中国大陆直连：国产 AI / 全网主流 CDN 调度域 / 车企手机 / Steam 国内下载 / 金融出行社区（非 .cn，零重复、零海外冲突，与 Swift 100% 同序同步）
    "kimi.ai",
    "kimi.com",
    "qwen.ai",
    "tongyi.com",
    "qianwen.com",
    "minimaxi.com",
    "hailuoai.com",
    "lingyiwanwu.com",
    "stepfun.com",
    "yuanbao.tencent.com",
    "hunyuan.tencent.com",
    "yiyan.baidu.com",
    "cdngslb.com",
    "alikunlun.com",
    "alikunlun.net",
    "kunlun.com",
    "kunlunca.com",
    "kunlungr.com",
    "kunlunle.com",
    "kunlunno.com",
    "kunlunpi.com",
    "kunlunra.com",
    "kunlunsa.com",
    "kunlunsl.com",
    "kunlunar.com",
    "kunlunhuf.com",
    "alibabausercontent.com",
    "alicdn.net",
    "aliyun-inc.com",
    "alipan.com",
    "aliyundrive.com",
    "antgroup.com",
    "antfin.com",
    "alipaydns.com",
    "taopiaopiao.com",
    "alitrip.com",
    "hichina.com",
    "cdntips.com",
    "cdntips.net",
    "dnsv1.com",
    "tcdnvod.com",
    "spcdntip.com",
    "smtcdns.com",
    "smtcdns.net",
    "tencentyun.com",
    "tencentcs.com",
    "qzone.com",
    "qqmail.com",
    "wechatos.net",
    "igamecj.com",
    "bytedance.net",
    "bytedns1.com",
    "bytednsdoc.com",
    "bytecdntp.com",
    "byteeffecttos.com",
    "bytegecko.com",
    "bytemastatic.com",
    "byteacctimg.com",
    "bytescm.com",
    "toutiaocloud.com",
    "toutiaocloud.net",
    "toutiaopage.com",
    "toutiaostatic.com",
    "toutiaovod.com",
    "douyinact.com",
    "douyincdn.net",
    "huoshan.com",
    "jianying.com",
    "fanqienovel.com",
    "fqnovel.com",
    "dongchedi.com",
    "dcdapp.com",
    "pipix.com",
    "larkoffice.com",
    "volccdn.com",
    "volcimagex.com",
    "volcvideo.com",
    "volcengineapi.com",
    "bdxiguastatic.com",
    "bdxiguavod.com",
    "ixiguavideo.com",
    "wscdns.com",
    "wswebpic.com",
    "wsdvs.com",
    "wscloudcdn.com",
    "lxdns.com",
    "ourdvs.com",
    "ourdvsss.com",
    "baishan.com",
    "bsgslb.com",
    "qingcdn.com",
    "upaiyun.com",
    "aicdn.com",
    "qbox.me",
    "qiniudn.com",
    "qiniudns.com",
    "ufileos.com",
    "ksyuncdn.com",
    "huaweicloud.com",
    "huaweicloudapis.com",
    "myhuaweicloud.com",
    "hc-cdn.com",
    "hihonor.com",
    "hihonorcloud.com",
    "mi-img.com",
    "mijia.tech",
    "miwifi.com",
    "xiaomiyoupin.com",
    "heytap.com",
    "heytapimage.com",
    "heytapdownload.com",
    "heytapmobi.com",
    "oppomobile.com",
    "dji.com",
    "djicdn.com",
    "byd.com",
    "nio.com",
    "xiaopeng.com",
    "lixiang.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "steamcontent.com",
    "steamserver.net",
    "dl.steam.clngaa.com",
    "st.dl.eccdnx.com",
    "st.dl.bscstorage.net",
    "baidubce.com",
    "bceimg.com",
    "bdstatic.net",
    "iqiyipic.com",
    "ppsimg.com",
    "jdcloud-api.com",
    "jdcloudstatic.com",
    "jcloudstatic.com",
    "jcloud-cdn.com",
    "kuaishoupay.com",
    "kwaicdn.com",
    "kwaizt.com",
    "hdslb.net",
    "b23.tv",
    "biligame.net",
    "bilivideo.net",
    "icbc.com",
    "boc.com",
    "spdb.com",
    "cib.com",
    "cmbc.com",
    "ecitic.com",
    "ths123.com",
    "dfcfw.com",
    "gtja.com",
    "citics.com",
    "csc108.com",
    "yinlian.com",
    "lakala.com",
    "yeepay.com",
    "shunfeng.com",
    "yto.com",
    "qunarzz.com",
    "qyer.com",
    "tongcheng.com",
    "elong.com",
    "csair.com",
    "ceair.com",
    "hnair.com",
    "xiamenair.com",
    "springairlines.com",
    "huazhu.com",
    "jinjiang.com",
    "tujia.com",
    "jianshu.com",
    "segmentfault.com",
    "nowcoder.com",
    "lanhuapp.com",
    "mastergo.com",
    "js.design",
    "modao.cc",
    "processon.com",
    "shimo.im",
    "wolai.com",
    "mubu.com",
    "flomoapp.com",
    "iciba.com",
    "icourse163.org",
    "xuetangx.com",
    "zhihuishu.com",
    "zuoyebang.com",
    "yuanfudao.com",
    "koolearn.com",
    "shanbay.com",
    "baicizhan.com",
    "eudic.net",
    "frdic.com",
    "hongxiu.com",
    "17k.com",
    "faloo.com",
    "kuaikanmanhua.com",
    "dmzj.com",
    "taptap.com",
    "4399.com",
    "3dmgame.com",
    "gamersky.com",
    "ali213.net",
    "heybox.com",
    "kurogame.com",
    "papegames.com",
    "lilithgames.com",
    "xd.com",
    "xdcdn.net",
    "wanmei.com",
    "sdo.com",
    "37.com",
    "immomo.com",
    "tantanapp.com",
    "yystatic.com",
    "douyucdn.com",
    "gotokeep.com",
    "keepcdn.com",
    "boohee.com",
    "dxycdn.com",
    "haodf.com",
    "chunyu.me",
    "guahao.com",
    "wedoctor.com",
    "meitu.com",
    "meitudata.com",
    "36kr.com",
    "huxiu.com",
    "ithome.com",
    "mydrivers.com",
    "yiche.com",
    "bitauto.com",
    "guazi.com",
    "che168.com",
    "maoyan.com",
    "damai.com",
    "xiachufang.com",
    "douguo.com",
    "meishichina.com",
    "zfrontier.com",
    "chiphell.com",
    "178.com",
    "tgbus.com",
    "saraba1st.com",
    "huaban.com",
    "imooc.com",
    "geekbang.org",
    "coding.net",
    "cnb.cool",
    "gitcode.com",
    "gitcode.net",
    "hf-mirror.com",
    "10010.com",
    "chinaunicom.com",
    "chinamobile.com",
    "local",
    "lan",
];

/// 【APP70 任务2.2 / v0.4.42】中国大陆确定归属纯 CN 公网 IPv4 CIDR（共 158 条，经 geoip.db 全树校验）。
///
/// 覆盖 56.3%+ 中国大陆全部 IPv4 地址，同时剔除旧版含海外 IP 的不纯网段（120.24/13、203.209/16 等），
/// 严守 ACP10 铁律（绝不含 /6 /7 /8 超宽 APNIC 混杂段，不含任何私网段）。
/// 四端通用：macOS/Windows/Android L3 TUN 排除路由 + iOS excludedRoutes + IP 级直连兜底；
/// 与 PacketTunnelProvider.swift 中 cnDirectCIDRs 保持 100% 同序同步。
pub(crate) const CN_DIRECT_CIDRS: &[&str] = &[
    "1.80.0.0/12",
    "8.129.0.0/16",
    "14.16.0.0/12",
    "14.112.0.0/12",
    "14.144.0.0/12",
    "14.208.0.0/12",
    "27.16.0.0/12",
    "27.192.0.0/11",
    "36.16.0.0/12",
    "36.96.0.0/11",
    "36.128.0.0/10",
    "36.192.0.0/11",
    "39.64.0.0/11",
    "39.96.0.0/13",
    "39.128.0.0/10",
    "42.128.0.0/12",
    "42.160.0.0/12",
    "42.208.0.0/12",
    "42.224.0.0/12",
    "43.176.0.0/12",
    "47.92.0.0/14",
    "47.96.0.0/11",
    "49.51.0.0/16",
    "58.32.0.0/11",
    "58.144.0.0/16",
    "58.192.0.0/12",
    "58.216.0.0/16",
    "58.240.0.0/12",
    "59.32.0.0/11",
    "59.64.0.0/12",
    "59.110.0.0/16",
    "59.192.0.0/10",
    "60.0.0.0/11",
    "60.160.0.0/11",
    "60.208.0.0/12",
    "61.128.0.0/10",
    "81.68.0.0/14",
    "101.16.0.0/12",
    "101.37.0.0/16",
    "101.80.0.0/12",
    "101.144.0.0/12",
    "101.200.0.0/16",
    "106.11.0.0/16",
    "106.12.0.0/14",
    "106.16.0.0/12",
    "106.32.0.0/12",
    "106.52.0.0/14",
    "106.75.0.0/16",
    "106.80.0.0/12",
    "106.112.0.0/12",
    "106.224.0.0/12",
    "110.96.0.0/11",
    "110.176.0.0/12",
    "110.192.0.0/11",
    "110.240.0.0/12",
    "111.0.0.0/10",
    "111.128.0.0/11",
    "111.192.0.0/12",
    "112.0.0.0/10",
    "112.80.0.0/12",
    "112.124.0.0/14",
    "112.224.0.0/11",
    "113.64.0.0/10",
    "113.224.0.0/12",
    "114.80.0.0/12",
    "114.115.0.0/16",
    "114.208.0.0/12",
    "114.224.0.0/11",
    "115.48.0.0/12",
    "115.192.0.0/11",
    "115.224.0.0/12",
    "116.16.0.0/12",
    "116.62.0.0/16",
    "116.128.0.0/10",
    "116.207.0.0/16",
    "116.224.0.0/12",
    "117.144.0.0/12",
    "117.160.0.0/11",
    "118.31.0.0/16",
    "118.178.0.0/16",
    "119.3.0.0/16",
    "119.29.0.0/16",
    "119.84.0.0/14",
    "119.112.0.0/12",
    "119.128.0.0/12",
    "119.176.0.0/12",
    "120.0.0.0/12",
    "120.32.0.0/12",
    "120.55.0.0/16",
    "120.192.0.0/10",
    "121.16.0.0/12",
    "121.36.0.0/16",
    "121.40.0.0/14",
    "122.64.0.0/11",
    "122.112.0.0/16",
    "122.224.0.0/12",
    "123.56.0.0/15",
    "123.64.0.0/11",
    "123.112.0.0/12",
    "123.144.0.0/12",
    "123.160.0.0/12",
    "124.224.0.0/12",
    "125.32.0.0/12",
    "125.64.0.0/11",
    "125.112.0.0/12",
    "129.28.0.0/16",
    "132.232.0.0/16",
    "134.175.0.0/16",
    "139.9.0.0/16",
    "139.129.0.0/16",
    "171.80.0.0/12",
    "171.112.0.0/12",
    "171.208.0.0/12",
    "175.0.0.0/12",
    "175.24.0.0/14",
    "175.48.0.0/12",
    "175.64.0.0/11",
    "175.160.0.0/12",
    "180.76.0.0/16",
    "180.96.0.0/11",
    "180.160.0.0/12",
    "182.32.0.0/12",
    "182.61.0.0/16",
    "182.92.0.0/16",
    "182.96.0.0/11",
    "182.128.0.0/12",
    "183.0.0.0/10",
    "183.128.0.0/11",
    "183.192.0.0/10",
    "193.112.0.0/16",
    "202.96.0.0/12",
    "202.192.0.0/12",
    "203.209.224.0/19",
    "210.21.0.0/16",
    "210.22.0.0/16",
    "210.32.0.0/12",
    "211.80.0.0/12",
    "211.136.0.0/13",
    "211.144.0.0/12",
    "218.0.0.0/11",
    "218.64.0.0/11",
    "218.192.0.0/12",
    "219.128.0.0/11",
    "219.224.0.0/12",
    "220.160.0.0/11",
    "220.192.0.0/12",
    "221.204.0.0/16",
    "221.208.0.0/12",
    "222.16.0.0/12",
    "222.32.0.0/11",
    "222.64.0.0/11",
    "222.128.0.0/12",
    "222.176.0.0/12",
    "222.192.0.0/11",
    "223.0.0.0/12",
    "223.64.0.0/11",
    "223.96.0.0/12",
    "223.144.0.0/12",
];

/// `route_exclude_address` 只接受公网 IPv4 CIDR：私网 / 回环 / 链路本地 /
/// 组播段绝不排除，否则会把局域网与本机流量错误地踢出 TUN。
fn is_public_ipv4_cidr(cidr: &str) -> bool {
    let Some(ip) = cidr
        .split('/')
        .next()
        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
    else {
        return false;
    };
    let [a, b, ..] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || a >= 224)
}

/// 【APP72 任务3.2】常见海外站点域名后缀：DNS 走 dns-remote（经主代理出境），
/// 避免国内 DNS 污染导致「域名正确但 IP 被投毒 → 直连失败」。大陆站点由更
/// 靠前的 CN 后缀 / geosite 规则命中 dns-direct，不受影响。
/// 与 PacketTunnelProvider.swift 中 proxyDomainSuffixes 保持 100% 同步。
pub(crate) const PROXY_DOMAIN_SUFFIXES: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "anthropic.com",
    "claude.ai",
    "gemini.google.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "netflix.com",
    "nflxvideo.net",
    "nflximg.net",
    "nflxext.com",
    "nflxso.net",
    "disneyplus.com",
    "disney-plus.net",
    "bamgrid.com",
    "dssott.com",
    "tiktok.com",
    "tiktokv.com",
    "byteoversea.com",
    "ibytedtos.com",
    "twitter.com",
    "x.com",
    "twimg.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.net",
    "telegram.org",
    "t.me",
    "github.com",
    "githubusercontent.com",
    "figma.com",
    "notion.so",
    "dropbox.com",
    "spotify.com",
    "soundcloud.com",
    "twitch.tv",
    "reddit.com",
    "wikipedia.org",
    // 补全高频海外/受阻站点、AI 与社交/开发依赖域（与 Swift proxyDomainSuffixes 100% 同步）
    "v2ex.com",
    "youtu.be",
    "g.co",
    "gmail.com",
    "gvt1.com",
    "gvt2.com",
    "android.com",
    "chromium.org",
    "ai.google.dev",
    "deepmind.com",
    "perplexity.ai",
    "x.ai",
    "grok.com",
    "poe.com",
    "huggingface.co",
    "cursor.sh",
    "cursor.com",
    "fbcdn.net",
    "cdninstagram.com",
    "whatsapp.com",
    "wa.me",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "telegram.me",
    "tdesktop.com",
    "telegra.ph",
    "telesco.pe",
    "line.me",
    "line-scdn.net",
    "redd.it",
    "redditstatic.com",
    "redditmedia.com",
    "medium.com",
    "quora.com",
    "pixiv.net",
    "pximg.net",
    "scdn.co",
    "spotifycdn.com",
    "ttvnw.net",
    "jtvnw.net",
    "wikimedia.org",
    "duckduckgo.com",
    "gitlab.com",
    "stackoverflow.com",
    "npmjs.org",
    "pypi.org",
    "crates.io",
];

/// 【APP72 任务3.2】海外站点关键词（后缀未覆盖时的兜底），仅用于 DNS 走远端。
pub(crate) const PROXY_DOMAIN_KEYWORDS: &[&str] = &[
    "openai",
    "anthropic",
    "claude",
    "gemini",
    "netflix",
    "disney",
    "tiktok",
    "telegram",
];

pub struct BuiltConfig {
    pub config: Value,
    /// 转换过程中的降级/跳过提示（不致命）
    pub warnings: Vec<String>,
    /// route.final 指向的出站（主策略组链入口，用于解析主选择组）
    pub final_group: String,
}

// ---------------- 输入：Clash 订阅结构 ----------------

#[derive(Deserialize, Default)]
struct ClashProfile {
    #[serde(default)]
    proxies: Vec<ClashNode>,
    #[serde(default, rename = "proxy-groups")]
    proxy_groups: Vec<ClashGroup>,
    #[serde(default)]
    rules: Vec<String>,
    /// 策略组通过 `use:` 引用的节点集合（多数为远程 http 订阅片段）
    #[serde(default, rename = "proxy-providers")]
    proxy_providers: HashMap<String, ProviderDef>,
}

/// 供外部模块（订阅更新流程）读取 proxy-providers 的公开视图
#[derive(Deserialize, Default)]
pub struct ClashProfileView {
    #[serde(default, rename = "proxy-providers")]
    pub proxy_providers: HashMap<String, ProviderView>,
}

/// 【APP15 任务3.1】Clash YAML 截断/畸形自愈解析器。
///
/// 机场返回的订阅在弱网下常被截断在第 N 行（如尾部某个节点的半截
/// flow mapping `- { name: 香港 01, type: vmess, server: ...`），
/// 整份 YAML 因此解析失败，用户看到「订阅内容不是有效的 Clash YAML」。
///
/// 三级自愈：
/// 1. 直接完整解析（正常路径，零开销）；
/// 2. 策略 A：从尾部按「安全断点」（列表项开头 / 顶层键 / 空行）逐级
///    回退截断，丢弃被截断的残行/残节点后重试；
/// 3. 策略 B：逐行提取 `proxies:` 段的 `- { ... }` 节点对象单独解析，
///    只要逐个节点合法即可恢复绝大部分可用节点。
fn parse_clash_profile_resilient(text: &str) -> Result<ClashProfile> {
    let trimmed = text.trim();
    if let Ok(profile) = serde_yaml::from_str::<ClashProfile>(trimmed) {
        return Ok(profile);
    }
    let first_err = serde_yaml::from_str::<ClashProfile>(trimmed)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();

    // ---- 策略 A：尾部安全断点回退截断 ----
    let lines: Vec<&str> = trimmed.lines().collect();
    let mut candidates: Vec<usize> = Vec::new();
    for i in (1..lines.len()).rev() {
        let line = lines[i];
        let is_break_point = line.trim().is_empty()
            || line.trim_start().starts_with("- ")
            || !line.starts_with([' ', '\t']);
        if is_break_point {
            candidates.push(i);
            if candidates.len() >= 60 {
                break;
            }
        }
    }
    for cut in candidates {
        let candidate = lines[..cut].join("\n");
        if let Ok(profile) = serde_yaml::from_str::<ClashProfile>(&candidate) {
            tracing::warn!("订阅 YAML 尾部截断，已在第 {cut} 行回退自愈解析");
            return Ok(profile);
        }
    }

    // ---- 策略 B：逐行提取 `- { ... }` 节点对象单独解析 ----
    let nodes = extract_flow_style_nodes(trimmed);
    if !nodes.is_empty() {
        tracing::warn!(
            "订阅 YAML 畸形，已逐行提取自愈恢复 {} 个节点（原始错误: {first_err}）",
            nodes.len()
        );
        return Ok(ClashProfile {
            proxies: nodes,
            ..Default::default()
        });
    }

    Err(anyhow::anyhow!(
        "订阅内容不是有效的 Clash YAML（{first_err}）"
    ))
}

/// 【APP15 任务3.1】从 `proxies:` 段逐行提取 `- { ... }` flow mapping 节点，
/// 按花括号配对合并跨行片段，逐个独立解析（单节点失败不影响其它节点）。
fn extract_flow_style_nodes(text: &str) -> Vec<ClashNode> {
    let mut out: Vec<ClashNode> = Vec::new();
    let mut in_proxies = false;
    let mut buf = String::new();
    let mut depth: i32 = 0;
    let balance = |s: &str| -> i32 {
        s.chars().fold(0, |acc, c| match c {
            '{' => acc + 1,
            '}' => acc - 1,
            _ => acc,
        })
    };
    for line in text.lines() {
        let t = line.trim();
        if !in_proxies {
            if t == "proxies:" {
                in_proxies = true;
            }
            continue;
        }
        // proxies 段结束：出现新的顶层键
        if !line.starts_with([' ', '\t']) && !t.is_empty() && !t.starts_with('-') {
            break;
        }
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if depth == 0 {
            let Some(rest) = t.strip_prefix("- ") else {
                continue;
            };
            buf = rest.trim().to_string();
            depth = balance(&buf);
        } else {
            buf.push(' ');
            buf.push_str(t);
            depth += balance(t);
        }
        if depth <= 0 {
            if let Ok(node) = serde_yaml::from_str::<ClashNode>(&buf) {
                out.push(node);
            }
            buf.clear();
            depth = 0;
        }
    }
    out
}

/// 订阅内容落盘前校验：必须包含节点 / 策略组 / proxy-provider 之一。
/// 防止机场返回 HTML 错误页、限流提示等无效内容覆盖掉本地可用订阅，
/// 导致启动时报「未解析到任何节点或策略组」。
pub fn validate_subscription_text(text: &str) -> Result<(), String> {
    // 【APP15 任务3.1】走自愈解析器：尾部被截断的订阅不再整份拒绝
    let profile: ClashProfile = parse_clash_profile_resilient(text).map_err(|e| format!("{e}"))?;

    // 检查 proxies：不仅要有节点，且节点必须通过合法性校验（剔除
    // 「剩余流量/到期时间」等信息展示类假节点与 127.x 环回占位节点）。
    // 注意：build() 会以同一标准过滤节点，这里必须同步，否则
    // 更新时通过校验、启动时却被过滤导致「无节点」
    let real_nodes: Vec<_> = profile
        .proxies
        .iter()
        .filter(|n| is_valid_usable_proxy_node(n))
        .collect();

    // 有可用节点 或 有 proxy-providers（启动时会下载）即视为有效
    if real_nodes.is_empty() && profile.proxy_providers.is_empty() {
        return Err("订阅内容未包含可用节点（可能是机场限流/到期提示页），已保留原订阅".into());
    }
    // 只有策略组没有节点：策略组成员为空，同样无法启动
    if real_nodes.is_empty()
        && profile.proxy_providers.is_empty()
        && !profile.proxy_groups.is_empty()
    {
        return Err(
            "订阅内容包含策略组但无可用节点（可能是机场限流/到期提示页），已保留原订阅".into(),
        );
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct ProviderView {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct ClashNode {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    server: String,
    port: u16,

    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    /// SS 加密方式；VMess 中为 security
    #[serde(default)]
    cipher: Option<String>,
    /// 【APP45 任务2.1】Clash 标准字段为 alterId（camelCase），uri_parser
    /// 内部产物为 alter_id，二者都兼容
    #[serde(default, rename = "alterId", alias = "alter_id")]
    alter_id: Option<i64>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    tls: Option<bool>,
    #[serde(default)]
    sni: Option<String>,
    /// Clash vless/vmess 常用 servername 字段（与 sni 同义）
    #[serde(default, rename = "servername")]
    servername: Option<String>,
    /// uTLS 指纹（如 chrome）；CDN 类节点缺失时易被 reset
    #[serde(default, rename = "client-fingerprint")]
    client_fingerprint: Option<String>,
    /// Reality 配置（vless + tls 节点；缺失 public-key 时视为普通 TLS）
    #[serde(default, rename = "reality-opts")]
    reality_opts: Option<RealityOpts>,
    /// 【APP45 任务2.1】Clash 标准字段为 skip-cert-verify（连字符）——
    /// 此前缺失 rename 导致 YAML 反序列化恒为 None，自签节点（allowInsecure=1）
    /// 的 tls.insecure 丢失、握手失败（vless+vision / trojan 全部不可用）。
    #[serde(default, rename = "skip-cert-verify", alias = "skip_cert_verify")]
    skip_cert_verify: Option<bool>,
    #[serde(default)]
    alpn: Option<Vec<String>>,
    #[serde(default, rename = "ws-opts")]
    ws_opts: Option<WsOpts>,
    #[serde(default, rename = "grpc-opts")]
    grpc_opts: Option<GrpcOpts>,
    #[serde(default)]
    flow: Option<String>,
    /// 【APP42 任务1.2】VLESS UDP 编码（Clients 面板常用 packet-encoding: xudp）
    #[serde(default, rename = "packet-encoding")]
    packet_encoding: Option<String>,
    #[serde(default, rename = "congestion-controller")]
    congestion_control: Option<String>,
    /// SS 插件 obfs / v2ray-plugin
    #[serde(default)]
    plugin: Option<String>,
    #[serde(default, rename = "plugin-opts")]
    plugin_opts: Option<Value>,
    /// hysteria2 混淆类型（Clash 中通常为 salamander）
    #[serde(default)]
    obfs: Option<String>,
    /// hysteria2 混淆密码（字段 obfs-password）
    #[serde(default, rename = "obfs-password")]
    obfs_password: Option<String>,

    // ---- Hysteria v1 鉴权（mihomo 字段拼写不一：auth-str / auth_str / auth_str2）----
    #[serde(default, rename = "auth-str", alias = "auth_str", alias = "auth_str2")]
    auth_str: Option<String>,
    /// hysteria v1 上行/下行带宽提示（"50 Mbps"）；sing-box 侧可选，仅接受纯数字
    #[serde(default)]
    up: Option<String>,
    #[serde(default)]
    down: Option<String>,
    #[serde(default, rename = "http-opts")]
    http_opts: Option<HttpOpts>,
    #[serde(default, rename = "h2-opts")]
    // APP27：h2-opts 仅为完整保留 Clash 字段兼容性，当前版本不消费
    #[allow(dead_code)]
    h2_opts: Option<H2Opts>,

    // ---- socks5 / http 节点鉴权 ----
    #[serde(default)]
    username: Option<String>,

    // ---- WireGuard 节点（mihomo 字段名）----
    #[serde(default, rename = "private-key")]
    private_key: Option<String>,
    #[serde(default, rename = "public-key")]
    public_key: Option<String>,
    /// 本端接口地址，mihomo 支持裸 IP（"10.0.0.2"）或逗号分隔多个
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    ipv6: Option<String>,
    #[serde(default, rename = "preshared-key")]
    preshared_key: Option<String>,
    #[serde(default)]
    mtu: Option<u32>,
    #[serde(default)]
    reserved: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct RealityOpts {
    #[serde(default, rename = "public-key")]
    public_key: Option<String>,
    #[serde(default, rename = "short-id")]
    short_id: Option<String>,
}

#[derive(Deserialize)]
struct WsOpts {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    headers: Option<std::collections::BTreeMap<String, String>>,
    /// 【APP42 任务1.2】WS 0-RTT 早数据（CDN 面板常用 2048 + Sec-WebSocket-Protocol）
    #[serde(default, rename = "max-early-data")]
    max_early_data: Option<u64>,
    #[serde(default, rename = "early-data-header-name")]
    early_data_header_name: Option<String>,
}

#[derive(Deserialize)]
struct GrpcOpts {
    #[serde(default, rename = "grpc-service-name")]
    service_name: Option<String>,
}

#[derive(Deserialize)]
struct HttpOpts {
    /// Clash path 为列表（HTTP/2 多路复用风格），取首个
    #[serde(default)]
    path: Option<Vec<String>>,
    #[serde(default)]
    method: Option<String>,
    /// Clash 头值为列表，sing-box 同样期望字符串列表
    #[serde(default)]
    headers: Option<BTreeMap<String, Vec<String>>>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct H2Opts {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    host: Option<Vec<String>>,
}

/// proxy-provider 定义（仅 http 可由客户端拉取；file 依赖运行时目录，不支持）
#[derive(Deserialize)]
#[allow(dead_code)]
struct ProviderDef {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    url: Option<String>,
}

/// provider 载荷（标准格式只含 proxies 列表；也可能是完整 Clash 配置）
#[derive(Deserialize, Default)]
struct ProviderPayload {
    #[serde(default)]
    proxies: Vec<ClashNode>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct ClashGroup {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    proxies: Vec<String>,
    #[serde(default)]
    url: Option<String>,
    /// Clash 间隔单位为秒
    #[serde(default)]
    interval: Option<i64>,
    #[serde(default)]
    strategy: Option<String>,
    /// 通过 proxy-provider 引入的节点集合（provider 名称）
    #[serde(default, rename = "use")]
    use_providers: Vec<String>,
}

// ---------------- 入口 ----------------

/// 【APP80 任务1.1】收集启用订阅（含 proxy-provider）的节点 server 域名。
/// 只做解析与去重，不发网络请求；供 App 启动 / 订阅更新后后台 DoH 预热。
pub(crate) fn collect_node_server_hosts(
    profiles: &[(String, String, String)],
    data_dir: &Path,
) -> Vec<String> {
    fn push_host(hosts: &mut Vec<String>, server: &str) {
        let s = server.trim();
        if s.is_empty() || s.parse::<std::net::IpAddr>().is_ok() || hosts.iter().any(|h| h == s) {
            return;
        }
        hosts.push(s.to_string());
    }

    let mut hosts: Vec<String> = Vec::new();
    for (url, _sub_name, text) in profiles {
        let Ok(profile) = parse_clash_profile_resilient(text) else {
            continue;
        };
        for node in &profile.proxies {
            push_host(&mut hosts, &node.server);
        }
        for (pname, pdef) in &profile.proxy_providers {
            if pdef.kind != "http" {
                continue;
            }
            let path = crate::core::store::provider_path(data_dir, url, pname);
            let Ok(payload) = std::fs::read_to_string(&path) else {
                continue;
            };
            let parsed: ProviderPayload = serde_yaml::from_str(&payload).unwrap_or_default();
            for node in &parsed.proxies {
                push_host(&mut hosts, &node.server);
            }
        }
    }
    hosts
}

/// 【APP80 任务1.1】App 启动 / 订阅更新后调用：读取全部启用订阅并后台预热
/// 节点域名 DoH 缓存，保证下一次 `build()` 的同步 DoH 直接命中、零等待。
/// 解析失败或文件缺失静默跳过，绝不阻塞调用方（真正解析在独立线程）。
pub(crate) fn warm_node_host_cache(data_dir: &Path) {
    let profiles: Vec<(String, String, String)> = crate::core::store::load_subscriptions(data_dir)
        .into_iter()
        .filter(|s| s.enabled)
        .filter_map(|s| {
            let text =
                std::fs::read_to_string(crate::core::store::profile_path(data_dir, &s.url)).ok()?;
            Some((s.url, s.name.unwrap_or_default(), text))
        })
        .collect();
    let hosts = collect_node_server_hosts(&profiles, data_dir);
    crate::core::go_lan::spawn_node_host_dns_warmup(hosts);
}

pub fn build(
    profiles: &[(String, String, String)],
    custom_rules: &[String],
    mode: RunMode,
    settings: &UserSettings,
    data_dir: &Path,
    work_dir: &Path,
    api_addr: &str,
    api_secret: &str,
    go_lan_cfg: &crate::core::go_lan::GoLanSettings,
    go_cus_cfg: &crate::core::go_cus::GoCusSettings,
) -> Result<BuiltConfig> {
    // 单条 sing-box JSON：原样透传，但自定义规则仍可前置合并（见 merge_json_custom）
    if profiles.len() == 1 && profiles[0].2.trim().starts_with('{') {
        let trimmed = profiles[0].2.trim();
        let mut config: Value =
            serde_json::from_str(trimmed).context("profile looks like JSON but failed to parse")?;
        let mut warnings = vec!["内核 JSON 配置原样透传，未做模式/端口合并".into()];
        merge_json_custom(&mut config, custom_rules, &mut warnings);
        let final_group = config
            .get("route")
            .and_then(|r| r.get("final"))
            .and_then(|f| f.as_str())
            .unwrap_or_default()
            .to_string();
        return Ok(BuiltConfig {
            config,
            warnings,
            final_group,
        });
    }

    let mut warnings = Vec::new();
    // 发射判重：emit_node/group 用 insert 返回值判断首次发射，
    // 只能在发射阶段写入（预解析写这里会把全部名字误判为重复）
    let mut known_tags: HashSet<String> = ["direct", "block", "dns-out"]
        .map(str::to_string)
        .into_iter()
        .collect();
    // 跨订阅改名追踪：预解析阶段登记全部订阅的标签，供后续订阅冲突改名
    let mut seen_tags: HashSet<String> = ["direct", "block", "dns-out"]
        .map(str::to_string)
        .into_iter()
        .collect();

    // 【APP-11B 任务2】未开启 IPv6 时 direct 出站强制 ipv4_only：
    // iOS 扩展沙盒中 Go 的 net.ListenPacket("udp", ":0") 默认创建 AF_INET6
    // 双栈 Socket，未开 IPv6 隧道时绑定会被 NECP 拒绝返回 EPERM
    // （operation not permitted），导致 WireGuard 握手包与 UDP 53 DNS 全灭。
    // 【IPA9 任务4.3】移除 inet4_bind_address：5G 蜂窝下写死物理网卡 IP
    // 会导致 dial tcp 超时，物理网卡绑定改由扩展侧 prism_protect_socket
    // 动态完成，仅保留 domain_strategy 强制纯 IPv4 Socket。
    let direct_outbound = if settings.ipv6 {
        json!({ "type": "direct", "tag": "direct" })
    } else {
        json!({ "type": "direct", "tag": "direct", "domain_strategy": "ipv4_only" })
    };
    let mut outbounds = vec![
        direct_outbound,
        json!({ "type": "block", "tag": "block" }),
        json!({ "type": "dns", "tag": "dns-out" }),
    ];

    // 拆分「用户自定义 + Go Cus 规则」与「机场订阅规则」：
    // 严格遵守铁律 1.5（clash_mode: direct → 用户自定义 → clash_mode: global → 订阅规则 → 内置规则），
    // 防止机场订阅中的 DIRECT 规则抢在 clash_mode: global 之前导致「全局模式」失效。
    let mut route_rules: Vec<Value> = Vec::new();
    let mut sub_route_rules: Vec<Value> = Vec::new();
    let mut final_tag: Option<String> = None;
    let mut first_group_tag: Option<String> = None;
    let mut total_nodes = 0usize;
    let mut total_groups = 0usize;

    // ---- 预解析：profile + provider 节点，并构建冲突改名表 ----
    // 改名必须在处理节点/组之前算完，自定义规则才能解析到跨订阅的改名标签
    struct ParsedProfile {
        name: String,
        profile: ClashProfile,
        rename: HashMap<String, String>,
        /// provider 名称 → 节点（文件缺失的 provider 不出现）
        provider_nodes: HashMap<String, Vec<ClashNode>>,
    }

    let mut parsed_list: Vec<ParsedProfile> = Vec::new();
    // 合并全部订阅的改名表：原名 → 改名（重名冲突时先订阅优先）
    let mut global_rename: HashMap<String, String> = HashMap::new();

    for (url, sub_name, text) in profiles {
        // 【APP15 任务3.1】自愈解析：尾部截断/畸形 YAML 也能恢复可用节点
        let mut profile: ClashProfile = parse_clash_profile_resilient(text).with_context(|| {
            format!("无法解析订阅「{sub_name}」为 Clash YAML（请检查订阅格式）")
        })?;

        // 【APP32 任务1.1】订阅解析入口过滤：剔除「剩余流量/到期时间/官网
        // 广告」等信息展示类假节点与非法参数节点，绝不让其进入 outbounds。
        let proxies_before = profile.proxies.len();
        profile.proxies.retain(is_valid_usable_proxy_node);
        let dropped = proxies_before - profile.proxies.len();
        if dropped > 0 {
            warnings.push(format!(
                "订阅「{sub_name}」已过滤 {dropped} 个信息/广告类或参数非法的非正常节点"
            ));
        }

        // 读取已落盘的 proxy-provider 节点（update_subscription 时按 URL 下载）
        let mut provider_nodes: HashMap<String, Vec<ClashNode>> = HashMap::new();
        for (pname, pdef) in &profile.proxy_providers {
            if pdef.kind != "http" {
                warnings.push(format!(
                    "proxy-provider '{pname}' 类型为 {}（仅支持 http），已忽略",
                    pdef.kind
                ));
                continue;
            }
            let path = crate::core::store::provider_path(data_dir, url, pname);
            match std::fs::read_to_string(&path) {
                Ok(payload) => {
                    let parsed: ProviderPayload =
                        serde_yaml::from_str(&payload).unwrap_or_default();
                    // 【APP32 任务1.1】provider 磁盘缓存节点同样过滤假节点
                    let mut proxies = parsed.proxies;
                    let before = proxies.len();
                    proxies.retain(is_valid_usable_proxy_node);
                    let dropped = before - proxies.len();
                    if dropped > 0 {
                        warnings.push(format!(
                            "proxy-provider '{pname}' 已过滤 {dropped} 个非正常节点"
                        ));
                    }
                    provider_nodes.insert(pname.clone(), proxies);
                }
                Err(_) => warnings.push(format!(
                    "proxy-provider '{pname}' 节点文件缺失（请更新订阅），已忽略"
                )),
            }
        }

        // 与已注册标签冲突的本订阅节点/provider节点/组名 → "[订阅名] 原名"
        let mut rename: HashMap<String, String> = HashMap::new();
        let candidates = profile
            .proxies
            .iter()
            .map(|p| &p.name)
            .chain(provider_nodes.values().flatten().map(|p| &p.name))
            .chain(profile.proxy_groups.iter().map(|g| &g.name));
        for name in candidates {
            if seen_tags.contains(name) && !rename.contains_key(name) {
                rename.insert(name.clone(), format!("[{sub_name}] {name}"));
            }
        }
        // 把本订阅的全部标签（含改名结果）登记进 seen_tags，供后续订阅做冲突判定
        for name in profile
            .proxies
            .iter()
            .map(|p| &p.name)
            .chain(provider_nodes.values().flatten().map(|p| &p.name))
            .chain(profile.proxy_groups.iter().map(|g| &g.name))
        {
            let mapped = rename.get(name).cloned().unwrap_or_else(|| name.clone());
            seen_tags.insert(mapped);
        }
        for (from, to) in &rename {
            if !global_rename.contains_key(from) {
                global_rename.insert(from.clone(), to.clone());
            }
        }

        parsed_list.push(ParsedProfile {
            name: sub_name.clone(),
            profile,
            rename,
            provider_nodes,
        });
    }

    // 自定义规则：优先级最高，插在所有订阅规则之前；策略名走全局改名。
    // 同时提取纯域名类自定义规则生成对应 DNS 规则（direct→dns-direct、
    // block→DNS reject、代理→dns-remote），消除“路由走直连却被远端 DoH 解析”或
    // “路由走代理却被本地 DNS 污染”的分裂问题。
    let mut custom_dns_rules: Vec<Value> = Vec::new();
    let custom_apply = |name: &str| -> String {
        let mapped = map_ref(name);
        global_rename.get(&mapped).cloned().unwrap_or(mapped)
    };
    for line in custom_rules {
        let parsed = parse_rule_line(line, &custom_apply, &mut warnings);
        if final_tag.is_none() {
            final_tag = parsed.final_target;
        }
        if let Some(rule) = parsed.rule {
            if let Some(dns_rule) = custom_route_rule_to_dns_rule(&rule) {
                custom_dns_rules.push(dns_rule);
            }
            route_rules.push(rule);
        }
    }

    // ---- Go Lan 回家路由（Pro）：必须先于内置 geosite: private /
    // ip_is_private -> direct，否则会被"私网直连"抢先命中导致回家失效 ----
    // 【APP-9 任务2】Go Lan 规则不立即入列，先缓存到 go_lan_rules，
    // 待 clash_mode 注入前统一插入到「prism.sarl / block_quic 之后、
    // clash_mode 之前」的黄金位置——确保全局/直连模式下回家流量仍走隧道。
    // 【APP40 任务2】多路内网档案：每个启用档案注入独立 go-lan-* 出站
    let (lan_outbounds, lan_warnings) = crate::core::go_lan::build_outbounds(go_lan_cfg);
    let (lan_rules, lan_rule_warnings) = crate::core::go_lan::go_lan_route_rules(go_lan_cfg);
    let (lan_dns_server, lan_dns_rule) = crate::core::go_lan::go_lan_dns(go_lan_cfg);
    let mut go_lan_rules: Vec<Value> = Vec::new();
    // 【APP31 任务2】WG 服务端公网 IP 直连豁免（全平台双保险）：任何发往
    // WireGuard 服务端公网 IP 的外层 UDP / 握手包 100% 强制走 direct，
    // 绝不进入海外 VLESS-WebSocket 节点（log9.txt 第 37~42 行
    // `ws closed: 1005` 的根因）。多档案时逐一出站收集。
    // 若服务端填写的是 DDNS 域名：优先用主进程 UDP53/DoH 缓存预解析为公网 IPv4，
    // 仍未解析成功的域名单独记入 wg_server_domains 走 domain → direct + dns-direct，
    // 绝不把域名拼进 ip_cidr ("host/32") 触发内核 ParsePrefix 崩溃。
    let mut wg_server_ips: Vec<String> = Vec::new();
    let mut wg_server_domains: Vec<String> = Vec::new();
    // 无公网穿透中继服务器与直连候选端点同样加入直连豁免，防止 STUN / P2P / 中继外层流量绕道海外节点
    let (p2p_bypass_ips, p2p_bypass_domains) =
        crate::core::go_lan_p2p::collect_p2p_bypass_targets(go_lan_cfg);
    for ip in p2p_bypass_ips {
        if !wg_server_ips.iter().any(|x| x == &ip) {
            wg_server_ips.push(ip);
        }
    }
    for dom in p2p_bypass_domains {
        if !wg_server_domains.iter().any(|x| x == &dom) {
            wg_server_domains.push(dom);
        }
    }
    if !lan_outbounds.is_empty() {
        let archive_count = lan_outbounds.len();
        let lan_hosts: Vec<String> = lan_outbounds
            .iter()
            .filter_map(|o| o["server"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.parse::<std::net::IpAddr>().is_err())
            .map(str::to_string)
            .collect();
        let lan_ip_map = if lan_hosts.is_empty() {
            std::collections::HashMap::new()
        } else {
            let mut m = crate::core::go_lan::doh_resolve_node_hosts_ipv4(&lan_hosts);
            m.retain(|_, ip| {
                ip.parse::<std::net::Ipv4Addr>()
                    .is_ok_and(is_valid_public_server_ipv4)
            });
            m
        };
        for mut outbound in lan_outbounds {
            if let Some(raw_srv) = outbound["server"]
                .as_str()
                .map(str::trim)
                .map(str::to_string)
            {
                let resolved_srv = if raw_srv.parse::<std::net::IpAddr>().is_err() {
                    if let Some(ip) = lan_ip_map.get(&raw_srv.to_ascii_lowercase()) {
                        outbound["server"] = json!(ip);
                        ip.clone()
                    } else {
                        raw_srv
                    }
                } else {
                    raw_srv
                };
                if resolved_srv.parse::<std::net::Ipv4Addr>().is_ok()
                    && !resolved_srv.starts_with("127.")
                {
                    if !wg_server_ips.iter().any(|x| x == &resolved_srv) {
                        wg_server_ips.push(resolved_srv);
                    }
                } else if !resolved_srv.is_empty()
                    && resolved_srv.parse::<std::net::IpAddr>().is_err()
                    && !wg_server_domains.iter().any(|x| x == &resolved_srv)
                {
                    wg_server_domains.push(resolved_srv);
                }
            }
            outbounds.push(outbound);
        }
        go_lan_rules = lan_rules;
        // 【APP6 任务1/APP40 任务2】[GoLan] 模块日志：多档案注入状态
        if !go_lan_rules.is_empty() {
            let summary: Vec<String> = crate::core::go_lan::enabled_profiles(go_lan_cfg)
                .into_iter()
                .map(|(tag, profile)| format!("{} → {tag}", profile.name))
                .collect();
            crate::core::logger::info(
                crate::core::logger::MOD_GO_LAN,
                &format!(
                    "Go Lan 已注入 {archive_count} 路内网档案（{}），回家路由规则 {} 条（On-Demand 直连已置顶）",
                    summary.join(" · "),
                    go_lan_rules.len()
                ),
            );
        }
        // 【APP40 任务2】iOS 扩展侧车：档案元数据（含 bypassOnLocalLan），
        // 严禁写入内核 JSON（未知字段会触发 decode config FATAL）。
        // 同步写入 work_dir 与 iOS App Group 的 prism_work/，确保扩展进程
        // 真正读到最新元数据（此前只写主 App 私有沙盒，扩展读不到）。
        let profiles_meta = crate::core::go_lan::profiles_metadata(go_lan_cfg);
        if !profiles_meta.is_empty() {
            let sidecar = work_dir.join("golan_profiles.json");
            match serde_json::to_string(&profiles_meta) {
                Ok(text) => {
                    if let Err(e) = crate::core::store::atomic_write(&sidecar, text.as_bytes()) {
                        warnings.push(format!("写入 golan_profiles.json 失败: {e}"));
                    }
                    #[cfg(target_os = "ios")]
                    if let Some(group) = crate::platform::ios::app_group_dir() {
                        let shared_work = std::path::Path::new(&group).join("prism_work");
                        let _ = std::fs::create_dir_all(&shared_work);
                        let _ = crate::core::store::atomic_write(
                            &shared_work.join("golan_profiles.json"),
                            text.as_bytes(),
                        );
                    }
                }
                Err(e) => warnings.push(format!("序列化 golan_profiles.json 失败: {e}")),
            }
        } else {
            let _ = std::fs::remove_file(work_dir.join("golan_profiles.json"));
            #[cfg(target_os = "ios")]
            if let Some(group) = crate::platform::ios::app_group_dir() {
                let _ = std::fs::remove_file(
                    std::path::Path::new(&group)
                        .join("prism_work")
                        .join("golan_profiles.json"),
                );
            }
        }
        // 无公网穿透 P2P / 中继边车描述文件（供移动端 VPN 进程内 Go golan_p2p.go 承载，绝不进入 sing-box JSON）
        let p2p_dev_id = crate::core::license::device_id(data_dir).unwrap_or_default();
        let p2p_lic_key = crate::core::license::cached_credentials(data_dir)
            .map(|(lic, _)| lic)
            .unwrap_or_default();
        let p2p_specs = crate::core::go_lan_p2p::collect_active_p2p_specs(
            go_lan_cfg,
            &p2p_dev_id,
            &p2p_lic_key,
        );
        if !p2p_specs.is_empty() {
            let p2p_sidecar = work_dir.join("golan_p2p.json");
            match serde_json::to_string(&p2p_specs) {
                Ok(text) => {
                    if let Err(e) = crate::core::store::atomic_write(&p2p_sidecar, text.as_bytes())
                    {
                        warnings.push(format!("写入 golan_p2p.json 失败: {e}"));
                    }
                    #[cfg(target_os = "ios")]
                    if let Some(group) = crate::platform::ios::app_group_dir() {
                        let shared_work = std::path::Path::new(&group).join("prism_work");
                        let _ = std::fs::create_dir_all(&shared_work);
                        let _ = crate::core::store::atomic_write(
                            &shared_work.join("golan_p2p.json"),
                            text.as_bytes(),
                        );
                    }
                }
                Err(e) => warnings.push(format!("序列化 golan_p2p.json 失败: {e}")),
            }
        } else {
            let _ = std::fs::remove_file(work_dir.join("golan_p2p.json"));
            #[cfg(target_os = "ios")]
            if let Some(group) = crate::platform::ios::app_group_dir() {
                let _ = std::fs::remove_file(
                    std::path::Path::new(&group)
                        .join("prism_work")
                        .join("golan_p2p.json"),
                );
            }
        }
    } else {
        let _ = std::fs::remove_file(work_dir.join("golan_profiles.json"));
        let _ = std::fs::remove_file(work_dir.join("golan_p2p.json"));
        #[cfg(target_os = "ios")]
        if let Some(group) = crate::platform::ios::app_group_dir() {
            let _ = std::fs::remove_file(
                std::path::Path::new(&group)
                    .join("prism_work")
                    .join("golan_profiles.json"),
            );
            let _ = std::fs::remove_file(
                std::path::Path::new(&group)
                    .join("prism_work")
                    .join("golan_p2p.json"),
            );
        }
    }
    warnings.extend(lan_warnings);
    warnings.extend(lan_rule_warnings);

    // ---- Go Cus 覆写引擎（Pro）：模块规则 / 改写阻断 / MitM 边车路由 ----
    let cus_compiled = crate::core::go_cus::compile(go_cus_cfg, "PROXY");
    if cus_compiled.sidecar_needed {
        outbounds.push(json!({
            "type": "http",
            "tag": crate::core::go_cus::SIDECAR_TAG,
            "server": "127.0.0.1",
            "server_port": crate::core::go_cus::SIDECAR_PORT,
        }));
    }
    route_rules.extend(cus_compiled.rules);
    warnings.extend(cus_compiled.warnings);
    let cus_dns_override = cus_compiled.dns_override;
    let cus_dns_local_domains = cus_compiled.dns_local_domains;

    // ---- 内置常见分流规则·域名类（全平台，位于订阅规则之前）----
    // 仅域名匹配（不触发 DNS 解析，无污染改道风险）：
    // 1. 广告域名拦截——category-ads-all 命中即 block，浏览器直接失败回退
    // 2. 局域网主机名直连——geosite private（localhost/*.local 等）
    // 3. 国内域名直连——geosite cn（含 .com 国内站），域名匹配零解析开销
    // IP 类规则（geoip private/cn）位于订阅规则之后（见下方）——被墙域名
    // 的 DNS 污染会返回中国/私有 IP（如 gstatic → 113.108.239.226），
    // 若 geoip 规则在订阅 MATCH 之前，会强制解析并命中 geoip cn/private，
    // 把应走节点的流量改道直连，导致「选了节点却上不了网」。
    // 广告拦截 / 局域网主机名 / 国内域名直连统一改由下方「route.rules 黄金
    // 顺序装配」第 8 条落位（clash_mode: global 之后、geoip 之前）。
    warnings.push("已内置常见分流规则：广告域名拦截、局域网与国内域名直连".into());

    // 【APP50 任务2】节点域名批量预解析（主进程 DoH，重启用 APP47 移除的能力）：
    // log11 实证——iOS 扩展内节点域名（*.the-best-airport.com）UDP DNS 解析
    // 会被 utun 自拦截失败，导致节点 0ms 超时。主进程网络权限完整，构建期用
    // 阿里/腾讯 DoH 把节点 server 域名解析为真实公网 IPv4 写入配置
    // （tls.server_name / ws Host 已在 node_to_outbound 从独立字段写入，
    // SNI/Host 校验不受影响）；仅接受合法公网 IPv4（剔除 198.18/127/0.0.0.0/
    // 私网），解析失败或超时（构建期整体 ≤450ms，结果 3600s 缓存）的域名保留
    // 原样，由内核 dns-direct（UDP 223.5.5.5 + detour direct + 物理网卡绑定）兜底。
    let mut node_hosts: Vec<String> = Vec::new();
    for parsed in &parsed_list {
        for node in parsed
            .profile
            .proxies
            .iter()
            .chain(parsed.provider_nodes.values().flatten())
        {
            let s = node.server.trim();
            if !s.is_empty() && s.parse::<std::net::IpAddr>().is_err() {
                node_hosts.push(s.to_string());
            }
        }
    }
    // 【APP84 任务1.1】恢复构建期同步预解析（命中 3600s 缓存时 0ms）：
    // v0.4.13 改成只读空缓存后，「节点3」的 18 个长域名节点在内核里
    // 全部以裸域名下发，iOS 扩展内解析失败导致 18 个 DEAD 0ms。
    // 现在未命中的域名由 go_lan 并发走 UDP 53（223.5.5.5 / 119.29.29.29）
    // + 阿里 DoH 兜底，整体阻塞上限 1200ms；仍失败的域名保留原样，
    // 由内核 dns-direct 兜底。
    let mut node_ip_map = crate::core::go_lan::doh_resolve_node_hosts_ipv4(&node_hosts);
    crate::core::go_lan::spawn_background_resolve_node_hosts(node_hosts.clone());
    // 【APP65 任务2.1】只保留通过严格公网校验的解析结果（拒绝环回 / 私网 /
    // FakeIP 198.18/15 / CGNAT 100.64/10 / TUN 172.19/16 等污染地址）
    node_ip_map.retain(|_, ip| match ip.parse::<std::net::Ipv4Addr>() {
        Ok(v4) => is_valid_public_server_ipv4(v4),
        Err(_) => false,
    });
    if !node_ip_map.is_empty() {
        warnings.push(format!(
            "已预解析 {} 个节点域名为公网 IPv4（3600s 缓存，SNI/Host 保留原域名）",
            node_ip_map.len()
        ));
    }

    // ---- 逐订阅产出出站/组/规则 ----
    let mut node_tags: Vec<String> = Vec::new();
    for parsed in &parsed_list {
        let ParsedProfile {
            name: _sub_name,
            profile,
            rename,
            provider_nodes,
        } = parsed;

        let apply = |name: &str| -> String {
            let mapped = map_ref(name);
            rename.get(&mapped).cloned().unwrap_or(mapped)
        };

        // 订阅自身节点
        for node in &profile.proxies {
            if let Some(t) = emit_node(
                &mut outbounds,
                &mut known_tags,
                &mut warnings,
                node,
                &apply,
                &mut total_nodes,
                &node_ip_map,
                settings.ipv6,
            ) {
                node_tags.push(t);
            }
        }
        // provider 节点
        for nodes in provider_nodes.values() {
            for node in nodes {
                if let Some(t) = emit_node(
                    &mut outbounds,
                    &mut known_tags,
                    &mut warnings,
                    node,
                    &apply,
                    &mut total_nodes,
                    &node_ip_map,
                    settings.ipv6,
                ) {
                    node_tags.push(t);
                }
            }
        }

        // 策略组：成员 = proxies + use: 引用的 provider 节点
        for group in &profile.proxy_groups {
            let tag = apply(&group.name);
            if !known_tags.insert(tag.clone()) {
                warnings.push(format!("节点/组标签重复，已跳过：{}", tag));
                continue;
            }

            let mut members: Vec<String> = group.proxies.clone();
            for pname in &group.use_providers {
                match provider_nodes.get(pname) {
                    Some(nodes) => members.extend(nodes.iter().map(|n| n.name.clone())),
                    None => warnings.push(format!(
                        "策略组 '{}' 引用的 proxy-provider '{pname}' 不可用，已忽略",
                        group.name
                    )),
                }
            }
            // 【APP33 任务1.3】剔除策略组成员中的信息/广告类假节点引用
            // （如「剩余流量：96GB」），悬空的非顶层节点由下方
            // sanitize_outbound_dependencies 兜底清理。
            let members_before = members.len();
            members.retain(|m| !is_info_or_ad_node_name(m));
            if members.len() != members_before {
                warnings.push(format!(
                    "策略组 '{}' 已剔除 {} 个信息/广告类假节点引用",
                    group.name,
                    members_before - members.len()
                ));
            }
            if members.is_empty() {
                warnings.push(format!(
                    "策略组 '{}' 没有任何成员（proxies/use 均为空或不可用）",
                    group.name
                ));
            }

            let mut outbound = group_to_outbound(group, &members, &mut warnings, rename);
            outbound["tag"] = json!(tag.clone());
            if first_group_tag.is_none() {
                first_group_tag = Some(tag);
            }
            outbounds.push(outbound);
            total_groups += 1;
        }

        // 规则 → sing-box route.rules（多订阅按记录顺序拼接，先订阅优先）
        //
        // iOS 精简（build 145 方案）：机场订阅常内联数万条域名/IP 规则
        // （实测 2.47MB），网络扩展进程 Jetsam 内存红线仅 15~50MB，Go
        // json.Unmarshal 构建规则 AST 瞬间 40MB+ 必被 SIGKILL（code=12
        // 且来不及写错误文件）。iOS 丢弃订阅内联规则，只保留自定义规则
        // 与 block_quic，分流退化为默认出站（节点/策略组全保留）；桌面
        // 与 Android 不受扩展内存红线约束，保持完整规则
        let keep_subscription_rules = !cfg!(target_os = "ios");
        for line in &profile.rules {
            if !keep_subscription_rules {
                continue;
            }
            let parsed = parse_rule_line(line, &apply, &mut warnings);
            if final_tag.is_none() {
                final_tag = parsed.final_target;
            }
            if let Some(rule) = parsed.rule {
                sub_route_rules.push(rule);
            }
        }
    }

    // iOS 基础分流（build 149 方案 → 全平台内置规则取代）：订阅内联规则在
    // 构建期丢弃后，「分析-规则统计/命中」与国内直连分流由内置规则
    // （域名类在前 + IP 类在此）继续提供，其余走策略组（默认出站）

    // ---- 内置常见分流规则·兜底域名类（订阅规则之后、geoip 之前）----
    // 无规则订阅（纯节点，如 Cloudflare Worker 订阅）场景：MATCH 兜底
    // 不存在，被墙域名会一路落到 geoip cn 触发本地解析→污染 CN IP→
    // 误判直连断网。geolocation-!cn（非中国大陆域名）零解析开销直接走
    // 主选择组；有规则订阅中更具体的订阅域名规则优先级不受影响
    // （geolocation-!cn 仅在订阅规则未命中时兜底）
    let rule_final = final_tag
        .or(first_group_tag)
        .unwrap_or_else(|| "direct".into());
    // 【APP70 任务2.2】内置 IP / 兜底域名规则不再在此处直接入列，统一由
    // 下方「route.rules 黄金顺序装配」按第 7~8 条落位（geolocation-!cn 在
    // 大陆直连之后、geoip 之前，避免污染 IP 把应走节点的流量改道直连）。
    // 海外公共 DNS IP（Google DoT/DoH 853/443）强制走代理的规则同样在
    // 装配区生成——必须在第三方策略组归一化（→ Proxy）之后落笔。

    // 未显式 MATCH：优先全部订阅中的首个策略组，否则 direct（上方已算）

    // 出站模式：规则=按订阅 MATCH 分流；全局=所有流量进 GLOBAL 选择组；直连=全部 direct。
    // GLOBAL 组常驻生成（节点存在时）：sing-box 的 mode 不是内置路由开关，
    // 热切换依赖 clash_mode 规则 + 运行中的 GLOBAL 组，见下方规则注入
    // 【APP-10 任务2b】GLOBAL 选择器只包含真实代理节点，绝不塞入 "direct"/"block"——
    // 防止 UI 节点列表出现 direct 条目、自动测速把 direct 选为当前节点
    if !node_tags.is_empty() {
        let members = node_tags.clone();
        // 【APP47 任务3.3】GLOBAL 默认项与 Proxy 一致：优先用户上次选中的节点
        let default = settings
            .selected_node
            .clone()
            .filter(|n| members.iter().any(|m| m == n))
            .unwrap_or_else(|| node_tags[0].clone());
        outbounds.push(json!({
            "type": "selector",
            "tag": "GLOBAL",
            "outbounds": members,
            "default": default,
        }));
    } else if settings.outbound_mode == OutboundMode::Global {
        warnings.push("全局模式需要至少一个节点，当前订阅无节点，回退为规则模式".into());
    }
    // 路由最终兜底统一指向主代理组（有节点时恒为 Proxy/rule_final，无节点时为 direct）：
    // 初始出站模式由 experimental.clash_api.default_mode 控制，直连由 Step 5
    // `clash_mode: direct -> direct` 置顶接管，全局由 Step 7 `clash_mode: global -> GLOBAL` 接管。
    // 绝不将 route.final 写死为 "direct"，确保从「直连」启动后随时热切回「规则/全局」无需重启内核且 100% 生效！
    let final_tag = rule_final.clone();

    // 【APP70 任务2.2】clash_mode 全局/直连热切换规则、官网直连与
    // QUIC 阻断统一在下方「route.rules 黄金顺序装配」按第 5/6/9 条落位，
    // 此处不再直接 insert(0)（旧顺序会把 clash_mode: direct 排在
    // ip_is_private / 大陆直连之前，导致直连模式下 DNS 与分流被覆盖）。

    // 校验策略组引用，剔除悬空目标
    // 注意：必须用 get_mut 探测，直接 outbound["outbounds"] 可变索引会给
    // 普通节点出站插入 "outbounds": null，导致 sing-box 报 unknown field
    for outbound in outbounds.iter_mut().skip(3) {
        let tag = outbound["tag"].as_str().unwrap_or_default().to_string();
        let list = outbound.get_mut("outbounds").and_then(Value::as_array_mut);
        if let Some(list) = list {
            let before = list.len();
            list.retain(|item| {
                let t = item.as_str().unwrap_or_default();
                known_tags.contains(t) || matches!(t, "direct" | "block")
            });
            if list.len() != before {
                warnings.push(format!("策略组 '{}' 中存在无效引用，已剔除", tag));
            }
        }
    }

    // 【APP63 任务1.2】出站类型白名单门禁：先剔除内核不支持的类型
    // （如 anytls），再做出站依赖完整性校验，确保 decode config 永不
    // 因 unknown outbound type 崩溃。
    purge_invalid_outbound_types(&mut outbounds, &mut node_tags, &mut warnings);

    // 【APP33 任务2】出站依赖完整性闭环校验器：对所有 selector/urltest
    // 策略组的 outbounds 与 default 做最终兜底清洗，100% 杜绝
    // dependency[xxx] not found for outbound[yyy] 启动崩溃。
    sanitize_outbound_dependencies(&mut outbounds, &node_tags);

    // 真实节点统一并入主选择组（build 159 用户方案）。
    // 部分订阅把节点全部挂在地区子分组下：旧「仅补游离节点」规则会让
    // 顶层组不含任何真实节点，启动后从 Clash API 拉到的主选择组只剩
    // 子分组（用户实例：启动前 49 个节点，启动后只剩 10 个 CB 节点）。
    // 顶层主选择组必须包含全部真实节点 tag，保证每个节点可见/可选/可测速。
    //
    // 1) 定位主选择组：route.final 直指的 selector（顶层组）。旧实现沿
    //    首成员链下钻到最深 selector——顶层组默认选中地区子分组后，
    //    main_selector 会落到只含少量节点的子分组，同样造成节点骤减。
    //    final 非 selector（urltest/叶子）时沿成员链找第一个 selector 兜底。
    let mut main_group_tag: Option<String> = None;
    // 【APP47 任务3.3】Prism 标准主选择器 tag：所有订阅节点 100% 汇入
    let mut prism_proxy_tag: Option<String> = None;
    {
        let lookup = |tag: &str| outbounds.iter().find(|o| o["tag"].as_str() == Some(tag));
        let mut current = final_tag.clone();
        let mut visited: HashSet<String> = HashSet::new();
        loop {
            if !visited.insert(current.clone()) {
                break;
            }
            let Some(group) = lookup(&current) else { break };
            if group["type"].as_str() == Some("selector") {
                main_group_tag = Some(current);
                break;
            }
            let Some(next) = group
                .get("outbounds")
                .and_then(|l| l.as_array())
                .and_then(|l| l.first())
                .and_then(|v| v.as_str())
                .map(String::from)
            else {
                break;
            };
            current = next;
        }
    }

    // 【APP47 任务3.3】合并游离节点仍挂到订阅原生主组（保持旧版行为：
    // 第三方组里的节点不丢失）；路由/DNS 的主组稍后统一切到 Proxy。
    let attach_group_tag = main_group_tag.clone();

    // 【APP47 任务3.3】Prism 标准主选择器 `Proxy`：所有订阅节点 100% 汇入，
    // 并作为规则模式下 route.final 与 dns-remote.detour 的唯一出口。
    //
    // 背景（节点_3.txt 实测）：第三方订阅把节点拆进「🚀 节点选择 / ♻️ 自动选择 /
    // 香港节点 …」多层子组，MATCH 常落在某个地区子组；用户在节点页选中的节点
    // 只改主组，实际流量仍走子组旧节点——「选了节点不生效」。
    // 修复：建立独立的 Proxy 选择器，规则里所有第三方代理组目标统一改写为
    // Proxy，最终出口恒为 Proxy → 用户所选节点 100% 接管。go-lan / go-cus /
    // direct / block / GLOBAL 保持原样（功能性出站与全局模式依赖它们）。
    if !node_tags.is_empty() {
        let members = node_tags.clone();
        let default = settings
            .selected_node
            .clone()
            .filter(|n| members.iter().any(|m| m == n))
            .unwrap_or_else(|| members[0].clone());
        // 同名旧组（订阅自带 Proxy 组）先移除，避免 tag 冲突
        outbounds.retain(|o| o["tag"].as_str() != Some("Proxy"));
        outbounds.push(json!({
            "type": "selector",
            "tag": "Proxy",
            "outbounds": members,
            "default": default,
        }));
        // 收集所有第三方代理组 tag（selector/urltest），用于规则目标归一化
        let third_party: HashSet<String> = outbounds
            .iter()
            .filter_map(|o| {
                let tag = o["tag"].as_str()?;
                let kind = o["type"].as_str().unwrap_or("");
                if (kind == "selector" || kind == "urltest")
                    && !matches!(tag, "Proxy" | "GLOBAL")
                    && !is_builtin_non_proxy_tag(tag)
                {
                    Some(tag.to_string())
                } else {
                    None
                }
            })
            .collect();
        let mut rewritten = 0usize;
        for rule in route_rules.iter_mut().chain(sub_route_rules.iter_mut()) {
            let Some(target) = rule.get("outbound").and_then(Value::as_str) else {
                continue;
            };
            if third_party.contains(target) {
                rule["outbound"] = json!("Proxy");
                rewritten += 1;
            }
        }
        if rewritten > 0 {
            warnings.push(format!(
                "已把 {rewritten} 条第三方策略组规则出口归一化到 Proxy（确保所选节点 100% 生效）"
            ));
        }
        prism_proxy_tag = Some("Proxy".to_string());
        // dns-remote 与后续默认主组均指向 Proxy
        main_group_tag = prism_proxy_tag.clone();
    }

    // Go Cus 模块规则中的 PROXY 占位 → 主选择组（无主组时回落 final）
    // 置于主组定位之后、配置组装之前，保证占位符解析到真实组 tag
    let proxy_target = main_group_tag.clone().unwrap_or_else(|| final_tag.clone());
    if !proxy_target.is_empty() && proxy_target != "PROXY" {
        for rule in route_rules.iter_mut().chain(sub_route_rules.iter_mut()) {
            if rule.get("outbound").and_then(Value::as_str) == Some("PROXY") {
                rule["outbound"] = json!(proxy_target);
            }
        }
    }

    // 【APP-4.1】Go Cus 边车容错：127.0.0.1:2081 只在水印检修（主 App 前台）
    // 时可用。主 App 被系统冻结、边车崩溃或用户后台运行时，直接指向边车的
    // 规则会整条断网。把边车出站包进一个 urltest 组（边车优先、主组兜底），
    // 边车不可达时内核自动回落到主组，网络不中断。
    if !proxy_target.is_empty()
        && proxy_target != crate::core::go_cus::SIDECAR_TAG
        && outbounds
            .iter()
            .any(|o| o["tag"].as_str() == Some(crate::core::go_cus::SIDECAR_TAG))
    {
        const FALLBACK_TAG: &str = "go-cus-fallback";
        outbounds.push(json!({
            "type": "urltest",
            "tag": FALLBACK_TAG,
            "outbounds": [crate::core::go_cus::SIDECAR_TAG, proxy_target],
            "url": "http://cp.cloudflare.com/generate_204",
            "interval": "1m",
            "tolerance": 50,
        }));
        for rule in route_rules.iter_mut().chain(sub_route_rules.iter_mut()) {
            if rule.get("outbound").and_then(Value::as_str)
                == Some(crate::core::go_cus::SIDECAR_TAG)
            {
                rule["outbound"] = json!(FALLBACK_TAG);
            }
        }
        warnings.push("Go Cus 边车已配置主组容错回落（边车不可用时自动走节点）".into());
    }

    match attach_group_tag {
        Some(ref main_tag) => {
            if let Some(group) = outbounds
                .iter_mut()
                .find(|o| o["tag"].as_str() == Some(main_tag.as_str()))
            {
                let existing: Vec<String> = group
                    .get("outbounds")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let mut merged = existing.clone();
                for t in &node_tags {
                    if !existing.contains(t) {
                        merged.push(t.clone());
                    }
                }
                // 【APP-10 任务2】主选择器候选池绝不保留内置非代理出站
                // （订阅可能自带 direct/block，导致 UI 列表出现"直连"并被选中）
                merged.retain(|t| !is_builtin_non_proxy_tag(t));
                group["outbounds"] = json!(merged);
                // default 失效（指向 direct/block 或不在成员列表中）时
                // 修正为首个真实节点
                let default_valid = group
                    .get("default")
                    .and_then(Value::as_str)
                    .map(|d| {
                        // 订阅里 direct 可能因为延迟最低被设为 default——必须过滤
                        !is_builtin_non_proxy_tag(d) && merged.iter().any(|m| m == d)
                    })
                    .unwrap_or(false);
                if !default_valid {
                    // 【APP47 任务3.3】优先回落到用户上次选中的节点
                    if let Some(pref) = settings
                        .selected_node
                        .as_ref()
                        .filter(|n| merged.iter().any(|m| m == *n))
                    {
                        group["default"] = json!(pref);
                    } else if let Some(first) = node_tags.first() {
                        group["default"] = json!(first);
                    }
                }
            }
        }
        None => warnings.push(
            "订阅中存在不属于任何策略组的节点，但未找到可挂接的主选择组，这些节点无法在节点页选择"
                .into(),
        ),
    }

    // 4. 入站
    // 【APP15 任务2】移动端也必须始终注入 mixed 入站（默认 127.0.0.1:2080）：
    // 「允许局域网连接」开启时监听 0.0.0.0，否则仅本机 127.0.0.1。
    // 此前移动端默认不注入，导致「内网检测」在 1ms 内因 127.0.0.1:2080
    // Connection refused 而报「本地代理端口未就绪」——检测链路完全没有
    // 可用的本地 SOCKS5 通道。clash_api（9090）同样始终可用。
    // 注：iOS 沙箱内绑定 127.0.0.1 端口由内核自身完成，不会导致启动失败。
    let mut inbounds: Vec<Value> = Vec::new();
    inbounds.push(json!({
        "type": "mixed",
        "tag": MIXED_TAG,
        "listen": if settings.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
        "listen_port": settings.mixed_port,
        // 【APP39 任务3】mixed-in 开启非改写式被动嗅探：让经本地混合端口
        // 进入的连接也能在 metadata.host 中得到真实域名（分析页
        // 「域名/IP」切换所需）；sniff_override_destination=false
        // 保证目标地址原样转发，自签名内网 HTTPS 不受影响。
        "sniff": true,
        "sniff_override_destination": false,
        // 【APP60 任务3.3】嗅探超时 50ms：非 HTTP 协议快速放行，避免拖慢首包
        "sniff_timeout": "50ms",
    }));

    // 桌面端仅 TUN 模式加 TUN 入站；移动端（iOS/Android）必须始终包含：
    // 普通 App 无法设置系统代理，libbox 经 tun 入站回调 PlatformInterface.OpenTun
    // 向系统 VPN（VpnService / NEPacketTunnelProvider）索要 TUN fd
    if mode == RunMode::Tun || cfg!(any(target_os = "ios", target_os = "android")) {
        // 1.10 起 inet4_address/inet6_address 合并为 address（legacy 字段
        // 需 ENABLE_DEPRECATED_TUN_ADDRESS_X env，check/run 均会 FATAL）
        let mut tun_addresses = vec!["172.19.0.1/30"];
        if settings.ipv6 {
            tun_addresses.push("fdfe:dcba:9876::1/126");
        }
        // Android（IPA-12 2.5）：内核运行于 App 进程内，SELinux 严禁内核
        // 自行 netlink 改路由/枚举网卡——
        // - auto_route 仍为 true：libbox 平台接口模式下它只是传给
        //   OpenTun 回调的选项，由 Kotlin VpnService.Builder（系统合法通道）
        //   建立 0.0.0.0/0 路由与 DNS；置 false 会导致 VPN 无路由、全断网
        // - strict_route / interface_name 移除：二者是桌面内核路由语义，
        //   Android 上要么无意义、要么触发 netlink 权限拒绝；TUN fd 由
        //   OpenTun 回调返回，路由全部由 VpnService.Builder 配置
        let mut tun = json!({
            "type": "tun",
            "tag": TUN_TAG,
            "address": tun_addresses,
            // 【APP48 任务1.2】tun-in MTU 提升到 1400：1280 时 MSS 仅 1240，
            // 内网 SMB/WebDAV 大包在蜂窝/PPPoE 链路上被切分，实测内网传输
            // 被锁在 500–600KB/s；1400 → MSS 1360，大包一次通过。
            // iOS utun (PacketTunnelProvider settings.mtu) 与 go-lan-home
            // 出站 MTU（1380）同步调整，三层一致避免分段。
            "mtu": 1400,
            "auto_route": true,
            // 【APP48 任务1.2】栈改为 mixed：纯 gvisor 用户态转发每个 packet
            // 都要经过内存拷贝与 gVisor 网络栈，大流量下 CPU 打满、吞吐见顶。
            // mixed 栈的 TCP 短连接走 system 栈（iOS utun 直连，不再被 NECP
            // 拒绝），WireGuard 内网长连接仍由 gVisor 处理，兼顾吞吐与防回环。
            "stack": "mixed",
            // 【APP66 任务2.2C】sniff_override_destination 必须为 false：
            // sing-box 在 sniff=true + sniff_override_destination=false 时
            // 同样能用嗅探出的域名命中域名分流规则，但数据包目标地址永远
            // 保持为原始 IP —— 访问多网卡内网 `https://192.168.10.253:8001`
            // 或自定义 Host 时 100% 命中排在最前的 ip_cidr → go-lan-* 规则，
            // 绝不会被改写后漏进公网代理或 DNS 解析失败。
            // 【APP74 任务1.4】tun-in 嗅探改为强改写 + 100ms 超时：
            // Safari/Chrome HTTPS 请求进入 TUN 时自动提取 TLS SNI 域名，
            // 对外网流量用"实际目标域名"替代本地 DNS 污染返回的脏 IP，
            // 交给代理节点直连真实服务器。内网 ip_cidr 规则先按原始 IP 匹配，
            // 命中后 sniff 域名不生效——访问多网卡内网 `https://192.168.x.x`
            // 或自定义 Host 时 100% 保持原始 IP 走 go-lan-*，不影响内网访问。
            "sniff": true,
            "sniff_override_destination": true,
            // 【APP80 任务1.2】tun 嗅探超时恢复 100ms（与 iOS 扩展完全一致）：
            // 50ms 在弱网/高丢包下会让 TLS ClientHello 未到达就被放行，
            // 偶发「域名未嗅探 → 按脏 IP 直连」的连通性异常。
            "sniff_timeout": "100ms",
            // UDP NAT 会话保持 5 分钟（默认值，显式声明避免频繁重建）
            "udp_timeout": "5m",
        });
        {
            let obj = tun.as_object_mut().expect("tun inbound is an object");
            // 【APP36 任务1.1】strict_route 固定 false：避免 iOS/桌面额外
            // 改写系统路由表，导致内网 Web 流量绕过 go-lan-home。
            obj.insert("strict_route".into(), json!(false));
            if let Some(iface) = tun_interface_name_for_target(std::env::consts::OS) {
                obj.insert("interface_name".into(), json!(iface));
            } else {
                obj.remove("interface_name");
            }
            // 【APC4 任务1.4】国内直连网段预置为排除路由（等价 iOS
            // NEIPv4Route.include 裁剪）：规则/直连模式下 CN CIDR 与国内
            // DNS 在 L3 层就绕过 TUN，不再「先全量进 TUN 再分流」。
            // 全局代理模式不做排除（用户明确要求全部出境）。
            if settings.outbound_mode != OutboundMode::Global {
                let mut seen_exclude: HashSet<&str> = HashSet::new();
                let mut exclude: Vec<String> = Vec::with_capacity(CN_DIRECT_CIDRS.len() + 5);
                for c in CN_DIRECT_CIDRS {
                    if is_public_ipv4_cidr(c) && seen_exclude.insert(*c) {
                        exclude.push((*c).to_string());
                    }
                }
                for dns in [
                    "223.5.5.5/32",
                    "223.6.6.6/32",
                    "119.29.29.29/32",
                    "180.76.76.76/32",
                    "114.114.114.114/32",
                ] {
                    if seen_exclude.insert(dns) {
                        exclude.push(dns.to_string());
                    }
                }
                obj.insert("route_exclude_address".into(), json!(exclude));
            }
        }
        inbounds.push(tun);
    }

    // 5. DNS（1.11 legacy 格式：servers 用 address；1.12 的 type/server 尚未支持）
    //
    // dns-remote 统一 https://8.8.8.8/dns-query（DoH 443，经主代理出境）：
    // 直连 1.1.1.1 曾被墙（dial tcp 1.1.1.1:443: i/o timeout），UDP 53 的
    // 8.8.8.8 会被封禁 53 端口的机场阻断，且 1.1.1.1 会被 Cloudflare Worker
    // 节点的边缘策略直接拒绝；Google DoH 443 三者皆可规避。
    // geosite cn 覆盖国内域名（含 .com），".cn" 后缀规则仅作兜底。
    // IPv6 关闭时 ipv4_only：不返回 AAAA，避免 TUN/代理链路下的 v6 泄漏与连接失败。

    // 服务器为域名的节点：节点入口域名（如 node-1.sub.ibuy.eu.cc）必须经国内
    // 解析器解析——它们是面向国内的入口域名，且整条解析链路不得依赖境外可达性。
    // DNS 规则的 outbound 匹配器专门用于匹配「正在拨号的出站 tag」。
    const RESOLVABLE_NODE_TYPES: [&str; 8] = [
        "shadowsocks",
        "vmess",
        "vless",
        "trojan",
        "tuic",
        "hysteria",
        "hysteria2",
        "wireguard",
    ];
    let is_ip_literal = |s: &str| {
        s.parse::<std::net::Ipv4Addr>().is_ok() || s.parse::<std::net::Ipv6Addr>().is_ok()
    };
    let mut domain_server_tags: Vec<Value> = Vec::new();
    for outbound in &outbounds {
        let ty = outbound.get("type").and_then(|v| v.as_str());
        let server = outbound.get("server").and_then(|v| v.as_str());
        if ty.is_some_and(|t| RESOLVABLE_NODE_TYPES.contains(&t))
            && server.is_some_and(|s| !is_ip_literal(s))
            && let Some(tag) = outbound.get("tag").and_then(|v| v.as_str())
        {
            domain_server_tags.push(json!(tag));
        }
    }

    let mut dns_rules: Vec<Value> = Vec::new();
    if !domain_server_tags.is_empty() {
        // 最具体的规则放最前，优先于 geosite/后缀规则
        dns_rules.push(json!({ "outbound": domain_server_tags, "server": "dns-local" }));
    }
    // Go Cus [Host] 非阻断映射：走本地直连 DNS（防远程 DoH 解析私网域名失败）
    if !cus_dns_local_domains.is_empty() {
        dns_rules.push(json!({ "domain_suffix": cus_dns_local_domains, "server": "dns-local" }));
    }
    // Go Lan 家庭 DNS：lan_domains 域名经隧道内家庭 DNS 解析（最高优先级之一）
    if let Some(rule) = lan_dns_rule {
        dns_rules.push(rule);
    }
    // Go Lan 未预解析的 DDNS 域名走 dns-direct 直连解析，避免回环
    if !wg_server_domains.is_empty() {
        dns_rules.push(json!({
            "domain": wg_server_domains,
            "server": "dns-direct"
        }));
    }
    // 【APP70 任务2.2 + 三模严格对齐】dns.rules 严格顺序：
    // 1. outbound: any → dns-direct（节点自身域名解析直连，绝不自环）
    // 2. clash_mode: direct → dns-direct（直连模式下 100% 走国内 DNS）
    // 3. prism.sarl → dns-direct（控制面/授权直连）
    // 4. 局域网 / 反向解析后缀（.local/.lan/.in-addr.arpa）→ dns-local
    // 5. 用户自定义域名规则的 DNS 对齐
    // 6. clash_mode: global → dns-remote（全局模式下所有公网域名均走远端 DoH，杜绝国内域名 DNS 泄漏）
    // 7. 规则模式：热补丁 → 内置大陆后缀 → 海外核心域名 → geosite:cn
    dns_rules.push(json!({ "outbound": "any", "server": "dns-direct" }));
    dns_rules.push(json!({ "clash_mode": "direct", "server": "dns-direct" }));
    // 官网与授权/管控/Go Lan 控制面域名直连解析（与 route.rules 的 direct 规则严格对齐），
    // 避免走 dns-remote（经代理节点 Google DoH）在节点抖动时频发 `dns: exchange failed for prism.sarl: EOF`。
    dns_rules.push(json!({
        "domain_suffix": [crate::obf!("prism.sarl")],
        "server": "dns-direct"
    }));
    // 【APP19 任务3】内网反向 DNS 与局域网后缀快速解析：iOS「文件」App
    // 挂载 SMB、AirPrint 打印机发现、WebDAV 等系统组件会频繁查询
    // *.in-addr.arpa / *.ip6.arpa / .local / .lan，始终走本地直连 DNS（dns-local）。
    dns_rules.push(json!({
        "domain_suffix": [
            ".in-addr.arpa", ".ip6.arpa", ".lan", ".local",
            ".home", ".internal", ".localdomain"
        ],
        "server": "dns-local"
    }));
    // 用户自定义域名规则的 DNS 对齐：位于 clash_mode: direct 之后、clash_mode: global 之前，
    // 确保直连模式全走国内 DNS，用户自定义规则在规则/全局模式下 DNS 与路由判定一致。
    if !custom_dns_rules.is_empty() {
        dns_rules.extend(compact_adjacent_dns_rules(custom_dns_rules));
    }
    // 全局模式 DNS 接管：必须早于大陆域名后缀与 geosite:cn，否则切到全局模式后
    // 国内域名（baidu/qq/bilibili/ip.cn 等）仍走 223.5.5.5 造成 DNS 泄漏与分流错位。
    dns_rules.push(json!({ "clash_mode": "global", "server": "dns-remote" }));
    // 运营手动录入热补丁规则（经 Ed25519 验签落盘于 work_dir/geo-overrides.json）：
    // 严格位于用户自定义规则与 global 之后、内置大表之前，确保不覆盖用户规则又能即时纠偏误判域名。
    let remote_overrides = crate::core::geo_updater::load_remote_overrides(work_dir);
    if !remote_overrides.is_empty() {
        let mut ov_dns_direct_d: Vec<String> = Vec::new();
        let mut ov_dns_direct_s: Vec<String> = Vec::new();
        let mut ov_dns_direct_k: Vec<String> = Vec::new();
        let mut ov_dns_proxy_d: Vec<String> = Vec::new();
        let mut ov_dns_proxy_s: Vec<String> = Vec::new();
        let mut ov_dns_proxy_k: Vec<String> = Vec::new();
        for ov in &remote_overrides {
            match (ov.a.as_str(), ov.t.as_str()) {
                ("direct", "domain") => ov_dns_direct_d.push(ov.v.clone()),
                ("direct", "domain_suffix") => ov_dns_direct_s.push(ov.v.clone()),
                ("direct", "domain_keyword") => ov_dns_direct_k.push(ov.v.clone()),
                ("proxy", "domain") => ov_dns_proxy_d.push(ov.v.clone()),
                ("proxy", "domain_suffix") => ov_dns_proxy_s.push(ov.v.clone()),
                ("proxy", "domain_keyword") => ov_dns_proxy_k.push(ov.v.clone()),
                _ => {}
            }
        }
        if !ov_dns_proxy_d.is_empty() {
            dns_rules.push(json!({ "domain": ov_dns_proxy_d, "server": "dns-remote" }));
        }
        if !ov_dns_proxy_s.is_empty() {
            dns_rules.push(json!({ "domain_suffix": ov_dns_proxy_s, "server": "dns-remote" }));
        }
        if !ov_dns_proxy_k.is_empty() {
            dns_rules.push(json!({ "domain_keyword": ov_dns_proxy_k, "server": "dns-remote" }));
        }
        if !ov_dns_direct_d.is_empty() {
            dns_rules.push(json!({ "domain": ov_dns_direct_d, "server": "dns-direct" }));
        }
        if !ov_dns_direct_s.is_empty() {
            dns_rules.push(json!({ "domain_suffix": ov_dns_direct_s, "server": "dns-direct" }));
        }
        if !ov_dns_direct_k.is_empty() {
            dns_rules.push(json!({ "domain_keyword": ov_dns_direct_k, "server": "dns-direct" }));
        }
    }
    dns_rules.push(json!({
        "domain_suffix": CN_DIRECT_DOMAIN_SUFFIXES,
        "server": "dns-direct"
    }));
    // 【v0.4.26 / ACP10 任务2.3】恢复海外核心域名 DNS 走 dns-remote（DoH 443
    // 经主代理出境），避免国内 DNS 污染导致「域名正确但 IP 被投毒 → 直连失败」。
    // 大陆域名 / 局域网 / direct 模式规则在上方，命中优先级不受影响。
    dns_rules.push(json!({
        "domain_suffix": PROXY_DOMAIN_SUFFIXES,
        "server": "dns-remote"
    }));
    dns_rules.push(json!({
        "domain_keyword": PROXY_DOMAIN_KEYWORDS,
        "server": "dns-remote"
    }));
    dns_rules.push(json!({
        "geosite": ["cn", "microsoft@cn", "category-games@cn", "steam@cn"],
        "server": "dns-direct"
    }));
    // 【v0.4.26 / ACP10 任务2.3】普通域名默认走 dns-remote（DoH 443 经主代理），
    // 国内域名由上方显式规则命中 dns-direct；_dns.resolver.arpa 与 SVCB/HTTPS
    // 在 index 0/1 快速拦截。
    // 【APP60 任务3.1】_dns.resolver.arpa 是系统加密 DNS 发现查询，VPN
    // 场景下无意义，固定在 index 0 快速拦截。
    dns_rules.insert(
        0,
        json!({ "domain": ["_dns.resolver.arpa"], "action": "reject" }),
    );
    // 【v0.4.19 任务1.4】紧随其后无条件拦截 HTTPS/SVCB(Type 64/65) 查询：
    // 大量 `xxx.apple.com. IN HTTPS` / `m5.amap.com. IN HTTPS` 在 DoH 通道
    // 被对端 EOF，刷屏 `IN HTTPS: EOF` / `empty result`。sing-box 1.11 对
    // 这两类查询快速返回空应答后，客户端立即使用已拿到的 IN A 记录，
    // 完全不影响 HTTP/3 与普通 HTTPS。（与 PacketTunnelProvider.swift 同序）
    dns_rules.insert(
        1,
        json!({ "query_type": ["HTTPS", "SVCB"], "action": "reject" }),
    );

    // dns-local 地址：Go Cus DNS 覆写优先（[General] dns-server / 手动设置）
    // 【APP-11B 任务3】默认锁定纯 UDP/TCP 53 的 223.5.5.5：
    // APP-11 的 DoT（tls://223.5.5.5:853）在部分运营商网络仍会被 SNI 嗅探
    // 拦截；erro-2.txt 显示 https://223.5.5.5/dns-query 仍被阿里云 WAF
    // 拦截返回 403。纯 223.5.5.5（53 端口）零加密零 Host 头，配合
    // direct 出站 ipv4_only，彻底告别 403 与 EPERM。
    // 【APP69 任务1】国内直连 DNS 只接受纯 IPv4（走 UDP 53）：任何 DoH/DoT
    // 域名或不可达的第三方 IP（如日志里的 172.64.229.88）一律回退到阿里
    // 223.5.5.5，杜绝 `connect: network is unreachable` 刷屏与解析全失败。
    let dns_local_addr = cus_dns_override
        .filter(|addr| addr.parse::<std::net::Ipv4Addr>().is_ok())
        .unwrap_or_else(|| "223.5.5.5".to_string());
    let dns_strategy = if settings.ipv6 {
        "prefer_ipv4"
    } else {
        "ipv4_only"
    };
    let mut dns_servers = vec![
        // 【v0.4.26 / ACP10 任务2.2】dns-remote 使用 Google DoH 443 经主代理出境：
        // Cloudflare 官方安全策略禁止 CF Worker 代理节点出站访问 1.1.1.1（连接直接被边缘拒绝），
        // 统一改为 https://8.8.8.8/dns-query，规避 53 端口封堵的同时完全兼容 Cloudflare Worker 节点。
        if let Some(main_tag) = &main_group_tag {
            json!({
                "tag": "dns-remote",
                "address": "https://8.8.8.8/dns-query",
                "address_resolver": "dns-direct",
                "detour": main_tag,
                "strategy": dns_strategy,
            })
        } else {
            json!({
                "tag": "dns-remote",
                "address": "https://8.8.8.8/dns-query",
                "address_resolver": "dns-direct",
                "detour": "direct",
                "strategy": dns_strategy,
            })
        },
        json!({
            "tag": "dns-local",
            "address": dns_local_addr,
            "detour": "direct",
            "strategy": dns_strategy,
        }),
        // 【v0.4.26 / ACP10 任务2.1】dns-direct / dns-direct-backup 显式声明
        // `detour: "direct"`：在 sing-box 1.11 中，不写 detour 会默认走
        // route.final（即 Proxy 节点）。当所选节点断连或超时时，所有走
        // dns-direct 的查询会被送进死亡节点形成死锁；加上 detour: "direct"
        // 并配合顶部 `223.5.5.5/32、119.29.29.29/32 -> direct` 路由旁路与
        // iOS excludedRoutes，可确保节点挂死时国内 DNS 仍毫秒级直出。
        json!({
            "tag": "dns-direct",
            "address": "udp://223.5.5.5",
            "detour": "direct",
            "strategy": dns_strategy,
        }),
        json!({
            "tag": "dns-direct-backup",
            "address": "udp://119.29.29.29",
            "detour": "direct",
            "strategy": dns_strategy,
        }),
        // 【APP64 任务2.2】iOS SVCB/HTTPS 查询拦截
        json!({
            "tag": "dns-block",
            "address": "rcode://success",
        }),
    ];

    // Android DNS 清洗：同桌面 / iOS，统一 Google DoH 443 经主代理出境
    #[cfg(target_os = "android")]
    {
        if let Some(main_tag) = &main_group_tag {
            dns_servers[0] = json!({
                "tag": "dns-remote",
                "address": "https://8.8.8.8/dns-query",
                "address_resolver": "dns-direct",
                "detour": main_tag,
                "strategy": dns_strategy,
            });
        }
    }
    if let Some(server) = lan_dns_server {
        dns_servers.push(server);
    }
    // 提高 DNS 缓存容量减少重复 DoH/UDP53 往返：iOS 严格锁定 1024 守住 50MB Jetsam 红线，
    // 桌面与 Android 提升至 8192，显著降低高频站点二次建连延迟
    let dns_cache_capacity: u32 = if cfg!(target_os = "ios") { 1024 } else { 8192 };
    let dns = json!({
        "servers": dns_servers,
        "rules": dns_rules,
        // 【v0.4.26 / ACP10 任务2.3】普通域名默认走 dns-remote，
        // 国内域名已由上方 CN 后缀 / geosite 规则显式命中 dns-direct。
        "final": "dns-remote",
        // 【APP60 任务3.1】独立缓存：各 DNS 服务器的应答分开缓存，避免
        // dns-local / dns-remote 结果互相污染导致 IPv4 策略被旁路
        "independent_cache": true,
        // 反向 IP→域名映射：无 SNI 的 UDP/游戏/原生协议连接按 DNS 应答自动恢复域名，
        // 显著提高域名分流规则命中率与分析页域名归属准确度
        "reverse_mapping": true,
        // 提高 DNS 缓存容量减少重复 DoH/UDP53 往返（iOS 控制在 1024 兼顾 Jetsam 预算）
        "cache_capacity": dns_cache_capacity,
        "strategy": if settings.ipv6 { "prefer_ipv4" } else { "ipv4_only" }
    });

    // 6. clash_api（驱动前端实时数据；地址动态选择，secret 随机生成）
    // 注意：store_selected 等字段在 1.8+ 已从 clash_api 移除，写了会 FATAL
    let cache_path = work_dir.join("cache.db");
    let mut clash_api = json!({
        "external_controller": api_addr,
        // 【APP49 任务1】启动即按用户所选 规则/全局/直连 模式运行，
        // 与运行期 PATCH /configs 热切换形成闭环
        "default_mode": match settings.outbound_mode {
            crate::core::state::OutboundMode::Rule => "rule",
            crate::core::state::OutboundMode::Global => "global",
            crate::core::state::OutboundMode::Direct => "direct",
        }
    });
    if !api_secret.is_empty() {
        clash_api["secret"] = json!(api_secret);
    }
    let experimental = json!({
        "clash_api": clash_api,
        "cache_file": {
            "enabled": true,
            "path": cache_path.to_string_lossy(),
            // 启用 sing-box 原生 RDRC（Rejected DNS Response Cache）：缓存被拦截/无效的 DNS 应答，
            // 避免重复触发上游 DoH/UDP53 往返，提升转发效率与降低后台耗电
            "store_rdrc": true,
            "rdrc_timeout": "7d"
        }
    });

    // 【APP60 任务3.2】route.rules 黄金顺序（严格自上而下）：
    // ① On-Demand 局域网直连网段 → direct（最优先，命中即绕过一切隧道/代理）
    // ② 各档案 WG 服务端公网 IP /32 → direct 豁免（必须先于 go-lan 隧道
    //    网段，否则 WG 握手包被 ip_cidr 命中回家隧道形成环路）
    // ③ go-lan-* 隧道网段 ip_cidr → go-lan-{tag}（必须在 QUIC 拦截与 DNS
    //    劫持之前：内网 NAS 的 UDP/443 不能被 quic 规则误杀；本网段内的
    //    DNS（如 192.168.10.1:53）也应留在隧道/局域网内而非被远端解析）
    // ④ 直连 DNS 旁路（223.5.5.5 / 223.6.6.6 / 119.29.29.29 → direct）：
    //    必须先于 protocol dns，否则 dns-direct 自身会再次命中 dns-out 自环
    // ⑤ 协议规则：DNS 劫持（protocol dns / port 53 → dns-out）、853 拦截、
    //    公共 DNS 的 DoH/DoT 直连拦截、QUIC 拦截（强制 Safari 走 TCP）
    // ⑥ go-lan 域名后缀规则（置于 DNS 劫持之后，保证域名先被解析再按域名
    //    分流进隧道）
    let mut lan_ip_direct: Vec<Value> = Vec::new();
    let mut lan_ip_tunnel: Vec<Value> = Vec::new();
    let mut lan_other: Vec<Value> = Vec::new();
    for r in go_lan_rules {
        if r.get("ip_cidr").is_some() {
            if r.get("outbound").and_then(Value::as_str) == Some("direct") {
                lan_ip_direct.push(r);
            } else {
                lan_ip_tunnel.push(r);
            }
        } else {
            lan_other.push(r);
        }
    }
    // ===== 【APP70 任务2.2】route.rules 黄金顺序装配（严格 1 → 10，禁止再调整）=====
    // 1. 直连公共 DNS Bypass（必须先于 port 53 劫持，杜绝 DNS query loopback）
    // 2. Go Lan 回家内网：On-Demand 局域网直连 → WG 服务端豁免 → go-lan 隧道网段
    // 3. 标准 DNS 接管：protocol dns / port 53 → dns-out，853 与公共 DoH/DoT 拦截
    // 4. 私有局域网 IP 直连（ip_is_private）
    // 5. 直连（Direct）模式全局置顶 → direct（先于一切 Global / 自定义 / QUIC 规则）
    // 6. 用户自定义规则 / Go Cus / 订阅规则（含官网直连与 go-lan 域名规则）
    // 7. 全局（Global）模式规则 → GLOBAL
    // 8. 规则（Rule）模式的大陆高速直连：内置域名后缀 → direct、
    //    大陆高频 ip_cidr → direct、桌面端保留 geosite/geoip cn → direct，
    //    最后 geolocation-!cn → 策略组（域名级判定，避免污染 IP 改道直连）
    // 9. 可选 QUIC 阻断（仅 settings.block_quic == true，且必在大陆直连之后）
    // 10. route.final 兜底（Proxy / GLOBAL / direct）
    let mut final_rules: Vec<Value> = Vec::new();
    // —— 1. 直连 DNS 免拦截 ——
    final_rules.push(json!({
        "ip_cidr": [
            "223.5.5.5/32",
            "223.6.6.6/32",
            "119.29.29.29/32",
            "119.28.28.28/32",
            "180.76.76.76/32",
            "114.114.114.114/32"
        ],
        "outbound": "direct"
    }));
    // —— 2. Go Lan 回家内网 ——
    final_rules.append(&mut lan_ip_direct);
    for ip in &wg_server_ips {
        final_rules.push(json!({
            "ip_cidr": [format!("{ip}/32")],
            "outbound": "direct"
        }));
    }
    if !wg_server_domains.is_empty() {
        final_rules.push(json!({
            "domain": wg_server_domains,
            "outbound": "direct"
        }));
    }
    final_rules.append(&mut lan_ip_tunnel);
    // —— 3. 标准 DNS 53 接管 / 853 / 公共 DoH-DoT 拦截 ——
    final_rules.extend([
        json!({ "protocol": "dns", "outbound": "dns-out" }),
        json!({ "port": 53, "outbound": "dns-out" }),
        json!({ "port": 853, "outbound": "block" }),
        json!({
            "ip_cidr": ["8.8.8.8/32", "8.8.4.4/32", "1.1.1.1/32", "1.0.0.1/32"],
            "port": [853],
            "outbound": "block"
        }),
    ]);
    // go-lan 域名后缀规则（DNS 劫持之后，保证域名先解析再按域名分流）
    final_rules.append(&mut lan_other);
    // —— 4. 私有局域网 IP 直连 ——
    final_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    // —— 5. 直连（Direct）模式置顶 ——
    if !node_tags.is_empty() {
        final_rules.push(json!({ "clash_mode": "direct", "outbound": "direct" }));
    }
    // —— 6. 官网直连 + 用户自定义 / Go Cus 规则 ——
    final_rules.push(json!({
        "domain_suffix": [crate::obf!("prism.sarl")],
        "outbound": "direct"
    }));
    // 【转发效率优化】仅对用户自定义 / Go Cus 规则块做严格相邻同类型规则合并，
    // 绝不触碰头部黄金固定规则（如 DNS 旁路与 WG 服务端豁免），保持与 iOS 扩展去重契约一致。
    let mut compacted_custom_rules = compact_adjacent_route_rules(route_rules);
    final_rules.append(&mut compacted_custom_rules);
    // —— 7. 全局（Global）模式（严格位于机场订阅规则之前，确保全局模式下不被订阅 DIRECT 规则绕过；
    // 开启「阻止 QUIC」时，仅对 global 模式就地拦截 QUIC/UDP443 并立即无条件匹配 GLOBAL，
    // 绝不让非 443 UDP / 游戏 / WebRTC / Telegram UDP 漏落到下方订阅、广告或大陆直连规则） ——
    if !node_tags.is_empty() {
        if settings.block_quic {
            final_rules.push(json!({
                "clash_mode": "global",
                "protocol": "quic",
                "outbound": "block"
            }));
            final_rules.push(json!({
                "clash_mode": "global",
                "network": "udp",
                "port": 443,
                "outbound": "block"
            }));
        }
        final_rules.push(json!({ "clash_mode": "global", "outbound": "GLOBAL" }));
    }
    // —— 7.5 机场订阅规则（仅在规则模式下命中；直连已由 Step 5 接管，全局已由 Step 7 接管） ——
    if !sub_route_rules.is_empty() {
        let mut compacted_sub_rules = compact_adjacent_route_rules(sub_route_rules);
        final_rules.append(&mut compacted_sub_rules);
    }
    // —— 8. 大陆高速直连（Rule 模式，不依赖 geosite.db） ——
    // 广告域名拦截 → 局域网主机名 → 国内域名（geosite cn）→ 内置大陆域名
    // 后缀 → 大陆高频 ip_cidr，全部域名级规则零解析开销
    // 【APP76 任务1.2】黄金顺序：
    // ① 广告拦截 → ② 私有域名直连 → ③ PROXY_DOMAIN 强制走 Proxy（必须在
    // geosite:cn 之前，防止 googleapis.com / google.com / chatgpt.com 等被
    // geosite=cn 里的 googleapis@cn 误配到 direct）→ ④ 大陆域名直连（域名
    // 级：CN_DIRECT_DOMAIN_SUFFIXES + geosite:cn）→ ⑤ 可选 QUIC 阻断（位于
    // 大陆直连之后、geolocation-!cn 之前，确保海外 QUIC 不被前置域名规则吞掉）
    // → ⑥ 非 CN 域名兜底走 Proxy（geolocation-!cn，域名级，必须在所有 IP 规则
    // 之前）→ ⑦ CN_DIRECT_CIDRS + geoip private + geoip cn（IP 规则兜底）。
    let main_proxy_target = prism_proxy_tag
        .clone()
        .unwrap_or_else(|| rule_final.clone());
    // 运营手动录入热补丁路由规则（经 Ed25519 验签，位于用户自定义规则与 global 之后、内置大表之前）：
    if !remote_overrides.is_empty() {
        let mut by_key: Vec<(&str, &str, Vec<String>)> = Vec::new();
        for ov in &remote_overrides {
            let outbound = match ov.a.as_str() {
                "direct" => "direct",
                "reject" => "block",
                "proxy" => main_proxy_target.as_str(),
                _ => continue,
            };
            let field = match ov.t.as_str() {
                "domain" => "domain",
                "domain_suffix" => "domain_suffix",
                "domain_keyword" => "domain_keyword",
                "ip_cidr" => "ip_cidr",
                _ => continue,
            };
            if let Some(slot) = by_key.iter_mut().find(|(f, o, _)| *f == field && *o == outbound) {
                slot.2.push(ov.v.clone());
            } else {
                by_key.push((field, outbound, vec![ov.v.clone()]));
            }
        }
        // 域名类先于 IP 类，防止污染 IP 抢先命中
        for (field, outbound, values) in by_key.iter().filter(|(f, _, _)| *f != "ip_cidr") {
            if settings.block_quic && *outbound == main_proxy_target.as_str() && *outbound != "direct" {
                final_rules.push(json!({ *field: values, "network": "tcp", "outbound": outbound }));
            } else {
                final_rules.push(json!({ *field: values, "outbound": outbound }));
            }
        }
        for (field, outbound, values) in by_key.iter().filter(|(f, _, _)| *f == "ip_cidr") {
            final_rules.push(json!({ *field: values, "outbound": outbound }));
        }
    }
    final_rules.push(json!({ "geosite": "category-ads-all", "outbound": "block" }));
    final_rules.push(json!({ "geosite": "private", "outbound": "direct" }));
    // ③ 【APP76 任务1.2】海外核心代理域名强制优先走 Proxy——放在大陆直连规则
    // 之前，彻底根除 safebrowsing.googleapis.com / chatgpt.com 等被 geosite:cn
    // 中的 googleapis@cn 误配到 direct 的问题。
    // 开启 block_quic 时仅匹配 TCP，使 YouTube/Google 等 UDP/443 落入下方 QUIC 阻断。
    if main_proxy_target != "direct" {
        if settings.block_quic {
            final_rules.push(json!({
                "domain_suffix": PROXY_DOMAIN_SUFFIXES,
                "network": "tcp",
                "outbound": main_proxy_target.clone(),
            }));
            final_rules.push(json!({
                "domain_keyword": PROXY_DOMAIN_KEYWORDS,
                "network": "tcp",
                "outbound": main_proxy_target.clone(),
            }));
        } else {
            final_rules.push(json!({
                "domain_suffix": PROXY_DOMAIN_SUFFIXES,
                "outbound": main_proxy_target.clone(),
            }));
            final_rules.push(json!({
                "domain_keyword": PROXY_DOMAIN_KEYWORDS,
                "outbound": main_proxy_target.clone(),
            }));
        }
    }
    // ④ 大陆域名直连
    final_rules.push(json!({ "domain_suffix": CN_DIRECT_DOMAIN_SUFFIXES, "outbound": "direct" }));
    // 桌面/Android 保留 geosite: cn + 微软/游戏/Steam 国内分流（iOS 由上方内置名单兜底）
    final_rules.push(json!({ "geosite": "cn", "outbound": "direct" }));
    final_rules.push(json!({
        "geosite": ["microsoft@cn", "category-games@cn", "steam@cn"],
        "outbound": "direct"
    }));
    // ⑤ 可选 QUIC 阻断（block_quic=false 时全链路绝不生成）：
    // 严格排在 go-lan、clash_mode: direct、大陆域名直连之后，且早于 geolocation-!cn，
    // 确保国内直连 HTTP/3 不受影响的同时 100% 拦截海外代理流量的 QUIC/UDP443。
    if settings.block_quic {
        final_rules.push(json!({ "protocol": "quic", "outbound": "block" }));
        final_rules.push(json!({ "network": "udp", "port": 443, "outbound": "block" }));
    }
    // ⑥ 非大陆域名 → Proxy：域名级判定，零解析开销，必须在所有 IP 规则之前，
    // 否则被墙域名的污染 IP 会命中 geoip cn 被改道直连
    if main_proxy_target != "direct" {
        final_rules.push(json!({
            "geosite": "geolocation-!cn",
            "outbound": main_proxy_target.clone(),
        }));
    }
    // ⑦ IP 规则兜底（全部排在域名规则之后，仅对未命中域名的纯 IP 连接生效）
    final_rules.push(json!({ "ip_cidr": CN_DIRECT_CIDRS, "outbound": "direct" }));
    final_rules.push(json!({ "geoip": "private", "outbound": "direct" }));
    final_rules.push(json!({ "geoip": "cn", "outbound": "direct" }));
    // 【APP-5 任务1.2】海外公共 DNS IP（Google DoT/DoH 853/443）走代理：
    // 无条件生成（直连模式已被顶部 Step 5 clash_mode: direct 优先直出，全局模式已被 Step 7 拦截），
    // 确保从「直连」模式启动后热切换回「规则」模式时，海外公共 DNS 仍可正确经代理出境。
    if main_proxy_target != "direct" {
        final_rules.push(json!({
            "ip_cidr": ["8.8.8.8/32", "8.8.4.4/32", "1.1.1.1/32", "1.0.0.1/32"],
            "outbound": main_proxy_target.clone(),
        }));
    }
    // —— 9.4 显式注册 clash_mode: "rule" 尾规则（与 route.final 同出口，零语义副作用） ——
    // sing-box 仅从 default_mode 与 rules 中出现过的 clash_mode 收集 mode-list；
    // 若缺少此规则，从「直连」或「全局」启动/重载后 mode-list 只有 ["direct","global"]，
    // 切回「规则」时 PATCH /configs {"mode":"rule"} 会静默返回 HTTP 204 但内核仍卡在原模式！
    if !node_tags.is_empty() {
        final_rules.push(json!({
            "clash_mode": "rule",
            "outbound": main_proxy_target.clone(),
        }));
    }
    // —— 9.5 路由出站闭环兜底：防止用户自定义规则或残缺订阅引用已被剔除/不存在的
    // 策略组或节点标签，导致 sing-box 启动期报 `outbound not found` 失败 ——
    {
        let valid_outbounds: HashSet<String> = outbounds
            .iter()
            .filter_map(|o| o["tag"].as_str().map(String::from))
            .collect();
        let fallback_outbound = if valid_outbounds.contains(&main_proxy_target) {
            main_proxy_target.clone()
        } else {
            "direct".to_string()
        };
        let mut repaired = 0usize;
        for rule in final_rules.iter_mut() {
            if let Some(target) = rule.get("outbound").and_then(Value::as_str)
                && !valid_outbounds.contains(target)
            {
                rule["outbound"] = json!(fallback_outbound.clone());
                repaired += 1;
            }
        }
        if repaired > 0 {
            warnings.push(format!(
                "已修复 {repaired} 条指向无效出站标签的路由规则（回落至 {fallback_outbound}）"
            ));
        }
    }
    // —— 10. route.final 兜底（见上方 final_tag） ——
    let final_route_rules: Vec<serde_json::Value> = final_rules;

    // 【APP-11B 任务3】清洗 urltest 畸形测速地址（订阅自带 url 可能带空格、
    // 非法域名，导致内核后台疯狂报错刷屏耗电），统一强制 Cloudflare 204 且
    // interval 固定 10m。cp.cloudflare.com 国内可达性与稳定性优于 gstatic，
    // 且响应体极小、无 TLS 指纹风险。
    for ob in outbounds.iter_mut() {
        if ob.get("type").and_then(Value::as_str) != Some("urltest") {
            continue;
        }
        if let Some(obj) = ob.as_object_mut() {
            let url = obj
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .replace(char::is_whitespace, "");
            if !url.to_ascii_lowercase().starts_with("http") {
                obj.insert("url".into(), json!("http://cp.cloudflare.com/generate_204"));
            } else {
                obj.insert("url".into(), json!(url));
            }
            obj.insert("interval".into(), json!("10m"));
        }
    }

    let mut config = json!({
        // 【APP39 任务2.1】日志级别 warn：连接正常关闭（unexpected EOF /
        // ws closed / context canceled 等）在 info 级会大量刷屏占用扩展
        // I/O，warn 级只保留真正异常，显著降低后台唤醒耗电。
        "log": { "level": "warn", "timestamp": true },
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": final_route_rules,
            // 【APP47 任务3.3 + 三模无缝热切换】route.final 恒为 Proxy 主选择器（无节点时为 direct）；
            // 直连模式由 Step 5 clash_mode: direct 接管、全局模式由 Step 7 clash_mode: global 接管，
            // 任何初始模式下启动后，运行期 PATCH /configs 任意互切 规则/全局/直连 均实时 100% 生效且不断网。
            "final": prism_proxy_tag.clone().unwrap_or_else(|| final_tag.clone()),
            // 【APP50 任务2】移动端（iOS/Android）必须禁用
            // auto_detect_interface：iOS 沙盒内 DefaultInterfaceMonitor
            // 恒 nil（no available network interface），Android SELinux
            // 拦截 netlink；桌面端维持 true。详见 auto_detect_interface_enabled()
            "auto_detect_interface": auto_detect_interface_enabled()
        },
        "experimental": experimental
    });

    // ---- GO-AIM 4 路隔离探针（APP-4 任务3.1）----
    // 仅存在真实节点时注入：4 个仅绑定 127.0.0.1 的 mixed 入站（2083-2086）
    // 各自独立映射一个专用选择组 GO-AIM-PROBE-0..3（成员 = 全部节点）。
    // go_aim 真实探测引擎把探针选择器切到目标节点后，经对应本地端口发起
    // 7 个平台的真实 HTTPS 请求并按响应判定解锁情况——4 条链路互不影响，
    // 也绝不触碰主选择器/GLOBAL。
    // 路由规则位置：inbound 匹配必须先于 clash_mode 规则（否则全局模式下
    // 探针流量被吞）；Android 上紧随顶部两条 port:53 -> dns-out 之后。
    if !node_tags.is_empty() {
        if let Some(arr) = config["inbounds"].as_array_mut() {
            for (slot, port) in [2083u16, 2084, 2085, 2086].iter().enumerate() {
                arr.push(json!({
                    "type": "mixed",
                    "tag": format!("aim-probe-in-{slot}"),
                    "listen": "127.0.0.1",
                    "listen_port": port,
                    "sniff": false
                }));
            }
        }
        if let Some(arr) = config["outbounds"].as_array_mut() {
            for slot in 0..4 {
                arr.push(json!({
                    "type": "selector",
                    "tag": format!("GO-AIM-PROBE-{slot}"),
                    "outbounds": &node_tags
                }));
            }
        }
        if let Some(rules) = config["route"]["rules"].as_array_mut() {
            // 【APP36 任务1.1】探针 inbound 匹配规则固定在 route.rules 最顶部
            // （① aim-probe-in-0..3），先于 DNS 劫持与 go-lan-home。
            for slot in 0..4 {
                rules.insert(
                    slot,
                    json!({
                        "inbound": [format!("aim-probe-in-{slot}")],
                        "outbound": format!("GO-AIM-PROBE-{slot}")
                    }),
                );
            }
        }
    }

    // iOS 体积校验（build 145 方案）：网络扩展解析配置的内存峰值与
    // JSON 体积正相关，>100KB 说明订阅节点/组本身过大（内联规则已在
    // 构建期丢弃），打警告供诊断日志远程确认瘦身是否达标
    #[cfg(target_os = "ios")]
    {
        let size = serde_json::to_vec(&config).map(|v| v.len()).unwrap_or(0);
        if size > 100 * 1024 {
            warnings.push(format!(
                "iOS 配置体积 {size} 字节超出网络扩展安全预算（100KB），\
                 若启动仍被强杀需进一步裁剪节点出站"
            ));
        } else {
            warnings.push(format!("iOS 配置体积 {size} 字节（安全预算内）"));
        }
    }

    if total_nodes == 0 && total_groups == 0 {
        // 诊断信息：帮助定位是订阅为空、provider 未下载、还是节点类型不支持
        let mut diag = Vec::new();
        if profiles.is_empty() {
            diag.push("未加载任何订阅".to_string());
        }
        for (i, (url, name, text)) in profiles.iter().enumerate() {
            let p: ClashProfile = serde_yaml::from_str(text.trim()).unwrap_or_default();
            let provider_ok = p
                .proxy_providers
                .keys()
                .filter(|k| {
                    let path = crate::core::store::provider_path(data_dir, url, k);
                    path.exists()
                })
                .count();
            diag.push(format!(
                "订阅{}「{}」: proxies={} groups={} providers={}/{}",
                i + 1,
                name,
                p.proxies.len(),
                p.proxy_groups.len(),
                provider_ok,
                p.proxy_providers.len()
            ));
        }
        bail!(
            "订阅内容未解析到任何节点或策略组。\n诊断：{}\n可能原因：1) 机场限流返回提示页 2) proxy-provider 下载失败 3) 节点类型不支持",
            diag.join("; ")
        );
    }

    Ok(BuiltConfig {
        config,
        warnings,
        // 【APP47 任务3.3 + 三模对齐】无论初始处于规则/全局/直连模式，主选择器恒与 route.final
        // 对齐为 Proxy（无归一化时回退 final_tag），避免从全局/直连启动后热切规则或选点组名错配。
        final_group: prism_proxy_tag.unwrap_or(final_tag),
    })
}

// ---------------- 构建小助手 ----------------

/// 判断域名 `host` 是否已被 `suffix_set` 中的某条后缀覆盖。
/// - `include_self = true` 用于裁剪 `domain`（精确域名自身等于某后缀时也被该后缀覆盖）；
/// - `include_self = false` 用于裁剪 `domain_suffix` 内部（只检查严格祖先后缀）。
fn domain_covered_by_suffixes(
    host: &str,
    suffix_set: &HashSet<String>,
    include_self: bool,
) -> bool {
    let clean = host.trim_start_matches('.').trim_end_matches('.');
    if clean.is_empty() {
        return false;
    }
    if include_self && suffix_set.contains(clean) {
        return true;
    }
    let mut rest = clean;
    while let Some(dot) = rest.find('.') {
        rest = &rest[dot + 1..];
        if rest.is_empty() {
            break;
        }
        if suffix_set.contains(rest) {
            return true;
        }
    }
    false
}

/// 将用户自定义纯域名路由规则映射为对齐的 DNS 规则：
/// - `direct` → `dns-direct`（确保自定义直连域名走国内/本地 DNS，不绕远端 DoH）
/// - `block` → `action: reject`（仅精确/后缀域名，0ms DNS 级拦截降功耗，且保护官网不被误拦）
/// - 其他代理出站 → `dns-remote`（确保自定义代理域名防污染解析）
fn custom_route_rule_to_dns_rule(rule: &Value) -> Option<Value> {
    let obj = rule.as_object()?;
    if obj.len() != 2 {
        return None;
    }
    let outbound = obj.get("outbound")?.as_str()?;
    let stealth = crate::obf!("prism.sarl");
    for key in ["domain", "domain_suffix", "domain_keyword"] {
        let Some(arr) = obj.get(key).and_then(Value::as_array) else {
            continue;
        };
        let items: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .filter(|s| !s.is_empty())
            .collect();
        if items.is_empty() {
            return None;
        }
        return match outbound {
            "direct" => Some(json!({ key: items, "server": "dns-direct" })),
            "block" => {
                if key == "domain_keyword" {
                    return None;
                }
                let safe: Vec<String> = items
                    .into_iter()
                    .filter(|d| {
                        !d.eq_ignore_ascii_case(&stealth) && !d.ends_with(&format!(".{stealth}"))
                    })
                    .collect();
                if safe.is_empty() {
                    None
                } else {
                    Some(json!({ key: safe, "action": "reject" }))
                }
            }
            _ => Some(json!({ key: items, "server": "dns-remote" })),
        };
    }
    None
}

/// 合并相邻同目标、同匹配器类型的 DNS 规则，减少 DNS 路由线性扫描次数。
fn compact_adjacent_dns_rules(rules: Vec<Value>) -> Vec<Value> {
    fn extract(rule: &Value) -> Option<(&'static str, String, String)> {
        let obj = rule.as_object()?;
        if obj.len() != 2 {
            return None;
        }
        let target_key = if let Some(s) = obj.get("server").and_then(Value::as_str) {
            ("server", s.to_string())
        } else if let Some(a) = obj.get("action").and_then(Value::as_str) {
            ("action", a.to_string())
        } else {
            return None;
        };
        for key in ["domain", "domain_suffix", "domain_keyword"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array)
                && !arr.is_empty()
                && arr.iter().all(|v| v.is_string())
            {
                return Some((key, target_key.0.to_string(), target_key.1));
            }
        }
        None
    }

    let mut out: Vec<Value> = Vec::with_capacity(rules.len());
    for rule in rules {
        let merged =
            if let (Some(prev), Some((k_cur, tk_cur, tv_cur))) = (out.last_mut(), extract(&rule)) {
                if let Some((k_prev, tk_prev, tv_prev)) = extract(prev)
                    && k_prev == k_cur
                    && tk_prev == tk_cur
                    && tv_prev == tv_cur
                {
                    let mut seen: HashSet<String> = prev[k_prev]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect();
                    if let (Some(dst), Some(src)) = (
                        prev.get_mut(k_prev).and_then(Value::as_array_mut),
                        rule.get(k_cur).and_then(Value::as_array),
                    ) {
                        for item in src {
                            if let Some(s) = item.as_str()
                                && seen.insert(s.to_string())
                            {
                                dst.push(Value::String(s.to_string()));
                            }
                        }
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            };
        if !merged {
            out.push(rule);
        }
    }
    out
}

/// 合并连续同出站的单一匹配器规则块并裁剪冗余子节点/子后缀，100% 保持跨出站与
/// 复合规则（如含 `network` 限制）的优先级屏障不变。
///
/// 性能与准确率收益：
/// 1. 同一出站连续块内按「零 DNS 域名匹配 → 端口匹配 → IP/GeoIP 匹配」重排并合并，
///    sing-box 将每类规则编译为单棵 O(L) 前缀/后缀树或 O(log N) IPSet Radix Trie，
///    将千条订阅规则压缩为个位数高效规则对象；
/// 2. 域名类规则提前于同出站的 `ip_cidr` / `geoip`，命中域名即直接转发，避免无谓的
///    同步 DNS 解析延迟；
/// 3. 同出站块内自动裁剪已被父后缀覆盖的子后缀与精确域名（如 `www.a.com` 已被 `a.com` 覆盖），
///    降低内存占用与 Trie 节点规模。
fn compact_adjacent_route_rules(rules: Vec<Value>) -> Vec<Value> {
    #[derive(Default)]
    struct SameOutboundBucket {
        outbound: String,
        domains: Vec<String>,
        domain_seen: HashSet<String>,
        suffixes: Vec<String>,
        suffix_seen: HashSet<String>,
        geosites: Vec<String>,
        geosite_seen: HashSet<String>,
        keywords: Vec<String>,
        keyword_seen: HashSet<String>,
        regexes: Vec<String>,
        regex_seen: HashSet<String>,
        ports: Vec<u64>,
        port_seen: HashSet<u64>,
        port_ranges: Vec<String>,
        port_range_seen: HashSet<String>,
        ip_cidrs: Vec<String>,
        ip_cidr_seen: HashSet<String>,
        geoips: Vec<String>,
        geoip_seen: HashSet<String>,
    }

    impl SameOutboundBucket {
        fn new(outbound: String) -> Self {
            Self {
                outbound,
                ..Default::default()
            }
        }

        fn push_strs(dst: &mut Vec<String>, seen: &mut HashSet<String>, src: &[String]) {
            for s in src {
                if !s.is_empty() && seen.insert(s.clone()) {
                    dst.push(s.clone());
                }
            }
        }

        fn flush(mut self, out: &mut Vec<Value>) {
            // 1. 裁剪被同块父后缀覆盖的冗余子后缀（如 a.google.com 已被 google.com 覆盖）
            if self.suffixes.len() > 1 {
                let all_suffixes = self.suffix_seen.clone();
                self.suffixes
                    .retain(|s| !domain_covered_by_suffixes(s, &all_suffixes, false));
                self.suffix_seen = self.suffixes.iter().cloned().collect();
            }
            // 2. 裁剪已被同块 domain_suffix 覆盖的精确 domain
            if !self.domains.is_empty() && !self.suffix_seen.is_empty() {
                let suffix_set = &self.suffix_seen;
                self.domains
                    .retain(|d| !domain_covered_by_suffixes(d, suffix_set, true));
            }
            // 3. 裁剪已被同块更短关键词覆盖的冗余长关键词（限定规模保 O(N) 线性构建耗时）
            if self.keywords.len() > 1 && self.keywords.len() <= 256 {
                let snapshot = self.keywords.clone();
                self.keywords.retain(|kw| {
                    !snapshot
                        .iter()
                        .any(|other| other.len() < kw.len() && kw.contains(other.as_str()))
                });
            }

            let ob = &self.outbound;
            if !self.domains.is_empty() {
                out.push(json!({ "domain": self.domains, "outbound": ob }));
            }
            if !self.suffixes.is_empty() {
                out.push(json!({ "domain_suffix": self.suffixes, "outbound": ob }));
            }
            if !self.geosites.is_empty() {
                if self.geosites.len() == 1 {
                    out.push(json!({ "geosite": self.geosites[0], "outbound": ob }));
                } else {
                    out.push(json!({ "geosite": self.geosites, "outbound": ob }));
                }
            }
            if !self.keywords.is_empty() {
                out.push(json!({ "domain_keyword": self.keywords, "outbound": ob }));
            }
            if !self.regexes.is_empty() {
                out.push(json!({ "domain_regex": self.regexes, "outbound": ob }));
            }
            if !self.ports.is_empty() {
                out.push(json!({ "port": self.ports, "outbound": ob }));
            }
            if !self.port_ranges.is_empty() {
                out.push(json!({ "port_range": self.port_ranges, "outbound": ob }));
            }
            if !self.ip_cidrs.is_empty() {
                out.push(json!({ "ip_cidr": self.ip_cidrs, "outbound": ob }));
            }
            if !self.geoips.is_empty() {
                if self.geoips.len() == 1 {
                    out.push(json!({ "geoip": self.geoips[0], "outbound": ob }));
                } else {
                    out.push(json!({ "geoip": self.geoips, "outbound": ob }));
                }
            }
        }
    }

    enum MergeableRule {
        Strings {
            key: &'static str,
            outbound: String,
            items: Vec<String>,
        },
        Ports {
            outbound: String,
            items: Vec<u64>,
        },
    }

    fn extract_mergeable(rule: &Value) -> Option<MergeableRule> {
        let obj = rule.as_object()?;
        if obj.len() != 2 {
            return None;
        }
        let outbound = obj.get("outbound")?.as_str()?.to_string();
        for key in [
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "port_range",
            "ip_cidr",
        ] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array)
                && !arr.is_empty()
                && arr.iter().all(|v| v.is_string())
            {
                let items = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                return Some(MergeableRule::Strings {
                    key,
                    outbound,
                    items,
                });
            }
        }
        for key in ["geosite", "geoip"] {
            if let Some(val) = obj.get(key) {
                if let Some(s) = val.as_str()
                    && !s.is_empty()
                {
                    return Some(MergeableRule::Strings {
                        key,
                        outbound,
                        items: vec![s.to_string()],
                    });
                }
                if let Some(arr) = val.as_array()
                    && !arr.is_empty()
                    && arr.iter().all(|v| v.is_string())
                {
                    let items = arr
                        .iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect();
                    return Some(MergeableRule::Strings {
                        key,
                        outbound,
                        items,
                    });
                }
            }
        }
        if let Some(arr) = obj.get("port").and_then(Value::as_array)
            && !arr.is_empty()
            && arr.iter().all(|v| v.as_u64().is_some())
        {
            let items = arr.iter().filter_map(Value::as_u64).collect();
            return Some(MergeableRule::Ports { outbound, items });
        }
        None
    }

    let mut out: Vec<Value> = Vec::with_capacity(rules.len());
    let mut active: Option<SameOutboundBucket> = None;

    for rule in rules {
        let Some(parsed) = extract_mergeable(&rule) else {
            if let Some(bucket) = active.take() {
                bucket.flush(&mut out);
            }
            out.push(rule);
            continue;
        };
        let cur_ob = match &parsed {
            MergeableRule::Strings { outbound, .. } => outbound.as_str(),
            MergeableRule::Ports { outbound, .. } => outbound.as_str(),
        };
        if active.as_ref().is_some_and(|b| b.outbound != cur_ob)
            && let Some(bucket) = active.take()
        {
            bucket.flush(&mut out);
        }
        let bucket = active.get_or_insert_with(|| SameOutboundBucket::new(cur_ob.to_string()));
        match parsed {
            MergeableRule::Strings { key, items, .. } => match key {
                "domain" => SameOutboundBucket::push_strs(
                    &mut bucket.domains,
                    &mut bucket.domain_seen,
                    &items,
                ),
                "domain_suffix" => SameOutboundBucket::push_strs(
                    &mut bucket.suffixes,
                    &mut bucket.suffix_seen,
                    &items,
                ),
                "geosite" => SameOutboundBucket::push_strs(
                    &mut bucket.geosites,
                    &mut bucket.geosite_seen,
                    &items,
                ),
                "domain_keyword" => SameOutboundBucket::push_strs(
                    &mut bucket.keywords,
                    &mut bucket.keyword_seen,
                    &items,
                ),
                "domain_regex" => SameOutboundBucket::push_strs(
                    &mut bucket.regexes,
                    &mut bucket.regex_seen,
                    &items,
                ),
                "port_range" => SameOutboundBucket::push_strs(
                    &mut bucket.port_ranges,
                    &mut bucket.port_range_seen,
                    &items,
                ),
                "ip_cidr" => SameOutboundBucket::push_strs(
                    &mut bucket.ip_cidrs,
                    &mut bucket.ip_cidr_seen,
                    &items,
                ),
                "geoip" => SameOutboundBucket::push_strs(
                    &mut bucket.geoips,
                    &mut bucket.geoip_seen,
                    &items,
                ),
                _ => {}
            },
            MergeableRule::Ports { items, .. } => {
                for p in items {
                    if p > 0 && p <= 65535 && bucket.port_seen.insert(p) {
                        bucket.ports.push(p);
                    }
                }
            }
        }
    }
    if let Some(bucket) = active.take() {
        bucket.flush(&mut out);
    }
    out
}

/// 【APP65 任务2.1】严格公网服务器 IPv4 校验：只接受真实公网地址。
/// 排除 loopback / private / link-local / unspecified / broadcast，
/// 以及 FakeIP 198.18.0.0/15、CGNAT 100.64.0.0/10、TUN 172.19.0.0/16。
/// 与测速链路（ipc::commands::is_valid_public_server_ipv4）同源规则，
/// 杜绝 DNS 污染返回的假地址被写进出站 server。
pub(crate) fn is_valid_public_server_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
    {
        return false;
    }
    if (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        || (o[0] == 172 && o[1] == 19)
    {
        return false;
    }
    true
}

/// 【APP65 任务2.1】节点 server 域名 → 真实公网 IPv4（「SNI 与 Server IP
/// 物理分离」构建法，对标 Karing）。
///
/// ip_map 来自 build() 开头的批量 DoH 预解析（命中 300s 缓存时 0ms 返回）。
/// 未命中的域名返回 None，调用方保留原域名由内核 dns-direct 兜底解析。
fn resolve_node_server_ipv4(server: &str, ip_map: &HashMap<String, String>) -> Option<String> {
    let key = server.trim().to_ascii_lowercase();
    if key.is_empty() || key.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let ip = ip_map.get(&key)?;
    let v4 = ip.parse::<std::net::Ipv4Addr>().ok()?;
    is_valid_public_server_ipv4(v4).then(|| ip.clone())
}

/// 转换并登记一个节点出站；apply 决定最终 tag（含冲突改名）。
/// 成功发射时返回最终 tag（用于 GLOBAL 组收集全部节点）。
fn emit_node(
    outbounds: &mut Vec<Value>,
    known_tags: &mut HashSet<String>,
    warnings: &mut Vec<String>,
    node: &ClashNode,
    apply: &dyn Fn(&str) -> String,
    total_nodes: &mut usize,
    _ip_map: &std::collections::HashMap<String, String>,
    allow_ipv6: bool,
) -> Option<String> {
    // 【APP84 任务1.3】IPv4 模式下过滤纯 IPv6 字面量节点：
    // 这类节点会让内核发起 `dial udp [2607:...]:5021: connect: no route to
    // host`（诊断日志第 17～24 行），既刷屏又拖慢启动。仅在用户显式开启
    // IPv6 时保留。
    if !allow_ipv6 && node.server.trim().parse::<std::net::Ipv6Addr>().is_ok() {
        warnings.push(format!(
            "节点 '{}' 为纯 IPv6 字面量地址，IPv4 模式下已跳过",
            node.name
        ));
        return None;
    }
    // 【APP32 任务1.2】同名节点自动去重：两个相同 tag 的 outbound 会让
    // sing-box 直接启动失败，自动追加 " (2)"/" (3)" 序号后缀确保 tag 唯一。
    let mut tag = apply(&node.name);
    if !known_tags.contains(&tag) {
        known_tags.insert(tag.clone());
    } else {
        let base = tag.clone();
        let mut n = 2u32;
        loop {
            let candidate = format!("{base} ({n})");
            if known_tags.insert(candidate.clone()) {
                tag = candidate;
                break;
            }
            n += 1;
        }
    }
    match node_to_outbound(node) {
        Some((mut outbound, note)) => {
            if outbound.is_null() {
                // 转换器返回 Null：字段缺失等带原因的跳过（区别于未知类型）
                if let Some(note) = note {
                    warnings.push(format!("节点 '{}': {}", node.name, note));
                }
                return None;
            }
            outbound["tag"] = json!(tag);
            // 【APP65 任务2.1】「SNI 与 Server IP 物理分离」双保险（对标 Karing）：
            // tls.server_name 已在 node_to_outbound 里从 sni/servername 独立锁定
            // （伪装域名 baidu.com / update.microsoft.com 原样保留），这里把
            // server 域名替换成构建期 DoH 预解析出的真实公网 IPv4。iOS 扩展内的
            // sing-box 不再解析 hk1.xxx.the-best-airport.com，0ms 直接 TCP+TLS
            // 握手，100% 消灭 `dns: exchange failed ... IN A: EOF`。
            // 未命中缓存 / 离线时保留原域名，仍由内核 dns-direct 兜底。
            if let Some(ip) = resolve_node_server_ipv4(&node.server, _ip_map) {
                outbound["server"] = json!(ip);
            }
            // 【APP83 任务1.1】严禁给代理出站注入 "domain_strategy"。
            // prefer_ipv4 会让 sing-box 在本地把目标域名解析成 IPv4 再发往
            // 代理，破坏远端 DNS：被污染域名直接 name error，normal 域名也
            // 多付一次本地解析 RTT。节点 server 已在上面用 DoH 结果替换为
            // 真实 IP，域名转发本身不受影响。
            // 注：Go Lan WireGuard 出站（go-lan-home / go-lan-*）由独立代码
            // 路径构建，不受此段影响。
            if let Some(note) = note {
                warnings.push(format!("节点 '{}': {}", node.name, note));
            }
            outbounds.push(outbound);
            *total_nodes += 1;
            Some(tag)
        }
        None => {
            warnings.push(format!(
                "不支持的节点类型，已跳过 '{}' ({})",
                node.name, node.kind
            ));
            None
        }
    }
}

/// sing-box JSON 透传时，把自定义规则前置合并到 route.rules（只改 JSON，不影响透传语义）
fn merge_json_custom(config: &mut Value, custom_rules: &[String], warnings: &mut Vec<String>) {
    if custom_rules.is_empty() {
        return;
    }
    let mut extra: Vec<Value> = Vec::new();
    for line in custom_rules {
        let parsed = parse_rule_line(line, &|n| map_ref(n), warnings);
        if parsed.final_target.is_some() {
            warnings.push(format!("JSON 透传模式忽略自定义 MATCH 行：{}", line));
        }
        if let Some(rule) = parsed.rule {
            extra.push(rule);
        }
    }
    if extra.is_empty() {
        return;
    }
    // route 缺失时安全创建（避免可变索引插入 null 污染）
    if config.get("route").is_none() {
        config["route"] = json!({});
    }
    let route = config.get_mut("route").expect("route ensured");
    let existing = route
        .get("rules")
        .and_then(|r| r.as_array())
        .cloned()
        .unwrap_or_default();
    let added = extra.len();
    let merged: Vec<Value> = extra.into_iter().chain(existing).collect();
    route["rules"] = json!(merged);
    warnings.push(format!("已在 JSON 配置前置合并 {} 条自定义规则", added));
}

// ---------------- 规则行解析 ----------------

/// 一条 Clash 规则行的解析结果
struct ParsedLine {
    /// route.rules 项（MATCH/FINAL/空行/被跳过时为 None）
    rule: Option<Value>,
    /// MATCH/FINAL 的目标出站（仅本行是 MATCH/FINAL 时）
    final_target: Option<String>,
}

/// 规范化域名匹配载荷：去空白/尾部点并转小写；`strip_leading_dot` 为 true 时
/// 同步剥离 Clash/Surge 通配前缀（`+.` / `.`），保证 sing-box `domain_suffix` 同时命中根域与子域。
fn normalize_domain_token(raw: &str, strip_leading_dot: bool) -> Option<String> {
    let mut s = raw.trim();
    if strip_leading_dot {
        while let Some(rest) = s.strip_prefix("+.").or_else(|| s.strip_prefix('.')) {
            s = rest;
        }
    }
    let s = s.trim_end_matches('.').trim().to_ascii_lowercase();
    if s.is_empty() { None } else { Some(s) }
}

/// 规范化并严格校验 IP/CIDR 字符串（清理零宽字符，裸 IP 自动补 `/32` 或 `/128`），
/// 杜绝非法 CIDR 导致 sing-box `netip.ParsePrefix` 启动失败。
fn normalize_valid_cidr(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/'))
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    if let Some((ip_part, prefix_part)) = cleaned.split_once('/') {
        let prefix: u8 = prefix_part.parse().ok()?;
        if let Ok(v4) = ip_part.parse::<std::net::Ipv4Addr>() {
            return (prefix <= 32).then(|| format!("{v4}/{prefix}"));
        }
        if let Ok(v6) = ip_part.parse::<std::net::Ipv6Addr>() {
            return (prefix <= 128).then(|| format!("{v6}/{prefix}"));
        }
        None
    } else if let Ok(v4) = cleaned.parse::<std::net::Ipv4Addr>() {
        Some(format!("{v4}/32"))
    } else if let Ok(v6) = cleaned.parse::<std::net::Ipv6Addr>() {
        Some(format!("{v6}/128"))
    } else {
        None
    }
}

enum ParsedPortSpec {
    Single(u16),
    Range(u16, u16),
}

/// 解析单端口（`443`）或端口区间（`8000-8080` / `8000:8080`），拒绝 0 端口与非法区间。
fn parse_port_spec(raw: &str) -> Option<ParsedPortSpec> {
    let s = raw.trim();
    if let Ok(p) = s.parse::<u16>() {
        return (p > 0).then_some(ParsedPortSpec::Single(p));
    }
    let (a, b) = s.split_once('-').or_else(|| s.split_once(':'))?;
    let start: u16 = a.trim().parse().ok()?;
    let end: u16 = b.trim().parse().ok()?;
    if start > 0 && end >= start {
        Some(ParsedPortSpec::Range(start, end))
    } else {
        None
    }
}

/// 解析一条 Clash 规则行；apply 负责策略名映射（内置 tag 转换 + 多订阅冲突改名）
fn parse_rule_line(
    line: &str,
    apply: &dyn Fn(&str) -> String,
    warnings: &mut Vec<String>,
) -> ParsedLine {
    const NONE: ParsedLine = ParsedLine {
        rule: None,
        final_target: None,
    };
    let trimmed_line = line.trim();
    if trimmed_line.is_empty()
        || trimmed_line.starts_with('#')
        || trimmed_line.starts_with("//")
        || trimmed_line.starts_with(';')
    {
        return NONE;
    }
    let parts: Vec<&str> = trimmed_line.split(',').map(str::trim).collect();
    if parts.is_empty() || parts[0].is_empty() {
        return NONE;
    }

    let kind = parts[0].to_ascii_uppercase();

    // MATCH / FINAL 不产生规则项，只影响 route.final
    if kind == "MATCH" || kind == "FINAL" {
        return ParsedLine {
            rule: None,
            final_target: Some(apply(parts.get(1).copied().unwrap_or("DIRECT"))),
        };
    }

    let Some(payload) = parts.get(1).copied() else {
        warnings.push(format!("规则缺少参数，已跳过：{}", line));
        return NONE;
    };
    let policy = parts.get(2).copied().unwrap_or("DIRECT");
    let outbound = apply(policy);

    let rule = match kind.as_str() {
        "DOMAIN" => normalize_domain_token(payload, false)
            .map(|d| json!({ "domain": [d], "outbound": outbound })),
        "DOMAIN-SUFFIX" => normalize_domain_token(payload, true)
            .map(|d| json!({ "domain_suffix": [d], "outbound": outbound })),
        "DOMAIN-KEYWORD" => {
            let kw = payload.trim().to_ascii_lowercase();
            (!kw.is_empty()).then(|| json!({ "domain_keyword": [kw], "outbound": outbound }))
        }
        "DOMAIN-REGEX" => {
            let pat = payload.trim();
            if pat.is_empty() || regex::Regex::new(pat).is_err() {
                warnings.push(format!("无效 DOMAIN-REGEX 正则，已跳过：{}", line));
                None
            } else {
                Some(json!({ "domain_regex": [pat], "outbound": outbound }))
            }
        }
        "IP-CIDR" | "IP-CIDR6" => match normalize_valid_cidr(payload) {
            Some(cidr) => Some(json!({ "ip_cidr": [cidr], "outbound": outbound })),
            None => {
                warnings.push(format!("无效 CIDR 规则，已跳过：{}", line));
                None
            }
        },
        "GEOIP" => {
            let code = payload.trim().to_ascii_lowercase();
            match code.as_str() {
                "" => None,
                // Clash 的 GEOIP,LAN / GEOIP,PRIVATE 在 sing-box 转为零 DB 开销的 ip_is_private，
                // 全平台（含剥离 geoip.db 的 iOS 扩展）100% 精准命中
                "lan" | "private" => Some(json!({ "ip_is_private": true, "outbound": outbound })),
                _ => Some(json!({ "geoip": code, "outbound": outbound })),
            }
        }
        "GEOSITE" => {
            let tag = payload.trim().to_ascii_lowercase();
            (!tag.is_empty()).then(|| json!({ "geosite": tag, "outbound": outbound }))
        }
        "PROCESS-NAME" => {
            let name = payload.trim();
            (!name.is_empty()).then(|| json!({ "process_name": [name], "outbound": outbound }))
        }
        "PROCESS-PATH" => {
            let p = payload.trim();
            (!p.is_empty()).then(|| json!({ "process_path": [p], "outbound": outbound }))
        }
        "SRC-IP-CIDR" => match normalize_valid_cidr(payload) {
            Some(cidr) => Some(json!({ "source_ip_cidr": [cidr], "outbound": outbound })),
            None => {
                warnings.push(format!("无效源 CIDR 规则，已跳过：{}", line));
                None
            }
        },
        "SRC-PORT" => match parse_port_spec(payload) {
            Some(ParsedPortSpec::Single(p)) => {
                Some(json!({ "source_port": [p], "outbound": outbound }))
            }
            Some(ParsedPortSpec::Range(a, b)) => {
                Some(json!({ "source_port_range": [format!("{a}:{b}")], "outbound": outbound }))
            }
            None => {
                warnings.push(format!("无效源端口规则，已跳过：{}", line));
                None
            }
        },
        "DST-PORT" => match parse_port_spec(payload) {
            Some(ParsedPortSpec::Single(p)) => Some(json!({ "port": [p], "outbound": outbound })),
            Some(ParsedPortSpec::Range(a, b)) => {
                Some(json!({ "port_range": [format!("{a}:{b}")], "outbound": outbound }))
            }
            None => {
                warnings.push(format!("无效目标端口规则，已跳过：{}", line));
                None
            }
        },
        "NETWORK" => match payload.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(json!({ "network": "tcp", "outbound": outbound })),
            "udp" => Some(json!({ "network": "udp", "outbound": outbound })),
            _ => {
                warnings.push(format!("未知传输层协议，已跳过：{}", line));
                None
            }
        },
        // RULE-SET 依赖 rule-providers 元信息，无法从纯 Clash 配置无损转换
        "RULE-SET" => {
            warnings.push(format!(
                "RULE-SET ({}) 需要规则集元信息，已跳过；请改用 GEOSITE 或内核 rule_set",
                payload
            ));
            None
        }
        "AND" | "OR" | "NOT" | "SUB-RULE" => {
            warnings.push(format!("组合规则 {} 暂不支持转换，已跳过", kind));
            None
        }
        other => {
            warnings.push(format!("未知规则类型 {}，已跳过：{}", other, line));
            None
        }
    };

    ParsedLine {
        rule,
        final_target: None,
    }
}

// ---------------- 节点转换 ----------------

/// mihomo 带宽字段（"50" / "50 Mbps"）→ Mbps 数值；取首段数字，
/// 非纯数字头部（如 "5MB/s"）返回 None（sing-box 侧该字段可选）
fn parse_bandwidth(raw: &Option<String>) -> Option<u32> {
    raw.as_deref()
        .and_then(|s| s.trim().split_whitespace().next())
        .and_then(|head| head.parse::<u32>().ok())
}

/// 【APP63 任务1.2】sing-box 1.11.x 原生支持的出站类型白名单。
///
/// 任何不在该集合中的 type（如 `anytls`——1.12+ 才注册）都会让内核在
/// `decode config` 阶段直接 FATAL：`unknown outbound type: xxx`，
/// 整个 VPN 启动崩溃。因此生成配置前必须强制净化 outbounds。
pub(crate) const VALID_SINGBOX_OUTBOUND_TYPES: &[&str] = &[
    "direct",
    "block",
    "dns",
    "socks",
    "http",
    "shadowsocks",
    "vmess",
    "trojan",
    "wireguard",
    "hysteria",
    "vless",
    "shadowtls",
    "tuic",
    "hysteria2",
    "selector",
    "urltest",
];

/// 【APP63 任务1.2】出站类型白名单净化器。
///
/// 1. 剔除 `type` 不在 `VALID_SINGBOX_OUTBOUND_TYPES` 中的非法出站；
/// 2. 同步把被剔除出站的 tag 从 `node_tags` 移除（防止 Proxy /
///    GO-AIM-PROBE 组继续引用悬空节点）；
/// 3. 清洗所有 selector / urltest 的 `outbounds` 引用（过滤后为空则
///    回填 `["direct"]`），并修正 selector 的 `default`。
pub(crate) fn purge_invalid_outbound_types(
    outbounds: &mut Vec<Value>,
    node_tags: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let is_valid = |o: &Value| {
        o["type"]
            .as_str()
            .is_some_and(|t| VALID_SINGBOX_OUTBOUND_TYPES.contains(&t))
    };

    let removed_tags: HashSet<String> = outbounds
        .iter()
        .filter(|o| !is_valid(o))
        .filter_map(|o| o["tag"].as_str().map(String::from))
        .collect();
    let removed_desc: Vec<String> = outbounds
        .iter()
        .filter(|o| !is_valid(o))
        .map(|o| {
            let ty = o["type"].as_str().unwrap_or("?");
            match o["tag"].as_str() {
                Some(tag) if !tag.is_empty() => format!("{tag}({ty})"),
                _ => ty.to_string(),
            }
        })
        .collect();
    if removed_desc.is_empty() {
        return;
    }

    outbounds.retain(is_valid);
    node_tags.retain(|t| !removed_tags.contains(t));

    let valid_tags: HashSet<String> = outbounds
        .iter()
        .filter_map(|o| o["tag"].as_str().map(String::from))
        .collect();
    for ob in outbounds.iter_mut() {
        let ty = ob["type"].as_str().unwrap_or("").to_string();
        if ty != "selector" && ty != "urltest" {
            continue;
        }
        if let Some(list) = ob.get_mut("outbounds").and_then(Value::as_array_mut) {
            list.retain(|v| v.as_str().is_some_and(|t| valid_tags.contains(t)));
            if list.is_empty() {
                list.push(json!("direct"));
            }
        }
        if ty == "selector" {
            let members: Vec<String> = ob
                .get("outbounds")
                .and_then(Value::as_array)
                .map(|l| {
                    l.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let cur = ob.get("default").and_then(Value::as_str).unwrap_or("");
            if cur.is_empty() || !members.iter().any(|m| m == cur) {
                ob["default"] = json!(members.first().map(String::as_str).unwrap_or("direct"));
            }
        }
    }

    warnings.push(format!(
        "已剔除 {} 个内核不支持的出站类型：{}",
        removed_desc.len(),
        removed_desc.join("、")
    ));
}

/// 【APP33 任务2】出站依赖完整性闭环校验器。
///
/// 两遍清洗：
/// 1. 收集顶层 outbounds 中所有真实存在的 tag 集合 existing；
/// 2. 遍历所有 selector / urltest 策略组，只保留 outbounds 中
///    "在 existing 中且非自身且非信息/广告假节点名" 的引用；
///    清洗后为空则回填 real_proxy_tags（兜底 direct）；
///    selector 的 default 失效时回退为首位成员；
///    urltest 移除 default 字段（sing-box 不支持）。
pub(crate) fn sanitize_outbound_dependencies(
    outbounds: &mut Vec<Value>,
    real_proxy_tags: &[String],
) {
    let existing: std::collections::HashSet<String> = outbounds
        .iter()
        .filter_map(|o| o["tag"].as_str().map(|s| s.to_string()))
        .collect();
    let fallback = real_proxy_tags
        .first()
        .cloned()
        .unwrap_or_else(|| "direct".to_string());

    for ob in outbounds.iter_mut() {
        let ty = ob["type"].as_str().unwrap_or("").to_string();
        if ty != "selector" && ty != "urltest" {
            continue;
        }
        let self_tag = ob["tag"].as_str().unwrap_or("").to_string();

        // 清洗 outbounds 数组
        let list = ob.get_mut("outbounds").and_then(Value::as_array_mut);
        if let Some(list) = list {
            list.retain(|v| {
                let t = v.as_str().unwrap_or("");
                !t.is_empty()
                    && t != self_tag
                    && existing.contains(t)
                    && !is_info_or_ad_node_name(t)
            });
            if list.is_empty() {
                if real_proxy_tags.is_empty() {
                    list.push(json!("direct"));
                } else {
                    *list = real_proxy_tags.iter().map(|t| json!(t)).collect();
                }
            }
        }

        // default 字段处理
        if ty == "selector" {
            let list = ob
                .get("outbounds")
                .and_then(Value::as_array)
                .map(|l| {
                    l.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect::<std::collections::HashSet<String>>()
                })
                .unwrap_or_default();
            let cur = ob.get("default").and_then(|d| d.as_str()).unwrap_or("");
            if cur.is_empty() || !list.contains(cur) || is_info_or_ad_node_name(cur) {
                ob["default"] = json!(
                    ob.get("outbounds")
                        .and_then(Value::as_array)
                        .and_then(|l| l.first())
                        .and_then(|v| v.as_str())
                        .unwrap_or(&fallback)
                );
            }
        } else if let Some(obj) = ob.as_object_mut() {
            // urltest 不支持 default 字段
            obj.remove("default");
        }
    }
}

/// 节点转换；返回 (出站, 可选警告)，未知类型返回 None
pub(crate) fn node_to_outbound(node: &ClashNode) -> Option<(Value, Option<String>)> {
    let base = json!({
        "tag": node.name,
        "server": node.server,
        "server_port": node.port,
    });

    let outbound = match node.kind.as_str() {
        "ss" | "shadowsocks" => {
            // 【APP33 任务1.1】SS 加密方式兼容映射：
            // chacha20-poly1305（Clash 常用别名）→ sing-box 标准 chacha20-ietf-poly1305；
            // dummy / 空 → none。绝不在 is_valid 阶段硬性拒绝，防止误杀真实节点。
            let mut cipher = node
                .cipher
                .clone()
                .unwrap_or_default()
                .trim()
                .to_lowercase();
            match cipher.as_str() {
                "" | "dummy" => cipher = "none".into(),
                "chacha20-poly1305" => cipher = "chacha20-ietf-poly1305".into(),
                _ => {}
            }
            let mut o = json!({
                "type": "shadowsocks",
                "method": cipher,
                "password": node.password.clone().unwrap_or_default(),
            });
            merge(&mut o, &base);

            // SS 简单插件映射（obfs）
            if let Some(plugin) = &node.plugin
                && plugin.starts_with("obfs")
            {
                let mode = node
                    .plugin_opts
                    .as_ref()
                    .and_then(|v| v.get("mode"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("http");
                let host = node
                    .plugin_opts
                    .as_ref()
                    .and_then(|v| v.get("host"))
                    .and_then(|v| v.as_str());
                let plugin = json!({
                    "type": "obfs",
                    "mode": mode,
                    "host": host
                });
                o["plugin"] = plugin;
            }
            (o, None)
        }

        "vmess" => {
            let mut o = json!({
                "type": "vmess",
                "uuid": node.uuid.clone().unwrap_or_default(),
                "security": node.cipher.clone().unwrap_or_else(|| "auto".into()),
                "alter_id": node.alter_id.unwrap_or(0),
            });
            merge(&mut o, &base);
            if let Some(tls) = build_tls(node) {
                o["tls"] = tls;
            }
            let note = attach_transport(&mut o, node);
            (o, note)
        }

        "vless" => {
            let mut o = json!({
                "type": "vless",
                "uuid": node.uuid.clone().unwrap_or_default(),
                // 【APP42 任务1.2】xudp：机场面板普遍下发 packet-encoding: xudp，
                // sing-box 默认空值会导致部分 UDP 应用探测失败
                "packet_encoding": node
                    .packet_encoding
                    .clone()
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| "xudp".into()),
            });
            // 【APP42 任务1.2】flow 仅对 TCP 生效：ws/grpc/h2 节点携带
            // xtls-rprx-vision 会被内核拒绝（tls: invalid flow）
            let network = node.network.as_deref().unwrap_or("tcp");
            if (network == "tcp" || network.is_empty())
                && let Some(flow) = &node.flow
                && !flow.is_empty()
            {
                o["flow"] = json!(flow);
            }
            merge(&mut o, &base);
            if let Some(tls) = build_tls(node) {
                o["tls"] = tls;
            }
            let note = attach_transport(&mut o, node);
            (o, note)
        }

        "trojan" => {
            let mut o = json!({
                "type": "trojan",
                "password": node.password.clone().unwrap_or_default(),
            });
            merge(&mut o, &base);
            // 【APP64 任务2.1】Trojan 默认 TLS；但如果上游（URI / YAML）显式
            // 写了 tls=false（trojan://...&security=none 或 Clash tls: false），
            // 则严禁注入 TLS 块——否则会让 sing-box 按 TLS 握手纯 TCP 节点，
            // 表现为「测速正常但下载为 0」
            let tls_enabled = !matches!(node.tls, Some(false));
            if tls_enabled {
                o["tls"] = tls_block(node);
            }
            let note = attach_transport(&mut o, node);
            (o, note)
        }

        // 【APP63 任务1.2】AnyTLS 兼容桥接：sing-box 1.11.x 出站注册表中
        // **没有** "anytls" 类型（1.12+ 才原生支持，且 1.12 废除旧
        // dns-out/block 结构），直接输出会触发
        // `decode config: outbounds[n]: unknown outbound type: anytls`
        // 整个内核启动崩溃。AnyTLS 与 Trojan 同为「TLS 承载 + 密码鉴权」，
        // 此处映射为 trojan 出站并保留 SNI / ALPN / uTLS 指纹，
        // 确保含 anytls 节点的订阅 100% 可启动。
        "anytls" => {
            let password = node.password.clone().unwrap_or_default();
            if password.is_empty() {
                return Some((
                    Value::Null,
                    Some(format!("节点「{}」anytls 缺少 password，已跳过", node.name)),
                ));
            }
            let mut o = json!({
                "type": "trojan",
                "password": password,
            });
            merge(&mut o, &base);
            o["tls"] = tls_block(node);
            let note = attach_transport(&mut o, node);
            (o, note)
        }

        "tuic" => {
            let mut o = json!({
                "type": "tuic",
                "uuid": node.uuid.clone().unwrap_or_default(),
                "password": node.password.clone().unwrap_or_default(),
                "congestion_control": node.congestion_control.clone().unwrap_or_else(|| "bbr".into()),
            });
            merge(&mut o, &base);
            o["tls"] = tls_block(node);
            (o, None)
        }

        "hysteria2" | "hy2" => {
            let mut o = json!({
                "type": "hysteria2",
                "password": node.password.clone().unwrap_or_default(),
            });
            merge(&mut o, &base);
            o["tls"] = tls_block(node);
            // salamander 混淆：Clash obfs / obfs-password → sing-box obfs 块
            if let Some(kind) = &node.obfs
                && !kind.is_empty()
            {
                let mut block = json!({ "type": kind });
                if let Some(password) = &node.obfs_password
                    && !password.is_empty()
                {
                    block["password"] = json!(password);
                }
                o["obfs"] = block;
            }
            (o, None)
        }

        "hysteria" => {
            // Hysteria v1（QUIC）：mihomo 认证字段拼写不一
            // （auth-str / auth_str / auth_str2 / password），依次回退
            let auth_str = node
                .auth_str
                .clone()
                .or_else(|| node.password.clone())
                .unwrap_or_default();
            if auth_str.is_empty() {
                return Some((
                    Value::Null,
                    Some(format!(
                        "节点「{}」hysteria 缺少 auth-str/password 鉴权字段，已跳过",
                        node.name
                    )),
                ));
            }
            let mut o = json!({
                "type": "hysteria",
                "auth_str": auth_str,
            });
            // 带宽提示仅接受纯数字 Mbps（"50 Mbps" 取头部数字，单位串忽略）
            if let Some(bw) = parse_bandwidth(&node.up) {
                o["up_mbps"] = json!(bw);
            }
            if let Some(bw) = parse_bandwidth(&node.down) {
                o["down_mbps"] = json!(bw);
            }
            merge(&mut o, &base);
            o["tls"] = tls_block(node);
            (o, None)
        }

        "wireguard" => {
            // mihomo 裸 IP（10.0.0.2）→ sing-box local_address 需带前缀长度
            let mut local_address: Vec<String> = Vec::new();
            for raw in [node.ip.as_deref(), node.ipv6.as_deref()]
                .into_iter()
                .flatten()
            {
                for part in raw.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    if part.contains('/') {
                        local_address.push(part.to_string());
                    } else if let Ok(v4) = part.parse::<std::net::Ipv4Addr>() {
                        local_address.push(format!("{v4}/32"));
                    } else if let Ok(v6) = part.parse::<std::net::Ipv6Addr>() {
                        local_address.push(format!("{v6}/128"));
                    }
                }
            }

            // APP-6 任务2：密钥强制二次规范化——非法密钥（未解码 %3D / 引号 /
            // URL-safe / 长度不对 / 全 0）不得写入配置，防止内核
            // decode pre shared key 失败导致整个 VPN 启动崩溃
            let private_key = node
                .private_key
                .as_deref()
                .and_then(crate::core::go_lan::normalize_wg_key);
            let peer_public_key = node
                .public_key
                .as_deref()
                .and_then(crate::core::go_lan::normalize_wg_key);
            let (Some(private_key), Some(peer_public_key)) = (private_key, peer_public_key) else {
                return None;
            };

            let mut o = json!({
                "type": "wireguard",
                "private_key": private_key,
                "peer_public_key": peer_public_key,
                "local_address": local_address,
            });
            // 仅当 PSK 通过 32 字节校验才写入；空串/未解码 %3D/损坏值一律不写
            if let Some(psk) = &node.preshared_key
                && let Some(valid) = crate::core::go_lan::normalize_wg_key(psk)
            {
                o["pre_shared_key"] = json!(valid);
            }
            if let Some(mtu) = node.mtu {
                o["mtu"] = json!(mtu);
            }
            if let Some(reserved) = &node.reserved
                && reserved.len() == 3
            {
                o["reserved"] = json!(reserved);
            }
            merge(&mut o, &base);
            (o, None)
        }

        // Clash socks5 节点 → sing-box socks 出站（version 默认 5）
        "socks5" | "socks" => {
            let mut o = json!({ "type": "socks", "version": "5" });
            if let Some(u) = &node.username {
                o["username"] = json!(u);
            }
            if let Some(p) = &node.password {
                o["password"] = json!(p);
            }
            merge(&mut o, &base);
            (o, None)
        }

        // Clash http/https 节点 → sing-box http 出站（https 显式带 TLS）
        "http" | "https" => {
            let mut o = json!({ "type": "http" });
            if let Some(u) = &node.username {
                o["username"] = json!(u);
            }
            if let Some(p) = &node.password {
                o["password"] = json!(p);
            }
            merge(&mut o, &base);
            if node.kind == "https" || node.tls.unwrap_or(false) {
                o["tls"] = tls_block(node);
            }
            (o, None)
        }

        _ => return None,
    };

    // 移除值为 null 的可选字段，保持输出干净
    let (mut value, note) = outbound;
    strip_nulls(&mut value);
    Some((value, note))
}

/// 给出站附加传输层；返回可选警告（如 h2 不支持）
fn attach_transport(outbound: &mut Value, node: &ClashNode) -> Option<String> {
    let (transport, warning) = build_transport(node);
    if let Some(transport) = transport {
        outbound["transport"] = transport;
    }
    warning
}

fn build_tls(node: &ClashNode) -> Option<Value> {
    if !node.tls.unwrap_or(false) {
        return None;
    }
    Some(tls_block(node))
}

/// 节点 SNI 解析顺序：sni → servername → ws Host 头 → server（跳过 IPv4 字面量）。
/// 【APP46 任务1.1】预解析把 node.server 替换为公网 IPv4 后，绝不能让 IPv4
/// 回退塞进 tls.server_name（会导致证书 CN 校验失败）。回退链末尾加 IPv4 过滤，
/// 让 sing-box 在机场未显式配 sni 时自行用域名做 SNI（或不写 server_name）。
fn node_sni(node: &ClashNode) -> String {
    for cand in [&node.sni, &node.servername] {
        if let Some(s) = cand
            && !s.is_empty()
            && s.parse::<std::net::IpAddr>().is_err()
        {
            return s.clone();
        }
    }
    if let Some(host) = node
        .ws_opts
        .as_ref()
        .and_then(|w| w.headers.as_ref())
        .and_then(|h| h.get("Host").or_else(|| h.get("host")))
        && !host.is_empty()
        && host.parse::<std::net::IpAddr>().is_err()
    {
        return host.clone();
    }
    // server 只有在仍是域名（非 IPv4 字面量）时才用作 SNI 回退
    if node.server.parse::<std::net::IpAddr>().is_err() {
        return node.server.clone();
    }
    String::new()
}

/// 完整 TLS 块：SNI / insecure / alpn / uTLS 指纹（trojan/hy2 等强制 TLS 的节点也用）
fn tls_block(node: &ClashNode) -> Value {
    let server_name = node_sni(node);
    let reality_pk = node
        .reality_opts
        .as_ref()
        .and_then(|r| r.public_key.as_deref())
        .filter(|pk| !pk.is_empty());
    // 【APP64 任务2.1】智能 insecure 防断流保护：
    // 当订阅没写 allowInsecure=1 / skip-cert-verify=true，但
    //   - 节点 SNI 非空（伪装域名）
    //   - server 是域名（不是 IPv4 字面量）
    //   - sni 与 server 的根域名不同（典型中转伪装 SNI）
    //   - 且不是 Reality 节点（Reality 严格证书校验，严禁开 insecure）
    // 时，自动补 insecure=true，防止服务端自签证书与伪装 SNI 域名不匹配
    // 导致 TLS 握手失败（表现为测速正常但下载为 0）。
    let insecure = if node.skip_cert_verify.unwrap_or(false) {
        true
    } else if reality_pk.is_some() {
        false // Reality 严格校验
    } else {
        sni_is_proxy_mask(&server_name, &node.server)
    };
    let mut tls = json!({
        "enabled": true,
        "server_name": server_name,
        "insecure": insecure,
    });
    // 仅当 node.alpn 显式非空时才写入；**严禁**给空 alpn 默认补
    // ["h2", "http/1.1"]——会让中转服务器因协商 h2 而拒绝 TCP 帧（下载为 0）
    if let Some(alpn) = &node.alpn
        && !alpn.is_empty()
    {
        tls["alpn"] = json!(alpn);
    }
    // 【APP42 / APP64 / APP65 任务2.2】uTLS 指纹（对标 Karing）：
    //   - 显式 client-fingerprint → 直接写入；
    //   - vless flow=xtls-rprx-vision → 必须补 chrome：Xray 服务端的 Vision
    //     强制要求现代浏览器 TLS 1.3 指纹，Go 原生指纹会被判定异常并直接
    //     断开下行（实测表现为「测速正常、下载恒为 0」）；
    //   - trojan / anytls → 默认补 chrome（TLS 承载 + 密码鉴权，服务端普遍
    //     按浏览器指纹做流量特征匹配）；
    //   - Reality 缺指纹 → 补 chrome（Reality 必须带 uTLS，否则握手失败）。
    let vision_flow = node
        .flow
        .as_deref()
        .is_some_and(|f| f.contains("xtls-rprx-vision"));
    let mut fingerprint = node.client_fingerprint.clone().filter(|f| !f.is_empty());
    if fingerprint.is_none()
        && (reality_pk.is_some()
            || vision_flow
            || matches!(node.kind.as_str(), "trojan" | "anytls"))
    {
        fingerprint = Some("chrome".into());
    }
    if let Some(fp) = &fingerprint {
        tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
    }
    // Reality：sing-box 字段为 public_key / short_id；缺 public-key 不启用
    if let Some(pk) = reality_pk {
        let mut r = json!({ "enabled": true, "public_key": pk });
        if let Some(sid) = node
            .reality_opts
            .as_ref()
            .and_then(|x| x.short_id.as_deref())
            && !sid.is_empty()
        {
            r["short_id"] = json!(sid);
        }
        tls["reality"] = r;
    }
    tls
}

/// 【APP64 任务2.1】判断 sni 是否为中转伪装域名（与 server 根域名不同）。
/// server=hk1.the-best-airport.com, sni=baidu.com → true（自动补 insecure）；
/// server=hk1.example.com, sni=hk1.example.com → false（同根，正常证书）；
/// server=1.2.3.4（IPv4 字面量）→ false（无根域名可比对）。
fn sni_is_proxy_mask(sni: &str, server: &str) -> bool {
    if sni.is_empty() || server.is_empty() {
        return false;
    }
    // server 是 IPv4 字面量 → 无域名根可比对
    if server.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    // 同 server 完全相同 → 非伪装
    if sni.eq_ignore_ascii_case(server) {
        return false;
    }
    // 取各自最后两段作为"根域名"：hk1.the-best-airport.com → the-best-airport.com
    let root = |d: &str| -> String {
        let mut parts: Vec<&str> = d.rsplit('.').collect();
        parts.reverse();
        if parts.len() >= 2 {
            format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
        } else {
            d.to_string()
        }
    };
    root(sni).to_ascii_lowercase() != root(server).to_ascii_lowercase()
}

/// 传输层转换；返回 (传输块, 可选警告)。
/// 支持 ws/grpc/http；h2 sing-box 无对应传输，返回警告且不附加传输。
fn build_transport(node: &ClashNode) -> (Option<Value>, Option<String>) {
    match node.network.as_deref() {
        Some("ws") => {
            let mut transport = json!({
                "type": "ws",
                "path": node.ws_opts.as_ref().and_then(|w| w.path.clone()).unwrap_or_else(|| "/".into())
            });
            if let Some(headers) = node.ws_opts.as_ref().and_then(|w| w.headers.clone()) {
                transport["headers"] = json!(headers);
            }
            // 【APP42 任务1.2】WS 0-RTT 早数据直通
            if let Some(ws) = &node.ws_opts {
                if let Some(med) = ws.max_early_data
                    && med > 0
                {
                    transport["max_early_data"] = json!(med);
                }
                if let Some(name) = ws.early_data_header_name.as_deref()
                    && !name.is_empty()
                {
                    transport["early_data_header_name"] = json!(name);
                }
            }
            (Some(transport), None)
        }
        Some("grpc") => (
            Some(json!({
                "type": "grpc",
                "service_name": node.grpc_opts.as_ref().and_then(|g| g.service_name.clone()).unwrap_or_default()
            })),
            None,
        ),
        Some("http") => {
            let mut transport = json!({ "type": "http" });
            if let Some(opts) = &node.http_opts {
                if let Some(paths) = &opts.path
                    && let Some(first) = paths.first()
                {
                    transport["path"] = json!(first);
                }
                if let Some(method) = &opts.method
                    && !method.is_empty()
                {
                    transport["method"] = json!(method);
                }
                if let Some(headers) = &opts.headers {
                    // Host 头 → sing-box http transport 的 host 列表
                    if let Some(host) = headers.get("Host").or_else(|| headers.get("host")) {
                        transport["host"] = json!(host);
                    }
                    // 其余头原样保留（值为字符串列表，与 sing-box 契约一致）
                    let rest: BTreeMap<&String, &Vec<String>> = headers
                        .iter()
                        .filter(|(k, _)| k.to_ascii_lowercase() != "host")
                        .collect();
                    if !rest.is_empty() {
                        transport["headers"] = json!(rest);
                    }
                }
            }
            (Some(transport), None)
        }
        Some("h2") => (
            None,
            Some(
                "节点使用 HTTP/2 (h2) 传输，内核无对应传输类型，已移除传输（节点可能不可达）"
                    .into(),
            ),
        ),
        _ => (None, None),
    }
}

// ---------------- 策略组转换 ----------------

fn group_to_outbound(
    group: &ClashGroup,
    members: &[String],
    warnings: &mut Vec<String>,
    rename: &HashMap<String, String>,
) -> Value {
    // 成员引用同步应用冲突重命名（多订阅合并时指向本订阅的改名节点/组）
    let refs: Vec<Value> = members
        .iter()
        .map(|r| {
            let mapped = map_ref(r);
            let mapped = rename.get(&mapped).cloned().unwrap_or(mapped);
            json!(mapped)
        })
        .collect();
    let interval = format!("{}s", group.interval.unwrap_or(300));
    let test_url = group.url.clone().unwrap_or_else(|| DEFAULT_TEST_URL.into());

    match group.kind.as_str() {
        "select" | "Selector" => {
            // default 必须指向首个真实节点：部分订阅把 DIRECT 放在首位，
            // 直接取 refs.first() 会让默认出站直连（实测 build 156 全局
            // 模式下自动测速选中 direct）。direct/block 统一挪到队尾，
            // default 取首个非 direct/block 成员（build 157 用户方案）
            let mut ordered: Vec<Value> = Vec::with_capacity(refs.len());
            let mut tail: Vec<Value> = Vec::new();
            for r in refs {
                if matches!(r.as_str(), Some("direct") | Some("block")) {
                    tail.push(r);
                } else {
                    ordered.push(r);
                }
            }
            ordered.extend(tail);
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), json!("selector"));
            obj.insert("tag".into(), json!(group.name));
            obj.insert("outbounds".into(), Value::Array(ordered.clone()));
            if let Some(default) = ordered
                .iter()
                .find(|r| !matches!(r.as_str(), Some("direct") | Some("block")))
            {
                obj.insert("default".into(), default.clone());
            }
            Value::Object(obj)
        }
        "url-test" | "URLTest" => json!({
            "type": "urltest",
            "tag": group.name,
            "outbounds": refs,
            "url": test_url,
            "interval": interval,
            "tolerance": 50
        }),
        "fallback" | "Fallback" => {
            // sing-box 无 fallback 类型，降级为 urltest（高容忍度近似故障转移）
            warnings.push(format!(
                "策略组 '{}' 类型为 Fallback，内核无对应类型，已降级为 urltest",
                group.name
            ));
            json!({
                "type": "urltest",
                "tag": group.name,
                "outbounds": refs,
                "url": test_url,
                "interval": interval,
                "tolerance": 0
            })
        }
        // sing-box 的 loadbalance 出站 1.12 才引入，当前内核 1.11 不支持，
        // 降级为 urltest（自动选延迟最低节点，行为最接近）
        "load-balance" | "LoadBalance" => {
            warnings.push(format!(
                "策略组 '{}' 为 load-balance，内核 1.11 不支持，已降级为 url-test",
                group.name
            ));
            json!({
                "type": "urltest",
                "tag": group.name,
                "outbounds": refs,
                "url": test_url,
                "interval": interval,
                "tolerance": 50
            })
        }
        other => {
            warnings.push(format!(
                "策略组 '{}' 类型 {} 未知，降级为 selector",
                group.name, other
            ));
            json!({
                "type": "selector",
                "tag": group.name,
                "outbounds": refs
            })
        }
    }
}

// ---------------- 小工具 ----------------

/// Clash 策略引用 → sing-box 内置 tag
fn map_ref(reference: &str) -> String {
    match reference {
        "DIRECT" => "direct".into(),
        "REJECT" | "REJECT-DROP" => "block".into(),
        other => other.into(),
    }
}

/// 将 src 的字段并入 dst（已存在的键会被覆盖）
fn merge(dst: &mut Value, src: &Value) {
    if let (Some(dst_obj), Some(src_obj)) = (dst.as_object_mut(), src.as_object()) {
        for (k, v) in src_obj {
            dst_obj.insert(k.clone(), v.clone());
        }
    }
}

/// 递归移除 null 字段
fn strip_nulls(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let null_keys: Vec<String> = map
                .iter()
                .filter(|(_, v)| v.is_null())
                .map(|(k, _)| k.clone())
                .collect();
            for key in null_keys {
                map.remove(&key);
            }
            for v in map.values_mut() {
                strip_nulls(v);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                strip_nulls(v);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 【APP15 任务3.1】尾部被截断的订阅 YAML 必须能自愈解析出可用节点，
    /// 绝不能整份拒绝（用户场景：12s 超时读一半导致第 438 行截断）。
    #[test]
    fn truncated_subscription_yaml_self_heals() {
        let full = r#"
proxies:
  - {name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}
  - {name: HK2, type: ss, server: 5.6.7.8, port: 8388, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [HK1, HK2]}
rules:
  - MATCH,节点选择
"#;
        // 策略 A：在 `proxy-groups:` 处截断 → 回退丢弃尾部残余
        let cut_a = full
            .split("proxy-groups:")
            .next()
            .unwrap_or_default()
            .to_string();
        let p = parse_clash_profile_resilient(&cut_a).expect("策略A 应自愈");
        assert_eq!(p.proxies.len(), 2, "截断后仍应保留 2 个节点");

        // 策略 B：最后一行被截成半截 flow mapping 且无合法尾部断点可回退
        let broken = format!(
            "proxies:\n  - {{name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}}\n  - {{name: HK2, type: ss, server: 5.6.7.8, port: 8388, cipher: aes-256"
        );
        let p = parse_clash_profile_resilient(&broken).expect("策略B 应自愈");
        assert!(!p.proxies.is_empty(), "至少应恢复 1 个完整节点");
        assert_eq!(p.proxies[0].name, "HK1");

        // 正常订阅零开销走完整解析
        assert_eq!(
            parse_clash_profile_resilient(full).unwrap().proxies.len(),
            2
        );
    }

    /// 回归（协议补全）：hysteria v1 认证字段 auth-str / auth_str / auth_str2
    /// 与 password 依次回退；全部缺失时节点被跳过并给出原因
    #[test]
    fn hysteria_v1_auth_str_fallbacks() {
        let yaml = |extra: &str| {
            format!(
                r#"
proxies:
  - {{name: HY1, type: hysteria, server: 1.2.3.4, port: 443, {extra}}}
  - {{name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}}
proxy-groups:
  - {{name: 节点选择, type: select, proxies: [HY1, HK1]}}
rules:
  - MATCH,节点选择
"#
            )
        };
        for extra in [
            "auth-str: myauth",
            "auth_str: myauth",
            "auth_str2: myauth",
            "password: myauth",
        ] {
            let built = build(
                &[("https://sub.example".into(), "订阅1".into(), yaml(extra))],
                &[],
                RunMode::SystemProxy,
                &UserSettings::default(),
                &std::env::temp_dir().join("prism-cb-test-hy1"),
                &std::env::temp_dir().join("prism-cb-test-hy1/kernel"),
                "127.0.0.1:9090",
                "secret",
                &crate::core::go_lan::GoLanSettings::default(),
                &crate::core::go_cus::GoCusSettings::default(),
            )
            .unwrap_or_else(|e| panic!("{extra}: {e}"));
            let hy = built.config["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["type"] == "hysteria")
                .unwrap_or_else(|| panic!("{extra}: hysteria outbound missing"));
            assert_eq!(hy["auth_str"].as_str(), Some("myauth"), "{extra}");
        }

        // 全缺鉴权字段：节点被跳过（不出站）且原因写入 warnings
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), yaml(""))],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-hy1"),
            &std::env::temp_dir().join("prism-cb-test-hy1/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        assert!(
            built.config["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .all(|o| o["type"] != "hysteria")
        );
        // 【APP32 任务1.1】缺凭证节点如今在上游被 is_valid_usable_proxy_node
        // 直接过滤（"非正常节点"警告）；旧路径的"缺少 auth-str/password"
        // 警告同样视为合法剔除原因。
        assert!(
            built
                .warnings
                .iter()
                .any(|w| w.contains("缺少 auth-str/password") || w.contains("非正常节点"))
        );
    }

    /// 回归（内置分流规则）：域名类内置规则在自定义之后、订阅规则之前；
    /// IP 类（geoip）内置规则必须在订阅规则之后——被墙域名的 DNS 污染
    /// 会返回中国/私有 IP，geoip 规则若在订阅 MATCH 之前会强制解析并
    /// 把应走节点的流量改道直连（「选了节点却上不了网」的根因）。
    /// clash_mode 热切换规则保持置顶。
    #[test]
    fn builtin_rules_placed_between_custom_and_subscription() {
        let clash = r#"
proxies:
  - {name: HK-01, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [HK-01]}
rules:
  - DOMAIN-SUFFIX,sub.example.cc,节点选择
  - MATCH,节点选择
"#;
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &["DOMAIN-SUFFIX,example.org,block".into()],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-builtin"),
            &std::env::temp_dir().join("prism-cb-test-builtin/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");

        let rules = built.config["route"]["rules"].as_array().unwrap();
        let sig = |r: &Value| -> Option<String> {
            if let Some(mode) = r.get("clash_mode").and_then(|v| v.as_str()) {
                return Some(format!("clash_mode-{mode}"));
            }
            if let Some(a) = r.get("domain_suffix").and_then(|v| v.as_array()) {
                if a.iter().any(|x| x.as_str() == Some("example.org")) {
                    return Some("custom".into());
                }
                if a.iter().any(|x| x.as_str() == Some("sub.example.cc")) {
                    return Some("subrule".into());
                }
            }
            match r.get("geosite").and_then(|v| v.as_str()) {
                Some("category-ads-all") => return Some("builtin-ads".into()),
                Some("private") => return Some("builtin-geosite-private".into()),
                Some("cn") => return Some("builtin-cn".into()),
                _ => {}
            }
            match r.get("geoip").and_then(|v| v.as_str()) {
                Some("private") => return Some("builtin-geoip-private".into()),
                Some("cn") => return Some("builtin-geoip-cn".into()),
                _ => {}
            }
            None
        };
        let sigs: Vec<String> = rules.iter().filter_map(sig).collect();
        let find = |k: &str| {
            sigs.iter()
                .position(|s| s == k)
                .unwrap_or_else(|| panic!("{k} missing: {sigs:?}"))
        };
        let (custom, ads, gpriv, cn) = (
            find("custom"),
            find("builtin-ads"),
            find("builtin-geosite-private"),
            find("builtin-cn"),
        );
        let (subrule, ippriv, ipcn) = (
            find("subrule"),
            find("builtin-geoip-private"),
            find("builtin-geoip-cn"),
        );
        // 【铁律 1.5】黄金顺序：DNS 旁路 / go-lan / DNS 劫持 / 私网直连
        // → clash_mode: direct → 用户自定义规则 → clash_mode: global
        // → 订阅规则 → 域名类内置（广告/私网/cn）→ geoip 兜底
        let direct_mode = find("clash_mode-direct");
        let global_mode = find("clash_mode-global");
        assert!(
            direct_mode < custom,
            "clash_mode: direct 必须早于自定义规则: {sigs:?}"
        );
        assert!(
            custom < global_mode,
            "自定义规则必须先于 clash_mode: global: {sigs:?}"
        );
        assert!(
            global_mode < subrule,
            "clash_mode: global 必须早于机场订阅规则，防止订阅 DIRECT 规则绕过全局模式: {sigs:?}"
        );
        assert!(
            subrule < ads && ads < gpriv && gpriv < cn,
            "域名类内置规则必须在订阅与全局规则之后: {sigs:?}"
        );
        // IP 类内置规则：全局与大陆直连之后（污染改道回归）
        assert!(
            cn < ippriv && ippriv < ipcn,
            "geoip 规则必须在全局与订阅规则之后: {sigs:?}"
        );
        // 【APP47 任务3.3】规则模式下 route.final 恒为 Prism 标准主选择器 Proxy
        // （即使订阅 MATCH 指向第三方组「节点选择」，也已被归一化为 Proxy）
        assert_eq!(built.config["route"]["final"].as_str(), Some("Proxy"));
    }

    /// 回归（DNS 污染改道）：订阅 MATCH 目标的出站链路里不得出现
    /// 前置 geoip 规则——gstatic/youtube 等被墙域名经国内 DNS 解析会返回
    /// 中国 IP（实测 gstatic → 113.108.239.226 广州电信），任何位于
    /// MATCH 之前的 geoip cn/private 都会把这些流量改道直连。
    #[test]
    fn polluted_domains_reach_subscription_final_not_geoip() {
        let clash = r#"
proxies:
  - {name: HK-01, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [HK-01]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-builtin"),
            &std::env::temp_dir().join("prism-cb-test-builtin/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        let rules = built.config["route"]["rules"].as_array().unwrap();
        // 规则序列中最后一条非 clash_mode 规则之后的 geoip 规则才合法：
        // 即不允许任何 geoip 规则出现在「最终 MATCH 等价物」（route.final）
        // 之前且拦截了域名为目标的流量——等价判定：geoip 规则之前不允许
        // 存在会把域名流量导向 direct 的规则（geoip 本身）。这里直接验证
        // geoip 规则位于规则列表尾部（其后仅有可能的 empty/最终兜底）。
        let geoip_positions: Vec<usize> = rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.get("geoip").is_some())
            .map(|(i, _)| i)
            .collect();
        if let (Some(first), Some(last)) = (geoip_positions.first(), geoip_positions.last()) {
            // geoip 规则之后不得再有域名规则（订阅 MATCH 不产生规则，
            // 但订阅域名规则必须全部位于 geoip 之前）
            for (i, r) in rules.iter().enumerate().skip(*last + 1) {
                assert!(
                    r.get("geoip").is_some() || r.get("geosite").is_none(),
                    "geoip 之后出现域名规则会重新引入污染改道: idx={i} rule={r}"
                );
            }
            assert!(*first > 0, "sanity");
        }
    }

    /// 回归：预解析曾把全部标签写入 known_tags（发射判重集），
    /// 导致 emit_node 判定所有节点/组「标签重复」而全部跳过 → 0 节点。
    /// 修复后改名追踪走独立的 seen_tags，正常订阅必须发射出节点与组。
    #[test]
    fn multi_sub_emits_all_nodes_not_deduped() {
        let clash = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: US-01
    type: trojan
    server: 5.6.7.8
    port: 443
    password: pw2
proxy-groups:
  - name: 节点选择
    type: select
    proxies: [HK-01, US-01]
rules:
  - MATCH,节点选择
"#;
        let settings = UserSettings::default();
        let data_dir = std::env::temp_dir().join("prism-cb-test-dedupe");
        let work_dir = data_dir.join("kernel");
        std::fs::create_dir_all(&work_dir).unwrap();
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &[],
            crate::core::state::RunMode::SystemProxy,
            &settings,
            &data_dir,
            &work_dir,
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed with real nodes");
        let tags: Vec<&str> = built.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        assert!(
            tags.contains(&"HK-01"),
            "node HK-01 must be emitted, got {tags:?}"
        );
        assert!(
            tags.contains(&"US-01"),
            "node US-01 must be emitted, got {tags:?}"
        );
        assert!(
            tags.contains(&"节点选择"),
            "group must be emitted, got {tags:?}"
        );
    }

    /// 回归（51 节点只见 10 个）：策略组只引用一个节点时，
    /// 其余「游离节点」必须被追加到主选择组，全部可见/可选。
    #[test]
    fn uncovered_nodes_are_attached_to_main_selector() {
        let clash = r#"
proxies:
  - {name: IN-01, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}
  - {name: IN-02, type: trojan, server: 5.6.7.8, port: 443, password: pw2}
  - {name: IN-03, type: vless, server: node-1.sub.example.cc, port: 443, uuid: 11111111-2222-3333-4444-555555555555}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [IN-01]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-uncovered"),
            &std::env::temp_dir().join("prism-cb-test-uncovered/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");

        let selector = built.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"].as_str() == Some("节点选择"))
            .expect("main selector must exist");
        let members: Vec<&str> = selector["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            members.contains(&"IN-01"),
            "original member kept: {members:?}"
        );
        assert!(
            members.contains(&"IN-02"),
            "uncovered node attached: {members:?}"
        );
        assert!(
            members.contains(&"IN-03"),
            "uncovered node attached: {members:?}"
        );
    }

    /// 回归（测速全部超时）：服务器为域名的节点必须出现在 DNS outbound 规则中
    /// 且指向 dns-local；dns-remote 必须是国内可达的 DoH（不再是 1.1.1.1）。
    /// 【APP50 任务2】节点域名经主进程 DoH 预解析成功后 server 会被替换为
    /// IPv4（内核无需再解析）——测试使用永不解析的 .invalid TLD（RFC 2606）
    /// 保证域名保留，从而确定性地校验 dns-local 兜底规则。
    #[test]
    fn node_server_domains_resolve_via_dns_local() {
        let clash = r#"
proxies:
  - {name: IP-NODE, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}
  - {name: DOM-NODE, type: vless, server: dom-node.nonexistent.invalid, port: 443, uuid: 11111111-2222-3333-4444-555555555555}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [IP-NODE, DOM-NODE]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-dns"),
            &std::env::temp_dir().join("prism-cb-test-dns/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");

        let dns = &built.config["dns"];
        let remote = dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"].as_str() == Some("dns-remote"))
            .unwrap();
        assert_eq!(
            remote["address"].as_str(),
            Some("https://8.8.8.8/dns-query"),
            "dns-remote 锁定 Cloudflare Worker 兼容的 Google DoH 443"
        );
        assert_eq!(
            remote["address_resolver"].as_str(),
            Some("dns-direct"),
            "dns-remote 必须用 dns-direct 引导解析，杜绝自回环"
        );

        let outbound_rule = dns["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["outbound"].is_array())
            .expect("outbound DNS rule must exist");
        let tags: Vec<&str> = outbound_rule["outbound"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            tags.contains(&"DOM-NODE"),
            "domain-server node routed to dns-local: {tags:?}"
        );
        assert!(
            !tags.contains(&"IP-NODE"),
            "IP node must not be listed: {tags:?}"
        );
        assert_eq!(outbound_rule["server"].as_str(), Some("dns-local"));
    }

    /// 真实订阅端到端校验（默认跳过；设 PRISM_REAL_PROFILE=<profile.yaml> 时执行）。
    /// 保证：①每个节点出站都至少被一个策略组引用（节点页不会再"消失"）；
    /// ②每个服务器为域名的节点都在 DNS outbound 规则中（解析不再依赖境外可达性）。
    #[test]
    fn real_subscription_every_node_covered() {
        let Ok(profile_path) = std::env::var("PRISM_REAL_PROFILE") else {
            eprintln!("skipped: set PRISM_REAL_PROFILE to run");
            return;
        };
        let text = std::fs::read_to_string(&profile_path).expect("read real profile");
        let dir = std::env::temp_dir().join("prism-cb-real");
        std::fs::create_dir_all(dir.join("kernel")).unwrap();
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), text)],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &dir,
            &dir.join("kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("real profile must build");

        // 落盘以便用 sing-box check 做运行期 schema 校验
        std::fs::write(
            dir.join("config.json"),
            serde_json::to_vec_pretty(&built.config).unwrap(),
        )
        .unwrap();

        const NODE_TYPES: [&str; 7] = [
            "shadowsocks",
            "vmess",
            "vless",
            "trojan",
            "tuic",
            "hysteria",
            "hysteria2",
        ];
        let outbounds = built.config["outbounds"].as_array().unwrap();
        let node_tags: Vec<&str> = outbounds
            .iter()
            .filter(|o| {
                o.get("type")
                    .and_then(|t| t.as_str())
                    .is_some_and(|t| NODE_TYPES.contains(&t))
            })
            .filter_map(|o| o["tag"].as_str())
            .collect();

        let mut referenced = std::collections::HashSet::new();
        for o in outbounds {
            if let Some(list) = o.get("outbounds").and_then(|l| l.as_array()) {
                for item in list {
                    if let Some(t) = item.as_str() {
                        referenced.insert(t);
                    }
                }
            }
        }
        let unreferenced: Vec<&&str> = node_tags
            .iter()
            .filter(|t| !referenced.contains(**t))
            .collect();
        assert!(
            unreferenced.is_empty(),
            "nodes still invisible: {unreferenced:?}"
        );

        let is_ip = |s: &str| {
            s.parse::<std::net::Ipv4Addr>().is_ok() || s.parse::<std::net::Ipv6Addr>().is_ok()
        };
        let domain_nodes: Vec<&str> = node_tags
            .iter()
            .copied()
            .filter(|t| {
                let o = outbounds
                    .iter()
                    .find(|x| x["tag"].as_str() == Some(*t))
                    .unwrap();
                o.get("server")
                    .and_then(|s| s.as_str())
                    .is_some_and(|s| !is_ip(s))
            })
            .collect();

        let dns_rule_tags: std::collections::HashSet<&str> = built.config["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r.get("outbound").is_some())
            .flat_map(|r| {
                r["outbound"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|v| v.as_str())
            })
            .collect();
        let missing_dns: Vec<&str> = domain_nodes
            .iter()
            .copied()
            .filter(|t| !dns_rule_tags.contains(t))
            .collect();
        assert!(
            missing_dns.is_empty(),
            "domain nodes missing DNS rule: {missing_dns:?}"
        );
        eprintln!(
            "OK: {} nodes all referenced, {} domain-server nodes covered by dns-local rule",
            node_tags.len(),
            domain_nodes.len()
        );
    }

    /// 协议补全：Clash wireguard/socks5/http/https 节点必须成功转换为 sing-box
    /// 出站；WG 裸 IP 自动补 /32、/128 前缀；https 节点带 TLS 块。
    #[test]
    fn wireguard_socks_http_nodes_convert() {
        // APP-6：WG 密钥必须为合法 32 字节 Base64（无效密钥节点会被拒收），
        // PSK 写入前会被规范化重编码
        let k = |seed: u8| {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(
                (0..32u8)
                    .map(|i| i.wrapping_mul(31).wrapping_add(seed) | 1)
                    .collect::<Vec<u8>>(),
            )
        };
        let priv_key = k(1);
        let peer_key = k(2);
        let psk_raw = k(3);
        let clash = format!(
            r#"
proxies:
  - name: WG-01
    type: wireguard
    server: 1.2.3.4
    port: 51820
    private-key: {priv_key}
    public-key: {peer_key}
    ip: 10.0.0.2
    ipv6: fdfe:dcba:9876::2
    mtu: 1280
    reserved: [1, 2, 3]
    preshared-key: {psk_raw}
  - name: SOCKS-01
    type: socks5
    server: 5.6.7.8
    port: 1080
    username: alice
    password: s3cret
  - name: HTTP-01
    type: http
    server: proxy.example.com
    port: 8080
    username: bob
    password: pw
  - name: HTTPS-01
    type: https
    server: secure.example.com
    port: 8443
proxy-groups:
  - name: 节点选择
    type: select
    proxies: [WG-01, SOCKS-01, HTTP-01, HTTPS-01]
rules:
  - MATCH,节点选择
"#
        );
        let dir = std::env::temp_dir().join("prism-cb-test-protocols");
        std::fs::create_dir_all(dir.join("kernel")).unwrap();
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &dir,
            &dir.join("kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed with wg/socks/http nodes");

        let outbounds = built.config["outbounds"].as_array().unwrap();
        let find = |tag: &str| {
            outbounds
                .iter()
                .find(|o| o["tag"].as_str() == Some(tag))
                .unwrap_or_else(|| panic!("outbound {tag} must exist"))
        };

        let wg = find("WG-01");
        assert_eq!(wg["type"].as_str(), Some("wireguard"));
        let addrs: Vec<&str> = wg["local_address"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            addrs.contains(&"10.0.0.2/32"),
            "bare v4 normalized: {addrs:?}"
        );
        assert!(
            addrs.contains(&"fdfe:dcba:9876::2/128"),
            "bare v6 normalized: {addrs:?}"
        );
        assert_eq!(wg["mtu"].as_u64(), Some(1280));
        assert_eq!(wg["reserved"][0].as_u64(), Some(1));
        // APP-6：PSK 已被规范化重编码为标准 44 位 Base64
        assert_eq!(wg["pre_shared_key"].as_str(), Some(psk_raw.as_str()));

        let socks = find("SOCKS-01");
        assert_eq!(socks["type"].as_str(), Some("socks"));
        assert_eq!(socks["version"].as_str(), Some("5"));
        assert_eq!(socks["username"].as_str(), Some("alice"));
        assert_eq!(socks["password"].as_str(), Some("s3cret"));

        let http = find("HTTP-01");
        assert_eq!(http["type"].as_str(), Some("http"));
        assert_eq!(http["username"].as_str(), Some("bob"));
        assert!(http.get("tls").is_none(), "plain http has no tls block");

        let https = find("HTTPS-01");
        assert_eq!(https["type"].as_str(), Some("http"));
        assert!(
            https.get("tls").is_some(),
            "https node must carry tls block"
        );
    }

    // ============================== Go 引擎集成 ==============================

    #[test]
    fn test_go_lan_rules_before_private_builtin() {
        // 方案 6.3：go-lan-home 回家规则必须位于 geosite: private 与
        // ip_is_private -> direct 之前，否则被"私网直连"抢先命中导致回家失效
        let clash = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
proxy-groups:
  - name: 节点选择
    type: select
    proxies: [HK-01]
rules:
  - MATCH,节点选择
"#;
        let lan = crate::core::go_lan::GoLanSettings {
            enabled: true,
            node_uri: "ss://YWVzLTI1Ni1nY206cHc@5.6.7.8:8388#Home".into(),
            lan_cidrs: vec!["192.168.1.0/24".into()],
            lan_domains: vec!["nas.home".into()],
            // 家庭 DNS 未配置时 dns-home 不注入（实现按需降级），测试显式配置
            lan_dns: Some("192.168.1.1".into()),
            ..Default::default()
        };
        // 【APP68】tag 与隧道名严格一致（旧版「家里」→ go-lan-jiali）
        let home_tag = crate::core::go_lan::primary_tunnel_tag(&lan);
        let dir = std::env::temp_dir().join("prism-cb-test-golan");
        std::fs::create_dir_all(dir.join("kernel")).unwrap();
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &dir,
            &dir.join("kernel"),
            "127.0.0.1:9090",
            "secret",
            &lan,
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");

        let outbounds = built.config["outbounds"].as_array().unwrap();
        assert!(
            outbounds
                .iter()
                .any(|o| o["tag"].as_str() == Some(home_tag.as_str())),
            "必须注入 {home_tag} 出站"
        );
        let rules = built.config["route"]["rules"].as_array().unwrap();
        let pos =
            |pred: &dyn Fn(&Value) -> bool| -> Option<usize> { rules.iter().position(|r| pred(r)) };
        let lan_ip = pos(&|r| {
            r.get("outbound").and_then(Value::as_str) == Some(home_tag.as_str())
                && r.get("ip_cidr").is_some()
        });
        let private_geosite = pos(&|r| {
            r.get("geosite").and_then(Value::as_str) == Some("private")
                && r.get("outbound").and_then(Value::as_str) == Some("direct")
        });
        let private_ip = pos(&|r| {
            r.get("ip_is_private").and_then(Value::as_bool) == Some(true)
                && r.get("outbound").and_then(Value::as_str) == Some("direct")
        });
        assert!(lan_ip.is_some(), "缺少回家 ip_cidr 规则");
        assert!(private_geosite.is_some(), "缺少内置 geosite: private 规则");
        assert!(private_ip.is_some(), "缺少 ip_is_private 直连规则");
        assert!(
            lan_ip.unwrap() < private_geosite.unwrap(),
            "回家规则必须先于 geosite: private"
        );
        assert!(
            lan_ip.unwrap() < private_ip.unwrap(),
            "回家规则必须先于 ip_is_private 直连"
        );
        // dns-home 已并入 DNS 配置
        let dns_servers = built.config["dns"]["servers"].as_array().unwrap();
        assert!(
            dns_servers
                .iter()
                .any(|s| s["tag"].as_str() == Some("dns-home")),
            "lan_domains 需经家庭 DNS 解析，必须注入 dns-home"
        );
    }

    #[test]
    fn test_go_cus_sidecar_and_rules() {
        // 方案 6.3：Go Cus 启用 → 边车出站挂载 + 模块规则注入 + PROXY 占位解析
        let clash = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
proxy-groups:
  - name: 节点选择
    type: select
    proxies: [HK-01]
rules:
  - MATCH,节点选择
"#;
        let cus = crate::core::go_cus::GoCusSettings {
            enabled: true,
            mitm_enabled: true,
            modules: vec![crate::core::go_cus::CusModule {
                id: "m1".into(),
                name: "测试".into(),
                desc: None,
                source: "local".into(),
                raw_content: "[Rule]\nDOMAIN-SUFFIX,ads.example.com,REJECT\n[MITM]\nhostname = *.api.example.com\n".into(),
                enabled: true,
                stats: Default::default(),
                updated_at: 0,
                hits: 0,
            }],
            ..Default::default()
        };
        let dir = std::env::temp_dir().join("prism-cb-test-gocus");
        std::fs::create_dir_all(dir.join("kernel")).unwrap();
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &dir,
            &dir.join("kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &cus,
        )
        .expect("build must succeed");

        let outbounds = built.config["outbounds"].as_array().unwrap();
        assert!(
            outbounds
                .iter()
                .any(|o| o["tag"].as_str() == Some("go-cus-sidecar")),
            "MitM 域名需要边车出站"
        );
        let rules = built.config["route"]["rules"].as_array().unwrap();
        // 阻断规则存在
        assert!(
            rules.iter().any(
                |r| r.get("outbound").and_then(Value::as_str) == Some("block")
                    && r["domain_suffix"]
                        .as_array()
                        .map(|a| a.iter().any(|v| v.as_str() == Some("ads.example.com")))
                        .unwrap_or(false)
            ),
            "模块 REJECT 规则应编译为 block"
        );
        // MitM 域名路由到边车容错组（边车不可达时回落主组），且不残留 PROXY 占位
        assert!(
            outbounds
                .iter()
                .any(|o| o["tag"].as_str() == Some("go-cus-fallback")
                    && o["type"].as_str() == Some("urltest")),
            "边车必须包进 urltest 容错组"
        );
        assert!(
            rules
                .iter()
                .any(|r| r.get("outbound").and_then(Value::as_str) == Some("go-cus-fallback")),
            "MitM 域名必须路由到边车容错组"
        );
        assert!(
            rules
                .iter()
                .all(|r| r.get("outbound").and_then(Value::as_str) != Some("PROXY")),
            "PROXY 占位符必须全部解析为真实组 tag"
        );
    }

    /// 【APP-11 任务1.1】回归：go-lan-home 出站顶层严禁出现 allowed_ips
    /// （sing-box 1.11.3 Legacy WireGuard 顶层无该字段，写入会报
    /// `decode config: outbounds[n].allowed_ips: json: unknown field`），
    /// 且 local_address 必须补全子网前缀、回家网段必须归一化。
    #[test]
    fn go_lan_wireguard_outbound_has_no_top_level_allowed_ips() {
        let lan = crate::core::go_lan::GoLanSettings {
            enabled: true,
            // 关闭 On-Demand 直连，保证测试机本地局域网 IP 不影响规则断言
            bypass_on_local_lan: false,
            profiles: Vec::new(),
            active_profile_id: String::new(),
            mode: "manual".into(),
            node_uri: String::new(),
            wg_config: Some(crate::core::go_lan::WgManualConfig {
                server: "10.0.0.1".into(),
                server_port: 51820,
                private_key: "QEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                peer_public_key: "QEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                pre_shared_key: None,
                // 故意不带前缀，验证自动补 /24
                local_ip: "10.8.0.2".into(),
                mtu: 1420,
            }),
            // 故意填不带掩码的单个 IP，验证自动 /32 + /24 归一化
            lan_cidrs: vec!["192.168.1.1".into()],
            lan_dns: None,
            lan_domains: Vec::new(),
            managed_server: String::new(),
            device_code: String::new(),
            cached_managed_outbound: None,
            home_name: None,
        };
        let built = build(
            &[(
                "https://sub.example".into(),
                "订阅1".into(),
                "proxies:\n  - {name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}\nproxy-groups:\n  - {name: 节点选择, type: select, proxies: [HK1]}\nrules:\n  - MATCH,节点选择\n".to_string(),
            )],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-golan"),
            &std::env::temp_dir().join("prism-cb-test-golan/kernel"),
            "127.0.0.1:9090",
            "secret",
            &lan,
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        let wg = built.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == crate::core::go_lan::primary_tunnel_tag(&lan))
            .expect("go-lan-* outbound must exist");
        assert!(
            wg.get("allowed_ips").is_none(),
            "顶层 allowed_ips 会触发内核 unknown field 报错"
        );
        // 【APP6 任务2】顶层单节点模式（connect=true，DialContext("udp4")）：
        // 顶层写 server/server_port/peer_public_key，严禁 peers / allowed_ips /
        // persistent_keepalive_interval；peers 数组模式走 ListenPacket("udp","")
        // 双栈非连接 Socket，在 iOS 扩展被 NECP 拦截报
        // listen outbound packet connection: operation not permitted
        assert!(
            wg.get("peers").is_none(),
            "go-lan-home 必须是顶层单节点模式，严禁 peers 数组"
        );
        assert!(
            wg.get("persistent_keepalive_interval").is_none(),
            "go-lan-home 严禁 persistent_keepalive_interval（sing-box v1.11.3 不支持）"
        );
        assert_eq!(wg["server_port"].as_u64(), Some(51820));
        assert!(
            wg.get("peer_public_key").is_some(),
            "顶层单节点模式必须写 peer_public_key"
        );
        // 【APP21 任务3.1】local_address 完整保留全部地址；单地址统一 /24
        // （协议栈需同子网前缀识别邻居；多地址原前缀全保留）
        assert_eq!(
            wg["local_address"][0].as_str(),
            Some("10.8.0.2/24"),
            "单地址 local_address 必须统一 /24"
        );
        // 【APP48 任务1.2】go-lan-home 写入内核的运行时 MTU 无条件 1380
        assert_eq!(
            wg["mtu"].as_u64(),
            Some(1380),
            "go-lan-home 写入内核的 MTU 必须为 1380"
        );
        assert_eq!(wg["domain_strategy"].as_str(), Some("ipv4_only"));
        // 【IPA9 任务4.3】严禁 inet4_bind_address（5G 蜂窝下引发 i/o timeout）
        assert!(
            wg.get("inet4_bind_address").is_none(),
            "go-lan-home 严禁 inet4_bind_address（5G 蜂窝下 i/o timeout）"
        );
        let rules = built.config["route"]["rules"].as_array().unwrap();
        // 【APP36 任务1.1】头部固定顺序：aim-probe-in → DNS 劫持 →
        // 853/DoH → QUIC → WG 服务端豁免 → go-lan-home，
        // 且全部先于 clash_mode / ip_is_private。
        assert_eq!(
            rules[0]["inbound"][0].as_str(),
            Some("aim-probe-in-0"),
            "route.rules 首位必须是 aim-probe-in-0 探针规则"
        );
        let dns_pos = rules
            .iter()
            .position(|r| r.get("protocol").and_then(Value::as_str) == Some("dns"))
            .expect("必须存在 protocol dns 劫持规则");
        // 【APP70 任务2.2】黄金顺序 aim-probe(0-3) → 直连 DNS 旁路 →
        // WG 服务端豁免 → go-lan 隧道 → protocol dns。GoLanSettings::default()
        // 下 On-Demand 空，DNS 旁路 1 条，wg_server 1 条，go-lan tunnel 1 条，
        // 故 dns_pos=7（aim-probe 4 条 + 1 + 1 + 1）
        assert_eq!(
            dns_pos, 7,
            "aim-probe + 直连DNS旁路 + WG豁免 + go-lan隧道 之后才是 protocol dns"
        );
        assert_eq!(
            rules[dns_pos + 1]["port"].as_u64(),
            Some(53),
            "缺 port 53 劫持"
        );
        assert_eq!(
            rules[dns_pos + 2]["port"].as_u64(),
            Some(853),
            "缺 853 拦截"
        );
        let wg_pos = rules
            .iter()
            .position(|r| {
                r.get("outbound").and_then(Value::as_str) == Some("direct")
                    && r.get("ip_cidr")
                        .and_then(Value::as_array)
                        .map(|c| c.len() == 1 && c[0].as_str() == Some("10.0.0.1/32"))
                        .unwrap_or(false)
            })
            .expect("WG 服务端豁免规则必须存在");
        assert_eq!(rules[wg_pos]["outbound"].as_str(), Some("direct"));
        // 【APP68】tag 与隧道名严格一致（旧版「家里」→ go-lan-jiali）
        let home_tag = crate::core::go_lan::primary_tunnel_tag(&lan);
        let go_lan_first = rules
            .iter()
            .position(|r| r.get("outbound").and_then(Value::as_str) == Some(home_tag.as_str()))
            .expect("go-lan 回家规则必须存在");
        assert!(
            wg_pos < go_lan_first,
            "WG 服务端豁免必须早于 go-lan 回家规则"
        );
        // 【APP70 任务2.1】block_quic=false（UserSettings::default）时，
        // 即便 Go Lan 开启也绝不生成任何 QUIC / UDP443 阻断规则，
        // 普通互联网 UDP/443 与 HTTP/3 必须 100% 正常通过。
        let has_quic_block = rules.iter().any(|r| {
            r.get("outbound").and_then(Value::as_str) == Some("block")
                && (r.get("protocol").and_then(Value::as_str) == Some("quic")
                    || (r.get("network").and_then(Value::as_str) == Some("udp")
                        && r.get("port").and_then(Value::as_u64) == Some(443)))
        });
        assert!(
            !has_quic_block,
            "block_quic=false 时严禁生成 QUIC / UDP443 阻断规则"
        );
        let cidrs: Vec<String> = rules
            .iter()
            .filter(|r| r.get("outbound").and_then(Value::as_str) == Some(home_tag.as_str()))
            .filter_map(|r| r.get("ip_cidr").and_then(Value::as_array))
            .flatten()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        assert!(
            cidrs.contains(&"192.168.1.0/24".to_string()),
            "网段需归一化: {cidrs:?}"
        );
        assert!(
            cidrs.contains(&"10.8.0.0/24".to_string()),
            "需并入虚拟子网: {cidrs:?}"
        );
    }

    /// 【APP32 任务1.1】「剩余流量/到期时间/重置时间/官网广告」等机场
    /// 信息展示类假节点必须在 build() 时被 100% 过滤，绝不进入 outbounds，
    /// 且 GLOBAL/主选择器 default 自动纠偏到真实节点。
    #[test]
    fn dummy_info_nodes_are_filtered_and_default_corrected() {
        let yaml = r#"
proxies:
  - {name: "剩余流量：99GB", type: ss, server: 127.0.0.1, port: 0, cipher: none, password: ""}
  - {name: "到期时间：2026-12-01", type: vless, server: 0.0.0.0, port: 1, uuid: "00000000-0000-0000-0000-000000000000"}
  - {name: "距离下次重置：10天", type: vmess, server: example.com, port: 443, uuid: "123456"}
  - {name: "官网：https://xxx.com", type: trojan, server: "https://xxx.com", port: 443, password: ""}
  - {name: 香港01, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - {name: 节点选择, type: select, proxies: ["剩余流量：99GB", 香港01]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[(
                "https://sub.example".into(),
                "订阅1".into(),
                yaml.to_string(),
            )],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-dummy"),
            &std::env::temp_dir().join("prism-cb-test-dummy/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        let tags: Vec<&str> = built.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        for bad in [
            "剩余流量：99GB",
            "到期时间：2026-12-01",
            "距离下次重置：10天",
            "官网：https://xxx.com",
        ] {
            assert!(
                !tags.iter().any(|t| t.contains(bad) || bad.contains(t)),
                "假节点「{bad}」绝不能进入 outbounds: {tags:?}"
            );
        }
        assert!(tags.contains(&"香港01"), "真实节点必须保留: {tags:?}");
        // GLOBAL 选择器 default 必须指向真实节点（假节点已被剔除）
        let global = built.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "GLOBAL")
            .expect("GLOBAL 组必须存在");
        assert_eq!(
            global["default"].as_str(),
            Some("香港01"),
            "GLOBAL default 必须自动纠偏到真实节点"
        );
        assert!(
            global["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .all(|t| t.as_str() == Some("香港01")),
            "GLOBAL 候选池绝不含假节点"
        );
    }

    /// 【APP32 任务1.2】同订阅/跨订阅同名节点自动追加 " (2)" 序号后缀，
    /// 杜绝 sing-box 因重复 tag 启动失败。
    #[test]
    fn duplicate_node_tags_auto_renamed() {
        let yaml = r#"
proxies:
  - {name: HK, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}
  - {name: HK, type: ss, server: 5.6.7.8, port: 8388, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [HK]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[(
                "https://sub.example".into(),
                "订阅1".into(),
                yaml.to_string(),
            )],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-dup"),
            &std::env::temp_dir().join("prism-cb-test-dup/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        let tags: Vec<&str> = built.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        let unique: std::collections::HashSet<&&str> = tags.iter().collect();
        assert_eq!(
            tags.len(),
            unique.len(),
            "全部 outbound tag 必须唯一: {tags:?}"
        );
        assert!(tags.contains(&"HK"), "首个同名节点保留原名: {tags:?}");
        assert!(
            tags.contains(&"HK (2)"),
            "第二个同名节点自动加序号: {tags:?}"
        );
    }

    /// 【APP39 任务2.1/3】Tun 模式下 tun-in 必须使用纯用户态 gvisor 协议栈
    /// 与 MTU 1280（与 iOS utun / go-lan-home 三处一致），并开启非改写式
    /// 被动嗅探（sniff=true / sniff_override_destination=false）；
    /// mixed-in 同样 sniff=true / sniff_override_destination=false，
    /// strict_route 固定 false；日志级别必须为 warn。
    #[test]
    fn tun_in_locked_gvisor_mtu_1280() {
        let built = build(
            &[(
                "https://sub.example".into(),
                "订阅1".into(),
                "proxies:\n  - {name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}\nproxy-groups:\n  - {name: 节点选择, type: select, proxies: [HK1]}\nrules:\n  - MATCH,节点选择\n".to_string(),
            )],
            &[],
            RunMode::Tun,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-tun"),
            &std::env::temp_dir().join("prism-cb-test-tun/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        let tun = built.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == TUN_TAG)
            .expect("tun-in 入站必须存在");
        assert_eq!(
            tun["stack"].as_str(),
            Some("mixed"),
            "【APP48】tun-in 协议栈必须为 mixed（大流量走 system 栈）"
        );
        assert_eq!(
            tun["mtu"].as_u64(),
            Some(1400),
            "【APP48】tun-in MTU 必须为 1400"
        );
        assert_eq!(
            tun["sniff_timeout"].as_str(),
            Some("100ms"),
            "【APP80 任务1.2】tun-in 嗅探超时恢复 100ms，与 iOS 扩展一致"
        );
        assert_eq!(tun["sniff"].as_bool(), Some(true), "tun-in 必须开启嗅探");
        assert_eq!(
            tun["sniff_override_destination"].as_bool(),
            Some(true),
            "【APP74 任务1.4】tun-in 开启强改写：外网流量用 SNI 域名直连"
        );
        assert_eq!(tun["strict_route"].as_bool(), Some(false));

        let mixed = built.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == MIXED_TAG)
            .expect("mixed-in 入站必须存在");
        assert_eq!(
            mixed["sniff"].as_bool(),
            Some(true),
            "mixed-in 必须开启被动嗅探"
        );
        assert_eq!(
            mixed["sniff_override_destination"].as_bool(),
            Some(false),
            "mixed-in 严禁嗅探改写目标地址"
        );
        assert_eq!(
            built.config["log"]["level"].as_str(),
            Some("warn"),
            "内核日志级别必须为 warn（正常断连不入 error 面板）"
        );
    }

    /// 【APP33 任务2.1】出站依赖完整性闭环校验：
    /// 1. urltest 组中不存在的悬空节点引用（如「美国凤凰城|高速下载」）必须被剔除；
    /// 2. urltest 严禁残留 default 字段；
    /// 3. selector 的 default 若为假节点/不在列表中，必须纠偏为列表首项；
    /// 4. 列表被清空时必须回填 real_proxy_tags（兜底 direct）。
    #[test]
    fn sanitize_removes_dangling_and_fixes_default() {
        use super::sanitize_outbound_dependencies;
        use serde_json::json;

        // 顶层 outbounds：direct + 2 个真实节点 + 1 个假节点（已在顶层存在）
        let mut outbounds: Vec<Value> = vec![
            json!({"tag": "direct", "type": "direct"}),
            json!({"tag": "美国凤凰城|高速下载", "type": "shadowsocks", "server": "1.2.3.4", "server_port": 8388}),
            json!({"tag": "日本东京", "type": "shadowsocks", "server": "5.6.7.8", "server_port": 8388}),
            json!({"tag": "剩余流量：96GB", "type": "shadowsocks", "server": "9.9.9.9", "server_port": 8388}),
            // urltest 组引用了一个不存在的悬空节点「新加坡 01」
            json!({
                "tag": "♻️ 自动选择",
                "type": "urltest",
                "outbounds": ["美国凤凰城|高速下载", "日本东京", "新加坡 01", "剩余流量：96GB"],
                "default": "美国凤凰城|高速下载"
            }),
            // selector 组 default 指向假节点
            json!({
                "tag": "Proxy",
                "type": "selector",
                "outbounds": ["美国凤凰城|高速下载", "日本东京"],
                "default": "剩余流量：96GB"
            }),
        ];
        let real_tags = vec!["美国凤凰城|高速下载".to_string(), "日本东京".to_string()];

        sanitize_outbound_dependencies(&mut outbounds, &real_tags);

        // 定位 urltest 组
        let urltest = outbounds
            .iter()
            .find(|o| o["tag"] == "♻️ 自动选择")
            .expect("urltest 组必须存在");
        let list: Vec<&str> = urltest["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        // 悬空节点「新加坡 01」与假节点「剩余流量：96GB」必须被剔除
        assert!(
            !list.contains(&"新加坡 01"),
            "悬空节点引用必须被剔除: {list:?}"
        );
        assert!(
            !list.contains(&"剩余流量：96GB"),
            "假节点引用必须被剔除: {list:?}"
        );
        // 真实节点保留
        assert!(
            list.contains(&"美国凤凰城|高速下载"),
            "真实节点必须保留: {list:?}"
        );
        assert!(list.contains(&"日本东京"), "真实节点必须保留: {list:?}");
        // urltest 严禁 default 字段
        assert!(
            urltest.get("default").is_none(),
            "urltest 严禁残留 default 字段"
        );

        // selector 组 default 必须纠偏为列表首项
        let selector = outbounds
            .iter()
            .find(|o| o["tag"] == "Proxy")
            .expect("selector 组必须存在");
        let sel_list: Vec<&str> = selector["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        let def = selector["default"].as_str().unwrap_or("");
        assert_eq!(def, sel_list[0], "selector default 必须纠偏为列表首项");
        assert_ne!(def, "剩余流量：96GB", "selector default 绝不能是假节点");
    }

    /// 【APP33 任务2.1】outbounds 列表被清空时回填 real_proxy_tags；
    /// real_proxy_tags 也为空时兜底 "direct"。
    #[test]
    fn sanitize_empty_group_filled_with_real_tags() {
        use super::sanitize_outbound_dependencies;
        use serde_json::json;

        // 只有 direct，没有任何真实代理节点
        let mut outbounds: Vec<Value> = vec![
            json!({"tag": "direct", "type": "direct"}),
            json!({
                "tag": "Proxy",
                "type": "selector",
                "outbounds": ["不存在的节点"],
                "default": "不存在的节点"
            }),
        ];
        let real_tags: Vec<String> = vec![];

        sanitize_outbound_dependencies(&mut outbounds, &real_tags);

        let selector = outbounds
            .iter()
            .find(|o| o["tag"] == "Proxy")
            .expect("selector 组必须存在");
        let list: Vec<&str> = selector["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(list, vec!["direct"], "空组必须兜底 direct: {list:?}");
        assert_eq!(selector["default"].as_str(), Some("direct"));

        // real_proxy_tags 非空时回填真实节点
        let mut outbounds2: Vec<Value> = vec![
            json!({"tag": "direct", "type": "direct"}),
            json!({"tag": "香港 01", "type": "shadowsocks", "server": "1.1.1.1", "server_port": 443}),
            json!({
                "tag": "Proxy",
                "type": "selector",
                "outbounds": ["不存在的节点"],
            }),
        ];
        let real_tags2 = vec!["香港 01".to_string()];
        sanitize_outbound_dependencies(&mut outbounds2, &real_tags2);
        let sel2 = outbounds2.iter().find(|o| o["tag"] == "Proxy").unwrap();
        let list2: Vec<&str> = sel2["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            list2,
            vec!["香港 01"],
            "空组必须回填 real_proxy_tags: {list2:?}"
        );
    }

    /// 【APP33 任务2.1】策略组自引用（outbounds 含自身 tag）必须剔除，
    /// 防止 sing-box 启动时递归解析死循环。
    #[test]
    fn sanitize_removes_self_reference() {
        use super::sanitize_outbound_dependencies;
        use serde_json::json;

        let mut outbounds: Vec<Value> = vec![
            json!({"tag": "direct", "type": "direct"}),
            json!({"tag": "日本东京", "type": "shadowsocks", "server": "5.6.7.8", "server_port": 8388}),
            json!({
                "tag": "Proxy",
                "type": "selector",
                "outbounds": ["Proxy", "日本东京"],
            }),
        ];
        let real_tags = vec!["日本东京".to_string()];
        sanitize_outbound_dependencies(&mut outbounds, &real_tags);

        let selector = outbounds.iter().find(|o| o["tag"] == "Proxy").unwrap();
        let list: Vec<&str> = selector["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!list.contains(&"Proxy"), "策略组自引用必须被剔除: {list:?}");
        assert!(list.contains(&"日本东京"));
    }

    /// 【APP33 任务1.1】is_info_or_ad_node_name 关键词清单测试：
    /// 必须拦截「剩余流量：96GB」等信息节点，绝不能误杀「美国凤凰城|高速下载」。
    #[test]
    fn is_info_or_ad_node_name_keywords() {
        use super::is_info_or_ad_node_name;

        assert!(is_info_or_ad_node_name("剩余流量：96.54 GB"));
        assert!(is_info_or_ad_node_name("到期时间：2025-12-31"));
        assert!(is_info_or_ad_node_name("距离下次重置还有 3 天"));
        assert!(is_info_or_ad_node_name("官网：https://example.com"));
        assert!(is_info_or_ad_node_name("TG 群：t.me/xxx"));
        assert!(is_info_or_ad_node_name("   "));
        assert!(is_info_or_ad_node_name(""));

        // 真实节点常用词绝不能误杀
        assert!(!is_info_or_ad_node_name("美国凤凰城|高速下载"));
        assert!(!is_info_or_ad_node_name("香港 01 | 专线"));
        assert!(!is_info_or_ad_node_name("日本东京-流媒体解锁"));
        assert!(!is_info_or_ad_node_name("新加坡 03 x1.5倍率"));
    }

    /// 【APP42 任务1.2】VLESS + WS + Reality：
    /// xudp 编码默认写入、flow 在 ws 传输下必须剔除、uTLS 缺省补 chrome、
    /// WS 早数据（max-early-data / early-data-header-name）透传
    #[test]
    fn vless_ws_reality_normalized() {
        let clash = r#"
proxies:
  - {name: VL-WS, type: vless, server: 1.2.3.4, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: ws, flow: xtls-rprx-vision, tls: true, sni: cdn.example.com, reality-opts: {public-key: PK, short-id: ab}, ws-opts: {path: /ws, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol}}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [VL-WS]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-vless-ws"),
            &std::env::temp_dir().join("prism-cb-test-vless-ws/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        let node = built.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "VL-WS")
            .expect("vless outbound missing");
        assert_eq!(node["packet_encoding"], "xudp");
        assert!(node.get("flow").is_none(), "ws 传输不得携带 flow");
        assert_eq!(node["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(node["tls"]["reality"]["public_key"], "PK");
        assert_eq!(node["tls"]["reality"]["short_id"], "ab");
        assert_eq!(node["transport"]["type"], "ws");
        assert_eq!(node["transport"]["max_early_data"], 2048);
        assert_eq!(
            node["transport"]["early_data_header_name"],
            "Sec-WebSocket-Protocol"
        );
    }

    /// 【APP63 任务1.2】AnyTLS 节点必须转换为 trojan 出站（1.11.x 无 anytls
    /// 注册表），且整份配置的 outbound type 100% 落在白名单内。
    #[test]
    fn anytls_node_built() {
        let clash = r#"
proxies:
  - {name: AT-01, type: anytls, server: 5.6.7.8, port: 443, password: pw, sni: at.example.com}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [AT-01]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-anytls"),
            &std::env::temp_dir().join("prism-cb-test-anytls/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        let node = built.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "AT-01")
            .expect("anytls outbound missing");
        assert_eq!(node["type"], "trojan");
        assert_eq!(node["password"], "pw");
        assert_eq!(node["tls"]["enabled"], true);
        assert_eq!(node["tls"]["server_name"], "at.example.com");

        // 整份配置绝不出现白名单之外的出站类型
        for ob in built.config["outbounds"].as_array().unwrap() {
            let ty = ob["type"].as_str().unwrap_or("");
            assert!(
                VALID_SINGBOX_OUTBOUND_TYPES.contains(&ty),
                "非法出站类型泄漏到配置：{ty}"
            );
        }
        // 所有 selector / urltest 引用必须真实存在
        let tags: HashSet<&str> = built.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        for ob in built.config["outbounds"].as_array().unwrap() {
            if let Some(list) = ob["outbounds"].as_array() {
                for item in list {
                    let t = item.as_str().unwrap_or("");
                    assert!(tags.contains(t), "策略组引用了不存在的出站：{t}");
                }
            }
        }
    }

    /// 【APP69 任务1】直连 DNS 旁路必须排在 53/dns 劫持之前，
    /// 否则 dns-direct 的查询会再次命中 dns-out，形成自回环。
    #[test]
    fn direct_dns_bypass_precedes_dns_hijack() {
        let clash = r#"
proxies:
  - {name: HK-01, type: vless, server: 1.2.3.4, port: 443, uuid: 2d3f4b4c-1c2e-4d5f-8a9b-0c1d2e3f4a5b}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [HK-01]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-dns-bypass"),
            &std::env::temp_dir().join("prism-cb-test-dns-bypass/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        let rules = built.config["route"]["rules"].as_array().unwrap();

        let bypass = rules
            .iter()
            .position(|rule| {
                rule["ip_cidr"]
                    .as_array()
                    .is_some_and(|cidrs| cidrs.iter().any(|c| c == "223.5.5.5/32"))
            })
            .expect("直连 DNS 旁路规则缺失");
        let hijack = rules
            .iter()
            .position(|rule| rule["port"] == 53 || rule["protocol"] == "dns")
            .expect("DNS 劫持规则缺失");
        assert!(
            bypass < hijack,
            "直连 DNS 旁路（#{bypass}）必须早于 DNS 劫持（#{hijack}）"
        );

        // 国内解析器必须是纯 IPv4，绝不允许第三方 DoH 地址
        let servers = built.config["dns"]["servers"].as_array().unwrap();
        let local = servers
            .iter()
            .find(|s| s["tag"] == "dns-local")
            .expect("dns-local 缺失");
        let addr = local["address"].as_str().unwrap();
        assert_eq!(addr, "223.5.5.5");
    }

    /// 【APP63 任务1.2】白名单净化器：未知类型被剔除、selector 引用同步清理。
    #[test]
    fn purge_invalid_outbound_types_drops_unknown() {
        let mut outbounds = vec![
            json!({"type": "direct", "tag": "direct"}),
            json!({"type": "snell", "tag": "AT-BAD"}),
            json!({"type": "trojan", "tag": "OK"}),
            json!({"type": "selector", "tag": "Proxy", "outbounds": ["AT-BAD", "OK"], "default": "AT-BAD"}),
            json!({"type": "selector", "tag": "Empty", "outbounds": ["AT-BAD"], "default": "AT-BAD"}),
        ];
        let mut node_tags = vec!["AT-BAD".to_string(), "OK".to_string()];
        let mut warnings = Vec::new();

        purge_invalid_outbound_types(&mut outbounds, &mut node_tags, &mut warnings);

        assert_eq!(node_tags, vec!["OK".to_string()]);
        assert!(outbounds.iter().all(|o| o["tag"] != "AT-BAD"));
        let proxy = outbounds
            .iter()
            .find(|o| o["tag"] == "Proxy")
            .expect("Proxy missing");
        assert_eq!(proxy["outbounds"], json!(["OK"]));
        assert_eq!(proxy["default"], json!("OK"));
        let empty = outbounds
            .iter()
            .find(|o| o["tag"] == "Empty")
            .expect("Empty missing");
        assert_eq!(empty["outbounds"], json!(["direct"]));
        assert_eq!(empty["default"], json!("direct"));
        assert!(warnings.iter().any(|w| w.contains("AT-BAD(snell)")));
    }

    /// 【APP42 任务1.3】DNS 规则首位必须是 outbound:any → dns-direct，
    /// 且存在 dns-direct（address=local、detour=direct）服务器
    #[test]
    fn dns_outbound_rule_first() {
        let clash = r#"
proxies:
  - {name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [HK1]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), clash.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-dns"),
            &std::env::temp_dir().join("prism-cb-test-dns/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        let rules = built.config["dns"]["rules"].as_array().unwrap();
        // 【APP60 任务3.1】最顶部是 reject SVCB/HTTPS 和 _dns.resolver.arpa，
        // outbound:any 已被挤到后面——改为查找而非固定 index
        let outbound_any = rules
            .iter()
            .find(|r| r.get("outbound").and_then(Value::as_str) == Some("any"))
            .expect("必须存在 outbound:any → dns-direct 规则");
        assert_eq!(outbound_any["server"], "dns-direct");
        let servers = built.config["dns"]["servers"].as_array().unwrap();
        let direct = servers
            .iter()
            .find(|s| s["tag"] == "dns-direct")
            .expect("dns-direct server missing");
        // 【APP66 任务5.2 + v0.4.26 / ACP10】节点域名直连 DNS 固定 UDP
        // 223.5.5.5，并显式 detour="direct"（确保节点挂死时仍本地直出）
        assert_eq!(direct["address"], "udp://223.5.5.5");
        assert_eq!(
            direct["detour"].as_str(),
            Some("direct"),
            "dns-direct 必须显式 detour=direct（v0.4.26 / ACP10）"
        );
    }

    /// 【APP45 任务2】节点_2.txt 全链路：19 行 URI 订阅（1 行 0.0.0.0 假节点
    /// + 14 条 vless + 4 条 trojan）→ build：
    /// 1. 0.0.0.0 假节点被 is_valid_usable_proxy_node 过滤（共 18 个节点出站）；
    /// 2. vless 保留 flow=xtls-rprx-vision + tls.insecure=true + sni=baidu.com
    ///    + utls chrome（allowInsecure=1 大小写不敏感）；
    /// 3. trojan 的 peer=update.microsoft.com 映射 server_name，insecure=true。
    #[test]
    fn app45_nodes2_txt_full_chain() {
        let mut lines: Vec<String> = vec![
            "trojan://T6PMsakzYbEVs1bPLQtGtHcm@0.0.0.0:43103?peer=0.0.0.0&sni=0.0.0.0#fake-placeholder"
                .to_string(),
        ];
        for i in 1..=14u32 {
            lines.push(format!(
                "vless://7c9fb5fa-3c5f-4f48-a8a1-75586bec35b6@hkg{i:02}.example-airport.com:43101?encryption=none&flow=xtls-rprx-vision&security=tls&sni=baidu.com&fp=chrome&allowInsecure=1&type=tcp#HK{i:02}"
            ));
        }
        for i in 1..=4u32 {
            lines.push(format!(
                "trojan://T6PMsakzYbEVs1bPLQtGtHcm@us{i}.example-airport.com:4431{i}?allowInsecure=1&peer=update.microsoft.com#US{i}"
            ));
        }
        let text = lines.join("\n");
        // 真实链路：URI 列表 → uri_parser → 节点 JSON → 合成 Clash YAML → build
        let (nodes, errors, notice) = crate::core::uri_parser::parse_lines(&text);
        assert!(errors.is_empty(), "真实 18 行必须全部解析成功: {errors:?}");
        assert!(
            notice.is_some(),
            "server=0.0.0.0 的假节点必须被识别为机场提示"
        );
        assert_eq!(
            nodes.len(),
            18,
            "假节点被过滤后：14 vless + 4 trojan = 18 行"
        );
        let doc = serde_yaml::to_string(&serde_json::json!({ "proxies": nodes }))
            .expect("合成 Clash YAML");
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), doc)],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-app45"),
            &std::env::temp_dir().join("prism-cb-test-app45/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build 成功");
        let outbounds = built.config["outbounds"].as_array().unwrap();
        let vless: Vec<_> = outbounds.iter().filter(|o| o["type"] == "vless").collect();
        let trojan: Vec<_> = outbounds.iter().filter(|o| o["type"] == "trojan").collect();
        assert_eq!(vless.len(), 14, "14 个 vless 必须全部发射");
        assert_eq!(
            trojan.len(),
            4,
            "0.0.0.0 假节点必须被过滤，只剩 4 个 trojan"
        );
        // 假节点严禁出现在任何出站中
        assert!(
            !outbounds
                .iter()
                .any(|o| o["server"].as_str() == Some("0.0.0.0")),
            "0.0.0.0 假节点不得生成出站"
        );

        let v0 = vless[0];
        assert_eq!(v0["tls"]["enabled"], true);
        assert_eq!(
            v0["tls"]["insecure"], true,
            "allowInsecure=1 → tls.insecure"
        );
        assert_eq!(v0["tls"]["server_name"], "baidu.com");
        assert_eq!(v0["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(v0["flow"], "xtls-rprx-vision");
        // 节点 server 保留域名（测试环境跳过预解析），SNI 独立保存不受影响
        assert_eq!(v0["server"], "hkg01.example-airport.com");

        let t0 = trojan[0];
        assert_eq!(t0["tls"]["insecure"], true, "trojan allowInsecure=1");
        assert_eq!(
            t0["tls"]["server_name"], "update.microsoft.com",
            "trojan peer 参数必须映射为 SNI"
        );
        assert_eq!(t0["password"], "T6PMsakzYbEVs1bPLQtGtHcm");
    }

    /// 【APP47 任务3.2 + 3.3 / APP65 任务2.2】节点_3.txt（无 fp 的 14 vless + 4 trojan）：
    /// 1. 0.0.0.0 假节点被过滤，18 个真实节点全部生成出站；
    /// 2. Vision 与 trojan 缺 fp → 默认补 uTLS chrome（对标 Karing）；
    /// 3. tls.insecure=true，server 保留订阅原始域名；
    /// 4. DNS 首条规则仍是 outbound:any → dns-direct，dns-remote 经 Proxy 出境；
    /// 5. 多订阅并存：第三方策略组（🚀 节点选择 / ♻️ 自动选择 / 国外流量）的
    ///    规则出口全部归一化为 Proxy，路由 final 恒为 Proxy，Proxy 汇总全部节点。
    #[test]
    fn app47_nodes3_no_utls_and_multi_sub_proxy_normalized() {
        let mut lines: Vec<String> = vec![
            "trojan://T6PMsakzYbEVs1bPLQtGtHcm@0.0.0.0:43103?peer=0.0.0.0&sni=0.0.0.0#fake-placeholder"
                .to_string(),
        ];
        // 与 节点_3.txt 一致：tcp + allowInsecure=1 + sni=baidu.com，且无 fp=
        for i in 1..=14u32 {
            lines.push(format!(
                "vless://6588f867-42b2-44d2-afd4-65227ca09d30@hk{i}.the-best-airport.com:443?allowInsecure=1&encryption=none&flow=xtls-rprx-vision&security=tls&sni=baidu.com&type=tcp#HK{i}"
            ));
        }
        // 与 节点_3.txt 一致：trojan tcp + allowInsecure=1 + peer/sni，无 fp=
        for i in 1..=4u32 {
            lines.push(format!(
                "trojan://6588f867-42b2-44d2-afd4-65227ca09d30@us{i}.the-best-airport.com:443?allowInsecure=1&peer=update.microsoft.com&sni=update.microsoft.com&type=tcp#US{i}"
            ));
        }
        let text = lines.join("\n");
        let (nodes, errors, notice) = crate::core::uri_parser::parse_lines(&text);
        assert!(errors.is_empty(), "真实 18 行必须全部解析成功: {errors:?}");
        assert!(
            notice.is_some(),
            "server=0.0.0.0 假节点必须被识别为机场提示"
        );
        assert_eq!(
            nodes.len(),
            18,
            "假节点被过滤后：14 vless + 4 trojan = 18 行"
        );
        let doc_a = serde_yaml::to_string(&serde_json::json!({ "proxies": nodes }))
            .expect("合成 Clash YAML");

        // 第二个订阅（纯 Clash YAML）：自带第三方策略组与抢占式规则
        let doc_b = r#"
proxies:
  - {name: B-HK, type: ss, server: 9.9.9.9, port: 8388, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - {name: 🚀 节点选择, type: select, proxies: [B-HK]}
  - {name: ♻️ 自动选择, type: url-test, proxies: [B-HK], url: "http://cp.cloudflare.com/generate_204", interval: 300}
  - {name: 国外流量, type: select, proxies: [🚀 节点选择, B-HK]}
rules:
  - DOMAIN-SUFFIX,example.org,🚀 节点选择
  - MATCH,国外流量
"#;

        let base = std::env::temp_dir().join("prism-cb-test-app47");
        let built = build(
            &[
                ("https://sub-a.example".into(), "一元机场".into(), doc_a),
                ("https://sub-b.example".into(), "测试".into(), doc_b.into()),
            ],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &base,
            &base.join("kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build 成功");

        let outbounds = built.config["outbounds"].as_array().unwrap();
        let vless: Vec<_> = outbounds.iter().filter(|o| o["type"] == "vless").collect();
        let trojan: Vec<_> = outbounds.iter().filter(|o| o["type"] == "trojan").collect();
        assert_eq!(vless.len(), 14, "14 个 vless 必须全部发射");
        assert_eq!(
            trojan.len(),
            4,
            "0.0.0.0 假节点必须被过滤，只剩 4 个 trojan"
        );
        assert!(
            !outbounds
                .iter()
                .any(|o| o["server"].as_str() == Some("0.0.0.0")),
            "0.0.0.0 假节点不得生成出站"
        );

        // 【APP65 任务2.2】flow=xtls-rprx-vision → 必须默认补 uTLS chrome；
        // server 域名若被构建期 DoH 预解析成功则为公网 IPv4，否则保留原文
        for o in &vless {
            assert_eq!(o["tls"]["enabled"], true);
            assert_eq!(o["tls"]["insecure"], true);
            assert_eq!(o["tls"]["server_name"], "baidu.com");
            assert_eq!(o["flow"], "xtls-rprx-vision");
            assert_eq!(o["tls"]["utls"]["enabled"], true, "Vision 必须带 uTLS: {o}");
            assert_eq!(o["tls"]["utls"]["fingerprint"], "chrome");
            let server = o["server"].as_str().unwrap_or("");
            assert!(
                server.contains(".the-best-airport.com")
                    || server.parse::<std::net::Ipv4Addr>().is_ok(),
                "节点 server 必须是原始域名或预解析出的公网 IPv4: {o}"
            );
        }
        for o in &trojan {
            assert_eq!(o["tls"]["insecure"], true);
            assert_eq!(o["tls"]["server_name"], "update.microsoft.com");
            assert_eq!(
                o["tls"]["utls"]["enabled"], true,
                "trojan 必须默认 uTLS: {o}"
            );
            assert_eq!(o["tls"]["utls"]["fingerprint"], "chrome");
        }

        // DNS：存在 outbound:any → dns-direct，dns-remote 经 Proxy 出境
        // 【APP60 任务3.1】最顶部已改为 reject SVCB/HTTPS + _dns.resolver.arpa，
        // outbound:any 不再是 index 0，改为 find 查找
        let outbound_any = built.config["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["outbound"].as_str() == Some("any"))
            .expect("必须存在 outbound:any → dns-direct");
        assert_eq!(outbound_any["server"], "dns-direct");
        let dns_servers = built.config["dns"]["servers"].as_array().unwrap();
        let remote = dns_servers
            .iter()
            .find(|s| s["tag"] == "dns-remote")
            .expect("dns-remote missing");
        assert_eq!(remote["detour"], "Proxy", "dns-remote 必须经 Proxy 出境");

        // Proxy 汇总全部有效节点（18 + B-HK）
        let proxy = outbounds
            .iter()
            .find(|o| o["tag"] == "Proxy")
            .expect("Prism 标准主选择器 Proxy 缺失");
        assert_eq!(proxy["type"], "selector");
        let members = proxy["outbounds"].as_array().unwrap();
        assert_eq!(members.len(), 19, "Proxy 必须汇总两个订阅的全部 19 个节点");
        for name in ["HK1", "US1", "B-HK"] {
            assert!(
                members.iter().any(|m| m.as_str() == Some(name)),
                "Proxy 缺少节点 {name}: {members:?}"
            );
        }

        // 路由 final 恒为 Proxy；任何规则出口不得再指向第三方策略组
        assert_eq!(built.config["route"]["final"].as_str(), Some("Proxy"));
        assert_eq!(built.final_group, "Proxy");
        let rules = built.config["route"]["rules"].as_array().unwrap();
        const THIRD_PARTY: [&str; 3] = ["🚀 节点选择", "♻️ 自动选择", "国外流量"];
        for rule in rules {
            if let Some(out) = rule.get("outbound").and_then(|v| v.as_str()) {
                assert!(
                    !THIRD_PARTY.contains(&out),
                    "规则出口仍指向第三方策略组 {out}: {rule}"
                );
            }
        }
        let rewritten: Vec<_> = rules
            .iter()
            .filter(|r| r.get("outbound").and_then(|v| v.as_str()) == Some("Proxy"))
            .collect();
        assert!(
            !rewritten.is_empty(),
            "第三方组规则出口必须被归一化为 Proxy: {rules:?}"
        );
    }

    /// 【APP65 任务4】节点11.txt 完整 Base64 订阅端到端回归：
    /// 1. 整段 Base64 自动剥壳为 URI 列表，0.0.0.0 伪节点被识别为机场提示；
    /// 2. 18 个真实节点 = 14 VLESS + 4 Trojan，全部生成出站；
    /// 3. VLESS(flow=xtls-rprx-vision) 与 Trojan 缺 fp 时默认 uTLS chrome；
    /// 4. 伪装 SNI 锁定原始域名，server 为域名或其预解析出的公网 IPv4；
    /// 5. tun-in 开启嗅探改写；dns.final=dns-remote（v0.4.26 / ACP10）。
    #[test]
    fn test_node11_base64_decode_and_build_config() {
        use base64::Engine as _;
        let mut plain: Vec<String> = vec![
            // 机场信息类伪节点（0.0.0.0:43103）
            "trojan://T6PMsakzYbEVs1bPLQtGtHcm@0.0.0.0:43103?peer=0.0.0.0&sni=0.0.0.0#剩余流量：96GB"
                .to_string(),
        ];
        for i in 1..=14u32 {
            plain.push(format!(
                "vless://6588f867-42b2-44d2-afd4-65227ca09d30@hk{i}.the-best-airport.com:443?allowInsecure=1&encryption=none&flow=xtls-rprx-vision&security=tls&sni=baidu.com&type=tcp#节点11-HK{i}"
            ));
        }
        for i in 1..=4u32 {
            plain.push(format!(
                "trojan://6588f867-42b2-44d2-afd4-65227ca09d30@us{i}.the-best-airport.com:443?allowInsecure=1&peer=update.microsoft.com&sni=update.microsoft.com&type=tcp#节点11-US{i}"
            ));
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(plain.join("\n"));

        let (nodes, errors) = crate::core::subscription::parse_subscription_content(&b64);
        assert!(
            errors.iter().any(|e| e.contains("AIRPORT_NOTICE")),
            "0.0.0.0 伪节点必须被识别为机场提示: {errors:?}"
        );
        assert_eq!(nodes.len(), 18, "Base64 剥壳后必须得到 18 个有效节点");
        assert_eq!(
            nodes.iter().filter(|n| n["type"] == "vless").count(),
            14,
            "14 个 VLESS"
        );
        assert_eq!(
            nodes.iter().filter(|n| n["type"] == "trojan").count(),
            4,
            "4 个 Trojan"
        );
        assert!(
            nodes
                .iter()
                .all(|n| n["server"].as_str() != Some("0.0.0.0")),
            "0.0.0.0 伪节点绝不允许进入节点列表"
        );

        let doc = serde_yaml::to_string(&serde_json::json!({ "proxies": nodes }))
            .expect("合成 Clash YAML");
        let base = std::env::temp_dir().join("prism-cb-test-node11");
        let built = build(
            &[("https://node11.example".into(), "节点11".into(), doc)],
            &[],
            RunMode::Tun,
            &UserSettings::default(),
            &base,
            &base.join("kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("节点11 配置构建成功");

        let outbounds = built.config["outbounds"].as_array().unwrap();
        let vless: Vec<_> = outbounds.iter().filter(|o| o["type"] == "vless").collect();
        let trojan: Vec<_> = outbounds.iter().filter(|o| o["type"] == "trojan").collect();
        assert_eq!(vless.len(), 14, "14 个 VLESS 出站");
        assert_eq!(trojan.len(), 4, "4 个 Trojan 出站");

        for o in &vless {
            assert_eq!(o["flow"], "xtls-rprx-vision");
            assert_eq!(o["tls"]["enabled"], true);
            assert_eq!(o["tls"]["server_name"], "baidu.com");
            assert_eq!(o["tls"]["utls"]["enabled"], true, "Vision 默认 uTLS: {o}");
            assert_eq!(o["tls"]["utls"]["fingerprint"], "chrome");
            let server = o["server"].as_str().unwrap_or("");
            assert!(
                server.ends_with(".the-best-airport.com")
                    || server.parse::<std::net::Ipv4Addr>().is_ok(),
                "server 必须是原始域名或预解析出的公网 IPv4: {o}"
            );
        }
        for o in &trojan {
            assert_eq!(o["tls"]["enabled"], true, "Trojan 默认开 TLS");
            assert_eq!(o["tls"]["server_name"], "update.microsoft.com");
            assert_eq!(o["tls"]["utls"]["fingerprint"], "chrome");
            assert_eq!(o["tls"]["insecure"], true, "伪装 SNI 自动 insecure");
        }

        // tun-in：嗅探但不改写目标地址（APP66 任务2.2C）
        let inbounds = built.config["inbounds"].as_array().unwrap();
        let tun_in = inbounds
            .iter()
            .find(|o| o["tag"] == "tun-in")
            .expect("tun-in 入站缺失");
        assert_eq!(tun_in["sniff"], true);
        // 【APP74 任务1.4】tun-in 开启强改写
        assert_eq!(tun_in["sniff_override_destination"], true);

        // 【v0.4.26 / ACP10】DNS：final=dns-remote（DoH 443 经主代理），国内域名
        // 由显式规则直连解析。
        assert_eq!(built.config["dns"]["final"], "dns-remote");
        let servers = built.config["dns"]["servers"].as_array().unwrap();
        let direct = servers
            .iter()
            .find(|s| s["tag"] == "dns-direct")
            .expect("dns-direct 缺失");
        assert_eq!(direct["address"], "udp://223.5.5.5");
        assert_eq!(
            direct["detour"].as_str(),
            Some("direct"),
            "dns-direct 必须显式 detour=direct（v0.4.26 / ACP10）"
        );
        assert!(
            servers
                .iter()
                .any(|s| s["tag"] == "dns-direct-backup" && s["address"] == "udp://119.29.29.29"),
            "119.29.29.29 备用 DNS 缺失: {servers:?}"
        );
    }

    /// 【APP64 任务4】节点_3.txt 对标 Karing 全链路验证：
    /// - Trojan 默认 TLS；VLESS 默认 TLS；Trojan+security=none 显式关 TLS
    /// - Trojan / VLESS(Vision) 缺指纹自动补 chrome（APP65 任务2.2）；
    /// - 伪装 SNI（peer/sni 根域名 ≠ server 根域名）自动补 insecure=true
    /// - VLESS outbound 必须带 flow + packet_encoding=xudp
    /// - 每个代理节点严禁注入 domain_strategy（APP83：保留远端 DNS）
    /// - DNS 对标 Karing + ACP10：dns-remote=https://8.8.8.8/dns-query + Proxy；
    ///   dns-direct / backup 显式 detour=direct；final=dns-remote；
    ///   DNS 规则首条 outbound:any → dns-direct；含 clash_mode:direct/global
    /// - **严禁** 给未知 network（tcp/空）的节点写多余 transport 字段
    #[test]
    fn test_node_3_txt_vless_vision_and_trojan_full_pipeline() {
        // 14 vless（tcp + sni=baidu.com + flow=xtls-rprx-vision + allowInsecure=1 + 无 fp）
        let mut lines: Vec<String> = (1..=14u32)
            .map(|i| {
                format!(
                    "vless://6588f867-42b2-44d2-afd4-65227ca09d30@hk{i}.the-best-airport.com:443?allowInsecure=1&encryption=none&flow=xtls-rprx-vision&security=tls&sni=baidu.com&type=tcp#HK{i}"
                )
            })
            .collect();
        // 4 trojan（peer=update.microsoft.com 伪装 SNI + allowInsecure=1 + 无 fp）
        for i in 1..=4u32 {
            lines.push(format!(
                "trojan://6588f867-42b2-44d2-afd4-65227ca09d30@us{i}.the-best-airport.com:443?allowInsecure=1&peer=update.microsoft.com&sni=update.microsoft.com&type=tcp#US{i}"
            ));
        }
        // 额外：trojan://...&security=none 显式关 TLS —— 验证 Trojan 默认 TLS 但显式 none 会关
        lines.push(
            "trojan://pw@plain.example.com:8080?type=tcp&security=none&allowInsecure=1#PLAIN-TROJAN"
                .to_string(),
        );
        // 额外：trojan://...&security=tls 默认开 TLS —— 验证默认 tls=true
        lines.push("trojan://pw@default.example.com:443?type=tcp#DEFAULT-TROJAN".to_string());
        let text = lines.join("\n");
        let (nodes, errors, _) = crate::core::uri_parser::parse_lines(&text);
        assert!(errors.is_empty());
        assert_eq!(
            nodes.len(),
            20,
            "14 vless + 4 trojan + 1 plain + 1 default = 20"
        );
        let doc = serde_yaml::to_string(&serde_json::json!({ "proxies": nodes }))
            .expect("合成 Clash YAML");
        let base = std::env::temp_dir().join("prism-cb-test-app64");
        let built = build(
            &[("https://sub.example".into(), "机场".into(), doc)],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &base,
            &base.join("kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build 成功");

        let outbounds = built.config["outbounds"].as_array().unwrap();

        // —— Trojan 默认 TLS + 显式 security=none 关 TLS ——
        let plain_trojan = outbounds
            .iter()
            .find(|o| o["tag"].as_str() == Some("PLAIN-TROJAN"))
            .expect("PLAIN-TROJAN 缺失");
        assert_eq!(plain_trojan["type"], "trojan");
        assert!(
            plain_trojan.get("tls").is_none(),
            "trojan security=none 必须完全移除 TLS 块: {plain_trojan}"
        );

        let default_trojan = outbounds
            .iter()
            .find(|o| o["tag"].as_str() == Some("DEFAULT-TROJAN"))
            .expect("DEFAULT-TROJAN 缺失");
        assert!(
            default_trojan.get("tls").is_some()
                && default_trojan["tls"]["enabled"].as_bool() == Some(true),
            "trojan 默认必须开启 TLS: {default_trojan}"
        );

        // —— 伪装 SNI 智能 insecure（trojan peer/sni = update.microsoft.com，
        //    server = us1.the-best-airport.com → 根域名不同）——
        let trojan_mask = outbounds
            .iter()
            .find(|o| o["tag"].as_str() == Some("US1"))
            .expect("US1 trojan 缺失");
        assert_eq!(
            trojan_mask["tls"]["server_name"], "update.microsoft.com",
            "伪装 SNI server_name 必须正确"
        );
        assert!(
            trojan_mask["tls"]["insecure"].as_bool() == Some(true),
            "伪装 SNI 的 trojan 必须自动补 insecure=true: {trojan_mask}"
        );

        // —— VLESS：flow + packet_encoding + Vision 默认 uTLS chrome ——
        let hk1_vless = outbounds
            .iter()
            .find(|o| o["tag"].as_str() == Some("HK1"))
            .expect("HK1 vless 缺失");
        assert_eq!(hk1_vless["flow"], "xtls-rprx-vision");
        assert_eq!(hk1_vless["packet_encoding"], "xudp");
        assert_eq!(
            hk1_vless["tls"]["utls"]["fingerprint"], "chrome",
            "xtls-rprx-vision 必须默认补 uTLS chrome: {hk1_vless}"
        );

        // —— 【APP83 任务1.1】代理节点严禁注入 domain_strategy ——
        // prefer_ipv4 会在本地解析目标域名，破坏远端 DNS 并让被污染域名
        // 直接 name error。
        for o in outbounds.iter().filter(|o| {
            let t = o["type"].as_str().unwrap_or("");
            matches!(
                t,
                "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria" | "hysteria2" | "tuic"
            )
        }) {
            assert!(
                o.get("domain_strategy").is_none(),
                "{} 严禁注入 domain_strategy",
                o["tag"]
            );
        }

        // —— 严禁给 tcp 节点写多余 transport 字段 ——
        for o in outbounds
            .iter()
            .filter(|o| o["type"].as_str() == Some("vless"))
        {
            assert!(
                o.get("transport").is_none()
                    && o.get("ws-opts").is_none()
                    && o.get("grpc-opts").is_none(),
                "tcp 类型节点严禁写 transport / ws-opts / grpc-opts: {o}"
            );
        }

        // —— DNS 对标 Karing ——
        let dns = &built.config["dns"];
        let remote = dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"].as_str() == Some("dns-remote"))
            .unwrap();
        assert_eq!(remote["address"], "https://8.8.8.8/dns-query");
        assert_eq!(remote["detour"], "Proxy");
        assert_eq!(dns["final"], "dns-remote", "dns.final 必须固定 dns-remote");
        let rules = dns["rules"].as_array().unwrap();
        assert!(
            rules.iter().any(|r| r["outbound"].as_str() == Some("any")
                && r["server"].as_str() == Some("dns-direct")),
            "必须存在 outbound:any → dns-direct"
        );
        assert!(
            rules
                .iter()
                .any(|r| r["clash_mode"].as_str() == Some("direct")
                    && r["server"].as_str() == Some("dns-direct")),
            "必须存在 clash_mode: direct → dns-direct"
        );
        assert!(
            rules
                .iter()
                .any(|r| r["clash_mode"].as_str() == Some("global")
                    && r["server"].as_str() == Some("dns-remote")),
            "必须存在 clash_mode: global → dns-remote"
        );
    }

    /// 【APP50 任务2】移动端（iOS/Android）必须禁用 auto_detect_interface：
    /// iOS NetworkExtension 沙盒内 sing-box DefaultInterfaceMonitor 恒返回 nil
    /// → 全部 DNS/连接 0ms 报 no available network interface（log11 根因）；
    /// Android 11+ SELinux 拦截 netlink。桌面端维持启用。
    /// 生成的 route 配置必须与平台策略函数一致。
    #[test]
    fn auto_detect_interface_disabled_on_mobile() {
        let enabled = super::auto_detect_interface_enabled();
        #[cfg(any(target_os = "ios", target_os = "android"))]
        assert!(!enabled, "移动端必须禁用 auto_detect_interface");
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        assert!(enabled, "桌面端保持启用 auto_detect_interface");

        let yaml = r#"
proxies:
  - {name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [HK1]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), yaml.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-adi"),
            &std::env::temp_dir().join("prism-cb-test-adi/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build 必须成功");
        assert_eq!(
            built.config["route"]["auto_detect_interface"].as_bool(),
            Some(enabled),
            "route.auto_detect_interface 与平台策略函数不一致"
        );
    }

    /// 【v0.4.26 / ACP10 任务2】DNS 结构：dns-direct=223.5.5.5（detour=direct）+
    /// 备用 dns-direct-backup=119.29.29.29（detour=direct），dns-remote 使用
    /// https://8.8.8.8/dns-query，dns.final 固定 dns-remote，
    /// 且 dns.rules 必须存在 {outbound: any, server: dns-direct}
    /// （所有出站的域名解析一律走直连 DNS，杜绝节点域名经代理解析死循环）。
    #[test]
    fn dns_direct_and_backup_present() {
        let yaml = r#"
proxies:
  - {name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [HK1]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), yaml.into())],
            &[],
            RunMode::SystemProxy,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-dns"),
            &std::env::temp_dir().join("prism-cb-test-dns/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build 必须成功");
        let servers = built.config["dns"]["servers"].as_array().unwrap();
        let direct = servers
            .iter()
            .find(|s| s["tag"].as_str() == Some("dns-direct"))
            .expect("dns-direct 服务器缺失");
        assert_eq!(direct["address"].as_str(), Some("udp://223.5.5.5"));
        assert_eq!(
            direct["detour"].as_str(),
            Some("direct"),
            "dns-direct 必须显式 detour=direct（v0.4.26 / ACP10）"
        );
        let direct_backup = servers
            .iter()
            .find(|s| s["tag"].as_str() == Some("dns-direct-backup"))
            .expect("dns-direct-backup 备用服务器缺失");
        assert_eq!(
            direct_backup["address"].as_str(),
            Some("udp://119.29.29.29")
        );
        assert_eq!(
            direct_backup["detour"].as_str(),
            Some("direct"),
            "dns-direct-backup 必须显式 detour=direct（v0.4.26 / ACP10）"
        );
        assert_eq!(
            built.config["dns"]["final"].as_str(),
            Some("dns-remote"),
            "dns.final 必须是 dns-remote（v0.4.26 / ACP10）"
        );
        // 【APP60 任务3.1】最顶部已改为 reject SVCB/HTTPS + _dns.resolver.arpa，
        // outbound:any 不再是 index 0
        let outbound_any = built.config["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["outbound"].as_str() == Some("any"))
            .expect("必须存在 outbound:any → dns-direct");
        assert_eq!(outbound_any["server"].as_str(), Some("dns-direct"));
    }

    // ================= 【APP70】三阶段回归测试矩阵 =================

    /// 单档案 Go Lan（关闭 On-Demand 直连，保证测试机本地 IP 不影响断言）
    fn app70_golan_settings() -> crate::core::go_lan::GoLanSettings {
        crate::core::go_lan::GoLanSettings {
            enabled: true,
            bypass_on_local_lan: false,
            profiles: Vec::new(),
            active_profile_id: String::new(),
            mode: "manual".into(),
            node_uri: String::new(),
            wg_config: Some(crate::core::go_lan::WgManualConfig {
                server: "10.0.0.1".into(),
                server_port: 51820,
                private_key: "QEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                peer_public_key: "QEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                pre_shared_key: None,
                local_ip: "10.8.0.2/24".into(),
                mtu: 1420,
            }),
            lan_cidrs: vec!["192.168.1.0/24".into()],
            lan_dns: None,
            lan_domains: Vec::new(),
            managed_server: String::new(),
            device_code: String::new(),
            cached_managed_outbound: None,
            home_name: None,
        }
    }

    fn app70_sub() -> Vec<(String, String, String)> {
        vec![(
            "https://sub.example".into(),
            "订阅1".into(),
            "proxies:\n  - {name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}\nproxy-groups:\n  - {name: 节点选择, type: select, proxies: [HK1]}\nrules:\n  - MATCH,节点选择\n".to_string(),
        )]
    }

    /// APP70 测试1：`blockQuic = false`（默认态）时，无论 Go Lan 开关如何，
    /// route.rules 绝不包含任何 quic / UDP443 阻断规则。
    #[test]
    fn app70_test1_block_quic_off_never_blocks_quic() {
        let settings = UserSettings::default();
        assert!(!settings.block_quic);
        for lan in [
            crate::core::go_lan::GoLanSettings::default(),
            app70_golan_settings(),
        ] {
            let built = build(
                &app70_sub(),
                &[],
                RunMode::Tun,
                &settings,
                &std::env::temp_dir().join("prism-cb-test-app70-t1"),
                &std::env::temp_dir().join("prism-cb-test-app70-t1/kernel"),
                "127.0.0.1:9090",
                "secret",
                &lan,
                &crate::core::go_cus::GoCusSettings::default(),
            )
            .expect("build must succeed");
            let rules = built.config["route"]["rules"].as_array().unwrap();
            let blocked = rules.iter().filter(|r| {
                r.get("outbound").and_then(Value::as_str) == Some("block")
                    && (r.get("protocol").and_then(Value::as_str) == Some("quic")
                        || (r.get("network").and_then(Value::as_str) == Some("udp")
                            && r.get("port").and_then(Value::as_u64) == Some(443)))
            });
            assert_eq!(
                blocked.count(),
                0,
                "block_quic=false 时严禁生成 QUIC / UDP443 阻断规则"
            );
        }
    }

    /// APP70 测试2：`blockQuic = true` 时 QUIC 阻断必须存在，且严格排在
    /// go-lan 隧道、clash_mode: direct、大陆直连规则之后（仅作用于代理流量）。
    #[test]
    fn app70_test2_block_quic_after_cn_direct_and_golan() {
        let settings = UserSettings {
            block_quic: true,
            ..UserSettings::default()
        };
        let built = build(
            &app70_sub(),
            &[],
            RunMode::Tun,
            &settings,
            &std::env::temp_dir().join("prism-cb-test-app70-t2"),
            &std::env::temp_dir().join("prism-cb-test-app70-t2/kernel"),
            "127.0.0.1:9090",
            "secret",
            &app70_golan_settings(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        let rules = built.config["route"]["rules"].as_array().unwrap();
        let pos = |pred: &dyn Fn(&Value) -> bool| rules.iter().position(|r| pred(r));
        let quic = pos(&|r| {
            r.get("clash_mode").is_none()
                && r.get("outbound").and_then(Value::as_str) == Some("block")
                && r.get("protocol").and_then(Value::as_str) == Some("quic")
        })
        .expect("block_quic=true 必须生成规则模式 protocol quic → block");
        let udp443 = pos(&|r| {
            r.get("clash_mode").is_none()
                && r.get("outbound").and_then(Value::as_str) == Some("block")
                && r.get("network").and_then(Value::as_str) == Some("udp")
                && r.get("port").and_then(Value::as_u64) == Some(443)
        })
        .expect("block_quic=true 必须生成规则模式 udp/443 → block");
        let direct_mode = pos(&|r| r.get("clash_mode").and_then(Value::as_str) == Some("direct"))
            .expect("缺少 clash_mode: direct");
        let cn_suffix = pos(&|r| {
            r.get("domain_suffix")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("taobao.com")))
        })
        .expect("缺少内置大陆域名直连规则");
        let golan = pos(&|r| {
            r.get("outbound")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("go-lan-"))
        })
        .expect("缺少 go-lan 隧道规则");
        assert!(golan < quic, "go-lan 隧道规则必须早于 QUIC 阻断");
        assert!(direct_mode < quic, "clash_mode: direct 必须早于 QUIC 阻断");
        assert!(cn_suffix < quic, "大陆直连规则必须早于 QUIC 阻断");
        assert!(quic < udp443, "protocol quic 与 udp/443 必须成对相邻");
    }

    /// v0.4.19 任务1.4：SVCB/HTTPS 查询无条件快速拒绝（位于 _dns.resolver.arpa
    /// 之后、所有域名规则之前），block_quic 开关不再影响 DNS 规则；
    /// dns.strategy 恒为 ipv4_only。
    #[test]
    fn app70_test3_svcb_always_rejected_at_top() {
        let build_with = |quic: bool| {
            build(
                &app70_sub(),
                &[],
                RunMode::Tun,
                &UserSettings {
                    block_quic: quic,
                    ..UserSettings::default()
                },
                &std::env::temp_dir().join(format!("prism-cb-test-app70-t3-{quic}")),
                &std::env::temp_dir().join(format!("prism-cb-test-app70-t3-{quic}/kernel")),
                "127.0.0.1:9090",
                "secret",
                &crate::core::go_lan::GoLanSettings::default(),
                &crate::core::go_cus::GoCusSettings::default(),
            )
            .expect("build must succeed")
        };
        for quic in [false, true] {
            let built = build_with(quic);
            let rules = built.config["dns"]["rules"].as_array().unwrap();
            assert_eq!(
                rules[0]["domain"].as_array().map(|a| a.len()),
                Some(1),
                "index 0 必须是 _dns.resolver.arpa 拒绝"
            );
            assert_eq!(rules[0]["domain"][0].as_str(), Some("_dns.resolver.arpa"));
            assert_eq!(
                rules[1]["query_type"].as_array(),
                Some(&vec![json!("HTTPS"), json!("SVCB")]),
                "index 1 必须无条件拒绝 HTTPS/SVCB 查询（block_quic={quic}）"
            );
            assert_eq!(rules[1]["action"].as_str(), Some("reject"));
            let svcb_count = rules
                .iter()
                .filter(|r| r.get("query_type").is_some())
                .count();
            assert_eq!(svcb_count, 1, "SVCB/HTTPS 拒绝规则不得重复");
            assert_eq!(
                built.config["dns"]["strategy"].as_str(),
                Some("ipv4_only"),
                "ipv4_only 策略严禁删除"
            );
        }
    }

    /// APP70 测试4：Rule / Global / Direct × Go Lan 开/关 组合矩阵。
    #[test]
    fn app70_test4_three_modes_with_golan_matrix() {
        for mode in [
            OutboundMode::Rule,
            OutboundMode::Global,
            OutboundMode::Direct,
        ] {
            for lan_on in [false, true] {
                let settings = UserSettings {
                    outbound_mode: mode.clone(),
                    ..UserSettings::default()
                };
                let lan = if lan_on {
                    app70_golan_settings()
                } else {
                    crate::core::go_lan::GoLanSettings::default()
                };
                let built = build(
                    &app70_sub(),
                    &[],
                    RunMode::Tun,
                    &settings,
                    &std::env::temp_dir().join("prism-cb-test-app70-t4"),
                    &std::env::temp_dir().join("prism-cb-test-app70-t4/kernel"),
                    "127.0.0.1:9090",
                    "secret",
                    &lan,
                    &crate::core::go_cus::GoCusSettings::default(),
                )
                .expect("build must succeed");
                let rules = built.config["route"]["rules"].as_array().unwrap();
                let bypass = rules
                    .iter()
                    .position(|r| {
                        r.get("ip_cidr")
                            .and_then(Value::as_array)
                            .is_some_and(|a| a.iter().any(|c| c == "223.5.5.5/32"))
                    })
                    .expect("直连 DNS 旁路缺失");
                let hijack = rules
                    .iter()
                    .position(|r| r.get("port").and_then(Value::as_u64) == Some(53))
                    .expect("port 53 劫持缺失");
                assert!(bypass < hijack, "直连 DNS 旁路必须早于 53 劫持");

                // dns.rules：clash_mode: direct → dns-direct 必须存在且早于 global
                let dns_rules = built.config["dns"]["rules"].as_array().unwrap();
                let dirc = dns_rules
                    .iter()
                    .position(|r| r.get("clash_mode").and_then(Value::as_str) == Some("direct"))
                    .expect("dns.rules 缺少 clash_mode: direct");
                let glob = dns_rules
                    .iter()
                    .position(|r| r.get("clash_mode").and_then(Value::as_str) == Some("global"))
                    .expect("dns.rules 缺少 clash_mode: global");
                let cn_dns = dns_rules
                    .iter()
                    .position(|r| {
                        r.get("domain_suffix")
                            .and_then(Value::as_array)
                            .is_some_and(|a| {
                                [
                                    "taobao.com",
                                    "alicdn.com",
                                    "weixin.qq.com",
                                    "bilibili.com",
                                    "icloud.com.cn",
                                ]
                                .iter()
                                .all(|d| a.iter().any(|x| x.as_str() == Some(d)))
                            })
                    })
                    .expect("dns.rules 缺少内置大陆域名后缀");
                assert!(
                    dirc < glob && glob < cn_dns,
                    "dns.rules 顺序错误：应为 direct → global → 大陆后缀"
                );

                // route.rules：大陆域名在 Rule/Direct 模式下命中 direct
                let cn_route = rules
                    .iter()
                    .position(|r| {
                        r.get("outbound").and_then(Value::as_str) == Some("direct")
                            && r.get("domain_suffix")
                                .and_then(Value::as_array)
                                .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("taobao.com")))
                    })
                    .expect("route.rules 缺少大陆域名直连规则");
                if mode != OutboundMode::Global {
                    assert!(cn_route > 0, "大陆直连规则必须存在");
                }

                let has_golan = rules.iter().any(|r| {
                    r.get("outbound")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.starts_with("go-lan-"))
                });
                assert_eq!(has_golan, lan_on, "Go Lan 开/关与规则注入不一致");
                if lan_on {
                    let wg = rules
                        .iter()
                        .position(|r| {
                            r.get("ip_cidr").and_then(Value::as_array).is_some_and(|c| {
                                c.len() == 1 && c[0].as_str() == Some("10.0.0.1/32")
                            })
                        })
                        .expect("WG 服务端豁免缺失");
                    let tun = rules
                        .iter()
                        .position(|r| {
                            r.get("outbound")
                                .and_then(Value::as_str)
                                .is_some_and(|t| t.starts_with("go-lan-"))
                                && r.get("ip_cidr").is_some()
                        })
                        .expect("go-lan 隧道网段缺失");
                    assert!(wg < tun, "WG 服务端豁免必须先于 go-lan 隧道网段");
                }
            }
        }
    }

    /// 【APC4 任务1.4】route_exclude_address 公网过滤：私网/回环/链路本地/
    /// 组播一律拒绝，避免把局域网流量踢出 TUN。
    #[test]
    fn apc4_route_exclude_only_public_ipv4() {
        assert!(is_public_ipv4_cidr("8.129.0.0/16"));
        assert!(is_public_ipv4_cidr("223.5.5.5/32"));
        assert!(!is_public_ipv4_cidr("10.0.0.0/8"));
        assert!(!is_public_ipv4_cidr("172.16.0.0/12"));
        assert!(!is_public_ipv4_cidr("192.168.10.0/24"));
        assert!(!is_public_ipv4_cidr("127.0.0.1/32"));
        assert!(!is_public_ipv4_cidr("169.254.0.0/16"));
        assert!(!is_public_ipv4_cidr("224.0.0.0/4"));
        assert!(!is_public_ipv4_cidr("not-a-cidr"));
    }

    /// APP70 测试5：6 项禁改红线（MTU / stack / DNS 上游 / 节点协议 /
    /// Go Lan 网段 / AIM 探针）自动校验。
    #[test]
    fn app70_test5_six_red_lines_untouched() {
        let built = build(
            &app70_sub(),
            &[],
            RunMode::Tun,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-app70-t5"),
            &std::env::temp_dir().join("prism-cb-test-app70-t5/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        // 1) TUN MTU 锁定 1400（APP48 定稿值，严禁回退）；2) mixed 协议栈
        let tun = built.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == TUN_TAG)
            .expect("tun-in 缺失");
        assert_eq!(tun["mtu"].as_u64(), Some(1400), "TUN MTU 红线被改动");
        assert_eq!(tun["stack"].as_str(), Some("mixed"), "TUN 协议栈红线被改动");
        // 3) DNS 上游地址
        let servers = built.config["dns"]["servers"].as_array().unwrap();
        let addr = |tag: &str| {
            servers
                .iter()
                .find(|s| s["tag"].as_str() == Some(tag))
                .map(|s| s["address"].as_str().unwrap_or("").to_string())
                .unwrap_or_default()
        };
        assert_eq!(addr("dns-remote"), "https://8.8.8.8/dns-query");
        assert_eq!(addr("dns-direct"), "udp://223.5.5.5");
        assert_eq!(addr("dns-direct-backup"), "udp://119.29.29.29");
        assert_eq!(addr("dns-local"), "223.5.5.5");
        // 4) 代理节点协议保持 ss 原样
        let node = built.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"].as_str() == Some("HK1"))
            .expect("节点出站缺失");
        assert_eq!(node["type"].as_str(), Some("shadowsocks"));
        assert_eq!(node["server"].as_str(), Some("1.2.3.4"));
        assert_eq!(node["server_port"].as_u64(), Some(8388));
        // 5) 内置大陆网段清单不含私网段（不得侵占 Go Lan 网段）
        for cidr in CN_DIRECT_CIDRS {
            assert!(
                !cidr.starts_with("10.")
                    && !cidr.starts_with("192.168.")
                    && !(cidr.starts_with("172.16.")
                        || cidr.starts_with("172.17.")
                        || cidr.starts_with("172.18.")
                        || cidr.starts_with("172.19.")
                        || cidr.starts_with("172.2")),
                "内置大陆网段严禁包含私网段: {cidr}"
            );
        }
        assert!(CN_DIRECT_DOMAIN_SUFFIXES.contains(&"taobao.com"));
        assert!(CN_DIRECT_DOMAIN_SUFFIXES.contains(&"cn"));
        // 【APC4】规则模式：tun 必须下发 route_exclude_address（CN CIDR + 国内 DNS），
        // 且只允许公网段（私网/回环绝不能出现在排除列表）
        let excludes = tun["route_exclude_address"]
            .as_array()
            .expect("route_exclude_address 缺失");
        assert!(excludes.iter().any(|v| v.as_str() == Some("223.5.5.5/32")));
        assert!(excludes.iter().any(|v| v.as_str() == Some("8.129.0.0/16")));
        assert!(
            excludes
                .iter()
                .all(|v| is_public_ipv4_cidr(v.as_str().unwrap_or(""))),
            "route_exclude_address 混入非公网段"
        );
        // 6) AIM 探针规则仍固定 4 条且居首（并发/探测逻辑未改动）
        let rules = built.config["route"]["rules"].as_array().unwrap();
        for slot in 0..4 {
            assert_eq!(
                rules[slot]["inbound"][0].as_str(),
                Some(format!("aim-probe-in-{slot}").as_str()),
                "AIM 探针规则必须固定在 route.rules 前 4 条"
            );
            assert_eq!(
                rules[slot]["outbound"].as_str(),
                Some(format!("GO-AIM-PROBE-{slot}").as_str())
            );
        }
    }

    // ================= 【APP84】回归测试 =================

    /// APP84 任务1.1/1.3：构建期必须同步预解析节点域名（v0.4.13 改成纯缓存
    /// 后，节点3 的 18 个长域名节点在 iOS 扩展内全部 DEAD 0ms）；
    /// IPv4 模式下纯 IPv6 字面量节点必须被跳过，杜绝
    /// `dial udp [2607:...]:5021: no route to host`。
    #[test]
    fn app84_test1_sync_resolve_and_ipv6_filter() {
        let src = include_str!("config_builder.rs");
        assert!(
            src.contains("crate::core::go_lan::doh_resolve_node_hosts_ipv4(&node_hosts)"),
            "build() 必须同步调用 doh_resolve_node_hosts_ipv4"
        );
        // 用 concat! 拆开字面量，避免 include_str! 命中本测试自身的源码文本
        let old_call = concat!(
            "let mut node_ip_map = crate::core::go_lan::get_cached",
            "_node_hosts_ipv4(&node_hosts);"
        );
        assert!(!src.contains(old_call), "严禁退回只读空缓存的构建路径");

        let sub = vec![(
            "https://sub.example".into(),
            "订阅1".into(),
            "proxies:\n  - {name: V4, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}\n  - {name: V6, type: ss, server: '2607:5300:203:1d1e::1', port: 8388, cipher: aes-256-gcm, password: pw}\nproxy-groups:\n  - {name: 节点选择, type: select, proxies: [V4, V6]}\nrules:\n  - MATCH,节点选择\n".to_string(),
        )];
        let built = build(
            &sub,
            &[],
            RunMode::Tun,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-app84-t1"),
            &std::env::temp_dir().join("prism-cb-test-app84-t1/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");
        let outbounds = built.config["outbounds"].as_array().unwrap();
        assert!(
            outbounds.iter().any(|o| o["tag"].as_str() == Some("V4")),
            "IPv4 节点必须保留"
        );
        assert!(
            !outbounds.iter().any(|o| o["tag"].as_str() == Some("V6")),
            "IPv4 模式下纯 IPv6 字面量节点必须被过滤"
        );
        // 策略组成员不得残留悬空引用
        let group = outbounds
            .iter()
            .find(|o| o["tag"].as_str() == Some("节点选择"))
            .expect("策略组缺失");
        let members = group["outbounds"].as_array().unwrap();
        assert!(
            !members.iter().any(|m| m.as_str() == Some("V6")),
            "策略组必须同步剔除被过滤的节点"
        );
    }

    // ================= 【APP72】回归测试 =================

    /// APP72 测试1：Rust 与 iOS Swift 的大陆直连 / 海外域名清单逐项一致。
    #[test]
    fn app72_test1_cn_and_proxy_lists_match_ios_swift() {
        let swift = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/mobile-src/ios/PrismVPN/PacketTunnelProvider.swift"
        ))
        .expect("必须能读取 iOS PacketTunnelProvider.swift");

        let extract = |name: &str| -> Vec<String> {
            let marker = format!("private let {name}: [String] = [");
            let start = swift
                .find(&marker)
                .unwrap_or_else(|| panic!("Swift 缺少数组 {name}"));
            let rest = &swift[start + marker.len()..];
            let end = rest.find(']').expect("Swift 数组未闭合");
            rest[..end]
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with("//"))
                .flat_map(|l| l.split(','))
                .map(str::trim)
                .filter(|t| t.len() >= 2 && t.starts_with('"') && t.ends_with('"'))
                .map(|t| t[1..t.len() - 1].to_string())
                .collect()
        };

        assert_eq!(
            extract("cnDirectDomainSuffixes"),
            CN_DIRECT_DOMAIN_SUFFIXES
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
            "大陆域名后缀清单 Rust/Swift 必须 100% 一致"
        );
        assert_eq!(
            extract("cnDirectCIDRs"),
            CN_DIRECT_CIDRS
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
            "大陆 ip_cidr 清单 Rust/Swift 必须 100% 一致"
        );
        // 【v0.4.26 / ACP10 任务3】绝不允许 /6 /7 /8 超宽 APNIC 网段混入
        // 大陆直连清单，否则日本 / 韩国 / 澳洲等海外 IP 会被误伤为直连。
        const ACP10_REMOVED_CIDRS: &[&str] = &[
            "110.0.0.0/7",
            "112.0.0.0/6",
            "116.0.0.0/6",
            "120.0.0.0/6",
            "124.0.0.0/7",
            "182.0.0.0/8",
            "183.0.0.0/8",
            "218.0.0.0/7",
            "221.0.0.0/8",
            "222.0.0.0/8",
        ];
        for cidr in ACP10_REMOVED_CIDRS {
            assert!(
                !CN_DIRECT_CIDRS.contains(cidr),
                "CN_DIRECT_CIDRS 不得包含误伤海外 IP 的超宽网段 {cidr}"
            );
            assert!(
                !extract("cnDirectCIDRs").iter().any(|s| s == cidr),
                "Swift cnDirectCIDRs 不得包含误伤海外 IP 的超宽网段 {cidr}"
            );
        }
        assert_eq!(
            extract("proxyDomainSuffixes"),
            PROXY_DOMAIN_SUFFIXES
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
            "海外域名后缀清单 Rust/Swift 必须 100% 一致"
        );
        assert_eq!(
            extract("proxyDomainKeywords"),
            PROXY_DOMAIN_KEYWORDS
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
            "海外域名关键词清单 Rust/Swift 必须 100% 一致"
        );
    }

    /// APP72 测试3：大陆分流黄金顺序 / DNS 分流优先级 / 真实大陆 IP 命中。
    #[test]
    fn app72_test3_mainland_routing_golden_priority() {
        let settings = UserSettings {
            outbound_mode: OutboundMode::Rule,
            ..UserSettings::default()
        };
        let built = build(
            &app70_sub(),
            &[],
            RunMode::Tun,
            &settings,
            &std::env::temp_dir().join("prism-cb-test-app72-t3"),
            &std::env::temp_dir().join("prism-cb-test-app72-t3/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");

        let rules = built.config["route"]["rules"].as_array().unwrap();
        for slot in 0..4 {
            assert_eq!(
                rules[slot]["inbound"][0].as_str(),
                Some(format!("aim-probe-in-{slot}").as_str()),
                "AIM 探针规则必须固定在最前 4 条"
            );
        }
        let bypass = rules
            .iter()
            .position(|r| {
                r["ip_cidr"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|c| c == "223.5.5.5/32"))
            })
            .expect("直连 DNS 旁路缺失");
        let hijack = rules
            .iter()
            .position(|r| r["port"].as_u64() == Some(53))
            .expect("53 劫持缺失");
        assert!(bypass < hijack, "直连 DNS 旁路必须早于 53 劫持");

        let cn_domain = rules
            .iter()
            .position(|r| {
                r["outbound"] == "direct"
                    && r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == "taobao.com"))
            })
            .expect("大陆域名直连规则缺失");
        // 【APP76 任务1.2】黄金顺序断言：
        // ③ PROXY_DOMAIN（海外核心域名强制走 Proxy，如 google.com / googleapis.com）
        // 必须早于 ④ cn_domain（大陆域名直连）——彻底根除 googleapis.com 被
        // geosite:cn 里的 googleapis@cn 误配到 direct 的问题。
        let proxy_domain = rules.iter().position(|r| {
            r["outbound"].as_str().is_some_and(|o| o != "direct")
                && r["domain_suffix"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x == "googleapis.com"))
        });
        if let Some(pd) = proxy_domain {
            assert!(
                pd < cn_domain,
                "海外核心代理域名 PROXY 必须早于大陆域名直连"
            );
        }
        let cn_cidr = rules
            .iter()
            .position(|r| {
                r["outbound"] == "direct"
                    && r["ip_cidr"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == "58.144.0.0/16"))
            })
            .expect("大陆 ip_cidr 直连规则缺失");
        if let Some(foreign) = rules.iter().position(|r| r["geosite"] == "geolocation-!cn") {
            // 【APP76 任务1.2】所有域名规则必须早于 IP 规则：
            // cn_domain → foreign → cn_cidr（IP 兜底）
            assert!(cn_domain < foreign, "大陆域名直连必须早于海外域名代理");
            assert!(foreign < cn_cidr, "所有域名规则必须早于大陆 IP 兜底规则");
        }

        let dns_rules = built.config["dns"]["rules"].as_array().unwrap();
        let dns_any = dns_rules
            .iter()
            .position(|r| r["outbound"] == "any")
            .expect("dns.rules 缺少 outbound: any");
        assert_eq!(dns_rules[dns_any]["server"].as_str(), Some("dns-direct"));
        let dns_cn = dns_rules
            .iter()
            .position(|r| {
                r["server"] == "dns-direct"
                    && r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == "taobao.com"))
            })
            .expect("DNS 大陆后缀 → dns-direct 缺失");
        let dns_global = dns_rules
            .iter()
            .position(|r| r["clash_mode"] == "global")
            .expect("dns.rules 缺少 clash_mode: global");
        // 【v0.4.26 / ACP10 任务2.3】PROXY_DOMAIN 必须显式走 dns-remote，
        // dns-remote 为 https://8.8.8.8/dns-query 经主代理出境。
        let has_proxy_domain_to_remote = dns_rules.iter().any(|r| {
            r["server"] == "dns-remote"
                && r["domain_suffix"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x == "openai.com" || x == "google.com"))
        });
        assert!(
            has_proxy_domain_to_remote,
            "【v0.4.26 / ACP10】dns.rules 必须存在 PROXY_DOMAIN → dns-remote 的 domain_suffix 规则"
        );
        assert!(
            dns_any < dns_global && dns_global < dns_cn,
            "DNS 分流顺序必须为：直连上游 → global → 大陆后缀"
        );
        assert_eq!(built.config["dns"]["final"].as_str(), Some("dns-remote"));

        let to_u32 = |s: &str| -> u32 {
            let mut v = 0u32;
            for part in s.split('.') {
                v = (v << 8) | part.parse::<u32>().unwrap_or(0);
            }
            v
        };
        let contains = |cidr: &str, ip: u32| -> bool {
            let (net, bits) = cidr.split_once('/').expect("cidr 必须带前缀");
            let bits: u32 = bits.parse().unwrap_or(0);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            (to_u32(net) & mask) == (ip & mask)
        };
        for ip in [
            "14.116.241.17",
            "203.209.255.199",
            "58.144.143.17",
            // 【v0.4.26 / ACP10 任务3】116.0.0.0/6 已因误伤海外 IP 被移除，
            // 改用保留的 219.128.0.0/11 验证大陆直连仍生效。
            "219.129.74.1",
        ] {
            let ipv = to_u32(ip);
            assert!(
                CN_DIRECT_CIDRS.iter().any(|c| contains(c, ipv)),
                "{ip} 必须命中大陆直连网段"
            );
        }
    }

    /// 【v0.4.26 / ACP10 任务2】DNS 死锁与 Cloudflare Worker 兼容回归：
    /// - dns-direct / dns-direct-backup 必须显式 detour=direct；
    /// - dns-remote 必须是 https://8.8.8.8/dns-query；
    /// - route.rules 中公共 DNS IP 只拦截 853，绝不能拦 443；
    /// - dns.final 必须为 dns-remote。
    #[test]
    fn acp10_dns_deadlock_and_cloudflare_worker_compatibility() {
        let yaml = r#"
proxies:
  - {name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [HK1]}
rules:
  - MATCH,节点选择
"#;
        let built = build(
            &[("https://sub.example".into(), "订阅1".into(), yaml.into())],
            &[],
            RunMode::Tun,
            &UserSettings::default(),
            &std::env::temp_dir().join("prism-cb-test-acp10-dns"),
            &std::env::temp_dir().join("prism-cb-test-acp10-dns/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");

        let servers = built.config["dns"]["servers"].as_array().unwrap();
        let server = |tag: &str| {
            servers
                .iter()
                .find(|s| s["tag"].as_str() == Some(tag))
                .unwrap_or_else(|| panic!("missing DNS server {tag}"))
        };
        assert_eq!(server("dns-remote")["address"], "https://8.8.8.8/dns-query");
        assert_eq!(server("dns-direct")["detour"], "direct");
        assert_eq!(server("dns-direct-backup")["detour"], "direct");
        assert_eq!(built.config["dns"]["final"], "dns-remote");

        let route_rules = built.config["route"]["rules"].as_array().unwrap();
        let blocks_443 = route_rules.iter().any(|r| {
            let ports = r["port"]
                .as_array()
                .and_then(|a| a.iter().map(|v| v.as_u64()).collect::<Option<Vec<_>>>());
            let public_dns = r["ip_cidr"].as_array().is_some_and(|a| {
                a.iter().any(|v| {
                    matches!(
                        v.as_str(),
                        Some("8.8.8.8/32" | "8.8.4.4/32" | "1.1.1.1/32" | "1.0.0.1/32")
                    )
                })
            });
            public_dns && ports.is_some_and(|p| p.contains(&443))
        });
        assert!(!blocks_443, "公共 DNS IP 拦截规则只能拦 853，绝不能拦 443");
    }

    /// 【ACP7 任务1】本地手动节点（local://manual-nodes）：
    /// 合并落盘后必须并入节点出站 / GLOBAL / Proxy 选择组以及
    /// GO-AIM-PROBE-0..3 四个探针组；本地订阅刷新全程不发起 HTTP。
    #[test]
    fn acp7_manual_nodes_join_all_groups_without_http() {
        use crate::core::subscription::{
            MANUAL_SUB_URL, is_local_subscription, manual_nodes_text, merge_manual_nodes,
        };
        assert!(
            is_local_subscription(MANUAL_SUB_URL),
            "local:// 必须识别为本地订阅"
        );
        assert!(!is_local_subscription("https://airport.example/sub"));

        let base = std::env::temp_dir().join("prism-cb-test-acp7-manual");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let nodes = vec![
            serde_json::json!({
                "name": "手动A", "type": "ss", "server": "1.2.3.4", "port": 8388,
                "cipher": "aes-256-gcm", "password": "pw"
            }),
            serde_json::json!({
                "name": "手动B", "type": "trojan", "server": "example.com", "port": 443,
                "password": "pw", "tls": true
            }),
        ];
        let (touched, total) = merge_manual_nodes(&base, nodes.clone()).expect("合并手动节点");
        assert_eq!((touched, total), (2, 2));
        // 同名再次导入 → 原地覆盖，总数不变
        let (_, total2) = merge_manual_nodes(&base, vec![nodes[0].clone()]).expect("同名覆盖");
        assert_eq!(total2, 2, "同名节点必须原地覆盖而非追加");

        let text = manual_nodes_text(&base);
        assert!(text.contains("手动A") && text.contains("手动B"));

        let built = build(
            &[(MANUAL_SUB_URL.into(), "手动节点".into(), text)],
            &[],
            RunMode::Tun,
            &UserSettings::default(),
            &base,
            &base.join("kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("本地手动节点配置构建成功");

        let outbounds = built.config["outbounds"].as_array().expect("outbounds");
        for name in ["手动A", "手动B"] {
            assert!(
                outbounds.iter().any(|o| o["tag"].as_str() == Some(name)),
                "{name} 必须生成为独立出站"
            );
        }
        // GLOBAL / Proxy 选择组必须包含手动节点
        for group in ["GLOBAL", "Proxy"] {
            let Some(g) = outbounds.iter().find(|o| o["tag"].as_str() == Some(group)) else {
                continue;
            };
            let members: Vec<&str> = g["outbounds"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            for name in ["手动A", "手动B"] {
                assert!(
                    members.contains(&name),
                    "{group} 必须包含 {name}: {members:?}"
                );
            }
        }
        // GO-AIM-PROBE-0..3 四个探针组必须覆盖手动节点
        for slot in 0..4 {
            let tag = format!("GO-AIM-PROBE-{slot}");
            let g = outbounds
                .iter()
                .find(|o| o["tag"].as_str() == Some(tag.as_str()))
                .unwrap_or_else(|| panic!("缺少探针组 {tag}"));
            let members: Vec<&str> = g["outbounds"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            for name in ["手动A", "手动B"] {
                assert!(members.contains(&name), "{tag} 必须包含 {name}");
            }
        }
    }

    /// 审计回归测试：本地入站（mixedPort / allowLan）与高级（ipv6 / blockQuic）全链路落地校验
    #[test]
    fn audit_local_inbound_and_advanced_settings_landed() {
        // 1. 默认关闭 IPv6 / allowLan，自定义 mixedPort = 7890
        let s_off = UserSettings {
            mixed_port: 7890,
            allow_lan: false,
            ipv6: false,
            block_quic: false,
            ..UserSettings::default()
        };
        let built_off = build(
            &app70_sub(),
            &[],
            RunMode::Tun,
            &s_off,
            &std::env::temp_dir().join("prism-audit-off"),
            &std::env::temp_dir().join("prism-audit-off/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build s_off must succeed");

        let inbounds_off = built_off.config["inbounds"].as_array().unwrap();
        let mixed_off = inbounds_off
            .iter()
            .find(|i| i["tag"] == "mixed-in")
            .expect("mixed-in must exist");
        assert_eq!(mixed_off["listen"], "127.0.0.1");
        assert_eq!(mixed_off["listen_port"], 7890);

        let tun_off = inbounds_off
            .iter()
            .find(|i| i["type"] == "tun")
            .expect("tun must exist");
        assert_eq!(tun_off["address"], json!(["172.19.0.1/30"]));

        for srv in built_off.config["dns"]["servers"].as_array().unwrap() {
            if srv["tag"] != "dns-block" {
                assert_eq!(
                    srv["strategy"], "ipv4_only",
                    "ipv6=false 时所有 DNS server 必须为 ipv4_only: {srv}"
                );
            }
        }
        assert_eq!(built_off.config["dns"]["strategy"], "ipv4_only");

        // 2. 开启 allowLan + IPv6 + blockQuic
        let s_on = UserSettings {
            mixed_port: 10808,
            allow_lan: true,
            ipv6: true,
            block_quic: true,
            ..UserSettings::default()
        };
        let built_on = build(
            &app70_sub(),
            &[],
            RunMode::Tun,
            &s_on,
            &std::env::temp_dir().join("prism-audit-on"),
            &std::env::temp_dir().join("prism-audit-on/kernel"),
            "127.0.0.1:9090",
            "secret",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build s_on must succeed");

        let inbounds_on = built_on.config["inbounds"].as_array().unwrap();
        let mixed_on = inbounds_on
            .iter()
            .find(|i| i["tag"] == "mixed-in")
            .expect("mixed-in must exist");
        assert_eq!(mixed_on["listen"], "0.0.0.0");
        assert_eq!(mixed_on["listen_port"], 10808);

        let tun_on = inbounds_on
            .iter()
            .find(|i| i["type"] == "tun")
            .expect("tun must exist");
        assert_eq!(
            tun_on["address"],
            json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"]),
            "ipv6=true 时 TUN 必须接管 IPv6 地址"
        );

        let direct_on = built_on.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "direct")
            .expect("direct must exist");
        assert!(
            direct_on.get("domain_strategy").is_none(),
            "ipv6=true 时 direct 出站不得锁死 ipv4_only"
        );

        for srv in built_on.config["dns"]["servers"].as_array().unwrap() {
            if srv["tag"] != "dns-block" {
                assert_eq!(
                    srv["strategy"], "prefer_ipv4",
                    "ipv6=true 时 DNS server 必须允许返回 AAAA (prefer_ipv4): {srv}"
                );
            }
        }
        assert_eq!(built_on.config["dns"]["strategy"], "prefer_ipv4");

        // 3. 校验 blockQuic 在 PROXY_DOMAIN 与 geolocation-!cn 下的真实拦截顺序
        let rules_on = built_on.config["route"]["rules"].as_array().unwrap();
        let quic_idx = rules_on
            .iter()
            .position(|r| r.get("clash_mode").is_none() && r["outbound"] == "block" && r["protocol"] == "quic")
            .expect("quic block rule must exist");
        let udp443_idx = rules_on
            .iter()
            .position(|r| r.get("clash_mode").is_none() && r["outbound"] == "block" && r["network"] == "udp" && r["port"] == 443)
            .expect("udp/443 block rule must exist");
        let global_quic_idx = rules_on
            .iter()
            .position(|r| r["clash_mode"] == "global" && r["outbound"] == "block" && r["protocol"] == "quic")
            .expect("global quic block rule must exist");
        let global_udp443_idx = rules_on
            .iter()
            .position(|r| r["clash_mode"] == "global" && r["outbound"] == "block" && r["network"] == "udp" && r["port"] == 443)
            .expect("global udp/443 block rule must exist");
        let global_all_idx = rules_on
            .iter()
            .position(|r| r["clash_mode"] == "global" && r["outbound"] == "GLOBAL" && r.get("network").is_none())
            .expect("unconditional global catch-all must exist");
        assert!(
            global_quic_idx < global_udp443_idx && global_udp443_idx < global_all_idx,
            "block_quic=true 时全局 QUIC/UDP443 阻断必须紧邻在无条件 global → GLOBAL 之前，避免 UDP 漏出全局模式"
        );
        let foreign_idx = rules_on
            .iter()
            .position(|r| r["geosite"] == "geolocation-!cn")
            .expect("geolocation-!cn rule must exist");
        assert!(
            udp443_idx < foreign_idx,
            "QUIC/UDP443 阻断必须位于 geolocation-!cn 之前，防止海外 QUIC 被提前转发到代理"
        );
        // 在 quic_idx 之前的 PROXY_DOMAIN 规则必须限定 network=tcp，不得吞掉 UDP/443
        for r in &rules_on[..quic_idx] {
            let is_proxy_domain = r["domain_suffix"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == "youtube.com"));
            if is_proxy_domain {
                assert_eq!(
                    r["network"], "tcp",
                    "block_quic=true 时前置 PROXY_DOMAIN 规则必须限定 tcp，放行 UDP/443 进入 QUIC 阻断"
                );
            }
        }
    }

    #[test]
    fn compact_adjacent_route_rules_preserves_order_and_merges_only_adjacent() {
        let input = vec![
            json!({ "domain_suffix": ["a.com"], "outbound": "Proxy" }),
            json!({ "domain_suffix": ["b.com", "a.com"], "outbound": "Proxy" }),
            json!({ "domain_suffix": ["cn.com"], "outbound": "direct" }),
            json!({ "domain_suffix": ["c.com"], "outbound": "Proxy" }),
            json!({ "domain_suffix": ["d.com"], "network": "tcp", "outbound": "Proxy" }),
            json!({ "ip_cidr": ["1.1.1.1/32"], "outbound": "direct" }),
            json!({ "ip_cidr": ["2.2.2.2/32"], "outbound": "direct" }),
        ];
        let out = compact_adjacent_route_rules(input);
        assert_eq!(out.len(), 5);
        assert_eq!(
            out[0],
            json!({ "domain_suffix": ["a.com", "b.com"], "outbound": "Proxy" })
        );
        assert_eq!(
            out[1],
            json!({ "domain_suffix": ["cn.com"], "outbound": "direct" })
        );
        assert_eq!(
            out[2],
            json!({ "domain_suffix": ["c.com"], "outbound": "Proxy" })
        );
        assert_eq!(
            out[3],
            json!({ "domain_suffix": ["d.com"], "network": "tcp", "outbound": "Proxy" })
        );
        assert_eq!(
            out[4],
            json!({ "ip_cidr": ["1.1.1.1/32", "2.2.2.2/32"], "outbound": "direct" })
        );
    }

    #[test]
    fn go_lan_ddns_hostname_emits_domain_rule_and_never_invalid_ip_cidr() {
        let dir = std::env::temp_dir().join(format!(
            "prism_golan_ddns_guard_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let work = dir.join("work");
        let _ = std::fs::create_dir_all(&work);
        let profile = (
            "https://sub.example.com".to_string(),
            "Sub".to_string(),
            "proxies:\n  - {name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [HK1]}\nrules:\n  - MATCH,Proxy\n".to_string(),
        );
        let mut go_lan = crate::core::go_lan::GoLanSettings::default();
        go_lan.enabled = true;
        go_lan.lan_cidrs = vec!["192.168.10.0/24".to_string()];
        go_lan.wg_config = Some(crate::core::go_lan::WgManualConfig {
            server: "ddns-offline-test.invalid".to_string(),
            server_port: 51821,
            private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".to_string(),
            peer_public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".to_string(),
            pre_shared_key: None,
            local_ip: "10.196.0.2/24".to_string(),
            mtu: 1420,
        });

        let built = build(
            &[profile],
            &[],
            RunMode::Tun,
            &UserSettings::default(),
            &dir,
            &work,
            "127.0.0.1:9090",
            "",
            &go_lan,
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("DDNS Go Lan 构建不应失败");

        let rules = built.config["route"]["rules"].as_array().unwrap();
        // 严禁任何 ip_cidr 中出现非 IP 域名（根治 netip.ParsePrefix("ishow.indevs.in/32") 崩溃）
        for rule in rules {
            if let Some(cidrs) = rule.get("ip_cidr").and_then(|v| v.as_array()) {
                for cidr in cidrs {
                    let s = cidr.as_str().unwrap_or("");
                    assert!(
                        !s.contains("ddns-offline-test.invalid"),
                        "绝不能把 DDNS 域名塞入 ip_cidr: {rule:?}"
                    );
                }
            }
        }
        assert!(
            rules.iter().any(|r| {
                r["outbound"] == "direct"
                    && r["domain"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|d| d == "ddns-offline-test.invalid"))
            }),
            "未解析的 Go Lan DDNS 域名必须生成 domain → direct 豁免规则"
        );
        let dns_rules = built.config["dns"]["rules"].as_array().unwrap();
        assert!(
            dns_rules.iter().any(|r| {
                r["server"] == "dns-direct"
                    && r["domain"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|d| d == "ddns-offline-test.invalid"))
            }),
            "未解析的 Go Lan DDNS 域名必须走 dns-direct 解析"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_same_outbound_merges_interleaved_prunes_redundant_and_orders_domains_before_ip() {
        let input = vec![
            json!({ "ip_cidr": ["91.108.4.0/22"], "outbound": "Proxy" }),
            json!({ "domain": ["www.google.com", "exact.only.dev"], "outbound": "Proxy" }),
            json!({ "domain_suffix": ["sub.google.com", "google.com"], "outbound": "Proxy" }),
            json!({ "domain_keyword": ["googleapis", "google"], "outbound": "Proxy" }),
            json!({ "ip_cidr": ["149.154.160.0/20"], "outbound": "Proxy" }),
            json!({ "geosite": "openai", "outbound": "Proxy" }),
            json!({ "geosite": "anthropic", "outbound": "Proxy" }),
            json!({ "domain_suffix": ["baidu.com"], "outbound": "direct" }),
            json!({ "domain_suffix": ["after-barrier.com"], "outbound": "Proxy" }),
        ];
        let out = compact_adjacent_route_rules(input);

        // Proxy 块合并为 5 条且零 DNS 规则全部先于 ip_cidr；direct 屏障严格隔开后续 Proxy 块
        assert_eq!(out.len(), 7);
        assert_eq!(
            out[0],
            json!({ "domain": ["exact.only.dev"], "outbound": "Proxy" })
        );
        assert_eq!(
            out[1],
            json!({ "domain_suffix": ["google.com"], "outbound": "Proxy" })
        );
        assert_eq!(
            out[2],
            json!({ "geosite": ["openai", "anthropic"], "outbound": "Proxy" })
        );
        assert_eq!(
            out[3],
            json!({ "domain_keyword": ["google"], "outbound": "Proxy" })
        );
        assert_eq!(
            out[4],
            json!({ "ip_cidr": ["91.108.4.0/22", "149.154.160.0/20"], "outbound": "Proxy" })
        );
        assert_eq!(
            out[5],
            json!({ "domain_suffix": ["baidu.com"], "outbound": "direct" })
        );
        assert_eq!(
            out[6],
            json!({ "domain_suffix": ["after-barrier.com"], "outbound": "Proxy" })
        );
    }

    #[test]
    fn parse_rule_line_normalizes_domains_cidrs_ports_ranges_geoip_lan_and_regex() {
        let apply = |s: &str| map_ref(s);
        let mut warnings = Vec::new();

        let r1 = parse_rule_line("DOMAIN-SUFFIX,+.Google.COM.,Proxy", &apply, &mut warnings);
        assert_eq!(
            r1.rule,
            Some(json!({ "domain_suffix": ["google.com"], "outbound": "Proxy" }))
        );

        let r2 = parse_rule_line("DOMAIN,WWW.Example.Org.,DIRECT", &apply, &mut warnings);
        assert_eq!(
            r2.rule,
            Some(json!({ "domain": ["www.example.org"], "outbound": "direct" }))
        );

        let r3 = parse_rule_line("DOMAIN-REGEX,^ads\\..*,REJECT", &apply, &mut warnings);
        assert_eq!(
            r3.rule,
            Some(json!({ "domain_regex": ["^ads\\..*"], "outbound": "block" }))
        );

        let r4 = parse_rule_line("IP-CIDR,1.2.3.4,DIRECT,no-resolve", &apply, &mut warnings);
        assert_eq!(
            r4.rule,
            Some(json!({ "ip_cidr": ["1.2.3.4/32"], "outbound": "direct" }))
        );

        let r5 = parse_rule_line("GEOIP,LAN,DIRECT", &apply, &mut warnings);
        assert_eq!(
            r5.rule,
            Some(json!({ "ip_is_private": true, "outbound": "direct" }))
        );

        let r6 = parse_rule_line("GEOIP,CN,DIRECT", &apply, &mut warnings);
        assert_eq!(
            r6.rule,
            Some(json!({ "geoip": "cn", "outbound": "direct" }))
        );

        let r7 = parse_rule_line("DST-PORT,8000-8080,DIRECT", &apply, &mut warnings);
        assert_eq!(
            r7.rule,
            Some(json!({ "port_range": ["8000:8080"], "outbound": "direct" }))
        );

        let r8 = parse_rule_line("NETWORK,UDP,DIRECT", &apply, &mut warnings);
        assert_eq!(
            r8.rule,
            Some(json!({ "network": "udp", "outbound": "direct" }))
        );

        // 注释行静默跳过不产生警告
        let w_before = warnings.len();
        assert!(
            parse_rule_line("# comment line", &apply, &mut warnings)
                .rule
                .is_none()
        );
        assert_eq!(warnings.len(), w_before);

        // 非法端口 / 非法 CIDR / 非法正则必须拦截并告警，绝不输出损坏规则
        assert!(
            parse_rule_line("DST-PORT,0,DIRECT", &apply, &mut warnings)
                .rule
                .is_none()
        );
        assert!(
            parse_rule_line("IP-CIDR,bad-cidr,DIRECT", &apply, &mut warnings)
                .rule
                .is_none()
        );
        assert!(
            parse_rule_line("DOMAIN-REGEX,[unclosed,REJECT", &apply, &mut warnings)
                .rule
                .is_none()
        );
        assert_eq!(warnings.len(), w_before + 3);
    }

    #[test]
    fn custom_domain_rules_sync_to_dns_dangling_outbound_repaired_and_v2ex_proxied() {
        assert!(!CN_DIRECT_DOMAIN_SUFFIXES.contains(&"v2ex.com"));
        assert!(PROXY_DOMAIN_SUFFIXES.contains(&"v2ex.com"));

        let dir = std::env::temp_dir().join(format!(
            "prism_routing_opt_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let work = dir.join("work");
        let _ = std::fs::create_dir_all(&work);
        let profile = (
            "https://sub.example.com".to_string(),
            "Sub".to_string(),
            "proxies:\n  - {name: HK1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [HK1]}\nrules:\n  - DOMAIN-SUFFIX,orphan.example,NonExistentGroup\n  - MATCH,Proxy\n".to_string(),
        );
        let custom = vec![
            "DOMAIN-SUFFIX,corp.internal.example,DIRECT".to_string(),
            "DOMAIN-SUFFIX,ads.custom.example,REJECT".to_string(),
            "DOMAIN-SUFFIX,overseas.custom.example,Proxy".to_string(),
        ];
        let built = build(
            &[profile],
            &custom,
            RunMode::Tun,
            &UserSettings::default(),
            &dir,
            &work,
            "127.0.0.1:9090",
            "",
            &crate::core::go_lan::GoLanSettings::default(),
            &crate::core::go_cus::GoCusSettings::default(),
        )
        .expect("build must succeed");

        // 1. DNS reverse_mapping 与 cache_capacity 启用
        assert_eq!(built.config["dns"]["reverse_mapping"], json!(true));
        assert!(
            built.config["dns"]["cache_capacity"].as_u64().unwrap_or(0) >= 1024,
            "dns.cache_capacity 必须启用且 >= 1024"
        );

        // 2. 自定义域名规则已同步到 dns.rules（直连→dns-direct、阻断→reject、代理→dns-remote）
        let dns_rules = built.config["dns"]["rules"].as_array().unwrap();
        let dirc = dns_rules
            .iter()
            .position(|r| r["clash_mode"] == "direct")
            .unwrap();
        let cn_dns = dns_rules
            .iter()
            .position(|r| {
                r["server"] == "dns-direct"
                    && r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == "taobao.com"))
            })
            .unwrap();
        let custom_direct_pos = dns_rules
            .iter()
            .position(|r| {
                r["server"] == "dns-direct"
                    && r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == "corp.internal.example"))
            })
            .expect("自定义直连域名必须同步至 dns-direct");
        let custom_block_pos = dns_rules
            .iter()
            .position(|r| {
                r["action"] == "reject"
                    && r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == "ads.custom.example"))
            })
            .expect("自定义拦截域名必须同步至 DNS reject");
        let custom_proxy_pos = dns_rules
            .iter()
            .position(|r| {
                r["server"] == "dns-remote"
                    && r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == "overseas.custom.example"))
            })
            .expect("自定义代理域名必须同步至 dns-remote");
        assert!(dirc < custom_direct_pos && custom_direct_pos < cn_dns);
        assert!(dirc < custom_block_pos && custom_block_pos < cn_dns);
        assert!(dirc < custom_proxy_pos && custom_proxy_pos < cn_dns);

        // 3. 悬空出站标签 NonExistentGroup 已被安全修复到 Proxy，杜绝启动崩溃
        let route_rules = built.config["route"]["rules"].as_array().unwrap();
        assert!(
            !route_rules
                .iter()
                .any(|r| r["outbound"] == "NonExistentGroup"),
            "路由规则不得残留无效出站标签"
        );
        assert!(
            route_rules.iter().any(|r| {
                r["outbound"] == "Proxy"
                    && r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == "orphan.example"))
            }),
            "悬空出站规则必须自动回落到 Proxy"
        );
        // 4. 控制面域名 prism.sarl 必须直连解析（与 route.rules 的 direct 对齐），防 DoH EOF
        assert!(
            dns_rules.iter().any(|r| {
                r["server"] == "dns-direct"
                    && r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == "prism.sarl"))
            }),
            "prism.sarl 必须写入 dns-direct 规则"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tun_interface_name_omitted_on_macos_and_android() {
        assert_eq!(
            super::tun_interface_name_for_target("macos"),
            None,
            "macOS Darwin utun 禁止写入非 utun[0-9]* 网卡名，必须省略由内核自动分配 utunN"
        );
        assert_eq!(
            super::tun_interface_name_for_target("android"),
            None,
            "Android TUN 由 VpnService 提供 fd，必须省略 interface_name"
        );
        assert_eq!(
            super::tun_interface_name_for_target("windows"),
            Some("prism-tun")
        );
        assert_eq!(
            super::tun_interface_name_for_target("linux"),
            Some("prism-tun")
        );
        assert_eq!(
            super::tun_interface_name_for_target("ios"),
            Some("prism-tun"),
            "iOS 保持既定配置契约不变，零影响移动端"
        );

        let yaml = r#"
proxies:
  - { name: HK-1, type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: pass }
proxy-groups:
  - { name: Proxy, type: select, proxies: [HK-1] }
rules:
  - MATCH,Proxy
"#;
        let dir = std::env::temp_dir().join("prism-tun-iface-test");
        let _ = std::fs::create_dir_all(&dir);
        let built = build(
            &[("https://example.com/sub".into(), "Sub".into(), yaml.into())],
            &[],
            RunMode::Tun,
            &UserSettings::default(),
            &dir,
            &dir,
            "127.0.0.1:9090",
            "",
            &Default::default(),
            &Default::default(),
        )
        .expect("TUN 配置构建失败");
        let tun = built.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == TUN_TAG)
            .expect("tun-in 缺失");
        assert_eq!(
            tun.get("interface_name").and_then(|v| v.as_str()),
            super::tun_interface_name_for_target(std::env::consts::OS)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归测试：从任意出站模式（规则 / 全局 / 直连）启动后，无需重启内核即可实时热切至任意其他模式，
    /// 且启用了 RDRC 缓存与去重 L3 排除路由。
    #[test]
    fn three_mode_hot_switch_and_efficiency_invariants() {
        let yaml = r#"
proxies:
  - { name: HK-1, type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: pass }
proxy-groups:
  - { name: Proxy, type: select, proxies: [HK-1] }
rules:
  - MATCH,Proxy
"#;
        let dir = std::env::temp_dir().join("prism-hot-switch-invariants-test");
        let _ = std::fs::create_dir_all(&dir);
        for (mode, expected_default) in [
            (OutboundMode::Rule, "rule"),
            (OutboundMode::Global, "global"),
            (OutboundMode::Direct, "direct"),
        ] {
            let settings = UserSettings {
                outbound_mode: mode,
                ..UserSettings::default()
            };
            let built = build(
                &[("https://example.com/sub".into(), "Sub".into(), yaml.into())],
                &[],
                RunMode::Tun,
                &settings,
                &dir,
                &dir,
                "127.0.0.1:9090",
                "secret",
                &Default::default(),
                &Default::default(),
            )
            .expect("build must succeed");

            assert_eq!(
                built.config["experimental"]["clash_api"]["default_mode"].as_str(),
                Some(expected_default)
            );
            // 任何初始模式下 route.final 与 final_group 都必须保持 Proxy，杜绝「直连/全局启动后热切规则失效」
            assert_eq!(built.config["route"]["final"].as_str(), Some("Proxy"));
            assert_eq!(built.final_group, "Proxy");
            assert_eq!(
                built.config["experimental"]["cache_file"]["store_rdrc"].as_bool(),
                Some(true)
            );
            let rules = built.config["route"]["rules"].as_array().unwrap();
            assert!(rules.iter().any(|r| r["clash_mode"] == "direct" && r["outbound"] == "direct"));
            assert!(rules.iter().any(|r| r["clash_mode"] == "global" && r["outbound"] == "GLOBAL"));
            // 必须显式注册 clash_mode: "rule"，确保无论以何种 default_mode 启动，
            // 内核 mode-list 始终包含 ["rule","direct","global"]，PATCH /configs {"mode":"rule"} 永不静默忽略
            assert!(rules.iter().any(|r| r["clash_mode"] == "rule" && r["outbound"] == "Proxy"));
            assert!(rules.iter().any(|r| {
                r["outbound"] == "Proxy"
                    && r["ip_cidr"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == "8.8.8.8/32"))
            }));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inbound_options_strictly_compatible_with_v1_11_schema() {
        let dir = std::env::temp_dir().join(format!(
            "prism-inbound-schema-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let yaml = r#"
proxies:
  - name: JP-1
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-128-gcm
    password: secret
"#;
        let allowed_mixed: HashSet<&str> = [
            "type",
            "tag",
            "listen",
            "listen_port",
            "sniff",
            "sniff_override_destination",
            "sniff_timeout",
        ]
        .into_iter()
        .collect();
        let allowed_tun: HashSet<&str> = [
            "type",
            "tag",
            "address",
            "mtu",
            "auto_route",
            "stack",
            "sniff",
            "sniff_override_destination",
            "sniff_timeout",
            "udp_timeout",
            "strict_route",
            "interface_name",
            "route_exclude_address",
        ]
        .into_iter()
        .collect();

        for run_mode in [RunMode::SystemProxy, RunMode::Tun] {
            for outbound_mode in [OutboundMode::Rule, OutboundMode::Global, OutboundMode::Direct] {
                for (allow_lan, ipv6) in [(false, false), (true, true)] {
                    let settings = UserSettings {
                        outbound_mode,
                        allow_lan,
                        ipv6,
                        ..UserSettings::default()
                    };
                    let built = build(
                        &[("https://example.com/sub".into(), "Sub".into(), yaml.into())],
                        &[],
                        run_mode,
                        &settings,
                        &dir,
                        &dir,
                        "127.0.0.1:9090",
                        "secret",
                        &Default::default(),
                        &Default::default(),
                    )
                    .expect("build must succeed");

                    let inbounds = built.config["inbounds"].as_array().expect("inbounds array");
                    assert!(!inbounds.is_empty());
                    for (idx, inbound) in inbounds.iter().enumerate() {
                        let obj = inbound.as_object().expect("inbound must be JSON object");
                        let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
                        let allowlist = match kind {
                            "mixed" => &allowed_mixed,
                            "tun" => &allowed_tun,
                            other => panic!("unexpected inbound[{idx}] type `{other}`"),
                        };
                        for key in obj.keys() {
                            assert!(
                                allowlist.contains(key.as_str()),
                                "inbounds[{idx}] ({kind}) 包含未列入 v1.11.15 白名单的字段 `{key}`"
                            );
                        }
                    }
                    let raw = serde_json::to_string(&built.config).unwrap();
                    assert!(
                        !raw.contains("\"reuse_addr\""),
                        "v1.11.15 严格解析器不支持 inbound 字段 reuse_addr"
                    );
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
