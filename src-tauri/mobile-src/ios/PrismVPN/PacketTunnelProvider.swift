import Foundation
import NetworkExtension
import Network
import Darwin

private let prismAppGroupID = "group.com.prism.proxy"
private var prismProviderRef: PacketTunnelProvider?

/// 【APP34】本地混合入站端口（Rust config_builder 始终注入 mixed-in@127.0.0.1）。
/// 外层 NEProxySettings 与配置清洗兜底必须使用同一端口，Safari/WebKit
/// 的 HTTP/HTTPS 请求才会 100% 进入内核并从 go-lan-home 直达内网 Web 服务。
private let prismMixedPort = 2080

/// 【APP70 任务2.2】内置中国大陆核心域名后缀（与 config_builder.rs 的
/// CN_DIRECT_DOMAIN_SUFFIXES 保持 100% 同步）。iOS 扩展剥离 geosite: cn
/// 与订阅内联规则后，国内域名仍能在 dns.rules / route.rules 命中
/// dns-direct / direct，杜绝 `gw.alicdn.com -> dial tcp 172.64.229.88:443
/// network is unreachable` 与国内站点数秒卡顿。
private let cnDirectDomainSuffixes: [String] = [
    "cn", "xn--fiqs8s", "xn--55qx5d", "xn--io0a7i",
    "baidu.com", "bdstatic.com", "baidupcs.com",
    "qq.com", "weixin.qq.com", "weixinbridge.com", "wechat.com", "tenpay.com",
    "gtimg.cn", "gtimg.com", "qpic.cn", "qlogo.cn", "myqcloud.com", "tencent.com",
    "tencent-cloud.net",
    "taobao.com", "tmall.com", "alicdn.com", "aliyun.com", "aliyuncs.com",
    "alipay.com", "alipayobjects.com", "alibaba.com", "alibaba-inc.com",
    "dingtalk.com", "goofish.com", "tbcache.com", "mmstat.com", "youku.com",
    "ucweb.com", "amap.com",
    "jd.com", "360buyimg.com", "jdcloud.com",
    "bilibili.com", "hdslb.com", "biliapi.net", "biliapi.com", "bilivideo.com",
    "douyin.com", "douyincdn.com", "byteimg.com", "bytedance.com", "toutiao.com",
    "snssdk.com", "pstatp.com", "volces.com", "feishu.cn",
    "xiaohongshu.com", "xhscdn.com", "kuaishou.com", "yximgs.com",
    "163.com", "126.com", "126.net", "127.net", "netease.com",
    "sina.com.cn", "weibo.com", "weibocdn.com", "sinaimg.cn",
    "meituan.com", "meituan.net", "dianping.com", "dpfile.com",
    "pinduoduo.com", "yangkeduo.com", "pddugc.com",
    "xiaomi.com", "mi.com", "miui.com", "huawei.com", "vmall.com", "hicloud.com",
    "dbankcdn.com",
    "zhihu.com", "zhimg.com", "csdn.net", "juejin.cn", "gitee.com", "oschina.net",
    "ctrip.com", "12306.cn", "didiglobal.com", "didichuxing.com",
    "apple.com", "icloud.com", "icloud.com.cn", "icloud-content.com", "mzstatic.com",
    "cdn-apple.com", "aaplimg.com",
    // 【APP71 任务7】扩充：主流非 .cn 后缀的大陆服务 / CDN / 云厂商域名。
    // 必须与 config_builder.rs 的 CN_DIRECT_DOMAIN_SUFFIXES 100% 同步
    //（含顺序），否则 iOS 侧大陆站点仍会绕行海外节点导致首包数秒延迟。
    // 百度生态
    "baiducontent.com", "bdimg.com", "bdurl.net", "baidustatic.com",
    "bcebos.com", "yunjiasu-cdn.net", "baifubao.com",
    // 腾讯生态扩展
    "weixin.com", "foxmail.com", "tencent.cn", "tencent-cloud.com",
    "qcloud.com", "qcloudimg.com", "tencentcloudapi.com",
    "tencentmusic.com", "qqmusic.com", "kugou.com", "kuwo.cn", "weiyun.com",
    "dnspod.cn", "dnspod.com",
    // 阿里生态扩展
    "alibabacloud.com", "aliyuncdn.com", "aliuser.com", "cnzz.com", "umeng.com",
    "alipay-eco.com",
    // 字节生态扩展
    "ixigua.com", "douyinvod.com", "douyinstatic.com", "amemv.com", "feishucdn.com",
    // 网易生态扩展
    "netease.im", "youdao.com", "163yun.com", "neteasegames.com", "lofter.com",
    // 门户 / 视频 / 音乐
    "sina.cn", "sina.com", "sohu.com", "ifeng.com",
    "iqiyi.com", "qiyi.com", "qy.net", "mgtv.com", "pptv.com", "letv.com", "le.com",
    // 社区 / 生活 / 出行 / 招聘 / 电商扩展
    "douban.com", "doubanio.com", "58.com", "anjuke.com", "lianjia.com", "ke.com",
    "zhaopin.com", "51job.com", "zhipin.com", "bosszhipin.com", "lagou.com",
    "ele.me", "elemecdn.com", "smzdm.com", "hupu.com",
    "qunar.com", "ly.com", "tuniu.com", "autonavi.com",
    "sf-express.com", "unionpay.com", "unionpaysecure.com", "21cn.com",
    // 对象存储 / 云 CDN
    "qiniu.com", "qiniucdn.com", "qnssl.com", "clouddn.com", "upyun.com",
    // 开发 / 工具
    "cnblogs.com", "51cto.com", "chinaz.com", "runoob.com",
    // 【APP72 任务3.2】补齐高频大陆域名（与 Rust 100% 同步）
    "1688.com", "servicewechat.com", "douyinpic.com", "volcengine.com",
    "zjcdn.com", "gifshow.com", "jcloudcs.com", "jdpay.com", "pddpic.com",
    "sankuai.com", "xiaomi.net", "honor.com", "oppo.com", "vivo.com",
    "coloros.com", "acgvideo.com", "bilivideo.cn", "71.am", "cainiao.com",
    "fliggy.com", "nga.cn", "music.163.com", "ydstatic.com",
    "ccb.com", "abchina.com", "cmbchina.com", "bankcomm.com", "psbc.com",
    "95516.com", "apple-cloudkit.com",
    // 【APP79 任务3.3】补齐政务 / 教育 / 民生 / 银行高频后缀
    //（与 Rust CN_DIRECT_DOMAIN_SUFFIXES 100% 同序同步）
    "gov.cn", "edu.cn", "org.cn", "net.cn", "com.cn", "ac.cn",
    "icbc.com.cn", "bankofchina.com", "boc.cn", "cebbank.com", "citicbank.com",
    "pingan.com", "pingan.com.cn", "spdb.com.cn", "cib.com.cn", "cmbc.com.cn",
    "hxbank.com.cn", "gf.com.cn", "eastmoney.com", "10jqka.com.cn",
    "snowballfinance.com", "xueqiu.com",
    // 音视频 / 直播 / 音乐 / 阅读
    "douyu.com", "douyucdn.cn", "huya.com", "msstatic.com", "yy.com",
    "miguvideo.com", "migu.cn", "ximalaya.com", "xmcdn.com",
    "acfun.cn", "aixifan.com",
    "jjwxc.net", "qidian.com", "yuewen.com", "zongheng.com",
    // 电商 / 快递 / 出行 / 本地生活
    "dewu.com", "poizon.com", "shizhuang-inc.com", "vip.com", "appsimg.com",
    "suning.com", "suning.cn", "dangdang.com", "freshippo.com",
    "luckincoffee.com", "heytea.com",
    "sto.cn", "yto.net.cn", "zto.com", "jtexpress.com.cn",
    "hellobike.com", "t3go.cn", "caocaokeji.cn", "12306.com",
    "umetrip.com", "variflight.com",
    // 办公 / 协同 / 游戏 / 手机生态 / CDN
    "wps.cn", "wps.com", "kdocs.cn", "kingsoft.com", "ksyun.com", "ksyungslb.com",
    "wemeet.tencent.com", "voovmeeting.com", "yuque.com", "nlark.com",
    "dingtalkapps.com",
    "mihoyo.com", "hoyoverse.com", "hypergryph.com", "tapimg.com", "taptap.cn",
    "meizu.com", "flyme.cn", "oneplus.com", "realme.com", "lenovo.com.cn",
    "chinacache.com", "chinacache.net", "wangsu.com", "wsglb0.com",
    // 【APP80 任务2.3】导航 / 打车 / 航班 / 音乐长尾域名补全
    //（与 Rust CN_DIRECT_DOMAIN_SUFFIXES 100% 同序同步）
    "gaode.com", "amapauto.com", "a-map.cn", "baidumap.com", "daohang.qq.com",
    "navinfo.com", "careland.com.cn", "ovital.com",
    "udache.com", "xiaojukeji.com", "huaxiaozhu.com", "didapinche.com",
    "saicmobility.com", "122.gov.cn",
    "y.qq.com", "music.qq.com", "kugou.net", "kgimg.com", "koowo.com",
    "wesingapp.com", "music.126.net", "qishui.com", "sodamusic.com",
    "douyinmusic.com", "bodianmusic.com", "taihe.com", "91q.com",
    "qianqian.com", "qingting.fm", "qtfm.cn", "lizhi.fm", "lizhicdn.com",
    "missevan.com", "maoer.com", "lrts.me", "changba.com",
    // 高频大陆 App / CDN / 国产 AI 与生活服务补全（与 Rust CN_DIRECT_DOMAIN_SUFFIXES 100% 同步）
    "qcloudcdn.com", "myapp.com", "sogou.com",
    "bytedns.com", "bytetos.com", "bytegoofy.com", "zijieapi.com",
    "toutiaocdn.com", "toutiaoimg.com", "iesdouyin.com", "douyinliving.com",
    "taobaocdn.com", "alicloud.com",
    "360buy.com", "jcloudimg.com", "xhscdn.net",
    "kuaishouzt.com", "kwimgs.com", "ksapisrv.com",
    "biligame.com", "biliimg.com",
    "deepseek.com", "doubao.com", "baichuan-ai.com",
    "kuaidi100.com", "yundaex.com", "chaoxing.com", "miyoushe.com",
    // 【v0.4.42】增强中国大陆直连：国产 AI / 全网主流 CDN 调度域 / 车企手机 / Steam 国内下载 / 金融出行社区（与 Rust 100% 同序同步）
    "kimi.ai", "kimi.com", "qwen.ai", "tongyi.com", "qianwen.com",
    "minimaxi.com", "hailuoai.com", "lingyiwanwu.com", "stepfun.com",
    "yuanbao.tencent.com", "hunyuan.tencent.com", "yiyan.baidu.com",
    "cdngslb.com", "alikunlun.com", "alikunlun.net", "kunlun.com",
    "kunlunca.com", "kunlungr.com", "kunlunle.com", "kunlunno.com",
    "kunlunpi.com", "kunlunra.com", "kunlunsa.com", "kunlunsl.com",
    "kunlunar.com", "kunlunhuf.com",
    "alibabausercontent.com", "alicdn.net", "aliyun-inc.com", "alipan.com",
    "aliyundrive.com", "antgroup.com", "antfin.com", "alipaydns.com",
    "taopiaopiao.com", "alitrip.com", "hichina.com",
    "cdntips.com", "cdntips.net", "dnsv1.com", "tcdnvod.com", "spcdntip.com",
    "smtcdns.com", "smtcdns.net", "tencentyun.com", "tencentcs.com",
    "qzone.com", "qqmail.com", "wechatos.net", "igamecj.com",
    "bytedance.net", "bytedns1.com", "bytednsdoc.com", "bytecdntp.com",
    "byteeffecttos.com", "bytegecko.com", "bytemastatic.com", "byteacctimg.com",
    "bytescm.com",
    "toutiaocloud.com", "toutiaocloud.net", "toutiaopage.com", "toutiaostatic.com",
    "toutiaovod.com", "douyinact.com", "douyincdn.net", "huoshan.com", "jianying.com",
    "fanqienovel.com", "fqnovel.com", "dongchedi.com", "dcdapp.com", "pipix.com",
    "larkoffice.com", "volccdn.com", "volcimagex.com", "volcvideo.com",
    "volcengineapi.com", "bdxiguastatic.com", "bdxiguavod.com", "ixiguavideo.com",
    "wscdns.com", "wswebpic.com", "wsdvs.com", "wscloudcdn.com", "lxdns.com",
    "ourdvs.com", "ourdvsss.com", "baishan.com", "bsgslb.com", "qingcdn.com",
    "upaiyun.com", "aicdn.com", "qbox.me", "qiniudn.com", "qiniudns.com",
    "ufileos.com", "ksyuncdn.com",
    "huaweicloud.com", "huaweicloudapis.com", "myhuaweicloud.com", "hc-cdn.com",
    "hihonor.com", "hihonorcloud.com",
    "mi-img.com", "mijia.tech", "miwifi.com", "xiaomiyoupin.com",
    "heytap.com", "heytapimage.com", "heytapdownload.com", "heytapmobi.com",
    "oppomobile.com",
    "dji.com", "djicdn.com", "byd.com", "nio.com", "xiaopeng.com", "lixiang.com",
    "msftconnecttest.com", "msftncsi.com", "steamcontent.com", "steamserver.net",
    "dl.steam.clngaa.com", "st.dl.eccdnx.com", "st.dl.bscstorage.net",
    "baidubce.com", "bceimg.com", "bdstatic.net", "iqiyipic.com", "ppsimg.com",
    "jdcloud-api.com", "jdcloudstatic.com", "jcloudstatic.com", "jcloud-cdn.com",
    "kuaishoupay.com", "kwaicdn.com", "kwaizt.com", "hdslb.net", "b23.tv",
    "biligame.net", "bilivideo.net",
    "icbc.com", "boc.com", "spdb.com", "cib.com", "cmbc.com", "ecitic.com",
    "ths123.com", "dfcfw.com", "gtja.com", "citics.com", "csc108.com",
    "yinlian.com", "lakala.com", "yeepay.com",
    "shunfeng.com", "yto.com", "qunarzz.com", "qyer.com", "tongcheng.com",
    "elong.com", "csair.com", "ceair.com", "hnair.com", "xiamenair.com",
    "springairlines.com", "huazhu.com", "jinjiang.com", "tujia.com",
    "jianshu.com", "segmentfault.com", "nowcoder.com", "lanhuapp.com",
    "mastergo.com", "js.design", "modao.cc", "processon.com", "shimo.im",
    "wolai.com", "mubu.com", "flomoapp.com",
    "iciba.com", "icourse163.org", "xuetangx.com", "zhihuishu.com",
    "zuoyebang.com", "yuanfudao.com", "koolearn.com", "shanbay.com",
    "baicizhan.com", "eudic.net", "frdic.com",
    "hongxiu.com", "17k.com", "faloo.com", "kuaikanmanhua.com", "dmzj.com",
    "taptap.com", "4399.com", "3dmgame.com", "gamersky.com", "ali213.net",
    "heybox.com", "kurogame.com", "papegames.com", "lilithgames.com",
    "xd.com", "xdcdn.net", "wanmei.com", "sdo.com", "37.com",
    "immomo.com", "tantanapp.com", "yystatic.com", "douyucdn.com",
    "gotokeep.com", "keepcdn.com", "boohee.com", "dxycdn.com", "haodf.com",
    "chunyu.me", "guahao.com", "wedoctor.com", "meitu.com", "meitudata.com",
    "36kr.com", "huxiu.com", "ithome.com", "mydrivers.com", "yiche.com",
    "bitauto.com", "guazi.com", "che168.com", "maoyan.com", "damai.com",
    "xiachufang.com", "douguo.com", "meishichina.com", "zfrontier.com",
    "chiphell.com", "178.com", "tgbus.com", "saraba1st.com", "huaban.com",
    "imooc.com", "geekbang.org", "coding.net", "cnb.cool", "gitcode.com",
    "gitcode.net", "hf-mirror.com", "10010.com", "chinaunicom.com", "chinamobile.com",
    "local", "lan"
]

/// 【APP70 任务2.2 / v0.4.42】中国大陆确定归属纯 CN 公网 IPv4 CIDR（共 158 条，经 geoip.db 全树校验，
/// 覆盖 56.3%+ 中国大陆 IPv4；与 config_builder.rs 的 CN_DIRECT_CIDRS 保持 100% 同序同步）。
private let cnDirectCIDRs: [String] = [
    "1.80.0.0/12", "8.129.0.0/16", "14.16.0.0/12", "14.112.0.0/12",
    "14.144.0.0/12", "14.208.0.0/12", "27.16.0.0/12", "27.192.0.0/11",
    "36.16.0.0/12", "36.96.0.0/11", "36.128.0.0/10", "36.192.0.0/11",
    "39.64.0.0/11", "39.96.0.0/13", "39.128.0.0/10", "42.128.0.0/12",
    "42.160.0.0/12", "42.208.0.0/12", "42.224.0.0/12", "43.176.0.0/12",
    "47.92.0.0/14", "47.96.0.0/11", "49.51.0.0/16", "58.32.0.0/11",
    "58.144.0.0/16", "58.192.0.0/12", "58.216.0.0/16", "58.240.0.0/12",
    "59.32.0.0/11", "59.64.0.0/12", "59.110.0.0/16", "59.192.0.0/10",
    "60.0.0.0/11", "60.160.0.0/11", "60.208.0.0/12", "61.128.0.0/10",
    "81.68.0.0/14", "101.16.0.0/12", "101.37.0.0/16", "101.80.0.0/12",
    "101.144.0.0/12", "101.200.0.0/16", "106.11.0.0/16", "106.12.0.0/14",
    "106.16.0.0/12", "106.32.0.0/12", "106.52.0.0/14", "106.75.0.0/16",
    "106.80.0.0/12", "106.112.0.0/12", "106.224.0.0/12", "110.96.0.0/11",
    "110.176.0.0/12", "110.192.0.0/11", "110.240.0.0/12", "111.0.0.0/10",
    "111.128.0.0/11", "111.192.0.0/12", "112.0.0.0/10", "112.80.0.0/12",
    "112.124.0.0/14", "112.224.0.0/11", "113.64.0.0/10", "113.224.0.0/12",
    "114.80.0.0/12", "114.115.0.0/16", "114.208.0.0/12", "114.224.0.0/11",
    "115.48.0.0/12", "115.192.0.0/11", "115.224.0.0/12", "116.16.0.0/12",
    "116.62.0.0/16", "116.128.0.0/10", "116.207.0.0/16", "116.224.0.0/12",
    "117.144.0.0/12", "117.160.0.0/11", "118.31.0.0/16", "118.178.0.0/16",
    "119.3.0.0/16", "119.29.0.0/16", "119.84.0.0/14", "119.112.0.0/12",
    "119.128.0.0/12", "119.176.0.0/12", "120.0.0.0/12", "120.32.0.0/12",
    "120.55.0.0/16", "120.192.0.0/10", "121.16.0.0/12", "121.36.0.0/16",
    "121.40.0.0/14", "122.64.0.0/11", "122.112.0.0/16", "122.224.0.0/12",
    "123.56.0.0/15", "123.64.0.0/11", "123.112.0.0/12", "123.144.0.0/12",
    "123.160.0.0/12", "124.224.0.0/12", "125.32.0.0/12", "125.64.0.0/11",
    "125.112.0.0/12", "129.28.0.0/16", "132.232.0.0/16", "134.175.0.0/16",
    "139.9.0.0/16", "139.129.0.0/16", "171.80.0.0/12", "171.112.0.0/12",
    "171.208.0.0/12", "175.0.0.0/12", "175.24.0.0/14", "175.48.0.0/12",
    "175.64.0.0/11", "175.160.0.0/12", "180.76.0.0/16", "180.96.0.0/11",
    "180.160.0.0/12", "182.32.0.0/12", "182.61.0.0/16", "182.92.0.0/16",
    "182.96.0.0/11", "182.128.0.0/12", "183.0.0.0/10", "183.128.0.0/11",
    "183.192.0.0/10", "193.112.0.0/16", "202.96.0.0/12", "202.192.0.0/12",
    "203.209.224.0/19", "210.21.0.0/16", "210.22.0.0/16", "210.32.0.0/12", "211.80.0.0/12",
    "211.136.0.0/13", "211.144.0.0/12", "218.0.0.0/11", "218.64.0.0/11",
    "218.192.0.0/12", "219.128.0.0/11", "219.224.0.0/12", "220.160.0.0/11",
    "220.192.0.0/12", "221.204.0.0/16", "221.208.0.0/12", "222.16.0.0/12",
    "222.32.0.0/11", "222.64.0.0/11", "222.128.0.0/12", "222.176.0.0/12",
    "222.192.0.0/11", "223.0.0.0/12", "223.64.0.0/11", "223.96.0.0/12",
    "223.144.0.0/12"
]

/// 【APP72 任务3.2】常见海外站点后缀：DNS 走 dns-remote，避免污染 IP
/// 导致直连失败；与 Rust PROXY_DOMAIN_SUFFIXES 100% 同步。
private let proxyDomainSuffixes: [String] = [
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
    "anthropic.com", "claude.ai", "gemini.google.com",
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
    "youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com",
    "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net",
    "disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com",
    "tiktok.com", "tiktokv.com", "byteoversea.com", "ibytedtos.com",
    "twitter.com", "x.com", "twimg.com", "facebook.com", "instagram.com",
    "whatsapp.net", "telegram.org", "t.me", "github.com", "githubusercontent.com",
    "figma.com", "notion.so", "dropbox.com", "spotify.com", "soundcloud.com",
    "twitch.tv", "reddit.com", "wikipedia.org",
    // 补全高频海外/受阻站点、AI 与社交/开发依赖域（与 Rust PROXY_DOMAIN_SUFFIXES 100% 同步）
    "v2ex.com", "youtu.be", "g.co", "gmail.com", "gvt1.com", "gvt2.com",
    "android.com", "chromium.org", "ai.google.dev", "deepmind.com",
    "perplexity.ai", "x.ai", "grok.com", "poe.com", "huggingface.co",
    "cursor.sh", "cursor.com",
    "fbcdn.net", "cdninstagram.com", "whatsapp.com", "wa.me",
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
    "telegram.me", "tdesktop.com", "telegra.ph", "telesco.pe",
    "line.me", "line-scdn.net",
    "redd.it", "redditstatic.com", "redditmedia.com",
    "medium.com", "quora.com", "pixiv.net", "pximg.net",
    "scdn.co", "spotifycdn.com", "ttvnw.net", "jtvnw.net",
    "wikimedia.org", "duckduckgo.com", "gitlab.com", "stackoverflow.com",
    "npmjs.org", "pypi.org", "crates.io"
]

/// 【APP72 任务3.2】海外站点关键词兜底：仅用于 DNS 走 dns-remote。
private let proxyDomainKeywords: [String] = [
    "openai", "anthropic", "claude", "gemini", "netflix", "disney",
    "tiktok", "telegram"
]

/// 缓存当前活跃的物理网卡索引与名称（en0 / pdp_ip0）
private var cachedPhysicalIfIndex: UInt32 = 0
private var cachedPhysicalIfName: String = "en0"

/// 【APP-2】常驻 NWPathMonitor 观测的系统默认路由信息：
/// 弱 Wi-Fi 被系统自动切走时 currentPath 的首选接口精确变为 pdp_ip* 而非
/// 断网 en0；双卡/VoLTE 多 pdp_ip* 场景据此识别真正的数据网卡
private var systemDefaultInterfaceName: String = ""
private var systemDefaultIsCellular: Bool = false
/// 【APP50 任务1】系统当前路径是否仍使用 Wi-Fi：与 systemDefaultIsCellular
/// 组合判定「纯 5G/4G 蜂窝」状态（cellular && !wifi），此时严禁把出站
/// 绑定到残留旧 IP 的 en0（log11 WG network is unreachable 根因）。
private var systemDefaultUsesWifi: Bool = false
private var prismPathMonitor: NWPathMonitor?
private let initialPathSem = DispatchSemaphore(value: 0)
private let initialPathLock = NSLock()
private var initialPathReady = false

/// 启动常驻 NWPathMonitor（幂等），实时记录系统默认路由使用的物理网卡
private func startSystemPathMonitor() {
    guard prismPathMonitor == nil else { return }
    let monitor = NWPathMonitor()
    prismPathMonitor = monitor
    monitor.pathUpdateHandler = { path in
        let cellular = path.usesInterfaceType(.cellular)
        systemDefaultIsCellular = cellular
        systemDefaultUsesWifi = path.usesInterfaceType(.wifi)
        if cellular {
            systemDefaultInterfaceName =
                path.availableInterfaces.first { $0.type == .cellular }?.name ?? ""
        } else if path.usesInterfaceType(.wifi) {
            systemDefaultInterfaceName =
                path.availableInterfaces.first { $0.type == .wifi }?.name ?? ""
        } else {
            // 排除虚拟网卡后的首个物理接口
            systemDefaultInterfaceName = path.availableInterfaces.first {
                !$0.name.hasPrefix("utun") && !$0.name.hasPrefix("ipsec")
                    && !$0.name.hasPrefix("ppp") && !$0.name.hasPrefix("llw")
                    && !$0.name.hasPrefix("awdl") && !$0.name.hasPrefix("lo")
                    && !$0.name.hasPrefix("bridge") && !$0.name.hasPrefix("anpi")
                    && !$0.name.hasPrefix("ap")
            }?.name ?? ""
        }
        initialPathLock.lock()
        let shouldSignal = !initialPathReady
        if shouldSignal {
            initialPathReady = true
        }
        initialPathLock.unlock()
        if shouldSignal {
            initialPathSem.signal()
        }
    }
    monitor.start(queue: DispatchQueue(label: "com.prism.proxy.pathMonitor", qos: .userInitiated))
}

/// 冷启动时最多等待 timeoutMs 让 NWPathMonitor 送达首帧系统路由快照（通常 2~10ms），
/// 避免 startTunnel 在默认路由尚未就绪时盲选残留 en0，引发 2.5s 后切网软重启打断 Go AIM 首轮快筛。
private func waitForInitialSystemPath(timeoutMs: Int = 120) {
    initialPathLock.lock()
    let ready = initialPathReady
    initialPathLock.unlock()
    guard !ready else { return }
    _ = initialPathSem.wait(timeout: .now() + .milliseconds(timeoutMs))
}

/// 【APP40 任务2】内网档案侧车元数据（golan_profiles.json 的单条记录）。
/// 使用具名结构体而非命名元组（APP16 硬性禁令）。
private struct GoLanProfileMeta {
    let bypass: Bool
    let cidrs: [String]
    // 【APP60 任务2.2】iOS 扩展跨子网探测需要知道档案的探测主机
    let probeTarget: String
}

/// 【APP60 任务2.3】跨子网 TCP 探测结果容器：用引用类型承接 NWConnection
/// 状态回调写入，避免在 @Sendable 闭包里直接改写局部 var（Swift 并发告警）。
private final class GoLanProbeFlag {
    var hit = false
}

private struct PhysicalInterface {
    let name: String
    let index: UInt32
    /// 该网卡是否具备真实可路由 IP（ipa-8 隐患 C）：电梯/地下室等
    /// 短暂无网场景下兜底候选（pdp_ip0/en0 盲猜）标记为 false，
    /// 热重载检测据此保持待机，不切到死网卡
    let hasRoutableIP: Bool
    /// 【IPA9 任务4.3】该网卡当前的真实 IPv4 地址（无则空串）。
    /// 记录日志 / 热重载判定用，不再注入出站 inet4_bind_address
    /// （5G 蜂窝下会引发 i/o timeout）。
    var ipv4: String = ""
}

/// 【APP22 任务2.2】跨线程传递 DNS 预解析结果的引用容器
///（DispatchSemaphore 提供 happens-before，无需加锁）
private final class ResolveResultBox {
    var value: String? = nil
}

// MARK: - 【APP19 任务2】IPv4 前缀解析（零元组、零强制转型）

/// IPv4 网段的标准化表示。全部字段为明确的基础类型，
/// 严禁任何命名元组 / 强制类型转换，确保 swiftc 类型推导 100% 通过。
private struct PrismIPv4Prefix {
    let net: UInt32
    let prefix: Int
    let networkAddress: String
    let subnetMask: String
}

/// UInt32 数值 → 点分十进制字符串（零元组、零强制转型）
private func ipv4String(_ v: UInt32) -> String {
    let octets: [UInt32] = [(v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF]
    return octets.map { String($0) }.joined(separator: ".")
}

/// 解析 "a.b.c.d[/prefix]" → PrismIPv4Prefix。解析失败返回 nil。
private func parseIPv4Prefix(_ raw: String) -> PrismIPv4Prefix? {
    let allowed = Set("0123456789./")
    let cleaned = String(raw.unicodeScalars.filter { allowed.contains(Character($0)) })
    guard !cleaned.isEmpty else { return nil }
    let parts = cleaned.split(separator: "/", omittingEmptySubsequences: false)
    let ipPart = String(parts[0])
    guard !ipPart.isEmpty else { return nil }
    let prefixVal: Int
    if parts.count > 1, let p = Int(parts[1]), p >= 0 && p <= 32 {
        prefixVal = p
    } else {
        prefixVal = 24
    }
    var addr = in_addr()
    guard inet_pton(AF_INET, ipPart, &addr) == 1 else { return nil }
    let ipU32 = UInt32(bigEndian: addr.s_addr)
    let maskU32: UInt32 = prefixVal == 0 ? 0 : (0xFFFF_FFFF << (32 - prefixVal))
    let netU32 = ipU32 & maskU32
    return PrismIPv4Prefix(
        net: netU32,
        prefix: prefixVal,
        networkAddress: ipv4String(netU32),
        subnetMask: ipv4String(maskU32)
    )
}

/// 严格校验 IPv4 字面量（a.b.c.d 且每段 0-255）。
private func isValidIPv4Literal(_ s: String) -> Bool {
    let parts = s.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 4 else { return false }
    for p in parts {
        guard !p.isEmpty, p.count <= 3, p.allSatisfy({ $0.isNumber }),
              let v = Int(p), v >= 0, v <= 255
        else { return false }
    }
    return true
}

/// 严格判断网卡上的地址是否为真正可路由的 IP（排除 127.0.0.1、169.254.x.x 以及 iOS Wi-Fi 断开后残留的 fe80:: 链路本地地址）
private func isRoutableAddress(_ addrPtr: UnsafePointer<sockaddr>) -> Bool {
    let family = Int32(addrPtr.pointee.sa_family)
    if family == AF_INET {
        return addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sinPtr in
            let ip = UInt32(bigEndian: sinPtr.pointee.sin_addr.s_addr)
            let b0 = (ip >> 24) & 0xff
            let b1 = (ip >> 16) & 0xff
            if b0 == 0 || b0 == 127 { return false }
            if b0 == 169 && b1 == 254 { return false } // 排除 169.254.0.0/16 链路本地地址
            // 【v0.4.19 任务1.1】排除 Prism TUN 虚拟网段 172.19.0.0/16（172.19.0.1）
            // 与 FakeIP 网段 198.18.0.0/15，杜绝把虚拟网卡地址误判为物理网卡
            if b0 == 172 && b1 == 19 { return false }
            if b0 == 198 && (b1 == 18 || b1 == 19) { return false }
            return true
        }
    } else if family == AF_INET6 {
        return addrPtr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6Ptr in
            var addr = sin6Ptr.pointee.sin6_addr
            return withUnsafeBytes(of: &addr) { rawBuf -> Bool in
                guard rawBuf.count >= 16 else { return false }
                let b0 = rawBuf[0]
                let b1 = rawBuf[1]
                // 排除 fe80::/10 链路本地地址（Wi-Fi 未连接路由器时 en0 依然保有 fe80:: 地址！）
                if b0 == 0xfe && (b1 & 0xc0) == 0x80 { return false }
                // 排除 :: 和 ::1 回环地址
                var allZero = true
                for i in 0..<15 where rawBuf[i] != 0 { allZero = false; break }
                if allZero && (rawBuf[15] == 0 || rawBuf[15] == 1) { return false }
                // 仅认可 2000::/3 全球单播 IPv6 地址（如三大运营商 4G/5G 的 2408/2409/240e 开头地址）
                return (b0 & 0xe0) == 0x20
            }
        }
    }
    return false
}

/// 【APP11 任务1.1】内核路由实测：向公网 DNS 223.5.5.5:53 发一个 UDP connect
/// （仅 connect 不发数据），让内核按「当前真实默认路由」选出源 IP，再
/// getsockname 读出。这是"此刻真正在用的物理网卡"最权威的判据——弱 Wi-Fi
/// 无外网时内核会选蜂窝 IP，彻底避免把出站 Socket 绑到断网的 en0。
/// 隧道已建立时源 IP 可能是 utun 地址（ipv4ByName 不匹配）→ 返回空串，
/// 调用方自动回退到既有 NWPathMonitor 逻辑。
private func probeRoutedSourceIPv4() -> String {
    let fd = socket(AF_INET, SOCK_DGRAM, 0)
    guard fd >= 0 else { return "" }
    defer { close(fd) }
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = UInt16(53).bigEndian
    addr.sin_addr.s_addr = inet_addr("223.5.5.5")
    let connected = withUnsafePointer(to: &addr) { p -> Int32 in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard connected == 0 else { return "" }
    var local = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let got = withUnsafeMutablePointer(to: &local) { p -> Int32 in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(fd, $0, &len)
        }
    }
    guard got == 0 else { return "" }
    var raw = local.sin_addr
    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
    guard inet_ntop(AF_INET, &raw, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else { return "" }
    let ip = String(cString: buf)
    return isValidIPv4Literal(ip) ? ip : ""
}

/// 获取当前真正联网的物理网卡（Wi-Fi 在家选 en0，出门断 Wi-Fi 自动选蜂窝流量 pdp_ip0）
///
/// 【APP-2】双卡/VoLTE 与弱 Wi-Fi 增强：
/// - 多 pdp_ip* 候选中，与 NWPathMonitor 观测的系统默认路由同名者最优先；
///   其次拥有可路由 IPv4(AF_INET) 的数据网卡，仅 IPv6 的 IMS 语音专网垫底
///   （IMS 专网只有运营商内网 IPv6，不能上公网）
/// - NWPathMonitor 指示默认路由已是蜂窝（弱 Wi-Fi 信号区 iOS 已自动切流量）
///   时，直接选用最优 pdp_ip*，忽略有局域网 IP 但无外网连通性的弱 en0
private func findActivePhysicalInterface() -> PhysicalInterface {
    var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
        let idx = if_nametoindex("en0")
        return PhysicalInterface(name: "en0", index: idx, hasRoutableIP: false)
    }
    defer { freeifaddrs(ifaddrPtr) }

    var wifiCandidate: PhysicalInterface?
    // 蜂窝候选细分：系统默认路由同名 > 有可路由 IPv4 > 仅 IPv6（IMS 专网）
    var cellNamedCandidate: PhysicalInterface?
    var cellV4Candidate: PhysicalInterface?
    var cellV6Candidate: PhysicalInterface?
    var otherCandidate: PhysicalInterface?

    var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
    // 网卡名 → 真实 IPv4 地址（同一网卡可能同时挂 IPv4/IPv6 两条记录，
    // 只取 AF_INET 那条，IPv6 记录不参与）
    var ipv4ByName: [String: String] = [:]
    while let current = ptr {
        let flags = Int32(current.pointee.ifa_flags)
        let isUp = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
        let isLoopback = (flags & IFF_LOOPBACK) != 0

        if let addr = current.pointee.ifa_addr, Int32(addr.pointee.sa_family) == AF_INET {
            let name = String(cString: current.pointee.ifa_name)
            // 【v0.4.19 任务1.1】物理网卡白名单：仅 en0/en*/pdp_ip* 可写入
            // ipv4ByName。严禁 utun*/ipsec*/ppp*/llw*/awdl*/lo*/bridge* 等
            // 虚拟网卡污染映射，否则切网时会把隧道自身地址（172.19.0.1）
            // 当成物理网卡重绑，导致 pdp_ip0 -> utun5 自杀式崩溃。
            if !name.hasPrefix("utun"), !name.hasPrefix("ipsec"), !name.hasPrefix("ppp"),
               !name.hasPrefix("llw"), !name.hasPrefix("awdl"), !name.hasPrefix("lo"),
               !name.hasPrefix("bridge"),
               name == "en0" || name.hasPrefix("en") || name.hasPrefix("pdp_ip"),
               ipv4ByName[name] == nil, isRoutableAddress(addr)
            {
                ipv4ByName[name] = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sinPtr in
                    var raw = sinPtr.pointee.sin_addr
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &raw, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                        return String(cString: buf)
                    }
                    return ""
                }
            }
        }

        if isUp && !isLoopback, let addr = current.pointee.ifa_addr, isRoutableAddress(addr) {
            let name = String(cString: current.pointee.ifa_name)
            if !name.hasPrefix("utun") && !name.hasPrefix("ipsec") && !name.hasPrefix("ppp") && !name.hasPrefix("llw") && !name.hasPrefix("awdl") && !name.hasPrefix("lo") && !name.hasPrefix("bridge") && !name.hasPrefix("anpi") && !name.hasPrefix("ap") {
                let idx = if_nametoindex(name)
                if idx > 0 {
                    if name == "en0" {
                        wifiCandidate = PhysicalInterface(name: name, index: idx, hasRoutableIP: true)
                    } else if name.hasPrefix("pdp_ip") {
                        let iface = PhysicalInterface(name: name, index: idx, hasRoutableIP: true)
                        let isV4 = Int32(addr.pointee.sa_family) == AF_INET
                        if name == systemDefaultInterfaceName && cellNamedCandidate == nil {
                            cellNamedCandidate = iface
                        }
                        if isV4 {
                            if cellV4Candidate == nil { cellV4Candidate = iface }
                        } else if cellV6Candidate == nil {
                            cellV6Candidate = iface
                        }
                    } else if otherCandidate == nil {
                        otherCandidate = PhysicalInterface(name: name, index: idx, hasRoutableIP: true)
                    }
                }
            }
        }
        ptr = current.pointee.ifa_next
    }

    // 把已采集的 IPv4 附加到最终选中的网卡上
    func attached(_ iface: PhysicalInterface) -> PhysicalInterface {
        var out = iface
        out.ipv4 = ipv4ByName[iface.name] ?? ""
        return out
    }

    // 最优蜂窝候选：系统默认路由同名 > 有可路由 IPv4 > 仅 IPv6（IMS 专网）
    let bestCell = cellNamedCandidate ?? cellV4Candidate ?? cellV6Candidate

    // 【APP50 任务1】纯蜂窝绝对优先：NWPathMonitor 指示系统路径正在使用
    // 蜂窝且未使用 Wi-Fi（5G/4G 流量状态，或弱 Wi-Fi 已被 iOS 切走）时，
    // 必须直接返回最优 pdp_ip*，严禁返回残留旧局域网 IP 但已无外网路由的
    // en0（log11：go-lan-* 被绑死 en0 报 sendmsg: network is unreachable）。
    if systemDefaultIsCellular && !systemDefaultUsesWifi, let cell = bestCell {
        cachedPhysicalIfIndex = cell.index
        cachedPhysicalIfName = cell.name
        return attached(cell)
    }

    // 【APP11 任务1.1】内核路由实测最优先：谁能真正连公网就用谁。
    // 直接向 223.5.5.5:53 connect 后 getsockname 得到内核选定的源 IP，
    // 再反查承载该 IP 的物理网卡。弱 Wi-Fi（有局域网 IP 但无外网）时
    // 内核会选蜂窝 IP，从而避免把出站 Socket 绑到断网的 en0。
    let routedIP = probeRoutedSourceIPv4()
    if !routedIP.isEmpty,
       let routedName = ipv4ByName.first(where: { $0.value == routedIP })?.key,
       !routedName.isEmpty
    {
        // 【APP13 任务1修复】if_nametoindex 返回非可选 UInt32，
        // 严禁在 if 条件链里用 `let routedIdx = ...` 绑定（会触发
        // "initializer for conditional binding must have Optional type"
        // 编译错误）。拆成独立局部变量后再做 `> 0` 判断。
        let routedIdx = if_nametoindex(routedName)
        if routedIdx > 0 {
            let iface = PhysicalInterface(name: routedName, index: routedIdx, hasRoutableIP: true)
            cachedPhysicalIfIndex = routedIdx
            cachedPhysicalIfName = routedName
            return attached(iface)
        }
    }

    // NWPathMonitor 指示系统默认路由已是蜂窝（弱 Wi-Fi 已被 iOS 自动切走）
    // → 忽略有局域网 IP 但无外网连通性的弱 en0，直接选用最优 pdp_ip*
    if systemDefaultIsCellular, let cell = bestCell {
        cachedPhysicalIfIndex = cell.index
        cachedPhysicalIfName = cell.name
        return attached(cell)
    }
    if let wifi = wifiCandidate {
        cachedPhysicalIfIndex = wifi.index
        cachedPhysicalIfName = wifi.name
        return attached(wifi)
    }
    if let cell = bestCell {
        cachedPhysicalIfIndex = cell.index
        cachedPhysicalIfName = cell.name
        return attached(cell)
    }
    if let other = otherCandidate {
        cachedPhysicalIfIndex = other.index
        cachedPhysicalIfName = other.name
        return attached(other)
    }
    // 兜底：若 getifaddrs 均未匹配，优先尝试 pdp_ip0 再尝试 en0
    let pdpIdx = if_nametoindex("pdp_ip0")
    if pdpIdx > 0 {
        cachedPhysicalIfIndex = pdpIdx
        cachedPhysicalIfName = "pdp_ip0"
        return attached(PhysicalInterface(name: "pdp_ip0", index: pdpIdx, hasRoutableIP: false))
    }
    let enIdx = if_nametoindex("en0")
    cachedPhysicalIfIndex = enIdx
    cachedPhysicalIfName = "en0"
    return attached(PhysicalInterface(name: "en0", index: enIdx, hasRoutableIP: false))
}

/// 【APP31 任务1】零路由依赖的物理网卡名称获取：直接扫描 getifaddrs()
/// 中拥有合法 IPv4 地址的 en0 或蜂窝 pdp_ip*，不受 utun 是否已启动影响。
/// 用于给 go-lan-home / direct 出站与 route.default_interface 强制写入
/// bind_interface，让外层 WireGuard UDP 100% 从 5G/Wi-Fi 天线直链发出，
/// 绝不被 iOS 默认路由吸回 utun 送进海外 VLESS-WebSocket 节点
///（log9.txt 第 37~42 行 ws closed: 1005 的根因）。
/// 【APP50 任务1】直接复用 findActivePhysicalInterface() 的判定结果：
/// 其「纯蜂窝绝对优先 + 内核路由实测」逻辑可在 5G 下精准返回 pdp_ip0，
/// 根治旧实现「en0 有残留 IP 就盲选 en0」导致 WG 绑死断网网卡的问题。
private func findPhysicalInterfaceName() -> String {
    let name = findActivePhysicalInterface().name
    return name.isEmpty ? "en0" : name
}

final class PacketTunnelProvider: NEPacketTunnelProvider {

    private enum TunnelState {
        case stopped
        case starting
        case running
        case stopping
    }

    private let vpnQueue = DispatchQueue(label: "com.prism.proxy.vpnQueue", qos: .userInitiated)
    private var currentState: TunnelState = .stopped
    private let stateLock = NSLock()
    private var heartbeatTimer: Timer?
    /// 【APP-3】事件驱动网络切换监听：系统网络路径变化时才回调，
    /// 取代原先每 3 秒轮询 getifaddrs 的心跳定时器
    private var pathMonitor: NWPathMonitor?
    /// 【APP48 任务5.4】切网去抖：同一轮网络切换只保留最后一次重载任务
    private var pendingPathCheck: DispatchWorkItem?
    /// 【APP49 任务7】最近一次成功应用的隧道网络设置：切网零重启时用于
    /// 单独热更新 Go Lan On-Demand 的 excludedRoutes（内核保持运行）
    private var lastAppliedTunSettings: NEPacketTunnelNetworkSettings?

    private var resolvedSharedDirURL: URL?
    private var lastOpenTunError: String?
    private var lastHeartbeatStage: String = "init"

    /// 保存当前运行时的工作目录与绑定网卡名，用于在 Wi-Fi <-> 蜂窝流量切换时自动热重载内核
    private var activeWorkDir: URL?
    private var activeBoundInterface: String = ""
    private var isReloadingForNetworkChange: Bool = false

    // MARK: - 【APP62 任务1】Go Lan 全场景自愈状态
    /// 扩展侧自主握手清单：每项保存 ["tag": "go-lan-home", "gateway": "10.196.0.1"]。
    /// 由 scheduleGoLanWarmup 从已 sanitize 的内核配置中提取，供扩展在
    /// 软重启 / 切网 / 休眠唤醒 / 25 秒保活时独立触发 WireGuard 握手。
    private var activeGoLanProbes: [[String: String]] = []
    /// 当前绑定的物理网卡 IPv4（5G 基站切换时网卡名可能不变，但 IP 会变）
    private var activeBoundIPv4: String = ""
    /// 【APP69 任务2】25 秒保活定时器已彻底移除：它会在内核软重启期间
    /// 持续发起 /proxies/*/delay 请求，阻塞 Go 侧 Close 并放大内存尖峰。
    /// 现仅在 kernel-start 与 device-wake 两个时机主动握手。
    /// 扩展侧在途握手探测任务（软重启前必须全部取消）
    private var goLanProbeTasks: [URLSessionDataTask] = []
    /// 上一次扩展侧主动握手时间（device-wake 60 秒节流用）
    private var lastGoLanHandshakeAt: Date?
    /// 内核软重启串行锁：防止重入导致 PrismVPNStop/Start 交叠
    private var isReloadingKernel: Bool = false
    /// 同网卡 IP 变化（基站切换）后的延迟软重启任务（可被下一轮切网取消）
    private var pendingCellHandoverRestart: DispatchWorkItem?
    /// 当前内核 Clash API 地址与密钥（清空死连接 / 触发握手用）
    private var activeClashBase: String = ""
    private var activeClashSecret: String = ""

    /// 【APP65 任务3.1 / 低能耗优化】订阅热更新配置监视器：
    /// 优先用 kqueue DispatchSource 监听共享目录写入事件（0 空闲唤醒 + 毫秒级热重载），
    /// 辅以 30s 容差合并定时器兜底，将原 3s 高频轮询的 CPU 唤醒次数降低 90%。
    private var configWatchTimer: Timer?
    private var configDirWatcher: DispatchSourceFileSystemObject?
    private var pendingConfigReload: DispatchWorkItem?
    private var lastConfigMTime: Date?
    /// 最近一次已应用到 L3 excludedRoutes 的出站模式（仅在 vpnQueue 内读写），
    /// 支持运行期 规则/直连 <-> 全局 零内核重启热切换 excludedRoutes。
    private var lastAppliedOutboundMode: String = ""

    // MARK: - 生命周期

    /// 【build 169 方案】init() 级最早心跳：系统 pkd 实例化扩展进程的
    /// 瞬间（早于 startTunnel）即写入 "init" 心跳，诊断可精准区分
    /// 「进程未被拉起（hb=无）」与「拉起了但未进 startTunnel」
    override init() {
        super.init()
        prismProviderRef = self
        writeHeartbeat("init")
    }

    // MARK: - 共享目录与诊断写入

    private func sharedDirURLs() -> [URL] {
        var urls: [URL] = []
        if let resolved = resolvedSharedDirURL {
            urls.append(resolved)
        }
        if let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: prismAppGroupID) {
            if !urls.contains(groupURL) {
                urls.append(groupURL)
            }
        }
        let prefURL = URL(fileURLWithPath: "/private/var/mobile/Library/Preferences")
        if !urls.contains(prefURL) {
            urls.append(prefURL)
        }
        return urls
    }

    private func writeSharedError(_ message: String) {
        // 内核报错脱敏：写入共享错误文件前抹除内核商标字样（不区分大小写）
        let cleanMsg = message
            .replacingOccurrences(of: "sing-box", with: "内核", options: .caseInsensitive)
            .replacingOccurrences(of: "singbox", with: "内核", options: .caseInsensitive)
            .replacingOccurrences(of: "libbox", with: "内核", options: .caseInsensitive)
        NSLog("[PrismVPN] ERROR: \(cleanMsg)")
        for dir in sharedDirURLs() {
            let url = dir.appendingPathComponent("prism_error.txt")
            try? cleanMsg.write(to: url, atomically: true, encoding: .utf8)
        }
    }

    private func clearSharedError() {
        lastOpenTunError = nil
        for dir in sharedDirURLs() {
            try? FileManager.default.removeItem(at: dir.appendingPathComponent("prism_error.txt"))
        }
    }

    private func writeHeartbeat(_ stage: String) {
        lastHeartbeatStage = stage
        let ts = Int(Date().timeIntervalSince1970)
        let text = "\(ts) \(stage)"
        for dir in sharedDirURLs() {
            let url = dir.appendingPathComponent("prism_status.txt")
            try? text.write(to: url, atomically: true, encoding: .utf8)
        }
    }

    /// 【APP10 任务2.2 / APP40 任务2】向 App Group vpn_trace.log 追加 GoLan-Ext
    /// 实况日志：扩展进程内真实生效的每一路 go-lan-* 出站顶层字段与回家网段。
    /// 主 App 运行日志（logger.rs collect_kernel_and_extension_logs）会
    /// 读取该文件并按 go-lan 关键字归类到 GoLan 模块。
    private func writeGoLanExtLog(_ sanitizedConfig: String) {
        guard let data = sanitizedConfig.data(using: .utf8),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let outbounds = root["outbounds"] as? [[String: Any]]
        else { return }
        let goLanOutbounds = outbounds.filter {
            let tag = ($0["tag"] as? String) ?? ""
            return tag.hasPrefix("go-lan") && ($0["type"] as? String) == "wireguard"
        }
        guard !goLanOutbounds.isEmpty else { return }
        let ts = Int(Date().timeIntervalSince1970)
        let rules = ((root["route"] as? [String: Any])?["rules"] as? [[String: Any]]) ?? []
        var lines = ""
        for golan in goLanOutbounds {
            let tag = golan["tag"] as? String ?? "go-lan-home"
            let server = golan["server"] as? String ?? "?"
            let port = (golan["server_port"] as? NSNumber)?.intValue
                ?? (golan["server_port"] as? Int) ?? 0
            let local = (golan["local_address"] as? [String])?.joined(separator: ",")
                ?? (golan["local_address"] as? String) ?? "?"
            var cidrs: [String] = []
            for rule in rules where (rule["outbound"] as? String) == tag {
                for c in (rule["ip_cidr"] as? [String]) ?? [] where !cidrs.contains(c) {
                    cidrs.append(c)
                }
            }
            // 【APP31 任务1】日志必须带 bind_if，现场确认外层 UDP 是否锁定物理网卡
            let bindIf = golan["bind_interface"] as? String ?? "-"
            lines += "\(ts) INFO [GoLan-Ext] 扩展已加载 \(tag) -> server=\(server):\(port), bind_if=\(bindIf), local=\(local), 路由网段=[\(cidrs.joined(separator: ", "))]\n"
        }
        for dir in sharedDirURLs() {
            let url = dir.appendingPathComponent("vpn_trace.log")
            if let h = try? FileHandle(forWritingTo: url) {
                h.seekToEndOfFile()
                h.write(lines.data(using: .utf8) ?? Data())
                try? h.close()
            } else {
                try? lines.write(to: url, atomically: true, encoding: .utf8)
            }
        }
    }

    /// 【APP54 任务3】扩展日志统一北京时间（UTC+8）：显式指定 Asia/Shanghai，
    /// 不跟随设备系统时区，保证与主 App 后端日志时间戳口径完全一致。
    private static let extLogDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "Asia/Shanghai")
        f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        return f
    }()

    /// 【APP34】向 App Group vpn_trace.log 追加一行扩展日志（通用入口）。
    /// 与 writeGoLanExtLog 共用同一文件与格式，主 App 会按模块关键字归类。
    private func writeExtLog(_ level: String, _ message: String) {
        let ts = Self.extLogDateFormatter.string(from: Date())
        let line = "\(ts) \(level) \(message)\n"
        for dir in sharedDirURLs() {
            let url = dir.appendingPathComponent("vpn_trace.log")
            if let h = try? FileHandle(forWritingTo: url) {
                h.seekToEndOfFile()
                h.write(line.data(using: .utf8) ?? Data())
                try? h.close()
            } else {
                try? line.write(to: url, atomically: true, encoding: .utf8)
            }
        }
    }

    /// 【APP83 任务4.2】自检压缩：
    /// 1) vpn_trace.log 超过 256KB 时按换行边界保留末尾 128KB（不截断半行或半个 UTF-8 汉字）；
    /// 2) box.log 超过 512KB 时原地滚动保留最新 256KB（保持同 inode，sing-box 的 O_APPEND fd 持续写入不中断），
    /// 避免扩展长期运行被日志占满存储或触发 Jetsam。
    private func trimExtLogIfNeeded() {
        let maxTraceBytes: UInt64 = 256 * 1024
        let keepTraceBytes: UInt64 = 128 * 1024
        for dir in sharedDirURLs() {
            let url = dir.appendingPathComponent("vpn_trace.log")
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
                  let size = attrs[.size] as? NSNumber,
                  size.uint64Value > maxTraceBytes,
                  let handle = try? FileHandle(forReadingFrom: url)
            else { continue }
            try? handle.seek(toOffset: size.uint64Value - keepTraceBytes)
            let tail = try? handle.readToEnd()
            try? handle.close()
            guard let raw = tail, !raw.isEmpty else { continue }
            let aligned: Data
            if let nl = raw.firstIndex(of: 0x0A), nl + 1 < raw.endIndex {
                aligned = raw.subdata(in: (nl + 1)..<raw.endIndex)
            } else {
                aligned = raw
            }
            try? aligned.write(to: url, options: .atomic)
        }

        if let workDir = activeWorkDir {
            let boxURL = workDir.appendingPathComponent("box.log")
            let maxBoxBytes: UInt64 = 512 * 1024
            let keepBoxBytes: UInt64 = 256 * 1024
            if let attrs = try? FileManager.default.attributesOfItem(atPath: boxURL.path),
               let size = attrs[.size] as? NSNumber,
               size.uint64Value > maxBoxBytes,
               let handle = try? FileHandle(forUpdating: boxURL)
            {
                try? handle.seek(toOffset: size.uint64Value - keepBoxBytes)
                let tail = try? handle.readToEnd()
                if let raw = tail, !raw.isEmpty {
                    let aligned: Data
                    if let nl = raw.firstIndex(of: 0x0A), nl + 1 < raw.endIndex {
                        aligned = raw.subdata(in: (nl + 1)..<raw.endIndex)
                    } else {
                        aligned = raw
                    }
                    try? handle.seek(toOffset: 0)
                    handle.write(aligned)
                    handle.truncateFile(atOffset: UInt64(aligned.count))
                }
                try? handle.close()
            }
        }
    }

    private func loadRawConfigText() throws -> String {
        if let configPath = (protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["config_path"] as? String,
           !configPath.isEmpty
        {
            resolvedSharedDirURL = URL(fileURLWithPath: configPath).deletingLastPathComponent()
            return try String(contentsOfFile: configPath, encoding: .utf8)
        } else if let inlineConfig = (protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["config"] as? String
        {
            return inlineConfig
        } else {
            throw NSError(domain: "PrismVPN", code: 1, userInfo: [NSLocalizedDescriptionKey: "缺少配置（providerConfiguration.config_path）"])
        }
    }

    // MARK: - 启动隧道

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        prismProviderRef = self
        // 【APP-2】启动常驻 NWPathMonitor（幂等），短暂等待首帧路由快照落定后再选物理网卡，
        // 避免冷启动瞬间误选残留网卡导致 2.5s 后切网软重启中断在途测速与首包连接。
        startSystemPathMonitor()
        waitForInitialSystemPath(timeoutMs: 120)
        let phy = findActivePhysicalInterface()
        activeBoundInterface = phy.name
        activeBoundIPv4 = phy.ipv4
        // 【APP-3】事件驱动切网检测（替代 3 秒轮询定时器）
        startNetworkPathMonitor()

        if let configPath = (protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["config_path"] as? String,
           !configPath.isEmpty
        {
            resolvedSharedDirURL = URL(fileURLWithPath: configPath).deletingLastPathComponent()
        }

        clearSharedError()
        writeHeartbeat("start(\(phy.name))")

        stateLock.lock()
        if currentState != .stopped {
            stateLock.unlock()
            let err = NSError(domain: "PrismVPN", code: -1, userInfo: [NSLocalizedDescriptionKey: "内核正在运行或状态切换中"])
            completionHandler(err)
            return
        }
        currentState = .starting
        stateLock.unlock()

        let configText: String
        do {
            configText = try loadRawConfigText()
        } catch {
            failStart(code: 3, message: "无法读取共享配置文件: \(error.localizedDescription)", completionHandler: completionHandler)
            return
        }

        let baseDir = resolvedSharedDirURL
            ?? FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: prismAppGroupID)
            ?? FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        let workDir = baseDir.appendingPathComponent("prism_work", isDirectory: true)
        activeWorkDir = workDir

        vpnQueue.async { [weak self] in
            guard let self = self else { return }

            do {
                try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
                // 【v0.4.16 任务1】不再拷贝 geoip.db / geosite.db：iOS 扩展已剥离所有
                // geosite/geoip 规则与 route.geoip/geosite/rule_set，NE 扩展进程
                // 不加载任何 rule-provider 数据文件，避免启动时 I/O 与内存开销。

                // 【APP11 任务5.1】启动前清空 box.log / vpn_trace.log：
                // 内核以 append 模式写 box.log，跨会话累积会让运行日志里
                // 堆满历史内核报错（8.8.8.8:853 i/o timeout 等）；vpn_trace.log
                // 是本扩展自写的实况日志，同样逐会话累积。启动前截断，
                // 保证日志只反映本次会话。
                for logName in ["box.log", "vpn_trace.log"] {
                    let u = workDir.appendingPathComponent(logName)
                    try? FileManager.default.removeItem(at: u)
                    FileManager.default.createFile(atPath: u.path, contents: nil)
                }

                let currentPhy = phy
                self.activeBoundInterface = currentPhy.name
                self.activeBoundIPv4 = currentPhy.ipv4
                let sanitizedConfig = self.sanitizeConfigForExtension(
                    configText,
                    workDir: workDir,
                    phyName: currentPhy.name,
                    phyIPv4: currentPhy.ipv4
                )
                // 预解析与网卡取值都在 PrismVPNStart（内部才 setTunnelNetworkSettings）
                // 之前完成，保证 WireGuard 服务器 IP 落地时 UDP 会话仍绑定物理网卡

                let callbacks = prism_vpn_cbs(
                    open_tun: prismOpenTun,
                    protect_socket: prismProtectSocket,
                    under_extension: prismUnderExtension
                )
                PrismVPNSetCallbacks(callbacks)
                self.writeHeartbeat("calling-PrismVPNStart(\(currentPhy.name))")

                let errorPtr = sanitizedConfig.withCString { configPtr in
                    workDir.path.withCString { dirPtr in
                        PrismVPNStart(
                            UnsafeMutablePointer(mutating: configPtr),
                            UnsafeMutablePointer(mutating: dirPtr)
                        )
                    }
                }

                if let errorPtr = errorPtr {
                    let message = String(cString: errorPtr)
                    PrismKernelFree(errorPtr)
                    // 【APP-11 任务1.1】移除 go-lan-home 静默剥离降级：
                    // 过去配置有误时自动剥掉回家出站并"启动成功"，用户以为
                    // Go Lan 已生效，实际家里根本连不上，问题被长期掩盖。
                    // 现在错误必须原样上抛到前端，让用户明确看到失败原因。
                    self.writeHeartbeat("start-failed:\(message)")
                    throw NSError(domain: "PrismVPN", code: 2, userInfo: [NSLocalizedDescriptionKey: message])
                }

                self.stateLock.lock()
                self.currentState = .running
                self.stateLock.unlock()

                self.writeHeartbeat("running(\(currentPhy.name))")
                // 关键路径完成：立即回调系统通知已连接，日志摘要与 Go Lan 首次握手异步后置执行，
                // 消除启动主链路中对完整 JSON 的两次冗余反序列化。
                DispatchQueue.main.async {
                    self.startHeartbeatTimer()
                    self.startConfigWatchTimer()
                    completionHandler(nil)
                }
                self.vpnQueue.async { [weak self] in
                    guard let self = self else { return }
                    self.writeExtLog(
                        "INFO",
                        "[Start] 隧道已就绪: 网卡=\(currentPhy.name) ipv4=\(currentPhy.ipv4.isEmpty ? "-" : currentPhy.ipv4) 模式=\(self.currentOutboundMode())"
                    )
                    self.writeGoLanExtLog(sanitizedConfig)
                    self.scheduleGoLanWarmup(sanitizedConfig: sanitizedConfig)
                }
            } catch {
                self.failStart(code: 2, message: error.localizedDescription, completionHandler: completionHandler)
            }
        }
    }

    /// 当检测到物理网络切换（如出门从 Wi-Fi en0 切换到蜂窝流量 pdp_ip0，或回家从 pdp_ip0 切回 en0）时，
    /// 自动热重载 sing-box 内核并绑定到新网卡，彻底解决切流量断网问题
    private func checkAndReloadIfNetworkChanged() {
        stateLock.lock()
        let isRunning = (currentState == .running)
        stateLock.unlock()
        guard isRunning, !isReloadingForNetworkChange else { return }

        let latestPhy = findActivePhysicalInterface()
        // ipa-8 隐患 C：仅当新候选网卡具备真实可路由 IP 时才热重载。
        // 飞行模式/电梯等短暂完全无网时 findActivePhysicalInterface 走
        // 盲猜兜底（hasRoutableIP=false），此时保持现有隧道待机，等
        // 信号恢复（真实网卡出现）后再平滑切网，绝不报错停止
        guard !latestPhy.name.isEmpty, latestPhy.hasRoutableIP else { return }
        // 【v0.4.19 任务1.1】双重保险：即使前面采集逻辑被其他路径改动，也
        // 绝不允许把隧道虚拟网卡（utun*/ipsec*/lo*）或 Prism TUN 地址
        // 172.19.0.1 当作物理网络切换目标，根治 pdp_ip0 -> utun5 自锁崩溃。
        guard !latestPhy.name.hasPrefix("utun"),
              !latestPhy.name.hasPrefix("ipsec"),
              !latestPhy.name.hasPrefix("lo"),
              latestPhy.ipv4 != "172.19.0.1"
        else { return }

        // 【APP62 任务1 机制3】同时比对网卡名称与物理 IPv4：
        // - 名称变化：Wi-Fi ↔ 蜂窝 物理通道切换；
        // - 名称不变但 IP 变化：5G 基站切换 / Wi-Fi 漫游，旧 UDP 四元组已失效。
        let ifNameChanged = latestPhy.name != activeBoundInterface
        let ipChanged = !latestPhy.ipv4.isEmpty
            && !activeBoundIPv4.isEmpty
            && latestPhy.ipv4 != activeBoundIPv4
        guard ifNameChanged || ipChanged else { return }

        // 新一轮网络变化：取消上一轮基站切换的延迟软重启
        pendingCellHandoverRestart?.cancel()
        pendingCellHandoverRestart = nil

        if ifNameChanged {
            let oldIf = activeBoundInterface
            let newIf = latestPhy.name
            // 【APP50 任务1】切网软重启：bind_interface / default_interface 已
            // 恢复为显式物理网卡绑定（根治 no available network interface），
            // 而 sing-box v1.11.3 的 Clash API PUT /configs 为空实现、无法热更
            // 出站网卡绑定，因此物理网卡实质切换（en0 ↔ pdp_ip0）时必须软重启
            // Go 内核：重新 sanitize 磁盘配置并以新网卡重启。NEPacketTunnel
            // 会话与 utun 保持不变，主 APP UI 不闪断。
            writeExtLog("INFO", "🌐 物理网络切换 \(oldIf) -> \(newIf) (\(latestPhy.ipv4))，软重启内核重新绑定物理网卡")
            isReloadingForNetworkChange = true
            writeHeartbeat("netSwitch:\(oldIf)->\(newIf)")

            vpnQueue.async { [weak self] in
                guard let self = self else { return }
                self.restartKernelOnCurrentQueue(newPhy: latestPhy)
                self.activeBoundIPv4 = latestPhy.ipv4
                self.refreshOnDemandBypassIfNeeded(phyName: newIf, phyIPv4: latestPhy.ipv4)
                self.isReloadingForNetworkChange = false
                if self.pendingOutboundModeCheck {
                    self.pendingOutboundModeCheck = false
                    self.checkOutboundModeHotSwitchOnVpnQueue()
                }
                // 【APP69 任务2】软重启完成后的握手由 scheduleGoLanWarmup
                // 内部的 kernel-start 统一触发，不再额外叠加 net-switch。
            }
            return
        }

        // 【APP62 任务1 机制3】同网卡 IP 变化（5G 基站切换 / Wi-Fi 漫游）：
        // 旧 UDP 四元组已随运营商 NAT 端口变化而失效。先清空内核中的死连接
        // 并立即重握手；若 4 秒后仍未见效，则软重启内核重新绑定新 IP。
        writeExtLog("INFO", "📶 同网卡 IP 变化 \(activeBoundIPv4) -> \(latestPhy.ipv4)，清空死连接并重握手")
        writeHeartbeat("cellHandover:\(latestPhy.ipv4)")
        activeBoundIPv4 = latestPhy.ipv4

        vpnQueue.async { [weak self] in
            guard let self = self else { return }
            self.clearClashConnections()
            let work = DispatchWorkItem { [weak self] in
                guard let self = self else { return }
                guard !self.isReloadingForNetworkChange,
                      self.activeBoundInterface == latestPhy.name,
                      self.activeBoundIPv4 == latestPhy.ipv4
                else { return }
                self.isReloadingForNetworkChange = true
                self.writeExtLog("WARN", "📶 基站切换后 WG 仍无响应，软重启内核重新绑定 \(latestPhy.name) (\(latestPhy.ipv4))")
                self.restartKernelOnCurrentQueue(newPhy: latestPhy)
                self.refreshOnDemandBypassIfNeeded(phyName: latestPhy.name, phyIPv4: latestPhy.ipv4)
                self.isReloadingForNetworkChange = false
                if self.pendingOutboundModeCheck {
                    self.pendingOutboundModeCheck = false
                    self.checkOutboundModeHotSwitchOnVpnQueue()
                }
            }
            self.pendingCellHandoverRestart = work
            self.vpnQueue.asyncAfter(deadline: .now() + 4.0, execute: work)
        }
    }

    /// 【APP62 任务1 机制4】系统休眠唤醒自愈：唤醒瞬间运营商 / 路由器
    /// 的 UDP NAT 映射通常已被回收，这里重新比对物理网卡与 IP，必要时
    /// 软重启内核，并无条件触发一次 go-lan-* 重握手。
    override func wake() {
        super.wake()
        vpnQueue.async { [weak self] in
            guard let self = self else { return }
            self.checkAndReloadIfNetworkChanged()
            self.triggerExtensionGoLanHandshakes(reason: "device-wake")
        }
    }

    /// 【APP50 任务1】物理网卡切换后的内核软重启（必须在 vpnQueue 调用）：
    /// PrismVPNStop → 等待旧内核释放端口 → 重新读取磁盘原始配置并以新物理
    /// 网卡重新 sanitize（route.default_interface 与全部出站 bind_interface
    /// 指向新网卡）→ PrismVPNStart。隧道会话不销毁，UI 侧计时器不重置。
    private func restartKernelOnCurrentQueue(newPhy: PhysicalInterface) {
        // 【APP69 任务2】串行锁：任一时刻只允许一次软重启，杜绝并发
        // PrismVPNStop/Start 交叠导致的 44 秒卡死。
        guard !isReloadingKernel else { return }
        guard let workDir = activeWorkDir,
              let rawConfig = try? loadRawConfigText()
        else { return }
        isReloadingKernel = true
        defer { isReloadingKernel = false }
        // 先取消在途握手探测，避免其阻塞 Go 侧 Close（内存尖峰根因）
        cancelPendingGoLanProbes()
        PrismVPNStop()
        // 旧内核非阻塞关闭（内部 1500ms 上限），等待其完全释放 mixed-in /
        // Clash API 端口与 utun fd，避免新内核 bind 冲突。
        // 【APP69 任务2】1.8s → 0.4s：PrismVPNStop 已同步等待关闭完成，
        // 过长的 sleep 只会放大切网卡顿。
        Thread.sleep(forTimeInterval: 0.4)
        let sanitized = sanitizeConfigForExtension(
            rawConfig,
            workDir: workDir,
            phyName: newPhy.name,
            phyIPv4: newPhy.ipv4
        )
        writeGoLanExtLog(sanitized)
        let errorPtr = sanitized.withCString { configPtr in
            workDir.path.withCString { dirPtr in
                PrismVPNStart(
                    UnsafeMutablePointer(mutating: configPtr),
                    UnsafeMutablePointer(mutating: dirPtr)
                )
            }
        }
        if let errorPtr = errorPtr {
            let message = String(cString: errorPtr)
            PrismKernelFree(errorPtr)
            writeExtLog("WARN", "🌐 切网软重启内核失败: \(message)")
            writeHeartbeat("netSwitch-restart-failed")
            return
        }
        activeBoundInterface = newPhy.name
        activeBoundIPv4 = newPhy.ipv4
        writeHeartbeat("running(\(newPhy.name))")
        writeExtLog("INFO", "🌐 内核已切换至 \(newPhy.name) (\(newPhy.ipv4))，全部出站已重新绑定")
        scheduleGoLanWarmup(sanitizedConfig: sanitized)
    }

    /// 【APP49 任务7】Go Lan On-Demand 直连热更新：切网后本机 Wi-Fi 网段
    /// 变化时重算「同局域网直连」命中集合；与上次生效集合不一致才落盘
    /// sidecar 并单独 setTunnelNetworkSettings（Go 内核持续运行不中断）。
    private func refreshOnDemandBypassIfNeeded(phyName: String, phyIPv4: String) {
        guard let workDir = activeWorkDir else { return }
        let meta = loadGoLanProfileMetadata(workDir)
        guard !meta.isEmpty else { return }
        let wifiIP: String? = phyName.hasPrefix("en")
            ? (localInterfaceIPv4(phyName) ?? (phyIPv4.isEmpty ? nil : phyIPv4))
            : nil
        var desired: [String] = []
        var payload: [[String: Any]] = []
        for (tag, m) in meta {
            guard m.bypass, let wifi = wifiIP else { continue }
            var tagCidrs: [String] = []
            for raw in m.cidrs {
                let cidr = cleanCIDR(raw)
                guard !cidr.isEmpty, ipv4InCidr(wifi, cidr) else { continue }
                if !desired.contains(cidr) { desired.append(cidr) }
                if !tagCidrs.contains(cidr) { tagCidrs.append(cidr) }
            }
            if !tagCidrs.isEmpty { payload.append(["tag": tag, "cidrs": tagCidrs]) }
        }
        let current = loadGoLanBypassCidrs()
        guard Set(current) != Set(desired) else { return }
        // 落盘 sidecar，保持与 openTun 读取口径一致
        let sidecarURL = workDir.appendingPathComponent("golan_bypass.json")
        if let data = try? JSONSerialization.data(withJSONObject: payload) {
            try? data.write(to: sidecarURL)
        }
        guard let settings = lastAppliedTunSettings, let ipv4 = settings.ipv4Settings else { return }
        var excluded: [NEIPv4Route] = []
        for cidrStr in desired {
            guard let parsed = parseIPv4Prefix(cidrStr), parsed.prefix > 0 else { continue }
            excluded.append(
                NEIPv4Route(
                    destinationAddress: parsed.networkAddress,
                    subnetMask: parsed.subnetMask
                )
            )
        }
        // 【APP80 任务1.2.2】致命修复：本函数此前只用 desired 重建
        // excludedRoutes，把 openTun 里已配置的直连 DNS 与 WG 服务端 IP
        // 整组抹掉 → 223.5.5.5:53 的查询被默认路由吸回 utun，触发
        // `DNS query loopback in transport[dns-direct]`，全节点 0ms DEAD。
        // 现在与 openTun 完全一致地追加永久直出项，任何时刻都不丢失。
        for epIP in loadGoLanWgServerIPs() {
            excluded.append(
                NEIPv4Route(destinationAddress: epIP, subnetMask: "255.255.255.255")
            )
        }
        for upstreamDNS in ["223.5.5.5", "223.6.6.6", "119.29.29.29", "119.28.28.28", "180.76.76.76", "114.114.114.114"] {
            excluded.append(
                NEIPv4Route(destinationAddress: upstreamDNS, subnetMask: "255.255.255.255")
            )
        }
        // 【APC4 任务1.4】规则/直连模式：CN 直连 CIDR 在 L3 层直接绕开 utun
        // （与 sing-box route_exclude_address / 内核规则分流双保险）；
        // 全局代理模式不排除，保证「所有流量出境」的用户预期。
        let activeMode = currentOutboundMode()
        lastAppliedOutboundMode = activeMode
        if activeMode != "global" {
            for cidrStr in cnDirectCIDRs {
                guard let parsed = parseIPv4Prefix(cidrStr), parsed.prefix > 0 else { continue }
                excluded.append(
                    NEIPv4Route(
                        destinationAddress: parsed.networkAddress,
                        subnetMask: parsed.subnetMask
                    )
                )
            }
            writeExtLog("INFO", "[GoLan-Ext] 🇨🇳 CN 直连网段已写入 excludedRoutes (\(cnDirectCIDRs.count))")
        }
        ipv4.excludedRoutes = excluded
        let label = desired.isEmpty ? "🔒 恢复隧道" : "⚡ On-Demand 直连"
        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                self?.writeExtLog("WARN", "[GoLan-Ext] On-Demand 路由热更新失败: \(error.localizedDescription)")
            } else {
                self?.writeExtLog("INFO", "[GoLan-Ext] \(label)：excludedRoutes=\(desired)")
            }
        }
    }

    private func failStart(code: Int, message: String, completionHandler: @escaping (Error?) -> Void) {
        stateLock.lock()
        currentState = .stopped
        stateLock.unlock()

        let fullMessage: String
        if let tunErr = lastOpenTunError, !tunErr.isEmpty {
            fullMessage = "\(message) [openTun原因: \(tunErr)]"
        } else {
            fullMessage = message
        }

        writeSharedError(fullMessage)
        writeHeartbeat("startFailed(\(lastHeartbeatStage))")
        let err = NSError(domain: "PrismVPN", code: code, userInfo: [NSLocalizedDescriptionKey: fullMessage])
        DispatchQueue.main.async {
            completionHandler(err)
        }
    }

    /// 【APP-3】事件驱动切网：NWPathMonitor 在系统网络路径真正变化
    ///（Wi-Fi ⇄ 蜂窝、断网恢复、默认路由切换）时才回调，网络稳定时
    /// CPU / 磁盘开销为 0；替代原先每 3 秒调用一次 getifaddrs 的定时器。
    /// 【APP48 任务5.4】稳网判定：系统切网瞬间会连续触发 3~5 次
    /// pathUpdateHandler（Wi-Fi 掉信号 → 蜂窝 → 默认路由生效），旧版 0.5s
    /// 去抖会在「半切换」状态下热重载内核，导致隧道反复重建甚至被系统杀。
    /// 现改为 1.5s 静默去抖 + 合并同一轮所有回调，路径稳定后才重载一次。
    private func startNetworkPathMonitor() {
        pathMonitor?.cancel()
        pendingPathCheck?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            // 仅在路径可用时进入去抖；断网/不可用不触发无意义重启
            guard path.status == .satisfied else { return }
            self.vpnQueue.async { [weak self] in
                guard let self = self else { return }
                self.pendingPathCheck?.cancel()
                let work = DispatchWorkItem { [weak self] in
                    self?.checkAndReloadIfNetworkChanged()
                }
                self.pendingPathCheck = work
                // 【APP69 任务2】2.5s 去抖：等待交换机/基带完成路由收敛，
                // 避免半切换状态下软重启内核导致隧道反复重建
                self.vpnQueue.asyncAfter(deadline: .now() + 2.5, execute: work)
            }
        }
        monitor.start(queue: vpnQueue)
        pathMonitor = monitor
    }

    /// 低频心跳（60s）：仅用于主 App 看门狗判定扩展存活与故障阶段，
    /// 不再承担网卡检测职责（切网由 NWPathMonitor 事件驱动）
    private func startHeartbeatTimer() {
        heartbeatTimer?.invalidate()
        let t = Timer.scheduledTimer(withTimeInterval: 60.0, repeats: true) { [weak self] _ in
            guard let self = self else { return }
            self.writeHeartbeat("alive(\(self.activeBoundInterface))")
            // 【APP83 任务4.2】心跳顺带压缩扩展日志，防止 vpn_trace.log
            // 无限增长占满扩展内存配额触发 Jetsam。
            self.trimExtLogIfNeeded()
        }
        // 允许 iOS 电源管理合并定时器唤醒，降低待机能耗
        t.tolerance = 10.0
        RunLoop.main.add(t, forMode: .common)
        heartbeatTimer = t
    }

    /// 检查共享配置文件 mtime 是否前进：统一串行派发至 vpnQueue（消除主线程定时器
    /// 与 kqueue 回调对 lastConfigMTime / isReloadingForNetworkChange 的数据竞争），
    /// 并做 250ms 去抖 + JSON 完整性校验，防止写入窗口内的半截文件触发内核重启。
    private func checkConfigHotReload() {
        vpnQueue.async { [weak self] in
            guard let self = self else { return }
            // 先检测运行期出站模式热切换（规则/直连 <-> 全局）：仅热更新 L3 excludedRoutes，
            // 全程不重启 Go 内核，保证 VPN 不断线、计时器不归零。
            self.checkOutboundModeHotSwitchOnVpnQueue()

            guard let latest = self.configFileModificationDate() else { return }
            guard let last = self.lastConfigMTime else {
                self.lastConfigMTime = latest
                return
            }
            guard latest > last else { return }
            self.lastConfigMTime = latest
            self.stateLock.lock()
            let running = (self.currentState == .running)
            self.stateLock.unlock()
            guard running else { return }

            self.pendingConfigReload?.cancel()
            let work = DispatchWorkItem { [weak self] in
                guard let self = self else { return }
                self.stateLock.lock()
                let stillRunning = (self.currentState == .running)
                self.stateLock.unlock()
                guard stillRunning, !self.isReloadingForNetworkChange, self.activeWorkDir != nil else { return }
                // 预校验配置文件完整性：确保是合法 JSON 且含 inbounds/outbounds，
                // 绝不因损坏或未落盘完成的文本停掉正在工作的内核
                guard let raw = try? self.loadRawConfigText(),
                      let data = raw.data(using: .utf8),
                      let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                      obj["inbounds"] != nil,
                      obj["outbounds"] != nil
                else {
                    self.writeExtLog("WARN", "📥 热重载配置文件校验未通过，保留当前内核会话")
                    return
                }
                let phy = self.boundPhysicalInterface()
                self.isReloadingForNetworkChange = true
                self.writeExtLog("INFO", "📥 检测到配置更新，软重启内核加载最新策略与节点（\(phy.name) \(phy.ipv4)）")
                self.writeHeartbeat("config-reload")
                self.restartKernelOnCurrentQueue(newPhy: phy)
                self.refreshOnDemandBypassIfNeeded(phyName: phy.name, phyIPv4: phy.ipv4)
                self.isReloadingForNetworkChange = false
                if self.pendingOutboundModeCheck {
                    self.pendingOutboundModeCheck = false
                    self.checkOutboundModeHotSwitchOnVpnQueue()
                }
            }
            self.pendingConfigReload = work
            self.vpnQueue.asyncAfter(deadline: .now() + 0.25, execute: work)
        }
    }

    /// 【APP65 任务3.1 / 低能耗优化】订阅热更新监视：
    /// 1) kqueue 监听共享目录写入事件（事件驱动、零空转唤醒、毫秒级响应）；
    /// 2) 30s 容差合并兜底定时器（tolerance=10s），防原子替换跨挂载漏事件。
    private func startConfigWatchTimer() {
        configWatchTimer?.invalidate()
        configWatchTimer = nil
        configDirWatcher?.cancel()
        configDirWatcher = nil
        vpnQueue.async { [weak self] in
            guard let self = self else { return }
            self.pendingConfigReload?.cancel()
            self.pendingConfigReload = nil
            self.lastConfigMTime = self.configFileModificationDate()
        }

        if let dirPath = sharedConfigFileURL()?.deletingLastPathComponent().path {
            let fd = open(dirPath, O_EVTONLY)
            if fd >= 0 {
                let source = DispatchSource.makeFileSystemObjectSource(
                    fileDescriptor: fd,
                    eventMask: .write,
                    queue: vpnQueue
                )
                source.setEventHandler { [weak self] in
                    self?.checkConfigHotReload()
                }
                source.setCancelHandler {
                    close(fd)
                }
                source.resume()
                configDirWatcher = source
            }
        }

        let t = Timer.scheduledTimer(withTimeInterval: 30.0, repeats: true) { [weak self] _ in
            self?.checkConfigHotReload()
        }
        t.tolerance = 10.0
        RunLoop.main.add(t, forMode: .common)
        configWatchTimer = t
    }

    /// 共享配置文件 URL（providerConfiguration.config_path 优先，回落 App Group）
    private func sharedConfigFileURL() -> URL? {
        if let configPath = (protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["config_path"] as? String,
           !configPath.isEmpty
        {
            return URL(fileURLWithPath: configPath)
        }
        let base = resolvedSharedDirURL
            ?? FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: prismAppGroupID)
        return base?.appendingPathComponent("prism_config.json")
    }

    private func configFileModificationDate() -> Date? {
        guard let url = sharedConfigFileURL(),
              let values = try? url.resourceValues(forKeys: [.contentModificationDateKey])
        else { return nil }
        return values.contentModificationDate
    }

    /// 共享出站模式热切换标记文件 URL（与 prism_config.json 同目录，供 kqueue 毫秒级感知）
    private func sharedOutboundModeFileURL() -> URL? {
        guard let dir = sharedConfigFileURL()?.deletingLastPathComponent() else { return nil }
        return dir.appendingPathComponent("prism_outbound_mode.txt")
    }

    /// 【APC4 任务1.4 + 三模无缝热切换】当前出站模式：
    /// 优先读取主 App 热切换写入的 prism_outbound_mode.txt，缺省回落至共享配置
    /// experimental.clash_api.default_mode，均不可读时按 rule 处理。
    private func currentOutboundMode() -> String {
        if let modeURL = sharedOutboundModeFileURL(),
           let raw = try? String(contentsOf: modeURL, encoding: .utf8)
        {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if trimmed == "rule" || trimmed == "global" || trimmed == "direct" {
                return trimmed
            }
        }
        guard let url = sharedConfigFileURL(),
              let data = try? Data(contentsOf: url),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let experimental = root["experimental"] as? [String: Any],
              let clash = experimental["clash_api"] as? [String: Any],
              let mode = clash["default_mode"] as? String,
              !mode.isEmpty
        else { return "rule" }
        return mode.lowercased()
    }

    /// 网络切换/配置重载期间若收到出站模式文件变更事件，置位并在重载完成后立即补检（仅在 vpnQueue 访问）
    private var pendingOutboundModeCheck = false

    /// 运行期出站模式热更新 L3 excludedRoutes（必须在 vpnQueue 上调用，零内核重启）：
    /// - 切换至 global：移除 CN 直连网段排除，使国内 IPv4 流量同样经 TUN 走 GLOBAL 代理；
    /// - 切换回 rule / direct：恢复 158 条 CN 直连网段到 excludedRoutes，恢复硬件级直连效率；
    /// - 始终保留 On-Demand 局域网直连、WG 服务端 /32 与国内公共 DNS /32 豁免。
    private func checkOutboundModeHotSwitchOnVpnQueue() {
        stateLock.lock()
        let running = (currentState == .running)
        stateLock.unlock()
        guard running else { return }
        if isReloadingForNetworkChange {
            pendingOutboundModeCheck = true
            return
        }
        guard let settings = lastAppliedTunSettings, let ipv4 = settings.ipv4Settings else { return }

        let nextMode = currentOutboundMode()
        if lastAppliedOutboundMode.isEmpty {
            lastAppliedOutboundMode = nextMode
            return
        }
        guard nextMode != lastAppliedOutboundMode else { return }
        let prevExcludeCn = (lastAppliedOutboundMode != "global")
        let nextExcludeCn = (nextMode != "global")
        // rule <-> direct 之间 excludedRoutes 集合一致，无需触碰系统隧道网络设置
        guard prevExcludeCn != nextExcludeCn else {
            lastAppliedOutboundMode = nextMode
            return
        }

        var excluded: [NEIPv4Route] = []
        for cidrStr in loadGoLanBypassCidrs() {
            guard let parsed = parseIPv4Prefix(cidrStr), parsed.prefix > 0 else { continue }
            excluded.append(
                NEIPv4Route(
                    destinationAddress: parsed.networkAddress,
                    subnetMask: parsed.subnetMask
                )
            )
        }
        for epIP in loadGoLanWgServerIPs() {
            excluded.append(
                NEIPv4Route(destinationAddress: epIP, subnetMask: "255.255.255.255")
            )
        }
        for upstreamDNS in ["223.5.5.5", "223.6.6.6", "119.29.29.29", "119.28.28.28", "180.76.76.76", "114.114.114.114"] {
            excluded.append(
                NEIPv4Route(destinationAddress: upstreamDNS, subnetMask: "255.255.255.255")
            )
        }
        if nextExcludeCn {
            for cidrStr in cnDirectCIDRs {
                guard let parsed = parseIPv4Prefix(cidrStr), parsed.prefix > 0 else { continue }
                excluded.append(
                    NEIPv4Route(
                        destinationAddress: parsed.networkAddress,
                        subnetMask: parsed.subnetMask
                    )
                )
            }
        }
        ipv4.excludedRoutes = excluded
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            self.vpnQueue.async {
                if let error = error {
                    // 保持 lastAppliedOutboundMode 不变，允许下次事件或兜底周期自动重试
                    self.writeExtLog("WARN", "[Mode-HotSwitch] L3 路由热更新失败(\(nextMode)): \(error.localizedDescription)")
                } else {
                    self.lastAppliedOutboundMode = nextMode
                    self.clearNonLanClashConnections()
                    self.writeExtLog("INFO", "[Mode-HotSwitch] 出站模式热切换(\(nextMode))：CN L3 排除=\(nextExcludeCn)")
                    if self.currentOutboundMode() != nextMode {
                        self.checkOutboundModeHotSwitchOnVpnQueue()
                    }
                }
            }
        }
    }

    /// 当前绑定的物理网卡（配置热重载时沿用已生效的绑定，不做重新探测）
    private func boundPhysicalInterface() -> PhysicalInterface {
        let name = activeBoundInterface.isEmpty ? cachedPhysicalIfName : activeBoundInterface
        let ip = activeBoundIPv4.isEmpty
            ? (localInterfaceIPv4(name) ?? "")
            : activeBoundIPv4
        return PhysicalInterface(
            name: name,
            index: cachedPhysicalIfIndex,
            hasRoutableIP: !ip.isEmpty,
            ipv4: ip
        )
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        stateLock.lock()
        currentState = .stopping
        stateLock.unlock()

        DispatchQueue.main.async {
            self.heartbeatTimer?.invalidate()
            self.heartbeatTimer = nil
            // 【APP65 任务3.1】停止订阅热更新配置监视器
            self.configWatchTimer?.invalidate()
            self.configWatchTimer = nil
            self.configDirWatcher?.cancel()
            self.configDirWatcher = nil
            self.vpnQueue.async {
                self.pendingConfigReload?.cancel()
                self.pendingConfigReload = nil
                self.lastConfigMTime = nil
                self.lastAppliedOutboundMode = ""
            }
            // 【APP69 任务2】停止在途 Go Lan 握手探测（25 秒保活已移除），
            // 并取消待执行的基站切换软重启
            self.cancelPendingGoLanProbes()
            self.pendingCellHandoverRestart?.cancel()
            self.pendingCellHandoverRestart = nil
        }
        pathMonitor?.cancel()
        pathMonitor = nil

        writeHeartbeat("stopped:\(reason.rawValue)")

        // 【APP22 任务2.2】PrismVPNStop 已改为非阻塞超时关闭（内部 1500ms
        // 上限，先摘指针再异步关闭），此处调用后立即回调 completionHandler()，
        // 绝不等待 wireguard[go-lan-home] 关闭完成，杜绝系统判定 stop 超时；
        // 进程在 Go 侧关闭窗口（1.8s）结束后退出，完成最终清理。
        DispatchQueue.global(qos: .userInitiated).async {
            PrismVPNStop()
        }
        DispatchQueue.main.async {
            completionHandler()
            DispatchQueue.global().asyncAfter(deadline: .now() + 1.8) {
                exit(0)
            }
        }
    }

    // MARK: - OpenTun

    /// 【APP39 任务2.1】读取 sanitizeConfigForExtension 写下的回家网段清单
    /// （workDir/golan_routes.json，如 10.196.0.0/24、10.31.2.0/23、
    /// 192.168.10.0/24）。openTun 在 PrismVPNStart 内部被回调，此时
    /// sanitize 已经执行完毕、activeWorkDir 也已就绪，因此必定能拿到。
    /// 读取失败返回空数组（仅保留默认路由，不影响全局代理）。
    private func loadGoLanRouteCidrs() -> [String] {
        guard let workDir = activeWorkDir else { return [] }
        let url = workDir.appendingPathComponent("golan_routes.json")
        guard let data = try? Data(contentsOf: url),
              let arr = (try? JSONSerialization.jsonObject(with: data)) as? [String]
        else { return [] }
        return arr
    }

    /// 【APP50 任务1】读取 sanitizeConfigForExtension 落盘的全部 go-lan-*
    /// WG 服务端公网 IP（workDir/golan_wg_server.txt，每行一个，如
    /// 14.105.27.177、123.144.208.12）。openTun 将其以 /32 写入
    /// ipv4Settings.excludedRoutes，确保 WG 外层 UDP 握手包 100% 从物理
    /// 网卡直发，根治 sendmsg: network is unreachable。
    private func loadGoLanWgServerIPs() -> [String] {
        guard let workDir = activeWorkDir else { return [] }
        let url = workDir.appendingPathComponent("golan_wg_server.txt")
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        var out: [String] = []
        for line in text.components(separatedBy: .newlines) {
            let ip = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if isValidIPv4Literal(ip), !ip.hasPrefix("127."), !out.contains(ip) {
                out.append(ip)
            }
        }
        return out
    }

    /// 【APP40 任务2】读取 Rust 写下的多路档案元数据
    /// （workDir/golan_profiles.json: [{"tag","name","cidrs","bypassOnLocalLan"}]）。
    /// 侧车只用于扩展侧 On-Demand 判定，绝不写入内核 JSON。
    private func loadGoLanProfileMetadata(_ workDir: URL) -> [String: GoLanProfileMeta] {
        let url = workDir.appendingPathComponent("golan_profiles.json")
        guard let data = try? Data(contentsOf: url),
              let arr = (try? JSONSerialization.jsonObject(with: data)) as? [[String: Any]]
        else { return [:] }
        var out: [String: GoLanProfileMeta] = [:]
        for item in arr {
            guard let tag = item["tag"] as? String, !tag.isEmpty else { continue }
            let bypass = (item["bypassOnLocalLan"] as? Bool) ?? true
            let cidrs = (item["cidrs"] as? [String]) ?? []
            let probeTarget = (item["probeTarget"] as? String) ?? ""
            out[tag] = GoLanProfileMeta(bypass: bypass, cidrs: cidrs, probeTarget: probeTarget)
        }
        return out
    }

    /// 无公网穿透侧车（workDir/golan_p2p.json）提取中继服务器与对端网关公网 IPv4，
    /// 纳入 golan_wg_server.txt 排除路由，避免外层 P2P 打洞与中继流量回环进入 utun。
    private func loadGoLanP2pRelayIPs(_ workDir: URL) -> [String] {
        let url = workDir.appendingPathComponent("golan_p2p.json")
        guard let data = try? Data(contentsOf: url),
              let arr = (try? JSONSerialization.jsonObject(with: data)) as? [[String: Any]]
        else { return [] }
        var out: [String] = []
        func appendIPv4(_ raw: String?) {
            guard let raw = raw else { return }
            let clean = cleanVisibleASCII(raw)
            let host = clean.split(separator: ":").first.map(String.init) ?? clean
            if isValidIPv4Literal(host), !host.hasPrefix("127."), !out.contains(host) {
                out.append(host)
            }
        }
        for item in arr {
            appendIPv4(item["relay_ip"] as? String)
            appendIPv4(item["gateway_stun_addr"] as? String)
            appendIPv4(item["gateway_direct"] as? String)
        }
        return out
    }

    /// 【APP40 任务2】On-Demand 直连侧车：本轮被判定为「同局域网直连」的网段
    /// （workDir/golan_bypass.json: [{"tag","cidrs"}]）。openTun 读取后
    /// 写入 ipv4Settings.excludedRoutes，让这些网段根本不进入 utun。
    private func loadGoLanBypassCidrs() -> [String] {
        guard let workDir = activeWorkDir else { return [] }
        let url = workDir.appendingPathComponent("golan_bypass.json")
        guard let data = try? Data(contentsOf: url),
              let arr = (try? JSONSerialization.jsonObject(with: data)) as? [[String: Any]]
        else { return [] }
        var out: [String] = []
        for item in arr {
            for cidr in (item["cidrs"] as? [String]) ?? [] where !out.contains(cidr) {
                out.append(cidr)
            }
        }
        return out
    }

    fileprivate func openTun(optionsJSON: String) -> Int32 {
        NSLog("[PrismVPN] openTun options: \(optionsJSON)")
        writeHeartbeat("openTun")

        guard let data = optionsJSON.data(using: .utf8),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            lastOpenTunError = "optionsJSON 解析失败: \(optionsJSON.prefix(200))"
            writeHeartbeat("tunJsonErr")
            return -1
        }

        // 【APP80 任务1.2】utun MTU 恢复 1280（APP79 的 1400 实证在部分
        // 运营商蜂窝网络下会导致大包分片丢失、连接随机卡死）。
        // 1280 是 IPv6 最小 MTU，兼容性最好；MSS 1240 的吞吐损失远小于
        // 分片丢包带来的重传风暴。
        let mtu: Int32 = 1280

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: mtu)

        // 【APP65 任务2.3】虚拟 DNS 地址固定为隧道内的 172.19.0.2：
        // iPhone 的系统 DNS 请求发往 172.19.0.2 后进入 tun-in，由 sing-box
        // 的 dns.rules / dns.final 统一裁决。**严禁**把 223.5.5.5 /
        // 119.29.29.29 / 8.8.8.8 放进 NEDNSSettings(servers:)——iOS 会把这些
        // 地址强制路由回 utun，导致 dns-direct 访问 223.5.5.5 时自我回环，
        // 最终刷屏 `dns: exchange failed ... IN A: EOF`、下载恒为 0。
        // 真实上游 DNS 全部改由下方 excludedRoutes 直出物理网卡（见 APP50 逻辑）。
        let cleanDNS = "172.19.0.2"
        let dnsSettings = NEDNSSettings(servers: [cleanDNS])
        dnsSettings.matchDomains = [""]
        settings.dnsSettings = dnsSettings

        var v4Addresses = prefixes(json["inet4_address"]).filter { !$0.address.contains(":") }
        if v4Addresses.isEmpty {
            v4Addresses = prefixes(json["address"]).filter { !$0.address.contains(":") }
        }
        if v4Addresses.isEmpty {
            v4Addresses = [Prefix(address: "172.19.0.1", prefix: 30)]
        }

        let ipv4 = NEIPv4Settings(
            addresses: v4Addresses.map(\.address),
            subnetMasks: v4Addresses.map { subnetMask(prefix: $0.prefix) }
        )
        // 【APP39 任务2.1】includedRoutes = 默认路由 + 回家网段子网路由：
        // 内网 Web（192.168.10.253:8001/8000）不再依赖 NEProxySettings，
        // 而是把 go-lan-home 的 ip_cidr 网段直接注入系统路由；/24 与 /23
        // 再按 /25 与 /24 拆成两条，规避 iOS NECP 单条 /24 路由被
        // 本地 Wi-Fi 同网段直接短路的问题。
        var included: [NEIPv4Route] = [NEIPv4Route.default()]
        let goLanRouteCidrs = loadGoLanRouteCidrs()
        for cidrStr in goLanRouteCidrs {
            guard let parsed = parseIPv4Prefix(cidrStr), parsed.prefix > 0 else { continue }
            let subnetRoute = NEIPv4Route(
                destinationAddress: parsed.networkAddress,
                subnetMask: parsed.subnetMask
            )
            included.append(subnetRoute)
            if parsed.prefix == 24 {
                let r1 = NEIPv4Route(
                    destinationAddress: parsed.networkAddress,
                    subnetMask: "255.255.255.128"
                )
                let highNet = parsed.net | 128
                let b1 = (highNet >> 24) & 0xFF
                let b2 = (highNet >> 16) & 0xFF
                let b3 = (highNet >> 8) & 0xFF
                let b4 = highNet & 0xFF
                let r2 = NEIPv4Route(
                    destinationAddress: "\(b1).\(b2).\(b3).\(b4)",
                    subnetMask: "255.255.255.128"
                )
                included.append(r1)
                included.append(r2)
            } else if parsed.prefix == 23 {
                let r1 = NEIPv4Route(
                    destinationAddress: parsed.networkAddress,
                    subnetMask: "255.255.255.0"
                )
                let highNet = parsed.net | 256
                let b1 = (highNet >> 24) & 0xFF
                let b2 = (highNet >> 16) & 0xFF
                let b3 = (highNet >> 8) & 0xFF
                let b4 = highNet & 0xFF
                let r2 = NEIPv4Route(
                    destinationAddress: "\(b1).\(b2).\(b3).\(b4)",
                    subnetMask: "255.255.255.0"
                )
                included.append(r1)
                included.append(r2)
            }
        }
        ipv4.includedRoutes = included
        // 【APP40 任务2】On-Demand 同局域网直连：命中本机 Wi-Fi 网段的
        // 回家网段写入 excludedRoutes——这些包直接走物理 Wi-Fi，完全不进
        // utun，既避免 NAS 非对称回包，也省掉一轮 gVisor 转发开销。
        let bypassCidrs = loadGoLanBypassCidrs()
        var excluded: [NEIPv4Route] = []
        for cidrStr in bypassCidrs {
            guard let parsed = parseIPv4Prefix(cidrStr), parsed.prefix > 0 else { continue }
            excluded.append(
                NEIPv4Route(
                    destinationAddress: parsed.networkAddress,
                    subnetMask: parsed.subnetMask
                )
            )
        }
        // 【APP50 任务1】把全部 go-lan-* WG 服务端公网 IP（/32）与直连 DNS
        // 223.5.5.5（/32）写入 excludedRoutes：iOS 内核强制这些包绕开 utun
        // 虚拟网卡，从当前活跃物理网卡（en0/pdp_ip0）直接发出，WG 外层 UDP
        // 握手包绝不被默认路由吸回隧道，根治
        // write udp4 ... sendmsg: network is unreachable（log11 第114/134行）。
        for epIP in loadGoLanWgServerIPs() {
            // 防呆：Endpoint IP 若落在已 included 的内网网段内则跳过
            var insideIncluded = false
            for cidrStr in goLanRouteCidrs where ipv4InCidr(epIP, cidrStr) {
                insideIncluded = true
                break
            }
            if insideIncluded { continue }
            excluded.append(
                NEIPv4Route(destinationAddress: epIP, subnetMask: "255.255.255.255")
            )
        }
        // 【APP65 任务2.3 / APP69 任务1】直连 DNS 上游（223.5.5.5 主 /
        // 223.6.6.6、119.29.29.29 备）以 /32 写入 excludedRoutes：iOS 内核
        // 强制这些 UDP 53 报文绕开 utun，从当前活跃物理网卡直接发出，
        // **永远不可能回环**，与 NEDNSSettings 中的虚拟地址 172.19.0.2 解耦。
        for upstreamDNS in ["223.5.5.5", "223.6.6.6", "119.29.29.29", "119.28.28.28", "180.76.76.76", "114.114.114.114"] {
            excluded.append(
                NEIPv4Route(destinationAddress: upstreamDNS, subnetMask: "255.255.255.255")
            )
        }
        // 【APC4 任务1.4】规则/直连模式：CN 直连 CIDR 在 L3 层直接绕开 utun
        // （与 sing-box route_exclude_address / 内核规则分流双保险）；
        // 全局代理模式不排除，保证「所有流量出境」的用户预期。
        let activeMode = currentOutboundMode()
        lastAppliedOutboundMode = activeMode
        if activeMode != "global" {
            for cidrStr in cnDirectCIDRs {
                guard let parsed = parseIPv4Prefix(cidrStr), parsed.prefix > 0 else { continue }
                excluded.append(
                    NEIPv4Route(
                        destinationAddress: parsed.networkAddress,
                        subnetMask: parsed.subnetMask
                    )
                )
            }
            writeExtLog("INFO", "[GoLan-Ext] 🇨🇳 CN 直连网段已写入 excludedRoutes (\(cnDirectCIDRs.count))")
        }
        ipv4.excludedRoutes = excluded
        if !excluded.isEmpty {
            writeExtLog("INFO", "[GoLan-Ext] ⚡ On-Demand 直连网段已写入 excludedRoutes: \(bypassCidrs)")
        }
        settings.ipv4Settings = ipv4

        // 【APP39 任务2.1】移除 NEProxySettings：APP38 实证在 iPhone 上
        // 它会把所有后台应用与 Safari 请求强行塞进 mixed-in HTTP 代理层，
        // 访问自签名内网 HTTPS 时刷屏 "unexpected EOF" / "ws closed: 1005"。
        // 同时省下约 10MB 代理缓冲内存，进一步远离 50MB Jetsam 红线。
        // 内网流量改由上面的 includedRoutes + route.rules 置顶
        // go-lan-home 规则直达，Safari 的 TCP 与远程桌面 UDP 走同一条
        // 纯内存 gvisor 通道。
        settings.proxySettings = nil

        var v6Addresses = prefixes(json["inet6_address"]).filter { !$0.address.isEmpty && $0.prefix > 0 && $0.address.contains(":") }
        if v6Addresses.isEmpty {
            v6Addresses = prefixes(json["address"]).filter { !$0.address.isEmpty && $0.prefix > 0 && $0.address.contains(":") }
        }
        if !v6Addresses.isEmpty {
            let ipv6 = NEIPv6Settings(
                addresses: v6Addresses.map(\.address),
                networkPrefixLengths: v6Addresses.map { NSNumber(value: $0.prefix) }
            )
            let v6Routes = prefixes(json["inet6_route_address"])
            if v6Routes.isEmpty {
                ipv6.includedRoutes = [NEIPv6Route.default()]
            } else {
                ipv6.includedRoutes = v6Routes.map {
                    if $0.prefix <= 0 || $0.address == "::" {
                        return NEIPv6Route.default()
                    }
                    return NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.prefix))
                }
            }
            settings.ipv6Settings = ipv6
        } else {
            // 【APP12 任务3】空壳 ipv6Settings：即使不接管任何 IPv6 流量，
            // 也要挂一个 includedRoutes=[]、excludedRoutes=[default] 的占位。
            // 原理：iOS 内核 NECP 只有在隧道配置了 ipv6Settings 时才允许扩展
            // 进程创建 AF_INET6 双栈 UDP Socket（wireguard-go 会同时尝试
            // udp4 和 udp6），否则直接 EPERM → WireGuard 握手包发不出。
            let ipv6 = NEIPv6Settings(addresses: [], networkPrefixLengths: [])
            ipv6.includedRoutes = []
            ipv6.excludedRoutes = [NEIPv6Route.default()]
            settings.ipv6Settings = ipv6
        }

        if let err = applyNetworkSettingsSync(settings) {
            settings.ipv6Settings = nil
            if let retryErr = applyNetworkSettingsSync(settings) {
                lastOpenTunError = "setTunnelNetworkSettings失败: \(retryErr) (原始错误: \(err))"
                writeHeartbeat("tunSetErr")
                return -1
            }
        }

        writeHeartbeat("tun-ok")
        // 【APP49 任务7】保存已生效的隧道设置，切网零重启时用于
        // Go Lan On-Demand 路由热更新（不重建 Go 内核）
        lastAppliedTunSettings = settings

        guard let fd = findTunnelFileDescriptor(), fd >= 0 else {
            lastOpenTunError = "无法获取 utun 文件描述符"
            writeHeartbeat("tunFdFail")
            return -1
        }

        NSLog("[PrismVPN] openTun succeeded, fd=\(fd)")
        writeHeartbeat("tun-fd:\(fd)")
        return fd
    }

    private func applyNetworkSettingsSync(_ settings: NEPacketTunnelNetworkSettings) -> String? {
        let semaphore = DispatchSemaphore(value: 0)
        var settingsError: Error?
        setTunnelNetworkSettings(settings) { error in
            settingsError = error
            semaphore.signal()
        }
        let waitResult = semaphore.wait(timeout: .now() + 10)
        if waitResult == .timedOut {
            return "10s超时"
        }
        if let settingsError = settingsError {
            return settingsError.localizedDescription
        }
        return nil
    }

    private func findTunnelFileDescriptor() -> Int32? {
        if let fd = (packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32)
            ?? (packetFlow.value(forKeyPath: "socket.socketDescriptor") as? Int32),
           fd >= 0
        {
            return fd
        }

        let sysprotoControl: Int32 = 2
        let utunOptIfname: Int32 = 2
        var matchedFd: Int32? = nil

        for fd: Int32 in 0...1024 {
            var buf = [CChar](repeating: 0, count: 64)
            var len = socklen_t(buf.count)
            let ret = getsockopt(fd, sysprotoControl, utunOptIfname, &buf, &len)
            if ret == 0 && len > 0 {
                let name = String(cString: buf)
                if name.hasPrefix("utun") {
                    matchedFd = fd
                }
            }
        }
        return matchedFd
    }

    // MARK: - 配置清洗与物理网卡绑定

    // MARK: - WireGuard 密钥兜底自愈（APP-6 任务3）

    /// WireGuard 密钥规范化：URL 解码 → 去引号/空白 → URL-safe 转标准 →
    /// 补齐 padding → Base64 解码；32 字节（且不全为 0）校验通过返回
    /// 苹果原生标准 44 位 Base64，否则返回 nil。
    /// 修复 `decode pre shared key ... illegal base64 data at input byte 43`：
    /// 末尾 `=` 被编码成 `%3D`（byte 43 为 `%`）等历史脏数据在此自愈。
    private func sanitizeWireGuardKey(_ raw: Any?) -> String? {
        guard let s = raw as? String else { return nil }
        var str = s
        if let decoded = str.removingPercentEncoding {
            str = decoded
        }
        str = str.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        if let idx = str.firstIndex(of: "#") {
            str = String(str[..<idx])
        }
        str = str.trimmingCharacters(in: .whitespacesAndNewlines)
        if str.isEmpty { return nil }
        // 64 位纯 Hex → 32 字节原始密钥
        if str.count == 64, str.allSatisfy({ $0.isHexDigit }) {
            var bytes = [UInt8]()
            var it = str.startIndex
            while let next = str.index(it, offsetBy: 2, limitedBy: str.endIndex) {
                guard let b = UInt8(str[it..<next], radix: 16) else { break }
                bytes.append(b)
                it = next
            }
            guard bytes.count == 32, !bytes.allSatisfy({ $0 == 0 }) else { return nil }
            return Data(bytes).base64EncodedString()
        }
        // URL-safe（-/ _）→ 标准 Base64 字符；只保留合法数据字符
        let replaced = str.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let cleaned = String(replaced.filter {
            ("a"..."z").contains($0) || ("A"..."Z").contains($0) ||
            ("0"..."9").contains($0) || $0 == "+" || $0 == "/"
        })
        // 32 字节密钥 = 43 个数据字符 + 1 个 `=` 填充
        guard cleaned.count == 43 else { return nil }
        guard let data = Data(base64Encoded: cleaned + "="), data.count == 32,
              !data.allSatisfy({ $0 == 0 }) else { return nil }
        return data.base64EncodedString()
    }

    // MARK: - WireGuard 域名预解析（APP-8 任务3）

    /// 判断 IPv4 字符串是否为可路由公网/有效地址（拒绝 0/8、127/8、169.254/16、
    /// Prism TUN 172.19/16 与 FakeIP 198.18/15）
    private func isRoutableIPv4String(_ ip: String) -> Bool {
        guard isValidIPv4Literal(ip) else { return false }
        let parts = ip.split(separator: ".")
        guard parts.count == 4,
              let b0 = Int(parts[0]),
              let b1 = Int(parts[1])
        else { return false }
        if b0 == 0 || b0 == 127 { return false }
        if b0 == 169 && b1 == 254 { return false }
        if b0 == 172 && b1 == 19 { return false }
        if b0 == 198 && (b1 == 18 || b1 == 19) { return false }
        return true
    }

    /// 跳过 DNS 报文中从 start 开始的域名字段（支持 0xC0 压缩指针），
    /// 返回域名后的字节偏移；报文非法返回 -1。
    private func skipDnsWireName(_ buf: [UInt8], _ totalLen: Int, _ start: Int) -> Int {
        var idx = start
        var steps = 0
        while idx < totalLen && steps < 64 {
            let b = buf[idx]
            if b == 0 {
                return idx + 1
            }
            if (b & 0xC0) == 0xC0 {
                return (idx + 2 <= totalLen) ? (idx + 2) : -1
            }
            if (b & 0xC0) != 0 {
                return -1
            }
            idx += 1 + Int(b)
            steps += 1
        }
        return -1
    }

    /// 直连公共 DNS（UDP 53）解析 A 记录：223.5.5.5 / 119.29.29.29 已写入
    /// excludedRoutes，软重启 PrismVPNStop() 关闭 172.19.0.2 后依然可直接
    /// 经物理网卡直出解析 DDNS，彻底根除软重启期 getaddrinfo 超时。
    private func queryDirectUdpDnsA(_ host: String, server: String, timeoutMs: Int32) -> String? {
        let labels = host.split(separator: ".", omittingEmptySubsequences: true)
        if labels.isEmpty { return nil }
        let txId = UInt16.random(in: 1...65534)
        let txHi = UInt8((txId >> 8) & 0xFF)
        let txLo = UInt8(txId & 0xFF)
        var query: [UInt8] = [
            txHi, txLo, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00
        ]
        for label in labels {
            let utf8 = Array(label.utf8)
            if utf8.isEmpty || utf8.count > 63 { return nil }
            query.append(UInt8(utf8.count))
            query.append(contentsOf: utf8)
        }
        query.append(0x00)
        query.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // QTYPE=A, QCLASS=IN

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        if fd < 0 { return nil }
        defer { Darwin.close(fd) }

        var tv = timeval(
            tv_sec: Int(timeoutMs / 1000),
            tv_usec: __darwin_suseconds_t((timeoutMs % 1000) * 1000)
        )
        let tvLen = socklen_t(MemoryLayout<timeval>.size)
        _ = withUnsafePointer(to: &tv) { ptr in
            Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, ptr, tvLen)
        }
        _ = withUnsafePointer(to: &tv) { ptr in
            Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, ptr, tvLen)
        }

        var dest = sockaddr_in()
        dest.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dest.sin_family = sa_family_t(AF_INET)
        dest.sin_port = UInt16(53).bigEndian
        if inet_pton(AF_INET, server, &dest.sin_addr) != 1 { return nil }

        let sent: ssize_t = query.withUnsafeBytes { qBuf in
            guard let qBase = qBuf.baseAddress else { return -1 }
            return withUnsafePointer(to: &dest) { sinPtr in
                sinPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                    Darwin.sendto(
                        fd,
                        qBase,
                        qBuf.count,
                        0,
                        saPtr,
                        socklen_t(MemoryLayout<sockaddr_in>.size)
                    )
                }
            }
        }
        if sent != query.count { return nil }

        var resp = [UInt8](repeating: 0, count: 512)
        let n: ssize_t = resp.withUnsafeMutableBytes { rBuf in
            guard let rBase = rBuf.baseAddress else { return -1 }
            return Darwin.recvfrom(fd, rBase, rBuf.count, 0, nil, nil)
        }
        if n < 12 { return nil }
        let totalLen = Int(n)
        if resp[0] != txHi || resp[1] != txLo { return nil }
        if (resp[2] & 0x80) == 0 || (resp[3] & 0x0F) != 0 { return nil }

        let qdCount = (Int(resp[4]) << 8) | Int(resp[5])
        let anCount = (Int(resp[6]) << 8) | Int(resp[7])
        if anCount <= 0 { return nil }

        var offset = 12
        for _ in 0..<qdCount {
            offset = skipDnsWireName(resp, totalLen, offset)
            if offset < 0 || offset + 4 > totalLen { return nil }
            offset += 4
        }
        for _ in 0..<anCount {
            offset = skipDnsWireName(resp, totalLen, offset)
            if offset < 0 || offset + 10 > totalLen { return nil }
            let rType = (Int(resp[offset]) << 8) | Int(resp[offset + 1])
            let rClass = (Int(resp[offset + 2]) << 8) | Int(resp[offset + 3])
            let rdLen = (Int(resp[offset + 8]) << 8) | Int(resp[offset + 9])
            offset += 10
            if offset + rdLen > totalLen { return nil }
            if rType == 1 && rClass == 1 && rdLen == 4 {
                let ip = "\(resp[offset]).\(resp[offset + 1]).\(resp[offset + 2]).\(resp[offset + 3])"
                if isRoutableIPv4String(ip) {
                    return ip
                }
            }
            offset += rdLen
        }
        return nil
    }

    private func loadCachedDdnsIP(_ host: String, workDir: URL) -> String? {
        let key = host.lowercased()
        let url = workDir.appendingPathComponent("golan_ddns_cache.json")
        guard let data = try? Data(contentsOf: url),
              let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: String],
              let ip = dict[key],
              isRoutableIPv4String(ip)
        else { return nil }
        return ip
    }

    private func saveCachedDdnsIP(_ host: String, ip: String, workDir: URL) {
        guard isRoutableIPv4String(ip) else { return }
        let key = host.lowercased()
        let url = workDir.appendingPathComponent("golan_ddns_cache.json")
        var dict: [String: String] = [:]
        if let data = try? Data(contentsOf: url),
           let existing = (try? JSONSerialization.jsonObject(with: data)) as? [String: String] {
            dict = existing
        }
        if dict[key] == ip { return }
        dict[key] = ip
        if let out = try? JSONSerialization.data(withJSONObject: dict) {
            try? out.write(to: url, options: .atomic)
        }
    }

    /// 域名预解析（三层容错）：
    /// 1. 直连公共 UDP 53（223.5.5.5 → 119.29.29.29，绕开 utun，软重启停核期间照常可用）；
    /// 2. 回退系统 getaddrinfo（限时 0.5s，避免弱网阻塞触发 code=12）；
    /// 3. 实时解析成功后落盘 golan_ddns_cache.json；双路均失败时复用最近一次有效 IPv4，
    ///    杜绝软重启/短暂断网时 DDNS 退化为空导致启动异常。
    private func resolveHostToIP(_ host: String, workDir: URL? = nil) -> String? {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return nil }
        if let directIP = queryDirectUdpDnsA(trimmed, server: "223.5.5.5", timeoutMs: 250)
            ?? queryDirectUdpDnsA(trimmed, server: "119.29.29.29", timeoutMs: 250) {
            if let dir = workDir {
                saveCachedDdnsIP(trimmed, ip: directIP, workDir: dir)
            }
            return directIP
        }
        let sem = DispatchSemaphore(value: 0)
        let box = ResolveResultBox()
        DispatchQueue.global(qos: .userInitiated).async {
            box.value = self.resolveHostToIPInner(trimmed)
            sem.signal()
        }
        let waitRet = sem.wait(timeout: .now() + 0.35)
        if waitRet != .timedOut, let resolved = box.value, !resolved.isEmpty {
            if let dir = workDir, isRoutableIPv4String(resolved) {
                saveCachedDdnsIP(trimmed, ip: resolved, workDir: dir)
            }
            return resolved
        }
        if let dir = workDir, let cached = loadCachedDdnsIP(trimmed, workDir: dir) {
            writeExtLog("INFO", "[GoLan-Ext] DDNS 实时解析超时，复用上次有效 IP: \(trimmed) -> \(cached)")
            return cached
        }
        return nil
    }

    private func resolveHostToIPInner(_ host: String) -> String? {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return nil }
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>? = nil
        let status = getaddrinfo(trimmed, nil, &hints, &res)
        guard status == 0, let first = res else { return nil }
        defer { freeaddrinfo(res) }

        var ipv6Fallback: String? = nil
        var ptr: UnsafeMutablePointer<addrinfo>? = first
        while let info = ptr {
            if info.pointee.ai_family == AF_INET, let addr = info.pointee.ai_addr {
                // 【v0.4.19 任务1.3】拒绝 FakeIP(198.18.0.0/15)、Prism TUN
                // (172.19.0.0/16)、回环与链路本地地址，彻底根除
                // `go-lan-nidec -> server=198.18.0.43` 假 IP 污染。
                guard isRoutableAddress(addr) else {
                    ptr = info.pointee.ai_next
                    continue
                }
                var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var inAddr = sin.sin_addr
                if inet_ntop(AF_INET, &inAddr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil {
                    return String(cString: buffer)
                }
            } else if info.pointee.ai_family == AF_INET6, ipv6Fallback == nil, let addr = info.pointee.ai_addr {
                var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                let sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                var in6Addr = sin6.sin6_addr
                if inet_ntop(AF_INET6, &in6Addr, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    ipv6Fallback = String(cString: buffer)
                }
            }
            ptr = info.pointee.ai_next
        }
        return ipv6Fallback
    }

    /// 判断字符串是否已是 IP 字面量（IPv4 或 IPv6）
    private func isIPLiteral(_ s: String) -> Bool {
        var v4 = in_addr()
        if inet_pton(AF_INET, s, &v4) == 1 { return true }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, s, &v6) == 1 { return true }
        return false
    }

    // MARK: - Go Lan 主动握手探测（APP-4 任务5）

    /// 隧道启动成功 1 秒后，经 Clash API 对 go-lan-home 出站向内网网关发起
    /// 轻量延迟探测：网关取 local_address 末段改 .1（如 10.1.8.2/24 → 10.1.8.1）
    /// 以及 route.rules 中各回家网段的 .1。探测包穿过隧道即触发 WireGuard
    /// Handshake——配合 peers[0].persistent_keepalive_interval=15 的启动即
    /// 握手，wg-easy 面板立即显示在线与实时流量（与桌面端
    /// spawn_go_lan_warmup 对齐；结果不重要，发包即可）。
    ///
    /// 【APP62 任务1】同时把 tag + 网关写入 `activeGoLanProbes`，并启动
    /// 25 秒轻量保活定时器：此后扩展在软重启 / 切网 / 休眠唤醒时都能
    /// 自主重握手，完全不依赖主 APP 是否在前台。
    private func scheduleGoLanWarmup(sanitizedConfig: String) {
        guard let data = sanitizedConfig.data(using: .utf8),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else { return }

        // Clash API 地址与密钥（与桌面端 KernelApi.test_delay 一致）
        if let clashAPI = (root["experimental"] as? [String: Any])?["clash_api"] as? [String: Any],
           let controller = clashAPI["external_controller"] as? String,
           !controller.isEmpty {
            activeClashBase = controller.hasPrefix("http") ? controller : "http://\(controller)"
            activeClashSecret = (clashAPI["secret"] as? String) ?? ""
        }

        // 【APP40 任务2】多路内网档案：逐路收集 go-lan-* WireGuard 出站的网关
        let outbounds = (root["outbounds"] as? [[String: Any]]) ?? []
        var probes: [[String: String]] = []
        var seenKeys: Set<String> = []
        func pushGateway(_ ip: String, tag: String) {
            let parts = ip.split(separator: ".")
            guard parts.count == 4, parts.allSatisfy({ UInt8($0) != nil }) else { return }
            let gw = "\(parts[0]).\(parts[1]).\(parts[2]).1"
            let key = "\(tag)|\(gw)"
            guard !seenKeys.contains(key) else { return }
            seenKeys.insert(key)
            probes.append(["tag": tag, "gateway": gw])
        }
        for wg in outbounds {
            guard let tag = wg["tag"] as? String, tag.hasPrefix("go-lan"),
                  (wg["type"] as? String) == "wireguard"
            else { continue }
            let localAddrs = (wg["local_address"] as? [String])
                ?? (wg["local_address"] as? String).map { [$0] }
                ?? []
            for la in localAddrs {
                pushGateway(la.split(separator: "/").first.map(String.init) ?? "", tag: tag)
            }
        }
        let rules = ((root["route"] as? [String: Any])?["rules"] as? [[String: Any]]) ?? []
        for rule in rules {
            guard let tag = rule["outbound"] as? String, tag.hasPrefix("go-lan") else { continue }
            for cidr in (rule["ip_cidr"] as? [String]) ?? [] {
                pushGateway(cidr.split(separator: "/").first.map(String.init) ?? "", tag: tag)
            }
        }
        activeGoLanProbes = probes
        guard !probes.isEmpty else {
            cancelPendingGoLanProbes()
            return
        }
        // 【APP69 任务2】启动完成后仅做一次 kernel-start 握手，不再启动
        // 任何周期性保活定时器。
        vpnQueue.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.fireGoLanHandshakeProbes(reason: "kernel-start")
        }
    }

    // MARK: - 【APP62 任务1】扩展侧自主握手与保活

    /// 主动向全部 go-lan-* 隧道网关发一次轻量探测包，触发 WireGuard 握手。
    /// 结果不重要（家庭网关多半不开 HTTP），只要 UDP 包穿过隧道即可。
    private func fireGoLanHandshakeProbes(reason: String) {
        let probes = activeGoLanProbes
        guard !probes.isEmpty, !activeClashBase.isEmpty, !isReloadingKernel else { return }
        cancelPendingGoLanProbes()
        lastGoLanHandshakeAt = Date()
        for item in probes {
            guard let tag = item["tag"], !tag.isEmpty,
                  let gw = item["gateway"], !gw.isEmpty
            else { continue }
            guard let encodedTag = tag.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
                  var comps = URLComponents(string: "\(activeClashBase)/proxies/\(encodedTag)/delay")
            else { continue }
            comps.queryItems = [
                URLQueryItem(name: "url", value: "http://\(gw):80"),
                URLQueryItem(name: "timeout", value: "2500"),
            ]
            guard let url = comps.url else { continue }
            var req = URLRequest(url: url, timeoutInterval: 3.0)
            if !activeClashSecret.isEmpty {
                req.setValue("Bearer \(activeClashSecret)", forHTTPHeaderField: "Authorization")
            }
            let task = URLSession.shared.dataTask(with: req)
            goLanProbeTasks.append(task)
            task.resume()
        }
        writeExtLog("INFO", "[GoLan-Ext] 自主握手已触发 reason=\(reason) probes=\(probes.count)")
    }

    /// 【APP69 任务2】取消全部在途 Go Lan 握手探测，防止其与内核软重启
    /// 交叠造成 Go 侧 Close 阻塞（44 秒卡死）与 207MB 内存尖峰。
    private func cancelPendingGoLanProbes() {
        guard !goLanProbeTasks.isEmpty else { return }
        for task in goLanProbeTasks { task.cancel() }
        goLanProbeTasks.removeAll()
    }

    /// 【APP69 任务2】仅允许两个握手时机，其余 reason 一律丢弃：
    /// - kernel-start：启动完成后延迟 1.5 秒；
    /// - device-wake：距离上次握手超过 60 秒才执行。
    private func triggerExtensionGoLanHandshakes(reason: String) {
        let probes = activeGoLanProbes
        if probes.isEmpty { return }
        switch reason {
        case "kernel-start":
            vpnQueue.asyncAfter(deadline: .now() + 1.5) { [weak self] in
                self?.fireGoLanHandshakeProbes(reason: reason)
            }
        case "device-wake":
            if let last = lastGoLanHandshakeAt, Date().timeIntervalSince(last) < 60 {
                return
            }
            vpnQueue.asyncAfter(deadline: .now() + 0.6) { [weak self] in
                self?.fireGoLanHandshakeProbes(reason: reason)
            }
        default:
            return
        }
    }

    /// L3 路由热切完成后仅关闭非 go-lan-* 的公网连接，消除异步 setTunnelNetworkSettings 窗口内的残留旧路径连接
    private func clearNonLanClashConnections() {
        let base = activeClashBase
        let secret = activeClashSecret
        guard !base.isEmpty, let listURL = URL(string: "\(base)/connections") else { return }
        var listReq = URLRequest(url: listURL, timeoutInterval: 1.5)
        if !secret.isEmpty {
            listReq.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        }
        URLSession.shared.dataTask(with: listReq) { [weak self] data, _, error in
            guard error == nil, let data = data,
                  let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let conns = root["connections"] as? [[String: Any]]
            else {
                self?.clearClashConnections()
                return
            }
            if conns.isEmpty { return }
            let hasGoLan = conns.contains { c in
                let chains = (c["chains"] as? [String]) ?? []
                return chains.contains { $0.lowercased().hasPrefix("go-lan") }
            }
            if !hasGoLan {
                self?.clearClashConnections()
                return
            }
            for c in conns {
                let chains = (c["chains"] as? [String]) ?? []
                let isLan = chains.contains { $0.lowercased().hasPrefix("go-lan") }
                if !isLan, let cid = c["id"] as? String, !cid.isEmpty,
                   let delURL = URL(string: "\(base)/connections/\(cid)")
                {
                    var delReq = URLRequest(url: delURL, timeoutInterval: 1.0)
                    delReq.httpMethod = "DELETE"
                    if !secret.isEmpty {
                        delReq.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
                    }
                    URLSession.shared.dataTask(with: delReq).resume()
                }
            }
        }.resume()
    }

    /// 清空内核中已失效的旧四元组连接（DELETE /connections）
    private func clearClashConnections() {
        guard !activeClashBase.isEmpty,
              let url = URL(string: "\(activeClashBase)/connections")
        else { return }
        var req = URLRequest(url: url, timeoutInterval: 2.0)
        req.httpMethod = "DELETE"
        if !activeClashSecret.isEmpty {
            req.setValue("Bearer \(activeClashSecret)", forHTTPHeaderField: "Authorization")
        }
        URLSession.shared.dataTask(with: req).resume()
    }

    // MARK: - go-lan-home 剥离兜底（APP-8 任务4）

    /// 从配置 JSON 中剥离全部 go-lan-* WireGuard 出站及其关联引用，
    /// 用于内网 Endpoint（DDNS 域名）彻底无法解析时的降级启动。
    /// 剥离范围：
    ///   - outbounds[] 中 tag 以 "go-lan" 开头的项
    ///   - route.rules[] 中 outbound 以 "go-lan" 开头的规则
    ///   - route.final / dns.rules[].server / dns.servers[] 中引用
    ///     dns-home 或 go-lan-* 的项（dns-home detour 指向有关联时移除）
    /// 返回剥离后的 JSON 字符串；若无可剥离内容返回原串。
    private func stripGoLanHome(from configJSON: String) -> String {
        guard let data = configJSON.data(using: .utf8),
              var root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else { return configJSON }

        func isGoLan(_ tag: String?) -> Bool {
            (tag ?? "").hasPrefix("go-lan")
        }
        var changed = false

        // 1. outbounds 中移除
        if var outbounds = root["outbounds"] as? [[String: Any]] {
            let before = outbounds.count
            outbounds.removeAll { isGoLan($0["tag"] as? String) }
            if outbounds.count != before {
                root["outbounds"] = outbounds
                changed = true
            }
        }

        // 2. route.rules 中移除 outbound 以 go-lan 开头的规则
        if var route = root["route"] as? [String: Any] {
            if var rules = route["rules"] as? [[String: Any]] {
                let before = rules.count
                rules.removeAll { isGoLan($0["outbound"] as? String) }
                if rules.count != before {
                    route["rules"] = rules
                    changed = true
                }
            }
            // route.final 若指向 go-lan-* 则回退为 proxy
            if isGoLan(route["final"] as? String) {
                route["final"] = "proxy"
                changed = true
            }
            root["route"] = route
        }

        // 3. dns：移除 detour 指向 go-lan-* 的服务器，及其 dns-home 规则
        if var dns = root["dns"] as? [String: Any] {
            if var servers = dns["servers"] as? [[String: Any]] {
                let before = servers.count
                servers.removeAll { isGoLan($0["detour"] as? String) }
                if servers.count != before {
                    dns["servers"] = servers
                    changed = true
                }
            }
            if var rules = dns["rules"] as? [[String: Any]] {
                let before = rules.count
                rules.removeAll { ($0["server"] as? String) == "dns-home" }
                if rules.count != before {
                    dns["rules"] = rules
                    changed = true
                }
            }
            root["dns"] = dns
        }

        guard changed,
              let out = try? JSONSerialization.data(withJSONObject: root),
              let str = String(data: out, encoding: .utf8)
        else { return configJSON }
        return str
    }

    /// - Parameters:
    ///   - phyName: 当前活跃物理网卡名（en0 / pdp_ip0），仅记录日志
    ///   - phyIPv4: 该网卡的真实 IPv4，仅记录日志，不再用于 excludedRoutes 或
    ///     出站 inet4_bind_address（iOS 路由完全由 NEPacketTunnelNetworkSettings
    ///     下发，APP18 起 excludedRoutes 保持空）
    private func sanitizeConfigForExtension(
        _ rawJSON: String,
        workDir: URL,
        phyName: String,
        phyIPv4: String = ""
    ) -> String {
        guard let data = rawJSON.data(using: .utf8),
              var root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            return rawJSON
        }

        let cacheDBURL = workDir.appendingPathComponent("cache.db")
        try? FileManager.default.removeItem(at: cacheDBURL)

        // 【APP35 任务2.1】优先锁定调用方传入的活跃物理网卡名，保证 activeBoundInterface、
        // route.default_interface 与各出站 bind_interface 严格一致；仅当未传入时再扫描。
        let physIfName = !phyName.isEmpty ? phyName : findPhysicalInterfaceName()

        // 【APP70 任务2.1】QUIC 阻断已统一由 Rust config_builder 依据
        // settings.block_quic 生成；扩展层只读取、绝不重复生成。此处仅
        // 判断配置里是否已存在 QUIC/UDP443 阻断规则，用于决定是否拦截
        // SVCB/HTTPS 查询（关闭「阻止 QUIC」时完全放行，消除服务发现延迟）。
        let incomingRules = ((root["route"] as? [String: Any])?["rules"] as? [[String: Any]]) ?? []
        let incomingQuicBlocked = incomingRules.contains { rule in
            let out = (rule["outbound"] as? String) ?? ""
            guard out == "block" || out == "reject" else { return false }
            if (rule["protocol"] as? String) == "quic" { return true }
            if let protos = rule["protocol"] as? [String], protos.contains("quic") { return true }
            let udp = (rule["network"] as? String) == "udp"
                || ((rule["network"] as? [String])?.contains("udp") ?? false)
            if udp, let ports = rule["port"] as? [Int], ports.contains(443) { return true }
            return false
        }

        // 读取设置页「高级 -> IPv6」开关状态（由 Rust config_builder 下发到 tun.address 与 dns.strategy）
        let incomingDnsStrategy = ((root["dns"] as? [String: Any])?["strategy"] as? String) ?? "ipv4_only"
        let incomingTunHasIPv6: Bool = {
            guard let inbs = root["inbounds"] as? [[String: Any]] else { return false }
            for inb in inbs where (inb["type"] as? String) == "tun" {
                if let addrs = inb["address"] as? [String], addrs.contains(where: { $0.contains(":") }) {
                    return true
                }
            }
            return false
        }()
        let incomingIPv6Enabled = incomingTunHasIPv6 || incomingDnsStrategy != "ipv4_only"
        let dnsStrategyValue = incomingIPv6Enabled ? "prefer_ipv4" : "ipv4_only"

        // 1. 修正 inbounds 中的 tun 配置，并剥离内核 v1.11.15 不识别的旧残留字段（自愈磁盘旧配置）
        if var inbounds = root["inbounds"] as? [[String: Any]] {
            for i in inbounds.indices {
                inbounds[i].removeValue(forKey: "reuse_addr")
                if (inbounds[i]["type"] as? String) == "tun" {
                    inbounds[i].removeValue(forKey: "interface_name")
                    inbounds[i]["strict_route"] = false
                    // 【APP18 任务2】iOS 路由完全由 NEPacketTunnelNetworkSettings
                    // 下发，tun-in 不再自行改路由（auto_route=false）。
                    inbounds[i]["auto_route"] = false
                    // 【APP39 / APP64 任务3.1】tun-in 统一虚拟网卡地址与 gvisor 协议栈：
                    // 开启 IPv6 时保留 fdfe:dcba:9876::1/126，由 openTun 同步配置 NEIPv6Settings。
                    inbounds[i].removeValue(forKey: "inet4_address")
                    inbounds[i]["address"] = incomingIPv6Enabled
                        ? ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
                        : ["172.19.0.1/30"]
                    inbounds[i]["mtu"] = 1280
                    // 【APP80 任务1.2】栈 mixed → gvisor（恢复 v0.4.8 稳定参数）：
                    // mixed 栈在 iOS 上会走系统网络栈，扩展进程与系统代理配置
                    // 竞争时偶发 `endpoint not connected`；纯用户态 gvisor 稳定。
                    inbounds[i]["stack"] = "gvisor"
                    // 【APP75 任务1.1】tun-in 嗅探强改写，与 Rust config_builder 同步：
                    // Safari/App 的 HTTPS 请求进入 utun 后，从 TLS ClientHello 提取真实
                    // SNI 域名并覆写目标地址，交给 VLESS/Trojan 出站按域名直连真实
                    // 服务器，彻底绕开本地 DNS 污染返回的脏 IP（对标 Karing）。
                    // 内网 ip_cidr → go-lan-* 规则先按原始 IP 匹配，命中后不受影响。
                    inbounds[i]["sniff"] = true
                    inbounds[i]["sniff_override_destination"] = true
                    inbounds[i]["sniff_timeout"] = "100ms"
                    inbounds[i]["udp_timeout"] = "5m"
                }
            }
            root["inbounds"] = inbounds
        }

        // 2. 检查 outbounds：绑定当前活跃物理网卡 (en0 或 pdp_ip0)，收集全部真实代理节点 tag
        var dnsOutboundTag: String? = nil
        var blockOutboundTag: String? = nil
        var hasDirectOutbound = false
        var firstSelectorTag: String? = nil
        var allRealProxyTags: [String] = []
        // 【APP40 任务2】多路内网档案：所有 go-lan-* 出站共用同一套
        // WireGuard 顶层单节点加固 / 物理网卡绑定逻辑
        var wgServerIPs: [String] = []
        // 未解析成 IPv4 字面量的 DDNS 域名单独走 domain 直连 + dns-direct，
        // 严禁拼进 ip_cidr ("host/32") 导致 sing-box netip.ParsePrefix 崩溃！
        var wgServerDomains: [String] = []
        // 【APP34】go-lan-* 出站是否存在 / 每路档案的本地地址（如 10.196.0.2/24）
        var hasGoLanOutbound = false
        var goLanLocalAddrs: [String: String] = [:]
        var goLanTags: [String] = []

        // 【APP63 任务1.2】出站类型白名单：sing-box 1.11.x 出站注册表中
        // 没有 "anytls"（1.12+ 才支持），直接下发会让扩展在 decode config
        // 阶段 FATAL：unknown outbound type: anytls。Rust 侧已做转换，
        // 这里对历史缓存 / 旧版配置再做一次兜底清洗。
        let allowedTypes: Set<String> = [
            "direct", "block", "dns", "socks", "http", "shadowsocks",
            "vmess", "trojan", "wireguard", "hysteria", "vless",
            "shadowtls", "tuic", "hysteria2", "selector", "urltest",
        ]
        let proxyOutboundTypes: Set<String> = [
            "vless", "vmess", "trojan", "shadowsocks",
            "hysteria", "hysteria2", "tuic", "wireguard", "http", "socks", "ssh",
        ]
        var outbounds = (root["outbounds"] as? [[String: Any]]) ?? []
        // anytls → trojan 兼容桥接（同为 TLS 承载 + 密码鉴权），并剥离
        // anytls 专有的非标准字段；其他未知类型整体剔除，并同步从
        // selector / urltest 的 outbounds 引用中移除，杜绝悬空依赖。
        var droppedOutboundTags = Set<String>()
        var sanitizedOutbounds: [[String: Any]] = []
        sanitizedOutbounds.reserveCapacity(outbounds.count)
        for var ob in outbounds {
            var outType = (ob["type"] as? String) ?? ""
            let obTag = (ob["tag"] as? String) ?? ""
            if outType == "anytls" {
                ob["type"] = "trojan"
                for key in ["idle_session_check_interval", "idle_session_timeout",
                            "min_idle_session", "client_metadata"] {
                    ob.removeValue(forKey: key)
                }
                outType = "trojan"
            }
            if allowedTypes.contains(outType) {
                sanitizedOutbounds.append(ob)
            } else {
                if !obTag.isEmpty {
                    droppedOutboundTags.insert(obTag)
                }
                NSLog("[PrismVPN] 剔除内核不支持的出站类型 \(outType) tag=\(obTag)")
            }
        }
        outbounds = sanitizedOutbounds
        if !droppedOutboundTags.isEmpty {
            for i in outbounds.indices {
                guard let refs = outbounds[i]["outbounds"] as? [String] else { continue }
                let kept = refs.filter { !droppedOutboundTags.contains($0) }
                outbounds[i]["outbounds"] = kept.isEmpty ? ["direct"] : kept
                if let def = outbounds[i]["default"] as? String,
                   droppedOutboundTags.contains(def) {
                    outbounds[i]["default"] = kept.first ?? "direct"
                }
            }
        }
        // 【APP31 任务1】物理网卡纯直链：go-lan-home 的外层 UDP 51821 与
        // direct 显式绑定 getifaddrs 扫描到的活跃物理网卡（en0 / pdp_ip0），
        // 让 14.105.65.122:51821 的 UDP 包直接从手机天线飞往家里，
        // 完全绕开 utun 虚拟网卡与海外 VLESS-WebSocket 节点。
        _ = phyIPv4
        for i in outbounds.indices {
            let t = (outbounds[i]["type"] as? String) ?? ""
            let tag = (outbounds[i]["tag"] as? String) ?? ""
            let srvLower = ((outbounds[i]["server"] as? String) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            let isLoopbackSidecar = tag == "go-cus-sidecar"
                || srvLower == "127.0.0.1"
                || srvLower == "::1"
                || srvLower == "localhost"
            // 【APP21 任务2】先移除全部出站的网卡强绑字段，避免历史缓存里的
            // bind_interface / inet4_bind_address / routing_mark 触发
            // sendmsg: network is unreachable（log4 第 10 行）。
            outbounds[i].removeValue(forKey: "bind_interface")
            outbounds[i].removeValue(forKey: "inet4_bind_address")
            outbounds[i].removeValue(forKey: "routing_mark")
            // 【APP50 任务1】根治 no available network interface：iOS 扩展
            // 沙盒内 sing-box DefaultInterfaceMonitor 无系统网卡枚举回调，
            // auto_detect_interface=true 会让所有 DNS 查询与出站连接在 0ms
            // 内直接报错（log11 图1 全部节点超时根因）。恢复为 direct /
            // wireguard(go-lan-*) / 全部公网代理节点出站显式 bind_interface 到
            // 当前活跃物理网卡；selector / urltest / block / dns 与本地回环
            // 边车（go-cus-sidecar @ 127.0.0.1）绝不绑定物理网卡（否则回环不通）。
            if !physIfName.isEmpty,
               !isLoopbackSidecar,
               t == "direct" || proxyOutboundTypes.contains(t)
            {
                outbounds[i]["bind_interface"] = physIfName
            }
            if t == "dns" {
                dnsOutboundTag = tag.isEmpty ? "dns-out" : tag
            } else if t == "block" {
                blockOutboundTag = tag.isEmpty ? "block" : tag
            } else if t == "direct" {
                hasDirectOutbound = true
                // 未开启 IPv6 时锁定 ipv4_only 强制使用纯 IPv4 Socket；
                // 用户显式开启 IPv6 时开放双栈（此时 openTun 已配置完整 NEIPv6Settings）
                if incomingIPv6Enabled {
                    outbounds[i].removeValue(forKey: "domain_strategy")
                } else {
                    outbounds[i]["domain_strategy"] = "ipv4_only"
                }
            } else if t == "selector" && !tag.isEmpty {
                if firstSelectorTag == nil {
                    firstSelectorTag = tag
                }
            } else if t == "urltest" {
                // 【APP-11B 任务3】清洗订阅自带 urltest 的畸形测速地址
                // （APP.txt 中 http://gateway.icloud.com 带空格导致后台
                // 疯狂报错刷屏耗电）：统一强制为 Cloudflare 204，间隔 10m。
                // Cloudflare 的 cp.cloudflare.com 在国内可达性与稳定性优于
                // gstatic，且响应体极小、无 TLS 指纹风险。
                var u = ((outbounds[i]["url"] as? String) ?? "")
                    .replacingOccurrences(of: " ", with: "")
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if !u.lowercased().hasPrefix("http") {
                    u = "http://cp.cloudflare.com/generate_204"
                }
                outbounds[i]["url"] = u
                outbounds[i]["interval"] = "10m"
            } else if t == "wireguard" {
                // 【APP6 任务2】统一为 sing-box v1.11.3 **顶层单节点模式**
                // （connect=true，DialContext("udp4") 连接型 Socket）：
                // - peers 数组模式走 ListenPacket("udp","") 双栈非连接 Socket，
                //   在 iOS 扩展沙盒被 NECP 拦截报
                //   listen outbound packet connection: operation not permitted；
                // - allowed_ips / persistent_keepalive_interval 是顶层与 peers
                //   元素均不支持的非法字段（APP4/APP5 历史残留），
                //   写入触发 "decode config: ... json: unknown field" 直接
                //   拒绝启动，必须无条件剥离；
                // - domain_strategy: ipv4_only 强制纯 IPv4 Socket，根治
                //   NECP 对双栈 Socket 的 EPERM 拦截（IPA9 任务4.2）。
                // 【APP6 任务2】peers 数组模式在 sing-box v1.11.3 走
                // ListenPacket("udp","") 双栈非连接 Socket，iOS NECP 沙盒
                // 直接拦截报 listen outbound packet connection: operation
                // not permitted。把 peers[0] 提升为顶层单节点（connect=true，
                // DialContext("udp4") 连接型 Socket）后 100% 穿透出去。
                // 历史磁盘缓存 / 旧版本配置里若有 peers 数组，统一在此兜底。
                if var peers = outbounds[i]["peers"] as? [[String: Any]], let p0 = peers.first {
                    if (outbounds[i]["server"] as? String ?? "").isEmpty,
                       let s = p0["server"] as? String {
                        outbounds[i]["server"] = s
                    }
                    if outbounds[i]["server_port"] == nil,
                       let sp = p0["server_port"] {
                        outbounds[i]["server_port"] = sp
                    }
                    if (outbounds[i]["peer_public_key"] as? String ?? "").isEmpty,
                       let pk = p0["public_key"] as? String {
                        outbounds[i]["peer_public_key"] = pk
                    }
                    if outbounds[i]["pre_shared_key"] == nil,
                       let psk = p0["pre_shared_key"] as? String {
                        outbounds[i]["pre_shared_key"] = psk
                    }
                    peers.removeAll()
                    outbounds[i].removeValue(forKey: "peers")
                }
                // allowed_ips / persistent_keepalive_interval：顶层与 peers 元素
                // 均不支持（v1.11.3 LegacyWireGuard 结构），写入触发
                // "decode config: ... json: unknown field" 直接拒绝启动。
                // 必须无条件剥离。
                outbounds[i].removeValue(forKey: "allowed_ips")
                outbounds[i].removeValue(forKey: "persistent_keepalive_interval")
                // 【APP10 任务1】不注入 inet4_bind_address（5G 蜂窝下引发
                // i/o timeout）；domain_strategy: ipv4_only 保证纯 IPv4
                // Socket，物理网卡路由由系统 NECP + excludedRoutes 兜底。
                // local_address 必须带子网前缀，否则内核 netip.Prefix 解析失败
                if let la = outbounds[i]["local_address"] as? [String], !la.isEmpty {
                    outbounds[i]["local_address"] = la.map { normalizePrefixString($0) }
                } else if let la = outbounds[i]["local_address"] as? String, !la.isEmpty {
                    outbounds[i]["local_address"] = [normalizePrefixString(la)]
                }
                // 【APP21 任务3.1 / 任务3.2】go-lan-home 双重加固：
                // 1) local_address 完整保留全部合法 IPv4 CIDR（严禁再用 .first
                //    截断）：服务端专门分配的第 2 个地址（如 192.168.10.222/24）
                //    是访问同网段内网（飞牛 NAS 192.168.10.253）时必须使用的
                //    同网段源 IP，丢弃会导致跨网段源 IP 回包受阻；
                // 2) 隧道 MTU 保留用户配置（通常 1420），严禁压到 1280。
                if tag.hasPrefix("go-lan") {
                    // 【APP21 任务3.1】保留 local_address 数组中的所有合法
                    // IPv4 CIDR 地址（与官方 WireGuard 客户端 100% 一致：
                    // 访问 192.168.10.x 时内核按最长前缀匹配自动选用同网段
                    // 源 IP 192.168.10.222；访问 10.196.0.x 时选 10.196.0.2）。
                    // 掩码缺失补 /24；输入框截断的 /2 等非法小掩码（<8）自动
                    // 还原为 /24。
                    let rawLocal = outbounds[i]["local_address"]
                    var rawItems: [String] = []
                    if let arr = rawLocal as? [String] {
                        rawItems = arr
                    } else if let s = rawLocal as? String {
                        rawItems = [s]
                    }
                    var validAddrs: [String] = []
                    let allowedChars = Set("0123456789./")
                    for item in rawItems {
                        let parts = item.components(separatedBy: CharacterSet(charactersIn: ",; \r\n\t"))
                        for part in parts {
                            let clean = String(part.unicodeScalars.filter { allowedChars.contains(Character($0)) })
                            guard !clean.isEmpty else { continue }
                            let slashParts = clean.split(separator: "/", omittingEmptySubsequences: false)
                            let ipStr = String(slashParts[0])
                            var addr = in_addr()
                            let ptonRet = inet_pton(AF_INET, ipStr, &addr)
                            guard ptonRet == 1 else { continue }
                            var prefixBits = 24
                            if slashParts.count > 1, let p = Int(slashParts[1]), p >= 8 && p <= 32 {
                                prefixBits = p
                            }
                            let cidr = "\(ipStr)/\(prefixBits)"
                            if !validAddrs.contains(cidr) {
                                validAddrs.append(cidr)
                            }
                        }
                    }
                    if !validAddrs.isEmpty {
                        // 【APP39 任务2.1】只保留主隧道地址（首个）：历史导入的
                        // "10.196.0.2/32, 192.168.10.222/24" 多地址会让
                        // WireGuard 把局域网地址也当成本机隧道地址而握手异常。
                        // /32 统一提升为 /24（对外路由由 ip_cidr 规则负责）。
                        var primary = validAddrs[0]
                        if primary.hasSuffix("/32") {
                            primary = primary.replacingOccurrences(of: "/32", with: "/24")
                        }
                        outbounds[i]["local_address"] = [primary]
                    }
                    // 【APP30 任务1】go-lan-home 出站 MTU 无条件锁死 1280：
                    // 覆盖用户 UI 里导入的 1420（前端仍显示 1420，但内核
                    // 运行时必须 1280，gVisor 才会宣告 MSS 1240）；同时保留
                    // connect_timeout 5s，避免连不上的内网端口挂起 2m7s。
                    outbounds[i]["mtu"] = 1280
                    outbounds[i]["connect_timeout"] = "5s"
                    // 【APP60 任务3.4】iOS 扩展也同步：workers 4 多核并行
                    outbounds[i]["workers"] = 4
                    // 【APP31 任务1】物理网卡硬绑定兜底清理 inet4_bind_address
                    // / routing_mark；公网直连 WG 绑定活跃物理网卡，而无公网穿透的
                    // 本地回环桥（127.0.0.1）必须绑定 lo0，防止 route.default_interface
                    // 抢占回环流量导致 EHOSTUNREACH。
                    outbounds[i].removeValue(forKey: "inet4_bind_address")
                    outbounds[i].removeValue(forKey: "routing_mark")
                    if isLoopbackSidecar {
                        outbounds[i]["bind_interface"] = "lo0"
                    } else if !physIfName.isEmpty {
                        outbounds[i]["bind_interface"] = physIfName
                    }
                }
                // iOS 关闭 IPv6 时双栈 UDP Socket 绑定 IPv4 网卡会被 EPERM 拒绝，
                // 强制 ipv4_only 保证 WireGuard 握手包可正常发出
                outbounds[i]["domain_strategy"] = "ipv4_only"
                // APP-6 任务3：WireGuard 密钥兜底自愈——历史脏数据（%3D /
                // 引号 / URL-safe / 损坏 PSK）自动修复为标准 44 位 Base64，
                // 无法通过 32 字节校验的 pre_shared_key 直接剔除，
                // 100% 永不再报 decode pre shared key ... illegal base64 data
                if let fixed = sanitizeWireGuardKey(outbounds[i]["private_key"]) {
                    outbounds[i]["private_key"] = fixed
                }
                if let fixed = sanitizeWireGuardKey(outbounds[i]["peer_public_key"]) {
                    outbounds[i]["peer_public_key"] = fixed
                }
                if outbounds[i]["pre_shared_key"] != nil {
                    if let fixed = sanitizeWireGuardKey(outbounds[i]["pre_shared_key"]) {
                        outbounds[i]["pre_shared_key"] = fixed
                    } else {
                        outbounds[i].removeValue(forKey: "pre_shared_key")
                    }
                }
                // 【APP6 任务2】peers 数组已在上方整体提升为顶层单节点并删除，
                // 此处不再有 peers 元素需要清洗。
                // APP-8 任务3：wireguard 出站在内核 post-start 阶段必须同步
                // 解析 server 域名，dns-direct 被 RST 会中断整个启动。
                // 预解析顶层 server 为 IP，零 DNS 瞬时启动。
                // 【APP-11B】先剔除 server 中的 \u2060 等隐形字符再判定/解析
                // （server 可能是域名，必须用 cleanVisibleASCII 而非 cleanCIDR）
                if let srv = outbounds[i]["server"] as? String {
                    let cleanedSrv = cleanVisibleASCII(srv)
                    if cleanedSrv != srv { outbounds[i]["server"] = cleanedSrv }
                    if !cleanedSrv.isEmpty, !isIPLiteral(cleanedSrv) {
                        if let ip = resolveHostToIP(cleanedSrv, workDir: workDir) {
                            outbounds[i]["server"] = ip
                        }
                    }
                }
                // 【APP31 任务1 / APP40 任务2】记录全部 go-lan-* 出站的
                // 服务端公网 IPv4（严格校验 isValidIPv4Literal），绝不允许把
                // DDNS 域名拼成 "<host>/32" 写入 ip_cidr（根治 ParsePrefix FATAL）；
                // 仍为域名的条目单独收入 wgServerDomains 走 domain 直连与 dns-direct。
                if tag.hasPrefix("go-lan") {
                    hasGoLanOutbound = true
                    if !goLanTags.contains(tag) {
                        goLanTags.append(tag)
                    }
                    if let s = outbounds[i]["server"] as? String, !s.isEmpty {
                        if isValidIPv4Literal(s), !s.hasPrefix("127.") {
                            if !wgServerIPs.contains(s) {
                                wgServerIPs.append(s)
                            }
                        } else if !isIPLiteral(s) {
                            if !wgServerDomains.contains(s) {
                                wgServerDomains.append(s)
                            }
                        }
                    }
                    if let la = outbounds[i]["local_address"] as? [String],
                       let first = la.first,
                       goLanLocalAddrs[tag] == nil {
                        goLanLocalAddrs[tag] = first
                    } else if let la = outbounds[i]["local_address"] as? String,
                              goLanLocalAddrs[tag] == nil {
                        goLanLocalAddrs[tag] = la
                    }
                }
            } else if proxyOutboundTypes.contains(t) {
                if !tag.isEmpty,
                   !isLoopbackSidecar,
                   !tag.hasPrefix("go-lan"),
                   !tag.hasPrefix("GO-AIM-PROBE")
                {
                    allRealProxyTags.append(tag)
                }
            }
        }

        let routeFinal = (root["route"] as? [String: Any])?["final"] as? String
        let mainProxyTag: String = {
            if let rf = routeFinal, !rf.isEmpty, rf != "direct", rf != "block" {
                return rf
            }
            return firstSelectorTag ?? "proxy"
        }()

        // 确保主 selector 包含全部真实代理节点（防止主 selector 节点列表只剩 10 个子分组节点）
        if !allRealProxyTags.isEmpty {
            var foundMainSelector = false
            for i in outbounds.indices {
                let t = (outbounds[i]["type"] as? String) ?? ""
                let tag = (outbounds[i]["tag"] as? String) ?? ""
                if t == "selector" && tag == mainProxyTag {
                    foundMainSelector = true
                    var existing = (outbounds[i]["outbounds"] as? [String]) ?? []
                    for pTag in allRealProxyTags where !existing.contains(pTag) {
                        existing.append(pTag)
                    }
                    outbounds[i]["outbounds"] = existing
                    if let def = outbounds[i]["default"] as? String,
                       (def == "direct" || !existing.contains(def)),
                       let firstReal = allRealProxyTags.first
                    {
                        outbounds[i]["default"] = firstReal
                    }
                }
            }
            if !foundMainSelector && !allRealProxyTags.contains(mainProxyTag) {
                var selObj: [String: Any] = [
                    "type": "selector",
                    "tag": mainProxyTag,
                    "outbounds": allRealProxyTags
                ]
                if let firstReal = allRealProxyTags.first {
                    selObj["default"] = firstReal
                }
                outbounds.insert(selObj, at: 0)
            }
        }

        if !hasDirectOutbound {
            let directObj: [String: Any] = incomingIPv6Enabled
                ? ["type": "direct", "tag": "direct"]
                : ["type": "direct", "tag": "direct", "domain_strategy": "ipv4_only"]
            outbounds.append(directObj)
        }
        if dnsOutboundTag == nil {
            outbounds.append(["type": "dns", "tag": "dns-out"])
            dnsOutboundTag = "dns-out"
        }
        if blockOutboundTag == nil {
            outbounds.append(["type": "block", "tag": "block"])
            blockOutboundTag = "block"
        }

        // 【APP33 任务2.2】出站依赖完整性闭环校验（Swift 侧兜底）：
        // 收集所有真实存在的 tag，对 selector / urltest 的 outbounds 数组
        // 做存在性过滤，悬空引用回填真实节点；selector default 失效时
        // 回退首位成员；urltest 移除 default。彻底杜绝
        // dependency[xxx] not found for outbound[yyy] 启动崩溃。
        let dummyKeywords = ["剩余", "流量", "到期", "过期", "重置", "套餐",
                             "官网", "网址", "发布页", "公告", "通知", "续费",
                             "http://", "https://", "t.me/"]
        var finalTagSet = Set<String>()
        for item in outbounds {
            if let t = item["tag"] as? String, !t.isEmpty {
                finalTagSet.insert(t)
            }
        }
        let fallbackTag = allRealProxyTags.first ?? "direct"
        for i in outbounds.indices {
            let obType = (outbounds[i]["type"] as? String) ?? ""
            if obType != "selector" && obType != "urltest" {
                continue
            }
            let selfTag = (outbounds[i]["tag"] as? String) ?? ""
            let rawList = (outbounds[i]["outbounds"] as? [String]) ?? []
            var filteredList = rawList.filter { t in
                !t.isEmpty && t != selfTag && finalTagSet.contains(t)
                    && !dummyKeywords.contains(where: { t.lowercased().contains($0) })
            }
            if filteredList.isEmpty {
                filteredList = allRealProxyTags.isEmpty ? ["direct"] : allRealProxyTags
            }
            outbounds[i]["outbounds"] = filteredList
            if obType == "selector" {
                let defTag = outbounds[i]["default"] as? String
                if defTag == nil || !filteredList.contains(defTag!) {
                    outbounds[i]["default"] = filteredList.first ?? fallbackTag
                }
            } else {
                outbounds[i].removeValue(forKey: "default")
            }
        }

        root["outbounds"] = outbounds

        // 【APP15 任务2】mixed-in 入站必须始终存在（Rust 端已始终注入，
        // 此处兜底历史版本生成的旧配置）：否则内网检测在 1ms 内就因
        // 127.0.0.1:2080 Connection refused 而报「本地代理端口未就绪」。
        // 【APP39 任务3】mixed-in 入站同样开启非改写式被动嗅探：让经本地
        // 混合端口的连接也能在 metadata.host 中得到真实域名（分析页
        // 「域名/IP」切换需要）；sniff_override_destination 保持 false，
        // 绝不改写目标，内网 IP 与自签名 HTTPS 均按原始目标转发。
        var mixedInbounds = (root["inbounds"] as? [[String: Any]]) ?? []
        var mixedInboundFound = false
        for i in mixedInbounds.indices {
            if (mixedInbounds[i]["tag"] as? String) == "mixed-in" {
                mixedInboundFound = true
                mixedInbounds[i]["sniff"] = true
                mixedInbounds[i]["sniff_override_destination"] = false
                mixedInbounds[i]["sniff_timeout"] = "50ms"
            }
        }
        if !mixedInboundFound {
            mixedInbounds.append([
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": prismMixedPort,
                "sniff": true,
                "sniff_override_destination": false,
                "sniff_timeout": "50ms"
            ])
        }
        root["inbounds"] = mixedInbounds

        // 2.5 GO-AIM 4 路隔离探针兜底（APP-4 任务3.1）
        // Rust 端 config_builder 已注入探针入站（127.0.0.1:2083-2086）与
        // 选择组 GO-AIM-PROBE-0..3；此处确保扩展收到的配置即便由旧版后端
        // 生成也具备探针设施——Go AIM 真实探测引擎启动即依赖它们存在。
        // 仅存在真实代理节点时注入（空配置注入无意义）。
        if !allRealProxyTags.isEmpty {
            var probeInbounds = (root["inbounds"] as? [[String: Any]]) ?? []
            var inboundsChanged = false
            for slot in 0..<4 {
                let tag = "aim-probe-in-\(slot)"
                let port = 2083 + slot
                if !probeInbounds.contains(where: { ($0["tag"] as? String) == tag }) {
                    probeInbounds.append([
                        "type": "mixed",
                        "tag": tag,
                        "listen": "127.0.0.1",
                        "listen_port": port,
                        "sniff": false
                    ])
                    inboundsChanged = true
                }
            }
            if inboundsChanged {
                root["inbounds"] = probeInbounds
            }

            var probeOutbounds = (root["outbounds"] as? [[String: Any]]) ?? []
            for slot in 0..<4 {
                let tag = "GO-AIM-PROBE-\(slot)"
                if !probeOutbounds.contains(where: { ($0["tag"] as? String) == tag }) {
                    probeOutbounds.append([
                        "type": "selector",
                        "tag": tag,
                        "outbounds": allRealProxyTags
                    ])
                }
            }
            root["outbounds"] = probeOutbounds
        }

        // 3. 重构 DNS：
        //    - dns-remote 使用 ipv4_only（确保返回给 Safari 的全为 IPv4，100% 流量进入 utun）
        //    - dns-direct 使用 prefer_ipv4（确保蜂窝流量下解析 VLESS 节点域名时同时支持 IPv4 与 IPv6）
        //    - dns-remote 用 https://8.8.8.8/dns-query：Cloudflare 官方安全策略禁止
        //      Worker 节点出站连接 1.1.1.1，代理 DNS 请求 100% 被边缘拒绝
        //    - rules 补齐直连/全局模式与国内域名分流：直连模式下 DNS
        //      也必须走 dns-direct（223.5.5.5），否则连百度都打不开
        //
        //    Go Lan（回家网络）：先从原配置中提取 dns-home 服务器与其解析规则，
        //    重建时原样保留——回家域名必须经隧道内家庭 DNS 解析
        // 【APP-9 任务3.1】同时保留 Go Cus 注入的自定义 DNS 规则
        // （domain_suffix → dns-local，如 [Host] 非阻断映射），防止
        // 去广告/改写模块的域名级 DNS 规则在扩展清洗时丢失。
        var preservedDnsServers: [[String: Any]] = []
        var preservedDnsRules: [[String: Any]] = []
        var preservedCustomDnsRules: [[String: Any]] = []
        var preservedPostGlobalDnsRules: [[String: Any]] = []
        if let oldDns = root["dns"] as? [String: Any] {
            if let servers = oldDns["servers"] as? [[String: Any]] {
                for s in servers {
                    let tag = (s["tag"] as? String) ?? ""
                    let detour = (s["detour"] as? String) ?? ""
                    // 【APP68】隧道 tag 与界面显示名一一对应（go-lan-{拼音}），
                    // 绝不能只匹配历史固定值 go-lan-home
                    if tag == "dns-home" || detour.hasPrefix("go-lan-") {
                        preservedDnsServers.append(s)
                    } else if tag == "dns-local" {
                        // 【APP19 任务3】内网反向 DNS 等规则引用 dns-local，
                        // 必须同步保留该服务器，否则 iOS 侧重建 DNS 后
                        // 规则指向不存在的 tag 会导致内核启动失败。
                        preservedDnsServers.append(s)
                    }
                }
            }
            if let oldRules = oldDns["rules"] as? [[String: Any]] {
                var seenGlobalDnsRule = false
                for r in oldRules {
                    if (r["clash_mode"] as? String)?.lowercased() == "global" {
                        seenGlobalDnsRule = true
                        continue
                    }
                    let server = (r["server"] as? String) ?? ""
                    let action = (r["action"] as? String) ?? ""
                    // 保留 Go Lan 家庭 DNS 规则（位于最前）
                    if server == "dns-home" {
                        preservedDnsRules.append(r)
                        continue
                    }
                    // 保留 Go Cus 自定义域名 DNS 规则（domain_suffix → dns-local），
                    // 排除内置 .cn 兜底与 .in-addr.arpa 局域网反向解析规则（下方重建覆盖）
                    if server == "dns-local",
                       r["domain_suffix"] != nil,
                       r["geosite"] == nil {
                        let suffixes = (r["domain_suffix"] as? [String]) ?? []
                        let isDefaultCn = suffixes.count == 1 && suffixes[0] == ".cn"
                        let isBuiltinLan = suffixes.contains(".in-addr.arpa")
                        if !isDefaultCn && !isBuiltinLan {
                            preservedDnsRules.append(r)
                        }
                        continue
                    }
                    // 保留 Rust config_builder 下发的用户自定义域名 DNS 对齐规则
                    //（direct→dns-direct / block→action:reject / proxy→dns-remote），
                    // 排除系统内置规则（_dns.resolver.arpa、内置 CN/Proxy 列表、WG 域名）
                    let hasDomainMatcher = r["domain"] != nil
                        || r["domain_suffix"] != nil
                        || r["domain_keyword"] != nil
                    let isSimpleDomainRule = hasDomainMatcher
                        && r["geosite"] == nil
                        && r["outbound"] == nil
                        && r["clash_mode"] == nil
                        && r["query_type"] == nil
                    if isSimpleDomainRule
                        && (server == "dns-direct" || server == "dns-remote" || action == "reject")
                    {
                        let domains = (r["domain"] as? [String]) ?? []
                        let suffixes = (r["domain_suffix"] as? [String]) ?? []
                        let keywords = (r["domain_keyword"] as? [String]) ?? []
                        let isResolverArpa = domains.contains("_dns.resolver.arpa")
                        let isPrismDomain = domains.isEmpty && keywords.isEmpty && suffixes.count == 1 && suffixes[0] == "prism.sarl"
                        let isBuiltinCn = suffixes.contains("taobao.com") && suffixes.contains("alicdn.com")
                        let isBuiltinProxySuffix = suffixes.contains("openai.com") && suffixes.contains("googleapis.com")
                        let isBuiltinProxyKw = keywords.contains("openai") && keywords.contains("anthropic")
                        let isWgDomain = !wgServerDomains.isEmpty
                            && !domains.isEmpty
                            && domains.allSatisfy { wgServerDomains.contains($0) }
                        if !isResolverArpa && !isPrismDomain && !isBuiltinCn && !isBuiltinProxySuffix && !isBuiltinProxyKw && !isWgDomain {
                            if seenGlobalDnsRule {
                                preservedPostGlobalDnsRules.append(r)
                            } else {
                                preservedCustomDnsRules.append(r)
                            }
                        }
                    }
                }
            }
        }
        var dnsServers: [[String: Any]] = [
            // 【v0.4.26 / ACP10 任务2.2】dns-remote 统一为 Google DoH（https://8.8.8.8/dns-query）：
            // Cloudflare 安全策略禁止 CF Worker 节点出站访问 1.1.1.1（连接会被边缘直接拒绝），
            // 改为 8.8.8.8 DoH 443 经主代理出境，规避 53 端口封堵且完全兼容 CF Worker 节点。
            // 显式声明 address_resolver=dns-direct 避免自回环。
            [
                "tag": "dns-remote",
                "address": "https://8.8.8.8/dns-query",
                "address_resolver": "dns-direct",
                "detour": mainProxyTag,
                "strategy": dnsStrategyValue
            ],
            // 【v0.4.26 / ACP10 任务2.1】dns-direct / dns-direct-backup 必须显式指定
            // `detour: "direct"`：在 sing-box 1.11 中不写 detour 会回落到 route.final
            // （即 Proxy 节点），节点失效或超时时将引发全盘 DNS 死锁；配合
            // ipv4Settings.excludedRoutes 与顶部 223.5.5.5/32、119.29.29.29/32 -> direct
            // 旁路规则，从物理网卡直出不回环。
            [
                "tag": "dns-direct",
                "address": "udp://223.5.5.5",
                "detour": "direct",
                "strategy": dnsStrategyValue
            ],
            [
                "tag": "dns-direct-backup",
                "address": "udp://119.29.29.29",
                "detour": "direct",
                "strategy": dnsStrategyValue
            ]
        ]
        dnsServers.append(contentsOf: preservedDnsServers)
        // dns-home 规则必须排在最前（位于 outbound:any 兜底规则之前）
        var dnsRules: [[String: Any]] = preservedDnsRules
        // 【APP60 任务3.1】_dns.resolver.arpa 是系统加密 DNS 发现查询，
        // VPN 场景下无意义，固定在最顶部快速拦截。
        // 【v0.4.19 任务1.4】紧随其后拦截 HTTPS/SVCB(Type 64/65) 查询：
        // prism-log_2.txt 中 `cl4-cn.apple.com. IN HTTPS`、`m5.amap.com. IN HTTPS`
        // 等大量查询在 DoH 通道被对端 EOF，刷屏 `IN HTTPS: EOF` / `empty result`。
        // sing-box 1.11 对这两类查询快速返回空应答后，iOS 会立即使用已拿到的
        // IN A 记录建立连接，完全不影响 HTTP/3 与普通 HTTPS。
        dnsRules.insert(["domain": ["_dns.resolver.arpa"], "action": "reject"], at: 0)
        dnsRules.insert(["query_type": ["HTTPS", "SVCB"], "action": "reject"], at: 1)
        if !wgServerDomains.isEmpty {
            dnsRules.insert(["domain": wgServerDomains, "server": "dns-direct"], at: 2)
        }
        // 【APP70 任务2.2 + 三模严格对齐】dns.rules 严格顺序（与 config_builder.rs 一致）：
        // 1. outbound:any → dns-direct（节点自身域名解析直连）
        // 2. clash_mode:direct → dns-direct（直连模式 100% 走国内 DNS）
        // 3. 局域网 / 反向解析后缀 → dns-direct（本地 mDNS/SMB 不受全局模式拖慢）
        // 4. 用户自定义 DNS 规则
        // 5. clash_mode:global → dns-remote（全局模式所有公网域名走远端 DoH，避免 DNS 泄漏）
        // 6. 内置大陆域名后缀 → dns-direct（规则模式生效）
        dnsRules.append(contentsOf: [
            [
                // 【APP14 任务4】节点域名解析（内核出站侧发起）直接走 dns-direct
                // （223.5.5.5，UDP/TCP 53 + direct 出站）。
                "outbound": "any",
                "server": "dns-direct"
            ],
            [
                "clash_mode": "direct",
                "server": "dns-direct"
            ],
            [
                "domain_suffix": ["prism.sarl"],
                "server": "dns-direct"
            ],
            [
                // 【APP19 任务3】内网反向 / 局域网后缀 DNS 直连解析
                "domain_suffix": [
                    ".in-addr.arpa", ".ip6.arpa", ".lan", ".local",
                    ".home", ".internal", ".localdomain"
                ],
                "server": "dns-direct"
            ]
        ])
        if !preservedCustomDnsRules.isEmpty {
            dnsRules.append(contentsOf: preservedCustomDnsRules)
        }
        // SVCB/HTTPS 查询已在 index 1 无条件拦截（与 Rust config_builder 同序），此处不再重复追加
        _ = incomingQuicBlocked
        dnsRules.append([
            "clash_mode": "global",
            "server": "dns-remote"
        ])
        if !preservedPostGlobalDnsRules.isEmpty {
            dnsRules.append(contentsOf: preservedPostGlobalDnsRules)
        }
        dnsRules.append([
            // 【APP70 任务2.2】内置大陆核心域名后缀：iOS 扩展剥离
            // geosite: cn 后，规则模式下国内域名仍由本地 dns-direct 毫秒级解析
            "domain_suffix": cnDirectDomainSuffixes,
            "server": "dns-direct"
        ])
        // 【v0.4.26 / ACP10 任务2.3】恢复海外核心域名 DNS 走 dns-remote：
        // dns-remote 统一为 https://8.8.8.8/dns-query（DoH 443 经主代理），
        // 彻底兼容 Cloudflare Worker 节点并规避机场封禁 53 端口。
        dnsRules.append(["domain_suffix": proxyDomainSuffixes, "server": "dns-remote"])
        dnsRules.append(["domain_keyword": proxyDomainKeywords, "server": "dns-remote"])
        root["dns"] = [
            "servers": dnsServers,
            "rules": dnsRules,
            // 【v0.4.26 / ACP10 任务2.3】普通域名默认 dns-remote；国内域名
            // 已由上方 cnDirectDomainSuffixes / dns-local 规则显式直连解析。
            "final": "dns-remote",
            "strategy": dnsStrategyValue,
            // 【APP60 任务3.1】独立缓存：各 DNS 服务器的应答分开缓存，避免
            // dns-local / dns-remote 结果互相污染导致 IPv4 策略被旁路
            "independent_cache": true,
            // 与 Rust config_builder 对齐：启用反向 IP→域名映射提升无 SNI 连接分流命中率，
            // 缓存容量控制为 1024 兼顾命中率与 50MB Jetsam 红线
            "reverse_mapping": true,
            "cache_capacity": 1024
        ]

        // 4. 修正 route
        // 【APP50 任务1】iOS 扩展沙盒严禁 auto_detect_interface=true：
        // sing-box 内部的 DefaultInterfaceMonitor 在 NetworkExtension 沙盒中
        // 没有注册 Apple 平台网卡枚举回调，默认网卡指针恒为 nil，导致所有
        // DNS 查询与节点出站连接在 0ms 内直接报错
        // "no available network interface"（log11 图1 全部超时唯一根因）。
        // 恢复显式 route.default_interface = 当前活跃物理网卡，配合上方全部
        // 出站 bind_interface 显式绑定；切网由 NWPathMonitor 事件驱动软重启
        // 内核重新绑定（见 checkAndReloadIfNetworkChanged）。
        var route = (root["route"] as? [String: Any]) ?? [:]
        route["auto_detect_interface"] = false
        if !physIfName.isEmpty {
            route["default_interface"] = physIfName
        } else {
            route.removeValue(forKey: "default_interface")
        }
        route["final"] = mainProxyTag

        var rules = (route["rules"] as? [[String: Any]]) ?? []
        rules.removeAll { rule in
            let p = rule["protocol"]
            let isDns = (p as? String) == "dns" || ((p as? [String])?.contains("dns") == true) || (rule["action"] as? String) == "hijack-dns"
            // 【v0.4.16 任务1】iOS 扩展剥离 geosite/geoip 规则：NE 扩展不支持 rule-provider
            // 与 geosite 数据文件，保留会导致 sing-box 反复重试加载、推高启动内存与耗时。
            let hasGeosite = rule["geosite"] != nil
            let hasGeoip = rule["geoip"] != nil
            let directDnsCidrSet: Set<String> = [
                "223.5.5.5/32", "223.6.6.6/32", "119.29.29.29/32",
                "119.28.28.28/32", "180.76.76.76/32", "114.114.114.114/32"
            ]
            let portVal = rule["port"] as? Int
            let isDupPort53 = rule.count == 2 && portVal == 53 && (rule["outbound"] as? String) == "dns-out"
            let isDupPort853 = rule.count == 2 && portVal == 853 && (rule["outbound"] as? String) == "block"
            let isDupPrivate = rule.count == 2 && (rule["ip_is_private"] as? Bool) == true && (rule["outbound"] as? String) == "direct"
            let isDupDirectDns = rule.count == 2
                && (rule["outbound"] as? String) == "direct"
                && ((rule["ip_cidr"] as? [String]).map { !$0.isEmpty && $0.allSatisfy { directDnsCidrSet.contains($0) } } ?? false)
            return isDns || hasGeosite || hasGeoip || isDupPort53 || isDupPort853 || isDupPrivate || isDupDirectDns
        }

        let finalDnsTag = dnsOutboundTag ?? "dns-out"
        let finalBlockTag = blockOutboundTag ?? "block"

        // 【APP40 任务2】多路内网档案（家里 / 公司 / 工作室）：
        // 1) 先清洗所有 go-lan-* 规则的 ip_cidr（剔除历史缓存中的 \u2060 等
        //    隐形字符，避免内核 ParsePrefix 崩溃）；
        // 2) 读取 golan_profiles.json 的 bypassOnLocalLan，结合本机 Wi-Fi
        //    真实 IPv4，把命中同网段的 CIDR 拆出为 On-Demand 局域网直连；
        // 3) 其余 CIDR 继续走各自 go-lan-* 隧道。
        let goLanProfileMeta = loadGoLanProfileMetadata(workDir)
        let goLanWifiIP: String? = physIfName.hasPrefix("en")
            ? (localInterfaceIPv4(physIfName) ?? (phyIPv4.isEmpty ? nil : phyIPv4))
            : nil
        var goLanTunnelByTag: [String: [String]] = [:]
        var onDemandBypassCidrs: [String] = []
        var onDemandBypassByTag: [String: [String]] = [:]

        func classifyGoLanCidr(_ raw: String, tag: String) {
            let cidr = cleanCIDR(raw)
            guard !cidr.isEmpty else { return }
            let meta = goLanProfileMeta[tag]
            // 【APP45 任务1.1】与 Rust GoLanProfile 默认值对齐：未显式开启时默认 false，
            // 防止外部 Wi-Fi 同网段冲突导致回家隧道被误判为局域网直连。
            let bypassEnabled = meta?.bypass ?? false
            let sameSubnet = bypassEnabled
                && (goLanWifiIP.flatMap { ipv4InCidr($0, cidr) } ?? false)
            if sameSubnet {
                if !onDemandBypassCidrs.contains(cidr) { onDemandBypassCidrs.append(cidr) }
                var list = onDemandBypassByTag[tag] ?? []
                if !list.contains(cidr) { list.append(cidr) }
                onDemandBypassByTag[tag] = list
            } else {
                var list = goLanTunnelByTag[tag] ?? []
                if !list.contains(cidr) { list.append(cidr) }
                goLanTunnelByTag[tag] = list
            }
        }

        // 【v0.4.16 任务1】crossSubnetProbe 已移除：启动同步路径不再做同步 TCP 探测，
        // 避免 65ms × N CIDR 拖慢启动并推高内存。跨子网一律走 go-lan 隧道。

        for i in rules.indices {
            guard let outTag = rules[i]["outbound"] as? String, outTag.hasPrefix("go-lan"),
                  let cidrs = rules[i]["ip_cidr"] as? [String]
            else { continue }
            for cidr in cidrs { classifyGoLanCidr(cidr, tag: outTag) }
            rules[i]["ip_cidr"] = []
        }
        // 侧车兜底：即使 Rust 侧只下发了域名规则，也保证每路档案网段覆盖
        for (tag, meta) in goLanProfileMeta {
            for cidr in meta.cidrs { classifyGoLanCidr(cidr, tag: tag) }
        }
        // 【APP34 任务2.1】每路档案的本地地址网段（如 10.196.0.2/24）
        for (tag, localAddr) in goLanLocalAddrs {
            if let parsed = parseIPv4Prefix(localAddr), parsed.prefix > 0 {
                classifyGoLanCidr("\(parsed.networkAddress)/\(parsed.prefix)", tag: tag)
            }
        }
        if !onDemandBypassCidrs.isEmpty {
            writeExtLog(
                "INFO",
                "[GoLan-Ext] ⚡ On-Demand 局域网直连生效（Wi-Fi=\(goLanWifiIP ?? "无")）：\(onDemandBypassCidrs)"
            )
        }

        // 【APP-9 任务2.1a 黄金优先级】提取 Go Lan 回家规则并提升到
        // aim-probe 之后、clash_mode / ip_is_private 之前——无论用户处于
        // 「规则」「全局」还是「直连」模式，回家流量永远 100% 走对应
        // go-lan-* 隧道，绝不被 clash_mode: global 或 ip_is_private 抢先命中。
        var goLanRules: [[String: Any]] = []
        rules.removeAll { rule in
            guard let outTag = rule["outbound"] as? String, outTag.hasPrefix("go-lan") else {
                return false
            }
            // 纯 ip_cidr 规则已按档案统一重建；保留域名等非网段规则
            if rule["ip_cidr"] != nil { return true }
            goLanRules.append(rule)
            return true
        }
        // 【APP31 任务1】剔除 Rust 侧已注入的各档案 wgServerIP/32 → direct
        // 规则，统一由下方按黄金顺序重建。
        for serverIP in wgServerIPs where !serverIP.hasPrefix("127.") {
            let exemptCidr = "\(serverIP)/32"
            rules.removeAll { rule in
                (rule["outbound"] as? String) == "direct"
                    && (rule["ip_cidr"] as? [String]) == [exemptCidr]
            }
        }

        // 【APP19 任务2 / APP40 任务2】把最终生效的「隧道」回家网段落盘为
        // sidecar。openTun 读取 golan_routes.json 注入 includedRoutes，
        // 读取 golan_bypass.json 注入 excludedRoutes（On-Demand 直连）。
        var goLanCidrs: [String] = []
        for tag in goLanTags {
            for cidr in goLanTunnelByTag[tag] ?? [] where !goLanCidrs.contains(cidr) {
                goLanCidrs.append(cidr)
            }
        }
        let goLanSidecarURL = workDir.appendingPathComponent("golan_routes.json")
        if let sidecarData = try? JSONSerialization.data(withJSONObject: goLanCidrs) {
            try? sidecarData.write(to: goLanSidecarURL)
        }
        var bypassPayload: [[String: Any]] = []
        for tag in goLanTags {
            if let cidrs = onDemandBypassByTag[tag], !cidrs.isEmpty {
                bypassPayload.append(["tag": tag, "cidrs": cidrs])
            }
        }
        let bypassSidecarURL = workDir.appendingPathComponent("golan_bypass.json")
        if let bypassData = try? JSONSerialization.data(withJSONObject: bypassPayload) {
            try? bypassData.write(to: bypassSidecarURL)
        }
        // 【APP31 任务1】各档案 WG 服务端公网 IPv4（含无公网穿透中继 IP）落盘 sidecar
        for relayIP in loadGoLanP2pRelayIPs(workDir) where !wgServerIPs.contains(relayIP) {
            wgServerIPs.append(relayIP)
        }
        let wgServerSidecarURL = workDir.appendingPathComponent("golan_wg_server.txt")
        try? wgServerIPs.joined(separator: "\n")
            .write(to: wgServerSidecarURL, atomically: true, encoding: .utf8)

        let headRules: [[String: Any]] = [
            ["protocol": ["dns"], "outbound": finalDnsTag],
            ["port": [53], "outbound": finalDnsTag],
            // 【APP11 任务4.1】DNS-over-TLS(853) 顶部拦截：系统在隧道就绪前
            // 尝试 DoT 直连 8.8.8.8:853 / 8.8.4.4:853 会反复 i/o timeout
            // 刷屏耗电；直接 block 853，逼使回退到标准 53 端口 DNS。
            ["port": [853], "outbound": finalBlockTag],
            // 【APP15 任务3.2】公共 DNS 的 DoH/DoT 端点拦截：紧跟 853 之后，
            // iOS 系统与部分 App 直连 8.8.8.8/8.8.4.4/1.1.1.1/1.0.0.1 的
            // 443/853 会绕过本地 DNS 劫持并反复超时刷屏。
            [
                "ip_cidr": ["8.8.8.8/32", "8.8.4.4/32", "1.1.1.1/32", "1.0.0.1/32"],
                "port": [853],
                "outbound": finalBlockTag
            ]
            // 【APP70 任务2.1】已彻底删除扩展层无条件注入的
            // ["protocol": ["quic"], "outbound": block] 与
            // ["network": ["udp"], "port": [443], "outbound": block]：
            // QUIC 阻断统一由 Rust 依据 settings.block_quic 生成，并排在
            // go-lan / clash_mode: direct / 大陆直连之后，避免国内 App 的
            // HTTP/3 首包被黑洞 1.5~3 秒后才回退 TCP。
        ]

        // GO-AIM 探针路由（APP-4 任务3.1 + APP37 任务2.1）：
        // inbound -> GO-AIM-PROBE-N 必须稳居 route.rules 第 1 顺位
        //（inbound 匹配优先于一切模式/IP 规则，否则全局模式下探针流量被
        // GLOBAL 组吞掉）。Rust 配置已携带这 4 条规则，此处统一提取并按
        // 黄金顺序重建，确保 go-lan-home 紧随其后排第 2 顺位。
        var aimProbeRules: [[String: Any]] = []
        if !allRealProxyTags.isEmpty {
            rules.removeAll { rule in
                ((rule["outbound"] as? String) ?? "").hasPrefix("GO-AIM-PROBE-")
            }
            for slot in 0..<4 {
                aimProbeRules.append([
                    "inbound": ["aim-probe-in-\(slot)"],
                    "outbound": "GO-AIM-PROBE-\(slot)"
                ])
            }
        }

        // 【APP40 任务2】黄金优先级顺序（自上而下）：
        // 1. GO-AIM 探针专用通道（inbound → GO-AIM-PROBE-N，仅匹配本地
        //    127.0.0.1:2083..2086 探针入站）
        // 2. ⚡ On-Demand 局域网直连：命中本机 Wi-Fi 同网段的回家网段
        //    → direct（不进隧道，避免 NAS 非对称回包）
        // 3. 每路启用档案的回家网段（ip_cidr → go-lan-{tag}）
        //    ——紧随 aim-probe 之后，在 port: 53、clash_mode: direct、
        //    ip_is_private: true、clash_mode: global 全部之前
        // 4. 各档案 WG 服务端公网 IP 直连豁免（serverIP/32 → direct）
        // 5. DNS 劫持（protocol dns / port 53 → dns-out）、853 拦截、
        //    公共 DNS DoH/DoT 拦截、QUIC 拦截（UDP 443 / protocol quic）
        // 6. 各档案回家域名（domain_suffix → 对应 go-lan-{tag}）
        // 7. 私有地址直连（排除已被第 2/3 优先级命中的回家网段）
        // 8. 运行模式（clash_mode direct/global）与自定义/订阅分流规则
        var finalHead = aimProbeRules
        if !onDemandBypassCidrs.isEmpty {
            finalHead.append([
                "ip_cidr": onDemandBypassCidrs,
                "outbound": "direct"
            ])
        }
        for tag in goLanTags {
            guard let cidrs = goLanTunnelByTag[tag], !cidrs.isEmpty else { continue }
            finalHead.append([
                "ip_cidr": cidrs,
                "outbound": tag
            ])
        }
        for serverIP in wgServerIPs where isValidIPv4Literal(serverIP) && !serverIP.hasPrefix("127.") {
            finalHead.append([
                "ip_cidr": ["\(serverIP)/32"],
                "outbound": "direct"
            ])
        }
        if !wgServerDomains.isEmpty {
            finalHead.append([
                "domain": wgServerDomains,
                "outbound": "direct"
            ])
        }
        // 【APP69 任务1】直连公共 DNS 免拦截：必须排在 `port: 53 → dns-out`
        // 之前。否则 dns-direct 发往 223.5.5.5:53 的查询会再次命中 53 劫持，
        // 触发 `DNS query loopback in transport[dns-direct]` 无限自环。
        finalHead.append([
            "ip_cidr": ["223.5.5.5/32", "223.6.6.6/32", "119.29.29.29/32", "119.28.28.28/32", "180.76.76.76/32", "114.114.114.114/32"],
            "outbound": "direct"
        ])
        finalHead.append(contentsOf: headRules)
        finalHead.append(contentsOf: goLanRules.filter { $0["ip_cidr"] == nil })
        finalHead.append([
            "ip_is_private": true, "outbound": "direct"
        ])
        rules.insert(contentsOf: finalHead, at: 0)
        // 【APP76 任务1.2】兜底补齐：历史缓存配置若未携带内置大陆直连规则
        // （Rust 升级前生成的旧 config.json），按「黄金顺序」补齐：
        //   ③ PROXY_DOMAIN（海外核心域名强制走 Proxy，如 google.com /
        //     googleapis.com）→ ④ cnDirectDomainSuffixes → ⑤ cnDirectCIDRs
        // 彻底根除 googleapis.com 被 geosite:cn 里的 googleapis@cn 误配
        // 到 direct 的问题；所有域名规则必须在 IP 规则之前。
        let hasCnDirectRule = rules.contains { rule in
            (rule["outbound"] as? String) == "direct"
                && ((rule["domain_suffix"] as? [String])?.contains("taobao.com") ?? false)
        }
        if !hasCnDirectRule {
            var insertAt = rules.count
            if let idx = rules.firstIndex(where: {
                ($0["clash_mode"] as? String) == "global"
            }) {
                insertAt = idx + 1
            }
            // ③ 海外核心域名强制走 Proxy（必须早于大陆直连）
            rules.insert(contentsOf: [
                ["domain_suffix": proxyDomainSuffixes, "outbound": mainProxyTag],
                ["domain_keyword": proxyDomainKeywords, "outbound": mainProxyTag]
            ], at: insertAt)
            insertAt += 2
            // ④ 大陆域名直连（域名级）
            rules.insert(contentsOf: [
                ["domain_suffix": cnDirectDomainSuffixes, "outbound": "direct"]
            ], at: insertAt)
            insertAt += 1
            // ⑤ 大陆 IP 直连（IP 规则必须在域名规则之后兜底）
            rules.insert(contentsOf: [
                ["ip_cidr": cnDirectCIDRs, "outbound": "direct"]
            ], at: insertAt)
        } else {
            // 即使 Rust 新 config 已补齐大陆直连，仍要兜底 PROXY_DOMAIN 强制规则：
            // 它可能在 preservedRules 里丢失（上游旧版规则归一化时未插入）。
            let hasProxyDomainRule = rules.contains { rule in
                (rule["outbound"] as? String) == mainProxyTag
                    && ((rule["domain_suffix"] as? [String])?.contains("googleapis.com") ?? false)
            }
            if !hasProxyDomainRule {
                var insertAt = rules.count
                // 找到第一条大陆域名直连规则，插在它之前
                if let idx = rules.firstIndex(where: {
                    ($0["outbound"] as? String) == "direct"
                        && (($0["domain_suffix"] as? [String])?.contains("taobao.com") ?? false)
                }) {
                    insertAt = idx
                } else if let idx = rules.firstIndex(where: {
                    ($0["clash_mode"] as? String) == "global"
                }) {
                    insertAt = idx + 1
                }
                rules.insert(contentsOf: [
                    ["domain_suffix": proxyDomainSuffixes, "outbound": mainProxyTag],
                    ["domain_keyword": proxyDomainKeywords, "outbound": mainProxyTag]
                ], at: insertAt)
            }
        }
        // 【三模无缝热切换】确保 route.rules 末尾始终注册 clash_mode: "rule"（兼容旧缓存配置），
        // 避免从直连/全局模式启动后 sing-box mode-list 缺失 "rule" 导致热切回规则模式被静默忽略。
        if !allRealProxyTags.isEmpty {
            let hasRuleMode = rules.contains { ($0["clash_mode"] as? String) == "rule" }
            if !hasRuleMode {
                rules.append(["clash_mode": "rule", "outbound": mainProxyTag])
            }
        }
        route["rules"] = rules
        // 【APP40 任务2】最终路由表锁定日志：确认每路档案网段已真正进入
        // 最终 rules 且置顶在 ip_is_private / clash_mode 之前。
        writeExtLog(
            "INFO",
            "[GoLan-Ext] 最终路由表已锁定: hasGoLan=\(hasGoLanOutbound), tags=\(goLanTags), "
                + "隧道网段=\(goLanCidrs), ⚡直连网段=\(onDemandBypassCidrs), "
                + "总规则数=\(rules.count)"
        )

        // 【v0.4.16 任务1】彻底移除 route.geoip / route.geosite / route.rule_set：
        // NE 扩展进程不加载任何 rule-provider / geosite 数据文件，避免 sing-box
        // 在启动时反复尝试加载失败文件、推高内存与启动耗时。
        route.removeValue(forKey: "geoip")
        route.removeValue(forKey: "geosite")
        route.removeValue(forKey: "rule_set")
        root["route"] = route

        // 5. 修正 experimental.cache_file / clash_api
        // 【APP15 任务2】clash_api 必须始终存在：内网检测的通道2（
        // `/proxies/go-lan-home/delay`）与前端实时数据都依赖它。
        var experimental = (root["experimental"] as? [String: Any]) ?? [:]
        var cacheFile = (experimental["cache_file"] as? [String: Any]) ?? [:]
        cacheFile.removeValue(forKey: "store_selected")
        cacheFile["enabled"] = false
        cacheFile["path"] = cacheDBURL.path
        experimental["cache_file"] = cacheFile

        var clashAPI = (experimental["clash_api"] as? [String: Any]) ?? [:]
        clashAPI.removeValue(forKey: "external_ui")
        clashAPI.removeValue(forKey: "external_ui_download_url")
        if (clashAPI["external_controller"] as? String ?? "").isEmpty {
            clashAPI["external_controller"] = "127.0.0.1:9090"
        }
        // 铁律：扩展启动/切网软重启/系统拉起时强制与 prism_outbound_mode.txt 对齐，
        // 避免热切换模式后发生切网重启导致内核静默回退到旧 prism_config.json 的 default_mode。
        let syncedMode = currentOutboundMode()
        if syncedMode == "rule" || syncedMode == "global" || syncedMode == "direct" {
            clashAPI["default_mode"] = syncedMode
        } else if (clashAPI["default_mode"] as? String ?? "").isEmpty {
            clashAPI["default_mode"] = "rule"
        }
        experimental["clash_api"] = clashAPI
        root["experimental"] = experimental

        // 6. 开启 box.log（warn 级别）：正常上网的每条连接不再同步写盘，
        // 消除高频磁盘 I/O 阻塞（info 级别会为每次路由匹配写一行）
        var logObj = (root["log"] as? [String: Any]) ?? [:]
        logObj["disabled"] = false
        logObj["level"] = "warn"
        logObj["output"] = workDir.appendingPathComponent("box.log").path
        root["log"] = logObj

        guard let newData = try? JSONSerialization.data(withJSONObject: root),
              let newText = String(data: newData, encoding: .utf8)
        else {
            return rawJSON
        }
        return newText
    }

    // MARK: - Go Lan 辅助：本机地址与网段判定

    /// 读取指定网卡（en0 / pdp_ip0）的 IPv4 地址
    private func localInterfaceIPv4(_ name: String) -> String? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let p = ptr {
            let ifa = p.pointee
            ptr = ifa.ifa_next
            guard let addr = ifa.ifa_addr,
                  String(cString: ifa.ifa_name) == name,
                  addr.pointee.sa_family == UInt8(AF_INET)
            else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let result = getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host,
                                     socklen_t(host.count), nil, 0, NI_NUMERICHOST)
            if result == 0 {
                let ip = String(cString: host)
                // 去掉可能的 zone 后缀（fe80::1%en0 形式仅 IPv6，稳妥起见仍做切分）
                return ip.split(separator: "%").first.map(String.init)
            }
        }
        return nil
    }

    /// 判断 IPv4 是否位于 CIDR 网段内
    private func ipv4InCidr(_ ip: String, _ cidr: String) -> Bool {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2, let mask = Int(parts[1]) else { return false }
        func toU32(_ s: String) -> UInt32? {
            var result: UInt32 = 0
            var count = 0
            for octet in s.split(separator: ".") {
                guard let v = UInt32(octet), v <= 255, count < 4 else { return nil }
                result = (result << 8) | v
                count += 1
            }
            return count == 4 ? result : nil
        }
        guard let ipU = toU32(ip), let cidrU = toU32(String(parts[0])) else { return false }
        if mask <= 0 { return true }
        if mask >= 32 { return ipU == cidrU }
        let maskBits: UInt32 = ~UInt32(0) << (32 - UInt32(mask))
        return (ipU & maskBits) == (cidrU & maskBits)
    }
}

// MARK: - 地址前缀解析

private struct Prefix {
    let address: String
    let prefix: Int
}

/// 【APP-11B 任务1.2】剔除 \u2060 等隐形零宽字符：仅保留 IP/CIDR 合法字符
/// （数字、hex 字母、`.`、`:`、`/`）。iOS 剪贴板从微信/网页复制时会在末尾
/// 塞入 U+2060 Word Joiner，trim 无法去除，会导致内核
/// `netip.ParsePrefix("10.195.0.2/32\u{2060}")` 报 bad bits after slash。
private func cleanCIDR(_ raw: String) -> String {
    let allowed = Set("0123456789abcdefABCDEF.:/")
    return String(raw.unicodeScalars.filter { allowed.contains(Character($0)) })
}

/// 【APP-11B】通用可见 ASCII 提纯：仅保留 0x21...0x7E，剔除空格、
/// \u2060、\u200B-\u200F、\uFEFF、换行等一切不可见/非 ASCII 字符。
/// 用于 server 域名等字段（cleanCIDR 仅适用 IP/CIDR，会误伤域名字母）。
private func cleanVisibleASCII(_ raw: String) -> String {
    String(raw.unicodeScalars.filter { $0.value >= 0x21 && $0.value <= 0x7E })
}

/// 【APP-11 任务1.1】给无前缀的地址补默认子网前缀（IPv4 → /24，IPv6 → /64），
/// 内核按 netip.Prefix 解析 local_address，缺前缀会直接失败。
/// 【APP-11B】先经 cleanCIDR 剔除隐形字符再补前缀。
private func normalizePrefixString(_ raw: String) -> String {
    let s = cleanCIDR(raw)
    if s.isEmpty { return "10.0.0.2/24" }
    if s.contains("/") { return s }
    return s.contains(":") ? "\(s)/64" : "\(s)/24"
}

private func parseCIDR(_ cidr: String) -> Prefix? {
    let parts = cidr.split(separator: "/")
    guard parts.count == 2,
          let prefix = Int(parts[1])
    else { return nil }
    return Prefix(address: String(parts[0]), prefix: prefix)
}

private func prefixes(_ raw: Any?) -> [Prefix] {
    if let dictArray = raw as? [[String: Any]] {
        return dictArray.compactMap { item in
            if let address = item["address"] as? String {
                if let prefix = (item["prefix"] as? NSNumber)?.intValue ?? (item["prefix"] as? Int) {
                    return Prefix(address: address, prefix: prefix)
                }
                if let parsed = parseCIDR(address) {
                    return parsed
                }
            }
            return nil
        }
    }
    if let strArray = raw as? [String] {
        return strArray.compactMap { parseCIDR($0) }
    }
    if let singleStr = raw as? String {
        if let parsed = parseCIDR(singleStr) {
            return [parsed]
        }
    }
    return []
}

private func subnetMask(prefix: Int) -> String {
    var mask = [UInt8](repeating: 0, count: 4)
    let bits = min(max(prefix, 0), 32)
    for i in 0..<bits {
        mask[i / 8] |= 0x80 >> (i % 8)
    }
    return mask.map { String($0) }.joined(separator: ".")
}

/// 【APP-12 任务1.3】IPv4 字符串转 UInt32（网络字节序），用于 /24 → 两个 /25
/// 最长前缀匹配路由拆分。解析失败返回 nil。
private func ipv4ToUInt32(_ s: String) -> UInt32? {
    let parts = s.split(separator: ".")
    guard parts.count == 4 else { return nil }
    var v: UInt32 = 0
    for p in parts {
        guard let b = UInt32(p), b <= 255 else { return nil }
        v = (v << 8) | b
    }
    return v
}

/// 【APP-12 任务1.3】UInt32（网络字节序）转 IPv4 字符串
private func uint32ToIPv4(_ v: UInt32) -> String? {
    let b0 = (v >> 24) & 0xFF
    let b1 = (v >> 16) & 0xFF
    let b2 = (v >> 8) & 0xFF
    let b3 = v & 0xFF
    return "\(b0).\(b1).\(b2).\(b3)"
}

// MARK: - Go C 回调（@_cdecl）

@_cdecl("prism_open_tun")
private func prismOpenTun(_ json: UnsafePointer<CChar>?) -> Int32 {
    guard let json = json, let provider = prismProviderRef else { return -1 }
    return provider.openTun(optionsJSON: String(cString: json))
}

@_cdecl("prism_protect_socket")
private func prismProtectSocket(_ fd: Int32) -> Int32 {
    // 【APP14 任务2】完全空操作：不再对任何 Socket 做 IP_BOUND_IF / IPV6_BOUND_IF
    // 强绑物理网卡。
    //
    // 实证（文本(1).txt）：5G 蜂窝下，wireguard-go 的 UDP Socket 被
    // setsockopt(IP_BOUND_IF, 索引=蜂窝网卡) 后，握手包以
    // `operation not permitted` / `network is unreachable` 收场；而 155 个
    // 常规代理节点（TCP）在同样代码路径下却全部正常，说明问题出在
    // 对 UDP 的强制网卡绑定本身，而非路由策略。
    //
    // 扩展进程自身发出的 Socket 天然由 iOS NECP 按当前活跃物理网卡
    // （pdp_ip0 / en0）路由，本函数保持空操作即可让 go-lan-home 的
    // WireGuard 与常规代理节点使用 100% 相同的底层 Socket 创建方式。
    // 函数签名保持 `-> Int32` 是因为 C 侧 prism_vpn_cbs 声明为
    // `int (*protect_socket)(int)`，改为 Void 会造成未定义行为。
    _ = fd
    return 0
}

@_cdecl("prism_under_extension")
private func prismUnderExtension() -> Int32 {
    return 1
}
