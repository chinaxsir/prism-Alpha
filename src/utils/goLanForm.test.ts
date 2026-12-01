import { describe, expect, it } from "vitest";

import type { GoLanProfile, GoLanSettings } from "@/api/ipc";
import {
  applyProfileToForm,
  createBlankGoLanProfile,
  formToProfile,
  isProfileBlank,
} from "./goLanForm";

const profileA: GoLanProfile = {
  id: "home",
  name: "内网 A",
  enabled: true,
  bypassOnLocalLan: true,
  localWifiSsid: "Home-WiFi",
  lanCidrs: ["192.168.10.0/24", "10.196.0.0/24"],
  nodeUri: "",
  probeTarget: "192.168.10.1:8080",
  mode: "managed",
  managedServer: "https://lan-a.example.com",
  deviceCode: "DEV-A-999",
  wgConfig: {
    server: "wg-a.example.com",
    serverPort: 51821,
    privateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    peerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
    preSharedKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
    localIp: "10.196.0.2/32",
    mtu: 1420,
  },
};

const settingsWithA: GoLanSettings = {
  enabled: true,
  bypassOnLocalLan: true,
  profiles: [profileA],
  activeProfileId: "home",
  mode: "managed",
  nodeUri: "",
  wgConfig: profileA.wgConfig,
  lanCidrs: profileA.lanCidrs,
  lanDns: "192.168.10.1",
  lanDomains: ["nas.home"],
  managedServer: "https://lan-a.example.com",
  deviceCode: "DEV-A-999",
};

describe("Go Lan new profile blank isolation", () => {
  it("新建内网配置 B 时全部配置字段必须为空白，不得复制已有配置 A 的任何字段", () => {
    const profileB = createBlankGoLanProfile("p_b", "内网 2");
    expect(isProfileBlank(profileB)).toBe(true);

    const formB = applyProfileToForm(profileB, settingsWithA);
    expect(formB.id).toBe("p_b");
    expect(formB.name).toBe("内网 2");
    expect(formB.enabled).toBe(false);
    expect(formB.bypassOnLocalLan).toBe(false);
    expect(formB.mode).toBe("manual");
    expect(formB.method).toBe("wg");
    expect(formB.nodeUri).toBe("");
    expect(formB.wgServer).toBe("");
    expect(formB.wgServerPort).toBe(0);
    expect(formB.wgPrivateKey).toBe("");
    expect(formB.wgPeerPublicKey).toBe("");
    expect(formB.wgPreSharedKey).toBe("");
    expect(formB.wgLocalIp).toBe("");
    expect(formB.wgMtu).toBe(0);
    expect(formB.lanCidrs).toBe("");
    expect(formB.lanDns).toBe("");
    expect(formB.lanDomains).toBe("");
    expect(formB.managedServer).toBe("");
    expect(formB.deviceCode).toBe("");
    expect(formB.probeTarget).toBe("");
  });

  it("在 A 与空白 B 之间切换再序列化回写，B 仍保持 100% 空白且 A 配置完好无损", () => {
    const profileB = createBlankGoLanProfile("p_b", "内网 2");
    const formB = applyProfileToForm(profileB, settingsWithA);
    const savedB = formToProfile(formB, profileB);

    expect(isProfileBlank(savedB)).toBe(true);
    expect(savedB.wgConfig?.server).toBe("");
    expect(savedB.wgConfig?.serverPort).toBe(0);
    expect(savedB.wgConfig?.mtu).toBe(0);
    expect(savedB.managedServer).toBe("");
    expect(savedB.deviceCode).toBe("");

    // 重新切回 B，依旧完全空白
    const reloadedB = applyProfileToForm(savedB, {
      ...settingsWithA,
      profiles: [profileA, savedB],
    });
    expect(reloadedB.wgServer).toBe("");
    expect(reloadedB.wgServerPort).toBe(0);
    expect(reloadedB.wgMtu).toBe(0);
    expect(reloadedB.managedServer).toBe("");
    expect(reloadedB.deviceCode).toBe("");
    expect(reloadedB.lanCidrs).toBe("");
    expect(reloadedB.probeTarget).toBe("");

    // 切回 A，A 的所有字段完好保留
    const reloadedA = applyProfileToForm(profileA, settingsWithA);
    expect(reloadedA.wgServer).toBe("wg-a.example.com");
    expect(reloadedA.wgServerPort).toBe(51821);
    expect(reloadedA.wgMtu).toBe(1420);
    expect(reloadedA.managedServer).toBe("https://lan-a.example.com");
    expect(reloadedA.deviceCode).toBe("DEV-A-999");
    expect(reloadedA.probeTarget).toBe("192.168.10.1:8080");
  });

  it("兼容旧版空档案（含历史默认 51820/1380）重新打开时也保持输入框空白", () => {
    const legacyBlank: GoLanProfile = {
      id: "p_old_blank",
      name: "内网 2",
      enabled: false,
      bypassOnLocalLan: false,
      localWifiSsid: "",
      lanCidrs: [],
      nodeUri: "",
      probeTarget: "",
      wgConfig: {
        server: "",
        serverPort: 51820,
        privateKey: "",
        peerPublicKey: "",
        preSharedKey: null,
        localIp: "",
        mtu: 1380,
      },
    };
    const form = applyProfileToForm(legacyBlank, settingsWithA);
    expect(form.wgServer).toBe("");
    expect(form.wgServerPort).toBe(0);
    expect(form.wgMtu).toBe(0);
    expect(form.mode).toBe("manual");
    expect(form.managedServer).toBe("");
    expect(form.deviceCode).toBe("");
  });
});
