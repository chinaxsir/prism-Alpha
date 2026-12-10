import { describe, expect, it } from "vitest";

import {
  classifyConnectionState,
  formatProcessLabel,
  resolveAppBrand,
} from "@/utils/appBrand";

describe("appBrand resolver", () => {
  it("prioritizes native non-browser process over CDN domain", () => {
    const brand = resolveAppBrand({
      process: "Telegram",
      host: "149.154.167.91",
      destinationIP: "149.154.167.91",
    });
    expect(brand.id).toBe("telegram");
    expect(brand.glyph).toBe("telegram");
    expect(brand.recognized).toBe(true);
  });

  it("shows destination website brand when traffic originates from a browser", () => {
    const brand = resolveAppBrand({
      process: "Google Chrome Helper (Renderer)",
      host: "rr3---sn-ogueln7s.googlevideo.com",
    });
    expect(brand.id).toBe("youtube");
    expect(brand.nameEn).toBe("YouTube");
  });

  it("matches subdomains for AI & developer platforms", () => {
    expect(resolveAppBrand({ host: "api.openai.com" }).id).toBe("openai");
    expect(resolveAppBrand({ host: "claude.ai" }).id).toBe("claude");
    expect(resolveAppBrand({ host: "raw.githubusercontent.com" }).id).toBe("github");
    expect(resolveAppBrand({ host: "upos-sz-mirrorcos.bilivideo.com" }).id).toBe("bilibili");
  });

  it("classifies DNS, private LAN, and public IP endpoints cleanly", () => {
    expect(resolveAppBrand({ host: "1.1.1.1", destinationPort: "443" }).id).toBe("dns");
    expect(resolveAppBrand({ host: "192.168.1.24" }).id).toBe("lan");
    expect(resolveAppBrand({ host: "172.20.10.1" }).id).toBe("lan");
    const pub = resolveAppBrand({ host: "93.184.216.34" });
    expect(pub.id).toBe("direct-ip");
    expect(pub.recognized).toBe(false);
  });

  it("generates a deterministic monogram badge for unknown domains", () => {
    const a = resolveAppBrand({ host: "docs.example-acme.org", process: "Safari" });
    const b = resolveAppBrand({ host: "cdn.example-acme.org", process: "Safari" });
    expect(a.glyph).toBe("monogram");
    expect(a.gradient).toBe(b.gradient);
    expect(a.categoryEn).toBe("Safari");
  });

  it("strips helper suffix and executable extension from process names", () => {
    expect(formatProcessLabel("Google Chrome Helper (Network)")).toBe("Google Chrome");
    expect(formatProcessLabel("Cursor.app")).toBe("Cursor");
  });
});

describe("classifyConnectionState", () => {
  it("distinguishes active, connecting, rejected, and closed connections", () => {
    expect(
      classifyConnectionState({ active: true, upload: 512, download: 2048, chains: ["Proxy"], rule: "MATCH" }),
    ).toBe("active");
    expect(
      classifyConnectionState({ active: true, upload: 0, download: 0, chains: ["Proxy"], rule: "MATCH" }),
    ).toBe("connecting");
    expect(
      classifyConnectionState({ active: false, upload: 0, download: 0, chains: ["REJECT"], rule: "GEOSITE" }),
    ).toBe("rejected");
    expect(
      classifyConnectionState({ active: true, upload: 0, download: 0, chains: ["block"], rule: "DOMAIN-SUFFIX" }),
    ).toBe("rejected");
    expect(
      classifyConnectionState({ active: false, upload: 120, download: 640, chains: ["DIRECT"], rule: "GEOIP" }),
    ).toBe("closed");
    expect(
      classifyConnectionState({ active: true, upload: 120, download: 640, chains: ["Proxy"], rule: "MATCH" }, true),
    ).toBe("closed");
  });
});
