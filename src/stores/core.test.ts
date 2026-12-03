import { beforeEach, describe, expect, it } from "vitest";
import { useCoreStore, type RuntimeSnapshot } from "./core";

function makeSnapshot(overrides: Partial<RuntimeSnapshot> = {}): RuntimeSnapshot {
  return {
    todayBytes: 13_500_000,
    upSpeed: 0,
    downSpeed: 0,
    trafficHistory60s: [
      { time: "08:26:00", up: 0, down: 0 },
      { time: "08:26:01", up: 0, down: 0 },
    ],
    connections: [],
    analyticsSummary: {
      hosts: [],
      domains: [],
      ips: [],
      outbounds: [],
      rules: [],
      protocols: [],
      proxyBytes: 0,
      directBytes: 0,
      lanBytes: 0,
    },
    ...overrides,
  };
}

describe("useCoreStore.applyRuntimeSnapshot 实时流量防拍平保护", () => {
  beforeEach(() => {
    useCoreStore.getState().clearRuntime();
  });

  it("实时流刚推送非零速率时，瞬态全零快照不会把波形与速率拍平为 0", () => {
    const store = useCoreStore.getState();
    store.pushTraffic(4_096, 32_768);
    store.applyRuntimeSnapshot(makeSnapshot());

    const after = useCoreStore.getState();
    expect(after.todayBytes).toBe(13_500_000);
    expect(after.downSpeed).toBe(32_768);
    expect(after.upSpeed).toBe(4_096);
    expect(after.traffic.some((p) => p.down === 32_768)).toBe(true);
  });

  it("快照包含真实非零流量时立即覆盖并衔接 60s 历史曲线", () => {
    const store = useCoreStore.getState();
    store.pushTraffic(1_024, 2_048);
    store.applyRuntimeSnapshot(
      makeSnapshot({
        upSpeed: 8_192,
        downSpeed: 65_536,
        trafficHistory60s: [
          { time: "08:26:00", up: 4_096, down: 32_768 },
          { time: "08:26:01", up: 8_192, down: 65_536 },
        ],
      }),
    );

    const after = useCoreStore.getState();
    expect(after.downSpeed).toBe(65_536);
    expect(after.upSpeed).toBe(8_192);
    expect(after.traffic).toHaveLength(2);
    expect(after.traffic[1].down).toBe(65_536);
  });
});
