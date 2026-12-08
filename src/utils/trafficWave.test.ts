import { describe, expect, it } from "vitest";
import {
  WAVE_BOTTOM_Y,
  WAVE_TOP_PAD,
  buildMonotoneWavePath,
  buildWaveAreaPath,
  computeWaveDynamicMax,
  seedWaveSeries,
  speedToWaveY,
} from "./trafficWave";

describe("trafficWave 双轨对数波形与单调样条", () => {
  it("图1场景：下载 54.8 KB/s 峰值下，1.5~2.5 KB/s 上传波形仍具备清晰可见高度且严格低于下载", () => {
    const downSeries = [0, 0, 17_510, 56_115, 17_510];
    const upSeries = [0, 0, 1_536, 2_560, 1_536];
    const dynamicMax = computeWaveDynamicMax(downSeries, upSeries);

    const span = WAVE_BOTTOM_Y - WAVE_TOP_PAD;
    const yDownCur = speedToWaveY(17_510, dynamicMax);
    const yDownPeak = speedToWaveY(56_115, dynamicMax);
    const yUpCur = speedToWaveY(1_536, dynamicMax);
    const yUpPeak = speedToWaveY(2_560, dynamicMax);

    // 严格单调：下载 > 上传 => 下载 Y 坐标严格更靠上（数值更小）
    expect(yDownPeak).toBeLessThan(yDownCur);
    expect(yDownCur).toBeLessThan(yUpPeak);
    expect(yUpPeak).toBeLessThan(yUpCur);
    expect(yUpCur).toBeLessThan(WAVE_BOTTOM_Y);

    // 上传波形在 55KB/s 下载背景下至少占据 22% 以上高度，彻底告别贴底不可见
    const upCurRatio = (WAVE_BOTTOM_Y - yUpCur) / span;
    const upPeakRatio = (WAVE_BOTTOM_Y - yUpPeak) / span;
    expect(upCurRatio).toBeGreaterThan(0.22);
    expect(upPeakRatio).toBeGreaterThan(0.30);
  });

  it("高动态范围（400:1）：20 MB/s 下载与 50 KB/s 上传均可同时清晰显示", () => {
    const dynamicMax = computeWaveDynamicMax([20 * 1024 * 1024], [50 * 1024]);
    const span = WAVE_BOTTOM_Y - WAVE_TOP_PAD;
    const yDown = speedToWaveY(20 * 1024 * 1024, dynamicMax);
    const yUp = speedToWaveY(50 * 1024, dynamicMax);
    expect(yDown).toBeLessThan(yUp);
    expect((WAVE_BOTTOM_Y - yUp) / span).toBeGreaterThan(0.35);
  });

  it("上传高于下载时，上传曲线自然位于下载曲线之上，0 速率严格贴底", () => {
    const dynamicMax = computeWaveDynamicMax([40 * 1024], [5 * 1024 * 1024]);
    expect(speedToWaveY(5 * 1024 * 1024, dynamicMax)).toBeLessThan(
      speedToWaveY(40 * 1024, dynamicMax),
    );
    expect(speedToWaveY(0, dynamicMax)).toBe(WAVE_BOTTOM_Y);
    expect(speedToWaveY(-100, dynamicMax)).toBe(WAVE_BOTTOM_Y);
  });

  it("单调三次样条所有控制点与顶点严格位于 [topPad, bottomY]，绝不下陷裁切", () => {
    const spike = [0, 0, 500_000, 0, 0, 2_000, 0, 80_000, 1_500, 0];
    const dynamicMax = computeWaveDynamicMax(spike, []);
    const path = buildMonotoneWavePath(spike, dynamicMax);
    expect(path.startsWith("M ")).toBe(true);

    // 提取路径中所有 (x, y) 数值对检查 Y 严格越界保护
    const nums = [...path.matchAll(/-?\d+(?:\.\d+)?/g)].map((m) => Number(m[0]));
    expect(nums.length % 2).toBe(0);
    for (let i = 1; i < nums.length; i += 2) {
      const y = nums[i];
      expect(y).toBeGreaterThanOrEqual(WAVE_TOP_PAD - 0.01);
      expect(y).toBeLessThanOrEqual(WAVE_BOTTOM_Y + 0.01);
    }

    const area = buildWaveAreaPath(path, spike);
    expect(area.endsWith(`L 0 ${WAVE_BOTTOM_Y} Z`)).toBe(true);
  });

  it("seedWaveSeries 从全局 60s 历史缓冲正确右对齐填充并计算双轨峰值", () => {
    const seeded = seedWaveSeries(
      [
        { up: 1000, down: 5000 },
        { up: 2500, down: 12000 },
      ],
      5,
    );
    expect(seeded.downSeries).toEqual([0, 0, 0, 5000, 12000]);
    expect(seeded.upSeries).toEqual([0, 0, 0, 1000, 2500]);
    expect(seeded.peakDown).toBe(12000);
    expect(seeded.peakUp).toBe(2500);
  });

  it("后台 60s 连续采样恢复到前台时，截取最新 36 点并保留后台期间双轨峰值", () => {
    const history60s = Array.from({ length: 60 }, (_, idx) => ({
      up: (idx + 1) * 512,
      down: (idx + 1) * 4096,
    }));
    const seeded = seedWaveSeries(history60s, 36);
    expect(seeded.downSeries).toHaveLength(36);
    expect(seeded.upSeries).toHaveLength(36);
    expect(seeded.downSeries[0]).toBe(25 * 4096);
    expect(seeded.downSeries[35]).toBe(60 * 4096);
    expect(seeded.upSeries[35]).toBe(60 * 512);
    expect(seeded.peakDown).toBe(60 * 4096);
    expect(seeded.peakUp).toBe(60 * 512);
  });

  it("1:1 真实像素自适应尺寸（PC 640×132 与 移动端 320×84）路径与面积均严格落于视口内", () => {
    const sample = Array.from({ length: 60 }, (_, i) => (i % 7 === 0 ? 120_000 : i * 1024));
    const dynMax = computeWaveDynamicMax(sample, []);
    for (const [w, h, topPad, rightPad] of [
      [640, 132, 12, 10],
      [320, 84, 10, 8],
    ]) {
      const bottomY = h - 7;
      const line = buildMonotoneWavePath(sample, dynMax, w, topPad, bottomY, rightPad);
      const area = buildWaveAreaPath(line, sample, w, bottomY, rightPad);
      expect(line.startsWith("M 0.00 ")).toBe(true);
      expect(area.endsWith(`L ${(w - rightPad).toFixed(2)} ${bottomY} L 0 ${bottomY} Z`)).toBe(true);
    }
  });
});
