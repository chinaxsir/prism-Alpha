import { describe, expect, it } from "vitest";
import {
  clampScrollTop,
  computeMaxScroll,
  shouldPreventTouchOverscroll,
  shouldPreventWheelOverscroll,
} from "./settingsScrollBounds";

describe("Settings scroll boundary clamping", () => {
  it("computes and clamps scrollTop strictly within [0, scrollHeight - clientHeight]", () => {
    expect(computeMaxScroll(1400, 680)).toBe(720);
    expect(computeMaxScroll(500, 680)).toBe(0);
    expect(clampScrollTop(-42, 1400, 680)).toBe(0);
    expect(clampScrollTop(0, 1400, 680)).toBe(0);
    expect(clampScrollTop(300, 1400, 680)).toBe(300);
    expect(clampScrollTop(720, 1400, 680)).toBe(720);
    expect(clampScrollTop(850, 1400, 680)).toBe(720);
  });

  it("blocks touch overscroll at top (设置) and bottom (Prism Pro) while allowing normal scroll", () => {
    // At top (scrollTop = 0): pulling down (deltaY > 0) is blocked; pulling up (deltaY < 0) is allowed
    expect(shouldPreventTouchOverscroll(0, 1400, 680, 8)).toBe(true);
    expect(shouldPreventTouchOverscroll(0, 1400, 680, -8)).toBe(false);
    // Ignore subpixel thumb jitter at boundary
    expect(shouldPreventTouchOverscroll(0, 1400, 680, 0.4)).toBe(false);

    // Mid-page: both directions allowed freely
    expect(shouldPreventTouchOverscroll(320, 1400, 680, 12)).toBe(false);
    expect(shouldPreventTouchOverscroll(320, 1400, 680, -12)).toBe(false);

    // At bottom (scrollTop = 720): pulling up (deltaY < 0) is blocked; pulling down (deltaY > 0) is allowed
    expect(shouldPreventTouchOverscroll(720, 1400, 680, -8)).toBe(true);
    expect(shouldPreventTouchOverscroll(719.5, 1400, 680, -8)).toBe(true);
    expect(shouldPreventTouchOverscroll(720, 1400, 680, 8)).toBe(false);
  });

  it("blocks desktop wheel/trackpad overscroll only at boundaries", () => {
    expect(shouldPreventWheelOverscroll(0, 1400, 680, -20)).toBe(true);
    expect(shouldPreventWheelOverscroll(0, 1400, 680, 20)).toBe(false);
    expect(shouldPreventWheelOverscroll(250, 1400, 680, -20)).toBe(false);
    expect(shouldPreventWheelOverscroll(250, 1400, 680, 20)).toBe(false);
    expect(shouldPreventWheelOverscroll(720, 1400, 680, 20)).toBe(true);
    expect(shouldPreventWheelOverscroll(720, 1400, 680, -20)).toBe(false);
  });
});
