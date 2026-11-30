export const WAVE_VIEWBOX_W = 360;
export const WAVE_VIEWBOX_H = 84;
export const WAVE_TOP_PAD = 8;
export const WAVE_BOTTOM_Y = 78;
export const WAVE_RIGHT_PAD = 6;

/// 对数映射基准（512 B/s）：保证下载远大于上传（如 55 KB/s vs 1.5 KB/s、
/// 或 20 MB/s vs 50 KB/s）时，上传波形依然清晰饱满，同时严格保持单调性
/// （down > up 时下载曲线恒高于上传曲线，0 流量恒贴基线）。
const LOG_UNIT_BYTES = 512;
const MIN_DYNAMIC_MAX_BYTES = 4096;

export interface WavePointCoord {
  x: number;
  y: number;
}

/** 计算窗口动态量程上限（至少保底 4 KB/s，避免极小噪声顶满画布） */
export function computeWaveDynamicMax(downSeries: number[], upSeries: number[]): number {
  let maxVal = 1;
  for (let i = 0; i < downSeries.length; i++) {
    if (downSeries[i] > maxVal) maxVal = downSeries[i];
  }
  for (let i = 0; i < upSeries.length; i++) {
    if (upSeries[i] > maxVal) maxVal = upSeries[i];
  }
  return Math.max(maxVal * 1.25, MIN_DYNAMIC_MAX_BYTES);
}

/** 将瞬时速率（B/s）映射为 SVG Y 坐标（对数压缩 + 严格单调 + 边界钳制） */
export function speedToWaveY(
  speed: number,
  dynamicMax: number,
  topPad = WAVE_TOP_PAD,
  bottomY = WAVE_BOTTOM_Y,
): number {
  const safeVal = Number.isFinite(speed) && speed > 0 ? speed : 0;
  if (safeVal <= 0) return bottomY;
  const safeMax = Math.max(dynamicMax, MIN_DYNAMIC_MAX_BYTES);
  const denom = Math.log1p(safeMax / LOG_UNIT_BYTES);
  const ratio = denom > 0 ? Math.min(1, Math.log1p(safeVal / LOG_UNIT_BYTES) / denom) : 0;
  const rawY = bottomY - ratio * (bottomY - topPad);
  return Math.max(topPad, Math.min(bottomY - 3, rawY));
}

/** 将速率序列转换为坐标点列（右侧留出 WAVE_RIGHT_PAD 给实时圆点，绝不裁边） */
export function buildWaveCoords(
  points: number[],
  dynamicMax: number,
  width = WAVE_VIEWBOX_W,
  topPad = WAVE_TOP_PAD,
  bottomY = WAVE_BOTTOM_Y,
  rightPad = WAVE_RIGHT_PAD,
): WavePointCoord[] {
  const n = points.length;
  if (n === 0) return [];
  const plotW = Math.max(1, width - rightPad);
  const stepX = plotW / Math.max(1, n - 1);
  return points.map((v, i) => ({
    x: i * stepX,
    y: speedToWaveY(v, dynamicMax, topPad, bottomY),
  }));
}

/**
 * 单调三次 Hermite（Fritsch-Carlson）样条路径：
 * 相比普通 Catmull-Rom 彻底消除波峰冲出顶边与归零段下陷穿过基线的过冲问题，
 * 同时保持丝滑连续的视觉曲线。
 */
export function buildMonotoneWavePath(
  points: number[],
  dynamicMax: number,
  width = WAVE_VIEWBOX_W,
  topPad = WAVE_TOP_PAD,
  bottomY = WAVE_BOTTOM_Y,
  rightPad = WAVE_RIGHT_PAD,
): string {
  const coords = buildWaveCoords(points, dynamicMax, width, topPad, bottomY, rightPad);
  const n = coords.length;
  if (n === 0) return "";
  if (n === 1) return `M ${coords[0].x.toFixed(2)} ${coords[0].y.toFixed(2)}`;

  const dx = new Array<number>(n - 1);
  const secant = new Array<number>(n - 1);
  for (let i = 0; i < n - 1; i++) {
    dx[i] = coords[i + 1].x - coords[i].x;
    secant[i] = dx[i] > 0 ? (coords[i + 1].y - coords[i].y) / dx[i] : 0;
  }

  const tangent = new Array<number>(n);
  tangent[0] = secant[0];
  tangent[n - 1] = secant[n - 2];
  for (let i = 1; i < n - 1; i++) {
    if (secant[i - 1] * secant[i] <= 0) {
      tangent[i] = 0;
    } else {
      tangent[i] = (secant[i - 1] + secant[i]) / 2;
    }
  }

  // Fritsch-Carlson 单调性限幅：保证任意区段不产生虚假极值或基线穿越
  for (let i = 0; i < n - 1; i++) {
    if (secant[i] === 0) {
      tangent[i] = 0;
      tangent[i + 1] = 0;
    } else {
      const a = tangent[i] / secant[i];
      const b = tangent[i + 1] / secant[i];
      const mag = a * a + b * b;
      if (mag > 9) {
        const tau = 3 / Math.sqrt(mag);
        tangent[i] = tau * a * secant[i];
        tangent[i + 1] = tau * b * secant[i];
      }
    }
  }

  const clampY = (y: number, y1: number, y2: number) => {
    const lo = Math.max(topPad, Math.min(y1, y2));
    const hi = Math.min(bottomY, Math.max(y1, y2));
    return Math.max(lo, Math.min(hi, y));
  };

  let d = `M ${coords[0].x.toFixed(2)} ${coords[0].y.toFixed(2)}`;
  for (let i = 0; i < n - 1; i++) {
    const p1 = coords[i];
    const p2 = coords[i + 1];
    const h = dx[i];
    const cp1x = p1.x + h / 3;
    const cp1y = clampY(p1.y + (tangent[i] * h) / 3, p1.y, p2.y);
    const cp2x = p2.x - h / 3;
    const cp2y = clampY(p2.y - (tangent[i + 1] * h) / 3, p1.y, p2.y);
    d += ` C ${cp1x.toFixed(2)} ${cp1y.toFixed(2)}, ${cp2x.toFixed(2)} ${cp2y.toFixed(2)}, ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`;
  }
  return d;
}

/** 封闭面积路径（锚定末点 X 与首点 0 到基线 bottomY） */
export function buildWaveAreaPath(
  linePath: string,
  points: number[],
  width = WAVE_VIEWBOX_W,
  bottomY = WAVE_BOTTOM_Y,
  rightPad = WAVE_RIGHT_PAD,
): string {
  if (!linePath || points.length === 0) return "";
  const endX = Math.max(1, width - rightPad);
  return `${linePath} L ${endX.toFixed(2)} ${bottomY} L 0 ${bottomY} Z`;
}

/** 从全局 store 60s 历史缓冲初始化波形窗口，切页回仪表盘立即连续显示 */
export function seedWaveSeries(
  history: Array<{ up: number; down: number }>,
  length: number,
): { downSeries: number[]; upSeries: number[]; peakDown: number; peakUp: number } {
  const downSeries = new Array<number>(length).fill(0);
  const upSeries = new Array<number>(length).fill(0);
  if (history.length === 0) {
    return { downSeries, upSeries, peakDown: 0, peakUp: 0 };
  }
  const slice = history.slice(-length);
  const offset = length - slice.length;
  let peakDown = 0;
  let peakUp = 0;
  for (let i = 0; i < slice.length; i++) {
    const d = Math.max(0, slice[i].down || 0);
    const u = Math.max(0, slice[i].up || 0);
    downSeries[offset + i] = d;
    upSeries[offset + i] = u;
    if (d > peakDown) peakDown = d;
    if (u > peakUp) peakUp = u;
  }
  return { downSeries, upSeries, peakDown, peakUp };
}
