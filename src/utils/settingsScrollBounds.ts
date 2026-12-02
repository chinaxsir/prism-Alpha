/**
 * 设置页独立滚动边界裁剪工具（纯函数，零全局副作用）。
 *
 * 严格约束设置页滚动范围：
 * - 向下滑（回顶）最多到顶部「设置」标题刚好贴住可视区上沿（scrollTop = 0）；
 * - 向上滑（到底）最多到底部「Prism Pro」卡片刚好贴住可视区下沿（scrollTop = maxScroll）。
 */

export function computeMaxScroll(scrollHeight: number, clientHeight: number): number {
  if (!Number.isFinite(scrollHeight) || !Number.isFinite(clientHeight)) {
    return 0;
  }
  return Math.max(0, scrollHeight - clientHeight);
}

export function clampScrollTop(
  scrollTop: number,
  scrollHeight: number,
  clientHeight: number,
): number {
  const maxScroll = computeMaxScroll(scrollHeight, clientHeight);
  if (!Number.isFinite(scrollTop) || scrollTop <= 0) {
    return 0;
  }
  if (scrollTop >= maxScroll) {
    return maxScroll;
  }
  return scrollTop;
}

/**
 * 判断单指触摸滑动（touchmove）是否试图越过顶部或底部边界：
 * - deltaY > 0 表示手指向下拖（试图把「设置」继续向下拉离顶边）
 * - deltaY < 0 表示手指向上拖（试图把「Prism Pro」继续向上拉离底边）
 * 正常区间内滑动一律返回 false，绝不干扰原生顺畅滚动。
 */
export function shouldPreventTouchOverscroll(
  scrollTop: number,
  scrollHeight: number,
  clientHeight: number,
  deltaY: number,
): boolean {
  const maxScroll = computeMaxScroll(scrollHeight, clientHeight);
  if (maxScroll <= 0) {
    return Math.abs(deltaY) >= 1;
  }
  if (scrollTop <= 0 && deltaY >= 1) {
    return true;
  }
  if (scrollTop >= maxScroll - 1 && deltaY <= -1) {
    return true;
  }
  return false;
}

/**
 * 判断滚轮 / 触控板（wheel）是否试图越过顶部或底部边界：
 * - deltaY < 0 表示向上滚（已到顶边「设置」时阻止继续越界回弹）
 * - deltaY > 0 表示向下滚（已到底边「Prism Pro」时阻止继续越界回弹）
 */
export function shouldPreventWheelOverscroll(
  scrollTop: number,
  scrollHeight: number,
  clientHeight: number,
  deltaY: number,
): boolean {
  const maxScroll = computeMaxScroll(scrollHeight, clientHeight);
  if (maxScroll <= 0) {
    return deltaY !== 0;
  }
  if (scrollTop <= 0 && deltaY < 0) {
    return true;
  }
  if (scrollTop >= maxScroll - 1 && deltaY > 0) {
    return true;
  }
  return false;
}
