/** Movement (px) that still counts as a palette click, not a place-drag. */
export const STAMP_PLACE_SLOP = 5;

type PointRoot = {
  elementFromPoint(x: number, y: number): { closest(selector: string): Element | null } | null;
};

export function movementStartsPlace(dx: number, dy: number): boolean {
  return Math.hypot(dx, dy) > STAMP_PLACE_SLOP;
}

export function canvasWrapAtPoint(clientX: number, clientY: number, root: PointRoot = document): Element | null {
  return root.elementFromPoint(clientX, clientY)?.closest(".canvas-wrap") ?? null;
}

/** Ignores the click browsers fire after pointerup (microtasks run between those events). */
export function createStampClickGate() {
  let armed = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  const disarm = () => {
    armed = false;
    if (timer != null) {
      clearTimeout(timer);
      timer = null;
    }
  };
  return {
    arm() {
      armed = true;
      if (timer != null) clearTimeout(timer);
      timer = setTimeout(disarm, 0);
    },
    consume() {
      if (!armed) return false;
      disarm();
      return true;
    },
    dispose: disarm,
  };
}
