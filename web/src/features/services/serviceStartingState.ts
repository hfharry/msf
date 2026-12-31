export type ServiceLifecycleState = "running" | "starting" | "stopped";

export interface ServiceStartingResolution {
  state: ServiceLifecycleState;
  starting: boolean;
  running: boolean;
  active: boolean;
  label: "运行中" | "启动中" | "已停止";
  canStop: boolean;
}

export interface ServiceStatusLike {
  status?: unknown;
  running?: unknown;
  active?: unknown;
}

export function resolveServiceStartingState(raw?: ServiceStatusLike | null): ServiceStartingResolution {
  const normalized = String(raw?.status ?? "").trim().toLowerCase();
  if (normalized === "starting") {
    return {
      state: "starting",
      starting: true,
      running: false,
      active: true,
      label: "启动中",
      canStop: true,
    };
  }
  const running = raw?.running === true || raw?.active === true || ["running", "active", "ok"].includes(normalized);
  if (running) {
    return {
      state: "running",
      starting: false,
      running: true,
      active: true,
      label: "运行中",
      canStop: true,
    };
  }
  return {
    state: "stopped",
    starting: false,
    running: false,
    active: false,
    label: "已停止",
    canStop: false,
  };
}

export function serviceConvergenceIntervalMs(items: readonly (ServiceStatusLike | null | undefined)[]): number {
  return items.some((item) => resolveServiceStartingState(item).starting) ? 1500 : 0;
}
