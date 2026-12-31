import { describe, expect, it } from "vitest";
import { resolveServiceStartingState, serviceConvergenceIntervalMs } from "./serviceStartingState";

describe("serviceStartingState", () => {
  it("classifies starting, running, and stopped states accurately", () => {
    expect(resolveServiceStartingState({ status: "starting", running: false })).toEqual({
      state: "starting",
      starting: true,
      running: false,
      active: true,
      label: "启动中",
      canStop: true,
    });

    expect(resolveServiceStartingState({ status: "running", running: true })).toEqual({
      state: "running",
      starting: false,
      running: true,
      active: true,
      label: "运行中",
      canStop: true,
    });

    expect(resolveServiceStartingState({ status: "stopped", running: false })).toEqual({
      state: "stopped",
      starting: false,
      running: false,
      active: false,
      label: "已停止",
      canStop: false,
    });
  });

  it("returns 1500ms fast convergence polling only when at least one service is starting", () => {
    expect(serviceConvergenceIntervalMs([{ status: "running" }, { status: "starting" }])).toBe(1500);
    expect(serviceConvergenceIntervalMs([{ status: "running" }, { status: "stopped" }])).toBe(0);
  });
});
