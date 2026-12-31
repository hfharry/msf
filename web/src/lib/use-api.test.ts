import { describe, expect, it, vi } from "vitest";
import { createApiQueryController } from "./use-api";

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("createApiQueryController", () => {
  it("ignores stale out-of-order responses and aborts superseded requests", async () => {
    const first = deferred<string>();
    const second = deferred<string>();
    const signals: AbortSignal[] = [];
    let call = 0;

    const states: Array<{ data: string | null; loading: boolean; error: string }> = [];
    const ctrl = createApiQueryController<string>(
      (signal) => {
        signals.push(signal);
        call += 1;
        return call === 1 ? first.promise : second.promise;
      },
      (next) => states.push({ ...next }),
    );

    const p1 = ctrl.run();
    const p2 = ctrl.run();

    expect(signals[0]?.aborted).toBe(true);
    expect(signals[1]?.aborted).toBe(false);

    second.resolve("fresh");
    await p2;
    first.resolve("stale");
    await p1;

    expect(ctrl.getState().data).toBe("fresh");
    expect(ctrl.getState().loading).toBe(false);
    expect(ctrl.getState().error).toBe("");
  });

  it("performs silent background refreshes without flashing loading when data exists", async () => {
    let count = 0;
    const loadingTransitions: boolean[] = [];
    const ctrl = createApiQueryController<number>(
      async () => {
        count += 1;
        return count;
      },
      (next) => loadingTransitions.push(next.loading),
    );

    await ctrl.run();
    expect(ctrl.getState().data).toBe(1);
    loadingTransitions.length = 0;

    await ctrl.run({ silent: true });
    expect(ctrl.getState().data).toBe(2);
    expect(loadingTransitions).not.toContain(true);
  });

  it("skips interval refreshes while hidden and resumes immediately when visible", async () => {
    const loader = vi.fn(async () => "ok");
    let visible = false;
    const ctrl = createApiQueryController<string>(
      loader,
      () => {},
      { isVisible: () => visible },
    );

    await ctrl.runFromInterval();
    expect(loader).not.toHaveBeenCalled();

    visible = true;
    await ctrl.onVisibilityChange();
    expect(loader).toHaveBeenCalledTimes(1);
  });
});
