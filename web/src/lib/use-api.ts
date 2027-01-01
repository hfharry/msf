import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";

export interface QueryState<T> {
  data: T | null;
  error: string;
  loading: boolean;
  reload: () => Promise<T | null>;
}

export interface ApiQuerySnapshot<T> {
  data: T | null;
  error: string;
  loading: boolean;
}

export interface ApiQueryControllerOptions {
  isVisible?: () => boolean;
}

function defaultIsVisible() {
  return typeof document === "undefined" || document.visibilityState !== "hidden";
}

function isAbortError(error: unknown) {
  return error instanceof DOMException
    ? error.name === "AbortError"
    : Boolean(error && typeof error === "object" && (error as { name?: string }).name === "AbortError");
}

export function createApiQueryController<T>(
  loader: (signal: AbortSignal) => Promise<T>,
  onState: (state: ApiQuerySnapshot<T>) => void,
  options?: ApiQueryControllerOptions,
) {
  let disposed = false;
  let generation = 0;
  let activeController: AbortController | null = null;
  let state: ApiQuerySnapshot<T> = { data: null, error: "", loading: true };
  const isVisible = options?.isVisible ?? defaultIsVisible;

  const publish = (next: ApiQuerySnapshot<T>) => {
    state = next;
    if (!disposed) onState(next);
  };

  const run = async (runOptions?: { silent?: boolean }): Promise<T | null> => {
    if (disposed) return null;
    generation += 1;
    const reqGen = generation;
    activeController?.abort();
    const controller = new AbortController();
    activeController = controller;

    const silent = Boolean(runOptions?.silent) && state.data !== null;
    if (!silent) {
      publish({ ...state, loading: true });
    }

    try {
      const next = await loader(controller.signal);
      if (disposed || reqGen !== generation || controller.signal.aborted) {
        return null;
      }
      publish({ data: next, error: "", loading: false });
      return next;
    } catch (err) {
      if (disposed || reqGen !== generation || controller.signal.aborted || isAbortError(err)) {
        return null;
      }
      publish({
        ...state,
        error: err instanceof Error ? err.message : String(err),
        loading: false,
      });
      return null;
    } finally {
      if (activeController === controller) {
        activeController = null;
      }
    }
  };

  const runFromInterval = async () => {
    if (disposed || !isVisible()) return null;
    return run({ silent: true });
  };

  const onVisibilityChange = async () => {
    if (disposed || !isVisible()) return null;
    return run({ silent: true });
  };

  const dispose = () => {
    disposed = true;
    generation += 1;
    activeController?.abort();
    activeController = null;
  };

  return {
    run,
    runFromInterval,
    onVisibilityChange,
    dispose,
    getState: () => state,
  };
}

export function useApiQuery<T = any>(
  loader: (signal?: AbortSignal) => Promise<T>,
  deps: unknown[] = [],
  intervalMs = 0,
  enabled = true
): QueryState<T> {
  const [state, setState] = useState<ApiQuerySnapshot<T>>({
    data: null,
    error: "",
    loading: enabled,
  });
  const loaderRef = useRef(loader);
  loaderRef.current = loader;
  const controllerRef = useRef<ReturnType<typeof createApiQueryController<T>> | null>(null);

  const reload = useCallback(async () => {
    if (!controllerRef.current) return null;
    return controllerRef.current.run({ silent: false });
  }, []);

  useEffect(() => {
    if (!enabled) {
      controllerRef.current?.dispose();
      controllerRef.current = null;
      setState((current) => (current.loading ? { ...current, loading: false } : current));
      return;
    }

    const controller = createApiQueryController<T>(
      (signal) => loaderRef.current(signal),
      (next) => setState(next),
    );
    controllerRef.current = controller;
    void controller.run({ silent: state.data !== null });

    if (!intervalMs) {
      return () => {
        controller.dispose();
        if (controllerRef.current === controller) controllerRef.current = null;
      };
    }

    const id = window.setInterval(() => {
      void controller.runFromInterval();
    }, intervalMs);
    const handleVisibility = () => {
      void controller.onVisibilityChange();
    };
    document.addEventListener("visibilitychange", handleVisibility);

    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", handleVisibility);
      controller.dispose();
      if (controllerRef.current === controller) controllerRef.current = null;
    };
  }, [intervalMs, enabled, ...deps]);

  return { data: state.data, error: state.error, loading: state.loading, reload };
}

export function useApiPath<T = any>(path: string, deps: unknown[] = [], intervalMs = 0, enabled = true) {
  return useApiQuery<T>((signal) => api<T>(path, signal ? { signal } : undefined), [path, ...deps], intervalMs, enabled);
}
