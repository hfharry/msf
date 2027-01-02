"use client";

import { useEffect, useState } from "react";
import { getToken } from "@/lib/api";

export interface MihomoTrafficSample {
  at: number;
  downloadSpeed: number;
  uploadSpeed: number;
}

interface TrafficStreamState {
  connected: boolean;
  sample: MihomoTrafficSample | null;
}

function numericValue(value: unknown) {
  const numeric = Number(value);
  return Number.isFinite(numeric) ? numeric : 0;
}

/** Subscribe to the same native Mihomo /traffic WebSocket used by Zashboard. */
export function useMihomoTrafficStream() {
  const [state, setState] = useState<TrafficStreamState>({ connected: false, sample: null });

  useEffect(() => {
    let socket: WebSocket | null = null;
    let reconnectTimer = 0;
    let stopped = false;
    let retryDelay = 2000;
    const maxRetryDelay = 30000;

    const scheduleReconnect = () => {
      if (stopped || document.visibilityState === "hidden") return;
      if (!getToken()) return;
      window.clearTimeout(reconnectTimer);
      const delay = retryDelay;
      retryDelay = Math.min(maxRetryDelay, retryDelay * 2);
      reconnectTimer = window.setTimeout(connect, delay);
    };

    const connect = () => {
      if (stopped || document.visibilityState === "hidden") return;
      const token = getToken();
      if (!token) return;
      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const url = `${protocol}//${window.location.host}/api/v1/mihomo/controller/traffic?token=${encodeURIComponent(token)}`;
      socket = new WebSocket(url);
      socket.onopen = () => {
        setState((current) => ({ ...current, connected: true }));
      };
      socket.onmessage = (event) => {
        retryDelay = 2000;
        try {
          const payload = JSON.parse(String(event.data)) as Record<string, unknown>;
          setState({
            connected: true,
            sample: {
              at: Date.now(),
              downloadSpeed: numericValue(payload.down ?? payload.download),
              uploadSpeed: numericValue(payload.up ?? payload.upload),
            },
          });
        } catch {
          // Ignore malformed frames and keep the last valid sample visible.
        }
      };
      socket.onerror = () => socket?.close();
      socket.onclose = (event) => {
        socket = null;
        if (stopped) return;
        setState({ connected: false, sample: null });
        if (event.code === 1008 || event.code === 4401 || event.code === 4403) {
          stopped = true;
          return;
        }
        scheduleReconnect();
      };
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === "visible" && !stopped && !socket) {
        retryDelay = 2000;
        connect();
      }
    };
    const onCoreSwitching = () => {
      window.clearTimeout(reconnectTimer);
      socket?.close();
      socket = null;
      setState({ connected: false, sample: null });
    };
    const onCoreChanged = () => {
      window.clearTimeout(reconnectTimer);
      retryDelay = 2000;
      if (!stopped && document.visibilityState === "visible") {
        socket?.close();
        socket = null;
        connect();
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    window.addEventListener("msf:proxy-core-switching", onCoreSwitching);
    window.addEventListener("msf:proxy-core-changed", onCoreChanged);

    connect();
    return () => {
      stopped = true;
      document.removeEventListener("visibilitychange", onVisibilityChange);
      window.removeEventListener("msf:proxy-core-switching", onCoreSwitching);
      window.removeEventListener("msf:proxy-core-changed", onCoreChanged);
      window.clearTimeout(reconnectTimer);
      socket?.close();
    };
  }, []);

  return state;
}
