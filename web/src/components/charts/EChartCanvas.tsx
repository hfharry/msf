"use client";

import { lazy, Suspense, useEffect, useRef, useState } from "react";
import type { EChartsOption } from "echarts";
import { cn } from "@/lib/utils";

// Load echarts/core asynchronously so the ~564 kB charting runtime stays off
// the initial Dashboard / Overview first-paint bundle.
const EChartCanvasRuntime = lazy(() => import("./EChartCanvasRuntime"));

export function EChartCanvas({
  option,
  className,
  onTooltipVisibilityChange,
  lazyUpdate = false,
  defer = false,
}: {
  option: EChartsOption;
  className?: string;
  onTooltipVisibilityChange?: (visible: boolean) => void;
  lazyUpdate?: boolean;
  defer?: boolean;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [ready, setReady] = useState(!defer);

  useEffect(() => {
    if (!defer || ready) return undefined;
    const element = containerRef.current;
    if (!element || typeof IntersectionObserver === "undefined") {
      setReady(true);
      return undefined;
    }
    const observer = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) {
        setReady(true);
        observer.disconnect();
      }
    }, { rootMargin: "320px" });
    observer.observe(element);
    return () => observer.disconnect();
  }, [defer, ready]);

  return (
    <div ref={containerRef} className={cn("h-full w-full", className)}>
      {ready ? (
        <Suspense fallback={null}>
          <EChartCanvasRuntime
            option={option}
            className={className}
            onTooltipVisibilityChange={onTooltipVisibilityChange}
            lazyUpdate={lazyUpdate}
          />
        </Suspense>
      ) : null}
    </div>
  );
}

export type { EChartsOption };
